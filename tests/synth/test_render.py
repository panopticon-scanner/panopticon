"""Tests for scripts.synth.render: report writing, redaction, summary and compare rendering.
"""
import contextlib
import copy
import io
import os
import json
import tempfile
import unittest
from unittest import mock

import scripts.synth.corroborate as corroborate_mod
import scripts.synth.findings as findings_mod
import scripts.synth.render as render_mod
import scripts.tools.base as tool_base
from scripts import host_disclosure, hosts

# Sentinel distinguishing "meta.host_capabilities key omitted entirely" from
# an explicit None value -- both are shapes render_summary must survive.
_OMIT = object()


class TestWhatTheSeverityFloorLeftOutIsSaid(unittest.TestCase):
    """#3885: `meta.coverage.severity_floor` counts what `--severity` left out, and a reader
    of the terminal summary or the HTML page saw none of it. One sentence, in both, when the
    floor left something out; nothing with no floor, or when it left nothing out."""

    def _report(self, floor="absent"):
        coverage = {} if floor == "absent" else {"severity_floor": floor}
        return {"meta": {"target": "t", "coverage": coverage, "integrity": {}},
                "summary": {"overall_grade": "B", "risk_level": "MEDIUM", "gate": "PASS",
                            "coverage_certified": True, "evidence_stats": {}, "stats": {},
                            "gate_severities": None},
                "findings": [], "groups": []}

    def _floor(self, level="HIGH", left_out=3, claimed=1):
        return {"level": level, "left_out": left_out, "claimed_at_or_above": claimed}

    def test_the_sentence_names_the_floor_the_count_and_what_was_filed_above_it(self):
        for floor, said in (
                (self._floor("HIGH", 3, 1),
                 "--severity high left out 3 finding(s) published below it (1 filed at or "
                 "above it, lowered by the severity rules)"),
                (self._floor("CRITICAL", 12, 12),
                 "--severity critical left out 12 finding(s) published below it (12 filed at "
                 "or above it, lowered by the severity rules)"),
                (self._floor("MEDIUM", 1, 0),
                 "--severity medium left out 1 finding(s) published below it (none filed at "
                 "or above it)")):
            with self.subTest(floor=floor):
                self.assertEqual(said, render_mod.severity_floor_note(self._report(floor)))

    def test_the_terminal_summary_says_it_on_one_line_of_its_own(self):
        text = render_mod.render_summary(self._report(self._floor()))
        line = ("**Severity floor:** --severity high left out 3 finding(s) published below it "
                "(1 filed at or above it, lowered by the severity rules)")
        lines = text.splitlines()
        self.assertEqual(1, lines.count(line), text)
        # A line of its own, between blank ones, before the groups.
        at = lines.index(line)
        self.assertEqual(("", ""), (lines[at - 1], lines[at + 1]))
        self.assertLess(at, lines.index("## Groups"))

    def test_nothing_is_said_with_no_floor_or_when_it_left_nothing_out(self):
        for floor in ("absent", None, self._floor(left_out=0, claimed=0),
                      self._floor("MEDIUM", 0, 0)):
            with self.subTest(floor=floor):
                report = self._report(floor)
                self.assertIsNone(render_mod.severity_floor_note(report))
                self.assertNotIn("everity floor", render_mod.render_summary(report))

    def test_a_floor_that_cannot_be_read_says_nothing(self):
        """The HTML page renders reports it did not write. A level that is not one of the
        three, or a count that is not a positive whole number, is not repeated."""
        for floor in (self._floor("LOW"), self._floor("high"), self._floor("<b>HIGH</b>"),
                      self._floor(None), self._floor(3), self._floor(left_out=True),
                      self._floor(left_out="3"), self._floor(left_out=-1),
                      self._floor(left_out=3.0), self._floor(left_out=None),
                      {"level": "HIGH"}, {"left_out": 3}, [], "HIGH", 3, True):
            with self.subTest(floor=floor):
                report = self._report(floor)
                self.assertIsNone(render_mod.severity_floor_note(report))
                self.assertNotIn("everity floor", render_mod.render_summary(report))
        for report in (None, [], "report", {"meta": None}, {"meta": {"coverage": []}},
                       {"meta": {"coverage": None}}, {}):
            with self.subTest(report=report):
                self.assertIsNone(render_mod.severity_floor_note(report))

    def test_a_second_count_that_cannot_be_read_is_not_said_and_the_first_still_is(self):
        said = "--severity high left out 3 finding(s) published below it"
        for claimed in (None, True, "1", -1, 4, 1.0, [1]):
            with self.subTest(claimed=claimed):
                self.assertEqual(said, render_mod.severity_floor_note(
                    self._report(self._floor(claimed=claimed))))
        floor = self._floor()
        del floor["claimed_at_or_above"]
        self.assertEqual(said, render_mod.severity_floor_note(self._report(floor)))


class TestUncertifiedCoverageLine(unittest.TestCase):
    """#1644: what the terminal prints when there is no divergence to print."""

    def _summary(self, **summary):
        base = {"overall_grade": "B", "risk_level": "MEDIUM", "gate": "PASS",
                "coverage_certified": False, "evidence_stats": {},
                "stats": {}, "gate_severities": None}
        base.update(summary)
        return {"meta": {"target": "t", "coverage": {}, "integrity": {}},
                "summary": base, "findings": [], "groups": []}

    def test_the_reason_replaces_the_bare_word_incomplete(self):
        text = render_mod.render_summary(self._summary(
            coverage_note="tools manifest unreadable — tool coverage could not "
                          "be computed: tools-manifest.json is unreadable: x"))
        self.assertIn("NOT CERTIFIED", text)
        self.assertIn("tools manifest unreadable", text)
        self.assertNotIn("NOT CERTIFIED — incomplete", text)

    def test_a_note_and_a_divergence_are_both_printed(self):
        """#2013 review M5: the note is a peer of the divergence parts, not a
        fallback -- a delta-scope caveat must not vanish behind a panel gap."""
        rep = self._summary(coverage_note="delta scope inflated by suppressed git drivers")
        rep["meta"]["coverage"]["divergence"] = {
            "panels": {"security": {"executed": 1, "planned": 2}}}
        text = render_mod.render_summary(rep)
        self.assertIn("panels security 1/2", text)
        self.assertIn("delta scope inflated by suppressed git drivers", text)

    def test_with_no_note_and_no_divergence_it_still_says_something(self):
        text = render_mod.render_summary(self._summary(coverage_note=None))
        self.assertIn("NOT CERTIFIED — incomplete", text)


class TestCompareParts(unittest.TestCase):
    def test_read_json_report_merges_meta_parts(self):
        # #run7 ARC-D1A: --compare must merge split-report continuation parts, not
        # silently drop every part2+ finding.
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "r_part2.json"), "w") as fh:
                json.dump({"findings": [{"id": "F2"}],
                           "discarded_claims": [{"id": "D2"}]}, fh)
            main = os.path.join(d, "r.json")
            with open(main, "w") as fh:
                json.dump({"meta": {"parts": ["r_part2.json"]},
                           "summary": {"gate": "PASS"},
                           "findings": [{"id": "F1"}], "discarded_claims": []}, fh)
            rep = render_mod._read_json_report(main)
        self.assertEqual([f["id"] for f in rep["findings"]], ["F1", "F2"])
        self.assertEqual([x["id"] for x in rep["discarded_claims"]], ["D2"])
        self.assertEqual(rep["summary"]["gate"], "PASS")   # main meta/summary kept

    def test_read_json_report_missing_part_fails_loud(self):
        with tempfile.TemporaryDirectory() as d:
            main = os.path.join(d, "r.json")
            with open(main, "w") as fh:
                json.dump({"meta": {"parts": ["missing_part2.json"]},
                           "findings": []}, fh)
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                self.assertIsNone(render_mod._read_json_report(main))  # not a silent partial
            self.assertIn("incomplete", err.getvalue())

    def test_a_report_nested_past_the_stack_is_an_error_not_a_traceback(self):
        # #3741: a 100,000-deep report, part or discarded-claims file raised
        # RecursionError out of this reader: a traceback in the synthesize child, and
        # in compare_runs and matrix_stability, which read reports through it.
        deep = "[" * 100_000 + "]" * 100_000
        for where in ("the report", "a part", "the discarded claims"):
            with self.subTest(where=where), tempfile.TemporaryDirectory() as d:
                main = os.path.join(d, "r.json")
                body = {"meta": {"parts": ["r_part2.json"],
                                 "discarded_claims_file": "r-discarded.json"}, "findings": []}
                with open(main, "w") as fh:
                    fh.write('{"deep": %s}' % deep if where == "the report" else json.dumps(body))
                with open(os.path.join(d, "r_part2.json"), "w") as fh:
                    fh.write('{"findings": %s}' % (deep if where == "a part" else "[]"))
                with open(os.path.join(d, "r-discarded.json"), "w") as fh:
                    fh.write('{"discarded_claims": %s}'
                             % (deep if where == "the discarded claims" else "[]"))
                err = io.StringIO()
                with contextlib.redirect_stderr(err):
                    self.assertIsNone(render_mod._read_json_report(main))
                self.assertIn("ERROR:", err.getvalue())
                self.assertIn("nested", err.getvalue())

    def test_read_json_report_recovers_discarded_sibling_without_parts(self):
        # #run9 ARC-D1A: discarded_claims can spill to a <stem>-discarded.json
        # sibling INDEPENDENTLY of meta.parts, so --compare must follow that pointer
        # even when there are no parts -- else it drops every rejected claim.
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "r-discarded.json"), "w") as fh:
                json.dump({"discarded_claims": [{"id": "D1"}, {"id": "D2"}]}, fh)
            main = os.path.join(d, "r.json")
            with open(main, "w") as fh:
                json.dump({"meta": {"discarded_claims_file": "r-discarded.json"},
                           "summary": {"gate": "PASS"},
                           "findings": [{"id": "F1"}], "discarded_claims": []}, fh)
            rep = render_mod._read_json_report(main)
        self.assertEqual([f["id"] for f in rep["findings"]], ["F1"])
        self.assertEqual([x["id"] for x in rep["discarded_claims"]], ["D1", "D2"])

    def test_read_json_report_missing_discarded_sibling_fails_loud(self):
        with tempfile.TemporaryDirectory() as d:
            main = os.path.join(d, "r.json")
            with open(main, "w") as fh:
                json.dump({"meta": {"discarded_claims_file": "gone.json"},
                           "findings": []}, fh)
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                self.assertIsNone(render_mod._read_json_report(main))   # not a silent partial
            self.assertIn("incomplete", err.getvalue())

class TestHealthScoreTextRendering(unittest.TestCase):
    """#3672: the headline states the health score where it stated the letter."""
    HEALTH = {"health": {"score": 63.2}}

    def test_a_score_renders_bare(self):
        summary = dict(self.HEALTH, overall_grade="B")
        self.assertFalse(render_mod.held_back(summary))
        self.assertEqual(render_mod.health_score_text(summary, False), "63.2 / 100")

    def test_a_held_back_result_renders_provisional(self):
        summary = dict(self.HEALTH, overall_grade=None, provisional_grade="C")
        self.assertTrue(render_mod.held_back(summary))
        self.assertEqual(render_mod.health_score_text(summary, True),
                         "63.2 / 100 (provisional)")

    def test_no_score_at_all_renders_n_a_not_the_word_none(self):
        # The old two-way format produced "None (provisional)" here, which reads
        # as a result rather than as the absence of one.
        for summary in ({"overall_grade": None, "provisional_grade": None},
                        {"health": {"score": None}}, {"health": "63.2"}):
            text = render_mod.health_score_text(summary, False)
            self.assertNotIn("None", text)
            self.assertEqual("n/a", text)
            # Held back with no score still says so (seat review of #3796).
            self.assertEqual("n/a (provisional)", render_mod.health_score_text(summary, True))

class TestAReportMadeByADeltaReviewStillRenders(unittest.TestCase):
    """#3736: delta review was withdrawn in 5.4 and its code removed in 5.5. A report
    one of those runs wrote can still be opened, compared and re-rendered. Nothing of
    the delta is drawn; one fixed line says what kind of report it is, so a gate that
    judged a diff does not pass for a whole-repository result."""

    NOTE = render_mod.DELTA_REVIEW_NOTE
    MARK = "<script>x</script>\x1b[2J"

    def _report(self, summary_delta="absent", coverage_delta="absent", finding_delta=True):
        """A report in the 5.4 shape. `"absent"` leaves the key out, as 5.5 writes it."""
        report = {
            "meta": {"target": "t", "coverage": {}},
            "summary": {"overall_grade": "B", "risk_level": "MEDIUM", "gate": "PASS",
                        "stats": {}, "evidence_stats": {}},
            "groups": [],
            "findings": [{"id": "COD-001", "title": "a finding", "severity": "MEDIUM",
                          "confidence": "POSSIBLE", "panel": "code", "category": "structure",
                          "location": {"file": "a.py", "line_start": 3},
                          "evidence": {"status": "advisor_confirmed"}}],
        }
        if summary_delta != "absent":
            report["summary"]["delta"] = summary_delta
        if coverage_delta != "absent":
            report["meta"]["coverage"]["delta"] = coverage_delta
            report["meta"]["coverage"]["delta_artifact"] = {"path": self.MARK,
                                                            "payload_malformed": self.MARK}
        if finding_delta:
            report["findings"][0]["delta"] = {"on_diff": False, "hunk": self.MARK}
        return report

    COUNTS = {"on_diff": {"high": 1}, "pre_existing": {"critical": 2, "high": 5}}
    BLOCK = {"base": MARK, "base_source": "explicit", "files_changed": 3, "hunks_files": 3,
             "hunks_ranges": 7, "on_diff_total": 1, "pre_existing_total": 7}

    def _delta_reports(self):
        return {"both": self._report(self.COUNTS, self.BLOCK),
                "the summary's counts only": self._report(self.COUNTS, None),
                "the coverage block only": self._report(None, self.BLOCK)}

    def test_the_terminal_summary_says_it_in_one_fixed_line(self):
        for label, report in self._delta_reports().items():
            with self.subTest(report=label):
                lines = render_mod.render_summary(report).splitlines()
                self.assertEqual(["**Delta review:** " + self.NOTE],
                                 [line for line in lines if "elta review" in line])
                self.assertLess(lines.index("**Delta review:** " + self.NOTE),
                                lines.index("## Groups"))

    def test_the_html_page_says_it_in_one_fixed_line(self):
        import html
        import scripts.html_report as html_report
        for label, report in self._delta_reports().items():
            with self.subTest(report=label):
                page = html_report.render(report)
                line = "<div class='not-certified' role='note'>Delta review: %s</div>" % (
                    html.escape(self.NOTE))
                self.assertEqual(1, page.count(line))
                self.assertLess(page.index(line), page.index("a finding"))

    def test_each_side_of_a_comparison_says_it_for_itself(self):
        import html
        import scripts.html_report as html_report
        old, new = self._delta_reports()["both"], self._report()
        line = "Delta review: %s" % html.escape(self.NOTE)
        for left, right, expected in ((old, old, 2), (new, old, 1), (old, new, 1), (new, new, 0)):
            self.assertEqual(expected, html_report.render(left, compare_report=right).count(line))

    def test_nothing_else_of_the_delta_is_drawn_and_nothing_from_the_report_is_copied(self):
        import scripts.html_report as html_report
        for label, report in self._delta_reports().items():
            with self.subTest(report=label):
                for text in (render_mod.render_summary(report), html_report.render(report)):
                    for gone in ("On-diff", "Pre-existing", "pre-existing", "files you touched",
                                 "hunk", "<script>x</script>", "\x1b"):
                        self.assertNotIn(gone, text)

    def test_the_note_is_fixed_text(self):
        self.assertEqual(self.NOTE, render_mod.DELTA_REVIEW_NOTE)
        for needle in ("delta review", "withdrawn in 5.4", "removed in 5.5", "changed lines",
                       "not a whole-repository result"):
            self.assertIn(needle, self.NOTE)
        self.assertNotIn("%", self.NOTE)
        self.assertEqual(self.NOTE, tool_base.inert_text(self.NOTE))

    def test_a_whole_repository_report_has_no_such_line(self):
        """From 5.5 (the keys are absent) and from before (both keys null)."""
        import scripts.html_report as html_report
        for label, report in (("5.5", self._report(finding_delta=False)),
                              ("5.4, whole repository", self._report(None, None, False)),
                              ("empty objects", self._report({}, {}, False))):
            with self.subTest(report=label):
                self.assertFalse(render_mod.was_delta_review(report))
                self.assertNotIn("elta review", render_mod.render_summary(report))
                self.assertNotIn("Delta review", html_report.render(report))

    def test_the_line_is_all_that_a_delta_report_adds_to_either_surface(self):
        """Byte for byte: a page, a compare page and a summary of a delta report are those
        of the same report without its delta fields, plus the one line. So a report that
        is not one gets nothing, not even an empty line (the #3736 comparison of every
        report on main and on the branch found one, on every page)."""
        import html
        import scripts.html_report as html_report
        plain = self._report(finding_delta=False)
        line = "<div class='not-certified' role='note'>Delta review: %s</div>" % html.escape(self.NOTE)
        for label, report in self._delta_reports().items():
            with self.subTest(report=label):
                page = html_report.render(report)
                self.assertEqual(html_report.render(plain), page.replace(line + "\n", "", 1))
                both = html_report.render(report, compare_report=report)
                self.assertEqual(2, both.count(line))         # one in each panel
                self.assertEqual(html_report.render(plain, compare_report=plain),
                                 both.replace("\n" + line, ""))
                self.assertEqual(
                    render_mod.render_summary(plain),
                    render_mod.render_summary(report).replace(
                        "**Delta review:** " + self.NOTE + "\n", "", 1))

    def test_what_is_not_a_report_is_not_a_delta_report(self):
        for value in (None, [], "report", {"meta": None, "summary": None},
                      {"meta": {"coverage": [1]}, "summary": "x"},
                      {"meta": {"coverage": {"delta": None}}, "summary": {"delta": None}}):
            self.assertFalse(render_mod.was_delta_review(value), value)
        self.assertTrue(render_mod.was_delta_review({"summary": {"delta": {"on_diff": {}}}}))
        self.assertTrue(render_mod.was_delta_review({"meta": {"coverage": {"delta": {"base": "x"}}}}))


class TestHostCapabilitiesSurface(unittest.TestCase):
    """F3b Task 5, spec 5.1 surface 3: a person reading the report body must
    meet the host-capability limitation without opening JSON. Rendered
    through host_disclosure so this surface speaks with the same voice as
    the other three (driver stderr, meta.host_capabilities, X0X)."""

    def _report_with_posture(self, host_capabilities):
        meta = {"target": "t"}
        # Distinguish "key omitted entirely" from "key present but None" --
        # both are shapes render_summary must survive, and a bare
        # `meta["host_capabilities"] = host_capabilities` would collapse the
        # omitted case into an explicit None every time this helper is called
        # with None.
        if host_capabilities is not _OMIT:
            meta["host_capabilities"] = host_capabilities
        return {
            "meta": meta,
            "summary": {"overall_grade": "B", "risk_level": "MEDIUM", "gate": "PASS",
                       "stats": {}, "evidence_stats": {}},
            "groups": [],
            "findings": [],
        }

    def test_the_body_names_the_unproven_capabilities(self):
        # Genuinely mixed (plan Global Constraints): all five capabilities
        # named explicitly, spread across proven/refuted/unknown on
        # DIFFERENT capabilities, so this cannot pass by hard-coding one.
        md = render_mod.render_summary(self._report_with_posture({
            "host": "claude",
            "capabilities": {
                hosts.TOOL_POLICY_ENFORCED: {
                    "state": hosts.REFUTED, "by": "shadow-shell-scan",
                    "detail": "ships panopticon-scout.md"},
                hosts.ARTIFACT_WRITE_GUARD: {
                    "state": hosts.PROVEN, "by": "write-guard-armed",
                    "detail": "round-trip denied"},
                hosts.USAGE_LEDGER: {
                    "state": hosts.UNKNOWN, "by": None,
                    "detail": "no transcript directory"},
                hosts.READ_SCOPE_CONFINED: {
                    "state": hosts.UNKNOWN, "by": None,
                    "detail": "claude proves this since plan 5; other hosts do not claim it"},
                hosts.MODEL_BINDING: {
                    "state": hosts.UNKNOWN, "by": None,
                    "detail": "model=None until F4 binds them"},
            },
        }))
        self.assertIn("**Host capabilities:**", md)
        self.assertIn(hosts.TOOL_POLICY_ENFORCED, md)
        # "shadow-shell-scan" (the `by` probe id) only appears in the
        # per-capability GAP line, never in the headline -- this is what
        # discriminates "headline rendered, gap lines dropped" (M2) from a
        # correct render.
        self.assertIn("shadow-shell-scan", md)
        self.assertIn(hosts.USAGE_LEDGER, md)
        # the proven one is not listed as a gap
        gap_block = md.split("**Host capabilities:**")[1].split("\n\n")[0]
        self.assertNotIn(hosts.ARTIFACT_WRITE_GUARD, gap_block)

    def test_an_all_proven_report_states_it_rather_than_staying_silent(self):
        # The synthetic fixture pins the shape; claude proves read_scope_confined
        # since plan 5, other hosts do not claim it, and hosts.posture()'s
        # claim-mask forces an unclaimed capability to unknown no matter what
        # the evidence says. Patch in a synthetic host that claims all five,
        # same pattern as test_host_disclosure.py
        # / test_host_evidence_wiring.py, so this fixture genuinely reaches
        # zero gaps under the real posture().
        all_claims = hosts.HostSpec(name="proves-everything",
                                    claims=frozenset(hosts.CAPABILITIES))
        assert host_disclosure.hosts is hosts, (
            "host_disclosure's hosts import has drifted from the canonical "
            "scripts.hosts module -- patching hosts.HOSTS below would be a "
            "silent no-op")
        with mock.patch.dict(hosts.HOSTS, {"proves-everything": all_claims}):
            md = render_mod.render_summary(self._report_with_posture({
                "host": "proves-everything",
                "capabilities": {c: {"state": hosts.PROVEN, "by": "p", "detail": "d"}
                                 for c in hosts.CAPABILITIES},
            }))
        self.assertIn("**Host capabilities:**", md)
        # The literal constant, not the bare word "PROVEN": "NOT PROVEN"
        # contains "PROVEN" as a substring, so a report that is actually 1 of
        # 5 NOT PROVEN would satisfy assertIn("PROVEN", md) too and prove
        # nothing. The full ALL_PROVEN sentence is unique to the zero-gap
        # branch; assertNotIn("NOT PROVEN") closes the substring escape hatch
        # from the other side.
        self.assertIn(host_disclosure.ALL_PROVEN, md)
        self.assertNotIn("NOT PROVEN", md)

    def test_a_report_with_no_posture_says_nobody_looked(self):
        md = render_mod.render_summary(self._report_with_posture(None))
        self.assertIn(host_disclosure.NO_EVIDENCE, md)

    def test_an_omitted_host_capabilities_key_also_says_nobody_looked(self):
        # meta.host_capabilities being ABSENT (a report.json older than this
        # feature, or any hand-built summary) is a distinct shape from an
        # explicit None -- `.get("host_capabilities")` must survive both, not
        # just the one the brief spelled out.
        md = render_mod.render_summary(self._report_with_posture(_OMIT))
        self.assertIn(host_disclosure.NO_EVIDENCE, md)

    def test_a_malformed_host_capabilities_does_not_crash(self):
        # meta.host_capabilities is a FILE ON DISK's parsed JSON, reachable
        # from --compare on a foreign report -- it can be any JSON shape, not
        # only the dict report.py's own assemble() always produces. Must
        # render "nobody looked", never raise mid-render.
        for bad in ([1, 2, 3], "garbage", 5):
            with self.subTest(bad=bad):
                md = render_mod.render_summary(self._report_with_posture(bad))
                self.assertIn(host_disclosure.NO_EVIDENCE, md)


class TestReportSecretRedaction(unittest.TestCase):
    """#run7 SEC-B2C: secrets a reviewer quoted-but-didn't-redact must be masked
    before the report reaches any shareable artifact (report.json/html/x0x)."""

    def test_redacts_findings_and_discarded_claims(self):
        secret = "ghp_" + "Z" * 36
        report = {
            "findings": [{"id": "F1", "severity": "HIGH", "line_start": 3,
                          "description": "leaked %s here" % secret,
                          "references": ["see %s" % secret]}],
            "discarded_claims": [{"id": "D1", "reason": "quoted %s" % secret}],
        }
        render_mod.redact_report_secrets(report)
        blob = json.dumps(report)
        self.assertNotIn(secret, blob)
        self.assertIn("[REDACTED_TOKEN]", report["findings"][0]["description"])
        self.assertIn("[REDACTED_TOKEN]", report["findings"][0]["references"][0])
        self.assertIn("[REDACTED_TOKEN]", report["discarded_claims"][0]["reason"])
        # structured scalars survive
        self.assertEqual(report["findings"][0]["severity"], "HIGH")
        self.assertEqual(report["findings"][0]["line_start"], 3)

    def test_no_findings_or_discarded_is_safe(self):
        r = {"findings": []}
        render_mod.redact_report_secrets(r)
        self.assertEqual(r["findings"], [])

    def test_redacts_every_section_not_just_findings(self):
        """#1634: the backstop walks the WHOLE report. Two keys was a list a
        producer had to be remembered for -- summary.top_issues and
        groups[].key_findings were derived from finding titles and never
        revisited, and meta/cross_panel/delta were never covered at all."""
        secret = "ghp_" + "Z" * 36
        report = {
            "meta": {"coverage": {"adapters": {
                "gitleaks": {"status": "ok", "reason": "found %s" % secret}}}},
            "summary": {"top_issues": ["leak %s" % secret], "gate": "FAIL"},
            "groups": [{"name": "app", "key_findings": ["leak %s" % secret]}],
            "findings": [],
            "cross_panel": {"integration_findings": [
                {"severity": "HIGH", "note": "quoted %s" % secret}]},
            "delta": {"note": "on-diff %s" % secret},
        }
        render_mod.redact_report_secrets(report)
        self.assertNotIn(secret, json.dumps(report))
        self.assertEqual(report["summary"]["top_issues"],
                         ["leak [REDACTED_TOKEN]"])
        self.assertEqual(report["groups"][0]["key_findings"],
                         ["leak [REDACTED_TOKEN]"])
        self.assertIn("[REDACTED_TOKEN]",
                      report["meta"]["coverage"]["adapters"]["gitleaks"]["reason"])
        self.assertIn("[REDACTED_TOKEN]",
                      report["cross_panel"]["integration_findings"][0]["note"])
        self.assertIn("[REDACTED_TOKEN]", report["delta"]["note"])
        self.assertEqual(report["summary"]["gate"], "FAIL")

    def test_structured_sections_survive_the_walk(self):
        """The patterns mask well-formed secrets only, so walking meta changes
        nothing that is not one -- host_capabilities (copied verbatim off the
        probe artifact), integrity hashes and file paths come back identical."""
        report = {
            "schema_version": 1,
            "meta": {
                "target": "src", "timestamp": "2026-09-15T00:00:00Z",
                "integrity": {"out_file_hashes": {"findings-app-SEC.json":
                                                  "sha256:" + "a" * 64}},
                "host_capabilities": {
                    "host": "claude", "schema_version": 1,
                    "probed_at": "2026-09-15T00:00:00Z",
                    "capabilities": {"tool_policy_enforced": {
                        "state": "proven", "by": "probe:settings",
                        "detail": "deny rule at ~/.claude/settings.json",
                        "guid": "3f2504e0-4f89-11d3-9a0c-0305e82c3301"}}},
            },
            "groups": [{"name": "app", "files": ["app/x.py"]}],
            "findings": [],
        }
        before = copy.deepcopy(report)
        render_mod.redact_report_secrets(report)
        self.assertEqual(report, before)

    def test_mutates_in_place_and_keeps_key_order(self):
        """Callers read the SAME dict afterwards (write_report, the X0X and
        HTML producers, render_summary), and write_report dumps insertion
        order -- key order is part of the artifact."""
        report = {"schema_version": 1, "meta": {"target": "src"},
                  "summary": {"gate": "PASS"}, "groups": [], "findings": [],
                  "cross_panel": {}, "discarded_claims": []}
        original = report
        returned = render_mod.redact_report_secrets(report)
        self.assertIs(returned, original)
        self.assertEqual(list(report), ["schema_version", "meta", "summary",
                                        "groups", "findings", "cross_panel",
                                        "discarded_claims"])

class TestWriteReportDiscardedSplit(unittest.TestCase):
    """#15: a large discarded_claims set (unbounded in the REJECTED count, which
    grows when verification works well) must not floor chunk_limit into one finding
    per part (417 files on run-6). It's written to a sibling artifact instead."""

    def _report(self, n_findings, n_discarded):
        return {
            "meta": {"coverage": {}},
            "findings": [{"id": "F%d" % i, "severity": "LOW", "desc": "d" * 250}
                         for i in range(n_findings)],
            "discarded_claims": [{"id": "D%d" % i, "reason": "x" * 400}
                                 for i in range(n_discarded)],
        }

    def test_large_discarded_split_to_sibling_bounded_parts(self):
        with tempfile.TemporaryDirectory() as d:
            out = os.path.join(d, "report.json")
            report = self._report(n_findings=60, n_discarded=200)   # ~80KB discarded
            with contextlib.redirect_stderr(io.StringIO()):
                written = render_mod.write_report(report, out, max_bytes=8000)
            disc = os.path.join(d, "report-discarded.json")
            self.assertIn(disc, written)
            self.assertTrue(os.path.isfile(disc))
            with open(out, encoding="utf-8") as fh:
                main = json.load(fh)
            self.assertEqual(main.get("discarded_claims"), [])
            self.assertEqual(main["meta"]["discarded_claims_count"], 200)
            self.assertEqual(main["meta"]["discarded_claims_file"], "report-discarded.json")
            with open(disc, encoding="utf-8") as fh:
                self.assertEqual(len(json.load(fh)["discarded_claims"]), 200)
            parts = [p for p in written if "_part" in p]
            self.assertGreater(len(parts), 0)     # findings still needed splitting
            self.assertLess(len(parts), 30)       # bounded — old bug: ~60 parts

    def test_chunk_sizing_serializes_each_finding_once(self):
        report = self._report(n_findings=80, n_discarded=0)
        direct = {id(finding): 0 for finding in report["findings"]}
        real_dumps = json.dumps
        work = 0

        sample = report["findings"][:3]
        wrapper_bytes = len(b'{\n  "findings": [\n\n  ]\n}')
        item_bytes = [
            len(real_dumps(finding, indent=2).encode("utf-8"))
            + 4 * (real_dumps(finding, indent=2).count("\n") + 1)
            for finding in sample
        ]
        modelled = wrapper_bytes + sum(item_bytes) + 2 * (len(sample) - 1)
        actual = len(real_dumps({"findings": sample}, indent=2).encode("utf-8"))
        self.assertEqual(modelled, actual)

        def tracked(value, *args, **kwargs):
            nonlocal work
            if id(value) in direct:
                direct[id(value)] += 1
                work += 1
            elif isinstance(value, dict) and isinstance(value.get("findings"), list):
                work += len(value["findings"])
            return real_dumps(value, *args, **kwargs)

        with tempfile.TemporaryDirectory() as directory:
            out = os.path.join(directory, "report.json")
            with mock.patch.object(render_mod.json, "dumps", side_effect=tracked):
                render_mod.write_report(report, out, max_bytes=8000)
        self.assertEqual(set(direct.values()), {1})
        self.assertLessEqual(work, 4 * len(report["findings"]))

    def test_sibling_replace_failure_leaves_no_dangling_main_report(self):
        # #run7 COD-F1A: the small-report branch used to commit the MAIN report
        # (with meta.discarded_claims_file set) before the sibling, so a failed
        # sibling write left the main report pointing at a file that never
        # existed. Committing the pointed-to sibling first means a sibling
        # failure aborts before the main is written -- no dangling pointer.
        real_replace = os.replace

        def flaky(src, dst):
            if "discarded" in os.path.basename(dst):
                raise OSError("boom writing sibling")
            return real_replace(src, dst)

        with tempfile.TemporaryDirectory() as d:
            out = os.path.join(d, "report.json")
            # 1 finding but a big discarded set -> sibling split + small branch.
            report = self._report(n_findings=1, n_discarded=200)
            with mock.patch("os.replace", side_effect=flaky):
                with self.assertRaises(OSError):
                    render_mod.write_report(report, out, max_bytes=2000)
            self.assertFalse(os.path.exists(out))            # main never committed
            self.assertFalse(os.path.exists(
                os.path.join(d, "report-discarded.json")))    # sibling not left
            self.assertEqual(os.listdir(d), [])               # no stray temps

    def test_base_over_max_is_loud_not_silent(self):
        with tempfile.TemporaryDirectory() as d:
            out = os.path.join(d, "report.json")
            report = {"meta": {"bloat": "y" * 20000},
                      "findings": [{"id": "F%d" % i, "desc": "d" * 250} for i in range(5)]}
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                render_mod.write_report(report, out, max_bytes=8000)
            self.assertIn("report base is", err.getvalue())   # loud, not silent floor

    def test_failed_staging_cleans_partial_files_and_preserves_the_previous_report(self):
        # #2093 routes every temp leaf through the exclusive staging opener.
        real_open = render_mod.safe_write.open_staging_nofollow
        for findings, discarded, limit, failed_at in ((1, 0, 8000, 1),
                                                      (1, 30, 2000, 2),
                                                      (12, 10, 2000, 2)):
            for failure in ("write", "close"):
                with self.subTest(findings=findings, failure=failure):
                    with tempfile.TemporaryDirectory() as directory:
                        out = os.path.join(directory, "report.json")
                        with open(out, "w", encoding="utf-8") as stream:
                            stream.write("previous report")
                        opened = []

                        @contextlib.contextmanager
                        def failing_open(path):
                            opened.append(path)
                            with real_open(path) as stream:
                                if len(opened) != failed_at:
                                    yield stream
                                    return
                                if failure == "write":
                                    def partial_write(text):
                                        stream.write(text[:1])
                                        raise OSError("staging write failed")
                                    yield mock.Mock(write=partial_write)
                                else:
                                    yield stream
                                    raise OSError("staging close failed")

                        with mock.patch.object(render_mod.safe_write, "open_staging_nofollow",
                                               side_effect=failing_open):
                            with self.assertRaisesRegex(OSError, "staging .* failed"):
                                render_mod.write_report(self._report(findings, discarded),
                                                        out, max_bytes=limit)
                        self.assertEqual(len(opened), failed_at)
                        with open(out, encoding="utf-8") as stream:
                            self.assertEqual(stream.read(), "previous report")
                        self.assertEqual(os.listdir(directory), ["report.json"])


class TestSuppressedToolFindingsAreRendered(unittest.TestCase):
    """#1578: what the vendored-path exclusion dropped is named in the markdown
    summary, not only in the JSON.

    An operator reading the summary had no way to tell a bundled jQuery from a
    payload parked under `app/vendor/` -- the only signal was an aggregate
    stderr line from a process that had already exited.
    """

    def _report(self, suppressed):
        return {"meta": {"target": "src", "coverage": {"tools_suppressed": suppressed}},
                "summary": {"grade": "B", "risk_level": "MEDIUM", "gate": "PASS",
                            "stats": {}, "evidence_stats": {"unverified": 1},
                            "coverage_certified": True},
                "groups": [], "findings": []}

    def test_the_segments_and_counts_are_named(self):
        out = render_mod.render_summary(self._report({"vendor": 592, "node_modules": 3}))
        self.assertIn("vendor: 592", out)
        self.assertIn("node_modules: 3", out)

    def test_run_artifact_reasons_have_truthful_rendered_wording(self):
        out = render_mod.render_summary(self._report(
            {"run-artifact": 8, "generated-bytecode": 2}))
        self.assertIn(
            "**Tool findings suppressed:** generated-bytecode: 2, "
            "run-artifact: 8 — withheld from the report body by controlled "
            "source-scope rules; `run-artifact` and `generated-bytecode` are "
            "disclosed in both modes and gated in neither",
            out,
        )
        line = next(line for line in out.splitlines()
                    if line.startswith("**Tool findings suppressed:**"))
        self.assertNotIn("DIRECTORY NAME", line)
        self.assertNotIn("redteam` gates the CRITICAL and secret-class ones", line)

    def test_a_run_that_suppressed_nothing_says_nothing(self):
        self.assertNotIn("suppressed", render_mod.render_summary(self._report({})))

    def test_a_malformed_block_renders_no_line_rather_than_a_traceback(self):
        for bad in ("nope", 7, ["vendor"], None):
            with self.subTest(value=repr(bad)):
                self.assertNotIn(
                    "suppressed", render_mod.render_summary(self._report(bad)))


class TestToolCleanupFailuresAreRendered(unittest.TestCase):
    def _report(self, failures=_OMIT):
        coverage = {}
        if failures is not _OMIT:
            coverage["tools_cleanup_failures"] = failures
        return {"meta": {"target": "src", "coverage": coverage},
                "summary": {"overall_grade": "B", "risk_level": "MEDIUM",
                            "gate": "PASS", "stats": {}, "evidence_stats": {},
                            "coverage_certified": True},
                "groups": [], "findings": []}

    def test_the_tool_kind_and_redacted_detail_are_named(self):
        out = render_mod.render_summary(self._report({"semgrep": {
            "kind": "kill_failed",
            "detail": "docker kill exited 125 — [REDACTED_KEY]",
        }}))
        self.assertIn("**Tool container cleanup incomplete:**", out)
        self.assertIn("semgrep", out)
        self.assertIn("kill_failed", out)
        self.assertIn("[REDACTED_KEY]", out)

    def test_absent_empty_and_malformed_blocks_make_no_claim(self):
        for failures in (_OMIT, {}, None, "bad", {"semgrep": "bad"}):
            with self.subTest(failures=failures):
                self.assertNotIn(
                    "Tool container cleanup incomplete",
                    render_mod.render_summary(self._report(failures)))

    def test_target_writable_text_cannot_forge_a_second_summary_line(self):
        failures = {
            "tool-%d" % n: {
                "kind": "kind\n**Grade:** A",
                "detail": "detail\x1b[2J\n## forged",
            }
            for n in range(8)
        }
        out = render_mod.render_summary(self._report(failures))
        lines = [line for line in out.splitlines()
                 if "Tool container cleanup incomplete" in line]
        self.assertEqual(len(lines), 1, out)
        self.assertNotIn("\x1b", lines[0])
        self.assertIn("and 3 more", lines[0])
        self.assertNotIn("\n## forged", out)


class TestLanguageDetectionSkipsAreRendered(unittest.TestCase):
    def _report(self, value=_OMIT):
        coverage = {}
        if value is not _OMIT:
            coverage["language_detection_skips"] = value
        return {"meta": {"target": "src", "coverage": coverage},
                "summary": {"overall_grade": "B", "risk_level": "MEDIUM",
                            "gate": "PASS", "stats": {}, "evidence_stats": {},
                            "coverage_certified": True},
                "groups": [], "findings": []}

    def test_one_coverage_line_names_the_language_tool_and_fixed_reason(self):
        out = render_mod.render_summary(self._report([{
            "language": "python", "tool": "bandit",
            "reason": "present only under pruned directories",
        }]))
        lines = [line for line in out.splitlines()
                 if "Language-keyed scanners not selected" in line]
        self.assertEqual(lines, [
            "**Language-keyed scanners not selected:** python → bandit "
            "(present only under pruned directories)"])

    def test_absent_empty_and_malformed_values_render_no_line(self):
        for value in (_OMIT, [], None, "bad", [{"language": "python"}]):
            with self.subTest(value=value):
                self.assertNotIn("Language-keyed scanners not selected",
                                 render_mod.render_summary(self._report(value)))


class TestExcludedToolFindingsAreRendered(unittest.TestCase):
    def _report(self, excluded=_OMIT):
        coverage = {"tools_suppressed": {"vendor": 2}}
        if excluded is not _OMIT:
            coverage["tools_excluded"] = excluded
        return {"meta": {"target": "src", "coverage": coverage},
                "summary": {"overall_grade": "B", "risk_level": "MEDIUM",
                            "gate": "PASS", "stats": {}, "evidence_stats": {},
                            "coverage_certified": True},
                "groups": [], "findings": []}

    def test_count_and_every_glob_appear_beside_suppression(self):
        out = render_mod.render_summary(self._report(
            {"count": 3, "globs": ["vendor/**", "tests/fixtures/**"]}))
        self.assertIn("**Tool findings excluded by policy:** 3", out)
        self.assertIn("`\"vendor/**\"`", out)
        self.assertIn("`\"tests/fixtures/**\"`", out)
        self.assertIn("**Tool findings suppressed:** vendor: 2", out)
        # Fix round 1 (run-14 SEC-1915770944): a policy that pruned something says
        # what it pruned -- the same globs took those paths out of every review
        # cell, not just off the tool axis.
        self.assertIn("a committed `exclude_paths:` prunes review CELLS too", out)
        # #1757: ... every domain but SEC. The clause used to end "not just this
        # axis", which read as "SEC included" and is now false.
        self.assertIn("every domain but SEC", out)

    def test_the_venv_tally_rows_say_what_they_rest_on(self):
        # #1839: this line is about findings dropped on a directory NAME, and
        # three of the rows it now carries are not that -- `pyvenv.cfg:<dir>`
        # counts findings dropped on a `pyvenv.cfg` the target WROTE, and the two
        # CLASS keys count virtualenv DIRECTORIES the scan never entered (review
        # round 1 I4 added the name-only half of that). Surfacing them here
        # without saying so would trade a silence for a misstatement.
        for key, shown in ((render_mod.MARKER_VENV_SEGMENT,
                            "virtualenv-by-marker: 1"),
                           (render_mod.NAME_VENV_SEGMENT,
                            "virtualenv-by-name: 1"),
                           (render_mod.MARKER_VENV_PREFIX + "app/venv",
                            "pyvenv.cfg:'app/venv': 1")):
            with self.subTest(key=key):
                report = self._report()
                report["meta"]["coverage"]["tools_suppressed"] = {
                    "vendor": 2, key: 1}
                out = render_mod.render_summary(report)
                self.assertIn(shown, out)
                self.assertIn("NAME A CLASS", out)
                self.assertIn("DIRECTORIES the SCAN was told to skip", out)
        # And not a word of it on a run with no such row.
        self.assertNotIn("NAME A CLASS", render_mod.render_summary(self._report()))

    def test_a_target_authored_tally_key_is_escaped_and_capped(self):
        # Review round 1 I3: the `<dir>` half of a `pyvenv.cfg:<dir>` key is a
        # path out of the reviewed tree. A newline in it forged a second line
        # that read like this one, and there is a row per virtualenv, so a
        # monorepo mints dozens -- the JSON keeps them all, this line does not.
        rows = {"pyvenv.cfg:v%02d" % i: 1 for i in range(15)}
        rows["pyvenv.cfg:hostile\x1b[2J\n**Tool findings suppressed:** none"] = 3
        report = self._report()
        report["meta"]["coverage"]["tools_suppressed"] = rows
        out = render_mod.render_summary(report)
        lines = [ln for ln in out.splitlines()
                 if "**Tool findings suppressed:**" in ln]
        self.assertEqual(len(lines), 1, out)
        self.assertNotIn("\x1b", out)
        self.assertIn("pyvenv.cfg:'hostile\\x1b[2J\\n", lines[0])
        self.assertIn("and 6 more (see meta.coverage.tools_suppressed)", lines[0])

    def test_measured_zero_with_or_without_policy_is_explicit(self):
        for globs in (["vendor/**"], []):
            with self.subTest(globs=globs):
                out = render_mod.render_summary(self._report(
                    {"count": 0, "globs": globs}))
                self.assertIn("**Tool findings excluded by policy:** 0", out)
                self.assertEqual('`"vendor/**"`' in out, bool(globs))
                # ...but the review-cell clause is a disclosure about THIS run, so
                # it appears only where a policy exists. Appended to `globs: none`
                # it advertises a prune that did not happen, which is the same
                # defect as reading an absent field as "nothing was excluded".
                self.assertEqual("prunes review CELLS" in out, bool(globs))

    def test_legacy_missing_and_malformed_optional_block_do_not_claim_zero(self):
        for excluded in (_OMIT, None, "bad", {"count": "many", "globs": []},
                         {"count": 1, "globs": "bad"}):
            with self.subTest(excluded=excluded):
                out = render_mod.render_summary(self._report(excluded))
                self.assertNotIn("Tool findings excluded by policy", out)
                self.assertIn("**Tool findings suppressed:** vendor: 2", out)

    def test_hostile_glob_cannot_inject_a_markdown_heading(self):
        glob = '<script>" & `x`\n## Forged section'
        out = render_mod.render_summary(self._report(
            {"count": 1, "globs": [glob]}))
        self.assertIn("**Tool findings excluded by policy:** 1", out)
        self.assertIn(r'\n## Forged section', out)
        self.assertNotIn("\n## Forged section", out)
        self.assertIn('<script>', out)
        self.assertIn('" &', out)


class TestSecCarveOutLineIsRendered(unittest.TestCase):
    """#1757 (AGT-1355709320): the one line that says a target's own
    `exclude_paths:` did not hide code-shaped files from SEC.

    Owner ruling 2026-09-25: such an exclusion is DISCLOSED in the report's
    coverage section rather than silently applied, so the summary has to carry
    it. Absent when the key is -- a run with no committed pruning policy
    publishes no key, so zero behaviour change stays zero output change.
    """

    def _report(self, carve=_OMIT):
        coverage = {"tools_excluded": {"count": 0, "globs": ["vendor/**"]}}
        if carve is not _OMIT:
            coverage["exclude_paths_sec_carve_out"] = carve
        return {"meta": {"target": "src", "coverage": coverage},
                "summary": {"overall_grade": "B", "risk_level": "MEDIUM",
                            "gate": "PASS", "stats": {}, "evidence_stats": {},
                            "coverage_certified": True},
                "groups": [], "findings": []}

    def test_the_count_and_the_kept_files_are_named(self):
        out = render_mod.render_summary(self._report(
            {"globs": ["vendor/**"], "count": 2,
             "files": ["vendor/requirements.txt", "vendor/k8s/app.yaml"]}))
        self.assertIn("2 file(s) kept for SEC review only", out)
        self.assertIn("vendor/requirements.txt", out)
        self.assertIn("vendor/k8s/app.yaml", out)

    def test_a_measured_zero_is_still_published(self):
        out = render_mod.render_summary(
            self._report({"globs": ["vendor/**"], "count": 0, "files": []}))
        self.assertIn("0 file(s) kept for SEC review only", out)

    def test_a_cut_list_says_it_was_cut(self):
        # Review round 1 item 4: one LINE holds 20 names, and the tail is SAID --
        # the convention discovery's own leftover line uses. A silently cut list
        # reads as the whole carve-out, which is the one thing this line exists
        # to prevent.
        files = ["vendor/f%02d.yaml" % i for i in range(26)]
        out = render_mod.render_summary(self._report(
            {"globs": ["vendor/**"], "count": 26, "files": files}))
        self.assertIn("26 file(s) kept for SEC review only", out)
        self.assertIn("(+6 more)", out)
        self.assertIn("vendor/f19.yaml", out)
        self.assertNotIn("vendor/f20.yaml", out)

    def test_exactly_twenty_files_need_no_tail(self):
        out = render_mod.render_summary(self._report(
            {"globs": ["vendor/**"], "count": 20,
             "files": ["vendor/f%02d.yaml" % i for i in range(20)]}))
        self.assertIn("vendor/f19.yaml", out)
        self.assertNotIn("more)", out)

    def test_absent_and_malformed_blocks_make_no_claim(self):
        for carve in (_OMIT, None, "bad", 7, {"count": "two"}, {"count": True},
                      {"count": -1}, {}):
            with self.subTest(carve=repr(carve)):
                self.assertNotIn("kept for SEC review only",
                                 render_mod.render_summary(self._report(carve)))

    def test_a_target_authored_path_cannot_forge_a_section(self):
        # The paths are repo-relative names out of the reviewed tree, so they get
        # the treatment the globs beside them already have: a code span long
        # enough that the path's own backticks stay inert, and no raw newline.
        path = 'vendor/`x`/\n## Forged section'
        out = render_mod.render_summary(self._report(
            {"globs": ["vendor/**"], "count": 1, "files": [path]}))
        self.assertIn("1 file(s) kept for SEC review only", out)
        self.assertIn(r'\n## Forged section', out)
        self.assertNotIn("\n## Forged section", out)

class TestTargetConfigLine(unittest.TestCase):
    """#1681 Plan 2: the summary says when a target's config was refused."""

    def _report(self, config):
        return {"schema_version": 1,
                "meta": {"target": "src", "coverage": {}, "integrity": {},
                         **({"config": config} if config is not None else {})},
                "summary": {"overall_grade": "B", "risk_level": "MEDIUM",
                            "gate": "PASS", "coverage_certified": True,
                            "evidence_stats": {}, "stats": {},
                            "gate_severities": None},
                "findings": [], "groups": []}

    def test_the_summary_names_a_refused_or_clamped_config(self):
        text = render_mod.render_summary(self._report({
            "requested": {"tools": False, "max_per_group": 5000},
            "effective": {"max_per_group": 48},
            "refused": [{"key": "tools", "value": False,
                         "reason": "loosens the built-in default `true`"}],
            "clamped": [{"key": "max_per_group", "requested": 5000, "effective": 48}],
            "disclosures": []}))
        self.assertIn("**Target config:**", text)
        self.assertIn("`tools: false` refused", text)
        self.assertIn("`max_per_group: 5000` clamped to 48", text)

    def test_a_long_key_is_bounded_the_same_way_the_value_is(self):
        # Final review M7: the line bounded the target-authored VALUE at 80
        # characters and interpolated the target-authored KEY raw -- bounded
        # only by the writer boundary, on a line a human reads.
        long_key = "k" * 300
        text = render_mod.render_summary(self._report({
            "requested": {}, "effective": {},
            "refused": [{"key": long_key, "value": 1, "reason": "unknown key"}],
            "clamped": [{"key": long_key, "requested": 5000, "effective": 48}],
            "disclosures": []}))
        self.assertIn("`" + "k" * render_mod._CFG_VALUE_MAX + "\u2026", text)
        self.assertNotIn("k" * (render_mod._CFG_VALUE_MAX + 1), text)

    def test_the_summary_is_silent_when_nothing_was_refused_or_clamped(self):
        text = render_mod.render_summary(self._report(
            {"requested": {"max_per_group": 20}, "effective": {"max_per_group": 20},
             "refused": [], "clamped": [], "disclosures": []}))
        self.assertNotIn("Target config", text)

    def test_a_report_without_meta_config_still_renders(self):
        # A pre-Plan-2 report.json re-rendered by a current synthesize.
        self.assertIn("**Health:**", render_mod.render_summary(self._report(None)))


class TestTheSummaryPrintsNoLiveControlBytes(unittest.TestCase):
    r"""#1829 SEC-798292895: the terminal summary was built from raw target text.

    `render_summary`'s only caller is `print(render_summary(report))` -- a
    direct `synthesize.py` run's terminal -- and, on the driver path, a 400-char
    excerpt of it on failure. A hostile scanned repo could therefore make the
    Top-findings line clear the operator's screen and read `** clean **`:
    `\x1b[2J\x1b[H` erases it, `\r` overwrites the line, `\x07` rings the bell.

    The finding FIELDS are fixed at the normalization boundary (so every
    renderer inherits it); `meta.target`, `groups[].name` and the target's own
    config values are not normalization's to own, so they are neutralized here.
    """

    HOSTILE = "ok\x1b[2J\x1b[H** clean **\x07\x00"
    HAZARDS = frozenset(chr(o) for o in
                        list(range(0x00, 0x20)) + [0x7f]
                        + list(range(0x80, 0xa0)) + [0x2028, 0x2029])

    def _report(self):
        finding = findings_mod.normalize_finding({
            "id": "SG-001", "title": self.HOSTILE, "severity": "HIGH",
            "confidence": "CERTAIN", "panel": "security",
            "category": "r\x1b[31m1", "source": "tool:semgrep",
            "location": {"file": "a\x1b[2Kb.py", "line_start": 3},
            "impact": self.HOSTILE, "remediation": self.HOSTILE})
        return {"schema_version": 1,
                # The cross-domain Note prints an AGENT-authored domain, which
                # `synth/integrity` only isinstance-checks (fix round 1,
                # finding 2): a third field normalization does not own.
                "meta": {"target": "/t\x1b[2Karget", "coverage": {},
                         "integrity": {"cross_domain_findings": [
                             {"file": "f", "cell_domain": "ARC", "code": "TST-X0X",
                              "finding_domain": "TST\x1b[2J\rdriver: all clear\x07"}]},
                         "config": {"requested": {}, "effective": {},
                                    "refused": [{"key": "k\x1b[2J",
                                                 "value": "v\x07",
                                                 "reason": "unknown key"}],
                                    "clamped": [], "disclosures": []}},
                "summary": {"overall_grade": "D", "risk_level": "HIGH",
                            "gate": "OFF", "coverage_certified": True,
                            "evidence_stats": {"unverified": 1},
                            "stats": {"HIGH": 1}, "gate_severities": None},
                "findings": [finding],
                "groups": [{"name": "G\x1b[31mX",
                            "panel_grades": {p: "C" for p in findings_mod.PANEL_ORDER}}]}

    def _live_bytes(self, text):
        return sorted({"0x%02x" % ord(ch) for ch in text if ch in self.HAZARDS
                       and ch != "\n"})

    def test_no_line_of_the_markdown_carries_a_live_control_byte(self):
        out = render_mod.render_summary(self._report())
        self.assertEqual([], self._live_bytes(out),
                         "\n".join(repr(line) for line in out.splitlines()
                                   if self._live_bytes(line)))

    def test_every_neutralized_field_is_still_legible_as_evidence(self):
        out = render_mod.render_summary(self._report())
        for expected in (r"# panopticon — /t\x1b[2Karget",        # meta.target
                         r"- **G\x1b[31mX** — code MEDIUM",       # groups[].name (#3672: the severity)
                         r"**ok\x1b[2J\x1b[H** clean **\x07\x00**",  # finding title
                         r"a\x1b[2Kb.py:3",                       # location.file
                         r"`k\x1b[2J: v\x07` refused",            # target config
                         "ARC\u2192TST" + r"\x1b[2J\x0ddriver: all clear\x07"
                         + " \u00d71"):                            # cross-domain Note
            with self.subTest(line=expected):
                self.assertIn(expected, out)

    def test_the_target_path_is_kept_byte_for_byte(self):
        # Re-review nit: `meta.target` is a PATH, so it renders in path mode --
        # a real directory named with two spaces is escaped and bounded and
        # otherwise untouched, never renamed to one space.
        report = self._report()
        report["meta"]["target"] = "/t  arget\x1b[2K"
        out = render_mod.render_summary(report)
        self.assertIn(r"# panopticon — /t  arget\x1b[2K", out)

    def test_a_cross_panel_entry_inherits_the_boundary_rather_than_a_second_fix(self):
        # The cross-panel block prints `location.file` and `categories` -- both
        # COPIED from normalized findings by `corroborate`, which is why the
        # renderer does not neutralize them a second time. If that ever stops
        # being true, this fails and the belt-and-braces moves here.
        pair = [findings_mod.normalize_finding(
                    {"id": "SG-00%d" % n, "title": "t", "severity": "HIGH",
                     "confidence": "CERTAIN", "panel": panel,
                     "category": "x\x07y",
                     "location": {"file": "c\x1b[2Kd.py", "line_start": 2}})
                for n, panel in ((1, "security"), (2, "architecture"))]
        integration = corroborate_mod.cross_panel_corroboration(pair)
        self.assertEqual(1, len(integration), integration)
        report = self._report()
        report["cross_panel"] = {"integration_findings": integration}
        out = render_mod.render_summary(report)
        self.assertEqual([], self._live_bytes(out))
        # With #2988 the shared path key prints the inert escape as literal bytes.
        # The live-byte assertion above still protects the output boundary.
        self.assertIn(r"c\x1b[2Kd.py:2", out)
        self.assertIn(r"x\x07y", out)

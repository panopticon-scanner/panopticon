"""Health letter grade boundaries and report contracts."""

import unittest
from unittest import mock
import scripts.synth.findings as findings_mod
import scripts.synth.grading as grading_mod
import scripts.synth.plan as plan_mod
import scripts.synth.report as report_mod
import scripts.synth.render as render_mod
import scripts.evidence as evidence_mod
from tests.synth.helpers import _target_with_files, _agentic


class TestHealthWeightExplanation(unittest.TestCase):
    def test_explanation_tracks_the_weights_used_to_compute_health(self):
        weights = {"INFO": 0, "LOW": 2, "MEDIUM": 7, "HIGH": 31, "CRITICAL": 151}
        with mock.patch.object(grading_mod, "HEALTH_WEIGHTS", weights):
            health = grading_mod.health_stats(200, [
                _agentic(sev="HIGH", location={"file": "a.py", "line_start": 1,
                                              "line_end": 3})])
            self.assertEqual(health["weighted_defect"], 31)       # its severity alone (#3839)
            self.assertEqual(health["weights"]["high"], 31)
            self.assertIn(
                "weights: CRITICAL x151, HIGH x31, MEDIUM x7, LOW x2, INFO x0",
                render_mod._render_health(health))

    def test_default_explanation_retains_its_wording(self):
        health = grading_mod.health_stats(1000, [_agentic(sev="HIGH")])
        self.assertEqual(
            render_mod._render_health(health),
            "**Health:** 85.11 / 100 — 1,000 clean LoC against 175 weighted "
            "defect; HIGHER IS BETTER, 100 = no gate-eligible weighted defect "
            "(weights: CRITICAL x875, HIGH x175, MEDIUM x35, LOW x7, INFO x0, each finding "
            "its severity alone; an advisory once, +10% per extra location, at most +50%). "
            "Gate-eligible findings only; never affects the gate. **Healthy code:** 99.9% of "
            "nonblank lines touched by no finding (coverage by findings, not safety; feeds "
            "neither the score nor the gate).")

    def test_a_report_from_before_the_span_cap_keeps_its_wording(self):
        # #3230: the cap is read from the report, so a pre-cap report's line
        # never claims a bound its numbers were not computed under
        health = grading_mod.health_stats(1000, [_agentic(sev="HIGH")])
        del health["span_cap"], health["healthy_code"]          # a report that old has neither
        self.assertIn("each x lines spanned). Gate-eligible", render_mod._render_health(health))

    def test_a_report_scored_with_spans_keeps_its_wording(self):
        # #3839: a report written before lines left the score has no `healthy_code`, and
        # its line still says how its numbers were computed.
        health = grading_mod.health_stats(1000, [_agentic(sev="HIGH")])
        del health["healthy_code"]
        said = render_mod._render_health(health)
        self.assertIn("each x lines spanned, at most 50). Gate-eligible", said)
        self.assertNotIn("Healthy code", said)


class TestHealthLetterGrade(unittest.TestCase):
    """The letter grade, banded over the 0-100 health index.

    Replaces the max-severity rollup, which saturated: one HIGH anywhere was a D
    regardless of codebase size, so ten of the eleven measured runs graded D and
    the eleventh graded F.
    """

    def test_every_band_boundary(self):
        for score, letter in ((100, "S"), (99.99, "A"), (90, "A"), (89.99, "B"),
                              (80, "B"), (79.99, "C"), (70, "C"), (69.99, "D"),
                              (60, "D"), (59.99, "F"), (26, "F"), (25.99, "X"),
                              (0, "X")):
            with self.subTest(score=score):
                self.assertEqual(grading_mod.health_grade(score), letter)

    def test_s_is_reachable_only_at_exactly_100(self):
        # S must mean "no gate-eligible weighted defect at all", not "rounded up
        # from 99.995" -- otherwise it is just a second A.
        self.assertEqual(grading_mod.health_grade(100), "S")
        self.assertEqual(grading_mod.health_grade(99.99), "A")

    def test_unmeasurable_health_has_no_grade(self):
        # None, not X. A run whose paths do not resolve read no code; grading it
        # the floor letter would report a catastrophe it never measured.
        self.assertIsNone(grading_mod.health_grade(None))

    def test_grades_are_monotonic_in_health(self):
        order = ["S", "A", "B", "C", "D", "F", "X"]
        seen = [grading_mod.health_grade(v) for v in range(100, -1, -1)]
        ranks = [order.index(g) for g in seen]
        self.assertEqual(ranks, sorted(ranks), "a lower health scored a better letter")

    def test_the_six_calibration_targets_grade_c_d_f(self):
        # Real measured (total_loc, weighted_defect). Recorded because the bands
        # are a prior, not a fit: no measured codebase has ever reached B, so
        # this is the evidence a future recut would be argued against.
        expected = {"fzf": "F", "gotify": "F", "ripgrep": "F",
                    "express": "D", "btcpayserver": "D", "solidus": "C"}
        measured = {"fzf": (51789, 93341), "gotify": (31277, 52305),
                    "ripgrep": (68932, 72954), "express": (21911, 14512),
                    "btcpayserver": (321482, 183694), "solidus": (251596, 105547)}
        got = {n: grading_mod.health_grade(grading_mod.health_score(*v)) for n, v in measured.items()}
        self.assertEqual(got, expected)

    def test_grade_no_longer_saturates_on_one_high(self):
        # THE regression the change exists to prevent. Two codebases, same single
        # confirmed HIGH, three orders of magnitude apart in size. The old
        # max-severity rollup graded both D; they must now differ.
        def graded(lines):
            groups = [{"name": "g1", "files": ["a.py"]}]
            finding = _agentic(sev="HIGH",
                               location={"file": "a.py", "line_start": 1, "line_end": 4})
            verdicts = {evidence_mod.finding_fingerprint(finding): {
                "finding_id": "AG-001", "verdict": "CONFIRMED", "reasoning": "v"}}
            with _target_with_files(groups, lines=lines) as tgt:
                r = report_mod.build_report(report_mod.ReportInputs(
                    run=report_mod.RunConfig(
                        target=tgt,
                        fail_on="high",
                        timestamp="2026-01-01T00:00:00Z",
                    ),
                    findings=findings_mod.FindingSet(findings=[finding], verdicts=verdicts),
                    plan=plan_mod.PlanInputs(groups_meta=groups),
                ))
            return r["summary"]["overall_grade"]

        small, large = graded(50), graded(50000)
        self.assertNotEqual(small, large)
        # 175 (HIGH) weighted defect either way, whatever it spans (#3839).
        # ... against 50,000 clean lines -> 99.65, band A -- capped at B by the
        # confirmed HIGH (#3652), which still keeps the two codebases apart.
        self.assertEqual(large, "B")
        self.assertEqual(small, "X")   # ... against 50 -> 22.22
        # Not S: S needs ZERO gate-eligible weighted defect, so a confirmed
        # finding of any severity can never reach it however large the codebase.

    def test_a_clean_tree_grades_s_end_to_end(self):
        groups = [{"name": "g1", "files": ["a.py"]}]
        with _target_with_files(groups) as tgt:
            r = report_mod.build_report(report_mod.ReportInputs(
                run=report_mod.RunConfig(
                    target=tgt,
                    fail_on="high",
                    timestamp="2026-01-01T00:00:00Z",
                ),
                findings=findings_mod.FindingSet(findings=[]),
                plan=plan_mod.PlanInputs(groups_meta=groups),
            ))
        self.assertEqual(r["summary"]["overall_grade"], "S")
        self.assertEqual(r["summary"]["health"]["score"], 100.0)

    def test_grade_and_health_can_never_disagree(self):
        # They are computed from one shared dict; this pins that they stay so.
        groups = [{"name": "g1", "files": ["a.py"]}]
        finding = _agentic(sev="MEDIUM",
                           location={"file": "a.py", "line_start": 1, "line_end": 20})
        verdicts = {evidence_mod.finding_fingerprint(finding): {
            "finding_id": "AG-001", "verdict": "CONFIRMED", "reasoning": "v"}}
        with _target_with_files(groups, lines=200) as tgt:
            r = report_mod.build_report(report_mod.ReportInputs(
                run=report_mod.RunConfig(
                    target=tgt,
                    fail_on="high",
                    timestamp="2026-01-01T00:00:00Z",
                ),
                findings=findings_mod.FindingSet(findings=[finding], verdicts=verdicts),
                plan=plan_mod.PlanInputs(groups_meta=groups),
            ))
        s = r["summary"]
        self.assertEqual(s["overall_grade"], grading_mod.health_grade(s["health"]["score"]))


def _graded_report(findings, confirmed=(), lines=50000, gate_unverified=False):
    """A built report over one 'a.py' group; `confirmed` findings get a CONFIRMED verdict."""
    groups = [{"name": "g1", "files": ["a.py"]}]
    verdicts = {evidence_mod.finding_fingerprint(f): {
        "finding_id": f["id"], "verdict": "CONFIRMED", "reasoning": "v"} for f in confirmed}
    with _target_with_files(groups, lines=lines) as tgt:
        return report_mod.build_report(report_mod.ReportInputs(
            run=report_mod.RunConfig(target=tgt, fail_on="high",
                                     timestamp="2026-01-01T00:00:00Z",
                                     gate_unverified=gate_unverified),
            findings=findings_mod.FindingSet(findings=list(findings) + list(confirmed),
                                             verdicts=verdicts),
            plan=plan_mod.PlanInputs(groups_meta=groups)))


def _at_line(fid, sev, line=1):
    return _agentic(fid=fid, sev=sev, location={"file": "a.py", "line_start": line})


class TestSeverityCapOverTheBandGrade(unittest.TestCase):
    """#3652 (owner ruling 2026-11-14; the #3328 bands are not reopened): a confirmed
    CRITICAL caps the letter at D and a confirmed HIGH at B (levels ruled 2026-11-15), so "A"
    never sits beside an open confirmed CRITICAL. The cap only lowers, is disclosed
    beside the band letter, and an unconfirmed finding never caps."""

    def test_a_confirmed_critical_caps_a_band_a_at_d(self):
        r = _graded_report([], confirmed=[_at_line("AG-001", "CRITICAL")])
        summary = r["summary"]
        self.assertEqual("A", grading_mod.health_grade(summary["health"]["score"]))
        self.assertEqual("D", summary["overall_grade"])
        self.assertEqual({"band_grade": "A", "grade": "D", "severity": "CRITICAL", "count": 1,
                          "note": "capped from A by 1 confirmed CRITICAL"},
                         summary["grade_cap"])

    def test_a_confirmed_high_caps_at_b_and_critical_outranks_high(self):
        r = _graded_report([], confirmed=[_at_line("AG-001", "HIGH"),
                                          _at_line("AG-002", "HIGH", 2)])
        self.assertEqual("B", r["summary"]["overall_grade"])
        self.assertEqual(("HIGH", 2, "A"), (r["summary"]["grade_cap"]["severity"],
                                            r["summary"]["grade_cap"]["count"],
                                            r["summary"]["grade_cap"]["band_grade"]))
        both = _graded_report([], confirmed=[_at_line("AG-001", "HIGH"),
                                             _at_line("AG-002", "CRITICAL", 2)])
        self.assertEqual(("D", "CRITICAL", 1), (both["summary"]["overall_grade"],
                                                both["summary"]["grade_cap"]["severity"],
                                                both["summary"]["grade_cap"]["count"]))

    def test_an_unconfirmed_critical_never_caps(self):
        # Default policy: the unverified claim is not gate-eligible, so the band is S.
        r = _graded_report([_at_line("AG-001", "CRITICAL")])
        self.assertEqual("S", r["summary"]["overall_grade"])
        self.assertIsNone(r["summary"]["grade_cap"])
        # --gate-unverified: it now weighs on health, and still does not cap.
        r = _graded_report([_at_line("AG-001", "CRITICAL")], gate_unverified=True)
        self.assertEqual("A", r["summary"]["overall_grade"])
        self.assertIsNone(r["summary"]["grade_cap"])

    def test_the_band_grade_stands_when_no_cap_applies(self):
        for label, confirmed, lines, letter in (
                ("only MEDIUM", [_at_line("AG-001", "MEDIUM")], 50000, "A"),
                # (#3839: the weights are x7, so are these lines: the same scores.)
                ("band already below the cap", [_at_line("AG-001", "CRITICAL")], 350, "F"),
                ("band exactly at the CRITICAL cap", [_at_line("AG-001", "CRITICAL")], 1400, "D"),
                ("band exactly at the HIGH cap", [_at_line("AG-001", "HIGH")], 1050, "B")):
            with self.subTest(label):
                r = _graded_report([], confirmed=confirmed, lines=lines)
                self.assertEqual(letter, r["summary"]["overall_grade"])
                self.assertEqual(letter, grading_mod.health_grade(r["summary"]["health"]["score"]))
                self.assertIsNone(r["summary"]["grade_cap"])

    def test_the_cap_stays_in_the_json_and_is_not_shown(self):
        # #3672: the cap is about the letter. A person is shown the score, and Risk names
        # the worst confirmed severity.
        r = _graded_report([], confirmed=[_at_line("AG-001", "CRITICAL")])
        self.assertEqual("capped from A by 1 confirmed CRITICAL", r["summary"]["grade_cap"]["note"])
        score = r["summary"]["health"]["score"]
        import scripts.html_report as html_report
        for text in (render_mod.render_summary(r), html_report.render(r)):
            self.assertNotIn("capped from", text)
        self.assertIn("**Health:** %s / 100  **Risk:** CRITICAL" % score,
                      render_mod.render_summary(r))
        self.assertIn("Health: %s / 100<" % score, html_report.render(r))

    def test_per_group_grades_are_already_severity_bound(self):
        # A group's panel grade is the max-severity rollup of its own gate-eligible
        # findings, so a confirmed CRITICAL already grades that panel F -- stricter
        # than the cap -- and an unconfirmed one does not touch it.
        r = _graded_report([], confirmed=[_at_line("AG-001", "CRITICAL")])
        self.assertEqual("F", r["groups"][0]["panel_grades"]["security"])
        r = _graded_report([_at_line("AG-001", "CRITICAL")])
        self.assertEqual("A", r["groups"][0]["panel_grades"]["security"])


class TestSeverityCapReadsTheGatePopulation(unittest.TestCase):
    def test_a_redteam_gated_drop_fails_the_gate_but_never_caps_the_grade(self):
        # #1701: under redteam a directory-name drop (here a CRITICAL in a vendored
        # path) still joins the gate population, so the gate FAILs. It was never
        # confirmed, so it must not cap the letter: the band A stands, undisclosed.
        import scripts.synth.tool_axis as tool_axis_mod
        dropped = _at_line("AG-009", "CRITICAL")
        groups = [{"name": "g1", "files": ["a.py"]}]
        with _target_with_files(groups, lines=50000) as tgt:
            r = report_mod.build_report(report_mod.ReportInputs(
                run=report_mod.RunConfig(target=tgt, fail_on="high",
                                         timestamp="2026-01-01T00:00:00Z",
                                         security_mode="redteam",
                                         gate_security_mode="redteam"),
                findings=findings_mod.FindingSet(findings=[]),
                tools=tool_axis_mod.ToolAxis(gated_suppressed=[dropped]),
                plan=plan_mod.PlanInputs(groups_meta=groups)))
        summary = r["summary"]
        self.assertEqual("FAIL", summary["gate"])
        self.assertEqual("A", summary["overall_grade"])
        self.assertIsNone(summary["grade_cap"])

    def test_a_held_back_letter_is_capped_too(self):
        # A panel ran fewer cells than planned: the letter is held back as
        # provisional_grade, and it carries the cap like overall_grade.
        groups = [{"name": "g1", "files": ["a.py"]}]
        critical = _at_line("AG-001", "CRITICAL")
        verdicts = {evidence_mod.finding_fingerprint(critical): {
            "finding_id": "AG-001", "verdict": "CONFIRMED", "reasoning": "v"}}
        with _target_with_files(groups, lines=50000) as tgt:
            r = report_mod.build_report(report_mod.ReportInputs(
                run=report_mod.RunConfig(target=tgt, fail_on="high",
                                         timestamp="2026-01-01T00:00:00Z"),
                findings=findings_mod.FindingSet(findings=[critical], verdicts=verdicts),
                plan=plan_mod.PlanInputs(
                    groups_meta=groups,
                    fan_out={"planned": {"quality": 2}, "executed": {"quality": 1}})))
        summary = r["summary"]
        self.assertIsNone(summary["overall_grade"])
        self.assertEqual("D", summary["provisional_grade"])
        self.assertEqual(("A", "D"), (summary["grade_cap"]["band_grade"],
                                      summary["grade_cap"]["grade"]))
        # #3672: the score is shown provisional; the capped letter is the JSON's.
        self.assertIn("**Health:** %s / 100 (provisional)  **Risk:** CRITICAL"
                      % summary["health"]["score"], render_mod.render_summary(r))
        self.assertNotIn("capped from", render_mod.render_summary(r))

    def test_a_capped_report_matches_the_report_schema(self):
        import copy
        import json
        import os
        import jsonschema
        schema_path = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(
            os.path.abspath(__file__)))), "skill", "reference", "report-schema.json")
        with open(schema_path, encoding="utf-8") as fh:
            validator = jsonschema.Draft7Validator(json.load(fh))
        r = _graded_report([], confirmed=[_at_line("AG-001", "CRITICAL")])
        self.assertIsNotNone(r["summary"]["grade_cap"])
        self.assertEqual([], [e.message for e in validator.iter_errors(r)])
        for label, change in (("count below 1", {"count": 0}),
                              ("an undeclared key", {"extra": 1}),
                              ("an unknown band letter", {"band_grade": "E"})):
            with self.subTest(label):
                bad = copy.deepcopy(r)
                bad["summary"]["grade_cap"].update(change)
                self.assertNotEqual([], list(validator.iter_errors(bad)))


class TestSeverityCapUnits(unittest.TestCase):
    def test_the_cap_table_runs_worst_first_and_is_monotone(self):
        # severity_cap returns the FIRST severity present, so a reordered or
        # non-monotone table would let a HIGH outrank a CRITICAL's cap.
        order = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
        severities = [sev for sev, _ in grading_mod.SEVERITY_GRADE_CAPS]
        caps = [grading_mod._GRADE_ORDER.index(cap) for _, cap in grading_mod.SEVERITY_GRADE_CAPS]
        self.assertEqual(sorted(severities, key=order.index), severities)
        self.assertEqual(sorted(caps, reverse=True), caps)
        self.assertEqual((("CRITICAL", "D"), ("HIGH", "B")), grading_mod.SEVERITY_GRADE_CAPS)

    def test_confirmed_is_the_default_gate_population(self):
        for status, caps in (("tool_confirmed", True), ("advisor_confirmed", True),
                             (evidence_mod.BACKUP_SCOPE_LIMITED, True),
                             ("tool_reported", False), ("unverified", False),
                             ("needs_more_info", False), ("corroborated", False), (None, False)):
            with self.subTest(status=status):
                f = {"severity": "CRITICAL", "evidence": {"status": status}}
                cap = grading_mod.severity_cap([f])
                self.assertEqual(caps, cap is not None)

    def test_apply_only_ever_lowers(self):
        cap = {"severity": "CRITICAL", "count": 3, "cap": "D"}
        for band, expected in (("S", "D"), ("A", "D"), ("C", "D"), ("D", "D"), ("F", "F"),
                               ("X", "X"), (None, None)):
            with self.subTest(band=band):
                grade, disclosure = grading_mod.apply_severity_cap(band, cap)
                self.assertEqual(expected, grade)
                self.assertEqual(expected != band, disclosure is not None)
        self.assertEqual(("A", None), grading_mod.apply_severity_cap("A", None))

    def test_the_text_surfaces_carry_the_score_and_neither_the_band_nor_the_cap(self):
        # #3672: the same four summaries, which used to read "D (capped from A by ...)".
        cap = {"band_grade": "A", "grade": "D", "severity": "CRITICAL", "count": 2,
               "note": "capped from A by 2 confirmed CRITICAL"}
        health = {"score": 63.2}
        import scripts.html_report as html_report
        for summary, text in (
                ({"overall_grade": "D", "grade_cap": cap}, "63.2 / 100"),
                ({"overall_grade": None, "provisional_grade": "D", "grade_cap": cap},
                 "63.2 / 100 (provisional)"),
                ({"overall_grade": "C", "grade_cap": None}, "63.2 / 100"),
                ({"overall_grade": "C"}, "63.2 / 100")):
            summary = dict(summary, health=health)
            with self.subTest(summary=summary):
                self.assertEqual(text, render_mod.health_score_text(
                    summary, render_mod.held_back(summary)))
                self.assertEqual("Health: " + text, html_report._health_badge(summary))


def _report_with(findings, says=None, lines=50000, **run):
    """A built report over one 'a.py' group; `says` maps a finding id to its verdict word."""
    groups = [{"name": "g1", "files": ["a.py"]}]
    by_id = {f["id"]: f for f in findings}
    verdicts = {evidence_mod.finding_fingerprint(by_id[fid]): {
        "finding_id": fid, "verdict": word, "reasoning": "v"}
        for fid, word in (says or {}).items()}
    with _target_with_files(groups, lines=lines) as tgt:
        return report_mod.build_report(report_mod.ReportInputs(
            run=report_mod.RunConfig(target=tgt, fail_on="high",
                                     timestamp="2026-01-01T00:00:00Z", **run),
            findings=findings_mod.FindingSet(findings=[dict(f) for f in findings],
                                             verdicts=verdicts),
            plan=plan_mod.PlanInputs(groups_meta=groups)))


def _scanner(fid, sev, line=1, file="a.py", **evidence):
    from tests.synth.helpers import _make_finding
    return _make_finding(id=fid, severity=sev, source="tool:semgrep", panel="security",
                         category="injection", confidence="LIKELY",
                         location={"file": file, "line_start": line},
                         tool_evidence=dict({"rule_id": "py.sqli"}, **evidence))


class TestWhatOneConfirmationWouldDo(unittest.TestCase):
    """#3750 (owner and coordinator, 2026-11-23): health and the letter read only the
    findings an advisor confirmed, so one CRITICAL answered CONFIRMED in five runs and
    NEEDS_MORE_INFO in one moved the letter two bands. The report now says, beside
    them, what the unconfirmed findings would do if confirmed: `summary.if_confirmed`.
    Disclosure only. The gate, certification, health, the letter and provisional are
    what they were."""

    def test_an_unsure_critical_says_what_confirming_it_would_do(self):
        critical = _at_line("AG-001", "CRITICAL")
        unsure = _report_with([critical], {"AG-001": "NEEDS_MORE_INFO"})
        sure = _report_with([critical], {"AG-001": "CONFIRMED"})
        said = unsure["summary"]["if_confirmed"]
        self.assertEqual({"health": sure["summary"]["health"]["score"], "grade": "D",
                          "severity": "CRITICAL", "count": 1, "total": 1,
                          "ids": [unsure["findings"][0]["id"]],
                          "note": "1 unconfirmed CRITICAL: health %s (grade D) if confirmed"
                                  % sure["summary"]["health"]["score"]}, said)
        self.assertEqual("S", unsure["summary"]["overall_grade"])
        self.assertNotIn("if_confirmed", sure["summary"])

    def test_nothing_else_moves(self):
        critical = _at_line("AG-001", "CRITICAL")
        with_it = _report_with([critical], {"AG-001": "NEEDS_MORE_INFO"})["summary"]
        without = _report_with([])["summary"]
        for key in ("overall_grade", "provisional_grade", "grade_cap", "coverage_certified",
                    "gate", "health", "grade_shortfalls"):
            self.assertEqual(without[key], with_it[key], key)

    def test_every_unconfirmed_status_counts_and_no_other(self):
        critical = _at_line("AG-001", "CRITICAL")
        for label, findings, says, present in (
                ("needs more info", [critical], {"AG-001": "NEEDS_MORE_INFO"}, True),
                ("no verdict (unverified)", [critical], None, True),
                ("a scanner finding no advisor answered (tool_reported)",
                 [_scanner("SC-001", "HIGH")], None, True),
                ("confirmed", [critical], {"AG-001": "CONFIRMED"}, False),
                ("rejected", [critical], {"AG-001": "REJECTED"}, False),
                ("INFO weighs nothing", [_at_line("AG-001", "INFO")], None, False),
                ("no findings", [], None, False)):
            with self.subTest(label):
                summary = _report_with(findings, says)["summary"]
                self.assertEqual(present, "if_confirmed" in summary)

    def test_under_gate_unverified_there_is_nothing_left_to_confirm(self):
        summary = _report_with([_at_line("AG-001", "CRITICAL")],
                               gate_unverified=True)["summary"]
        self.assertNotIn("if_confirmed", summary)

    def test_a_capped_scanner_hit_counts_at_the_severity_it_would_have(self):
        # #3231: an unconfirmed scanner pattern hit is published at MEDIUM. Confirmed,
        # it keeps the scanner's CRITICAL, so that is what it would weigh and cap.
        report = _report_with([_scanner("SC-001", "CRITICAL")])
        finding, = report["findings"]
        self.assertEqual(("MEDIUM", "CRITICAL"),
                         (finding["severity"], finding["severity_cap"]["from"]))
        said = report["summary"]["if_confirmed"]
        self.assertEqual(("CRITICAL", "D"), (said["severity"], said["grade"]))
        sure = _report_with([_scanner("SC-001", "CRITICAL")], {"SC-001": "CONFIRMED"})
        self.assertEqual(sure["summary"]["health"]["score"], said["health"])

    def test_a_finding_the_path_rule_keeps_out_is_left_out(self):
        # #3755: where it is keeps it out of the gate whatever the verdict.
        summary = _report_with([_scanner("SC-001", "CRITICAL", file="tests/a.py",
                                         path_context="test")])["summary"]
        self.assertNotIn("if_confirmed", summary)

    def test_the_worst_is_named_and_every_one_is_counted(self):
        report = _report_with([_at_line("AG-001", "HIGH", 1), _at_line("AG-002", "CRITICAL", 2),
                               _at_line("AG-003", "CRITICAL", 3), _at_line("AG-004", "MEDIUM", 4)],
                              {"AG-001": "CONFIRMED"})
        said = report["summary"]["if_confirmed"]
        self.assertEqual(("CRITICAL", 2, 3, "D"),
                         (said["severity"], said["count"], said["total"], said["grade"]))
        self.assertEqual(3, len(said["ids"]))
        self.assertTrue(said["note"].startswith("3 unconfirmed (worst: 2 CRITICAL): health "))

    def test_health_alone_can_move(self):
        # An unconfirmed LOW beside a confirmed MEDIUM lowers the score, and the
        # letter stays where it is: the score moving is enough to say so.
        report = _report_with([_at_line("AG-001", "MEDIUM", 1), _at_line("AG-002", "LOW", 2)],
                              {"AG-001": "CONFIRMED"}, lines=500)
        summary = report["summary"]
        said = summary["if_confirmed"]
        self.assertLess(said["health"], summary["health"]["score"])
        self.assertEqual(summary["overall_grade"], said["grade"])
        self.assertEqual(("LOW", 1, 1), (said["severity"], said["count"], said["total"]))

    def test_it_reads_the_severity_after_the_domain_ceiling(self):
        # #3811 r1, after #3794: a test-quality CRITICAL is held to HIGH by its code's
        # domain ceiling (#3754), so confirming it would add a HIGH, not a CRITICAL.
        #
        # #3856: on the shipped catalog with its ranges stripped. Since OCRDb 0.7.0 the
        # code's own range answers before the ceiling can, and no ceiling record is
        # written; the last lines hold that the shipped catalog is read after it too.
        import scripts.ocrdb as ocrdb
        import scripts.evidence as ev
        from tests._test_helpers import shipped_catalog_with_ranges_stripped
        hygiene = sorted(c for c in ocrdb.load_bundle()["domains"]["TST"]["entries"]
                         if not c.startswith("TST-A1"))[0]

        def said_of(code):
            claim = dict(_at_line("AG-001", "CRITICAL"), **{ev.CELL_DOMAIN_FIELD: "TST"})
            if code:
                claim["code"] = code
            report = _report_with([claim], {"AG-001": "NEEDS_MORE_INFO"})
            finding = report["findings"][0]
            return (report["summary"]["if_confirmed"]["severity"], finding["severity"],
                    "severity_ceiling" in finding)

        with mock.patch("scripts.ocrdb.load_bundle",
                        return_value=shipped_catalog_with_ranges_stripped()):
            for code, expected in ((None, "CRITICAL"), (hygiene, "HIGH")):
                with self.subTest(code=code):
                    self.assertEqual((expected, expected, code is not None), said_of(code))
        default = ocrdb.default_severity(ocrdb.load_bundle(), hygiene)
        self.assertEqual((default, default, False), said_of(hygiene))

    def test_only_the_cap_a_confirmation_lifts_is_undone(self):
        # #3231's cap is for want of a confirmation; a TST-A1 claim's coverage-absence
        # cap is about tests that name the module, and a confirmation does not lift it.
        for reason, expected in (("unverified_tool", "CRITICAL"),
                                 ("unconfirmed_coverage_absence", "MEDIUM")):
            with self.subTest(reason=reason):
                capped = dict(_scanner("SC-001", "MEDIUM"),
                              severity_cap={"from": "CRITICAL", "reason": reason})
                self.assertEqual(expected, grading_mod._as_confirmed(capped)["severity"])

    def test_an_agent_cannot_forge_the_cap_a_confirmation_lifts(self):
        # #3811 r1 M-1: an agent LOW carrying `severity_cap {from: CRITICAL, reason:
        # unverified_tool}` read "1 CRITICAL ... if confirmed" in the terminal and on
        # the page. The loader strips the field; `_as_confirmed` reads it only on a
        # scanner's finding, so a copy that skipped the loader lifts nothing either.
        import contextlib
        import io
        import scripts.html_report as html_report
        forged = dict(_at_line("AG-001", "LOW"),
                      severity_cap={"from": "CRITICAL", "reason": "unverified_tool"})
        self.assertIn("severity_cap", findings_mod.AGENT_FORBIDDEN_FIELDS)
        with contextlib.redirect_stderr(io.StringIO()) as said:
            loaded = findings_mod.agent_finding(forged)
        self.assertNotIn("severity_cap", loaded)
        self.assertIn("stripped self-asserted 'severity_cap'", said.getvalue())
        report = _report_with([loaded], lines=500)
        self.assertEqual("LOW", report["summary"]["if_confirmed"]["severity"])
        for text in (render_mod.render_summary(report), html_report.render(report)):
            self.assertNotIn("CRITICAL: health", text)
        self.assertEqual("LOW", grading_mod._as_confirmed(forged)["severity"])

    def test_the_note_and_the_printed_line_give_the_same_health(self):
        # #3811 r1: the note said 99.8 where the line said 99.75. Both give the score
        # as the headline does, to its two places.
        report = _report_with([_at_line("AG-001", "MEDIUM", 1), _at_line("AG-002", "LOW", 2)],
                              {"AG-001": "CONFIRMED"}, lines=500)
        said = report["summary"]["if_confirmed"]
        self.assertNotEqual(round(said["health"], 1), said["health"])
        self.assertIn("health %s " % said["health"], said["note"])
        self.assertIn("health %s / 100" % said["health"],
                      render_mod.unconfirmed_text(report["summary"]))

    def test_the_ids_are_bounded(self):
        report = _report_with([_at_line("AG-%03d" % n, "LOW", n) for n in range(1, 61)])
        said = report["summary"]["if_confirmed"]
        self.assertEqual(60, said["total"])
        self.assertEqual(grading_mod.IF_CONFIRMED_IDS, len(said["ids"]))
        self.assertEqual(50, grading_mod.IF_CONFIRMED_IDS)

    def test_the_letter_alone_can_move(self):
        # #3811 r1 nit: at a very large target one CRITICAL leaves the two-place score
        # where it is, and confirming it still caps the letter (#3230), so it is said.
        said = grading_mod.if_confirmed(100.0, 10 ** 9, [], [_at_line("AG-001", "CRITICAL")])
        self.assertEqual(100.0, said["health"])
        self.assertEqual("D", said["grade"])
        self.assertEqual(("CRITICAL", 1), (said["severity"], said["count"]))

    def test_no_score_no_field(self):
        # #3220: no review cell answered, so there is no score to restate.
        self.assertIsNone(grading_mod.if_confirmed(None, 100, [], [_at_line("A", "CRITICAL")]))

    def test_the_report_schema_describes_it(self):
        import json
        import os
        import jsonschema
        schema_path = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(
            os.path.abspath(__file__)))), "skill", "reference", "report-schema.json")
        with open(schema_path, encoding="utf-8") as fh:
            validator = jsonschema.Draft7Validator(json.load(fh))
        report = _report_with([_at_line("AG-001", "CRITICAL")], {"AG-001": "NEEDS_MORE_INFO"})
        self.assertIn("if_confirmed", report["summary"])
        self.assertEqual([], [e.message for e in validator.iter_errors(report)])
        bad = json.loads(json.dumps(report))
        bad["summary"]["if_confirmed"]["extra"] = 1
        self.assertNotEqual([], list(validator.iter_errors(bad)))


class TestTheUnconfirmedLine(unittest.TestCase):
    """#3750, printed after #3672 (the score leads; no letter): one line under the
    headline, in the terminal and on the page."""

    def test_the_terminal_says_it_under_the_headline(self):
        report = _report_with([_at_line("AG-001", "CRITICAL")], {"AG-001": "NEEDS_MORE_INFO"})
        health = report["summary"]["if_confirmed"]["health"]
        text = render_mod.render_summary(report)
        line = "**Unconfirmed:** 1 CRITICAL: health %s / 100 if confirmed" % health
        self.assertIn(line, text)
        # In the headline's block: after the headline and the disclosures stacked under
        # it (coverage, provenance, tools: they say whether the score holds at all), and
        # before the health basis.
        lines = text.splitlines()
        headline = next(i for i, row in enumerate(lines) if row.startswith("**Health:**"))
        basis = next(i for i, row in enumerate(lines) if row.startswith("**Health basis:**"))
        self.assertLess(headline, lines.index(line))
        self.assertEqual(line, next(row for row in reversed(lines[:basis]) if row))
        self.assertNotIn("grade", line.lower())

    def test_several_name_the_worst_and_the_total(self):
        report = _report_with([_at_line("AG-001", "HIGH", 1), _at_line("AG-002", "CRITICAL", 2)])
        self.assertEqual(
            "2 unconfirmed, the worst 1 CRITICAL: health %s / 100 if confirmed"
            % report["summary"]["if_confirmed"]["health"],
            render_mod.unconfirmed_text(report["summary"]))

    def test_the_page_says_it_after_the_badges(self):
        import scripts.html_report as html_report
        report = _report_with([_at_line("AG-001", "CRITICAL")], {"AG-001": "NEEDS_MORE_INFO"})
        page = html_report.render(report)
        badges = page.index("<div class='badges'>")
        note = page.index("<div class='unconfirmed-note'>Unconfirmed: 1 CRITICAL: health ")
        self.assertLess(badges, note)

    def test_nothing_is_printed_without_the_field(self):
        import scripts.html_report as html_report
        report = _report_with([_at_line("AG-001", "CRITICAL")], {"AG-001": "CONFIRMED"})
        self.assertIsNone(render_mod.unconfirmed_text(report["summary"]))
        self.assertNotIn("**Unconfirmed:**", render_mod.render_summary(report))
        self.assertNotIn("unconfirmed-note", html_report.render(report))

    def test_a_malformed_field_prints_nothing(self):
        good = {"health": 41.0, "severity": "CRITICAL", "count": 1, "total": 1}
        self.assertIsNotNone(render_mod.unconfirmed_text({"if_confirmed": good}))
        for value in (None, "x", {}, {"health": 1}, dict(good, health="1"),
                      dict(good, health=True), dict(good, severity="<b>CRITICAL</b>"),
                      dict(good, severity="critical"), dict(good, count="1"),
                      dict(good, total=None)):
            with self.subTest(value=value):
                self.assertIsNone(render_mod.unconfirmed_text({"if_confirmed": value}))

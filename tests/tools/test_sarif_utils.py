"""#2234 (ARC-1496429894 sub-defect): the pin the mirror comment asked for.

`scripts/tools/sarif_utils.py` hand-mirrors the orchestrator's test-fixture
corpus definition -- `FIXTURE_DIR_BASENAMES`, `FIXTURE_PARENT_DIRS` and the
predicate over them -- because the module exists to break the import cycle back
to `ingest_tools` and cannot reach `discovery`. The mirror carried a comment
saying "update both places together" and nothing else: a grep for either name
over `tests/` returned zero hits, so the only guard on the #434 parity was the
comment.

Drift is silent and one-sided. The agentic review path prunes a fixture corpus
in standard mode (`discovery_scope.prune_fixture_files`); the tool scanners walk the
whole repo and report real fixture paths, and `ingest_tools` prunes them here.
A basename added on one side only means the tool axis keeps reporting planted
fixture vulnerabilities that the review axis drops -- run-3 measured 67 such
findings, 11 of them CRITICAL, all planted noise.

So both halves are pinned: the two frozensets, value for value, and the two
PREDICATES over them, on a table of paths that covers each rule (a corpus
basename, a `fixtures` dir under each kind of test parent, ordinary source, and
a test file that is NOT a fixture).
"""
import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

import scripts.advisory_groups as advisory_groups
import scripts.discovery_scope as discovery_scope
import scripts.evidence as evidence
import scripts.ingest_tools as ingest
import scripts.security_gate as gate
import scripts.tools.legacy_sarif as legacy
import scripts.tools.sarif_utils as su
from scripts.synth import findings as findings_mod, grading, plan, report, tool_axis
from tests._test_helpers import only


def _discovery_says(path):
    """`discovery`'s verdict on a FILE path, composed the way discovery asks it.

    The two predicates take different arguments. `su._is_fixture_path` takes the
    file and walks its own ancestors; `discovery_scope._is_fixture_dir` answers about
    ONE directory, and `discovery_scope.prune_fixture_files` is what walks the
    ancestors (`_ancestor_dirs`). Composing those two here asks the same
    question of the same definition, so a disagreement is drift and not a
    difference of calling convention.
    """
    return any(discovery_scope._is_fixture_dir(d) for d in discovery_scope._ancestor_dirs(path))


class TestFixtureCorpusMirror(unittest.TestCase):
    def test_corpus_basenames_mirror_discovery(self):
        self.assertEqual(
            su._FIXTURE_DIR_BASENAMES, discovery_scope.FIXTURE_DIR_BASENAMES,
            "sarif_utils mirrors discovery's fixture-corpus basenames; they "
            "have drifted")

    def test_corpus_parent_dirs_mirror_discovery(self):
        self.assertEqual(
            su._FIXTURE_PARENT_DIRS, discovery_scope.FIXTURE_PARENT_DIRS,
            "sarif_utils mirrors discovery's fixture-corpus parent dirs; they "
            "have drifted")

    def test_both_predicates_agree_on_the_corpus(self):
        for path, fixture in (("tests/fixtures/x.py", True),
                              ("testdata/x.py", True),
                              ("spec/fixtures/x.py", True),
                              ("src/x.py", False),
                              ("tests/x_test.py", False)):
            with self.subTest(path=path):
                self.assertEqual(su._is_fixture_path(path), fixture)
                self.assertEqual(_discovery_says(path), fixture)

    def test_the_comparison_reports_a_divergence(self):
        # The guard is only as good as its detector: prove it fires. With
        # `spec` dropped from discovery's parent dirs, `spec/fixtures/x.py` is a
        # fixture to the tool path and ordinary code to the agentic path --
        # exactly the one-sided drift the mirror comment warns about, and the
        # table above goes red on it.
        with mock.patch.object(discovery_scope, "FIXTURE_PARENT_DIRS",
                               frozenset({"tests", "test"})):
            self.assertTrue(su._is_fixture_path("spec/fixtures/x.py"))
            self.assertFalse(_discovery_says("spec/fixtures/x.py"))


def _native_capture(tool):
    """Small valid native records; every malformed variant changes these shapes."""
    if tool == "osv-scanner":
        return {"results": [{"source": {"path": "/src/app.lock"}, "packages": [{
            "package": {"name": "dep", "version": "1", "ecosystem": "PyPI"},
            "vulnerabilities": [{"id": "CVE-2026-12345", "summary": "advisory",
                                 "database_specific": {"severity": "HIGH"}}],
        }]}]}
    return {"runs": [{"results": [{
        "ruleId": "SCS0002", "level": "error", "message": {"text": "SQL injection"},
        "locations": [{"physicalLocation": {
            "artifactLocation": {"uri": "app.cs"}, "region": {"startLine": 3}}}],
    }]}]}


class TestMalformedNativeCaptures(unittest.TestCase):
    """#2105: exercise ingestion and consumers, with no scanner subprocesses."""

    def _ingest(self, tool, payload):
        with tempfile.TemporaryDirectory() as directory:
            (Path(directory) / (tool + ".json")).write_text(json.dumps(payload))
            stderr = io.StringIO()
            with contextlib.redirect_stderr(stderr):
                findings, dispositions = ingest.ingest_dir_detailed(directory, "g1")
        return findings, dispositions[tool], stderr.getvalue()

    def test_valid_empty_captures_are_complete_and_quiet(self):
        # #3910: `{"runs": []}` is no longer a valid empty Roslyn capture.
        for tool, payload in (("osv-scanner", {"results": []}),
                              ("roslyn-secguard", {"runs": [{"results": []}]})):
            with self.subTest(tool=tool, payload=payload):
                findings, disposition, diagnostic = self._ingest(tool, payload)
                self.assertEqual(findings, [])
                self.assertEqual(disposition["status"], "empty")
                self.assertEqual(disposition["file_coverage"]["status"], "complete")
                self.assertEqual(disposition["file_coverage"]["malformed_records"], 0)
                self.assertEqual(diagnostic, "")

    def test_invalid_envelopes_are_failed_captures(self):
        for tool, key in (("osv-scanner", "results"), ("roslyn-secguard", "runs")):
            for payload in (None, [], {}, {key: {}}, {key: "private capture"}, {key: None}):
                with self.subTest(tool=tool, payload=payload):
                    findings, disposition, diagnostic = self._ingest(tool, payload)
                    self.assertEqual(findings, [])
                    self.assertEqual(disposition["status"], "failed")
                    self.assertIn("unparseable", disposition["reason"])
                    self.assertIn("ingest error", diagnostic)
                    self.assertNotIn("private capture", diagnostic)

    def test_issue_reproductions_are_failed_instead_of_silent_empty(self):
        """#2105's two reproductions. They were `empty` and certified, then (#2105)
        `empty` with partial coverage and a PASS. Nothing in either can be read, so
        since #3845 the scanner is `failed`; the bounded facts are still there."""
        cases = (
            ("osv-scanner", {"results": [{"source": {"path": "/src/x.lock"},
                "packages": [None, {"package": {"name": "p"},
                                    "vulnerabilities": [None]}]}]}, 1, 0),
            ("roslyn-secguard", {"runs": ["not-a-dict", None]}, 0, 2),
        )
        for tool, payload, files, unlocated in cases:
            with self.subTest(tool=tool):
                findings, disposition, diagnostic = self._ingest(tool, payload)
                facts = disposition["file_coverage"]
                self.assertEqual(findings, [])
                self.assertEqual(disposition["status"], "failed")
                self.assertEqual(disposition["reason"], su.NOTHING_READABLE % 2)
                self.assertEqual(facts["status"], "partial")
                self.assertEqual(facts["parsed_files"], 0)
                self.assertEqual(facts["unparsed_files"], files)
                self.assertEqual(facts["malformed_records"], 2)
                self.assertEqual(facts["unlocated_records"], unlocated)
                self.assertEqual(diagnostic, "%s: %s\n" % (tool, su.NOTHING_READABLE % 2))
                self.assertNotIn("not-a-dict", diagnostic)
                dispositions = {tool: disposition}
                published = report.build_report(report.ReportInputs(
                    run=report.RunConfig(target="t", fail_on="high", timestamp="2026-09-28T00:00:00Z"),
                    findings=findings_mod.FindingSet(findings=findings),
                    plan=plan.PlanInputs(scout_requested=[tool]),
                    tools=tool_axis.ToolAxis(
                        tools_ran=tool_axis.tools_ran_from_dispositions(dispositions),
                        dispositions=dispositions),
                ))
                self.assertEqual(published["meta"]["coverage"]["adapters"][tool]["reason"],
                                 su.NOTHING_READABLE % 2)
                self.assertFalse(published["summary"]["coverage_certified"])
                self.assertIn(tool, published["summary"]["coverage_note"])

    def test_malformed_siblings_preserve_high_findings_and_delta_eligibility(self):
        for tool, key in (("osv-scanner", "results"), ("roslyn-secguard", "runs")):
            with self.subTest(tool=tool), tempfile.TemporaryDirectory() as directory:
                payload = _native_capture(tool)
                expected, _, _ = self._ingest(tool, payload)
                payload[key] = [None, *payload[key], "private scanner text"]
                findings, disposition, diagnostic = self._ingest(tool, payload)
                self.assertEqual(findings, expected)
                self.assertEqual(only(findings)["severity"], "HIGH")
                self.assertEqual(disposition["status"], "ok")
                facts = disposition["file_coverage"]
                self.assertEqual(facts["status"], "partial")
                self.assertEqual((facts["parsed_files"], facts["unparsed_files"]), (1, 0))
                self.assertEqual(facts["unlocated_records"], 2)
                self.assertNotIn("private scanner text", diagnostic + json.dumps(disposition))
                manifest = {"selected": [tool], "produced": [tool], "missing": []}
                self.assertEqual(ingest.lost_required_coverage(manifest, {tool: disposition}), {})
                captures = Path(directory) / "captures"
                captures.mkdir()
                (captures / (tool + ".json")).write_text(json.dumps(payload))
                manifest_path = Path(directory) / "manifest.json"
                manifest_path.write_text(json.dumps(manifest))
                argv = ["--tools-dir", str(captures), "--manifest", str(manifest_path)]
                for baseline, expected_rc in ((False, 1), (True, 0)):
                    out, err = io.StringIO(), io.StringIO()
                    args = argv + (["--baseline-dir", str(captures),
                                    "--baseline-manifest", str(manifest_path)] if baseline else [])
                    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                        rc = gate.main(args)
                    self.assertEqual(rc, expected_rc, err.getvalue() + out.getvalue())
                    self.assertIn("partial file coverage", err.getvalue())
                    self.assertNotIn("baseline unusable", err.getvalue())

    def test_partial_facts_and_diagnostics_are_bounded_without_inventing_files(self):
        tool = "osv-scanner"
        payload = {"results": [{"source": {"path": "/src/" + str(i) + "x" * 400 + "\n.lock"},
                                "packages": [None, None]} for i in range(125)] + [None] * 150}
        findings, disposition, diagnostic = self._ingest(tool, payload)
        facts = disposition["file_coverage"]
        self.assertEqual(findings, [])
        self.assertEqual((facts["malformed_records"], facts["unlocated_records"]), (400, 150))
        self.assertEqual((facts["parsed_files"], facts["unparsed_files"]), (0, 125))
        self.assertEqual(len(facts["files"]), 100)
        self.assertEqual(facts["files_omitted"], 25)
        self.assertEqual(len(facts["records"]), 100)
        self.assertEqual(facts["records_omitted"], 300)
        self.assertTrue(all(len(row["file"]) <= 240 and "\n" not in row["file"]
                            for row in facts["files"]))
        self.assertEqual(len(diagnostic.splitlines()), 1)
        self.assertLess(len(diagnostic), 300)
        self.assertNotIn("xxxx", diagnostic)

    def test_nested_osv_corruption_keeps_usable_records(self):
        good = only(_native_capture("osv-scanner")["results"])
        good_package = only(good["packages"])
        cases = [
            {"source": {"path": "/src/bad.lock"}, "packages": bad}
            for bad in (None, {}, "private scanner text")
        ] + [
            {"source": {"path": "/src/bad.lock"}, "packages": [bad]}
            for bad in (None, [], {"package": []}, {**good_package, "vulnerabilities": None},
                        {**good_package, "vulnerabilities": {}},
                        {**good_package, "vulnerabilities": [None, {}]})
        ]
        for bad in cases:
            with self.subTest(bad=bad):
                findings, disposition, diagnostic = self._ingest(
                    "osv-scanner", {"results": [bad, good]})
                self.assertEqual(len(findings), 1)
                self.assertEqual(only(findings)["location"]["file"], "app.lock")
                self.assertEqual(disposition["status"], "ok")
                facts = disposition["file_coverage"]
                self.assertEqual((facts["parsed_files"], facts["unparsed_files"]), (1, 1))
                self.assertEqual(facts["files"], [{"file": "bad.lock", "reason": "parse_error"}])
                self.assertIn("partial capture", diagnostic)

    def test_nested_roslyn_corruption_keeps_usable_records(self):
        good = only(only(_native_capture("roslyn-secguard")["runs"])["results"])
        cases = ([{"results": value} for value in (None, {}, "private scanner text")]
                 + [{"results": [value, good]} for value in (
                     None, [], "private scanner text", {"ruleId": None},
                     {**good, "locations": {}}, {**good, "locations": "invalid"},
                     {**good, "locations": [None]},
                     {**good, "locations": [{"physicalLocation": "invalid"}]},
                     {**good, "locations": [{"physicalLocation": {"artifactLocation": []}}]},
                 )])
        for bad in cases:
            with self.subTest(bad=bad):
                payload = {"runs": [bad, {"results": [good]}]}
                findings, disposition, diagnostic = self._ingest("roslyn-secguard", payload)
                self.assertTrue(findings)
                self.assertTrue(all(f["tool_evidence"]["rule_id"] == "SCS0002" for f in findings))
                self.assertEqual(disposition["status"], "ok")
                self.assertEqual(disposition["file_coverage"]["status"], "partial")
                self.assertIn("partial capture", diagnostic)
                self.assertNotIn("private scanner text", diagnostic)

    def test_a_bad_record_does_not_erase_findings_from_the_same_file(self):
        for tool in ("osv-scanner", "roslyn-secguard"):
            payload = _native_capture(tool)
            if tool == "osv-scanner":
                only(only(payload["results"])["packages"])["vulnerabilities"].append(None)
            else:
                results = only(payload["runs"])["results"]
                results.append({**only(results), "ruleId": None})
            with self.subTest(tool=tool):
                findings, disposition, _ = self._ingest(tool, payload)
                self.assertEqual(len(findings), 1)
                facts = disposition["file_coverage"]
                self.assertEqual((facts["parsed_files"], facts["unparsed_files"]), (0, 1))
                self.assertEqual(facts["unlocated_records"], 0)



# ---- #3845: malformed records and nothing readable -----------------------------------------

_LOCK = {"path": "/src/x.lock"}
# (tool, what is wrong, the capture, its malformed records). The issue's eight.
NOTHING_READABLE = (
    ("roslyn-secguard", "a run that is null", {"runs": [None]}, 1),
    ("roslyn-secguard", "two runs, neither an object", {"runs": ["private scanner text", None]}, 2),
    ("roslyn-secguard", "results that are false", {"runs": [{"results": False}]}, 1),
    ("roslyn-secguard", "a result that is null", {"runs": [{"results": [None]}]}, 1),
    ("roslyn-secguard", "a result with a null ruleId", {"runs": [{"results": [{"ruleId": None}]}]}, 1),
    ("osv-scanner", "a result that is null", {"results": [None]}, 1),
    ("osv-scanner", "a package that is null", {"results": [{"source": _LOCK, "packages": [None]}]}, 1),
    ("osv-scanner", "a vulnerability that is null", {"results": [{"source": _LOCK, "packages": [
        {"package": {"name": "p"}, "vulnerabilities": [None]}]}]}, 1),
    # The same fault by other spellings: a record with one part that cannot be read
    # and nothing else in it was not read either.
    ("osv-scanner", "a result with no source and no packages",
     {"results": [{"source": None, "packages": []}]}, 1),
    ("osv-scanner", "a vulnerability with no id", {"results": [{"source": _LOCK, "packages": [
        {"package": {"name": "p"}, "vulnerabilities": [{"summary": "private scanner text"}]}]}]}, 1),
    # #3910: a run with no `results` is malformed for this adapter too.
    ("roslyn-secguard", "a run with no results key, beside a null run", {"runs": [None, {}]}, 2),
    ("roslyn-secguard", "a run with no results key", {"runs": [{}]}, 1),
    ("roslyn-secguard", "a result whose location cannot be read", {"runs": [{"results": [
        {"ruleId": "SCS0002", "locations": [{"physicalLocation": "private scanner text"}]}]}]}, 1),
)
# Malformed records beside a record that WAS read and led to no finding. Partial, as
# #2105 has it: (tool, what was read, the capture).
READ_WITHOUT_A_FINDING = (
    ("roslyn-secguard", "a run with no results", {"runs": [None, {"results": []}]}),
    ("roslyn-secguard", "a compiler diagnostic, dropped by policy",
     {"runs": [{"results": [None, {"ruleId": "CS0168"}]}]}),
    ("roslyn-secguard", "an SCS result with no location, dropped by policy",
     {"runs": [{"results": [None, {"ruleId": "SCS0002"}]}]}),
    ("osv-scanner", "a lockfile with no packages",
     {"results": [None, {"source": _LOCK, "packages": []}]}),
    ("osv-scanner", "a package with no advisory", {"results": [{"source": _LOCK, "packages": [
        None, {"package": {"name": "p"}, "vulnerabilities": []}]}]}),
)
NATIVE_EMPTY = (("osv-scanner", {"results": []}), ("roslyn-secguard", {"runs": [{"results": []}]}))
NATIVE_TORN = {"osv-scanner": b'{"results": [', "roslyn-secguard": b'{"runs": [{"results": ['}


class TestACaptureWithNothingReadable(unittest.TestCase):
    """#3845: an osv-scanner or roslyn-secguard capture with malformed records and not
    one readable record was `empty` with partial coverage (#2105): gate PASS, CI gate
    exit 0, only certification withheld. A selected scanner wrote output nobody could
    read and the run passed. It is `failed`, as torn JSON is. With any readable record
    beside the malformed ones nothing changes."""

    def _ingest(self, tool, raw):
        with tempfile.TemporaryDirectory() as directory:
            (Path(directory) / (tool + ".json")).write_bytes(raw)
            stderr = io.StringIO()
            with contextlib.redirect_stderr(stderr):
                findings, dispositions = ingest.ingest_dir_detailed(directory, "g1")
        return findings, dispositions, stderr.getvalue()

    def _published(self, tool, raw):
        """(findings, the tool's disposition, the report) of a run that selected `tool`."""
        findings, dispositions, _ = self._ingest(tool, raw)
        manifest = {"selected": [tool], "produced": [tool], "missing": [], "excluded_scope": []}
        with contextlib.redirect_stderr(io.StringIO()):
            published = report.build_report(report.ReportInputs(
                run=report.RunConfig(target="t", fail_on="high", timestamp="2026-12-13T00:00:00Z"),
                findings=findings_mod.FindingSet(findings=findings, verdicts=None,
                                                 verdicts_supplied=False),
                plan=plan.PlanInputs(scout_requested=[]),
                tools=tool_axis.ToolAxis(
                    manifest=manifest,
                    tools_ran=tool_axis.tools_ran_from_dispositions(dispositions),
                    dispositions=dispositions)))
        return findings, dispositions[tool], published

    def _as_a_reader_sees_it(self, tool, raw):
        """What a reader of the report sees: (gate, certified, how coverage diverged)."""
        _findings, _disposition, published = self._published(tool, raw)
        return (published["summary"]["gate"], published["summary"]["coverage_certified"],
                published["meta"]["coverage"]["divergence"]["tools"])

    def _ci_gate(self, tool, raw):
        """(exit code, everything said) of the CI gate on one capture of `tool`."""
        with tempfile.TemporaryDirectory() as directory:
            captures = Path(directory) / "captures"
            captures.mkdir()
            (captures / (tool + ".json")).write_bytes(raw)
            manifest = Path(directory) / "manifest.json"
            manifest.write_text(json.dumps({"selected": [tool], "produced": [tool], "missing": []}))
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = gate.main(["--tools-dir", str(captures), "--manifest", str(manifest)])
        return code, out.getvalue() + err.getvalue()

    def test_the_capture_is_failed_with_a_named_reason_and_its_facts_are_kept(self):
        for tool, label, document, malformed in NOTHING_READABLE:
            with self.subTest(tool=tool, capture=label):
                findings, dispositions, diagnostic = self._ingest(tool, json.dumps(document).encode())
                disposition = dispositions[tool]
                reason = su.NOTHING_READABLE % malformed
                self.assertEqual(findings, [])
                self.assertEqual((disposition["status"], disposition["findings"], disposition["reason"]),
                                 ("failed", 0, reason))
                facts = disposition["file_coverage"]
                self.assertEqual(facts["coverage_lost"], reason)
                self.assertEqual((facts["malformed_records"], facts["parsed_files"]), (malformed, 0))
                self.assertEqual(len(facts["records"]), malformed)
                # One line, and nothing of the capture in it or in the disposition.
                self.assertEqual(diagnostic, "%s: %s\n" % (tool, reason))
                self.assertNotIn("private scanner text", diagnostic + json.dumps(disposition))
                self.assertEqual(ingest.lost_required_coverage({"selected": [tool]}, dispositions),
                                 {tool: {"kind": "unusable", "reason": reason}})

    def test_the_run_is_inconclusive_and_uncertified_as_for_torn_json(self):
        for tool, label, document, malformed in NOTHING_READABLE:
            with self.subTest(tool=tool, capture=label):
                torn = self._as_a_reader_sees_it(tool, NATIVE_TORN[tool])
                self.assertEqual(torn, ("INCONCLUSIVE", False, {tool: "produced_unusable"}))
                _findings, _disposition, published = self._published(
                    tool, json.dumps(document).encode())
                summary, coverage = published["summary"], published["meta"]["coverage"]
                self.assertEqual((summary["gate"], summary["coverage_certified"],
                                  coverage["divergence"]["tools"]), torn)
                self.assertEqual(coverage["adapters"][tool]["reason"],
                                 su.NOTHING_READABLE % malformed)
                self.assertEqual(published["findings"], [])
                self.assertNotIn("private scanner text", json.dumps(published))

    def test_the_ci_gate_exits_2_as_for_torn_json(self):
        for tool, label, document, malformed in NOTHING_READABLE:
            with self.subTest(tool=tool, capture=label):
                torn, _ = self._ci_gate(tool, NATIVE_TORN[tool])
                code, said = self._ci_gate(tool, json.dumps(document).encode())
                self.assertEqual((torn, code), (2, 2), said)
                self.assertIn("security-gate: scanner coverage incomplete:", said)
                self.assertIn("  - %s: %s" % (tool, su.NOTHING_READABLE % malformed), said)
                self.assertNotIn("private scanner text", said)

    def test_a_valid_report_with_no_results_is_still_a_certified_pass(self):
        for tool, document in NATIVE_EMPTY:
            with self.subTest(tool=tool, capture=document):
                raw = json.dumps(document).encode()
                findings, disposition, published = self._published(tool, raw)
                self.assertEqual((findings, disposition["status"]), ([], "empty"))
                self.assertNotIn("reason", disposition)
                self.assertEqual(disposition["file_coverage"]["status"], "complete")
                self.assertNotIn("coverage_lost", disposition["file_coverage"])
                self.assertEqual((published["summary"]["gate"],
                                  published["summary"]["coverage_certified"]), ("PASS", True))
                code, said = self._ci_gate(tool, raw)
                self.assertEqual(code, 0, said)

    def test_a_record_read_without_a_finding_keeps_the_capture_partial(self):
        """ "Readable" is not "led to a finding". Each capture has malformed records
        and one record the adapter read to its end; it is partial, as before."""
        for tool, label, document in READ_WITHOUT_A_FINDING:
            with self.subTest(tool=tool, read=label):
                raw = json.dumps(document).encode()
                findings, disposition, published = self._published(tool, raw)
                self.assertEqual((findings, disposition["status"]), ([], "empty"))
                self.assertNotIn("reason", disposition)
                facts = disposition["file_coverage"]
                self.assertEqual((facts["status"], facts["malformed_records"]), ("partial", 1))
                self.assertNotIn("coverage_lost", facts)
                self.assertEqual((published["summary"]["gate"],
                                  published["summary"]["coverage_certified"]), ("PASS", False))
                code, said = self._ci_gate(tool, raw)
                self.assertEqual(code, 0, said)
                self.assertIn("partial file coverage", said)

    def test_a_finding_beside_malformed_records_is_kept_and_the_capture_is_partial(self):
        for tool, key in (("osv-scanner", "results"), ("roslyn-secguard", "runs")):
            with self.subTest(tool=tool):
                document = _native_capture(tool)
                document[key] = [None, *document[key]]
                findings, dispositions, _diagnostic = self._ingest(
                    tool, json.dumps(document).encode())
                disposition = dispositions[tool]
                self.assertEqual(only(findings)["severity"], "HIGH")
                self.assertEqual(disposition["status"], "ok")
                self.assertNotIn("reason", disposition)
                self.assertEqual(disposition["file_coverage"]["status"], "partial")
                self.assertNotIn("coverage_lost", disposition["file_coverage"])

    def test_a_finding_is_a_readable_record_whatever_is_malformed_around_it(self):
        """The innermost case: the one record read is a finding, and its own package,
        lockfile or run holds a malformed record too, so no record above it is clean."""
        osv = _native_capture("osv-scanner")
        only(only(osv["results"])["packages"])["vulnerabilities"].append(None)
        roslyn = _native_capture("roslyn-secguard")
        only(roslyn["runs"])["results"].append({"ruleId": None})
        for tool, document in (("osv-scanner", osv), ("roslyn-secguard", roslyn)):
            with self.subTest(tool=tool):
                raw = json.dumps(document).encode()
                findings, dispositions, _diagnostic = self._ingest(tool, raw)
                disposition = dispositions[tool]
                self.assertEqual(only(findings)["severity"], "HIGH")
                self.assertEqual((disposition["status"], disposition["findings"]), ("ok", 1))
                self.assertNotIn("reason", disposition)
                facts = disposition["file_coverage"]
                self.assertEqual((facts["status"], facts["malformed_records"]), ("partial", 1))
                self.assertNotIn("coverage_lost", facts)
                self.assertEqual(ingest.lost_required_coverage({"selected": [tool]}, dispositions), {})
                # The CI gate fails on the HIGH finding, not on lost coverage.
                code, said = self._ci_gate(tool, raw)
                self.assertEqual(code, 1, said)
                self.assertNotIn("scanner coverage incomplete", said)

    def test_a_readable_record_is_one_with_nothing_malformed_in_it_at_any_depth(self):
        coverage = su.CaptureCoverage()
        seen = []
        for index, outer in coverage.each(["clean", "bad", "clean with a bad child", "skipped"]):
            seen.append(index)
            if outer == "bad":
                coverage.malformed("outer[%d]" % index, "expected_object")
                continue
            if outer == "skipped":
                continue
            for _inner_index, inner in coverage.each(["ok", None] if "child" in outer else ["ok"]):
                if inner is None:
                    coverage.malformed("outer[%d].inner" % index, "expected_object")
        self.assertEqual(seen, [0, 1, 2, 3])
        # outer[0] and its child, outer[2]'s clean child, and outer[3]: read to its
        # end by a `continue`. Not outer[1], and not outer[2], whose child was bad.
        self.assertEqual((coverage.readable_records, coverage.malformed_records), (4, 2))
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertNotIn("coverage_lost", coverage.finish("tool"))

    def test_no_record_at_all_is_a_complete_capture(self):
        coverage = su.CaptureCoverage()
        for _index, _item in coverage.each([]):
            self.fail("nothing to read")
        self.assertEqual((coverage.readable_records, coverage.malformed_records), (0, 0))
        facts = coverage.finish("tool")
        self.assertEqual(facts["status"], "complete")
        self.assertNotIn("coverage_lost", facts)

# ---- #3842: a SARIF capture that cannot be read whole ------------------------------------

# Documents that are not a SARIF log with a list of runs. The first five are the ones
# #3842 names; the rest are the same fault by another spelling.
NO_RUNS = (
    ("runs missing", {}),
    ("runs null", {"runs": None}),
    ("runs false", {"runs": False}),
    ("runs an object", {"runs": {}}),
    ("runs a string", {"runs": "private capture"}),
    ("runs missing beside other keys", {"version": "2.1.0", "$schema": "private capture"}),
    ("runs an object that looks like a run", {"runs": {"results": []}}),
    ("runs true", {"runs": True}),
    ("runs zero", {"runs": 0}),
    ("a list and no log", []),
    ("a list of runs and no log", [{"results": []}]),
    ("a string and no log", "private capture"),
    ("false and no log", False),
    ("null and no log", None),
    ("zero and no log", 0),
)
NAMED_IN_3842 = NO_RUNS[:5]
NO_RUNS_MESSAGE = "expected an object with a runs array"

_READABLE = {
    "ruleId": "R1", "level": "error", "message": {"text": "a finding"},
    "locations": [{"physicalLocation": {
        "artifactLocation": {"uri": "app.py"}, "region": {"startLine": 3}}}]}


def _one_run(*results):
    return {"runs": [{"results": list(results)}]}


def _result_at(run, result):
    """`runs[R].results[N]`, the place a refusal names. Built here, because the rule
    against unguarded indexing (test_no_unguarded_parse_index) reads these files as
    text and takes the place's own brackets for an index into a parse result."""
    return "runs[%d].results[%d]" % (run, result)


def _failed_at(run, invocation):
    """What a refusal says of a run whose own scanner calls it failed. Built for the
    same reason as `_result_at`."""
    return "the scanner reported a failed execution at runs[%d].invocations[%d]" % (
        run, invocation)


# One level down: a list of runs is there, and a part of it cannot be read. A run or a
# result that was not an object, and a `results` that was not a list, were passed over
# and said nothing. A run whose rules cannot be indexed failed, with Python's error text
# as the reason. A result that could not be converted was skipped, and the capture's
# rule id and the error were printed. A `message` that was the empty string or an empty
# list converted, titled by its rule id.
NESTED = (
    ("a run that is null", {"runs": [None]}, "expected an object at runs[0]"),
    ("a run that is false", {"runs": [False]}, "expected an object at runs[0]"),
    ("a run that is a string", {"runs": ["private capture"]}, "expected an object at runs[0]"),
    ("a run that is a list", {"runs": [[]]}, "expected an object at runs[0]"),
    ("a run that is null after a readable one", {"runs": [{"results": [_READABLE]}, None]},
     "expected an object at runs[1]"),
    ("results null", {"runs": [{"results": None}]}, "expected an array at runs[0].results"),
    ("results false", {"runs": [{"results": False}]}, "expected an array at runs[0].results"),
    ("results an object", {"runs": [{"results": {}}]}, "expected an array at runs[0].results"),
    ("results a string", {"runs": [{"results": "private capture"}]},
     "expected an array at runs[0].results"),
    ("results a string in the second run", {"runs": [{"results": []}, {"results": "x"}]},
     "expected an array at runs[1].results"),
    # #3906: a log with no run, and a run with no `results` key. Each read as a scan
    # that found nothing, and was certified.
    ("no run at all", {"runs": []}, "expected at least one run"),
    ("no run at all, in a whole log", {"version": "2.1.0", "$schema": "x", "runs": []},
     "expected at least one run"),
    ("a run with no results key", {"runs": [{}]}, "expected an array at runs[0].results"),
    ("a run with a tool and no results key",
     {"runs": [{"tool": {"driver": {"name": "private capture", "rules": []}}}]},
     "expected an array at runs[0].results"),
    ("a second run with no results key", {"runs": [{"results": []}, {"tool": {}}]},
     "expected an array at runs[1].results"),
    ("a result that is null", _one_run(None), "expected an object at " + _result_at(0, 0)),
    ("a result that is a number", _one_run(123), "expected an object at " + _result_at(0, 0)),
    ("a result that is a string", _one_run("private capture"),
     "expected an object at " + _result_at(0, 0)),
    ("a result that is a list", _one_run([]), "expected an object at " + _result_at(0, 0)),
    ("a result that is null after a readable one", _one_run(_READABLE, None),
     "expected an object at " + _result_at(0, 1)),
    ("a run whose tool is null", {"runs": [{"tool": None, "results": []}]},
     "could not read runs[0]"),
    ("a run whose rules are a number",
     {"runs": [{"tool": {"driver": {"rules": 7}}, "results": []}]}, "could not read runs[0]"),
    # An object, and still not a result this converter can convert.
    ("a result whose location is null",
     _one_run({"ruleId": "private capture", "locations": [None]}),
     "could not read " + _result_at(0, 0)),
    ("a result whose physical location is a string",
     _one_run(_READABLE, dict(_READABLE, locations=[{"physicalLocation": "private capture"}])),
     "could not read " + _result_at(0, 1)),
    # #3833 names these two. They were dropped with a stderr line; since #3842 they
    # fail the capture, which that issue allows, and here they are pinned.
    ("a result whose location is a number", _one_run(dict(_READABLE, locations=[7])),
     "could not read " + _result_at(0, 0)),
    ("a result whose physical location is a number",
     _one_run(_READABLE, dict(_READABLE, locations=[{"physicalLocation": 5}])),
     "could not read " + _result_at(0, 1)),
    ("a result whose message is a string",
     _one_run({"ruleId": "R1", "message": "private capture"}),
     "could not read " + _result_at(0, 0)),
    ("a result whose rule id is null", _one_run({"ruleId": None}),
     "could not read " + _result_at(0, 0)),
    ("a result whose rule id is an object", _one_run({"ruleId": {"id": "private capture"}}),
     "could not read " + _result_at(0, 0)),
    # A `message` that has a value is an object. A non-empty string failed the capture
    # and the empty one did not (#3844 gate run 1); nor did an empty list.
    ("a result whose message is the empty string", _one_run({"ruleId": "R1", "message": ""}),
     "could not read " + _result_at(0, 0)),
    ("a result whose message is an empty list",
     _one_run(_READABLE, {"ruleId": "R1", "message": []}), "could not read " + _result_at(0, 1)),
)
_SAID_FAILED, _SAID_FINE = {"executionSuccessful": False}, {"executionSuccessful": True}
# A capture that reads well, whose scanner says the run failed. The converter never
# read the field, so a failed run with no results was a clean scan (#3844 review).
FAILED_RUNS = (
    ("a failed run with no results key", {"runs": [{"invocations": [_SAID_FAILED]}]},
     _failed_at(0, 0)),
    ("a failed run with an empty results list",
     {"runs": [{"invocations": [_SAID_FAILED], "results": []}]}, _failed_at(0, 0)),
    ("a failed run with a readable result",
     {"runs": [{"invocations": [_SAID_FAILED], "results": [_READABLE]}]}, _failed_at(0, 0)),
    ("the second of two invocations failed",
     {"runs": [{"invocations": [_SAID_FINE, _SAID_FAILED], "results": []}]}, _failed_at(0, 1)),
    ("the second of two runs failed",
     {"runs": [{"invocations": [_SAID_FINE], "results": []},
               {"invocations": [_SAID_FAILED], "results": []}]}, _failed_at(1, 0)),
)
# Every capture this converter refuses, with what it says about it.
REFUSED = (tuple((label, document, NO_RUNS_MESSAGE) for label, document in NO_RUNS)
           + NESTED + FAILED_RUNS)
SARIF_TOOLS = sorted(legacy.LEGACY_SARIF_TOOLS)

TRIVY_CLEAN = {"version": "2.1.0", "runs": [{
    "tool": {"driver": {"name": "Trivy", "rules": []}}, "results": []}]}
TRIVY_VULNERABLE = {"version": "2.1.0", "runs": [{
    "tool": {"driver": {"name": "Trivy", "rules": [{
        "id": "CVE-2099-1",
        "properties": {"security-severity": "9.8",
                       "tags": ["vulnerability", "security", "CRITICAL"]}}]}},
    "results": [{
        "ruleId": "CVE-2099-1", "level": "error",
        "message": {"text": "Package: left-pad\nInstalled Version: 1.0.0\n"
                            "Vulnerability CVE-2099-1"},
        "locations": [{"physicalLocation": {
            "artifactLocation": {"uri": "package-lock.json"},
            "region": {"startLine": 1}}}]}]}]}
TORN = b'{"runs": [{"results": ['


def _reason(tool, message):
    return "unparseable: %s: %s" % (tool, message)


class TestSarifCaptureThatCannotBeRead(unittest.TestCase):
    """#3842: a capture with no list of runs read as a log with no runs, and a run, a
    `results` or a result that could not be read was passed over. Either way the adapter
    could be recorded `empty`, and a selected scanner whose output nobody could read
    certified a clean scan. Such a capture is malformed, as torn JSON is: none of it is
    used. Nor is a capture whose own scanner says the run failed."""

    def _ingest(self, tool, raw):
        with tempfile.TemporaryDirectory() as directory:
            (Path(directory) / (tool + ".sarif")).write_bytes(raw)
            stderr = io.StringIO()
            with contextlib.redirect_stderr(stderr):
                findings, dispositions = ingest.ingest_dir_detailed(directory, "g1")
        return findings, dispositions, stderr.getvalue()

    def _report(self, tool, findings, dispositions, verdicts=None):
        """The report of a run that selected `tool`, whose runner wrote its output."""
        manifest = {"selected": [tool], "produced": [tool], "missing": [],
                    "excluded_scope": []}
        with contextlib.redirect_stderr(io.StringIO()):
            return report.build_report(report.ReportInputs(
                run=report.RunConfig(target="t", fail_on="high",
                                     timestamp="2026-12-07T00:00:00Z"),
                findings=findings_mod.FindingSet(
                    findings=findings, verdicts=verdicts,
                    verdicts_supplied=verdicts is not None),
                plan=plan.PlanInputs(scout_requested=[]),
                tools=tool_axis.ToolAxis(
                    manifest=manifest,
                    tools_ran=tool_axis.tools_ran_from_dispositions(dispositions),
                    dispositions=dispositions)))

    def _gate_and_coverage(self, tool, raw):
        """(gate, certified, how the tool's coverage diverged) for one capture."""
        findings, dispositions, _ = self._ingest(tool, raw)
        published = self._report(tool, findings, dispositions)
        return (published["summary"]["gate"], published["summary"]["coverage_certified"],
                published["meta"]["coverage"]["divergence"]["tools"])

    def _ci_gate(self, tool, raw):
        """(exit code, everything said) of the CI gate on one capture of `tool`."""
        with tempfile.TemporaryDirectory() as directory:
            captures = Path(directory) / "captures"
            captures.mkdir()
            (captures / (tool + ".sarif")).write_bytes(raw)
            manifest = Path(directory) / "manifest.json"
            manifest.write_text(json.dumps(
                {"selected": [tool], "produced": [tool], "missing": []}))
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = gate.main(["--tools-dir", str(captures), "--manifest", str(manifest)])
        return code, out.getvalue() + err.getvalue()

    def test_the_table_holds_the_shapes_it_is_said_to_hold(self):
        self.assertEqual([document for _label, document in NAMED_IN_3842],
                         [{}, {"runs": None}, {"runs": False}, {"runs": {}},
                          {"runs": "private capture"}])
        labels = [label for label, _document, _message in REFUSED]
        self.assertEqual(len(labels), len(set(labels)))
        self.assertEqual((len(NO_RUNS), len(NESTED), len(FAILED_RUNS)), (15, 31, 5))

    def test_the_converter_refuses_the_capture_and_names_the_place(self):
        for tool in SARIF_TOOLS:
            for label, document, message in REFUSED:
                with self.subTest(tool=tool, document=label):
                    stderr = io.StringIO()
                    with contextlib.redirect_stderr(stderr), \
                            self.assertRaises(ValueError) as refused:
                        su.sarif_to_findings(document, tool, "g1", su.PREFIX[tool])
                    # Fixed words, our own adapter name and a place: nothing of the
                    # capture's, and nothing printed on the way.
                    self.assertEqual(str(refused.exception), "%s: %s" % (tool, message))
                    self.assertEqual(stderr.getvalue(), "")

    def test_every_sarif_adapter_records_the_capture_as_failed_and_uses_none_of_it(self):
        for tool in SARIF_TOOLS:
            for label, document, message in REFUSED:
                with self.subTest(tool=tool, document=label):
                    findings, dispositions, diagnostic = self._ingest(
                        tool, json.dumps(document).encode())
                    # Not even the readable results beside the unreadable one.
                    self.assertEqual(findings, [])
                    self.assertEqual(dispositions, {tool: {
                        "status": "failed", "findings": 0, "reason": _reason(tool, message)}})
                    self.assertEqual(len(diagnostic.splitlines()), 1, diagnostic)
                    self.assertIn("ingest error", diagnostic)
                    self.assertIn(tool + ".sarif", diagnostic)
                    self.assertNotIn("private capture", diagnostic)
                    # The one definition of lost coverage the CI gate and the report share.
                    manifest = {"selected": [tool], "produced": [tool], "missing": []}
                    self.assertEqual(ingest.lost_required_coverage(manifest, dispositions), {
                        tool: {"kind": "unusable", "reason": _reason(tool, message)}})

    def test_a_selected_scanner_with_such_a_capture_is_inconclusive_and_uncertified(self):
        for tool in SARIF_TOOLS:
            torn = self._gate_and_coverage(tool, TORN)
            self.assertEqual(torn, ("INCONCLUSIVE", False, {tool: "produced_unusable"}))
            for label, document, message in REFUSED:
                with self.subTest(tool=tool, document=label):
                    findings, dispositions, _ = self._ingest(
                        tool, json.dumps(document).encode())
                    published = self._report(tool, findings, dispositions)
                    summary, coverage = published["summary"], published["meta"]["coverage"]
                    # The disposition of torn JSON, in every part a reader of the report
                    # sees.
                    self.assertEqual((summary["gate"], summary["coverage_certified"],
                                      coverage["divergence"]["tools"]), torn)
                    self.assertEqual(coverage["adapters"][tool]["reason"],
                                     _reason(tool, message))
                    self.assertEqual(published["findings"], [])
                    self.assertNotIn("private capture", json.dumps(published))

    def test_the_ci_gate_does_not_pass_on_such_a_capture(self):
        for tool in SARIF_TOOLS:
            torn, _ = self._ci_gate(tool, TORN)
            clean, _ = self._ci_gate(tool, json.dumps(TRIVY_CLEAN).encode())
            self.assertEqual((torn, clean), (2, 0), tool)
            for label, document, message in REFUSED:
                with self.subTest(tool=tool, document=label):
                    code, said = self._ci_gate(tool, json.dumps(document).encode())
                    self.assertEqual(code, torn, said)
                    self.assertIn("security-gate: scanner coverage incomplete:", said)
                    self.assertIn("  - %s: %s" % (tool, _reason(tool, message)), said)
                    self.assertNotIn("private capture", said)

    def test_a_log_with_no_results_is_still_a_clean_scan(self):
        # #3906: the clean scan is one run with an empty list of results, which is
        # what each scanner on this converter writes for a clean target. A log with no
        # run, and a run that leaves `results` out, used to be read here as clean too;
        # they are in `NESTED` now.
        # A run that says it succeeded, or says nothing, is read as it always was. So is
        # a flag that is not the boolean `false`: only the scanner's own word counts. So
        # is an `invocations` that is no list, a number included: nothing is iterated.
        said_nothing = [{"invocations": value, "results": []} for value in (
            [_SAID_FINE], [], [{}], [{"executionSuccessful": None}],
            [{"executionSuccessful": "false"}], [{"executionSuccessful": 0}], [None], "none",
            7)]
        for label, document in (("a run with no results", TRIVY_CLEAN),
                                ("two runs with no results", {"runs": [{"results": []}] * 2}),
                                ("runs that do not say they failed", {"runs": said_nothing})):
            with self.subTest(document=label):
                findings, dispositions, diagnostic = self._ingest(
                    "trivy", json.dumps(document).encode())
                self.assertEqual((findings, diagnostic), ([], ""))
                self.assertEqual(dispositions, {"trivy": {"status": "empty", "findings": 0}})
                published = self._report("trivy", findings, dispositions)
                self.assertEqual((published["summary"]["gate"],
                                  published["summary"]["coverage_certified"],
                                  published["meta"]["coverage"]["divergence"]["tools"]),
                                 ("PASS", True, {}))

    def test_a_readable_log_converts_as_it_did(self):
        # What the stricter reading must not cost: a result with no location, one with
        # no rule id, and bandit's noise rule beside a real one.
        plain = _one_run(_READABLE, {"ruleId": "R2", "message": {"text": "no location"}},
                         {"message": {"text": "no rule id"}})
        for tool in SARIF_TOOLS:
            with self.subTest(tool=tool):
                found = su.sarif_to_findings(plain, tool, "g1", su.PREFIX[tool])
                self.assertEqual([(f["location"]["file"], f["tool_evidence"]["rule_id"])
                                  for f in found],
                                 [("app.py", "R1"), ("", "R2"), ("", None)])
        noise = _one_run(dict(_READABLE, ruleId="B101"), _READABLE)
        self.assertEqual([f["tool_evidence"]["rule_id"]
                          for f in su.sarif_to_findings(noise, "bandit", "g1", "BN")], ["R1"])
        # A result with no message is titled by its rule: the key left out, an object
        # with no text, or null (which #3825 pins for Trivy). Only a `message` that has
        # a value and is not an object fails the capture.
        untitled = _one_run({"ruleId": "R3"}, {"ruleId": "R4", "message": {}},
                            {"ruleId": "R5", "message": None})
        for tool in SARIF_TOOLS:
            with self.subTest(tool=tool, document="no message"):
                self.assertEqual([f["title"] for f in su.sarif_to_findings(
                    untitled, tool, "g1", su.PREFIX[tool])], ["R3", "R4", "R5"])

    def test_a_vulnerable_capture_still_fails_the_gate(self):
        findings, dispositions, _ = self._ingest("trivy", json.dumps(TRIVY_VULNERABLE).encode())
        self.assertEqual(dispositions, {"trivy": {"status": "ok", "findings": 1}})
        self.assertEqual(only(findings)["severity"], "CRITICAL")
        # The advisor's answer for the one slot the finding is queued under.
        asked = [dict(finding) for finding in findings]
        advisory_groups.assign(asked)
        entries, cut = evidence.verify_queue_and_cut(asked)
        self.assertEqual(cut, [])
        slot = only(entries)
        answer = {"finding_id": slot["asks"], "covers": slot["covers"],
                  "verdict": "CONFIRMED", "reasoning": "the lock pins this release"}
        published = self._report("trivy", findings, dispositions, {slot["queue_id"]: answer})
        self.assertEqual(published["summary"]["gate"], "FAIL")
        self.assertEqual(published["meta"]["coverage"]["divergence"]["tools"], {})
        self.assertEqual(only(published["findings"])["severity"], "CRITICAL")



# ---- #3833: a wrong-typed value inside a well-formed location --------------------------------

_LEFT_OUT = object()


def _located(uri="app.py", start=3):
    """A HIGH result (`level: error`) located by `uri` and `start`; `_LEFT_OUT` for
    either leaves its key out of the capture."""
    artifact = {} if uri is _LEFT_OUT else {"uri": uri}
    region = {} if start is _LEFT_OUT else {"startLine": start}
    return {"ruleId": "R1", "level": "error", "message": {"text": "a finding"},
            "locations": [{"physicalLocation": {"artifactLocation": artifact, "region": region}}]}


#: A `uri` that is there and is no string.
NOT_A_PATH = (12, 1.5, True, False, ["app.py"], {"path": "private capture"})
#: A `startLine` that is no positive whole number.
NOT_A_LINE = ("3", "private capture", 0, -4, 2.5, True, [3], {"line": 3})


class TestAWrongTypedValueInALocation(unittest.TestCase):
    """#3833: `sarif_to_findings` put a location's `uri` and `startLine` into the
    finding as written, so `location.file` could be 12 and `line_start` a string. The
    report schema allows neither. The finding is the scanner's: it is kept at its
    own severity, with no file or no line in place of that value, and the capture is
    not failed for it. A location that is not an object at all still fails the
    capture (#3842; the two rows in `NESTED`)."""

    _ingest = TestSarifCaptureThatCannotBeRead._ingest
    _report = TestSarifCaptureThatCannotBeRead._report
    _ci_gate = TestSarifCaptureThatCannotBeRead._ci_gate

    def _one(self, tool, result):
        """The one finding of a capture that holds `result`, and its disposition."""
        findings, dispositions, _said = self._ingest(tool, json.dumps(_one_run(result)).encode())
        self.assertEqual((dispositions[tool]["status"], dispositions[tool]["findings"]), ("ok", 1))
        self.assertNotIn("reason", dispositions[tool])
        return only(findings), dispositions

    def test_a_uri_that_is_no_string_keeps_the_finding_with_no_file(self):
        for tool in SARIF_TOOLS:
            for uri in NOT_A_PATH:
                with self.subTest(tool=tool, uri=uri):
                    finding, _dispositions = self._one(tool, _located(uri=uri))
                    self.assertEqual(finding["location"], {"file": "", "line_start": 3})
                    self.assertEqual(finding["severity"], "HIGH")
                    self.assertEqual(finding["tool_evidence"]["rule_id"], "R1")
                    # Said as SpotBugs says it of a path it cannot place.
                    self.assertEqual(finding["tool_evidence"]["path_resolution"], "unresolved")
                    self.assertNotIn("private capture", json.dumps(finding))

    def test_a_start_line_that_is_no_positive_whole_number_keeps_the_file(self):
        for tool in SARIF_TOOLS:
            for start in NOT_A_LINE:
                with self.subTest(tool=tool, start=start):
                    finding, _dispositions = self._one(tool, _located(start=start))
                    self.assertEqual(finding["location"], {"file": "app.py", "line_start": None})
                    self.assertEqual(finding["severity"], "HIGH")
                    self.assertNotIn("path_resolution", finding["tool_evidence"])
                    self.assertNotIn("private capture", json.dumps(finding))

    def test_both_wrong_in_one_location(self):
        finding, _dispositions = self._one("trivy", _located(uri=12, start="x"))
        self.assertEqual(finding["location"], {"file": "", "line_start": None})
        self.assertEqual(finding["tool_evidence"]["path_resolution"], "unresolved")

    def test_a_location_that_names_no_file_is_not_called_unplaceable(self):
        """Nothing was written that could not be used: `uri` left out or null, as a
        result with no location at all has always been."""
        for label, result in (("uri left out", _located(uri=_LEFT_OUT)),
                              ("uri null", _located(uri=None)),
                              ("no location", {"ruleId": "R1", "level": "error",
                                               "message": {"text": "a finding"}})):
            with self.subTest(result=label):
                finding, _dispositions = self._one("trivy", result)
                self.assertEqual(finding["location"]["file"], "")
                self.assertNotIn("path_resolution", finding["tool_evidence"])

    def test_a_well_formed_location_reads_as_it_did(self):
        for start, expected in ((3, 3), (1, 1), (10 ** 6, 10 ** 6), (_LEFT_OUT, None), (None, None)):
            with self.subTest(start=start):
                finding, _dispositions = self._one("trivy", _located(start=start))
                self.assertEqual(finding["location"], {"file": "app.py", "line_start": expected})
                self.assertNotIn("path_resolution", finding["tool_evidence"])

    def test_the_finding_still_gates_at_its_own_severity(self):
        """The ruling's first condition, with a HIGH that lost its file."""
        raw = json.dumps(_one_run(_located(uri=12))).encode()
        findings, dispositions, _said = self._ingest("trivy", raw)
        self.assertEqual(only(findings)["severity"], "HIGH")
        # The CI gate fails on the finding, and not on lost coverage.
        code, said = self._ci_gate("trivy", raw)
        self.assertEqual(code, 1, said)
        self.assertNotIn("scanner coverage incomplete", said)
        # The report gate, once the advisor has confirmed it.
        asked = [dict(finding) for finding in findings]
        advisory_groups.assign(asked)
        entries, cut = evidence.verify_queue_and_cut(asked)
        self.assertEqual(cut, [])
        slot = only(entries)
        self.assertEqual(slot["finding"]["location"], {"file": "", "line_start": 3})
        answer = {"finding_id": slot["finding"]["id"], "verdict": "CONFIRMED",
                  "reasoning": "the rule fires on this tree"}
        published = self._report("trivy", findings, dispositions, {slot["queue_id"]: answer})
        self.assertEqual(published["summary"]["gate"], "FAIL")
        self.assertEqual(only(published["findings"])["severity"], "HIGH")
        self.assertEqual(only(published["findings"])["location"]["file"], "")

    def test_the_report_counts_it_where_it_counts_unplaceable_findings(self):
        """The ruling's second condition: the existing count, and no new one."""
        # Two rules: results of one rule in one file are one finding in the report,
        # and so are two of them with no file.
        counted = _one_run(_located(uri=12), dict(_located(uri=["a"]), ruleId="R2"), _located(),
                           _located(start="x"), _located(uri=_LEFT_OUT))
        for tool in SARIF_TOOLS:
            with self.subTest(tool=tool):
                findings, dispositions, _said = self._ingest(tool, json.dumps(counted).encode())
                self.assertEqual(len(findings), 5)
                published = self._report(tool, findings, dispositions)
                self.assertEqual(published["meta"]["tools"]["unplaceable"], {tool: 2})
                for finding in published["findings"]:
                    location = finding["location"]
                    self.assertIsInstance(location["file"], str)
                    self.assertIn(type(location.get("line_start")), (int, type(None)))
        clean = _one_run(_located(), _located(start="x"))
        findings, dispositions, _said = self._ingest("trivy", json.dumps(clean).encode())
        self.assertEqual(self._report("trivy", findings, dispositions)["meta"]["tools"]["unplaceable"],
                         {})


class TestEachScannersOwnCleanReport(unittest.TestCase):
    """#3906: what stays a clean scan. Each scanner on the shared converter writes
    one run with an empty `results` list for a clean target (read from its source at
    the pinned version; the table is in `sarif_utils._runs`). The capture here is the
    scanner's own golden, as captured, with its results taken out."""

    _ingest = TestSarifCaptureThatCannotBeRead._ingest
    _report = TestSarifCaptureThatCannotBeRead._report
    _ci_gate = TestSarifCaptureThatCannotBeRead._ci_gate

    @staticmethod
    def _golden(tool):
        path = Path(__file__).resolve().parents[1] / "goldens" / "tool-raw" / (tool + ".raw")
        return json.loads(path.read_bytes())

    def test_every_golden_is_one_run_with_a_results_list(self):
        for tool in SARIF_TOOLS:
            with self.subTest(tool=tool):
                run = only(self._golden(tool)["runs"])
                self.assertIsInstance(run["results"], list)
                self.assertTrue(run["results"])

    def test_the_golden_with_its_results_taken_out_is_an_empty_scan(self):
        for tool in SARIF_TOOLS:
            with self.subTest(tool=tool):
                document = self._golden(tool)
                only(document["runs"])["results"] = []
                raw = json.dumps(document).encode()
                findings, dispositions, _said = self._ingest(tool, raw)
                self.assertEqual(findings, [])
                self.assertEqual((dispositions[tool]["status"], dispositions[tool]["findings"]),
                                 ("empty", 0))
                self.assertNotIn("reason", dispositions[tool])
                published = self._report(tool, findings, dispositions)
                self.assertEqual(published["summary"]["gate"], "PASS")
                self.assertEqual(published["meta"]["coverage"]["divergence"]["tools"], {})
                code, said = self._ci_gate(tool, raw)
                self.assertEqual(code, 0, said)

    def test_the_same_golden_with_no_run_or_no_results_key_is_not(self):
        """The two captures of the issue, made from each scanner's own log."""
        for tool in SARIF_TOOLS:
            no_run = self._golden(tool)
            no_run["runs"] = []
            no_results = self._golden(tool)
            del only(no_results["runs"])["results"]
            for label, document, message in (
                    ("no run", no_run, su.NO_RUN),
                    ("no results key", no_results, "expected an array at runs[0].results")):
                with self.subTest(tool=tool, capture=label):
                    raw = json.dumps(document).encode()
                    findings, dispositions, _said = self._ingest(tool, raw)
                    self.assertEqual(findings, [])
                    self.assertEqual(dispositions[tool], {"status": "failed", "findings": 0,
                                                          "reason": _reason(tool, message)})
                    published = self._report(tool, findings, dispositions)
                    self.assertEqual((published["summary"]["gate"],
                                      published["summary"]["coverage_certified"],
                                      published["meta"]["coverage"]["divergence"]["tools"]),
                                     ("INCONCLUSIVE", False, {tool: "produced_unusable"}))
                    code, said = self._ci_gate(tool, raw)
                    self.assertEqual(code, 2, said)
                    self.assertIn("  - %s: %s" % (tool, _reason(tool, message)), said)


class TestACaptureFromAScannerThatWasNotSelected(unittest.TestCase):
    """#3844 gate run 1. Failing the whole capture opened a way to a clean scan that
    main did not have. The report counted lost coverage for the scanners its manifest
    selected and for no others. So a Trivy capture the manifest bound and did not
    select, holding a confirmed CRITICAL beside one result that cannot be read, went
    from FAIL to a certified PASS: the capture failed, its finding went with it, and
    nobody was asked for Trivy's answer. The CI gate already refused that manifest
    ("unexpected scanner output"). The report now refuses it too, and a capture that
    could not be used is lost coverage for both, whoever selected its scanner."""

    UNSELECTED = {"selected": ["bandit"], "produced": ["bandit", "trivy"], "missing": []}
    OUT_OF_SCOPE = dict(UNSELECTED, excluded_scope=["trivy"])
    SELECTED = dict(UNSELECTED, selected=["bandit", "trivy"])
    NOT_SELECTED = "tools-manifest.json binds output from a scanner it did not select: trivy"

    CRITICAL = only(only(TRIVY_VULNERABLE["runs"])["results"])
    # The Gate 1 and Gate 4 captures, in both orders of the two results.
    UNREADABLE = (("the critical, then a result that cannot be read", (CRITICAL, None), 1),
                  ("a result that cannot be read, then the critical", (None, CRITICAL), 0))

    @staticmethod
    def _trivy(*results):
        document = json.loads(json.dumps(TRIVY_VULNERABLE))
        only(document["runs"])["results"] = list(results)
        return document

    def _run(self, manifest, captures):
        """(the report, the CI gate's exit code, what it said) for one manifest over
        these captures, with every finding they hold confirmed."""
        with tempfile.TemporaryDirectory() as directory:
            tools = Path(directory) / "captures"
            tools.mkdir()
            for name, document in captures.items():
                (tools / name).write_text(json.dumps(document))
            with contextlib.redirect_stderr(io.StringIO()):
                findings, dispositions = ingest.ingest_dir_detailed(str(tools), "g1")
            asked = [dict(finding) for finding in findings]
            advisory_groups.assign(asked)
            entries, cut = evidence.verify_queue_and_cut(asked)
            self.assertEqual(cut, [])
            verdicts = {slot["queue_id"]: {
                "finding_id": slot["asks"], "covers": slot["covers"], "verdict": "CONFIRMED",
                "reasoning": "the lock pins this release"} for slot in entries} or None
            with contextlib.redirect_stderr(io.StringIO()):
                published = report.build_report(report.ReportInputs(
                    run=report.RunConfig(target="t", fail_on="high",
                                         timestamp="2026-12-08T00:00:00Z"),
                    findings=findings_mod.FindingSet(
                        findings=findings, verdicts=verdicts,
                        verdicts_supplied=verdicts is not None),
                    plan=plan.PlanInputs(scout_requested=[]),
                    tools=tool_axis.ToolAxis(
                        manifest=manifest,
                        tools_ran=tool_axis.tools_ran_from_dispositions(dispositions),
                        dispositions=dispositions)))
            written = Path(directory) / "manifest.json"
            written.write_text(json.dumps(manifest))
            said = io.StringIO()
            with contextlib.redirect_stdout(said), contextlib.redirect_stderr(said):
                code = gate.main(["--tools-dir", str(tools), "--manifest", str(written)])
        return published, code, said.getvalue()

    def _beside_bandit(self, manifest, trivy):
        return self._run(manifest, {"bandit.sarif": TRIVY_CLEAN, "trivy.sarif": trivy})

    @staticmethod
    def _said(published):
        """(gate, certified, the tools that diverged, why the manifest is not believed)."""
        return (published["summary"]["gate"], published["summary"]["coverage_certified"],
                published["meta"]["coverage"]["divergence"]["tools"],
                published["meta"]["integrity"]["tools_manifest_invalid"])

    def test_a_capture_that_cannot_be_read_is_not_a_clean_scan_whoever_selected_it(self):
        for label, results, bad in self.UNREADABLE:
            reason = _reason("trivy", "expected an object at " + _result_at(0, bad))
            for where, manifest, said, unexpected in (
                    ("not selected", self.UNSELECTED,
                     ("INCONCLUSIVE", False, {}, self.NOT_SELECTED), True),
                    ("out of scope", self.OUT_OF_SCOPE,
                     ("INCONCLUSIVE", False, {"trivy": "produced_unusable"}, None), False),
                    ("selected", self.SELECTED,
                     ("INCONCLUSIVE", False, {"trivy": "produced_unusable"}, None), False)):
                with self.subTest(capture=label, trivy=where):
                    published, code, gate_said = self._beside_bandit(
                        manifest, self._trivy(*results))
                    self.assertEqual(self._said(published), said)
                    self.assertEqual(published["findings"], [])
                    self.assertEqual(published["meta"]["coverage"]["adapters"]["trivy"],
                                     {"status": "failed", "findings": 0, "reason": reason})
                    self.assertEqual(code, 2, gate_said)
                    self.assertIn("security-gate: scanner coverage incomplete:", gate_said)
                    self.assertIn("  - trivy: %s" % reason, gate_said)
                    self.assertEqual("  - unexpected scanner output: trivy" in gate_said,
                                     unexpected, gate_said)

    def test_a_readable_capture_from_an_unselected_scanner_is_not_certified_either(self):
        # The CI gate's rule, whatever the capture holds. Its findings are still
        # reported, and a confirmed CRITICAL still fails the gate.
        for label, trivy, gate_word, found in (
                ("vulnerable", TRIVY_VULNERABLE, "FAIL", 1), ("clean", TRIVY_CLEAN,
                                                              "INCONCLUSIVE", 0)):
            with self.subTest(capture=label):
                published, code, gate_said = self._beside_bandit(self.UNSELECTED, trivy)
                self.assertEqual(self._said(published),
                                 (gate_word, False, {}, self.NOT_SELECTED))
                self.assertEqual(len(published["findings"]), found)
                self.assertEqual(code, 2, gate_said)
                self.assertIn("  - unexpected scanner output: trivy", gate_said)

    def test_a_readable_capture_from_a_selected_or_out_of_scope_scanner_reads_as_it_did(self):
        for where, manifest in (("selected", self.SELECTED), ("out of scope", self.OUT_OF_SCOPE)):
            for label, trivy, said, code_wanted in (
                    ("vulnerable", TRIVY_VULNERABLE, ("FAIL", True, {}, None), 1),
                    ("clean", TRIVY_CLEAN, ("PASS", True, {}, None), 0)):
                with self.subTest(trivy=where, capture=label):
                    published, code, gate_said = self._beside_bandit(manifest, trivy)
                    self.assertEqual(self._said(published), said)
                    self.assertEqual(code, code_wanted, gate_said)

    def test_a_file_with_no_adapter_is_not_a_scanner_the_manifest_left_out(self):
        # A report or a note in the tools directory is ingested, has no adapter, and is
        # recorded `failed`. It is not scanner output, so it is no capture the manifest
        # failed to select and no coverage that was lost.
        manifest = {"selected": ["bandit"], "produced": ["bandit"], "missing": []}
        with tempfile.TemporaryDirectory() as directory:
            (Path(directory) / "bandit.sarif").write_text(json.dumps(TRIVY_CLEAN))
            (Path(directory) / "notes.json").write_text("{}")
            with contextlib.redirect_stderr(io.StringIO()):
                findings, dispositions = ingest.ingest_dir_detailed(directory, "g1")
        self.assertEqual(dispositions["notes"], {"status": "failed", "findings": 0,
                                                 "reason": "no registered adapter"})
        self.assertEqual(ingest.lost_required_coverage(manifest, dispositions), {})
        with contextlib.redirect_stderr(io.StringIO()):
            published = report.build_report(report.ReportInputs(
                run=report.RunConfig(target="t", fail_on="high",
                                     timestamp="2026-12-08T00:00:00Z"),
                findings=findings_mod.FindingSet(findings=findings),
                plan=plan.PlanInputs(scout_requested=[]),
                tools=tool_axis.ToolAxis(
                    manifest=manifest,
                    tools_ran=tool_axis.tools_ran_from_dispositions(dispositions),
                    dispositions=dispositions)))
        self.assertEqual(self._said(published), ("PASS", True, {}, None))

    def test_lost_coverage_names_a_failed_capture_once_and_keeps_the_selection_order(self):
        failed = {"status": "failed", "findings": 0, "reason": "unparseable: torn"}
        dispositions = {"trivy": failed, "semgrep": dict(failed), "bandit": dict(failed),
                        "gosec": {"status": "empty", "findings": 0},
                        "gitleaks": {"status": "ok", "findings": 2}}
        manifest = {"selected": ["semgrep", "gosec"], "excluded_scope": ["bandit"],
                    "produced": sorted(dispositions), "missing": []}
        unusable = {"kind": "unusable", "reason": "unparseable: torn"}
        lost = ingest.lost_required_coverage(manifest, dispositions)
        # The selected scanner first, then the others by name. A capture that was
        # used is not lost, selected or not.
        self.assertEqual(list(lost.items()),
                         [("semgrep", unusable), ("bandit", unusable), ("trivy", unusable)])
        # With no ingest there is nothing to judge a capture by.
        self.assertEqual(ingest.lost_required_coverage({"selected": [], "missing": []}, None), {})

    def test_a_scanner_the_manifest_calls_missing_is_absent_whatever_capture_is_there(self):
        # #3844 gate run 2. The manifest says Trivy produced nothing, and a capture of
        # Trivy's is there all the same and cannot be read. The manifest's word for a
        # selected scanner comes first: it is absent, named once, and is not renamed
        # by the rule for a capture nobody selected.
        manifest = {"selected": ["trivy"], "produced": [], "missing": ["trivy"]}
        published, code, gate_said = self._run(
            manifest, {"trivy.sarif": {"version": "2.1.0", "runs": False}})
        failed = published["meta"]["coverage"]["adapters"]["trivy"]
        self.assertEqual(failed, {"status": "failed", "findings": 0, "reason": _reason(
            "trivy", "expected an object with a runs array")})
        self.assertEqual(self._said(published),
                         ("INCONCLUSIVE", False, {"trivy": "requested_absent"}, None))
        self.assertEqual(ingest.lost_required_coverage(manifest, {"trivy": failed}),
                         {"trivy": {"kind": "absent", "reason": "no output"}})
        self.assertEqual(code, 2, gate_said)

    def test_a_manifest_that_is_not_believed_earns_no_audit_credit_and_says_why(self):
        """#3844 gate run 2, the Gate 4 fixture: pip-audit selected, pip-audit and Trivy
        produced, both captures clean, and a receipt that names both. The manifest is
        not believed about what it selected, so nothing is claimed from it: pip-audit
        earns no dependency-audit credit, the tree reads as one no SCA tool answered
        for, and the coverage note says why the manifest was set aside."""
        manifest = {"selected": ["pip-audit"], "produced": ["pip-audit", "trivy"],
                    "missing": [], "outputs": ["pip-audit.json", "trivy.sarif"],
                    "dependency_audit": {"applicable": ["python"], "selected": ["pip-audit"],
                                         "produced": ["pip-audit"]}}
        captures = {"pip-audit.json": {"dependencies": []}, "trivy.sarif": TRIVY_CLEAN}
        published, code, gate_said = self._run(manifest, captures)
        self.assertEqual(self._said(published), ("INCONCLUSIVE", False, {}, self.NOT_SELECTED))
        self.assertEqual(published["meta"]["coverage"]["dependency_audit"],
                         {"applicable": ["python"], "selected": ["pip-audit"], "produced": []})
        self.assertEqual(
            published["summary"]["coverage_note"],
            "tools manifest unreadable or invalid — tool coverage could not be computed: "
            "%s; %s" % (self.NOT_SELECTED, grading.NO_SCA_COVERAGE_NOTE))
        self.assertEqual(code, 2, gate_said)
        self.assertIn("  - unexpected scanner output: trivy", gate_said)
        # The same captures under a manifest that selected both: the credit is given,
        # and there is nothing to say.
        published, code, gate_said = self._run(
            dict(manifest, selected=["pip-audit", "trivy"]), captures)
        self.assertEqual(self._said(published), ("PASS", True, {}, None))
        self.assertEqual(published["meta"]["coverage"]["dependency_audit"]["produced"],
                         ["pip-audit"])
        self.assertIsNone(published["summary"]["coverage_note"])
        self.assertEqual(code, 0, gate_said)


if __name__ == "__main__":
    unittest.main()

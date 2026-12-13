"""#3905: a document that parses and is not the scanner's report is not a clean scan.

Five adapters asked a capture for its records with a default
(`data.get("warnings", [])`, `root.findall("BugInstance")`), so any other document
was a report with none: `{}`, an error object, another tool's output, an HTML error
page. The capture was `empty`, the gate PASS and coverage certified.

Each adapter now checks the container its scanner always writes before it reads a
record. What each scanner always writes is taken from its source at the version the
tools image pins, and from the captured goldens in `tests/goldens/tool-raw`, which
are real output of those versions. Fixtures only: no scanner runs.
"""

import contextlib
import io
import json
from pathlib import Path
import re
import tempfile
import unittest

import scripts.ingest_tools as ingest
import scripts.security_gate as gate
from scripts.synth import findings as findings_mod, plan, report, tool_axis
from scripts.tools import ADAPTERS
from tests.tools.test_normalization_contract import golden_path

PRIVATE = "private scanner text"

BRAKEMAN = "brakeman: expected an object with a warnings array"
CARGO = "cargo-audit: expected an object with a vulnerabilities.list array"
DEPCHECK = "dependency-check: expected an object with a dependencies array"
PIP_NO_KEY = "pip-audit report has no dependencies array"
PIP_DEPENDENCY = "pip-audit dependency is malformed"
SPOTBUGS_ROOT = "spotbugs: expected a BugCollection document"
#: The XML parser's own refusal. #3908: SpotBugs gets its capture as written, so one
#: that holds only colour codes still holds them when it is parsed. Before, the ingest
#: took them out first and the adapter was handed nothing at all.
SPOTBUGS_NOT_XML = "not well-formed (invalid token): line 1, column 0"

#: Documents that are no report of any of the four JSON scanners.
NOT_AN_OBJECT = (("an array", []), ("null", None), ("true", True), ("a number", 42),
                 ("a string", PRIVATE))
NO_CONTAINER = (("an empty object", {}), ("an error object", {"error": PRIVATE}),
                ("another tool's report", {"results": [{"id": PRIVATE}], "runs": []}))


def _nth(path, *indexes):
    """A structural path as the adapters write it: `_nth("warnings[%d]", 1)`."""
    return path % indexes


def _wrong_types(key):
    return tuple(("%s that is %s" % (key, label), {key: value}) for label, value in (
        ("null", None), ("a string", PRIVATE), ("a number", 7), ("false", False)))


#: (tool, what the capture is, the document, the reason). The issue's rows first.
REFUSED_JSON = (
    *(("brakeman", label, document, BRAKEMAN) for label, document in (
        *NO_CONTAINER, *NOT_AN_OBJECT, *_wrong_types("warnings"),
        ("warnings that is an object", {"warnings": {}}))),
    ("brakeman", "a warning that is null", {"warnings": [None]},
     "brakeman: expected an object at " + _nth("warnings[%d]", 0)),
    ("brakeman", "a warning that is a string", {"warnings": [{}, PRIVATE]},
     "brakeman: expected an object at " + _nth("warnings[%d]", 1)),
    ("brakeman", "a warning whose type is a list", {"warnings": [{"warning_type": [PRIVATE]}]},
     "brakeman: could not read " + _nth("warnings[%d]", 0)),

    *(("cargo-audit", label, document, CARGO) for label, document in (
        *NO_CONTAINER, *NOT_AN_OBJECT, *_wrong_types("vulnerabilities"),
        ("vulnerabilities with no list", {"vulnerabilities": {}}),
        ("vulnerabilities that is an array", {"vulnerabilities": []}),
        ("a list that is null", {"vulnerabilities": {"found": True, "count": 1, "list": None}}),
        ("a list that is an object", {"vulnerabilities": {"list": {}}}),
        ("a list that is a string", {"vulnerabilities": {"list": PRIVATE}}))),
    ("cargo-audit", "an entry that is null", {"vulnerabilities": {"list": [None]}},
     "cargo-audit: expected an object at " + _nth("vulnerabilities.list[%d]", 0)),
    ("cargo-audit", "an entry whose advisory is null",
     {"vulnerabilities": {"list": [{"advisory": None, "package": {"name": PRIVATE}}]}},
     "cargo-audit: could not read " + _nth("vulnerabilities.list[%d]", 0)),

    *(("dependency-check", label, document, DEPCHECK) for label, document in (
        *NO_CONTAINER, *NOT_AN_OBJECT, *_wrong_types("dependencies"),
        ("dependencies that is an object", {"dependencies": {}}))),
    ("dependency-check", "a dependency that is null", {"dependencies": [None]},
     "dependency-check: expected an object at " + _nth("dependencies[%d]", 0)),
    ("dependency-check", "vulnerabilities that is an object",
     {"dependencies": [{}, {"fileName": PRIVATE, "vulnerabilities": {}}]},
     "dependency-check: expected an array at " + _nth("dependencies[%d].vulnerabilities", 1)),
    ("dependency-check", "a vulnerability that is a string",
     {"dependencies": [{"vulnerabilities": [PRIVATE]}]},
     "dependency-check: expected an object at " + _nth("dependencies[%d].vulnerabilities[%d]", 0, 0)),
    ("dependency-check", "a vulnerability whose cwes is a number",
     {"dependencies": [{"vulnerabilities": [{"name": PRIVATE, "cwes": 7}]}]},
     "dependency-check: could not read " + _nth("dependencies[%d].vulnerabilities[%d]", 0, 0)),

    *(("pip-audit", label, document, PIP_NO_KEY) for label, document in NO_CONTAINER),
    ("pip-audit", "a dependency with nothing in it", {"dependencies": [{}], "fixes": []},
     PIP_DEPENDENCY),
    ("pip-audit", "a dependency with no vulns and no skip reason",
     {"dependencies": [{"name": PRIVATE, "version": "1"}], "fixes": []}, PIP_DEPENDENCY),
)
#: (what the capture is, its bytes, the reason).
REFUSED_XML = (
    ("another root element", b"<error>" + PRIVATE.encode() + b"</error>", SPOTBUGS_ROOT),
    ("an HTML error page", b"<html><body>503 " + PRIVATE.encode() + b"</body></html>",
     SPOTBUGS_ROOT),
    ("the root's name in another case", b"<bugcollection/>", SPOTBUGS_ROOT),
    ("bug instances under another root",
     b'<Report><BugInstance type="X" rank="1"/></Report>', SPOTBUGS_ROOT),
    ("colour codes and nothing else", b"\x1b[31m\x1b[0m\n", SPOTBUGS_NOT_XML),
)
REFUSED = (*((tool, label, json.dumps(document).encode(), reason)
             for tool, label, document, reason in REFUSED_JSON),
           *(("spotbugs", label, raw, reason) for label, raw, reason in REFUSED_XML))
TOOLS = ("brakeman", "cargo-audit", "dependency-check", "pip-audit", "spotbugs")


def _golden(tool):
    with open(golden_path(tool), "rb") as fh:
        return fh.read()


def _clean(tool):
    """The scanner's own report of a target with nothing to report: the captured
    golden, its envelope as written, with what it found taken out."""
    raw = _golden(tool)
    if tool == "spotbugs":
        clean, removed = re.subn(rb"<BugInstance\b.*?</BugInstance>\s*", b"", raw, flags=re.DOTALL)
        assert removed and b"<BugCollection" in clean, removed
        return clean
    document = json.loads(raw)
    if tool == "brakeman":
        document["warnings"] = []
    elif tool == "cargo-audit":
        document["vulnerabilities"] = {"found": False, "count": 0, "list": []}
    elif tool == "dependency-check":
        for dependency in document["dependencies"]:
            dependency.pop("vulnerabilities", None)
    else:
        for dependency in document["dependencies"]:
            dependency["vulns"] = []
    return json.dumps(document).encode()


class _Capture(unittest.TestCase):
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
                findings=findings_mod.FindingSet(findings=json.loads(json.dumps(findings)),
                                                 verdicts=None, verdicts_supplied=False),
                plan=plan.PlanInputs(scout_requested=[]),
                tools=tool_axis.ToolAxis(
                    manifest=manifest,
                    tools_ran=tool_axis.tools_ran_from_dispositions(dispositions),
                    dispositions=dispositions)))
        return findings, dispositions[tool], published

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


class TestADocumentThatIsNotTheReport(_Capture):
    def test_the_table_has_the_issues_rows_for_every_adapter(self):
        self.assertEqual(sorted({tool for tool, _l, _r, _why in REFUSED}), sorted(TOOLS))
        for tool in TOOLS:
            self.assertIn(tool, ADAPTERS)
        labels = [(tool, label) for tool, label, _r, _why in REFUSED]
        self.assertEqual(len(labels), len(set(labels)))

    def test_the_adapter_refuses_it_with_its_own_words(self):
        for tool, label, raw, reason in REFUSED:
            if reason == SPOTBUGS_NOT_XML:
                continue        # the parser's refusal, which is no ValueError
            with self.subTest(tool=tool, capture=label):
                with self.assertRaises(ValueError) as refused:
                    ADAPTERS[tool].parse(raw, "g1")
                self.assertEqual(str(refused.exception), reason)

    def test_the_capture_is_failed_and_the_reason_repeats_none_of_it(self):
        for tool, label, raw, reason in REFUSED:
            with self.subTest(tool=tool, capture=label):
                findings, dispositions, _diagnostic = self._ingest(tool, raw)
                self.assertEqual(findings, [])
                self.assertEqual(dispositions[tool], {"status": "failed", "findings": 0,
                                                      "reason": "unparseable: " + reason})
                self.assertNotIn(PRIVATE, json.dumps(dispositions))
                self.assertEqual(ingest.lost_required_coverage({"selected": [tool]}, dispositions),
                                 {tool: {"kind": "unusable", "reason": "unparseable: " + reason}})

    def test_the_run_is_inconclusive_and_not_certified(self):
        for tool, label, raw, reason in REFUSED:
            with self.subTest(tool=tool, capture=label):
                _findings, _disposition, published = self._published(tool, raw)
                summary, coverage = published["summary"], published["meta"]["coverage"]
                self.assertEqual((summary["gate"], summary["coverage_certified"],
                                  coverage["divergence"]["tools"]),
                                 ("INCONCLUSIVE", False, {tool: "produced_unusable"}))
                self.assertEqual(coverage["adapters"][tool]["reason"], "unparseable: " + reason)
                self.assertEqual(published["findings"], [])
                self.assertNotIn(PRIVATE, json.dumps(published))

    def test_the_ci_gate_exits_2(self):
        for tool, label, raw, reason in REFUSED:
            with self.subTest(tool=tool, capture=label):
                code, said = self._ci_gate(tool, raw)
                self.assertEqual(code, 2, said)
                self.assertIn("security-gate: scanner coverage incomplete:", said)
                self.assertIn("  - %s: unparseable: %s" % (tool, reason), said)
                self.assertNotIn(PRIVATE, said)


class TestTheScannersOwnReportReadsAsItDid(_Capture):
    def test_a_genuine_clean_report_is_a_certified_pass(self):
        for tool in TOOLS:
            with self.subTest(tool=tool):
                raw = _clean(tool)
                findings, disposition, published = self._published(tool, raw)
                self.assertEqual((findings, disposition), ([], {"status": "empty", "findings": 0}))
                self.assertEqual((published["summary"]["gate"],
                                  published["summary"]["coverage_certified"]), ("PASS", True))
                code, said = self._ci_gate(tool, raw)
                self.assertEqual(code, 0, said)

    def test_the_smallest_report_each_scanner_can_write_is_still_empty(self):
        smallest = {
            "brakeman": b'{"warnings": []}',
            "cargo-audit": b'{"vulnerabilities": {"found": false, "count": 0, "list": []}}',
            "dependency-check": b'{"dependencies": []}',
            "pip-audit": b'{"dependencies": [], "fixes": []}',
            "spotbugs": b'<BugCollection version="4.8.6"></BugCollection>',
        }
        self.assertEqual(sorted(smallest), sorted(TOOLS))
        for tool, raw in smallest.items():
            with self.subTest(tool=tool):
                findings, dispositions, _diagnostic = self._ingest(tool, raw)
                self.assertEqual((findings, dispositions[tool]),
                                 ([], {"status": "empty", "findings": 0}))

    def test_a_dependency_with_no_advisory_is_read(self):
        """dependency-check leaves `vulnerabilities` out of a dependency that has
        none, and pip-audit names one it could not audit with a `skip_reason`."""
        findings, dispositions, _ = self._ingest("dependency-check", json.dumps(
            {"dependencies": [{"fileName": "a.jar"}, {"fileName": "b.jar"}]}).encode())
        self.assertEqual((findings, dispositions["dependency-check"]["status"]), ([], "empty"))
        findings, dispositions, _ = self._ingest("pip-audit", json.dumps(
            {"dependencies": [{"name": "a", "version": "1", "vulns": []},
                              {"name": "b", "skip_reason": "not on PyPI"}], "fixes": []}).encode())
        self.assertEqual((findings, dispositions["pip-audit"]["status"]), ([], "failed"))
        self.assertEqual(dispositions["pip-audit"]["reason"], "1 dependency could not be audited")

    def test_a_report_with_findings_keeps_them(self):
        for tool in TOOLS:
            with self.subTest(tool=tool):
                raw = _golden(tool)
                expected = ADAPTERS[tool].parse(raw, "g1")
                self.assertTrue(expected)
                findings, dispositions, _diagnostic = self._ingest(tool, raw)
                self.assertEqual(dispositions[tool]["status"], "ok")
                self.assertEqual(dispositions[tool]["findings"], len(expected))
                self.assertEqual([f["title"] for f in findings], [f["title"] for f in expected])



class TestTheScannerSaysItDidNotFinish(_Capture):
    """#3910: Brakeman's `errors` and dependency-check's `analysisExceptions` were
    never read. A report with them was a whole scan: certified. Its findings are kept
    now, the run is not certified, and the report says how many errors there were."""

    ERRORS = [{"error": "Could not parse " + PRIVATE, "location": "app/views/x.erb"},
              {"error": PRIVATE, "location": None}]

    def _brakeman(self, errors):
        document = json.loads(_golden("brakeman"))
        document["errors"] = errors
        return json.dumps(document).encode()

    def _dependency_check(self, exceptions):
        document = json.loads(_golden("dependency-check"))
        document["scanInfo"]["analysisExceptions"] = exceptions
        return json.dumps(document).encode()

    def test_errors_keep_the_findings_and_take_certification(self):
        for tool, raw, count in (
                ("brakeman", self._brakeman(self.ERRORS), 2),
                ("dependency-check", self._dependency_check([{"exception": {"message": PRIVATE}}]), 1)):
            with self.subTest(tool=tool):
                expected = len(ADAPTERS[tool].parse(_golden(tool), "g1"))
                findings, disposition, published = self._published(tool, raw)
                self.assertEqual((disposition["status"], len(findings)), ("ok", expected))
                self.assertEqual(disposition["file_coverage"],
                                 {"status": "partial", "scanner_errors": count, "files": [],
                                  "files_omitted": 0, "capabilities_unavailable": []})
                summary = published["summary"]
                self.assertIs(summary["coverage_certified"], False)
                self.assertIn("%s reported %d error(s) of its own while it scanned" % (tool, count),
                              summary["coverage_note"])
                self.assertNotIn(PRIVATE, json.dumps(published))
                self.assertEqual(ingest.lost_required_coverage({"selected": [tool]},
                                                               {tool: disposition}), {})

    def test_no_errors_is_a_whole_scan_as_before(self):
        for tool, raw in (("brakeman", self._brakeman([])), ("brakeman", _clean("brakeman")),
                          ("dependency-check", self._dependency_check([])),
                          ("dependency-check", _clean("dependency-check"))):
            with self.subTest(tool=tool):
                findings, disposition, published = self._published(tool, raw)
                self.assertNotIn("file_coverage", disposition)
                if not findings:
                    self.assertIs(published["summary"]["coverage_certified"], True)

    def test_a_brakeman_report_with_no_errors_key_is_read_as_having_none(self):
        _findings, disposition, _published = self._published("brakeman", b'{"warnings": []}')
        self.assertEqual(disposition, {"status": "empty", "findings": 0})

    def test_a_field_of_the_wrong_type_is_refused(self):
        for tool, raw, reason in (
                ("brakeman", self._brakeman({"n": 1}), "brakeman: expected an array at errors"),
                ("brakeman", self._brakeman(None), "brakeman: expected an array at errors"),
                ("dependency-check", self._dependency_check("x"),
                 "dependency-check: expected an array at scanInfo.analysisExceptions")):
            with self.subTest(tool=tool, raw=raw[-40:]):
                _findings, disposition, _published = self._published(tool, raw)
                self.assertEqual(disposition, {"status": "failed", "findings": 0,
                                               "reason": "unparseable: " + reason})



class TestTheCiGateOnWhatTheScannerSaid(_Capture):
    """#3910 review: `security_gate.disclose_file_coverage` read `unparsed_files` and
    `unavailable_files` from every partial fact, and the scanner-errors fact writes
    neither (nobody knows how many files the errors cost). The gate ended in a
    KeyError. It prints the report's own sentence now, and goes on as for any other
    partial scanner."""

    def _gate(self, tool, raw, baseline=None):
        """(exit code, what was said) of `security_gate.main` on one capture, with
        `baseline` as the base commit's capture when given."""
        with tempfile.TemporaryDirectory() as directory:
            argv = []
            for name, capture in (("head", raw), ("base", baseline)):
                if capture is None:
                    continue
                captures = Path(directory) / name
                captures.mkdir()
                (captures / (tool + ".json")).write_bytes(capture)
                manifest = Path(directory) / (name + ".json")
                manifest.write_text(json.dumps({"selected": [tool], "produced": [tool],
                                                "missing": []}))
                argv += (["--tools-dir", str(captures), "--manifest", str(manifest)]
                         if name == "head" else
                         ["--baseline-dir", str(captures), "--baseline-manifest", str(manifest)])
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = gate.main(argv)
        return code, out.getvalue() + err.getvalue()

    def _with_errors(self, tool, count):
        document = json.loads(_golden(tool))
        if tool == "brakeman":
            document["errors"] = [{"error": "Could not parse " + PRIVATE, "location": PRIVATE}] * count
        else:
            document["scanInfo"]["analysisExceptions"] = [
                {"exception": {"message": PRIVATE}}] * count
        return json.dumps(document).encode()

    def test_the_gate_says_the_sentence_and_does_not_crash(self):
        for tool in ("brakeman", "dependency-check"):
            clean_code, _said = self._gate(tool, _golden(tool))
            raw = self._with_errors(tool, 2)
            for label, baseline, expected in (("current", None, clean_code),
                                              ("current and baseline", raw, 0)):
                with self.subTest(tool=tool, capture=label):
                    code, said = self._gate(tool, raw, baseline=baseline)
                    self.assertNotIn("Traceback", said)
                    line = "security-gate: current %s partial coverage: %s reported 2 error(s) " \
                           "of its own while it scanned\n" % (tool, tool)
                    self.assertIn(line, said)
                    self.assertNotIn(PRIVATE, said)
                    # Partial coverage takes no finding away: the verdict is the clean
                    # golden's, and against the same baseline nothing is new.
                    self.assertEqual(code, expected, said)

    def test_errors_only_in_the_baseline(self):
        for tool in ("brakeman", "dependency-check"):
            with self.subTest(tool=tool):
                code, said = self._gate(tool, _golden(tool), baseline=self._with_errors(tool, 1))
                self.assertNotIn("Traceback", said)
                self.assertIn("security-gate: baseline %s partial coverage: %s reported 1 "
                              "error(s) of its own while it scanned\n" % (tool, tool), said)
                self.assertNotIn(PRIVATE, said)
                self.assertEqual(code, 0, said)

    def test_the_cargo_audit_and_roslyn_refusals_exit_2(self):
        roslyn = "roslyn-secguard"
        for tool, raw, reason in (
                ("cargo-audit", b'{"vulnerabilities": {"found": true, "count": 3, "list": []}}',
                 "cargo-audit: vulnerabilities.found disagrees with vulnerabilities.list"),
                (roslyn, b'{"runs": []}', "roslyn-secguard: expected at least one run"),
                (roslyn, b'{"runs": [{}]}',
                 "1 malformed record(s) and no readable record: nothing in the capture could be read")):
            with self.subTest(tool=tool, raw=raw):
                code, said = self._gate(tool, raw)
                self.assertEqual(code, 2, said)
                self.assertIn("security-gate: scanner coverage incomplete:", said)
                self.assertIn(reason, said)


if __name__ == "__main__":
    unittest.main()

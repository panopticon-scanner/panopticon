"""#3772: shapes of scanner output a reader refuses rather than interprets.

An advisory against the project's own package is confirmed at ingest, with no
advisor, when the first-party marker proves it (#3593). That proof rests on what the
SARIF and advisory readers say the result is (its kind, its rule, where it is). Each
rule below says when they now give no answer, and the finding stays with the advisor,
or the capture is not read at all. Each test has a control: the same result written
the ordinary way is still confirmed. Fixtures only.
"""

import copy
import json
import os
import tempfile
import unittest
from unittest import mock

import scripts.evidence as evidence
import scripts.ingest_tools as ingest_tools
import scripts.safe_write as safe_write
import scripts.tools.base as base
from tests.test_first_party_shared_readers import (CARGO, _Case, _ingest, _osv, _tools_with,
                                                   _tree, _trivy)
import scripts.synth.findings as findings_mod
import scripts.synth.report as report_mod


def _result(document):
    (run,) = document["runs"]
    (result,) = run["results"]
    return run, result


class TestTheKindComesOnlyFromTheResultsOwnRule(_Case):
    """A Trivy result's kind (what the first-party marker requires) is read only
    from a rule the result certainly names, of a result that reports a problem, in
    a run whose driver is Trivy."""

    def _ingest_trivy(self, change):
        root = _tree(self, "Cargo.lock")
        document = _trivy(CARGO, "Cargo.lock")
        change(*_result(document))
        return _ingest(root, "trivy.sarif", document)

    def test_the_control_is_confirmed(self):
        self.assert_first_party(self._ingest_trivy(lambda run, result: None))
        # Trivy's own spelling of its name.
        self.assert_first_party(self._ingest_trivy(
            lambda run, result: run["tool"]["driver"].__setitem__("name", "Trivy")))

    def test_a_rule_named_in_a_tool_component_gives_no_kind(self):
        def change(run, result):
            result["rule"] = {"index": 0, "toolComponent": {"index": 0}}
        self.assert_advisor_path(self._ingest_trivy(change))

    def test_an_id_the_driver_does_not_list_is_not_matched_by_index(self):
        def change(run, result):
            result["ruleId"] = "AVD-DS-0001"
            result["ruleIndex"] = 0
        findings = self._ingest_trivy(change)
        self.assert_advisor_path(findings)
        self.assertNotIn("kind", findings[0]["tool_evidence"])

    def test_a_result_that_reports_no_problem_gives_no_kind(self):
        for kind in ("pass", "notApplicable", "informational", "review", "open", 7):
            with self.subTest(kind=kind):
                self.assert_advisor_path(self._ingest_trivy(
                    lambda run, result: result.__setitem__("kind", kind)))
        self.assert_first_party(self._ingest_trivy(
            lambda run, result: result.__setitem__("kind", "fail")))

    def test_a_run_whose_driver_is_not_trivy_gives_no_kind(self):
        for name in ("Semgrep OSS", "trivy-fork", "", None):
            with self.subTest(name=name):
                self.assert_advisor_path(self._ingest_trivy(
                    lambda run, result: run["tool"]["driver"].__setitem__("name", name)))


class TestALocationTheMountCannotBeShownToHold(_Case):
    """Two more ways a location is read as outside the scan mount (`uri_base`), so
    the marker leaves the finding with the advisor."""

    def _ingest_trivy(self, change):
        root = _tree(self, "Cargo.lock")
        document = _trivy(CARGO, "Cargo.lock", base_id="ROOTPATH",
                          bases={"ROOTPATH": {"uri": "file:///src/"}})
        change(*_result(document))
        return _ingest(root, "trivy.sarif", document)

    @staticmethod
    def _artifact(result):
        return result["locations"][0]["physicalLocation"]["artifactLocation"]

    def test_a_path_absolute_uri_under_a_base_with_an_authority(self):
        for base_uri in ("https://example.invalid/", "file://host/", "ftp://x/"):
            def change(run, result, base_uri=base_uri):
                run["originalUriBaseIds"] = {"REMOTE": {"uri": base_uri}}
                self._artifact(result).update({"uri": "/src/Cargo.lock", "uriBaseId": "REMOTE"})
            with self.subTest(base=base_uri):
                findings = self._ingest_trivy(change)
                self.assert_advisor_path(findings)
                self.assertEqual("outside", findings[0]["tool_evidence"]["uri_base"])

    def test_a_path_absolute_uri_under_a_local_base_is_judged_for_itself(self):
        def change(run, result):
            run["originalUriBaseIds"] = {"OTHER": {"uri": "file:///etc/"}}
            self._artifact(result).update({"uri": "/src/Cargo.lock", "uriBaseId": "OTHER"})
        self.assert_first_party(self._ingest_trivy(change))

    def test_an_artifact_index_is_judged_by_its_entry(self):
        cases = {
            "an entry under another base": [{"location": {"uri": "Cargo.lock",
                                                          "uriBaseId": "ELSEWHERE"}}],
            "an entry with no location": [{}],
            "an index past the end": [],
        }
        for label, artifacts in cases.items():
            def change(run, result, artifacts=artifacts):
                run["originalUriBaseIds"]["ELSEWHERE"] = {"uri": "file:///elsewhere/"}
                run["artifacts"] = artifacts
                self._artifact(result)["index"] = 0
            with self.subTest(label):
                self.assert_advisor_path(self._ingest_trivy(change))

        def agreeing(run, result):
            run["artifacts"] = [{"location": {"uri": "Cargo.lock", "uriBaseId": "ROOTPATH"}}]
            self._artifact(result)["index"] = 0
        self.assert_first_party(self._ingest_trivy(agreeing))


class TestAnObjectWithTwoMembersOfOneName(unittest.TestCase):
    """JSON leaves a repeated member name undefined; two readers can disagree. A
    capture that has one is not read, whatever wrote it."""

    def test_the_shared_reader_refuses_it(self):
        for text in ('{"a": 1, "a": 2}', '{"x": [{"uri": "a"}, {"uri": "b", "uri": "c"}]}',
                     '{"\\udc80": 1, "U+DC80": 2}'):
            with self.subTest(text=text), self.assertRaises(ValueError):
                base.loads_capture(text)
        self.assertEqual({"a": 1, "b": {"a": 2}}, base.loads_capture('{"a": 1, "b": {"a": 2}}'))
        self.assertEqual({"U+DC80": 1}, base.loads_capture('{"\\udc80": 1}'))

    def test_every_adapter_fails_such_a_capture(self):
        documents = {
            "trivy.sarif": '{"runs": [{"tool": {"driver": {"name": "Trivy", "name": "x"}}, '
                           '"results": []}]}',
            "osv-scanner.json": '{"results": [], "results": []}',
            "pip-audit.json": '{"dependencies": [], "fixes": [], "fixes": []}',
            "brakeman.json": '{"warnings": [], "errors": [], "errors": []}',
        }
        for name, text in documents.items():
            with self.subTest(capture=name), tempfile.TemporaryDirectory() as d:
                with open(os.path.join(d, name), "w", encoding="utf-8") as fh:
                    fh.write(text)
                with mock.patch("sys.stderr"):
                    _findings, dispositions = ingest_tools.ingest_dir_detailed(d, "g1")
                (disposition,) = dispositions.values()
                self.assertEqual("failed", disposition["status"])
                self.assertIn("names one member twice", disposition["reason"])

    def test_two_base_ids_that_are_one_once_spelled(self):
        root = _tree(self, "Cargo.lock")
        text = json.dumps(_trivy(CARGO, "Cargo.lock", base_id="\udc80", bases={
            "\udc80": {"uri": "file:///elsewhere/"}, "U+DC80": {"uri": "file:///src/"}}))
        tools = tempfile.mkdtemp(dir=root)
        with open(os.path.join(tools, "trivy.sarif"), "w", encoding="utf-8") as fh:
            fh.write(text)
        with mock.patch("sys.stderr"):
            findings, dispositions = ingest_tools.ingest_dir_detailed(tools, "g1", target_root=root)
        self.assertEqual([], findings)
        self.assertIn("the same once spelled", dispositions["trivy"]["reason"])


class TestAPathThatWasNotUtf8(_Case):
    def test_a_capture_that_is_not_utf8_is_not_read(self):
        root = _tree(self, "Cargo.lock")
        raw = json.dumps(_osv(CARGO, "crates.io", "/src/a\x00/Cargo.lock")).replace(
            "\\u0000", "\x00").encode("utf-8").replace(b"\x00", b"\xff")
        tools = tempfile.mkdtemp(dir=root)
        with open(os.path.join(tools, "osv-scanner.json"), "wb") as fh:
            fh.write(raw)
        with mock.patch("sys.stderr"):
            findings, dispositions = ingest_tools.ingest_dir_detailed(tools, "g1", target_root=root)
        self.assertEqual([], findings)
        self.assertEqual("failed", dispositions["osv-scanner"]["status"])

    def test_a_replacement_character_in_a_lock_path_is_not_the_lock(self):
        # A scanner that met a path that was not UTF-8 writes U+FFFD for each bad
        # byte. A directory spelled that way is not the one it read.
        root = _tree(self, "Cargo.lock")
        member = os.path.join(root, "a�")
        os.mkdir(member)
        for name in ("Cargo.lock", "Cargo.toml"):
            with open(os.path.join(root, name), "rb") as src, \
                    open(os.path.join(member, name), "wb") as dst:
                dst.write(src.read())
        self.assert_advisor_path(_ingest(root, "osv-scanner.json",
                                         _osv(CARGO, "crates.io", "/src/a�/Cargo.lock")))
        self.assert_first_party(_ingest(root, "osv-scanner.json",
                                        _osv(CARGO, "crates.io", "/src/Cargo.lock")))


class TestALockThatMovedDuringItsRead(_Case):
    """The lock is resolved before its stable read. A link on the reported path that
    names another file by the time the read is done is not the file that was read."""

    def test_a_retargeted_link_is_not_confirmed(self):
        root = _tree(self, "Cargo.lock")
        for sub in ("real", "alt"):
            os.mkdir(os.path.join(root, sub))
            for name in ("Cargo.lock", "Cargo.toml"):
                with open(os.path.join(root, name), "rb") as src, \
                        open(os.path.join(root, sub, name), "wb") as dst:
                    dst.write(src.read())
        os.remove(os.path.join(root, "Cargo.lock"))
        os.symlink(os.path.join("real", "Cargo.lock"), os.path.join(root, "Cargo.lock"))
        document = _osv(CARGO, "crates.io", "/src/Cargo.lock")
        self.assert_first_party(_ingest(root, "osv-scanner.json", copy.deepcopy(document)))

        real = safe_write._drain

        def drain(path, stream, limit):
            raw = real(path, stream, limit)
            if os.path.basename(path) == "Cargo.lock" and os.path.dirname(path).endswith("real"):
                link = os.path.join(root, "Cargo.lock")
                os.remove(link)
                os.symlink(os.path.join("alt", "Cargo.lock"), link)
            return raw
        tools = _tools_with(root, document)
        with mock.patch.object(safe_write, "_drain", side_effect=drain):
            findings = ingest_tools.ingest_dir(tools, "g1", target_root=root)
        self.assert_advisor_path(findings)
        self.assertFalse(evidence.is_first_party_advisory(findings[0]))



class TestAnAdvisorAskedAboutAFindingOutsideTheMount(_Case):
    """#3772 part 3: a finding the scanner located outside the scan mount names no
    file of the review root. Its advisor used to be granted the root's file of the
    same name, and that file's review cell, and could confirm against them."""

    def _entry(self, path, package=None):
        import scripts.phases.runio as runio
        import scripts.phases.verify_tools as verify_tools
        import scripts.run_manifest as run_manifest
        from tests.test_first_party_shared_readers import REGISTRY_COPY
        root = _tree(self, "Cargo.lock")
        os.makedirs(runio._pano(root), exist_ok=True)
        runio._write_json(run_manifest.manifest_path(root), {"run_id": "R", "host": "claude"})
        runio._write_json(runio._pano(root, "groups.json"), {"run_id": "R", "groups": [
            {"name": "Lock", "files": ["Cargo.lock", "Cargo.toml"]}]})
        tools = runio._pano(root, "tools")
        os.makedirs(tools)
        with open(os.path.join(tools, "osv-scanner.json"), "w", encoding="utf-8") as fh:
            json.dump(_osv(package or REGISTRY_COPY, "crates.io", path, severity="HIGH"), fh)
        runio._write_json(runio._pano(root, "tools-ran.json"), {"ran": True, "run_id": "R"})
        runio._write_json(runio._pano(root, "tools-manifest.json"), {
            "run_id": "R", "selected": ["osv-scanner"], "produced": ["osv-scanner"],
            "missing": [], "outputs": ["osv-scanner.json"]})
        with mock.patch("sys.stderr"):
            queue = verify_tools._tool_verify_queue(root, {"run_id": "R", "security_mode": "standard",
                                                           "flags": {}})
        (queue_id, finding), = queue
        entry = verify_tools._tool_verify_entry(root, {"run_id": "R"}, queue_id, finding,
                                                "claude", None)
        return root, finding, entry

    def test_it_is_granted_nothing(self):
        for path in ("/Cargo.lock", "file://Cargo.lock", "/elsewhere/Cargo.lock"):
            with self.subTest(path=path):
                _root, finding, entry = self._entry(path)
                self.assertTrue(evidence.located_outside(finding))
                self.assertEqual([], entry["scope"]["files"])

    def test_the_control_inside_the_mount_is_granted_its_cell(self):
        root, finding, entry = self._entry("/src/Cargo.lock")
        self.assertFalse(evidence.located_outside(finding))
        self.assertEqual(sorted(os.path.join(root, name) for name in ("Cargo.lock", "Cargo.toml")),
                         sorted(entry["scope"]["files"]))



class TestTheRestOfPart3(_Case):
    def test_an_agent_finding_carries_no_controller_fact(self):
        # B11: inert today (every reader asks for a tool finding first), and not carried.
        import scripts.synth.findings as findings_mod
        raw = {"id": "AG-1", "title": "t", "tool_evidence": {
            "rule_id": "R1", "kind": "secret", "package_origin": "first_party",
            "uri_base": "outside", "identity_files": ["Cargo.lock"],
            "path_resolution": "unresolved", "path_context": "test",
            "advisory_package": {}, "advisory_record": {}}}
        with mock.patch("sys.stderr"):
            clean = findings_mod.agent_finding(raw)
        self.assertEqual({"rule_id": "R1"}, clean["tool_evidence"])
        self.assertIn("kind", raw["tool_evidence"])        # the payload is not changed

    def test_a_rule_named_by_its_reference_gives_severity_and_no_kind(self):
        # C4: a result that names its rule in `rule.id` alone read no rule at all.
        root = _tree(self, "Cargo.lock")
        document = _trivy(CARGO, "Cargo.lock", severity="8.1")
        run, result = _result(document)
        rule_id = result.pop("ruleId")
        result["rule"] = {"id": rule_id}
        findings = _ingest(root, "trivy.sarif", document)
        self.assert_advisor_path(findings)
        self.assertEqual("HIGH", findings[0]["severity"])
        self.assertNotIn("kind", findings[0]["tool_evidence"])

    def test_a_base_is_checked_once_however_many_results(self):
        # C7: the check reads the whole base, once per result; a long base over many
        # results was quadratic.
        import scripts.tools.sarif_utils as sarif_utils
        root = _tree(self, "Cargo.lock")
        document = _trivy(CARGO, "Cargo.lock", base_id="ROOTPATH",
                          bases={"ROOTPATH": {"uri": "file:///src/" + "a/" * 5000}})
        run, result = _result(document)
        run["results"] = [copy.deepcopy(result) for _ in range(300)]
        sarif_utils._is_scan_mount_text.cache_clear()
        with mock.patch("sys.stderr"):
            findings = _ingest(root, "trivy.sarif", document)
        self.assertEqual(1, len({f["tool_evidence"].get("uri_base") for f in findings}))
        self.assertEqual(1, sarif_utils._is_scan_mount_text.cache_info().misses)


if __name__ == "__main__":
    unittest.main()


GHSA, CVE_ID = "GHSA-2c3q-4wqm-9vjw", "CVE-2026-31337"


def _trivy_advisory(rule_id, *, driver="Trivy", listed=True):
    """A HIGH Trivy vulnerability on a registry package: not the project's own."""
    text = "Package: leftpad\nInstalled Version: 1.0.0\nVulnerability %s\nSeverity: HIGH" % rule_id
    rules = [{"id": rule_id if listed else "AVD-DS-0001", "properties": {
        "tags": ["vulnerability", "security", "HIGH"], "security-severity": "8.1"}}]
    return {"version": "2.1.0", "runs": [{
        "tool": {"driver": {"name": driver, "rules": rules}},
        "results": [{"ruleId": rule_id, "ruleIndex": 0, "level": "error", "message": {"text": text},
                     "locations": [{"physicalLocation": {"artifactLocation": {
                         "uri": "package-lock.json"}, "region": {"startLine": 1}}}]}]}]}


class TestATrivyVulnerabilityWithAGhsaId(unittest.TestCase):
    """#3920: a Trivy vulnerability waiting for its advisor was published at MEDIUM
    when its id was a GHSA id: the cap's advisory class read only a CVE. Its CVE twin,
    and an osv-scanner GHSA advisory, stayed HIGH."""

    def _published(self, document):
        root = _tree(self, "package-lock.json")
        (finding,) = _ingest(root, "trivy.sarif", document)
        report = report_mod.build_report(report_mod.ReportInputs(
            run=report_mod.RunConfig(target="project", fail_on="high",
                                     timestamp="2026-12-13T00:00:00Z"),
            findings=findings_mod.FindingSet(findings=[finding], verdicts={},
                                             verdicts_supplied=True)))
        (row,) = report["findings"]
        return (row["severity"], row["evidence"]["status"], (row.get("severity_cap") or {}).get("reason"),
                report["summary"]["gate"])

    def test_it_is_not_capped_like_its_cve_twin(self):
        for rule_id in (GHSA, CVE_ID):
            with self.subTest(rule_id=rule_id):
                self.assertEqual(("HIGH", "tool_reported", None, "INCONCLUSIVE"),
                                 self._published(_trivy_advisory(rule_id)))

    def test_a_shape_that_gets_no_kind_is_still_capped(self):
        # #3772: the kind is stamped only on a Trivy run's result that names its own
        # listed rule. Anything else is a pattern match like any scanner's, and capped.
        for name, document in (("a driver that is not Trivy", _trivy_advisory(GHSA, driver="Semgrep OSS")),
                               ("a rule the driver does not list", _trivy_advisory(GHSA, listed=False))):
            with self.subTest(name):
                self.assertEqual(("MEDIUM", "tool_reported", "unverified_tool", "INCONCLUSIVE"),
                                 self._published(document))

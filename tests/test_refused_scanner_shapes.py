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


if __name__ == "__main__":
    unittest.main()

"""#3785: tool-coverage leftovers, each found by measuring main.

Each needed a damaged or hand-edited manifest or marker, older state, or an I/O
fault, and each let a run certify, or end in a traceback, where it should have said
that a selected scanner's coverage was lost. Fixtures only: no scanner runs.
"""

import contextlib
import io
import json
import os
import tempfile
import unittest
from pathlib import Path

import scripts.ingest_tools as ingest_tools
import scripts.security_gate as gate
import tests.test_synthesize as test_synthesize

SARIF_CLEAN = {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "Bandit"}}, "results": []}]}
TORN = b'{"runs": [{"results": ['


class TestAMisnamedCaptureIsNamed(unittest.TestCase):
    """Item 3: `bandit.SARIF` and `.bandit.sarif` were skipped with no word, so a
    torn capture under such a name sat beside a clean `bandit.sarif` that certified."""

    # On a file system that ignores case, `bandit.SARIF` beside `bandit.sarif` is one
    # file. So the clean capture each case reads is a scanner whose name no misnamed
    # file shares in another case.
    def _tree(self, directory, extra, clean="gosec.sarif"):
        Path(directory, clean).write_text(json.dumps(SARIF_CLEAN))
        for name in extra:
            Path(directory, name).write_bytes(TORN)

    def test_the_ingest_says_so_and_names_it_unbound(self):
        for name in ("bandit.SARIF", ".bandit.sarif", "bandit.Json", "..semgrep.Sarif"):
            with self.subTest(name=name), tempfile.TemporaryDirectory() as directory:
                self._tree(directory, [name, ".DS_Store", "notes.SARIF", ".hidden.json"])
                unbound, err = [], io.StringIO()
                with contextlib.redirect_stderr(err):
                    _findings, dispositions = ingest_tools.ingest_dir_detailed(
                        directory, "g1", allowed_outputs=["gosec.sarif"], unbound_out=unbound)
                self.assertEqual(unbound, [name])
                self.assertIn("not read as a capture", err.getvalue())
                self.assertIn(name, err.getvalue())
                # It is not read: the clean capture is the only one that was.
                self.assertEqual(sorted(dispositions), ["gosec"])
                self.assertEqual(dispositions["gosec"]["status"], "empty")

    def test_ordinary_files_stay_quiet(self):
        with tempfile.TemporaryDirectory() as directory:
            self._tree(directory, [".DS_Store", "notes.SARIF", ".hidden.json", "README.md"])
            unbound, err = [], io.StringIO()
            with contextlib.redirect_stderr(err):
                ingest_tools.ingest_dir_detailed(
                    directory, "g1", allowed_outputs=["gosec.sarif"], unbound_out=unbound)
            self.assertEqual(unbound, [])
            self.assertNotIn("not read as a capture", err.getvalue())

    def test_the_ci_gate_does_not_pass(self):
        with tempfile.TemporaryDirectory() as directory:
            captures = Path(directory, "captures")
            captures.mkdir()
            self._tree(captures, ["bandit.SARIF"])
            manifest = Path(directory, "manifest.json")
            manifest.write_text(json.dumps({"selected": ["gosec"], "produced": ["gosec"],
                                            "missing": []}))
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = gate.main(["--tools-dir", str(captures), "--manifest", str(manifest)])
            said = out.getvalue() + err.getvalue()
            self.assertEqual(code, 2, said)
            self.assertIn("unbound scanner output: bandit.SARIF", said)



class _Synth(unittest.TestCase):
    """`synthesize.main` on one bound run, as `test_synthesize` drives it."""

    _run = test_synthesize.TestManifestlessCertification._run
    _listing_raises = staticmethod(test_synthesize.TestManifestlessCertification._listing_raises)
    BOUND = test_synthesize.TestManifestlessCertification.BOUND
    BOUND_MANIFEST = test_synthesize.TestManifestlessCertification.BOUND_MANIFEST
    EMPTY_SARIF = test_synthesize.TestManifestlessCertification.EMPTY_SARIF

    def assert_not_certified(self, rc, report):
        self.assertIs(False, report["summary"]["coverage_certified"], report["summary"])
        self.assertEqual("INCONCLUSIVE", report["summary"]["gate"])
        self.assertEqual(2, rc)


class TestAManifestListOfSomethingElse(_Synth):
    """Item 4: `"missing": [{}]` ended synthesis in a TypeError (`set()` of a dict),
    exit 1. Each list of the manifest holds tool names, or the manifest is invalid."""

    def test_each_list_with_a_non_name_is_an_invalid_manifest(self):
        for key, value in (("missing", [{}]), ("produced", [None]), ("selected", ["bandit", 7]),
                           ("excluded_scope", [""]), ("missing", "bandit")):
            with self.subTest(key=key, value=value), tempfile.TemporaryDirectory() as d:
                manifest = dict(self.BOUND_MANIFEST, **{key: value})
                rc, report, err = self._run(d, {"bandit.sarif": self.EMPTY_SARIF},
                                            extra=self.BOUND, manifest=manifest)
                self.assertNotIn("Traceback", err)
                self.assertIn("`%s` is not a list of tool names" % key,
                              report["meta"]["integrity"]["tools_manifest_invalid"])
                self.assert_not_certified(rc, report)


class TestTheDispatchLedgerCountsAFailedCapture(unittest.TestCase):
    """Item 5a: a scanner whose capture could not be read still ran."""

    def test_failed_is_dispatched_and_a_file_with_no_adapter_is_not(self):
        import scripts.synth.tool_axis as tool_axis
        dispositions = {"bandit": {"status": "failed"}, "semgrep": {"status": "ok"},
                        "gitleaks": {"status": "noscan"}, "trivy": {"status": "empty"},
                        "custom": {"status": "failed", "reason": "no registered adapter"}}
        self.assertEqual({"bandit", "semgrep", "gitleaks", "trivy"},
                         tool_axis.tools_dispatched_from_dispositions(dispositions))
        self.assertEqual({"semgrep", "gitleaks", "trivy"},
                         tool_axis.tools_produced_from_dispositions(dispositions))

    def test_synthesis_hands_the_ledger_the_dispatched_set(self):
        from unittest import mock
        import scripts.synthesize as syn
        seen = []
        real = syn.cost_mod.CostInputs.load

        def load(run_dir, verdicts_dir, tools, *args, **kwargs):
            seen.append(set(tools))
            return real(run_dir, verdicts_dir, tools, *args, **kwargs)
        with tempfile.TemporaryDirectory() as d, \
                mock.patch.object(syn.cost_mod.CostInputs, "load", side_effect=load):
            rc, _report, _err = _Synth._run(self, d, {"bandit.sarif": TORN},
                                            extra=_Synth.BOUND, manifest=_Synth.BOUND_MANIFEST)
        self.assertEqual([{"bandit"}], seen)
        self.assertEqual(2, rc)


class TestARecordedMissingIsNotErasedByNoScan(_Synth):
    """Item 6: a capture stamped "0 files scanned" under a name the manifest records
    as `missing` erased the recorded loss, and the run certified."""

    NOSCAN = json.dumps({"version": "2.1.0", "runs": [{
        "tool": {"driver": {"name": "bandit", "rules": []}}, "results": [],
        "properties": {"panopticon_scanned_files": 0}}]}).encode()

    def test_the_recorded_missing_stays_lost(self):
        manifest = dict(self.BOUND_MANIFEST, missing=["bandit"])
        with tempfile.TemporaryDirectory() as d:
            rc, report, _err = self._run(d, {"bandit.sarif": self.NOSCAN},
                                         extra=self.BOUND, manifest=manifest)
        self.assertEqual("requested_absent",
                         report["meta"]["coverage"]["divergence"]["tools"].get("bandit"))
        self.assert_not_certified(rc, report)

    def test_a_noscan_capture_the_manifest_does_not_call_missing_is_still_exempt(self):
        with tempfile.TemporaryDirectory() as d:
            _rc, report, _err = self._run(d, {"bandit.sarif": self.NOSCAN},
                                          extra=self.BOUND, manifest=self.BOUND_MANIFEST)
        self.assertEqual("produced_noscan",
                         report["meta"]["coverage"]["divergence"]["tools"].get("bandit"))


class TestTheManifestCouldNotBeExamined(_Synth):
    """Item 7, `lstat`: an error other than "not there" read as no manifest, and a
    manifest recording a scanner `missing` was never read."""

    def test_an_lstat_error_is_an_invalid_manifest(self):
        import errno
        from unittest import mock
        real = os.lstat
        with tempfile.TemporaryDirectory() as d:
            target = os.path.join(d, "tools-manifest.json")

            def lstat(path, *args, **kwargs):
                if os.fspath(path) == target:
                    raise OSError(errno.EIO, "Input/output error")
                return real(path, *args, **kwargs)
            with mock.patch("scripts.synth.tool_axis.os.lstat", side_effect=lstat):
                rc, report, _err = self._run(d, {"bandit.sarif": self.EMPTY_SARIF},
                                             extra=self.BOUND,
                                             manifest=dict(self.BOUND_MANIFEST, missing=["bandit"]))
        self.assertIn("could not be examined (EIO)",
                      report["meta"]["integrity"]["tools_manifest_invalid"])
        self.assert_not_certified(rc, report)


class TestAMissingToolsDirectory(_Synth):
    """Item 7, coordinator ruling: given, not there, and a manifest that selected scanners:
    each is lost coverage, as the CI gate already has it. The two agree."""

    def test_synthesis_and_the_gate_agree(self):
        with tempfile.TemporaryDirectory() as d:
            rc, report, _err = self._run(d, {}, extra=self.BOUND, manifest=self.BOUND_MANIFEST,
                                         tools_dir=os.path.join(d, "absent"))
            self.assertEqual({"bandit": "requested_absent"},
                             report["meta"]["coverage"]["divergence"]["tools"])
            self.assert_not_certified(rc, report)
            manifest = Path(d, "gate-manifest.json")
            manifest.write_text(json.dumps({"selected": ["bandit"], "produced": ["bandit"],
                                            "missing": []}))
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = gate.main(["--tools-dir", os.path.join(d, "absent"),
                                  "--manifest", str(manifest)])
            self.assertEqual(2, code)

    def test_a_no_tools_run_is_unchanged(self):
        # The operator's `--no-tools` (`--tools-skipped`) has no tool axis by design,
        # and a directory that is not there changes nothing about that.
        with tempfile.TemporaryDirectory() as d:
            rc, report, _err = self._run(d, {}, extra=self.BOUND + ("--tools-skipped",),
                                         manifest=self.BOUND_MANIFEST,
                                         tools_dir=os.path.join(d, "absent"))
        self.assertEqual({}, report["meta"]["coverage"]["divergence"]["tools"])
        self.assertEqual(("PASS", True, 0), (report["summary"]["gate"],
                                             report["summary"]["coverage_certified"], rc))


if __name__ == "__main__":
    unittest.main()

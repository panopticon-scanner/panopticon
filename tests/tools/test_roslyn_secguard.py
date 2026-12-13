import contextlib
import io
import json
import os
import re
import tempfile
import unittest
from unittest import mock

from tests._test_helpers import REPO_ROOT, FakePopen, first, only
import scripts.tools.base as tools_base
import scripts.tools.exec as tools_exec
import scripts.tools.roslyn_secguard as rs

# Re-keyed from SCS0026 to SCS0029 (#2325, COD-1750030735): SCS0026 is LDAP
# injection (CWE-90), not XSS -- cross-site scripting is SCS0029 (CWE-79), so
# the "Potential XSS" message now names the rule it actually belongs to and
# the CWE-79 assertion below stays true.
ROSLYN_SAMPLE = json.dumps({
    "runs": [{
        "results": [{
            "ruleId": "SCS0029",
            "message": {"text": "Potential XSS"},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": "Program.cs"},
                    "region": {"startLine": 15},
                }
            }],
        }]
    }]
}).encode()

ROSLYN_SAMPLE_V1 = json.dumps({
    "version": "1.0.0",
    "runs": [{
        "tool": {"name": "csc"},
        "results": [{
            "ruleId": "SCS0001",
            "level": "warning",
            "message": {"text": "Potential command injection"},
            "locations": [{
                "resultFile": {
                    "uri": "file:///tmp/Apps/Controllers/HomeController.cs",
                    "region": {"startLine": 42},
                }
            }],
        }]
    }]
}).encode()

# DotnetariumSCS can emit ``message`` as a plain string rather than a dict.
ROSLYN_SAMPLE_STRING_MESSAGE = json.dumps({
    "runs": [{
        "results": [{
            "ruleId": "SCS0018",
            "message": "Potential path traversal",
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": "Controllers/HomeController.cs"},
                    "region": {"startLine": 7},
                }
            }],
        }]
    }]
}).encode()

ROSLYN_SAMPLE_LEVELS = json.dumps({
    "runs": [{
        "results": [
            {"ruleId": "SCS0002", "level": "error", "message": {"text": "SQL injection"},
             "locations": [{"physicalLocation": {
                 "artifactLocation": {"uri": "a.cs"}, "region": {"startLine": 3}}}]},
            {"ruleId": "SCS0026", "level": "warning", "message": {"text": "XSS"},
             "locations": [{"physicalLocation": {
                 "artifactLocation": {"uri": "b.cs"}, "region": {"startLine": 5}}}]},
            {"ruleId": "SCS0018", "level": "note", "message": {"text": "Path traversal"},
             "locations": [{"physicalLocation": {
                 "artifactLocation": {"uri": "c.cs"}, "region": {"startLine": 7}}}]},
        ]
    }]
}).encode()

ROSLYN_SAMPLE_EMPTY_LOCATIONS = json.dumps({
    "runs": [{"results": [
        {"ruleId": "SCS0002", "message": {"text": "SQL injection"},
         "locations": [{"physicalLocation": {
             "artifactLocation": {"uri": "a.cs"}, "region": {"startLine": 3}}}]},
        {"ruleId": "SCS0026", "message": {"text": "location-less diagnostic"},
         "locations": []},
    ]}]
}).encode()

ROSLYN_SAMPLE_NULL_LOCATIONS = json.dumps({
    "runs": [{"results": [
        {"ruleId": "SCS0002", "message": {"text": "SQL injection"},
         "locations": [{"physicalLocation": {
             "artifactLocation": {"uri": "a.cs"}, "region": {"startLine": 3}}}]},
        {"ruleId": "SCS0026", "message": {"text": "location-less diagnostic"},
         "locations": None},
    ]}]
}).encode()

ROSLYN_SAMPLE_MISSING_LOCATIONS_KEY = json.dumps({
    "runs": [{"results": [
        {"ruleId": "SCS0002", "message": {"text": "SQL injection"}},
    ]}]
}).encode()

MIXED_SARIF = json.dumps({
    "runs": [{"results": [
        {"ruleId": "SCS0002",
         "message": {"text": "SQL injection"},
         "locations": [{"physicalLocation": {
             "artifactLocation": {"uri": "a.cs"},
             "region": {"startLine": 3}}}]},
        {"ruleId": "CS0246",
         "message": {"text": "type not found: leaked /etc/passwd content"},
         "locations": [{"physicalLocation": {
             "artifactLocation": {"uri": "b.cs"},
             "region": {"startLine": 1}}}]},
    ]}]
}).encode()

ROSLYN_SAMPLE_MALFORMED_SIBLING = json.dumps({
    "runs": [{"results": [
        {"ruleId": "SCS0002",
         "message": {"text": "SQL injection"},
         "locations": [{"physicalLocation": {
             "artifactLocation": {"uri": "a.cs"},
             "region": {"startLine": 3}}}]},
        # A malformed identifier must not erase the usable sibling.
        {"ruleId": None,
         "message": {"text": "malformed result"},
         "locations": [{"physicalLocation": {
             "artifactLocation": {"uri": "b.cs"},
             "region": {"startLine": 1}}}]},
    ]}]
}).encode()


class TestRoslynSecGuardAdapter(unittest.TestCase):
    def test_parse_produces_finding(self):
        findings = rs.RoslynSecGuardAdapter().parse(ROSLYN_SAMPLE, "g1")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["source"], "tool:roslyn-secguard")
        self.assertEqual(findings[0]["location"]["file"], "Program.cs")
        self.assertEqual(findings[0]["location"]["line_start"], 15)
        self.assertIn("CWE-79", findings[0]["citations"]["cwe"])

    def test_parse_v1_result_file(self):
        findings = rs.RoslynSecGuardAdapter().parse(ROSLYN_SAMPLE_V1, "g1")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["location"]["file"], "/tmp/Apps/Controllers/HomeController.cs")
        self.assertEqual(findings[0]["location"]["line_start"], 42)
        self.assertIn("CWE-78", findings[0]["citations"]["cwe"])
        self.assertEqual(findings[0]["severity"], "MEDIUM")  # ROSLYN_SAMPLE_V1 carries level="warning"

    def test_parse_maps_sarif_level_to_severity(self):
        findings = rs.RoslynSecGuardAdapter().parse(ROSLYN_SAMPLE_LEVELS, "g1")
        self.assertEqual(len(findings), 3)
        by_rule = {f["tool_evidence"]["rule_id"]: f["severity"] for f in findings}
        self.assertEqual(by_rule["SCS0002"], "HIGH")
        self.assertEqual(by_rule["SCS0026"], "MEDIUM")
        self.assertEqual(by_rule["SCS0018"], "LOW")

    def test_v1_path_attribution_matches_the_location_parser_fallback(self):
        sample = json.loads(ROSLYN_SAMPLE_V1)
        results = only(sample["runs"])["results"]
        only(only(results)["locations"])["physicalLocation"] = {}
        adapter = rs.RoslynSecGuardAdapter()
        findings, facts = adapter.parse_with_file_coverage(json.dumps(sample).encode(), "g1")
        self.assertEqual(len(findings), 1)
        self.assertEqual(facts["parsed_files"], 1)
        results.append({**only(results), "ruleId": None})
        findings, facts = adapter.parse_with_file_coverage(json.dumps(sample).encode(), "g1")
        self.assertEqual(len(findings), 1)
        self.assertEqual((facts["parsed_files"], facts["unparsed_files"]), (0, 1))
        self.assertEqual(facts["unlocated_records"], 0)

    def test_parse_defaults_missing_level_to_warning_severity(self):
        # ROSLYN_SAMPLE has no "level" key at all; SARIF's own default for an
        # unspecified level is "warning".
        findings = rs.RoslynSecGuardAdapter().parse(ROSLYN_SAMPLE, "g1")
        self.assertEqual(first(findings)["severity"], "MEDIUM")

    def test_parse_survives_empty_locations_array(self):
        # ARC-A4A: RoslynSecGuardAdapter.DROP_IF_NO_LOCATION is True, so the
        # location-less result is dropped while its well-formed sibling survives.
        findings = rs.RoslynSecGuardAdapter().parse(ROSLYN_SAMPLE_EMPTY_LOCATIONS, "g1")
        # The well-formed SCS0002 result survives; the location-less SCS0026
        # result is skipped rather than crashing the whole parse.
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["tool_evidence"]["rule_id"], "SCS0002")

    def test_parse_survives_null_locations(self):
        # ARC-A4A: null locations are treated like empty under DROP_IF_NO_LOCATION.
        findings = rs.RoslynSecGuardAdapter().parse(ROSLYN_SAMPLE_NULL_LOCATIONS, "g1")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["tool_evidence"]["rule_id"], "SCS0002")

    def test_parse_missing_locations_key_drops_like_empty(self):
        # #476 / ARC-A4A: an OMITTED locations key is the same location-less case
        # as an empty/null one -- all drop because DROP_IF_NO_LOCATION is True.
        # Previously the omitted form emitted a placeholder
        # {"file": "", "line_start": 1} finding while the empty form was
        # dropped, an asymmetry with no basis in SARIF semantics.
        findings = rs.RoslynSecGuardAdapter().parse(ROSLYN_SAMPLE_MISSING_LOCATIONS_KEY, "g1")
        self.assertEqual(findings, [])

    def test_parse_survives_non_dict_run_entry(self):
        # A non-dict entry in the SARIF "runs" array must not crash the whole
        # parse — mirror sarif_to_findings' run-level isinstance guard (#253).
        for bad in (
            b'{"runs": ["not-a-dict"]}',
            b'{"runs": [null]}',
            b'{"runs": [{"results": null}]}',
        ):
            findings, facts = rs.RoslynSecGuardAdapter().parse_with_file_coverage(bad, "g1")
            self.assertEqual(findings, [])
            self.assertEqual(facts["status"], "partial")

    def test_intentional_policy_drops_do_not_claim_a_parse_failure(self):
        for result in ({"ruleId": "CS1001", "message": "compiler diagnostic"},
                       {"ruleId": "SCS0002"}, {"ruleId": "SCS0002", "locations": None},
                       {"ruleId": "SCS0002", "locations": []}):
            with self.subTest(result=result):
                raw = json.dumps({"runs": [{"results": [result]}, {"results": []}]}).encode()
                findings, facts = rs.RoslynSecGuardAdapter().parse_with_file_coverage(raw, "g1")
                self.assertEqual(findings, [])
                self.assertEqual(facts["status"], "complete")
                self.assertEqual(facts["malformed_records"], 0)

    def test_a_log_with_no_run_or_a_run_with_no_results_is_not_a_clean_scan(self):
        # #3910: DotnetariumSCS 1.1.0 writes one run with a `results` array into every
        # log (`SarifV2ErrorLogger`). Both used to be valid empty captures (#2105).
        adapter = rs.RoslynSecGuardAdapter()
        with self.assertRaisesRegex(ValueError, "^roslyn-secguard: expected at least one run$"):
            adapter.parse_with_file_coverage(b'{"runs": []}', "g1")
        for runs in ([{}], [{"tool": {"driver": {"name": "DotnetariumSCS"}}}]):
            with self.subTest(runs=runs):
                _findings, facts = adapter.parse_with_file_coverage(
                    json.dumps({"runs": runs}).encode(), "g1")
                self.assertEqual((facts["malformed_records"], facts["records"]),
                                 (1, [{"record": "runs[0].results", "reason": "expected_array"}]))
                self.assertIn("coverage_lost", facts)
        _findings, facts = adapter.parse_with_file_coverage(b'{"runs": [{"results": []}]}', "g1")
        self.assertEqual((facts["status"], facts["malformed_records"]), ("complete", 0))

    def test_parse_string_message(self):
        findings = rs.RoslynSecGuardAdapter().parse(ROSLYN_SAMPLE_STRING_MESSAGE, "g1")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["title"], "Potential path traversal")
        self.assertEqual(findings[0]["description"], "Potential path traversal")
        self.assertEqual(findings[0]["location"]["file"], "Controllers/HomeController.cs")
        self.assertIn("CWE-22", findings[0]["citations"]["cwe"])

    def test_parse_includes_provenance(self):
        findings = rs.RoslynSecGuardAdapter().parse(ROSLYN_SAMPLE, "g1")
        self.assertTrue(findings)
        self.assertEqual(first(findings)["provenance"]["discovered_by"], "tool:roslyn-secguard")
        self.assertEqual(first(findings)["provenance"]["confirmation_status"], "TOOL")

    def test_parse_malformed_result_logs_diagnostic_and_keeps_siblings(self):
        # OPS-E1A / SEC-G2B: a per-result parse exception must be visible on stderr
        # and must not discard already-parsed siblings.
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            findings = rs.RoslynSecGuardAdapter().parse(ROSLYN_SAMPLE_MALFORMED_SIBLING, "g1")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["tool_evidence"]["rule_id"], "SCS0002")
        self.assertIn("roslyn-secguard: partial capture: 1 malformed record(s)", stderr.getvalue())

    def test_build_target_prefers_solution(self):
        adapter = rs.RoslynSecGuardAdapter()
        with tempfile.TemporaryDirectory() as d:
            csproj = os.path.join(d, "a.csproj")
            sln = os.path.join(d, "b.sln")
            open(csproj, "w").close()
            open(sln, "w").close()
            self.assertEqual(adapter._build_target(d), sln)

    def test_build_target_prefers_root_over_deeper_and_vendored(self):
        # #1119: the app's root solution must win even when a nested project
        # sorts first alphabetically, and a vendored/sample project must never
        # be selected. Old `sorted(...)[0]` would have picked aaa/a.sln.
        adapter = rs.RoslynSecGuardAdapter()
        with tempfile.TemporaryDirectory() as d:
            root_sln = os.path.join(d, "zApp.sln")   # sorts LAST, but is at root
            os.makedirs(os.path.join(d, "aaa"))
            os.makedirs(os.path.join(d, "examples", "demo"))
            open(root_sln, "w").close()
            open(os.path.join(d, "aaa", "a.sln"), "w").close()          # deeper
            open(os.path.join(d, "examples", "demo", "a.sln"), "w").close()  # pruned
            self.assertEqual(adapter._build_target(d), root_sln)

    def test_build_target_never_selects_a_vendored_only_project(self):
        # a candidate that exists ONLY under a pruned dir is not selectable;
        # falls back to the target dir rather than analyzing a dependency.
        adapter = rs.RoslynSecGuardAdapter()
        with tempfile.TemporaryDirectory() as d:
            os.makedirs(os.path.join(d, "node_modules", "pkg"))
            open(os.path.join(d, "node_modules", "pkg", "x.csproj"), "w").close()
            self.assertEqual(adapter._build_target(d), d)

    def test_invoke_builds_in_temp_copy(self):
        adapter = rs.RoslynSecGuardAdapter()
        calls = []
        copied_src = []
        copied_dst = []

        def fake_safe_copytree(src, dst):
            copied_src.append(src)
            copied_dst.append(dst)
            open(os.path.join(dst, "x.csproj"), "w").close()
            # Simulate the scanner's SARIF output (Popen is faked, so nothing else
            # writes out.sarif). #run9 OPS-E1A now fails closed on an ABSENT sarif,
            # so the happy path must actually produce one.
            with open(os.path.join(dst, "out.sarif"), "w") as fh:
                fh.write('{"version": "2.1.0", "runs": []}')
            return 0

        def fake_popen(cmd, **kwargs):
            calls.append((cmd, kwargs))
            return FakePopen(stdout=b"", stderr=b"", returncode=0)

        with mock.patch.object(rs, "_safe_copytree", side_effect=fake_safe_copytree), \
             mock.patch.object(tools_exec.subprocess, "Popen", side_effect=fake_popen):
            with tempfile.TemporaryDirectory() as d:
                open(os.path.join(d, "x.csproj"), "w").close()
                raw, rc = adapter.invoke(d)
                self.assertEqual(rc, 0)
                self.assertIn(b"runs", raw)          # the produced SARIF, not the fail path
                self.assertEqual(copied_src, [d])

        cmd = calls[0][0]
        self.assertEqual(cmd[0], "dotnetarium-scs")
        self.assertTrue(cmd[1].startswith(first(copied_dst)))
        self.assertTrue(any(arg.startswith("--export=") for arg in cmd))
        self.assertIn("--ignore-msbuild-errors", cmd)
        self.assertIn("--no-banner", cmd)


    def test_invoke_fails_closed_on_oversize_sarif(self):
        # #run8 OPS-D1A + #run9 OPS-E1A: an oversize on-disk SARIF
        # (read_capped_report -> None) is NO usable report. It must fail closed to
        # a MISSING signal (rc not in run_tool's ok_codes), not the old b"{}"/rc 0
        # -- which read as a silent "zero findings" clean scan (the OPS-E1A bug).
        adapter = rs.RoslynSecGuardAdapter()

        def fake_popen(cmd, **kwargs):
            return FakePopen(stdout=b"", stderr=b"", returncode=0)

        with mock.patch.object(rs, "_safe_copytree", return_value=0), \
             mock.patch.object(tools_exec.subprocess, "Popen", side_effect=fake_popen), \
             mock.patch("scripts.tools.roslyn_secguard.os.path.exists", return_value=True), \
             mock.patch("scripts.tools.roslyn_secguard.read_capped_report", return_value=None), \
             contextlib.redirect_stderr(io.StringIO()):
            with tempfile.TemporaryDirectory() as d:
                open(os.path.join(d, "x.csproj"), "w").close()
                raw, rc = adapter.invoke(d)
        self.assertEqual(raw, b"")
        self.assertNotIn(rc, (0, 1))              # recorded missing, not clean

    def test_invoke_fails_closed_when_sarif_absent(self):
        # #run9 OPS-E1A: the scanner exited ok (rc 0/1) but wrote NO out.sarif --
        # a scan that never actually analyzed. It must be recorded MISSING, not a
        # silent "zero findings" clean result.
        adapter = rs.RoslynSecGuardAdapter()

        def fake_popen(cmd, **kwargs):
            return FakePopen(stdout=b"", stderr=b"", returncode=0)   # ok rc, no sarif

        with mock.patch.object(rs, "_safe_copytree", return_value=0), \
             mock.patch.object(tools_exec.subprocess, "Popen", side_effect=fake_popen), \
             contextlib.redirect_stderr(io.StringIO()):
            with tempfile.TemporaryDirectory() as d:
                open(os.path.join(d, "x.csproj"), "w").close()
                raw, rc = adapter.invoke(d)                          # tmp/out.sarif never created
        self.assertEqual(raw, b"")
        self.assertNotIn(rc, (0, 1))

    def test_safe_copytree_caps_total_bytes(self):
        # #run9 OPS-D1A: a target that would blow past the byte cap raises before
        # the breaching copy, so the adapter fails closed rather than filling disk.
        with tempfile.TemporaryDirectory() as src, tempfile.TemporaryDirectory() as dst:
            with open(os.path.join(src, "big.bin"), "wb") as fh:
                fh.write(b"x" * 5000)
            with mock.patch.object(rs, "_MAX_COPY_BYTES", 1000):
                with self.assertRaises(ValueError):
                    rs._safe_copytree(src, os.path.join(dst, "out"))

    def test_safe_copytree_caps_file_count(self):
        with tempfile.TemporaryDirectory() as src, tempfile.TemporaryDirectory() as dst:
            for i in range(5):
                open(os.path.join(src, "f%d.txt" % i), "w").close()
            with mock.patch.object(rs, "_MAX_COPY_FILES", 2):
                with self.assertRaises(ValueError):
                    rs._safe_copytree(src, os.path.join(dst, "out"))

    def test_safe_copytree_under_cap_copies_normally(self):
        with tempfile.TemporaryDirectory() as src, tempfile.TemporaryDirectory() as dst:
            with open(os.path.join(src, "a.txt"), "w") as fh:
                fh.write("hello")
            out = os.path.join(dst, "out")
            rs._safe_copytree(src, out)
            self.assertTrue(os.path.exists(os.path.join(out, "a.txt")))


class TestRebaseSarifUris(unittest.TestCase):
    """#1116: SARIF uris rooted at the ephemeral build copy (tmp) are rewritten
    to repo-relative, so /tmp/roslyn-XXX/ never leaks into location.file and
    findings match files by a stable path (delta gate scoping, dedup)."""

    def _run(self, locations):
        with tempfile.TemporaryDirectory(prefix="roslyn-") as tmp:
            raw = json.dumps({"runs": [{"results": [{"locations": locations(tmp)}]}]}).encode()
            return json.loads(rs._rebase_sarif_uris(raw, tmp))

    def _location(self, out):
        """The sole rebased location, each hop guarded (TST-B3A): a regression
        that drops the run, the result or the location fails by name here
        instead of as a bare IndexError in the assertion below."""
        run = only(out["runs"], "run")
        result = only(run["results"], "result")
        return only(result["locations"], "location")

    def test_v2_artifact_location_rebased(self):
        out = self._run(lambda tmp: [{"physicalLocation": {"artifactLocation": {
            "uri": "file://" + os.path.join(os.path.realpath(tmp), "MyApp", "Foo.cs")}}}])
        got = self._location(out)["physicalLocation"]["artifactLocation"]["uri"]
        self.assertEqual(got, os.path.join("MyApp", "Foo.cs"))

    def test_v1_result_file_rebased(self):
        out = self._run(lambda tmp: [{"resultFile": {
            "uri": "file://" + os.path.join(os.path.realpath(tmp), "a.cs")}}])
        self.assertEqual(self._location(out)["resultFile"]["uri"], "a.cs")

    def test_uri_outside_tmp_left_unchanged(self):
        out = self._run(lambda tmp: [{"physicalLocation": {"artifactLocation": {
            "uri": "src/App.cs"}}}])
        self.assertEqual(
            self._location(out)["physicalLocation"]["artifactLocation"]["uri"],
            "src/App.cs")

    def test_unparseable_returned_unchanged(self):
        self.assertEqual(rs._rebase_sarif_uris(b"{not json", "/tmp/x"), b"{not json")


class TestSafeCopytree(unittest.TestCase):
    def _tree(self, d):
        os.makedirs(os.path.join(d, "src", "sub"))
        with open(os.path.join(d, "src", "app.csproj"), "w") as fh:
            fh.write("<Project/>")
        with open(os.path.join(d, "outside.txt"), "w") as fh:
            fh.write("SECRET")
        return os.path.join(d, "src")

    def test_out_of_tree_symlink_is_skipped_and_counted(self):
        with tempfile.TemporaryDirectory() as d:
            src = self._tree(d)
            os.symlink(os.path.join(d, "outside.txt"),
                       os.path.join(src, "leak.cs"))
            dst = os.path.join(d, "dst")
            skipped = rs._safe_copytree(src, dst)
            self.assertEqual(skipped, 1)
            self.assertFalse(os.path.lexists(os.path.join(dst, "leak.cs")))
            self.assertTrue(os.path.exists(os.path.join(dst, "app.csproj")))

    def test_in_tree_symlink_copied_as_link(self):
        with tempfile.TemporaryDirectory() as d:
            src = self._tree(d)
            os.symlink("app.csproj", os.path.join(src, "alias.csproj"))
            dst = os.path.join(d, "dst")
            self.assertEqual(rs._safe_copytree(src, dst), 0)
            self.assertTrue(os.path.islink(os.path.join(dst, "alias.csproj")))

    def test_dangling_symlink_does_not_abort(self):
        with tempfile.TemporaryDirectory() as d:
            src = self._tree(d)
            os.symlink(os.path.join(d, "gone.txt"),
                       os.path.join(src, "dangling.cs"))
            dst = os.path.join(d, "dst")
            skipped = rs._safe_copytree(src, dst)   # must not raise
            self.assertEqual(skipped, 1)

    def test_symlink_loop_terminates(self):
        with tempfile.TemporaryDirectory() as d:
            src = self._tree(d)
            os.symlink(src, os.path.join(src, "sub", "loop"))
            dst = os.path.join(d, "dst")
            rs._safe_copytree(src, dst)             # must return, not recurse
            self.assertTrue(os.path.exists(os.path.join(dst, "sub")))

    def test_sibling_prefix_dir_is_out_of_tree(self):
        with tempfile.TemporaryDirectory() as d:
            src = self._tree(d)                      # <d>/src
            evil = os.path.join(d, "src-evil")
            os.makedirs(evil)
            with open(os.path.join(evil, "secret.txt"), "w") as fh:
                fh.write("SECRET")
            os.symlink(os.path.join(evil, "secret.txt"),
                       os.path.join(src, "leak.cs"))
            dst = os.path.join(d, "dst")
            skipped = rs._safe_copytree(src, dst)
            self.assertEqual(skipped, 1)
            self.assertFalse(os.path.lexists(os.path.join(dst, "leak.cs")))


class TestScsOnlyFilter(unittest.TestCase):
    def test_non_scs_results_are_dropped(self):
        found = rs.RoslynSecGuardAdapter().parse(MIXED_SARIF, "g")
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["tool_evidence"]["rule_id"], "SCS0002")


class TestRoslynSecGuardIsApplicable(unittest.TestCase):
    def test_applicable_when_csproj_present(self):
        with tempfile.TemporaryDirectory() as d:
            open(os.path.join(d, "App.csproj"), "w").close()
            self._restored(d)
            self.assertTrue(rs.RoslynSecGuardAdapter().is_applicable(d))

    def _restored(self, d):
        # #calibration-6: applicability now requires NuGet restore output as
        # well as a project file -- without it Roslyn cannot resolve
        # System.Object, let alone the target's own code. These two tests
        # encoded the pre-#calibration-6 contract (a bare project file is
        # enough), which btcpayserver disproved on a real target.
        obj = os.path.join(d, "obj")
        os.makedirs(obj, exist_ok=True)
        open(os.path.join(obj, "project.assets.json"), "w").close()

    def test_applicable_when_sln_present(self):
        with tempfile.TemporaryDirectory() as d:
            open(os.path.join(d, "App.sln"), "w").close()
            self._restored(d)
            self.assertTrue(rs.RoslynSecGuardAdapter().is_applicable(d))

    def test_not_applicable_without_dotnet_project_files(self):
        with tempfile.TemporaryDirectory() as d:
            open(os.path.join(d, "Program.py"), "w").close()
            self.assertFalse(rs.RoslynSecGuardAdapter().is_applicable(d))

    def test_not_applicable_when_target_is_not_a_directory(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "App.csproj")
            open(path, "w").close()
            self.assertFalse(rs.RoslynSecGuardAdapter().is_applicable(path))


class TestRequiresRestoredDependencies(unittest.TestCase):
    """#calibration-6: a .csproj alone is not a scannable target.

    DotnetariumSCS compiles through Roslyn. Without restored reference
    assemblies every file fails with `CS0518: Predefined type 'System.Object'
    is not defined`, the scanner writes an empty-but-valid SARIF and exits 2,
    the adapter discards it, and the run is GATED on tools_absent -- the same
    shape as brakeman on fzf (#1452) and gosec on Go (#1457).

    Scans are `--network none` with a read-only mount, so restore can never
    happen mid-scan. Selecting the tool on a bare clone only manufactures a gate.
    """

    def _project(self, d, *, restored):
        with open(os.path.join(d, "App.csproj"), "w", encoding="utf-8") as fh:
            fh.write("<Project Sdk=\"Microsoft.NET.Sdk\"></Project>\n")
        if restored:
            obj = os.path.join(d, "obj")
            os.makedirs(obj, exist_ok=True)
            with open(os.path.join(obj, "project.assets.json"), "w",
                      encoding="utf-8") as fh:
                fh.write("{}")
        return d

    def test_bare_clone_is_not_applicable(self):
        a = rs.RoslynSecGuardAdapter()
        with tempfile.TemporaryDirectory() as d:
            self._project(d, restored=False)
            self.assertFalse(
                a.is_applicable(d),
                "a C# project with no restore output cannot be compiled, so "
                "selecting it only produces a tools_absent gate")

    def test_restored_project_is_applicable(self):
        a = rs.RoslynSecGuardAdapter()
        with tempfile.TemporaryDirectory() as d:
            self._project(d, restored=True)
            self.assertTrue(a.is_applicable(d),
                            "a restored workspace is still a valid target")

    def test_restore_marker_is_found_at_depth(self):
        # Real solutions nest projects; the marker is per-project, not at root.
        a = rs.RoslynSecGuardAdapter()
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "App.sln"), "w", encoding="utf-8") as fh:
                fh.write("Microsoft Visual Studio Solution File\n")
            deep = os.path.join(d, "src", "Web", "obj")
            os.makedirs(deep)
            with open(os.path.join(deep, "project.assets.json"), "w",
                      encoding="utf-8") as fh:
                fh.write("{}")
            self.assertTrue(a.is_applicable(d))

    def test_a_non_csharp_tree_is_still_not_applicable(self):
        a = rs.RoslynSecGuardAdapter()
        with tempfile.TemporaryDirectory() as d:
            os.makedirs(os.path.join(d, "obj"))
            with open(os.path.join(d, "obj", "project.assets.json"), "w",
                      encoding="utf-8") as fh:
                fh.write("{}")
            self.assertFalse(a.is_applicable(d),
                             "restore output without a project is not a C# target")


class TestCopyDirectoryCap(unittest.TestCase):
    """#1576 (run-13 OPS-3539258787): the copy capped files, not directories.

    _safe_copytree creates a destination directory for every real directory
    os.walk visits, but only regular files incremented the counters. An
    arbitrarily broad or deep hierarchy of EMPTY directories therefore passed
    both caps untouched and could exhaust the temp volume's inodes and the
    traversal itself -- all of it before the scanner's timed run even starts.
    """

    def _fan_out(self, root, n):
        for i in range(n):
            os.makedirs(os.path.join(root, "d%03d" % i))

    def test_a_fan_out_of_empty_directories_is_refused(self):
        with tempfile.TemporaryDirectory() as src, tempfile.TemporaryDirectory() as dst:
            self._fan_out(src, 8)
            with mock.patch.object(rs, "_MAX_COPY_DIRS", 3):
                with self.assertRaises(ValueError) as caught:
                    rs._safe_copytree(src, os.path.join(dst, "out"))
        self.assertIn("director", str(caught.exception))

    def test_a_deep_chain_of_empty_directories_is_refused(self):
        with tempfile.TemporaryDirectory() as src, tempfile.TemporaryDirectory() as dst:
            os.makedirs(os.path.join(src, *["deep"] * 8))
            with mock.patch.object(rs, "_MAX_COPY_DIRS", 3):
                with self.assertRaises(ValueError):
                    rs._safe_copytree(src, os.path.join(dst, "out"))

    def test_preserved_symlinks_count_toward_the_entry_cap(self):
        # An in-tree link is a destination inode too, and a million of them
        # costs what a million files costs.
        with tempfile.TemporaryDirectory() as src, tempfile.TemporaryDirectory() as dst:
            open(os.path.join(src, "real.txt"), "w").close()
            for i in range(6):
                os.symlink("real.txt", os.path.join(src, "l%d" % i))
            with mock.patch.object(rs, "_MAX_COPY_FILES", 3):
                with self.assertRaises(ValueError):
                    rs._safe_copytree(src, os.path.join(dst, "out"))

    def test_a_normal_tree_is_still_copied(self):
        with tempfile.TemporaryDirectory() as src, tempfile.TemporaryDirectory() as dst:
            os.makedirs(os.path.join(src, "a", "b"))
            with open(os.path.join(src, "a", "b", "x.cs"), "w") as fh:
                fh.write("class X {}")
            out = os.path.join(dst, "out")
            rs._safe_copytree(src, out)
            self.assertTrue(os.path.exists(os.path.join(out, "a", "b", "x.cs")))

    def test_the_directory_cap_clears_any_real_project(self):
        self.assertGreaterEqual(rs._MAX_COPY_DIRS, 100_000)


class TestSarifWriteIsBounded(unittest.TestCase):
    """#1576 (run-13 OPS-2007447947): the SARIF export had no write-time cap.

    The adapter handed dotnetarium-scs an unrestricted --export path and read
    it with read_capped_report only once the scanner had returned. The 50 MiB
    ceiling protected the adapter's MEMORY; nothing protected the temp volume
    the scanner was writing to for up to 600 seconds.
    """

    def _invoke(self, fake_run):
        with tempfile.TemporaryDirectory() as d:
            open(os.path.join(d, "x.csproj"), "w").close()
            with mock.patch.object(rs, "_safe_copytree", return_value=0), \
                    mock.patch.object(rs, "run_tool", side_effect=fake_run):
                return rs.RoslynSecGuardAdapter().invoke(d)

    def test_the_export_path_is_watched_while_the_scanner_writes(self):
        seen = {}

        def fake_run(cmd, **kw):
            seen.update(kw)
            seen["export"] = [a for a in cmd if a.startswith("--export=")][0][9:]
            return b"", 0

        with contextlib.redirect_stderr(io.StringIO()):
            self._invoke(fake_run)
        self.assertEqual(seen["watch_path"], seen["export"])
        # The cap itself is run_tool's default, which test_base pins to the
        # same MAX_TOOL_OUTPUT_BYTES read_capped_report refuses at.
        self.assertTrue(seen["start_new_session"])

    def test_an_overrun_is_a_disclosed_tool_failure_not_a_clean_scan(self):
        def fake_run(cmd, **kw):
            raise tools_base.OutputCapExceeded(kw["watch_path"], 50, 100)

        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            raw, rc = self._invoke(fake_run)
        self.assertEqual(raw, b"")
        self.assertNotIn(rc, (0, 1))       # recorded missing, never clean
        self.assertIn("write-time output cap", err.getvalue())


class TestVendorCweTable(unittest.TestCase):
    """#2325 (COD-1750030735): `_ROSLYN_CWE` is DotnetariumSCS 1.1.0's own
    31-rule table now, not nine hand-picked entries with one wrong and one
    phantom. SCS0026 is LDAP injection (CWE-90); cross-site scripting is
    SCS0029 (CWE-79), which the old table lacked entirely. SCS0041 was never
    a rule this tool shipped.
    """

    _EXPECTED_IDS = frozenset(
        "SCS%04d" % i for i in
        list(range(1, 14)) + list(range(15, 20)) + list(range(21, 25)) + list(range(26, 35)))

    def test_the_table_has_exactly_the_vendors_31_rule_ids(self):
        self.assertEqual(31, len(rs._ROSLYN_CWE))
        self.assertEqual(self._EXPECTED_IDS, set(rs._ROSLYN_CWE))

    def test_scs0041_is_absent(self):
        self.assertNotIn("SCS0041", rs._ROSLYN_CWE)

    def test_every_value_is_a_cwe_id(self):
        for rule_id, cwe in rs._ROSLYN_CWE.items():
            with self.subTest(rule_id=rule_id):
                self.assertRegex(cwe, r"^CWE-\d+$")

    def test_scs0026_is_ldap_injection_and_scs0029_is_xss(self):
        self.assertEqual("CWE-90", rs._ROSLYN_CWE["SCS0026"])
        self.assertEqual("CWE-79", rs._ROSLYN_CWE["SCS0029"])

    def test_a_four_digit_cwe_id_is_kept_whole(self):
        self.assertEqual("CWE-1004", rs._ROSLYN_CWE["SCS0009"])

    def test_spot_values_the_old_nine_entry_table_never_named(self):
        self.assertEqual("CWE-643", rs._ROSLYN_CWE["SCS0003"])   # XPath injection
        self.assertEqual("CWE-524", rs._ROSLYN_CWE["SCS0019"])   # OutputCache vs auth
        self.assertEqual("CWE-521", rs._ROSLYN_CWE["SCS0032"])   # weak password policy


class TestRoslynGoldenParity(unittest.TestCase):
    """Every rule descriptor DotnetariumSCS actually emitted in a captured
    scan is a table key, and the golden's own findings cite the vendor's CWE.
    """

    GOLDEN = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                          "goldens", "tool-raw", "roslyn-secguard.raw")

    def test_every_golden_rule_descriptor_is_a_table_key(self):
        with open(self.GOLDEN, "rb") as fh:
            data = json.load(fh)
        rules = only(data["runs"])["tool"]["driver"]["rules"]
        rule_ids = [rule["id"] for rule in rules]
        self.assertTrue(rule_ids)
        for rule_id in rule_ids:
            with self.subTest(rule_id=rule_id):
                self.assertIn(rule_id, rs._ROSLYN_CWE)

    def test_the_goldens_findings_cite_the_vendors_cwe(self):
        with open(self.GOLDEN, "rb") as fh:
            raw = fh.read()
        findings = rs.RoslynSecGuardAdapter().parse(raw, "g1")
        self.assertTrue(findings)
        for finding in findings:
            with self.subTest(rule_id=finding["tool_evidence"]["rule_id"]):
                self.assertEqual(["CWE-352"], finding["citations"]["cwe"])


class TestUnmappedRuleShipsWithNoFabricatedCitation(unittest.TestCase):
    def test_scs0000_has_no_cwe_and_ships_without_a_citations_key(self):
        # SCS0000 is the analyzer's own proof-of-run notice; the vendor's
        # Messages.yml gives it no `cwe`, so it must stay uncited rather than
        # borrow one.
        sample = json.dumps({
            "runs": [{
                "results": [{
                    "ruleId": "SCS0000",
                    "message": {"text": "Compilation analysis completed for X."},
                    "locations": [{
                        "physicalLocation": {
                            "artifactLocation": {"uri": "Program.cs"},
                            "region": {"startLine": 1},
                        }
                    }],
                }]
            }]
        }).encode()
        finding = only(rs.RoslynSecGuardAdapter().parse(sample, "g1"))
        self.assertNotIn("citations", finding)


class TestVendorVersionMatchesTheDockerfilePin(unittest.TestCase):
    """#2325 (COD-1750030735): `_ROSLYN_CWE`'s provenance comment names the
    DotnetariumSCS version it was generated from, but nothing asserted it
    still matches the Dockerfile's own `ARG DOTNETARIUM_SCS_VERSION` pin --
    the same failure mode #2275/#2285 guards for spotbugs.py, one level up
    (`TestVendorVersionsMatchTheDockerfilePins` in test_spotbugs.py).
    """

    def test_the_constant_matches_the_dockerfiles_arg_pin(self):
        with open(os.path.join(REPO_ROOT, "Dockerfile"), encoding="utf-8") as fh:
            dockerfile = fh.read()
        arg = re.search(r"ARG DOTNETARIUM_SCS_VERSION=(\S+)", dockerfile)
        self.assertIsNotNone(arg, "no ARG DOTNETARIUM_SCS_VERSION in Dockerfile")
        self.assertEqual(
            arg.group(1), rs._TABLE_DOTNETARIUM_SCS_VERSION,
            "Dockerfile's DOTNETARIUM_SCS_VERSION no longer matches the version "
            "_ROSLYN_CWE was generated from -- regenerate _ROSLYN_CWE from the "
            "new version's embedded Messages.yml and update "
            "_TABLE_DOTNETARIUM_SCS_VERSION in roslyn_secguard.py")

    def test_the_provenance_comment_still_names_the_constant(self):
        # Read the module SOURCE and keep only comment lines: the constant's
        # own assignment line also contains its value, and checking the
        # unfiltered file would pass even if the surrounding prose never
        # mentioned it, so the comment could still drift from the constant
        # unnoticed.
        with open(rs.__file__, encoding="utf-8") as fh:
            comments = "".join(line for line in fh if line.lstrip().startswith("#"))
        self.assertIn(rs._TABLE_DOTNETARIUM_SCS_VERSION, comments)


_SLN_ENTRY = ('Project("{FAE04EC0-301F-11D3-BF4B-00C04F79EFBC}") = "%s", "%s", '
              '"{11111111-1111-1111-1111-111111111111}"\r\nEndProject\r\n')


class TestUnreachedProjectsAreDisclosed(unittest.TestCase):
    """#3248: roslyn-secguard builds ONE solution or project. A root App.sln
    that lists only Benign/Benign.csproj hid Vuln/Vuln.csproj, and the note said
    so on stderr alone. The projects the build does not reach are now named in
    the coverage manifest; every published path comes from the filesystem walk,
    never from the solution's own text."""

    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="roslyn-3248-")
        self.addCleanup(__import__("shutil").rmtree, self.root, ignore_errors=True)

    def _write(self, rel, text="<Project Sdk=\"Microsoft.NET.Sdk\" />\n"):
        path = os.path.join(self.root, rel)
        os.makedirs(os.path.dirname(path) or self.root, exist_ok=True)
        with open(path, "w", encoding="utf-8", newline="") as fh:
            fh.write(text)

    def _repro(self, sln_entries=(("Benign", "Benign\\Benign.csproj"),)):
        self._write("App.sln", "Microsoft Visual Studio Solution File\r\n" + "".join(
            _SLN_ENTRY % entry for entry in sln_entries))
        self._write("Benign/Benign.csproj")
        self._write("Vuln/Vuln.csproj")

    def _report(self):
        """The adapter's coverage-manifest answer, asserted present FIRST: an
        adapter with no answer is the #3248 defect, not a missing name."""
        hook = getattr(rs.RoslynSecGuardAdapter(), "sanitization_report", None)
        report = hook(self.root) if hook else None
        self.assertIsNotNone(report, "the projects the build does not reach are not disclosed")
        return report

    def _lines(self, report):
        return [row["line"] for row in report["dropped"]]

    def test_the_issue_repro_names_the_hidden_project(self):
        self._repro()
        report = self._report()
        self.assertEqual("App.sln", report["source"])
        self.assertEqual(["Vuln/Vuln.csproj"], self._lines(report))
        self.assertEqual(1, report["kept"])
        reasons = {row["reason"] for row in report["dropped"]}
        self.assertEqual({"not referenced by the analysed solution App.sln"}, reasons)

    def test_a_path_only_the_solution_names_is_never_published(self):
        self._repro((("Benign", "Benign\\Benign.csproj"),
                     ("Evil", "..\\..\\outside\\Evil.csproj"),
                     ("Ghost", "Ghost\\Ghost.csproj")))
        report = self._report()
        self.assertEqual(["Vuln/Vuln.csproj"], self._lines(report))

    def test_vendored_and_sample_trees_are_pruned_like_the_build_choice(self):
        self._repro()
        self._write("samples/Demo/Demo.csproj")
        self._write("node_modules/x/X.csproj")
        report = self._report()
        self.assertEqual(["Vuln/Vuln.csproj"], self._lines(report))

    def test_an_unreadable_solution_overstates_the_gap_rather_than_hiding_it(self):
        self._repro()
        # One byte under the solution's size: the whole file is still READ (the
        # read takes cap + 1), so a parse of it would find Benign -- only the
        # size refusal makes the listing fail loud rather than partial.
        cap = os.path.getsize(os.path.join(self.root, "App.sln")) - 1
        with mock.patch.object(rs, "_MAX_SLN_BYTES", cap, create=True):
            report = self._report()
        self.assertEqual(["Benign/Benign.csproj", "Vuln/Vuln.csproj"], self._lines(report))

    def test_a_symlinked_solution_is_not_followed(self):
        self._repro()
        real = os.path.join(self.root, "real.sln.txt")
        os.replace(os.path.join(self.root, "App.sln"), real)
        os.symlink(real, os.path.join(self.root, "App.sln"))
        report = self._report()
        self.assertEqual(["Benign/Benign.csproj", "Vuln/Vuln.csproj"], self._lines(report))

    def test_a_tree_with_no_solution_names_every_project_but_the_one_built(self):
        self._write("App.csproj")
        self._write("Tools/Tools.csproj")
        report = self._report()
        self.assertEqual("App.csproj", report["source"])
        self.assertEqual(["Tools/Tools.csproj"], self._lines(report))

    def test_the_rows_are_capped_and_the_rest_counted(self):
        self._repro()
        self._write("More/More.csproj")
        with mock.patch.object(rs, "_MAX_UNREACHED", 1, create=True):
            report = self._report()
        self.assertEqual(["More/More.csproj"], self._lines(report))
        self.assertEqual(1, report["dropped_truncated"])

    def test_a_tree_with_nothing_to_build_reports_nothing(self):
        hook = getattr(rs.RoslynSecGuardAdapter(), "sanitization_report", lambda _t: None)
        self.assertIsNone(hook(self.root))

    def test_the_runner_carries_it_into_the_manifest_and_the_report_line(self):
        # The runner's own collector, the one that fills the manifest's
        # `sanitized` for every EFFECTIVE adapter (so only on the opt-in path).
        import scripts.html_report as html_report
        import scripts.tools_manifest as tools_manifest
        from scripts.tools import ADAPTERS
        self._repro()
        sanitized = tools_manifest.collect_sanitization(
            {"roslyn-secguard": ADAPTERS["roslyn-secguard"]}, self.root)
        self.assertIn("roslyn-secguard", sanitized, "nothing reached the manifest")
        self.assertEqual(["Vuln/Vuln.csproj"], self._lines(sanitized["roslyn-secguard"]))
        self.assertEqual(
            ["roslyn-secguard: 1 project not analysed (outside the one solution or "
             "project it builds)"],
            html_report._partial_audit_notes({"roslyn-secguard": sanitized["roslyn-secguard"]}))



if __name__ == "__main__":
    unittest.main()

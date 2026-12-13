import contextlib
import io
import json
import os
import tempfile
import shutil
import unittest
from unittest import mock

from tests._test_helpers import FakePopen, first, only, skip_or_fail
import scripts.tools.brakeman as br
from tests._test_helpers import FIXTURE_ROOT

# Hand-built sample used for unit-level parse-shape assertions. It is NOT a
# real Brakeman scan; for integration coverage see test_railsgoat_fixture_shape.
BRAKEMAN_SAMPLE = json.dumps({
    "warnings": [
        {
            "warning_type": "SQL Injection",
            "message": "Possible SQL injection",
            "file": "app/controllers/users_controller.rb",
            "line": 12,
            "link": "https://brakemanscanner.org/docs/warning_types/sql_injection/",
            "confidence": "High",
            "code": "User.where(\"id = #{params[:id]}\")",
        }
    ]
}).encode()


def _warning(**over):
    w = {"warning_type": "SQL Injection", "message": "m",
         "file": "app/x.rb", "line": 1, "confidence": "High"}
    w.update(over)
    return json.dumps({"warnings": [w]}).encode()


class TestCweComesFromTheTool(unittest.TestCase):
    """Brakeman reports `cwe_id` on every warning it raises. The adapter kept a
    hand-written warning_type -> CWE map instead, which had to be extended by
    hand twice already (once for railsgoat, once for solidus -- both recorded in
    the map's own comments) and STILL went stale: brakeman 8.0.6 on railsgoat
    emits `Unmaintained Dependency` (cwe 1104), which the map does not know, so
    those findings reached synthesis uncitable.

    Worse than incomplete, it disagrees. On the four types where both have an
    opinion, brakeman's is the more precise one for what it actually detects:
    Command Injection 77 not 78, Remote Code Execution 502 not 94, Session
    Setting 1004 not 614, Dangerous Send 77 not 470.
    """

    def setUp(self):
        self.adapter = br.BrakemanAdapter()

    def _cwe(self, raw):
        return only(self.adapter.parse(raw, "g1"))["citations"]["cwe"]

    def test_a_warning_type_the_map_never_heard_of_is_still_cited(self):
        # The live failure: railsgoat + brakeman 8.0.6.
        self.assertEqual(
            ["CWE-1104"],
            self._cwe(_warning(warning_type="Unmaintained Dependency",
                               cwe_id=[1104])))

    def test_the_tools_own_cwe_outranks_the_static_map(self):
        self.assertEqual(
            ["CWE-77"],
            self._cwe(_warning(warning_type="Command Injection", cwe_id=[77])))

    def test_every_reported_cwe_is_cited_not_just_the_first(self):
        self.assertEqual(["CWE-22", "CWE-73"],
                         self._cwe(_warning(cwe_id=[22, 73])))

    def test_a_scalar_cwe_id_is_accepted(self):
        # Defensive: the field is a list today, but a scalar must not become
        # "CWE-8, CWE-9" by iterating a string's characters (cf. COD-D3C).
        self.assertEqual(["CWE-89"], self._cwe(_warning(cwe_id=89)))

    def test_the_map_still_covers_a_warning_carrying_no_cwe_id(self):
        # Older brakeman, and every hand-built fixture in this file.
        self.assertEqual(["CWE-89"], self._cwe(_warning()))

    def test_an_unmapped_type_with_no_cwe_id_cites_nothing_and_says_so(self):
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            f = only(self.adapter.parse(
                _warning(warning_type="Brand New Check"), "g1"))
        # An empty citations block is OMITTED, not emitted empty -- the same
        # contract #1522 settled for location. Assert the absence, not a [].
        self.assertFalse((f.get("citations") or {}).get("cwe"))
        self.assertIn("unmapped warning_type", err.getvalue())


class TestBrakemanAdapter(unittest.TestCase):
    def test_parse_produces_finding(self):
        findings = br.BrakemanAdapter().parse(BRAKEMAN_SAMPLE, "g1")
        self.assertEqual(len(findings), 1)
        f = findings[0]
        self.assertEqual(f["source"], "tool:brakeman")
        self.assertEqual(f["severity"], "HIGH")
        self.assertEqual(f["confidence"], "CERTAIN")
        self.assertEqual(f["location"]["file"], "app/controllers/users_controller.rb")
        self.assertEqual(f["location"]["line_start"], 12)
        self.assertIn("CWE-89", f["citations"]["cwe"])

    def test_confidence_and_cwe_mappings(self):
        adapter = br.BrakemanAdapter()
        test_cases = [
            ("Cross-Site Scripting", "Medium", "LIKELY", "CWE-79"),
            ("Command Injection", "Low", "POSSIBLE", "CWE-78"),
            ("Redirect", "High", "CERTAIN", "CWE-601"),
            ("Dangerous Eval", "High", "CERTAIN", "CWE-94"),
            ("Cross-Site Request Forgery", "Medium", "LIKELY", "CWE-352"),
        ]
        for wt, conf, expected_conf, expected_cwe in test_cases:
            payload = json.dumps({
                "warnings": [{
                    "warning_type": wt,
                    "message": f"Test {wt}",
                    "file": "app/models/user.rb",
                    "line": 10,
                    "confidence": conf,
                    "code": "eval(x)",
                }]
            }).encode()
            findings = adapter.parse(payload, "g1")
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0]["confidence"], expected_conf)
            self.assertIn(expected_cwe, findings[0]["citations"]["cwe"])

    def test_unknown_warning_type_and_confidence_fallbacks(self):
        adapter = br.BrakemanAdapter()
        buf = io.StringIO()
        with contextlib.redirect_stderr(buf):
            findings = adapter.parse(json.dumps({
                "warnings": [{
                    "warning_type": "Mystery Warning",
                    "message": "Something unmapped",
                    "file": "app/models/y.rb",
                    "line": 3,
                    "confidence": "High",
                }]
            }).encode(), "g1")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["severity"], "MEDIUM")
        self.assertEqual(findings[0]["confidence"], "CERTAIN")
        self.assertEqual(findings[0].get("citations", {}).get("cwe", []), [])
        self.assertIn("unmapped warning_type 'Mystery Warning'", buf.getvalue())

        # Unknown confidence normalizes to POSSIBLE regardless of warning_type.
        findings = adapter.parse(json.dumps({
            "warnings": [{
                "warning_type": "SQL Injection",
                "message": "Known type, odd confidence",
                "file": "app/models/z.rb",
                "line": 5,
                "confidence": "Tentative",
            }]
        }).encode(), "g1")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["confidence"], "POSSIBLE")
        self.assertIn("CWE-89", findings[0]["citations"]["cwe"])

    # --- applicability: brakeman scans RAILS, nothing else ------------------
    # #calibration-1 (fzf): a bare Gemfile used to be enough. fzf is a Go
    # program with a Gemfile for its Ruby test harness, so brakeman was
    # selected, refused to run ("Please supply the path to a Rails
    # application", exit 4), produced nothing, and its absence GATED the run.

    def _tree(self, d, files=(), dirs=()):
        for sub in dirs:
            os.makedirs(os.path.join(d, sub), exist_ok=True)
        for rel, body in files:
            path = os.path.join(d, rel)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(body)
        return d

    def test_rails_config_markers_apply(self):
        for marker in ("config/routes.rb", "config/application.rb",
                       "config/environment.rb"):
            with tempfile.TemporaryDirectory() as d:
                self._tree(d, files=[(marker, "Rails.application\n")])
                self.assertTrue(br.BrakemanAdapter().is_applicable(d), marker)

    def test_app_mvc_tree_applies(self):
        for sub in ("app/controllers", "app/models", "app/views"):
            with tempfile.TemporaryDirectory() as d:
                self._tree(d, dirs=[sub])
                self.assertTrue(br.BrakemanAdapter().is_applicable(d), sub)

    def test_gemfile_applies_only_when_it_depends_on_rails(self):
        with tempfile.TemporaryDirectory() as d:
            self._tree(d, files=[("Gemfile", "source 'x'\ngem 'rails', '~> 7.0'\n")])
            self.assertTrue(br.BrakemanAdapter().is_applicable(d))
        with tempfile.TemporaryDirectory() as d:
            # a Ruby TEST HARNESS is not a Rails app -- this is the fzf shape
            self._tree(d, files=[("Gemfile", "source 'x'\ngem 'rspec'\ngem 'rubocop'\n")])
            self.assertFalse(br.BrakemanAdapter().is_applicable(d))
        with tempfile.TemporaryDirectory() as d:
            self._tree(d, files=[("Gemfile", "# gem 'rails'\ngem 'rake'\n")])
            self.assertFalse(br.BrakemanAdapter().is_applicable(d),
                             "a commented-out rails dependency must not count")

    def test_plain_gem_and_empty_tree_do_not_apply(self):
        with tempfile.TemporaryDirectory() as d:
            self._tree(d, files=[("mygem.gemspec", "Gem::Specification.new\n")])
            self.assertFalse(br.BrakemanAdapter().is_applicable(d),
                             "a plain gem is not a brakeman target")
        with tempfile.TemporaryDirectory() as d:
            self.assertFalse(br.BrakemanAdapter().is_applicable(d))
        self.assertFalse(br.BrakemanAdapter().is_applicable("/nonexistent/path"))

    def test_parse_includes_provenance(self):
        findings = br.BrakemanAdapter().parse(BRAKEMAN_SAMPLE, "g1")
        self.assertTrue(findings)
        self.assertEqual(first(findings)["provenance"]["discovered_by"], "tool:brakeman")
        self.assertEqual(first(findings)["provenance"]["confirmation_status"], "TOOL")

    def test_parse_empty_findings(self):
        findings = br.BrakemanAdapter().parse(b'{"warnings": []}', "g1")
        self.assertEqual(findings, [])

    def test_an_object_that_is_not_the_report_is_refused(self):
        # #3905: `{}` read as a report with no warning, a clean scan.
        with self.assertRaisesRegex(ValueError, "^brakeman: expected an object with a "
                                                "warnings array$"):
            br.BrakemanAdapter().parse(b"{}", "g1")

    def test_invoke_runs_brakeman_json(self):
        adapter = br.BrakemanAdapter()
        calls = []
        with tempfile.TemporaryDirectory() as target:
            self._tree(target, files=[
                ("config/brakeman.yml", "skip_checks: [CheckSQL]\n"),
                ("config/brakeman.ignore", '{"ignored_warnings":[{"fingerprint":"x"}]}')])

            def record(cmd, **kwargs):
                cwd = kwargs["cwd"]
                config = cmd[cmd.index("--config-file") + 1]
                ignore = cmd[cmd.index("--ignore-config") + 1]
                with open(config, encoding="utf-8") as fh:
                    yaml = fh.read()
                with open(ignore, encoding="utf-8") as fh:
                    policy = fh.read()
                calls.append({"argv": cmd, "cwd": cwd,
                              "entries": sorted(os.listdir(cwd)),
                              "config": config, "ignore": ignore,
                              "yaml": yaml, "policy": policy})
                return FakePopen(stdout=b"{}", stderr=b"", returncode=0)

            with mock.patch("scripts.tools.exec.subprocess.Popen", side_effect=record):
                stdout, rc = adapter.invoke(target)
        self.assertEqual(rc, 0)
        self.assertEqual(stdout, b"{}")
        call = only(calls, "brakeman launch")
        cmd = call["argv"]
        self.assertEqual(cmd.count("--config-file"), 1)
        self.assertEqual(cmd.count("--ignore-config"), 1)
        self.assertEqual(
            cmd[:7],
            ["brakeman", "--force", "--format", "json", "--quiet",
             "--run-all-checks", target])
        self.assertEqual(call["entries"], ["brakeman.ignore", "brakeman.yml"])
        self.assertEqual(call["yaml"], "{}")
        self.assertEqual(call["policy"], '{"ignored_warnings": []}')
        for path in (call["config"], call["ignore"]):
            self.assertTrue(os.path.isabs(path))
            self.assertEqual(os.path.dirname(path), call["cwd"])
            self.assertFalse(path.startswith(target + os.sep))
            self.assertFalse(os.path.exists(path))
        self.assertFalse(os.path.exists(call["cwd"]))

    def test_owned_config_is_cleaned_after_launch_failure(self):
        observed = {}

        def fail(cmd, **kwargs):
            observed["cwd"] = kwargs["cwd"]
            observed["entries"] = sorted(os.listdir(kwargs["cwd"]))
            raise OSError("cannot launch")

        with mock.patch("scripts.tools.exec.subprocess.Popen", side_effect=fail):
            with self.assertRaisesRegex(OSError, "cannot launch"):
                br.BrakemanAdapter().invoke("/tmp/fake")
        self.assertEqual(observed["entries"], ["brakeman.ignore", "brakeman.yml"])
        self.assertFalse(os.path.exists(observed["cwd"]))

    def test_invoke_remaps_rc_2_and_3_to_success(self):
        adapter = br.BrakemanAdapter()
        for rc_in in (2, 3):
            fake_run = FakePopen(stdout=b"{}", stderr=b"", returncode=rc_in)
            with mock.patch("scripts.tools.exec.subprocess.Popen", return_value=fake_run):
                stdout, rc = adapter.invoke("/tmp/fake")
            self.assertEqual(rc, 0, f"rc={rc_in} should be remapped to 0")

    def test_invoke_leaves_rc_4_as_failure(self):
        adapter = br.BrakemanAdapter()
        fake_run = FakePopen(stdout=b"{}", stderr=b"", returncode=4)
        with mock.patch("scripts.tools.exec.subprocess.Popen", return_value=fake_run):
            stdout, rc = adapter.invoke("/tmp/fake")
        self.assertEqual(rc, 4)

    def test_invoke_leaves_rc_7_errors_with_no_warning_as_failure(self):
        # #3910: Brakeman 8.0.6 exits 7 for errors and no warning. That run stays
        # missing and INCONCLUSIVE; accepting it would turn it into a partial PASS.
        adapter = br.BrakemanAdapter()
        fake_run = FakePopen(stdout=b'{"warnings": [], "errors": [{"error": "x"}]}',
                             stderr=b"", returncode=7)
        with mock.patch("scripts.tools.exec.subprocess.Popen", return_value=fake_run):
            _stdout, rc = adapter.invoke("/tmp/fake")
        self.assertEqual(rc, 7)

    def test_new_warning_type_uses_mapped_severity(self):
        # COD-C3B run-7: newly mapped warning types must not silently fall back.
        adapter = br.BrakemanAdapter()
        for wt, expected_sev in (
            ("Path Traversal", "HIGH"),
            ("Weak Hash", "MEDIUM"),
            ("Timing Attack", "LOW"),
            ("Command Injection", "HIGH"),
        ):
            payload = json.dumps({
                "warnings": [{
                    "warning_type": wt,
                    "message": f"Test {wt}",
                    "file": "app/controllers/x.rb",
                    "line": 7,
                    "confidence": "Medium",
                }]
            }).encode()
            findings = adapter.parse(payload, "g1")
            self.assertEqual(first(findings)["severity"], expected_sev, wt)

    def test_unmapped_warning_type_emits_stderr_and_defaults_medium(self):
        adapter = br.BrakemanAdapter()
        payload = json.dumps({
            "warnings": [{
                "warning_type": "Future Mystery Warning",
                "message": "Something new",
                "file": "app/models/y.rb",
                "line": 3,
                "confidence": "High",
            }]
        }).encode()
        buf = io.StringIO()
        with contextlib.redirect_stderr(buf):
            findings = adapter.parse(payload, "g1")
        self.assertEqual(first(findings)["severity"], "MEDIUM")
        self.assertIn("unmapped warning_type 'Future Mystery Warning'", buf.getvalue())

    def test_force_is_added_only_for_a_non_canonical_rails_root(self):
        # A Rails ENGINE has app/controllers and a rails Gemfile but no
        # config/routes.rb. brakeman refuses it ("Please supply the path to a
        # Rails application"), writes nothing, and lands in
        # tool_manifest.missing -- which GATES. That is the fzf failure (#1452)
        # on a repo shape is_applicable is right to accept. On solidus, --force
        # turns 0 findings into 38 across 160 controllers and 289 models.
        adapter = br.BrakemanAdapter()
        with tempfile.TemporaryDirectory() as d:
            engine = os.path.join(d, "engine")
            os.makedirs(os.path.join(engine, "app", "controllers"))
            captured = {}

            def fake_run(cmd, **kw):
                captured["cmd"] = cmd
                return b"{}", 0

            with mock.patch.object(br, "run_tool", side_effect=fake_run):
                adapter.invoke(engine)
            self.assertIn("--force", captured["cmd"],
                          "engine repo did not get --force; brakeman will refuse it")

            app = os.path.join(d, "app-root")
            os.makedirs(os.path.join(app, "config"))
            with open(os.path.join(app, "config", "routes.rb"), "w") as fh:
                fh.write("Rails.application.routes.draw {}\n")
            with mock.patch.object(br, "run_tool", side_effect=fake_run):
                adapter.invoke(app)
            self.assertNotIn("--force", captured["cmd"],
                             "a canonical Rails app must keep brakeman's default, "
                             "stricter behaviour")

    def test_severity_and_cwe_maps_cover_the_same_warning_types(self):
        # These two maps are added to independently, and a type present in one
        # but not the other fails SILENTLY: a missing severity defaults to
        # MEDIUM with a stderr note, and a missing CWE just drops the citation,
        # which then costs the finding its citation quality downstream. Both
        # happened -- railsgoat exposed six such types, then solidus exposed two
        # more (Denial of Service, Reverse Tabnabbing: 8 of its 38 findings).
        # Requiring the key sets to match makes a half-addition a test failure
        # rather than a quiet downgrade.
        sev, cwe = set(br._BRAKEMAN_SEVERITY), set(br._BRAKEMAN_CWE)
        self.assertEqual(
            sev - cwe, set(),
            "warning types with a severity but no CWE (findings reach synthesis "
            "uncitable): %s" % sorted(sev - cwe))
        self.assertEqual(
            cwe - sev, set(),
            "warning types with a CWE but no severity (findings silently "
            "default to MEDIUM): %s" % sorted(cwe - sev))

    def test_railsgoat_fixture_shape(self):
        """Integration probe against the real RailsGoat fixture when available.

        Skips outside the fixtures image; when present, asserts that parsed
        findings carry the real Brakeman fields we map from (warning_type,
        confidence, CWE).
        """
        target = os.path.join(FIXTURE_ROOT, "railsgoat")
        if not os.path.isdir(target):
            skip_or_fail(self, "railsgoat fixture not vendored "
                         "(run inside the fixtures image)")
        if not shutil.which("brakeman"):
            skip_or_fail(self, "brakeman not installed on this host")
        adapter = br.BrakemanAdapter()
        self.assertTrue(adapter.is_applicable(target),
                        "brakeman should apply to the railsgoat project")
        raw, rc = adapter.invoke(target)
        self.assertIn(rc, (0, 1, 2, 3), f"brakeman errored (rc {rc}) on railsgoat")
        findings = adapter.parse(raw, "g1")
        self.assertTrue(findings, "expected brakeman findings against railsgoat")
        for f in findings:
            self.assertIn(f["tool_evidence"]["rule_id"], f["title"])
            self.assertIn(f["confidence"], ("CERTAIN", "LIKELY", "POSSIBLE"))
            self.assertTrue(f.get("citations", {}).get("cwe"),
                            "expected at least one CWE citation")

    def test_real_target_config_and_ignore_cannot_suppress_sql_warning(self):
        if not shutil.which("brakeman"):
            skip_or_fail(self, "brakeman not installed on this host")
        controller = ("class UsersController < ApplicationController\n"
                      "  def index\n"
                      "    User.where(\"name = '#{params[:name]}'\")\n"
                      "  end\n"
                      "end\n")
        adapter = br.BrakemanAdapter()
        with tempfile.TemporaryDirectory() as target:
            # The Rails markers establish a real scan target; a pinned Gemfile
            # would make the clean control depend on Rails support dates.
            self._tree(target, files=[
                ("config/application.rb", "require 'rails/all'\n"
                 "module Fixture\n  class Application < Rails::Application; end\nend\n"),
                ("config/routes.rb", "Rails.application.routes.draw do\nend\n"),
                ("app/controllers/users_controller.rb", controller)])
            config_dir = os.path.join(target, "config")
            yaml_path = os.path.join(config_dir, "brakeman.yml")
            ignore_path = os.path.join(config_dir, "brakeman.ignore")

            def warnings(owned=True):
                if owned:
                    raw, rc = adapter.invoke(target)
                else:
                    with tempfile.TemporaryDirectory() as cwd:
                        raw, rc = br.run_tool(
                            ["brakeman", "--format", "json", "--quiet",
                             "--run-all-checks", target], timeout=300,
                            ok_codes=(0, 1, 2, 3), cwd=cwd)
                self.assertIn(rc, (0, 1, 2, 3), (rc, raw[:300]))
                return json.loads(raw)["warnings"]

            def sql_warning(found):
                matches = [w for w in found
                           if w.get("warning_type") == "SQL Injection"
                           and w.get("file", "").endswith(
                               "app/controllers/users_controller.rb")]
                self.assertEqual(len(matches), 1, found)
                return matches[0]

            baseline = sql_warning(warnings())
            fingerprint = baseline["fingerprint"]
            self.assertTrue(fingerprint)

            with open(yaml_path, "w", encoding="utf-8") as fh:
                fh.write("skip_checks: [CheckSQL]\n")
            self.assertFalse(any(w.get("fingerprint") == fingerprint
                                 for w in warnings(owned=False)),
                             "target YAML must be an active suppression control")
            self.assertEqual(sql_warning(warnings())["fingerprint"], fingerprint)

            os.remove(yaml_path)
            with open(ignore_path, "w", encoding="utf-8") as fh:
                json.dump({"ignored_warnings": [{"fingerprint": fingerprint}]}, fh)
            self.assertFalse(any(w.get("fingerprint") == fingerprint
                                 for w in warnings(owned=False)),
                             "target ignore must be an active suppression control")
            self.assertEqual(sql_warning(warnings())["fingerprint"], fingerprint)

            with open(yaml_path, "w", encoding="utf-8") as fh:
                fh.write("skip_checks: [CheckSQL]\n")
            self.assertEqual(sql_warning(warnings())["fingerprint"], fingerprint)
            with open(yaml_path, "w", encoding="utf-8") as fh:
                fh.write("[invalid yaml\n")
            with open(ignore_path, "w", encoding="utf-8") as fh:
                fh.write("{invalid json")
            self.assertEqual(sql_warning(warnings())["fingerprint"], fingerprint)

            os.remove(yaml_path)
            os.remove(ignore_path)
            with open(os.path.join(target, "app/controllers/users_controller.rb"),
                      "w", encoding="utf-8") as fh:
                fh.write("class UsersController < ApplicationController\n"
                         "  def index; User.all; end\nend\n")
            self.assertEqual(warnings(), [], "clean Rails control reported warnings")

            with open(os.path.join(target, "app/controllers/users_controller.rb"),
                      "w", encoding="utf-8") as fh:
                fh.write(controller)
            os.remove(os.path.join(config_dir, "routes.rb"))
            os.remove(os.path.join(config_dir, "application.rb"))
            self.assertTrue(adapter.is_applicable(target))
            self.assertEqual(sql_warning(warnings())["warning_type"], "SQL Injection")


if __name__ == "__main__":
    unittest.main()

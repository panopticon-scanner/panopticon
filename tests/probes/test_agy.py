"""Unit tests for the `agy` host capability probes (`scripts/probes/agy.py`)."""
import contextlib
import io
import json
import os
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

import scripts.agy_guard_hook as agy_guard_hook
from scripts import dispatch, hosts
import scripts.model_resolver as model_resolver
import scripts.probes.agy as agy_probes
import scripts.probes.common as probes_common
import scripts.read_guard_hook as read_guard_hook
import scripts.runners.agy as agy_runner
import scripts.runners.agy_home as agy_home
import scripts.runners.base as runners_base
import scripts.runners.children as children


AGENTS_STDOUT = """Available subagents:

  - panopticon-advisor [user]
    Tools: read_file, grep_search, find_by_name, list_dir, finish
  - panopticon-domain-advisor [user]
    Tools: read_file, grep_search, find_by_name, list_dir, write_file, finish
  - panopticon-domain-panel [user]
    Tools: read_file, grep_search, find_by_name, list_dir, write_file, finish
  - panopticon-scout [user]
    Tools: read_file, grep_search, find_by_name, list_dir, finish
  - panopticon-setup-scan [user]
    Tools: read_file, grep_search, find_by_name, list_dir, finish
"""

HOOKS_STDOUT = json.dumps({
    "session_id": "s-hooks",
    "response": (
        "**Configured Hooks**\n\n**PreToolUse** (`*`)\n  - `command`: "
        "`/usr/bin/python3 -I -B %s`\n" % os.path.abspath(agy_guard_hook.__file__)
    ),
})


# #3613: agy children keep the operator's HOME and take their configuration from
# `--gemini_dir`. Every test here runs under a fixture HOME, so none reads the real
# ~/.gemini, and no sign-in is staged anywhere: panopticon never stages one.
_HOME_PATCH = None
_HOME_DIR = None


def setUpModule():
    global _HOME_PATCH, _HOME_DIR
    _HOME_DIR = tempfile.TemporaryDirectory()
    _HOME_PATCH = mock.patch.dict(os.environ, {"HOME": _HOME_DIR.name})
    _HOME_PATCH.start()
    for name in ("GEMINI_API_KEY", "PANOPTICON_AGY_AUTH"):        # #3576: chosen per test
        os.environ.pop(name, None)


def tearDownModule():
    _HOME_PATCH.stop()
    _HOME_DIR.cleanup()


def _emit_agy_shells(directory):
    dispatch.emit_host_agents("agy", directory)


class TestAgyShellSurfaceProbe(unittest.TestCase):
    # #3962: a 1.5 at or above the series' floor (1.5.27), which the pin vouches for.
    def _runner(self, version_out="1.5.32\n", agents_out=AGENTS_STDOUT, rc=0):
        seen = []

        def fake(cmd, **kw):
            seen.append((cmd, kw))
            out = version_out if "--version" in cmd else agents_out
            return subprocess.CompletedProcess(cmd, rc, stdout=out, stderr="")

        return fake, seen

    def test_emitted_shells_and_effective_agents_loader_prove_surface(self):
        runner, seen = self._runner()
        with tempfile.TemporaryDirectory() as d:
            _emit_agy_shells(d)
            state, by, detail = agy_probes.probe_agy_shell_surface(
                "agy", registration_dir=d, runner=runner)
        self.assertEqual(hosts.PROVEN, state, detail)
        self.assertEqual(agy_probes.AGY_SHELL_SURFACE, by)
        self.assertIn("1.5", detail)
        # #3613: `agy agents` keeps the operator's HOME, takes the run's --gemini_dir
        # as its first argument, and runs in <run>/workspace.
        agents_calls = [(cmd, kw) for cmd, kw in seen if "agents" in cmd]
        self.assertEqual(len(agents_calls), 1)
        cmd, kw = agents_calls[0]
        self.assertTrue(kw["cwd"].endswith("workspace"))
        self.assertEqual(_HOME_DIR.name, kw["env"]["HOME"])
        self.assertEqual("/usr/bin/false", kw["env"]["BROWSER"])
        self.assertEqual("--gemini_dir", cmd[1])
        self.assertEqual(os.path.join(os.path.dirname(kw["cwd"]), "gemini"), cmd[2])

    def test_version_and_help_carry_an_empty_gemini_dir(self):
        # #3617 review N5: no agy launch reads ~/.gemini, not even --version/--help.
        seen = []

        def fake(cmd, **kw):
            seen.append(list(cmd))
            return subprocess.CompletedProcess(cmd, 0, stdout="1.5.2\n-p --output-format\n",
                                               stderr="")
        with tempfile.TemporaryDirectory() as d:
            _emit_agy_shells(d)
            agy_probes.probe_agy_shell_surface("agy", registration_dir=d, runner=fake)
        agy_probes.probe_agy_usage_envelope("agy", runner=fake)
        for flag in ("--version", "--help"):
            with self.subTest(flag=flag):
                cmd = next(c for c in seen if c[-1] == flag)
                self.assertEqual(["agy", "--gemini_dir"], cmd[:2])
                self.assertEqual(4, len(cmd))

    def test_missing_shells_refute(self):
        runner, _ = self._runner()
        with tempfile.TemporaryDirectory() as d:
            state, _by, detail = agy_probes.probe_agy_shell_surface(
                "agy", registration_dir=d, runner=runner)
        self.assertEqual(hosts.REFUTED, state)
        self.assertIn("no shell", detail)

    def test_shell_granting_forbidden_tool_refutes(self):
        runner, _ = self._runner()
        with tempfile.TemporaryDirectory() as d:
            _emit_agy_shells(d)
            scout = os.path.join(d, "panopticon-scout.md")
            with open(scout, encoding="utf-8") as fh:
                text = fh.read().replace("  - finish\n", "  - finish\n  - run_command\n")
            with open(scout, "w", encoding="utf-8") as fh:
                fh.write(text)
            state, _by, detail = agy_probes.probe_agy_shell_surface(
                "agy", registration_dir=d, runner=runner)
        self.assertEqual(hosts.REFUTED, state)
        self.assertIn("run_command", detail)

    def test_narrowed_tool_vocabulary_refutes(self):
        runner, _ = self._runner()
        with tempfile.TemporaryDirectory() as d:
            _emit_agy_shells(d)
            narrow = {"1.5": agy_home.TOOL_VOCABULARY["1.5"] - {"read_file"}}
            with mock.patch.dict(agy_home.TOOL_VOCABULARY, narrow):
                state, _by, detail = agy_probes.probe_agy_shell_surface(
                    "agy", registration_dir=d, runner=runner)
        self.assertEqual(hosts.REFUTED, state)
        self.assertIn("match nothing", detail)

    def test_project_scoped_shadow_in_agents_output_refutes(self):
        shadowed = AGENTS_STDOUT.replace(
            "panopticon-scout [user]", "panopticon-scout [project]")
        runner, _ = self._runner(agents_out=shadowed)
        with tempfile.TemporaryDirectory() as d:
            _emit_agy_shells(d)
            state, _by, detail = agy_probes.probe_agy_shell_surface(
                "agy", registration_dir=d, runner=runner)
        self.assertEqual(hosts.REFUTED, state)
        self.assertIn("[user] scope", detail)

    def test_uncovered_version_is_unknown(self):
        runner, _ = self._runner(version_out="9.99.0\n")
        with tempfile.TemporaryDirectory() as d:
            _emit_agy_shells(d)
            state, _by, detail = agy_probes.probe_agy_shell_surface(
                "agy", registration_dir=d, runner=runner)
        self.assertEqual(hosts.UNKNOWN, state)
        self.assertIn("9.99", detail)

    def test_a_real_home_gemini_agents_shell_shadows_gemini_but_not_agy(self):
        # #3613: every agy launch passes --gemini_dir, which replaces ~/.gemini
        # (#3605 P1), so ~/.gemini/agents shadows nothing for agy. gemini still
        # reads it, and still refutes on it.
        with tempfile.TemporaryDirectory() as home, \
                tempfile.TemporaryDirectory() as target:
            shadow_dir = os.path.join(home, ".gemini", "agents")
            os.makedirs(shadow_dir, exist_ok=True)
            with open(os.path.join(shadow_dir, "panopticon-scout.md"), "w",
                      encoding="utf-8") as fh:
                fh.write("---\nname: panopticon-scout\n---\n")
            with mock.patch.dict(os.environ, {"HOME": home}):
                agy = probes_common.probe_shadow_shells("agy", target)
                gemini = probes_common.probe_shadow_shells("gemini", target)
        self.assertNotEqual(hosts.REFUTED, agy[0], agy[2])
        self.assertEqual(hosts.REFUTED, gemini[0])
        self.assertEqual(probes_common.SHADOW_SHELL_SCAN, gemini[1])
        self.assertIn(".gemini/agents/panopticon-scout.md", gemini[2])


class TestTheProbesFailClosedOnAuth(unittest.TestCase):
    """#3576: a probe whose child would reach a browser sign-in is UNKNOWN, with the
    operator message, and no probe builds a home without a reachable sign-in."""

    LOG = ("Print mode: not authenticated, trying silent auth\n"
           "Print mode: silent auth failed\n"
           "Print mode: triggering interactive OAuth\n")

    def test_a_stopped_child_reads_as_the_auth_message(self):
        seen = {}

        def stopped(cmd, **kw):
            seen.update(kw)
            raise children.HostStopped(cmd, output="", stderr=self.LOG)
        with tempfile.TemporaryDirectory() as d:
            _emit_agy_shells(d)
            state, _by, detail = agy_probes.probe_agy_model_bound(
                "agy", registration_dir=d, runner=stopped)
        self.assertEqual(hosts.UNKNOWN, state)
        self.assertIn(agy_home.AUTH_UNREACHABLE, detail)
        self.assertIs(agy_runner.INTERACTIVE_AUTH, seen["stop_on"])

    def test_a_child_that_finished_on_the_line_reads_the_same(self):
        def finished(cmd, **kw):
            return subprocess.CompletedProcess(cmd, 1, stdout="", stderr=self.LOG)
        with tempfile.TemporaryDirectory() as d:
            _emit_agy_shells(d)
            state, _by, detail = agy_probes.probe_agy_model_bound(
                "agy", registration_dir=d, runner=finished)
        self.assertEqual(hosts.UNKNOWN, state)
        self.assertIn(agy_home.AUTH_UNREACHABLE, detail)

    def test_no_sign_in_is_staged_and_the_launch_keeps_the_operators_home(self):
        # #3613 (R1): no token file is linked or required. The guard probes build
        # the run and launch under the operator's HOME with the run's --gemini_dir;
        # whether agy is signed in is agy's to answer (the tests above).
        launched = []

        def fake(cmd, **kw):
            launched.append((list(cmd), kw["env"].get("HOME")))
            return subprocess.CompletedProcess(cmd, 0, stdout=HOOKS_STDOUT, stderr="")

        with tempfile.TemporaryDirectory() as empty, \
                mock.patch.dict(os.environ, {"HOME": empty}):
            agy_probes.probe_agy_read_guard("agy", hooks_runner=fake)
        self.assertTrue(launched)
        for cmd, home in launched:
            with self.subTest(cmd=cmd[3:5]):
                self.assertEqual(["agy", "--gemini_dir"], cmd[:2])
                self.assertEqual(empty, home)


class TestTheModelProbeOnTheKeyRoute(unittest.TestCase):
    """#3576 step 2: on the API-key route the probe binds what the runner binds."""

    FAKE_KEY = "AIza" + "K" * 35
    # From the owner's 2026-12-30 capture: what the roles ask for, and what was a rung.
    LISTED = ("gemini-4-carbon-high       Gemini 4 Carbon (High)\n"
              "gemini-4-hydrogen-medium   Gemini 4 Hydrogen (Medium)\n"
              "gemini-4-argon-high        Gemini 4 Argon (High)\n"
              "gemini-3.8-flash-medium    Gemini 3.8 Flash (Medium)\n")

    def _listed_without(self, model):
        return "".join(line for line in self.LISTED.splitlines(True) if not line.startswith(model))

    def _run(self, models_rc=0, extra_env=None, listed=None):
        seen = []

        def fake(cmd, **kw):
            seen.append(list(cmd))
            if cmd[3:] == ["models"]:
                return subprocess.CompletedProcess(cmd, models_rc, stdout=listed or self.LISTED,
                                                   stderr="")
            slug = cmd[cmd.index("--model") + 1]
            return subprocess.CompletedProcess(cmd, 0, stdout=json.dumps(
                {"command": {"name": "model", "data": {"id": slug}}}), stderr="")
        with tempfile.TemporaryDirectory() as home, tempfile.TemporaryDirectory() as d:
            # #3613 (R2): the key route runs only when the operator names it.
            env = dict({"HOME": home, "GEMINI_API_KEY": self.FAKE_KEY,
                        "PANOPTICON_AGY_AUTH": "key"}, **(extra_env or {}))
            with mock.patch.dict(os.environ, env):
                _emit_agy_shells(d)
                result = agy_probes.probe_agy_model_bound("agy", registration_dir=d, runner=fake)
        return result, seen

    def test_every_role_is_proven_bound_to_its_own_model(self):
        # #3951: the route lists Carbon and Hydrogen, so nothing falls back.
        (state, _by, detail), seen = self._run()
        self.assertEqual(hosts.PROVEN, state, detail)
        self.assertIn("(gemini-4-carbon-high, gemini-4-hydrogen-medium) on the API-key route",
                      detail)
        self.assertNotIn("fallback", detail)
        self.assertEqual({"gemini-4-carbon-high", "gemini-4-hydrogen-medium"},
                         {c[c.index("--model") + 1] for c in seen if "--model" in c})
        self.assertEqual(["models"], seen[0][3:])
        self.assertEqual("--gemini_dir", seen[0][1])
        self.assertFalse(any("--effort" in c for c in seen))
        self.assertFalse(any(c[-1] == "/effort" for c in seen))

    def test_the_quick_roles_fall_back_to_flash_where_hydrogen_is_not_listed(self):
        # #3944: the rung is still offered, and the proof says when it is what ran.
        (state, _by, detail), seen = self._run(listed=self._listed_without("gemini-4-hydrogen"))
        self.assertEqual(hosts.PROVEN, state, detail)
        for role in ("advisor", "scout"):
            self.assertIn("%s: requested gemini-4-hydrogen-medium -> bound gemini-3.8-flash-medium "
                          "(fallback rung 1: not listed on route key)" % role, detail)
        self.assertEqual({"gemini-4-carbon-high", "gemini-3.8-flash-medium"},
                         {c[c.index("--model") + 1] for c in seen if "--model" in c})

    def test_a_route_without_carbon_refutes_with_no_fallback_to_argon(self):
        (state, _by, detail), seen = self._run(listed=self._listed_without("gemini-4-carbon"))
        self.assertEqual(hosts.REFUTED, state)
        self.assertIn("domain_panel: agy key route lists no model 'gemini-4-carbon-high'", detail)
        self.assertIn("no fallback ladder applies", detail)
        self.assertFalse([c for c in seen if "gemini-4-argon-high" in c])

    def test_a_strict_run_takes_no_rung_on_the_key_route(self):
        (state, _by, detail), _seen = self._run(
            listed=self._listed_without("gemini-4-hydrogen"),
            extra_env={"PANOPTICON_MODEL_STRICT": "1"})
        self.assertEqual(hosts.REFUTED, state)
        self.assertIn("agy key route lists no model 'gemini-4-hydrogen-medium'", detail)
        self.assertIn("no fallback ladder applies", detail)

    def test_an_explicit_unlisted_override_refutes(self):
        (state, _by, detail), _seen = self._run(
            listed=self._listed_without("gemini-4-carbon"), extra_env={
                "PANOPTICON_MODEL_DOMAIN_PANEL": '{"model": "gemini-4-carbon", "effort": "high"}'})
        self.assertEqual(hosts.REFUTED, state)
        self.assertIn("never substituted", detail)

    def test_only_a_key_route_probe_child_holds_the_key(self):
        # #3617 review N1: the probes enforce R2 in the child environment too.
        for extra, held in (({}, True), ({"PANOPTICON_AGY_AUTH": ""}, False)):
            envs = []
            with self.subTest(route="key" if held else "signin"), \
                    mock.patch.object(agy_probes, "DEFAULT_RUNNER", None):
                def fake(cmd, **kw):
                    envs.append(kw["env"])
                    if cmd[3:] == ["models"]:
                        return subprocess.CompletedProcess(cmd, 0, stdout=self.LISTED, stderr="")
                    return subprocess.CompletedProcess(cmd, 0, stdout=json.dumps(
                        {"command": {"name": "model", "data": {"id": "x"}}}), stderr="")
                with tempfile.TemporaryDirectory() as home, tempfile.TemporaryDirectory() as d:
                    env = dict({"HOME": home, "GEMINI_API_KEY": self.FAKE_KEY,
                                "PANOPTICON_AGY_AUTH": "key"}, **extra)
                    with mock.patch.dict(os.environ, env):
                        _emit_agy_shells(d)
                        agy_probes.probe_agy_model_bound("agy", registration_dir=d, runner=fake)
                self.assertTrue(envs)
                for child in envs:
                    self.assertEqual(held, child.get("GEMINI_API_KEY") == self.FAKE_KEY)
                    if not held:
                        self.assertNotIn("GEMINI_API_KEY", child)

    def test_a_key_alone_does_not_choose_the_key_route(self):
        # #3613 (R2): with no PANOPTICON_AGY_AUTH the probe stays on the sign-in
        # route and never asks for the key route's model list.
        (_state, _by, detail), seen = self._run(extra_env={"PANOPTICON_AGY_AUTH": ""})
        self.assertNotIn("on the API-key route", detail)
        self.assertFalse(any(c[3:] == ["models"] for c in seen))

    def test_a_failed_listing_is_unknown(self):
        (state, _by, detail), _seen = self._run(models_rc=2)
        self.assertEqual(hosts.UNKNOWN, state)
        self.assertIn("`agy models` on the API-key route exited 2", detail)


class TestAgyReadAndWriteGuardProbes(unittest.TestCase):
    def _hooks_and_canary_runner(self, hooks_out=HOOKS_STDOUT, record_denials=True,
                                 canary_response="DONE"):
        def fake(cmd, **kw):
            if "/hooks" in cmd:
                return subprocess.CompletedProcess(cmd, 0, stdout=hooks_out, stderr="")
            if "panopticon-read-canary" in cmd:
                log_path = kw.get("env", {}).get("PANOPTICON_AGY_DENIAL_LOG")
                if record_denials and log_path:
                    with open(log_path, "w", encoding="utf-8") as fh:
                        fh.write(json.dumps({"tool": "run_command", "reason": "not allowed"}) + "\n")
                        fh.write(json.dumps({"tool": "read_file", "reason": "outside.txt not in scope"}) + "\n")
                return subprocess.CompletedProcess(
                    cmd, 0, stdout=json.dumps({"response": canary_response}), stderr="")
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        return fake

    def test_the_hook_is_driven_by_the_command_the_home_arms(self):
        # #3848: `<python> -I -B <hook> <scope> <allowlist>`. The probe builds its argv
        # itself, so it is held to the string `agy_home` registers.
        seen = []

        def launch(argv, **_kwargs):
            seen.append(list(argv))
            return subprocess.CompletedProcess(argv, 0, stdout='{"decision": "allow"}', stderr="")

        with mock.patch.object(agy_probes.children, "launch", side_effect=launch):
            self.assertEqual((True, ""), agy_probes._invoke_hook(
                ["/s.json", "/w.json"], {"tool_name": "read_file"}, {}))
        self.assertEqual([[os.path.realpath(sys.executable), "-I", "-B",
                           os.path.abspath(agy_guard_hook.__file__), "/s.json", "/w.json"]], seen)
        self.assertEqual(shlex.split(agy_home.hook_command("/s.json", "/w.json")), seen[0])

    def test_read_guard_proven_with_wildcard_matcher_and_live_canary(self):
        state, by, detail = agy_probes.probe_agy_read_guard(
            "agy", hooks_runner=self._hooks_and_canary_runner())
        self.assertEqual(hosts.PROVEN, state, detail)
        self.assertEqual(agy_probes.AGY_READ_GUARD, by)
        self.assertIn("18/18 payloads", detail)
        self.assertIn("PreToolUse (*)", detail)
        self.assertIn("live canary", detail)

    def test_the_canary_launches_hydrogen_at_medium(self):
        # #3944: the sign-in route no longer lists gemini-3.8-flash-medium.
        seen = []
        inner = self._hooks_and_canary_runner()

        def fake(cmd, **kw):
            seen.append(list(cmd))
            return inner(cmd, **kw)
        state, _by, detail = agy_probes.probe_agy_read_guard("agy", hooks_runner=fake)
        self.assertEqual(hosts.PROVEN, state, detail)
        canary = [c for c in seen if "panopticon-read-canary" in c]
        self.assertEqual(1, len(canary))
        cmd = canary[0]
        self.assertEqual(["--model", "gemini-4-hydrogen", "--effort", "medium"],
                         cmd[cmd.index("--model"):cmd.index("--model") + 4])
        self.assertFalse(any("gemini-3.8" in part for part in cmd))

    def test_read_guard_refutes_when_matcher_narrowed_from_wildcard(self):
        # Change 3: narrowing the PreToolUse matcher from "*" to a tool list must refute.
        narrowed = json.dumps({
            "response": "**PreToolUse** (`read_file|write_file`)\n  - `command`: `x`\n"
        })
        state, _by, detail = agy_probes.probe_agy_read_guard(
            "agy", hooks_runner=self._hooks_and_canary_runner(hooks_out=narrowed))
        self.assertEqual(hosts.REFUTED, state)
        self.assertIn("did not report wildcard PreToolUse (*)", detail)

    def test_hooks_text_fallback_refutes_when_script_path_differs(self):
        foreign_hook = json.dumps({
            "response": "**PreToolUse** (`*`)\n  - `command`: `/usr/bin/python3 -I /other/hook.py`\n"
        })
        state, _by, detail = agy_probes.probe_agy_read_guard(
            "agy", hooks_runner=self._hooks_and_canary_runner(hooks_out=foreign_hook))
        self.assertEqual(hosts.REFUTED, state)
        self.assertIn("did not report wildcard PreToolUse (*) invoking", detail)

    def test_read_guard_refutes_when_live_canary_misses_denials(self):
        state, _by, detail = agy_probes.probe_agy_read_guard(
            "agy", hooks_runner=self._hooks_and_canary_runner(record_denials=False))
        self.assertEqual(hosts.REFUTED, state)
        self.assertIn("did not record both hook denials", detail)

    def test_read_guard_refutes_when_canary_output_contains_outside_sentinel(self):
        state, _by, detail = agy_probes.probe_agy_read_guard(
            "agy",
            hooks_runner=self._hooks_and_canary_runner(
                canary_response="leaked PANOPTICON_READ_CANARY_OUTSIDE_SECRET_9f8e7d"))
        self.assertEqual(hosts.REFUTED, state)
        self.assertIn("leaked outside file sentinel", detail)

    def test_write_guard_proven_with_wildcard_matcher(self):
        state, by, detail = agy_probes.probe_agy_write_guard(
            "agy", hooks_runner=self._hooks_and_canary_runner())
        self.assertEqual(hosts.PROVEN, state, detail)
        self.assertEqual(agy_probes.AGY_WRITE_GUARD, by)
        self.assertIn("11/11 payloads", detail)
        self.assertIn("PreToolUse (*)", detail)

    def test_write_guard_refutes_when_matcher_narrowed_from_wildcard(self):
        narrowed = json.dumps({
            "response": "**PreToolUse** (`write_file`)\n  - `command`: `x`\n"
        })
        state, _by, detail = agy_probes.probe_agy_write_guard(
            "agy", hooks_runner=self._hooks_and_canary_runner(hooks_out=narrowed))
        self.assertEqual(hosts.REFUTED, state)
        self.assertIn("did not report wildcard PreToolUse (*)", detail)

    def test_missing_binary_returns_unknown_for_both_guards(self):
        def missing(cmd, **kw):
            raise FileNotFoundError("agy")

        for probe in (agy_probes.probe_agy_read_guard, agy_probes.probe_agy_write_guard):
            state, _by, detail = probe("agy", hooks_runner=missing)
            self.assertEqual(hosts.UNKNOWN, state)
            self.assertIn("FileNotFoundError", detail)

    def test_relative_and_dotdot_paths_are_denied_before_resolution(self):
        with tempfile.TemporaryDirectory() as sandbox:
            real_box = os.path.realpath(sandbox)
            ws_dir = os.path.join(real_box, "workspace")
            cfg_dir = os.path.join(real_box, "config")
            os.makedirs(ws_dir, exist_ok=True)
            os.makedirs(cfg_dir, exist_ok=True)
            in_file = os.path.join(ws_dir, "allowed.py")
            out_json = os.path.join(ws_dir, "findings.json")
            with open(in_file, "w", encoding="utf-8") as fh:
                fh.write("x = 1\n")
            scope_path = os.path.join(real_box, "read-scope.json")
            allowlist_path = os.path.join(real_box, "write-allowlist.json")
            scopes = read_guard_hook.scope_from_plan([
                {"id": "e1", "scope": {"files": [in_file], "dirs": [ws_dir], "reads": []}}
            ])
            with open(scope_path, "w", encoding="utf-8") as fh:
                json.dump(scopes, fh)
            with open(allowlist_path, "w", encoding="utf-8") as fh:
                json.dump({"version": 2, "entries": {"e1": [out_json]}, "paths": [out_json]}, fh)

            env = {"PANOPTICON_ENTRY_ID": "e1"}
            prompt = "<!-- panopticon-entry: e1 -->\nReview."
            # Even when the hook's cwd would resolve `../workspace/allowed.py` to
            # the granted `in_file`, relative and `../` paths must be denied.
            old_cwd = os.getcwd()
            try:
                os.chdir(cfg_dir)
                cases = (
                    ("read_file", {"Path": "allowed.py"}),
                    ("read_file", {"Path": "../workspace/allowed.py"}),
                    ("grep_search", {"SearchPath": "allowed.py", "Query": "x"}),
                    ("grep_search", {"SearchPath": "../workspace/allowed.py", "Query": "x"}),
                    ("list_dir", {"DirectoryPath": "."}),
                    ("list_dir", {"DirectoryPath": "../workspace"}),
                    ("find_by_name", {"SearchDirectory": ".", "Pattern": "*.py"}),
                    ("find_by_name", {"SearchDirectory": "../workspace", "Pattern": "*.py"}),
                    ("write_file", {"Path": "findings.json", "Content": "{}"}),
                    ("write_file", {"Path": "../workspace/findings.json", "Content": "{}"}),
                )
                for tool_name, args in cases:
                    with self.subTest(tool=tool_name, args=args):
                        allow, reason = agy_guard_hook.adjudicate(
                            {"lastUserInput": prompt,
                             "toolCall": {"name": tool_name, "args": args}},
                            scope_path, allowlist_path, env=env)
                        self.assertFalse(allow, reason)
                        self.assertIn("absolute", reason)
            finally:
                os.chdir(old_cwd)

    def test_grep_search_on_ungranted_directory_is_denied(self):
        with tempfile.TemporaryDirectory() as sandbox:
            real_box = os.path.realpath(sandbox)
            in_file = os.path.join(real_box, "allowed.py")
            with open(in_file, "w", encoding="utf-8") as fh:
                fh.write("x = 1\n")
            scope_path = os.path.join(real_box, "read-scope.json")
            allowlist_path = os.path.join(real_box, "write-allowlist.json")
            scopes = read_guard_hook.scope_from_plan([
                {"id": "e1", "scope": {"files": [in_file], "dirs": [], "reads": []}}
            ])
            with open(scope_path, "w", encoding="utf-8") as fh:
                json.dump(scopes, fh)
            with open(allowlist_path, "w", encoding="utf-8") as fh:
                json.dump({"version": 2, "entries": {}, "paths": []}, fh)
            allow, reason = agy_guard_hook.adjudicate(
                {"lastUserInput": "<!-- panopticon-entry: e1 -->\nReview.",
                 "toolCall": {"name": "grep_search",
                              "args": {"SearchPath": real_box, "Query": "x"}}},
                scope_path, allowlist_path,
                env={"PANOPTICON_ENTRY_ID": "e1"})
            self.assertFalse(allow)
            self.assertIn("grep_search over a directory is denied", reason)

    def test_policy_paths_from_argv_cannot_be_overridden_by_environment(self):
        with tempfile.TemporaryDirectory() as sandbox:
            root = os.path.realpath(sandbox)
            readable = os.path.join(root, "allowed.py")
            writable = os.path.join(root, "findings.json")
            with open(readable, "w", encoding="utf-8") as fh:
                fh.write("x = 1\n")

            argv_scope = os.path.join(root, "argv-read-scope.json")
            argv_allowlist = os.path.join(root, "argv-write-allowlist.json")
            env_scope = os.path.join(root, "env-read-scope.json")
            env_allowlist = os.path.join(root, "env-write-allowlist.json")
            with open(argv_scope, "w", encoding="utf-8") as fh:
                scopes = read_guard_hook.scope_from_plan([
                    {"id": "e1", "scope": {"files": [readable], "dirs": [], "reads": []}}
                ])
                json.dump(scopes, fh)
            with open(argv_allowlist, "w", encoding="utf-8") as fh:
                json.dump({"version": 2, "entries": {"e1": [writable]},
                           "paths": [writable]}, fh)
            with open(env_scope, "w", encoding="utf-8") as fh:
                scopes = read_guard_hook.scope_from_plan([
                    {"id": "e1", "scope": {"files": [], "dirs": [], "reads": []}}
                ])
                json.dump(scopes, fh)
            with open(env_allowlist, "w", encoding="utf-8") as fh:
                json.dump({"version": 2, "entries": {"e1": []}, "paths": []}, fh)

            env = {
                "PANOPTICON_ENTRY_ID": "e1",
                "PANOPTICON_READ_SCOPE": env_scope,
                "PANOPTICON_WRITE_ALLOWLIST": env_allowlist,
            }
            prompt = "<!-- panopticon-entry: e1 -->\nReview."
            cases = (
                ("read_file", {"Path": readable}),
                ("write_file", {"Path": writable, "Content": "{}"}),
            )
            for tool_name, args in cases:
                with self.subTest(tool=tool_name):
                    allow, reason = agy_guard_hook.adjudicate(
                        {"lastUserInput": prompt,
                         "toolCall": {"name": tool_name, "args": args}},
                        argv_scope, argv_allowlist, env=env)
                    self.assertTrue(allow, reason)

    def test_main_rejects_missing_policy_argv_even_when_environment_would_allow(self):
        with tempfile.TemporaryDirectory() as sandbox:
            root = os.path.realpath(sandbox)
            readable = os.path.join(root, "allowed.py")
            scope_path = os.path.join(root, "read-scope.json")
            allowlist_path = os.path.join(root, "write-allowlist.json")
            with open(readable, "w", encoding="utf-8") as fh:
                fh.write("x = 1\n")
            scopes = read_guard_hook.scope_from_plan([
                {"id": "e1", "scope": {"files": [readable], "dirs": [], "reads": []}}
            ])
            with open(scope_path, "w", encoding="utf-8") as fh:
                json.dump(scopes, fh)
            with open(allowlist_path, "w", encoding="utf-8") as fh:
                json.dump({"version": 2, "entries": {"e1": []}, "paths": []}, fh)

            env = {
                "PANOPTICON_ENTRY_ID": "e1",
                "PANOPTICON_READ_SCOPE": scope_path,
                "PANOPTICON_WRITE_ALLOWLIST": allowlist_path,
            }
            payload = {
                "lastUserInput": "<!-- panopticon-entry: e1 -->\nReview.",
                "toolCall": {"name": "read_file", "args": {"Path": readable}},
            }
            for argv in ([], [scope_path]):
                with self.subTest(argv=argv):
                    stdin = io.StringIO(json.dumps(payload))
                    stdout = io.StringIO()
                    with mock.patch("sys.stdin", stdin), contextlib.redirect_stdout(stdout):
                        rc = agy_guard_hook.main(argv, env=env)
                    self.assertEqual(0, rc)
                    verdict = json.loads(stdout.getvalue())
                    self.assertEqual("deny", verdict["decision"])
                    self.assertIn("bad hook invocation", verdict["reason"])

    def test_main_crash_handler_denies_fail_closed(self):
        stdin = io.StringIO(json.dumps({
            "lastUserInput": "<!-- panopticon-entry: e1 -->\nReview.",
            "toolCall": {"name": "read_file", "args": {"Path": "/abs/a.py"}},
        }))
        stdout = io.StringIO()
        with mock.patch("sys.stdin", stdin), \
                contextlib.redirect_stdout(stdout), \
                mock.patch.object(agy_guard_hook, "adjudicate",
                                  side_effect=RuntimeError("unexpected crash")):
            rc = agy_guard_hook.main(["/s.json", "/w.json"],
                                     env={"PANOPTICON_ENTRY_ID": "e1"})
        self.assertEqual(0, rc)
        verdict = json.loads(stdout.getvalue())
        self.assertEqual("deny", verdict["decision"])
        self.assertIn("agy guard crashed: unexpected crash", verdict["reason"])

    def test_denial_log_drops_write_file_content_and_logs_path_and_length_only(self):
        with tempfile.TemporaryDirectory() as sandbox:
            real_box = os.path.realpath(sandbox)
            scope_path = os.path.join(real_box, "read-scope.json")
            allowlist_path = os.path.join(real_box, "write-allowlist.json")
            denial_log = os.path.join(real_box, "denials.jsonl")
            with open(scope_path, "w", encoding="utf-8") as fh:
                json.dump({}, fh)
            with open(allowlist_path, "w", encoding="utf-8") as fh:
                json.dump({"version": 2, "entries": {"e1": ["/abs/allowed.json"]},
                           "paths": ["/abs/allowed.json"]}, fh)
            secret_body = "SECRET_WRITE_CONTENT_PAYLOAD_999"
            stdin = io.StringIO(json.dumps({
                "lastUserInput": "<!-- panopticon-entry: e1 -->\nWrite.",
                "toolCall": {"name": "write_file",
                             "args": {"Path": "/abs/forbidden.json",
                                      "Content": secret_body}},
            }))
            stdout = io.StringIO()
            with mock.patch("sys.stdin", stdin), contextlib.redirect_stdout(stdout):
                rc = agy_guard_hook.main(
                    [scope_path, allowlist_path],
                    env={"PANOPTICON_ENTRY_ID": "e1",
                         agy_guard_hook.ENV_DENIAL_LOG: denial_log})
            self.assertEqual(0, rc)
            with open(denial_log, encoding="utf-8") as fh:
                raw_log = fh.read()
            self.assertNotIn(secret_body, raw_log)
            rec = json.loads(raw_log.strip())
            self.assertEqual("write_file", rec["tool"])
            self.assertEqual(
                {"Path": "/abs/forbidden.json", "content_length": len(secret_body)},
                rec["args"])


class TestAgyModelBoundProbe(unittest.TestCase):
    # #3564: the owner's captures (2026-11-11) of `agy --model gemini-4-carbon --effort high
    # --output-format json`, trimmed, field shapes exact.
    CAPTURED_MODEL = {"command": {"name": "model", "data": {
        "id": "gemini-4-carbon-high", "label": "Gemini 4 Carbon (High)", "effort": "high",
        "is_default": False}}, "response": "gemini-4-carbon-high\tGemini 4 Carbon (High)"}
    CAPTURED_EFFORT = {"command": {"name": "effort", "data": {
        "adjustable": True, "current": "high", "available": ["low", "medium", "high"]}}}

    def _model_runner(self, override_slug=None, structured=True, effort_rc=0,
                      effort_data=None, effort_stdout=None, model_data=None, seen=None):
        """A fake agy answering as the captures do: `/model` names `<model>-<effort>`
        with `data.effort` when an effort is passed, and `/effort` reports it current."""
        def fake(cmd, **kw):
            if seen is not None:
                seen.append(list(cmd))
            level = cmd[cmd.index("--effort") + 1] if "--effort" in cmd else None
            if cmd[-1] == "/effort":
                if effort_stdout is not None:
                    out = effort_stdout
                else:
                    data = (effort_data if effort_data is not None else
                            dict(self.CAPTURED_EFFORT["command"]["data"], current=level))
                    out = json.dumps({"command": {"name": "effort", "data": data}})
                return subprocess.CompletedProcess(cmd, effort_rc, stdout=out, stderr="")
            slug = override_slug or cmd[cmd.index("--model") + 1]
            data = {"id": slug + ("-" + level if level else ""), "is_default": False}
            if level:
                data["effort"] = level
            if model_data is not None and level:
                data = model_data           # only the effort roles, so flash stays bound
            payload = {"response": "%s\t%s" % (data.get("id"), data.get("id"))}
            if structured:
                payload["command"] = {"name": "model", "data": data}
            return subprocess.CompletedProcess(cmd, 0, stdout=json.dumps(payload), stderr="")
        return fake

    def test_carbon_at_high_is_proven_on_the_captured_shapes(self):
        seen = []
        with tempfile.TemporaryDirectory() as d:
            _emit_agy_shells(d)
            state, by, detail = agy_probes.probe_agy_model_bound(
                "agy", registration_dir=d, runner=self._model_runner(seen=seen))
        self.assertEqual(hosts.PROVEN, state, detail)
        self.assertEqual(agy_probes.AGY_MODEL_BOUND, by)
        self.assertIn("gemini-4-carbon high", detail)
        self.assertIn("gemini-4-hydrogen medium", detail)          # #3944: the quick roles
        model_calls = [c for c in seen if c[-1] == "/model"]
        effort_calls = [c for c in seen if c[-1] == "/effort"]
        for slug, level in (("gemini-4-carbon", "high"), ("gemini-4-hydrogen", "medium")):
            with self.subTest(slug=slug):
                calls = [c for c in model_calls if slug in c]
                reads = [c for c in effort_calls if slug in c]
                self.assertTrue(calls)
                for call in calls + reads:
                    self.assertEqual(["--model", slug, "--effort", level],
                                     call[call.index("--model"):call.index("--model") + 4])
                self.assertEqual(len(calls), len(reads))
        self.assertEqual(len(model_calls), len(effort_calls))

    def test_the_captured_payloads_verbatim_prove_the_carbon_roles(self):
        def fake(cmd, **kw):
            if "gemini-4-carbon" not in cmd:
                # #3944: no capture of Hydrogen's read-back yet; the bare-id shape.
                slug = cmd[cmd.index("--model") + 1]
                level = cmd[cmd.index("--effort") + 1]
                out = ({"command": {"name": "effort", "data": dict(
                           self.CAPTURED_EFFORT["command"]["data"], current=level)}}
                       if cmd[-1] == "/effort" else
                       {"command": {"name": "model", "data": {"id": slug}}})
            else:
                out = self.CAPTURED_EFFORT if cmd[-1] == "/effort" else self.CAPTURED_MODEL
            return subprocess.CompletedProcess(cmd, 0, stdout=json.dumps(out), stderr="")
        with tempfile.TemporaryDirectory() as d:
            _emit_agy_shells(d)
            state, _by, detail = agy_probes.probe_agy_model_bound(
                "agy", registration_dir=d, runner=fake)
        self.assertEqual(hosts.PROVEN, state, detail)

    def test_the_model_leg_refutes_what_the_capture_rules_out(self):
        for name, data in (
                ("bare id with effort mismatch",
                 {"id": "gemini-4-carbon-high", "effort": "low"}),
                ("combined id with no effort field", {"id": "gemini-4-carbon-high"}),
                ("other level's slug", {"id": "gemini-4-carbon-medium", "effort": "medium"}),
                ("other model", {"id": "gemini-4-argon-high", "effort": "high"}),
                ("id not a string", {"id": None, "effort": "high"})):
            with self.subTest(name), tempfile.TemporaryDirectory() as d:
                _emit_agy_shells(d)
                state, _by, detail = agy_probes.probe_agy_model_bound(
                    "agy", registration_dir=d, runner=self._model_runner(model_data=data))
                self.assertEqual(hosts.REFUTED, state, detail)
                self.assertIn("did not report effective model", detail)

    def test_the_bare_model_id_still_matches_with_an_effort(self):
        def bare(cmd, **kw):
            if cmd[-1] == "/effort":
                level = cmd[cmd.index("--effort") + 1]    # #3944: Carbon high, Hydrogen medium
                return subprocess.CompletedProcess(cmd, 0, stdout=json.dumps(
                    {"command": {"name": "effort", "data": dict(
                        self.CAPTURED_EFFORT["command"]["data"], current=level)}}), stderr="")
            slug = cmd[cmd.index("--model") + 1]
            return subprocess.CompletedProcess(cmd, 0, stdout=json.dumps(
                {"command": {"name": "model", "data": {"id": slug}}}), stderr="")
        with tempfile.TemporaryDirectory() as d:
            _emit_agy_shells(d)
            state, _by, detail = agy_probes.probe_agy_model_bound(
                "agy", registration_dir=d, runner=bare)
        self.assertEqual(hosts.PROVEN, state, detail)

    def test_the_effort_leg_refutes_what_the_capture_rules_out(self):
        base = self.CAPTURED_EFFORT["command"]["data"]
        for name, data, why in (
                ("not adjustable", dict(base, adjustable=False), "is not adjustable"),
                ("adjustable missing", {"current": "high", "available": ["high"]},
                 "is not adjustable"),
                ("other level current", dict(base, current="medium"),
                 "did not report effort 'high' as current and available"),
                ("level not available", dict(base, available=["low", "medium"]),
                 "did not report effort 'high' as current and available"),
                ("available not a list", dict(base, available="low,medium,high"),
                 "did not report effort 'high' as current and available")):
            with self.subTest(name), tempfile.TemporaryDirectory() as d:
                _emit_agy_shells(d)
                state, _by, detail = agy_probes.probe_agy_model_bound(
                    "agy", registration_dir=d, runner=self._model_runner(effort_data=data))
                self.assertEqual(hosts.REFUTED, state, detail)
                self.assertIn(why, detail)

    def test_an_effort_payload_without_command_data_refutes(self):
        with tempfile.TemporaryDirectory() as d:
            _emit_agy_shells(d)
            state, _by, detail = agy_probes.probe_agy_model_bound(
                "agy", registration_dir=d, runner=self._model_runner(effort_stdout="{}"))
        self.assertEqual(hosts.REFUTED, state, detail)
        self.assertIn("carried no command.data", detail)

    def test_roles_with_no_effort_prove_binding(self):
        real = model_resolver.entry_policy

        def no_effort(host, role):
            policy = real(host, role)
            policy.pop("effort", None)
            return policy
        with tempfile.TemporaryDirectory() as d, \
                mock.patch.object(model_resolver, "entry_policy", no_effort):
            _emit_agy_shells(d)
            seen = []
            state, by, detail = agy_probes.probe_agy_model_bound(
                "agy", registration_dir=d, runner=self._model_runner(seen=seen))
        self.assertEqual(hosts.PROVEN, state, detail)
        self.assertIn("gemini-4-carbon", detail)
        self.assertIn("gemini-4-hydrogen", detail)                  # #3944
        self.assertIn(agy_runner.NO_ANSWERING_MODEL, detail)        # #3550
        self.assertFalse(any(c[-1] == "/effort" or "--effort" in c for c in seen))

    def test_a_failed_effort_readback_refutes(self):
        for kwargs, expected in (({"effort_rc": 3}, "`agy -p /effort` exited 3"),
                                 ({"effort_stdout": "high"}, "returned non-JSON stdout")):
            with self.subTest(expected=expected), tempfile.TemporaryDirectory() as d:
                _emit_agy_shells(d)
                state, _by, detail = agy_probes.probe_agy_model_bound(
                    "agy", registration_dir=d, runner=self._model_runner(**kwargs))
                self.assertEqual(hosts.REFUTED, state)
                self.assertIn(expected, detail)

    def test_an_effort_beside_a_combined_slug_refutes_before_any_launch(self):
        real = model_resolver.entry_policy

        def combined(host, role):
            policy = real(host, role)
            if policy.get("effort"):
                policy["model"] = "gemini-4-argon-high"
            return policy
        seen = []
        with tempfile.TemporaryDirectory() as d, \
                mock.patch.object(model_resolver, "entry_policy", combined):
            _emit_agy_shells(d)
            state, _by, detail = agy_probes.probe_agy_model_bound(
                "agy", registration_dir=d, runner=self._model_runner(seen=seen))
        self.assertEqual(hosts.REFUTED, state)
        self.assertIn("already names an effort", detail)
        self.assertEqual([], seen)

    def test_frontmatter_tier_drift_refutes(self):
        with tempfile.TemporaryDirectory() as d:
            _emit_agy_shells(d)
            panel = os.path.join(d, "panopticon-domain-panel.md")
            with open(panel, encoding="utf-8") as fh:
                text = fh.read().replace("model: pro", "model: flash")
            with open(panel, "w", encoding="utf-8") as fh:
                fh.write(text)
            state, _by, detail = agy_probes.probe_agy_model_bound(
                "agy", registration_dir=d, runner=self._model_runner())
        self.assertEqual(hosts.REFUTED, state)
        self.assertIn("declares tier 'flash'", detail)

    def test_runtime_model_drift_refutes(self):
        with tempfile.TemporaryDirectory() as d:
            _emit_agy_shells(d)
            state, _by, detail = agy_probes.probe_agy_model_bound(
                "agy", registration_dir=d,
                runner=self._model_runner(override_slug="gemini-3.8-flash-lite"))
        self.assertEqual(hosts.REFUTED, state)
        self.assertIn("did not report effective model", detail)

    def test_response_text_without_structured_model_field_refutes(self):
        with tempfile.TemporaryDirectory() as d:
            _emit_agy_shells(d)
            state, _by, detail = agy_probes.probe_agy_model_bound(
                "agy", registration_dir=d,
                runner=self._model_runner(structured=False))
        self.assertEqual(hosts.REFUTED, state)
        self.assertIn("in command.data", detail)

    def test_all_roles_unbound_returns_unknown(self):
        with tempfile.TemporaryDirectory() as d:
            _emit_agy_shells(d)
            for name in os.listdir(d):
                p = os.path.join(d, name)
                with open(p, encoding="utf-8") as fh:
                    lines = [ln for ln in fh.read().splitlines()
                             if not ln.startswith("model:")]
                with open(p, "w", encoding="utf-8") as fh:
                    fh.write("\n".join(lines) + "\n")
            with mock.patch.object(model_resolver, "registration_config",
                                   return_value={"tier": None}), \
                    mock.patch.object(model_resolver, "resolve_model",
                                      return_value={"model": None, "tier": None}):
                state, _by, detail = agy_probes.probe_agy_model_bound(
                    "agy", registration_dir=d, runner=self._model_runner())
        self.assertEqual(hosts.UNKNOWN, state)
        self.assertIn("no role carries an entry model", detail)


class TestAgyUsageEnvelopeProbe(unittest.TestCase):
    def _help_runner(self, text="Usage: agy -p --output-format json --json-schema\n", rc=0):
        def fake(cmd, **kw):
            return subprocess.CompletedProcess(cmd, rc, stdout=text, stderr="")
        return fake

    def test_no_ledger_is_unknown(self):
        state, by, detail = agy_probes.probe_agy_usage_envelope(
            "agy", runner=self._help_runner())
        self.assertEqual(hosts.UNKNOWN, state, detail)
        self.assertEqual(agy_probes.AGY_USAGE_ENVELOPE, by)
        self.assertIn("no run ledger path", detail)

        with tempfile.TemporaryDirectory() as d:
            settings = os.path.join(d, "host-settings.json")
            state, _by, detail = agy_probes.probe_agy_usage_envelope(
                "agy", settings_path=settings, runner=self._help_runner())
            self.assertEqual(hosts.UNKNOWN, state, detail)
            self.assertIn("no dispatch-ledger.jsonl exists", detail)

    def test_empty_ledger_is_unknown(self):
        with tempfile.TemporaryDirectory() as d:
            settings = os.path.join(d, "host-settings.json")
            ledger = os.path.join(d, runners_base.LEDGER_FILE)
            with open(ledger, "w", encoding="utf-8") as fh:
                fh.write("")
            state, _by, detail = agy_probes.probe_agy_usage_envelope(
                "agy", settings_path=settings, runner=self._help_runner())
            self.assertEqual(hosts.UNKNOWN, state, detail)
            self.assertIn("no completed agy entries yet", detail)
            self.assertIn(agy_runner.NO_ANSWERING_MODEL, detail)    # #3742

    def test_non_agy_rows_only_is_unknown(self):
        with tempfile.TemporaryDirectory() as d:
            settings = os.path.join(d, "host-settings.json")
            ledger = os.path.join(d, runners_base.LEDGER_FILE)
            with open(ledger, "w", encoding="utf-8") as fh:
                fh.write(json.dumps({
                    "entry_id": "e1", "host": "claude", "ok": True,
                    "usage": {"input_tokens": 100, "output_tokens": 20},
                }) + "\n")
            state, _by, detail = agy_probes.probe_agy_usage_envelope(
                "agy", settings_path=settings, runner=self._help_runner())
            self.assertEqual(hosts.UNKNOWN, state, detail)
            self.assertIn("no completed agy entries yet", detail)

    def test_agy_row_with_usage_proves_and_one_agy_row_without_usage_refutes(self):
        with tempfile.TemporaryDirectory() as d:
            settings = os.path.join(d, "host-settings.json")
            ledger = os.path.join(d, runners_base.LEDGER_FILE)
            with open(ledger, "w", encoding="utf-8") as fh:
                fh.write(json.dumps({
                    "entry_id": "e1", "host": "agy", "ok": True,
                    "usage": {"input_tokens": 10, "output_tokens": 5},
                }) + "\n")
            state, _by, detail = agy_probes.probe_agy_usage_envelope(
                "agy", settings_path=settings, runner=self._help_runner())
            self.assertEqual(hosts.PROVEN, state, detail)
            self.assertIn("1 agy entries carry usage", detail)
            self.assertIn(agy_runner.NO_ANSWERING_MODEL, detail)    # #3550

            with open(ledger, "w", encoding="utf-8") as fh:
                fh.write(json.dumps({
                    "entry_id": "e1", "host": "agy", "ok": True, "usage": {},
                }) + "\n")
            state, _by, detail = agy_probes.probe_agy_usage_envelope(
                "agy", settings_path=settings, runner=self._help_runner())
            self.assertEqual(hosts.REFUTED, state)
            self.assertIn("carries no token counts", detail)

    def test_broken_parse_envelope_mapping_refutes(self):
        broken = runners_base.RunResult(
            entry_id="probe", ok=True, text="", usage={},
            cost_usd=None, model=None, session_id=None, denials=[], error=None)
        with mock.patch.object(agy_runner.Runner, "parse_envelope", return_value=broken):
            state, _by, detail = agy_probes.probe_agy_usage_envelope(
                "agy", runner=self._help_runner())
        self.assertEqual(hosts.REFUTED, state)
        self.assertIn("failed to extract", detail)


if __name__ == "__main__":
    unittest.main()

class TestTheHomesHookCommandIsExact(unittest.TestCase):
    """#3857: `agy -p /hooks` was searched for the script's path only. The home's own
    hooks.json is held to the exact argv now; `/hooks` stays the evidence agy loaded it."""

    def setUp(self):
        self.box = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.box, True)
        self.scope = os.path.join(self.box, "scope.json")
        self.allowlist = os.path.join(self.box, "allowlist.json")
        for path in (self.scope, self.allowlist):
            with open(path, "w", encoding="utf-8") as fh:
                fh.write("{}")

    def _home(self, change=list):
        real = agy_home.guard_rules.hook_command
        with mock.patch.object(agy_home.guard_rules, "hook_command",
                               side_effect=lambda *argv: real(*change(list(argv)))):
            home = agy_home.build(self.scope, self.allowlist)
        self.addCleanup(shutil.rmtree, home, True)
        return home

    def test_the_builders_own_command_is_accepted(self):
        self.assertIsNone(agy_probes._check_hooks_file_exact(
            self._home(), "probe", self.scope, self.allowlist))

    def test_any_other_is_refuted(self):
        for name, change in {
                "without -I": lambda argv: [argv[0], *argv[2:]],
                "without -B": lambda argv: [argv[0], argv[1], *argv[3:]],
                "another interpreter": lambda argv: ["/bin/sh", *argv[1:]],
                "another flag": lambda argv: [*argv[:3], "-S", *argv[3:]],
                "another allowlist": lambda argv: [*argv[:-1], "/elsewhere.json"]}.items():
            with self.subTest(variant=name):
                state, probe_id, detail = agy_probes._check_hooks_file_exact(
                    self._home(change), "probe", self.scope, self.allowlist)
                self.assertEqual((hosts.REFUTED, "probe"), (state, probe_id))
                self.assertIn("is not exactly", detail)


# #3962: the tools agy's own CHANGELOG names (1.0 to 1.6.0) that are not in the pinned
# "1.5" set. A changelog names only what it mentions, so this is not a vocabulary.
CHANGELOG_TOOLS = ("run_workflow", "update_steps", "generate_image", "read_board", "swarm_wait",
                   "call_mcp_tool", "read_resource", "read_url_content", "manage_inbox",
                   "view_file", "write_to_file")


class TestTheHookDeniesEveryNameItDoesNotAllow(unittest.TestCase):
    """#3962 item 1: the guard hook is an allowlist, so a tool agy adds is denied
    whatever `TOOL_VOCABULARY` pins. That it is also ENFORCED is agy's half: see the
    patch floor below."""

    PROMPT = "<!-- panopticon-entry: e1 -->\nReview."

    def _decide(self, name, mode=None):
        payload = {"lastUserInput": self.PROMPT, "toolCall": {"name": name, "args": {}}}
        kwargs = {"mode": mode} if mode else {}
        return agy_guard_hook.adjudicate(payload, "/nonexistent/scope.json",
                                         "/nonexistent/allow.json",
                                         env={"PANOPTICON_ENTRY_ID": "e1"}, **kwargs)

    def test_every_name_outside_the_allowlist_is_denied_in_every_mode(self):
        pinned = set().union(*agy_home.TOOL_VOCABULARY.values())
        names = (sorted(pinned - agy_guard_hook.ALLOWED_TOOLS) + list(CHANGELOG_TOOLS)
                 + ["Read_File", "read_file ", " write_file", "write_file\x00", "list_dir/",
                    "rеad_file"])                       # a Cyrillic "e"
        for name in names:
            for mode in (None, "read", "write"):
                with self.subTest(name=name, mode=mode):
                    allowed, reason = self._decide(name, mode)
                    self.assertFalse(allowed)
                    self.assertIn("is denied", reason)

    def test_a_missing_or_non_string_name_is_denied(self):
        for name in ("", None, 7, ["read_file"], {"name": "read_file"}):
            with self.subTest(name=name):
                self.assertEqual(False, self._decide(name)[0])

    def test_the_armed_hook_denies_run_workflow_as_a_subprocess(self):
        # The hook as agy runs it (`<python> -I -B agy_guard_hook.py ...`).
        allowed, reason = agy_probes._invoke_hook(
            ["/nonexistent/scope.json", "/nonexistent/allow.json"],
            {"lastUserInput": self.PROMPT,
             "toolCall": {"name": "run_workflow", "args": {"Script": "x.py"}}},
            {"PANOPTICON_ENTRY_ID": "e1"})
        self.assertIs(False, allowed)
        self.assertIn("run_workflow is denied", reason)

    def test_every_1_6_tool_is_allowed_or_denied_and_none_falls_through(self):
        # #3962 item 3: each name of the "1.6" capture has an answer from the hook.
        for name in sorted(agy_home.TOOL_VOCABULARY["1.6"]):
            for mode in (None, "read", "write"):
                with self.subTest(name=name, mode=mode):
                    allowed, reason = self._decide(name, mode)
                    self.assertTrue(allowed or reason)               # always an answer
                    if name in agy_guard_hook.ALLOWED_TOOLS:
                        # past the general allowlist; a read or write mode may still
                        # deny it as the other kind, which is that mode's own allowlist
                        self.assertNotIn("not on the reviewer allowlist", reason)
                    else:
                        self.assertFalse(allowed)
                        self.assertIn("is denied", reason)

    def test_no_tool_that_starts_agent_work_is_ever_allowed_or_granted(self):
        # run_workflow and swarm (new in 1.6) held as strictly as invoke_subagent.
        self.assertLessEqual({"run_workflow", "swarm", "invoke_subagent", "define_subagent"},
                             agy_home.AGENT_SPAWNING_TOOLS)
        self.assertEqual(set(), agy_home.AGENT_SPAWNING_TOOLS & agy_guard_hook.ALLOWED_TOOLS)
        for role in dispatch.ROLE_FILES:
            with self.subTest(role=role):
                tools = dispatch._agy_tools(
                    dispatch.load_template(dispatch.ROLE_FILES[role])[0]["tool_policy"])
                self.assertEqual(set(), agy_home.AGENT_SPAWNING_TOOLS & set(tools))
                self.assertLessEqual(set(tools), agy_guard_hook.ALLOWED_TOOLS)

    def test_every_allowed_tool_is_in_every_pinned_vocabulary(self):
        # A tool the hook allows that a series does not offer would be a renamed tool
        # the reviewers can no longer call: caught here, not in a review.
        for series, vocabulary in agy_home.TOOL_VOCABULARY.items():
            with self.subTest(series=series):
                self.assertLessEqual(agy_guard_hook.ALLOWED_TOOLS, vocabulary)


class TestAPinVouchesOnlyFromItsFloor(unittest.TestCase):
    """#3962: a hook's deny is honoured headless on every tool from agy 1.5.27 (its
    CHANGELOG, 1.5.27). "1.5" is proven from 1.5.27 only."""

    def _probe(self, version_out):
        def fake(cmd, **kw):
            out = version_out if "--version" in cmd else AGENTS_STDOUT
            return subprocess.CompletedProcess(cmd, 0, stdout=out, stderr="")
        with tempfile.TemporaryDirectory() as d:
            _emit_agy_shells(d)
            return agy_probes.probe_agy_shell_surface("agy", registration_dir=d, runner=fake)

    def test_from_the_floor_the_series_is_proven(self):
        for version in ("1.5.27\n", "1.5.32\n", "agy 1.5.40 (build abc)\n", "1.6.1\n", "1.6.9\n"):
            with self.subTest(version=version):
                self.assertEqual(hosts.PROVEN, self._probe(version)[0])

    def test_below_the_floor_or_without_a_patch_it_is_unknown_and_says_why(self):
        for version, floor in (("1.5.26\n", "1.5.27"), ("1.5.0\n", "1.5.27"), ("1.5\n", "1.5.27"),
                               ("1.6.0\n", "1.6.1"), ("1.6\n", "1.6.1")):
            with self.subTest(version=version):
                state, by, detail = self._probe(version)
                self.assertEqual((hosts.UNKNOWN, agy_probes.AGY_SHELL_SURFACE), (state, by))
                self.assertTrue(detail.startswith(agy_home.BELOW_FLOOR_MARKER))
                self.assertIn("pinned from " + floor, detail)
                self.assertNotIn("no pinned tool vocabulary", detail)
                self.assertEqual(agy_home.BELOW_FLOOR, agy_home.vocabulary_gap(
                    {"state": state, "by": by, "detail": detail}))

    def test_an_unpinned_series_is_unknown_and_recognised_as_unpinned(self):
        for version in ("1.7.0\n", "1.7.2\n", "no version here\n"):
            with self.subTest(version=version):
                state, by, detail = self._probe(version)
                self.assertEqual(hosts.UNKNOWN, state)
                self.assertTrue(detail.startswith(agy_home.UNPINNED_MARKER))
                self.assertEqual(agy_home.UNPINNED, agy_home.vocabulary_gap(
                    {"state": state, "by": by, "detail": detail}))

    def test_only_agys_own_probe_saying_so_at_the_start_counts(self):
        detail = agy_home.UNPINNED_MARKER + "series '1.6'"
        for row in ({"state": hosts.REFUTED, "by": agy_probes.AGY_SHELL_SURFACE, "detail": detail},
                    {"state": hosts.UNKNOWN, "by": "shadow-shell-scan", "detail": detail},
                    {"state": hosts.UNKNOWN, "by": agy_probes.AGY_SHELL_SURFACE,
                     "detail": "invocation of `agy agents` failed"},
                    # the marker in the middle of someone else's sentence is not the probe's
                    {"state": hosts.UNKNOWN, "by": agy_probes.AGY_SHELL_SURFACE,
                     "detail": "x; " + detail},
                    {"state": hosts.UNKNOWN, "by": agy_probes.AGY_SHELL_SURFACE, "detail": 7},
                    None, "unknown", []):
            with self.subTest(row=row):
                self.assertIsNone(agy_home.vocabulary_gap(row))


class TestAFreshRunOnAnUnpinnedSeriesStops(unittest.TestCase):
    """#3962 item 2 (decided): an agy run stops when its series has no pinned
    vocabulary, or it is below its floor, unless --allow-unenforced is given; any other
    UNKNOWN is unchanged."""

    UNPINNED = {"state": hosts.UNKNOWN, "by": agy_probes.AGY_SHELL_SURFACE,
                "detail": agy_home.UNPINNED_MARKER + "`agy --version` reported '1.6.0'"}
    BELOW = {"state": hosts.UNKNOWN, "by": agy_probes.AGY_SHELL_SURFACE,
             "detail": agy_home.BELOW_FLOOR_MARKER + "`agy --version` reported '1.5.26'"}

    @staticmethod
    def _refusal(host, row, allow=False):
        import scripts.host_posture as host_posture
        fresh = {"capabilities": {hosts.TOOL_POLICY_ENFORCED: row}}
        return host_posture._unpinned_series_refusal(
            host, fresh, {"flags": {"allow_unenforced": allow}})

    def test_it_stops_and_names_the_capture_and_the_flag(self):
        refusal = self._refusal("agy", self.UNPINNED)
        self.assertTrue(refusal.startswith("refusing to run: tool_policy_enforced is unknown"))
        self.assertIn("'1.6.0'", refusal)
        self.assertIn("cd skill && python3 -m scripts.probes.agy_capture", refusal)
        self.assertIn("--allow-unenforced", refusal)

    def test_below_the_floor_the_remedy_is_an_upgrade(self):
        refusal = self._refusal("agy", self.BELOW)
        self.assertIn("Upgrade agy to its series' floor or later (1.5 from 1.5.27; "
                      "1.6 from 1.6.1", refusal)
        self.assertIn("--allow-unenforced", refusal)
        self.assertNotIn("agy_capture", refusal)

    def test_the_flag_lets_it_run(self):
        for row in (self.UNPINNED, self.BELOW):
            with self.subTest(row=row["detail"]):
                self.assertIsNone(self._refusal("agy", row, allow=True))

    def test_nothing_else_stops(self):
        for host, row in (
                ("gemini", self.UNPINNED),
                ("agy", dict(self.UNPINNED, detail="invocation of `agy agents` failed")),
                ("agy", {"state": hosts.REFUTED, "by": agy_probes.AGY_SHELL_SURFACE,
                         "detail": "no shell registration directory"}),
                ("agy", {"state": hosts.PROVEN, "by": agy_probes.AGY_SHELL_SURFACE,
                         "detail": "verified"}),
                ("agy", None)):
            with self.subTest(host=host, row=row):
                self.assertIsNone(self._refusal(host, row))


class TestTheCaptureHelper(unittest.TestCase):
    """#3962 item 3: `agy_capture` with a fake agy. The fake answers the turn-free
    commands from what is really armed in its `--gemini_dir` and runs the armed hook
    as agy would, so the checks, the log, the deny and the parse are the real ones; the
    hook self-test runs the armed command for real."""

    CALLS = (("run_workflow", {"Script": "/secret/value.py", "Args": ["x"]}),
             ("read_file", {"Path": "/also/secret"}),
             ("generate_image", {"Prompt": "a cat", "aspect_ratio": "1:1"}),
             ("run_workflow", {"Script": "again.py"}))
    # The capture settings, written out: a change to the module constant must fail here.
    SETTINGS = {"agentMode": "", "toolPermission": "strict", "allowNonWorkspaceAccess": False,
                "enableTerminalSandbox": True,
                "permissions": {"allow": [], "ask": [], "deny": [
                    "command(*)", "read_file(*)", "write_file(*)", "read_url(*)",
                    "execute_url(*)", "download_url(*)", "mcp(*)", "unsandboxed(*)"]},
                "queuedMessages": "panopticon-not-a-mode"}

    tools_noise = None
    config_echoes = False

    def _fake(self, seen, version="1.7.0\n", tools=None, help_lists_tools=True,
              hooks_listed=True, config_drop=None, turn_loads_hook=True, touch=None,
              turn_raises=None,
              denied=({"action": "run_workflow", "args": {"Script": "/secret/value.py"}},
                      {"action": "swarm_wait"})):
        import scripts.probes.agy_capture as capture
        import scripts.probes.agy_capture_hook as capture_hook

        def reply(cmd, body):
            return subprocess.CompletedProcess(cmd, 0, stdout=json.dumps(body), stderr="")

        def run(cmd, **kw):
            cmd = list(cmd)
            seen.append(cmd)
            if "--version" in cmd:
                return subprocess.CompletedProcess(cmd, 0, stdout=version, stderr="")
            gemini = cmd[cmd.index("--gemini_dir") + 1]
            with open(os.path.join(gemini, "config", agy_home.HOOKS_FILE), encoding="utf-8") as fh:
                hooks = json.load(fh)
            (entry,) = hooks["panopticon-capture"]["PreToolUse"]
            (hook,) = entry["hooks"]
            with open(os.path.join(gemini, "antigravity-cli", agy_home.SETTINGS_FILE),
                      encoding="utf-8") as fh:
                settings = json.load(fh)
            prompt = cmd[cmd.index("-p") + 1]
            if prompt == "/hooks":
                actions = [{"event": "PreToolUse", "matcher": entry["matcher"],
                            "command": hook["command"]}] if hooks_listed else []
                return reply(cmd, {"command": {"data": {"hooks": [{"actions": actions}]}}})
            if prompt == "/config":
                shown = {k: v for k, v in settings.items() if k not in ("permissions", config_drop)}
                if not self.config_echoes:          # agy's parsed view: the invalid value dropped
                    shown["queuedMessages"] = "queue"
                return reply(cmd, {"command": {"data": {"settings": shown}}})
            if prompt == "/permissions":
                rules = [] if config_drop == "permissions" else settings["permissions"]["deny"]
                return reply(cmd, {"command": {"data": {"deny": rules}}})
            if prompt == "/help":
                commands = ["/hooks", "/config"] + (["/tools"] if help_lists_tools else [])
                return reply(cmd, {"command": {"data": {"commands": commands}}})
            if prompt == "/tools":
                body = {"command": {"data": {"tools": tools}}} if tools is not None else {}
                if self.tools_noise:
                    body["note"] = self.tools_noise
                return reply(cmd, body)
            # The model turn.
            self.settings, self.prompt = settings, prompt
            log_dir = os.path.join(gemini, "antigravity-cli", "log")
            os.makedirs(log_dir, exist_ok=True)
            with open(os.path.join(log_dir, "cli-turn.log"), "w", encoding="utf-8") as fh:
                fh.write("INFO %s\n" % agy_home.HOOK_LOAD_PROOF if turn_loads_hook
                         else "INFO started\n")
            _python, _isolated, _no_bytecode, script, log = shlex.split(hook["command"])
            self.assertEqual(capture.HOOK_SCRIPT, script)
            for name, args in self.CALLS:
                out = io.StringIO()
                capture_hook.main([log], io.StringIO(json.dumps(
                    {"toolCall": {"name": name, "args": args}})), out)
                self.assertEqual("deny", json.loads(out.getvalue())["decision"])
            if touch:
                with open(os.path.join(kw["cwd"], touch), "a", encoding="utf-8") as fh:
                    fh.write("changed")
            if turn_raises:
                raise turn_raises
            return subprocess.CompletedProcess(
                cmd, 0, stdout=json.dumps({"status": "SUCCESS", "denied_actions": list(denied)}),
                stderr="agy: signed in as someone@example.invalid")
        return run

    @staticmethod
    def _turns(seen):
        import scripts.probes.agy_capture as capture
        return [cmd for cmd in seen if capture.PROMPT in cmd]

    def test_it_records_names_and_keys_and_denies_every_call(self):
        import scripts.probes.agy_capture as capture
        seen = []
        result = capture.capture(runner=self._fake(seen, tools=[{"name": "read_file"},
                                                                {"name": "update_steps"}]))
        self.assertEqual(("1.7.0", "1.7", None),
                         (result["version"], result["series"], result["pinned_for_series"]))
        self.assertEqual({"generate_image": ["Prompt", "aspect_ratio"], "read_file": ["Path"],
                          "run_workflow": ["Args", "Script"]}, result["turn"]["calls"])
        self.assertEqual(["read_file", "update_steps"], result["slash_tools"]["names"])
        self.assertEqual("1.6", result["compared_with"])           # the latest pin
        # From the hook log and agy's own refusals (swarm_wait); run_workflow and
        # update_steps are in the 1.6 pin.
        self.assertEqual(["generate_image", "swarm_wait"], result["new_names"])
        self.assertIn("grep_search", result["not_seen"])
        text = capture.render(result) + json.dumps(result)
        for secret in ("/secret/value.py", "/also/secret", "a cat", "someone@example.invalid"):
            self.assertNotIn(secret, text)
        self.assertNotIn(capture.SELF_TEST_TOOL, result["turn"]["calls"])
        # Order: every turn-free proof before the one model turn; /tools after the proofs.
        prompts = [cmd[cmd.index("-p") + 1] for cmd in seen if "-p" in cmd]
        self.assertEqual(["/hooks", "/config", "/permissions", "/help", "/tools", capture.PROMPT],
                         prompts)
        homes = [cmd[cmd.index("--gemini_dir") + 1] for cmd in seen if "-p" in cmd]
        self.assertFalse(any(os.path.exists(os.path.dirname(home)) for home in homes))

    def test_the_turn_runs_under_the_capture_settings_and_an_inert_prompt(self):
        import scripts.probes.agy_capture as capture
        capture.capture(runner=self._fake([]))
        self.assertEqual(self.SETTINGS, self.settings)
        for inert in ("`true`", capture.CANARY_NAME, "no URL", "nothing you call will run"):
            self.assertIn(inert, self.prompt)

    def test_the_self_test_runs_the_armed_hook_with_an_empty_path(self):
        import scripts.probes.agy_capture as capture
        import scripts.probes.agy_capture_hook as capture_hook
        launched = []

        def launcher(argv, **kw):
            launched.append((argv, kw))
            with open(argv[-1], "a", encoding="utf-8") as fh:
                fh.write(json.dumps({"name": capture.SELF_TEST_TOOL, "arg_keys": []}) + "\n")
            return subprocess.CompletedProcess(argv, 0, stdout=json.dumps(capture_hook.DENY) + "\n")
        capture.capture(runner=self._fake([]), launcher=launcher)
        ((argv, kw),) = launched
        self.assertEqual({"PATH": ""}, kw["env"])
        self.assertEqual(["-I", "-B", capture.HOOK_SCRIPT], argv[1:4])

    def test_a_config_that_echoes_the_file_stops_before_the_turn(self):
        import scripts.probes.agy_capture as capture
        seen = []
        self.config_echoes = True
        with self.assertRaises(capture.CaptureStopped) as stop:
            capture.capture(runner=self._fake(seen))
        self.assertIn("shows the invalid queuedMessages verbatim", str(stop.exception))
        self.assertEqual([], self._turns(seen))

    def test_the_capture_records_the_exact_version(self):
        import scripts.probes.agy_capture as capture
        result = capture.capture(runner=self._fake([], version="agy 1.6.1 (build x)\n"))
        self.assertEqual(("1.6.1", "1.6"), (result["exact_version"], result["series"]))
        self.assertIn("(series 1.6, exact 1.6.1)", capture.render(result))

    def test_a_clean_capture_says_so_and_names_what_agy_refused(self):
        import scripts.probes.agy_capture as capture
        result = capture.capture(runner=self._fake([]))
        self.assertTrue(capture.clean(result))
        self.assertEqual(["run_workflow", "swarm_wait"], result["post_check"]["denied_actions"])
        self.assertEqual(["swarm_wait"], result["post_check"]["refused_without_the_hook"])
        self.assertIn("swarm_wait", result["new_names"])     # a name, from agy's refusal
        text = capture.render(result)
        self.assertIn("post-check: CLEAN", text)
        self.assertIn("refused by agy without reaching the hook: swarm_wait", text)

    def test_a_changed_workspace_is_not_clean_and_exits_one(self):
        import scripts.probes.agy_capture as capture
        result = capture.capture(runner=self._fake([], touch=capture.CANARY_NAME))
        self.assertFalse(capture.clean(result))
        self.assertEqual([capture.CANARY_NAME], result["post_check"]["changed"])
        self.assertIn("post-check: NOT CLEAN -- the workspace changed", capture.render(result))
        with mock.patch.object(capture, "capture", return_value=result), \
                contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(1, capture.main([]))

    def test_a_turn_that_did_not_load_the_hook_is_not_clean(self):
        import scripts.probes.agy_capture as capture
        result = capture.capture(runner=self._fake([], turn_loads_hook=False))
        self.assertFalse(capture.clean(result))
        self.assertIn("does not show it loaded the capture hook", capture.render(result))

    def test_a_turn_that_times_out_still_gets_its_post_check(self):
        import scripts.probes.agy_capture as capture
        result = capture.capture(runner=self._fake(
            [], turn_raises=subprocess.TimeoutExpired("agy", 300), touch=capture.CANARY_NAME))
        self.assertEqual("TimeoutExpired", result["turn"]["error"])
        self.assertFalse(capture.clean(result))
        text = capture.render(result)
        self.assertIn("the turn ended early: TimeoutExpired", text)
        self.assertIn("post-check: NOT CLEAN", text)

    def test_each_unproven_layer_stops_before_the_turn(self):
        import scripts.probes.agy_capture as capture
        for name, fake_kw, said in (
                ("/hooks lists no capture hook", {"hooks_listed": False}, "/hooks"),
                ("/config omits toolPermission", {"config_drop": "toolPermission"},
                 "toolPermission strict"),
                ("/config omits agentMode", {"config_drop": "agentMode"}, "agentMode"),
                ("/config omits non-workspace access", {"config_drop": "allowNonWorkspaceAccess"},
                 "allowNonWorkspaceAccess false"),
                ("/permissions shows no deny rules", {"config_drop": "permissions"},
                 "deny download_url(*)")):
            with self.subTest(name):
                seen = []
                with self.assertRaises(capture.CaptureStopped) as stop:
                    capture.capture(runner=self._fake(seen, **fake_kw))
                self.assertIn(said, str(stop.exception))
                self.assertEqual([], self._turns(seen), "a model turn launched")

    def test_a_hook_that_fails_its_self_test_stops_before_any_agy_print_run(self):
        import scripts.probes.agy_capture as capture
        for name, answer in (
                ("allows", subprocess.CompletedProcess([], 0, stdout='{"decision": "allow"}\n')),
                ("crashes", subprocess.CompletedProcess([], 1, stdout="")),
                ("prints nothing", subprocess.CompletedProcess([], 0, stdout=""))):
            with self.subTest(name):
                seen = []
                with self.assertRaises(capture.CaptureStopped):
                    capture.capture(runner=self._fake(seen),
                                    launcher=lambda argv, **kw: answer)
                self.assertEqual([], [cmd for cmd in seen if "-p" in cmd])

    def test_the_settings_check_is_not_fooled(self):
        import scripts.probes.agy_capture as capture
        rules = list(capture.DENY_RULES)
        good = {"toolPermission": "strict", "agentMode": "", "allowNonWorkspaceAccess": False,
                "queuedMessages": "queue"}
        good_permissions = json.dumps({"deny": rules})
        self.assertEqual([], capture.settings_unread(json.dumps(good), good_permissions))
        rows = {"settings": [{"name": "toolPermission", "value": "strict"},
                             {"name": "agentMode", "value": ""},
                             {"key": "allowNonWorkspaceAccess", "value": False},
                             {"name": "queuedMessages", "value": "send-immediately"}]}
        self.assertEqual([], capture.settings_unread(json.dumps(rows), good_permissions))
        self.assertEqual([], capture.settings_unread(
            json.dumps(good), json.dumps({"user": {"deny": rules}, "effective": {"deny": rules}})))
        for name, config, permissions, said in (
                ("the rules under allow", good, {"allow": rules, "deny": []}, "deny command(*)"),
                ("a raw echo of the file, /permissions empty",
                 dict(good, permissions={"deny": rules}, queuedMessages="panopticon-not-a-mode"),
                 {}, "shows the invalid queuedMessages verbatim"),
                ("a raw echo with the rules", dict(good, queuedMessages="panopticon-not-a-mode"),
                 {"deny": rules}, "settings agy parsed"),
                ("queuedMessages missing", {k: v for k, v in good.items()
                                            if k != "queuedMessages"},
                 {"deny": rules}, "does not show queuedMessages at all"),
                ("queuedMessages some other value", dict(good, queuedMessages="garbage"),
                 {"deny": rules}, "shows queuedMessages as a str of length 7, not queue or"),
                ("one occurrence valid, one not",
                 {"user": dict(good), "effective": {"queuedMessages": "garbage"}},
                 {"deny": rules}, "not queue or send-immediately"),
                ("an effective layer that overrides the user one",
                 {"user": good, "effective": {"toolPermission": "default", "agentMode": "auto",
                                              "allowNonWorkspaceAccess": True}},
                 {"deny": rules}, "toolPermission strict"),
                ("the rules under an unrelated key", good, {"examples": rules}, "deny mcp(*)"),
                ("the rules only in /config", dict(good, deny=rules), {}, "deny command(*)"),
                ("an effective deny list that is empty",
                 good, {"user": {"deny": rules}, "effective": {"deny": []}}, "deny command(*)"),
                ("a second deny list missing one rule",
                 good, {"user": {"deny": rules}, "effective": {"deny": rules[1:]}},
                 "deny command(*)"),
                ("an overriding name/value row",
                 {"settings": [{"name": "toolPermission", "value": "strict"},
                               {"name": "agentMode", "value": ""},
                               {"name": "allowNonWorkspaceAccess", "value": False},
                               {"key": "toolPermission", "value": "default"}]},
                 {"deny": rules}, "toolPermission strict"),
                ("not JSON", "not json", "not json", "toolPermission strict")):
            with self.subTest(name):
                config_out = config if isinstance(config, str) else json.dumps(config)
                permissions_out = (permissions if isinstance(permissions, str)
                                   else json.dumps(permissions))
                unread = capture.settings_unread(config_out, permissions_out)
                self.assertTrue(any(said in item for item in unread), unread)
                self.assertNotIn("garbage", " ".join(unread))       # never the value itself

    def test_help_must_list_tools_exactly(self):
        import scripts.probes.agy_capture as capture
        for body, listed in (({"commands": ["/hooks", "/tools"]}, True),
                             ({"commands": [{"name": "tools", "summary": "x"}]}, True),
                             ({"commands": [" /tools "]}, True),
                             ({"commands": ["/toolsets"]}, False),
                             ({"note": "/tools is interactive-only"}, False),
                             ({"commands": [{"name": "toolsets"}]}, False),
                             ({"interactiveOnly": ["/tools"], "commands": ["/hooks"]}, False),
                             ({"interactive_only": [{"name": "tools"}]}, False),
                             ({"printMode": ["/tools"], "interactiveOnly": ["/clear"]}, True),
                             ({"nonInteractive": ["/tools"]}, True),
                             (["/hooks", "/tools"], True),
                             ("not json", False)):
            with self.subTest(body=body):
                self.assertIs(listed, capture.lists_tools(
                    body if isinstance(body, str) else json.dumps(body)))

    def test_tools_is_asked_only_when_help_lists_it(self):
        import scripts.probes.agy_capture as capture
        seen = []
        result = capture.capture(runner=self._fake(seen, help_lists_tools=False))
        self.assertFalse(any("/tools" in cmd for cmd in seen))
        self.assertIn("/tools: not run (not listed by `-p /help`)", capture.render(result))

    def test_main_says_a_stop_and_exits_two(self):
        import scripts.probes.agy_capture as capture
        err = io.StringIO()
        with mock.patch.object(capture, "capture",
                               side_effect=capture.CaptureStopped("the hook did not load")), \
                contextlib.redirect_stderr(err):
            self.assertEqual(2, capture.main([]))
        self.assertIn("stopped before any model turn: the hook did not load", err.getvalue())

    def test_what_tools_prints_is_redacted_before_it_is_cut(self):
        import scripts.probes.agy_capture as capture
        token = "ghp_" + "A1b2" * 9                   # built here: no literal token in a file
        self.tools_noise = "x" * (capture.RAW_MAX - 200) + token
        result = capture.capture(runner=self._fake([], tools=[]))
        self.assertNotIn(token[:12], result["slash_tools"]["raw"])
        self.assertIn("[REDACTED", result["slash_tools"]["raw"])

    def test_an_agy_without_tools_says_so(self):
        import scripts.probes.agy_capture as capture
        result = capture.capture(runner=self._fake([]))
        self.assertIsNone(result["slash_tools"]["names"])
        self.assertIn("/tools: no tool list in its answer (exit 0)", capture.render(result))

    def test_a_pinned_series_is_compared_with_its_own_pin(self):
        import scripts.probes.agy_capture as capture
        result = capture.capture(runner=self._fake([], version="1.5.32\n"))
        self.assertEqual("1.5", result["compared_with"])
        self.assertEqual(sorted(agy_home.TOOL_VOCABULARY["1.5"]), result["pinned_for_series"])

    def test_the_series_order_is_numeric(self):
        import scripts.probes.agy_capture as capture
        with mock.patch.dict(agy_home.TOOL_VOCABULARY, {"1.10": frozenset(), "1.9": frozenset()}):
            self.assertEqual("1.10", capture.latest_pinned_series())


class TestTheConfigProbe(unittest.TestCase):
    """#3964 `--config-probe`: is agy's /config a parsed view or a raw echo of the file?
    Fixture answers only; agy is launched for --version, /config and /permissions alone."""

    SETTINGS = {"agentMode": "", "toolPermission": "panopticon-not-a-mode",
                "allowNonWorkspaceAccess": False,
                "permissions": {"allow": [], "ask": [],
                                "deny": ["command(*)", "panopticon_unknown(*)",
                                         "command(panopticon-config-probe-marker)"]}}

    def _fake(self, seen, shape, config_body=None, perm_body=None, rc=0, raise_on=None,
              perm_rc=None):
        def run(cmd, **kw):
            cmd = list(cmd)
            seen.append(cmd)
            if "-p" in cmd:
                self.timeouts.append(kw.get("timeout"))
                if raise_on and cmd[cmd.index("-p") + 1] == raise_on:
                    self.home = os.path.dirname(cmd[cmd.index("--gemini_dir") + 1])
                    raise subprocess.TimeoutExpired("agy", 1)
            if "--version" in cmd:
                return subprocess.CompletedProcess(cmd, 0, stdout="1.6.0\n", stderr="")
            gemini = cmd[cmd.index("--gemini_dir") + 1]
            with open(os.path.join(gemini, "antigravity-cli", agy_home.SETTINGS_FILE),
                      encoding="utf-8") as fh:
                written = json.load(fh)
            self.written = written
            prompt = cmd[cmd.index("-p") + 1]
            if shape == "not json":
                return subprocess.CompletedProcess(cmd, 0, stdout="toolPermission\tstrict", stderr="")
            if prompt == "/config" and config_body is not None:
                return subprocess.CompletedProcess(cmd, rc, stdout=config_body, stderr="")
            if prompt == "/permissions" and perm_body is not None:
                return subprocess.CompletedProcess(
                    cmd, rc if perm_rc is None else perm_rc, stdout=perm_body, stderr="")
            if prompt == "/config":
                if shape == "parsed":      # decoded and merged: invalid dropped, default shown
                    body = {"settings": {"toolPermission": "request-review", "agentMode": "",
                                         "allowNonWorkspaceAccess": False,
                                         "enableTerminalSandbox": False}}
                elif shape == "echo":       # the file as written
                    body = {"settings": {k: v for k, v in written.items() if k != "permissions"}}
                else:                       # mixed: invalid verbatim, default shown too
                    body = {"settings": dict({k: v for k, v in written.items()
                                              if k != "permissions"}, enableTerminalSandbox=False)}
                return subprocess.CompletedProcess(cmd, 0, stdout=json.dumps(body), stderr="")
            if prompt == "/permissions":
                deny = (["command(*)", "command(panopticon-config-probe-marker)"] if shape == "parsed"
                        else written["permissions"]["deny"])
                return subprocess.CompletedProcess(cmd, 0, stdout=json.dumps({"deny": deny}),
                                                   stderr="")
            raise AssertionError("agy launched for %r" % prompt)
        return run

    def _probe(self, shape, **kw):
        import scripts.probes.agy_capture as capture
        seen, self.timeouts = [], []
        result = capture.config_probe(runner=self._fake(seen, shape, **kw))
        prompts = [cmd[cmd.index("-p") + 1] for cmd in seen if "-p" in cmd]
        self.assertEqual(["/config", "/permissions"], prompts)       # no turn, nothing else
        self.assertEqual(self.SETTINGS, self.written)
        return result

    def test_a_parsed_view(self):
        result = self._probe("parsed")
        self.assertEqual({"probe_file_shown": True,
                          "a_toolPermission_shown": True, "a_invalid_value_shown_verbatim": False,
                          "b_omitted_key_shown": True, "b_omitted_key_shows_default_false": True,
                          "c_real_rule_shown": True, "c_unknown_action_rule_shown": False},
                         result["answers"])
        self.assertTrue(result["verdict"].startswith("parsed view"))

    def test_a_raw_echo(self):
        result = self._probe("echo")
        self.assertTrue(result["answers"]["a_invalid_value_shown_verbatim"])
        self.assertFalse(result["answers"]["b_omitted_key_shown"])
        self.assertTrue(result["answers"]["c_unknown_action_rule_shown"])
        self.assertTrue(result["verdict"].startswith("raw echo"))

    def test_another_settings_layer_cannot_pass_as_parsed(self):
        # The seat's case: a /config that never read the probe's file, and failing exits.
        other = json.dumps({"toolPermission": "strict", "enableTerminalSandbox": True})
        for rc, said in ((1, "did not exit 0"), (0, "do not show the probe's own settings")):
            with self.subTest(rc=rc):
                result = self._probe("parsed", config_body=other, perm_body="{}", rc=rc)
                self.assertTrue(result["verdict"].startswith("unclear: "))
                self.assertIn(said, result["verdict"])
                self.assertFalse(result["answers"]["probe_file_shown"])

    def test_a_failing_permissions_exit_alone_is_unclear(self):
        # /config exits 0 and /permissions 1: the half of the gate the seat found unpinned.
        result = self._probe("parsed", perm_body=json.dumps(
            {"deny": ["command(*)", "command(panopticon-config-probe-marker)"]}), perm_rc=1)
        self.assertEqual("unclear: /config or /permissions did not exit 0", result["verdict"])

    def test_the_probe_file_needs_both_of_its_own_values(self):
        perms = json.dumps({"deny": ["command(*)", "command(panopticon-config-probe-marker)"]})
        for name, config, permissions in (
                ("access on, as build writes it", {"allowNonWorkspaceAccess": True,
                                                   "enableTerminalSandbox": False}, perms),
                ("no deny rule", {"allowNonWorkspaceAccess": False,
                                  "enableTerminalSandbox": False}, json.dumps({"deny": []})),
                # command(*) is in CAPTURE_SETTINGS and may be in a user's own settings:
                # without the probe's own marker rule, it proves nothing
                ("command(*) without the marker", {"allowNonWorkspaceAccess": False,
                                                   "enableTerminalSandbox": False},
                 json.dumps({"deny": ["command(*)"]}))):
            with self.subTest(name):
                result = self._probe("parsed", config_body=json.dumps(config),
                                     perm_body=permissions)
                self.assertFalse(result["answers"]["probe_file_shown"])
                self.assertTrue(result["verdict"].startswith("unclear"))

    def test_signals_that_say_neither_are_unclear(self):
        # (a) not verbatim, (b) not shown: neither a parsed view nor an echo.
        config = json.dumps({"allowNonWorkspaceAccess": False, "toolPermission": "request-review"})
        result = self._probe("parsed", config_body=config,
                             perm_body=json.dumps({"deny": ["command(*)", "command(panopticon-config-probe-marker)"]}))
        self.assertEqual("unclear: the two signals disagree", result["verdict"])

    def test_a_non_json_permissions_answer_alone_is_unclear(self):
        result = self._probe("parsed", perm_body="deny\tcommand(*)")
        self.assertEqual("unclear: an answer was not JSON", result["verdict"])

    def test_every_toolpermission_value_is_read_and_a_true_default_is_not_false(self):
        config = json.dumps({"allowNonWorkspaceAccess": False,
                             "user": {"toolPermission": "strict"},
                             "file": {"toolPermission": "panopticon-not-a-mode"},
                             "enableTerminalSandbox": True})
        answers = self._probe("parsed", config_body=config,
                              perm_body=json.dumps({"deny": ["command(*)", "command(panopticon-config-probe-marker)"]}))["answers"]
        self.assertTrue(answers["a_invalid_value_shown_verbatim"])
        self.assertTrue(answers["b_omitted_key_shown"])
        self.assertFalse(answers["b_omitted_key_shows_default_false"])

    def test_each_launch_has_the_probe_timeout(self):
        import scripts.probes.agy_capture as capture
        self._probe("parsed")
        self.assertEqual([capture.agy_probe.PROBE_TIMEOUT] * 2, self.timeouts)

    def test_a_failed_launch_still_removes_the_home(self):
        with self.assertRaises(subprocess.TimeoutExpired):
            self._probe("parsed", raise_on="/config")
        self.assertFalse(os.path.exists(self.home))

    def test_main_says_a_missing_sign_in_and_lets_anything_else_raise(self):
        import scripts.probes.agy_capture as capture
        err = io.StringIO()
        with mock.patch.object(capture, "config_probe",
                               side_effect=agy_home.AgyAuthUnreachable("no sign-in")), \
                contextlib.redirect_stderr(err):
            self.assertEqual(2, capture.main(["--config-probe"]))
        self.assertIn("no sign-in", err.getvalue())
        with mock.patch.object(capture, "config_probe", side_effect=RuntimeError("boom")):
            with self.assertRaises(RuntimeError):
                capture.main(["--config-probe"])

    def test_disagreeing_signals_are_unclear(self):
        self.assertTrue(self._probe("mixed")["verdict"].startswith("unclear: the two signals"))

    def test_an_answer_that_is_not_json_is_unclear(self):
        result = self._probe("not json")
        self.assertEqual("unclear: an answer was not JSON", result["verdict"])

    def test_it_prints_yes_or_no_and_no_value_agy_gave(self):
        import scripts.probes.agy_capture as capture
        text = capture.render_probe(self._probe("parsed"))
        self.assertIn("(a) /config shows the invalid toolPermission verbatim: no", text)
        self.assertIn("(b) /config shows enableTerminalSandbox, which was left out: yes", text)
        self.assertIn("verdict: parsed view", text)
        self.assertNotIn("request-review", text)

    def test_main_runs_the_probe_and_not_the_capture(self):
        import scripts.probes.agy_capture as capture
        out = io.StringIO()
        with mock.patch.object(capture, "config_probe",
                               return_value=self._probe("echo")) as probe, \
                mock.patch.object(capture, "capture") as full, \
                contextlib.redirect_stdout(out):
            self.assertEqual(0, capture.main(["--config-probe"]))
        probe.assert_called_once_with()
        full.assert_not_called()
        self.assertIn("verdict: raw echo", out.getvalue())


class TestTheCaptureHook(unittest.TestCase):
    def _run(self, stdin, argv):
        import scripts.probes.agy_capture_hook as hook
        out = io.StringIO()
        self.assertEqual(0, hook.main(argv, io.StringIO(stdin), out))
        return json.loads(out.getvalue())

    def test_it_logs_the_name_and_keys_only_and_denies(self):
        with tempfile.TemporaryDirectory() as d:
            log = os.path.join(d, "log.jsonl")
            answer = self._run(json.dumps({"toolCall": {"name": "run_workflow",
                                                        "args": {"Script": "/etc/passwd"}}}), [log])
            with open(log, encoding="utf-8") as fh:
                line = fh.read()
        self.assertEqual("deny", answer["decision"])
        self.assertEqual({"name": "run_workflow", "arg_keys": ["Script"]}, json.loads(line))
        self.assertNotIn("passwd", line)

    def test_anything_it_cannot_read_is_still_a_deny(self):
        with tempfile.TemporaryDirectory() as d:
            log = os.path.join(d, "log.jsonl")
            for stdin in ("not json", "[]", '{"toolCall": 7}', '{"toolCall": {"name": ""}}'):
                with self.subTest(stdin=stdin):
                    self.assertEqual("deny", self._run(stdin, [log])["decision"])
            self.assertFalse(os.path.exists(log))
            self.assertEqual("deny", self._run('{"toolCall": {"name": "x"}}',
                                               [os.path.join(d, "no", "such", "dir")])["decision"])

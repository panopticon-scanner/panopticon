import contextlib
import io
import json
import os
import tempfile
import unittest
from unittest import mock

import pytest

import scripts.read_guard_hook as read_guard_hook
import scripts.runners.base as base
import scripts.runners.claude as claude_runner
import scripts.runners.outage as outage
import scripts._version as version
import scripts.write_guard_hook as write_guard_hook

# #1616 item 8: this file IS the family's launch behaviour, so it is the one
# that opts out of conftest's `run_entry` refusal. Every launch below still
# goes through an injected `runner=<fake>` -- except the one test that exists
# to prove an un-injected Runner refuses.
pytestmark = pytest.mark.claude_runner

ENVELOPE = {"type": "result", "subtype": "success", "is_error": False,
            "result": "```json\n{\"domains\": []}\n```", "session_id": "sess-1",
            "num_turns": 3, "duration_ms": 1234, "total_cost_usd": 0.019,
            "usage": {"input_tokens": 10, "output_tokens": 5,
                      "cache_read_input_tokens": 100, "cache_creation_input_tokens": 0},
            "modelUsage": {"claude-haiku-4-5-20251001": {"inputTokens": 10}},
            "permission_denials": [{"tool_name": "Glob", "reason": "denied"}]}


def _entry(enforced, model="claude-sonnet-5"):
    return {"id": "review-app-SEC", "agent": "panopticon-domain-panel" if enforced else None,
            "enforced": enforced, "model": model, "prompt": "panopticon-entry: review-app-SEC\nReview.",
            "out_file": "/r/.panopticon/runs/t/findings-app-SEC.json"}


class TestTheUnenforcedLaunchHoldsTheTemplateAllowList(unittest.TestCase):
    """#2060: a deny-list cannot close a tool name it has not heard of that the
    operator allowed at user scope. MEASURED on 2.1.304: the unenforced argv
    exposed eleven such names; `--tools=<the templates' union>` left exactly the
    granted four, and the `--settings` guard still fired."""

    REAL_TOOLS_PREFLIGHT = True

    def tools_tokens(self, entry):
        cmd = claude_runner.Runner("claude").command(entry, "/s.json", max_turns=40)
        return cmd, [a for a in cmd if a.startswith("--tools")]

    def test_the_unenforced_argv_carries_the_derived_union_as_one_token(self):
        for entry in (_entry(False), _entry(False, model=None)):
            with self.subTest(model=entry.get("model")):
                cmd, tokens = self.tools_tokens(entry)
                self.assertEqual(tokens, ["--tools=Glob,Grep,Read,Write"])
                self.assertEqual(tokens, ["--tools=" + ",".join(sorted(
                    claude_runner.dispatch.allowed_tool_union()))])
                self.assertLess(cmd.index(tokens[0]), len(cmd) - 1)

    def test_a_template_grant_moves_the_token(self):
        real = claude_runner.dispatch.load_template

        def granting(role_file):
            meta, body = real(role_file)
            meta = dict(meta, tool_policy=dict(meta["tool_policy"],
                                               allowed=list(meta["tool_policy"]["allowed"] or []) + ["Edit"]))
            return meta, body

        with mock.patch.object(claude_runner.dispatch, "load_template", side_effect=granting):
            _cmd, tokens = self.tools_tokens(_entry(False))
        self.assertEqual(tokens, ["--tools=Edit,Glob,Grep,Read,Write"])

    def test_the_enforced_argv_carries_no_allow_list(self):
        self.assertEqual(self.tools_tokens(_entry(True))[1], [])

    def _prepare(self, help_text, returncode=0):
        seen = []

        def fake(argv, **kwargs):
            seen.append(list(argv))
            return mock.Mock(returncode=returncode, stdout=help_text, stderr="")

        with tempfile.TemporaryDirectory() as d:
            claude_runner.Runner("claude", runner=fake).prepare(d, review_root=d)
        return seen

    def test_prepare_refuses_a_cli_without_tools(self):
        with self.assertRaises(ValueError) as raised:
            self._prepare("  --disallowedTools <tools...>\n  --restricted\n")
        self.assertIn("refusing the run rather than launch it unconfined", str(raised.exception))

    def test_prepare_accepts_a_cli_with_tools_and_asks_help_once(self):
        seen = self._prepare("  --tools <tools...>   Specify the list of available tools\n")
        self.assertEqual(seen, [["claude", "--help"]])

    def test_an_unreadable_help_is_a_refusal_too(self):
        with self.assertRaises(ValueError):
            self._prepare("  --tools <tools...>\n", returncode=1)


class TestAnUnenforcedArgvWithoutItsToolControlsNeverLaunches(unittest.TestCase):
    """#2061: `--tools=` and `--disallowedTools=` remove tools, so neither shows
    in `permission_denials`; a lost or altered token is refused before launch."""

    def run_with(self, alter):
        launched = []
        runner = claude_runner.Runner("claude", runner=lambda *a, **k: launched.append(a) or mock.Mock(
            returncode=0, stdout=json.dumps(ENVELOPE), stderr=""))
        real = runner.command
        with tempfile.TemporaryDirectory() as d, \
                mock.patch.object(runner, "command", side_effect=lambda *a, **k: alter(real(*a, **k))):
            runner.prepare(d, review_root=d)
            result = runner.run_entry(_entry(False), {})
        return result, launched

    def assert_refused(self, alter):
        result, launched = self.run_with(alter)
        self.assertEqual(launched, [])
        self.assertIn("refused before launch", str(result.error))
        self.assertIs(False, result.launched)          # #3764: refused, never launched

    def test_dropping_the_allow_list_is_refused(self):
        self.assert_refused(lambda cmd: [a for a in cmd if not a.startswith("--tools=")])

    def test_dropping_the_deny_list_is_refused(self):
        self.assert_refused(lambda cmd: [a for a in cmd if not a.startswith("--disallowedTools=")])

    def test_an_altered_union_is_refused(self):
        self.assert_refused(lambda cmd: [a + ",Bash" if a.startswith("--tools=") else a for a in cmd])

    def test_a_doubled_token_is_refused(self):
        self.assert_refused(lambda cmd: cmd[:-1] + ["--tools=Bash"] + cmd[-1:])

    def test_the_intact_argv_launches(self):
        result, launched = self.run_with(lambda cmd: cmd)
        self.assertEqual(len(launched), 1)
        self.assertIsNone(claude_runner.unenforced_argv_problem(launched[0][0]))


class TestAnEnforcedLaunchIsGrantedExactlyItsOwnOutFile(unittest.TestCase):
    """#3218: `claude -p` auto-denies a Write nothing approved, so the enforced
    argv carries ONE grant -- `Edit(//<abs out_file>)`, measured as the rule a
    create needs -- naming that entry's out_file and nothing else. A path the
    CLI would read as a pattern is refused before launch, never launched
    ungranted and never escaped."""

    def run_with(self, entry, alter=lambda cmd: cmd):
        launched = []
        runner = claude_runner.Runner("claude", runner=lambda *a, **k: launched.append(a) or mock.Mock(
            returncode=0, stdout=json.dumps(ENVELOPE), stderr=""))
        real = runner.command
        with tempfile.TemporaryDirectory() as d, \
                mock.patch.object(runner, "command", side_effect=lambda *a, **k: alter(real(*a, **k))):
            runner.prepare(d, review_root=d)
            result = runner.run_entry(entry, {})
        return result, launched

    def grants(self, cmd):
        return [a for a in cmd if a.startswith("--allowedTools")]

    def test_the_grant_names_exactly_the_entry_s_own_out_file(self):
        entry = _entry(True)
        cmd = claude_runner.Runner("claude").command(entry, "/s.json", max_turns=4)
        self.assertEqual(self.grants(cmd),
                         ["--allowedTools=Edit(/%s)" % entry["out_file"]])
        rule = self.grants(cmd)[0][len("--allowedTools=Edit(/"):-1]
        self.assertEqual(rule, entry["out_file"])          # no directory, no peer
        self.assertFalse(set(rule) & set("*?[]{}"))         # no glob

    def test_a_relative_out_file_is_granted_as_its_absolute_path(self):
        entry = dict(_entry(True), out_file="rel/findings-app-SEC.json")
        cmd = claude_runner.Runner("claude").command(entry, "/s.json", max_turns=4)
        self.assertEqual(self.grants(cmd), ["--allowedTools=Edit(/%s)"
                                            % os.path.abspath("rel/findings-app-SEC.json")])

    def test_a_peer_entry_gets_its_own_grant_and_not_this_one(self):
        runner = claude_runner.Runner("claude")
        peer = dict(_entry(True), id="review-app-COD",
                    out_file="/r/.panopticon/runs/t/findings-app-COD.json")
        self.assertNotEqual(self.grants(runner.command(_entry(True), "/s.json", max_turns=4)),
                            self.grants(runner.command(peer, "/s.json", max_turns=4)))

    def test_the_unenforced_argv_carries_no_grant(self):
        cmd = claude_runner.Runner("claude").command(_entry(False), "/s.json", max_turns=4)
        self.assertEqual(self.grants(cmd), [])

    def test_a_pattern_character_in_the_path_is_refused_before_launch(self):
        for char in "*?[]{}\\":
            with self.subTest(char=char):
                entry = dict(_entry(True), out_file="/r/a%sb/findings-app-SEC.json" % char)
                result, launched = self.run_with(entry)
                self.assertEqual(launched, [])
                self.assertIn("refused before launch", str(result.error))
                self.assertIs(False, result.launched)
                self.assertIn(char, str(result.error))
                self.assertIn("a%sb" % char, str(result.error).replace("\\\\", "\\"))

    def test_an_enforced_entry_with_no_out_file_is_refused(self):
        entry = {k: v for k, v in _entry(True).items() if k != "out_file"}
        result, launched = self.run_with(entry)
        self.assertEqual(launched, [])
        self.assertIn("no out_file", str(result.error))

    def test_a_dropped_or_altered_grant_is_refused(self):
        for name, alter in (
                ("dropped", lambda cmd: [a for a in cmd if not a.startswith("--allowedTools")]),
                ("widened", lambda cmd: [a.replace("findings-app-SEC.json)", "*)")
                                         if a.startswith("--allowedTools") else a for a in cmd]),
                ("doubled", lambda cmd: cmd[:-1] + ["--allowedTools=Edit(//r/x)"] + cmd[-1:])):
            with self.subTest(alter=name):
                result, launched = self.run_with(_entry(True), alter)
                self.assertEqual(launched, [])
                self.assertIn("(#3218)", str(result.error))

    def test_the_intact_enforced_argv_launches(self):
        result, launched = self.run_with(_entry(True))
        self.assertEqual(len(launched), 1)
        self.assertIsNone(claude_runner.enforced_argv_problem(_entry(True), launched[0][0]))


class TestCommand(unittest.TestCase):
    def setUp(self):
        self.r = claude_runner.Runner("claude")

    def test_enforced_entry_passes_agent_and_never_model(self):
        cmd = self.r.command(_entry(True), "/run/host-settings.json", max_turns=40)
        self.assertEqual(cmd[:2], ["claude", "-p"])
        for flag in ("--settings", "/run/host-settings.json", "--output-format", "json",
                     "--no-session-persistence", "--max-turns", "40", "--agent", "panopticon-domain-panel"):
            self.assertIn(flag, cmd)
        self.assertNotIn("--model", cmd)
        self.assertNotIn(_entry(True)["prompt"], cmd)   # #3861: the prompt goes in on stdin

    def test_unenforced_entry_passes_model_and_no_agent(self):
        cmd = self.r.command(_entry(False), "/run/host-settings.json", max_turns=40)
        self.assertIn("--model", cmd); self.assertIn("claude-sonnet-5", cmd)
        self.assertNotIn("--agent", cmd)

    def test_unbound_model_passes_neither(self):
        cmd = self.r.command(_entry(False, model=None), "/run/host-settings.json", max_turns=40)
        self.assertNotIn("--model", cmd); self.assertNotIn("--agent", cmd)

    def test_the_envelope_flags_are_on_every_argv(self):
        # ENVELOPE_FLAGS is the runner's own spelling of what makes a launch
        # print the envelope, read by the usage probe; a flag listed there
        # that `command` does not put on the argv would have the probe
        # proving a launch shape nothing uses.
        for enforced in (True, False):
            cmd = self.r.command(_entry(enforced), "/s.json", max_turns=40)
            for flag in claude_runner.Runner.ENVELOPE_FLAGS:
                with self.subTest(enforced=enforced, flag=flag):
                    self.assertIn(flag, cmd)
        self.assertEqual(("-p", "--output-format"), claude_runner.Runner.ENVELOPE_FLAGS)

    def test_every_launch_drops_the_targets_project_and_local_discovery(self):
        # #1657 step 2: the child runs in the REVIEWED TREE, which is where
        # claude discovers `.claude/settings.json`, `.claude/settings.local
        # .json`, `.mcp.json`, `.claude/skills` and `.claude/commands`. A
        # hostile target plants any of those and they load as configuration.
        # `--setting-sources user` drops the project and local settings (and
        # the hooks they declare); `--strict-mcp-config` leaves a launch that
        # passes no `--mcp-config` with no MCP at all; `--disable-slash-
        # commands` is "Disable all skills" (`claude --help`), so it is what
        # closes a planted `.claude/skills/*/SKILL.md` as well as
        # `.claude/commands/**`, and it costs nothing because reviewers run
        # registered `--agent` shells. All three are `claude --help`-attested.
        for enforced in (True, False):
            with self.subTest(enforced=enforced):
                cmd = self.r.command(_entry(enforced), "/run/host-settings.json", max_turns=40)
                self.assertEqual(cmd[cmd.index("--setting-sources") + 1], "user")
                self.assertIn("--strict-mcp-config", cmd)
                self.assertIn("--disable-slash-commands", cmd)
                # `--settings` is a SEPARATE channel that still applies under
                # `--setting-sources user`, which is the only reason the guard
                # hooks in that file still arm.
                self.assertLess(cmd.index("--settings"), cmd.index("--setting-sources"))
                self.assertEqual(cmd[cmd.index("--settings") + 1], "/run/host-settings.json")

    def test_no_launch_ever_unarms_the_guard_hooks(self):
        # `--bare` and `--safe-mode` both DISABLE hooks. Passing either would
        # silently un-arm the read and write guards -- the confinement this
        # host's whole posture rests on -- while looking like hardening.
        for enforced in (True, False):
            cmd = self.r.command(_entry(enforced), "/s.json", max_turns=40)
            for flag in ("--bare", "--safe-mode"):
                with self.subTest(enforced=enforced, flag=flag):
                    self.assertNotIn(flag, cmd)

    def test_no_per_entry_budget_arm_exists(self):
        # M3 (final review): `--max-budget-usd` is a WHOLE-RUN knob the loop
        # enforces off its own ledger (spec 4.3). `command` carried a
        # per-entry budget parameter nothing ever set, so the flag it built
        # could never reach a real launch -- dead weight that reads like a
        # live per-entry cap.
        cmd = self.r.command(_entry(True), "/s.json", max_turns=40)
        self.assertNotIn("--max-budget-usd", cmd)
        self.assertFalse(hasattr(self.r, "per_entry_budget_usd"))

    def test_an_unenforced_launch_carries_the_tool_deny_list(self):
        # #1753 (AGT-4053314873): the `--model` launch binds no shell, so
        # nothing but the CLI's own permission model stands between the
        # reviewer and a tool -- and `--setting-sources user` KEEPS the
        # operator's user-scope `permissions.allow`, where a `Bash(*)`
        # convenience rule is common. Deny rules beat allow rules, so the
        # deny-list on the argv is what closes it.
        cmd = self.r.command(_entry(False), "/run/host-settings.json", max_turns=40)
        flags = [a for a in cmd if a.startswith("--disallowedTools")]
        self.assertEqual(flags, [claude_runner.DENY_FLAG % ",".join(
            claude_runner.UNENFORCED_DENIED_TOOLS)])
        self.assertTrue(claude_runner.UNENFORCED_DENIED_TOOLS)
        self.assertNotIn(_entry(False)["prompt"], cmd)    # #3861: the prompt goes in on stdin

    def test_the_deny_list_is_one_argv_token_because_the_flag_is_variadic(self):
        # MEASURED on claude 2.1.276, and the whole reason for the `=` form:
        # `--disallowedTools` is VARIADIC, so the space form eats every
        # following non-flag token -- including the prompt, which is the last
        # argv here. `claude -p --output-format json --max-turns 2
        # --disallowedTools Bash "<prompt>"` exits 1 with no envelope and
        # "Error: Input must be provided either through stdin or as a prompt
        # argument when using --print"; so does the comma form as a SECOND
        # token. `--disallowedTools=Bash,Glob "<prompt>"` runs, and the
        # reviewer answers "I have Read available; Bash and Glob are not in my
        # current tool set." One token cannot swallow anything, wherever it
        # sits. This is the `--json-schema` shape lesson (#1731) again: the
        # `--help` probe reads a flag's NAME and cannot see its arity.
        cmd = self.r.command(_entry(False), "/s.json", max_turns=40)
        self.assertNotIn("--disallowedTools", cmd)          # never the bare, variadic form
        self.assertEqual(claude_runner.DENY_FLAG, "--disallowedTools=%s")
        for name in claude_runner.UNENFORCED_DENIED_TOOLS:
            with self.subTest(tool=name):
                self.assertNotIn(name, cmd)                 # not a token of its own, either

    def test_a_launch_that_binds_neither_agent_nor_model_still_carries_it(self):
        # The model-less fall-through is an unenforced launch too: no `--agent`
        # means no host-enforced `tools:` grant, whether or not a model was
        # bound. The deny-list covers every argv without `--agent`.
        cmd = self.r.command(_entry(False, model=None), "/s.json", max_turns=40)
        self.assertNotIn("--agent", cmd)
        self.assertTrue([a for a in cmd if a.startswith("--disallowedTools")])

    def test_an_enforced_launch_argv_gains_only_its_own_write_grant(self):
        # The enforced argv is MEASURED behaviour (the 2026-09-18 note in
        # `command`'s docstring) and its shell's `tools:` frontmatter is the
        # control, so no deny-list. #3218 adds exactly one token: the Write
        # PERMISSION for the entry's own out_file, without which `claude -p`
        # denied it on a box whose user settings approve none. Pinned whole.
        cmd = self.r.command(_entry(True), "/run/host-settings.json", max_turns=40)
        self.assertEqual([a for a in cmd if a.startswith("--disallowedTools")], [])
        self.assertEqual(cmd, ["claude", "-p", "--settings", "/run/host-settings.json",
                               "--setting-sources", "user", "--strict-mcp-config",
                               "--disable-slash-commands", "--output-format", "json",
                               "--no-session-persistence", "--max-turns", "40",
                               "--agent", "panopticon-domain-panel",
                               "--allowedTools=Edit(//r/.panopticon/runs/t/findings-app-SEC.json)"])

    def test_the_deny_list_never_takes_the_reviewers_own_tools(self):
        # A guard against a well-meant edit: `Read`/`Grep`/`Glob` ARE the
        # review, and the write-capable roles self-write their `out_file` with
        # `Write` under the write-guard hook. Denying any of those four here
        # would make every unenforced entry fail while reading like hardening.
        denied = claude_runner.UNENFORCED_DENIED_TOOLS
        self.assertIsInstance(denied, tuple)
        for needed in ("Read", "Grep", "Glob", "Write"):
            with self.subTest(tool=needed):
                self.assertNotIn(needed, denied)
        for closed in ("Bash", "Agent"):
            with self.subTest(tool=closed):
                self.assertIn(closed, denied)
        self.assertEqual(len(denied), len(set(denied)))


class TestEnvelope(unittest.TestCase):
    def test_nonobject_json_envelope_fails_without_fabricated_fields(self):
        runner = claude_runner.Runner("claude")
        for value in ([], "text", 403, None):
            with self.subTest(value=value):
                result = runner.parse_envelope("e1", json.dumps(value), 0)
                self.assertFalse(result.ok)
                self.assertIn("not an object", result.error)
                self.assertEqual(result.usage, {})
                self.assertEqual(result.denials, [])
                self.assertEqual(result.text, "")
                self.assertIsNone(result.host_error)

    def test_wrong_field_types_do_not_fabricate_usage_denials_or_text(self):
        runner = claude_runner.Runner("claude")
        for field, invalid, expected in (
            ("usage", ["tokens"], ({}, ENVELOPE["permission_denials"], ENVELOPE["result"])),
            ("permission_denials", {"tool_name": "Glob"},
             (ENVELOPE["usage"], [], ENVELOPE["result"])),
            ("result", {"findings": []}, (ENVELOPE["usage"], ENVELOPE["permission_denials"], "")),
        ):
            with self.subTest(field=field):
                envelope = dict(ENVELOPE, **{field: invalid})
                result = runner.parse_envelope("e1", json.dumps(envelope), 0)
                self.assertTrue(result.ok)
                self.assertEqual((result.usage, result.denials, result.text), expected)
        error_envelope = dict(ENVELOPE, is_error=True, result="", error="API Error: 403 Forbidden")
        result = runner.parse_envelope("e1", json.dumps(error_envelope), 0)
        self.assertFalse(result.ok)
        self.assertEqual(result.host_error, "API Error: 403 Forbidden")
        self.assertEqual(result.failure_class, outage.HOST_FAILURE)

    def test_a_success_envelope_becomes_an_ok_result(self):
        res = claude_runner.Runner("claude").parse_envelope("e1", json.dumps(ENVELOPE), 0)
        self.assertTrue(res.ok)
        self.assertEqual(res.text, ENVELOPE["result"])
        self.assertEqual(res.usage["input_tokens"], 10)
        self.assertEqual(res.cost_usd, 0.019)
        self.assertEqual(res.model, "claude-haiku-4-5-20251001")
        self.assertEqual(res.session_id, "sess-1")
        self.assertEqual(res.denials, ENVELOPE["permission_denials"])
        self.assertIsNone(res.error)

    def test_primary_model_uses_output_then_cost_then_name_in_either_order(self):
        runner = claude_runner.Runner("claude")
        cases = [
            ({"helper": {"outputTokens": 1, "costUSD": 10},
              "main": {"outputTokens": 1000, "costUSD": 1}}, "main"),
            ({"helper": {"costUSD": 0.01}, "main": {"costUSD": 0.1}}, "main"),
            ({"zeta": {"outputTokens": 4, "costUSD": 0.1},
              "alpha": {"outputTokens": 4, "costUSD": 0.1}}, "alpha"),
        ]
        for models, expected in cases:
            for ordered in (models, dict(reversed(list(models.items())))):
                with self.subTest(models=ordered):
                    result = runner.parse_envelope(
                        "e1", json.dumps(dict(ENVELOPE, modelUsage=ordered)), 0)
                    self.assertEqual(expected, result.model)
                    self.assertEqual(ordered, result.models)

    def test_malformed_model_usage_is_safe_and_kept_as_evidence(self):
        runner = claude_runner.Runner("claude")
        for raw, expected in [
            (None, (None, {})), ({}, (None, {})),
            ({"broken": None, "valid": {"outputTokens": 3}},
             ("valid", {"broken": None, "valid": {"outputTokens": 3}})),
            ({"broken": {"outputTokens": "many", "costUSD": -4},
              "valid": {"outputTokens": 0, "costUSD": 0.1}},
             ("valid", {"broken": {"outputTokens": "many", "costUSD": -4},
                        "valid": {"outputTokens": 0, "costUSD": 0.1}})),
        ]:
            with self.subTest(raw=raw):
                result = runner.parse_envelope(
                    "e1", json.dumps(dict(ENVELOPE, modelUsage=raw)), 0)
                self.assertEqual(expected, (result.model, result.models))

        nonfinite = {"broken": {"outputTokens": float("nan"),
                                 "costUSD": float("inf")},
                     "valid": {"outputTokens": 2, "costUSD": 0.1}}
        result = runner.parse_envelope(
            "e1", json.dumps(dict(ENVELOPE, modelUsage=nonfinite)), 0)
        self.assertEqual("valid", result.model)
        self.assertEqual(set(nonfinite), set(result.models))

    def test_error_envelope_still_carries_all_model_usage(self):
        models = {"helper": {"outputTokens": 1}, "main": {"outputTokens": 8}}
        result = claude_runner.Runner("claude").parse_envelope(
            "e1", json.dumps(dict(ENVELOPE, is_error=True, modelUsage=models)), 1)
        self.assertFalse(result.ok)
        self.assertEqual("main", result.model)
        self.assertEqual(models, result.models)

    def test_the_host_surface_is_the_envelopes_own_error_not_the_agents_text(self):
        # #1623 C1: `error` carries 200 characters of the AGENT's reply, so a
        # cell whose finding is about a 403 handler must not read as a 403.
        r = claude_runner.Runner("claude")
        finding = dict(ENVELOPE, is_error=True,
                       result='{"findings": [{"title": "/admin returns 403 Forbidden"}]}')
        res = r.parse_envelope("e1", json.dumps(finding), 0)
        self.assertIsNone(res.host_error)
        self.assertEqual(outage.ENTRY_FAILURE, res.failure_class)
        # ...while the CLI's OWN rendering of a provider refusal does.
        refused = dict(ENVELOPE, is_error=True, result="API Error: 403 Forbidden")
        res = r.parse_envelope("e1", json.dumps(refused), 0)
        self.assertEqual("API Error: 403 Forbidden", res.host_error)
        self.assertEqual(outage.HOST_FAILURE, res.failure_class)
        # ...and so does an envelope that carries a provider error object.
        envelope = dict(ENVELOPE, is_error=True, result="",
                        error={"type": "rate_limit_error", "message": "slow down"})
        self.assertEqual(outage.HOST_FAILURE,
                         r.parse_envelope("e1", json.dumps(envelope), 0).failure_class)

    def test_the_subscription_limit_line_is_host_class_with_no_error_object(self):
        # #1729, tool-confirmed on run 14: the envelope carries NO `error`
        # object at all -- only the CLI's own `result` string -- so
        # `host_error` must come from `outage.cli_error(text)` alone.
        r = claude_runner.Runner("claude")
        line = "You've hit your session limit · resets 10:10am (America/Chicago)"
        envelope = {"type": "result", "subtype": "success", "is_error": True,
                    "result": line, "session_id": "x", "total_cost_usd": 0, "usage": {}}
        res = r.parse_envelope("e1", json.dumps(envelope), 1)
        self.assertFalse(res.ok)
        self.assertEqual(line, res.host_error)
        self.assertEqual(outage.HOST_FAILURE, res.failure_class)
        # ...and the same envelope reported through a clean exit is still
        # host-class: `is_error` is the CLI's own verdict on the turn,
        # independent of the process's exit code.
        res0 = r.parse_envelope("e1", json.dumps(dict(envelope)), 0)
        self.assertFalse(res0.ok)
        self.assertEqual(line, res0.host_error)
        self.assertEqual(outage.HOST_FAILURE, res0.failure_class)

    def test_an_agents_own_opening_words_are_never_the_host(self):
        # N1: `result` is the AGENT's reply, and the gate used to accept
        # anything that merely STARTED with one of its prefixes -- so a review
        # cell whose finding opens "Authentication error handling is missing"
        # read as an auth outage, stopped the run, and took the per-entry cap
        # off itself on the way (for a verify entry that cap is the ONLY bound).
        r = claude_runner.Runner("claude")
        import tests.runners.test_outage as outage_tests
        for text in outage_tests.N1_AGENT_OPENERS:
            with self.subTest(text=text):
                for envelope in (dict(ENVELOPE, is_error=True, result=text),
                                 dict(ENVELOPE, result=text)):
                    res = r.parse_envelope("e1", json.dumps(envelope), 1)
                    self.assertIsNone(res.host_error)
                    self.assertEqual(outage.ENTRY_FAILURE, res.failure_class)
        for text in outage_tests.N1_CLI_ERRORS:
            with self.subTest(text=text):
                res = r.parse_envelope("e1", json.dumps(
                    dict(ENVELOPE, is_error=True, result=text)), 0)
                self.assertEqual(outage.HOST_FAILURE, res.failure_class)

    def test_is_error_and_nonzero_exit_and_non_json_are_failures(self):
        r = claude_runner.Runner("claude")
        bad = dict(ENVELOPE, is_error=True, result="quota exhausted")
        self.assertFalse(r.parse_envelope("e1", json.dumps(bad), 0).ok)
        self.assertIn("quota", r.parse_envelope("e1", json.dumps(bad), 0).error)
        self.assertFalse(r.parse_envelope("e1", json.dumps(ENVELOPE), 2).ok)
        res = r.parse_envelope("e1", "not json at all", 0)
        self.assertFalse(res.ok); self.assertIn("JSON", res.error)


class TestRunEntry(unittest.TestCase):
    def test_run_entry_inherits_the_process_environment_and_overlays_the_bindings(self):
        # C1 (final review): `env_for` is a three-key OVERLAY, not a whole
        # environment. A runner that only FILTERED it launched `claude` with
        # no PATH and no HOME -- FileNotFoundError on every entry, for the
        # whole run. The previous version of this test hand-supplied HOME in
        # `env` and then asserted HOME came back, so it asserted a mock
        # against itself and stayed green with the filter-only line. This one
        # clears os.environ to a known fixture and requires the inherited
        # keys -- which are NOT in `env` -- to reach the child.
        seen = {}
        def fake_run(cmd, **kw):
            seen["cmd"], seen["kw"] = cmd, kw
            class P: returncode = 0; stdout = json.dumps(ENVELOPE); stderr = ""
            return P()
        env = {base.ENV_ENTRY_ID: "review-app-SEC",
               base.ENV_WRITE_ALLOWLIST: "/w.json", base.ENV_READ_SCOPE: "/s.json"}
        with tempfile.TemporaryDirectory() as d, \
             mock.patch.dict(os.environ, {"PATH": "/p", "HOME": "/h", "CLAUDECODE": "1"},
                             clear=True):
            r = claude_runner.Runner("claude", runner=fake_run)
            r.prepare(d, review_root=d)
            r.max_turns = 12
            res = r.run_entry(_entry(True), env)
        self.assertTrue(res.ok)
        self.assertEqual(seen["kw"]["cwd"], d)
        child_env = seen["kw"]["env"]
        self.assertEqual(child_env["PATH"], "/p")        # inherited, never in `env`
        self.assertEqual(child_env["HOME"], "/h")        # inherited, never in `env`
        self.assertNotIn("CLAUDECODE", child_env)        # a nested `claude -p` refuses to start
        self.assertEqual(child_env[base.ENV_ENTRY_ID], "review-app-SEC")
        self.assertEqual(child_env[base.ENV_WRITE_ALLOWLIST], "/w.json")
        self.assertEqual(child_env[base.ENV_READ_SCOPE], "/s.json")
        self.assertIn("--max-turns", seen["cmd"]); self.assertIn("12", seen["cmd"])
        self.assertEqual(seen["kw"]["timeout"], r.entry_timeout)

    def test_run_entry_prepares_its_environment_through_launch_env(self):
        # #1626 I2: ONE env preparation. `run_entry` built the child
        # environment inline, so `probes.common._cli_advertises` -- which
        # launches the SAME binary to read its `--help` -- could not reuse it
        # and passed no env at all. The CLAUDECODE pop now lives in
        # `launch_env`, `run_entry` calls it, and the usage probe calls it, so
        # the interrogation and the launch cannot diverge.
        def fake_run(cmd, **kw):
            class P: returncode = 0; stdout = json.dumps(ENVELOPE); stderr = ""
            return P()
        with tempfile.TemporaryDirectory() as d:
            r = claude_runner.Runner("claude", runner=fake_run)
            r.prepare(d, review_root=d)
            with mock.patch.object(r, "launch_env", wraps=r.launch_env) as prepared:
                r.run_entry(_entry(True), {base.ENV_ENTRY_ID: "review-app-SEC"})
        self.assertEqual(1, prepared.call_count)

    def test_launch_env_drops_the_nested_session_marker_with_no_entry_at_all(self):
        # The probe calls it with no overlay and no entry: there is no entry
        # to launch, only a `--help` to read. The pop still has to happen.
        with mock.patch.dict(os.environ, {"PATH": "/p", "CLAUDECODE": "1"}, clear=True):
            env = claude_runner.Runner("claude", runner=lambda *a, **k: None).launch_env()
        self.assertEqual({"PATH": "/p"}, env)

    def test_a_timeout_or_launch_failure_is_a_failed_result(self):
        import subprocess
        def boom(cmd, **kw):
            raise subprocess.TimeoutExpired(cmd, kw.get("timeout"))
        with tempfile.TemporaryDirectory() as d:
            r = claude_runner.Runner("claude", runner=boom); r.prepare(d, review_root=d)
            res = r.run_entry(_entry(True), {})
        self.assertFalse(res.ok); self.assertIn("timed out", res.error)
        self.assertIs(True, res.launched)              # #3764: a launch that raised may have started a child
        def missing(cmd, **kw):
            raise FileNotFoundError("claude")
        with tempfile.TemporaryDirectory() as d:
            r = claude_runner.Runner("claude", runner=missing); r.prepare(d, review_root=d)
            res = r.run_entry(_entry(True), {})
        self.assertFalse(res.ok); self.assertIn("claude", res.error)
        self.assertIn("could not launch", res.error)
        self.assertIs(True, res.launched)

    def test_any_other_launch_exception_is_a_failed_result(self):
        def bad_args(cmd, **kw):
            raise ValueError("bad args")
        with tempfile.TemporaryDirectory() as d:
            r = claude_runner.Runner("claude", runner=bad_args); r.prepare(d, review_root=d)
            res = r.run_entry(_entry(True), {})
        self.assertFalse(res.ok)
        self.assertIn("ValueError", res.error)
        self.assertIs(True, res.launched)


class TestTheEntrysEffortIsSetWhereNothingOverridesIt(unittest.TestCase):
    """#3893: Claude Code runs an agent at the effort its operator last saved, unless the
    launch names one. Every entry names its role's, and the launch sets it as
    CLAUDE_CODE_EFFORT_LEVEL, which Claude Code puts above an agent's `effort:`, `--effort`
    and the saved settings. The operator's own value is replaced, and the run says so."""

    ENV = "CLAUDE_CODE_EFFORT_LEVEL"

    def launch(self, entries, operator=None, effort_flag=False):
        """Run `entries` through one prepared runner; the child environments, the argvs,
        the results and what was printed on stderr."""
        seen = []

        def fake_run(cmd, **kw):
            seen.append((list(cmd), dict(kw["env"])))
            return mock.Mock(returncode=0, stdout=json.dumps(ENVELOPE), stderr="")

        process = {"PATH": "/p", "HOME": "/h", **({self.ENV: operator} if operator else {})}
        err = io.StringIO()
        with tempfile.TemporaryDirectory() as d, mock.patch.dict(os.environ, process, clear=True), \
                contextlib.redirect_stderr(err):
            runner = claude_runner.Runner("claude", runner=fake_run)
            runner.prepare(d, review_root=d)
            runner.effort_flag = effort_flag
            results = [runner.run_entry(entry, {base.ENV_ENTRY_ID: entry["id"]})
                       for entry in entries]
        return seen, results, err.getvalue()

    def test_every_launch_shape_carries_the_entrys_effort_in_the_childs_environment(self):
        for entry in (dict(_entry(True), effort="medium"), dict(_entry(False), effort="xhigh"),
                      dict(_entry(False, model=None), effort="low")):
            with self.subTest(enforced=entry["enforced"], model=entry["model"]):
                seen, (result,), printed = self.launch([entry])
                ((_cmd, child_env),) = seen
                self.assertTrue(result.ok)
                self.assertEqual(entry["effort"], child_env[self.ENV])
                self.assertEqual("", printed)

    def test_the_operators_own_level_is_replaced_and_said_once(self):
        entries = [dict(_entry(True), effort="medium"), dict(_entry(False), effort="medium")]
        seen, results, printed = self.launch(entries, operator="xhigh")
        self.assertEqual(["medium", "medium"], [env[self.ENV] for _cmd, env in seen])
        self.assertTrue(all(result.ok for result in results))
        self.assertEqual(1, printed.count("driver loop: %s is set in this environment (xhigh). "
                                          "It is not used: each reviewer runs at its role's "
                                          "effort (this one at medium)." % self.ENV), printed)
        self.assertIn("PANOPTICON_MODEL_<ROLE>", printed)
        self.assertEqual(1, len(printed.splitlines()))

    def test_an_operator_level_that_agrees_is_not_news(self):
        seen, _results, printed = self.launch([dict(_entry(True), effort="high")],
                                              operator="high")
        self.assertEqual("high", seen[0][1][self.ENV])
        self.assertEqual("", printed)

    def test_an_operator_value_that_is_no_level_is_described_and_never_echoed(self):
        for operator, said in (("secret-sentinel", "a value Claude Code does not document"),
                               ("auto", "auto"), ("unset", "unset"), (" max ", "max")):
            with self.subTest(operator=operator):
                seen, _results, printed = self.launch([dict(_entry(True), effort="medium")],
                                                      operator=operator)
                self.assertEqual("medium", seen[0][1][self.ENV])
                self.assertIn("(%s)" % said, printed)
                self.assertNotIn("secret-sentinel", printed)

    def test_an_entry_from_before_the_change_launches_as_it_did(self):
        """No effort on the entry: nothing is set, and nothing the operator set is removed."""
        seen, (result,), printed = self.launch([_entry(True)], operator="xhigh")
        self.assertTrue(result.ok)
        self.assertEqual("xhigh", seen[0][1][self.ENV])
        self.assertNotIn("--effort", seen[0][0])
        self.assertEqual("", printed)
        seen, _results, _printed = self.launch([_entry(True)])
        self.assertNotIn(self.ENV, seen[0][1])

    def test_an_effort_that_is_no_level_is_refused_before_launch_and_not_echoed(self):
        for bad in ("ultracode", "auto", "Medium", "", "medium --dangerously-skip-permissions",
                    "secret-sentinel", 3, ["medium"], True):
            with self.subTest(bad=bad):
                seen, (result,), _printed = self.launch([dict(_entry(True), effort=bad)],
                                                        effort_flag=True)
                self.assertEqual([], seen)
                self.assertFalse(result.ok)
                self.assertIn("refused before launch: the entry's effort is not one of "
                              "low, medium, high, xhigh, max (#3893)", result.error)
                self.assertNotIn("secret-sentinel", result.error)

    def test_the_flag_rides_on_the_argv_only_where_the_cli_advertises_it(self):
        for entry in (dict(_entry(True), effort="medium"), dict(_entry(False), effort="max")):
            with self.subTest(enforced=entry["enforced"]):
                seen, _results, _printed = self.launch([entry], effort_flag=True)
                ((cmd, child_env),) = seen
                self.assertEqual(1, cmd.count("--effort"))
                self.assertEqual(entry["effort"], cmd[cmd.index("--effort") + 1])
                self.assertEqual(entry["effort"], child_env[self.ENV])
                # The checks an argv must pass before it launches still pass.
                self.assertIsNone(claude_runner.enforced_argv_problem(entry, cmd))
                if not entry["enforced"]:
                    self.assertIsNone(claude_runner.unenforced_argv_problem(cmd))
                seen, _results, _printed = self.launch([entry], effort_flag=False)
                self.assertNotIn("--effort", seen[0][0])
                self.assertEqual(entry["effort"], seen[0][1][self.ENV])

    def test_the_levels_are_the_resolvers(self):
        import scripts.model_resolver as model_resolver
        for level in model_resolver.CLAUDE_EFFORTS:
            self.assertEqual((level, None), claude_runner.entry_effort({"effort": level}))
        self.assertEqual((None, None), claude_runner.entry_effort({"id": "e"}))
        self.assertEqual((None, None), claude_runner.entry_effort(None))


class TestTheLevelIsAlsoInTheSettingsTheLaunchNames(unittest.TestCase):
    """#3896 review: an `env` entry in the operator's user settings replaces the variable
    the child inherits, and `--setting-sources user` loads those settings. So each launch
    names a copy of the armed settings file that also sets the level in `env`: what
    `--settings` passes outranks user settings. One copy per level, because a verify batch
    mixes levels; the guards go on arming the file they always did."""

    ENV = "CLAUDE_CODE_EFFORT_LEVEL"

    def armed(self, d):
        import scripts.orchestrate as orchestrate
        run_dir = os.path.join(d, ".panopticon", "runs", "t")
        os.makedirs(run_dir)
        seen = []

        def fake_run(cmd, **kw):
            seen.append(list(cmd))
            return mock.Mock(returncode=0, stdout=json.dumps(ENVELOPE), stderr="")

        runner = claude_runner.Runner("claude", runner=fake_run)
        runner.prepare(run_dir, review_root=d)
        entry = dict(_entry(True), out_file=os.path.join(run_dir, "findings-app-SEC.json"),
                     scope={"files": [], "dirs": [os.path.abspath(d)]})
        orchestrate.Guards("headless", run_dir=run_dir).arm([entry])
        return runner, run_dir, entry, seen

    @staticmethod
    def named(cmd):
        return cmd[cmd.index("--settings") + 1]

    @staticmethod
    def load(path):
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)

    def test_the_launch_names_a_copy_of_the_armed_file_that_also_sets_the_level(self):
        with tempfile.TemporaryDirectory() as d:
            runner, run_dir, entry, seen = self.armed(d)
            armed = self.load(runner.settings_path)
            result = runner.run_entry(dict(entry, effort="medium"), {})
            self.assertTrue(result.ok, result.error)
            (cmd,) = seen
            copy = os.path.join(run_dir, base.EFFORT_SETTINGS_DIR, "medium.json")
            self.assertEqual(copy, self.named(cmd))
            self.assertEqual(1, cmd.count("--settings"))
            self.assertEqual(dict(armed, env={self.ENV: "medium"}), self.load(copy))
            # The same two hooks the guards armed, entry for entry...
            self.assertEqual(2, len(armed["hooks"]["PreToolUse"]))
            self.assertIn(write_guard_hook._hook_entry(runner.allowlist_path),
                          self.load(copy)["hooks"]["PreToolUse"])
            self.assertIn(read_guard_hook._hook_entry(runner.scope_path),
                          self.load(copy)["hooks"]["PreToolUse"])
            # ...and the armed file is as the guards left it: they never see the copy.
            self.assertEqual(armed, self.load(runner.settings_path))
            self.assertEqual(["hooks"], sorted(self.load(runner.settings_path)))

    def test_a_batch_that_mixes_levels_gets_one_file_for_each(self):
        with tempfile.TemporaryDirectory() as d:
            runner, run_dir, entry, seen = self.armed(d)
            for level in ("medium", "xhigh", "medium"):
                runner.run_entry(dict(entry, effort=level), {})
            names = [os.path.relpath(self.named(cmd), run_dir) for cmd in seen]
            self.assertEqual([os.path.join(base.EFFORT_SETTINGS_DIR, level + ".json")
                              for level in ("medium", "xhigh", "medium")], names)
            for level in ("medium", "xhigh"):
                copy = self.load(os.path.join(run_dir, base.EFFORT_SETTINGS_DIR, level + ".json"))
                self.assertEqual({self.ENV: level}, copy["env"])
                self.assertEqual(self.load(runner.settings_path)["hooks"], copy["hooks"])
            self.assertEqual(["medium.json", "xhigh.json"],
                             sorted(os.listdir(os.path.join(run_dir, base.EFFORT_SETTINGS_DIR))))

    def test_the_copy_is_written_once_and_follows_the_armed_file_when_that_changes(self):
        with tempfile.TemporaryDirectory() as d:
            runner, run_dir, entry, seen = self.armed(d)
            real = claude_runner.guard_rules.atomic_write_json
            with mock.patch.object(claude_runner.guard_rules, "atomic_write_json",
                                   side_effect=real) as written:
                for _ in range(3):
                    runner.run_entry(dict(entry, effort="medium"), {})
                self.assertEqual(1, written.call_count)
                # A later arm writes the armed file again; the next launch's copy has it.
                armed = self.load(runner.settings_path)
                armed["hooks"]["PreToolUse"].append({"matcher": "Bash", "hooks": []})
                with open(runner.settings_path, "w", encoding="utf-8") as fh:
                    json.dump(armed, fh)
                runner.run_entry(dict(entry, effort="medium"), {})
                self.assertEqual(2, written.call_count)
            copy = self.load(os.path.join(run_dir, base.EFFORT_SETTINGS_DIR, "medium.json"))
            self.assertEqual(armed["hooks"], copy["hooks"])

    def test_an_env_the_armed_file_already_has_is_kept_and_the_level_is_ours(self):
        with tempfile.TemporaryDirectory() as d:
            runner, run_dir, entry, _seen = self.armed(d)
            armed = dict(self.load(runner.settings_path), env={"OTHER": "1", self.ENV: "max"})
            with open(runner.settings_path, "w", encoding="utf-8") as fh:
                json.dump(armed, fh)
            runner.run_entry(dict(entry, effort="low"), {})
            copy = self.load(os.path.join(run_dir, base.EFFORT_SETTINGS_DIR, "low.json"))
            self.assertEqual({"OTHER": "1", self.ENV: "low"}, copy["env"])

    def test_with_nothing_to_copy_the_launch_names_the_file_it_always_did(self):
        """Never a file holding the `env` entry alone: that would launch a reviewer with
        no guard where the armed path would not have launched one."""
        for body in (None, "not json", "[1, 2]", '"hooks"'):
            with self.subTest(body=body), tempfile.TemporaryDirectory() as d:
                runner, run_dir, entry, seen = self.armed(d)
                if body is None:
                    os.unlink(runner.settings_path)
                else:
                    with open(runner.settings_path, "w", encoding="utf-8") as fh:
                        fh.write(body)
                result = runner.run_entry(dict(entry, effort="medium"), {})
                self.assertTrue(result.ok, result.error)
                self.assertEqual(runner.settings_path, self.named(seen[0]))
                self.assertFalse(os.path.exists(os.path.join(run_dir, base.EFFORT_SETTINGS_DIR)))

    def test_an_entry_with_no_effort_names_the_armed_file(self):
        with tempfile.TemporaryDirectory() as d:
            runner, run_dir, entry, seen = self.armed(d)
            runner.run_entry(entry, {})
            self.assertEqual(runner.settings_path, self.named(seen[0]))
            self.assertFalse(os.path.exists(os.path.join(run_dir, base.EFFORT_SETTINGS_DIR)))

    def test_a_copy_that_cannot_be_written_is_refused_before_launch(self):
        with tempfile.TemporaryDirectory() as d:
            runner, _run_dir, entry, seen = self.armed(d)
            with mock.patch.object(claude_runner.guard_rules, "atomic_write_json",
                                   side_effect=OSError("No space left on device")):
                result = runner.run_entry(dict(entry, effort="medium"), {})
            self.assertEqual([], seen)
            self.assertFalse(result.ok)
            self.assertIn("refused before launch: the settings file that sets this entry's "
                          "effort could not be written (OSError: No space left on device) "
                          "(#3893)", result.error)

    def test_a_planted_link_where_the_copies_go_is_refused_and_not_written_through(self):
        with tempfile.TemporaryDirectory() as d, tempfile.TemporaryDirectory() as elsewhere:
            runner, run_dir, entry, seen = self.armed(d)
            os.symlink(elsewhere, os.path.join(run_dir, base.EFFORT_SETTINGS_DIR))
            result = runner.run_entry(dict(entry, effort="medium"), {})
            self.assertEqual([], seen)
            self.assertFalse(result.ok)
            self.assertIn("is a symbolic link", result.error)
            self.assertEqual([], os.listdir(elsewhere))

    def test_entries_launched_at_once_share_one_whole_file(self):
        import concurrent.futures
        with tempfile.TemporaryDirectory() as d:
            runner, run_dir, entry, seen = self.armed(d)
            real = claude_runner.guard_rules.atomic_write_json
            with mock.patch.object(claude_runner.guard_rules, "atomic_write_json",
                                   side_effect=real) as written, \
                    concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
                results = list(pool.map(
                    lambda index: runner.run_entry(dict(entry, effort="medium"), {}), range(24)))
            self.assertTrue(all(result.ok for result in results))
            self.assertEqual(1, written.call_count)
            self.assertEqual({os.path.join(run_dir, base.EFFORT_SETTINGS_DIR, "medium.json")},
                             {self.named(cmd) for cmd in seen})
            self.assertEqual({self.ENV: "medium"}, self.load(self.named(seen[0]))["env"])

    def test_the_copies_are_guard_state(self):
        """A write grant on one would take the hooks off the next launch, so a carried
        grant under that directory is dropped like one on the armed file."""
        self.assertIn(base.EFFORT_SETTINGS_DIR, base.GUARD_STATE)
        self.assertIn(base.SETTINGS_FILE, base.GUARD_STATE)


class TestPrepareReadsWhetherTheCliTakesTheEffortFlag(unittest.TestCase):
    """#3893: off the one `--help` read `prepare` already makes. A CLI without the flag
    is not refused: the environment variable decides."""

    REAL_TOOLS_PREFLIGHT = True

    def prepared(self, help_text):
        seen = []

        def fake(argv, **kwargs):
            seen.append(list(argv))
            return mock.Mock(returncode=0, stdout=help_text, stderr="")

        with tempfile.TemporaryDirectory() as d:
            runner = claude_runner.Runner("claude", runner=fake)
            self.assertFalse(runner.effort_flag)           # unknown until asked
            runner.prepare(d, review_root=d)
        self.assertEqual([["claude", "--help"]], seen)
        return runner

    def test_a_cli_that_advertises_it(self):
        runner = self.prepared("  --tools <tools...>\n  --effort <level>  Set the effort level\n")
        self.assertTrue(runner.effort_flag)
        cmd = runner.command(dict(_entry(True), effort="medium"), "/s.json", max_turns=40)
        self.assertEqual("medium", cmd[cmd.index("--effort") + 1])

    def test_a_cli_that_does_not(self):
        for help_text in ("  --tools <tools...>\n", "  --tools <tools...>\n  --effortless\n",
                          "  --tools <tools...>\n  --max-effort <level>\n"):
            with self.subTest(help_text=help_text):
                runner = self.prepared(help_text)
                self.assertFalse(runner.effort_flag)
                cmd = runner.command(dict(_entry(True), effort="medium"), "/s.json", max_turns=40)
                self.assertNotIn("--effort", cmd)


class TestWhatASessionModeRunSaysAboutEffort(unittest.TestCase):
    """#3893: a session-mode run launches nothing. The workflow passes each entry's effort
    and each registered agent names its role's; what the run cannot set, it says."""

    ENV = "CLAUDE_CODE_EFFORT_LEVEL"

    def entries(self, **overrides):
        return [dict({"id": "review-app-SEC", "agent": "panopticon-domain-panel",
                      "enforced": True, "effort": "medium"}, **overrides)]

    def test_nothing_to_say_for_a_plain_run(self):
        self.assertEqual([], claude_runner.session_notes(self.entries(), env={}))
        self.assertEqual([], claude_runner.session_notes([], env={self.ENV: "xhigh"}))
        self.assertEqual([], claude_runner.session_notes(None, env={self.ENV: "xhigh"}))
        # An entry from before the change names no effort: there is nothing to defend.
        self.assertEqual([], claude_runner.session_notes(
            [{"id": "e", "agent": "panopticon-scout", "enforced": True}],
            env={self.ENV: "xhigh"}))

    def test_the_sessions_own_level_is_said_because_it_wins(self):
        for value, said in (("xhigh", "xhigh"), ("medium", "medium"), ("auto", "auto"),
                            ("secret-sentinel", "a value Claude Code does not document")):
            with self.subTest(value=value):
                (note,) = claude_runner.session_notes(self.entries(), env={self.ENV: value})
                self.assertIn("%s is set in this session (%s)." % (self.ENV, said), note)
                self.assertIn("above every effort a launch names", note)
                self.assertIn("not at the effort this run asks for (medium)", note)
                self.assertIn("`--mode headless`", note)
                self.assertNotIn("secret-sentinel", note)

    def test_an_override_that_differs_from_the_registered_agent_is_said(self):
        entries = self.entries(effort="xhigh") + [
            {"id": "scout-app", "agent": "panopticon-scout", "enforced": True, "effort": "medium"},
            # Unenforced: no registered agent takes part, so the entry's level is the only one.
            {"id": "review-app-COD", "agent": None, "enforced": False, "effort": "max"}]
        (note,) = claude_runner.session_notes(entries, env={})
        self.assertIn("1 entry ask for an effort the registered agent does not name", note)
        self.assertIn("review-app-SEC", note)
        self.assertNotIn("scout-app", note)
        self.assertNotIn("review-app-COD", note)
        self.assertIn("`--mode headless` sets the entry's", note)

    def test_the_session_runner_prints_what_the_family_says_and_nothing_for_another_host(self):
        import scripts.runners.session as session_runner
        for host, expect in (("claude", True), ("kimi", False), ("generic", False)):
            with self.subTest(host=host):
                out, err = io.StringIO(), io.StringIO()
                with mock.patch.dict(os.environ, {self.ENV: "xhigh"}), \
                        contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                    session_runner.SessionRunner(host).run_batch(
                        self.entries(out_file="/r/x.json"), 1, env_for=lambda e: {})
                self.assertEqual("dispatch", json.loads(out.getvalue())["status"])
                self.assertEqual(expect, err.getvalue().startswith(
                    "driver loop: NOTICE: %s is set in this session (xhigh)." % self.ENV),
                    err.getvalue())
                if not expect:
                    self.assertEqual("", err.getvalue())


class TestPrepare(unittest.TestCase):
    """#1616 item 5: `prepare` resolves the run folder's three paths and
    creates the folder. It does NOT write host-settings.json -- `Guards.arm`
    rewrites that file, through the hooks' own installers, before the first
    launch of every batch, so the content `prepare` used to put there was
    never read by anything."""

    def _run_dir(self, d):
        run_dir = os.path.join(d, ".panopticon", "runs", "t")
        os.makedirs(os.path.dirname(run_dir), exist_ok=True)
        return run_dir

    def test_prepare_resolves_the_paths_and_creates_the_run_folder(self):
        with tempfile.TemporaryDirectory() as d:
            run_dir = self._run_dir(d)
            r = claude_runner.Runner("claude")
            r.prepare(run_dir, review_root=d)
            self.assertTrue(os.path.isdir(run_dir))
            self.assertEqual(r.settings_path, os.path.join(run_dir, base.SETTINGS_FILE))
            self.assertEqual(r.allowlist_path, os.path.join(run_dir, "write-allowlist.json"))
            self.assertEqual(r.scope_path, os.path.join(run_dir, "read-scope.json"))
            self.assertEqual(r.review_root, os.path.abspath(d))
            self.assertFalse(
                os.path.exists(r.settings_path),
                "prepare wrote a settings file that Guards.arm immediately rewrites")
            r.prepare(run_dir, review_root=d)                        # idempotent

    def test_arming_writes_the_settings_file_the_launch_is_pointed_at(self):
        # The contract itself, where it really lives. Both PreToolUse entries,
        # with the absolute allowlist/scope paths baked into the commands, and
        # `command()` pointing `claude -p --settings` at that same file.
        import scripts.orchestrate as orchestrate
        with tempfile.TemporaryDirectory() as d:
            run_dir = self._run_dir(d)
            r = claude_runner.Runner("claude")
            r.prepare(run_dir, review_root=d)
            entry = dict(_entry(True),
                         out_file=os.path.join(run_dir, "findings-app-SEC.json"),
                         scope={"files": [], "dirs": [os.path.abspath(d)]})
            orchestrate.Guards("headless", run_dir=run_dir).arm([entry])
            with open(r.settings_path, encoding="utf-8") as fh:
                settings = json.load(fh)
            self.assertEqual(sorted(settings), ["hooks"])
            pre = settings["hooks"]["PreToolUse"]
            self.assertEqual(len(pre), 2)
            self.assertIn(write_guard_hook._hook_entry(r.allowlist_path), pre)
            self.assertIn(read_guard_hook._hook_entry(r.scope_path), pre)
            self.assertIn(r.settings_path,
                          r.command(entry, r.settings_path, max_turns=40))


class TestTheSuiteNeverLaunchesTheRealCli(unittest.TestCase):
    def test_a_runner_built_without_a_fake_refuses_to_launch(self):
        # Structural, not per-test discipline (family guardrails section 3,
        # #1616): conftest swaps the module's DEFAULT_RUNNER for a refusal, so a
        # Runner that nobody handed a fake fails its launch loudly instead of
        # spending money -- and run_entry's never-raise contract turns that
        # refusal into a failed RunResult naming the rule.
        with tempfile.TemporaryDirectory() as d:
            r = claude_runner.Runner("claude")
            r.prepare(d, review_root=d)
            res = r.run_entry(_entry(True), {})
        self.assertFalse(res.ok)
        self.assertIn("never launch the real", res.error)

    def test_an_injected_runner_is_used_verbatim(self):
        def fake(cmd, **kw):
            raise AssertionError("unreachable")
        self.assertIs(fake, claude_runner.Runner("claude", runner=fake).runner)


class TestOutputSchema(unittest.TestCase):
    """D10 ruling 3: `claude -p --json-schema <schema>` constrains the reply
    to the role's published envelope. The CLI takes the schema TEXT, not a
    path -- MEASURED 2026-09-20 on claude 2.1.276, which answers a path with
    "--json-schema is not valid JSON: JSON Parse error: Unrecognized token
    '/'" and exit 1, no envelope, in ~120 ms. Run 14's tool-verify batch
    burned 3 x 103 launches on it before the driver gave up."""

    def setUp(self):
        self.r = claude_runner.Runner("claude")
        self.schema = os.path.abspath(version.reference_path("findings-envelope-schema.json"))

    def test_the_flag_the_family_declares_is_the_one_on_the_argv(self):
        self.assertEqual(("--json-schema",), claude_runner.Runner.OUTPUT_SCHEMA_FLAG)
        entry = dict(_entry(True), output_schema=self.schema)
        cmd = self.r.command(entry, "/s.json", max_turns=40)
        self.assertEqual(cmd[-2], "--json-schema")
        self.assertNotIn(entry["prompt"], cmd)            # #3861: the prompt goes in on stdin
        # The token is the published file's JSON, one line, never its path.
        self.assertNotEqual(self.schema, cmd[-1])
        with open(self.schema, encoding="utf-8") as fh:
            self.assertEqual(json.load(fh), json.loads(cmd[-1]))
        self.assertNotIn("\n", cmd[-1])

    def test_an_entry_with_no_schema_carries_no_flag(self):
        cmd = self.r.command(_entry(True), "/s.json", max_turns=40)
        self.assertNotIn("--json-schema", cmd)

    def test_a_schema_outside_the_published_reference_dir_never_reaches_the_cli(self):
        entry = dict(_entry(True), output_schema="/tmp/mine.json")
        self.assertNotIn("--json-schema", self.r.command(entry, "/s.json", max_turns=40))

    def test_structured_output_is_preferred_over_result_when_present(self):
        # With --json-schema the CLI may return the object in
        # `structured_output` alongside (or instead of) the `result` text.
        # Whichever it does, the loop has to persist the OBJECT.
        body = {"findings": [], "_panopticon": {"run_id": "RID", "role": "domain_panel"}}
        envelope = dict(ENVELOPE, structured_output=body, result="here you go")
        res = self.r.parse_envelope("e1", json.dumps(envelope), 0)
        self.assertEqual(json.loads(res.text), body)

    def test_an_absent_or_empty_structured_output_falls_back_to_result(self):
        for envelope in (ENVELOPE, dict(ENVELOPE, structured_output=None),
                         dict(ENVELOPE, structured_output={})):
            with self.subTest(envelope=sorted(envelope)):
                res = self.r.parse_envelope("e1", json.dumps(envelope), 0)
                self.assertEqual(res.text, ENVELOPE["result"])


class TestATimedOutLaunchKeepsWhatItPrinted(unittest.TestCase):
    """D10 ruling 5: a timed-out entry is often the most expensive one in the
    run, and everything it produced used to be discarded inside the `except`."""

    def test_the_partial_stdout_survives_as_the_results_text(self):
        import subprocess
        partial = '{"type": "result", "result": "```json\\n{\\"findings\\": ['

        def slow(cmd, **kw):
            raise subprocess.TimeoutExpired(cmd, kw.get("timeout"), output=partial.encode())

        with tempfile.TemporaryDirectory() as d:
            r = claude_runner.Runner("claude", runner=slow)
            r.prepare(d, review_root=d)
            res = r.run_entry(_entry(True), {})
        self.assertFalse(res.ok)
        self.assertIn("timed out after", res.error)
        self.assertEqual(partial, res.text)
        # ...and no usage: claude -p prints its envelope only at the end, so a
        # killed launch's stdout carries no figure to read. Recorded as the
        # empty truth rather than a fabricated zero-cost success.
        self.assertEqual({}, res.usage)


class TestTheEntryAgentIsAllowlisted(unittest.TestCase):
    """#1720. `entry["agent"]` arrives through
    `.panopticon/dispatch-request.json`, inside the REVIEWED TREE, and goes
    on the argv as `--agent <name>`. It resolves only among the operator's own
    user-scope agents, so this family's exposure is a SWAP, not a traversal --
    but a swapped shell is still a reviewer running under instructions and
    tool grants nobody in this run chose. And an enforced entry carrying no
    agent at all used to fall through to the bare `--model` branch: an
    unenforced launch reported as an enforced one.
    """

    def _refuse(self, agent):
        launched = []

        def fake_run(cmd, **kw):
            launched.append(cmd)
            class P: returncode = 0; stdout = json.dumps(ENVELOPE); stderr = ""
            return P()

        with tempfile.TemporaryDirectory() as d:
            r = claude_runner.Runner("claude", runner=fake_run)
            r.prepare(d, review_root=d)
            res = r.run_entry(dict(_entry(True), agent=agent), {})
        return res, launched

    def test_a_wrong_but_plausible_agent_is_refused_before_any_launch(self):
        for agent in ("panopticon-scout-evil", "some-operator-agent"):
            res, launched = self._refuse(agent)
            self.assertFalse(res.ok, agent)
            self.assertIn("not a registered panopticon shell", res.error)
            self.assertIn(repr(agent), res.error)
            self.assertEqual([], launched)

    def test_an_enforced_entry_with_no_agent_is_refused_not_downgraded(self):
        res, launched = self._refuse(None)
        self.assertFalse(res.ok)
        self.assertIn("not a registered panopticon shell", res.error)
        self.assertEqual([], launched)

    def test_a_json_array_or_object_agent_is_refused_rather_than_raising(self):
        # Fix round 1, item 1: `run_entry` never raises (spec 4.4), and an
        # array or object `agent` used to escape it as a TypeError.
        for agent in ([], {}, {"a": {"b": "panopticon-domain-panel"}},
                      ["panopticon-domain-panel"]):
            res, launched = self._refuse(agent)
            self.assertFalse(res.ok, agent)
            self.assertIn("not a registered panopticon shell", res.error)
            self.assertIn(repr(str(agent)), res.error)
            self.assertEqual([], launched)

    def test_command_gives_an_enforced_foreign_agent_neither_agent_nor_model(self):
        # Fix round 1, item 2. `command()` is latent behind `run_entry`'s
        # refusal today, but its fall-through still BUILT a bare `--model`
        # argv for an enforced entry -- an unenforced launch one caller away.
        # An enforced entry gets the registered shell or no launch at all.
        r = claude_runner.Runner("claude")
        for agent in ("panopticon-scout-evil", None):
            cmd = r.command(dict(_entry(True), agent=agent),
                            "/run/host-settings.json", max_turns=40)
            self.assertNotIn("--agent", cmd, agent)
            self.assertNotIn("--model", cmd, agent)
        # ...and an UNENFORCED entry is untouched: it still binds its model.
        cmd = r.command(_entry(False), "/run/host-settings.json", max_turns=40)
        self.assertIn("--model", cmd)

    def test_a_registered_agent_still_launches(self):
        res, launched = self._refuse("panopticon-domain-panel")
        self.assertTrue(res.ok, res.error)
        self.assertEqual(1, len(launched))
        self.assertIn("panopticon-domain-panel", launched[0])


class TestTheRolesTheLoopSetsReachTheCheck(unittest.TestCase):
    """#1727: `runner.roles` is the checkpoint's own role set. A REGISTERED
    shell that this checkpoint does not dispatch must be refused exactly as a
    foreign name is -- before any launch."""

    def test_a_registered_but_misrouted_shell_is_refused(self):
        launched = []

        def fake_run(cmd, **kw):
            launched.append(cmd)
            class P: returncode = 0; stdout = json.dumps(ENVELOPE); stderr = ""
            return P()

        with tempfile.TemporaryDirectory() as d:
            r = claude_runner.Runner("claude", runner=fake_run)
            r.prepare(d, review_root=d)
            r.roles = ("advisor", "domain_advisor")
            res = r.run_entry(dict(_entry(True), agent="panopticon-domain-panel"), {})
        self.assertFalse(res.ok)
        self.assertIn("not a registered panopticon shell for this checkpoint", res.error)
        self.assertIn("panopticon-domain-advisor", res.error)
        self.assertEqual([], launched)

    def test_the_right_shell_for_the_roles_still_launches(self):
        launched = []

        def fake_run(cmd, **kw):
            launched.append(cmd)
            class P: returncode = 0; stdout = json.dumps(ENVELOPE); stderr = ""
            return P()

        with tempfile.TemporaryDirectory() as d:
            r = claude_runner.Runner("claude", runner=fake_run)
            r.prepare(d, review_root=d)
            r.roles = ("domain_panel",)
            res = r.run_entry(dict(_entry(True), agent="panopticon-domain-panel"), {})
        self.assertTrue(res.ok, res.error)
        self.assertIn("panopticon-domain-panel", launched[0])

    def test_the_setup_scan_shell_launches_on_the_scan_checkpoints_roles(self):
        # #1737, the wiring proof: `orchestrate.loop` sets `runner.roles` from
        # `loop_batch.checkpoint_roles(checkpoint)`, so a setup-scan entry
        # reaches the claude runner with `--agent panopticon-setup-scan` the
        # way a scout entry reaches it with its own shell -- and a scout shell
        # sent to the scan checkpoint is refused, because the routing table
        # narrows it to one.
        import scripts.loop_batch as loop_batch
        launched = []

        def fake_run(cmd, **kw):
            launched.append(cmd)
            class P: returncode = 0; stdout = json.dumps(ENVELOPE); stderr = ""
            return P()

        roles = loop_batch.checkpoint_roles("scan")
        with tempfile.TemporaryDirectory() as d:
            r = claude_runner.Runner("claude", runner=fake_run)
            r.prepare(d, review_root=d)
            r.roles = roles
            res = r.run_entry(dict(_entry(True), id="setup-scan",
                                   agent="panopticon-setup-scan"), {})
            self.assertTrue(res.ok, res.error)
            self.assertIn("--agent", launched[0])
            self.assertIn("panopticon-setup-scan", launched[0])
            misrouted = r.run_entry(dict(_entry(True), id="setup-scan",
                                         agent="panopticon-scout"), {})
        self.assertFalse(misrouted.ok)
        self.assertIn("not a registered panopticon shell for this checkpoint",
                      misrouted.error)
        self.assertEqual(1, len(launched))

    def test_command_binds_no_agent_for_a_misrouted_shell(self):
        # `command` is the argv builder behind the refusal: it must not put a
        # misrouted shell on the launch line either, or a second caller would.
        r = claude_runner.Runner("claude")
        r.roles = ("advisor",)
        cmd = r.command(dict(_entry(True), agent="panopticon-domain-panel"),
                        "/run/host-settings.json", max_turns=40)
        self.assertNotIn("--agent", cmd)


class TestTheFailedLaunchesStderr(unittest.TestCase):
    """#1732 part 3: what the CLI said on stderr reaches the ledger row.

    Run 14's tool-verify checkpoint failed all 103 launches in ~120 ms with
    `claude -p printed no JSON envelope (exit 1)` -- a message that names the
    symptom and diagnoses nothing. The diagnosis was on stderr the whole time
    (`--json-schema is not valid JSON: JSON Parse error: Unrecognized token
    '/'`) and this runner never read `proc.stderr` at all, so 309 launches and
    ~35 minutes bought one sentence nobody could see.
    """

    SECRET = ("--json-schema is not valid JSON: JSON Parse error: "
              "Unrecognized token '/' (key sk-ant-api03-AAAABBBBCCCCDDDDEEEEFFFF)")

    def _run(self, stdout, returncode, stderr):
        def fake_run(cmd, **kw):
            class P:
                pass
            P.returncode, P.stdout, P.stderr = returncode, stdout, stderr
            return P()
        with tempfile.TemporaryDirectory() as d:
            r = claude_runner.Runner("claude", runner=fake_run)
            r.prepare(d, review_root=d)
            return r.run_entry(_entry(True), {base.ENV_ENTRY_ID: "review-app-SEC"})

    def test_a_failed_launch_carries_the_redacted_head_of_stderr(self):
        res = self._run("", 1, self.SECRET)
        self.assertFalse(res.ok)
        # the error stays exactly what it was -- the row's `stderr` is the
        # diagnosis, not a replacement for the symptom
        self.assertEqual("claude -p printed no JSON envelope (exit 1)", res.error)
        self.assertIn("Unrecognized token", res.stderr)
        self.assertNotIn("sk-ant-", res.stderr)
        self.assertLessEqual(len(res.stderr), base.STDERR_HEAD)

    def test_it_is_bounded_at_the_seams_own_constant(self):
        res = self._run("", 1, "x" * (base.STDERR_HEAD * 3))
        self.assertEqual("x" * base.STDERR_HEAD, res.stderr)

    def test_a_successful_launch_carries_none(self):
        res = self._run(json.dumps(ENVELOPE), 0, self.SECRET)
        self.assertTrue(res.ok)
        self.assertIsNone(res.stderr)

    def test_an_empty_stderr_is_none_not_an_empty_string(self):
        res = self._run("", 1, "   \n")
        self.assertFalse(res.ok)
        self.assertIsNone(res.stderr)

    def test_a_timed_out_launch_carries_the_killed_childs_stderr(self):
        # #1732 fix round 2: the `TimeoutExpired` path kept the partial stdout
        # and dropped stderr, so the one failure that costs a whole entry
        # timeout ledgered no diagnosis at all. `TimeoutExpired` carries both
        # streams UNDECODED even from a text-mode launch (see
        # `base.partial_output`), so bytes is the normal case here.
        import subprocess

        def slow(cmd, **kw):
            raise subprocess.TimeoutExpired(cmd, kw.get("timeout"),
                                            stderr=self.SECRET.encode())

        with tempfile.TemporaryDirectory() as d:
            r = claude_runner.Runner("claude", runner=slow)
            r.prepare(d, review_root=d)
            res = r.run_entry(_entry(True), {})
        self.assertFalse(res.ok)
        self.assertIn("timed out after", res.error)
        self.assertIn("Unrecognized token", res.stderr)
        self.assertNotIn("sk-ant-", res.stderr)
        self.assertLessEqual(len(res.stderr), base.STDERR_HEAD)

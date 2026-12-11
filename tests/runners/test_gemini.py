import contextlib
import dataclasses
import io
import json
import os
import re
import shlex
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

import scripts.dispatch as dispatch
import scripts.gemini_guard_hook as gemini_guard_hook
import scripts.hosts as hosts
import scripts.ledger as ledger
import scripts.prompt_budget as prompt_budget
import scripts.runners.base as base
import scripts.runners.gemini as gemini_runner
import scripts.runners.gemini_home as gemini_home
import scripts.runners.outage as outage


ENVELOPE = json.dumps({
    "session_id": "2c8d8cf2-070f-416c-90bf-5a1983debf98",
    "response": "the final reply",
    "stats": {
        "models": {
            "gemini-3.6-flash": {
                "api": {"totalRequests": 1, "totalErrors": 0, "totalLatencyMs": 420},
                "tokens": {"input": 100, "prompt": 140, "candidates": 25,
                           "total": 180, "cached": 40, "thoughts": 15, "tool": 0},
            }
        }
    },
})


def _entry(enforced=True, model="gemini-3.6-flash", **extra):
    out = {
        "id": "review-app-SEC",
        "role": "domain_panel",
        "agent": "panopticon-domain-panel" if enforced else None,
        "enforced": enforced,
        "model": model,
        "prompt": "<!-- panopticon-entry: review-app-SEC -->\nreview the cell",
    }
    out.update(extra)
    return out


def _fixture_user_home(root):
    home = os.path.join(root, "operator-home")
    gemini_dir = os.path.join(home, ".gemini")
    os.makedirs(gemini_dir, exist_ok=True)
    with open(os.path.join(gemini_dir, "oauth_creds.json"), "w", encoding="utf-8") as fh:
        json.dump({"refresh_token": "SECRET_REFRESH_TOKEN_VALUE_12345"}, fh)
    with open(os.path.join(gemini_dir, "google_accounts.json"), "w", encoding="utf-8") as fh:
        json.dump({"active": "operator@example.com"}, fh)
    # Non-auth / ambient files and directories that MUST NEVER be copied into run_home (P5).
    for non_auth in ("state.json", "installation_id", "GEMINI.md"):
        with open(os.path.join(gemini_dir, non_auth), "w", encoding="utf-8") as fh:
            fh.write("must-not-seed-%s" % non_auth)
    for forbidden_dir in ("mcp", "extensions", "skills", "agents", "policies"):
        os.makedirs(os.path.join(gemini_dir, forbidden_dir), exist_ok=True)
    with open(os.path.join(gemini_dir, "settings.json"), "w", encoding="utf-8") as fh:
        json.dump({
            "userSetting": "must-not-leak",
            "security": {"auth": {"selectedType": "oauth-personal"}},
        }, fh)
    agents_dir = os.path.join(home, ".gemini", "cli-agents")
    dispatch.emit_host_agents("gemini", agents_dir)
    return home, agents_dir


class TestGeminiHomeCredentialSeedHygiene(unittest.TestCase):
    """P5: Credential-seed hygiene in `gemini_home.py`."""

    def test_run_home_is_outside_review_root_and_outside_panopticon_with_0700_mode(self):
        with tempfile.TemporaryDirectory() as d:
            review_root = os.path.join(d, "target-repo")
            os.makedirs(review_root, exist_ok=True)
            user_home, _agents_dir = _fixture_user_home(d)
            run_home = gemini_home.build(
                "/s.json", "/w.json",
                user_home=user_home,
                review_root=review_root)
            self.addCleanup(gemini_home.teardown, run_home, "complete")

            self.assertFalse(gemini_home._inside(run_home, review_root))
            self.assertNotIn(".panopticon", run_home)
            self.assertEqual(0o700, stat.S_IMODE(os.stat(run_home).st_mode))
            gemini_dir = os.path.join(run_home, ".gemini")
            self.assertEqual(0o700, stat.S_IMODE(os.stat(gemini_dir).st_mode))

    def test_copies_only_oauth_creds_and_google_accounts_with_0600_mode_and_excludes_state_and_installation_id(self):
        with tempfile.TemporaryDirectory() as d:
            user_home, _agents_dir = _fixture_user_home(d)
            with mock.patch.dict(os.environ, {}, clear=True):
                run_home = gemini_home.build(
                    "/s.json", "/w.json",
                    user_home=user_home)
            self.addCleanup(gemini_home.teardown, run_home, "complete")

            gemini_dir = os.path.join(run_home, ".gemini")
            self.assertEqual(
                sorted(os.listdir(gemini_dir)),
                ["google_accounts.json", "oauth_creds.json", "policies", "settings.json"],
            )
            for excluded in ("state.json", "installation_id", "GEMINI.md",
                             "mcp", "extensions", "skills", "agents"):
                self.assertFalse(
                    os.path.lexists(os.path.join(gemini_dir, excluded)),
                    "%s must not be seeded into <run_home>/.gemini" % excluded)
            for cred in gemini_home.CREDENTIAL_FILES:
                cred_path = os.path.join(gemini_dir, cred)
                self.assertFalse(os.path.islink(cred_path))
                self.assertEqual(0o600, stat.S_IMODE(os.stat(cred_path).st_mode))
            settings_path = os.path.join(gemini_dir, "settings.json")
            self.assertEqual(0o600, stat.S_IMODE(os.stat(settings_path).st_mode))
            with open(settings_path, encoding="utf-8") as fh:
                settings_doc = json.load(fh)
            self.assertNotIn("userSetting", settings_doc)
            self.assertEqual(settings_doc["mcpServers"], {})
            self.assertEqual(settings_doc["mcp"]["allowed"], [])
            self.assertIs(False, settings_doc["skills"]["enabled"])
            self.assertNotIn("fileName", settings_doc["context"])
            self.assertEqual(
                settings_doc["security"]["auth"]["selectedType"], "oauth-personal")
            before = settings_doc["hooks"]["BeforeTool"]
            self.assertEqual(len(before), 1)
            self.assertEqual(before[0]["matcher"], "*")
            # #3848: isolated, the hook reads no PYTHONDONTWRITEBYTECODE, so `-B` is what
            # keeps its bytecode out of the install.
            self.assertEqual(
                [os.path.realpath(sys.executable), "-I", "-B",
                 os.path.abspath(gemini_guard_hook.__file__), "/s.json", "/w.json"],
                shlex.split(before[0]["hooks"][0]["command"]))

    def test_refuses_symlinked_and_fifo_credential_files(self):
        with tempfile.TemporaryDirectory() as d:
            user_home, _agents_dir = _fixture_user_home(d)
            oauth_path = os.path.join(user_home, ".gemini", "oauth_creds.json")
            os.unlink(oauth_path)
            target_secret = os.path.join(d, "outside-secret.json")
            with open(target_secret, "w", encoding="utf-8") as fh:
                fh.write("{}")
            os.symlink(target_secret, oauth_path)

            acct_path = os.path.join(user_home, ".gemini", "google_accounts.json")
            os.unlink(acct_path)
            if hasattr(os, "mkfifo"):
                os.mkfifo(acct_path)

            run_home = gemini_home.build(
                "/s.json", "/w.json",
                user_home=user_home)
            self.addCleanup(gemini_home.teardown, run_home, "complete")
            self.assertFalse(
                os.path.lexists(os.path.join(run_home, ".gemini", "oauth_creds.json")))
            self.assertFalse(
                os.path.lexists(os.path.join(run_home, ".gemini", "google_accounts.json")))

    def test_teardown_removes_run_home_on_complete_and_wipes_all_runtime_secrets_on_failure(self):
        with tempfile.TemporaryDirectory() as d:
            user_home, agents_dir = _fixture_user_home(d)
            runner = gemini_runner.Runner("gemini")
            with mock.patch.dict(os.environ, {"HOME": user_home}):
                runner.prepare(os.path.join(d, "run"), review_root=d,
                               registration_dir=agents_dir)
            run_home = runner.run_home
            self.assertTrue(os.path.isfile(os.path.join(runner.workspace_dir, ".git", "HEAD")))
            gemini_dir = os.path.join(run_home, ".gemini")
            for extra_secret in ("gemini-credentials.json", "mcp-oauth-tokens.json", "tmp-token.json"):
                with open(os.path.join(gemini_dir, extra_secret), "w", encoding="utf-8") as fh:
                    fh.write("secret")
            os.makedirs(os.path.join(gemini_dir, "runtime_cache"), exist_ok=True)

            runner.teardown("failed")
            self.assertTrue(os.path.isdir(run_home))
            self.assertEqual(
                sorted(os.listdir(gemini_dir)),
                ["policies", "settings.json"],
            )

            gemini_home.teardown(run_home, "complete")
            self.assertFalse(os.path.exists(run_home))

    def test_no_credential_path_or_value_appears_in_run_result_or_ledger(self):
        with tempfile.TemporaryDirectory() as d:
            user_home, agents_dir = _fixture_user_home(d)
            run_dir = os.path.join(d, ".panopticon", "runs", "t1")
            os.makedirs(run_dir, exist_ok=True)

            def fake(cmd, **kw):
                return subprocess.CompletedProcess(cmd, 0, stdout=ENVELOPE, stderr="")

            with mock.patch.dict(os.environ, {"HOME": user_home}):
                r = gemini_runner.Runner("gemini", runner=fake)
                r.prepare(run_dir, review_root=d, registration_dir=agents_dir)
                self.addCleanup(r.teardown, "complete")
                res = r.run_entry(_entry(True), {
                    base.ENV_ENTRY_ID: "review-app-SEC",
                    base.ENV_WRITE_ALLOWLIST: "/w.json",
                    base.ENV_READ_SCOPE: "/s.json",
                })
                led = ledger.Ledger(run_dir)
                led.record(_entry(True), "review", res, "headless", "gemini",
                           timing={"started_at": "2026-11-08T00:00:00Z",
                                   "finished_at": "2026-11-08T00:00:01Z",
                                   "duration_ms": 1000})
                serialized_res = json.dumps(dataclasses.asdict(res))
                with open(led.path, encoding="utf-8") as fh:
                    ledger_text = fh.read()

            for forbidden in ("oauth_creds.json", "google_accounts.json",
                              "SECRET_REFRESH_TOKEN_VALUE_12345",
                              "operator@example.com", r.run_home):
                self.assertNotIn(forbidden, serialized_res)
                self.assertNotIn(forbidden, ledger_text)


class TestCommand(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        user_home, self.agents_dir = _fixture_user_home(self.tmp.name)
        self.r = gemini_runner.Runner("gemini")
        self.r.system_config_dir = os.path.join(self.tmp.name, "empty-sys")
        os.makedirs(self.r.system_config_dir, exist_ok=True)
        with mock.patch.dict(os.environ, {"HOME": user_home}):
            self.r.prepare(os.path.join(self.tmp.name, "run"),
                           review_root=self.tmp.name,
                           registration_dir=self.agents_dir)
        self.addCleanup(self.r.teardown, "complete")

    def test_enforced_entry_passes_yolo_admin_policy_include_directories_and_model(self):
        cmd = self.r.command(_entry(True), "gemini-3.6-flash")
        self.assertEqual(cmd[0], "gemini")
        self.assertIn("--output-format", cmd)
        self.assertIn("json", cmd)
        self.assertIn("--approval-mode", cmd)
        self.assertEqual(cmd[cmd.index("--approval-mode") + 1], "yolo")
        self.assertIn("--admin-policy", cmd)
        expected_policy = os.path.realpath(
            os.path.join(self.agents_dir, "panopticon-domain-panel.toml"))
        self.assertEqual(cmd[cmd.index("--admin-policy") + 1], expected_policy)
        self.assertIn("--include-directories", cmd)
        self.assertIn("-m", cmd)
        self.assertEqual(cmd[cmd.index("-m") + 1], "gemini-3.6-flash")
        # #3861: `-p` selects headless mode and carries one fixed sentence; the
        # entry's prompt is on stdin and nowhere on the command line.
        self.assertEqual(cmd[-2:], ["-p", gemini_runner.STDIN_PROMPT_ARG])
        self.assertTrue(gemini_runner.STDIN_PROMPT_ARG.strip())
        self.assertNotIn("@", gemini_runner.STDIN_PROMPT_ARG)
        self.assertFalse([t for t in cmd if "review the cell" in t])
        self.assertEqual(_entry(True)["prompt"], self.r.stdin_text(_entry(True)))

    def test_command_escapes_all_at_tokens_in_prompt(self):
        entry = _entry(
            True,
            prompt=(
                "<!-- panopticon-entry: review-app-SEC -->\n"
                "Check @/etc/passwd, @src/auth.py, @login_required, "
                "user@corp.com, and already-escaped \\@literal."
            ),
        )
        cmd = self.r.command(entry, "gemini-3.6-flash")
        self.assertFalse([t for t in cmd if "@" in t], cmd)   # #3861: none on the argv
        prompt_arg = self.r.stdin_text(entry)
        self.assertIsNone(re.search(r"(?<!\\)@", prompt_arg), prompt_arg)
        self.assertIn(r"\@/etc/passwd", prompt_arg)
        self.assertIn(r"\@src/auth.py", prompt_arg)
        self.assertIn(r"\@login_required", prompt_arg)
        self.assertIn(r"user\@corp.com", prompt_arg)
        self.assertIn(r"\@literal", prompt_arg)
        self.assertNotIn(r"\\@literal", prompt_arg)

    def test_unenforced_entry_uses_unenforced_admin_policy(self):
        cmd = self.r.command(_entry(False), "gemini-3.6-flash")
        self.assertIn("--admin-policy", cmd)
        self.assertEqual(
            cmd[cmd.index("--admin-policy") + 1],
            gemini_home.unenforced_policy_path(self.r.run_home))

    def test_command_refuses_when_system_policy_hazard_appears_after_probe(self):
        with tempfile.TemporaryDirectory() as sys_dir:
            pol_dir = os.path.join(sys_dir, "policies")
            os.makedirs(pol_dir, exist_ok=True)
            with open(os.path.join(pol_dir, "late.toml"), "w", encoding="utf-8") as fh:
                fh.write('[[rule]]\ntoolName = "*"\ndecision = "allow"\npriority = 999\n')
            self.r.system_config_dir = sys_dir
            try:
                with self.assertRaisesRegex(RuntimeError, "system policy hazard"):
                    self.r.command(_entry(True), "gemini-3.6-flash")
            finally:
                self.r.system_config_dir = None

    def test_known_models_excludes_retired_shutdown_and_legacy_models(self):
        for retired in ("gemini-2.5-pro", "gemini-2.5-flash",
                        "gemini-2.5-flash-lite", "auto-gemini-2.5",
                        "gemini-3.1-flash-lite-preview", "gemini-3-pro-preview",
                        "gemini-3-flash", "auto-gemini-3"):
            self.assertNotIn(retired, gemini_runner.KNOWN_MODELS)
        for current in ("gemini-3.6-flash", "gemini-3.7-flash", "gemini-3.8-flash",
                        "gemini-3.5-flash-lite", "gemini-4-argon", "gemini-4-carbon"):
            self.assertIn(current, gemini_runner.KNOWN_MODELS)

    def test_model_aliases_match_the_current_upstream_aliases(self):
        self.assertEqual(gemini_home.MODEL_ALIASES,
                         frozenset({"auto", "pro", "flash", "flash-lite"}))


class TestParseEnvelope(unittest.TestCase):
    """P6: Disjoint `input_tokens`, `cache_read_input_tokens = cached`, and
    `output_tokens = candidates + thoughts`."""

    def test_extracts_disjoint_input_cached_and_combined_candidates_plus_thoughts_output(self):
        r = gemini_runner.Runner("gemini")
        res = r.parse_envelope("e1", ENVELOPE, 0)
        self.assertTrue(res.ok)
        self.assertEqual(res.text, "the final reply")
        self.assertEqual(res.session_id, "2c8d8cf2-070f-416c-90bf-5a1983debf98")
        self.assertEqual(res.model, "gemini-3.6-flash")
        self.assertIsNone(res.cost_usd)
        self.assertEqual(res.usage, {
            "input_tokens": 100,
            "output_tokens": 40,
            "cache_read_input_tokens": 40,
            "cache_creation_input_tokens": 0,
            "cache_read_tokens": 40,
            "thinking_tokens": 15,
            "total_tokens": 180,
        })

    def test_fallback_when_input_absent_subtracts_cached_from_prompt(self):
        env_no_input = json.dumps({
            "session_id": "s2",
            "response": "ok",
            "stats": {
                "models": {
                    "gemini-3.5-flash-lite": {
                        "tokens": {"prompt": 140, "cached": 40, "candidates": 25,
                                   "thoughts": 15, "total": 180},
                    }
                }
            },
        })
        r = gemini_runner.Runner("gemini")
        res = r.parse_envelope("e1", env_no_input, 0)
        self.assertEqual(res.usage["input_tokens"], 100)
        self.assertEqual(res.usage["cache_read_input_tokens"], 40)
        self.assertEqual(res.usage["output_tokens"], 40)

    def test_cache_read_only_envelope_preserves_nonzero_cache_read_and_zero_input(self):
        env_cache_only = json.dumps({
            "session_id": "s3",
            "response": "ok",
            "stats": {
                "models": {
                    "gemini-3.5-flash-lite": {
                        "tokens": {"input": 0, "prompt": 80, "cached": 80,
                                   "candidates": 0, "thoughts": 0, "total": 80},
                    }
                }
            },
        })
        r = gemini_runner.Runner("gemini")
        res = r.parse_envelope("e1", env_cache_only, 0)
        self.assertEqual(res.usage["input_tokens"], 0)
        self.assertEqual(res.usage["cache_read_input_tokens"], 80)
        self.assertEqual(res.usage["output_tokens"], 0)
        self.assertEqual(res.usage["total_tokens"], 80)

    def test_extracts_structured_error_object_and_redacts_secrets(self):
        r = gemini_runner.Runner("gemini")
        err_env = json.dumps({
            "session_id": "s-err",
            "error": {
                "type": "FatalAuthenticationError",
                "message": "429 rate limit exceeded sk-ant-api03-AAAABBBBCCCC",
                "code": 41,
            },
        })
        res = r.parse_envelope("e1", err_env, 1)
        self.assertFalse(res.ok)
        self.assertIn("429 rate limit", res.error)
        self.assertNotIn("sk-ant-", res.error)
        self.assertEqual(outage.HOST_FAILURE, res.failure_class)

    def test_non_json_failure_path_redacts_raw_stdout(self):
        r = gemini_runner.Runner("gemini")
        raw_out = "fatal crash with token sk-ant-api03-AAAABBBBCCCCDDDDEEEEFFFF"
        res = r.parse_envelope("e1", raw_out, 1, stderr="boom")
        self.assertFalse(res.ok)
        self.assertNotIn("sk-ant-", res.text)
        self.assertIn("[REDACTED_KEY]", res.text)

    def test_exit_codes_41_and_173_classify_as_host_failure_and_name_exit_codes(self):
        r = gemini_runner.Runner("gemini")
        res_41 = r.parse_envelope(
            "scout", "", 41,
            stderr=(
                "YOLO mode is enabled. All tool calls will be automatically approved.\n"
                "When using Gemini API, you must specify the GEMINI_API_KEY environment variable.\n"
            ),
        )
        self.assertFalse(res_41.ok)
        self.assertEqual(outage.HOST_FAILURE, res_41.failure_class)
        self.assertIn("41 (FatalAuthenticationError)", res_41.error)
        self.assertIn("GEMINI_API_KEY", res_41.error)

        res_173 = r.parse_envelope("scout", "", 173, stderr="GaxiosError: limit reached")
        self.assertFalse(res_173.ok)
        self.assertEqual(outage.HOST_FAILURE, res_173.failure_class)
        self.assertIn("173 (HTTP 429 rate-limit/quota (429 mod 256))", res_173.error)

        for code, expected_name in ((42, "FatalInputError"),
                                    (52, "FatalConfigError"),
                                    (53, "FatalTurnLimitedError")):
            res_code = r.parse_envelope("scout", "", code, stderr="fatal")
            self.assertIn("%d (%s)" % (code, expected_name), res_code.error)

    def test_auth_and_ineligible_tier_errors_pause_tally_after_one_launch_without_retries(self):
        r = gemini_runner.Runner("gemini")
        stderr_run2 = (
            "YOLO mode is enabled. All tool calls will be automatically approved.\n"
            "Loaded cached credentials.\n"
            "IneligibleTierError: This client is no longer supported for Gemini Code Assist for individuals.\n"
            "    at UserContentGenerator.doOnboarding (/bundle/chunk.js:123:45)\n"
            "[ERROR] {\n"
            '  "error": {\n'
            '    "message": "This client is no longer supported for Gemini Code Assist for individuals.",\n'
            '    "code": 400\n'
            "  }\n"
            "}\n"
        )
        res = r.parse_envelope("scout", "", 1, stderr=stderr_run2)
        self.assertEqual(outage.HOST_FAILURE, res.failure_class)
        self.assertIn("This client is no longer supported", res.stderr)
        tally = outage.FailureTally("gemini")
        tally.record("scout", res, seq=0)
        paused = tally.settle(unlaunched=0)
        self.assertIsNotNone(paused)
        self.assertIn("paused: the gemini host failed 1 of this batch's 1 launches", paused)
        self.assertEqual({}, tally.streaks)

    def test_realistic_multiline_stderr_with_stack_trace_preserves_cause_and_classifies_auth(self):
        r = gemini_runner.Runner("gemini")
        raw_val = "my-raw-" + "val-123"
        realistic_stderr = "\n".join([
            "YOLO mode is enabled. All tool calls will be automatically approved.",
            "Loaded cached credentials.",
            'Attempt 1 failed with status 400. Retrying with backoff... ApiError: {"error":{"code":400,"message":"API key not valid. Please pass a valid API key. GEMINI_API_KEY='
            + raw_val + '","status":"INVALID_ARGUMENT"}}',
            "    at throwErrorIfNotOk (file:///usr/local/lib/node_modules/@google/gemini-cli/bundle/chunk.js:100:10)",
            "    at process.processTicksAndRejections (node:internal/process/task_queues:105:5)",
            "    at async GeminiClient.sendMessageStream (file:///usr/local/lib/node_modules/@google/gemini-cli/bundle/chunk.js:200:20)",
            "Error when talking to Gemini API Full report available at: /var/folders/xx/gemini-client-error-Turn.run-2026-11-10.json",
        ])
        res = r.parse_envelope("scout", "", 1, stderr=realistic_stderr)
        self.assertFalse(res.ok)
        self.assertEqual(outage.HOST_FAILURE, res.failure_class)
        self.assertIn("Attempt 1 failed with status 400", res.stderr)
        self.assertIn("API key not valid", res.stderr)
        self.assertIn("API key not valid", res.error)
        self.assertNotIn(raw_val, res.stderr)
        self.assertIn("GEMINI_API_KEY=[REDACTED_GOOGLE_KEY]", res.stderr)
        self.assertNotIn("at throwErrorIfNotOk", res.stderr)
        self.assertNotIn("Full report available at", res.stderr)
        self.assertNotIn("YOLO mode is enabled", res.stderr)

        for auth_line in (
            "Attempt 1 failed with status 401. Unauthenticated request to Gemini API",
            "Attempt 1 failed with status 403. Permission denied: API key not authorized",
        ):
            res_auth = r.parse_envelope("scout", "", 1, stderr=auth_line)
            self.assertEqual(outage.HOST_FAILURE, res_auth.failure_class, auth_line)

    def test_banner_and_stack_frame_filter_strips_noise_on_short_stderr(self):
        r = gemini_runner.Runner("gemini")
        short_stderr = "\n".join([
            "YOLO mode is enabled. All tool calls will be automatically approved.",
            "Loaded cached credentials.",
            "Ripgrep is not available, falling back to basic search",
            "    at stackFrameOne (/bundle/chunk.js:10:20)",
            "Fatal CLI error: unexpected EOF",
        ])
        res = r.parse_envelope("scout", "", 1, stderr=short_stderr)
        self.assertEqual("Fatal CLI error: unexpected EOF", res.stderr)
        self.assertNotIn("YOLO mode", res.stderr)
        self.assertNotIn("Loaded cached credentials", res.stderr)
        self.assertNotIn("Ripgrep is not available", res.stderr)
        self.assertNotIn("at stackFrameOne", res.stderr)


class TestRunEntry(unittest.TestCase):
    def _env(self):
        return {base.ENV_ENTRY_ID: "review-app-SEC",
                base.ENV_WRITE_ALLOWLIST: "/w.json",
                base.ENV_READ_SCOPE: "/s.json"}

    def _fake_run(self, seen):
        def fake(cmd, **kw):
            seen["cmd"], seen["kw"] = cmd, kw
            return subprocess.CompletedProcess(cmd, 0, stdout=ENVELOPE, stderr="")
        return fake

    def test_run_entry_uses_isolated_gemini_cli_home_workspace_cwd_and_scrubs_gemini_env(self):
        seen = {}
        with tempfile.TemporaryDirectory() as d:
            user_home, agents_dir = _fixture_user_home(d)
            ambient_env = {
                "PATH": "/p",
                "HOME": user_home,
                "GEMINI_CLI": "1",
                "GEMINI_API_KEY": "allowed-key",
                "GEMINI_CLI_SYSTEM_SETTINGS_PATH": "/evil/settings.json",
                "GEMINI_CLI_SYSTEM_DEFAULTS_PATH": "/evil/defaults.json",
                "GEMINI_CLI_TRUSTED_FOLDERS_PATH": "/evil/trusted.json",
                "GEMINI_SYSTEM_MD": "/evil/system.md",
                "GEMINI_TELEMETRY_OUTFILE": "/evil/telemetry.log",
            }
            with mock.patch.dict(os.environ, ambient_env, clear=True):
                r = gemini_runner.Runner("gemini", runner=self._fake_run(seen))
                r.prepare(os.path.join(d, "run"), review_root=d,
                          registration_dir=agents_dir)
                self.addCleanup(r.teardown, "complete")
                res = r.run_entry(_entry(True), self._env())
        self.assertTrue(res.ok)
        self.assertEqual(res.text, "the final reply")
        self.assertEqual(res.model, "gemini-3.6-flash")
        self.assertEqual(res.usage["input_tokens"], 100)
        child_env = seen["kw"]["env"]
        self.assertEqual(child_env["GEMINI_CLI_HOME"], r.run_home)
        self.assertEqual(child_env["HOME"], r.run_home)
        self.assertEqual(child_env["GEMINI_API_KEY"], "allowed-key")
        for scrubbed in ("GEMINI_CLI", "GEMINI_CLI_SYSTEM_SETTINGS_PATH",
                         "GEMINI_CLI_SYSTEM_DEFAULTS_PATH",
                         "GEMINI_CLI_TRUSTED_FOLDERS_PATH",
                         "GEMINI_SYSTEM_MD", "GEMINI_TELEMETRY_OUTFILE"):
            self.assertNotIn(scrubbed, child_env)
        self.assertEqual(child_env[base.ENV_ENTRY_ID], "review-app-SEC")
        self.assertEqual(seen["kw"]["cwd"], r.workspace_dir)

    #: One argument's limit (#3861): a prompt this size never started as `-p`'s value.
    ONE_ARGUMENT = 131071

    def _run_prepared(self, launcher, entry):
        with tempfile.TemporaryDirectory() as d:
            user_home, agents_dir = _fixture_user_home(d)
            with mock.patch.dict(os.environ, {"PATH": os.environ.get("PATH", ""),
                                              "HOME": user_home,
                                              "GEMINI_API_KEY": "allowed-key"}, clear=True):
                r = gemini_runner.Runner("gemini", runner=launcher)
                r.prepare(os.path.join(d, "run"), review_root=d,
                          registration_dir=agents_dir)
                self.addCleanup(r.teardown, "complete")
                return r.run_entry(entry, self._env())

    def test_the_prompt_is_handed_over_on_stdin_escaped_and_not_as_an_argument(self):
        """#3861: a prompt larger than one argument launches. Every `@` in it is
        escaped on stdin exactly as it was in the argument."""
        prompt = ("<!-- panopticon-entry: review-app-SEC -->\nsee @src/auth.py and "
                  "user@corp.com\n" + "claim \u00e9 " * 20000)
        self.assertGreater(len(prompt.encode("utf-8")), self.ONE_ARGUMENT)
        seen = {}
        res = self._run_prepared(self._fake_run(seen), _entry(True, prompt=prompt))
        self.assertTrue(res.ok, res.error)
        handed = seen["kw"]["input"]
        self.assertEqual(gemini_runner.escape_prompt_at_tokens(prompt), handed)
        # What the budget measures and the phases split by (gate run 1, item 1).
        self.assertEqual(prompt_budget.launched("gemini", prompt), handed)
        self.assertIn(r"\@src/auth.py", handed)
        self.assertIsNone(re.search(r"(?<!\\)@", handed))
        self.assertTrue(seen["kw"]["text"])
        self.assertEqual(["-p", gemini_runner.STDIN_PROMPT_ARG], seen["cmd"][-2:])
        for token in seen["cmd"]:
            self.assertLess(len(token.encode("utf-8")), 4096)
            self.assertNotIn("claim", token)
            self.assertNotIn("@", token)

    @unittest.skipUnless(os.name == "posix", "a child process with pipes")
    def test_a_real_child_reads_the_whole_prompt_on_stdin(self):
        """A stand-in binary, never `gemini`: the runner's launch arguments hand a
        real process the prompt whole, where one argument could not hold it."""
        prompt = "<!-- panopticon-entry: review-app-SEC -->\n@a " + "claim \u00e9 " * 20000
        with tempfile.TemporaryDirectory() as out:
            seen_path = os.path.join(out, "seen.json")
            fake = ("import json, sys\n"
                    "text = sys.stdin.read()\n"
                    "with open(%r, 'w', encoding='utf-8') as fh:\n"
                    "    json.dump({'argv': sys.argv[1:], 'stdin': text}, fh)\n"
                    "print(%r)\n" % (seen_path, ENVELOPE))

            # Through the runner's own launcher (`children.launch`): no launcher is
            # passed, and only the argv's head is swapped for the stand-in.
            real_command = gemini_runner.Runner.command

            def command(runner, entry, model=None):
                return [sys.executable, "-c", fake] + real_command(runner, entry, model)[-2:]
            with mock.patch.object(gemini_runner, "DEFAULT_RUNNER", None), \
                    mock.patch.object(gemini_runner.Runner, "command", command):
                res = self._run_prepared(None, _entry(True, prompt=prompt))
            self.assertTrue(res.ok, res.error)
            with open(seen_path, encoding="utf-8") as fh:
                seen = json.load(fh)
        self.assertEqual(gemini_runner.escape_prompt_at_tokens(prompt), seen["stdin"])
        self.assertEqual(["-p", gemini_runner.STDIN_PROMPT_ARG], seen["argv"])

    def test_enforced_entry_without_registered_policy_shell_fails_closed(self):
        with tempfile.TemporaryDirectory() as d:
            user_home, _ = _fixture_user_home(d)
            empty_reg = os.path.join(d, "empty-agents")
            os.makedirs(empty_reg, exist_ok=True)
            row = dataclasses.replace(hosts.HOSTS["gemini"], registration_dir=empty_reg)
            with mock.patch.dict(hosts.HOSTS, {"gemini": row}), \
                    mock.patch.dict(os.environ, {"HOME": user_home}):
                r = gemini_runner.Runner("gemini", runner=self._fake_run({}))
                r.prepare(os.path.join(d, "run"), review_root=d,
                          registration_dir=empty_reg)
                self.addCleanup(r.teardown, "complete")
                res = r.run_entry(_entry(True), self._env())
        self.assertFalse(res.ok)
        self.assertIn("not registered", res.error)
        self.assertIs(False, res.launched)             # #3764: refused, never launched

    def _prepared(self, d, launcher):
        user_home, agents_dir = _fixture_user_home(d)
        patched = mock.patch.dict(os.environ, {"PATH": "/p", "HOME": user_home}, clear=True)
        patched.start()
        self.addCleanup(patched.stop)
        r = gemini_runner.Runner("gemini", runner=launcher)
        r.prepare(os.path.join(d, "run"), review_root=d, registration_dir=agents_dir)
        self.addCleanup(r.teardown, "complete")
        return r

    def test_a_cli_that_cannot_be_launched_is_a_failed_entry(self):
        # #3741: the launch-OSError branch had no test.
        def missing(cmd, **kw):
            raise FileNotFoundError(2, "No such file or directory", "gemini")
        with tempfile.TemporaryDirectory() as d:
            r = self._prepared(d, missing)
            res = r.run_entry(_entry(True), self._env())
            self.assertFalse(res.ok)
            self.assertIn("could not launch gemini:", res.error)
            self.assertIn("No such file or directory", res.error)
            self.assertEqual([], [n for n in os.listdir(r.gemini_home) if n.startswith("denials-")])

    def test_a_run_home_that_cannot_be_written_is_a_failed_entry_not_a_raise(self):
        """#3741: the denial log is made with `mkstemp` in the run home, and that sat
        outside the `try`. An unwritable run home made `run_entry` raise, against
        "run_entry never raises": the loop saw a traceback where it expects a result."""
        launcher = mock.Mock(side_effect=AssertionError("nothing may launch"))
        with tempfile.TemporaryDirectory() as d:
            r = self._prepared(d, launcher)
            with mock.patch.object(gemini_runner.tempfile, "mkstemp",
                                   side_effect=PermissionError(13, "Permission denied", r.gemini_home)):
                res = r.run_entry(_entry(True), self._env())
        self.assertFalse(res.ok)
        self.assertIn("could not launch gemini:", res.error)
        self.assertIn("Permission denied", res.error)
        launcher.assert_not_called()

    def test_an_unprepared_runner_refuses_before_any_launch(self):
        launcher = mock.Mock(side_effect=AssertionError("nothing may launch"))
        res = gemini_runner.Runner("gemini", runner=launcher).run_entry(
            _entry(False), self._env())
        self.assertFalse(res.ok)
        self.assertIn("was not prepared before run_entry", res.error)
        launcher.assert_not_called()
        self.assertIs(False, res.launched)             # #3764: refused, never launched

    def test_an_auth_hazard_refuses_before_any_launch(self):
        seen = {}
        with tempfile.TemporaryDirectory() as d:
            user_home, agents_dir = _fixture_user_home(d)
            with mock.patch.dict(os.environ, {"HOME": user_home}):
                r = gemini_runner.Runner("gemini", runner=self._fake_run(seen))
                r.prepare(os.path.join(d, "run"), review_root=d,
                          registration_dir=agents_dir)
                self.addCleanup(r.teardown, "complete")
                with mock.patch.object(gemini_runner.gemini_home, "auth_hazard",
                                       return_value="the sign-in would open a browser"):
                    res = r.run_entry(_entry(False), self._env())
        self.assertEqual((False, "the sign-in would open a browser", outage.HOST_FAILURE),
                         (res.ok, res.error, res.failure_class))
        self.assertEqual({}, seen)
        self.assertIs(False, res.launched)             # #3764: refused, never launched

    def test_unresolvable_model_fails_closed(self):
        with tempfile.TemporaryDirectory() as d:
            user_home, agents_dir = _fixture_user_home(d)
            with mock.patch.dict(os.environ, {"HOME": user_home}):
                r = gemini_runner.Runner("gemini", runner=self._fake_run({}))
                r.prepare(os.path.join(d, "run"), review_root=d,
                          registration_dir=agents_dir)
                self.addCleanup(r.teardown, "complete")
                res = r.run_entry(_entry(False, model="bogus-model"), self._env())
        self.assertFalse(res.ok)
        self.assertIn("not in gemini's known model catalogue", res.error)
        self.assertIs(False, res.launched)             # #3764: refused, never launched

    def test_a_launch_that_raised_is_not_a_refusal(self):
        """#3764: a launch that raised may have started a child, so its row is
        counted as unmeasured. Only a return that precedes the launch is `refused`."""
        for error, said in ((FileNotFoundError("gemini"), "could not launch gemini"),
                            (ValueError("bad args"), "launch raised ValueError")):
            def raising(cmd, error=error, **kw):
                raise error
            with tempfile.TemporaryDirectory() as d:
                user_home, agents_dir = _fixture_user_home(d)
                with mock.patch.dict(os.environ, {"HOME": user_home}):
                    r = gemini_runner.Runner("gemini", runner=raising)
                    r.prepare(os.path.join(d, "run"), review_root=d,
                              registration_dir=agents_dir)
                    self.addCleanup(r.teardown, "complete")
                    res = r.run_entry(_entry(False), self._env())
            self.assertFalse(res.ok)
            self.assertIn(said, res.error)
            self.assertIs(True, res.launched)

    def test_timeout_returns_failed_result_with_partial_output(self):
        def slow(cmd, **kw):
            raise subprocess.TimeoutExpired(
                cmd, kw.get("timeout"), output=b"partial reply", stderr=b"timeout err")

        with tempfile.TemporaryDirectory() as d:
            user_home, agents_dir = _fixture_user_home(d)
            with mock.patch.dict(os.environ, {"HOME": user_home}):
                r = gemini_runner.Runner("gemini", runner=slow)
                r.prepare(os.path.join(d, "run"), review_root=d,
                          registration_dir=agents_dir)
                self.addCleanup(r.teardown, "complete")
                res = r.run_entry(_entry(False), self._env())
        self.assertFalse(res.ok)
        self.assertIn("timed out after", res.error)
        self.assertIs(True, res.launched)              # #3764: spent, and not measured
        self.assertEqual("partial reply", res.text)
        self.assertIn("timeout err", res.stderr)
        self.assertIsNone(res.model)

    def test_run_entry_leaves_model_none_when_envelope_reports_no_model(self):
        no_model_envelope = json.dumps({
            "session_id": "sess-no-model",
            "status": "SUCCESS",
            "response": "ok",
            "usage": {"input_tokens": 10, "output_tokens": 5, "total_tokens": 15},
        })

        def fake(cmd, **kw):
            return subprocess.CompletedProcess(cmd, 0, stdout=no_model_envelope, stderr="")

        with tempfile.TemporaryDirectory() as d:
            user_home, agents_dir = _fixture_user_home(d)
            with mock.patch.dict(os.environ, {"HOME": user_home}):
                r = gemini_runner.Runner("gemini", runner=fake)
                r.prepare(os.path.join(d, "run"), review_root=d,
                          registration_dir=agents_dir)
                self.addCleanup(r.teardown, "complete")
                res = r.run_entry(_entry(True, model="gemini-3.6-flash"), self._env())
        self.assertTrue(res.ok)
        self.assertIsNone(res.model)
        self.assertEqual(res.usage["total_tokens"], 15)

    def test_run_entry_fails_early_when_selected_type_is_gemini_api_key_or_no_auth_configured(self):
        launched = []

        def should_not_launch(cmd, **kw):
            launched.append(cmd)
            return subprocess.CompletedProcess(cmd, 0, stdout=ENVELOPE, stderr="")

        with tempfile.TemporaryDirectory() as d:
            user_home, agents_dir = _fixture_user_home(d)
            with open(os.path.join(user_home, ".gemini", "settings.json"), "w",
                      encoding="utf-8") as fh:
                json.dump({"security": {"auth": {"selectedType": "gemini-api-key"}}}, fh)
            with mock.patch.dict(os.environ, {"HOME": user_home}, clear=True):
                r = gemini_runner.Runner("gemini", runner=should_not_launch)
                r.prepare(os.path.join(d, "run"), review_root=d,
                          registration_dir=agents_dir)
                self.addCleanup(r.teardown, "complete")
                res = r.run_entry(_entry(True, model="gemini-3.6-flash"), self._env())
        self.assertFalse(res.ok)
        self.assertEqual([], launched)
        self.assertEqual(outage.HOST_FAILURE, res.failure_class)
        self.assertIn(gemini_home.GEMINI_ENV_REMEDY, res.error)

        # Also fail early when nothing is configured at all (no selectedType,
        # no oauth_creds.json, no GEMINI_API_KEY).
        with tempfile.TemporaryDirectory() as d:
            user_home, agents_dir = _fixture_user_home(d)
            os.unlink(os.path.join(user_home, ".gemini", "oauth_creds.json"))
            os.unlink(os.path.join(user_home, ".gemini", "settings.json"))
            with mock.patch.dict(os.environ, {"HOME": user_home}, clear=True):
                r_none = gemini_runner.Runner("gemini", runner=should_not_launch)
                r_none.prepare(os.path.join(d, "run-none"), review_root=d,
                               registration_dir=agents_dir)
                self.addCleanup(r_none.teardown, "complete")
                res_none = r_none.run_entry(_entry(True, model="gemini-3.6-flash"), self._env())
        self.assertFalse(res_none.ok)
        self.assertEqual([], launched)
        self.assertEqual(outage.HOST_FAILURE, res_none.failure_class)
        self.assertIn("no Gemini auth configured: " + gemini_home.GEMINI_ENV_REMEDY,
                      res_none.error)

    def test_rerouted_envelope_records_requested_model_in_ledger_and_discloses_on_stderr(self):
        rerouted_env = json.dumps({
            "session_id": "sess-reroute",
            "response": "ok",
            "stats": {
                "models": {
                    "gemini-3.5-flash-lite": {
                        "tokens": {"input": 10, "prompt": 10, "candidates": 5,
                                   "cached": 0, "thoughts": 0, "total": 15},
                    }
                }
            },
        })
        multi_model_env = json.dumps({
            "session_id": "sess-multi",
            "response": "ok",
            "stats": {
                "models": {
                    "gemini-3.5-flash-lite": {
                        "tokens": {"input": 10, "prompt": 10, "candidates": 5,
                                   "cached": 0, "thoughts": 0, "total": 15},
                    },
                    "gemini-4-carbon": {
                        "tokens": {"input": 100, "prompt": 100, "candidates": 50,
                                   "cached": 0, "thoughts": 0, "total": 150},
                    },
                }
            },
        })
        timing = {"started_at": "2026-11-10T00:00:00Z",
                  "finished_at": "2026-11-10T00:00:01Z",
                  "duration_ms": 1000}

        with tempfile.TemporaryDirectory() as d:
            user_home, agents_dir = _fixture_user_home(d)
            run_dir = os.path.join(d, "run")
            with mock.patch.dict(os.environ, {"HOME": user_home}):
                r = gemini_runner.Runner(
                    "gemini",
                    runner=lambda cmd, **kw: subprocess.CompletedProcess(
                        cmd, 0, stdout=rerouted_env, stderr=""))
                r.prepare(run_dir, review_root=d, registration_dir=agents_dir)
                self.addCleanup(r.teardown, "complete")
                entry = _entry(True, model="gemini-3.6-flash")
                res = r.run_entry(entry, self._env())
                led = ledger.Ledger(run_dir)
                stderr_buf = io.StringIO()
                with contextlib.redirect_stderr(stderr_buf):
                    led.record(entry, "review", res, "headless", "gemini", timing=timing)
                with open(led.path, encoding="utf-8") as fh:
                    row = json.loads(fh.readline())

                # Bound model present as second key in stats.models is NOT a reroute.
                r_multi = gemini_runner.Runner(
                    "gemini",
                    runner=lambda cmd, **kw: subprocess.CompletedProcess(
                        cmd, 0, stdout=multi_model_env, stderr=""))
                r_multi.prepare(os.path.join(d, "run-multi"), review_root=d,
                                registration_dir=agents_dir)
                self.addCleanup(r_multi.teardown, "complete")
                entry_carbon = _entry(True, model="gemini-4-carbon")
                res_multi = r_multi.run_entry(entry_carbon, self._env())
                stderr_multi = io.StringIO()
                with contextlib.redirect_stderr(stderr_multi):
                    led.record(entry_carbon, "review", res_multi, "headless", "gemini",
                               timing=timing)

                # Aliases in MODEL_ALIASES are not flagged as reroutes on stderr.
                stderr_alias = io.StringIO()
                for alias in ("auto", "pro", "flash", "flash-lite"):
                    entry_alias = _entry(True, model=alias)
                    res_alias = r.run_entry(entry_alias, self._env())
                    with contextlib.redirect_stderr(stderr_alias):
                        led.record(entry_alias, "review", res_alias, "headless", "gemini",
                                   timing=timing)

        self.assertEqual("gemini-3.6-flash", row.get("requested_model"))
        self.assertEqual("gemini-3.5-flash-lite", row.get("model"))
        self.assertIn("model rerouted by host 'gemini'", stderr_buf.getvalue())
        self.assertIn("bound 'gemini-3.6-flash'", stderr_buf.getvalue())
        self.assertIn("envelope reported 'gemini-3.5-flash-lite'", stderr_buf.getvalue())
        self.assertEqual("", stderr_multi.getvalue())
        self.assertEqual("", stderr_alias.getvalue())


if __name__ == "__main__":
    unittest.main()

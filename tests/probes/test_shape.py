"""#1732 part 1: the ONE launch that proves an advertised flag's SHAPE.

`probe_cli_flags` reads `<cli> --help` and answers whether the flag is
ADVERTISED. That is a read of the flag's NAME, and run 14 proved a name is not
a contract: `claude --help` advertises `--json-schema`, the driver handed it
the schema's PATH, and the CLI wants its TEXT. Every `return_json` entry of
every checkpoint then exited 1 in ~120 ms with no envelope -- 309 launches and
~35 minutes on one wrong argv token, while the posture line said "5 of 5
capabilities proven".

So one real launch, once per run, through the family's own `run_entry` --
driven from `loop_batch.prove_output_schema_shape` inside the loop, after the
batch's guards are armed. This module is the MEASUREMENT: what the entry looks
like, and what a result means.
"""
import json
import os
import subprocess
import tempfile
import unittest
from types import SimpleNamespace
from unittest import mock

from scripts import host_disclosure
import scripts.hosts as hosts
import scripts.probes.shape as shape_probe
import scripts.runners.base as base
import scripts.runners.codex as codex_runner
import scripts.runners.outage as outage


class _Runner(base.HostRunner):
    """A family whose CLI takes an output-schema flag, and whose `run_entry`
    answers with whatever the test handed it -- through the injected `runner`
    seam, so the argv it would really have launched is observable."""

    host = "fake"
    mode = "headless"
    CLI = "fake-cli"
    OUTPUT_SCHEMA_FLAG = ("--json-schema",)

    def __init__(self, host="fake", result=None, raises=None, launch=True,
                 inline=False):
        super().__init__(host)
        self.result, self.raises, self.launch, self.inline = result, raises, launch, inline
        self.prepared, self.argv, self.entries, self.env = [], [], [], []
        self.bounds = []
        self.max_turns, self.entry_timeout = 60, 1800
        self.runner = self._launcher

    def _launcher(self, cmd, **_kw):
        self.argv.append(list(cmd))
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    def prepare(self, run_dir, review_root):
        self.prepared.append((run_dir, review_root))

    def run_entry(self, entry, env):
        self.entries.append(dict(entry))
        self.env.append(dict(env))
        self.bounds.append((self.max_turns, self.entry_timeout))
        if self.launch:
            self.runner([self.CLI, *self._schema_argv(entry), entry["prompt"]])
        if self.raises is not None:
            raise self.raises
        return self.result

    def _schema_argv(self, entry):
        import scripts.runners.schema as schema_rules
        return schema_rules.schema_argv(self.OUTPUT_SCHEMA_FLAG, entry, inline=self.inline)


def _ok(text='{"ok": true}', usage=None, cost=None):
    return base.RunResult(entry_id=shape_probe.PROBE_ENTRY_ID, ok=True, text=text,
                          usage=usage or {}, cost_usd=cost, model=None,
                          session_id=None, denials=[], error=None)


def _failed(error, **kw):
    return base.RunResult.failed(shape_probe.PROBE_ENTRY_ID, error, **kw)


CELL = {"id": "review-app-SEC", "delivery": "return_json",
        "output_schema": "/published/findings-envelope-schema.json",
        "agent": "panopticon-domain-panel", "enforced": True,
        "model": "claude-sonnet-5",
        "scope": {"files": [], "dirs": [], "reads": []},
        "out_file": "/r/.panopticon/runs/t/findings-app-SEC.json"}


class ShapeProofTest(unittest.TestCase):

    def test_the_probe_goes_out_at_the_effort_of_the_cell_it_is_copied_from(self):
        """#3896 review: it copied the cell's shell and model and not its effort, so the
        probe ran at the operator's saved level."""
        with tempfile.TemporaryDirectory() as run_dir:
            self.assertEqual("xhigh", shape_probe.probe_entry(
                dict(CELL, effort="xhigh"), run_dir)["effort"])
            # A cell that names none, on any host, gets no such key.
            for cell in (CELL, dict(CELL, effort=None), dict(CELL, effort="")):
                self.assertNotIn("effort", shape_probe.probe_entry(cell, run_dir))

    def _prove(self, runner, elapsed_ms=120, entry=None, env=None, host="fake"):
        """`prove` with the clock pinned, so a verdict that turns on a
        duration is a fact about the rule rather than about the test host."""
        ticks = iter([0.0, elapsed_ms / 1000.0])
        if entry is None:
            with tempfile.TemporaryDirectory() as run_dir:
                entry = shape_probe.probe_entry(CELL, run_dir)
        with mock.patch.object(shape_probe.time, "monotonic",
                               side_effect=lambda: next(ticks)):
            return shape_probe.prove(host, runner, entry,
                                     env if env is not None else
                                     {base.ENV_ENTRY_ID: shape_probe.PROBE_ENTRY_ID})

    def _codex_prove(self, *, stdout="", stderr="", returncode=1, elapsed_ms=120):
        launched = []

        def launch(command, **_kwargs):
            launched.append(command)
            return SimpleNamespace(stdout=stdout, stderr=stderr, returncode=returncode)

        with tempfile.TemporaryDirectory() as temporary:
            run_dir = os.path.realpath(temporary)
            runner = codex_runner.Runner(runner=launch)
            runner.run_dir = runner.review_root = run_dir
            entry = shape_probe.probe_entry(CELL, run_dir)
            scope_path = os.path.join(run_dir, "probe-scope.json")
            with open(scope_path, "w", encoding="utf-8") as stream:
                json.dump({entry["id"]: entry["scope"]}, stream)
            env = {base.ENV_ENTRY_ID: entry["id"],
                   base.ENV_READ_SCOPE: scope_path}
            command = ["codex", "exec", "--json", "-"]
            with mock.patch.object(codex_runner.codex_host, "command",
                                   return_value=command), \
                    mock.patch.object(codex_runner.codex_host, "validate_command"), \
                    mock.patch.object(codex_runner.codex_host, "launch_cwd",
                                      return_value=run_dir), \
                    mock.patch.object(codex_runner.codex_host, "cleanup_command"):
                verdict = self._prove(
                    runner, elapsed_ms=elapsed_ms, entry=entry, env=env, host="codex")
        self.assertEqual(1, len(launched), "the Codex CLI seam was not launched exactly once")
        return verdict

    # ---- the three verdicts ------------------------------------------------

    def test_an_accepted_launch_proves_the_shape(self):
        runner = _Runner(result=_ok())
        verdict = self._prove(runner)
        self.assertEqual(hosts.SHAPE_PROVEN, verdict[hosts.SHAPE])
        self.assertEqual(1, len(runner.entries))

    def test_an_instant_entry_class_failure_with_no_envelope_refutes_it(self):
        runner = _Runner(result=_failed("fake-cli printed no JSON envelope (exit 1)",
                                        stderr="--json-schema is not valid JSON: "
                                               "Unrecognized token '/'"))
        verdict = self._prove(runner, elapsed_ms=120)
        self.assertEqual(hosts.SHAPE_REFUTED, verdict[hosts.SHAPE])
        detail = verdict[hosts.SHAPE_DETAIL]
        self.assertIn("120", detail)                       # the duration
        self.assertIn("exit 1", detail)                    # the exit, as the family spells it
        self.assertIn("Unrecognized token", detail)        # the stderr

    def test_a_fast_codex_stderr_only_refusal_is_refuted_and_disclosed(self):
        # #2940: Codex copies pre-JSONL stderr into host_error for outage
        # classification. That is still stderr, not the host's structured
        # error event, and must not pass as an envelope here.
        verdict = self._codex_prove(
            stderr="error: unexpected argument '--output-schema'", elapsed_ms=2)
        self.assertEqual(hosts.SHAPE_REFUTED, verdict[hosts.SHAPE])

        # The operator reads this through host_disclosure.notes(), whose
        # `_output_schema_line` renderer must describe the observation rather
        # than repeat the old false "proven" claim.
        lines = host_disclosure.notes({
            "schema_version": 1,
            "host": "codex",
            "capabilities": {},
            hosts.CLI_FLAGS: {hosts.OUTPUT_SCHEMA: {
                "flag": "--output-schema", "advertised": True,
                "detail": "advertised", **verdict,
            }},
        })
        self.assertEqual(1, len(lines))
        self.assertIn("REFUTED by one launch", lines[0])
        self.assertIn("stderr only", lines[0])
        self.assertIn("unexpected argument", lines[0])
        self.assertNotIn("shape proven", lines[0])

    def test_a_slow_codex_stderr_only_failure_is_unmeasured(self):
        verdict = self._codex_prove(
            stderr="codex exited before emitting JSONL",
            elapsed_ms=shape_probe.SHAPE_PROOF_REFUTE_MS)
        self.assertEqual(hosts.SHAPE_UNMEASURED, verdict[hosts.SHAPE])
        self.assertIn("stderr only", verdict[hosts.SHAPE_DETAIL])

    def test_a_slow_codex_empty_failure_is_unmeasured(self):
        verdict = self._codex_prove(
            elapsed_ms=shape_probe.SHAPE_PROOF_REFUTE_MS)
        self.assertEqual(hosts.SHAPE_UNMEASURED, verdict[hosts.SHAPE])
        self.assertIn("no reply or structured error event",
                      verdict[hosts.SHAPE_DETAIL])

    def test_an_ok_codex_launch_is_proven(self):
        stdout = "\n".join(json.dumps(event) for event in (
            {"type": "thread.started", "thread_id": "shape-session"},
            {"type": "item.completed", "item": {
                "type": "agent_message", "text": '{"ok": true}'}},
            {"type": "turn.completed", "usage": {
                "input_tokens": 1, "cached_input_tokens": 0, "output_tokens": 1}},
        ))
        verdict = self._codex_prove(stdout=stdout, returncode=0)
        self.assertEqual(hosts.SHAPE_PROVEN, verdict[hosts.SHAPE])

    def test_a_codex_reply_envelope_on_failure_is_proven(self):
        stdout = json.dumps({
            "type": "item.completed",
            "item": {"type": "agent_message", "text": '{"partial": true}'},
        })
        verdict = self._codex_prove(stdout=stdout)
        self.assertEqual(hosts.SHAPE_PROVEN, verdict[hosts.SHAPE])

    def test_a_codex_structured_error_event_is_proven(self):
        stdout = json.dumps({"type": "error", "message": "tool execution failed"})
        verdict = self._codex_prove(stdout=stdout)
        self.assertEqual(hosts.SHAPE_PROVEN, verdict[hosts.SHAPE])

    # ---- #3958: the provider's structured schema refusal -----------------------

    _SCHEMA_REFUSAL = {"message": "Invalid schema for response_format 'codex_output_schema': "
                                  "In context=(), 'required' is required to be supplied",
                       "type": "invalid_request_error", "param": "text.format.schema",
                       "code": "invalid_json_schema"}

    def test_a_codex_structured_schema_refusal_alone_is_refuted(self):
        # The event alone, slow enough that every other rule would call it accepted.
        for event in ({"type": "turn.failed", "error": self._SCHEMA_REFUSAL},
                      {"type": "turn.failed",
                       "error": {"message": json.dumps({"error": self._SCHEMA_REFUSAL})}},
                      {"type": "error", "message": json.dumps({"error": self._SCHEMA_REFUSAL})}):
            with self.subTest(event=event["type"]):
                stdout = "\n".join(json.dumps(item) for item in (
                    {"type": "thread.started", "thread_id": "shape-session"}, event))
                verdict = self._codex_prove(
                    stdout=stdout, elapsed_ms=shape_probe.SHAPE_PROOF_REFUTE_MS * 10)
                self.assertEqual(hosts.SHAPE_REFUTED, verdict[hosts.SHAPE])
                self.assertIn("invalid_json_schema", verdict[hosts.SHAPE_DETAIL])

    def test_a_structured_refusal_is_not_taken_from_stderr(self):
        # Control: the same code on stderr only keeps the stderr rule (slow: unmeasured).
        verdict = self._codex_prove(stderr="error: invalid_json_schema",
                                    elapsed_ms=shape_probe.SHAPE_PROOF_REFUTE_MS)
        self.assertEqual(hosts.SHAPE_UNMEASURED, verdict[hosts.SHAPE])
        self.assertIn("stderr only", verdict[hosts.SHAPE_DETAIL])

    def test_another_structured_failure_still_proves_the_argv(self):
        stdout = json.dumps({"type": "turn.failed",
                             "error": {"message": "context window exceeded",
                                       "code": "context_length_exceeded"}})
        verdict = self._codex_prove(stdout=stdout)
        self.assertEqual(hosts.SHAPE_PROVEN, verdict[hosts.SHAPE])

    def test_the_refusal_reader_is_bounded_and_typed(self):
        refusal = shape_probe._schema_refusal
        self.assertTrue(refusal({"code": "invalid_json_schema"}))
        self.assertTrue(refusal({"error": {"code": "invalid_json_schema"}}))
        self.assertFalse(refusal({"code": "other"}))
        self.assertFalse(refusal(None))
        self.assertFalse(refusal(["invalid_json_schema"]))
        deep = {"code": "invalid_json_schema"}
        for _ in range(shape_probe._SCHEMA_REFUSAL_DEPTH + 1):
            deep = {"error": deep}
        self.assertFalse(refusal(deep))

    def test_the_refutation_detail_is_redacted(self):
        runner = _Runner(result=_failed("exit 1", stderr="key sk-ant-api03-AAAABBBBCCCCDDDD"))
        verdict = self._prove(runner)
        self.assertEqual(hosts.SHAPE_REFUTED, verdict[hosts.SHAPE])
        self.assertNotIn("sk-ant-", verdict[hosts.SHAPE_DETAIL])

    def test_a_slow_failure_is_the_cli_accepting_the_argv(self):
        # It got far enough to do work, so whatever went wrong is not the argv.
        runner = _Runner(result=_failed("fake-cli exited 1: the agent gave up"))
        verdict = self._prove(runner, elapsed_ms=shape_probe.SHAPE_PROOF_REFUTE_MS)
        self.assertEqual(hosts.SHAPE_PROVEN, verdict[hosts.SHAPE])

    def test_an_instant_failure_that_carries_an_envelope_accepts_the_argv(self):
        # The CLI printed something back: it parsed its argv, started, and then
        # failed for a reason of its own.
        runner = _Runner(result=_failed("fake-cli reported is_error", text='{"partial": 1}'))
        verdict = self._prove(runner, elapsed_ms=50)
        self.assertEqual(hosts.SHAPE_PROVEN, verdict[hosts.SHAPE])

    def test_a_host_class_failure_is_unmeasured(self):
        runner = _Runner(result=_failed("fake-cli exited 1: 403 Forbidden",
                                        host_error="provider.auth_error: 403 Forbidden"))
        verdict = self._prove(runner)
        self.assertEqual(hosts.SHAPE_UNMEASURED, verdict[hosts.SHAPE])
        self.assertEqual(outage.HOST_FAILURE,
                         runner.result.failure_class)      # really host-class
        self.assertIn("host", verdict[hosts.SHAPE_DETAIL])

    def test_a_timeout_is_unmeasured(self):
        runner = _Runner(result=_failed("fake-cli timed out after 30s"))
        verdict = self._prove(runner, elapsed_ms=30000)
        self.assertEqual(hosts.SHAPE_UNMEASURED, verdict[hosts.SHAPE])
        self.assertIn("timed out", verdict[hosts.SHAPE_DETAIL])

    def test_a_launch_refusal_is_unmeasured_however_it_arrives(self):
        # The suite's own guard, and it reaches a caller two ways: raised (the
        # kimi family re-raises it) or folded into a failed result's message
        # (claude and codex catch every Exception, as spec 4.4 requires).
        # Never an exception out of here: a structural refusal is a
        # measurement that was not made, not a run that ends.
        raised = _Runner(raises=base.LaunchRefused("no real CLI in the suite"))
        self.assertEqual(hosts.SHAPE_UNMEASURED, self._prove(raised)[hosts.SHAPE])
        folded = _Runner(result=_failed(
            "fake-cli launch raised LaunchRefused: no real CLI in the suite"))
        self.assertEqual(hosts.SHAPE_UNMEASURED, self._prove(folded)[hosts.SHAPE])

    def test_a_failure_that_never_reached_the_cli_is_unmeasured(self):
        # A family's own precondition fails instantly and entry-class, and
        # refuting the CLI's argv over it would be a measurement of this
        # driver, not of the CLI.
        runner = _Runner(result=_failed("ValueError: requires an explicit entry model"),
                         launch=False)
        verdict = self._prove(runner)
        self.assertEqual(hosts.SHAPE_UNMEASURED, verdict[hosts.SHAPE])
        self.assertIn("never started", verdict[hosts.SHAPE_DETAIL])

    def test_a_family_that_declares_no_flag_is_unmeasured_and_launches_nothing(self):
        class Bare(_Runner):
            OUTPUT_SCHEMA_FLAG = ()
        runner = Bare()
        verdict = self._prove(runner)
        self.assertEqual(hosts.SHAPE_UNMEASURED, verdict[hosts.SHAPE])
        self.assertEqual([], runner.entries)

    def test_an_entry_with_no_schema_is_unmeasured_and_launches_nothing(self):
        runner = _Runner(result=_ok())
        verdict = self._prove(runner, entry={"id": "x", "prompt": "p"})
        self.assertEqual(hosts.SHAPE_UNMEASURED, verdict[hosts.SHAPE])
        self.assertEqual([], runner.entries)

    # ---- the entry, and the launch ----------------------------------------

    def test_the_probe_entry_clones_the_cells_binding(self):
        # This is what makes the measurement a measurement: the probe goes out
        # under the same registered shell, the same enforcement posture and
        # the same model a real entry will. A bare unenforced entry was
        # refused by codex for want of a model and a shell before it ever
        # reached its CLI, so that family could never be measured at all.
        with tempfile.TemporaryDirectory() as run_dir:
            entry = shape_probe.probe_entry(CELL, run_dir)
            self.assertEqual(shape_probe.PROBE_ENTRY_ID, entry["id"])
            self.assertEqual(CELL["agent"], entry["agent"])
            self.assertEqual(CELL["enforced"], entry["enforced"])
            self.assertEqual(CELL["model"], entry["model"])
            self.assertEqual("return_json", entry["delivery"])
            self.assertEqual(shape_probe.PROBE_PROMPT, entry["prompt"])
            # ...but NOT the cell's schema, and NOT the cell's out_file
            self.assertNotEqual(CELL["output_schema"], entry["output_schema"])
            self.assertTrue(entry["out_file"].startswith(run_dir + os.sep))
            self.assertFalse(os.path.exists(entry["out_file"]))

    def test_the_probes_out_file_is_never_in_the_batchs_write_allowlist(self):
        # A probe that wrote anything would be a probe with a side effect. The
        # entry id is not one the loop armed, so the write guard denies it --
        # the correct outcome rather than an accident.
        import scripts.write_guard_hook as write_guard_hook
        with tempfile.TemporaryDirectory() as run_dir:
            entry = shape_probe.probe_entry(CELL, run_dir)
            granted = write_guard_hook.allowlist_from_plan([CELL])
            self.assertNotIn(entry["id"], granted)
            self.assertNotIn(entry["out_file"],
                             write_guard_hook.union_paths(granted))

    def test_the_probe_schema_is_one_panopticon_publishes(self):
        import scripts.runners.schema as schema_rules
        with tempfile.TemporaryDirectory() as run_dir:
            entry = shape_probe.probe_entry(CELL, run_dir)
        self.assertIsNotNone(schema_rules.published_schema(entry["output_schema"]),
                             "the probe schema must be inside skill/reference/")

    def test_an_unpublished_probe_schema_builds_no_entry_at_all(self):
        with mock.patch.object(shape_probe.runners_schema, "published_schema",
                               return_value=None):
            self.assertIsNone(shape_probe.probe_entry(CELL, "/run"))

    def test_the_argv_carries_the_schema_the_way_this_family_takes_it(self):
        # claude takes the schema's TEXT, codex its PATH, and the probe must
        # go through the same `schema_argv` a real entry does -- otherwise it
        # proves a shape no entry will ever launch with.
        inline = _Runner(result=_ok(), inline=True)
        self._prove(inline)
        self.assertIn("--json-schema", inline.argv[0])
        handed = inline.argv[0][inline.argv[0].index("--json-schema") + 1]
        self.assertIn('"ok"', handed)                      # the schema TEXT
        by_path = _Runner(result=_ok(), inline=False)
        self._prove(by_path)
        handed = by_path.argv[0][by_path.argv[0].index("--json-schema") + 1]
        self.assertTrue(os.path.isfile(handed))            # the schema PATH

    def test_the_launch_is_bounded_and_the_bounds_are_put_back(self):
        # One turn and thirty seconds for THIS launch, and not a character of
        # it for the batch the loop is about to run: a probe that left
        # max_turns at 1 would cap every cell of the run at one turn.
        runner = _Runner(result=_ok())
        runner.max_turns, runner.entry_timeout = 60, 1800
        self._prove(runner)
        self.assertEqual([(shape_probe.PROBE_MAX_TURNS,
                           shape_probe.PROBE_ENTRY_TIMEOUT)], runner.bounds)
        self.assertEqual((60, 1800), (runner.max_turns, runner.entry_timeout))

    def test_the_bounds_are_put_back_even_when_the_launch_raises(self):
        runner = _Runner(raises=base.LaunchRefused("no"))
        runner.max_turns, runner.entry_timeout = 60, 1800
        self._prove(runner)
        self.assertEqual((60, 1800), (runner.max_turns, runner.entry_timeout))

    def test_the_injected_launcher_is_restored(self):
        # The probe wraps it to see whether the CLI really started; the loop
        # then launches the whole batch through the same attribute.
        runner = _Runner(result=_ok())
        launcher = runner.runner
        self._prove(runner)
        self.assertIs(launcher, runner.runner)

    def test_the_env_is_handed_through_untouched(self):
        runner = _Runner(result=_ok())
        env = {base.ENV_ENTRY_ID: shape_probe.PROBE_ENTRY_ID,
               base.ENV_WRITE_ALLOWLIST: "/run/write-allowlist.json",
               base.ENV_READ_SCOPE: "/run/read-scope.json"}
        self._prove(runner, env=env)
        self.assertEqual(env, runner.env[0])

    def test_the_spend_is_recorded_in_the_detail_not_in_a_ledger_row(self):
        # ruling 5: a ledger row would be counted as a cell by usage.json.
        runner = _Runner(result=_ok(usage={"input_tokens": 31, "output_tokens": 7},
                                    cost=0.0004))
        detail = self._prove(runner)[hosts.SHAPE_DETAIL]
        self.assertIn("31", detail)
        self.assertIn("7", detail)
        self.assertIn("0.0004", detail)


# #3972: agy 1.6.1 refuses a --json-schema at once, on stderr, with no JSON envelope.
AGY_REFUSAL = ('Error: invalid --json-schema: invalid JSON Schema standard validation: '
               '"schema://schema.json#" is not valid against metaschema: jsonschema '
               "validation failed with 'http://json-schema.org/draft-07/schema#'")


def _stderr_copy(error, stderr):
    """A failure whose `host_error` is the family's copy of stderr, as
    `runners.agy.parse_envelope` builds one when stdout holds no JSON envelope."""
    import dataclasses
    return dataclasses.replace(_failed(error, host_error=stderr, stderr=stderr),
                               host_error_from_stderr=True)


class AStderrCopyIsNotAnEnvelopeTest(unittest.TestCase):
    """#3972: outside codex, a stderr copy in `host_error` was read as an error event,
    so a CLI refusing the schema on its argv was reported as having accepted it."""

    def _prove(self, runner, elapsed_ms=70, host="agy", **kw):
        return ShapeProofTest._prove(self, runner, elapsed_ms=elapsed_ms, host=host, **kw)

    def test_agys_schema_refusal_is_refuted_and_says_so(self):
        runner = _Runner(result=_stderr_copy("agy -p exited 1: " + AGY_REFUSAL, AGY_REFUSAL))
        verdict = self._prove(runner)
        self.assertEqual(hosts.SHAPE_REFUTED, verdict[hosts.SHAPE])
        detail = verdict[hosts.SHAPE_DETAIL]
        self.assertIn("refused the schema", detail)
        self.assertNotIn("accepted", detail)
        self.assertIn("invalid --json-schema", detail)

    def test_the_cli_refusing_its_schema_flag_is_refuted_however_long_it_took(self):
        runner = _Runner(result=_stderr_copy("agy -p exited 1: " + AGY_REFUSAL, AGY_REFUSAL))
        verdict = self._prove(runner, elapsed_ms=shape_probe.SHAPE_PROOF_REFUTE_MS * 5)
        self.assertEqual(hosts.SHAPE_REFUTED, verdict[hosts.SHAPE])

    def test_through_agys_own_envelope_parser(self):
        import scripts.runners.agy as agy_runner
        result = agy_runner.parse_envelope("", 1, AGY_REFUSAL + "\n",
                                           entry_id=shape_probe.PROBE_ENTRY_ID)
        self.assertTrue(result.host_error_from_stderr)            # what made it look accepted
        verdict = self._prove(_Runner(result=result))
        self.assertEqual(hosts.SHAPE_REFUTED, verdict[hosts.SHAPE])

    def test_a_fast_stderr_copy_without_a_known_refusal_is_refuted_on_any_host(self):
        for host in ("agy", "fake", "gemini"):
            with self.subTest(host=host):
                runner = _Runner(result=_stderr_copy("exited 1: usage error",
                                                     "Error: unknown flag --frobnicate"))
                verdict = self._prove(runner, host=host)
                self.assertEqual(hosts.SHAPE_REFUTED, verdict[hosts.SHAPE])
                self.assertNotIn("accepted", verdict[hosts.SHAPE_DETAIL])

    def test_a_slow_stderr_copy_keeps_the_hosts_existing_rule(self):
        # Outside codex, a launch that took the full threshold got far enough to work.
        runner = _Runner(result=_stderr_copy("exited 1: the agent gave up",
                                             "Error: the agent gave up"))
        verdict = self._prove(runner, elapsed_ms=shape_probe.SHAPE_PROOF_REFUTE_MS)
        self.assertEqual(hosts.SHAPE_PROVEN, verdict[hosts.SHAPE])

    def test_a_structured_error_event_still_proves_the_argv(self):
        # Control: a host_error the family parsed from its own envelope is an envelope.
        runner = _Runner(result=_failed("exited 1: context window exceeded",
                                        host_error="context window exceeded"))
        verdict = self._prove(runner)
        self.assertEqual(hosts.SHAPE_PROVEN, verdict[hosts.SHAPE])

    def test_the_cli_refusal_reader_is_line_anchored_bounded_and_typed(self):
        refusal = shape_probe._cli_schema_refusal
        self.assertTrue(refusal("Error: invalid --json-schema: x"))
        self.assertTrue(refusal("ERROR: INVALID --JSON-SCHEMA: x"))
        self.assertTrue(refusal("invalid --json-schema: x"))
        self.assertTrue(refusal("warming up\nError: invalid --json-schema: x"))
        self.assertFalse(refusal("--json-schema is fine"))
        self.assertFalse(refusal("warning: an earlier run said invalid --json-schema"))
        self.assertFalse(refusal('{"error": "quoting \'invalid --json-schema\'"}'))
        self.assertFalse(refusal(None))
        self.assertFalse(refusal(["invalid --json-schema"]))
        self.assertFalse(refusal("x" * 100000 + "\nError: invalid --json-schema"))   # bounded

    # ---- which source holds the CLI's own line, per family -------------------

    def test_a_refusal_past_the_stderr_head_is_found_in_agys_full_copy(self):
        import scripts.runners.agy as agy_runner
        stderr = "W" * 350 + "\n" + AGY_REFUSAL.upper() + "\n"
        result = agy_runner.parse_envelope("", 1, stderr, entry_id=shape_probe.PROBE_ENTRY_ID)
        self.assertNotIn("INVALID --JSON-SCHEMA", result.stderr)      # the 200-char head
        self.assertIn("INVALID --JSON-SCHEMA", result.host_error)     # the full copy
        verdict = self._prove(_Runner(result=result),
                              elapsed_ms=shape_probe.SHAPE_PROOF_REFUTE_MS * 2)
        self.assertEqual(hosts.SHAPE_REFUTED, verdict[hosts.SHAPE])

    def test_a_claude_stderr_only_refusal_is_found_in_its_stderr(self):
        import scripts.runners.claude as claude_runner
        result = claude_runner.Runner().parse_envelope(
            shape_probe.PROBE_ENTRY_ID, "", 1, "Error: invalid --json-schema: bad keyword\n")
        self.assertIsNone(result.host_error)
        verdict = self._prove(_Runner(result=result), host="claude",
                              elapsed_ms=shape_probe.SHAPE_PROOF_REFUTE_MS * 2)
        self.assertEqual(hosts.SHAPE_REFUTED, verdict[hosts.SHAPE])

    def test_a_codex_stderr_copy_refusal_is_found_in_its_full_copy(self):
        verdict = ShapeProofTest._codex_prove(
            self, stderr="X" * 300 + "\nerror: invalid --json-schema: unsupported\n",
            elapsed_ms=shape_probe.SHAPE_PROOF_REFUTE_MS * 2)
        self.assertEqual(hosts.SHAPE_REFUTED, verdict[hosts.SHAPE])

    def test_the_host_class_still_answers_first(self):
        runner = _Runner(result=_stderr_copy("agy -p exited 1: quota exhausted", AGY_REFUSAL))
        runner.result.failure_class = outage.HOST_FAILURE
        verdict = self._prove(runner)
        self.assertEqual(hosts.SHAPE_UNMEASURED, verdict[hosts.SHAPE])

    # ---- what quotes the phrase but is not the CLI refusing this launch -------

    def test_an_agent_reply_quoting_the_phrase_keeps_proving(self):
        import scripts.runners.claude as claude_runner
        envelope = json.dumps({"type": "result", "is_error": True,
                               "result": "Error: invalid --json-schema was in my notes"})
        result = claude_runner.Runner().parse_envelope(
            shape_probe.PROBE_ENTRY_ID, envelope, 1, None)
        self.assertIn("invalid --json-schema", result.error)          # the reply, copied
        # A launch that ran: as on base, it proves (the phrase in `error` is the agent's).
        verdict = self._prove(_Runner(result=result), host="claude",
                              elapsed_ms=shape_probe.SHAPE_PROOF_REFUTE_MS)
        self.assertEqual(hosts.SHAPE_PROVEN, verdict[hosts.SHAPE])

    def test_a_structured_error_quoting_the_phrase_keeps_proving(self):
        import scripts.runners.agy as agy_runner
        raw = json.dumps({"status": "ERROR", "error": "Context window exceeded while "
                          "rendering a diagnostic quoting 'invalid --json-schema'"})
        result = agy_runner.parse_envelope(raw, 1, "", entry_id=shape_probe.PROBE_ENTRY_ID)
        verdict = self._prove(_Runner(result=result))
        self.assertEqual(hosts.SHAPE_PROVEN, verdict[hosts.SHAPE])

    def test_a_timeout_or_quota_diagnostic_quoting_it_stays_unmeasured(self):
        quoting = "Error: invalid --json-schema (from an earlier launch)"
        timeout = _stderr_copy("agy -p timed out after 30s", quoting)
        quota = _stderr_copy("agy -p exited 1: 429 quota exhausted", quoting)
        quota.failure_class = outage.HOST_FAILURE
        for name, result in (("timeout", timeout), ("quota", quota)):
            with self.subTest(name):
                verdict = self._prove(_Runner(result=result))
                self.assertEqual(hosts.SHAPE_UNMEASURED, verdict[hosts.SHAPE])

    def test_a_mention_that_does_not_start_a_line_is_not_a_refusal(self):
        runner = _Runner(result=_stderr_copy(
            "agy -p exited 1: the agent gave up",
            "warning: a previous run said invalid --json-schema; carrying on"))
        verdict = self._prove(runner, elapsed_ms=shape_probe.SHAPE_PROOF_REFUTE_MS)
        self.assertEqual(hosts.SHAPE_PROVEN, verdict[hosts.SHAPE])

    # ---- a real envelope beside stderr is still an envelope -------------------

    def test_a_reply_with_copied_stderr_keeps_proving(self):
        import dataclasses
        result = dataclasses.replace(_stderr_copy("agy -p exited 1: x", AGY_REFUSAL),
                                     text='{"ok": true}')
        verdict = self._prove(_Runner(result=result))
        self.assertEqual(hosts.SHAPE_PROVEN, verdict[hosts.SHAPE])

    def test_a_structured_error_event_with_stderr_keeps_proving(self):
        runner = _Runner(result=_failed("exited 1: context window exceeded",
                                        host_error="context window exceeded",
                                        stderr=AGY_REFUSAL))
        verdict = self._prove(runner)
        self.assertEqual(hosts.SHAPE_PROVEN, verdict[hosts.SHAPE])


class TheRefusalCountsOnlyAsTheCLIsOwnLineTest(unittest.TestCase):
    """#3972, last round: a parsed failure envelope, the scan window's edges, the
    option name's end, an indented quotation, and the answers that come first."""

    def _prove(self, runner, elapsed_ms=3000, host="agy", **kw):
        return ShapeProofTest._prove(self, runner, elapsed_ms=elapsed_ms, host=host, **kw)

    QUOTED = "Error: invalid --json-schema: from an earlier launch\n"

    def test_a_parsed_claude_failure_envelope_keeps_proving(self):
        import scripts.runners.claude as claude_runner
        envelope = json.dumps({"type": "result", "is_error": True,
                               "result": "Context window exceeded after the agent ran",
                               "usage": {"input_tokens": 7, "output_tokens": 0}})
        result = claude_runner.Runner().parse_envelope(
            shape_probe.PROBE_ENTRY_ID, envelope, 1, self.QUOTED)
        self.assertEqual(("", None, True), (result.text, result.host_error,
                                            result.envelope_parsed))   # text cleared
        verdict = self._prove(_Runner(result=result), host="claude")
        self.assertEqual(hosts.SHAPE_PROVEN, verdict[hosts.SHAPE])

    def test_a_parsed_agy_error_envelope_keeps_proving(self):
        import scripts.runners.agy as agy_runner
        raw = json.dumps({"status": "ERROR", "conversation_id": "c-1",
                          "usage": {"input_tokens": 7, "output_tokens": 0}})
        result = agy_runner.parse_envelope(raw, 1, self.QUOTED,
                                           entry_id=shape_probe.PROBE_ENTRY_ID)
        self.assertTrue(result.host_error_from_stderr)     # only the stderr copy is left
        self.assertTrue(result.envelope_parsed)
        verdict = self._prove(_Runner(result=result))
        self.assertEqual(hosts.SHAPE_PROVEN, verdict[hosts.SHAPE])

    def test_no_envelope_through_the_parsers_still_says_none_was_parsed(self):
        import scripts.runners.agy as agy_runner
        import scripts.runners.claude as claude_runner
        self.assertFalse(agy_runner.parse_envelope(
            "", 1, self.QUOTED, entry_id="x").envelope_parsed)
        self.assertFalse(claude_runner.Runner().parse_envelope(
            "x", "", 1, self.QUOTED).envelope_parsed)

    def test_the_window_edges(self):
        refusal = shape_probe._cli_schema_refusal
        line = "Error: invalid --json-schema: x"
        window = shape_probe._CLI_REFUSAL_SCAN
        for start, found in ((3000, True), (window - 1, True), (window, False),
                             (5000, False)):
            with self.subTest(start=start):
                text = "X" * (start - 1) + "\n" + line
                self.assertEqual(start, text.index(line))
                self.assertIs(found, refusal(text))

    def test_a_token_the_window_would_cut_is_read_whole(self):
        refusal = shape_probe._cli_schema_refusal
        window = shape_probe._CLI_REFUSAL_SCAN
        for token in ("invalid --json-schemas", "invalid --json-schemaX"):
            with self.subTest(token=token):
                start = window - len(token) + 1            # its last character past the edge
                text = "X" * (start - 1) + "\n" + token + " is a separate option"
                self.assertEqual(window, text.index(token) + len(token) - 1)
                self.assertFalse(refusal(text))

    def test_the_option_name_must_end_where_the_flag_does(self):
        refusal = shape_probe._cli_schema_refusal
        for text, found in (("Error: invalid --json-schema-file: old config", False),
                            ("Error: invalid --json-schema-format", False),
                            ("invalid --json-schemas", False),
                            ("Error: invalid --json-schema", True),
                            ("Error: invalid --json-schema: x", True),
                            ("Error: invalid --json-schema=x", True),
                            ("Error: invalid --json-schema x", True)):
            with self.subTest(text=text):
                self.assertIs(found, refusal(text))

    def test_an_indented_quotation_is_not_a_refusal(self):
        stderr = ("Warning: retained diagnostic from a previous launch\n"
                  "  Error: invalid --json-schema\n"
                  "connection reset by peer\n")
        self.assertFalse(shape_probe._cli_schema_refusal(stderr))
        verdict = self._prove(_Runner(result=_stderr_copy(
            "agy -p exited 1: connection reset by peer", stderr)), elapsed_ms=3500)
        self.assertEqual(hosts.SHAPE_PROVEN, verdict[hosts.SHAPE])

    def test_a_refused_launch_whose_stderr_carries_the_refusal_stays_unmeasured(self):
        result = _stderr_copy("fake-cli launch raised LaunchRefused: no real CLI",
                              AGY_REFUSAL)
        verdict = self._prove(_Runner(result=result), elapsed_ms=70)
        self.assertEqual(hosts.SHAPE_UNMEASURED, verdict[hosts.SHAPE])

    def test_a_never_started_launch_whose_stderr_carries_the_refusal_stays_unmeasured(self):
        result = _stderr_copy("ValueError: requires an explicit entry model", AGY_REFUSAL)
        verdict = self._prove(_Runner(result=result, launch=False), elapsed_ms=70)
        self.assertEqual(hosts.SHAPE_UNMEASURED, verdict[hosts.SHAPE])
        self.assertIn("never started", verdict[hosts.SHAPE_DETAIL])


class AParsedEnvelopeProvesAtAnyDurationTest(unittest.TestCase):
    """#3972, review fixes: a parsed failure envelope is proof that the CLI took its argv
    at 70 ms as at 3 s; an indented first line of a stderr copy stays a quotation; codex
    events skip the refusal check."""

    def _prove(self, runner, elapsed_ms=70, host="agy", **kw):
        return ShapeProofTest._prove(self, runner, elapsed_ms=elapsed_ms, host=host, **kw)

    def test_a_fast_parsed_agy_error_envelope_proves(self):
        import scripts.runners.agy as agy_runner
        raw = json.dumps({"status": "ERROR", "conversation_id": "c-1",
                          "usage": {"input_tokens": 7}})
        for stderr in ("Warning: deprecated config key\n",
                       "Error: invalid --json-schema: from an earlier launch\n"):
            with self.subTest(stderr=stderr):
                result = agy_runner.parse_envelope(raw, 1, stderr,
                                                   entry_id=shape_probe.PROBE_ENTRY_ID)
                self.assertTrue(result.envelope_parsed and result.host_error_from_stderr)
                verdict = self._prove(_Runner(result=result))
                self.assertEqual(hosts.SHAPE_PROVEN, verdict[hosts.SHAPE])

    def test_a_fast_parsed_claude_failure_envelope_proves(self):
        import scripts.runners.claude as claude_runner
        envelope = json.dumps({"type": "result", "is_error": True,
                               "result": "Context window exceeded after the agent ran",
                               "usage": {"input_tokens": 7, "output_tokens": 0}})
        result = claude_runner.Runner().parse_envelope(
            shape_probe.PROBE_ENTRY_ID, envelope, 1,
            "Error: invalid --json-schema: from an earlier launch\n")
        self.assertEqual(("", True), (result.text, result.envelope_parsed))
        verdict = self._prove(_Runner(result=result), host="claude")
        self.assertEqual(hosts.SHAPE_PROVEN, verdict[hosts.SHAPE])

    def test_an_indented_first_line_survives_agys_stderr_copy(self):
        import scripts.runners.agy as agy_runner
        stderr = ("    Error: invalid --json-schema (quoted from an earlier launch)\n"
                  "connection reset by peer\n")
        result = agy_runner.parse_envelope("", 1, stderr, entry_id=shape_probe.PROBE_ENTRY_ID)
        self.assertTrue(result.host_error.startswith("    Error:"))   # the indent is kept
        verdict = self._prove(_Runner(result=result), elapsed_ms=3500)
        self.assertEqual(hosts.SHAPE_PROVEN, verdict[hosts.SHAPE])

    def test_codex_events_skip_the_refusal_check(self):
        # Parsed JSONL events, no structured error event, a refusal line on stderr: not
        # refuted (codex's own stderr-only rule leaves a slow one unmeasured, as on base).
        stdout = json.dumps({"type": "thread.started", "thread_id": "t-1"})
        verdict = ShapeProofTest._codex_prove(
            self, stdout=stdout, stderr="Error: invalid --json-schema: from before\n",
            elapsed_ms=shape_probe.SHAPE_PROOF_REFUTE_MS * 2)
        self.assertEqual(hosts.SHAPE_UNMEASURED, verdict[hosts.SHAPE])     # as on base

    def test_codex_events_alone_do_not_prove_a_failed_launch(self):
        # Choice (a): codex keeps its narrower rule. Events, no reply, no error event, no
        # stderr, slow: unmeasured, as on base -- an event is not proof for codex.
        stdout = json.dumps({"type": "thread.started", "thread_id": "t-1"})
        verdict = ShapeProofTest._codex_prove(
            self, stdout=stdout, stderr="", elapsed_ms=shape_probe.SHAPE_PROOF_REFUTE_MS * 2)
        self.assertEqual(hosts.SHAPE_UNMEASURED, verdict[hosts.SHAPE])

    INDENTED = ("    Error: invalid --json-schema (quoted from an earlier launch)\n"
                "connection reset by peer\n")

    def test_an_indented_first_line_survives_claudes_stderr_head(self):
        import scripts.runners.claude as claude_runner
        result = claude_runner.Runner().parse_envelope(
            shape_probe.PROBE_ENTRY_ID, "", 1, self.INDENTED)
        self.assertTrue(result.stderr.startswith("    Error:"))       # the indent is kept
        verdict = self._prove(_Runner(result=result), host="claude", elapsed_ms=3500)
        self.assertEqual(hosts.SHAPE_PROVEN, verdict[hosts.SHAPE])

    def test_an_indented_first_line_survives_codexs_stderr_copy(self):
        verdict = ShapeProofTest._codex_prove(
            self, stderr=self.INDENTED, elapsed_ms=shape_probe.SHAPE_PROOF_REFUTE_MS * 2)
        self.assertEqual(hosts.SHAPE_UNMEASURED, verdict[hosts.SHAPE])     # not a refusal

"""`devtools/round_3871.py`, the owner's capture for #3871 part 2, against a
fake agy. No live CLI: every launch goes to a function here.

The fake behaves as agy was measured to (#3872): a `-p` prompt is cut at 192,000
bytes without an error. On stdin it is made to cut the same way, so the test
shows the summary reports a cut; what the real CLI does there is the capture's
question, not this file's."""
import contextlib
import importlib.util
import io
import json
import os
import re
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import scripts.dispatch as dispatch
import scripts.prompt_budget as prompt_budget
import scripts.runners.agy as agy_runner
import scripts.runners.agy_home as agy_home
from tests.runners.test_agy import ENVELOPE, _args

ROUND = Path(__file__).resolve().parents[2] / "devtools" / "round_3871.py"
CONVERSATION = "2c8d8cf2-070f-416c-90bf-5a1983debf98"


def _load():
    spec = importlib.util.spec_from_file_location("round_3871", ROUND)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _markers(text):
    return re.findall(r"(?:KESTREL|OSPREY)-[0-9A-F]{8}", text)


class FakeAgy:
    """Answers the preflight as a signed-in agy does, then each check."""

    CUT = prompt_budget.AGY_PROMPT_CUT_BYTES

    def __init__(self, home):
        self.home, self.calls = home, []

    def reply(self, prompt, schema):
        seen = prompt[:self.CUT]
        found = _markers(seen)
        text = " ".join(found) + ("" if len(prompt) <= self.CUT
                                  else " <truncated %d bytes>" % (len(prompt) - self.CUT))
        payload = {"conversation_id": CONVERSATION, "status": "SUCCESS", "response": text,
                   "duration_seconds": 3.5, "num_turns": 1,
                   "usage": {"input_tokens": len(seen) // 4, "output_tokens": 9}}
        if schema:
            payload["structured_output"] = {"first": found[0] if found else "",
                                            "last": found[1] if len(found) > 1 else ""}
            payload["json_schema"] = json.loads(schema)
        return payload

    def __call__(self, cmd, **kw):
        args = _args(cmd)
        if args == ["agents"]:
            gdir = cmd[2]
            log_dir = os.path.join(gdir, "antigravity-cli", "log")
            os.makedirs(log_dir, exist_ok=True)
            with open(os.path.join(log_dir, "cli-20261212_000000.log"), "w",
                      encoding="utf-8") as fh:
                fh.write("I1212 hooks_manager.go:54] %s\n" % agy_home.HOOK_LOAD_PROOF)
            names = sorted(agy_home.expected_agents(os.path.dirname(gdir)))
            return subprocess.CompletedProcess(cmd, 0, stdout="\n".join(names) + "\n", stderr="")
        if args[-2:] == ["-p", agy_runner.PREFLIGHT_PROMPT]:
            return subprocess.CompletedProcess(cmd, 0, stdout=ENVELOPE, stderr="")
        self.calls.append({"args": args, "input": kw.get("input"), "timeout": kw.get("timeout"),
                           "env": kw.get("env"), "cwd": kw.get("cwd")})
        schema = args[args.index("--json-schema") + 1] if "--json-schema" in args else None
        if "-p" in args:
            payload = self.reply(args[args.index("-p") + 1], schema)
            return subprocess.CompletedProcess(cmd, 0, stdout=json.dumps(payload), stderr="")
        message = json.loads(kw["input"])
        prompt = message["message"]["content"]
        events = [
            {"event": "init", "conversation_id": CONVERSATION,
             "init": {"cwd": kw.get("cwd"), "tools": ["read_file"], "model": "gemini-4-carbon",
                      "permission_mode": "request-review"}},
            # An event that echoes the whole prompt: both markers are in it.
            {"event": "step_update",
             "step_update": {"conversation_id": CONVERSATION, "step_index": 0, "state": "DONE",
                             "step_type": "user_input", "text_delta": prompt,
                             "subagent_info": {"subagents": [{
                                 "log_uri": "file://%s/.gemini/log/x.log" % self.home,
                                 "workspace_uris": ["file:///Users/someone/work"]}]}}},
            {"event": "result", "result": self.reply(prompt, schema)},
        ]
        return subprocess.CompletedProcess(
            cmd, 0, stdout="".join(json.dumps(e) + "\n" for e in events),
            stderr="note for someone@example.com\n")


class _RoundCase(unittest.TestCase):

    def setUp(self):
        self.round = _load()
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = os.path.realpath(self.tmp.name)
        self.agents = os.path.join(self.root, "agents")
        dispatch.emit_host_agents("agy", self.agents)
        self.out = os.path.join(self.root, "evidence")
        self.fake = FakeAgy(os.path.expanduser("~"))

    def go(self, *argv, platform="darwin"):
        stdout = io.StringIO()
        with mock.patch.object(prompt_budget, "platform", return_value=platform), \
                mock.patch.dict(os.environ, {"PANOPTICON_STATE_DIR": os.path.join(self.root, "st")}), \
                contextlib.redirect_stdout(stdout):
            code = self.round.main(["--registration-dir", self.agents, "--out", self.out, *argv],
                                   launcher=self.fake)
        return code, stdout.getvalue()

    def rows(self):
        with open(os.path.join(self.out, "summary.json"), encoding="utf-8") as fh:
            return {row["check"]: row for row in json.load(fh)}


class TestWithoutRunNothingIsLaunched(_RoundCase):

    def test_the_plan_is_printed_and_no_launcher_is_called(self):
        def never(*_a, **_k):
            raise AssertionError("launched without --run")
        self.fake = never
        code, text = self.go()
        self.assertEqual(0, code)
        self.assertIn("5 check turns, plus the runner's own preflight", text)
        self.assertIn("gemini-4-carbon", text)
        for size in ("180222 bytes", "300142 bytes", "180224 bytes"):
            self.assertIn(size, text)
        self.assertIn("Nothing was launched", text)
        self.assertFalse(os.path.exists(self.out))


class TestTheFiveChecks(_RoundCase):

    def setUp(self):
        super().setUp()
        self.code, self.text = self.go("--run", "--timeout", "77")

    def test_five_launches_after_the_preflight_each_with_the_time_limit(self):
        self.assertEqual(5, len(self.fake.calls))
        self.assertEqual({77}, {c["timeout"] for c in self.fake.calls})

    def test_the_stdin_checks_put_no_prompt_on_the_command_line(self):
        c1, c2, c3, c4, c5 = self.fake.calls
        for call in (c1, c2, c3, c5):
            args = call["args"]
            self.assertNotIn("-p", args)
            self.assertEqual("stream-json", args[args.index("--output-format") + 1])
            self.assertEqual("stream-json", args[args.index("--input-format") + 1])
            self.assertLess(max(len(a) for a in args), 8 * 1024)
            line = call["input"]
            self.assertTrue(line.endswith("\n") and line.count("\n") == 1)
            self.assertEqual(["event", "message"], sorted(json.loads(line)))
        self.assertIsNone(c4["input"])
        self.assertEqual("json", c4["args"][c4["args"].index("--output-format") + 1])

    def test_c4_and_c5_carry_the_shipped_agent_and_schema(self):
        _c1, _c2, c3, c4, c5 = self.fake.calls
        shipped = agy_runner.Runner("agy")._schema_argv({"output_schema": os.path.join(
            os.path.dirname(dispatch.__file__), os.pardir, "reference",
            "verdict-bundle-schema.json")})[1]
        for call in (c4, c5):
            args = call["args"]
            self.assertEqual("panopticon-domain-advisor", args[args.index("--agent") + 1])
            self.assertEqual(shipped, args[args.index("--json-schema") + 1])
            self.assertEqual(["gemini-4-carbon", "high"],
                             [args[args.index("--model") + 1], args[args.index("--effort") + 1]])
        self.assertNotIn("--agent", c3["args"])
        # The same argv but for the channel: C5 is C4 moved to stdin.
        prompt = c4["args"][c4["args"].index("-p") + 1]
        self.assertEqual(prompt_budget.AGY_MACOS_ARGV_BUDGET_BYTES, len(prompt.encode()))
        moved = [a for a in c4["args"] if a not in ("-p", prompt)]
        moved[moved.index("--output-format") + 1] = "stream-json"
        self.assertEqual(sorted(moved + ["--input-format", "stream-json"]), sorted(c5["args"]))
        self.assertEqual(len(prompt.encode()),
                         len(json.loads(c5["input"])["message"]["content"].encode()))

    def test_the_child_environment_and_directory_are_the_runners(self):
        for call in self.fake.calls:
            self.assertEqual("1", call["env"].get("NO_COLOR"))
            self.assertNotIn(agy_home.KEY_ENV, call["env"])
            self.assertTrue(call["cwd"].endswith(os.sep + agy_home.WORKSPACE_DIR))

    def test_the_summary_reports_each_check(self):
        rows = self.rows()
        self.assertEqual(["c1", "c2", "c3", "c4", "c5"], sorted(rows))
        for name in ("c1", "c3", "c4", "c5"):
            self.assertTrue(rows[name]["first"] and rows[name]["last"], name)
            self.assertFalse(rows[name]["truncated"])
            self.assertEqual(0, rows[name]["exit"])
        self.assertEqual(180222, rows["c1"]["prompt_bytes"])
        self.assertGreater(rows["c1"]["sent_bytes"], rows["c1"]["prompt_bytes"])
        self.assertFalse(rows["c1"]["structured"])
        self.assertTrue(rows["c3"]["structured"] and rows["c5"]["structured"])
        self.assertEqual("gemini-4-carbon", rows["c5"]["model_reported"])
        self.assertIsNone(rows["c4"]["model_reported"])
        self.assertEqual({"init": 1, "result": 1, "step_update": 1}, rows["c1"]["events"])
        self.assertEqual(45055, rows["c1"]["input_tokens"])

    def test_a_cut_prompt_is_reported_though_an_event_echoed_both_markers(self):
        """C2's `step_update` holds the whole prompt. Only the `result` is judged."""
        row = self.rows()["c2"]
        self.assertTrue(row["first"])
        self.assertFalse(row["last"])
        self.assertTrue(row["truncated"])
        self.assertEqual("<truncated 108142 bytes>", row["truncated_text"])
        self.assertEqual(1, self.code)
        self.assertIn("C2  stdin, over the `-p` cut", self.text)
        self.assertIn("first marker: yes, last marker: NO", self.text)
        self.assertIn("==== #3871 part 2 capture: paste from here ====", self.text)

    def test_the_evidence_is_private_and_outside_the_repo(self):
        self.assertEqual(0o700, stat.S_IMODE(os.stat(self.out).st_mode))
        for name in os.listdir(self.out):
            path = os.path.join(self.out, name)
            if os.path.isfile(path):
                self.assertEqual(0o600, stat.S_IMODE(os.stat(path).st_mode), name)
        for name in ("c1", "c2", "c3", "c5"):
            self.assertTrue(os.path.isfile(os.path.join(self.out, name + ".raw.ndjson")))
            self.assertTrue(os.path.isfile(os.path.join(self.out, name + ".clean.ndjson")))

    def test_the_cleaned_stream_has_no_id_path_user_or_pad_text(self):
        with open(os.path.join(self.out, "c3.raw.ndjson"), encoding="utf-8") as fh:
            raw = fh.read()
        with open(os.path.join(self.out, "c3.clean.ndjson"), encoding="utf-8") as fh:
            clean = fh.read()
        self.assertIn(CONVERSATION, raw)
        self.assertIn("/tmp/panopticon-agy-", raw)          # the run's own directory
        for private in (CONVERSATION, "/tmp/", os.path.expanduser("~"), "/Users/",
                        "file://", "pad pad pad"):
            self.assertNotIn(private, clean, private)
        self.assertLess(len(clean), 8 * 1024)
        events = [json.loads(line) for line in clean.splitlines()]
        self.assertEqual(["init", "step_update", "result"], [e["event"] for e in events])
        self.assertEqual("<conversation_id-1>", events[0]["conversation_id"])
        self.assertEqual("<conversation_id-1>", events[2]["result"]["conversation_id"])
        self.assertIn("pad words cut", events[1]["step_update"]["text_delta"])
        self.assertEqual(["first", "last"], sorted(events[2]["result"]["structured_output"]))
        with open(os.path.join(self.out, "c3.stderr.txt"), encoding="utf-8") as fh:
            self.assertIn("note for", fh.read())

    def test_what_is_printed_names_no_path_under_the_operators_gemini_directory(self):
        self.assertNotIn(os.path.join(os.path.expanduser("~"), ".gemini"), self.text)
        self.assertNotIn(self.agents, self.text)


class TestAFailedCheckDoesNotStopTheRest(_RoundCase):

    def test_one_launch_that_raises_is_an_error_row_and_the_others_run(self):
        inner = self.fake

        def flaky(cmd, **kw):
            args = _args(cmd)
            if "--input-format" in args and "--json-schema" not in args and \
                    len(kw.get("input") or "") < 200_000:
                raise subprocess.TimeoutExpired(cmd, kw.get("timeout"))
            return inner(cmd, **kw)
        flaky.calls = inner.calls
        self.fake = flaky
        code, text = self.go("--run")
        rows = self.rows()
        self.assertIn("TimeoutExpired", rows["c1"]["error"])
        self.assertTrue(rows["c5"]["first"] and rows["c5"]["last"])
        self.assertEqual(1, code)
        self.assertIn("C1  stdin, no agent, no schema\n    ERROR: TimeoutExpired", text)

    def test_off_macos_c4_is_skipped_and_says_why(self):
        code, _text = self.go("--run", platform="linux")
        rows = self.rows()
        self.assertIn("98304", rows["c4"]["skipped"])
        self.assertTrue(rows["c5"]["first"] and rows["c5"]["last"])

    def test_only_runs_the_named_checks(self):
        self.go("--run", "--only", "c1,c5")
        self.assertEqual(["c1", "c5"], sorted(self.rows()))
        self.assertEqual(2, len(self.fake.calls))

    def test_an_evidence_directory_inside_the_repo_is_refused(self):
        self.out = os.path.join(os.path.dirname(str(ROUND)), "evidence-3871-x")
        with self.assertRaises(SystemExit) as caught:
            self.go("--run")
        self.assertIn("outside the repo", str(caught.exception))
        os.rmdir(self.out)

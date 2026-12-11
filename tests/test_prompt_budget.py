"""#3861: a prompt goes in on stdin where the host CLI reads it there, every
prompt has a byte budget, and one over it is `prompt-too-large`: named, never
launched, never retried.

The claude, gemini, kimi and agy runners passed the whole prompt as one argument.
One argument holds 131,071 bytes; with the OCRDb 0.7.0 menu a COD advisor at the
caps is about 159 KB. It failed in `execve`, was reported as "could not launch",
and was retried until the cell's three attempts were gone.

Fake launchers only: no host CLI is run.
"""

import json
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import pytest

import scripts.phases.budget as budget
import scripts.phases.persist as persist
import scripts.phases.review as review
import scripts.phases.runio as runio
import scripts.phases.verify as verify
import scripts.prompt_budget as prompt_budget
import scripts.runners.agy as agy_runner
import scripts.runners.base as base
import scripts.runners.claude as claude_runner
import scripts.runners.codex as codex_runner
import scripts.runners.gemini as gemini_runner
import scripts.runners.kimi as kimi_runner
import scripts.synth.verdict_scope as verdict_scope
import scripts.runners.outage as outage
from tests.orchestrate_helpers import FakeRunner, LoopCase

#: One argument's limit (Linux `MAX_ARG_STRLEN` less the NUL; the issue's figure).
ONE_ARGUMENT = 131071
FIXTURES = Path(__file__).parent / "fixtures"
HELP = FIXTURES / "host-help"
RUNNERS = {"claude": claude_runner, "codex": codex_runner, "gemini": gemini_runner,
           "kimi": kimi_runner, "agy": agy_runner}


class TestTheBudget(unittest.TestCase):

    def test_each_family_has_a_channel_and_an_unknown_host_gets_the_narrow_one(self):
        self.assertEqual({"claude": "stdin", "codex": "stdin", "gemini": "stdin",
                          "kimi": "argv", "agy": "argv"}, prompt_budget.CHANNELS)
        self.assertEqual(set(RUNNERS), set(prompt_budget.CHANNELS))
        self.assertEqual("argv", prompt_budget.channel("some-new-host"))
        self.assertEqual(prompt_budget.ARGV_BUDGET_BYTES, prompt_budget.budget("some-new-host"))

    def test_the_two_budgets(self):
        self.assertEqual(96 * 1024, prompt_budget.ARGV_BUDGET_BYTES)
        self.assertEqual(1024 * 1024, prompt_budget.STDIN_BUDGET_BYTES)
        self.assertLess(prompt_budget.ARGV_BUDGET_BYTES, ONE_ARGUMENT)
        for host in ("kimi", "agy"):
            self.assertEqual(prompt_budget.ARGV_BUDGET_BYTES, prompt_budget.budget(host))
        for host in ("claude", "codex", "gemini"):
            self.assertEqual(prompt_budget.STDIN_BUDGET_BYTES, prompt_budget.budget(host))

    def test_size_is_encoded_bytes_and_not_characters(self):
        self.assertEqual(3, prompt_budget.size("abc"))
        self.assertEqual(6, prompt_budget.size("ééé"))
        self.assertEqual(4, prompt_budget.size("\U0001f600"))
        self.assertEqual(3, prompt_budget.size("\ud800"))      # counted, never raised
        self.assertEqual(0, prompt_budget.size(None))

    def test_the_edge_of_the_budget(self):
        limit = prompt_budget.ARGV_BUDGET_BYTES
        self.assertIsNone(prompt_budget.problem("kimi", "x" * limit))
        self.assertTrue(prompt_budget.fits("kimi", "x" * limit))
        self.assertFalse(prompt_budget.fits("kimi", "x" * (limit + 1)))
        # Fewer characters than the budget, more bytes.
        wide = "é" * (limit // 2 + 1)
        self.assertLess(len(wide), limit)
        self.assertFalse(prompt_budget.fits("kimi", wide))
        self.assertTrue(prompt_budget.fits("claude", wide))

    def test_the_problem_names_itself_and_its_numbers(self):
        limit = prompt_budget.ARGV_BUDGET_BYTES
        why = prompt_budget.problem("agy", "x" * (limit + 7))
        self.assertTrue(why.startswith("prompt-too-large: "), why)
        for part in (str(limit + 7), "7 over", str(limit), "argv", "agy", "not retried"):
            self.assertIn(part, why)
        self.assertTrue(prompt_budget.is_too_large(why))
        for other in (None, "", "could not launch claude: Argument list too long",
                      "the prompt-too-large: case", 7):
            self.assertFalse(prompt_budget.is_too_large(other))


def _never(*_args, **_kwargs):
    raise AssertionError("an oversized prompt was launched")


@pytest.mark.claude_runner
class TestAnOversizedPromptIsRefusedByEveryRunner(unittest.TestCase):
    """Before anything else in `run_entry`: an unprepared runner still answers by
    name, and its launcher is never called."""

    def test_refused_by_name_with_nothing_launched(self):
        for host, module in RUNNERS.items():
            with self.subTest(host=host):
                runner = module.Runner(host, runner=_never)
                prompt = "x" * (prompt_budget.budget(host) + 1)
                result = runner.run_entry({"id": "verify-app-COD-primary", "prompt": prompt}, {})
                self.assertFalse(result.ok)
                self.assertFalse(result.launched)
                self.assertTrue(prompt_budget.is_too_large(result.error), result.error)
                self.assertEqual("verify-app-COD-primary", result.entry_id)
                self.assertNotIn("could not launch", result.error)
                self.assertEqual({}, result.usage)

    def test_one_byte_under_is_not_this_refusal(self):
        for host, module in RUNNERS.items():
            with self.subTest(host=host):
                seen = []

                def launch(cmd, **kwargs):
                    seen.append(cmd)
                    raise OSError("stop here")
                runner = module.Runner(host, runner=launch)
                if host == "claude":      # its argv needs the settings path
                    runner.settings_path, runner.review_root = "/s.json", "/r"
                result = runner.run_entry(
                    {"id": "e", "prompt": "x" * prompt_budget.budget(host)}, {})
                self.assertFalse(prompt_budget.is_too_large(result.error), result.error)

    def test_gemini_measures_the_text_it_will_hand_over(self):
        """Every `@` is escaped to `\\@` on the way to stdin: one more byte each."""
        limit = prompt_budget.STDIN_BUDGET_BYTES
        prompt = "@" * (limit // 2 + 1)
        self.assertTrue(prompt_budget.fits("gemini", prompt))
        result = gemini_runner.Runner("gemini", runner=_never).run_entry(
            {"id": "e", "prompt": prompt}, {})
        self.assertTrue(prompt_budget.is_too_large(result.error), result.error)

    def test_every_runner_calls_the_one_check(self):
        for host, module in RUNNERS.items():
            with self.subTest(host=host):
                with open(module.__file__, encoding="utf-8") as fh:
                    self.assertEqual(1, fh.read().count("base.refuse_oversized_prompt("))


@pytest.mark.claude_runner
class TestClaudeIsHandedItsPromptOnStdin(unittest.TestCase):

    def launch(self, prompt, enforced=False):
        seen = {}

        def launcher(cmd, **kwargs):
            seen["cmd"], seen["kwargs"] = list(cmd), kwargs
            return mock.Mock(stdout=json.dumps({"result": "ok", "usage": {}}), stderr="",
                             returncode=0)
        runner = claude_runner.Runner("claude", runner=launcher)
        runner.review_root, runner.settings_path, runner.max_turns = "/r", "/s.json", 4
        entry = {"id": "verify-app-COD-primary", "enforced": enforced, "model": "claude-sonnet-5",
                 "agent": "panopticon-domain-advisor" if enforced else None, "prompt": prompt,
                 "out_file": "/r/.panopticon/runs/t/verdicts-app-COD.json"}
        return runner.run_entry(entry, {}), seen

    def test_a_prompt_larger_than_one_argument_launches(self):
        """The issue's figure: a COD advisor at the caps, about 159 KB."""
        prompt = "panopticon-entry: verify-app-COD-primary\n" + "claim é " * 20000
        self.assertGreater(prompt_budget.size(prompt), ONE_ARGUMENT)
        result, seen = self.launch(prompt)
        self.assertTrue(result.ok, result.error)
        self.assertEqual(prompt, seen["kwargs"]["input"])
        self.assertTrue(seen["kwargs"]["text"])
        self.assertNotIn(prompt, seen["cmd"])
        for token in seen["cmd"]:
            self.assertLess(prompt_budget.size(token), ONE_ARGUMENT)
            self.assertNotIn("claim", token)

    def test_the_argv_is_print_mode_with_no_prompt_argument(self):
        _result, seen = self.launch("Review.")
        cmd = seen["cmd"]
        self.assertEqual(["claude", "-p"], cmd[:2])
        self.assertNotIn("Review.", cmd)
        # Every token is a flag or the value of the flag before it.
        self.assertTrue(cmd[-1].startswith("--") or cmd[-2].startswith("--"), cmd)
        self.assertIsNone(claude_runner.unenforced_argv_problem(cmd))

    def test_command_never_carries_the_prompt(self):
        for enforced in (False, True):
            entry = {"id": "e", "enforced": enforced, "model": "claude-sonnet-5",
                     "agent": "panopticon-domain-panel" if enforced else None,
                     "prompt": "THE-PROMPT-TEXT",
                     "out_file": "/r/.panopticon/runs/t/findings-app-SEC.json"}
            cmd = claude_runner.Runner("claude").command(entry, "/s.json", max_turns=4)
            self.assertFalse([t for t in cmd if "THE-PROMPT-TEXT" in t])


#: A stand-in host binary: writes down its argv and its whole stdin, then prints
#: the envelope `claude -p --output-format json` would.
_FAKE_CLI = ("import json, sys\n"
             "prompt = sys.stdin.read()\n"
             "with open(%r, 'w', encoding='utf-8') as fh:\n"
             "    json.dump({'argv': sys.argv[1:], 'stdin': prompt}, fh)\n"
             "print(json.dumps({'result': 'ok', 'usage': {}}))\n")


@pytest.mark.claude_runner
@unittest.skipUnless(os.name == "posix", "a child process with pipes")
class TestAFakeClaudeBinaryIsHandedAnOversizedPrompt(unittest.TestCase):
    """A real child through the runner's own launcher (`children.launch`), never
    a real `claude`. The prompt is the issue's size."""

    PROMPT = "panopticon-entry: verify-app-COD-primary\n" + "claim \u00e9 " * 20000

    def setUp(self):
        self.root = os.path.realpath(tempfile.mkdtemp(prefix="prompt-on-stdin-"))
        self.addCleanup(shutil.rmtree, self.root, ignore_errors=True)
        self.seen = os.path.join(self.root, "seen.json")

    def run_entry(self, argv):
        with mock.patch.object(claude_runner, "DEFAULT_RUNNER", None):
            runner = claude_runner.Runner("claude")
            runner.prepare(self.root, review_root=self.root)
            runner.entry_timeout = 60
            with mock.patch.object(claude_runner.Runner, "command", return_value=argv), \
                    mock.patch.object(claude_runner, "unenforced_argv_problem",
                                      return_value=None):
                return runner.run_entry({"id": "verify-app-COD-primary",
                                         "prompt": self.PROMPT}, {})

    def test_the_prompt_arrives_whole_on_stdin(self):
        self.assertGreater(prompt_budget.size(self.PROMPT), ONE_ARGUMENT)
        result = self.run_entry([sys.executable, "-c", _FAKE_CLI % self.seen, "-p"])
        self.assertTrue(result.ok, result.error)
        with open(self.seen, encoding="utf-8") as fh:
            seen = json.load(fh)
        self.assertEqual(self.PROMPT, seen["stdin"])
        self.assertEqual(["-p"], seen["argv"])

    @unittest.skipUnless(sys.platform.startswith("linux"), "one argument's limit, as Linux has it")
    def test_the_same_prompt_as_an_argument_never_starts(self):
        """Control, and what main did: `execve` refuses it, and the runner calls
        that a launch that could not be made."""
        result = self.run_entry([sys.executable, "-c", _FAKE_CLI % self.seen, "-p", self.PROMPT])
        self.assertFalse(result.ok)
        self.assertIn("could not launch claude", result.error)
        self.assertFalse(os.path.exists(self.seen))


class TestTheChannelIsOneTheClisHelpShows(unittest.TestCase):
    """A host is handed its prompt on stdin only when a `--help` capture of its
    CLI is in `tests/fixtures/host-help/` and shows it. The file's first line is
    `--version`'s; its name carries that version, which need not be the runner's
    pin. A capture taken without its version is named `<cli>-help-unversioned.txt`
    and starts with the help's own first line."""

    def captures(self):
        return {path.name.split("-", 1)[0]: path for path in sorted(HELP.glob("*.txt"))}

    def test_every_stdin_host_but_codex_has_a_capture(self):
        stdin = {host for host, channel in prompt_budget.CHANNELS.items()
                 if channel == prompt_budget.STDIN}
        # codex took its prompt on stdin before this rule and is not moved by it.
        self.assertEqual(stdin - {"codex"}, set(self.captures()) & stdin)
        self.assertEqual(set(), (stdin - {"codex"}) - set(self.captures()))

    def test_each_capture_names_its_version_first(self):
        for host, path in self.captures().items():
            with self.subTest(host=host):
                first = path.read_text(encoding="utf-8").splitlines()[0]
                version = path.stem.split("-", 1)[1]
                if version == "help-unversioned":
                    self.assertTrue(first.startswith("Usage"), first)
                    self.assertIn(host, first)
                else:
                    self.assertIn(version, first)

    def test_which_captures_exist(self):
        """claude at a version; gemini and agy as the owner captured them on
        2026-12-10, version not recorded; none for kimi, which is not moved."""
        self.assertEqual(["agy-help-unversioned.txt", "claude-2.1.333.txt",
                          "gemini-help-unversioned.txt"],
                         sorted(path.name for path in HELP.glob("*.txt")))

    def test_gemini_appends_its_prompt_flag_to_stdin(self):
        text = self.captures()["gemini"].read_text(encoding="utf-8")
        flat = " ".join(text.split())
        self.assertIn("-p, --prompt Run in non-interactive (headless) mode with the given "
                      "prompt. Appended to input on stdin (if any). [string]", flat)
        self.assertIn('-o, --output-format The format of the CLI output. [string] '
                      '[choices: "text", "json", "stream-json"]', flat)
        self.assertEqual("stdin", prompt_budget.channel("gemini"))

    def test_agy_reads_stdin_only_as_stream_json(self):
        """So it stays on an argument: stream-json changes the envelope, and the
        default `text` input format says nothing of stdin."""
        lines = self.captures()["agy"].read_text(encoding="utf-8").splitlines()
        on_stdin = [line for line in lines if "stdin" in line.lower()]
        self.assertEqual(1, len(on_stdin), on_stdin)
        flat = " ".join(on_stdin[0].split())
        self.assertTrue(flat.startswith("--input-format Input format for print mode "
                                        "(text, stream-json). stream-json reads one NDJSON "
                                        "message per line from stdin"), flat)
        self.assertIn("it requires --output-format stream-json (default text)", flat)
        self.assertEqual("argv", prompt_budget.channel("agy"))

    def test_claude_print_mode_takes_text_input_and_an_optional_prompt(self):
        text = self.captures()["claude"].read_text(encoding="utf-8")
        flat = " ".join(text.split())
        # The prompt argument is optional, print mode is for pipes, and the
        # input it reads is text by default.
        self.assertIn("Usage: claude [options] [command] [prompt]", flat)
        self.assertIn("-p, --print Print response and exit (useful for pipes)", flat)
        self.assertIn('--input-format <format> Input format (only works with --print): '
                      '"text" (default)', flat)


def _manifest(host):
    return {"run_id": "RID", "host": host, "security_mode": "standard"}


def _write(root, name, obj):
    os.makedirs(os.path.join(root, ".panopticon"), exist_ok=True)
    with open(os.path.join(root, ".panopticon", name), "w", encoding="utf-8") as fh:
        json.dump(obj, fh)


def _claims(count, description):
    return [{"id": "COD-%03d" % i, "domain": "COD", "code": "COD-A1A", "severity": "HIGH",
             "title": "claim %d" % i, "category": "x", "description": description,
             "location": {"file": "src/f00.py", "line_start": i + 1}}
            for i in range(count)]


class _Cell(unittest.TestCase):
    """One COD cell on a 48-file group, against the OCRDb 0.7.0 bundle: the
    issue's measurement."""

    FILES = ["src/f%02d.py" % i for i in range(48)]

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = os.path.realpath(self.tmp.name)
        os.makedirs(os.path.join(self.root, "src"))
        for name in self.FILES:
            with open(os.path.join(self.root, name), "w", encoding="utf-8") as fh:
                fh.write("x = 1\n")
        _write(self.root, "groups.json", {"groups": [{"name": "app", "files": self.FILES}]})
        _write(self.root, "coverage-app.json", {"effective": ["COD"]})
        with (FIXTURES / "ocrdb-0.7.0-dev.json").open(encoding="utf-8") as fh:
            self.bundle = json.load(fh)

    def cell(self, claims):
        _write(self.root, "findings-app-COD.json",
               {"findings": claims,
                "_panopticon": {"run_id": "RID", "role": "domain_panel",
                                "domain": "COD", "group": "app"}})

    def loaded(self):
        """The cell as the phase reads it: the claims, with the ids it gives them."""
        return review._load_cell_findings(self.root, _manifest("kimi"), "app", "COD")

    def dispatch(self, host):
        with (mock.patch("scripts.dispatch.registered_agent_name",
                         return_value="panopticon-domain-advisor"),
              mock.patch("scripts.ocrdb.load_bundle", return_value=self.bundle)):
            result = verify.verify_execute(self.root, _manifest(host))
        if result.kind != "checkpoint":
            return []
        with open(runio._pano(self.root, "dispatch-request.json"), encoding="utf-8") as fh:
            return json.load(fh)["entries"]

    def record(self):
        with open(runio._pano(self.root, verify._VERIFY_ATTEMPTS_FILE), encoding="utf-8") as fh:
            return json.load(fh)


class TestAnAdvisorAtTheCapsFitsEveryHost(_Cell):
    """25 claims at the 2,000-character description cap."""

    def setUp(self):
        super().setUp()
        # Bytes, not characters: a description at the cap that is not all ASCII.
        self.cell(_claims(verify._CELL_CLAIMS_CAP,
                          ("a na\u00efve caf\u00e9 r\u00e9sum\u00e9 \u2014 " * 100)
                          [:verify._CLAIM_DESC_CAP]))
        self.claims = self.loaded()

    def test_the_whole_cell_as_one_prompt_is_over_one_argument(self):
        """What main launched: the issue's 159 KB, give or take this fixture."""
        entry = verify._verify_entry(
            self.root, _manifest("kimi"), "app", "COD", self.FILES, self.claims, "kimi",
            self.bundle, "primary")
        self.assertGreater(prompt_budget.size(entry["prompt"]), ONE_ARGUMENT)

    def test_each_argv_host_gets_smaller_uniform_parts_that_fit(self):
        for host in ("kimi", "agy"):
            with self.subTest(host=host):
                self.setUp()
                entries = self.dispatch(host)
                size = self.record()["app/COD/primary/part_size"]
                self.assertLess(size, verify._CELL_CLAIMS_CAP)
                self.assertGreater(len(entries), 1)
                self.assertEqual(len(verify._cell_chunks(self.claims, size)), len(entries))
                self.assertEqual(len(entries), self.record()["app/COD/primary/parts"])
                for entry in entries:
                    self.assertTrue(prompt_budget.fits(host, entry["prompt"]))
                    self.assertLess(prompt_budget.size(entry["prompt"]), ONE_ARGUMENT)
                    self.assertIsNone(base.refuse_oversized_prompt(host, entry))
                # The largest size that fits: one more claim a part does not.
                bigger = [verify._verify_entry(
                    self.root, _manifest(host), "app", "COD", self.FILES, chunk, host,
                    self.bundle, "primary", part)
                    for part, chunk in enumerate(verify._cell_chunks(self.claims, size + 1))]
                self.assertFalse(all(prompt_budget.fits(host, e["prompt"]) for e in bigger))

    def test_a_stdin_host_keeps_the_cell_whole(self):
        for host in ("claude", "codex", "gemini"):
            with self.subTest(host=host):
                self.setUp()
                entries = self.dispatch(host)
                self.assertEqual(1, len(entries))
                self.assertEqual(verify._CELL_CLAIMS_CAP,
                                 self.record()["app/COD/primary/part_size"])
                self.assertGreater(prompt_budget.size(entries[0]["prompt"]), ONE_ARGUMENT)
                self.assertTrue(prompt_budget.fits(host, entries[0]["prompt"]))

    def test_the_split_keeps_every_claim_exactly_once_and_in_order(self):
        entries = self.dispatch("kimi")
        record = self.record()
        size, ids = record["app/COD/primary/part_size"], [c["id"] for c in self.claims]
        self.assertEqual(ids, record["app/COD/primary/claims"])
        handed = []
        for part, entry in enumerate(entries):
            mine = ids[part * size:(part + 1) * size]
            self.assertTrue(mine)
            for claim in ids:
                self.assertEqual(claim in mine, '"id": "%s"' % claim in entry["prompt"],
                                 (part, claim))
            handed += mine
        self.assertEqual(ids, handed)
        # What synthesis reads the parts from: the same record, and nothing else.
        scope = verdict_scope.Scope(record)
        self.assertEqual([ids[i:i + size] for i in range(0, len(ids), size)],
                         scope._parts("app", "COD", "primary"))

    def test_the_size_is_fixed_at_the_first_dispatch(self):
        """A re-dispatch under a budget that would cut the parts differently keeps
        the recorded size: part N's bundle on disk answers part N's claims."""
        first = self.dispatch("kimi")
        size = self.record()["app/COD/primary/part_size"]
        with mock.patch.object(prompt_budget, "ARGV_BUDGET_BYTES", 10 * 1024 * 1024), \
                mock.patch.dict(prompt_budget._BUDGETS, {"argv": 10 * 1024 * 1024}):
            again = self.dispatch("kimi")
        self.assertEqual(size, self.record()["app/COD/primary/part_size"])
        self.assertEqual([e["id"] for e in first], [e["id"] for e in again])
        self.assertEqual([e["prompt"] for e in first], [e["prompt"] for e in again])
        self.assertEqual(size, verify._part_size(self.root, "app", "COD", "primary"))

    def test_a_cell_that_fits_keeps_the_cap_as_its_recorded_size(self):
        self.cell(_claims(3, "short"))
        self.assertEqual(1, len(self.dispatch("kimi")))
        self.assertEqual(verify._CELL_CLAIMS_CAP, self.record()["app/COD/primary/part_size"])

    def test_a_cell_never_dispatched_is_read_at_the_cap(self):
        self.assertEqual(0, verify._recorded_part_size(self.root, "app", "COD", "primary"))
        self.assertEqual(verify._CELL_CLAIMS_CAP,
                         verify._part_size(self.root, "app", "COD", "primary"))

    def answer(self, entry, claims):
        """A labeled verdict bundle for one part, answering exactly `claims`."""
        return {"verdicts": [{"finding_id": claim["id"], "verdict": "CONFIRMED",
                              "confidence": "LIKELY", "reasoning": "verified",
                              "explored": [], "references": [], "citations": {}}
                             for claim in claims],
                "_panopticon": {"run_id": "RID", "role": "domain_advisor", "domain": "COD",
                                "group": "app", "stage": "primary"}}

    def test_persist_reads_each_part_by_the_recorded_size(self):
        """The loop asks `persist` whether an entry is done, and `persist` accepts a
        reply against the part's own claims. Both cut the cell at the recorded
        size: at the cap this cell is one part, and parts 1.. do not exist."""
        entries = self.dispatch("kimi")
        size = self.record()["app/COD/primary/part_size"]
        self.assertGreater(len(entries), 2)
        for part, entry in enumerate(entries):
            mine = self.claims[part * size:(part + 1) * size]
            other = self.claims[:size] if part else self.claims[size:2 * size]
            with self.subTest(part=part):
                self.assertFalse(persist.is_done(entry))
                self.assertTrue(persist._verify_accepts(entry, self.answer(entry, mine))[0])
                ok, reason = persist._verify_accepts(entry, self.answer(entry, other))
                self.assertFalse(ok, reason)
                with open(entry["out_file"], "w", encoding="utf-8") as fh:
                    json.dump(self.answer(entry, mine), fh)
                self.assertTrue(persist.is_done(entry))
        self.assertTrue(verify._verify_cell_done(self.root, _manifest("kimi"), "app", "COD",
                                                 "primary"))
        # The backup round's scope is read from every part's own bundle, cut the
        # same way. Cut at the cap, only part 0's verdicts would count.
        scope = verify._cell_backup_findings(self.root, _manifest("kimi"), "app", "COD")
        self.assertEqual([c["id"] for c in self.claims], [c["id"] for c in scope])
        # And the backup round's own parts are sized by bytes too.
        backups = self.dispatch("kimi")
        self.assertTrue(backups)
        self.assertEqual({"backup"}, {e["stage"] for e in backups})
        backup_size = self.record()["app/COD/backup/part_size"]
        self.assertLess(backup_size, verify._CELL_CLAIMS_CAP)
        self.assertEqual(len(verify._cell_chunks(scope, backup_size)), len(backups))
        for entry in backups:
            self.assertTrue(prompt_budget.fits("kimi", entry["prompt"]))


class TestOneClaimThatCannotFit(_Cell):
    """The menu and one claim are over the budget: no smaller part exists."""

    def test_the_parts_are_one_claim_each_and_are_refused_by_name(self):
        self.cell(_claims(3, "d" * verify._CLAIM_DESC_CAP))
        with mock.patch.dict(prompt_budget._BUDGETS, {"argv": 4096}):
            entries = self.dispatch("kimi")
            self.assertEqual(3, len(entries))
            self.assertEqual(1, self.record()["app/COD/primary/part_size"])
            for entry in entries:
                refusal = base.refuse_oversized_prompt("kimi", entry)
                self.assertTrue(prompt_budget.is_too_large(refusal.error))
                self.assertFalse(refusal.launched)


class TestPromptTooLargeIsFinal(_Cell):
    """`persist.end_retries`: what the loop calls for an entry refused by name."""

    def setUp(self):
        super().setUp()
        self.cell(_claims(2, "short"))

    def attempts(self, name=verify._VERIFY_ATTEMPTS_FILE):
        path = runio._pano(self.root, name)
        if not os.path.exists(path):
            return {}
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)

    def test_a_verify_cell_is_exhausted_after_one_dispatch(self):
        entries = self.dispatch("kimi")
        self.assertEqual(1, self.attempts()["app/COD/primary"])
        self.assertFalse(verify._verify_cell_done(self.root, _manifest("kimi"), "app", "COD",
                                                  "primary"))
        budget.handouts_ended(self.root, entries)             # as the loop does on landing
        self.assertIsNone(persist.end_retries(self.root, "verify", entries,
                                              {entries[0]["id"]: "prompt-too-large: x"}))
        self.assertEqual(verify._MAX_VERIFY_ATTEMPTS, self.attempts()["app/COD/primary"])
        self.assertTrue(verify._verify_cell_done(self.root, _manifest("kimi"), "app", "COD",
                                                 "primary"))
        # The phase never emits it again.
        self.assertEqual([], [e for e in self.dispatch("kimi")
                              if e.get("stage") == "primary"])
        # Called again, it charges nothing more.
        persist.end_retries(self.root, "verify", entries, {})
        self.assertEqual(verify._MAX_VERIFY_ATTEMPTS, self.attempts()["app/COD/primary"])

    def test_a_review_cell_is_exhausted(self):
        entry = {"id": "review-app-COD", "group": "app", "domain": "COD"}
        self.assertFalse(review._cell_exhausted(self.root, "app", "COD"))
        self.assertIsNone(persist.end_retries(self.root, "review", [entry], {}))
        self.assertEqual(review.MAX_CELL_ATTEMPTS,
                         self.attempts(review._ATTEMPTS_FILE)[review._cell_key("app", "COD")])
        self.assertTrue(review._cell_exhausted(self.root, "app", "COD"))

    def test_an_entry_with_no_retry_budget_stops_the_run_by_name(self):
        why = "prompt-too-large: the prompt is 9 bytes"
        for checkpoint, entry in (("scout", {"id": "scout-app"}), (None, {"id": "setup-1"}),
                                  ("verify", {"id": "verify-odd"}),
                                  ("review", {"id": "review-odd"})):
            with self.subTest(checkpoint=checkpoint):
                stop = persist.end_retries(self.root, checkpoint, [entry], {entry["id"]: why})
                self.assertIn(entry["id"], stop)
                self.assertIn(why, stop)
                self.assertIn("was not launched", stop)

    def test_nothing_to_end(self):
        self.assertIsNone(persist.end_retries(self.root, "verify", [], {}))
        self.assertEqual({}, self.attempts())


class TestTheLoopNeverRetriesAnOversizedPrompt(LoopCase):
    """The whole `driver loop`, its phases real. On main the refused launch was a
    failed one: re-dispatched, backed off, and launched until the cell's three
    attempts were gone."""

    class Oversized(FakeRunner):
        """Refuses `ENTRY` the way every runner does; answers the rest."""

        ENTRY = "verify-app-SEC-primary"

        def run_entry(self, entry, env):
            if entry["id"] != self.ENTRY:
                return super().run_entry(entry, env)
            self.launched.append(entry["id"])
            return base.refuse_oversized_prompt(
                "kimi", entry, "x" * (prompt_budget.ARGV_BUDGET_BYTES + 1))

    def loop(self, runner):
        d, floor = self._repo()
        slept, real = [], outage.FailureTally.pause_before_launch

        def recording(tally, mode, pending, sleep=None, jitter=None):
            return real(tally, mode, pending, sleep=slept.append, jitter=lambda low, high: 0.0)
        with mock.patch.object(outage.FailureTally, "pause_before_launch", recording):
            status = self._run_loop(d, floor, runner)
        rows = []
        for folder, _dirs, files in os.walk(os.path.join(d, ".panopticon")):
            for name in files:
                if name == "dispatch-ledger.jsonl":
                    with open(os.path.join(folder, name), encoding="utf-8") as fh:
                        rows += [json.loads(line) for line in fh if line.strip()]
        return d, status, slept, rows

    def test_a_verify_entry_is_launched_once_and_the_run_goes_on(self):
        runner = self.Oversized()
        d, status, slept, rows = self.loop(runner)
        self.assertEqual("complete", status["status"], status)
        self.assertEqual(1, runner.launched.count(runner.ENTRY))
        self.assertEqual([], slept)                       # no backoff: nothing to wait for
        mine = [row for row in rows if row.get("entry_id") == runner.ENTRY]
        self.assertEqual(1, len(mine), rows)
        self.assertTrue(prompt_budget.is_too_large(mine[0]["error"]))
        self.assertFalse(mine[0]["ok"])
        self.assertIs(False, mine[0]["launched"])
        self.assertEqual(verify._MAX_VERIFY_ATTEMPTS,
                         verify._verify_attempts(d, "app", "SEC", "primary"))

    def test_a_review_entry_is_launched_once_too(self):
        runner = self.Oversized()
        runner.ENTRY = "review-app-SEC"
        d, status, slept, rows = self.loop(runner)
        self.assertEqual(1, runner.launched.count(runner.ENTRY), runner.launched)
        self.assertEqual([], slept)
        self.assertTrue(review._cell_exhausted(d, "app", "SEC"))
        self.assertNotIn("consecutive launches", str(status.get("message")))

    def test_an_entry_with_no_budget_stops_the_run_by_name(self):
        runner = self.Oversized()
        stop = persist.PROMPT_TOO_LARGE_STOP % (runner.ENTRY, "prompt-too-large: why")
        with mock.patch.object(persist, "end_retries", return_value=stop) as ended:
            _d, status, slept, _rows = self.loop(runner)
        self.assertEqual("error", status["status"], status)
        self.assertEqual(stop, status["message"])
        self.assertEqual(1, runner.launched.count(runner.ENTRY))
        self.assertEqual([], slept)
        (_root, checkpoint, entries, errors), _kw = ended.call_args
        self.assertEqual("verify", checkpoint)
        self.assertEqual([runner.ENTRY], [e["id"] for e in entries])
        self.assertTrue(prompt_budget.is_too_large(errors[runner.ENTRY]))

    def test_an_ordinary_failed_launch_is_still_retried(self):
        """Control: the loop ends retries for this failure's name and no other."""
        class Flaky(FakeRunner):
            def run_entry(self, entry, env):
                if entry["id"] != "verify-app-SEC-primary" or self.launched.count(entry["id"]):
                    return super().run_entry(entry, env)
                self.launched.append(entry["id"])
                return base.RunResult.failed(entry["id"], "could not launch kimi: Argument "
                                             "list too long")
        runner = Flaky()
        _d, status, slept, _rows = self.loop(runner)
        self.assertEqual("complete", status["status"], status)
        self.assertEqual(2, runner.launched.count("verify-app-SEC-primary"))
        self.assertEqual([2.0], slept)


if __name__ == "__main__":
    unittest.main()

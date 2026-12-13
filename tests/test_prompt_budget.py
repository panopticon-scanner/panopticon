"""#3861: a prompt goes in on stdin where the host CLI reads it there, every
prompt has a byte budget, and one over it is `prompt-too-large`: named, never
launched, never retried.

The claude, gemini, kimi and agy runners passed the whole prompt as one argument.
One argument holds 131,071 bytes; with the OCRDb 0.7.0 menu a COD advisor at the
caps is about 159 KB. It failed in `execve`, was reported as "could not launch",
and was retried until the cell's three attempts were gone.

Fake launchers only: no host CLI is run.
"""

import contextlib
import copy
import functools
import io
import json
import os
import re
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import pytest

import scripts.ocrdb as ocrdb
import scripts.orchestrate as orchestrate
import scripts.loop_batch as loop_batch
import scripts.phases.budget as budget
import scripts.phases.coverage as coverage
import scripts.phases.rejected_replies as rejected_replies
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
import scripts.loop_setup as loop_setup
from tests._test_helpers import dead_pid
from tests.orchestrate_helpers import FakeRunner, LoopCase, Replies, _HeadlessLoopCase

#: One argument's limit (Linux `MAX_ARG_STRLEN` less the NUL; the issue's figure).
ONE_ARGUMENT = 131071
FIXTURES = Path(__file__).parent / "fixtures"
HELP = FIXTURES / "host-help"
RUNNERS = {"claude": claude_runner, "codex": codex_runner, "gemini": gemini_runner,
           "kimi": kimi_runner, "agy": agy_runner}
#: The COD menu and criteria of the OCRDb 0.7.0 catalogue, in bytes (#3871's
#: measurement). Since #3856 that is the shipped catalogue, and a test holds it.
COD_MENU_0_7_0 = 86839
#: What they were in the development cut of 0.7.0 that the split tests were written
#: on, before 41 more COD codes arrived. See `_cod_cut_down`.
COD_MENU_DEVELOPMENT = 48331


_REAL_PLATFORM = prompt_budget.platform


def _on(platform):
    """Stand on one platform for the budget's choice."""
    return mock.patch.object(prompt_budget, "platform", return_value=platform)


@pytest.fixture(autouse=True)
def _the_budget_is_linuxs():
    """Every test here was written against Linux's argument budget, and the
    owner runs them on macOS too. The #3871 tests stand where they say."""
    with _on("linux"):
        yield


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

    def test_what_is_measured_is_the_text_as_launched(self):
        """Gate run 1, item 1. gemini's runner escapes every `@`, one more byte
        each, and refused on the escaped bytes while the splitter measured the
        raw ones. Both now measure `launched`."""
        self.assertEqual(r"a\@b \@c", prompt_budget.launched("gemini", r"a@b \@c"))
        for host in ("claude", "codex", "kimi", "agy", "some-new-host"):
            self.assertEqual("a@b", prompt_budget.launched(host, "a@b"))
        limit = prompt_budget.budget("gemini")
        prompt = "@" * (limit // 2 + 1)
        self.assertLess(prompt_budget.size(prompt), limit)
        self.assertEqual(limit + 2, prompt_budget.launch_size("gemini", prompt))
        self.assertFalse(prompt_budget.fits("gemini", prompt))
        self.assertIn("2 over", prompt_budget.problem("gemini", prompt))
        self.assertTrue(prompt_budget.fits("gemini", "@" * (limit // 2)))

    def test_a_reserve_is_bytes_kept_spare(self):
        limit = prompt_budget.ARGV_BUDGET_BYTES
        self.assertTrue(prompt_budget.fits("kimi", "x" * (limit - 10), 10))
        self.assertFalse(prompt_budget.fits("kimi", "x" * (limit - 9), 10))

    def test_no_function_here_recognises_the_refusal_by_its_text(self):
        """Gate run 1, item 3: a host can print these words. The loop reads a
        typed field (`base.is_oversized_refusal`)."""
        self.assertFalse(hasattr(prompt_budget, "is_too_large"))


class TestARefusalIsOursOnlyByItsTypedField(unittest.TestCase):
    """Gate run 1, item 3."""

    def test_the_runner_refusal_carries_the_field_and_launched_nothing(self):
        refusal = base.refuse_oversized_prompt(
            "kimi", {"id": "e", "prompt": "x" * (prompt_budget.ARGV_BUDGET_BYTES + 1)})
        self.assertEqual(prompt_budget.TOO_LARGE, refusal.refusal)
        self.assertIs(False, refusal.launched)
        self.assertTrue(base.is_oversized_refusal(refusal))

    def test_the_same_words_from_anyone_else_are_not_it(self):
        why = prompt_budget.problem("kimi", "x" * (prompt_budget.ARGV_BUDGET_BYTES + 1))
        failed = base.RunResult.failed("e", why)
        self.assertIsNone(failed.refusal)
        self.assertFalse(base.is_oversized_refusal(failed))
        other = base.RunResult.refused("e", why)            # refused, for another reason
        self.assertIs(False, other.launched)
        self.assertFalse(base.is_oversized_refusal(other))
        import dataclasses
        # The field alone, on a result that launched, is not it either.
        self.assertFalse(base.is_oversized_refusal(dataclasses.replace(
            failed, refusal=prompt_budget.TOO_LARGE)))
        self.assertFalse(base.is_oversized_refusal(None))

    def test_a_host_that_prints_the_words_launched_and_failed(self):
        """codex puts the host's own error text in `error`."""
        stdout = json.dumps({"type": "error",
                             "message": "prompt-too-large: the prompt is 9 bytes"}) + "\n"
        result = codex_runner.Runner("codex").parse_envelope("e", stdout, 1)
        self.assertFalse(result.ok)
        self.assertIn("prompt-too-large:", str(result.error))
        self.assertIs(True, result.launched)
        self.assertFalse(base.is_oversized_refusal(result))

    def test_the_loop_ends_retries_for_the_typed_refusal_only(self):
        entry = {"id": "scout-app-1"}
        why = "prompt-too-large: the prompt is 9 bytes"
        with tempfile.TemporaryDirectory() as root:
            for result in (base.RunResult.failed("scout-app-1", why),
                           base.RunResult.refused("scout-app-1", why)):
                self.assertEqual([], orchestrate._end_retries_if_too_large(
                    root, None, {"checkpoint": "scout"}, entry, result))
            ours = base.RunResult.refused("scout-app-1", why, kind=prompt_budget.TOO_LARGE)
            (stop,) = orchestrate._end_retries_if_too_large(
                root, None, {"checkpoint": "scout"}, entry, ours)
            self.assertIn("scout-app-1", stop)
            self.assertIn("was not launched", stop)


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
                self.assertTrue(base.is_oversized_refusal(result), result.error)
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
                self.assertFalse(base.is_oversized_refusal(result), result.error)

    def test_each_runner_hands_its_cli_the_text_the_budget_measured(self):
        """Gate run 1, item 1: one function says what is launched,
        `prompt_budget.launched`, and every runner's launch agrees with it. (The
        gemini runner needs a prepared home: `tests/runners/test_gemini.py`.)"""
        prompt = "<!-- panopticon-entry: e -->\nsee @src/a.py and user@corp.com"
        entry = {"id": "e", "prompt": prompt, "model": None}
        want = {host: prompt_budget.launched(host, prompt) for host in RUNNERS}
        # gemini: the stdin text is built by its own method.
        self.assertEqual(want["gemini"], gemini_runner.Runner("gemini").stdin_text(entry))
        self.assertNotEqual(prompt, want["gemini"])
        # claude: through `run_entry`, to the launcher.
        seen = {}

        def launch(cmd, **kwargs):
            seen["cmd"], seen["input"] = list(cmd), kwargs.get("input")
            raise OSError("stop here")
        runner = claude_runner.Runner("claude", runner=launch)
        runner.settings_path, runner.review_root = "/s.json", "/r"
        runner.run_entry(dict(entry), {})
        self.assertEqual(want["claude"], seen["input"])
        self.assertNotIn(prompt, seen["cmd"])
        # kimi and agy: one argv token, the prompt unchanged.
        for host, module in (("kimi", kimi_runner), ("agy", agy_runner)):
            with self.subTest(host=host):
                runner = module.Runner(host)
                runner.skills_dir = "/skills"          # kimi's argv needs one
                cmd = runner.command(dict(entry), None)
                self.assertEqual(1, cmd.count(want[host]))
                self.assertEqual("-p", cmd[cmd.index(want[host]) - 1])
        # codex: its launch needs a prepared home; it hands over the entry's own
        # prompt, and nothing is registered to change it.
        self.assertEqual(prompt, want["codex"])
        with open(codex_runner.__file__, encoding="utf-8") as fh:
            self.assertEqual(1, fh.read().count('input=entry["prompt"]'))

    def test_gemini_measures_the_text_it_will_hand_over(self):
        """Every `@` is escaped to `\\@` on the way to stdin: one more byte each."""
        limit = prompt_budget.STDIN_BUDGET_BYTES
        prompt = "@" * (limit // 2 + 1)
        self.assertLess(prompt_budget.size(prompt), limit)
        result = gemini_runner.Runner("gemini", runner=_never).run_entry(
            {"id": "e", "prompt": prompt}, {})
        self.assertTrue(base.is_oversized_refusal(result), result.error)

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


def _cod_size(bundle):
    return prompt_budget.size(review._render_menu(bundle, "COD")
                              + review._render_criteria(bundle, "COD"))


@functools.lru_cache(maxsize=1)
def _cod_cut_down():
    """The shipped catalogue ALTERED: COD keeps only as many of its codes, in order,
    as bring its menu and criteria to `COD_MENU_DEVELOPMENT` bytes, the last one's
    criteria padded to the byte.

    #3856: the tests of how a cell is split were written on a COD menu of 48 KB, which
    leaves an argument host on Linux room for some claims in each part. The shipped
    COD menu is 87 KB and leaves it room for none: that case has its own class,
    `TestCodOnTheFullCatalogueLaunchesOnMacOS`, on the catalogue as it ships."""
    cut = copy.deepcopy(ocrdb.load_bundle())
    entries = cut["domains"]["COD"]["entries"]
    codes = sorted(entries)
    while _cod_size(cut) > COD_MENU_DEVELOPMENT:
        del entries[codes.pop()]
    entries[codes[-1]]["criteria"] += "c" * (COD_MENU_DEVELOPMENT - _cod_size(cut))
    assert _cod_size(cut) == COD_MENU_DEVELOPMENT, _cod_size(cut)
    return cut


def _claims(count, description):
    return [{"id": "COD-%03d" % i, "domain": "COD", "code": "COD-A1A", "severity": "HIGH",
             "title": "claim %d" % i, "category": "x", "description": description,
             "location": {"file": "src/f00.py", "line_start": i + 1}}
            for i in range(count)]


class _Cell(unittest.TestCase):
    """One COD cell on a 48-file group, against the shipped OCRDb catalogue."""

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
        self.bundle = ocrdb.load_bundle()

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


class TestAgysBudgetOnMacOS(unittest.TestCase):
    """#3871, part 1. macOS has no limit on one argument, but agy cuts a prompt
    at 192,000 bytes without an error (measured, `prompt_budget.
    AGY_PROMPT_CUT_BYTES`), so that is what bounds it."""

    def test_agy_on_macos_gets_176_kib_and_everything_else_keeps_96(self):
        self.assertEqual(176 * 1024, prompt_budget.AGY_MACOS_ARGV_BUDGET_BYTES)
        with _on("darwin"):
            self.assertEqual(176 * 1024, prompt_budget.budget("agy"))
            # One CLI's measurement moves that CLI only.
            for host in ("kimi", "some-new-host"):
                self.assertEqual(96 * 1024, prompt_budget.budget(host), host)
        for host in ("kimi", "agy", "some-new-host"):
            for other in ("linux", "linux2", "win32", "freebsd14", "cygwin", ""):
                with self.subTest(host=host, other=other), _on(other):
                    self.assertEqual(96 * 1024, prompt_budget.budget(host))

    def test_no_agy_budget_reaches_the_cut_on_any_platform(self):
        """Past the cut agy drops the rest of the prompt and reports success.
        Whoever raises a budget, or moves agy to another channel, meets this."""
        self.assertEqual(192000, prompt_budget.AGY_PROMPT_CUT_BYTES)
        for where in ("darwin", "linux", "linux2", "win32", "freebsd14", "cygwin", ""):
            with self.subTest(where=where), _on(where):
                self.assertLess(prompt_budget.budget("agy"),
                                prompt_budget.AGY_PROMPT_CUT_BYTES)
        for (host, _where), limit in prompt_budget._ARGV_BUDGETS_MEASURED.items():
            if host == "agy":
                self.assertLess(limit, prompt_budget.AGY_PROMPT_CUT_BYTES)
        # Room under the cut for the text agy counts of its own (about 420 bytes
        # in the measurement), and for a retry's note, which is inside the budget.
        self.assertGreaterEqual(prompt_budget.AGY_PROMPT_CUT_BYTES
                                - prompt_budget.AGY_MACOS_ARGV_BUDGET_BYTES, 8 * 1024)

    def test_a_stdin_host_has_one_budget_everywhere(self):
        for host in ("claude", "codex", "gemini"):
            for where in ("darwin", "linux"):
                with self.subTest(host=host, where=where), _on(where):
                    self.assertEqual(prompt_budget.STDIN_BUDGET_BYTES,
                                     prompt_budget.budget(host))

    def test_the_platform_is_the_one_this_process_runs_on(self):
        with mock.patch.object(prompt_budget, "platform", _REAL_PLATFORM):
            self.assertEqual(sys.platform, prompt_budget.platform())

    def test_the_edge_and_the_refusal_follow_the_platform(self):
        over_linux = "x" * (prompt_budget.ARGV_BUDGET_BYTES + 1)
        at_macos = "x" * prompt_budget.AGY_MACOS_ARGV_BUDGET_BYTES
        with _on("darwin"):
            self.assertTrue(prompt_budget.fits("agy", over_linux))
            self.assertFalse(prompt_budget.fits("kimi", over_linux))
            self.assertIsNone(prompt_budget.problem("agy", at_macos))
            self.assertIsNone(base.refuse_oversized_prompt("agy", {"id": "e", "prompt": at_macos}))
            self.assertTrue(prompt_budget.fits("agy", at_macos[10:], 10))
            self.assertFalse(prompt_budget.fits("agy", at_macos[9:], 10))
            why = prompt_budget.problem("agy", at_macos + "xxxxxxx")
            self.assertTrue(why.startswith("prompt-too-large: "), why)
            for part in ("180231", "7 over", "180224-byte argv budget", "agy"):
                self.assertIn(part, why)
            refusal = base.refuse_oversized_prompt("agy", {"id": "e", "prompt": at_macos + "x"})
            self.assertTrue(base.is_oversized_refusal(refusal))
            self.assertTrue(base.is_oversized_refusal(
                base.refuse_oversized_prompt("kimi", {"id": "e", "prompt": over_linux})))
        # Linux, unchanged: the same two prompts are refused by name.
        for prompt in (over_linux, at_macos):
            why = prompt_budget.problem("agy", prompt)
            self.assertIn("over the 98304-byte argv budget", why)
            self.assertTrue(base.is_oversized_refusal(
                base.refuse_oversized_prompt("agy", {"id": "e", "prompt": prompt})))


_FAKE_AGY = ("import json, sys\n"
             "with open(%r, 'w', encoding='utf-8') as fh:\n"
             "    json.dump({'argv': sys.argv[1:]}, fh)\n"
             "print(json.dumps({'response': 'ok'}))\n")


class TestCodOnTheFullCatalogueLaunchesOnMacOS(_Cell):
    """#3871. With the OCRDb 0.7.0 catalogue the COD menu and criteria are 86,839
    bytes, and a COD prompt is about 95 KB before its first claim. #3856: that is the
    shipped catalogue now, so nothing here is padded: these are the real prompts."""

    def setUp(self):
        super().setUp()
        self.assertEqual("0.7.0", self.bundle["version"])
        self.assertEqual(COD_MENU_0_7_0, _cod_size(self.bundle))
        self.fresh()

    def fresh(self, again=False):
        """The advisor at the caps: 25 claims, each description at its cap."""
        if again:
            _Cell.setUp(self)
        self.cell(_claims(verify._CELL_CLAIMS_CAP,
                          ("a na\u00efve caf\u00e9 r\u00e9sum\u00e9 \u2014 " * 100)
                          [:verify._CLAIM_DESC_CAP]))

    def reviewer(self):
        with mock.patch("scripts.dispatch.registered_agent_name",
                        return_value="panopticon-domain-panel"):
            return review._cell_entry(self.root, _manifest("agy"), "app", "COD", self.FILES,
                                      ["tests/test_f%02d.py" % i for i in range(48)],
                                      "agy", self.bundle)

    def agy(self, launcher=None):
        runner = agy_runner.Runner("agy", runner=launcher)
        runner.agy_home = runner.workspace_dir = self.root
        runner.entry_timeout = 60
        return runner

    def launch(self, entry):
        """`run_entry` with a launcher that records its argv and answers."""
        seen = []

        def launcher(cmd, **_kwargs):
            seen.append(list(cmd))
            return mock.Mock(stdout=json.dumps({"response": "ok"}), stderr="", returncode=0)
        entry = {k: v for k, v in entry.items() if k not in ("enforced", "model", "effort")}
        return self.agy(launcher).run_entry(entry, {}), seen

    def test_the_fixed_part_is_the_issues_size(self):
        self.assertGreater(prompt_budget.size(self.reviewer()["prompt"]), 93 * 1024)

    def test_on_linux_the_advisor_is_cut_to_one_claim_a_part_and_still_refused(self):
        """Unchanged, and why this issue exists."""
        entries = self.dispatch("agy")
        self.assertEqual(1, self.record()["app/COD/primary/part_size"])
        self.assertEqual(verify._CELL_CLAIMS_CAP, len(entries))
        for entry in entries:
            result, seen = self.launch(entry)
            self.assertTrue(base.is_oversized_refusal(result), result.error)
            self.assertIn("98304-byte argv budget", result.error)
            self.assertEqual([], seen)

    def under_a_short_root(self, entry, length=16):
        """The bytes agy would be handed with the review root `length` characters
        long. The prompt names each file by its full path, so its size moves with
        the root, and a temporary folder's is not the same on every machine."""
        stand_in = "/" + "r" * (length - 1)
        return prompt_budget.launch_size("agy", entry["prompt"].replace(self.root, stand_in))

    def test_on_linux_a_cod_cell_fits_only_well_under_the_caps(self):
        """#3856, the seat's correction: "a COD cell no longer fits" is true near the
        caps and not of a small cell. The prompt is about 96 KB before its first file
        or claim, of 98,304 bytes."""
        budget = prompt_budget.ARGV_BUDGET_BYTES
        guide = review._ensure_ocrdb_guide(self.root, self.bundle)

        def reviewer(files, tests):
            with mock.patch("scripts.dispatch.registered_agent_name",
                            return_value="panopticon-domain-panel"):
                return review._cell_entry(
                    self.root, _manifest("agy"), "app", "COD", self.FILES[:files],
                    ["tests/test_f%02d.py" % i for i in range(tests)], "agy", self.bundle,
                    guide_path=guide)

        def advisor(files, description):
            self.cell(_claims(1, description))
            with mock.patch("scripts.dispatch.registered_agent_name",
                            return_value="panopticon-domain-advisor"):
                return verify._verify_entry(
                    self.root, _manifest("agy"), "app", "COD", self.FILES[:files],
                    self.loaded(), "agy", self.bundle, "primary", guide_path=guide)
        # The reviewer: ten files fit with 2 KB to spare. 48 files and 48 tests are at
        # the budget under a 16-character root and over it under a longer one.
        self.assertLess(self.under_a_short_root(reviewer(10, 0)), budget - 1536)
        at_the_caps = reviewer(48, 48)
        self.assertLess(abs(budget - self.under_a_short_root(at_the_caps)), 1024)
        self.assertGreater(self.under_a_short_root(at_the_caps, 60), budget)
        # The advisor, one claim in the part: with ten files a description of 500
        # characters fits and one at the cap does not; with 48 files neither does.
        self.assertLess(self.under_a_short_root(advisor(10, "d" * 500)), budget - 512)
        self.assertGreater(self.under_a_short_root(advisor(10, "d" * verify._CLAIM_DESC_CAP)),
                           budget)
        self.assertGreater(self.under_a_short_root(advisor(48, "d" * 500)), budget)
        # And none fits with the room a retry's note needs, on any root.
        self.assertGreater(
            prompt_budget.launch_size("agy", advisor(1, "d")["prompt"].replace(self.root, "/r"))
            + verify.retry_feedback_reserve(), budget)

    def test_on_linux_every_cod_cell_is_cut_to_one_claim_a_part(self):
        """Because no part fits with the retry reserve, however small its claims."""
        self.cell(_claims(3, "short"))
        entries = self.dispatch("agy")
        self.assertEqual(1, self.record()["app/COD/primary/part_size"])
        self.assertEqual(3, len(entries))

    def test_on_macos_the_advisor_at_the_caps_is_a_few_large_parts_that_launch(self):
        """25 claims at the description cap, not all ASCII, are 210 KB as one
        prompt: over agy's cut. They are split to fit under the budget."""
        with _on("darwin"):
            entries = self.dispatch("agy")
            size = self.record()["app/COD/primary/part_size"]
            self.assertGreater(size, verify._CELL_CLAIMS_CAP // 2)
            self.assertLess(size, verify._CELL_CLAIMS_CAP)
            self.assertEqual(2, len(entries))
            self.assertGreater(prompt_budget.size(entries[0]["prompt"]), ONE_ARGUMENT)
            for entry in entries:
                prompt = entry["prompt"]
                self.assertTrue(prompt_budget.fits("agy", prompt, verify.retry_feedback_reserve()))
                self.assertLess(prompt_budget.size(prompt) + verify.retry_feedback_reserve(),
                                prompt_budget.AGY_PROMPT_CUT_BYTES)
                result, seen = self.launch(entry)
                self.assertFalse(base.is_oversized_refusal(result), result.error)
                self.assertTrue(result.launched)
                self.assertEqual(1, len(seen))
                self.assertEqual(1, seen[0].count(prompt))
                self.assertEqual("-p", seen[0][seen[0].index(prompt) - 1])

    def test_on_macos_an_ascii_advisor_at_the_caps_is_one_whole_part(self):
        self.cell(_claims(verify._CELL_CLAIMS_CAP, "d" * verify._CLAIM_DESC_CAP))
        with _on("darwin"):
            entries = self.dispatch("agy")
            self.assertEqual(verify._CELL_CLAIMS_CAP,
                             self.record()["app/COD/primary/part_size"])
            self.assertEqual(1, len(entries))
            self.assertGreater(prompt_budget.size(entries[0]["prompt"]), ONE_ARGUMENT)
            result, seen = self.launch(entries[0])
            self.assertTrue(result.launched)
            self.assertEqual(1, seen[0].count(entries[0]["prompt"]))

    def test_on_macos_kimi_is_still_cut_as_on_linux(self):
        with _on("darwin"):
            self.dispatch("kimi")
            self.assertEqual(1, self.record()["app/COD/primary/part_size"])

    def test_on_macos_the_reviewer_launches(self):
        entry = self.reviewer()
        with _on("darwin"):
            self.assertTrue(prompt_budget.fits("agy", entry["prompt"]))
            result, seen = self.launch(entry)
            self.assertFalse(base.is_oversized_refusal(result), result.error)
            self.assertEqual(1, seen[0].count(entry["prompt"]))
        result, seen = self.launch(dict(entry, prompt=entry["prompt"] + "x" * 4096))
        self.assertTrue(base.is_oversized_refusal(result))      # Linux
        self.assertEqual([], seen)

    def test_on_macos_the_reviewer_at_the_caps_is_well_under_agys_budget(self):
        """#3856, on the catalogue as it ships: 48 files, 48 tests and the pointer to
        the all-domain guide. About 98 KB, of 176 KiB."""
        guide = review._ensure_ocrdb_guide(self.root, self.bundle)
        self.assertTrue(guide and os.path.isfile(guide))
        with mock.patch("scripts.dispatch.registered_agent_name",
                        return_value="panopticon-domain-panel"):
            entry = review._cell_entry(self.root, _manifest("agy"), "app", "COD", self.FILES,
                                       ["tests/test_f%02d.py" % i for i in range(48)],
                                       "agy", self.bundle, guide_path=guide)
        size = prompt_budget.launch_size("agy", entry["prompt"])
        self.assertIn(guide, entry["prompt"])
        self.assertGreater(size, COD_MENU_0_7_0 + 8 * 1024)
        # With room to spare for a review root far longer than this one.
        self.assertLess(size, prompt_budget.AGY_MACOS_ARGV_BUDGET_BYTES - 64 * 1024)
        with _on("darwin"):
            self.assertTrue(prompt_budget.fits("agy", entry["prompt"]))
            self.assertIsNone(base.refuse_oversized_prompt("agy", entry))

    def test_on_macos_the_advisor_at_the_caps_is_in_parts_that_each_fit_with_the_reserve(self):
        """#3856, on the catalogue as it ships: 25 claims, each description at its
        cap. As one prompt that is 154 KB when the descriptions are ASCII, 211 KB when
        they are not, and 404 KB when every character is three bytes; the last two are
        over the budget, and over agy's own cut. The cell is split by bytes, and every
        part fits with the room a retry's note needs."""
        reserve = verify.retry_feedback_reserve()
        cap = verify._CELL_CLAIMS_CAP
        for kind, description, parts in (
                ("ASCII", "d" * verify._CLAIM_DESC_CAP, 1),
                ("not all ASCII",
                 ("a na\u00efve caf\u00e9 r\u00e9sum\u00e9 \u2014 " * 100)[:verify._CLAIM_DESC_CAP], 2),
                ("every character three bytes", "\u2014" * verify._CLAIM_DESC_CAP, 5)):
            with self.subTest(descriptions=kind):
                _Cell.setUp(self)
                self.cell(_claims(cap, description))
                with _on("darwin"):
                    entries = self.dispatch("agy")
                    record = self.record()
                    size = record["app/COD/primary/part_size"]
                    self.assertEqual((parts, parts), (len(entries), record["app/COD/primary/parts"]))
                    self.assertEqual(parts, -(-cap // size))
                    self.assertEqual(cap, len(record["app/COD/primary/claims"]))
                    for entry in entries:
                        prompt = entry["prompt"]
                        self.assertTrue(prompt_budget.fits("agy", prompt, reserve))
                        self.assertLess(prompt_budget.launch_size("agy", prompt) + reserve,
                                        prompt_budget.AGY_PROMPT_CUT_BYTES)
                        self.assertIsNone(base.refuse_oversized_prompt("agy", entry))
                    # Every claim is in exactly one part, and the parts keep their order.
                    held = [title for entry in entries
                            for title in re.findall(r'"title": "(claim \d+)"', entry["prompt"])]
                    self.assertEqual(["claim %d" % i for i in range(cap)], held)

    def test_no_other_host_is_changed_by_the_platform(self):
        for host in ("claude", "codex", "gemini"):
            with self.subTest(host=host):
                sizes = []
                for where in ("linux", "darwin"):
                    self.fresh(again=True)
                    with _on(where):
                        entries = self.dispatch(host)
                    sizes.append((len(entries), self.record()["app/COD/primary/part_size"],
                                  [e["prompt"].replace(self.root, "ROOT") for e in entries]))
                self.assertEqual(sizes[0], sizes[1])
                self.assertEqual(1, sizes[0][0])

    def real_child(self, prompt):
        """A real child through the runner's own launcher, never a real `agy`."""
        seen = os.path.join(self.root, "seen.json")
        argv = [sys.executable, "-c", _FAKE_AGY % seen, "-p", prompt]
        with mock.patch.object(agy_runner, "DEFAULT_RUNNER", None), \
                mock.patch.object(agy_runner.Runner, "command", return_value=argv):
            result = self.agy().run_entry({"id": "verify-app-COD-primary", "prompt": prompt}, {})
        return result, seen

    def at_the_caps(self):
        with _on("darwin"):
            return self.dispatch("agy")[0]["prompt"]

    @unittest.skipUnless(sys.platform == "darwin", "an argument over 131,071 bytes, as macOS takes it")
    def test_a_fake_agy_binary_is_handed_the_whole_prompt_on_macos(self):
        prompt = self.at_the_caps()
        self.assertGreater(prompt_budget.size(prompt), ONE_ARGUMENT)
        with _on("darwin"):
            result, seen = self.real_child(prompt)
        self.assertNotIn("could not launch", result.error or "")
        with open(seen, encoding="utf-8") as fh:
            self.assertEqual(["-p", prompt], json.load(fh)["argv"])

    @unittest.skipUnless(sys.platform.startswith("linux"), "one argument's limit, as Linux has it")
    def test_the_same_child_on_linux(self):
        """The harness above, where it can run here: a prompt under the Linux
        budget reaches the child whole, and the macOS-sized one, were the budget
        wrongly macOS's on Linux, never starts. That is the launch failure the
        Linux budget is there to prevent."""
        small = self.at_the_caps().encode("utf-8")[:prompt_budget.ARGV_BUDGET_BYTES].decode(
            "utf-8", "ignore")
        result, seen = self.real_child(small)
        self.assertTrue(result.ok, result.error)
        with open(seen, encoding="utf-8") as fh:
            self.assertEqual(["-p", small], json.load(fh)["argv"])
        os.unlink(seen)
        with _on("darwin"):
            result, seen = self.real_child(self.at_the_caps())
        self.assertIn("could not launch agy", result.error)
        self.assertFalse(os.path.exists(seen))


class _SmallMenuCell(_Cell):
    """`_Cell` on the shipped catalogue with COD cut down (`_cod_cut_down`): a menu
    that leaves an argument host on Linux room for claims, so a cell is split into
    parts that fit and the split itself can be tested."""

    def setUp(self):
        super().setUp()
        self.bundle = _cod_cut_down()


class TestARunResumedOnTheOtherPlatform(_SmallMenuCell):
    """#3871: a cell's part size is recorded at its first dispatch and kept, so
    part N answers for the same claims wherever the run goes on."""

    def setUp(self):
        super().setUp()
        self.cell(_claims(verify._CELL_CLAIMS_CAP,
                          ("a na\u00efve caf\u00e9 r\u00e9sum\u00e9 \u2014 " * 100)
                          [:verify._CLAIM_DESC_CAP]))

    def test_sized_on_macos_then_linux_keeps_its_parts_and_refuses_the_large_one(self):
        with _on("darwin"):
            first = self.dispatch("agy")
        size = self.record()["app/COD/primary/part_size"]
        self.assertEqual(verify._CELL_CLAIMS_CAP, size)     # on the cut-down menu
        self.assertEqual(1, len(first))
        again = self.dispatch("agy")                    # Linux
        self.assertEqual(size, self.record()["app/COD/primary/part_size"])
        self.assertEqual([e["prompt"] for e in first], [e["prompt"] for e in again])
        self.assertGreater(prompt_budget.size(again[0]["prompt"]), ONE_ARGUMENT)
        result = agy_runner.Runner("agy", runner=_never).run_entry(again[0], {})
        self.assertTrue(base.is_oversized_refusal(result), result.error)
        self.assertFalse(result.launched)

    def test_sized_on_linux_then_macos_keeps_its_smaller_parts_and_they_fit(self):
        first = self.dispatch("agy")                    # Linux
        size = self.record()["app/COD/primary/part_size"]
        self.assertLess(size, verify._CELL_CLAIMS_CAP)
        with _on("darwin"):
            again = self.dispatch("agy")
            self.assertEqual(size, self.record()["app/COD/primary/part_size"])
            self.assertEqual([e["prompt"] for e in first], [e["prompt"] for e in again])
            for entry in again:
                self.assertIsNone(base.refuse_oversized_prompt("agy", entry))


class TestOnASmallerMenuAnAdvisorAtTheCapsIsSplitToFit(_SmallMenuCell):
    """25 claims at the 2,000-character description cap, on a COD menu cut down to
    48 KB (`_cod_cut_down`). On the menu as it ships no part fits an argument host
    on Linux with room for a retry: `TestCodOnTheFullCatalogueLaunchesOnMacOS`."""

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
                # Rendered as the dispatch renders it (gate run 1, item 7): with
                # the guide path, whose length is in every prompt.
                reserve = verify.retry_feedback_reserve()
                same, bigger = ([verify._verify_entry(
                    self.root, _manifest(host), "app", "COD", self.FILES, chunk, host,
                    self.bundle, "primary", part,
                    guide_path=review._ensure_ocrdb_guide(self.root, self.bundle))
                    for part, chunk in enumerate(verify._cell_chunks(self.claims, n))]
                    for n in (size, size + 1))
                self.assertEqual([e["prompt"] for e in entries], [e["prompt"] for e in same])
                self.assertTrue(all(prompt_budget.fits(host, e["prompt"], reserve)
                                    for e in same))
                self.assertFalse(all(prompt_budget.fits(host, e["prompt"], reserve)
                                     for e in bigger))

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

    def test_at_heavy_claims_are_split_by_their_escaped_size(self):
        """Gate run 1, item 1. The splitter measured raw bytes and gemini's runner
        refused on escaped ones, so both parts of a cell were refused where a
        smaller part size fit. gemini is on stdin now; the rule is held here at
        an argument's budget, where it bit."""
        self.cell(_claims(verify._CELL_CLAIMS_CAP, "@a " * (verify._CLAIM_DESC_CAP // 3)))
        small = prompt_budget.ARGV_BUDGET_BYTES
        with mock.patch.dict(prompt_budget._BUDGETS, {"stdin": small, "argv": small}):
            entries = self.dispatch("gemini")
            self.assertGreater(len(entries), 1)
            added = sum(prompt_budget.launch_size("gemini", e["prompt"])
                        - prompt_budget.size(e["prompt"]) for e in entries)
            self.assertGreater(added, 10000)          # the escaping is most of a part
            for entry in entries:
                self.assertIsNone(base.refuse_oversized_prompt("gemini", entry))

    def test_a_retry_note_never_pushes_a_part_over(self):
        """Gate run 1, item 2. A refused reply is dispatched again with a note
        added to its prompt (`rejected_replies.retry_block`). A part sized to the
        budget exactly then no longer fit, and the cell's attempts were spent.
        Every part is now sized with the note's largest size to spare."""
        largest = max(prompt_budget.size(e["prompt"]) for e in self.dispatch("kimi"))
        note = rejected_replies.RETRY_PROMPT_BLOCK % {
            "attempt_phrase": " 2", "reason": json.dumps("missing _panopticon " * 10),
            "shape": persist.ENVELOPE_SHAPES["verify-cell"]}
        self.assertGreater(prompt_budget.size(note), 500)
        self.setUp()
        # A budget the first split's largest part fits with 100 bytes to spare.
        with mock.patch.dict(prompt_budget._BUDGETS, {"argv": largest + 100}):
            entries = self.dispatch("kimi")
            for entry in entries:
                self.assertTrue(prompt_budget.fits("kimi", entry["prompt"] + note))
                self.assertIsNone(base.refuse_oversized_prompt(
                    "kimi", dict(entry, prompt=entry["prompt"] + note)))

    def test_the_reserve_is_the_notes_upper_bound(self):
        reserve = verify.retry_feedback_reserve()
        self.assertEqual(rejected_replies.retry_block_max_bytes(), reserve)
        self.assertLess(reserve, 4096)
        cap = persist.REASON_CAP
        for reason in ("@" * cap, "\U0001f600" * cap, "\x00" * cap, '"' * cap,
                       "\\" * cap, "\u00e9" * cap, "x" * (cap * 50)):
            for shape in list(persist.ENVELOPE_SHAPES.values()) + ["a single JSON object"]:
                # As `retry_block` builds it.
                note = rejected_replies.RETRY_PROMPT_BLOCK % {
                    "attempt_phrase": " %d" % rejected_replies.ATTEMPT_CAP,
                    "reason": json.dumps(reason[:cap]), "shape": shape}
                for host in RUNNERS:
                    self.assertLessEqual(prompt_budget.launch_size(host, note), reserve)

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


class TestACellOfMoreThanTheCapIsSplitByBytesToo(_SmallMenuCell):
    """Gate run 1, item 4: a scope of more than 25 claims, on 0.7.0."""

    COUNT = 60

    def setUp(self):
        super().setUp()
        self.cell(_claims(self.COUNT, ("a na\u00efve caf\u00e9 \u2014 " * 200)
                          [:verify._CLAIM_DESC_CAP]))
        self.claims = self.loaded()
        self.assertEqual(self.COUNT, len(self.claims))

    def test_the_sizes_tried(self):
        cap = verify._CELL_CLAIMS_CAP
        self.assertEqual(list(range(cap, 0, -1)), verify._part_sizes_to_try(cap + 1))
        self.assertEqual(list(range(cap, 0, -1)), verify._part_sizes_to_try(self.COUNT))
        self.assertEqual([cap] + list(range(cap - 1, 0, -1)), verify._part_sizes_to_try(cap))
        self.assertEqual([cap, 2, 1], verify._part_sizes_to_try(3))

    def test_an_argv_host_gets_the_largest_size_that_fits(self):
        entries = self.dispatch("kimi")
        size = self.record()["app/COD/primary/part_size"]
        self.assertGreater(size, 1)
        self.assertLess(size, verify._CELL_CLAIMS_CAP)
        self.assertEqual(-(-self.COUNT // size), len(entries))
        self.assertEqual(len(entries), self.record()["app/COD/primary/parts"])
        for entry in entries:
            self.assertIsNone(base.refuse_oversized_prompt("kimi", entry))
        ids = [c["id"] for c in self.claims]
        for part, entry in enumerate(entries):
            for claim in ids:
                self.assertEqual(claim in ids[part * size:(part + 1) * size],
                                 '"id": "%s"' % claim in entry["prompt"], (part, claim))

    def test_a_stdin_host_gets_parts_of_the_cap(self):
        entries = self.dispatch("claude")
        self.assertEqual(verify._CELL_CLAIMS_CAP, self.record()["app/COD/primary/part_size"])
        self.assertEqual(3, len(entries))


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
                self.assertTrue(base.is_oversized_refusal(refusal))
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
        # Its own record, and the dispatch count says what was dispatched: one.
        self.assertEqual({"verify:app/COD/primary": "%s: prompt-too-large: x" % entries[0]["id"]},
                         self.attempts(budget.FINAL_FILE))
        self.assertEqual(1, self.attempts()["app/COD/primary"])
        self.assertTrue(verify._verify_cell_done(self.root, _manifest("kimi"), "app", "COD",
                                                 "primary"))
        # The phase never emits it again.
        self.assertEqual([], [e for e in self.dispatch("kimi")
                              if e.get("stage") == "primary"])
        # Called again, it writes nothing more, and the first reason stands.
        before = os.stat(runio._pano(self.root, budget.FINAL_FILE)).st_mtime_ns
        persist.end_retries(self.root, "verify", entries, {entries[0]["id"]: "another"})
        self.assertEqual(before, os.stat(runio._pano(self.root, budget.FINAL_FILE)).st_mtime_ns)
        self.assertEqual(1, self.attempts()["app/COD/primary"])

    def test_no_refund_and_no_mark_reopens_it(self):
        """Gate run 2, item 3. The retries were ended by filling the counter to its
        cap. A sibling's refund lowered it again, and a hand-out mark a killed
        process left read as a dispatch that had not ended; each reopened the cell."""
        entries = self.dispatch("kimi")
        persist.end_retries(self.root, "verify", entries, {})
        # The mark is still there: the process died before clearing it.
        self.assertTrue(budget.outstanding(self.root, "verify:app/COD/primary"))
        self.assertTrue(verify._verify_exhausted(self.root, "app/COD/primary"))
        # A pause that never launched a sibling, then an outage: two give-backs.
        persist.rollback_markers(self.root, "verify", entries)
        persist.rollback_markers(self.root, "verify", entries)
        self.assertEqual(0, self.attempts()["app/COD/primary"])
        self.assertTrue(verify._verify_exhausted(self.root, "app/COD/primary"))
        self.assertEqual([], [e for e in self.dispatch("kimi")
                              if e.get("stage") == "primary"])

    def test_a_review_cell_is_not_reopened_either(self):
        entry = {"id": "review-app-COD", "group": "app", "domain": "COD",
                 "out_file": os.path.join(self.root, "nowhere.json")}
        review._record_attempts(self.root, [review._cell_key("app", "COD")])
        budget.mark_handouts(self.root, [entry], [entry], review._budget_key)
        self.assertTrue(budget.outstanding(self.root, "review:" + review._cell_key("app", "COD")))
        persist.end_retries(self.root, "review", [entry], {})
        self.assertTrue(review._cell_exhausted(self.root, "app", "COD"))
        persist.rollback_markers(self.root, "review", [entry])
        self.assertTrue(review._cell_exhausted(self.root, "app", "COD"))

    def test_a_reset_reopens_it(self):
        import scripts.phases.run_artifacts as run_artifacts
        self.assertIn(budget.FINAL_FILE, run_artifacts._RESET_GLOBS)

    def test_a_record_that_cannot_be_read_refuses(self):
        for planted in ('{"verify:app/COD/primary": ""}', '{"verify:app/COD/primary": 3}',
                        '{"verify:app/COD/primary": null}', "[]", "{"):
            with self.subTest(planted=planted):
                with open(runio._pano(self.root, budget.FINAL_FILE), "w", encoding="utf-8") as fh:
                    fh.write(planted)
                with self.assertRaises(runio.DriverError) as refused:
                    verify._verify_exhausted(self.root, "app/COD/primary")
                self.assertIn("--reset", str(refused.exception))
                with self.assertRaises(runio.DriverError):
                    review._cell_exhausted(self.root, "app", "COD")

    def test_a_budget_is_closed_with_a_name_and_a_reason(self):
        for reasons in ({"": "why"}, {"verify:x": ""}, {"verify:x": None}, {7: "why"}):
            with self.subTest(reasons=reasons):
                with self.assertRaises(ValueError):
                    budget.make_final(self.root, reasons)
        self.assertEqual({}, self.attempts(budget.FINAL_FILE))
        self.assertEqual(["a"], budget.make_final(self.root, {"a": "first"}))
        self.assertEqual(["b"], budget.make_final(self.root, {"a": "second", "b": "why"}))
        self.assertEqual({"a": "first", "b": "why"}, self.attempts(budget.FINAL_FILE))
        self.assertTrue(budget.is_final(self.root, "a"))
        self.assertFalse(budget.is_final(self.root, "c"))

    def test_several_refused_parts_of_one_cell_spend_its_budget_once(self):
        """Gate run 1, item 5: the parts of a cell share one budget. Three refused
        parts end it at the cap, not at three times what was owed."""
        self.cell(_claims(3, "d" * verify._CLAIM_DESC_CAP))
        with mock.patch.dict(prompt_budget._BUDGETS, {"argv": 4096}):
            entries = self.dispatch("kimi")
        self.assertEqual(3, len(entries))
        self.assertEqual({"app/COD/primary"}, {verify._dispatch_key(e) for e in entries})
        self.assertEqual(1, self.attempts()["app/COD/primary"])
        self.assertIsNone(persist.end_retries(
            self.root, "verify", entries, {e["id"]: "why " + e["id"] for e in entries}))
        # One record for the cell, with the first part's reason.
        self.assertEqual({"verify:app/COD/primary": "%s: why %s" % ((entries[0]["id"],) * 2)},
                         self.attempts(budget.FINAL_FILE))
        # And as the loop calls it: once for each part as it lands.
        for entry in entries:
            self.assertIsNone(persist.end_retries(self.root, "verify", [entry], {}))
        self.assertEqual(["verify:app/COD/primary"], list(self.attempts(budget.FINAL_FILE)))
        self.assertEqual(1, self.attempts()["app/COD/primary"])

    def test_a_review_cell_is_exhausted(self):
        entry = {"id": "review-app-COD", "group": "app", "domain": "COD"}
        self.assertFalse(review._cell_exhausted(self.root, "app", "COD"))
        self.assertIsNone(persist.end_retries(self.root, "review", [entry], {}))
        self.assertEqual(["review:" + review._cell_key("app", "COD")],
                         list(self.attempts(budget.FINAL_FILE)))
        self.assertEqual({}, self.attempts(review._ATTEMPTS_FILE))
        self.assertTrue(review._cell_exhausted(self.root, "app", "COD"))
        self.assertFalse(review._cell_exhausted(self.root, "app", "SEC"))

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
        self.assertEqual({}, self.attempts(budget.FINAL_FILE))

    def test_what_is_not_an_entry_is_ignored(self):
        """Gate run 2, item 4 (E02): an item that is not an entry names no budget
        and no id, so it neither closes anything nor stops the run."""
        for checkpoint in ("verify", "review", "scout", None):
            with self.subTest(checkpoint=checkpoint):
                self.assertIsNone(persist.end_retries(
                    self.root, checkpoint, ["not-an-entry", None, 7, ["x"]], {}))
        self.assertEqual({}, self.attempts(budget.FINAL_FILE))
        # Beside a real one, only the real one counts.
        entry = {"id": "review-app-COD", "group": "app", "domain": "COD"}
        self.assertIsNone(persist.end_retries(self.root, "review", ["not-an-entry", entry], {}))
        self.assertEqual(["review:" + review._cell_key("app", "COD")],
                         list(self.attempts(budget.FINAL_FILE)))

    def test_an_entry_without_a_whole_cell_has_no_budget(self):
        """Gate run 2, item 4 (E05): a null or missing group, domain or stage is not
        a cell. Such an entry stops the run by name; it never closes a cell whose
        name was made from `None`."""
        cases = (("review", {"id": "r1", "group": "app", "domain": None}),
                 ("review", {"id": "r2", "group": None, "domain": "COD"}),
                 ("review", {"id": "r3", "group": "app"}),
                 ("review", {"id": "r4", "group": "", "domain": "COD"}),
                 ("verify", {"id": "v1", "group": "app", "domain": None, "stage": "primary"}),
                 ("verify", {"id": "v2", "group": "app", "domain": "COD", "stage": None}),
                 ("verify", {"id": "v3", "group": None, "domain": "COD", "stage": "primary"}))
        for checkpoint, entry in cases:
            with self.subTest(entry=entry):
                stop = persist.end_retries(self.root, checkpoint, [entry], {entry["id"]: "why"})
                self.assertIn("entry %s was not launched: why" % entry["id"], stop)
        self.assertEqual({}, self.attempts(budget.FINAL_FILE))
        self.assertEqual({}, self.attempts(review._ATTEMPTS_FILE))
        # One such entry beside a real cell stops the run and closes nothing.
        real = {"id": "review-app-COD", "group": "app", "domain": "COD"}
        self.assertIn("r1", persist.end_retries(self.root, "review", [real, cases[0][1]], {}))
        self.assertEqual({}, self.attempts(budget.FINAL_FILE))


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
                "kimi", dict(entry, prompt="x" * (prompt_budget.ARGV_BUDGET_BYTES + 1)))

    def loop(self, runner, floor=("SEC",)):
        d, floor = self._repo(floor)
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
        self.assertTrue(mine[0]["error"].startswith("prompt-too-large: "))
        self.assertFalse(mine[0]["ok"])
        self.assertIs(False, mine[0]["launched"])
        self.assertTrue(budget.is_final(d, "verify:app/SEC/primary"))
        self.assertEqual(1, verify._verify_attempts(d, "app", "SEC", "primary"))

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
        self.assertTrue(errors[runner.ENTRY].startswith("prompt-too-large: "))

    def test_the_retries_are_spent_before_the_refusal_is_in_the_ledger(self):
        """Gate run 1, item 6. They were spent after the batch closed: a process
        killed in between left the refusal recorded and the cell still owed its
        retries, and the resume dispatched it to be refused again."""
        runner, at_the_row, real = self.Oversized(), [], loop_batch.record_entry

        def recording(entry, result, timing, run_dir, *rest):
            if entry["id"] == runner.ENTRY:
                root = run_dir.split(os.sep + ".panopticon" + os.sep)[0]
                at_the_row.append(budget.is_final(root, "verify:app/SEC/primary"))
            return real(entry, result, timing, run_dir, *rest)
        with mock.patch.object(loop_batch, "record_entry", recording):
            _d, status, _slept, _rows = self.loop(runner)
        self.assertEqual("complete", status["status"], status)
        self.assertEqual([True], at_the_row)

    def test_a_host_that_says_the_words_is_retried_as_any_failed_launch(self):
        """Gate run 1, item 3: `launched` is True and no typed field is set, so
        this is a failed launch. The text is the host's."""
        class Says(FakeRunner):
            def run_entry(self, entry, env):
                if entry["id"] != "verify-app-SEC-primary" or self.launched.count(entry["id"]):
                    return super().run_entry(entry, env)
                self.launched.append(entry["id"])
                return base.RunResult.failed(
                    entry["id"], "prompt-too-large: the prompt is 9 bytes, says the host")
        runner = Says()
        d, status, slept, _rows = self.loop(runner)
        self.assertEqual("complete", status["status"], status)
        self.assertEqual(2, runner.launched.count("verify-app-SEC-primary"))
        self.assertEqual([2.0], slept)
        self.assertLess(verify._verify_attempts(d, "app", "SEC", "primary"),
                        verify._MAX_VERIFY_ATTEMPTS)
        self.assertFalse(budget.is_final(d, "verify:app/SEC/primary"))

    def test_every_returned_entry_is_recorded_when_the_retries_cannot_be_ended(self):
        """Gate run 2, item 1. Ending the retries can fail for any reason the disk
        has (`OSError`), not only a record that will not parse. Whatever it is, it
        must not leave the loop that records results: the batch's stream is
        abandoned there, and the refused entry and every peer still to be yielded
        lose their rows. Caught as `ValueError` only, 12 returned entries kept 7."""
        floor = ("SEC", "ACC", "ARC", "TST")
        runner = self.Oversized()
        runner.ENTRY = "review-app-SEC"
        with mock.patch.object(persist, "end_retries",
                               side_effect=OSError(28, "No space left on device")):
            _d, status, _slept, rows = self.loop(runner, floor)
        self.assertEqual("error", status["status"], status)
        self.assertIn("entry review-app-SEC is prompt-too-large and its retries could not "
                      "be ended: OSError", status["message"])
        self.assertEqual(sorted("review-app-%s" % x for x in floor), sorted(runner.launched))
        self.assertEqual(sorted(runner.launched), sorted(row["entry_id"] for row in rows))
        (mine,) = [row for row in rows if row["entry_id"] == runner.ENTRY]
        self.assertTrue(mine["error"].startswith("prompt-too-large: "))
        self.assertEqual(3, sum(bool(row["ok"]) for row in rows))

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


class _ThreeClaims(Replies):
    """A review cell of three claims, so its advisor has three parts at one claim each."""

    def findings(self, entry):
        (one,) = super().findings(entry)
        return [dict(one, title="issue %d" % i, description="a schema-valid test finding %d" % i,
                     location={"file": "src/app.py", "line_start": 1 + i % 2})
                for i in range(3)]


class _Killed(BaseException):
    """The process is gone: no handler in the loop sees it."""


class TestARefusedPartStaysRefused(_HeadlessLoopCase):
    """Gate run 2, item 3, through the whole loop. An advisor cell in three parts
    that share one budget; one part is refused as `prompt-too-large`. Whatever then
    happens to its siblings, and whenever the process stops, that part is launched
    once and has one row."""

    PARTS = ["verify-app-SEC-primary", "verify-app-SEC-primary-part1",
             "verify-app-SEC-primary-part2"]

    class Runner(FakeRunner):
        refused: str = ""
        quota: str = ""
        pause = None

        def run_entry(self, entry, env):
            eid = entry["id"]
            if eid == self.refused:
                self.launched.append(eid)
                if self.pause is not None:
                    self.pause.event.set()       # as the SIGUSR1 handler does
                return base.refuse_oversized_prompt(
                    "kimi", dict(entry, prompt="x" * (prompt_budget.ARGV_BUDGET_BYTES + 1)))
            if eid == self.quota and not self.launched.count(eid):
                self.launched.append(eid)
                return self._fault(entry, "outage")
            return super().run_entry(entry, env)

    def setUp(self):
        capped = mock.patch.object(verify, "_CELL_CLAIMS_CAP", 1)
        capped.start()
        self.addCleanup(capped.stop)

    def runner(self, **fields):
        runner = self.Runner(replies=_ThreeClaims())
        for name, value in fields.items():
            setattr(runner, name, value)
        return runner

    def run_loop(self, d, floor, runner, pause=None, seed=True):
        args = self._args(d, "--concurrency", "1")
        with mock.patch.object(orchestrate, "_after_first_run",
                               side_effect=lambda rr: seed and self._seed_coverage(rr, floor)), \
                mock.patch("scripts.runners.base.runner_for", return_value=runner), \
                mock.patch.object(outage.FailureTally, "pause_before_launch",
                                  lambda *a, **k: None), \
                contextlib.redirect_stdout(io.StringIO()), \
                contextlib.redirect_stderr(io.StringIO()):
            return orchestrate.loop(args, pause=pause or loop_setup.PauseRequest())

    def refusals(self, d, entry_id):
        rows = []
        for folder, _dirs, files in os.walk(os.path.join(d, ".panopticon")):
            for name in files:
                if name == "dispatch-ledger.jsonl":
                    with open(os.path.join(folder, name), encoding="utf-8") as fh:
                        rows += [json.loads(line) for line in fh if line.strip()]
        return [row for row in rows if row.get("entry_id") == entry_id
                and str(row.get("error")).startswith("prompt-too-large: ")]

    def once(self, d, runner):
        self.assertEqual(1, runner.launched.count(runner.refused), runner.launched)
        self.assertEqual(1, len(self.refusals(d, runner.refused)))
        self.assertTrue(budget.is_final(d, "verify:app/SEC/primary"))

    def test_the_cell_has_three_parts(self):
        d, floor = self._repo()
        runner = self.runner()
        self.assertEqual("complete", self.run_loop(d, floor, runner)["status"])
        self.assertEqual(self.PARTS, sorted(e for e in runner.launched
                                            if e.startswith("verify-app-SEC-primary")))

    def test_a_pause_that_leaves_a_sibling_unlaunched(self):
        d, floor = self._repo()
        pause = loop_setup.PauseRequest()
        runner = self.runner(refused=self.PARTS[0], pause=pause)
        status = self.run_loop(d, floor, runner, pause)
        self.assertEqual("paused", status["status"], status)
        self.assertEqual([self.PARTS[0]], [e for e in runner.launched if e.startswith("verify-")])
        # The two parts never launched were given their dispatch back.
        self.assertEqual(0, verify._verify_attempts(d, "app", "SEC", "primary"))
        self.once(d, runner)
        runner.pause = None
        status = self.run_loop(d, floor, runner, seed=False)
        self.assertEqual("complete", status["status"], status)
        self.once(d, runner)

    def test_a_sibling_whose_quota_failure_is_refunded(self):
        d, floor = self._repo()
        runner = self.runner(refused=self.PARTS[0], quota=self.PARTS[1])
        first = self.run_loop(d, floor, runner)
        self.assertIn(first["status"], ("paused", "complete"), first)
        self.assertEqual(1, runner.launched.count(self.PARTS[1]))
        self.assertLessEqual(verify._verify_attempts(d, "app", "SEC", "primary"), 1)
        self.once(d, runner)
        if first["status"] == "paused":
            status = self.run_loop(d, floor, runner, seed=False)
            self.assertEqual("complete", status["status"], status)
        self.once(d, runner)

    def test_a_process_killed_after_the_row(self):
        d, floor = self._repo()
        runner = self.runner(refused=self.PARTS[0])
        real = budget.handouts_ended

        def killed(review_root, entries):
            if [e.get("id") for e in entries] == [runner.refused]:
                raise _Killed()
            return real(review_root, entries)
        with mock.patch.object(budget, "handouts_ended", killed):
            with self.assertRaises(_Killed):
                self.run_loop(d, floor, runner)
        # The row is written, and the hand-out mark was never cleared.
        self.assertEqual(1, len(self.refusals(d, runner.refused)))
        self.assertTrue(budget.outstanding(d, "verify:app/SEC/primary"))
        self._stamp_crash_owner(runner.run_dir, pid=dead_pid())
        status = self.run_loop(d, floor, runner, seed=False)
        self.assertEqual("complete", status["status"], status)
        self.once(d, runner)


class TestTheBackupRoundIsBuiltWithTheGuide(_Cell):
    """Gate run 2, item 5. `_sized_parts` sizes a cell's parts from the prompts its
    builder returns. The backup round's builder must render the prompt that is
    launched: the one with the guide's path in it."""

    def test_the_backup_builder_passes_the_guide_path(self):
        self.cell(_claims(2, "short"))
        seen = []
        real = verify._verify_entry

        def recording(*args, **kwargs):
            seen.append((args[8] if len(args) > 8 else kwargs.get("stage"),
                         kwargs.get("guide_path")))
            return real(*args, **kwargs)
        with (mock.patch.object(verify, "_verify_entry", recording),
              mock.patch.object(verify, "_cell_backup_findings",
                                lambda root, manifest, group, domain, bundle=None:
                                self.loaded()),
              mock.patch("scripts.dispatch.registered_agent_name",
                         return_value="panopticon-domain-advisor")):
            guide = review._ensure_ocrdb_guide(self.root, self.bundle)
            result = verify._verify_backup_execute(self.root, _manifest("kimi"), "kimi",
                                                   self.bundle, guide_path=guide)
        self.assertEqual("checkpoint", result.kind)
        self.assertTrue(guide and os.path.isabs(guide))
        backups = [passed for stage, passed in seen if stage == "backup"]
        self.assertTrue(backups)
        self.assertEqual({guide}, set(backups), seen)
        with open(runio._pano(self.root, "dispatch-request.json"), encoding="utf-8") as fh:
            entries = json.load(fh)["entries"]
        self.assertTrue(entries)
        for entry in entries:
            self.assertEqual("backup", entry["stage"])
            self.assertIn(guide, entry["prompt"])


if __name__ == "__main__":
    unittest.main()


class TestAFinalBudgetEverywhere(unittest.TestCase):
    """#3870: what else reads a budget closed for good (`budget.make_final`)."""

    def setUp(self):
        self.root = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.root, True)
        os.makedirs(runio._pano(self.root, ""), exist_ok=True)
        self.review = {"id": "review-app-COD", "group": "app", "domain": "COD"}
        self.verify = {"id": "verify-app-SEC-primary", "group": "app", "domain": "SEC",
                       "stage": "primary"}

    def test_its_dispatch_budget_has_nothing_left(self):
        # Session mode's status said `left: 3` for a cell the phase will never emit.
        for checkpoint, entry in (("review", self.review), ("verify", self.verify)):
            with self.subTest(checkpoint=checkpoint):
                self.assertEqual(3, persist.dispatch_budget(
                    self.root, checkpoint, [entry])[entry["id"]]["left"])
                persist.end_retries(self.root, checkpoint, [entry],
                                    {entry["id"]: "prompt-too-large: x"})
                self.assertEqual({"left": 0, "reemitted": 0}, persist.dispatch_budget(
                    self.root, checkpoint, [entry])[entry["id"]])

    def test_one_pass_over_the_cells_reads_the_record_once(self):
        persist.end_retries(self.root, "review", [self.review], {"review-app-COD": "x"})
        real, reads = runio._load_state_json, []

        def counting(path, what):
            if path.endswith(budget.FINAL_FILE):
                reads.append(path)
            return real(path, what)
        with mock.patch.object(coverage, "_discovered_groups", return_value=[("app", None)]), \
                mock.patch.object(coverage, "_effective_domains",
                                  return_value=["COD", "SEC", "INJ", "AUTH"]), \
                mock.patch.object(review, "_cell_done", return_value=False), \
                mock.patch.object(runio, "_load_state_json", side_effect=counting):
            self.assertEqual(["app/COD"], review.exhausted_cells(self.root, None))
        self.assertEqual(1, len(reads))

    def test_the_writer_says_it_relies_on_one_writer(self):
        self.assertIn("#3779", budget.make_final.__doc__)


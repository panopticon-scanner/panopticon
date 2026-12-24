"""A Claude guard that cannot answer refuses the call (`onFailure: block`).

Without the key, Claude Code lets a PreToolUse call go ahead when its hook fails
to start, times out or exits with an unexpected code: a guard that dies is a
fail-OPEN. Both guard entries now carry `"onFailure": "block"`, which makes such
a failure do what exit 2 does (Claude Code 2.1.295 or later; older builds are
refused before launch, tests/test_guard_floor.py).

What panopticon controls, and what these tests show without a live CLI: the
entry carries the key, and a guard process that is killed mid-call, or cannot
start, gives no allow -- it never exits 0 cleanly -- but an unexpected exit,
which is the failure `onFailure: block` turns into a refusal. That Claude Code
counts a signal-killed hook as an unexpected exit is an inference from its docs
("a non-zero exit other than 0 or 2"), not a documented sentence.
"""
import os
import shlex
import signal
import subprocess
import tempfile
import unittest

from scripts import guard_rules
from scripts import read_guard_hook
from scripts import write_guard_hook

GUARDS = (("read guard", read_guard_hook), ("write guard", write_guard_hook))


class TestTheEntriesBlockOnFailure(unittest.TestCase):

    def test_todays_entry_blocks_when_the_hook_fails(self):
        for label, guard in GUARDS:
            with self.subTest(guard=label):
                for policy in (None, "/tmp/policy.json"):
                    entry = guard._hook_entry(policy)
                    self.assertEqual(len(entry["hooks"]), 1)
                    handler = entry["hooks"][0]
                    self.assertEqual(set(handler), {"type", "command", "onFailure"})
                    self.assertEqual(handler["onFailure"], "block")
                    self.assertEqual(handler["type"], "command")

    def test_the_value_is_the_one_claude_code_names(self):
        self.assertEqual(guard_rules.ON_FAILURE, "block")
        self.assertEqual(guard_rules.ON_FAILURE_MIN_CLAUDE, (2, 1, 295))

    def test_only_todays_form_carries_it_and_the_forms_are_ordered_newest_first(self):
        self.assertEqual(guard_rules.HOOK_FORMS,
                         ("current", "before-on-failure", "before-3848"))
        for label, guard in GUARDS:
            with self.subTest(guard=label):
                today, before, before_3848 = guard._hook_entries("/tmp/policy.json")
                self.assertEqual(today, guard._hook_entry("/tmp/policy.json"))
                self.assertNotIn("onFailure", before["hooks"][0])
                self.assertNotIn("onFailure", before_3848["hooks"][0])
                # The forms differ only by the key, then by `-B`: the command is today's.
                self.assertEqual(before["hooks"][0]["command"], today["hooks"][0]["command"])
                self.assertNotIn(" -B ", before_3848["hooks"][0]["command"])

    def test_an_unknown_form_is_refused(self):
        with self.assertRaises(ValueError):
            guard_rules.hook_handler(["/usr/bin/python3", "-I", "-B", "/x.py"], (), "newest")

    def test_installing_writes_todays_entry(self):
        for label, guard in GUARDS:
            with self.subTest(guard=label), tempfile.TemporaryDirectory() as d:
                settings = os.path.join(d, "settings.json")
                policy = os.path.join(d, "policy.json")
                guard_rules._write_hook_entry(settings, guard.__file__, guard._hook_entry(policy))
                with open(settings, encoding="utf-8") as fh:
                    pre = __import__("json").load(fh)["hooks"]["PreToolUse"]
                self.assertEqual([h["hooks"][0]["onFailure"] for h in pre], ["block"])


class TestAGuardThatCannotAnswerGivesNoAllow(unittest.TestCase):
    """The guard as its entry runs it, through `sh` as the host does.

    The shell script is a fixed literal (`"$@"`, or `exec "$@"` behind a readiness byte),
    and the guard's argv rides in as separate arguments -- never interpolated into the
    script. That argv is the guard's own trusted argv plus its policy path, and is checked
    to be exactly what the entry's command spells."""

    # Before exec, the shell writes one byte to stderr: the test waits for it, so the
    # kill lands once the guard is starting -- no sleep, no timing guess.
    _READY_THEN_EXEC = 'printf r >&2; exec "$@"'
    # Run as the shell's child, as the host runs a hook command. Not `exec`: when exec
    # cannot find the program, macOS /bin/sh exits 126 where dash and bash exit 127.
    _RUN = '"$@"'

    def _argv(self, guard):
        policy = os.path.join(tempfile.gettempdir(), "policy.json")
        argv = [*guard._trusted_hook_argv(), os.path.abspath(policy)]
        command = guard._hook_entry(policy)["hooks"][0]["command"]
        self.assertEqual(shlex.split(command), argv)       # the entry runs exactly this
        return argv

    def test_a_guard_killed_mid_call_exits_unexpectedly_with_no_decision(self):
        for label, guard in GUARDS:
            with self.subTest(guard=label):
                # stdin is held open, so the guard is mid-call -- it has not been handed
                # its payload -- when it is killed.
                proc = subprocess.Popen(["/bin/sh", "-c", self._READY_THEN_EXEC, "sh",
                                         *self._argv(guard)],
                                        stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                        stderr=subprocess.PIPE)
                try:
                    self.assertEqual(proc.stderr.read(1), b"r")    # the guard is starting
                    proc.send_signal(signal.SIGKILL)
                    out, _err = proc.communicate(timeout=10)
                finally:
                    if proc.poll() is None:
                        proc.kill()
                        proc.wait(timeout=10)
                self.assertEqual(proc.returncode, -signal.SIGKILL)
                self.assertNotIn(proc.returncode, (0, 2))    # neither an allow nor exit 2
                self.assertEqual(out, b"")                    # no decision was printed

    def test_a_guard_that_cannot_start_exits_unexpectedly(self):
        # The interpreter the entry names is gone (an upgrade removed it, a venv was
        # deleted): the shell cannot start the guard at all.
        for label, guard in GUARDS:
            with self.subTest(guard=label):
                argv = self._argv(guard)
                argv[0] = os.path.join(tempfile.gettempdir(), "no-such-python-%d" % os.getpid())
                proc = subprocess.run(["/bin/sh", "-c", self._RUN, "sh", *argv],
                                      input=b"{}", capture_output=True, timeout=10)
                self.assertEqual(proc.returncode, 127)
                self.assertNotIn(proc.returncode, (0, 2))
                self.assertEqual(proc.stdout, b"")


if __name__ == "__main__":
    unittest.main()

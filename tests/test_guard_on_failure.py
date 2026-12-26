"""A Claude guard that cannot answer refuses the call (`onFailure: block`).

Without the key, Claude Code lets a PreToolUse call go ahead when its hook fails
to start, times out or exits with an unexpected code: a guard that dies is a
fail-OPEN. Both guard entries now carry `"onFailure": "block"`, which makes such
a failure do what exit 2 does (Claude Code 2.1.295 or later; older builds are
refused before launch, tests/test_guard_floor.py).

What panopticon controls, and what these tests pin: the entry carries the key,
installing writes it, and the older forms are recognised and replaced. How a host
shell and the kernel report a killed or missing guard process is not ours to
test; that Claude Code counts a signal-killed hook as an unexpected exit is an
inference from its docs ("a non-zero exit other than 0 or 2").
"""
import os
import shlex
import sys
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

    def test_a_guard_that_cannot_start_is_covered_by_its_entry(self):
        # Gate run 1 (G4-6), at the entry level: the command names the interpreter and the
        # hook by absolute path, so nothing on PATH stands in for a missing one, and
        # `onFailure: block` is what refuses the call then. That Claude Code acts on it is
        # the host's side, and not shown here.
        for label, guard in GUARDS:
            for policy in (None, "/tmp/policy.json"):
                with self.subTest(guard=label, policy=policy):
                    handler = guard._hook_entry(policy)["hooks"][0]
                    argv = shlex.split(handler["command"])
                    self.assertTrue(os.path.isabs(argv[0]), argv)
                    self.assertEqual(argv[0], os.path.realpath(sys.executable))
                    self.assertIn(os.path.abspath(guard.__file__), argv)
                    self.assertEqual(handler["onFailure"], "block")

    def test_the_value_is_the_one_claude_code_names(self):
        self.assertEqual(guard_rules.ON_FAILURE, "block")
        from scripts import guard_floor
        self.assertEqual(guard_floor.MIN_CLAUDE, (2, 1, 295))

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


if __name__ == "__main__":
    unittest.main()

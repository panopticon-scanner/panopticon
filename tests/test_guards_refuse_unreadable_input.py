"""Every guard refuses a payload it cannot read (owner decision).

On stdin that is not JSON, or JSON that is not an object, the Claude read and
write guards and the Kimi guard used to exit 0 with no decision ("tolerant"):
the host then let the call through, unadjudicated. The agy and Gemini guards
already denied. All five deny now, and each denies in the one shape its host
honours: the same shape that hook uses for every other refusal (its own `_deny`
/ `_deny_response`), which the posture probes measure per host.
"""
import contextlib
import io
import json
import os
import tempfile
import unittest
from unittest import mock

from scripts import agy_guard_hook
from scripts import gemini_guard_hook
from scripts import kimi_guard_hook
from scripts import read_guard_hook
from scripts import write_guard_hook

UNREADABLE = {
    "not JSON": "{not json",
    "empty": "",
    "truncated": '{"tool_name": "Read"',
    "a list": "[1, 2]",
    "a string": '"Read"',
    "a number": "3",
    "null": "null",
    # Gate run 1: not JSON, though Python's parser accepts them by default.
    "NaN": '{"tool_name": "Read", "note": NaN}',
    "Infinity": '{"tool_name": "Read", "note": Infinity}',
    "-Infinity": '{"tool_name": "Write", "note": -Infinity}',
}


class _DiesMidRead(io.RawIOBase):
    """A pipe that delivers the start of a payload, then fails: a guard cut off mid-call."""

    def __init__(self):
        super().__init__()
        self.delivered = False

    def readable(self):
        return True

    def readinto(self, buffer):
        if self.delivered:
            raise OSError(5, "Input/output error")
        self.delivered = True
        part = b'{"tool_name": "Read", "tool_input": {"file_path": "/tmp/x"'
        buffer[:len(part)] = part
        return len(part)


def _stdin_that_dies_mid_read():
    raw = _DiesMidRead()
    return raw, io.TextIOWrapper(io.BufferedReader(raw), encoding="utf-8")


def _claude_shape(text):
    body = json.loads(text)
    return set(body), body["hookSpecificOutput"]["permissionDecision"], \
        set(body["hookSpecificOutput"])


def _agy_shape(text):
    body = json.loads(text)
    return set(body), body["decision"], None


class TestEveryGuardRefusesUnreadableInput(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(lambda: __import__("shutil").rmtree(self.tmp, ignore_errors=True))
        self.policy = os.path.join(self.tmp, "policy.json")

    def _hooks(self):
        """(label, call main with stdin -> rc, the hook's own deny printed, shape reader)."""
        def own(printer):
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                printer("x")
            return out.getvalue()
        return (
            ("write guard", lambda: write_guard_hook.main([]),
             write_guard_hook._deny_response("x"), _claude_shape),
            ("read guard", lambda: read_guard_hook.main([]),
             read_guard_hook._deny_response("x"), _claude_shape),
            ("kimi guard", lambda: kimi_guard_hook.main(["read", self.policy], env={}),
             own(kimi_guard_hook._deny), _claude_shape),
            ("agy guard", lambda: agy_guard_hook.main([self.policy, self.policy], env={}),
             own(agy_guard_hook._deny), _agy_shape),
            ("gemini guard", lambda: gemini_guard_hook.main([self.policy, self.policy], env={}),
             own(gemini_guard_hook._deny), _agy_shape),
        )

    def test_each_guard_denies_in_its_own_hosts_shape(self):
        for label, run, own_deny, shape in self._hooks():
            for name, raw in UNREADABLE.items():
                with self.subTest(guard=label, stdin=name):
                    out = io.StringIO()
                    with mock.patch("sys.stdin", io.StringIO(raw)), \
                            contextlib.redirect_stdout(out):
                        rc = run()
                    # Exit 0 with a printed deny: a non-zero exit is NON-blocking on
                    # these hosts, so the refusal must travel as the decision itself.
                    self.assertEqual(rc, 0)
                    lines = out.getvalue().strip().splitlines()
                    self.assertEqual(len(lines), 1, out.getvalue())
                    got = shape(lines[0])
                    self.assertEqual(got[1], "deny")
                    self.assertEqual(got, shape(own_deny.strip()))

    def test_the_reason_names_what_was_unreadable(self):
        for label, run, _own, _shape in self._hooks():
            for raw, says in (("{not json", "malformed JSON on stdin"),
                              ("[1, 2]", "payload is not a JSON object")):
                with self.subTest(guard=label, stdin=raw):
                    out = io.StringIO()
                    with mock.patch("sys.stdin", io.StringIO(raw)), \
                            contextlib.redirect_stdout(out):
                        run()
                    self.assertIn("%s: %s" % (label, says), out.getvalue())

    def test_a_constant_that_is_not_json_is_refused_as_malformed(self):
        for label, run, _own, _shape in self._hooks():
            with self.subTest(guard=label):
                out = io.StringIO()
                with mock.patch("sys.stdin", io.StringIO('{"note": NaN}')), \
                        contextlib.redirect_stdout(out):
                    run()
                self.assertIn("%s: malformed JSON on stdin" % label, out.getvalue())

    def test_bytes_that_are_not_utf_8_are_refused_as_malformed(self):
        # The bad byte is in the tool name: smuggled through as a surrogate, the name
        # matches no guarded tool, and the guard said nothing -- which is an allow.
        # The stream is lenient, as the hooks' own stdin is.
        payloads = (b'{"tool_name": "Read\xff", "tool_input": {"file_path": "/etc/passwd"}}',
                    b'{"tool_name": "Write", "tool_input": {"file_path": "/tmp/\xff"}}',
                    b"\xff")
        for label, run, own_deny, shape in self._hooks()[:3]:       # Claude's two, and Kimi's
            for raw in payloads:
                with self.subTest(guard=label, raw=raw):
                    out = io.StringIO()
                    stdin = io.TextIOWrapper(io.BytesIO(raw), encoding="utf-8",
                                             errors="surrogateescape")
                    with mock.patch("sys.stdin", stdin), contextlib.redirect_stdout(out):
                        self.assertEqual(run(), 0)
                    self.assertEqual(shape(out.getvalue().strip()), shape(own_deny.strip()))
                    self.assertIn("%s: malformed JSON on stdin" % label, out.getvalue())

    def test_a_closed_stdin_is_refused(self):
        # Python binds `sys.stdin` to None when fd 0 is closed at start-up.
        for label, run, own_deny, shape in self._hooks():
            with self.subTest(guard=label):
                out = io.StringIO()
                with mock.patch("sys.stdin", None), contextlib.redirect_stdout(out):
                    self.assertEqual(run(), 0)
                self.assertEqual(shape(out.getvalue().strip()), shape(own_deny.strip()))
                self.assertIn("%s: stdin could not be read" % label, out.getvalue())

    def test_a_guard_cut_off_mid_read_denies_and_never_allows(self):
        # Gate run 1 (G4-6, G3-4), in-process: part of the payload arrives, then the read
        # raises. That used to escape main() with no decision printed.
        for label, run, own_deny, shape in self._hooks():
            with self.subTest(guard=label):
                out = io.StringIO()
                raw, stdin = _stdin_that_dies_mid_read()
                with mock.patch("sys.stdin", stdin), \
                        contextlib.redirect_stdout(out):
                    rc = run()
                self.assertTrue(raw.delivered)        # it did start reading
                self.assertEqual(rc, 0)
                self.assertEqual(shape(out.getvalue().strip())[1], "deny")
                self.assertEqual(shape(out.getvalue().strip()), shape(own_deny.strip()))
                self.assertIn("%s: stdin could not be read" % label, out.getvalue())

    def test_adjudicate_refuses_a_payload_that_is_not_an_object(self):
        for label, decide in (
                ("write guard", lambda p: write_guard_hook.adjudicate(p, None)),
                ("read guard", lambda p: read_guard_hook.adjudicate(p, None)),
                ("kimi guard", lambda p: kimi_guard_hook.adjudicate(p, "read", None)),
                ("agy guard", lambda p: agy_guard_hook.adjudicate(p)),
                ("gemini guard", lambda p: gemini_guard_hook.adjudicate(p))):
            for payload in (["x"], "Read", 3, None):
                with self.subTest(guard=label, payload=payload):
                    allow, reason = decide(payload)
                    self.assertFalse(allow)
                    self.assertEqual(reason, "%s: malformed payload (not a JSON object)" % label)


if __name__ == "__main__":
    unittest.main()

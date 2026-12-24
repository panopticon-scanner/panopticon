"""A Claude host below the guard floor is refused before anything launches.

The guards' entries carry `onFailure: block` (Claude Code 2.1.295 or later).
What an older build does with that key inside a hook entry is undocumented: if
it dropped the entry, the guard would be silently absent, which is worse than a
guard that only fails open when it crashes. So preflight refuses a Claude host
whose recorded version is below the floor, or cannot be read at all. The version
is the one `app_trace` recorded for the binary this run resolves and launches.

The suite stands this refusal in everywhere else (tests/conftest.py); this
module keeps the real one.
"""
import os
import shutil
import tempfile
import unittest
from unittest import mock

import pytest

from scripts import driver
from scripts import guard_rules
from scripts import host_posture
from scripts import host_probes
from scripts import hosts
from tests.test_host_evidence_wiring import _Args

pytestmark = pytest.mark.guard_floor


def _record(version, reason=None, name="claude", path="/opt/claude/bin/claude"):
    row = {"name": name, "path": path, "version": version, "sha256": None, "size": None}
    if reason:
        row["reason"] = reason
    return row


def _fresh(apps, host="claude"):
    return {"schema_version": 1, "host": host, "probed_at": "2026-12-24T00:00:00Z",
            "capabilities": {c: {"state": hosts.PROVEN, "by": "fixture", "detail": "fixture"}
                             for c in hosts.CAPABILITIES},
            "apps": apps}


class TestTheVersionIsRead(unittest.TestCase):

    def test_what_claude_version_prints(self):
        for text, want in (("2.1.295 (Claude Code)", (2, 1, 295)),
                           ("2.1.330", (2, 1, 330)),
                           ("v2.2.0 (Claude Code)", (2, 2, 0)),
                           ("  2.1.295 (Claude Code)", (2, 1, 295))):
            with self.subTest(text=text):
                self.assertEqual(host_posture._claude_version(text), want)

    def test_anything_else_is_unreadable(self):
        for text in (None, "", "2.1", "2.1.x", "Claude Code", "claude 2.1.295",
                     "2.1.295.4", 2.1, ["2.1.295"]):
            with self.subTest(text=text):
                self.assertIsNone(host_posture._claude_version(text))


class TestTheFloor(unittest.TestCase):

    def _refusal(self, apps, host="claude"):
        return host_posture._guard_floor_refusal(host, _fresh(apps, host))

    def test_the_floor_itself_is_allowed(self):
        self.assertIsNone(self._refusal([_record("2.1.295 (Claude Code)")]))

    def test_one_patch_below_is_refused(self):
        refusal = self._refusal([_record("2.1.294 (Claude Code)")])
        self.assertEqual(refusal, host_posture.GUARD_FLOOR_REFUSAL % (
            "2.1.295", "/opt/claude/bin/claude", "is 2.1.294"))
        self.assertIn("the guards need Claude Code 2.1.295 or later to refuse when they fail",
                      refusal)

    def test_newer_and_older_releases_either_side(self):
        for version, refused in (("2.1.296", False), ("2.2.0", False), ("3.0.0", False),
                                 ("2.0.999", True), ("1.9.400", True), ("2.1.10", True)):
            with self.subTest(version=version):
                self.assertEqual(self._refusal([_record(version)]) is not None, refused)

    def test_an_unreadable_version_is_refused(self):
        refusal = self._refusal([_record(None, reason="`--version` failed: OSError")])
        self.assertIsNotNone(refusal)
        self.assertIn("has no readable version (`--version` failed: OSError)", refusal)
        for version in ("", "garbage", "2.1"):
            with self.subTest(version=version):
                self.assertIsNotNone(self._refusal([_record(version)]))

    def test_no_record_of_the_claude_binary_is_refused(self):
        # Nothing recorded, the key absent, a shape that is not a list, or only
        # another app's record: there is no version of the launched binary to read.
        for apps in ([], None, "claude", [_record("2.1.330", name="codex")], [{}]):
            with self.subTest(apps=apps):
                self.assertIsNotNone(self._refusal(apps))
        self.assertIsNotNone(host_posture._guard_floor_refusal("claude", {"capabilities": {}}))
        self.assertIsNotNone(host_posture._guard_floor_refusal("claude", None))

    def test_only_a_claude_host_is_checked(self):
        for host in ("codex", "kimi", "agy", "gemini"):
            with self.subTest(host=host):
                self.assertIsNone(self._refusal([_record("0.0.1")], host=host))

    def test_the_floor_is_onfailures_own_release(self):
        self.assertEqual(guard_rules.ON_FAILURE_MIN_CLAUDE, (2, 1, 295))


class TestThePostureStepRefuses(unittest.TestCase):
    """The refusal is on the preflight path every invocation takes, before a launch."""

    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="review-root-")
        self.addCleanup(shutil.rmtree, self.root, ignore_errors=True)
        claude = os.path.join(self.root, ".claude")
        os.makedirs(claude)
        with open(os.path.join(claude, "settings.local.json"), "w", encoding="utf-8") as fh:
            fh.write("{}")
        self.manifest = {"host": "claude", "run_id": "r1" * 4, "created": "2026-12-24",
                         "security_mode": "standard", "session_dir": self.root}
        target = tempfile.mkdtemp(prefix="operator-checkout-")
        self.addCleanup(shutil.rmtree, target, ignore_errors=True)
        self.args = _Args(target=target, session_dir=None)

    def _establish(self, apps, flags=None):
        manifest = dict(self.manifest, flags=flags) if flags else self.manifest
        with mock.patch.object(host_probes, "run_probes", return_value=_fresh(apps)):
            return driver._establish_host_posture(self.root, manifest, self.args)

    def test_a_claude_below_the_floor_stops_the_run(self):
        err = self._establish([_record("2.1.294 (Claude Code)")])
        self.assertIsNotNone(err)
        self.assertIn("2.1.295 or later", str(err))

    def test_an_unreadable_version_stops_the_run(self):
        self.assertIsNotNone(self._establish([_record(None, reason="printed no version")]))

    def test_the_floor_lets_the_run_through(self):
        self.assertIsNone(self._establish([_record("2.1.295 (Claude Code)")]))

    def test_allow_unenforced_does_not_lift_it(self):
        # That flag accepts an unproven tool policy, not a guard that may not be there.
        err = self._establish([_record("2.1.294")], flags={"allow_unenforced": True})
        self.assertIsNotNone(err)
        self.assertIn("2.1.295 or later", str(err))


if __name__ == "__main__":
    unittest.main()

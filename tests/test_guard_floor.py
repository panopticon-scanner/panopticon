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
from scripts import guard_floor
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
        # Gate run 1: a prerelease and a glued suffix used to read as 2.1.295.
        for text in (None, "", "2.1", "2.1.x", "Claude Code", "claude 2.1.295",
                     "2.1.295.4", "2.1.295-rc.1", "2.1.295-beta", "2.1.295+build.7",
                     "2.1.295garbled (Claude Code)", "2.1.295garbled",
                     "2.1.", " ", 2.1, ["2.1.295"]):
            with self.subTest(text=text):
                self.assertIsNone(host_posture._claude_version(text))


class TestTheFloor(unittest.TestCase):

    def _refusal(self, apps, host="claude"):
        return host_posture._guard_floor_refusal(host, _fresh(apps, host))

    def test_a_prerelease_of_the_floor_is_refused_as_unreadable(self):
        for version in ("2.1.295-rc.1", "2.1.295garbled (Claude Code)"):
            with self.subTest(version=version):
                refusal = self._refusal([_record(version)])
                self.assertIsNotNone(refusal)
                self.assertIn("has no readable version", refusal)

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
                                 ("2.0.999", True), ("1.9.400", True), ("2.1.10", True),
                                 ("2.1.29", True), ("2.1.294", True)):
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

    def test_junk_rows_before_the_claude_row_are_skipped(self):
        # Gate run 1 (G4-4): a null, a number or a string ahead of the claude record
        # must neither crash the check nor stand in for the record.
        for junk in (None, 7, 2.5, "claude", ["claude"]):
            with self.subTest(junk=junk):
                self.assertIsNone(self._refusal([junk, _record("2.1.295 (Claude Code)")]))
                self.assertIsNotNone(self._refusal([junk, _record("2.1.294 (Claude Code)")]))
                self.assertIsNotNone(self._refusal([junk]))

    def test_only_a_claude_host_is_checked(self):
        for host in ("codex", "kimi", "agy", "gemini"):
            with self.subTest(host=host):
                self.assertIsNone(self._refusal([_record("0.0.1")], host=host))

    def test_the_floor_is_onfailures_own_release(self):
        self.assertEqual(guard_floor.MIN_CLAUDE, (2, 1, 295))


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


class _LaunchSpy:
    """Every launch seam, recorded and refused: nothing real runs, and the test can
    assert that nothing was even attempted."""

    def __init__(self, test):
        import importlib
        import scripts.runners.base as runners_base
        import scripts.runners.children as children
        # The launch seams tests/conftest.py refuses at, named here rather than
        # imported from it (test imports stay canonical).
        seams = [importlib.import_module("scripts." + name) for name in (
            "app_trace", "codex_host", "probes.agy", "probes.gemini", "probes.kimi",
            "runners.agy", "runners.claude", "runners.codex", "runners.gemini",
            "runners.kimi", "setup_preflight")]
        self.calls = []

        def refuse(*args, **_kwargs):
            self.calls.append(args[0] if args else None)
            raise runners_base.LaunchRefused("guard floor test: no launch")

        def refuse_method(_self, argv, **_kwargs):
            return refuse(argv)
        for seam in seams:
            patcher = mock.patch.object(seam, "DEFAULT_RUNNER", refuse)
            patcher.start()
            test.addCleanup(patcher.stop)
        patcher = mock.patch.object(children.ChildProcesses, "launch", refuse_method)
        patcher.start()
        test.addCleanup(patcher.stop)


class TestNothingLaunchesBelowTheFloor(unittest.TestCase):
    """Gate run 1 (G1-2, G2-3, G3-2, G4-2, G4-3): the floor is applied in the REAL
    `run_probes`, before any probe -- a cold cache used to launch the canary twice
    before the posture step refused -- and on every invocation, fresh or resumed,
    headless or not."""

    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="review-root-")
        self.addCleanup(shutil.rmtree, self.root, ignore_errors=True)
        self.spy = _LaunchSpy(self)

    def _apps(self, version):
        return mock.patch("scripts.app_trace.host_apps",
                          return_value=[_record(version)] if version else [])

    def test_run_probes_refuses_before_any_probe_below_the_floor(self):
        for version in ("2.1.294 (Claude Code)", None, "2.1.295-rc.1"):
            with self.subTest(version=version), self._apps(version):
                del self.spy.calls[:]
                with self.assertRaises(guard_floor.FloorRefused):
                    host_probes.run_probes("claude", self.root)
                self.assertEqual(self.spy.calls, [])

    def test_run_probes_goes_on_to_the_probes_at_the_floor(self):
        # The control: at the floor the check passes, pins the path its version was
        # read on, and the probe run goes on to produce its artifact.
        with self._apps("2.1.295 (Claude Code)"):
            fresh = host_probes.run_probes("claude", self.root)
        self.assertEqual(fresh["apps"], [_record("2.1.295 (Claude Code)")])
        self.assertIn("capabilities", fresh)
        self.assertEqual(guard_floor.pinned("claude"), "/opt/claude/bin/claude")

    def _establish(self, version, mode):
        manifest = {"host": "claude", "run_id": "r1" * 4, "created": "2026-12-24",
                    "security_mode": "standard", "session_dir": self.root}
        args = _Args(target=self.root, session_dir=None, mode=mode, run_home=None)
        with self._apps(version):
            return driver._establish_host_posture(self.root, manifest, args)

    def test_a_fresh_headless_run_below_the_floor_is_refused_with_no_launch(self):
        err = self._establish("2.1.294 (Claude Code)", "headless")
        self.assertIn("2.1.295 or later", str(err))
        self.assertEqual(self.spy.calls, [])

    def test_a_downgrade_after_the_first_batch_is_refused_on_resume(self):
        for mode in ("headless", "session"):
            with self.subTest(mode=mode):
                # The first invocation records its posture at the floor (its probe run
                # stood in: what is under test is the RESUMED one, below).
                manifest = {"host": "claude", "run_id": "r1" * 4, "created": "2026-12-24",
                            "security_mode": "standard", "session_dir": self.root}
                args = _Args(target=self.root, session_dir=None, mode=mode, run_home=None)
                with mock.patch.object(host_probes, "run_probes",
                                       return_value=_fresh([_record("2.1.295 (Claude Code)")])):
                    first = driver._establish_host_posture(self.root, manifest, args)
                self.assertIsNone(first)
                del self.spy.calls[:]
                err = self._establish("2.1.294 (Claude Code)", mode)
                self.assertIn("is 2.1.294", str(err))
                self.assertEqual(self.spy.calls, [])
                self.assertIsNone(guard_floor.pinned("claude"))   # the pin is dropped


class TestTheCheckedBinaryIsTheOneLaunched(unittest.TestCase):
    """Gate run 1 (G2-1, G5-2, G4-1, G1-3): the version is read on the binary's real
    path, that path is pinned, and a later bare `claude` launch runs it -- or, when
    PATH now resolves `claude` to another file, does not run at all."""

    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="claude-bins-")
        self.addCleanup(shutil.rmtree, self.dir, ignore_errors=True)
        self.cwd = tempfile.mkdtemp(prefix="launch-cwd-")
        self.addCleanup(shutil.rmtree, self.cwd, ignore_errors=True)
        self.bin = os.path.join(self.dir, "bin")
        os.makedirs(self.bin)
        self.checked = self._binary("claude-2.1.295")
        self.other = self._binary("claude-2.1.200")
        self.link = os.path.join(self.bin, "claude")
        os.symlink(self.checked, self.link)

    def _binary(self, name):
        path = os.path.join(self.dir, name)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("#!/bin/sh\nexit 0\n")
        os.chmod(path, 0o755)
        return os.path.realpath(path)

    def _launch(self, argv):
        """`ChildProcesses.launch` with `subprocess.Popen` stood in: the argv it would
        run, or the refusal it raised before running anything."""
        import scripts.runners.children as children
        started = []

        class _Started(Exception):
            pass

        def popen(argv, **_kwargs):
            started.append(list(argv))
            raise _Started()
        with mock.patch.object(children.subprocess, "Popen", popen):
            try:
                children.ChildProcesses().launch(argv, cwd=self.cwd,
                                                 env={"PATH": self.bin}, timeout=5)
            except _Started:
                pass
        return started

    def test_app_trace_reads_the_version_on_the_real_path(self):
        from scripts import app_trace
        seen = []

        def runner(argv, **_kwargs):
            seen.append(argv[0])
            return mock.Mock(returncode=0, stdout="2.1.295 (Claude Code)\n")
        record = app_trace.trace("claude", self.link, runner)
        self.assertEqual(seen, [self.checked])               # the file, not the link
        self.assertEqual(record["path"], self.checked)

    def test_a_bare_claude_runs_the_pinned_file(self):
        guard_floor.check("claude", [_record("2.1.295 (Claude Code)", path=self.checked)])
        self.assertEqual(self._launch(["claude", "-p", "x"]), [[self.checked, "-p", "x"]])

    def test_a_binary_swapped_after_the_check_is_never_launched(self):
        guard_floor.check("claude", [_record("2.1.295 (Claude Code)", path=self.checked)])
        os.unlink(self.link)
        os.symlink(self.other, self.link)                    # swapped between check and launch
        with self.assertRaises(guard_floor.FloorRefused) as caught:
            self._launch(["claude", "-p", "x"])
        self.assertIn(self.other, str(caught.exception))
        self.assertIn(self.checked, str(caught.exception))

    def test_a_path_to_claude_is_held_to_the_pin_too(self):
        # The `--help` probes resolve `claude` themselves and launch the path.
        guard_floor.check("claude", [_record("2.1.295 (Claude Code)", path=self.checked)])
        self.assertEqual(self._launch([self.link, "--help"]), [[self.checked, "--help"]])
        os.unlink(self.link)
        os.symlink(self.other, self.link)
        with self.assertRaises(guard_floor.FloorRefused):
            self._launch([self.link, "--help"])

    def test_an_upgrade_between_two_probe_runs_is_checked_again_not_refused(self):
        root = tempfile.mkdtemp(prefix="review-root-")
        self.addCleanup(shutil.rmtree, root, ignore_errors=True)
        _LaunchSpy(self)
        pins_at_trace = []

        def traced(path):
            def host_apps(_host, _root):
                pins_at_trace.append(guard_floor.pinned("claude"))
                return [_record("2.1.300 (Claude Code)", path=path)]
            return mock.patch("scripts.app_trace.host_apps", host_apps)
        for path in (self.checked, self.other):
            with traced(path):
                host_probes.run_probes("claude", root)
            self.assertEqual(guard_floor.pinned("claude"), path)
        # No pin while the binary is traced, so its own `--version` read is not held
        # to the previous one.
        self.assertEqual(pins_at_trace, [None, None])

    def test_without_a_pin_and_for_other_binaries_nothing_changes(self):
        # No check in this process: the resolved path, as before.
        self.assertEqual(self._launch(["claude", "--version"]), [[self.checked, "--version"]])
        guard_floor.check("claude", [_record("2.1.295 (Claude Code)", path=self.checked)])
        # Another file name is not `claude`.
        self.assertEqual(self._launch([self.other, "--version"]), [[self.other, "--version"]])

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
import errno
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
from scripts.phases import persist
from scripts.phases import runio
from scripts.probes import claude as claude_probes
from scripts.probes import common as probes_common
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
        for apps in ([], None, "claude", 7, 0, {}, [_record("2.1.330", name="codex")], [{}]):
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


class TestAClippedVersionLineIsNeverJudged(unittest.TestCase):
    """Gate runs 2 and 3: `app_trace` bounds the recorded line at MAX_VERSION, and the
    floor read that clipped string, so a suffix past the cut was accepted. Driven
    through the real `trace`, from what the binary prints to the refusal."""

    def _refusal(self, printed):
        from scripts import app_trace

        def runner(_argv, **_kwargs):
            return mock.Mock(returncode=0, stdout=printed)
        record = app_trace.trace("claude", "/opt/claude/bin/claude", runner)
        self.assertLessEqual(len(record["version"] or ""), app_trace.MAX_VERSION)
        return guard_floor.refusal("claude", [record])

    def test_a_suffix_past_the_cut_is_refused(self):
        for name, token in (
                ("zero-padded", "2.1." + "0" * 300 + "295"),
                ("zero-padded, glued suffix", "2.1." + "0" * 193 + "295-rc.1"),
                ("long digits, glued suffix", "2.1." + "9" * 196 + "garbled"),
                ("cut exactly before the suffix", "2.1." + "9" * 196 + "-rc.1")):
            for tail in ("\n", " (Claude Code)\n"):
                with self.subTest(token=name, tail=tail):
                    self.assertIn("has no readable version", str(self._refusal(token + tail)))

    def test_a_control_character_does_not_end_the_version(self):
        # `str.splitlines` breaks on most of these, and `\s` matches some of them.
        for control in "\x0b\x0c\x1c\x1d\x1e\x1f\x85\u2028\x00\x1b\t":
            with self.subTest(control=repr(control)):
                self.assertIsNotNone(self._refusal("2.1.295%s-rc.1\n" % control))
                if control != "\t":                  # a blank ends a token; these do not
                    self.assertIsNone(guard_floor.claude_version("2.1.295%s-rc.1" % control))

    def test_an_ordinary_line_and_a_long_description_still_pass(self):
        for printed in ("2.1.295\n", "2.1.295 (Claude Code)\n", "2.1.295\nmore\n",
                        "2.1.295 " + "a long description " * 40 + "\n"):
            with self.subTest(printed=printed[:30]):
                self.assertIsNone(self._refusal(printed))
        self.assertIn("is 2.1.294", self._refusal("2.1.294 " + "words " * 80))

    def test_a_clipped_record_is_judged_by_its_whole_token_alone(self):
        # Pinned apart from the digit bound, which refuses an over-long token too and so
        # would hide the loss of this rule.
        for token, refused in (("2.1.295", False), ("2.1.295-rc.1", True), (None, True)):
            with self.subTest(token=token):
                row = dict(_record("2.1.295 (Claude Code)"), version_token=token)
                self.assertEqual(guard_floor.refusal("claude", [row]) is not None, refused)

    def test_the_trace_records_the_whole_token_or_none(self):
        from scripts import app_trace
        bound = app_trace.MAX_VERSION
        for printed, want in (
                ("2.1.295 (Claude Code)", {"version": "2.1.295 (Claude Code)"}),
                ("9" * bound, {"version": "9" * bound}),
                ("2.1.295 " + "x" * bound,
                 {"version": ("2.1.295 " + "x" * bound)[:bound], "version_token": "2.1.295"}),
                ("9" * bound + "-rc.1", {"version": "9" * bound, "version_token": None})):
            with self.subTest(printed=printed[:12]):
                record = app_trace.trace("claude", "/opt/claude/bin/claude", lambda *_a, **_k:
                                         mock.Mock(returncode=0, stdout=printed + "\n"))
                self.assertEqual({k: v for k, v in record.items()
                                  if k.startswith("version")}, want)

    def test_a_number_too_long_for_an_int_is_unreadable_not_a_crash(self):
        self.assertIsNone(guard_floor.claude_version("2.1." + "9" * 5000))


class TestTheVersionIsReadFromTheFirstLinesBytes(unittest.TestCase):
    """Gate run 4: the capture itself changed what the binary printed before anything
    judged it. A real child, through the real launcher, for each case."""

    def _trace(self, printed, reader=None):
        """The `claude` record for a CLI printing `printed`, a `printf` format."""
        from scripts import app_trace
        from scripts.runners import children
        with tempfile.TemporaryDirectory() as trusted, tempfile.TemporaryDirectory() as target:
            path = os.path.join(trusted, "claude")
            with open(path, "w", encoding="utf-8") as fh:
                fh.write("#!/bin/sh\nprintf '%s'\n" % printed)
            os.chmod(path, 0o700)
            with mock.patch.dict(os.environ, {"PATH": trusted}), \
                    mock.patch.object(app_trace, "DEFAULT_RUNNER", children.launch), \
                    mock.patch.object(children.tools_base, "read_capped",
                                      reader or children.tools_base.read_capped):
                return app_trace.trace_command("claude", target)

    def _refused(self, record):
        self.assertIsNone(record["version"])
        self.assertIn("has no readable version", str(guard_floor.refusal("claude", [record])))

    def test_a_bare_carriage_return_is_not_a_line_break(self):
        for printed in (r"2.1.295\r-rc.1\n", r"2.1.295\r\r\n", r"2.1.295\r",
                        r"\r2.1.295\n"):
            with self.subTest(printed=printed):
                self._refused(self._trace(printed))

    def test_a_read_that_fails_part_way_is_refused(self):
        def dies(_stream, _cap, chunks):
            chunks.append(b"2.1.295")            # the start of `2.1.295-not-a-release`
            raise OSError(errno.EIO, "Input/output error")
        record = self._trace(r"2.1.295-not-a-release\n", reader=dies)
        self._refused(record)
        self.assertIn("`--version` failed", record["reason"])

    def test_a_blank_first_line_is_refused(self):
        for printed in (r"\n2.1.295\n", r"  \t\n2.1.295\n", r"\r\n2.1.295\r\n", r"\n", ""):
            with self.subTest(printed=printed):
                self._refused(self._trace(printed))

    def test_a_first_line_that_is_not_utf_8_is_refused(self):
        record = self._trace(r"2.1.295 \377\n")
        self._refused(record)
        self.assertEqual(record["reason"].split("; ")[-1], "`--version` failed: UnicodeDecodeError")

    def test_a_reader_that_dies_of_anything_else_is_refused_too(self):
        def dies(_stream, _cap, chunks):
            chunks.append(b"2.1.295")
            raise MemoryError()
        self._refused(self._trace(r"2.1.295-not-a-release\n", reader=dies))

    def test_a_launch_that_captured_nothing_is_refused_not_a_crash(self):
        from scripts import app_trace
        record = app_trace.trace("claude", "/opt/claude/bin/claude",
                                 lambda *_a, **_k: mock.Mock(returncode=0, stdout=None))
        self._refused(record)
        self.assertIn("`--version` printed no version", record["reason"])

    def test_what_follows_the_first_line_is_not_read(self):
        for tail in (r"\377\n", r"2.1.1\n", r"\r-rc.1", r"\000"):
            with self.subTest(tail=tail):
                record = self._trace(r"2.1.295 (Claude Code)\n" + tail)
                self.assertEqual(record["version"], "2.1.295 (Claude Code)")
                self.assertIsNone(guard_floor.refusal("claude", [record]))

    def test_the_valid_controls_still_pass(self):
        for printed in (r"2.1.295\r\n", r"2.1.295 (Claude Code)\r\nmore\r\n", "2.1.295",
                        "2.1.295 " + "a long description " * 40 + r"\n"):
            with self.subTest(printed=printed[:30]):
                self.assertIsNone(guard_floor.refusal("claude", [self._trace(printed)]))


class TestARefusalIsRedacted(unittest.TestCase):
    """The path and the reason go through the shared redactor."""

    SECRET = "ghp_" + "A1b2" * 9

    def test_the_floor_refusal(self):
        path = "/home/x/%s/claude" % self.SECRET
        for row in (_record("2.1.294", path=path),
                    _record(None, path=path, reason="could not run %s" % path)):
            refusal = guard_floor.refusal("claude", [row])
            self.assertNotIn(self.SECRET, refusal)
            self.assertIn("[REDACTED", refusal)

    def test_the_pin_refusal(self):
        guard_floor.check("claude", [_record("2.1.295", path="/a/%s/claude" % self.SECRET)])
        with self.assertRaises(guard_floor.FloorRefused) as caught:
            guard_floor.held_to_pin("claude", "/b/%s/claude" % self.SECRET)
        self.assertNotIn(self.SECRET, str(caught.exception))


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


class TestAResumedRunIsCheckedAgain(unittest.TestCase):
    """Gate runs 2 and 3 (G4-3): a check skipped once the settings, or the posture, are
    on disk survived the suite, because each of the two checks hid the other's absence.
    So each is driven alone here, with both files saved by a first batch at the floor."""

    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="review-root-")
        self.addCleanup(shutil.rmtree, self.root, ignore_errors=True)
        self.manifest = {"host": "claude", "run_id": "r1" * 4, "created": "2026-12-24",
                         "security_mode": "standard", "session_dir": self.root}
        self.args = _Args(target=self.root, session_dir=None, mode="headless", run_home=None)
        self.spy = _LaunchSpy(self)
        # The first batch: its posture recorded at the floor, its settings armed.
        with self._probes([_record("2.1.295 (Claude Code)")]):
            self.assertIsNone(driver._establish_host_posture(
                self.root, self.manifest, self.args))
        self.settings = probes_common.headless_settings_path(self.root)
        runio._write_json(self.settings, {"hooks": {"PreToolUse": []}})
        self.posture = os.path.join(persist.run_dir(self.root), runio.HOST_CAPABILITIES)
        self.assertTrue(os.path.isfile(self.settings))
        self.assertTrue(os.path.isfile(self.posture))

    def _probes(self, apps):
        return mock.patch.object(host_probes, "run_probes", return_value=_fresh(apps))

    def test_run_probes_itself_refuses_a_downgrade(self):
        # Called directly: the posture step's own check cannot cover for it.
        for version in ("2.1.294 (Claude Code)", None):
            with self.subTest(version=version), \
                    mock.patch("scripts.app_trace.host_apps", return_value=[_record(version)]), \
                    self.assertRaises(guard_floor.FloorRefused):
                host_probes.run_probes("claude", self.root, session_root=self.root,
                                       settings_path=self.settings)
        self.assertEqual(self.spy.calls, [])

    def test_the_posture_step_itself_refuses_old_version_evidence(self):
        # The probe run stood in, so only the backstop sees the old version.
        with open(self.posture, encoding="utf-8") as fh:
            before = fh.read()
        for version in ("2.1.294 (Claude Code)", None):
            with self.subTest(version=version), self._probes([_record(version)]):
                err = driver._establish_host_posture(self.root, self.manifest, self.args)
                self.assertIn("2.1.295 or later", str(err))
        with open(self.posture, encoding="utf-8") as fh:
            self.assertEqual(fh.read(), before)          # the refused evidence is not saved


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

    def test_only_an_absolute_path_is_pinned(self):
        # Gate run 4 (G4-14): a relative one would be pinned under whatever the cwd was.
        for path in ("claude", "bin/claude", "./claude", None, 7):
            with self.subTest(path=path):
                guard_floor.reset()
                guard_floor.check("claude", [_record("2.1.295", path=path)])
                self.assertIsNone(guard_floor.pinned("claude"))
                self.assertEqual(guard_floor.held_to_pin("claude", self.checked), self.checked)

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

    def test_the_help_probes_are_held_to_the_pin_before_they_launch(self):
        # `executable.resolve` hands them the REAL file, whose own name here is
        # `claude-2.1.295`: the launcher does not know it for `claude`, so the probes
        # ask the pin themselves.
        settings = os.path.join(self.cwd, "host-settings.json")
        probes = (
            ("cli flags", lambda: probes_common.probe_cli_flags("claude", self.cwd)),
            ("usage source", lambda: claude_probes._headless_usage_source(
                "claude", settings, self.cwd)))
        for name, probe in probes:
            with self.subTest(probe=name), \
                    mock.patch.dict(os.environ, {"PATH": self.bin}):
                launched = []

                def runner(argv, **_kwargs):
                    launched.append(argv[0])
                    return mock.Mock(returncode=0, stdout="", stderr="")
                with mock.patch("scripts.runners.claude.DEFAULT_RUNNER", runner):
                    self._point_at(self.checked)
                    guard_floor.check("claude", [_record("2.1.295", path=self.checked)])
                    probe()
                    self.assertEqual(launched, [self.checked])       # the control
                    del launched[:]
                    self._point_at(self.other)
                    with self.assertRaises(guard_floor.FloorRefused):
                        probe()
                    self.assertEqual(launched, [])

    def _point_at(self, target):
        os.unlink(self.link)
        os.symlink(target, self.link)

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

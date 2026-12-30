"""Loop batch discard and rollback tests."""
import contextlib
import errno
import io
import itertools
import json
import os
import shutil
import sys
import tempfile
import threading
import time
from unittest import mock

import pytest

import scripts.driver as driver
import scripts.guard_rules as guard_rules
import scripts.ledger as ledger_mod
import scripts.loop_batch as loop_batch
import scripts.orchestrate as orchestrate
import scripts.phases.persist as persist
import scripts.phases.review as review
import scripts.read_guard_hook as read_guard_hook
import scripts.runners.agy as agy_runner
import scripts.runners.batch as batch_mod
import scripts.phases.runio as runio
import scripts.runners.base as base
import scripts.runners.children as children
import scripts.runners.claude as claude_runner
import scripts.write_guard_hook as write_guard_hook
from tests._test_helpers import (all_proven_artifact as _all_proven_artifact, dead_pid,
                           write_guard_not_proven as _write_guard_not_proven)
from tests._test_helpers import docker_probe_runner


from tests.orchestrate_helpers import (FakeRunner, _HeadlessLoopCase)

def setUpModule():
    global _patch, _readiness_docker_patch
    _patch = mock.patch("scripts.host_probes.run_probes",
                        side_effect=lambda host, target, **kw: _all_proven_artifact(host))
    _patch.start()
    # #1637 P08: the `readiness` phase leads PHASES and fails closed on a
    # missing tools image, so every loop below would stop there instead of at
    # the checkpoint it is about. A fake runner, never a real daemon.
    _readiness_docker_patch = mock.patch(
        "scripts.phases.readiness_checks.DOCKER_RUNNER", docker_probe_runner())
    _readiness_docker_patch.start()


def tearDownModule():
    _patch.stop()
    _readiness_docker_patch.stop()


class TestHeadlessLoop(_HeadlessLoopCase):
    def test_discard_batch_rolls_back_that_record_and_keeps_the_run(self):
        d, floor = self._repo(floor=("SEC", "ACC"))
        crashed = self._leave_crashed_batch(d, floor)
        run_dir = crashed.run_dir
        self._foreign(run_dir)
        owner = self._crash_record(run_dir)
        artifacts = [p for row in owner["entries"] for p in row["artifacts"]]
        self.assertTrue([p for p in artifacts if os.path.exists(p)],
                        "the crashed batch left no artifact to roll back")
        before = ledger_mod.Ledger(run_dir).lines()
        attempts = runio._load_json(runio._pano(d, review._ATTEMPTS_FILE))
        resumed = FakeRunner()
        err = io.StringIO()
        # the RESUME shape (as the dead-owner case above): coverage is already
        # on disk, so no second driver.run re-charges the review checkpoint's
        # per-cell attempt marker and the refund below is the only movement
        with contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()), \
                mock.patch("scripts.host_probes.run_probes", side_effect=_write_guard_not_proven), \
                mock.patch("scripts.runners.base.runner_for", return_value=resumed):
            status = orchestrate.loop(self._args(d, "--allow-unenforced",
                                                 "--discard-batch", "1"))
        self.assertEqual(status["status"], "complete", status)
        self.assertIn("discarded batch 1", err.getvalue())
        # #3351: discard overrides liveness only. The valid SEC receipt is
        # still kept; only unproved ACC is cancelled/refunded.
        self.assertEqual([], self._manifests(run_dir))
        after = ledger_mod.Ledger(run_dir).lines()
        self.assertEqual(after[:len(before)], before)
        self.assertFalse(any(r.get("entry_id") == "review-app-SEC" and r.get("status")
                             for r in after))
        self.assertTrue(any(r.get("entry_id") == "review-app-ACC"
                            and r.get("status") == ledger_mod.CANCELLED for r in after))
        self.assertEqual(runio._load_json(runio._pano(d, review._ATTEMPTS_FILE)),
                         attempts)
        # ...and the run went on to finish, which is the whole point
        self.assertNotIn("review-app-SEC", resumed.launched)
        self.assertIn("review-app-ACC", resumed.launched)

    def test_the_discarded_records_artifacts_are_deleted(self):
        # At the RECOVERY itself rather than after the resume: the whole point
        # of the flag is that the run goes on, and going on re-dispatches those
        # entries and writes the same out_files again.
        d, floor = self._repo(floor=("SEC", "ACC"))
        crashed = self._leave_crashed_batch(d, floor)
        self._foreign(crashed.run_dir)
        doc = self._crash_record(crashed.run_dir)
        landed = [p for row in doc["entries"] for p in row["artifacts"]
                  if os.path.exists(p)]
        self.assertTrue(landed, "the crashed batch left no artifact to delete")
        req = orchestrate.requests.previous_request(d)
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            loop_batch.recover_stale(d, req, "claude", "headless", discard=1)
        # The one landed artifact has a valid receipt and survives; discard is
        # not an instruction to ignore settlement proof (#3351).
        self.assertEqual(landed, [p for p in landed if os.path.exists(p)])
        self.assertEqual([], self._manifests(crashed.run_dir))
        self.assertIn("discarded batch 1", err.getvalue())
        self.assertEqual([1], [row["batch"]
                               for row in self._accepted(crashed.run_dir)])

    def test_the_operators_acceptance_is_written_down(self):
        d, floor = self._repo(floor=("SEC", "ACC"))
        crashed = self._leave_crashed_batch(d, floor)
        run_dir = crashed.run_dir
        self._foreign(run_dir)
        stamp = self._crash_record(run_dir)
        with contextlib.redirect_stderr(io.StringIO()):
            status = self._return_persist(d, floor, FakeRunner(),
                                          "--discard-batch", "1")
        self.assertEqual(status["status"], "complete", status)
        accepted = self._accepted(run_dir)
        self.assertEqual(1, len(accepted), accepted)
        self.assertEqual(1, accepted[0]["batch"])
        # the stamp AS FOUND, so the record that was thrown away can still be
        # read back: whose pid, on whose machine, and what the loop made of it
        self.assertEqual({"pid": stamp["pid"], "host": "some-other-box",
                          "machine": self.OTHER_MACHINE,
                          "state": batch_mod.OWNER_FOREIGN},
                         accepted[0]["owner"])
        self.assertRegex(accepted[0]["accepted_at"],
                         r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
        # ...and the run manifest carries the count, beside the run's other
        # recorded acceptances
        manifest = driver.run_manifest.load_manifest(d)
        self.assertEqual([1], [row["batch"] for row in manifest["discarded_batches"]])

    def test_discard_batch_refuses_a_live_owner_and_touches_nothing(self):
        # A live verdict is demonstrably a loop running HERE: no flag may help,
        # and the refusal keeps naming only the pid.
        d, floor = self._repo(floor=("SEC", "ACC"))
        crashed = self._leave_crashed_batch(d, floor)
        self._stamp_crash_owner(crashed.run_dir, pid=os.getpid())
        before = self._untouched(d, crashed.run_dir)
        resumed = FakeRunner()
        status = self._return_persist(d, floor, resumed, "--discard-batch", "1")
        self.assertEqual(status["status"], "error", status)
        self.assertIn("still running here", status["message"])
        self.assertNotIn("--discard-batch", status["message"])
        self.assertEqual([], resumed.launched)
        self.assertEqual(self._untouched(d, crashed.run_dir), before)
        self.assertFalse(os.path.exists(
            os.path.join(crashed.run_dir, batch_mod.DISCARDED_BATCHES)))

    def test_discard_batch_on_a_record_that_is_not_there_errors_loudly(self):
        d, floor = self._repo(floor=("SEC", "ACC"))
        crashed = self._leave_crashed_batch(d, floor)
        self._foreign(crashed.run_dir)
        before = self._untouched(d, crashed.run_dir)
        resumed = FakeRunner()
        status = self._return_persist(d, floor, resumed, "--discard-batch", "7")
        self.assertEqual(status["status"], "error", status)
        # named, so the operator can see WHICH folder was looked in
        self.assertIn(batch_mod.manifest_path(crashed.run_dir, 7),
                      status["message"])
        # ...and prefixed ONCE: every refusal out of `recover_stale` is raised,
        # and `orchestrate.loop`'s one catch adds the lead (review round 1,
        # finding 2 -- both discard constants carried a second one).
        self.assertEqual(1, status["message"].count("driver loop: "),
                         status["message"])
        self.assertEqual([], resumed.launched)
        self.assertEqual(self._untouched(d, crashed.run_dir), before)

    def test_discard_batch_before_this_tree_has_a_run_of_its_own_errors(self):
        # The reachable first-invocation mistake: `--discard-batch` typed on a
        # tree with no run manifest yet. Recovery runs BEFORE the first
        # `driver.run` mints one, so the flag would otherwise pass straight
        # through the one branch that reads no records at all.
        d, floor = self._repo(floor=("SEC", "ACC"))
        self.assertIsNone(driver.run_manifest.load_manifest(d))
        resumed = FakeRunner()
        status = self._return_persist(d, floor, resumed, "--discard-batch", "1")
        self.assertEqual(status["status"], "error", status)
        self.assertIn("no run manifest of its own", status["message"])
        self.assertIn(driver.run_manifest.manifest_path(d), status["message"])
        self.assertEqual(1, status["message"].count("driver loop: "),
                         status["message"])
        self.assertEqual([], resumed.launched)

    def test_discard_batch_names_one_record_and_not_the_others(self):
        # The flag is one record's acceptance, never a blanket one: a SECOND
        # foreign record still refuses, and nothing is rolled back or written
        # down on the way to that refusal.
        d, floor = self._repo(floor=("SEC", "ACC"))
        crashed = self._leave_crashed_batch(d, floor)
        run_dir = crashed.run_dir
        records = self._second_record(run_dir)
        self.assertEqual(["batch-1.json", "batch-2.json"], records)
        self._foreign(run_dir)
        before = self._untouched(d, run_dir)
        resumed = FakeRunner()
        status = self._return_persist(d, floor, resumed, "--discard-batch", "1")
        self.assertEqual(status["status"], "error", status)
        self.assertIn("batch-2.json", status["message"])
        self.assertIn("not this machine", status["message"])
        self.assertEqual([], resumed.launched)
        self.assertEqual(self._untouched(d, run_dir), before)
        self.assertFalse(os.path.exists(
            os.path.join(run_dir, batch_mod.DISCARDED_BATCHES)))

    def test_a_dead_owner_needs_no_acceptance_and_records_none(self):
        # `--discard-batch` on a record that recovers on its own is not an
        # error, but nothing was accepted: the flag records an operator's
        # RULING, and there was none to record.
        d, floor = self._repo(floor=("SEC", "ACC"))
        crashed = self._leave_crashed_batch(d, floor)
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            status = self._return_persist(d, floor, FakeRunner(),
                                          "--discard-batch", "1")
        self.assertEqual(status["status"], "complete", status)
        self.assertIn("recovered stale batch", err.getvalue())
        self.assertNotIn("discarded batch", err.getvalue())
        self.assertFalse(os.path.exists(
            os.path.join(crashed.run_dir, batch_mod.DISCARDED_BATCHES)))
        self.assertIsNone(
            driver.run_manifest.load_manifest(d).get("discarded_batches"))

    def test_a_planted_huge_pid_is_refused_as_unstamped_and_nothing_moves(self):
        # #2065: `os.kill` raises OverflowError past the C int range. It used
        # to escape `owner_state` and end the loop as `driver loop:
        # OverflowError: ...`; it is the fail-closed refusal now, never `dead`
        # (the one verdict recovery acts on).
        d, floor = self._repo(floor=("SEC", "ACC"))
        crashed = self._leave_crashed_batch(d, floor)
        self._stamp_crash_owner(crashed.run_dir, pid=2 ** 64)
        before = self._untouched(d, crashed.run_dir)
        resumed = FakeRunner()
        status = self._return_persist(d, floor, resumed)
        self.assertEqual("error", status["status"], status)
        self.assertIn("carries no owner stamp", status["message"])
        self.assertNotIn("OverflowError", status["message"])
        self.assertEqual([], resumed.launched)
        self.assertEqual(before, self._untouched(d, crashed.run_dir))

    def test_discarding_an_unstamped_record_names_no_phantom_owner(self):
        # #2065: every other discard test throws away a FOREIGN record; an
        # unstamped one rendered `pid None on host None`
        d, floor = self._repo(floor=("SEC", "ACC"))
        crashed = self._leave_crashed_batch(d, floor)
        self._stamp_crash_owner(crashed.run_dir, pid=None)
        err = io.StringIO()
        resumed = FakeRunner()
        with contextlib.redirect_stderr(err):
            status = self._return_persist(d, floor, resumed, "--discard-batch", "1")
        self.assertEqual("complete", status["status"], status)
        self.assertIn("its owner (no usable owner stamp, verdict unstamped)", err.getvalue())
        self.assertNotIn("pid None", err.getvalue())
        self.assertEqual([1], [row["batch"] for row in self._accepted(crashed.run_dir)])
        self.assertNotIn("review-app-SEC", resumed.launched)
        self.assertIn("review-app-ACC", resumed.launched)

    def _an_empty_record(self, d, floor):
        """A run stopped before its first batch, and a 0-byte `batch-1.json` in its
        folder: what a loop killed between reserving the name and writing the record
        left behind (#3741). Nothing had been launched."""
        with mock.patch.object(orchestrate.loop_setup, "batch_refusal",
                               return_value="driver loop: stopped by the test"):
            self._return_persist(d, floor, FakeRunner())
        run_dir = orchestrate.persist.run_dir(d)
        path = batch_mod.manifest_path(run_dir, 1)
        open(path, "w").close()
        return run_dir, path

    def test_an_empty_record_is_refused_with_the_narrow_remedy(self):
        # It said "cannot recover stale batch batch-1.json; use --reset: invalid
        # manifest or unbound checkpoint", and the same with `--discard-batch 1`.
        d, floor = self._repo(floor=("SEC", "ACC"))
        _run_dir, path = self._an_empty_record(d, floor)
        resumed = FakeRunner()
        status = self._return_persist(d, floor, resumed)
        self.assertEqual("error", status["status"], status)
        self.assertEqual("driver loop: " + loop_batch.BATCH_EMPTY % ("batch-1.json", 1),
                         status["message"])
        self.assertLess(status["message"].index("--discard-batch 1"),
                        status["message"].index("--reset"))
        self.assertIn("no other", status["message"])
        self.assertEqual([], resumed.launched)
        self.assertEqual(0, os.path.getsize(path))                  # left as found

    def test_discarding_an_empty_record_removes_it_and_the_run_goes_on(self):
        d, floor = self._repo(floor=("SEC", "ACC"))
        run_dir, path = self._an_empty_record(d, floor)
        attempts = runio._load_json(runio._pano(d, review._ATTEMPTS_FILE))
        err = io.StringIO()
        resumed = FakeRunner()
        with contextlib.redirect_stderr(err):
            status = self._return_persist(d, floor, resumed, "--discard-batch", "1")
        self.assertEqual("complete", status["status"], status)
        self.assertIn("driver loop: discarded batch 1 on --discard-batch: the record was empty",
                      err.getvalue())
        self.assertNotIn("pid None", err.getvalue())
        self.assertEqual([{"batch": 1, "owner": {"pid": None, "host": None, "machine": None,
                                                  "state": "unstamped"}}],
                         [{k: row[k] for k in ("batch", "owner")} for row in self._accepted(run_dir)])
        self.assertEqual([1], [row["batch"] for row in
                               driver.run_manifest.load_manifest(d)["discarded_batches"]])
        # Nothing had been launched, so nothing is rolled back or refunded: each cell
        # is launched once, on the charge it already had.
        self.assertEqual(["review-app-ACC", "review-app-SEC"],
                         sorted(x for x in resumed.launched if x.startswith("review-")))
        self.assertEqual(attempts, runio._load_json(runio._pano(d, review._ATTEMPTS_FILE)))
        self.assertEqual([], self._manifests(run_dir))

    def test_only_an_empty_regular_file_is_an_empty_record(self):
        # A record with bytes that do not read, and a link, are not what a crash leaves.
        stale = ("cannot recover stale batch batch-1.json; use --reset: "
                 "invalid manifest or unbound checkpoint")
        for name, plant, refusal in (
                ("garbage", lambda path: open(path, "w").write("{not json"), stale),
                ("whitespace", lambda path: open(path, "w").write(" \n"), stale),
                # First contact refuses a link in the run folder before recovery reads it.
                ("a link to an empty file", lambda path: (os.remove(path), os.symlink(
                    os.path.join(os.path.dirname(path), "elsewhere"), path)),
                 "batch-1.json is a symlink"),
                ("a list", lambda path: open(path, "w").write("[]"), stale)):
            with self.subTest(name):
                d, floor = self._repo(floor=("SEC", "ACC"))
                run_dir, path = self._an_empty_record(d, floor)
                open(os.path.join(run_dir, "elsewhere"), "w").close()
                plant(path)
                for extra in ((), ("--discard-batch", "1")):
                    status = self._return_persist(d, floor, FakeRunner(), *extra)
                    self.assertEqual("error", status["status"], status)
                    self.assertIn(refusal, status["message"])
                    self.assertNotIn("is empty", status["message"])
                    self.assertTrue(os.path.lexists(path))

    def test_an_empty_record_beside_a_refused_one_is_not_removed(self):
        # Every record is judged before anything is deleted: the acceptance of the
        # empty one must not be acted on when a later record still refuses.
        d, floor = self._repo(floor=("SEC", "ACC"))
        run_dir, path = self._an_empty_record(d, floor)
        with open(batch_mod.manifest_path(run_dir, 2), "w") as fh:
            fh.write("{not json")
        status = self._return_persist(d, floor, FakeRunner(), "--discard-batch", "1")
        self.assertEqual("error", status["status"], status)
        self.assertIn("batch-2.json", status["message"])
        self.assertEqual(0, os.path.getsize(path))
        self.assertFalse(os.path.exists(batch_mod.discarded_path(run_dir)))

    def test_a_pid_from_another_namespace_is_never_read_as_a_crash(self):
        # #2065, the destructive case: same host, same MAC (`--network host`),
        # another container's pid namespace. Its pid is dead HERE, so it read
        # as `dead` and recovery rolled back the live sibling's batch. A record
        # naming a different namespace is foreign now; the same namespace still
        # recovers on its own.
        for theirs, refused in (("pid:[4026532999]", True), ("pid:[4026531836]", False)):
            with self.subTest(refused=refused):
                d, floor = self._repo(floor=("SEC", "ACC"))
                crashed = self._leave_crashed_batch(d, floor)
                self._stamp_crash_owner(crashed.run_dir, pidns=theirs)
                before = self._untouched(d, crashed.run_dir)
                resumed = FakeRunner()
                with mock.patch.object(batch_mod, "pid_namespace", return_value="pid:[4026531836]"), \
                        contextlib.redirect_stderr(io.StringIO()):
                    status = self._return_persist(d, floor, resumed)
                if refused:
                    self.assertEqual("error", status["status"], status)
                    self.assertIn("not this machine or pid namespace", status["message"])
                    self.assertIn("--discard-batch 1", status["message"])
                    self.assertEqual([], resumed.launched)
                    self.assertEqual(before, self._untouched(d, crashed.run_dir))
                else:
                    self.assertEqual("complete", status["status"], status)

    def test_the_two_recoverable_refusals_name_the_narrow_remedy_first(self):
        # Read off the constants: an operator meeting either refusal is offered
        # the one-record remedy BEFORE the one that throws the run away.
        for refusal in (loop_batch.BATCH_OWNER_ELSEWHERE,
                        loop_batch.BATCH_OWNER_UNSTAMPED):
            with self.subTest(refusal=refusal[:40]):
                self.assertLess(refusal.index("--discard-batch"),
                                refusal.index("--reset"), refusal)
                self.assertIn("no other", refusal)
        self.assertNotIn("--discard-batch", loop_batch.BATCH_OWNER_LIVE)
        self.assertNotIn("--reset", loop_batch.BATCH_OWNER_LIVE)

    def test_a_rollback_that_could_not_finish_is_flagged_and_never_re_ledgered(self):
        # #1698: `roll_back` keeps the manifest when it has problems, so the
        # Ctrl-C path could leave a record carrying NO `recovering` flag after
        # the rollback rows were written and the markers refunded. The next
        # loop then recovered it from scratch: a second ROLLED_BACK/CANCELLED
        # row per entry and a second decrement of the same attempt counter.
        d, floor = self._repo(floor=("SEC", "ACC"))
        runner = FakeRunner()
        obstructed = []

        def obstruct_then_interrupt():
            # #3349: the UNFINISHED entry -- a settled one is no longer the rollback's
            obstructed.append(self._obstruct(d, "review-app-ACC"))
            raise KeyboardInterrupt

        self._gate_on_peer(runner, "review-app-ACC", "review-app-SEC",
                           then=obstruct_then_interrupt)
        status = self._return_persist(d, floor, runner)
        self.assertEqual(status["status"], "error", status)
        self.assertIn("rollback incomplete", status["message"])
        # the record survived the rollback it could not finish -- FLAGGED, so
        # that what was already ledgered is never ledgered again
        run_dir = runner.run_dir
        self.assertEqual(self._manifests(run_dir), ["batch-1.json"])
        self.assertIs(self._crash_record(run_dir).get("recovering"), True)
        rows = ledger_mod.Ledger(run_dir).lines()
        rolled = [r for r in rows if r.get("status") in (ledger_mod.ROLLED_BACK,
                                                         ledger_mod.CANCELLED)]
        self.assertEqual([("review-app-ACC", ledger_mod.CANCELLED)],
                         [(r["entry_id"], r["status"]) for r in rolled])
        attempts = runio._load_json(runio._pano(d, review._ATTEMPTS_FILE))
        # the operator clears the obstruction; a LATER loop finishes the job
        shutil.rmtree(obstructed[0])
        self._stamp_crash_owner(run_dir, pid=dead_pid())
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            orchestrate.loop_batch.recover_stale(
                d, orchestrate.requests.previous_request(d), "claude", "headless")
        self.assertIn("finished the interrupted recovery", err.getvalue())
        self.assertEqual(self._manifests(run_dir), [])
        self.assertEqual(ledger_mod.Ledger(run_dir).lines(), rows)
        self.assertEqual(runio._load_json(runio._pano(d, review._ATTEMPTS_FILE)), attempts)

    def test_open_never_overwrites_an_existing_batch_record(self):
        with tempfile.TemporaryDirectory() as root:
            batch = batch_mod.Batch(root, 1, "review", [])
            batch.open()
            with open(batch.path, "rb") as fh:
                before = fh.read()
            with self.assertRaises(FileExistsError):
                batch_mod.Batch(root, 1, "scout", []).open()
            with open(batch.path, "rb") as fh:
                self.assertEqual(fh.read(), before)

    def test_a_leftover_batch_record_refuses_before_the_guards_are_armed(self):
        # #1698: `--setup --reset` left `batch-<n>.json` behind and skipped
        # recovery, so `Batch.open`'s O_EXCL raised FileExistsError out of
        # `loop` -- a traceback, AFTER `guards.arm(pending)`, with the write
        # guard still armed. It is a refusal now, and it lands before a single
        # grant is installed.
        d, floor = self._repo(floor=("SEC",))
        runner = FakeRunner()

        def seed_and_plant(review_root):
            seeded = self._seed_coverage(review_root, floor)
            run_dir = orchestrate.persist.run_dir(review_root)
            with open(batch_mod.manifest_path(run_dir, 1), "w") as fh:
                fh.write("{}")
            return seeded

        err = io.StringIO()
        with contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()), \
                mock.patch("scripts.host_probes.run_probes", side_effect=_write_guard_not_proven), \
                mock.patch.object(orchestrate, "_after_first_run", side_effect=seed_and_plant), \
                mock.patch("scripts.runners.base.runner_for", return_value=runner):
            status = orchestrate.loop(self._args(d, "--allow-unenforced"))
        self.assertEqual(status["status"], "error", status)
        self.assertIn("batch-1.json", status["message"])
        self.assertIn("already exists", status["message"])
        self.assertNotIn("FileExistsError", status["message"])
        self.assertEqual(runner.launched, [])
        settings = os.path.join(runner.run_dir, base.SETTINGS_FILE)
        self.assertFalse(write_guard_hook.is_armed(
            settings, os.path.join(runner.run_dir, "write-allowlist.json"))[0])

    def test_a_record_that_lands_between_the_check_and_the_open_refuses_too(self):
        # The race the check above cannot close: O_EXCL is the backstop, and
        # what it raises must still reach the operator as the same sentence
        # rather than as a Python type name.
        d, floor = self._repo(floor=("SEC",))
        runner = FakeRunner()
        with mock.patch.object(batch_mod.Batch, "open",
                               side_effect=FileExistsError(17, "File exists")):
            status = self._return_persist(d, floor, runner)
        self.assertEqual(status["status"], "error", status)
        self.assertIn("batch-1.json", status["message"])
        self.assertIn("already exists", status["message"])
        self.assertNotIn("FileExistsError", status["message"])
        # #3227: the open is the batch's lock, so a loop turned away by it
        # never armed anything to take back down
        self.assertEqual((False, False), self._guards_armed(runner))

    def _guard_files(self, runner):
        out = {}
        for name in (base.SETTINGS_FILE, base.ALLOWLIST_FILE, base.SCOPE_FILE):
            with open(os.path.join(runner.run_dir, name), "rb") as fh:
                out[name] = fh.read()
        return out

    def test_a_loop_turned_away_by_the_lock_never_touches_the_live_loops_grants(self):
        # #3227: two loops on one run folder, one batch file between them. The
        # loser used to arm FIRST -- rebuilding the folder's settings file and
        # re-installing the same entries' grants under the live loop -- and
        # then, refused, disarm them from under it on its way out. Both doors
        # it can be refused at: the record already there when it looks, and
        # the one that lands between the look and the O_EXCL.
        for door in ("check", "open"):
            with self.subTest(door=door):
                d, floor = self._repo(floor=("SEC", "ACC"))
                runner = FakeRunner()
                live = {}

                def the_live_loop_arms():
                    req = orchestrate.requests.load_dispatch_request(runner.review_root)
                    live["guards"] = orchestrate.Guards("headless", run_dir=runner.run_dir)
                    live["guards"].arm(req["entries"])
                    live["files"] = self._guard_files(runner)

                def at_the_check(review_root):
                    seeded = self._seed_coverage(review_root, floor)
                    batch_mod.Batch(orchestrate.persist.run_dir(review_root), 1,
                                    "review", []).open()
                    return seeded

                def at_the_open(*_a, **_k):
                    the_live_loop_arms()
                    raise FileExistsError(17, "File exists")

                real_check = loop_batch.batch_in_use

                def check_then_arm(*a, **k):
                    refusal = real_check(*a, **k)
                    the_live_loop_arms()
                    return refusal

                patches = ([mock.patch.object(loop_batch, "batch_in_use", side_effect=check_then_arm),
                            mock.patch.object(orchestrate, "_after_first_run", side_effect=at_the_check)]
                           if door == "check" else
                           [mock.patch.object(batch_mod.Batch, "open", side_effect=at_the_open)])
                with contextlib.ExitStack() as stack, \
                        mock.patch.object(orchestrate.Guards, "arm", autospec=True,
                                          side_effect=orchestrate.Guards.arm) as arm:
                    for p in patches:
                        stack.enter_context(p)
                    with mock.patch("scripts.host_probes.run_probes",
                                    side_effect=_write_guard_not_proven), \
                            mock.patch("scripts.runners.base.runner_for", return_value=runner), \
                            contextlib.redirect_stdout(io.StringIO()), \
                            contextlib.redirect_stderr(io.StringIO()):
                        status = orchestrate.loop(self._args(d, "--allow-unenforced"))
                self.assertEqual(status["status"], "error", status)
                self.assertIn("batch-1.json", status["message"])
                self.assertEqual([], runner.launched)
                # the ONLY arm was the live loop's
                self.assertEqual([live["guards"]], [c.args[0] for c in arm.call_args_list])
                self.assertEqual((True, True), self._guards_armed(runner))
                self.assertEqual(live["files"], self._guard_files(runner))

    def test_a_failure_between_the_open_and_the_first_launch_leaves_no_record(self):
        # #3227: the batch file now exists BEFORE `arm`, the launch backoff and
        # the shape proof -- seconds of work, any of which can raise. Nothing
        # has launched by then, so the record has nothing to say and must not
        # outlive the failure: left behind, the next loop would "recover" a
        # batch that never ran.
        cases = (("arm", orchestrate.Guards, "arm", OSError(28, "No space left on device")),
                 ("prove", loop_batch, "prove_output_schema_shape", RuntimeError("probe broke")),
                 ("interrupt", loop_batch, "prove_output_schema_shape", KeyboardInterrupt()))
        for name, owner, attr, exc in cases:
            with self.subTest(step=name):
                d, floor = self._repo(floor=("SEC",))
                runner = FakeRunner()
                seen = []

                def fail(*_a, exc=exc, **_k):
                    seen.append(self._manifests(runner.run_dir))
                    raise exc

                with mock.patch.object(owner, attr, side_effect=fail), \
                        contextlib.redirect_stderr(io.StringIO()):
                    status = self._return_persist(d, floor, runner)
                self.assertEqual(status["status"], "error", status)
                self.assertEqual([["batch-1.json"]], seen)    # it WAS open when it failed
                self.assertEqual([], runner.launched)
                self.assertEqual([], self._manifests(runner.run_dir))
                self.assertEqual((False, False), self._guards_armed(runner))
                # ...and nothing was launched, so nothing is ledgered as cut:
                # the interrupt reads exactly as it did before the window
                # moved behind the open
                self.assertFalse([r for r in ledger_mod.Ledger(runner.run_dir).lines()
                                  if r.get("status") == ledger_mod.CANCELLED])
                if name == "interrupt":
                    self.assertIn(loop_batch.INTERRUPTED_IDLE, status["message"])

    def test_a_refused_re_arm_leaves_the_guards_already_there_alone(self):
        # Gate run 4 (G3-6, G4-12, G5-7), through the loop. The run folder already holds
        # both guards, armed for the same entries by a loop that died. This loop's arm is
        # refused before anything of its own lands, and its cleanup -- the window's
        # teardown, then `_finish` -- used to take them down.
        real_open = open

        def one_eio(path):
            failed = []

            def opener(name, *args, **kwargs):
                if name == path and not failed:
                    failed.append(name)               # the next read succeeds
                    raise OSError(errno.EIO, "Input/output error")
                return real_open(name, *args, **kwargs)
            return mock.patch.object(guard_rules, "open", opener, create=True)

        faults = {
            "EIO on the first read": one_eio,
            "interrupt at the first installer": lambda _path: mock.patch.object(
                write_guard_hook, "install", side_effect=KeyboardInterrupt),
            "no trusted interpreter": lambda _path: mock.patch.object(
                write_guard_hook, "_trusted_hook_argv", side_effect=RuntimeError("untrusted")),
        }
        for name, fault in faults.items():
            with self.subTest(fault=name):
                d, floor = self._repo(floor=("SEC",))
                runner = FakeRunner()
                real_arm, before = orchestrate.Guards.arm, {}

                def arm(guards, entries):
                    dead = orchestrate.Guards("headless", run_dir=runner.run_dir)
                    real_arm(dead, entries)
                    for path in (guards.settings_path, guards.allowlist_path, guards.scope_path):
                        with open(path, "rb") as fh:
                            before[path] = fh.read()
                    with fault(guards.settings_path):
                        real_arm(guards, entries)

                with mock.patch.object(orchestrate.Guards, "arm", arm), \
                        contextlib.redirect_stderr(io.StringIO()):
                    status = self._return_persist(d, floor, runner)
                self.assertEqual(status["status"], "error", status)
                self.assertEqual(runner.launched, [])
                self.assertEqual(len(before), 3)
                for path, body in before.items():
                    self.assertTrue(os.path.exists(path), path)
                    with open(path, "rb") as fh:
                        self.assertEqual(fh.read(), body, path)
                self.assertEqual((True, True), self._guards_armed(runner))
                self.assertEqual([], self._manifests(runner.run_dir))

    def test_an_interrupted_arm_never_leaves_its_own_grant(self):
        # Gate run 5 (G1-5, G3-12, G4-18), through the loop. The run folder holds another
        # fan-out's grant. This loop's arm is interrupted after its own reached the
        # allowlist, with one read of that file failing: before the arm wrote, or after.
        # Its grant must go and the other must stay.
        real_open, real_hook = open, guard_rules._write_hook_entry
        for when in ("no read fails", "the first read", "the read after the interrupt"):
            with self.subTest(fails=when):
                d, floor = self._repo(floor=("SEC",))
                runner = FakeRunner()
                real_arm, state, seen = orchestrate.Guards.arm, {"eio": False}, {}

                def opener(name, *args, **kwargs):
                    mode = args[0] if args else kwargs.get("mode", "r")
                    if state["eio"] and name == seen["allowlist"] and "r" in mode:
                        state["eio"] = False
                        raise OSError(errno.EIO, "Input/output error")
                    return real_open(name, *args, **kwargs)

                def cut(settings_path, script, entry):
                    seen["landed"] = sorted(write_guard_hook._read_allowlist(seen["allowlist"]))
                    state["eio"] = when == "the read after the interrupt"
                    raise KeyboardInterrupt

                def arm(guards, entries):
                    seen["allowlist"], seen["ours"] = guards.allowlist_path, entries[0]["id"]
                    other = {"id": "review-other-SEC", "agent": "a", "model": "m",
                             "out_file": os.path.join(runner.run_dir, "findings-other-SEC.json"),
                             "scope": {"files": [], "dirs": [], "reads": []}}
                    real_arm(orchestrate.Guards("headless", run_dir=runner.run_dir), [other])
                    state["eio"] = when == "the first read"
                    with mock.patch.object(guard_rules, "_write_hook_entry", cut):
                        real_arm(guards, entries)

                with mock.patch.object(orchestrate.Guards, "arm", arm), \
                        mock.patch("builtins.open", opener), \
                        contextlib.redirect_stderr(io.StringIO()):
                    status = self._return_persist(d, floor, runner)
                self.assertIs(real_hook, guard_rules._write_hook_entry)
                self.assertEqual(status["status"], "error", status)
                self.assertEqual(runner.launched, [])
                self.assertFalse(state["eio"], "the fault never fired")
                if when != "the first read":             # that one may refuse before it writes
                    self.assertIn(seen["ours"], seen["landed"])
                self.assertEqual(["review-other-SEC"],
                                 sorted(write_guard_hook._read_allowlist(seen["allowlist"])))
                self.assertEqual((True, True), self._guards_armed(runner))

    def _claude_family(self, runner, launch):
        family = claude_runner.Runner("claude", runner=launch)
        family.settings_path, family.review_root = runner.settings_path, runner.review_root
        return family, {}, lambda reply: {
            "type": "result", "subtype": "success", "is_error": False, "result": reply,
            "session_id": "s", "num_turns": 1, "total_cost_usd": 0.0, "usage": {},
            "modelUsage": {}, "permission_denials": []}

    def _agy_family(self, runner, launch):
        family = agy_runner.Runner("agy", runner=launch)
        family.agy_home = family.workspace_dir = runner.run_dir
        family.review_root, family.auth_route = runner.review_root, "signin"
        return family, {"model": "gemini-4-argon-high", "enforced": False, "effort": None}, lambda reply: {
            "conversation_id": "c", "status": "SUCCESS", "response": reply,
            "duration_seconds": 1.0, "num_turns": 1,
            "usage": {"input_tokens": 1, "output_tokens": 1, "total_tokens": 2}}

    @pytest.mark.claude_runner
    def test_a_review_whose_read_is_cut_short_is_never_certified(self):
        # Gate run 5 (G4-17).
        self._cut_short(self._claude_family, (
            OSError(errno.EIO, "Input/output error"), MemoryError(), RuntimeError("bug")), None)

    def test_a_watched_review_whose_read_is_cut_short_is_never_certified(self):
        # Gate run 6 (G4-17): agy's launch carries a stop line, which waits another way.
        self._cut_short(self._agy_family, (
            OSError(errno.EIO, "Input/output error"), MemoryError()), agy_runner.INTERACTIVE_AUTH)

    def _cut_short(self, build, faults, watched):
        """An ordinary review launch, text mode, `build`'s own `run_entry` over a real
        child, through report synthesis. What was read before the failure is a complete,
        valid envelope, so only the failed read can refuse it."""
        real_read = children.tools_base.read_capped

        class Reviewing(FakeRunner):
            fault, launches = None, []

            def run_entry(self, entry, env):
                self.launched.append(entry["id"])
                path = os.path.join(self.run_dir, "reply-%d" % len(self.launched))

                def launch(_argv, **kwargs):
                    self.launches.append((kwargs["text"], kwargs.get("stop_on")))
                    return children.ChildProcesses().launch(
                        [sys.executable, "-c", "import sys; sys.stdin.read(); "
                         "print(open(sys.argv[1]).read())", path], **kwargs)
                family, changed, envelope = build(self, launch)
                with open(path, "w", encoding="utf-8") as fh:
                    json.dump(envelope("```json\n%s\n```" % json.dumps(self._answer(entry))), fh)

                def read(stream, cap, chunks):
                    capped = real_read(stream, cap, chunks)
                    if self.fault is not None and entry["id"].startswith("review-"):
                        raise self.fault
                    return capped
                with mock.patch.object(children.tools_base, "read_capped", read):
                    return family.run_entry(dict(entry, **changed), env)

        for fault in (None, *faults):
            with self.subTest(fault=type(fault).__name__):
                d, floor = self._repo(floor=("SEC",))
                runner = Reviewing()
                runner.fault, runner.launches = fault, []
                with contextlib.redirect_stderr(io.StringIO()):
                    status = self._return_persist(d, floor, runner, "--concurrency", "1")
                self.assertEqual({(True, watched)}, set(runner.launches))
                cell = os.path.join(runner.run_dir, "findings-app-SEC.json")
                report = runio._load_json((status.get("artifacts") or {}).get("report", ""))
                gate = report["summary"]["gate"]
                if fault is None:                                   # the control
                    self.assertTrue(os.path.isfile(cell))
                    self.assertNotIn("cells_exhausted", status)
                    self.assertNotEqual("INCONCLUSIVE", gate)
                else:
                    self.assertFalse(os.path.exists(cell))
                    self.assertEqual((1, True), (status.get("cells_exhausted"),
                                                 status.get("review_axis_empty")), status)
                    self.assertEqual("INCONCLUSIVE", gate)
                    self.assertFalse([e for e in runner.launched if not e.startswith("review-")])

    # --- Round 6: an arm beside an earlier fan-out's guards, through the loop -----

    def _beside_an_earlier_fan_out(self, mode, fault, same_ids=False):
        """One loop whose arm meets another fan-out's guards and `fault(guards, arm, seen)`.
        Returns (status, stderr, launched, seen); `seen` holds the guards and whatever the
        fault recorded. With `same_ids` the earlier fan-out had armed this loop's own
        entries as well: a pending checkpoint, armed again."""
        d, floor = self._repo(floor=("SEC",))
        runner, real_arm, seen = FakeRunner(), orchestrate.Guards.arm, {}

        def arm(guards, entries):
            run_dir = persist.run_dir(d)
            other = {"id": "review-other-SEC", "agent": "a", "model": "m",
                     "out_file": os.path.join(run_dir, "findings-other-SEC.json"),
                     "scope": {"files": [], "dirs": [], "reads": []}}
            real_arm(orchestrate.Guards(mode, run_dir=run_dir,
                                        session_root=getattr(guards, "session_root", None),
                                        assessed=guards.assessed),
                     [other, *(entries if same_ids else [])])
            seen["guards"], seen["ours"] = guards, entries[0]["id"]
            fault(guards, lambda: real_arm(guards, entries), seen)
        err = io.StringIO()
        with mock.patch.object(orchestrate.Guards, "arm", arm), contextlib.redirect_stderr(err):
            if mode == "headless":
                status = self._return_persist(d, floor, runner)
            else:
                args = self._args(d, "--mode", "session", "--session-dir", self._session_root(d))
                with mock.patch.object(orchestrate, "_after_first_run", side_effect=lambda rr:
                                       self._seed_coverage(rr, floor)), \
                        contextlib.redirect_stdout(io.StringIO()):
                    status = orchestrate.loop(args)
        return status, err.getvalue(), runner.launched, seen

    @staticmethod
    def _bytes(guards):
        out = {}
        for path in (guards.settings_path, guards.allowlist_path, guards.scope_path):
            with open(path, "rb") as fh:
                out[path] = fh.read()
        return out

    def _faulted(self, fault, mode="headless", same_ids=False):
        """`_beside_an_earlier_fan_out`, where `open` fails the next `seen["eio"]` reads of
        `seen["path"]`, and `seen["before"]` is what the three files held before the arm."""
        holder, real_open = {}, open

        def opener(name, *args, **kwargs):
            seen = holder.get("seen") or {}
            if seen.get("eio") and name == seen["path"] and "r" in (
                    args[0] if args else kwargs.get("mode", "r")):
                seen["eio"] -= 1
                raise OSError(errno.EIO, "Input/output error")
            return real_open(name, *args, **kwargs)

        def keep(guards, arm, seen):
            holder["seen"], seen["before"] = seen, self._bytes(guards)
            fault(guards, arm, seen)
        with mock.patch("builtins.open", opener):
            return self._beside_an_earlier_fan_out(mode, keep, same_ids)

    @staticmethod
    def _with_constant(body, constant):
        """The policy document `body` carrying `constant`, which Python's parser takes for
        a number and JSON has no spelling for: beside the allowlist's entries, or in a
        read-scope path list."""
        doc = json.loads(body)
        if "entries" in doc:
            doc["entries"]["diagnostic"] = float(constant)
        else:
            doc["review-other-SEC"]["reads"] = [float(constant)]
        return json.dumps(doc).encode("utf-8")

    CONSTANTS = ("NaN", "Infinity", "-Infinity")

    def test_a_policy_file_that_cannot_be_decoded_or_parsed_refuses_the_arm(self):
        # G4-20, G1-7, G2-7, G3-14: read as empty, it was written over, grants and all.
        # Gate run 7 (G5-11): so was one holding a constant that is not JSON.
        bodies = {"an invalid byte": lambda b: b + b"\xff",
                  "UTF-16": lambda b: b.decode("utf-8").encode("utf-16"),
                  "not JSON": lambda b: b[:-1],
                  "NaN": lambda b: self._with_constant(b, "NaN"),
                  "Infinity": lambda b: self._with_constant(b, "Infinity"),
                  "-Infinity": lambda b: self._with_constant(b, "-Infinity"),
                  "readable": lambda b: b}
        for mode, name, body in itertools.product(
                ("headless", "session"), ("allowlist_path", "scope_path"), bodies):
            with self.subTest(mode=mode, file=name, body=body):
                def fault(guards, arm, seen):
                    path = getattr(guards, name)
                    with open(path, "rb") as fh:
                        was = fh.read()
                    with open(path, "wb") as fh:
                        fh.write(bodies[body](was))
                    seen["before"] = self._bytes(guards)
                    arm()
                status, _err, launched, seen = self._beside_an_earlier_fan_out(mode, fault)
                if body == "readable":                              # the control
                    self.assertEqual("complete" if mode == "headless" else "dispatch",
                                     status["status"], status)
                    continue
                self.assertEqual("error", status["status"], status)
                self.assertIn(getattr(seen["guards"], name), status["message"])
                self.assertEqual([], launched)
                self.assertEqual(seen["before"], self._bytes(seen["guards"]))

    def test_a_teardown_that_meets_a_constant_keeps_the_file_and_names_it(self):
        # Gate run 7 (G2-8): cleanup rewrote such a file without a word. The constant
        # appears once this arm's own grant is in the file, so cleanup is owed.
        real_hook = guard_rules._write_hook_entry
        for name, constant in itertools.product(
                ("allowlist_path", "scope_path"), (*self.CONSTANTS, None)):
            with self.subTest(file=name, constant=constant):
                script = (write_guard_hook if name == "allowlist_path"
                          else read_guard_hook).__file__

                def fault(guards, arm, seen):
                    path = getattr(guards, name)

                    def cut(settings_path, running, entry):
                        if running != script:
                            return real_hook(settings_path, running, entry)
                        with open(path, "rb") as fh:
                            body = fh.read()
                        if constant is not None:
                            body = self._with_constant(body, constant)
                            with open(path, "wb") as fh:
                                fh.write(body)
                        seen["left"] = (path, body)
                        raise KeyboardInterrupt
                    with mock.patch.object(guard_rules, "_write_hook_entry", cut):
                        arm()
                status, err, launched, seen = self._faulted(fault)
                self.assertEqual(("error", []), (status["status"], launched), status)
                after = self._bytes(seen["guards"])
                if constant is None:                                # the control
                    self.assertNotIn("not disarmed", status["message"] + err)
                    self.assertEqual(seen["before"], after)
                    continue
                path, body = seen["left"]
                self.assertIn("guards not disarmed", status["message"])
                self.assertIn(path, status["message"])
                self.assertEqual(body, after[path])
                self.assertEqual({k: v for k, v in seen["before"].items() if k != path},
                                 {k: v for k, v in after.items() if k != path})

    def test_a_re_arm_cut_short_leaves_everything_as_it_was_before_the_arm(self):
        # Gate run 7 (G2-6, G3-15): the entries this loop arms were armed already. The
        # write grant's landing marked them as owned for BOTH guards, so cleanup took down
        # the earlier rows, the read grant this arm never wrote included, and both hooks.
        real_read, real_write = read_guard_hook.install, guard_rules.atomic_write_json

        def interrupted(guards, arm, seen):
            with mock.patch.object(read_guard_hook, "install", side_effect=KeyboardInterrupt):
                arm()

        def full_disk(guards, arm, seen):
            def write(path, *args, **kwargs):
                if path == guards.scope_path:
                    raise OSError(errno.ENOSPC, "No space left on device")
                return real_write(path, *args, **kwargs)
            with mock.patch.object(guard_rules, "atomic_write_json", write):
                arm()

        def after_both(guards, arm, seen):
            def install(*args, **kwargs):
                real_read(*args, **kwargs)
                raise KeyboardInterrupt
            with mock.patch.object(read_guard_hook, "install", install):
                arm()

        faults = {"interrupt before the read install": interrupted,
                  "ENOSPC at the read install": full_disk,
                  "interrupt after both": after_both,
                  "none": lambda _guards, arm, _seen: arm()}
        for mode, same_ids, name in itertools.product(
                ("headless", "session"), (True, False), faults):
            with self.subTest(mode=mode, same_ids=same_ids, fault=name):
                status, err, launched, seen = self._faulted(faults[name], mode, same_ids)
                if name == "none":                                  # the control
                    self.assertEqual("complete" if mode == "headless" else "dispatch",
                                     status["status"], status)
                    continue
                self.assertEqual(("error", []), (status["status"], launched), status)
                self.assertNotIn("not disarmed", status["message"] + err)
                self.assertEqual(seen["before"], self._bytes(seen["guards"]))

    def test_a_batch_that_ran_takes_down_the_entries_it_took_over(self):
        # The other half: once the arm is whole and the batch runs, its entries are this
        # loop's, whoever armed them first. Only the other fan-out's grant is left.
        seen, real_disarm = {}, orchestrate.Guards.disarm

        def disarm(guards, entries=None):
            real_disarm(guards, entries)
            if entries is not None:
                seen["left"] = (sorted(write_guard_hook._read_allowlist(guards.allowlist_path)),
                                sorted(read_guard_hook._read_scope_file(guards.scope_path)))
        with mock.patch.object(orchestrate.Guards, "disarm", disarm):
            status, _err, launched, _seen = self._beside_an_earlier_fan_out(
                "headless", lambda _guards, arm, _s: seen.get("left") or arm(), same_ids=True)
        self.assertEqual("complete", status["status"], status)
        self.assertIn("review-app-SEC", launched)
        self.assertEqual((["review-other-SEC"], ["review-other-SEC"]), seen["left"])

    def test_a_scope_file_unreadable_after_the_write_grant_landed(self):
        # G2-6: the write grant goes. The read guard never wrote anything in this arm, so
        # it is not cleanup's to touch (round 7): the refusal names the file, nothing is owed.
        real_install = write_guard_hook.install

        def fault(guards, arm, seen):
            seen["path"] = guards.scope_path

            def install(*args, **kwargs):
                real_install(*args, **kwargs)
                seen["landed"] = sorted(write_guard_hook._read_allowlist(guards.allowlist_path))
                seen["eio"] = 10 ** 6
            with mock.patch.object(write_guard_hook, "install", install):
                arm()
        for mode in ("headless", "session"):
            with self.subTest(mode=mode):
                status, err, launched, seen = self._faulted(fault, mode)
                self.assertIn(seen["ours"], seen["landed"])
                self.assertEqual(("error", []), (status["status"], launched), status)
                self.assertIn(seen["path"], status["message"])
                self.assertNotIn("not disarmed", status["message"] + err)
                self.assertEqual(10 ** 6 - 1, seen["eio"])       # the install's read, alone
                self.assertEqual(seen["before"], self._bytes(seen["guards"]))

    def test_an_allowlist_unreadable_after_an_interrupted_write(self):
        # G1-6: our grant cannot be taken out of a file nobody can read. It stays, under
        # a guard that denies while it cannot read it, and the run says so.
        def fault(guards, arm, seen):
            seen["path"] = guards.allowlist_path

            def cut(*_a, **_k):
                seen["eio"] = 10 ** 6
                raise KeyboardInterrupt
            with mock.patch.object(guard_rules, "_write_hook_entry", cut):
                arm()
        status, _err, launched, seen = self._faulted(fault)
        self.assertEqual(("error", []), (status["status"], launched), status)
        self.assertIn("guards not disarmed", status["message"])
        self.assertIn(seen["path"], status["message"])
        after = self._bytes(seen["guards"])
        for path in (seen["guards"].settings_path, seen["guards"].scope_path):
            self.assertEqual(seen["before"][path], after[path])
        was, now = (json.loads(b[seen["path"]])["entries"] for b in (seen["before"], after))
        self.assertEqual(was["review-other-SEC"], now["review-other-SEC"])

    def test_a_full_disk_then_unreadable_then_undeletable_scope_file(self):
        # G3-13: ENOSPC on the scope write, then EIO on any read of it and EACCES on unlink.
        # Nothing of this arm's reached that file, so cleanup neither reads nor removes it.
        real_write, real_remove = guard_rules.atomic_write_json, os.remove

        def fault(guards, arm, seen):
            seen["path"] = guards.scope_path

            def write(path, *args, **kwargs):
                if path == guards.scope_path:
                    seen["eio"] = 2
                    raise OSError(errno.ENOSPC, "No space left on device")
                return real_write(path, *args, **kwargs)

            def remove(path, *args, **kwargs):
                if path == guards.scope_path:
                    raise PermissionError(errno.EACCES, "Permission denied")
                return real_remove(path, *args, **kwargs)
            for patcher in (mock.patch.object(guard_rules, "atomic_write_json", write),
                            mock.patch.object(os, "remove", remove)):
                patcher.start()
                self.addCleanup(patcher.stop)
            arm()
        status, err, launched, seen = self._faulted(fault)
        self.assertEqual(("error", []), (status["status"], launched), status)
        self.assertIn("No space left", status["message"])
        self.assertNotIn("not disarmed", status["message"] + err)
        self.assertEqual(2, seen["eio"])                 # never read again
        self.assertEqual(seen["before"], self._bytes(seen["guards"]))

    def test_an_interrupt_between_the_rename_and_its_return(self):
        # G4-22 (A04): the grant is on disk although `os.replace` never returned.
        real_replace = os.replace

        def fault(guards, arm, seen):
            def replace(src, dst, **kwargs):
                real_replace(src, dst, **kwargs)
                if dst == guards.allowlist_path:
                    seen["landed"] = sorted(write_guard_hook._read_allowlist(dst))
                    raise KeyboardInterrupt
            with mock.patch.object(guard_rules.os, "replace", replace):
                arm()
        status, _err, launched, seen = self._faulted(fault)
        self.assertEqual(("error", []), (status["status"], launched), status)
        self.assertIn(seen["ours"], seen["landed"])
        self.assertEqual(seen["before"], self._bytes(seen["guards"]))

    def test_a_teardown_whose_scope_read_fails_once_keeps_the_earlier_grant(self):
        # G4-23 (A10).
        real_hook = guard_rules._write_hook_entry

        def fault(guards, arm, seen):
            seen["path"] = guards.scope_path

            def cut(settings_path, script, entry):
                if script != read_guard_hook.__file__:
                    return real_hook(settings_path, script, entry)
                seen["landed"] = sorted(read_guard_hook._read_scope_file(guards.scope_path))
                seen["eio"] = 1
                raise KeyboardInterrupt
            with mock.patch.object(guard_rules, "_write_hook_entry", cut):
                arm()
        status, err, launched, seen = self._faulted(fault)
        self.assertEqual(("error", []), (status["status"], launched), status)
        self.assertIn(seen["ours"], seen["landed"])
        self.assertEqual(0, seen["eio"])
        self.assertNotIn("not disarmed", status["message"] + err)
        self.assertEqual(seen["before"], self._bytes(seen["guards"]))

    def test_the_guards_come_down_before_the_lock_is_released(self):
        # #3227 review: the batch record IS the lock, so its grants come down
        # first -- released first, a second loop could open in the gap, arm
        # the same ids, and have this loop's disarm strip them. Both ends of a
        # batch: the clean close, and the window that fails before a launch.
        # (The interrupt path, `loop_batch.rolled_back`, already disarms
        # first.)
        for path in ("clean", "failed"):
            with self.subTest(path=path):
                d, floor = self._repo(floor=("SEC",))
                runner = FakeRunner()
                order = []
                real_disarm, real_close = orchestrate.Guards.disarm, batch_mod.Batch.close

                def disarm(guards, entries=None):
                    order.append("disarm")
                    return real_disarm(guards, entries)

                def close(batch):
                    order.append("close")
                    return real_close(batch)

                with contextlib.ExitStack() as stack:
                    stack.enter_context(mock.patch.object(
                        orchestrate.Guards, "disarm", autospec=True, side_effect=disarm))
                    stack.enter_context(mock.patch.object(
                        batch_mod.Batch, "close", autospec=True, side_effect=close))
                    stack.enter_context(contextlib.redirect_stderr(io.StringIO()))
                    if path == "failed":
                        stack.enter_context(mock.patch.object(
                            loop_batch, "prove_output_schema_shape",
                            side_effect=RuntimeError("probe broke")))
                    status = self._return_persist(d, floor, runner)
                self.assertEqual("error" if path == "failed" else "complete",
                                 status["status"], status)
                closes = [i for i, step in enumerate(order) if step == "close"]
                self.assertTrue(closes, order)
                for i in closes:
                    self.assertGreater(i, 0, order)
                    self.assertEqual("disarm", order[i - 1], order)
                self.assertEqual([], self._manifests(runner.run_dir))

    def test_a_crash_before_the_first_launch_recovers_on_the_next_loop(self):
        # #3227: what a process KILLED in that window leaves: a record whose
        # artifacts were never written, owned by a pid that is gone. It is an
        # ordinary dead-owner rollback -- the next loop clears it and runs the
        # batch -- not a record that blocks every loop after it.
        d, floor = self._repo(floor=("SEC", "ACC"))
        runner = FakeRunner()
        left = {}

        def killed(*_a, **_k):
            name = self._manifests(runner.run_dir)[0]
            with open(os.path.join(runner.run_dir, name), "rb") as fh:
                left[name] = fh.read()
            raise RuntimeError("killed")

        with mock.patch.object(loop_batch, "prove_output_schema_shape", side_effect=killed), \
                contextlib.redirect_stderr(io.StringIO()):
            self._return_persist(d, floor, runner)
        for name, body in left.items():      # ...and so never got to close it
            with open(os.path.join(runner.run_dir, name), "wb") as fh:
                fh.write(body)
        self._stamp_crash_owner(runner.run_dir, pid=dead_pid())
        record = self._crash_record(runner.run_dir)
        self.assertEqual(2, len(record["entries"]))
        self.assertFalse([p for row in record["entries"] for p in row["artifacts"]
                          if os.path.exists(p)])
        resumed = FakeRunner()
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            status = self._return_persist(d, floor, resumed)
        self.assertEqual(status["status"], "complete", status)
        self.assertIn("recovered stale batch", err.getvalue())
        self.assertIn("review-app-SEC", resumed.launched)
        self.assertIn("review-app-ACC", resumed.launched)
        self.assertEqual([], self._manifests(resumed.run_dir))

    def test_an_interrupted_recovery_never_refunds_the_attempt_twice(self):
        d, floor = self._repo(floor=("SEC", "ACC"))
        crashed = self._leave_crashed_batch(d, floor)
        req = orchestrate.requests.previous_request(d)
        with mock.patch.object(batch_mod.Batch, "close", return_value=["simulated interruption"]):
            with self.assertRaises(OSError):
                orchestrate.loop_batch.recover_stale(d, req, "claude", "headless")
        attempts = runio._load_json(runio._pano(d, review._ATTEMPTS_FILE))
        rows = ledger_mod.Ledger(crashed.run_dir).lines()
        # #1698: flagging the record took it over, so it now names THIS
        # process. The next loop is a later one, and that one died too.
        self._stamp_crash_owner(crashed.run_dir, pid=dead_pid())
        with contextlib.redirect_stderr(io.StringIO()):
            orchestrate.loop_batch.recover_stale(d, req, "claude", "headless")
        # it FINISHED the file removals and nothing else: the rows and the
        # refund the interrupted recovery had already written stand alone.
        self.assertEqual(self._manifests(crashed.run_dir), [])
        self.assertEqual(runio._load_json(runio._pano(d, review._ATTEMPTS_FILE)), attempts)
        self.assertEqual(ledger_mod.Ledger(crashed.run_dir).lines(), rows)

    def test_the_interrupt_ledgers_what_it_cut_and_keeps_what_was_spent(self):
        # Spend is a fact and is never rolled back: the completed entry's row
        # stands, with its real cost -- and since #3349 so does the artifact it
        # bought, so no `rolled_back` marker follows it. The entry that never
        # completed gets a `cancelled` row so the run's history says what was cut.
        d, floor = self._repo(floor=("SEC", "ACC"))
        runner = FakeRunner()
        self._interrupt_mid_batch(d, floor, runner)
        rows = ledger_mod.Ledger(runner.run_dir).lines()
        self.assertEqual([("review-app-SEC", None),          # the real, paid launch
                          ("review-app-ACC", ledger_mod.CANCELLED)],
                         [(row["entry_id"], row.get("status")) for row in rows])
        paid, cut = rows
        # the paid row is untouched: its shape and its spend are what they were
        self.assertEqual(0.01, paid["cost_usd"])
        self.assertNotIn("rolled_back", paid)
        self.assertIs(True, cut["rolled_back"])
        self.assertIsNone(cut["cost_usd"])
        self.assertFalse(cut["ok"])
        # ...and usage.json still counts the tokens that were really spent
        usage = runio._load_json(os.path.join(runner.run_dir, "usage.json"))
        self.assertEqual(110, usage["total"])
        self.assertEqual(0, usage["corrupt_rows"])

    def test_the_rollback_returns_the_unfinished_cells_retry_budget(self):
        # `cell-attempts.json` is charged at DISPATCH time, to bound a cell
        # that never completes. An operator's Ctrl-C is not the host failing,
        # so charging it would silently drop the cell from the review after
        # three interrupts. #3349: a SETTLED cell's attempt was really spent,
        # and keeps its charge exactly as a clean close keeps it.
        d, floor = self._repo(floor=("SEC", "ACC"))
        runner = FakeRunner()
        self._interrupt_mid_batch(d, floor, runner)
        self.assertEqual({"app/SEC": 1},
                         {k: v for k, v in review._cell_attempts(d).items() if v})

    def test_a_prior_phases_artifacts_survive_the_rollback(self):
        # Ruling: phases completed BEFORE the interrupted one are untouched.
        d, floor = self._repo(floor=("SEC", "ACC"))
        runner = FakeRunner()
        def snapshot():
            # resolved lazily: `_pano` is per-run, and the run tag does not
            # exist until the first driver.run has minted the manifest
            with open(runio._pano(d, "coverage-app.json"), "rb") as fh:
                return fh.read()

        before = {}

        def interrupt():
            # read from INSIDE the batch, so the comparison is against what
            # the completed `coverage` phase had on disk while the review
            # batch this Ctrl-C rolls back was still running
            before["bytes"] = snapshot()
            raise KeyboardInterrupt

        self._gate_on_peer(runner, "review-app-ACC", "review-app-SEC", then=interrupt)
        status = self._return_persist(d, floor, runner)
        self.assertEqual(status["status"], "error", status)
        self.assertEqual(before["bytes"], snapshot())

    def test_the_next_loop_re_dispatches_only_the_rolled_back_entries(self):
        # #3349: the settled cell is done and is not bought twice
        d, floor = self._repo(floor=("SEC", "ACC"))
        self._interrupt_mid_batch(d, floor, FakeRunner())
        resumed = FakeRunner()
        status = self._return_persist(d, floor, resumed)
        self.assertEqual(status["status"], "complete", status)
        self.assertEqual(["review-app-ACC"],
                         [eid for eid in resumed.launched if eid.startswith("review-")])

    def test_a_batch_that_completes_normally_leaves_no_manifest(self):
        d, floor = self._repo(floor=("SEC", "ACC"))
        runner = FakeRunner()
        status = self._return_persist(d, floor, runner)
        self.assertEqual(status["status"], "complete", status)
        self.assertEqual([], self._manifests(runner.run_dir))

    def test_an_interrupt_before_any_batch_rolls_nothing_back(self):
        # A Ctrl-C can land before the loop ever opens a batch -- while the
        # runner is preparing, or inside a deterministic phase between
        # checkpoints. There is nothing to take back then, and the message
        # must not claim "0 of 0 entries were completed and have been rolled
        # back", which reads like a rollback that found nothing.
        d, floor = self._repo()
        runner = FakeRunner()

        def prepare(run_dir, review_root):
            raise KeyboardInterrupt

        runner.prepare = prepare
        status = self._run(d, floor, runner)
        self.assertEqual("error", status["status"], status)
        self.assertEqual(loop_batch.INTERRUPTED_IDLE, status["message"])
        self.assertIn("no batch was in flight", status["message"])
        self.assertIn("`--reset`", status["message"])

    def test_an_interrupt_during_first_run_ends_with_the_interrupted_status(self):
        # #2200: `_first_run` used to be called BEFORE the try, so a Ctrl-C
        # during a fresh run's first `driver.run` (readiness, discovery, the
        # coverage scouts) escaped `loop` as a traceback instead of the
        # `interrupted:` status every later Ctrl-C produces.
        d, _ = self._repo()
        runner = FakeRunner()
        runner.torn_down = []
        runner.teardown = runner.torn_down.append
        with mock.patch.object(orchestrate, "_first_run", side_effect=KeyboardInterrupt), \
                mock.patch("scripts.runners.base.runner_for", return_value=runner), \
                contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            status = orchestrate.loop(self._args(d))
        self.assertEqual("error", status["status"], status)
        self.assertEqual(loop_batch.INTERRUPTED_IDLE, status["message"])
        # `_finish` still ran for this invocation: the runner was torn down
        # for the terminal status, exactly as a mid-batch interrupt tears it
        # down (the assertion the pre-existing rollback tests use).
        self.assertEqual(["error"], runner.torn_down)

    def test_an_interrupt_on_the_resume_seam_ends_with_the_interrupted_status(self):
        # #2200: the same escape existed on the OTHER call before the try --
        # the resume seam's `_run`, taken when `_after_first_run` says the
        # first `driver.run` landed on a checkpoint coverage had already
        # reached (see its own docstring for why that seam exists at all).
        d, _ = self._repo()
        runner = FakeRunner()
        runner.torn_down = []
        runner.teardown = runner.torn_down.append
        with mock.patch.object(orchestrate, "_first_run",
                               return_value={"status": "checkpoint"}), \
                mock.patch.object(orchestrate, "_after_first_run", return_value=True), \
                mock.patch.object(orchestrate, "_run", side_effect=KeyboardInterrupt), \
                mock.patch("scripts.runners.base.runner_for", return_value=runner), \
                contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            status = orchestrate.loop(self._args(d))
        self.assertEqual("error", status["status"], status)
        self.assertEqual(loop_batch.INTERRUPTED_IDLE, status["message"])
        self.assertEqual(["error"], runner.torn_down)

    def test_an_exception_from_first_run_ends_with_the_error_status(self):
        # #2200: the same call site, for the loop's OTHER promise -- `loop`
        # never raises (review round 1, item 3). An Exception used to escape
        # as a traceback too, where every other failure in `loop` becomes an
        # `error` status.
        d, _ = self._repo()
        runner = FakeRunner()
        runner.torn_down = []
        runner.teardown = runner.torn_down.append
        with mock.patch.object(orchestrate, "_first_run", side_effect=RuntimeError("boom")), \
                mock.patch("scripts.runners.base.runner_for", return_value=runner), \
                contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            status = orchestrate.loop(self._args(d))
        self.assertEqual("error", status["status"], status)
        self.assertEqual("driver loop: RuntimeError: boom", status["message"])
        self.assertEqual(["error"], runner.torn_down)

    def test_the_loop_prunes_rejected_only_after_its_batch_closes(self):
        # #1664: retention runs once no batch manifest is on disk, with the
        # run's own id, so no open batch's receipt can lose an artifact.
        d, floor = self._repo()
        runner = FakeRunner()
        runner.fail_once.add("review-app-SEC")
        inner, calls = runner.run_entry, []

        def with_output(entry, env):
            result = inner(entry, env)
            if not result.ok:
                result.text = "half a reply"
            return result

        def watched(run_folder, run_id):
            calls.append((self._manifests(run_folder), run_id))
            return real(run_folder, run_id)

        runner.run_entry = with_output
        real = orchestrate.rejected_retention.prune
        with mock.patch.object(orchestrate.rejected_retention, "prune", side_effect=watched):
            self._return_persist(d, floor, runner)
        self.assertIn("review-app-SEC-1.json", self._rejected(runner))
        self.assertTrue(calls)
        run_id = driver.run_manifest.load_manifest(d)["run_id"]
        self.assertEqual([([], run_id)] * len(calls), calls)

    def test_a_settled_failures_retained_reply_survives_the_interrupt(self):
        # D10 ruling 5 keeps what a failed launch printed, and ruling 2 reads
        # it back into the next attempt's prompt. The batch gains it mid-flight
        # (retain_rejected names the file only once it has written it). #3349:
        # the failed launch SETTLED -- its row is on disk -- so the interrupt
        # keeps its evidence, its row and its charge exactly as a clean close
        # does, and the retry it is owed reads that evidence back.
        self._a_settled_failures_reply_survives_the_interrupt()

    def test_the_mid_flight_snapshot_waits_for_the_published_reply(self):
        # #3458: `_write_json` stages `<name>.tmp` and then `os.replace`s it, so
        # a poll can land between the two. Hold that replace until the poll has
        # SEEN the staged name twice -- the window the flake hit, made certain
        # -- and the snapshot must still be the published file, not the stage.
        seen, release = {"tmp": 0}, threading.Event()
        real_replace, raw = os.replace, self._rejected

        def held(src, dst, *rest, **kw):
            if os.path.basename(os.path.dirname(src)) == orchestrate.persist.REJECTED_DIR:
                release.wait(10)
            return real_replace(src, dst, *rest, **kw)

        def watching(runner):
            names = raw(runner)
            if any(n.endswith(".tmp") for n in names):
                seen["tmp"] += 1
                if seen["tmp"] >= 2:
                    release.set()
            return names

        with mock.patch.object(runio.os, "replace", side_effect=held), \
                mock.patch.object(self, "_rejected", side_effect=watching):
            self._a_settled_failures_reply_survives_the_interrupt()
        self.assertGreaterEqual(seen["tmp"], 2)       # the window was really open

    def _a_settled_failures_reply_survives_the_interrupt(self):
        d, floor = self._repo(floor=("SEC", "ACC"))
        runner = FakeRunner()
        runner.fail_once.add("review-app-SEC")     # a launch failure, with output
        inner, during = runner.run_entry, {}

        def gated(entry, env):
            if entry["id"] == "review-app-SEC":
                result = inner(entry, env)
                result.text = "half a reply"
                return result
            if entry["id"] == "review-app-ACC" and not during:
                deadline = time.monotonic() + 10
                # Only a published reply counts: `.tmp` is the atomic writer's
                # stage, which a poll can catch mid-write (#3458).
                while not self._settled_rejected(runner) and time.monotonic() < deadline:
                    time.sleep(0.02)
                during["kept"] = self._settled_rejected(runner)
                raise KeyboardInterrupt
            return inner(entry, env)

        runner.run_entry = gated
        status = self._return_persist(d, floor, runner)
        self.assertEqual("error", status["status"], status)
        self.assertEqual(1, len(during["kept"]), during)
        self.assertEqual(during["kept"], self._rejected(runner))
        self.assertEqual({"app/SEC": 1},
                         {k: v for k, v in review._cell_attempts(d).items() if v})
        self.assertEqual([("review-app-SEC", None), ("review-app-ACC", ledger_mod.CANCELLED)],
                         [(r["entry_id"], r.get("status"))
                          for r in ledger_mod.Ledger(runner.run_dir).lines()])

    def test_a_second_interrupt_during_the_rollback_still_tears_down(self):
        # `loop` never raises (review round 1, item 3) -- and a KeyboardInterrupt
        # is a BaseException, so an `except Exception` around the rollback does
        # not hold it. Escaping here skips `_finish` entirely: the guards stay
        # armed over the whole session and the kimi run home keeps its
        # config.toml and credential links.
        for where in ("ledger", "artifacts", "markers"):
            with self.subTest(where=where):
                d, floor = self._repo(floor=("SEC", "ACC"))
                runner = FakeRunner()
                runner.torn_down = []
                runner.teardown = runner.torn_down.append
                with self._interrupt_the_rollback(where):
                    status, _seen = self._interrupt_mid_batch(d, floor, runner)
                self.assertEqual("error", status["status"], status)
                self.assertIn("interrupted:", status["message"])
                self.assertIn("rollback incomplete", status["message"])
                self.assertIn("KeyboardInterrupt", status["message"])
                self.assertEqual(["error"], runner.torn_down)
                self.assertEqual((False, False), self._guards_armed(runner))

    def test_an_interrupt_inside_the_teardown_is_reported_not_raised(self):
        # A THIRD Ctrl-C, landing inside the runner's own teardown: `loop`
        # never raises, so it must come back as a status the operator can read
        # ("teardown interrupted") with the guards already down -- not as a
        # traceback out of driver.main with no JSON status at all.
        d, floor = self._repo(floor=("SEC", "ACC"))
        runner = FakeRunner()

        def teardown(status):
            raise KeyboardInterrupt

        runner.teardown = teardown
        status, _seen = self._interrupt_mid_batch(d, floor, runner)
        self.assertEqual("error", status["status"], status)
        self.assertIn("interrupted:", status["message"])
        self.assertIn("teardown interrupted: KeyboardInterrupt", status["message"])
        self.assertEqual((False, False), self._guards_armed(runner))

    def test_a_straggler_write_is_denied_inside_the_rollback_window(self):
        # The rollback deletes the batch's artifacts. If the write guard is
        # still armed while it does, a child that outlived the termination can
        # re-create the file it was just handed back -- and the resume then
        # reads that cell as done and never re-dispatches it, which is the one
        # outcome the whole rollback exists to prevent. Disarming first closes
        # the window: the guard is fail-closed the moment its allowlist is
        # unlinked, so the straggler's own Write is denied.
        d, floor = self._repo(floor=("SEC", "ACC"))
        runner = FakeRunner()
        seen, real = {}, batch_mod.Batch.roll_back

        def rolling(batch_self):
            req = orchestrate.requests.load_dispatch_request(d) or {}
            entry = next(e for e in req["entries"] if e["id"] == "review-app-ACC")
            seen["verdict"] = write_guard_hook.adjudicate(
                {"tool_name": "Write", "tool_input": {"file_path": entry["out_file"]}},
                os.path.join(runner.run_dir, "write-allowlist.json"),
                env={base.ENV_ENTRY_ID: "review-app-ACC"})
            return real(batch_self)

        with mock.patch.object(batch_mod.Batch, "roll_back", rolling):
            status, _s = self._interrupt_mid_batch(d, floor, runner)
        self.assertEqual("error", status["status"], status)
        allowed, reason = seen["verdict"]
        self.assertFalse(allowed, "the guard was still armed during the rollback")
        self.assertTrue(reason, "a denial must say why")



"""The orchestrator on rails (spec 4): `driver loop` and `driver persist`.

`loop` calls driver.run in-process and, at every checkpoint, does the host duties
itself: recompute the pending set from disk, arm both guards, run the batch through the
host's runner -- persisting and ledgering each entry the moment it completes -- tear the
guards down, and call driver.run again. The engine's done predicates are the only way
forward (O2); a runner's claim advances nothing.
"""
from typing import Any
import contextlib
import os
import sys

import scripts.batch_settlement as batch_settlement
import scripts.driver as driver
import scripts.first_contact as first_contact
import scripts.ledger as ledger_mod
import scripts.loop_batch as loop_batch
import scripts.loop_progress as loop_progress
import scripts.loop_setup as loop_setup
import scripts.phases.budget as phase_budget
import scripts.phases.denials as denials
import scripts.phases.engine as engine
import scripts.phases.persist as persist
import scripts.phases.rejected_replies as rejected_replies
import scripts.phases.requests as requests
import scripts.phases.runio as runio
import scripts.phases.setup_readiness as setup_readiness
import scripts.plan_contract as plan_contract
import scripts.read_guard_hook as read_guard_hook
import scripts.rejected_retention as rejected_retention
import scripts.repo_config as repo_config
import scripts.run_manifest as run_manifest
import scripts.runners.base as runners_base
import scripts.runners.batch as batch_mod
import scripts.runners.outage as outage
import scripts.scope_bindings as scope_bindings
import scripts.write_guard_hook as write_guard_hook

DEFAULT_MAX_ITERATIONS = 50
# Consecutive failed launches of ONE entry before the loop gives up on the run (fix round 2). Not
# a CLI flag: it is a safety rail, not a tuning knob -- an operator who wants a fourth attempt
# re-runs, which resumes from disk and starts every streak at zero.
MAX_ENTRY_FAILURES = 3


def _after_first_run(review_root):
    """Test seam: called once, after the first driver.run of a loop. Returns whether `loop`
    must re-derive `status` with another `driver.run` call before entering the while
    loop.

    Production always returns False -- a no-op, never patched outside
    tests/test_orchestrate_checkpoint.py. This is load-bearing, not decorative: a resume whose very
    first `driver.run` already lands on the `review` checkpoint (coverage was
    established by an earlier, now-dead process) would, with an UNCONDITIONAL second
    call here, re-run `review_execute` a second time with ZERO launches in between.
    (Until #3740 that burned one third of a cell's `MAX_CELL_ATTEMPTS` retry budget for
    nothing: `review_execute` charged `cell-attempts.json` on every call that found a
    cell pending. A dispatch is charged when it is handed out now, so the second call
    would only do the planning twice.)
    Only the test seam, which mutates review_root BETWEEN the two calls (seeding
    coverage so the checkpoint the test observes is `review` rather than `scout`), has a
    reason to ask for the second derive."""
    return False


class Guards:
    """Arm and disarm both guards for one mode (spec 5.1)."""

    def __init__(self, mode, run_dir=None, session_root=None, assessed=()):
        self.mode = mode
        self.assessed = tuple(assessed)  # #3532: roots first contact already checked
        self.armed_entries = []  # I4: session errors preserve older fan-outs.
        self._arms: list[dict[str, Any]] = []    # what each arm not yet `settled` found
        if mode == "headless":
            self.settings_path = os.path.join(run_dir, runners_base.SETTINGS_FILE)
            self.allowlist_path = os.path.join(run_dir, runners_base.ALLOWLIST_FILE)
            self.scope_path = os.path.join(run_dir, runners_base.SCOPE_FILE)
        else:
            self.session_root = session_root
            self.settings_path, self.allowlist_path, _ = write_guard_hook._resolve(None, None, session_root)
            _s, self.scope_path, _ = read_guard_hook._resolve(None, None, session_root)
        self.entry_scopes = scope_bindings.EntryScopes(self.scope_path)

    def arm(self, entries):
        if not entries:
            return
        if self.mode != "headless" and self.session_root is not None:
            # #3532: first contact checked the session root read-only. Mark it here,
            # before the first guard state lands there and before anything counts as
            # armed, so the next contact verifies it. Not at construction: a loop
            # builds its Guards on every invocation, most never arm, and the default
            # root is cwd. Anything planted there since the contact halts here. Skipped
            # when it is a root the contact checked under another spelling (#3538 B1).
            first_contact.mark_session_root(self.session_root, self.assessed)
        if self.mode == "headless":
            runners_base.own_settings(self.settings_path)
        # Owned per GUARD, and only once that guard's own install has put something on
        # disk. What each held before is kept until `settled`: an arm that is refused or
        # cut off is undone back to it, so cleanup never takes down what it found there,
        # an earlier arm of these very entries included.
        record: dict[str, Any] = {"ids": {e.get("id") for e in entries if isinstance(e, dict)}}
        for hook, where in self._guards():
            record[hook.__name__] = {"before": hook.held_before(**where), "landed": []}
        self._arms.append(record)
        for hook, where in self._guards():
            landed = record[hook.__name__]["landed"]    # told by the write itself
            try:
                added = hook.install(entries, landed=landed.append, **where)
            finally:
                if landed:
                    self._count_armed(entries)
        if self.mode == "headless":
            self.entry_scopes.write(added)

    def _guards(self):
        """((guard module, where its files are), ...), in the order they are armed."""
        if self.mode != "headless":
            return tuple((hook, {"session_root": self.session_root})
                         for hook in (write_guard_hook, read_guard_hook))
        return ((write_guard_hook, {"settings_path": self.settings_path,
                                    "allowlist_path": self.allowlist_path}),
                (read_guard_hook, {"settings_path": self.settings_path,
                                   "scope_path": self.scope_path}))

    def _count_armed(self, entries):
        armed = {e.get("id") for e in self.armed_entries}
        self.armed_entries += [e for e in entries
                               if isinstance(e, dict) and e.get("id") not in armed]

    def settled(self):
        """The arm is whole and its batch is about to run: from here its entries are this
        object's to take down, whoever had armed them before."""
        self._arms = []

    def release(self, entries):
        """Disarm those of `entries` this object armed, and touch nothing when it armed
        none: the cleanup after an arm that may have been refused."""
        ids = {e.get("id") for e in entries if isinstance(e, dict)}
        ours = [e for e in self.armed_entries if e.get("id") in ids]
        if ours:
            self.disarm(ours)

    def retire(self, entries):
        """Take down those of `entries` whose grants in THIS session root are shown to be
        theirs, and touch nothing else: they come from a request on disk, which does not
        say what session it was armed in. The allowlist row that shows it goes last, so a
        teardown that is stopped or fails leaves the next one able to tell."""
        write, read = self._guards()
        owned = write_guard_hook.owned(entries, **write[1])
        mine = [e for e in entries if e.get("id") in owned]
        if mine:
            read_guard_hook.uninstall(plan=mine, owned=owned, **read[1])
            write_guard_hook.uninstall(plan=mine, **write[1])

    def disarm(self, entries=None):
        """Scoped to `entries` when given (another fan-out may still be live), else total.

        An arm not yet `settled` is undone, guard by guard, back to what it found. Each
        guard is taken down whether or not the other could be, and a failure is raised
        after both: the entries then stay counted as armed, still owed."""
        failures: list[Exception] = []

        def take_down(hook, where, **how):
            try:
                hook.uninstall(**where, **how)
            except Exception as exc:     # noqa: BLE001 -- raised below, once both were tried
                failures.append(exc)
        ids = None if entries is None else {e.get("id") for e in entries if isinstance(e, dict)}
        undone: set = set()
        for record in reversed(self._arms if ids is not None else []):
            mine = [e for e in entries if isinstance(e, dict) and e.get("id") in record["ids"]]
            undone |= {e.get("id") for e in mine}
            for hook, where in self._guards():
                held = record[hook.__name__]
                if mine and held["landed"]:
                    take_down(hook, where, plan=mine, before=held["before"])
        rest = None if ids is None else [
            e for e in entries if isinstance(e, dict) and e.get("id") not in undone]
        if rest is None or rest:
            write, read = self._guards()
            try:                         # read before the write guard's rows go
                owned = write_guard_hook.owned(rest, **write[1]) if rest else set()
            except RuntimeError:         # its own teardown, next, meets this and says so
                owned = set()
            take_down(*write, plan=rest)
            take_down(*read, plan=rest, owned=owned)
        if self.mode == "headless":
            self.entry_scopes.clear(entries)
        if len(failures) == 1:
            raise failures[0]
        if failures:
            raise RuntimeError("; ".join(str(exc) for exc in failures)) from failures[0]
        for record in self._arms:
            record["ids"] -= record["ids"] if ids is None else ids
        self._arms = [record for record in self._arms if record["ids"]]
        # #3227: down is no longer armed, or `_finish`'s error exit takes it down again under another loop.
        gone = {e.get("id") for e in (self.armed_entries if entries is None else entries) if isinstance(e, dict)}
        self.armed_entries = [e for e in self.armed_entries if e.get("id") not in gone]

    def env_for(self, entry):
        scope_path = self.entry_scopes.ensure(entry) if self.mode == "headless" else self.scope_path
        return {runners_base.ENV_ENTRY_ID: entry["id"],
                runners_base.ENV_WRITE_ALLOWLIST: os.path.abspath(self.allowlist_path),
                runners_base.ENV_READ_SCOPE: os.path.abspath(scope_path)}


def _status(kind, message, **extra):
    st = {"status": kind, "phase": None, "checkpoint": None, "group": None,
          "dispatch_request": None, "request_sha256": None, "advanced": [],
          "message": message}
    st.update(extra)
    return st


def _end_retries_if_too_large(review_root, namespace, req, entry, result):
    """Make a `prompt-too-large` refusal FINAL as its entry lands (#3861); returns
    the messages that stop the run (none, or one).

    Only for the refusal OUR runner made before launch
    (`runners_base.is_oversized_refusal`: the typed field, and nothing launched).
    A host that prints the same words failed a launch, and is retried.

    Called BEFORE the entry's ledger row is written. The next dispatch would
    build the same prompt, so the cell is closed for good now
    (`persist.end_retries`, `budget.make_final`). Done after the batch closed, a
    process killed in between left the refusal in the ledger and the cell still
    open, and the resume dispatched it to be refused a second time. In this
    order a part has at most one such row. A kill between the two leaves the cell
    closed and no row: it is disclosed as an exhausted cell, and the reason is in
    the record and not in the ledger.

    An entry with no retry budget of its own cannot be made final, so the run
    stops and names it. A record that cannot be read or written stops it the
    same way, whatever the failure: the handler is broad on purpose, because
    anything it lets through abandons the batch's stream, and every entry
    still to be yielded would go unrecorded."""
    if not runners_base.is_oversized_refusal(result):
        return []
    eid = entry.get("id")
    try:
        stop = persist.end_retries(
            review_root, None if namespace is not None else req.get("checkpoint"),
            [entry], {eid: getattr(result, "error", None)})
    except Exception as exc:    # noqa: BLE001 -- the row below must still be written
        stop = "driver loop: entry %s is prompt-too-large and its retries could not " \
               "be ended: %s: %s" % (eid, type(exc).__name__, exc)
    return [stop] if stop else []


def loop(args, pause=None):
    """spec 4.3. Returns the final status dict; never exits (the CLI owns exit).

    `pause` (#3350): the drain-and-pause request -- built and installed here for a headless
    run unless the caller hands one in, and restored whatever happens."""
    pause = pause or loop_setup.PauseRequest()
    try:
        with contextlib.ExitStack() as held:      # #3779: the root, for the whole loop
            status = _loop(args, pause, held)
    finally:
        pause.restore()
    if pause.is_set() and status.get("status") == "complete":
        print("driver loop: a pause was requested, but the run completed first",
              file=sys.stderr, flush=True)
    return status


def _loop(args, pause, held):
    max_iterations = getattr(args, "max_iterations", None) or DEFAULT_MAX_ITERATIONS
    setup, error = loop_setup.resolve(args, held)
    if setup is None:              # keyed on the setup, not the text: an empty message still ends it
        return _status("error", error)
    (budget, namespace, resolved, review_root, host, mode, runner, session_root,
     prev_req) = setup
    guards = ledger = None
    if mode == "headless":
        pause.install()
    if mode == "session":
        # Guards constructed HERE, before `_first_run`, and unconditionally -- not only once this
        # invocation reaches a fresh checkpoint. Session mode is the only mode whose guards can
        # stay armed ACROSS invocations (a `dispatch` exit returns before ever disarming, by
        # design -- the host has not run anything yet), so an invocation whose OWN `_first_run`
        # lands directly on complete -- the run's last checkpoint having been finished externally,
        # with no `while` iteration of THIS call to disarm it -- would otherwise leave the
        # PREVIOUS invocation's grants armed forever: `_finish` can only disarm a `guards` it was
        # handed, and building one only after a checkpoint survives skips exactly this case.
        # `run_dir` is not needed here: `Guards` ignores it outside headless mode, and the
        # settings/allowlist/scope paths it resolves depend only on `session_root`, which does not
        # change across a run.
        guards = Guards(mode, session_root=session_root, assessed=(review_root,))
    # #1662: what a Ctrl-C has to take back. Bound BEFORE the try -- which (#2200) now opens
    # before `_first_run`, so the interrupt can land before the first batch ever opens one.
    batch = None
    pending = []
    handled: list[dict[str, Any]] = []
    req = {}
    try:
        # A finished entry's grants, taken down once nothing refuses this invocation and
        # while the request on disk still names it: the phases rewrite that request, and an
        # invocation stopped after that had nothing left to tell the next one whose grants
        # were still up.
        accepted = ({"accepted": lambda: loop_batch.disarm_finished(guards, prev_req)}
                    if mode == "session" and prev_req else {})
        status = _first_run(args, namespace, resolved, **accepted)
        # `--reset` is CONSUMED by that call. `driver.run` reads `args.reset` on every invocation
        # and the loop hands it the same `args` each iteration, so left set it cleared the run
        # folder and re-minted the manifest on every `_run` below: the run restarted at its first
        # checkpoint forever. Found twice, independently. By the Claude family PR's second real
        # `driver loop --reset`, which re-launched the same three scouts ten times (30 identical
        # ledger rows) before it was stopped; and by the kimi family PR, where the second call
        # deleted the run folder the runner had just prepared (the kimi run's kimi-home/config.toml
        # -- every child then failed "Model ... is not configured"; claude's host-settings.json is
        # the same file in the same path), re-minted a fresh tag each time, and left the ledger,
        # runner and guards writing to the first mint's folder while the manifest pointed at the
        # last. `driver loop --reset` could never have worked headless; single `driver run --reset`
        # calls never noticed because they invoke driver.run exactly once. From here on the loop
        # resumes the run it just started, which is what every later iteration is for.
        args.reset = False
        if status.get("status") != "checkpoint":
            return _finish(status, review_root, guards, ledger, namespace, mode, runner)
        if _after_first_run(review_root):
            status = _run(args, namespace, resolved)      # re-derive after the seam
        iterations = 0
        # The per-entry failure streaks, and (#1623) the verdict on whether a whole batch was
        # really the HOST going down. `runners.outage.FailureTally` documents and owns both.
        tally = outage.FailureTally(host)
        # M8: the pre-loop setup lives INSIDE the try, and so, since #2200, do `_first_run` and the
        # resume seam's `_run` above. They touch the filesystem (the run folder, host-settings.json,
        # the guard paths) or call `driver.run`/`run_setup_flow`, and a KeyboardInterrupt, or an
        # OSError (a read-only run folder, an unwritable settings path), must reach the `except`
        # clauses a mid-batch failure does. `loop` never raises (review round 1, item 3).
        #
        # Task 6 fix round 1, item 2: derived through persist.run_dir, which is
        # probes.common.headless_settings_path (namespace-aware), never a bare
        # `runio._pano(review_root, SETTINGS_FILE)` -- for namespace == "setup" that would follow
        # whatever run-manifest.json a PRIOR review run left on review_root and route setup's own
        # host-settings.json/dispatch-ledger.jsonl/usage.json into that run's runs/<tag>/ folder.
        run_dir = persist.run_dir(review_root, namespace)
        # C2/M4: the session runner prints the batch itself, so it needs the two facts only the
        # loop holds -- which request file these entries came from, and whether this is the setup
        # namespace (which every command it hints at must carry as `--setup`). Set
        # unconditionally.
        #
        # BEFORE prepare(), not after: a headless runner does read `namespace` there. The Codex
        # runner's enforced-only preflight has to stand down for `--setup`, whose single entry is
        # dispatched with no registered shell by design -- a fresh machine runs setup before it
        # registers anything.
        runner.dispatch_request = os.path.abspath(
            requests.request_path(review_root, namespace))
        runner.namespace = namespace
        runner.prepare(run_dir, review_root)
        # N2: the runner's scratch home travels to the probes IN PROCESS, on `args`,
        # because every later `driver.run` in this loop re-establishes posture and the
        # effective-surface probes need to find this run's children. Host-agnostic: a
        # runner with no scratch area leaves it None, and nothing reads a path out of
        # the reviewed tree to get it. AFTER prepare(), which is what mints it.
        args.run_home = getattr(runner, "run_home", None)
        for attr in ("max_turns", "entry_timeout"):
            if getattr(args, attr, None):
                setattr(runner, attr, getattr(args, attr))
        if guards is None:
            guards = Guards(mode, run_dir=run_dir, session_root=session_root,
                            assessed=(review_root,))
        ledger = ledger_mod.Ledger(run_dir)
        while status.get("status") == "checkpoint":
            iterations += 1
            # #1727, FIRST: everything below reads fields off a file in the
            # reviewed tree. `status` is what THIS iteration's `_run` returned,
            # so its `request_sha256` is the writing phase's, held in memory.
            req, refusal = requests.load_bound_request(
                review_root, namespace, expected_sha256=status.get("request_sha256"))
            if refusal:
                return _finish(_status("error", "driver loop: " + refusal), review_root,
                               guards, ledger, namespace, mode, runner)
            req = req or {}
            # What a session host is told the file must hash to, and which
            # shells this checkpoint dispatches (the runner narrows its own
            # per-entry allowlist to them). Per checkpoint: the request rolls.
            runner.request_sha256 = requests.recorded_request_hash(review_root, namespace)[0]
            runner.roles = loop_batch.checkpoint_roles(req.get("checkpoint"))
            entries = [e for e in req.get("entries") or [] if isinstance(e, dict)]
            pending = loop_batch._pending(entries)
            if namespace is None:
                # #3740: the phase emitted these as not done, and this loop takes them
                # for done, so it will never launch them. Their hand-outs are over:
                # left out, each would be emitted again unchanged and never charged,
                # and the retry budget, which is what ends such a disagreement
                # (#3698, #3709), would never be spent.
                wanted = {id(e) for e in pending}
                phase_budget.handouts_ended(review_root, [e for e in entries
                                                          if id(e) not in wanted])
            # #1720 + #1727: does what it SAYS match this run's own evidence
            # and plan? Before anything is armed or launched.
            refusal = loop_batch.request_refusal(review_root, host, namespace, req, pending)
            if refusal:
                return _finish(_status("error", refusal), review_root, guards, ledger,
                               namespace, mode, runner)
            refusal = loop_setup.batch_refusal(
                iterations, max_iterations, budget, ledger, pending, tally, MAX_ENTRY_FAILURES,
                run_dir)
            if refusal:
                return _finish(_status("error", refusal), review_root, guards, ledger,
                               namespace, mode, runner)
            if mode == "session":
                # Branched on the MODE, not on a None the headless path can no
                # longer return: the session runner prints the batch, launches
                # nothing, and the loop exits `dispatch` still armed (spec 4.3).
                # I4: only now, with a live checkpoint of this invocation's own, whose pending
                # set is the authority on what is still running. Whatever else the previous
                # request named goes BEFORE the arm, so none of it outlives an arm that is
                # refused or cut off; a pending entry keeps its guards until it is re-armed.
                loop_batch.disarm_previous(guards, prev_req, pending)
                guards.arm(pending)
                # #3740: what each entry's retry budget has left, and how often it has
                # been emitted again unchanged. In the printed batch and in the status.
                runner.dispatches = ({} if namespace == "setup" else persist.dispatch_budget(
                    review_root, req.get("checkpoint"), pending))
                runner.run_batch(pending, getattr(args, "concurrency", None), guards.env_for)
                return _dispatch_exit(review_root, req, pending, namespace, runner.request_sha256,
                                      runner.dispatches)
            if pause.is_set():          # #3350: between batches -- nothing armed, no record opened
                # The dispatch charged each pending cell's attempt; nothing launched, so give it back.
                persist.rollback_markers(review_root, req.get("checkpoint"), pending)
                return _finish(_status("paused", loop_setup.PAUSED_ON_REQUEST % (0, "ies", "were", len(pending))),
                               review_root, guards, ledger, namespace, mode, runner)
            # #1662: the list the rollback deletes (never a glob over the run folder), written BEFORE the
            # first submit; #3227: and before `arm`, as the batch's LOCK -- `Batch.before_launch` says why.
            ledger.mark_batch()       # #3349: what an interrupt keeps is what lands after THIS
            try:
                opened = batch_mod.Batch(
                    run_dir, iterations, req.get("checkpoint"), pending,
                    settlement_context=batch_settlement.context(
                        review_root, namespace, req, runner.request_sha256)).open()
            except FileExistsError:       # the race the check above cannot close
                return _finish(_status("error", loop_batch.BATCH_IN_USE % batch_mod.manifest_path(
                    run_dir, iterations)), review_root, guards, ledger, namespace, mode, runner)
            done, total, handled, landed = 0, len(pending), [], []
            too_large_stops: list[str] = []
            with opened.before_launch(teardown=lambda: guards.release(pending)):
                guards.arm(pending)
                tally.pause_before_launch(mode, pending)   # #2506, before any launch
                # #1732: the ONE shape proof, here not at posture time: the guards are armed NOW, so it is confined.
                loop_batch.prove_output_schema_shape(run_dir, host, runner, pending, guards.env_for,
                                                     review_root, namespace)
            guards.settled()
            batch = opened
            # #1721: the pool is FIFO, so an entry's index in `pending` is its
            # LAUNCH order -- which is what tells the tally a success that
            # proves the host is back from one that was merely in flight when
            # it went down. `width` is the same number iter_batch resolves.
            # #1576: the ONE ceiling, asked of the runner rather than
            # re-derived here -- this number and `iter_batch`'s pool
            # width have to be the same number, and they were two
            # copies of one expression.
            width = runner.batch_width(getattr(args, "concurrency", None))
            order = {e.get("id"): i for i, e in enumerate(pending)}
            # P07 (#1636): persisted, ledgered and counted into usage.json the moment EACH entry
            # finishes, so an interrupt keeps everything already yielded and `done`/`total` say
            # how much that was. `closing` because an exception here abandons the generator: it
            # drains the pool now, before `_finish` tears the guards and the runner's scratch area
            # down, rather than at GC's convenience.
            # #1760: TWO stop rules. `outage` asks whether the HOST went down; `over_budget`
            # asks whether the operator's cap has been reached, and is built per batch so its
            # flag cannot outlive the batch that set it.
            over_budget = loop_setup.BudgetStop(ledger, budget)
            with contextlib.closing(runner.iter_batch(
                    pending, getattr(args, "concurrency", None), guards.env_for,
                    stop=lambda: tally.outage(width) or over_budget(),
                    hold=pause.event)) as stream, loop_progress.batch(len(pending)) as watch:
                for entry, result, timing in stream:
                    eid = entry.get("id")
                    try:
                        # #3861: BEFORE the row. See `_end_retries_if_too_large`.
                        too_large_stops += _end_retries_if_too_large(
                            review_root, namespace, req, entry, result)
                        refusal = loop_batch.record_entry(
                            entry, result, timing, run_dir, batch, ledger, req,
                            mode, runner)
                        substitution = getattr(result, "model_substitution", None)
                        if namespace is None and isinstance(substitution, dict) and substitution:
                            # #3582: the fallback goes on the run's own record too.
                            run_manifest.record_model_substitution(review_root, None, eid,
                                                                   substitution)
                        alias = getattr(result, "provider_alias", None)
                        if namespace is None and isinstance(alias, dict) and alias:
                            # #3895: so is a launch under a retired model name.
                            run_manifest.record_provider_alias(review_root, None, eid, alias)
                    finally:
                        if namespace is None:
                            # #3740: it was LAUNCHED, so this hand-out is over and the
                            # entry's next dispatch is charged whatever it left. Also
                            # when the recording itself fails: its row may already be in
                            # the ledger, where a recovery keeps the charge, and with
                            # the mark left it was launched again uncharged every time.
                            phase_budget.handouts_ended(review_root, [entry])
                    handled.append(eid)
                    landed.append((entry, result))
                    tally.record(eid, result, refusal, seq=order.get(eid))
                    done += 1
                    # Best-effort, exactly as `_finish`'s own call is (F1): derived
                    # from a ledger already on disk, and `_finish` rewrites it. Fatal
                    # here, it discarded every entry still in flight -- drained, paid
                    # for, never persisted -- the very loss P07 exists to stop.
                    try:
                        loop_batch.write_usage(review_root, ledger, namespace)
                    except Exception as exc:   # noqa: BLE001 -- progress, not evidence
                        print("driver loop: usage.json not updated: %s: %s"
                              % (type(exc).__name__, exc), file=sys.stderr, flush=True)
                    # "progress visible without inspecting processes": one
                    # line, stderr; stdout's status contract is untouched.
                    print("driver loop: %s done (%s ms, %d/%d)"
                          % (eid, timing.get("duration_ms"), done, total),
                          file=sys.stderr, flush=True)
                    watch.settled(bool(getattr(result, "ok", False)) and refusal is None)  # #2108
            # #1721: what the short-circuit stopped. Never-launched entries wrote nothing and are
            # charged nothing, so `batch.close()` and `disarm` below are unchanged -- there is
            # nothing of theirs to take back.
            unlaunched = [e for e in pending if e.get("id") not in handled]
            if unlaunched:
                # What the STOP saw, not what is left over: a success drained afterwards may have
                # closed the run, and the settle verdict below is the only thing entitled to call
                # this an outage.
                #
                # #1760: which RULE fired, too: a stop for a cap the operator set themselves,
                # reported as "N host-class failure(s)", would render that N as zero. Exclusive by
                # construction: the `stop` above is `outage or over_budget`, so its short-circuit
                # means the rule that answered True is the only one that recorded anything.
                if pause.is_set():
                    rule = "a pause request"
                elif over_budget.stopped:
                    rule = over_budget.stopped
                else:
                    rule = "%d host-class failure(s)" % (tally.stopped_at or 0)
                print("driver loop: stopped launching after %s; %d of %d entries "
                      "not launched" % (rule, len(unlaunched), len(pending)),
                      file=sys.stderr, flush=True)
            guards.disarm(pending)    # armed per batch, dropped per batch -- #3227: BEFORE the lock goes
            for note in batch.close():        # a clean batch leaves no manifest
                print("driver loop: batch manifest not removed: %s" % note,
                      file=sys.stderr, flush=True)
            batch = None
            rejected_retention.prune(run_dir, req.get("run_id"))   # #1664: only once no batch is open
            # #1623: the batch is charged HERE, not as each entry landed, because a
            # host-wide outage (auth, quota, rate limit) is not the entries' failure --
            # and three iterations of one used to spend every pending cell's attempt
            # budget and end the run `complete` with an empty review axis. The queue is
            # already drained and the grants are down, and the failed launches wrote
            # nothing, so no ARTIFACT is rolled back; the per-dispatch attempt marker is
            # given back exactly as the interrupt gives it back, or three paused runs
            # exhaust the same budget the automatic iterations used to.
            paused = tally.settle(len(unlaunched))
            # NOT every pending entry (#1721): an entry-class failure during an outage is still the
            # entry's own and keeps its charge, and a cell that landed is done. What is given back
            # is what the host took down, plus what the short-circuit never launched -- and it is
            # given back whether or not the batch PAUSED, because the two are different predicates:
            # a success from a later launch closes the trailing run, so a batch that stopped
            # launching can still settle to None, and those cancelled cells would otherwise keep an
            # attempt charged at dispatch for a launch that never happened.
            give_back = unlaunched + [e for e in pending if e.get("id") in tally.uncharged]
            if give_back:
                persist.rollback_markers(review_root, req.get("checkpoint"), give_back)
            # #3861: an entry with no retry budget that was refused as `prompt-too-large`
            # stops the run (a budgeted one was made final as it landed).
            if too_large_stops:
                return _finish(_status("error", too_large_stops[0]), review_root, guards,
                               ledger, namespace, mode, runner)
            if paused:
                return _finish(_status("paused", paused), review_root, guards, ledger,
                               namespace, mode, runner)
            if pause.is_set():
                return _finish(_status("paused", loop_setup.PAUSED_ON_REQUEST % (
                    done, "y" if done == 1 else "ies", "was" if done == 1 else "were",
                    len(unlaunched))), review_root, guards, ledger, namespace, mode, runner)
            if (denied := denials.every_own_write_denied(landed)):      # #3220
                return _finish(_status("error", denied), review_root, guards, ledger,
                               namespace, mode, runner)
            status = _run(args, namespace, resolved)
    except KeyboardInterrupt:
        status = _status("error", loop_batch.rolled_back(
            review_root, batch, pending, req, ledger, mode, runner, guards))
    except first_contact.FirstContactHalt as exc:    # #3532: `Guards.arm`'s mark, its fixed reason
        status = _status("error", str(exc))
    except Exception as exc:                # noqa: BLE001 -- `loop` never raises (review round 1, item 3)
        status = _status("error", "driver loop: %s: %s" % (type(exc).__name__, exc))
    try:
        return _finish(status, review_root, guards, ledger, namespace, mode, runner)
    except Exception as exc:                # noqa: BLE001 -- #3741: nor from its own teardown
        return _status("error", "%s; teardown failed: %s: %s" % (
            status.get("message"), type(exc).__name__, exc))


def _run(args, namespace, resolved=None, accepted=None):
    """`accepted`, when given, is called once every check that can refuse this invocation
    has passed, and before any phase can write a dispatch request."""
    if namespace == "setup":
        import scripts.phases.setup as setup
        # #1616 item 3: the posture step `driver.run` does on every invocation, handed in
        # because `phases/*` may not import an entry script (tests/test_layout.py rule 3).
        def posture(*a, **k):            # the last check before setup's phases
            refused = driver._establish_host_posture(*a, **k)
            if not refused and accepted is not None:
                accepted()
            return refused
        return setup.run_setup_flow(args, posture=posture)
    if accepted is None:
        return driver.run(args, resolved=resolved)
    return driver.run(args, resolved=resolved, accepted=accepted)


def _first_run(args, namespace, resolved=None, accepted=None):
    if accepted is None:
        return _run(args, namespace, resolved)
    return _run(args, namespace, resolved, accepted)


REEMITTED = "%s re-emitted %d time%s, unchanged since handed out"


def _dispatch_exit(review_root, req, pending, namespace, request_sha256=None, dispatches=None):
    """Session mode: the runner printed the batch; exit with a dispatch status and leave
    the guards armed (spec 4.3).

    C2: `dispatch_request` comes from `requests.request_path` -- the one accessor that
    knows a review's request is per-run (`runs/<tag>/dispatch-request.json`) while setup
    keeps its own top-level file (#1507). It used to be read off the request DOCUMENT,
    which carries no such key (schema_version, run_id, checkpoint, group, entries), so
    the field was None on every dispatch and the host had no path to cross-reference the
    printed entries against.

    M4: the hints carry `--setup` in the setup namespace. Without it both `driver
    persist <id>` and the follow-up `driver loop` resolve the REVIEW namespace, where
    the entry does not exist.
    """
    setup = " --setup" if namespace == "setup" else ""
    dispatches = dispatches or {}
    # #3740: an entry emitted again with nothing on disk is not charged, so a session
    # agent that never writes is not bounded by the retry budget. It is said here.
    again = "".join("; " + REEMITTED % (entry_id, row["reemitted"],
                                        "" if row["reemitted"] == 1 else "s")
                    for entry_id, row in sorted(dispatches.items()) if row["reemitted"])
    return _status("dispatch", "session mode: run the printed entries, persist each "
                   "return-persist reply with `driver persist <id>%s`, then re-run "
                   "`driver loop%s --mode session`%s" % (setup, setup, again),
                   dispatch_request=os.path.abspath(
                       requests.request_path(review_root, namespace)),
                   request_sha256=request_sha256,
                   pending=[e.get("id") for e in pending],
                   dispatches=dispatches,
                   checkpoint=req.get("checkpoint"))


def _finish(status, review_root, guards, ledger, namespace, mode="headless", runner=None):
    """The terminal teardown, executed for every non-checkpoint status. Disarm first, then attempt
    a final write_usage on BOTH `complete` and `error` (review round 2): the `except Exception`
    catch-all (round 1, item 3) can land here after a batch already recorded a ledger line but
    before that iteration's own in-loop write_usage ran, and a `complete`-only write would leave
    usage.json stale against the ledger. Wrapped so a failure here can never mask the real status
    -- it is appended to the message instead. `review_root` is `loop`'s own (#1616 item 6)."""
    # C1 (kimi family PR review): the runner's own terminal hook, on EVERY terminal status, before the
    # guards are touched -- a host whose runner holds a scratch area outside the tree (kimi's per-run
    # KIMI_CODE_HOME, which carries the operator's credential surface and the children's verbatim wire
    # files) has nowhere else to release it, and `loop` has exactly one terminal path. Wrapped: a
    # teardown failure must not mask the run's real status, exactly as the final write_usage below is
    # wrapped.
    if runner is not None:
        try:
            runner.teardown(status.get("status"))
        except (Exception, KeyboardInterrupt) as exc:      # noqa: BLE001 -- never mask the status
            print("driver loop: %s teardown failed: %s: %s"
                  % (getattr(runner, "host", "?"), type(exc).__name__, exc),
                  file=sys.stderr, flush=True)
            if isinstance(exc, KeyboardInterrupt):     # a THIRD Ctrl-C: `loop` still never raises
                status["message"] = "%s; teardown interrupted: KeyboardInterrupt" % status.get("message")
    if guards is not None:
        try:
            if status.get("status") == "complete":
                guards.disarm()                          # total (spec 5.1)
                status.pop("teardown", None)             # #3367: just done, so not the host's to do
            elif status.get("status") in ("error", "paused") and guards.armed_entries:
                # I4: exactly what THIS invocation armed, and nothing else. In session mode
                # the grants outlive an invocation, so a total teardown here would revoke a
                # fan-out the PREVIOUS invocation started and that is still running. An
                # invocation that armed nothing (an errored re-entry) disarms nothing.
                guards.disarm(guards.armed_entries)
        except (Exception, KeyboardInterrupt) as exc:      # noqa: BLE001 -- never mask the status
            # #3741: a disarm writes the settings and the allowlist, so a full disk or a
            # read-only folder fails it. This is the loop's one terminal path: raised from
            # here it was a traceback and no status document. Said in the status instead,
            # like the two wrapped steps around it. The grants are still up: a `complete`
            # keeps its directive, and a session host is handed one, because those grants
            # are in ITS settings. (A headless run's are files in its own run folder.)
            status["message"] = "%s; guards not disarmed: %s: %s" % (
                status.get("message"), type(exc).__name__, exc)
            if mode == "session":
                status["teardown"] = engine.TEARDOWN_DIRECTIVE
    # M9: the ledger-derived usage.json belongs to headless runs only. In session mode
    # the loop launches nothing, so the ledger is empty and this document is all zeros
    # -- while the run's REAL figures come from the host's own transcripts via
    # collect_usage, which synthesize wires in and which deliberately never overwrites
    # an existing usage.json. Writing here would replace the real counts with zeros.
    if mode == "headless" and ledger is not None:
        try:
            loop_batch.write_usage(review_root, ledger, namespace)
        except Exception as exc:      # noqa: BLE001 -- must not mask the original status
            status["message"] = "%s; usage.json not written: %s: %s" % (
                status.get("message"), type(exc).__name__, exc)
    if namespace == "setup" and status.get("status") == "complete":
        # spec 4.6, R-P6-10: `driver loop --setup` names its own artifacts and the promotion
        # command, superseding whatever message run_setup_flow's own `complete` branch composed
        # (that wording is for `driver setup` run directly, not for `driver loop --setup`'s
        # on-rails contract). Fix round 1, item 1: ONLY when a draft actually exists -- the
        # vocab-absent fallback (phases/setup.py's _scan_fallback) seeds the root config directly
        # and writes NEITHER setup-report.md NOR a draft, so unconditionally naming them here
        # would send the operator to files that were never written and a promotion `mv` that would
        # fail. run_setup_flow's own `complete` branch already composed the right message for that
        # path (readiness gaps and limitations included) -- leave `status["message"]` exactly as
        # it is when there is no draft to promote.
        draft = repo_config.draft_path(review_root)
        if os.path.isfile(draft):
            status = dict(status, message=(
                "setup complete: read %s, review %s, then promote it: mv %s %s (setup never "
                "overwrites a committed %s)" % (
                    runio._pano(review_root, "setup-report.md"), draft, draft,
                    os.path.join(review_root, repo_config.CONFIG_NAMES[0]),
                    repo_config.CONFIG_NAMES[0]))
                # #1603: superseding the wording must not supersede the
                # DISCLOSURE. Readiness runs on this path now (phases/setup.py's
                # ingest_execute), and this message is the only one a
                # `driver loop --setup` operator reads -- so 5.1's surface 4
                # rides along, off the report this line already names. Same
                # helper, same clause, same artifact as `driver setup`'s own
                # completion line; an artifact with no readiness rows adds
                # nothing.
                + setup_readiness.bound_readiness_tail(review_root))       # #3280 S3
    return status


def _inside_artifact_dir(review_root, path):
    """Whether `path` resolves strictly inside `review_root`'s own `.panopticon/` (#3464).
    Measured exactly as `write_reply` will write it -- a relative path against the process
    cwd, not joined to the root -- so the check and the write cannot disagree."""
    if not isinstance(path, str) or not path:
        return False
    root = os.path.realpath(plan_contract.artifact_root(review_root))
    return os.path.realpath(path).startswith(root + os.sep)


def persist_cli(args):
    """`driver persist ENTRY_ID [--file PATH] [--setup] [target]` -> exit code."""
    review_root = runio.resolve_review_root(args.target)
    # #3452: a separate process, so it makes first contact itself -- read-only, before the
    # manifest and request are read. A symlinked or non-directory `.panopticon/` halts, and
    # so does an unstamped one (H2): persist is only meaningful on a tree `driver run`
    # stamped, and an unstamped manifest vouches for its own request and `out_file`.
    try:
        first_contact.assess_artifacts(review_root, read_only=True)
    except first_contact.FirstContactHalt as exc:
        print("driver persist: %s" % exc, file=sys.stderr)
        return 2
    with runio.paths_scope(review_root):
        if not args.setup:          # #3779: one read of the run manifest for every path below
            runio.capture_paths(review_root, run_manifest.load_manifest(review_root))
        try:
            return _persist(args, review_root)
        except runio.DriverError as exc:
            # #3881: a hard failure of the run's own reads, named in one line like
            # every other way this command stops. The check of a backup reply reads the
            # OCRDb catalog (#3875: the backup round's scope is scored against it), and
            # a catalog that could not be read ended here in a traceback. Exit 2, the
            # halt: the reply was not judged, so it is neither written nor kept as a
            # refused one, and nothing is charged for it.
            print("driver persist: %s" % exc, file=sys.stderr)
            return 2


def _persist(args, review_root):
    """`persist_cli`, from first contact on."""
    entry, refusal, run_id = persist.find_entry(review_root, args.entry_id,
                                                namespace="setup" if args.setup else None)
    if refusal:
        # #1727: not the request this run wrote -- and it names the out_file.
        print("driver persist: %s" % refusal, file=sys.stderr)
        return 1
    if entry is None:
        print("driver persist: no entry %r in the current dispatch request"
              % args.entry_id, file=sys.stderr)
        return 1
    # #3464: the reply goes where the request names, and the run stamp does not sign the hash
    # that binds that request -- so the destination must resolve inside THIS tree's own
    # `.panopticon/`, measured from the root resolved above and never from the path (a foreign
    # tree's segment, a `..`, a relative path the cwd would resolve elsewhere). Before
    # `write_reply`, whose `is_done` would already stat it.
    if not _inside_artifact_dir(review_root, entry.get("out_file")):
        print("driver persist: entry %r names an out_file outside %s: %r"
              % (args.entry_id, plan_contract.ARTIFACT_DIR,
                 str(entry.get("out_file"))[:200]), file=sys.stderr)
        return 1
    if args.file:
        with open(args.file, encoding="utf-8") as fh:
            text = fh.read()
    else:
        text = sys.stdin.read()
    ok, reason = persist.write_reply(entry, text)
    if not ok:
        # D10 ruling 1, session half: the operator is holding the only copy of this reply,
        # so the mode a human drives keeps it exactly as the loop does -- same folder, shape
        # and attempt numbering -- and (F10) says where, since the refusal line is all they see.
        folder = persist.run_dir(review_root, "setup" if args.setup else None)
        kept = rejected_replies.retain_rejected(folder, entry, text, reason, kind=rejected_replies.REFUSAL, run_id=run_id)
        if kept:                                  # #1664: the loop's rule and manifest guard
            rejected_retention.prune(folder, run_id)
        print("driver persist: %s%s" % (reason, " (reply kept at %s)" % kept if kept else ""), file=sys.stderr)
        return 1
    print(os.path.abspath(entry["out_file"]))
    return 0


def main_verb(args):
    if args.verb == "persist":
        return persist_cli(args)
    return engine.emit_status(loop(args))

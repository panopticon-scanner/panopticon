"""The driver loop's per-batch bookkeeping: what happens to ONE entry that
came back, and the two reads/writes that bound a batch.

Split out of `orchestrate.py` (a pure move) so the entry script keeps room
under its 700-line instruction. It holds no control flow: `loop` still owns
the iteration, the guards, the tally and the interrupt, and the state a
Ctrl-C rolls back (`batch`, `handled`, `done`/`total`) stays in `loop`'s own
frame and is handed to `rolled_back` from there.

A flat module rather than `runners/loop_batch.py`: `runners/*` may not import
`scripts.phases.*` (tests/test_layout.py rule 3) and every function here
does. Same shape, and the same reason, as `money.py` and `ledger.py`.
"""
import json
import os
import re
import stat
import sys

from scripts import redact
import scripts.batch_settlement as batch_settlement
import scripts.dispatch as dispatch
import scripts.hosts as hosts
import scripts.ledger as ledger_mod
from scripts.phases import persist, rejected_replies
import scripts.phases.requests as requests
import scripts.phases.runio as runio
import scripts.phases.setup as setup
import scripts.probes.shape as shape_probe
import scripts.run_manifest as run_manifest
import scripts.runners.batch as batch_mod
import scripts.runners.base as runner_base
import scripts.runners.outage as outage
import scripts.runners.schema as runners_schema

SETUP_NAMESPACE = runner_base.SETUP_NAMESPACE

# #1662: the two sentences a Ctrl-C ends a run with. Constants because
# docs/guide/driver-run-loop.md quotes the first one and the guide test reads it here.
# #3349: "SETTLED", not handled: what the interrupt keeps is every entry whose real
# ledger row this process appended -- a failed launch included, which keeps its row
# and its charge and is retried as it would be after a clean batch.
INTERRUPTED = ("interrupted: %d of %d entries had settled and were kept; %d unfinished "
               "entries were rolled back to the checkpoint; re-run `driver loop` (without "
               "`--reset`) to resume them; use `--reset` to discard the whole run")
INTERRUPTED_IDLE = ("interrupted: no batch was in flight, so nothing was rolled back; "
                    "re-run to resume, or use `--reset` to discard the whole run")

# #1698: the three records a resume must NOT treat as a crash, one sentence
# each. Refusals rather than a silent skip, because the run folder is shared
# state: a loop that resumed past a live record would re-dispatch entries
# another loop is running, and one that resumed past a record it cannot read
# the owner of would delete files it cannot prove belong to a dead batch.
#
# Neither remedy is named in the live one, deliberately: telling an operator
# to reset -- or to discard a record in -- a run folder another `driver loop`
# is working in is the very accident this refusal exists to prevent.
#
# #1912: the other two name `--discard-batch <n>` FIRST and `--reset` second.
# Both verdicts are reached without evidence that anything crashed, and the
# hostname half of "this machine" moves on macOS (see `batch.owner_state`), so
# the operator who knows the owner is gone was being charged the whole run of
# paid cells for a record the loop could not read. The narrow remedy costs one
# record; the order they are offered in is the whole point.
#
# No "driver loop: " lead: these are RAISED, and the one catch in
# `orchestrate.loop` prefixes every refusal out of this function.
BATCH_OWNER_LIVE = (
    "batch record %s belongs to a `driver loop` that is still running here (pid %r); "
    "refusing to resume this run folder -- two loops would delete each other's "
    "in-flight artifacts. Wait for it to finish, or stop it and re-run.")
BATCH_OWNER_ELSEWHERE = (
    "batch record %s was written by pid %r on host %r, not this machine or pid namespace, "
    "so this loop cannot tell whether that process is still running. After confirming no other "
    "loop is running on this folder, re-run with `--discard-batch %s` to throw away "
    "THAT batch and keep the rest of the run, or with `--reset` to throw the whole "
    "run away.")
BATCH_OWNER_UNSTAMPED = (
    "batch record %s carries no owner stamp, so a crashed batch cannot be told from "
    "one still in flight. After confirming no other `driver loop` is working on this "
    "run folder, re-run with `--discard-batch %s` to throw away THAT batch and keep "
    "the rest of the run, or with `--reset` to throw the whole run away.")

# #3741: a 0-byte record. A loop stopped between reserving the name and writing the
# record left one (`Batch.open` creates the record whole now, so only a run folder
# from before that, or a damaged one, holds any). It was refused as "invalid manifest",
# with `--reset` the only remedy offered and `--discard-batch` refused as well, though
# nothing had been launched. It carries no owner stamp at all, so it is offered the
# remedy an unstamped record is, and is not discarded on this loop's own judgement:
# an empty record is also what a loop on a filesystem with no hard links has on disk
# for the instant between its two steps.
BATCH_EMPTY = (
    "batch record %s is empty: a `driver loop` was stopped after reserving that name and "
    "before writing the record, so it had launched nothing. An empty record carries no "
    "owner stamp. After confirming no other `driver loop` is working on this run folder, "
    "re-run with `--discard-batch %s` to remove THAT record and keep the rest of the run, "
    "or with `--reset` to throw the whole run away.")
DISCARD_EMPTY = (
    "driver loop: discarded batch %d on --discard-batch: the record was empty (a loop "
    "stopped before writing it, and had launched nothing), and you accepted that no "
    "other loop is writing it. Recorded in %s.")

# #1912: `--discard-batch <n>` for a record that is not there. Loud, and it
# names the folder it looked in: the number comes off a file name the operator
# read somewhere, and the run folder is per-run (`runs/<tag>/`), so the usual
# mistake is a number from the PREVIOUS run's folder.
#
# No "driver loop: " lead on these two either, for the reason given above: they
# are RAISED out of `recover_stale` and the one catch in `orchestrate.loop`
# prefixes them. They shipped with one and it rendered twice (review round 1,
# finding 2), which is what the prefix-count assertion in the tests now pins.
DISCARD_ABSENT = (
    "--discard-batch %d names no batch record in this run: %s does not "
    "exist. The number is the one in the record's own file name, and the folder is "
    "this run's -- `ls %s` names the records that are actually there.")
DISCARD_NO_RUN = (
    "--discard-batch %d has nothing to act on: this tree has no run "
    "manifest of its own (%s), so there is no run folder holding batch records.")
# Printed immediately BEFORE the ordinary rollback line, which says what the
# rollback removed and what is being retried -- so this one says only what is
# not already there: whose loss was accepted, and where that is written down.
DISCARD_ACCEPTED = (
    "driver loop: discarded batch %d on --discard-batch: its owner (%s, "
    "verdict %s) could not be checked for liveness and you accepted the loss. "
    "Recorded in %s.")


# #1698: the record this batch may not overwrite. `Batch.open` reserves the
# name with O_EXCL so a crash record can never be silently replaced by the
# next batch that happens to carry the same iteration number -- and what that
# refusal raises has to reach the operator as a sentence. It reached them as
# `FileExistsError: [Errno 17] File exists`, uncaught, with the write guard
# already armed.
BATCH_IN_USE = (
    "driver loop: refusing to open batch record %s: it already exists. A record on "
    "disk is a batch this run has not accounted for -- re-run WITHOUT `--reset` to "
    "recover it, or with `--reset` to discard the run folder and start over.")


def batch_in_use(run_dir, number):
    """The refusal for a batch number whose record is already on disk, or None.

    Asked BEFORE the guards are armed. O_EXCL is the backstop and it fires
    too late to be the answer: by then this batch's grants are installed and
    the run has to be torn back down to take them off.
    """
    path = batch_mod.manifest_path(run_dir, number)
    return BATCH_IN_USE % path if os.path.lexists(path) else None


def refuse_foreign_owner(name, doc, number):
    """The refusal for a record this process may not recover, or None (#1698).

    Asked before every other check on the document, because a record whose
    owner is alive is not a DEFECTIVE crash record -- it is a correct
    in-flight one, and "another loop is running here" is a different sentence
    from "this manifest does not match the request". `%r` on both values: they
    come off a file in the reviewed tree and reach the operator's stderr, so
    repr renders a control character or an embedded newline as its escape
    sequence (the reason `misroute_refusal` does the same).

    `number` is the iteration number the `--discard-batch` remedy tells the
    operator to type, and it is the CALLER's -- read out of the record's file
    name, which is the only spelling recovery acts on. It is a parameter rather
    than something derived here (review round 1, finding 11) so that no reader
    is tempted to fall back to the document's own `batch` field: that value is
    the target's to choose, and a remedy built out of it would print either a
    target-authored string or, when the key is absent, `--discard-batch None`.
    """
    state = batch_mod.owner_state(doc)
    if state == batch_mod.OWNER_LIVE:
        return BATCH_OWNER_LIVE % (name, doc.get("pid"))
    if state == batch_mod.OWNER_FOREIGN:
        return BATCH_OWNER_ELSEWHERE % (name, doc.get("pid"), doc.get("host"),
                                        int(number))
    if state != batch_mod.OWNER_DEAD:
        return BATCH_OWNER_UNSTAMPED % (name, int(number))
    return None


def _empty_record(path):
    """A 0-byte regular file at a record's name: what a loop stopped between reserving
    the name and writing the record left (#3741). Not a link, and not a file with bytes
    that do not read: neither is something a crash here can leave."""
    try:
        found = os.lstat(path)
    except OSError:
        return False
    return stat.S_ISREG(found.st_mode) and found.st_size == 0


def _owner_stamp(doc):
    """The owner fields as FOUND, plus what this loop made of them (#1912).

    Written into the acceptance record so the discarded batch can still be
    accounted for: every field is a value read off the record, and `state` is
    this loop's own verdict on it.
    """
    return {"pid": doc.get("pid"), "host": doc.get("host"),
            "machine": doc.get("machine"), "state": batch_mod.owner_state(doc)}


def recover_stale(review_root, request, host, mode, namespace=None, discard=None):
    """Validate every crash record before deleting anything, then retry the phase.

    The bound outgoing request, not the manifest, supplies the authority: entries,
    output paths and checkpoint must agree. `loop`'s first contact vetted both (#3271).

    Two records reach here and they owe different things (#1698). An
    UNFLAGGED one is a crash nobody has accounted for: #3351 keeps entries only
    when a machine-keyed receipt proves the exact row and schema-valid bytes.
    Every unproved entry is rolled back and refunded; a proved host failure is
    kept and refunded. A record already carrying
    `recovering` was flagged by whoever wrote those rows -- `rolled_back` on
    the interrupt path, or a previous recovery here -- and all this one owes
    it is finishing the file removals. Ledgering it again is a second
    ROLLED_BACK row per entry and a second decrement of one attempt counter,
    which is exactly what the flag is for.

    `discard` is the `--discard-batch <n>` acceptance (#1912): the operator has confirmed that
    record `n`'s owner is gone, so a `foreign` or `unstamped` verdict on THAT record alone stops
    being a refusal and becomes the ordinary dead-owner rollback. Only those two verdicts -- a
    `live` owner is demonstrably a loop running here and still refuses, and a `dead` one needs no
    acceptance because it already recovers. Every other check stands untouched: what is accepted is
    the LIVENESS question, never the record's own account of what it wrote, so the artifacts are
    still re-derived from the bound request before a single file is deleted. Nothing is written or
    deleted for it in this validation pass; the acceptance is recorded in the act loop below, next
    to the rollback it authorises.
    """
    manifest = (setup.load_setup_manifest(review_root) if namespace == "setup"
                else run_manifest.load_manifest(review_root))
    mpath = run_manifest.manifest_path(review_root, namespace)
    if manifest is None:
        # No run of this tree's own to discard from: the flag would otherwise
        # pass silently through the one branch that reads no records at all.
        if discard is not None:
            raise ValueError(DISCARD_NO_RUN % (discard, mpath))
        return
    folder = persist.run_dir(review_root, namespace)
    runio._confine_artifact_path(folder)
    root = os.path.realpath(folder)
    if discard is not None and not os.path.lexists(batch_mod.manifest_path(root, discard)):
        raise ValueError(DISCARD_ABSENT % (discard,
                                           batch_mod.manifest_path(root, discard), root))
    if not os.path.isdir(root):
        return
    batches, claimed, empties = [], set(), []
    receipt_context = batch_settlement.recovery_context(review_root, namespace, request)
    declared = {e["id"]: e for e in request.get("entries", [])
                if isinstance(e, dict) and isinstance(e.get("id"), str)}
    for name in sorted(os.listdir(root)):
        match = batch_mod.MANIFEST_RE.fullmatch(name)
        if not match:
            continue
        path = os.path.join(root, name)
        if _empty_record(path):
            # #3741: nothing to validate and nothing to roll back. Refused by name
            # unless it is the one the operator accepted; removed in the act loop
            # below, once every other record has been judged.
            if discard != int(match[1]):
                raise ValueError(BATCH_EMPTY % (name, int(match[1])))
            empties.append((int(match[1]), path))
            continue
        doc = None if os.path.islink(path) else runio._load_json(path)
        refusal = "cannot recover stale batch %s; use --reset: " % name
        if not isinstance(doc, dict) or doc.get("schema_version") != 1:
            raise ValueError(refusal + "invalid manifest or unbound checkpoint")
        # #1698: is this a crash AT ALL? First, and on its own wording.
        owned = refuse_foreign_owner(name, doc, int(match[1]))
        # #1912: ...unless this is the one record the operator accepted the
        # loss of, and the verdict is one an operator is entitled to overrule.
        accepted = (owned and discard == int(match[1])
                    and batch_mod.owner_state(doc) in (batch_mod.OWNER_FOREIGN,
                                                       batch_mod.OWNER_UNSTAMPED))
        if owned and not accepted:
            raise ValueError(owned)
        if (doc.get("batch") != int(match[1])
                or doc.get("checkpoint") != request.get("checkpoint")
                or not isinstance(doc.get("entries"), list)
                or (not doc["entries"] and not doc.get("recovering"))):
            raise ValueError(refusal + "invalid manifest or unbound checkpoint")
        pending, seen = [], set()
        for row in doc["entries"]:
            if not isinstance(row, dict) or not isinstance(row.get("id"), str):
                raise ValueError(refusal + "invalid entry")
            eid = row["id"]
            entry = declared.get(eid)
            paths = row.get("artifacts")
            if (entry is None or not isinstance(entry.get("out_file"), str)
                    or persist.role_of(entry) is None or eid in seen
                    or not isinstance(paths, list) or not paths
                    or paths[0] != os.path.abspath(entry.get("out_file") or "")):
                raise ValueError(refusal + "entry differs from the bound dispatch request")
            seen.add(eid)
            if eid in claimed:
                raise ValueError(refusal + "several stale batches claim the same entry")
            claimed.add(eid)
            safe_id = requests.entry_file_component(eid)
            for i, artifact in enumerate(paths):
                if (not isinstance(artifact, str) or not os.path.isabs(artifact)
                        or os.path.commonpath((root, os.path.realpath(os.path.dirname(artifact)))) != root):
                    raise ValueError(refusal + "artifact escapes the run folder")
                if i and (os.path.realpath(os.path.dirname(artifact)) != os.path.join(root, persist.REJECTED_DIR)
                          or not re.fullmatch(re.escape(safe_id) + r"-[0-9]+\.json",
                                              os.path.basename(artifact))
                          or (os.path.lexists(artifact) and
                              (rejected_replies._read_rejection(artifact) or {}).get("entry_id") != eid)):
                    raise ValueError(refusal + "unexpected retained-reply artifact")
            pending.append(entry)
        batch = batch_mod.Batch(root, doc["batch"], doc["checkpoint"], pending)
        batch.opened_at = doc.get("opened_at")
        batch.nonce = doc.get("nonce")
        batch.entries = doc["entries"]
        # #1698: a record that is ALREADY flagged was ledgered by whoever
        # flagged it. All this recovery owes it is the file removals.
        batches.append((batch, pending, bool(doc.get("recovering")),
                        _owner_stamp(doc) if accepted else None))
    for number, path in empties:
        # The acceptance first, as for any discarded record (#1912).
        batch_mod.record_discard(root, number, _owner_stamp({}))
        run_manifest.record_discarded_batch(review_root, manifest, number, namespace=namespace)
        os.remove(path)
        print(DISCARD_EMPTY % (number, batch_mod.discarded_path(root)),
              file=sys.stderr, flush=True)
    ledger = ledger_mod.Ledger(root)
    for batch, pending, ledgered, stamp in batches:
        # #1912: the operator's acceptance goes down FIRST, and only in this
        # loop -- the validation pass above may still refuse on a LATER record,
        # and an acceptance written for a rollback that then never happened
        # would be a record of a loss the run did not take.
        if stamp is not None:
            batch_mod.record_discard(root, batch.number, stamp)
            run_manifest.record_discarded_batch(review_root, manifest, batch.number,
                                                namespace=namespace)
        unfinished, settled, reason_counts, proved_rows = batch_settlement.partition_recovery(
            batch, pending, receipt_context, ledger, request.get("run_id"), ledgered)
        # BEFORE the removals: `rollback_rows` needs to know which entries had
        # actually landed, and three lines down there is nothing left to ask.
        completed = batch_settlement.completed_entry_ids(batch, proved_rows)
        removed, problems = batch.roll_back(close=False)
        if problems:
            raise OSError("stale batch rollback incomplete: " + "; ".join(problems))
        if not ledgered:
            batch_settlement.account_rollback(
                review_root, batch, pending, unfinished, settled, completed, ledger, mode, host)
        problems = batch.close()
        if problems:
            raise OSError("stale batch rollback incomplete: " + "; ".join(problems))
        if stamp is not None:
            # Its own sentence, not "recovered stale batch": what happened here
            # is that an operator RULED, and the run's stderr is where that is
            # said out loud (#1912).
            print(DISCARD_ACCEPTED % (batch.number, batch_mod.owner_phrase(stamp), stamp["state"],
                                      batch_mod.discarded_path(root)),
                  file=sys.stderr, flush=True)
        batch_settlement.report_recovery(batch, ledgered, settled, unfinished, reason_counts, removed)


def rolled_back(review_root, batch, pending, req, ledger, mode, runner, guards):
    """The Ctrl-C path (#1662): cancel what had not settled, roll it back, and say so.

    Returns the operator's MESSAGE, which `orchestrate.loop` makes an `error`
    status. It lives beside `recover_stale` because the two are the
    same mechanism read from either end -- this one takes a batch back while
    the process is still here, that one finishes the job for a process that
    is not -- and they have to agree, file for file, on what a rollback owes.

    #3349: an entry whose real row this process appended in this batch
    (`ledger.settled`, in memory: the record on disk never decides it) has
    SETTLED and ends exactly as a clean close leaves it. Only the UNFINISHED
    rest, in flight or never launched, is rolled back.

    `iter_batch` has already stopped the batch: nothing queued was launched,
    and what was running has been terminated. What is left, in this order:

    * this batch's grants come down FIRST, before a single artifact is deleted.
      A child that outlived the termination (SIGTERM, then SIGKILL, to each
      REGISTERED child's group: a launch under way, or an escaped descendant,
      runs on) would otherwise re-create the very file the rollback had handed
      back, and the resume would read that cell as done and never dispatch it
      again -- the one outcome the rollback exists to prevent. The guard is
      fail-closed the moment its allowlist is unlinked, so disarming first
      denies the straggler's Write; `_finish`'s own disarm is then a no-op.
    * the record is narrowed to the unfinished entries and flagged in one
      write (`Batch.narrow`), or closed when there are none; they are ledgered
      `cancelled`, and their artifacts go by the list the narrowed record holds.
    * the per-dispatch marker is given back for them, and for a settled
      host-class failure as `give_back` gives it back. Only `review` has one today
      (`persist.rollback_markers`: one charge per dispatched cell in
      `cell-attempts.json`); scout's and verify's counters are charges against
      a PREVIOUS reply and are left standing.

    Every step is wrapped in `except BaseException`, not `except Exception`: an
    operator who holds the key down -- or presses it again because the first
    Ctrl-C did not look like it had done anything -- raises a SECOND
    KeyboardInterrupt in the middle of this, and that is a BaseException, so an
    `except Exception` did not hold it. Escaping skipped `_finish` entirely:
    both guards stayed armed over the whole session and the kimi run home kept
    its config.toml and its credential symlinks. Every failure on the way out
    is reported under one `rollback incomplete:` clause instead.
    """
    if batch is None:
        return INTERRUPTED_IDLE
    notes, checkpoint, settled = [], req.get("checkpoint"), ledger.settled or {}
    unfinished = [e for e in pending if e.get("id") not in settled]
    message = INTERRUPTED % (len(pending) - len(unfinished), len(pending), len(unfinished))
    try:
        if guards is not None:
            guards.disarm(pending)
    except BaseException as exc:          # noqa: BLE001 -- `loop` never raises
        notes.append("guards not disarmed: %s: %s" % (type(exc).__name__, exc))
    try:
        # #1698: FLAGGED before the first rollback effect, or a leftover record is a fresh
        # crash to `recover_stale`, which ledgers and refunds every entry a second time.
        if unfinished:
            batch.narrow([e.get("id") for e in unfinished])
        else:
            notes += batch.close()
    except BaseException as exc:          # noqa: BLE001 -- `loop` never raises
        notes.append("the crash record was not flagged; rollback bookkeeping "
                     "is deferred to recovery: %s: %s" % (type(exc).__name__, exc))
        # Unflagged, rows and refunds here would be repeated by the recovery of the
        # leftover record; the guards are already down, so leave the rest to it.
        return message + "; rollback incomplete: " + "; ".join(notes)
    try:
        ledger.rollback_rows(unfinished, (), checkpoint, mode, runner.host)
    except BaseException as exc:          # noqa: BLE001 -- `loop` never raises
        notes.append("the interrupt's own rows not written: %s: %s"
                     % (type(exc).__name__, exc))
    try:
        notes += batch.roll_back()[1] if unfinished else []
        persist.rollback_markers(review_root, checkpoint, unfinished + [
            e for e in pending if e.get("id") in settled
            and outage.landed_class(*settled[e.get("id")]) == outage.HOST_FAILURE])
    except BaseException as exc:          # noqa: BLE001 -- `loop` never raises
        notes.append("%s: %s" % (type(exc).__name__, exc))
    return message + ("; rollback incomplete: " + "; ".join(notes) if notes else "")


# #1727: which enforcement shells each checkpoint DISPATCHES -- `ROLE_FILES`
# keys, one row per `runio.CHECKPOINT_KINDS` member, pinned by a test that
# reads the shells back out of the phase builders.
#
# #1720 bound `agent` to the four registered shells; it did not bind it to the
# ROUND. Any of the four therefore passed for any checkpoint, so a `verify`
# entry naming `panopticon-domain-panel` got a reviewer's WRITE-granting
# charter in a round that only adjudicates -- a registered name, an allowlisted
# launch, and a governing instruction set nobody in this run chose. The driver
# owns the routing, so the driver states it, here, once.
#
# #1737: `scan` used to be deliberately EMPTY, because `--setup`'s single
# entry was dispatched shell-less by design. `setup_scan` is a registered role
# now, so the row names it -- one shell, the one that checkpoint dispatches.
# An UNENFORCED setup entry still carries `agent: None` and is still refused
# for naming any shell at all, which is the second half `refuse_misrouted`
# reads off this same table.
CHECKPOINT_ROLES = {"scout": ("scout",),
                    "review": ("domain_panel",),
                    "verify": ("advisor", "domain_advisor"),
                    "scan": ("setup_scan",)}

# Acceptance roles are derived from the controller-bound output path, never
# from an entry's claimed shell. Verify has two roles with different charters.
#
# One row per `persist.role_of` family, and one row per `dispatch.ROLE_FILES`
# role: the two tables are halves of a single statement, and a role added to
# only one of them fails CLOSED and silently -- `role_of` resolves to a family
# with no row here, `expected` comes out None, and no name the entry could
# carry would match it. That is exactly what #1737's `setup_scan` hit, so
# `test_no_role_can_be_added_to_one_side_of_the_routing_tables_only` pins them
# against each other.
OUTPUT_ROLES = {"scout": "scout", "review-cell": "domain_panel",
                "verify-cell": "domain_advisor", "tool-advisor": "advisor",
                "setup-scan": "setup_scan"}


def expected_enforced(review_root, host, namespace=None):
    """Whether THIS run's own evidence says its entries launch enforced (#1720).

    The one owner of the expression. `enforced` travels to the runners in
    `.panopticon/dispatch-request.json`, a file inside the reviewed tree, and
    every family read it as the launch's posture -- so a request that said
    `false` got a bare launch (no shell, no tool policy) while the ledger
    recorded the entry the driver had dispatched. It is fully re-derivable:
    the phases set it from exactly this, so the loop can check the request
    against the run rather than take its word.

    ONE posture is not read off the capability evidence at all:
    `hosts.is_unenforced_fallback` -- `--host generic` is the permanent
    unenforced fallback (owner ruling D1), ack-gated and disclosed.

    #1737 retired the second one. The `setup` namespace used to answer False
    before it ever opened the evidence, because `setup-scan` had no registered
    shell on any host; it has one now, so `--setup` asks the same question
    every other dispatch asks. A machine that has not emitted its shells reads
    REFUTED here -- exactly what it should -- and `phases/setup` takes the
    ack-gated unenforced path rather than skipping the question.

    `namespace` also decides WHICH evidence artifact answers. Setup keeps its
    own (the flat `.panopticon/host-capabilities.json` that `driver loop
    --setup`'s posture step writes); `runio.host_evidence` resolves through
    the REVIEW run-manifest's tag, so on a tree that already holds a review
    run it would answer with that run's posture -- the #1507 accident, one
    file over.
    """
    if hosts.is_unenforced_fallback(host):
        return False
    return (hosts.posture(host, evidence_for(review_root, namespace))
            [hosts.TOOL_POLICY_ENFORCED] == hosts.PROVEN)


def _evidence_path(review_root, namespace):
    """The capability artifact `driver._establish_host_posture` writes for this
    namespace: setup's own, through the same `persist.run_dir` resolver the
    writer uses, or the review run's flat/manifest-tagged one."""
    if namespace is None:
        return runio._pano(review_root, runio.HOST_CAPABILITIES)
    return os.path.join(persist.run_dir(review_root, namespace), runio.HOST_CAPABILITIES)


def evidence_for(review_root, namespace):
    """This namespace's own capability evidence, failing closed on absence.

    Resolved through `persist.run_dir`, the namespace-aware resolver
    `driver._establish_host_posture` writes the artifact through, so the
    reader and the writer name the same file. `None` (a review run) keeps
    `runio.host_evidence`'s manifest-tag resolution untouched.
    """
    if namespace is None:
        return runio.host_evidence(review_root)
    return runio.evidence_at(_evidence_path(review_root, namespace))


def envelope_for(review_root, namespace):
    """The WHOLE capability artifact, where `evidence_for` answers with its
    `capabilities` block alone (#1603 fix round 1).

    The gates ask "what is proven" and take the block; the DISCLOSURE surfaces
    render the document -- `host_disclosure.headline` reads `host` off it too,
    and a bare capabilities map reads to them as "nobody looked". `driver
    setup`'s readiness renders the posture this invocation already established
    instead of taking a second, weaker one, so it needs the shape
    `host_probes.run_probes` returns. `{}` for anything that is not a JSON
    object -- absent, truncated, or planted at the name by the reviewed tree
    -- which renders as NO EVIDENCE: never a posture nobody measured.
    """
    document = runio._load_json(_evidence_path(review_root, namespace))
    return document if isinstance(document, dict) else {}


def refuse_disagreeing(pending, expected):
    """The ids of the pending entries whose self-asserted `enforced` does not
    match what this run's evidence says (`expected`)."""
    return [entry.get("id") for entry in pending
            if isinstance(entry, dict) and bool(entry.get("enforced")) != expected]


def enforcement_refusal(disagreeing, expected):
    """The operator's message for such a request. A REQUEST-INTEGRITY refusal,
    raised before the batch opens: nothing has launched and nothing is
    charged, so it is not any entry's failure -- and the remedy is to rebuild
    the request from evidence, not to retry the cell."""
    claimed, actual = ("unenforced", "enforced") if expected else ("enforced", "unenforced")
    return ("driver loop: entry %s claims %s launch on a host whose posture is %s; "
            "the dispatch request does not match this run's own evidence -- re-run "
            "with --reset, or re-run readiness" % (disagreeing[0], claimed, actual))


def checkpoint_roles(checkpoint):
    """The roles `checkpoint` dispatches -- `()` for anything else (#1727).

    `isinstance` FIRST, for the reason `base.registered_agent` does it: the
    checkpoint is read off the same target-writable request as `agent`, so it
    arrives as whatever the JSON says, and `dict.get` on an array or an object
    raises `TypeError: unhashable type`. `loop`'s catch-all turned that into
    an `error` naming a Python type rather than the routing refusal it is.
    `()` narrows -- it accepts no shell at all -- so an unknown or unhashable
    checkpoint fails CLOSED, exactly as `scan` does by design.
    """
    if not isinstance(checkpoint, str):
        return ()
    return CHECKPOINT_ROLES.get(checkpoint) or ()


def _allowed_shells(checkpoint):
    """The registered shell NAMES this checkpoint dispatches."""
    return {dispatch.registered_agent_name(dispatch.ROLE_FILES[role])
            for role in checkpoint_roles(checkpoint)
            if role in dispatch.ROLE_FILES}


def expected_shell(entry, checkpoint):
    """The ONE registered shell this entry's output family may name here.

    The acceptance role comes from the controller-bound `out_file`, never from
    the entry's claimed `agent` (#1886). `None` whenever the family is
    unknown, names a role this checkpoint does not dispatch, or names one no
    host registers a shell for -- every one of those fails closed, since
    `None` equals no name an entry could carry. The last of the three is the
    same `in`-guard `_allowed_shells` applies: a role present in one routing
    table and absent from the other must refuse, not raise `KeyError` for
    `loop`'s catch-all to report as a Python type.
    """
    role = OUTPUT_ROLES.get(persist.role_of(entry))
    if role is None or role not in checkpoint_roles(checkpoint):
        return None
    role_file = dispatch.ROLE_FILES.get(role)
    return dispatch.registered_agent_name(role_file) if role_file else None


def refuse_misrouted(pending, checkpoint):
    """The ids whose shell disagrees with their output role or checkpoint.

    Two shapes are refused, and they are the same statement read from either
    side: an ENFORCED entry whose agent is not one of `CHECKPOINT_ROLES[
    checkpoint]`, and an UNENFORCED entry that names a shell at all (the
    phases set `agent` to None on those, so a name on one is a claim this run
    never made). An unknown checkpoint gets the empty row, which refuses every
    name -- fail-closed, since the checkpoint is read off the same
    target-writable file.
    """
    allowed = _allowed_shells(checkpoint)
    misrouted = []
    for entry in pending:
        if not isinstance(entry, dict):
            continue
        agent = entry.get("agent")
        if entry.get("enforced"):
            expected = expected_shell(entry, checkpoint)
            if not (isinstance(agent, str) and agent in allowed and agent == expected):
                misrouted.append(entry.get("id"))
        elif agent is not None:
            misrouted.append(entry.get("id"))
    return misrouted


def misroute_refusal(misrouted, checkpoint, pending=()):
    """The operator's message for such a request -- a REQUEST-INTEGRITY
    refusal like `enforcement_refusal`, raised before the batch opens, so
    nothing has launched and nothing is charged.

    `%r` on every value that came out of the request (the id and the
    checkpoint both did): they reach the operator's stderr and the status
    JSON, and repr renders a control character, an ANSI escape or an embedded
    newline as its escape sequence -- the reason `base.UNREGISTERED_AGENT`
    does the same. `expected` is not one of those: it is this module's own
    constant, reached through `dispatch.ROLE_FILES`, so `%s` names it the way
    an operator would type it.

    `pending` names the ENTRY's own expectation as well as the checkpoint's
    list. On `verify` that list holds both advisor shells, so it never said
    which of them this entry's output family was owed -- and the whole point
    of #1886 is that the family, not the list, decides. Read through the same
    `expected_shell` the refusal was made with, so the message cannot become a
    second opinion. Optional, and the clause is DROPPED rather than guessed
    when a caller passes no entries: an "expects ..." sentence derived from no
    entry is a statement about a request nobody read.
    """
    allowed = ", ".join(sorted(_allowed_shells(checkpoint))) or "no enforcement shell"
    entry = next((e for e in pending
                  if isinstance(e, dict) and e.get("id") == misrouted[0]), None)
    owed = ""
    if entry is not None:
        owed = ("its output role expects %s; "
                % (expected_shell(entry, checkpoint) or "no shell this checkpoint dispatches"))
    return ("driver loop: entry %r names an enforcement shell its output role or checkpoint does "
            "not dispatch (%scheckpoint %r dispatches: %s); the dispatch request does "
            "not match this run's own plan -- re-run with --reset"
            % (misrouted[0], owed, checkpoint, allowed))


def _previous(prev_req):
    return [e for e in (prev_req or {}).get("entries") or [] if isinstance(e, dict)]


def disarm_finished(guards, prev_req):
    """Session mode: drop the grants of the PREVIOUS request's entries that are done on
    disk. Called by the driver once nothing refuses this invocation, so a refused one
    (flag drift, a bad target, a posture that moved) leaves everything as it found it.

    Still before a phase runs, because the phases rewrite that request, and it is the
    only record of whose grants are up. Stopped or failing here, the request still names
    them and the next invocation comes back to it. An entry not done is left alone: its
    agent may be running (I4). So is one whose grants in this session root cannot be
    shown to be that request's (`Guards.retire`)."""
    entries = _previous(prev_req)
    waiting = {id(e) for e in _pending(entries)}
    finished = [e for e in entries if id(e) not in waiting]
    if finished:
        guards.retire(finished)


def disarm_previous(guards, prev_req, pending):
    """R-P6-6 (session mode): on re-entry, drop the grants of the PREVIOUS
    request's entries that are not in `pending`, the set this iteration is about
    to arm from the FRESH request `_first_run` wrote. The done ones are already
    gone (`disarm_finished`); what is left is an entry given up on. One still
    pending is not touched, so it is never without its guards, whatever stops
    the arm that follows.

    `prev_req` must be the dispatch request as it stood BEFORE this
    invocation's own `driver.run`/`run_setup_flow` call rewrote
    dispatch-request.json (`loop` reads it first thing, before `_first_run`)
    -- reading it fresh here instead would see the very request this same
    invocation just produced, never the previous one, and disarm nothing.

    I4: CALLED only once this invocation has a live checkpoint of its own. An
    invocation that lands on complete/error instead never reaches here, so an
    errored re-entry (flag drift, a bad target) leaves the unfinished entries'
    grants exactly as it found them -- that fan-out is still running under
    them. Deferring the teardown past `_first_run`'s posture probe changes
    nothing that probe measures: probe_write_guard_armed proves the MECHANISM
    and the settings file, explicitly not live arming."""
    still = {e.get("id") for e in pending}
    entries = [e for e in _previous(prev_req) if e.get("id") not in still]
    if entries:
        guards.disarm(entries)


def request_refusal(review_root, host, namespace, req, pending):
    """The refusal this batch must not proceed past, or None.

    Both request-integrity checks in the order the loop needs them, behind one
    call so `orchestrate.loop` carries the DECISION and not the derivation:
    does the entry's self-asserted `enforced` match this run's own evidence
    (#1720), and is the shell it names one this checkpoint dispatches (#1727).
    Raised before the batch opens -- nothing has launched and nothing is
    charged -- so neither is any entry's failure; the remedy is to rebuild the
    request from the run, not to retry the cell.
    """
    expected = expected_enforced(review_root, host, namespace)
    disagreeing = refuse_disagreeing(pending, expected)
    if disagreeing:
        return enforcement_refusal(disagreeing, expected)
    misrouted = refuse_misrouted(pending, req.get("checkpoint"))
    if misrouted:
        return misroute_refusal(misrouted, req.get("checkpoint"), pending)
    return None


def write_usage(review_root, ledger, namespace=None):
    """R-P6-4: rewritten after every ENTRY (P07; it was every batch) so synthesize --
    which runs inside the engine, before `complete` -- finds it; never estimated.

    `namespace` mirrors `probes.common.headless_settings_path`'s namespace-aware
    resolution (Task 6 fix round 1, item 2): `runio._pano(review_root, "usage.json")`
    alone follows whatever run-manifest.json happens to be on review_root, and for
    `namespace == "setup"` that can be a STALE review run's manifest, routing usage.json
    into that prior run's `runs/<tag>/` folder and clobbering it. Deriving the directory
    from `headless_settings_path` instead -- the SAME helper `loop`'s `run_dir` and the
    guard probes consult -- keeps this write in the one folder everything else for this
    invocation already agrees on: the flat `.panopticon/` for setup, the per-run tag
    folder for a review."""
    run_dir = persist.run_dir(review_root, namespace)
    # atomic (F6): rewritten per ENTRY now, so a reader can catch it truncated.
    runio._write_json(os.path.join(run_dir, "usage.json"), ledger.usage_document(), atomic=True)


def _pending(entries):
    """The resume set, from disk: every entry whose out_file is not yet good."""
    return [e for e in entries if isinstance(e, dict) and not persist.is_done(e)]


def record_entry(entry, result, timing, run_dir, batch, ledger, req, mode, runner):
    """Persist one finished entry's reply, keep what was refused, write its
    ledger row; returns the `refusal` note the caller's tally needs.

    Everything the loop does with a result that is not progress accounting.
    The ORDER is the contract: the reply is written (or retained) before the
    ledger row, so a row can record a refusal as the failed launch it was.
    """
    eid = entry.get("id")
    # The reply is persisted BEFORE the ledger row is written, so
    # the row can record a refusal as the failed launch it is.
    refusal = rejected = None
    if result.ok and entry.get("delivery") == "return_json":
        ok, reason = persist.write_reply(entry, result.text)
        if not ok:
            refusal = "persist refused: %s" % (reason or "shape check failed")
            # D10 ruling 1: the reply is kept, redacted, instead of
            # being dropped on the floor -- `_materialize_prompts`
            # reads it back into the retry prompt (ruling 2).
            rejected = rejected_replies.retain_rejected(run_dir, entry, result.text, reason,
                                              kind=rejected_replies.REFUSAL, run_id=req.get("run_id"))
            print("driver loop: %s" % reason, file=sys.stderr, flush=True)
    elif not result.ok:
        # D10 ruling 5: a failed launch that PRINTED something keeps it
        # -- the timeout path is the one that has partial output, and it
        # is the entry that was most expensive to lose. `retain_rejected`
        # writes nothing for a failure with no output, so an ordinary
        # launch failure is exactly what it was.
        rejected = rejected_replies.retain_rejected(run_dir, entry, result.text, result.error,
                                          kind=rejected_replies.LAUNCH_FAILURE, run_id=req.get("run_id"))
        # A runner's error can quote the host CLI or the agent's reply.
        print("driver loop: entry %s failed: %s"
              % (eid, redact.redact_before_cut(str(result.error))),
              file=sys.stderr, flush=True)
    if rejected:
        # #1662: not knowable at `open` (retain_rejected names
        # the record only once it has written it), and it is
        # this batch's output like any other.
        batch.add_artifact(eid, rejected)
    ledger_span = ledger.record(entry, req.get("checkpoint"), result, mode, runner.host,
                                refusal=refusal, timing=timing, rejected_file=rejected)
    # #3351: best-effort crash proof, published only after the real row exists.
    batch_settlement.publish(entry, result, refusal, batch, ledger_span, req)
    return refusal


# #1732: the one line an operator gets when the CLI refuses the very flag it
# advertises. Said once per run, from the batch that measured it, because it
# is the one verdict that changes what the run does.
SHAPE_REFUTED_NOTICE = (
    "driver loop: host %r advertises %s but REFUSED it on one probe launch (%s) -- this "
    "run's entries launch without the flag and reply in fenced JSON, which the driver "
    "validates against their receipt schema")


# #3958: the shape stamp names the schema file it measured, so a run resumed across a
# change to that file measures again rather than trusting a verdict about another file.
SHAPE_SCHEMA, SHAPE_SCHEMA_SHA256 = "schema", "schema_sha256"


def shape_stamp_superseded(prior, identity):
    """Whether this run's shape stamp `prior` is about a different schema than `identity`.

    False -- keep the stamp, launch nothing -- when it was REFUTED (a CLI that refused
    the flag has it off for the run, and no later launch may turn that into proven),
    when the schema the batch hands cannot be identified, or when the stamp names that
    same file and digest. A stamp from before #3958 names none, so it differs."""
    if not isinstance(prior, dict) or not isinstance(identity, dict):
        return False
    if prior.get(hosts.SHAPE) == hosts.SHAPE_REFUTED:
        return False
    if not identity.get(SHAPE_SCHEMA) or not identity.get(SHAPE_SCHEMA_SHA256):
        return False
    return ((prior.get(SHAPE_SCHEMA), prior.get(SHAPE_SCHEMA_SHA256))
            != (identity[SHAPE_SCHEMA], identity[SHAPE_SCHEMA_SHA256]))


def prove_output_schema_shape(run_dir, host, runner, pending, env_for, review_root, namespace=None):
    """Spend this run's ONE shape-proof launch, if it is owed (#1732).

    Called from `orchestrate.loop` after `Guards.arm(pending)` and before the batch's first
    `iter_batch`. That position is the whole point: the launch goes out under the read scope and
    write allowlist this batch just armed, and under the settings file `arm` just wrote -- confined
    exactly as a cell is. Proving it at posture time instead (where this started) meant one
    unconfined turn in the reviewed tree per run, before anything was armed, naming a settings file
    that did not exist yet.

    ONCE PER RUN, recorded as a monotone stamp in the run's own manifest (#3280 S4;
    host-capabilities.json only displays it): a `paused` run resumed tomorrow reads the stamp and
    launches nothing, and `--reset` -- a new run -- measures again, which is when a CLI upgrade
    should be re-measured. ONCE PER SCHEMA within it (#3958): the stamp names the file it proved
    and its sha256, and a batch that would hand a different one measures again
    (`shape_stamp_superseded`; a REFUTED stamp is never re-measured).

    Owed only when there is something to measure AND something to measure it with: the flag is
    advertised (the `--help` read), the family declares one, no verdict is recorded yet, and this
    batch carries at least one schema-stamped `return_json` entry to clone a binding from. A
    checkpoint of self-writing entries, or a host that stamps nothing, simply waits for one that does.
    On `refuted` the flag comes off THIS batch's entries in memory, before they launch. The request
    FILE is left exactly as written -- its sha256 is what `load_bound_request` binds, and rewriting
    it mid-iteration would break that binding to save a stamp that the next `_run` will not
    re-apply anyway (`requests._materialize_prompts` consults the recorded shape).
    Returns the verdict, or None when no launch was owed. Never raises: this is one measurement,
    and a run must not end on it.
    """
    path = os.path.join(run_dir, runio.HOST_CAPABILITIES)
    body = runio._load_json(path)
    fact = ((body.get(hosts.CLI_FLAGS) if isinstance(body, dict) else None)
            or {}).get(hosts.OUTPUT_SCHEMA)
    load = setup.load_setup_manifest if namespace == SETUP_NAMESPACE else run_manifest.load_manifest
    manifest = load(review_root)
    if not isinstance(fact, dict):
        return None                       # never asked
    if fact.get("advertised") is not True:
        return None
    if not (getattr(runner, "OUTPUT_SCHEMA_FLAG", ()) or ()):
        return None
    first = None
    # #3958: each schema a launch will hand is proven on its own and stamped on its own --
    # the base review projection for ordinary cells, the targeted one for a cell handed a
    # list. A healthy targeted proof says nothing about the base file, and the reverse.
    for key, schema, targeted in persist.shape_proofs(host):
        hands = [e for e in pending or ()
                 if isinstance(e, dict) and e.get("delivery") == "return_json"
                 and e.get("output_schema")
                 and persist.hands_targeted(e["output_schema"]) == targeted]
        snapshot, identity, refused = _hand_snapshot(schema, hands, targeted)
        if refused:
            _record_snapshot_refused(schema, review_root, namespace, manifest, fact)
            _write_fact(path, body)
        verdict = _prove_one(run_dir, host, runner, hands, env_for, review_root, namespace,
                             manifest, fact, key, snapshot, identity, targeted)
        if verdict is None:
            continue
        first = first or verdict
        _write_fact(path, body)
    return first


def _write_fact(path, body):
    try:
        runio._write_json(path, body)
    except (OSError, ValueError) as exc:   # noqa: BLE001 -- see `_prove_one`
        print("driver loop: the output-schema shape verdict was not recorded (%s: %s)"
              % (type(exc).__name__, exc), file=sys.stderr, flush=True)


def _record_snapshot_refused(schema, review_root, namespace, manifest, fact):
    """#3958 review: entries that lost the flag because their schema could not be
    snapshotted are said so -- a one-way run stamp the posture carries, so no surface
    keeps claiming the run's replies were provider-constrained."""
    name = os.path.basename(schema)
    fact[hosts.SHAPE_SNAPSHOT_REFUSED] = fact.get(hosts.SHAPE_SNAPSHOT_REFUSED) or name
    try:
        run_manifest.record_artifact_stamp(review_root, manifest,
                                           run_manifest.OUTPUT_SCHEMA_SNAPSHOT_REFUSED,
                                           namespace=namespace, schema=name)
    except (OSError, ValueError) as exc:   # noqa: BLE001 -- a lost record costs a note
        print("driver loop: the refused schema snapshot was not recorded (%s: %s)"
              % (type(exc).__name__, exc), file=sys.stderr, flush=True)


SNAPSHOT_REFUSED_NOTICE = (
    "driver loop: %s could not be snapshotted into the private schema directory, so the "
    "%d entr(y/ies) handing it launch without the flag this batch -- a proof is bound to "
    "the bytes it launched, and these would have none")


def _hand_snapshot(schema, hands, targeted=False):
    """#3958: hand every entry naming `schema` a private, content-addressed snapshot of it.

    `(snapshot path, identity, refused)`, where the identity is the published name and the sha256 of
    the bytes the snapshot holds -- the bytes the probe AND every launch read, whatever
    happens to the published file afterwards, and how many entries lost the flag: when no
    snapshot can be made, those entries launch without it (the receipt check still
    validates their replies) and `(None, None, <how many>)` is returned.

    #3961: the targeted projection is handed PINNED. Each entry gets its own snapshot of
    the template pinned to the list it was handed (`persist.pinned_targeted_schema`), and
    the path returned -- the one the proof launches -- is the template pinned to
    `persist.PROBE_TARGETS`. The shape is proven once, on that; each cell's paths ride on
    it. An entry whose pinned copy cannot be made loses the flag and is counted."""
    if not schema:
        return None, None, 0
    real = os.path.realpath(schema)
    named = [e for e in hands if os.path.realpath(e["output_schema"]) == real]
    made = runners_schema.snapshot_schema(schema)
    template = None
    if made is not None and targeted:
        template = _snapshot_template(made[0])
        made = _store_pinned(template, persist.PROBE_TARGETS)
    if made is None:
        return None, None, _drop_flag(schema, named)
    snapshot, digest = made
    refused = []
    for entry in named:
        handed = _store_pinned(template, persist.handed_targets(entry)) if targeted else made
        if handed is None:
            refused.append(entry)
        else:
            entry["output_schema"] = handed[0]
    identity = {SHAPE_SCHEMA: os.path.basename(schema), SHAPE_SCHEMA_SHA256: digest}
    if targeted:
        identity[hosts.SHAPE_PINNED] = True   # #3961 review: what the disclosure may claim
    return snapshot, identity, _drop_flag(schema, refused)


def _snapshot_template(snapshot):
    """What an intact snapshot holds, parsed, or None (#3961). `pinned_targeted_schema`
    pins only a JSON object with a `targeted_review` property, so nothing else is checked here."""
    data = runners_schema.snapshot_bytes(snapshot)
    try:
        return json.loads(data) if data is not None else None
    except ValueError:
        return None


def _store_pinned(template, paths):
    """`template` pinned to `paths`, stored as its own snapshot: `(path, sha256)`, or None.

    #3961 review: escaped, the path values can outgrow INLINE_SCHEMA_MAX even inside the
    enum-text limit (a `\\uXXXX` is six bytes). Then only the count is pinned, rather than
    the cell losing the constraint outright."""
    for values in (True, False):
        pinned = persist.pinned_targeted_schema(template, paths, values=values)
        if pinned is None:
            return None
        data = json.dumps(pinned, ensure_ascii=True, separators=(",", ":")).encode("ascii")
        if len(data) <= runners_schema.INLINE_SCHEMA_MAX:
            return runners_schema.store_snapshot(data)
    return None


def _drop_flag(schema, entries):
    """Take the flag off `entries`, which could not be handed a snapshot; how many."""
    for entry in entries:
        entry.pop("output_schema", None)
    if entries:
        print(SNAPSHOT_REFUSED_NOTICE % (os.path.basename(schema), len(entries)),
              file=sys.stderr, flush=True)
    return len(entries)


def _prove_one(run_dir, host, runner, hands, env_for, review_root, namespace, manifest, fact,
               key, schema, identity, targeted):
    """Prove the snapshot `schema` once, for the entries `hands`; None if nothing owed.

    On `refuted` the flag comes off exactly those entries -- for the base stamp that is every
    entry but a targeted one, as before #3958 it was every entry."""
    hands = [e for e in hands if e.get("output_schema")]
    if not hands or not schema:
        return None
    prior = run_manifest.artifact_stamp(manifest, key)
    if prior and not shape_stamp_superseded(prior, identity):
        return None                       # already answered, for this schema
    # #3954: the targeted review projection requires the echo, so its answer carries one.
    entry = shape_probe.probe_entry(
        hands[0], run_dir, schema=schema,
        prompt=((shape_probe.PRODUCTION_TARGETED_PROBE_PROMPT if targeted
                 else shape_probe.PRODUCTION_PROBE_PROMPT) if schema else None))
    if entry is None:
        return None                       # the probe schema is not published
    verdict = shape_probe.prove(host, runner, entry, env_for(entry))
    stamped = dict(verdict, **(identity or {}))
    if targeted:
        fact[hosts.SHAPE_TARGETED] = stamped
    else:
        fact.update(stamped)
    try:
        run_manifest.record_artifact_stamp(
            review_root, manifest, key, namespace=namespace,
            replace_if=lambda old: shape_stamp_superseded(old, identity), **stamped)
    except (OSError, ValueError) as exc:   # noqa: BLE001 -- a lost record costs
        # one repeated launch next invocation; raising costs the run.
        print("driver loop: the output-schema shape verdict was not recorded (%s: %s)"
              % (type(exc).__name__, exc), file=sys.stderr, flush=True)
    if verdict.get(hosts.SHAPE) != hosts.SHAPE_REFUTED:
        return verdict
    for candidate in hands:
        candidate.pop("output_schema", None)
    print(SHAPE_REFUTED_NOTICE
          % (host, fact.get("flag") or "an output-schema flag",
             verdict.get(hosts.SHAPE_DETAIL) or "no detail recorded"),
          file=sys.stderr, flush=True)
    return verdict


def _resolve_target(args):
    """The review root -- resolved ONCE per invocation and passed down (#1616 item 6): `driver.run`
    takes it as `resolved=`, not a git probe per iteration."""
    return runio.resolve_review_root(args.target)

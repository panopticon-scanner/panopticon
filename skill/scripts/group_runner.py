"""group_runner: resume + coverage primitives for capacity-bound fan-out.

The fan-out phase dispatches each dispatch-plan entry so it writes its own
findings file; this module answers "which entries still need running?" (resume)
and "what did the run actually cover?" (derived at synthesis from the plan and
the files on disk). No agent return is trusted — disk is the truth.
"""
import hashlib
import json
import os

import scripts.evidence as evidence
import scripts.findings_contract as findings_contract
import scripts.safe_write as safe_write
import scripts.synth.artifacts as artifacts_mod

__all__ = ["entry_is_done", "pending_entries", "fan_out_coverage",
           "verdict_is_done", "pending_verdicts", "resume_stats"]


def entry_is_done(out_file, entry=None):
    """True iff out_file exists and parses as a findings file.

    A findings file is a JSON object with a `findings` list of objects — the
    shared `findings_contract` rule, the same one the driver's completion
    predicate and direct synthesis apply. A missing, truncated, or malformed
    file is NOT done — it is re-run on resume.
    """
    if not out_file or not os.path.isfile(out_file):
        return False
    try:
        data = artifacts_mod.read_json(out_file)
    except (OSError, ValueError):
        return False
    # #1513: the same contract the driver and direct synthesis apply. A file
    # whose findings list holds a non-object is not completed work, so resume
    # must not skip it.
    if not findings_contract.is_acceptable(data):
        return False
    if not isinstance(entry, dict):
        return True
    # #3709: and the echo the review phase asks of this cell (#3614). The entry
    # carries the list it was handed; without this the phase said "not done" and
    # charged again while the loop said "done" and launched nothing.
    # A missing `targeted_review` key means "handed none", deliberately: that is
    # how the phase writes a cell with no targets. The one case where it is
    # stricter than the file deserves is a plan written by a build before #3614
    # and resumed on this one: its SEC cells read as not executed. That
    # under-counts, and `dispatch_valid` already flags such a run, so it fails closed.
    if not findings_contract.echoes_targeted_review(data, entry.get("targeted_review")):
        return False
    # Cross-check every cell-identity key the ENTRY declares against the file's
    # own `_panopticon` stamp, so a findings file left behind by an earlier run
    # -- or written for a different cell -- is not silently accepted as this
    # entry's work and skipped on resume.
    #
    # #run10: this keyed on `role`/`panel`/`lens`, which no 5.x entry carries,
    # and only ran at all when the entry declared `run_id`, which none did
    # either. For every driver entry the whole block was skipped, so resume
    # accepted any parseable findings file at the expected path. Driver entries
    # now declare run_id/group/domain (phases.review._cell_entry), which is what makes
    # this live; an entry declaring none of them still means "done on parse".
    declared = [(k, entry.get(k)) for k in ("run_id", "role", "group", "domain")
                if entry.get(k) is not None]
    if not declared:
        return True
    meta = data.get("_panopticon")
    if not isinstance(meta, dict):
        # A stamp is REQUIRED only of an entry that declares its own run_id --
        # the dispatch-request shape, whose template mandates `_panopticon`.
        # A bare plan entry (group+domain, no run_id) stays tolerant of an
        # unstamped file so fan_out_coverage's executed count keeps its
        # meaning; tightening that is a reporting change, not a resume fix.
        return entry.get("run_id") is None
    return all(meta.get(k) == v for k, v in declared)


def pending_entries(plan):
    """The plan entries whose out_file is not yet done (the resume set).

    Non-dict entries in a corrupt plan are skipped, not fatal — tolerant by
    design: a malformed dispatch plan must never abort a run.
    """
    return [e for e in plan
            if isinstance(e, dict) and not entry_is_done(e.get("out_file"), e)]


def _group_panel(entry):
    """The (group, axis) an entry covers -- the axis is its `domain`.

    #run7: the 5.1 driver's entries carry `group` + `domain`, and their
    out_file is `findings-<group>-<domain>.json`. This used to fall back to a
    regex over the 4.x `findings-<group>-<panel>-...` filename, which no driver
    cell ever matched, so meta.coverage.fan_out.planned/executed came back {} on
    every 5.1 run. #run10: the fallback is gone with the 4.x roles that named
    those files -- an entry that declares neither is skipped, as before.
    """
    if not isinstance(entry, dict):
        return None, None
    group = entry.get("group")
    panel = entry.get("panel") or entry.get("domain")
    return (group, panel) if group and panel else (None, None)


def fan_out_coverage(plan):
    """Planned-vs-executed coverage, derived from the plan and disk state.

    'executed' counts entries whose out_file is done (entry_is_done); a group is
    complete when every entry ran. `groups_partial` includes ALL incomplete
    groups, including those with zero executed entries; it is not a claim
    that at least one entry ran. This
    is the disclosure axis that makes a truncated run visible instead of
    silently biased toward 'no findings'.
    """
    planned: dict[str, int] = {}
    executed: dict[str, int] = {}
    by_group: dict[str, dict[str, int]] = {}
    for e in plan:
        group, panel = _group_panel(e)
        if group is None or panel is None:
            continue
        planned[panel] = planned.get(panel, 0) + 1
        done = entry_is_done(e.get("out_file"), e)
        if done:
            executed[panel] = executed.get(panel, 0) + 1
        st = by_group.setdefault(group, {"total": 0, "done": 0})
        st["total"] += 1
        st["done"] += 1 if done else 0
    complete = sorted(g for g, s in by_group.items() if s["done"] == s["total"])
    partial = sorted(g for g, s in by_group.items() if 0 <= s["done"] < s["total"])
    return {"planned": planned, "executed": executed,
            "groups_complete": complete, "groups_partial": partial}


def _queue_entries(queue):
    """The verify queue's entries list, or [] for a None/non-dict queue or a
    non-list `entries` value — a malformed queue never raises."""
    if not isinstance(queue, dict):
        return []
    entries = queue.get("entries")
    return entries if isinstance(entries, list) else []


def verdict_is_done(queue_id, verdicts_dir, finding_id=None, run_id=None,
                    _done=None, covers=None):
    """True iff a VALID verdict for queue_id exists — consistent with
    evidence.load_verdicts (a dict whose `verdict` value is in VERDICT_VALUES,
    parsed tolerantly). Missing / truncated / invalid-verdict files are NOT done.

    Pass a pre-loaded verdicts dict as `_done` to avoid re-reading the directory
    on every call when used in a loop.

    `covers` (#3835 r1 F2): the finding ids a queue entry's answer is for, when the
    entry is an advisory group's. An answer that names any other set is not done:
    synthesis refuses it (`evidence.covers_defect`), so it is still owed."""
    if _done is None:
        _done = evidence.load_verdicts(verdicts_dir)
    if not queue_id or queue_id not in _done:
        return False
    if finding_id is None:
        finding_matches = True
    else:
        finding_matches = str(_done[queue_id].get("finding_id")) == str(finding_id)
    run_matches = run_id is None or _done[queue_id].get("run_id") == run_id
    return (finding_matches and run_matches
            and evidence.covers_defect(covers, _done[queue_id]) is None)


def _queued_finding_id(entry):
    """The id of the finding a queue entry names, or None.

    #1639 P15 fix round 2: the entry-level `isinstance(e, dict)` guard below
    did not reach the NESTED object, so a verify-queue.json whose `finding` was
    not one ended synthesis in AttributeError -- a run artifact deciding
    whether a paid-for run produces a result. None is what an entry with no
    finding already meant to `verdict_is_done` ("any finding matches").
    """
    finding = entry.get("finding") if isinstance(entry, dict) else None
    return finding.get("id") if isinstance(finding, dict) else None


def _queued_covers(entry):
    """(ok, covers) for a queue entry (#3773): the finding ids its answer is for, None
    for an entry with no `covers`. Not ok for a `covers` that is not a list of ids:
    no answer can echo that, so the entry is never done."""
    if not isinstance(entry, dict) or "covers" not in entry:
        return True, None
    covers = entry["covers"]
    ok = (isinstance(covers, list) and bool(covers)
          and all(isinstance(one, str) for one in covers))
    return ok, covers if ok else None


def pending_verdicts(queue, verdicts_dir, _verdicts=None):
    """The verify-queue entries whose queue_id has no valid verdict yet — the
    verify resume set. `queue` is the verify-queue dict ({'entries': [...]}) or
    None; non-dict entries and entries without a non-empty queue_id are skipped.
    Pass a pre-loaded verdicts dict as `_verdicts` to skip re-reading the
    directory a caller already loaded (same convention as verdict_is_done)."""
    done = _verdicts if _verdicts is not None else evidence.load_verdicts(verdicts_dir)
    entries = _queue_entries(queue)
    run_id = queue.get("run_id") if isinstance(queue, dict) else None
    return [e for e in entries
            if isinstance(e, dict) and e.get("queue_id") and
            not (_queued_covers(e)[0] and verdict_is_done(
                e["queue_id"], None, _queued_finding_id(e),
                run_id,
                _done=done, covers=_queued_covers(e)[1]))]


def resume_stats(plan, queue, verdicts_dir, _verdicts=None):
    """Done/pending/total for both phases, for honest resume disclosure.

    fan_out.total counts the dict entries pending_entries walks; verify.total
    counts only queue dict entries with a non-empty queue_id (matching the
    actionable resume set); done = total - pending. Tolerant of
    None/empty/malformed plan or queue (-> zeros). `_verdicts` threads a
    pre-loaded verdicts dict through to pending_verdicts."""
    plan = plan if isinstance(plan, list) else []
    fo_total = len([e for e in plan if isinstance(e, dict)])
    fo_pending = len(pending_entries(plan))
    entries = _queue_entries(queue)
    v_total = len([e for e in entries if isinstance(e, dict) and e.get("queue_id")])
    v_pending = len(pending_verdicts(queue, verdicts_dir, _verdicts=_verdicts))
    return {"fan_out": {"total": fo_total, "done": fo_total - fo_pending,
                        "pending": fo_pending},
            "verify": {"total": v_total, "done": v_total - v_pending,
                       "pending": v_pending}}


# #1576 (OPS-D1A): the read size for `_sha256_file`. It runs over every declared
# findings artifact twice -- snapshot at fan-out end, verify at synthesis -- so
# `fh.read()` put one oversized artifact (a failed or concurrent cell writer)
# entirely in controller memory at the moment the run was being certified. A
# digest needs a stream, and 64 KiB is one page-cache read per update.
_SHA256_CHUNK = 65536


def _sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(_SHA256_CHUNK)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def snapshot_out_files(plan, out_path):
    """#493 R4: record a sha256 per existing plan out_file at fan-out end.

    The write-guard PREVENTS out-of-scope writes on enforced hosts; this is
    the after-the-fact DETECTION layer for content substituted inside a
    legitimately-declared out_file (which set-based reconcile cannot see).
    The orchestrator calls this right after fan-out completes; synthesize
    verifies the ingested bytes still match. Returns the {realpath: sha256}
    mapping and the sha256 of the exact serialized snapshot bytes it wrote
    (#2115); writes them to out_path -- required (#3465): no cwd-relative default --
    when given a plan with any existing out_file. The snapshot digest is None
    when there were no hashes and therefore no snapshot bytes.
    """
    hashes = {}
    for e in plan or []:
        if not isinstance(e, dict):
            continue
        path = e.get("out_file")
        if not isinstance(path, str) or not path or not os.path.isfile(path):
            continue
        digest = _sha256_file(path)
        hashes[os.path.realpath(path)] = digest
    snapshot_sha256 = None
    if hashes:
        # #1735: the snapshot lands in the reviewed tree's `.panopticon` and is
        # the anchor content-substitution detection reads back, so confine the
        # path before the makedirs and open without following a planted link.
        safe_write.confine_artifact_path(out_path)
        os.makedirs(os.path.dirname(out_path) or ".", exist_ok=True)
        # Canonical and newline-free: `body.encode()` is byte-for-byte what the
        # text descriptor writes on every platform, so the returned digest is
        # the artifact's digest rather than a second, racy read (#2115).
        body = json.dumps(hashes, sort_keys=True, separators=(",", ":"))
        with safe_write.open_w_nofollow(out_path) as fh:
            fh.write(body)
        snapshot_sha256 = hashlib.sha256(body.encode("utf-8")).hexdigest()
    return hashes, snapshot_sha256


def verify_out_file_hashes(ingested_paths, hashes_path):
    """Compare ingested findings files against the fan-out-time snapshot.

    Returns ``(checked, mismatched, snapshot_unreadable, snapshot_sha256)``;
    the digest and parsed mapping come from the same byte read (#2115), so a
    concurrent replacement cannot make verification read one snapshot and the
    manifest-binding check read another. In that tuple:
      - ``mismatched`` lists the ORIGINAL path strings whose current bytes no
        longer hash to the recorded value, plus (#3249) the recorded realpath of
        every snapshot entry no ingested path resolved to -- a cell the
        snapshot saw that verification never re-read.
      - ``snapshot_unreadable`` is True when the snapshot file EXISTS but cannot
        be read as a non-empty dict. #run7 #1208: snapshot_out_files only writes
        the file when it has entries, so a present-but-corrupt/empty file is NOT a
        legitimate "no snapshot" -- it is a detected tamper/corruption and must
        FAIL the gate, not silently read as ``(None, [])`` (an attacker who
        substitutes a findings file could otherwise also truncate the snapshot to
        erase the evidence, and integrity stayed green).
      - ``(None, [], False, None)`` when the file is genuinely ABSENT -- an
        ordinary non-fan-out run.
    """
    if not os.path.isfile(hashes_path):
        return None, [], False, None          # genuinely absent -> no snapshot
    try:
        with open(hashes_path, "rb") as fh:
            snapshot_bytes = fh.read()
        recorded = json.loads(snapshot_bytes)
    except (OSError, ValueError):
        return None, [], True, None           # present but unreadable -> tamper
    snapshot_sha256 = hashlib.sha256(snapshot_bytes).hexdigest()
    if not isinstance(recorded, dict) or not recorded:
        return None, [], True, snapshot_sha256  # present but malformed/empty -> tamper
    checked = 0
    mismatched = []
    matched = set()
    for p in ingested_paths or []:
        rp = os.path.realpath(str(p))
        if rp not in recorded:
            continue
        checked += 1
        matched.add(rp)
        try:
            digest = _sha256_file(p)
        except OSError:
            mismatched.append(str(p))
            continue
        if digest != recorded[rp]:
            mismatched.append(str(p))
    # #3249: every recorded cell must be re-read. A findings link re-pointed
    # after the snapshot resolves to a key the snapshot never saw, so the loop
    # above skips it and the recorded file goes unverified; `reconcile` cannot
    # see that either, since it realpaths the plan and the ingested path at the
    # same moment. Nothing legitimate removes or renames a recorded file
    # between the two reads, so a leftover key is listed as its recorded path.
    mismatched.extend(rp for rp in recorded if rp not in matched)
    return checked, sorted(mismatched), False, snapshot_sha256

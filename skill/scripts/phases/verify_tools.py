"""The verify phase's TOOL round: one advisor per tool-sourced finding.

Split out of `phases/verify.py` (a pure move) so neither module sits on the
700-line ceiling. `verify.py` keeps the cell and backup rounds and calls
`_verify_tools_execute` / `_verify_tools_done` here as its third round.

The queue is recomputed rather than read, because at this point there is
nothing to read: `verify` runs BEFORE `synthesize` in `driver.PHASES`, so the
report whose queue these verdicts must match does not exist yet, and the
verdicts are one of its inputs. The only way to dispatch against the queue
synthesize will build is to build it the same way -- `_tool_verify_queue` runs
synthesize's OWN combined pipeline over the same inputs, so the (queue_id,
finding id) pairs the driver dispatches against are byte-identical to the
ones synthesize will later try to match a verdict to. That is also why every
argument below is pinned to synthesize's own ingest call, and why a drifted pin
has cost real coverage before -- `_tool_verify_queue` names the incidents.
`_tools_include_fixtures` is the one flag both sides read, which is why
`phases/review.py` and `phases/synthesize.py` reach it here.

`_confine_claim_location` came along because this is the channel #run8
ARC-F2A was about -- a finding's `location.file` embedded verbatim in an
UNCONFINED advisor's claim. #1767 moved the rule itself down to
`scripts.claim_scope`, where the CLI advisor renderer can reach it too; the
name here is an alias of that function, kept because this module's callers and
tests spell it this way. The dependency runs one way: nothing here reads
`verify`.
"""
import json
import os

import scripts.advisory_groups as advisory_groups
import scripts.claim_scope as claim_scope
import scripts.dispatch as dispatch
import scripts.evidence as evidence
import scripts.findings_contract as findings_contract
import scripts.ingest_tools as ingest_tools
import scripts.redact as redact
# #1720: ONE owner for the enforcement posture -- the loop re-derives it
# to CHECK the dispatch request this module writes, so both sides must
# read the same function or a run can refuse itself.
import scripts.loop_batch as loop_batch
import scripts.synth.corroborate as corroborate_mod
import scripts.synth.findings as findings_mod
from scripts import read_guard_hook
from . import budget
from . import coverage
from . import engine
from . import evidence_scope
from . import requests
from . import runio
from . import tools


# Both names are ALIASES of `scripts.claim_scope`'s definitions (#1767 ARC-
# 3314534783): the CLI renderer `dispatch.render_advisor_prompts` assembled an
# advisor prompt of its own with NEITHER the confinement nor the review-root
# pin, and one rule reached from both sides is what keeps that from recurring.
# Rule 4 leaves an alias of a definition from outside the package legal and asks
# it to say why: `_tool_verify_entry` below and tests/phases/test_verify.py call
# the claim confinement by this name (`verify._render_findings` calls
# `scripts.claim_scope` directly), and the marker is compared against below.
# tests/test_claim_scope.py pins both identities.
_REDACTED_CLAIM_PATH = claim_scope.REDACTED_CLAIM_PATH
_confine_claim_location = claim_scope.confine_claim_location

def _tools_include_fixtures(manifest):
    """Whether tool-finding ingestion keeps test-fixture-corpus findings.

    ONE source of truth, shared by _tool_verify_queue (the driver's tool
    verify queue) and synthesize_execute (the --include-fixtures it forwards),
    so the driver and synthesize ingest the IDENTICAL set of tool findings.
    Fingerprint/id parity of the tool-verify queue depends on this agreement:
    if the driver ingested fixtures synthesize prunes (or vice versa),
    synthesize could queue a tool finding the driver never dispatched an
    advisor for -> unanswered -> a spurious INCONCLUSIVE.

    #1055: keyed on the explicit --include-fixtures flag ALONE. Redteam no
    longer auto-includes fixture TOOL findings -- adjudicating designed-
    vulnerable fixture CVEs (e.g. TR-010 on vulnerable-rust/Cargo.lock) burned
    verify budget to re-reject scaffolding by construction. Fixture CONTENT
    injection-hunting is unaffected: it is a review-panel job (the config's
    routing), independent of this tool-finding flag. Pass --include-fixtures
    to opt in to tool coverage of fixtures (incl. under redteam)."""
    flags = manifest.get("flags") or {}
    return bool(flags.get("include_fixtures"))

#: #3773: on the finding a tool advisor is handed, the ids of every finding its one
#: answer is for (`_covers`). Private: never part of the claim the advisor reads.
COVERS_FIELD = "_covers"


def _covers(finding):
    """The ids of every finding the answer about `finding` is for, when it leads an
    advisory group's slot (#3773), else None."""
    covers = finding.get(COVERS_FIELD) if isinstance(finding, dict) else None
    return list(covers) if isinstance(covers, list) else None


def _tool_verify_queue(review_root, manifest):
    """The tool-sourced verify-queue entries, computed EXACTLY as synthesize
    will, so their queue_ids AND finding ids match synthesize's for the same
    tool output. Returns a list of (queue_id, finding), one per advisor slot; []
    when the tool scan did not run.

    #3773: one advisory against one release, at two files or from two scanners, is
    ONE slot. `finding` is the one its advisor is handed, and carries the ids of
    every finding the answer is for (`_covers`). Any other finding is a slot of its
    own and carries none.

    Runs synthesize's OWN combined pipeline (agent findings from the cell files
    PLUS the ingested tool findings) -> prepare_for_queue -> build_verify_queue,
    then filters to is_tool_sourced entries. The full combined pipeline (not a
    tool-only slice) is what guarantees FINDING-ID parity: how tool findings are
    queued depends on the AGENT findings, since a claim that absorbs a scanner finding
    at its line takes its place, and the scanner finding is then asked about under its
    own id after every other finding has one (#3734). (Until #3731
    aggregate_tool_findings also chose its survivor for a repeated rule by the agent
    findings' loci; the survivor is the lowest line now.) synthesize's match_verdict
    enforces the finding_id echo, so a mismatched id would drop the driver's verdict
    and force the very INCONCLUSIVE this phase exists to prevent. Feeding the identical
    inputs through the identical functions makes the (queue_id, id) pair the tool
    findings carry here byte-identical to what synthesize's report exports.

    Additive only: it CALLS findings_mod.load_findings/normalize_finding,
    corroborate_mod.prepare_for_queue and evidence.build_verify_queue unchanged.
    include_fixtures/group/exclude are pinned to synthesize's main() tool-ingest
    call (group=None, and the SAME committed `exclude_paths:` globs
    `synthesize_execute` passes as `--tools-exclude`) for identity;
    _tools_include_fixtures is the value synthesize_execute forwards. #1740 fix
    round 2: `exclude_globs=None` here was that pin going stale the moment the
    committed policy reached synthesize -- this queue paid an advisor dispatch
    for every finding the report then excluded, and a queued finding the report
    does not carry is exactly the (queue_id, id) mismatch above. `target_root` is passed rather
    than derived, and stays identical for the same reason: `ingest_dir_detailed`
    derives exactly this root from the tools directory when a caller omits it
    (#1638 P09), so synthesize's own ingest of the same directory drops the same
    virtualenv findings this queue does."""
    ran = (runio._load_json(runio._pano(review_root, "tools-ran.json")) or {}).get("ran")
    tools_dir = runio._pano(review_root, "tools")
    if not ran or not os.path.isdir(tools_dir):
        return []
    tool_findings, _disp = ingest_tools.ingest_dir_detailed(
        tools_dir, None,
        exclude_globs=runio.committed_exclude_paths(review_root),
        include_fixtures=_tools_include_fixtures(manifest),
        target_root=review_root,
        # #1839: pinned to synthesize's ingest like every argument above it. An
        # inline suppression comment is honoured at the PARSE under `standard`,
        # so a queue built in the other mode would adjudicate findings the
        # report does not carry (or miss the ones it does).
        security_mode=manifest.get("security_mode", "standard"),
        allowed_outputs=tools.tool_output_receipt(
            review_root, manifest.get("run_id")))
    flags = manifest.get("flags") or {}
    # #3739: synthesis's own list, by synthesis's own function: the docs-tree policy
    # and the `--severity` floor decide which findings pair and aggregate, so a queue
    # built without them asked about findings the report does not carry. The mode,
    # the floor and the root are the ones `synthesize_execute` passes the child
    # (`--security`, `--severity`, `--root`); it passes no `--doc-paths` and no `--epss`.
    # #3868 gate run 2: one catalog for the policy and for the queue, read here and
    # refused by name if it cannot be (`runio._load_ocrdb_bundle`).
    bundle = runio._load_ocrdb_bundle()
    try:
        findings, _doc_policy, _catalog = findings_mod.prepared_list(
            runio._findings_files(review_root), tool_findings,
            manifest.get("security_mode", "standard"), flags.get("severity"),
            root=review_root, bundle=bundle)
    except ValueError as exc:
        raise runio.DriverError("the run's --severity is not a severity level: %s"
                                % redact.redact_diagnostic(str(exc), 200)) from exc
    # Match synthesis before fingerprinting, at the point synthesis does it (after the
    # policy and the floor, which read a finding as it was written): a redacted agent
    # finding changes the combined queue's ordering and therefore its max-verify cut
    # (#1660).
    #
    # The REVIEWERS' findings only, as before #3739. Synthesis redacts the scanner
    # findings as well, and here they are left as ingested on purpose: the finding in
    # this queue is what the tool advisor is handed, and its `location.file` is the
    # file the advisor is scoped to. A scanner finding whose path or rule id itself
    # reads as a credential (`src/ghp_....py`) therefore still gets one queue id here
    # and another in the report, and reads as unanswered. That fails closed, and is
    # left so: redacting here would hand the advisor a path that names no file.
    findings = [finding if evidence.is_tool_sourced(finding) else redact.redact_tree(finding)
                for finding in findings]
    prepared, _integration = corroborate_mod.prepare_for_queue(findings, bundle)
    # #18: match synthesize's --max-verify DEFAULT (None = uncapped), not a
    # hardcoded 100. build_verify_queue caps the COMBINED queue and this method
    # only then filters to tool-sourced entries -- so a 100 cap, with agent
    # findings sorting first, STARVES tool findings (run-7: synthesize queued 36
    # tool findings, this dispatched only 6, leaving 30 permanently unanswered and
    # making tool_confirmed:0 an artifact, not a measurement). The docstring above
    # promises this queue is "computed EXACTLY as synthesize will" -- so it must
    # take the same default. Uncapped unless the operator passes --max-verify
    # (AGT-679033153 made that flag reachable; before it, this was None on every
    # real run by construction, so the cap existed only for tests).
    max_verify = flags.get("max_verify")
    queue, _cut = evidence.build_verify_queue(prepared, max_verify=max_verify,
                                              bundle=bundle)       # #3878
    return [(e["queue_id"],
             dict(e["finding"], **{COVERS_FIELD: list(e["covers"])}) if "covers" in e
             else e["finding"])
            for e in evidence.slots(queue) if evidence.is_tool_sourced(e["finding"])]

def _tool_verdict_out_file(review_root, queue_id):
    """Where a tool finding's advisor verdict lands: verdicts/<queue_id>.json --
    the SAME directory the cell verdict bundles use, but a single-verdict file
    keyed by queue_id (synthesize's evidence.load_verdicts_detailed picks it up;
    load_verdict_bundles skips it as not-a-bundle)."""
    return os.path.abspath(runio._pano(review_root, "verdicts", "%s.json" % queue_id))

def _tool_lift_out_file(review_root, queue_id):
    """Where a lift's reply lands (#3231 A2): `verdicts/lift/<queue_id>.json`. The
    first verdict keeps `verdicts/<queue_id>.json`, so the lift entry is not born done
    (`persist.is_done` reads ITS out_file), and a lift that never answers -- killed,
    refused, interrupted -- leaves the first answer and its `missing_evidence` standing."""
    return os.path.abspath(runio._pano(review_root, "verdicts", _lift_dir(),
                                       "%s.json" % queue_id))


def _lift_dir():
    from . import persist        # persist -> verify -> here: read at call time
    return persist.LIFT_DIR


def _valid_verdict_at(path, finding_id=None, covers=None):
    try:
        with open(path, encoding="utf-8") as fh:
            data = evidence.load_json_tolerant(fh.read())
    except (OSError, ValueError):
        return False
    return (isinstance(data, dict)
            and str(data.get("verdict", "")).upper() in evidence.VERDICT_VALUES
            and not findings_contract.schema_version_defect(data)   # #2104
            and (finding_id is None
                 or echo_matches({"finding_id": finding_id, "covers": covers}, data)[0]))


def echo_matches(entry, data):
    """(ok, reason): does a tool-advisor reply echo the finding its entry asked about (#3235)?

    Synthesize's `match_verdict` refuses a verdict that echoes another finding, so accepting one
    here only lost the retry: it read as done, was never re-dispatched, and the finding ended
    unanswered. An entry from a request written before the entry carried `finding_id` is not
    checked; `match_verdict` still is."""
    expected = entry.get("finding_id")
    echoed = data.get("finding_id") if isinstance(data, dict) else None
    if expected is not None and (echoed is None or str(echoed) != str(expected)):
        return False, "verdict echoes finding_id %s, expected %s" % (
            redact._reason_repr(echoed), redact._reason_repr(expected))
    # #3773: an advisory group's answer names every finding it is for, as
    # `match_verdict` will require. The reason is fixed text: it echoes no id.
    defect = evidence.covers_defect(entry.get("covers"), data)
    return (False, "verdict " + defect) if defect else (True, "")


def _promote_lifts(review_root, queue_ids):
    """Move every landed lift reply over its first verdict, atomically (`os.replace`).

    The second answer is the one asked with the evidence the first said it lacked, so
    it is the verdict -- a CONFIRMED, a REJECTED, or a second NEEDS_MORE_INFO that then
    stands. A lift file that is not a valid verdict is never promoted (`write_reply`
    writes none, so this is only a hostile or truncated leftover). Idempotent: a crash
    between landing and promoting promotes on the next pass."""
    for qid in queue_ids:
        lift = _tool_lift_out_file(review_root, qid)
        if os.path.isfile(lift) and _valid_verdict_at(lift):
            # #3740: the second ask has ended, and the move puts its file back where it
            # was when the ask was handed out. Said first: stopped between the two, the
            # next pass still promotes; the other way round it would ask a third time.
            budget.handouts_ended(review_root, [{"id": TOOL_ENTRY_PREFIX + qid}])
            os.replace(lift, _tool_verdict_out_file(review_root, qid))


def _unpromoted_lift(review_root, queue_id):
    return _valid_verdict_at(_tool_lift_out_file(review_root, queue_id))


def _tool_verdict_done(review_root, queue_id, finding=None):
    """A tool-finding verdict is settled once verdicts/<queue_id>.json parses as
    a single-verdict file synthesize will load -- a dict carrying a valid verdict
    value. Mirrors evidence.load_verdicts_detailed's own acceptance test (tolerant
    parse, VERDICT_VALUES), so 'done' means 'synthesize will match it', and a
    truncated/garbled return re-dispatches rather than reading as done. With `finding`, the
    verdict must also echo its id (#3235), exactly as `match_verdict` will require."""
    return _valid_verdict_at(_tool_verdict_out_file(review_root, queue_id),
                             None if finding is None else str(finding.get("id")),
                             _covers(finding))

# The tool advisor's entry id prefix, one spelling for the entry built here and
# for `verify._dispatch_key`, which reads its budget key back off a dispatched id.
TOOL_ENTRY_PREFIX = "verify-tool-"


# #3231 A1: what the tool advisor may read BESIDES its claim's review cell, and the
# wording that tells it what to do when even that is not enough (A2).
_CLOSURE_HEADING = "Evidence granted beyond this claim's review cell (bounded closure)"
_CLOSURE_BLOCK = (
    "%s\n"
    "Besides the files of the review cell the claim came from, your Read and Grep may "
    "reach these: the files the claim names and the cited file's one-hop in-repo "
    "imports%s. If you need a file that is in neither, return NEEDS_MORE_INFO and list "
    "it in `missing_evidence`: the driver grants the files you name once, and asks "
    "you again.\n\n%s\n\n")
_LIFTED = (", plus the files your previous answer listed in `missing_evidence` -- this "
           "is that second ask, and there is no third")


def _tool_lift(review_root, queue_id):
    """The paths a tool advisor's NEEDS_MORE_INFO named in `missing_evidence`, when one
    re-dispatch is owed for them (#3231 A2), else None.

    Owed while the item has spent EXACTLY one dispatch, charged to its own #3185
    budget. That count is the whole of the state: the lift's dispatch makes it two, so
    it is never owed twice, and an interrupt that refunds the lift
    (`persist.rollback_markers`) makes it one again, so an interrupted lift is owed
    again rather than lost. An item whose first dispatch came back unusable has spent
    a second dispatch on its retry, so it gets no lift even with budget left
    (`_MAX_VERIFY_ATTEMPTS` is 3).

    #3740: and owed still while the lift's own dispatch, the second, is handed out and
    has not ended. Planned and then not launched (a run stopped at its budget cap), or
    re-entered by a session before the second answer landed, the count read two and the
    lift was dropped with its dispatch charged and never run."""
    try:
        with open(_tool_verdict_out_file(review_root, queue_id), encoding="utf-8") as fh:
            data = evidence.load_json_tolerant(fh.read())
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict):
        return None
    named = evidence.scope_limited_paths(evidence._agent_verdict(data))
    from . import verify
    key = "tool/%s" % queue_id
    spent = verify._verify_attempts_key(review_root, key)
    if not named or not (spent == 1 or (
            spent == 2 and budget.outstanding(review_root, verify._BUDGET + key))):
        return None
    return named


def _relative_names(review_root, names):
    """The advisor names files as the absolute paths its prompt showed it; a name
    inside the review root becomes repo-relative, one outside it is dropped."""
    root = os.path.realpath(review_root)
    out = []
    for name in names:
        name = name.strip()
        if os.path.isabs(name):
            real = os.path.realpath(name)
            if not real.startswith(root + os.sep):
                continue
            name = os.path.relpath(real, root)
        out.append(name)
    return out


def _tool_closure(review_root, finding, cell_abs, lift=None):
    """`(extra repo paths, ambiguous names)` for one tool advisor (#3231 A1/A2): the
    backup round's bounded closure for this ONE claim (`evidence_scope.closure`,
    capped at `evidence_scope.CAP`), then the files a NEEDS_MORE_INFO named, each
    resolved, confined and capped by the same resolver, minus what the cell already
    grants. A name that means several files is granted as none of them and disclosed."""
    rel = [os.path.relpath(f, review_root) for f in cell_abs]
    ambiguous: list = []
    # #3747: first, the lock and manifests the first-party proof read for this
    # advisory (an own-package advisory the proof did not mark is asked of an
    # advisor, who must be able to read what the identity rests on).
    paths = evidence_scope.identity_paths(review_root, finding)
    paths += evidence_scope.closure(review_root, finding, rel, unresolved=ambiguous)
    if lift:
        paths += evidence_scope.resolve_names(
            review_root, _relative_names(review_root, lift), rel, ambiguous)
    seen, extras = set(cell_abs), []
    for path in paths:
        full = os.path.abspath(os.path.join(review_root, path))
        if full not in seen:
            seen.add(full)
            extras.append(path)
    return extras, ambiguous


def _lift_owed(review_root, queue_id, finding):
    """`_tool_lift`'s names, but only when they would GRANT something the first ask did
    not have: a name that resolves to nothing new, or only to an ambiguity, earns no
    second launch, because the second answer could see no more than the first."""
    lift = _tool_lift(review_root, queue_id)
    if not lift or not isinstance(finding, dict):
        return None
    # #3772 (C6): a finding located outside the scan mount is granted no files in any
    # round (`_tool_verify_entry`), so a second launch could see no more than the first.
    if evidence.located_outside(finding):
        return None
    located = (finding.get("location") or {}).get("file") if isinstance(
        finding.get("location"), dict) else None
    loc = _confine_claim_location(review_root, finding["location"]) if located else None
    cell = coverage.group_files_containing(
        review_root, loc.get("file") if loc and loc.get("file") != _REDACTED_CLAIM_PATH
        else None)
    if not cell:
        return None
    claim = dict(finding, location=loc) if loc else finding
    before = set(_tool_closure(review_root, claim, cell)[0])
    after = set(_tool_closure(review_root, claim, cell, lift)[0])
    return lift if after - before else None


def _tool_exhausted(review_root, queue_id):
    """#3185: this tool item has spent verify's dispatch budget (`verify` owns
    it; imported here at call time because `verify` imports this module)."""
    from . import verify
    return verify._verify_exhausted(review_root, "tool/%s" % queue_id)

def _tool_verify_entry(review_root, manifest, queue_id, finding, host, lift=None):
    """One per-finding advisor (advisor.md) dispatch entry for a tool finding.

    Return-persist by construction: advisor.md is Read/Grep/Glob only (no Write),
    so the advisor RETURNS a verdict JSON and the HOST writes it to out_file --
    `delivery: return_json` flags that, exactly like the scout/setup-scan
    return-persist entries. Reuses render_prompt('advisor.md', {claim_json}) and
    the repo-root pin from dispatch.render_advisor_prompts. NO run_id echo line:
    the driver writes no verify-queue.json, so synthesize's verdict_run_id is None
    and match_verdict binds on the finding_id echo alone."""
    out_file = (_tool_lift_out_file(review_root, queue_id) if lift
                else _tool_verdict_out_file(review_root, queue_id))
    # #run8 ARC-F2A: confine the tool finding's location too -- _tool_verify_entry
    # embeds the whole finding dict verbatim into the unconfined advisor's claim.
    covers = _covers(finding)
    if isinstance(finding, dict):
        # The controller's own carriers are not part of the claim (#3773).
        finding = {key: value for key, value in finding.items()
                   if key not in (COVERS_FIELD, advisory_groups.GROUP_FIELD,
                                  advisory_groups.LABEL_FIELD)}
    safe_finding = finding
    if isinstance(finding, dict) and isinstance(finding.get("location"), dict):
        safe_finding = dict(finding)
        safe_finding["location"] = _confine_claim_location(review_root, finding["location"])
    # #2074: the title is tool text about the target -- bounded and inert, as
    # verify's own claims render theirs (runio.capped_title).
    if isinstance(safe_finding, dict) and "title" in safe_finding:
        safe_finding = dict(safe_finding, title=runio.capped_title(safe_finding["title"]))
    claim = json.dumps(safe_finding, indent=2, ensure_ascii=False)
    prompt = dispatch.render_prompt("advisor.md", {"claim_json": claim}, host)
    prompt = claim_scope.root_pin_paragraph(review_root) + prompt
    prompt = tools.partial_audit_note(review_root, safe_finding) + prompt
    prompt = dispatch.covers_paragraph(covers) + prompt
    host_ev = runio.host_evidence(review_root)
    enforced = loop_batch.expected_enforced(review_root, host)
    # #1344 F4 (a): derived, not a literal -- advisor.md grants no Write, so
    # requests.delivery always answers "return_json" with no preamble here,
    # but the derivation is the one this module shares with the two
    # write-capable builders rather than a copy that could drift from it.
    mode, prefix = requests.delivery(host, host_ev, "advisor.md", out_file)
    # R-P5-2: the tool finding carries no group by construction, so its scope
    # is found by reverse-looking-up the cell containing its file. A redacted
    # (hostile/escaping) location confines to nothing rather than to the
    # redaction placeholder string.
    located = None
    if isinstance(safe_finding, dict) and isinstance(safe_finding.get("location"), dict):
        located = safe_finding["location"].get("file")
    if located == _REDACTED_CLAIM_PATH:
        located = None
    # #3772: a finding the scanner located OUTSIDE the scan mount (`uri_base`) names a
    # file that is not the review root's, whatever its `location.file` is spelled. The
    # review root's file of that name, and its review cell, are not its evidence: the
    # advisor would judge it against a lock or source the scanner never named, and a
    # confirmed HIGH gates. It is granted nothing, and so answers NEEDS_MORE_INFO.
    if isinstance(safe_finding, dict) and evidence.located_outside(safe_finding):
        located = None
    abs_files = coverage.group_files_containing(review_root, located)
    # #3231 A1/A2: the cell, plus the claim's bounded closure, plus (once) what a
    # NEEDS_MORE_INFO named -- recorded in the prompt, so the advisor knows its fence.
    extras, ambiguous = (_tool_closure(review_root, safe_finding, abs_files, lift)
                         if abs_files else ([], []))
    if extras or ambiguous:
        prompt = _CLOSURE_BLOCK % (
            _CLOSURE_HEADING, _LIFTED if lift else "",
            runio._abs_file_list(review_root, extras)
            + evidence_scope.disclosure(ambiguous)) + prompt
        abs_files = abs_files + runio._abs_files(review_root, extras)
    entry_id = "%s%s" % (TOOL_ENTRY_PREFIX, queue_id)
    entry = {"id": entry_id,
            "agent": dispatch.registered_agent_name("advisor.md") if enforced else None,
            "enforced": enforced, **requests.bound_policy(host, "advisor", manifest),
            "prompt": requests.entry_marker(entry_id) + prefix + prompt,
            "marker": read_guard_hook.marker_line(entry_id),
            "out_file": out_file, "finding_id": str(finding.get("id")),
            "scope": requests.scope(files=abs_files)}
    if covers is not None:
        entry["covers"] = list(covers)
    if mode:
        entry["delivery"] = mode
    return entry

def _verify_tools_execute(review_root, manifest, host):
    """Emit the tool-finding verify checkpoint when any tool finding still lacks
    a verdict; None when every tool finding is verified (or none exist). Runs as
    a round of the verify phase after primary/backup cells."""
    queue = _tool_verify_queue(review_root, manifest)
    _promote_lifts(review_root, [qid for qid, _f in queue])        # #3231 A2: a landed lift
    pending = [(qid, f, lift) for qid, f in queue
               for done in [_tool_verdict_done(review_root, qid, f)]
               for lift in [_lift_owed(review_root, qid, f) if done else None]
               if (lift or not done) and not _tool_exhausted(review_root, qid)]
    if not pending:
        return None
    entries = [_tool_verify_entry(review_root, manifest, qid, f, host, lift)
               for qid, f, lift in pending]
    from . import verify
    verify._charge_verify_dispatch(review_root, entries)          # #3185, at dispatch
    req, sha = requests.write_dispatch_request_bound(
        review_root, manifest["run_id"], "verify", "tools", entries)
    return engine.PhaseResult(kind="checkpoint", checkpoint="verify", group="tools",
                       dispatch_request=req, request_sha256=sha,
                       message="verify: %d tool advisor(s)" % len(entries))

def _verify_tools_done(review_root, manifest):
    # #3185: an item that spent its budget is done; its finding stays unanswered.
    # #3231 A2: an owed `missing_evidence` re-dispatch holds the round open.
    # A landed lift not yet promoted holds it open too, so `_verify_tools_execute` runs
    # and promotes it before synthesize reads `verdicts/`.
    return all(not _unpromoted_lift(review_root, qid)
               and ((_tool_verdict_done(review_root, qid, f) and not _lift_owed(review_root, qid, f))
                    or _tool_exhausted(review_root, qid))
               for qid, f in _tool_verify_queue(review_root, manifest))

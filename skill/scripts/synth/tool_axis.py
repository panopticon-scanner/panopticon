"""The tool axis: the runner's tools-manifest, and the reconciliation that
turns it plus the dispatch plan into `meta.coverage` / `meta.integrity`.

Split out of `synth/plan.py` when that module reached the 700-line ceiling
(#1701). The two halves of the old module answer different questions and are
now separate: `plan.py` is the DISPATCH-plan side (group definitions, fan-out
accounting, coverage cells, out-of-scope, the run-folder loaders), this is the
TOOL side (the manifest and its two FATAL checks, the per-adapter dispositions,
what coverage was and was not certified). They meet in `reconcile`, which takes
a `plan.PlanInputs` and a `ToolAxis` and returns the `Reconciled` sections the
report is assembled from.

A mutual pair with `plan.py` -- this module reads `derive_tool_policy_mode`
(the posture the dispatch plans declare) and `plan.py` reads
`tools_ran_from_dispositions` -- which is safe for the reason `phases/`'s three
pairs are: layout rule 1 means every reference is a module attribute read at
CALL time, never a name bound from a half-initialized sibling at import time.
"""
from dataclasses import dataclass, field
import errno
import os
import sys

import scripts.advisory_data as advisory_data
import scripts.app_trace as app_trace
import scripts.groups_schema as groups_schema
import scripts.inert as inert
import scripts.ingest_tools as ingest_tools
import scripts.native_unparsed as native_unparsed
import scripts.redact as redact
import scripts.tools_image as tools_image
import scripts.tools_manifest as tools_manifest
from scripts.tools import EXECUTES_TARGET_BUILD
from . import artifacts as artifacts_mod
from . import coverage_io as coverage_io
from . import integrity as integrity_mod
from . import plan as plan_mod
from . import repair as repair_mod
from . import validate_schema as validate_schema_mod

class ToolManifestError(ValueError):
    """A stale or foreign tool manifest cannot be used for synthesis."""


LISTING_FAILURE_MAX = 400
LISTING_ERROR_MAX = 120      # of the 400: the error is kept whole, the path is cut


def listing_failure(tools_dir, error):
    """Why the tools directory could not be listed, for the report and stderr (#3766).

    `error` is the one `ingest_tools.list_tools_dir` met, at the open or while the
    entries were read. The directory's name is the caller's and the target's to
    choose, so the reason is redacted, spelled on one line (`inert.inert_spelling`:
    a newline in the name would otherwise start a line of its own on stderr and in
    the summary) and bounded. The bound cuts the PATH: a long path ahead of the error
    would otherwise leave a reason that names a directory and no failure."""
    why = _one_line(error.strerror or type(error).__name__, LISTING_ERROR_MAX)
    return "%s: %s" % (
        _one_line(tools_dir, LISTING_FAILURE_MAX - len(why) - 2), why)


def _one_line(text, limit):
    """`text` redacted, spelled on one line, and cut to `limit` characters."""
    return inert.inert_spelling(redact.redact_diagnostic(str(text), limit))[:limit]


@dataclass(frozen=True)
class ToolAxis:
    """The tool layer's own accounting (WS-0 S2). `tools_ran` None means
    --tools-dir was not supplied, and build_executing_tools is inferred from
    the findings; an empty set asserts "no build-executing tool ran" (the
    inversion #450 was about). `manifest` is the runner's deterministic
    tools-manifest (#1031); `ingested_paths` the findings-file list main()
    ingested (reconcile_findings_files' own term), which audit_floor_cells
    reads for the cells present."""
    policy_mode: str | None = None
    tools_ran: set | None = None
    dispositions: dict | None = None
    manifest: dict | None = None
    ingested_paths: list | None = None
    # #1644: why an EXISTING manifest could not be read, or None. Absent and
    # corrupt are different facts and only one of them is an integrity failure.
    manifest_invalid: str | None = None
    unbound_outputs: list | None = None
    suppressed: dict | None = None   # {reason: count} source-scope drops
    # #1701/#3269 G4: source-scope drops this run's GATE must still count -- non-empty
    # only under `--security redteam`. Carried beside `suppressed` rather than
    # inside it because they answer different questions: that one is what the
    # report DISCLOSES, this is what certification COUNTS. Never merged into
    # the report's findings body; `reconcile` hands it to `grade_report`.
    gated_suppressed: list | None = None
    # #1740 fix round 2: `{globs, count}` -- the operator/committed exclusion
    # POLICY this ingest ran under. Not a suppression: these findings were
    # never candidates for any gate in any mode, which is exactly why the
    # policy that removed them has to be published beside the two tallies that
    # are.
    excluded: dict | None = None
    # New fields go LAST: a caller that builds the axis positionally keeps every
    # argument in the field it had on main.
    # #3766: why the tools directory this run was given could not be listed, or None.
    dir_unlistable: str | None = None
    # #3766 (owner ruling, no run id, no certification): this call was given a tools
    # directory that is there and no run id to bind it. False for a caller that
    # builds the axis itself, which reads as on main.
    run_unbound: bool = False
    # #3785 (coordinator ruling): this call was given a tools directory that is NOT there.
    # With a manifest that selected scanners, every selected one is lost coverage, as
    # the CI gate already has it (`test_missing_tools_dir_fails_coverage`). False for
    # a caller that builds the axis itself.
    dir_absent: bool = False

    @classmethod
    def manifest_state(cls, args, run_dir):
        """Load the manifest before ingest and return it, its error, and receipt."""
        manifest, manifest_invalid = None, None
        allowed_outputs = None
        tm_path = os.path.join(run_dir, "tools-manifest.json")
        # `lexists`, not `isfile` (fix round 2 L1): `isfile` asks "is a REGULAR
        # file", so a directory, a dangling symlink or a link to /dev/null at
        # this target-writable path answered "no manifest" and took the
        # permissive scout-derived branch -- the carve-out F1 closed for regular
        # files, reachable again by leaving something that is not one. `lexists`
        # asks the question this branch means ("is there anything here"), and
        # the bounded reader rejects nonregular files and symlinks with a named reason.
        # #3785: and an `lstat` that fails for any reason but "nothing there" is not
        # "nothing there". `lexists` answered False on EACCES or EIO, so a manifest
        # recording a scanner `missing` was skipped and the run certified.
        try:
            os.lstat(tm_path)
            present = True
        except (FileNotFoundError, NotADirectoryError):
            present = False
        except OSError as exc:
            present = False
            manifest_invalid = ("tools-manifest.json could not be examined (%s)"
                                % (errno.errorcode.get(exc.errno or 0) or type(exc).__name__))
        if present:
            try:
                tm = artifacts_mod.read_json(tm_path)
            except (OSError, ValueError) as exc:
                manifest_invalid = "tools-manifest.json is unreadable: %s" % exc
            else:
                if isinstance(tm, dict):
                    manifest = tm
                else:
                    manifest_invalid = ("tools-manifest.json is not a JSON object "
                                        "(%s)" % type(tm).__name__)
        if manifest is not None:
            # #17: never certify against a foreign/stale manifest. A 5.1 manifest
            # carries schema_version; its run_id (when the runner stamps it) must
            # match this run. Either mismatch is a loud error, not a silent fallback.
            if "schema_version" not in manifest:
                raise ToolManifestError("FATAL (#17): tools-manifest at %s lacks schema_version — it "
                         "looks like a pre-5.1 flat manifest from another run; refusing "
                         "to certify against it. Re-run the tools phase." % tm_path)
            mrid = manifest.get("run_id")
            if args.run_id and mrid and mrid != args.run_id:
                raise ToolManifestError("FATAL (#17): tools-manifest run_id %r != this run %r (at %s) — "
                         "refusing to certify against another run's manifest."
                         % (mrid, args.run_id, tm_path))
            # #1692: `selected` is the whole of what this manifest is FOR --
            # reconcile derives `tools_absent` from it, and certification from
            # that. A manifest with no `selected` key at all read as "the runner
            # selected nothing", so `{"schema_version": 1}` -- a shape needing no
            # corruption, only omission, in a target-writable file -- certified a
            # run on which zero scanners ran: nothing missing, every scout request
            # demoted to non-gating `requested_unavailable`, gate PASS, rc 0. A
            # manifest the runner writes always carries the key, even when it
            # selected nothing, so its absence is the READ failing, which is
            # #1644's case and gets #1644's treatment.
            #
            # A non-list `selected` is the same failure with a louder symptom:
            # `ingest_tools.lost_required_coverage` iterates it, so
            # `"selected": "semgrep"` published six one-letter tool names into
            # `divergence.tools`. Nothing here repairs the value -- a selection
            # nobody can read has no honest repair, and inventing one would be
            # certifying against a set the runner never wrote.
            if not isinstance(manifest.get("selected"), list):
                manifest_invalid = ("tools-manifest.json declares no `selected` "
                                    "list (%s)" % type(manifest.get("selected")).__name__)
                manifest = None
            else:
                # #3785: and every list in it holds tool names. `"missing": [{}]`
                # ended synthesis in a TypeError (`set()` of a dict), exit 1.
                for key in ("selected", "produced", "missing", "excluded_scope"):
                    value = manifest.get(key, [])
                    if not (isinstance(value, list)
                            and all(isinstance(name, str) and name for name in value)):
                        manifest_invalid = ("tools-manifest.json `%s` is not a list of "
                                            "tool names" % key)
                        manifest = None
                        break
        # #3197: never on `--tools-skipped`, whose missing receipt is the operator's
        # `--no-tools`, not a failed read -- or every clean `--no-tools` run de-certifies.
        receipt_required = bool(getattr(args, "run_id", None)
                                and getattr(args, "tools_dir", None)
                                and not getattr(args, "tools_skipped", False))
        if manifest is not None:
            try:
                allowed_outputs = tools_manifest.output_receipt(
                    manifest,
                    expected_run_id=(getattr(args, "run_id", None)
                                     if receipt_required else None),
                    required=receipt_required)
            except ValueError as exc:
                manifest_invalid = "tools-manifest.json output receipt invalid: %s" % exc
                allowed_outputs = ()
        elif receipt_required and manifest_invalid is None:
            manifest_invalid = "tools-manifest.json has no output receipt"
            allowed_outputs = ()
        elif manifest_invalid:
            allowed_outputs = ()
        if manifest_invalid:
            print("synthesize: %s -- tool output and coverage cannot be bound "
                  "to this run, so tool coverage is NOT certified."
                  % manifest_invalid, file=sys.stderr)
        return manifest, manifest_invalid, allowed_outputs

    @classmethod
    def load(cls, args, run_dir, plan_lists, dispositions, tools_ran, suppressed=None,
             gated_suppressed=None, excluded=None, manifest_state=None,
             unbound_outputs=None, listing=None):
        """Build the tool axis from one manifest state and one bounded ingest.

        `listing` is the look at the tools directory that ingest read from; a caller
        with none to share gets this method's own, because "nobody looked" is not
        "not there"."""
        if manifest_state is None:
            manifest_state = cls.manifest_state(args, run_dir)
        manifest, manifest_invalid, _allowed_outputs = manifest_state
        tools_dir = getattr(args, "tools_dir", None)
        if listing is None and tools_dir:
            listing = ingest_tools.list_tools_dir(tools_dir)
        there = listing is not None and not listing.missing
        unlistable = None
        if there and listing.error is not None:
            unlistable = listing_failure(tools_dir, listing.error)
        # #3766 (owner ruling): NO RUN ID, NO CERTIFICATION. A tools directory that is
        # there -- listed or not -- on a call that is not `--tools-skipped` and names
        # no run (absent, or the "" the driver threads for a run manifest without
        # one) holds output nothing binds to this call. A manifest beside it is as
        # unbound as the captures, and every rule that let one excuse a requirement
        # was a way to certify over a directory anyone could have filled. Findings
        # are still ingested and `reconcile` still says what was produced, failed or
        # absent; the call just never certifies. A directory that was not given or
        # is not there says nothing, as on main.
        run_unbound = (there and not getattr(args, "run_id", None)
                       and not getattr(args, "tools_skipped", False))
        if run_unbound:
            print("synthesize: no run id binds the tools directory's output to this "
                  "call, so tool coverage is NOT certified (a driver run passes "
                  "--run-id).", file=sys.stderr)
        if unlistable:
            print("synthesize: the tools directory cannot be listed (%s) -- no scanner "
                  "output in it was read, so tool coverage is NOT certified."
                  % unlistable, file=sys.stderr)
        return cls(policy_mode=plan_mod.derive_tool_policy_mode(plans=plan_lists),
                   tools_ran=tools_ran, dispositions=dispositions, manifest=manifest,
                   ingested_paths=args.files, manifest_invalid=manifest_invalid,
                   dir_unlistable=unlistable, run_unbound=run_unbound,
                   dir_absent=bool(tools_dir and listing is not None and listing.missing
                                   and not getattr(args, "tools_skipped", False)),
                   unbound_outputs=list(unbound_outputs or []),
                   suppressed=suppressed,                     # #1578
                   gated_suppressed=list(gated_suppressed or []),   # #1701
                   excluded=excluded)                          # #1740 round 2


@dataclass(frozen=True)
class Reconciled:
    """reconcile()'s result: the `meta.coverage` and `meta.integrity` sections
    plus the plan-derived facts certification needs."""
    coverage: dict
    integrity: dict
    integrity_ok: bool
    panels_incomplete: set
    tools_absent: list
    cell_audit: dict
    groups_meta: list
    # #1646: what the adapters refused to hand their scanners, off the runner's
    # manifest and repaired at that read. Beside `coverage` rather than inside
    # it: `meta.coverage` accounts for which ADAPTERS produced output, and this
    # says one of them produced a PARTIAL answer. `{}` on a run with no
    # manifest -- nothing measured, which is not "nothing was dropped".
    tools_sanitized: dict = field(default_factory=dict)
    # #1645: what egress each scanner was given, off the same manifest and
    # repaired at the same read. Beside `coverage` for the same reason as
    # `tools_sanitized`: coverage says which adapters PRODUCED output, and this
    # says what one of them could reach while doing it.
    tools_network: dict = field(default_factory=dict)
    tools_network_excluded: dict = field(default_factory=dict)
    # #3270: the tools image's identity and docker's app record, repaired at
    # the read (the manifest is target-writable). None / [] with no manifest.
    tools_image: dict | None = None
    tools_apps: list = field(default_factory=list)
    # #1644: why this run's tools-manifest could not be read, or None. Carried
    # beside `integrity` (which also publishes it) the way `integrity_ok` is:
    # certification takes it as an input, and must not have to read a section.
    tools_manifest_invalid: str | None = None
    # #3269 SCA: measured dependency surface with no dedicated adapter output.
    dependency_audit_gap: bool = False
    # #3611: why native parser-gap targeted review cannot certify, or None.
    native_unparsed_gap: str | None = None
    # #1701/#3269 G4: source-scope drops this run's gate counts anyway (redteam
    # only; `[]` in every other mode). Beside `coverage` like the two blocks
    # above and for the same reason: `meta.coverage` is what the report SAYS,
    # and this is a population certification consumes but never publishes.
    gated_suppressed: list = field(default_factory=list)
    # #3548: the per-group coverage records, as `coverage_io.load_coverage_files` read them.
    # `health_basis` reads what a committed `panels:` / `exclude:` changed off them.
    coverages: list = field(default_factory=list)


def tools_ran_from_dispositions(dispositions):
    """Adapters whose run is worth COVERAGE CREDIT (status ok or empty).

    A 'failed' adapter (0-byte / unparseable / no registered adapter) is
    excluded, so build_executing_tools can never name an adapter that ran
    empty. This is the repair of #450's residual weakness and the core of #456.

    #1335: 'noscan' is excluded too. An adapter that scanned zero files ran
    without covering anything, and naming it in `tools_ran` is the report
    asserting coverage it does not have. Use `tools_produced_from_dispositions`
    for the different question of which adapters actually cost a dispatch.
    """
    return {name for name, d in dispositions.items()
            if d.get("status") in ("ok", "empty")}


def tools_produced_from_dispositions(dispositions):
    """Adapters that ran and produced a parseable document -- 'noscan' included.

    #1335 split this from `tools_ran_from_dispositions`, which had been asked
    two questions at once. A no-op semgrep provided no coverage but did consume
    a dispatch, so the cost ledger must still count it; crediting coverage and
    counting spend are not the same set.
    """
    return {name for name, d in dispositions.items()
            if d.get("status") in ("ok", "empty", "noscan")}


def tools_dispatched_from_dispositions(dispositions):
    """Registered adapters whose scanner ran this run: every one with a disposition,
    `failed` included (#3785). What the dispatch ledger counts. A scanner whose
    capture could not be read still cost its run; `tools_produced_from_dispositions`
    left it out, so `meta.cost` counted two dispatches for three scanners that ran.
    A file with no registered adapter is not a scanner and is not counted."""
    return {name for name, d in dispositions.items()
            if name in ingest_tools.ADAPTERS and isinstance(d, dict) and d.get("status")}


def _merged_tallies(tallied, extra):
    """Two `{segment: count}` tallies in one dict, BEFORE the boundary repair
    (#1839 review round 1 N2): the scan-side keys have to cross the same bound
    and the same type check as the finding-side ones.

    A non-dict `tallied` is handed on untouched, so the repair still announces
    and drops it rather than this function swallowing the fact. A malformed COUNT
    under a key the scan side also uses is replaced rather than added to: the
    scan-side row is a disclosure, and losing it to a row that was going to be
    dropped anyway is the silence this change exists to remove.
    """
    if not isinstance(tallied, dict):
        return tallied
    out = dict(tallied)
    for segment, count in (extra or {}).items():
        base = out.get(segment)
        if isinstance(base, int) and not isinstance(base, bool) and base >= 0:
            count += base
        out[segment] = count
    return out


def _unusable(dispositions):
    """Registered adapters whose capture ingest read and could not use, sorted.

    Ingest gives every `.json`/`.sarif` with no registered adapter a `failed`
    disposition too ("no registered adapter"): the report this command wrote into the
    directory, a stray manifest, a note. Those are disclosed in `adapters` and are
    not scanner output, so they are not lost coverage."""
    return sorted(name for name, d in (dispositions or {}).items()
                  if isinstance(d, dict) and d.get("status") == "failed"
                  and name in ingest_tools.ADAPTERS)


def _unselected(tools):
    """Why this run's manifest cannot be believed about what it selected, or None.

    #3842 (gate run 1): `security_gate` refuses a capture from a scanner the manifest
    neither selected nor set aside as out of scope ("unexpected scanner output"),
    whatever the capture holds. The runner writes captures for the scanners it
    selected and for no others, so a manifest that binds one more is not the record
    of a run. Synthesis took such a capture's findings and asked nothing: with
    `selected: [bandit]` and a Trivy capture in the receipt, a Trivy capture that
    could not be read left a clean, certified scan. The same check is applied here,
    to the captures ingest read. A registered adapter's, as everywhere on this
    axis: a file with no adapter is not scanner output. The names are our own
    adapters' names."""
    if tools.tools_ran is None or not isinstance(tools.manifest, dict):
        return None     # no ingest ran, or there is no selection to hold a capture to
    known = (set(validate_schema_mod.string_list(tools.manifest.get("selected")))
             | set(validate_schema_mod.string_list(tools.manifest.get("excluded_scope"))))
    unselected = sorted(name for name in (tools.dispositions or {})
                        if name in ingest_tools.ADAPTERS and name not in known)
    if not unselected:
        return None
    return ("tools-manifest.json binds output from a scanner it did not select: %s"
            % ", ".join(unselected))


def reconcile(plan, tools, resolved, run=None):
    """The plan-reconciliation cluster (WS-0 S2): meta.coverage and
    meta.integrity from the dispatch plan, the tool layer and the resolved
    findings (verdict stats, tool axis, ocrdb coverage).

    `run` is the RunConfig. Optional so a caller that predates it still
    reconciles."""
    planned = (plan.fan_out or {}).get("planned") or {} if isinstance(plan.fan_out, dict) else {}
    executed = (plan.fan_out or {}).get("executed") or {} if isinstance(plan.fan_out, dict) else {}
    panels_incomplete = {p for p, n in planned.items() if executed.get(p, 0) < n}
    tools_ran = tools.tools_ran
    produced = set(tools_ran if tools_ran is not None else resolved.tool_names)
    selected_m = (set(validate_schema_mod.string_list(tools.manifest.get("selected")))
                  if isinstance(tools.manifest, dict) else set())
    produced_m = (set(validate_schema_mod.string_list(tools.manifest.get("produced")))
                  if isinstance(tools.manifest, dict) else set())
    # #1031: certify on the runner's DETERMINISTIC adapter set when its manifest
    # is present -- `missing` (applicable known adapters that didn't produce) is
    # the only real tool-coverage loss, so it drives the gate (`tools_absent`).
    # The scout's advisory list is demoted: a request the runner can't satisfy
    # (no adapter, or inapplicable to the target) is disclosed as non-gating
    # `requested_unavailable`, never sinking coverage_certified. With no manifest
    # (e.g. --no-tools, or a pre-manifest run) the 4.x scout-derived gate stands.
    # #3273 cut 12: the four blocks are read as written. The manifest is this
    # run's own (first contact, then `manifest_state`'s run_id and receipt), and
    # its producers bound each block when they write it.
    manifest = tools.manifest if isinstance(tools.manifest, dict) else {}
    sanitized = manifest.get("sanitized") or {}
    network = manifest.get("network") or {}
    cleanup_failures = manifest.get("cleanup_failures") or {}
    language_detection_skips = manifest.get("language_detection_skips")
    # #3798: recomputed from the recorded dates, never copied: the manifest is in the
    # run folder, and a planted "current" beside an old date must not be believed.
    advisory = advisory_data.from_manifest(manifest.get("advisory_data"))
    dependency_audit = (
        repair_mod.repair_dependency_audit(tools.manifest.get("dependency_audit"))
        if isinstance(tools.manifest, dict)
        and "dependency_audit" in tools.manifest else None)
    # Unreadable (#1644), or readable and binding a capture it did not select (#3842).
    # Either way its selection is not believed, and nothing is claimed from it below.
    manifest_invalid = tools.manifest_invalid or _unselected(tools)
    if manifest_invalid:
        # #1644: corruption is not absence, and the scout-derived fallback below
        # is only honest when nothing WAS corrupted. With the manifest
        # unreadable the runner's selected set is unknown, so `tools_absent`
        # cannot be computed at all -- the scout's advisory list answers a
        # different question, and every selected-but-unproduced scanner silently
        # drops out of it. Claim nothing here: the reason is recorded in
        # `meta.integrity` below, and `integrity_ok` is false, so the gate goes
        # INCONCLUSIVE with every other integrity failure (fix round 1 F1).
        tools_absent, tool_divergence = [], {}
    elif isinstance(tools.manifest, dict):
        missing = tools.manifest.get("missing")
        missing_list = sorted(validate_schema_mod.string_list(missing)
                              if isinstance(missing, list) else selected_m - produced_m)
        tools_absent = list(missing_list)
        tool_divergence = {t: "requested_absent" for t in missing_list}
        # #1512 (Codex BR-02): the manifest records what the RUNNER wrote, which
        # is a fact about bytes, not about coverage. A selected scanner whose
        # output could not be parsed is `failed` in the dispositions and already
        # excluded from tools_ran -- but coverage was derived from the manifest
        # alone, so it certified a scanner that delivered nothing readable.
        # Required set stays the manifest's selection; it is reconciled here
        # against what ingestion could actually USE:
        #     tools_absent = missing  U  (selected - usable)
        # Guarded on tools_ran, which is None exactly when no ingest ran
        # (--no-tools, or no --tools-dir). With no dispositions to judge
        # usability by, inferring "unusable" from their absence would fail every
        # selected adapter on a run that never ingested.
        if tools.tools_ran is not None or tools.dir_absent:
            # #3785: a tools directory that was given and is not there ingested
            # nothing, so no disposition is there for any selected scanner, and
            # each is lost (`absent`). A manifest that selected none loses nothing,
            # and no directory given at all is still no tool axis.
            lost = ingest_tools.lost_required_coverage(tools.manifest, tools.dispositions or {})
            tools_absent = sorted(set(tools_absent) | set(lost))
            tool_divergence.update(
                {t: "produced_unusable" if info["kind"] == "unusable"
                 else "requested_absent"
                 for t, info in lost.items()})
        unavailable = sorted(set(plan.scout_requested or []) - selected_m - produced_m)
        tool_divergence.update({t: "requested_unavailable" for t in unavailable})
    else:
        tools_absent = sorted(set(plan.scout_requested or []) - produced)
        tool_divergence = {t: "requested_absent" for t in tools_absent}
        # #3766: with no manifest the runner's selection is unknown, and the scout's
        # request was the only required set. An adapter nobody requested, whose capture
        # was there and could not be used, was then required by no one: the run read
        # PASS, certified, with `failed` in its own dispositions. What ingest found
        # and could not use is lost coverage whoever asked for it -- the rule the
        # manifest branch has had since #1512, here without a selection to bound it.
        # The reason is the exact one (`produced_unusable`) even for a tool the scout
        # also requested.
        unusable = _unusable(tools.dispositions)
        tools_absent = sorted(set(tools_absent) | set(unusable))
        tool_divergence.update({t: "produced_unusable" for t in unusable})
    # #1899: certify on the `network` table `meta.tools.network` publishes.
    network_excluded = ingest_tools.network_exclusions({"network": network})
    tools_absent = sorted(set(tools_absent) | set(network_excluded))
    tool_divergence.update({t: "network_unavailable" for t in network_excluded})
    # #1335: an adapter that ran but scanned nothing is disclosed, never gated.
    # It is absent from `tools_ran` (no coverage credit) which would otherwise
    # sink it into `tools_absent` on the scout-derived path above -- but a
    # no-surface target is not a coverage loss an operator can act on, so
    # `produced_noscan` is non-gating by construction: it appears only in the
    # divergence map, and `tools_absent` is what reaches certify().
    noscan = sorted(name for name, d in (tools.dispositions or {}).items()
                    if isinstance(d, dict) and d.get("status") == "noscan"
                    and name not in network_excluded)
    # #3785 (coordinator ruling): but never one the manifest itself records as `missing`.
    # The runner said it produced nothing; a capture under its name that says "0
    # files scanned" does not turn that into a no-surface target. It used to erase
    # the recorded loss, and the run certified.
    recorded_missing = (set(validate_schema_mod.string_list(manifest.get("missing")))
                        if isinstance(manifest.get("missing"), list) else set())
    noscan = [name for name in noscan if name not in recorded_missing]
    if noscan:
        tools_absent = [t for t in tools_absent if t not in noscan]
        tool_divergence.update({t: "produced_noscan" for t in noscan})
    if dependency_audit is not None:
        # The receipt is target-adjacent. Bind its claims back to the manifest's
        # reconciled selection/output rather than trusting a second spelling of
        # those facts; unusable output in tools_absent earns no SCA credit.
        effective_selected = set(dependency_audit["selected"]) & selected_m
        effective_produced = ((set(dependency_audit["produced"]) & produced_m
                               & effective_selected) - set(tools_absent)
                              if not manifest_invalid else set())
        dependency_audit = {**dependency_audit,
                            "selected": sorted(effective_selected),
                            "produced": sorted(effective_produced)}
    dependency_audit_gap = bool(
        dependency_audit and dependency_audit["applicable"]
        and not dependency_audit["produced"])
    divergence = {
        "panels": {p: {"planned": planned[p], "executed": executed.get(p, 0)}
                   for p in sorted(panels_incomplete)},
        "tools": tool_divergence,
    }
    # #1701 fix round 1 (F1/F2): the gate-counted set comes off `resolved`, not
    # off the ToolAxis -- `resolve_findings` applies the suppressed gate policy
    # to it, so the ToolAxis holds CANDIDATES and this holds what the
    # gate actually counts. Counting it here is what keeps the two published
    # tallies consistent with each other and with the gate.
    gated = list(resolved.gated_suppressed or [])
    gated_counts = repair_mod.repair_tools_suppressed(
        ingest_tools.suppressed_counts(gated))
    # #1578 (owner ruling 2026-09-22, policy C): the drops this run's gate
    # SAW and declined -- neither CRITICAL nor secret-class. A subset of
    # `tools_suppressed` below, not a third number beside it: that key still
    # counts everything the gate did not take, and this one says how much of it
    # the narrowed rule is responsible for (the rest was the severity floor).
    # Repaired like its two siblings, and for the same
    # reason -- the tally is keyed by a segment of a scanner-reported path.
    not_gated_counts = repair_mod.repair_tools_suppressed(
        ingest_tools.suppressed_counts(resolved.suppressed_not_gated or []))
    # #1839 (run-14 SEC-1486247143): the SCAN-side half of the same tally. A
    # virtualenv the runner was told to skip -- on `pyvenv.cfg` evidence or on the
    # NAME alone (review round 1 I4) -- produced no finding to count, so
    # `suppressed_counts` reads those DIRECTORIES off the manifest and counts them
    # under their own reserved segments; the report said nothing at all about that
    # drop before, which is what made one committed marker file worth planting.
    # Merged rather than published beside the finding counts, so `security_gate`'s
    # line and this key name the same classes -- and merged BEFORE the repair
    # (review round 1 N2), because the manifest is written into the reviewed tree
    # and this comment used to claim a boundary these rows never crossed: a tally
    # already at `ROWS_MAX` published 202 rows, two past the bound this key
    # documents. The bound now applies to the merged whole, which it announces;
    # `security_gate`'s own disclosure reads the manifest directly, so it does not
    # rest on this tally surviving a hostile tree's 200 virtualenvs.
    suppressed_total = repair_mod.repair_tools_suppressed(
        _merged_tallies(tools.suppressed,
                        ingest_tools.suppressed_counts(
                            [], ingest_tools.scan_skipped_venvs(tools.manifest))))
    integrity = plan.integrity if isinstance(plan.integrity, dict) else None
    integrity = integrity or {"unexpected_findings_files": [],
                              "missing_planned_files": [],
                              "duplicate_out_files": [],
                              "mislabeled_findings_files": [],
                              "cross_domain_findings": [],
                              "empty_dispatch_plans": 0,
                              "invalid_dispatch_plans": [],
                              "invalid_verify_queue": None,
                              "unenforced_acknowledged": False,
                              "plans_seen": 0}
    # #1644: recorded beside the other "this artifact exists and cannot be
    # trusted" reasons, and always present (None on a clean read AND on a run
    # with no manifest at all), exactly like `invalid_verify_queue`.
    integrity = dict(integrity)
    integrity["tools_manifest_invalid"] = manifest_invalid
    integrity["unbound_tool_outputs"] = list(tools.unbound_outputs or [])
    # #3766: always present, like the two above; None when the directory was listed,
    # was not given, or is not there.
    integrity["tools_dir_unlistable"] = tools.dir_unlistable
    # #3766 (owner ruling): always present; true only for a tools directory that is
    # there on a call with no run id.
    integrity["tools_run_unbound"] = bool(tools.run_unbound)
    # #2013: suppressing the target's clean filter makes git compare RAW worktree
    # bytes against a FILTERED index blob, so paths nobody touched read as
    # modified. On a whole-repository scan that costs `target_dirty` and nothing
    # the findings depend on; `meta.coverage.git_drivers_suppressed` discloses it.
    suppressed_drivers = repair_mod.repair_git_drivers_suppressed(
        plan.git_drivers_suppressed)
    # #2990: reported, never gating -- the CRITICAL reading already gates.
    integrity["unknown_severity_findings"] = list(
        getattr(resolved, "unknown_severity_ids", None) or [])
    # #3245: reported, never gating -- SEC was never these groups' floor.
    integrity["sec_less_groups"] = coverage_io.sec_less_groups(plan.coverages, plan.groups_meta)
    scope_ok = not ((plan.out_of_scope or {}).get("count")
                    if isinstance(plan.out_of_scope, dict) else False)
    # ARC-3284703909 (#1761): membership is `integrity.INTEGRITY_KEYS`, which
    # also owns the sentence `render.render_summary` prints for each key. The
    # 14-term `or` chain this replaced was the second spelling of a set the
    # section already published and the report named four of, so ten keys sank
    # certification with nothing on the summary but the word "incomplete" --
    # every reason each key's own comment gave now lives beside its sentence.
    #
    # `scope_ok` stays a term of its own: findings citing files outside their
    # group's assigned lane (#441) is a PLAN fact, not a key of this section.
    integrity_ok = scope_ok and not any(
        integrity.get(key) for key, spec in integrity_mod.INTEGRITY_KEYS.items()
        if spec.sinks)
    # 5.0 (matrix Sec5.1): certifiable coverage over the review matrix's FLOOR
    # cells, alongside the requested-absent-TOOL check above. `coverages` is
    # the raw list of coverage-<group>.json dicts the caller read (main()
    # auto-discovers them, same convention as groups.json/scout-*.json);
    # `ingested_paths` is the findings-file path list the caller ingested.
    # Both default to empty/None for callers that predate P4 cells, so
    # cell_audit is a no-op {"missing_floor": []} for them.
    # #1513: presence is filename-derived, which is right for "was synthesize
    # HANDED this cell" but wrong for "did this cell complete". A cell whose file
    # violates the findings contract was written and is therefore present, yet it
    # is not completed work -- so net it out before the floor audit and let it
    # surface as missing_floor, the channel that already means "a floor cell did
    # not produce a review".
    present = coverage_io.present_cells(tools.ingested_paths)
    for entry in (integrity.get("malformed_findings_files") or []):
        cell = entry.get("cell") if isinstance(entry, dict) else None
        if (isinstance(cell, (list, tuple)) and len(cell) == 2
                and all(isinstance(value, str) for value in cell) and cell[0] in present):
            present[cell[0]].discard(cell[1])
    cell_audit = coverage_io.audit_floor_cells(plan.coverages or [], present)
    if tools.ingested_paths is not None:
        # Measurement exists even when empty. Publish only completed cells,
        # after malformed findings were removed; legacy omission means unknown.
        cell_audit["reviewed"] = sorted(
            [group, domain] for group, domains in present.items()
            if isinstance(group, str) and group
            for domain in domains
            if isinstance(domain, str) and domain in groups_schema.DOMAINS)
        if plan.coverages is not None:
            cell_audit["planned_pairs"] = [list(pair) for pair in sorted({
                (cov["group"], domain) for cov in plan.coverages
                if isinstance(cov, dict) and isinstance(cov.get("group"), str)
                and cov["group"] and isinstance(cov.get("effective"), list)
                for domain in cov["effective"]
                if isinstance(domain, str) and domain in groups_schema.DOMAINS})]
    semgrep_disposition = ((tools.dispositions or {}).get("semgrep")
                           if isinstance(tools.dispositions, dict) else None)
    semgrep_facts = (semgrep_disposition.get("file_coverage")
                     if isinstance(semgrep_disposition, dict) else None)
    targeted_review = None
    native_unparsed_gap = None
    if (isinstance(semgrep_facts, dict)
            and type(semgrep_facts.get("syntax_error_files")) is int
            and semgrep_facts["syntax_error_files"] > 0):
        root = ((run.root if run is not None else None)
                or (run.target if run is not None else None))
        native_state = native_unparsed.read_facts(root, semgrep_facts)
        if native_state is None:
            native_unparsed_gap = (
                "native Semgrep parser-gap classification facts are missing or invalid")
        else:
            targeted_review, native_unparsed_gap = native_unparsed.reconcile(
                native_state, plan.groups_meta, plan.dispatch_entries,
                coverage_io.targeted_review_attestations(tools.ingested_paths),
                groups_known=plan.groups_valid)
    coverage = {
        "adapters": tools.dispositions or {},
        "tools_file_partial": {
            name: d["file_coverage"] for name, d in (tools.dispositions or {}).items()
            if isinstance(d, dict) and isinstance(d.get("file_coverage"), dict)
            and d["file_coverage"].get("status") == "partial"},
        # #1578/#1740/#3269 G4: the controlled source-scope drops, per
        # segment (vendored / virtualenv-by-name / fixture-corpus); schema has the
        # why. #1701 fix round 1 (F2): ONE tally, split in two. `gated` is what
        # this run's gate counted anyway; this key is the remainder -- what the
        # exclusion kept out of the gate as well as out of the body, which is
        # what "suppressed" now means. The two sum, per segment, to the ingest's
        # own count -- the number stderr and `security_gate` print, which
        # `ingest_tools.suppressed_counts` exists to keep from diverging.
        # Repaired FIRST, then split: the tally is derived from `location.file`
        # values a scanner read out of the reviewed tree, so the arithmetic must
        # never run on a value the boundary has not pinned (a `"lots"` row cost
        # a TypeError mid-synthesis in fix round 1 before this order was fixed).
        # Clamped at 0 for the same reason: a hostile tally that under-counts
        # its own segment must not publish a negative measurement.
        "tools_suppressed": {
            segment: max(0, total - gated_counts.get(segment, 0))
            for segment, total in suppressed_total.items()},
        # #1701 fix round 1 (F2): the other half. Without it the artifact holds
        # no number at all for a redteam FAIL whose findings list is empty --
        # the mode that changed the gate was the mode that stopped disclosing,
        # and the report contradicted its own run's stderr and CI gate line.
        "tools_suppressed_gated": gated_counts,
        # #1578 policy C: the half the narrowed rule kept OFF the gate. The
        # ruling trades a FAIL for silence unless this number is published --
        # an operator reading a PASS over a vendor-heavy tree has to see how
        # many drops the rule declined to count, and under which segment.
        "tools_suppressed_not_gated": not_gated_counts,
        # #3749: per tool, per manifest, the advisories a scanner matched against a
        # version nobody has (an unpinned requirement reported as 0.0.0). Not findings:
        # disclosed here, never queued, and certification is as it was.
        "tools_unpinned": {
            name: d["unpinned"] for name, d in (tools.dispositions or {}).items()
            if isinstance(d, dict) and isinstance(d.get("unpinned"), list) and d["unpinned"]},
        # #3755: scanner findings that ARE in the body and that the path-context rule
        # kept out of the gate (a test path, a dev-only manifest), per rule. Keys are
        # the controller's two rule names, counts its own: nothing here is target text.
        "tools_context_not_gated": dict(sorted(resolved.context_not_gated.items())),
        # #1740 fix round 2: the exclusion POLICY, repaired at the read like
        # its two siblings -- `exclude_paths:` is target-authored, so a glob
        # reaching a published artifact is a target-carried input.
        "tools_excluded": repair_mod.repair_tools_excluded(tools.excluded),
        "tools_ran": (sorted(tools_ran) if tools_ran is not None
                      else sorted(resolved.tool_names)),
        "build_executing_tools": sorted(
            (set(tools_ran) if tools_ran is not None else resolved.tool_names)
            & EXECUTES_TARGET_BUILD),
        "tool_policy_mode": tools.policy_mode or "unknown",
        "tool_axis": resolved.tool_axis,
        # #3676: summoned backup advisors and what came back, in cells; None when
        # the run left no verify record.
        "backups": getattr(plan, "backups", None),
        # #471: with scout_requested, lets consumers tell "no scouts
        # ran" (0) apart from "scouts ran and requested no tools"
        # (N>0 with scout_requested []).
        "scout_profiles_seen": plan.scout_profiles_seen,
        "scout_requested": sorted(plan.scout_requested or []),
        "out_of_scope": plan.out_of_scope,
        "doc_policy": resolved.doc_policy,
        # #3880: what `--severity` left out; None with no floor.
        "severity_floor": getattr(resolved, "severity_floor", None),
        "verdicts": resolved.verdict_stats,
        "ocrdb": resolved.ocrdb_coverage,   # None when no bundle vendored (= 4.x)
        # P5 verify-matrix accounting: engaged (>= F_p) cell count and the
        # engaged cells left unverified -- the same set that forces gate
        # INCONCLUSIVE via the gate-aware `unanswered` count.
        "verify_matrix": resolved.verify_matrix,
        "fan_out": plan.fan_out,
        "divergence": divergence,
        # 5.0 (matrix Sec5.1): per-floor-cell certifiable-coverage
        # disclosure -- {"missing_floor": [[group, domain], ...]}. A
        # non-empty list is what forces the gate to INCONCLUSIVE.
        "cells": cell_audit,
        # #1638 P13: which review units were shown a test inventory their
        # reviewers could believe. An empty/split entry is why a `TST`
        # no-coverage claim here may be about the MATRIX, not the target.
        # Driver-computed; no agent files a finding for it.
        "test_inventory": dict(plan.test_inventory or {}),
        # #2013: which of the TARGET's own Git driver commands this scan ran
        # with emptied -- `[{"repo": ".", "key": "filter.lfs.clean"}, ...]`.
        # The probe SUPPRESSES these rather than refusing the target (a
        # git-lfs or git-crypt checkout used to be unreviewable), so the report
        # has to say that the tree was read with them off: a pointer file was
        # compared as a pointer file. Always emitted, `[]` included -- the
        # absence of a suppression must read as "measured and did not happen".
        # Repaired at the read, like its `tools_*` siblings above: the key
        # half is repository-authored.
        "git_drivers_suppressed": suppressed_drivers,
        "resume": plan.resume,
    }
    if targeted_review is not None and (
            targeted_review["native_unparsed"]
            or targeted_review["classification_unknown"]
            or targeted_review.get("out_of_scope", {}).get("count")
            or native_unparsed_gap):
        coverage["targeted_review"] = targeted_review
    if cleanup_failures:
        # A timeout already appears in `missing` and keeps its existing gate
        # outcome. This is the separate operator fact: best-effort cleanup could
        # not prove that scanner's resource was stopped.
        coverage["tools_cleanup_failures"] = cleanup_failures
    if language_detection_skips is not None:
        # Disclosure only: selection and `tools_absent` were reconciled above.
        coverage["language_detection_skips"] = language_detection_skips
    if dependency_audit is not None:
        coverage["dependency_audit"] = dependency_audit
    if advisory is not None:
        # Disclosure only (#3798): how old the image's advisory data was at scan time.
        coverage["advisory_data"] = advisory
    # #1757 (AGT-1355709320), owner ruling 2026-09-25: what the TARGET's own
    # `exclude_paths:` could not hide -- code-shaped files kept for the SEC
    # domain in a review group of their own. Conditional, unlike
    # `tools_excluded` beside it: this one is a disclosure about a committed
    # pruning policy, so a run with no such policy publishes no key, exactly as
    # `exclude_paths` itself is absent from `groups.json` on that run. Repaired
    # at the read -- the globs AND the paths are target-authored.
    if plan.sec_carve_out is not None:
        coverage["exclude_paths_sec_carve_out"] = repair_mod.repair_sec_carve_out(
            plan.sec_carve_out)
    # #3708: the scanner's own root config, which a full scan does not review (#3642).
    # Published only when one was left out, as the names discovery recorded.
    scanner_config = getattr(run, "scanner_config_excluded", None)
    if scanner_config:
        coverage["scanner_config_excluded"] = list(scanner_config)
    # #3265: what the operator did not enable, published only when something was
    # withheld. The manifest is target-writable, so only a name this build knows
    # executes the target's build survives the read; the line printed for it is
    # a constant (tools.TARGET_BUILD_NOT_RUN), never manifest text. Non-sinking:
    # off by default is the intended posture, not a coverage loss.
    withheld = (tools.manifest.get("withheld") if isinstance(tools.manifest, dict)
                else None)
    manifest_dict = tools.manifest if isinstance(tools.manifest, dict) else {}
    if isinstance(withheld, list):
        named = sorted({t for t in withheld if t in EXECUTES_TARGET_BUILD})
        if named:
            coverage["target_build_not_run"] = named
    return Reconciled(coverage=coverage, integrity=integrity, integrity_ok=integrity_ok,
                      panels_incomplete=panels_incomplete, tools_absent=tools_absent,
                      cell_audit=cell_audit, groups_meta=plan.groups_meta,
                      tools_sanitized=sanitized, tools_network=network,
                      tools_network_excluded=network_excluded,
                      tools_image=tools_image.repair(manifest_dict.get("image")),
                      tools_apps=app_trace.repair(manifest_dict.get("apps")),
                      tools_manifest_invalid=manifest_invalid,
                      dependency_audit_gap=dependency_audit_gap,
                      native_unparsed_gap=native_unparsed_gap,
                      gated_suppressed=gated, coverages=list(plan.coverages or []))

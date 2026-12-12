"""Phase 2 -- coverage: the scout checkpoint, chunk maps and per-group domains."""
import os
import sys

import scripts.coverage_model as coverage_model
import scripts.dispatch as dispatch
import scripts.groups_schema as groups_schema
# #1720: ONE owner for the enforcement posture -- the loop re-derives it
# to CHECK the dispatch request this module writes, so both sides must
# read the same function or a run can refuse itself.
import scripts.loop_batch as loop_batch
import scripts.plan_contract as plan_contract
import scripts.redact as redact
import scripts.repo_config as repo_config
import scripts.run_tools as run_tools
from scripts import read_guard_hook
from . import budget
from . import engine
from . import runio
from . import requests


# Rejected agent prose is diagnostic evidence, not an unbounded coverage field.
_MAX_SCOUT_INVALID = 32
_MAX_SCOUT_INVALID_CHARS = 120


def _discovered_groups(review_root):
    """(name, files) per group from discovery's groups.json."""
    data = runio._load_json(runio._pano(review_root, "groups.json")) or {}
    return [(g.get("name"), g.get("files") or [])
            for g in (data.get("groups") or [])
            if isinstance(g, dict) and g.get("name")]

def _discovered_units(review_root):
    """`({unit: files}, {group: unit})` -- discovery's groups folded onto the
    REVIEW UNIT the operator actually authored (#1638 P13 fix round 1, F3).

    A leaf over `--max-per-group` is split into `Big_1`, `Big_2`, ... at run
    time, and the committed matrix has no entry for either name -- chunking
    is, in discovery's own words, "an internal performance decision that
    means nothing to whoever wrote the config". Every `groups.json` entry
    already carries `chunk_of` (self-referencing when the group was never
    split), so the fold is one field: a matrix lookup, a "who holds this
    test" comparison, and a report key that names a group the operator can
    find in their own config all read the unit, not the chunk.

    `parent` -- the AUTHORED roll-up axis -- is deliberately NOT folded here:
    `Auth:Core` and `Auth:API` are two matrix entries with two `tests:` axes,
    and merging them would hide a real split between sibling subgroups.
    """
    data = runio._load_json(runio._pano(review_root, "groups.json")) or {}
    units: dict[str, list[str]] = {}
    unit_of = {}
    for g in (data.get("groups") or []):
        if not (isinstance(g, dict) and g.get("name")):
            continue
        unit = g.get("chunk_of") or g["name"]
        unit_of[g["name"]] = unit
        units.setdefault(unit, []).extend(g.get("files") or [])
    return ({u: sorted(set(fs)) for u, fs in units.items()}, unit_of)

def group_files_containing(review_root, rel_file):
    """Absolute file list of the discovered group containing `rel_file`
    (repo-relative), for the tool-advisor's scope (R-P5-2): tool findings
    carry no group by construction (_tool_verify_queue ingests with
    group=None), so the cell is found by its file. An ungrouped file confines
    to itself; no file confines to nothing."""
    if not isinstance(rel_file, str) or not rel_file:
        return []
    target = os.path.abspath(os.path.join(review_root, rel_file))
    for _name, files in _discovered_groups(review_root):
        abs_files = runio._abs_files(review_root, files)
        if target in abs_files:
            return abs_files
    return [target]

def _scout_entry(review_root, manifest, group, files, host, registry_tools=None):
    """One host-agnostic scout dispatch entry (spec §4). The scout body +
    tool-policy line come from dispatch.render_prompt; the assignment is
    appended. Enforcement is host-declared (claude registers panopticon-scout)."""
    body = dispatch.render_prompt("scout.md", {}, host)
    security = manifest.get("security_mode", "standard")
    file_list = runio._abs_file_list(review_root, files)
    # #1053: ground the scout's tool recommendation in the real adapter registry
    # so it can only name scanners that exist -- an ungrounded scout invents
    # pytest/pylint/ruff/... and #1031 can only disclose them as
    # requested_unavailable noise. The list is the single source of truth from
    # run_tools, appended here so it reaches enforced and generic scouts alike.
    # run-9 E1: the caller passes a registry already gated to this run's languages
    # + applicable adapters (so the scout can't over-request cross-language tools);
    # fall back to the full universe for a direct caller that doesn't gate.
    if registry_tools is None:
        registry_tools = run_tools.recommendable_tools()
    registry = ", ".join(registry_tools)
    prompt = (body
              + "\n\n## Assignment\n\nGroup: %s\nSecurity mode: %s\n\nFiles:\n%s\n"
                % (group, security, file_list)
              + "\n## Available scanners\n\nRecommend `tools` ONLY from this "
                "registry — these are the only scanners that can run. Emit `[]` "
                "if none apply; never invent a tool name:\n%s\n" % registry
              + "\nReturn the ScopeProfile JSON for this group.")
    host_ev = runio.host_evidence(review_root)
    enforced = loop_batch.expected_enforced(review_root, host)
    out_file = os.path.abspath(runio._pano(review_root, "scout-%s.json" % group))
    # #1608: return-persist by construction (scout.md grants no Write), and the
    # entry now carries the key that says so -- one field for every entry a host
    # must persist, the scout included. The prefix is empty for a no-Write role.
    mode, prefix = requests.delivery(host, host_ev, "scout.md", out_file)
    entry_id = "scout-%s" % group
    # raw paths, deliberately not _prompt_safe'd: the read guard matches them
    # byte-for-byte after realpath (spec 7.2); never paste them into a prompt.
    abs_files = runio._abs_files(review_root, files)
    entry = {"id": entry_id,
             "agent": dispatch.registered_agent_name("scout.md") if enforced else None,
             "enforced": enforced,
             **requests.bound_policy(host, "scout", manifest),
             "prompt": requests.entry_marker(entry_id) + prefix + prompt,
             "marker": read_guard_hook.marker_line(entry_id),
             "out_file": out_file,
             "files": abs_files,
             "scope": requests.scope(files=abs_files)}
    if mode:
        entry["delivery"] = mode
    return entry

def _coverage_ready(review_root, group, manifest=None):
    """This group's coverage cell exists AND says what every consumer reads off
    it: this run's `run_id`, and an `effective` LIST of domains.

    #1643 ruling 3: the same empty-success shape `discovery_done` carried, one
    phase later. The check was `_json_parses`, so a `{}` coverage file counted
    as coverage computed -- `_effective_domains` then returned no domain for
    that group, and `review_done` / `verify_done`, both `all(...)` over the
    cells coverage named, were true over nothing. An EMPTY `effective` list is
    legitimate (every domain excluded) and stays accepted; an absent one is the
    file not having been computed.

    Shared with `coverage_execute`'s two already-computed skips on purpose: a
    predicate stricter than the writer that feeds it would refuse a file the
    phase then declines to recompute, and the engine would re-select coverage
    until the step guard fired.
    """
    cov = runio._load_json(runio._pano(review_root, "coverage-%s.json" % group))
    if not (isinstance(cov, dict) and isinstance(cov.get("effective"), list)):
        return False
    return not manifest or cov.get("run_id") == manifest.get("run_id")

def coverage_done(review_root, manifest):
    # Vacuously done when discovery produced no groups (empty target); otherwise
    # done once every discovered group has a WELL-FORMED coverage file (#1643
    # ruling 3 -- see _coverage_ready). (Evaluated only after discovery, an
    # earlier phase, so groups.json is already present.)
    return all(_coverage_ready(review_root, g, manifest)
               for g, _ in _discovered_groups(review_root))

def _chunk_of_map(review_root):
    """{group name -> the review unit it was split out of}, from groups.json.

    Discovery states this outright (`chunk_of`), so the driver no longer has to
    infer it from the name. Authoritative where present; groups.json written
    before the field falls back to `_chunk_parent` (#1480).
    """
    data = runio._load_json(runio._pano(review_root, "groups.json")) or {}
    return {g["name"]: g["chunk_of"]
            for g in (data.get("groups") or [])
            if isinstance(g, dict) and g.get("name") and g.get("chunk_of")}

def _sec_carve_out_groups(review_root):
    """The group names `discovery` stamped as the #1757 SEC carve-out, read off
    `groups.json` the same way `_chunk_of_map` reads `chunk_of`.

    A SET rather than a per-group lookup: the marker only ever says "this group
    exists because a target's `exclude_paths:` could not take code-shaped files
    out of the SEC domain". Two guards, both because `groups.json` is
    TARGET-WRITABLE: `is True` (a truthy string or a 1 must not narrow a cell),
    and the NAME must be one `exclude_carve_out.install` actually mints
    (`groups_schema.is_sec_carve_out_name`) -- the marker on a real group would
    otherwise drop COD/DAT/TST/ARC and every scout-added domain from its cell.
    """
    data = runio._load_json(runio._pano(review_root, "groups.json")) or {}
    return {g["name"] for g in (data.get("groups") or [])
            if isinstance(g, dict) and g.get("name")
            and g.get(groups_schema.SEC_CARVE_OUT_MARKER) is True
            and groups_schema.is_sec_carve_out_name(g["name"])}

def _chunk_parent(name):
    """The committed parent of a discovery chunk `<name>_<i>` (#5.0-10), or None
    if `name` is not a `<something>_<digits>` chunk. A no-matrix `<directory>_N` chunk (#3376;
    `._N` before it) maps to a parent no matrix holds, so it correctly keeps an empty floor.

    Superseded by discovery's `chunk_of` field, which says this rather than
    guessing it; kept as the fallback for a pre-`chunk_of` groups.json. The
    guess is not reliable on its own -- it cannot tell a chunk of `API` from a
    committed group named `API_1` (#1480).
    """
    if not name or "_" not in name:
        return None
    head, _, tail = name.rpartition("_")
    return head if head and tail.isdigit() else None

# #3: bound the return-persist re-dispatch loop so a deterministically-broken
# host fails loud instead of re-dispatching the same garbage forever.
_MAX_SCOUT_ATTEMPTS = 3

def _scout_shape_errors(scout):
    """Load-bearing structural checks on a returned ScopeProfile -- a
    dependency-free subset of `scope-profile-schema.json`. The driver validates
    by hand rather than importing jsonschema so this check cannot become the
    thing that makes a scan need a third-party package at runtime. Checks
    only the invariants the coverage/dispatch path actually indexes; returns []
    when the shape is safe to consume, else human-readable errors.

    #run10 D3: validates exactly the fields the scout contract still asks for.
    The old `lenses` panel->array check (added for run-6) went with the field
    itself, along with the retired 4.x lens plumbing it guarded. A profile that
    still carries extra keys validates fine; they are simply never read."""
    if not isinstance(scout, dict):
        return ["not a JSON object"]
    errs = []
    for field in ("domains", "files", "tools"):
        v = scout.get(field)
        if v is None:
            continue
        if not isinstance(v, list):
            errs.append("`%s` must be an array" % field)
            continue
        # #run10 COD-B2A: checking only that the field IS an array let a nested
        # or object-valued ELEMENT through -- `{"domains": [["COD"]]}` or
        # `{"domains": [{"x": 1}]}` passed this gate and then crashed
        # coverage_execute with an uncaught TypeError (unhashable list) deep in
        # the set arithmetic, mid-phase, instead of being discarded and
        # re-dispatched here. These are return-persist values from an LLM, which
        # this file's own docstrings document as unreliable, so validate the
        # elements at the accept boundary too.
        bad = [x for x in v if not isinstance(x, str)]
        if bad:
            errs.append("`%s` must contain only strings (got %s)"
                        % (field, ", ".join(sorted({type(x).__name__ for x in bad}))))
    return errs

def _adopt_legacy_scout_attempts(review_root):
    """Carry a run's old retry counter over to its new name, once (#3780).

    A run started before the rename kept the counter in `scout-attempts.json`, which is
    also where a group named `attempts` has its scout write. When that file holds a
    counter (`plan_contract.is_legacy_scout_attempts`) and the new one is not there yet,
    the counts move and the old file goes: the resumed run keeps what it spent, and the
    path is free for the scout it belongs to. Anything else at that path is a scout's
    reply, or nothing this can read, and is left where it is."""
    path = runio._pano(review_root, plan_contract.SCOUT_ATTEMPTS_NAME)
    legacy = runio._pano(review_root, plan_contract.LEGACY_SCOUT_ATTEMPTS_NAME)
    if os.path.lexists(path) or not os.path.isfile(legacy) or os.path.islink(legacy):
        return
    counts = runio._load_json(legacy)        # None when it cannot be read
    if not plan_contract.is_legacy_scout_attempts(counts):
        return
    runio._write_json(path, counts)
    try:
        os.remove(legacy)
    except OSError:
        pass                # still a counter by its shape: the report's reader passes it over


def _bump_scout_attempts(review_root, group):
    """Persisted per-group re-dispatch counter that bounds #3's retry loop.
    Run-scoped, so --reset clears it (`run_artifacts._RESET_GLOBS`). A
    PRESENT but unreadable counter refuses rather than reading as empty
    (#1809), which would refund every re-dispatch the run already spent -- and
    since #1767 a VALUE that is not a count refuses the same way, through the
    one owner of the arithmetic (`budget`), which this module's own copy of it
    answered with a bare ValueError from `int()`."""
    _adopt_legacy_scout_attempts(review_root)
    return budget.bump(runio._pano(review_root, plan_contract.SCOUT_ATTEMPTS_NAME),
                       group, "the scout retry budget")

def coverage_execute(review_root, manifest):
    """Emit ALL pending scouts in one checkpoint (#1056), then compute each
    group's coverage as the floor widened by the scout's valid domains. Returns
    after one unit of work; the engine re-selects coverage until every group has
    a coverage file. Re-emits only the still-missing scouts on resume."""
    matrix, errors = runio.load_committed_groups(review_root)
    if errors:
        # #1091: fail loud like discovery_execute -- a missing/corrupt config
        # on a RESUME (discovery is already done, so its gate never re-runs) would
        # otherwise silently yield matrix={}, dropping the committed floor/exclude.
        raise runio.DriverError("coverage: " + "; ".join(errors))
    host = manifest.get("host", "claude")
    groups = _discovered_groups(review_root)
    # #1056: scouts are independent and there is exactly one per group, so a
    # per-group checkpoint (like the review fan-out) would be no better than the
    # old sequential loop -- run-5's 21 groups cost ~40 min of pure profiling
    # round-trips. Emit EVERY pending scout in one checkpoint so the host
    # dispatches them concurrently; on a crash/resume this re-emits only the
    # scouts that still have no output (durable state = the entries' out_files).
    # #3780: before any scout output is looked for, so a group named `attempts` does
    # not find the old counter where its scout's reply belongs.
    _adopt_legacy_scout_attempts(review_root)
    pending_scouts = []
    for g, f in groups:
        if _coverage_ready(review_root, g, manifest):
            continue
        sp = runio._pano(review_root, "scout-%s.json" % g)
        # A scout is a RETURN-PERSIST file: read it tolerantly, or a fence-wrapped
        # but otherwise-valid profile reads as "no output" and re-dispatches
        # forever (run-9: 0/25 scouts fenced -> the whole phase silently looped).
        if not runio._return_json_parses(sp):
            pending_scouts.append((g, f))          # no output yet
            continue
        # #3: a scout that PARSES as JSON but has the wrong shape would slip
        # past the dict gate in the coverage loop below -- a `domains` value that
        # is not a list of domain codes silently widens the cell matrix to
        # nothing, or to garbage cells that fail their own done-predicate. (The
        # original run-6 instance was `lenses` returned as panel->object; that
        # field is gone, the failure mode is not.) Validate at the return-persist
        # accept boundary; on a mismatch, DISCARD the garbage and re-dispatch that
        # one scout. Cap the retries so a deterministically-broken host fails loud.
        scout = runio._load_return_json(sp)
        errs = _scout_shape_errors(scout)
        if errs:
            n = _bump_scout_attempts(review_root, g)
            print("scout output for group %s failed shape validation "
                  "(attempt %d/%d): %s"
                  % (g, n, _MAX_SCOUT_ATTEMPTS, "; ".join(errs)),
                  file=sys.stderr, flush=True)
            if n >= _MAX_SCOUT_ATTEMPTS:
                raise runio.DriverError(
                    "scout for group %s returned schema-invalid output %d times "
                    "(fix the agent or `--reset`): %s" % (g, n, "; ".join(errs)))
            try:
                os.remove(sp)                       # discard -> re-dispatch fresh
            except OSError:
                pass
            pending_scouts.append((g, f))
        else:
            # Normalize the accepted return-persist file in place: rewrite the
            # unwrapped JSON so the coverage read below and synthesize's raw
            # scout-*.json scan both get clean bytes, whatever wrapper the host
            # wrote. Unwrap AND persist the unwrapped form -- not just parse past.
            runio._write_json(sp, scout)
    if pending_scouts:
        # run-9 E1: gate the tool registry the scouts see to THIS repo's detected
        # languages + applicable adapters, computed once, so no scout over-requests
        # a cross-language scanner the runner can never select (the
        # requested_unavailable disclosure noise). Best-effort: any detection error
        # falls back to the full universe rather than blocking the scout dispatch.
        try:
            registry_tools = run_tools.recommendable_tools(
                languages=run_tools.detect_languages(review_root), target=review_root)
        except Exception:                       # noqa: BLE001 - never block dispatch
            registry_tools = None
        entries = [_scout_entry(review_root, manifest, g, f, host, registry_tools)
                   for g, f in pending_scouts]
        req, sha = requests.write_dispatch_request_bound(
            review_root, manifest["run_id"], "scout", None, entries)
        return engine.PhaseResult(kind="checkpoint", checkpoint="scout", group=None,
                           dispatch_request=req, request_sha256=sha,
                           message="scout checkpoint for %d group(s)"
                                   % len(entries))
    # Every group now has a scout output -> compute coverage (one group per call:
    # local work, no dispatch, so the cadence is unchanged and cheap).
    chunk_of = _chunk_of_map(review_root)
    carve_out = _sec_carve_out_groups(review_root)
    for group, files in groups:
        if _coverage_ready(review_root, group, manifest):
            continue
        scout_path = runio._pano(review_root, "scout-%s.json" % group)
        # #5.0-12: a scout that returns a non-object (e.g. a JSON array) parses as
        # JSON but would slip past `or {}` (a non-empty list is truthy) and crash
        # `.get` with an uncaught AttributeError. Validate the shape at the gate
        # and fail loud (status:error) instead.
        scout = runio._load_return_json(scout_path)
        if not isinstance(scout, dict):
            raise runio.DriverError("scout output for group %s is not a JSON object" % group)
        raw = scout.get("domains") or []
        spec = matrix.get(group)
        if spec is None:
            # #5.0-10: a group split into <name>_<i> chunks inherits its
            # committed floor/exclude/tests. `chunk_of` names that unit
            # outright; fall back to inferring it for an older groups.json.
            unit = chunk_of.get(group) or _chunk_parent(group)
            if unit is not None and unit != group:
                spec = matrix.get(unit)
        spec = spec or {}
        floor = spec.get("floor", set())
        # net against floor here so disclosure["scout_added"] reports only the
        # genuinely NEW domains (a domain already on the floor isn't "added").
        scout_added = {d for d in raw if d in groups_schema.DOMAINS} - set(floor)
        scout_invalid = sorted(set(raw) - groups_schema.DOMAINS)
        # #5.0-19: gate the universal-tier floor on this group's observable
        # surface, so a testless / db-free / single-module group does not spend
        # a DAT/TST/ARC cell manufacturing noise (BursarBuddy calibration:
        # those cells produced 59 of 97 noise findings and caught 0 vulns). COD
        # stays universal; a scout that requested a domain still gets it via
        # scout_added regardless of the gate, so this only drops floor domains
        # the scout omitted AND whose surface is objectively absent.
        gated_floor = coverage_model.applicable_global_floor(files, scout)
        # #3338: every deterministic CODE group gets SEC even when neither the
        # committed `panels:` nor the scout asks for it. The file-shape gate is
        # separate from GLOBAL_FLOOR because explicit docs/assets-only groups
        # stay SEC-free; unknown types fail toward code. Group names and scout
        # claims never decide this (#1193).
        sec_floor = coverage_model.applicable_sec_floor(files)
        # #1757 (AGT-1355709320), owner ruling 2026-09-25: this group exists ONLY
        # so code-shaped files a target's `exclude_paths:` excluded still reach
        # the SEC domain. Every OTHER domain honours that exclusion -- so
        # nothing here may widen the cell: not the surface-gated global floor,
        # not a scout request (netted out, and still disclosed as `scout_added`
        # would be: the answer is `[]`), and not a committed spec, which cannot
        # exist because the name is reserved (`groups_schema._MINTED_SINKS`).
        # `sec_floor` is `{"SEC"}` by construction -- every file here matched it.
        carved = group in carve_out
        if carved:
            spec, floor, scout_added, gated_floor = {}, {"SEC"}, set(), frozenset()
        effective, disclosure = coverage_model.effective_panels(
            floor, scout_added, spec.get("exclude", set()),
            global_floor=gated_floor, signal_floor=sec_floor)
        cov = {
            "schema_version": 1,
            "group": group,
            "floor": disclosure["floor"],
            "excluded": disclosure["excluded"],
            "scout_added": disclosure["scout_added"],   # new domains, exclude-netted
            # A scout's own words, redacted whole and then cut.
            "scout_invalid": [redact.redact_diagnostic(d, _MAX_SCOUT_INVALID_CHARS)
                              for d in scout_invalid[:_MAX_SCOUT_INVALID]],
            "global_floor_suppressed": sorted(          # #5.0-19: surface absent
                coverage_model.GLOBAL_FLOOR - gated_floor),   # -- or, when
            # `sec_carve_out` is true, suppressed BY POLICY (#1757): all four
            # are listed and none of them was measured as surfaceless. Read the
            # two keys together; the carve-out flag is the discriminator.
            "sec_floor_applied": sorted(sec_floor),     # #3338: code group
            "sec_carve_out": carved,                    # #1757: SEC-only by policy
            "effective": sorted(effective),             # code surface -> SEC forced on
            # #3548: what the committed `panels:` / `exclude:` changed. The deterministic
            # exclude list is what `synth.health_basis` reads for the letter.
            **coverage_model.config_levers(
                floor, {d for d in raw if d in groups_schema.DOMAINS},
                spec.get("exclude", set()), global_floor=gated_floor, signal_floor=sec_floor),
            "scout_file": os.path.abspath(scout_path),
            "run_id": manifest["run_id"],
        }
        if (len(scout_invalid) > _MAX_SCOUT_INVALID
                or any(len(d) > _MAX_SCOUT_INVALID_CHARS for d in scout_invalid)):
            cov["scout_invalid_truncated"] = True
        # #8c/#7: a committed `exclude` naming a NON_EXCLUDABLE domain (SEC,
        # #1084) is OVERRIDDEN -- effective_panels discloses it as
        # `exclude_rejected`, but the coverage-write used to DROP that key. So an
        # operator who reached for a fixture-corpus `exclude:`-sink got a SILENT
        # SEC panel on deliberately-vulnerable code, and 16 illusory HIGHs
        # reached the gate (run-6). Persist the override AND warn loudly: to drop
        # a path corpus entirely, use top-level `exclude_paths:`, which prunes
        # before grouping so no domain reviews it -- every domain but SEC, since
        # #1757/#3338: a code-shaped file is carved back in for the SEC domain
        # alone, so `exclude_paths:` no longer silences SEC either.
        # #1838 SEC-71240568 (review finding 1): `rejected` names every
        # NON_EXCLUDABLE domain the config tried to exclude, but that does not
        # mean the domain ran -- a docs-only group's `exclude: [SEC]` is
        # rejected even though neither the floor nor the scout ever put SEC in
        # `effective`. Saying "still run" there is a false claim the operator
        # cannot see through, so split on whether the rejected domain is
        # actually in `effective` and say only what is true.
        rejected = disclosure.get("exclude_rejected")
        if rejected:
            cov["exclude_rejected"] = rejected
            ran = [d for d in rejected if d in effective]
            idle = [d for d in rejected if d not in effective]
            if ran:
                print("coverage: group %s exclude %s was OVERRIDDEN (non-excludable) "
                      "-- these domains still run. To drop paths entirely (e.g. a "
                      "fixture corpus), use top-level `exclude_paths:` in %s, "
                      "not per-group `exclude:` -- but that drops every domain "
                      "BUT SEC, since #1757."
                      % (group, ", ".join(ran), repo_config.CONFIG_NAMES[0]),
                      file=sys.stderr)
            if idle:
                print("coverage: group %s exclude %s was OVERRIDDEN (non-excludable), "
                      "but no %s cell runs in this group (neither the floor nor "
                      "the scout put it there) -- see `effective`."
                      % (group, ", ".join(idle), ", ".join(idle)),
                      file=sys.stderr)
        runio._write_json(runio._pano(review_root, "coverage-%s.json" % group), cov)
        return engine.PhaseResult(kind="advanced",
                           message="coverage: group %s (floor+scout)" % group)
    return engine.PhaseResult(kind="advanced", message="coverage: complete")

def _effective_domains(review_root, group):
    cov = runio._load_json(runio._pano(review_root, "coverage-%s.json" % group)) or {}
    return list(cov.get("effective") or [])

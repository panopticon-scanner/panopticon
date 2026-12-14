"""The run's dispatch/usage ledger (meta.cost)."""
from dataclasses import dataclass
import json
import os
import re
import sys

import scripts.runners.base as runners_base
import scripts.safe_glob as safe_glob
import scripts.safe_write as safe_write
import scripts.tolerant_json as tolerant_json
import scripts.tools.base as tool_base
import scripts.runners.outage as outage_mod
from . import artifacts as artifacts_mod
from . import plan as plan_mod


@dataclass(frozen=True)
class VerifyLedger:
    """Durable verify-launch state used only to attribute a shortfall (#3641).

    ``launched_entries`` names every verify entry with a latest, non-rollback
    row whose ``ok`` value is an actual boolean. ``host_failure_entries`` is
    the subset whose latest row explicitly persisted the host class. A legacy
    failure with no class remains launched but unknown; synthesis must never
    reclassify its operator-facing ``error`` text.
    """
    launched_entries: tuple = ()
    host_failure_entries: tuple = ()
    unreadable: bool = False


@dataclass(frozen=True)
class CostInputs:
    """What meta.cost is derived from (WS-0 S2): the driver's per-class
    dispatch counts (None off the driver path) and the host's usage.json
    (None when the host wrote none -- never an estimate), and the models its
    ledger measured (empty on a run with no ledger -- never what was requested)."""
    driver_cost: dict | None = None
    run_usage: dict | None = None
    ledger_models: tuple = ()
    ledger_substitutions: tuple = ()     # #3582: entries that ran on a fallback rung
    ledger_aliases: tuple = ()           # #3895: entries launched under a retired model name
    verify_ledger: VerifyLedger = VerifyLedger()

    @classmethod
    def load(cls, run_dir, verdicts_dir, tools_produced):
        """meta.cost's inputs from the run folder (WS-0 S3). #21: the driver
        plan and the verdicts resolve under `run_dir` like every other run
        artifact -- reading them flat left driver_cost None on every 5.1 run."""
        ledger_rows, ledger_unreadable = _read_ledger(run_dir)
        return cls(driver_cost=driver_cost_counts(run_dir, verdicts_dir, tools_produced),
                   run_usage=load_run_usage(run_dir),
                   ledger_models=_ledger_models(ledger_rows),
                   ledger_substitutions=_ledger_substitutions(ledger_rows),
                   ledger_aliases=_ledger_aliases(ledger_rows),
                   verify_ledger=_verify_ledger(ledger_rows, ledger_unreadable))


def load_run_usage(run_dir):
    """Host-reported dispatch usage for `meta.cost.tokens` (#run10 D4), or None.

    The driver is a subprocess; per-dispatch token usage lives in the HOST's
    fan-out journal, so the driver structurally cannot observe it and
    `meta.cost.tokens` sat permanently null -- a release themed *honest
    instrumentation* under-reporting its own run (run-10 surfaced ~21.05 M
    subagent tokens the ledger never recorded).

    The fix is a channel, not a guess: a host that knows its usage writes
    `<run_dir>/usage.json`, and it is surfaced verbatim. Absent or malformed ->
    None, and the slot stays null exactly as before. We never estimate tokens
    from counts: a fabricated ledger is worse than an honest gap.

    Shape (all keys optional, host-defined beyond `total`):
        {"total": 21053000, "by_phase": {"review": 10290000, ...}}
    """
    if not run_dir:
        return None
    try:
        data = artifacts_mod.read_json(os.path.join(run_dir, 'usage.json'), announce=True)
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) and data else None

# What `models_used[].role` says when nothing ties a model to a dispatch.
UNKNOWN_ROLE = "unknown"
_MODEL_NAME_MAX = 200
_VERIFY_STAGE = re.compile(r"-(primary|backup)(?:-part[0-9]+)?$")
_ROLE_OF_STAGE = {"primary": "domain_advisor", "backup": "domain_advisor_backup"}


def _role_of_entry(entry_id):
    """The `dispatches[*].role` a ledger row's entry id names, from the id builders in
    `phases/coverage`, `review`, `verify` and `verify_tools`. A group name may hold a hyphen, so a
    verify stage is read from the end of the id."""
    text = entry_id if isinstance(entry_id, str) else ""
    if text.startswith("scout-"):
        return "scout"
    if text.startswith("review-"):
        return "domain_panel"
    if text.startswith("verify-tool-"):
        return "tool_advisor"
    stage = _VERIFY_STAGE.search(text) if text.startswith("verify-") else None
    return _ROLE_OF_STAGE[stage.group(1)] if stage else UNKNOWN_ROLE


def _model_name(value):
    """A host-reported model name safe to publish, or None: the file holding it sits in the
    reviewed tree, as usage.json does."""
    if not isinstance(value, str):
        return None
    return tool_base.inert_text(value, limit=_MODEL_NAME_MAX) or None


def _read_ledger(run_dir):
    """Return ``(rows, unreadable)`` for the run's bounded dispatch ledger.

    A missing ledger is ordinary (legacy/session paths) and distinct from a
    ledger that exists but cannot be read. Individual malformed lines remain
    skippable, as ``Ledger.lines`` has always made them.
    """
    if not run_dir:
        return [], False
    path = os.path.join(run_dir, runners_base.LEDGER_FILE)
    try:
        raw = safe_write.read_regular_bytes(path, artifacts_mod.MAX_JSON_BYTES)
    except FileNotFoundError:
        return [], False
    except (OSError, ValueError) as exc:
        print("synthesize: artifact %r could not be read (%s); ignoring" % (path, exc),
              file=sys.stderr)
        return [], True
    rows = []
    for line in raw.decode("utf-8", "replace").split("\n"):
        try:
            row = json.loads(tolerant_json.depth_checked(line))
        except (ValueError, RecursionError):
            continue
        if isinstance(row, dict):
            rows.append(row)
    return rows, False


def _ledger_rows(run_dir):
    """The run's parseable ledger rows; retained for narrow reader callers."""
    return _read_ledger(run_dir)[0]


def _verify_ledger(rows, unreadable=False):
    """Latest durable verify state, retaining entry identity for attribution.

    Rollback marker rows describe an interrupted batch, not a landed attempt,
    and cannot retire the attempt before them. Likewise, only the exact JSON
    boolean ``true`` is success and only ``false`` is a failed launch; a
    malformed row with ``ok`` absent (or another type) is ignored rather than
    silently retiring an earlier host failure. A successful later retry does
    retire it. Legacy failed rows without ``failure_class`` are deliberately
    unknown: ``error`` contains agent-authored text on some runner families.
    """
    latest = {}
    for row in rows:
        entry_id = row.get("entry_id")
        landed = row.get("ok") is True or row.get("ok") is False
        if (row.get("phase") == "verify" and isinstance(entry_id, str) and entry_id
                and not row.get("rolled_back") and landed):
            latest[entry_id] = row
    host = tuple(entry_id for entry_id, row in latest.items()
                 if row.get("ok") is False
                 and row.get("failure_class") == outage_mod.HOST_FAILURE)
    return VerifyLedger(tuple(latest), host, unreadable)


def load_verify_ledger(run_dir):
    """Load #3641's bounded verification-attribution view of the ledger."""
    rows, unreadable = _read_ledger(run_dir)
    return _verify_ledger(rows, unreadable)


# #3893: the levels a ledger row's `requested_effort` may name, on any host that writes one.
# Published from a file in the reviewed tree, so a word outside this set is not copied.
_EFFORT_WORDS = frozenset(("low", "medium", "high", "xhigh", "max"))


def _effort_word(value):
    return value if isinstance(value, str) and value in _EFFORT_WORDS else None


def _ledger_models(rows):
    """The distinct (role, model, requested effort) the ledger's rows name, first seen first.

    The effort is None on a row that records none: a host that takes no effort, or a launch
    from before the run set one (#3893). It is what the launch asked for; no host reports the
    level it ran at.
    """
    triples = {}
    for row in rows:
        model = _model_name(row.get("model"))
        if model:
            triples[(_role_of_entry(row.get("entry_id")), model,
                     _effort_word(row.get("requested_effort")))] = True
    return tuple(triples)


def load_ledger_models(run_dir):
    """The distinct (role, model, requested effort) the run's ledger names, first seen first
    (#3368, #3893).

    The model is only what a host REPORTED for a launch. Never a plan entry's `model`: that is
    what the run requested, and it is None on a host with no model policy. The effort is the
    other way about, and named so: no host reports one, so it is what the launch asked for. A
    session-mode run has no ledger rows, so this is empty there.
    """
    return _ledger_models(_ledger_rows(run_dir))


_SUBSTITUTION_TEXT = ("requested", "bound", "route", "reason")


def _ledger_substitutions(rows):
    out, seen = [], set()
    for row in rows:
        sub = row.get("model_substitution")
        entry = _model_name(row.get("entry_id"))
        if not isinstance(sub, dict) or not entry or entry in seen:
            continue
        fields = {k: _model_name(sub.get(k)) for k in _SUBSTITUTION_TEXT}
        rung = sub.get("rung")
        if not all(fields.values()) or not isinstance(rung, int) or isinstance(rung, bool) \
                or rung < 1:
            continue
        seen.add(entry)
        out.append(dict(entry=entry, role=_role_of_entry(entry), rung=rung, **fields))
    return tuple(out)


_ALIAS_TEXT = ("bound", "answered_by", "since", "source")


def _ledger_aliases(rows):
    out, seen = [], set()
    for row in rows:
        alias = row.get("provider_alias")
        entry = _model_name(row.get("entry_id"))
        if not isinstance(alias, dict) or not entry or entry in seen:
            continue
        fields = {k: _model_name(alias.get(k)) for k in _ALIAS_TEXT}
        if not all(fields.values()):
            continue
        seen.add(entry)
        out.append(dict(entry=entry, role=_role_of_entry(entry), **fields))
    return tuple(out)


def provider_aliases(cost):
    """`meta.provider_aliases` (#3895): every dispatch launched under a model name its
    provider has retired and documents as answered by another model. The ledger sits in
    the reviewed tree, so every string is made inert and a malformed record is skipped."""
    return [dict(alias) for alias in cost.ledger_aliases]


def load_ledger_substitutions(run_dir):
    """Every ledger row whose entry ran on a fallback rung, as `meta.model_substitutions`
    publishes it (#3582): entry, role, requested, bound, route, rung, reason. The ledger sits
    in the reviewed tree, so every string is made inert and a malformed record is skipped."""
    return _ledger_substitutions(_ledger_rows(run_dir))


def model_substitutions(cost):
    """`meta.model_substitutions` (#3582): never silent about a fallback."""
    return [dict(sub) for sub in cost.ledger_substitutions]


def models_used(cost):
    """`meta.models_used` (#3368): the ledger's pairs. With no ledger pairs, the names a host's
    usage.json measured, which no dispatch is tied to, so their role is UNKNOWN_ROLE (session mode,
    `collect_usage`). With neither, empty: a run that recorded no model reports none."""
    if cost.ledger_models:
        # #3893: the effort the launches asked for, beside the model that answered.
        return [{"model": model, "role": role,
                 **({"requested_effort": effort} if effort else {})}
                for role, model, effort in cost.ledger_models]
    by_model = (cost.run_usage or {}).get("by_model")
    names = {_model_name(name) for name in by_model} if isinstance(by_model, dict) else ()
    return [{"model": name, "role": UNKNOWN_ROLE} for name in sorted(filter(None, names))]


def _with_ledger_models(rows, ledger_models):
    """Put the model on each row whose role ran exactly one. A role that ran two stays null, and
    `models_used` names both: picking one would claim what the other's dispatches did not run.

    #3893: the same rule for the effort its launches asked for. One level across the role's
    rows is put beside the model as `requested_effort`; two, or none recorded, and the row
    carries no such key."""
    by_role: dict[str, list[str]] = {}
    efforts: dict[str, set] = {}
    for role, model, effort in ledger_models:
        if model not in by_role.setdefault(role, []):
            by_role[role].append(model)
        efforts.setdefault(role, set()).add(effort)
    for row in rows:
        models = by_role.get(row["role"], ())
        if len(models) == 1:
            row["model"] = models[0]
        asked = efforts.get(row["role"], set())
        if len(asked) == 1 and None not in asked:
            (row["requested_effort"],) = asked
    return rows


def cost_dispatches(scout_profiles_seen, verify_queued, driver_cost=None):
    """Assemble the meta.cost dispatch ledger rows. Pure.

    Plan-less path (`driver_cost` is None -- synthesize pointed at an artifacts
    directory with no `dispatch-plan-driver.json`): a scout row and a single
    queued-count advisor row.

    5.0 driver path (`driver_cost` is a dict of per-class counts): one row per
    real dispatch class -- the review domain-panel cells, the verify
    primary/backup domain-advisor rounds, the per-finding tool-advisor round,
    and the deterministic tool scan.

    #run10: the plan-less path also emitted `fan_out` rows counted by filtering
    plan entries on `role in (panel_review, lens_sweep)`. Driver plan entries
    carry no `role` at all (phases.requests._driver_plan_entries says so outright), and
    the 4.x roles that did are retired (#1441), so that filter matched nothing
    on any run it could still be reached on -- it contributed an always-empty
    list. Removed rather than left as a permanently-zero ledger section.
    """
    scout = [{"phase": "scout", "role": "scout", "model": None,
              "count": scout_profiles_seen}]
    if driver_cost is None:
        return scout + [{"phase": "verify", "role": "advisor", "model": None,
                         "count": verify_queued}]
    # Driver rows carry model=None like the scout/advisor rows above, until
    # `cost_section` fills in what the ledger measured: the count is the
    # load-bearing figure, and token attribution rides the `tokens` slot (null
    # until a host exposes per-dispatch usage). The verify
    # rounds are pipeline phases, always disclosed even at count 0; the tool
    # scan row appears only when the scan actually ran.
    rows = scout + [
        {"phase": "review", "role": "domain_panel", "model": None,
         "count": driver_cost.get("review_cells", 0)},
        {"phase": "verify", "role": "domain_advisor", "model": None,
         "count": driver_cost.get("verify_primary", 0)},
        {"phase": "verify", "role": "domain_advisor_backup", "model": None,
         "count": driver_cost.get("verify_backup", 0)},
        {"phase": "verify", "role": "tool_advisor", "model": None,
         "count": driver_cost.get("verify_tools", 0)},
    ]
    if driver_cost.get("tool_scan", 0):
        rows.append({"phase": "tools", "role": "scan", "model": None,
                     "count": driver_cost["tool_scan"]})
    return rows

def driver_cost_counts(pano_dir, verdicts_dir, tools_produced):
    """Count each 5.0 driver dispatch class from its own on-disk artifact, for
    meta.cost (#1030). Returns None on the legacy path (no
    dispatch-plan-driver.json) so `cost_dispatches` keeps the 4.x shape.

    Every count is artifact-derived -- the driver's gating logic is never
    re-run here:
      review cells   = the (group, domain) cell declarations in
                       dispatch-plan-driver.json (each is one domain-panel
                       dispatch; read straight from the plan, not the validated
                       union, so the count stays faithful to what was declared)
      verify primary = the self-written cell bundles verdicts-<g>-<d>.json
      verify backup  = the ...-backup.json bundles
      tool-advisor   = the return-persisted verdicts/<queue_id>.json files
      tool scan      = the adapters that produced output
                       (`tools_produced`) -- #1335: this counts SPEND, so a
                       no-op scanner still counts; it is deliberately not
                       `tools_ran`, which answers the coverage question
    """
    plan_path = os.path.join(pano_dir, plan_mod.DRIVER_DISPATCH_PLAN)
    if not os.path.lexists(plan_path):
        return None
    try:
        entries = artifacts_mod.read_json(plan_path)
    # tolerant: a corrupt plan counts 0 cells. RecursionError (a RuntimeError,
    # from a deeply nested document) and MemoryError (from a huge one) are part
    # of "corrupt" -- `except (OSError, ValueError)` left both escaping into
    # CostInputs.load, the same way DAT-2808086775 escaped coverage_io.
    except (OSError, ValueError, RecursionError, MemoryError) as exc:
        # `str(exc) or type(exc).__name__`, not `exc or ...`: str(MemoryError())
        # is "" while the instance itself is TRUTHY, so the short form renders
        # "could not be read ()" -- a line an operator cannot act on.
        print("synthesize: %s could not be read (%s); counting 0 review cells"
              % (os.path.basename(plan_path), str(exc) or type(exc).__name__),
              file=sys.stderr)
        entries = []
    # DAT-3713947858: the plan is target-writable (the agentic path globs the
    # run folder out of the SCANNED repository), and "tolerant" above covered
    # only the PARSE -- every scalar document then raised TypeError on the
    # iteration below. Pin the type at the read, announced, the way
    # plan_contract.driver_plan_issues and plan.load_dispatch_plans already do.
    if not isinstance(entries, list):
        print("synthesize: %s is not a JSON array; counting 0 review cells"
              % os.path.basename(plan_path), file=sys.stderr)
        entries = []
    review_cells = sum(1 for e in entries
                       if isinstance(e, dict) and e.get("domain"))
    # #1052: the driver writes BOTH classes of verdict into the SAME verdicts/
    # subdir -- the domain-advisor cell bundles verdicts-<g>-<d>[-backup].json
    # (_verify_out_file) and the per-finding tool-advisor verdicts
    # <queue_id>.json (_tool_verdict_out_file, queue_id = a 16-char sha prefix,
    # never "verdicts-*"). The old code globbed cell bundles from the pano_dir
    # ROOT -- where the driver never writes them -- so primary/backup counted 0
    # and every verdicts/*.json (cell bundles included) was swept into
    # tool_advisor (run-5: 0/0/235). Split on the bundle prefix, both in the
    # subdir where the artifacts actually land.
    vdir = verdicts_dir or os.path.join(pano_dir, "verdicts")
    have_vdir = os.path.isdir(vdir)
    bundles = (safe_glob.under(vdir, "verdicts-*.json")
               if have_vdir else [])
    backup = sum(1 for p in bundles if p.endswith("-backup.json"))
    tool_adv = (sum(1 for p in safe_glob.under(vdir, "*.json")
                    if not os.path.basename(p).startswith("verdicts-"))
                if have_vdir else 0)
    return {"review_cells": review_cells,
            "verify_primary": len(bundles) - backup,
            "verify_backup": backup,
            "verify_tools": tool_adv,
            "tool_scan": len(tools_produced) if tools_produced else 0}


def cost_section(cost, scout_profiles_seen, queued):
    """`meta.cost`: the run's dispatch ledger, derived from the artifacts already
    ingested (scout profiles, dispatch plans, verify queue / driver verdict
    bundles) -- never hand-assembled. On the 5.0 driver path `driver_cost`
    carries the per-class counts so review cells + verify rounds + the tool
    scan are all represented (#1030); it is None only when there is no driver
    plan to read. `tokens` is the host-reported usage when the host wrote
    usage.json (see load_run_usage); still null when it did not."""
    return {
        "dispatches": _with_ledger_models(
            cost_dispatches(scout_profiles_seen, queued, cost.driver_cost), cost.ledger_models),
        "tokens": cost.run_usage,
    }

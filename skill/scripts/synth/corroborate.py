"""Dedupe, cross-panel corroboration and the one pipeline both synthesize
passes share.

Split out of `synth/findings.py` (a pure move) so neither module sits on the
700-line ceiling. `findings` still owns ingestion and normalization; this
module is everything that happens to a normalized list AFTER it is loaded and
BEFORE the report is built -- collapsing same-locus duplicates, reinforcing a
tool+agent pair, and annotating the cross-lens agreement that
`cross_panel.integration_findings` reports.

It reads three names back out of `findings` (`_sev_rank`, `_norm_line`,
`aggregate_tool_findings`), never the other way round: the dependency runs one
way, so neither module needs the other to be fully imported first.
"""
from typing import Any
import scripts.advisory_groups as advisory_groups
import scripts.evidence as evidence_mod
import scripts.ocrdb as ocrdb
from . import codes as codes_mod
from . import findings as findings_mod
from . import severity_cap as severity_cap_mod


RELATED_PANELS = {
    "security": {"architecture", "database", "redteam"},
    "redteam": {"security", "architecture", "database"},
    "architecture": {"security", "database", "redteam"},
    "database": {"security", "architecture", "redteam"},
}

def _conf_rank(f):
    order = ["CERTAIN", "LIKELY", "POSSIBLE", "NOTE"]
    try:
        return order.index(f.get("confidence", "NOTE"))
    except ValueError:
        return len(order)

# Alias the shared predicate instead of re-implementing it (#688): a local copy
# had already drifted from being the single source of the tool/agent provenance
# rule. evidence_mod.is_tool_sourced is the one definition.
def _is_tool_sourced(finding):
    return evidence_mod.is_tool_sourced(finding)

# #2991: the members dedupe drops, kept on their survivor. Dedupe runs BEFORE any
# verdict binds (both passes share it, #443), so it picks the survivor by
# severity alone; a dropped member's own verdict can still matter. A CONFIRMED
# one is restored as its own finding when the survivor's own verdict is not, and
# under a REJECTED survivor so is every member not itself REJECTED (#3716)
# (`verdicts.restore_confirmed`). Underscore-prefixed like `_merged_ids`: never
# serialized (pass 1 drops `_` keys) and stripped before the report. The ONLY
# record of a dropped member since #3202 withdrew #1476's id aliases.
# (Defined in `evidence`, whose verify queue reads it: #3734.)
ABSORBED_FIELD = evidence_mod.ABSORBED_FIELD

# #3786: which dropped member a survivor's aggregation was carried from
# (`_carry_aggregation`), and what the survivor's own `occurrences` was before. The
# carry exists because the member leaves the report. When the member comes back as its
# own finding (`verdicts.restore_confirmed`) it brings its lines with it, and the
# survivor must give them up: a rejected claim about one line was published in
# `discarded_claims` as a claim about every line the scanner flagged. Underscore-prefixed
# and stripped before the report, like the carrier above.
CARRIED_FIELD = "_carried_aggregation"
#: #3734 item 3: on a row, the hits of each scanner finding merged under it whose other
#: lines it does not show as its own (`additional_loci`): one of another category is
#: another issue, and a row with an aggregation of its own keeps it. Published.
MERGED_HITS = "merged_scanner_hits"
#: ...and, never published, which member each entry is for, so that one that comes back
#: takes its entry with it (`return_aggregation`).
_MERGED_HITS_FROM = "_merged_hits_from"


LOAD = ocrdb.LOAD      # `bundle=LOAD`: read the vendored catalog (None is "no catalog")


def merge_rank(finding, bundle):
    """What `dedupe` keeps the lowest of at one line: (severity rank, confidence rank).

    #3727: the severity is the one the finding can finally be PUBLISHED at, as far as
    its own content says, and never the one its reviewer claimed. The controller
    lowers a severity only after the merge: an override with no reason resets it to
    its code's default (`codes.severity_after_discipline`), and a `TST-A1*` claim may
    be capped at MEDIUM (`severity_cap`). Ranked as claimed, a hostile cell's CRITICAL
    and CERTAIN claim won the merge over another cell's confirmed CRITICAL, was then
    demoted to LOW, and the real finding was in neither list: PASS, certified.

    Whether the `TST-A1*` cap applies needs the run's root and groups, which the
    merge does not have (pass 1 and tool-verify share it), so such a claim ranks at
    what the cap would leave. `verdicts.restore_confirmed` knows the rest, and gives
    back a member that the merge left under a lower row."""
    severity = codes_mod.severity_after_discipline(finding, bundle)
    if severity_cap_mod.may_be_coverage_absence_capped(finding, severity):
        severity = severity_cap_mod.CAP_TO
    return evidence_mod.sev_rank({"severity": severity}), _conf_rank(finding)


def merge_key(finding, bundle):
    """`merge_rank`, then what breaks a tie in `dedupe` between a reviewer's claim and
    a scanner finding: the claim.

    #3734: a tie went to the finding loaded first. The driver loads the reviewers'
    files in sorted order and the scanner findings last, so a claim won every tie with
    a scanner finding there; handed the other order, the scanner finding won, and the
    shown row and the gate changed with the order alone. Read on what each finding
    is, the driver's outcome is kept for every order.

    A tie between two claims, or two scanner findings, still goes to the first seen:
    the driver's order is the sorted one, and which of two equal claims is shown is
    the grade attribution of #3734 item 1, not a gate."""
    return merge_rank(finding, bundle) + (_is_tool_sourced(finding),)


def outranks(finding, other, bundle=LOAD):
    """Would `dedupe` keep `finding` over `other` (`merge_key`)? False on a tie, which
    is the first seen. True when there is no `other`."""
    if other is None:
        return True
    bundle = ocrdb.load_bundle() if bundle is LOAD else bundle
    return merge_key(finding, bundle) < merge_key(other, bundle)


def _absorb(best, other):
    """Keep `other` on the survivor that dropped it, transitively (a cluster
    can collapse in stages: what an earlier survivor absorbed travels on)."""
    carried = best.setdefault(ABSORBED_FIELD, [])
    carried.append(other)
    carried.extend(other.pop(ABSORBED_FIELD, []))
    # #3734 item 3: what `other` disclosed of the members it absorbed travels on too.
    for entry in other.pop(MERGED_HITS, []):
        best.setdefault(MERGED_HITS, []).append(entry)
    for pair in other.pop(_MERGED_HITS_FROM, []):
        best.setdefault(_MERGED_HITS_FROM, []).append(pair)


def _reinforce_merge(best, other):
    """Pull missing enrichment from other into best. The agent's cvss and
    exploit_scenario are preferred when either finding has them; other text
    fields are filled only if best lacks them; citations are merged rather
    than overwritten."""
    # Prefer agent-authored cvss/exploit_scenario ONLY when best and other are
    # the SAME issue (category match). _reinforce_merge fires for any same-LOCUS
    # tool+agent pair, so without this gate an agent finding about issue X could
    # clobber a tool survivor's authoritative cvss/exploit_scenario for a
    # DIFFERENT issue Y at the same line (run-4 self-scan C20). Missing fields
    # are still filled from `other` by the fall-back loop below.
    same_issue = str(best.get("category")) == str(other.get("category"))
    if not _is_tool_sourced(other) and same_issue:
        for field in ("cvss", "exploit_scenario"):
            if other.get(field):
                best[field] = other[field]
    # Fall back to the other finding for any still-missing enrichment.
    for field in ("cvss", "exploit_scenario", "impact", "remediation", "references"):
        if not best.get(field) and other.get(field):
            best[field] = other[field]
    evidence_mod.merge_citations(best, other)

# An aggregated survivor sits on its rule's lowest line (#3731; until then
# `findings.aggregate_tool_findings` parked it on a locus an agent had also flagged).
# A claim at that line pairs with it in `dedupe`, which keeps the more severe
# member, usually the agent finding. Without the carry below, that rule's other
# lines and its count left the report with the dropped member, disclosed nowhere.
def _carry_aggregation(best, other):
    """Carry a DROPPED tool member's aggregation onto the survivor (#2361).

    Called only where `other` leaves the report. Its `occurrences` and
    `additional_loci` are the other loci of the same issue, not enrichment,
    so they move as ONE unit and only when: `other` is tool-sourced (agent
    findings declare neither), it is the same issue (category match -- the
    gate `_reinforce_merge` already applies to cvss), its loci are a well-
    typed non-empty list with a count above one (a rule-carrying tool
    finding is stamped `occurrences: 1` when it aggregated nothing), and
    `best` carries no aggregation of its own. A survivor with its own
    aggregation keeps it: two aggregated findings at one locus are two
    issues (#2225, distinct artifacts), never one sum."""
    if not _is_tool_sourced(other):
        return
    loci = other.get("additional_loci")
    count = other.get("occurrences")
    if not (isinstance(loci, list) and loci and isinstance(count, int) and count > 1):
        return
    carried = [dict(locus) for locus in loci if isinstance(locus, dict)]
    if not carried:
        return  # a list with no locus dicts is no aggregation: the count stays with it
    if str(best.get("category")) != str(other.get("category")) or best.get("additional_loci") or (
        isinstance(best.get("occurrences"), int) and best["occurrences"] > 1
    ):
        _disclose_hits(best, other, carried, count)
        return
    best[CARRIED_FIELD] = {"member": other, "occurrences": best.get("occurrences")}
    best["additional_loci"] = carried
    best["occurrences"] = count


def _disclose_hits(best, other, others, count):
    """#3734 item 3: `other`'s lines are not this row's own, and it leaves the report.
    Name them on the row apart from its own lines: the scanner, its rule, its category,
    and every hit, the one at this line first. They were on no row."""
    location = other.get("location")
    entry = {"tool": evidence_mod.tool_name(other), "rule_id": evidence_mod.tool_rule_id(other),
             "category": other.get("category"), "occurrences": count,
             "loci": ([dict(location)] if isinstance(location, dict) else []) + others}
    best.setdefault(MERGED_HITS, []).append(entry)
    best.setdefault(_MERGED_HITS_FROM, []).append((other, entry))


def return_aggregation(finding, returned):
    """Undo `_carry_aggregation` on `finding` when the member it carried from is one of
    `returned` (the members coming back as their own findings), and drop the carrier
    either way (#3786).

    The member is published with its own lines and count, so the finding goes back to
    what it was before the carry: no `additional_loci`, and the `occurrences` it had (an
    agent claim has none; a rule-carrying tool finding that aggregated nothing has 1).
    A carry whose member stays merged is left as it is: there the survivor's row is the
    only place those lines are shown."""
    disclosed = finding.pop(_MERGED_HITS_FROM, ())
    kept = [entry for member, entry in disclosed
            if not any(member is back for back in returned)]
    if disclosed:
        if kept:
            finding[MERGED_HITS] = kept
        else:
            finding.pop(MERGED_HITS, None)
    carried = finding.pop(CARRIED_FIELD, None)
    if carried is None:
        return
    if not any(carried["member"] is back for back in returned):
        return
    finding.pop("additional_loci", None)
    if carried["occurrences"] is None:
        finding.pop("occurrences", None)
    else:
        finding["occurrences"] = carried["occurrences"]

def return_carried(survivor, absorbed, returned):
    """`return_aggregation` over one merge group: the survivor and every member it
    absorbed. A member can hold a carry of its own: it was the survivor of an earlier
    stage of the collapse, carried a dropped scanner member's lines there, and was then
    absorbed in turn (`_absorb` is transitive). Each is asked, and every carrier in the
    group is stripped."""
    for holder in [survivor] + list(absorbed):
        return_aggregation(holder, returned)


def _by_package(members):
    """One rule bucket split by `tool_evidence.package_name`, in first-seen order.

    #2225: dependency-check reports against JARS and is located at the build
    manifest it audited (the manifest-proxy ruling), so two DIFFERENT vulnerable
    artifacts sharing one advisory arrive at the same (file, line, category, rule)
    bucket -- `pom.xml:1` + one CVE -- where the most-severe-survivor rule below
    discarded one of two real vulnerabilities. The ARTIFACT is what makes them
    distinct issues, exactly as the rule id distinguishes advisories at one
    lockfile (the calibration case the rule bucket exists for). npm-audit and
    osv-scanner carry the same shape: every finding at one manifest locus.

    Members that name no artifact stay in ONE bucket together, which is today's
    behaviour unchanged -- a SARIF-path finding and an agent finding never carry
    a package name, and an unnamed member must not be folded into an artifact it
    was never reported against.
    """
    buckets: dict[tuple[str | None, bool, bool, str | None], list[dict[str, Any]]] = {}
    order = []
    for m in members:
        # `evidence.artifact_term` is the one reading of the term, shared with
        # both identity functions and `findings.aggregate_tool_findings` (#2352).
        # #3655 review: so is the first-party mark -- the project's own package and
        # a registry copy of the same name are two artifacts, never one bucket.
        # #3773: a member that carries an advisory record is bucketed by its group
        # (`advisory_groups`) and by nothing else.
        group = advisory_groups.group_of(m)
        # #3765: nor is a member located outside the scan mount one bucket with a
        # member in the tree (`evidence.located_outside`); a group already holds this.
        key = ((evidence_mod.artifact_term(m), evidence_mod.is_first_party_advisory(m),
                evidence_mod.located_outside(m), None)
               if group is None else (None, False, False, group))
        if key not in buckets:
            buckets[key] = []
            order.append(key)
        buckets[key].append(m)
    return [buckets[k] for k in order]

def dedupe(findings, bundle=LOAD):
    """Cluster findings by (file, line). An exactly-two cluster with one tool- and
    one agent-sourced finding is treated as the same issue seen twice (even across
    categories) -> collapse to one reinforced survivor. Larger clusters keep one
    survivor per category AND per tool rule id AND per named artifact — the most
    severe — never merging across categories, across distinct rule ids
    (dependency scanners emit many distinct advisories at one manifest locus;
    each is a distinct issue) or across distinct `tool_evidence.package_name`
    values (#2225: two vulnerable artifacts can share one advisory at one
    manifest; members naming no artifact share one bucket as before); a
    category corroborated by BOTH a tool and an agent within such a cluster is
    still reinforced in place. Same file+line+category+rule findings are
    intentionally deduped to the most severe.
    Findings without a file OR without a concrete integer line pass through
    unmerged unless their normalized public content is identical (#2992 M5).
    Clustering them on file+category alone would drop distinct issues that
    merely omit a line number; exact duplicates are fungible and otherwise
    publish the same content-derived id twice."""
    bundle = ocrdb.load_bundle() if bundle is LOAD else bundle

    def rank(finding):
        return merge_key(finding, bundle)

    passthrough = []
    locus_free_content = []
    by_locus: dict[tuple[str, int], list[dict[str, Any]]] = {}
    order = []
    for f in findings:
        loc = f.get("location") or {}
        fkey = evidence_mod.norm_path(loc.get("file"))
        line = findings_mod._norm_line(loc.get("line_start"))
        if not fkey or not isinstance(line, int):
            # Identity is decided before the public id is bound: an agent's id
            # is regenerated from content, and controller-only `_group` et al.
            # are not finding content. Dict equality deliberately keeps every
            # non-identical locus-free claim separate.
            content = {
                key: value for key, value in f.items()
                if key != "id" and not str(key).startswith("_")
            }
            if content in locus_free_content:
                continue
            locus_free_content.append(content)
            passthrough.append(f)
            continue
        key = (fkey, line)
        if key not in by_locus:
            by_locus[key] = []
            order.append(key)
        by_locus[key].append(f)

    result = []
    for key in order:
        group = by_locus[key]
        tool_srcd = [f for f in group if _is_tool_sourced(f)]
        agent_srcd = [f for f in group if not _is_tool_sourced(f)]
        # #3649: never the exactly-two collapse for an ingest-proved first-party
        # advisory. Keeping the more severe member let an agent's claim -- which
        # varies run to run -- absorb the advisory, so on identical tool output it
        # was first-party in one run and queued to the advisor (or gone) in the
        # next. The general branch below keeps both: the advisory stays first-party
        # (reinforced when the agent agrees on category), the agent claim its own.
        # #3755: nor for a scanner finding ingest placed in a test path or a dev-only
        # manifest. Its row is out of the gate by a rule; made one row with a reviewer's
        # claim it was in the gate when the claim was the more severe, and a confirmed
        # claim lost its own standing when it was not.
        if (len(group) == 2 and len(tool_srcd) == 1 and len(agent_srcd) == 1
                and not evidence_mod.is_first_party_advisory(tool_srcd[0])
                and evidence_mod.path_context(tool_srcd[0]) is None
                # #3773 (decision E): nor for a scanner advisory. A reviewer's claim is
                # not merged onto an advisory by sitting at its file and line; it
                # stays its own row beside it.
                and advisory_groups.group_of(tool_srcd[0]) is None):
            best = min(group, key=rank)
            other = agent_srcd[0] if _is_tool_sourced(best) else tool_srcd[0]
            best["reinforced"] = True
            _reinforce_merge(best, other)
            _carry_aggregation(best, other)
            _absorb(best, other)
            result.append(best)
        else:
            by_cat: dict[str | None, list[dict[str, Any]]] = {}
            corder = []
            for f in group:
                ck = f.get("category")
                if ck not in by_cat:
                    by_cat[ck] = []
                    corder.append(ck)
                by_cat[ck].append(f)
            for ck in corder:
                members = by_cat[ck]
                cat_has_tool = any(_is_tool_sourced(m) for m in members)
                cat_has_agent = any(not _is_tool_sourced(m) for m in members)
                # Sub-bucket by tool rule id: dependency scanners emit MANY
                # distinct advisories at the same manifest locus (lockfile:1)
                # under one category — collapsing those to one-per-category
                # silently discarded real CVEs (calibration 2026-08-03: 22
                # osv findings -> 3 survivors). Distinct rule_ids are distinct
                # issues; agent findings (no rule_id) share one bucket as before.
                by_rule: dict[Any, list[dict[str, Any]]] = {}
                rorder = []
                for m in members:
                    rk = evidence_mod.tool_rule_id(m) if _is_tool_sourced(m) else None
                    # #3773: an advisory's bucket is its group, never its rule id: two
                    # scanners name one advisory by two ids. A tuple, so that no rule
                    # id can spell one.
                    group = advisory_groups.group_of(m)
                    if group is not None:
                        rk = (advisory_groups.GROUP_FIELD, group)
                    if rk not in by_rule:
                        by_rule[rk] = []
                        rorder.append(rk)
                    by_rule[rk].append(m)
                for rk in rorder:
                    # ...then by the ARTIFACT the advisory is about (#2225), so
                    # two jars sharing one CVE at one manifest both survive.
                    for sub in _by_package(by_rule[rk]):
                        best = min(sub, key=rank)
                        if cat_has_tool and cat_has_agent:
                            # Category-level tool+agent corroboration still marks
                            # every surviving member of the category reinforced;
                            # enrichment merges stay within the same rule bucket.
                            best["reinforced"] = True
                            # If the surviving member is agent-sourced (rk is None),
                            # merge a representative tool finding so `reinforced`
                            # remains tool-reported by construction (see evidence.py).
                            if rk is None:
                                best_tool = min(
                                    [m for m in members if _is_tool_sourced(m)], key=rank)
                                _reinforce_merge(best, best_tool)
                                # no _carry_aggregation: best_tool stays in the report (#2361)
                            for m in sub:
                                if m is not best:
                                    _reinforce_merge(best, m)
                        # Absorb EVERY collapsed member (#2991) -- the
                        # corroboration branch above is conditional, the drop is not.
                        # #2361: the carry belongs to the DROP, not to corroboration,
                        # so a tool-only sub-bucket keeps its aggregation too.
                        for m in sub:
                            if m is not best:
                                _carry_aggregation(best, m)
                                _absorb(best, m)
                        result.append(best)
    return result + passthrough

# Cross-panel corroboration groups findings from DIFFERENT panels at a nearby
# locus. Anchor-bounded so a cluster never spans more than this many lines (no
# transitive chaining); 2 catches adjacent-line citations (e.g. a function def
# vs the vulnerable call inside it) while staying tight against false joins.
CORROBORATION_LINE_WINDOW = 2

def _max_severity(findings):
    """Return the most-severe severity label among findings."""
    return min(findings, key=findings_mod._sev_rank).get("severity", "INFO")

def cross_panel_corroboration(findings, window=CORROBORATION_LINE_WINDOW):
    """Surface cross-LENS agreement WITHOUT collapsing the distinct-lens findings.

    Distinct from dedupe (which collapses true same-lens duplicates and handles
    tool+agent reinforce). Cross-panel corroboration keys on (file, line-proximity)
    across DIFFERENT panels — deliberately NOT on category, because the same real
    issue seen through security/test/code lenses carries different categories by
    nature. When >=2 DISTINCT panels flag a nearby locus, each participating
    finding is annotated in place (`corroborated`/`corroborated_by`; confidence is
    left untouched — it is the reviewer's self-assessment, never the pipeline's)
    and a summary entry is returned for cross_panel.integration_findings.
    Requiring >=2 distinct panels is the guard against false corroboration: two
    same-panel findings, or findings at different files or beyond the line
    window, do NOT corroborate.
    """
    candidates = []
    for f in findings:
        loc = f.get("location") or {}
        fkey = evidence_mod.norm_path(loc.get("file"))
        line = findings_mod._norm_line(loc.get("line_start"))
        if fkey and isinstance(line, int):
            candidates.append((fkey, line, f))
    candidates.sort(key=lambda t: (t[0], t[1]))

    def _panels_related(p1, p2):
        if p1 == p2:
            return False
        # Panels outside the explicit map retain the legacy behavior: any two
        # distinct panels corroborate (preserves code/test/security pairings).
        if p1 in RELATED_PANELS and p2 in RELATED_PANELS:
            return p2 in RELATED_PANELS[p1] or p1 in RELATED_PANELS[p2]
        return True

    integration = []
    i, n = 0, len(candidates)
    while i < n:
        fkey, anchor = candidates[i][0], candidates[i][1]
        j = i + 1
        # admit while same file and within `window` lines of the anchor (the
        # cluster's lowest line) — bounds cluster width, so no runaway chaining.
        while j < n and candidates[j][0] == fkey and candidates[j][1] - anchor <= window:
            j += 1
        cluster = candidates[i:j]
        members = [c[2] for c in cluster]
        panels = sorted({m.get("panel") for m in members if m.get("panel")})
        if len(panels) >= 2 and any(_panels_related(p1, p2)
                                    for p1 in panels for p2 in panels):
            for m in members:
                m["corroborated"] = True
                m["corroborated_by"] = list(panels)
            line_starts = [c[1] for c in cluster]
            line_ends = []
            for c in cluster:
                le = findings_mod._norm_line((c[2].get("location") or {}).get("line_end"))
                line_ends.append(le if isinstance(le, int) else c[1])
            ls = min(line_starts)
            categories = sorted({m.get("category") for m in members if m.get("category")})
            ids = [m.get("id") for m in members if m.get("id")]
            integration.append({
                "location": {"file": fkey, "line_start": ls,
                             "line_end": max(line_ends)},
                "panels": panels,
                "categories": categories,
                "finding_ids": ids,
                "severity": _max_severity(members),
                "confidence": "CERTAIN",
                "summary": "%d panels (%s) independently flagged %s:%d" % (
                    len(panels), ", ".join(panels), fkey, ls),
            })
        i = j
    return integration

def prepare_findings(findings, bundle=LOAD):
    """Dedupe + cross-panel corroboration. Extracted so pass 1 (--emit-verify-queue)
    can compute the queue with the same deterministic pipeline as pass 2."""
    findings = dedupe(findings, bundle)
    integration = cross_panel_corroboration(findings)
    return findings, integration

def prepare_for_queue(findings, bundle=LOAD, assignment=None):
    """Aggregate, then prepare — the ONE pipeline both passes must share.

    #443: pass 1 (--emit-verify-queue) used to call prepare_findings alone
    while build_report aggregated first, so the two passes fed
    build_verify_queue different lists and every queue position after the
    first tool merge shifted. Both passes call this now; identity is
    content-addressed on top of it (evidence.build_verify_queue).

    `assignment` is `advisory_groups.assign(findings)` when the caller has made it
    already, to read what it left unjoined (#3748). It must be of this same list, as
    it stands: `aggregate_tool_findings` checks, and raises ValueError otherwise.
    """
    return prepare_findings(findings_mod.aggregate_tool_findings(findings, assignment), bundle)

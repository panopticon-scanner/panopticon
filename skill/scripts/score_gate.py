"""Deterministic verify-summon score gate for the 5.0 review matrix.

Pure functions over the discrete severity / confidence / evidence.status values
a finding already carries, and the catalog its caller read. No I/O, no dispatch. See
docs/superpowers/specs/2026-08-14-panopticon-5.0-domain-panel-matrix-design.md §7.

#3875: every function that scores takes the run's catalog, and there is no way to
score without saying which. A finding is scored on the HIGHER of the severity its
reviewer claimed and the one the report would publish for it (`scored_weight`).
The verify phase's primary and backup gates, the reply check that re-derives the
backup's scope, and synthesis's "was an answer owed" all score here, so they
cannot disagree about which cell an advisor is asked about.
"""

from scripts import evidence
from scripts.synth import codes

SEVERITY_WEIGHT = {"CRITICAL": 20, "HIGH": 5, "MEDIUM": 2, "LOW": 0, "INFO": 0}
CONFIDENCE_MULT = {"CERTAIN": 1.0, "LIKELY": 0.9, "POSSIBLE": 0.8, "NOTE": 0.4}
EVIDENCE_FACTOR = {
    "rejected": 0.0,
    "needs_more_info": 0.5,
    "unverified": 1.0,
    "tool_reported": 1.0,
    "corroborated": 1.5,
    "advisor_confirmed": 1.5,
    "tool_confirmed": 1.5,
    # #1638 P16: a primary CONFIRMED whose backup could not reach the evidence.
    # Scored as the confirmation it is -- the backup reported a scope failure,
    # not a doubt, and demoting the score would let the fence decide the gate.
    "backup_scope_limited": 1.5,
}
# Enforce that every canonical evidence status is accounted for in the score gate
if set(EVIDENCE_FACTOR) != set(evidence.EVIDENCE_STATUSES):
    raise ValueError("EVIDENCE_FACTOR keys do not match EVIDENCE_STATUSES")
PRIMARY_FLOOR = 1.5   # F_p — the per-cell advisor engages at/above this
BACKUP_FLOOR = 8.0    # F_b — a category backup sub-advisor is summoned at/above this

_DEFAULT_CONF = CONFIDENCE_MULT["POSSIBLE"]   # unknown confidence → POSSIBLE


def scored_weight(finding, bundle):
    """The severity weight a finding is scored on (#3875): the higher of the weight
    of the severity its reviewer claimed and that of the one the report would
    publish for it (`synth.codes.severity_after_discipline`, on `bundle`: the run's
    catalog, or None for none).

    The two differ whenever the discipline moves a claim. With a catalog that has
    ranges, a claim below its code's default and without a valid override is raised
    to the default; on any catalog, so is one whose override gives no reason. Scored
    as claimed, `SEC-A2A` filed LOW was published CRITICAL without an advisor ever
    being asked, and the run passed as certified; filed MEDIUM and confirmed once,
    it failed the gate without the second opinion a CRITICAL gets.

    The higher of the two, never the published one alone: a claim the discipline
    will lower is still asked about, as it was before."""
    return max(SEVERITY_WEIGHT.get(finding.get("severity"), 0),
               SEVERITY_WEIGHT.get(codes.severity_after_discipline(finding, bundle), 0))


def finding_score(finding, bundle):
    """severity_weight × confidence_mult × evidence_factor for one finding.

    Unknown/absent values fall to their safe default (severity → INFO=0,
    confidence → POSSIBLE, evidence.status → unverified), matching
    synth.findings.normalize_finding. The severity is `scored_weight`'s.
    """
    sev = scored_weight(finding, bundle)
    conf = CONFIDENCE_MULT.get(finding.get("confidence"), _DEFAULT_CONF)
    # evidence may be absent (-> treat as {}) or, defensively, a non-dict;
    # a missing/unknown status and a non-dict evidence both resolve to the
    # unverified factor (1.0) via EVIDENCE_FACTOR.get(..., 1.0) below.
    finding_evidence = finding.get("evidence")
    status = (finding_evidence.get("status", "unverified")
              if isinstance(finding_evidence, dict) else "unverified")
    ev = EVIDENCE_FACTOR.get(status, 1.0)
    return round(sev * conf * ev, 6)


def score(findings, bundle):
    """Sum of finding_score over the category's findings in a cell."""
    return round(sum(finding_score(f, bundle) for f in findings), 6)


def should_engage_primary(findings, bundle):
    """Does the primary per-cell advisor verify this cell (vs. skip + disclose)?"""
    return score(findings, bundle) >= PRIMARY_FLOOR


def should_summon_backup(findings, bundle):
    """Is a category backup sub-advisor summoned for this cluster?"""
    return score(findings, bundle) >= BACKUP_FLOOR

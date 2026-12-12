import json
import math
import os
from pathlib import Path
import subprocess
import sys

import pytest

import scripts.evidence as evidence
import scripts.ocrdb as ocrdb
import scripts.score_gate as sg
import scripts.synth.codes as codes
import scripts.synth.findings as findings_mod
from tests._test_helpers import shipped_catalog_with_ranges_stripped


def test_the_evidence_module_is_the_package_one_not_a_second_copy():
    # #1679: score_gate imported `evidence` FLAT-first, and the driver puts
    # both the package root and the flat scripts dir on PYTHONPATH -- so every
    # real run held two distinct `evidence` module objects. Harmless while the
    # module is stateless; a single module-level datum would silently split,
    # and the EVIDENCE_FACTOR/EVIDENCE_STATUSES check at import time would then
    # be comparing one copy against the other. Package first, flat fallback:
    # the pattern host_disclosure.py and model_resolver.py already use.
    assert sg.evidence is evidence


@pytest.mark.parametrize("mode", ("package", "both"))
def test_fresh_import_preserves_search_path_and_evidence_identity(tmp_path, mode):
    scripts = Path(sg.__file__).resolve().parent
    roots = {"package": [scripts.parent], "both": [scripts.parent, scripts]}[mode]
    env = dict(os.environ, PYTHONPATH=os.pathsep.join(map(str, roots)))
    program = (
        "import importlib, json, sys\n"
        "before = list(sys.path)\n"
        "gate = importlib.import_module(sys.argv[1])\n"
        "evidence = importlib.import_module(gate.evidence.__name__)\n"
        "print(json.dumps([before == sys.path, gate.evidence is evidence, "
        "sorted(n for n in sys.modules if n in ('evidence', 'scripts.evidence'))]))\n"
    )
    result = subprocess.run([sys.executable, "-S", "-c", program, "scripts.score_gate"],
                            cwd=tmp_path, env=env, capture_output=True, text=True,
                            check=True, timeout=30)
    assert json.loads(result.stdout) == [True, True, ["scripts.evidence"]]


# #3875: every scoring function takes the run's catalog. The tests of the weights and
# the floors score with none, where a finding is scored as claimed; the tests of the
# severity it is scored on (below) use real ones.
NO_CATALOG = None


def _f(sev, conf="POSSIBLE", status="unverified"):
    return {"severity": sev, "confidence": conf, "evidence": {"status": status}}


def test_anchor_twenty_lows_never_summon():
    findings = [_f("LOW")] * 20
    if not (sg.score(findings, NO_CATALOG) == 0.0): raise AssertionError()
    if sg.should_summon_backup(findings, NO_CATALOG) is not False: raise AssertionError()
    if sg.should_engage_primary(findings, NO_CATALOG) is not False: raise AssertionError()  # all-LOW cell → below F_p


def test_anchor_one_high_four_med_summons():
    findings = [_f("HIGH")] + [_f("MEDIUM")] * 4
    if not (math.isclose(sg.score(findings, NO_CATALOG), 10.4, rel_tol=1e-5)): raise AssertionError()  # 5*.8 + 4*(2*.8)
    if sg.should_summon_backup(findings, NO_CATALOG) is not True: raise AssertionError()


def test_anchor_lone_critical_summons():
    if not (sg.score([_f("CRITICAL")], NO_CATALOG) == 16.0): raise AssertionError()  # 20*.8
    if sg.should_summon_backup([_f("CRITICAL")], NO_CATALOG) is not True: raise AssertionError()


def test_lone_high_engages_but_no_backup():
    if not (sg.score([_f("HIGH")], NO_CATALOG) == 4.0): raise AssertionError()
    if sg.should_summon_backup([_f("HIGH")], NO_CATALOG) is not False: raise AssertionError()
    if sg.should_engage_primary([_f("HIGH")], NO_CATALOG) is not True: raise AssertionError()


def test_rejected_finding_drops_to_zero():
    if not (sg.finding_score(_f("CRITICAL", status="rejected"), NO_CATALOG) == 0.0): raise AssertionError()


def test_corroborated_lifts_confirmed_cluster():
    findings = [_f("HIGH", status="corroborated")] + [_f("MEDIUM", status="corroborated")] * 4
    if not (math.isclose(sg.score(findings, NO_CATALOG), 15.6, rel_tol=1e-5)): raise AssertionError()  # 1.5 × 10.4


def test_unknown_values_fall_to_safe_defaults():
    # unknown severity → INFO(0); unknown confidence → POSSIBLE(.8); no evidence → unverified(1.0)
    if not (sg.finding_score({"severity": "BOGUS"}, NO_CATALOG) == 0.0): raise AssertionError()
    if not (sg.finding_score({"severity": "MEDIUM"}, NO_CATALOG) == 1.6): raise AssertionError()   # 2 * .8 * 1.0


def test_non_dict_evidence_falls_to_unverified():
    # non-dict evidence must not raise; falls to unverified factor 1.0
    if not (sg.finding_score({"severity": "MEDIUM", "evidence": "oops"}, NO_CATALOG) == 1.6): raise AssertionError()


def test_backup_floor_boundary_exactly_summons():
    # exactly F_b (8.0): 4 x MEDIUM/CERTAIN/unverified = 4*(2*1.0*1.0)
    findings = [_f("MEDIUM", conf="CERTAIN")] * 4
    if not (sg.score(findings, NO_CATALOG) == 8.0): raise AssertionError()
    if sg.should_summon_backup(findings, NO_CATALOG) is not True: raise AssertionError()   # >= boundary


def test_just_below_backup_floor_does_not_summon():
    findings = [_f("MEDIUM", conf="CERTAIN")] * 3     # 6.0 < 8.0
    if not (sg.score(findings, NO_CATALOG) == 6.0): raise AssertionError()
    if sg.should_summon_backup(findings, NO_CATALOG) is not False: raise AssertionError()
    if sg.should_engage_primary(findings, NO_CATALOG) is not True: raise AssertionError()  # 6.0 >= F_p 1.5


def test_below_primary_floor_does_not_engage():
    # MEDIUM/POSSIBLE/needs_more_info = 2*0.8*0.5 = 0.8 < 1.5
    f = _f("MEDIUM", conf="POSSIBLE", status="needs_more_info")
    if not (sg.finding_score(f, NO_CATALOG) == 0.8): raise AssertionError()
    if sg.should_engage_primary([f], NO_CATALOG) is not False: raise AssertionError()


def test_every_evidence_status_has_its_expected_numeric_weight():
    # HIGH/CERTAIN has weight 5. These are contract values, independent of
    # EVIDENCE_FACTOR, so a changed status cannot rewrite the oracle.
    expected = (
        ("rejected", 0.0),
        ("needs_more_info", 2.5),
        ("unverified", 5.0),
        ("tool_reported", 5.0),
        ("corroborated", 7.5),
        ("advisor_confirmed", 7.5),
        ("tool_confirmed", 7.5),
        ("backup_scope_limited", 7.5),
    )
    for status, value in expected:
        assert sg.finding_score(_f("HIGH", "CERTAIN", status), NO_CATALOG) == value, status


def test_every_confidence_multiplier_and_material_severity_weight():
    for confidence, expected in (("CERTAIN", 5.0), ("LIKELY", 4.5),
                                 ("POSSIBLE", 4.0), ("NOTE", 2.0)):
        assert sg.finding_score(_f("HIGH", confidence), NO_CATALOG) == expected, confidence
    for severity, expected in (("CRITICAL", 20.0), ("HIGH", 5.0),
                               ("MEDIUM", 2.0), ("LOW", 0.0), ("INFO", 0.0)):
        assert sg.finding_score(_f(severity, "CERTAIN"), NO_CATALOG) == expected, severity


def test_primary_and_backup_boundaries_use_scores_even_for_confirmed_statuses():
    # Confirmation is a score factor, not a bypass around either floor.
    below_primary = _f("MEDIUM", "NOTE", "corroborated")  # 2 * .4 * 1.5
    near_primary = [_f("HIGH", "NOTE", "needs_more_info"),
                    _f("MEDIUM", "NOTE", "needs_more_info")]
    above_primary = _f("MEDIUM", "POSSIBLE", "tool_reported")
    below_backup = _f("HIGH", "CERTAIN", "backup_scope_limited")
    at_backup = [_f("MEDIUM", "CERTAIN", "unverified")] * 4
    assert sg.finding_score(below_primary, NO_CATALOG) == 1.2
    assert sg.should_engage_primary([below_primary], NO_CATALOG) is False
    assert sg.score(near_primary, NO_CATALOG) == 1.4
    assert sg.should_engage_primary(near_primary, NO_CATALOG) is False, "1.4 is below the 1.5 primary floor"
    assert sg.finding_score(above_primary, NO_CATALOG) == 1.6
    assert sg.should_engage_primary([above_primary], NO_CATALOG) is True
    assert sg.finding_score(below_backup, NO_CATALOG) == 7.5
    assert sg.should_engage_primary([below_backup], NO_CATALOG) is True
    assert sg.should_summon_backup([below_backup], NO_CATALOG) is False
    assert sg.score(at_backup, NO_CATALOG) == 8.0
    assert sg.should_summon_backup(at_backup, NO_CATALOG) is True
    assert sg.should_summon_backup([_f("CRITICAL", "CERTAIN", "needs_more_info")], NO_CATALOG) is True


# --- #3875: the severity a finding is scored on --------------------------------------

ABSENT = object()


def _with_ranges():
    """A catalog in which every code has a `severity_range`: the shipped one, since
    OCRDb 0.7.0 (#3856)."""
    return ocrdb.load_bundle()


def _without_ranges():
    """The shipped catalog with every `severity_range` taken out: what a catalog was
    until 0.7.0."""
    return shipped_catalog_with_ranges_stripped()


def _claim(code, severity, override=ABSENT, **more):
    claim = {"severity": severity, "confidence": "POSSIBLE", **more}
    if code is not None:
        claim["code"] = code
    if override is not ABSENT:
        claim["severity_override"] = override
    return claim


LOWERED = {"reason": "test-or-fixture-scope: only the fixture's own file"}

# (code, severity claimed, override, weight on a catalog with ranges, weight on one
# with none). SEC-A2A's default is CRITICAL, SEC-A1A's HIGH and COD-A1A's MEDIUM, on both.
SCORED_ON = [
    # Below the default with no override: raised to it where there are ranges.
    ("SEC-A2A", "LOW", ABSENT, 20, 0),
    ("SEC-A2A", "MEDIUM", ABSENT, 20, 2),
    ("SEC-A1A", "LOW", ABSENT, 5, 0),
    # An override that gives no reason: the default, on any catalog.
    ("SEC-A2A", "LOW", {}, 20, 20),
    ("SEC-A2A", "MEDIUM", {"from": "CRITICAL", "to": "MEDIUM"}, 20, 20),
    # A reason that is not one of the controlled modifiers lowers nothing where there
    # are ranges, and one that is stands on both.
    ("SEC-A2A", "LOW", {"reason": "it looked minor"}, 20, 0),
    ("SEC-A2A", "LOW", LOWERED, 0, 0),
    # Above the default: the report lowers it, and it is still scored as claimed.
    ("COD-A1A", "CRITICAL", ABSENT, 20, 20),
    ("COD-A1A", "HIGH", ABSENT, 5, 5),
    # At the default, and with nothing the catalog holds: as claimed.
    ("SEC-A2A", "CRITICAL", ABSENT, 20, 20),
    (None, "LOW", ABSENT, 0, 0),
    (None, "HIGH", ABSENT, 5, 5),
    ("SEC-Z9Z", "LOW", ABSENT, 0, 0),
]


@pytest.mark.parametrize("code,severity,override,ranged,unranged", SCORED_ON)
def test_a_claim_is_scored_on_the_higher_of_the_claimed_and_the_published(
        code, severity, override, ranged, unranged):
    claim = _claim(code, severity, override)
    assert sg.scored_weight(claim, _with_ranges()) == ranged
    assert sg.scored_weight(claim, _without_ranges()) == unranged
    # With no catalog there is nothing to publish it by: as claimed.
    assert sg.scored_weight(claim, NO_CATALOG) == sg.SEVERITY_WEIGHT[severity]
    assert claim == _claim(code, severity, override), "scoring changes nothing"


def test_one_catalog_of_these_tests_has_ranges_and_the_other_has_none():
    """The two columns above are two rules only while this holds."""
    assert ocrdb.severity_range(_without_ranges(), "SEC-A2A") is None
    assert ocrdb.severity_range(_with_ranges(), "SEC-A2A")
    for bundle in (_without_ranges(), _with_ranges()):
        assert [ocrdb.default_severity(bundle, code)
                for code in ("SEC-A2A", "SEC-A1A", "COD-A1A")] == ["CRITICAL", "HIGH", "MEDIUM"]


def test_what_the_discipline_leaves_alone_is_scored_as_it_stands():
    ranged = _with_ranges()
    # A scanner's severity is its own axis.
    assert sg.scored_weight(_claim("SEC-A2A", "LOW", source="tool:semgrep"), ranged) == 0
    # A severity nobody could read is CRITICAL already (#3860).
    unread = findings_mod.normalize_finding(
        {"code": "COD-A1A", "severity": "SEVERE", "title": "t", "description": "d",
         "location": {"file": "a.py", "line_start": 1}})
    assert findings_mod.severity_unread(unread)
    assert sg.scored_weight(unread, ranged) == 20
    # The doc-tree policy's INFO is not a claim to hold to a default (#3863).
    doc = _claim("SEC-A1A", "INFO", **{findings_mod.DOC_TREE_FIELD: True})
    assert findings_mod.governed_by_doc_policy(doc)
    assert sg.scored_weight(doc, ranged) == 0


def test_no_claim_is_scored_below_what_it_claims_or_below_what_is_published():
    """Every code of a catalog with ranges, at every severity, with and without an
    override. Scored as claimed alone, a raised claim was never asked about; scored as
    published alone, a claim the report lowers would stop being asked about."""
    ranged = _with_ranges()
    overrides = (ABSENT, {}, LOWERED, {"reason": "it is reachable", "rung": "raise_when[0]"})
    raised = lowered = checked = 0
    for domain in ranged["domains"].values():
        for code, entry in domain["entries"].items():
            if not isinstance(entry, dict):
                continue
            for severity in sg.SEVERITY_WEIGHT:
                for override in overrides:
                    claim = _claim(code, severity, override)
                    claimed = sg.SEVERITY_WEIGHT[severity]
                    published = sg.SEVERITY_WEIGHT[codes.severity_after_discipline(claim, ranged)]
                    assert sg.scored_weight(claim, ranged) == max(claimed, published), claim
                    raised += published > claimed
                    lowered += published < claimed
                    checked += 1
    assert checked > 5000 and raised > 1000 and lowered > 1000, (checked, raised, lowered)


def test_every_function_that_scores_reads_the_catalog_it_is_given():
    ranged = _with_ranges()
    low, medium = _claim("SEC-A2A", "LOW"), _claim("SEC-A2A", "MEDIUM")
    confirmed = dict(medium, evidence={"status": "advisor_confirmed"})
    # The issue's first row: published CRITICAL, and scored 0.
    assert sg.finding_score(low, ranged) == 16.0 and sg.finding_score(low, NO_CATALOG) == 0.0
    assert sg.score([low, low], ranged) == 32.0 and sg.score([low, low], NO_CATALOG) == 0.0
    assert sg.should_engage_primary([low], ranged) is True
    assert sg.should_engage_primary([low], NO_CATALOG) is False
    # Its third: confirmed once at MEDIUM is 2.4, under the backup's floor.
    assert sg.finding_score(confirmed, NO_CATALOG) == 2.4
    assert sg.should_summon_backup([confirmed], NO_CATALOG) is False
    assert sg.should_summon_backup([confirmed], ranged) is True


@pytest.mark.parametrize("scoring", (sg.finding_score, sg.score, sg.should_engage_primary,
                                      sg.should_summon_backup, sg.scored_weight))
def test_nothing_scores_without_being_told_which_catalog(scoring):
    """One decision for every place that scores: none can leave the catalog out and
    fall back to the severity claimed."""
    subject = _claim("SEC-A2A", "LOW")
    with pytest.raises(TypeError):
        scoring(subject if scoring in (sg.finding_score, sg.scored_weight) else [subject])

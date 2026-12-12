import json
import scripts.synth.findings as findings_mod
import scripts.synth.plan as plan_mod
import scripts.synth.report as report_mod

def _cell_file(tmp_path, group, domain, sev, line=1, verdict=None):
    fp = tmp_path / ("findings-%s-%s.json" % (group, domain))
    fp.write_text(json.dumps({"findings": [
        {"domain": domain, "code": "%s-A1A" % domain, "severity": sev, "title": "t",
         "description": "x", "location": {"file": "a.py", "line_start": line},
         "category": "authz"}]}))
    return str(fp)

def test_engaged_matrix_cells_uses_fp():
    f_hi = {"_group": "app", "domain": "SEC", "severity": "HIGH", "title": "t",
            "category": "x", "location": {"file": "a.py", "line_start": 1}}
    f_lo = {"_group": "app", "domain": "QAL", "severity": "LOW", "title": "t",
            "category": "x", "location": {"file": "a.py", "line_start": 2}}
    cells = plan_mod.engaged_matrix_cells([f_hi, f_lo], None)
    assert ("app", "SEC") in cells and ("app", "QAL") not in cells

def test_below_gate_cell_does_not_force_inconclusive(tmp_path):
    fp = _cell_file(tmp_path, "app", "QAL", "LOW")   # score 0 < F_p, no advisor owed
    findings = findings_mod.load_findings([fp])
    report = report_mod.build_report(report_mod.ReportInputs(
        run=report_mod.RunConfig(target="src", fail_on="high", timestamp="2026-08-15T00:00:00Z"),
        findings=findings_mod.FindingSet(findings=findings, verdicts_supplied=True),
    ))
    assert report["summary"]["gate"] != "INCONCLUSIVE"

def test_engaged_unverified_cell_forces_inconclusive(tmp_path):
    fp = _cell_file(tmp_path, "app", "SEC", "HIGH")  # score >= F_p, no verdict
    findings = findings_mod.load_findings([fp])
    report = report_mod.build_report(report_mod.ReportInputs(
        run=report_mod.RunConfig(target="src", fail_on="high", timestamp="2026-08-15T00:00:00Z"),
        findings=findings_mod.FindingSet(findings=findings, verdicts_supplied=True),
    ))
    assert report["summary"]["gate"] == "INCONCLUSIVE"
    assert report["meta"]["coverage"]["verify_matrix"]["unverified_engaged"] \
        == [["app", "SEC"]]


def test_a_cell_owed_on_the_published_severity_is_inconclusive_when_unanswered(tmp_path):
    """#3875. `SEC-A2A` filed LOW with no override is published CRITICAL on a catalog
    with ranges. Scored as claimed, its cell was below the gate: no advisor was owed,
    and the report passed and called its coverage certified. Owed and unanswered, it
    is INCONCLUSIVE, and the cell is named."""
    import copy
    import os
    import scripts.ocrdb as ocrdb
    fp = tmp_path / "findings-app-SEC.json"
    fp.write_text(json.dumps({"findings": [
        {"domain": "SEC", "code": "SEC-A2A", "severity": "LOW", "title": "t",
         "description": "x", "location": {"file": "a.py", "line_start": 1},
         "category": "injection"}]}))
    with open(os.path.join(os.path.dirname(__file__), "fixtures", "ocrdb-0.7.0-dev.json"),
              encoding="utf-8") as fh:
        ranged = json.load(fh)
    loaded = findings_mod.load_findings([str(fp)])
    for bundle, severity, gate, certified, unverified in (
            (ranged, "CRITICAL", "INCONCLUSIVE", False, [["app", "SEC"]]),
            (ocrdb.load_bundle(), "LOW", "PASS", True, [])):
        report = report_mod.build_report(report_mod.ReportInputs(
            run=report_mod.RunConfig(target="src", fail_on="critical",
                                     timestamp="2026-08-15T00:00:00Z"),
            findings=findings_mod.FindingSet(findings=copy.deepcopy(loaded),
                                             verdicts_supplied=True, ocrdb_bundle=bundle),
        ))
        finding, = report["findings"]
        assert (finding["severity"], finding["evidence"]["status"]) == (severity, "unverified")
        assert (report["summary"]["gate"], report["summary"]["coverage_certified"]) \
            == (gate, certified)
        assert report["meta"]["coverage"]["verify_matrix"]["unverified_engaged"] == unverified


"""Coverage, inventory, resume, and summary contracts."""

import copy
import os
import json
import tempfile
import types
import unittest
import pytest
import scripts.synth.coverage_io as coverage_io
import scripts.synth.validate_schema as validate_schema_mod
import scripts.synthesize as syn
import scripts.dispatch as dispatch_mod
import scripts.synth.findings as findings_mod
import scripts.synth.codes as codes_mod
import scripts.synth.corroborate as corroborate_mod
import scripts.synth.grading as grading_mod
import scripts.synth.plan as plan_mod
import scripts.synth.cost as cost_mod
import scripts.synth.tool_axis as tool_axis_mod
import scripts.synth.report as report_mod
import scripts.synth.render as render_mod
import scripts.html_report as html_report_mod
import scripts.evidence as evidence_mod
import scripts.ocrdb as ocrdb
import scripts.runners.outage as outage_mod
from tests._test_helpers import adopt_panopticon
from tests.synth.helpers import DEFAULT_TIMESTAMP, _chdir, _target_with_files, _agentic


class TestMetaCoverage(unittest.TestCase):
    def _tool(self, fid="T-1"):
        return {
            "id": fid,
            "source": "tool:bandit",
            "severity": "HIGH",
            "panel": "security",
            "category": "secrets",
            "title": "x",
            "confidence": "LIKELY",
            "description": "d",
            "location": {"file": "a.py", "line_start": 1},
            "provenance": {"confirmation_reasoning": "B105"},
        }

    def test_coverage_block_holds_the_moved_fields(self):
        r = report_mod.build_report(report_mod.ReportInputs(
            run=report_mod.RunConfig(target="t", fail_on=None, timestamp="2026-08-05T00:00:00Z"),
            findings=findings_mod.FindingSet(findings=[self._tool()]),
            tools=tool_axis_mod.ToolAxis(
                policy_mode="enforced",
                tools_ran={"bandit"},
                dispositions={"bandit": {"status": "ok", "findings": 1}},
            ),
        ))
        cov = r["meta"]["coverage"]
        self.assertEqual(cov["adapters"]["bandit"]["status"], "ok")
        self.assertEqual(cov["tools_ran"], ["bandit"])
        self.assertEqual(cov["tool_policy_mode"], "enforced")
        self.assertIn("tool_axis", cov)
        self.assertIn("verdicts", cov)

    def test_moved_fields_are_gone_from_top_level_meta(self):
        r = report_mod.build_report(report_mod.ReportInputs(
            run=report_mod.RunConfig(target="t", fail_on=None, timestamp="2026-08-05T00:00:00Z"),
            findings=findings_mod.FindingSet(findings=[self._tool()]),
        ))
        m = r["meta"]
        for k in ("tool_axis", "verdicts", "tool_policy_mode", "build_executing_tools"):
            self.assertNotIn(k, m)

    def test_coverage_present_on_a_findings_only_run(self):
        r = report_mod.build_report(report_mod.ReportInputs(
            run=report_mod.RunConfig(target="t", fail_on=None, timestamp="2026-08-05T00:00:00Z"),
            findings=findings_mod.FindingSet(
                findings=[
                    {
                        "id": "A",
                        "severity": "LOW",
                        "panel": "code",
                        "category": "logic",
                        "title": "t",
                        "confidence": "POSSIBLE",
                        "description": "d",
                        "location": {"file": "a.py", "line_start": 1},
                    }
                ],
            ),
        ))
        self.assertIn("coverage", r["meta"])
        self.assertEqual(r["meta"]["coverage"]["tool_policy_mode"], "unknown")
        self.assertEqual(r["meta"]["coverage"]["adapters"], {})


class TestCoverageEndToEnd(unittest.TestCase):
    def test_full_coverage_block_is_honest(self):
        tool = {
            "id": "T-1",
            "source": "tool:bandit",
            "severity": "HIGH",
            "panel": "security",
            "category": "secrets",
            "title": "x",
            "confidence": "LIKELY",
            "description": "d",
            "location": {"file": "a.py", "line_start": 1},
            "provenance": {"confirmation_reasoning": "B105"},
        }
        agent = {
            "id": "A-1",
            "severity": "LOW",
            "panel": "code",
            "category": "logic",
            "title": "t",
            "confidence": "POSSIBLE",
            "description": "d",
            "location": {"file": "b.py", "line_start": 2},
        }
        disp = {
            "bandit": {"status": "ok", "findings": 1},
            "semgrep": {"status": "failed", "findings": 0, "reason": "empty output file"},
        }
        r = report_mod.build_report(report_mod.ReportInputs(
            run=report_mod.RunConfig(
                target="t",
                fail_on="high",
                timestamp="2026-08-05T00:00:00Z",
                max_verify=1,
            ),
            findings=findings_mod.FindingSet(findings=[tool, agent]),
            tools=tool_axis_mod.ToolAxis(
                policy_mode="enforced",
                tools_ran={"bandit"},
                dispositions=disp,
            ),
        ))
        cov = r["meta"]["coverage"]
        # semgrep failed -> not in tools_ran / build_executing_tools
        self.assertNotIn("semgrep", cov["tools_ran"])
        self.assertEqual(cov["adapters"]["semgrep"]["status"], "failed")
        # the cut is disclosed
        self.assertEqual(cov["verdicts"]["cut"], 1)
        self.assertEqual(cov["tool_policy_mode"], "enforced")


class TestFanOutCoverageMeta(unittest.TestCase):
    def _f(self):
        return {
            "id": "A",
            "severity": "LOW",
            "panel": "code",
            "category": "x",
            "title": "t",
            "confidence": "POSSIBLE",
            "description": "d",
            "location": {"file": "a.py", "line_start": 1},
        }

    def test_fan_out_present_under_coverage(self):
        fo = {
            "planned": {"code": 2},
            "executed": {"code": 1},
            "groups_complete": ["g1"],
            "groups_partial": ["g2"],
        }
        r = report_mod.build_report(report_mod.ReportInputs(
            run=report_mod.RunConfig(target="t", fail_on=None, timestamp="2026-08-07T00:00:00Z"),
            findings=findings_mod.FindingSet(findings=[self._f()]),
            plan=plan_mod.PlanInputs(fan_out=fo),
        ))
        self.assertEqual(r["meta"]["coverage"]["fan_out"], fo)

    def test_fan_out_null_when_absent(self):
        r = report_mod.build_report(report_mod.ReportInputs(
            run=report_mod.RunConfig(target="t", fail_on=None, timestamp="2026-08-07T00:00:00Z"),
            findings=findings_mod.FindingSet(findings=[self._f()]),
        ))
        self.assertIsNone(r["meta"]["coverage"]["fan_out"])


class TestCoverageDivergence(unittest.TestCase):
    GROUPS = [{"name": "g1", "files": ["a.py"]}]
    TS = "2026-01-01T00:00:00Z"

    def test_inconclusive_on_incomplete_high_value_panel(self):
        fan_out = {
            "planned": {"security": 21, "code": 10},
            "executed": {"security": 3, "code": 10},
            "groups_complete": [],
            "groups_partial": ["g1"],
        }
        # Real files on disk: the letter is health-derived, and a fixture with
        # no readable LoC has no letter to make provisional.
        with _target_with_files(self.GROUPS) as tgt:
            r = report_mod.build_report(report_mod.ReportInputs(
                run=report_mod.RunConfig(target=tgt, fail_on="high", timestamp=self.TS),
                findings=findings_mod.FindingSet(findings=[]),
                plan=plan_mod.PlanInputs(groups_meta=self.GROUPS, fan_out=fan_out),
            ))
        self.assertEqual(r["summary"]["gate"], "INCONCLUSIVE")
        self.assertIsNone(r["summary"]["overall_grade"])
        # No findings -> no weighted defect -> health 100 -> S, held provisional
        # because a high-value panel did not complete.
        self.assertEqual(r["summary"]["provisional_grade"], "S")
        self.assertEqual(
            r["meta"]["coverage"]["divergence"]["panels"]["security"],
            {"planned": 21, "executed": 3},
        )
        self.assertNotIn("code", r["meta"]["coverage"]["divergence"]["panels"])

    def test_partial_eslint_facts_reach_report_and_qualify_summary(self):
        from scripts.ingest_tools import ingest_dir_detailed
        with tempfile.TemporaryDirectory() as directory:
            with open(os.path.join(directory, "eslint-security.json"), "w") as fh:
                json.dump([{"filePath": "/src/bad.js", "fatalErrorCount": 1, "messages": []}], fh)
            findings, dispositions = ingest_dir_detailed(directory, "g1")
        r = report_mod.build_report(report_mod.ReportInputs(
            run=report_mod.RunConfig(target="t", fail_on="high", timestamp=self.TS),
            findings=findings_mod.FindingSet(findings=findings),
            plan=plan_mod.PlanInputs(groups_meta=self.GROUPS, scout_requested=["eslint-security"]),
            tools=tool_axis_mod.ToolAxis(
                tools_ran=tool_axis_mod.tools_ran_from_dispositions(dispositions),
                dispositions=dispositions),
        ))
        self.assertEqual(r["meta"]["coverage"]["tools_file_partial"]["eslint-security"]["unparsed_files"], 1)
        self.assertFalse(r["summary"]["coverage_certified"])
        self.assertIn("partial scanner file coverage", r["summary"]["coverage_note"])
        self.assertEqual(r["summary"]["gate"], "PASS")

    def test_tool_noscan_is_disclosed_without_sinking_the_gate(self):
        # #1335: a semgrep that scanned 0 files gets no coverage credit (it is
        # absent from tools_ran), but it is NOT a coverage loss the operator can
        # fix -- on a no-surface repo there was nothing for it to scan. So it is
        # disclosed as `produced_noscan` and must never reach tools_absent,
        # which is what turns the gate INCONCLUSIVE.
        r = report_mod.build_report(report_mod.ReportInputs(
            run=report_mod.RunConfig(target="t", fail_on="high", timestamp=self.TS),
            findings=findings_mod.FindingSet(findings=[]),
            plan=plan_mod.PlanInputs(groups_meta=self.GROUPS,
                                     scout_requested=["trivy", "semgrep"]),
            tools=tool_axis_mod.ToolAxis(
                tools_ran=["trivy"],
                dispositions={"trivy": {"status": "ok", "findings": 2},
                              "semgrep": {"status": "noscan", "findings": 0}}),
        ))
        self.assertEqual(r["meta"]["coverage"]["divergence"]["tools"],
                         {"semgrep": "produced_noscan"})
        self.assertNotIn("semgrep", r["meta"]["coverage"]["tools_ran"])
        self.assertNotEqual(r["summary"]["gate"], "INCONCLUSIVE")

    def test_tool_requested_absent_is_disclosed_and_inconclusive(self):
        r = report_mod.build_report(report_mod.ReportInputs(
            run=report_mod.RunConfig(target="t", fail_on="high", timestamp=self.TS),
            findings=findings_mod.FindingSet(findings=[]),
            plan=plan_mod.PlanInputs(groups_meta=self.GROUPS, scout_requested=["trivy", "semgrep"]),
            tools=tool_axis_mod.ToolAxis(tools_ran=["trivy"]),
        ))
        self.assertEqual(
            r["meta"]["coverage"]["divergence"]["tools"], {"semgrep": "requested_absent"}
        )
        self.assertEqual(r["summary"]["gate"], "INCONCLUSIVE")

    def test_backward_compat_no_fanout_no_scout(self):
        with _target_with_files(self.GROUPS) as tgt:
            r = report_mod.build_report(report_mod.ReportInputs(
                run=report_mod.RunConfig(target=tgt, fail_on="high", timestamp=self.TS),
                findings=findings_mod.FindingSet(findings=[]),
                plan=plan_mod.PlanInputs(groups_meta=self.GROUPS),
            ))
        # Clean tree, fully covered: no weighted defect at all -> health 100 -> S.
        self.assertEqual(r["summary"]["overall_grade"], "S")
        self.assertEqual(r["summary"]["gate"], "PASS")
        self.assertTrue(r["summary"]["coverage_certified"])
        self.assertIsNone(r["summary"]["provisional_grade"])
        self.assertEqual(r["meta"]["coverage"]["divergence"], {"panels": {}, "tools": {}})

    def test_present_empty_dispatch_plan_is_inconclusive(self):
        r = report_mod.build_report(report_mod.ReportInputs(
            run=report_mod.RunConfig(target="t", fail_on="high", timestamp=self.TS),
            findings=findings_mod.FindingSet(findings=[]),
            plan=plan_mod.PlanInputs(
                groups_meta=self.GROUPS,
                integrity={"plans_seen": 1, "empty_dispatch_plans": 1},
            ),
        ))
        self.assertEqual(r["summary"]["gate"], "INCONCLUSIVE")
        self.assertFalse(r["summary"]["coverage_certified"])


class TestFloorCellCoverageWiring(unittest.TestCase):
    """5.0 (matrix Sec5.1): build_report's own wiring of audit_floor_cells --
    not just the pure function (TestFloorCellAudit in test_plan.py). Mirrors
    TestCoverageDivergence's tools_absent-level coverage for the same
    INCONCLUSIVE-forcing mechanism."""

    GROUPS = [{"name": "g1", "files": ["a.py"]}]
    TS = "2026-01-01T00:00:00Z"

    def test_missing_floor_cell_forces_inconclusive_and_is_disclosed(self):
        r = report_mod.build_report(report_mod.ReportInputs(
            run=report_mod.RunConfig(target="t", fail_on="high", timestamp=self.TS),
            findings=findings_mod.FindingSet(findings=[]),
            plan=plan_mod.PlanInputs(
                groups_meta=self.GROUPS,
                coverages=[{"group": "g1", "floor": ["SEC"], "effective": ["SEC"]}],
            ),
            tools=tool_axis_mod.ToolAxis(ingested_paths=[]),
        ))
        self.assertEqual(r["meta"]["coverage"]["cells"]["missing_floor"], [["g1", "SEC"]])
        self.assertEqual(r["summary"]["gate"], "INCONCLUSIVE")
        self.assertFalse(r["summary"]["coverage_certified"])

    def test_present_floor_cell_stays_certified(self):
        r = report_mod.build_report(report_mod.ReportInputs(
            run=report_mod.RunConfig(target="t", fail_on="high", timestamp=self.TS),
            findings=findings_mod.FindingSet(findings=[]),
            plan=plan_mod.PlanInputs(
                groups_meta=self.GROUPS,
                coverages=[{"group": "g1", "floor": ["SEC"], "effective": ["SEC"]}],
            ),
            tools=tool_axis_mod.ToolAxis(
                ingested_paths=[os.path.join(".panopticon", "findings-g1-SEC.json")],
            ),
        ))
        self.assertEqual(r["meta"]["coverage"]["cells"]["missing_floor"], [])
        self.assertEqual(r["summary"]["gate"], "PASS")
        self.assertTrue(r["summary"]["coverage_certified"])

    def test_measured_pairs_filter_invalid_plan_values_and_keep_chunk_identity(self):
        r = report_mod.build_report(report_mod.ReportInputs(
            run=report_mod.RunConfig(target="t", fail_on="high", timestamp=self.TS),
            findings=findings_mod.FindingSet(findings=[]),
            plan=plan_mod.PlanInputs(coverages=[
                {"group": "g_1", "effective": ["SEC", "COD", "SEC", 2, [], "bad"]},
                {"group": "g_2", "effective": ["QAL"]},
                {"group": [], "effective": ["SEC"]},
                {"group": "bad", "effective": "SEC"}, None]),
            tools=tool_axis_mod.ToolAxis(ingested_paths=[
                "findings-g_2-QAL.json", "findings-g_1-SEC.json", "findings-g_1-SEC.json",
                "findings-g_1-security.json", "semgrep.json"])))
        cells = r["meta"]["coverage"]["cells"]
        self.assertEqual(cells["reviewed"], [["g_1", "SEC"], ["g_2", "QAL"]])
        self.assertEqual(cells["planned_pairs"], [["g_1", "COD"], ["g_1", "SEC"], ["g_2", "QAL"]])
        self.assertEqual(cells["missing_floor"], [])

    def test_measured_empty_and_unknown_plan_are_distinct(self):
        for coverages in (None, []):
            r = report_mod.build_report(report_mod.ReportInputs(
                run=report_mod.RunConfig(target="t", fail_on="high", timestamp=self.TS),
                findings=findings_mod.FindingSet(findings=[]),
                plan=plan_mod.PlanInputs(coverages=coverages),
                tools=tool_axis_mod.ToolAxis(ingested_paths=[])))
            cells = r["meta"]["coverage"]["cells"]
            self.assertEqual(cells["reviewed"], [])
            self.assertEqual("planned_pairs" in cells, coverages is not None)

    def test_backward_compat_no_coverages_no_regression(self):
        r = report_mod.build_report(report_mod.ReportInputs(
            run=report_mod.RunConfig(target="t", fail_on="high", timestamp=self.TS),
            findings=findings_mod.FindingSet(findings=[]),
            plan=plan_mod.PlanInputs(groups_meta=self.GROUPS),
        ))
        self.assertEqual(r["meta"]["coverage"]["cells"], {"missing_floor": []})
        self.assertEqual(r["summary"]["gate"], "PASS")


def _loaded_coverage_report(run_dir):
    plan = plan_mod.PlanInputs.load(
        str(run_dir), [], None, [{"name": "Good", "files": ["a.py"]}],
        ([], 0, []), (None, None), {})
    return report_mod.build_report(report_mod.ReportInputs(
        run=report_mod.RunConfig(target=str(run_dir), fail_on="high",
                                 timestamp=DEFAULT_TIMESTAMP),
        findings=findings_mod.FindingSet(findings=[]), plan=plan))


@pytest.mark.parametrize("payload", [
    "{broken", '[]', 'null', 'true', '{"floor": ["SEC"]}',
    '{"group": null}', '{"group": []}', '{"group": ""}',
    json.dumps({"group": "Bad", "pad": "x" * (coverage_io._MAX_COVERAGE_BYTES + 1)}),
], ids=["malformed", "array", "null", "scalar", "missing-group", "null-group",
        "unusable-group", "empty-group", "over-limit"])
def test_skipped_coverage_file_sinks_report_integrity(tmp_path, payload, capsys):
    # A dropped record leaves missing_floor empty. The integrity signal must
    # distinguish that loss of evidence from the clean, empty audit below.
    good = {"group": "Good", "floor": [], "effective": []}
    (tmp_path / "coverage-Good.json").write_text(json.dumps(good), encoding="utf-8")
    assert _loaded_coverage_report(tmp_path)["summary"]["gate"] == "PASS"
    (tmp_path / "coverage-Bad.json").write_text(payload, encoding="utf-8")
    report = _loaded_coverage_report(tmp_path)
    assert report["summary"]["gate"] == "INCONCLUSIVE"
    assert report["summary"]["coverage_certified"] is False
    assert report["meta"]["coverage"]["cells"]["missing_floor"] == []
    assert report["meta"]["integrity"]["coverage_files_skipped"] == ["coverage-Bad.json"]
    assert coverage_io.load_coverage_files(str(tmp_path)) == [good]
    assert "coverage-Bad.json" in capsys.readouterr().err
    summary = render_mod.render_summary(report)
    assert "**Integrity:** COVERAGE FILES SKIPPED" in summary
    assert "coverage-Bad.json" in summary


def test_unreadable_coverage_file_sinks_report_integrity(tmp_path, monkeypatch):
    # Inject a permission failure so the pin works even for a privileged test
    # process. All other artifact reads still use the real bounded reader.
    path = tmp_path / "coverage-Bad.json"
    path.write_text('{"group": "Bad", "floor": ["SEC"]}', encoding="utf-8")
    read_json = coverage_io.artifacts_mod.read_json

    def unreadable(candidate, **kwargs):
        if os.fspath(candidate) == str(path):
            raise PermissionError("test coverage read denied")
        return read_json(candidate, **kwargs)

    monkeypatch.setattr(coverage_io.artifacts_mod, "read_json", unreadable)
    report = _loaded_coverage_report(tmp_path)
    assert report["summary"]["gate"] == "INCONCLUSIVE"
    assert report["summary"]["coverage_certified"] is False
    assert report["meta"]["integrity"]["coverage_files_skipped"] == [path.name]


# #2964: a cell file whose NAME the reviewer's prompt must escape is handed over
# under a spelling the disk does not have, and nothing checks what a reviewer
# opened -- so the run says so and is not certified. The names are built here.
_ESCAPED_NAMES = {"tab": "caf" + chr(9) + "x.py", "bidi": "caf" + chr(0x202E) + "x.py",
                  "lone-surrogate": "caf" + chr(0xDCFF) + "x.py"}


def _named_cell_report(tmp_path, name):
    (tmp_path / "coverage-Good.json").write_text(
        json.dumps({"group": "Good", "floor": [], "effective": []}), encoding="utf-8")
    plan = plan_mod.PlanInputs.load(
        str(tmp_path), [], None, [{"name": "Good", "files": ["a.py", name]}],
        ([], 0, []), (None, None), {})
    return report_mod.build_report(report_mod.ReportInputs(
        run=report_mod.RunConfig(target=str(tmp_path), fail_on="high",
                                 timestamp=DEFAULT_TIMESTAMP),
        findings=findings_mod.FindingSet(findings=[]), plan=plan))


@pytest.mark.parametrize("kind", sorted(_ESCAPED_NAMES))
def test_a_name_the_prompt_escapes_sinks_report_integrity(tmp_path, kind):
    import scripts.phases.runio as runio
    name = _ESCAPED_NAMES[kind]
    report = _named_cell_report(tmp_path, name)
    assert report["summary"]["gate"] == "INCONCLUSIVE"
    assert report["summary"]["coverage_certified"] is False
    assert report["meta"]["integrity"]["unreadable_name_files"] == [runio._prompt_safe(name)]
    summary = render_mod.render_summary(report)
    assert "**Integrity:** NAMES THE PROMPT CANNOT CARRY" in summary
    assert name not in summary and runio._prompt_safe(name) in summary


def test_well_named_cell_files_certify_as_before(tmp_path):
    report = _named_cell_report(tmp_path, "cafe.py")
    assert report["summary"]["gate"] == "PASS"
    assert report["meta"]["integrity"]["unreadable_name_files"] == []


def test_the_integrity_spelling_is_the_prompts_own():
    import scripts.inert as inert
    import scripts.phases.runio as runio
    for name in list(_ESCAPED_NAMES.values()) + ["cafe.py", "a" + chr(0x1F) + "b" + chr(0x2066) + "c.py"]:
        assert inert.inert_spelling(name) == runio._prompt_safe(name)


class TestResumeDisclosure(unittest.TestCase):
    G = [{"name": "g1", "files": ["a.py"]}]
    TS = "2026-01-01T00:00:00Z"

    def test_build_report_emits_resume(self):
        r = report_mod.build_report(report_mod.ReportInputs(
            run=report_mod.RunConfig(target="t", fail_on="high", timestamp=self.TS),
            findings=findings_mod.FindingSet(findings=[]),
            plan=plan_mod.PlanInputs(
                groups_meta=self.G,
                resume={
                    "fan_out": {"total": 74, "done": 33, "pending": 41},
                    "verify": {"total": 52, "done": 12, "pending": 40},
                },
            ),
        ))
        self.assertEqual(r["meta"]["coverage"]["resume"]["fan_out"]["done"], 33)
        self.assertEqual(r["meta"]["coverage"]["resume"]["verify"]["pending"], 40)

    def test_build_report_resume_defaults_none(self):
        r = report_mod.build_report(report_mod.ReportInputs(
            run=report_mod.RunConfig(target="t", fail_on="high", timestamp=self.TS),
            findings=findings_mod.FindingSet(findings=[]),
            plan=plan_mod.PlanInputs(groups_meta=self.G),
        ))
        self.assertIsNone(r["meta"]["coverage"]["resume"])

    def _cut_short_report(self, failure_class=outage_mod.HOST_FAILURE, max_verify=None,
                          include_cell=True, tool_names=("bandit", "semgrep"),
                          answer_all=False, host_target="cell", ledger_unreadable=False,
                          verdicts_supplied=False):
        groups = [{"name": "app", "files": ["app.py"]}]
        finding = _agentic(
            fid="SEC-001", sev="HIGH", _group="app", domain="SEC",
            location={"file": "app.py", "line_start": 1},
        )
        tools = [{
            "id": "TOOL-%03d" % n,
            "source": "tool:%s" % name,
            "severity": "MEDIUM",
            "panel": "security",
            "category": "injection",
            "title": "tool finding %d" % n,
            "confidence": "LIKELY",
            "description": "d",
            "location": {"file": "app.py", "line_start": n + 1},
            "provenance": {"confirmation_reasoning": "RULE-%d" % n},
        } for n, name in enumerate(tool_names, start=1)]
        findings = ([finding] if include_cell else []) + tools
        prepared, _ = corroborate_mod.prepare_for_queue(copy.deepcopy(findings))
        queue, _ = evidence_mod.build_verify_queue(prepared, max_verify=max_verify)
        tool_qids = [entry["queue_id"] for entry in queue
                     if evidence_mod.is_tool_sourced(entry["finding"])]
        verdicts = ({entry["queue_id"]: {
            "finding_id": entry["finding"]["id"],
            "verdict": "CONFIRMED",
            "reasoning": "fixture answer",
        } for entry in queue} if answer_all else {})
        cell_entry = "verify-app-SEC-primary"
        host_entry = (cell_entry if host_target == "cell"
                      else "verify-tool-%s" % tool_qids[0])
        verify_ledger = cost_mod.VerifyLedger(
            launched_entries=(host_entry,),
            host_failure_entries=((host_entry,)
                                  if failure_class == outage_mod.HOST_FAILURE else ()),
            unreadable=ledger_unreadable,
        )
        with _target_with_files(groups) as target:
            return report_mod.build_report(report_mod.ReportInputs(
                run=report_mod.RunConfig(
                    target=target, root=target, fail_on="high", timestamp=self.TS,
                    max_verify=max_verify),
                findings=findings_mod.FindingSet(
                    findings=findings, verdicts=verdicts,
                    verdicts_supplied=verdicts_supplied),
                plan=plan_mod.PlanInputs(
                    groups_meta=groups,
                    resume={
                        "fan_out": {"total": 1, "done": 1, "pending": 0},
                        "verify": {"total": 3, "done": 1, "pending": 2},
                    },
                ),
                cost=cost_mod.CostInputs(verify_ledger=verify_ledger),
            ))

    def _cell_report(self, domains, ledger, answered=()):
        groups = [{"name": "app", "files": ["app.py"]}]
        findings = [
            _agentic(
                fid="%s-001" % domain, sev="HIGH", _group="app", domain=domain,
                location={"file": "app.py", "line_start": n},
            )
            for n, domain in enumerate(domains, start=1)
        ]
        prepared, _ = corroborate_mod.prepare_for_queue(copy.deepcopy(findings))
        queue, _ = evidence_mod.build_verify_queue(prepared)
        answered = set(answered)
        verdicts = {
            entry["queue_id"]: {
                "finding_id": entry["finding"]["id"],
                "verdict": "CONFIRMED",
                "reasoning": "fixture answer",
            }
            for entry in queue if entry["finding"].get("domain") in answered
        }
        with _target_with_files(groups) as target:
            return report_mod.build_report(report_mod.ReportInputs(
                run=report_mod.RunConfig(
                    target=target, root=target, fail_on="high", timestamp=self.TS),
                findings=findings_mod.FindingSet(findings=findings, verdicts=verdicts),
                plan=plan_mod.PlanInputs(groups_meta=groups),
                cost=cost_mod.CostInputs(verify_ledger=ledger),
            ))

    def test_host_cut_short_verify_is_not_certified_on_every_headline_surface(self):
        report = self._cut_short_report(outage_mod.HOST_FAILURE)
        summary = report["summary"]
        self.assertFalse(summary["coverage_certified"])
        self.assertEqual([], validate_schema_mod.schema_errors(report))
        note = summary["coverage_note"]
        self.assertIn("host-class failure", note)
        self.assertRegex(note, r"\b1 verify cell\b")
        self.assertNotRegex(note, r"\b1 verify cells\b")
        self.assertIn("2 tool-advisor entries", note)
        self.assertIn("re-run the same command", note)

        terminal = render_mod.render_summary(report)
        self.assertIn("**Health:**", terminal)
        self.assertIn(note, terminal)
        html = html_report_mod.render(report)
        self.assertIn("Health:", html)
        self.assertIn("NOT CERTIFIED", html)
        self.assertIn("1 verify cell", html)
        self.assertIn("2 tool-advisor entries", html)

    def test_entry_failure_does_not_invent_the_host_shortfall_reason(self):
        report = self._cut_short_report(outage_mod.ENTRY_FAILURE)
        self.assertTrue(report["summary"]["coverage_certified"])
        self.assertNotIn("host-class failure", report["summary"].get("coverage_note") or "")

    def test_host_shortfall_keeps_the_band_math_but_holds_the_letter_back(self):
        host = self._cut_short_report(outage_mod.HOST_FAILURE)
        entry = self._cut_short_report(outage_mod.ENTRY_FAILURE)
        self.assertIsNone(host["summary"]["overall_grade"])
        self.assertEqual(
            host["summary"]["provisional_grade"], entry["summary"]["overall_grade"])
        self.assertEqual(host["summary"]["health"], entry["summary"]["health"])
        self.assertEqual("INCONCLUSIVE", host["summary"]["gate"])
        self.assertTrue(any(
            "host-class failure" in reason
            for reason in host["summary"]["grade_shortfalls"]
        ))

    def test_host_reason_uses_the_shared_shortfall_path_with_verdicts_supplied(self):
        summary = self._cut_short_report(verdicts_supplied=True)["summary"]
        host_reasons = [
            reason for reason in summary["grade_shortfalls"]
            if "host-class failure" in reason
        ]
        self.assertEqual(1, len(host_reasons))
        self.assertIn(host_reasons[0], summary["coverage_note"])
        self.assertIsNone(summary["overall_grade"])
        self.assertIsNotNone(summary["provisional_grade"])
        self.assertEqual("INCONCLUSIVE", summary["gate"])

    def test_findings_deliberately_cut_from_verify_are_not_counted_as_undone(self):
        report = self._cut_short_report(outage_mod.HOST_FAILURE, max_verify=2)
        note = report["summary"]["coverage_note"]
        # The HIGH matrix finding sorts first, so only one of the two tool
        # findings was ever owed an advisor launch under this cap.
        self.assertIn("1 tool-advisor entry", note)
        self.assertNotIn("2 tool-advisor entries", note)

    def test_complete_resume_with_real_answers_retires_historical_host_class(self):
        # The historical host row belongs to a tool advisor. If matching tool
        # verdicts stopped retiring pending ids, this would become a shortfall.
        report = self._cut_short_report(answer_all=True, host_target="tool")
        self.assertTrue(report["summary"]["coverage_certified"])
        self.assertNotIn("host-class failure", report["summary"].get("coverage_note") or "")

    def test_each_single_kind_of_host_shortfall_is_named(self):
        cell = self._cut_short_report(tool_names=())
        self.assertFalse(cell["summary"]["coverage_certified"])
        self.assertRegex(cell["summary"]["coverage_note"], r"\b1 verify cell\b")
        self.assertNotIn("tool-advisor", cell["summary"]["coverage_note"])

        tool = self._cut_short_report(
            include_cell=False, tool_names=("bandit",), host_target="tool")
        self.assertFalse(tool["summary"]["coverage_certified"])
        self.assertIn("1 tool-advisor entry", tool["summary"]["coverage_note"])
        self.assertNotIn("verify cell", tool["summary"]["coverage_note"])

    def test_answered_host_cell_does_not_taint_an_entry_failed_cell(self):
        groups = [{"name": "app", "files": ["app.py"]}]
        answered = _agentic(
            fid="SEC-001", sev="HIGH", _group="app", domain="SEC",
            location={"file": "app.py", "line_start": 1},
        )
        pending = _agentic(
            fid="ACC-001", sev="HIGH", _group="app", domain="ACC",
            location={"file": "app.py", "line_start": 2},
        )
        prepared, _ = corroborate_mod.prepare_for_queue(copy.deepcopy([answered, pending]))
        queue, _ = evidence_mod.build_verify_queue(prepared)
        sec = next(entry for entry in queue if entry["finding"]["id"] == "SEC-001")
        verdicts = {sec["queue_id"]: {
            "finding_id": "SEC-001", "verdict": "CONFIRMED", "reasoning": "answered",
        }}
        ledger = cost_mod.VerifyLedger(
            launched_entries=("verify-app-SEC-primary", "verify-app-ACC-primary"),
            host_failure_entries=("verify-app-SEC-primary",),
        )
        with _target_with_files(groups) as target:
            report = report_mod.build_report(report_mod.ReportInputs(
                run=report_mod.RunConfig(
                    target=target, root=target, fail_on="high", timestamp=self.TS),
                findings=findings_mod.FindingSet(
                    findings=[answered, pending], verdicts=verdicts),
                plan=plan_mod.PlanInputs(groups_meta=groups),
                cost=cost_mod.CostInputs(verify_ledger=ledger),
            ))
        self.assertNotIn("host-class failure", report["summary"].get("coverage_note") or "")

    def test_unmapped_success_does_not_suppress_the_never_launched_tail(self):
        base = cost_mod.VerifyLedger(
            launched_entries=("verify-app-SEC-primary",),
            host_failure_entries=("verify-app-SEC-primary",),
        )
        with_unmapped_success = cost_mod.VerifyLedger(
            launched_entries=("verify-app-SEC-primary", "verify-app-Z-primary"),
            host_failure_entries=("verify-app-SEC-primary",),
        )
        for ledger in (base, with_unmapped_success):
            with self.subTest(unmapped=len(ledger.launched_entries) == 2):
                report = self._cell_report(
                    ("SEC", "ACC", "ARC", "COD"), ledger, answered=("COD",))
                note = report["summary"]["coverage_note"]
                self.assertIn("3 verify cells", note)
                self.assertNotIn("1 verify cell ", note)

    def test_entry_failed_pending_cell_is_not_counted_as_host_stranded(self):
        report = self._cell_report(
            ("SEC", "ACC", "ARC"),
            cost_mod.VerifyLedger(
                launched_entries=("verify-app-SEC-primary", "verify-app-ACC-primary"),
                host_failure_entries=("verify-app-SEC-primary",),
            ),
        )
        note = report["summary"]["coverage_note"]
        self.assertIn("2 verify cells", note)
        self.assertNotIn("3 verify cells", note)

    def test_ambiguous_launch_marks_every_candidate_as_launched(self):
        # This synthetic id can name both the (tool, SEC) matrix cell and tool
        # queue id SEC-primary. Neither candidate belongs to the never-launched
        # tail, even though the launch cannot be attributed to only one of them.
        ambiguous = "verify-tool-SEC-primary"
        resolved = types.SimpleNamespace(
            verify_matrix={
                "unverified_engaged": [["tool", "SEC"], ["app", "ACC"]],
            },
            verify_engaged_cells=(("tool", "SEC"), ("app", "ACC")),
            tool_advisor_queue_ids=("SEC-primary",),
            tool_advisor_pending_ids=("SEC-primary",),
        )
        note = grading_mod.verify_host_shortfall(
            resolved,
            cost_mod.VerifyLedger(
                launched_entries=(ambiguous, "verify-app-ACC-primary"),
                host_failure_entries=("verify-app-ACC-primary",),
            ),
        )
        self.assertRegex(note, r"\b1 verify cell\b")
        self.assertNotIn("2 verify cells", note)
        self.assertNotIn("tool-advisor", note)

    def test_ambiguous_host_row_stays_unknown_and_names_neither_candidate(self):
        ambiguous = "verify-tool-SEC-primary"
        resolved = types.SimpleNamespace(
            verify_matrix={"unverified_engaged": [["tool", "SEC"]]},
            verify_engaged_cells=(("tool", "SEC"),),
            tool_advisor_queue_ids=("SEC-primary",),
            tool_advisor_pending_ids=("SEC-primary",),
        )
        note = grading_mod.verify_host_shortfall(
            resolved,
            cost_mod.VerifyLedger(
                launched_entries=(ambiguous,), host_failure_entries=(ambiguous,)),
        )
        self.assertIn("1 verify entry of unknown shape", note)
        self.assertNotIn("verify cell", note)
        self.assertNotIn("tool-advisor", note)
        self.assertNotIn("may overlap", note)

    def test_complete_run_stays_certified_with_an_unknown_host_entry(self):
        report = self._cell_report(
            ("SEC",),
            cost_mod.VerifyLedger(
                launched_entries=("verify-future-layout",),
                host_failure_entries=("verify-future-layout",),
            ),
            answered=("SEC",),
        )
        self.assertTrue(report["summary"]["coverage_certified"])
        self.assertNotIn("host-class failure", report["summary"].get("coverage_note") or "")

    def test_backup_and_partitioned_primary_entries_map_to_their_cell(self):
        for entry_id in ("verify-app-SEC-backup", "verify-app-SEC-primary-part1"):
            with self.subTest(entry_id=entry_id):
                report = self._cell_report(
                    ("SEC",),
                    cost_mod.VerifyLedger(
                        launched_entries=(entry_id,), host_failure_entries=(entry_id,)),
                )
                self.assertFalse(report["summary"]["coverage_certified"])
                self.assertRegex(report["summary"]["coverage_note"], r"\b1 verify cell\b")
                self.assertNotIn("unknown shape", report["summary"]["coverage_note"])

    def test_unreadable_ledger_names_unknown_failure_class_and_all_pending_work(self):
        report = self._cut_short_report(ledger_unreadable=True)
        note = report["summary"]["coverage_note"]
        self.assertFalse(report["summary"]["coverage_certified"])
        self.assertIn("failure class unknown (ledger unreadable)", note)
        self.assertRegex(note, r"\b1 verify cell\b")
        self.assertIn("2 tool-advisor entries", note)

    def test_tool_entry_absent_from_the_queue_is_disclosed_as_unknown_shape(self):
        groups = [{"name": "app", "files": ["app.py"]}]
        finding = _agentic(
            fid="SEC-001", sev="HIGH", _group="app", domain="SEC",
            location={"file": "app.py", "line_start": 1},
        )
        ledger = cost_mod.VerifyLedger(
            launched_entries=("verify-tool-not-in-the-queue",),
            host_failure_entries=("verify-tool-not-in-the-queue",),
        )
        with _target_with_files(groups) as target:
            report = report_mod.build_report(report_mod.ReportInputs(
                run=report_mod.RunConfig(
                    target=target, root=target, fail_on="high", timestamp=self.TS),
                findings=findings_mod.FindingSet(findings=[finding]),
                plan=plan_mod.PlanInputs(groups_meta=groups),
                cost=cost_mod.CostInputs(verify_ledger=ledger),
            ))
        self.assertFalse(report["summary"]["coverage_certified"])
        self.assertIn("1 verify entry of unknown shape", report["summary"]["coverage_note"])
        self.assertIn("may overlap named pending work", report["summary"]["coverage_note"])

    def test_main_tolerates_non_list_verify_queue_entries(self):
        # A verify-queue.json with a truthy non-list `entries` (e.g. an int)
        # is a valid JSON dict -- it passes main()'s isinstance(dict) load
        # guard -- and used to raise a TypeError deep inside
        # group_runner.resume_stats, aborting the whole run with no report
        # artifact. A malformed queue must never abort a run.
        with tempfile.TemporaryDirectory() as d, _chdir(d):
            os.makedirs(os.path.join(d, ".panopticon"), exist_ok=True)
            adopt_panopticon(os.getcwd())   # #3273 P1: a run of ours (synthesize makes first contact)
            with open(os.path.join(d, ".panopticon", "verify-queue.json"), "w") as fh:
                json.dump({"entries": 42}, fh)
            with open(os.path.join(d, ".panopticon", "groups.json"), "w") as fh:
                json.dump({"mode": "repo", "groups": self.G}, fh)
            fpath = os.path.join(d, "findings-g1-COD.json")
            with open(fpath, "w") as fh:
                json.dump(
                    {
                        "findings": [
                            {
                                "id": "CD-001",
                                "title": "x",
                                "severity": "LOW",
                                "confidence": "POSSIBLE",
                                "panel": "code",
                                "category": "structure",
                                "location": {"file": "a.py", "line_start": 1},
                            }
                        ]
                    },
                    fh,
                )
            out = os.path.join(d, "report.json")
            rc = syn.main(["--out", out, fpath])
            self.assertIsInstance(rc, int)
            self.assertTrue(os.path.exists(out))
            with open(out) as fh:
                report = json.load(fh)
            self.assertEqual(report["meta"]["coverage"]["resume"]["verify"]["total"], 0)
            # #3673: this read OFF while no `--fail-on` meant no gate. The gate is CRITICAL by
            # default now, and this run's unverified queue is a gate-relevant gap.
            self.assertEqual(report["summary"]["gate"], "INCONCLUSIVE")
            self.assertFalse(report["summary"]["coverage_certified"])
            self.assertIn("entries list", report["meta"]["integrity"]["invalid_verify_queue"])


class TestRenderSummaryCoverage(unittest.TestCase):
    def test_inconclusive_summary_names_divergence(self):
        fan_out = {
            "planned": {"security": 21},
            "executed": {"security": 3},
            "groups_complete": [],
            "groups_partial": ["g1"],
        }
        groups = [{"name": "g1", "files": ["a.py"]}]
        # Real files: the summary line prints a PROVISIONAL letter, and there is
        # no letter to hold provisional without readable LoC.
        with _target_with_files(groups) as tgt:
            r = report_mod.build_report(report_mod.ReportInputs(
                run=report_mod.RunConfig(
                    target=tgt,
                    fail_on="high",
                    timestamp="2026-01-01T00:00:00Z",
                ),
                findings=findings_mod.FindingSet(findings=[]),
                plan=plan_mod.PlanInputs(groups_meta=groups, fan_out=fan_out),
            ))
        text = render_mod.render_summary(r)
        self.assertIn("INCONCLUSIVE", text)
        self.assertIn("NOT CERTIFIED", text)
        self.assertIn("security", text)
        self.assertIn("provisional", text.lower())


class TestDependencyAuditCoverage(unittest.TestCase):
    NOTE = "no SCA tool produced output on an applicable tree"
    TS = "2026-10-25T00:00:00Z"

    def _report(self, receipt, selected, produced, dispositions, target="t", plan=None):
        manifest = {
            "schema_version": 1,
            "selected": list(selected),
            "produced": list(produced),
            "missing": sorted(set(selected) - set(produced)),
            "excluded_scope": [],
            "dependency_audit": receipt,
        }
        return report_mod.build_report(report_mod.ReportInputs(
            run=report_mod.RunConfig(target=target, fail_on="high", timestamp=self.TS),
            findings=findings_mod.FindingSet(findings=[]),
            tools=tool_axis_mod.ToolAxis(
                tools_ran=set(produced), dispositions=dispositions, manifest=manifest),
            **({"plan": plan} if plan is not None else {}),
        ))

    def test_applicable_tree_with_only_empty_trivy_is_visible_and_inconclusive(self):
        receipt = {"applicable": ["python"], "selected": [], "produced": []}
        report = self._report(
            receipt, ["trivy"], ["trivy"],
            {"trivy": {"status": "empty", "findings": 0}},
        )
        self.assertEqual(report["meta"]["coverage"]["dependency_audit"], receipt)
        self.assertEqual(report["summary"]["gate"], "INCONCLUSIVE")
        self.assertFalse(report["summary"]["coverage_certified"])
        self.assertEqual(report["summary"]["coverage_note"], self.NOTE)
        self.assertIn(self.NOTE, render_mod.render_summary(report))
        import html
        import scripts.html_report as html_report
        self.assertIn(self.NOTE, html.unescape(html_report.render(report)))

    def test_clean_dedicated_adapter_output_clears_the_sca_gap(self):
        receipt = {"applicable": ["python"],
                   "selected": ["pip-audit"], "produced": ["pip-audit"]}
        report = self._report(
            receipt, ["pip-audit"], ["pip-audit"],
            {"pip-audit": {"status": "empty", "findings": 0}},
        )
        self.assertEqual(report["summary"]["gate"], "PASS")
        self.assertTrue(report["summary"]["coverage_certified"])
        self.assertIsNone(report["summary"]["coverage_note"])

    def test_receipt_cannot_claim_output_absent_from_reconciled_manifest(self):
        receipt = {"applicable": ["javascript"],
                   "selected": ["osv-scanner"], "produced": ["osv-scanner"]}
        report = self._report(
            receipt, ["trivy"], ["trivy"],
            {"trivy": {"status": "empty", "findings": 0}},
        )
        self.assertEqual(report["meta"]["coverage"]["dependency_audit"], {
            "applicable": ["javascript"], "selected": [], "produced": [],
        })
        self.assertEqual(report["summary"]["gate"], "INCONCLUSIVE")
        self.assertFalse(report["summary"]["coverage_certified"])
        self.assertEqual(report["summary"]["coverage_note"], self.NOTE)

    def test_receipt_produced_must_exist_in_top_level_output_without_ingest(self):
        receipt = {"applicable": ["javascript"],
                   "selected": ["osv-scanner"], "produced": ["osv-scanner"]}
        manifest = {
            "schema_version": 1,
            "selected": ["osv-scanner"],
            "produced": [],
            "missing": [],
            "excluded_scope": [],
            "dependency_audit": receipt,
        }
        report = report_mod.build_report(report_mod.ReportInputs(
            run=report_mod.RunConfig(target="t", fail_on="high", timestamp=self.TS),
            findings=findings_mod.FindingSet(findings=[]),
            tools=tool_axis_mod.ToolAxis(
                tools_ran=None, dispositions={}, manifest=manifest),
        ))
        self.assertEqual(report["meta"]["coverage"]["dependency_audit"], {
            "applicable": ["javascript"],
            "selected": ["osv-scanner"],
            "produced": [],
        })
        self.assertEqual(report["summary"]["gate"], "INCONCLUSIVE")
        self.assertFalse(report["summary"]["coverage_certified"])
        self.assertEqual(report["summary"]["coverage_note"], self.NOTE)

    def test_unusable_dedicated_output_earns_no_sca_credit(self):
        receipt = {"applicable": ["python"],
                   "selected": ["pip-audit"], "produced": ["pip-audit"]}
        report = self._report(
            receipt, ["pip-audit"], ["pip-audit"],
            {"pip-audit": {"status": "failed", "findings": 0,
                           "reason": "malformed capture"}},
        )
        self.assertEqual(report["meta"]["coverage"]["dependency_audit"], {
            "applicable": ["python"],
            "selected": ["pip-audit"],
            "produced": [],
        })
        self.assertEqual(report["summary"]["gate"], "INCONCLUSIVE")
        self.assertEqual(report["summary"]["coverage_note"], self.NOTE)

    def test_measured_tree_with_no_dependency_surface_has_no_sca_gap(self):
        receipt = {"applicable": [], "selected": [], "produced": []}
        report = self._report(receipt, ["trivy"], ["trivy"],
                              {"trivy": {"status": "empty", "findings": 0}})
        self.assertEqual(report["meta"]["coverage"]["dependency_audit"], receipt)
        self.assertEqual(report["summary"]["gate"], "PASS")
        self.assertTrue(report["summary"]["coverage_certified"])

    def test_malformed_receipt_is_repaired_to_a_fixed_fail_closed_gap(self):
        report = self._report(
            {"applicable": ["<forged>"], "selected": "pip-audit",
             "produced": ["trivy"]},
            ["trivy"], ["trivy"],
            {"trivy": {"status": "empty", "findings": 0}},
        )
        self.assertEqual(report["meta"]["coverage"]["dependency_audit"], {
            "applicable": ["unknown"], "selected": [], "produced": [],
        })
        self.assertEqual(report["summary"]["gate"], "INCONCLUSIVE")
        self.assertEqual(report["summary"]["coverage_note"], self.NOTE)
        self.assertEqual([], validate_schema_mod.schema_errors(report))

    # -- #3648: which ecosystem went unaudited, and why ---------------------------------

    JS = ("javascript not audited: no npm-shrinkwrap.json, package-lock.json, yarn.lock or "
          "pnpm-lock.yaml; npm-audit and osv-scanner need one")
    TRIVY = {"trivy": {"status": "empty", "findings": 0}}

    @staticmethod
    def _but_the_note(report):
        return {key: value for key, value in report["summary"].items() if key != "coverage_note"}

    def test_a_js_tree_with_no_lockfile_names_the_reason_beside_the_gap(self):
        receipt = {"applicable": ["javascript"], "selected": [], "produced": [],
                   "unaudited": {"javascript": "no_auditable_file"}}
        report = self._report(receipt, ["trivy"], ["trivy"], self.TRIVY)
        summary = report["summary"]
        self.assertEqual(receipt, report["meta"]["coverage"]["dependency_audit"])
        self.assertEqual("%s; %s" % (self.NOTE, self.JS), summary["coverage_note"])
        # Disclosure only: exactly what the receipt without the reason gives.
        bare = self._report({key: receipt[key] for key in ("applicable", "selected", "produced")},
                            ["trivy"], ["trivy"], self.TRIVY)["summary"]
        self.assertEqual(self.NOTE, bare["coverage_note"])
        self.assertEqual(("INCONCLUSIVE", False), (summary["gate"], summary["coverage_certified"]))
        self.assertEqual({key: value for key, value in bare.items() if key != "coverage_note"},
                         self._but_the_note(report))
        self.assertIn(self.JS, render_mod.render_summary(report))
        import html
        import scripts.html_report as html_report
        self.assertIn(self.JS, html.unescape(html_report.render(report)))
        self.assertEqual([], validate_schema_mod.schema_errors(report))

    def test_an_unaudited_ecosystem_is_named_on_a_tree_that_still_certifies(self):
        # The mixed tree: osv-scanner answered for requirements.txt, and nothing read
        # the package.json beside it. Certification is what it was; the note says so.
        dispositions = {"osv-scanner": {"status": "empty", "findings": 0}}
        receipt = {"applicable": ["javascript", "python"], "selected": ["osv-scanner"],
                   "produced": ["osv-scanner"]}
        groups = [{"name": "g1", "files": ["a.py"]}]
        # Real files, so there is a letter to keep: a disclosure must not hold it back.
        with _target_with_files(groups, lines=5000) as tgt:
            plan = plan_mod.PlanInputs(groups_meta=groups)
            before = self._report(dict(receipt), ["osv-scanner"], ["osv-scanner"], dispositions,
                                  target=tgt, plan=plan)
            after = self._report(dict(receipt, unaudited={"javascript": "no_auditable_file"}),
                                 ["osv-scanner"], ["osv-scanner"], dispositions,
                                 target=tgt, plan=plan)
        self.assertEqual(("PASS", True, None), tuple(
            before["summary"][key] for key in ("gate", "coverage_certified", "coverage_note")))
        self.assertEqual(("PASS", True, self.JS), tuple(
            after["summary"][key] for key in ("gate", "coverage_certified", "coverage_note")))
        self.assertEqual(("S", None), (after["summary"]["overall_grade"],
                                       after["summary"]["provisional_grade"]))
        # Nothing else in the summary moved: not the gate, the letter or the health score.
        self.assertEqual(self._but_the_note(before), self._but_the_note(after))
        self.assertEqual({"javascript": "no_auditable_file"},
                         after["meta"]["coverage"]["dependency_audit"]["unaudited"])
        self.assertEqual([], validate_schema_mod.schema_errors(after))

    def test_each_unaudited_ecosystem_is_named_once_in_ecosystem_order(self):
        receipt = {"applicable": ["javascript", "python", "rust"], "selected": [], "produced": [],
                   "unaudited": {"rust": "not_run", "python": "needs_online",
                                 "javascript": "no_auditable_file"}}
        note = self._report(receipt, ["trivy"], ["trivy"], self.TRIVY)["summary"]["coverage_note"]
        self.assertEqual("; ".join([self.NOTE, self.JS,
                                    "python not audited: pip-audit needs --online",
                                    "rust not audited: no dependency auditor ran on it"]), note)

    def test_the_notes_are_fixed_sentences_in_ecosystem_order(self):
        import scripts.synth.grading as grading_mod
        notes = grading_mod.unaudited_notes
        self.assertEqual([self.JS, "rust not audited: no dependency auditor ran on it"],
                         notes({"unaudited": {"rust": "not_run",
                                              "javascript": "no_auditable_file"}}))
        # Nothing the sentence table has no words for is said, and nothing is echoed.
        self.assertEqual([], notes({"unaudited": {"unknown": "not_run", "rust": "<b>"}}))
        for receipt in (None, {}, {"unaudited": None}, {"unaudited": ["rust"]}, "rust",
                        {"applicable": ["rust"]}):
            with self.subTest(receipt=receipt):
                self.assertEqual([], notes(receipt))

    def test_an_audited_tree_with_an_empty_record_says_nothing(self):
        receipt = {"applicable": ["python"], "selected": ["pip-audit"],
                   "produced": ["pip-audit"], "unaudited": {}}
        report = self._report(receipt, ["pip-audit"], ["pip-audit"],
                              {"pip-audit": {"status": "empty", "findings": 0}})
        self.assertEqual(("PASS", True, None), tuple(
            report["summary"][key] for key in ("gate", "coverage_certified", "coverage_note")))
        self.assertEqual([], validate_schema_mod.schema_errors(report))

    def test_a_forged_reason_reaches_no_surface(self):
        receipt = {"applicable": ["javascript"], "selected": [], "produced": [],
                   "unaudited": {"javascript": "<script>forged</script>"}}
        report = self._report(receipt, ["trivy"], ["trivy"], self.TRIVY)
        self.assertEqual({"applicable": ["unknown"], "selected": [], "produced": []},
                         report["meta"]["coverage"]["dependency_audit"])
        self.assertEqual(self.NOTE, report["summary"]["coverage_note"])
        self.assertNotIn("forged", json.dumps(report))

    def test_the_schema_holds_the_record_to_its_enums(self):
        receipt = {"applicable": ["javascript"], "selected": [], "produced": [],
                   "unaudited": {"javascript": "no_auditable_file"}}
        report = self._report(receipt, ["trivy"], ["trivy"], self.TRIVY)
        for label, unaudited in (("a reason outside the enum", {"javascript": "no lockfile"}),
                                 ("an ecosystem outside the enum", {"cobol": "not_run"}),
                                 ("the repair's fallback", {"unknown": "not_run"}),
                                 ("not an object", ["javascript"])):
            with self.subTest(label):
                bad = json.loads(json.dumps(report))
                bad["meta"]["coverage"]["dependency_audit"]["unaudited"] = unaudited
                self.assertNotEqual([], validate_schema_mod.schema_errors(bad))

    # -- #3700: an ecosystem whose auditor did not run stops certification ----------------

    PIP_ONLINE = "python not audited: pip-audit needs --online"
    RUST = "rust not audited: no dependency auditor ran on it"
    OSV = {"osv-scanner": {"status": "empty", "findings": 0}}

    def _mixed_tree(self, unaudited):
        """osv-scanner answered for one ecosystem; `unaudited` is the rest of the record.
        Real files, so there is a letter and a certification to lose."""
        receipt = {"applicable": sorted(set(unaudited) | {"javascript"}),
                   "selected": ["osv-scanner"], "produced": ["osv-scanner"]}
        groups = [{"name": "g1", "files": ["a.py"]}]
        with _target_with_files(groups, lines=5000) as tgt:
            plan = plan_mod.PlanInputs(groups_meta=groups)
            before = self._report(dict(receipt), ["osv-scanner"], ["osv-scanner"], self.OSV,
                                  target=tgt, plan=plan)
            after = self._report(dict(receipt, unaudited=unaudited), ["osv-scanner"],
                                 ["osv-scanner"], self.OSV, target=tgt, plan=plan)
        return before["summary"], after["summary"], after

    def test_an_ecosystem_that_needed_online_stops_certification(self):
        """Owner's ruling, 2026-11-20, option (c). The tree certified, with a note that
        only the JSON showed, while nothing had audited one of its ecosystems."""
        before, after, report = self._mixed_tree({"python": "needs_online"})
        self.assertEqual(("PASS", True, None), (
            before["gate"], before["coverage_certified"], before["coverage_note"]))
        self.assertEqual(("INCONCLUSIVE", False), (after["gate"], after["coverage_certified"]))
        self.assertIn(self.PIP_ONLINE, after["coverage_note"])
        self.assertIn(self.PIP_ONLINE, render_mod.render_summary(report))
        import html
        import scripts.html_report as html_report
        self.assertIn(self.PIP_ONLINE, html.unescape(html_report.render(report)))
        self.assertEqual([], validate_schema_mod.schema_errors(report))

    def test_an_ecosystem_no_auditor_ran_on_stops_certification(self):
        _before, after, _report = self._mixed_tree({"rust": "not_run"})
        self.assertEqual(("INCONCLUSIVE", False), (after["gate"], after["coverage_certified"]))
        self.assertIn(self.RUST, after["coverage_note"])

    def test_an_ecosystem_with_nothing_to_audit_is_still_disclosure_only(self):
        before, after, _report = self._mixed_tree({"javascript": "no_auditable_file"})
        self.assertEqual(("PASS", True, self.JS), (
            after["gate"], after["coverage_certified"], after["coverage_note"]))
        self.assertEqual(dict(before, coverage_note=None), dict(after, coverage_note=None))

    def test_one_such_ecosystem_among_others_is_enough_and_all_are_named(self):
        _before, after, _report = self._mixed_tree(
            {"javascript": "no_auditable_file", "python": "needs_online", "rust": "not_run"})
        self.assertEqual(("INCONCLUSIVE", False), (after["gate"], after["coverage_certified"]))
        for sentence in (self.JS, self.PIP_ONLINE, self.RUST):
            self.assertEqual(1, after["coverage_note"].count(sentence), sentence)

    def test_the_letter_stands_as_for_any_other_gate_relevant_gap(self):
        """Nothing grade-specific: what the whole-tree gap does to the summary, this does.
        A gate-relevant gap moves the gate and certification and leaves the letter where
        it is; only an incomplete panel, a custom profile or a shortfall holds it back."""
        import scripts.synth.grading as grading_mod
        cert = grading_mod.certify("B", [], "high", set(), set(), unaudited_uncertified=True)
        self.assertEqual(("B", None, "INCONCLUSIVE", False), (
            cert["overall_grade"], cert["provisional_grade"], cert["gate"],
            cert["coverage_certified"]))
        _b, unaudited, _r = self._mixed_tree({"python": "needs_online"})
        groups = [{"name": "g1", "files": ["a.py"]}]
        with _target_with_files(groups, lines=5000) as tgt:
            whole = self._report({"applicable": ["python"], "selected": [], "produced": []},
                                 ["trivy"], ["trivy"], self.TRIVY, target=tgt,
                                 plan=plan_mod.PlanInputs(groups_meta=groups))["summary"]
        for key in ("gate", "coverage_certified", "overall_grade", "provisional_grade",
                    "risk_level", "grade_cap"):
            self.assertEqual(whole[key], unaudited[key], key)

    def test_a_failed_gate_stays_failed(self):
        import scripts.synth.grading as grading_mod
        high = [{"severity": "HIGH"}]
        for gap in (False, True):
            cert = grading_mod.certify("A", high, "high", set(), set(), unaudited_uncertified=gap)
            self.assertEqual("FAIL", cert["gate"], gap)

    def test_certify_reads_the_fact_and_nothing_else(self):
        import scripts.synth.grading as grading_mod
        clean = grading_mod.certify("A", [], "high", set(), set())
        sunk = grading_mod.certify("A", [], "high", set(), set(), unaudited_uncertified=True,
                                   dependency_unaudited=[self.PIP_ONLINE])
        named = grading_mod.certify("A", [], "high", set(), set(),
                                    dependency_unaudited=[self.JS])
        self.assertEqual(("PASS", True), (clean["gate"], clean["coverage_certified"]))
        self.assertEqual(("INCONCLUSIVE", False, self.PIP_ONLINE),
                         (sunk["gate"], sunk["coverage_certified"], sunk["coverage_note"]))
        self.assertEqual(("PASS", True, self.JS),
                         (named["gate"], named["coverage_certified"], named["coverage_note"]))

    def test_with_a_custom_profile_the_gaps_own_sentence_leads(self):
        """The note used to open with the generic "gate-relevant coverage did not
        complete" and name the ecosystem last, after the profile's reason."""
        import scripts.synth.grading as grading_mod
        profile = "custom scan profile"
        cert = grading_mod.certify("B", [], "high", set(), set(), unaudited_uncertified=True,
                                   dependency_unaudited=[self.PIP_ONLINE, self.JS],
                                   custom_profile=profile)
        self.assertEqual("%s; %s; %s%s" % (self.PIP_ONLINE, self.JS,
                                           grading_mod.PROVISIONAL_PREFIX, profile),
                         cert["coverage_note"])
        # Each sentence once, and the generic one not at all: the gap has a name.
        self.assertNotIn(grading_mod.GATE_GAP_NOTE, cert["coverage_note"])
        # Disclosure only (no gap): the profile's reason leads, as before.
        named = grading_mod.certify("B", [], "high", set(), set(),
                                    dependency_unaudited=[self.JS], custom_profile=profile)
        self.assertEqual("%s%s; %s" % (grading_mod.PROVISIONAL_PREFIX, profile, self.JS),
                         named["coverage_note"])
        # The whole-tree gap keeps the order it has had since #3648.
        whole = grading_mod.certify("B", [], "high", set(), set(), dependency_audit_gap=True,
                                    unaudited_uncertified=True,
                                    dependency_unaudited=[self.PIP_ONLINE],
                                    custom_profile=profile)
        self.assertEqual("; ".join([grading_mod.GATE_GAP_NOTE,
                                    grading_mod.PROVISIONAL_PREFIX + profile,
                                    self.NOTE, self.PIP_ONLINE]), whole["coverage_note"])
        # Another reason already leads: the ecosystem follows it, once.
        broken = grading_mod.certify("B", [], "high", set(), set(), unaudited_uncertified=True,
                                     dependency_unaudited=[self.PIP_ONLINE],
                                     custom_profile=profile, tools_manifest_invalid="torn")
        self.assertTrue(broken["coverage_note"].startswith("tools manifest unreadable"))
        self.assertEqual(1, broken["coverage_note"].count(self.PIP_ONLINE))
        self.assertTrue(broken["coverage_note"].endswith(self.PIP_ONLINE))
        # The fact with no sentence to say (a direct call): the generic one, as before.
        bare = grading_mod.certify("B", [], "high", set(), set(), unaudited_uncertified=True,
                                   custom_profile=profile)
        self.assertEqual("%s; %s%s" % (grading_mod.GATE_GAP_NOTE,
                                       grading_mod.PROVISIONAL_PREFIX, profile),
                         bare["coverage_note"])

    def test_which_reasons_stop_certification_is_one_definition(self):
        import scripts.synth.grading as grading_mod
        import scripts.tools_manifest as tools_manifest
        self.assertEqual(("needs_online", "not_run"), tools_manifest.UNAUDITED_UNCERTIFIED)
        self.assertEqual({"no_auditable_file"}, set(tools_manifest.UNAUDITED_REASONS)
                         - set(tools_manifest.UNAUDITED_UNCERTIFIED))
        gap = grading_mod.unaudited_gap
        self.assertEqual(["python", "rust"], gap({"unaudited": {
            "rust": "not_run", "python": "needs_online", "javascript": "no_auditable_file"}}))
        self.assertEqual([], gap({"unaudited": {"javascript": "no_auditable_file"}}))

    def test_a_record_that_cannot_be_read_sinks_nothing_and_raises_nothing(self):
        """In `certify`'s own inputs. Through a report, the read repairs a bad record to
        the whole-tree fallback, which is INCONCLUSIVE on its own (#3648)."""
        import scripts.synth.grading as grading_mod
        for receipt in (None, {}, "rust", ["rust"], {"unaudited": None},
                        {"unaudited": ["rust"]}, {"unaudited": "not_run"},
                        {"unaudited": {"rust": "some other reason"}},
                        {"unaudited": {"rust": ["not_run"]}}, {"unaudited": {"rust": None}},
                        {"unaudited": {"cobol": "not_run"}}, {"unaudited": {7: "not_run"}},
                        {"unaudited": {"unknown": "not_run"}}):
            with self.subTest(receipt=receipt):
                self.assertEqual([], grading_mod.unaudited_gap(receipt))
        # Keys of two kinds cannot be put in order; the ones that are text still count.
        self.assertEqual(["python", "rust"], grading_mod.unaudited_gap({"unaudited": {
            "rust": "not_run", 7: "not_run", None: "needs_online", "python": "needs_online"}}))

    def test_a_forged_record_cannot_buy_certification(self):
        for unaudited in ({"python": "audited"}, {"python": None}, ["python"], "python"):
            with self.subTest(unaudited=unaudited):
                report = self._report({"applicable": ["javascript", "python"],
                                       "selected": ["osv-scanner"], "produced": ["osv-scanner"],
                                       "unaudited": unaudited}, ["osv-scanner"], ["osv-scanner"],
                                      self.OSV)
                self.assertEqual(("INCONCLUSIVE", False), (
                    report["summary"]["gate"], report["summary"]["coverage_certified"]))

    def test_when_nothing_was_audited_each_ecosystem_is_still_named_once(self):
        receipt = {"applicable": ["python", "rust"], "selected": [], "produced": [],
                   "unaudited": {"rust": "not_run", "python": "needs_online"}}
        summary = self._report(receipt, ["trivy"], ["trivy"], self.TRIVY)["summary"]
        self.assertEqual("; ".join([self.NOTE, self.PIP_ONLINE, self.RUST]),
                         summary["coverage_note"])
        self.assertEqual(("INCONCLUSIVE", False), (summary["gate"], summary["coverage_certified"]))


class TestAnUnauditedEcosystemThroughARealManifest(unittest.TestCase):
    """#3700, end to end: the runner's own record of which ecosystems went unaudited
    (`tools_manifest.dependency_audit_unaudited`), written by `write_manifest`, read by
    `synthesize`. Only the tree differs between the cases."""

    def _synthesize(self, files, online=False, selected=("osv-scanner",)):
        import contextlib
        import contextvars
        import io
        import scripts.synthesize as synthesize
        import scripts.tools_manifest as tools_manifest
        from tests._test_helpers import adopt_panopticon
        base = tempfile.TemporaryDirectory()
        self.addCleanup(base.cleanup)
        target = os.path.join(base.name, "target")
        run = os.path.join(target, ".panopticon")
        os.makedirs(os.path.join(run, "tools"))
        for name in files:
            with open(os.path.join(target, name), "w", encoding="utf-8") as fh:
                fh.write("{}" if name.endswith(".json") else "x==1\n")
        adopt_panopticon(target)
        written = []
        for tool in selected:
            written.append(os.path.join(run, "tools", "%s.json" % tool))
            with open(written[-1], "w", encoding="utf-8") as fh:
                json.dump({"results": []} if tool == "osv-scanner"
                          else {"fixes": [], "dependencies": []}, fh)
        unaudited = tools_manifest.dependency_audit_unaudited(target, list(selected), online)
        tools_manifest.write_manifest(
            os.path.join(run, "tools-manifest.json"), list(selected), written, run_id="R",
            dependency_applicable=tools_manifest.dependency_audit_applicable(target),
            dependency_unaudited=unaudited)
        findings = os.path.join(base.name, "findings-g1-COD.json")
        with open(findings, "w", encoding="utf-8") as fh:
            json.dump({"findings": []}, fh)
        out, err = os.path.join(base.name, "report.json"), io.StringIO()
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err):
            rc = contextvars.Context().run(synthesize.main, [
                "--repo", "--root", target, "--target", "t", "--run-dir", run,
                "--tools-dir", os.path.join(run, "tools"), "--fail-on", "high",
                "--run-id", "R", "--out", out, findings])
        with open(out, encoding="utf-8") as fh:
            return rc, unaudited, json.load(fh)["summary"], err.getvalue()

    def test_the_record_decides_and_only_the_tree_differs(self):
        audited = ("requirements.txt", "package.json", "package-lock.json")
        cases = (
            # every ecosystem read by the selected, offline auditor
            (audited, False, ("osv-scanner",), {}),
            # a `package.json` with no lockfile: nothing for any auditor to read
            (("requirements.txt", "package.json"), False, ("osv-scanner",),
             {"javascript": "no_auditable_file"}),
            # only a `pyproject.toml` for Python: pip-audit reads it, and only online
            (("pyproject.toml", "package.json", "package-lock.json"), False, ("osv-scanner",),
             {"python": "needs_online"}),
            # the same tree with `--online` and pip-audit selected
            (("pyproject.toml", "package.json", "package-lock.json"), True,
             ("osv-scanner", "pip-audit"), {}),
        )
        seen = {}
        for files, online, selected, expected in cases:
            with self.subTest(files=files, online=online):
                rc, unaudited, summary, err = self._synthesize(files, online, selected)
                self.assertEqual(expected, unaudited)
                seen[(files, online)] = (rc, summary["gate"], summary["coverage_certified"],
                                         summary["coverage_note"])
        baseline = seen[(audited, False)]
        self.assertEqual("PASS" if baseline[0] == 0 else "INCONCLUSIVE", baseline[1])
        # Nothing to read: disclosed, and the gate and certification are the audited tree's.
        no_lock = seen[(("requirements.txt", "package.json"), False)]
        self.assertEqual(baseline[:3], no_lock[:3])
        self.assertIn("javascript not audited: no npm-shrinkwrap.json", no_lock[3])
        # An auditor reads it and did not run: not certified, exit 2, and the remedy named.
        offline = seen[(("pyproject.toml", "package.json", "package-lock.json"), False)]
        self.assertEqual((2, "INCONCLUSIVE", False), offline[:3])
        self.assertIn("python not audited: pip-audit needs --online", offline[3])
        # With `--online` and the auditor selected, it is the audited tree again.
        online = seen[(("pyproject.toml", "package.json", "package-lock.json"), True)]
        self.assertEqual(baseline[:3], online[:3])
        self.assertNotIn("not audited", online[3] or "")

    def test_an_ecosystem_whose_auditor_was_not_selected_is_not_certified(self):
        """`not_run`: a lockfile is there, osv-scanner would read it offline, and it was
        not selected. pip-audit answered for Python, so the whole-tree rule is silent."""
        rc, unaudited, summary, _err = self._synthesize(
            ("requirements.txt", "package.json", "package-lock.json"), online=True,
            selected=("pip-audit",))
        self.assertEqual({"javascript": "not_run"}, unaudited)
        self.assertEqual((2, "INCONCLUSIVE", False),
                         (rc, summary["gate"], summary["coverage_certified"]))
        self.assertIn("javascript not audited: no dependency auditor ran on it",
                      summary["coverage_note"])


class TestAWithheldTargetBuildIsDisclosedNotGated(unittest.TestCase):
    """#3265: roslyn-secguard off by default is the intended posture. It is
    named in meta.coverage and on both rendered views with one fixed line, and
    it never costs coverage. The manifest is target-writable, so a name this
    build does not know executes a target build never reaches the report."""

    LINE = ("roslyn-secguard not run: it executes the target's build; pass "
            "--allow-target-build to enable.")

    def _report(self, withheld):
        manifest = {"schema_version": 1, "run_id": None, "selected": ["semgrep"],
                    "produced": ["semgrep"], "missing": [], "outputs": ["semgrep.sarif"],
                    "excluded_scope": [], "withheld": withheld}
        return report_mod.build_report(report_mod.ReportInputs(
            run=report_mod.RunConfig(target="t", fail_on=None, timestamp=DEFAULT_TIMESTAMP),
            findings=findings_mod.FindingSet(findings=[]),
            tools=tool_axis_mod.ToolAxis(policy_mode="enforced", tools_ran={"semgrep"},
                                         dispositions={"semgrep": {"status": "empty",
                                                                   "findings": 0}},
                                         manifest=manifest)))

    def test_the_report_names_it_and_stays_valid_and_certifiable(self):
        r = self._report(["roslyn-secguard", "<b>forged</b>"])
        cov = r["meta"]["coverage"]
        self.assertEqual(["roslyn-secguard"], cov.get("target_build_not_run"))
        self.assertNotIn("roslyn-secguard", cov.get("tools_absent") or [])
        self.assertEqual([], validate_schema_mod.schema_errors(r))
        self.assertIn(self.LINE, render_mod.render_summary(r))

    def test_the_html_view_carries_the_same_fixed_line(self):
        import html
        import scripts.html_report as html_report
        page = html.unescape(html_report.render(self._report(["roslyn-secguard"])))
        self.assertIn(self.LINE, page)
        self.assertNotIn("forged", page)

    def test_nothing_withheld_publishes_no_key(self):
        self.assertNotIn("target_build_not_run", self._report([])["meta"]["coverage"])


class TestTheImageAndTheAppsAreNamed(unittest.TestCase):
    """#3270: the report names the tools image the scan was dispatched by (its
    id, the registry digest when there is one, the mounted adapter code's
    hash) and every external app the run launched, on the JSON and both views.
    Both manifests are target-writable: a value out of shape is dropped."""

    ID = "sha256:" + "1" * 64
    CODE = "sha256:" + "2" * 64
    CLAUDE = {"name": "claude", "path": "/opt/bin/claude", "version": "2.1.40 (Claude Code)",
              "sha256": "3" * 64, "size": 7}
    DOCKER = {"name": "docker", "path": "/usr/bin/docker", "version": "Docker version 27.1.1",
              "sha256": "4" * 64, "size": 9}

    def _report(self, image, tool_apps=(), host_apps=None):
        manifest = {"schema_version": 1, "run_id": None, "selected": ["semgrep"],
                    "produced": ["semgrep"], "missing": [], "outputs": ["semgrep.sarif"],
                    "excluded_scope": [], "image": image, "apps": list(tool_apps)}
        host = {"host": "claude", "capabilities": {},
                "apps": [self.CLAUDE] if host_apps is None else host_apps}
        return report_mod.build_report(report_mod.ReportInputs(
            run=report_mod.RunConfig(target="t", fail_on=None, timestamp=DEFAULT_TIMESTAMP,
                                     host_capabilities=host),
            findings=findings_mod.FindingSet(findings=[]),
            tools=tool_axis_mod.ToolAxis(policy_mode="enforced", tools_ran={"semgrep"},
                                         dispositions={"semgrep": {"status": "empty",
                                                                   "findings": 0}},
                                         manifest=manifest)))

    def test_the_json_carries_the_id_and_every_app(self):
        r = self._report({"ref": "panopticon-tools", "id": self.ID, "repo_digests": [],
                          "adapter_code": self.CODE}, [self.DOCKER])
        self.assertEqual({"ref": "panopticon-tools", "id": self.ID, "repo_digests": [],
                          "adapter_code": self.CODE}, r["meta"]["tools"]["image"])
        self.assertEqual([self.CLAUDE, self.DOCKER], r["meta"]["apps"])
        self.assertEqual([], validate_schema_mod.schema_errors(r))

    def test_a_cli_upgraded_during_the_run_is_named_at_both_versions(self):
        # #3829: the record kept one identity per app, so a CLI upgraded between two
        # invocations of one run was named once, at one version.
        import html
        import scripts.html_report as html_report
        upgraded = dict(self.CLAUDE, version="2.1.41 (Claude Code)", sha256="5" * 64)
        r = self._report({"ref": "panopticon-tools", "id": self.ID, "repo_digests": [],
                          "adapter_code": self.CODE}, host_apps=[self.CLAUDE, upgraded])
        self.assertEqual([self.CLAUDE, upgraded], r["meta"]["apps"])
        self.assertEqual([], validate_schema_mod.schema_errors(r))
        changed = ("Host app changed during the run: claude 2.1.40 (Claude Code) -> "
                   "2.1.41 (Claude Code)")
        for view in (render_mod.render_summary(r), html.unescape(html_report.render(r))):
            self.assertIn(changed, view)
            self.assertIn("(sha256:%s)" % ("5" * 64), view)
        # One identity: no such line.
        one = self._report({"ref": "panopticon-tools", "id": self.ID, "repo_digests": [],
                            "adapter_code": self.CODE})
        self.assertNotIn("Host app changed", render_mod.render_summary(one))

    def test_both_views_name_them_in_one_line_each(self):
        import html
        import scripts.html_report as html_report
        r = self._report({"ref": "panopticon-tools", "id": self.ID,
                          "repo_digests": ["ghcr.io/o/t@" + self.CODE], "adapter_code": self.CODE},
                         [self.DOCKER])
        image = ("Tools image: panopticon-tools @ %s (registry digest %s); adapter code %s"
                 % (self.ID, self.CODE, self.CODE))
        app = "Host app: claude 2.1.40 (Claude Code) at /opt/bin/claude (sha256:%s)" % ("3" * 64)
        page = html.unescape(html_report.render(r))
        text = render_mod.render_summary(r)
        for line in (image, app, "Host app: docker Docker version 27.1.1 at /usr/bin/docker"):
            self.assertIn(line, text)
            self.assertIn(line, page)
        self.assertIn("(local build, no registry digest)", render_mod.render_summary(
            self._report({"ref": "panopticon-tools", "id": self.ID, "repo_digests": [],
                          "adapter_code": self.CODE})))

    def test_forged_values_are_dropped_at_the_read(self):
        r = self._report({"ref": "panopticon-tools", "id": "sha256:nothex", "repo_digests": "x",
                          "adapter_code": "<b>"},
                         [dict(self.DOCKER, sha256="<b>", size=True), {"name": "<b>"}],
                         host_apps=[dict(self.CLAUDE, version="v\n2", path="relative")])
        self.assertEqual({"ref": "panopticon-tools", "id": None, "repo_digests": [],
                          "adapter_code": None}, r["meta"]["tools"]["image"])
        self.assertEqual([dict(self.CLAUDE, version=None, path=None),
                          dict(self.DOCKER, sha256=None, size=None)], r["meta"]["apps"])
        self.assertEqual([], validate_schema_mod.schema_errors(r))
        self.assertIn("Tools image: panopticon-tools not available", render_mod.render_summary(r))

    def test_nothing_recorded_publishes_no_key(self):
        r = self._report(None, host_apps=[])
        self.assertNotIn("image", r["meta"]["tools"])
        self.assertNotIn("apps", r["meta"])

    def test_the_published_report_spells_the_operator_s_home_as_a_tilde(self):
        # #3271 S2: the report is published; the manifests keep the full path.
        home = os.path.expanduser("~")
        r = self._report(None, host_apps=[dict(self.CLAUDE, path=home + "/.local/bin/claude"),
                                          dict(self.CLAUDE, name="codex", path=home + "x/codex")])
        self.assertEqual(["~/.local/bin/claude", home + "x/codex"],
                         [app["path"] for app in r["meta"]["apps"]])
        self.assertIn("at ~/.local/bin/claude (", render_mod.render_summary(r))
        self.assertNotIn(home + "/.local", json.dumps(r))


class TestAPriorRunOfAnotherHostIsDisclosed(unittest.TestCase):
    """#3271 ruling D2: a stamped run by ANOTHER host in the same `.panopticon/`
    is ours, so the report says this run started over it."""

    def _report(self, prior_run):
        return report_mod.build_report(report_mod.ReportInputs(
            run=report_mod.RunConfig(target="t", fail_on=None, timestamp=DEFAULT_TIMESTAMP,
                                     prior_run=prior_run),
            findings=findings_mod.FindingSet(findings=[])))

    def test_the_json_and_both_views_carry_it(self):
        import html
        import scripts.html_report as html_report
        r = self._report("claude:0a1b2c3d")
        self.assertEqual({"host": "claude", "run_id": "0a1b2c3d"}, r["meta"]["prior_run"])
        self.assertEqual([], validate_schema_mod.schema_errors(r))
        line = "this run started over an earlier claude run (0a1b2c3d) in .panopticon/"
        self.assertIn(line, render_mod.render_summary(r))
        self.assertIn(line, html.unescape(html_report.render(r)))

    def test_a_value_out_of_shape_publishes_nothing(self):
        for value in (None, "", "claude", "Claude:0a1b", "claude:XYZ", "claude:0a1b2c3d9"):
            with self.subTest(value=value):
                self.assertNotIn("prior_run", self._report(value)["meta"])


class TestTheScannedCommitIsRecorded(unittest.TestCase):
    """#3560: the run manifest's `target_commit` / `target_dirty` reach meta, so
    devtools/compare_runs.py can refuse runs of different trees. A report written
    without them leaves both keys absent: unknown, never clean."""

    SHA = "0123456789abcdef0123456789abcdef01234567"

    def _report(self, **flags):
        import argparse
        args = argparse.Namespace(changes=False, repo=True, target="t", root=None,
                                  fail_on=None, security=None, gate_unverified=False,
                                  max_verify=None, gate_scope="on-diff", **flags)
        run = report_mod.RunConfig.from_args(args, {}, DEFAULT_TIMESTAMP)
        return report_mod.build_report(report_mod.ReportInputs(
            run=run, findings=findings_mod.FindingSet(findings=[])))

    def test_a_recorded_commit_and_clean_tree_are_copied(self):
        for dirty, expected in (("false", False), ("true", True)):
            with self.subTest(dirty=dirty):
                meta = self._report(target_commit=self.SHA, target_dirty=dirty)["meta"]
                self.assertEqual(self.SHA, meta["target_commit"])
                self.assertIs(expected, meta["target_dirty"])
                self.assertEqual([], validate_schema_mod.schema_errors(
                    self._report(target_commit=self.SHA, target_dirty=dirty)))

    def test_the_strict_state_is_copied_and_validates(self):
        # #3582 (#3627 review 4): the manifest's model_strict reaches meta; unrecorded, absent.
        for spelled, expected in (("false", False), ("true", True)):
            with self.subTest(strict=spelled):
                report = self._report(model_strict=spelled)
                self.assertIs(expected, report["meta"]["model_strict"])
                self.assertEqual([], validate_schema_mod.schema_errors(report))
        for flags in ({}, {"model_strict": None}, {"model_strict": "maybe"}):
            with self.subTest(flags=flags):
                self.assertNotIn("model_strict", self._report(**flags)["meta"])

    def test_a_sha256_object_name_is_a_commit(self):
        sha = "ab" * 32
        self.assertEqual(sha, self._report(target_commit=sha)["meta"]["target_commit"])

    def test_nothing_recorded_leaves_both_absent_not_null(self):
        for flags in ({}, {"target_commit": None, "target_dirty": None},
                      {"target_dirty": "maybe"}, {"target_dirty": True}):
            with self.subTest(flags=flags):
                meta = self._report(**flags)["meta"]
                self.assertNotIn("target_commit", meta)
                self.assertNotIn("target_dirty", meta)

    def test_a_commit_out_of_shape_publishes_nothing(self):
        for value in ("", "HEAD", self.SHA[:12], self.SHA.upper(), self.SHA + "0", 7):
            with self.subTest(value=value):
                self.assertNotIn("target_commit", self._report(target_commit=value)["meta"])

    def test_the_schema_refuses_null_and_short_commits(self):
        r = self._report(target_commit=self.SHA, target_dirty="false")
        for key, value in (("target_commit", None), ("target_commit", self.SHA[:12]),
                           ("target_dirty", None)):
            with self.subTest(key=key, value=value):
                bad = json.loads(json.dumps(r))
                bad["meta"][key] = value
                self.assertNotEqual([], validate_schema_mod.schema_errors(bad))


class TestRenderSummaryResume(unittest.TestCase):
    G = [{"name": "g1", "files": ["a.py"]}]
    TS = "2026-01-01T00:00:00Z"

    def test_resume_line_shown_when_pending(self):
        r = report_mod.build_report(report_mod.ReportInputs(
            run=report_mod.RunConfig(target="t", fail_on="high", timestamp=self.TS),
            findings=findings_mod.FindingSet(findings=[]),
            plan=plan_mod.PlanInputs(
                groups_meta=self.G,
                resume={
                    "fan_out": {"total": 74, "done": 33, "pending": 41},
                    "verify": {"total": 52, "done": 12, "pending": 40},
                },
            ),
        ))
        text = render_mod.render_summary(r)
        self.assertIn("Resume:", text)
        self.assertIn("33/74", text)
        self.assertIn("12/52", text)

    def test_no_resume_line_when_complete(self):
        r = report_mod.build_report(report_mod.ReportInputs(
            run=report_mod.RunConfig(target="t", fail_on="high", timestamp=self.TS),
            findings=findings_mod.FindingSet(findings=[]),
            plan=plan_mod.PlanInputs(
                groups_meta=self.G,
                resume={
                    "fan_out": {"total": 74, "done": 74, "pending": 0},
                    "verify": {"total": 52, "done": 52, "pending": 0},
                },
            ),
        ))
        self.assertNotIn("Resume:", render_mod.render_summary(r))

    def test_no_resume_line_when_resume_absent(self):
        r = report_mod.build_report(report_mod.ReportInputs(
            run=report_mod.RunConfig(target="t", fail_on="high", timestamp=self.TS),
            findings=findings_mod.FindingSet(findings=[]),
            plan=plan_mod.PlanInputs(groups_meta=self.G),
        ))  # resume=None
        self.assertNotIn("Resume:", render_mod.render_summary(r))


class TestTestInventoryCoverage(unittest.TestCase):
    """#1638 P13: an operator reading run-13's report saw a TST panel claim a
    module had no automated coverage. Nothing in the report said the claim had
    been derived from an EMPTY inventory rather than from the tree, so nothing
    in the report distinguished a real coverage gap from a matrix defect.
    `meta.coverage.test_inventory` is that distinction, counted per group off
    the tally the review phase persists as it renders each prompt.
    """

    def _coverage(self, inventory):
        report = report_mod.build_report(report_mod.ReportInputs(
            run=report_mod.RunConfig(target="src", fail_on="high",
                                     timestamp=DEFAULT_TIMESTAMP),
            findings=findings_mod.FindingSet(findings=[]),
            plan=plan_mod.PlanInputs(test_inventory=inventory)))
        return report["meta"]["coverage"]

    def test_the_states_reach_the_report_per_group(self):
        self.assertEqual({"Code": "split", "Other": "complete"},
                         self._coverage({"Code": "split",
                                         "Other": "complete"})["test_inventory"])

    def test_a_run_that_measured_nothing_reports_an_empty_map(self):
        # Stated on every report, `{}` included: an absent key would make
        # "nobody measured" and "every group is fine" the same document.
        self.assertEqual({}, self._coverage(None)["test_inventory"])

    def test_the_tally_is_loaded_from_the_run_folder(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "panel-test-inventory.json"), "w",
                      encoding="utf-8") as fh:
                json.dump({"schema_version": 1,
                           "groups": {"A": "complete", "B": "empty"}}, fh)
            self.assertEqual({"A": "complete", "B": "empty"},
                             plan_mod.load_test_inventory(d))

    def test_an_absent_or_corrupt_tally_reads_as_nothing_measured(self):
        # Fail-closed like its sibling: `.panopticon` is a directory a hostile
        # target can pre-commit, and a state this run did not measure must not
        # be invented from one it did not write.
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual({}, plan_mod.load_test_inventory(d))
            with open(os.path.join(d, "panel-test-inventory.json"), "w",
                      encoding="utf-8") as fh:
                fh.write("{ not json")
            self.assertEqual({}, plan_mod.load_test_inventory(d))

    def test_an_unknown_state_is_dropped_rather_than_carried(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "panel-test-inventory.json"), "w",
                      encoding="utf-8") as fh:
                json.dump({"groups": {"A": "complete", "B": "sideways",
                                      "C": {"nested": 1}}}, fh)
            self.assertEqual({"A": "complete"}, plan_mod.load_test_inventory(d))

    def test_the_schema_declares_the_field(self):
        with open(os.path.join(validate_schema_mod.REFERENCE_DIR,
                               validate_schema_mod.REPORT_SCHEMA), encoding="utf-8") as fh:
            schema = json.load(fh)
        block = schema["properties"]["meta"]["properties"]["coverage"]
        self.assertIn("test_inventory", block["properties"])


class TestTheInventoryStateFilesNothingAndGatesNothing(unittest.TestCase):
    """#1638 P13 ruling 4, as amended by fix round 1 (F1).

    The inventory state is DRIVER-computed and published twice already -- on
    the dispatch entry and in `meta.coverage.test_inventory`. No agent files a
    finding for it, so the invariant is stronger than "the diagnostic is
    weightless": an empty/split matrix must change nothing in the report
    except `meta.coverage.test_inventory` itself. In particular it must emit
    no `-X0X` code, because an X0X from a non-TST cell is rewritten to that
    cell's domain, counts as a cross-domain finding, and clusters into
    `report-x0x.json` as a target-specific OCRDb candidate nobody can adjudicate.
    """

    GROUPS = [{"name": "g1", "files": ["a.py"]}]
    FLAGGED = {"g1": "empty", "g2": "split"}

    def _report(self, inventory):
        real = _agentic(sev="HIGH", location={"file": "a.py", "line_start": 5,
                                              "line_end": 8})
        verdicts = {evidence_mod.finding_fingerprint(real): {
            "finding_id": real["id"], "verdict": "CONFIRMED", "reasoning": "v"}}
        with _target_with_files(self.GROUPS, lines=200) as tgt:
            return report_mod.build_report(report_mod.ReportInputs(
                run=report_mod.RunConfig(target=tgt, fail_on="high",
                                         timestamp=DEFAULT_TIMESTAMP),
                findings=findings_mod.FindingSet(findings=[real],
                                                 verdicts=verdicts),
                plan=plan_mod.PlanInputs(groups_meta=self.GROUPS,
                                         test_inventory=inventory)))

    def test_a_flagged_matrix_changes_nothing_but_the_disclosure(self):
        clean = self._report({"g1": "complete"})
        flagged = self._report(self.FLAGGED)
        self.assertNotEqual(clean["meta"]["coverage"]["test_inventory"],
                            flagged["meta"]["coverage"]["test_inventory"])
        self.assertEqual(clean["summary"], flagged["summary"])
        self.assertEqual(clean["findings"], flagged["findings"])
        self.assertEqual(clean["discarded_claims"], flagged["discarded_claims"])

    def test_a_flagged_matrix_manufactures_no_x0x_candidate(self):
        report = self._report(self.FLAGGED)
        codes = [f.get("code") for f in report["findings"]
                 + report["discarded_claims"]]
        self.assertEqual([], [c for c in codes if c and str(c).endswith("-X0X")])
        ocrdb_cov = report["meta"]["coverage"]["ocrdb"]
        self.assertEqual(0, ocrdb_cov["invalid_codes"])
        self.assertEqual({}, ocrdb_cov["fallbacks"])
        self.assertEqual(0, ocrdb_cov["code_domain_mismatch"])

    def test_the_x0x_assertion_has_teeth(self):
        # Guards the guard. The assertion above is over a fixture with no
        # agent findings, so it would hold vacuously. This is the shape fix
        # round 1 removed -- a `TST-X0X` filed from a SEC cell -- proving the
        # counters it reads actually move when it happens: the code is
        # rewritten to the CELL's domain, the mismatch is counted, and the
        # candidate pool gains a fallback under a domain that never saw it.
        bogus = _agentic(fid="AG-X0X", sev="INFO", panel="security",
                         domain="SEC", code="TST-X0X",
                         title="Test inventory for g1 is empty or incomplete")
        cov = codes_mod.validate_finding_codes([bogus], ocrdb.load_bundle())
        self.assertEqual("SEC-X0X", bogus["code"])
        self.assertEqual(1, cov["invalid_codes"])
        self.assertEqual(1, cov["code_domain_mismatch"])
        self.assertEqual({"SEC": 1}, cov["fallbacks"])

    def test_the_prompt_asks_for_no_such_finding(self):
        # The end of the chain the two assertions above measure: nothing files
        # it because the template no longer names a code or a title for it.
        _meta, body = dispatch_mod.load_template("domain-panel.md")
        self.assertNotIn("TST-X0X", body)
        self.assertNotIn("Test inventory for {group} is empty or incomplete",
                         body)

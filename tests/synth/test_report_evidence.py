"""Verdict accounting, evidence, and strict gate contracts."""

import contextlib
import io
import itertools
import json
import os
import tempfile
import unittest

import jsonschema

import scripts.synth.corroborate as corroborate_mod
import scripts.synth.findings as findings_mod
import scripts.synth.grading as grading_mod
import scripts.synth.report as report_mod
import scripts.evidence as evidence_mod
from scripts._version import __version__
from tests._test_helpers import only
from tests.synth.helpers import _agentic, _VERDICT_STATUS
from tests.synth.test_verdict_scope import SCHEMA_PATH


def _report_schema():
    with open(SCHEMA_PATH, encoding="utf-8") as fh:
        return json.load(fh)


#: `summary.counts.advisories` (#3748) of a run in which no scanner advisory was joined.
NO_ADVISORIES = {"counted": 0, "rows": 0, "over_bound_groups": 0, "over_bound_records": 0,
                 "counted_records": 0, "masked_records": 0}

class TestEvidenceReport(unittest.TestCase):
    def _report(self, findings, verdicts=None, gate_unverified=False, fail_on="high"):
        return report_mod.build_report(report_mod.ReportInputs(
            run=report_mod.RunConfig(
                target="target",
                fail_on=fail_on,
                timestamp="2026-08-03T00:00:00Z",
                gate_unverified=gate_unverified,
            ),
            findings=findings_mod.FindingSet(findings=findings, verdicts=verdicts),
        ))

    def test_summary_carries_the_gate_severity_roles(self):
        # The report must ship the roles, not leave every renderer to re-derive
        # them from fail_on -- which is how the two would drift apart.
        report = self._report([_agentic(sev="HIGH")], fail_on="high")
        roles = report["summary"]["gate_severities"]
        self.assertEqual(roles["fail_on"], "HIGH")
        self.assertEqual(roles["in_play"], ["CRITICAL", "HIGH"])
        # unverified -> not gate-eligible -> in play but NOT contributing, and
        # the gate agrees.
        self.assertEqual(roles["contributing"], [])
        self.assertEqual(report["summary"]["gate"], "PASS")

    def test_gate_severity_roles_follow_confirmation(self):
        # Same finding, now confirmed: it becomes gate-eligible, the level turns
        # contributing, and the gate FAILs. The mark tracks the verdict.
        finding = _agentic(sev="HIGH")
        verdicts = {evidence_mod.finding_fingerprint(finding): {
            "finding_id": "AG-001", "verdict": "CONFIRMED", "reasoning": "v"}}
        report = self._report([finding], verdicts=verdicts, fail_on="high")
        self.assertEqual(report["summary"]["gate_severities"]["contributing"], ["HIGH"])
        self.assertEqual(report["summary"]["gate"], "FAIL")

    def test_unverified_keeps_severity_and_does_not_gate(self):
        report = self._report([_agentic(sev="CRITICAL")])
        f = report["findings"][0]
        self.assertEqual(f["severity"], "CRITICAL")
        self.assertEqual(f["evidence"]["status"], "unverified")
        self.assertEqual(report["summary"]["gate"], "PASS")
        self.assertIsNone(report["summary"]["overall_grade"])   # no LoC here

    def test_gate_unverified_opts_in(self):
        report = self._report([_agentic(sev="CRITICAL")], gate_unverified=True)
        self.assertEqual(report["summary"]["gate"], "FAIL")
        self.assertIsNone(report["summary"]["overall_grade"])   # no LoC here
        self.assertEqual(report["summary"]["gate_policy"], "include_unverified")

    def test_confirmed_verdict_gates(self):
        finding = _agentic()
        verdicts = {
            evidence_mod.finding_fingerprint(finding): {
                "finding_id": "AG-001",
                "verdict": "CONFIRMED",
                "reasoning": "verified",
            }
        }
        report = self._report([finding], verdicts=verdicts)
        f = report["findings"][0]
        self.assertEqual(f["evidence"]["status"], "advisor_confirmed")
        self.assertEqual(report["summary"]["gate"], "FAIL")
        self.assertIsNone(report["summary"]["overall_grade"])   # no LoC here

    def test_summary_health_counts_only_gate_eligible(self):
        # #1146: the health denominator is the gate-eligible set (same as the
        # letter). A CONFIRMED HIGH -> weighted_defect = 25, whatever it spans (#3839).
        # An UNVERIFIED finding is NOT gate-eligible and must not move it.
        confirmed = _agentic(location={"file": "app.py", "line_start": 10, "line_end": 13})
        unverified = _agentic(
            fid="AG-002", location={"file": "app.py", "line_start": 90, "line_end": 99}
        )
        verdicts = {
            evidence_mod.finding_fingerprint(confirmed): {
                "finding_id": "AG-001",
                "verdict": "CONFIRMED",
                "reasoning": "v",
            }
        }
        health = self._report([confirmed, unverified], verdicts=verdicts)["summary"]["health"]
        self.assertEqual(health["population"], "gate_eligible")
        self.assertEqual(health["weighted_defect"], 175)   # unverified excluded
        self.assertEqual(health["weights"]["critical"], 875)       # #3839 refit: x7
        self.assertEqual(health["total_loc"], 0)  # file absent in this fixture
        # No readable LoC is an unmeasurable codebase, NOT a health of zero --
        # otherwise a run whose paths fail to resolve grades X for code it never
        # read. See health_score's note.
        self.assertIsNone(health["score"])

    def test_summary_health_score_null_only_when_nothing_measurable(self):
        # An unverified-only report has an empty gate-eligible set -> no weighted
        # defect. In this fixture the reviewed file does not exist either, so
        # total_loc is 0 too and BOTH inputs are zero -- the one genuinely
        # undefined case. A clean repo with real LoC scores 100 (see
        # test_a_clean_repo_scores_a_perfect_100_not_none).
        health = self._report([_agentic()])["summary"]["health"]
        self.assertEqual(health["weighted_defect"], 0)
        self.assertEqual(health["total_loc"], 0)
        self.assertIsNone(health["score"])

    def test_summary_health_states_its_own_formula(self):
        # The score changed shape once; a report that names the expression it
        # used stays interpretable when it changes again.
        health = self._report([_agentic()])["summary"]["health"]
        self.assertEqual(health["formula"], grading_mod.HEALTH_FORMULA)
        self.assertIn("total_loc", health["formula"])
        self.assertIn("weighted_defect", health["formula"])

    def test_rejected_moves_to_discarded_with_severity_intact(self):
        finding = _agentic()
        verdicts = {
            evidence_mod.finding_fingerprint(finding): {
                "finding_id": "AG-001",
                "verdict": "REJECTED",
                "reasoning": "not exploitable",
            }
        }
        report = self._report([finding], verdicts=verdicts)
        self.assertEqual(report["findings"], [])
        d = report["discarded_claims"][0]
        self.assertEqual(d["severity"], "HIGH")
        self.assertEqual(d["evidence"]["status"], "rejected")
        self.assertEqual(d["evidence"]["reasoning"], "not exploitable")
        self.assertEqual(report["summary"]["gate"], "PASS")

    def test_needs_more_info_stays_visible_not_gating(self):
        finding = _agentic()
        verdicts = {
            evidence_mod.finding_fingerprint(finding): {
                "finding_id": "AG-001",
                "verdict": "NEEDS_MORE_INFO",
                "reasoning": "need deploy config",
            }
        }
        report = self._report([finding], verdicts=verdicts)
        f = report["findings"][0]
        self.assertEqual(f["evidence"]["status"], "needs_more_info")
        self.assertEqual(f["severity"], "HIGH")
        self.assertEqual(report["summary"]["gate"], "PASS")

    def test_tool_finding_without_verdict_is_reported_not_gated(self):
        # P2/#446: this is the load-bearing regression test for the Bandit
        # B105 self-scan incident -- an unverified tool claim must NOT gate a
        # build on its own. It is tool_reported until an advisor confirms it.
        tool = {
            "id": "TL-001",
            "title": "sqli",
            "severity": "HIGH",
            "confidence": "CERTAIN",
            "panel": "security",
            "category": "injection",
            "source": "tool:semgrep",
            "location": {"file": "app.py", "line_start": 5},
            "provenance": {"discovered_by": "tool:semgrep", "confirmation_status": "TOOL"},
        }
        report = self._report([findings_mod.normalize_finding(tool)])
        self.assertEqual(report["findings"][0]["evidence"]["status"], "tool_reported")
        self.assertEqual(report["summary"]["gate"], "PASS")

    def test_evidence_stats_counts_everything(self):
        f1 = _agentic()
        # distinct locus for AG-002 so dedupe doesn't collapse it into AG-001
        # (same file/line/category would otherwise keep only the more severe one).
        f2 = _agentic(fid="AG-002", sev="LOW", location={"file": "app.py", "line_start": 99})
        verdicts = {
            evidence_mod.finding_fingerprint(f1): {
                "finding_id": "AG-001",
                "verdict": "REJECTED",
                "reasoning": "r",
            }
        }
        report = self._report([f1, f2], verdicts=verdicts)
        stats = report["summary"]["evidence_stats"]
        self.assertEqual(stats["rejected"], 1)
        self.assertEqual(stats["unverified"], 1)

    def _split_report(self):
        # f1 gets REJECTED -> discarded; f2 stays active. So `stats` (active)
        # and `evidence_stats` (all) count DIFFERENT populations.
        f1 = _agentic()
        f2 = _agentic(fid="AG-002", sev="LOW", location={"file": "app.py", "line_start": 99})
        verdicts = {
            evidence_mod.finding_fingerprint(f1): {
                "finding_id": "AG-001",
                "verdict": "REJECTED",
                "reasoning": "r",
            }
        }
        return self._report([f1, f2], verdicts=verdicts)

    def test_summary_counts_label_the_two_populations(self):
        # #1059: summary.stats counts ACTIVE (kept) findings while
        # summary.evidence_stats counts ALL findings (kept + discarded), so the
        # two histograms' totals differ with nothing saying which is which --
        # the run-5 self-scan's unlabeled 65-vs-30. A labeled counts block plus
        # explicit population tags make each histogram reconcilable.
        summary = self._split_report()["summary"]
        counts = summary["counts"]
        self.assertEqual(counts["active"], 1)
        self.assertEqual(counts["discarded"], 1)
        self.assertEqual(counts["total"], 2)
        self.assertEqual(summary["stats_population"], "active")
        self.assertEqual(summary["evidence_stats_population"], "all")
        self.assertEqual(sum(summary["stats"].values()), counts["active"])
        self.assertEqual(sum(summary["evidence_stats"].values()), counts["total"])

    def test_summary_counts_reconcile_with_report_arrays(self):
        # counts must equal the ACTUAL report array lengths, not a parallel
        # tally that could drift from what the report emits.
        report = self._split_report()
        self.assertEqual(report["summary"]["counts"]["active"], len(report["findings"]))
        self.assertEqual(report["summary"]["counts"]["discarded"], len(report["discarded_claims"]))
        self.assertEqual(
            report["summary"]["counts"]["total"],
            len(report["findings"]) + len(report["discarded_claims"]),
        )

    def test_schema_theater_removed(self):
        report = self._report([_agentic()])
        self.assertNotIn("effort_to_remediate", report["summary"])
        self.assertNotIn("recommendations", report)
        self.assertEqual(report["meta"]["version"], __version__)

    def test_citation_quality_lives_in_evidence(self):
        report = self._report([_agentic(citations={"cwe": ["CWE-89"]})])
        f = report["findings"][0]
        self.assertNotIn("citation_quality", f)
        self.assertIn(f["evidence"]["citation_quality"], ("full", "partial", "minimal", "none"))

    def test_reinforced_tool_agent_merge_without_verdict_does_not_gate(self):
        # P2/#446: a tool HIGH + agent CRITICAL at the same locus reinforce to
        # a single survivor, which is tool-reported by construction (never
        # demoted to mere `corroborated`) -- but reinforcement alone is no
        # longer gate-eligible without an advisor CONFIRMED verdict, same as
        # any other tool claim. Gate stays PASS under --fail-on high.
        tool = {
            "id": "TL-002",
            "title": "sqli",
            "severity": "HIGH",
            "confidence": "CERTAIN",
            "panel": "security",
            "category": "injection",
            "source": "tool:semgrep",
            "location": {"file": "app.py", "line_start": 20},
        }
        agent = {
            "id": "AG-201",
            "title": "sqli (agent)",
            "severity": "CRITICAL",
            "confidence": "POSSIBLE",
            "panel": "security",
            "category": "injection",
            "location": {"file": "app.py", "line_start": 20},
        }
        report = self._report([tool, agent])
        self.assertEqual(len(report["findings"]), 1)
        f = report["findings"][0]
        self.assertTrue(f.get("reinforced"))
        self.assertEqual(f["evidence"]["status"], "tool_reported")
        self.assertEqual(report["summary"]["gate"], "PASS")

    def test_unknown_queue_id_verdict_ignored(self):
        # A verdict file whose stem doesn't match any current queue_id (e.g.
        # a stale verdict from a prior pass) must not silently vanish -> spec
        # requires a stderr warning naming it, and the report is unaffected.
        verdicts = {
            "999-UNKNOWN": {"finding_id": "AG-999", "verdict": "CONFIRMED", "reasoning": "r"}
        }
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            report = self._report([_agentic()], verdicts=verdicts)
        f = report["findings"][0]
        self.assertEqual(f["evidence"]["status"], "unverified")
        self.assertIn("999-UNKNOWN", err.getvalue())


class TestSeverityImmutability(unittest.TestCase):
    def test_no_path_mutates_severity(self):
        cases = []
        for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
            cases.append((_agentic(fid="AG-%s" % sev[:2], sev=sev), None))
        cases.append((_agentic(fid="AG-101"), {"verdict": "REJECTED", "reasoning": "r"}))
        cases.append((_agentic(fid="AG-102"), {"verdict": "NEEDS_MORE_INFO", "reasoning": "r"}))
        cases.append((_agentic(fid="AG-103"), {"verdict": "CONFIRMED", "reasoning": "r"}))
        for finding, verdict in cases:
            original = finding["severity"]
            verdicts = (
                {evidence_mod.finding_fingerprint(finding): dict(verdict, finding_id=finding["id"])}
                if verdict
                else None
            )
            report = report_mod.build_report(report_mod.ReportInputs(
                run=report_mod.RunConfig(
                    target="t",
                    fail_on="high",
                    timestamp="2026-08-03T00:00:00Z",
                ),
                findings=findings_mod.FindingSet(findings=[finding], verdicts=verdicts),
            ))
            everywhere = report["findings"] + report["discarded_claims"]
            self.assertEqual(
                everywhere[0]["severity"], original, "severity mutated for verdict=%r" % verdict
            )
            if verdict:
                self.assertEqual(
                    everywhere[0]["evidence"]["status"],
                    _VERDICT_STATUS[verdict["verdict"]],
                    "verdict %r did not actually reach apply_verdict" % verdict,
                )

    def test_no_path_mutates_confidence(self):
        # Amended spec: confidence, like severity, is never mutated by the
        # pipeline after normalize_finding — no exceptions (the legacy
        # dedupe/corroboration confidence bumps are removed).
        cases = []
        for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
            cases.append((_agentic(fid="AG-%s" % sev[:2], sev=sev), None))
        cases.append((_agentic(fid="AG-101"), {"verdict": "REJECTED", "reasoning": "r"}))
        cases.append((_agentic(fid="AG-102"), {"verdict": "NEEDS_MORE_INFO", "reasoning": "r"}))
        cases.append((_agentic(fid="AG-103"), {"verdict": "CONFIRMED", "reasoning": "r"}))
        for finding, verdict in cases:
            original = finding["confidence"]
            verdicts = (
                {evidence_mod.finding_fingerprint(finding): dict(verdict, finding_id=finding["id"])}
                if verdict
                else None
            )
            report = report_mod.build_report(report_mod.ReportInputs(
                run=report_mod.RunConfig(
                    target="t",
                    fail_on="high",
                    timestamp="2026-08-03T00:00:00Z",
                ),
                findings=findings_mod.FindingSet(findings=[finding], verdicts=verdicts),
            ))
            everywhere = report["findings"] + report["discarded_claims"]
            self.assertEqual(
                everywhere[0]["confidence"], original, "confidence mutated for verdict=%r" % verdict
            )
            if verdict:
                self.assertEqual(
                    everywhere[0]["evidence"]["status"],
                    _VERDICT_STATUS[verdict["verdict"]],
                    "verdict %r did not actually reach apply_verdict" % verdict,
                )


class TestVerdictAccountingMeta(unittest.TestCase):
    """#443's own failure surface, made visible in the artifact.

    A run whose verdicts all fail to match used to still gate on tool findings,
    so the breakage was loud. Under strict gating (P2) that same run yields gate
    PASS, grade A, risk LOW -- the safest-looking output there is -- and CI reads
    the JSON, not stderr. meta.verdicts is the detection.
    """

    def _f(self, fid, title, fname):
        return {
            "id": fid,
            "title": title,
            "severity": "HIGH",
            "confidence": "POSSIBLE",
            "panel": "code",
            "category": "logic",
            "description": "d",
            "location": {"file": fname, "line_start": 1},
        }

    def _queue(self, findings):
        prepared, _ = corroborate_mod.prepare_for_queue(findings)
        return evidence_mod.build_verify_queue(prepared)[0]

    def test_counts_matched_unknown_and_unanswered(self):
        a = self._f("A-1", "first claim", "a.py")
        b = self._f("A-2", "second claim", "b.py")
        queue = self._queue([a, b])
        self.assertEqual(len(queue), 2)
        answered = queue[0]
        verdicts = {
            answered["queue_id"]: {
                "verdict": "CONFIRMED",
                "reasoning": "r",
                "finding_id": answered["finding"]["id"],
            },
            # A stale verdict from a previous run: well-formed, but its id is
            # in no queue this run.
            "deadbeefdeadbeef": {
                "verdict": "CONFIRMED",
                "reasoning": "stale",
                "finding_id": "GONE-1",
            },
        }
        r = report_mod.build_report(report_mod.ReportInputs(
            run=report_mod.RunConfig(target="t", fail_on=None, timestamp="2026-08-05T00:00:00Z"),
            findings=findings_mod.FindingSet(
                findings=[a, b],
                verdicts=verdicts,
                verdicts_supplied=True,
            ),
        ))
        self.assertEqual(
            r["meta"]["coverage"]["verdicts"],
            {
                "queued": 2,
                "cut": 0,
                "cut_at_gate_level": 0,
                "supplied": 2,
                "matched": 1,
                "unknown": 1,
                "unanswered": 1,
                "misrouted": 0,
                "out_of_scope": 0,
                "scope_not_recorded": 0,
                "ids_in_several_cells": 0,
                "unloadable": 0,
            },
        )

    def test_unloadable_verdicts_surfaced_in_coverage(self):
        # #938: corrupt verdict files (passed as verdict_unloadable) surface as
        # a count in meta.coverage, so a lost verdict is visible rather than
        # only reflected as a lower `supplied`.
        a = self._f("A-1", "first claim", "a.py")
        self._queue([a])
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            r = report_mod.build_report(report_mod.ReportInputs(
                run=report_mod.RunConfig(
                    target="t",
                    fail_on=None,
                    timestamp="2026-08-05T00:00:00Z",
                ),
                findings=findings_mod.FindingSet(
                    findings=[a],
                    verdicts={},
                    verdicts_supplied=True,
                    verdict_unloadable=[
                        {"file": "x.json", "reason": "unparseable: ..."},
                        {"file": "y.json", "reason": "missing/invalid verdict key"},
                    ],
                ),
            ))
        self.assertEqual(r["meta"]["coverage"]["verdicts"]["unloadable"], 2)
        self.assertIn("un-loadable", err.getvalue())
        # a corrupt file is NOT a misrouted one -- different failure, different
        # remedy, so the two counters must not bleed into each other.
        self.assertEqual(r["meta"]["coverage"]["verdicts"]["misrouted"], 0)

    def test_echo_mismatch_is_dropped_and_reported_as_misrouted(self):
        # match_verdict refuses a verdict that echoes a different finding_id.
        # It is neither matched nor unknown, so supplied - matched - unknown
        # is exactly the echo-rejected count.
        #
        # #1475: it is ALSO counted as `misrouted`. The rejection was always
        # correct; what run-6 lacked was any way to tell it apart from a cell
        # no advisor ever answered, since both only moved `unanswered`. This is
        # the run-6 shape exactly: a verdict file present for the cell, naming
        # somebody else's finding.
        a = self._f("A-1", "first claim", "a.py")
        queue = self._queue([a])
        verdicts = {
            queue[0]["queue_id"]: {
                "verdict": "CONFIRMED",
                "reasoning": "r",
                "finding_id": "SOMEONE-ELSE",
            }
        }
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            r = report_mod.build_report(report_mod.ReportInputs(
                run=report_mod.RunConfig(
                    target="t",
                    fail_on=None,
                    timestamp="2026-08-05T00:00:00Z",
                ),
                findings=findings_mod.FindingSet(
                    findings=[a],
                    verdicts=verdicts,
                    verdicts_supplied=True,
                ),
            ))
        self.assertEqual(
            r["meta"]["coverage"]["verdicts"],
            {
                "queued": 1,
                "cut": 0,
                "cut_at_gate_level": 0,
                "supplied": 1,
                "matched": 0,
                "unknown": 0,
                "unanswered": 1,
                # the whole point: an advisor DID answer, mislabelled -- not a
                # dispatch that never happened.
                "misrouted": 1,
                "out_of_scope": 0,
                "scope_not_recorded": 0,
                "ids_in_several_cells": 0,
                "unloadable": 0,
            },
        )
        self.assertEqual(r["summary"]["gate"], "OFF")  # ...and it looks clean
        # stderr must say an advisor answered and was mislabelled, not merely
        # that something is unanswered -- that distinction is the fix.
        self.assertIn("mislabelled", err.getvalue())

    def test_run6_shape_misroute_is_distinguishable_from_a_missing_dispatch(self):
        # The two failures that ran-6 collapsed into one number, side by side.
        # Same queue, same `unanswered: 1`, opposite causes and opposite fixes:
        # one needs the advisor re-dispatched, the other needs its answer
        # relabelled. A report that cannot tell them apart sends the operator
        # digging through raw agent transcripts, which is what it cost here.
        a = self._f("SG-006", "tool claim", "a.py")
        queue = self._queue([a])

        def report(verdicts):
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                r = report_mod.build_report(report_mod.ReportInputs(
                    run=report_mod.RunConfig(
                        target="t",
                        fail_on=None,
                        timestamp="2026-08-05T00:00:00Z",
                    ),
                    findings=findings_mod.FindingSet(
                        findings=[a],
                        verdicts=verdicts,
                        verdicts_supplied=True,
                    ),
                ))
            return r["meta"]["coverage"]["verdicts"]

        # (a) no advisor ever answered this cell
        missing = report({})
        # (b) an advisor answered, echoing somebody else's finding (run-6: the
        #     cell dispatched for SG-006 returned ESS-036)
        misrouted = report({queue[0]["queue_id"]: {
            "verdict": "REJECTED", "reasoning": "r", "finding_id": "ESS-036"}})

        self.assertEqual(missing["unanswered"], 1)
        self.assertEqual(misrouted["unanswered"], 1)     # same headline ...
        self.assertEqual(missing["misrouted"], 0)        # ... different cause
        self.assertEqual(misrouted["misrouted"], 1)

    def test_unanswered_is_null_when_no_verdicts_were_supplied(self):
        # 0 would read as "nothing went unanswered" for a run that never ran a
        # verify phase; null says "not measured" (as tool_axis.rejection_rate
        # already does).
        r = report_mod.build_report(report_mod.ReportInputs(
            run=report_mod.RunConfig(target="t", fail_on=None, timestamp="2026-08-05T00:00:00Z"),
            findings=findings_mod.FindingSet(findings=[self._f("A-1", "first claim", "a.py")]),
        ))
        self.assertEqual(
            r["meta"]["coverage"]["verdicts"],
            {
                "queued": 1,
                "cut": 0,
                "cut_at_gate_level": 0,
                "supplied": 0,
                "matched": 0,
                "unknown": 0,
                "unanswered": None,
                "misrouted": 0,
                "out_of_scope": 0,
                "scope_not_recorded": 0,
                "ids_in_several_cells": 0,
                "unloadable": 0,
            },
        )


class TestVerdictCutAccounting(unittest.TestCase):
    def _f(self, fid, sev="MEDIUM"):
        return {
            "id": fid,
            "severity": sev,
            "panel": "code",
            "category": "logic",
            "title": "t-" + fid,
            "confidence": "POSSIBLE",
            "description": "d",
            "location": {"file": fid + ".py", "line_start": 1},
        }

    def test_uncapped_run_reports_cut_zero(self):
        r = report_mod.build_report(report_mod.ReportInputs(
            run=report_mod.RunConfig(target="t", fail_on=None, timestamp="2026-08-05T00:00:00Z"),
            findings=findings_mod.FindingSet(findings=[self._f("A"), self._f("B")]),
        ))
        v = r["meta"]["coverage"]["verdicts"]
        self.assertEqual(v["cut"], 0)
        self.assertEqual(v["queued"], 2)

    def test_capped_run_reports_the_cut(self):
        findings = [self._f("A", "CRITICAL"), self._f("B", "HIGH"), self._f("C", "LOW")]
        r = report_mod.build_report(report_mod.ReportInputs(
            run=report_mod.RunConfig(
                target="t",
                fail_on=None,
                timestamp="2026-08-05T00:00:00Z",
                max_verify=1,
            ),
            findings=findings_mod.FindingSet(findings=findings),
        ))
        v = r["meta"]["coverage"]["verdicts"]
        self.assertEqual(v["queued"], 1)
        self.assertEqual(v["cut"], 2)


class TestACutIsAShortfall(unittest.TestCase):
    """#3733 (owner ruling 2026-11-20): a finding `--max-verify` cut from the verify
    queue is verify work left undone, and the run says so.

    The queue is sorted by claimed severity and the cap cuts its tail. A cut finding
    is never asked about, so it is `unverified` and cannot gate, and that was no
    shortfall. Three claims a hostile cell filed at CRITICAL, which its own advisor
    rejected, were enough to push another cell's HIGH past `--max-verify 3`: its
    advisor's CONFIRMED was never bound and the run read PASS, certified, where the
    uncapped run is FAIL. It needed no hostile cell either, only a cap smaller than
    the queue. Now any cut is a `grade_shortfalls` reason: not certified, health
    provisional, PASS becomes INCONCLUSIVE."""

    @staticmethod
    def _claim(fid, sev, line, **more):
        claim = _agentic(fid=fid, sev=sev, title=fid, **more)
        claim["location"] = {"file": "app.py", "line_start": line}
        return claim

    def _decoys(self, word="REJECTED"):
        return [(self._claim("decoy%d" % n, "CRITICAL", 10 + n), word) for n in range(3)]

    def _real(self):
        return (self._claim("real", "HIGH", 50), "CONFIRMED")

    @staticmethod
    def _report(pairs, max_verify=None, fail_on="high"):
        bundles = {f["id"]: [{"finding_id": f["id"], "verdict": v, "reasoning": "r",
                              "run_id": "RID", "stage": "primary"}] for f, v in pairs if v}
        fs = findings_mod.FindingSet(findings=[f for f, _ in pairs], verdict_run_id="RID",
                                     verdicts_supplied=True, verdict_bundles=bundles)
        with contextlib.redirect_stderr(io.StringIO()):
            return report_mod.build_report(report_mod.ReportInputs(
                run=report_mod.RunConfig(target="t", fail_on=fail_on, max_verify=max_verify,
                                         timestamp="2026-10-20T00:00:00Z"),
                findings=fs))

    @staticmethod
    def _read(report):
        summary, verdicts = report["summary"], report["meta"]["coverage"]["verdicts"]
        return (summary["gate"], summary["coverage_certified"], summary["grade_shortfalls"],
                verdicts["cut"], verdicts["cut_at_gate_level"])

    @staticmethod
    def _status(report, title):
        return only([f for f in report["findings"] if f["title"] == title])["evidence"]["status"]

    def test_decoys_that_push_a_confirmed_high_past_the_cap_no_longer_buy_a_certified_pass(self):
        reason = "1 finding cut from verification by --max-verify (1 at or above the --fail-on level)"
        for order in ("decoys first", "decoys last"):
            with self.subTest(order=order):
                pairs = self._decoys() + [self._real()]
                pairs = pairs if order == "decoys first" else pairs[::-1]
                # No cap: the confirmed HIGH fails the gate.
                self.assertEqual(("FAIL", True, [], 0, 0), self._read(self._report(pairs)))
                capped = self._report(pairs, max_verify=3)
                # It was: PASS, certified, no shortfall.
                self.assertEqual(("INCONCLUSIVE", False, [reason], 1, 1), self._read(capped))
                self.assertEqual("unverified", self._status(capped, "real"))
                self.assertEqual(reason, capped["summary"]["coverage_note"])
        # Without the hostile cell the same cap cuts nothing.
        self.assertEqual(("FAIL", True, [], 0, 0),
                         self._read(self._report([self._real()], max_verify=3)))

    def test_an_honest_run_whose_cap_is_smaller_than_its_queue_is_not_certified_either(self):
        pairs = [(self._claim("a", "CRITICAL", 10), "REJECTED"),
                 (self._claim("b", "HIGH", 20), "REJECTED"),
                 (self._claim("c", "HIGH", 30), "REJECTED"),
                 (self._claim("d", "HIGH", 40), "CONFIRMED")]
        self.assertEqual(("FAIL", True, [], 0, 0), self._read(self._report(pairs)))
        self.assertEqual(
            ("INCONCLUSIVE", False,
             ["1 finding cut from verification by --max-verify (1 at or above the --fail-on level)"],
             1, 1), self._read(self._report(pairs, max_verify=3)))
        # A cap of 0 verifies nothing: every finding is a cut.
        self.assertEqual(
            ("INCONCLUSIVE", False,
             ["4 findings cut from verification by --max-verify (4 at or above the --fail-on level)"],
             4, 4), self._read(self._report(pairs, max_verify=0)))

    def test_a_cap_that_cuts_nothing_changes_nothing(self):
        pairs = self._decoys() + [self._real()]
        uncapped = self._report(pairs)
        for cap in (4, 5, 400):
            with self.subTest(cap=cap):
                capped = self._report(pairs, max_verify=cap)
                self.assertEqual(self._read(uncapped), self._read(capped))
                self.assertEqual(uncapped["summary"], capped["summary"])

    def test_a_cut_below_the_gate_level_is_a_shortfall_too_and_is_not_counted_at_the_level(self):
        """Health reads only verified findings. Under the default `--fail-on critical`,
        three confirmed HIGH cut from the queue took the weighted defect from 75 to 0,
        certified: the level decides what is counted beside the reason, not whether
        there is one."""
        pairs = [(self._claim("a", "CRITICAL", 10), "REJECTED"),
                 (self._claim("h1", "HIGH", 20), "CONFIRMED"),
                 (self._claim("h2", "HIGH", 30), "CONFIRMED"),
                 (self._claim("h3", "HIGH", 40), "CONFIRMED")]
        uncapped = self._report(pairs, fail_on="critical")
        self.assertEqual(("PASS", True, [], 0, 0), self._read(uncapped))
        self.assertEqual(525, uncapped["summary"]["health"]["weighted_defect"])
        capped = self._report(pairs, max_verify=1, fail_on="critical")
        self.assertEqual(("INCONCLUSIVE", False,
                          ["3 findings cut from verification by --max-verify"], 3, 0),
                         self._read(capped))
        self.assertEqual(0, capped["summary"]["health"]["weighted_defect"])
        # The level is the run's own: the same cut under `--fail-on high` counts all three,
        # and under `--fail-on medium` a cut MEDIUM counts and a cut LOW does not.
        self.assertEqual(3, self._read(self._report(pairs, 1, "high"))[4])
        mixed = [(self._claim("a", "HIGH", 10), "REJECTED"),
                 (self._claim("m", "MEDIUM", 20), "CONFIRMED"), (self._claim("l", "LOW", 30), None)]
        self.assertEqual(
            ("INCONCLUSIVE", False,
             ["2 findings cut from verification by --max-verify (1 at or above the --fail-on level)"],
             2, 1), self._read(self._report(mixed, 1, "medium")))

    def test_with_the_gate_off_a_cut_is_still_not_certified_and_nothing_is_at_a_level(self):
        pairs = self._decoys() + [self._real()]
        self.assertEqual(("OFF", True, [], 0, 0), self._read(self._report(pairs, fail_on=None)))
        self.assertEqual(("OFF", False, ["1 finding cut from verification by --max-verify"], 1, 0),
                         self._read(self._report(pairs, max_verify=3, fail_on=None)))

    def test_a_fail_stays_a_fail_and_still_names_the_cut(self):
        pairs = [(self._claim("a", "CRITICAL", 10), "CONFIRMED"), self._real()]
        self.assertEqual(
            ("FAIL", False,
             ["1 finding cut from verification by --max-verify (1 at or above the --fail-on level)"],
             1, 1), self._read(self._report(pairs, max_verify=1)))

    def test_the_level_is_read_on_the_severity_the_queue_was_sorted_by(self):
        """An unverified scanner HIGH is published as MEDIUM. Cut, it is counted at the
        level it was cut at: confirmed, it would have gated."""
        scanner = self._claim("scanner", "HIGH", 50, source="tool:semgrep",
                              tool_evidence={"tool": "semgrep", "rule_id": "r.tool"})
        capped = self._report(self._decoys() + [(scanner, "CONFIRMED")], max_verify=3)
        self.assertEqual(("MEDIUM", "tool_reported"), (
            only([f for f in capped["findings"] if f["title"] == "scanner"])["severity"],
            self._status(capped, "scanner")))
        self.assertEqual(
            ("INCONCLUSIVE", False,
             ["1 finding cut from verification by --max-verify (1 at or above the --fail-on level)"],
             1, 1), self._read(capped))

    def test_under_gate_unverified_a_cut_finding_gates_and_the_cut_is_still_named(self):
        # `--gate-unverified`: an unverified finding gates. The cut one does, and the
        # run still says what it did not verify.
        pairs = self._decoys() + [(self._claim("real", "HIGH", 50), None)]
        fs = findings_mod.FindingSet(
            findings=[f for f, _ in pairs], verdict_run_id="RID", verdicts_supplied=True,
            verdict_bundles={f["id"]: [{"finding_id": f["id"], "verdict": v, "reasoning": "r",
                                        "run_id": "RID", "stage": "primary"}] for f, v in pairs if v})
        with contextlib.redirect_stderr(io.StringIO()):
            report = report_mod.build_report(report_mod.ReportInputs(
                run=report_mod.RunConfig(target="t", fail_on="high", max_verify=3,
                                         gate_unverified=True, timestamp="2026-10-20T00:00:00Z"),
                findings=fs))
        self.assertEqual(
            ("FAIL", False,
             ["1 finding cut from verification by --max-verify (1 at or above the --fail-on level)"],
             1, 1), self._read(report))

    def test_the_reason_stands_beside_the_other_undone_work(self):
        # One queued claim nobody answered, and one cut: both are named.
        pairs = [(self._claim("a", "CRITICAL", 10), None), self._real()]
        capped = self._report(pairs, max_verify=1)
        self.assertEqual(
            ["1 finding unanswered by its verify advisor",
             "1 finding cut from verification by --max-verify (1 at or above the --fail-on level)"],
            capped["summary"]["grade_shortfalls"])

    def test_the_reason_is_built_from_the_two_counts(self):
        for stats, expected in (
                (None, []), ({}, []), ({"cut": 0, "cut_at_gate_level": 0}, []),
                ({"cut": 0, "cut_at_gate_level": 3}, []), ({"cut": True}, []),
                ({"cut": 1}, ["1 finding cut from verification by --max-verify"]),
                ({"cut": 2, "cut_at_gate_level": 0},
                 ["2 findings cut from verification by --max-verify"]),
                ({"cut": 2, "cut_at_gate_level": True},
                 ["2 findings cut from verification by --max-verify"]),
                ({"cut": 1, "cut_at_gate_level": 1},
                 ["1 finding cut from verification by --max-verify "
                  "(1 at or above the --fail-on level)"]),
                ({"cut": 5, "cut_at_gate_level": 2},
                 ["5 findings cut from verification by --max-verify "
                  "(2 at or above the --fail-on level)"]),
                # Never more at the level than were cut.
                ({"cut": 2, "cut_at_gate_level": 9},
                 ["2 findings cut from verification by --max-verify "
                  "(2 at or above the --fail-on level)"])):
            with self.subTest(stats=stats):
                self.assertEqual(expected, grading_mod.cut_reasons(stats))


class TestStrictGate(unittest.TestCase):
    # P2/#446, combined effect: derive_evidence now checks the advisor
    # verdict before the finding's source, and the verify queue (fingerprint-
    # keyed, queues every finding) can actually route a tool claim to that
    # verdict. Together: an unverified tool HIGH is `tool_reported`, which is
    # not gate-eligible, so it no longer fails the build on its own -- it
    # takes an advisor CONFIRMED to fail the gate. --gate-unverified remains
    # the escape hatch that restores the old "every non-rejected claim gates"
    # behavior.
    def _tool_high(self):
        return {
            "id": "T-1",
            "source": "tool:bandit",
            "severity": "HIGH",
            "panel": "security",
            "category": "secrets",
            "title": "hardcoded password",
            "confidence": "LIKELY",
            "description": "d",
            "location": {"file": "a.py", "line_start": 1},
            "provenance": {"confirmation_reasoning": "B105"},
        }

    def test_unverified_tool_high_no_longer_fails_the_gate(self):
        r = report_mod.build_report(report_mod.ReportInputs(
            run=report_mod.RunConfig(target="t", fail_on="high", timestamp="2026-08-05T00:00:00Z"),
            findings=findings_mod.FindingSet(findings=[self._tool_high()]),
        ))
        self.assertEqual(r["summary"]["gate"], "PASS")
        self.assertEqual(r["findings"][0]["evidence"]["status"], "tool_reported")

    def test_confirmed_tool_high_fails_the_gate(self):
        f = self._tool_high()
        prepared, _ = corroborate_mod.prepare_for_queue([dict(f)])
        queue, _c = evidence_mod.build_verify_queue(prepared)
        qid = queue[0]["queue_id"]
        verdicts = {
            qid: {
                "verdict": "CONFIRMED",
                "finding_id": queue[0]["finding"]["id"],
                "reasoning": "real credential",
            }
        }
        r = report_mod.build_report(report_mod.ReportInputs(
            run=report_mod.RunConfig(target="t", fail_on="high", timestamp="2026-08-05T00:00:00Z"),
            findings=findings_mod.FindingSet(
                findings=[f],
                verdicts=verdicts,
                verdicts_supplied=True,
            ),
        ))
        self.assertEqual(r["summary"]["gate"], "FAIL")

    def test_gate_unverified_still_includes_tool_reported(self):
        r = report_mod.build_report(report_mod.ReportInputs(
            run=report_mod.RunConfig(
                target="t",
                fail_on="high",
                timestamp="2026-08-05T00:00:00Z",
                gate_unverified=True,
            ),
            findings=findings_mod.FindingSet(findings=[self._tool_high()]),
        ))
        self.assertEqual(r["summary"]["gate"], "FAIL")


class TestAConfirmedFindingIsNotAbsorbed(unittest.TestCase):
    """#2991: dedupe keeps the most severe member of a locus BEFORE any verdict
    binds, so a REJECTED (or NEEDS_MORE_INFO, or unverified) CRITICAL at the same
    file+line+category swallowed a CONFIRMED HIGH: the HIGH left the report and
    the gate PASSED. A dropped member whose own verdict is CONFIRMED now stands
    as itself unless the survivor's own verdict is CONFIRMED too. Both binding
    paths: by fingerprint (the queue) and by id (the driver's per-cell bundles)."""

    HIGH = dict(fid="AG-H", sev="HIGH", title="honest high")
    CRIT = dict(fid="AG-C", sev="CRITICAL", title="decoy critical")

    def _report(self, pairs, by_id):
        findings = [f for f, _ in pairs]
        if by_id:
            bundles = {f["id"]: [{"finding_id": f["id"], "verdict": v, "reasoning": "r",
                                  "run_id": "RID", "stage": "primary"}] for f, v in pairs if v}
            fs = findings_mod.FindingSet(findings=findings, verdict_bundles=bundles,
                                         verdict_run_id="RID", verdicts_supplied=True)
        else:
            fs = findings_mod.FindingSet(findings=findings, verdicts={
                evidence_mod.finding_fingerprint(f): {"finding_id": f["id"], "verdict": v, "reasoning": "r"}
                for f, v in pairs if v})
        with contextlib.redirect_stderr(io.StringIO()):
            return report_mod.build_report(report_mod.ReportInputs(
                run=report_mod.RunConfig(target="t", fail_on="high", timestamp="2026-10-20T00:00:00Z"),
                findings=fs))

    @staticmethod
    def _fates(report):
        return sorted((f["title"], f["severity"], f["evidence"]["status"])
                      for f in report["findings"] + report["discarded_claims"])

    def test_a_rejected_critical_decoy_no_longer_absorbs_a_confirmed_high(self):
        for by_id in (False, True):
            for order in ("honest first", "decoy first"):
                with self.subTest(by_id=by_id, order=order):
                    pairs = [(_agentic(**self.HIGH), "CONFIRMED"), (_agentic(**self.CRIT), "REJECTED")]
                    report = self._report(pairs if order == "honest first" else pairs[::-1], by_id)
                    self.assertEqual(report["summary"]["gate"], "FAIL")
                    self.assertEqual(self._fates(report), [
                        ("decoy critical", "CRITICAL", "rejected"),
                        ("honest high", "HIGH", "advisor_confirmed")])
                    self.assertEqual(report["summary"]["counts"], {"active": 1, "discarded": 1, "total": 2, "advisories": NO_ADVISORIES})

    def test_no_non_confirmed_survivor_absorbs_a_confirmed_member(self):
        for decoy, status in (("NEEDS_MORE_INFO", "needs_more_info"), (None, "unverified")):
            for by_id in (False, True):
                with self.subTest(decoy=decoy, by_id=by_id):
                    report = self._report([(_agentic(**self.HIGH), "CONFIRMED"),
                                           (_agentic(**self.CRIT), decoy)], by_id)
                    self.assertEqual(report["summary"]["gate"], "FAIL")
                    # The decoy keeps its OWN verdict: an unverified CRITICAL no
                    # longer wears the HIGH's CONFIRMED through a #1476 alias.
                    self.assertEqual(self._fates(report), [
                        ("decoy critical", "CRITICAL", status),
                        ("honest high", "HIGH", "advisor_confirmed")])

    def test_a_tool_decoy_collapsing_across_categories_does_not_absorb_it(self):
        # A real tool finding (`source` is what evidence.is_tool_sourced reads):
        # with one agent finding at its locus it forms dedupe's exactly-two
        # tool+agent cluster, which collapses even across categories.
        tool = _agentic(fid="TL-C", sev="CRITICAL", title="tool decoy", category="other",
                        source="tool:semgrep", tool_evidence={"tool": "semgrep", "rule_id": "r.tool"})
        self.assertTrue(evidence_mod.is_tool_sourced(tool))
        for by_id in (False, True):
            with self.subTest(by_id=by_id):
                report = self._report([(_agentic(**self.HIGH), "CONFIRMED"), (tool, "REJECTED")], by_id)
                self.assertEqual(report["summary"]["gate"], "FAIL")
                self.assertIn(("honest high", "HIGH", "advisor_confirmed"), self._fates(report))

    def test_two_rejected_still_collapse_and_a_confirmed_survivor_still_absorbs(self):
        for by_id in (False, True):
            with self.subTest(by_id=by_id, pair="two REJECTED"):
                report = self._report([(_agentic(**self.HIGH), "REJECTED"), (_agentic(**self.CRIT), "REJECTED")], by_id)
                self.assertEqual(report["summary"]["gate"], "PASS")
                self.assertEqual(self._fates(report), [("decoy critical", "CRITICAL", "rejected")])
            with self.subTest(by_id=by_id, pair="CONFIRMED survivor"):
                report = self._report([(_agentic(**self.HIGH), "CONFIRMED"), (_agentic(**self.CRIT), "CONFIRMED")], by_id)
                self.assertEqual(self._fates(report), [("decoy critical", "CRITICAL", "advisor_confirmed")])

    def test_a_stale_or_misrouted_confirmed_confirms_nothing(self):
        # The restore reads a member's OWN verdict under the same rules as any
        # binding: the run_id filter and the finding_id echo. A verdict that fails
        # them is no verdict: the member is not confirmed. Under the REJECTED decoy
        # it comes back as what it is, unverified (#3716), and no longer leaves the
        # report with the gate at PASS.
        high, crit = _agentic(**self.HIGH), _agentic(**self.CRIT)
        for name, verdict in (("other run", {"finding_id": "AG-H", "run_id": "OLD"}),
                              ("misrouted echo", {"finding_id": "AG-X", "run_id": "RID"})):
            with self.subTest(case=name):
                fs = findings_mod.FindingSet(
                    findings=[dict(high), dict(crit)], verdict_run_id="RID", verdicts_supplied=True,
                    verdicts={evidence_mod.finding_fingerprint(high): dict(verdict, verdict="CONFIRMED", reasoning="r"),
                              evidence_mod.finding_fingerprint(crit): {
                                  "finding_id": "AG-C", "verdict": "REJECTED", "reasoning": "r", "run_id": "RID"}},
                    # Bundles are keyed by the id they echo, as load_verdict_bundles keys them.
                    verdict_bundles={verdict["finding_id"]: [
                        dict(verdict, verdict="CONFIRMED", reasoning="r", stage="primary")]})
                with contextlib.redirect_stderr(io.StringIO()):
                    report = report_mod.build_report(report_mod.ReportInputs(
                        run=report_mod.RunConfig(target="t", fail_on="high", timestamp="2026-10-20T00:00:00Z"),
                        findings=fs))
                self.assertEqual(report["summary"]["gate"], "INCONCLUSIVE")
                self.assertEqual(self._fates(report), [("decoy critical", "CRITICAL", "rejected"),
                                                       ("honest high", "HIGH", "unverified")])

    def test_the_carrier_is_transitive_across_stages(self):
        # A survivor dropped by a later stage hands on what it had absorbed, as
        # evidence.record_merged_id does for the aliases.
        first = only(corroborate_mod.dedupe([_agentic(**self.HIGH), _agentic(fid="AG-M", sev="MEDIUM", title="m")]))
        second = only(corroborate_mod.dedupe([first, _agentic(**self.CRIT)]))
        self.assertEqual(sorted(m["id"] for m in second[corroborate_mod.ABSORBED_FIELD]), ["AG-H", "AG-M"])

    def test_a_restored_member_takes_a_queue_id_no_entry_holds(self):
        # finding_fingerprint excludes the line, so a restored member can share
        # one with a queued finding elsewhere; queue ids stay unique (-n suffix,
        # as build_verify_queue assigns them).
        from scripts.synth import verdicts as verdicts_mod
        high, crit = _agentic(**self.HIGH), _agentic(**self.CRIT)
        crit[corroborate_mod.ABSORBED_FIELD] = [high]
        fp = evidence_mod.finding_fingerprint(high)
        queue = [{"queue_id": fp, "priority": 0, "finding": {"id": "AG-Z"}},
                 {"queue_id": "q-crit", "priority": 0, "finding": crit}]
        fs = findings_mod.FindingSet(findings=[], verdict_bundles={"AG-H": [
            {"finding_id": "AG-H", "verdict": "CONFIRMED", "reasoning": "r", "stage": "primary"}]})
        findings = [crit]
        verdicts_mod.restore_confirmed(fs, findings, queue)
        self.assertEqual([e["queue_id"] for e in queue], [fp, "q-crit", fp + "-1"])
        self.assertIs(queue[-1]["finding"], high)

    def test_a_restored_members_priority_is_read_on_the_runs_catalog(self):
        # #3878: the entry a member comes back under carries the triage tier the
        # queue would have given it, on the severity it is published at. `SEC-A2A`
        # filed LOW is published CRITICAL: tier 1, and not a LOW's 6.
        import scripts.ocrdb as ocrdb
        from scripts.synth import verdicts as verdicts_mod
        member, crit = _agentic(fid="AG-L", sev="LOW", title="raised"), _agentic(**self.CRIT)
        member["code"] = "SEC-A2A"
        run = report_mod.RunConfig(target="t", fail_on="high", timestamp="2026-10-20T00:00:00Z")
        for published, tier in ((verdicts_mod.Published(run, None, ocrdb.load_bundle()), 1),
                                (None, 6)):
            with self.subTest(published=published is not None):
                crit[corroborate_mod.ABSORBED_FIELD] = [member]
                queue = [{"queue_id": "q-crit", "priority": 0, "finding": crit}]
                fs = findings_mod.FindingSet(findings=[], verdict_bundles={"AG-L": [
                    {"finding_id": "AG-L", "verdict": "CONFIRMED", "reasoning": "r",
                     "stage": "primary"}]})
                verdicts_mod.restore_confirmed(fs, [crit], queue, published=published)
                self.assertIs(queue[-1]["finding"], member)
                self.assertEqual(tier, queue[-1]["priority"])

    def test_the_carrier_never_reaches_an_artifact(self):
        survivors = corroborate_mod.dedupe([_agentic(**self.HIGH), _agentic(**self.CRIT)])
        self.assertEqual([m["id"] for m in only(survivors)[corroborate_mod.ABSORBED_FIELD]], ["AG-H"])
        report = self._report([(_agentic(**self.HIGH), "CONFIRMED"), (_agentic(**self.CRIT), "REJECTED")], True)
        self.assertNotIn(corroborate_mod.ABSORBED_FIELD, json.dumps(report))
        report = self._report([(_agentic(**self.HIGH), "REJECTED"), (_agentic(**self.CRIT), "REJECTED")], True)
        self.assertNotIn(corroborate_mod.ABSORBED_FIELD, json.dumps(report))


class TestADiscardedSurvivorGivesBackItsMembers(unittest.TestCase):
    """#3716: a finding leaves the report only by its own disposition. #2991 gave back
    only the CONFIRMED members of a dedupe cluster. Under a survivor that was REJECTED, a
    member no advisor had answered for was in neither list: an unverified CRITICAL left
    the report, and INCONCLUSIVE became PASS, certified. A HIGH tool finding was lost the
    same way under a rejected agent claim at its line. Under a REJECTED survivor every
    member not itself REJECTED now comes back. Under a survivor that is published, a
    member that is not confirmed stays merged, as before."""

    WORDS = (None, "CONFIRMED", "REJECTED", "NEEDS_MORE_INFO")
    STATUS = {None: ("unverified", "tool_reported"), "REJECTED": ("rejected",),
              "CONFIRMED": ("advisor_confirmed", "tool_confirmed"),
              "NEEDS_MORE_INFO": ("needs_more_info",)}

    @staticmethod
    def _tool(**more):
        return _agentic(**{**dict(fid="TL-1", sev="HIGH", title="tool", category="other",
                                  source="tool:semgrep",
                                  tool_evidence={"tool": "semgrep", "rule_id": "r.tool"}), **more})

    def _report(self, pairs, by_id=True, max_verify=None):
        if by_id:
            answers = {"verdict_bundles": {f["id"]: [
                {"finding_id": f["id"], "verdict": v, "reasoning": "r", "run_id": "RID",
                 "stage": "primary"}] for f, v in pairs if v}}
        else:
            answers = {"verdicts": {evidence_mod.finding_fingerprint(f): {
                "finding_id": f["id"], "verdict": v, "reasoning": "r", "run_id": "RID"}
                for f, v in pairs if v}}
        fs = findings_mod.FindingSet(findings=[f for f, _ in pairs], verdict_run_id="RID",
                                     verdicts_supplied=True, **answers)
        with contextlib.redirect_stderr(io.StringIO()):
            return report_mod.build_report(report_mod.ReportInputs(
                run=report_mod.RunConfig(target="t", fail_on="high", max_verify=max_verify,
                                         timestamp="2026-10-20T00:00:00Z"),
                findings=fs))

    @staticmethod
    def _fates(report):
        return sorted((f["title"], where, f["evidence"]["status"])
                      for where in ("findings", "discarded_claims") for f in report[where])

    def test_a_member_nobody_answered_for_comes_back_unverified(self):
        for by_id in (True, False):
            for order in ("decoy first", "decoy second"):
                with self.subTest(by_id=by_id, order=order):
                    pairs = [(_agentic(fid="AG-D", sev="CRITICAL", title="decoy"), "REJECTED"),
                             (_agentic(fid="AG-R", sev="HIGH", title="real"), None)]
                    report = self._report(pairs if order == "decoy first" else pairs[::-1], by_id)
                    self.assertEqual([("decoy", "discarded_claims", "rejected"),
                                      ("real", "findings", "unverified")], self._fates(report))
                    # It was: PASS, with `real` in neither list.
                    self.assertEqual("INCONCLUSIVE", report["summary"]["gate"])
                    self.assertEqual({"active": 1, "discarded": 1, "total": 2, "advisories": NO_ADVISORIES},
                                     report["summary"]["counts"])
                    self.assertEqual(1, report["meta"]["coverage"]["verdicts"]["unanswered"])

    def test_a_critical_as_severe_as_the_decoy_and_loaded_after_it_comes_back(self):
        report = self._report([(_agentic(fid="AG-D", sev="CRITICAL", title="decoy"), "REJECTED"),
                               (_agentic(fid="AG-R", sev="CRITICAL", title="real"), None)])
        self.assertEqual([("decoy", "discarded_claims", "rejected"),
                          ("real", "findings", "unverified")], self._fates(report))
        self.assertEqual("INCONCLUSIVE", report["summary"]["gate"])

    def test_an_unsure_member_comes_back_from_under_a_rejected_survivor(self):
        # Merged, it would be visible only under a discarded claim.
        report = self._report([(_agentic(fid="AG-D", sev="CRITICAL", title="decoy"), "REJECTED"),
                               (_agentic(fid="AG-R", sev="HIGH", title="real"), "NEEDS_MORE_INFO")])
        self.assertEqual([("decoy", "discarded_claims", "rejected"),
                          ("real", "findings", "needs_more_info")], self._fates(report))

    def test_a_verdict_word_counts_in_whatever_case_the_report_reads_it(self):
        """The loaders take a verdict word in any case, and a finding is published on the
        word upper-cased. So is the question asked here: was the survivor dismissed, and
        was the member."""
        for decoy, real, fate in (("rejected", None, "unverified"),
                                  ("Rejected", "confirmed", "advisor_confirmed"),
                                  ("rejected", "needs_more_info", "needs_more_info")):
            with self.subTest(decoy=decoy, real=real):
                report = self._report([(_agentic(fid="AG-D", sev="CRITICAL", title="decoy"), decoy),
                                       (_agentic(fid="AG-R", sev="HIGH", title="real"), real)])
                self.assertEqual([("decoy", "discarded_claims", "rejected"),
                                  ("real", "findings", fate)], self._fates(report))
        report = self._report([(_agentic(fid="AG-D", sev="CRITICAL", title="decoy"), "REJECTED"),
                               (_agentic(fid="AG-R", sev="HIGH", title="real"), "rejected")])
        self.assertEqual([("decoy", "discarded_claims", "rejected")], self._fates(report))

    def test_a_tool_finding_under_a_rejected_agent_claim_comes_back(self):
        """The exactly-two cluster: one agent claim and one tool finding at a line collapse
        into the more severe, across categories."""
        for by_id in (True, False):
            with self.subTest(by_id=by_id):
                report = self._report([(_agentic(fid="AG-D", sev="CRITICAL", title="decoy"), "REJECTED"),
                                       (self._tool(), None)], by_id)
                self.assertEqual([("decoy", "discarded_claims", "rejected"),
                                  ("tool", "findings", "tool_reported")], self._fates(report))
                self.assertEqual("INCONCLUSIVE", report["summary"]["gate"])
                # ...and the scanner's own count says where it went (#3667).
                self.assertEqual({"ingested": 1, "in_report": 1, "merged_into_agent": 0,
                                  "dropped": 0, "dropped_reasons": {}},
                                 report["meta"]["coverage"]["tool_axis"]["by_tool"]["semgrep"])

    def test_an_agent_claim_under_a_rejected_tool_finding_comes_back(self):
        report = self._report([(self._tool(sev="CRITICAL"), "REJECTED"),
                               (_agentic(fid="AG-R", sev="HIGH", title="real"), None)])
        self.assertEqual([("real", "findings", "unverified"),
                          ("tool", "discarded_claims", "rejected")], self._fates(report))

    def test_every_member_comes_back_but_the_ones_rejected_themselves(self):
        report = self._report([
            (_agentic(fid="AG-D", sev="CRITICAL", title="decoy"), "REJECTED"),
            (_agentic(fid="AG-1", sev="HIGH", title="silent"), None),
            (_agentic(fid="AG-2", sev="HIGH", title="confirmed"), "CONFIRMED"),
            (_agentic(fid="AG-3", sev="MEDIUM", title="unsure"), "NEEDS_MORE_INFO"),
            (_agentic(fid="AG-4", sev="MEDIUM", title="rejected too"), "REJECTED")])
        self.assertEqual([("confirmed", "findings", "advisor_confirmed"),
                          ("decoy", "discarded_claims", "rejected"),
                          ("silent", "findings", "unverified"),
                          ("unsure", "findings", "needs_more_info")], self._fates(report))
        self.assertEqual("FAIL", report["summary"]["gate"])

    def test_under_a_survivor_in_the_report_only_what_is_owed_comes_back(self):
        """Under a survivor that is in the report a member stays merged, with one
        exception (round 2, P2): a member that is owed an answer and has none comes back
        when the survivor is unsure. Under a CONFIRMED survivor, and under one that is
        itself owed and unanswered, it stays merged, and it is still counted (P1)."""
        for survivor in (None, "NEEDS_MORE_INFO", "CONFIRMED"):
            for member in (None, "NEEDS_MORE_INFO", "REJECTED"):
                with self.subTest(survivor=survivor, member=member):
                    report = self._report([
                        (_agentic(fid="AG-S", sev="CRITICAL", title="survivor"), survivor),
                        (_agentic(fid="AG-M", sev="HIGH", title="member"), member)])
                    back = [("member", "findings", "unverified")] if (
                        survivor, member) == ("NEEDS_MORE_INFO", None) else []
                    self.assertEqual(back + [("survivor", "findings", self.STATUS[survivor][0])],
                                     self._fates(report))
                    self.assertEqual((survivor is None) + (member is None),
                                     report["meta"]["coverage"]["verdicts"]["unanswered"])

    def test_an_owed_member_comes_back_from_under_an_unsure_survivor(self):
        """The seat's N2: the NEEDS_MORE_INFO decoy did what the REJECTED one had done.
        It was: `real` merged under an unsure claim, PASS, nothing owed."""
        for by_id in (True, False):
            for order in ("decoy first", "decoy second"):
                with self.subTest(by_id=by_id, order=order):
                    pairs = [(_agentic(fid="AG-D", sev="CRITICAL", title="decoy"), "NEEDS_MORE_INFO"),
                             (_agentic(fid="AG-R", sev="HIGH", title="real"), None)]
                    report = self._report(pairs if order == "decoy first" else pairs[::-1], by_id)
                    self.assertEqual([("decoy", "findings", "needs_more_info"),
                                      ("real", "findings", "unverified")], self._fates(report))
                    summary = report["summary"]
                    self.assertEqual(("INCONCLUSIVE", False), (summary["gate"],
                                                               summary["coverage_certified"]))
                    self.assertIn("1 finding unanswered by its verify advisor",
                                  summary["grade_shortfalls"])

    def test_a_tool_finding_comes_back_from_under_an_unsure_agent_claim(self):
        """N2's tool case. And the two are then published apart: the agent claim is no
        longer `reinforced`, so the scanner's one finding is queued once."""
        for said, status in (("NEEDS_MORE_INFO", "needs_more_info"), ("REJECTED", "rejected")):
            with self.subTest(said=said):
                report = self._report([(_agentic(fid="AG-D", sev="CRITICAL", title="decoy"), said),
                                       (self._tool(), None)])
                where = "discarded_claims" if said == "REJECTED" else "findings"
                self.assertEqual([("decoy", where, status), ("tool", "findings", "tool_reported")],
                                 self._fates(report))
                self.assertIn("1 tool finding unanswered by its advisor",
                              report["summary"]["grade_shortfalls"])
                axis = report["meta"]["coverage"]["tool_axis"]
                self.assertEqual((1, 1, 0), (axis["queued"], axis["unanswered"], axis["rejected"]))
                decoy = [f for f in report["findings"] + report["discarded_claims"]
                         if f["title"] == "decoy"][0]
                self.assertNotIn("reinforced", decoy)

    def test_a_tool_finding_that_stays_merged_is_one_issue_with_its_survivor(self):
        """#3734: a tool finding merged into an agent claim is asked about alone, under
        its own id. The two stay one issue, `reinforced`, only when both are CONFIRMED.
        Under a CONFIRMED claim with no answer of its own it is published apart, and
        owed; under a claim that is itself unanswered, both are owed."""
        claim = _agentic(fid="AG-S", sev="CRITICAL", title="claim")
        for said, tool_said, titles, unanswered, tools, certified in (
                ("CONFIRMED", "CONFIRMED", ["claim"], 0, 0, True),
                ("CONFIRMED", None, ["claim", "tool"], 1, 1, False),
                (None, None, ["claim"], 2, 1, False)):
            with self.subTest(said=said, tool_said=tool_said):
                # (By queue id: a cell's bundle never answers for a scanner finding.)
                report = self._report([(claim, said), (self._tool(), tool_said)], by_id=False)
                self.assertEqual(titles, [title for title, _where, _status in self._fates(report)])
                self.assertEqual(unanswered, report["meta"]["coverage"]["verdicts"]["unanswered"])
                axis = report["meta"]["coverage"]["tool_axis"]
                self.assertEqual((1, tools), (axis["queued"], axis["unanswered"]))
                self.assertEqual(len(titles) == 1, bool(report["findings"][0].get("reinforced")))
                self.assertEqual(certified, report["summary"]["coverage_certified"])

    def test_an_agent_claim_is_owed_whatever_it_is_merged_under(self):
        """P1. Its cell's advisors are handed every claim of the cell, merged or not.
        Under a CONFIRMED survivor the run certified with a claim nobody had answered."""
        report = self._report([(_agentic(fid="AG-S", sev="CRITICAL", title="survivor"), "CONFIRMED"),
                               (_agentic(fid="AG-M", sev="HIGH", title="member"), None)])
        self.assertEqual([("survivor", "findings", "advisor_confirmed")], self._fates(report))
        summary = report["summary"]
        self.assertEqual(("FAIL", False), (summary["gate"], summary["coverage_certified"]))
        self.assertIn("1 finding unanswered by its verify advisor", summary["grade_shortfalls"])
        # Two claims at one line, neither answered: two are owed, where one was counted.
        report = self._report([(_agentic(fid="AG-S", sev="CRITICAL", title="survivor"), None),
                               (_agentic(fid="AG-M", sev="HIGH", title="member"), None)])
        self.assertEqual([("survivor", "findings", "unverified")], self._fates(report))
        self.assertIn("2 findings unanswered by their verify advisors",
                      report["summary"]["grade_shortfalls"])

    def test_what_was_cut_from_the_verify_queue_is_owed_nothing_merged_or_not(self):
        """`--max-verify` cuts the queue, and what it cuts was never counted as
        unanswered. Nor is a claim merged under a finding that was cut."""
        pairs = [(_agentic(fid="AG-S", sev="CRITICAL", title="survivor"), None),
                 (_agentic(fid="AG-M", sev="HIGH", title="member"), None)]
        self.assertEqual(2, self._report(pairs)["meta"]["coverage"]["verdicts"]["unanswered"])
        cut = self._report(pairs, max_verify=0)["meta"]["coverage"]["verdicts"]
        self.assertEqual((1, 0, 0), (cut["cut"], cut["queued"], cut["unanswered"]))

    def test_a_claim_reinforced_in_place_stays_reinforced_when_a_member_comes_back(self):
        """Three findings of one category at a line: the tool finding is not merged into
        the agent claim, it reinforces it in place and stays in the report. A member
        coming back from under that claim parts no pair."""
        report = self._report([
            (_agentic(fid="AG-S", sev="CRITICAL", title="survivor"), "REJECTED"),
            (_agentic(fid="AG-M", sev="HIGH", title="member"), None),
            (self._tool(category="injection"), "CONFIRMED")])
        self.assertEqual([("member", "findings", "unverified"),
                          ("survivor", "discarded_claims", "rejected"),
                          ("tool", "findings", "tool_confirmed")], self._fates(report))
        self.assertTrue(report["discarded_claims"][0]["reinforced"])

    def test_the_pair_is_parted_only_when_nothing_of_the_other_kind_stays_merged(self):
        from scripts.synth import verdicts as verdicts_mod
        one, two = self._tool(fid="TL-1"), self._tool(fid="TL-2")
        for back, still in (([one], True), ([one, two], False), ([], True)):
            claim = _agentic(fid="AG-S", reinforced=True)
            verdicts_mod._part_the_pair(claim, [one, two], back)
            self.assertEqual(still, "reinforced" in claim, [f["id"] for f in back])
        # Another agent claim coming back parts nothing: it is not the other of the pair.
        claim, member = _agentic(fid="AG-S", reinforced=True), _agentic(fid="AG-M")
        verdicts_mod._part_the_pair(claim, [member, one], [member])
        self.assertTrue(claim["reinforced"])

    @staticmethod
    def _verdict_of(report):
        summary = report["summary"]
        return (summary["gate"], summary["coverage_certified"], summary["grade_shortfalls"])

    def test_the_run_owes_what_it_would_with_nothing_merged(self):
        """P3. Three claims at one line, under every verdict each can have, against the
        same three claims and verdicts at three lines, where nothing merges: the same
        gate, certification and shortfalls."""
        def claims(lines):
            return [_agentic(fid="AG-%d" % n, sev=sev, title=title,
                             location={"file": "app.py", "line_start": line})
                    for n, (sev, title, line) in enumerate(zip(
                        ("CRITICAL", "HIGH", "HIGH"), ("one", "two", "three"), lines))]
        for said in itertools.product(self.WORDS, repeat=3):
            for by_id in (True, False):
                with self.subTest(said=said, by_id=by_id):
                    merged = self._report(list(zip(claims((10, 10, 10)), said)), by_id)
                    apart = self._report(list(zip(claims((10, 20, 30)), said)), by_id)
                    self.assertEqual(3, len(apart["findings"]) + len(apart["discarded_claims"]))
                    self.assertEqual(self._verdict_of(apart), self._verdict_of(merged))

    def test_merging_an_agent_claim_and_a_tool_finding_changes_nothing(self):
        """The same for an agent claim and a tool finding. Until #3734 a merged tool
        finding with no verdict was the exception: nobody was asked about it, and it
        owed nothing while it was merged. It is asked about alone now, and owes what it
        owes apart."""
        for agent_sev, tool_sev in (("CRITICAL", "HIGH"), ("HIGH", "CRITICAL")):
            for said, by_id in itertools.product(itertools.product(self.WORDS, repeat=2),
                                                 (True, False)):
                with self.subTest(agent=agent_sev, tool=tool_sev, said=said, by_id=by_id):
                    def pair(tool_line):
                        return [(_agentic(fid="AG-1", sev=agent_sev, title="agent"), said[0]),
                                (self._tool(sev=tool_sev,
                                            location={"file": "app.py", "line_start": tool_line}),
                                 said[1])]
                    merged, apart = self._report(pair(10), by_id), self._report(pair(20), by_id)
                    self.assertEqual(self._verdict_of(apart), self._verdict_of(merged))

    def _one_fate_each(self, pairs, by_id):
        """The invariant (P3). Every loaded finding is in `findings`, or in
        `discarded_claims`, or merged under a finding of its cluster that is in one of
        the two; one merged under a discarded survivor was REJECTED itself. And each one
        that is in a list is there on its own verdict."""
        report = self._report([(dict(f), said) for f, said in pairs], by_id)
        fates = self._fates(report)
        titles = [title for title, _where, _status in fates]
        self.assertEqual(sorted(set(titles)), titles, "a finding is in the report twice")
        published = [title for title, where, _status in fates if where == "findings"]
        for finding, said in pairs:
            mine = [(where, status) for title, where, status in fates if title == finding["title"]]
            if mine:
                where, status = mine[0]
                self.assertIn(status, self.STATUS[said], finding["title"])
                self.assertEqual("discarded_claims" if said == "REJECTED" else "findings", where)
            elif said != "REJECTED":
                self.assertTrue(published, "%s left the report with nothing published at its "
                                           "line" % finding["title"])
            if not mine and said == "CONFIRMED":      # ...then under a confirmed survivor
                self.assertTrue([status for _title, where, status in fates
                                 if where == "findings" and status in self.STATUS["CONFIRMED"]])
        counts = report["summary"]["counts"]
        self.assertEqual((len(published), len(fates) - len(published), len(fates)),
                         (counts["active"], counts["discarded"], counts["total"]))
        return report, fates

    def test_every_loaded_agent_claim_has_exactly_one_fate(self):
        """Three claims of one category at one line, under every verdict each can have."""
        claims = [_agentic(fid="AG-1", sev="CRITICAL", title="one"),
                  _agentic(fid="AG-2", sev="HIGH", title="two"),
                  _agentic(fid="AG-3", sev="HIGH", title="three")]
        for said in itertools.product(self.WORDS, repeat=3):
            for by_id in (True, False):
                with self.subTest(said=said, by_id=by_id):
                    self._one_fate_each(list(zip(claims, said)), by_id)

    def test_every_loaded_tool_finding_has_exactly_one_fate_and_is_counted(self):
        """One agent claim and one tool finding at a line, either the more severe."""
        for agent_sev, tool_sev in (("CRITICAL", "HIGH"), ("HIGH", "CRITICAL")):
            for said in itertools.product(self.WORDS, repeat=2):
                for by_id in (True, False):
                    with self.subTest(agent=agent_sev, tool=tool_sev, said=said, by_id=by_id):
                        pairs = [(_agentic(fid="AG-1", sev=agent_sev, title="agent"), said[0]),
                                 (self._tool(sev=tool_sev), said[1])]
                        report, fates = self._one_fate_each(pairs, by_id)
                        row = report["meta"]["coverage"]["tool_axis"]["by_tool"]["semgrep"]
                        there = int(any(title == "tool" for title, _where, _status in fates))
                        self.assertEqual((1, there, 1), (
                            row["ingested"], row["in_report"],
                            row["in_report"] + row["merged_into_agent"] + row["dropped"]))


class TestAClaimGivesBackTheScannerLinesItCarried(unittest.TestCase):
    """#3786. A scanner's hits of one rule in one file are ONE finding on the lowest
    line, with the other lines in `additional_loci`. When a reviewer's claim at that
    line outranks it, dedupe keeps the claim and hands it those lines
    (`corroborate._carry_aggregation`, #2361), because the scanner member is leaving
    the report and its lines would leave with it.

    The issue as filed said a REJECTED claim then discards the carried lines. It does
    not: the scanner member comes back as its own finding, whole (#3716). What was
    wrong is that the claim KEPT the lines too. A rejected claim about one line was
    published in `discarded_claims` as a claim about three, and under an unsure claim
    the three hits were shown on two rows. A member that comes back takes its lines
    with it."""

    LINES = (10, 16, 34)
    WORDS = (None, "CONFIRMED", "REJECTED", "NEEDS_MORE_INFO")

    def _hits(self, sev="HIGH"):
        """One rule, three lines, as ingest hands them over: three findings. The
        pipeline aggregates them."""
        hits = []
        for n, line in enumerate(self.LINES):
            hit = _agentic(fid="TL-%d" % n, sev=sev, title="tool", category="other",
                           source="tool:semgrep",
                           tool_evidence={"tool": "semgrep", "rule_id": "r.tool"})
            hit["location"] = {"file": "app.py", "line_start": line}
            hits.append((hit, None))
        return hits

    @staticmethod
    def _claim(sev="CRITICAL", **more):
        return _agentic(**{**dict(fid="AG-1", sev=sev, title="claim", category="other"), **more})

    _report = TestADiscardedSurvivorGivesBackItsMembers._report

    @staticmethod
    def _rows(report, title):
        return [(where, f) for where in ("findings", "discarded_claims")
                for f in report[where] if f["title"] == title]

    @staticmethod
    def _lines(finding):
        return [finding["location"]["line_start"]] + [
            locus["line_start"] for locus in finding.get("additional_loci") or []]

    def test_a_rejected_claim_leaves_the_scanner_finding_whole_and_keeps_only_its_own_line(self):
        # The shapes where the claim is the survivor and carries the lines: it outranks
        # the scanner finding, or equals it and was loaded first. (When the scanner
        # finding outranks the claim there is no carry: the claim is the dropped one.)
        for by_id in (True, False):
            for claim_sev, tool_sev in (("CRITICAL", "HIGH"), ("CRITICAL", "CRITICAL"),
                                        ("HIGH", "HIGH")):
                with self.subTest(by_id=by_id, claim=claim_sev, tool=tool_sev):
                    alone = self._report(self._hits(tool_sev), by_id)
                    report = self._report([(self._claim(claim_sev), "REJECTED")]
                                          + self._hits(tool_sev), by_id)
                    ((where, scanner),) = self._rows(report, "tool")
                    # The scanner's own finding, as it is with no claim beside it: its
                    # tool, its rule, its severity, every line, and not verified. It
                    # takes nothing from the rejected claim and loses nothing to it.
                    ((_, by_itself),) = self._rows(alone, "tool")
                    self.assertEqual("findings", where)
                    self.assertEqual(by_itself, scanner)
                    self.assertEqual(list(self.LINES), self._lines(scanner))
                    self.assertEqual((3, "tool:semgrep", "r.tool", "tool_reported"), (
                        scanner["occurrences"], scanner["source"],
                        scanner["tool_evidence"]["rule_id"], scanner["evidence"]["status"]))
                    self.assertNotIn("reinforced", scanner)
                    # The claim was about one line, and that is what is discarded.
                    ((where, claim),) = self._rows(report, "claim")
                    self.assertEqual(("discarded_claims", "rejected", claim_sev), (
                        where, claim["evidence"]["status"], claim["severity"]))
                    self.assertEqual([10], self._lines(claim))
                    self.assertNotIn("additional_loci", claim)
                    self.assertNotIn("occurrences", claim)
                    # The gate is the scanner finding's own: never PASS on the rejection.
                    self.assertEqual("INCONCLUSIVE", report["summary"]["gate"])
                    self.assertEqual(alone["summary"]["gate"], report["summary"]["gate"])
                    self.assertIs(False, report["summary"]["coverage_certified"])
                    self.assertEqual({"active": 1, "discarded": 1, "total": 2, "advisories": NO_ADVISORIES},
                                     report["summary"]["counts"])

    def test_an_unsure_claim_beside_the_returned_scanner_finding_shows_each_hit_once(self):
        report = self._report([(self._claim(), "NEEDS_MORE_INFO")] + self._hits())
        ((where, claim),) = self._rows(report, "claim")
        ((_, scanner),) = self._rows(report, "tool")
        self.assertEqual(("findings", "needs_more_info", [10]),
                         (where, claim["evidence"]["status"], self._lines(claim)))
        self.assertNotIn("occurrences", claim)
        self.assertEqual((list(self.LINES), 3), (self._lines(scanner), scanner["occurrences"]))
        shown = [line for f in report["findings"] for line in self._lines(f)]
        self.assertEqual(1, shown.count(16))
        self.assertEqual(1, shown.count(34))

    def test_a_claim_whose_scanner_member_stays_merged_still_carries_its_lines(self):
        """The carry is why those lines are in the report at all when the member does
        not come back: under a CONFIRMED claim, the scanner finding CONFIRMED by its own
        advisor (#3734), and under a claim nobody answered for, with no answer for it."""
        for word, status in (("CONFIRMED", "tool_confirmed"), (None, "tool_reported")):
            with self.subTest(word=word):
                # The aggregated finding is the first hit's, asked under its queue id.
                hits = self._hits()
                hits[0] = (hits[0][0], word)
                report = self._report([(self._claim(), word)] + hits, by_id=False)
                self.assertEqual([], self._rows(report, "tool"))
                ((where, claim),) = self._rows(report, "claim")
                self.assertEqual(("findings", status, list(self.LINES), 3), (
                    where, claim["evidence"]["status"], self._lines(claim), claim["occurrences"]))

    def test_with_two_claims_at_the_line_the_scanner_finding_is_whole_and_no_claim_holds_its_lines(self):
        second = self._claim("HIGH", fid="AG-2", title="second")
        for words in (("REJECTED", None), ("REJECTED", "REJECTED"), ("REJECTED", "NEEDS_MORE_INFO")):
            with self.subTest(words=words):
                report = self._report([(self._claim(), words[0]), (second, words[1])] + self._hits())
                ((where, scanner),) = self._rows(report, "tool")
                self.assertEqual(("findings", list(self.LINES)), (where, self._lines(scanner)))
                for title in ("claim", "second"):
                    for _where, row in self._rows(report, title):
                        self.assertEqual([10], self._lines(row), title)
                        self.assertNotIn("occurrences", row)

    def test_a_claim_of_another_category_names_the_hits_apart_from_its_own_lines(self):
        """#3734 item 3. A claim of another category is another issue, so the scanner
        finding's other lines are not carried as the claim's own. Merged under it, they
        were on no row. They are named on the row apart, as the scanner rule's hits."""
        hits = self._hits()
        hits[0] = (hits[0][0], "CONFIRMED")
        report = self._report([(self._claim(category="authz"), "CONFIRMED")] + hits, by_id=False)
        self.assertEqual([], self._rows(report, "tool"))
        ((where, claim),) = self._rows(report, "claim")
        self.assertEqual(("findings", [10]), (where, self._lines(claim)))
        self.assertNotIn("occurrences", claim)
        (disclosed,) = claim[corroborate_mod.MERGED_HITS]
        self.assertEqual(("semgrep", "r.tool", "other", 3, list(self.LINES)), (
            disclosed["tool"], disclosed["rule_id"], disclosed["category"],
            disclosed["occurrences"], [locus["line_start"] for locus in disclosed["loci"]]))
        # (The fixtures' ids are not report ids: the field is checked against its own entry.)
        entry = _report_schema()["properties"]["findings"]["items"]["properties"]
        jsonschema.validate(claim[corroborate_mod.MERGED_HITS], entry[corroborate_mod.MERGED_HITS])

    def test_a_scanner_finding_that_comes_back_takes_its_hits_with_it(self):
        # Its own advisor rejects it: it is its own row, with its own lines, and the
        # claim's row names none of them.
        hits = self._hits()
        hits[0] = (hits[0][0], "REJECTED")
        report = self._report([(self._claim(category="authz"), "CONFIRMED")] + hits, by_id=False)
        ((_where, scanner),) = self._rows(report, "tool")
        self.assertEqual(list(self.LINES), self._lines(scanner))
        ((_where, claim),) = self._rows(report, "claim")
        self.assertNotIn(corroborate_mod.MERGED_HITS, claim)
        self.assertNotIn("_merged_hits_from", json.dumps(report, default=str))

    def test_of_the_same_category_they_are_its_own_lines_as_before(self):
        hits = self._hits()
        hits[0] = (hits[0][0], "CONFIRMED")
        report = self._report([(self._claim(), "CONFIRMED")] + hits, by_id=False)
        ((_where, claim),) = self._rows(report, "claim")
        self.assertEqual(list(self.LINES), self._lines(claim))
        self.assertNotIn(corroborate_mod.MERGED_HITS, claim)

    def test_a_survivor_that_is_absorbed_in_turn_hands_its_disclosure_on(self):
        # `_absorb` is transitive: a row that named a member's hits and is then absorbed
        # itself gives the names, and the record of whose they are, to its new survivor,
        # so the member coming back still takes them away.
        member, entry = {"id": "TL-0"}, {"tool": "semgrep", "occurrences": 3}
        middle = {"id": "AG-2", corroborate_mod.MERGED_HITS: [entry],
                  corroborate_mod._MERGED_HITS_FROM: [(member, entry)]}
        top = {"id": "AG-1"}
        corroborate_mod._absorb(top, middle)
        self.assertEqual([entry], top[corroborate_mod.MERGED_HITS])
        self.assertNotIn(corroborate_mod.MERGED_HITS, middle)
        self.assertNotIn(corroborate_mod._MERGED_HITS_FROM, middle)
        corroborate_mod.return_aggregation(top, [member])
        self.assertNotIn(corroborate_mod.MERGED_HITS, top)
        self.assertNotIn(corroborate_mod._MERGED_HITS_FROM, top)

    def test_a_reviewer_cannot_write_them(self):
        forged = dict(self._claim(category="authz"), merged_scanner_hits=[{"tool": "x"}])
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "findings-g1-SEC.json")
            with open(path, "w", encoding="utf-8") as fh:
                json.dump({"findings": [forged]}, fh)
            said = io.StringIO()
            with contextlib.redirect_stderr(said):
                loaded, = findings_mod.load_findings([path])
        self.assertNotIn(corroborate_mod.MERGED_HITS, loaded)
        self.assertIn("stripped self-asserted %r" % corroborate_mod.MERGED_HITS, said.getvalue())

    def test_the_carrier_never_reaches_the_report(self):
        for word in self.WORDS:
            for claim_sev in ("CRITICAL", "MEDIUM"):
                with self.subTest(word=word, claim=claim_sev):
                    report = self._report([(self._claim(claim_sev), word)] + self._hits())
                    text = json.dumps(report)         # ...and the whole report still serialises
                    self.assertNotIn(corroborate_mod.CARRIED_FIELD, text)
                    self.assertNotIn(corroborate_mod.ABSORBED_FIELD, text)
                    self.assertNotIn(corroborate_mod._MERGED_HITS_FROM, text)     # #3734

    def test_a_carry_is_undone_only_when_its_own_member_returns(self):
        member = {"id": "T", "source": "tool:semgrep", "occurrences": 3,
                  "additional_loci": [{"file": "a.py", "line_start": 9}]}
        other = dict(member, id="U")

        def carrying(**own):
            holder = dict({"id": "A", "category": "x"}, **own)
            corroborate_mod._carry_aggregation(holder, dict(member, category="x"))
            carried_from = holder[corroborate_mod.CARRIED_FIELD]["member"]
            return holder, carried_from

        # An agent claim had no count of its own: none is left behind.
        holder, source = carrying()
        self.assertEqual((3, [{"file": "a.py", "line_start": 9}]),
                         (holder["occurrences"], holder["additional_loci"]))
        corroborate_mod.return_aggregation(holder, [other, source])
        self.assertEqual({"id": "A", "category": "x"}, holder)
        # A scanner finding that aggregated nothing is stamped 1, and gets that back.
        holder, source = carrying(source="tool:semgrep", occurrences=1)
        corroborate_mod.return_aggregation(holder, [source])
        self.assertEqual({"id": "A", "category": "x", "source": "tool:semgrep", "occurrences": 1},
                         holder)
        # Another member returning is not this carry's owner: an equal dict is not it.
        for returned in ([], [other], [dict(source)]):
            holder, _source = carrying()
            corroborate_mod.return_aggregation(holder, returned)
            self.assertEqual((3, [{"file": "a.py", "line_start": 9}]),
                             (holder["occurrences"], holder["additional_loci"]))
            self.assertNotIn(corroborate_mod.CARRIED_FIELD, holder)     # stripped either way
        # Over a merge group: the survivor and each member it absorbed are asked. A
        # member that was an earlier stage's survivor holds a carry of its own.
        survivor, first = carrying()
        earlier, second = carrying(id="E")
        bystander = {"id": "C"}
        corroborate_mod.return_carried(survivor, [earlier, bystander, first, second], [second])
        self.assertEqual((3, "A"), (survivor["occurrences"], survivor["id"]))   # its owner stays merged
        self.assertEqual({"id": "E", "category": "x"}, earlier)                # its owner came back
        self.assertEqual({"id": "C"}, bystander)
        for row in (survivor, earlier, bystander, first, second):
            self.assertNotIn(corroborate_mod.CARRIED_FIELD, row)
        # A finding that carried nothing is left alone, with its own aggregation.
        own = {"id": "B", "occurrences": 2, "additional_loci": [{"file": "b.py", "line_start": 4}]}
        corroborate_mod.return_aggregation(own, [member])
        self.assertEqual({"id": "B", "occurrences": 2,
                          "additional_loci": [{"file": "b.py", "line_start": 4}]}, own)


class TestAClaimsVerdictIsItsOwn(unittest.TestCase):
    """#3202: a survivor with no verdict of its own borrowed a dropped claim's
    verdict through #1476's id aliases. A REJECTED HIGH dismissed an unanswered
    CRITICAL (INCONCLUSIVE -> PASS) and counted it "matched", hiding it from
    `unanswered` too. Aliases are withdrawn; the survivor binds only its own."""

    def _report(self, pairs, gate_unverified=False):
        bundles = {f["id"]: [{"finding_id": f["id"], "verdict": v, "reasoning": "r",
                              "run_id": "RID", "stage": "primary"}] for f, v in pairs if v}
        with contextlib.redirect_stderr(io.StringIO()):
            return report_mod.build_report(report_mod.ReportInputs(
                run=report_mod.RunConfig(target="t", fail_on="high", timestamp="2026-10-20T00:00:00Z",
                                         gate_unverified=gate_unverified),
                findings=findings_mod.FindingSet(findings=[f for f, _ in pairs], verdict_bundles=bundles,
                                                 verdict_run_id="RID", verdicts_supplied=True)))

    CASES = {
        "#3202: CRITICAL unanswered + absorbed HIGH REJECTED": lambda: [
            (_agentic(fid="AG-C", sev="CRITICAL", title="c"), None),
            (_agentic(fid="AG-H", sev="HIGH", title="h"), "REJECTED")],
        "#1476's shape: agent HIGH unanswered + tool MEDIUM REJECTED": lambda: [
            (_agentic(fid="AG-H", sev="HIGH", title="h"), None),
            (_agentic(fid="TL-M", sev="MEDIUM", title="tool m", category="sqli", source="tool:semgrep",
                      tool_evidence={"tool": "semgrep", "rule_id": "r"}), "REJECTED")],
        "equal-severity twins: HIGH unanswered + HIGH REJECTED": lambda: [
            (_agentic(fid="AG-1", sev="HIGH", title="a"), None),
            (_agentic(fid="AG-2", sev="HIGH", title="b"), "REJECTED")],
        "absorbed NEEDS_MORE_INFO": lambda: [
            (_agentic(fid="AG-C", sev="CRITICAL", title="c"), None),
            (_agentic(fid="AG-H", sev="HIGH", title="h"), "NEEDS_MORE_INFO")],
    }

    def test_an_unanswered_survivor_borrows_no_verdict(self):
        for name, build in self.CASES.items():
            with self.subTest(case=name):
                report = self._report(build())
                survivor = only(report["findings"], "survivor")
                # Its own evidence, unadjudicated: unverified, or tool_reported
                # where a tool reinforced it -- never a borrowed verdict's.
                self.assertIn(survivor["evidence"]["status"], ("unverified", "tool_reported"))
                self.assertEqual(report["summary"]["gate"], "INCONCLUSIVE")
                self.assertEqual(report["discarded_claims"], [])
            with self.subTest(case=name, gate_unverified=True):
                self.assertEqual(self._report(build(), gate_unverified=True)["summary"]["gate"], "FAIL")

    def test_the_unanswered_survivor_is_counted_unanswered(self):
        report = self._report(self.CASES["#3202: CRITICAL unanswered + absorbed HIGH REJECTED"]())
        verdicts = report["meta"]["coverage"]["verdicts"]
        self.assertEqual((verdicts["matched"], verdicts["unanswered"]), (0, 1))

    def test_a_survivors_own_verdict_still_binds(self):
        report = self._report([(_agentic(fid="AG-C", sev="CRITICAL", title="c"), "REJECTED"),
                               (_agentic(fid="AG-H", sev="HIGH", title="h"), "REJECTED")])
        self.assertEqual(report["summary"]["gate"], "PASS")
        self.assertEqual([(f["id"], f["evidence"]["status"]) for f in report["discarded_claims"]],
                         [("AG-C", "rejected")])

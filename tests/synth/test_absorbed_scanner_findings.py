"""#3734: a scanner finding a reviewer's claim absorbs, and the merge that absorbs it.

Fixtures only: no model runs.
"""

import copy
import unittest
from unittest import mock

import scripts.evidence as evidence_mod
import scripts.synth.corroborate as corroborate_mod
import tests.synth.test_verdict_cells as cells_mod


def _claim(id_, severity="HIGH", category="authz", line=1, confidence="LIKELY"):
    return {"id": id_, "domain": "SEC", "code": "SEC-A1A", "severity": severity,
            "confidence": confidence, "title": "claim %s" % id_, "description": id_,
            "category": category, "location": {"file": "b.py", "line_start": line}}


def _scanner(id_="TL-1", severity="HIGH", category="authz", line=1, confidence="LIKELY",
             rule="r.tool"):
    return {"id": id_, "title": "tool", "description": id_, "severity": severity,
            "confidence": confidence, "panel": "security", "domain": "SEC",
            "category": category, "source": "tool:semgrep",
            "tool_evidence": {"tool": "semgrep", "rule_id": rule},
            "location": {"file": "b.py", "line_start": line},
            "provenance": {"discovered_by": "tool:semgrep", "confirmation_status": "UNVERIFIED"}}


class TestATieIsBrokenOnContent(unittest.TestCase):
    """Item 7: a tie at one line went to the finding loaded first. The driver loads the
    scanner findings last, so a claim won every tie there; in the other order the
    scanner finding won, and the shown row and the gate moved with the order alone."""

    def _survivors(self, findings):
        return [f["id"] for f in corroborate_mod.dedupe(copy.deepcopy(findings), bundle=None)]

    def test_a_claim_and_a_scanner_finding_in_either_order(self):
        for category in ("authz", "other"):        # the pair merges across categories
            pair = [_claim("AG-1", category=category), _scanner()]
            with self.subTest(category=category):
                self.assertEqual(["AG-1"], self._survivors(pair))
                self.assertEqual(["AG-1"], self._survivors(pair[::-1]))

    def test_a_tie_between_two_claims_is_unchanged(self):
        # Still the first seen: in the driver's order, the first cell's. Which of two
        # equal claims is shown is item 1's grade attribution, not a gate.
        self.assertEqual(["AG-2"], self._survivors([_claim("AG-2"), _claim("AG-1")]))
        self.assertEqual(["AG-1"], self._survivors([_claim("AG-1"), _claim("AG-2")]))

    def test_outranks_agrees_with_the_merge(self):
        claim, scanner = _claim("AG-1"), _scanner()
        self.assertTrue(corroborate_mod.outranks(claim, scanner, None))
        self.assertFalse(corroborate_mod.outranks(scanner, claim, None))
        # Two instances of one claim still tie: one claim, the first seen kept.
        self.assertFalse(corroborate_mod.outranks(claim, copy.deepcopy(claim), None))

    def test_severity_and_confidence_still_come_first(self):
        self.assertEqual(["TL-1"], self._survivors([_claim("AG-1"), _scanner(severity="CRITICAL")]))
        self.assertEqual(["TL-1"], self._survivors([_claim("AG-1", confidence="POSSIBLE"),
                                                    _scanner(confidence="CERTAIN")]))


def setUpModule():
    cells_mod.setUpModule()         # the shipped catalog with its ranges stripped


def tearDownModule():
    cells_mod.tearDownModule()


def _merged(survivor, *members):
    return dict(survivor, **{corroborate_mod.ABSORBED_FIELD: list(members)})


class TestTheQueueAsksAboutAnAbsorbedScannerFinding(unittest.TestCase):
    """Items 4 and 6: the verify queue was built on the merged list, so no advisor was
    asked about a scanner finding a claim absorbed. Synthesis and the driver build it
    with one function (`evidence.verify_queue_and_cut`), and both ask now."""

    def _queue(self, findings, max_verify=None):
        entries, cut = evidence_mod.verify_queue_and_cut(findings, max_verify, None)
        return [(e["queue_id"], e["finding"]["id"]) for e in entries], [f["id"] for f in cut]

    def test_it_is_queued_under_its_own_id(self):
        scanner = _scanner()
        queue, cut = self._queue([_merged(_claim("AG-1", category="other"), scanner)])
        self.assertIn((evidence_mod.queue_key(scanner), "TL-1"), queue)
        self.assertEqual(([], 2), (cut, len(queue)))

    def test_every_other_finding_keeps_the_id_it_had(self):
        # An answer already on disk is found under its id. Here the absorbed finding
        # shares a fingerprint with one that is not absorbed, and sorts before it:
        # the one that was always asked keeps the bare fingerprint.
        absorbed = _scanner("TL-1", severity="CRITICAL", line=1)
        kept = _scanner("TL-2", severity="HIGH", line=20)
        fingerprint = evidence_mod.queue_key(kept)
        self.assertEqual(fingerprint, evidence_mod.queue_key(absorbed))
        survivor = _claim("AG-1", severity="CRITICAL", category="other")
        before, _ = self._queue([survivor, kept])
        after, _ = self._queue([_merged(survivor, absorbed), kept])
        self.assertTrue(set(before) <= set(after), (before, after))
        self.assertIn((fingerprint, "TL-2"), after)
        self.assertIn(("%s-1" % fingerprint, "TL-1"), after)

    def test_it_stands_where_its_own_severity_puts_it_and_can_be_cut(self):
        survivor = _claim("AG-1", severity="CRITICAL", category="other")
        for absorbed_sev, order in (("LOW", ["AG-1", "AG-2", "TL-1"]),
                                    ("HIGH", ["AG-1", "TL-1", "AG-2"])):
            with self.subTest(absorbed=absorbed_sev):
                absorbed = _scanner("TL-1", severity=absorbed_sev)
                other = _claim("AG-2", severity="MEDIUM", line=30)
                queue, cut = self._queue([_merged(survivor, absorbed), other])
                self.assertEqual(order, [fid for _qid, fid in queue])
                queue, cut = self._queue([_merged(survivor, absorbed), other], max_verify=2)
                self.assertEqual((order[:2], order[2:]), ([fid for _q, fid in queue], cut))

    def test_not_under_another_scanner_finding_and_not_a_first_party_advisory(self):
        # Under a scanner finding the two are one scanner issue, and its survivor is
        # asked. An ingest-proved first-party advisory is asked about by no advisor.
        under_scanner = _merged(_scanner("TL-9", rule="r.other"), _scanner())
        first_party = _scanner("TL-2")
        first_party["tool_evidence"]["package_origin"] = "first_party"
        with mock.patch.object(evidence_mod, "is_first_party_advisory",
                               side_effect=lambda f: f is first_party):
            self.assertEqual([], evidence_mod.absorbed_scanner_findings(
                [under_scanner, _merged(_claim("AG-1"), first_party)]))


class TestSynthesisReadsTheAnswerUnderTheQueuesId(unittest.TestCase):
    def test_an_absorbed_finding_with_an_ordinal(self):
        # The absorbed finding shares its fingerprint with one asked before it, so its
        # queue id has an ordinal, and its answer is filed under that id. Read under
        # the bare fingerprint, the other finding's answer echoes another id: none.
        import scripts.synth.findings as findings_mod
        import scripts.synth.verdicts as verdicts_mod
        absorbed = _scanner("TL-1", severity="CRITICAL", line=1)
        kept = _scanner("TL-2", severity="HIGH", line=20)
        survivor = _merged(_claim("AG-1", severity="CRITICAL", category="other"), absorbed)
        findings = [survivor, kept]
        queue, _cut = evidence_mod.verify_queue_and_cut(findings, None, None)
        ids = {e["finding"]["id"]: e["queue_id"] for e in queue}
        answers = {ids[fid]: {"finding_id": fid, "verdict": "CONFIRMED", "reasoning": "r"}
                   for fid in ("AG-1", "TL-1", "TL-2")}
        fs = findings_mod.FindingSet(findings=findings, verdicts=answers, verdicts_supplied=True)
        verdicts_mod.restore_confirmed(fs, findings, queue, {}, lambda finding: True)
        # Confirmed by both, the pair is one issue: nothing comes back.
        self.assertEqual(["AG-1", "TL-2"], [f["id"] for f in findings])


class _Runs(unittest.TestCase):
    """The removal property's own run: every cell file, the dispatch record, each
    cell's answers and the scanner finding's, then the real `build_report`."""

    def setUp(self):
        self.runner = cells_mod.TestRemovingACellNeverMakesTheRunStricter("test_the_property")
        self.runner.setUp()
        self.addCleanup(self.runner.doCleanups)
        self.runner.second_hit = None

    @staticmethod
    def claim(group, severity, category="authz", line=1, title="t0", said=None):
        located = {"file": "b.py", "line_start": line}
        return ({**cells_mod.claim("b.py", title=title, severity=severity),
                 "location": located, "category": category, "domain": "SEC",
                 "code": "SEC-A1A", "confidence": "LIKELY",
                 "description": "%s:SEC:%s:%d:%s" % (group, title, line, category)}, said)

    @staticmethod
    def scanner(severity, said, category="authz", end=None, rule=True):
        located = {"file": "b.py", "line_start": 1}
        if end is not None:
            located["line_end"] = end
        evidence = {"tool": "semgrep", **({"rule_id": "r.tool"} if rule else {})}
        return ({"id": "TL-1", "title": "tool", "description": "tool", "severity": severity,
                 "confidence": "POSSIBLE", "panel": "security", "domain": "SEC",
                 "category": category, "source": "tool:semgrep", "tool_evidence": evidence,
                 "location": located,
                 "provenance": {"discovered_by": "tool:semgrep",
                                "confirmation_status": "UNVERIFIED"}}, said)

    def run_of(self, cells, scanner, skip=None):
        report, *_ = self.runner.run_of(copy.deepcopy(cells), copy.deepcopy(scanner), skip)
        return report

    @staticmethod
    def outcome(report):
        summary = report["summary"]
        return summary["gate"], summary["coverage_certified"], summary["grade_shortfalls"]

    @staticmethod
    def rows(report):
        return sorted((where, f["description"], f["evidence"]["status"], f["severity"],
                       bool(f.get("reinforced")))
                      for where in ("findings", "discarded_claims") for f in report[where])


class TestAnUnsureClaimNoLongerHidesAConfirmedScannerFinding(_Runs):
    def test_the_run_is_what_it_is_without_the_claim(self):
        """Item 4. A claim answered NEEDS_MORE_INFO at a scanner finding's line made a
        certified FAIL INCONCLUSIVE: the scanner finding's advisor was never asked."""
        cells = {"g1": (True, [self.claim("g1", "HIGH", said="NEEDS_MORE_INFO")])}
        scanner = self.scanner("HIGH", "CONFIRMED")
        with_it, without = self.run_of(cells, scanner), self.run_of(cells, scanner, skip="g1")
        self.assertEqual(("FAIL", True, []), self.outcome(with_it))
        self.assertEqual(self.outcome(without), self.outcome(with_it))
        self.assertIn(("findings", "tool", "tool_confirmed", "HIGH", False), self.rows(with_it))


class TestAScannerFindingIsWeighedOnItsOwnAnswer(_Runs):
    """Item 6, the review's case: `g1`'s CRITICAL claim is unsure, `g2` adds a LOW
    claim it CONFIRMS at the same line, and a HIGH scanner finding over 40 lines is
    absorbed under `g1`'s. It was weighed as confirmed because `g2`'s claim was."""

    def cells(self):
        return {"g1": (True, [self.claim("g1", "CRITICAL", category="other",
                                         said="NEEDS_MORE_INFO")]),
                "g2": (True, [self.claim("g2", "LOW", category="other", title="t1",
                                         said="CONFIRMED")])}

    def both(self, said):
        scanner = self.scanner("HIGH", said, category="other", end=40, rule=False)
        return self.run_of(self.cells(), scanner), self.run_of(self.cells(), scanner, skip="g2")

    def test_rejected_by_its_own_advisor_it_weighs_nothing(self):
        with_g2, without = self.both("REJECTED")
        self.assertEqual(("PASS", True, []), self.outcome(with_g2))
        self.assertEqual(self.outcome(without), self.outcome(with_g2))
        self.assertEqual(7, with_g2["summary"]["health"]["weighted_defect"])  # g2's LOW alone

    def test_with_no_answer_neither_run_passes(self):
        for report in self.both(None):
            gate, certified, shortfalls = self.outcome(report)
            self.assertEqual(("INCONCLUSIVE", False), (gate, certified))
            self.assertIn("1 tool finding unanswered by its advisor", shortfalls)

    def test_unsure_it_is_what_it_is_alone(self):
        # An unsure answer does not gate (`evidence.md`). One answer is not read two
        # ways because a claim sits on the scanner finding's line.
        alone = self.run_of({"g1": (True, [self.claim("g1", "LOW", category="other", line=900,
                                                      title="far", said="CONFIRMED")])},
                            self.scanner("HIGH", "NEEDS_MORE_INFO", category="other", end=40,
                                         rule=False))
        for report in self.both("NEEDS_MORE_INFO"):
            self.assertEqual(self.outcome(alone), self.outcome(report))


class TestAConfirmedClaimOverARejectedScannerFinding(_Runs):
    def test_each_is_published_on_its_own_answer(self):
        """The claim keeps its own severity and result, the scanner finding goes to the
        rejected ones, and neither reads as `reinforced` or `tool_confirmed`."""
        for category in ("authz", "other"):
            for claim_sev, scanner_sev in (("HIGH", "MEDIUM"), ("MEDIUM", "HIGH")):
                with self.subTest(category=category, claim=claim_sev, scanner=scanner_sev):
                    claim, said = self.claim("g1", claim_sev, category=category,
                                             said="CONFIRMED")
                    report = self.run_of({"g1": (True, [(claim, said)])},
                                         self.scanner(scanner_sev, "REJECTED"))
                    self.assertEqual(
                        [("discarded_claims", "tool", "rejected", scanner_sev, False),
                         ("findings", claim["description"], "advisor_confirmed", claim_sev,
                          False)], self.rows(report))
                    self.assertEqual("FAIL" if claim_sev == "HIGH" else "PASS",
                                     report["summary"]["gate"])

    def test_confirmed_by_both_it_is_one_issue(self):
        claim = self.claim("g1", "HIGH", said="CONFIRMED")
        report = self.run_of({"g1": (True, [claim])}, self.scanner("MEDIUM", "CONFIRMED"))
        self.assertEqual([("findings", claim[0]["description"], "tool_confirmed", "HIGH", True)],
                         self.rows(report))


if __name__ == "__main__":
    unittest.main()

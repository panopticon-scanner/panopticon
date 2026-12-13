"""#3734 item 1: a confirmed finding counts in its own group's panel grade, merged or not.

When findings merge at a line, the row that survives decides which group's panel grade
the finding counts in. A claim of another cell that won the merge took a confirmed
finding out of its own group's grade and into the winner's. The gate, certification,
health and headline letter read the rows, and did not move. Fixtures only.
"""

import json
import unittest

import scripts.synth.grading as grading_mod
from tests.synth.test_absorbed_scanner_findings import _Runs, setUpModule, tearDownModule

__all__ = ["setUpModule", "tearDownModule"]     # the stripped catalog, as its source runs


class TestAGroupKeepsItsConfirmedFinding(_Runs):
    @staticmethod
    def grades(report, group):
        return next(g["panel_grades"] for g in report["groups"] if g["name"] == group)

    def test_a_claim_that_wins_the_merge_does_not_take_it(self):
        # g1's HIGH and g2's CRITICAL are one claim's line and category: g2's row wins.
        cells = {"g1": (True, [self.claim("g1", "HIGH", said="CONFIRMED")]),
                 "g2": (True, [self.claim("g2", "CRITICAL", title="t1", said="CONFIRMED")])}
        both, alone = self.run_of(cells, None), self.run_of(cells, None, skip="g2")
        self.assertEqual(["g2:SEC:t1:1:authz"], [f["description"] for f in both["findings"]])
        self.assertEqual("D", self.grades(alone, "g1")["security"])
        self.assertEqual("D", self.grades(both, "g1")["security"])      # it was A
        self.assertEqual("F", self.grades(both, "g2")["security"])

    def test_a_scanner_finding_counts_in_the_group_of_its_file(self):
        # A scanner finding has no group: it counts in the group whose files hold it,
        # here g2's (b.py). Merged under g1's claim it counted in g1's, and g2 lost it.
        cells = {"g1": (True, [self.claim("g1", "CRITICAL", said="CONFIRMED")])}
        scanner = self.scanner("HIGH", "CONFIRMED")
        both, alone = self.run_of(cells, scanner), self.run_of(cells, scanner, skip="g1")
        self.assertEqual([("findings", "g1:SEC:t0:1:authz", "tool_confirmed", "CRITICAL", True)],
                         self.rows(both))
        self.assertEqual("D", self.grades(alone, "g2")["security"])
        self.assertEqual("D", self.grades(both, "g2")["security"])

    def test_only_a_confirmed_finding_counts(self):
        # Unsure, it stays merged under the confirmed row and is in no grade, as alone.
        cells = {"g1": (True, [self.claim("g1", "HIGH", said="NEEDS_MORE_INFO")]),
                 "g2": (True, [self.claim("g2", "CRITICAL", title="t1", said="CONFIRMED")])}
        both, alone = self.run_of(cells, None), self.run_of(cells, None, skip="g2")
        self.assertEqual("A", self.grades(alone, "g1")["security"])
        self.assertEqual("A", self.grades(both, "g1")["security"])

    def test_the_gate_and_health_do_not_move_and_the_carrier_is_not_published(self):
        cells = {"g1": (True, [self.claim("g1", "HIGH", said="CONFIRMED")]),
                 "g2": (True, [self.claim("g2", "CRITICAL", title="t1", said="CONFIRMED")])}
        report = self.run_of(cells, None)
        self.assertEqual(("FAIL", True, 125), (
            report["summary"]["gate"], report["summary"]["coverage_certified"],
            report["summary"]["health"]["weighted_defect"]))
        self.assertNotIn(grading_mod.MERGED_CONFIRMED, json.dumps(report))


if __name__ == "__main__":
    unittest.main()

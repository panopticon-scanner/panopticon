"""#3734: a scanner finding a reviewer's claim absorbs, and the merge that absorbs it.

Fixtures only: no model runs.
"""

import copy
import unittest

import scripts.synth.corroborate as corroborate_mod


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


if __name__ == "__main__":
    unittest.main()

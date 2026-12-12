import contextlib
import io
import json
import os
import tempfile
import unittest

import scripts.evidence as evidence
import scripts.ocrdb as ocrdb
import scripts.synth.codes as codes_mod
from tests._test_helpers import shipped_catalog_with_ranges_stripped
from scripts._version import __version__


def _finding(fid, sev, **kw):
    f = {"id": fid, "title": "t", "severity": sev, "confidence": "POSSIBLE",
         "panel": "security", "category": "injection",
         "location": {"file": "app.py", "line_start": 10}}
    f.update(kw)
    return f


class TestTriagePriority(unittest.TestCase):
    def test_priority_ordering(self):
        self.assertEqual(evidence.triage_priority(
            _finding("A-001", "CRITICAL", corroborated=True)), 0)
        self.assertEqual(evidence.triage_priority(
            _finding("A-002", "HIGH", reinforced=True)), 0)
        self.assertEqual(evidence.triage_priority(_finding("A-003", "HIGH")), 1)
        self.assertEqual(evidence.triage_priority(
            _finding("A-004", "MEDIUM", corroborated=True)), 2)
        self.assertGreater(evidence.triage_priority(_finding("A-005", "MEDIUM")),
                           evidence.triage_priority(
                               _finding("A-004", "MEDIUM", corroborated=True)))
        self.assertGreater(evidence.triage_priority(_finding("A-006", "LOW")),
                           evidence.triage_priority(_finding("A-005", "MEDIUM")))


class TestBuildVerifyQueue(unittest.TestCase):
    def test_empty_findings_yields_empty_queue(self):
        # #run7 TST-A2D: the empty-input boundary was never exercised (35 call
        # sites, none with []). Must be ([], 0) -- no unguarded entries[0], the
        # cut stays 0, the collision counter starts empty.
        self.assertEqual(evidence.build_verify_queue([]), ([], 0))
        self.assertEqual(evidence.build_verify_queue([], max_verify=3), ([], 0))

    def test_tool_and_agentic_findings_both_queued(self):
        # P2 (#446): tool-sourced findings are claims like any other now --
        # they queue for advisor verification instead of being excluded.
        fs = [_finding("T-001", "HIGH", source="tool:semgrep"),
              _finding("AG-001", "LOW")]
        entries, cut = evidence.build_verify_queue(fs)
        self.assertEqual(cut, 0)
        # List, not set: order is fully determined by triage_priority
        # (HIGH=1 before LOW=6), and deterministic ordering is this module's
        # entire thesis -- a set comparison would pass on a queue that had
        # gone back to depending on input order.
        self.assertEqual([e["finding"]["id"] for e in entries],
                         ["T-001", "AG-001"])

    def test_self_asserted_confirmed_still_queued(self):
        f = _finding("AG-002", "HIGH",
                     provenance={"discovered_by": "agent:panel_review",
                                 "confirmation_status": "CONFIRMED"})
        entries, _ = evidence.build_verify_queue([f])
        self.assertEqual(len(entries), 1)

    def test_priority_sorted_and_queue_ids_assigned(self):
        fs = [_finding("AG-010", "LOW"),
              _finding("AG-011", "CRITICAL", corroborated=True),
              _finding("AG-012", "HIGH")]
        entries, _ = evidence.build_verify_queue(fs)
        self.assertEqual([e["finding"]["id"] for e in entries],
                         ["AG-011", "AG-012", "AG-010"])
        # queue_id is the finding's content fingerprint (#443), not a
        # position-based "NNN-id" -- all three share one fingerprint here
        # (same panel/category/file/title), so a stable -<n> collision
        # suffix distinguishes them (asserted by TestQueueIdentity below).
        base = evidence.finding_fingerprint(fs[1])
        self.assertEqual(entries[0]["queue_id"], base)
        self.assertEqual(entries[1]["queue_id"], base + "-1")

    def test_entries_reference_original_dicts(self):
        f = _finding("AG-020", "HIGH")
        entries, _ = evidence.build_verify_queue([f])
        self.assertEqual(len(entries), 1)   # #run8 TST-B3A: count diff, not IndexError
        self.assertIs(entries[0]["finding"], f)

    def test_max_verify_cuts_lowest_priority(self):
        fs = [_finding("AG-030", "LOW"), _finding("AG-031", "CRITICAL"),
              _finding("AG-032", "HIGH")]
        entries, cut = evidence.build_verify_queue(fs, max_verify=2)
        self.assertEqual(cut, 1)
        self.assertEqual([e["finding"]["id"] for e in entries],
                         ["AG-031", "AG-032"])

    def test_the_cut_findings_are_the_tail_of_the_queue_in_queue_order(self):
        # #3733: which findings were cut, not only how many.
        fs = [_finding("AG-030", "LOW"), _finding("AG-031", "CRITICAL"),
              _finding("AG-032", "HIGH"), _finding("AG-033", "MEDIUM")]
        for order in (fs, fs[::-1]):
            entries, cut = evidence.verify_queue_and_cut(order, max_verify=1)
            self.assertEqual(["AG-031"], [e["finding"]["id"] for e in entries])
            self.assertEqual(["AG-032", "AG-033", "AG-030"], [f["id"] for f in cut])
            self.assertIs(fs[0], cut[-1])                       # the findings themselves
        for cap, kept in ((0, 0), (3, 3), (4, 4), (5, 4), (None, 4), (-1, 4)):
            with self.subTest(cap=cap):
                entries, cut = evidence.verify_queue_and_cut(fs, max_verify=cap)
                self.assertEqual((kept, 4 - kept), (len(entries), len(cut)))
                # `build_verify_queue` is the same queue and the count of the same cut.
                same, count = evidence.build_verify_queue(fs, max_verify=cap)
                self.assertEqual(([e["queue_id"] for e in entries], len(cut)),
                                 ([e["queue_id"] for e in same], count))

    def test_stable_order_for_equal_priority(self):
        fs = [_finding("AG-040", "HIGH"), _finding("AG-041", "HIGH")]
        entries, _ = evidence.build_verify_queue(fs)
        self.assertEqual([e["finding"]["id"] for e in entries],
                         ["AG-040", "AG-041"])

    def test_queue_id_never_embeds_the_raw_finding_id(self):
        # Historically the id component of queue_id embedded the raw finding
        # id verbatim (sanitized) and fed a filename downstream. Now queue_id
        # is a content fingerprint (#443) that never reads finding["id"] at
        # all, so a hostile/nonconforming id (external LLM output; real
        # agents have emitted path-shaped ids) can't leak into a filename via
        # queue_id in the first place.
        f = _finding("../../evil", "HIGH")
        entries, cut = evidence.build_verify_queue([f])
        self.assertEqual(cut, 0)
        # #run8 TST-B3A: cut==0 holds for a wholly EMPTY result too (see
        # test_empty_findings_yields_empty_queue), so it does not establish that
        # entries is non-empty -- guard the index so an empty-queue regression
        # fails as a count diff, not a bare IndexError.
        self.assertEqual(len(entries), 1)
        queue_id = entries[0]["queue_id"]
        self.assertEqual(queue_id, evidence.finding_fingerprint(f))
        self.assertNotIn("/", queue_id)
        self.assertNotIn(".", queue_id)

    def test_reinforced_finding_is_queued(self):
        # P2 (#446): reinforced (tool+agent same-locus merge) findings are
        # claims like any other now -- they queue for advisor verification
        # too. A CONFIRMED verdict is what promotes them to tool_confirmed
        # (see evidence.derive_evidence); reinforcement alone no longer
        # excludes them from the queue.
        fs = [_finding("AG-050", "HIGH", reinforced=True),
              _finding("AG-051", "HIGH")]
        entries, cut = evidence.build_verify_queue(fs)
        self.assertEqual(cut, 0)
        # List, not set: reinforced HIGH is triage_priority 0, plain HIGH is 1,
        # so the order is determined -- and it is the order --max-verify cuts
        # against.
        self.assertEqual([e["finding"]["id"] for e in entries],
                         ["AG-050", "AG-051"])


class TestTheQueueRanksByThePublishedSeverity(unittest.TestCase):
    """#3878. The queue was ordered by the severity each reviewer claimed, and
    `--max-verify` cuts its tail. The report publishes the severity the override
    discipline leaves, so a cap kept a claim filed HIGH and cut one filed LOW that was
    published CRITICAL. The order reads the published severity, against the run's
    catalog. On the shipped one `SEC-A2A` defaults to CRITICAL and `COD-A1A` to
    MEDIUM."""

    def setUp(self):
        self.bundle = ocrdb.load_bundle()
        self.plain = _finding("A-001", "HIGH", title="plain")
        self.raised = _finding("B-001", "LOW", title="raised", code="SEC-A2A",
                               location={"file": "app.py", "line_start": 20})
        self.lowered = _finding("C-001", "CRITICAL", title="lowered", code="COD-A1A",
                                location={"file": "app.py", "line_start": 30})
        self.findings = [self.plain, self.raised, self.lowered]

    def titles(self, bundle, cap=None, findings=None):
        entries, cut = evidence.verify_queue_and_cut(findings or self.findings, cap, bundle)
        return [e["finding"]["title"] for e in entries], [f["title"] for f in cut]

    def test_the_two_claims_are_published_where_the_test_says(self):
        self.assertEqual(["CRITICAL", "MEDIUM"],
                         [codes_mod.severity_after_discipline(f, self.bundle)
                          for f in (self.raised, self.lowered)])

    def test_a_claim_ranks_where_it_will_be_published(self):
        self.assertEqual((["raised", "plain", "lowered"], []), self.titles(self.bundle))
        # With no catalog there is nothing to publish it by: as claimed, as it was.
        self.assertEqual((["lowered", "plain", "raised"], []), self.titles(None))
        self.assertEqual(self.titles(None),
                         ([e["finding"]["title"] for e in
                           evidence.verify_queue_and_cut(self.findings)[0]], []))

    def test_the_cap_cuts_from_the_bottom_of_what_is_published(self):
        self.assertEqual((["raised"], ["plain", "lowered"]), self.titles(self.bundle, 1))
        self.assertEqual((["raised", "plain"], ["lowered"]), self.titles(self.bundle, 2))
        # As it was: the claim published CRITICAL was the first one cut.
        self.assertEqual((["lowered", "plain"], ["raised"]), self.titles(None, 2))
        entries, cut = evidence.build_verify_queue(self.findings, 1, self.bundle)
        self.assertEqual((["raised"], 2), ([e["finding"]["title"] for e in entries], cut))

    def test_a_corroborated_claim_leads_at_its_published_severity(self):
        """The triage rule, on the same severity: corroborated CRITICAL or HIGH first."""
        twin = dict(self.raised, title="raised and corroborated", corroborated=True,
                    location={"file": "app.py", "line_start": 40})
        self.assertEqual(0, evidence.triage_priority(twin, "CRITICAL"))
        self.assertGreater(evidence.triage_priority(twin), 2)        # as the LOW it claims
        self.assertEqual(["raised and corroborated", "raised", "plain", "lowered"],
                         self.titles(self.bundle, findings=self.findings + [twin])[0])

    def test_the_published_severity_is_compared_before_the_triage_tier(self):
        """The review of #3882, M1. The triage tier put a corroborated HIGH (0) ahead
        of an uncorroborated CRITICAL (1), so a cap could cut the CRITICAL. The tier
        orders findings only among those published at one severity."""
        critical = _finding("D-001", "CRITICAL", title="critical")
        one, two = (dict(self.raised, id="E-00%d" % n, title="corroborated %d" % n,
                         code="TST-A1A", severity="INFO", severity_override={},
                         corroborated=True, location={"file": "app.py", "line_start": 50 + n})
                    for n in (1, 2))
        self.assertEqual(["HIGH", "HIGH"], [codes_mod.severity_after_discipline(f, self.bundle)
                                            for f in (one, two)])
        self.assertLess(evidence.triage_priority(one, "HIGH"), evidence.triage_priority(critical))
        kept, cut = self.titles(self.bundle, 2, [one, two, critical])
        self.assertEqual("critical", kept[0])
        self.assertEqual(1, len(cut))
        self.assertIn(cut[0], ("corroborated 1", "corroborated 2"))
        # Among findings published at one severity the tier still leads.
        plain_high = _finding("F-001", "HIGH", title="plain high",
                              location={"file": "app.py", "line_start": 70})
        order = self.titles(self.bundle, None, [plain_high, one, two, critical])[0]
        self.assertEqual(("critical", {"corroborated 1", "corroborated 2"}, "plain high"),
                         (order[0], set(order[1:3]), order[3]))
        # As claimed too, with no catalog: a corroborated HIGH after a CRITICAL.
        filed = [_finding("G-001", "HIGH", title="high, corroborated", corroborated=True),
                 _finding("G-002", "CRITICAL", title="critical, alone",
                          location={"file": "app.py", "line_start": 90})]
        self.assertEqual(["critical, alone", "high, corroborated"], self.titles(None, None, filed)[0])

    def test_an_entrys_priority_is_read_on_the_published_severity(self):
        """`priority` in `verify-queue.json` is the triage tier, and it was computed on
        the claimed severity while the order read the published one."""
        twin = dict(self.raised, title="raised and corroborated", corroborated=True,
                    location={"file": "app.py", "line_start": 40})
        entries, _cut = evidence.verify_queue_and_cut(self.findings + [twin], None, self.bundle)
        self.assertEqual({"raised and corroborated": 0, "raised": 1, "plain": 1, "lowered": 5},
                         {e["finding"]["title"]: e["priority"] for e in entries})
        entries, _cut = evidence.verify_queue_and_cut(self.findings + [twin], None, None)
        self.assertEqual({"raised and corroborated": 6, "raised": 6, "plain": 1, "lowered": 1},
                         {e["finding"]["title"]: e["priority"] for e in entries})

    def test_the_queue_reads_the_severity_after_the_domain_ceiling_too(self):
        """As the floor does (`tests/synth/test_findings.py`): on a catalog with no
        ranges a TST claim at CRITICAL with a reason is published HIGH by the domain
        ceiling, and ranks as a HIGH. Read before the ceiling it took a CRITICAL's
        rank."""
        no_ranges = shipped_catalog_with_ranges_stripped()
        ceilinged = _finding("H-001", "CRITICAL", title="ceilinged", code="TST-A1B",
                             severity_override={"reason": "it guards the release"})
        high = _finding("H-002", "HIGH", title="a high", corroborated=True,
                        location={"file": "app.py", "line_start": 80})
        self.assertEqual("HIGH", codes_mod.severity_after_discipline(ceilinged, no_ranges))
        # Both HIGH: the corroborated one leads. As a CRITICAL, `ceilinged` would.
        self.assertEqual((["a high"], ["ceilinged"]), self.titles(no_ranges, 1, [ceilinged, high]))

    def test_the_order_moves_and_no_queue_id_does(self):
        """Each finding is still one slot under its own fingerprint, whatever the
        order: the entries are the same dicts under the same ids. (Two findings with
        one fingerprint are numbered in queue order, as before.)"""
        by_claim = {e["queue_id"]: e["finding"] for e in
                    evidence.verify_queue_and_cut(self.findings, None, None)[0]}
        by_published = {e["queue_id"]: e["finding"] for e in
                        evidence.verify_queue_and_cut(self.findings, None, self.bundle)[0]}
        self.assertEqual(3, len(by_published))
        self.assertEqual(set(by_claim), set(by_published))
        for queue_id, finding in by_published.items():
            self.assertIs(by_claim[queue_id], finding)
        # And nothing is changed on the finding: the severity is still the one claimed.
        self.assertEqual(["HIGH", "LOW", "CRITICAL"], [f["severity"] for f in self.findings])

    def test_the_order_does_not_depend_on_the_order_handed_in(self):
        forwards = self.titles(self.bundle, 2)
        backwards = self.titles(self.bundle, 2, list(reversed(self.findings)))
        self.assertEqual(forwards, backwards)


class TestWriteVerifyQueue(unittest.TestCase):
    def test_writes_payload_and_strips_private_keys(self):
        f = _finding("AG-050", "HIGH", _group="g1", _repo_root="/x")
        entries, cut = evidence.build_verify_queue([f])
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "q", "verify-queue.json")
            evidence.write_verify_queue(entries, cut, path)
            with open(path) as fh:
                payload = json.load(fh)
        self.assertEqual(payload["version"], __version__)
        self.assertEqual(payload["cut_by_max_verify"], 0)
        self.assertEqual(len(payload["entries"]), 1)   # #run7 TST-B3A: count diff, not IndexError
        self.assertEqual(payload["entries"][0]["queue_id"],
                         evidence.finding_fingerprint(f))
        self.assertNotIn("_group", payload["entries"][0]["finding"])
        self.assertNotIn("_repo_root", payload["entries"][0]["finding"])


class TestQueueIdentity(unittest.TestCase):
    def _f(self, fid, **over):
        f = {"id": fid, "severity": "HIGH", "panel": "code",
             "category": "logic", "title": "t-" + fid,
             "location": {"file": fid + ".py", "line_start": 1}}
        f.update(over)
        return f

    def _line_by_qid(self, order):
        # #run7 QAL-D1C: shared by the two order-independence collision tests.
        return {e["queue_id"]: e["finding"]["location"]["line_start"]
                for e in evidence.build_verify_queue(order)[0]}

    def test_queue_id_is_the_fingerprint(self):
        f = self._f("A")
        entries, _ = evidence.build_verify_queue([f])
        self.assertEqual(len(entries), 1)   # #run8 TST-B3A: count diff, not IndexError
        self.assertEqual(entries[0]["queue_id"], evidence.finding_fingerprint(f))

    def test_tool_findings_are_queued(self):
        tool = self._f("T", source="tool:bandit",
                       provenance={"confirmation_reasoning": "B105"})
        entries, _ = evidence.build_verify_queue([tool])
        self.assertEqual(len(entries), 1)

    def test_reinforced_findings_are_queued(self):
        entries, _ = evidence.build_verify_queue([self._f("R", reinforced=True)])
        self.assertEqual(len(entries), 1)

    def test_input_order_does_not_change_ids_or_survivors(self):
        findings = [self._f("A"), self._f("B", severity="CRITICAL"),
                    self._f("C", severity="LOW")]
        ids1 = [e["queue_id"] for e in evidence.build_verify_queue(findings)[0]]
        ids2 = [e["queue_id"] for e in
                evidence.build_verify_queue(list(reversed(findings)))[0]]
        self.assertEqual(ids1, ids2)
        cut1 = [e["queue_id"] for e in
                evidence.build_verify_queue(findings, max_verify=2)[0]]
        cut2 = [e["queue_id"] for e in
                evidence.build_verify_queue(list(reversed(findings)), max_verify=2)[0]]
        self.assertEqual(cut1, cut2)          # #438: no filename-order luck

    def test_fingerprint_collision_gets_stable_suffix(self):
        # Same panel+category+file+title => same fingerprint, different ids.
        a = self._f("X")
        b = self._f("Y", title=a["title"],
                    location=dict(a["location"]))
        b["category"] = a["category"]
        entries, _ = evidence.build_verify_queue([a, b])
        ids = sorted(e["queue_id"] for e in entries)
        self.assertEqual(len(set(ids)), 2)
        base = evidence.finding_fingerprint(a)
        self.assertEqual(ids, sorted([base, base + "-1"]))
        again = sorted(e["queue_id"] for e in
                       evidence.build_verify_queue([a, b])[0])
        self.assertEqual(ids, again)          # stable across rebuilds

    def test_two_jars_at_one_manifest_get_two_clean_queue_ids(self):
        # #2352: dependency-check is located at the build manifest it audited
        # (#2225's manifest proxy), so two DIFFERENT vulnerable jars sharing
        # one CVE arrive at `pom.xml:1` with the same panel/category/rule.
        # Before the artifact term reached finding_fingerprint that was ONE
        # identity: the second jar queued as `<fp>-1` and the run logged a
        # collision for a pair that is two real vulnerabilities.
        def _jar(fid, jar):
            return {"id": fid, "title": "%s: CVE-2021-1" % jar,
                    "severity": "HIGH", "confidence": "POSSIBLE",
                    "panel": "security", "category": "vulnerable-dependency",
                    "source": "tool:dependency-check",
                    "location": {"file": "pom.xml", "line_start": 1},
                    "tool_evidence": {"rule_id": "CVE-2021-1",
                                      "package_name": jar}}

        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            entries, _ = evidence.build_verify_queue(
                [_jar("D-1", "a.jar"), _jar("D-2", "b.jar")])
        ids = sorted(e["queue_id"] for e in entries)
        self.assertEqual(len(set(ids)), 2)
        # A bare fingerprint is 16 hex characters; only the collision suffix
        # can put a "-" in a queue_id.
        self.assertEqual([i for i in ids if "-" in i], [])
        self.assertEqual(err.getvalue(), "")

    def test_collision_suffix_assignment_is_order_independent_by_line(self):
        # Reachable, not theoretical: finding_fingerprint deliberately
        # excludes line numbers, so two findings sharing panel/category/
        # file/title collide by design; if they ALSO share an id (here: both
        # set to "X"), the sort key up to `str(id)` ties completely too.
        # Without a further content tiebreak, `sorted`'s stability means
        # INPUT ORDER alone would decide which finding gets the bare
        # fingerprint vs. `-1` -- so a shuffled input hands each finding the
        # OTHER's advisor verdict. The two findings still differ by line, so
        # a correct fix resolves this deterministically without touching
        # input order at all.
        a = self._f("X")
        b = self._f("Y", title=a["title"], location=dict(a["location"]))
        b["category"] = a["category"]
        b["id"] = a["id"]                    # tie the id too
        b["location"]["line_start"] = 99      # ...but a real line apart
        fp = evidence.finding_fingerprint(a)
        expected = {fp: 1, fp + "-1": 99}

        self.assertEqual(self._line_by_qid([a, b]), expected)
        self.assertEqual(self._line_by_qid([b, a]), expected)

    def test_collision_suffix_assignment_is_order_independent_no_id(self):
        # Same reachable scenario, but via the OTHER way two findings share
        # the id component of the sort key: normalize_finding never assigns
        # a missing id, so two id-less findings tie there too.
        a = self._f("X")
        del a["id"]
        b = self._f("Y", title=a["title"], location=dict(a["location"]))
        b["category"] = a["category"]
        del b["id"]
        b["location"]["line_start"] = 99
        fp = evidence.finding_fingerprint(a)
        expected = {fp: 1, fp + "-1": 99}

        self.assertEqual(self._line_by_qid([a, b]), expected)
        self.assertEqual(self._line_by_qid([b, a]), expected)


class TestBothPassesAgree(unittest.TestCase):
    def _raw(self):
        # Two hits of one rule in one file: pass 2 aggregates these, pass 1
        # historically did not — the exact shape that shifted every id.
        def tool(line):
            return {"id": "T-%d" % line, "source": "tool:bandit",
                    "severity": "HIGH", "panel": "security",
                    "category": "secrets", "title": "hardcoded password",
                    "confidence": "LIKELY",
                    "tool_evidence": {"rule_id": "B105"},
                    "location": {"file": "app.py", "line_start": line}}
        agent = {"id": "A-1", "severity": "MEDIUM", "panel": "code",
                 "category": "logic", "title": "tangled branch",
                 "confidence": "POSSIBLE",
                 "location": {"file": "svc.py", "line_start": 7}}
        return [tool(10), tool(20), agent]

    def test_pass1_and_pass2_build_identical_queue_ids(self):
        import copy
        import scripts.synth.corroborate as corroborate_mod
        p1, _ = corroborate_mod.prepare_for_queue(copy.deepcopy(self._raw()))
        p2, _ = corroborate_mod.prepare_for_queue(copy.deepcopy(self._raw()))
        ids1 = {e["queue_id"] for e in evidence.build_verify_queue(p1)[0]}
        ids2 = {e["queue_id"] for e in evidence.build_verify_queue(p2)[0]}
        self.assertEqual(ids1, ids2)
        self.assertTrue(ids1)

    def test_aggregation_happens_before_the_queue_is_built(self):
        import copy
        import scripts.synth.corroborate as corroborate_mod
        prepared, _ = corroborate_mod.prepare_for_queue(copy.deepcopy(self._raw()))
        b105 = [f for f in prepared
                if (f.get("tool_evidence") or {}).get("rule_id") == "B105"]
        self.assertEqual(len(b105), 1)   # 2 hits collapsed to 1 finding


if __name__ == "__main__":
    unittest.main()

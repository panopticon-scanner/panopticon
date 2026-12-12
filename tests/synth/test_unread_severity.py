"""#3860: a severity nobody could read stays CRITICAL.

`normalize_finding` reads a severity it does not know (#2990), or a missing one
(#3210), as CRITICAL, so that it fails the gate as a CRITICAL claim does: at every
`--fail-on` but `off`, once it counts for the gate (`TestWhenItFailsTheGate`).
Four later rules lowered that CRITICAL again, and the gate passed:

* an override object with no reason reset it to its code's default (#3330);
* on a catalog whose codes have a `severity_range`, the range rule reset it to the
  default with no override object at all (#3330);
* the domain ceiling lowered it to HIGH or MEDIUM (#3754);
* the coverage-absence cap lowered a `TST-A1*` one to MEDIUM (#3231).

Every test runs on the shipped catalog, whose codes have had ranges since OCRDb 0.7.0
(#3856), and on the same catalog with them stripped, as it was before. One exception
is kept and pinned here: a finding under a doc tree is INFO whatever severity was
written (#487).
"""
import contextlib
import functools
import io
import json
import os
import tempfile
import unittest
from unittest import mock

import scripts.evidence as evidence_mod
import scripts.ocrdb as ocrdb
import scripts.runners.base as runners_base
import scripts.synth.codes as codes_mod
import scripts.synth.corroborate as corroborate_mod
import scripts.synth.findings as findings_mod
import scripts.synth.report as report_mod
import scripts.synth.severity_cap as severity_cap_mod
from tests._test_helpers import record_verify_scope, shipped_catalog_with_ranges_stripped
from tests.synth.helpers import _chdir

ABSENT = object()
# What a reviewer can leave where a severity belongs: a word that is not one of the
# five, nothing, and an explicit null.
WRITTEN = (("unknown", "SEVERE"), ("absent", ABSENT), ("null", None))
AS_WRITTEN = {"unknown": "SEVERE", "absent": None, "null": None}

# One code per default severity in five domains: two with no ceiling (SEC, COD) and
# the three kinds of ceilinged one (TST and ACC at HIGH, QAL at MEDIUM). The four
# `TST-A1*` codes are the coverage-absence family, which has a cap of its own.
DEFAULTS = {
    "SEC-A1A": "HIGH", "SEC-A4A": "MEDIUM", "SEC-A1B": "LOW",
    "COD-B1A": "HIGH", "COD-A1A": "MEDIUM", "COD-B2B": "LOW",
    "TST-A1A": "HIGH", "TST-A1B": "MEDIUM", "TST-A1D": "LOW", "TST-B1A": "MEDIUM",
    "ACC-A1A": "HIGH", "ACC-A1B": "MEDIUM", "ACC-E1A": "LOW",
    "QAL-C1A": "MEDIUM", "QAL-A2B": "LOW",
}

# Every shape of `severity_override` a reviewer can send beside it.
OVERRIDES = (
    ("no override object", ABSENT),
    ("an empty override object", {}),
    ("an override with a reason", {"from": "LOW", "to": "MEDIUM", "reason": "it is worse here"}),
    ("an override citing a rung", {"reason": "the condition holds", "rung": "raise_when[0]"}),
    ("an override with a modifier reason", {"reason": "test-or-fixture-scope: only a fixture"}),
)
NO_OVERRIDES = {"count": 0, "up": 0, "down": 0, "clamped": 0, "missing": 0}


@functools.lru_cache(maxsize=1)
def _no_ranges():
    """The shipped catalog with its ranges stripped: as it was until 0.7.0 (#3856)."""
    return shipped_catalog_with_ranges_stripped()


def _catalogs():
    """The shipped catalog, whose every code has a `severity_range`, and the same one
    without them. The fault this file is about took a different input on each."""
    return (("the shipped catalog", ocrdb.load_bundle()),
            ("the shipped catalog with its ranges stripped", _no_ranges()))


def _raw(code, written, override=ABSENT, path="src/app.py", line=1, title="the finding"):
    """A finding as a reviewer's file holds it."""
    # `exploit_scenario`: the report's validation asks one of every security CRITICAL.
    raw = {"title": title, "description": "d", "confidence": "CERTAIN", "category": "quality",
           "exploit_scenario": "s", "location": {"file": path, "line_start": line}}
    if code is not None:
        raw["code"] = code
    if written is not ABSENT:
        raw["severity"] = written
    if override is not ABSENT:
        raw["severity_override"] = dict(override)
    return raw


def _loaded(code, written, override=ABSENT, **more):
    """The same finding as synthesis holds it: normalized, with an id."""
    return findings_mod.normalize_finding(dict(_raw(code, written, override, **more), id="F-1"))


def _cases():
    for name, bundle in _catalogs():
        for code in DEFAULTS:
            for kind, written in WRITTEN:
                for shape, override in OVERRIDES:
                    yield name, bundle, code, kind, written, shape, override


class TestTheCatalogsUnderTest(unittest.TestCase):
    def test_each_code_has_the_default_the_table_says_in_both_catalogs(self):
        for name, bundle in _catalogs():
            for code, default in DEFAULTS.items():
                with self.subTest(catalog=name, code=code):
                    self.assertEqual(default, ocrdb.default_severity(bundle, code))

    def test_only_the_shipped_catalog_has_ranges(self):
        # #3856: the shipped catalog gained them. The other is that catalog altered.
        shipped, stripped = (bundle for _name, bundle in _catalogs())
        for code in DEFAULTS:
            with self.subTest(code=code):
                self.assertIsNotNone(ocrdb.severity_range(shipped, code))
                self.assertIsNone(ocrdb.severity_range(stripped, code))
                self.assertEqual(ocrdb.default_severity(shipped, code),
                                 ocrdb.default_severity(stripped, code))


class TestNoRuleLowersIt(unittest.TestCase):
    """The rule itself: `normalize_finding`, then the discipline, as synthesis runs them."""

    def test_it_is_published_critical_whatever_its_code_and_override(self):
        for name, bundle, code, kind, written, shape, override in _cases():
            with self.subTest(catalog=name, code=code, severity=kind, override=shape):
                finding = _loaded(code, written, override)
                self.assertTrue(findings_mod.severity_unread(finding))
                self.assertEqual("CRITICAL", codes_mod.severity_after_discipline(finding, bundle))
                err = io.StringIO()
                with contextlib.redirect_stderr(err):
                    counters = codes_mod.apply_verdict_quality([finding], {}, bundle)
                self.assertEqual("CRITICAL", finding["severity"])
                self.assertEqual(AS_WRITTEN[kind], finding["severity_as_written"])
                self.assertNotIn("severity_ceiling", finding)
                self.assertNotIn("severity_outside_range", finding)
                # Nothing here was a reviewer's raise, lowering or omission.
                self.assertEqual(NO_OVERRIDES, counters["overrides"])
                self.assertNotIn("reverted", err.getvalue())
                self.assertNotIn("clamped", err.getvalue())

    def test_its_override_object_is_dropped_and_stderr_says_so(self):
        for name, bundle, code, kind, written, shape, override in _cases():
            with self.subTest(catalog=name, code=code, severity=kind, override=shape):
                finding = _loaded(code, written, override)
                err = io.StringIO()
                with contextlib.redirect_stderr(err):
                    codes_mod.apply_verdict_quality([finding], {}, bundle)
                self.assertNotIn("severity_override", finding)
                line = "synthesize: F-1: severity_override dropped; it explains a severity nobody could read\n"
                self.assertEqual("" if override is ABSENT else line, err.getvalue())

    def test_an_advisor_s_verdict_does_not_change_that(self):
        # The discipline never read a verdict; a confirmed one is still CRITICAL.
        for name, bundle in _catalogs():
            for stage in ("primary", "backup"):
                with self.subTest(catalog=name, stage=stage):
                    finding = _loaded("TST-B1A", "SEVERE", {})
                    verdict = {"verdict": "CONFIRMED", "stage": stage}
                    with contextlib.redirect_stderr(io.StringIO()):
                        codes_mod.apply_verdict_quality([finding], {id(finding): verdict}, bundle)
                    self.assertEqual("CRITICAL", finding["severity"])

    def test_the_coverage_absence_cap_does_not_reach_it(self):
        for code in sorted(severity_cap_mod.COVERAGE_ABSENCE_CODES):
            for kind, written in WRITTEN:
                with self.subTest(code=code, severity=kind):
                    finding = _loaded(code, written)
                    for severity in severity_cap_mod.CAPPED:
                        self.assertFalse(
                            severity_cap_mod.may_be_coverage_absence_capped(finding, severity))

    def test_a_tool_finding_is_as_it_was(self):
        # Both tool builders always write a severity; one that did not is still not
        # the discipline's to judge, on either side of this change.
        for name, bundle in _catalogs():
            with self.subTest(catalog=name):
                finding = dict(_loaded("TST-B1A", "SEVERE"), source="tool:semgrep")
                self.assertEqual("CRITICAL", codes_mod.severity_after_discipline(finding, bundle))


class TestAReadableSeverityIsStillHeldToTheRule(unittest.TestCase):
    """Controls: the four rules still judge what a reviewer did write."""

    def apply(self, finding, bundle):
        with contextlib.redirect_stderr(io.StringIO()):
            counters = codes_mod.apply_verdict_quality([finding], {}, bundle)
        return finding, counters["overrides"]

    def test_an_override_with_no_reason_still_resets_to_the_default(self):
        for name, bundle in _catalogs():
            with self.subTest(catalog=name):
                finding, _ = self.apply(_loaded("COD-A1A", "CRITICAL", {}), bundle)
                self.assertEqual("MEDIUM", finding["severity"])

    def test_the_range_rule_still_resets_an_off_default_severity(self):
        finding, counters = self.apply(_loaded("COD-A1A", "CRITICAL"), ocrdb.load_bundle())
        self.assertEqual(("MEDIUM", 1), (finding["severity"], counters["missing"]))

    def test_the_domain_ceiling_still_lowers_a_claimed_critical(self):
        # Where the code has no range of its own. On the shipped catalog its range
        # holds the claim to the code's default first, under the ceiling (#3856).
        finding, _ = self.apply(_loaded("TST-B1A", "CRITICAL"), _no_ranges())
        self.assertEqual("HIGH", finding["severity"])
        self.assertEqual({"from": "CRITICAL", "domain": "TST", "ceiling": "HIGH"},
                         finding["severity_ceiling"])

    def test_the_coverage_absence_cap_can_still_reach_a_claimed_high(self):
        finding = _loaded("TST-A1B", "HIGH")
        self.assertTrue(severity_cap_mod.may_be_coverage_absence_capped(finding, "HIGH"))

    def test_a_reviewer_cannot_write_the_field_to_escape_the_rule(self):
        # #2990 r1: `normalize_finding` drops an arriving `severity_as_written`, so a
        # readable CRITICAL that carries one is a claim like any other.
        for name, bundle in _catalogs():
            with self.subTest(catalog=name):
                forged = findings_mod.normalize_finding(
                    dict(_raw("TST-B1A", "CRITICAL"), id="F-1", severity_as_written="SEVERE"))
                self.assertFalse(findings_mod.severity_unread(forged))
                finding, _ = self.apply(forged, bundle)
                self.assertNotEqual("CRITICAL", finding["severity"])


class TestTheMergeRanksItCritical(unittest.TestCase):
    """`corroborate.merge_rank` ranks by the severity a finding is published at."""

    CRITICAL = evidence_mod.sev_rank({"severity": "CRITICAL"})

    def test_it_ranks_as_critical(self):
        for name, bundle, code, kind, written, shape, override in _cases():
            with self.subTest(catalog=name, code=code, severity=kind, override=shape):
                rank = corroborate_mod.merge_rank(_loaded(code, written, override), bundle)
                self.assertEqual(self.CRITICAL, rank[0])

    def test_it_is_kept_over_a_high_at_its_line(self):
        # Ranked at its code's default, it went under the HIGH and left the report's
        # findings with it; the integrity list then named a finding nobody could see.
        for name, bundle in _catalogs():
            for code in ("COD-A1A", "TST-A1B", "TST-B1A", "QAL-C1A"):
                for shape, override in OVERRIDES:
                    with self.subTest(catalog=name, code=code, override=shape):
                        unread = dict(_loaded(code, "SEVERE", override), id="U")
                        high = dict(_loaded("SEC-A1A", "HIGH"), id="H")
                        for order in ([unread, high], [high, unread]):
                            kept, = corroborate_mod.dedupe([dict(f) for f in order], bundle)
                            self.assertEqual("U", kept["id"])
                            self.assertEqual(
                                ["H"], [m["id"] for m in kept[corroborate_mod.ABSORBED_FIELD]])

    def test_it_does_not_outrank_a_claimed_critical(self):
        # Equal severity: the more confident of the two is kept, as between any pair.
        for name, bundle in _catalogs():
            with self.subTest(catalog=name):
                unread = dict(_loaded("COD-A1A", "SEVERE"), id="U", confidence="POSSIBLE")
                real = dict(_loaded("SEC-A2A", "CRITICAL"), id="S", confidence="CERTAIN")
                kept, = corroborate_mod.dedupe([unread, real], bundle)
                self.assertEqual("S", kept["id"])


class TestTheGateFails(unittest.TestCase):
    """End to end through `synthesize.main`: the gate, the exit code and the report."""

    @classmethod
    def setUpClass(cls):
        cls._tree = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls._tree.cleanup)
        cls.root = cls._tree.name
        for rel in ("src/app.py", "src/app.js", "docs/guide.md"):
            os.makedirs(os.path.dirname(os.path.join(cls.root, rel)), exist_ok=True)
            with open(os.path.join(cls.root, rel), "w", encoding="utf-8") as fh:
                fh.write("x = 1\n")

    def synthesize(self, bundle, claim, cell, fail_on):
        """`(exit code, report)` for one reviewer file holding `claim`."""
        import scripts.synthesize as syn
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "findings-app-%s.json" % cell)
            with open(path, "w", encoding="utf-8") as fh:
                json.dump({"findings": [claim]}, fh)
            out = os.path.join(d, "report.json")
            with contextlib.redirect_stdout(io.StringIO()), \
                    contextlib.redirect_stderr(io.StringIO()), \
                    mock.patch("scripts.ocrdb.load_bundle", return_value=bundle):
                code = syn.main(["--repo", "--target", self.root, "--root", self.root,
                                 "--gate-unverified", "--fail-on", fail_on, "--out", out, path])
            with open(out, encoding="utf-8") as fh:
                return code, json.load(fh)

    def assert_fails_closed(self, bundle, claim, cell, kind):
        for fail_on in ("high", "critical"):
            code, report = self.synthesize(bundle, claim, cell, fail_on)
            finding, = report["findings"]
            self.assertEqual(("CRITICAL", AS_WRITTEN[kind]),
                             (finding["severity"], finding["severity_as_written"]), fail_on)
            for key in ("severity_override", "severity_ceiling", "severity_cap", "doc_policy"):
                self.assertNotIn(key, finding)
            self.assertEqual([finding["id"]], report["meta"]["integrity"]["unknown_severity_findings"])
            self.assertEqual(("FAIL", 1), (report["summary"]["gate"], code), fail_on)
            self.assertEqual(NO_OVERRIDES, report["meta"]["coverage"]["ocrdb"]["overrides"])
            for key in ("severity_ceiling", "severity_capped"):
                self.assertNotIn(key, report["meta"])
            self.assertEqual([], report_mod.validate_report(report)[0])

    def test_at_high_and_at_critical_for_every_code_and_override(self):
        for name, bundle, code, kind, written, shape, override in _cases():
            if kind == "null":
                continue                  # the rule's own tests cover it; one file fewer per case
            with self.subTest(catalog=name, code=code, severity=kind, override=shape):
                self.assert_fails_closed(bundle, _raw(code, written, override), code[:3], kind)

    def test_a_coverage_absence_claim_about_a_module_nobody_can_measure(self):
        # A `.js` module has no import witness, so a `TST-A1*` HIGH there is capped at
        # MEDIUM (#3231). This one went CRITICAL, HIGH (the ceiling), MEDIUM (the cap).
        for name, bundle in _catalogs():
            for code in sorted(severity_cap_mod.COVERAGE_ABSENCE_CODES):
                for kind, written in WRITTEN[:2]:
                    with self.subTest(catalog=name, code=code, severity=kind):
                        claim = _raw(code, written, path="src/app.js")
                        self.assert_fails_closed(bundle, claim, "TST", kind)

    def test_an_uncoded_one_is_as_it_was(self):
        # It always failed closed; from a ceilinged cell it is also flagged (#3754).
        for name, bundle in _catalogs():
            for cell, flagged in (("SEC", None), ("TST", {"domain": "TST", "ceiling": "HIGH"})):
                with self.subTest(catalog=name, cell=cell):
                    code, report = self.synthesize(bundle, _raw(None, "SEVERE"), cell, "critical")
                    finding, = report["findings"]
                    self.assertEqual(("CRITICAL", "FAIL", 1),
                                     (finding["severity"], report["summary"]["gate"], code))
                    self.assertEqual(flagged, finding.get("severity_outside_range"))

    def test_under_a_doc_tree_it_is_info_as_any_severity_is(self):
        # The one exception (#487): the doc-tree policy answers by where the file is,
        # for every severity a reviewer can write, so no readable one would have gated
        # here either. It is still named in the integrity list.
        for name, bundle in _catalogs():
            for code in ("SEC-A1A", None):
                for shape, override in OVERRIDES[:2]:
                    with self.subTest(catalog=name, code=code, override=shape):
                        claim = _raw(code, "SEVERE", override, path="docs/guide.md")
                        code_, report = self.synthesize(bundle, claim, "SEC", "high")
                        finding, = report["findings"]
                        self.assertEqual(("INFO", {"downgraded_from": "CRITICAL"}),
                                         (finding["severity"], finding["doc_policy"]))
                        self.assertNotIn("severity_override", finding)
                        self.assertEqual([finding["id"]],
                                         report["meta"]["integrity"]["unknown_severity_findings"])
                        self.assertEqual(("PASS", 0), (report["summary"]["gate"], code_))


class TestWhenItFailsTheGate(unittest.TestCase):
    """Both passes of `synthesize.main`, with an advisor's verdict: the finding gates as a
    CRITICAL claim does, no more and no less. `{}` stands beside the severity throughout,
    so before #3860 it was MEDIUM here and failed no gate at `high` or `critical`."""

    @classmethod
    def setUpClass(cls):
        cls._tree = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls._tree.cleanup)
        cls.root = cls._tree.name
        for rel in ("src/app.py", "docs/guide.md"):
            os.makedirs(os.path.dirname(os.path.join(cls.root, rel)), exist_ok=True)
            with open(os.path.join(cls.root, rel), "w", encoding="utf-8") as fh:
                fh.write("x = 1\n")

    def judged(self, bundle, verdict, *extra, verify=True, **claim):
        """`(exit code, gate, [(severity, evidence status)])` for one `SEVERE` finding with
        `{}` beside it, which the advisor answers `verdict` (None: it does not answer).
        `verify=False`: the run has no verify phase at all."""
        import scripts.synthesize as syn
        raw = _raw("COD-A1A", "SEVERE", {}, **claim)
        with tempfile.TemporaryDirectory() as d:
            d = os.path.realpath(d)
            run, verdicts, source = (os.path.join(d, name) for name in ("run", "v", "src"))
            for path in (run, verdicts, source):
                os.mkdir(path)
            findings = os.path.join(source, "findings-app-COD.json")
            with open(findings, "w", encoding="utf-8") as fh:
                json.dump({"findings": [raw]}, fh)
            groups = os.path.join(run, "groups.json")
            with open(groups, "w", encoding="utf-8") as fh:
                json.dump({"mode": "repo", "groups": [
                    {"name": "app", "files": ["src/app.py", "docs/guide.md"]}]}, fh)
            with open(os.path.join(run, runners_base.LEDGER_FILE), "w", encoding="utf-8") as fh:
                fh.write(json.dumps({"entry_id": "review-app-COD", "model": "measured"}) + "\n")
            out = os.path.join(d, "report.json")
            common = ["--target", "app", "--root", self.root, "--run-dir", run,
                      "--groups", groups, *extra]
            with _chdir(d), contextlib.redirect_stdout(io.StringIO()), \
                    contextlib.redirect_stderr(io.StringIO()), \
                    mock.patch("scripts.ocrdb.load_bundle", return_value=bundle):
                if verify:
                    self.assertEqual(0, syn.main(common + ["--emit-verify-queue", findings]))
                    with open(os.path.join(run, "verify-queue.json"), encoding="utf-8") as fh:
                        queue_run_id = json.load(fh)["run_id"]
                    claim_id, = (f["id"] for f in findings_mod.load_findings([findings]))
                    answers = [] if verdict is None else [
                        {"finding_id": claim_id, "verdict": verdict, "reasoning": "r"}]
                    with open(os.path.join(verdicts, "verdicts-app-COD.json"), "w",
                              encoding="utf-8") as fh:
                        json.dump({"verdicts": answers, "_panopticon": {
                            "run_id": queue_run_id, "role": "domain_advisor", "domain": "COD",
                            "group": "app", "stage": "primary"}}, fh)
                    record_verify_scope(run, "app", "COD", [claim_id])
                    common = common + ["--verdicts-dir", verdicts]
                code = syn.main(common + ["--out", out, findings])
            with open(out, encoding="utf-8") as fh:
                report = json.load(fh)
        self.assertEqual(1, len(report["meta"]["integrity"]["unknown_severity_findings"]))
        return code, report["summary"]["gate"], [
            (f["severity"], f["evidence"]["status"]) for f in report["findings"]]

    def test_confirmed_it_fails_at_every_threshold_but_off(self):
        confirmed = [("CRITICAL", "advisor_confirmed")]
        for name, bundle in _catalogs():
            for fail_on in (("--fail-on", "low"), ("--fail-on", "medium"), ("--fail-on", "high"),
                            ("--fail-on", "critical"), ()):
                with self.subTest(catalog=name, fail_on=fail_on):
                    self.assertEqual((1, "FAIL", confirmed),
                                     self.judged(bundle, "CONFIRMED", *fail_on))
            with self.subTest(catalog=name, fail_on="off"):
                self.assertEqual((0, "OFF", confirmed),
                                 self.judged(bundle, "CONFIRMED", "--fail-on", "off"))

    def test_without_a_confirmation_it_is_critical_and_fails_no_gate(self):
        for name, bundle in _catalogs():
            with self.subTest(catalog=name):
                self.assertEqual((0, "PASS", [("CRITICAL", "needs_more_info")]),
                                 self.judged(bundle, "NEEDS_MORE_INFO", "--fail-on", "high"))
                self.assertEqual((2, "INCONCLUSIVE", [("CRITICAL", "unverified")]),
                                 self.judged(bundle, None, "--fail-on", "high"))
                self.assertEqual((0, "PASS", [("CRITICAL", "unverified")]),
                                 self.judged(bundle, None, "--fail-on", "high", verify=False))

    def test_gate_unverified_counts_it_whatever_the_advisor_said(self):
        strict = ("--fail-on", "high", "--gate-unverified")
        for name, bundle in _catalogs():
            with self.subTest(catalog=name):
                self.assertEqual((1, "FAIL", [("CRITICAL", "needs_more_info")]),
                                 self.judged(bundle, "NEEDS_MORE_INFO", *strict))
                self.assertEqual((1, "FAIL", [("CRITICAL", "unverified")]),
                                 self.judged(bundle, None, *strict))
                self.assertEqual((1, "FAIL", [("CRITICAL", "unverified")]),
                                 self.judged(bundle, None, *strict, verify=False))

    def test_rejected_removes_it(self):
        for name, bundle in _catalogs():
            with self.subTest(catalog=name):
                self.assertEqual((0, "PASS", []),
                                 self.judged(bundle, "REJECTED", "--fail-on", "high"))

    def test_the_doc_tree_exception_is_the_policy_s_own_and_no_wider(self):
        # #487 applies in standard mode, to a path that names a regular file in the tree,
        # and not to a finding named as a credential. Anywhere else it is CRITICAL.
        fails = (1, "FAIL", [("CRITICAL", "advisor_confirmed")])
        high = ("--fail-on", "high")
        for name, bundle in _catalogs():
            with self.subTest(catalog=name):
                self.assertEqual((0, "PASS", [("INFO", "advisor_confirmed")]),
                                 self.judged(bundle, "CONFIRMED", *high, path="docs/guide.md"))
                self.assertEqual(fails, self.judged(bundle, "CONFIRMED", *high, "--security",
                                                    "redteam", path="docs/guide.md"))
                self.assertEqual(fails, self.judged(bundle, "CONFIRMED", *high, path="docs/guide.md",
                                                    title="Hardcoded password in the guide"))
                self.assertEqual(fails, self.judged(bundle, "CONFIRMED", *high,
                                                    path="docs/missing.md"))


if __name__ == "__main__":
    unittest.main()

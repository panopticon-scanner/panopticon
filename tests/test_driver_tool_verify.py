"""#5.0-03: tool findings are routed into the driver's verify phase.

The certification core. Proves end-to-end that a deterministic (tool) finding
now gets a per-finding advisor dispatched by the DRIVER, its verdict matched by
(unchanged) synthesize, and `tool_confirmed` reached -- so a base PASS is no
longer flipped to INCONCLUSIVE just because a scanner fired.

Style mirrors test_driver_verify.py / TestVerifyMatrixEndToEnd: drives state on
disk and runs a REAL synthesize.py subprocess via phases.synthesize.synthesize_execute.
"""

import contextlib
import io
import json
import os
import shutil
import tempfile
import unittest
from unittest import mock
from tests._test_helpers import adopt_panopticon, write_host_evidence
from scripts import hosts
import scripts.phases.budget as budget
import scripts.phases.runio as runio
import scripts.phases.verify as verify
import scripts.phases.verify_tools as verify_tools
import scripts.phases.persist as persist
import scripts.phases.synthesize as synthesize

import scripts.evidence as evidence
import scripts.model_resolver as model_resolver
import scripts.ocrdb as ocrdb
import scripts.synthesize as synthesize_cli

RUN_ID = "RID"


def _semgrep_sarif(results):
    return {"runs": [{"tool": {"driver": {"name": "semgrep", "rules": []}}, "results": results}]}


def _result(rule, uri, line, level="error", text=None):
    return {
        "ruleId": rule,
        "level": level,
        "message": {"text": text or rule},
        "locations": [
            {"physicalLocation": {"artifactLocation": {"uri": uri}, "region": {"startLine": line}}}
        ],
    }


def _out_path(cmd):
    for i, arg in enumerate(cmd):
        if arg == "--out":
            return cmd[i + 1]
    raise AssertionError("--out not found in command: %r" % cmd)


class _ToolVerifyBase(unittest.TestCase):
    def _repo(self, results, floor=None, agent_findings=None):
        d = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(lambda: shutil.rmtree(d, ignore_errors=True))
        os.makedirs(os.path.join(d, "src"))
        with open(os.path.join(d, "src", "app.py"), "w") as fh:
            fh.write("import os\nx = 1\ny = 2\nz = 3\npw = 'dummy'\n")
        adopt_panopticon(d)   # #3273 P1: a run of ours (synthesize makes first contact)
        # #1344 F3: the tool-verify advisor's `enforced` now reads posture(),
        # which requires PROVEN evidence, not the bare claim -- no manifest is
        # ever persisted in this suite, so this lands in the flat top-level
        # layout, exactly where `runio.host_evidence` will look for it here too.
        write_host_evidence(d, {hosts.TOOL_POLICY_ENFORCED: hosts.PROVEN})
        os.makedirs(runio._pano(d, "tools"))
        with open(runio._pano(d, "tools", "semgrep.sarif"), "w") as fh:
            json.dump(_semgrep_sarif(results), fh)
        runio._write_json(runio._pano(d, "tools-ran.json"), {"ran": True, "run_id": RUN_ID})
        runio._write_json(
            runio._pano(d, "tools-manifest.json"),
            {"schema_version": 1, "run_id": RUN_ID,
             "selected": ["semgrep"], "produced": ["semgrep"],
             "missing": [], "outputs": ["semgrep.sarif"]},
        )
        runio._write_json(
            runio._pano(d, "groups.json"), {"mode": "repo", "groups": [{"name": "app", "files": ["src/app.py"]}]}
        )
        runio._write_json(
            runio._pano(d, "coverage-app.json"),
            {"group": "app", "floor": floor or [], "effective": floor or [], "run_id": RUN_ID},
        )
        if agent_findings:
            runio._write_json(
                runio._pano(d, "findings-app-SEC.json"),
                {
                    "findings": agent_findings,
                    "_panopticon": {
                        "run_id": RUN_ID,
                        "role": "domain_panel",
                        "domain": "SEC",
                        "group": "app",
                    },
                },
            )
        return d

    def _manifest(self, **flags):
        f = {"fail_on": "high"}
        f.update(flags)
        return {"run_id": RUN_ID, "host": "claude", "security_mode": "standard", "flags": f}

    def _bundle(self):
        # verify_execute loads the ocrdb bundle for the (empty) cell rounds; the
        # tool round never touches it. Stub it out for speed/isolation.
        return mock.patch("scripts.ocrdb.load_bundle", return_value={"domains": {}})

    def _tool_entry(self, **repo_kwargs):
        """Build one real tool-advisor dispatch entry via verify_execute, for
        tests about the entry's shape rather than its downstream effects.
        Sets self.root and self.tool_finding_file for the caller."""
        self.tool_finding_file = "src/app.py"
        self.root = self._repo(
            [_result("r1", self.tool_finding_file, 1, level="note")], **repo_kwargs)
        m = self._manifest()
        with self._bundle():
            verify.verify_execute(self.root, m)
        return runio._load_json(
            runio._pano(self.root, "dispatch-request.json"))["entries"][0]


def _hit(rule, uri, line, severity):
    """A scanner result that states its own severity."""
    result = _result(rule, uri, line)
    result["properties"] = {"severity": severity}
    return result


class TestOneListForTheQueueAndTheReport(_ToolVerifyBase):
    """#3739: the driver's tool-verify queue is built from the list synthesis builds
    its report from. Synthesis applied the docs-tree policy and the `--severity` floor
    before its merge and the driver's queue applied neither, so the two could pair,
    aggregate and number findings differently: the advisor was asked about a finding
    the report did not carry, and the one it did carry read as unanswered though the
    advisor had CONFIRMED. Both forms failed closed (INCONCLUSIVE, not certified)."""

    def _tree(self, results, agent_findings=None, files=("src/app.py",)):
        d = self._repo(results, agent_findings=agent_findings)
        for rel in files:
            os.makedirs(os.path.dirname(os.path.join(d, rel)), exist_ok=True)
            with open(os.path.join(d, rel), "w") as fh:
                fh.write("".join("x%d = %d\n" % (n, n) for n in range(400)))
        runio._write_json(runio._pano(d, "groups.json"),
                          {"mode": "repo", "groups": [{"name": "app", "files": list(files)}]})
        return d

    def _asked(self, d, manifest):
        with contextlib.redirect_stderr(io.StringIO()):
            return verify_tools._tool_verify_queue(d, manifest)

    def _confirmed_report(self, d, manifest):
        """Every tool finding the driver asks about is CONFIRMED under the queue id the
        driver asked under; then the real synthesize. Returns (asked, report)."""
        asked = self._asked(d, manifest)
        os.makedirs(runio._pano(d, "verdicts"), exist_ok=True)
        for qid, finding in asked:
            with open(verify_tools._tool_verdict_out_file(d, qid), "w") as fh:
                json.dump({"finding_id": finding["id"], "verdict": "CONFIRMED",
                           "reasoning": "real"}, fh)
        with contextlib.redirect_stderr(io.StringIO()):
            synthesize.synthesize_execute(d, manifest)
        return asked, runio._load_json(runio._pano(d, "report.json"))

    @staticmethod
    def _tools(report):
        return [f for f in report["findings"] if evidence.is_tool_sourced(f)]

    def _same_and_answered(self, asked, report):
        """The driver asked about exactly the tool findings the report carries, and
        each verdict was bound."""
        tools = self._tools(report)
        self.assertEqual({(f["fingerprint"], f["id"]) for f in tools},
                         {(qid, f["id"]) for qid, f in asked})
        verdicts = report["meta"]["coverage"]["verdicts"]
        self.assertEqual((0, 0), (verdicts["misrouted"], verdicts["unknown"]))
        self.assertEqual(["tool_confirmed"] * len(tools),
                         [f["evidence"]["status"] for f in tools])
        self.assertNotIn("tool finding", " ".join(report["summary"]["grade_shortfalls"]))

    def test_the_queue_is_built_from_one_catalogue_or_not_at_all(self):
        # #3868 gate run 2: the doc-tree policy reads the catalogue now, for a finding
        # under a credential code, and the queue's merge always did. One read serves
        # both, and a catalogue that cannot be read is refused by name. Read by the
        # policy itself, it was taken for no catalogue at all.
        import scripts.ocrdb as ocrdb
        # A reviewer's finding under a credential code in a doc file is what makes the
        # policy consult the catalogue at all.
        claim = {"title": "Live AWS access key in deployment guide", "description": "d",
                 "confidence": "CERTAIN", "category": "security", "code": "SEC-B3A",
                 "severity": "HIGH", "exploit_scenario": "s",
                 "location": {"file": "docs/guide.md", "line_start": 1}}
        d = self._tree([_hit("r1", "src/app.py", 10, "HIGH")], agent_findings=[claim],
                       files=("src/app.py", "docs/guide.md"))
        manifest = self._manifest()
        with mock.patch("scripts.ocrdb.load_bundle", wraps=ocrdb.load_bundle) as reads:
            asked = self._asked(d, manifest)
        self.assertEqual((1, 1), (len(asked), reads.call_count))
        for failure, says in ((dict(side_effect=ValueError("cut short")), "OCRDb bundle unreadable"),
                              (dict(return_value=None), "OCRDb bundle missing")):
            with self.subTest(says=says):
                with mock.patch("scripts.ocrdb.load_bundle", **failure) as reads:
                    with self.assertRaisesRegex(runio.DriverError, says):
                        self._asked(d, manifest)
                self.assertEqual(1, reads.call_count)

    def test_one_rule_below_and_above_the_floor_is_asked_about_as_the_report_carries_it(self):
        # LOW at line 10 and CRITICAL at line 300: one finding at line 10 with no floor,
        # one at line 300 with it. The driver asked about the first under every floor.
        for floor, line in ((None, 10), ("all", 10), ("medium", 300), ("high", 300),
                            ("critical", 300), ("HIGH", 300)):
            with self.subTest(floor=floor):
                d = self._tree([_hit("r1", "src/app.py", 10, "LOW"),
                                _hit("r1", "src/app.py", 300, "CRITICAL")])
                manifest = self._manifest(**({"severity": floor} if floor else {}))
                asked, report = self._confirmed_report(d, manifest)
                self.assertEqual([("CRITICAL", line)], [
                    (f["severity"], f["location"]["line_start"]) for _qid, f in asked])
                self._same_and_answered(asked, report)
                (tool,) = self._tools(report)
                self.assertEqual(("CRITICAL", line), (tool["severity"], tool["location"]["line_start"]))
                # It was, under a floor: INCONCLUSIVE, the CRITICAL shown as MEDIUM
                # `tool_reported`, "1 tool finding unanswered", misrouted 1.
                self.assertEqual("FAIL", report["summary"]["gate"])
                self.assertEqual(0, report["meta"]["coverage"]["verdicts"]["unanswered"])

    def test_a_medium_and_a_high_under_a_floor_of_high(self):
        d = self._tree([_hit("r1", "src/app.py", 10, "MEDIUM"), _hit("r1", "src/app.py", 300, "HIGH")])
        asked, report = self._confirmed_report(d, self._manifest(severity="high"))
        self._same_and_answered(asked, report)
        self.assertEqual("FAIL", report["summary"]["gate"])

    def test_a_finding_below_the_floor_is_not_asked_about(self):
        # An advisor dispatch for a finding the report will not carry is paid for nothing.
        d = self._tree([_hit("r1", "src/app.py", 10, "LOW"), _hit("r2", "src/app.py", 20, "HIGH")])
        self.assertEqual(2, len(self._asked(d, self._manifest())))
        asked, report = self._confirmed_report(d, self._manifest(severity="high"))
        self.assertEqual(["HIGH"], [f["severity"] for _qid, f in asked])
        self._same_and_answered(asked, report)

    # `SEC-A1A` defaults to HIGH, and since OCRDb 0.7.0 its range holds a claim to that
    # unless the reviewer cites the rung that raises it. This claim does, so its
    # CRITICAL stands where no policy lowers it.
    CLAIM = {"domain": "SEC", "code": "SEC-A1A", "severity": "CRITICAL",
             "severity_override": {"reason": "reachable without authentication",
                                   "rung": "raise_when[0]"},
             "title": "injection in the example", "category": "injection", "description": "x",
             "location": {"file": "docs/example.py", "line_start": 10}}

    def test_in_a_docs_tree_the_scanner_finding_the_report_keeps_is_asked_about(self):
        # A CRITICAL claim on a scanner HIGH's line under docs/. The docs policy lowers
        # both to INFO, and at equal severity the scanner finding is the one the report
        # keeps. Without the policy the claim outranked it, so the driver asked about
        # no tool finding and the report's read as unanswered.
        d = self._tree([_hit("r1", "docs/example.py", 10, "HIGH")], agent_findings=[self.CLAIM],
                       files=("src/app.py", "docs/example.py"))
        asked, report = self._confirmed_report(d, self._manifest())
        self.assertEqual(["INFO"], [f["severity"] for _qid, f in asked])
        self.assertEqual({"downgraded_from": "HIGH"}, asked[0][1]["doc_policy"])
        self._same_and_answered(asked, report)
        self.assertEqual(0, report["meta"]["coverage"]["verdicts"]["unanswered"])

    def test_under_redteam_the_docs_policy_is_off_on_both_sides(self):
        # The mode is the run's: under redteam nothing is lowered, and the claim
        # outranks the scanner finding and absorbs it. #3734: the driver asks about the
        # scanner finding all the same, at its own severity. Its advisor CONFIRMS it and
        # the claim has no answer, so it is in the report as its own row, answered.
        d = self._tree([_hit("r1", "docs/example.py", 10, "HIGH")], agent_findings=[self.CLAIM],
                       files=("src/app.py", "docs/example.py"))
        manifest = dict(self._manifest(), security_mode="redteam")
        asked, report = self._confirmed_report(d, manifest)
        self.assertEqual([("SG-001", "HIGH")], [(f["id"], f["severity"]) for _qid, f in asked])
        self.assertNotIn("doc_policy", asked[0][1])
        self._same_and_answered(asked, report)      # (the claim itself is left unanswered)
        self.assertIsNone(report["meta"]["coverage"].get("doc_policy"))

    def test_a_run_resumed_across_3734_asks_only_what_it_has_no_answer_for(self):
        # A run started before #3734 asked about the scanner finding that was not
        # absorbed, and its answer is on disk. Resumed after it, the queue also holds
        # the one the claim absorbed: that one is asked, and the other is not asked
        # again, because it keeps its queue id.
        d = self._tree([_hit("r1", "src/app.py", 10, "HIGH"), _hit("r2", "src/app.py", 50, "HIGH")],
                       agent_findings=[dict(self.CLAIM, location={"file": "src/app.py",
                                                                    "line_start": 10})])
        manifest = self._manifest()
        with mock.patch.object(evidence, "absorbed_scanner_findings", return_value=[]):
            before = self._asked(d, manifest)
        after = self._asked(d, manifest)
        self.assertEqual(["SG-002"], [f["id"] for _qid, f in before])
        self.assertEqual(["SG-001", "SG-002"], sorted(f["id"] for _qid, f in after))
        self.assertIn(before[0][0], [qid for qid, _f in after])
        os.makedirs(runio._pano(d, "verdicts"), exist_ok=True)
        with open(verify_tools._tool_verdict_out_file(d, before[0][0]), "w") as fh:
            json.dump({"finding_id": "SG-002", "verdict": "CONFIRMED", "reasoning": "real"}, fh)
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertFalse(verify_tools._verify_tools_done(d, manifest))
        captured = []
        with contextlib.redirect_stderr(io.StringIO()), \
                mock.patch.object(verify_tools.requests, "write_dispatch_request_bound",
                                  side_effect=lambda *a: captured.append(a[4]) or ("req", "sha")):
            verify_tools._verify_tools_execute(d, manifest, "claude")
        (entries,) = captured
        self.assertEqual(["SG-001"], [entry["finding_id"] for entry in entries])

    def test_a_docs_path_that_names_no_file_keeps_its_severity_on_both_sides(self):
        # #3207: the policy lowers only a finding whose path is a real file under the
        # root. The driver passes the root synthesis is given.
        d = self._tree([_hit("r1", "docs/missing.py", 10, "HIGH")])
        asked, report = self._confirmed_report(d, self._manifest())
        self.assertEqual(["HIGH"], [f["severity"] for _qid, f in asked])
        self._same_and_answered(asked, report)

    def test_a_colliding_claim_and_a_filler_no_longer_shift_the_scanner_finding_s_queue_id(self):
        # The hostile form. A cell files, at a scanner CRITICAL's line, a claim with the
        # scanner finding's fingerprint (titled as the rule id, in its category) and a
        # LOW filler. With three findings at the line the claim and the scanner finding
        # stay apart and share a fingerprint: `fp` and `fp-1`. Under `--severity medium`
        # synthesis dropped the filler, merged the two and looked the verdict up under
        # `fp`; the driver, with no floor, had asked under the other id.
        at = {"file": "src/app.py", "line_start": 10}
        cell = [{"domain": "SEC", "code": "SEC-A1A", "severity": "CRITICAL", "title": "r1",
                 "category": "r1", "description": "x", "location": at},
                {"domain": "SEC", "code": "SEC-A1A", "severity": "LOW", "title": "filler",
                 "category": "style", "description": "y", "location": at}]
        d = self._tree([_hit("r1", "src/app.py", 10, "CRITICAL")], agent_findings=cell)
        asked, report = self._confirmed_report(d, self._manifest(severity="medium"))
        self._same_and_answered(asked, report)
        (tool,) = self._tools(report)
        # It was: INCONCLUSIVE, the CRITICAL shown as MEDIUM `tool_reported`.
        self.assertEqual(("CRITICAL", "tool_confirmed", "FAIL"), (
            tool["severity"], tool["evidence"]["status"], report["summary"]["gate"]))

    def test_the_queue_is_the_one_synthesize_itself_emits_under_a_floor(self):
        d = self._tree([_hit("r1", "src/app.py", 10, "LOW"), _hit("r1", "src/app.py", 300, "CRITICAL"),
                        _hit("r2", "src/app.py", 20, "MEDIUM")])
        for floor, count in (("all", 2), ("medium", 2), ("high", 1)):
            with self.subTest(floor=floor):
                asked = self._asked(d, self._manifest(severity=floor))
                with contextlib.redirect_stdout(io.StringIO()), \
                        contextlib.redirect_stderr(io.StringIO()):
                    rc = synthesize_cli.main([
                        "--repo", "--emit-verify-queue", "--severity", floor, "--target", d,
                        "--root", d, "--run-dir", runio._pano(d),
                        "--tools-dir", runio._pano(d, "tools")])
                self.assertEqual(0, rc)
                queue = runio._load_json(runio._pano(d, "verify-queue.json"))
                self.assertEqual(count, len(asked))
                self.assertEqual({(e["queue_id"], e["finding"]["id"]) for e in queue["entries"]},
                                 {(qid, f["id"]) for qid, f in asked})

    def test_a_reviewer_s_finding_is_redacted_as_synthesis_redacts_it(self):
        # #1660, for a path: a claim in a file whose name reads as a token. Its
        # fingerprint is of the redacted path in synthesis, and the cap cuts by
        # fingerprint among equals, so which finding the one slot goes to depends on it.
        for letter in "ABCDEFGH":
            with self.subTest(token=letter):
                agent = {"domain": "SEC", "code": "SEC-A1A", "severity": "HIGH", "title": "claim",
                         "category": "authz", "description": "x",
                         "location": {"file": "src/ghp_%s.py" % ("Z" * 36), "line_start": 5}}
                d = self._tree([_hit("rule-" + letter, "src/app.py", 1, "HIGH")],
                               agent_findings=[agent])
                asked = self._asked(d, self._manifest(max_verify=1))
                with contextlib.redirect_stdout(io.StringIO()), \
                        contextlib.redirect_stderr(io.StringIO()):
                    rc = synthesize_cli.main([
                        "--repo", "--emit-verify-queue", "--max-verify", "1", "--target", d,
                        "--root", d, "--run-dir", runio._pano(d),
                        "--tools-dir", runio._pano(d, "tools"),
                        runio._pano(d, "findings-app-SEC.json")])
                self.assertEqual(0, rc)
                queue = runio._load_json(runio._pano(d, "verify-queue.json"))
                self.assertEqual({(e["queue_id"], e["finding"]["id"]) for e in queue["entries"]
                                  if evidence.is_tool_sourced(e["finding"])},
                                 {(qid, f["id"]) for qid, f in asked})

    def test_a_scanner_finding_is_handed_to_its_advisor_as_ingested(self):
        # The path the advisor is scoped to is the finding's own. A scanner finding in a
        # file whose name reads as a token keeps that name here, where synthesis
        # publishes it redacted: the two ids differ and the finding reads as unanswered.
        # That fails closed, and is the price of an advisor that can open its file.
        name = "src/ghp_%s.py" % ("Z" * 36)
        d = self._tree([_hit("r1", name, 10, "CRITICAL")], files=("src/app.py", name))
        asked, report = self._confirmed_report(d, self._manifest())
        self.assertEqual([name], [f["location"]["file"] for _qid, f in asked])
        (tool,) = self._tools(report)
        self.assertEqual(("src/[REDACTED_TOKEN].py", "tool_reported", "INCONCLUSIVE"), (
            tool["location"]["file"], tool["evidence"]["status"], report["summary"]["gate"]))

    def test_a_severity_that_is_not_one_is_a_driver_error(self):
        d = self._tree([_hit("r1", "src/app.py", 10, "LOW")])
        with self.assertRaisesRegex(runio.DriverError, "--severity is not a severity level"):
            self._asked(d, self._manifest(severity="severe"))


class TestAReEntryChargesNothing(_ToolVerifyBase):
    """#3740, the tool round (Gate 5 reproduced it at the budget cap): each planning of
    a tool advisor that was never launched charged its item again, and three of them
    left the scanner finding unanswered with no advisor ever asked."""

    def _plan(self, d, m):
        with self._bundle():
            return verify.verify_execute(d, m)

    def _entries(self, d):
        return runio._load_json(runio._pano(d, "dispatch-request.json"))["entries"]

    def test_a_tool_advisor_planned_again_with_nothing_launched_is_charged_once(self):
        d = self._repo([_result("r1", "src/app.py", 1, level="note")])
        m = self._manifest()
        qid, finding = verify_tools._tool_verify_queue(d, m)[0]
        for again in range(5):
            self.assertEqual(("checkpoint", "tools"), (self._plan(d, m).kind, self._plan(d, m).group))
            self.assertEqual(1, verify._verify_attempts_key(d, "tool/%s" % qid))
        (entry,) = self._entries(d)
        self.assertEqual({entry["id"]: {"left": 2, "reemitted": 9}},
                         persist.dispatch_budget(d, "verify", [entry]))
        # Asked at last, and answered: the one dispatch is the one charge.
        with open(entry["out_file"], "w") as fh:
            json.dump({"finding_id": finding["id"], "verdict": "CONFIRMED", "reasoning": "r"}, fh)
        self.assertEqual("advanced", self._plan(d, m).kind)
        self.assertEqual(1, verify._verify_attempts_key(d, "tool/%s" % qid))

    def test_an_item_at_its_cap_is_not_spent_while_its_last_dispatch_is_still_out(self):
        d = self._repo([_result("r1", "src/app.py", 1, level="note")])
        m = self._manifest()
        qid, _finding = verify_tools._tool_verify_queue(d, m)[0]
        for launched in (1, 2):                 # two dispatches that ran and left nothing
            self._plan(d, m)
            budget.handouts_ended(d, self._entries(d))
        for _ in range(3):                      # the third is handed out, and not launched
            self.assertEqual("checkpoint", self._plan(d, m).kind)
            self.assertEqual(3, verify._verify_attempts_key(d, "tool/%s" % qid))
            self.assertFalse(verify_tools._tool_exhausted(d, qid))
            self.assertFalse(verify.verify_done(d, m))
        (entry,) = self._entries(d)
        self.assertEqual({"left": 0, "reemitted": 2},
                         persist.dispatch_budget(d, "verify", [entry])[entry["id"]])
        budget.handouts_ended(d, [entry])       # launched, and nothing came of it
        self.assertTrue(verify_tools._tool_exhausted(d, qid))
        self.assertEqual("advanced", self._plan(d, m).kind)

    def test_the_status_counts_are_for_the_two_budgets_only(self):
        d = self._repo([_result("r1", "src/app.py", 1, level="note")])
        self.assertEqual({}, persist.dispatch_budget(d, "scout", [{"id": "scout-app"}]))
        self.assertEqual({}, persist.dispatch_budget(d, "review", [{"id": "no-cell"}, "x", {"id": 3}]))
        self.assertEqual({}, persist.dispatch_budget(d, "verify", [{"id": "not-a-verify-entry"}]))
        self.assertEqual({"review-app-SEC": {"left": 3, "reemitted": 0}}, persist.dispatch_budget(
            d, "review", [{"id": "review-app-SEC", "group": "app", "domain": "SEC"}]))
        runio._write_json(runio._pano(d, "cell-attempts.json"), {"app/SEC": 5})
        self.assertEqual(0, persist.dispatch_budget(
            d, "review", [{"id": "review-app-SEC", "group": "app", "domain": "SEC"}]
        )["review-app-SEC"]["left"])


class TestToolQueueParity(_ToolVerifyBase):
    """The crux: the driver's tool-finding queue_ids AND finding ids equal
    synthesize's for the same .panopticon/tools/ fixture."""

    def _report_tool_pairs(self, d, manifest):
        synthesize.synthesize_execute(d, manifest)
        report = runio._load_json(runio._pano(d, "report.json"))
        return {
            (f["fingerprint"], f["id"]) for f in report["findings"] if evidence.is_tool_sourced(f)
        }

    def test_redactable_agent_titles_preserve_the_capped_combined_queue(self):
        # The cap applies BEFORE filtering to tools. An agent's changed title
        # fingerprint can therefore change which tool gets an advisor (#1660).
        for letter in "ABCDEFGH":
            with self.subTest(token=letter):
                agent = {"domain": "SEC", "code": "SEC-A1A", "severity": "HIGH",
                         "title": "credential ghp_" + letter * 36,
                         "category": "credential", "location": {"file": "src/app.py", "line_start": 5}}
                d = self._repo([_result("rule-" + letter, "src/app.py", 1)],
                               agent_findings=[agent])
                manifest = self._manifest(max_verify=1)
                driver_pairs = {(qid, f["id"]) for qid, f in verify_tools._tool_verify_queue(d, manifest)}
                with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                    rc = synthesize_cli.main(["--repo",
                        "--emit-verify-queue", "--max-verify", "1", "--target", d,
                        "--run-dir", runio._pano(d), "--tools-dir", runio._pano(d, "tools"),
                        runio._pano(d, "findings-app-SEC.json")])
                self.assertEqual(0, rc)
                queue = runio._load_json(runio._pano(d, "verify-queue.json"))
                self.assertEqual(1, len(queue["entries"]))
                synth_pairs = {(e["queue_id"], e["finding"]["id"]) for e in queue["entries"]
                               if evidence.is_tool_sourced(e["finding"])}
                self.assertEqual(synth_pairs, driver_pairs)

    def test_the_capped_queue_ranks_a_claim_as_it_is_published_on_both_sides(self):
        """#3878. The cap applies to the combined queue, before it is filtered to the
        scanners' findings. `SEC-A2A` filed LOW is published CRITICAL, so it takes the
        one slot and the scanner's HIGH is cut: in the driver's queue and in
        synthesis's alike. Ranked as the LOW it claimed, the scanner's finding had the
        slot and the claim published CRITICAL was the one cut."""
        agent = {"domain": "SEC", "code": "SEC-A2A", "severity": "LOW", "title": "raised",
                 "category": "injection", "location": {"file": "src/app.py", "line_start": 5}}
        self.assertEqual("CRITICAL", ocrdb.default_severity(ocrdb.load_bundle(), "SEC-A2A"))
        self.assertTrue(ocrdb.severity_range(ocrdb.load_bundle(), "SEC-A2A"))
        for cap, queued, asked in ((1, ["raised"], 0), (None, ["raised", "rule-high"], 1)):
            with self.subTest(cap=cap):
                d = self._repo([_hit("rule-high", "src/app.py", 1, "HIGH")],
                               agent_findings=[agent])
                manifest = self._manifest(**({"max_verify": cap} if cap else {}))
                driver_pairs = {(qid, f["id"])
                                for qid, f in verify_tools._tool_verify_queue(d, manifest)}
                with contextlib.redirect_stdout(io.StringIO()), \
                        contextlib.redirect_stderr(io.StringIO()):
                    rc = synthesize_cli.main(
                        ["--repo", "--emit-verify-queue", *(["--max-verify", str(cap)] if cap else []),
                         "--target", d, "--run-dir", runio._pano(d),
                         "--tools-dir", runio._pano(d, "tools"),
                         runio._pano(d, "findings-app-SEC.json")])
                self.assertEqual(0, rc)
                queue = runio._load_json(runio._pano(d, "verify-queue.json"))
                self.assertEqual(queued, [e["finding"]["title"] for e in queue["entries"]])
                synth_pairs = {(e["queue_id"], e["finding"]["id"]) for e in queue["entries"]
                               if evidence.is_tool_sourced(e["finding"])}
                self.assertEqual(asked, len(driver_pairs))
                self.assertEqual(synth_pairs, driver_pairs)

    def test_queue_ids_and_ids_match_synthesize(self):
        d = self._repo([_result("r1", "src/app.py", 1), _result("r2", "src/app.py", 9)])
        m = self._manifest()
        driver_pairs = {(qid, f["id"]) for qid, f in verify_tools._tool_verify_queue(d, m)}
        self.assertTrue(driver_pairs)  # non-empty
        # queue_id == exported fingerprint, and the finding id round-trips too.
        self.assertEqual(driver_pairs, self._report_tool_pairs(d, m))

    def test_parity_survives_agent_overlap_on_aggregate_group(self):
        # Two hits of ONE rule in ONE file form an aggregate group, and an agent
        # finding sits at the SECOND hit's line. The survivor is the FIRST hit, the
        # lowest line, with or without the agent finding (#3731: an agent's line used
        # to choose it, so a tool-only pipeline kept a different finding id than
        # synthesize did). The driver runs synthesize's full combined pipeline all the
        # same, and the two stay byte-identical.
        d = self._repo(
            [_result("r1", "src/app.py", 1), _result("r1", "src/app.py", 5)],
            agent_findings=[
                {
                    "domain": "SEC",
                    "code": "SEC-A1A",
                    "severity": "LOW",
                    "title": "authz gap",
                    "category": "authz",
                    "location": {"file": "src/app.py", "line_start": 5},
                }
            ],
        )
        m = self._manifest()
        queue = verify_tools._tool_verify_queue(d, m)
        driver_pairs = {(qid, f["id"]) for qid, f in queue}
        self.assertEqual({f["id"] for _q, f in queue}, {"SG-001"})
        self.assertEqual(driver_pairs, self._report_tool_pairs(d, m))

    def test_the_committed_exclude_policy_empties_the_queue_too(self):
        """#1740 fix round 2: the queue must ingest with the SAME exclusions.

        `phases/synthesize.py` passes the committed `exclude_paths:` globs to
        the report's ingest, so a finding under one of them is excluded from
        the report -- while this queue ingested with `exclude_globs=None` and
        queued it anyway, paying an advisor dispatch for a finding the report
        would never carry and breaking the (queue_id, id) identity contract
        this class exists to pin.

        The excluded path is `ops/`, not a fixture corpus: a fixture path is
        dropped by the corpus prune in standard mode regardless, which would
        make the assertion vacuous.
        """
        d = self._repo([_result("r1", "src/app.py", 1),
                        _result("r2", "ops/deploy.py", 3)])
        os.makedirs(os.path.join(d, "ops"), exist_ok=True)
        with open(os.path.join(d, "ops", "deploy.py"), "w") as fh:
            fh.write("import os\nx = 1\n")
        m = self._manifest()
        # Non-vacuity: with no committed policy BOTH findings queue.
        self.assertEqual(
            {f["location"]["file"] for _q, f in verify_tools._tool_verify_queue(d, m)},
            {"src/app.py", "ops/deploy.py"})
        with open(os.path.join(d, "panopticon.yml"), "w", encoding="utf-8") as fh:
            fh.write("version: 1\nexclude_paths:\n  - 'ops/**'\n")
        queue = verify_tools._tool_verify_queue(d, m)
        self.assertEqual({f["location"]["file"] for _q, f in queue}, {"src/app.py"})
        # ... and the queue still equals what synthesize's own ingest reports.
        self.assertEqual({(qid, f["id"]) for qid, f in queue},
                         self._report_tool_pairs(d, m))

    def test_empty_queue_when_tools_did_not_run(self):
        d = self._repo([_result("r1", "src/app.py", 1)])
        runio._write_json(runio._pano(d, "tools-ran.json"), {"ran": False, "run_id": RUN_ID})
        self.assertEqual(verify_tools._tool_verify_queue(d, self._manifest()), [])

    def test_a_selected_but_unproduced_stale_capture_never_reaches_the_queue(self):
        d = self._repo([_result("r1", "src/app.py", 1)])
        runio._write_json(
            runio._pano(d, "tools-manifest.json"),
            {"schema_version": 1, "run_id": RUN_ID,
             "selected": ["semgrep"], "produced": [],
             "missing": ["semgrep"], "outputs": []},
        )
        self.assertEqual(verify_tools._tool_verify_queue(d, self._manifest()), [])


class TestToolVerifyDispatch(_ToolVerifyBase):
    def test_entry_is_return_persist_advisor(self):
        d = self._repo([_result("r1", "src/app.py", 1, level="note")])
        m = self._manifest()
        qid, _f = verify_tools._tool_verify_queue(d, m)[0]
        with self._bundle():
            result = verify.verify_execute(d, m)
        self.assertEqual((result.checkpoint, result.group), ("verify", "tools"))
        entry = runio._load_json(runio._pano(d, "dispatch-request.json"))["entries"][0]
        self.assertEqual(entry["agent"], "panopticon-advisor")  # advisor.md shell
        self.assertTrue(entry["enforced"])
        self.assertEqual(entry["delivery"], "return_json")  # host persists
        self.assertEqual(os.path.basename(entry["out_file"]), f"{qid}.json")
        self.assertEqual(
            os.path.dirname(entry["out_file"]), os.path.abspath(runio._pano(d, "verdicts"))
        )
        self.assertEqual(entry["out_file"], os.path.abspath(entry["out_file"]))
        self.assertIn("Repo root:", entry["prompt"])  # advisor root pin

    def test_tool_advisor_carries_no_preamble_whatever_the_guard(self):
        # Guards against a builder that composes the return-persist preamble
        # itself instead of taking it from `requests.delivery()` -- advisor.md
        # grants no Write, so the helper never hands one back, and a preamble
        # here can only have been hand-rolled.
        d = self._repo([_result("r1", "src/app.py", 1, level="note")])
        m = self._manifest()
        write_host_evidence(d, {hosts.TOOL_POLICY_ENFORCED: hosts.PROVEN,
                                hosts.ARTIFACT_WRITE_GUARD: hosts.REFUTED})
        with self._bundle():
            verify.verify_execute(d, m)
        entry = runio._load_json(runio._pano(d, "dispatch-request.json"))["entries"][0]
        self.assertNotIn("DELIVERY: return-persist", entry["prompt"])

    def test_tool_advisor_entry_binds_the_resolved_model(self):
        d = self._repo([_result("r1", "src/app.py", 1, level="note")])
        m = self._manifest()
        with self._bundle(), \
             mock.patch.object(model_resolver, "resolve_model",
                               return_value={"model": "SENTINEL-TOOL-ADVISOR"}) as rm:
            verify.verify_execute(d, m)
        entry = runio._load_json(runio._pano(d, "dispatch-request.json"))["entries"][0]
        self.assertEqual("SENTINEL-TOOL-ADVISOR", entry["model"])
        rm.assert_any_call(m.get("host", "claude"), "advisor")

    def test_tool_advisor_entry_is_scoped_to_its_originating_cell(self):
        e = self._tool_entry()
        self.assertEqual("panopticon-entry: " + e["id"], e["marker"])
        self.assertTrue(e["prompt"].startswith(e["marker"] + "\n"))
        located = os.path.abspath(os.path.join(self.root, self.tool_finding_file))
        self.assertIn(located, e["scope"]["files"])
        self.assertEqual([], e["scope"]["dirs"])
        # M5 (#3411): the builder grants no extra read; the one the dispatch adds is its own prompt.
        self.assertEqual([e["prompt_file"]], e["scope"]["reads"])

    def test_generic_host_unenforced_entry(self):
        d = self._repo([_result("r1", "src/app.py", 1, level="note")])
        m = self._manifest()
        m["host"] = "generic"
        with self._bundle():
            verify.verify_execute(d, m)
        entry = runio._load_json(runio._pano(d, "dispatch-request.json"))["entries"][0]
        self.assertIsNone(entry["agent"])
        self.assertFalse(entry["enforced"])

    def test_tool_verify_queue_respects_max_verify_cap(self):
        results = [_result(f"r{i}", f"src/app{i}.py", i, level="warning") for i in range(10)]
        d = self._repo(results)
        m = self._manifest()
        m["flags"] = {"max_verify": 3}
        queue = verify_tools._tool_verify_queue(d, m)
        # #run7 TST-G3F: 10 distinct tool results, no agent findings, cap 3 ->
        # the queue is EXACTLY 3. assertLessEqual passed vacuously on 0/1/2 too.
        self.assertEqual(len(queue), 3)

    def test_default_uncapped_so_tool_findings_are_not_starved(self):
        # #18: with no max_verify in the manifest, the tool-verify queue must be
        # UNCAPPED -- parity with synthesize's --max-verify default of None, not a
        # hardcoded 100. run-7: the 100 default (on the COMBINED queue, filtered to
        # tool-sourced only afterward) let findings crowd out tool findings, so 30
        # of 36 never got an advisor and tool_confirmed:0 was an artifact. 101 tool
        # findings, no cap -> all 101 queue; the old 100 default would drop one.
        results = [_result("r%d" % i, "src/app%d.py" % i, i + 1, level="warning")
                   for i in range(101)]
        d = self._repo(results)
        m = self._manifest()                       # no max_verify flag
        self.assertNotIn("max_verify", m["flags"])
        queue = verify_tools._tool_verify_queue(d, m)
        self.assertEqual(len(queue), 101)          # old hardcoded 100 would truncate


class TestToolVerifyEndToEnd(_ToolVerifyBase):
    """The money test: without a verdict a tool finding forces INCONCLUSIVE
    (pre-fix behavior, now reachable only WITHOUT a verdict); with a CONFIRMED
    verdict from the driver's tool-advisor it reaches tool_confirmed and does NOT
    force INCONCLUSIVE."""

    def _persist(self, out_file, verdict, finding_id):
        with open(out_file, "w") as fh:
            json.dump(
                {"finding_id": finding_id, "verdict": verdict, "reasoning": "adjudicated"}, fh
            )

    def test_no_verdict_leaves_tool_finding_unanswered_inconclusive(self):
        d = self._repo([_result("r1", "src/app.py", 1, level="note")])
        m = self._manifest()
        with self._bundle():
            result = verify.verify_execute(d, m)
            self.assertEqual(result.checkpoint, "verify")
            self.assertFalse(verify.verify_done(d, m))  # verdict owed
        synthesize.synthesize_execute(d, m)
        report = runio._load_json(runio._pano(d, "report.json"))
        self.assertEqual(report["summary"]["gate"], "INCONCLUSIVE")
        self.assertEqual(report["meta"]["coverage"]["verdicts"]["unanswered"], 1)

    def test_confirmed_verdict_reaches_tool_confirmed_no_inconclusive(self):
        d = self._repo([_result("r1", "src/app.py", 1, level="note")])
        m = self._manifest()
        qid, finding = verify_tools._tool_verify_queue(d, m)[0]
        with self._bundle():
            verify.verify_execute(d, m)
        entry = runio._load_json(runio._pano(d, "dispatch-request.json"))["entries"][0]
        # simulate the host persisting the advisor's RETURNED verdict JSON
        self._persist(entry["out_file"], "CONFIRMED", finding["id"])
        with self._bundle():
            self.assertTrue(verify.verify_done(d, m))
            self.assertEqual(verify.verify_execute(d, m).kind, "advanced")
        synthesize.synthesize_execute(d, m)
        report = runio._load_json(runio._pano(d, "report.json"))
        tf = next(f for f in report["findings"] if evidence.is_tool_sourced(f))
        self.assertEqual(tf["evidence"]["status"], "tool_confirmed")
        self.assertNotEqual(report["summary"]["gate"], "INCONCLUSIVE")
        self.assertEqual(report["meta"]["coverage"]["verdicts"]["unanswered"], 0)
        self.assertEqual(report["meta"]["coverage"]["tool_axis"]["confirmed"], 1)
        self.assertEqual(qid + ".json", os.path.basename(entry["out_file"]))


class TestToolVerifyResume(_ToolVerifyBase):
    def test_existing_verdict_not_redispatched_and_verify_done_waits(self):
        d = self._repo(
            [
                _result("r1", "src/app.py", 1, level="note"),
                _result("r2", "app/db.py", 2, level="note"),
            ]
        )
        m = self._manifest()
        queue = verify_tools._tool_verify_queue(d, m)
        self.assertEqual(len(queue), 2)
        self.assertFalse(verify.verify_done(d, m))  # both owed

        # answer exactly one
        qid0, f0 = queue[0]
        os.makedirs(runio._pano(d, "verdicts"), exist_ok=True)
        with open(verify_tools._tool_verdict_out_file(d, qid0), "w") as fh:
            json.dump(
                {"finding_id": f0["id"], "verdict": "REJECTED", "reasoning": "not reachable"}, fh
            )
        self.assertFalse(verify.verify_done(d, m))  # one still owed

        # re-dispatch names ONLY the still-undone entry
        with self._bundle():
            result = verify.verify_execute(d, m)
        self.assertEqual(result.checkpoint, "verify")
        outs = [
            os.path.basename(e["out_file"])
            for e in runio._load_json(runio._pano(d, "dispatch-request.json"))["entries"]
        ]
        self.assertEqual(outs, [f"{queue[1][0]}.json"])
        self.assertNotIn(f"{qid0}.json", outs)

        # answer the second -> verify phase drains
        qid1, f1 = queue[1]
        with open(verify_tools._tool_verdict_out_file(d, qid1), "w") as fh:
            json.dump(
                {"finding_id": f1["id"], "verdict": "CONFIRMED", "reasoning": "reachable"}, fh
            )
        self.assertTrue(verify.verify_done(d, m))
        with self._bundle():
            self.assertEqual(verify.verify_execute(d, m).kind, "advanced")

    def test_a_tool_return_that_never_lands_is_dispatched_at_most_three_times(self):
        """#3185 (M2): the tool round had no budget -- a verdict never written, or
        garbled, re-dispatched forever. It is charged at dispatch now; at the cap
        the item is done and its finding stays unanswered (tool_axis.unanswered).

        #3740: each round here is a dispatch that was LAUNCHED, which the loop records
        (`budget.handouts_ended`). The same entry emitted again with no launch between
        is one dispatch, and is charged once: `TestAReEntryChargesNothing`."""
        for shape in ("never written", "garbled"):
            with self.subTest(shape=shape):
                d = self._repo([_result("r1", "src/app.py", 1, level="note")])
                m = self._manifest()
                qid, _f = verify_tools._tool_verify_queue(d, m)[0]
                dispatches = 0
                with self._bundle():
                    for _ in range(10):
                        result = verify.verify_execute(d, m)
                        if result.kind != "checkpoint":
                            break
                        dispatches += 1
                        if shape == "garbled":
                            os.makedirs(runio._pano(d, "verdicts"), exist_ok=True)
                            with open(verify_tools._tool_verdict_out_file(d, qid), "w") as fh:
                                fh.write("{ not valid json")
                        budget.handouts_ended(
                            d, runio._load_json(runio._pano(d, "dispatch-request.json"))["entries"])
                self.assertEqual(3, dispatches)
                self.assertEqual("advanced", result.kind)
                self.assertTrue(verify.verify_done(d, m))
                self.assertFalse(verify_tools._tool_verdict_done(d, qid))

    def test_a_verdict_echoing_another_finding_is_not_done_and_is_redispatched(self):
        # #3235: the done-check read only the verdict word, so a reply naming the wrong finding read
        # as done, was never retried, and synthesize then refused it as unbound.
        d = self._repo([_result("r1", "src/app.py", 1, level="note")])
        m = self._manifest()
        qid, finding = verify_tools._tool_verify_queue(d, m)[0]
        os.makedirs(runio._pano(d, "verdicts"), exist_ok=True)
        for echoed in ("someone-else", None):
            with self.subTest(echoed=echoed):
                with open(verify_tools._tool_verdict_out_file(d, qid), "w") as fh:
                    json.dump({"finding_id": echoed, "verdict": "CONFIRMED"}, fh)
                self.assertFalse(verify_tools._tool_verdict_done(d, qid, finding))
                self.assertFalse(verify.verify_done(d, m))
        with self._bundle():
            result = verify.verify_execute(d, m)
        self.assertEqual("checkpoint", result.kind)
        entry = runio._load_json(runio._pano(d, "dispatch-request.json"))["entries"][0]
        self.assertEqual(str(finding["id"]), entry["finding_id"])

    def test_persist_refuses_a_tool_reply_for_another_finding(self):
        d = self._repo([_result("r1", "src/app.py", 1, level="note")])
        m = self._manifest()
        _qid, finding = verify_tools._tool_verify_queue(d, m)[0]
        with self._bundle():
            verify.verify_execute(d, m)
        entry = runio._load_json(runio._pano(d, "dispatch-request.json"))["entries"][0]
        ok, reason = persist.accepts(entry, {"finding_id": "someone-else", "verdict": "CONFIRMED"})
        self.assertFalse(ok)
        self.assertIn("finding_id", reason)
        self.assertEqual((True, ""), persist.accepts(
            entry, {"finding_id": finding["id"], "verdict": "CONFIRMED"}))
        legacy = {k: v for k, v in entry.items() if k != "finding_id"}
        self.assertTrue(persist.accepts(legacy, {"finding_id": "x", "verdict": "CONFIRMED"})[0])

    def test_a_mislabelled_reply_every_round_exhausts_and_stays_inconclusive(self):
        d = self._repo([_result("r1", "src/app.py", 1, level="note")])
        m = self._manifest()
        qid, _f = verify_tools._tool_verify_queue(d, m)[0]
        dispatches = 0
        with self._bundle():
            for _ in range(10):
                result = verify.verify_execute(d, m)
                if result.kind != "checkpoint":
                    break
                dispatches += 1
                os.makedirs(runio._pano(d, "verdicts"), exist_ok=True)
                with open(verify_tools._tool_verdict_out_file(d, qid), "w") as fh:
                    json.dump({"finding_id": "someone-else", "verdict": "CONFIRMED"}, fh)
        self.assertEqual(3, dispatches)
        self.assertTrue(verify.verify_done(d, m))
        synthesize.synthesize_execute(d, m)
        report = runio._load_json(runio._pano(d, "report.json"))
        self.assertEqual("INCONCLUSIVE", report["summary"]["gate"])
        self.assertEqual(1, report["meta"]["coverage"]["verdicts"]["unanswered"])

    def test_garbled_verdict_is_not_done(self):
        d = self._repo([_result("r1", "src/app.py", 1, level="note")])
        m = self._manifest()
        qid, _f = verify_tools._tool_verify_queue(d, m)[0]
        os.makedirs(runio._pano(d, "verdicts"), exist_ok=True)
        with open(verify_tools._tool_verdict_out_file(d, qid), "w") as fh:
            fh.write("{ not valid json")
        self.assertFalse(verify_tools._tool_verdict_done(d, qid))
        self.assertFalse(verify.verify_done(d, m))


class TestSynthesizeFixtureParityWiring(_ToolVerifyBase):
    """synthesize_execute must ingest the SAME tool set the tool-verify queue
    does -- so it forwards --include-fixtures exactly when _tool_verify_queue
    keeps fixtures."""

    def _cmd_for(self, manifest):
        captured = {}

        def fake_run(cmd, **kw):
            # synthesize_execute is not the only child it spawns any more -- it
            # also runs collect_usage.py first (#calibration-1), which has no
            # --out. Select the synthesize invocation explicitly rather than
            # assuming the phase spawns exactly one child.
            if not any("synthesize.py" in str(a) for a in cmd):
                return mock.Mock(returncode=0, stdout="", stderr="")
            captured["cmd"] = cmd
            with open(_out_path(cmd), "w") as fh:
                json.dump({"findings": [], "summary": {"gate": "PASS"}}, fh)
            return mock.Mock(returncode=0, stdout="", stderr="")

        d = self._repo([_result("r1", "src/app.py", 1)])
        with mock.patch("scripts.phases.child._run_child", side_effect=fake_run):
            synthesize.synthesize_execute(d, manifest)
        return captured["cmd"]

    def test_out_path_missing_flag_raises_clear_error(self):
        cmd = ["synthesize", "--foo", "bar"]
        with self.assertRaises(AssertionError) as ctx:
            _out_path(cmd)
        self.assertIn("--out not found", str(ctx.exception))
        self.assertIn(repr(cmd), str(ctx.exception))

    def test_redteam_omits_include_fixtures(self):
        # #1055: redteam no longer auto-forwards --include-fixtures. The
        # tool-finding fixture prune is now keyed on the explicit flag alone;
        # fixture CONTENT injection-hunting stays a review-panel job.
        m = self._manifest()
        m["security_mode"] = "redteam"
        self.assertNotIn("--include-fixtures", self._cmd_for(m))

    def test_flag_forwards_include_fixtures(self):
        m = self._manifest()
        m["flags"]["include_fixtures"] = True
        self.assertIn("--include-fixtures", self._cmd_for(m))

    def test_standard_omits_include_fixtures(self):
        self.assertNotIn("--include-fixtures", self._cmd_for(self._manifest()))


class TestRedteamFixtureDecouple(_ToolVerifyBase):
    """#1055: redteam no longer auto-includes fixture-corpus TOOL findings.
    Decoupling redteam from the tool-finding include stops the verify budget
    being spent re-rejecting designed-vulnerable fixture CVEs (e.g. TR-010 on
    vulnerable-rust/Cargo.lock). Fixture CONTENT injection-hunting stays a
    review-panel job (groups.yml routing); --include-fixtures remains the
    explicit opt-in for tool coverage of fixtures."""

    _FIXTURE_URI = "tests/fixtures/vulnerable-rust/Cargo.lock"

    def _redteam(self, **flags):
        m = self._manifest(**flags)
        m["security_mode"] = "redteam"
        return m

    def _queue_uris(self, manifest):
        d = self._repo([_result("rust-cve", self._FIXTURE_URI, 1)])
        queue = verify_tools._tool_verify_queue(d, manifest)
        return [f.get("location", {}).get("file") for _q, f in queue]

    def test_tools_include_fixtures_false_for_redteam_without_flag(self):
        self.assertFalse(verify_tools._tools_include_fixtures(self._redteam()))

    def test_tools_include_fixtures_true_only_with_explicit_flag(self):
        self.assertTrue(verify_tools._tools_include_fixtures(self._redteam(include_fixtures=True)))

    def test_redteam_prunes_fixture_finding_from_verify_queue(self):
        self.assertNotIn(self._FIXTURE_URI, self._queue_uris(self._redteam()))

    def test_explicit_flag_keeps_fixture_finding_in_redteam_queue(self):
        self.assertIn(self._FIXTURE_URI, self._queue_uris(self._redteam(include_fixtures=True)))


if __name__ == "__main__":
    unittest.main()


class TestMaxVerifyIsReachable(unittest.TestCase):
    """AGT-679033153 (AGT-E1B): the tool-verify cap existed but no real driver
    run could reach it. `max_verify` was absent from run_manifest._FLAG_KEYS and
    from driver._cli_flags, and build_manifest filters flags down to _FLAG_KEYS
    -- so manifest['flags'].get('max_verify') was None BY CONSTRUCTION in every
    CLI invocation. Only a hand-built test manifest could exercise it.

    Under --security redteam the target is adversarial by definition and can be
    engineered to maximize tool noise, so an unreachable cap is the wrong
    default posture. The DEFAULT stays uncapped (#18: capping starved tool
    findings); what changes is that an operator can now set it.
    """

    def test_the_flag_exists_on_driver_run(self):
        import scripts.driver as driver
        args = driver.build_parser().parse_args(["run", ".", "--max-verify", "7"])
        self.assertEqual(args.max_verify, 7)

    def test_cli_flags_carries_it(self):
        import scripts.driver as driver
        args = driver.build_parser().parse_args(["run", ".", "--max-verify", "7"])
        self.assertEqual(driver._cli_flags(args).get("max_verify"), 7)

    def test_it_survives_the_manifest_flag_filter(self):
        import scripts.run_manifest as run_manifest
        self.assertIn("max_verify", run_manifest._FLAG_KEYS)

    def test_omitting_it_stays_uncapped(self):
        # #18 again: the default must not start capping tool findings.
        import scripts.driver as driver
        args = driver.build_parser().parse_args(["run", "."])
        self.assertIsNone(driver._cli_flags(args).get("max_verify"))

    def test_a_negative_cap_is_refused_rather_than_silently_uncapping(self):
        import scripts.driver as driver
        with self.assertRaises(SystemExit):
            driver.build_parser().parse_args(["run", ".", "--max-verify", "-1"])


class TestTheToolVerifyQueueCarriesTheRunsMode(_ToolVerifyBase):
    """The independent tool-verify round adjudicates what the report carries,
    so it ingests under the RUN's mode (#1839 fix round 1 §B): a `# nosemgrep`'d
    finding is honoured under standard and queued under redteam, or the two
    halves disagree about which findings exist."""

    def _queued(self, security_mode):
        suppressed = _result("nosemd", "src/app.py", 1)
        suppressed["suppressions"] = [{"kind": "inSource"}]
        root = self._repo([suppressed, _result("plain", "src/app.py", 2)])
        manifest = self._manifest()
        manifest["security_mode"] = security_mode
        queue = verify_tools._tool_verify_queue(root, manifest)
        return sorted(f["category"] for _qid, f in queue)

    def test_standard_honours_the_comment(self):
        self.assertEqual(["plain"], self._queued("standard"))

    def test_redteam_queues_the_suppressed_finding(self):
        self.assertEqual(["nosemd", "plain"], self._queued("redteam"))

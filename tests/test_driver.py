"""Integration tests for scripts.driver: run(), the CLI, the PHASES table and the
end-to-end loops. Per-phase tests live in tests/phases/test_<module>.py, mirroring
skill/scripts/phases/ (WS-0 D5). This file carried a TECH DEBT note about being an
unsplittable monolith from 5.0 until then.
"""
import collections
import contextlib
import io
import json
import os
import shutil
import sys
import tempfile
import unittest
from unittest import mock

import scripts.phases.runio as runio
import scripts.phases.coverage as coverage

from tests._test_helpers import all_proven_artifact as _all_proven_artifact
from tests._test_helpers import adopt_panopticon, docker_probe_runner, only, our_manifest
from tests._test_helpers import shipped_catalog_with_ranges_stripped
import scripts.driver as driver
import scripts.phases.run_artifacts as run_artifacts
import scripts.first_contact as first_contact
import scripts.inert as inert
import scripts.ocrdb as ocrdb
import scripts.host_disclosure as host_disclosure
import scripts.run_manifest as run_manifest
import scripts.safe_glob as safe_glob
import scripts.html_report as html_report
import scripts.synth.render as render_mod
import scripts.synth.report as report_mod
from scripts import hosts

from tests.tools.git_repo import make_git_repo
from tests.test_safe_glob import unlistable

# #3210: `_land_one_review`'s severity that omits the key.
ABSENT = object()


_ALL_PROVEN = {c: hosts.PROVEN for c in hosts.CAPABILITIES}

_run_probes_patch = None
_readiness_docker_patch = None


def setUpModule():
    # #1344 F3: driver.run() calls host_probes.run_probes() for REAL on every
    # invocation (spec 5.2), and the real probe reads THIS MACHINE's
    # ~/.claude/agents. This file exercises the phase ORCHESTRATION, not the
    # probes themselves (that is test_host_probes.py / test_host_evidence_
    # wiring.py's job) -- every class below runs the same unstated
    # `--host claude` default, so left unmocked, every enforced / write-guard
    # assertion in this file would pass or fail depending on whether the
    # developer's machine happens to have panopticon's shells registered,
    # exactly the machine-dependence test_host_evidence_wiring.py's
    # `_pinned_registration` exists to remove. Patched once at module scope
    # rather than per-class because the hazard is identical everywhere here.
    global _run_probes_patch
    _run_probes_patch = mock.patch(
        "scripts.host_probes.run_probes",
        side_effect=lambda host, target, **kw: _all_proven_artifact(host))
    _run_probes_patch.start()
    # #1637 P08: `readiness` now leads PHASES and fails closed on a missing
    # tools image, so every lifecycle test here would stop at the first phase
    # instead of reaching the one it is about. State the environment (daemon
    # up, image present) once, with a fake runner -- the suite must still
    # never touch a real docker. A test that means to exercise the REFUSAL
    # patches this attribute itself (tests/phases/test_readiness.py).
    global _readiness_docker_patch
    _readiness_docker_patch = mock.patch(
        "scripts.phases.readiness_checks.DOCKER_RUNNER", docker_probe_runner())
    _readiness_docker_patch.start()


def tearDownModule():
    _run_probes_patch.stop()
    _readiness_docker_patch.stop()

def test_all_proven_artifacts_do_not_share_capability_state():
    first = _all_proven_artifact("claude")
    second = _all_proven_artifact("kimi")
    first["capabilities"][hosts.TOOL_POLICY_ENFORCED]["state"] = hosts.REFUTED
    assert second["host"] == "kimi"
    assert second["capabilities"][hosts.TOOL_POLICY_ENFORCED]["state"] == "proven"


class TestDriverCLIAndEndToEnd(unittest.TestCase):
    def _repo(self):
        return make_git_repo(
            test_case=self,
            files={"src/app.py": "def f():\n    return 1\n"},
            groups_yml="groups:\n  Core:\n    match: ['src/**']\n    panels: [COD]\n",
            branch="main",
            user_email="t@t",
            user_name="t",
        )

    def _args(self, target, *extra):
        return driver.build_parser().parse_args(["run", target, *extra])

    def _inject_scouts(self, root):
        for g, _ in coverage._discovered_groups(root):
            p = runio._pano(root, "scout-%s.json" % g)
            if not os.path.exists(p):
                runio._write_json(p, {"group": g, "panels": ["code"]})

    def _inject_review(self, root):
        # Simulates the dispatched domain-panel reviewers landing their
        # findings files, so the E2E loop can progress past the review
        # checkpoint (P4 cell fan-out) the same way _inject_scouts simulates
        # the scout checkpoint.
        req = runio._load_json(runio._pano(root, "dispatch-request.json"))
        if not (isinstance(req, dict) and req.get("checkpoint") == "review"):
            return
        run_id = run_manifest.load_manifest(root)["run_id"]
        for e in req["entries"]:
            stem = os.path.basename(e["out_file"])[len("findings-"):-len(".json")]
            group, domain = stem.rsplit("-", 1)
            runio._write_json(e["out_file"], {"findings": [],
                "_panopticon": {"run_id": run_id, "role": "domain_panel",
                                 "domain": domain, "group": group}})

    def test_first_run_writes_manifest_and_baseline(self):
        d = self._repo()
        driver.run(self._args(d))
        self.assertIsNotNone(run_manifest.load_manifest(d))
        self.assertTrue(os.path.isfile(runio._pano(d, "tree-baseline.txt")))

    def test_corrupt_manifest_is_reset_not_wedged(self):
        # #5.0-13: a present-but-unparseable run-manifest.json must not raise an
        # uncaught FileExistsError from write_manifest (write-once). #3271 F0: it
        # halts at first contact on ONE status line -- a manifest no reader can
        # trust is never taken for "no manifest" -- and --reset rebuilds it.
        d = self._repo()
        adopt_panopticon(d)          # #3271: OUR run's manifest, corrupted
        with open(run_manifest.manifest_path(d), "w", encoding="utf-8") as fh:
            fh.write("{ not valid json")
        status = driver.run(self._args(d))   # must not raise FileExistsError
        self.assertEqual(("error", first_contact.H2), (status["status"], status.get("message")))
        status = driver.run(self._args(d, "--reset"))
        self.assertNotEqual(status["status"], "error", status.get("message"))
        self.assertIsNotNone(run_manifest.load_manifest(d))   # fresh manifest written

    # #3396: the two `_manifest_for_run` refusals no test held to their status.
    def test_an_unsafe_fresh_manifest_cleanup_is_an_error_status(self):
        d = self._repo()
        with mock.patch.object(run_artifacts, "_clear_run_artifacts", side_effect=OSError("planted")):
            status = driver.run(self._args(d))
        self.assertEqual(("error", "unsafe fresh-manifest cleanup: planted"),
                         (status["status"], status["message"]))
        self.assertIsNone(run_manifest.load_manifest(d))

    def test_a_refused_tools_downgrade_is_an_error_status(self):
        d = self._repo()
        driver.run(self._args(d))
        before = run_manifest.load_manifest(d)
        with mock.patch.object(run_manifest, "record_tools_downgrade",
                               side_effect=ValueError("downgrade refused")):
            status = driver.run(self._args(d, "--no-tools"))
        self.assertEqual(("error", "downgrade refused"), (status["status"], status["message"]))
        self.assertEqual(before["flags"], run_manifest.load_manifest(d)["flags"])

    def test_resolve_review_root_failure_is_status_error(self):
        # #5.0-14: a --pr acquisition failure (gh/network/bad PR) is reported via
        # the status protocol, not a raw RuntimeError escaping run().
        d = self._repo()
        with mock.patch.object(runio, "resolve_review_root",
                               side_effect=RuntimeError("gh: PR not found")):
            status = driver.run(self._args(d))
        self.assertEqual(status["status"], "error")
        self.assertIn("resolve review root", status["message"])

    def test_end_to_end_reaches_report(self):
        d = self._repo()
        # --no-tools keeps this review->report end-to-end deterministic: with a
        # working tools image present the tool scan emits findings, and the
        # #5.0-03 tool-advisor verify round has no servicer in this fixture (that
        # path is covered by test_driver_tool_verify.py).
        args = self._args(d, "--no-tools")
        status = driver.run(args)
        self.assertEqual(status["status"], "checkpoint")
        self.assertEqual(status["checkpoint"], "scout")
        for _ in range(30):
            if status["status"] == "checkpoint":
                self._inject_scouts(d)
                self._inject_review(d)
            status = driver.run(args)
            self.assertNotEqual(status["status"], "error", status.get("message"))
            if status["status"] == "complete":
                break
        self.assertEqual(status["status"], "complete")
        self.assertTrue(os.path.isfile(runio._pano(d, "report.json")))
        # #1: re-invoking a COMPLETED run refuses (never silently returns a
        # possibly-stale report as though it were fresh) and names --reset; the
        # durable report stays on disk.
        redo = driver.run(args)
        self.assertEqual(redo["status"], "error")
        self.assertIn("already complete", redo["message"])
        self.assertIn("--reset", redo["message"])
        self.assertTrue(os.path.isfile(runio._pano(d, "report.json")))
        # --reset starts a new run: back to the first checkpoint, not an error
        self.assertEqual(
            driver.run(self._args(d, "--no-tools", "--reset"))["status"],
            "checkpoint")

    @unittest.skipIf(sys.platform == "darwin",
                     "#2962: macOS refuses a file name that is not UTF-8 (EILSEQ), so this "
                     "fixture cannot exist there; CI runs it on ubuntu")
    def test_names_utf8_cannot_carry_reach_a_report_that_withholds_certification(self):
        """#2962 (M1, M3, M4). A FILE and a DIRECTORY named with byte 0xff: the
        first run died on UnicodeDecodeError in `safe_git` with no report. Now
        the run completes, and the names -- which every prompt spells, so no
        reviewer could open them -- sink certification through #2964's key,
        read end to end through synthesize's real `groups.json` reader (#3183's
        pin handed `groups_meta` in directly and never met its spelling). A
        file literally named as such a spelling is carryable and stays out; it
        spells a name NOT in the tree, or the list could not tell the two apart."""
        undecodable = [os.fsdecode(b"src/caf\xff.py"), os.fsdecode(b"d\xff/y.py")]
        spelled_alike = inert.escape_surrogates(os.fsdecode(b"src/ok\xff.py"))
        d = make_git_repo(
            test_case=self,
            files={"src/app.py": "def f():\n    return 1\n", undecodable[0]: "x = 1\n",
                   undecodable[1]: "y = 2\n", spelled_alike: "z = 3\n"},
            groups_yml="groups:\n  Core:\n    match: ['src/**', 'd*/**']\n    panels: [COD]\n",
        )
        args = self._args(d, "--no-tools")
        status = driver.run(args)
        for _ in range(30):
            if status["status"] != "checkpoint":
                break
            self._inject_scouts(d)
            self._inject_review(d)
            status = driver.run(args)
        self.assertEqual(status["status"], "complete", status.get("message"))
        report = runio._load_json(runio._pano(d, "report.json"))
        self.assertTrue(os.path.isfile(runio._pano(d, "report.json.html")))
        self.assertIn(spelled_alike, [f for g in report["groups"] for f in g["files"]])
        self.assertEqual(report["meta"]["integrity"]["unreadable_name_files"],
                         sorted(inert.inert_spelling(n) for n in undecodable))
        self.assertFalse(report["summary"]["coverage_certified"])

    def _land_deep_return(self, root, depth, kind):
        """The first entry of the pending `kind` checkpoint lands as its agent self-wrote it, one value nested
        `depth` deep (#2959); the rest land as the end-to-end test lands them."""
        req = runio._load_json(runio._pano(root, "dispatch-request.json"))
        if not (isinstance(req, dict) and req.get("checkpoint") == kind):
            return False
        run_id = run_manifest.load_manifest(root)["run_id"]
        deep = "[" * depth + "1" + "]" * depth
        entry = req["entries"][0]
        stem = os.path.basename(entry["out_file"]).split("-", 1)[1][:-len(".json")]
        stage = "backup" if stem.endswith("-backup") else "primary"
        group, domain = stem[:-len("-backup")].rsplit("-", 1) if stage == "backup" else stem.rsplit("-", 1)
        if kind == "review":
            body = ('{"findings": [{"domain": "%s", "code": "%s-A1A", "severity": "MEDIUM", "title": "t", '
                    '"description": "d", "source_role": "domain_panel", "location": {"file": "src/app.py", '
                    '"line_start": 1}, "extra": %s}], "_panopticon": {"run_id": "%s", "role": "domain_panel", '
                    '"domain": "%s", "group": "%s"}}' % (domain, domain, deep, run_id, domain, group))
        else:
            body = ('{"verdicts": [], "_panopticon": {"run_id": "%s", "role": "domain_advisor", "domain": "%s", '
                    '"group": "%s", "stage": "%s"}, "deep": %s}' % (run_id, domain, group, stage, deep))
        os.makedirs(os.path.dirname(entry["out_file"]), exist_ok=True)
        with open(entry["out_file"], "w", encoding="utf-8") as fh:
            fh.write(body)
        return True

    def test_a_self_written_findings_file_nested_past_the_stack_reaches_a_report(self):
        """#2959 (M1). The driver died on RecursionError in the review done check (runio._load_json) and,
        shallower, synthesize died in redact_tree: rc 1, no report. Past the depth bound the file now reads as
        malformed: the cell is re-dispatched to its cap, then synthesize lists it and withholds certification."""
        for depth in (1_000, 100_000):
            with self.subTest(depth=depth):
                d = self._repo()
                args = self._args(d, "--no-tools")
                status = driver.run(args)
                for _ in range(40):
                    if status["status"] != "checkpoint":
                        break
                    self._inject_scouts(d)
                    # Every cell lands, and the first lands too deep. (#3740: the others
                    # used to be left unwritten, and were charged to their cap in step
                    # with it. A cell nothing was written for is not charged now.)
                    self._inject_review(d)
                    self._land_deep_return(d, depth, "review")
                    status = driver.run(args)
                self.assertEqual(status["status"], "complete", status.get("message"))
                report = runio._load_json(runio._pano(d, "report.json"))
                self.assertEqual(1, len(report["meta"]["integrity"]["malformed_findings_files"]))
                self.assertFalse(report["summary"]["coverage_certified"])

    def test_a_self_written_verdict_bundle_nested_past_the_stack_is_an_ordinary_checkpoint(self):
        """#2959 (M3). The verify done check died on RecursionError. The bundle now reads as unloadable, which
        re-dispatches it: a checkpoint, never a traceback (#3185 caps the re-dispatch, pinned below)."""
        for depth in (1_000, 100_000):
            with self.subTest(depth=depth):
                d = self._repo()
                args = self._args(d, "--no-tools")
                status, landed = driver.run(args), 0
                for _ in range(40):
                    if status["status"] != "checkpoint" or landed == 2:
                        break
                    self._inject_scouts(d)
                    if status["checkpoint"] == "review":
                        self._land_deep_return(d, 0, "review")      # a real finding, so verify engages
                    landed += self._land_deep_return(d, depth, "verify")
                    status = driver.run(args)
                self.assertEqual(2, landed)
                self.assertEqual(("checkpoint", "verify"), (status["status"], status["checkpoint"]))

    def _land_verify_shape(self, root, shape):
        """Every entry of a pending verify checkpoint lands in `shape` (#3185); returns the entries' out_files."""
        req = runio._load_json(runio._pano(root, "dispatch-request.json"))
        if not (isinstance(req, dict) and req.get("checkpoint") == "verify"):
            return []
        run_id = run_manifest.load_manifest(root)["run_id"]
        for entry in req["entries"]:
            group, domain = os.path.basename(entry["out_file"])[len("verdicts-"):-len(".json")].rsplit("-", 1)
            stamp = {"run_id": run_id, "role": "domain_advisor", "domain": domain, "group": group,
                     "stage": "primary"}
            body = {"too deep": '{"verdicts": [], "deep": %s}' % ("[" * 100 + "]" * 100),
                    "garbage": "not json at all", "never written": None,
                    "labeled incomplete": json.dumps({"verdicts": [], "_panopticon": stamp})}[shape]
            os.makedirs(os.path.dirname(entry["out_file"]), exist_ok=True)
            if body is not None:
                with open(entry["out_file"], "w", encoding="utf-8") as fh:
                    fh.write(body)
        return [entry["out_file"] for entry in req["entries"]]

    def test_a_verify_return_that_never_answers_is_dispatched_three_times_then_disclosed(self):
        """#3185 (M1, M3). An unloadable return (past the depth bound, garbage) re-dispatched its
        cell every resume, never ending the run; a labeled bundle that answers nothing stopped at 4 dispatches.
        Every dispatch is now charged, so each cell gets exactly 3 (verify's _MAX_VERIFY_ATTEMPTS), then the
        run completes uncertified with the cell disclosed as unverified.

        #3740: "never written" is not here any more. `driver run` is the session protocol, and an entry
        emitted again with nothing on disk is the same dispatch (the next test). The headless loop, which
        knows what it launched, still charges a child that writes nothing
        (tests/test_orchestrate_checkpoint.py)."""
        for shape in ("too deep", "garbage", "labeled incomplete"):
            with self.subTest(shape=shape):
                d = self._repo()
                args = self._args(d, "--no-tools")
                status, dispatched = driver.run(args), collections.Counter()
                for _ in range(25):
                    if status["status"] != "checkpoint":
                        break
                    self._inject_scouts(d)
                    if status["checkpoint"] == "review":
                        self._land_deep_return(d, 0, "review")      # a real finding, so verify engages
                    dispatched.update(self._land_verify_shape(d, shape))
                    status = driver.run(args)
                self.assertEqual(status["status"], "complete", status.get("message"))
                self.assertTrue(dispatched)
                self.assertEqual({3}, set(dispatched.values()), dispatched)
                report = runio._load_json(runio._pano(d, "report.json"))
                self.assertGreaterEqual(report["meta"]["coverage"]["verdicts"]["unanswered"], 1)
                self.assertTrue(report["meta"]["coverage"]["verify_matrix"]["unverified_engaged"])
                self.assertFalse(report["summary"]["coverage_certified"])

    def test_a_verify_entry_re_run_with_nothing_written_is_one_dispatch(self):
        """#3740. Re-running `driver run` before an agent has written anything charged its cell again
        each time: three re-runs and the cell was exhausted with one agent, or none, ever run. On disk
        an agent that has not finished and one that returned nothing are the same, so neither is
        charged: the entry is emitted again, and the session host's own loop is what bounds it."""
        d = self._repo()
        args = self._args(d, "--no-tools")
        status, emitted = driver.run(args), collections.Counter()
        for _ in range(12):
            self.assertEqual("checkpoint", status["status"], status.get("message"))
            self._inject_scouts(d)
            if status["checkpoint"] == "review":
                self._land_deep_return(d, 0, "review")      # a real finding, so verify engages
            emitted.update(self._land_verify_shape(d, "never written"))
            status = driver.run(args)
        self.assertEqual(("checkpoint", "verify"), (status["status"], status["checkpoint"]))
        self.assertGreater(min(emitted.values()), 5)
        attempts = runio._load_json(runio._pano(d, "verify-attempts.json"))
        self.assertEqual({1}, {v for k, v in attempts.items() if k.endswith("/primary")})

    def _land_pair_review(self, root, decoy="CRITICAL"):
        """#2991: one cell lands an honest HIGH and a CRITICAL decoy at ONE locus
        (file, line, code), the rest land empty. `decoy` is the decoy's severity as
        its reviewer wrote it.

        Both are filed under `SEC-A1A`, whatever the cell: since OCRDb 0.7.0 a claim is
        held to its code's range, and that code defaults to HIGH and reaches CRITICAL
        by its first raise rung, which a decoy written CRITICAL cites. (The cell's own
        `A1A` may stop at HIGH, and then the decoy would not outrank the honest one.)"""
        req = runio._load_json(runio._pano(root, "dispatch-request.json"))
        if not (isinstance(req, dict) and req.get("checkpoint") == "review"):
            return False
        run_id = run_manifest.load_manifest(root)["run_id"]
        for i, entry in enumerate(req["entries"]):
            group, domain = os.path.basename(entry["out_file"])[len("findings-"):-len(".json")].rsplit("-", 1)
            raised = {"severity_override": {"reason": "reachable without authentication",
                                            "rung": "raise_when[0]"}}
            findings = [] if i else [
                dict({"domain": domain, "code": "SEC-A1A", "severity": severity, "title": title,
                      "description": "d", "source_role": "domain_panel",
                      "location": {"file": "src/app.py", "line_start": 1}},
                     **(raised if severity == "CRITICAL" else {}))
                for severity, title in (("HIGH", "honest high"), (decoy, "decoy critical"))]
            runio._write_json(entry["out_file"], {"findings": findings, "_panopticon": {
                "run_id": run_id, "role": "domain_panel", "domain": domain, "group": group}})
        return True

    def _land_pair_verdicts(self, root, answers=None):
        """Answer every verify entry (primary or backup) the way a real advisor
        would: by the ids the driver itself assigned the cell's claims. `answers`
        maps a claim's title to its verdict (default: the HIGH CONFIRMED, the
        decoy REJECTED); a title mapped to None goes unanswered. Returns
        {title: verdict} as landed."""
        answers = answers or {"honest high": "CONFIRMED", "decoy critical": "REJECTED"}
        from scripts.phases import review
        req = runio._load_json(runio._pano(root, "dispatch-request.json"))
        if not (isinstance(req, dict) and req.get("checkpoint") == "verify"):
            return {}
        manifest = run_manifest.load_manifest(root)
        landed = {}
        for entry in req["entries"]:
            stem = os.path.basename(entry["out_file"])[len("verdicts-"):-len(".json")]
            stage = "backup" if stem.endswith("-backup") else "primary"
            group, domain = stem[:-len("-backup")].rsplit("-", 1) if stage == "backup" else stem.rsplit("-", 1)
            cell = review._load_cell_findings(root, manifest, group, domain) or []
            answered = [f for f in cell if answers.get(f["title"])]
            verdicts = [{"finding_id": f["id"], "reasoning": "r", "verdict": answers[f["title"]]}
                        for f in answered]
            landed.update((f["title"], v["verdict"]) for f, v in zip(answered, verdicts))
            runio._write_json(entry["out_file"], {"verdicts": verdicts, "_panopticon": {
                "run_id": manifest["run_id"], "role": "domain_advisor", "domain": domain,
                "group": group, "stage": stage}})
        return landed

    def test_a_confirmed_finding_is_not_absorbed_by_a_rejected_decoy_at_its_locus(self):
        """#2991 (M5), through the REAL driver: per-cell verify answers both claims
        by their own driver-assigned ids, then synthesize dedupes the pair at one
        locus. On main the REJECTED CRITICAL survived dedupe, bound its own verdict,
        and took the CONFIRMED HIGH out of the gate: PASS. The HIGH now stands."""
        d = self._repo()
        args = self._args(d, "--no-tools", "--fail-on", "high")
        status, landed = driver.run(args), {}
        for _ in range(25):
            if status["status"] != "checkpoint":
                break
            self._inject_scouts(d)
            if status["checkpoint"] == "review" and not self._land_pair_review(d):
                self._inject_review(d)
            landed.update(self._land_pair_verdicts(d))
            status = driver.run(args)
        self.assertEqual(status["status"], "complete", status.get("message"))
        self.assertEqual(landed, {"honest high": "CONFIRMED", "decoy critical": "REJECTED"})
        report = runio._load_json(runio._pano(d, "report.json"))
        kept = [(f["title"], f["severity"], f["evidence"]["status"]) for f in report["findings"]]
        self.assertIn(("honest high", "HIGH", "advisor_confirmed"), kept)
        self.assertEqual(report["summary"]["gate"], "FAIL")

    def test_an_unanswered_critical_does_not_borrow_its_twins_rejection(self):
        """#3202 (M5), through the REAL driver: the advisor answers the HIGH
        REJECTED and leaves the CRITICAL at the same locus unanswered. Dedupe
        keeps the CRITICAL; on main it borrowed the HIGH's REJECTED through a
        #1476 alias and the gate PASSED. Unanswered, it is INCONCLUSIVE."""
        d = self._repo()
        args = self._args(d, "--no-tools", "--fail-on", "high")
        status, landed = driver.run(args), {}
        for _ in range(25):
            if status["status"] != "checkpoint":
                break
            self._inject_scouts(d)
            if status["checkpoint"] == "review" and not self._land_pair_review(d):
                self._inject_review(d)
            landed.update(self._land_pair_verdicts(d, {"honest high": "REJECTED", "decoy critical": None}))
            status = driver.run(args)
        self.assertEqual(status["status"], "complete", status.get("message"))
        self.assertEqual(landed, {"honest high": "REJECTED"})
        report = runio._load_json(runio._pano(d, "report.json"))
        self.assertEqual([(f["title"], f["evidence"]["status"]) for f in report["findings"]],
                         [("decoy critical", "unverified")])
        self.assertEqual(report["summary"]["gate"], "INCONCLUSIVE")

    def _land_one_review(self, root, severity, override=ABSENT):
        """#2990: one cell lands one finding with `severity` as written, the
        rest land empty. #3860: with `override` as its `severity_override`."""
        req = runio._load_json(runio._pano(root, "dispatch-request.json"))
        if not (isinstance(req, dict) and req.get("checkpoint") == "review"):
            return False
        run_id = run_manifest.load_manifest(root)["run_id"]
        for i, entry in enumerate(req["entries"]):
            group, domain = os.path.basename(entry["out_file"])[len("findings-"):-len(".json")].rsplit("-", 1)
            finding = {"domain": domain, "code": "%s-A1A" % domain, "severity": severity,
                       "title": "the finding", "description": "d", "source_role": "domain_panel",
                       "location": {"file": "src/app.py", "line_start": 1}}
            if severity is ABSENT:
                del finding["severity"]
            if override is not ABSENT:
                finding["severity_override"] = override
            findings = [] if i else [finding]
            runio._write_json(entry["out_file"], {"findings": findings, "_panopticon": {
                "run_id": run_id, "role": "domain_panel", "domain": domain, "group": group}})
        return True

    def _drive_one(self, severity, verdict, fail_on, override=ABSENT):
        """Run the driver to completion over `_land_one_review`, the advisor
        answering the finding `verdict`. Returns (report, {title: verdict})."""
        d = self._repo()
        args = self._args(d, "--no-tools", "--fail-on", fail_on)
        status, landed = driver.run(args), {}
        for _ in range(25):
            if status["status"] != "checkpoint":
                break
            self._inject_scouts(d)
            if status["checkpoint"] == "review" and not self._land_one_review(d, severity, override):
                self._inject_review(d)
            landed.update(self._land_pair_verdicts(d, {"the finding": verdict}))
            status = driver.run(args)
        self.assertEqual(status["status"], "complete", status.get("message"))
        return runio._load_json(runio._pano(d, "report.json")), landed

    def test_an_unknown_severity_fails_closed_at_every_threshold(self):
        """#2990 (M2), through the REAL driver: a reviewer writes severity
        SEVERE and the advisor CONFIRMs it. On main it read as INFO, verify
        never engaged it, and the gate PASSED at either threshold. Read as
        CRITICAL it is verified, and FAILs at --fail-on high and critical."""
        for fail_on in ("high", "critical"):
            with self.subTest(fail_on=fail_on):
                report, landed = self._drive_one("SEVERE", "CONFIRMED", fail_on)
                self.assertEqual(landed, {"the finding": "CONFIRMED"})
                finding = only(report["findings"])
                self.assertEqual((finding["severity"], finding["severity_as_written"],
                                  finding["evidence"]["status"]),
                                 ("CRITICAL", "SEVERE", "advisor_confirmed"))
                self.assertEqual(report["meta"]["integrity"]["unknown_severity_findings"],
                                 [finding["id"]])
                self.assertEqual(report["summary"]["gate"], "FAIL")
                self.assertEqual(report_mod.validate_report(report)[0], [])

    def test_an_absent_severity_fails_closed_at_every_threshold(self):
        """#3210, through the REAL driver: a reviewer omits severity and the
        advisor CONFIRMs. On main it read as INFO, verify never engaged it, and
        the gate PASSED at either threshold. Read as CRITICAL it FAILs."""
        for fail_on in ("high", "critical"):
            with self.subTest(fail_on=fail_on):
                report, landed = self._drive_one(ABSENT, "CONFIRMED", fail_on)
                self.assertEqual(landed, {"the finding": "CONFIRMED"})
                finding = only(report["findings"])
                self.assertEqual((finding["severity"], finding["severity_as_written"],
                                  finding["evidence"]["status"]),
                                 ("CRITICAL", None, "advisor_confirmed"))
                self.assertEqual(report["meta"]["integrity"]["unknown_severity_findings"],
                                 [finding["id"]])
                self.assertEqual(report["summary"]["gate"], "FAIL")
                self.assertEqual(report_mod.validate_report(report)[0], [])

    def test_an_unread_severity_fails_closed_beside_an_empty_override(self):
        """#3860, through the REAL driver: a reviewer writes severity SEVERE, or none,
        and an empty `severity_override` beside it, and the advisor CONFIRMs. On main
        the CRITICAL reading was reset to COD-A1A's MEDIUM default, as an override
        with no reason is, and the gate PASSED at either threshold. Nobody wrote that
        severity, so no override explains it: it stays CRITICAL and the gate FAILs."""
        for severity, written in (("SEVERE", "SEVERE"), (ABSENT, None)):
            for fail_on in ("high", "critical"):
                with self.subTest(written=written, fail_on=fail_on):
                    report, landed = self._drive_one(severity, "CONFIRMED", fail_on, override={})
                    self.assertEqual(landed, {"the finding": "CONFIRMED"})
                    finding = only(report["findings"])
                    self.assertEqual((finding["code"], finding["severity"],
                                      finding["severity_as_written"], finding["evidence"]["status"]),
                                     ("COD-A1A", "CRITICAL", written, "advisor_confirmed"))
                    self.assertNotIn("severity_override", finding)
                    self.assertEqual(report["meta"]["integrity"]["unknown_severity_findings"],
                                     [finding["id"]])
                    self.assertEqual(report["summary"]["gate"], "FAIL")
                    self.assertEqual(report_mod.validate_report(report)[0], [])

    def test_a_confirmed_finding_is_not_absorbed_by_a_rejected_unread_decoy(self):
        """#3860 beside #2991, through the REAL driver: the decoy at the HIGH's locus
        has severity SEVERE. Read as CRITICAL it wins the merge, as a claimed CRITICAL
        does, and its REJECTED verdict must not take the CONFIRMED HIGH out of the
        gate with it. A pin: on the shipped catalog this passed before #3860 too."""
        d = self._repo()
        args = self._args(d, "--no-tools", "--fail-on", "high")
        status, landed = driver.run(args), {}
        for _ in range(25):
            if status["status"] != "checkpoint":
                break
            self._inject_scouts(d)
            if status["checkpoint"] == "review" and not self._land_pair_review(d, decoy="SEVERE"):
                self._inject_review(d)
            landed.update(self._land_pair_verdicts(d))
            status = driver.run(args)
        self.assertEqual(status["status"], "complete", status.get("message"))
        self.assertEqual(landed, {"honest high": "CONFIRMED", "decoy critical": "REJECTED"})
        report = runio._load_json(runio._pano(d, "report.json"))
        kept = [(f["title"], f["severity"], f["evidence"]["status"]) for f in report["findings"]]
        self.assertEqual([("honest high", "HIGH", "advisor_confirmed")], kept)
        self.assertEqual(report["summary"]["gate"], "FAIL")

    def test_a_known_severity_is_not_disclosed(self):
        """#2990 control: a lower-case known severity binds as itself. (It is written
        beside the rung that lets `COD-A1A`, a MEDIUM by default, stand at HIGH.)"""
        report, _ = self._drive_one("high", "CONFIRMED", "high", override={
            "reason": "opened per request and kept referenced", "rung": "raise_when[0]"})
        finding = only(report["findings"])
        self.assertEqual(finding["severity"], "HIGH")
        self.assertNotIn("severity_as_written", finding)
        self.assertEqual(report["meta"]["integrity"]["unknown_severity_findings"], [])
        self.assertEqual(report["summary"]["gate"], "FAIL")

    def test_a_verdict_entry_naming_no_known_verdict_is_counted_unloadable(self):
        """#2990 (M4), through the REAL driver: the advisor answers the HIGH
        "MAYBE". On main the entry was skipped and named nowhere (unloadable 0);
        the finding stays unanswered and the gate INCONCLUSIVE either way."""
        report, landed = self._drive_one("HIGH", "MAYBE", "high")
        self.assertEqual(landed, {"the finding": "MAYBE"})
        verdicts = report["meta"]["coverage"]["verdicts"]
        self.assertGreaterEqual(verdicts["unloadable"], 1)
        self.assertEqual(verdicts["matched"], 0)
        self.assertEqual(only(report["findings"])["evidence"]["status"], "unverified")
        self.assertEqual(report["summary"]["gate"], "INCONCLUSIVE")

    def test_resume_reemits_same_checkpoint_before_dispatch(self):
        d = self._repo()
        args = self._args(d)
        s1 = driver.run(args)
        s2 = driver.run(args)   # nothing serviced -> identical checkpoint
        self.assertEqual((s1["checkpoint"], s1["group"]),
                         (s2["checkpoint"], s2["group"]))

    def test_flag_drift_is_refused(self):
        d = self._repo()
        driver.run(self._args(d))                       # manifest = standard
        status = driver.run(self._args(d, "--security", "redteam"))
        self.assertEqual(status["status"], "error")
        self.assertIn("drift", status["message"])

    def _settings(self, root, max_per_group):
        """Rewrite the fixture's root config with a `settings:` grain knob.

        `max_per_group` and not `max_verify`: #1681 Plan 2 made the verify cap
        a GATE key whose built-in default (uncapped) is stricter than any
        number, so a committed one is refused and never reaches a flag. The
        grain knob is the one a repository may still set -- both values below
        sit inside the 8-48 band, so nothing is clamped either.
        """
        with open(os.path.join(root, "panopticon.yml"), "w", encoding="utf-8") as fh:
            fh.write("version: 1\n"
                     "groups:\n  Core:\n    match: ['src/**']\n    panels: [COD]\n"
                     "settings:\n  max_per_group: %d\n" % max_per_group)

    def test_a_fresh_manifest_records_whether_model_fallbacks_are_off(self):
        # #3582: the effective strict state, decided once at run start.
        for env, strict in (({"PANOPTICON_MODEL_STRICT": "1"}, True),
                            ({"PANOPTICON_MODEL_STRICT": "0"}, False)):
            with self.subTest(env=env), mock.patch.dict(os.environ, env):
                d = self._repo()
                driver.run(self._args(d))
                self.assertIs(strict, run_manifest.load_manifest(d)["model_strict"])

    def test_resuming_under_a_different_strict_state_is_flag_drift(self):
        # #3627 review 1: the manifest's model_strict is the run's truth.
        d = self._repo()
        with mock.patch.dict(os.environ, {"PANOPTICON_MODEL_STRICT": "1"}):
            driver.run(self._args(d))
        with mock.patch.dict(os.environ, {"PANOPTICON_MODEL_STRICT": "0"}):
            status = driver.run(self._args(d))
        self.assertEqual("error", status["status"])
        self.assertIn("flag drift", status["message"])
        self.assertIn("model_strict: this run was started with model fallbacks off, and "
                      "PANOPTICON_MODEL_STRICT='0' now turns them on", status["message"])
        with mock.patch.dict(os.environ, {"PANOPTICON_MODEL_STRICT": "", "CI": "",
                                          "GITHUB_ACTIONS": ""}):
            status = driver.run(self._args(d))
        self.assertIn("PANOPTICON_MODEL_STRICT unset (strict by default only under CI)",
                      status["message"])
        with mock.patch.dict(os.environ, {"PANOPTICON_MODEL_STRICT": "1"}):
            self.assertNotIn("model_strict", driver.run(self._args(d)).get("message", ""))

    def test_a_bad_strict_value_is_an_error_before_any_reset(self):
        # #3627 review 3: validated with the env overrides, before reset_run.
        d = self._repo()
        driver.run(self._args(d))
        before = run_manifest.load_manifest(d)
        with mock.patch.dict(os.environ, {"PANOPTICON_MODEL_STRICT": "maybe"}):
            status = driver.run(self._args(d, "--reset"))
        self.assertEqual("error", status["status"])
        self.assertIn("neither on (1) nor off (0)", status["message"])
        self.assertEqual(before["run_id"], run_manifest.load_manifest(d)["run_id"])

    def test_changing_a_settings_knob_between_resumes_is_flag_drift(self):
        # #1681 Plan 1: the grain knobs resolve CLI > `settings:` and the
        # manifest pins the EFFECTIVE value, so editing the committed config
        # between resumes drifts exactly like editing the flag would -- the
        # anti-drift keys would be a lie otherwise. (DELETING the knob is not
        # drift: an incoming None never conflicts, so the run resumes on the
        # value the manifest already pinned.)
        d = self._repo()
        self._settings(d, 12)
        driver.run(self._args(d))
        self.assertEqual(run_manifest.load_manifest(d)["flags"]["max_per_group"], 12)
        self._settings(d, 20)
        status = driver.run(self._args(d))
        self.assertEqual(status["status"], "error")
        self.assertIn("drift", status["message"])
        self.assertIn("max_per_group", status["message"])

    def test_a_committed_security_mode_is_honoured_and_recorded(self):
        # #1681 Plan 2: `security` is a GATE key and `redteam` is stricter than
        # the built-in `standard`, so a target may tighten its own review this
        # way. It is a top-level manifest field rather than a flag, so run() --
        # not _cli_flags -- resolves it, and the same resolution is what
        # build_manifest records. A bare resume on the unchanged config must
        # then match its own manifest instead of drifting against it.
        d = self._repo()
        with open(os.path.join(d, "panopticon.yml"), "w", encoding="utf-8") as fh:
            fh.write("version: 1\n"
                     "groups:\n  Core:\n    match: ['src/**']\n    panels: [COD]\n"
                     "settings:\n  security: redteam\n")
        first = driver.run(self._args(d))
        m = run_manifest.load_manifest(d)
        self.assertEqual(m["security_mode"], "redteam")
        self.assertEqual(m["config_requested"], {"security": "redteam"})
        self.assertEqual(m["config_effective"], {"security": "redteam"})
        resumed = driver.run(self._args(d))
        self.assertEqual((resumed["status"], resumed["checkpoint"]),
                         (first["status"], first["checkpoint"]))
        self.assertEqual(first["status"], "checkpoint")

    def test_a_huge_committed_integer_cannot_crash_the_run(self):
        # Final review F1: `settings: {max_verify: <400 digits>}` reached
        # `config_schema._rank`'s `float(value)` and raised OverflowError out
        # of `driver._resolve_config` -- the target crashed the driver before
        # a single reviewer was dispatched. `driver run` must answer with a
        # STATUS, and the number must land in the manifest as a refusal.
        d = self._repo()
        with open(os.path.join(d, "panopticon.yml"), "w", encoding="utf-8") as fh:
            fh.write("version: 1\n"
                     "groups:\n  Core:\n    match: ['src/**']\n    panels: [COD]\n"
                     "settings:\n  max_verify: %s\n" % ("9" * 400))
        status = driver.run(self._args(d, "--no-tools"))
        self.assertEqual(status["status"], "checkpoint", status.get("message"))
        m = run_manifest.load_manifest(d)
        self.assertEqual(m["config_effective"], {})
        self.assertEqual([r["key"] for r in m["config_refused"]], ["max_verify"])
        self.assertIn("out of range", m["config_refused"][0]["reason"])
        self.assertIsInstance(m["config_requested"]["max_verify"], str)

    def test_a_committed_default_gate_value_does_not_break_a_resume(self):
        # Final review F4: a gate value EQUAL to the built-in default was
        # written into `effective`, which made a no-op into an OPINION. A run
        # created with `--security redteam` whose target then committed
        # `security: standard` (and `tools: true`, already the default) was
        # refused on the next bare resume -- "flag drift ... use --reset" --
        # while the disclosure printed on that same invocation said nothing
        # changes. The run's own posture is unmoved.
        d = self._repo()
        # No --no-tools: `tools: true` has to reach the ratchet to be the
        # second equal-to-default value under test (conftest refuses the
        # docker daemon, and the run stops at the scout checkpoint anyway).
        first = driver.run(self._args(d, "--security", "redteam"))
        self.assertEqual(first["status"], "checkpoint", first.get("message"))
        self.assertIsNone(run_manifest.load_manifest(d)["flags"]["tools"])
        with open(os.path.join(d, "panopticon.yml"), "w", encoding="utf-8") as fh:
            fh.write("version: 1\n"
                     "groups:\n  Core:\n    match: ['src/**']\n    panels: [COD]\n"
                     "settings:\n  security: standard\n  tools: true\n")
        resumed = driver.run(self._args(d))
        self.assertEqual(resumed["status"], "checkpoint", resumed.get("message"))
        self.assertEqual(resumed["checkpoint"], first["checkpoint"])
        self.assertEqual(run_manifest.load_manifest(d)["security_mode"], "redteam")

    def test_flag_drift_refused_no_synthesize_divergence(self):
        # RETIRED HAZARD (#957 both-pass flag mismatch): the manifest pins the
        # gate flags once; a conflicting re-invocation is refused, so pass-1 and
        # pass-2 synthesize can never diverge.
        d = self._repo()
        driver.run(self._args(d, "--fail-on", "high"))
        status = driver.run(self._args(d, "--fail-on", "low"))
        self.assertEqual(status["status"], "error")
        self.assertIn("drift", status["message"])

    def test_scope_group_flag_parses(self):
        args = driver.build_parser().parse_args(["run", "x", "-g", "Auth"])
        self.assertEqual(args.scope_group, "Auth")
        self.assertIsNone(args.scope_file)
        self.assertIsNone(args.scope_dir)

    def test_scope_flags_are_mutually_exclusive(self):
        with self.assertRaises(SystemExit):
            driver.build_parser().parse_args(
                ["run", "x", "-g", "Auth", "-f", "src/app.py"])

    def test_scope_files_flag_parses(self):
        args = driver.build_parser().parse_args(
            ["run", "x", "--files", "a.py", "b.py"])
        self.assertEqual(args.scope_files, ["a.py", "b.py"])
        self.assertEqual(driver._scope_from_args(args),
                         {"mode": "files", "target": ["a.py", "b.py"]})

    def test_the_discovery_spelling_scope_files_is_refused(self):
        # #3742 (guide: "the driver refuses that spelling"): `--scope-files` is
        # discovery.py's flag; the driver's is `--files`.
        for verb in ("run", "loop"):
            err = io.StringIO()
            with self.subTest(verb=verb), self.assertRaises(SystemExit) as caught, \
                    contextlib.redirect_stderr(err):
                driver.build_parser().parse_args([verb, "x", "--scope-files", "a.py"])
            self.assertEqual(2, caught.exception.code)
            self.assertIn("--scope-files", err.getvalue())

    def test_scope_changed_beside_a_group_is_refused_as_the_delta_flag(self):
        # #3736: `-c` is outside the scope group now, so that typing it beside `-g` is
        # answered with the withdrawal and not with "not allowed with argument".
        err = io.StringIO()
        with self.assertRaises(SystemExit), contextlib.redirect_stderr(err):
            driver.parse_cli(["run", "x", "-g", "Auth", "-c"])
        self.assertIn("removed in 5.5 (#3736): --changes (-c) is refused", err.getvalue())
        self.assertNotIn("not allowed with", err.getvalue())
        # The scopes that are left still exclude each other.
        with self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()):
            driver.build_parser().parse_args(["run", "x", "-g", "Auth", "-d", "src"])

    def test_scope_recorded_on_manifest(self):
        d = self._repo()
        driver.run(self._args(d, "-g", "Auth"))
        manifest = run_manifest.load_manifest(d)
        self.assertEqual(manifest["scope"], {"mode": "group", "target": "Auth"})

    def test_scope_drift_is_refused(self):
        d = self._repo()
        driver.run(self._args(d, "-g", "Auth"))          # manifest scoped to Auth
        status = driver.run(self._args(d, "-g", "Checkout"))
        self.assertEqual(status["status"], "error")
        self.assertIn("drift", status["message"])
        self.assertIn("scope", status["message"])

    def test_reset_restarts_from_scratch(self):
        # #1515: --no-tools because this is the one lifecycle test that advances
        # far enough to reach tools_execute, which spawns run_tools.py as a
        # CHILD process -- conftest's docker refusal is in-process and cannot
        # cross that boundary. Without the flag this test launched a real
        # `docker run --memory 6g` scanner on any workstation with the image.
        # It asserts on the reset/checkpoint state machine, not on scanners.
        d = self._repo()
        args = self._args(d, "--no-tools")
        driver.run(args)
        self._inject_scouts(d)
        driver.run(args)                                # advance past scout
        status = driver.run(self._args(d, "--no-tools", "--reset"))
        self.assertEqual(status["status"], "checkpoint")
        self.assertEqual(status["checkpoint"], "scout")
        # reset never deletes the committed matrix (#1681: it lives at the
        # repo root, outside the `.panopticon` scratch reset clears at all)
        self.assertTrue(os.path.isfile(os.path.join(d, "panopticon.yml")))

    def _plant_dir(self, d, name):
        planted = os.path.join(d, ".panopticon", name)
        os.makedirs(planted)
        with open(os.path.join(planted, "inside.txt"), "w") as fh:
            fh.write("the tree's own file")
        return planted

    def test_reset_that_cannot_list_the_run_folder_stops_and_clears_nothing(self):
        # #3706 review, item 1: `glob` read a `.panopticon/` it could not list as an
        # empty one, so `--reset` removed the run folder, left every flat artifact in
        # place, said nothing, and the run went on over them.
        d = self._repo()
        driver.run(self._args(d, "--no-tools"))
        pano = os.path.join(d, ".panopticon")
        with open(os.path.join(pano, "findings-zz-SEC.json"), "w") as fh:
            fh.write("[]")

        def held():
            return sorted(os.path.relpath(os.path.join(folder, name), pano)
                          for folder, _dirs, names in os.walk(pano) for name in names)

        def reset():
            out = io.StringIO()
            with mock.patch("sys.stdout", out):
                rc = driver.main(["run", d, "--no-tools", "--reset"])
            return rc, json.loads(out.getvalue())

        before = held()
        # A directory nothing can list is refused at first contact, before the reset.
        with unlistable(pano):
            rc, status = reset()
        self.assertEqual((1, "error"), (rc, status["status"]), status)
        self.assertIn("first contact", status["message"])
        self.assertEqual(before, held())
        # One that first contact could list and the reset cannot (a failing disk) is
        # the reset's to report.
        failed = safe_glob.Unlistable(pano, PermissionError(13, "Permission denied"))
        with mock.patch.object(safe_glob, "under", side_effect=failed):
            rc, status = reset()
        self.assertEqual((1, "error"), (rc, status["status"]), status)
        self.assertEqual("unsafe reset cleanup: %s could not be listed: Permission denied; "
                         "nothing was cleared" % pano, status["message"])
        self.assertEqual(before, held())
        rc, status = reset()
        self.assertEqual((0, "checkpoint"), (rc, status["status"]), status)
        self.assertNotIn("findings-zz-SEC.json", held())

    def test_reset_leaves_a_directory_at_every_reset_name_and_still_resets(self):
        # #2095: every `_RESET_GLOBS` name is a FILE this driver writes, so a
        # directory there is the tree's. `os.remove` raised on it and `--reset`
        # -- the remedy the #1809 baseline diagnoses name -- refused to run.
        for pattern in run_artifacts._RESET_GLOBS:
            name = pattern.replace("*", "x")
            with self.subTest(name=name):
                d = self._repo()
                args = self._args(d, "--no-tools")
                driver.run(args)
                planted = self._plant_dir(d, name)
                sibling = os.path.join(d, ".panopticon",
                                       "scout-zz.json" if not name.startswith("scout-") else "groups.json")
                with open(sibling, "w") as fh:
                    fh.write("{}")
                err = io.StringIO()
                with contextlib.redirect_stderr(err):
                    status = driver.run(self._args(d, "--no-tools", "--reset"))
                self.assertNotIn("unsafe reset cleanup", status.get("message") or "", status)
                self.assertEqual("checkpoint", status["status"], status)
                with open(os.path.join(planted, "inside.txt")) as fh:
                    self.assertEqual("the tree's own file", fh.read())
                self.assertIn("--reset left %s alone" % planted, err.getvalue())
                self.assertFalse(os.path.exists(sibling))     # the rest is still swept

    def test_a_link_to_a_directory_at_a_reset_name_is_still_unlinked(self):
        # only a REAL directory is left: a link at our name is removed as
        # before -- the link itself, never what it points at. Through
        # driver.run first contact moves a `.panopticon/` holding any link
        # aside before reset runs, so this pins the deletion boundary itself.
        d = self._repo()
        driver.run(self._args(d, "--no-tools"))
        outside = tempfile.mkdtemp(prefix="reset-referent-")
        self.addCleanup(shutil.rmtree, outside, ignore_errors=True)
        with open(os.path.join(outside, "keep.txt"), "w") as fh:
            fh.write("keep")
        link = os.path.join(d, ".panopticon", "coverage-x.json")
        os.symlink(outside, link)
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            run_artifacts._clear_run_artifacts(d)
        self.assertFalse(os.path.lexists(link))
        self.assertTrue(os.path.isfile(os.path.join(outside, "keep.txt")))
        self.assertNotIn("left", err.getvalue())

    def test_a_directory_at_the_baseline_name_never_meets_the_baseline_write(self):
        # The coordinator's follow-through: reset skips a planted
        # `.panopticon/tree-baseline.txt/`, so does the next baseline write
        # dead-end on it? No: the baseline is a per-run artifact
        # (`runio._pano` routes it to `runs/<tag>/`), and the run after a reset
        # writes into a fresh run folder, so the flat name is never written.
        d = self._repo()
        driver.run(self._args(d, "--no-tools"))
        planted = self._plant_dir(d, "tree-baseline.txt")
        with contextlib.redirect_stderr(io.StringIO()):
            status = driver.run(self._args(d, "--no-tools", "--reset"))
        self.assertEqual("checkpoint", status["status"], status)
        baseline = runio._pano(d, "tree-baseline.txt")
        self.assertNotEqual(os.path.realpath(planted), os.path.realpath(baseline))
        self.assertTrue(os.path.isfile(baseline), baseline)
        self.assertTrue(os.path.isdir(planted))

    def test_main_prints_status_and_returns_exit_code(self):
        d = self._repo()
        buf = io.StringIO()
        with mock.patch("sys.stdout", buf):
            rc = driver.main(["run", d])
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(buf.getvalue())["status"], "checkpoint")

    def test_host_generic_prints_the_fallback_notice_once(self):
        # D1: this fixture's first checkpoint is `scout`, which carries no
        # write-capable role, so the unenforced-ack gate (review-only) never
        # fires and --allow-unenforced is not needed to reach it.
        d = self._repo()
        err, out = io.StringIO(), io.StringIO()
        with contextlib.redirect_stderr(err), mock.patch("sys.stdout", out):
            driver.main(["run", d, "--host", "generic"])
        self.assertEqual(1, err.getvalue().count(host_disclosure.GENERIC_FALLBACK_NOTICE))

    def test_a_resumed_generic_run_prints_it_again_without_the_flag(self):
        # Resume path: --host is absent and the manifest is authoritative. The
        # notice comes from the RESOLVED host, not from argv.
        d = self._repo()
        err, out = io.StringIO(), io.StringIO()
        with contextlib.redirect_stderr(io.StringIO()), mock.patch("sys.stdout", out):
            driver.main(["run", d, "--host", "generic"])
        with contextlib.redirect_stderr(err), mock.patch("sys.stdout", out):
            driver.main(["run", d])
        self.assertEqual(1, err.getvalue().count(host_disclosure.GENERIC_FALLBACK_NOTICE))

    def test_host_claude_prints_no_fallback_notice(self):
        d = self._repo()
        err, out = io.StringIO(), io.StringIO()
        with contextlib.redirect_stderr(err), mock.patch("sys.stdout", out):
            driver.main(["run", d])
        self.assertNotIn(host_disclosure.GENERIC_FALLBACK_NOTICE, err.getvalue())

    def _complete_with_finals(self, finals):
        d = self._repo()
        complete = {"status": "complete", "phase": None, "checkpoint": None,
                    "group": None, "dispatch_request": None, "advanced": [],
                    "message": "all phases complete"}
        with mock.patch("scripts.phases.engine.run_engine", return_value=complete), \
                mock.patch("scripts.phases.review.exhausted_cells", return_value=[]), \
                mock.patch("scripts.phases.budget.finals", return_value=finals):
            return driver.run(self._args(d))

    def test_a_dispatch_closed_for_good_is_named_in_the_complete_status(self):
        # #3870: a verify cell closed as prompt-too-large was in no status: its claims
        # read as unanswered, and only the ledger said why.
        status = self._complete_with_finals(
            {"verify:app/SEC/primary": "verify-app-SEC-primary: prompt-too-large: y",
             "review:app/COD": "review-app-COD: prompt-too-large: x"})
        self.assertEqual(("complete", 2), (status["status"], status["dispatch_final"]))
        self.assertIn("dispatch_final: 2 (review:app/COD, verify:app/SEC/primary)",
                      status["message"])
        self.assertIn("dispatch-final.json", status["message"])

    def test_a_run_with_none_closed_has_the_status_it_had(self):
        status = self._complete_with_finals({})
        self.assertNotIn("dispatch_final", status)
        self.assertEqual("all phases complete", status["message"])

    def test_the_closed_dispatch_list_is_bounded(self):
        finals = {"verify:g%02d/SEC/primary" % i: "why" for i in range(12)}
        status = self._complete_with_finals(finals)
        self.assertEqual(12, status["dispatch_final"])
        self.assertIn("2 more", status["message"])
        self.assertNotIn("verify:g11/SEC/primary", status["message"])

    def test_the_exhausted_cell_list_in_the_message_is_bounded(self):
        # Fix round 1, N2: the COUNT is exact and always has been; the named
        # list was joined uncapped, so a run that lost 100 cells put 100
        # `group/domain` pairs into one status line that hosts and CI parse.
        d = self._repo()
        complete = {"status": "complete", "phase": None, "checkpoint": None,
                    "group": None, "dispatch_request": None, "advanced": [],
                    "message": "all phases complete"}
        cells = ["g%02d/SEC" % i for i in range(12)]
        with mock.patch("scripts.phases.engine.run_engine", return_value=complete), \
                mock.patch("scripts.phases.review.exhausted_cells", return_value=cells):
            status = driver.run(self._args(d))
        self.assertEqual(status["cells_exhausted"], 12)          # exact
        self.assertIn("cells_exhausted: 12", status["message"])
        for named in cells[:10]:
            self.assertIn(named, status["message"])
        self.assertNotIn(cells[10], status["message"])
        self.assertNotIn(cells[11], status["message"])
        self.assertIn("2 more", status["message"])

    def test_fresh_manifest_clears_stale_artifacts(self):
        # I1: a stale report.json with no manifest must be cleared on the first
        # run, not resumed as "synthesize done".
        d = self._repo()
        adopt_panopticon(d)          # #3271: a stale artifact of OUR earlier run
        stale = runio._pano(d, "report.json")
        runio._write_json(stale, {"stale": True})
        status = driver.run(self._args(d))     # first run -> manifest built
        self.assertNotEqual(status["status"], "error", status.get("message"))
        self.assertFalse(os.path.exists(stale))  # stale artifact cleared

    def test_missing_baseline_self_heals_on_resume(self):
        # I2: a manifest written without a baseline (interrupt window) must get
        # the baseline captured on the next invocation.
        d = self._repo()
        adopt_panopticon(d)          # #3271: OUR run, interrupted
        m = run_manifest.build_manifest(
            target=d, review_root=d, host="claude", security_mode="standard")
        run_manifest.write_manifest(d, our_manifest(d, m))   # manifest, NO baseline
        self.assertFalse(os.path.exists(runio._pano(d, "tree-baseline.txt")))
        driver.run(self._args(d))                # resume -> should self-heal
        self.assertTrue(os.path.exists(runio._pano(d, "tree-baseline.txt")))


class TestAnAdvisorIsAskedOnTheSeverityThatIsPublished(unittest.TestCase):
    """#3875, through the REAL driver. Whether a cell gets an advisor was decided on
    the severity its reviewer CLAIMED, and the report publishes the one the range
    discipline leaves (`synth.codes.severity_after_discipline`). So a claim below its
    code's default, with no valid override, was raised after the verify phase had
    passed it by: published CRITICAL with nobody asked, in a run that called itself
    certified. The gates score on the higher of the two now (`score_gate`)."""
    _repo = TestDriverCLIAndEndToEnd._repo
    _args = TestDriverCLIAndEndToEnd._args
    _inject_scouts = TestDriverCLIAndEndToEnd._inject_scouts
    _inject_review = TestDriverCLIAndEndToEnd._inject_review

    @staticmethod
    def _with_ranges():
        """A catalog in which every code has a `severity_range`: the shipped one, since
        OCRDb 0.7.0 (#3856). None, which `_catalog` reads as "leave the run alone": the
        driver and the real synthesis child each read the shipped file."""
        return None

    @staticmethod
    def _without_ranges():
        """The shipped catalog with every `severity_range` taken out: what a catalog
        was until 0.7.0."""
        return shipped_catalog_with_ranges_stripped()

    @contextlib.contextmanager
    def _catalog(self, bundle):
        """Run on `bundle` as the run's catalog; None is the shipped one, untouched,
        and the run is the real one end to end.

        The driver reads its catalog in this process and synthesis reads it in a
        child. For a catalog that is not the shipped file the child's work is done
        here instead, `synthesize.main` on the child's own arguments, so that every
        reader of the run has the same one."""
        if bundle is None:
            yield
            return
        import types
        import scripts.synthesize as synthesize
        from scripts.phases import child
        launch = child._run_child

        def run(cmd, review_root, phase, timeout=None):
            if phase != "synthesize":
                return launch(cmd, review_root=review_root, phase=phase, timeout=timeout)
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                status = synthesize.main(cmd[2:])
            return types.SimpleNamespace(returncode=status, stdout=out.getvalue(),
                                         stderr=err.getvalue())

        with mock.patch.object(ocrdb, "load_bundle", lambda path=None: bundle), \
                mock.patch.object(child, "_run_child", run):
            yield

    def _land_claim(self, root, code, severity, override=ABSENT, more=()):
        """One cell lands one claim under `code`, at `severity` as its reviewer wrote
        it and with `override` as its `severity_override`; the rest land empty.
        `more` is further (code, severity, override) claims of the same cell, each
        at a line of its own and titled "claim 2", "claim 3" and so on."""
        req = runio._load_json(runio._pano(root, "dispatch-request.json"))
        if not (isinstance(req, dict) and req.get("checkpoint") == "review"):
            return False
        run_id = run_manifest.load_manifest(root)["run_id"]
        for i, entry in enumerate(req["entries"]):
            group, domain = os.path.basename(entry["out_file"])[len("findings-"):-len(".json")].rsplit("-", 1)
            claims = []
            for n, (a_code, a_severity, an_override) in enumerate(
                    [(code, severity, override), *more], 1):
                claim = {"domain": domain, "code": a_code, "severity": a_severity,
                         "title": "the claim" if n == 1 else "claim %d" % n,
                         "description": "d%d" % n, "source_role": "domain_panel",
                         "location": {"file": "src/app.py", "line_start": n}}
                if an_override is not ABSENT:
                    claim["severity_override"] = an_override
                claims.append(claim)
            runio._write_json(entry["out_file"], {"findings": [] if i else claims, "_panopticon": {
                "run_id": run_id, "role": "domain_panel", "domain": domain, "group": group}})
        return True

    def _answer(self, root, answers):
        """Answer the verify round that is on the table. `answers` maps a stage,
        "primary" or "backup", to the verdict its advisor gives every claim of the
        cell; None is an advisor that names no claim. Returns the stages asked."""
        from scripts.phases import review
        req = runio._load_json(runio._pano(root, "dispatch-request.json"))
        if not (isinstance(req, dict) and req.get("checkpoint") == "verify"):
            return []
        manifest = run_manifest.load_manifest(root)
        asked = []
        for entry in req["entries"]:
            stem = os.path.basename(entry["out_file"])[len("verdicts-"):-len(".json")]
            stage = "backup" if stem.endswith("-backup") else "primary"
            group, domain = (stem[:-len("-backup")] if stage == "backup" else stem).rsplit("-", 1)
            cell = review._load_cell_findings(root, manifest, group, domain) or []
            verdicts = [{"finding_id": f["id"], "reasoning": "r", "verdict": answers[stage]}
                        for f in cell if answers.get(stage)]
            runio._write_json(entry["out_file"], {"verdicts": verdicts, "_panopticon": {
                "run_id": manifest["run_id"], "role": "domain_advisor", "domain": domain,
                "group": group, "stage": stage}})
            asked.append(stage)
        return asked

    def _drive(self, code, severity, answers, bundle=None, fail_on="critical", override=ABSENT,
               flags=(), more=()):
        """Run the driver to completion over one claim, or over it and `more`
        (`_land_claim`). Returns (the report, every advisor stage asked, in order).
        `flags` are further arguments of the run."""
        with self._catalog(bundle):
            d = self._repo()
            args = self._args(d, "--no-tools", "--fail-on", fail_on, *flags)
            status, asked = driver.run(args), []
            for _ in range(25):
                if status["status"] != "checkpoint":
                    break
                self._inject_scouts(d)
                if status["checkpoint"] == "review" and not self._land_claim(
                        d, code, severity, override, more):
                    self._inject_review(d)
                asked += self._answer(d, answers)
                status = driver.run(args)
            self.assertEqual(status["status"], "complete", status.get("message"))
            return runio._load_json(runio._pano(d, "report.json")), asked

    CONFIRMED = {"primary": "CONFIRMED", "backup": "CONFIRMED"}

    @staticmethod
    def _published(report):
        finding = only(report["findings"])
        return (finding["severity"], finding["evidence"]["status"],
                finding.get("backup_confirmed"))

    def test_a_claim_under_a_critical_default_is_put_to_both_advisors(self):
        """The issue's first row. `SEC-A2A` filed LOW with no override is published
        CRITICAL where there are ranges. No advisor was asked, the gate PASSED and the
        coverage was certified."""
        report, asked = self._drive("SEC-A2A", "LOW", self.CONFIRMED, self._with_ranges())
        self.assertEqual(["primary", "backup"], asked)
        self.assertEqual(("CRITICAL", "advisor_confirmed", True), self._published(report))
        self.assertEqual("FAIL", report["summary"]["gate"])

    def test_one_that_no_advisor_answers_is_not_certified(self):
        """The same row, the advisor silent: owed an answer and without one, so the run
        is INCONCLUSIVE and says its coverage is not certified. It was PASS, certified."""
        report, asked = self._drive("SEC-A2A", "LOW", {}, self._with_ranges())
        self.assertEqual({"primary"}, set(asked))
        self.assertEqual(("CRITICAL", "unverified", None), self._published(report))
        self.assertEqual(("INCONCLUSIVE", False),
                         (report["summary"]["gate"], report["summary"]["coverage_certified"]))

    def test_a_claim_under_a_high_default_is_put_to_an_advisor(self):
        """The second row. `SEC-A1A` filed LOW is published HIGH: asked about, and it
        gates where HIGH gates. One HIGH is under the backup's floor."""
        for fail_on, gate in (("critical", "PASS"), ("high", "FAIL")):
            with self.subTest(fail_on=fail_on):
                report, asked = self._drive("SEC-A1A", "LOW", self.CONFIRMED,
                                            self._with_ranges(), fail_on)
                self.assertEqual(["primary"], asked)
                self.assertEqual(("HIGH", "advisor_confirmed", None), self._published(report))
                self.assertEqual(gate, report["summary"]["gate"])

    def test_a_confirmed_medium_under_a_critical_default_gets_its_second_opinion(self):
        """The third row. `SEC-A2A` filed MEDIUM and confirmed by one advisor is
        published CRITICAL and failed the gate. The backup round never ran: MEDIUM
        confirmed once is under its floor."""
        report, asked = self._drive("SEC-A2A", "MEDIUM", self.CONFIRMED, self._with_ranges())
        self.assertEqual(["primary", "backup"], asked)
        self.assertEqual(("CRITICAL", "advisor_confirmed", True), self._published(report))
        self.assertEqual("FAIL", report["summary"]["gate"])

    def test_the_second_opinion_can_reject_it(self):
        """And what the second opinion is for: the backup REJECTS, and the claim is
        discarded. On one advisor's word it failed the run."""
        report, asked = self._drive("SEC-A2A", "MEDIUM",
                                    {"primary": "CONFIRMED", "backup": "REJECTED"},
                                    self._with_ranges())
        self.assertEqual(["primary", "backup"], asked)
        self.assertEqual([], report["findings"])
        discarded = only(report["discarded_claims"])
        self.assertEqual(("SEC-A2A", "rejected"),
                         (discarded["code"], discarded["evidence"]["status"]))
        self.assertEqual("PASS", report["summary"]["gate"])

    def test_a_claim_the_report_lowers_is_asked_about_as_before(self):
        """The higher of the two, never the published alone: nothing that was verified
        stops being verified. `COD-A1A` filed CRITICAL with no override is published
        MEDIUM where there are ranges, and still gets both advisors."""
        report, asked = self._drive("COD-A1A", "CRITICAL", self.CONFIRMED, self._with_ranges())
        self.assertEqual(["primary", "backup"], asked)
        self.assertEqual(("MEDIUM", "advisor_confirmed", True), self._published(report))
        self.assertEqual("PASS", report["summary"]["gate"])

    def test_with_no_ranges_an_override_with_no_reason_is_asked_about(self):
        """What this changed on OCRDb 0.6.0, which had no ranges. There only an
        override that gives no reason moves a severity: it is dropped and the claim
        goes to its code's default. `SEC-A2A` filed LOW that way was published
        CRITICAL, unverified, with nobody asked, and PASSED."""
        self.assertIsNone(ocrdb.severity_range(self._without_ranges(), "SEC-A2A"))
        self.assertTrue(ocrdb.severity_range(ocrdb.load_bundle(), "SEC-A2A"))
        for override in ({}, {"from": "CRITICAL", "to": "LOW"}):
            with self.subTest(override=override):
                report, asked = self._drive("SEC-A2A", "LOW", self.CONFIRMED,
                                            self._without_ranges(), override=override)
                self.assertEqual(["primary", "backup"], asked)
                self.assertEqual(("CRITICAL", "advisor_confirmed", True),
                                 self._published(report))
                self.assertEqual("FAIL", report["summary"]["gate"])

    def test_with_no_ranges_nothing_else_is_asked_that_was_not(self):
        """With no ranges a claim below its default stands as filed, with or without a
        reason, and is below the gate as it was: nobody is asked."""
        for override in (ABSENT, {"reason": "test-or-fixture-scope: only the fixture's file"}):
            with self.subTest(override=override):
                report, asked = self._drive("SEC-A2A", "LOW", self.CONFIRMED,
                                            self._without_ranges(), override=override)
                self.assertEqual([], asked)
                self.assertEqual(("LOW", "unverified", None), self._published(report))
                self.assertEqual(("PASS", True), (report["summary"]["gate"],
                                                  report["summary"]["coverage_certified"]))


class TestTheSeverityFloorReadsThePublishedSeverity(unittest.TestCase):
    """#3880, through the REAL driver. `--severity` is the minimum severity to include
    in the report, and it dropped findings on the severity their reviewer CLAIMED,
    before the range discipline raised them. A claim both advisors had confirmed, and
    that the report would publish CRITICAL, was not in the report at all: no findings,
    gate PASS, coverage certified."""
    _repo = TestDriverCLIAndEndToEnd._repo
    _args = TestDriverCLIAndEndToEnd._args
    _inject_scouts = TestDriverCLIAndEndToEnd._inject_scouts
    _inject_review = TestDriverCLIAndEndToEnd._inject_review
    _with_ranges = staticmethod(TestAnAdvisorIsAskedOnTheSeverityThatIsPublished._with_ranges)
    _without_ranges = staticmethod(
        TestAnAdvisorIsAskedOnTheSeverityThatIsPublished._without_ranges)
    _catalog = TestAnAdvisorIsAskedOnTheSeverityThatIsPublished._catalog
    _land_claim = TestAnAdvisorIsAskedOnTheSeverityThatIsPublished._land_claim
    _answer = TestAnAdvisorIsAskedOnTheSeverityThatIsPublished._answer
    _drive = TestAnAdvisorIsAskedOnTheSeverityThatIsPublished._drive
    _published = staticmethod(TestAnAdvisorIsAskedOnTheSeverityThatIsPublished._published)
    CONFIRMED = TestAnAdvisorIsAskedOnTheSeverityThatIsPublished.CONFIRMED

    def test_a_claim_the_rules_raise_over_the_floor_is_in_the_report(self):
        """The issue's two cases. `SEC-A2A` filed LOW is published CRITICAL: on the
        shipped catalog with or without an override, and on a catalog with no ranges
        when its override gives no reason. Under `--severity medium` it was dropped as
        the LOW it claimed."""
        for name, bundle, override in (
                ("ranges, no override", self._with_ranges(), ABSENT),
                ("ranges, an override with no reason", self._with_ranges(), {}),
                ("no ranges, an override with no reason", self._without_ranges(), {})):
            with self.subTest(name):
                report, asked = self._drive("SEC-A2A", "LOW", self.CONFIRMED, bundle,
                                            override=override, flags=("--severity", "medium"))
                self.assertEqual(["primary", "backup"], asked)
                self.assertEqual(("CRITICAL", "advisor_confirmed", True), self._published(report))
                self.assertEqual("FAIL", report["summary"]["gate"])
                self.assertEqual(0, report["meta"]["coverage"]["verdicts"]["unknown"])
                self.assertEqual({"level": "MEDIUM", "left_out": 0, "claimed_at_or_above": 0},
                                 report["meta"]["coverage"]["severity_floor"])

    def test_the_floor_admits_what_is_published_at_it_and_nothing_under_it(self):
        """Each level of the flag, on the shipped catalog: `SEC-A1A` filed LOW is
        published HIGH, so `high` and `medium` keep it and `critical` does not."""
        for floor, kept in (("medium", True), ("high", True), ("critical", False)):
            with self.subTest(floor=floor):
                report, _asked = self._drive("SEC-A1A", "LOW", self.CONFIRMED,
                                             self._with_ranges(), flags=("--severity", floor))
                self.assertEqual(["HIGH"] if kept else [],
                                 [f["severity"] for f in report["findings"]])

    def test_a_claim_the_rules_lower_under_the_floor_is_left_out(self):
        """The other direction, decided here: the floor reads the published severity
        and nothing else. `COD-A1A` filed CRITICAL with no override is published
        MEDIUM. Under `--severity high` it was in the report, as a MEDIUM under a floor
        of HIGH; it is left out now, as any finding published MEDIUM is. `medium`
        keeps it."""
        for floor, kept in (("high", False), ("medium", True)):
            with self.subTest(floor=floor):
                report, asked = self._drive("COD-A1A", "CRITICAL", self.CONFIRMED,
                                            self._with_ranges(), flags=("--severity", floor))
                self.assertEqual(["primary", "backup"], asked)      # asked about as before
                self.assertEqual(["MEDIUM"] if kept else [],
                                 [f["severity"] for f in report["findings"]])
                self.assertEqual("PASS", report["summary"]["gate"])
                # And the report says what the floor left out, and that it was filed
                # at or above the floor.
                left = 0 if kept else 1
                self.assertEqual({"level": floor.upper(), "left_out": left,
                                  "claimed_at_or_above": left},
                                 report["meta"]["coverage"]["severity_floor"])
                self.assertEqual([], report_mod.validate_report(report)[0])
                # #3885: and a reader is told, in the summary the driver relays and on
                # the page. The claim was filed CRITICAL; without this it was just gone.
                said = ("--severity high left out 1 finding(s) published below it (1 filed "
                        "at or above it, lowered by the severity rules)")
                summary, page = render_mod.render_summary(report), html_report.render(report)
                self.assertEqual(not kept, "**Severity floor:** " + said in summary)
                self.assertEqual(not kept, "Severity floor: %s." % said in page)
                if kept:
                    self.assertNotIn("everity floor", summary + page)

    def test_a_claim_the_floor_leaves_out_cannot_fail_a_gate_set_below_the_floor(self):
        """What follows from the last test, and the CHANGELOG says it. `COD-A1A` filed
        CRITICAL is published MEDIUM, confirmed. Under `--severity high --fail-on
        medium` it was in the report and failed the gate; left out, it cannot, as no
        other finding published MEDIUM could under that floor."""
        for floor, gate, shown in (("high", "PASS", []), ("medium", "FAIL", ["MEDIUM"])):
            with self.subTest(floor=floor):
                report, _asked = self._drive("COD-A1A", "CRITICAL", self.CONFIRMED,
                                             self._with_ranges(), "medium",
                                             flags=("--severity", floor))
                self.assertEqual(shown, [f["severity"] for f in report["findings"]])
                self.assertEqual(gate, report["summary"]["gate"])

    def test_with_no_floor_the_report_says_there_was_none(self):
        report, _asked = self._drive("COD-A1A", "CRITICAL", self.CONFIRMED, self._with_ranges())
        self.assertEqual(["MEDIUM"], [f["severity"] for f in report["findings"]])
        self.assertIsNone(report["meta"]["coverage"]["severity_floor"])
        self.assertEqual([], report_mod.validate_report(report)[0])

    def test_with_no_ranges_a_claim_under_the_floor_is_left_out_as_it_was(self):
        """A pin: with no ranges and no override `SEC-A2A` filed LOW is published LOW."""
        report, asked = self._drive("SEC-A2A", "LOW", self.CONFIRMED, self._without_ranges(),
                                    flags=("--severity", "medium"))
        self.assertEqual(([], []), (asked, report["findings"]))
        self.assertEqual("PASS", report["summary"]["gate"])
        self.assertEqual({"level": "MEDIUM", "left_out": 1, "claimed_at_or_above": 0},
                         report["meta"]["coverage"]["severity_floor"])


class TestTheVerifyCapCutsFromTheBottomOfWhatIsPublished(unittest.TestCase):
    """#3878, through the REAL driver. `--max-verify N` keeps the first N slots of the
    verify queue, and the queue was ordered by the severity each reviewer CLAIMED. So
    a cap kept a claim filed HIGH and cut one filed LOW that the report published
    CRITICAL, and counted the cut one as below the gate. The queue is ordered by the
    severity that would be published, and the count reads the same."""
    _repo = TestDriverCLIAndEndToEnd._repo
    _args = TestDriverCLIAndEndToEnd._args
    _inject_scouts = TestDriverCLIAndEndToEnd._inject_scouts
    _inject_review = TestDriverCLIAndEndToEnd._inject_review
    _with_ranges = staticmethod(TestAnAdvisorIsAskedOnTheSeverityThatIsPublished._with_ranges)
    _without_ranges = staticmethod(
        TestAnAdvisorIsAskedOnTheSeverityThatIsPublished._without_ranges)
    _catalog = TestAnAdvisorIsAskedOnTheSeverityThatIsPublished._catalog
    _land_claim = TestAnAdvisorIsAskedOnTheSeverityThatIsPublished._land_claim
    _answer = TestAnAdvisorIsAskedOnTheSeverityThatIsPublished._answer
    _drive = TestAnAdvisorIsAskedOnTheSeverityThatIsPublished._drive
    CONFIRMED = TestAnAdvisorIsAskedOnTheSeverityThatIsPublished.CONFIRMED
    CAP = ("--max-verify", "1")

    def _capped(self, first, second, bundle, fail_on="critical", flags=CAP):
        """Two claims in one cell, both advisors confirming whatever they are asked.
        Returns ({title: (published severity, evidence status)}, the cut counts, the
        gate)."""
        code, severity, override = first
        report, _asked = self._drive(code, severity, self.CONFIRMED, bundle, fail_on, override,
                                     flags=flags, more=[second])
        counts = report["meta"]["coverage"]["verdicts"]
        return ({f["title"]: (f["severity"], f["evidence"]["status"])
                 for f in report["findings"]},
                (counts["cut"], counts["cut_at_gate_level"]), report["summary"]["gate"])

    def test_the_cap_keeps_the_claim_that_is_published_higher(self):
        """The issue's two rows. A HIGH, and a `SEC-A2A` filed LOW that is published
        CRITICAL: the cap kept the HIGH and cut the CRITICAL, and the run was
        INCONCLUSIVE. The CRITICAL is kept and confirmed now, and the gate FAILs."""
        for name, bundle, override in (
                ("ranges, no override", self._with_ranges(), ABSENT),
                ("no ranges, an override with no reason", self._without_ranges(), {})):
            with self.subTest(name):
                shown, cut, gate = self._capped(("SEC-A1A", "HIGH", ABSENT),
                                                ("SEC-A2A", "LOW", override), bundle)
                self.assertEqual({"the claim": ("HIGH", "unverified"),
                                  "claim 2": ("CRITICAL", "advisor_confirmed")}, shown)
                self.assertEqual(((1, 0), "FAIL"), (cut, gate))

    def test_a_cut_claim_is_counted_at_the_level_it_is_published_at(self):
        """Two claims under `SEC-A2A`, one filed CRITICAL and one filed LOW, are both
        published CRITICAL. Whichever the cap cuts was cut at the gate's level. Filed
        LOW, it sorted last, was the one cut, and was counted as below the gate."""
        shown, cut, _gate = self._capped(("SEC-A2A", "CRITICAL", ABSENT),
                                         ("SEC-A2A", "LOW", ABSENT), self._with_ranges())
        self.assertEqual(["CRITICAL", "CRITICAL"], [severity for severity, _ in shown.values()])
        self.assertEqual(["advisor_confirmed", "unverified"],
                         sorted(status for _, status in shown.values()))
        self.assertEqual((1, 1), cut)

    def test_a_claim_the_rules_lower_does_not_take_the_slot_of_a_higher_one(self):
        """Why the order reads the published severity and not the higher of the two.
        `COD-A1A` filed CRITICAL with no override is published MEDIUM. Ranked as the
        CRITICAL it claimed, it took the one slot, and a HIGH that both advisors would
        confirm was cut: INCONCLUSIVE at `--fail-on high`, where the uncapped run
        FAILs. The HIGH has the slot now."""
        shown, cut, gate = self._capped(("COD-A1A", "CRITICAL", ABSENT),
                                        ("SEC-A1A", "HIGH", ABSENT), self._with_ranges(),
                                        fail_on="high")
        self.assertEqual({"the claim": ("MEDIUM", "unverified"),
                          "claim 2": ("HIGH", "advisor_confirmed")}, shown)
        self.assertEqual(((1, 0), "FAIL"), (cut, gate))

    def test_a_corroborated_high_does_not_take_a_criticals_slot(self):
        """The seat's M1 on this change. The queue's own triage order put a
        corroborated or reinforced HIGH ahead of an uncorroborated CRITICAL. With the
        published severity read, a claim filed INFO reaches that rank: two cells file
        `TST-A1A` at INFO with an empty override, two lines apart. Each is published
        HIGH and each corroborates the other, so under `--max-verify 2` they took both
        slots and a CRITICAL its advisors would confirm was cut: INCONCLUSIVE, where
        the run as it was before FAILs. The queue compares the published severity
        first, and keeps its triage order among claims published at one severity."""
        files = {"src/app.py": "def f():\n    return 1\n\n\ndef g():\n    return 2\n",
                 "src/other.py": "def h():\n    return 3\n"}
        self._repo = lambda: make_git_repo(
            test_case=self, files=files, branch="main", user_email="t@t", user_name="t",
            groups_yml="groups:\n  Core:\n    match: ['src/**']\n    panels: [COD]\n")

        def claim(domain, code, severity, title, where, line, override=ABSENT):
            filed = {"domain": domain, "code": code, "severity": severity, "title": title,
                     "description": title, "source_role": "domain_panel",
                     "location": {"file": where, "line_start": line}}
            if override is not ABSENT:
                filed["severity_override"] = override
            return filed

        def land(root, *_claim):
            """The first cell files a corroborated claim and the CRITICAL; the second
            cell files the claim that corroborates the first."""
            req = runio._load_json(runio._pano(root, "dispatch-request.json"))
            if not (isinstance(req, dict) and req.get("checkpoint") == "review"):
                return False
            run_id = run_manifest.load_manifest(root)["run_id"]
            self.assertGreaterEqual(len(req["entries"]), 2)
            for i, entry in enumerate(req["entries"]):
                group, domain = os.path.basename(entry["out_file"])[len("findings-"):-len(".json")].rsplit("-", 1)
                claims = {0: [claim(domain, "TST-A1A", "INFO", "untested one", "src/app.py", 1, {}),
                              claim(domain, "SEC-A2A", "CRITICAL", "the critical", "src/other.py", 1)],
                          1: [claim(domain, "TST-A1A", "INFO", "untested two", "src/app.py", 2, {})]
                          }.get(i, [])
                runio._write_json(entry["out_file"], {"findings": claims, "_panopticon": {
                    "run_id": run_id, "role": "domain_panel", "domain": domain, "group": group}})
            return True
        self._land_claim = land
        report, _asked = self._drive("-", "-", self.CONFIRMED, self._with_ranges(), "high",
                                     flags=("--max-verify", "2"))
        shown = {f["title"]: (f["severity"], f["evidence"]["status"], bool(f.get("corroborated")))
                 for f in report["findings"]}
        self.assertEqual(("CRITICAL", "advisor_confirmed", False), shown["the critical"])
        # Of the two corroborated claims one has the other slot and one is cut, and
        # stays as the other panel left it.
        self.assertEqual({True}, {shown[title][2] for title in ("untested one", "untested two")})
        self.assertEqual(["advisor_confirmed", "corroborated"],
                         sorted(shown[title][1] for title in ("untested one", "untested two")))
        counts = report["meta"]["coverage"]["verdicts"]
        self.assertEqual((1, 1, "FAIL"), (counts["cut"], counts["cut_at_gate_level"],
                                          report["summary"]["gate"]))

    def test_with_no_cap_both_are_verified_as_before(self):
        shown, cut, gate = self._capped(("SEC-A1A", "HIGH", ABSENT), ("SEC-A2A", "LOW", ABSENT),
                                        self._with_ranges(), flags=())
        self.assertEqual({"the claim": ("HIGH", "advisor_confirmed"),
                          "claim 2": ("CRITICAL", "advisor_confirmed")}, shown)
        self.assertEqual(((0, 0), "FAIL"), (cut, gate))

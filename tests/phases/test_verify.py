"""Tests for scripts.phases.verify: cell, backup and tool verification.
"""
import contextlib
import fnmatch
import io
import json
import os
import tempfile
import unittest
from unittest import mock

import scripts.phases.runio as runio
import scripts.phases.budget as budget
import scripts.phases.requests as requests
import scripts.phases.review as review
import scripts.phases.verify as verify
import scripts.phases.verify_tools as verify_tools
import scripts.phases.persist as persist
import scripts.phases.evidence_scope as evidence_scope

import scripts.ocrdb as ocrdb
import scripts.evidence as evidence
import scripts.synth.backups as backups_mod
import scripts.synth.codes as codes_mod
from tests._test_helpers import shipped_catalog_with_ranges_stripped
import scripts.synth.verdict_scope as scope_mod


class TestVerifyCreatesDir(unittest.TestCase):
    def setUp(self):
        self._t = tempfile.TemporaryDirectory()
        self.root = os.path.realpath(self._t.name)
        os.makedirs(runio._pano(self.root))
        self.addCleanup(self._t.cleanup)
        self.manifest = {"run_id": "R"}

    def test_verify_execute_creates_verdicts_dir(self):
        verify.verify_execute(self.root, self.manifest)
        self.assertTrue(os.path.isdir(runio._pano(self.root, "verdicts")))
        self.assertTrue(verify.verify_done(self.root, self.manifest))

class TestVerifyBackupNarrowing(unittest.TestCase):
    """#1029: the backup adversary re-reads only the files its scoped
    (advisor-confirmed, >= F_b) claims cite, not the whole cell -- a
    coverage-preserving cost cut (the advisor is claim-driven, reads unconfined).

    The fixture builds a REAL tree (it used to pass the string "/repo"): since
    #1638 P16 fix round 3 D2 a claim file must resolve to an EXISTING in-root
    file to bound the grant, because a grant of one path the advisor cannot open
    is a deny-all fence in everything but name. The narrowing semantics these
    tests are about are unchanged."""

    RUN_ID = "run-backup-narrow"

    def setUp(self):
        self._t = tempfile.TemporaryDirectory()
        self.root = os.path.realpath(self._t.name)
        self.addCleanup(self._t.cleanup)
        os.makedirs(os.path.join(self.root, "src"))
        for name in ("a.py", "b.py", "c.py"):
            with open(os.path.join(self.root, "src", name), "w",
                      encoding="utf-8") as fh:
                fh.write("import os\n")

    def test_backup_scope_files_narrows_to_cited_files(self):
        scope = [{"location": {"file": "src/a.py", "line_start": 3}},
                 {"location": {"file": "src/b.py", "line_start": 9}}]
        self.assertEqual(
            verify._backup_scope_files(self.root,
                                       ["src/a.py", "src/b.py", "src/c.py"], scope),
            ["src/a.py", "src/b.py"])   # c.py (uncited) dropped

    def test_backup_scope_files_dedups_preserving_order(self):
        scope = [{"location": {"file": "src/a.py"}},
                 {"location": {"file": "src/a.py"}},
                 {"location": {"file": "src/b.py"}}]
        self.assertEqual(
            verify._backup_scope_files(self.root, ["src/a.py", "src/b.py"], scope),
            ["src/a.py", "src/b.py"])

    def test_backup_scope_files_falls_back_when_location_missing(self):
        # a scoped claim with no resolvable file -> the full group list; never
        # refute blind. `src/ghost.py` is the D2 addition: in-root and confined,
        # but not there to be read.
        full = ["src/a.py", "src/b.py", "src/c.py"]
        for bad in ({"location": {"file": ""}}, {"location": None}, {},
                    {"location": {}}, {"location": {"file": "./"}},
                    {"location": {"file": "  "}},
                    {"location": {"file": "src/ghost.py"}}):
            scope = [{"location": {"file": "src/a.py"}}, bad]
            self.assertEqual(verify._backup_scope_files(self.root, full, scope),
                             full, bad)

    def test_backup_scope_files_falls_back_on_escaping_claim_path(self):
        # #1096: an LLM/panel-supplied location.file that escapes review_root
        # (absolute or ../) must NOT reach the advisor's file list -- it forces
        # the safe full-group fallback, never an out-of-tree read.
        full = ["src/a.py", "src/b.py"]
        for evil in ("/etc/passwd", "../../../etc/shadow",
                     "src/../../outside.py"):
            scope = [{"location": {"file": "src/a.py"}},
                     {"location": {"file": evil}}]
            self.assertEqual(
                verify._backup_scope_files(self.root, full, scope), full, evil)
        # a confined relative path is still used verbatim
        self.assertEqual(
            verify._backup_scope_files(
                self.root, full, [{"location": {"file": "src/a.py"}}]),
            ["src/a.py"])

    def test_confined_to_root_rejects_symlink_escape(self):
        # #run7 ARC-F2A: a committed in-tree symlink whose lexical path is inside
        # the tree but RESOLVES outside (src/evil -> /etc/passwd) passed the old
        # abspath check; realpath now catches it. A legit path -- including one not
        # yet written -- still confines.
        with tempfile.TemporaryDirectory() as outside, \
             tempfile.TemporaryDirectory() as root:
            root = os.path.realpath(root)
            secret = os.path.join(os.path.realpath(outside), "secret.txt")
            open(secret, "w").close()
            os.makedirs(os.path.join(root, "src"))
            os.symlink(secret, os.path.join(root, "src", "evil"))
            self.assertFalse(runio._confined_to_root(root, "src/evil"))    # escapes
            open(os.path.join(root, "src", "real.py"), "w").close()
            self.assertTrue(runio._confined_to_root(root, "src/real.py"))  # in-tree
            self.assertTrue(runio._confined_to_root(root, "src/new.py"))   # not-yet-written

    def test_confine_claim_location_redacts_escaping_file(self):
        # #run8 ARC-F2A: a claim location.file that escapes review_root is
        # neutralized before it reaches the unconfined advisor; in-tree paths and
        # other location fields pass through untouched.
        root = "/repo"
        esc = verify_tools._confine_claim_location(
            root, {"file": "../../../.ssh/id_rsa", "line_start": 3})
        self.assertEqual(esc["file"], verify_tools._REDACTED_CLAIM_PATH)
        self.assertEqual(esc["line_start"], 3)                 # siblings preserved
        keep = verify_tools._confine_claim_location(root, {"file": "src/auth.py", "line_start": 9})
        self.assertEqual(keep["file"], "src/auth.py")
        self.assertIsNone(verify_tools._confine_claim_location(root, None))   # no location
        self.assertEqual(verify_tools._confine_claim_location(root, {}), {})  # no file key

    def test_render_findings_confines_location_in_claims(self):
        # #run8 ARC-F2A: the claims JSON handed to the domain-advisor must carry a
        # redacted location for an escaping path, in-tree ones verbatim.
        cell = [
            {"id": "A-001", "severity": "HIGH", "title": "x",
             "location": {"file": "../../etc/shadow", "line_start": 1}},
            {"id": "A-002", "severity": "LOW", "title": "y",
             "location": {"file": "app/db.py", "line_start": 5}},
        ]
        blob = json.loads(verify._render_findings("/repo", cell))
        self.assertEqual(blob[0]["location"]["file"], verify_tools._REDACTED_CLAIM_PATH)
        self.assertEqual(blob[1]["location"]["file"], "app/db.py")

    def test_tool_verify_entry_confines_finding_location(self):
        # #run8 ARC-F2A: _tool_verify_entry embeds the whole tool finding into the
        # unconfined advisor's claim -- its location.file is confined too.
        finding = {"id": "T-1", "severity": "HIGH",
                   "location": {"file": "../../../root/.ssh/id_rsa", "line_start": 2}}
        with tempfile.TemporaryDirectory() as root:
            entry = verify_tools._tool_verify_entry(
                root, {"run_id": "r"}, "q1", finding, "kimi")
        self.assertIn(verify_tools._REDACTED_CLAIM_PATH, entry["prompt"])
        self.assertNotIn("id_rsa", entry["prompt"])

    def test_verify_entry_carries_the_stamp_keys_persist_checks(self):
        # Cross-module contract (fix round 1): persist._stamp_matches reads
        # run_id/group/domain/stage off the ENTRY (mirroring review._cell_entry),
        # so the only builder of verify-cell entries must actually set them.
        manifest = {"run_id": "R", "host": "claude",
                    "security_mode": "standard", "flags": {}}
        files = ["src/pay.py"]
        cell = [{"id": "F1", "code": "SEC-A1A", "severity": "HIGH",
                 "title": "t", "category": "SEC",
                 "location": {"file": files[0], "line": 1},
                 "description": "d"}]
        bundle = ocrdb.load_bundle()
        with tempfile.TemporaryDirectory() as root:
            entry = verify._verify_entry(root, manifest, "Auth", "SEC", files,
                                         cell, "claude", bundle, "primary")
        self.assertTrue(set(persist._STAMP_KEYS) <= set(entry))
        self.assertEqual(entry["run_id"], manifest["run_id"])
        self.assertEqual(entry["group"], "Auth")
        self.assertEqual(entry["domain"], "SEC")
        self.assertEqual(entry["stage"], "primary")

    def _manifest(self):
        return {"run_id": self.RUN_ID, "host": "claude",
                "security_mode": "standard", "flags": {}}

    def test_verify_backup_execute_narrows_file_list(self):
        with tempfile.TemporaryDirectory() as d:
            os.makedirs(runio._pano(d, "verdicts"), exist_ok=True)
            manifest = self._manifest()
            # group G spans 3 files; two CONFIRMED CRIT claims cite a.py + b.py.
            os.makedirs(os.path.join(d, "src"), exist_ok=True)
            for name in ("a.py", "b.py", "c.py"):    # D2: claim files must exist
                with open(os.path.join(d, "src", name), "w",
                          encoding="utf-8") as fh:
                    fh.write("import os\n")
            runio._write_json(runio._pano(d, "groups.json"),
                {"groups": [{"name": "G",
                             "files": ["src/a.py", "src/b.py", "src/c.py"]}]})
            runio._write_json(runio._pano(d, "coverage-G.json"),
                {"effective": ["SEC"]})
            runio._write_json(runio._pano(d, "findings-G-SEC.json"), {
                "findings": [
                    {"title": "authz bypass A", "severity": "CRITICAL",
                     "domain": "SEC", "code": "SEC-A2A", "category": "authz",
                     "location": {"file": "src/a.py", "line_start": 10}},
                    {"title": "authz bypass B", "severity": "CRITICAL",
                     "domain": "SEC", "code": "SEC-A2A", "category": "authz",
                     "location": {"file": "src/b.py", "line_start": 20}}],
                "_panopticon": {"run_id": self.RUN_ID, "role": "domain_panel",
                                "domain": "SEC", "group": "G"}})
            # load the cell for its synthesize-assigned ids, then CONFIRM both
            # (primary) so the authz category clears F_b and a backup is summoned.
            cell = review._load_cell_findings(d, manifest, "G", "SEC")
            self.assertEqual(len(cell), 2)
            runio._write_json(
                verify._verify_out_file(d, "G", "SEC", "primary"), {
                    "verdicts": [{"finding_id": f["id"], "verdict": "CONFIRMED",
                                  "reasoning": "real"} for f in cell],
                    "_panopticon": {"run_id": self.RUN_ID, "role": "domain_advisor",
                                    "domain": "SEC", "group": "G",
                                    "stage": "primary"}})
            res = verify._verify_backup_execute(d, manifest, "claude",
                                                ocrdb.load_bundle())
            self.assertIsNotNone(res)
            self.assertEqual(res.checkpoint, "verify")
            entry = requests.load_dispatch_request(d)["entries"][0]
            self.assertTrue(entry["out_file"].endswith("-backup.json"))
            prompt = entry["prompt"]
            self.assertIn("src/a.py", prompt)
            self.assertIn("src/b.py", prompt)
            self.assertNotIn("src/c.py", prompt)   # uncited group file excluded


class TestBackupEvidenceClosure(unittest.TestCase):
    """#1638 P16 (owner ruling D4): the backup advisor is granted a BOUNDED
    EVIDENCE CLOSURE -- the claim's file, the producers its own evidence names,
    and a one-hop in-repo import neighbourhood -- and the grant is recorded in
    the prompt so the verdict can echo it. Run-13 granted the claim file alone,
    so a cross-file defect the primary CONFIRMED came back NEEDS_MORE_INFO."""

    RUN_ID = "run-backup-closure"

    def setUp(self):
        self._t = tempfile.TemporaryDirectory()
        self.root = os.path.realpath(self._t.name)
        self.addCleanup(self._t.cleanup)

    def _write(self, rel, text="import os\n"):
        path = os.path.join(self.root, rel)
        os.makedirs(os.path.dirname(path) or self.root, exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)
        return rel

    def _run13_repo(self):
        self._write("synth/__init__.py", "")
        self._write("synth/render.py")
        self._write("synth/grading.py")
        self._write("synthesize.py", "import synth.render as render_mod\n")
        return ["synth/render.py", "synth/grading.py", "synthesize.py"]

    def _claim(self):
        return {"id": "F1", "code": "SEC-A1A", "severity": "HIGH",
                "title": "redaction runs after the render", "category": "SEC",
                "location": {"file": "synth/render.py", "line_start": 12},
                "description": "the call order in synth/grading.py and "
                               "synthesize.py runs redact last"}

    def test_backup_scope_files_grants_the_named_producers(self):
        files = self._run13_repo()
        self.assertEqual(
            verify._backup_scope_files(self.root, files, [self._claim()]),
            ["synth/render.py", "synth/grading.py", "synthesize.py"])

    def test_backup_grant_records_the_cap_and_truncation(self):
        files = self._run13_repo()
        self.assertEqual(
            verify._backup_grant(self.root, files, [self._claim()]),
            {"granted": ["synth/render.py", "synth/grading.py",
                         "synthesize.py"],
             "cap": evidence_scope.CAP, "truncated": False,
             "entry_cap": evidence_scope.ENTRY_CAP, "entry_truncated": False,
             "omitted": 0, "floor_count": 1})

    def test_backup_entry_prompt_lists_the_granted_evidence(self):
        files = self._run13_repo()
        grant = verify._backup_grant(self.root, files, [self._claim()])
        entry = verify._verify_entry(
            self.root, {"run_id": self.RUN_ID, "host": "claude",
                        "security_mode": "standard", "flags": {}},
            "G", "SEC", grant["granted"], [self._claim()], "claude",
            ocrdb.load_bundle(), "backup", grant=grant)
        prompt = entry["prompt"]
        self.assertIn("Evidence granted for this check (bounded closure)",
                      prompt)
        for rel in grant["granted"]:
            self.assertIn(os.path.join(self.root, rel), prompt)
        self.assertIn("missing_evidence", prompt)

    def test_backup_entry_read_scope_is_exactly_the_granted_list(self):
        # Family guardrails section 3: nothing is widened beyond the recorded
        # list, and every granted path stays inside review_root.
        files = self._run13_repo()
        grant = verify._backup_grant(self.root, files, [self._claim()])
        entry = verify._verify_entry(
            self.root, {"run_id": self.RUN_ID, "host": "claude",
                        "security_mode": "standard", "flags": {}},
            "G", "SEC", grant["granted"], [self._claim()], "claude",
            ocrdb.load_bundle(), "backup", grant=grant)
        want = [os.path.join(self.root, rel) for rel in grant["granted"]]
        self.assertEqual(entry["files"], want)
        self.assertEqual(entry["scope"]["files"], want)
        self.assertEqual(entry["scope"]["dirs"], [])
        self.assertEqual(entry["scope"]["reads"], [])
        for path in entry["scope"]["files"]:
            self.assertTrue(runio._confined_to_root(self.root, path), path)

    def test_granted_list_is_prompt_sanitized(self):
        # #1190: a control character in a target-tree filename must not be able
        # to inject prompt lines through the grant block.
        rel = self._write("src/we\x07ird.py")
        grant = {"granted": [rel], "cap": 12, "truncated": False}
        entry = verify._verify_entry(
            self.root, {"run_id": self.RUN_ID, "host": "claude",
                        "security_mode": "standard", "flags": {}},
            "G", "SEC", [rel], [self._claim()], "claude",
            ocrdb.load_bundle(), "backup", grant=grant)
        self.assertNotIn("\x07", entry["prompt"])
        self.assertIn("we\\x07ird.py", entry["prompt"])

    def test_primary_entry_carries_no_grant_block(self):
        files = self._run13_repo()
        entry = verify._verify_entry(
            self.root, {"run_id": self.RUN_ID, "host": "claude",
                        "security_mode": "standard", "flags": {}},
            "G", "SEC", files, [self._claim()], "claude",
            ocrdb.load_bundle(), "primary")
        # The TEMPLATE names the heading (it tells a backup advisor what to do
        # with the section); what a primary entry must not carry is the driver's
        # rendered grant.
        self.assertNotIn("These files are the WHOLE of what", entry["prompt"])
        self.assertNotIn(verify._GRANT_HEADING + "\n", entry["prompt"])


class TestBackupGrantBlockPlacement(unittest.TestCase):
    """Fix round 1, F4: the grant block sits BETWEEN the repo-root pin and the
    template, so the advisor reads the root, then its fence, then the claims --
    which is what `_verify_entry`'s comment says. It was prepended ahead of the
    pin. And F3: an entry-ceiling truncation is stated in the prompt, not left
    for the advisor to discover a file at a time."""

    def setUp(self):
        self._t = tempfile.TemporaryDirectory()
        self.root = os.path.realpath(self._t.name)
        self.addCleanup(self._t.cleanup)

    def _entry(self, grant):
        claim = {"id": "F1", "code": "SEC-A1A", "severity": "HIGH",
                 "title": "t", "category": "SEC",
                 "location": {"file": "a.py", "line_start": 1},
                 "description": "d"}
        return verify._verify_entry(
            self.root, {"run_id": "R", "host": "claude",
                        "security_mode": "standard", "flags": {}},
            "G", "SEC", grant["granted"], [claim], "claude",
            ocrdb.load_bundle(), "backup", grant=grant)

    def test_the_grant_block_sits_between_the_pin_and_the_template(self):
        prompt = self._entry({"granted": ["a.py"], "cap": 12,
                              "truncated": False, "entry_cap": 48,
                              "entry_truncated": False})["prompt"]
        pin = prompt.index("Repo root: ")
        heading = prompt.index(verify._GRANT_HEADING)
        template = prompt.index("You are an independent")
        self.assertLess(pin, heading, "the repo-root pin must come first")
        self.assertLess(heading, template)

    def test_an_entry_ceiling_truncation_is_stated_in_the_prompt(self):
        prompt = self._entry({"granted": ["a.py"], "cap": 12,
                              "truncated": False, "entry_cap": 48,
                              "entry_truncated": True, "omitted": 7})["prompt"]
        self.assertIn("7 further files omitted by the entry ceiling", prompt)

    def test_no_omission_line_when_the_ceiling_did_not_bite(self):
        prompt = self._entry({"granted": ["a.py"], "cap": 12,
                              "truncated": False, "entry_cap": 48,
                              "entry_truncated": False})["prompt"]
        # (the TEMPLATE mentions the ceiling to say what it means; what must be
        # absent is the driver's counted sentence.)
        self.assertNotIn("further files omitted by the entry ceiling", prompt)

    def _floor_sentence(self, floor_count):
        prompt = self._entry({"granted": ["a.py"], "cap": 12,
                              "truncated": False, "entry_cap": 48,
                              "entry_truncated": False,
                              "floor_count": floor_count})["prompt"]
        return prompt

    def test_one_claim_file_is_said_in_the_singular(self):
        # Fix round 4, N5. The single-claim entry is the COMMON case (a backup
        # chunk is often one finding), so "1 of the files below are claim files"
        # is the sentence most advisors actually read.
        self.assertIn("1 of the files below is a claim file, which no cap "
                      "bounds.", self._floor_sentence(1))

    def test_several_claim_files_stay_plural(self):
        self.assertIn("3 of the files below are claim files, which no cap "
                      "bounds.", self._floor_sentence(3))


class TestPlantedCarrierCannotSuppressTheBackupRound(unittest.TestCase):
    """Fix round 2, N1. `_cell_verdicts` was the THIRD reader of an agent-written
    verdict bundle and the one the F1 strip missed. Its output picks the backup
    round's scope (`advisor_confirmed` only), so a PRIMARY advisor that plants
    `_backup_missing_evidence` on its own verdicts flips them to
    `backup_scope_limited`, empties the scope, and `_verify_backup_execute`
    dispatches no adversarial round for the cell at all -- cheaper than the
    exploit F1 closed, and invisible in the report."""

    RUN_ID = "run-carrier-suppression"

    def _cell(self, root, planted):
        os.makedirs(runio._pano(root, "verdicts"), exist_ok=True)
        manifest = {"run_id": self.RUN_ID, "host": "claude",
                    "security_mode": "standard", "flags": {}}
        runio._write_json(runio._pano(root, "groups.json"),
                          {"groups": [{"name": "G", "files": ["src/a.py"]}]})
        runio._write_json(runio._pano(root, "coverage-G.json"),
                          {"effective": ["SEC"]})
        runio._write_json(runio._pano(root, "findings-G-SEC.json"), {
            "findings": [{"title": "injection %d" % i, "severity": "CRITICAL",
                          "domain": "SEC", "code": "SEC-A3A",
                          "category": "injection",
                          "location": {"file": "src/a.py", "line_start": 10 + i}}
                         for i in range(3)],
            "_panopticon": {"run_id": self.RUN_ID, "role": "domain_panel",
                            "domain": "SEC", "group": "G"}})
        cell = review._load_cell_findings(root, manifest, "G", "SEC")
        verdict = lambda f: dict(                                  # noqa: E731
            {"finding_id": f["id"], "verdict": "CONFIRMED",
             "reasoning": "real"},
            **({"_backup_missing_evidence": ["elsewhere.py"]} if planted else {}))
        runio._write_json(
            verify._verify_out_file(root, "G", "SEC", "primary"),
            {"verdicts": [verdict(f) for f in cell],
             "_panopticon": {"run_id": self.RUN_ID, "role": "domain_advisor",
                             "domain": "SEC", "group": "G", "stage": "primary"}})
        return manifest

    def _scope(self, planted):
        with tempfile.TemporaryDirectory() as d:
            root = os.path.realpath(d)
            manifest = self._cell(root, planted)
            return verify._cell_backup_findings(root, manifest, "G", "SEC")

    def test_a_planted_carrier_does_not_shrink_the_backup_scope(self):
        self.assertEqual(len(self._scope(planted=False)), 3)
        self.assertEqual(len(self._scope(planted=True)), 3)

    def test_the_backup_round_is_still_dispatched(self):
        with tempfile.TemporaryDirectory() as d:
            root = os.path.realpath(d)
            manifest = self._cell(root, planted=True)
            res = verify._verify_backup_execute(root, manifest, "claude",
                                                ocrdb.load_bundle())
            self.assertIsNotNone(res, "no adversarial backup entry dispatched")
            self.assertEqual(res.checkpoint, "verify")

    def test_cell_verdicts_strips_agent_private_keys(self):
        with tempfile.TemporaryDirectory() as d:
            root = os.path.realpath(d)
            self._cell(root, planted=True)
            got = verify._part_verdicts(root, "G", "SEC", "primary", 0)
            self.assertEqual(len(got), 3)
            for v in got:
                self.assertEqual([k for k in v if k.startswith("_")], [], v)


class TestBackupCellFixture(unittest.TestCase):
    """Shared fixture: one cell whose primary bundle this test decides."""

    RUN_ID = "run-fix3"

    def setUp(self):
        self._t = tempfile.TemporaryDirectory()
        self.root = os.path.realpath(self._t.name)
        self.addCleanup(self._t.cleanup)
        os.makedirs(runio._pano(self.root, "verdicts"), exist_ok=True)
        self.manifest = {"run_id": self.RUN_ID, "host": "claude",
                         "security_mode": "standard", "flags": {}}

    def _cell(self, loc_file="src/a.py", verdicts_for=None, files=None):
        # `files=[]` is a deliberate value, not "unset" -- N2's group.
        files = ["src/a.py", "src/b.py"] if files is None else files
        for rel in files:
            path = os.path.join(self.root, rel)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w", encoding="utf-8") as fh:
                fh.write("import os\n")
        runio._write_json(runio._pano(self.root, "groups.json"),
                          {"groups": [{"name": "G", "files": files}]})
        runio._write_json(runio._pano(self.root, "coverage-G.json"),
                          {"effective": ["SEC"]})
        runio._write_json(runio._pano(self.root, "findings-G-SEC.json"), {
            "findings": [{"title": "injection %d" % i, "severity": "CRITICAL",
                          "domain": "SEC", "code": "SEC-A3A",
                          "category": "injection",
                          "location": {"file": loc_file, "line_start": 10 + i}}
                         for i in range(3)],
            "_panopticon": {"run_id": self.RUN_ID, "role": "domain_panel",
                            "domain": "SEC", "group": "G"}})
        cell = review._load_cell_findings(self.root, self.manifest, "G", "SEC")
        # One bundle per part, as the primary round writes them: a verdict counts
        # only in the bundle of the part that was handed its claim (#3702).
        for part, chunk in enumerate(verify._cell_chunks(cell)):
            verdicts = []
            for f in chunk:
                verdicts.extend((verdicts_for or (lambda fid: [
                    {"finding_id": fid, "verdict": "CONFIRMED",
                     "reasoning": "real"}]))(f["id"]))
            runio._write_json(
                verify._verify_out_file(self.root, "G", "SEC", "primary", part),
                {"verdicts": verdicts,
                 "_panopticon": {"run_id": self.RUN_ID, "role": "domain_advisor",
                                 "domain": "SEC", "group": "G",
                                 "stage": "primary"}})
        return cell


class TestDuplicatePrimariesResolveTheSameWayEverywhere(TestBackupCellFixture):
    """Fix round 3, D1. `_cell_backup_findings` built its finding_id map with a
    dict comprehension -- LAST-wins -- while `evidence.match_verdict_by_id` is
    FIRST-wins. A primary bundle emitting CONFIRMED then REJECTED for one
    finding therefore made the DRIVER see `rejected` (scope 0, no adversarial
    round dispatched) while SYNTHESIS saw `advisor_confirmed` (factor 1.5,
    gate-eligible) -- the N1 outcome with no private key and no `stage`, and a
    direct contradiction of this PR's own stated policy."""

    def _dupes(self, fid):
        return [{"finding_id": fid, "verdict": "CONFIRMED", "reasoning": "yes"},
                {"finding_id": fid, "verdict": "REJECTED", "reasoning": "no"}]

    def test_the_driver_keeps_the_first_verdict_like_synthesis_does(self):
        self._cell(verdicts_for=self._dupes)
        scope = verify._cell_backup_findings(self.root, self.manifest, "G", "SEC")
        self.assertEqual(len(scope), 3)
        self.assertEqual({f["evidence"]["status"] for f in scope},
                         {"advisor_confirmed"})

    def test_the_backup_round_is_still_dispatched(self):
        self._cell(verdicts_for=self._dupes)
        res = verify._verify_backup_execute(self.root, self.manifest, "claude",
                                            ocrdb.load_bundle())
        self.assertIsNotNone(res, "no adversarial backup entry dispatched")

    def test_driver_and_synthesis_agree_on_the_winner(self):
        cell = self._cell(verdicts_for=self._dupes)
        verdicts = verify._part_verdicts(self.root, "G", "SEC", "primary", 0)
        by_fid = {}
        for v in verdicts:
            by_fid.setdefault(str(v["finding_id"]), []).append(v)
        for f in cell:
            # run_id=None: `_part_verdicts` reads a per-cell FILE, so it never
            # stamps one, and the driver path passes none either.
            synthesis = evidence.match_verdict_by_id(f, by_fid)
            driver = evidence.by_finding_id(verdicts, "primary")[str(f["id"])]
            self.assertEqual(driver["verdict"], synthesis["verdict"])
            self.assertEqual(driver["verdict"], "CONFIRMED")


class TestAnUnloadableBackupReturnIsCapped(TestBackupCellFixture):
    """#3185 (M5): the backup round charged nothing, so an unloadable backup
    bundle re-dispatched forever. Every dispatch is charged now, and the round
    is done at the cap -- its claims stay unadjudicated at synthesis."""

    def test_an_unloadable_backup_return_is_dispatched_at_most_three_times(self):
        self._cell()
        dispatches = 0
        for _ in range(8):
            res = verify._verify_backup_execute(self.root, self.manifest, "claude",
                                                ocrdb.load_bundle())
            if res is None:
                break
            dispatches += 1
            with open(verify._verify_out_file(self.root, "G", "SEC", "backup"), "w") as fh:
                fh.write("not json")
        self.assertEqual(3, dispatches)
        self.assertTrue(verify._verify_backup_done(self.root, self.manifest))


class BackupDispatch(TestBackupCellFixture):
    """The backup cell dispatched, answered and read back. No test of its own."""

    def _attempts(self):
        with open(runio._pano(self.root, verify._VERIFY_ATTEMPTS_FILE),
                  encoding="utf-8") as fh:
            return json.load(fh)

    def _dispatch(self):
        return verify._verify_backup_execute(self.root, self.manifest, "claude",
                                             ocrdb.load_bundle())

    def _answer(self, part, ids=None):
        """Part `part`'s backup bundle: a verdict for each of `ids`, or for the whole
        slice of the scope that part was handed."""
        if ids is None:
            ids = [f["id"] for f in self.scope[part]]
        runio._write_json(
            verify._verify_out_file(self.root, "G", "SEC", "backup", part),
            {"verdicts": [{"finding_id": fid, "verdict": "CONFIRMED",
                           "reasoning": "checked"} for fid in ids],
             "_panopticon": {"run_id": self.RUN_ID, "role": "domain_advisor",
                             "domain": "SEC", "group": "G", "stage": "backup"}})

    def _scope_ids(self):
        return [f["id"] for f in
                verify._cell_backup_findings(self.root, self.manifest, "G", "SEC")]

    def _loaded(self):
        """(verdicts by finding id, per-file stamps, unloadable rows) as synthesis loads
        them: through this run's own dispatch record (#3702)."""
        accepted = {}
        by_fid, unloadable = evidence.load_verdict_bundles(
            runio._pano(self.root, "verdicts"), accepted=accepted,
            scope=scope_mod.Scope.load(runio._pano(self.root)).handed)
        return by_fid, accepted, unloadable

    def _coverage(self):
        _by_fid, accepted, unloadable = self._loaded()
        return backups_mod.coverage(runio._pano(self.root), accepted, unloadable, self.RUN_ID)


class TestTheBackupPartCountIsRecordedAtDispatch(BackupDispatch):
    """#3679 review F1: a backup scope of more than `_CELL_CLAIMS_CAP` claims is
    split into parts answered separately, and synth cannot infer how many there
    were. Verify records the WHOLE cell's part count beside its charge, in the same
    write, and synth answers the cell only when every part did. #3695: the claim ids
    the cell was handed are recorded in that write too."""

    def test_one_part_is_recorded_beside_the_charge(self):
        self._cell()
        ids = self._scope_ids()
        self.assertEqual(3, len(ids))
        self.assertIsNotNone(self._dispatch())
        self.assertEqual({"G/SEC/backup": 1, "G/SEC/backup/parts": 1,
                          "G/SEC/backup/claims": ids,
                          "G/SEC/backup/part_size": verify._CELL_CLAIMS_CAP}, self._attempts())

    def test_a_chunked_cell_records_every_part_and_keeps_the_count_on_redispatch(self):
        with mock.patch.object(verify, "_CELL_CLAIMS_CAP", 2):
            self._cell()
            self.scope = verify._cell_chunks(
                verify._cell_backup_findings(self.root, self.manifest, "G", "SEC"))
            self.assertEqual(2, len(self.scope))
            ids = self._scope_ids()
            self.assertIsNotNone(self._dispatch())
            self.assertEqual({"G/SEC/backup": 1, "G/SEC/backup/parts": 2,
                              "G/SEC/backup/claims": ids, "G/SEC/backup/part_size": 2},
                             self._attempts())
            # Part 0 answers and part 1 never comes back: the re-dispatch sends part 1
            # alone, but the cell still has two parts. (#3740: both were launched, which
            # the loop records; part 1 emitted again without that is not charged.)
            self._answer(0)
            budget.handouts_ended(self.root, requests.load_dispatch_request(self.root)["entries"])
            self.assertIsNotNone(self._dispatch())
            entries = requests.load_dispatch_request(self.root)["entries"]
            self.assertEqual(1, len(entries))
            # #3695: ...and its whole scope, in order, not only the claims re-sent.
            self.assertEqual({"G/SEC/backup": 2, "G/SEC/backup/parts": 2,
                              "G/SEC/backup/claims": ids, "G/SEC/backup/part_size": 2},
                             self._attempts())
        # The seat's probe, through the real loader: one part of two is unanswered.
        # Read outside the patch: the record says how big a part is (#3702).
        block = self._coverage()
        self.assertEqual({"summoned": 1, "answered": 0, "unanswered": 1, "unloadable": 0,
                          "claims_scoped": 3, "claims_unanswered": 1, "scope_not_recorded": 0,
                          "scope_not_recorded_unloadable": 0, "record_unreadable": False}, block)
        self._answer(1)
        self.assertEqual(1, self._coverage()["answered"])

    def test_a_planted_part_count_refuses_like_a_planted_charge(self):
        self._cell()
        runio._write_json(runio._pano(self.root, verify._VERIFY_ATTEMPTS_FILE),
                          {"G/SEC/backup/parts": "many"})
        with self.assertRaises(runio.DriverError):
            self._dispatch()

    def test_a_planted_scope_refuses_like_a_planted_charge(self):
        self._cell()
        for planted in (3, "SEC-1", {"SEC-1": 1}, ["SEC-1", 2]):
            with self.subTest(planted=planted):
                runio._write_json(runio._pano(self.root, verify._VERIFY_ATTEMPTS_FILE),
                                  {"G/SEC/backup/claims": planted})
                with self.assertRaises(runio.DriverError) as caught:
                    self._dispatch()
                self.assertIn("G/SEC/backup/claims is not a list of ids", str(caught.exception))


class TestABackupPartIsDoneWhenEveryScopedClaimIsAnswered(BackupDispatch):
    """#3695. A backup part was done once its bundle was labeled, so a backup that
    answered 1 of its 3 scoped claims was never asked again, and the other two went
    without a second opinion that nothing named. A backup part is now done on the
    primary rule: every claim in its slice of the backup round's own scope answered."""

    def _done(self):
        scope = verify._cell_backup_findings(self.root, self.manifest, "G", "SEC")
        return (verify._part_done(self.root, self.manifest, "G", "SEC", "backup", 0, scope),
                verify._verify_cell_done(self.root, self.manifest, "G", "SEC", "backup",
                                         cell=scope),
                verify._verify_backup_done(self.root, self.manifest))

    def test_one_claim_of_three_answered_is_not_done_and_is_asked_again(self):
        self._cell()
        ids = self._scope_ids()
        dispatches = 0
        for _ in range(8):
            if self._dispatch() is None:
                break
            dispatches += 1
            self._answer(0, ids[:1])
            if dispatches < verify._MAX_VERIFY_ATTEMPTS:
                self.assertEqual((False, False, False), self._done())
        # The primary advisor's budget: three dispatches, and then the cell is done with
        # the gap left for synthesis to count.
        self.assertEqual(3, dispatches)
        self.assertEqual((False, True, True), self._done())
        self.assertEqual(3, self._attempts()["G/SEC/backup"])

    def test_a_spent_cell_is_never_dispatched_or_charged_again(self):
        # #3698, the termination pin. The loop no longer treats a spent budget as a
        # good bundle (`persist.is_done` asks about the part alone), so this is what
        # ends the run: after the third dispatch the phase writes no request, charges
        # nothing, and says the round is done, however often it is asked.
        self._cell()
        ids = self._scope_ids()
        for _ in range(verify._MAX_VERIFY_ATTEMPTS):
            self.assertIsNotNone(self._dispatch())
            (entry,) = requests.load_dispatch_request(self.root)["entries"]
            self._answer(0, ids[:1])
            self.assertFalse(persist.is_done(entry))             # short, whatever was spent
        spent = self._attempts()
        self.assertEqual(3, spent["G/SEC/backup"])
        request = runio._pano(self.root, "dispatch-request.json")
        with open(request, "rb") as fh:
            before = fh.read()
        for _ in range(4):
            self.assertIsNone(self._dispatch())
            self.assertTrue(verify._verify_backup_done(self.root, self.manifest))
        self.assertEqual(spent, self._attempts())
        with open(request, "rb") as fh:
            self.assertEqual(before, fh.read())
        self.assertFalse(persist.is_done(entry))

    def test_every_scoped_claim_answered_is_done_after_one_dispatch(self):
        self._cell()
        ids = self._scope_ids()
        self.assertIsNotNone(self._dispatch())
        self.assertEqual((False, False, False), self._done())          # nothing back yet
        self._answer(0, list(reversed(ids)))
        self.assertEqual((True, True, True), self._done())
        self.assertIsNone(self._dispatch())
        self.assertEqual(1, self._attempts()["G/SEC/backup"])

    def test_a_verdict_for_a_claim_nobody_handed_it_answers_nothing(self):
        self._cell()
        ids = self._scope_ids()
        self.assertIsNotNone(self._dispatch())
        self._answer(0, ids[:2] + ["not-in-scope", ids[0]])
        self.assertEqual((False, False, False), self._done())

    def test_the_scope_is_the_backup_rounds_own_not_the_review_cell(self):
        # The primary rejected one claim, so the backup is handed two. Answering those
        # two is answering everything: the review cell's third claim is not owed.
        rejected = []

        def verdicts(fid):
            rejected.append(fid)
            return [{"finding_id": fid, "reasoning": "real",
                     "verdict": "REJECTED" if len(rejected) == 1 else "CONFIRMED"}]

        cell = self._cell(verdicts_for=verdicts)
        ids = self._scope_ids()
        self.assertEqual([f["id"] for f in cell[1:]], ids)
        self.assertIsNotNone(self._dispatch())
        self.assertEqual(ids, self._attempts()["G/SEC/backup/claims"])
        self._answer(0, ids[:1])
        self.assertEqual((False, False, False), self._done())
        self._answer(0, ids)
        self.assertEqual((True, True, True), self._done())

    def test_a_chunked_backup_cell_is_done_part_by_part(self):
        with mock.patch.object(verify, "_CELL_CLAIMS_CAP", 2):
            self._cell()
            self.scope = verify._cell_chunks(
                verify._cell_backup_findings(self.root, self.manifest, "G", "SEC"))
            self.assertIsNotNone(self._dispatch())
            self._answer(0, [self.scope[0][0]["id"]])          # part 0: one of its two
            self._answer(1)                                    # part 1: its one claim
            parts = [verify._part_done(self.root, self.manifest, "G", "SEC", "backup",
                                       part, chunk) for part, chunk in enumerate(self.scope)]
            self.assertEqual([False, True], parts)
            self.assertIsNotNone(self._dispatch())
            entries = requests.load_dispatch_request(self.root)["entries"]
            self.assertEqual(["verify-G-SEC-backup"], [e["id"] for e in entries])

    def test_synthesis_counts_the_two_claims_by_the_same_rule(self):
        self._cell()
        ids = self._scope_ids()
        self.assertIsNotNone(self._dispatch())
        self._answer(0, ids[:1])
        block = self._coverage()
        self.assertEqual((1, 0, 1, 3, 2), tuple(block[key] for key in (
            "summoned", "answered", "unanswered", "claims_scoped", "claims_unanswered")))
        self.assertEqual(["1 backup advisor unanswered",
                          "2 findings unanswered by their backup advisors"],
                         backups_mod.shortfall_reasons(block))
        self._answer(0, ids)
        block = self._coverage()
        self.assertEqual((1, 0, 0), (block["answered"], block["unanswered"],
                                     block["claims_unanswered"]))


class TestAnAdvisorSpeaksOnlyOfTheClaimsItWasHanded(BackupDispatch):
    """#3702. Verdicts are matched to findings by id across the run, and nothing
    asked whether the advisor that wrote one had been handed that claim. A bundle
    that names a claim its part was not handed is not an answer: it is asked for
    again. And the scope each cell and stage is handed is recorded at dispatch,
    for the primary as for the backup, so synthesis can hold each verdict to it."""

    def _primary(self):
        return verify.verify_execute(self.root, self.manifest)

    def _unanswer_primary(self):
        for part in range(3):
            path = verify._verify_out_file(self.root, "G", "SEC", "primary", part)
            if os.path.exists(path):
                os.remove(path)

    def _entries(self):
        return [e["id"] for e in requests.load_dispatch_request(self.root)["entries"]]

    def test_the_primary_records_its_scope_beside_the_charge(self):
        cell = self._cell()
        self._unanswer_primary()
        self.assertEqual("checkpoint", self._primary().kind)
        self.assertEqual(["verify-G-SEC-primary"], self._entries())
        self.assertEqual({"G/SEC/primary": 1, "G/SEC/primary/parts": 1,
                          "G/SEC/primary/claims": [f["id"] for f in cell],
                          "G/SEC/primary/part_size": verify._CELL_CLAIMS_CAP}, self._attempts())

    def test_a_chunked_primary_records_its_whole_scope_and_keeps_it_when_one_part_is_resent(self):
        with mock.patch.object(verify, "_CELL_CLAIMS_CAP", 2):
            cell = self._cell()                       # both parts answered
            ids = [f["id"] for f in cell]
            os.remove(verify._verify_out_file(self.root, "G", "SEC", "primary", 1))
            self._primary()
            self.assertEqual(["verify-G-SEC-primary-part1"], self._entries())
            self.assertEqual({"G/SEC/primary": 1, "G/SEC/primary/parts": 2,
                              "G/SEC/primary/claims": ids, "G/SEC/primary/part_size": 2},
                             self._attempts())

    def test_what_the_primary_was_handed_is_what_synthesis_counts(self):
        cell = self._cell()
        self._unanswer_primary()
        self._primary()
        ids = [f["id"] for f in cell]
        self._cell(verdicts_for=lambda fid: [
            {"finding_id": fid, "verdict": "CONFIRMED", "reasoning": "real"},
            {"finding_id": "COD-%s" % fid, "verdict": "REJECTED", "reasoning": "volunteered"}])
        by_fid, accepted, _unloadable = self._loaded()
        self.assertEqual(set(ids), set(by_fid))
        self.assertEqual((3, 3), tuple(accepted["verdicts-G-SEC.json"][key]
                                       for key in ("kept", "out_of_scope")))

    def test_a_primary_bundle_naming_a_claim_it_was_not_handed_is_asked_for_again(self):
        self._cell(verdicts_for=lambda fid: [
            {"finding_id": fid, "verdict": "CONFIRMED", "reasoning": "real"},
            {"finding_id": "SEC-999", "verdict": "REJECTED", "reasoning": "volunteered"}])
        self.assertFalse(verify._verify_cell_done(self.root, self.manifest, "G", "SEC",
                                                  "primary"))
        for charged in (1, 2, 3):
            self._primary()
            self.assertEqual(["verify-G-SEC-primary"], self._entries())
            self.assertEqual(charged, self._attempts()["G/SEC/primary"])
            # #3740: each round was launched and came back with the same bundle.
            budget.handouts_ended(self.root, requests.load_dispatch_request(self.root)["entries"])
        # The budget is spent with the bundle still there: the phase moves on, and what
        # the bundle says of the claim it was not handed is left for synthesis to drop.
        self.assertTrue(verify._verify_cell_done(self.root, self.manifest, "G", "SEC",
                                                 "primary"))
        self._primary()
        self.assertEqual(["verify-G-SEC-backup"], self._entries())

    def test_a_backup_bundle_naming_a_claim_it_was_not_handed_is_asked_for_again(self):
        self._cell()
        ids = self._scope_ids()
        dispatches = 0
        for _ in range(8):
            if self._dispatch() is None:
                break
            dispatches += 1
            self._answer(0, ids + ["SEC-999"])
            done = verify._part_done(self.root, self.manifest, "G", "SEC", "backup", 0,
                                     verify._cell_backup_findings(
                                         self.root, self.manifest, "G", "SEC"))
            self.assertFalse(done)
        self.assertEqual(3, dispatches)
        self._answer(0, ids)
        self.assertTrue(verify._part_done(
            self.root, self.manifest, "G", "SEC", "backup", 0,
            verify._cell_backup_findings(self.root, self.manifest, "G", "SEC")))

    def test_a_claim_is_answered_by_its_own_part_alone(self):
        """Parts 0..N used to be merged, so part 0's bundle could answer part 1's claim."""
        with mock.patch.object(verify, "_CELL_CLAIMS_CAP", 2):
            self._cell()
            self.scope = verify._cell_chunks(
                verify._cell_backup_findings(self.root, self.manifest, "G", "SEC"))
            first, second = ([f["id"] for f in chunk] for chunk in self.scope)

            def done():
                return [verify._part_done(self.root, self.manifest, "G", "SEC", "backup",
                                          part, chunk) for part, chunk in enumerate(self.scope)]

            self._answer(0, first + second)       # part 0 speaks of part 1's claim too
            self._answer(1, [])                   # part 1 says nothing
            self.assertEqual([False, False], done())
            self._answer(0, first)
            self.assertEqual([True, False], done())
            self._answer(1, second + first[:1])   # part 1 speaks of one of part 0's
            self.assertEqual([True, False], done())
            self._answer(1, second)
            self.assertEqual([True, True], done())

    def test_the_backup_scope_is_decided_by_each_claims_own_part(self):
        """The driver and synthesis must read one bundle the same way (D1): what part 0
        says of part 1's claim decides nothing in either."""
        with mock.patch.object(verify, "_CELL_CLAIMS_CAP", 2):
            ids = [f["id"] for f in self._cell()]
            self._unanswer_primary()
            self._primary()                                       # records the scope
            self.assertEqual(["verify-G-SEC-primary", "verify-G-SEC-primary-part1"],
                             self._entries())

            def verdicts(fid):
                mine = [{"finding_id": fid, "verdict": "CONFIRMED", "reasoning": "real"}]
                if fid == ids[0]:           # part 0 also rejects part 1's claim
                    mine.append({"finding_id": ids[2], "verdict": "REJECTED",
                                 "reasoning": "volunteered"})
                return mine

            self._cell(verdicts_for=verdicts)
            scope = verify._cell_backup_findings(self.root, self.manifest, "G", "SEC")
            self.assertEqual(ids, [f["id"] for f in scope])
        by_fid, accepted, _unloadable = self._loaded()
        self.assertEqual(["CONFIRMED"], [v["verdict"] for v in by_fid[ids[2]]])
        self.assertEqual(1, accepted["verdicts-G-SEC.json"]["out_of_scope"])
        self.assertEqual("CONFIRMED",
                         evidence.match_verdict_by_id({"id": ids[2]}, by_fid)["verdict"])

    def test_a_part_that_speaks_of_another_cells_claim_does_not_shrink_its_own_scope(self):
        self._cell(verdicts_for=lambda fid: [
            {"finding_id": fid, "verdict": "CONFIRMED", "reasoning": "real"},
            {"finding_id": "COD-1", "verdict": "REJECTED", "reasoning": "volunteered"}])
        self.assertEqual(3, len(self._scope_ids()))


class TestNoBackupEntryIsEverDispatchedWithAnEmptyGrant(TestBackupCellFixture):
    """Fix round 3, D2, at the layer the invariant is about: the dispatch
    REQUEST. An empty `files` list is a deny-all read fence (the guard refuses
    every Read, Grep and Glob), so an entry carrying one asks an advisor to
    adjudicate with nothing."""

    def _entries(self, loc_file):
        self._cell(loc_file=loc_file)
        # #3185: each location is its own FIRST dispatch -- the backup round now
        # charges every dispatch, and this fixture reuses one root across them.
        if os.path.exists(runio._pano(self.root, verify._VERIFY_ATTEMPTS_FILE)):
            os.remove(runio._pano(self.root, verify._VERIFY_ATTEMPTS_FILE))
        res = verify._verify_backup_execute(self.root, self.manifest, "claude",
                                            ocrdb.load_bundle())
        self.assertIsNotNone(res)
        return requests.load_dispatch_request(self.root)["entries"]

    def test_every_dispatched_entry_has_a_non_empty_read_grant(self):
        for loc in ("src/a.py", "./", " ", "", "."):
            for entry in self._entries(loc):
                self.assertTrue(entry["files"], (loc, entry["id"]))
                self.assertTrue(entry["scope"]["files"], (loc, entry["id"]))


class TestAGroupWithNoFilesGetsNoBackupEntry(TestBackupCellFixture):
    """Fix round 4, N2. The never-empty invariant was enforced inside `grant()`,
    which guarantees it by falling back to the GROUP's file list -- so the
    guarantee was conditional on that list being non-empty. A group carrying
    `files: []` fell back to nothing and an entry shipped a deny-all fence.

    Unreachable through the pipeline (`discovery_catalog.assign_scoped` never writes an
    empty group), so this is defence in depth. The invariant is made
    unconditional at the layer it is about: a group with no files has nothing to
    verify, so no backup entry is BUILT for it -- and the done-predicate agrees,
    because a cell nobody will ever dispatch must not hold the phase open."""

    def _no_files(self):
        self._cell(files=[])

    def test_no_entry_is_dispatched_for_a_group_with_no_files(self):
        self._no_files()
        res = verify._verify_backup_execute(self.root, self.manifest, "claude",
                                            ocrdb.load_bundle())
        self.assertIsNone(res, "a backup entry was built for an empty group")

    def test_the_skip_is_recorded_not_silent(self):
        self._no_files()
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            verify._verify_backup_execute(self.root, self.manifest, "claude",
                                          ocrdb.load_bundle())
        self.assertIn("G", err.getvalue())
        self.assertIn("no files", err.getvalue())

    def test_the_phase_does_not_hang_on_the_skipped_cell(self):
        # A cell that will never be dispatched must not leave `verify` waiting
        # on a verdict file that can never arrive.
        self._no_files()
        self.assertTrue(verify._verify_backup_done(self.root, self.manifest))

    def test_a_group_with_files_still_gets_its_entry(self):
        self._cell()
        res = verify._verify_backup_execute(self.root, self.manifest, "claude",
                                            ocrdb.load_bundle())
        self.assertIsNotNone(res)
        for entry in requests.load_dispatch_request(self.root)["entries"]:
            self.assertTrue(entry["files"])


class TestPartialDependencyAuditReachesTheAdvisor(unittest.TestCase):
    """#1646 ruling 3: pip-audit is handed a GENERATED requirements list.

    The advisor is told, in its own prompt, that the audit was partial --
    advisor.md instructs it to "verify the package and version are actually
    present" for a dependency claim, and a reviewer reasoning from an audit it
    believes to be complete will draw a conclusion the audit cannot support.
    The count is read off THIS run's manifest, never asserted here.
    """

    def _root(self, sanitized):
        d = tempfile.mkdtemp()
        self.addCleanup(lambda: __import__("shutil").rmtree(d, ignore_errors=True))
        os.makedirs(runio._pano(d), exist_ok=True)
        if sanitized is not None:
            runio._write_json(runio._pano(d, "tools-manifest.json"),
                              {"schema_version": 1, "run_id": "r",
                               "selected": ["pip-audit"], "produced": ["pip-audit"],
                               "sanitized": sanitized})
        return d

    _BLOCK = {"pip-audit": {"source": "requirements.txt", "kept": 2,
                            "dropped": [{"line": "-e .", "reason": "editable"},
                                        {"line": "./v/p", "reason": "local path"}]}}

    def _prompt(self, root, source="tool:pip-audit"):
        finding = {"id": "T-1", "severity": "HIGH", "source": source,
                   "location": {"file": "requirements.txt", "line_start": 1}}
        return verify_tools._tool_verify_entry(root, {"run_id": "r"}, "q1",
                                               finding, "claude")["prompt"]

    def test_a_pip_audit_claim_is_told_the_audit_was_partial(self):
        prompt = self._prompt(self._root(self._BLOCK))
        self.assertIn("pip-audit: 2 requirement lines not audited "
                      "(editable/local/VCS)", prompt)

    def test_the_count_is_the_true_total_not_the_listed_rows(self):
        root = self._root({"pip-audit": {
            "source": "requirements.txt", "kept": 0,
            "dropped": [{"line": "-e .", "reason": "editable"}],
            "dropped_truncated": 299}})
        self.assertIn("pip-audit: 300 requirement lines not audited",
                      self._prompt(root))

    def test_another_tools_claim_is_not(self):
        prompt = self._prompt(self._root(self._BLOCK), source="tool:bandit")
        self.assertNotIn("requirement lines not audited", prompt)

    def test_a_fully_audited_run_says_nothing(self):
        root = self._root({"pip-audit": {"source": "requirements.txt",
                                         "kept": 9, "dropped": []}})
        self.assertNotIn("requirement lines not audited", self._prompt(root))

    def test_no_manifest_says_nothing_rather_than_nothing_dropped(self):
        self.assertNotIn("requirement lines not audited",
                         self._prompt(self._root(None)))

    def test_a_hostile_manifest_costs_the_note_not_the_dispatch(self):
        for bad in ("nope", {"pip-audit": "nope"}, {"pip-audit": {"dropped": 7}}):
            with self.subTest(value=repr(bad)):
                prompt = self._prompt(self._root(bad))
                self.assertNotIn("requirement lines not audited", prompt)
                self.assertIn("Repo root:", prompt)


class TestTheBackupIsToldWhatCouldNotBeResolved(unittest.TestCase):
    """#1688: a claim names `config.py`, the tree holds two DIFFERENT files by
    that name, and the closure refuses to guess -- granting the wrong one would
    point a read fence at evidence the claim was not about. The refusal is
    DISCLOSED to the advisor instead of left for it to discover as a file it
    cannot open: a controller-authored `missing_evidence` seed, rendered into
    the dispatch BEFORE the advisor runs and never read back from a verdict.
    """

    RUN_ID = "run-ambiguous"

    def setUp(self):
        self._t = tempfile.TemporaryDirectory()
        self.root = os.path.realpath(self._t.name)
        self.addCleanup(self._t.cleanup)
        self.manifest = {"run_id": self.RUN_ID, "host": "claude",
                         "security_mode": "standard", "flags": {}}

    def _write(self, rel, text="import os\n"):
        path = os.path.join(self.root, rel)
        os.makedirs(os.path.dirname(path) or self.root, exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)
        return rel

    def _repo(self):
        self._write("src/a.py")
        self._write("src/one/config.py", "KEY = 1\n")
        self._write("src/two/config.py", "KEY = 2\n")
        return ["src/a.py", "src/one/config.py", "src/two/config.py"]

    def _claim(self, **extra):
        claim = {"id": "F1", "code": "SEC-A1A", "severity": "CRITICAL",
                 "title": "the secret is read from the wrong place",
                 "category": "SEC",
                 "location": {"file": "src/a.py", "line_start": 1},
                 "description": "the secret comes from config.py at import"}
        claim.update(extra)
        return claim

    def _prompt(self, files, scope):
        ambiguous = []
        grant = verify._backup_grant(self.root, files, scope, ambiguous)
        return verify._verify_entry(
            self.root, self.manifest, "G", "SEC", grant["granted"], scope,
            "claude", ocrdb.load_bundle(), "backup", grant=grant,
            ambiguous=ambiguous)["prompt"]

    def test_the_backup_prompt_names_the_ambiguity_and_its_count(self):
        prompt = self._prompt(self._repo(), [self._claim()])
        self.assertIn("ambiguous: config.py (2 candidates, differing)", prompt)
        self.assertIn("missing_evidence", prompt)

    def test_neither_candidate_is_granted(self):
        files = self._repo()
        grant = verify._backup_grant(self.root, files, [self._claim()])
        self.assertEqual(grant["granted"], ["src/a.py"])

    def test_a_resolvable_name_is_granted_and_nothing_is_disclosed(self):
        # The same claim against a tree with ONE config.py: the file is in the
        # grant and the advisor is told nothing it does not need.
        self._write("src/a.py")
        files = ["src/a.py", self._write("src/one/config.py", "KEY = 1\n")]
        prompt = self._prompt(files, [self._claim()])
        self.assertIn(os.path.join(self.root, "src/one/config.py"), prompt)
        self.assertNotIn("ambiguous:", prompt)

    def test_a_primary_entry_carries_no_disclosure(self):
        files = self._repo()
        entry = verify._verify_entry(
            self.root, self.manifest, "G", "SEC", files, [self._claim()],
            "claude", ocrdb.load_bundle(), "primary")
        self.assertNotIn("ambiguous:", entry["prompt"])

    def test_the_dispatched_backup_entry_carries_the_disclosure(self):
        # The wiring, at the layer it matters: what `_verify_backup_execute`
        # actually writes into the dispatch request.
        files = self._repo()
        runio._write_json(runio._pano(self.root, "groups.json"),
                          {"groups": [{"name": "G", "files": files}]})
        runio._write_json(runio._pano(self.root, "coverage-G.json"),
                          {"effective": ["SEC"]})
        runio._write_json(runio._pano(self.root, "findings-G-SEC.json"),
                          {"findings": [self._claim()],
                           "_panopticon": {"run_id": self.RUN_ID,
                                           "role": "domain_panel",
                                           "domain": "SEC", "group": "G"}})
        cell = review._load_cell_findings(self.root, self.manifest, "G", "SEC")
        os.makedirs(runio._pano(self.root, "verdicts"), exist_ok=True)
        runio._write_json(
            verify._verify_out_file(self.root, "G", "SEC", "primary"),
            {"verdicts": [{"finding_id": f["id"], "verdict": "CONFIRMED",
                           "reasoning": "real"} for f in cell],
             "_panopticon": {"run_id": self.RUN_ID, "role": "domain_advisor",
                             "domain": "SEC", "group": "G",
                             "stage": "primary"}})
        res = verify._verify_backup_execute(self.root, self.manifest, "claude",
                                            ocrdb.load_bundle())
        self.assertIsNotNone(res, "no adversarial backup entry dispatched")
        entries = requests.load_dispatch_request(self.root)["entries"]
        self.assertTrue(entries)
        for entry in entries:
            self.assertIn("ambiguous: config.py (2 candidates, differing)",
                          entry["prompt"])
            # and the fence itself is unchanged: neither candidate is readable.
            self.assertEqual(entry["files"],
                             [os.path.join(self.root, "src/a.py")])

    def test_a_hostile_verdict_cannot_alter_the_disclosure(self):
        # Item 11/14's boundary: the disclosure is a function of the tree and
        # the claims alone. A verdict bundle on disk -- carrying a forged
        # `evidence_scope`, a public `missing_evidence` and the controller's own
        # `_backup_missing_evidence` carrier -- changes nothing about it.
        files = self._repo()
        before = self._prompt(files, [self._claim()])
        runio._write_json(
            verify._verify_out_file(self.root, "G", "SEC", "backup"),
            {"verdicts": [{"finding_id": "F1", "verdict": "REJECTED",
                           "missing_evidence": ["src/two/config.py"],
                           "_backup_missing_evidence": [],
                           "evidence_scope": {"granted": ["/etc/shadow"],
                                              "cap": 99}}],
             "_panopticon": {"run_id": self.RUN_ID, "role": "domain_advisor",
                             "domain": "SEC", "group": "G",
                             "stage": "backup"}})
        self.assertEqual(self._prompt(files, [self._claim()]), before)
        self.assertIn("ambiguous: config.py (2 candidates, differing)", before)
        self.assertNotIn("/etc/shadow", before)

    def test_a_claim_cannot_forge_a_disclosure_of_its_own(self):
        # The claim is agent-authored too. Its free text reaches the resolver
        # (that is the closure's whole point) but nothing it carries is copied
        # into the disclosure: the records come from what the TREE holds.
        files = self._repo()
        hostile = self._claim(
            missing_evidence=["/etc/shadow"],
            evidence_scope={"granted": ["/etc/shadow"]},
            ambiguous=[{"name": "planted.py", "reason": "ambiguous",
                        "candidates": 9}])
        prompt = self._prompt(files, [hostile])
        self.assertIn("ambiguous: config.py (2 candidates, differing)", prompt)
        self.assertNotIn("ambiguous: planted.py", prompt)


#: The catalog's real loader, kept before any test of the class below replaces it.
_SHIPPED_CATALOG = ocrdb.load_bundle


class TestTheVerifyGatesScoreOnThePublishedSeverity(unittest.TestCase):
    """#3875. Whether a cell gets a primary advisor, and whether a confirmed claim
    gets a backup, was scored on the severity the reviewer CLAIMED. The report
    publishes the one the range discipline leaves, so `SEC-A2A` filed LOW was
    published CRITICAL without anyone having been asked, and one filed MEDIUM and
    confirmed once failed the gate without its second opinion. Both gates score on
    the higher of the two, against the run's catalog, in every place that asks:
    execute, done, the backup round, and the reply check that re-derives its scope."""

    RUN_ID = "run-3875"
    ABSENT = object()

    def setUp(self):
        self._t = tempfile.TemporaryDirectory()
        self.root = os.path.realpath(self._t.name)
        self.addCleanup(self._t.cleanup)
        os.makedirs(runio._pano(self.root, "verdicts"), exist_ok=True)
        self.manifest = {"run_id": self.RUN_ID, "host": "claude",
                         "security_mode": "standard", "flags": {}}

    @staticmethod
    def _with_ranges():
        """A catalog in which every code has a `severity_range`: the shipped one, since
        OCRDb 0.7.0 (#3856). Read by the real loader, whatever a test has put in its
        place."""
        return _SHIPPED_CATALOG()

    @staticmethod
    def _without_ranges():
        """The shipped catalog with every `severity_range` taken out."""
        return shipped_catalog_with_ranges_stripped()

    def _run_on(self, bundle):
        """Every read of the catalog from here on gives `bundle`; returns the reads."""
        reads = []

        def load(path=None):
            reads.append(path)
            return bundle
        patch = mock.patch.object(ocrdb, "load_bundle", load)
        patch.start()
        self.addCleanup(patch.stop)
        return reads

    def _one_claim(self, severity, code="SEC-A2A", override=ABSENT, primary=None,
                   where="src/a.py"):
        """One SEC cell holding one claim as its reviewer wrote it, at `where`.
        `primary` is the verdict its primary advisor has given, if it has answered."""
        path = os.path.join(self.root, *where.split("/"))
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("import os\n")
        claim = {"title": "the claim", "severity": severity, "domain": "SEC", "code": code,
                 "category": "injection", "location": {"file": where, "line_start": 1}}
        if override is not self.ABSENT:
            claim["severity_override"] = override
        runio._write_json(runio._pano(self.root, "groups.json"),
                          {"groups": [{"name": "G", "files": [where]}]})
        runio._write_json(runio._pano(self.root, "coverage-G.json"), {"effective": ["SEC"]})
        runio._write_json(runio._pano(self.root, "findings-G-SEC.json"), {
            "findings": [claim],
            "_panopticon": {"run_id": self.RUN_ID, "role": "domain_panel",
                            "domain": "SEC", "group": "G"}})
        cell = review._load_cell_findings(self.root, self.manifest, "G", "SEC")
        if primary:
            runio._write_json(
                verify._verify_out_file(self.root, "G", "SEC", "primary", 0),
                {"verdicts": [{"finding_id": f["id"], "verdict": primary, "reasoning": "r"}
                              for f in cell],
                 "_panopticon": {"run_id": self.RUN_ID, "role": "domain_advisor",
                                 "domain": "SEC", "group": "G", "stage": "primary"}})
        return cell

    def _asked(self):
        """The stages of the round `verify_execute` puts on the table now."""
        result = verify.verify_execute(self.root, self.manifest)
        if result.kind != "checkpoint":
            return []
        with open(runio._pano(self.root, "dispatch-request.json"), encoding="utf-8") as fh:
            return [entry["stage"] for entry in json.load(fh)["entries"]]

    def test_a_claim_the_report_will_raise_is_put_to_the_primary_advisor(self):
        """The issue's first two rows, at the phase."""
        for code, published in (("SEC-A2A", "CRITICAL"), ("SEC-A1A", "HIGH")):
            with self.subTest(code=code):
                bundle = self._with_ranges()
                self._run_on(bundle)
                claim, = self._one_claim("LOW", code)
                self.assertEqual(("LOW", published),
                                 (claim["severity"],
                                  codes_mod.severity_after_discipline(claim, bundle)))
                self.assertFalse(verify.verify_done(self.root, self.manifest))
                self.assertEqual(["primary"], self._asked())

    def test_done_and_execute_agree_on_every_catalog(self):
        """One decision: a round `done` says is owed is one `execute` dispatches, and
        the other way about. With no ranges a claim below its default stands as filed,
        and nobody is asked; with an override that gives no reason it is raised to the
        default on any catalog, and somebody is."""
        for name, bundle, override, owed in (
                ("ranges", self._with_ranges(), self.ABSENT, True),
                ("no ranges", self._without_ranges(), self.ABSENT, False),
                ("no ranges, an override with no reason", self._without_ranges(), {}, True),
                ("ranges, a lowering that stands", self._with_ranges(),
                 {"reason": "test-or-fixture-scope: only the fixture's own file"}, False)):
            with self.subTest(name):
                self._run_on(bundle)
                self._one_claim("LOW", override=override)
                self.assertEqual(not owed, verify.verify_done(self.root, self.manifest))
                self.assertEqual(["primary"] if owed else [], self._asked())

    def test_a_confirmed_claim_gets_its_backup_on_the_published_severity(self):
        """The third row. MEDIUM confirmed once scores 2.4, under the backup's floor;
        the CRITICAL it is published at scores 24."""
        bundle = self._with_ranges()
        self._run_on(bundle)
        claim, = self._one_claim("MEDIUM", primary="CONFIRMED")
        scope = verify._cell_backup_findings(self.root, self.manifest, "G", "SEC", bundle)
        self.assertEqual([claim["id"]], [f["id"] for f in scope])
        self.assertFalse(verify._verify_backup_done(self.root, self.manifest, bundle))
        self.assertFalse(verify.verify_done(self.root, self.manifest))
        self.assertEqual(["backup"], self._asked())
        # With no catalog to publish it by, it is MEDIUM, and has no backup.
        self.assertEqual([], verify._cell_backup_findings(
            self.root, self.manifest, "G", "SEC", None))

    def test_the_reply_check_scopes_the_backup_as_the_phase_does(self):
        """`persist` re-derives the backup round's scope to hold a reply to it. It
        holds no catalog of its own, so the scope reads the run's: scored as claimed
        there, the part the phase dispatched had no claims to answer and its reply was
        refused as part 0 of a cell with no parts."""
        bundle = self._with_ranges()
        reads = self._run_on(bundle)
        claim, = self._one_claim("MEDIUM", primary="CONFIRMED")
        self.assertEqual(["backup"], self._asked())
        del reads[:]
        handed = persist._verify_claims(self.root, self.manifest, "G", "SEC", "backup")
        self.assertEqual([claim["id"]], [f["id"] for f in handed])
        self.assertEqual(1, len(reads), "the catalog, read where no caller holds one")
        with open(runio._pano(self.root, "dispatch-request.json"), encoding="utf-8") as fh:
            entry, = json.load(fh)["entries"]
        reply = {"verdicts": [{"finding_id": claim["id"], "verdict": "CONFIRMED",
                               "reasoning": "checked"}],
                 "_panopticon": {"run_id": self.RUN_ID, "role": "domain_advisor",
                                 "domain": "SEC", "group": "G", "stage": "backup"}}
        self.assertEqual((True, ""), persist.accepts(entry, reply))
        self.assertFalse(persist.is_done(entry))
        runio._write_json(entry["out_file"], reply)
        self.assertTrue(persist.is_done(entry))
        self.assertTrue(verify.verify_done(self.root, self.manifest))

    def test_a_claim_the_report_will_lower_is_asked_about_as_before(self):
        """The higher of the two, never the published alone. `COD-A1A` filed CRITICAL
        with no override is published MEDIUM where there are ranges. Scored as
        published, its backup (2.4 against a floor of 8) would no longer be summoned."""
        bundle = self._with_ranges()
        self._run_on(bundle)
        claim, = self._one_claim("CRITICAL", "COD-A1A")
        self.assertEqual("MEDIUM", codes_mod.severity_after_discipline(claim, bundle))
        self.assertEqual(["primary"], self._asked())
        self._one_claim("CRITICAL", "COD-A1A", primary="CONFIRMED")
        self.assertEqual(["backup"], self._asked())

    def test_a_claim_under_a_doc_tree_is_asked_about_before_the_policy_has_spoken(self):
        """The seat's note on #3879, accepted as it is. The phase scores a cell as it
        was filed; the doc-tree policy (#487) answers later, in the report, where the
        claim is published INFO (`tests/synth/test_doc_tree_downgrade.py`). So
        `SEC-A1A` filed LOW under `src/plans/` is asked about as its default, HIGH.
        It fails closed: an advisor is asked about a claim that could not have gated."""
        import scripts.synth.findings as findings_mod
        bundle = self._with_ranges()
        self._run_on(bundle)
        claim, = self._one_claim("LOW", "SEC-A1A", where="src/plans/notes.md")
        self.assertTrue(any(fnmatch.fnmatch(claim["location"]["file"], glob)
                            for glob in findings_mod.DOC_PATH_GLOBS))
        self.assertFalse(findings_mod.governed_by_doc_policy(claim))    # not yet
        self.assertEqual("HIGH", codes_mod.severity_after_discipline(claim, bundle))
        self.assertEqual(["primary"], self._asked())

    def test_done_reads_the_catalog_once_and_names_one_it_cannot_read(self):
        reads = self._run_on(self._with_ranges())
        self._one_claim("MEDIUM", primary="CONFIRMED")
        del reads[:]
        self.assertFalse(verify.verify_done(self.root, self.manifest))
        self.assertEqual(1, len(reads))

        def unreadable(path=None):
            raise ValueError("OCRDb bundle x unreadable: gone")
        with mock.patch.object(ocrdb, "load_bundle", unreadable):
            for ask in (lambda: verify.verify_done(self.root, self.manifest),
                        lambda: verify._verify_backup_done(self.root, self.manifest),
                        lambda: verify._cell_backup_findings(
                            self.root, self.manifest, "G", "SEC")):
                with self.assertRaisesRegex(runio.DriverError, "OCRDb bundle unreadable"):
                    ask()

"""Tests for scripts.phases.coverage: the scout checkpoint, chunk maps, attempts and
per-group domains.
"""
import contextlib
import io
import os
import tempfile
import unittest
from unittest import mock

from scripts import hosts
from tests._test_helpers import write_host_evidence
import scripts.plan_contract as plan_contract
import scripts.phases.runio as runio
import scripts.phases.requests as requests
import scripts.phases.coverage as coverage
import scripts.groups_schema as groups_schema
import scripts.phases.review as review
import scripts.model_resolver as model_resolver
import scripts.synth.coverage_io as coverage_io


class TestCoveragePhase(unittest.TestCase):
    def setUp(self):
        self._t = tempfile.TemporaryDirectory()
        self.root = os.path.realpath(self._t.name)
        os.makedirs(runio._pano(self.root))
        self.addCleanup(self._t.cleanup)
        self.manifest = {"run_id": "R", "security_mode": "standard", "host": "claude"}
        # #1344 F3: this suite exercises a "claude" host and expects the old
        # enforced/guarded answers; that now requires PROVEN evidence, not just
        # the claim. Prove every capability claude claims once, here, so every
        # test in this class keeps asserting what it always meant to assert.
        write_host_evidence(self.root, {c: hosts.PROVEN for c in hosts.CAPABILITIES})

    def _groups_json(self, groups):
        runio._write_json(runio._pano(self.root, "groups.json"), {"groups": groups})

    def _groups_yml(self, body):
        with open(os.path.join(self.root, "panopticon.yml"), "w") as fh:
            fh.write("version: 1\n")
            fh.write(body)

    def test_emits_scout_checkpoint_when_scout_absent(self):
        self._groups_json([{"name": "Auth", "files": ["a.py"]}])
        self._groups_yml("groups:\n  Auth:\n    match: ['a.py']\n    panels: [SEC]\n")
        with mock.patch("scripts.dispatch.render_prompt",
                        return_value="SCOUT-BODY"), \
             mock.patch("scripts.dispatch.registered_agent_name",
                        return_value="panopticon-scout"):
            result = coverage.coverage_execute(self.root, self.manifest)
        self.assertEqual(result.kind, "checkpoint")
        self.assertEqual(result.checkpoint, "scout")
        self.assertIsNone(result.group)                 # #1056: batched, not per-group
        req = runio._load_json(runio._pano(self.root, "dispatch-request.json"))
        self.assertEqual(req["checkpoint"], "scout")
        entry = req["entries"][0]
        self.assertTrue(entry["out_file"].endswith("scout-Auth.json"))
        self.assertEqual(entry["out_file"], os.path.abspath(entry["out_file"]))
        self.assertTrue(entry["enforced"])              # claude host
        # #1608: return-persist by construction, and the entry now SAYS so --
        # an adapter keys on one field for every entry it must persist.
        self.assertEqual("return_json", entry["delivery"])
        self.assertNotIn("DELIVERY: return-persist", entry["prompt"])   # no Write, no preamble

    def test_scout_entry_derives_delivery_through_the_helper(self):
        # Sentinel: a builder that hard-codes "return_json" passes the literal
        # assertion above and is still not derived. Patch the helper.
        self._groups_json([{"name": "Auth", "files": ["a.py"]}])
        self._groups_yml("groups:\n  Auth:\n    match: ['a.py']\n    panels: [SEC]\n")
        with mock.patch("scripts.dispatch.render_prompt", return_value="SCOUT-BODY"), \
             mock.patch("scripts.dispatch.registered_agent_name",
                        return_value="panopticon-scout"), \
             mock.patch.object(requests, "delivery",
                               return_value=("SENTINEL-MODE", "SENTINEL-PREFIX ")) as dl:
            coverage.coverage_execute(self.root, self.manifest)
        entry = runio._load_json(runio._pano(self.root, "dispatch-request.json"))["entries"][0]
        self.assertEqual("SENTINEL-MODE", entry["delivery"])
        self.assertTrue(entry["prompt"].startswith(requests.entry_marker(entry["id"]) + "SENTINEL-PREFIX "))
        (host, _evidence, role_file, out_file), _kw = dl.call_args
        self.assertEqual((self.manifest.get("host", "claude"), "scout.md", entry["out_file"]),
                         (host, role_file, out_file))

    def test_scout_entry_carries_marker_and_file_scope(self):
        self._groups_json([{"name": "Auth", "files": ["a.py"]}])
        self._groups_yml("groups:\n  Auth:\n    match: ['a.py']\n    panels: [SEC]\n")
        with mock.patch("scripts.dispatch.render_prompt", return_value="SCOUT-BODY"):
            coverage.coverage_execute(self.root, self.manifest)
        entry = runio._load_json(runio._pano(self.root, "dispatch-request.json"))["entries"][0]
        self.assertEqual("panopticon-entry: " + entry["id"], entry["marker"])
        self.assertTrue(entry["prompt"].startswith(entry["marker"] + "\n"))
        # The stamped prompt file is the one extra read the scope grants
        # (Claude family PR): the agent may read its own prompt, nothing else.
        self.assertEqual(requests.scope(files=entry["files"], reads=[entry["prompt_file"]]),
                         entry["scope"])

    def test_group_files_containing_reverse_looks_up_the_group(self):
        # coverage_execute does not itself run discovery (that's a separate
        # phase); write groups.json directly, the shape group_files_containing reads.
        self._groups_json([{"name": "Auth", "files": ["a.py"]}])
        a = os.path.abspath(os.path.join(self.root, "a.py"))
        self.assertEqual([a], coverage.group_files_containing(self.root, "a.py"))
        # R-P5-2: an ungrouped file confines to itself; no location confines to nothing
        stray = os.path.abspath(os.path.join(self.root, "nowhere.py"))
        self.assertEqual([stray], coverage.group_files_containing(self.root, "nowhere.py"))
        self.assertEqual([], coverage.group_files_containing(self.root, None))

    def test_group_files_containing_with_no_groups_profile_confines_to_the_file(self):
        # T3 (#3411): before discovery has written groups.json -- or with none at all -- a
        # file is its own cell, and no location still confines to nothing.
        self.assertFalse(os.path.exists(runio._pano(self.root, "groups.json")))
        a = os.path.abspath(os.path.join(self.root, "a.py"))
        self.assertEqual([a], coverage.group_files_containing(self.root, "a.py"))
        self.assertEqual([], coverage.group_files_containing(self.root, ""))
        self._groups_json([])
        self.assertEqual([a], coverage.group_files_containing(self.root, "a.py"))

    def test_scout_entry_binds_the_resolved_model(self):
        # #1344 F4 (b). Sentinel, not a literal: a builder that hard-coded the
        # profile's value would pass a literal and still not be bound.
        self._groups_json([{"name": "Auth", "files": ["a.py"]}])
        self._groups_yml("groups:\n  Auth:\n    match: ['a.py']\n    panels: [SEC]\n")
        with mock.patch("scripts.dispatch.render_prompt", return_value="SCOUT-BODY"), \
             mock.patch("scripts.dispatch.registered_agent_name",
                        return_value="panopticon-scout"), \
             mock.patch.object(model_resolver, "resolve_model",
                               return_value={"model": "SENTINEL-SCOUT"}) as rm:
            coverage.coverage_execute(self.root, self.manifest)
        entry = runio._load_json(runio._pano(self.root, "dispatch-request.json"))["entries"][0]
        self.assertEqual("SENTINEL-SCOUT", entry["model"])
        rm.assert_any_call(self.manifest.get("host", "claude"), "scout")

    def test_scout_entries_carry_their_scope_as_absolute_paths(self):
        # spec 7.2: machine-readable, exactly as out_file is for the write
        # guard. Same resolution the prose list uses, so the two cannot name
        # different trees.
        self._groups_json([{"name": "Auth", "files": ["a.py"]}])
        self._groups_yml("groups:\n  Auth:\n    match: ['a.py']\n    panels: [SEC]\n")
        with mock.patch("scripts.dispatch.render_prompt", return_value="SCOUT-BODY"), \
             mock.patch("scripts.dispatch.registered_agent_name",
                        return_value="panopticon-scout"):
            coverage.coverage_execute(self.root, self.manifest)
        req = runio._load_json(runio._pano(self.root, "dispatch-request.json"))
        expected = [os.path.abspath(os.path.join(self.root, "a.py"))]
        for e in req["entries"]:
            with self.subTest(entry=e["id"]):
                self.assertEqual(expected, e["files"])
                for f in e["files"]:
                    self.assertTrue(f.startswith(os.path.abspath(self.root) + os.sep))

    def test_batches_all_pending_scouts_into_one_checkpoint(self):
        # #1056: every group's scout goes in ONE checkpoint (they are
        # independent) so they dispatch concurrently, not 21 sequential
        # round-trips. A group whose scout already landed is not re-emitted.
        self._groups_json([{"name": "Auth", "files": ["a.py"]},
                           {"name": "Core", "files": ["b.py"]},
                           {"name": "UI", "files": ["c.py"]}])
        self._groups_yml("groups:\n  Auth:\n    match: ['a.py']\n"
                         "  Core:\n    match: ['b.py']\n  UI:\n    match: ['c.py']\n")
        # Core already has a scout output -> only Auth + UI should be emitted.
        runio._write_json(runio._pano(self.root, "scout-Core.json"),
                           {"group": "Core", "domains": ["COD"]})
        with mock.patch("scripts.dispatch.render_prompt", return_value="B"), \
             mock.patch("scripts.dispatch.registered_agent_name",
                        return_value="panopticon-scout"):
            result = coverage.coverage_execute(self.root, self.manifest)
        self.assertEqual(result.checkpoint, "scout")
        req = runio._load_json(runio._pano(self.root, "dispatch-request.json"))
        outs = sorted(os.path.basename(e["out_file"]) for e in req["entries"])
        self.assertEqual(outs, ["scout-Auth.json", "scout-UI.json"])   # Core omitted
    def test_scout_entry_injects_adapter_registry(self):
        # #1053: the scout prompt must carry the real scanner registry so it can
        # only recommend tools that exist -- deleting the requested_unavailable
        # noise class. The registry is appended by _scout_entry (not the mocked
        # body), so it appears in the dispatched prompt regardless of template.
        # run-9 E1: the registry is now GATED to the repo's languages + applicable
        # adapters, so a pure-Python repo offers bandit (python SAST) but NOT gosec
        # (go SAST) -- the cross-language over-request that made requested_unavailable
        # noise. A real a.py drives detection.
        self._groups_json([{"name": "Auth", "files": ["a.py"]}])
        self._groups_yml("groups:\n  Auth:\n    match: ['a.py']\n    panels: [SEC]\n")
        with open(os.path.join(self.root, "a.py"), "w") as fh:
            fh.write("import os\n")             # real Python surface -> python detected
        with mock.patch("scripts.dispatch.render_prompt",
                        return_value="SCOUT-BODY"), \
             mock.patch("scripts.dispatch.registered_agent_name",
                        return_value="panopticon-scout"):
            coverage.coverage_execute(self.root, self.manifest)
        prompt = runio._load_json(
            runio._pano(self.root, "dispatch-request.json"))["entries"][0]["prompt"]
        self.assertIn("Available scanners", prompt)
        self.assertIn("semgrep", prompt)       # always-on SARIF: survives gating
        self.assertIn("bandit", prompt)        # python SAST: gated IN by the .py
        self.assertNotIn("gosec", prompt)      # go SAST: gated OUT (no .go) -- the E1 fix
        self.assertNotIn("pytest", prompt)     # an invented tool never appears

    def test_generic_host_scout_entry_not_enforced(self):
        self._groups_json([{"name": "Auth", "files": ["a.py"]}])
        self._groups_yml("groups:\n  Auth:\n    match: ['a.py']\n")
        m = dict(self.manifest, host="generic")
        with mock.patch("scripts.dispatch.render_prompt", return_value="B"), \
             mock.patch("scripts.dispatch.registered_agent_name",
                        return_value="panopticon-scout"):
            coverage.coverage_execute(self.root, m)
        entry = runio._load_json(runio._pano(self.root, "dispatch-request.json"))["entries"][0]
        self.assertFalse(entry["enforced"])
        self.assertIsNone(entry["agent"])

    def test_computes_floor_coverage_after_scout_lands(self):
        self._groups_json([{"name": "Auth", "files": ["a.py"]}])
        self._groups_yml(
            "groups:\n  Auth:\n    match: ['a.py']\n    panels: [SEC, DAT]\n"
            "    exclude: [OPS]\n")
        runio._write_json(runio._pano(self.root, "scout-Auth.json"),
                           {"group": "Auth", "panels": ["code"]})
        result = coverage.coverage_execute(self.root, self.manifest)
        self.assertEqual(result.kind, "advanced")
        cov = runio._load_json(runio._pano(self.root, "coverage-Auth.json"))
        # #5.0-19: the universal floor (#5.0-11) is now surface-gated. This
        # group is a single, surfaceless file ('a.py', no db/test/arch signal
        # and a scout with no surfaces), so only COD (universal) is injected;
        # ARC/TST are suppressed. DAT is still present because it is the group's
        # COMMITTED vertical floor (panels: [SEC, DAT]) -- the gate only governs
        # the GLOBAL injection, never the declared floor.
        self.assertEqual(cov["floor"], ["COD", "DAT", "SEC"])
        self.assertEqual(cov["excluded"], ["OPS"])
        self.assertEqual(cov["effective"], ["COD", "DAT", "SEC"])
        self.assertEqual(cov["global_floor_suppressed"], ["ARC", "DAT", "TST"])
        self.assertEqual(cov["scout_added"], [])              # bridge deferred to P4
        self.assertTrue(cov["scout_file"].endswith("scout-Auth.json"))

    def test_dispatch_entries_carry_an_addressable_prompt_file(self):
        # #run10 B2: an entry carried its prompt ONLY inline (13.3 KB avg for
        # review cells), so a controller dispatching 120 cells had to echo ~1.6 MB
        # it had just read from disk. `prompt_file` is the addressable alternative;
        # `prompt` stays inline so no host is forced to migrate.
        self._groups_json([{"name": "Auth", "files": ["a.py"]}])
        self._groups_yml("groups:\n  Auth:\n    match: ['a.py']\n")
        with mock.patch("scripts.dispatch.render_prompt",
                        return_value="SCOUT-BODY-XYZ"), \
             mock.patch("scripts.dispatch.registered_agent_name",
                        return_value="panopticon-scout"):
            coverage.coverage_execute(self.root, self.manifest)
        entry = runio._load_json(
            runio._pano(self.root, "dispatch-request.json"))["entries"][0]
        self.assertIn("prompt_file", entry)
        self.assertEqual(entry["prompt_file"], os.path.abspath(entry["prompt_file"]))
        with open(entry["prompt_file"], encoding="utf-8") as fh:
            self.assertEqual(fh.read(), entry["prompt"])   # same text, addressable
        self.assertIn("SCOUT-BODY-XYZ", entry["prompt"])   # inline still intact

    def test_the_prompt_file_is_inside_the_entrys_read_scope(self):
        # Claude family PR: docs/PANOPTICON.md lets a host point an agent at
        # `prompt_file` instead of echoing the prompt (marker line first,
        # pointer second) -- but the read guard confines every bound agent to
        # its entry's scope, and `reads` (the scope's extra-file allowance,
        # reserved for exactly this) was [] on every entry, so the documented
        # path was denied its own prompt. Stamping the file grants it; the
        # caller's scope is copied, not mutated; an entry with no scope is
        # left alone; a re-stamp does not grow the allowance.
        scope = {"files": ["/abs/a.py"], "dirs": [], "reads": []}
        entries = requests._materialize_prompts(
            self.root, [{"id": "scout-Auth", "prompt": "BODY", "scope": scope},
                        {"id": "no-scope", "prompt": "BODY"}], run_id="RID")
        self.assertEqual([entries[0]["prompt_file"]], entries[0]["scope"]["reads"])
        self.assertEqual(["/abs/a.py"], entries[0]["scope"]["files"])
        self.assertEqual([], scope["reads"])
        self.assertNotIn("scope", entries[1])
        again = requests._materialize_prompts(self.root, entries, run_id="RID")
        self.assertEqual([entries[0]["prompt_file"]], again[0]["scope"]["reads"])

    def test_prompt_file_name_cannot_escape_the_prompts_dir(self):
        # An entry id embeds an operator-supplied group name; a `/` or `..` in it
        # must not steer the write out of _prompts/.
        prompts_dir = os.path.realpath(runio._pano(self.root, "_prompts"))
        for hostile in ("review-../../etc/passwd-SEC", "a/b/c", "../../../x",
                        "", "..", "/abs/path"):
            p = os.path.realpath(requests._prompt_file_path(self.root, hostile))
            # The invariant is containment, not the absence of dot characters:
            # separators are stripped, so a residual ".." is just a flat filename.
            self.assertEqual(os.path.dirname(p), prompts_dir, hostile)
            self.assertTrue(os.path.basename(p).endswith(".txt"), hostile)

    def test_unwritable_prompts_dir_does_not_block_dispatch(self):
        # Best-effort by design: this is an ergonomic affordance, never a
        # dispatch precondition. A failure keeps the inline prompt and proceeds.
        with mock.patch("scripts.phases.runio._open_w_nofollow",
                        side_effect=OSError("read-only fs")), \
             contextlib.redirect_stderr(io.StringIO()) as err:
            entries = requests._materialize_prompts(
                self.root, [{"id": "scout-Auth", "prompt": "BODY"}], run_id="RID")
        self.assertNotIn("prompt_file", entries[0])
        self.assertEqual(entries[0]["prompt"], "BODY")
        self.assertIn("inline prompt still stands", err.getvalue())

    def test_fence_wrapped_scout_is_accepted_and_normalized(self):
        # run-9 A1: a scout is a RETURN-PERSIST file, and a model wraps its reply
        # in a ```json fence (0/25 clean in run-9). The old strict read counted
        # that as "no output" and re-dispatched forever. It must be unwrapped,
        # accepted, and normalized in place so the coverage read and synthesize's
        # raw scout scan both get clean bytes.
        self._groups_json([{"name": "Auth", "files": ["a.py"]}])
        self._groups_yml("groups:\n  Auth:\n    match: ['a.py']\n    panels: [SEC]\n")
        sp = runio._pano(self.root, "scout-Auth.json")
        with open(sp, "w", encoding="utf-8") as fh:
            fh.write('```json\n{"group": "Auth", "panels": ["code"]}\n```\n')
        result = coverage.coverage_execute(self.root, self.manifest)
        self.assertEqual(result.kind, "advanced")            # accepted, not re-dispatched
        self.assertTrue(runio._json_parses(
            runio._pano(self.root, "coverage-Auth.json")))
        # normalized in place: a STRICT reader now parses it (no fence left on disk)
        self.assertEqual(runio._load_json(sp)["group"], "Auth")

    def test_scout_with_non_string_domain_elements_is_rejected(self):
        # #run10 COD-B2A: the shape gate checked only that `domains` IS an array,
        # so a nested/object ELEMENT passed and then crashed coverage_execute with
        # an uncaught TypeError (unhashable list) mid-phase. It must be caught at
        # the accept boundary and re-dispatched instead.
        for bad in ([["COD"]], [{"x": 1}], ["COD", 7], [None]):
            errs = coverage._scout_shape_errors({"domains": bad})
            self.assertTrue(errs, "accepted a bad domains payload: %r" % (bad,))
            self.assertIn("only strings", " ".join(errs))
        self.assertEqual(coverage._scout_shape_errors({"domains": ["COD", "SEC"]}), [])
        self.assertEqual(coverage._scout_shape_errors({"domains": []}), [])
        self.assertEqual(coverage._scout_shape_errors({}), [])          # absent is fine

    def test_malformed_scout_domains_redispatches_instead_of_crashing(self):
        # End-to-end: the bad profile is DISCARDED and the scout re-emitted, not
        # carried into coverage where it would blow up.
        self._groups_json([{"name": "Auth", "files": ["a.py"]}])
        self._groups_yml("groups:\n  Auth:\n    match: ['a.py']\n")
        runio._write_json(runio._pano(self.root, "scout-Auth.json"),
                           {"group": "Auth", "domains": [["COD"]]})
        with mock.patch("scripts.dispatch.render_prompt", return_value="B"), \
             mock.patch("scripts.dispatch.registered_agent_name",
                        return_value="panopticon-scout"), \
             contextlib.redirect_stderr(io.StringIO()):
            result = coverage.coverage_execute(self.root, self.manifest)
        self.assertEqual(result.checkpoint, "scout")      # re-dispatched, no crash

    # -- #3780: the scout retry counter left the scouts' file pattern ---------------------

    def _counter(self):
        return runio._load_json(runio._pano(self.root, plan_contract.SCOUT_ATTEMPTS_NAME))

    def test_a_retry_does_not_touch_the_scout_of_a_group_named_attempts(self):
        """`attempts` is a valid group name, and its scout's file was the counter's:
        each write of one clobbered the other."""
        reply = {"group": "attempts", "domains": ["SEC"], "tools": ["bandit"]}
        scout = runio._pano(self.root, "scout-attempts.json")
        runio._write_json(scout, reply)
        self.assertEqual(1, coverage._bump_scout_attempts(self.root, "attempts"))
        self.assertEqual(2, coverage._bump_scout_attempts(self.root, "attempts"))
        self.assertEqual(1, coverage._bump_scout_attempts(self.root, "Web"))
        self.assertEqual(reply, runio._load_json(scout))
        self.assertEqual({"attempts": 2, "Web": 1}, self._counter())

    def test_a_resumed_run_keeps_what_it_spent_under_the_old_name(self):
        legacy = runio._pano(self.root, plan_contract.LEGACY_SCOUT_ATTEMPTS_NAME)
        runio._write_json(legacy, {"Web": 2, "Auth": 1})
        self.assertEqual(3, coverage._bump_scout_attempts(self.root, "Web"))
        self.assertEqual({"Web": 3, "Auth": 1}, self._counter())
        self.assertFalse(os.path.lexists(legacy))        # the path is the scout's again
        self.assertEqual(2, coverage._bump_scout_attempts(self.root, "Auth"))

    def test_what_is_not_a_counter_is_not_adopted(self):
        legacy = runio._pano(self.root, plan_contract.LEGACY_SCOUT_ATTEMPTS_NAME)
        for label, write in (
                ("a scout's reply", lambda: runio._write_json(legacy, {"tools": ["bandit"]})),
                ("main's mix of the two", lambda: runio._write_json(
                    legacy, {"domains": ["SEC"], "tools": [], "Web": 2})),
                ("a count under a scout's key", lambda: runio._write_json(legacy, {"tools": 2})),
                ("a value that is not a count", lambda: runio._write_json(legacy, {"Web": True})),
                ("one count beside something else", lambda: runio._write_json(
                    legacy, {"Web": 2, "Auth": "x"})),
                ("an empty object", lambda: runio._write_json(legacy, {})),
                ("a torn file", lambda: open(legacy, "w").write('{"Web": 2')),
                ("an array", lambda: runio._write_json(legacy, [2]))):
            with self.subTest(case=label):
                for name in (plan_contract.SCOUT_ATTEMPTS_NAME,
                             plan_contract.LEGACY_SCOUT_ATTEMPTS_NAME):
                    if os.path.lexists(runio._pano(self.root, name)):
                        os.remove(runio._pano(self.root, name))
                write()
                with open(legacy, "rb") as fh:
                    before = fh.read()
                self.assertEqual(1, coverage._bump_scout_attempts(self.root, "Web"))
                with open(legacy, "rb") as fh:
                    self.assertEqual(before, fh.read())
                self.assertEqual({"Web": 1}, self._counter())

    def test_a_counter_already_under_the_new_name_is_the_one_that_counts(self):
        legacy = runio._pano(self.root, plan_contract.LEGACY_SCOUT_ATTEMPTS_NAME)
        runio._write_json(runio._pano(self.root, plan_contract.SCOUT_ATTEMPTS_NAME), {"Web": 1})
        runio._write_json(legacy, {"Web": 2})
        self.assertEqual(2, coverage._bump_scout_attempts(self.root, "Web"))
        self.assertEqual({"Web": 2}, runio._load_json(legacy))

    def test_a_link_at_the_old_name_is_not_followed(self):
        outside = os.path.join(self.root, "outside.json")
        runio._write_json(outside, {"Web": 2})
        legacy = runio._pano(self.root, plan_contract.LEGACY_SCOUT_ATTEMPTS_NAME)
        os.symlink(outside, legacy)
        self.assertEqual(1, coverage._bump_scout_attempts(self.root, "Web"))
        self.assertTrue(os.path.islink(legacy))
        self.assertEqual({"Web": 2}, runio._load_json(outside))

    def test_the_old_counter_is_not_taken_for_the_scout_of_a_group_named_attempts(self):
        """On a resumed run the old counter sits where that group's scout writes. Read
        as the scout's reply it has no domains and nothing to ask for; the phase moves
        it first and dispatches the scout."""
        self._groups_json([{"name": "attempts", "files": ["a.py"]}])
        self._groups_yml("groups:\n  attempts:\n    match: ['a.py']\n")
        legacy = runio._pano(self.root, plan_contract.LEGACY_SCOUT_ATTEMPTS_NAME)
        runio._write_json(legacy, {"attempts": 1})
        with mock.patch("scripts.dispatch.render_prompt", return_value="B"), \
             mock.patch("scripts.dispatch.registered_agent_name",
                        return_value="panopticon-scout"), \
             contextlib.redirect_stderr(io.StringIO()):
            result = coverage.coverage_execute(self.root, self.manifest)
        self.assertEqual("scout", result.checkpoint)
        self.assertFalse(os.path.lexists(legacy))
        self.assertEqual({"attempts": 1}, self._counter())

    def test_reset_clears_the_counter_under_either_name(self):
        import fnmatch
        import scripts.phases.run_artifacts as run_artifacts
        for name in (plan_contract.SCOUT_ATTEMPTS_NAME, plan_contract.LEGACY_SCOUT_ATTEMPTS_NAME):
            self.assertTrue(any(fnmatch.fnmatch(name, pattern)
                                for pattern in run_artifacts._RESET_GLOBS), name)

    def test_prose_preamble_scout_is_recovered(self):
        # 3/25 run-9 scouts added a prose preamble BEFORE the fence; the tolerant
        # reader's balanced-brace scan recovers the object regardless.
        self._groups_json([{"name": "Auth", "files": ["a.py"]}])
        self._groups_yml("groups:\n  Auth:\n    match: ['a.py']\n    panels: [SEC]\n")
        sp = runio._pano(self.root, "scout-Auth.json")
        with open(sp, "w", encoding="utf-8") as fh:
            fh.write('Here is the ScopeProfile for Auth:\n\n'
                     '```json\n{"group": "Auth", "domains": ["COD"]}\n```\n')
        result = coverage.coverage_execute(self.root, self.manifest)
        self.assertEqual(result.kind, "advanced")
        self.assertTrue(runio._json_parses(
            runio._pano(self.root, "coverage-Auth.json")))

    def test_return_channel_tolerant_but_load_json_stays_strict(self):
        # The unwrap is scoped to the RETURN-PERSIST channel. Driver-internal reads
        # (_load_json) stay strict so a markdown fence -- which on a driver-written
        # file means tampering, not a chat wrapper -- can never be silently accepted.
        p = runio._pano(self.root, "x.json")
        with open(p, "w", encoding="utf-8") as fh:
            fh.write('```json\n{"a": 1}\n```')
        self.assertIsNone(runio._load_json(p))                   # strict: rejects the fence
        self.assertEqual(runio._load_return_json(p), {"a": 1})   # tolerant: unwraps
        self.assertTrue(runio._return_json_parses(p))
        # #3741: a reply that is not UTF-8 is unrecoverable, like any other. It raised
        # UnicodeDecodeError out of the read, which the `OSError` beside it does not catch.
        with open(p, "wb") as fh:
            fh.write(b'{"a": "\xff\xfe"}')
        self.assertIsNone(runio._load_return_json(p))
        self.assertFalse(runio._return_json_parses(p))

    def test_write_json_rejects_symlinked_intermediate_panopticon_dir(self):
        # #run9 SEC-X0X: artifact_root() vets only the top-level .panopticon and
        # _open_w_nofollow's O_NOFOLLOW only the final file, so a hostile target
        # could plant an INTERMEDIATE symlink (.panopticon/runs -> /elsewhere) and
        # the driver's own writes would escape. _confine_artifact_path blocks it,
        # and nothing lands in the outside dir.
        with tempfile.TemporaryDirectory() as root, \
             tempfile.TemporaryDirectory() as outside:
            os.makedirs(os.path.join(root, ".panopticon"))
            os.symlink(outside, os.path.join(root, ".panopticon", "runs"))   # planted
            escaping = os.path.join(root, ".panopticon", "runs", "tag", "x.json")
            with self.assertRaises(ValueError):
                runio._write_json(escaping, {"a": 1})
            self.assertEqual(os.listdir(outside), [])            # nothing escaped
            ok = os.path.join(root, ".panopticon", "runs2", "y.json")   # normal write works
            runio._write_json(ok, {"b": 2})
            self.assertEqual(runio._load_json(ok), {"b": 2})

    def test_confine_allows_the_intentional_latest_symlink(self):
        # The runs/latest -> <tag> link points WITHIN .panopticon, so a path
        # through it must NOT be falsely rejected (no regression on per-run folders).
        with tempfile.TemporaryDirectory() as root:
            runs = os.path.join(root, ".panopticon", "runs")
            os.makedirs(os.path.join(runs, "t1"))
            os.symlink("t1", os.path.join(runs, "latest"))
            runio._confine_artifact_path(os.path.join(runs, "latest", "z.json"))  # no raise

    def test_persists_and_warns_exclude_rejected_for_non_excludable(self):
        # #8c/#7: a committed `exclude` naming SEC (NON_EXCLUDABLE, #1084) is
        # OVERRIDDEN -- the SEC panel still runs wherever floor/scout put it. A
        # redteam scout profiling deliberately-vulnerable fixtures requests SEC,
        # so the fixture-sink's `exclude: [SEC]` is rejected and SEC reviews the
        # corpus anyway. The coverage-write used to DROP that override signal, so
        # run-6's 16 illusory HIGHs reached the gate unannounced. Persist it as
        # `exclude_rejected` AND warn loudly, steering the operator to top-level
        # `exclude_paths:` (which prunes before grouping so no domain reviews it).
        self._groups_json([{"name": "Fixtures", "files": ["tests/fixtures/x.py"]}])
        self._groups_yml("groups:\n  Fixtures:\n    match: ['tests/fixtures/**']\n"
                         "    exclude: [SEC]\n")
        runio._write_json(runio._pano(self.root, "scout-Fixtures.json"),
                           {"group": "Fixtures", "domains": ["SEC"]})
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            coverage.coverage_execute(self.root, self.manifest)
        cov = runio._load_json(runio._pano(self.root, "coverage-Fixtures.json"))
        self.assertEqual(cov["exclude_rejected"], ["SEC"])
        self.assertNotIn("SEC", cov["excluded"])    # override -> not a real exclusion
        self.assertIn("SEC", cov["effective"])       # SEC still RUNS -> the leak disclosed
        msg = err.getvalue()
        self.assertIn("exclude_paths", msg)          # steer to the right tool
        self.assertIn("Fixtures", msg)               # names the offending group

    def test_no_exclude_rejected_key_when_nothing_overridden(self):
        # Back-compat: an excludable domain (OPS) is honored, so no override
        # signal is emitted and the coverage doc keeps its prior shape.
        self._groups_json([{"name": "Auth", "files": ["a.py"]}])
        self._groups_yml("groups:\n  Auth:\n    match: ['a.py']\n    panels: [SEC]\n"
                         "    exclude: [OPS]\n")
        runio._write_json(runio._pano(self.root, "scout-Auth.json"),
                           {"group": "Auth", "panels": ["code"]})
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            coverage.coverage_execute(self.root, self.manifest)
        cov = runio._load_json(runio._pano(self.root, "coverage-Auth.json"))
        self.assertNotIn("exclude_rejected", cov)
        self.assertNotIn("exclude_paths", err.getvalue())
    def test_schema_invalid_scout_is_rediscpatched(self):
        # #3: a scout that parses as JSON but is structurally invalid must be
        # rejected at the return-persist accept boundary -- discard the garbage and
        # re-dispatch -- not consumed into coverage. (#run10 D3: this used to plant
        # a malformed `lenses` object; lenses left the contract with the retired
        # lens_sweep role, so the case is now carried by `domains`, the field that
        # actually routes work.)
        self._groups_json([{"name": "Auth", "files": ["a.py"]}])
        self._groups_yml("groups:\n  Auth:\n    match: ['a.py']\n    panels: [SEC]\n")
        runio._write_json(runio._pano(self.root, "scout-Auth.json"),
                           {"group": "Auth", "domains": [{"name": "SEC"}]})
        err = io.StringIO()
        with mock.patch("scripts.dispatch.render_prompt", return_value="B"), \
             mock.patch("scripts.dispatch.registered_agent_name",
                        return_value="panopticon-scout"), \
             contextlib.redirect_stderr(err):
            result = coverage.coverage_execute(self.root, self.manifest)
        self.assertEqual(result.kind, "checkpoint")
        self.assertEqual(result.checkpoint, "scout")
        self.assertFalse(os.path.exists(runio._pano(self.root, "scout-Auth.json")))
        self.assertFalse(os.path.exists(runio._pano(self.root, "coverage-Auth.json")))
        self.assertIn("domains", err.getvalue())

    def test_scout_carrying_legacy_fields_is_still_accepted(self):
        # #run10 D3: lenses/depth/risk left the contract, but a profile that still
        # emits them (an older host, a cached prompt) must not be rejected -- they
        # are simply never read. Forward compatibility, not a new failure mode.
        self._groups_json([{"name": "Auth", "files": ["a.py"]}])
        self._groups_yml("groups:\n  Auth:\n    match: ['a.py']\n    panels: [SEC]\n")
        runio._write_json(runio._pano(self.root, "scout-Auth.json"),
                           {"group": "Auth", "domains": ["SEC"], "risk": "high",
                            "depth": "deep", "languages": ["python"],
                            "lenses": {"code": [{"name": "x", "spawn": True}]}})
        result = coverage.coverage_execute(self.root, self.manifest)
        self.assertEqual(result.kind, "advanced")
        self.assertTrue(os.path.isfile(runio._pano(self.root, "coverage-Auth.json")))

    def test_repeated_invalid_scout_fails_loud_after_cap(self):
        # A deterministically-broken host that keeps returning garbage must fail
        # loud after the retry cap, never re-dispatch forever.
        self._groups_json([{"name": "Auth", "files": ["a.py"]}])
        self._groups_yml("groups:\n  Auth:\n    match: ['a.py']\n    panels: [SEC]\n")
        bad = {"group": "Auth", "domains": [["SEC"]]}   # #run10 D3: was a bad `lenses`
        with mock.patch("scripts.dispatch.render_prompt", return_value="B"), \
             mock.patch("scripts.dispatch.registered_agent_name",
                        return_value="panopticon-scout"), \
             contextlib.redirect_stderr(io.StringIO()):
            for _ in range(coverage._MAX_SCOUT_ATTEMPTS - 1):
                runio._write_json(runio._pano(self.root, "scout-Auth.json"), bad)
                self.assertEqual(
                    coverage.coverage_execute(self.root, self.manifest).kind,
                    "checkpoint")
            runio._write_json(runio._pano(self.root, "scout-Auth.json"), bad)
            with self.assertRaises(runio.DriverError):
                coverage.coverage_execute(self.root, self.manifest)
    def test_review_batches_all_pending_cells_across_groups(self):
        # #5: every pending (domain, group) cell across ALL groups goes out in ONE
        # review checkpoint (group=None), not one round trip per group (run-6: 26
        # groups = 26 sequential trips while the host runs ~20 agents at once).
        self._groups_json([{"name": "Auth", "files": ["a.py"]},
                           {"name": "Api", "files": ["b.py"]}])
        self._groups_yml("groups:\n"
                         "  Auth:\n    match: ['a.py']\n    panels: [SEC]\n"
                         "  Api:\n    match: ['b.py']\n    panels: [SEC]\n")
        for g in ("Auth", "Api"):
            runio._write_json(runio._pano(self.root, "scout-%s.json" % g),
                               {"group": g, "domains": ["SEC"]})
        # coverage computes one group per call (engine re-selects) -- drive it to
        # completion so BOTH groups have coverage before review runs.
        for _ in range(10):
            if coverage.coverage_done(self.root, self.manifest):
                break
            coverage.coverage_execute(self.root, self.manifest)
        self.assertTrue(coverage.coverage_done(self.root, self.manifest))
        with mock.patch("scripts.dispatch.render_prompt", return_value="B"), \
             mock.patch("scripts.dispatch.registered_agent_name",
                        return_value="panopticon-domain-panel"):
            r = review.review_execute(self.root, self.manifest)
        self.assertEqual(r.kind, "checkpoint")
        self.assertEqual(r.checkpoint, "review")
        self.assertIsNone(r.group)                        # batched, not per-group
        req = requests.load_dispatch_request(self.root)
        groups_in_batch = {e["id"][len("review-"):].rsplit("-", 1)[0]
                           for e in req["entries"]}
        self.assertEqual(groups_in_batch, {"Auth", "Api"})   # both groups, ONE checkpoint

    def test_surfaced_group_retains_full_global_floor(self):
        # #5.0-19: a group whose files/scout show db, tests, and cross-module
        # structure keeps the whole universal floor -- the gate drops cells only
        # where the surface is absent, never where it exists.
        self._groups_json([{"name": "Core", "files": [
            "src/db/schema.prisma", "src/api/route.ts", "tests/route.test.ts"]}])
        self._groups_yml("groups:\n  Core:\n    match: ['src/**']\n    panels: [SEC]\n")
        runio._write_json(runio._pano(self.root, "scout-Core.json"),
                           {"group": "Core", "surfaces": ["database", "architecture"]})
        coverage.coverage_execute(self.root, self.manifest)
        cov = runio._load_json(runio._pano(self.root, "coverage-Core.json"))
        self.assertEqual(cov["effective"], ["ARC", "COD", "DAT", "SEC", "TST"])
        self.assertEqual(cov["global_floor_suppressed"], [])

    def test_group_absent_from_matrix_gets_file_derived_floors(self):
        # A group GENUINELY absent from groups.yml (not a <name>_<i> chunk of any
        # committed group) has no VERTICAL floor, but still rides the universal
        # global floor (#5.0-11). (A chunk instead inherits its parent's floor,
        # see TestCoverageBridge.test_chunk_inherits_parent_committed_floor —
        # #5.0-10.)
        self._groups_json([{"name": "Orphan", "files": ["a.py"]}])
        self._groups_yml("groups:\n  Auth:\n    match: ['a.py']\n    panels: [SEC]\n")
        runio._write_json(runio._pano(self.root, "scout-Orphan.json"), {"g": 1})
        coverage.coverage_execute(self.root, self.manifest)
        cov = runio._load_json(runio._pano(self.root, "coverage-Orphan.json"))
        # No vertical floor, but a.py deterministically gates universal COD and
        # #3338's code-group SEC floor. Neither depends on the scout or group.
        self.assertEqual(cov["effective"], ["COD", "SEC"])

    def test_code_group_forces_sec_without_committed_floor_or_scout(self):
        # #3338: a group whose committed panels: never lists SEC and whose scout
        # adds no SEC still gets a deterministic SEC review when its files are
        # code-shaped. This former high-value filename-signal case remains on the
        # floor without keeping a second classification policy alive.
        self._groups_json([{"name": "Api", "files": [
            "requirements.txt", "src/auth/login.py"]}])
        self._groups_yml("groups:\n  Api:\n    match: ['**']\n    panels: [COD]\n")
        runio._write_json(runio._pano(self.root, "scout-Api.json"),
                           {"group": "Api", "domains": ["COD"]})   # no SEC from scout
        coverage.coverage_execute(self.root, self.manifest)
        cov = runio._load_json(runio._pano(self.root, "coverage-Api.json"))
        self.assertIn("SEC", cov["effective"])                 # forced by code shape
        self.assertEqual(cov["sec_floor_applied"], ["SEC"])    # disclosed
        self.assertIn("SEC", cov["floor"])                     # forced-on, not scout_added

    def test_plain_code_group_forces_disclosed_non_excludable_sec(self):
        # #3338 / #3245's exact gap: handler.py carries code but no legacy SEC
        # filename hint; neither the committed plan nor the scout asks for SEC.
        # The file-derived code-group floor still runs SEC, discloses it as a
        # floor cell, and a committed exclude cannot remove it.
        self._groups_json([{"name": "Api", "files": ["src/server/handler.py"]}])
        self._groups_yml("groups:\n  Api:\n    match: ['src/**']\n    panels: [COD]\n"
                         "    exclude: [SEC]\n")
        runio._write_json(runio._pano(self.root, "scout-Api.json"),
                          {"group": "Api", "domains": ["COD"]})

        coverage.coverage_execute(self.root, self.manifest)

        cov = runio._load_json(runio._pano(self.root, "coverage-Api.json"))
        self.assertEqual(cov["effective"], ["COD", "SEC"])
        self.assertEqual(cov["sec_floor_applied"], ["SEC"])
        self.assertIn("SEC", cov["floor"])
        self.assertEqual(cov["exclude_rejected"], ["SEC"])

    def test_sec_objective_floor_survives_committed_exclude_sec(self):
        # SEC forced by the objective floor is NON_EXCLUDABLE: a groups.yml that
        # both omits SEC from panels: AND commits exclude: [SEC] cannot silence
        # it; the ignored attempt is disclosed and warned.
        self._groups_json([{"name": "Api", "files": ["Dockerfile", "src/api.py"]}])
        self._groups_yml("groups:\n  Api:\n    match: ['**']\n    panels: [COD]\n"
                         "    exclude: [SEC]\n")
        runio._write_json(runio._pano(self.root, "scout-Api.json"),
                           {"group": "Api", "domains": []})
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            coverage.coverage_execute(self.root, self.manifest)
        cov = runio._load_json(runio._pano(self.root, "coverage-Api.json"))
        self.assertIn("SEC", cov["effective"])
        self.assertEqual(cov["exclude_rejected"], ["SEC"])
        # #1838 SEC-71240568 (review finding 1): the "ran" wording must survive
        # for a group where the rejected exclusion's domain genuinely runs.
        self.assertIn("still run", err.getvalue())

    def test_sec_carve_out_group_reviews_sec_and_nothing_else(self):
        # #1757 (AGT-1355709320), owner ruling 2026-09-25: the carve-out group
        # exists only so code a target's `exclude_paths:` excluded still reaches
        # the SEC domain. Every OTHER domain honours that
        # exclusion, so nothing may widen this cell -- not the surface-gated
        # global floor (these two files objectively gate COD and ARC on), and not
        # a scout that asks for COD.
        sink = groups_schema.SEC_CARVE_OUT_SINK
        files = ["deploy/k8s/x.yaml", "ci/Dockerfile"]
        self._groups_json([{"name": sink, "files": files,
                            groups_schema.SEC_CARVE_OUT_MARKER: True}])
        self._groups_yml("groups:\n  Api:\n    match: ['src/**']\n")
        runio._write_json(runio._pano(self.root, "scout-%s.json" % sink),
                           {"group": sink, "domains": ["COD", "SEC"]})
        coverage.coverage_execute(self.root, self.manifest)
        cov = runio._load_json(runio._pano(self.root, "coverage-%s.json" % sink))
        self.assertEqual(cov["effective"], ["SEC"])
        self.assertEqual(cov["scout_added"], [])        # netted out, not honoured
        self.assertEqual(cov["sec_floor_applied"], ["SEC"])
        self.assertIs(cov["sec_carve_out"], True)       # why this cell is narrow
        # Review round 1 item 9: all four universal domains are listed as
        # suppressed here and NONE of them was measured surfaceless -- policy
        # did it. `sec_carve_out` beside the list is the discriminator, which is
        # why the two keys have to be read together.
        self.assertEqual(cov["global_floor_suppressed"],
                         ["ARC", "COD", "DAT", "TST"])
        # The control proving the marker did that, not the files: the SAME files
        # in an ORDINARY group draw the gated global floor as they always have.
        self._groups_json([{"name": "Api", "files": files}])
        runio._write_json(runio._pano(self.root, "scout-Api.json"),
                           {"group": "Api", "domains": ["COD", "SEC"]})
        coverage.coverage_execute(self.root, self.manifest)
        cov = runio._load_json(runio._pano(self.root, "coverage-Api.json"))
        self.assertEqual(cov["effective"], ["ARC", "COD", "SEC"])
        self.assertIs(cov["sec_carve_out"], False)

    def test_the_carve_out_marker_is_not_authority_on_a_real_group(self):
        # Review round 1 item 2: `groups.json` is a TARGET-WRITABLE file, so a
        # rewritten one carrying `"sec_carve_out": true` on a REAL group would
        # otherwise narrow that cell to {"SEC"} and silently drop COD/DAT/TST/ARC
        # and every scout-added domain. The marker only counts on a name
        # `exclude_carve_out.install` actually mints.
        files = ["deploy/k8s/x.yaml", "ci/Dockerfile"]
        self._groups_yml("groups:\n  Api:\n    match: ['src/**']\n")
        for name in ("Api", groups_schema.SEC_CARVE_OUT_SINK + "_abc",
                     "Not" + groups_schema.SEC_CARVE_OUT_SINK):
            with self.subTest(group=name):
                self._groups_json([{"name": name, "files": files,
                                    groups_schema.SEC_CARVE_OUT_MARKER: True}])
                runio._write_json(runio._pano(self.root, "scout-%s.json" % name),
                                   {"group": name, "domains": ["COD"]})
                coverage.coverage_execute(self.root, self.manifest)
                cov = runio._load_json(
                    runio._pano(self.root, "coverage-%s.json" % name))
                self.assertEqual(cov["effective"], ["ARC", "COD", "SEC"])
                self.assertIs(cov["sec_carve_out"], False)

    def test_a_truthy_non_true_marker_does_not_narrow_the_carve_out_cell(self):
        # The `is True` half of the same guard: a target-written `"true"` or `1`
        # in that field is not the driver's own marker and must not be read as
        # one, even on the minted name.
        sink = groups_schema.SEC_CARVE_OUT_SINK
        files = ["deploy/k8s/x.yaml", "ci/Dockerfile"]
        self._groups_yml("groups:\n  Api:\n    match: ['src/**']\n")
        runio._write_json(runio._pano(self.root, "scout-%s.json" % sink),
                           {"group": sink, "domains": ["COD"]})
        for marker in ("true", 1, "yes", [True]):
            with self.subTest(marker=repr(marker)):
                self._groups_json([{"name": sink, "files": files,
                                    groups_schema.SEC_CARVE_OUT_MARKER: marker}])
                path = runio._pano(self.root, "coverage-%s.json" % sink)
                if os.path.exists(path):
                    os.remove(path)         # force a recompute per subtest
                coverage.coverage_execute(self.root, self.manifest)
                cov = runio._load_json(path)
                self.assertEqual(cov["effective"], ["ARC", "COD", "SEC"])
                self.assertIs(cov["sec_carve_out"], False)

    def test_docs_only_group_gets_no_sec_floor(self):
        # #5.0-19 stays honored end-to-end: an explicit docs-only group spends
        # no SEC cell (the floor covers code, not every possible group).
        self._groups_json([{"name": "Docs", "files": ["README.md", "docs/intro.md"]}])
        self._groups_yml("groups:\n  Docs:\n    match: ['**']\n    panels: [COD]\n")
        runio._write_json(runio._pano(self.root, "scout-Docs.json"),
                           {"group": "Docs", "domains": []})
        coverage.coverage_execute(self.root, self.manifest)
        cov = runio._load_json(runio._pano(self.root, "coverage-Docs.json"))
        self.assertNotIn("SEC", cov["effective"])
        self.assertEqual(cov["sec_floor_applied"], [])

    def test_warns_without_claiming_sec_ran_when_the_floor_never_applied(self):
        # #1838 SEC-71240568 (review finding 1): a rejected `exclude: [SEC]`
        # on a docs-only group -- where neither the floor nor the scout ever
        # put SEC in `effective` -- must NOT be told "these domains still
        # run". SEC genuinely did not run on this group; the disclosure must
        # say so instead of the OVERRIDDEN-so-it-runs wording.
        self._groups_json([{"name": "Docs", "files": ["README.md", "docs/intro.md"]}])
        self._groups_yml("groups:\n  Docs:\n    match: ['**']\n    panels: [COD]\n"
                         "    exclude: [SEC]\n")
        runio._write_json(runio._pano(self.root, "scout-Docs.json"),
                           {"group": "Docs", "domains": []})
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            coverage.coverage_execute(self.root, self.manifest)
        cov = runio._load_json(runio._pano(self.root, "coverage-Docs.json"))
        self.assertEqual(cov["exclude_rejected"], ["SEC"])
        self.assertNotIn("SEC", cov["effective"])   # SEC genuinely did not run
        msg = err.getvalue()
        self.assertNotIn("still run", msg)
        self.assertIn("SEC", msg)
        self.assertIn("Docs", msg)

    def test_coverage_done_only_when_all_groups_covered(self):
        self._groups_json([{"name": "A", "files": []}, {"name": "B", "files": []}])
        self._groups_yml("groups:\n  A:\n    match: ['*']\n  B:\n    match: ['*']\n")
        self.assertFalse(coverage.coverage_done(self.root, self.manifest))
        for g in ("A", "B"):
            runio._write_json(runio._pano(self.root, "coverage-%s.json" % g),
                              {"group": g, "effective": ["COD"], "run_id": "R"})
        self.assertTrue(coverage.coverage_done(self.root, self.manifest))

    def test_a_coverage_file_that_only_parses_is_not_done(self):
        """#1643 ruling 3: the SAME empty-success shape, one phase later.

        `coverage_done` was `_json_parses` per group, so a `{}` coverage file
        completed the phase, `_effective_domains` returned no domain for that
        group, and `review_done`/`verify_done` -- both `all(...)` over the
        cells that coverage named -- were true over nothing.
        """
        self._groups_json([{"name": "A", "files": []}])
        self._groups_yml("groups:\n  A:\n    match: ['*']\n")
        path = runio._pano(self.root, "coverage-A.json")
        runio._write_json(path, {})
        self.assertFalse(coverage.coverage_done(self.root, self.manifest))
        runio._write_json(path, {"group": "A", "effective": ["COD"], "run_id": "OTHER"})
        self.assertFalse(coverage.coverage_done(self.root, self.manifest))
        runio._write_json(path, {"group": "A", "run_id": "R"})   # no `effective`
        self.assertFalse(coverage.coverage_done(self.root, self.manifest))
        runio._write_json(path, {"group": "A", "effective": [], "run_id": "R"})
        self.assertTrue(coverage.coverage_done(self.root, self.manifest))

    def test_a_malformed_coverage_file_is_RECOMPUTED_not_wedged(self):
        """A stricter done-predicate must not out-strip the execute side: if the
        phase skipped a group whose file it refuses to accept, the engine would
        re-select coverage for ever and spend the run's step budget."""
        self._groups_json([{"name": "Auth", "files": ["a.py"]}])
        self._groups_yml("groups:\n  Auth:\n    match: ['a.py']\n    panels: [SEC]\n")
        runio._write_json(runio._pano(self.root, "scout-Auth.json"),
                          {"group": "Auth", "domains": ["COD"]})
        runio._write_json(runio._pano(self.root, "coverage-Auth.json"), {})
        coverage.coverage_execute(self.root, self.manifest)
        cov = runio._load_json(runio._pano(self.root, "coverage-Auth.json"))
        self.assertEqual(cov["run_id"], "R")
        self.assertIn("SEC", cov["effective"])
        self.assertTrue(coverage.coverage_done(self.root, self.manifest))

class TestCoverageBridge(unittest.TestCase):
    def setUp(self):
        self._t = tempfile.TemporaryDirectory()
        self.root = os.path.realpath(self._t.name)
        os.makedirs(runio._pano(self.root))
        self.addCleanup(self._t.cleanup)
        self.manifest = {"run_id": "R", "security_mode": "standard", "host": "claude"}

    def _setup(self, floor_yaml, scout_domains):
        runio._write_json(runio._pano(self.root, "groups.json"),
                           {"groups": [{"name": "Auth", "files": ["a.py"]}]})
        with open(os.path.join(self.root, "panopticon.yml"), "w") as fh:
            fh.write("version: 1\n")
            fh.write(floor_yaml)
        runio._write_json(runio._pano(self.root, "scout-Auth.json"),
                           {"group": "Auth", "domains": scout_domains})

    def test_scout_widens_coverage(self):
        # OPS is a vertical domain (not in the global floor), so the scout genuinely
        # widens coverage with it; SEC is already the committed floor.
        self._setup("groups:\n  Auth:\n    match: ['a.py']\n    panels: [SEC]\n",
                    ["SEC", "OPS"])
        coverage.coverage_execute(self.root, self.manifest)
        cov = runio._load_json(runio._pano(self.root, "coverage-Auth.json"))
        self.assertEqual(cov["scout_added"], ["OPS"])          # SEC already floor
        # #5.0-19: 'a.py' is surfaceless, so the global floor injects only COD;
        # OPS still widens via scout_added, SEC is the committed floor.
        self.assertEqual(cov["effective"], ["COD", "OPS", "SEC"])

    def test_invalid_scout_domain_dropped_and_disclosed(self):
        self._setup("groups:\n  Auth:\n    match: ['a.py']\n    panels: [SEC]\n",
                    ["DAT", "BOGUS"])
        coverage.coverage_execute(self.root, self.manifest)
        cov = runio._load_json(runio._pano(self.root, "coverage-Auth.json"))
        self.assertEqual(cov["scout_added"], ["DAT"])
        self.assertEqual(cov["scout_invalid"], ["BOGUS"])
        self.assertNotIn("scout_invalid_truncated", cov)

    def test_ten_thousand_prose_domains_still_write_readable_coverage(self):
        invalid = ["%05d: %s" % (i, "review this domain in detail " * 10)
                   for i in range(10000)]
        self._setup("groups:\n  Auth:\n    match: ['a.py']\n    panels: [SEC]\n",
                    [*reversed(invalid), "OPS", "SEC", invalid[0]])
        coverage.coverage_execute(self.root, self.manifest)
        path = runio._pano(self.root, "coverage-Auth.json")
        self.assertLess(os.path.getsize(path), coverage_io._MAX_COVERAGE_BYTES)
        cov = coverage_io.load_coverage_files(runio._pano(self.root))[0]
        self.assertEqual(cov["scout_invalid"], [d[:120] for d in invalid[:32]])
        self.assertIs(cov["scout_invalid_truncated"], True)
        self.assertEqual(cov["scout_added"], ["OPS"])
        self.assertEqual(cov["effective"], ["COD", "OPS", "SEC"])


    def test_a_scouts_words_are_redacted_whole_before_they_are_cut(self):
        # A key across the 120th character is not kept up to the cut.
        key = "ghp_" + "Q" * 40
        self._setup("groups:\n  Auth:\n    match: ['a.py']\n    panels: [SEC]\n",
                    ["x" * 100 + " " + key + " and more", "SEC"])
        coverage.coverage_execute(self.root, self.manifest)
        cov = coverage_io.load_coverage_files(runio._pano(self.root))[0]
        self.assertEqual([("x" * 100 + " [REDACTED_TOKEN] and more")[:120]], cov["scout_invalid"])

    def test_scout_invalid_entry_length_and_count_caps_are_independent(self):
        for invalid, expected, truncated in (
            (["x" * 121], ["x" * 120], True),
            (["%02d" % i for i in range(33)], ["%02d" % i for i in range(32)], True),
            (["%02d" % i + "x" * 118 for i in range(32)],
             ["%02d" % i + "x" * 118 for i in range(32)], False),
        ):
            with self.subTest(count=len(invalid), length=len(invalid[0])):
                self._setup("groups:\n  Auth:\n    match: ['a.py']\n    panels: [SEC]\n",
                            invalid)
                path = runio._pano(self.root, "coverage-Auth.json")
                if os.path.exists(path):
                    os.unlink(path)
                coverage.coverage_execute(self.root, self.manifest)
                cov = coverage_io.load_coverage_files(runio._pano(self.root))[0]
                self.assertEqual(cov["scout_invalid"], expected)
                self.assertEqual(cov.get("scout_invalid_truncated", False), truncated)

    def test_scout_cannot_override_exclude(self):
        self._setup("groups:\n  Auth:\n    match: ['a.py']\n    panels: [SEC]\n"
                    "    exclude: [DAT]\n", ["DAT"])
        coverage.coverage_execute(self.root, self.manifest)
        cov = runio._load_json(runio._pano(self.root, "coverage-Auth.json"))
        self.assertNotIn("DAT", cov["effective"])              # exclude wins

    def test_lever_lists_split_a_fixed_floor_exclude_from_a_scout_only_one(self):
        # #3548: 'a.py' is code, so COD (gated global floor) and SEC (signal floor) are
        # fixed; OPS is the committed panel. The exclude bites COD deterministically, DAT
        # only because the scout asked, and SEC never (NON_EXCLUDABLE).
        self._setup("groups:\n  Auth:\n    match: ['a.py']\n    panels: [OPS]\n"
                    "    exclude: [COD, DAT, SEC]\n", ["DAT", "OPS"])
        coverage.coverage_execute(self.root, self.manifest)
        cov = runio._load_json(runio._pano(self.root, "coverage-Auth.json"))
        self.assertEqual(cov["exclude_deterministic"], ["COD"])
        self.assertEqual(cov["exclude_scout"], ["DAT"])
        self.assertEqual(cov["panels_added"], ["OPS"])
        self.assertEqual(cov["effective"], ["OPS", "SEC"])

    def test_panels_added_names_only_what_the_fixed_floors_would_not_run(self):
        # COD is already the gated global floor for code, so committing it adds nothing.
        self._setup("groups:\n  Auth:\n    match: ['a.py']\n    panels: [COD, OPS]\n", [])
        coverage.coverage_execute(self.root, self.manifest)
        cov = runio._load_json(runio._pano(self.root, "coverage-Auth.json"))
        self.assertEqual(cov["panels_added"], ["OPS"])

    def test_the_deterministic_lever_list_does_not_read_the_scout(self):
        for scout in ([], ["DAT", "OPS", "COD"]):
            with self.subTest(scout=scout):
                self._setup("groups:\n  Auth:\n    match: ['a.py']\n"
                            "    exclude: [COD, DAT]\n", scout)
                path = runio._pano(self.root, "coverage-Auth.json")
                if os.path.exists(path):
                    os.unlink(path)
                coverage.coverage_execute(self.root, self.manifest)
                cov = runio._load_json(path)
                self.assertEqual(cov["exclude_deterministic"], ["COD"])
                self.assertEqual(cov["exclude_scout"], ["DAT"] if scout else [])

    def test_an_exclude_of_sec_alone_never_bites(self):
        self._setup("groups:\n  Auth:\n    match: ['a.py']\n    exclude: [SEC]\n", ["SEC"])
        with contextlib.redirect_stderr(io.StringIO()):
            coverage.coverage_execute(self.root, self.manifest)
        cov = runio._load_json(runio._pano(self.root, "coverage-Auth.json"))
        self.assertEqual((cov["exclude_deterministic"], cov["exclude_scout"]), ([], []))

    def test_a_chunk_inherits_its_units_committed_exclude_in_the_lever_lists(self):
        runio._write_json(runio._pano(self.root, "groups.json"), {"groups": [
            {"name": "Auth_1", "files": ["a.py"], "chunk_of": "Auth"},
            {"name": "Auth_2", "files": ["b.py"], "chunk_of": "Auth"}]})
        with open(os.path.join(self.root, "panopticon.yml"), "w") as fh:
            fh.write("version: 1\ngroups:\n  Auth:\n    match: ['*.py']\n"
                     "    exclude: [COD]\n")
        for name in ("Auth_1", "Auth_2"):
            runio._write_json(runio._pano(self.root, "scout-%s.json" % name),
                               {"group": name, "domains": []})
        coverage.coverage_execute(self.root, self.manifest)
        coverage.coverage_execute(self.root, self.manifest)
        for name in ("Auth_1", "Auth_2"):
            cov = runio._load_json(runio._pano(self.root, "coverage-%s.json" % name))
            self.assertEqual(cov["exclude_deterministic"], ["COD"], name)

    def test_non_dict_scout_rediscpatched_then_fails_loud(self):
        # #5.0-12 + #3: a scout returning a JSON ARRAY (not an object) must never
        # crash `.get` with an uncaught AttributeError. It is now rejected at the
        # return-persist accept boundary and re-dispatched (uniformly with any
        # other shape error); a host that keeps returning a non-object fails loud
        # after the retry cap, never loops.
        runio._write_json(runio._pano(self.root, "groups.json"),
                           {"groups": [{"name": "Auth", "files": ["a.py"]}]})
        with open(os.path.join(self.root, "panopticon.yml"), "w") as fh:
            fh.write("version: 1\n")
            fh.write("groups:\n  Auth:\n    match: ['a.py']\n    panels: [SEC]\n")
        with mock.patch("scripts.dispatch.render_prompt", return_value="B"), \
             mock.patch("scripts.dispatch.registered_agent_name",
                        return_value="panopticon-scout"), \
             contextlib.redirect_stderr(io.StringIO()):
            for _ in range(coverage._MAX_SCOUT_ATTEMPTS - 1):
                with open(runio._pano(self.root, "scout-Auth.json"), "w") as fh:
                    fh.write('["SEC", "DAT"]')      # a list, not an object
                self.assertEqual(
                    coverage.coverage_execute(self.root, self.manifest).kind,
                    "checkpoint")
            with open(runio._pano(self.root, "scout-Auth.json"), "w") as fh:
                fh.write('["SEC", "DAT"]')
            with self.assertRaises(runio.DriverError):
                coverage.coverage_execute(self.root, self.manifest)

    def test_chunk_inherits_parent_committed_floor(self):
        # #5.0-10: a >15-file group split into Auth_1/Auth_2 chunks must inherit
        # the committed parent (Auth) floor, not fall back to an empty floor.
        runio._write_json(runio._pano(self.root, "groups.json"),
                           {"groups": [{"name": "Auth_1", "files": ["a.py"]}]})
        with open(os.path.join(self.root, "panopticon.yml"), "w") as fh:
            fh.write("version: 1\n")
            fh.write("groups:\n  Auth:\n    match: ['a.py']\n    panels: [SEC]\n")
        runio._write_json(runio._pano(self.root, "scout-Auth_1.json"),
                           {"group": "Auth_1", "domains": []})
        coverage.coverage_execute(self.root, self.manifest)
        cov = runio._load_json(runio._pano(self.root, "coverage-Auth_1.json"))
        # SEC is the parent's committed floor — only present if the chunk resolved
        # to Auth (without the fix the chunk misses the matrix -> no SEC).
        self.assertIn("SEC", cov["floor"])
        self.assertIn("SEC", cov["effective"])

    def test_chunk_parent_parsing(self):
        self.assertEqual(coverage._chunk_parent("Auth_1"), "Auth")
        self.assertEqual(coverage._chunk_parent("skill_1_2"), "skill_1")
        self.assertEqual(coverage._chunk_parent("._3"), ".")   # legacy leftover chunk
        self.assertEqual(coverage._chunk_parent("Ungrouped_3"), "Ungrouped")  # run-9 A5
        self.assertIsNone(coverage._chunk_parent("Auth"))
        self.assertIsNone(coverage._chunk_parent("Auth_x"))

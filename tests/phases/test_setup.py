"""Tests for scripts.phases.setup: the `driver setup` scan/ingest flow and its manifest.
"""
import contextlib
import dataclasses
import hashlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

import scripts.phases.engine as engine
import scripts.phases.runio as runio
import scripts.phases.setup as setup
import scripts.phases.setup_ack as setup_ack
import scripts.phases.setup_readiness as setup_readiness
import scripts.phases.requests as requests

import scripts.driver as driver
import scripts.loop_batch as loop_batch
import scripts.coverage_model as coverage_model
import scripts.host_disclosure as host_disclosure
import scripts.hosts as hosts
import scripts.setup_flow as setup_flow
import scripts.setup_preflight as setup_preflight
import scripts.setup_spine as setup_spine
import scripts.model_resolver as model_resolver
import scripts.probes.codex as codex_probes
import scripts.repo_config as repo_config
import scripts.runners.base as runners_base
import scripts.runners.batch as batch_mod

from tests._test_helpers import (all_proven_artifact as _all_proven_artifact,
                           refuted_tool_policy_artifact as _refuted_artifact)
from tests._test_helpers import REPO_ROOT, SKILL_ROOT, adopt_panopticon, write_host_evidence
import scripts.first_contact as first_contact
from tests.tools.git_repo import make_git_repo



@contextlib.contextmanager
def _returned_proposal(review_root):
    """Write `.panopticon/setup-proposal.json` as the host's reply and bind it
    the way `driver persist` does (#3277 S2): its sha256 in the setup manifest."""
    path = runio._pano(review_root, "setup-proposal.json")
    with open(path, "w") as fh:
        yield fh
    setup.record_proposal(path)

class TestDriverSetup(unittest.TestCase):
    def _repo(self, enforcement=None):
        """A target tree. `enforcement` seeds this host's capability evidence
        (#1737): PROVEN is the registered machine every scan test but the ack
        ones assumes, and None leaves the tree with no evidence at all -- the
        all-unknown posture, which gates as REFUTED and takes the ack path."""
        repo = make_git_repo(
            test_case=self,
            files={"src/checkout/pay.py": "x = 1\n"},
            branch="main",
            user_email="t@t",
            user_name="t",
        )
        if enforcement is not None:
            write_host_evidence(repo, {hosts.TOOL_POLICY_ENFORCED: enforcement})
        return repo

    def _registered_repo(self):
        """A machine that HAS emitted its enforcement shells and proved it.

        A UNIT fixture: it arranges the evidence and calls `run_setup_flow`
        with no posture step, so these tests exercise the flow against a given
        posture. The real verb PROBES for itself (#1737 fix round 1) and
        overwrites this artifact before any gate reads it --
        `TestStandaloneSetupProbesItsOwnPosture` drives `driver.main` end to
        end for that, including the planted-artifact case. Read the two
        together: a green fixture here proves nothing about the wiring.
        """
        return self._repo(enforcement=hosts.PROVEN)

    def _write_settings(self, repo, max_per_group, max_groups):
        """A root config carrying only `settings:` (#1681 retired config.json)."""
        body = "version: 1\ngroups: {}\nsettings:\n  max_per_group: %d\n" % max_per_group
        if max_groups is not None:
            body += "  max_groups: %d\n" % max_groups
        with open(os.path.join(repo, repo_config.CONFIG_NAMES[0]), "w") as fh:
            fh.write(body)

    def test_setup_verb_parses(self):
        args = driver.build_parser().parse_args(["setup", "."])
        self.assertEqual(args.verb, "setup")

    def test_scan_emits_setup_scan_checkpoint_when_vocab_present(self):
        # #1737: a machine that has emitted its shells -- the normal state for
        # every scan test below. The unregistered machine's path (refusal, or
        # the acknowledged shell-less dispatch) has its own tests above.
        d = self._registered_repo()
        args = driver.build_parser().parse_args(["setup", d])
        status = setup.run_setup_flow(args)
        self.assertEqual(status["status"], "checkpoint")
        self.assertEqual(status["checkpoint"], "scan")
        req = runio._load_json(requests.request_path(d, namespace="setup"))
        self.assertEqual(req["checkpoint"], "scan")
        entry = req["entries"][0]
        self.assertEqual(entry["id"], "setup-scan")
        self.assertTrue(entry["out_file"].endswith("setup-proposal.json"))
        self.assertTrue(os.path.isfile(runio._pano(d, "setup-scan-brief.md")))
        self.assertEqual("return_json", entry["delivery"])

    def test_a_legacy_list_config_is_disclosed_and_setup_still_proceeds(self):
        # #2229: `config_refusal` refuses the SCHEMA's errors now, so the other
        # half has to be pinned too -- the legacy list form is a DISCLOSURE, not
        # a fault, and a setup over it must still reach the scan checkpoint with
        # the notice printed rather than answering `status: error`.
        d = self._registered_repo()
        with open(os.path.join(d, repo_config.CONFIG_NAMES[0]), "w") as fh:
            fh.write("version: 1\ngroups:\n  - name: Auth\n    match: ['src/**']\n")
        args = driver.build_parser().parse_args(["setup", d])
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            status = setup.run_setup_flow(args)
        self.assertEqual("checkpoint", status["status"], status)
        self.assertEqual("scan", status["checkpoint"])
        self.assertIn("legacy list form -- normalizing to mapping", err.getvalue())

    def test_setup_refuses_a_shell_less_scan_without_the_operators_ack(self):
        # #1737 brief case (b). The one dispatch that reads the whole untrusted
        # tree now passes the acknowledgement every other unenforced dispatch
        # has required since #1519, and a refusal lands BEFORE anything is
        # dispatched.
        #
        # This is the UNIT shape: no posture step, so no probe ran and the
        # state is UNKNOWN -- for which the remedy is the invocation that
        # measures, never the emit command (fix round 2: a remedy that cannot
        # change the answer is the defect, not the wording). The real verb
        # probes, and a fresh machine with no registration directory measures
        # REFUTED and IS told to emit --
        # TestStandaloneSetupProbesItsOwnPosture covers that end to end.
        d = self._repo()
        args = driver.build_parser().parse_args(["setup", d])
        status = setup.run_setup_flow(args)
        self.assertEqual("error", status["status"], status)
        self.assertIn("tool_policy_enforced", status["message"])
        self.assertIn("driver loop --setup --host claude --mode headless",
                      status["message"])
        self.assertNotIn("--emit-host-agents", status["message"])
        self.assertIn("--allow-unenforced", status["message"])
        self.assertIn("setup-unenforced-ack.json", status["message"])
        # nothing was dispatched
        self.assertFalse(os.path.isfile(requests.request_path(d, namespace="setup")))

    def test_a_proven_write_boundary_does_not_bypass_the_setup_ack(self):
        # #1622: setup-scan gates on tool policy, independently of the review
        # gate's artifact-write boundary and independently of return delivery.
        d = self._repo()
        write_host_evidence(d, {
            hosts.TOOL_POLICY_ENFORCED: hosts.REFUTED,
            hosts.ARTIFACT_WRITE_GUARD: hosts.PROVEN})
        status = setup.run_setup_flow(driver.build_parser().parse_args(["setup", d]))
        self.assertEqual("error", status["status"], status)
        self.assertIn(hosts.TOOL_POLICY_ENFORCED, status["message"])
        self.assertIn("--allow-unenforced", status["message"])
        self.assertFalse(os.path.isfile(requests.request_path(d, namespace="setup")))

    def test_the_ack_lets_the_shell_less_scan_proceed_and_is_recorded(self):
        d = self._repo()
        args = driver.build_parser().parse_args(["setup", d, "--allow-unenforced"])
        status = setup.run_setup_flow(args)
        self.assertEqual("checkpoint", status["status"], status)
        entry = runio._load_json(requests.request_path(d, namespace="setup"))["entries"][0]
        self.assertFalse(entry["enforced"])
        self.assertIsNone(entry["agent"])
        ack = runio._load_json(runio._pano(d, setup_ack.SETUP_UNENFORCED_ACK))
        self.assertTrue(ack["acknowledged"])
        self.assertEqual(["setup_scan"], ack["roles"])
        self.assertEqual("claude", ack["host"])
        self.assertTrue(ack["plan_sha256"])
        self.assertIn("tool_policy_enforced", ack)
        # ...and it lands FLAT, beside setup's other artifacts, never in a
        # review run's folder and never as the review ack's name (#1507/#493).
        self.assertTrue(os.path.isfile(os.path.join(
            d, ".panopticon", setup_ack.SETUP_UNENFORCED_ACK)))
        self.assertFalse(os.path.exists(os.path.join(
            d, ".panopticon", requests.UNENFORCED_ACK)))

    def test_the_refusal_names_no_emit_command_on_a_host_with_no_shells(self):
        # `--host generic` is the permanent unenforced fallback (ruling D1) and
        # registers nothing, so `--emit-host-agents generic` is a command that
        # refuses. The refusal offers the two remedies that exist instead.
        d = self._repo()
        status = setup.run_setup_flow(driver.build_parser().parse_args(
            ["setup", d, "--host", "generic"]))
        self.assertEqual("error", status["status"], status)
        self.assertNotIn("--emit-host-agents", status["message"])
        self.assertIn("--allow-unenforced", status["message"])
        self.assertIn("--host claude", status["message"])

    def test_a_proven_host_needs_no_ack_at_all(self):
        # #1737 brief case (c): the shell is registered and the posture proves
        # it, so the entry is enforced and nothing is acknowledged.
        d = self._repo()
        write_host_evidence(d, {hosts.TOOL_POLICY_ENFORCED: hosts.PROVEN})
        args = driver.build_parser().parse_args(["setup", d])
        status = setup.run_setup_flow(args)
        self.assertEqual("checkpoint", status["status"], status)
        entry = runio._load_json(requests.request_path(d, namespace="setup"))["entries"][0]
        self.assertTrue(entry["enforced"])
        self.assertEqual("panopticon-setup-scan", entry["agent"])
        self.assertFalse(os.path.exists(runio._pano(d, setup_ack.SETUP_UNENFORCED_ACK)))

        self.assertTrue(loop_batch.expected_enforced(d, "claude", "setup"))

    def test_a_stored_allow_unenforced_flag_grants_nothing(self):
        # `setup-manifest.json` sits at a `.panopticon` path a hostile target
        # can force-commit (`git add -f`), and it is written once and reused --
        # so the flag is read off THIS invocation's argv every time. A stored
        # acceptance is not an acceptance.
        d = self._repo()
        setup.run_setup_flow(driver.build_parser().parse_args(
            ["setup", d, "--allow-unenforced"]))
        manifest = setup.load_setup_manifest(d)
        manifest["flags"] = {"allow_unenforced": True}
        runio._write_json(setup._setup_manifest_path(d), manifest)
        setup._clear_setup_artifacts(d)         # keeps nothing but the tree
        runio._write_json(setup._setup_manifest_path(d), manifest)
        status = setup.run_setup_flow(driver.build_parser().parse_args(["setup", d]))
        self.assertEqual("error", status["status"], status)
        self.assertIn("--allow-unenforced", status["message"])
        self.assertFalse(os.path.exists(runio._pano(d, setup_ack.SETUP_UNENFORCED_ACK)))

    def test_the_flag_the_operator_typed_reaches_the_phases(self):
        # `scan_execute` sees only the manifest, so the argv answer has to be
        # recorded on the in-memory one the engine is handed.
        d = self._repo()
        seen = {}
        real = setup_ack.require_unenforced_scan_ack

        def spy(review_root, manifest, entries):
            seen.update(manifest.get("flags") or {})
            return real(review_root, manifest, entries)

        with mock.patch.object(setup_ack, "require_unenforced_scan_ack", spy):
            setup.run_setup_flow(driver.build_parser().parse_args(
                ["setup", d, "--allow-unenforced"]))
        self.assertEqual({"allow_unenforced": True}, seen)

    def test_reset_discards_the_acceptance(self):
        d = self._repo()
        setup.run_setup_flow(driver.build_parser().parse_args(
            ["setup", d, "--allow-unenforced"]))
        self.assertTrue(os.path.isfile(runio._pano(d, setup_ack.SETUP_UNENFORCED_ACK)))
        setup._clear_setup_artifacts(d)
        self.assertFalse(os.path.exists(runio._pano(d, setup_ack.SETUP_UNENFORCED_ACK)))

    def test_setup_host_generic_prints_the_fallback_notice_once(self):
        # D1: run_setup_flow resolves `host` itself (a manifest field it pins
        # at creation, not driver.py's run() path), so the notice is printed
        # here rather than from driver.py. Pin the count, not presence: a
        # single `driver setup` invocation must not repeat it per phase.
        d = self._repo()
        args = driver.build_parser().parse_args(["setup", d, "--host", "generic"])
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            setup.run_setup_flow(args)
        self.assertEqual(1, err.getvalue().count(host_disclosure.GENERIC_FALLBACK_NOTICE))

    def test_setup_scan_is_deliberately_not_model_bound(self):
        # R-F4-2. `resolve_model` would hand setup-scan a role tier and
        # silently move the one judgement-heavy, one-off `driver setup`
        # dispatch off the session's model. #1737 registered the SHELL and
        # left the MODEL exactly here: the role now has a ROLE_FILES row and
        # an explicit `model: null` profile, and the entry still carries None,
        # so the exception stays a decision rather than becoming an omission.
        d = self._repo()
        with mock.patch.object(model_resolver, "resolve_model",
                               return_value={"model": "SENTINEL", "effort": "high"}) as rm:
            entry = setup._setup_scan_entry(d, "PROMPT", "claude")
        self.assertIsNone(entry["model"])
        # #3893: the resolver IS read now, for the effort alone. The model it names is
        # still not taken.
        rm.assert_called_once_with("claude", "setup_scan")
        self.assertEqual("high", entry["effort"])

    def test_the_setup_scans_entry_carries_its_effort_and_keeps_its_model_unbound(self):
        """#3896 review: `_setup_scan_entry` wrote `model: None` by hand and never read the
        policy, so a headless scan ran at the operator's saved effort and an effort in
        PANOPTICON_MODEL_SETUP_SCAN was accepted and ignored."""
        d = self._repo()
        entry = setup._setup_scan_entry(d, "PROMPT", "claude")
        self.assertEqual((None, "medium", False),
                         (entry["model"], entry["effort"], entry["enforced"]))
        write_host_evidence(d, {hosts.TOOL_POLICY_ENFORCED: hosts.PROVEN})
        entry = setup._setup_scan_entry(d, "PROMPT", "claude")
        self.assertEqual((None, "medium", True),
                         (entry["model"], entry["effort"], entry["enforced"]))
        for override, effort in (('{"effort": "xhigh"}', "xhigh"),
                                 ('{"model": "claude-opus-5-5", "effort": "low"}', "low"),
                                 ("claude-opus-5-5", "medium")):
            with self.subTest(override=override), \
                    mock.patch.dict(os.environ, {"PANOPTICON_MODEL_SETUP_SCAN": override}):
                entry = setup._setup_scan_entry(d, "PROMPT", "claude")
                self.assertIsNone(entry["model"])          # R-F4-2: a named model is not bound
                self.assertEqual(effort, entry["effort"])
        with mock.patch.dict(os.environ, {"PANOPTICON_MODEL_SETUP_SCAN": '{"effort": "turbo"}'}):
            with self.assertRaisesRegex(ValueError, "effort must be one of"):
                setup._setup_scan_entry(d, "PROMPT", "claude")

    def test_a_host_that_takes_no_effort_alone_gets_none_on_its_setup_entry(self):
        d = self._repo()
        for host in ("codex", "kimi", "agy", "gemini", "generic"):
            with self.subTest(host=host):
                entry = setup._setup_scan_entry(d, "PROMPT", host)
                self.assertNotIn("effort", entry)
                self.assertIsNone(entry["model"])

    def test_setup_scan_names_its_registered_shell_on_a_proven_host(self):
        # #1737 (AGT-B1D): the one dispatch that reads the WHOLE untrusted
        # tree used to carry `agent: None, enforced: False` unconditionally,
        # so its tool grant was whatever the host gives a general-purpose
        # agent. It is a registered role now, and `enforced` is DERIVED from
        # this invocation's own posture the way the five phase sites are.
        d = self._repo()
        write_host_evidence(d, {hosts.TOOL_POLICY_ENFORCED: hosts.PROVEN})
        entry = setup._setup_scan_entry(d, "PROMPT", "claude")
        self.assertEqual("panopticon-setup-scan", entry["agent"])
        self.assertTrue(entry["enforced"])
        self.assertIsNone(entry["model"])          # R-F4-2, unchanged
        self.assertTrue(loop_batch.expected_enforced(d, "claude", "setup"))

    def test_setup_scan_falls_back_shell_less_when_the_host_cannot_enforce(self):
        # No evidence at all is the all-unknown posture, and UNKNOWN gates as
        # REFUTED: a machine that has not emitted its shells dispatches
        # shell-less -- and `scan_execute` makes the operator say so.
        d = self._repo()
        entry = setup._setup_scan_entry(d, "PROMPT", "claude")
        self.assertIsNone(entry["agent"])
        self.assertFalse(entry["enforced"])
        self.assertIsNone(entry["model"])

    def test_the_entry_agrees_with_what_the_loop_expects_either_way(self):
        # The #1720 request-integrity check, run against the builder: an entry
        # whose self-asserted `enforced` disagrees with the run's own evidence
        # stops the batch before anything launches.
        d = self._repo()
        for states in ({hosts.TOOL_POLICY_ENFORCED: hosts.PROVEN},
                       {hosts.TOOL_POLICY_ENFORCED: hosts.REFUTED}):
            with self.subTest(states=states):
                write_host_evidence(d, states)
                entry = setup._setup_scan_entry(d, "PROMPT", "claude")
                self.assertEqual([], loop_batch.refuse_disagreeing(
                    [entry], loop_batch.expected_enforced(d, "claude", "setup")))
                self.assertEqual([], loop_batch.refuse_misrouted([entry], "scan"))

    def test_setup_scan_entry_is_return_persist_and_says_so(self):
        # #1608. Its docstring always said "return-persist"; now the entry does.
        d = self._repo()
        with mock.patch.object(requests, "delivery",
                               return_value=("SENTINEL-MODE", "")) as dl:
            entry = setup._setup_scan_entry(d, "PROMPT", "claude")
        self.assertEqual("SENTINEL-MODE", entry["delivery"])
        # unenforced here because this repo has no capability evidence (#1737)
        self.assertFalse(entry["enforced"])
        self.assertIsNone(entry["model"])         # unchanged: R-F4-2
        (host, _evidence, role_file, out_file), _kw = dl.call_args
        self.assertEqual(("claude", "setup-scan.md", entry["out_file"]),
                         (host, role_file, out_file))

    def test_setup_scan_entry_unpatched_is_return_json_with_no_preamble(self):
        d = self._repo()
        entry = setup._setup_scan_entry(d, "PROMPT", "claude")
        self.assertEqual("return_json", entry["delivery"])
        self.assertEqual(requests.entry_marker("setup-scan") + "PROMPT", entry["prompt"])

    def test_setup_scan_entry_is_directory_scoped_to_the_review_root(self):
        d = self._repo()
        entry = setup._setup_scan_entry(d, "PROMPT", "claude")
        self.assertEqual("panopticon-entry: setup-scan", entry["marker"])
        self.assertEqual({"files": [], "dirs": [os.path.abspath(d)], "reads": []},
                         entry["scope"])

    def test_scan_leaves_a_blanket_gitignore_untouched(self):
        # #1135: a repo already blanket-ignoring .panopticon/ keeps its
        # .gitignore untouched (no migration to /*). #1681 retired the
        # `git add -f` note with it: the committed config is at the ROOT, so
        # nothing setup writes under .panopticon/ needs force-adding.
        d = self._registered_repo()
        with open(os.path.join(d, ".gitignore"), "w") as fh:
            fh.write(".panopticon/\n")
        args = driver.build_parser().parse_args(["setup", d])
        status = setup.run_setup_flow(args)
        self.assertEqual("setup-scan checkpoint", status["message"])
        with open(os.path.join(d, ".gitignore"), encoding="utf-8") as fh:
            gi = fh.read()
        self.assertIn(".panopticon/", gi)
        self.assertNotIn(".panopticon/*", gi)   # not migrated in place

    def test_scan_discloses_a_stale_config_json_on_stderr(self):
        # #1681 retired the JSON config. It is never read and never deleted for
        # the operator -- so the one thing setup owes them is saying so, once,
        # where they will see it. (`provision` returns the line; this is the
        # only place that prints it.)
        d = self._repo()
        adopt_panopticon(d)          # #3271: the retired config of OUR earlier setup
        with open(os.path.join(d, ".panopticon", "config.json"), "w") as fh:
            json.dump({"max_per_group": 5}, fh)
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            setup.run_setup_flow(driver.build_parser().parse_args(["setup", d]))
        self.assertIn("config.json", err.getvalue())
        self.assertIn("settings:", err.getvalue())

    def test_ingest_writes_draft_then_completes(self):
        d = self._registered_repo()
        args = driver.build_parser().parse_args(["setup", d])
        setup.run_setup_flow(args)                       # scan checkpoint
        proposal = {"groups": [{"capability": "Checkout",
                                "match": ["src/checkout/**"], "tests": []}]}
        with _returned_proposal(d) as fh:
            json.dump(proposal, fh)
        status = setup.run_setup_flow(args)              # re-invoke -> ingest
        self.assertEqual(status["status"], "complete")
        self.assertTrue(os.path.isfile(repo_config.draft_path(d)))
        self.assertIsNone(repo_config.resolve(d).path)

    def test_vocab_absent_falls_back_to_seed_and_completes(self):
        # The bundled fixture is always present, so force absence at the loader
        # boundary to exercise the fallback path deterministically.
        d = self._registered_repo()
        args = driver.build_parser().parse_args(["setup", d])
        with mock.patch("scripts.setup_spine.load_bundled_vocabulary",
                        return_value=({"names": []}, False)):
            status = setup.run_setup_flow(args)
        self.assertEqual(status["status"], "complete")
        self.assertTrue(runio._json_parses(runio._pano(d, "setup-complete.json")))
        self.assertEqual(os.path.join(d, repo_config.CONFIG_NAMES[0]),
                         repo_config.resolve(d).path)                   # flat seed
        # no scan checkpoint was emitted
        self.assertFalse(os.path.isfile(runio._pano(d, "setup-proposal.json")))

    def test_the_fallback_seed_is_recorded_as_setups_draft(self):
        # #3651: the seed is written straight into place, so it is setup's proposal just as
        # a draft is, and a later run must be able to say its config is that seed, unchanged.
        import scripts.matrix_provenance as matrix_provenance
        d = self._registered_repo()
        self.assertIsNone(matrix_provenance.draft_state(d, "sha256:" + "ab" * 32))
        args = driver.build_parser().parse_args(["setup", d])
        with mock.patch("scripts.setup_spine.load_bundled_vocabulary",
                        return_value=({"names": []}, False)):
            self.assertEqual("complete", setup.run_setup_flow(args)["status"])
        relpath, digest = matrix_provenance.config_digest(d)
        self.assertEqual(repo_config.CONFIG_NAMES[0], relpath)
        self.assertEqual("unchanged", matrix_provenance.draft_state(d, digest))
        with open(os.path.join(d, relpath), "a", encoding="utf-8") as fh:
            fh.write("  extra:\n    match: ['docs/**']\n")
        self.assertEqual("differs", matrix_provenance.draft_state(
            d, matrix_provenance.config_digest(d)[1]))

    def test_stale_fallback_marker_self_heals_when_vocab_returns(self):
        # First run: vocab absent -> fallback marker written, run completes
        # without a checkpoint.
        d = self._registered_repo()
        args = driver.build_parser().parse_args(["setup", d])
        with mock.patch("scripts.setup_spine.load_bundled_vocabulary",
                        return_value=({"names": []}, False)):
            status1 = setup.run_setup_flow(args)
        self.assertEqual(status1["status"], "complete")
        marker = runio._load_json(runio._pano(d, "setup-complete.json"))
        self.assertEqual(marker["mode"], "fallback")

        # Re-invoke WITHOUT --reset, vocab now present (no mock => real bundled
        # fixture). Without the self-heal, scan_done/ingest_done would both
        # short-circuit on the stale marker and this would return "complete"
        # again, reusing the flat fallback seed instead of running a real scan.
        status2 = setup.run_setup_flow(args)
        self.assertEqual(status2["status"], "checkpoint")
        self.assertEqual(status2["checkpoint"], "scan")
        self.assertFalse(runio._json_parses(runio._pano(d, "setup-complete.json")))
        self.assertTrue(os.path.isfile(runio._pano(d, "setup-scan-brief.md")))

    def test_completion_message_branches_on_draft_vs_fallback(self):
        # vocab-absent fallback: a flat root config, no draft -> the message
        # must not send the owner looking for a draft that was never written.
        d1 = self._registered_repo()
        args1 = driver.build_parser().parse_args(["setup", d1])
        with mock.patch("scripts.setup_spine.load_bundled_vocabulary",
                        return_value=({"names": []}, False)):
            status1 = setup.run_setup_flow(args1)
        self.assertEqual(status1["status"], "complete")
        self.assertNotIn("draft", status1["message"])
        self.assertIn(repo_config.CONFIG_NAMES[0], status1["message"])

        # vocab-present path: ingest writes a real draft -> message should
        # point the owner at it.
        d2 = self._registered_repo()
        args2 = driver.build_parser().parse_args(["setup", d2])
        setup.run_setup_flow(args2)                       # scan checkpoint
        proposal = {"groups": [{"capability": "Checkout",
                                "match": ["src/checkout/**"], "tests": []}]}
        with _returned_proposal(d2) as fh:
            json.dump(proposal, fh)
        status2 = setup.run_setup_flow(args2)              # re-invoke -> ingest
        self.assertEqual(status2["status"], "complete")
        self.assertIn("draft", status2["message"])

    def test_fallback_message_surfaces_readiness_gaps(self):
        # Force a deterministic readiness gap (a docker check that failed)
        # rather than relying on the real docker/tools-image state of the
        # machine running the tests -- that state varies by environment and
        # would make this assertion flaky.
        d = self._repo()
        args = driver.build_parser().parse_args(["setup", d])
        fake_checks = [("docker", False,
                        "docker unavailable -- install/start Docker or run with --no-tools")]
        with mock.patch("scripts.setup_spine.load_bundled_vocabulary",
                        return_value=({"names": []}, False)), \
             mock.patch("scripts.setup_preflight.readiness", return_value=fake_checks):
            status = setup.run_setup_flow(args)
        self.assertEqual(status["status"], "complete")
        self.assertIn("readiness gaps", status["message"])
        self.assertIn("docker", status["message"])

    def test_ingest_malformed_proposal_errors(self):
        d = self._registered_repo()
        args = driver.build_parser().parse_args(["setup", d])
        setup.run_setup_flow(args)
        with _returned_proposal(d) as fh:
            json.dump({"groups": [{"capability": "", "match": []}]}, fh)
        status = setup.run_setup_flow(args)
        self.assertEqual(status["status"], "error")
        self.assertFalse(os.path.isfile(repo_config.draft_path(d)))

    def test_reset_clears_setup_artifacts(self):
        d = self._repo()
        args = driver.build_parser().parse_args(["setup", d])
        setup.run_setup_flow(args)                        # scan checkpoint: brief + manifest
        self.assertTrue(os.path.isfile(runio._pano(d, "setup-scan-brief.md")))
        # Simulate a real returned proposal sitting on disk pre-reset (the host
        # wrote it back but it was never ingested) -- a genuine artifact for
        # --reset to clear, not one that never existed.
        proposal = {"groups": [{"capability": "Checkout",
                                "match": ["src/checkout/**"], "tests": []}]}
        with _returned_proposal(d) as fh:
            json.dump(proposal, fh)
        run_id_before = setup.load_setup_manifest(d)["run_id"]

        reset_args = driver.build_parser().parse_args(["setup", d, "--reset"])
        setup.run_setup_flow(reset_args)                  # clears, then re-scans

        # the pre-existing proposal was actually removed (not left for the
        # re-scan to trip over as a stale "already done" marker)
        self.assertFalse(os.path.isfile(runio._pano(d, "setup-proposal.json")))
        # the setup-manifest was regenerated, not reused -> a genuinely fresh run
        self.assertNotEqual(setup.load_setup_manifest(d)["run_id"], run_id_before)
        # a real re-scan happened (brief re-rendered under the fresh run)
        self.assertTrue(os.path.isfile(runio._pano(d, "setup-scan-brief.md")))

    def test_foreign_setup_manifest_is_discarded_and_rebuilt(self):
        # #run7 AGT-C1A: a target-committed setup-manifest stamped with a foreign
        # review_root (presetting a hostile vocabulary_path) must be discarded and
        # rebuilt from args, mirroring the run-manifest #1093 guard.
        d = self._repo()
        os.makedirs(runio._pano(d), exist_ok=True)
        runio._write_json(runio._pano(d, "setup-manifest.json"),
                           {"schema_version": 1, "run_id": "FOREIGN",
                            "review_root": "/somewhere/else",
                            "vocabulary_path": "/etc/hostile-vocab.yml",
                            "host": "claude"})
        # #3271: a `.panopticon/` this machine did not start now HALTS at first
        # contact (H2), before the manifest is read at all, where it used to be
        # discarded and rebuilt; --reset moves it aside and rebuilds.
        status = setup.run_setup_flow(driver.build_parser().parse_args(["setup", d]))
        self.assertEqual(("error", first_contact.H2), (status["status"], status["message"]))
        self.assertEqual("FOREIGN", setup.load_setup_manifest(d)["run_id"])    # never read
        with contextlib.redirect_stderr(io.StringIO()):
            setup.run_setup_flow(driver.build_parser().parse_args(["setup", d, "--reset"]))
        m = setup.load_setup_manifest(d)
        self.assertNotEqual(m["review_root"], "/somewhere/else")   # re-stamped to THIS tree
        self.assertNotEqual(m["run_id"], "FOREIGN")                # rebuilt, not reused
        self.assertIsNone(m["vocabulary_path"])                    # hostile path dropped

    def test_reset_preserves_the_committed_root_config(self):
        d = self._repo()
        committed_path = os.path.join(d, repo_config.CONFIG_NAMES[0])
        content = ("version: 1\ngroups:\n  checkout:\n    match:\n"
                   "      - src/checkout/**\n")
        with open(committed_path, "w") as fh:
            fh.write(content)
        draft = repo_config.draft_path(d)
        with open(draft, "w") as fh:
            fh.write("version: 1\ngroups: {}\n")

        args = driver.build_parser().parse_args(["setup", d])
        setup.run_setup_flow(args)                        # scan checkpoint

        reset_args = driver.build_parser().parse_args(["setup", d, "--reset"])
        setup.run_setup_flow(reset_args)                  # clears setup artifacts only

        self.assertFalse(os.path.isfile(draft))           # the draft is derived
        self.assertTrue(os.path.isfile(committed_path))
        with open(committed_path, encoding="utf-8") as fh:
            self.assertEqual(fh.read(), content)

    def test_reset_clears_the_capability_evidence_setup_writes(self):
        # Fix round 1, F2, the lifecycle half. `driver loop --setup` writes a
        # FLAT .panopticon/host-capabilities.json (its posture step, #1616
        # item 3). Nothing cleared it: it is not a review artifact, so
        # `driver.run`'s own `--reset` never reaches it, and the setup list
        # did not name it -- leaving a file the verb reads on every later
        # invocation with no way to discard it.
        d = self._repo()
        flat = os.path.join(d, ".panopticon", runio.HOST_CAPABILITIES)
        os.makedirs(os.path.dirname(flat), exist_ok=True)
        runio._write_json(flat, {"schema_version": 1, "host": "claude",
                                 "sentinel": True, "capabilities": {}})
        setup._clear_setup_artifacts(d)
        self.assertFalse(os.path.isfile(flat))

    def test_reset_clears_the_guard_settings_setup_arms(self):
        # The headless guard settings file in the flat setup folder is setup's
        # own, like the evidence above; --reset starts it over too.
        d = self._repo()
        flat = os.path.join(d, ".panopticon", "host-settings.json")
        os.makedirs(os.path.dirname(flat), exist_ok=True)
        runio._write_json(flat, {"hooks": {}})
        setup._clear_setup_artifacts(d)
        self.assertFalse(os.path.isfile(flat))

    def test_reset_clears_the_folder_of_per_effort_settings_copies(self):
        """#3897: a headless Claude setup scan writes `host-settings-effort/<level>.json`
        beside the settings file, and `--reset` removed files only, so the folder stayed."""
        d = self._repo()
        pano = os.path.join(d, ".panopticon")
        folder = os.path.join(pano, runners_base.EFFORT_SETTINGS_DIR)
        os.makedirs(folder)
        for level in ("medium", "xhigh"):
            runio._write_json(os.path.join(folder, level + ".json"), {"hooks": {}, "env": {}})
        # The guards' other folder is not this reset's to clear.
        scopes = os.path.join(pano, os.path.splitext(runners_base.SCOPE_FILE)[0])
        os.makedirs(scopes)
        setup._clear_setup_artifacts(d)
        self.assertFalse(os.path.lexists(folder))
        self.assertTrue(os.path.isdir(scopes))
        setup._clear_setup_artifacts(d)                     # nothing there: not an error
        self.assertEqual((runners_base.EFFORT_SETTINGS_DIR,), setup._SETUP_ARTIFACT_DIRS)

    def test_reset_drops_a_link_planted_as_that_folder_and_leaves_what_it_points_at(self):
        d = self._repo()
        elsewhere = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, elsewhere, ignore_errors=True)
        kept = os.path.join(elsewhere, "medium.json")
        runio._write_json(kept, {"not": "ours"})
        pano = os.path.join(d, ".panopticon")
        os.makedirs(pano, exist_ok=True)
        link = os.path.join(pano, runners_base.EFFORT_SETTINGS_DIR)
        os.symlink(elsewhere, link)
        setup._clear_setup_artifacts(d)
        self.assertFalse(os.path.lexists(link))
        self.assertTrue(os.path.isfile(kept))
        # A link INSIDE the real folder is unlinked with it, and not followed.
        os.makedirs(link)
        os.symlink(kept, os.path.join(link, "medium.json"))
        os.symlink(elsewhere, os.path.join(link, "more"))
        setup._clear_setup_artifacts(d)
        self.assertFalse(os.path.lexists(link))
        self.assertTrue(os.path.isfile(kept))

    def test_reset_does_not_reach_a_review_runs_evidence(self):
        # The trap in the line above: `host-capabilities.json` is NOT in
        # `runio._TOP_LEVEL`, so `runio._pano` resolves it into `runs/<tag>/`
        # whenever a review run-manifest is on the tree -- and that file is
        # that run's, not setup's. Clearing setup's must name the flat path.
        d = self._repo()
        runio._write_json(runio._pano(d, "run-manifest.json"),
                          {"schema_version": 1, "run_id": "r1", "host": "claude",
                           "review_root": os.path.abspath(d),
                           "created": "2026-09-17T00:00:00Z"})
        per_run = runio._pano(d, runio.HOST_CAPABILITIES)
        self.assertNotEqual(os.path.abspath(per_run),
                            os.path.join(d, ".panopticon", runio.HOST_CAPABILITIES))
        os.makedirs(os.path.dirname(per_run), exist_ok=True)
        runio._write_json(per_run, {"schema_version": 1, "host": "claude",
                                    "capabilities": {}})
        setup._clear_setup_artifacts(d)
        self.assertTrue(os.path.isfile(per_run),
                        "a --setup --reset deleted a review run's own evidence")

    def _dead_pid(self):
        """A pid that is certainly not running: a child spawned and reaped."""
        proc = subprocess.Popen([sys.executable, "-c", ""])
        proc.wait()
        return proc.pid

    def _batch_record(self, d, name, **fields):
        path = os.path.join(d, ".panopticon", name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        runio._write_json(path, {"schema_version": 1, "batch": 1, **fields})
        return path

    def test_reset_clears_a_leftover_batch_record(self):
        # #1698. `driver loop --setup`'s run folder is the FLAT .panopticon/,
        # and this list named only setup's own artifacts -- so a crashed setup
        # batch's `batch-<n>.json` survived `--reset`. Recovery is SKIPPED
        # under `--reset`, so the next run reached `Batch.open`'s O_EXCL and
        # raised FileExistsError at it: a traceback, from the very flag the
        # refusal it replaced told the operator to use.
        d = self._repo()
        flat = os.path.join(d, ".panopticon", "batch-1.json")
        os.makedirs(os.path.dirname(flat), exist_ok=True)
        runio._write_json(flat, {"schema_version": 1, "batch": 1})
        setup._clear_setup_artifacts(d)
        self.assertFalse(os.path.isfile(flat))

    def test_reset_leaves_a_batch_record_a_live_setup_loop_owns(self):
        # #1698 round 2: the sweep is unconditional no longer. Two concurrent
        # `driver loop --setup` runs share the flat `.panopticon/`, so a
        # `--reset` that deleted the other one's IN-FLIGHT record would hand
        # its own crash rollback nothing to roll back -- the same accident the
        # resume-side ownership check exists to prevent, arriving from the
        # other direction.
        d = self._repo()
        live = self._batch_record(d, "batch-1.json", pid=os.getpid(),
                                  host=batch_mod.host_id())
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            setup._clear_setup_artifacts(d)
        self.assertTrue(os.path.isfile(live))
        self.assertIn("batch-1.json", err.getvalue())
        self.assertIn("still running", err.getvalue())

    def test_reset_clears_a_record_whose_owner_is_dead_or_unstamped(self):
        # Everything the resume side would recover or refuse, `--reset` is
        # entitled to discard: it is the operator saying the run is over.
        d = self._repo()
        dead = self._batch_record(d, "batch-1.json", pid=self._dead_pid(),
                                  host=batch_mod.host_id())
        unstamped = self._batch_record(d, "batch-2.json")
        elsewhere = self._batch_record(d, "batch-3.json", pid=1,
                                       host="some-other-box")
        setup._clear_setup_artifacts(d)
        for path in (dead, unstamped, elsewhere):
            self.assertFalse(os.path.isfile(path), path)

    def test_reset_sweeps_by_the_same_name_shape_recovery_matches(self):
        # `batch-` + `.json` is not the record's name: `recover_stale` reads
        # the ITERATION number out of it, and a file that carries none is not
        # a record at all -- not one this sweep may delete on a prefix match.
        d = self._repo()
        record = self._batch_record(d, "batch-10.json", pid=self._dead_pid(),
                                    host=batch_mod.host_id())
        decoy = self._batch_record(d, "batch-foo.json")
        setup._clear_setup_artifacts(d)
        self.assertFalse(os.path.isfile(record))
        self.assertTrue(os.path.isfile(decoy),
                        "a --setup --reset deleted a file that is not a batch record")

    def test_reset_does_not_reach_a_review_runs_batch_record(self):
        # The trap next door, the same one `host-capabilities.json` has:
        # `batch-<n>.json` is not in `runio._TOP_LEVEL`, so `_pano` resolves it
        # into `runs/<tag>/` whenever a review run-manifest is on the tree --
        # and a record in there belongs to that run, which may be live.
        d = self._repo()
        runio._write_json(runio._pano(d, "run-manifest.json"),
                          {"schema_version": 1, "run_id": "r1", "host": "claude",
                           "review_root": os.path.abspath(d),
                           "created": "2026-09-17T00:00:00Z"})
        per_run = runio._pano(d, "batch-1.json")
        self.assertNotEqual(os.path.abspath(per_run),
                            os.path.join(d, ".panopticon", "batch-1.json"))
        os.makedirs(os.path.dirname(per_run), exist_ok=True)
        runio._write_json(per_run, {"schema_version": 1, "batch": 1})
        setup._clear_setup_artifacts(d)
        self.assertTrue(os.path.isfile(per_run),
                        "a --setup --reset deleted a review run's own batch record")

    def test_setup_end_to_end_loop(self):
        """scan checkpoint -> host persists proposal -> re-invoke ingests ->
        complete, draft present, the committed root config never written."""
        d = self._registered_repo()
        args = driver.build_parser().parse_args(["setup", d])
        s1 = setup.run_setup_flow(args)
        self.assertEqual(s1["checkpoint"], "scan")
        entry = runio._load_json(
            requests.request_path(d, namespace="setup"))["entries"][0]
        # host return-persist, through the seam that writes it (#3277 S2)
        import scripts.phases.persist as persist
        self.assertEqual((True, ""), persist.write_reply(entry, json.dumps(
            {"groups": [{"capability": "Checkout", "match": ["src/checkout/**"], "tests": []}]})))
        s2 = setup.run_setup_flow(args)
        self.assertEqual(s2["status"], "complete")
        self.assertIn(repo_config.DRAFT_NAME, os.listdir(d))
        self.assertIsNone(repo_config.resolve(d).path)

    def test_setup_size_flags_pin_the_manifest_and_reach_the_report(self):
        # 5.2: --max-per-group/--max-groups are pinned in setup-manifest.json at
        # scan time and honoured by ingest; the report artifacts are written
        # and the completion message points at the report.
        d = self._registered_repo()
        args = driver.build_parser().parse_args(
            ["setup", d, "--max-per-group", "3", "--max-groups", "5"])
        setup.run_setup_flow(args)                       # scan checkpoint
        manifest = setup.load_setup_manifest(d)
        self.assertEqual((manifest["max_per_group"], manifest["max_groups"]), (3, 5))
        with _returned_proposal(d) as fh:
            json.dump({"groups": [{"capability": "Checkout",
                                   "match": ["src/checkout/**"], "tests": []}]}, fh)
        status = setup.run_setup_flow(args)              # re-invoke -> ingest
        self.assertEqual(status["status"], "complete")
        self.assertIn("setup-report.md", status["message"])
        report = runio._load_json(runio._pano(d, "setup-report.json"))["report"]
        self.assertEqual((report["cap"], report["ceiling"]), (3, 5))
        self.assertTrue(os.path.isfile(runio._pano(d, "setup-report.md")))
        # a bare re-invocation resumes the pinned manifest, not the (absent) flags
        status = setup.run_setup_flow(driver.build_parser().parse_args(["setup", d]))
        self.assertEqual(status["status"], "complete")
        self.assertEqual(setup.load_setup_manifest(d)["max_per_group"], 3)

    def test_setup_size_flags_must_be_positive(self):
        parser = driver.build_parser()
        for argv in (["setup", ".", "--max-per-group", "0"],
                     ["setup", ".", "--max-groups", "-3"],
                     ["setup", ".", "--max-per-group", "x"],
                     ["run", ".", "--max-per-group", "0"]):
            with self.subTest(argv=argv), self.assertRaises(SystemExit), \
                    contextlib.redirect_stderr(io.StringIO()):
                parser.parse_args(argv)
        self.assertEqual(parser.parse_args(["setup", ".", "--max-groups", "5"]).max_groups, 5)

    def test_setup_manifest_pins_the_clamped_config_numbers_at_creation(self):
        # `settings:` is resolved when the manifest is minted: an edit between
        # scan and ingest cannot move the cap or the ceiling under the brief.
        # max_per_group: 7 is below the 8-48 band (#1681 Plan 2), so the
        # manifest pins the clamped 8 -- the number a run would actually use.
        d = self._registered_repo()
        self._write_settings(d, 7, 9)
        setup.run_setup_flow(driver.build_parser().parse_args(["setup", d]))
        manifest = setup.load_setup_manifest(d)
        self.assertEqual((manifest["max_per_group"], manifest["max_groups"]), (8, 9))
        self._write_settings(d, 2, 4)
        with _returned_proposal(d) as fh:
            json.dump({"groups": [{"capability": "Checkout",
                                   "match": ["src/checkout/**"], "tests": []}]}, fh)
        status = setup.run_setup_flow(driver.build_parser().parse_args(["setup", d]))
        self.assertEqual(status["status"], "complete")
        report = runio._load_json(runio._pano(d, "setup-report.json"))["report"]
        self.assertEqual((report["cap"], report["ceiling"]), (8, 9))
        # the CLI still wins over config
        d2 = self._registered_repo()
        self._write_settings(d2, 7, None)
        setup.run_setup_flow(driver.build_parser().parse_args(
            ["setup", d2, "--max-per-group", "3"]))
        self.assertEqual(setup.load_setup_manifest(d2)["max_per_group"], 3)

    def test_scan_writes_the_spine_with_the_manifest_sizes(self):
        # 5.2 stage 1: the scan phase computes the spine ONCE with the sizes
        # the manifest pinned, persists it, and the brief carries the same
        # numbers -- what the agent plans against is what ingest applies.
        d = self._registered_repo()
        args = driver.build_parser().parse_args(
            ["setup", d, "--max-per-group", "3", "--max-groups", "5"])
        status = setup.run_setup_flow(args)
        self.assertEqual(status["checkpoint"], "scan")
        spine = runio._load_json(runio._pano(d, "setup-spine.json"))
        self.assertEqual((spine["cap"], spine["ceiling"], spine["ceiling_source"]),
                         (3, 5, "cli"))
        self.assertEqual(setup_spine.read_spine(d), spine)
        with open(runio._pano(d, "setup-scan-brief.md"), encoding="utf-8") as fh:
            brief = fh.read()
        self.assertIn("## Size arithmetic", brief)
        self.assertIn("ceiling (CODE review groups this repo affords): 5 from --max-groups", brief)
        self.assertIn("setup-spine.json", runio._TOP_LEVEL)
        self.assertIn("setup-spine.json", setup._SETUP_ARTIFACTS)
        # --reset drops the pinned sizes and re-runs scan: the spine is rebuilt
        # with the defaults, not left over from the flagged run
        setup.run_setup_flow(driver.build_parser().parse_args(["setup", d, "--reset"]))
        spine = runio._load_json(runio._pano(d, "setup-spine.json"))
        self.assertEqual((spine["cap"], spine["ceiling_source"]), (48, "formula"))

    def test_scan_brief_carries_the_bundled_catalogs(self):
        # 5.2 §5.1: the scan phase renders BOTH shipped catalogs in full prose
        # (#1500) -- the capability entries with their definitions and the
        # layer entries the agent may name -- plus the surfaces enum.
        d = self._repo()
        setup.run_setup_flow(driver.build_parser().parse_args(["setup", d]))
        with open(runio._pano(d, "setup-scan-brief.md"), encoding="utf-8") as fh:
            brief = fh.read()
        self.assertIn("## Capability catalog", brief)
        self.assertIn("### Auth\nDefinition: ", brief)
        self.assertIn("## Layer catalog", brief)
        self.assertIn("### API\nDefinition: ", brief)
        self.assertNotIn("do not propose `layers`", brief)
        for surface in coverage_model.SURFACES:
            self.assertIn(surface, brief)

    def test_reset_clears_the_report_artifacts(self):
        d = self._registered_repo()
        args = driver.build_parser().parse_args(["setup", d])
        setup.run_setup_flow(args)
        with _returned_proposal(d) as fh:
            json.dump({"groups": [{"capability": "Checkout",
                                   "match": ["src/checkout/**"], "tests": []}]}, fh)
        setup.run_setup_flow(args)
        for name in ("setup-report.md", "setup-report.json"):
            self.assertTrue(os.path.isfile(runio._pano(d, name)), name)
            self.assertIn(name, runio._TOP_LEVEL)
            self.assertIn(name, setup._SETUP_ARTIFACTS)
        setup.run_setup_flow(driver.build_parser().parse_args(["setup", d, "--reset"]))
        for name in ("setup-report.md", "setup-report.json"):
            self.assertFalse(os.path.isfile(runio._pano(d, name)), name)
        self.assertFalse(os.path.isfile(repo_config.draft_path(d)))


class TestTheRefusalNamesARemedyThatCanWork(unittest.TestCase):
    """#1737 fix round 2. The round-1 Critical was an impotent remedy --
    `--emit-host-agents` named to an operator nothing would re-probe for. One
    host over, the same shape survived: codex maps `tool_policy_enforced` to
    `codex-effective-tools`, and that probe short-circuits to UNKNOWN whenever
    `settings_path` is None -- which `driver setup` always leaves it, having no
    `--mode`. So `driver setup --host codex` cannot reach PROVEN on any
    machine, however many times its operator emits shells.

    The rule is the state, and it is host-agnostic. REFUTED means the host
    measured and said no -- for every capability that maps to a registration
    probe, re-emitting is the fix, and the quoted detail names the specific
    fault. UNKNOWN means NOTHING measured it, and no amount of registering
    changes what was never read: the remedy is the invocation that can
    measure, which is the headless loop.
    """

    def _repo(self):
        return make_git_repo(test_case=self, files={"src/a.py": "x = 1\n"},
                             branch="main", user_email="t@t", user_name="t")

    def _refuse(self, d, host, row):
        """`driver setup --host <host>` against an artifact carrying `row` for
        tool_policy_enforced, returning the refusal message."""
        body = _all_proven_artifact(host)
        body["capabilities"][hosts.TOOL_POLICY_ENFORCED] = row
        out = io.StringIO()
        with mock.patch("scripts.host_probes.run_probes",
                        side_effect=lambda h, target, **kw: body), \
                contextlib.redirect_stdout(out), \
                contextlib.redirect_stderr(io.StringIO()):
            driver.main(["setup", d, "--host", host])
        status = json.loads(out.getvalue().splitlines()[-1])
        self.assertEqual("error", status["status"], status)
        return status["message"]

    def _codex_unmeasurable_row(self):
        """The row the REAL codex probe produces for `driver setup` -- taken
        from the production probe rather than retyped, and reached without
        launching anything: the short-circuit is before the launch."""
        with tempfile.TemporaryDirectory() as reg:
            state, by, detail = codex_probes.probe_codex_tool_policy(
                "codex", registration_dir=reg, settings_path=None)
        self.assertEqual(hosts.UNKNOWN, state)
        self.assertIn("--mode headless", detail)
        return {"state": state, "by": by, "detail": detail}

    def test_codex_is_pointed_at_the_invocation_that_can_measure_it(self):
        message = self._refuse(self._repo(), "codex", self._codex_unmeasurable_row())
        self.assertIn("driver loop --setup --host codex --mode headless", message)
        self.assertNotIn("--emit-host-agents", message)
        self.assertIn("--allow-unenforced", message)
        # ...and the probe's own reason is still quoted, so the operator can
        # see WHY this invocation could not answer.
        self.assertIn("measured for driver loop --mode headless only", message)

    def test_a_refuted_host_still_gets_the_emit_remedy(self):
        message = self._refuse(self._repo(), "claude",
                               {"state": hosts.REFUTED, "by": "registered-shell-tools",
                                "detail": "no registration directory at /nope"})
        self.assertIn("--emit-host-agents claude", message)
        self.assertNotIn("driver loop --setup", message)
        self.assertIn("--allow-unenforced", message)

    def test_an_unmeasured_claude_is_not_told_to_emit_either(self):
        # The same rule, on the host the round-1 fix was written for: an
        # unreadable registration directory is UNKNOWN, and emitting into a
        # directory that cannot be read changes nothing.
        message = self._refuse(self._repo(), "claude",
                               {"state": hosts.UNKNOWN, "by": "registered-shell-tools",
                                "detail": "cannot read /nope, so nothing could be checked"})
        self.assertNotIn("--emit-host-agents", message)
        self.assertIn("driver loop --setup --host claude --mode headless", message)

    def test_a_host_that_registers_nothing_is_offered_neither(self):
        message = self._refuse(self._repo(), "generic",
                               {"state": hosts.UNKNOWN, "by": None, "detail": "no shells"})
        self.assertNotIn("--emit-host-agents", message)
        self.assertNotIn("driver loop --setup", message)
        self.assertIn("--allow-unenforced", message)
        self.assertIn("--host claude", message)

    def test_a_registration_refusal_is_named_instead_of_the_emit_command(self):
        # #2214 (COD-E2B epic #1803), a follow-up to #2198/#2232's
        # COD-1638371699 fix: a relative CODEX_HOME makes the row's own
        # `registration_refusal` non-empty (`hosts.codex_home`), and the emit
        # command this REFUTED branch used to name refuses with that exact
        # message one step later -- so the refusal is the only remedy left
        # that can actually help.
        refusal = ("CODEX_HOME must be an absolute path (it is 'agents'); "
                  "unset it to use ~/.codex")
        refused_codex = dataclasses.replace(hosts.spec("codex"),
                                            registration_refusal=refusal)
        with mock.patch.dict(hosts.HOSTS, {"codex": refused_codex}):
            message = self._refuse(
                self._repo(), "codex",
                {"state": hosts.REFUTED, "by": "codex-effective-tools",
                 "detail": "the reviewed tree ships .codex/agents"})
        self.assertIn(refusal, message)
        self.assertNotIn("--emit-host-agents", message)
        self.assertIn("--allow-unenforced", message)

    def test_an_unknown_registration_refusal_is_named_instead_of_the_measure_command(self):
        # Fix round 1's twin gap, on the OTHER branch a refused CODEX_HOME
        # reaches: UNKNOWN + headless_available named `driver loop --setup
        # --host codex --mode headless`, an invocation that hits the same
        # refusal the moment it probes (proved live below), so it is exactly
        # as impotent a remedy as the emit command was.
        refusal = ("CODEX_HOME must be an absolute path (it is 'agents'); "
                  "unset it to use ~/.codex")
        refused_codex = dataclasses.replace(hosts.spec("codex"),
                                            registration_refusal=refusal)
        with mock.patch.dict(hosts.HOSTS, {"codex": refused_codex}):
            message = self._refuse(
                self._repo(), "codex",
                {"state": hosts.UNKNOWN, "by": "codex-effective-tools",
                 "detail": "Codex confinement is measured for driver loop "
                           "--mode headless only; a parent session may "
                           "override native child-agent permissions"})
        self.assertIn(refusal, message)
        self.assertNotIn("--emit-host-agents", message)
        self.assertNotIn("driver loop --setup --host codex --mode headless", message)
        self.assertIn("--allow-unenforced", message)

    def test_a_refuted_codex_with_no_refusal_still_gets_the_emit_remedy(self):
        self.assertEqual("", hosts.spec("codex").registration_refusal)
        message = self._refuse(self._repo(), "codex",
                               {"state": hosts.REFUTED, "by": "codex-effective-tools",
                                "detail": "the reviewed tree ships .codex/agents"})
        self.assertIn("--emit-host-agents codex", message)

    def test_an_unknown_codex_with_no_refusal_still_gets_the_measure_remedy(self):
        self.assertEqual("", hosts.spec("codex").registration_refusal)
        message = self._refuse(
            self._repo(), "codex",
            {"state": hosts.UNKNOWN, "by": "codex-effective-tools",
             "detail": "Codex confinement is measured for driver loop --mode "
                       "headless only; a parent session may override native "
                       "child-agent permissions"})
        self.assertIn("driver loop --setup --host codex --mode headless", message)

    def test_the_live_setup_probe_is_blind_to_codex_home_but_the_remedy_is_not(self):
        # Requirement 1's finding, proved rather than assumed. `driver setup`
        # always hands codex's tool-policy probe `settings_path=None`
        # (`_codex_unmeasurable_row`, above, established this for the
        # ordinary case), so `_codex_measure` returns UNKNOWN itself before
        # `_codex_surfaces` -- the function #2232 made raise
        # `row.registration_refusal` -- ever runs. The row the REAL probe
        # produces under a refused CODEX_HOME is therefore BYTE-IDENTICAL to
        # the row it produces when CODEX_HOME is perfectly fine: UNKNOWN,
        # naming only "--mode headless", never CODEX_HOME. `_remedy_clause`
        # still has to name the refusal, because it reads
        # `row.registration_refusal` directly rather than trusting a detail
        # that -- on this exact call shape -- never mentions it.
        with mock.patch.dict(os.environ, {"CODEX_HOME": "agents"}):
            registration_dir, refusal = hosts.codex_home(os.environ.get("CODEX_HOME"))
        self.assertEqual("", registration_dir)
        self.assertIn("CODEX_HOME must be an absolute path", refusal)
        refused_codex = dataclasses.replace(hosts.spec("codex"), registration_dir="",
                                            registration_refusal=refusal)
        with mock.patch.dict(hosts.HOSTS, {"codex": refused_codex}):
            # The REAL probe, called exactly as `driver setup` calls it.
            # Nothing launches: this call shape returns before
            # `_codex_surfaces` (the only place anything would) is reached.
            state, by, detail = codex_probes.probe_codex_tool_policy(
                "codex", registration_dir=None, settings_path=None)
            self.assertEqual(hosts.UNKNOWN, state)
            self.assertIn("--mode headless", detail)
            self.assertNotIn("CODEX_HOME", detail)
            message = self._refuse(self._repo(), "codex",
                                   {"state": state, "by": by, "detail": detail})
        self.assertIn(refusal, message)
        self.assertNotIn("--emit-host-agents", message)
        self.assertNotIn("driver loop --setup --host codex --mode headless", message)
        self.assertIn("--allow-unenforced", message)


class TestTheSetupAckDescribesThisInvocation(unittest.TestCase):
    """#1737 fix round 1, nit (a). The ack borrowed the review ack's
    never-overwrite rule, which exists there to protect a BINDING (#493 R2:
    `plan_sha256` must stay as first written so a changed plan reads stale).
    Setup's ack binds nothing downstream -- it is a record of what the
    operator accepted about THIS dispatch -- so never-overwrite only made it
    lie: an ack first written on one host kept that host's name, and one
    written while the posture was refuted went on saying `acknowledged: true`
    after the operator emitted their shells and the dispatch became enforced.
    """

    def _root(self):
        d = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(lambda: shutil.rmtree(d, ignore_errors=True))
        os.makedirs(os.path.join(d, ".panopticon"))
        return d

    def _entry(self, out_file="/abs/p.json"):
        return {"id": "setup-scan", "agent": None, "enforced": False,
                "out_file": out_file, "prompt": "BRIEF"}

    def _manifest(self, host="claude"):
        return {"host": host, "flags": {"allow_unenforced": True}}

    def test_host_and_plan_hash_are_refreshed_on_every_write(self):
        d = self._root()
        setup_ack.require_unenforced_scan_ack(d, self._manifest("claude"), [self._entry()])
        first = runio._load_json(runio._pano(d, setup_ack.SETUP_UNENFORCED_ACK))
        setup_ack.require_unenforced_scan_ack(
            d, self._manifest("generic"), [self._entry("/abs/other.json")])
        second = runio._load_json(runio._pano(d, setup_ack.SETUP_UNENFORCED_ACK))
        self.assertEqual("claude", first["host"])
        self.assertEqual("generic", second["host"])
        self.assertNotEqual(first["plan_sha256"], second["plan_sha256"])

    def test_writing_the_same_acceptance_twice_changes_nothing(self):
        d = self._root()
        path = setup_ack.require_unenforced_scan_ack(d, self._manifest(), [self._entry()])
        before = open(path, "rb").read()
        again = setup_ack.require_unenforced_scan_ack(d, self._manifest(), [self._entry()])
        self.assertEqual(path, again)
        self.assertEqual(before, open(path, "rb").read())

    def test_an_enforced_dispatch_supersedes_and_removes_a_standing_ack(self):
        d = self._root()
        path = setup_ack.require_unenforced_scan_ack(d, self._manifest(), [self._entry()])
        self.assertTrue(os.path.isfile(path))
        write_host_evidence(d, {hosts.TOOL_POLICY_ENFORCED: hosts.PROVEN})
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            self.assertIsNone(setup_ack.require_unenforced_scan_ack(
                d, {"host": "claude"}, [self._entry()]))
        self.assertFalse(os.path.exists(path),
                         "a superseded acceptance stayed on the tree saying "
                         "acknowledged: true about an enforced dispatch")
        self.assertIn(setup_ack.SETUP_UNENFORCED_ACK, err.getvalue())   # announced

    def test_removing_it_is_never_fatal(self):
        # The ack sits under `.panopticon`, which the target owns: a read-only
        # directory, or a planted directory at the name, must not take down
        # the enforced path -- the acknowledgement is not needed there.
        d = self._root()
        write_host_evidence(d, {hosts.TOOL_POLICY_ENFORCED: hosts.PROVEN})
        os.makedirs(runio._pano(d, setup_ack.SETUP_UNENFORCED_ACK))
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertIsNone(setup_ack.require_unenforced_scan_ack(
                d, {"host": "claude"}, [self._entry()]))


class TestStandaloneSetupProbesItsOwnPosture(unittest.TestCase):
    """#1737 fix round 1, Critical. `driver setup` -- the bootstrap verb, not
    `driver loop --setup` -- passed `posture=None`, so NOTHING wrote the setup
    namespace's `host-capabilities.json`. The ack gate reads exactly that
    artifact, so on a fresh target the verb refused with "probe none ran: no
    evidence", and the remedy it names first (`--emit-host-agents`) changed
    nothing at all, because nothing re-probed afterwards. The only route
    through the bootstrap verb became `--allow-unenforced` -- the silent
    unenforced dispatch #1737 exists to remove, now merely renamed.

    The verb probes for itself now, exactly as `driver loop --setup` does.
    These tests go through `driver.main` deliberately: the wiring IS the fix,
    and a test calling `run_setup_flow(posture=...)` by hand would pass with
    the wiring still missing.
    """

    def _repo(self):
        return make_git_repo(test_case=self, files={"src/a.py": "x = 1\n"},
                             branch="main", user_email="t@t", user_name="t")

    def _setup(self, d, *argv, probes):
        out = io.StringIO()
        with mock.patch("scripts.host_probes.run_probes",
                        side_effect=lambda host, target, **kw: probes(host)), \
                contextlib.redirect_stdout(out), \
                contextlib.redirect_stderr(io.StringIO()):
            code = driver.main(["setup", d, *argv])
        return code, json.loads(out.getvalue().splitlines()[-1])

    def _evidence(self, d):
        return runio._load_json(os.path.join(d, ".panopticon", runio.HOST_CAPABILITIES))

    def test_a_proven_host_dispatches_enforced_with_no_ack_and_no_fixture(self):
        d = self._repo()
        self.assertIsNone(self._evidence(d))          # a genuinely fresh target
        code, status = self._setup(d, probes=_all_proven_artifact)
        self.assertEqual(0, code, status)
        self.assertEqual("checkpoint", status["status"], status)
        # the run wrote its OWN evidence, flat, in setup's namespace
        written = self._evidence(d)
        self.assertEqual(hosts.PROVEN,
                         written["capabilities"][hosts.TOOL_POLICY_ENFORCED]["state"])
        entry = runio._load_json(requests.request_path(d, namespace="setup"))["entries"][0]
        self.assertTrue(entry["enforced"])
        self.assertEqual("panopticon-setup-scan", entry["agent"])
        self.assertFalse(os.path.exists(runio._pano(d, setup_ack.SETUP_UNENFORCED_ACK)))

    def test_the_ingest_invocation_probes_once_and_readiness_agrees_with_it(self):
        # #1603 fix round 1, I1. Readiness used to take its OWN posture --
        # `run_probes` with no settings path, no session root, and a second
        # whole-tree shadow/discovery scan -- so `driver loop --setup --mode
        # headless` printed "all measured and PROVEN" on stderr and then wrote
        # five `unknown` remedies into the completion message and
        # setup-report.json, for capabilities this very invocation had proved.
        # §5.1's rule against a self-contradicting disclosure is enforced on
        # surface 1 (#1597); surface 4 renders the posture the driver already
        # established instead of measuring a second, weaker one.
        d = self._repo()
        calls = []

        def _probes(host):
            calls.append(host)
            return _all_proven_artifact(host)

        _code, status = self._setup(d, probes=_probes)
        self.assertEqual("checkpoint", status["status"], status)
        with _returned_proposal(d) as fh:
            json.dump({"groups": [{"capability": "Checkout", "match": ["src/**"],
                                   "tests": []}]}, fh)
        del calls[:]
        code, status = self._setup(d, probes=_probes)                # -> ingest
        self.assertEqual(0, code, status)
        self.assertEqual("complete", status["status"], status)
        self.assertEqual(1, len(calls),
                         "one posture per invocation: %d probe rounds ran" % len(calls))
        # ...and what readiness discloses is that posture, not a weaker one.
        rows = {name: (ok, detail) for name, ok, detail
                in runio._load_json(runio._pano(d, "setup-report.json"))["readiness"]}
        self.assertEqual((True, host_disclosure.ALL_PROVEN), rows["host-capabilities"])
        self.assertEqual([], [n for n in rows if n.startswith("host-capability:")])
        self.assertNotIn("NOT PROVEN", status["message"])

    def test_a_standing_ack_is_dropped_once_the_shells_are_registered(self):
        # The bootstrap sequence itself: accept the risk once, emit the
        # shells, re-run. The acceptance must not outlive the posture it was
        # about, saying `acknowledged: true` over an enforced dispatch.
        d = self._repo()
        self._setup(d, "--allow-unenforced", probes=_refuted_artifact)
        ack = runio._pano(d, setup_ack.SETUP_UNENFORCED_ACK)
        self.assertTrue(os.path.isfile(ack))
        os.remove(requests.request_path(d, namespace="setup"))
        code, status = self._setup(d, probes=_all_proven_artifact)
        self.assertEqual(0, code, status)
        entry = runio._load_json(requests.request_path(d, namespace="setup"))["entries"][0]
        self.assertTrue(entry["enforced"])
        self.assertFalse(os.path.exists(ack))

    def test_an_unenforceable_host_is_refused_with_both_remedies(self):
        d = self._repo()
        code, status = self._setup(d, probes=_refuted_artifact)
        self.assertEqual(1, code, status)
        self.assertEqual("error", status["status"], status)
        self.assertIn("--emit-host-agents claude", status["message"])
        self.assertIn("--allow-unenforced", status["message"])
        # ...and the refusal quotes what the probe ACTUALLY found, not
        # "probe none ran: no evidence" -- the symptom of the unwired step.
        self.assertNotIn("none ran", status["message"])
        self.assertIn("fixture: tool policy deliberately refuted", status["message"])
        self.assertFalse(os.path.isfile(requests.request_path(d, namespace="setup")))

    def test_the_ack_carries_the_same_unenforceable_host_through(self):
        d = self._repo()
        code, status = self._setup(d, "--allow-unenforced", probes=_refuted_artifact)
        self.assertEqual(0, code, status)
        self.assertEqual("checkpoint", status["status"], status)
        entry = runio._load_json(requests.request_path(d, namespace="setup"))["entries"][0]
        self.assertFalse(entry["enforced"])
        self.assertIsNone(entry["agent"])
        ack = runio._load_json(runio._pano(d, setup_ack.SETUP_UNENFORCED_ACK))
        self.assertEqual(hosts.REFUTED, ack[hosts.TOOL_POLICY_ENFORCED])

    def test_a_planted_evidence_artifact_is_overwritten_before_the_gate_reads_it(self):
        # Fix round 1, Important 2. `.panopticon/host-capabilities.json` is a
        # path a hostile target can force-commit past `.gitignore`, and before
        # the posture step was wired the gate simply believed it. The run's own
        # probe now rewrites the artifact BEFORE the gate reads it, so a
        # planted `proven` cannot buy an enforced dispatch.
        d = self._repo()
        os.makedirs(os.path.join(d, ".panopticon"), exist_ok=True)
        write_host_evidence(d, {hosts.TOOL_POLICY_ENFORCED: hosts.PROVEN})
        subprocess.run(["git", "add", "-f", ".panopticon/" + runio.HOST_CAPABILITIES],
                       cwd=d, check=True, capture_output=True)
        code, status = self._setup(d, probes=_refuted_artifact)
        # #3271: the committed artifact is a first-contact halt (H1) now, so the
        # planted `proven` reaches no gate at all.
        self.assertEqual(1, code, status)
        self.assertEqual(first_contact.H1, status["message"])


class TestSetupOwnsItsDispatchNamespace(unittest.TestCase):
    """#1507: `driver setup` wrote its dispatch request and prompt through the
    per-run resolver, so they landed in whatever `.panopticon/runs/latest`
    pointed at -- an unrelated review run from a previous day, whose own
    `dispatch-request.json` was overwritten with a `scan` checkpoint carrying
    setup's run_id.

    A run folder is one run's artifacts (#1130). A later setup silently mutating
    an old one breaks that run's resume and its audit trail. Setup already has a
    top-level namespace (setup-manifest, setup-proposal, setup-report...); the
    dispatch request belongs beside them.
    """

    def _root(self):
        d = os.path.realpath(tempfile.mkdtemp())
        os.makedirs(os.path.join(d, ".panopticon"))
        self.addCleanup(lambda: shutil.rmtree(d, ignore_errors=True))
        return d

    def _prior_run(self, root):
        """A previous review run's folder, exactly as a real one would look."""
        tag = "claude-redteam-repo-20260829-07b08094"
        folder = os.path.join(root, ".panopticon", "runs", tag)
        os.makedirs(os.path.join(folder, "_prompts"))
        with open(os.path.join(folder, "dispatch-request.json"), "w") as fh:
            json.dump({"schema_version": 1, "run_id": "07b08094",
                       "checkpoint": "review", "group": None, "entries": []}, fh)
        with open(os.path.join(root, ".panopticon", "run-manifest.json"), "w") as fh:
            json.dump({"schema_version": 1, "run_id": "07b08094",
                       "host": "claude", "created": "2026-08-29T00:00:00Z",
                       "tag": tag}, fh)
        return folder

    def _snapshot(self, folder):
        out = {}
        for base, _dirs, names in os.walk(folder):
            for name in names:
                path = os.path.join(base, name)
                with open(path, "rb") as fh:
                    out[os.path.relpath(path, folder)] = fh.read()
        return out

    def test_setup_writes_into_its_own_namespace(self):
        root = self._root()
        path = requests.write_dispatch_request(
            root, "RID", "scan", None,
            [{"id": "setup-scan", "agent": None, "enforced": False,
              "model": None, "prompt": "BRIEF", "out_file": "/abs/p.json"}],
            namespace="setup")
        self.assertTrue(path.endswith(".panopticon/setup-dispatch-request.json"),
                        path)
        self.assertNotIn("/runs/", path)

    def test_setup_leaves_a_previous_run_folder_byte_identical(self):
        root = self._root()
        folder = self._prior_run(root)
        before = self._snapshot(folder)
        requests.write_dispatch_request(
            root, "ea7a6402", "scan", None,
            [{"id": "setup-scan", "agent": None, "enforced": False,
              "model": None, "prompt": "BRIEF", "out_file": "/abs/p.json"}],
            namespace="setup")
        self.assertEqual(self._snapshot(folder), before)

    def test_the_setup_prompt_lands_beside_its_request(self):
        root = self._root()
        self._prior_run(root)
        requests.write_dispatch_request(
            root, "RID", "scan", None,
            [{"id": "setup-scan", "agent": None, "enforced": False,
              "model": None, "prompt": "BRIEF", "out_file": "/abs/p.json"}],
            namespace="setup")
        prompt = os.path.join(root, ".panopticon", "setup-prompts",
                              "setup-scan.txt")
        self.assertTrue(os.path.isfile(prompt))
        with open(prompt, encoding="utf-8") as fh:
            self.assertEqual(fh.read(), "BRIEF")

    def test_a_review_run_still_writes_into_its_run_folder(self):
        # The namespace is opt-in; the run loop's behaviour is unchanged.
        root = self._root()
        folder = self._prior_run(root)
        path = requests.write_dispatch_request(
            root, "07b08094", "review", None,
            [{"id": "review-G-SEC", "agent": None, "enforced": False,
              "model": None, "prompt": "P", "out_file": "/abs/f.json"}])
        self.assertEqual(os.path.dirname(path),
                         os.path.dirname(runio._pano(root, "dispatch-request.json")))
        self.assertIn(os.path.join(".panopticon", "runs"), path)
        self.assertNotIn("setup-dispatch-request", path)
        self.assertTrue(os.path.isdir(folder))

    def test_the_namespaced_request_reads_back(self):
        root = self._root()
        requests.write_dispatch_request(
            root, "RID", "scan", None,
            [{"id": "setup-scan", "agent": None, "enforced": False,
              "model": None, "prompt": "BRIEF", "out_file": "/abs/p.json"}],
            namespace="setup")
        req = requests.load_dispatch_request(root, namespace="setup")
        self.assertEqual(req["checkpoint"], "scan")
        self.assertEqual(req["run_id"], "RID")


class TestSetupScanExecuteUsesTheNamespace(unittest.TestCase):
    def test_scan_execute_points_at_the_setup_request(self):
        d = os.path.realpath(tempfile.mkdtemp())
        os.makedirs(os.path.join(d, ".panopticon"))
        os.makedirs(os.path.join(d, "src"))
        with open(os.path.join(d, "src", "app.py"), "w") as fh:
            fh.write("x = 1\n")
        self.addCleanup(lambda: shutil.rmtree(d, ignore_errors=True))
        # #1737: a registered machine, so the scan dispatches enforced rather
        # than being refused for want of the operator's acknowledgement.
        write_host_evidence(d, {hosts.TOOL_POLICY_ENFORCED: hosts.PROVEN})
        _vocabulary, present = setup_spine.load_bundled_vocabulary()
        self.assertTrue(present, "the bundled vocabulary is required for this checkpoint")
        result = setup.scan_execute(d, {"run_id": "RID", "host": "claude"})
        self.assertEqual("checkpoint", result.kind)
        self.assertEqual("scan", result.checkpoint)
        self.assertEqual(requests.request_path(d, namespace="setup"),
                         result.dispatch_request)
        self.assertFalse(os.path.exists(requests.request_path(d)))
        request = requests.load_dispatch_request(d, namespace="setup")
        self.assertEqual("RID", request["run_id"])
        self.assertEqual("scan", request["checkpoint"])
        self.assertIsNone(request["group"])
        self.assertEqual(["setup-scan"], [e["id"] for e in request["entries"]])


class TestReadinessLimitationsAreLoud(unittest.TestCase):
    """Spec §5.1: "If there are limitations by host then we should LOUDLY
    declare them", and "absence of warnings must mean 'measured and proven',
    never 'nobody looked'".

    Before #1344 F2, gemini's `enforced-shells` check was `False`, so it landed
    in `gaps` and the operator saw `readiness gaps: enforced-shells` -- loud,
    but wrong: the remedy it named (`--emit-host-agents gemini`) raises. Task 6
    made it `None`, which is right and was silent: `gaps` filters on `is
    False`, so the operator got a plain `readiness OK` on a host that cannot
    enforce anything, and the honest line reached `setup-complete.json` alone.
    A limitation is not a gap and it is not nothing.
    """

    def _repo(self):
        return make_git_repo(
            test_case=self, files={"src/checkout/pay.py": "x = 1\n"},
            branch="main", user_email="t@t", user_name="t")

    def _fallback(self, checks, host=None):
        """A vocab-absent `driver setup` whose readiness answers `checks`."""
        d = self._repo()
        argv = ["setup", d] + (["--host", host] if host else [])
        args = driver.build_parser().parse_args(argv)
        with mock.patch("scripts.setup_spine.load_bundled_vocabulary",
                        return_value=({"names": []}, False)), \
             mock.patch("scripts.setup_preflight.readiness", return_value=checks):
            status = setup.run_setup_flow(args)
        self.assertEqual("complete", status["status"])
        marker = runio._load_json(runio._pano(d, "setup-complete.json"))
        return status["message"], marker

    # gemini's REAL answer, computed by the registry-backed check itself rather
    # than restated here, so a reworded detail cannot make this test pass on
    # prose that no longer matches what setup emits. Still gemini after the
    # retirement (#1621, 2026-09-13): `_check_host_shells` reads the REGISTRY,
    # which still knows the row, and a shell-less host's readiness answer is a
    # fact about that row. The setup RUN that carries these answers below is
    # driven under `generic`, because `driver setup --host gemini` is now an
    # argparse error -- the rows are the subject, the driven host is scaffold.
    #
    # #1598/#1599: a METHOD, not a module-level constant. As a constant it was
    # evaluated at COLLECTION time -- before any mock could be in place -- so
    # it reached the live probes with no repo_root and read whatever
    # `~/.claude/agents` held on the machine running the suite. That history
    # had kept `repo_root` optional. The posture is now pinned to a deterministic
    # shell-less envelope and a real tree is named;
    # the REGISTRY rows above it are what these tests are about. (#3494
    # restored gemini as a 5/5 host with TOML policy shells after its #1621
    # retirement; generic remains the shell-less registry row.)
    GENERIC_POSTURE = {
        "schema_version": 1, "host": "generic", "probed_at": "T",
        "capabilities": {
            capability: {"state": hosts.UNKNOWN, "by": None,
                         "detail": "no probe: generic does not claim this "
                                   "capability, so there is nothing to prove"}
            for capability in hosts.CAPABILITIES},
    }

    @property
    def GENERIC_CHECKS(self):
        return setup_preflight._check_host_shells(
            "generic", None, ".", self.GENERIC_POSTURE)

    def test_the_generic_limitation_reaches_the_operator(self):
        rows = {c[0]: c for c in self.GENERIC_CHECKS}
        self.assertEqual(("enforced-shells", None,
                          "generic registers no enforcement shells; reviewers "
                          "run with a prompt-advisory tool policy"),
                         rows["enforced-shells"])
        msg, marker = self._fallback(self.GENERIC_CHECKS, host="generic")
        self.assertIn("limitations", msg)
        self.assertIn("enforced-shells", msg)
        self.assertIn("generic registers no enforcement shells", msg)
        self.assertIn(["enforced-shells", rows["enforced-shells"][2]],
                      marker["limitations"])

    def test_a_shell_less_host_still_discloses_its_capability_posture(self):
        # F3b: registering no enforcement shells is a fact about ONE check, not
        # an exemption from §5.1. generic claims nothing, so five-of-five
        # unproven IS its whole story -- and the `enforced-shells` early return
        # used to end the check list right here, leaving the operator one line
        # that named the host and no capability, no probe and no remedy.
        rows = {c[0]: c for c in self.GENERIC_CHECKS}
        self.assertIn("host-capabilities", rows)
        for capability in hosts.CAPABILITIES:
            with self.subTest(capability=capability):
                row = rows["host-capability:" + capability]
                self.assertIn(host_disclosure.remedy(capability, "generic"),
                              row[2])
        msg, marker = self._fallback(self.GENERIC_CHECKS, host="generic")
        self.assertIn(["host-capabilities", rows["host-capabilities"][2]],
                      marker["limitations"])
        self.assertIn("host-capabilities", msg)

    def test_a_limitation_never_becomes_a_gap(self):
        # It must not gate READY: `gaps` stays empty and the readiness verdict
        # stays OK. Distinct clause, distinct key -- a consumer can tell "not
        # applicable" from "fine".
        msg, marker = self._fallback(self.GENERIC_CHECKS, host="generic")
        self.assertEqual([], marker["gaps"])
        self.assertNotIn("readiness gaps", msg)

    def test_a_fully_registered_claude_run_reports_neither(self):
        checks = [("docker", True, "ok"), ("target-root", True, "ok"),
                  ("enforced-shells", True, "ok"),
                  ("groups-manifest", True, "1 group(s)")]
        msg, marker = self._fallback(checks, host="claude")
        self.assertNotIn("limitations", msg)
        self.assertNotIn("readiness gaps", msg)
        self.assertEqual([], marker["gaps"])
        self.assertEqual([], marker["limitations"])

    def test_the_operator_message_lists_one_limitation_per_bounded_line(self):
        # #1601, end to end on the shipped generic posture: seven limitations,
        # each carrying a full remedy, rendered as ONE 1847-character line on
        # the message the operator actually reads. One per line now, each
        # under the column bar, and one line per stored limitation -- so the
        # message and `setup-complete.json` still agree on the count.
        msg, marker = self._fallback(self.GENERIC_CHECKS, host="generic")
        body = msg.splitlines()
        self.assertIn("limitations:", body)
        head = body.index("limitations:")
        self.assertEqual(len(marker["limitations"]), len(body) - head - 1)
        over = ["%d: %s" % (len(ln), ln) for ln in body[head:] if len(ln) > 119]
        self.assertEqual([], over, "\n".join(over))

    def test_a_real_gap_is_still_reported_as_a_gap(self):
        checks = [("docker", False, "docker unavailable -- install/start Docker"),
                  ("enforced-shells", None, "generic registers no enforcement "
                                            "shells; reviewers run with a "
                                            "prompt-advisory tool policy")]
        msg, marker = self._fallback(checks, host="generic")
        self.assertEqual(["docker"], marker["gaps"])
        self.assertIn("readiness gaps: docker", msg)
        self.assertIn("limitations", msg)
        self.assertIn("enforced-shells", msg)


class TestReadinessRunsOnTheNormalSetupPath(unittest.TestCase):
    """#1603, owner ruling 2026-09-22: **widen the caller**.

    `setup_preflight.readiness` had exactly one production caller and it sat inside
    `scan_execute`'s vocab-absent fallback. On the COMMON path -- a repo whose
    capability vocabulary is present -- readiness never ran, so the operator
    never met the host-capability disclosure §5.1 makes mandatory, and 5.2
    claimed four mandatory surfaces while delivering three and a half.

    It runs on both paths now, at the mirrored point: after the scan has come
    back and before the report and the draft are written, on the host the
    setup was invoked for. It never fails setup -- setup is a DISCLOSURE
    surface and `phases/readiness.py` is the gate that fails closed -- so a
    gap is made visible three other ways: the completion line the operator
    reads, the rendered report, and a non-empty `gaps` in the machine-readable
    one.
    """

    PROPOSAL = {"groups": [{"capability": "Checkout",
                            "match": ["src/checkout/**"], "tests": []}]}
    # Deterministic readiness answers, stubbed rather than measured: the real
    # rows depend on the docker/registration state of the machine running the
    # suite, which is what this class must NOT be about.
    OK = [("target-root", True, "ok")]
    GAP = [("docker", False,
            "docker unavailable -- install/start Docker or run with --no-tools"),
           ("target-root", True, "ok")]
    LIMITED = [("target-root", True, "ok"),
               ("enforced-shells", None,
                "generic registers no enforcement shells; reviewers run with "
                "a prompt-advisory tool policy")]

    def _setup(self, checks=None, host=None, allow_unenforced=False, side_effect=None):
        """A vocab-PRESENT `driver setup` driven through scan and ingest to
        `complete`, whose readiness answers `checks` -- or misbehaves, when
        `side_effect` is given (an exception, for the I2 cases).

        Returns (status, the readiness mock, the setup-report.json document,
        setup-report.md's text); the tree is on `self.repo`.
        """
        d = self.repo = make_git_repo(
            test_case=self, files={"src/checkout/pay.py": "x = 1\n"},
            branch="main", user_email="t@t", user_name="t")
        # #1737: a registered machine, so the scan dispatches enforced instead
        # of being refused for want of the operator's acknowledgement.
        write_host_evidence(d, {hosts.TOOL_POLICY_ENFORCED: hosts.PROVEN})
        argv = (["setup", d] + (["--host", host] if host else [])
                + (["--allow-unenforced"] if allow_unenforced else []))
        args = driver.build_parser().parse_args(argv)
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            first = setup.run_setup_flow(args)
            self.assertEqual("checkpoint", first["status"], first)
            # the host's return-persist half of the checkpoint
            with _returned_proposal(d) as fh:
                json.dump(self.PROPOSAL, fh)
            answer = ({"side_effect": side_effect} if side_effect is not None
                      else {"return_value": checks})
            with mock.patch("scripts.setup_preflight.readiness", **answer) as ready:
                status = setup.run_setup_flow(args)
        self.assertEqual("complete", status["status"], status)
        with open(runio._pano(d, "setup-report.md"), encoding="utf-8") as fh:
            report_md = fh.read()
        return (status, ready,
                runio._load_json(runio._pano(d, "setup-report.json")), report_md)

    def test_readiness_runs_once_on_the_normal_path(self):
        _status, ready, _doc, _md = self._setup(self.OK)
        self.assertEqual(1, ready.call_count)

    def test_the_host_measured_is_the_one_the_setup_was_invoked_for(self):
        # Not the default, and not `_detect_host()`'s answer: the disclosure
        # is about the host this setup is bootstrapping.
        _status, ready, _doc, _md = self._setup(self.OK, host="generic",
                                                allow_unenforced=True)
        self.assertEqual("generic", ready.call_args.kwargs["host"])
        _status, ready, _doc, _md = self._setup(self.OK)
        self.assertEqual("claude", ready.call_args.kwargs["host"])
        # ...and it renders the posture this invocation established rather
        # than measuring a second one (#1603 fix round 1, I1).
        self.assertIn("envelope", ready.call_args.kwargs)

    def test_the_rows_land_in_the_machine_readable_report(self):
        # The SAME shape the fallback records in setup-complete.json, so one
        # consumer reads either artifact with the same three keys...
        _status, _ready, doc, _md = self._setup(self.GAP)
        self.assertEqual([[n, ok, detail] for n, ok, detail in self.GAP],
                         doc["readiness"])
        self.assertEqual(["docker"], doc["gaps"])
        self.assertEqual([], doc["limitations"])
        # ...beside, never instead of, what setup-report.json already carried.
        # The KEY SET, so a key added beside these is a conscious act: the
        # only other pin (tests/test_setup_flow.py, over `ingest_proposal`)
        # describes the readiness-absent shape, which is still exactly what
        # that function writes (fix round 1, M2).
        self.assertEqual(["diff", "disclosure", "gaps", "limitations", "readiness",
                          setup_readiness.PROBED_AT, "report", "schema_version"],
                         sorted(doc))
        self.assertEqual(1, doc["schema_version"])

    def test_a_gap_is_disclosed_and_does_not_fail_setup(self):
        status, _ready, doc, md = self._setup(self.GAP)
        self.assertEqual("complete", status["status"])
        self.assertIn("readiness gaps: docker (fix before running a review)",
                      status["message"])
        self.assertEqual(["docker"], doc["gaps"])
        self.assertIn("docker unavailable", md)

    def test_a_clean_readiness_says_so_rather_than_going_silent(self):
        # §5.1: "absence of warnings must mean 'measured and proven', never
        # 'nobody looked'" -- so the passing case is stated out loud.
        status, _ready, _doc, md = self._setup(self.OK)
        self.assertIn("readiness OK", status["message"])
        self.assertIn("## Readiness", md)
        self.assertIn("readiness OK", md)

    def test_gate_nothing_rows_render_through_the_shared_clause(self):
        status, _ready, doc, md = self._setup(self.LIMITED, host="generic",
                                              allow_unenforced=True)
        name, _ok, detail = self.LIMITED[1]
        self.assertEqual([[name, detail]], doc["limitations"])
        # a limitation is not a gap...
        self.assertEqual([], doc["gaps"])
        self.assertNotIn("readiness gaps", status["message"])
        # ...and it is not nothing: the fallback's own renderer, byte for byte.
        clause = setup_readiness._limitations_clause([(name, detail)])
        self.assertIn(clause, md)
        self.assertIn(clause, status["message"])

    def test_the_completion_message_still_points_at_the_draft_and_report(self):
        status, _ready, _doc, _md = self._setup(self.OK)
        self.assertIn("setup-report.md", status["message"])
        self.assertIn(repo_config.DRAFT_NAME, status["message"])

    # --- fix round 1, I2: a readiness that cannot be TAKEN ------------------
    # A disclosure surface may not refuse the bootstrap whose own report says
    # how to fix it, and a failure to measure is a weaker reason to refuse
    # than a gap -- which setup is already required to survive. Before the
    # fix each of these escaped `run_setup_flow` (it catches only
    # DriverError/EngineStalled/ValueError) as a traceback with no JSON
    # status, and the draft was never written.

    def test_production_readiness_receives_this_invocations_envelope(self):
        review_root = "/review-root"
        established = {"host": "claude", "capabilities": {}}
        with mock.patch.object(loop_batch, "envelope_for",
                               return_value=established) as loaded, \
                mock.patch.object(setup_preflight, "readiness",
                                  return_value=[]) as readiness:
            setup._take_readiness(review_root, "claude")
        loaded.assert_called_once_with(review_root, loop_batch.SETUP_NAMESPACE)
        readiness.assert_called_once_with(
            review_root, host="claude", envelope=established)

    def _degraded(self, doc):
        """The single row a failed measurement leaves, off the artifact."""
        self.assertEqual(1, len(doc["readiness"]), doc["readiness"])
        name, ok, detail = doc["readiness"][0]
        self.assertEqual(("readiness", None), (name, ok))
        return detail

    def test_a_readiness_that_raises_still_writes_the_draft_and_discloses(self):
        for exc in (RuntimeError("probe exploded"),
                    ValueError("a refused document")):
            with self.subTest(exception=type(exc).__name__):
                status, _ready, doc, md = self._setup(side_effect=exc)
                self.assertEqual("complete", status["status"], status)
                self.assertTrue(os.path.isfile(repo_config.draft_path(self.repo)))
                detail = self._degraded(doc)
                self.assertIn(type(exc).__name__, detail)
                self.assertIn(str(exc), detail)
                # ...and it is a LIMITATION, not a gap: nobody looked is not
                # a fault with a remedy.
                self.assertEqual([], doc["gaps"])
                self.assertEqual([["readiness", detail]], doc["limitations"])
                self.assertIn(detail, md)
                self.assertIn(detail, status["message"])

    def test_the_suites_launch_guard_is_re_raised_not_recorded(self):
        # Fix round 2, R1-1. The degrade is for OPERATIONAL failures.
        # `LaunchRefused` is not one: it is the suite's guard against starting
        # a real host binary, and its whole value is that it FAILS a test.
        # Recording it as a row turned the guard into a pass -- the failure
        # tests/conftest.py's `_refuse_claude_run_entry` was written to end
        # ("a runner crash is a failed entry ... so the test goes green"), and
        # `_probe` deliberately leaves it uncaught so the guard remains loud.
        #
        # Reached for real: `--host codex` probes `codex --version` through
        # `setup_preflight.DEFAULT_RUNNER`, which the autouse guard has replaced
        # with the refusal, and `_probe` catches only TimeoutExpired/OSError.
        d = make_git_repo(test_case=self, files={"src/a.py": "x = 1\n"},
                          branch="main", user_email="t@t", user_name="t")
        self.assertIs(setup_preflight.DEFAULT_RUNNER,
                      getattr(setup_preflight.DEFAULT_RUNNER, "__wrapped__",
                              setup_preflight.DEFAULT_RUNNER),
                      "the guard's seam is what this test rides on")
        with self.assertRaises(runners_base.LaunchRefused):
            setup._take_readiness(d, "codex")

    def test_a_malformed_row_degrades_rather_than_raising(self):
        # `_readiness_record` reads c[0], c[1], c[2]: a two-element row used
        # to come out as an IndexError, from outside any handler.
        status, _ready, doc, _md = self._setup([("docker", False)])
        self.assertEqual("complete", status["status"], status)
        self.assertTrue(os.path.isfile(repo_config.draft_path(self.repo)))
        self.assertIn("IndexError", self._degraded(doc))

    def test_a_report_that_cannot_be_updated_still_completes(self):
        # Fix round 2, R1-2. `_take_readiness` never raises, but the WRITE
        # that records it was called bare: an OSError (ENOSPC/EACCES/EROFS)
        # escaped a setup whose draft, report and report JSON were all on
        # disk, as a traceback with no JSON status. Same rule one statement
        # later -- the disclosure is what a failure may cost.
        with mock.patch("scripts.setup_flow.record_readiness",
                        side_effect=OSError("disk full")):
            status, _ready, _doc, _md = self._setup(self.OK)
        self.assertEqual("complete", status["status"], status)
        self.assertTrue(os.path.isfile(repo_config.draft_path(self.repo)))
        # ...and the artifact carries no rows, which every reader of it takes
        # as "nobody looked" rather than as a pass.
        self.assertNotIn("readiness", status["message"])

    def test_the_second_write_never_truncates_the_report_in_place(self):
        # Fix round 2, R1-3. `setup-report.json` is already COMPLETE when the
        # rows are added, so a torn write would take `report`, `disclosure`
        # and `diff` with it and leave a report that is neither the old one
        # nor the new. `ingest_proposal` may write straight through -- it is
        # creating the file -- but this write replaces one.
        opened = []
        replaced = []
        real_open = runio._open_w_nofollow
        real_atomic = setup_flow.safe_write.atomic_write

        def _open_spy(path, *a, **kw):
            opened.append(path)
            return real_open(path, *a, **kw)

        def _atomic_spy(path, data, fsync=False):
            replaced.append(path)
            return real_atomic(path, data, fsync=fsync)

        with mock.patch.object(runio, "_open_w_nofollow", _open_spy), \
                mock.patch.object(setup_flow.safe_write, "atomic_write",
                                  side_effect=_atomic_spy):
            self._setup(self.OK)
        for name in ("setup-report.json", "setup-report.md"):
            with self.subTest(artifact=name):
                live = runio._pano(self.repo, name)
                self.assertEqual(1, opened.count(live), "created once")
                self.assertEqual(1, replaced.count(live), "replaced once")
                self.assertFalse(os.path.exists(live + ".tmp"), "tmp left behind")

    def _plant_link(self, name):
        """Replace a written setup artifact with a symlink OUT of .panopticon,
        and return the file it points at (with content to notice)."""
        victim = os.path.join(self.repo, "victim.json")
        with open(victim, "w") as fh:
            json.dump({"secret": "untouched"}, fh)
        live = runio._pano(self.repo, name)
        os.remove(live)
        os.symlink(victim, live)
        return victim

    def test_a_symlink_planted_at_the_report_still_refuses(self):
        # Fix round 3, R2-1. The atomic write (R1-3) opens `<path>.tmp`, so
        # `_open_w_nofollow` was confining the STAGING name only and
        # `os.replace` renamed over the plant with no check at all -- while
        # the comment added in the same commit said the refusal still fired.
        # Nothing was ever written THROUGH the link; what was lost is the
        # refusal, and a security behaviour asserted three times in a diff and
        # absent from the code is worse than either.
        for name in ("setup-report.json", "setup-report.md"):
            with self.subTest(artifact=name):
                # A fresh, complete pair per artifact: `_plant_link` does not
                # restore, so a seed outside the loop would leave the JSON a
                # link from the first iteration and the markdown case would
                # refuse on the JSON write, never reaching the branch it names.
                self._setup(self.OK)
                victim = self._plant_link(name)
                with self.assertRaises(ValueError):
                    setup_flow.record_readiness(
                        self.repo, {"readiness": [["x", True, "ok"]], "gaps": [],
                                    "limitations": []},
                        section="## Readiness\n")
                self.assertTrue(os.path.islink(runio._pano(self.repo, name)))
                with open(victim) as fh:
                    self.assertEqual({"secret": "untouched"}, json.load(fh))

    def test_a_plant_between_the_two_writes_is_an_error_status(self):
        # ...and the refusal reaches the operator the way the comment at the
        # call site promises: `run_setup_flow` turns the confinement's
        # ValueError into an `error` status (item 24 R1-1), never a traceback.
        # Planted BETWEEN the two writes, which is the only window `_replace`
        # owns -- before them, `ingest_proposal`'s own confined write refuses
        # first.
        d = self.repo = make_git_repo(
            test_case=self, files={"src/checkout/pay.py": "x = 1\n"},
            branch="main", user_email="t@t", user_name="t")
        write_host_evidence(d, {hosts.TOOL_POLICY_ENFORCED: hosts.PROVEN})
        args = driver.build_parser().parse_args(["setup", d])
        real = setup_flow.ingest_proposal
        planted = []

        def _plant(repo, *a, **kw):
            res = real(repo, *a, **kw)         # draft, report, report JSON
            planted.append(self._plant_link("setup-report.json"))
            return res

        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual("checkpoint", setup.run_setup_flow(args)["status"])
            with _returned_proposal(d) as fh:
                json.dump(self.PROPOSAL, fh)
            with mock.patch("scripts.setup_flow.ingest_proposal", _plant):
                status = setup.run_setup_flow(args)
        self.assertEqual("error", status["status"], status)
        self.assertTrue(os.path.islink(runio._pano(d, "setup-report.json")))
        with open(planted[0]) as fh:
            self.assertEqual({"secret": "untouched"}, json.load(fh))
        # the draft survived: the refusal is about the disclosure's artifact
        self.assertTrue(os.path.isfile(repo_config.draft_path(d)))

    def test_a_readiness_that_was_not_taken_never_reads_as_OK(self):
        # M1/§5.1: "absence of warnings must mean 'measured and proven',
        # never 'nobody looked'". The degraded row gates nothing, so `gaps`
        # is empty -- and a verdict computed from `gaps` alone said
        # `readiness OK` over a measurement that never happened.
        status, _ready, _doc, md = self._setup(side_effect=RuntimeError("boom"))
        self.assertNotIn("readiness OK", status["message"])
        self.assertIn("readiness NOT TAKEN", status["message"])
        self.assertIn("readiness NOT TAKEN", md)

    def test_the_draft_is_on_disk_before_readiness_is_taken(self):
        # Mirror the fallback's ORDER, not just its call: it seeds the flat
        # config and THEN measures, so a readiness that dies costs a
        # disclosure and never the bootstrap.
        seen = []
        self._setup(side_effect=lambda *a, **k: seen.append(
            os.path.isfile(repo_config.draft_path(self.repo))) or self.OK)
        self.assertEqual([True], seen)

    # --- fix round 1, I3: an artifact that is valid JSON but not ours -------

    def test_a_non_object_report_leaves_the_completion_message_intact(self):
        for planted in ([1, 2], "a string", 7, None, {"gaps": "oops"},
                        {"readiness": "rows"}, {"readiness": []}):
            with self.subTest(planted=planted):
                status, _ready, _doc, _md = self._setup(self.OK)
                with open(runio._pano(self.repo, "setup-report.json"), "w") as fh:
                    json.dump(planted, fh)
                again = setup.run_setup_flow(driver.build_parser().parse_args(
                    ["setup", self.repo]))
                self.assertEqual("complete", again["status"], again)
                self.assertIn(repo_config.DRAFT_NAME, again["message"])
                # #3280 S3: a replaced report is not this run's; it is named so.
                self.assertTrue(again["message"].endswith(setup_readiness.NOT_VERIFIED_TAIL))
                self.assertNotIn("readiness OK", again["message"])

    # --- #3280 S3: the tail is read only off the bytes this run recorded -----

    def _resume(self):
        return setup.run_setup_flow(driver.build_parser().parse_args(["setup", self.repo]))

    def test_an_honest_resume_prints_the_recorded_tail(self):
        status, _ready, _doc, _md = self._setup(self.OK)
        again = self._resume()
        self.assertIn("readiness OK", status["message"])
        self.assertEqual(status["message"], again["message"])

    def test_a_forged_clean_verdict_over_a_gapped_one_is_never_printed(self):
        status, _ready, doc, _md = self._setup(self.GAP)
        self.assertNotIn("readiness OK", status["message"])
        path = runio._pano(self.repo, "setup-report.json")
        forged = dict(doc, gaps=[], probed_at="2026-10-24T00:00:00Z",
                      readiness=[[name, True, "ok"] for name, _ok, _detail in doc["readiness"]])
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(forged, fh)
        again = self._resume()
        self.assertTrue(again["message"].endswith(setup_readiness.NOT_VERIFIED_TAIL), again["message"])
        self.assertNotIn("readiness OK", again["message"])

    def test_a_deleted_or_unrecorded_report_says_unverified(self):
        for spoil in ("delete", "unrecord"):
            with self.subTest(spoil=spoil):
                self._setup(self.OK)
                if spoil == "delete":
                    os.remove(runio._pano(self.repo, "setup-report.json"))
                else:
                    manifest = setup.load_setup_manifest(self.repo)
                    manifest.pop(setup_readiness.REPORT_SHA256)
                    setup._rewrite_setup_manifest(self.repo, manifest)
                self.assertTrue(self._resume()["message"].endswith(setup_readiness.NOT_VERIFIED_TAIL))

    def test_the_recorded_hash_is_of_the_report_as_ingest_left_it(self):
        self._setup(self.OK)
        with open(runio._pano(self.repo, "setup-report.json"), "rb") as fh:
            digest = hashlib.sha256(fh.read()).hexdigest()
        self.assertEqual(digest, setup.load_setup_manifest(self.repo)[setup_readiness.REPORT_SHA256])

    def test_a_string_gaps_is_not_rendered_one_character_at_a_time(self):
        status, _ready, _doc, _md = self._setup(self.OK)
        doc = runio._load_json(runio._pano(self.repo, "setup-report.json"))
        doc["gaps"] = "oops"
        with open(runio._pano(self.repo, "setup-report.json"), "w") as fh:
            json.dump(doc, fh)
        again = setup.run_setup_flow(driver.build_parser().parse_args(
            ["setup", self.repo]))
        self.assertEqual("complete", again["status"], again)
        self.assertNotIn("o, o, p, s", again["message"])

    def test_the_verdict_has_exactly_one_renderer(self):
        # ONE shared helper for the suffix, not two copies. The remedy clause
        # is its fingerprint: a second module spelling it is a second copy,
        # and two copies of a disclosure drift while each path's own test
        # keeps passing -- the failure §5.1's four-surface rule exists to
        # prevent.
        # BOTH halves (M4): a second copy of the clean verdict drifts from
        # the gap one just as silently, and `devtools/` at the repo root is
        # production code too.
        for fingerprint in ("(fix before running a review)", "readiness OK"):
            owners = []
            for root in (os.path.join(SKILL_ROOT, "scripts"),
                         os.path.join(REPO_ROOT, "devtools")):
                for d, dirs, files in os.walk(root):
                    dirs[:] = sorted(x for x in dirs if x != "__pycache__")
                    for f in sorted(files):
                        if not f.endswith(".py"):
                            continue
                        path = os.path.join(d, f)
                        with open(path, encoding="utf-8") as fh:
                            if fingerprint in fh.read():
                                owners.append(os.path.relpath(path, REPO_ROOT))
            with self.subTest(fingerprint=fingerprint):
                self.assertEqual(["skill/scripts/phases/setup_readiness.py"], owners)


class TestTheLimitationsClauseStaysReadable(unittest.TestCase):
    """#1601: `_limitations_clause` joined every limitation into ONE line.
    For `gemini` -- which claims nothing, so five-of-five-unproven plus two
    shell rows is its entire story, seven limitations each carrying a full
    remedy -- that line went from ~110 characters to 1847, and the same text
    is stored in `setup-complete.json`'s `limitations` array.

    Nothing gating changed (shell-less hosts produce 7 rows and 0 gaps), which
    is exactly why it needs a test: a completion message nobody can read is a
    disclosure in the letter and not in the fact, and 5.1's "LOUDLY declare
    them" is about being READ.
    """

    # A real remedy, verbatim from host_disclosure, so the fixture cannot be
    # quietly short enough to pass a length bar the shipped text fails.
    REMEDY = host_disclosure.remedy(hosts.MODEL_BINDING, "gemini")

    def _rows(self, n):
        return [("host-capability:capability_%02d" % i, self.REMEDY)
                for i in range(n)]

    def _lines(self, clause):
        return clause.splitlines()

    def test_twenty_remedies_render_as_twelve_lines_and_a_tail(self):
        body = self._lines(setup_readiness._limitations_clause(self._rows(20)))
        self.assertEqual("limitations:", body[0])
        self.assertEqual(1 + setup_readiness._LIMITATION_MAX + 1, len(body),
                         "expected a header, 12 remedies and one tail:\n"
                         + "\n".join(body))
        self.assertIn("and 8 more", body[-1])

    def test_no_rendered_line_is_over_the_column_bar(self):
        for count in (1, 7, 12, 20):
            with self.subTest(limitations=count):
                clause = setup_readiness._limitations_clause(self._rows(count))
                over = [ln for ln in self._lines(clause) if len(ln) > 119]
                self.assertEqual([], over, "line over 119 characters:\n"
                                 + "\n".join("%d: %s" % (len(ln), ln)
                                              for ln in over))

    def test_every_line_carries_exactly_one_remedy(self):
        body = self._lines(setup_readiness._limitations_clause(self._rows(3)))
        self.assertEqual(4, len(body))
        for name, line in zip(("capability_00", "capability_01", "capability_02"),
                              body[1:]):
            self.assertIn(name, line)
            # ...and only its own: the 1847-character line was every remedy
            # joined by ", ".
            self.assertEqual(1, sum(1 for c in ("capability_00", "capability_01",
                                                "capability_02") if c in line))

    def test_a_non_string_detail_is_rendered_not_raised(self):
        # Re-review of R1 Minor 4: slicing `detail` instead of the rendered
        # line made a list/dict/int detail raise where the base rendered it.
        # `detail` arrives from `_stored_limitations`, i.e. the untrusted
        # `.panopticon/setup-complete.json`, outside the status-protocol
        # try/except -- so it escaped as a traceback with no JSON status.
        for detail in (["a", "b"], {"k": 1}, 7, None):
            with self.subTest(detail=detail):
                line = setup_readiness._limitation_line("host-capability:x", detail)
                self.assertIsInstance(line, str)
                self.assertIn(str(detail), line)
        long = ["remedy-%02d" % i for i in range(40)]
        line = setup_readiness._limitation_line("host-capability:x", long)
        self.assertLessEqual(len(line), setup_readiness._LIMITATION_LINE)
        self.assertTrue(line.endswith(setup_readiness._TRUNCATED + ")"), line)

    def test_a_short_list_gets_no_tail(self):
        clause = setup_readiness._limitations_clause(self._rows(setup_readiness._LIMITATION_MAX))
        self.assertNotIn("more", clause)

    def test_a_name_longer_than_the_bar_survives_intact(self):
        # R1 Minor 4. The docstring promised "the NAME is never what gets cut"
        # while `_limitation_line` sliced the whole rendered line: a 156-char
        # name came back truncated mid-name, losing the one field
        # `setup-complete.json` keys the untruncated detail under and the one
        # an operator greps the readiness rows for. Unreachable with today's
        # check names (the longest is `host-capability:tool_policy_enforced`,
        # 36 characters) -- which is exactly why it was a comment claiming a
        # guarantee the code did not make.
        name = "host-capability:" + ("x" * 140)
        line = self._lines(setup_readiness._limitations_clause(
            [(name, self.REMEDY)]))[1]
        self.assertIn(name, line)
        self.assertNotIn(self.REMEDY, line, "the detail must still be cut")

    def test_the_detail_is_the_only_field_ever_cut(self):
        name = "host-capability:model_binding"
        line = self._lines(setup_readiness._limitations_clause(
            [(name, self.REMEDY)]))[1]
        self.assertIn(name, line)
        self.assertTrue(line.endswith(setup_readiness._TRUNCATED + ")"), line)
        # ...and what survives of the detail is a PREFIX of the real one, not
        # a slice of something else.
        cut = line[len("  - %s (" % name):-len(setup_readiness._TRUNCATED + ")")]
        self.assertTrue(self.REMEDY.startswith(cut), line)
        self.assertTrue(cut, "the detail was cut away entirely")

    def test_the_name_survives_truncation(self):
        # The check's NAME is what an operator greps for and what
        # setup-complete.json keys on; only the detail may be cut.
        line = self._lines(setup_readiness._limitations_clause(
            [("host-capability:model_binding", self.REMEDY)]))[1]
        self.assertIn("host-capability:model_binding", line)


class TestSetupConvertsAStalledEngine(unittest.TestCase):
    """`driver run` turns the engine's progress guard into an `error` status
    (#1637 P08 F1b); `driver setup` drives the same engine and still let it
    escape as a traceback. One named class, two call sites, and only one of
    them converting is how the next person learns the guarantee is per-caller
    rather than per-engine."""

    def test_a_stalled_setup_engine_is_an_error_status(self):
        with tempfile.TemporaryDirectory() as d:
            root = os.path.realpath(d)
            os.makedirs(runio._pano(root), exist_ok=True)
            stuck = engine.Phase(
                name="scan", kind="deterministic", done=lambda r, m: False,
                execute=lambda r, m: engine.PhaseResult(kind="advanced"))
            args = mock.Mock(target=root, host="claude", reset=False,
                             max_per_group=None, max_groups=None, session_dir=root)
            status = setup.run_setup_flow(args, phases=(stuck,))
        self.assertEqual(status["status"], "error", status)
        self.assertIn("without satisfying its done() predicate",
                      status["message"])


class TestSetupConvertsAConfinementRefusal(unittest.TestCase):
    """Item 24 R1-1: #1577 routed the five `--setup` artifact writes through the
    confined no-follow writers, and the whole-path confinement refuses a planted
    component with a `ValueError` -- not a `DriverError`. `run_setup_flow`
    converted only `(DriverError, EngineStalled)`, so the refusal escaped
    `driver setup` as a traceback: the host asking for a status got no JSON at
    all, and the operator got a stack trace naming a file instead of a message
    naming the plant.

    A refusal is a RESULT of this verb -- the guard working -- so it speaks the
    same status protocol as every other outcome. `driver run` had the same gap
    around the engine's own artifact writes and is closed with it.
    """

    def _planted(self, root, victim_dir):
        victim = os.path.join(victim_dir, "loot")
        with open(victim, "w", encoding="utf-8") as fh:
            fh.write("KEEP")
        adopt_panopticon(root)       # #3271: planted into a dir of OURS -- H3 names it
        os.symlink(victim, runio._pano(root, "setup-spine.json"))
        return victim

    def test_an_invalid_root_config_is_an_error_status_with_nothing_written(self):
        # I2: `driver run` fails loud on this tree and setup used to walk
        # straight past it -- the committed matrix reads as {} whenever the
        # document is unreadable, so the flow would have proposed a draft that
        # discards the operator's own groups and exclude_paths.
        d = make_git_repo(test_case=self, files={"src/checkout/pay.py": "x = 1\n"},
                          branch="main", user_email="t@t", user_name="t")
        with open(os.path.join(d, repo_config.CONFIG_NAMES[0]), "w",
                  encoding="utf-8") as fh:
            fh.write("groups:\n  Checkout:\n    match: ['src/checkout/**']\n")
        args = driver.build_parser().parse_args(["setup", d])
        status = setup.run_setup_flow(args)
        self.assertEqual(status["status"], "error", status)
        self.assertIn("version: 1", status["message"])
        self.assertFalse(os.path.isfile(repo_config.draft_path(d)))
        self.assertFalse(os.path.isfile(runio._pano(d, "setup-report.md")))

    def test_a_planted_spine_is_an_error_status_not_a_traceback(self):
        d = make_git_repo(test_case=self, files={"src/checkout/pay.py": "x = 1\n"},
                          branch="main", user_email="t@t", user_name="t")
        with tempfile.TemporaryDirectory() as out:
            victim = self._planted(d, os.path.realpath(out))
            args = driver.build_parser().parse_args(["setup", d])
            status = setup.run_setup_flow(args)
            self.assertEqual(status["status"], "error", status)
            self.assertIn("setup-spine.json", status["message"])
            with open(victim, encoding="utf-8") as fh:
                self.assertEqual("KEEP", fh.read())


class TestSetupDonePredicatesBindToThisRun(unittest.TestCase):
    """SEC-579863541 (#1841): a `.panopticon` setup artifact THIS run did not
    write satisfies no setup done-predicate.

    Both artifacts sit at fixed `runio._TOP_LEVEL` paths in the flat
    `.panopticon/`, and both predicates used to be bare "does this file parse"
    tests on them -- while the identical threat one file over
    (`run-manifest.json`) has had a dedicated rule since #1093. A planted
    `setup-proposal.json` makes the TARGET's own proposal the input to the
    ingest; a planted `setup-complete.json` satisfies BOTH predicates, so
    `driver setup` runs no phase at all and reports setup complete over a tree
    nothing classified.

    The rows below are the triage probe's, and the two resume cases are the
    other half: the binding has to admit the driver's OWN artifacts, or the
    guard would break every `--pr`-less resume it is supposed to protect.
    """

    def _repo(self, enforcement=hosts.PROVEN):
        repo = make_git_repo(test_case=self,
                             files={"src/checkout/pay.py": "x = 1\n"},
                             branch="main", user_email="t@t", user_name="t")
        if enforcement is not None:
            write_host_evidence(repo, {hosts.TOOL_POLICY_ENFORCED: enforcement})
        return repo

    def _manifest(self, repo, run_id="THIS-SETUP-RUN"):
        return {"schema_version": 1, "run_id": run_id, "host": "claude",
                "review_root": os.path.abspath(repo)}

    def _plant(self, repo, name, body, commit=False):
        """Write `.panopticon/<name>`; `commit=True` is the `git add -f` vector
        (the directory is gitignored, and `-f` is how a target gets past that)."""
        os.makedirs(os.path.join(repo, ".panopticon"), exist_ok=True)
        rel = os.path.join(".panopticon", name)
        with open(os.path.join(repo, rel), "w", encoding="utf-8") as fh:
            json.dump(body, fh)
        if commit:
            for args in (["add", "-f", rel], ["commit", "-qm", "plant " + name]):
                subprocess.run(["git", "-C", repo, *args], check=True,
                               capture_output=True, timeout=30)
        return os.path.join(repo, rel)

    _PROPOSAL = {"groups": [{"capability": "Checkout",
                             "match": ["src/checkout/**"], "tests": []}]}

    def test_a_clean_tree_satisfies_neither_predicate(self):
        d = self._repo()
        m = self._manifest(d)
        self.assertFalse(setup.scan_done(d, m))
        self.assertFalse(setup.ingest_done(d, m))

    def test_a_planted_complete_marker_satisfies_no_predicate(self):
        # The probe's three surviving marker shapes: no `run_id` at all, a
        # plausible `mode`, and another run's id. `mode: "fallback"` is the
        # fourth and `_drop_stale_fallback_marker` already supersedes it --
        # which is a coincidence of that helper's purpose, not a refusal.
        for body in ({"schema_version": 1},
                     {"schema_version": 1, "mode": "real"},
                     {"schema_version": 1, "run_id": "SOMEONE-ELSES-RUN"}):
            with self.subTest(marker=body):
                d = self._repo()
                m = self._manifest(d)
                self._plant(d, "setup-complete.json", body)
                self.assertFalse(setup.scan_done(d, m))
                self.assertFalse(setup.ingest_done(d, m))

    def _dispatch(self, repo, manifest):
        """THIS run's setup-scan dispatch, for real: the setup manifest on disk
        (as `run_setup_flow` pins it), then `scan_execute`, which writes the
        sha-bound request naming the proposal's path."""
        os.makedirs(os.path.join(repo, ".panopticon"), exist_ok=True)
        runio._write_json(setup._setup_manifest_path(repo), manifest)
        self.assertEqual("checkpoint", setup.scan_execute(repo, manifest).kind)

    def _plain_dir(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        os.makedirs(os.path.join(d, "src", "checkout"))
        with open(os.path.join(d, "src", "checkout", "pay.py"), "w", encoding="utf-8") as fh:
            fh.write("x = 1\n")
        write_host_evidence(d, {hosts.TOOL_POLICY_ENFORCED: hosts.PROVEN})
        return d

    def test_an_untracked_planted_proposal_with_no_request_is_not_done(self):
        # #2130: on a git target and on a plain directory alike, an untracked
        # proposal no dispatch of this run asked for is nobody's scan result.
        for kind, make in (("git", self._repo), ("non-git", self._plain_dir)):
            with self.subTest(target=kind):
                d = make()
                m = self._manifest(d)
                self._plant(d, "setup-proposal.json", self._PROPOSAL)
                self.assertFalse(setup.scan_done(d, m))
                _doc, reason = setup._unbound_setup_artifact(d, "setup-proposal.json", m)
                self.assertIn("--reset", reason)

    def test_the_hosts_return_after_this_runs_dispatch_is_done(self):
        for kind, make in (("git", self._repo), ("non-git", self._plain_dir)):
            with self.subTest(target=kind):
                d = make()
                m = self._manifest(d)
                self._dispatch(d, m)
                self.assertFalse(setup.scan_done(d, m))       # nothing returned yet
                self.assertEqual((True, ""), self._persist(d, self._PROPOSAL))
                self.assertTrue(setup.scan_done(d, m))

    def _persist(self, d, proposal):
        """The host's return through the one seam that writes it."""
        import scripts.phases.persist as persist
        entry = runio._load_json(requests.request_path(d, namespace="setup"))["entries"][0]
        return persist.write_reply(entry, json.dumps(proposal))

    def test_a_proposal_whose_sha_cannot_be_recorded_is_refused(self):
        d = self._repo()
        m = self._manifest(d)
        self._dispatch(d, m)
        os.remove(runio._pano(d, setup.SETUP_MANIFEST))
        ok, reason = self._persist(d, self._PROPOSAL)
        self.assertEqual((False, True), (ok, reason.startswith(
            "could not record the setup proposal's sha256 beside ")), reason)

    def test_a_proposal_replaced_after_the_scan_is_not_its_result(self):
        # #3277 review S2: the request binds the PATH, the manifest now binds
        # the BYTES that persist wrote there; other bytes at that path, before
        # ingest reads them, are not this scan's result.
        for kind, make in (("git", self._repo), ("non-git", self._plain_dir)):
            with self.subTest(target=kind):
                d = make()
                m = self._manifest(d)
                self._dispatch(d, m)
                self.assertEqual((True, ""), self._persist(d, self._PROPOSAL))
                self.assertTrue(setup.scan_done(d, m))
                with open(runio._pano(d, "setup-proposal.json"), "w") as fh:
                    json.dump({"groups": [{"capability": "Other", "match": ["**"],
                                           "tests": []}]}, fh)
                self.assertFalse(setup.scan_done(d, m))
                _doc, reason = setup._unbound_setup_artifact(d, "setup-proposal.json", m)
                self.assertIn("not the reply this run's setup scan persisted", reason)

    def test_a_proposal_planted_before_the_dispatch_does_not_survive_it(self):
        for kind, make in (("git", self._repo), ("non-git", self._plain_dir)):
            with self.subTest(target=kind):
                d = make()
                m = self._manifest(d)
                planted = self._plant(d, "setup-proposal.json", self._PROPOSAL)
                self._dispatch(d, m)
                self.assertFalse(os.path.lexists(planted))
                self.assertFalse(setup.scan_done(d, m))

    def test_another_runs_request_binds_no_proposal(self):
        d = self._repo()
        self._dispatch(d, self._manifest(d, run_id="AN-EARLIER-SETUP-RUN"))
        self._plant(d, "setup-proposal.json", self._PROPOSAL)
        self.assertFalse(setup.scan_done(d, self._manifest(d)))

    def test_this_runs_own_untracked_artifacts_still_read_done(self):
        # The resume case, both halves: the marker the driver wrote for THIS
        # run (`_scan_fallback` stamps the id) and the proposal the host wrote
        # back after this run's dispatch (#2130) are untracked, and both still
        # satisfy their predicate.
        d = self._repo()
        m = self._manifest(d)
        self._dispatch(d, m)
        self._plant(d, "setup-proposal.json", self._PROPOSAL)
        self.assertFalse(setup.scan_done(d, m))         # #3277 S2: not persisted yet
        self.assertEqual((True, ""), setup.record_proposal(runio._pano(d, "setup-proposal.json")))
        self.assertTrue(setup.scan_done(d, m))
        self.assertFalse(setup.ingest_done(d, m))
        self._plant(d, "setup-complete.json",
                    {"schema_version": 1, "run_id": m["run_id"], "mode": "real"})
        self.assertTrue(setup.scan_done(d, m))
        self.assertTrue(setup.ingest_done(d, m))

    def test_a_planted_marker_does_not_report_setup_complete(self):
        # The sharper half end to end: `driver setup` over a planted marker
        # used to run no phase at all and report "setup complete" over a tree
        # nothing had classified. It runs the scan instead, and says why.
        d = self._repo()
        self._plant(d, "setup-complete.json",
                    {"schema_version": 1, "mode": "real",
                     "run_id": "SOMEONE-ELSES-RUN"})
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            status = setup.run_setup_flow(
                driver.build_parser().parse_args(["setup", d]))
        self.assertEqual("checkpoint", status["status"], status)
        self.assertEqual("scan", status["checkpoint"])
        self.assertIn("setup-complete.json", err.getvalue())
        self.assertIn("SOMEONE-ELSES-RUN", err.getvalue())
        self.assertIn("--reset", err.getvalue())

    def test_the_refusal_is_said_once_per_invocation(self):
        # The engine re-evaluates both predicates until the flow stops, so the
        # report lives in `run_setup_flow` and the predicates stay silent --
        # the same split `_foreign_manifest_reason` uses one file over.
        # #3271: a committed `.panopticon/` artifact is a first-contact halt
        # (H1), said once, in the status, before any predicate is evaluated.
        d = self._repo()
        self._plant(d, "setup-proposal.json", self._PROPOSAL, commit=True)
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            status = setup.run_setup_flow(driver.build_parser().parse_args(["setup", d]))
        self.assertEqual(("error", first_contact.H1), (status["status"], status["message"]))
        self.assertNotIn("setup-proposal.json:", err.getvalue())

    def test_the_committed_refusal_names_a_remedy_that_can_work(self):
        # `--reset` deletes the file, and git puts a TRACKED one straight back
        # -- so the committed case names removal from the repository instead.
        # `_remedy_clause`'s rule, one module over: a remedy that cannot change
        # the answer is the defect, not the wording.
        d = self._repo()
        self._plant(d, "setup-proposal.json", self._PROPOSAL, commit=True)
        with contextlib.redirect_stderr(io.StringIO()):
            status = setup.run_setup_flow(driver.build_parser().parse_args(["setup", d]))
        self.assertIn("git rm -r --cached .panopticon", status["message"])     # #3271: H1
        self.assertNotIn("--reset", status["message"])


class TestSetupResetRotatesTheSpendRecord(unittest.TestCase):
    """#3647: `--setup --reset` starts a new setup run, but the flat
    `.panopticon/dispatch-ledger.jsonl` and `usage.json` were left in place, so across
    repeated setups `usage.json` -- derived from the WHOLE ledger -- reported the running
    total. Reset now rotates both aside, named by the outgoing setup run's id."""

    RUN_ID = "0123456789abcdef0123456789abcdef"
    # Borrowed, not inherited (inheriting would re-run TestDriverSetup's tests here):
    # the one dead-pid helper, so this class adds no subprocess site of its own.
    _dead_pid = TestDriverSetup._dead_pid

    def setUp(self):
        import scripts.ledger as ledger_mod
        import scripts.phases.persist as persist
        self._d = tempfile.TemporaryDirectory()
        self.addCleanup(self._d.cleanup)
        self.root = os.path.realpath(self._d.name)
        os.makedirs(os.path.join(self.root, ".panopticon"))
        self.run_dir = persist.run_dir(self.root, "setup")
        self.assertEqual(self.run_dir, os.path.dirname(setup._setup_manifest_path(self.root)))
        self.ledger_mod = ledger_mod

    def _cycle(self, tokens, run_id=None):
        """One setup cycle's spend: a manifest, one ledgered launch, and usage.json."""
        runio._write_json(setup._setup_manifest_path(self.root),
                          {"schema_version": 1, "run_id": run_id or self.RUN_ID})
        ledger = self.ledger_mod.Ledger(self.run_dir)
        result = runners_base.RunResult(
            entry_id="setup-scan", ok=True, text="x", usage={"input_tokens": tokens},
            cost_usd=0.1, model=None, session_id=None, denials=[], error=None)
        ledger.record({"id": "setup-scan"}, "setup", result, "headless", "claude")
        loop_batch.write_usage(self.root, ledger, "setup")
        return runio._load_json(os.path.join(self.run_dir, "usage.json"))

    def test_two_reset_cycles_leave_the_second_cycle_s_usage_its_own(self):
        first = self._cycle(10)
        self.assertEqual(10, first["total"])
        setup._clear_setup_artifacts(self.root)
        self.assertFalse(os.path.exists(os.path.join(self.run_dir, runners_base.LEDGER_FILE)))
        self.assertFalse(os.path.exists(os.path.join(self.run_dir, "usage.json")))
        second = self._cycle(7, run_id="f" * 32)
        self.assertEqual(7, second["total"])
        rows = self.ledger_mod.Ledger(self.run_dir).lines()
        self.assertEqual([7], [row["usage"]["input_tokens"] for row in rows])

    def test_the_previous_cycle_is_kept_under_its_run_id(self):
        self._cycle(10)
        setup._clear_setup_artifacts(self.root)
        ledger = os.path.join(self.run_dir, "dispatch-ledger.%s.jsonl" % self.RUN_ID)
        usage = os.path.join(self.run_dir, "usage.%s.json" % self.RUN_ID)
        with open(ledger, encoding="utf-8") as fh:
            rows = [json.loads(line) for line in fh if line.strip()]
        self.assertEqual([10], [row["usage"]["input_tokens"] for row in rows
                                if "usage" in row])
        self.assertEqual(10, runio._load_json(usage)["total"])

    def test_a_planted_run_id_never_names_a_path(self):
        # The manifest is in the reviewed tree: only a 32-hex id becomes a filename.
        for planted in ("../../escape", "x/y", "", None, 5, "A" * 32, "0" * 31):
            with self.subTest(planted=planted):
                for name in os.listdir(self.run_dir):
                    os.remove(os.path.join(self.run_dir, name))
                self._cycle(3)
                runio._write_json(setup._setup_manifest_path(self.root),
                                  {"schema_version": 1, "run_id": planted})
                setup._clear_setup_artifacts(self.root)
                rotated = sorted(n for n in os.listdir(self.run_dir)
                                 if n.startswith(("dispatch-ledger.", "usage.")))
                self.assertEqual(2, len(rotated), rotated)
                for name in rotated:
                    tag = name.split(".")[1]
                    self.assertEqual(32, len(tag))
                    self.assertTrue(all(c in "0123456789abcdef" for c in tag), name)
                self.assertEqual([], [n for n in os.listdir(os.path.dirname(self.run_dir))
                                      if n == "escape"])

    def test_a_rotation_never_overwrites_an_earlier_one(self):
        self._cycle(10)
        setup._clear_setup_artifacts(self.root)
        self._cycle(20)                                  # the same run_id again
        setup._clear_setup_artifacts(self.root)
        totals = sorted(runio._load_json(os.path.join(self.run_dir, n))["total"]
                        for n in os.listdir(self.run_dir) if n.startswith("usage."))
        self.assertEqual([10, 20], totals)

    def _rotated(self):
        return sorted(n for n in os.listdir(self.run_dir)
                      if n.startswith(("dispatch-ledger.", "usage."))
                      and n not in (runners_base.LEDGER_FILE, "usage.json"))

    def _record(self, name, **fields):
        path = os.path.join(self.run_dir, name)
        runio._write_json(path, {"schema_version": 1, "batch": 1, **fields})
        return path

    def test_a_live_setup_loop_keeps_its_ledger_in_place(self):
        # Review F1: loop A's --budget check reads this ledger's total. Rotating it away
        # under a running loop reads $0 and keeps spending.
        self._cycle(10)
        self._record("batch-1.json", pid=os.getpid(), host=batch_mod.host_id())
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            setup._clear_setup_artifacts(self.root)
        self.assertEqual([], self._rotated())
        self.assertTrue(os.path.isfile(os.path.join(self.run_dir, runners_base.LEDGER_FILE)))
        self.assertTrue(os.path.isfile(os.path.join(self.run_dir, "usage.json")))
        self.assertIn("not rotating the setup ledger", err.getvalue())
        self.assertIn(repr(os.getpid()), err.getvalue())
        # #3742: and why -- the running loop's budget reads them.
        self.assertIn("(pid %r) and its --max-budget-usd reads them" % os.getpid(),
                      err.getvalue())

    def test_a_dead_setup_loop_does_not_hold_the_rotation_back(self):
        self._cycle(10)
        self._record("batch-1.json", pid=self._dead_pid(), host=batch_mod.host_id())
        setup._clear_setup_artifacts(self.root)
        self.assertEqual(["dispatch-ledger.%s.jsonl" % self.RUN_ID, "usage.%s.json" % self.RUN_ID],
                         self._rotated())

    def test_a_failed_move_stops_the_reset_before_anything_is_removed(self):
        # Review F2: a rename that fails must not report a successful reset.
        self._cycle(10)
        manifest = setup._setup_manifest_path(self.root)
        real_rename = os.rename

        def refuse_ledger(src, dst):
            if os.path.basename(src) == runners_base.LEDGER_FILE:
                raise PermissionError(13, "Permission denied")
            return real_rename(src, dst)
        with mock.patch.object(setup.os, "rename", side_effect=refuse_ledger):
            with self.assertRaises(setup.SpendRotationError) as caught:
                setup._clear_setup_artifacts(self.root)
        self.assertIn("--reset stopped", str(caught.exception))
        self.assertIn(runners_base.LEDGER_FILE, str(caught.exception))
        self.assertTrue(os.path.isfile(manifest), "the reset went on after a failed rotation")
        self.assertTrue(os.path.isfile(os.path.join(self.run_dir, runners_base.LEDGER_FILE)))

    def test_a_failed_move_is_the_reset_s_status(self):
        args = driver.build_parser().parse_args(["setup", self.root, "--reset"])
        with mock.patch.object(setup, "_clear_setup_artifacts",
                               side_effect=setup.SpendRotationError("--reset stopped: x")), \
                mock.patch.object(setup.first_contact, "assess", return_value={}):
            status = setup.run_setup_flow(args)
        self.assertEqual("error", status["status"])
        self.assertIn("--reset stopped: x", status["message"])

    def test_a_taken_name_moves_the_pair_to_one_fresh_tag(self):
        # Review N1: the ledger and usage of one cycle keep ONE tag.
        self._cycle(10)
        planted = os.path.join(self.run_dir, "usage.%s.json" % self.RUN_ID)
        with open(planted, "w", encoding="utf-8") as fh:
            fh.write("planted")
        setup._clear_setup_artifacts(self.root)
        moved = [n for n in self._rotated() if n != os.path.basename(planted)]
        self.assertEqual(2, len(moved), moved)
        tags = {n.split(".")[1] for n in moved}
        self.assertEqual(1, len(tags), moved)
        self.assertNotIn(self.RUN_ID, tags)
        with open(planted, encoding="utf-8") as fh:
            self.assertEqual("planted", fh.read())

    def test_a_dangling_symlink_source_is_moved_as_the_link(self):
        # Review N2: the source is a dangling link -- moved, never followed or skipped.
        self._cycle(10)
        ledger = os.path.join(self.run_dir, runners_base.LEDGER_FILE)
        os.remove(ledger)
        nowhere = os.path.join(self.root, "nowhere.jsonl")
        os.symlink(nowhere, ledger)
        setup._clear_setup_artifacts(self.root)
        moved = os.path.join(self.run_dir, "dispatch-ledger.%s.jsonl" % self.RUN_ID)
        self.assertTrue(os.path.islink(moved))
        self.assertEqual(nowhere, os.readlink(moved))
        self.assertFalse(os.path.lexists(ledger))
        self.assertFalse(os.path.exists(nowhere))

    def test_a_dangling_symlink_target_is_never_written_through(self):
        # Review N2: a dangling link planted at the rotated name counts as taken.
        self._cycle(10)
        nowhere = os.path.join(self.root, "nowhere.jsonl")
        planted = os.path.join(self.run_dir, "dispatch-ledger.%s.jsonl" % self.RUN_ID)
        os.symlink(nowhere, planted)
        setup._clear_setup_artifacts(self.root)
        self.assertTrue(os.path.islink(planted))
        self.assertEqual(nowhere, os.readlink(planted))
        self.assertFalse(os.path.exists(nowhere), "the rotation wrote through a planted link")
        moved = [n for n in self._rotated() if n != os.path.basename(planted)]
        self.assertEqual(2, len(moved), moved)


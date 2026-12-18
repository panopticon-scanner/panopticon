"""#1519/#1622: the reviewer artifact-write-boundary gate.

The gate reads ARTIFACT_WRITE_GUARD -- are reviewer-controlled artifact writes
impossible or confined? -- not TOOL_POLICY_ENFORCED, delivery, transport or a
host name. On `--host generic` -- the one
claim-nothing host the driver still accepts, gemini having left the selectable
set (#1621, 2026-09-13) -- a domain-panel/domain-advisor `Write` has NO
mediation at all: no registered shell, no hook, only prompt prose. A write
outside review_root is invisible to every integrity check, since validate's
clean-tree diff is scoped to review_root.

dispatch.py used to refuse this by default and record the acceptance; the flag
and its writer were retired in run-10 while write_guard_hook.py went on citing
them as the compensating control. The risk has been taken silently ever since.
"""
import json
import os
import shutil
import tempfile
import unittest
from unittest import mock

from tests._test_helpers import write_host_evidence
import scripts.dispatch as dispatch
from scripts import hosts
import scripts.phases.requests as requests
import scripts.phases.runio as runio
import scripts.phases.review as review
import scripts.ocrdb as ocrdb
import scripts.synth.integrity as integrity

ENTRIES = [{"group": "Auth", "domain": "SEC", "enforced": False,
            "out_file": "/abs/findings-Auth-SEC.json"}]


def _manifest(host, allow=False, dispatch=None):
    manifest = {"host": host, "flags": {"allow_unenforced": allow}}
    if dispatch is not None:          # `driver.run`'s per-invocation key (#3226)
        manifest["dispatch_mode"] = dispatch
    return manifest


class TestWriteCapableRoles(unittest.TestCase):
    def test_derived_from_the_templates_not_a_hardcoded_list(self):
        expected = sorted(
            role for role, role_file in dispatch.ROLE_FILES.items()
            if "Write" in (dispatch.load_template(role_file)[0]
                           ["tool_policy"].get("allowed") or []))
        self.assertEqual(sorted(requests.write_capable_roles()), expected)

    def test_todays_write_capable_roles_are_the_two_self_writing_ones(self):
        # A canary: if a THIRD role gains Write, this fails and the gate's
        # blast radius gets re-read rather than silently widening.
        self.assertEqual(sorted(requests.write_capable_roles()),
                         ["domain_advisor", "domain_panel"])


class TestGate(unittest.TestCase):
    def _root(self):
        d = tempfile.mkdtemp()
        self.addCleanup(lambda: None)
        os.makedirs(os.path.join(d, ".panopticon"), exist_ok=True)
        return d

    def test_claude_is_enforced_and_writes_no_ack(self):
        root = self._root()
        # #1344 F3: the gate now reads posture(), which requires PROVEN
        # evidence, not just claude's claim -- prove the write guard.
        write_host_evidence(root, {hosts.ARTIFACT_WRITE_GUARD: hosts.PROVEN})
        self.assertIsNone(requests.require_unenforced_ack(
            root, _manifest("claude", dispatch="headless"), ENTRIES))
        self.assertFalse(os.path.exists(
            runio._pano(root, requests.UNENFORCED_ACK)))

    def test_a_proven_boundary_needs_no_ack_without_self_write_transport(self):
        # #1622: proof by omission satisfies the capability independently of
        # delivery. This synthetic row prepares the core policy without giving
        # Codex the claim that belongs to the second PR.
        root = self._root()
        omission = hosts.HostSpec(
            name="omission", claims=frozenset({hosts.ARTIFACT_WRITE_GUARD}),
            driver_selectable=True)
        write_host_evidence(root, {hosts.ARTIFACT_WRITE_GUARD: hosts.PROVEN})
        with mock.patch.dict(hosts.HOSTS, {"omission": omission}):
            self.assertIsNone(requests.require_unenforced_ack(
                root, _manifest("omission"), ENTRIES))
        self.assertFalse(os.path.exists(
            runio._pano(root, requests.UNENFORCED_ACK)))

    def test_codexs_proven_omission_needs_no_ack(self):
        root = self._root()
        self.assertIn(hosts.ARTIFACT_WRITE_GUARD, hosts.spec("codex").claims)
        write_host_evidence(root, {hosts.ARTIFACT_WRITE_GUARD: hosts.PROVEN})
        self.assertIsNone(requests.require_unenforced_ack(
            root, _manifest("codex"), ENTRIES))
        self.assertFalse(os.path.exists(
            runio._pano(root, requests.UNENFORCED_ACK)))

    def test_generic_without_the_flag_refuses_loudly(self):
        root = self._root()
        with self.assertRaises(runio.DriverError) as caught:
            requests.require_unenforced_ack(root, _manifest("generic"), ENTRIES)
        message = str(caught.exception)
        self.assertIn("generic", message)
        self.assertIn("--allow-unenforced", message)
        self.assertIn("Write", message)
        # #1344 F3: the "or use one of: --host claude" hint is built from
        # hosts.declares() (a CLAIM), deliberately not posture() -- there is
        # no evidence in `root` for a host this run is not even running, so a
        # posture()-based hint would come back empty. No evidence is written
        # here, so this fails if requests.py:201 is ever swapped to posture().
        self.assertIn("--host claude", message)

    def test_an_unproven_current_host_is_not_its_own_remedy(self):
        root = self._root()
        for manifest in (_manifest("claude"), {"flags": {}}):
            with self.subTest(manifest=manifest), self.assertRaises(runio.DriverError) as caught:
                requests.require_unenforced_ack(root, manifest, ENTRIES)
            message = str(caught.exception)
            self.assertIn("--allow-unenforced", message)
            self.assertNotIn("--host claude", message)
            self.assertNotIn("or use one of: .", message)
        with mock.patch.object(hosts, "driver_hosts", return_value=("claude",)):
            with self.assertRaises(runio.DriverError) as caught:
                requests.require_unenforced_ack(root, _manifest("claude"), ENTRIES)
        self.assertNotIn("or use one of", str(caught.exception))

    def test_a_second_claim_nothing_host_refuses_on_identical_terms(self):
        # The gate is keyed on the CLAIM, never on the name "generic". (#3494
        # restored `gemini` as a 5/5 host after its #1621 retirement, so
        # patch a second claim-nothing row to keep the proof that the refusal
        # is not spelled against one host name.)
        root = self._root()
        claim_nothing = hosts.HostSpec(name="other-fallback", claims=frozenset())
        with mock.patch.dict(hosts.HOSTS, {"other-fallback": claim_nothing}):
            with self.assertRaises(runio.DriverError):
                requests.require_unenforced_ack(
                    root, _manifest("other-fallback"), ENTRIES)

    def test_refusing_writes_no_ack(self):
        # A refusal must not leave an artifact claiming the risk was accepted.
        root = self._root()
        with self.assertRaises(runio.DriverError):
            requests.require_unenforced_ack(root, _manifest("generic"), ENTRIES)
        self.assertFalse(os.path.exists(
            runio._pano(root, requests.UNENFORCED_ACK)))

    def test_no_cells_is_not_a_risk_to_acknowledge(self):
        root = self._root()
        self.assertIsNone(
            requests.require_unenforced_ack(root, _manifest("generic"), []))

    def test_the_flag_records_the_acceptance(self):
        root = self._root()
        # A planted PROVEN row cannot bypass the registry's claim mask. This
        # host declares no write-boundary capability, so the ack stays UNKNOWN.
        write_host_evidence(root, {hosts.ARTIFACT_WRITE_GUARD: hosts.PROVEN})
        path = requests.require_unenforced_ack(
            root, _manifest("generic", allow=True), ENTRIES)
        with open(path, encoding="utf-8") as fh:
            ack = json.load(fh)
        self.assertTrue(ack["acknowledged"])
        self.assertEqual(ack["host"], "generic")
        self.assertFalse(ack["write_guard_covers_bash"])
        self.assertEqual(hosts.UNKNOWN, ack[hosts.ARTIFACT_WRITE_GUARD])
        self.assertFalse(ack["self_write_delivery"])
        self.assertEqual(ack["plan_sha256"], integrity._plan_hash(ENTRIES))
        # #1622 owner ruling: the ack records an unproven safety outcome; it
        # must not assert that a particular write mechanism definitely exists.
        self.assertIn("boundary is unproven", ack["note"])


class TestTheBridgeDoesNotBypassTheUnenforcedAck(unittest.TestCase):
    """Spec 10: extended, not deleted. #1344 F4 (a) makes an unproven host's
    write-capable cells return-persist instead of self-write, but delivery is
    not proof of the effective write surface. The refusal must still fire on
    an entry that now carries `delivery`.
    """

    def _root(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, ignore_errors=True)
        os.makedirs(os.path.join(d, ".panopticon"), exist_ok=True)
        return d

    def test_the_bridge_does_not_bypass_the_unenforced_ack(self):
        # An unguarded host's cells are now return-persist, but the shell
        # still grants Write, so the refusal without --allow-unenforced
        # stands exactly as before.
        root = self._root()
        write_host_evidence(root, {hosts.TOOL_POLICY_ENFORCED: hosts.PROVEN,
                                   hosts.ARTIFACT_WRITE_GUARD: hosts.REFUTED})
        manifest_without_the_flag = {"host": "claude", "run_id": "R",
                                     "security_mode": "standard", "flags": {}}
        # Built through the REAL builder path, not a hand-authored dict, so the
        # entry actually carries the bridge's delivery + preamble.
        entries = [review._cell_entry(root, manifest_without_the_flag, "Auth", "SEC",
                                      [], [], "claude", ocrdb.load_bundle())]
        self.assertEqual("return_json", entries[0]["delivery"])  # the bridge fired
        with self.assertRaises(runio.DriverError):
            requests.require_unenforced_ack(root, manifest_without_the_flag, entries)

    def test_generic_return_json_still_does_not_bypass_the_gate(self):
        root = self._root()
        mode, _prefix = requests.delivery(
            "generic", {}, "domain-panel.md", "/abs/out.json")
        self.assertEqual("return_json", mode)
        with self.assertRaises(runio.DriverError):
            requests.require_unenforced_ack(
                root, _manifest("generic"), [{"id": "cell", "delivery": mode}])


class TestTheAckRecordsAShadowedOverride(unittest.TestCase):
    """I4. §7.3 promises `--allow-unenforced` "papers over nothing ... and the
    ack file records the shadowing paths". `require_unenforced_ack` returned
    at its FIRST line when ARTIFACT_WRITE_GUARD is PROVEN -- the normal Claude
    case -- so on a shadowed target with --allow-unenforced no ack was written
    and nothing durable recorded that an operator had overridden a §7.3
    refusal."""

    SHADOW = ("the reviewed tree (/tmp/hostile) ships agent file(s) that "
              "shadow this host's enforcement shells: "
              ".claude/agents/panopticon-scout.md")

    def _root(self, tool_policy, detail=None, guard=hosts.PROVEN):
        root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, root, ignore_errors=True)
        os.makedirs(os.path.join(root, ".panopticon"), exist_ok=True)
        write_host_evidence(root, {hosts.ARTIFACT_WRITE_GUARD: guard,
                                   hosts.TOOL_POLICY_ENFORCED: tool_policy})
        if detail is not None:
            path = runio._pano(root, runio.HOST_CAPABILITIES)
            body = runio._load_json(path)
            body["capabilities"][hosts.TOOL_POLICY_ENFORCED]["detail"] = detail
            runio._write_json(path, body)
        return root

    @staticmethod
    def _plant_transport(root, value):
        path = runio._pano(root, runio.HOST_CAPABILITIES)
        body = runio._load_json(path)
        body["self_write_delivery"] = value
        body["capabilities"]["self_write_delivery"] = value
        body["capabilities"][hosts.ARTIFACT_WRITE_GUARD][
            "self_write_delivery"] = value
        runio._write_json(path, body)

    def test_a_shadowed_override_is_recorded_even_though_write_is_mediated(self):
        root = self._root(hosts.REFUTED, detail=self.SHADOW)
        self._plant_transport(root, False)
        path = requests.require_unenforced_ack(
            root, _manifest("claude", allow=True), ENTRIES)
        self.assertIsNotNone(path)
        with open(path, encoding="utf-8") as fh:
            ack = json.load(fh)
        self.assertTrue(ack["acknowledged"])
        self.assertEqual(hosts.REFUTED, ack[hosts.TOOL_POLICY_ENFORCED])
        self.assertEqual(hosts.PROVEN, ack[hosts.ARTIFACT_WRITE_GUARD])
        self.assertFalse(ack["write_guard_covers_bash"])
        self.assertEqual([hosts.BASH_PATH_ARTIFACT_WRITE_GAP], ack["gaps"])
        self.assertTrue(ack["self_write_delivery"])
        # The shadowing PATH, not merely the fact of a refusal.
        self.assertIn("panopticon-scout.md", ack["tool_policy_detail"])
        # And the note must not claim Write was unmediated: on this host it
        # was. A single note for both branches would say something false in
        # exactly the case this test exists for.
        self.assertNotIn("no PreToolUse hook", ack["note"])
        self.assertIn("--allow-unenforced", ack["note"])

    def test_a_proven_omission_records_boundary_and_transport_separately(self):
        root = self._root(hosts.REFUTED, detail=self.SHADOW)
        self._plant_transport(root, True)
        omission = hosts.HostSpec(
            name="omission",
            claims=frozenset({hosts.ARTIFACT_WRITE_GUARD,
                              hosts.TOOL_POLICY_ENFORCED}),
            driver_selectable=True)
        with mock.patch.dict(hosts.HOSTS, {"omission": omission}):
            path = requests.require_unenforced_ack(
                root, _manifest("omission", allow=True), ENTRIES)
        with open(path, encoding="utf-8") as fh:
            ack = json.load(fh)
        self.assertEqual(hosts.PROVEN, ack[hosts.ARTIFACT_WRITE_GUARD])
        self.assertEqual([], ack["gaps"])
        self.assertFalse(ack["self_write_delivery"])
        self.assertIn("posture remains PROVEN", ack["note"])
        self.assertNotIn("mediate reviewer Write", ack["note"])

    def test_gemini_refuted_tool_policy_records_return_json_transport_and_no_bash_gap(self):
        root = self._root(hosts.REFUTED, detail=self.SHADOW)
        self._plant_transport(root, False)
        path = requests.require_unenforced_ack(
            root, _manifest("gemini", allow=True), ENTRIES)
        with open(path, encoding="utf-8") as fh:
            ack = json.load(fh)
        self.assertEqual(hosts.REFUTED, ack[hosts.TOOL_POLICY_ENFORCED])
        self.assertEqual(hosts.PROVEN, ack[hosts.ARTIFACT_WRITE_GUARD])
        self.assertEqual([], ack["gaps"])
        self.assertFalse(ack["self_write_delivery"])

    def test_the_recorded_override_reads_back_through_synthesize(self):
        # Worthless unless the reader honours it: integrity's #493 plan-hash
        # binding has to match, or meta.integrity reports it stale.
        root = self._root(hosts.REFUTED, detail=self.SHADOW)
        path = requests.require_unenforced_ack(
            root, _manifest("claude", allow=True), ENTRIES)
        ack = integrity.read_unenforced_ack(path)
        self.assertTrue(ack)
        self.assertEqual(ack["plan_sha256"], integrity._plan_hash(ENTRIES))

    def test_no_flag_means_no_ack_even_when_tool_policy_is_refuted(self):
        # The ack records an OVERRIDE. With no --allow-unenforced there was no
        # override to record, and a run that reached here at all was not
        # refused (see the next test).
        root = self._root(hosts.REFUTED, detail=self.SHADOW)
        self.assertIsNone(requests.require_unenforced_ack(
            root, _manifest("claude", dispatch="headless"), ENTRIES))
        self.assertFalse(os.path.exists(runio._pano(root, requests.UNENFORCED_ACK)))

    def test_the_flag_alone_does_not_manufacture_an_ack(self):
        # The condition is REFUTED, not "the flag is set". Without this, a
        # disclosure keyed off the flag alone would write an ack on every
        # --allow-unenforced run on a fully enforced host, and
        # meta.integrity.unenforced_acknowledged would go true for a run
        # nothing was overridden in.
        # #3226: on the HEADLESS dispatch -- a session dispatch at UNKNOWN does
        # override something (the session Bash gap) and records it
        # (TestTheSessionDispatchRefusesOverTheBashGap)
        for state in (hosts.PROVEN, hosts.UNKNOWN):
            with self.subTest(tool_policy=state):
                root = self._root(state)
                self.assertIsNone(requests.require_unenforced_ack(
                    root, _manifest("claude", allow=True, dispatch="headless"), ENTRIES))
                self.assertFalse(os.path.exists(
                    runio._pano(root, requests.UNENFORCED_ACK)))

    def test_an_unregistered_machine_without_the_flag_still_runs(self):
        # THE constraint on this change, and it is load-bearing:
        # tool_policy_enforced is REFUTED on every machine that has never run
        # `driver setup` -- no registration directory, so no shells to find.
        # Turning this disclosure into a gate would refuse ordinary runs
        # everywhere. Disclosure is in scope; a refusal is not.
        root = self._root(hosts.REFUTED,
                          detail="no registration directory at /nope: this "
                                 "host's enforcement shells were never emitted")
        # #3226: on the HEADLESS dispatch, whose launch argv takes Bash away --
        # a session dispatch over the same gap refuses (TestTheSessionDispatch)
        self.assertIsNone(requests.require_unenforced_ack(
            root, _manifest("claude", dispatch="headless"), ENTRIES))

    def test_a_resume_extends_the_ack_without_disturbing_its_binding(self):
        # Additive: a shadow file that appears mid-run adds its disclosure,
        # and the #493 plan binding recorded earlier is left exactly as it
        # was. Rewriting the ack wholesale would re-hash against whatever the
        # plan looks like now and quietly re-bless a changed plan.
        root = self._root(hosts.REFUTED, detail=self.SHADOW)
        path = runio._pano(root, requests.UNENFORCED_ACK)
        runio._write_json(path, {"acknowledged": True, "host": "claude",
                                 "plan_sha256": "earlier-binding",
                                 "note": "written by the earlier invocation"})
        self.assertEqual(path, requests.require_unenforced_ack(
            root, _manifest("claude", allow=True), ENTRIES))
        with open(path, encoding="utf-8") as fh:
            ack = json.load(fh)
        self.assertEqual("earlier-binding", ack["plan_sha256"])
        self.assertEqual("written by the earlier invocation", ack["note"])
        self.assertIn("panopticon-scout.md", ack["tool_policy_detail"])

    def test_a_second_shadow_file_reaches_the_ack_on_a_later_invocation(self):
        # 7.3 promises the ack records THE SHADOWING PATHS -- plural, and
        # current. A second file appearing after the first ack was written
        # leaves the STATE alone (refuted -> refuted), so the posture-drift
        # refusal never fires and nothing else in the run would ever notice.
        # The never-overwrite rule protects the #493 plan binding; it must not
        # also freeze the disclosure it was never meant to cover.
        root = self._root(hosts.REFUTED, detail=self.SHADOW)
        first = requests.require_unenforced_ack(
            root, _manifest("claude", allow=True), ENTRIES)
        with open(first, encoding="utf-8") as fh:
            binding = json.load(fh)["plan_sha256"]
        path = runio._pano(root, runio.HOST_CAPABILITIES)
        body = runio._load_json(path)
        body["capabilities"][hosts.TOOL_POLICY_ENFORCED]["detail"] = (
            self.SHADOW + ", .claude/agents/panopticon-domain-panel.md")
        runio._write_json(path, body)
        requests.require_unenforced_ack(
            root, _manifest("claude", allow=True), ENTRIES)
        with open(first, encoding="utf-8") as fh:
            ack = json.load(fh)
        self.assertIn("panopticon-domain-panel.md", ack["tool_policy_detail"])
        self.assertIn("panopticon-scout.md", ack["tool_policy_detail"])
        # the binding the never-overwrite rule exists for still survives
        self.assertEqual(binding, ack["plan_sha256"])

    def test_a_refutation_with_no_recorded_detail_still_says_so(self):
        root = self._root(hosts.REFUTED)          # conftest's detail: "fixture"
        path = runio._pano(root, runio.HOST_CAPABILITIES)
        body = runio._load_json(path)
        del body["capabilities"][hosts.TOOL_POLICY_ENFORCED]["detail"]
        runio._write_json(path, body)
        written = requests.require_unenforced_ack(
            root, _manifest("claude", allow=True), ENTRIES)
        with open(written, encoding="utf-8") as fh:
            ack = json.load(fh)
        self.assertIn("no detail", ack["tool_policy_detail"])


class TestTheSessionDispatchRefusesOverTheBashGap(unittest.TestCase):
    """#3226: beside a PROVEN write boundary, the one refusal is a SESSION
    dispatch over `hosts.write_boundary_gaps`. A headless runner takes Bash
    from an unenforced reviewer on its argv; a session subagent keeps it, and
    its Bash reaches neither guard hook."""

    def _root(self, tool_policy, host="claude"):
        root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, root, ignore_errors=True)
        os.makedirs(os.path.join(root, ".panopticon"), exist_ok=True)
        states = {hosts.ARTIFACT_WRITE_GUARD: hosts.PROVEN}
        if tool_policy is not None:
            states[hosts.TOOL_POLICY_ENFORCED] = tool_policy
        write_host_evidence(root, states, host=host)
        return root

    def _ack(self, root):
        return runio._pano(root, requests.UNENFORCED_ACK)

    def test_a_session_dispatch_refuses_whatever_unproven_tool_policy_reads(self):
        for host in ("claude", "kimi"):           # the gap is the predicate, not the host
            for tool_policy in (hosts.REFUTED, hosts.UNKNOWN, None):
                for mode in ("session", None):    # no key reads as a session
                    with self.subTest(host=host, tool_policy=tool_policy, dispatch=mode):
                        root = self._root(tool_policy, host)
                        with self.assertRaises(runio.DriverError) as cm:
                            requests.require_unenforced_ack(
                                root, _manifest(host, dispatch=mode), ENTRIES)
                        message = str(cm.exception)
                        self.assertIn("SESSION", message)
                        self.assertIn("driver setup", message)
                        self.assertIn("--mode headless", message)
                        self.assertIn("--allow-unenforced", message)
                        self.assertIn(requests.UNENFORCED_ACK, message)
                        self.assertFalse(os.path.exists(self._ack(root)))

    def test_the_flag_records_the_gap_it_accepted(self):
        root = self._root(hosts.UNKNOWN)
        path = requests.require_unenforced_ack(
            root, _manifest("claude", allow=True, dispatch="session"), ENTRIES)
        self.assertEqual(self._ack(root), path)
        with open(path, encoding="utf-8") as fh:
            ack = json.load(fh)
        self.assertTrue(ack["acknowledged"])
        self.assertFalse(ack["write_guard_covers_bash"])
        self.assertEqual([hosts.BASH_PATH_ARTIFACT_WRITE_GAP], ack["gaps"])
        self.assertEqual(hosts.PROVEN, ack[hosts.ARTIFACT_WRITE_GUARD])
        self.assertEqual(hosts.UNKNOWN, ack[hosts.TOOL_POLICY_ENFORCED])
        self.assertIn("SESSION", ack["note"])
        self.assertNotIn("REFUTED", ack["note"])
        self.assertEqual(integrity._plan_hash(ENTRIES), ack["plan_sha256"])

    def test_a_headless_dispatch_over_the_same_gap_is_untouched(self):
        for tool_policy in (hosts.REFUTED, hosts.UNKNOWN):
            with self.subTest(tool_policy=tool_policy):
                root = self._root(tool_policy)
                self.assertIsNone(requests.require_unenforced_ack(
                    root, _manifest("claude", dispatch="headless"), ENTRIES))
                self.assertFalse(os.path.exists(self._ack(root)))

    def test_proven_tool_policy_leaves_a_session_dispatch_nothing_to_refuse(self):
        root = self._root(hosts.PROVEN)
        self.assertIsNone(requests.require_unenforced_ack(
            root, _manifest("claude", dispatch="session"), ENTRIES))
        self.assertFalse(os.path.exists(self._ack(root)))

    def test_no_cells_means_nothing_is_dispatched_and_nothing_refused(self):
        root = self._root(hosts.REFUTED)
        self.assertIsNone(requests.require_unenforced_ack(
            root, _manifest("claude", dispatch="session"), []))


class TestTheAckIsReadableBySynthesize(unittest.TestCase):
    """The reader survived the retirement intact, including its #493 plan-hash
    staleness binding. The writer must satisfy it, or the restored disclosure
    reports `unenforced_acknowledged: false` and is worthless."""

    def test_round_trips_through_read_unenforced_ack(self):
        with tempfile.TemporaryDirectory() as root:
            os.makedirs(os.path.join(root, ".panopticon"), exist_ok=True)
            path = requests.require_unenforced_ack(
                root, _manifest("generic", allow=True), ENTRIES)
            self.assertTrue(integrity.read_unenforced_ack(path))

    def test_the_hash_binding_matches_this_runs_plan(self):
        with tempfile.TemporaryDirectory() as root:
            os.makedirs(os.path.join(root, ".panopticon"), exist_ok=True)
            path = requests.require_unenforced_ack(
                root, _manifest("generic", allow=True), ENTRIES)
            ack = integrity.read_unenforced_ack(path)
            self.assertIn(ack["plan_sha256"], {integrity._plan_hash(ENTRIES)})

    def test_an_ack_from_another_plan_does_not_match(self):
        # The staleness binding is the reason the ack is per-run, not a
        # permanent "this operator accepts the risk" file.
        with tempfile.TemporaryDirectory() as root:
            os.makedirs(os.path.join(root, ".panopticon"), exist_ok=True)
            path = requests.require_unenforced_ack(
                root, _manifest("generic", allow=True), ENTRIES)
            ack = integrity.read_unenforced_ack(path)
            other = [dict(ENTRIES[0], group="Billing")]
            self.assertNotEqual(ack["plan_sha256"], integrity._plan_hash(other))


class TestTheGateSaysWhatItActuallyTests(unittest.TestCase):
    """The AST guard in test_host_posture_wiring.py deliberately cannot see
    prose, so a docstring left describing the retired `host == "claude"` idiom
    can never be caught mechanically. It is also the most misleading kind of
    stale comment: it names a DIFFERENT capability from the one the gate reads,
    so a reader concludes the wrong thing about what a passing gate proved."""

    def test_the_docstring_describes_the_write_guard_not_a_host_name(self):
        doc = requests.require_unenforced_ack.__doc__ or ""
        self.assertNotIn('host == "claude"', doc)
        # Names the capability the gate actually reads, and says it is not the
        # tool-policy one -- the two were extensionally identical, so a reader
        # cannot infer the difference from behaviour.
        self.assertIn(hosts.ARTIFACT_WRITE_GUARD.upper(), doc)
        self.assertIn(hosts.TOOL_POLICY_ENFORCED.upper(), doc)

    def test_the_refusal_explains_write_mediation_not_tool_policy(self):
        root = tempfile.mkdtemp()
        os.makedirs(os.path.join(root, ".panopticon"), exist_ok=True)
        with self.assertRaises(runio.DriverError) as caught:
            requests.require_unenforced_ack(root, _manifest("generic"), ENTRIES)
        message = str(caught.exception)
        self.assertNotIn("tool policy", message)
        self.assertIn("Write", message)
        self.assertIn("--allow-unenforced", message)


class TestWriteGuardDocstringIsNotStale(unittest.TestCase):
    def test_it_no_longer_cites_the_retired_dispatch_flag(self):
        # The docstring claimed dispatch.py refused unenforced plans by default
        # -- retired in run-10. A compensating control named in a docstring but
        # absent from the code is worse than none: it stops people looking.
        import scripts.write_guard_hook as hook
        doc = hook.__doc__ or ""
        self.assertNotIn("``dispatch.py`` refuses", doc)
        self.assertIn("driver", doc.lower())


if __name__ == "__main__":
    unittest.main()


class TestResumeIsGatedToo(unittest.TestCase):
    def test_a_resume_without_the_flag_is_still_refused(self):
        # A resume dispatches cells too. Gating only the first write would let
        # a refused run come back without the flag and proceed.
        with tempfile.TemporaryDirectory() as root:
            os.makedirs(os.path.join(root, ".panopticon"), exist_ok=True)
            plan = runio._pano(root, "dispatch-plan-driver.json")
            os.makedirs(os.path.dirname(plan), exist_ok=True)
            entries = [dict(ENTRIES[0], out_file=runio._pano(root, "findings-Auth-SEC.json"))]
            with open(plan, "w", encoding="utf-8") as fh:
                json.dump(entries, fh)
            with mock.patch.object(requests, "_driver_plan_entries", return_value=entries), \
                 mock.patch.object(requests, "write_dispatch_request_bound") as emit:
                with self.assertRaises(runio.DriverError) as caught:
                    review.review_execute(root, _manifest("generic"))
            self.assertIn("--allow-unenforced", str(caught.exception))
            emit.assert_not_called()
            self.assertEqual(runio._load_json(plan), entries)


class TestAnUnmeasuredCanaryAsksForARerunFirst(unittest.TestCase):
    """#3220 (folded, the #3218 r1 follow-up): a write guard left UNKNOWN
    because the write canary measured nothing is worth a second probe before
    it is worth accepting, so that refusal says re-run first and names
    --allow-unenforced second. Every other refusal keeps today's sentence."""

    REAL_WRITE_CANARY = True      # the detail below is round_trip's own

    def _message(self, state, detail):
        with tempfile.TemporaryDirectory() as review_root:
            runio._write_json(runio._pano(review_root, runio.HOST_CAPABILITIES), {
                "schema_version": 1, "host": "claude", "probed_at": "2026-09-10T00:00:00Z",
                "capabilities": {name: {
                    "state": state if name == hosts.ARTIFACT_WRITE_GUARD else hosts.PROVEN,
                    "by": "write-guard-armed", "detail": detail}
                    for name in hosts.CAPABILITIES}})
            with self.assertRaises(runio.DriverError) as caught:
                requests.require_unenforced_ack(
                    review_root, {"host": "claude", "flags": {}}, [{"id": "cell-1"}])
        return str(caught.exception)

    def _unmeasured(self):
        import scripts.probes.claude_write_canary as canary
        unmeasured = (canary.NOT_MEASURED, "no JSON envelope")
        with mock.patch.object(canary, "_attempt",
                               return_value={"write": unmeasured,
                                             "read": unmeasured}):
            verdict, detail = canary.round_trip()
        self.assertEqual(canary.NOT_MEASURED, verdict)
        return detail

    def test_an_unknown_the_canary_left_unmeasured_says_re_run_first(self):
        message = self._message(hosts.UNKNOWN, self._unmeasured())
        # #3663 review: a plain re-run that measures it is refused as drift, so the
        # advice names --reset, and says why and that it costs nothing.
        self.assertIn("so re-run with --reset first, which probes again", message)
        self.assertIn(requests.RERUN_NEEDS_RESET, message)
        self.assertLess(message.index("re-run with --reset first"),
                        message.index("--allow-unenforced"))

    def test_a_host_limited_canary_asks_to_wait_for_the_host_not_to_accept(self):
        # #3646 review: a rate limit measured nothing; the remedy is a healthy host.
        message = self._message(hosts.UNKNOWN, hosts.HOST_LIMITED_LEAD + " (exit 1)")
        self.assertIn("hit a host limit", message)
        self.assertIn("wait for the host to recover and re-run with --reset, which probes "
                      "again" + requests.RERUN_NEEDS_RESET, message)
        self.assertIn("a plain re-run that measures it is refused as a posture change",
                      requests.RERUN_NEEDS_RESET)
        # #3663 round 2: the scan and the scouts HAVE run by this checkpoint.
        self.assertIn("no review cell was dispatched; --reset repeats the scan and the scouts",
                      requests.RERUN_NEEDS_RESET)
        self.assertNotIn("discards nothing", requests.RERUN_NEEDS_RESET)
        self.assertLess(message.index("wait for the host to recover"),
                        message.index("--allow-unenforced"))
        self.assertIn("Only if it stays unknown on a healthy host", message)
        self.assertNotIn("declared out_file. Re-run with --allow-unenforced", message)

    def test_every_other_refusal_keeps_its_sentence(self):
        for state, detail in ((hosts.UNKNOWN, "no PreToolUse hook covering Write"),
                              (hosts.REFUTED, self._unmeasured())):
            with self.subTest(state=state):
                message = self._message(state, detail)
                self.assertNotIn("--reset", message)
                self.assertIn("declared out_file. Re-run with --allow-unenforced", message)


class TestTheRefusalNamesTheGap(unittest.TestCase):
    """#1344 F3a: the message names the capability THIS gate reads, with that
    capability's own probe and detail -- not the host, and not a different
    capability."""

    def test_it_names_the_capability_its_probe_and_the_remedy(self):
        with tempfile.TemporaryDirectory() as review_root:
            path = runio._pano(review_root, runio.HOST_CAPABILITIES)
            runio._write_json(path, {
                "schema_version": 1, "host": "claude",
                "probed_at": "2026-09-10T00:00:00Z",
                "capabilities": {name: {
                    "state": hosts.UNKNOWN,
                    "by": "write-guard-armed" if name == hosts.ARTIFACT_WRITE_GUARD else None,
                    "detail": "no PreToolUse hook covering Write"
                              if name == hosts.ARTIFACT_WRITE_GUARD else "x"}
                    for name in hosts.CAPABILITIES}})
            manifest = {"host": "claude", "flags": {}}
            with self.assertRaises(runio.DriverError) as caught:
                requests.require_unenforced_ack(
                    review_root, manifest, [{"id": "cell-1"}])
            message = str(caught.exception)
            self.assertIn(hosts.ARTIFACT_WRITE_GUARD, message)
            self.assertIn("write-guard-armed", message)
            self.assertIn("no PreToolUse hook covering Write", message)
            self.assertIn("--allow-unenforced", message)

    def test_it_does_not_name_the_wrong_capability(self):
        # The spec's original example said tool_policy_enforced. This gate
        # reads artifact_write_guard, a distinction F2 spent a docstring
        # making; docs PR #45 corrected the spec.
        with tempfile.TemporaryDirectory() as review_root:
            manifest = {"host": "generic", "flags": {}}
            with self.assertRaises(runio.DriverError) as caught:
                requests.require_unenforced_ack(
                    review_root, manifest, [{"id": "cell-1"}])
            self.assertNotIn(hosts.TOOL_POLICY_ENFORCED, str(caught.exception))


class TestAnAcceptedUnpinnedAgySeriesIsRecorded(unittest.TestCase):
    """#3962: the preflight stops an agy run whose series has no pinned tool vocabulary;
    with --allow-unenforced it runs, and the acceptance is written down here."""

    def _root(self, detail):
        import scripts.probes.agy as agy_probes
        root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, root, ignore_errors=True)
        os.makedirs(os.path.join(root, ".panopticon"), exist_ok=True)
        write_host_evidence(root, {hosts.ARTIFACT_WRITE_GUARD: hosts.PROVEN}, host="agy")
        path = runio._pano(root, runio.HOST_CAPABILITIES)
        body = runio._load_json(path)
        body["capabilities"][hosts.TOOL_POLICY_ENFORCED] = {
            "state": hosts.UNKNOWN, "by": agy_probes.AGY_SHELL_SURFACE, "detail": detail}
        runio._write_json(path, body)
        return root

    def test_the_flag_records_the_unpinned_series_or_the_floor(self):
        import scripts.runners.agy_home as agy_home
        for marker, note in ((agy_home.UNPINNED_MARKER, requests.UNPINNED_ACK_NOTE),
                             (agy_home.BELOW_FLOOR_MARKER, requests.BELOW_FLOOR_ACK_NOTE)):
            with self.subTest(marker=marker):
                detail = marker + "`agy --version` reported '1.6.0'"
                path = requests.require_unenforced_ack(
                    self._root(detail), _manifest("agy", allow=True, dispatch="headless"),
                    ENTRIES)
                self.assertIsNotNone(path)
                with open(path, encoding="utf-8") as fh:
                    ack = json.load(fh)
                self.assertEqual(hosts.UNKNOWN, ack[hosts.TOOL_POLICY_ENFORCED])
                self.assertEqual(note, ack["note"])
                self.assertEqual(detail, ack["tool_policy_detail"])

    def test_any_other_unknown_writes_no_ack(self):
        root = self._root("invocation of `agy agents` failed")
        self.assertIsNone(requests.require_unenforced_ack(
            root, _manifest("agy", allow=True, dispatch="headless"), ENTRIES))
        self.assertFalse(os.path.exists(runio._pano(root, requests.UNENFORCED_ACK)))

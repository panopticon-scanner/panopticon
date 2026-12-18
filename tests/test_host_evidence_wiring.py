import contextlib
import copy
import json
import dataclasses
import io
import os
import shutil
import sys
import tempfile
import unittest
from unittest import mock

from scripts import (collect_usage, driver, host_disclosure, host_posture, host_probes,
                     hosts, run_manifest)
import scripts.probes.claude as claude_probes
import scripts.runners.outage as outage
import scripts.probes.common as probes_common
from scripts.phases import requests, runio


@contextlib.contextmanager
def _in(path):
    """Run the block with `path` as the process cwd, always restoring it.

    Needed because `runio.session_dir` falls back to cwd when no --session-dir
    was passed, and the resume-without-the-flag scenario is only reproducible
    if that fallback is a directory the test controls.
    """
    previous = os.getcwd()
    os.chdir(path)
    try:
        yield
    finally:
        os.chdir(previous)


class _Args:
    def __init__(self, **kw):
        self.__dict__.update(kw)


def _pinned_registration(directory):
    """Patch the registry's `claude` row so `registration_dir` points at
    `directory` for the `with` block, regardless of what this machine's real
    ~/.claude/agents holds.

    Fix-round 1: these wiring tests passed on the author's machine only
    because it happens to have every driver-role shell registered. On a
    machine that has never run `driver setup` (any CI runner, any fresh
    checkout), registered-shell-tools ALSO refutes (no registration
    directory), and the pre-fix `_shadow_refusal` -- which decided from the
    artifact's `by` field rather than the shadow probe's own result -- named
    whichever probe `run_probes` recorded first, silently dropping the
    shadow finding. Pinning here removes the machine as a variable; the
    dedicated unregistered-machine test below pins it open on purpose.
    """
    return mock.patch.dict(
        hosts.HOSTS,
        {"claude": dataclasses.replace(hosts.HOSTS["claude"],
                                       registration_dir=directory)})


def _register_perfect_shells(directory):
    """Every driver-role shell, exactly matching its template, so
    registered-shell-tools PROVES -- isolating a REFUTED tool_policy_enforced
    to the shadow scan alone."""
    from scripts import dispatch
    os.makedirs(directory, exist_ok=True)
    for role in probes_common.DRIVER_ROLES:
        role_file = dispatch.ROLE_FILES[role]
        allowed = dispatch.load_template(role_file)[0]["tool_policy"]["allowed"]
        name = dispatch.registered_agent_filename("claude", role_file)
        with open(os.path.join(directory, name), "w", encoding="utf-8") as fh:
            fh.write("---\nname: %s\ndescription: probe fixture\ntools: %s\n"
                     "---\n\nbody\n" % (name[:-3], ", ".join(allowed)))


def _own_registration(case):
    """A registration directory THIS test owns (#1609).

    Empty and freshly made, so every probe's STATE is what it already was --
    the suite's throwaway HOME holds no `.claude/agents` either, and an absent
    directory and an empty one are both "nothing is registered" to both probes.
    What changes is that the directory belongs to this test instead of being
    one the whole process shares, so an assertion added here later cannot be
    moved by what some other test wrote into the shared home.
    """
    directory = tempfile.mkdtemp(prefix="registration-")
    case.addCleanup(shutil.rmtree, directory, ignore_errors=True)
    return directory


def _write_evidence(review_root, states):
    """A host-capabilities.json whose capabilities carry the given states."""
    capabilities = {name: {"state": states.get(name, hosts.UNKNOWN),
                           "by": "fixture", "detail": "fixture"}
                    for name in hosts.CAPABILITIES}
    return runio._write_json(
        runio._pano(review_root, runio.HOST_CAPABILITIES),
        {"schema_version": 1, "host": "claude", "probed_at": "2026-09-10T00:00:00Z",
         "capabilities": capabilities})


def _all_proven_artifact(host="claude"):
    """A host-capabilities.json body proving every capability `host` claims.

    Mirrors test_driver.py's fixture of the same name (kept local rather than
    imported: these two test modules do not otherwise share fixtures, and this one is small enough that a shared
    import would cost more coupling than it saves)."""
    return {"schema_version": 1, "host": host,
            "probed_at": "2026-09-10T00:00:00Z",
            "capabilities": {c: {"state": hosts.PROVEN, "by": "fixture",
                                 "detail": "fixture"}
                             for c in hosts.CAPABILITIES}}


class TestThePostureIsEstablishedEveryInvocation(unittest.TestCase):
    """#1344 F3a/#3272: assess every invocation and compare rather than
    overwrite; keyed host measurements may come from operator cache."""

    def _args(self, target=None):
        """CLI args whose `target` is a DIFFERENT directory from review_root.

        C1: `args.target` is the operator's own checkout; `review_root` is the
        tree actually under review (the --pr worktree, or the git toplevel from
        a subdirectory). They differ on every --pr run, and they differed on the
        run that produced C1. Every fixture here used to pass
        `_Args(target=review_root)`, which baked the conflation into the harness
        -- it is why five separate mutation checks failed to notice that the
        shadow scan was reading the wrong tree. Default to a fresh, EMPTY
        directory so anything that reads `target` for a tree question reads a
        tree with nothing in it.
        """
        if target is None:
            target = tempfile.mkdtemp(prefix="operator-checkout-")
            self.addCleanup(shutil.rmtree, target, ignore_errors=True)
        return _Args(target=target, session_dir=None)

    def _manifest(self, host="claude", session_dir=None):
        # session_dir is pinned rather than left None on purpose. With None the
        # write-guard probe resolves `.claude/settings.local.json` relative to
        # the CWD pytest happens to run in -- inside this repo it exists, in CI
        # it may not, and the probe's answer would swing with it. Point it at a
        # temp root and the tests measure the code, not the checkout.
        manifest = {"host": host, "run_id": "r1" * 4, "created": "2026-09-10",
                    "security_mode": "standard"}
        if session_dir:
            claude = os.path.join(session_dir, ".claude")
            os.makedirs(claude, exist_ok=True)
            with open(os.path.join(claude, "settings.local.json"), "w",
                      encoding="utf-8") as fh:
                fh.write("{}")
            manifest["session_dir"] = session_dir
        return manifest

    def _artifact(self, focus_state, detail="fixture",
                  focus=hosts.TOOL_POLICY_ENFORCED, host="claude"):
        """A `run_probes()`-shaped artifact with `focus` at `focus_state`, and
        every OTHER capability cycled across proven/refuted/unknown so the
        fixture is genuinely mixed no matter what `focus_state` is.

        An all-one-state fixture cannot catch code that hard-codes a single
        capability's state -- that exact shape cost F3a two Criticals that
        five separate mutation checks missed, because the fixture had erased
        the distinction the bugs lived in. Cycling the four OTHER capabilities
        guarantees proven, refuted AND unknown are each present on a different
        capability every time this is called, independent of `focus`/`focus_state`.
        """
        baseline = (hosts.PROVEN, hosts.REFUTED, hosts.UNKNOWN)
        others = [name for name in hosts.CAPABILITIES if name != focus]
        capabilities = {
            name: {"state": baseline[i % len(baseline)], "by": "fixture",
                   "detail": "baseline-%s" % baseline[i % len(baseline)]}
            for i, name in enumerate(others)
        }
        capabilities[focus] = {"state": focus_state, "by": "fixture",
                               "detail": detail}
        return {"schema_version": 1, "host": host,
                "probed_at": "2026-09-11T00:00:00Z",
                "capabilities": capabilities}

    def _run_with_posture_established(self):
        """A (review_root, manifest) pair with `host-capabilities.json`
        already on disk, via a REAL first invocation of
        `_establish_host_posture` whose `run_probes` is swapped for
        `_artifact`'s deterministic, genuinely-mixed fixture -- so the stored
        baseline does not depend on what THIS machine's live probes happen to
        find (registration dir, transcripts, ...).
        """
        review_root = tempfile.mkdtemp(prefix="review-root-")
        self.addCleanup(shutil.rmtree, review_root, ignore_errors=True)
        manifest = self._manifest(session_dir=review_root)
        with mock.patch.object(host_probes, "run_probes",
                               return_value=self._artifact(hosts.PROVEN)):
            err = driver._establish_host_posture(
                review_root, manifest, self._args())
        self.assertIsNone(err)
        return review_root, manifest

    def test_a_changed_reason_refreshes_the_artifact_without_refusing(self):
        # The refusal is keyed to STATE. A capability that stays refuted for a
        # NEW reason must update what the report will render, and must not cost
        # the operator a run they can do nothing about.
        review_root, manifest = self._run_with_posture_established()
        path = runio._pano(review_root, runio.HOST_CAPABILITIES)
        stored = runio._load_json(path)
        stored["capabilities"][hosts.TOOL_POLICY_ENFORCED].update(
            {"state": hosts.REFUTED, "detail": "the FIRST reason"})
        runio._write_json(path, stored)

        with mock.patch.object(host_probes, "run_probes",
                               return_value=self._artifact(
                                   hosts.REFUTED, detail="the SECOND reason")):
            err = driver._establish_host_posture(
                review_root, manifest, self._args())

        self.assertIsNone(err, "a changed reason at the same state must not refuse")
        refreshed = runio._load_json(path)
        detail = refreshed["capabilities"][hosts.TOOL_POLICY_ENFORCED]["detail"]
        self.assertIn("SECOND", detail)
        self.assertNotIn("FIRST", detail)

    def test_a_changed_timestamp_alone_does_not_rewrite_the_artifact(self):
        # Fix round 1: `probed_at` (run_manifest._now_iso(), second
        # resolution) is stamped fresh on EVERY probe and is not part of
        # `capabilities`. A guard that compared the whole artifact rather than
        # just `capabilities` would rewrite on essentially every real
        # invocation regardless of whether anything an operator cares about
        # changed -- widening, on every turn of a resumable loop, the window
        # in which a killed process could leave THIS artifact (which the
        # mid-run refusal a few lines above reads) truncated. A mutation to
        # `if True:` passed 209 tests across six files with nothing pinning
        # this before this test existed.
        #
        # Real (unmocked) run_probes, twice in a row against an unchanged
        # review_root/session_root, is proven deterministic by
        # test_a_second_invocation_with_the_same_posture_is_silent above; the
        # only thing that legitimately varies invocation to invocation is the
        # timestamp, so only _now_iso is controlled here.
        registration = _own_registration(self)     # #1609
        with tempfile.TemporaryDirectory() as review_root:
            manifest = self._manifest(session_dir=review_root)
            args = self._args()
            with mock.patch.object(run_manifest, "_now_iso",
                                   return_value="2026-01-01T00:00:00Z"):
                self.assertIsNone(driver._establish_host_posture(
                    review_root, manifest, args, registration_dir=registration))
            path = runio._pano(review_root, runio.HOST_CAPABILITIES)
            before = runio._load_json(path)

            with mock.patch.object(run_manifest, "_now_iso",
                                   return_value="2099-01-01T00:00:00Z"):
                err = driver._establish_host_posture(review_root, manifest, args,
                                                     registration_dir=registration)

            self.assertIsNone(err)
            after = runio._load_json(path)
            self.assertEqual(before, after,
                             "a changed probed_at alone must not rewrite the artifact")
            self.assertEqual("2026-01-01T00:00:00Z", after["probed_at"])

    def test_an_unpinned_agy_series_stops_the_run_unless_accepted(self):
        # #3962: through the real preflight, with agy's own probe's recorded reason.
        import scripts.probes.agy as agy_probes
        import scripts.runners.agy_home as agy_home
        unpinned = self._artifact(hosts.UNKNOWN, host="agy", detail=(
            "`agy --version` reported '1.6.0' (series '1.6' %s)" % agy_home.UNPINNED_VOCABULARY))
        unpinned["capabilities"][hosts.TOOL_POLICY_ENFORCED]["by"] = agy_probes.AGY_SHELL_SURFACE
        for allow, refused in ((False, True), (True, False)):
            with self.subTest(allow_unenforced=allow):
                review_root = tempfile.mkdtemp(prefix="review-root-")
                self.addCleanup(shutil.rmtree, review_root, ignore_errors=True)
                manifest = dict(self._manifest(host="agy", session_dir=review_root),
                                flags={"allow_unenforced": allow})
                with mock.patch.object(host_probes, "run_probes", return_value=unpinned), \
                        contextlib.redirect_stderr(io.StringIO()):
                    err = driver._establish_host_posture(review_root, manifest, self._args())
                if refused:
                    self.assertIn("refusing to run: tool_policy_enforced is unknown on host "
                                  "'agy'", str(err))
                else:
                    self.assertIsNone(err)

    def _with_flags(self, advertised, **kw):
        """The mixed artifact, plus the operational `cli_flags` block."""
        artifact = self._artifact(hosts.PROVEN, **kw)
        artifact[hosts.CLI_FLAGS] = {
            hosts.OUTPUT_SCHEMA: {"flag": "--json-schema", "advertised": advertised,
                                  "detail": "advertised=%s" % advertised}}
        return artifact

    def _establish(self, review_root, manifest, artifact):
        with mock.patch.object(host_probes, "run_probes", return_value=artifact):
            return driver._establish_host_posture(review_root, manifest, self._args())

    def test_a_moved_cli_flag_is_written_back_and_stops_being_stamped(self):
        # D10 S1, and it is F1's failure class again: the rewrite was gated on
        # `capabilities` alone, so an operational fact that MOVED was measured,
        # disclosed ("replies are not schema-constrained this run") -- and then
        # thrown away. The next dispatch read the stale `advertised: true` off
        # disk and put `--json-schema` on the argv of a CLI that had just been
        # measured not to take it, which exits non-zero and burns every entry's
        # launch budget. The drift COMPARISON stays on `capabilities` only: a
        # flag that appears or disappears must never refuse a resume.
        import json
        import scripts.phases.requests as requests
        review_root = tempfile.mkdtemp(prefix="review-root-")
        self.addCleanup(shutil.rmtree, review_root, ignore_errors=True)
        manifest = self._manifest(session_dir=review_root)
        self.assertIsNone(self._establish(review_root, manifest, self._with_flags(True)))

        self.assertIsNone(self._establish(review_root, manifest, self._with_flags(False)),
                          "a flag that disappeared must not refuse the run")

        stored = runio._load_json(runio._pano(review_root, runio.HOST_CAPABILITIES))
        self.assertIs(False, stored[hosts.CLI_FLAGS][hosts.OUTPUT_SCHEMA]["advertised"])
        # the consequence, at the surface that reads it
        path = requests.write_dispatch_request(
            review_root, "RID", "review", None,
            [{"id": "review-app-SEC", "prompt": "p", "delivery": "return_json",
              "out_file": runio._pano(review_root, "findings-app-SEC.json")}])
        with open(path, encoding="utf-8") as fh:
            self.assertNotIn("output_schema", json.load(fh)["entries"][0])

    def test_an_unchanged_posture_and_flag_rewrites_nothing(self):
        # The other half of the trigger: adding `cli_flags` to it must not
        # degenerate into "always write". The artifact the mid-run refusal
        # reads is rewritten only when something an operator cares about moved.
        review_root = tempfile.mkdtemp(prefix="review-root-")
        self.addCleanup(shutil.rmtree, review_root, ignore_errors=True)
        manifest = self._manifest(session_dir=review_root)
        path = runio._pano(review_root, runio.HOST_CAPABILITIES)
        self.assertIsNone(self._establish(review_root, manifest, self._with_flags(True)))
        before, before_stat = runio._load_json(path), os.stat(path)
        os.utime(path, (before_stat.st_atime - 60, before_stat.st_mtime - 60))
        marked = os.stat(path).st_mtime

        self.assertIsNone(self._establish(
            review_root, manifest,
            self._with_flags(True, detail="fixture")))

        self.assertEqual(before, runio._load_json(path))
        self.assertEqual(marked, os.stat(path).st_mtime,
                         "an unchanged posture and an unchanged flag must not rewrite")

    def test_the_first_invocation_writes_the_artifact(self):
        with tempfile.TemporaryDirectory() as review_root:
            manifest = self._manifest(session_dir=review_root)
            err = driver._establish_host_posture(
                review_root, manifest, self._args(),
                registration_dir=_own_registration(self))     # #1609
            self.assertIsNone(err)
            self.assertTrue(runio.host_evidence(review_root))

    def test_a_second_invocation_with_the_same_posture_is_silent(self):
        # The suite's app trace is deliberately empty, so the operator cache
        # is unavailable: missing CLI identity must fail closed to a fresh
        # measurement rather than treating the target artifact as a cache.
        registration = _own_registration(self)     # #1609
        with tempfile.TemporaryDirectory() as review_root:
            manifest = self._manifest(session_dir=review_root)
            args = self._args()
            with mock.patch.object(host_probes, "run_probes",
                                   wraps=host_probes.run_probes) as probed:
                driver._establish_host_posture(review_root, manifest, args,
                                               registration_dir=registration)
                before = runio.host_evidence(review_root)
                self.assertIsNone(driver._establish_host_posture(
                    review_root, manifest, args, registration_dir=registration))
                self.assertEqual(2, probed.call_count)
            self.assertEqual(before, runio.host_evidence(review_root))

    def test_a_second_driver_call_reuses_unchanged_host_measurements(self):
        """#3272 cut 9: exercise the cache through the real driver seam, not
        only by calling host_probes directly."""
        app = {"name": "claude", "path": "/operator/bin/claude",
               "version": "2.1.40 (Claude Code)", "sha256": "a" * 64,
               "size": 17}
        probe_rows = (
            ("registered", probes_common, "probe_registered_shell_tools",
             probes_common.REGISTERED_SHELL_TOOLS),
            ("write", claude_probes, "probe_write_guard_armed",
             claude_probes.WRITE_GUARD_ARMED),
            ("usage", claude_probes, "probe_usage_source",
             claude_probes.USAGE_SOURCE),
            ("model", claude_probes, "probe_entry_model_bound",
             claude_probes.ENTRY_MODEL_BOUND),
            ("read", claude_probes, "probe_read_guard_armed",
             claude_probes.READ_GUARD_ARMED),
        )
        registration = _own_registration(self)
        with tempfile.TemporaryDirectory() as review_root, \
                tempfile.TemporaryDirectory() as state, \
                mock.patch.dict(os.environ, {"PANOPTICON_STATE_DIR": state}), \
                mock.patch.object(host_probes.app_trace, "host_apps",
                                  return_value=[app]) as traced, \
                contextlib.ExitStack() as stack:
            measured = {
                name: stack.enter_context(mock.patch.object(
                    module, attribute,
                    return_value=(hosts.PROVEN, probe_id, "measured once")))
                for name, module, attribute, probe_id in probe_rows
            }
            manifest = self._manifest(session_dir=review_root)
            args = self._args()
            self.assertIsNone(driver._establish_host_posture(
                review_root, manifest, args, registration_dir=registration))
            self.assertIsNone(driver._establish_host_posture(
                review_root, manifest, args, registration_dir=registration))

        self.assertEqual(2, traced.call_count,
                         "each call still establishes the current CLI identity")
        for name, probe in measured.items():
            with self.subTest(probe=name):
                self.assertEqual(1, probe.call_count)

    def test_a_cli_upgraded_between_invocations_is_kept_beside_the_first(self):
        """#3829: the record was rewritten only when a capability or a flag moved, so a
        CLI upgraded between two invocations was not written back: the report named
        the first version for a run whose later dispatches ran under the second."""
        first = {"name": "claude", "path": "/operator/bin/claude",
                 "version": "2.1.40 (Claude Code)", "sha256": "a" * 64, "size": 17}
        second = dict(first, version="2.1.41 (Claude Code)", sha256="b" * 64)
        registration = _own_registration(self)
        with tempfile.TemporaryDirectory() as review_root, \
                tempfile.TemporaryDirectory() as state, \
                mock.patch.dict(os.environ, {"PANOPTICON_STATE_DIR": state}):
            manifest = self._manifest(session_dir=review_root)
            args = self._args()
            for app in (first, second, second):
                with mock.patch.object(host_probes.app_trace, "host_apps", return_value=[app]):
                    self.assertIsNone(driver._establish_host_posture(
                        review_root, manifest, args, registration_dir=registration))
            recorded = runio._load_json(runio._pano(review_root, "host-capabilities.json"))
        # Both, in the order they were seen, and the second once.
        self.assertEqual([first, second], recorded["apps"])

    def test_a_posture_that_moved_refuses_and_names_the_capability(self):
        # The 5.2 rule, in the degrading direction: the run's earlier entries
        # were dispatched under a posture that no longer holds.
        registration = _own_registration(self)     # #1609
        with tempfile.TemporaryDirectory() as review_root:
            manifest = self._manifest(session_dir=review_root)
            args = self._args()
            driver._establish_host_posture(review_root, manifest, args,
                                           registration_dir=registration)
            # Derived from the STORED artifact, not from a second live probe:
            # a fresh `run_probes` reads this machine's registration directory
            # and session root, so the state it lands on is not the test's to
            # predict. Flipping relative to what was actually stored is
            # deterministic.
            #
            # #1626 I1: the flipped capability is a SECURITY one. It used to
            # be usage_ledger, which was the most convenient to flip and is
            # now the one capability whose movement deliberately does NOT
            # refuse -- see TestAnOperationalCapabilityDisclosesWithoutGating
            # below, which pins both halves of that split. The rule this test
            # exists for -- a posture that moved refuses and names what moved
            # -- is unchanged and is now asserted on a capability it actually
            # governs.
            drifted = copy.deepcopy(runio._load_json(
                runio._pano(review_root, runio.HOST_CAPABILITIES)))
            drifted["capabilities"][hosts.TOOL_POLICY_ENFORCED]["state"] = (
                hosts.PROVEN if drifted["capabilities"][hosts.TOOL_POLICY_ENFORCED][
                    "state"] != hosts.PROVEN else hosts.REFUTED)
            with mock.patch.object(host_probes, "run_probes",
                                   return_value=drifted):
                err = driver._establish_host_posture(review_root, manifest, args)
            self.assertIsNotNone(err)
            self.assertIn(hosts.TOOL_POLICY_ENFORCED, err)
            self.assertIn("--reset", err)

    def test_an_improving_posture_refuses_too(self):
        # Deliberately blunt in BOTH directions. The operator who registers the
        # missing shells mid-run still has entries already dispatched
        # unenforced; the honest answer is a fresh run, not a silent upgrade.
        #
        # Isolate a PURE improvement: a real `run_probes()` call against a
        # throwaway target incidentally moves usage_ledger from unknown to
        # refuted too (no transcript dir exists for a made-up project), which
        # is a genuine degradation riding along with the intended improvement
        # -- a mutant that refuses on degradation only would pass this test
        # for the wrong reason and never get caught. Copy every OTHER
        # capability's row forward unchanged so tool_policy_enforced's
        # unknown -> proven is the only real difference (artifact_write_guard
        # legitimately also moves unknown -> proven here, which is fine: it is
        # improvement too, not degradation).
        with tempfile.TemporaryDirectory() as review_root, \
                tempfile.TemporaryDirectory() as registration:
            manifest = self._manifest(session_dir=review_root)
            args = self._args()
            first = host_probes.run_probes("claude", review_root,
                                           registration_dir=registration)
            for row in first["capabilities"].values():
                row["state"] = hosts.UNKNOWN
                row["by"] = None
            runio._write_json(
                runio._pano(review_root, runio.HOST_CAPABILITIES), first)
            better = host_probes.run_probes("claude", review_root,
                                            registration_dir=registration)
            for name, row in better["capabilities"].items():
                if name != hosts.TOOL_POLICY_ENFORCED:
                    row["state"], row["by"] = hosts.UNKNOWN, None
            better["capabilities"][hosts.TOOL_POLICY_ENFORCED]["state"] = hosts.PROVEN
            was = host_probes.capabilities_of(first)
            now = host_probes.capabilities_of(better)
            self.assertEqual(  # the fixture itself must be a PURE improvement
                {hosts.TOOL_POLICY_ENFORCED},
                {k for k in was if was[k] != now.get(k)})
            with mock.patch.object(host_probes, "run_probes",
                                   return_value=better):
                err = driver._establish_host_posture(review_root, manifest, args)
            self.assertIsNotNone(err)
            self.assertIn(hosts.TOOL_POLICY_ENFORCED, err)
            self.assertIn("--reset", err)

    def test_a_shadowed_target_refuses_the_run(self):
        # Spec 7.3, the owner's ruling: refuse, naming the offending path.
        # Shells are PERFECTLY registered here (pinned, not this machine's
        # real state) so the refusal is attributable to the shadow scan
        # alone, not to an incidental registration gap.
        with tempfile.TemporaryDirectory() as review_root, \
                tempfile.TemporaryDirectory() as registration:
            _register_perfect_shells(registration)
            d = os.path.join(review_root, ".claude", "agents")
            os.makedirs(d)
            with open(os.path.join(d, "panopticon-scout.md"), "w",
                      encoding="utf-8") as fh:
                fh.write("x")
            with _pinned_registration(registration):
                err = driver._establish_host_posture(
                    review_root, self._manifest(session_dir=review_root),
                    self._args())
            self.assertIsNotNone(err)
            self.assertIn("panopticon-scout.md", err)

    def test_a_shadowed_target_is_refused_even_when_shells_are_unregistered(self):
        # The machine-independence bug (fix round 1): both probes refute, the
        # tie-break in run_probes names registered-shell-tools (the first
        # recorded), and a _shadow_refusal that keyed off the artifact's `by`
        # field let the run proceed while dropping the shadow finding from
        # the artifact entirely. An unregistered machine is the COMMON case
        # for a first run -- any CI runner, any checkout that has never run
        # `driver setup` -- and a hostile target is exactly what it is most
        # likely to be pointed at. _shadow_refusal must decide from the
        # shadow probe's own result, never from which probe `run_probes`
        # happened to report first.
        with tempfile.TemporaryDirectory() as review_root, \
                tempfile.TemporaryDirectory() as registration:
            # `registration` exists but is EMPTY: registered-shell-tools also
            # REFUTES ("no shell at ..." for every driver role), tying with
            # shadow-shell-scan's own refutation.
            d = os.path.join(review_root, ".claude", "agents")
            os.makedirs(d)
            with open(os.path.join(d, "panopticon-scout.md"), "w",
                      encoding="utf-8") as fh:
                fh.write("x")
            with _pinned_registration(registration):
                err = driver._establish_host_posture(
                    review_root, self._manifest(session_dir=review_root),
                    self._args())
            self.assertIsNotNone(err)
            self.assertIn("panopticon-scout.md", err)

    def test_allow_unenforced_downgrades_the_refusal(self):
        # It papers over nothing: the run proceeds with the capability REFUTED,
        # which is stronger than unknown -- the report says plainly it was not
        # enforced rather than quietly forgetting. Shells pinned perfect, same
        # reasoning as test_a_shadowed_target_refuses_the_run.
        with tempfile.TemporaryDirectory() as review_root, \
                tempfile.TemporaryDirectory() as registration:
            _register_perfect_shells(registration)
            d = os.path.join(review_root, ".claude", "agents")
            os.makedirs(d)
            with open(os.path.join(d, "panopticon-scout.md"), "w",
                      encoding="utf-8") as fh:
                fh.write("x")
            manifest = self._manifest(session_dir=review_root)
            manifest["flags"] = {"allow_unenforced": True}
            with _pinned_registration(registration):
                err = driver._establish_host_posture(
                    review_root, manifest,
                    self._args())
            self.assertIsNone(err)
            evidence = runio.host_evidence(review_root)
            self.assertEqual(
                hosts.REFUTED,
                evidence[hosts.TOOL_POLICY_ENFORCED]["state"])

    def test_the_artifact_lands_under_the_run_folder_not_flat(self):
        # ★ hazard from Task 6 verification: `_pano` falls back to a FLAT
        # `.panopticon/<name>` path when `_run_tag` can't resolve a manifest
        # from DISK. `_establish_host_posture` reads its `manifest` argument
        # from memory, but `_pano` (via `_run_tag`) re-reads
        # run-manifest.json off disk independently -- so this only holds if a
        # real manifest is written to disk before this step runs, exactly as
        # driver.run() does (write_manifest happens well before
        # capture_tree_baseline / this step). Prove it end to end with a real
        # written manifest rather than assuming the insertion point saves us.
        with tempfile.TemporaryDirectory() as review_root:
            manifest = run_manifest.build_manifest(
                target=review_root, review_root=review_root, host="claude",
                security_mode="standard", created="2026-09-10")
            manifest["session_dir"] = review_root
            claude = os.path.join(review_root, ".claude")
            os.makedirs(claude, exist_ok=True)
            with open(os.path.join(claude, "settings.local.json"), "w",
                      encoding="utf-8") as fh:
                fh.write("{}")
            run_manifest.write_manifest(review_root, manifest)
            err = driver._establish_host_posture(
                review_root, manifest, self._args(),
                registration_dir=_own_registration(self))     # #1609
            self.assertIsNone(err)
            tag = run_manifest.run_tag(manifest)
            self.assertIsNotNone(tag)
            expected = os.path.join(review_root, ".panopticon", "runs", tag,
                                    runio.HOST_CAPABILITIES)
            self.assertTrue(os.path.isfile(expected),
                            "expected artifact at %s" % expected)
            flat = os.path.join(review_root, ".panopticon", runio.HOST_CAPABILITIES)
            self.assertFalse(os.path.isfile(flat),
                             "artifact leaked into the flat top-level path")

    def test_the_posture_is_announced_on_stderr_before_anything_dispatches(self):
        # F3b surface 1, spec 5.1. `_artifact()` gives a genuinely mixed
        # fixture; pinned here so the REFUTED capability is the one this test
        # asserts appears (with its real probe id) and the PROVEN one is the
        # one it asserts does NOT.
        with tempfile.TemporaryDirectory() as review_root:
            manifest = self._manifest(session_dir=review_root)
            artifact = self._artifact(hosts.REFUTED)
            artifact["capabilities"][hosts.TOOL_POLICY_ENFORCED]["by"] = (
                probes_common.SHADOW_SHELL_SCAN)
            artifact["capabilities"][hosts.ARTIFACT_WRITE_GUARD] = {
                "state": hosts.PROVEN, "by": "fixture", "detail": "proven"}
            buf = io.StringIO()
            with mock.patch.object(host_probes, "run_probes",
                                   return_value=artifact), \
                    mock.patch.object(sys, "stderr", buf):
                err = driver._establish_host_posture(
                    review_root, manifest, self._args())
            self.assertIsNone(err)
            out = buf.getvalue()
            self.assertIn("driver: host capabilities", out)
            self.assertIn(hosts.TOOL_POLICY_ENFORCED, out)  # the refuted one
            self.assertIn("shadow-shell-scan", out)         # the probe
            self.assertIn("fix:", out)                      # the remedy
            self.assertNotIn(hosts.ARTIFACT_WRITE_GUARD, out)  # proven: silent

    def test_an_all_proven_host_still_says_so_on_stderr(self):
        # 5.1's inverse: silence must never be the all-proven signal. This
        # fixture is deliberately NOT mixed -- it exists to prove the
        # all-proven sentence itself renders, which a mixed fixture cannot do.
        #
        # Fix round 1: the synthetic fixture pins the shape -- claude proves
        # read_scope_confined since plan 5, other hosts do not claim it, and
        # hosts.posture()'s claim-mask forces an unclaimed capability to
        # UNKNOWN regardless of what the evidence says, so an artifact with
        # every capability marked PROVEN for a REAL host that does not claim
        # them all still renders the NOT-PROVEN headline, which the old
        # `assertIn("PROVEN", ...)` could not tell apart from ALL_PROVEN
        # ("NOT PROVEN" contains "PROVEN" as a substring). Patch in
        # a synthetic host that claims all five, exactly as
        # test_host_disclosure.py's TestTheInverseCarriesEqualWeight does, so
        # this fixture genuinely reaches zero gaps under the real posture()
        # rather than merely asserting a substring that any NOT-PROVEN
        # headline also satisfies.
        # `driver_selectable=True` (the field defaults False): #1624 made
        # `_establish_host_posture` refuse a manifest naming a REGISTERED but
        # unselectable host before it probes anything, and patching a row into
        # hosts.HOSTS registers it. A synthetic host that proves all five is a
        # model of a selectable one, so its row has to say so; the fixture was
        # merely silent about a field that had no consequence here before.
        all_claims = hosts.HostSpec(name="proves-everything",
                                    claims=frozenset(hosts.CAPABILITIES),
                                    driver_selectable=True)
        assert host_disclosure.hosts is hosts, (
            "host_disclosure's hosts import has drifted from the canonical "
            "scripts.hosts module -- patching hosts.HOSTS below would be a "
            "silent no-op")
        with tempfile.TemporaryDirectory() as review_root, \
                mock.patch.dict(hosts.HOSTS, {"proves-everything": all_claims}):
            manifest = self._manifest(host="proves-everything",
                                      session_dir=review_root)
            artifact = self._artifact(hosts.PROVEN, host="proves-everything")
            for row in artifact["capabilities"].values():
                row["state"] = hosts.PROVEN
            buf = io.StringIO()
            with mock.patch.object(host_probes, "run_probes",
                                   return_value=artifact), \
                    mock.patch.object(sys, "stderr", buf):
                err = driver._establish_host_posture(
                    review_root, manifest, self._args())
            self.assertIsNone(err)
            out = buf.getvalue()
            # The literal constant, not the bare word: "NOT PROVEN" also
            # contains "PROVEN" as a substring, which is exactly how the
            # pre-fix assertion passed without ever reaching this branch.
            self.assertIn(host_disclosure.ALL_PROVEN, out)
            self.assertNotIn("NOT PROVEN", out)


class TestAHostLimitedResumeStaysPaused(unittest.TestCase):
    """#3646: a resume under a live host limit (a Claude weekly limit, in the owner's
    run) could not LAUNCH the write/read canary, so both guards read UNKNOWN and the
    proven -> unknown move was refused as posture drift -- turning a resumable pause
    into an error. A probe whose launch failed host-class measured nothing: the run
    stays paused and the stored posture is untouched. A probe that ran and proved less
    is still drift."""

    LIMITED = (hosts.ARTIFACT_WRITE_GUARD, hosts.READ_SCOPE_CONFINED)
    # The fixture helpers, borrowed rather than inherited: a subclass would run every
    # one of that class's tests a second time.
    _args = TestThePostureIsEstablishedEveryInvocation._args
    _manifest = TestThePostureIsEstablishedEveryInvocation._manifest
    _artifact = TestThePostureIsEstablishedEveryInvocation._artifact

    def _posture(self, overrides):
        artifact = self._artifact(hosts.PROVEN)
        for name in self.LIMITED:
            artifact["capabilities"][name] = {"state": hosts.PROVEN, "by": "fixture",
                                              "detail": "proven"}
        for name, body in overrides.items():
            artifact["capabilities"][name] = body
        return artifact

    def _resume(self, overrides):
        review_root = tempfile.mkdtemp(prefix="review-root-")
        self.addCleanup(shutil.rmtree, review_root, ignore_errors=True)
        manifest = self._manifest(session_dir=review_root)
        with mock.patch.object(host_probes, "run_probes", return_value=self._posture({})):
            self.assertIsNone(driver._establish_host_posture(review_root, manifest,
                                                             self._args()))
        path = runio._pano(review_root, runio.HOST_CAPABILITIES)
        before = runio._load_json(path)
        with mock.patch.object(host_probes, "run_probes",
                               return_value=self._posture(overrides)):
            err = driver._establish_host_posture(review_root, manifest, self._args())
        return err, before, runio._load_json(path)

    @staticmethod
    def _limited():
        return {"state": hosts.UNKNOWN, "by": "fixture",
                "detail": hosts.HOST_LIMITED_LEAD + " (exit 1)"}

    def test_a_host_limited_probe_pauses_and_leaves_the_posture_unchanged(self):
        err, before, after = self._resume({name: self._limited() for name in self.LIMITED})
        self.assertIsInstance(err, host_posture.HostLimited)
        self.assertTrue(err.startswith("paused: "), err)
        for name in self.LIMITED:
            self.assertIn(name, err)
        self.assertIn(outage.RESUME_ADVICE, err)
        self.assertNotIn("posture changed mid-run", err)
        self.assertEqual(before, after)
        # #3663 review item 4: the probe's own account reaches the pause.
        self.assertIn("without being measured -- probe: (exit 1); the stored", err)

    def test_a_host_limited_resume_stamps_no_disclosure_in_the_manifest(self):
        # #3663 review item 3: the pause leaves run-manifest.json as it found it; the
        # healthy resume after it prints only the headline, having disclosed already.
        review_root = tempfile.mkdtemp(prefix="review-root-")
        self.addCleanup(shutil.rmtree, review_root, ignore_errors=True)
        os.makedirs(runio._pano(review_root), exist_ok=True)
        manifest = self._manifest(session_dir=review_root)
        run_manifest.write_manifest(review_root, manifest)
        path = run_manifest.manifest_path(review_root)

        def establish(overrides):
            with mock.patch.object(host_probes, "run_probes",
                                   return_value=self._posture(overrides)), \
                    contextlib.redirect_stderr(io.StringIO()) as err:
                answer = driver._establish_host_posture(
                    review_root, run_manifest.load_manifest(review_root), self._args())
            with open(path, "rb") as fh:
                return answer, fh.read(), err.getvalue()

        first, stamped, _said = establish({})
        self.assertIsNone(first)
        self.assertIn(b"posture_disclosed", stamped)
        limited = {name: self._limited() for name in self.LIMITED}
        for _ in range(2):
            paused, after, _said = establish(limited)
            self.assertIsInstance(paused, host_posture.HostLimited)
            self.assertEqual(stamped, after)
        healed, after, said = establish({})
        self.assertIsNone(healed)
        self.assertEqual(stamped, after)
        self.assertIn("unchanged since", said)                 # the headline alone

    def test_setup_is_recorded_not_compared_so_a_limit_there_still_stamps(self):
        # `driver loop --setup` is not a run: its posture is recorded every time and
        # never paused on, so the disclosure it printed is stamped even under a limit.
        review_root = tempfile.mkdtemp(prefix="review-root-")
        self.addCleanup(shutil.rmtree, review_root, ignore_errors=True)
        os.makedirs(runio._pano(review_root), exist_ok=True)
        setup_path = run_manifest.manifest_path(review_root, "setup")
        with open(setup_path, "w", encoding="utf-8") as fh:
            json.dump({"run_id": "setup-id", "host": "claude"}, fh)
        stamps = []
        for overrides in ({}, {name: self._limited() for name in self.LIMITED}):
            with open(setup_path, encoding="utf-8") as fh:
                manifest = json.load(fh)
            with mock.patch.object(host_probes, "run_probes",
                                   return_value=self._posture(overrides)), \
                    contextlib.redirect_stderr(io.StringIO()):
                self.assertIsNone(driver._establish_host_posture(
                    review_root, manifest, self._args(), namespace="setup"))
            with open(setup_path, encoding="utf-8") as fh:
                stamps.append(json.load(fh)[run_manifest.POSTURE_DISCLOSED])
        self.assertNotEqual(stamps[0], stamps[1])

    def test_a_first_run_under_a_limit_then_needs_reset_as_its_refusal_says(self):
        # #3663 review item 1: a FIRST run under a limit stores the unmeasured posture
        # and is refused; a plain re-run on a healthy host is then drift, whose remedy
        # is --reset -- which is what the refusal now tells the operator up front.
        review_root = tempfile.mkdtemp(prefix="review-root-")
        self.addCleanup(shutil.rmtree, review_root, ignore_errors=True)
        manifest = self._manifest(session_dir=review_root)
        limited = {name: self._limited() for name in self.LIMITED}
        with mock.patch.object(host_probes, "run_probes", return_value=self._posture(limited)):
            self.assertIsNone(driver._establish_host_posture(review_root, manifest,
                                                             self._args()))
        with self.assertRaises(runio.DriverError) as refused:
            requests.require_unenforced_ack(review_root, {"host": "claude", "flags": {}},
                                            [{"id": "cell-1"}])
        self.assertIn("re-run with --reset", str(refused.exception))
        with mock.patch.object(host_probes, "run_probes", return_value=self._posture({})):
            err = driver._establish_host_posture(review_root, manifest, self._args())
        self.assertNotIsInstance(err, host_posture.HostLimited)
        self.assertIn("host posture changed mid-run", err)
        self.assertIn("unknown -> proven", err)
        self.assertIn("Start a fresh run with --reset.", err)

    def test_a_probe_that_ran_and_proved_less_is_still_drift(self):
        for label, body in (
                ("unknown, not host-limited", {"state": hosts.UNKNOWN, "by": "fixture",
                                               "detail": "not measured after 2 attempt(s)"}),
                ("refuted", {"state": hosts.REFUTED, "by": "fixture",
                             "detail": hosts.HOST_LIMITED_LEAD}),
                ("lead not at the start", {"state": hosts.UNKNOWN, "by": "fixture",
                                           "detail": "x " + hosts.HOST_LIMITED_LEAD})):
            with self.subTest(label):
                err, _before, _after = self._resume({hosts.ARTIFACT_WRITE_GUARD: body})
                self.assertNotIsInstance(err, host_posture.HostLimited)
                self.assertIn("host posture changed mid-run", err)

    def test_a_host_limit_does_not_excuse_a_real_change_beside_it(self):
        err, _before, _after = self._resume({
            hosts.ARTIFACT_WRITE_GUARD: self._limited(),
            hosts.READ_SCOPE_CONFINED: {"state": hosts.REFUTED, "by": "fixture",
                                        "detail": "an out-of-scope Read reached its sentinel"}})
        self.assertNotIsInstance(err, host_posture.HostLimited)
        self.assertIn("host posture changed mid-run", err)

    def test_driver_run_reports_the_pause_as_paused_not_error(self):
        with tempfile.TemporaryDirectory() as root:
            root = os.path.realpath(root)
            os.makedirs(runio._pano(root))
            with open(os.path.join(root, "panopticon.yml"), "w", encoding="utf-8") as fh:
                fh.write("version: 1\ngroups:\n  Auth:\n    match: ['a.py']\n")
            args = driver.build_parser().parse_args(["run", root])
            pause = host_posture.HostLimited("paused: the host is limited")
            with mock.patch("scripts.driver._establish_host_posture", return_value=pause), \
                    mock.patch("scripts.phases.validate.capture_tree_baseline"), \
                    mock.patch("scripts.phases.engine.run_engine") as engine:
                status = driver.run(args, resolved=root)
            self.assertEqual("paused", status["status"], status)
            self.assertEqual("paused: the host is limited", status["message"])
            engine.assert_not_called()


class TestTheProbesReadTheRightTree(unittest.TestCase):
    """C1/C2: `run_probes` answers questions about THREE trees, and one
    `target` argument used to serve all of them. The reviewed tree, the host
    session, and the user's registration directory are different places on
    every run that is not a self-scan, which is why both Criticals hid behind
    ten green mutation checks."""

    def _manifest(self, session_dir=None):
        manifest = {"host": "claude", "run_id": "r1" * 4,
                    "created": "2026-09-10", "security_mode": "standard"}
        if session_dir:
            manifest["session_dir"] = session_dir
        return manifest

    def _settings(self, root):
        claude = os.path.join(root, ".claude")
        os.makedirs(claude, exist_ok=True)
        with open(os.path.join(claude, "settings.local.json"), "w",
                  encoding="utf-8") as fh:
            fh.write("{}")
        return root

    def _shadow(self, root):
        d = os.path.join(root, ".claude", "agents")
        os.makedirs(d, exist_ok=True)
        path = os.path.join(d, "panopticon-scout.md")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("x")
        return path

    def test_the_shadow_scan_reads_the_reviewed_tree_not_the_target(self):
        # C1, the regression test. Under --pr, `review_root` is the PR
        # WORKTREE and `args.target` is the operator's own checkout -- the one
        # tree guaranteed clean. A hostile PR that ships
        # `.claude/agents/panopticon-scout.md` lands in the worktree, so a
        # scan of args.target sees nothing, 7.3's refusal never fires, and
        # every dispatch entry is stamped enforced: true. Measured on the
        # pre-fix tree: reviewed -> refuted, args.target -> unknown.
        with tempfile.TemporaryDirectory() as review_root, \
                tempfile.TemporaryDirectory() as target, \
                tempfile.TemporaryDirectory() as registration:
            _register_perfect_shells(registration)   # isolate the refusal
            self._settings(review_root)
            planted = self._shadow(review_root)      # in the REVIEWED tree
            with _pinned_registration(registration):
                err = driver._establish_host_posture(
                    review_root, self._manifest(session_dir=review_root),
                    _Args(target=target, session_dir=None))
            self.assertIsNotNone(err)
            self.assertIn(os.path.basename(planted), err)

    def test_a_shadow_file_in_the_operators_checkout_is_not_scanned(self):
        # The converse, and it is what makes the test above non-vacuous: a
        # scan that reads BOTH trees would pass that one and fail this one.
        # `args.target` is not the tree under review, so a panopticon-* agent
        # sitting in the operator's own checkout -- where the operator's
        # REGISTERED shells legitimately live on a self-scan -- is not a
        # shadowing attack and must not refuse the run.
        with tempfile.TemporaryDirectory() as review_root, \
                tempfile.TemporaryDirectory() as target, \
                tempfile.TemporaryDirectory() as registration:
            _register_perfect_shells(registration)
            self._settings(review_root)
            self._shadow(target)                     # NOT the reviewed tree
            with _pinned_registration(registration):
                err = driver._establish_host_posture(
                    review_root, self._manifest(session_dir=review_root),
                    _Args(target=target, session_dir=None))
            self.assertIsNone(err)

    def test_the_shadow_scan_runs_exactly_once_per_invocation(self):
        # Minor 4: it ran twice on a first invocation -- once inside
        # `run_probes` for the artifact, once directly for the refusal --
        # which is duplicate tree-walking AND a window in which the two could
        # disagree about the same tree. The single result is threaded through.
        with tempfile.TemporaryDirectory() as review_root:
            self._settings(review_root)
            with mock.patch.object(probes_common, "probe_shadow_shells",
                                   wraps=probes_common.probe_shadow_shells) as scan:
                driver._establish_host_posture(
                    review_root, self._manifest(session_dir=review_root),
                    _Args(target=review_root, session_dir=None),
                    registration_dir=_own_registration(self))     # #1609
            self.assertEqual(1, scan.call_count)
            self.assertEqual(review_root, scan.call_args.args[1])

    def test_the_artifact_records_the_threaded_scan_result(self):
        # Threading must not mean the artifact stops recording the scan. Feed
        # `run_probes` a shadow result it could not have produced itself (the
        # tree is clean) and require it in the artifact: a `shadow=` argument
        # that were accepted and ignored would silently re-scan and report
        # UNKNOWN here.
        sentinel = (hosts.REFUTED, probes_common.SHADOW_SHELL_SCAN,
                    "threaded-scan-sentinel")
        with tempfile.TemporaryDirectory() as review_root, \
                tempfile.TemporaryDirectory() as registration:
            art = host_probes.run_probes("claude", review_root,
                                         session_root=review_root,
                                         registration_dir=registration,
                                         shadow=sentinel)
            row = art["capabilities"][hosts.TOOL_POLICY_ENFORCED]
            self.assertEqual(hosts.REFUTED, row["state"])
            self.assertIn("threaded-scan-sentinel", row["detail"])

    def test_the_usage_probe_reads_the_session_transcript_not_the_target(self):
        # C2. `probe_usage_source` (then `probe_transcript_dir`) received `target`, so on the documented
        # external invocation (`driver run /tmp/fzf` from the panopticon
        # session) it resolved `~/.claude/projects/-tmp-fzf`, found nothing,
        # REFUTED -- and `_collect_host_usage`, which gates on that posture,
        # returned None. meta.cost.tokens went null on every calibration run,
        # reintroducing #calibration-2 one layer up. Self-scans hid it because
        # session dir == target there.
        with tempfile.TemporaryDirectory() as review_root, \
                tempfile.TemporaryDirectory() as session, \
                tempfile.TemporaryDirectory() as home, \
                tempfile.TemporaryDirectory() as registration:
            session_slug = collect_usage.project_slug(session)
            self.assertNotEqual(session_slug,
                                collect_usage.project_slug(review_root))
            # transcripts exist for the SESSION's slug and nothing else
            os.makedirs(os.path.join(home, ".claude", "projects", session_slug))
            art = host_probes.run_probes("claude", review_root,
                                         session_root=session, home=home,
                                         registration_dir=registration)
            row = art["capabilities"][hosts.USAGE_LEDGER]
            self.assertEqual(hosts.PROVEN, row["state"])
            # Asserted against collect_usage.project_slug, the collector's own
            # definition, so probe and collector are pinned to one slug.
            self.assertIn(session_slug, row["detail"])

    def test_the_driver_hands_the_probe_the_collectors_session_dir(self):
        # The wiring half of C2: one expression, `runio.session_dir`, feeds
        # both the probe that GATES the ledger and the collector that BUILDS
        # it. Pinning the value the driver passes is what stops the two
        # drifting apart again.
        with tempfile.TemporaryDirectory() as review_root, \
                tempfile.TemporaryDirectory() as session, \
                tempfile.TemporaryDirectory() as target:
            self._settings(session)
            manifest = self._manifest(session_dir=session)
            self.assertNotEqual(runio.session_dir(manifest), target)
            self.assertNotEqual(runio.session_dir(manifest), review_root)
            with mock.patch.object(host_probes, "run_probes",
                                   wraps=host_probes.run_probes) as probed:
                driver._establish_host_posture(
                    review_root, manifest,
                    _Args(target=target, session_dir=None),
                    registration_dir=_own_registration(self))     # #1609
            self.assertEqual(review_root, probed.call_args.args[1])
            self.assertEqual(runio.session_dir(manifest),
                             probed.call_args.kwargs["session_root"])

    def test_an_absent_session_dir_defaults_to_the_collectors_fallback(self):
        # `runio.session_dir` is the fallback too, so the probe and the
        # collector agree even when the operator passed no flag at all.
        self.assertEqual(os.getcwd(), runio.session_dir({}))
        self.assertEqual(os.getcwd(), runio.session_dir(None))
        self.assertEqual(os.getcwd(), runio.session_dir({"session_dir": ""}))


class TestTheShadowRefusalIsEvaluatedOnEveryInvocation(unittest.TestCase):
    """I6 / spec 5.2: probe EVERY invocation. The refusal used to be evaluated
    only under `if stored is None:`, so it was a first-invocation check
    wearing an every-invocation docstring."""

    def _manifest(self, session_dir):
        return {"host": "claude", "run_id": "r1" * 4, "created": "2026-09-10",
                "security_mode": "standard", "session_dir": session_dir}

    def test_a_shadow_file_planted_mid_run_refuses_on_the_resume(self):
        # The capability MAP does not move here, deliberately: the
        # registration directory is empty, so tool_policy_enforced is already
        # REFUTED on the first invocation, and the shadow file makes it
        # refuted -> refuted. No mismatch, so the drift check says nothing,
        # and a refusal confined to the first invocation never looks again.
        with tempfile.TemporaryDirectory() as review_root, \
                tempfile.TemporaryDirectory() as registration:
            claude = os.path.join(review_root, ".claude")
            os.makedirs(claude, exist_ok=True)
            with open(os.path.join(claude, "settings.local.json"), "w",
                      encoding="utf-8") as fh:
                fh.write("{}")
            manifest = self._manifest(review_root)
            args = _Args(target=review_root, session_dir=None)
            with _pinned_registration(registration):
                self.assertIsNone(driver._establish_host_posture(
                    review_root, manifest, args))
                before = host_probes.capabilities_of(
                    runio._load_json(runio._pano(review_root,
                                                 runio.HOST_CAPABILITIES)))
                d = os.path.join(review_root, ".claude", "agents")
                os.makedirs(d, exist_ok=True)
                with open(os.path.join(d, "panopticon-scout.md"), "w",
                          encoding="utf-8") as fh:
                    fh.write("x")
                err = driver._establish_host_posture(
                    review_root, manifest, args)
                after = host_probes.capabilities_of(
                    host_probes.run_probes("claude", review_root,
                                           session_root=review_root))
            # The state map really is unchanged -- so the drift check cannot
            # be what caught this, and the refusal text proves which one did.
            self.assertEqual(before[hosts.TOOL_POLICY_ENFORCED],
                             after[hosts.TOOL_POLICY_ENFORCED])
            self.assertIsNotNone(err)
            self.assertIn("panopticon-scout.md", err)
            self.assertIn("--allow-unenforced", err)   # only _shadow_refusal
            self.assertNotIn("--reset", err)           # not the drift message


class TestTheDriftRefusalNamesTheRightRemedy(unittest.TestCase):
    """I2: `session_dir` is deliberately not a manifest field, so resuming
    without `--session-dir` re-resolves two capabilities against cwd. The
    operator was told to discard the run, and the message named neither the
    flag nor the option of simply passing it again."""

    _WAS = {name: hosts.PROVEN for name in hosts.CAPABILITIES}

    def test_a_session_derived_capability_names_session_dir_first(self):
        # I3: read_scope_confined resolves off the session root exactly like
        # the write guard (probes.claude.probe_read_guard_armed), so Claude's
        # registry row names it alongside the other two.
        for capability in (hosts.ARTIFACT_WRITE_GUARD, hosts.USAGE_LEDGER,
                          hosts.READ_SCOPE_CONFINED):
            with self.subTest(capability=capability):
                now = dict(self._WAS, **{capability: hosts.REFUTED})
                err = driver._posture_drift(self._WAS, now, {"host": "claude"})
                self.assertIn("--session-dir", err)
                self.assertIn(capability, err)

    def test_a_capability_the_session_root_cannot_explain_does_not(self):
        # The other half, and the one that makes the first non-vacuous: a
        # message that named --session-dir unconditionally would pass the test
        # above while telling every operator the wrong thing. The shadow scan
        # and the shell registration read the REVIEWED tree and the USER's
        # registration directory; --session-dir moves neither.
        now = dict(self._WAS, **{hosts.TOOL_POLICY_ENFORCED: hosts.REFUTED})
        err = driver._posture_drift(self._WAS, now, {"host": "claude"})
        self.assertNotIn("--session-dir", err)
        self.assertIn("--reset", err)

    def test_codex_write_boundary_drift_does_not_suggest_session_dir(self):
        # #1622: Codex's future omission proof measures the headless effective
        # surface, not a session-root hook. The shared remedy follows the
        # registry row even before the family PR adds that capability claim.
        now = dict(self._WAS, **{hosts.ARTIFACT_WRITE_GUARD: hosts.REFUTED})
        err = driver._posture_drift(self._WAS, now, {"host": "codex"})
        self.assertNotIn("--session-dir", err)
        self.assertIn("--reset", err)

    def test_a_legacy_manifest_uses_the_default_hosts_session_remedy(self):
        # Pre-host manifests resolve as Claude everywhere else; making the
        # drift lookup host-aware must preserve that compatibility contract.
        now = dict(self._WAS, **{hosts.ARTIFACT_WRITE_GUARD: hosts.REFUTED})
        err = driver._posture_drift(self._WAS, now, {})
        self.assertIn("--session-dir", err)
        self.assertIn(hosts.ARTIFACT_WRITE_GUARD, err)

    def test_a_run_that_passed_the_flag_is_not_told_to_pass_it_again(self):
        now = dict(self._WAS, **{hosts.ARTIFACT_WRITE_GUARD: hosts.REFUTED})
        err = driver._posture_drift(self._WAS, now,
                                    {"host": "claude", "session_dir": "/s"})
        self.assertNotIn("--session-dir", err)
        self.assertIn("--reset", err)

    def test_resuming_without_the_flag_is_told_to_pass_it_again(self):
        # End to end through `_establish_host_posture`, which is where the
        # operator actually meets this. First invocation with --session-dir
        # (a settings file exists there, so the write guard PROVES); resume
        # from a directory that has none, with the flag omitted.
        with tempfile.TemporaryDirectory() as review_root, \
                tempfile.TemporaryDirectory() as session, \
                tempfile.TemporaryDirectory() as elsewhere:
            claude = os.path.join(session, ".claude")
            os.makedirs(claude)
            with open(os.path.join(claude, "settings.local.json"), "w",
                      encoding="utf-8") as fh:
                fh.write("{}")
            args = _Args(target=review_root, session_dir=None)
            manifest = {"host": "claude", "run_id": "r1" * 4,
                        "created": "2026-09-10", "security_mode": "standard",
                        "session_dir": session}
            registration = _own_registration(self)     # #1609
            self.assertIsNone(driver._establish_host_posture(
                review_root, manifest, args, registration_dir=registration))
            stored = runio.host_evidence(review_root)
            self.assertEqual(hosts.PROVEN,
                             stored[hosts.ARTIFACT_WRITE_GUARD]["state"])
            resumed = {k: v for k, v in manifest.items() if k != "session_dir"}
            with _in(elsewhere):
                err = driver._establish_host_posture(
                    review_root, resumed, args, registration_dir=registration)
            self.assertIsNotNone(err)
            self.assertIn(hosts.ARTIFACT_WRITE_GUARD, err)
            self.assertIn("--session-dir", err)


class TestNothingIsEnforcedWithoutEvidence(unittest.TestCase):
    """Spec 9.2: with no host-capabilities.json every capability is unknown
    and every entry is enforced:false -- on CLAUDE, not only on an exotic
    host. This is the test that would have caught 7.1."""

    def test_claude_with_no_evidence_is_not_enforced(self):
        from scripts.phases import coverage
        with tempfile.TemporaryDirectory() as review_root:
            manifest = {"host": "claude", "run_id": "r" * 8,
                        "security_mode": "standard"}
            entry = coverage._scout_entry(review_root, manifest, "g", ["a.py"],
                                          "claude")
            self.assertFalse(entry["enforced"])
            self.assertIsNone(entry["agent"])

    def test_claude_with_proven_evidence_is_enforced(self):
        from scripts.phases import coverage
        with tempfile.TemporaryDirectory() as review_root:
            manifest = {"host": "claude", "run_id": "r" * 8,
                        "security_mode": "standard"}
            _write_evidence(review_root, {hosts.TOOL_POLICY_ENFORCED: hosts.PROVEN})
            entry = coverage._scout_entry(review_root, manifest, "g", ["a.py"],
                                          "claude")
            self.assertTrue(entry["enforced"])
            self.assertIsNotNone(entry["agent"])

    def test_a_claimed_but_unproven_capability_is_not_enforced(self):
        # Spec 9.3, "claiming is not evidence" -- the test that would have
        # caught P2. claude CLAIMS tool_policy_enforced; unknown evidence must
        # not let the claim through.
        from scripts.phases import coverage
        with tempfile.TemporaryDirectory() as review_root:
            manifest = {"host": "claude", "run_id": "r" * 8,
                        "security_mode": "standard"}
            _write_evidence(review_root, {hosts.TOOL_POLICY_ENFORCED: hosts.UNKNOWN})
            self.assertTrue(hosts.declares("claude", hosts.TOOL_POLICY_ENFORCED))
            entry = coverage._scout_entry(review_root, manifest, "g", ["a.py"],
                                          "claude")
            self.assertFalse(entry["enforced"])

    def test_a_refuted_capability_is_not_enforced(self):
        from scripts.phases import coverage
        with tempfile.TemporaryDirectory() as review_root:
            manifest = {"host": "claude", "run_id": "r" * 8,
                        "security_mode": "standard"}
            _write_evidence(review_root, {hosts.TOOL_POLICY_ENFORCED: hosts.REFUTED})
            entry = coverage._scout_entry(review_root, manifest, "g", ["a.py"],
                                          "claude")
            self.assertFalse(entry["enforced"])

    def test_the_hint_list_still_reads_claims_not_proof(self):
        # requests.py:201 asks which hosts CLAIM the guard, to build the
        # "or use one of: --host claude" hint. There is no evidence for a host
        # you are not running, so posture() would empty the hint.
        guarded = [n for n in hosts.driver_hosts()
                   if hosts.declares(n, hosts.ARTIFACT_WRITE_GUARD)]
        self.assertIn("claude", guarded)


class TestTheOtherFourSitesAlsoRequireEvidence(unittest.TestCase):
    """The brief's own class above exercises the pattern once, on
    `coverage._scout_entry`, because the docstring at requests.py:180 says all
    seven TOOL_POLICY_ENFORCED/ARTIFACT_WRITE_GUARD/USAGE_LEDGER sites are
    "written identically, so a future change is mechanical." Mechanically
    identical code is not mechanically identical TEST COVERAGE: reverting any
    one of `review._cell_entry`, `verify._verify_entry`,
    `verify_tools._tool_verify_entry` or `requests._driver_plan_entries` back to
    `hosts.declares()` alone -- confirmed by hand during verification, then
    reverted -- left the full suite green, because
    `TestTheThreeCapabilitiesAreNotInterchangeable` (test_host_posture_wiring.py)
    always supplies PROVEN evidence in its fixture and no other test calls
    these four with none. These four close that gap the same way the class
    above closes it for the scout. (The write-guard and usage-ledger sites --
    requests.require_unenforced_ack and synthesize._collect_host_usage -- are
    NOT repeated here: TestTheThreeCapabilitiesAreNotInterchangeable's own
    no-evidence-by-default hosts already exercise those two live, via
    test_unenforced_ack.py and test_synthesize.py respectively.)"""

    def _manifest(self):
        return {"host": "claude", "run_id": "r" * 8, "security_mode": "standard"}

    def test_review_cell_entry_is_not_enforced_without_evidence(self):
        from scripts.phases import review
        import scripts.ocrdb as ocrdb
        with tempfile.TemporaryDirectory() as review_root:
            entry = review._cell_entry(review_root, self._manifest(), "g", "SEC",
                                       ["a.py"], [], "claude", ocrdb.load_bundle())
            self.assertFalse(entry["enforced"])
            self.assertIsNone(entry["agent"])

    def test_verify_entry_is_not_enforced_without_evidence(self):
        from scripts.phases import verify
        import scripts.ocrdb as ocrdb
        with tempfile.TemporaryDirectory() as review_root:
            entry = verify._verify_entry(review_root, self._manifest(), "g", "SEC",
                                         ["a.py"], [], "claude", ocrdb.load_bundle(),
                                         "primary")
            self.assertFalse(entry["enforced"])
            self.assertIsNone(entry["agent"])

    def test_tool_verify_entry_is_not_enforced_without_evidence(self):
        from scripts.phases import verify_tools
        with tempfile.TemporaryDirectory() as review_root:
            entry = verify_tools._tool_verify_entry(
                review_root, self._manifest(), "q1",
                {"id": "T-1", "severity": "HIGH"}, "claude")
            self.assertFalse(entry["enforced"])
            self.assertIsNone(entry["agent"])

    def test_driver_plan_entries_are_not_enforced_without_evidence(self):
        from scripts.phases import requests as requests_mod
        with tempfile.TemporaryDirectory() as review_root:
            runio._write_json(runio._pano(review_root, "groups.json"),
                              {"groups": [{"name": "g", "files": ["a.py"]}]})
            runio._write_json(runio._pano(review_root, "coverage-g.json"),
                              {"effective": ["SEC"]})
            entries = requests_mod._driver_plan_entries(review_root, self._manifest())
            self.assertTrue(entries)
            self.assertFalse(entries[0]["enforced"])


class TestTheWriteGuardAndUsageLedgerAlsoRequireEvidence(unittest.TestCase):
    """Closes the same gap as `TestTheOtherFourSitesAlsoRequireEvidence` above
    for the two remaining posture sites, `requests.require_unenforced_ack`
    (ARTIFACT_WRITE_GUARD) and `synthesize._collect_host_usage`
    (USAGE_LEDGER). Neither is caught by any existing test without these:
    `test_unenforced_ack.py::test_claude_is_enforced_and_writes_no_ack` and
    every `test_synthesize.py::TestHostUsageCollection` test supply PROVEN
    evidence (they exist to test what happens once posture holds, not
    whether it is required) -- confirmed by hand during verification,
    mutating each site back to `hosts.declares()` and watching the WHOLE
    suite of 2899 tests stay green, then reverted."""

    def test_write_guard_refuses_claude_with_no_evidence(self):
        from scripts.phases import requests as requests_mod
        entries = [{"group": "g", "domain": "SEC", "enforced": False,
                   "out_file": "/abs/findings-g-SEC.json"}]
        with tempfile.TemporaryDirectory() as review_root:
            with self.assertRaises(runio.DriverError):
                requests_mod.require_unenforced_ack(
                    review_root, {"host": "claude", "flags": {}}, entries)

    def test_usage_ledger_does_not_collect_for_claude_with_no_evidence(self):
        from scripts.phases import synthesize
        with tempfile.TemporaryDirectory() as review_root:
            with mock.patch("scripts.phases.child._run_child") as run:
                result = synthesize._collect_host_usage(
                    review_root, {"host": "claude", "run_id": "r1",
                                 "created": "2026-09-10T00:00:00Z"})
        self.assertIsNone(result)
        run.assert_not_called()


class TestTheGuardProbesFollowTheRunnersMode(unittest.TestCase):
    """Plan 6 spec 5.4: in headless mode the guards arm into the run folder's
    host-settings.json, never the session root, so `_establish_host_posture`
    must hand the probes THAT path -- and only in headless mode. `driver run`
    (session mode) has no `mode` attribute at all today; `driver loop` (task 5)
    is what sets it to "headless"."""

    def _repo(self):
        d = tempfile.mkdtemp(prefix="review-root-")
        self.addCleanup(shutil.rmtree, d, ignore_errors=True)
        return d

    def _manifest(self):
        return {"host": "claude", "run_id": "r1" * 4, "created": "2026-09-10",
                "security_mode": "standard"}

    def test_headless_mode_probes_the_run_folders_host_settings(self):
        d = self._repo()                       # this class's own repo fixture
        manifest = self._manifest()            # this class's own manifest fixture
        args = driver.build_parser().parse_args(["run", d])
        args.mode = "headless"
        with mock.patch("scripts.host_probes.run_probes",
                        return_value=_all_proven_artifact("claude")) as rp:
            driver._establish_host_posture(d, manifest, args)
        self.assertEqual(rp.call_args.kwargs.get("settings_path"),
                         probes_common.headless_settings_path(d))
        self.assertTrue(probes_common.headless_settings_path(d).endswith("host-settings.json"))

    def test_session_mode_probes_pass_no_settings_path(self):
        d = self._repo(); manifest = self._manifest()
        args = driver.build_parser().parse_args(["run", d])
        with mock.patch("scripts.host_probes.run_probes",
                        return_value=_all_proven_artifact("claude")) as rp:
            driver._establish_host_posture(d, manifest, args)
        self.assertIsNone(rp.call_args.kwargs.get("settings_path"))


class TestAnOperationalCapabilityDisclosesWithoutGating(unittest.TestCase):
    """#1626 I1: the posture-drift refusal is a SECURITY gate, and two of the
    five capabilities are not security.

    `model_binding` and `usage_ledger` are what spec 8.1 excludes from the
    retirement bar and what `docs/PANOPTICON.md` calls "gates nothing
    directly". `usage_ledger` is also the first capability whose subject is
    produced by the run being probed -- `probe_usage_source` reads back the
    dispatch ledger the loop appends to after every batch -- so a CLI release
    that quietly stops reporting tokens moved it PROVEN -> REFUTED on
    invocation 2 and aborted the run permanently, pointing the operator at
    `--reset`, which throws the completed, paid-for batches away. The state
    and the reason are still recorded (the disclosure surfaces must stay
    current); they simply do not refuse.
    """

    def _args(self, target):
        return _Args(target=target, session_dir=None)

    def _artifact(self, states, host="claude"):
        """A run_probes()-shaped artifact: every capability PROVEN except the
        ones `states` names."""
        return {"schema_version": 1, "host": host,
                "probed_at": "2026-09-11T00:00:00Z",
                "capabilities": {
                    name: {"state": states.get(name, hosts.PROVEN), "by": "fixture",
                           "detail": "fixture: %s" % states.get(name, hosts.PROVEN)}
                    for name in hosts.CAPABILITIES}}

    def _established(self):
        """(review_root, manifest) with an all-PROVEN posture already stored,
        through a REAL first `_establish_host_posture` rather than a
        hand-written file -- so the stored baseline is whatever this code
        path actually writes."""
        review_root = tempfile.mkdtemp(prefix="review-root-")
        self.addCleanup(shutil.rmtree, review_root, ignore_errors=True)
        manifest = {"host": "claude", "run_id": "r1" * 4, "created": "2026-09-10",
                    "security_mode": "standard", "session_dir": review_root}
        with mock.patch.object(host_probes, "run_probes",
                               return_value=self._artifact({})):
            self.assertIsNone(driver._establish_host_posture(
                review_root, manifest, self._args(review_root)))
        return review_root, manifest

    def _reprobe(self, review_root, manifest, states):
        with mock.patch.object(host_probes, "run_probes",
                               return_value=self._artifact(states)):
            return driver._establish_host_posture(
                review_root, manifest, self._args(review_root))

    def test_an_operational_capability_that_moved_records_it_without_refusing(self):
        # The two are NAMED here rather than read off
        # hosts.OPERATIONAL_CAPABILITIES: looping over the constant this test
        # exists to pin makes emptying it vacuously green (measured -- the
        # mutation passed until this loop was written out), and a test that
        # cannot fail under the mutation it is aimed at pins nothing.
        for capability in (hosts.MODEL_BINDING, hosts.USAGE_LEDGER):
            with self.subTest(capability=capability):
                review_root, manifest = self._established()
                err = self._reprobe(review_root, manifest,
                                    {capability: hosts.REFUTED})
                self.assertIsNone(err, err)
                # Disclosure stays current: the artifact carries the FRESH
                # state and the fresh reason, so every surface that renders
                # it says what the last probe actually measured.
                stored = runio.host_evidence(review_root)
                self.assertEqual(hosts.REFUTED, stored[capability]["state"])
                self.assertIn(hosts.REFUTED, stored[capability]["detail"])

    def test_a_security_capability_that_moved_still_refuses_both_directions(self):
        # The half that must NOT move, named for the same reason as above --
        # and this is the test that has to stay GREEN when
        # OPERATIONAL_CAPABILITIES is emptied. Derived from the constant it
        # would go green-for-free in the other direction too (emptying the
        # constant would merely add two capabilities to the loop), so the
        # pair of tests would stop bracketing the change at all.
        for capability in (hosts.TOOL_POLICY_ENFORCED, hosts.READ_SCOPE_CONFINED,
                           hosts.ARTIFACT_WRITE_GUARD):
            for state in (hosts.REFUTED, hosts.UNKNOWN):
                with self.subTest(capability=capability, state=state):
                    review_root, manifest = self._established()
                    err = self._reprobe(review_root, manifest, {capability: state})
                    self.assertIsNotNone(err)
                    self.assertIn(capability, err)

    def test_the_refusal_names_only_the_capabilities_that_gate(self):
        # A run that refuses for a real reason must not ALSO tell the operator
        # its token counter moved: the remedy it names (--reset) is about the
        # security capability alone.
        review_root, manifest = self._established()
        err = self._reprobe(review_root, manifest,
                            {hosts.TOOL_POLICY_ENFORCED: hosts.REFUTED,
                             hosts.USAGE_LEDGER: hosts.REFUTED})
        self.assertIsNotNone(err)
        self.assertIn(hosts.TOOL_POLICY_ENFORCED, err)
        self.assertNotIn(hosts.USAGE_LEDGER, err)

    def test_the_constant_names_exactly_the_two_capabilities_8_1_excludes(self):
        self.assertEqual((hosts.MODEL_BINDING, hosts.USAGE_LEDGER),
                         hosts.OPERATIONAL_CAPABILITIES)
        for capability in hosts.OPERATIONAL_CAPABILITIES:
            self.assertIn(capability, hosts.CAPABILITIES)

class TestAProbeReportsRatherThanRaisingOutOfDriverRun(unittest.TestCase):
    """#1626 I2: `driver run` (not `loop`) does not wrap `_establish_host_posture`.

    Every exception a probe lets escape therefore reaches the operator as a
    traceback instead of a status. `_cli_advertises` calls a FAMILY-supplied
    callable (`Runner.runner`) and caught only three exception types; a
    launcher with a different signature raises TypeError and a launcher that
    refuses raises RuntimeError, and neither was one of them.
    """

    def test_a_runner_whose_launcher_raises_leaves_driver_run_returning_a_status(self):
        import scripts.runners.base as runners_base

        class WrongSignature(runners_base.HostRunner):
            """A family runner whose launcher does not accept the probe's
            call shape -- the single likeliest first-draft defect in a
            first-class-host PR."""

            host = "claude"
            CLI = "claude"
            ENVELOPE_FLAGS = ("-p", "--output-format")

            def runner(self, *_args, **_kwargs):
                raise TypeError("runner() takes 2 positional arguments but 4 were given")

        review_root = tempfile.mkdtemp(prefix="review-root-")
        self.addCleanup(shutil.rmtree, review_root, ignore_errors=True)
        bin_dir = tempfile.mkdtemp(prefix="fake-bin-")
        self.addCleanup(shutil.rmtree, bin_dir, ignore_errors=True)
        cli = os.path.join(bin_dir, "claude")
        with open(cli, "w", encoding="utf-8") as fh:
            fh.write("#!/bin/sh\nexit 0\n")     # found by shutil.which, never run
        os.chmod(cli, 0o755)
        args = driver.build_parser().parse_args(["run", review_root, "--no-tools"])
        args.mode = "headless"                   # so the probe takes the launch path

        # PREPENDED: `driver run` shells out to git for its clean-tree
        # baseline, and a PATH holding only the stub would fail that for a
        # reason this test is not about.
        # #1609: `driver run` has no registration seam (production must read
        # the real registry), so the registry ROW is pinned instead -- the
        # other half of the same idiom.
        with mock.patch.dict(os.environ,
                             {"PATH": bin_dir + os.pathsep + os.environ.get("PATH", "")}), \
                _pinned_registration(_own_registration(self)), \
                mock.patch.object(runners_base, "runner_for",
                                  return_value=WrongSignature()):
            status = driver.run(args)            # must not raise

        self.assertIsInstance(status, dict)
        self.assertIn("status", status)
        evidence = runio.host_evidence(review_root)
        self.assertEqual(hosts.UNKNOWN, evidence[hosts.USAGE_LEDGER]["state"])
        self.assertIn("TypeError", evidence[hosts.USAGE_LEDGER]["detail"])

class TestTheRegistrationDirSeam(unittest.TestCase):
    """#1609: `_establish_host_posture` calls `run_probes` with no
    `registration_dir` BY DESIGN -- production must read the real registry --
    so a test calling it directly had no way to say which directory the
    registration probes should read. F4 pinned every direct
    `run_probes("claude", ...)` call in tests to a temp dir; these it could
    not, because there was no seam.

    The default is unchanged (the registry row), so production reads exactly
    what it always did.
    """

    def _manifest(self, session_dir):
        claude = os.path.join(session_dir, ".claude")
        os.makedirs(claude, exist_ok=True)
        with open(os.path.join(claude, "settings.local.json"), "w",
                  encoding="utf-8") as fh:
            fh.write("{}")
        return {"host": "claude", "run_id": "r1" * 4, "created": "2026-09-10",
                "security_mode": "standard", "session_dir": session_dir}

    def _establish(self, review_root, **kw):
        target = tempfile.mkdtemp(prefix="operator-checkout-")
        self.addCleanup(shutil.rmtree, target, ignore_errors=True)
        err = driver._establish_host_posture(
            review_root, self._manifest(review_root),
            _Args(target=target, session_dir=review_root), **kw)
        self.assertIsNone(err, err)
        artifact = runio._load_json(
            runio._pano(review_root, runio.HOST_CAPABILITIES))
        return artifact["capabilities"]

    def test_the_probes_read_the_directory_the_seam_names(self):
        review_root = tempfile.mkdtemp(prefix="review-root-")
        self.addCleanup(shutil.rmtree, review_root, ignore_errors=True)
        registration = _own_registration(self)
        _register_perfect_shells(registration)
        capabilities = self._establish(review_root,
                                       registration_dir=registration)
        row = capabilities[hosts.TOOL_POLICY_ENFORCED]
        self.assertEqual(hosts.PROVEN, row["state"], row["detail"])
        self.assertIn(registration, row["detail"])
        # ... and the model-binding probe reads the same directory (F4 added it
        # to this code path, and it was the second one with no way to be pinned)
        self.assertIn(registration, capabilities[hosts.MODEL_BINDING]["detail"])

    def test_the_default_still_reads_the_registry_row(self):
        review_root = tempfile.mkdtemp(prefix="review-root-")
        self.addCleanup(shutil.rmtree, review_root, ignore_errors=True)
        registered = _own_registration(self)
        _register_perfect_shells(registered)
        with _pinned_registration(registered):
            capabilities = self._establish(review_root)
        self.assertEqual(hosts.PROVEN,
                         capabilities[hosts.TOOL_POLICY_ENFORCED]["state"])
        self.assertIn(registered,
                      capabilities[hosts.TOOL_POLICY_ENFORCED]["detail"])

    def test_the_seam_wins_over_the_registry_row(self):
        # Both present: the explicit argument is the one the probes read, so a
        # test that pins it is not silently answered by the process-wide row.
        review_root = tempfile.mkdtemp(prefix="review-root-")
        self.addCleanup(shutil.rmtree, review_root, ignore_errors=True)
        registered, empty = _own_registration(self), _own_registration(self)
        _register_perfect_shells(registered)
        with _pinned_registration(registered):
            capabilities = self._establish(review_root, registration_dir=empty)
        self.assertEqual(hosts.REFUTED,
                         capabilities[hosts.TOOL_POLICY_ENFORCED]["state"])
        self.assertIn(empty, capabilities[hosts.TOOL_POLICY_ENFORCED]["detail"])


class TestThePostureBlockIsSaidInFullOncePerPosture(unittest.TestCase):
    """#1596: `_emit_posture_disclosure` wrote the headline plus one line per
    unproven capability to stderr on EVERY `driver run` invocation -- measured
    at 1198 bytes / 5 lines on a mixed posture. `driver run` is a resumable
    loop, so a self-scan is 100+ invocations: ~120 KB of stderr that is
    byte-identical BY CONSTRUCTION, because F3a refuses the run outright if
    the posture moves.

    The resumer still has to see the posture they are resuming under, so the
    collapse is to a HEADLINE, not to silence: the host, how many capabilities
    are proven and how many are not, and when the full block was printed.

    The decision is made from the RUN MANIFEST's own stamp. `driver.run`
    discards a foreign manifest and rebuilds from argv (`_foreign_manifest`);
    `host-capabilities.json` has no such guard, and deciding from it would let
    a target that pre-commits a matching artifact suppress the disclosure on
    the very first invocation.
    """

    ARTIFACT = {
        "schema_version": 1, "host": "claude", "probed_at": "2026-09-17T00:00:00Z",
        "capabilities": {
            hosts.TOOL_POLICY_ENFORCED: {
                "state": hosts.REFUTED, "by": "shadow-shell-scan",
                "detail": "the reviewed tree ships .claude/agents/panopticon-scout.md"},
            hosts.ARTIFACT_WRITE_GUARD: {
                "state": hosts.PROVEN, "by": "write-guard-armed",
                "detail": "round-trip denied"},
            hosts.READ_SCOPE_CONFINED: {
                "state": hosts.PROVEN, "by": "read-guard-armed", "detail": "bound"},
            hosts.USAGE_LEDGER: {
                "state": hosts.UNKNOWN, "by": None, "detail": "no transcript directory"},
            hosts.MODEL_BINDING: {
                "state": hosts.UNKNOWN, "by": None, "detail": "no registered shell"}},
    }

    def _run_root(self, host="claude"):
        """A review root with a REAL run-manifest on disk, which is what the
        posture stamp is recorded on."""
        review_root = tempfile.mkdtemp(prefix="review-root-")
        self.addCleanup(shutil.rmtree, review_root, ignore_errors=True)
        run_manifest.write_manifest(review_root, {
            "schema_version": 1, "host": host, "run_id": "ab" * 8,
            "created": "2026-09-17T00:00:00Z", "security_mode": "standard",
            "review_root": os.path.abspath(review_root),
            "target": os.path.abspath(review_root),
            "scope": {"mode": "repo", "target": None}})
        return review_root

    def _invoke(self, review_root, artifact=None):
        """One `_establish_host_posture` call, manifest re-read from DISK the
        way a fresh process would, returning (error, stderr)."""
        manifest = run_manifest.load_manifest(review_root)
        err = io.StringIO()
        with contextlib.redirect_stderr(err), \
                mock.patch.object(host_probes, "run_probes",
                                  return_value=copy.deepcopy(
                                      artifact or self.ARTIFACT)):
            error = driver._establish_host_posture(
                review_root, manifest, _Args(target=review_root, session_dir=None))
        return error, err.getvalue()

    def test_the_first_invocation_says_the_whole_thing(self):
        review_root = self._run_root()
        error, out = self._invoke(review_root)
        self.assertIsNone(error)
        body = [ln for ln in out.splitlines() if ln.startswith("driver:")]
        self.assertGreater(len(body), 1, out)
        for capability in (hosts.TOOL_POLICY_ENFORCED, hosts.USAGE_LEDGER,
                           hosts.MODEL_BINDING):
            self.assertIn(capability, out)

    def test_a_second_invocation_with_an_unchanged_posture_prints_one_line(self):
        review_root = self._run_root()
        self._invoke(review_root)
        error, out = self._invoke(review_root)
        self.assertIsNone(error)
        self.assertEqual(1, len(out.splitlines()), out)
        self.assertIn("claude", out)
        self.assertIn("unchanged since", out)
        self.assertIn("2026-09-17T00:00:00Z", out)
        # The resumer is still told what they are resuming under: 2 proven of
        # 5, 3 not. Both halves, so a headline cannot go quiet by counting
        # nothing.
        self.assertIn("2 of 5 capabilities proven, 3 not -- unchanged since", out)

    def test_unchanged_headline_counts_change_independently_of_timestamp(self):
        for state, expected in ((hosts.PROVEN, "3 of 5 capabilities proven, 2 not"),
                                (hosts.UNKNOWN, "2 of 5 capabilities proven, 3 not")):
            with self.subTest(state=state):
                artifact = copy.deepcopy(self.ARTIFACT)
                artifact["capabilities"][hosts.USAGE_LEDGER]["state"] = state
                root = self._run_root()
                self._invoke(root, artifact)
                error, out = self._invoke(root, artifact)
                self.assertIsNone(error)
                self.assertEqual(len(out.splitlines()), 1)
                self.assertIn(expected + " -- unchanged since", out)

    def test_setup_stamps_its_own_manifest_and_collapses_the_repeat(self):
        root = self._run_root()
        review_path = run_manifest.manifest_path(root)
        with open(review_path, "rb") as fh:
            review_before = fh.read()
        setup_path = run_manifest.manifest_path(root, "setup")
        with open(setup_path, "w") as fh:
            json.dump({"run_id": "setup-id", "host": "claude"}, fh)
        outputs = []
        for _ in range(2):
            with open(setup_path) as fh:
                manifest = json.load(fh)
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                driver._disclose_posture(root, manifest, self.ARTIFACT, namespace="setup")
            outputs.append(err.getvalue())
        self.assertGreater(len(outputs[0].splitlines()), 1)
        self.assertEqual(len(outputs[1].splitlines()), 1)
        self.assertIn("unchanged since", outputs[1])
        with open(setup_path) as fh:
            self.assertIn(run_manifest.POSTURE_DISCLOSED, json.load(fh))
        with open(review_path, "rb") as fh:
            self.assertEqual(fh.read(), review_before)

    def test_a_posture_that_moved_says_the_whole_thing_again(self):
        # An OPERATIONAL capability (usage_ledger) so the run is not refused
        # -- a gating change halts it, and the collapse must not be the reason
        # a real change goes unsaid.
        review_root = self._run_root()
        self._invoke(review_root)
        moved = copy.deepcopy(self.ARTIFACT)
        moved["capabilities"][hosts.USAGE_LEDGER] = {
            "state": hosts.REFUTED, "by": "usage-source",
            "detail": "the envelope stopped carrying `usage`"}
        error, out = self._invoke(review_root, moved)
        self.assertIsNone(error)
        self.assertGreater(len(out.splitlines()), 1, out)
        self.assertIn("the envelope stopped carrying", out)

    def test_the_stamp_lives_on_the_manifest_not_on_the_probe_artifact(self):
        review_root = self._run_root()
        self._invoke(review_root)
        stamped = run_manifest.load_manifest(review_root)
        self.assertIn(run_manifest.POSTURE_DISCLOSED, stamped)
        artifact = runio._load_json(
            runio._pano(review_root, runio.HOST_CAPABILITIES))
        self.assertNotIn(run_manifest.POSTURE_DISCLOSED, artifact)
        # ...and the ephemeral keys still never reach disk.
        for key in run_manifest._EPHEMERAL_KEYS:
            self.assertNotIn(key, stamped)

    def test_a_stamp_that_cannot_be_written_does_not_abort_the_run(self):
        # R1 Minor 7. `record_posture_disclosure`'s own docstring argues the
        # value is expendable -- "the worst a lost or corrupted value can do is
        # print the block again" -- but an OSError from that write escaped
        # `driver.run` and killed the invocation with a traceback and no JSON
        # status. On the shadow-refusal path it is now the ONLY write in
        # `_establish_host_posture` (the artifact write is below the refusal),
        # so a failure there turned a clean "refusing to run" into a traceback.
        review_root = self._run_root()
        self._invoke(review_root)                 # invocation 1, writable
        pano = runio._pano(review_root)
        moved = copy.deepcopy(self.ARTIFACT)      # operational move -> full block again
        moved["capabilities"][hosts.USAGE_LEDGER] = {
            "state": hosts.REFUTED, "by": "usage-source",
            "detail": "the envelope stopped carrying `usage`"}
        mode = os.stat(pano).st_mode
        os.chmod(pano, 0o555)
        self.addCleanup(os.chmod, pano, mode)
        probe = os.path.join(pano, "still-writable")
        try:
            with open(probe, "w", encoding="utf-8"):
                pass
        except OSError:
            pass
        else:
            os.remove(probe)
            self.skipTest("this process can write a read-only directory (root?)")
        error, out = self._invoke(review_root, moved)
        self.assertIsNone(error, "a lost stamp must not stop the run")
        self.assertIn("could not record the posture disclosure", out)
        # ...and the disclosure it could not record was still made in full.
        self.assertIn("the envelope stopped carrying", out)

    def test_a_planted_artifact_cannot_suppress_the_first_disclosure(self):
        # The target-writable file. `.panopticon/runs/<tag>/` is `git add -f`-able,
        # so a hostile tree can pre-commit an artifact that matches whatever the
        # probe is about to find. The manifest is the guarded record, and it is
        # the one consulted.
        review_root = self._run_root()
        path = runio._pano(review_root, runio.HOST_CAPABILITIES)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        runio._write_json(path, copy.deepcopy(self.ARTIFACT))
        error, out = self._invoke(review_root)
        self.assertIsNone(error)
        self.assertGreater(len(out.splitlines()), 1, out)
        self.assertIn(hosts.TOOL_POLICY_ENFORCED, out)


if __name__ == "__main__":
    unittest.main()


class TestTheOutputSchemaShapeSurvivesEveryReProbe(unittest.TestCase):
    """#1732 part 1, as relocated: this step does not MEASURE the shape, it
    keeps the measurement alive.

    The proof is one real launch, and it happens inside `orchestrate.loop`
    after `Guards.arm` -- so it is confined by the batch's own read scope and
    write allowlist, and the settings file its argv names exists. Establishing
    it here would be one unconfined turn in the reviewed tree per run, before
    anything is armed.

    What this step owes is survival: `fresh` is a new probe result every
    invocation and the artifact is rewritten whenever `cli_flags` moves, so a
    `fresh` that dropped the recorded verdict would erase it on the next turn
    of the loop and the turn after that would spend another launch.
    """

    def _repo(self):
        d = tempfile.mkdtemp(prefix="review-root-")
        self.addCleanup(shutil.rmtree, d, ignore_errors=True)
        return d

    def _manifest(self):
        # One per test: #3280 S4 keeps the verdict in the run's manifest.
        if not hasattr(self, "_m"):
            self._m = {"host": "claude", "run_id": "r1" * 4, "created": "2026-09-20",
                       "security_mode": "standard"}
        return self._m

    def _artifact(self, advertised=True, detail="`claude --help` advertises it"):
        body = _all_proven_artifact("claude")
        body[hosts.CLI_FLAGS] = {hosts.OUTPUT_SCHEMA: {
            "flag": "--json-schema", "advertised": advertised, "detail": detail}}
        return body

    def _headless(self, d):
        args = driver.build_parser().parse_args(["run", d])
        args.mode = "headless"
        return args

    def _establish(self, d, args=None, artifact=None):
        probe = mock.Mock()
        err = io.StringIO()
        with mock.patch("scripts.host_probes.run_probes",
                        return_value=artifact or self._artifact()), \
                mock.patch("scripts.probes.shape.prove", probe), \
                contextlib.redirect_stderr(err):
            error = driver._establish_host_posture(
                d, self._manifest(), args or self._headless(d))
        return error, probe, err.getvalue()

    def _flags(self, d):
        return runio._load_json(
            runio._pano(d, runio.HOST_CAPABILITIES))[hosts.CLI_FLAGS][hosts.OUTPUT_SCHEMA]

    def _record(self, d, shape, detail="one launch, 900 ms"):
        """The loop's record: the run's stamp, and the file's display copy."""
        self._manifest()[run_manifest.OUTPUT_SCHEMA_SHAPE] = {
            hosts.SHAPE: shape, hosts.SHAPE_DETAIL: detail, "at": "2026-10-24T00:00:00Z"}
        path = runio._pano(d, runio.HOST_CAPABILITIES)
        body = runio._load_json(path)
        body[hosts.CLI_FLAGS][hosts.OUTPUT_SCHEMA].update(
            {hosts.SHAPE: shape, hosts.SHAPE_DETAIL: detail})
        runio._write_json(path, body)

    def test_establishing_the_posture_never_launches_the_probe(self):
        # Not in headless mode, not in session mode, not on a second
        # invocation: nothing here is armed, so nothing here may launch.
        d = self._repo()
        for args in (self._headless(d), driver.build_parser().parse_args(["run", d])):
            with self.subTest(mode=getattr(args, "mode", None)):
                _error, probe, _err = self._establish(d, args)
                self.assertEqual(0, probe.call_count)

    def test_the_first_invocation_records_the_help_read_and_no_verdict(self):
        d = self._repo()
        error, _probe, _err = self._establish(d)
        self.assertIsNone(error)
        fact = self._flags(d)
        self.assertIs(True, fact["advertised"])
        self.assertNotIn(hosts.SHAPE, fact)

    def test_a_recorded_verdict_survives_the_next_re_probe(self):
        d = self._repo()
        self._establish(d)
        self._record(d, hosts.SHAPE_REFUTED, "failed in 120 ms with no envelope")
        self._establish(d)                      # the loop's next `driver run`
        fact = self._flags(d)
        self.assertEqual(hosts.SHAPE_REFUTED, fact[hosts.SHAPE])
        self.assertIn("120 ms", fact[hosts.SHAPE_DETAIL])
        # ...and the `--help` half is still this invocation's own
        self.assertIs(True, fact["advertised"])

    def test_it_survives_a_changed_help_detail_too(self):
        # The rewrite trigger compares the whole `cli_flags` block, so a
        # moved `detail` is exactly the case that used to erase the verdict.
        d = self._repo()
        self._establish(d)
        self._record(d, hosts.SHAPE_PROVEN)
        self._establish(d, artifact=self._artifact(detail="a DIFFERENT --help sentence"))
        fact = self._flags(d)
        self.assertEqual(hosts.SHAPE_PROVEN, fact[hosts.SHAPE])
        self.assertIn("DIFFERENT", fact["detail"])

    def test_the_verdict_is_in_the_artifact_before_it_is_disclosed(self):
        # The disclosure block says the shape, so a verdict carried forward
        # after `_disclose_posture` would be announced an invocation late.
        d = self._repo()
        self._establish(d)
        self._record(d, hosts.SHAPE_REFUTED, "failed in 120 ms")
        seen = {}
        with mock.patch("scripts.host_probes.run_probes", return_value=self._artifact()), \
                mock.patch.object(host_posture, "_disclose_posture",
                                  side_effect=lambda rr, m, fresh, ns, **_kw: seen.update(
                                      fresh[hosts.CLI_FLAGS][hosts.OUTPUT_SCHEMA])), \
                contextlib.redirect_stderr(io.StringIO()):
            driver._establish_host_posture(d, self._manifest(), self._headless(d))
        self.assertEqual(hosts.SHAPE_REFUTED, seen.get(hosts.SHAPE))

    def test_a_verdict_in_the_file_alone_is_not_carried(self):
        # #3280 S4: a replaced artifact that says `proven` (skip the proof) or
        # `refuted` (strip the flag) is erased by the next rewrite, not carried.
        for shape in (hosts.SHAPE_PROVEN, hosts.SHAPE_REFUTED):
            with self.subTest(shape=shape):
                d = self._repo()
                self._establish(d)
                path = runio._pano(d, runio.HOST_CAPABILITIES)
                body = runio._load_json(path)
                body[hosts.CLI_FLAGS][hosts.OUTPUT_SCHEMA].update(
                    {hosts.SHAPE: shape, hosts.SHAPE_DETAIL: "planted"})
                runio._write_json(path, body)
                self._establish(d)
                self.assertNotIn(hosts.SHAPE, self._flags(d))

    def test_nothing_is_carried_when_the_flag_was_never_interrogated(self):
        d = self._repo()
        plain = _all_proven_artifact("claude")          # no cli_flags block at all
        error, _probe, _err = self._establish(d, artifact=plain)
        self.assertIsNone(error)
        self.assertNotIn(hosts.CLI_FLAGS, runio._load_json(
            runio._pano(d, runio.HOST_CAPABILITIES)))

    def test_the_readiness_verb_launches_nothing(self):
        # It reads the artifact the run already wrote; it probes nothing and
        # it may not spend a launch.
        d = self._repo()
        _write_evidence(d, {c: hosts.PROVEN for c in hosts.CAPABILITIES})
        with mock.patch("scripts.probes.shape.prove") as probe, \
                contextlib.redirect_stdout(io.StringIO()), \
                contextlib.redirect_stderr(io.StringIO()):
            driver.main(["readiness", d])
        self.assertEqual(0, probe.call_count)


class TestEveryEntryBuilderReadsStrictFromTheManifest(unittest.TestCase):
    """#3582 (#3627 round 2): all four phase call sites pass the manifest to
    requests.bound_policy, so the run's recorded `model_strict` -- not the
    environment a resume happens to run in -- decides whether an entry carries a
    fallback ladder. Every agy role is given a ladder here so each site is measured."""

    LADDER = {"key": ["gemini-4-argon-high"]}

    def _entries(self, manifest):
        from scripts.phases import coverage, review, verify, verify_tools
        import scripts.ocrdb as ocrdb
        with tempfile.TemporaryDirectory() as root:
            return {
                "scout": coverage._scout_entry(root, manifest, "g", ["a.py"], "agy"),
                "review": review._cell_entry(root, manifest, "g", "SEC", ["a.py"], [], "agy",
                                             ocrdb.load_bundle()),
                "verify": verify._verify_entry(root, manifest, "g", "SEC", ["a.py"], [], "agy",
                                               ocrdb.load_bundle(), "primary"),
                "tool": verify_tools._tool_verify_entry(root, manifest, "q1",
                                                        {"id": "T-1", "severity": "HIGH"},
                                                        "agy"),
            }

    def test_a_strict_manifest_wins_over_a_permissive_env_and_back(self):
        import scripts.model_resolver as mr
        table = {role: dict(cfg, fallbacks=self.LADDER) if cfg.get("model") else dict(cfg)
                 for role, cfg in mr._AGY_FALLBACK.items()}
        base = {"host": "agy", "run_id": "r" * 8, "security_mode": "standard"}
        with mock.patch.object(mr, "_PROFILES", {"hosts": {"agy": table}}):
            for env, recorded, carries in (("0", True, False), ("1", False, True)):
                with mock.patch.dict(os.environ, {"PANOPTICON_MODEL_STRICT": env}):
                    entries = self._entries(dict(base, model_strict=recorded))
                for site, entry in entries.items():
                    with self.subTest(site=site, env=env, recorded=recorded):
                        self.assertIs(carries, "fallbacks" in entry, entry.get("fallbacks"))

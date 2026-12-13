"""#878: unit coverage for skill/scripts/run_fixture_tests.py.

The script shells out to docker for everything real; these tests patch the
module's subprocess (and path constants) so the orchestration logic -- manifest
handling, fixture presence bookkeeping, the #664 argv-not-interpolated
contract, CLI flow -- is pinned without Docker.
"""
import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import scripts.run_fixture_tests as rft


class _Res:
    def __init__(self, returncode=0, stdout="", stderr=""):
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr


class TestLoadManifest(unittest.TestCase):
    def test_missing_manifest_exits_1(self):
        with mock.patch.object(rft, "MANIFEST", Path("/nonexistent/manifest.json")):
            with self.assertRaises(SystemExit) as cm:
                rft.load_manifest()
        self.assertEqual(cm.exception.code, 1)

    def test_invalid_json_exits_1(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "manifest.json"
            p.write_text("{not json")
            with mock.patch.object(rft, "MANIFEST", p):
                with self.assertRaises(SystemExit) as cm:
                    rft.load_manifest()
        self.assertEqual(cm.exception.code, 1)

    def test_valid_manifest_round_trips(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "manifest.json"
            p.write_text(json.dumps({"fixtures": [{"name": "x"}]}))
            with mock.patch.object(rft, "MANIFEST", p):
                self.assertEqual(rft.load_manifest(), {"fixtures": [{"name": "x"}]})


class TestImageReferenceValidation(unittest.TestCase):
    def test_documented_reference_shapes_are_accepted(self):
        references = [
            rft.DEFAULT_IMAGE,
            "busybox",
            "docker.io/library/busybox:latest",
            "localhost:5000/team/image:RC_1.2-3",
            "[2001:db8::1]:5000/team/image:latest",
            "registry.example.com/team/image@sha256:" + "a" * 64,
            "registry.example.com/team/image:v1@sha512:" + "A5" * 64,
        ]
        for reference in references:
            with self.subTest(reference=reference):
                self.assertEqual(rft.validate_image_reference(reference), reference)

    def test_unsafe_or_malformed_references_are_rejected(self):
        references = [
            "",
            "--privileged",
            "-v/tmp:/host",
            " image:tag",
            "image:tag ",
            "image name:tag",
            "image\nname:tag",
            "docker.io/Team/image:tag",
            "team//image:tag",
            ".hidden:tag",
            "image:",
            "registry.example.com:not-a-port/team/image",
            "image@sha256:" + "a" * 31,
            "image@sha256:not-hex",
        ]
        for reference in references:
            with self.subTest(reference=reference):
                with self.assertRaises(ValueError):
                    rft.validate_image_reference(reference)

    def test_main_rejects_unsafe_tag_before_docker_availability_probe(self):
        stderr = io.StringIO()
        with mock.patch.object(rft, "docker_available") as available, \
                contextlib.redirect_stderr(stderr):
            rc = rft.main(["--tag=--privileged"])
        self.assertEqual(rc, 2)
        available.assert_not_called()
        self.assertIn("invalid Docker image reference", stderr.getvalue())

    def test_docker_facing_helpers_reject_before_subprocess(self):
        fixtures = [{"name": "rust", "path": "/opt/f/rust", "baked": True}]
        calls = [
            lambda: rft.image_exists("--privileged"),
            lambda: rft.build_image("--privileged"),
            lambda: rft.check_fixtures("--privileged", fixtures),
            lambda: rft.run_tests("--privileged"),
        ]
        with mock.patch.object(rft.subprocess, "run") as docker:
            for call in calls:
                with self.subTest(call=call), self.assertRaises(ValueError):
                    call()
        docker.assert_not_called()


class TestCheckFixtures(unittest.TestCase):
    def test_local_unbaked_fixture_checked_on_host(self):
        # baked:false fixtures are validated against the host checkout, never
        # the image (checking inside the image would always read MISSING).
        with tempfile.TemporaryDirectory() as d:
            os.makedirs(os.path.join(d, "tests", "fixtures", "hostile"))
            fixtures = [
                {"name": "hostile", "path": "tests/fixtures/hostile", "baked": False},
                {"name": "ghost", "path": "tests/fixtures/ghost", "baked": False},
            ]
            with mock.patch.object(rft, "REPO_ROOT", Path(d)):
                present, missing = rft.check_fixtures("tag", fixtures)
        self.assertEqual(present, ["hostile"])
        self.assertEqual(missing, ["ghost"])

    def test_baked_fixtures_resolved_from_image_probe_output(self):
        fixtures = [{"name": "rust", "path": "/opt/f/rust", "baked": True},
                    {"name": "node", "path": "/opt/f/node", "baked": True}]
        probe = _Res(stdout="PRESENT:/opt/f/rust\nMISSING:/opt/f/node\n")
        with mock.patch.object(rft.subprocess, "run", return_value=probe) as m:
            present, missing = rft.check_fixtures("tag", fixtures)
        self.assertEqual(present, ["rust"])
        self.assertEqual(missing, ["node"])
        # #664 contract: the sh script is a FIXED constant; paths ride as argv
        # after the "sh" $0 placeholder, never interpolated into the script.
        cmd = m.call_args.args[0]
        script_idx = cmd.index("-c") + 1
        self.assertNotIn("/opt/f/rust", cmd[script_idx])
        self.assertEqual(cmd[script_idx + 1], "sh")
        self.assertEqual(cmd[script_idx + 2:], ["/opt/f/rust", "/opt/f/node"])

    def test_docker_probe_failure_logs_and_marks_all_baked_missing(self):
        # #run7 OPS-E1A: a crashed/errored docker probe must surface an operator
        # signal, not be silently treated as "all baked fixtures absent".
        fixtures = [{"name": "rust", "path": "/opt/f/rust", "baked": True},
                    {"name": "node", "path": "/opt/f/node", "baked": True}]
        stderr = io.StringIO()
        with mock.patch.object(rft.subprocess, "run",
                               side_effect=subprocess.SubprocessError("boom")):
            with contextlib.redirect_stderr(stderr):
                present, missing = rft.check_fixtures("tag", fixtures)
        self.assertEqual(present, [])
        self.assertEqual(sorted(missing), ["node", "rust"])
        self.assertIn("docker probe failed", stderr.getvalue())

    def test_docker_probe_nonzero_exit_logs_and_marks_missing(self):
        # #run7 OPS-E1A: rc != 0 (ran but failed) also warns, not silent.
        fixtures = [{"name": "rust", "path": "/opt/f/rust", "baked": True}]
        stderr = io.StringIO()
        with mock.patch.object(rft.subprocess, "run", return_value=_Res(2)):
            with contextlib.redirect_stderr(stderr):
                present, missing = rft.check_fixtures("tag", fixtures)
        self.assertEqual(present, [])
        self.assertEqual(missing, ["rust"])
        self.assertIn("exited 2", stderr.getvalue())

    def test_docker_probe_nonzero_exit_quotes_dockers_own_refusal(self):
        # A rejected ceiling flag exits non-zero here, so the branch that used
        # to mean "broken daemon" now also means "the daemon refused a flag".
        # Without docker's sentence it reads as every baked fixture missing.
        refusal = ("docker: Error response from daemon: Range of CPUs is from "
                   "0.01 to 2.00, as there are only 2 CPUs available.\n")
        fixtures = [{"name": "rust", "path": "/opt/f/rust", "baked": True}]
        stderr = io.StringIO()
        with mock.patch.object(rft.subprocess, "run",
                               return_value=_Res(125, stderr=refusal)):
            with contextlib.redirect_stderr(stderr):
                present, missing = rft.check_fixtures("tag", fixtures)
        self.assertEqual((present, missing), ([], ["rust"]))
        self.assertIn("exited 125", stderr.getvalue())
        self.assertIn("only 2 CPUs available", stderr.getvalue())

    def test_docker_probe_stderr_is_truncated_to_one_line(self):
        # An operator note, not a log dump: one line, bounded.
        noise = "line one\nline two\n" + "x" * 5000
        fixtures = [{"name": "rust", "path": "/opt/f/rust", "baked": True}]
        stderr = io.StringIO()
        with mock.patch.object(rft.subprocess, "run",
                               return_value=_Res(125, stderr=noise)):
            with contextlib.redirect_stderr(stderr):
                rft.check_fixtures("tag", fixtures)
        note = [ln for ln in stderr.getvalue().splitlines()
                if "exited 125" in ln]
        self.assertEqual(len(note), 1, stderr.getvalue())
        self.assertLess(len(note[0]), 500, note[0])
        self.assertIn("line one line two", note[0])

    def test_no_baked_paths_skips_docker_entirely(self):
        with mock.patch.object(rft.subprocess, "run") as m:
            present, missing = rft.check_fixtures("tag", [])
        m.assert_not_called()
        self.assertEqual((present, missing), ([], []))


class TestRunTests(unittest.TestCase):
    def test_test_filter_becomes_k_expression_and_mounts_are_ro(self):
        with mock.patch.object(rft.subprocess, "run", return_value=_Res(3)) as m:
            rc = rft.run_tests("tag", test="rust")
        self.assertEqual(rc, 3)          # pytest exit code propagates verbatim
        cmd = m.call_args.args[0]
        self.assertIn("-k", cmd)
        self.assertEqual(cmd[cmd.index("-k") + 1], "test_rust_integration")
        self.assertTrue(any(str(a).endswith("/skill:/opt/panopticon/skill:ro")
                            for a in cmd))

    def test_no_filter_runs_whole_tools_tree(self):
        with mock.patch.object(rft.subprocess, "run", return_value=_Res(0)) as m:
            rft.run_tests("tag")
        cmd = m.call_args.args[0]
        self.assertNotIn("-k", cmd)
        self.assertIn("/opt/panopticon/tests/tools", cmd)

    def test_run_tests_is_bounded_by_timeout(self):
        with mock.patch.object(rft.subprocess, "run", return_value=_Res(0)) as m:
            rft.run_tests("tag")
        self.assertEqual(m.call_args.kwargs.get("timeout"), rft.TEST_TIMEOUT)  # #1114

    def _timed_out_run(self, cpus):
        stderr = io.StringIO()
        with mock.patch.object(rft.run_tools, "CONTAINER_CPUS", cpus), \
             mock.patch.object(rft.subprocess, "run",
                               side_effect=rft.subprocess.TimeoutExpired("cmd", rft.TEST_TIMEOUT)):
            with contextlib.redirect_stderr(stderr):
                rc = rft.run_tests("tag")
        return rc, stderr.getvalue()

    def test_run_tests_timeout_returns_124(self):
        rc, err = self._timed_out_run("4")
        self.assertEqual(rc, 124)  # bounded, not an infinite hang
        # The number, and the knob that can make it stop happening: `--cpus` is
        # a throttle, so the ceiling can push a run that used to fit past
        # TEST_TIMEOUT.
        self.assertIn("124", err)
        self.assertIn("PANOPTICON_TOOL_CPUS", err)

    def test_timeout_without_a_cpu_ceiling_does_not_blame_the_throttle(self):
        # With PANOPTICON_TOOL_CPUS exported empty there is no --cpus flag, so
        # telling the operator to retune it would misdiagnose a plain timeout.
        rc, err = self._timed_out_run("")
        self.assertEqual(rc, 124)
        self.assertIn("124", err)
        self.assertNotIn("PANOPTICON_TOOL_CPUS", err)

    def test_oom_kill_at_the_memory_ceiling_names_itself(self):
        # rc 137 under a live --memory ceiling is the envelope, not an adapter
        # regression, and the operator has to be told which it is.
        stderr = io.StringIO()
        with mock.patch.object(rft.run_tools, "CONTAINER_MEMORY", "6g"), \
                mock.patch.object(rft.subprocess, "run", return_value=_Res(137)):
            with contextlib.redirect_stderr(stderr):
                rc = rft.run_tests("tag")
        self.assertEqual(rc, 137)
        self.assertIn("137", stderr.getvalue())
        self.assertIn("--memory 6g", stderr.getvalue())
        self.assertIn("PANOPTICON_TOOL_MEMORY", stderr.getvalue())

    def test_no_oom_note_when_the_memory_ceiling_is_dropped(self):
        # With PANOPTICON_TOOL_MEMORY empty there is no --memory flag at all, so
        # 137 means something else and the note would be a false diagnosis.
        stderr = io.StringIO()
        with mock.patch.object(rft.run_tools, "CONTAINER_MEMORY", ""), \
                mock.patch.object(rft.subprocess, "run", return_value=_Res(137)):
            with contextlib.redirect_stderr(stderr):
                rc = rft.run_tests("tag")
        self.assertEqual(rc, 137)
        self.assertEqual(stderr.getvalue(), "")


class TestDockerTimeouts(unittest.TestCase):
    """#1113: docker probes and the image build must all be time-bounded."""

    def test_docker_available_probe_carries_timeout(self):
        with mock.patch.object(rft.subprocess, "run", return_value=_Res(0)) as m:
            rft.docker_available()
        self.assertEqual(m.call_args.kwargs.get("timeout"), rft.PROBE_TIMEOUT)

    def test_image_exists_probe_carries_timeout(self):
        with mock.patch.object(rft.subprocess, "run", return_value=_Res(0)) as m:
            rft.image_exists("tag")
        self.assertEqual(m.call_args.kwargs.get("timeout"), rft.PROBE_TIMEOUT)

    def test_build_image_carries_timeout(self):
        with mock.patch.object(rft.subprocess, "run", return_value=_Res(0)) as m:
            rft.build_image("tag")
        self.assertEqual(m.call_args.kwargs.get("timeout"), rft.BUILD_TIMEOUT)

    def test_build_image_uses_dockerfile_and_repo_root(self):
        with tempfile.TemporaryDirectory() as d:
            repo_root = Path(d)
            dockerfile = repo_root / "Dockerfile.fixtures"
            dockerfile.write_text("FROM scratch\n")
            with mock.patch.object(rft, "REPO_ROOT", repo_root), \
                    mock.patch.object(rft, "DOCKERFILE", dockerfile), \
                    mock.patch.object(rft, "_docker_bin", return_value="podman"), \
                    mock.patch.object(rft.subprocess, "run", return_value=_Res(0)) as m:
                rft.build_image("mytag")
        cmd = m.call_args.args[0]
        self.assertEqual(cmd[0], "podman")
        self.assertEqual(cmd[1], "build")
        self.assertEqual(cmd[cmd.index("-f") + 1], str(dockerfile))
        self.assertEqual(cmd[cmd.index("-t") + 1], "mytag")
        tools_ref = rft.tools_image.DEFAULT_IMAGE
        if tools_ref == rft.tools_image.LOCAL_NAME:
            tools_ref += ":latest"
        self.assertEqual(cmd[cmd.index("--build-arg") + 1],
                         "TOOLS_IMAGE=" + tools_ref)
        self.assertIn(str(repo_root), cmd)

    def test_build_image_uses_the_branch_owned_digest_on_a_release_cut(self):
        pinned = rft.tools_image.REGISTRY_REPOSITORY + "@sha256:" + "c" * 64
        with mock.patch.object(rft.tools_image, "DEFAULT_IMAGE", pinned), \
                mock.patch.object(rft.subprocess, "run", return_value=_Res(0)) as run:
            rft.build_image("fixtures")
        cmd = run.call_args.args[0]
        self.assertEqual(cmd[cmd.index("--build-arg") + 1], "TOOLS_IMAGE=" + pinned)

    def test_probe_timeout_is_unavailable_not_crash(self):
        with mock.patch.object(rft.subprocess, "run",
                               side_effect=rft.subprocess.TimeoutExpired("cmd", rft.PROBE_TIMEOUT)):
            self.assertFalse(rft.docker_available())
            self.assertFalse(rft.image_exists("tag"))


class TestMain(unittest.TestCase):
    def _manifest(self, d):
        p = Path(d) / "manifest.json"
        p.write_text(json.dumps({"fixtures": [
            {"name": "rust", "language": "rust", "path": "/opt/f/rust"}]}))
        return p

    def test_docker_unavailable_is_rc_1(self):
        with mock.patch.object(rft, "docker_available", return_value=False):
            self.assertEqual(rft.main([]), 1)

    def test_happy_path_uses_existing_image_and_propagates_pytest_rc(self):
        with tempfile.TemporaryDirectory() as d:
            with mock.patch.object(rft, "MANIFEST", self._manifest(d)), \
                    mock.patch.object(rft, "docker_available", return_value=True), \
                    mock.patch.object(rft, "image_exists", return_value=True), \
                    mock.patch.object(rft, "build_image") as build, \
                    mock.patch.object(rft, "check_fixtures",
                                      return_value=(["rust"], [])), \
                    mock.patch.object(rft, "run_tests", return_value=0):
                rc = rft.main([])
        self.assertEqual(rc, 0)
        build.assert_not_called()        # existing image reused

    def test_rebuild_flag_forces_build(self):
        with tempfile.TemporaryDirectory() as d:
            with mock.patch.object(rft, "MANIFEST", self._manifest(d)), \
                    mock.patch.object(rft, "docker_available", return_value=True), \
                    mock.patch.object(rft, "image_exists", return_value=True), \
                    mock.patch.object(rft, "build_image") as build, \
                    mock.patch.object(rft, "check_fixtures", return_value=([], [])), \
                    mock.patch.object(rft, "run_tests", return_value=0):
                rft.main(["--rebuild"])
        build.assert_called_once()


class TestTheRunnersExitCodeIsPytests(unittest.TestCase):
    """#3758 row 1. `main()` returns what pytest exited with, and the script exits with what
    `main()` returns. The one test of that path had `run_tests` answer 0, so a `main()` that
    always returned 0 passed it: the fixture runner would exit 0 on failing adapter tests,
    and CI would be green."""

    def _main(self, pytest_exit, *argv):
        with tempfile.TemporaryDirectory() as d:
            manifest = Path(d) / "manifest.json"
            manifest.write_text(json.dumps({"fixtures": [
                {"name": "rust", "language": "rust", "path": "/opt/f/rust"}]}))
            with mock.patch.object(rft, "MANIFEST", manifest), \
                    mock.patch.object(rft, "docker_available", return_value=True), \
                    mock.patch.object(rft, "image_exists", return_value=True), \
                    mock.patch.object(rft, "check_fixtures", return_value=(["rust"], [])), \
                    mock.patch.object(rft, "run_tests", return_value=pytest_exit) as ran, \
                    contextlib.redirect_stdout(io.StringIO()) as out:
                code = rft.main(list(argv))
        return code, ran, out.getvalue()

    def test_main_returns_the_code_pytest_exited_with(self):
        # 1: tests failed. 2: interrupted. 5: no tests collected. 124: the run timed out.
        for pytest_exit in (1, 2, 5, 124, 137, 0):
            with self.subTest(pytest_exit=pytest_exit):
                code, ran, printed = self._main(pytest_exit)
                self.assertEqual(pytest_exit, code)
                ran.assert_called_once_with(rft.DEFAULT_IMAGE, None)
                self.assertIn("pytest exit code: %d" % pytest_exit, printed)

    def test_the_script_exits_with_what_main_returns(self):
        """The last line of the file: `raise SystemExit(main())`. A bare `main()` there
        would leave the process at 0 whatever the tests did."""
        import ast
        with open(rft.__file__, encoding="utf-8") as fh:
            tree = ast.parse(fh.read())
        guards = [node for node in tree.body if isinstance(node, ast.If)
                  and ast.unparse(node.test) == "__name__ == '__main__'"]
        # The first is the bootstrap that puts skill/ on the path; the last is the entry.
        self.assertIs(tree.body[-1], guards[-1])
        self.assertEqual(["raise SystemExit(main())"],
                         [ast.unparse(node) for node in guards[-1].body])


class TestAFailedCommandStopsTheRun(unittest.TestCase):
    """#3758 row 4. `run()` passes `check=True`, so a command that exits non-zero raises. It
    is what runs the image build. With `check=False` a failed build returned quietly, and the
    run went on to test whatever image was there before."""

    def test_a_command_that_exits_non_zero_raises(self):
        with contextlib.redirect_stdout(io.StringIO()):
            done = rft.run([sys.executable, "-c", "raise SystemExit(0)"])
            self.assertEqual(0, done.returncode)
            with self.assertRaises(subprocess.CalledProcessError) as caught:
                rft.run([sys.executable, "-c", "raise SystemExit(3)"])
        self.assertEqual(3, caught.exception.returncode)

    def test_a_failed_image_build_stops_the_run_before_any_test(self):
        # The build's own argv, with `docker` replaced by an interpreter that cannot run it:
        # `python build ...` exits 2, as a failed `docker build` exits non-zero.
        with tempfile.TemporaryDirectory() as d:
            manifest = Path(d) / "manifest.json"
            manifest.write_text(json.dumps({"fixtures": []}))
            with mock.patch.object(rft, "MANIFEST", manifest), \
                    mock.patch.object(rft, "docker_available", return_value=True), \
                    mock.patch.object(rft, "image_exists", return_value=False), \
                    mock.patch.object(rft, "_docker_bin", return_value=sys.executable), \
                    mock.patch.object(rft, "check_fixtures", return_value=([], [])) as checked, \
                    mock.patch.object(rft, "run_tests", return_value=0) as ran, \
                    contextlib.redirect_stdout(io.StringIO()), \
                    contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(subprocess.CalledProcessError) as caught:
                    rft.main([])
        self.assertNotEqual(0, caught.exception.returncode)
        self.assertEqual("build", caught.exception.cmd[1])
        checked.assert_not_called()
        ran.assert_not_called()


class TestCheckFixturesInjection(unittest.TestCase):
    def _capture_cmd(self, fixtures):
        captured = {}

        def fake_run(cmd, capture_output=False, text=False, timeout=None):
            captured["cmd"] = cmd
            # Echo back PRESENT for each positional path (args after the $0 "sh")
            paths = cmd[cmd.index("-c") + 3:]
            out = "\n".join("PRESENT:%s" % p for p in paths)
            return mock.Mock(stdout=out, returncode=0)

        with mock.patch.object(rft.subprocess, "run", fake_run):
            present, missing = rft.check_fixtures("img:tag", fixtures)
        return captured["cmd"], present, missing

    def test_paths_are_positional_args_not_script_text(self):
        evil = '"; touch /tmp/pwned; echo "'
        cmd, present, _ = self._capture_cmd(
            [{"name": "evil", "path": evil, "baked": True}])
        # The script is the constant loop; the evil path appears ONLY as a
        # trailing positional argument, never inside the -c script body.
        script = cmd[cmd.index("-c") + 1]
        self.assertNotIn("touch /tmp/pwned", script)
        self.assertNotIn(evil, script)
        self.assertIn('for p in "$@"', script)
        self.assertEqual(cmd[-1], evil)          # passed as inert data
        self.assertEqual(present, ["evil"])       # round-trips by name

    def test_dollar_and_backtick_paths_are_inert(self):
        for evil in ("$(rm -rf /)", "`id`", "a b; whoami"):
            cmd, present, _ = self._capture_cmd(
                [{"name": "x", "path": evil, "baked": True}])
            script = cmd[cmd.index("-c") + 1]
            self.assertNotIn(evil, script)
            self.assertEqual(cmd[-1], evil)
            self.assertEqual(present, ["x"])

    def test_present_and_missing_map_back_by_name(self):
        def fake_run(cmd, capture_output=False, text=False, timeout=None):
            return mock.Mock(stdout="PRESENT:/opt/a\nMISSING:/opt/b",
                             returncode=0)
        fixtures = [{"name": "A", "path": "/opt/a", "baked": True},
                    {"name": "B", "path": "/opt/b", "baked": True}]
        with mock.patch.object(rft.subprocess, "run", fake_run):
            present, missing = rft.check_fixtures("img:tag", fixtures)
        self.assertEqual(present, ["A"])
        self.assertEqual(missing, ["B"])

    def test_no_baked_fixtures_skips_docker(self):
        called = {"n": 0}

        def fake_run(*a, **k):
            called["n"] += 1
            return mock.Mock(stdout="", returncode=0)
        with mock.patch.object(rft.subprocess, "run", fake_run):
            present, missing = rft.check_fixtures("img:tag", [])
        self.assertEqual((present, missing), ([], []))
        self.assertEqual(called["n"], 0)          # no docker invocation



class TestFixtureRunnerMatchesScanConditions(unittest.TestCase):
    """#calibration-6: the harness must reproduce how scans actually run.

    Three broken adapters passed this suite because it did not -- gosec read
    zero files (#1457), roslyn compiled nothing (#1469), and spotbugs emitted
    log4j DNS noise ahead of its XML, which only happens with no DNS. All three
    looked healthy against a networked fixture. Measured with the flag added:
    254 pass and precisely the two genuinely-broken Java scanners fail.
    """

    def test_both_guards_are_on_the_executed_pytest_container(self):
        with tempfile.TemporaryDirectory() as root, \
                mock.patch.object(rft, "REPO_ROOT", Path(root)), \
                mock.patch.object(rft, "_docker_bin", return_value="docker-unit-test"), \
                mock.patch.object(rft.subprocess, "run", return_value=_Res(7)) as run:
            self.assertEqual(rft.run_tests("fixture-image:test"), 7)
            run.assert_called_once()
            argv = run.call_args.args[0]
            self.assertEqual(argv[:2], ["docker-unit-test", "run"])
            image = argv.index("fixture-image:test")
            options, command = argv[2:image], argv[image + 1:]
            self.assertEqual(options[options.index("--network") + 1], "none")
            mounts = [options[i + 1] for i, arg in enumerate(options) if arg == "-v"]
            self.assertIn(root + "/skill/scripts:/opt/panopticon/scripts:ro", mounts)
            self.assertEqual(command[:2], ["sh", "-c"])
            self.assertIn("id -u", command[2])
            self.assertEqual(command[3:], ["sh", "python", "-m", "pytest", "-v",
                                           "/opt/panopticon/tests/tools"])
            self.assertEqual(run.call_args.kwargs["timeout"], rft.TEST_TIMEOUT)


class TestATimedOutContainerIsRemoved(unittest.TestCase):
    """#3246 S4: a timeout kills the docker CLIENT, not the `--rm` container.

    Both launches name their container, and a timeout or an interrupt removes
    it by that name. Argv only; no daemon is reached.
    """

    FIXTURES = [{"name": "rust", "path": "/opt/f/rust", "baked": True}]

    def _launch(self, site, *outcomes):
        stderr = io.StringIO()
        with mock.patch.object(rft, "_docker_bin", return_value="docker-unit-test"), \
                mock.patch.object(rft.subprocess, "run", side_effect=list(outcomes)) as run, \
                contextlib.redirect_stderr(stderr):
            try:
                if site == "pytest":
                    rft.run_tests("fixture-image:test")
                else:
                    rft.check_fixtures("fixture-image:test", self.FIXTURES)
            except KeyboardInterrupt:
                pass
        launch = run.call_args_list[0].args[0]
        name = launch[launch.index("--name") + 1]
        return name, run.call_args_list[1:], stderr.getvalue()

    def _timeout(self):
        return rft.subprocess.TimeoutExpired("docker", 1)

    def test_a_timed_out_container_is_removed_by_the_name_it_was_given(self):
        for site in ("pytest", "probe"):
            with self.subTest(site=site):
                name, cleanup, err = self._launch(site, self._timeout(), _Res(0))
                self.assertTrue(name.startswith("panopticon-fixtures-%d-" % os.getpid()))
                self.assertEqual([c.args[0] for c in cleanup],
                                 [["docker-unit-test", "rm", "-f", name]])
                self.assertEqual(cleanup[0].kwargs["timeout"], rft.PROBE_TIMEOUT)
                self.assertNotIn("could not remove", err)

    def test_an_interrupted_container_is_removed_and_the_interrupt_kept(self):
        for site in ("pytest", "probe"):
            with self.subTest(site=site):
                with self.assertRaises(KeyboardInterrupt):
                    with mock.patch.object(rft.subprocess, "run",
                                           side_effect=[KeyboardInterrupt(), _Res(0)]) as run:
                        if site == "pytest":
                            rft.run_tests("fixture-image:test")
                        else:
                            rft.check_fixtures("fixture-image:test", self.FIXTURES)
                launch = run.call_args_list[0].args[0]
                self.assertEqual(run.call_args_list[1].args[0][1:],
                                 ["rm", "-f", launch[launch.index("--name") + 1]])

    def test_a_cleanup_that_fails_says_so_and_names_the_remedy(self):
        for failure in (OSError("daemon gone"), self._timeout(),
                        subprocess.CalledProcessError(1, "docker", stderr="Error: permission denied")):
            with self.subTest(failure=type(failure).__name__):
                name, _cleanup, err = self._launch("pytest", self._timeout(), failure)
                self.assertIn("could not remove container %s" % name, err)
                self.assertIn("docker rm -f %s" % name, err)

    def test_a_container_docker_already_removed_is_not_a_failure(self):
        name, _cleanup, err = self._launch(
            "pytest", self._timeout(), subprocess.CalledProcessError(1, "docker", stderr="Error: No such container: x"))
        self.assertNotIn("could not remove", err)

    def test_a_container_that_finished_is_left_to_its_own_rm(self):
        for site, done in (("pytest", _Res(0)), ("probe", _Res(stdout="PRESENT:/opt/f/rust\n"))):
            with self.subTest(site=site):
                _name, cleanup, _err = self._launch(site, done)
                self.assertEqual(cleanup, [])

    def test_every_launch_gets_its_own_name(self):
        names = {self._launch("pytest", _Res(0))[0] for _ in range(5)}
        self.assertEqual(len(names), 5)


class TestContainerHardeningComesFromItsOwners(unittest.TestCase):
    """#1767 ARC-3859414366: one owner for the container-launch policy.

    The policy says its privilege-drop flags and resource ceilings go on every
    container the tool runner and the fixture runner launch. These two launched
    with neither, and nothing could notice the divergence because this module
    imported no part of either owner -- the probe did not even isolate the
    network, while the pytest container runs the real scanners over
    attacker-shaped inputs on a developer machine. So the flags are READ here: a
    local copy would pass a spot-check and drift on the next change to the
    policy. Argv only; no daemon is reached.

    TWO owners since #2150 (ARC-A3A), because the two flag sets have different
    reach: the ceilings stay in `run_tools`, whose `PANOPTICON_TOOL_*` constants
    tune them, and the privilege drop moved to `scanner_config`, which the egress
    sidecar can import and `run_tools` cannot be imported BY.
    """

    def _pytest_argv(self):
        with tempfile.TemporaryDirectory() as root, \
                mock.patch.object(rft, "REPO_ROOT", Path(root)), \
                mock.patch.object(rft, "_docker_bin", return_value="docker-unit-test"), \
                mock.patch.object(rft.subprocess, "run", return_value=_Res(0)) as run:
            rft.run_tests("fixture-image:test")
        return run.call_args.args[0]

    def _probe_argv(self):
        fixtures = [{"name": "rust", "path": "/opt/f/rust", "baked": True}]
        probe = _Res(stdout="PRESENT:/opt/f/rust\n")
        with mock.patch.object(rft, "_docker_bin", return_value="docker-unit-test"), \
                mock.patch.object(rft.subprocess, "run", return_value=probe) as run:
            rft.check_fixtures("fixture-image:test", fixtures)
        return run.call_args.args[0]

    def _both(self):
        return (("pytest", self._pytest_argv()), ("probe", self._probe_argv()))

    @staticmethod
    def _scan_user_posture_defects(argv):
        """Name every missing piece of the loud scan-user launch contract."""
        defects = []
        try:
            user = argv[argv.index("--user") + 1]
        except (ValueError, IndexError):
            user = None
        if user != "scanner":
            defects.append("missing --user scanner")

        env = [argv[i + 1] for i, arg in enumerate(argv[:-1]) if arg == "-e"]
        if "HOME=/home/scanner" not in env:
            defects.append("missing scanner HOME")
        if "EXPECTED_UID=1000" not in env:
            defects.append("missing expected uid")

        scripts = [argv[i + 1] for i, arg in enumerate(argv[:-1]) if arg == "-c"]
        script = scripts[-1] if scripts else ""
        if "id -u" not in script or "EXPECTED_UID" not in script:
            defects.append("missing runtime uid assertion")
        command_starts = [pos for marker in ('for p in "$@"', 'exec "$@"')
                          if (pos := script.find(marker)) >= 0]
        if command_starts and script.find("id -u") > min(command_starts):
            defects.append("uid assertion runs after the command")
        return defects

    def test_both_containers_run_as_and_prove_the_scan_user(self):
        for container, argv in self._both():
            with self.subTest(container=container):
                self.assertEqual(self._scan_user_posture_defects(argv), [])

    def test_a_wrong_uid_stops_the_container_script_before_its_command(self):
        # #3742: the uid proof is not only printed: a mismatch exits 1 before the
        # pytest command or the probe's loop runs. The fixed script runs under the
        # local /bin/sh with an expected uid that is not ours.
        env = {"PATH": os.environ.get("PATH", ""), "EXPECTED_UID": str(os.getuid() + 1)}
        for container, argv in self._both():
            scripts = [argv[i + 1] for i, arg in enumerate(argv[:-1]) if arg == "-c"]
            with self.subTest(container=container):
                # The script on stdin (`-s`), so every argument is a literal: the CI scan
                # gate reads a variable in a subprocess argv as a new finding.
                done = subprocess.run(["/bin/sh", "-s", "/bin/echo", "RAN"], input=scripts[-1],
                                      env=env, capture_output=True, text=True, timeout=30)
                self.assertEqual(1, done.returncode, done.stdout)
                self.assertEqual("", done.stdout)
                self.assertIn("not scanner uid %s" % env["EXPECTED_UID"], done.stderr)

    def test_dropping_the_explicit_user_flag_is_caught(self):
        for container, argv in self._both():
            with self.subTest(container=container):
                user = argv.index("--user")
                mutant = argv[:user] + argv[user + 2:]
                self.assertEqual(self._scan_user_posture_defects(mutant),
                                 ["missing --user scanner"])

    def test_both_containers_drop_privileges(self):
        for container, argv in self._both():
            with self.subTest(container=container):
                self.assertIn("--cap-drop=ALL", argv)
                self.assertIn("--security-opt=no-new-privileges", argv)

    def test_both_containers_carry_every_resource_ceiling(self):
        # Pinned to known constants rather than read from the ambient env: with
        # all three PANOPTICON_TOOL_* exported empty -- the per-flag escape
        # hatch -- the helper legitimately returns [] and a guard on its
        # emptiness would red a correct tree instead of pinning behaviour.
        with mock.patch.object(rft.run_tools, "CONTAINER_MEMORY", "5g"), \
                mock.patch.object(rft.run_tools, "CONTAINER_CPUS", "3"), \
                mock.patch.object(rft.run_tools, "CONTAINER_PIDS_LIMIT", "512"):
            for container, argv in self._both():
                with self.subTest(container=container):
                    for flag, value in (("--memory", "5g"),
                                        ("--memory-swap", "5g"),
                                        ("--cpus", "3"),
                                        ("--pids-limit", "512")):
                        self.assertEqual(argv[argv.index(flag) + 1], value)

    def test_both_containers_isolate_the_network(self):
        # The probe had no `--network none` at all, though it only stats baked
        # paths; the pytest container's is #calibration-6's and stays.
        for container, argv in self._both():
            with self.subTest(container=container):
                self.assertEqual(argv[argv.index("--network") + 1], "none")

    def test_the_hardening_is_the_owners_own_lists_verbatim(self):
        # Parity, not resemblance: the flags between `run --rm` and everything
        # else are exactly what the two owners return, in the order this module
        # splices them.
        expected = (rft.run_tools.resource_limit_flags()
                    + rft.scanner_config.privilege_drop_flags())
        for container, argv in self._both():
            with self.subTest(container=container):
                self.assertEqual(argv[:3], ["docker-unit-test", "run", "--rm"])
                self.assertEqual(argv[3:3 + len(expected)], expected)

    def test_a_retuned_ceiling_in_run_tools_reaches_both_containers(self):
        # The point of importing rather than copying: an operator's env override
        # (read by run_tools at import) changes both launches with no edit here.
        with mock.patch.object(rft.run_tools, "CONTAINER_MEMORY", "123m"), \
                mock.patch.object(rft.run_tools, "CONTAINER_PIDS_LIMIT", "7"):
            for container, argv in self._both():
                with self.subTest(container=container):
                    self.assertEqual(argv[argv.index("--memory") + 1], "123m")
                    self.assertEqual(argv[argv.index("--pids-limit") + 1], "7")


if __name__ == "__main__":
    unittest.main()

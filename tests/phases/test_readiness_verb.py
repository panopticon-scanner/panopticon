"""#1637 P10: `driver readiness` -- the compact preflight a host reads BEFORE
it launches anything.

Run-13's controller had no way to ask "is this machine able to run a review",
so it answered the question by reading long documents and searching another
host's plugin trees, and still started a run whose scanner image was absent.
The verb answers all of it in one document: where the guide is, which
sub-skills are installed and where, what the committed matrix looks like,
whether a previous run is resumable, which host CLIs are on PATH, whether the
scanner image is pullable, and what the last run measured about the host.

Three properties this file exists to pin, because each is a way the verb could
quietly become something else:

* it LAUNCHES NOTHING. `shutil.which` only -- the PATH shims below exit 97 and
  append to a log, and the log must stay empty.
* it WRITES NOTHING under the target. A preflight that leaves artifacts is a
  run.
* the exit code is the whole point -- `driver readiness && driver loop` -- so
  a gating row that fails must take it to 1, and an informational one must not.

And one rule about the tests themselves, learned the hard way in fix round 3:
EVERY invocation here declares its whole environment. The verb's answer is a
function of the machine it runs on -- that is the product -- so a fixture that
does not state the machine is not a fixture, it is a reading of whoever ran it.
Four cases asserted exit 0 while inheriting the developer's PATH; they passed on
a workstation with `claude` installed and went red on all four CI legs, where no
host CLI exists at all. `_VerbCase._run` now sets PATH, HOME, `shutil.which` and
the docker probe on every call, and a test that needs something present says so.
"""
import contextlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from tests._test_helpers import REPO_ROOT, SKILL_ROOT
import scripts.phases.runio as runio
import scripts.driver as driver
import scripts.phases.readiness as readiness
import scripts.phases.readiness_plan as readiness_plan
import scripts.phases.readiness_checks as readiness_checks
import scripts.repo_config as repo_config
import scripts.run_manifest as run_manifest
import scripts.tools_image as tools_image
from scripts import hosts

from tests.tools.git_repo import make_git_repo


_READINESS = "scripts.phases.readiness"
_READINESS_CHECKS = "scripts.phases.readiness_checks"

GROUPS_YML = ("groups:\n"
              "  Core:\n    match: ['src/**']\n    panels: [COD]\n"
              "  Tests:\n    match: ['tests/**']\n    panels: [TST]\n")

FILES = {"src/app.py": "def f():\n    return 1\n",
         "src/util.py": "def g():\n    return 2\n",
         "tests/test_app.py": "def test_f():\n    assert True\n"}


class _Probe:
    def __init__(self, returncode):
        self.returncode, self.stdout, self.stderr = returncode, "", ""


def _docker_runner(*, daemon=0, image=0):
    def runner(cmd, **_kw):
        if list(cmd[:3]) == ["docker", "image", "inspect"]:
            return _Probe(image)
        return _Probe(daemon)
    return runner


def _which(found):
    """Stub `shutil.which` -- LOOKUP only, so a test can state "this binary is
    here" without a file on disk and without any possibility of a launch."""
    return mock.patch("shutil.which", side_effect=lambda name, *a, **k: found.get(name))


class _VerbCase(unittest.TestCase):
    """Every `_run`/`_json` here runs in a DECLARED environment.

    Defaults are the CI machine, which is also the least forgiving one: an
    empty PATH, a HOME with no skills under it, `shutil.which` answering from
    `which` (`{}` -- nothing installed), and the docker probe stubbed. A test
    that needs a binary, a sub-skill or a real PATH lookup passes `which=`,
    `home=`, `path=` or `stub_which=False`, and that argument IS the fixture's
    statement about the machine.

    The TARGET is a plain directory, not a git repo, for the same reason: a
    `make_git_repo` fixture reaches for `git` on the ambient PATH, which is one
    more thing the test would be inheriting rather than stating. Nothing here
    asserts anything git-specific -- `resolve_review_root` reviews the
    directory itself and `discover_repo_files` walks it -- and
    `TestBothFileListingsAgree` pins that walk against the `git ls-files`
    listing on a PATH that declares git and nothing else. The upshot is that
    this whole file runs under a literally empty PATH, which is the closest
    thing to the CI machine a workstation can offer.
    """

    def _tmpdir(self):
        # realpath: macOS hands out /var/folders/... which is a symlink to
        # /private/var/..., and `resolve_review_root` abspaths a non-git target
        # without resolving it -- so an unresolved path here would make the
        # manifest fixture's `review_root` stamp look foreign.
        path = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, path, ignore_errors=True)
        return path

    def _repo(self, groups_yml=None, legacy=False):
        """The review target: a plain directory that needs no binary to exist.

        `legacy=True` also plants the retired matrix file
        (`repo_config.LEGACY_GROUPS_PATH`), which `read_document` REFUSES when
        no root config is beside it and merely discloses when one is (#2453).
        """
        root = self._tmpdir()
        for relative, body in FILES.items():
            path = os.path.join(root, relative)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(body)
        if groups_yml is not None:
            os.makedirs(os.path.join(root, ".panopticon"), exist_ok=True)
            with open(os.path.join(root, "panopticon.yml"), "w",
                      encoding="utf-8") as fh:
                fh.write("version: 1\n" + groups_yml)
        if legacy:
            path = os.path.join(root, repo_config.LEGACY_GROUPS_PATH)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(GROUPS_YML)
        return root

    def _manifest(self, d, host):
        with open(os.path.join(d, ".panopticon", "run-manifest.json"), "w",
                  encoding="utf-8") as fh:
            json.dump({"schema_version": 1, "run_id": "abcd1234",
                       "host": host, "review_root": d,
                       "created": "2026-09-15T00:00:00Z",
                       "security_mode": "standard", "flags": {}}, fh)
        # Manifest provenance is fail-closed when trusted Git is unavailable.
        # These targets are deliberately non-repositories, so provide an
        # external Git fixture that answers `ls-files --error-unmatch` with 1.
        # Asked what it tracks beside the manifest (#3684, `ls-files -z -- :(icase)DIR`)
        # it lists nothing, as git does; everything else still fails.
        bin_dir = self._tmpdir()
        git = os.path.join(bin_dir, "git")
        with open(git, "w", encoding="utf-8") as fh:
            fh.write('#!/bin/sh\ncase " $* " in *" --error-unmatch "*) exit 1;;'
                     ' *" -z -- :(icase)"*) exit 0;; esac\nexit 1\n')
        os.chmod(git, 0o755)
        return git

    @staticmethod
    def _with_git(git, cli):
        """The `_run`/`_json` keywords for a machine with `cli` installed and the fixture git."""
        return {"which": dict(cli, git=git), "path": os.path.dirname(git)}

    def _git_repo(self, groups_yml=None):
        """The same fixture as a real git repo -- for the ONE case that is
        about `git ls-files`. Skips where git is absent, because that case is
        measuring git and cannot substitute for it."""
        if not shutil.which("git"):
            self.skipTest("this case measures `git ls-files`; no git on PATH")
        return make_git_repo(test_case=self, files=dict(FILES),
                             groups_yml=groups_yml, branch="main",
                             user_email="t@t", user_name="t")

    def _run(self, *argv, daemon=0, image=0, which=None, home=None, path=None,
             stub_which=True):
        """(exit_code, stdout) for `driver readiness ...`, in a stated world."""
        out = io.StringIO()
        environ = {"PATH": self._tmpdir() if path is None else path,
                   "HOME": self._tmpdir() if home is None else home}
        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch(_READINESS_CHECKS + ".DOCKER_RUNNER",
                                           _docker_runner(daemon=daemon, image=image)))
            stack.enter_context(mock.patch.dict(os.environ, environ))
            if stub_which:
                stack.enter_context(_which(which or {}))
            stack.enter_context(contextlib.redirect_stdout(out))
            code = driver.main(["readiness", *argv])
        return code, out.getvalue()

    def _json(self, *argv, **kw):
        code, text = self._run(*argv, "--json", **kw)
        return code, json.loads(text)


#: The host `runio.resolve_host` assumes when nothing else answers, read from
#: the registry rather than spelled as a literal: a changed default would
#: otherwise leave every "ready machine" fixture below quietly declaring the
#: wrong binary present and passing for the wrong reason.
DEFAULT_HOST = runio._DEFAULTS["host"]
READY_CLI = {DEFAULT_HOST: "/opt/bin/" + DEFAULT_HOST}


class TestTheUnreadyMachine(_VerbCase):
    """No committed matrix, and Docker up with the image absent -- run-13's own
    environment, plus the setup step it had never run."""

    def test_online_json_and_human_output_name_the_sidecar_warning(self):
        from scripts.tools import egress
        d = self._repo(GROUPS_YML)
        code, body = self._json(d, "--online", image=1, which=READY_CLI)
        self.assertEqual(code, 1)  # the tools image is also absent in this fixture
        self.assertEqual(body["egress_proxy"]["level"], "warn")
        self.assertIsNone(body["egress_proxy"]["ok"])
        self.assertNotIn("egress-proxy", body["failed"])
        self.assertIn("docker pull " + egress.PROXY_IMAGE, body["egress_proxy"]["detail"])
        _, text = self._run(d, "--online", image=1, which=READY_CLI)
        self.assertRegex(text, r"egress-proxy\s+WARN")
        _, offline = self._json(d, image=0, which=READY_CLI)
        self.assertEqual(offline["egress_proxy"]["level"], "skip")

    def test_it_exits_1_and_every_failing_row_carries_its_remedy(self):
        d = self._repo()
        code, body = self._json(d, image=1, which=READY_CLI)
        self.assertEqual(1, code)
        self.assertIs(False, body["ready"])
        self.assertEqual(["matrix", "tools-image"], body["failed"])
        self.assertEqual(readiness_checks.image_remedy(tools_image.DEFAULT_IMAGE),
                         body["tools_image"]["remedy"])
        self.assertIn("--no-tools", body["tools_image"]["remedy"])
        self.assertIs(True, body["tools_image"]["docker"])
        self.assertIs(False, body["tools_image"]["image"])
        self.assertIn("run `driver setup`", body["matrix"]["detail"])
        self.assertIs(False, body["matrix"]["ok"])

    def test_the_image_remedy_is_the_phase_s_own_text_not_a_second_copy(self):
        d = self._repo()
        _code, body = self._json(d, image=1, which=READY_CLI)
        self.assertEqual(readiness_checks.image_remedy(tools_image.DEFAULT_IMAGE),
                         body["tools_image"]["remedy"])

    def test_a_dead_daemon_is_gating_too(self):
        d = self._repo()
        code, body = self._json(d, daemon=1, image=1, which=READY_CLI)
        self.assertEqual(1, code)
        self.assertIs(False, body["tools_image"]["docker"])
        self.assertIn("--no-tools", body["tools_image"]["remedy"])

    def test_the_human_table_names_every_row_and_ends_with_the_verdict(self):
        d = self._repo()
        code, text = self._run(d, image=1, which=READY_CLI)
        self.assertEqual(1, code)
        for row in ("guide", "dependencies", "sub-skills", "matrix",
                    "existing-run", "cli", "tools-image", "egress-proxy", "capabilities"):
            with self.subTest(row=row):
                self.assertIn(row, text)
        self.assertIn("NOT READY", text)
        # One document, not a wall: one line per row plus a header and a
        # verdict. #1687 adds the sidecar readiness row, #3233 the run-plan rows.
        self.assertLessEqual(len(text.strip().splitlines()), 11 + len(readiness_plan.ROWS))


class TestTheDependenciesRow(_VerbCase):
    """#1639 P15 I2: the Python packages a RUN needs, checked before the spend.

    `jsonschema` is a declared runtime dependency and the completion path's
    validation is deliberately fail-closed, so an install without it does not
    quietly stop validating -- it exits `artifact invalid` AFTER the whole
    review has been paid for. PyYAML is a hard import in discovery and dies
    with a traceback. Neither had a preflight row, and `SKILL.md` told the
    operator the three sub-skills were the only external things this skill
    asks for.
    """

    def test_a_missing_package_is_gating_and_names_the_install(self):
        d = self._repo(groups_yml=GROUPS_YML)
        with mock.patch(_READINESS_CHECKS + "._installed",
                        side_effect=lambda name: name != "jsonschema"):
            code, body = self._json(d, which=READY_CLI)
        self.assertEqual(1, code)
        self.assertIn("dependencies", body["failed"])
        self.assertIs(False, body["dependencies"]["ok"])
        self.assertEqual(["jsonschema"], body["dependencies"]["missing"])
        self.assertIn("pip install", body["dependencies"]["detail"])
        self.assertIn("jsonschema", body["dependencies"]["detail"])

    def test_a_complete_install_passes_and_says_what_it_checked(self):
        d = self._repo(groups_yml=GROUPS_YML)
        with mock.patch(_READINESS_CHECKS + "._installed", return_value=True):
            code, body = self._json(d, which=READY_CLI)
        self.assertEqual(0, code, json.dumps(body, indent=2))
        self.assertIs(True, body["dependencies"]["ok"])
        self.assertEqual([], body["dependencies"]["missing"])
        for pip_name in ("jsonschema", "pyyaml"):
            self.assertIn(pip_name, body["dependencies"]["detail"])

    def test_the_row_matches_what_pyproject_declares(self):
        # Drift guard: the row is only useful if it names the packages the
        # package metadata actually requires. Read, never restated.
        import tomllib
        with open(os.path.join(REPO_ROOT, "pyproject.toml"), "rb") as fh:
            declared = tomllib.load(fh)["project"]["dependencies"]
        names = {re.split(r"[<>=!~ ]", d, maxsplit=1)[0].lower() for d in declared}
        self.assertEqual(
            names, {pip for _mod, pip in readiness_checks.RUNTIME_PACKAGES},
            "readiness_checks.RUNTIME_PACKAGES and pyproject's [project] dependencies "
            "disagree -- a run needs what the package declares")

    def test_the_row_reaches_the_real_interpreter_by_default(self):
        # The seam exists for the tests; the production answer must come from
        # the interpreter, not from a constant that can go stale.
        self.assertTrue(readiness_checks._installed("json"))
        self.assertFalse(readiness_checks._installed("no_such_module_anywhere_12345"))

    # #2369: an install without one of these packages must READ the row, not a
    # traceback. `_installed` is a seam, so the in-process cases above state a
    # missing package without one actually being missing -- which cannot see the
    # failure this test is about, because that failure happens at
    # `import scripts.driver`, before `main` is called at all. So this one runs
    # a child interpreter whose import system genuinely does not have the
    # package, and the child is the only place the property is observable.
    #
    # `jsonschema` is the CONTROL: it was always imported lazily (the artifact
    # validation imports it when it validates), so this case was GREEN before
    # #2369 and is what a reached row looks like. `pyyaml` and `defusedxml` were
    # RED -- `setup_flow`, `discovery`, `setup_proposal` and `tools/spotbugs`
    # imported them at module level, so `import scripts.driver` raised
    # ModuleNotFoundError and printed no document.
    # These child runs keep those imports inside the functions that need them.
    _WITHOUT_PACKAGE = '''
import sys
_absent = sys.argv[1]

class _Missing:
    """An install without `_absent`: that name and its submodules are gone.

    A meta_path finder rather than an edited sys.path, because the package may
    sit anywhere the child would look, and rather than a `sys.modules` entry,
    because the driver's import chain has not imported it yet.
    """

    def find_spec(self, fullname, path=None, target=None):
        if fullname == _absent or fullname.startswith(_absent + "."):
            raise ModuleNotFoundError("No module named %r" % fullname,
                                      name=fullname)
        return None

sys.meta_path.insert(0, _Missing())
sys.path.insert(0, sys.argv[2])
import scripts.driver
raise SystemExit(scripts.driver.main(["readiness", sys.argv[3], "--json"]))
'''

    def test_each_missing_runtime_package_reaches_the_row_not_a_traceback(self):
        for module, pip_name in readiness_checks.RUNTIME_PACKAGES:
            with self.subTest(package=pip_name):
                d = self._repo(groups_yml=GROUPS_YML)
                # The same DECLARED environment `_run` states, passed through
                # `env=` because a patch does not cross a process boundary: an
                # empty PATH and a HOME with no skills under it. The empty PATH
                # is also what keeps this case from launching anything -- the
                # docker probe's `docker version` finds no binary and the row
                # reads unavailable -- and since the probe cannot be stubbed
                # here, the assertions below are about the `dependencies` row
                # and stderr only.
                env = {"PATH": self._tmpdir(), "HOME": self._tmpdir(),
                       "PYTHONDONTWRITEBYTECODE": "1"}
                proc = subprocess.run(  # nosec B603
                    [sys.executable, "-c", self._WITHOUT_PACKAGE, module,
                     SKILL_ROOT, d],
                    capture_output=True, text=True, env=env, timeout=180)
                self.assertNotIn(
                    "Traceback", proc.stderr,
                    "an install without `%s` takes the driver down at import "
                    "instead of reaching the preflight row that names it:\n%s"
                    % (pip_name, proc.stderr))
                self.assertEqual(1, proc.returncode,
                                 proc.stdout + "\n" + proc.stderr)
                body = json.loads(proc.stdout)
                self.assertEqual([pip_name], body["dependencies"]["missing"])
                self.assertIs(False, body["dependencies"]["ok"])
                self.assertIn("dependencies", body["failed"])
                self.assertIn("pip install %s" % pip_name,
                              body["dependencies"]["detail"])

    # #2384: the matrix row's remedy has to FIT the refusal. `_matrix_row`
    # used to append "fix it or re-run `driver setup`" to every `doc.errors`
    # entry; it now appends it only to a refusal that does not carry its own.
    # The pyyaml refusal above is the one that does -- it names its own
    # `pip install`, and setup will not install a package. Blocked-`yaml`
    # child again, because an `_installed` patch cannot produce this refusal:
    # it is raised by `repo_config.read_document`'s own import, in the child's
    # import system.
    def test_the_pyyaml_refusal_keeps_its_own_remedy_in_the_matrix_row(self):
        d = self._repo(groups_yml=GROUPS_YML)
        env = {"PATH": self._tmpdir(), "HOME": self._tmpdir(),
               "PYTHONDONTWRITEBYTECODE": "1"}
        proc = subprocess.run(  # nosec B603
            [sys.executable, "-c", self._WITHOUT_PACKAGE, "yaml", SKILL_ROOT, d],
            capture_output=True, text=True, env=env, timeout=180)
        self.assertEqual(1, proc.returncode, proc.stdout + "\n" + proc.stderr)
        body = json.loads(proc.stdout)
        detail = body["matrix"]["detail"]
        self.assertIs(False, body["matrix"]["ok"])
        self.assertIn("pip install pyyaml", detail)
        self.assertNotIn("driver setup", detail)

    def test_a_refusal_with_no_remedy_of_its_own_still_gets_the_suffix(self):
        """The must-trip control for the case above. An unparseable config is
        exactly the class of refusal the setup tail is for, so that one keeps
        it; a rule that dropped the tail everywhere would leave this row with
        no remedy at all.

        The SECOND config is the fail-open a substring rule had: PyYAML's
        error text echoes the offending line, so target-authored text could
        name an install and suppress the tail. The rule reads the refusal's
        own opening instead, so a quoted install changes nothing.

        The THIRD is that same attack aimed at the legacy opening (#2453),
        and it is the case that tells `startswith` apart from `in` for it: the
        version refusal reproduces the committed value VERBATIM and in full
        (PyYAML truncates the snippet it echoes), so a config whose `version:`
        IS that opening is the one planted document that carries the whole
        opening into a refusal. Position 0 stays the config path, so the tail
        survives; a substring rule drops it."""
        d = self._repo(groups_yml="groups: [unclosed\n")
        _code, body = self._json(d, which=READY_CLI)
        self.assertIs(False, body["matrix"]["ok"])
        self.assertIn("fix it or re-run `driver setup`", body["matrix"]["detail"])
        self.assertNotIn("pip install", body["matrix"]["detail"])
        planted = self._repo(groups_yml="groups: [\"`pip install pyyaml`\n")
        _code, body = self._json(planted, which=READY_CLI)
        self.assertIs(False, body["matrix"]["ok"])
        self.assertIn("pip install pyyaml", body["matrix"]["detail"])
        self.assertIn("fix it or re-run `driver setup`", body["matrix"]["detail"])
        opening = "`%s` is no longer read" % repo_config.LEGACY_GROUPS_PATH
        versioned = self._repo()
        with open(os.path.join(versioned, repo_config.CONFIG_NAMES[0]), "w",
                  encoding="utf-8") as fh:
            fh.write('version: "%s"\n' % opening)
        _code, body = self._json(versioned, which=READY_CLI)
        self.assertIs(False, body["matrix"]["ok"])
        self.assertIn(opening, body["matrix"]["detail"])
        self.assertTrue(
            body["matrix"]["detail"].endswith("-- fix it or re-run `driver setup`"),
            body["matrix"]["detail"])

    # #2453: the twin of the two cases above, found by #2384's review. The
    # legacy-only config refusal already names the move that fixes the tree
    # (`driver migrate-config`), and `driver setup` REFUSES that tree -- its
    # `provision` raises "fix it or delete it; nothing was written" on any
    # config refusal -- so the appended tail pointed at a verb that cannot
    # help. No child process is needed: nothing is blocked here, the refusal
    # fires on the legacy file's presence with no root config beside it.
    def test_the_legacy_only_config_refusal_keeps_its_own_remedy(self):
        d = self._repo(legacy=True)  # no root config, so the legacy file is alone
        _code, body = self._json(d, which=READY_CLI)
        self.assertIs(False, body["matrix"]["ok"])
        self.assertIn("migrate-config", body["matrix"]["detail"])
        self.assertNotIn("driver setup", body["matrix"]["detail"])

    def test_the_legacy_file_beside_a_root_config_is_not_the_refusal(self):
        """What divides the case above from an ordinary tree: the same file
        BESIDE a valid root config is a DISCLOSURE ("present but no longer
        read; delete it"), not a refusal, so `doc.errors` is empty, the row
        reads the matrix, and `_with_remedy` is not reached at all. This is
        not a control on the matching rule -- no value of it can change this
        row. The rule's control is the planted `version:` case above."""
        d = self._repo(groups_yml=GROUPS_YML, legacy=True)
        _code, body = self._json(d, which=READY_CLI)
        self.assertIs(True, body["matrix"]["ok"], body["matrix"]["detail"])
        self.assertNotIn("migrate-config", body["matrix"]["detail"])


class TestTheReadyMachine(_VerbCase):

    def _with_a_finished_run(self, d, tag="claude-standard-repo-20260915-abcd1234"):
        folder = os.path.join(d, ".panopticon", "runs", tag)
        os.makedirs(folder)
        with open(os.path.join(folder, "host-capabilities.json"), "w",
                  encoding="utf-8") as fh:
            json.dump({"schema_version": 1, "host": "claude",
                       "probed_at": "2026-09-15T00:00:00Z",
                       "capabilities": {c: {"state": hosts.PROVEN, "by": "fixture",
                                            "detail": "fixture"}
                                        for c in hosts.CAPABILITIES}}, fh)
        os.symlink(tag, os.path.join(d, ".panopticon", "runs", "latest"))
        # #3671: a run folder is a run of this checkout only when its manifest names it.
        self.world = self._with_git(self._manifest(d, "claude"), READY_CLI)
        return tag, folder

    def test_it_exits_0_and_the_counts_and_tag_are_right(self):
        d = self._repo(groups_yml=GROUPS_YML)
        tag, _folder = self._with_a_finished_run(d)
        code, body = self._json(d, **self.world)
        self.assertEqual(0, code, json.dumps(body, indent=2))
        self.assertIs(True, body["ready"])
        self.assertEqual(2, body["matrix"]["groups"])
        # #1681 Task 7 (R12): the committed root `panopticon.yml` is claimed
        # by the Commons `Config` category, so it does not inflate code_files
        # (same reckoning as TestBothFileListingsAgree below).
        self.assertEqual(2, body["matrix"]["code_files"])
        self.assertEqual(1, body["matrix"]["tests_files"])
        self.assertEqual(tag, body["existing_run"]["tag"])
        self.assertEqual(0, body["existing_run"]["pending"])
        # F3: a run folder with nothing pending is `started`, never `none` --
        # `none` means "no run in this tree", and a --json consumer keying on
        # `status` alone must be able to tell the two apart.
        self.assertEqual("started", body["existing_run"]["status"])

    def test_the_last_run_s_capabilities_are_read_back_not_re_probed(self):
        d = self._repo(groups_yml=GROUPS_YML)
        self._with_a_finished_run(d)
        _code, body = self._json(d, **self.world)
        self.assertIs(True, body["capabilities"]["measured"])
        self.assertEqual("claude", body["capabilities"]["host"])
        self.assertEqual({c: hosts.PROVEN for c in hosts.CAPABILITIES},
                         body["capabilities"]["states"])

    def test_with_no_artifact_the_capabilities_row_says_so(self):
        d = self._repo(groups_yml=GROUPS_YML)
        _code, body = self._json(d, which=READY_CLI)
        self.assertIs(False, body["capabilities"]["measured"])
        self.assertIn("not measured", body["capabilities"]["detail"])
        self.assertEqual({}, body["capabilities"]["states"])

    def test_a_checkpointed_run_reports_what_is_still_pending(self):
        d = self._repo(groups_yml=GROUPS_YML)
        _tag, folder = self._with_a_finished_run(d)
        done = os.path.join(folder, "findings-Core-COD.json")
        with open(done, "w", encoding="utf-8") as fh:
            json.dump({"findings": []}, fh)
        with open(os.path.join(folder, "dispatch-request.json"), "w",
                  encoding="utf-8") as fh:
            json.dump({"schema_version": 1, "run_id": "x", "checkpoint": "review",
                       "group": None,
                       "entries": [{"id": "a", "out_file": done},
                                   {"id": "b", "out_file": os.path.join(
                                       folder, "findings-Core-SEC.json")},
                                   {"id": "c", "out_file": os.path.join(
                                       folder, "findings-Tests-TST.json")}]}, fh)
        code, body = self._json(d, **self.world)
        self.assertEqual(0, code)
        self.assertEqual("checkpoint", body["existing_run"]["status"])
        self.assertEqual(2, body["existing_run"]["pending"])

    def test_a_ready_machine_says_so_in_the_table_too(self):
        d = self._repo(groups_yml=GROUPS_YML)
        code, text = self._run(d, which=READY_CLI)
        self.assertEqual(0, code)
        self.assertIn("READY", text)
        self.assertNotIn("NOT READY", text)


class TestItLaunchesNothingAndWritesNothing(_VerbCase):

    def _shims(self, names=("claude", "codex", "kimi", "gemini", "agy", "docker")):
        bin_dir = self._tmpdir()
        log = os.path.join(bin_dir, "launches.log")
        for name in names:
            path = os.path.join(bin_dir, name)
            with open(path, "w", encoding="utf-8") as fh:
                fh.write('#!/bin/sh\necho "$0 $@" >> %s\nexit 97\n' % log)
            os.chmod(path, 0o755)
        return bin_dir, log

    def test_the_cli_row_is_which_only(self):
        """The shims exit 97 and append to a log. `which` finds them; running
        one would be recorded. The log must not exist."""
        d = self._repo(groups_yml=GROUPS_YML)
        bin_dir, log = self._shims()
        # The one case that uses the REAL `shutil.which`: proving it finds a
        # binary without running it is the whole assertion, so stubbing the
        # lookup would delete the proof. PATH is still declared -- it is this
        # directory of shims and nothing else.
        code, body = self._json(d, path=bin_dir, stub_which=False)
        self.assertEqual(0, code)
        self.assertFalse(os.path.exists(log),
                         "driver readiness launched a binary: %s"
                         % (open(log).read() if os.path.exists(log) else ""))
        rows = {r["host"]: r for r in body["cli"]}
        self.assertEqual(sorted(rows), ["agy", "claude", "codex", "gemini", "kimi"])
        for host, row in rows.items():
            with self.subTest(host=host):
                self.assertIs(True, row["on_path"])
                self.assertEqual(os.path.join(bin_dir, host), row["path"])

    def test_every_cli_is_reported_absent_and_only_the_selected_one_gates(self):
        """A real `shutil.which` against an empty PATH. All five rows report
        `on_path: false`; only the host this invocation resolved to carries a
        remedy, and only it moves the exit code (fix round 2 -- a bare
        invocation resolves one, so this case exits 1 now where round 1
        exited 0)."""
        d = self._repo(groups_yml=GROUPS_YML)
        code, body = self._json(d, stub_which=False)
        self.assertEqual(1, code)
        self.assertEqual([False, False, False, False, False],
                         [r["on_path"] for r in body["cli"]])
        self.assertEqual(["claude"],
                         [r["host"] for r in body["cli"] if r["remedy"]])

    def test_it_writes_nothing_under_the_target(self):
        d = self._repo(groups_yml=GROUPS_YML)
        before = self._tree(d)
        self._json(d, image=1, which=READY_CLI)
        self.assertEqual(before, self._tree(d))

    @staticmethod
    def _tree(root):
        out = []
        for dirpath, dirnames, filenames in os.walk(root):
            if ".git" in dirnames:
                dirnames.remove(".git")
            for name in sorted(filenames):
                path = os.path.join(dirpath, name)
                out.append((os.path.relpath(path, root), os.path.getsize(path)))
        return sorted(out)


class TestTheSubSkillLookup(_VerbCase):

    def test_it_finds_a_sub_skill_in_a_host_s_plugin_tree_and_says_where(self):
        d = self._repo(groups_yml=GROUPS_YML)
        home = self._tmpdir()
        found = os.path.join(home, ".claude", "plugins", "marketplace",
                             "superpowers", "skills", "writing-plans")
        os.makedirs(found)
        with open(os.path.join(found, "SKILL.md"), "w", encoding="utf-8") as fh:
            fh.write("---\nname: writing-plans\n---\n")
        _code, body = self._json(d, home=home, which=READY_CLI)
        rows = {r["name"]: r for r in body["sub_skills"]}
        self.assertEqual(sorted(rows), sorted(readiness.REQUIRED_SUB_SKILLS))
        self.assertEqual(os.path.join(found, "SKILL.md"),
                         rows["superpowers:writing-plans"]["found_at"])
        self.assertIsNone(
            rows["superpowers:verification-before-completion"]["found_at"])

    def test_it_reaches_the_plugin_cache_layout_that_actually_ships(self):
        """The measured layout on a Claude Code workstation:
        `~/.claude/plugins/cache/<marketplace>/superpowers/<version>/skills/
        <leaf>/`. Five directories below the root -- deep enough that a star
        ladder grown by guesswork stops one level short, which is exactly what
        the first cut of this lookup did."""
        d = self._repo(groups_yml=GROUPS_YML)
        home = self._tmpdir()
        for leaf in ("writing-plans", "subagent-driven-development",
                     "verification-before-completion"):
            found = os.path.join(home, ".claude", "plugins", "cache",
                                 "claude-plugins-official", "superpowers",
                                 "6.3.0", "skills", leaf)
            os.makedirs(found)
            with open(os.path.join(found, "SKILL.md"), "w", encoding="utf-8") as fh:
                fh.write("---\nname: %s\n---\n" % leaf)
        _code, body = self._json(d, home=home, which=READY_CLI)
        self.assertEqual([], [r["name"] for r in body["sub_skills"]
                              if r["found_at"] is None])

    def test_a_missing_sub_skill_is_never_gating(self):
        d = self._repo(groups_yml=GROUPS_YML)
        code, body = self._json(d, which=READY_CLI)     # empty HOME by default
        self.assertEqual(0, code)
        self.assertEqual([None] * 3, [r["found_at"] for r in body["sub_skills"]])

    def test_the_roots_are_the_ones_skill_md_tells_a_host_about(self):
        """P02 wrote the roots down for a human; this verb searches them. One
        list, or the doc and the code send a host to different directories."""
        from tests.doc_helpers import SKILL_ROOTS
        documented = {r.replace("…/superpowers/", "").rstrip("/")
                      for r in SKILL_ROOTS}
        self.assertEqual(documented, set(readiness.SUB_SKILL_ROOTS))


class TestTheGuideRow(_VerbCase):

    def test_it_names_the_guide_inside_this_install_and_it_exists(self):
        d = self._repo(groups_yml=GROUPS_YML)
        _code, body = self._json(d, which=READY_CLI)
        self.assertEqual(hosts.guide_path(), body["guide"]["path"])
        self.assertIs(True, body["guide"]["exists"])

    def test_a_missing_guide_is_gating(self):
        d = self._repo(groups_yml=GROUPS_YML)
        with mock.patch.object(hosts, "guide_path",
                               return_value="/nowhere/PANOPTICON.md"):
            code, body = self._json(d, which=READY_CLI)
        self.assertEqual(1, code)
        self.assertEqual(["guide"], body["failed"])
        self.assertIs(False, body["guide"]["exists"])
        self.assertIn("reinstall", body["guide"]["detail"].lower())

    def test_a_missing_chapter_is_gating_too_and_the_remedy_names_it(self):
        """2026-09-24: the guide is an index plus one file per section. An
        install that kept the index and lost a chapter has the same hole in its
        contract as one that lost the whole guide -- and "the guide is missing"
        would be no help at all when eight of the nine files are right there,
        so the remedy names the file."""
        d = self._repo(groups_yml=GROUPS_YML)
        documents = hosts.guide_documents()
        self.assertGreater(len(documents), 1, documents)
        with mock.patch.object(
                hosts, "guide_documents",
                return_value=documents[:-1] + ["/nowhere/guide/notes.md"]):
            code, body = self._json(d, which=READY_CLI)
        self.assertEqual(1, code)
        self.assertEqual(["guide"], body["failed"])
        self.assertIs(False, body["guide"]["exists"])
        # The index is still where it was, and the row still reports it...
        self.assertEqual(hosts.guide_path(), body["guide"]["path"])
        # ...while the remedy names the one file that is gone, and nothing else.
        detail = body["guide"]["detail"]
        self.assertIn("docs/guide/notes.md", detail)
        self.assertNotIn("output.md", detail)
        self.assertIn("reinstall", detail.lower())


class TestTheVerbIsWiredLikeRunAndLoop(_VerbCase):

    def test_it_takes_target_and_host_and_json_and_nothing_else(self):
        args = driver.build_parser().parse_args(
            ["readiness", "/tmp", "--host", "claude", "--json"])
        self.assertEqual("readiness", args.verb)
        self.assertEqual("/tmp", args.target)
        self.assertEqual("claude", args.host)
        self.assertIs(True, args.json)
        # Not a run: none of `run`'s flags are accepted here.
        for flag in ("--no-tools", "--reset", "--security"):
            with self.subTest(flag=flag):
                with self.assertRaises(SystemExit):
                    with contextlib.redirect_stderr(io.StringIO()):
                        driver.build_parser().parse_args(
                            ["readiness", "/tmp", flag, "x"])
        # #3736: a delta flag is parsed, with any value, so that it is refused by name.
        err = io.StringIO()
        with self.assertRaises(SystemExit), contextlib.redirect_stderr(err):
            driver.parse_cli(["readiness", "/tmp", "--pr", "x"])
        self.assertIn("removed in 5.5 (#3736): --pr is refused", err.getvalue())

    def test_target_defaults_to_the_current_directory(self):
        args = driver.build_parser().parse_args(["readiness"])
        self.assertEqual(".", args.target)

    def test_the_selected_host_leads_the_cli_list(self):
        d = self._repo(groups_yml=GROUPS_YML)
        _code, body = self._json(d, "--host", "kimi",
                                 which={"kimi": "/opt/bin/kimi"})
        self.assertEqual("kimi", body["host"])
        self.assertEqual("kimi", body["cli"][0]["host"])
        self.assertIs(True, body["cli"][0]["selected"])


if __name__ == "__main__":
    unittest.main()


class TestTheSelectedHostsBinaryIsGating(_VerbCase):
    """Fix round 1, F2. `--host H` is a statement about how the run will be
    driven, and `loop_setup.resolve_mode` resolves it to HEADLESS whenever
    `runners/<H>.py` exists -- a fact about this repo, not about the machine.
    So `driver readiness --host claude && driver loop --host claude` on a box
    without `claude` used to greenlight a loop that resolves to headless and
    then cannot launch: exactly the failure class P10 exists to remove.

    The selected host's row therefore GATES, and says both ways out. Every
    other host's row stays informational -- the operator did not ask about
    them, and `driver loop` will not pick them.
    """

    def test_the_selected_hosts_missing_binary_takes_the_exit_code_to_1(self):
        d = self._repo(groups_yml=GROUPS_YML)
        code, body = self._json(d, "--host", "claude")   # nothing installed
        self.assertEqual(1, code)
        self.assertIn("cli", body["failed"])
        row = body["cli"][0]
        self.assertEqual("claude", row["host"])
        self.assertIs(True, row["selected"])
        self.assertIs(False, row["on_path"])

    def test_the_remedy_names_the_binary_and_the_exact_session_invocation(self):
        # A host the guard floor does not cover: session mode is a real way round
        # a missing binary for it.
        d = self._repo(groups_yml=GROUPS_YML)
        _code, text = self._run(d, "--host", "codex")
        for token in ("codex", "--mode session", "headless"):
            with self.subTest(token=token):
                self.assertIn(token, text)
        # The invocation has to be the one `orchestrate` really takes, not an
        # invented spelling.
        self.assertIn("driver loop --host codex --mode session", text)

    def test_a_missing_claude_is_told_to_install_claude_code_at_the_floor(self):
        # Gate run 1 (G5-3): the floor refuses a Claude host whose version cannot be
        # read in session mode too, so the remedy must not point there.
        d = self._repo(groups_yml=GROUPS_YML)
        _code, text = self._run(d, "--host", "claude")
        self.assertIn("install `claude` (Claude Code 2.1.295 or later)", text)
        self.assertIn("Session mode is no substitute here", text)
        self.assertNotIn("driver loop --host claude --mode session", text)

    def test_the_selected_row_is_marked_in_the_table(self):
        d = self._repo(groups_yml=GROUPS_YML)
        code, text = self._run(d, "--host", "claude",
                               which={"claude": "/opt/bin/claude",
                                      "codex": "/opt/bin/codex",
                                      "kimi": "/opt/bin/kimi"})
        self.assertEqual(0, code)
        cli_line = [ln for ln in text.splitlines() if ln.strip().startswith("cli")][0]
        self.assertIn("→ claude:", cli_line)
        self.assertNotIn("→ codex", cli_line)

    def test_a_present_binary_is_not_gating(self):
        d = self._repo(groups_yml=GROUPS_YML)
        code, body = self._json(d, "--host", "claude", which=READY_CLI)
        self.assertEqual(0, code)
        self.assertEqual([], body["failed"])
        self.assertEqual("/opt/bin/claude", body["cli"][0]["path"])

    def test_an_unselected_hosts_missing_binary_is_still_informational(self):
        d = self._repo(groups_yml=GROUPS_YML)
        # codex, kimi, agy and gemini absent
        code, body = self._json(d, "--host", "claude", which=READY_CLI)
        self.assertEqual(0, code)
        self.assertEqual([False, False, False, False],
                         [r["on_path"] for r in body["cli"] if not r["selected"]])

    def test_a_selected_host_with_no_cli_of_ours_still_gets_a_row(self):
        """`--host generic` used to list three hosts the operator did not ask
        about and say nothing about the one they did."""
        d = self._repo(groups_yml=GROUPS_YML)
        code, body = self._json(d, "--host", "generic")
        self.assertEqual(0, code)             # nothing to install; session only
        row = body["cli"][0]
        self.assertEqual("generic", row["host"])
        self.assertIs(True, row["selected"])
        self.assertIsNone(row["binary"])
        self.assertIsNone(row["on_path"])

    def test_gemini_selected_with_unconfigured_or_api_key_auth_and_unset_env_var_fails_with_remedy(self):
        d = self._repo(groups_yml=GROUPS_YML)
        home = self._tmpdir()
        os.makedirs(os.path.join(home, ".gemini"), exist_ok=True)
        # 1. Nothing configured: no selectedType, no oauth_creds.json, no GEMINI_API_KEY.
        with mock.patch.dict(os.environ, {}, clear=True):
            code_none, body_none = self._json(
                d, "--host", "gemini", home=home,
                which={"gemini": "/opt/bin/gemini"})
        self.assertEqual(1, code_none)
        self.assertEqual(["cli"], body_none["failed"])
        self.assertIn(
            "no Gemini auth configured: export GEMINI_API_KEY in the shell that runs panopticon",
            body_none["cli"][0]["remedy"] or "")

        # 2. selectedType == "gemini-api-key" without GEMINI_API_KEY.
        with open(os.path.join(home, ".gemini", "settings.json"), "w",
                  encoding="utf-8") as fh:
            json.dump({"security": {"auth": {"selectedType": "gemini-api-key"}}}, fh)
        with mock.patch.dict(os.environ, {}, clear=True):
            code, body = self._json(
                d, "--host", "gemini", home=home,
                which={"gemini": "/opt/bin/gemini"})
        self.assertEqual(1, code)
        self.assertEqual(["cli"], body["failed"])
        self.assertIn(
            "export GEMINI_API_KEY in the shell that runs panopticon",
            body["cli"][0]["remedy"] or "")

        # 3. Passes when GEMINI_API_KEY is exported (without leaking the value).
        with mock.patch.dict(os.environ, {"GEMINI_API_KEY": "secret-val"}, clear=True):
            code_ok, body_ok = self._json(
                d, "--host", "gemini", home=home,
                which={"gemini": "/opt/bin/gemini"})
        self.assertEqual(0, code_ok)
        self.assertEqual([], body_ok["failed"])
        self.assertIsNone(body_ok["cli"][0]["remedy"])
        self.assertNotIn("secret-val", json.dumps(body_ok))


class TestTheRowsThatSayNothingIsWrongSayItOnce(_VerbCase):
    """Fix round 1, F7. A field called `remedy` holding the string "ok"
    rendered as `tools-image   ok   ok`. There is no remedy when nothing is
    wrong, and `null` is how a JSON contract says that."""

    def test_a_healthy_tools_image_carries_no_remedy(self):
        d = self._repo(groups_yml=GROUPS_YML)
        _code, body = self._json(d, which=READY_CLI)
        self.assertIs(True, body["tools_image"]["ok"])
        self.assertIsNone(body["tools_image"]["remedy"])

    def test_and_the_table_cell_is_blank_rather_than_a_stutter(self):
        d = self._repo(groups_yml=GROUPS_YML)
        _code, text = self._run(d, which=READY_CLI)
        line = [ln for ln in text.splitlines()
                if ln.strip().startswith("tools-image")][0]
        self.assertEqual("tools-image   ok", line.strip())
        self.assertEqual(line, line.rstrip())      # no trailing whitespace


class TestTheNoGroupsRemedyNamesTheWayOut(_VerbCase):
    """Fix round 1, F4. `-f`/`-d`/`-g`/`--pr` reviews run fine without a
    committed matrix; only the whole-repo scope degrades to `._N` chunks. The
    verb shares no scope flag, so it reports the whole-repo answer -- and the
    remedy has to name the other way out, exactly as `tools_image`'s names
    `--no-tools`."""

    def test_it_names_the_scopes_that_need_no_matrix(self):
        d = self._repo()
        _code, body = self._json(d, which=READY_CLI)
        detail = body["matrix"]["detail"]
        self.assertIn("run `driver setup`", detail)
        for token in ("-f", "-d", "-g"):
            with self.subTest(token=token):
                self.assertIn(token, detail)
        self.assertNotIn("--pr", detail)    # #3735: withdrawn in 5.4, so not a way out


class TestTheAssumedHost(_VerbCase):
    """Fix round 2, item 1. A bare `driver readiness <target>` was the hole
    round 1 left open: with no `--host` there was no selected row, so the `cli`
    check was informational and the verb exited 0 on a machine with no host CLI
    at all -- while `driver loop <target>`, equally bare, resolves a host
    perfectly well (`--host`, else the run's manifest, else the driver's
    default) and would go looking for its binary.

    So the verb resolves the host through the SAME function the loop uses, and
    the document says which host it assumed and why.
    """

    def test_a_bare_invocation_gates_on_the_host_the_loop_would_pick(self):
        d = self._repo(groups_yml=GROUPS_YML)
        code, body = self._json(d)             # nothing installed
        self.assertEqual(1, code)
        self.assertIn("cli", body["failed"])
        self.assertEqual("claude", body["host"])
        self.assertEqual("default", body["selected_from"])
        self.assertIs(True, body["cli"][0]["selected"])
        self.assertEqual("claude", body["cli"][0]["host"])

    def test_an_existing_runs_manifest_wins_over_the_static_default(self):
        d = self._repo(groups_yml=GROUPS_YML)
        git = self._manifest(d, "kimi")
        # claude deliberately absent
        code, body = self._json(d, which={"kimi": "/opt/bin/kimi", "git": git},
                                path=os.path.dirname(git))
        self.assertEqual(0, code)
        self.assertEqual("kimi", body["host"])
        self.assertEqual("manifest", body["selected_from"])
        self.assertEqual("/opt/bin/kimi", body["cli"][0]["path"])

    def test_a_retired_manifest_host_is_refused_with_the_loops_remedy(self):
        # #3494 restored gemini as a 5/5 selectable host after its #1621
        # retirement; exercise the unselectable-manifest refusal on a patched
        # unselectable row.
        d = self._repo(groups_yml=GROUPS_YML)
        git = self._manifest(d, "retired-host")
        retired = hosts.HostSpec(name="retired-host", claims=frozenset(),
                                 driver_selectable=False)
        with mock.patch.dict(hosts.HOSTS, {"retired-host": retired}):
            code, body = self._json(d, which=dict(READY_CLI, git=git),
                                    path=os.path.dirname(git))
            expected_remedy = hosts.unselectable_host_message("retired-host", "loop")
        self.assertEqual(1, code)
        self.assertEqual(["cli"], body["failed"])
        self.assertEqual("manifest", body["selected_from"])
        self.assertEqual("retired-host", body["cli"][0]["host"])
        self.assertEqual(expected_remedy, body["cli"][0]["remedy"])

    def test_an_explicit_host_beats_the_manifest(self):
        d = self._repo(groups_yml=GROUPS_YML)
        git = self._manifest(d, "kimi")
        code, body = self._json(d, "--host", "codex",
                                which={"codex": "/opt/bin/codex", "git": git},
                                path=os.path.dirname(git))
        self.assertEqual(0, code)
        self.assertEqual("codex", body["host"])
        self.assertEqual("--host", body["selected_from"])

    def test_the_header_says_which_host_was_assumed_and_why(self):
        d = self._repo(groups_yml=GROUPS_YML)
        _code, text = self._run(d, which=READY_CLI)
        header = text.splitlines()[0]
        self.assertIn("host claude", header)
        self.assertIn("default", header)

    def test_it_resolves_through_the_loops_own_function(self):
        """One definition, not two. `orchestrate.loop` and this verb ask the
        same `runio.resolve_host`, so no precedence can drift between the check
        and the thing it is checking."""
        import scripts.orchestrate as orchestrate
        import scripts.phases.runio as runio
        self.assertFalse(hasattr(orchestrate, "_resolve_host"),
                         "orchestrate kept a second copy of the resolver")
        self.assertTrue(callable(runio.resolve_host))


class TestTheCapabilitiesRowIsThisRunsOwn(_VerbCase):
    """#3668. `driver readiness . --host agy --reset`, over a target whose run folder held a
    claude run, printed that run's posture as this one's: "all measured and PROVEN ... on host
    'claude'". The row now shows a stored posture only for the host the document is about, and
    never under `--reset`, which discards the folder the posture is stored in.
    """

    AGY = {"agy": "/opt/bin/agy"}

    def _stored_run(self, d, host, state=hosts.PROVEN, ours=True, tag_host=None):
        """A stored run measured on `host`. `ours` (#3671) writes the manifest that makes it a
        run of this checkout, on the same host, and sets `self.git` to the fixture git that
        manifest needs. `tag_host` names the folder for another host than the envelope's."""
        tag = "%s-standard-repo-20260915-abcd1234" % (tag_host or host)
        folder = os.path.join(d, ".panopticon", "runs", tag)
        os.makedirs(folder)
        if ours:
            self.git = self._manifest(d, tag_host or host)
        with open(os.path.join(folder, runio.HOST_CAPABILITIES), "w", encoding="utf-8") as fh:
            json.dump({"schema_version": 1, "host": host, "probed_at": "2026-09-15T00:00:00Z",
                       "capabilities": {c: {"state": state, "by": "fixture", "detail": "fixture"}
                                        for c in hosts.CAPABILITIES},
                       # The note the issue quotes: "replies are schema-constrained this run on
                       # host 'claude' -- --json-schema advertised, shape proven by one launch".
                       hosts.CLI_FLAGS: {hosts.OUTPUT_SCHEMA: {
                           "advertised": True, "flag": "--json-schema",
                           hosts.SHAPE: hosts.SHAPE_PROVEN, hosts.SHAPE_DETAIL: "fixture"}}}, fh)
        os.symlink(tag, os.path.join(d, ".panopticon", "runs", "latest"))

    def _row(self, d, *argv, **kw):
        """(the `--json` capabilities row, the table's capabilities line) for one invocation."""
        _code, body = self._json(d, *argv, **kw)
        _code, text = self._run(d, *argv, **kw)
        line, = [ln for ln in text.splitlines() if ln.split()[:1] == ["capabilities"]]
        self.assertIn(body["capabilities"]["detail"], line)
        return body["capabilities"], line

    def _assert_not_measured(self, row, line):
        self.assertEqual({"measured": False, "host": None, "states": {}, "unproven": []},
                         {key: row[key] for key in ("measured", "host", "states", "unproven")})
        self.assertIn("not measured", line)
        self.assertNotIn("PROVEN", line)
        self.assertNotIn("claude", line)

    def test_the_stored_posture_is_shown_for_the_host_it_was_measured_on(self):
        # The control: what the other tests must not see is really there to be seen.
        d = self._repo(groups_yml=GROUPS_YML)
        self._stored_run(d, "claude")
        row, line = self._row(d, "--host", "claude", **self._with_git(self.git, READY_CLI))
        self.assertIs(True, row["measured"])
        self.assertEqual("claude", row["host"])
        self.assertIn("all measured and PROVEN", line)
        self.assertIn("replies are schema-constrained this run on host 'claude'", line)

    def test_another_hosts_stored_posture_is_not_this_hosts(self):
        d = self._repo(groups_yml=GROUPS_YML)
        self._stored_run(d, "claude")
        row, line = self._row(d, "--host", "agy", **self._with_git(self.git, self.AGY))
        self._assert_not_measured(row, line)
        self.assertEqual(readiness.NOT_MEASURED_ON_HOST % "agy", row["detail"])
        self.assertIn("host agy", line)

    def test_another_hosts_unproven_posture_is_not_shown_either(self):
        d = self._repo(groups_yml=GROUPS_YML)
        self._stored_run(d, "claude", state=hosts.REFUTED)
        row, line = self._row(d, "--host", "agy", **self._with_git(self.git, self.AGY))
        self._assert_not_measured(row, line)

    def test_reset_discards_the_stored_posture_of_the_same_host(self):
        d = self._repo(groups_yml=GROUPS_YML)
        self._stored_run(d, "claude")
        row, line = self._row(d, "--host", "claude", "--reset",
                              **self._with_git(self.git, READY_CLI))
        self._assert_not_measured(row, line)
        self.assertEqual(readiness.NOT_MEASURED_AFTER_RESET, row["detail"])
        self.assertIn("--reset", line)

    def test_reset_and_another_host_together_show_nothing_stored(self):
        # The invocation in the issue.
        d = self._repo(groups_yml=GROUPS_YML)
        self._stored_run(d, "claude")
        row, line = self._row(d, "--host", "agy", "--reset", **self._with_git(self.git, self.AGY))
        self._assert_not_measured(row, line)

    def test_a_bare_invocation_compares_against_the_host_it_assumed(self):
        # No `--host` and no manifest: the document is about the default host. A run folder
        # with no manifest of this checkout's behind it is nobody's run (#3671), whatever host
        # it says it measured.
        d = self._repo(groups_yml=GROUPS_YML)
        self._stored_run(d, "agy", ours=False)
        row, line = self._row(d, which=READY_CLI)
        self.assertEqual(DEFAULT_HOST, self._json(d, which=READY_CLI)[1]["host"])
        self.assertIs(False, row["measured"])
        self.assertEqual(readiness.NOT_MEASURED_NOT_THIS_RUN, row["detail"])
        self.assertNotIn("PROVEN", line)
        self.assertNotIn("agy", line)

    def test_a_host_taken_from_the_manifest_reads_its_own_stored_posture(self):
        d = self._repo(groups_yml=GROUPS_YML)
        self._stored_run(d, "agy")
        row, line = self._row(d, **self._with_git(self.git, self.AGY))
        self.assertIs(True, row["measured"])
        self.assertEqual("agy", row["host"])
        self.assertIn("all measured and PROVEN", line)

    def test_with_no_stored_run_every_form_says_not_measured(self):
        for argv, which in (((), READY_CLI), (("--host", "agy"), self.AGY),
                            (("--reset",), READY_CLI), (("--host", "agy", "--reset"), self.AGY)):
            with self.subTest(argv=argv):
                d = self._repo(groups_yml=GROUPS_YML)
                row, line = self._row(d, *argv, which=which)
                self.assertIs(False, row["measured"])
                self.assertEqual(readiness.NOT_MEASURED, row["detail"])
                self.assertNotIn("PROVEN", line)

    def test_a_stored_host_is_matched_exactly(self):
        # The artifact is target-writable: a near-miss spelling is another host, and its text
        # is not echoed.
        for stored in ("Claude", "claude ", "claudex"):
            with self.subTest(stored=stored):
                d = self._repo(groups_yml=GROUPS_YML)
                # This checkout's own claude run, whose envelope names a near-miss host.
                self._stored_run(d, stored, tag_host="claude")
                row, line = self._row(d, "--host", "claude", **self._with_git(self.git, READY_CLI))
                self.assertIs(False, row["measured"])
                self.assertEqual(readiness.NOT_MEASURED_ON_HOST % "claude", row["detail"])
                self.assertNotIn("PROVEN", line)


class TestAHealthyCliRowReadsOk(_VerbCase):
    """Fix round 2, item 2. `_cli_gate` never returned True, so a selected host
    whose binary was right there rendered `--` -- the same token the rows that
    are never checked use. A row that CAN fail and did not say `ok`, like every
    other gating row."""

    def test_the_row_reads_ok_when_the_binary_is_there(self):
        d = self._repo(groups_yml=GROUPS_YML)
        code, text = self._run(d, "--host", "claude", which=READY_CLI)
        self.assertEqual(0, code)
        line = [ln for ln in text.splitlines() if ln.strip().startswith("cli")][0]
        self.assertRegex(line, r"^  cli\s+ok\s+→ claude:")

    def test_a_host_with_no_cli_of_ours_reads_ok_too(self):
        d = self._repo(groups_yml=GROUPS_YML)
        code, text = self._run(d, "--host", "generic")
        self.assertEqual(0, code)
        line = [ln for ln in text.splitlines() if ln.strip().startswith("cli")][0]
        self.assertRegex(line, r"^  cli\s+ok\s+→ generic:")

    def test_only_the_informational_rows_still_read_dashes(self):
        d = self._repo(groups_yml=GROUPS_YML)
        _code, text = self._run(d, "--host", "claude", which=READY_CLI)
        dashed = sorted(ln.split()[0] for ln in text.splitlines()
                        if ln.startswith("  ") and " -- " in ln + " ")
        # #3233: plus whichever run-plan rows have nothing to warn about here; all informational.
        self.assertEqual(["capabilities", "egress-proxy", "existing-run", "sub-skills"],
                         [name for name in dashed if name not in readiness_plan.ROWS])


class TestTheCiMachine(_VerbCase):
    """Fix round 3, and the reason this file has a rule about itself.

    A GitHub runner has git and python and no host CLI at all. Four cases
    here asserted exit 0 while inheriting the developer's PATH, where `claude`
    happens to be installed; they were green locally, green under the PATH
    shim (whose stubs include a `claude`), and red on every one of the four
    Python legs. Nothing was wrong with the verb -- round 2's default-host
    gating is exactly right, and "no host CLI on this machine" IS not-ready --
    the fixtures simply had not said which machine they meant.

    So: the ready-machine fixture, every gating input healthy, run with a
    literally empty PATH and no lookup stub. It is not ready, and the row that
    says so is the one CI was telling us about.
    """

    def test_the_ready_machine_is_not_ready_when_no_host_cli_exists(self):
        d = self._repo(groups_yml=GROUPS_YML)
        code, body = self._json(d, stub_which=False)     # empty PATH, real which
        self.assertEqual(1, code)
        self.assertEqual(["cli"], body["failed"])
        self.assertIs(True, body["guide"]["exists"])
        self.assertIs(True, body["matrix"]["ok"])
        self.assertIs(True, body["tools_image"]["ok"])
        row = body["cli"][0]
        self.assertEqual(DEFAULT_HOST, row["host"])
        self.assertIs(False, row["on_path"])
        self.assertIn("Claude Code 2.1.295 or later", row["remedy"])

    def test_and_the_same_fixture_is_ready_once_that_binary_exists(self):
        """The other half, so the case above is pinning the CLI row and not
        some unrelated breakage in the fixture."""
        d = self._repo(groups_yml=GROUPS_YML)
        code, body = self._json(d, which=READY_CLI)
        self.assertEqual(0, code)
        self.assertEqual([], body["failed"])


class TestBothFileListingsAgree(_VerbCase):
    """`_matrix_row` counts through `discovery.discover_repo_files`, which uses
    `git ls-files` when git is reachable and an `os.walk` when it is not. Every
    other case here runs with an empty PATH and therefore exercises the WALK.
    This one declares a PATH holding exactly one binary -- git -- so the two
    listings are pinned to the same answer instead of one of them going
    unmeasured."""

    def _git_only_path(self):
        git = shutil.which("git")
        if not git:
            self.skipTest("no git on PATH to link against")
        bin_dir = self._tmpdir()
        os.symlink(git, os.path.join(bin_dir, "git"))
        return bin_dir

    def test_the_counts_are_the_same_with_and_without_git(self):
        d = self._git_repo(groups_yml=GROUPS_YML)
        _code, walked = self._json(d, which=READY_CLI)
        _code, listed = self._json(d, which=READY_CLI, path=self._git_only_path())
        # #1681 Task 7 (R12): the committed root `panopticon.yml` is an
        # ordinary repo file both listings see, but the Commons `Config`
        # category claims it, so it does not count as a code file.
        self.assertEqual({"groups": 2, "code_files": 2, "tests_files": 1},
                         {k: walked["matrix"][k]
                          for k in ("groups", "code_files", "tests_files")})
        self.assertEqual(walked["matrix"], listed["matrix"])


class TestCapabilitiesRowHostShape(unittest.TestCase):
    """Re-review of item 25b: `_capabilities_row` took `host` raw while
    `headline()` goes through `host_of`, so a truthy non-string host produced
    one record saying both `measured: True` and "nobody looked", and a list
    raised `TypeError: unhashable type` out of the never-crashes readiness
    surface. Pre-existing (#1637 P10); the artifact is target-writable."""

    def _row_for(self, host):
        d = tempfile.mkdtemp()
        self.addCleanup(lambda: shutil.rmtree(d, ignore_errors=True))
        # #3671: the row reads the folder the run's own manifest names.
        own = {"host": "claude", "run_id": "abcd1234", "created": "2026-09-15T00:00:00Z",
               "security_mode": "standard"}
        folder = os.path.join(d, ".panopticon", "runs", run_manifest.run_tag(own))
        os.makedirs(folder)
        with open(os.path.join(folder, runio.HOST_CAPABILITIES), "w",
                  encoding="utf-8") as fh:
            json.dump({"host": host, "schema_version": 1,
                       "capabilities": {c: {"state": hosts.PROVEN, "by": "p",
                                            "detail": "d"}
                                        for c in hosts.CAPABILITIES}}, fh)
        return readiness._capabilities_row(d, "claude", own)

    def test_a_non_string_host_reads_as_not_measured(self):
        for host in (["claude"], {"name": "claude"}, 1, True):
            with self.subTest(host=host):
                row = self._row_for(host)
                self.assertIs(False, row["measured"])
                self.assertIsNone(row["host"])
                self.assertEqual({}, row["states"])
                self.assertEqual([], row["unproven"])
                # #3668 N1: an unreadable host is "no stored posture", not "another host's".
                self.assertEqual(readiness.NOT_MEASURED, row["detail"])

    def test_a_string_host_still_measures(self):
        row = self._row_for("claude")
        self.assertIs(True, row["measured"])
        self.assertEqual("claude", row["host"])
        self.assertEqual([], row["unproven"])

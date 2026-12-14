"""#3791 (owner's ruling, 2026-12-14, option (b)): Panopticon's own lockfile.

The root `requirements.txt` is what CI installs (`pip install --require-hashes
--no-deps -r requirements.txt`, then `pip install --no-deps -e .`) and what the
self-scan's offline osv-scanner audits. It is kept in step two ways:

- statically, everywhere: every requirement `pyproject.toml` declares is pinned here,
  within its specifier, each pin hash-locked and without a marker;
- in CI, after that install: every pin is installed at exactly its version, and the
  closure of `panopticon[dev]` holds nothing unpinned and the lockfile nothing stale.

And the reason it exists: on the self-scan's own path (`run_tools.py --deps`, no
`--online`, then `security_gate.py`), this tree's Python is audited and the gate
passes; the same root without the lockfile is `needs_online`, and the gate fails.
"""

import contextlib
import io
import json
import os
import shutil
import sys
import tempfile
import tomllib
import unittest
from importlib import metadata
from unittest import mock

from packaging.markers import Marker
from packaging.requirements import Requirement
from packaging.utils import canonicalize_name
from packaging.version import Version

import pin_requirements
import scripts.run_tools as run_tools
import scripts.security_gate as gate
import scripts.tools_manifest as tools_manifest

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LOCKFILE = os.path.join(REPO, "requirements.txt")
PYPROJECT = os.path.join(REPO, "pyproject.toml")
SELF = "panopticon"
# Every interpreter CI runs the suite on (`ci.yml`'s matrices): a pin reached on
# any one of them is in use, and the lockfile carries no marker.
CI_PYTHONS = ("3.11", "3.12", "3.13", "3.14")
# The one package the lockfile does not pin, and why. actionlint-py publishes an
# sdist only, which builds by downloading the actionlint binary; `bump_pins` never
# hash-pins an sdist. The lint job installs it by its exact pyproject.toml pin.
NOT_LOCKED = {"actionlint-py": "sdist only: no wheel to hash-pin"}
# What the CI half says when the install it checks is not the lockfile's.
INSTALL_STEP = ("every ci.yml 'Install dependencies' step must run `pip install "
                "--require-hashes --no-deps -r requirements.txt` and then `pip install "
                "--no-deps -e .` (#3791)")
# The self-scan's own arguments (`.github/workflows/security.yml`).
SELF_SCAN_EXCLUDES = ("tests/fixtures/**", "tests/goldens/tool-raw/**")


def lockfile_pins(text):
    """({canonical name: (version, [hash options])}, [problems]) for a lockfile's text."""
    pins, unsupported = pin_requirements.parse_requirement_options(text)
    problems = ["line %d is not a hash-locked `name==version` pin: %s" % (lineno, line[:80])
                for lineno, line in unsupported]
    out = {}
    for name, version, hashes in pins:
        key = canonicalize_name(name)
        if key in out:
            problems.append("%s is pinned twice" % name)
        if not hashes:
            problems.append("%s==%s has no --hash" % (name, version))
        out[key] = (version, hashes)
    return out, problems


def declared_requirements(pyproject):
    """Every requirement pyproject declares: the runtime list, each optional
    extra and each dependency group, minus the package's own `panopticon[...]`."""
    project = pyproject["project"]
    rows = list(project.get("dependencies", []))
    for extra in project.get("optional-dependencies", {}).values():
        rows.extend(extra)
    for group in pyproject.get("dependency-groups", {}).values():
        rows.extend(row for row in group if isinstance(row, str))
    reqs = [Requirement(row) for row in rows]
    return [req for req in reqs if canonicalize_name(req.name) != SELF]


def static_drift(pins, declared):
    """What the lockfile owes pyproject.toml: each declared requirement pinned within
    its specifier (bar `NOT_LOCKED`, which must then not be pinned)."""
    problems = []
    for req in declared:
        key = canonicalize_name(req.name)
        if key in NOT_LOCKED:
            if key in pins:
                problems.append("%s is listed as not locked (%s) but is pinned"
                                % (req.name, NOT_LOCKED[key]))
            continue
        if key not in pins:
            problems.append("%s is declared in pyproject.toml (%s) and not pinned"
                            % (req.name, req))
        elif not req.specifier.contains(Version(pins[key][0]), prereleases=True):
            problems.append("%s==%s does not satisfy pyproject.toml's %s"
                            % (req.name, pins[key][0], req))
    return problems


def _environments():
    for python in CI_PYTHONS:
        yield {"python_version": python, "python_full_version": python + ".0",
               "sys_platform": "linux", "platform_system": "Linux", "os_name": "posix",
               "platform_python_implementation": "CPython",
               "implementation_name": "cpython", "extra": ""}


def _applies(req, extras):
    """Whether `req` is required on some CI leg, for the given extras of its owner."""
    if req.marker is None:
        return True
    marker = Marker(str(req.marker))
    return any(marker.evaluate(dict(env, extra=extra))
               for env in _environments() for extra in ("",) + tuple(extras))


def installed_drift(pins, distribution=metadata.distribution):
    """What the running environment owes the lockfile, after CI's lockfile install:
    every pin installed at its version; the closure of `panopticon[test,dev]` over
    the installed metadata pinned (bar `NOT_LOCKED`); and no pin outside it."""
    problems = []
    for key, (version, _hashes) in sorted(pins.items()):
        try:
            installed = distribution(key).version
        except metadata.PackageNotFoundError:
            problems.append("%s==%s is pinned and not installed" % (key, version))
            continue
        if Version(installed) != Version(version):
            problems.append("%s is installed at %s, and the lockfile pins %s"
                            % (key, installed, version))
    reached, todo, visited = set(), [(SELF, ("test", "dev"))], set()
    while todo:
        name, extras = todo.pop()
        if (name, extras) in visited:
            continue
        visited.add((name, extras))
        try:
            dist = distribution(name)
        except metadata.PackageNotFoundError:
            problems.append("%s is required and not installed" % name)
            continue
        for row in dist.requires or []:
            req = Requirement(row)
            key = canonicalize_name(req.name)
            if not _applies(req, extras) or key in NOT_LOCKED:
                continue
            if key == SELF:
                todo.append((SELF, tuple(req.extras)))
                continue
            unpinned = "%s requires %s, which the lockfile does not pin" % (
                dist.metadata["Name"], req)
            if key not in pins and unpinned not in problems:
                problems.append(unpinned)
            if key not in reached:
                reached.add(key)
                todo.append((key, tuple(req.extras)))
    problems.extend("%s is pinned and nothing in panopticon[test,dev] requires it" % key
                    for key in sorted(set(pins) - reached))
    return problems


def _read_pins():
    with open(LOCKFILE, encoding="utf-8") as fh:
        return lockfile_pins(fh.read())


class TestTheLockfileIsInStepWithPyproject(unittest.TestCase):
    def test_every_line_is_a_hash_locked_pin_without_a_marker(self):
        pins, problems = _read_pins()
        self.assertEqual([], problems)
        self.assertGreater(len(pins), 10)
        with open(LOCKFILE, encoding="utf-8") as fh:
            requirements = [line for line in fh.read().split("\n")
                            if "==" in line and not line.startswith("#")]
        self.assertEqual([], [line for line in requirements if ";" in line])

    def test_every_declared_requirement_is_pinned_within_its_specifier(self):
        with open(PYPROJECT, "rb") as fh:
            declared = declared_requirements(tomllib.load(fh))
        self.assertEqual([], static_drift(_read_pins()[0], declared))

    def test_the_static_check_names_each_kind_of_drift(self):
        pins = {"pyyaml": ("6.0.3", ["sha256:" + "0" * 64]),
                "actionlint-py": ("1.7.12.25", ["sha256:" + "1" * 64])}
        declared = [Requirement("pyyaml>=6.0.4"), Requirement("jsonschema>=4.26.0"),
                    Requirement("actionlint-py==1.7.12.25")]
        self.assertEqual([
            "pyyaml==6.0.3 does not satisfy pyproject.toml's pyyaml>=6.0.4",
            "jsonschema is declared in pyproject.toml (jsonschema>=4.26.0) and not pinned",
            "actionlint-py is listed as not locked (sdist only: no wheel to hash-pin) "
            "but is pinned"], static_drift(pins, declared))
        self.assertEqual(["line 1 is not a hash-locked `name==version` pin: pyyaml>=6",
                          "ruff==0.17.7 has no --hash"],
                         lockfile_pins("pyyaml>=6\nruff==0.17.7\n")[1])

    def test_the_lockfile_is_one_of_the_hash_checked_files(self):
        import requirement_policy
        self.assertIn("requirements.txt", requirement_policy.REQUIREMENTS_FILES)


class _Dist:
    def __init__(self, name, version, requires=()):
        self.version = version
        self.requires = list(requires)
        self.metadata = {"Name": name}


def _fake(dists):
    def distribution(name):
        key = canonicalize_name(name)
        if key not in dists:
            raise metadata.PackageNotFoundError(name)
        return dists[key]
    return distribution


class TestWhatCIInstalledIsTheLockfile(unittest.TestCase):
    """The in-CI half. It runs where GitHub Actions runs the suite, after the lockfile
    install, and fails -- never skips -- when that install did not happen."""

    def test_ci_installed_exactly_the_lockfile(self):
        if os.environ.get("GITHUB_ACTIONS") != "true":
            self.skipTest("the installed environment is checked in CI, where it is the "
                          "lockfile's; a developer's own environment need not be")
        problems = installed_drift(_read_pins()[0])
        self.assertEqual([], problems, "CI did not install the lockfile: %s.\n%s"
                         % (INSTALL_STEP, "\n".join(problems)))

    def test_each_kind_of_drift_is_named(self):
        pins = {"pytest": ("9.2.0", ["h"]), "pluggy": ("1.7.0", ["h"]),
                "stale": ("1.0", ["h"]), "absent": ("2.0", ["h"])}
        dists = {
            "panopticon": _Dist("panopticon", "5.4.0", [
                "pyyaml>=6", 'pytest>=9; extra == "test"', 'panopticon[test]; extra == "dev"',
                'actionlint-py==1.7.12.25; extra == "dev"', 'colorama; sys_platform == "win32"']),
            "pytest": _Dist("pytest", "9.3.0", ["pluggy>=1.5"]),
            "pluggy": _Dist("pluggy", "1.7.0"),
            "pyyaml": _Dist("PyYAML", "6.0.4"),
            "stale": _Dist("stale", "1.0"),
        }
        self.assertEqual([
            "absent==2.0 is pinned and not installed",
            "pytest is installed at 9.3.0, and the lockfile pins 9.2.0",
            "panopticon requires pyyaml>=6, which the lockfile does not pin",
            "absent is pinned and nothing in panopticon[test,dev] requires it",
            "stale is pinned and nothing in panopticon[test,dev] requires it",
        ], installed_drift(pins, _fake(dists)))

    def test_the_lockfile_install_leaves_nothing_to_say(self):
        pins = {"pytest": ("9.2.0", ["h"]), "pluggy": ("1.7.0", ["h"]),
                "pyyaml": ("6.0.4", ["h"])}
        dists = {
            "panopticon": _Dist("panopticon", "5.4.0", [
                "pyyaml>=6", 'pytest>=9; extra == "test"', 'panopticon[test]; extra == "dev"']),
            "pytest": _Dist("pytest", "9.2.0", ["pluggy>=1.5", 'tomli; python_version < "3.11"']),
            "pluggy": _Dist("pluggy", "1.7.0"),
            "pyyaml": _Dist("PyYAML", "6.0.4"),
        }
        self.assertEqual([], installed_drift(pins, _fake(dists)))

    def test_the_failure_names_the_missing_install_step(self):
        # Before the ci.yml change lands, CI runs the suite on what `pip install -e
        # ".[test]"` resolved: the message must say which step is missing.
        with mock.patch.dict(os.environ, {"GITHUB_ACTIONS": "true"}), \
                mock.patch.object(sys.modules[__name__], "installed_drift",
                                  return_value=["pytest is installed at 9.3.0, and the "
                                                "lockfile pins 9.2.0"]):
            result = unittest.TestResult()
            TestWhatCIInstalledIsTheLockfile("test_ci_installed_exactly_the_lockfile").run(result)
        self.assertEqual((1, 0), (len(result.failures), len(result.skipped)))
        self.assertIn("pip install --require-hashes --no-deps -r requirements.txt",
                      result.failures[0][1])
        self.assertIn("pytest is installed at 9.3.0", result.failures[0][1])


def _self_scan_receipt(target):
    """The manifest the self-scan writes for `target` (security.yml: `run_tools.py
    --deps --security redteam`, its two excludes, no --online), with docker absent so
    nothing runs: the runner's own selection and its own receipt functions."""
    with tempfile.TemporaryDirectory() as out:
        manifest = os.path.join(out, "manifest.json")
        argv = ["--target", target, "--out", os.path.join(out, "tools"),
                "--manifest", manifest, "--security", "redteam", "--deps"]
        for glob in SELF_SCAN_EXCLUDES:
            argv += ["--exclude", glob]
        with mock.patch.object(run_tools, "docker_available", return_value=None), \
                contextlib.redirect_stderr(io.StringIO()), \
                contextlib.redirect_stdout(io.StringIO()):
            assert run_tools.main(argv) == 0
        with open(manifest, encoding="utf-8") as fh:
            data = json.load(fh)
    # As if every selected scanner ran and wrote a capture: what is left to fail is the
    # receipt's, which this issue is about.
    data["produced"], data["missing"] = list(data["selected"]), []
    data["dependency_audit"]["produced"] = list(data["dependency_audit"]["selected"])
    return data


class TestTheSelfScanGatePath(unittest.TestCase):
    """The self-scan's CI gate path on this tree, no scanner and no model run."""

    def test_this_tree_audits_python_offline_and_the_gate_passes(self):
        manifest = _self_scan_receipt(REPO)
        receipt = manifest["dependency_audit"]
        self.assertIn("python", receipt["applicable"])
        self.assertIn("osv-scanner", receipt["selected"])
        self.assertEqual({}, receipt["unaudited"])
        self.assertEqual(([], []), gate.dependency_audit(manifest, {}))

    def test_the_same_root_without_the_lockfile_is_needs_online_and_fails(self):
        # main's root before this change: every root file but `requirements.txt`.
        with tempfile.TemporaryDirectory() as tree:
            for name in os.listdir(REPO):
                path = os.path.join(REPO, name)
                if name != "requirements.txt" and os.path.isfile(path) \
                        and not os.path.islink(path):
                    shutil.copyfile(path, os.path.join(tree, name))
            manifest = _self_scan_receipt(tree)
        # No root file osv-scanner reads, so it is not even selected: no auditor at all
        # (#3269), and Python is recorded as needing --online (#3700).
        self.assertNotIn("osv-scanner", manifest["selected"])
        self.assertEqual({"python": "needs_online"}, manifest["dependency_audit"]["unaudited"])
        self.assertEqual(
            [gate.DEPENDENCY_AUDIT_GAP,
             "dependency audit: " + tools_manifest.unaudited_sentence("python", "needs_online")],
            gate.dependency_audit(manifest, {})[0])


if __name__ == "__main__":
    unittest.main()

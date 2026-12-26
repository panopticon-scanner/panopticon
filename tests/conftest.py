"""Establish isolated test HOME and refuse unsafe roots or live launches."""
import atexit
import os
import shlex
import shutil
import sys
import tempfile

import pytest


def _refuse_repository_temp_root(path, source):
    """Keep disposable test roots outside checkouts without executing Git.

    Resolve symlinks first; a .git directory and a linked-worktree gitfile both
    establish a boundary. Do this before HOME setup or test collection: a
    nominal non-Git fixture inside a checkout otherwise discovers its ancestor.
    """
    if not path:
        return
    resolved = os.path.realpath(os.path.abspath(os.fspath(path)))
    ancestor = resolved
    while True:
        if os.path.lexists(os.path.join(ancestor, ".git")):
            raise pytest.UsageError(
                "%s resolves inside a Git checkout (%s). Use an external temp "
                "directory for TMPDIR and --basetemp before running tests."
                % (source, resolved))
        parent = os.path.dirname(ancestor)
        if parent == ancestor:
            break
        ancestor = parent


def _check_explicit_basetemp(arguments):
    for index, argument in enumerate(arguments):
        if argument.startswith("--basetemp="):
            _refuse_repository_temp_root(argument.split("=", 1)[1], "--basetemp")
        elif argument == "--basetemp" and index + 1 < len(arguments):
            _refuse_repository_temp_root(arguments[index + 1], "--basetemp")


# Import-time checks precede all registry/HOME setup below. The parsed option
# hook also covers addopts from config files and pytest.main([...]) callers.
_refuse_repository_temp_root(tempfile.gettempdir(), "effective tempfile root")
_check_explicit_basetemp(sys.argv[1:])
_check_explicit_basetemp(shlex.split(os.environ.get("PYTEST_ADDOPTS", "")))


def pytest_configure(config):
    _refuse_repository_temp_root(config.getoption("basetemp"), "--basetemp")
    _own_the_bytecode_check(config)


# --- #3848: no bytecode in the checkout when the session asked for none ------
# PYTHONDONTWRITEBYTECODE stops every child that inherits the environment and
# reads it. A child started with `python -I` reads no PYTHON* variable: one that
# imports a module of the repo writes `__pycache__/` beside it all the same, and
# a harness that needs the clone clean afterwards fails on files no test names.
# `-B` beside `-I` stops that child too. This holds the suite to it: when the
# variable is set, the session fails if bytecode appeared under `skill/` or
# `devtools/`, and says which files.
#
# One process owns the check, the one that started the session. xdist workers and
# child pytest runs (tests/test_temp_root_guard.py loads this file as a plugin)
# inherit the marker below and stand down. What their tests write, the owner sees:
# it looks once every worker has finished.
#
# What the owner found at its start is kept on its own config, and its marker
# leaves the environment with it. A process can run more than one session
# (`pytest.main` twice), and may or may not load this file again for the second:
# either way each session answers for what was written during it, and no other.
_BYTECODE_ROOTS = tuple(
    os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), name)
    for name in ("skill", "devtools"))
_BYTECODE_GUARD = "PANOPTICON_TEST_BYTECODE_GUARD"
_BYTECODE_AT_START = pytest.StashKey[tuple]()   # set on the owner's config, and on no other
_BYTECODE_VERDICT = pytest.StashKey[tuple]()


def _bytecode_files(roots):
    """Every `.pyc` file under a `__pycache__` directory below `roots`, and
    `{directory: reason}` for each directory that could not be listed. Such a
    directory is not an empty one: what it holds is unknown.

    #3859: only `.pyc` is bytecode. Any file there counted, and a `.DS_Store` failed
    the session with advice about `-B`. And a directory that is a link is followed,
    `__pycache__` or a package: Python writes bytecode through it, so it lands
    outside the checkout, where a walk that did not follow links never looked. Each
    real directory is walked once, so a link back to a parent ends the walk. A file
    is named by its path in the checkout."""
    found, unlisted, seen = set(), {}, set()

    def could_not_list(error):
        unlisted[error.filename] = error.strerror

    for root in roots:
        for folder, dirs, files in os.walk(root, onerror=could_not_list, followlinks=True):
            real = os.path.realpath(folder)
            if real in seen:
                dirs[:] = []
                continue
            seen.add(real)
            if os.path.basename(folder) == "__pycache__":
                found.update(os.path.join(folder, name) for name in files
                             if name.endswith(".pyc"))
    return found, unlisted


def _own_the_bytecode_check(config):
    """At configure: before a test runs, and before xdist starts a worker."""
    if os.environ.get("PYTHONDONTWRITEBYTECODE") and not os.environ.get(_BYTECODE_GUARD):
        config.stash[_BYTECODE_AT_START] = _bytecode_files(_BYTECODE_ROOTS)
        os.environ[_BYTECODE_GUARD] = "1"


def pytest_unconfigure(config):
    # After `pytest_sessionfinish`, and also when the session never started.
    if _BYTECODE_AT_START in config.stash:
        os.environ.pop(_BYTECODE_GUARD, None)


@pytest.hookimpl(tryfirst=True)
def pytest_sessionstart(session):
    """#3859: the check runs as late as pytest lets it. It ran in this conftest's
    `pytest_sessionfinish`, and a plugin loaded with `-p` is registered earlier, so
    its own `pytest_sessionfinish` or `pytest_unconfigure` ran after the check: a
    child it launched without `-B` wrote bytecode, and the session passed. A config
    cleanup runs after every `pytest_unconfigure`, and the exit code is read after
    it. As late as possible is all it is: a cleanup registered after this one (a
    `-p` plugin's, at its own configure) still runs after it, cleanups being last
    in, first out."""
    if _BYTECODE_AT_START not in session.config.stash:
        return

    def check_last():
        _bytecode_verdict(session)
        reporter = session.config.pluginmanager.get_plugin("terminalreporter")
        if reporter is not None:
            _bytecode_report(reporter, session.config)
    session.config.add_cleanup(check_last)


def _bytecode_verdict(session):
    at_start = session.config.stash.get(_BYTECODE_AT_START, None)
    if at_start is None:
        return
    before, unlisted_before = at_start
    after, unlisted_after = _bytecode_files(_BYTECODE_ROOTS)
    # A file under a directory that could not be listed at the start may be old.
    new = sorted(path for path in after - before
                 if not any(path.startswith(folder + os.sep) for folder in unlisted_before))
    unlisted = [(folder, folders[folder], when)
                for when, folders in (("started", unlisted_before), ("finished", unlisted_after))
                for folder in sorted(folders)]
    if not new and not unlisted:
        return
    session.config.stash[_BYTECODE_VERDICT] = (new, unlisted)
    # A session that would have passed fails: on new bytecode, and on a directory the
    # check could not see into. One that already failed, or was interrupted, keeps the
    # code it has.
    if session.exitstatus in (pytest.ExitCode.OK, pytest.ExitCode.NO_TESTS_COLLECTED):
        session.exitstatus = pytest.ExitCode.TESTS_FAILED


def _bytecode_report(terminalreporter, config):
    new, unlisted = config.stash.get(_BYTECODE_VERDICT, ((), ()))
    checkout = os.path.dirname(_BYTECODE_ROOTS[0])
    if new:
        terminalreporter.section("bytecode written into the checkout (#3848)", red=True, bold=True)
        terminalreporter.line(
            "PYTHONDONTWRITEBYTECODE is set, and %d bytecode file(s) appeared under skill/ "
            "or devtools/:" % len(new))
        for path in new:
            terminalreporter.line("  " + os.path.relpath(path, checkout))
        terminalreporter.line(
            "A child started with `python -I` reads no PYTHON* variable. Put `-B` beside "
            "`-I` in the launch the test builds.")
    if unlisted:
        terminalreporter.section("bytecode check incomplete (#3848)", red=True, bold=True)
        terminalreporter.line(
            "PYTHONDONTWRITEBYTECODE is set, and %d directory(ies) under skill/ or devtools/ "
            "could not be listed:" % len({folder for folder, _reason, _when in unlisted}))
        for folder, reason, when in unlisted:
            terminalreporter.line("  %s: %s (when the session %s)"
                                  % (os.path.relpath(folder, checkout), reason, when))
        terminalreporter.line(
            "The session cannot say that no bytecode appeared under them.")


# --- Family guardrails section 3, Suite: "tests use temp dirs only ... never
# a home directory". The session-mode usage probe resolves
# `~/.claude/projects/<slug>` whenever a caller passes no `home=`, and four
# `run_probes("claude", ...)` calls in the wiring tests did exactly that -- so
# on a workstation whose real home held transcripts for the test's cwd the
# probe answered differently from CI (found by the Claude family PR's review
# workflow). One throwaway home for the whole process rather than four
# `home=` arguments: a future caller cannot reach the real one by forgetting.
# Set HERE, before `scripts.hosts` below expands `~` into the registry's
# registration dirs at import, so those import-time expansions and every
# test-time `expanduser("~")` name the same empty directory (a per-test
# fixture would leave the registry pointing at the real home and the two
# disagreeing). Tests that commit to temp repos set their identity with
# `-c user.name=`, so the operator's global config going out of reach
# changes nothing they measure.
#
# Reuse the isolated home in child pytest processes through the environment.
_TEST_HOME = os.environ.get("PANOPTICON_TEST_HOME")
if not _TEST_HOME:
    _TEST_HOME = tempfile.mkdtemp(prefix="panopticon-test-home-")
    os.environ["PANOPTICON_TEST_HOME"] = _TEST_HOME
    atexit.register(shutil.rmtree, _TEST_HOME, ignore_errors=True)
os.environ["HOME"] = _TEST_HOME
os.environ["USERPROFILE"] = _TEST_HOME        # Windows' spelling of the same thing

# The run_tools unit seams inject a runner and therefore need no Docker
# installation, but executable-provenance resolution deliberately happens
# before that seam. Give hosts without a Docker CLI one harmless external
# candidate so those tests remain about their injected runner. Hostile-PATH
# boundary tests replace PATH explicitly and therefore still exercise the real
# resolver refusal.
# #3222: `--pr` resolves `gh` the same way before its injected runner is
# reached, so a host without the GitHub CLI gets one too.
_MISSING_CLIS = [name for name in ("docker", "gh") if shutil.which(name) is None]
if _MISSING_CLIS:
    _TEST_BIN = tempfile.mkdtemp(prefix="panopticon-test-bin-")
    atexit.register(shutil.rmtree, _TEST_BIN, ignore_errors=True)
    for _name in _MISSING_CLIS:
        _stub = os.path.join(_TEST_BIN, _name)
        with open(_stub, "w", encoding="utf-8") as _fh:
            _fh.write("#!/bin/sh\nexit 99\n")
        os.chmod(_stub, 0o700)
    os.environ["PATH"] = os.pathsep.join([_TEST_BIN, os.environ.get("PATH", "")])

# #3271: the run-stamp key lives operator-side. The suite gets its own, so no
# test reads or creates the operator's real `~/.local/state/panopticon` key;
# child processes inherit it with the rest of the environment.
_STATE_DIR = tempfile.mkdtemp(prefix="panopticon-test-state-")
atexit.register(shutil.rmtree, _STATE_DIR, ignore_errors=True)
os.environ["PANOPTICON_STATE_DIR"] = _STATE_DIR

# #3582: model fallbacks are off by default under CI. The suite pins them ON, so a
# laptop and GitHub Actions resolve the same policies; a test of strictness sets
# PANOPTICON_MODEL_STRICT (or CI with it unset) itself.
os.environ["PANOPTICON_MODEL_STRICT"] = "0"

# --- #1515: no live scanner containers from the unit suite -------------------
# driver.run() advances into tools_execute unless --no-tools; run_tools then
# asks docker_available() whether to launch `docker run --memory 6g --cpus 4`
# scanners. On ubuntu-latest the image is absent so the answer is no; on a
# workstation that has built it the answer is YES, and a plain `pytest tests/`
# becomes a resource event running a DIFFERENT branch from the one CI proves.
# Refuse the daemon by default and make reaching it an explicit, marked choice.
import subprocess  # noqa: E402


import scripts.app_trace as _app_trace  # noqa: E402
import scripts.codex_host as _codex_host  # noqa: E402
import scripts.run_tools as _run_tools  # noqa: E402
import scripts.probes.agy as _agy_probes  # noqa: E402
import scripts.probes.gemini as _gemini_probes  # noqa: E402
import scripts.probes.kimi as _kimi_probes  # noqa: E402
import scripts.runners.agy as _agy_runner  # noqa: E402
import scripts.runners.base as _runners_base  # noqa: E402
import scripts.runners.claude as _claude_runner  # noqa: E402
import scripts.runners.codex as _codex_runner  # noqa: E402
import scripts.runners.gemini as _gemini_runner  # noqa: E402
import scripts.runners.kimi as _kimi_runner  # noqa: E402
import scripts.setup_preflight as _setup_preflight  # noqa: E402
import scripts.scanner_config as _scanner_config  # noqa: E402
import scripts.tool_capture as _tool_capture  # noqa: E402
import scripts.tools_manifest as _tools_manifest  # noqa: E402

REAL_DOCKER_AVAILABLE = _run_tools.docker_available


def _refuse_docker(image=None, runner=None, target=None):
    """Answer "no docker here" -- unless the caller injected its own runner.

    tests/test_run_tools_docker.py unit-tests this gate by handing it a fake
    runner, which never touches the daemon. A blanket stub would make those
    tests assert against the stub instead of the code they exist to cover, so
    an explicit runner is delegated to the real probe and everything else --
    every production call site, which passes none -- is refused.
    """
    if runner is not None:
        return REAL_DOCKER_AVAILABLE(image, runner=runner, target=target)
    return False


# A SECOND door, found by the shim proof rather than by reading: setup's
# preflight (`setup_preflight`, #3405) probes `docker version` (and then the tools image) through
# `setup_readiness(..., runner=subprocess.run)`. Tests that inject a runner are
# testing the check and never touch the daemon; tests that leave the default in
# place were probing the real one, so the preflight reported "ok" on a
# workstation and "unavailable" in CI -- machine-dependent again, in the one
# phase whose whole job is to report what is installed.
REAL_CHECK_DOCKER = _setup_preflight._check_docker


class _RefusedProbe:
    returncode, stdout, stderr = 1, "", ""


def _refuse_setup_docker(runner):
    """Swap ONLY the un-injected default; an explicit runner is the caller's.

    `setup_readiness` now resolves its un-injected default from
    `setup_preflight.DEFAULT_RUNNER`, which the launch guard below has already
    replaced with the refusal -- so "un-injected" is either of those two, and
    reading only the first would hand the docker probe a launcher that raises.
    """
    if runner is subprocess.run or runner is _refuse_host_launch:
        runner = lambda *a, **k: _RefusedProbe()   # noqa: E731
    return REAL_CHECK_DOCKER(runner)


@pytest.fixture(autouse=True)
def _no_live_scanner_containers(request, monkeypatch):
    if "docker" in request.keywords:
        return                      # opted in with @pytest.mark.docker
    monkeypatch.setattr(_run_tools, "docker_available", _refuse_docker)
    monkeypatch.setattr(_setup_preflight, "_check_docker", _refuse_setup_docker)


# --- #1344: no live host-CLI launches from the unit suite --------------------
# The guardrails say the suite must never start a host binary, and until now
# that was per-test discipline only: the launch seams defaulted to
# subprocess.run bound as a DEFAULT ARGUMENT, unreachable by a patch, and
# probes.codex._codex_measure mapped any exception to UNKNOWN -- so a test that
# did reach a live CLI and failed would still have passed. Discipline then
# failed twice more: setup's `readiness` (now `setup_preflight`) probes `codex --version` through
# the same unreachable default (N-M3), and `runners/claude.py` binds its
# launcher the same way.
#
# So the guard is a LIST OF SEAMS, not a list of hosts: every module that
# starts a host CLI exposes a module-level DEFAULT_RUNNER, and each is swapped
# here for a refusal whose own type the probes re-raise rather than swallowing.
# A test that means to exercise a launch injects its own runner= and never sees
# this. tests/test_host_launch_guard.py walks the AST for modules that launch a
# registered host's CLI and fails if one of them is missing from this list, so
# a seventh seam cannot be added silently.
#
# The Claude family PR (#1618) arrived at the same construction for its own
# seam and shipped a claude-only autouse fixture beside it; that fixture is
# FOLDED IN HERE rather than kept, because `_claude_runner` is already in the
# tuple below and two autouse fixtures patching one attribute means whichever
# runs last silently decides what the guarantee is. Its refusal text is the
# one kept -- it names the rule and both ways out, which "test tried to launch
# a real host CLI" did not -- with the binary read off the argv the caller was
# about to spawn rather than hard-coded to `claude`, since one refusal now
# answers for six seams and three different binaries. Both families read the
# text back: tests/runners/test_claude.py off the failed RunResult,
# tests/test_host_probes.py off the raised LaunchRefused.
#
# The kimi family PR (#1620) shipped the same construction a third time, as
# `_no_live_kimi_launches`; it is folded in the same way and for the same
# reason. Its two seams join the tuple: `runners/kimi.py`, and the kimi probe
# module, which is where `run_probes("kimi", ...)` shells out to `kimi
# --version` and `kimi doctor`. #1627 split `host_probes` into
# `scripts/probes/`, so that seam is now `scripts.probes.kimi` -- the ONE
# probe module that starts a host CLI, and therefore the one that carries a
# DEFAULT_RUNNER. The seam is named per module because the walk in
# tests/test_host_launch_guard.py asserts the attribute on whatever module it
# finds the launch in; a sibling's launcher would not satisfy it. The
# guard-hook round-trips inside those probes are deliberately NOT routed
# through it: that subprocess is `sys.executable` running the hook's own
# protocol, and refusing it would delete the proof rather than protect it.
#
# LaunchRefused lives on the runner contract (`runners/base.py`), the one
# module every seam already shares: Codex first needed it and Kimi wrote a
# second class of the same name, and a refusal that two `except` clauses
# disagree about is not a guarantee. `codex_host.LaunchRefused` still names
# it, so every call site that already caught it is unchanged.
LAUNCH_SEAMS = (_codex_host, _codex_runner, _claude_runner, _setup_preflight,
                _kimi_probes, _kimi_runner, _agy_probes, _agy_runner,
                _gemini_probes, _gemini_runner, _app_trace)

# #3270: `run_probes` names the host CLI it probed through -- path, version and
# a sha256 of the binary. The version read is a launch (refused above, through
# `app_trace.DEFAULT_RUNNER`); the hash would read the operator's real CLI, a
# few hundred MB on a workstation and nothing on CI. So the record is stood in
# for, and tests/test_host_probes.py drives the real one against fake CLIs.
REAL_HOST_APPS = _app_trace.host_apps


def _refused_binary(args):
    """The binary the caller was about to launch, named from its own argv --
    every seam here passes it first and positionally. Anything else (a call
    shape none of them uses) degrades to the generic noun rather than raising
    a second error on top of the refusal."""
    argv = args[0] if args else None
    if isinstance(argv, (list, tuple)) and argv and isinstance(argv[0], str):
        return "`%s` binary" % os.path.basename(argv[0])
    return "host CLI"


def _refuse_host_launch(*args, **_kwargs):
    raise _runners_base.LaunchRefused(
        "the test suite must never launch the real %s (family guardrails "
        "section 3): pass runner=<fake> to Runner(...) or patch "
        "scripts.runners.base.runner_for" % _refused_binary(args))


@pytest.fixture(autouse=True)
def _no_live_host_launches(monkeypatch):
    for seam in LAUNCH_SEAMS:
        monkeypatch.setattr(seam, "DEFAULT_RUNNER", _refuse_host_launch)
    monkeypatch.setattr(_app_trace, "host_apps", lambda host, review_root: [])


# --- #1616 item 8: reaching the claude family's run_entry is LOUD ------------
# The seam swap above is about money and side effects: no real binary starts.
# It is not about noticing. A test that reaches `claude.Runner.run_entry`
# without meaning to gets the refusal INSIDE the runner, where its never-raise
# contract (spec 4.4) turns it into an ordinary failed RunResult -- and a
# failed entry is exactly what most of these tests already have several of, so
# the test goes green, or fails on something three steps downstream. The
# guarantee "no test drives the real claude runner" was per-test discipline:
# patch `runner_for`, or pass `runner=<fake>`, and remember every time.
#
# So the METHOD is replaced, for every test that does not say otherwise. A
# test that really drives this family's own run_entry says so with
# `@pytest.mark.claude_runner` (tests/runners/test_claude.py carries it at
# module level, which is where the family's launch behaviour is tested), the
# same opt-in shape `@pytest.mark.docker` uses above. Claude is the one family
# the suite can reach by accident -- it is the DEFAULT host, so every
# `driver loop` test that forgets to patch `runner_for` builds this runner.


def _refuse_claude_run_entry(self, entry, env):
    # `pytest.fail`, not `LaunchRefused`. Fix round 1 (F1): the refusal has to
    # survive the code it is refusing. `iter_batch`'s worker turns any
    # `Exception` out of `run_entry` into a failed RunResult -- "a runner crash
    # is a failed entry, never a crashed loop", which is the right production
    # contract -- and `LaunchRefused` is a RuntimeError, so a `driver loop` test
    # that forgot to patch `runner_for` swallowed this and still reported
    # `complete`: three launches through the real family runner, green. pytest's
    # `Failed` is a BaseException, which neither that `except Exception` nor
    # `orchestrate.loop`'s own catch-all can hold, so it comes out as a test
    # failure wherever it is reached from. The DEFAULT_RUNNER seam above keeps
    # LaunchRefused, which several `except` clauses in the probes depend on.
    pytest.fail(
        "the test suite must not drive scripts.runners.claude.Runner.run_entry "
        "(family guardrails section 3): patch scripts.runners.base.runner_for "
        "to return a fake runner, or mark the test `@pytest.mark.claude_runner` "
        "if it means to exercise the family's own run_entry with an injected "
        "runner=<fake>. Entry %r" % (entry or {}).get("id"))


@pytest.fixture(autouse=True)
def _no_claude_entries(request, monkeypatch):
    if "claude_runner" in request.keywords:
        return
    monkeypatch.setattr(_claude_runner.Runner, "run_entry", _refuse_claude_run_entry)


# --- the guard floor: real only where a test asks for it ----------------------
# `guard_floor.refusal` refuses a Claude host whose recorded version is below the
# guard floor or cannot be read; `run_probes` calls it before any probe and the
# posture step calls it again. The suite never launches a real CLI, so the record
# is stood in for (`_no_live_host_launches` above) or the whole probe run is
# (dozens of modules hand the posture step an artifact with no `apps`). Read as
# written, every one of those is an unreadable version and would refuse. So the
# floor is off unless a test carries `@pytest.mark.guard_floor`, the way
# `claude_runner` opts into the real run_entry: tests/test_guard_floor.py drives
# it on real records. Patched for the whole SESSION, not per test: module-scoped
# fixtures run loops before any function-scoped fixture
# (tests/test_fault_injection.py builds its outcomes that way). A marked test gets
# the real one back, and starts and ends with no pinned binary.
_REAL_GUARD_FLOOR = []                  # the real function, captured once per session


@pytest.fixture(autouse=True, scope="session")
def _guard_floor_stood_in():
    import scripts.guard_floor as guard_floor
    _REAL_GUARD_FLOOR.append(guard_floor.refusal)
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(guard_floor, "refusal", lambda host, apps: None)
        yield


@pytest.fixture(autouse=True)
def _guard_floor_only_where_marked(request, monkeypatch):
    if "guard_floor" in request.keywords:
        import scripts.guard_floor as guard_floor
        monkeypatch.setattr(guard_floor, "refusal", _REAL_GUARD_FLOOR[0])
        guard_floor.reset()
        yield
        guard_floor.reset()
    else:
        yield


# --- #2873: every test starts, and ends, as a fresh scan does ----------------
# `run_tools()` empties seven process-global ledgers when a run STARTS -- the
# five postures the manifest reports (network, suppression, scanner config,
# ignore file, scanner scope) and `tool_capture`'s redacted captures and
# container-cleanup failures -- and fills them where each argv is built;
# `write_manifest` reads them back whenever its caller passes none of its own.
# Nothing empties them when a run ENDS, because production runs one scan per
# process. The suite runs hundreds: a test that drove `run_tools()` left its
# ledgers to whatever test the same xdist worker ran next, and
# `TestUnusableScannerCertification` read a `'pip-audit': 'network_unavailable'`
# posture its own scan never granted, on some orderings only. So the ledgers are
# emptied around every test: before it, for the pair; after it, for a class
# setup that reads them before the next test's fixtures run
# (`TestSchemaParity.setUpClass` writes a manifest). tests/test_synthesize.py
# fills each ledger `run_tools()` empties -- the `.clear()` calls written in its
# body; one emptied through a helper would need naming here -- before that pair
# runs again and requires it to pass, and leaves them full in a one-test class
# whose teardown requires them empty.
RUN_LEDGERS = (_tools_manifest._NETWORK_POSTURE, _tools_manifest._IGNORE_FILE_POSTURE,
               _tools_manifest._SCANNER_SCOPE_POSTURE, _scanner_config._SUPPRESSION_POSTURE,
               _scanner_config._SCANNER_CONFIG_POSTURE, _tool_capture._REDACTED_CAPTURES,
               _tool_capture._CONTAINER_CLEANUP_FAILURES)


@pytest.fixture(autouse=True)
def _fresh_run_ledgers():
    for ledger in RUN_LEDGERS:
        ledger.clear()
    yield
    for ledger in RUN_LEDGERS:
        ledger.clear()


# #2060: `runners.claude.Runner.prepare` reads `claude --help` through the
# runner's own launcher and refuses a CLI that does not offer `--tools`. Tests
# that call `prepare` exist to test something else, through fakes (or the
# launch refusal above), so the preflight is stood down for them -- except in
# a class that sets REAL_TOOLS_PREFLIGHT, which tests the preflight itself.
@pytest.fixture(autouse=True)
def _stand_down_the_claude_tools_preflight(request, monkeypatch):
    if getattr(request.cls, "REAL_TOOLS_PREFLIGHT", False):
        return
    import scripts.runners.claude as claude_runner
    monkeypatch.setattr(claude_runner.Runner, "require_tools_flag", lambda self, cwd=None: None,
                        raising=False)


# #3218: the headless write-guard probe launches ONE real `claude -p` canary.
# Tests that reach the probe exist to test something else, so the canary is
# stood down (proving, as a working CLI would) except in a class that sets
# REAL_WRITE_CANARY, which tests the canary itself through a fake launcher.
@pytest.fixture(autouse=True)
def _stand_down_the_claude_write_canary(request, monkeypatch):
    if getattr(request.cls, "REAL_WRITE_CANARY", False):
        return
    import scripts.probes.claude_write_canary as canary
    measured = {"write": (canary.PROVEN, "write canary stood down in tests"),
                "read": (canary.PROVEN, "read canary stood down in tests")}
    monkeypatch.setattr(canary, "measure", lambda: measured, raising=False)
    monkeypatch.setattr(canary, "round_trip",
                        lambda: measured["write"], raising=False)
    monkeypatch.setattr(canary, "read_round_trip",
                        lambda: measured["read"], raising=False)


"""#3848: the session fails when bytecode appears in the checkout under
PYTHONDONTWRITEBYTECODE.

Each case runs a real pytest session over a throwaway checkout: a copy of this suite's
`conftest.py` beside a `skill/` and a `devtools/` of its own, so the guard watches that
tree and nothing here writes into the repository. The session's one test starts a child
with `python -I`, which reads no PYTHON* variable.
"""
import json
import os
import shutil
import subprocess
import sys

import pytest

from tests._test_helpers import REPO_ROOT
from tests.test_temp_root_guard import _child_import_roots

SECTION = "bytecode written into the checkout (#3848)"
ADVICE = "Put `-B` beside `-I` in the launch the test builds."
UNLISTED = "bytecode check incomplete (#3848)"
MARKER = "PANOPTICON_TEST_BYTECODE_GUARD"
NOT_ROOT = pytest.mark.skipif(not hasattr(os, "geteuid") or os.geteuid() == 0,
                              reason="root lists a directory whatever its mode")

#: The throwaway session's test file. Its child imports one module of the checkout,
#: started with `-I` and the flags the case names: in a test, or while the file is
#: collected. It notes the guard's marker as the session's own processes see it.
LAUNCHES = '''
import os
import subprocess
import sys

import pytest


def _child():
    with open(os.environ["GUARD_CASE_SEEN"], "a") as seen:
        seen.write(os.environ.get("PANOPTICON_TEST_BYTECODE_GUARD", "unset") + "\\n")
    program = "import sys; sys.path.insert(0, sys.argv[1]); import " + os.environ["GUARD_CASE_IMPORT"]
    subprocess.run([sys.executable, "-I", *os.environ["GUARD_CASE_FLAGS"].split(),
                    "-c", program, os.environ["GUARD_CASE_PATH"]], check=True, timeout=60)
    if os.environ["GUARD_CASE_CHMOD"]:                      # `<octal mode> <directory>`
        mode, folder = os.environ["GUARD_CASE_CHMOD"].split(" ", 1)
        os.chmod(folder, int(mode, 8))


if os.environ["GUARD_CASE_COLLECTION"]:
    _child()
    if os.environ["GUARD_CASE_COLLECTION"] == "interrupt":
        raise KeyboardInterrupt
else:
    @pytest.mark.parametrize("number", range(int(os.environ["GUARD_CASE_TESTS"])))
    def test_a_child_imports_a_module_of_the_checkout(number):
        _child()
        assert os.environ["GUARD_CASE_OUTCOME"] == "pass"
'''

#: Several sessions in one process, one `pytest.main` each, with the child's flags named
#: per session. The last line it prints is each session's exit code, and the marker as
#: the process holds it once that session is over.
SESSIONS = '''
import json
import os
import sys

import pytest

codes, markers = [], []
for flags in json.loads(sys.argv[1]):
    os.environ["GUARD_CASE_FLAGS"] = flags
    codes.append(int(pytest.main(["-q", "-p", "no:cacheprovider", "-c", "pytest.ini",
                                  *sys.argv[2:], "tests"])))
    markers.append(os.environ.get("PANOPTICON_TEST_BYTECODE_GUARD", "unset"))
print("SESSIONS " + json.dumps([codes, markers]))
'''


def _checkout(tmp_path):
    checkout = tmp_path / "checkout"
    (checkout / "tests").mkdir(parents=True)
    (checkout / "skill" / "pkg").mkdir(parents=True)
    (checkout / "devtools").mkdir()
    shutil.copy(os.path.join(REPO_ROOT, "tests", "conftest.py"), checkout / "tests" / "conftest.py")
    (checkout / "tests" / "test_launches.py").write_text(LAUNCHES)
    (checkout / "skill" / "pkg" / "__init__.py").write_text("")
    (checkout / "skill" / "pkg" / "mod.py").write_text("VALUE = 1\n")
    (checkout / "devtools" / "tool.py").write_text("VALUE = 2\n")
    (checkout / "pytest.ini").write_text("[pytest]\n")
    return checkout


def _run(checkout, arguments, flags="", variable="1", marker=None, imports="pkg.mod",
         under="skill", outcome="pass", tests=1, collection="", chmod="", unlock=None):
    """Start a Python over the throwaway checkout and say what it left there.
    `variable`: PYTHONDONTWRITEBYTECODE, or None for unset. `marker`: the guard's own
    variable, as a worker or a child session inherits it. `chmod`: what the session's
    child does to one directory once it has run. `unlock`: a directory the case locked,
    opened again before anything here lists the checkout."""
    env = dict(os.environ)
    for name in ("PYTEST_ADDOPTS", "PYTHONDONTWRITEBYTECODE", MARKER):
        env.pop(name, None)
    env["PYTHONPATH"] = _child_import_roots()
    if variable is not None:
        env["PYTHONDONTWRITEBYTECODE"] = variable
    if marker is not None:
        env[MARKER] = marker
    env.update(GUARD_CASE_FLAGS=flags, GUARD_CASE_IMPORT=imports, GUARD_CASE_OUTCOME=outcome,
               GUARD_CASE_PATH=str(checkout / under), GUARD_CASE_TESTS=str(tests),
               GUARD_CASE_COLLECTION=collection, GUARD_CASE_CHMOD=chmod,
               GUARD_CASE_SEEN=str(checkout / "skill" / "seen.txt"))
    # `-B`: this Python imports the real `scripts` package, and with the variable unset
    # it would write that package's bytecode into the repository. Its `-I` child is the
    # process under test, and `-B` here does not reach it. `env` with an absolute
    # interpreter runs exactly that file, with no PATH search, under a literal launcher.
    try:
        result = subprocess.run(
            ["/usr/bin/env", os.path.abspath(sys.executable), "-B", *arguments],
            cwd=checkout, env=env, capture_output=True, text=True, timeout=120)
    finally:
        if unlock is not None:
            os.chmod(unlock, 0o755)
    written = sorted(str(path.relative_to(checkout)) for root in ("skill", "devtools")
                     for path in (checkout / root).rglob("__pycache__/*"))
    return result, written


def _session(checkout, extra=(), **case):
    """Run the throwaway session."""
    return _run(checkout, ["-m", "pytest", "-q", "-p", "no:cacheprovider", "-c", "pytest.ini",
                           *extra, "tests"], **case)


def _sessions(checkout, flags, extra=(), **case):
    """Run one throwaway session per entry of `flags`, all in one process. Returns each
    session's exit code, the marker after each, what was said and what was written."""
    result, written = _run(checkout, ["-c", SESSIONS, json.dumps(flags), *extra], **case)
    last = result.stdout.strip().splitlines()[-1] if result.stdout.strip() else ""
    assert last.startswith("SESSIONS "), _said(result)
    codes, markers = json.loads(last[len("SESSIONS "):])
    return codes, markers, result, written


def _seen(checkout):
    """The marker as the session's own processes saw it, once per child they started.
    The note is kept under `skill/` on purpose: every session here leaves a new file
    there that is not bytecode, and no case counts it."""
    return (checkout / "skill" / "seen.txt").read_text().split()


def _said(result):
    return result.stdout + result.stderr


def test_a_child_under_isolated_mode_writes_bytecode_and_the_session_fails(tmp_path):
    checkout = _checkout(tmp_path)
    result, written = _session(checkout)
    assert len(written) == 2 and all(path.startswith("skill/pkg/__pycache__/") for path in written)
    assert _seen(checkout) == ["1"]                         # the owner's processes carry its marker
    assert result.returncode == 1, _said(result)
    assert "1 passed" in result.stdout                      # no test failed: the session did
    assert SECTION in result.stdout
    assert "and 2 bytecode file(s) appeared under skill/ or devtools/:" in result.stdout
    for path in written:
        assert "\n  %s\n" % path in result.stdout
    assert ADVICE in result.stdout
    assert UNLISTED not in result.stdout                    # every directory was listed


def test_the_no_bytecode_flag_beside_it_leaves_the_checkout_clean(tmp_path):
    for flags in ("-B", "-B -S"):
        result, written = _session(_checkout(tmp_path / flags.replace(" ", "")), flags=flags)
        assert written == []
        assert result.returncode == 0, _said(result)
        assert SECTION not in _said(result)
        assert UNLISTED not in _said(result)


def test_a_session_that_did_not_ask_is_not_held_to_it(tmp_path):
    # The variable unset, or set to the empty string, which Python reads as unset.
    for variable in (None, ""):
        checkout = _checkout(tmp_path / repr(variable))
        result, written = _session(checkout, variable=variable)
        assert len(written) == 2
        assert result.returncode == 0, _said(result)
        assert SECTION not in _said(result)
        assert _seen(checkout) == ["unset"]                 # and it marks nothing


def test_bytecode_that_was_there_before_is_not_new(tmp_path):
    checkout = _checkout(tmp_path)
    cache = checkout / "skill" / "pkg" / "__pycache__"
    cache.mkdir()
    (cache / "old.cpython-000.pyc").write_bytes(b"old")
    (checkout / "devtools" / "__pycache__").mkdir()
    (checkout / "devtools" / "__pycache__" / "tool.cpython-000.pyc").write_bytes(b"old")
    result, written = _session(checkout, flags="-B")
    assert result.returncode == 0, _said(result)
    assert SECTION not in _said(result)
    # A new file beside an old one is reported, and the old one is not.
    result, written = _session(checkout)
    assert result.returncode == 1, _said(result)
    assert "and 2 bytecode file(s) appeared" in result.stdout
    assert "old.cpython-000.pyc" not in result.stdout
    assert "tool.cpython-000.pyc" not in result.stdout


def test_devtools_is_watched_too(tmp_path):
    result, written = _session(_checkout(tmp_path), imports="tool", under="devtools")
    assert len(written) == 1 and written[0].startswith("devtools/__pycache__/tool.")
    assert result.returncode == 1, _said(result)
    assert "\n  %s\n" % written[0] in result.stdout


def test_a_process_that_inherits_the_marker_stands_down(tmp_path):
    """An xdist worker and a child pytest run are not the session's owner. The owner
    looks once they have finished."""
    result, written = _session(_checkout(tmp_path / "one"), marker="1")
    assert len(written) == 2
    assert result.returncode == 0, _said(result)
    assert SECTION not in _said(result)
    # The marker is its owner's to take away. A session that only inherited it leaves it.
    codes, markers, result, written = _sessions(_checkout(tmp_path / "two"), ["", ""], marker="1")
    assert len(written) == 2
    assert (codes, markers) == ([0, 0], ["1", "1"]), _said(result)
    assert SECTION not in _said(result)


def test_a_failed_session_keeps_its_exit_code_and_still_says_so(tmp_path):
    result, _written = _session(_checkout(tmp_path), outcome="fail")
    assert result.returncode == 1, _said(result)
    assert "1 failed" in result.stdout
    assert SECTION in result.stdout
    # A usage error is not turned into a test failure: nothing ran, nothing was written.
    result, written = _session(_checkout(tmp_path / "usage"), extra=("--no-such-option",))
    assert written == []
    assert result.returncode == 4, _said(result)


def test_under_xdist_the_owner_reports_once_for_every_worker(tmp_path):
    pytest.importorskip("xdist")
    checkout = _checkout(tmp_path)
    result, written = _session(checkout, tests=4, extra=("-n", "2"))
    assert len(written) == 2
    assert result.returncode == 1, _said(result)
    assert "4 passed" in result.stdout
    assert result.stdout.count(SECTION) == 1
    assert _seen(checkout) == ["1"] * 4                     # every worker inherited the marker
    result, written = _session(_checkout(tmp_path / "clean"), flags="-B", tests=4,
                               extra=("-n", "2"))
    assert written == []
    assert result.returncode == 0, _said(result)


# --- #3853, gate run 1 -------------------------------------------------------


@pytest.mark.parametrize("mode", ["prepend", "importlib"])
@pytest.mark.parametrize("flags, codes", [(["", "-B"], [1, 0]), (["-B", ""], [0, 1])])
def test_each_session_of_one_process_answers_for_what_it_wrote_itself(tmp_path, mode, flags, codes):
    """Two `pytest.main` sessions in one process. What the first one found at its start,
    and the marker it set, are that session's: neither reaches the second. `prepend` loads
    this conftest again for the second session and `importlib` does not, and the answer
    is the same."""
    checkout = _checkout(tmp_path)
    got, markers, result, written = _sessions(checkout, flags, extra=("--import-mode=" + mode,))
    assert len(written) == 2
    assert got == codes, _said(result)
    assert result.stdout.count(SECTION) == 1
    assert "and 2 bytecode file(s) appeared" in result.stdout
    assert _seen(checkout) == ["1", "1"]                    # each session owned its check
    assert markers == ["unset", "unset"]                    # and took its marker away


def test_an_interrupted_session_keeps_its_exit_code_and_still_says_so(tmp_path):
    # The child runs while the test file is collected, and the file then raises
    # KeyboardInterrupt. Exit 2 is not turned into a test failure.
    result, written = _session(_checkout(tmp_path), collection="interrupt")
    assert len(written) == 2
    assert result.returncode == 2, _said(result)
    assert "KeyboardInterrupt" in _said(result)
    assert SECTION in result.stdout
    assert "and 2 bytecode file(s) appeared" in result.stdout


def test_a_session_with_no_test_fails_on_what_its_collection_wrote(tmp_path):
    result, written = _session(_checkout(tmp_path / "writes"), collection="no-tests")
    assert len(written) == 2
    assert result.returncode == 1, _said(result)
    assert "no tests ran" in result.stdout
    assert SECTION in result.stdout
    # With nothing written it ends as any session with no test does.
    result, written = _session(_checkout(tmp_path / "clean"), collection="no-tests", flags="-B")
    assert written == []
    assert result.returncode == 5, _said(result)
    assert SECTION not in _said(result)


@NOT_ROOT
@pytest.mark.parametrize("flags, new", [("", 2), ("-B", 0)])
def test_a_directory_that_could_not_be_listed_at_the_start_is_reported_not_guessed(tmp_path, flags, new):
    """`skill/pk` cannot be listed when the session starts and can when it ends. The old
    bytecode in it is not called new, what the child wrote beside it in `skill/pkg` still
    is, and the session does not pass on a directory it could not see into."""
    checkout = _checkout(tmp_path)
    locked = checkout / "skill" / "pk"
    (locked / "__pycache__").mkdir(parents=True)
    (locked / "__pycache__" / "old.cpython-000.pyc").write_bytes(b"old")
    locked.chmod(0)
    result, written = _session(checkout, flags=flags, chmod="755 %s" % locked, unlock=locked)
    assert len(written) == new + 1
    assert result.returncode == 1, _said(result)
    assert result.stdout.count(UNLISTED) == 1
    assert "and 1 directory(ies) under skill/ or devtools/ could not be listed" in result.stdout
    assert "\n  skill/pk: Permission denied (when the session started)\n" in result.stdout
    assert "when the session finished" not in result.stdout
    assert "old.cpython-000.pyc" not in result.stdout
    assert result.stdout.count(SECTION) == bool(new)
    if new:
        assert "and 2 bytecode file(s) appeared" in result.stdout
        for path in written:
            if path.startswith("skill/pkg/"):
                assert "\n  %s\n" % path in result.stdout


@NOT_ROOT
def test_a_directory_that_stays_unlisted_is_named_for_both_ends(tmp_path):
    checkout = _checkout(tmp_path)
    locked = checkout / "devtools" / "locked"
    locked.mkdir()
    locked.chmod(0)
    result, written = _session(checkout, flags="-B", unlock=locked)
    assert written == []
    assert result.returncode == 1, _said(result)
    assert "and 1 directory(ies) under skill/ or devtools/ could not be listed" in result.stdout
    assert "\n  devtools/locked: Permission denied (when the session started)\n" in result.stdout
    assert "\n  devtools/locked: Permission denied (when the session finished)\n" in result.stdout
    assert SECTION not in result.stdout


@NOT_ROOT
def test_a_directory_that_cannot_be_listed_at_the_end_fails_the_session(tmp_path):
    """The child writes bytecode into `skill/pkg`, and the directory is closed before the
    session ends. The check cannot see the files, and does not say there are none."""
    checkout = _checkout(tmp_path)
    locked = checkout / "skill" / "pkg"
    result, written = _session(checkout, chmod="000 %s" % locked, unlock=locked)
    assert len(written) == 2
    assert result.returncode == 1, _said(result)
    assert "1 passed" in result.stdout
    assert result.stdout.count(UNLISTED) == 1
    assert "\n  skill/pkg: Permission denied (when the session finished)\n" in result.stdout
    assert "when the session started" not in result.stdout
    assert SECTION not in result.stdout


@NOT_ROOT
def test_a_session_that_already_failed_keeps_its_code_beside_an_unlisted_directory(tmp_path):
    checkout = _checkout(tmp_path)
    locked = checkout / "skill" / "pkg"
    result, _written = _session(checkout, collection="interrupt", chmod="000 %s" % locked,
                                unlock=locked)
    assert result.returncode == 2, _said(result)
    assert UNLISTED in result.stdout


# ---- #3859: a late hook, a file that is not bytecode, and a directory that is a link ----

#: A plugin loaded with `-p`, registered before this suite's conftest, so its hooks run
#: after the conftest's. `GUARD_CASE_LATE` names what it does, and when.
LATE = '''
import os
import subprocess
import sys


def _child():
    program = "import sys; sys.path.insert(0, sys.argv[1]); import pkg.mod"
    subprocess.run([sys.executable, "-I", "-c", program, os.environ["GUARD_CASE_PATH"]],
                   check=True, timeout=60)


def pytest_sessionstart(session):
    # Early, so a check at any point of the session sees it.
    if os.environ.get("GUARD_CASE_LATE") == "not bytecode":
        cache = os.path.join(os.environ["GUARD_CASE_PATH"], "pkg", "__pycache__")
        os.makedirs(cache, exist_ok=True)
        open(os.path.join(cache, ".DS_Store"), "w").close()


def pytest_sessionfinish(session, exitstatus):
    if os.environ.get("GUARD_CASE_LATE") == "sessionfinish":
        _child()


def pytest_unconfigure(config):
    if os.environ.get("GUARD_CASE_LATE") == "unconfigure":
        _child()
'''


def _late_session(checkout, late, monkeypatch, flags="-B"):
    """The throwaway session with the `-p` plugin. The session's own test launches with
    `flags` (`-B`: it writes nothing), and the plugin does `late`."""
    (checkout / "late_plugin.py").write_text(LATE)
    monkeypatch.setenv("GUARD_CASE_LATE", late)
    return _session(checkout, extra=("-p", "late_plugin"), flags=flags)


@pytest.mark.parametrize("late", ["sessionfinish", "unconfigure"])
def test_bytecode_a_late_plugin_hook_writes_still_fails_the_session(tmp_path, monkeypatch, late):
    """Its hooks ran after the conftest's `pytest_sessionfinish`, where the check was,
    and the session passed. The check runs from a config cleanup now, after them."""
    checkout = _checkout(tmp_path)
    result, written = _late_session(checkout, late, monkeypatch)
    assert len(written) == 2, _said(result)
    assert result.returncode == 1, _said(result)
    assert SECTION in result.stdout
    for path in written:
        assert "\n  %s\n" % path in result.stdout


def test_a_file_that_is_not_bytecode_is_not_counted(tmp_path, monkeypatch):
    # A `.DS_Store` under `__pycache__` failed the session, with advice about `-B`.
    checkout = _checkout(tmp_path)
    result, _written = _late_session(checkout, "not bytecode", monkeypatch)
    assert (checkout / "skill" / "pkg" / "__pycache__" / ".DS_Store").exists()
    assert result.returncode == 0, _said(result)
    assert SECTION not in _said(result)


def test_bytecode_written_through_a_linked_cache_directory_is_found(tmp_path):
    # `__pycache__` is a link to a directory outside: the bytecode lands there, and a
    # walk that did not follow links never looked.
    checkout = _checkout(tmp_path)
    outside = tmp_path / "outside-cache"
    outside.mkdir()
    os.symlink(outside, checkout / "skill" / "pkg" / "__pycache__")
    result, _written = _session(checkout)
    landed = sorted(path.name for path in outside.glob("*.pyc"))
    assert len(landed) == 2, _said(result)
    assert result.returncode == 1, _said(result)
    for name in landed:
        assert "\n  skill/pkg/__pycache__/%s\n" % name in result.stdout


def test_bytecode_written_under_a_linked_package_is_found(tmp_path):
    checkout = _checkout(tmp_path)
    outside = tmp_path / "outside-package"
    shutil.move(str(checkout / "skill" / "pkg"), str(outside))
    os.symlink(outside, checkout / "skill" / "pkg")
    result, _written = _session(checkout)
    assert len(list((outside / "__pycache__").glob("*.pyc"))) == 2, _said(result)
    assert result.returncode == 1, _said(result)
    assert SECTION in result.stdout


def test_a_link_back_to_its_own_parent_ends_the_walk(tmp_path):
    checkout = _checkout(tmp_path)
    os.symlink(checkout / "skill", checkout / "skill" / "pkg" / "loop")
    result, written = _session(checkout, flags="-B")
    assert written == []
    assert result.returncode == 0, _said(result)
    assert SECTION not in _said(result)


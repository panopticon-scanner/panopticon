"""#3848: the session fails when bytecode appears in the checkout under
PYTHONDONTWRITEBYTECODE.

Each case runs a real pytest session over a throwaway checkout: a copy of this suite's
`conftest.py` beside a `skill/` and a `devtools/` of its own, so the guard watches that
tree and nothing here writes into the repository. The session's one test starts a child
with `python -I`, which reads no PYTHON* variable.
"""
import os
import shutil
import subprocess
import sys

import pytest

from tests._test_helpers import REPO_ROOT
from tests.test_temp_root_guard import _child_import_roots

SECTION = "bytecode written into the checkout (#3848)"
ADVICE = "Put `-B` beside `-I` in the launch the test builds."

#: The throwaway session's test. It imports one module of the checkout in a child
#: started with `-I` and the flags the case names.
LAUNCHES = '''
import os
import subprocess
import sys

import pytest


@pytest.mark.parametrize("number", range(int(os.environ["GUARD_CASE_TESTS"])))
def test_a_child_imports_a_module_of_the_checkout(number):
    program = "import sys; sys.path.insert(0, sys.argv[1]); import " + os.environ["GUARD_CASE_IMPORT"]
    subprocess.run([sys.executable, "-I", *os.environ["GUARD_CASE_FLAGS"].split(),
                    "-c", program, os.environ["GUARD_CASE_PATH"]], check=True, timeout=60)
    assert os.environ["GUARD_CASE_OUTCOME"] == "pass"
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


def _session(checkout, flags="", variable="1", marker=None, imports="pkg.mod", under="skill",
             outcome="pass", tests=1, extra=()):
    """Run the throwaway session. `variable`: PYTHONDONTWRITEBYTECODE, or None for unset.
    `marker`: the guard's own variable, as a worker or a child session inherits it."""
    env = dict(os.environ)
    for name in ("PYTEST_ADDOPTS", "PYTHONDONTWRITEBYTECODE", "PANOPTICON_TEST_BYTECODE_GUARD"):
        env.pop(name, None)
    env["PYTHONPATH"] = _child_import_roots()
    if variable is not None:
        env["PYTHONDONTWRITEBYTECODE"] = variable
    if marker is not None:
        env["PANOPTICON_TEST_BYTECODE_GUARD"] = marker
    env.update(GUARD_CASE_FLAGS=flags, GUARD_CASE_IMPORT=imports, GUARD_CASE_OUTCOME=outcome,
               GUARD_CASE_PATH=str(checkout / under), GUARD_CASE_TESTS=str(tests))
    # `-B`: this pytest imports the real `scripts` package, and with the variable unset
    # it would write that package's bytecode into the repository. Its `-I` child is the
    # process under test, and `-B` here does not reach it. `env` with an absolute
    # interpreter runs exactly that file, with no PATH search, under a literal launcher.
    result = subprocess.run(
        ["/usr/bin/env", os.path.abspath(sys.executable), "-B", "-m", "pytest", "-q",
         "-p", "no:cacheprovider", "-c", "pytest.ini", *extra, "tests"],
        cwd=checkout, env=env, capture_output=True, text=True, timeout=120)
    written = sorted(str(path.relative_to(checkout)) for root in ("skill", "devtools")
                     for path in (checkout / root).rglob("__pycache__/*"))
    return result, written


def _said(result):
    return result.stdout + result.stderr


def test_a_child_under_isolated_mode_writes_bytecode_and_the_session_fails(tmp_path):
    result, written = _session(_checkout(tmp_path))
    assert len(written) == 2 and all(path.startswith("skill/pkg/__pycache__/") for path in written)
    assert result.returncode == 1, _said(result)
    assert "1 passed" in result.stdout                      # no test failed: the session did
    assert SECTION in result.stdout
    assert "and 2 bytecode file(s) appeared under skill/ or devtools/:" in result.stdout
    for path in written:
        assert "\n  %s\n" % path in result.stdout
    assert ADVICE in result.stdout


def test_the_no_bytecode_flag_beside_it_leaves_the_checkout_clean(tmp_path):
    for flags in ("-B", "-B -S"):
        result, written = _session(_checkout(tmp_path / flags.replace(" ", "")), flags=flags)
        assert written == []
        assert result.returncode == 0, _said(result)
        assert SECTION not in _said(result)


def test_a_session_that_did_not_ask_is_not_held_to_it(tmp_path):
    # The variable unset, or set to the empty string, which Python reads as unset.
    for variable in (None, ""):
        result, written = _session(_checkout(tmp_path / repr(variable)), variable=variable)
        assert len(written) == 2
        assert result.returncode == 0, _said(result)
        assert SECTION not in _said(result)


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
    result, written = _session(_checkout(tmp_path), marker="1")
    assert len(written) == 2
    assert result.returncode == 0, _said(result)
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
    result, written = _session(_checkout(tmp_path), tests=4, extra=("-n", "2"))
    assert len(written) == 2
    assert result.returncode == 1, _said(result)
    assert "4 passed" in result.stdout
    assert result.stdout.count(SECTION) == 1
    result, written = _session(_checkout(tmp_path / "clean"), flags="-B", tests=4,
                               extra=("-n", "2"))
    assert written == []
    assert result.returncode == 0, _said(result)

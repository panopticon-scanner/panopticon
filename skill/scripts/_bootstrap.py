"""The one place that puts panopticon on sys.path (#3505).

An entry script run by path (`python3 skill/scripts/driver.py run`, the way
hosts and the installed skill invoke it) starts with its own directory,
`skill/scripts`, at sys.path[0] and `skill/` nowhere. Every import in this tree
is `scripts.*`, which needs `skill/` instead. Such a script runs this file once,
by path, inside its `if __name__ == "__main__":` block and before anything else
from this tree:

    if __name__ == "__main__":
        import runpy
        runpy.run_path(os.path.join(os.path.dirname(os.path.realpath(__file__)),
                                    "_bootstrap.py"))

By path rather than `import _bootstrap`, because under `python3 -P` (or
PYTHONSAFEPATH, which the driver sets for its children) the script's own
directory is not on sys.path at all. This file then:

- drops every sys.path entry that resolves to `skill/scripts`, so a bare
  `import evidence` cannot load a second copy of `scripts.evidence`;
- puts `skill/` first, so our `scripts` package wins over any other `scripts`
  on the path (the target repo's own, or one in site-packages).

Paths are compared by realpath because an installed skill may be a symlink.
Running it again is a no-op: the rewrite is idempotent. Imported as a module
(tests, the tools image's PYTHONPATH), an entry script never reaches its
`__main__` block, and `skill/` is already on the path.

`devtools/_skill_bootstrap.py` runs this same file, so this stays the only sys.path
mutation in the tree, which the guard in tests/test_import_shape.py enforces. It
hands over its own directory to keep on the path (`KEEP_ON_PATH`, #3826).
Stdlib only, and nothing from this tree: it runs before `scripts` resolves.
"""
import os
import stat
import sys

SCRIPTS = os.path.dirname(os.path.realpath(__file__))
SKILL = os.path.dirname(SCRIPTS)


def _resolves_to(entry, target):
    try:
        return os.path.realpath(entry or os.curdir) == target
    except (OSError, ValueError):
        return False


def rewritten(entries, keep=()):
    """`entries` without `skill/scripts` (or a stale `skill/`), `skill/` first.

    `keep` (#3826) is directories that must be on the path as well: each is put
    right after `skill/` unless an entry already resolves to it. A dev tool names
    its own directory so, since the tools there import each other flat and
    `python3 -I` or `-P` leaves a script's directory off the path. They are given
    resolved, as `SKILL` is."""
    rest = [entry for entry in entries
            if not _resolves_to(entry, SCRIPTS) and not _resolves_to(entry, SKILL)]
    missing = [directory for directory in keep
               if not any(_resolves_to(entry, directory) for entry in rest)]
    return [SKILL] + missing + rest


# Run by path (`runpy.run_path`, so `__name__` is "<run_path>"), this rewrites
# sys.path. Imported as `scripts._bootstrap` -- only a test does that -- it
# changes nothing, so `rewritten` can be checked on a plain list.
if __name__ != "scripts._bootstrap":
    # `KEEP_ON_PATH` is set by whoever runs this file with directories of its own
    # to keep (`devtools/_skill_bootstrap.py`); an entry script here sets none.
    sys.path[:] = rewritten(sys.path, globals().get("KEEP_ON_PATH", ()))
    # #3779: a phase child holds its driver's run lock by an inherited descriptor
    # (`scripts.run_lock`). It stops here: closed on exec, so nothing this process
    # starts holds the review root, however it is started. Only what a lock is: a
    # regular file past the standard three. The variable is the environment's, and
    # `=1` beside a script run by hand must not take its children's standard output.
    try:
        _handed = int(os.environ.pop("PANOPTICON_RUN_LOCK_FD", ""))
        if _handed > 2 and stat.S_ISREG(os.fstat(_handed).st_mode):
            os.set_inheritable(_handed, False)
    except (OSError, OverflowError, ValueError):
        pass                          # no number, or one that names no descriptor here

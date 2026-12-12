"""Put a checkout's `skill/` on sys.path for the dev tools (#3505).

A devtools CLI run by path (`python3 devtools/triage.py`) has `devtools/` at
sys.path[0] and imports panopticon code as `scripts.*`, which needs `skill/`.
Rather than edit sys.path itself, this runs that checkout's
`skill/scripts/_bootstrap.py`, so the mutation stays in one file (the guard in
tests/test_import_shape.py allows no other).

A CLI runs it by path inside its `if __name__ == "__main__":` block, which
finds this file under `python3 -P` and `-I` too. Those modes leave a script's own
directory off sys.path, and the CLIs import each other flat (`import
gh_transport`), so the skill's bootstrap is handed this directory to keep there
(#3826). It is this file's own directory, never the working one:

    if __name__ == "__main__":
        import runpy
        runpy.run_path(os.path.join(os.path.dirname(os.path.realpath(__file__)),
                                    "_skill_bootstrap.py"))

and `replay_report --repo` calls `install(repo)` to replay another checkout's
skill. Stdlib only. `devtools/` stays where it is on sys.path when it is there,
and is put after `skill/` when it is not.
"""
import importlib.util
import os

DEVTOOLS = os.path.dirname(os.path.realpath(__file__))
REPO = os.path.dirname(DEVTOOLS)


def install(repo=REPO):
    """Run `<repo>/skill/scripts/_bootstrap.py`; return its SKILL directory."""
    path = os.path.join(repo, "skill", "scripts", "_bootstrap.py")
    spec = importlib.util.spec_from_file_location("_panopticon_skill_bootstrap", path)
    if spec is None or spec.loader is None or not os.path.isfile(path):
        raise SystemExit("%s has no skill/scripts/_bootstrap.py; it predates #3505" % repo)
    module = importlib.util.module_from_spec(spec)
    # #3826: this directory too, for the tools' flat imports of each other. Read by
    # the bootstrap as it runs; one that predates it puts `skill/` there and no more.
    vars(module)["KEEP_ON_PATH"] = (DEVTOOLS,)
    spec.loader.exec_module(module)     # its __name__ is not scripts._bootstrap
    return module.SKILL


install()

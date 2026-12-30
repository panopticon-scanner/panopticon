"""The readiness phase's environment checks: what is on this machine.

Split out of `phases/readiness.py` (a pure move) so neither module sits on the
700-line ceiling. Every function here ANSWERS a question about the box --
Docker and the tools image, the Python packages the run imports, the host CLIs
on PATH -- and returns a row. Deciding what a row means, assembling the
artifact and rendering it stay in `readiness.py`, which is the only caller.

It starts no HOST binary: `shutil.which` looks at the host CLIs, and the docker probe
goes through `setup_preflight._check_docker`. One function here does start a container:
`advisory_data_row` (#3798) launches the tools image once, hardened and with nothing
mounted, to read the dates its build recorded. Only the readiness PHASE calls it; the
`driver readiness` verb, which promises to launch nothing, does not.

`DOCKER_RUNNER` below is a TEST-ONLY injection point and moved here with the
check that reads it. Its production value is `None` -- meaning "use
`setup_preflight.DEFAULT_RUNNER`" -- and no module outside `tests/` may assign it: a
non-`None` value left in shipped code makes this checkpoint answer "ok" off a
fake without probing Docker at all, which is the one check gating every paid
dispatch. See DEVELOPMENT.md, "Test-only injection seams";
`tests/phases/test_readiness.py` asserts both halves, against THIS file.
"""
import importlib.util
import os
import shutil
import subprocess

import scripts.advisory_data as advisory_data
import scripts.hosts as hosts
import scripts.scanner_config as scanner_config
import scripts.setup_preflight as setup_preflight
import scripts.tools_image as tools_image
from scripts.tools import egress


# The repo root, resolved from `skill/`'s own location rather than from cwd:
# the remedy below names a `docker build` path, and the driver runs with cwd at
# the TARGET repo, which is emphatically not where the Dockerfile lives. Under
# the installed-flow substitution (#495) this resolves to whatever directory
# the skill was installed into, which is the correct answer there too.
_SKILL_DIR = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
_REPO_ROOT = os.path.dirname(_SKILL_DIR)

# Exact and paste-able. Main's local development name keeps all three ways out;
# a release branch's digest default offers ONLY that exact pull (or the
# disclosed --no-tools opt-out), never main's moving tag or an unpinned local
# rebuild. `setup_flow`'s own detail points at DEVELOPMENT.md, which is the
# right register for a preflight report an operator reads at leisure and the
# wrong one for a refusal that just stopped a run: this remedy has to be
# runnable from the line it is printed on.
def image_remedy(image):
    prefix = (
        "the %s image is absent, so every scanner would produce nothing and "
        "every review panel would run without scanner evidence. " % image)
    if image == tools_image.LOCAL_NAME:
        acquire = (
            "Pull it: `docker pull %s && docker tag %s %s:latest` -- or build "
            "it: `docker build -t %s %s` -- "
            % (tools_image.REGISTRY_IMAGE, tools_image.REGISTRY_IMAGE,
               tools_image.LOCAL_NAME, tools_image.LOCAL_NAME, _REPO_ROOT))
    else:
        acquire = "Pull the release pin: `docker pull %s` -- " % image
    return (prefix + acquire
            + "or re-run with --no-tools to review without scanner evidence, "
              "which is disclosed in the report "
              "(meta.tools.panels_with_scanner_context and the tool coverage line).")


_NOT_APPLICABLE = "not applicable (--no-tools)"

# TEST-ONLY injection point; production value is None (see the module
# docstring). `None` means "use setup_flow's", which is `subprocess.run` in
# production and the suite's refusal under tests/conftest.py's autouse guard --
# so a test that wants a docker answer has to say so, and one that says nothing
# reaches nothing. Same construction, and the same reason, as the host-CLI
# launch seams in tests/test_host_launch_guard.py; this one is not a host CLI,
# so it is not spelled DEFAULT_RUNNER and does not belong in LAUNCH_SEAMS.
DOCKER_RUNNER = None


def egress_proxy_row(online, tools_flag=None):
    """A missing optional sidecar is a warning before any paid dispatch."""
    if not online or tools_flag is False:
        return {"ok": None, "level": "skip", "detail": "not requested (--online with tools)"}
    runner = DOCKER_RUNNER if DOCKER_RUNNER is not None else setup_preflight.DEFAULT_RUNNER
    try:
        proc = runner(["docker", "image", "inspect", egress.PROXY_IMAGE],
                      capture_output=True, text=True, timeout=15)
        present = proc.returncode == 0
    except (OSError, subprocess.SubprocessError):
        present = False
    if present:
        return {"ok": True, "level": "ok", "detail": egress.PROXY_IMAGE}
    return {"ok": None, "level": "warn",
            "detail": "online dependency audits need the pinned sidecar; pull it before "
                      "starting: `docker pull %s`. If egress remains unavailable, "
                      "the report cannot certify tool coverage." % egress.PROXY_IMAGE}


def _docker_checks(tools_flag):
    """The daemon + image rows, or two `ok: null` rows under `--no-tools`.

    Not merely skipped when tools are off: a row that vanishes is
    indistinguishable from a row that passed, and the artifact has to say which
    of the two happened on this run.
    """
    if tools_flag is False:
        return [("docker", None, _NOT_APPLICABLE),
                ("tools-image", None, _NOT_APPLICABLE)]
    runner = DOCKER_RUNNER if DOCKER_RUNNER is not None else setup_preflight.DEFAULT_RUNNER
    rows = []
    for name, ok, detail in setup_preflight._check_docker(runner):
        if name == "tools-image" and ok is False:
            detail = image_remedy(tools_image.DEFAULT_IMAGE)
        rows.append((name, ok, detail))
    return rows

ADVISORY_DATA_ROW = "advisory-data"


def advisory_data_row(tools_flag, image_ok):
    """How old the tools image's advisory data is, as a readiness row (#3798).

    The scanners run offline against data frozen in the image, so this is asked HERE,
    before the first dispatch: an operator who learns it from the report has already
    paid for the review. The row is `True` with the dates when every source is current,
    and `warn` with the sentence when one is stale or of unknown age. It is never
    `False`: stale data does not stop a run (owner direction 2026-11-24).

    It reads the image with one short launch (`advisory_data.read_argv`), through the
    same docker seam the two rows above use. A launch that cannot start, times out or
    fails reads as unknown, and so warns. The `driver readiness` verb does not call
    this: it promises to launch nothing.

    The output is read as BYTES and decoded by `advisory_data`. Read as text, one byte
    that is not UTF-8 in the image's file raised out of the launch, failed the run here,
    and failed every re-run after it (#3802 seat review): unreadable is unknown and a
    warning, never a failed run.
    """
    if tools_flag is False:
        return (ADVISORY_DATA_ROW, None, _NOT_APPLICABLE)
    if not image_ok:
        return (ADVISORY_DATA_ROW, None, "not read: the tools image is not available")
    runner = DOCKER_RUNNER if DOCKER_RUNNER is not None else setup_preflight.DEFAULT_RUNNER
    done = setup_preflight._probe(
        runner, advisory_data.read_argv("docker", tools_image.DEFAULT_IMAGE,
                                        scanner_config.privilege_drop_flags()),
        timeout=advisory_data.READ_TIMEOUT, text=False)
    block = advisory_data.from_launch(getattr(done, "returncode", None),
                                      getattr(done, "stdout", None))
    stale = advisory_data.warning(block)
    return (ADVISORY_DATA_ROW, "warn" if stale else True, stale or advisory_data.line(block))


# A Claude host is refused below the guard floor (`host_posture._guard_floor_refusal`).
# The version measured is that of the `claude` on PATH, whichever mode is asked for --
# never the running session's -- so with none on PATH session mode is refused too, and
# is no way round a missing binary: install it.
CLAUDE_FLOOR_REMEDY = (
    "not on PATH — install `claude` (Claude Code %s or later). Session mode is no "
    "substitute here: the guards need %s or later to refuse when they fail, and a "
    "run reads that version from the `claude` on PATH, not from your session")

SESSION_REMEDY = (
    "not on PATH — install `%(binary)s`, or drive this host in session mode: "
    "`driver loop --host %(host)s --mode session`. `driver loop` picks headless "
    "whenever skill/scripts/runners/%(host)s.py exists, which is a fact about "
    "this repo and not about this machine, so it would resolve to headless here "
    "and find no binary")

def _missing_binary_remedy(host, binary):
    """What to do about a selected host whose CLI is not on PATH."""
    from scripts import guard_floor
    if guard_floor.covers(host):
        floor = guard_floor.floor_text()
        return CLAUDE_FLOOR_REMEDY % (floor, floor)
    return SESSION_REMEDY % {"binary": binary, "host": host}


# #1639 P15 I2: declared Python runtime packages, as (import name, pip name).
# All are declared in `pyproject.toml`'s `[project] dependencies` and
# `tests/phases/test_readiness_verb.py` holds this tuple to that list, so the
# two cannot drift. Checked HERE, before the first paid dispatch, and reached
# for ALL THREE: no module on the driver's import path imports a third-party
# package at module level, so importing `scripts.driver` cannot fail on an
# absent one and the row gets to name it with its `pip install` (#2369).
#
# `tests/test_action_pins.py` holds that import-time property with an AST walk
# of every file reached by the driver, while `test_readiness_verb.py` blocks
# each package in a child interpreter and reads this row back out.
#
# Until #2369 the row was reached only for `jsonschema`: `setup_flow`,
# `discovery` and `setup_proposal` imported `yaml` at module level, and
# `tools/spotbugs.py` imported `defusedxml` at module level while
# `scripts.tools`'s package body imports every adapter -- reached twice over
# from here, through `setup_flow`'s host probes and directly for `egress`, and
# again from `driver.py`.
#
# `jsonschema` is imported by the completion path's artifact validation, which
# is deliberately fail-closed, so an install without it does not quietly stop
# validating -- it exits `artifact invalid` after the whole review has been paid
# for. defusedxml is the XML parser for the spotbugs adapter and the
# golden-capture path; both refuse entity definitions -- the internal ones the
# stdlib parser expands, and the external references it leaves undefined -- and
# neither falls back.
RUNTIME_PACKAGES = (("yaml", "pyyaml"), ("defusedxml", "defusedxml"),
                    ("jsonschema", "jsonschema"))

PACKAGES_REMEDY = "pip install %s (or `pip install -e .` in a checkout)"

def _installed(module):
    """Is `module` importable? A seam, so a test can state the machine.

    `find_spec` rather than `import`: this is a preflight, and importing a
    package for its side effects is not a read. It can raise on a broken
    parent package, which is itself a "not usable" answer.
    """
    try:
        return importlib.util.find_spec(module) is not None
    except (ImportError, ValueError):
        return False


def _dependencies_row():
    """Gating: every package the run itself imports, by pip name."""
    missing = [pip for module, pip in RUNTIME_PACKAGES if not _installed(module)]
    checked = ", ".join(pip for _module, pip in RUNTIME_PACKAGES)
    return {"missing": missing, "ok": not missing,
            "detail": (PACKAGES_REMEDY % " ".join(missing)) if missing
                      else "%s installed" % checked}

def _cli_rows(host):
    """`shutil.which` and nothing else, for every host whose registry row names
    a headless CLI -- plus the SELECTED host always, even when it names none,
    because an operator who passed `--host generic` must not read three rows
    about hosts they did not ask about and none about the one they did.

    `host` is the RESOLVED host, never the raw flag: fix round 2's whole point
    is that a bare invocation still has one (`runio.resolve_host`), so there is
    always a selected row and this check is never vacuous.

    `binary` and `on_path` are null for a host that launches no CLI of ours:
    there is nothing to look for, which is a different answer from "looked and
    did not find it".

    Only the selected row can gate (F2), when its binary is absent or the
    registry no longer permits selecting it. The others are informational: `driver
    loop` will not pick them, so their absence costs this run nothing."""
    names = set(hosts.driver_hosts())
    if hosts.spec(host) is not None:
        # A manifest may name a registered-but-unselectable host (`gemini`);
        # `orchestrate.loop` refuses that, so readiness must name the same
        # about the host this document is ABOUT would be worse than either.
        names.add(host)
    rows = []
    for name in sorted(names):
        binary = hosts.spec(name).cli_binary
        selected = name == host
        if not binary and not selected:
            continue                  # session-only, and not the one asked about
        found = shutil.which(binary) if binary else None
        selectable = name in hosts.driver_hosts()
        rows.append({"host": name, "binary": binary or None,
                     "on_path": bool(found) if binary else None,
                     "path": found, "selected": selected,
                     "remedy": (hosts.unselectable_host_message(name, "loop")
                                if selected and not selectable else
                                _missing_binary_remedy(name, binary)
                                if selected and binary and not found else
                                setup_preflight.host_auth_hazard(name)
                                if selected else None)})
    rows.sort(key=lambda row: (not row["selected"], row["host"]))
    return rows


def _cli_gate(rows):
    """`False` when the selected host cannot be launched the way `driver loop`
    would launch it, else `True`.

    Never `None` (fix round 2, item 2): this row CAN fail, so when it does not
    it says `ok`, like every other gating row -- `--` is reserved for the three
    rows nothing is checked against, and a passing check wearing the token for
    "not checked" understates what was verified. Derived from the rows rather
    than stored beside them, so the JSON contract stays the list the brief
    specified."""
    return not any(row["remedy"] for row in rows)

def _tools_image_row():
    """The phase's own two docker rows and the phase's own remedy text, through
    the phase's own seam -- so the preflight and the checkpoint cannot tell an
    operator two different stories about one machine."""
    rows = {name: (ok, detail) for name, ok, detail in _docker_checks(None)}
    docker_ok, docker_detail = rows.get("docker", (False, "docker was not probed"))
    if not docker_ok:
        return {"docker": False, "image": False, "ok": False,
                "remedy": docker_detail}
    image_ok, image_detail = rows.get(
        "tools-image", (False, image_remedy(tools_image.DEFAULT_IMAGE)))
    # F7: `null`, not the string "ok". A field called `remedy` holding "ok"
    # rendered as `tools-image   ok   ok`, and read as a contract it claimed
    # there was a remedy to apply. The two booleans beside it already say what
    # was probed, so there is nothing for the healthy case to add.
    return {"docker": True, "image": bool(image_ok), "ok": bool(image_ok),
            "remedy": None if image_ok else image_detail}

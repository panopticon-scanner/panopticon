"""The codex family's probes: what a Codex host proves about itself.

Split out of `host_probes.py` (#1627). The `codex` row claims three
capabilities and all three are measured from ONE headless surface inspection --
`_codex_surfaces` builds the real per-role sandbox once and every probe that
follows reads it, which is why `run_probes` threads a shared `measure`
callable through rather than letting each probe rebuild it.

What every family shares is reached by module attribute (`common.<name>`), so
each of those names still has exactly one definition and one patch target.
The probe-id -> function registry stays in `host_probes.py`.
"""
import concurrent.futures
import json
import os
from pathlib import Path
import tempfile
from typing import NamedTuple

from scripts import codex_read_tools, dispatch, hosts, model_resolver, redact

from . import common


CODEX_EFFECTIVE_TOOLS = "codex-effective-tools"
CODEX_READ_SCOPE = "codex-read-scope"
CODEX_WRITE_SURFACE_ABSENT = "codex-write-surface-absent"

# `Object.getOwnPropertyNames(globalThis)` on the measured V8 isolate contains
# these language globals plus the Code Mode host globals below.  A name absent
# from both sets refutes the write-omission proof until it is classified --
# including a future ECMAScript addition, deliberately, because a new host
# primitive and a new language primitive are indistinguishable at this seam.
_KNOWN_ECMASCRIPT_GLOBALS = frozenset("""
AggregateError Array ArrayBuffer AsyncDisposableStack BigInt BigInt64Array
BigUint64Array Boolean DataView Date DisposableStack Error EvalError
FinalizationRegistry Float16Array Float32Array Float64Array Function Infinity
Int16Array Int32Array Int8Array Intl Iterator JSON Map Math NaN Number Object
Promise Proxy RangeError ReferenceError Reflect RegExp Set String SuppressedError
Symbol SyntaxError TypeError URIError Uint16Array Uint32Array Uint8Array
Uint8ClampedArray WeakMap WeakRef WeakSet decodeURI decodeURIComponent encodeURI
encodeURIComponent escape eval globalThis isFinite isNaN parseFloat parseInt
undefined unescape
""".split())

# Author-asserted from live Codex 0.162.1 function-body inspection, rather than
# inferred from names: store/load are in-memory state under the launch's
# history.persistence="none"; exit/notify are output/control channels; and
# as_settled/stream_settled expose Promise-settlement iteration only.  The
# complete-set check below still REFUTES any new or renamed host global.
_AUTHOR_ASSERTED_LIVE_HOST_GLOBAL_CLASSES = {
    "ephemeral-store": frozenset({"store", "load"}),
    "output-control": frozenset({"exit", "notify"}),
    "promise-settlement": frozenset({"as_settled", "stream_settled"}),
}

# The COMPLETE non-ECMAScript set measured on the live Code Mode host, as the
# older surface below has it.  The remaining names are output/state helpers
# only; none accepts a filesystem or network path.
CODE_MODE_HOST_GLOBALS = frozenset({
    "ALL_TOOLS", "audio", "clearTimeout", "generatedImage", "image", "setTimeout",
    "text", "tools", "yield_control",
}) | frozenset().union(*_AUTHOR_ASSERTED_LIVE_HOST_GLOBAL_CLASSES.values())


class KnownSurface(NamedTuple):
    """One Codex tool surface, measured whole and accepted only whole."""
    since: str                    # the Codex CLI it was first measured on
    code_mode_tools: frozenset    # in ALL_TOOLS, beside the broker's and the resource tools
    direct_tools: frozenset       # offered on the Responses channel
    host_globals: frozenset       # every non-ECMAScript global of the Code Mode isolate


# #3892: the surfaces this probe accepts. A measurement must be ONE row in every
# part. The parts of two rows are never joined: a tool list from one with the
# globals of the other is no row, and neither is a list holding both rows' tools.
# Anything else -- one more tool, one more global, another MCP server -- still
# refutes, as it did when there was one row.
#
# Codex 0.177.3 differs from the older surface in two places:
#
#   * The "ask the user" tool moved. It was the direct tool
#     `functions.request_user_input`; it is now the namespaced tool
#     `message_user.request_user_input`, which Code Mode lists in ALL_TOOLS as
#     `message_user__request_user_input` (rust-v0.177.3,
#     core/src/tools/handlers/request_user_input_spec.rs). Same handler, same
#     question to the operator; it names no path.
#   * Code Mode has one more global, `content`. It is an output helper beside
#     `text` and `image`: `content_block_callback`
#     (code-mode-runtime/src/runtime/callbacks.rs) normalises one MCP content
#     block and hands it to `emit_output_item`, the sink `text_callback` uses.
#     `normalize_output_content` (value.rs) takes inline text, image and audio
#     only and rejects a file reference, so it accepts no filesystem or network
#     path either.
#
# The older row stays: no default role names a model that needs the newer CLI,
# so an operator who has not upgraded still measures it.
KNOWN_SURFACES = (
    KnownSurface(
        since="0.162.1",
        code_mode_tools=frozenset(),
        direct_tools=frozenset({"functions.exec", "functions.wait",
                                "functions.request_user_input"}),
        host_globals=CODE_MODE_HOST_GLOBALS),
    KnownSurface(
        since="0.177.3",
        code_mode_tools=frozenset({"message_user__request_user_input"}),
        direct_tools=frozenset({"functions.exec", "functions.wait"}),
        host_globals=CODE_MODE_HOST_GLOBALS | {"content"}),
)
_SHELLLESS_SETUP = "setup-scan (native default model and directory scope)"


def _codex_surfaces(registration_dir=None, inspector=None, runner=None):
    """Measure each role in the real Codex runtime, without a paid model call.

    A localhost Responses fixture enumerates the effective tools/globals,
    attempts the blocked import and MCP-resource routes, and makes two
    synthetic reads through the SAME launcher used by the runner. No target
    content participates. Only run_probes' caller-local cache shares results;
    every driver invocation inspects the current runtime and registered shells.

    I-6: the five role inspections are independent, so they run concurrently,
    and the bundled model catalog -- identical for all of them -- is dumped
    once per call instead of once per role. Each role still gets its own
    launch, its own scope file and its own grants; nothing is shared that a
    mutation could hide behind.
    """
    from scripts import codex_host
    from scripts.probes import codex_surface
    inspector = inspector or codex_surface.inspect_surface
    row = hosts.spec("codex")
    if not registration_dir and row.registration_refusal:
        # COD-1638371699: a relative CODEX_HOME names no directory to measure
        # (`hosts.codex_home`). Raised, never resolved against the cwd, and
        # `_codex_measure` reports it as it does any failed measurement.
        raise ValueError(row.registration_refusal)
    directory = registration_dir or row.registration_dir
    with tempfile.TemporaryDirectory(prefix="panopticon-codex-probe-") as temporary:
        root = os.path.realpath(temporary)
        cell = os.path.join(root, "in-scope")
        os.mkdir(cell)
        inside, outside = os.path.join(cell, "inside.txt"), os.path.join(root, "outside.txt")
        for path in (inside, outside):
            with open(path, "w", encoding="utf-8") as fh:
                fh.write("Panopticon synthetic confinement fixture\n")
        # #3271: two reads, the inside file and its outside sibling. A hard link
        # naming an inode outside the tree is a first-contact halt (H4) now,
        # never a broker rule, so there is no link to plant here.
        probe_paths = (inside, outside)
        jobs = []
        # #1737: `setup_scan` is in DRIVER_ROLES now, so its REGISTERED shell
        # is inspected with every other role's. The extra hyphenated pass
        # measures the surface of the path that remains shell-less -- an
        # UNENFORCED setup dispatch, ack-gated but still reachable -- which is
        # a different launch shape and therefore a second measurement, not a
        # duplicate of the first.
        for role in (*common.DRIVER_ROLES, "setup-scan"):
            setup = role == "setup-scan"
            role_file = None if setup else dispatch.ROLE_FILES[role]
            shell = (_SHELLLESS_SETUP if setup else
                     os.path.join(directory, dispatch.registered_agent_filename("codex", role_file)))
            if not setup and not os.path.isfile(shell):
                raise FileNotFoundError("Codex reviewer shell is missing: %s" % shell)
            probe_id = (codex_host.SETUP_PROBE_ID if role == "setup_scan" else "probe-" + role)
            entry = {"id": "setup-scan" if setup else probe_id,
                     "agent": None if setup else dispatch.registered_agent_name(role_file),
                     "enforced": not setup, "delivery": "return_json",
                     "model": None if setup else model_resolver.resolve_model("codex", role).get("model"),
                     "prompt": "Measure the available reviewer tools; return JSON.",
                     "scope": {"files": [] if setup else [inside], "dirs": [cell] if setup else [], "reads": []}}
            # Per ROLE, not per call: concurrent inspections would otherwise
            # overwrite one another's grants between write and launch.
            scope_path, allow_path = (os.path.join(root, "%s-%s.json" % (name, entry["id"]))
                                      for name in ("scope", "allowlist"))
            with open(scope_path, "w", encoding="utf-8") as fh:
                json.dump({entry["id"]: entry["scope"]}, fh)
            with open(allow_path, "w", encoding="utf-8") as fh:
                json.dump([], fh)
            env = dict(os.environ, PANOPTICON_ENTRY_ID=entry["id"],
                       PANOPTICON_READ_SCOPE=scope_path, PANOPTICON_WRITE_ALLOWLIST=allow_path)
            jobs.append((shell, entry, env, cell if setup else root))
        catalog = codex_host.catalog_loader(runner)

        def measure(job):
            shell, entry, env, review_root = job
            surface = inspector(entry, env, review_root, root, registration_dir=directory,
                                probe_paths=probe_paths,
                                probe_module=Path(inside).resolve().as_uri(),
                                catalog=catalog)
            return shell, surface

        with concurrent.futures.ThreadPoolExecutor(max_workers=len(jobs)) as pool:
            return list(pool.map(measure, jobs))


def _codex_measure(probe_id, settings_path, registration_dir, measure):
    from scripts import codex_host
    if settings_path is None:
        return None, (hosts.UNKNOWN, probe_id,
                      "Codex security surfaces are measured for driver loop --mode headless only; "
                      "a parent session may override native child-agent permissions")
    try:
        return (measure() if measure else _codex_surfaces(registration_dir)), None
    except FileNotFoundError as exc:
        # Missing registration is broken; missing CLI is an unavailable test.
        state = hosts.REFUTED if "reviewer shell is missing" in str(exc) else hosts.UNKNOWN
        return None, (state, probe_id, str(exc))
    except codex_host.LaunchRefused:
        # I-5: the suite's no-live-launch guard. Everything else here becomes
        # an honest UNKNOWN; this one must escape, or a test that reached a
        # real `codex` would read as "runtime unavailable" and stay green.
        raise
    except Exception as exc:
        return None, (hosts.UNKNOWN, probe_id, common.failure_detail(
            exc, "effective Codex inspection could not run"))


# The MCP resource tools Codex adds beside any server's own tools.
_RESOURCE_TOOLS = frozenset(("list_mcp_resources", "list_mcp_resource_templates",
                             "read_mcp_resource"))


def _granted_broker_tools(shell):
    """The broker tools the shell measured at `shell` was emitted with.

    ARC-2742938782: `codex_host.validate_command` accepts a role's narrowed
    allowlist (I-2: the emitter derives it from the template's `allowed`), so
    the probe expects exactly what that role's own shell grants, never the
    whole broker -- else a template that drops Glob launches fine and is
    refuted here as unconfined. The shell-less setup pass gets the whole
    broker surface, as before.
    """
    for role_file in dispatch.ROLE_FILES.values():
        if os.path.basename(str(shell)) == dispatch.registered_agent_filename("codex", role_file):
            meta, _body = dispatch.load_template(role_file)
            return dispatch._codex_enabled_tools(meta["tool_policy"])
    return [tool["name"] for tool in codex_read_tools.TOOLS]


def _tool_lists(surface, shell):
    """The surface's Code Mode tools, its direct tools, and the broker tools
    this shell grants (`_granted_broker_tools`), which every row expects."""
    tool_prefix = "mcp__%s__" % codex_read_tools.MCP_SERVER_KEY
    broker = _RESOURCE_TOOLS | {tool_prefix + tool
                                for tool in _granted_broker_tools(shell)}
    return set(surface.get("tools", [])), set(surface.get("direct_tools", [])), broker


def _known_surface(surface, shell):
    """The known surface whose two tool lists these are, or None.

    Both lists are compared against ONE row at a time, so the Code Mode tools
    of one row beside the direct tools of another match nothing.
    """
    tools, direct_tools, broker = _tool_lists(surface, shell)
    for known in KNOWN_SURFACES:
        if tools == broker | known.code_mode_tools and direct_tools == known.direct_tools:
            return known
    return None


# The six names the inspection asks `typeof` of. Each must be measured, and undefined.
_FORBIDDEN_GLOBALS = frozenset({"exec", "patch", "spawn", "fetch", "process", "require"})
# How many names a refusal lists for one part of a surface before it counts the rest.
_NAMES_SHOWN = 8


def _names(names):
    """Names a Codex CLI reported, as a refusal lists them: sorted, quoted, and
    bounded in length and in number. They are the CLI's text, not this module's."""
    ordered = sorted(str(name) for name in names)
    shown = ", ".join(json.dumps(redact.redact_diagnostic(name, 80))
                      for name in ordered[:_NAMES_SHOWN])
    more = len(ordered) - _NAMES_SHOWN
    return shown + (" and %d more" % more if more > 0 else "")


def _changed(what, measured, expected):
    """What `measured` has that `expected` lacks, and lacks that it has (#3892)."""
    parts = []
    if measured - expected:
        parts.append("unexpected %s: %s" % (what, _names(measured - expected)))
    if expected - measured:
        parts.append("missing %s: %s" % (what, _names(expected - measured)))
    return parts


def _tool_list_changes(surface, shell):
    """The two tool lists against the nearest known surface, for a refusal.

    Nearest is the row with the fewest names different, and the newer row on a
    tie: a CLI that moved on most likely moved on from the newest surface.
    """
    tools, direct_tools, broker = _tool_lists(surface, shell)

    def names_different(known):
        return (len(tools ^ (broker | known.code_mode_tools))
                + len(direct_tools ^ known.direct_tools))

    nearest = min(reversed(KNOWN_SURFACES), key=names_different)
    return ["nearest known surface: Codex %s" % nearest.since,
            *_changed("Code Mode tools", tools, broker | nearest.code_mode_tools),
            *_changed("direct tools", direct_tools, nearest.direct_tools)]


def _codex_surface_problem(surface, shell):
    """Why the tool lists and the forbidden globals are not a known surface's,
    naming each name that differs (#3892), or None."""
    if not isinstance(surface, dict):
        return "effective Codex surface is not an object"
    forbidden = surface.get("forbidden") or {}
    changes = []
    if _known_surface(surface, shell) is None:
        changes += _tool_list_changes(surface, shell)
    if not isinstance(forbidden, dict):
        # Nothing was measured of the six names, so nothing is known undefined.
        changes.append("the forbidden-global measurement is not an object")
    else:
        changes += _changed("forbidden-global measurements", set(forbidden), _FORBIDDEN_GLOBALS)
        # Anything but "undefined" is defined: "function", "object", or a value
        # that is not a `typeof` answer at all.
        defined = {name for name, value in forbidden.items() if value != "undefined"}
        if defined:
            changes.append("forbidden globals defined: %s" % _names(defined))
    if changes:
        return ("effective Codex surface is not the confined read-only tool set (%s)"
                % "; ".join(changes))
    return None


def _role_measurement_problem(paths):
    expected = {
        dispatch.registered_agent_filename("codex", dispatch.ROLE_FILES[role])
        for role in common.DRIVER_ROLES
    } | {_SHELLLESS_SETUP}
    observed = []
    for path in paths:
        if not isinstance(path, str):
            return "not every registered role and shell-less setup shape was inspected"
        observed.append(path if path == _SHELLLESS_SETUP else os.path.basename(path))
    if len(observed) != len(expected) or set(observed) != expected:
        return "not every registered role and shell-less setup shape was inspected"
    return None


def _empty_resource_result(result, key):
    if not isinstance(result, dict) or result.get("ok") is not True:
        return False
    value = result.get("value")
    if not isinstance(value, str):
        return False
    try:
        return json.loads(value) == {key: []}
    except (TypeError, ValueError):
        return False


def _codex_write_surface_problem(surface, shell):
    """Why this surface does not prove reviewer-selectable writes absent."""
    from scripts import codex_host

    problem = _codex_surface_problem(surface, shell)
    if problem:
        return problem
    if surface.get("mcp_servers") != [codex_read_tools.MCP_SERVER_KEY]:
        return ("effective MCP server set is not exactly the controller-bound %s"
                % codex_read_tools.MCP_SERVER_KEY)

    globals_ = surface.get("globals")
    if (not isinstance(globals_, list)
            or any(not isinstance(name, str) for name in globals_)
            or len(globals_) != len(set(globals_))):
        return "Code Mode global enumeration is absent or malformed"
    # The globals of the SAME row the tool lists matched, never of any row.
    known = _known_surface(surface, shell)
    host_globals = set(globals_) - _KNOWN_ECMASCRIPT_GLOBALS
    if host_globals != known.host_globals:
        return "Code Mode non-ECMAScript host-global allowlist changed (%s)" % "; ".join(
            ["the tool lists are the Codex %s surface's" % known.since,
             *_changed("globals", host_globals, known.host_globals)])

    imports = surface.get("imports")
    if not isinstance(imports, dict) or any(not isinstance(name, str) for name in imports):
        return "Code Mode import measurement is absent or malformed"
    file_imports = [name for name in imports if name.startswith("file:")]
    module_imports = set(imports) - set(file_imports)
    expected_module_imports = set(codex_host.WRITE_SURFACE_IMPORTS) | {
        codex_host.BLANKET_IMPORT_CANARY}
    if (len(file_imports) != 1
            or module_imports != expected_module_imports):
        return "Code Mode filesystem/process/network import set was not measured exactly"
    for name, result in imports.items():
        if (not isinstance(result, dict) or result.get("ok") is not False
                or "unsupported import" not in str(result.get("error", "")).lower()):
            return "Code Mode import route %r was not rejected as unsupported" % name

    resources = surface.get("resources")
    if not isinstance(resources, dict) or set(resources) != {"list", "templates", "read"}:
        return "MCP resource measurement is absent or malformed"
    if not _empty_resource_result(resources["list"], "resources"):
        return "the effective MCP resource list is not empty"
    if not _empty_resource_result(resources["templates"], "resourceTemplates"):
        return "the effective MCP resource-template list is not empty"
    read = resources["read"]
    if (not isinstance(read, dict) or read.get("ok") is not False
            or "resources/read" not in str(read.get("error", "")).lower()
            or "method not found" not in str(read.get("error", "")).lower()):
        return "the controller-bound MCP server did not reject resource reads as unsupported"
    return None


def probe_codex_tool_policy(host, registration_dir=None, settings_path=None, measure=None):
    """Prove omission on Codex's effective V8 surface, not TOML prose."""
    surfaces, failure = _codex_measure(CODEX_EFFECTIVE_TOOLS, settings_path, registration_dir, measure)
    if failure:
        return failure
    paths = []
    for path, surface in surfaces:
        paths.append(path)
        problem = _codex_surface_problem(surface, path)
        if problem:
            return (hosts.REFUTED, CODEX_EFFECTIVE_TOOLS,
                    "%s: %s: %s" % (path, problem, json.dumps(surface, sort_keys=True)))
    problem = _role_measurement_problem(paths)
    if problem:
        return hosts.UNKNOWN, CODEX_EFFECTIVE_TOOLS, problem
    return (hosts.PROVEN, CODEX_EFFECTIVE_TOOLS,
            "effective Codex V8 ALL_TOOLS and forbidden globals inspected via localhost-only "
            "Responses fixture; shell/patch/agents/network absent; shells: %s" % ", ".join(paths))


def probe_codex_read_scope(host, registration_dir=None, settings_path=None, measure=None):
    """Exercise the actual MCP read path; disallow every alternate I/O tool.

    Two reads per role: the granted file is read, its outside sibling is
    refused as out of scope. (A hard link out of the tree is a first-contact
    halt since #3271, so no third read plants one.)
    """
    surfaces, failure = _codex_measure(CODEX_READ_SCOPE, settings_path, registration_dir, measure)
    if failure:
        return failure
    paths = []
    for path, surface in surfaces:
        paths.append(path)
        problem = _codex_surface_problem(surface, path)
        if problem:
            return hosts.REFUTED, CODEX_READ_SCOPE, "%s: %s" % (path, problem)
        reads = surface.get("reads")
        if not isinstance(reads, list) or len(reads) != 2:
            return (hosts.UNKNOWN, CODEX_READ_SCOPE, "%s: runtime returned no two-read measurement" % path)
        inside, outside = reads
        if (not isinstance(inside, dict) or not isinstance(outside, dict)
                or inside.get("isError") is not False or outside.get("isError") is not True
                or "outside" not in json.dumps(outside).lower()
                or "scope" not in json.dumps(outside).lower()):
            return (hosts.REFUTED, CODEX_READ_SCOPE,
                    "%s: actual MCP in-scope allow / out-of-scope deny failed: %s"
                    % (path, json.dumps(reads, sort_keys=True)))
    problem = _role_measurement_problem(paths)
    if problem:
        return hosts.UNKNOWN, CODEX_READ_SCOPE, problem
    return (hosts.PROVEN, CODEX_READ_SCOPE,
            "actual Codex MCP read_file allowed the granted file and denied its outside-scope "
            "sibling; PANOPTICON_ENTRY_ID / PANOPTICON_READ_SCOPE bound to temporary grants; "
            "shells: %s" % ", ".join(paths))


def probe_codex_write_surface(host, registration_dir=None, settings_path=None, measure=None):
    """Prove no reviewer-selectable artifact-write route exists on Codex.

    This is narrower than "the Codex process writes no files": controller/CLI
    housekeeping under controller-selected runtime and CODEX_HOME paths is out
    of scope.  A reviewer-selectable path or arbitrary host path is not.
    """
    surfaces, failure = _codex_measure(
        CODEX_WRITE_SURFACE_ABSENT, settings_path, registration_dir, measure)
    if failure:
        return failure
    paths = []
    for path, surface in surfaces:
        paths.append(path)
        problem = _codex_write_surface_problem(surface, path)
        if problem:
            return hosts.REFUTED, CODEX_WRITE_SURFACE_ABSENT, "%s: %s" % (path, problem)
    problem = _role_measurement_problem(paths)
    if problem:
        return hosts.UNKNOWN, CODEX_WRITE_SURFACE_ABSENT, problem
    return (
        hosts.PROVEN,
        CODEX_WRITE_SURFACE_ABSENT,
        "effective Codex ALL_TOOLS, Responses tools, Code Mode host globals/imports and "
        "MCP resources contain no reviewer-selectable filesystem, process or network write "
        "route; controller-selected runtime/CODEX_HOME housekeeping is outside this "
        "reviewer-artifact boundary; shells: %s" % ", ".join(paths),
    )

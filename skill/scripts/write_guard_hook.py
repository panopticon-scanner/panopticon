"""PreToolUse write-guard hook: reviewers may write only the fan-out findings
files declared in the dispatch plan. Any other Write/Edit is denied. This is the
harness-enforced replacement for the read-only-reviewer convention (#436).

SCOPE, STATED PLAINLY (#680): this guard backstops the file-mutation TOOLS in
``_WRITE_TOOLS`` only. It does NOT — and structurally cannot — cover Bash. The
hook is registered session-wide, so it cannot distinguish the orchestrator's
own legitimate shell use (git, python, progress checks while the guard is
installed) from a reviewer subagent's; denying Bash wholesale would break the
pipeline that installs it. The real control against a shell-capable reviewer is
an ENFORCED shell (a registered ``panopticon-*`` agent whose tool policy omits
Bash).

THE CONTRACT, then, and where the rest of the tool surface is closed
(#1753, AGT-1426146063): this hook adjudicates the write tools it names and
allows every other tool name outright, BY DESIGN — a reviewer's ``Bash`` and
``Agent`` are kept away from it one layer earlier, on the launch, not here. An
enforced entry is launched into a registered shell whose ``tools:`` frontmatter
never grants either; an unenforced entry (every claude argv that binds no
``--agent`` shell) carries ``runners/claude.UNENFORCED_DENIED_TOOLS`` as an
explicit ``--disallowedTools=`` token, and deny beats the operator's own
user-scope allow rules. So "the write guard does not mediate Bash" is a statement about this
hook's job, not a hole: the hole would be a launch that grants Bash at all.

THIS HOOK IS CLAUDE-ONLY BY CONSTRUCTION, not by omission: it is registered in
``.claude/settings.local.json`` as a Claude Code PreToolUse hook, so it cannot
run for any other host. ``driver run`` REFUSES write-capable reviewer roles when
the measured artifact-write boundary is unproven. Another family may prove that
outcome differently. ``--allow-unenforced`` accepts the risk and records it in
the run's ``unenforced-ack.json``, which
``synth.integrity`` reports as ``meta.integrity.unenforced_acknowledged``
(#1519). An earlier version of this refusal lived in ``dispatch.py`` and was
retired in run-10, and this docstring went on citing it after the fact -- a
compensating control named in a docstring but absent from the code is worse
than none, because it stops people looking. Per-host boundary proofs are
tracked as #1344.

The matcher and ``_WRITE_TOOLS`` are derived from one source below so they can
never silently drift apart from each other.

The binding, the findings component walk, the v2 allowlist and the settings
plumbing are the rules this hook shares with the read guard and Kimi's, loaded
BY PATH from `guard_rules.py` beside it (#3273 cut 11; the loader stanza
below): a hook runs as its own `-I -B` process, with no package on sys.path.
"""
import json
import os
import re
import sys

_WRITE_TOOLS_LIST = ["Write", "Edit", "NotebookEdit"]
_WRITE_TOOLS = set(_WRITE_TOOLS_LIST)
_MATCHER = "|".join(_WRITE_TOOLS_LIST)

# Every name this hook reads from guard_rules; the loader refuses a module that
# lacks one, so a renamed rule denies at load rather than crashing mid-call.
_GUARD_RULES_USED = (
    "ALLOWLIST_VERSION", "UNBOUND_ENTRY", "MARKER_PREFIX", "ENV_ENTRY_ID", "ARTIFACT_DIR",
    "SYMLINKED_COMPONENT", "UNMEASURABLE_COMPONENT", "ESCAPED_ARTIFACT_TREE", "PARENT_COMPONENT",
    "_escaped_component", "bind", "_load_allowlist", "hook_command", "_trusted_hook_argv",
    "_earlier_hook_argv", "hook_handler", "HOOK_FORMS",
    "_is_our_entry", "_load", "atomic_write_json", "_write_hook_entry", "_remove_hook_entry",
    "_armed", "resolve_policy_path", "record_denial", "stored", "stored_for_teardown", "remove_policy",
    "held_before", "put_back", "undo_arm",
    "_parse_allowlist")

# --- GUARD RULES LOADER (#3273 cut 11) ---
# Byte-identical in the three guard hooks (tests/test_guard_rules.py). Run as a
# hook (`<python> -I -B <abs path>`) this module has no package, so guard_rules.py
# is loaded by PATH from this file's real directory -- never `import scripts.*`,
# which a foreign `scripts` package in site-packages could answer. Imported
# under our package (the driver, the tests, `python -m`), it is the sibling
# module, so a patch lands where the hook looks. ANY failure -- a missing file,
# a raise or a SyntaxError in it, a name it lacks -- leaves `guard_rules` None,
# and every call this hook guards is then DENIED: an import-time crash here
# would fail OPEN.
def _load_guard_rules():
    spec = globals().get("__spec__")
    if spec is not None and spec.parent:
        from . import guard_rules as rules
    else:
        import importlib.util
        path = os.path.join(os.path.dirname(os.path.realpath(__file__)), "guard_rules.py")
        found = importlib.util.spec_from_file_location("panopticon_guard_rules", path)
        if found is None or found.loader is None:
            raise ImportError("no loader for %s" % path)
        rules = importlib.util.module_from_spec(found)
        found.loader.exec_module(rules)
    missing = [name for name in _GUARD_RULES_USED if not hasattr(rules, name)]
    if missing:
        raise AttributeError("guard_rules lacks %s" % ", ".join(missing))
    return rules


try:
    guard_rules = _load_guard_rules()
    _GUARD_RULES_FAULT = ""
except Exception as exc:  # noqa: BLE001 -- see above: never an import-time raise
    guard_rules = None
    _GUARD_RULES_FAULT = "the shared guard rules could not load (%s: %s)" % (
        type(exc).__name__, exc)
# --- END GUARD RULES LOADER ---

if guard_rules is not None:
    # The shared constants, under the names this hook's consumers already read.
    ALLOWLIST_VERSION = guard_rules.ALLOWLIST_VERSION
    UNBOUND_ENTRY = guard_rules.UNBOUND_ENTRY
    MARKER_PREFIX = guard_rules.MARKER_PREFIX
    ENV_ENTRY_ID = guard_rules.ENV_ENTRY_ID
    ARTIFACT_DIR = guard_rules.ARTIFACT_DIR
    SYMLINKED_COMPONENT = guard_rules.SYMLINKED_COMPONENT
    UNMEASURABLE_COMPONENT = guard_rules.UNMEASURABLE_COMPONENT
    ESCAPED_ARTIFACT_TREE = guard_rules.ESCAPED_ARTIFACT_TREE
    PARENT_COMPONENT = guard_rules.PARENT_COMPONENT


def allowlist_from_plan(plan):
    """{entry id: [realpath, ...]} -- every out_file the plan declares, keyed
    by the entry that declared it.

    #1571: this used to return a FLAT SET of every out_file in the fan-out,
    which is the whole defect. `install` wrote that set as the one allowlist
    and `decide` asked only "is this path in it", so every in-flight reviewer
    was authorized against every OTHER cell's findings file -- a subverted
    reviewer could blank or forge a sibling domain's findings before the run
    consumed them. Keeping the paths attributed to their entry is what lets a
    bound agent be adjudicated against its own grant alone (`adjudicate`).

    `plan` is a SEQUENCE OF ENTRIES (``[{"out_file": ...}, ...]``), never the
    dispatch-request object that wraps them. #1482: handed the wrapper, this
    used to iterate the mapping's KEYS -- plain strings -- match no `out_file`,
    and return an empty set with no error. `install` then wrote that empty set
    over every live grant, and `uninstall(plan=...)` subtracted nothing and
    silently kept the guard armed. The two shapes are indistinguishable at a
    call site holding a parsed dispatch-request, so reject the wrapper here
    rather than let it degrade into an empty success.
    """
    if isinstance(plan, (dict, str, bytes)):
        raise TypeError(
            "plan must be a sequence of dispatch entries, not %s -- pass the "
            "dispatch request's `entries` list, not the request object itself"
            % type(plan).__name__)
    out: dict[str, set[str]] = {}
    for entry in plan:
        path = entry.get("out_file") if isinstance(entry, dict) else None
        if not isinstance(path, str) or not path:
            continue
        fault = guard_rules._escaped_component(path)
        if fault:
            raise ValueError(fault)
        eid = entry.get("id")
        if not isinstance(eid, str) or not eid:
            eid = guard_rules.UNBOUND_ENTRY
        out.setdefault(eid, set()).add(os.path.realpath(path))
    return {eid: sorted(paths) for eid, paths in out.items()}


def union_paths(allowlist):
    """Every granted path in an entry mapping, flat -- the batch-wide set.

    What the ORCHESTRATOR is adjudicated against (it is bound to no entry and
    writes the run's own artifacts) and what `is_armed` counts. NOT what the
    carry-forward confinement anchors on: that needs each path's entry id, so it
    reads the mapping (`_run_folders`)."""
    out: set[str] = set()
    for paths in (allowlist or {}).values():
        out.update(p for p in paths if isinstance(p, str))
    return out


def allowlist_document(allowlist):
    """The v2 file `install` writes: the per-entry mapping plus its union.

    `paths` is redundant with `entries` by construction and kept deliberately:
    every reader that legitimately wants the batch-wide set (`is_armed`'s
    count, the probes, the orchestrator branch) gets it without re-deriving
    it, and a reader that opens the file by hand sees the same two answers the
    guard does."""
    return {"version": guard_rules.ALLOWLIST_VERSION,
            "entries": {eid: sorted(paths) for eid, paths in allowlist.items()},
            "paths": sorted(union_paths(allowlist))}


def _resolve_target(file_path):
    """(realpath, denial reason) -- exactly one of the two is None.

    Shared by `decide` (the batch-wide question) and `adjudicate`'s bound
    branch (the per-entry one) so the symlink and unresolvable-path refusals
    have one definition and cannot drift between them."""
    try:
        raw = os.path.abspath(file_path or "")
        if os.path.islink(raw):
            return None, (
                "write to %s is denied: findings targets must not be symlinks" % file_path)
        # The DECLARED string, not `raw`: `abspath` has already collapsed any
        # `..` by this point, and that collapse is the thing being refused.
        fault = guard_rules._escaped_component(file_path or "")
        if fault:
            return None, "write to %s is denied: %s" % (file_path, fault)
        return os.path.realpath(raw), None
    except (ValueError, OSError, TypeError):
        # TypeError: a non-string file_path (int/list/dict) — os.path.* rejects
        # it. A write payload whose path isn't a string is malformed/suspicious;
        # fail closed (deny) rather than crash the hook (#768).
        return None, ("write to %r is denied: unresolvable path" % file_path)


def decide(tool_name, file_path, allowlist):
    """(allow, reason) against a flat SET of paths. Non-write tools always
    allowed; writes only to the set.

    Entry-agnostic by design, and after #1571 it answers only the BATCH-WIDE
    question -- "may anything in this fan-out write here?" -- which is the
    right question for the orchestrator and the wrong one for a reviewer.
    `adjudicate` is what binds a reviewer to its own entry.

    Handed the per-entry MAPPING it raises, rather than testing the path
    against that mapping's keys and denying in silence. `decide(tool, path,
    allowlist_from_plan(plan))` was the pre-#1571 call shape -- the exact
    expression this change had to rewrite at four call sites -- so the two
    argument shapes are indistinguishable at any site holding "the allowlist".
    That is the #1482 hazard again, where a wrong-shaped argument degraded
    into an empty success nobody noticed, and it gets the same loud refusal.
    """
    if tool_name not in _WRITE_TOOLS:
        return True, ""
    if isinstance(allowlist, dict):
        raise TypeError("decide takes the flat union; pass union_paths(allowlist)")
    target, reason = _resolve_target(file_path)
    if target is None:
        return False, reason
    if target in allowlist:
        return True, ""
    return False, ("write to %s is outside the fan-out allowlist; reviewers may "
                   "write only to plan-declared findings files" % file_path)


def _deny_response(reason):
    return json.dumps({
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "deny",
            "permissionDecisionReason": reason,
        }
    })


def _payload_path(tool_name, tool_input):
    """The path THIS tool writes to.

    #run7 ARC-F2C: NotebookEdit keys its target as `notebook_path`, NOT
    `file_path`. Reading file_path uniformly checked NotebookEdit against the
    wrong (empty) path -- benign fail-closed for an ordinary notebook edit, but
    a decoy payload {file_path: <allowlisted>, notebook_path: <outside>} would be
    ALLOWED while the write lands outside the fence. Extract the tool's own key
    and do NOT fall back to file_path for NotebookEdit."""
    if not isinstance(tool_input, dict):
        return ""
    return tool_input.get(
        "notebook_path" if tool_name == "NotebookEdit" else "file_path", "")


def adjudicate(payload, allowlist_path, env=None):
    """(allow, reason) for one hook payload against the allowlist at
    `allowlist_path`. `env` defaults to os.environ; the probe and the tests
    pass their own.

    #1571. Binding order is the read guard's (spec 5.3), for the same reasons
    and with the same three outcomes:

      * the environment's ENV_ENTRY_ID first -- a headless `claude -p` child IS
        the reviewer (agent_type, no agent_id), so a transcript-only rule would
        fail OPEN for every headless entry;
      * else the subagent transcript's marker -- session mode, where the hook
        is registered session-wide and the payload names the AGENT, never the
        entry;
      * an agent that could not be bound DENIES. It is a reviewer whose cell we
        cannot name, and naming the cell is the whole control.

    A BOUND agent is adjudicated against `entries[<its id>]` alone: its own
    declared out_file, never the batch's union. Nothing bound (no id, no
    agent_id, no agent_type) is the ORCHESTRATOR -- it runs the driver and
    writes the run's own artifacts -- and keeps the union, exactly as the read
    guard never confines it.

    With the shared rules unloaded, every call denies, before anything else is
    asked: the loader stanza's contract (#3273 cut 11).
    """
    if guard_rules is None:
        return False, "write guard: %s" % _GUARD_RULES_FAULT
    if not isinstance(payload, dict):
        return False, "write guard: malformed payload (not a JSON object)"
    tool_name = payload.get("tool_name", "")
    if tool_name not in _WRITE_TOOLS:
        return True, ""
    file_path = _payload_path(tool_name, payload.get("tool_input"))
    allowlist, error = guard_rules._load_allowlist(allowlist_path)
    if allowlist is None:
        return False, error
    env = os.environ if env is None else env
    env_id = env.get(guard_rules.ENV_ENTRY_ID)
    agent_id = payload.get("agent_id")
    agent_type = payload.get("agent_type")
    if env_id or agent_id:
        # Shaped exactly like the read guard's: an id that is present but not
        # usable (a non-string) is an agent we could not bind, never the
        # orchestrator -- degrading it into the union is the fail-OPEN this
        # whole change is about.
        entry_id = (env_id if isinstance(env_id, str) else None) if env_id \
            else guard_rules.bind(agent_id, payload.get("transcript_path"))
        if entry_id is None:
            return False, (
                "%s to %s is denied: this reviewer is not bound to a dispatch "
                "entry (no usable %s, and its dispatch prompt did not begin "
                "with '%s<entry id>'), and a reviewer may write only its own "
                "declared out_file"
                % (tool_name, file_path, guard_rules.ENV_ENTRY_ID, guard_rules.MARKER_PREFIX))
    elif agent_type:
        return False, ("%s is denied: this session runs as agent_type %r but "
                       "nothing bound it to a panopticon entry (no %s in the "
                       "environment, no subagent transcript)"
                       % (tool_name, agent_type, guard_rules.ENV_ENTRY_ID))
    else:
        return decide(tool_name, file_path, union_paths(allowlist))
    # UNBOUND_ENTRY holds the grants of plan entries that declared no id. They
    # belong to the orchestrator; no bound agent may select that bucket, and
    # refusing it here does not rest on the id grammar making it unreachable.
    granted = None if entry_id == guard_rules.UNBOUND_ENTRY else allowlist.get(entry_id)
    if granted is None:
        return False, ("%s is denied: this agent is bound to entry %r, which the "
                       "armed write allowlist does not name"
                       % (tool_name, entry_id))
    target, reason = _resolve_target(file_path)
    if target is None:
        return False, "%s (bound to entry %r)" % (reason, entry_id)
    if target in set(granted):
        return True, ""
    if target in union_paths(allowlist):
        return False, ("write to %s is denied: entry %r may write only its own "
                       "declared out_file; a peer entry's artifact is not writable"
                       % (file_path, entry_id))
    # NOT a peer's artifact: the target is in nobody's grant. Saying "peer"
    # here would accuse the reviewer of the one thing it did not do, when the
    # likely cause is the guard armed on the wrong tree or over a previous
    # round's grants -- the #calibration-4 / gotify shape, where 44 advisors
    # lost finished work to an allowlist that was live but stale, and every
    # denial pointed away from it.
    return False, ("write to %s is denied: it is not in entry %r's grant -- a "
                   "reviewer may write only its own declared out_file, and an "
                   "armed allowlist that does not name this one may be stale or "
                   "from another run" % (file_path, entry_id))


def _resolve_allowlist_path(argv_path=None):
    """Where this hook invocation should read its allowlist from.

    Order: explicit env override, then the absolute path `install()` baked into
    the registered hook command, then the legacy walk up from CWD.

    #calibration-4 (gotify): the CWD walk alone is only correct when the hook
    process's CWD is the same tree the allowlist was installed into. That holds
    for a self-scan and fails for an EXTERNAL target: `install()` run from the
    target repo writes `<target>/.panopticon/write-allowlist.json`, while the
    hook runs with the CONTROLLER session's CWD and resolves
    `<session>/.panopticon/write-allowlist.json` -- a different file, left over
    from a previous round. Every verdict write was then denied against a stale
    findings-only allowlist, and 44 advisors that had finished adjudicating lost
    their work to a guard that was armed on the wrong tree. Same shape as #495
    (the hook could not locate its own script from a relative path) and #1454
    (--project-dir was the scanned target, not the session): a path that only
    resolves when session root and target happen to be one directory. So bind
    the allowlist into the command absolutely, exactly as #495 did the script.

    The env override stays first: group_runner sets it deliberately for a
    subprocess, and that is a narrower, more explicit signal than a path baked
    in at install time."""
    return guard_rules.resolve_policy_path("PANOPTICON_WRITE_ALLOWLIST", argv_path,
                                           "write-allowlist.json")



def _no_constant(name):
    """`json.loads`'s `parse_constant`: NaN, Infinity and -Infinity are not JSON, so a
    payload carrying one is malformed and refused, never adjudicated."""
    raise ValueError("non-standard JSON constant %s" % name)


def _read_payload():
    """The hook payload on stdin, from its BYTES decoded strictly as UTF-8.

    The text layer over stdin can be lenient: it smuggles an undecodable byte through as
    a surrogate, and the guard would then adjudicate a call the host did not send. Bytes
    that are not UTF-8 raise UnicodeDecodeError, a ValueError: malformed, so refused."""
    if sys.stdin is None:                # the host started the hook with stdin closed
        raise OSError("stdin is closed")
    raw = getattr(sys.stdin, "buffer", None)      # a text-only stdin has no byte layer
    text = sys.stdin.read() if raw is None else raw.read().decode("utf-8")
    return json.loads(text, parse_constant=_no_constant)


def main(argv=None):
    """`argv` is the arg list AFTER the program name (default: the real one); [] = bare."""
    args = sys.argv[1:] if argv is None else argv
    try:
        payload = _read_payload()
    except OSError:
        # The read itself failed: no payload, so no call this guard can answer for.
        print(_deny_response("write guard: stdin could not be read"))
        return 0
    except ValueError:
        # A payload the guard cannot read is a call it cannot answer for: it refuses, as every
        # other guard does. Allowing it let any unreadable input through unadjudicated.
        print(_deny_response("write guard: malformed JSON on stdin"))
        return 0
    except (RecursionError, MemoryError) as exc:     # #3186: a crash here would fail OPEN
        print(_deny_response("write guard: payload too deep to adjudicate (%s)" % type(exc).__name__))
        return 0
    if not isinstance(payload, dict):
        print(_deny_response("write guard: payload is not a JSON object"))
        return 0
    try:
        # #2391/#2394: roster test, interpreter check and adjudication INSIDE the envelope: a non-2
        # exit is NON-blocking in Claude Code (the Write proceeds), so a raise here fails OPEN.
        if payload.get("tool_name", "") not in _WRITE_TOOLS:
            return 0
        argv_path = args[0] if args else None
        policy = None
        if guard_rules is None:            # #3273 cut 11: before the argv check, which needs it
            allow, reason = adjudicate(payload, None)
        else:
            _trusted_hook_argv()
            policy = _resolve_allowlist_path(argv_path)
            allow, reason = adjudicate(payload, policy)
    except Exception as exc:  # noqa: BLE001 -- fail CLOSED, never crash the hook
        print(_deny_response("write guard crashed: %s" % exc))
        return 0
    if allow:
        return 0
    print(_deny_response(reason), flush=True)
    if policy:
        guard_rules.record_denial(policy, payload, reason)      # #3234: after the deny, never instead
    return 0


def _trusted_hook_argv():
    """THIS process's interpreter, `-I -B`, this module's absolute path (#495, #2161, #1996, #3848)."""
    return guard_rules._trusted_hook_argv(__file__, "write guard")


def __getattr__(name):
    """The `_HOOK_*` names on ACCESS: an import-time raise is fail-OPEN (#2006, read_guard_hook)."""
    if name == "_HOOK_ARGV":
        return _trusted_hook_argv()
    if name == "_HOOK_CMD":
        return guard_rules.hook_command(*_trusted_hook_argv())
    if name == "_HOOK_ENTRY":
        return _hook_entry()
    raise AttributeError("module %r has no attribute %r" % (__name__, name))


def _hook_entry(allowlist_path=None, *, form="current"):
    """The entry to register; `allowlist_path` is baked in absolutely, never inferred from a CWD.
    `form`: one of `guard_rules.HOOK_FORMS`, an earlier install's entry when not "current"."""
    baked = [os.path.abspath(allowlist_path)] if allowlist_path else []
    handler = guard_rules.hook_handler(list(_trusted_hook_argv()), baked, form)
    return {"matcher": _MATCHER, "hooks": [handler]}


def _hook_entries(allowlist_path=None):
    """Every form of this guard's entry an install has armed (`guard_rules.HOOK_FORMS`)."""
    return tuple(_hook_entry(allowlist_path, form=f) for f in guard_rules.HOOK_FORMS)


def _is_our_entry(entry):
    """True for any PreToolUse entry that runs THIS module, bare or with an
    allowlist argument. Removal matches on the script path rather than on dict
    equality so uninstall still clears an entry written by a different version
    (or with a different allowlist baked in) instead of orphaning it."""
    return guard_rules._is_our_entry(entry, __file__)


def _read_allowlist(allowlist_path):
    """The current on-disk {entry id: [path]} mapping; empty when absent,
    malformed, or written in a version this code does not carry forward.

    (The hook itself fails closed on any of those, so treating them as empty
    HERE only affects the merge arithmetic, never enforcement. A v1 file
    reading as empty is the wanted behaviour on both sides: its paths carry no
    attribution, so they may not be carried into a v2 grant either.)"""
    return guard_rules._load_allowlist(allowlist_path)[0] or {}


# The dispatch families that write into a run folder, and the ONE artifact each
# family's entry id declares. Spelled here rather than imported: this hook is its
# own subprocess under the host's PreToolUse command and may not import the
# driver's packages. tests/test_write_guard_hook.py pins each against the builder that owns
# it -- `phases/review`, `phases/verify`, `phases/verify_tools`, `phases/coverage`
# -- so a rename on either side fails a test rather than silently revoking a grant.
RUNS_DIR = "runs"
VERDICTS_DIR = "verdicts"
_REVIEW_PREFIX = "review-"
_TOOL_VERIFY_PREFIX = "verify-tool-"
_VERIFY_PREFIX = "verify-"
_SCOUT_PREFIX = "scout-"
# A tool-finding advisor's queue id, produced only in `evidence`: a 16-char sha256
# `finding_fingerprint` prefix plus `build_verify_queue`'s `-<n>` collision suffix.
#
# This GRAMMAR, not the prefix order, is what separates the two verify families
# (#1831 fix round 2, NI-1). `verify-tool-<queue id>` and
# `verify-<group>-<domain>-<stage>` are ambiguous by prefix alone, and
# `groups_schema._GROUP_NAME_RE` accepts a group literally named `tool` or
# `tool-adapters` -- this repo has `tools/` and `tools-image/`, so the naming is
# not exotic. Trying the tool branch first therefore derived
# `verdicts/adapters-SEC-primary.json` for that group's advisor, which is not the
# bundle it writes: the next arm dropped its in-flight grant and the advisor was
# denied its OWN verdict mid-flight, the #11 harm the per-family rule exists to
# prevent. Gated on the grammar the two families are disjoint rather than ordered:
# no queue id can spell `<group>-<domain>-<stage>` (a domain is three letters and
# a stage is `primary`/`backup`, neither of which a 16-hex token can be), and no
# cell id can spell a queue id. `\A...\Z`, not `^...$`, for the reason
# `dispatch.py`'s validator of this same grammar gives: `$` also matches just
# BEFORE a trailing newline, and the id lands straight in a filename.
_QUEUE_ID_RE = re.compile(r"\A[0-9a-f]{16}(-[0-9]+)?\Z")
# `verify-<group>-<domain>-<stage>[-part<N>]`. A group name may carry hyphens
# (`groups_schema._GROUP_NAME_RE`); a domain and a stage may not -- so the stage is
# the last token once the optional part suffix is off. Stripped in that ORDER, the
# way `_verify_out_file` appends it: one regex with an optional trailing group
# would let a greedy cell swallow the stage and read `part2` as the stage instead.
_VERIFY_PART_RE = re.compile(r"-part[0-9]+$")
_VERIFY_CELL_STAGE_RE = re.compile(r"^(?P<cell>.+)-(?P<stage>[A-Za-z0-9]+)$")


def _claimed_relpath(eid):
    """The one path, RELATIVE to a run folder, that entry `eid` may hold -- or
    None when no dispatch family would grant that id anything in a run folder.

    DERIVED from the id, never matched against a path's name (#1831 fix round 1).
    Matching was the hole: cells are `<group>-<domain>` and a group name may carry
    hyphens, so "does this id end with the cell this name declares" is true
    whenever one group's name ends with another's -- `Core` and `X-Core`, or an
    ordinary collision like `API` and `Public-API`. The target authors the group
    names, so `review-X-Core-SEC` claimed `findings-Core-SEC.json` and a subverted
    reviewer could forge a PEER cell's findings with no integrity trace, the file
    being plan-declared. Reading the pairing the builders establish BACKWARDS is
    exact, and it is exact for every family rather than for one of them.

    `setup-scan` is deliberately absent: it writes `.panopticon/setup-proposal.json`,
    a TOP-LEVEL artifact outside every run folder (`phases/runio.py:_TOP_LEVEL`), so
    no run folder can own it and its grant is never carried -- and because the
    allowlist file is top-level as well, a setup arm and a review run share one,
    which is what makes that a revocation rather than a separate namespace (see
    `_carried_paths_this_run_owns`). `UNBOUND_ENTRY` is absent for the same
    structural reason -- it names no entry, so there is nothing to derive a path
    from, and `adjudicate` refuses that bucket to every bound agent anyway.

    An id carrying a path separator or a `..` is refused outright. No builder can
    produce one (group names admit neither, domains and stages are alphanumeric,
    and a queue id is a 16-char sha prefix), and without the refusal a planted
    `verify-tool-../../x` would derive a suffix that strips back OUT of the run
    folder."""
    if not isinstance(eid, str) or not eid:
        return None
    if os.sep in eid or "/" in eid or ".." in eid or "\x00" in eid:
        return None
    if eid.startswith(_REVIEW_PREFIX):
        cell = eid[len(_REVIEW_PREFIX):]
        return "findings-%s.json" % cell if cell else None
    if eid.startswith(_TOOL_VERIFY_PREFIX):
        queue_id = eid[len(_TOOL_VERIFY_PREFIX):]
        if _QUEUE_ID_RE.match(queue_id):
            return os.path.join(VERDICTS_DIR, "%s.json" % queue_id)
        # Not a queue id: this is a verify CELL of a group whose name begins
        # `tool`, so fall through rather than inventing a path under `verdicts/`
        # for it. It also means a planted `verify-tool-verdicts-Core-SEC` cannot
        # name a peer's bundle (fix round 2, NN-1).
    if eid.startswith(_VERIFY_PREFIX):
        rest = eid[len(_VERIFY_PREFIX):]
        part = _VERIFY_PART_RE.search(rest)
        part_suffix = part.group(0) if part else ""
        m = _VERIFY_CELL_STAGE_RE.match(rest[:part.start()] if part else rest)
        if m is None:
            return None
        return os.path.join(VERDICTS_DIR, "verdicts-%s%s%s.json"
                            % (m.group("cell"),
                               "-backup" if m.group("stage") == "backup" else "",
                               part_suffix))
    if eid.startswith(_SCOUT_PREFIX):
        group = eid[len(_SCOUT_PREFIX):]
        return "scout-%s.json" % group if group else None
    return None


def _run_folder_of(eid, path):
    """The run folder that would make `path` EXACTLY the artifact `eid` declares,
    or None when nothing would. The one predicate both sides use: it turns an
    added grant into an anchor and it decides whether a carried grant is real."""
    rel = _claimed_relpath(eid)
    if rel is None:
        return None
    suffix = os.sep + rel
    p = str(path)
    if not p.endswith(suffix):
        return None
    return p[:-len(suffix)] or None


def _is_run_folder(path):
    """Is `path` a per-run artifact folder, `<review root>/.panopticon/runs/<tag>`?

    #1831: the anchor used to be the `.panopticon` segment, which made the whole
    artifact tree the root -- everything the target commits under it included. The
    run folder is where `runio._pano` puts every non-top-level artifact, so it is
    the narrowest anchor a plan can establish, and a previous round's tag is a
    different folder."""
    parts = str(path).split(os.sep)
    return len(parts) >= 3 and parts[-3] == ARTIFACT_DIR and parts[-2] == RUNS_DIR


def _run_folders(added):
    """The run folders the `added` grants write into -- derived ONLY from the plan
    this install was handed, never from the file on disk.

    Anchoring on each out_file's own `dirname` was wrong because the families do
    not share a directory: review and scout write into the run folder itself,
    verify and the tool-verdict arm write into `<run>/verdicts/` (#1831 fix round
    1). A verify arm therefore anchored on `<run>/verdicts` and carried nothing at
    all -- the #11 revocation harm for three families out of four. Stripping each
    family's own declared suffix lands on the run folder for all of them."""
    roots = set()
    for eid, paths in (added or {}).items():
        for p in paths:
            root = _run_folder_of(eid, p)
            if root is not None and _is_run_folder(root):
                roots.add(root)
    return roots


# Target-authored text reaches the operator's terminal here, so every field is
# bounded with a MARKED cut and rendered with `%r` -- which escapes newlines and
# control bytes, so a planted id can neither forge a line of its own nor erase
# one. `_parse_allowlist` checks only that an id is a str: no grammar, no length.
_ANNOUNCE_TEXT_CAP = 64
_ANNOUNCE_IDS_MAX = 10
_DROP_NOT_THIS_RUN = "not under one of this run's folders"
_DROP_NO_ANCHOR = "no run folder among the added out_files"
_DROP_GUARD_STATE = "the guards' own state in the run folder is never writable"


def _bounded(text):
    """One field of untrusted text, safe to put on a line of operator output."""
    s = text if isinstance(text, str) else str(text)
    if len(s) <= _ANNOUNCE_TEXT_CAP:
        return "%r" % s
    return "%r (+%d chars cut)" % (s[:_ANNOUNCE_TEXT_CAP],
                                   len(s) - _ANNOUNCE_TEXT_CAP)


def _dropped_counts(existing):
    """{entry id: how many paths it holds} -- what is lost when nothing anchors."""
    return {eid: len(paths) for eid, paths in (existing or {}).items() if paths}


def _announce_dropped_grants(dropped, why):
    """ONE line on stderr: the counts first, then the entry ids that lost paths.

    A grant narrowed in silence is the #calibration-4 / gotify shape: every later
    write denied, and nothing in the output pointing at the allowlist. The paths
    themselves are deliberately not printed -- the entry id is what an operator
    needs to tell a previous round's leftovers from a planted file."""
    if not dropped:
        return
    ids = sorted(dropped)
    named = ", ".join("%s (%d)" % (_bounded(eid), dropped[eid])
                      for eid in ids[:_ANNOUNCE_IDS_MAX])
    if len(ids) > _ANNOUNCE_IDS_MAX:
        named += ", and %d more entry(ies)" % (len(ids) - _ANNOUNCE_IDS_MAX)
    print("write guard: dropped %d carried allowlist path(s) in %d entry(ies) "
          "-- %s: %s" % (sum(dropped.values()), len(ids), why, named),
          file=sys.stderr)


def _under_run_folder(path, roots):
    """The root in `roots` that `path` sits strictly under, or None. Only an absolute,
    already-normalised path counts: `<run>/../../x` names no run folder."""
    p = str(path)
    if not os.path.isabs(p) or os.path.normpath(p) != p:
        return None
    return next((r for r in sorted(roots) if p.startswith(r + os.sep)), None)


def _guard_state_names():
    """`runners.base.GUARD_STATE`, casefolded, read only by install(), which runs in the driver:
    the hook process never reaches this, so it never imports a driver package. Casefolded on every
    OS: a case-insensitive file system (macOS by default) opens `WRITE-ALLOWLIST.json` as the real
    allowlist, and over-dropping a differently cased name costs nothing."""
    import scripts.runners.base as runners_base
    return frozenset(name.casefold() for name in runners_base.GUARD_STATE)


def _carried_paths_this_run_owns(existing, added):
    """The `existing` mapping's grants that may stay, still keyed by the entry that holds them.

    A carried path must sit under one of the run folders `added` writes into (`_run_folders`,
    `_under_run_folder`). So a previous round's tag, the `.panopticon`-wide tree, a source file,
    and anything when nothing anchors are dropped and announced, and a concurrent fan-out's grant
    in this run's folder survives (the #11 property). A grant on the guards' own state in the run
    folder (`runners.base.GUARD_STATE`, #3545) is always dropped.

    #3533 removed the finer #1831 (run10 SEC-C1D) rule, which also dropped a path in this run's
    folder that is not exactly the artifact its entry declares. It only duplicated first
    contact's halt on a planted allowlist (#3532), and a release of shadow logging found it
    never fired.

    With no anchor -- no usable manifest (`runio._pano` falls back to the flat `.panopticon/`),
    or a `setup-scan` arm, whose top-level artifact establishes no run folder -- nothing is
    carried forward: fail closed rather than trust an unanchored file. Every drop is announced."""
    roots = _run_folders(added)
    if not roots:
        _announce_dropped_grants(_dropped_counts(existing), _DROP_NO_ANCHOR)
        return {}
    out = {}
    dropped: dict[str, int] = {}
    guard_state: dict[str, int] = {}
    state_names = _guard_state_names()
    for eid, paths in existing.items():
        kept = []
        for p in map(str, paths):
            root = _under_run_folder(p, roots)
            if root is None:
                continue
            if p[len(root) + 1:].split(os.sep, 1)[0].casefold() in state_names:
                guard_state[eid] = guard_state.get(eid, 0) + 1    # #3545: enforced, always
                continue
            kept.append(p)
        lost = len(paths) - len(kept) - guard_state.get(eid, 0)
        if lost:
            dropped[eid] = lost
        if kept:
            out[eid] = kept
    _announce_dropped_grants(dropped, _DROP_NOT_THIS_RUN)
    _announce_dropped_grants(guard_state, _DROP_GUARD_STATE)
    return out


def _merge_grants(*mappings):
    """One {entry id: [path]} mapping from several, unioning per entry id."""
    out: dict[str, list[str]] = {}
    for mapping in mappings:
        for eid, paths in mapping.items():
            out[eid] = sorted(set(out.get(eid, ())) | set(paths))
    return out


DEFAULT_SETTINGS_PATH = ".claude/settings.local.json"
DEFAULT_ALLOWLIST_PATH = ".panopticon/write-allowlist.json"


def _resolve(settings_path, allowlist_path, session_root):
    """(settings_path, allowlist_path, used_defaults).

    #1493: the defaults are CWD-RELATIVE, but the settings file a running session
    actually consults is the one at its SESSION ROOT. The driver is invoked from
    the target repo, so a caller that armed the guard "from where the driver runs"
    wrote `<target>/.claude/settings.local.json` -- a file nothing reads -- while
    the live guard kept the PREVIOUS round's allowlist. 47 advisors then completed
    and had every write rejected, and `is_armed()` reported (True, 47) throughout
    because it read back the same inert file it had just written.

    `session_root` lets a caller that knows the root (the driver has --session-dir)
    declare it instead of inheriting CWD. `used_defaults` tells install() whether
    it may apply the existence check below -- explicit paths are trusted, because
    the tests and other callers legitimately point at temp dirs.
    """
    explicit = settings_path is not None or allowlist_path is not None
    if session_root is not None:
        if explicit:
            raise ValueError(
                "pass session_root OR explicit settings_path/allowlist_path, "
                "not both -- they resolve to different files and the guard would "
                "arm somewhere other than where it was checked")
        return (os.path.join(session_root, DEFAULT_SETTINGS_PATH),
                os.path.join(session_root, DEFAULT_ALLOWLIST_PATH), True)
    return (settings_path or DEFAULT_SETTINGS_PATH,
            allowlist_path or DEFAULT_ALLOWLIST_PATH, not explicit)


def install(plan, settings_path=None, allowlist_path=None, *, session_root=None, landed=None):
    """Arm the write guard for `plan`'s entries. `landed` is called once their grants
    are on disk (`guard_rules.atomic_write_json`), so a caller cut off after that knows."""
    _trusted_hook_argv()   # refuse before ANY write, the allowlist document included
    # #11: UNION with any existing allowlist rather than REPLACING it wholesale.
    # A re-arm while a prior fan-out is still in flight (an overlapping/nested
    # install) used to overwrite the allowlist with only the new set, silently
    # revoking every still-running agent whose out_file wasn't in it (run-6: cost
    # 8 findings). Unioning keeps prior grants live. out_files are unique per cell
    # (findings-<group>-<domain>.json), so a paired uninstall(plan=...) can later
    # drop exactly this call's paths without disturbing another fan-out's.
    settings_path, allowlist_path, used_defaults = _resolve(
        settings_path, allowlist_path, session_root)
    # #1493: arming a guard into a settings file that does not yet exist means
    # CREATING one -- and a session root essentially always already has one,
    # because that is where its permissions live. So a missing file here is the
    # signature of being in the wrong directory, which is exactly the failure
    # that produced an inert guard. Fail closed and name the resolved path,
    # rather than writing a decorative file and reporting success.
    if used_defaults and not os.path.exists(settings_path):
        raise ValueError(
            "refusing to arm the write-guard at %s: that settings file does not "
            "exist, so this would CREATE one -- which means the current directory "
            "(%s) is almost certainly not the session root, and the guard would "
            "never be consulted. Pass session_root=<the directory the session was "
            "started in>, or explicit settings_path/allowlist_path if you really "
            "mean this location."
            % (os.path.abspath(settings_path), os.path.abspath(os.curdir)))
    existing = guard_rules._parse_allowlist(guard_rules.stored(allowlist_path))[0] or {}
    added = allowlist_from_plan(plan)
    # #1482: an install that grants NOTHING is always a caller error -- a
    # malformed plan, or a plan whose entries declare no out_file. Letting it
    # through is destructive rather than merely useless: `added` is what anchors
    # the confinement filter below, so with no anchor every carried grant is
    # dropped as unconfined and the write returns an EMPTY allowlist -- revoking
    # every agent in a still-running fan-out, which is the failure #11 exists to
    # prevent. Teardown has its own entry point (`uninstall`, scoped via
    # `plan=`); this one only ever adds.
    if not added:
        raise ValueError(
            "refusing to install a write-guard that grants nothing: the plan "
            "declared no out_file. This would clear %d existing grant(s) and "
            "deny every in-flight write. Use uninstall() to tear the guard "
            "down." % len(union_paths(existing)))
    # #run10 SEC-C1D: the union above trusted whatever was already on disk. A
    # target repo can ship its own `.panopticon/write-allowlist.json` (the path is
    # inside the scanned tree), so a planted entry -- `~/.ssh/authorized_keys`, a
    # source file -- was unioned in and became a WRITABLE target for every agent
    # in the fan-out. Keep the #11 in-flight property, but only for paths under
    # one of the RUN FOLDERS this install writes into; anything else is dropped,
    # with a count on stderr. Inside the run folder, a path that is not its
    # entry's own artifact (#1831 SEC-611772336) is carried (#3533): first
    # contact halts on a planted allowlist.
    carried = _carried_paths_this_run_owns(existing, added)
    # #1571: the union is merged PER ENTRY ID, so a concurrent fan-out's grant
    # survives (the #11 property) without becoming writable by this batch's
    # reviewers -- which is exactly what a flat union made it.
    guard_rules.atomic_write_json(allowlist_path,
                                  allowlist_document(_merge_grants(carried, added)),
                                  landed=landed)
    guard_rules._write_hook_entry(settings_path, __file__, _hook_entry(allowlist_path))
    return added


def guard_state(settings_path=None, allowlist_path=None, *, session_root=None):
    """The full answer `is_armed` cannot give: which files were consulted.

    #1493: `is_armed()` returning (True, 47) is not evidence the guard is live --
    it only says "a guard is registered at the path I looked at". When that path
    is not the one the session reads, the tuple is true and useless. Callers
    diagnosing a guard that "is armed" but rejects every write need the resolved
    paths, so return them.
    """
    settings_path, allowlist_path, _ = _resolve(
        settings_path, allowlist_path, session_root)
    armed, grants = is_armed(settings_path, allowlist_path)
    return {"armed": armed, "grants": grants,
            "settings_path": os.path.abspath(settings_path),
            "allowlist_path": os.path.abspath(allowlist_path),
            "settings_exists": os.path.exists(settings_path)}


def is_armed(settings_path=None, allowlist_path=None, *, session_root=None):
    """(armed, grants): is the guard registered, and over how many paths?

    The guard is fail-closed while registered, and the allowlist IS the complete
    set of permitted writes -- so a guard left armed after a fan-out finishes
    denies EVERY subsequent Write/Edit in the session, including the operator's
    own, with only the hook's per-write reason to say why. Teardown is a host
    duty (docs/guide/driver-run-loop.md) that nothing previously verified; this
    makes the
    state checkable in one call so a host, a test, or CI can assert it.
    """
    settings_path, allowlist_path, _ = _resolve(
        settings_path, allowlist_path, session_root)
    if not guard_rules._armed(settings_path, __file__):
        return False, 0
    try:
        return True, len(union_paths(_read_allowlist(allowlist_path)))
    except Exception:              # noqa: BLE001 - unreadable == armed over nothing
        return True, 0


def held_before(settings_path=None, allowlist_path=None, *, session_root=None):
    """What this guard holds before an arm, for `uninstall(before=...)` to go back to."""
    settings_path, allowlist_path, _ = _resolve(settings_path, allowlist_path, session_root)
    return guard_rules.held_before(settings_path, allowlist_path, __file__)


def owned(plan, settings_path=None, allowlist_path=None, *, session_root=None):
    """The ids of `plan` whose own grant is on file here: the id AND the out_file, an
    absolute path in one review's run folder. An id alone says nothing about whose it
    is, since every review names its cells alike. Raises when the file cannot be read."""
    _settings, allowlist_path, _ = _resolve(settings_path, allowlist_path, session_root)
    rows = guard_rules._parse_allowlist(
        guard_rules.stored_for_teardown(allowlist_path))[0] or {}
    return {eid for eid, paths in allowlist_from_plan(plan).items()
            if set(paths) & set(rows.get(eid, ()))}


def uninstall(settings_path=None, allowlist_path=None, *, plan=None,
              session_root=None, before=None):
    # #11: with `plan` given, remove ONLY that fan-out's paths (scoped teardown)
    # and keep the guard armed while any OTHER fan-out's paths remain -- so
    # tearing down one fan-out never revokes a concurrent one. With no `plan`
    # (the legacy default), tear the whole guard down.
    settings_path, allowlist_path, _ = _resolve(
        settings_path, allowlist_path, session_root)
    if plan is not None:
        # #1571: subtract PER ENTRY ID. out_files are unique per cell, so this
        # drops the same paths the flat subtraction did -- but a path granted
        # to a still-running entry can no longer be dropped by another entry's
        # teardown, whatever a future plan's shape.
        drop = allowlist_from_plan(plan)
        remaining, ours = {}, False
        granted = guard_rules._parse_allowlist(
            guard_rules.stored_for_teardown(allowlist_path))[0] or {}
        if before is not None:
            # An arm being undone: its entries' grants go back to what `before` held.
            was = guard_rules._parse_allowlist(before["doc"])[0] or {}
            guard_rules.undo_arm(settings_path, allowlist_path, __file__, before,
                                 guard_rules.put_back(granted, drop, was), was,
                                 allowlist_document)
            return
        for eid, paths in granted.items():
            kept = sorted(set(paths) - set(drop.get(eid, ())))
            ours = ours or len(kept) < len(set(paths))
            if kept:
                remaining[eid] = kept
        if not ours:
            return   # nothing here is this plan's -> neither is the hook entry
        if remaining:
            guard_rules.atomic_write_json(allowlist_path, allowlist_document(remaining))
            return   # other fan-outs still armed -> keep the hook entry + file
    guard_rules._remove_hook_entry(settings_path, __file__)
    guard_rules.remove_policy(allowlist_path)


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""Agent-template rendering and host enforcement-shell registration.

Renders the host-neutral role templates in `skill/agents/` into dispatch
prompts (`render_prompt`, `render_advisor_prompts`) and registers the
host-native enforcement shells (`emit_host_agents`). The 4.x DispatchPlan
builder this module was named for was retired in #1441; the resumable driver
builds its own matrix-cell plan and calls `render_prompt` directly.
"""
from typing import Any
import argparse
import functools
import json
import os
import re
import shutil
import sys
import tempfile

# #5.0-01: a documented entrypoint run by path (`python3 skill/scripts/dispatch.py
# --emit-host-agents <host>`, the remedy several readiness messages print), so
# `skill/` is not on sys.path until the bootstrap puts it there.
if __name__ == "__main__":  # run by path: puts skill/ on sys.path (#3505)
    import runpy
    runpy.run_path(os.path.join(os.path.dirname(os.path.realpath(__file__)), "_bootstrap.py"))
# #1766 (ARC-188610019): package-qualified, so `registration_model` runs on the
# SAME model_resolver every other importer holds -- one profile cache, one patch
# target. The `from scripts import ...` line just below already requires
# `scripts` to resolve, and the bootstrap above guarantees it when run by path.
from scripts import claim_scope, codex_read_tools, evidence, hosts, model_resolver, plan_contract, toml_values
import scripts.safe_write as safe_write
import scripts.runners.gemini_home as gemini_home


TEMPLATE_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), os.pardir, "agents")

_FM_SCALAR_RE = re.compile(r"^([a-z_]+):\s*(.*)$")
_FM_LIST_RE = re.compile(r"^\s{2}(allowed|forbidden):\s*\[([^\]]*)\]\s*$")


def parse_template_frontmatter(text, source="<template>"):
    """Parse the constrained host-neutral template frontmatter.

    Expected shape (inline flow lists only):
        ---
        name: scout
        description: ...
        tool_policy:
          allowed: [Read, Grep, Glob]
          forbidden: [Edit, Write, Agent]
        ---
    Fail-fast by design: templates are shipped assets, so any deviation is a
    bug — raise ValueError naming the source rather than degrade.
    """
    if not text.startswith("---"):
        raise ValueError("%s: template has no frontmatter block" % source)
    end = text.find("\n---", 3)
    if end == -1:
        raise ValueError("%s: unterminated frontmatter block" % source)
    header = text[3:end].strip("\n")
    body = text[end + len("\n---"):].lstrip("\n")
    meta: dict[str, Any] = {"tool_policy": {}}
    in_policy = False
    for line in header.splitlines():
        if not line.strip():
            continue
        m = _FM_LIST_RE.match(line)
        if m and in_policy:
            items = [x.strip() for x in m.group(2).split(",") if x.strip()]
            meta["tool_policy"][m.group(1)] = items
            continue
        m = _FM_SCALAR_RE.match(line)
        if not m:
            raise ValueError("%s: cannot parse frontmatter line %r" % (source, line))
        key, value = m.group(1), m.group(2).strip()
        if key == "tool_policy":
            in_policy = True
            continue
        in_policy = False
        meta[key] = value
    for required in ("name", "description"):
        if not meta.get(required):
            raise ValueError("%s: frontmatter missing %r" % (source, required))
    for required in ("allowed", "forbidden"):
        if required not in meta["tool_policy"]:
            raise ValueError("%s: tool_policy missing %r list" % (source, required))
    return meta, body


def load_template(role_file):
    """Load and parse an agent template by basename (e.g. 'scout.md').

    Cached per resolved path: templates are shipped, immutable assets, and the
    per-entry render loops (one advisor prompt per verify-queue entry, one
    reviewer prompt per plan entry) would otherwise re-read and re-parse the
    same file once per entry. Callers must treat the returned (meta, body) as
    read-only."""
    return _load_template_cached(os.path.join(TEMPLATE_DIR, role_file), role_file)


@functools.lru_cache(maxsize=None)
def _load_template_cached(path, role_file):
    if not os.path.isfile(path):
        raise ValueError("template not found: %s (looked in %s)" % (role_file, TEMPLATE_DIR))
    with open(path, encoding="utf-8") as fh:
        return parse_template_frontmatter(fh.read(), source=role_file)


PLACEHOLDER_RE = re.compile(r"\{([a-z_]+)\}")

ROLE_FILES = {"scout": "scout.md", "advisor": "advisor.md",
              "domain_panel": "domain-panel.md",
              "domain_advisor": "domain-advisor.md",
              # #1737 (AGT-B1D): `driver setup`'s one-off classifier reads the
              # WHOLE untrusted tree, and it was the only dispatched role with
              # no row here -- so no host ever registered a shell for it, the
              # readiness probe never checked it, and the only tool
              # restriction that travelled with the dispatch was the prose
              # `_tool_policy_line` appends. It is a driver role like any
              # other now: its shell is emitted, its tools are the template's
              # Read/Grep/Glob, and `registered-shell-tools` proves it grants
              # no Bash. Its MODEL stays unbound (R-F4-2) -- see
              # model_resolver's `setup_scan` rows.
              "setup_scan": "setup-scan.md"}


def allowed_tool_union():
    """Every tool name the driver's role templates grant, across all roles: the
    union of each shipped template's `tool_policy.allowed`. ONE derivation for
    every family that has to hand a child the grant itself -- Kimi's deny-list
    (`runners/kimi_home.disabled_tools`) and Claude's unenforced `--tools`
    allow-list (#2060) -- so neither is a hand-kept list that can drift."""
    allowed = set()
    for role_file in ROLE_FILES.values():
        meta, _body = load_template(role_file)
        allowed |= set(meta["tool_policy"]["allowed"] or [])
    return allowed
# #1344 F2: the four registration-directory constants were re-exported from
# hosts.py "so setup_flow and existing tests keep importing them". setup_flow
# imported none of them, KIMI_AGENTS_DIR / CODEX_HOME / CODEX_AGENTS_DIR had no
# consumer anywhere in the repo, and CLAUDE_AGENTS_DIR's one consumer was a
# mock that patched it and thereby patched nothing. A second name for a fact
# hosts.py owns is exactly what this epic removes -- read them off the registry
# row (`hosts.spec(host).registration_dir`) instead.

# #run10: REVIEWER_ROLES lived here -- the roles whose findings gate
# merge/release decisions (#275), consulted by the plan emitter and verifier to
# refuse a plan whose reviewers had no registered enforcement shell. Both are
# retired, and the live owner of that check is setup_flow's `_driver_roles`
# readiness probe, which carries its own drift guard against ROLE_FILES. A
# second, unread copy of the set here could only rot out of step with it.

_CHARTER = (
    "You are panopticon's `%s` reviewer (a registered enforcement shell).\n"
    "Follow the dispatched task message exactly — it contains your full\n"
    "instructions for this run. Your tool restrictions are host-enforced:\n"
    "you may use only %s and must never attempt %s.\n"
    "Return your result as the task message instructs.\n")

# Two %s slots: the role, then the broker's tool names. The list is NOT
# written out here -- F1 of #1639 P14's review: a second hard-coded copy of
# `codex_read_tools.TOOLS` in this file is the same defect the epic is closing,
# one string over. Rendered by `_codex_charter`, pinned by
# tests/test_dispatch.py::TestCodexToolPolicyMatchesTheBrokerSurface.
_CODEX_CHARTER = (
    "You are panopticon's `%s` reviewer. Follow the dispatched task message "
    "exactly; it contains your full instructions for this run. Use only the "
    "scope-bound %s MCP tools. Read/Grep/Glob "
    "in the task refer to these tools; search is literal substring matching. "
    "For a file-scoped review, search must name one granted file and listing "
    "is unavailable; never execute target code or access the network. "
    "Return the exact requested JSON as your final message, even when a role "
    "template says Write: the controller persists it. %s"
    "Do not write artifacts.\n")

_CODEX_STAMP_INSTRUCTION = (
    "Include the task's "
    "`_panopticon` block verbatim in that JSON -- a reply without it is "
    "DISCARDED and the cell is treated as not done. ")

# advisor.md is the shell for both agent-finding and tool-finding single-verdict
# entries. Its exact JSON shape has no stamp and additionalProperties is false,
# so demanding one makes an otherwise valid reply fail receipt validation
# (#3221). Every other role keeps its standing instruction unchanged.
_CODEX_STAMPLESS_ROLES = frozenset(("advisor",))


def _codex_charter(role):
    """The registered Codex shell's standing instruction, tool names included.

    `developer_instructions` outlives the prompt: it is what the shell says the
    reviewer may call, every launch. It named the three broker tools by hand,
    so adding or retiring one in `codex_read_tools.TOOLS` moved the argv's
    `enabled_tools` and the task message's tool policy while leaving the
    standing instruction enumerating yesterday's surface -- P14 again, at a
    second site. One join off the same list closes it.
    """
    stamp = "" if role in _CODEX_STAMPLESS_ROLES else _CODEX_STAMP_INSTRUCTION
    return _CODEX_CHARTER % (
        role, ", ".join(t["name"] for t in codex_read_tools.TOOLS), stamp)


def registered_agent_name(role_file):
    """panopticon-<stem>, e.g. scout.md -> panopticon-scout."""
    return "panopticon-" + role_file[:-len(".md")]


def _shell_suffix(host):
    fmt = (hosts.spec(host).shell_format if hosts.spec(host) else "") or "md"
    return "." + fmt


def registered_agent_filename(host, role_file):
    """Host-native filename for one registered enforcement profile."""
    return registered_agent_name(role_file) + _shell_suffix(host)


# The most of one registered shell `compare_shells` reads. The emitted ones are a few kilobytes.
SHELL_MAX_BYTES = 1024 * 1024


def compare_shells(host, directory):
    """`(stale, missing)`: the shells in `directory` that are not, byte for byte, the ones this
    install would emit for `host`, and the ones that are not there, by registered name.

    An edited or damaged shell is stale, and so is one another version emitted. One owner for
    two readers: `driver readiness` reports it (`phases.readiness_plan.shells_row`), and the Codex
    runner words its refusal by it (#3892). The render goes to a temp directory, removed on every
    exit path; the real one is only read. Raises what the render or a read raises.
    """
    tmp = tempfile.mkdtemp(prefix="panopticon-shells-")
    stale, missing = [], []
    try:
        for rendered in sorted(emit_host_agents(host, tmp)):
            name = os.path.basename(rendered)
            with open(rendered, "rb") as fh:
                want = fh.read()
            try:
                have = safe_write.read_regular_bytes(os.path.join(directory, name),
                                                     SHELL_MAX_BYTES)
            except FileNotFoundError:
                missing.append(name)
                continue
            if have != want:
                stale.append(name)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    return stale, missing


def emit_host_agents(host, out_dir):
    """Generate host-native registered agent files (enforcement shells).

    Frontmatter carries the enforceable surface (name, description, tools,
    model); the body is a short charter. The rendered prompt still arrives as
    the task message at dispatch time — registration changes what an agent MAY
    do, never what it is asked to do. Fail-fast on template errors (shipped
    assets); idempotent for unchanged templates.
    """
    row = hosts.spec(host)
    if not row or not row.shell_format:
        registrable = sorted(n for n, h in hosts.HOSTS.items() if h.shell_format)
        raise ValueError("emit-host-agents: host %r registers no shells (%s)"
                         % (host, "|".join(registrable)))
    if not out_dir and row.registration_refusal:
        # No directory given and the row's default refused (a relative
        # CODEX_HOME): its reason, not os.makedirs(None)'s TypeError.
        raise ValueError(row.registration_refusal)
    os.makedirs(out_dir, exist_ok=True)
    written = []
    for role, role_file in sorted(ROLE_FILES.items()):
        meta, _body = load_template(role_file)
        # The guard above decides WHICH hosts may register shells and reads
        # hosts.py; `_RENDERERS` decides HOW each one renders and stays keyed on
        # the host name on purpose -- rendering is host-specific work, not an
        # identity check (#1344 F2). M-1: a host given a shell_format with no
        # renderer refuses by name, which is what the next family PR to add a
        # row before its renderer will read.
        render = _RENDERERS.get(host)
        if render is None:
            raise ValueError("emit-host-agents: no emit branch for host %r "
                             "(it declares shell_format %r but nothing here "
                             "renders it)" % (host, row.shell_format))
        # Rendered BEFORE the file opens: a value the encoder refuses leaves nothing on disk.
        text = render(role, registered_agent_name(role_file), meta, meta["tool_policy"])
        path = os.path.join(out_dir, registered_agent_filename(host, role_file))
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)
        written.append(path)
    _prune_retired_shells(host, out_dir, written)
    return written


def _render_claude(role, agent, meta, tp):
    # #1036: model_resolver is the single owner of the role->model map for
    # every host. registration_model is override-free (profiles + hardcoded
    # fallback only, never PANOPTICON_MODEL_*), so emission stays deterministic
    # policy -- env overrides shape a run's dispatch plan, never a persisted shell.
    cfg = model_resolver.registration_config("claude", role)
    model, effort = cfg.get("model"), cfg.get("effort")
    fm = ["---", "name: %s" % agent, "description: %s" % meta["description"],
          "tools: %s" % ", ".join(tp["allowed"])]
    if model:
        fm.append("model: %s" % model)
    if effort:
        # #3893: `effort:` is how a session-mode run fixes the level, where the driver
        # launches nothing and cannot set it. Claude Code runs the agent at this level
        # over the session's own, though not over a CLAUDE_CODE_EFFORT_LEVEL the session
        # was started with. A profile typo must not reach a file every later run reads.
        problem = model_resolver.effort_key_problem("claude", cfg)
        if problem:
            raise ValueError("emit-host-agents: claude %s %s" % (role, problem))
        fm.append("effort: %s" % effort)
    fm.append("---")
    return "\n".join(fm) + "\n\n" + _role_charter(role, tp)


def _render_kimi(role, agent, meta, tp):
    # Override-free by design, like claude: the tier comes from
    # model-profiles.yml so it cannot drift from what resolve_model returns at
    # dispatch time. #1737: a role whose registration model is None ("inherit
    # the session's model", R-F4-2 for setup_scan) emits NO `model_preference`
    # key, which is how a kimi agent file says "whatever the session is on";
    # `or "primary"` was a silent second policy.
    preference = model_resolver.registration_model("kimi", role)
    fm = (["---", "name: %s" % agent, "description: %s" % meta["description"],
           "whenToUse: %s" % meta["description"], "override: false"]
          + (["model_preference: %s" % preference] if preference else [])
          + ["tools:"] + ["  - %s" % t for t in tp["allowed"]]
          + ["disallowedTools:"] + ["  - %s" % t for t in tp["forbidden"]] + ["---"])
    return "\n".join(fm) + "\n\n" + _role_charter(role, tp)


def _role_charter(role, tp):
    return _CHARTER % (role, ", ".join(tp["allowed"]), ", ".join(tp["forbidden"]))


def _render_codex(role, agent, meta, tp):
    from scripts import codex_host
    cfg = model_resolver.registration_config("codex", role)
    policy = codex_host.safety_config()
    policy.update(name=agent, description=meta["description"],
                  sandbox_mode="read-only", developer_instructions=_codex_charter(role))
    policy.update({key: cfg[key] for key in ("model", "model_reasoning_effort") if cfg.get(key)})
    # M-6: `enabled_tools` is the ONLY field of this block command() reads --
    # it rebuilds the broker's command/args from the RUNNING safety_config().
    # Emitting them here baked this interpreter and checkout into a file that
    # outlives both. Codex also parses these files during native role
    # discovery, so an allowlist without a transport is rejected: a required,
    # failing placeholder makes direct launches refuse until command() binds
    # the real broker and this entry's read scope.
    policy["mcp_servers"] = {codex_read_tools.MCP_SERVER_KEY: {
        "command": "/usr/bin/false", "required": True,
        "enabled_tools": _codex_enabled_tools(tp)}}
    lines = ["# Launch through Panopticon: its runner replaces the required MCP placeholder",
             "# with a broker bound to this review entry's read scope."]

    # ARC-981076646 (#1763): keys and values go out through `toml_values`, the
    # encoder codex_host and kimi_toml share. json.dumps' ASCII mode spelled a
    # non-BMP character as a surrogate pair, invalid in TOML. Nested tables
    # flatten to dotted keys; a shape the encoder refuses (`None`, a non-string
    # key) fails loud instead of writing TOML codex cannot parse.
    def emit_values(values, prefix=()):
        for name, item in values.items():
            dotted = prefix + (name,)
            if isinstance(item, dict):
                emit_values(item, dotted)
            else:
                lines.append("%s = %s" % (".".join(toml_values.key(part) for part in dotted),
                                          toml_values.value(item, name)))

    emit_values(policy)
    return "\n".join(lines) + "\n"


AGY_TOOL_FOR = {"Read": "read_file", "Grep": "grep_search",
                "Glob": "find_by_name", "Write": "write_file"}


def _agy_tools(tp):
    reads = [AGY_TOOL_FOR[t] for t in tp["allowed"] if t in AGY_TOOL_FOR and t != "Write"]
    return reads + (["list_dir"] if reads else []) + (["write_file"] if "Write" in tp["allowed"] else []) + ["finish"]


def _render_agy(role, agent, meta, tp):
    tier = model_resolver.registration_config("agy", role).get("tier")
    fm = (["---", "name: %s" % agent, "description: %s" % meta["description"]]
          + (["model: %s" % tier] if tier else [])
          + ["tools:"] + ["  - %s" % t for t in _agy_tools(tp)] + ["---"])
    return "\n".join(fm) + "\n\n" + _role_charter(role, tp)


# How each registrable host renders one role's shell (ARC-981076646): the file's
# whole text, from the role, its agent name, template meta and tool policy.
_RENDERERS = {"claude": _render_claude, "kimi": _render_kimi, "codex": _render_codex,
              "agy": _render_agy, "gemini": gemini_home.render_shell}


def _prune_retired_shells(host, out_dir, written):
    """Delete `panopticon-*` shells in out_dir that ROLE_FILES no longer emits.

    Registration used to be write-only, so retiring a role left its shell on
    every machine that had ever emitted it -- and a registered shell is
    DISPATCHABLE. After #1441 removed the panel_review/lens_sweep templates,
    `--emit-host-agents claude` stopped writing those two files but did not
    remove them, so hosts kept offering `panopticon-panel-review` and
    `panopticon-lens-sweep` as agent types holding scoped Write, backed by no
    template in the tree. Re-emitting during run preflight -- the documented fix
    for stale registration -- could not clear them.

    Scoped deliberately narrowly: only this host's own filename suffix, only the
    `panopticon-` namespace this module owns, and only names not just written.
    Anything else in the agents dir belongs to someone else and is never
    touched. Each removal is announced; a file that cannot be removed is
    reported and skipped rather than aborting an otherwise-successful emission.
    """
    suffix = _shell_suffix(host)
    keep = {os.path.basename(p) for p in written}
    removed: list[str] = []
    try:
        present = sorted(os.listdir(out_dir))
    except OSError:
        return removed
    for name in present:
        if (not name.startswith("panopticon-") or not name.endswith(suffix)
                or name in keep):
            continue
        victim = os.path.join(out_dir, name)
        if not os.path.isfile(victim) or os.path.islink(victim):
            continue
        try:
            os.remove(victim)
        except OSError as exc:
            print("dispatch: could not remove retired shell %s (%s)"
                  % (victim, exc), file=sys.stderr)
            continue
        removed.append(victim)
        print("dispatch: removed retired shell %s" % victim, file=sys.stderr)
    return removed


# Claude's tool vocabulary -> the broker's. Host vocabulary belongs here, not
# in the neutral role templates. Write is deliberately absent: every Codex role
# is return-persist. ONE table, read by both the emitted `enabled_tools` and
# the tool-policy paragraph, so the argv's surface and the prose describing it
# narrow through the same expression (#1677).
CODEX_TOOL_FOR = {"Read": "read_file", "Grep": "search", "Glob": "list_files"}


def _codex_enabled_tools(tool_policy):
    """The broker tool names one role's `tool_policy.allowed` grants."""
    return [CODEX_TOOL_FOR[tool] for tool in tool_policy["allowed"]
            if tool in CODEX_TOOL_FOR]


def _codex_tool_gloss(tool):
    """One broker tool as prose: its own name, its own one-line description.

    The description becomes a mid-sentence fragment: leading capital lowered
    (so the paragraph never spells a Claude tool name like `Read` at the head
    of a gloss) and exactly ONE trailing period dropped -- `removesuffix`, not
    `rstrip`, which would eat a whole run and swallow an ellipsis.
    """
    text = tool["description"]
    return "`%s` (%s)" % (tool["name"], (text[:1].lower() + text[1:]).removesuffix("."))


def _tool_policy_line(meta, host=None):
    tp = meta["tool_policy"]
    if host == "codex":
        # P14 (run-13): this paragraph promised "shell commands only to read or
        # search files" to a launch that has no shell at all -- codex_host.
        # safety_config() disables shell_tool/unified_exec, and the only
        # callable tools are the scoped `codex_read_tools.MCP_SERVER_KEY` MCP ones whose
        # allowlist IS the list rendered here. The runtime always enforced the
        # narrower surface, so the cost was a reviewer told to use tools it did
        # not have, in the one document it is supposed to trust. Render the
        # sentence FROM that surface rather than asserting a second copy of it
        # beside it: names and glosses come from codex_read_tools.TOOLS, and
        # parity is pinned in both directions (tests/test_dispatch.py against
        # TOOLS, tests/test_codex_host.py against the `enabled_tools` that
        # reach the argv). Delivery -- the return-JSON contract and the
        # `_panopticon` stamp -- belongs to the prompt body and the registered
        # charter and is deliberately not repeated here. The paragraph used to
        # be role-BLIND while the argv's `enabled_tools` is role-narrowed from
        # the same template's `tool_policy.allowed`; every shipped role grants
        # all three today, so the two agreed by accident. #1677: both now
        # narrow through `_codex_enabled_tools`, so a role that ever grants
        # less is described as it is launched rather than as its neighbours are.
        granted = set(_codex_enabled_tools(tp))
        tools = [t for t in codex_read_tools.TOOLS if t["name"] in granted]
        if tools:
            opening = ("Your only tools are the `%s` MCP tools %s."
                       % (codex_read_tools.MCP_SERVER_KEY,
                          ", ".join(_codex_tool_gloss(t) for t in tools)))
        else:
            # R1 minor (iii): narrowing by role introduced an empty case. No
            # shipped role reaches it -- and such a role's `enabled_tools`
            # would be empty too, which Codex rejects as an invalid transport
            # -- but a rendered prompt must never carry "MCP tools ." with the
            # list missing. Say the thing the empty set means.
            opening = ("You have no tools: this role is granted none of the "
                       "`%s` MCP tools." % codex_read_tools.MCP_SERVER_KEY)
        return ("\n## Tool policy\n\n%s There is no shell. Never execute target "
                "code, run builds or tests, access the network, spawn agents, or "
                "attempt any filesystem mutation. The runner captures your "
                "final JSON itself.\n" % opening)
    return ("\n## Tool policy\n\nYour only tools are %s. "
             "You must not use %s under any circumstances.\n"
             % (", ".join(tp["allowed"]), ", ".join(tp["forbidden"])))


def render_prompt(role_file, mapping, host=None):
    """Render a role template into a dispatchable prompt.

    Brace-safe two-step replacement: placeholders are first swapped for unique
    sentinel tokens, then sentinels for values — so values containing
    '{placeholder}' syntax pass through literally. Fail-fast: any known-token
    placeholder left unfilled, and any {token} in the template that is not in
    mapping, is an error naming the template and token. JSON/regex braces in
    template bodies are ignored because the detector matches only
    single-word lowercase tokens.
    """
    meta, body = load_template(role_file)
    tokens = set(PLACEHOLDER_RE.findall(body))
    missing = sorted(t for t in tokens if t not in mapping)
    if missing:
        raise ValueError("%s: no value for placeholder(s): %s"
                          % (role_file, ", ".join(missing)))
    rendered = body
    sentinels = {}
    for i, tok in enumerate(sorted(tokens)):
        sentinel = "\x00PANOPTICON%d\x00" % i
        sentinels[sentinel] = str(mapping[tok])
        rendered = rendered.replace("{%s}" % tok, sentinel)
    for sentinel, value in sentinels.items():
        rendered = rendered.replace(sentinel, value)
    return rendered + _tool_policy_line(meta, host)


def _detect_host():
    """Best-effort host detection from environment.

    Fallback only -- the orchestrating agent should pass --host explicitly.
    Order is fixed (codex, kimi, claude) rather than dict order, because a
    session can legitimately carry more than one family's variables and the
    historical precedence is load-bearing (tests/test_dispatch.py pins it).
    """
    warning = ("WARNING: host detected from environment; pass --host "
               "explicitly for stable behavior")
    for name in ("codex", "kimi", "claude", "agy", "gemini"):
        row = hosts.spec(name)
        if any(os.environ.get(var) for var in row.detect_env):
            print(warning, file=sys.stderr)
            return name
    if any(k.startswith("CLAUDE_CODE_") for k in os.environ):
        print(warning, file=sys.stderr)
        return "claude"
    return "generic"


def _registration_dir(host, agents_dir):
    """Explicit dir wins; otherwise the host's default. Unknown -> None, and so
    is a default the row refuses (`hosts.HostSpec.registration_refusal`)."""
    if agents_dir:
        return agents_dir
    row = hosts.spec(host)
    return (row.registration_dir or None) if row and not row.registration_refusal else None


def _is_registered(reg_dir, role_file, host=None):
    """Check if a role is registered in the registration directory."""
    return bool(reg_dir) and os.path.isfile(
        os.path.join(reg_dir, registered_agent_filename(host, role_file)))


# #3773: one advisory, one release, several findings: the advisor is handed one of
# them and its one answer is for all, so it echoes the list as it echoes the id.
_COVERS_BLOCK = (
    "One answer for %d findings\n"
    "The claim below is one advisory against one release of one package. A scanner "
    "reported the same release under the same advisory at other files too, and your "
    "one verdict is the answer for every one of them. Add this field to your JSON, "
    "exactly as written here, so the answer can be bound to them:\n\n"
    "  \"covers\": %s\n\n")


def covers_paragraph(covers):
    """What an advisor is told when its one answer is for several findings (#3773), or
    "" when it is for the one it is handed."""
    if not covers or len(covers) < 2:
        return ""
    return _COVERS_BLOCK % (len(covers), json.dumps(list(covers)))


def render_advisor_prompts(queue_path, out_dir, host=None, review_root=None):
    """Render one advisor prompt per verify-queue entry to out_dir.

    Deterministic replacement for the orchestrating agent hand-rendering
    claim JSON into the advisor template. The queue is OUR artifact but is
    parsed fail-fast anyway (a corrupt queue means an upstream bug).

    `host` renders the tool-policy paragraph from that host's real tool
    surface (#1677). It defaults to None -- the neutral Claude vocabulary --
    so every existing caller is unchanged; the live driver path in
    `phases/verify.py` renders its own prompts and already passes the host.

    `review_root` is the tree the advisor must read, and it is not optional
    information: every claim `location` here is panel/LLM-supplied, the advisor
    the prompt is for reads unconfined, and until #1767 this renderer embedded
    the finding VERBATIM and pinned `os.getcwd()`. Both halves of the driver's
    answer apply (`claim_scope`): an escaping location becomes the redaction
    marker, and the pinned root is the review root -- defaulting, when the
    caller names none, to the root the queue's own `.panopticon` path belongs
    to. An unresolvable root RAISES, and so does a named root that is not an
    existing directory: the cwd fallback this replaces was the bug (run-14
    ARC-3314534783), because a wrong root silently points the advisor at
    another checkout, and a root that is not there points it at nothing.
    """
    try:
        with open(queue_path, encoding="utf-8") as fh:
            queue = json.load(fh)
    except (OSError, ValueError) as e:
        raise ValueError("cannot read verify queue %s: %s" % (queue_path, e))
    if not isinstance(queue, dict):
        raise ValueError("verify queue %s is not a JSON object" % queue_path)
    entries = queue.get("entries")
    if not isinstance(entries, list):
        raise ValueError("verify queue %s has no entries list" % queue_path)
    run_id = queue.get("run_id")
    if not isinstance(run_id, str) or not run_id:
        raise ValueError("verify queue %s has no run_id" % queue_path)
    # #3773: a queue written before `schema_version` 2 is refused, never rendered: its
    # advisory ids are not this version's, and nothing in it says what an entry covers.
    version = queue.get("schema_version")
    if type(version) is not int or version != evidence.QUEUE_SCHEMA_VERSION:
        raise ValueError("verify queue %s is not schema_version %d (it was written by "
                         "another version); run --emit-verify-queue again"
                         % (queue_path, evidence.QUEUE_SCHEMA_VERSION))
    if review_root is None:
        review_root = claim_scope.review_root_of_artifact_path(queue_path)
        if review_root is None:
            raise ValueError(
                "cannot resolve the review root from verify queue %s: a queue is a "
                "`%s` artifact, and the review root is the directory above "
                "that segment. Pass the root explicitly (--review-root PATH)."
                % (queue_path, plan_contract.ARTIFACT_DIR))
    elif not os.path.isdir(review_root):
        # A named root is NOT cross-checked against the queue's own segment --
        # rendering a queue copied out of its run folder is what the override is
        # for. But it must be a tree that exists: every relative location in the
        # prompt resolves against it, so a root that is not there is the wrong
        # root by another name, and the point of the refusal above is that a
        # wrong root is worse than no render.
        raise ValueError(
            "review root %s is not an existing directory: the rendered claims' "
            "relative locations resolve against this tree, so it has to be the "
            "checkout under review." % review_root)
    os.makedirs(out_dir, exist_ok=True)
    written = []
    for entry in entries:
        if not isinstance(entry, dict):
            raise ValueError("verify queue %s: malformed entry (not an object)" % queue_path)
        queue_id = entry.get("queue_id")
        finding = entry.get("finding")
        if not queue_id or not isinstance(finding, dict):
            raise ValueError("verify queue %s: malformed entry %r"
                             % (queue_path, entry.get("queue_id")))
        if not isinstance(queue_id, str):
            raise ValueError("verify queue %s: non-string queue_id %r"
                             % (queue_path, queue_id))
        # queue_id is a finding_fingerprint (16 hex chars; #443) plus an
        # optional -<n> collision suffix from evidence.build_verify_queue, or an
        # advisory group's digest, 16 hex chars too (#3773).
        # No separators, no dots, no traversal -- strictly tighter than the
        # old positional NNN-ID pattern it replaces.
        # \A...\Z, not ^...$: in Python `$` also matches just BEFORE a trailing
        # newline, so "<16 hex>\n" would clear the guard and then be
        # interpolated straight into a filename below.
        if not re.match(r"\A[0-9a-f]{16}(-[0-9]+)?\Z", queue_id):
            raise ValueError("verify queue %s: unsafe queue_id %r"
                             % (queue_path, queue_id))
        # #run8 ARC-F2A, on this path as of #1767: a location that escapes the
        # review root is neutralized BEFORE it reaches the claim JSON. Copy on
        # write, and only when there is a location dict to confine, so a finding
        # carrying none renders exactly as it did.
        safe_finding = finding
        if isinstance(finding.get("location"), dict):
            safe_finding = dict(finding)
            safe_finding["location"] = claim_scope.confine_claim_location(
                review_root, finding["location"])
        claim = json.dumps(safe_finding, indent=2, ensure_ascii=False)
        prompt = render_prompt("advisor.md", {"claim_json": claim}, host=host)
        covers = entry.get("covers")
        if covers is not None:
            if not (isinstance(covers, list) and covers
                    and all(isinstance(one, str) for one in covers)):
                raise ValueError("verify queue %s: entry %s has a `covers` that is not a "
                                 "list of finding ids" % (queue_path, queue_id))
            prompt = covers_paragraph(covers) + prompt
        prompt = ("Verification run id: %s\nEcho it as the top-level JSON field "
              "`run_id` in your verdict.\n\n%s" % (run_id, prompt))
        # #975: pin the review root. Advisors inherit the session cwd, so a
        # relative location in the claim resolved against the wrong checkout
        # when the session root diverged from the tree under review. #1767: what
        # it pinned WAS the cwd, which is that wrong checkout whenever this
        # renderer is not run from the reviewed tree.
        prompt = claim_scope.root_pin_paragraph(review_root) + prompt
        path = os.path.join(out_dir, "%s.md" % queue_id)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(prompt)
        written.append(path)
    return written


def main(argv=None):
    # #run10: the parser carried a `profile` positional and --verify-plan,
    # --groups, --group-name, --allow-unenforced, --codex-exec and
    # --model-advisor. Every one of them served build_plan/emit_plan or the 4.x
    # plan verifier and was parsed but never read once those were retired;
    # --allow-unenforced still advertised that it "records the acceptance in
    # .panopticon/unenforced-ack.json" after the writer was deleted. main()
    # already errored on anything but the three real actions, so dropping them
    # is behaviour-preserving.
    ap = argparse.ArgumentParser(description="panopticon dispatch planner")
    ap.add_argument("--host", default=None,
                    help="Host platform: claude|kimi|codex|generic (any model-profiles.yml host key accepted)")
    ap.add_argument("--out", default=None,
                    help="Output directory for --render-advisor")
    ap.add_argument("--render-advisor", metavar="QUEUE", default=None,
                    help="Render advisor prompts from a verify-queue JSON into --out DIR")
    ap.add_argument("--review-root", metavar="PATH", default=None,
                    help="Tree the rendered claims resolve against (default: the "
                         "directory above the queue's %s segment)" % plan_contract.ARTIFACT_DIR)
    _REGISTRABLE = sorted(n for n, h in hosts.HOSTS.items() if h.shell_format)
    ap.add_argument("--emit-host-agents", metavar="HOST",
                    choices=_REGISTRABLE, default=None)
    ap.add_argument("--agents-dir", default=None,
                    help="Directory containing registered agent .md files")
    args = ap.parse_args(argv)

    if args.emit_host_agents:
        out_dir = (args.out
                   or _registration_dir(args.emit_host_agents, args.agents_dir))
        try:
            written = emit_host_agents(args.emit_host_agents, out_dir)
        except ValueError as e:
            print("dispatch: %s" % e, file=sys.stderr)
            return 1
        for p in written:
            print(p)
        return 0

    if args.render_advisor:
        if not args.out:
            print("dispatch: --render-advisor requires --out DIR", file=sys.stderr)
            return 2
        try:
            written = render_advisor_prompts(args.render_advisor, args.out,
                                             host=args.host,
                                             review_root=args.review_root)
        except ValueError as e:
            print("dispatch: %s" % e, file=sys.stderr)
            return 1
        print("rendered %d advisor prompt(s) -> %s" % (len(written), args.out))
        return 0
    ap.error("nothing to do: pass --render-advisor or --emit-host-agents")


if __name__ == "__main__":
    sys.exit(main())

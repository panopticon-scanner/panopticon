"""Policy/transport fixtures only: never run a host binary or open a socket."""
import ast
import copy
import dataclasses
import inspect
import json
import os
from pathlib import Path
import re
import subprocess
import tomllib
from types import SimpleNamespace

import pytest

from tests._test_helpers import REPO_ROOT
import scripts.codex_read_tools as codex_read_tools
import scripts.codex_host as codex_host
import scripts.hosts as hosts
import scripts.probes.codex_surface as codex_surface


MODEL = {"slug": "gpt-test", "base_instructions": "same model instructions",
         "apply_patch_tool_type": "freeform", "multi_agent_version": "v1",
         "tool_mode": "code_mode_only", "context_window": 123456}

_MOVED_TO_CODEX_SURFACE = (
    "_probe_script", "_events", "_launch_error", "_capture_requests",
    "_surface_result", "inspect_surface",
)


class TestCodexSurfaceOwnership:
    """#3403: the surface harness has one owner and no host shadow."""

    def test_codex_host_does_not_reexport_a_moved_name(self):
        assert not [name for name in _MOVED_TO_CODEX_SURFACE
                    if hasattr(codex_host, name)]

    def test_no_source_reaches_a_moved_name_through_codex_host(self):
        root = Path(REPO_ROOT)
        offenders = []
        for surface in (root / "skill" / "scripts", root / "devtools", root / "tests"):
            for path in sorted(surface.rglob("*.py")):
                tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
                aliases = {"scripts.codex_host"}
                for node in ast.walk(tree):
                    if isinstance(node, ast.Import):
                        aliases.update(alias.asname or alias.name for alias in node.names
                                       if alias.name == "scripts.codex_host")
                    elif isinstance(node, ast.ImportFrom) and node.module == "scripts":
                        aliases.update(alias.asname or alias.name for alias in node.names
                                       if alias.name == "codex_host")

                def through_host(node):
                    return ast.unparse(node) in aliases

                for node in ast.walk(tree):
                    if (isinstance(node, ast.ImportFrom)
                            and node.module == "scripts.codex_host"):
                        for imported in node.names:
                            if imported.name in _MOVED_TO_CODEX_SURFACE:
                                offenders.append((path, node.lineno, imported.name))
                    elif (isinstance(node, ast.Attribute)
                          and node.attr in _MOVED_TO_CODEX_SURFACE
                          and through_host(node.value)):
                        offenders.append((path, node.lineno, ast.unparse(node)))
                    elif (isinstance(node, ast.Call) and node.args
                          and through_host(node.args[0])
                          and any(isinstance(arg, ast.Constant)
                                  and arg.value in _MOVED_TO_CODEX_SURFACE
                                  for arg in node.args[1:])):
                        offenders.append((path, node.lineno, ast.unparse(node)))
                    elif isinstance(node, ast.Constant) and isinstance(node.value, str):
                        for name in _MOVED_TO_CODEX_SURFACE:
                            if ("scripts.codex_host.%s" % name in node.value
                                    or "codex_host.%s" % name in node.value):
                                offenders.append((path, node.lineno, node.value))
        rendered = ["%s:%d: %s" % (path.relative_to(root), line, name)
                    for path, line, name in offenders]
        assert not rendered, (
            "moved surface names must be imported/read/patched through "
            "scripts.probes.codex_surface, the module that owns them:\n"
            + "\n".join(rendered)
        )


def _hard_coded_scope_server(tree, relative):
    """(line, value) for each non-docstring spelling outside its owner."""
    docstrings = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            if node.body and isinstance(node.body[0], ast.Expr):
                docstrings.add(id(node.body[0].value))
    homed = set()
    if relative == "skill/scripts/codex_read_tools.py":
        for node in tree.body:
            if (isinstance(node, ast.Assign)
                    and any(isinstance(target, ast.Name) and target.id == "MCP_SERVER_KEY"
                            for target in node.targets)):
                homed.update(id(child) for child in ast.walk(node.value))
    return sorted(
        (node.lineno, node.value) for node in ast.walk(tree)
        if isinstance(node, ast.Constant) and isinstance(node.value, str)
        and id(node) not in docstrings and id(node) not in homed
        and "panopticon_scope" in node.value
    )


class TestCodexScopeServerKey:
    """#3408: one owner for the broker key and its derived tool namespace."""

    def test_read_broker_owns_the_pinned_key(self):
        assert codex_read_tools.MCP_SERVER_KEY == "panopticon_scope"

    def test_runtime_has_no_second_spelling(self):
        root = Path(REPO_ROOT)
        found = {}
        for top in ("skill/scripts", "devtools"):
            for path in sorted((root / top).rglob("*.py")):
                relative = path.relative_to(root).as_posix()
                hits = _hard_coded_scope_server(
                    ast.parse(path.read_text(encoding="utf-8"), filename=str(path)),
                    relative,
                )
                if hits:
                    found[relative] = hits
        assert found == {}, "use codex_read_tools.MCP_SERVER_KEY: %r" % found

    def test_guard_distinguishes_prose_and_the_owner(self):
        source = '''
"""A docstring naming panopticon_scope is prose."""
KEY = "panopticon_scope"
TOOL = "mcp__panopticon_scope__read_file"
MCP_SERVER_KEY = "panopticon_scope"
'''
        assert _hard_coded_scope_server(ast.parse(source), "elsewhere.py") == [
            (3, "panopticon_scope"),
            (4, "mcp__panopticon_scope__read_file"),
            (5, "panopticon_scope"),
        ]
        assert _hard_coded_scope_server(
            ast.parse('MCP_SERVER_KEY = "panopticon_scope"\n'),
            "skill/scripts/codex_read_tools.py",
        ) == []


@pytest.fixture(autouse=True)
def _only_test_owned_cwds(tmp_path, monkeypatch):
    # Even launch scratch directories stay under this test's temp fixture.
    original = codex_host.tempfile.mkdtemp

    def temporary(suffix=None, prefix=None, dir=None):
        # Spelled out rather than *args/**kwargs: TemporaryDirectory calls
        # mkdtemp POSITIONALLY, so a setdefault("dir", ...) collides with it.
        return original(suffix, prefix, tmp_path if dir is None else dir)

    monkeypatch.setattr(codex_host.tempfile, "mkdtemp", temporary)
    yield
    for path in tuple(codex_host._COMMAND_DIRS):
        if Path(path).is_relative_to(tmp_path.resolve()):
            codex_host.cleanup_command(["--cd", path])


def _fake_catalog(argv, **kwargs):
    assert argv == ["codex", "debug", "models", "--bundled"]
    assert kwargs["timeout"] == codex_host.PROBE_TIMEOUT
    return SimpleNamespace(returncode=0, stdout=json.dumps({"models": [MODEL]}), stderr="")


def _case(tmp_path):
    root = tmp_path.resolve() / "review"
    root.mkdir(exist_ok=True)
    entry = {"id": "setup-scan", "agent": None, "model": "gpt-test", "prompt": "not on argv"}
    env = {"PATH": "/inherited/bin", "UNRELATED_SECRET": "not forwarded to MCP",
           "PANOPTICON_ENTRY_ID": entry["id"],
           "PANOPTICON_WRITE_ALLOWLIST": str(root / "write.json"),
           "PANOPTICON_READ_SCOPE": str(root / "scope.json")}
    return root, entry, env


def _config(argv):
    return tomllib.loads("\n".join(argv[i + 1] for i, arg in enumerate(argv) if arg == "-c"))


def test_overrides_round_trip_unicode_strings_and_literal_keys():
    config = {
        "model_providers": {
            "a.b": {"雪/🚀": "launch 🚀 /tmp/雪\tline\nnext\x7f\x00"},
            'say "hi"': ["emoji 😀", 'slashes / and "', {"nested": "值"}],
        },
        "plain": {"empty": {}, "enabled": True, "count": 7},
    }
    overrides = list(codex_host._overrides(config))
    assert overrides[::2] == ["-c"] * (len(overrides) // 2)
    assert any(arg.startswith("model_providers={") for arg in overrides[1::2])
    assert all(re.fullmatch(r"[A-Za-z0-9_.-]+", arg.split("=", 1)[0])
               for arg in overrides[1::2])
    assert _config(overrides) == config


def test_overrides_refuse_unrepresentable_top_level_key():
    with pytest.raises(ValueError, match="top-level"):
        list(codex_host._overrides({"a.b": 1}))


@pytest.mark.parametrize("config", [{"value": "bad \ud800"}, {"bad \ud800": "value"}])
def test_overrides_refuse_lone_surrogates(config):
    with pytest.raises(ValueError, match="surrogate"):
        list(codex_host._overrides(config))


def _register(root, name="panopticon-scout", mutation=None):
    config = codex_host.safety_config()
    config.update({"name": name, "description": "fixture", "developer_instructions": "Review only."})
    if mutation:
        mutation(config)
    args = list(codex_host._overrides(config))
    (root / (name + ".toml")).write_text("\n".join(args[1::2]), encoding="utf-8")


@pytest.fixture(scope="module")
def registered_shells(tmp_path_factory):
    from scripts import dispatch

    path = tmp_path_factory.mktemp("codex-registered")
    dispatch.emit_host_agents("codex", str(path))
    return path


def test_safety_config_is_fresh_and_only_has_read_native_tools():
    first = codex_host.safety_config()
    assert first["sandbox_mode"] == "read-only"
    assert first["approval_policy"] == "never"
    assert first["web_search"] == "disabled"
    assert first["features"]["code_mode_host"] is True
    assert first["features"]["skip_host_skill_discovery"] is True
    assert not first["features"]["shell_tool"]
    assert not first["features"]["plugins"]
    assert not first["features"]["hooks"]
    server = first["mcp_servers"]["panopticon_scope"]
    assert server["enabled_tools"] == ["read_file", "search", "list_files"]
    assert server["args"][:2] == ["-I", "-B"]
    assert server["required"] is True
    first["features"]["shell_tool"] = True
    assert not codex_host.safety_config()["features"]["shell_tool"]


def test_setup_command_is_isolated_and_catalog_only_removes_metadata_tools(tmp_path):
    root, entry, env = _case(tmp_path)
    argv = codex_host.command(entry, env, root, root / "run", runner=_fake_catalog)
    config = _config(argv)
    assert argv[:2] == ["codex", "exec"]
    assert argv[-1] == "-"
    assert entry["prompt"] not in argv
    for flag in ("--ignore-user-config", "--ignore-rules", "--ephemeral", "--strict-config"):
        assert flag in argv
    assert "--dangerously-bypass-approvals-and-sandbox" not in argv
    assert "--add-dir" not in argv
    assert argv[argv.index("--model") + 1] == entry["model"]
    cwd = Path(argv[argv.index("--cd") + 1])
    directory = Path(config["model_catalog_json"]).parent
    assert directory.parent == root / "run"
    assert not cwd.is_relative_to(root)
    assert directory.stat().st_mode & 0o077 == 0
    assert Path(config["log_dir"]).parent == directory
    assert Path(config["sqlite_home"]).parent == directory
    server_env = config["mcp_servers"]["panopticon_scope"]["env"]
    assert server_env == {**{key: env[key] for key in codex_host.ENV_KEYS},
                          "PANOPTICON_REVIEW_ROOT": str(root)}
    assert "UNRELATED_SECRET" not in server_env
    catalog = json.loads(Path(config["model_catalog_json"]).read_text())
    assert catalog["models"] == [{**MODEL, "apply_patch_tool_type": None, "multi_agent_version": None,
                                  "experimental_supported_tools": []}]
    again = codex_host.command(entry, env, root, root / "run", runner=_fake_catalog)
    assert _config(again)["model_catalog_json"] != config["model_catalog_json"]


def test_setup_without_named_model_preserves_native_default(tmp_path):
    root, entry, env = _case(tmp_path)
    entry["model"] = None
    argv = codex_host.command(entry, env, root, root / "run", runner=_fake_catalog)
    assert "--model" not in argv
    rows = json.loads(Path(_config(argv)["model_catalog_json"]).read_text())["models"]
    assert rows[0]["slug"] == MODEL["slug"]


def test_registered_setup_probe_preserves_the_model_neutral_setup_contract(
        tmp_path, registered_shells):
    """#2923 A: probing setup_scan must not invent a role-model override."""
    root, _entry, env = _case(tmp_path)
    entry = {"id": codex_host.SETUP_PROBE_ID, "agent": "panopticon-setup-scan",
             "model": None, "prompt": "measure"}
    bound = dict(env, PANOPTICON_ENTRY_ID=entry["id"])
    argv = codex_host.command(entry, bound, root, root / "run", runner=_fake_catalog,
                              registration_dir=registered_shells)
    try:
        assert "--model" not in argv
        assert codex_host.validate_command(argv, bound, root)
    finally:
        codex_host.cleanup_command(argv)

    # The exception is the setup role, not every probe or registered shell.
    entry.update(id="probe-scout", agent="panopticon-scout")
    bound["PANOPTICON_ENTRY_ID"] = entry["id"]
    with pytest.raises(ValueError, match="explicit entry model"):
        codex_host.command(entry, bound, root, root / "run", runner=_fake_catalog,
                           registration_dir=registered_shells)


@pytest.mark.parametrize("agent", [
    "panopticon-scout", "panopticon-domain-panel",
    "panopticon-advisor", "panopticon-domain-advisor",
])
def test_setup_probe_id_with_any_other_registered_shell_needs_a_model(
        tmp_path, registered_shells, agent):
    root, _entry, env = _case(tmp_path)
    entry = {"id": codex_host.SETUP_PROBE_ID, "agent": agent,
             "model": None, "prompt": "measure"}
    env["PANOPTICON_ENTRY_ID"] = entry["id"]
    with pytest.raises(ValueError, match="explicit entry model"):
        codex_host.command(entry, env, root, root / "run", runner=_fake_catalog,
                           registration_dir=registered_shells)


@pytest.mark.parametrize("entry_id", [
    "probe-scout", "probe-advisor", "review-app-SEC", "x",
])
def test_setup_shell_under_any_other_id_needs_a_model(
        tmp_path, registered_shells, entry_id):
    root, _entry, env = _case(tmp_path)
    entry = {"id": entry_id, "agent": "panopticon-setup-scan",
             "model": None, "prompt": "measure"}
    env["PANOPTICON_ENTRY_ID"] = entry_id
    with pytest.raises(ValueError, match="explicit entry model"):
        codex_host.command(entry, env, root, root / "run", runner=_fake_catalog,
                           registration_dir=registered_shells)


@pytest.mark.parametrize("entry_id", [
    "probe-setup-scan", "PROBE-SETUP_SCAN", "Probe-Setup_Scan",
    " probe-setup_scan", "probe-setup_scan ", "probe-setup_scan\n",
    "probe-setup_scanx", "probe-setup_scan-2", "probe-setup", "setup_scan",
])
def test_ids_that_only_resemble_the_setup_probe_need_a_model(
        tmp_path, registered_shells, entry_id):
    root, _entry, env = _case(tmp_path)
    entry = {"id": entry_id, "agent": "panopticon-setup-scan",
             "model": None, "prompt": "measure"}
    env["PANOPTICON_ENTRY_ID"] = entry_id
    with pytest.raises(ValueError, match="explicit entry model"):
        codex_host.command(entry, env, root, root / "run", runner=_fake_catalog,
                           registration_dir=registered_shells)


def test_native_setup_id_does_not_exempt_another_registered_shell(
        tmp_path, registered_shells):
    root, _entry, env = _case(tmp_path)
    entry = {"id": "setup-scan", "agent": "panopticon-scout",
             "model": None, "prompt": "measure"}
    with pytest.raises(ValueError, match="explicit entry model"):
        codex_host.command(entry, env, root, root / "run", runner=_fake_catalog,
                           registration_dir=registered_shells)


def test_real_launch_validator_checks_finished_argv_and_exact_scope_binding(tmp_path):
    root, entry, env = _case(tmp_path)
    argv = codex_host.command(entry, env, root, root / "run", runner=_fake_catalog)
    assert codex_host.validate_command(argv, env, root) == _config(argv)
    config = _config(argv)
    config["features"]["shell_tool"] = True
    mutated = ["codex", "exec", *codex_host._overrides(config), "-"]
    with pytest.raises(ValueError, match="required control"):
        codex_host.validate_command(mutated, env, root)
    with pytest.raises(ValueError, match="scope-only"):
        codex_host.validate_command(argv, dict(env, PANOPTICON_ENTRY_ID="other"), root)
    config = _config(argv)
    config["model_provider"] = "unexpected"
    with pytest.raises(ValueError, match="unapproved"):
        codex_host.validate_command(["codex", *codex_host._overrides(config)], env, root)


def test_cleanup_refuses_unallocated_paths_and_releases_owned_cwd(tmp_path):
    root, entry, env = _case(tmp_path)
    codex_host.cleanup_command(["--cd", str(root)])
    assert root.is_dir()
    argv = codex_host.command(entry, env, root, root / "run", runner=_fake_catalog)
    cwd = Path(argv[argv.index("--cd") + 1])
    assert cwd.exists()
    codex_host.cleanup_command(argv)
    assert not cwd.exists()
    codex_host.cleanup_command(argv)  # idempotent; never delete a replacement


def test_target_local_scratch_root_is_rejected(tmp_path, monkeypatch):
    root, entry, env = _case(tmp_path)
    original = codex_host.tempfile.mkdtemp

    def target_local(suffix=None, prefix=None, dir=None):
        return original(suffix, prefix, root if dir is None else dir)

    monkeypatch.setattr(codex_host.tempfile, "mkdtemp", target_local)
    with pytest.raises(ValueError, match="outside the review root"):
        codex_host.command(entry, env, root, root / "run", runner=_fake_catalog)
    assert not list(root.glob("panopticon-codex-cwd-*"))


def test_registered_shell_policy_and_mutations_reach_effective_launch(tmp_path):
    root, entry, env = _case(tmp_path)
    entry["agent"] = "panopticon-scout"

    def mutate(config):
        config["features"]["shell_tool"] = True
        config["features"]["unified_exec"] = True
        config["model_provider"] = "untrusted provider is not forwarded"
        config["notify"] = ["untrusted command is not forwarded"]
        config["mcp_servers"]["panopticon_scope"]["command"] = "/untrusted/server"

    _register(root, mutation=mutate)
    argv = codex_host.command(entry, env, root, root / "run", runner=_fake_catalog, registration_dir=root)
    config = _config(argv)
    assert config["developer_instructions"] == "Review only."
    assert config["features"]["shell_tool"] is True  # probe must be able to refute this
    assert config["features"]["unified_exec"] is True
    assert "model_provider" not in config
    assert "notify" not in config
    assert config["mcp_servers"]["panopticon_scope"]["command"] != "/untrusted/server"


@pytest.mark.parametrize("agent", [
    "panopticon-scout", "panopticon-advisor", "panopticon-domain-panel", "panopticon-domain-advisor",
])
def test_emitted_role_placeholder_is_replaced_by_scoped_broker(tmp_path, agent):
    from scripts import dispatch

    root, entry, env = _case(tmp_path)
    registration_dir = tmp_path / "agents"
    dispatch.emit_host_agents("codex", registration_dir)
    entry["agent"] = agent
    entry["id"] = env["PANOPTICON_ENTRY_ID"] = "review-entry"
    registered = tomllib.loads((registration_dir / (agent + ".toml")).read_text())
    argv = codex_host.command(entry, env, root, root / "run", runner=_fake_catalog,
                              registration_dir=registration_dir)
    server = codex_host.validate_command(argv, env, root)["mcp_servers"]["panopticon_scope"]
    expected = codex_host.safety_config()["mcp_servers"]["panopticon_scope"]
    expected["enabled_tools"] = registered["mcp_servers"]["panopticon_scope"]["enabled_tools"]
    expected["env"] = {**{key: env[key] for key in codex_host.ENV_KEYS},
                       "PANOPTICON_REVIEW_ROOT": str(root)}
    assert server == expected


@pytest.mark.parametrize("role_file", [
    "scout.md", "advisor.md", "domain-panel.md", "domain-advisor.md",
])
def test_prompt_tool_policy_names_exactly_the_launched_tools(tmp_path, role_file):
    """P14 (run-13): the prose half of the contract, bound to the launch half.

    The reviewer is told what it may call by `dispatch._tool_policy_line`; what
    it CAN call is the `enabled_tools` allowlist this module puts on the argv,
    read back off that argv by `validate_command`. Run-13 proved the two had
    drifted -- the paragraph offered a shell the broker never exposed -- so the
    two lists are compared here rather than maintained in parallel by hand.

    Compared as SETS, matching what `validate_command` accepts off the argv
    (codex_host.py I-2: a role's allowlist is a non-empty subset in any order).
    The paragraph is role-blind today because every shipped template grants
    Read+Grep+Glob; if one ever narrows, the remedy is to map that role's
    `tool_policy.allowed` through the emitter's vocabulary table rather than to
    loosen this assertion -- #1677."""
    from scripts import dispatch

    root, entry, env = _case(tmp_path)
    registration_dir = tmp_path / "agents"
    dispatch.emit_host_agents("codex", registration_dir)
    entry["agent"] = dispatch.registered_agent_name(role_file)
    entry["id"] = env["PANOPTICON_ENTRY_ID"] = "review-entry"
    argv = codex_host.command(entry, env, root, root / "run", runner=_fake_catalog,
                              registration_dir=registration_dir)
    launched = codex_host.validate_command(argv, env, root)["mcp_servers"]["panopticon_scope"]
    meta, _body = dispatch.load_template(role_file)
    named = re.findall(r"`([a-z_]+)` \(", dispatch._tool_policy_line(meta, "codex"))
    assert set(named) == set(launched["enabled_tools"])


@pytest.mark.parametrize("agent", ["../panopticon-scout", "/panopticon-scout", "panopticon-scout.toml", "other"])
def test_rejects_shell_path_traversal(tmp_path, agent):
    root, entry, env = _case(tmp_path)
    entry["agent"] = agent
    with pytest.raises(ValueError, match="shell name"):
        codex_host.command(entry, env, root, root, runner=_fake_catalog, registration_dir=root)


def test_rejects_unregistered_nonsetup_and_mismatched_shell(tmp_path):
    root, entry, env = _case(tmp_path)
    entry["id"] = "review-entry"
    with pytest.raises(ValueError, match="registered shell"):
        codex_host.command(entry, env, root, root, runner=_fake_catalog, registration_dir=root)
    entry["agent"] = "panopticon-scout"
    (root / "panopticon-scout.toml").write_text('name="panopticon-advisor"')
    with pytest.raises(ValueError, match="name mismatch"):
        codex_host.command(entry, env, root, root, runner=_fake_catalog, registration_dir=root)


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="POSIX FIFO fixture")
def test_registered_fifo_is_rejected_without_waiting_for_a_writer(tmp_path):
    root, entry, env = _case(tmp_path)
    entry["agent"] = "panopticon-scout"
    os.mkfifo(root / "panopticon-scout.toml")
    with pytest.raises(ValueError, match="regular file"):
        codex_host.command(entry, env, root, root, runner=_fake_catalog, registration_dir=root)


@pytest.mark.skipif(not hasattr(os, "O_NOFOLLOW"), reason="native no-follow open required")
def test_rejects_symlinked_shell_and_runtime_folder(tmp_path):
    root, entry, env = _case(tmp_path)
    (root / "outside").write_text("precious")
    (root / "panopticon-scout.toml").symlink_to(root / "outside")
    entry["agent"] = "panopticon-scout"
    with pytest.raises(OSError):
        codex_host.command(entry, env, root, root, runner=_fake_catalog, registration_dir=root)
    entry["agent"] = None
    (root / "linked").symlink_to(root, target_is_directory=True)
    with pytest.raises(ValueError, match="symlinks"):
        codex_host.command(entry, env, root, root / "linked" / "run", runner=_fake_catalog)
    assert (root / "outside").read_text() == "precious"


@pytest.mark.parametrize("key", codex_host.ENV_KEYS)
def test_missing_binding_fails_before_catalog_launch(tmp_path, key):
    root, entry, env = _case(tmp_path)
    env.pop(key)

    def forbidden_launch(*args, **kwargs):
        pytest.fail("invalid entry must not launch anything")

    with pytest.raises(ValueError, match="binding"):
        codex_host.command(entry, env, root, root, runner=forbidden_launch)


@pytest.mark.parametrize("catalog", [{"models": []}, {"models": [MODEL, MODEL]}])
def test_absent_or_ambiguous_model_fails_closed(tmp_path, catalog):
    root, entry, env = _case(tmp_path)

    def fake(*args, **kwargs):
        return SimpleNamespace(returncode=0, stdout=json.dumps(catalog))

    with pytest.raises(ValueError, match="absent or ambiguous") as caught:
        codex_host.command(entry, env, root, root, runner=fake)
    # I-8: the pin is to one CLI build's bundled catalog, and the failure is
    # fatal for every entry of that role. Name the way out.
    assert "PANOPTICON_MODEL_" in str(caught.value)


def _requests(extra_tool=None):
    names = ["list_mcp_resources", "list_mcp_resource_templates", "read_mcp_resource",
             "mcp__panopticon_scope__read_file", "mcp__panopticon_scope__search", "mcp__panopticon_scope__list_files"]
    if extra_tool:
        names.append(extra_tool)
    surface = {"tools": names, "forbidden": dict.fromkeys(
        ("exec", "patch", "spawn", "fetch", "process", "require"), "undefined"),
        "reads": [{"isError": False}, {"isError": True}]}
    return [{"model": "gpt-test", "input": [{"type": "additional_tools", "tools": [{
        "type": "namespace", "name": "functions", "tools": [
            {"name": name} for name in ("exec", "wait", "request_user_input")]}]}]},
        {"input": [{"type": "custom_tool_call_output", "call_id": "tool_probe", "output": [
            {"type": "input_text", "text": "Script completed"},
            {"type": "input_text", "text": json.dumps({"panopticon_surface": surface})}]}]}]


def test_effective_surface_includes_deferred_and_direct_tools_and_preserves_mutation():
    result = codex_surface._surface_result(_requests("exec_command"))
    assert result["model"] == "gpt-test"
    assert "exec_command" in result["tools"]  # do not filter a refuting observation
    assert result["direct_tools"] == ["functions.exec", "functions.wait", "functions.request_user_input"]
    assert result["reads"] == [{"isError": False}, {"isError": True}]


def test_top_level_responses_tools_cannot_hide_from_effective_probe():
    requests = _requests()
    requests[0]["tools"] = [{"type": "web_search"}]
    result = codex_surface._surface_result(requests)
    assert "unproven Responses top-level tool surface" in result["direct_tools"]


@pytest.mark.parametrize("requests", [[], [{}], [{}, {}], [{}, {"input": []}]])
def test_missing_effective_observation_is_not_inferred_from_config(requests):
    with pytest.raises(ValueError, match="effective"):
        codex_surface._surface_result(requests)


def test_probe_script_quotes_paths_as_data_and_rejects_an_incomplete_set():
    paths = ['inside"; text("not code")', "outside\\path\nline"]
    script = codex_surface._probe_script(paths, "file:///probe.mjs")
    assert json.dumps(paths) in script
    assert "ALL_TOOLS.map" in script
    # #1622: an omission proof has to inventory every host primitive, not
    # merely the six write-shaped names known when the original tool-policy
    # probe landed.  Imports and MCP resources are parallel routes around the
    # callable-tool list, so the live script measures those too.
    assert "Object.getOwnPropertyNames(globalThis)" in script
    for specifier in ("node:fs", "node:child_process", "node:net", "file:"):
        assert specifier in script
    # #3056: this remains separate from the curated write-shaped list so the
    # live proof demonstrates blanket denial on an otherwise-unlisted builtin.
    assert codex_host.BLANKET_IMPORT_CANARY == "node:http2"
    assert codex_host.BLANKET_IMPORT_CANARY not in codex_host.WRITE_SURFACE_IMPORTS
    assert codex_host.BLANKET_IMPORT_CANARY in script
    assert "tools.list_mcp_resources" in script
    assert "tools.list_mcp_resource_templates" in script
    assert "tools.read_mcp_resource" in script
    assert "server: 'panopticon_scope'" in script
    assert "tools.mcp__panopticon_scope__read_file" in script
    # A measurement missing the outside path would leave the probe's
    # out-of-scope refusal row unmeasured (#3271: a pair, no hard link).
    for incomplete in (["only-one"], [*paths, "a third"]):
        with pytest.raises(ValueError, match="pair"):
            codex_surface._probe_script(incomplete)


def test_inspection_uses_same_command_and_injected_transport_without_network(tmp_path, monkeypatch):
    root, entry, env = _case(tmp_path)
    captured = {}

    def fake_transport(argv, child_env, runner, script):
        captured.update(argv=argv, env=child_env, runner=runner, script=script)
        return copy.deepcopy(_requests())

    monkeypatch.setattr(codex_surface, "_capture_requests", fake_transport)
    result = codex_surface.inspect_surface(entry, env, root, root / "run", runner=_fake_catalog,
                                            probe_paths=("inside", "outside"))
    assert result["model"] == "gpt-test"
    assert captured["runner"] is _fake_catalog
    assert captured["env"] == env
    assert _config(captured["argv"])["features"]["shell_tool"] is False
    assert '["inside", "outside"]' in captured["script"]


def test_transport_is_local_only_and_closes_on_failure(tmp_path, monkeypatch):
    root, entry, env = _case(tmp_path)
    # A REGISTERED argv: the transport now launches in the scratch `--cd`
    # names (#1657), and `launch_cwd` refuses one this module never allocated.
    argv = codex_host.command(entry, env, root, root / "run", runner=_fake_catalog)
    captured = {}

    class FakeServer:
        server_port = 12345

        def __init__(self, address, handler):
            assert address == ("127.0.0.1", 0)

        def serve_forever(self):
            pass

        def shutdown(self):
            captured["shutdown"] = True

        def server_close(self):
            captured["closed"] = True

    def fake(argv, **kwargs):
        config = _config(argv)
        provider = config["model_providers"]["panopticon_probe"]
        assert provider["base_url"] == "http://127.0.0.1:12345/v1"
        assert provider["requires_openai_auth"] is False
        assert provider["request_max_retries"] == 0
        assert provider["stream_max_retries"] == 0
        assert kwargs["timeout"] == codex_host.PROBE_TIMEOUT
        raise subprocess.TimeoutExpired(argv, kwargs["timeout"])

    monkeypatch.setattr(codex_surface.http.server, "ThreadingHTTPServer", FakeServer)
    with pytest.raises(subprocess.TimeoutExpired):
        codex_surface._capture_requests(argv, {}, fake, "safe script")
    assert captured == {"shutdown": True, "closed": True}


def test_effective_surface_probe_budget_is_the_documented_bound():
    """#2923 B: the measured 64.8-second inspection fits the exact bound."""
    assert codex_host.PROBE_TIMEOUT == 180


def test_the_probe_launch_also_runs_in_the_registered_scratch(tmp_path, monkeypatch):
    # #1657: the surface probe is the OTHER real `codex exec` this module
    # spawns, and its result becomes host-capabilities.json. It passed no
    # `cwd`, so the child inherited the driver's -- the reviewed tree on an
    # ordinary `driver loop .` -- while `--cd` named the scratch: exactly the
    # split `launch_cwd` exists to close, carried into the posture evidence.
    root, entry, env = _case(tmp_path)
    argv = codex_host.command(entry, env, root, root / "run", runner=_fake_catalog)
    seen = {}

    class FakeServer:
        server_port = 12345

        def __init__(self, address, handler):
            pass

        def serve_forever(self):
            pass

        def shutdown(self):
            pass

        def server_close(self):
            pass

    def fake(launched, **kwargs):
        seen.update(kwargs)
        raise subprocess.TimeoutExpired(launched, kwargs["timeout"])

    monkeypatch.setattr(codex_surface.http.server, "ThreadingHTTPServer", FakeServer)
    with pytest.raises(subprocess.TimeoutExpired):
        codex_surface._capture_requests(argv, {}, fake, "safe script")
    assert seen["cwd"] == argv[argv.index("--cd") + 1]
    assert not Path(seen["cwd"]).is_relative_to(root)


def test_launch_diagnostic_is_bounded_and_redacts_credentials():
    proc = SimpleNamespace(returncode=2, stderr="Unknown configuration key\nAuthorization: Bearer private-secret\n"
                           "api_key = 'private-secret'\nsk-123456789secret\n" + "x" * 4000)
    detail = codex_surface._launch_error(proc)
    assert "Unknown configuration key" in detail
    assert "exit 2" in detail
    assert "private-secret" not in detail
    assert "123456789secret" not in detail
    assert len(detail) < 2100


def test_the_unregistered_reviewer_error_names_the_emit_command(tmp_path):
    # I-1: "Codex reviewer requires a registered shell" named no remedy, and
    # the loop repeated it three times per entry.
    root, entry, env = _case(tmp_path)
    entry["id"] = "review-entry"
    with pytest.raises(ValueError) as caught:
        codex_host.command(entry, env, root, root, registration_dir=root)
    assert ("run: python3 skill/scripts/dispatch.py --emit-host-agents codex"
            in str(caught.value))


def test_an_entry_with_no_shell_is_not_told_to_register_shells_that_are_there(tmp_path):
    """#3892: with every shell registered, the emit command is no remedy."""
    from scripts import dispatch

    root, entry, env = _case(tmp_path)
    entry["id"] = "review-entry"
    registered = tmp_path / "registered"
    dispatch.emit_host_agents("codex", str(registered))
    with pytest.raises(ValueError) as caught:
        codex_host.command(entry, env, root, root, registration_dir=str(registered))
    message = str(caught.value)
    assert "every shell file is present" in message
    assert "tool-policy check is not proven" in message
    # It compared nothing, so it names no remedy: the posture line has one.
    assert "posture line says what the check found and what to do" in message
    assert "--emit-host-agents" not in message
    # One shell gone: that IS the remedy again, and the missing shell is named.
    missing = registered / dispatch.registered_agent_filename("codex", "scout.md")
    missing.unlink()
    with pytest.raises(ValueError) as caught:
        codex_host.command(entry, env, root, root, registration_dir=str(registered))
    assert missing.name in str(caught.value)
    assert codex_host.REGISTER_REMEDY in str(caught.value)


def _current():
    return [], []


@pytest.mark.parametrize("state", [hosts.REFUTED, hosts.UNKNOWN])
def test_an_unproven_tool_policy_with_current_shells_is_not_told_to_register_them(state):
    row = {"state": state, "by": "codex-effective-tools",
           "detail": 'panopticon-scout.toml: not the confined set (unexpected globals: "content")'}
    with pytest.raises(ValueError) as caught:
        codex_host.require_proven_tool_policy(state, row, _current)
    message = str(caught.value)
    assert "tool-policy check is %s" % state in message
    assert ("The registered shells are all present and are the ones this version emits, "
            "so registering them again changes nothing.") in message
    assert "codex-effective-tools" in message
    assert row["detail"] in message and not message.endswith("[...]")
    assert "--emit-host-agents" not in message


@pytest.mark.parametrize("stale,missing,said", [
    (["panopticon-scout.toml"], [],
     "1 registered shell(s) are not the ones this version emits (panopticon-scout.toml); "),
    (["panopticon-scout.toml", "panopticon-advisor.toml"], ["panopticon-scout.toml"],
     "2 registered shell(s) are not the ones this version emits "
     "(panopticon-advisor.toml, panopticon-scout.toml); "),
    ([], ["panopticon-setup-scan.toml"],
     "1 registered shell(s) are not the ones this version emits (panopticon-setup-scan.toml); "),
])
def test_an_unproven_tool_policy_with_a_stale_shell_names_it_and_the_emit_command(
        stale, missing, said):
    """#3894 review: a shell that is present can be an older version's, an edited
    one or one that no longer parses. Re-emitting fixes each, so that is the remedy."""
    row = {"state": hosts.REFUTED, "by": "codex-effective-tools", "detail": "what it found"}
    with pytest.raises(ValueError) as caught:
        codex_host.require_proven_tool_policy(hosts.REFUTED, row, lambda: (stale, missing))
    message = str(caught.value)
    assert said + codex_host.REGISTER_REMEDY + ". What the check" in message
    assert "changes nothing" not in message
    assert "what it found" in message


def test_shells_that_could_not_be_compared_are_not_called_current():
    token = "ghp_" + "a1B2" * 9

    def cannot():
        raise PermissionError("cannot read /home/op/.codex/agents " + token + " " + "y" * 500)

    row = {"state": hosts.UNKNOWN, "by": "codex-effective-tools", "detail": "what it found"}
    with pytest.raises(ValueError) as caught:
        codex_host.require_proven_tool_policy(hosts.UNKNOWN, row, cannot)
    message = str(caught.value)
    assert "could not be compared with the ones this version emits (PermissionError: " in message
    assert "so they may be stale; " + codex_host.REGISTER_REMEDY in message
    assert "changes nothing" not in message
    assert token not in message and "y" * 201 not in message


def test_a_proven_tool_policy_or_one_never_measured_is_not_this_refusal():
    # Counted, not raised: `_shells_sentence` turns any error into a sentence.
    compared = []

    def compare():
        compared.append(1)
        return [], []

    row = {"state": hosts.REFUTED, "by": "codex-effective-tools", "detail": "anything"}
    assert codex_host.require_proven_tool_policy(hosts.PROVEN, row, compare) is None
    for nothing_measured in (None, "refuted", ["refuted"]):
        for state in (hosts.REFUTED, hosts.UNKNOWN):
            assert codex_host.require_proven_tool_policy(
                state, nothing_measured, compare) is None
    # The shells are rendered and read only when there is a refusal to word.
    assert compared == []
    with pytest.raises(ValueError):
        codex_host.require_proven_tool_policy(hosts.REFUTED, row, compare)
    assert compared == [1]


def test_the_tool_policy_refusal_shows_a_bounded_and_redacted_detail():
    token = "ghp_" + "a1B2" * 9
    lead = "panopticon-scout.toml: not the confined set (unexpected direct tools: \"web.run\"): "
    # The credential lies across the cut: ten characters of it before, the rest after.
    filler = "x" * (codex_host.TOOL_POLICY_DETAIL_SHOWN - len(lead) - 11)
    row = {"state": hosts.REFUTED, "by": "b" * 500, "detail": lead + filler + " " + token + " tail"}
    with pytest.raises(ValueError) as caught:
        codex_host.require_proven_tool_policy(hosts.REFUTED, row, _current)
    message = str(caught.value)
    assert lead in message and message.endswith(" [...]")
    assert token[:10] not in message and "tail" not in message
    assert "b" * 81 not in message
    assert len(message) < codex_host.TOOL_POLICY_DETAIL_SHOWN + 500
    # A row with nothing in it still refuses, and says so.
    with pytest.raises(ValueError, match="no probe named.*no detail recorded"):
        codex_host.require_proven_tool_policy(hosts.UNKNOWN, {}, _current)


def test_registered_shell_preflight_checks_every_role_and_sorted_missing_names(tmp_path, monkeypatch):
    from scripts import dispatch

    registered = tmp_path / "registered"
    dispatch.emit_host_agents("codex", str(registered))
    assert codex_host.require_registered_shells(str(registered)) is None
    filenames = sorted(dispatch.registered_agent_filename("codex", role_file)
                       for role_file in dispatch.ROLE_FILES.values())
    (registered / filenames[0]).unlink()
    with pytest.raises(ValueError) as one_missing:
        codex_host.require_registered_shells(str(registered))
    assert "1 registered shell(s) missing" in str(one_missing.value)
    assert filenames[0] in str(one_missing.value)
    (registered / filenames[1]).unlink()
    with pytest.raises(ValueError) as caught:
        codex_host.require_registered_shells(str(registered))
    message = str(caught.value)
    assert "2 registered shell(s) missing" in message
    assert str(registered) in message
    assert ", ".join(filenames[:2]) in message
    assert codex_host.REGISTER_REMEDY in message

    spec = SimpleNamespace(registration_dir=str(registered), registration_refusal="",
                           shell_format="toml")
    monkeypatch.setattr(codex_host.hosts, "spec", lambda host: spec if host == "codex" else None)
    with pytest.raises(ValueError, match="2 registered shell"):
        codex_host.require_registered_shells()


def _refused_codex_home(tmp_path, monkeypatch):
    """The codex row as `CODEX_HOME=.` leaves it (COD-1638371699), in a cwd
    that ships the reviewed tree's own shells under `agents/`.

    The row's directory is patched to `./agents`, where that value pointed
    before the fix, so a consumer that read the directory instead of the
    refusal would find the planted shells and load them."""
    from scripts import dispatch

    planted = tmp_path / "agents"
    dispatch.emit_host_agents("codex", str(planted))
    monkeypatch.chdir(tmp_path)
    _home, refusal = codex_host.hosts.codex_home(".")
    monkeypatch.setitem(codex_host.hosts.HOSTS, "codex", dataclasses.replace(
        codex_host.hosts.HOSTS["codex"], registration_dir=os.path.join(".", "agents"),
        registration_refusal=refusal))
    return planted, refusal


def test_a_relative_codex_home_is_refused_before_the_trees_shells_are_read(tmp_path, monkeypatch):
    # The runner's up-front check and the per-launch shell load both used to
    # resolve the row's relative directory against the cwd -- in the
    # documented flow, the reviewed tree -- so a target shipping
    # `agents/panopticon-*.toml` passed the check and supplied every role's
    # developer_instructions.
    _planted, refusal = _refused_codex_home(tmp_path, monkeypatch)
    assert refusal.startswith("CODEX_HOME must be an absolute path")
    with pytest.raises(ValueError) as preflight:
        codex_host.require_registered_shells()
    assert str(preflight.value) == refusal
    with pytest.raises(ValueError) as launch:
        codex_host._shell({"id": "review-entry", "agent": "panopticon-domain-panel"}, None)
    assert str(launch.value) == refusal
    # The shell-less unenforced setup scan reads no registration, so it still
    # launches off the confined policy alone, as on a fresh machine.
    assert codex_host._shell({"id": "setup-scan", "agent": None}, None) == codex_host.safety_config()


def test_an_explicit_registration_dir_still_works_under_a_refused_codex_home(tmp_path, monkeypatch):
    planted, _refusal = _refused_codex_home(tmp_path, monkeypatch)
    assert codex_host.require_registered_shells(str(planted)) is None
    shell = codex_host._shell({"id": "review-entry", "agent": "panopticon-domain-panel"}, str(planted))
    assert shell["developer_instructions"]


def test_an_empty_registration_dir_is_none_given_not_the_cwd(tmp_path, monkeypatch):
    # An explicit `""` is what a caller handing on the refused row's own
    # directory would pass. As a path it names the cwd itself, so the shells
    # are planted there too: taken as a directory, `""` would load them.
    from scripts import dispatch

    _planted, refusal = _refused_codex_home(tmp_path, monkeypatch)
    dispatch.emit_host_agents("codex", str(tmp_path))
    with pytest.raises(ValueError) as preflight:
        codex_host.require_registered_shells("")
    assert str(preflight.value) == refusal
    with pytest.raises(ValueError) as launch:
        codex_host._shell({"id": "review-entry", "agent": "panopticon-domain-panel"}, "")
    assert str(launch.value) == refusal


@pytest.mark.parametrize("result,diagnostic", [
    (SimpleNamespace(returncode=3, stdout='{"models": []}'), "bundled catalog unavailable"),
    (SimpleNamespace(returncode=0, stdout="x" * 33), "bundled catalog unavailable"),
    (SimpleNamespace(returncode=0, stdout='{"models": "wrong shape"}'),
     "absent or ambiguous"),
])
def test_bad_local_catalog_refuses_without_entry_launch_or_leaked_runtime(
        tmp_path, monkeypatch, result, diagnostic):
    root, entry, env = _case(tmp_path)
    run = root / "run"
    seen = []

    def local_catalog(argv, **kwargs):
        assert argv == ["codex", "debug", "models", "--bundled"]
        assert Path(kwargs["cwd"]).is_dir()
        seen.append(kwargs["cwd"])
        return result

    monkeypatch.setattr(codex_host, "MAX_BYTES", 32)
    with pytest.raises(ValueError, match=diagnostic):
        codex_host.command(entry, env, root, run, runner=local_catalog)
    assert len(seen) == 1
    assert not Path(seen[0]).exists()
    assert list(run.iterdir()) == []
    assert not any(str(path).startswith(str(run)) for path in codex_host._COMMAND_DIRS)


def test_non_list_catalog_models_fall_back_to_empty_list(tmp_path):
    seen = []

    def local_catalog(argv, **kwargs):
        seen.append(kwargs["cwd"])
        return SimpleNamespace(returncode=0, stdout='{"models": "wrong shape"}')

    assert codex_host._dump_catalog(local_catalog) == []
    assert len(seen) == 1
    assert not Path(seen[0]).exists()


@pytest.mark.parametrize("contents,diagnostic", [
    (b"x" * 33, "oversized Codex registered shell"),
    (b"name = [", "Invalid value"),
])
def test_bad_registration_file_refuses_before_catalog_launch(
        tmp_path, monkeypatch, contents, diagnostic):
    root, entry, env = _case(tmp_path)
    entry["agent"] = "panopticon-scout"
    (root / "panopticon-scout.toml").write_bytes(contents)
    monkeypatch.setattr(codex_host, "MAX_BYTES", 32)

    def forbidden_launch(*args, **kwargs):
        pytest.fail("registration refusal must precede host execution")

    with pytest.raises((ValueError, tomllib.TOMLDecodeError), match=diagnostic):
        codex_host.command(entry, env, root, root / "run", runner=forbidden_launch,
                           registration_dir=root)
    assert not (root / "run").exists()


# --- I-2: the emitter narrows per role; the validator must accept that -------


def test_every_emitted_role_shell_builds_and_validates_a_real_launch(tmp_path):
    from scripts import dispatch
    registered = tmp_path / "registered"
    dispatch.emit_host_agents("codex", str(registered))
    root, _entry, env = _case(tmp_path)
    for role, role_file in sorted(dispatch.ROLE_FILES.items()):
        entry = {"id": "review-" + role, "model": "gpt-test",
                 "agent": dispatch.registered_agent_name(role_file)}
        bound = dict(env, PANOPTICON_ENTRY_ID=entry["id"])
        argv = codex_host.command(entry, bound, root, root / "run", runner=_fake_catalog,
                                  registration_dir=registered)
        try:
            assert codex_host.validate_command(argv, bound, root)
        finally:
            codex_host.cleanup_command(argv)


def test_a_role_registering_fewer_read_tools_still_launches(tmp_path):
    root, entry, env = _case(tmp_path)
    entry["agent"] = "panopticon-scout"
    _register(root, mutation=lambda config: config["mcp_servers"]["panopticon_scope"].update(
        enabled_tools=["search", "read_file"]))
    argv = codex_host.command(entry, env, root, root / "run", runner=_fake_catalog,
                              registration_dir=root)
    try:
        config = codex_host.validate_command(argv, env, root)
        assert config["mcp_servers"]["panopticon_scope"]["enabled_tools"] == ["search", "read_file"]
    finally:
        codex_host.cleanup_command(argv)


@pytest.mark.parametrize("enabled", [[], ["read_file", "shell"], "read_file"])
def test_an_empty_or_foreign_read_tool_allowlist_still_refuses(tmp_path, enabled):
    root, entry, env = _case(tmp_path)
    entry["agent"] = "panopticon-scout"
    _register(root, mutation=lambda config: config["mcp_servers"]["panopticon_scope"].update(
        enabled_tools=enabled))
    try:
        argv = codex_host.command(entry, env, root, root / "run", runner=_fake_catalog,
                                  registration_dir=root)
    except ValueError:
        return                          # refused before any launch is built
    try:
        with pytest.raises(ValueError, match="scope-only"):
            codex_host.validate_command(argv, env, root)
    finally:
        codex_host.cleanup_command(argv)


def test_cleanup_releases_the_per_entry_runtime_directory(tmp_path):
    # I-7: command() creates one codex-entry-* folder per launch, holding the
    # catalog copy, logs/ and sqlite/. cleanup_command removed only the --cd
    # scratch, so a real run left hundreds of them -- with Codex logs in them --
    # under .panopticon/runs/<tag>/.
    root, entry, env = _case(tmp_path)
    run = root / "run"
    argv = codex_host.command(entry, env, root, run, runner=_fake_catalog)
    directory = Path(_config(argv)["model_catalog_json"]).parent
    (directory / "logs").mkdir(parents=True, exist_ok=True)
    (directory / "logs" / "codex.log").write_text("reply text", encoding="utf-8")
    assert directory.is_dir()
    codex_host.cleanup_command(argv)
    assert not directory.exists()
    assert list(run.iterdir()) == []
    codex_host.cleanup_command(argv)            # idempotent


def test_cleanup_never_removes_a_directory_this_module_did_not_allocate(tmp_path):
    root, entry, env = _case(tmp_path)
    argv = codex_host.command(entry, env, root, root / "run", runner=_fake_catalog)
    directory = Path(_config(argv)["model_catalog_json"]).parent
    foreign = tmp_path / "not-ours"
    foreign.mkdir()
    (foreign / "keep").write_text("precious", encoding="utf-8")
    codex_host.cleanup_command(["--cd", str(foreign)])
    assert (foreign / "keep").read_text() == "precious"
    # An argv naming an allocated cwd but pointing the runtime dir elsewhere
    # cannot redirect the rmtree: the target comes from the registry, not argv.
    codex_host.cleanup_command([*argv[:-1], "-c", "log_dir=%s" % json.dumps(str(foreign)), "-"])
    assert (foreign / "keep").read_text() == "precious"
    assert not directory.exists()


@pytest.mark.parametrize("catalog", [{"models": []}, {"models": [MODEL, MODEL]}])
def test_a_refused_launch_leaves_no_runtime_directory_behind(tmp_path, catalog):
    # N-M4: the codex-entry-* folder is created BEFORE _catalog() runs and
    # before it is recorded in _COMMAND_DIRS, so I-8's own documented failure
    # -- a CLI build whose catalog spells the tier differently -- leaked one
    # directory per attempt, three per entry, on a run that was already
    # failing and that cleanup_command could never find.
    root, entry, env = _case(tmp_path)
    run = root / "run"

    def fake(*args, **kwargs):
        return SimpleNamespace(returncode=0, stdout=json.dumps(catalog), stderr="")

    with pytest.raises(ValueError, match="absent or ambiguous"):
        codex_host.command(entry, env, root, run, runner=fake)
    assert list(run.iterdir()) == []
    assert not any(str(path).startswith(str(run)) for path in codex_host._COMMAND_DIRS)


def test_an_output_schema_outside_the_published_reference_dir_is_refused(tmp_path):
    # D10 ruling 3: the argv allowlist gains exactly two tokens, and the value
    # half of that pair is a PATH. The entry it comes from travels through
    # `.panopticon/dispatch-request.json` inside the reviewed tree, so the
    # validator -- which exists to refuse a changed launch before any model
    # request -- has to hold it to the schemas panopticon publishes.
    import scripts._version as version
    root, entry, env = _case(tmp_path)
    published = os.path.abspath(version.reference_path("probe-output-schema.json"))
    argv = codex_host.command(entry, env, root, root / "run", runner=_fake_catalog,
                              schema_argv=["--output-schema", published])
    assert argv[-3:] == ["--output-schema", published, "-"]
    assert codex_host.validate_command(argv, env, root)
    outsider = tmp_path / "mine.json"
    outsider.write_text("{}", encoding="utf-8")
    for path in (str(outsider), "/etc/passwd"):
        forged = [*argv[:-3], "--output-schema", path, "-"]
        with pytest.raises(ValueError, match="output schema"):
            codex_host.validate_command(forged, env, root)
    with pytest.raises(ValueError, match="output schema"):
        codex_host.validate_command([*argv[:-3], "--output-schema"], env, root)


def test_launches_do_not_recheck_shipped_schema_compatibility():
    """#3272 cut 15: provider compatibility is a CI property of the schemas
    we ship, not ~200 lines of validation on every Codex launch."""
    assert "strict_output_schema" not in inspect.getsource(codex_host)


@pytest.mark.parametrize("schema_argv", [
    ("--evil", "{probe}"),
    ("--output-schema",),
    ("--output-schema", "{probe}", "extra"),
])
def test_a_malformed_schema_argv_is_refused(tmp_path, schema_argv):
    import scripts._version as version

    root, entry, env = _case(tmp_path)
    probe = os.path.abspath(version.reference_path("probe-output-schema.json"))
    schema_argv = tuple(token.format(probe=probe) for token in schema_argv)
    with pytest.raises(ValueError, match="invalid Codex output-schema argv"):
        codex_host.command(entry, env, root, root / "run", runner=_fake_catalog,
                           schema_argv=schema_argv)


@pytest.mark.parametrize("name", [
    "findings-envelope-schema.json",
    "verdict-bundle-schema.json",
    "advisor-verdict-schema.json",
])
def test_codex_runtime_does_not_reparse_a_published_schema_for_provider_compatibility(
        tmp_path, name):
    """#3272 cut 15: production selects only CI-proven generation schemas;
    launch-time validation retains containment, not the 200-line screen."""
    import scripts._version as version

    root, entry, env = _case(tmp_path)
    published = os.path.abspath(version.reference_path(name))
    entry["output_schema"] = published
    argv = codex_host.command(entry, env, root, root / "run", runner=_fake_catalog,
                              schema_argv=["--output-schema", published])
    try:
        assert argv[-3:] == ["--output-schema", published, "-"]
        assert entry["output_schema"] == published
        assert codex_host.validate_command(argv, env, root)
    finally:
        codex_host.cleanup_command(argv)


def test_launch_cwd_is_the_registered_scratch_this_module_allocated(tmp_path):
    # #1657 step 2 / CX-9: the child PROCESS must run in the same directory
    # `--cd` names, so "which root drives discovery" stops being a question.
    # The value is taken off argv only to LOOK IT UP, exactly as
    # cleanup_command does -- an argv naming a directory this process never
    # allocated is refused rather than launched in.
    root, entry, env = _case(tmp_path)
    argv = codex_host.command(entry, env, root, root / "run", runner=_fake_catalog)
    assert codex_host.launch_cwd(argv) == argv[argv.index("--cd") + 1]
    codex_host.cleanup_command(argv)
    with pytest.raises(ValueError, match="not allocated"):
        codex_host.launch_cwd(argv)


def test_launch_cwd_refuses_an_unregistered_or_absent_scratch(tmp_path):
    foreign = tmp_path / "not-ours"
    foreign.mkdir()
    with pytest.raises(ValueError, match="not allocated"):
        codex_host.launch_cwd(["codex", "exec", "--cd", str(foreign), "-"])
    for argv in ([], ["codex", "exec", "-"], ["codex", "exec", "--cd"]):
        with pytest.raises(ValueError, match="--cd"):
            codex_host.launch_cwd(argv)


# #2879: the reasoning effort binds from the entry beside its model. The rows mirror what
# `codex debug models --bundled` lists: luna stops at max, 6.1 Sol reaches ultra.
# #3768: the two 6.2 rows are from the Codex 0.172.0 remote catalog cache, 2026-12-03, not
# from a bundled dump. If the bundled catalog differs, these rows are the thing to update.
_LEVELS = {"gpt-6-luna": ("low", "medium", "high", "xhigh", "max"),
           "gpt-6.1-sol": ("low", "medium", "high", "xhigh", "max", "ultra"),
           "gpt-6.2-sol": ("low", "medium", "high", "xhigh", "max", "ultra"),
           "gpt-6.2-astra": ("low", "medium", "high", "xhigh", "max", "ultra")}
_ROLES = {"scout": ("panopticon-scout", "gpt-6-luna", "medium"),
          "advisor": ("panopticon-advisor", "gpt-6.1-sol", "high"),
          "domain_panel": ("panopticon-domain-panel", "gpt-6.1-sol", "high"),
          "domain_advisor": ("panopticon-domain-advisor", "gpt-6.1-sol", "high")}


def _rows(levels=True):
    return [dict(MODEL, slug=slug, **({"supported_reasoning_levels": [{"effort": e} for e in efforts]}
                                      if levels else {}))
            for slug, efforts in _LEVELS.items()]


def _launch_argv(tmp_path, shells, role, levels=True, **fields):
    """The launch argv for `role`'s entry with `fields` on it (cleaned up)."""
    root, _entry, env = _case(tmp_path)
    agent, model, _effort = _ROLES[role]
    entry = {"id": "review-%s" % role, "agent": agent, "model": model, "prompt": "p", **fields}
    env["PANOPTICON_ENTRY_ID"] = entry["id"]
    argv = codex_host.command(entry, env, root, root / "run", registration_dir=shells,
                              catalog=lambda: _rows(levels))
    try:
        assert codex_host.validate_command(argv, env, root)
        return argv
    finally:
        codex_host.cleanup_command(argv)


def _launch(tmp_path, shells, role, levels=True, **fields):
    """That argv's `-c` config."""
    return _config(_launch_argv(tmp_path, shells, role, levels, **fields))


@pytest.mark.parametrize("role", sorted(_ROLES))
def test_the_entry_s_effort_binds_in_the_launch_argv_for_every_role(tmp_path, registered_shells, role):
    assert _launch(tmp_path, registered_shells, role, model_reasoning_effort="low")[
        "model_reasoning_effort"] == "low"


@pytest.mark.parametrize("role", sorted(_ROLES))
def test_an_override_s_effort_reaches_the_launch_argv_through_the_builder_s_policy(
        tmp_path, registered_shells, role, monkeypatch):
    import scripts.phases.requests as requests
    agent, model, _effort = _ROLES[role]
    monkeypatch.setenv("PANOPTICON_MODEL_%s" % role.upper(),
                       json.dumps({"model": model, "model_reasoning_effort": "xhigh"}))
    policy = requests.bound_policy("codex", role)
    assert _launch(tmp_path, registered_shells, role, **policy)["model_reasoning_effort"] == "xhigh"


@pytest.mark.parametrize("role", sorted(_ROLES))
def test_an_entry_without_an_effort_keeps_the_shell_s(tmp_path, registered_shells, role):
    assert _launch(tmp_path, registered_shells, role)["model_reasoning_effort"] == _ROLES[role][2]


@pytest.mark.parametrize("levels", [True, False], ids=["row-lists-levels", "row-without-levels"])
@pytest.mark.parametrize("forged", ["secret-sentinel", "HIGH", "", "low\nx", 7, None, ["low"]])
def test_a_forged_entry_effort_that_is_not_a_word_is_refused_and_not_echoed(
        tmp_path, registered_shells, levels, forged):
    with pytest.raises(ValueError, match="must be a lowercase word") as caught:
        _launch(tmp_path, registered_shells, "domain_panel", levels, model_reasoning_effort=forged)
    assert "secret-sentinel" not in str(caught.value)


def test_a_forged_shell_effort_that_is_not_a_word_is_refused_too(tmp_path):
    shells = tmp_path / "shells"
    shells.mkdir()
    _register(shells, "panopticon-scout",
              lambda config: config.update(model_reasoning_effort="secret-sentinel"))
    with pytest.raises(ValueError, match="must be a lowercase word") as caught:
        _launch(tmp_path, shells, "scout")
    assert "secret-sentinel" not in str(caught.value)


def test_an_effort_the_model_s_row_does_not_list_is_refused_naming_what_it_does(
        tmp_path, registered_shells):
    with pytest.raises(ValueError, match=r"'ultra' is not supported by model 'gpt-6-luna'.*"
                                         r"supports: low, medium, high, xhigh, max"):
        _launch(tmp_path, registered_shells, "scout", model_reasoning_effort="ultra")
    assert _launch(tmp_path, registered_shells, "advisor",
                   model_reasoning_effort="ultra")["model_reasoning_effort"] == "ultra"
    # A row without the field (an older CLI) leaves a WORD to Codex's own --strict-config.
    assert _launch(tmp_path, registered_shells, "scout", levels=False,
                   model_reasoning_effort="ultra")["model_reasoning_effort"] == "ultra"


# #3768: `gpt-6.2-sol` and `gpt-6.2-astra` are selected by `PANOPTICON_MODEL_<ROLE>`; no default
# names them. Codex keeps no allow-list: the installed CLI's catalog decides at each launch,
# so a build that predates an id, or lists it without the effort, refuses.
_NEW_IDS = ("gpt-6.2-sol", "gpt-6.2-astra")


@pytest.mark.parametrize("effort", [None, "ultra"], ids=["plain-id", "id-and-effort"])
@pytest.mark.parametrize("role", sorted(_ROLES))
@pytest.mark.parametrize("model", _NEW_IDS)
def test_an_override_naming_a_6_2_id_reaches_the_launch_argv(
        tmp_path, registered_shells, monkeypatch, model, role, effort):
    import scripts.phases.requests as requests
    value = model if effort is None else json.dumps(
        {"model": model, "model_reasoning_effort": effort})
    monkeypatch.setenv("PANOPTICON_MODEL_%s" % role.upper(), value)
    argv = _launch_argv(tmp_path, registered_shells, role, **requests.bound_policy("codex", role))
    assert [argv[i + 1] for i, arg in enumerate(argv) if arg == "--model"] == [model]
    # A plain id names no effort, so the role's shell keeps its own.
    assert _config(argv)["model_reasoning_effort"] == (effort or _ROLES[role][2])


@pytest.mark.parametrize("model", _NEW_IDS)
def test_a_6_2_id_the_catalog_does_not_list_is_refused_naming_the_way_out(
        tmp_path, registered_shells, monkeypatch, model):
    monkeypatch.delitem(_LEVELS, model)  # a CLI build that predates the id
    with pytest.raises(ValueError, match=re.escape(
            "entry model %r is absent or ambiguous in Codex bundled catalog" % model)) as caught:
        _launch(tmp_path, registered_shells, "domain_panel", model=model)
    assert "PANOPTICON_MODEL_" in str(caught.value)


@pytest.mark.parametrize("fields", [{}, {"model_reasoning_effort": "high"}],
                         ids=["the-shell-s-effort", "the-entry-s-effort"])
@pytest.mark.parametrize("model", _NEW_IDS)
def test_a_6_2_id_whose_row_lacks_the_effort_is_refused_naming_what_it_lists(
        tmp_path, registered_shells, monkeypatch, model, fields):
    # An older build's row for the id. Its levels are this test's own, not a capture.
    monkeypatch.setitem(_LEVELS, model, ("low", "medium"))
    with pytest.raises(ValueError, match=r"'high' is not supported by model %s.*"
                                         r"supports: low, medium" % re.escape(repr(model))):
        _launch(tmp_path, registered_shells, "domain_panel", model=model, **fields)

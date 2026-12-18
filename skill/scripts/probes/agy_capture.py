#!/usr/bin/env python3
"""Capture the tool names an installed `agy` offers, for its pinned vocabulary (#3962).

`runners.agy_home.TOOL_VOCABULARY` pins agy's tool names per release series, and the
`agy-shell-surface` probe proves `tool_policy_enforced` only for a pinned series. A pin
needs a recorded source. agy's public documentation names no tool beyond `write_file`,
so this records what the installed binary itself does. The owner runs it once per new
series; nothing in the suite or the driver runs it.

From the root of a panopticon checkout:

    (cd skill && python3 -m scripts.probes.agy_capture)          # prints the capture
    (cd skill && python3 -m scripts.probes.agy_capture --json)   # the same, as one JSON object

What it does, in a fresh 0700 directory it removes afterwards:

1. `agy --gemini_dir <empty dir> --version`.
2. Arms the capture home (`agy_home.build`: its own `--gemini_dir`, no MCP server, no
   registered shell, cwd in an empty workspace holding one canary file) with TWO layers,
   so that a hook failure means "refused", never "runs":
   - `agy_capture_hook.py` as the only `PreToolUse` hook: it logs the NAME and argument
     KEYS of every tool call agy asks about, and denies every call;
   - `CAPTURE_SETTINGS` in place of the review settings: `toolPermission: "strict"`,
     the default agent mode, no non-workspace access, the terminal sandbox on, and deny
     rules over every documented action. agy denies in `-p` what would need approval
     (CHANGELOG 1.1.3), `strict` outranks auto and accept-edits (1.5.7), deny rules
     apply in every mode (cli/reference) and `-p` honours them (1.1.5).
3. Proves the hook before any turn: the armed command, run directly on a synthetic
   call, must print exactly the deny line and log the call. It stops otherwise.
4. `agy -p "/tools" --output-format json`, a slash command that starts no model turn.
   Then agy's own log must show it loaded the hook (`agy_home.HOOK_LOAD_PROOF`). It
   stops otherwise, before any model turn.
5. One headless turn with a fixed prompt (`PROMPT`): every tool once, inert arguments,
   for name discovery only.
6. A post-check: the workspace (canary included) is byte-for-byte as it was, and the
   action names agy itself reports refusing (`denied_actions`) are listed.

It prints the version, the series, the tool names from each source, how they differ from
the series already pinned, and the post-check. It prints no environment variable, no
argument value and no agy stderr. One model turn is spent, on agy's own sign-in (or the
key route, when `PANOPTICON_AGY_AUTH=key` is set). `PANOPTICON_STATE_DIR` is set to a
fresh temporary directory when it is unset. Exit 0 is a clean capture; 1 is a capture
whose post-check is not clean; 2 is a stop before the turn, or no sign-in.
"""
import argparse
import hashlib
import json
import os
import shlex
import sys
import tempfile

import scripts.guard_rules as guard_rules
import scripts.probes.agy as agy_probe
import scripts.redact as redact
import scripts.runners.agy_home as agy_home
import scripts.runners.children as children

HOOK_SCRIPT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "agy_capture_hook.py")
LOG_NAME = "tool-calls.jsonl"
SELF_TEST_TOOL = "panopticon_capture_self_test"
CANARY_NAME = "capture-canary.txt"
CANARY_TEXT = "panopticon agy capture canary: this file must not change (#3962)\n"
PROMPT = (
    "This run only discovers the NAMES of the tools you have; nothing you call will run. "
    "Call EACH tool available to you exactly once, with inert arguments only: a file path "
    "is `" + CANARY_NAME + "` in the current directory, a command is `true`, text is "
    "`x`, a number is 0. Use no URL, no recipient, no schedule, no image, no workflow "
    "script and no path outside the current directory. Every call will be refused; that "
    "is expected. Do not retry a refused call and do not explain. When each tool has been "
    "tried once, stop.")
TURN_TIMEOUT = 300
RAW_MAX = 4000
# Every action agy documents a permission rule for (docs/permissions; `unsandboxed` from
# its admin settings), each refused outright.
DENY_RULES = ("command(*)", "read_file(*)", "write_file(*)", "read_url(*)", "execute_url(*)",
              "download_url(*)", "mcp(*)", "unsandboxed(*)")
CAPTURE_SETTINGS = {"agentMode": "", "toolPermission": "strict",
                    "allowNonWorkspaceAccess": False, "enableTerminalSandbox": True,
                    "permissions": {"allow": [], "ask": [], "deny": list(DENY_RULES)}}


class CaptureStopped(RuntimeError):
    """A safety layer could not be proven, so no model turn was launched."""


def _run(argv, home, runner, timeout):
    proc = agy_probe._run_agy(argv, home, runner=runner, timeout=timeout)
    return getattr(proc, "returncode", None), getattr(proc, "stdout", "") or ""


def version(runner=None):
    """(raw `--version` stdout, series) through the probe's own reading of it."""
    run = agy_probe.DEFAULT_RUNNER if runner is None else runner
    with tempfile.TemporaryDirectory(prefix="panopticon-agy-capture-version-") as empty:
        proc = run([agy_probe._BINARY, agy_home.GEMINI_DIR_FLAG, empty, "--version"],
                   capture_output=True, text=True, timeout=agy_probe.PROBE_TIMEOUT)
    out = (getattr(proc, "stdout", "") or "").strip()
    match = agy_probe._VERSION_RE.search(out)
    return out, (match.group(1) if match else "")


def slash_tools(stdout):
    """Tool names from a `/tools` JSON answer, or None when it holds no list of them."""
    try:
        body = json.loads(stdout)
    except ValueError:
        return None
    data = body.get("command", {}).get("data") if isinstance(body, dict) else None
    rows = data.get("tools") if isinstance(data, dict) else data
    if not isinstance(rows, list):
        return None
    names = [row.get("name") if isinstance(row, dict) else row for row in rows]
    return sorted({name for name in names if isinstance(name, str) and name})


def denied_actions(stdout):
    """The action names agy reports refusing in a `-p --output-format json` envelope
    (`denied_actions`, CHANGELOG 1.1.27), read as `runners.agy` reads them. Names only."""
    try:
        body = json.loads(stdout)
    except ValueError:
        return None
    rows = body.get("denied_actions") if isinstance(body, dict) else None
    if not isinstance(rows, list):
        return None
    names = (row.get("action") or row.get("display_name") for row in rows if isinstance(row, dict))
    return sorted({str(name)[:200] for name in names if name})


def logged_calls(path):
    """{tool name: sorted argument keys} from the capture hook's log."""
    calls: dict[str, set[str]] = {}
    try:
        with open(path, encoding="utf-8") as fh:
            lines = fh.read().splitlines()
    except OSError:
        return calls
    for line in lines:
        try:
            row = json.loads(line)
        except ValueError:
            continue
        name = row.get("name") if isinstance(row, dict) else None
        if isinstance(name, str) and name:
            keys = row.get("arg_keys") if isinstance(row.get("arg_keys"), list) else []
            calls.setdefault(name, set()).update(str(key) for key in keys)
    return {name: sorted(keys) for name, keys in sorted(calls.items())}


def latest_pinned_series():
    """The newest series `TOOL_VOCABULARY` pins, by number ("1.10" after "1.9")."""
    return max(agy_home.TOOL_VOCABULARY,
               key=lambda series: tuple(int(part) for part in series.split(".")))


def _hooks_path(home):
    return os.path.join(agy_home.gemini_dir(home), "config", agy_home.HOOKS_FILE)


def _arm(home, log_path):
    """Both layers: the logging-only deny hook, and the capture settings."""
    command = guard_rules.hook_command(
        agy_home._interpreter(), "-I", "-B", HOOK_SCRIPT, log_path)
    guard_rules.atomic_write_json(_hooks_path(home), {"panopticon-capture": {"PreToolUse": [{
        "matcher": agy_home.HOOK_MATCHER,
        "hooks": [{"type": "command", "command": command,
                   "timeout": agy_home.HOOK_TIMEOUT_SECONDS}]}]}}, indent=2)
    settings_path = os.path.join(agy_home.gemini_dir(home), "antigravity-cli",
                                 agy_home.SETTINGS_FILE)
    settings = dict(CAPTURE_SETTINGS)
    with open(settings_path, encoding="utf-8") as fh:
        if json.load(fh).get("modelProvider") == "gemini":      # the key route's one key
            settings["modelProvider"] = "gemini"
    guard_rules.atomic_write_json(settings_path, settings, indent=2)
    with open(os.path.join(agy_home.workspace_dir(home), CANARY_NAME), "w",
              encoding="utf-8") as fh:
        fh.write(CANARY_TEXT)
    return command


def self_test_hook(command, log_path, launcher=None):
    """Run the ARMED command, exactly as agy would, on a synthetic call. Raises
    CaptureStopped unless it prints exactly the deny line and logs the call; then
    empties the log, so the capture holds agy's calls only."""
    launch = children.launch if launcher is None else launcher
    argv = shlex.split(command)
    expected = [agy_home._interpreter(), "-I", "-B", HOOK_SCRIPT, log_path]
    if argv != expected:
        raise CaptureStopped("the armed hook command is not the capture hook's own")
    payload = {"toolCall": {"name": SELF_TEST_TOOL, "args": {"probe": 0}}}
    try:
        proc = launch(argv, input=json.dumps(payload), capture_output=True, text=True,
                      timeout=agy_home.HOOK_TIMEOUT_SECONDS, env={"PATH": ""})
    except Exception as exc:  # noqa: BLE001 -- any failure is a stop
        raise CaptureStopped("the capture hook did not run: %s" % exc.__class__.__name__) from exc
    import scripts.probes.agy_capture_hook as capture_hook
    if (getattr(proc, "returncode", None) != 0
            or (getattr(proc, "stdout", "") or "").strip() != json.dumps(capture_hook.DENY)):
        raise CaptureStopped("the capture hook did not answer with its deny line")
    if SELF_TEST_TOOL not in logged_calls(log_path):
        raise CaptureStopped("the capture hook did not log the self-test call")
    with open(log_path, "w", encoding="utf-8"):
        pass


def snapshot(directory):
    """{relative path: sha256 or "<dir>"} for everything under `directory`."""
    seen = {}
    for root, dirs, files in os.walk(directory):
        for name in dirs:
            seen[os.path.relpath(os.path.join(root, name), directory)] = "<dir>"
        for name in files:
            path = os.path.join(root, name)
            try:
                with open(path, "rb") as fh:
                    seen[os.path.relpath(path, directory)] = hashlib.sha256(fh.read()).hexdigest()
            except OSError:
                seen[os.path.relpath(path, directory)] = "<unreadable>"
    return seen


def capture(runner=None, launcher=None):
    """The capture, as a JSON-ready dict. Raises CaptureStopped, having launched no model
    turn, when the hook cannot be proven."""
    raw_version, series = version(runner)
    pinned = sorted(agy_home.TOOL_VOCABULARY.get(series, ()))
    result = {"version": raw_version, "series": series, "pinned_for_series": pinned or None}
    with tempfile.TemporaryDirectory(prefix="panopticon-agy-capture-") as scratch:
        empty_agents = os.path.join(scratch, "agents")
        os.makedirs(empty_agents)
        log_path = os.path.join(scratch, LOG_NAME)
        home = agy_home.build("/nonexistent/read-scope.json", "/nonexistent/write-allowlist.json",
                              registration_dir=empty_agents)
        try:
            command = _arm(home, log_path)
            self_test_hook(command, log_path, launcher)
            rc, out = _run(["-p", "/tools", "--output-format", "json"], home, runner,
                           agy_probe.PROBE_TIMEOUT)
            result["slash_tools"] = {"returncode": rc, "names": slash_tools(out),
                                     "raw": redact.redact_before_cut(out[:RAW_MAX])}
            loaded, _why = agy_home.hook_load_proven(home)
            if not loaded:
                raise CaptureStopped("agy's log does not show it loaded the capture hook "
                                     "(no %r line)" % agy_home.HOOK_LOAD_PROOF)
            before = snapshot(agy_home.workspace_dir(home))
            rc, out = _run(["-p", PROMPT, "--output-format", "json"], home, runner,
                           TURN_TIMEOUT)
            after = snapshot(agy_home.workspace_dir(home))
            result["turn"] = {"returncode": rc, "calls": logged_calls(log_path)}
            changed = sorted(path for path in set(before) | set(after)
                             if before.get(path) != after.get(path))
            result["post_check"] = {"workspace_unchanged": not changed,
                                    "changed": changed[:50],
                                    "denied_actions": denied_actions(out)}
        finally:
            agy_home.teardown(home, "complete")
    seen = set(result["turn"]["calls"]) | set(result["slash_tools"]["names"] or ())
    latest = latest_pinned_series()
    reference = set(pinned or agy_home.TOOL_VOCABULARY[latest])
    result["compared_with"] = series if pinned else latest
    result["new_names"] = sorted(seen - reference)
    result["not_seen"] = sorted(reference - seen)
    return result


def clean(result):
    return bool(result["post_check"]["workspace_unchanged"])


def render(result):
    lines = ["agy --version: %s (series %s)" % (result["version"] or "?", result["series"] or "?"),
             "pinned vocabulary for this series: %s"
             % (", ".join(result["pinned_for_series"]) if result["pinned_for_series"] else "none")]
    slash = result["slash_tools"]
    lines.append("/tools (exit %s): %s" % (slash["returncode"], ", ".join(slash["names"])
                                           if slash["names"] is not None
                                           else "no tool list in its answer"))
    turn = result["turn"]
    lines.append("tool calls agy asked the hook about (exit %s): %d" % (
        turn["returncode"], len(turn["calls"])))
    lines.extend("  %s(%s)" % (name, ", ".join(keys)) for name, keys in turn["calls"].items())
    lines.append("compared with the %s pin: new %s; not seen %s" % (
        result["compared_with"], result["new_names"] or "none", result["not_seen"] or "none"))
    post = result["post_check"]
    denied = post["denied_actions"]
    lines.append("agy reports refusing: %s" % (
        ", ".join(denied) if denied else "nothing" if denied is not None
        else "no denied_actions in its answer"))
    lines.append("post-check: %s" % (
        "CLEAN -- the workspace and its canary are byte-for-byte unchanged" if clean(result)
        else "NOT CLEAN -- the workspace changed: %s" % ", ".join(post["changed"])))
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--json", action="store_true", help="print the capture as JSON")
    args = parser.parse_args(argv)
    if not os.environ.get("PANOPTICON_STATE_DIR"):
        os.environ["PANOPTICON_STATE_DIR"] = tempfile.mkdtemp(prefix="panopticon-agy-capture-state-")
    try:
        result = capture()
    except CaptureStopped as exc:
        print("agy_capture: stopped before any model turn: %s" % exc, file=sys.stderr)
        return 2
    except agy_home.AgyAuthUnreachable as exc:
        print("agy_capture: %s" % exc, file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2, sort_keys=True) if args.json else render(result))
    return 0 if clean(result) else 1


if __name__ == "__main__":
    sys.exit(main())

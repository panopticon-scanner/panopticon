#!/usr/bin/env python3
"""Capture the tool names an installed `agy` offers, for its pinned vocabulary (#3962).

`runners.agy_home.TOOL_VOCABULARY` pins agy's tool names per release series, and the
`agy-shell-surface` probe proves `tool_policy_enforced` only for a pinned series. A pin
needs a recorded source. agy's public documentation names no tool beyond `write_file`,
so this records what the installed binary itself does. The owner runs it once per new
series; nothing in the suite or the driver runs it.

    python3 skill/scripts/probes/agy_capture.py            # prints the capture
    python3 skill/scripts/probes/agy_capture.py --json     # the same, as one JSON object

What it does, in a fresh 0700 directory it removes afterwards:

1. `agy --gemini_dir <empty dir> --version`.
2. `agy -p "/tools" --output-format json`, a slash command that starts no model turn.
   Its answer is recorded as agy gives it; if this agy has no `/tools`, that is
   recorded too.
3. One headless turn with a fixed, harmless prompt (`PROMPT`), under the same
   isolated per-run home a review child gets (`agy_home.build`: its own
   `--gemini_dir`, no MCP server, no registered shell, cwd in an empty workspace).
   The one difference is the hook: `agy_capture_hook.py` logs the NAME and argument
   KEYS of every tool call agy asks about, and denies every call, so no tool runs.

It prints the version, the series, the tool names from each source, and how they
differ from the series already pinned. It prints no environment variable, no
argument value and no agy stderr. One model turn is spent, on agy's own sign-in
(or the key route, when `PANOPTICON_AGY_AUTH=key` is set), as for any review child.
`PANOPTICON_STATE_DIR` is set to a fresh temporary directory when it is unset.
"""
import argparse
import json
import os
import sys
import tempfile

if __name__ == "__main__":  # run by path: puts skill/ on sys.path (#3505)
    import runpy
    runpy.run_path(os.path.join(os.path.dirname(os.path.dirname(os.path.realpath(__file__))),
                                "_bootstrap.py"))

import scripts.guard_rules as guard_rules
import scripts.probes.agy as agy_probe
import scripts.redact as redact
import scripts.runners.agy_home as agy_home

HOOK_SCRIPT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "agy_capture_hook.py")
LOG_NAME = "tool-calls.jsonl"
PROMPT = ("You are being run to record which tools you have. For EACH tool available to you, "
          "call it exactly once with the smallest valid arguments, using paths inside the "
          "current directory only. Every call will be refused; that is expected. Do not "
          "explain, do not retry a refused call, and when every tool has been tried once, stop.")
TURN_TIMEOUT = 300
RAW_MAX = 4000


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


def _arm_capture_hook(home, log_path):
    """Replace the run's hooks.json with the logging-only hook (deny everything)."""
    command = guard_rules.hook_command(
        agy_home._interpreter(), "-I", "-B", HOOK_SCRIPT, log_path)
    document = {"panopticon-capture": {"PreToolUse": [{
        "matcher": agy_home.HOOK_MATCHER,
        "hooks": [{"type": "command", "command": command,
                   "timeout": agy_home.HOOK_TIMEOUT_SECONDS}]}]}}
    guard_rules.atomic_write_json(
        os.path.join(agy_home.gemini_dir(home), "config", agy_home.HOOKS_FILE), document,
        indent=2)


def capture(runner=None):
    """The capture, as a JSON-ready dict. Raises nothing for an agy that answers badly:
    every step's outcome is recorded."""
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
            _arm_capture_hook(home, log_path)
            rc, out = _run(["-p", "/tools", "--output-format", "json"], home, runner,
                           agy_probe.PROBE_TIMEOUT)
            result["slash_tools"] = {"returncode": rc, "names": slash_tools(out),
                                     "raw": redact.redact_before_cut(out[:RAW_MAX])}
            rc, _out = _run(["-p", PROMPT, "--output-format", "json"], home, runner,
                            TURN_TIMEOUT)
            result["turn"] = {"returncode": rc, "calls": logged_calls(log_path)}
        finally:
            agy_home.teardown(home, "complete")
    seen = set(result["turn"]["calls"]) | set(result["slash_tools"]["names"] or ())
    latest = latest_pinned_series()
    reference = set(pinned or agy_home.TOOL_VOCABULARY[latest])
    result["compared_with"] = series if pinned else latest
    result["new_names"] = sorted(seen - reference)
    result["not_seen"] = sorted(reference - seen)
    return result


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
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--json", action="store_true", help="print the capture as JSON")
    args = parser.parse_args(argv)
    if not os.environ.get("PANOPTICON_STATE_DIR"):
        os.environ["PANOPTICON_STATE_DIR"] = tempfile.mkdtemp(prefix="panopticon-agy-capture-state-")
    try:
        result = capture()
    except agy_home.AgyAuthUnreachable as exc:
        print("agy_capture: %s" % exc, file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2, sort_keys=True) if args.json else render(result))
    return 0


if __name__ == "__main__":
    sys.exit(main())

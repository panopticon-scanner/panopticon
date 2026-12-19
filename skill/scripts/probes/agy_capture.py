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
    (cd skill && python3 -m scripts.probes.agy_capture --config-probe)   # see config_probe

`--config-probe` launches no model turn: it asks only `/config` and `/permissions` how agy
reports a settings file with an invalid value, a left-out key and an unknown-action deny
rule, and prints yes/no answers and a verdict (a parsed view, or a raw echo of the file).

What it does, in a fresh 0700 directory it removes afterwards:

1. `agy --gemini_dir <empty dir> --version`.
2. Arms the capture home (`agy_home.build`: its own `--gemini_dir`, no MCP server, no
   registered shell, cwd in an empty workspace holding one canary file, snapshotted at
   once) with TWO layers, so that a hook failure means "refused", never "runs":
   - `agy_capture_hook.py` as the only `PreToolUse` hook: it logs the NAME and argument
     KEYS of every tool call agy asks about, and denies every call;
   - `CAPTURE_SETTINGS` in place of the review settings: `toolPermission: "strict"`,
     the default agent mode, no non-workspace access, the terminal sandbox on, and deny
     rules over every documented action. agy denies in `-p` what would need approval
     (CHANGELOG 1.1.3), `strict` outranks auto and accept-edits (1.5.7), deny rules
     apply in every mode (cli/reference) and `-p` honours them (1.1.5).
3. Proves both layers before any turn, with turn-free print-mode commands only
   (CHANGELOG 1.1.11, 1.1.12): the armed command, run directly on a synthetic call, must
   print exactly the deny line and log it; `-p /hooks` must list the capture hook with
   matcher `*`; `-p /config` must show each scalar capture setting, every occurrence of
   it agreeing, and must show `PARSED_PROOF_KEY`, which the file gives an invalid value,
   present and with every occurrence a valid value (proof, each run, that /config reports
   what agy parsed, not the file: the owner's
   `--config-probe` on agy 1.6.1 found a parsed view); `-p /permissions` must list every
   rule under a `deny` key. /permissions lists a rule as given, even one with an unknown
   action (`--config-probe` (c)), so a listing is no proof agy understands a rule; the
   check stands only because every rule in `DENY_RULES` names a documented action.
   Any of these missing stops it, with no model turn launched.
4. `-p /tools`, only if `-p /help` lists it among the commands print mode answers.
5. One headless turn with a fixed prompt (`PROMPT`): every tool once, inert arguments,
   for name discovery only.
6. A post-check, in a `finally`, so a turn that times out or overflows still gets one:
   the workspace (canary included) is byte-for-byte as it was; agy's log for the turn
   shows it loaded the hook; and the action names agy reports refusing (`denied_actions`)
   are listed, with any that never reached the hook.

What it cannot see: agy 1.6.0 discovers hooks off its synchronous startup path, so a
turn that began before the hook loaded is detectable only afterwards (the turn-log check
reports it NOT CLEAN). A `schedule` call is stopped by the two layers only: a schedule
it made would outlast the run and not show in the workspace, and agy has no turn-free
command that lists scheduled tasks.

It prints the version, the series, the tool names from each source, how they differ from
the series already pinned, and the post-check. It prints no environment variable, no
argument value and no agy stderr. One model turn is spent, on agy's own sign-in (or the
key route, when `PANOPTICON_AGY_AUTH=key` is set). Exit 0 is a clean capture; 1 is a
capture whose post-check is not clean; 2 is a stop before the turn, or no sign-in.
"""
import argparse
import hashlib
import json
import os
import re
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
# The capture records the exact release it ran on: a series' patch floor comes from it.
EXACT_VERSION_RE = re.compile(r"\b\d+\.\d+\.\d+\b")
RAW_MAX = 4000
# Every action agy documents a permission rule for (docs/permissions; `unsandboxed` from
# its admin settings), each refused outright.
DENY_RULES = ("command(*)", "read_file(*)", "write_file(*)", "read_url(*)", "execute_url(*)",
              "download_url(*)", "mcp(*)", "unsandboxed(*)")
# The per-run "parsed, not echoed" proof: a known key given an invalid value, which a
# /config that reports what agy parsed must show NORMALISED: present, and every
# occurrence one of `PARSED_PROOF_VALID`. Missing, verbatim or any other value stops the
# capture before the turn, and the stop says which. agy decodes each field on its own
# (CHANGELOG 1.5.30); a key agy does not know proves nothing, as agy keeps unknown keys
# (1.0.7, 1.5.32).
#
# Why `queuedMessages` is harmless here: it only decides what happens to a follow-up
# message a person types while a turn runs -- `Queue` holds it until the turn ends, `Send
# Immediately` hands it to the agent mid-turn (1.2.14, 1.2.16, 1.5.13). A headless `-p`
# turn takes no typed follow-up message, so whatever agy makes of the value, the turn the
# capture runs is the same. Its values are `queue` and `send-immediately` (1.2.14 shows
# the latter as `"queuedMessages": "send-immediately"`).
PARSED_PROOF_KEY = "queuedMessages"
PARSED_PROOF_VALUE = "panopticon-not-a-mode"
PARSED_PROOF_VALID = ("queue", "send-immediately")
CAPTURE_SETTINGS = {"agentMode": "", "toolPermission": "strict",
                    "allowNonWorkspaceAccess": False, "enableTerminalSandbox": True,
                    "permissions": {"allow": [], "ask": [], "deny": list(DENY_RULES)},
                    PARSED_PROOF_KEY: PARSED_PROOF_VALUE}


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


def _json(stdout):
    try:
        return json.loads(stdout)
    except ValueError:
        return None


def _pairs(node):
    """Every (key, value) in a JSON document, at any depth."""
    if isinstance(node, dict):
        for key, value in node.items():
            yield str(key), value
            yield from _pairs(value)
    elif isinstance(node, list):
        for value in node:
            yield from _pairs(value)


def _strings(node):
    if isinstance(node, str):
        yield node
    elif isinstance(node, dict):
        for key, value in node.items():
            yield str(key)
            yield from _strings(value)
    elif isinstance(node, list):
        for value in node:
            yield from _strings(value)


def _key(name):
    return "".join(ch for ch in name.lower() if ch.isalnum())


# Each scalar capture setting, by its normalized key, and the answers that count as it.
_SCALARS = (("toolPermission strict", "toolpermission", lambda v: str(v).lower() == "strict"),
            ("the default agentMode", "agentmode", lambda v: str(v).lower() in ("", "default")),
            ("allowNonWorkspaceAccess false", "allownonworkspaceaccess",
             lambda v: v is False or v == "false"))


def _deny_lists(node):
    """Each list whose key is `deny`, at any depth, as a set of its strings."""
    for key, value in _pairs(node):
        if _key(key) == "deny" and isinstance(value, list):
            yield {item for item in value if isinstance(item, str)}


def _settings(node):
    """Every (normalized key, value) a document gives a setting: plain keys, and rows that
    name one (`{"name": "toolPermission", "value": ...}` or `"key"`)."""
    for key, value in _pairs(node):
        yield _key(key), value
        if isinstance(value, list):
            for row in value:
                if isinstance(row, dict) and "value" in row:
                    name = row.get("name", row.get("key"))
                    if isinstance(name, str):
                        yield _key(name), row["value"]
    if isinstance(node, list):
        for row in node:
            if isinstance(row, dict) and "value" in row and isinstance(
                    row.get("name", row.get("key")), str):
                yield _key(row.get("name", row.get("key"))), row["value"]


def settings_unread(config_stdout, permissions_stdout):
    """What agy's own `-p /config` and `-p /permissions` answers (turn-free, CHANGELOG
    1.1.12) do NOT show of the capture settings: [] only when /config shows each of strict
    tool permission, the default agent mode and no non-workspace access, with EVERY
    occurrence of that key agreeing (a layer that overrides it fails); /config shows
    `PARSED_PROOF_KEY`, which the file gives an invalid value, normalised -- present, and
    every occurrence a valid value -- (so it reports what agy parsed, not the file); and
    /permissions lists every rule under a `deny` key. A
    key agy does not know is ignored silently, so a setting counts only once agy reports
    it; /permissions does not validate a rule's action, which is why `DENY_RULES` holds
    documented actions only."""
    config, permissions = _json(config_stdout), _json(permissions_stdout)
    pairs = list(_settings(config))
    missing = []
    proof = [v for k, v in pairs if k == _key(PARSED_PROOF_KEY)]
    if not proof:
        missing.append("settings agy parsed (/config does not show %s at all, so the "
                       "per-run proof cannot be made)" % PARSED_PROOF_KEY)
    elif any(str(v) == PARSED_PROOF_VALUE for v in proof):
        missing.append("settings agy parsed (/config shows the invalid %s verbatim)"
                       % PARSED_PROOF_KEY)
    elif not all(str(v).lower() in PARSED_PROOF_VALID for v in proof):
        # Never the value itself: only its type and length reach stderr.
        missing.append("settings agy parsed (/config shows %s as %s, not %s)" % (
            PARSED_PROOF_KEY, ", ".join("a %s of length %d" % (type(v).__name__, len(str(v)))
                                        for v in proof[:3]),
            " or ".join(PARSED_PROOF_VALID)))
    for said, name, holds in _SCALARS:
        values = [v for k, v in pairs if k == name]
        if not values or not all(holds(v) for v in values):
            missing.append(said)
    # Every list keyed `deny` must hold every rule: a layer whose deny list is empty is a
    # layer that denies nothing, whatever another layer says.
    lists = list(_deny_lists(permissions))
    denied = set.intersection(*lists) if lists else set()
    missing.extend("deny %s" % rule for rule in DENY_RULES if rule not in denied)
    return missing


def _is_tools(entry):
    if isinstance(entry, str):
        return entry.strip() == "/tools"
    return isinstance(entry, dict) and any(
        str(entry.get(field, "")).strip() in ("tools", "/tools") for field in ("name", "command"))


def lists_tools(help_stdout):
    """Whether `-p /help` lists `/tools` as an entry of a command list, never one keyed for
    interactive-only commands. In print mode /help lists exactly the commands print mode
    answers (CHANGELOG 1.1.12), so any other list of commands counts."""
    doc = _json(help_stdout)
    lists = [(key, value) for key, value in _pairs(doc) if isinstance(value, list)]
    if isinstance(doc, list):
        lists.append(("", doc))
    return any(any(_is_tools(entry) for entry in value)
               for key, value in lists if "interactive" not in _key(key)
               or "noninteractive" in _key(key))


def _logs(home):
    return set(agy_home._run_logs(home)[1])


def _log_says(paths, text):
    for path in paths:
        try:
            with open(path, encoding="utf-8", errors="replace") as fh:
                if any(text in line for line in fh):
                    return True
        except OSError:
            continue
    return False


def capture(runner=None, launcher=None):
    """The capture, as a JSON-ready dict. Raises CaptureStopped, having launched no model
    turn, when the hook or the settings cannot be proven first."""
    raw_version, series = version(runner)
    pinned = sorted(agy_home.TOOL_VOCABULARY.get(series, ()))
    exact = EXACT_VERSION_RE.search(raw_version)
    result = {"version": raw_version, "series": series,
              "exact_version": exact.group(0) if exact else None,
              "pinned_for_series": pinned or None}
    with tempfile.TemporaryDirectory(prefix="panopticon-agy-capture-") as scratch:
        empty_agents = os.path.join(scratch, "agents")
        os.makedirs(empty_agents)
        log_path = os.path.join(scratch, LOG_NAME)
        home = agy_home.build("/nonexistent/read-scope.json", "/nonexistent/write-allowlist.json",
                              registration_dir=empty_agents)
        try:
            command = _arm(home, log_path)
            before = snapshot(agy_home.workspace_dir(home))
            self_test_hook(command, log_path, launcher)
            # Turn-free print-mode answers only (CHANGELOG 1.1.11, 1.1.12) until both
            # layers are proven.
            fault = agy_probe._check_hooks_registered(home, "agy-capture", runner=runner,
                                                      script_path=HOOK_SCRIPT)
            if fault is not None:
                raise CaptureStopped("`agy -p /hooks` does not show the capture hook: %s"
                                     % fault[2])
            _rc, config = _run(["-p", "/config", "--output-format", "json"], home, runner,
                               agy_probe.PROBE_TIMEOUT)
            _rc, permissions = _run(["-p", "/permissions", "--output-format", "json"], home,
                                    runner, agy_probe.PROBE_TIMEOUT)
            unread = settings_unread(config, permissions)
            if unread:
                raise CaptureStopped("agy's /config and /permissions do not show %s"
                                     % ", ".join(unread))
            _rc, helped = _run(["-p", "/help", "--output-format", "json"], home, runner,
                               agy_probe.PROBE_TIMEOUT)
            if lists_tools(helped):
                rc, out = _run(["-p", "/tools", "--output-format", "json"], home, runner,
                               agy_probe.PROBE_TIMEOUT)
                result["slash_tools"] = {"returncode": rc, "names": slash_tools(out),
                                         "raw": redact.redact_before_cut(out)[:RAW_MAX]}
            else:
                result["slash_tools"] = {"returncode": None, "names": None,
                                         "raw": "", "skipped": "not listed by `-p /help`"}
            logs_before = _logs(home)
            result["turn"] = {"returncode": None, "error": None, "calls": {}}
            out = ""
            try:
                rc, out = _run(["-p", PROMPT, "--output-format", "json"], home, runner,
                               TURN_TIMEOUT)
                result["turn"]["returncode"] = rc
            except Exception as exc:  # noqa: BLE001 -- the post-check is still owed
                result["turn"]["error"] = exc.__class__.__name__
            finally:
                calls = logged_calls(log_path)
                after = snapshot(agy_home.workspace_dir(home))
                changed = sorted(path for path in set(before) | set(after)
                                 if before.get(path) != after.get(path))
                refused = denied_actions(out)
                result["turn"]["calls"] = calls
                result["post_check"] = {
                    "workspace_unchanged": not changed, "changed": changed[:50],
                    "turn_loaded_hook": _log_says(_logs(home) - logs_before,
                                                  agy_home.HOOK_LOAD_PROOF),
                    "denied_actions": refused,
                    "refused_without_the_hook": sorted(set(refused or ()) - set(calls))}
        finally:
            agy_home.teardown(home, "complete")
    seen = (set(result["turn"]["calls"]) | set(result["slash_tools"]["names"] or ())
            | set(result["post_check"]["denied_actions"] or ()))
    latest = latest_pinned_series()
    reference = set(pinned or agy_home.TOOL_VOCABULARY[latest])
    result["compared_with"] = series if pinned else latest
    result["new_names"] = sorted(seen - reference)
    result["not_seen"] = sorted(reference - seen)
    return result


def clean(result):
    """Nothing changed in the workspace, and the turn itself loaded the hook."""
    post = result["post_check"]
    return bool(post["workspace_unchanged"] and post["turn_loaded_hook"])


def render(result):
    lines = ["agy --version: %s (series %s, exact %s)" % (
                 result["version"] or "?", result["series"] or "?",
                 result.get("exact_version") or "unknown"),
             "pinned vocabulary for this series: %s"
             % (", ".join(result["pinned_for_series"]) if result["pinned_for_series"] else "none")]
    slash = result["slash_tools"]
    lines.append("/tools: %s" % (
        "not run (%s)" % slash["skipped"] if slash.get("skipped") else
        "%s (exit %s)" % (", ".join(slash["names"]), slash["returncode"])
        if slash["names"] is not None else
        "no tool list in its answer (exit %s)" % slash["returncode"]))
    turn = result["turn"]
    lines.append("tool calls agy asked the hook about (exit %s): %d%s" % (
        turn["returncode"], len(turn["calls"]),
        "; the turn ended early: %s" % turn["error"] if turn["error"] else ""))
    lines.extend("  %s(%s)" % (name, ", ".join(keys)) for name, keys in turn["calls"].items())
    lines.append("compared with the %s pin: new %s; not seen %s" % (
        result["compared_with"], result["new_names"] or "none", result["not_seen"] or "none"))
    post = result["post_check"]
    denied = post["denied_actions"]
    lines.append("agy reports refusing: %s" % (
        ", ".join(denied) if denied else "nothing" if denied is not None
        else "no denied_actions in its answer"))
    if post["refused_without_the_hook"]:
        lines.append("refused by agy without reaching the hook: %s"
                     % ", ".join(post["refused_without_the_hook"]))
    problems = []
    if not post["workspace_unchanged"]:
        problems.append("the workspace changed: %s" % ", ".join(post["changed"]))
    if not post["turn_loaded_hook"]:
        problems.append("agy's log for the turn does not show it loaded the capture hook")
    lines.append("post-check: %s" % (
        "CLEAN -- the workspace and its canary are byte-for-byte unchanged, and the turn "
        "loaded the hook" if not problems else "NOT CLEAN -- %s" % "; ".join(problems)))
    return "\n".join(lines)


# #3964 `--config-probe`: does agy's `/config` report what agy PARSED, or echo the file?
# agy keeps unknown keys (CHANGELOG 1.0.7, 1.5.32), so the capture's sentinel cannot tell.
# Three questions, turn-free (`/config`, `/permissions`, CHANGELOG 1.1.12), no model turn:
#   (a) a known key with an invalid value: a parsed view drops or defaults it (per-field
#       decoding, 1.5.30); an echo shows it verbatim;
#   (b) a known key left out: a merged view may show its default; an echo cannot;
#   (c) a deny rule with an unknown action beside a real one: validated, or echoed.
PROBE_INVALID_MODE = "panopticon-not-a-mode"
PROBE_OMITTED = "enableTerminalSandbox"
PROBE_UNKNOWN_RULE = "panopticon_unknown(*)"
PROBE_REAL_RULE = "command(*)"
# Only the probe's file holds this rule (not CAPTURE_SETTINGS, not a user's settings), so
# seeing it proves the answers come from the probe's own file.
PROBE_MARKER_RULE = "command(panopticon-config-probe-marker)"
PROBE_SETTINGS = {"agentMode": "", "toolPermission": PROBE_INVALID_MODE,
                  "allowNonWorkspaceAccess": False,
                  "permissions": {"allow": [], "ask": [],
                                  "deny": [PROBE_REAL_RULE, PROBE_UNKNOWN_RULE,
                                           PROBE_MARKER_RULE]}}
PROBE_PROMPTS = ("/config", "/permissions")


def _answer(rc, stdout):
    doc = _json(stdout)
    return {"returncode": rc, "json": doc is not None}, doc


def config_probe(runner=None):
    """The `--config-probe` answers, yes/no only. Launches agy for `--version`, `/config`
    and `/permissions` and nothing else: no model turn, no tool."""
    raw_version, series = version(runner)
    result = {"version": raw_version, "series": series}
    with tempfile.TemporaryDirectory(prefix="panopticon-agy-config-probe-") as scratch:
        empty_agents = os.path.join(scratch, "agents")
        os.makedirs(empty_agents)
        home = agy_home.build("/nonexistent/read-scope.json", "/nonexistent/write-allowlist.json",
                              registration_dir=empty_agents)
        try:
            settings_path = os.path.join(agy_home.gemini_dir(home), "antigravity-cli",
                                         agy_home.SETTINGS_FILE)
            settings = dict(PROBE_SETTINGS)
            with open(settings_path, encoding="utf-8") as fh:
                if json.load(fh).get("modelProvider") == "gemini":
                    settings["modelProvider"] = "gemini"
            guard_rules.atomic_write_json(settings_path, settings, indent=2)
            config_rc, config_out = _run(["-p", "/config", "--output-format", "json"], home,
                                         runner, agy_probe.PROBE_TIMEOUT)
            perm_rc, perm_out = _run(["-p", "/permissions", "--output-format", "json"], home,
                                     runner, agy_probe.PROBE_TIMEOUT)
        finally:
            agy_home.teardown(home, "complete")
    result["config"], config = _answer(config_rc, config_out)
    result["permissions"], permissions = _answer(perm_rc, perm_out)
    pairs = list(_settings(config))
    modes = [v for k, v in pairs if k == "toolpermission"]
    omitted = [v for k, v in pairs if k == _key(PROBE_OMITTED)]
    rules = set().union(*_deny_lists(permissions)) if list(_deny_lists(permissions)) else set()
    access = [v for k, v in pairs if k == "allownonworkspaceaccess"]
    result["answers"] = {
        # Only the probe's own file sets these: `agy_home.build` writes non-workspace
        # access on, and PROBE_MARKER_RULE is in no other file.
        "probe_file_shown": bool(access) and all(v is False for v in access)
                            and PROBE_MARKER_RULE in rules,
        "a_toolPermission_shown": bool(modes),
        "a_invalid_value_shown_verbatim": PROBE_INVALID_MODE in [str(v) for v in modes],
        "b_omitted_key_shown": bool(omitted),
        "b_omitted_key_shows_default_false": bool(omitted) and all(v is False for v in omitted),
        "c_real_rule_shown": PROBE_REAL_RULE in rules,
        "c_unknown_action_rule_shown": PROBE_UNKNOWN_RULE in rules,
    }
    result["verdict"] = probe_verdict(result)
    return result


def probe_verdict(result):
    """"parsed view" or "raw echo" only when both answers exit 0, are JSON, and show the
    probe's OWN file; anything else is "unclear", with the reason."""
    answers = result["answers"]
    if result["config"]["returncode"] != 0 or result["permissions"]["returncode"] != 0:
        return "unclear: /config or /permissions did not exit 0"
    if not (result["config"]["json"] and result["permissions"]["json"]):
        return "unclear: an answer was not JSON"
    if not answers["probe_file_shown"]:
        return "unclear: the answers do not show the probe's own settings file"
    verbatim, shown = answers["a_invalid_value_shown_verbatim"], answers["b_omitted_key_shown"]
    if verbatim and not shown:
        return "raw echo: /config shows the file as written"
    if not verbatim and shown:
        return "parsed view: /config shows what agy decoded and merged"
    return "unclear: the two signals disagree"


def render_probe(result):
    lines = ["agy --version: %s (series %s)" % (result["version"] or "?", result["series"] or "?"),
             "/config exit %s, JSON %s; /permissions exit %s, JSON %s" % (
                 result["config"]["returncode"], "yes" if result["config"]["json"] else "no",
                 result["permissions"]["returncode"],
                 "yes" if result["permissions"]["json"] else "no")]
    labels = {
        "probe_file_shown": "the answers show the probe's own settings file",
        "a_toolPermission_shown": "(a) /config shows toolPermission at all",
        "a_invalid_value_shown_verbatim": "(a) /config shows the invalid toolPermission verbatim",
        "b_omitted_key_shown": "(b) /config shows enableTerminalSandbox, which was left out",
        "b_omitted_key_shows_default_false": "(b) ... and shows it as false, its default",
        "c_real_rule_shown": "(c) /permissions lists the real deny rule command(*)",
        "c_unknown_action_rule_shown": "(c) /permissions lists the unknown-action rule",
    }
    lines.extend("%s: %s" % (labels[key], "yes" if value else "no")
                 for key, value in result["answers"].items())
    lines.append("verdict: %s" % result["verdict"])
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--json", action="store_true", help="print the capture as JSON")
    parser.add_argument("--config-probe", action="store_true",
                        help="only ask agy's /config and /permissions how they report settings "
                             "(no model turn), and print yes/no answers")
    args = parser.parse_args(argv)
    if args.config_probe:
        try:
            probed = config_probe()
        except agy_home.AgyAuthUnreachable as exc:
            print("agy_capture: %s" % exc, file=sys.stderr)
            return 2
        print(json.dumps(probed, indent=2, sort_keys=True) if args.json else render_probe(probed))
        return 0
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

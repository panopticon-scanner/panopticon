#!/usr/bin/env python3
"""Logging-only `agy` PreToolUse hook for `agy_capture` (#3962).

agy runs it for every tool call (`"matcher": "*"`). It appends ONE line to the log
named on its argv: the tool's name and the NAMES of its argument keys, never their
values. Then it DENIES the call, so no tool the model asks for ever runs: the capture
reads nothing, writes nothing but this log, and reaches nothing.

    <python> -I -B agy_capture_hook.py <log path>

Every failure still prints a deny and exits 0 (fail-closed), as `agy_guard_hook.py`
does. Stdlib only: `-I` gives it no repository on `sys.path`.
"""
import json
import sys

DENY = {"decision": "deny",
        "reason": "panopticon tool-name capture (#3962): every tool call is denied"}
NAME_MAX = 200
KEYS_MAX = 50


def record(payload):
    """The line to log for one payload, or None when it names no tool."""
    call = payload.get("toolCall") if isinstance(payload, dict) else None
    if not isinstance(call, dict):
        return None
    name = call.get("name")
    if not isinstance(name, str) or not name:
        return None
    args = call.get("args")
    if not isinstance(args, dict):
        args = call.get("arguments")
    keys = sorted(str(key)[:NAME_MAX] for key in args)[:KEYS_MAX] if isinstance(args, dict) else []
    return json.dumps({"name": name[:NAME_MAX], "arg_keys": keys}, sort_keys=True)


def main(argv=None, stdin=None, stdout=None):
    argv = sys.argv[1:] if argv is None else argv
    stdin = sys.stdin if stdin is None else stdin
    stdout = sys.stdout if stdout is None else stdout
    try:
        line = record(json.loads(stdin.read()))
        if line is not None and len(argv) == 1:
            with open(argv[0], "a", encoding="utf-8") as fh:
                fh.write(line + "\n")
    except Exception:  # noqa: BLE001 -- the answer is a deny whatever happened
        pass
    stdout.write(json.dumps(DENY) + "\n")
    stdout.flush()
    return 0


if __name__ == "__main__":
    sys.exit(main())

"""The Claude Code version the guards need, checked once and held to (#3982).

The guards' entries carry `onFailure: block`, which Claude Code honours from
2.1.295. What an older build does with that key inside a hook entry is
undocumented: if it dropped the entry, the guard would be silently absent. So a
Claude host whose version is below the floor, or cannot be read, is refused.

Three things hold that refusal in place:

- The check runs on the version `app_trace` recorded for the binary this run
  resolved -- read from that file's real path -- and it runs in `run_probes`
  BEFORE any probe, so a Claude below the floor is never launched at all, not
  even by a canary (`host_probes.run_probes`). The posture step checks the
  recorded artifact again (`host_posture._guard_floor_refusal`).
- A passing check PINS that real path (`pin`), for this process.
- Every `claude` launch after that is held to the pin
  (`runners.children.ChildProcesses.launch`), whether it names the bare command
  or a path to it, as the `--help` probes do: it runs the pinned file itself,
  and refuses if `claude` now resolves to a different one -- a binary swapped
  between the check and the launch is never run.
"""
import os
import re

# The oldest Claude Code that honours `onFailure: block` (guard_rules.ON_FAILURE).
MIN_CLAUDE = (2, 1, 295)
BINARY = "claude"

REFUSAL = (
    "refusing to run: the guards need Claude Code %s or later to refuse when they fail; "
    "the claude this run would launch (%s) %s. Upgrade Claude Code and run again.")

# The WHOLE version token: digits.digits.digits, then whitespace or the end. A
# prerelease ("2.1.295-rc.1"), a glued suffix ("2.1.295garbled") or anything else
# is not a release this floor can place, so it reads as unreadable and refuses.
_VERSION = re.compile(r"\s*v?(\d+)\.(\d+)\.(\d+)(?=\s|\Z)")

# {bare command name: the real path its version was checked on}, for this process.
_PINNED: dict[str, str] = {}


class FloorRefused(RuntimeError):
    """A Claude host below the floor, or with no readable version: nothing launches."""


def covers(host):
    """True for the one host the floor applies to: the guards' `onFailure` entries
    are Claude Code's."""
    return host == BINARY


def floor_text():
    return ".".join(map(str, MIN_CLAUDE))


def claude_version(text):
    """`(major, minor, patch)` from the first line `claude --version` printed, or None."""
    m = _VERSION.match(text) if isinstance(text, str) else None
    return tuple(int(g) for g in m.groups()) if m else None


def _record(apps):
    """The first well-formed `claude` record in `apps`, or {}."""
    rows = [a for a in apps if isinstance(a, dict) and a.get("name") == BINARY] \
        if isinstance(apps, list) else []
    return rows[0] if rows else {}


def refusal(host, apps):
    """The refusal for `host` given its `app_trace` records, or None.

    Only a Claude host is checked. No record of the binary, a version that is
    not a whole release token, and a release below `MIN_CLAUDE` all refuse."""
    if not covers(host):
        return None
    row = _record(apps)
    shown = row.get("path") or BINARY
    version = claude_version(row.get("version"))
    if version is None:
        why = row.get("reason") or "printed no version this run can read"
        return REFUSAL % (floor_text(), shown, "has no readable version (%s)" % why)
    if version < MIN_CLAUDE:
        return REFUSAL % (floor_text(), shown, "is %s" % ".".join(map(str, version)))
    return None


def check(host, apps):
    """Refuse (`FloorRefused`) or pin: the one call `run_probes` makes before any
    probe. A passing Claude check pins the real path its version was read from."""
    why = refusal(host, apps)
    if why:
        _PINNED.pop(BINARY, None)
        raise FloorRefused(why)
    if covers(host):
        path = _record(apps).get("path")
        if isinstance(path, str) and os.path.isabs(path):
            _PINNED[BINARY] = os.path.realpath(path)


def pinned(command):
    """The checked real path for `command` -- `claude`, or any path to a file of that
    name -- or None when nothing was pinned (another binary, or no check in this
    process)."""
    return _PINNED.get(BINARY) if os.path.basename(command) == BINARY else None


def held_to_pin(command, resolved_path):
    """The path a launch of `command` must run: the pin, when there is one.

    Raises `FloorRefused` when `command` now resolves to a different real file
    than the one whose version was checked."""
    pin = pinned(command)
    if pin is None:
        return resolved_path
    if os.path.realpath(resolved_path) != pin:
        raise FloorRefused(
            "refusing to launch %s: it now resolves to %s, not %s, whose version was "
            "checked against the guard floor" % (command, os.path.realpath(resolved_path), pin))
    return pin


def reset():
    """Forget the pin. `run_probes` does before it traces the binary again, so a
    Claude upgraded during a long loop is checked and re-pinned, not refused."""
    _PINNED.clear()

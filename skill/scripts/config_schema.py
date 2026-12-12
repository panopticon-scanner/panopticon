"""The `settings:` trust classes and the ratchet (#1681 Plan 2, spec §4).

The root config is TARGET-AUTHORED and read before dispatch, so a key under
`settings:` is worth exactly what its CLASS says it is worth:

  grain     -- how the review is CUT (sizes, fixtures). Honoured when
               well-typed; the two size knobs are clamped to a band, because
               `max_per_group: 100000` collapses the whole matrix into one
               unreadable cell and `max_groups: 1` collapses it the other way.
  gate      -- how the review JUDGES (security mode, gate threshold, report
               severity floor, scanners, verify cap). Honoured
               only when the value is at least as strict as panopticon's own
               default: a target may tighten its own review, never loosen it.
  operator  -- per-invocation choices belonging to the person RUNNING the
               review (allow_unenforced, egress/online, host,
               the scope selectors, the loop's bounds). Refused on
               sight: disclosed, ignored, counted.

The command line wins in both directions and is never clamped. A refused
line changes nothing about posture -- `tool_policy_enforced` is not refuted
by a config key -- but the refusal is visible in `meta.config`, in the run
manifest and on the terminal summary.

Pure: three stdlib imports, nothing from the tree, no file I/O except the
run-artifact reader at the bottom, so any module may import it. The config
FILENAMES live in `repo_config.py` and are never spelled here
(tests/test_repo_config_literals.py).
"""
from typing import Any
import json
import math
import os
from collections import namedtuple

from scripts import redact

GRAIN_KEYS = ("include_fixtures", "max_groups", "max_per_group")
GATE_KEYS = ("fail_on", "max_verify", "security", "severity", "tools")
# Every per-invocation flag of `driver run` / `driver loop`, plus the two
# egress names a future spec may introduce. Enumerated rather than inferred:
# tests/test_config_schema.py walks the real parser and fails on a dest that
# is in neither this tuple nor the two above, so a new flag cannot land
# unclassified (spec §4).
# `discard_batch` (#1912) sits here with `reset` for the same reason, and the
# reason is sharper for it: both are one-shot destructive choices the person at
# the terminal makes about a run folder -- never part of a resume -- and this
# table is what stops the REVIEWED TREE from
# making one of them. A target that could set `discard_batch: 1` under
# `settings:` would be asking the driver to throw away a batch record of its
# own review, which is precisely the acceptance only an operator may give.
# `progress` (#2108) changes what the terminal shows, never what the run does.
# `base`, `pr`, `scope_changed`, `gate_scope` and `diff_context` are the delta review's
# flags (#3736). The driver still parses them, to refuse each by name, so each still has
# a class here; in a committed config the last two are RETIRED_KEYS, read before any class.
OPERATOR_ONLY_KEYS = (
    "allow_target_build", "allow_unenforced", "base", "concurrency",
    "diff_context", "discard_batch", "egress", "entry_timeout", "gate_scope", "host",
    "max_budget_usd", "max_iterations", "max_turns", "mode", "no_tools",
    "online", "pr", "progress", "reset", "scope_changed", "scope_dir", "scope_file",
    "scope_files", "scope_group", "session_dir", "setup", "target",
)
# #3736: settings of the delta review, which was removed in 5.5. A committed config that
# still spells one is not broken by it and is not refused: the key is read, ignored, and
# disclosed as ignored, with this one sentence. Silence would let a repository believe
# its `gate_scope: all` still widened a gate.
RETIRED_KEYS = ("diff_context", "gate_scope")
RETIRED_NOTICE = ("ignored since 5.5: delta review was removed (#3736), and every audit is "
                  "whole-repository")
CLASS_OF = dict([(k, "grain") for k in GRAIN_KEYS]
                + [(k, "gate") for k in GATE_KEYS]
                + [(k, "operator") for k in OPERATOR_ONLY_KEYS])

# Grain, but TOP-LEVEL rather than under `settings:` (groups_schema.
# parse_exclude_paths owns it). Named so the refusal for `settings:
# exclude_paths:` can say where the key really goes.
TOP_LEVEL_GRAIN = ("exclude_paths",)

INT_KEYS = ("max_groups", "max_per_group", "max_verify")
BOOL_KEYS = ("include_fixtures", "tools")
# #3673: the one spelling of "no gate", on the command line and in a committed config. It is a
# VALUE, never the absence of one: with no `--fail-on` anywhere the gate is DEFAULT_FAIL_ON.
FAIL_ON_OFF = "off"
DEFAULT_FAIL_ON = "critical"
# Why a committed `fail_on: off` is refused, in the words every surface shows (#3673). The
# config is written by the repository under review, and a target may tighten its own review,
# never loosen it: so this is the ratchet's ordinary refusal, said loudly.
GATE_OFF_REFUSED = ("the repository's own config asked to turn the gate off; REFUSED: the gate "
                    "stays at %s. Only the operator's `--fail-on %s` disables it"
                    % (DEFAULT_FAIL_ON.upper(), FAIL_ON_OFF))
FAIL_ON_CHOICES = ("critical", "high", "medium", "low", FAIL_ON_OFF)

ENUM_KEYS = {"fail_on": FAIL_ON_CHOICES,
             "security": ("standard", "redteam"),
             "severity": ("all", "critical", "high", "medium")}

# Ruling 6b: the bands. 48 is `discovery.DEFAULT_MAX_PER_GROUP`, the engine's
# own cap; 8 / 4 / 64 are the owner's other three bounds. A CLI value is NOT
# clamped -- the operator may cut the matrix however they like.
CLAMPS = {"max_per_group": (8, 48), "max_groups": (4, 64)}

# The ratchet's DIRECTION, weakest first. Written down rather than inferred,
# because "stricter" points a different way for each key: a LOWER `fail_on`
# threshold fails on more findings, a HIGHER `severity` floor reports fewer,
# and `tools: false` removes an input from every panel.
STRICTNESS = {
    "fail_on": (FAIL_ON_OFF, "critical", "high", "medium", "low"),
    "security": ("standard", "redteam"),
    "severity": ("critical", "high", "medium", "all"),
    "tools": (False, True),
}

# What the ratchet measures against: panopticon's OWN default for each gate
# key, verified in the tree at Plan 2's baseline.
#   fail_on     critical -- the gate when no `--fail-on` is given anywhere
#                        (#3673, owner ruling 2026-11-15; it was None, gate OFF).
#                        `off` is the weakest state, so a committed `off` is a
#                        loosening like any other and is refused.
#   severity    all   -- synthesize.build_parser's default.
#   security    standard -- phases/runio._DEFAULTS.
#   tools       True  -- the parser's default is None, but only
#                        `flags["tools"] is False` skips the scan
#                        (phases/tools.py), so "tools run" IS the default.
#   max_verify  None = UNCAPPED, i.e. verify every queued finding
#                        (evidence.build_verify_queue cuts nothing on None).
#                        Uncapped is the strictest setting there is, which is
#                        why a committed max_verify is refused: see the spec's
#                        2026-09-18 Amendments note, finding 1.
DEFAULTS = {"fail_on": DEFAULT_FAIL_ON, "max_verify": None,
            "security": "standard", "severity": "all", "tools": True}

# Why a refusal is a refusal, for the two keys whose default is ALREADY the
# strictest value there is. `null` and `all` read as the permissive end to
# anyone who has not memorised the table above -- "loosens the built-in
# default `null`" is the one refusal sentence an operator cannot act on
# without a gloss (fix round 2, M8).
DEFAULT_RATIONALE = {"max_verify": "uncapped verifies more",
                     "severity": "every severity is reported"}

_SCALARS = (str, int, float, bool, type(None))

# What a RECORD of a target-authored value may cost. `settings:` is written by
# the repository under review, and every string in it is copied into
# run-manifest.json (`config_requested` / `config_refused` /
# `config_disclosures`), into `meta.config` and onto the terminal. YAML
# anchors amplify past repo_config's source cap -- one 50 KB scalar aliased
# 2000 times is a 73 KB file that expands to a 300 MB record -- so the parse
# boundary, the one place that decides what is worth recording, bounds it:
#   MAX_RECORDED_CHARS  every recorded string (a key name, a scalar value, and
#                       the disclosure line that quotes either) is cut to this
#                       many characters, with a trailing ellipsis when it was
#                       cut. A bound, not a validator: the value is still
#                       classified and type-checked in full.
#   MAX_SETTINGS_KEYS   how many keys of the mapping are looked at AT ALL, in
#                       DOCUMENT order -- a target's real settings sit at the
#                       top of its file, so a sorted cut would be the one that
#                       drops them. The rest are one disclosure line, not one
#                       refusal each: the whole point is to stop counting.
# A non-string scalar needs no bound -- an int or a bool records as itself --
# except the one float shape that is not JSON at all; see parse_settings.
MAX_RECORDED_CHARS = 200
MAX_SETTINGS_KEYS = 32
# What an INTEGER value may weigh. A YAML int has no width, and past 2**53 it
# is not a number this pipeline can carry: `float()` -- which the ratchet's
# `_rank` runs to compare `max_verify` against its baseline -- raises
# OverflowError somewhere past 1e308, and CPython 3.11 refuses int->str past
# `sys.get_int_max_str_digits()`. A 400-digit committed `max_verify:` crashed
# `driver run` out of `_resolve_config` before any reviewer was dispatched
# (final review F1), so magnitude is bounded where every other shape rule
# lives: at the type layer, as a refusal.
MAX_INT_BITS = 53
_ELLIPSIS = "\u2026"

Parsed = namedtuple("Parsed", "requested typed refused disclosures")
EMPTY_PARSED = Parsed({}, {}, [], [])


def _bounded(text):
    """`text` cut to MAX_RECORDED_CHARS, with an ellipsis when it was cut.

    A text that is cut is redacted whole first (`redact.redact_diagnostic`). It is a
    committed config's key or value, recorded for the report, and the report's own
    redaction runs after this cut: a credential the cut split is a fragment to it.
    One that fits is returned as it is, and is redacted whole there."""
    return (text if len(text) <= MAX_RECORDED_CHARS
            else redact.redact_diagnostic(text, MAX_RECORDED_CHARS) + _ELLIPSIS)


def _oversized(value):
    """True for an int (never a bool) past MAX_INT_BITS -- see the constant."""
    return (isinstance(value, int) and not isinstance(value, bool)
            and value.bit_length() > MAX_INT_BITS)


def _text(value, render=str):
    """`str(value)` -- or `repr(value)` -- minus the one road either renderer
    raises on: CPython 3.11+ caps int->str at `sys.get_int_max_str_digits()`
    (4300) and raises ValueError past it. Only an int can reach that road, so
    the fallback can describe the number that could not be spelled. This
    module records whatever the file spelled, and never fails doing it."""
    try:
        return render(value)
    except ValueError:
        return "<integer of %d bits>" % value.bit_length()


def _recorded(value):
    """A value on its way into `requested` or a refusal: bounded if it is a
    string or an oversized int (which records as its bounded decimal form,
    the same escape a non-finite float takes), unchanged otherwise -- an
    in-range int or a bool is its own bound."""
    if isinstance(value, str):
        return _bounded(value)
    if _oversized(value):
        return _bounded(_text(value))
    return value


def _refusal(key, value, reason):
    return {"key": _bounded(str(key)), "value": _recorded(value), "reason": reason}


def _fmt(value):
    if isinstance(value, bool):
        return "true" if value else "false"
    return "null" if value is None else _bounded(_text(value))


def _line(key, value, tail):
    """The one disclosure sentence shape (spec §4): the target asked for X,
    and here is what happened to it. Bounds both halves it quotes, so a line
    is safe to print and to record however long the file's own spelling was."""
    return "target config asked for `%s: %s`; %s" % (_bounded(str(key)), _fmt(value), tail)


def _typed(key, value):
    """(ok, normalised, why) for a value of a KNOWN key.

    A bool is not an int here and an int is not a bool: `max_verify: true`
    is a typo, not a 1, and `tools: 1` is a typo, not True. Enum values are
    matched case-insensitively and normalised to lower case, the same
    `type=str.lower` synthesize's own parser applies.
    """
    if key in INT_KEYS:
        if isinstance(value, int) and not isinstance(value, bool) and value >= 1:
            # Magnitude is a TYPE property here: a value the rest of the
            # pipeline cannot represent is the wrong shape, whatever its sign.
            return ((False, None, "value is out of range") if _oversized(value)
                    else (True, value, ""))
        return False, None, "expected a positive integer"
    if key in BOOL_KEYS:
        if isinstance(value, bool):
            return True, value, ""
        return False, None, "expected true or false"
    allowed = ENUM_KEYS[key]
    if key == "fail_on" and value is False:
        # #3673: YAML reads a bare `off` as the boolean false. It is the natural way to write
        # this value, and a request to turn the gate off must reach the ratchet AS one, not
        # be turned away as a typo with the loud refusal never said.
        return True, FAIL_ON_OFF, ""
    if isinstance(value, str) and value.strip().lower() in allowed:
        return True, value.strip().lower(), ""
    return False, None, "expected one of %s" % ", ".join(allowed)


def parse_settings(doc):
    """Classify and type-check a config document's `settings:` mapping.

    No clamp, no ratchet, no CLI: this layer answers only "which keys did the
    file spell, and are their values the right shape". `resolve_settings`
    decides what a well-typed value is worth. Nothing raises -- a hostile
    section is REFUSED, key by key, never fatal.
    """
    requested: dict[str, Any] = {}
    typed: dict[str, Any] = {}
    refused: list[dict[str, Any]] = []
    disclosures: list[str] = []
    raw = (doc or {}).get("settings")
    if raw is None:
        return Parsed(requested, typed, refused, disclosures)
    if not isinstance(raw, dict):
        return Parsed(requested, typed,
                      [_refusal("settings", None, "settings must be a mapping")],
                      ["target config's `settings:` is not a mapping; "
                       + "the whole section is refused"])
    keys = list(raw)
    ignored = len(keys) - MAX_SETTINGS_KEYS
    if ignored > 0:
        # The cut is by DOCUMENT order; the loop below still reports in name
        # order, so what a run discloses does not depend on dict iteration.
        keys = keys[:MAX_SETTINGS_KEYS]
        disclosures.append("target config: %d more settings keys ignored"
                           % ignored)
    # `_text`, not `str`/`repr`: a key is target-authored too, and BOTH the
    # sort and the recording render it. A >4300-digit integer key made the
    # renderers themselves raise, out of the one function whose promise is
    # that a hostile section is refused key by key and never fatal.
    for key in sorted(keys, key=_text):
        full = key if isinstance(key, str) else _text(key, repr)
        name = _bounded(full)           # `full` classifies, `name` is recorded
        value = raw[key]
        scalar = isinstance(value, _SCALARS)
        # A non-finite float is refused BEFORE it can be recorded as a float:
        # json.dump's default allow_nan=True writes a bare NaN / Infinity,
        # which Python reads back and no other reader of run-manifest.json
        # accepts. Its bounded string form is recorded instead, so the refusal
        # still says what the file asked for. Checked ahead of the class
        # lookup because an UNKNOWN key records its value just the same.
        if isinstance(value, float) and not math.isfinite(value):
            shown = _fmt(value)
            requested[name] = shown
            refused.append(_refusal(name, shown, "value is not a finite number"))
            disclosures.append(_line(name, shown,
                                     "refused (value is not a finite number)"))
            continue
        if full in RETIRED_KEYS:
            # #3736: before any class. Whatever the value, the key does nothing now.
            shown = _recorded(value) if scalar else None
            if scalar:
                requested[name] = shown
            disclosures.append(_line(name, shown, RETIRED_NOTICE))
            continue
        klass = CLASS_OF.get(full)
        # The unknown-key branch (and its TOP_LEVEL_GRAIN hint) is checked
        # BEFORE the scalar check: `exclude_paths` is spelled at the wrong
        # level regardless of what shape its value takes, and the hint that
        # says so must fire even when the value is a list, not just when it
        # happens to be a scalar.
        if klass is None:
            hint = (" -- `exclude_paths` is a TOP-LEVEL key, not a settings key"
                    if full in TOP_LEVEL_GRAIN else "")
            shown = _recorded(value) if scalar else None
            if scalar:
                requested[name] = shown
            refused.append(_refusal(name, shown, "unknown key" + hint))
            disclosures.append(_line(name, shown, "refused (unknown key%s)" % hint))
            continue
        if not scalar:
            refused.append(_refusal(name, None, "value is not a scalar"))
            disclosures.append(_line(name, None, "refused (a settings value must be a scalar)"))
            continue
        requested[name] = _recorded(value)
        if klass == "operator":
            refused.append(_refusal(name, value, "operator-only key"))
            disclosures.append(_line(
                name, value, "refused (operator-only: it is the choice of the "
                             "person running the review, not of the repository "
                             "being reviewed)"))
            continue
        ok, normalised, why = _typed(full, value)
        if not ok:
            refused.append(_refusal(name, value, why))
            disclosures.append(_line(name, value, "refused (%s)" % why))
            continue
        typed[name] = normalised
    return Parsed(requested, typed, refused, disclosures)


Settings = namedtuple("Settings", "effective requested refused clamped disclosures")
EMPTY = Settings({}, {}, [], [], [])


def _rank(key, value):
    """How strict `value` is for `key`, as a number: higher is stricter.

    `max_verify` is the numeric one, and its None means UNCAPPED -- verify
    every queued finding -- which is stricter than any finite cap, hence the
    infinity. A value outside its key's vocabulary ranks below everything,
    which cannot happen for a parsed value and keeps the comparison total.
    """
    if key == "max_verify":
        if value is None:
            return float("inf")
        # `_typed` already refuses a value `float()` would choke on, so this
        # is the second lock on the same door: the ranking must stay TOTAL,
        # because a raise here escapes `resolve_settings` and ends the run.
        try:
            return float(value)
        except (OverflowError, ValueError, TypeError):
            return -1.0
    order = STRICTNESS[key]
    return float(order.index(value)) if value in order else -1.0


def resolve_settings(cli, parsed, defaults=None):
    """What the FILE contributes to this run, after the CLI, the clamp and
    the ratchet (spec §4, ruling 6).

    `cli` maps a classified key to the value the command line gave, or None
    where it gave none. `effective` holds only the keys the file actually
    supplies: a key the operator named on the command line is the OPERATOR's,
    in both directions, so the file's value for it is set aside and disclosed
    rather than compared. Callers compose each run value as
    `cli value if not None else resolved.effective.get(key)`.

    `defaults` exists for the tests and for the day a built-in default moves;
    production always passes None and gets DEFAULTS.
    """
    defaults = DEFAULTS if defaults is None else dict(DEFAULTS, **defaults)
    cli = cli or {}
    effective, clamped = {}, []
    refused = [dict(r) for r in parsed.refused]
    disclosures = list(parsed.disclosures)
    for key in sorted(parsed.typed):
        value = parsed.typed[key]
        if cli.get(key) is not None:
            disclosures.append(_line(key, value, "the command line's `%s` wins"
                                     % _fmt(cli[key])))
            continue
        if key in CLAMPS:
            low, high = CLAMPS[key]
            bounded = min(max(value, low), high)
            if bounded != value:
                clamped.append({"key": key, "requested": value, "effective": bounded})
                disclosures.append(_line(key, value, "clamped to %d (the band is %d-%d)"
                                         % (bounded, low, high)))
            effective[key] = bounded
            continue
        if CLASS_OF[key] == "gate":
            base = defaults.get(key)
            if value == base:
                # A no-op leaves NO OPINION behind (final review F4). It used
                # to land in `effective`, and `effective` is what the run
                # composes its flags and its `security_mode` from -- so a run
                # created with `--security redteam` whose target later
                # committed `security: standard` was refused on the next
                # resume as flag drift, "use --reset to start over", while
                # this very line said nothing changes. The file asked for
                # what panopticon already does; that is disclosed and done.
                disclosures.append(_line(
                    key, value, "it is already the built-in default; nothing changes"))
            elif _rank(key, value) >= _rank(key, base):
                effective[key] = value
            else:
                why = DEFAULT_RATIONALE.get(key)
                reason = ("loosens the built-in default `%s`%s"
                          % (_fmt(base), " (%s)" % why if why else ""))
                if key == "fail_on" and value == FAIL_ON_OFF:
                    reason = GATE_OFF_REFUSED
                refused.append(_refusal(key, value, reason))
                disclosures.append(_line(key, value, "refused (%s)" % reason))
            continue
        effective[key] = value          # grain, no band (include_fixtures)
    return Settings(effective, dict(parsed.requested), refused, clamped, disclosures)


RESOLUTION_NAME = "config-resolution.json"
RESOLUTION_SCHEMA_VERSION = 1


def resolution_document(manifest):
    """The run-folder artifact, built from the manifest's `config_*` blocks.

    The manifest is the single source: it is written once, at run start, so a
    resumed run reports what the config said WHEN THE RUN BEGAN rather than
    what it says now -- the same rule the flags follow.
    """
    m = manifest or {}
    return {"schema_version": RESOLUTION_SCHEMA_VERSION,
            "requested": dict(m.get("config_requested") or {}),
            "effective": dict(m.get("config_effective") or {}),
            "refused": [dict(r) for r in (m.get("config_refused") or [])
                        if isinstance(r, dict)],
            "clamped": [dict(c) for c in (m.get("config_clamped") or [])
                        if isinstance(c, dict)],
            "disclosures": [s for s in (m.get("config_disclosures") or [])
                            if isinstance(s, str)]}


def load_resolution(run_dir):
    """`{requested, effective, refused, clamped, disclosures}` off
    `<run_dir>/config-resolution.json`, or the empty block.

    Fail-closed on the artifact boundary -- absent (a direct `synthesize.py`
    invocation never had a driver to write one), unreadable, not an object,
    or a block of the wrong outer shape. The driver is the sole writer and
    `parse_settings` already bounds every recorded key, value and list before
    the manifest is written, so repeating that schema here would only create
    a second definition that can drift. "Nothing asked for" and "nobody
    looked" read the same here on purpose: both are honestly empty.
    """
    blank: dict[str, Any] = {"requested": {}, "effective": {}, "refused": [], "clamped": [],
             "disclosures": []}
    try:
        with open(os.path.join(run_dir or ".", RESOLUTION_NAME), encoding="utf-8") as fh:
            body = json.load(fh)
    except (OSError, ValueError):
        return blank
    if not isinstance(body, dict):
        return blank
    out = dict(blank)
    for key in ("requested", "effective"):
        raw = body.get(key)
        if isinstance(raw, dict):
            out[key] = raw
    for key in ("refused", "clamped"):
        raw = body.get(key)
        if isinstance(raw, list) and all(isinstance(row, dict) for row in raw):
            out[key] = raw
    disclosures = body.get("disclosures")
    if isinstance(disclosures, list) and all(isinstance(row, str) for row in disclosures):
        out["disclosures"] = disclosures
    return out


# #3673: an OFF gate is LOUD. There is one way to it, the operator's `--fail-on off`, and the
# terminal summary, the JSON summary and the HTML report each say so in these words.
GATE_OFF_SOURCE = "--fail-on %s" % FAIL_ON_OFF
GATE_OFF_NOTICE = ("GATE DISABLED BY OPERATOR (`%s`): no finding can fail this run. Gate OFF is "
                   "not a PASS" % GATE_OFF_SOURCE)
GATE_OFF_REFUSED_NOTICE = "GATE-OFF REQUEST REFUSED: " + GATE_OFF_REFUSED


def gate_disabled(gate):
    """`summary.gate_disabled`: None while the gate is armed, and who switched it off when it
    is OFF. Read off the verdict itself, so the disclosure cannot be missing from an OFF run."""
    if gate != "OFF":
        return None
    return {"disabled_by_operator": True, "source": GATE_OFF_SOURCE}


def gate_notices(summary, config):
    """The loud lines a report owes about its gate being off, or asked off: [] for every run
    whose gate is armed and unchallenged, so tightening says nothing."""
    notices = []
    if isinstance(summary, dict) and summary.get("gate") == "OFF":
        notices.append(GATE_OFF_NOTICE)
    if gate_off_refused(config):
        notices.append(GATE_OFF_REFUSED_NOTICE)
    return notices


def gate_off_refused(config):
    """Did this run refuse a committed `fail_on: off`? Read off a `meta.config` block (or the
    resolution it is copied from), by the refusal's own reason."""
    refused = config.get("refused") if isinstance(config, dict) else None
    return any(isinstance(row, dict) and row.get("key") == "fail_on"
               and row.get("reason") == GATE_OFF_REFUSED
               for row in (refused if isinstance(refused, list) else ()))

"""One launch that proves an advertised output-schema flag's SHAPE (#1732).

`probes/common.probe_cli_flags` reads `<cli> --help` and answers whether the
flag is ADVERTISED. That is a read of the flag's NAME, and run 14 proved a
name is not a contract: `claude --help` advertises `--json-schema`, the driver
handed it the schema's PATH, the CLI wants its TEXT, and every `return_json`
entry of every checkpoint exited 1 in ~120 ms with no envelope. The
tool-verify round's 103 entries were launched three times over -- 309
launches, ~35 minutes -- while the host-capabilities line said "5 of 5
capabilities proven", because the one thing nobody had measured was whether
the argv the driver builds is an argv the CLI accepts.

So: one real launch per run, through the family's own `run_entry`, with the
family's real argv. It is driven from `loop_batch.prove_output_schema_shape`,
inside `orchestrate.loop`, on the first batch that carries a schema-stamped
entry -- AFTER `Guards.arm`, so the launch is confined by this run's real read
scope and write allowlist exactly as a cell is, and the settings file the
family's argv names has been written. Establishing it at posture time instead
would mean one unconfined turn in the reviewed tree per run, before anything
is armed. It is one bounded turn with the schema a production review cell
hands that family: Codex's largest strict projection (#3241), or Claude's
published role schema (#3394).

NOT a capability probe, and deliberately not in `host_probes.PROBE_IDS`: it
returns no `(state, by, detail)` triple, maps to no capability and gates
nothing. Its verdict is written BESIDE `capabilities`, inside the
`cli_flags.output_schema` row the `--help` read already owns -- the same
reason that row lives there, namely that a CLI upgraded mid-run must not read
as posture drift.

`unmeasured` is the answer to every question this probe could not ask, and it
changes nothing: entries are stamped exactly as they were. Only `refuted`
moves anything, and what it moves is a fall-back to the state that existed
before the flag did -- a reply in fenced JSON, which the persist layer has
always validated against the role's receipt schema.
"""
import os
import re
import time

import scripts.hosts as hosts
import scripts.redact as redact
import scripts.runners.base as runners_base
import scripts.runners.outage as outage
import scripts.runners.schema as runners_schema
import scripts._version as version


# The entry id this probe launches under. RESERVED
# (docs/FAMILY-PR-GUARDRAILS.md): it is not a dispatch entry, it is never in
# a request, it is never ledgered, and a family that saw it would be seeing
# this probe.
PROBE_ENTRY_ID = "probe-output-schema"
# The schema it names, published under `skill/reference/` so
# `runners.schema.published_schema` admits it -- the containment rule for the
# one argv value a target could otherwise choose applies to this launch
# exactly as it applies to a real one.
PROBE_SCHEMA = "probe-output-schema.json"
PROBE_PROMPT = 'Reply with the JSON object {"ok": true} and nothing else.'
# #3241/#3394: the once-per-run launch proves the review schema PRODUCTION
# hands this family, not only the toy schema that established whether the flag
# takes a path. The exact empty-findings answer is valid under both the strict
# Codex projection and Claude's broad role schema and costs no finding tokens;
# what is being measured is provider acceptance of their real combinators.
PRODUCTION_PROBE_PROMPT = (
    'Reply with exactly this JSON object and nothing else: '
    '{"schema_version":1,"findings":[],"_panopticon":'
    '{"run_id":"probe","role":"domain_panel","domain":"COD","group":"probe"}}'
)
# #3954: the same answer for the targeted review projection, which requires the echo.
# #3961: that projection is pinned to the list it is handed, and the proof's is
# `persist.PROBE_TARGETS`, so the answer echoes exactly that list.
PRODUCTION_TARGETED_PROBE_PROMPT = (
    'Reply with exactly this JSON object and nothing else: '
    '{"schema_version":1,"findings":[],"targeted_review":["probe.c"],"_panopticon":'
    '{"run_id":"probe","role":"domain_panel","domain":"SEC","group":"probe"}}'
)
# One turn and thirty seconds. The measurement is about the ARGV: a CLI that
# accepted it has said so by the time it starts its first turn, and a model
# that wants longer than this has already answered the question.
PROBE_MAX_TURNS = 1
PROBE_ENTRY_TIMEOUT = 30
# Under this, a non-zero exit with nothing to show for it is the CLI refusing
# its own argv rather than an entry failing. Run 14's refusals took ~120 ms;
# two seconds is an order of magnitude above that and an order of magnitude
# below the cheapest real launch.
SHAPE_PROOF_REFUTE_MS = 2000
# The one substring every family puts in a timeout message (`claude -p timed
# out after 30s`, `codex timed out after 30s`, `kimi -p timed out after 30s`).
# A timeout says nothing about the argv, and `RunResult` carries no structured
# reason, so this is where the three spellings are recognised; a family that
# words it differently degrades to a `proven` reading of a 30-second failure,
# which is the harmless direction (it stamps entries exactly as today).
_TIMED_OUT = "timed out"
# Likewise for the suite's structural refusal. `runners/kimi.py` re-raises it,
# while `claude` and `codex` fold every exception into a failed result's
# message (spec 4.4: `run_entry` never raises) -- so it arrives both as a type
# and as a name inside a string, and both mean "no measurement was made".
_REFUSED = runners_base.LaunchRefused.__name__
# "this attribute was not there" -- distinct from a real None.
_UNSET = object()


# #3958: the provider's own word that it refused the schema. Codex relays the API error
# on a `turn.failed`/`error` JSONL event -- as an object, or as the API body's JSON text
# inside its message -- so a launch that "failed with a structured event" may be exactly
# the refusal the probe exists to catch.
SCHEMA_REFUSAL_CODE = "invalid_json_schema"
_SCHEMA_REFUSAL_DEPTH = 4


def _schema_refusal(host_error, depth=0):
    """Whether the host's structured error says the provider refused the schema."""
    if depth > _SCHEMA_REFUSAL_DEPTH:
        return False
    if isinstance(host_error, str):
        return SCHEMA_REFUSAL_CODE in host_error
    if isinstance(host_error, dict):
        if host_error.get("code") == SCHEMA_REFUSAL_CODE:
            return True
        return any(_schema_refusal(host_error.get(key), depth + 1)
                   for key in ("error", "message", "code"))
    return False


# #3972: the CLI's OWN refusal of the schema on its argv, before any provider sees it.
# agy 1.6.1 checks `--json-schema` against a metaschema and exits 1 in ~70 ms with
# `Error: invalid --json-schema: ...` on stderr and no JSON envelope.
#
# Provenance, not a phrase: a refusal counts only as a line of the CLI's own stderr that
# BEGINS, at column 0, with the refusal (optionally after `Error:`/`error:`), case-blind,
# with the flag name ending there (whitespace, `:`, `=` or end of line: never
# `--json-schema-file`). Only lines that START within the first `_CLI_REFUSAL_SCAN`
# characters are read, and each whole, so the window never cuts a token. A reply, an
# agent's quotation, an indented quote of an earlier diagnostic, or a mention inside a
# line is not the CLI refusing this launch.
_CLI_REFUSAL_LINE = re.compile(r"(?:error:\s*)?invalid --json-schema(?=[\s:=]|$)",
                               re.IGNORECASE)
_CLI_REFUSAL_SCAN = 4096


def _lines_starting_in_window(text):
    """Each whole line of `text` whose first character lies within the scan window."""
    position = 0
    while position < _CLI_REFUSAL_SCAN and position <= len(text):
        end = text.find("\n", position)
        yield (text[position:] if end < 0 else text[position:end]).rstrip("\r")
        if end < 0:
            return
        position = end + 1


def _cli_schema_refusal(text):
    """Whether a line of `text` (the CLI's stderr) begins with its schema-flag refusal."""
    if not isinstance(text, str):
        return False
    return any(_CLI_REFUSAL_LINE.match(line) for line in _lines_starting_in_window(text))


def _cli_stderr(result):
    """The one source that holds the CLI's own stderr, per family, or None.

    - agy and codex copy a no-envelope launch's WHOLE stderr into `host_error` and say
      so (`host_error_from_stderr`): that copy is authoritative, being the full text.
    - Every other family keeps only `stderr`, its first `STDERR_HEAD` characters.
    - Never `error`: a family builds it from the agent's reply (claude quotes its first
      200 characters) or from its own diagnostics, either of which can quote the phrase.
    Only for a launch with no reply, no structured error event and no envelope the family
    parsed (`envelope_parsed`, set by its parser whatever it then does with `text`): one
    that printed an envelope parsed its argv."""
    if getattr(result, "envelope_parsed", False) or getattr(result, "text", None):
        return None
    if getattr(result, "host_error_from_stderr", False):
        return getattr(result, "host_error", None)
    if getattr(result, "host_error", None) is not None:
        return None                     # a structured error event: an envelope
    return getattr(result, "stderr", None)


def _verdict(state, detail):
    return {hosts.SHAPE: state, hosts.SHAPE_DETAIL: detail}


def _spend(result):
    """What the probe cost, for `shape_detail` (ruling 5).

    Recorded HERE and in no ledger row: `Ledger.usage_document` counts every
    row as a launch of a cell, so a row for this would put a phantom entry in
    `usage.json` and in the report's cost table. The spend still has to be
    visible, so it goes in the sentence.
    """
    usage = getattr(result, "usage", None) or {}
    cost = getattr(result, "cost_usd", None)
    parts = ["%s %s" % (value, name) for name, value in sorted(usage.items()) if value]
    if cost is not None:
        parts.append("$%s" % cost)
    return "; cost: %s" % ", ".join(parts) if parts else ""


def probe_entry(template, run_dir, *, schema=None, prompt=None):
    """The entry this probe launches: a real entry's BINDING, this probe's
    payload. None when the probe schema is not published.

    `template` is the first pending entry of the batch that carries a stamped
    `output_schema` -- so `agent`, `enforced`, `model` and (#3893) `effort` are
    copied off a cell this run is about to launch anyway. That is what makes
    the measurement a measurement: the probe goes out under the same registered
    shell, the same enforcement posture, the same model and the same effort a
    real entry will, through the same `command()`. Building a bare unenforced entry instead
    (the first cut of this) meant codex refused it for want of a model and a
    shell BEFORE ever reaching its CLI, so the one family besides claude whose
    runner takes the flag could never be measured at all.

    `out_file` is under the run folder and is deliberately NOT in the write
    allowlist `Guards.arm` just installed: a probe that wrote anything would
    be a probe with a side effect, and the guard denying it is the correct
    outcome rather than an accident. Nothing reads it, and nothing creates it.
    """
    schema = runners_schema.published_schema(
        schema or os.path.abspath(version.reference_path(PROBE_SCHEMA)))
    if schema is None:
        return None
    template = template if isinstance(template, dict) else {}
    return {"id": PROBE_ENTRY_ID, "prompt": prompt or PROBE_PROMPT,
            "delivery": "return_json", "output_schema": schema,
            "agent": template.get("agent"),
            "enforced": bool(template.get("enforced")),
            "model": template.get("model"),
            # Only where the template names one: a host whose entries carry no
            # `effort` gets no such key, as before.
            **({"effort": template["effort"]} if template.get("effort") else {}),
            "scope": template.get("scope"),
            "out_file": os.path.join(run_dir, PROBE_ENTRY_ID + ".json")}


def prove(host, runner, entry, env):
    """Launch `entry` once and answer `{shape, shape_detail}` -- never raise.

    THE RULE, in one place (ruling 3). "The CLI accepted the argv" is any of:

      * the launch came back ok; or
      * it failed carrying an envelope (`text`, or the host's own structured
        error event) -- it parsed its argv, started, and then failed for a
        reason of its own; or
      * outside Codex, it failed but took at least `SHAPE_PROOF_REFUTE_MS` --
        the existing family rule reads that as getting far enough to work.

    Codex can copy bare CLI stderr into `host_error` so outage classification
    still sees a pre-JSONL provider failure. That copy is not an envelope: a
    fast stderr-only failure refutes the argv, while a slower one is
    unmeasured. Only a reply or Codex's parsed JSONL error event proves a
    failed Codex launch. #3972: no family's stderr copy is an envelope (agy
    copies its stderr too, when stdout holds no JSON), and the CLI's own
    refusal of its schema flag (`CLI_SCHEMA_REFUSALS`) refutes the shape on
    any host, whatever the duration.

    Anything else that is an ENTRY-class failure refutes the shape. Everything
    the probe could not ask -- no flag, no published schema, a host-class
    failure (that is the host, not the argv), a timeout, a `LaunchRefused`, a
    failure that never reached the CLI at all -- is `unmeasured`, which blocks
    nothing and changes no stamping.

    `runner` is the loop's own, already prepared and already carrying this
    checkpoint's `roles`; `env` is `Guards.env_for(entry)`, the same three-key
    binding overlay a cell gets. The two per-launch bounds are set HERE and
    restored in `finally`, because they belong to this launch and not to the
    batch the loop is about to run: a probe that left `max_turns` at 1 would
    cap every cell of the run at one turn.
    """
    flag = tuple(getattr(runner, "OUTPUT_SCHEMA_FLAG", ()) or ())
    if not flag:
        return _verdict(hosts.SHAPE_UNMEASURED,
                        "host %r declares no output-schema flag, so there is no shape "
                        "to prove" % host)
    if not isinstance(entry, dict) or not entry.get("output_schema"):
        return _verdict(hosts.SHAPE_UNMEASURED,
                        "no published probe schema to put on a launch, so the flag "
                        "would not reach the argv at all")
    # Saved by ABSENCE as well as by value: a runner that inherits either
    # bound from its class must get its class attribute back, not an instance
    # attribute this probe invented.
    saved = {name: getattr(runner, name, _UNSET)
             for name in ("max_turns", "entry_timeout")}
    # Did the CLI really START? A family refuses an entry it cannot build an
    # argv for BEFORE it calls its launcher, and those refusals are instant
    # and entry-class -- indistinguishable, from the result alone, from the
    # CLI rejecting its own argv. They are measurements of THIS driver, not of
    # the CLI, so they must not refute anything. The launcher is the family's
    # own injected seam (`runner.runner`, what the suite swaps for a refusal),
    # so wrapping it observes the one fact that separates them. A family that
    # exposes no such attribute is unobservable and gets the plain rule.
    started, launcher = [], getattr(runner, "runner", None)

    def watched(*args, **kwargs):
        assert launcher is not None  # installed only when the runner exposes a launcher
        started.append(True)
        return launcher(*args, **kwargs)

    try:
        runner.max_turns, runner.entry_timeout = PROBE_MAX_TURNS, PROBE_ENTRY_TIMEOUT
        if launcher is not None:
            runner.runner = watched
        clock = time.monotonic()
        result = runner.run_entry(entry, env)
    except runners_base.LaunchRefused as exc:
        return _verdict(hosts.SHAPE_UNMEASURED, "no launch was made: %s" % exc)
    except Exception as exc:          # noqa: BLE001 -- spec 4.4 says this cannot happen
        return _verdict(hosts.SHAPE_UNMEASURED,
                        "the probe launch raised %s: %s" % (type(exc).__name__, exc))
    finally:
        if launcher is not None:
            runner.runner = launcher
        for name, value in saved.items():
            if value is _UNSET:
                runner.__dict__.pop(name, None)
            else:
                setattr(runner, name, value)
    duration_ms = int((time.monotonic() - clock) * 1000)
    error = redact.redact(getattr(result, "error", None) or "")
    if getattr(result, "ok", False):
        return _verdict(hosts.SHAPE_PROVEN,
                        "one `%s` launch was accepted by the CLI and answered in %d ms%s"
                        % (PROBE_ENTRY_ID, duration_ms, _spend(result)))
    structured = getattr(result, "host_error", None)
    if (structured is not None and not getattr(result, "host_error_from_stderr", False)
            and _schema_refusal(structured)):
        # Checked before the host-class and "an envelope means accepted" rules: the CLI
        # parsed its argv, and the provider then refused the very schema it carried.
        return _verdict(
            hosts.SHAPE_REFUTED,
            "one `%s` launch was refused by the provider for its schema (%s) after %d ms: %s"
            % (PROBE_ENTRY_ID, SCHEMA_REFUSAL_CODE, duration_ms, error))
    if getattr(result, "failure_class", None) == outage.HOST_FAILURE:
        return _verdict(hosts.SHAPE_UNMEASURED,
                        "the probe launch failed host-class (the host, not the argv): %s"
                        % error)
    if _TIMED_OUT in error:
        return _verdict(hosts.SHAPE_UNMEASURED,
                        "the probe launch timed out after %ss, which says nothing about "
                        "the argv" % PROBE_ENTRY_TIMEOUT)
    if _REFUSED in error:
        return _verdict(hosts.SHAPE_UNMEASURED, "no launch was made: %s" % error)
    if launcher is not None and not started:
        return _verdict(hosts.SHAPE_UNMEASURED,
                        "the CLI was never started -- host %r refused the probe entry "
                        "before building an argv: %s" % (host, error))
    if _cli_schema_refusal(_cli_stderr(result)):
        # #3972: the CLI itself refused the schema on its argv -- its own stderr line,
        # with no reply and no error event -- whatever the duration. Checked after the
        # host-class, timeout and refusal answers, which stay unmeasured.
        return _verdict(
            hosts.SHAPE_REFUTED,
            "one `%s` launch: the CLI refused the schema on its argv after %d ms: %s"
            % (PROBE_ENTRY_ID, duration_ms, error))
    stderr_only = bool(getattr(result, "host_error_from_stderr", False)
                       and not getattr(result, "text", None))
    if host == "codex" and stderr_only:
        diagnosis = (redact.redact(getattr(result, "stderr", None) or "")
                     [:runners_base.STDERR_HEAD] or "(nothing)")
        if duration_ms >= SHAPE_PROOF_REFUTE_MS:
            return _verdict(
                hosts.SHAPE_UNMEASURED,
                "one `%s` launch failed after %d ms with stderr only and no reply or "
                "structured error event, so argv acceptance was not measured: %s; "
                "stderr: %s" % (PROBE_ENTRY_ID, duration_ms, error, diagnosis))
        return _verdict(
            hosts.SHAPE_REFUTED,
            "one `%s` launch failed in %d ms with stderr only and no reply or "
            "structured error event: %s; stderr: %s"
            % (PROBE_ENTRY_ID, duration_ms, error, diagnosis))
    # #3972: a `host_error` the family COPIED from stderr is not an error event, on any
    # host: it is stderr. Only a reply or an error event the family parsed from its own
    # envelope says the CLI took its argv.
    # ...and outside codex, an envelope the family PARSED (`envelope_parsed`) is that
    # proof too, whatever its parser then did with `text` (claude clears it on a failed
    # run; agy leaves only the stderr copy beside a parsed ERROR envelope). Codex keeps
    # its narrower rule: only a reply or its parsed JSONL error event proves a failure.
    reply_or_error_event = (getattr(result, "text", None)
                            or (getattr(result, "host_error", None)
                                if not getattr(result, "host_error_from_stderr", False)
                                else None)
                            or (host != "codex" and getattr(result, "envelope_parsed", False)))
    if host == "codex" and not reply_or_error_event \
            and duration_ms >= SHAPE_PROOF_REFUTE_MS:
        return _verdict(
            hosts.SHAPE_UNMEASURED,
            "one `%s` launch failed after %d ms with no reply or structured error "
            "event, so argv acceptance was not measured: %s"
            % (PROBE_ENTRY_ID, duration_ms, error))
    if reply_or_error_event or (host != "codex"
                                and duration_ms >= SHAPE_PROOF_REFUTE_MS):
        return _verdict(hosts.SHAPE_PROVEN,
                        "one `%s` launch was accepted by the CLI, which then failed on "
                        "its own account after %d ms: %s%s"
                        % (PROBE_ENTRY_ID, duration_ms, error, _spend(result)))
    return _verdict(
        hosts.SHAPE_REFUTED,
        "one `%s` launch failed in %d ms with no envelope: %s; stderr: %s"
        % (PROBE_ENTRY_ID, duration_ms, error,
           redact.redact(getattr(result, "stderr", None) or "")[:runners_base.STDERR_HEAD]
           or "(nothing)"))

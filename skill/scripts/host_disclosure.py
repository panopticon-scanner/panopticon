"""How the verified posture is SAID -- spec 5.1's four surfaces, one voice.

This module formats; it never reads. `hosts.py` is I/O-free because it is the
registry; this is I/O-free because four callers in three processes render the
same facts and the only way to keep them saying the same thing is to give them
one place to say it from. Four hand-written copies of the wording rule would
drift within a release, and each surface's own test would keep passing while
they did -- which is the failure mode 5.1 exists to prevent, reproduced inside
the fix for it.

5.1's wording rule, verbatim: "name the capability, the host, the probe, and
the remedy. 'unenforced' alone is not a disclosure; it is a mood."
"""
import hashlib

from scripts import hosts

# The probe that records the operational CLI facts (D10 F1/N1); named here
# because `_output_schema_line` must say WHICH measurement it is reporting and
# this module may not import the probes package (it is I/O-free by design, and
# imports only the registry).
CLI_FLAGS_PROBE = "cli-flags"

ALL_PROVEN = ("all measured and PROVEN -- "
              "every control this run relies on was verified, not assumed")
NO_EVIDENCE = ("NO EVIDENCE -- nobody looked. Nothing this "
               "run reports about enforcement is verified (spec 5.1)")

# Owner ruling D1 (2026-09-15, spec 8.3 option 1): keep --host generic as the
# permanent ack-gated fallback and retire F5 (its planned deletion). Printed
# once per `driver run` / `driver setup` under --host generic. It is a
# posture notice, not a gate (spec 10): the run proceeds, ack-gated and
# disclosed exactly as before.
#
# Spec D4 first shipped this notice and said it would end "once every
# remaining host clears the retirement bar". That stopped being true at
# #1621 (before #3494 restored gemini as a 5/5 first-class host): with gemini
# out of the selectable set at the time, the bar was MET while generic was
# still the only path for any host whose family had not shipped a runner. D1
# settles it for good: this row is not going away, so the notice says what it
# is FOR rather than naming a trigger that already fired and changed nothing.
GENERIC_FALLBACK_NOTICE = (
    "driver: NOTICE: --host generic claims no capability, so every dispatch "
    "under it is unenforced and ack-gated. It is the permanent path for any "
    "host with no family runner; it is not going "
    "away (owner ruling D1, spec 8.3 option 1).")

# The remedy is the whole point of the line. A capability nobody can act on
# gets an honest "there is nothing to do yet" rather than an invented command.
_REMEDY = {
    hosts.TOOL_POLICY_ENFORCED:
        "run `python3 skill/scripts/dispatch.py --emit-host-agents %(host)s` "
        "and start a fresh session; if a reviewed tree ships its own "
        "panopticon-* agent files, remove them or re-run with --allow-unenforced",
    hosts.ARTIFACT_WRITE_GUARD:
        "ensure the host session's .claude/settings.local.json exists (pass "
        "--session-dir if the session runs outside the reviewed tree)",
    hosts.USAGE_LEDGER:
        "headless: put the %(host)s CLI on PATH and make the run folder writable "
        "so every launch's envelope can be ledgered; session: pass --session-dir "
        "naming the directory the %(host)s session runs in, so its transcript "
        "can be found",
    hosts.READ_SCOPE_CONFINED:
        "ensure the host session's .claude/settings.local.json exists and its "
        "transcript directory is readable (pass --session-dir if the session runs "
        "outside the reviewed tree): the read guard binds each subagent to its "
        "entry through the subagent's transcript, and arms in that settings file",
    hosts.MODEL_BINDING:
        "re-run `python3 skill/scripts/dispatch.py --emit-host-agents %(host)s` so "
        "every registered shell binds the model in skill/reference/model-profiles.yml, "
        "and unset any PANOPTICON_MODEL_* override -- an enforced dispatch binds the "
        "shell's model, never the override's",
}


# I-4: _REMEDY above is keyed by CAPABILITY, and its texts are Claude's --
# a settings file and a transcript directory. Rendered on a Codex run they
# named artefacts that host does not have, on one of 5.1's four mandatory
# surfaces, every time. A host whose answer differs records it here; anything
# absent falls through to the shared text, so a new host inherits the generic
# remedy rather than a silently wrong one.
_REMEDY_BY_HOST = {
    "codex": {
        # #3892: the shared text is Claude's here too. "Start a fresh session"
        # names nothing a headless Codex run has, and `--allow-unenforced` lets
        # no reviewer launch on a host that is enforced-only. Three things leave
        # this unproven on Codex and this line cannot tell which, so it says how
        # to tell: the shells first, then what the detail names.
        hosts.TOOL_POLICY_ENFORCED:
            "if a shell is missing, stale or damaged (`driver readiness` says "
            "which), run `python3 skill/scripts/dispatch.py --emit-host-agents "
            "codex`; with current shells, a tool or global the detail names as "
            "unexpected or missing means this Codex CLI's tool surface is not one "
            "this version has measured, and it needs a version that has; if the "
            "reviewed tree ships its own panopticon-* agent files, remove them. "
            "--allow-unenforced does not help a review run: Codex is "
            "enforced-only, so no reviewer launches while this is not proven",
        hosts.ARTIFACT_WRITE_GUARD:
            "run headless with the Codex CLI on PATH and freshly emitted shells so "
            "codex-write-surface-absent can inspect every role; remove or classify "
            "any newly exposed write-capable tool, global, import or MCP resource route",
        hosts.USAGE_LEDGER:
            "Codex reports tokens but no dollars or model identity; bound the "
            "run with --max-iterations / --entry-timeout",
        hosts.MODEL_BINDING:
            "Codex does not bind the model per entry; the registered shell's "
            "model is advisory -- set PANOPTICON_MODEL_<ROLE> to override",
        # Codex CLAIMS this one, so it is normally proven rather than
        # disclosed -- but when its probe answers unknown the generic text
        # would send the operator to Claude's settings file and transcript,
        # neither of which exists here. The primitive is the scope-bound MCP
        # read broker, and only a headless launch arms it.
        # #3892: this said "register the shells" outright. On Codex one
        # measurement answers this and the tool policy, so when both are
        # unproven the cause is the same one, and that line says how to tell
        # stale shells from a CLI whose surface is not known.
        hosts.READ_SCOPE_CONFINED:
            "Codex confines reads through its scope-bound MCP read broker, "
            "which only a headless launch arms: run `driver loop --host codex "
            "--mode headless` with registered shells (`python3 "
            "skill/scripts/dispatch.py --emit-host-agents codex` emits them) -- "
            "a parent session can override a child's native permissions, so "
            "session mode cannot prove it. If tool_policy_enforced is not proven "
            "either, one measurement failed for both and its line says what to do",
    },
}


def host_of(envelope):
    """The host the artifact was written for, or None if it is unreadable."""
    if not isinstance(envelope, dict):
        return None
    host = envelope.get("host")
    return host if isinstance(host, str) and host else None


def _capabilities(envelope):
    if not isinstance(envelope, dict):
        return None
    caps = envelope.get("capabilities")
    return caps if isinstance(caps, dict) else None


def remedy(capability, host):
    row = hosts.spec(host)
    if row is not None and row.registration_refusal and capability in row.claims:
        # #2214, a follow-up to #2232's COD-1638371699 fix: a relative
        # CODEX_HOME makes `row.registration_refusal` non-empty, and every
        # capability the row still CLAIMS is gated behind that same
        # registration -- so the emit command below is not a remedy for it,
        # it is the thing that refuses. Read the refusal from the row PR #2232
        # already recorded it on, rather than re-deriving it here.
        return row.registration_refusal
    override = _REMEDY_BY_HOST.get(host, {}).get(capability)
    text = override or _REMEDY.get(capability, "no remedy recorded for %s" % capability)
    return text % {"host": host or "this host"}


# What the line says INSTEAD of the probe and the detail when the row does not
# support the status being shown (#1597). It names the disagreement rather than
# the measurement: printing "probe write-guard-armed: round-trip denied" beside
# "is unknown" asserts two things that cannot both be true of one measurement,
# and the one the operator is entitled to is the masked state -- `hosts.posture`
# is the fail-closed answer every other surface renders.
_MASKED = ("the artifact's own state is %s, not the state this run reports; its "
           "probe and detail describe that other measurement and are not shown")
# The same suppression for a row that carries a measurement and NO state of its
# own. It is not a milder case: `posture()` answers `unknown` for it exactly as
# it does for a masked `proven`, so printing the measurement produced #1597's
# reported sentence verbatim -- and, on a row whose `by` is also absent, the
# worse "no probe ran: <what a probe found>".
_STATELESS = ("the artifact records %s but no state of its own, so nothing in "
              "it supports the state this run reports; it is not shown")
_SILENT = "no probe ran: no detail recorded"


def _recorded_state(recorded):
    """The row's own state, rendered for a disclosure line.

    NEVER the raw value. `state` is read off a file a hostile target can
    pre-commit and a foreign report can carry, so echoing it put an unbounded,
    attacker-chosen string on all four of 5.1's surfaces -- measured at 5408
    characters for a 5000-character state, the exact unreadability #1601 is
    fixing one commit away. Only this module's own three-token vocabulary is
    quoted; anything else is described, because the fact worth disclosing is
    that the artifact says something unreadable, not what it says.
    """
    return repr(recorded) if recorded in hosts.STATES else "unrecognised"


def _probe_clause(row, state):
    """What replaces `probe <by>: <detail>` for one capability's row.

    The rule is one-directional: the measurement prints ONLY when the row's own
    `state` is present AND equal to the status being shown. Everything else is
    a row that does not support the sentence it would be printed in.

    * Equal -> render it. A refuted row keeps `probe shadow-shell-scan: ...`,
      because REFUTED passes the claim mask untouched (hosts.posture, I5).
    * A DIFFERENT state -> `_MASKED`. The stale or `--compare`-fed artifact:
      `posture()` masks a PROVEN row for a capability the host does not claim,
      and normalises an unreadable state to UNKNOWN.
    * NO state but a probe or a detail -> `_STATELESS`. This was the hole the
      first pass left: `recorded is None` was read as silence and fell through
      to the measurement branch, so a row with `by`/`detail` and no `state`
      printed #1597's reported sentence unchanged. A fresh probe always writes
      `state` (`host_probes._row`), so this is the stale / foreign / truncated
      path -- which is the path this rule exists for.
    * NOTHING recorded at all -> `_SILENT`. An empty row claims nothing, and
      "nobody looked" is the honest reading of it rather than a contradiction.
    """
    recorded = row.get("state")
    if recorded == state:
        by = row.get("by")
        probe_clause = ("probe %s" % by) if by else "no probe ran"
        return "%s: %s" % (probe_clause, row.get("detail") or "no detail recorded")
    if recorded is None:
        held = [w for w, k in (("a probe", "by"), ("a detail", "detail")) if row.get(k)]
        return _STATELESS % (" and ".join(held),) if held else _SILENT
    return _MASKED % (_recorded_state(recorded),)


def unproven_rows(envelope):
    """THE selection: [(capability, masked state)] this envelope does not prove.

    Pure, and the ONLY place the `hosts.posture()` -> `hosts.unproven()` chain
    is written for disclosure (#1600). `lines()` renders it and
    `setup_preflight._check_host_shells` (5.1 surface 4) consumes it; before this
    existed, readiness wrote the same chain itself and then pulled each row's
    TEXT out of `lines()` by prefix match. Two derivations of one fact, and
    only one of them observable from the other: mutating `lines()` to emit a
    row per capability broke the cross-surface guard on the stderr and body
    surfaces and NOT on readiness -- 2 of 3, from a test written to catch
    exactly that.

    It returns the STATE beside the name rather than the bare name
    `hosts.unproven` gives, because that is the other half readiness was
    re-deriving: `refuted` is a fault an operator can clear and `unknown` is
    NOT APPLICABLE, and the two must be told apart by the same answer that
    chose the row. Sorted by `hosts.unproven`, because a reader diffs these
    across runs.

    An unreadable envelope selects nothing -- `headline()` is where that case
    is SAID (NO_EVIDENCE); an empty list here would read as all-proven, which
    is the inversion its docstring forbids, so no caller may take [] from this
    as an answer on its own.
    """
    caps = _capabilities(envelope)
    host = host_of(envelope)
    if caps is None or host is None:
        return []
    posture = hosts.posture(host, caps)
    return [(capability, posture[capability])
            for capability in hosts.unproven(posture)]


def lines(envelope):
    """One line per capability that is not PROVEN, in a stable order.

    Stable because a reader diffs these across runs; `hosts.unproven` sorts for
    exactly that reason. One line per `unproven_rows` entry, in that order, so
    the two surfaces that consume this can be zipped rather than prefix-matched.

    A remedy already printed earlier in THIS call is not repeated verbatim
    (#2214): a host whose registration is refused answers every capability it
    still claims with the SAME sentence (`remedy()`, above), and a paragraph
    an operator already read is not a second disclosure -- it is the "mood"
    5.1 rules out, reprinted. The line still names its own capability, host,
    probe and a fix; the fix just points at the line that said it first,
    instead of saying it again.
    """
    caps = _capabilities(envelope) or {}
    host = host_of(envelope)
    out = []
    said_by: dict[str, str] = {}
    for capability, state in unproven_rows(envelope):
        row = caps.get(capability)
        row = row if isinstance(row, dict) else {}
        fix = remedy(capability, host)
        if fix in said_by:
            fix = "see the %s line above" % said_by[fix]
        else:
            said_by[fix] = capability
        out.append("%s is %s on host %r -- %s. fix: %s"
                   % (capability, state, host, _probe_clause(row, state), fix))
    return out


def notes(envelope):
    """The OPERATIONAL lines: measured facts that gate nothing (D10 N2).

    Separate from `lines()` because three consumers read that list as "the
    capabilities this run does not verify" -- `headline` counts it,
    `setup_flow._readiness` passes only when the headline is ALL_PROVEN, and
    both report renderers print it under "Host capabilities". A fact appended
    there made a fully proven host announce "1 of 5 NOT PROVEN on host
    'claude' ()", naming an empty set in the same sentence, and downgraded
    setup readiness from PASS to WARN over a flag nothing depends on.

    Said in this module, and by every surface, for the reason the module
    exists: it is a measured fact about this host on this machine, and one
    voice is the only way four renderings keep agreeing.
    """
    host = host_of(envelope)
    if host is None:
        return []
    return _output_schema_line(envelope, host)


def _output_schema_line(envelope, host):
    """The one line that says a reply will NOT be schema-constrained (D10 F1).

    Not a capability line: this gates nothing and refuses nothing, so it
    carries no state and no remedy in `remedy()`'s sense -- the run is correct
    either way, because the driver validates every returned reply itself.

    Silent when the flag IS advertised. Silent, too, when the whole `cli_flags`
    block is absent: nothing was interrogated at all, which is session mode
    (the loop launches no CLI) or an artifact written before this probe
    shipped, and inventing a line about a binary nobody interrogated is the
    "mood" 5.1 rules out. A block that exists but is MISSING a fact this host's
    registry row says should be in it is the third case, and it gets a line of
    its own (D10 N1): that combination means the probe did not answer for a
    host whose runner declares the flag, and the flag will not be passed.
    """
    fact = (envelope.get(hosts.CLI_FLAGS) if isinstance(envelope, dict) else None) or {}
    if not isinstance(fact, dict) or not fact:
        return []
    row = fact.get(hosts.OUTPUT_SCHEMA)
    if not isinstance(row, dict):
        if hosts.OUTPUT_SCHEMA not in (getattr(hosts.spec(host), "cli_flag_facts", ()) or ()):
            return []
        return [("the output schema was not interrogated on host %r -- probe %s recorded "
                 + "nothing, so the flag will not be passed. fix: re-run so the probe can "
                 + "read `<cli> --help`; the driver validates every reply either way")
                % (host, CLI_FLAGS_PROBE)]
    if row.get("advertised") is True:
        return _shape_line(row, host)
    return [("replies are not schema-constrained this run on host %r -- probe %s: %s. "
             + "fix: upgrade the CLI if you want %s enforced output; the driver validates "
             + "every reply either way")
            % (host, CLI_FLAGS_PROBE, row.get("detail") or "no detail recorded",
               row.get("flag") or "its")]


def _shape_line(row, host):
    """What one real launch found out about an ADVERTISED flag (#1732).

    `advertised` is a read of the flag's NAME out of `<cli> --help`. Run 14
    proved a name is not a contract: `claude --help` advertises
    `--json-schema`, the driver handed it the schema's PATH where the CLI
    wants its TEXT, and 309 launches went to that gap under a posture line
    saying "5 of 5 capabilities proven". So an advertised flag is no longer
    silent -- it says which of the three answers this run's own probe got.

    No `shape` recorded yet is its OWN answer, not silence. The proof happens
    inside the loop, on the first batch that carries a schema-stamped entry,
    under the guards that batch armed -- so the first invocation of a run
    discloses honestly that the measurement has not been made yet rather than
    implying it passed. (Session mode reaches none of this: it carries no
    `cli_flags` block at all, because the loop launches none of our CLIs, and
    `_output_schema_line` returns above.)

    Still a NOTE and never a capability line: the flag gates nothing, the
    headline counts five capabilities whatever this says, and the driver
    validates every returned role with a published schema either way.
    """
    shape, flag = row.get(hosts.SHAPE), row.get("flag") or "its output-schema flag"
    detail = row.get(hosts.SHAPE_DETAIL) or "no detail recorded"
    refused = row.get(hosts.SHAPE_SNAPSHOT_REFUSED)
    if host == "codex":
        return [_codex_shape_line(row, host, shape, flag, detail) + _snapshot_caveat(refused, flag)]
    if shape == hosts.SHAPE_PROVEN:
        return [("replies are %sschema-constrained this run on host %r -- %s advertised, "
                 + "shape proven by one launch (%s)%s")
                % ("only partly " if refused else "", host, flag, detail,
                   _snapshot_caveat(refused, flag))]
    if shape == hosts.SHAPE_REFUTED:
        return [("replies are not schema-constrained this run on host %r -- %s "
                 + "advertised, shape REFUTED by one launch (%s) -- entries launch "
                 + "without the flag and reply in fenced JSON, which the driver "
                 + "validates against the role's receipt schema") % (host, flag, detail)]
    if shape == hosts.SHAPE_UNMEASURED:
        return [("replies may be schema-constrained this run on host %r -- %s "
                 + "advertised (shape unmeasured: %s); entries carry the flag as "
                 + "before, and the driver validates every returned role with a "
                 + "published schema either way%s")
                % (host, flag, detail, _snapshot_caveat(refused, flag))]
    return [("replies may be schema-constrained this run on host %r -- %s "
             + "advertised (shape unmeasured until the first batch launches); the "
             + "loop proves it once, under that batch's own guards, and says so here "
             + "from then on") % (host, flag)]


_RECEIPT = "persist.write_reply separately validates each returned role against its broad receipt schema"


def _codex_shape_line(row, host, shape, flag, detail):
    """#3958: Codex hands two review projections, and each is proven and stamped on its own.

    The line names the file each stamp proved, and claims provider constraint for a cell
    handed a `targeted_review` list only when the targeted projection's own launch proved
    it -- an install without that file launches such a cell with no `--output-schema`."""
    base = row.get("schema") or "a schema this stamp does not name"
    targeted_ok, clause = _targeted_clause(row.get(hosts.SHAPE_TARGETED), flag)
    who = "production replies" if targeted_ok else (
        "production replies other than a cell handed a targeted_review list")
    if row.get(hosts.SHAPE_SNAPSHOT_REFUSED):
        who = "only some " + who
    if shape == hosts.SHAPE_PROVEN:
        return ("%s are provider-schema-constrained on host %r -- %s advertised and the "
                "base review projection (%s) was proven by one launch (%s); %s; %s"
                % (who, host, flag, base, detail, clause, _RECEIPT))
    if shape == hosts.SHAPE_REFUTED:
        return ("ordinary production replies are not provider-schema-constrained on host %r "
                "-- %s advertised, the base review projection (%s) was REFUTED by one launch "
                "(%s), so every entry but a targeted one launches without the flag and replies "
                "in fenced JSON; %s; %s" % (host, flag, base, detail, clause, _RECEIPT))
    if shape == hosts.SHAPE_UNMEASURED:
        return ("%s may be provider-schema-constrained on host %r -- %s advertised (shape "
                "unmeasured: %s); the base review projection (%s) was not proven, entries "
                "retain their projections; %s; %s"
                % (who, host, flag, detail, base, clause, _RECEIPT))
    return ("production projections await their proofs on host %r -- %s advertised (shape "
            "unmeasured until the first batch launches); the loop proves each projection a "
            "batch hands -- the base review projection, and the targeted review projection "
            "for a cell handed a list -- under that batch's own guards before launching it; "
            "%s; %s" % (host, flag, clause, _RECEIPT))


def _snapshot_caveat(refused, flag):
    """#3958 review: a batch that could not snapshot its schema launched without the flag."""
    if not refused:
        return ""
    return ("; but %s could not be snapshotted for at least one batch, so that batch's "
            "entries handing it launched without %s and were not provider-constrained"
            % (refused, flag))


# #3961: how the per-cell pinned projection is proven -- once, not per list.
_PINNED = ("pinned to one probe path; each cell is handed that projection pinned to its own "
           "list (that many; its paths too, when they fit), which rides on this one proof")


def _targeted_clause(sub, flag):
    """`(constrained, clause)` for the targeted review projection's own verdict."""
    sub = sub if isinstance(sub, dict) else {}
    state, detail = sub.get(hosts.SHAPE), sub.get(hosts.SHAPE_DETAIL) or "no detail recorded"
    named = sub.get("schema") or "a schema this stamp does not name"
    if state == hosts.SHAPE_PROVEN:
        if sub.get(hosts.SHAPE_PINNED) is True:
            return True, ("the targeted review projection (%s) was proven by its own launch "
                          "(%s), %s" % (named, detail, _PINNED))
        # #3961 review: a stamp from before the pin proved the unpinned file, and a resumed
        # run whose later batches hand no list never re-proves it -- so no pin is claimed.
        return True, ("the targeted review projection (%s) was proven by its own launch (%s), "
                      "unpinned" % (named, detail))
    if state == hosts.SHAPE_REFUTED:
        return False, ("the targeted review projection (%s) was REFUTED by its own launch (%s), "
                       "so a cell handed a targeted_review list launches without %s"
                       % (named, detail, flag))
    if sub.get(hosts.SHAPE_PUBLISHED) is False:
        return False, ("the targeted review projection (%s) is not published on this install, "
                       "so a cell handed a targeted_review list launches without %s and is not "
                       "provider-constrained" % (named, flag))
    if state == hosts.SHAPE_UNMEASURED:
        return False, ("the targeted review projection's own launch was unmeasured (%s)"
                       % detail)
    return False, ("the targeted review projection awaits its own proof, on the first batch "
                   "that hands it")


def disclosure_digest(envelope):
    """A stable fingerprint of everything the full block would SAY (#1596).

    Over the rendered TEXT, not over the posture map, because the question a
    caller asks it is "has the operator already been told this?" -- and the
    `detail`, the remedies and the operational notes are all part of the
    answer. A capability that stayed refuted for a NEW reason is a changed
    disclosure even though its state did not move, and `driver` already
    refreshes the artifact for exactly that case.

    `probed_at` is excluded by construction: it is stamped fresh on every
    probe and appears in no line, so an unchanged posture digests identically
    on every invocation of a resumable loop.
    """
    body = "\n".join([headline(envelope)] + lines(envelope) + notes(envelope))
    return hashlib.sha256(body.encode("utf-8")).hexdigest()


def unchanged_headline(envelope, since):
    """The ONE line an invocation prints when it has said all this already.

    Spec 5.1 says the posture is disclosed once per run; `driver run` is a
    resumable loop, so the full block ran on every invocation -- ~120 KB of
    byte-identical stderr across a self-scan (#1596). It is deliberately not
    silence: a resumer must see the posture they are resuming under, and
    "absence of warnings must mean measured and proven" forbids saying
    nothing. So it names the host, BOTH counts (a headline that reported only
    the unproven could go quiet by counting nothing), and when the full block
    was printed.

    Falls back to NO_EVIDENCE on an unreadable envelope for the same reason
    `headline` does: a count of nothing must never render as the all-proven
    case.
    """
    caps = _capabilities(envelope)
    host = host_of(envelope)
    if caps is None or host is None:
        return NO_EVIDENCE
    unproven_count = len(unproven_rows(envelope))
    return ("host %r: %d of %d capabilities proven, %d not -- unchanged since "
            "%s, when the full disclosure was printed (spec 5.1)"
            % (host, len(hosts.CAPABILITIES) - unproven_count,
               len(hosts.CAPABILITIES), unproven_count, since))


def headline(envelope):
    """The single line surfaces 1 and 3 lead with.

    Three outcomes, never two: proven, unproven, and "no artifact at all". The
    third is why this is not `if lines(): warn()` -- an empty result from a
    missing artifact would render as the all-proven case and turn 5.1's
    guarantee inside out.
    """
    caps = _capabilities(envelope)
    host = host_of(envelope)
    if caps is None or host is None:
        return NO_EVIDENCE
    # R1 Minor 2: the COUNT and the NAMES come off one call. This counted
    # `len(lines(...))` and separately named `hosts.unproven(hosts.posture(...))`
    # -- a second derivation of one fact, surviving inside the module #1600
    # designated as the single place for it, and producing a sentence whose
    # count and name-list can disagree with each other.
    rows = unproven_rows(envelope)
    if not rows:
        return ALL_PROVEN
    return ("%d of %d NOT PROVEN on host %r (%s) -- this run "
            "does not verify them; see the lines below"
            % (len(rows), len(hosts.CAPABILITIES), host,
               ", ".join(name for name, _state in rows)))

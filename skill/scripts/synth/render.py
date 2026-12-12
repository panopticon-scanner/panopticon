"""Terminal summary rendering and report writing."""
from typing import TypeGuard
import json
import os
import sys
import uuid

import scripts.advisory_data as advisory_data
import scripts.host_disclosure as host_disclosure
import scripts.hosts as hosts
import scripts.inert as inert
import scripts.redact as redact
import scripts.safe_write as safe_write
import scripts.build_disclosure as build_disclosure
import scripts.config_schema as config_schema
import scripts.evidence as evidence_mod
import scripts.tolerant_json as tolerant_json
import scripts.tool_cleanup as tool_cleanup
import scripts.tools.base as tool_base
from . import coverage_io as coverage_io
from . import findings as findings_mod
from . import grading as grading_mod
from . import health_basis as health_basis_mod
from . import integrity as integrity_mod


# #3754: the terminal lines for `meta.severity_ceiling` and `meta.severity_outside_range`.
_CEILING_LINE = ("**Lowered to the domain's ceiling:** %d agent finding(s) rated above what "
                 "their code's domain allows (%s)")
_OUTSIDE_LINE = ("**Rated above the domain's range:** %d agent finding(s) with no catalog "
                 "code, rated above their reviewer's domain ceiling and left as rated (%s)")


#: The floors `--severity` takes (`meta.coverage.severity_floor.level`).
_FLOOR_LEVELS = ("MEDIUM", "HIGH", "CRITICAL")


def _whole(value: object) -> TypeGuard[int]:
    return isinstance(value, int) and not isinstance(value, bool)


def severity_floor_note(report):
    """What the `--severity` floor left out of this report, as one sentence, or None (#3885).

    `meta.coverage.severity_floor` has counted it since #3882, and nothing a reader
    sees said so: the driver does not relay synthesis's stderr line on success. So a
    reviewer's claim filed at CRITICAL, lowered by the severity rules and left out under
    `--severity high`, was simply not there. The terminal summary and the HTML page both
    say this sentence.

    None with no floor, and when the floor left nothing out: what it leaves out is what
    the operator asked not to see, so there is nothing to say until it is not zero. Read
    by type, because the HTML page renders reports it did not write: a level that is not
    one, or a count that is not a positive whole number, says nothing. The second count
    is said only when it is one and is no more than the first.
    """
    meta = report.get("meta") if isinstance(report, dict) else None
    coverage = meta.get("coverage") if isinstance(meta, dict) else None
    floor = coverage.get("severity_floor") if isinstance(coverage, dict) else None
    if not isinstance(floor, dict):
        return None
    level, left_out, claimed = (floor.get(key) for key in
                                ("level", "left_out", "claimed_at_or_above"))
    if level not in _FLOOR_LEVELS or not _whole(left_out) or left_out <= 0:
        return None
    said = "--severity %s left out %d finding(s) published below it" % (level.lower(), left_out)
    if not _whole(claimed) or not 0 <= claimed <= left_out:
        return said
    if not claimed:
        return said + " (none filed at or above it)"
    return said + " (%d filed at or above it, lowered by the severity rules)" % claimed


def held_back(summary):
    """Is this result held back: a band the run did not earn the right to state?

    #3672: the JSON still records that as `provisional_grade` with no `overall_grade`
    (an incomplete panel, a non-default scan profile, undone verify work). The band is
    no longer shown to a person; that the result is provisional, and why, still is,
    beside the health score."""
    return bool(summary.get("provisional_grade")) and not summary.get("overall_grade")


def health_score_text(summary, provisional):
    """The health score as the headline states it (#3672): "63.2 / 100", or "n/a" when
    the report has no score, then "(provisional; <each undone piece of verify work>)"
    when `provisional`. The reason for an n/a is the health line's to give."""
    health = summary.get("health")
    score = ("n/a" if not isinstance(health, dict) or health.get("score") is None
             else "%s / 100" % health["score"])
    # Provisional is said with or without a score: on the compare panel this text is
    # the only sign that a result is held back.
    return score + (" (provisional%s)" % _shortfall_suffix(summary) if provisional else "")


_UNCONFIRMED_SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")


def unconfirmed_text(summary):
    """#3750: what `summary.if_confirmed` says, as the headline's next line states it:
    "1 CRITICAL: health 41.0 / 100 if confirmed", or with several "3 unconfirmed, the
    worst 2 CRITICAL: ...". None when there is no such field or it is malformed. The
    letter it also carries is not printed: the score leads (#3672)."""
    said = summary.get("if_confirmed") if isinstance(summary, dict) else None
    if not isinstance(said, dict):
        return None
    health, severity = said.get("health"), said.get("severity")
    count, total = said.get("count"), said.get("total")
    if (not isinstance(health, (int, float)) or isinstance(health, bool)
            or severity not in _UNCONFIRMED_SEVERITIES
            or not isinstance(count, int) or not isinstance(total, int)):
        return None
    who = ("%d %s" % (count, severity) if count == total
           else "%d unconfirmed, the worst %d %s" % (total, count, severity))
    return "%s: health %s / 100 if confirmed" % (who, health)


def _without_prefix(text, prefix):
    """`text` without a leading `prefix`: the line's own label already says it."""
    return text[len(prefix):] if text.startswith(prefix) else text


# #3736: delta review (a review of a diff) was withdrawn in 5.4 and its code removed in
# 5.5. A report one of those runs wrote can still be opened, compared or re-rendered,
# and read with no sign of it a gate that judged a diff would pass for a
# whole-repository result. This is the whole of what is said: fixed text, nothing
# copied from the report.
DELTA_REVIEW_NOTE = ("this report was made by a delta review, which was withdrawn in 5.4 and "
                     "removed in 5.5. It reviewed a diff, and by default its gate judged only "
                     "findings on changed lines. It is not a whole-repository result.")


def was_delta_review(report):
    """Was `report` written by a delta review? Its `meta.coverage.delta` block or its
    `summary.delta` counts are there and hold something. Reports written since 5.5
    carry neither key; a whole-repository report from before carries both as null."""
    if not isinstance(report, dict):
        return False
    meta, summary = report.get("meta"), report.get("summary")
    coverage = meta.get("coverage") if isinstance(meta, dict) else None
    return bool((isinstance(coverage, dict) and coverage.get("delta"))
                or (isinstance(summary, dict) and summary.get("delta")))


def coverage_note_text(summary):
    """`summary.coverage_note` when it is text and not empty, as one inert line, else
    None (#3672, from #3648). Both renderers print it as its own line only where no
    other line carries it: after the NOT CERTIFIED line and the provisional line have
    had their turn. Not bounded: a note can carry several reasons, and each matters."""
    note = summary.get("coverage_note")
    return _one_line(note) if isinstance(note, str) and note else None


def coverage_note_line(summary):
    note = coverage_note_text(summary)
    return None if note is None else "**Coverage note:** %s" % note


def parts_line(report):
    """#3667: where a split JSON report's findings sit, or None when it was not split.

    "report.json carries 51 of 167 findings; report_part2.json: agent 51;
    report_part3.json: agent 17, tool:osv-scanner 48". Read off the
    `meta.parts_findings` map `write_report` sets, so it names what was written."""
    parts = (report.get("meta") or {}).get(PARTS_FINDINGS)
    if not isinstance(parts, dict) or not parts:
        return None
    total = len(report.get("findings") or [])
    in_parts = sum(n for counts in parts.values() if isinstance(counts, dict)
                   for n in counts.values() if isinstance(n, int))
    return "the main JSON file carries %d of %d findings; %s" % (
        max(total - in_parts, 0), total, "; ".join(
            "%s: %s" % (tool_base.inert_text(name), ", ".join(
                "%s %d" % (tool_base.inert_text(origin), n)
                for origin, n in sorted(counts.items()) if isinstance(n, int)))
            for name, counts in sorted(parts.items()) if isinstance(counts, dict)))


def shortfall_list(summary):
    """#3667: `summary.grade_shortfalls` as a list of non-empty strings. Anything
    that is not a list (a corrupt `--compare` report's string, say) is no reasons,
    never one reason per character."""
    reasons = summary.get("grade_shortfalls")
    return [str(r) for r in reasons if r] if isinstance(reasons, list) else []


def _shortfall_suffix(summary):
    """#3667: "; 145 tool findings unanswered by their advisors" -- why a result
    is held back for undone verify work, said beside the health score (#3672)."""
    return "".join("; " + tool_base.inert_text(r) for r in shortfall_list(summary))

def advisory_rows(findings):
    """#3748: the advisories reported in more than one of a report's active rows
    (`findings`), worst first: [(label, severity, [row ids])]. Read off the rows' own
    `advisory` values."""
    rows: dict[str, list[dict]] = {}
    for finding in findings or []:
        label = finding.get("advisory") if isinstance(finding, dict) else None
        if isinstance(label, str) and label:
            rows.setdefault(label, []).append(finding)
    place = {sev: index for index, sev in enumerate(findings_mod.SEV_ORDER)}
    shared = []
    for label, members in rows.items():
        if len(members) > 1:
            worst = min((str(m.get("severity")) for m in members),
                        key=lambda sev: place.get(sev, len(place)))
            shared.append((label, worst, [str(m.get("id")) for m in members]))
    return sorted(shared, key=lambda row: (place.get(row[1], len(place)), row[0]))


def _render_advisories(findings, summary):
    """The lines under the severity block that say what it counted once (#3748), or
    none when every finding was counted by itself."""
    counts = (summary.get("counts") or {}).get("advisories") or {}
    lines = []
    shared = advisory_rows(findings)
    if shared:
        lines += ["**Advisories counted once:** %d advisory(ies) are reported in %d rows; each is "
                  "counted once above, at its highest severity" % (
                      counts.get("counted", 0), counts.get("rows", 0)), ""]
        lines += ["- `%s` %s, %d rows: %s" % (
            label, tool_base.inert_text(worst), len(ids),
            ", ".join(tool_base.inert_text(one) for one in ids)) for label, worst, ids in shared]
        lines.append("")
    alone = [(name, counts.get(key, 0)) for key, name in (
        ("over_bound_records", "in a set over the 32-id bound"),
        ("counted_records", "naming more than 32 ids"),
        ("masked_records", "masked by redaction")) if counts.get(key)]
    if alone:
        lines += ["**Advisories not joined:** scanner records counted by themselves: %s" % ", ".join(
            "%d %s" % (count, name) for name, count in alone), ""]
    return lines


def rows_by_severity(findings):
    """How many of a report's active rows (`findings`) sit at each severity. Since
    #3748 `summary.stats` counts an advisory once, so this is what says whether a
    level holds any row at all."""
    rows = {sev: 0 for sev in findings_mod.SEV_ORDER}
    for finding in findings or []:
        sev = finding.get("severity") if isinstance(finding, dict) else None
        if sev in rows:
            rows[sev] += 1
    return rows


def _render_severity_block(stats, roles, gate_eligible_stats=None, rows=None):
    """The severity distribution with the gate's reach marked on it.

    A bare distribution does not say which levels can actually fail a build --
    that depends entirely on --fail-on, which lives elsewhere in the report. So
    each level is annotated with its gate role, and the threshold is named.

    Counts are `stats`: the ACTIVE population, an advisory counted once at its
    highest severity (#3748). The ROLES come from the gate-eligible set. Where a
    level is in play, has active findings, but none of them confirmed, both facts are
    shown -- that is a level that looks alarming and cannot gate, and hiding either
    half misleads.

    `rows` (`rows_by_severity`) is how many active ROWS each level holds, and it,
    not the count, says whether anything was found there: an advisory with a CRITICAL
    row and two HIGH rows is counted under CRITICAL alone, and HIGH read `0, in play,
    none found`, or `0, FAILS THE GATE` once a HIGH row was confirmed (#3840 review).
    A level whose rows and count differ shows both. Without `rows` (a caller with no
    rows to hand) the count stands for them, as it did.
    """
    roles = roles or {}
    contributing = set(roles.get("contributing") or [])
    in_play = set(roles.get("in_play") or [])
    fail_on = roles.get("fail_on")
    head = ("**Findings** (`--fail-on %s`)" % fail_on) if fail_on else "**Findings**"
    lines = [head, ""]
    for sev in findings_mod.SEV_ORDER:
        count = stats.get(sev.lower(), 0)
        held = count if rows is None else rows.get(sev, 0)
        label = "%s: %d" % (sev, count)
        if held != count:
            label += " (%d row%s)" % (held, "" if held == 1 else "s")
        if sev in contributing:
            lines.append("- **%s** \u2014 %s" % (label, grading_mod._GATE_ROLE_NOTE["contributing"]))
        elif sev in in_play:
            note = ("in play, none found" if not held
                    else grading_mod._GATE_ROLE_NOTE["in_play"])
            lines.append("- **%s** \u2014 %s" % (label, note))
        else:
            lines.append("- %s" % label)
    return lines

def _render_health(health):
    """One-line health summary (#1146): score plus the clean-LoC and
    weighted-defect it reconciles from. n/a only when nothing was reviewed."""
    if not isinstance(health, dict):
        return None
    loc, wd, score = health.get("total_loc", 0), health.get("weighted_defect", 0), health.get("score")
    if score is None:
        # Both inputs zero: no reviewed file was readable. Distinct from a CLEAN
        # repo, which now scores 100 rather than falling into this branch.
        return "**Health:** n/a (no reviewed lines of code to measure against)"
    # The detail line carries the inputs AND the good direction: the headline
    # field above is just the number, and a bare number does not say which way
    # is better. Weights are stated so the footprint can be checked, not trusted.
    weights = ", ".join("%s x%s" % (severity, grading_mod.HEALTH_WEIGHTS[severity])
                        for severity in findings_mod.SEV_ORDER)
    if "healthy_code" in health:
        # #3839: severity alone; lines are in the healthy-code share, beside the score.
        line = ("**Health:** %s / 100 \u2014 %s clean LoC against %s weighted "
                "defect; HIGHER IS BETTER, 100 = no gate-eligible weighted defect "
                "(weights: %s, each finding its severity alone; an advisory once, "
                "+10%% per extra location, at most +50%%). Gate-eligible findings only; "
                "never affects the gate."
                % (score, "{:,}".format(loc), "{:,}".format(wd), weights))
        healthy = health.get("healthy_code")
        if isinstance(healthy, dict) and isinstance(healthy.get("share"), (int, float)):
            line += (" **Healthy code:** %s%% of nonblank lines touched by no finding "
                     "(%s; feeds neither the score nor the gate)."
                     % (healthy["share"], grading_mod.HEALTHY_CODE_LABEL))
        return line
    cap = health.get("span_cap")    # #3230; a report from before the cap has none
    spanned = "lines spanned, at most %s" % cap if isinstance(cap, int) else "lines spanned"
    return ("**Health:** %s / 100 \u2014 %s clean LoC against %s weighted "
            "defect; HIGHER IS BETTER, 100 = no gate-eligible weighted defect "
            "(weights: %s, "
            "each x %s). Gate-eligible findings only; never affects "
            "the gate." % (score, "{:,}".format(loc), "{:,}".format(wd), weights, spanned))

def _suppressed_line(suppressed, not_gated=None):
    """What controlled source-scope rules dropped, named per reason.

    #3269 G4 adds run artifacts and generated bytecode to #1578/#1740/#1839's
    vendored, virtualenv and fixture rules. The wording must cover all of them:
    the agentic walk does not review every run-artifact path, and these two new
    reasons are not directory-name guesses.

    `not_gated` counts the redteam partition that stayed disclosure-only:
    policy C declines non-CRITICAL/non-secret rows, and #3269 G4 always declines
    run artifacts and generated bytecode. It is said here because this is
    already the line for what stayed off the gate.

    Silent when nothing was dropped and on a report that never measured this
    (pre-#1578, or a foreign report on the --compare path) -- "nobody counted"
    must not render as "nothing was dropped". Tolerant of a malformed block for
    the same reason the HTML is: this line is not worth a traceback mid-render.
    """
    rows = _suppressed_rows(suppressed)
    if not rows:
        return ""
    withheld = sum(n for _seg, n in _suppressed_rows(not_gated))
    return ("**Tool findings suppressed:** %s \u2014 withheld from the report body "
            "by controlled source-scope rules; "
            "`run-artifact` and `generated-bytecode` are disclosed in both modes "
            "and gated in neither; other CRITICAL and secret-class suppressions "
            "gate under `--security redteam`%s%s"
            % (coverage_io.venv_tally(rows, MARKER_VENV_PREFIX),
               (" (%d withheld from this redteam run's gate)" % withheld)
               if withheld else "",
               _VENV_TALLY_CLAUSE if any(_is_venv_tally_row(seg)
                                         for seg, _n in rows) else ""))


# #1839: these rows count scan-skipped DIRECTORIES rather than findings, so the
# generic source-scope sentence still needs their extra explanation. The tokens
# mirror `ingest_tools` rather than import it (a renderer must not pull the
# ingest's adapter registry in); tests/test_ingest_tools.py pins them.
MARKER_VENV_SEGMENT = "virtualenv-by-marker"
MARKER_VENV_PREFIX = "pyvenv.cfg:"
NAME_VENV_SEGMENT = "virtualenv-by-name"
_VENV_TALLY_CLAUSE = (
    " Two keys here NAME A CLASS instead of a directory, and count virtualenv "
    "DIRECTORIES the SCAN was told to skip rather than findings: `%s` (a "
    "`pyvenv.cfg` MARKER the target wrote) and `%s` (a `venv`/`.venv` name "
    "alone), skipped under `--security standard` for the #1638 P09 walk saving, "
    "which produced no findings to count -- `tools-manifest.json`'s "
    "`excluded_dirs` names them. Every other key counts findings, a `%s<dir>` "
    "row one marker-confirmed virtualenv's worth at any depth."
    % (MARKER_VENV_SEGMENT, NAME_VENV_SEGMENT, MARKER_VENV_PREFIX))


def _is_venv_tally_row(segment):
    """True for any key shape the clause above speaks for (#1839, round 1 I4)."""
    return (segment in (MARKER_VENV_SEGMENT, NAME_VENV_SEGMENT)
            or str(segment).startswith(MARKER_VENV_PREFIX))


def _suppressed_rows(value):
    """The `{segment: count}` rows worth printing: named, countable, non-zero.

    Shared by both suppression lines so they can never disagree about which
    rows exist. Tolerant of a malformed block for the same reason the HTML is:
    neither line is worth a traceback mid-render.
    """
    if not isinstance(value, dict):
        return []
    return [(seg, n) for seg, n in sorted(value.items())
            if isinstance(seg, str) and isinstance(n, int)
            and not isinstance(n, bool) and n > 0]


def _suppressed_gated_line(gated):
    """What source-scope rules withheld and THIS RUN'S gate counted anyway.

    Its own line, with its own wording, because it says the opposite of the one
    above: those findings were not lost from the gate, they were lost from the
    REPORT while still setting it. Without it a redteam FAIL renders as
    "HIGH: 0 -- FAILS THE GATE" over an empty findings list, with nothing
    anywhere saying why (fix round 1, F2). Silent when nothing was gated, which
    is every standard-mode run.
    """
    rows = _suppressed_rows(gated)
    if not rows:
        return ""
    return ("**Tool findings suppressed but GATED:** %s \u2014 withheld from the "
            "report body by controlled source-scope rules, and counted toward THIS "
            "RUN's gate, risk level and health "
            "anyway (`--security redteam`, and CRITICAL or secret-class "
            "per #1578 policy C). A gate verdict here may rest on "
            "findings this report does not list"
            % coverage_io.venv_tally(rows, MARKER_VENV_PREFIX))


def _count(value):
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def _names(value):
    return isinstance(value, list) and all(isinstance(name, str) for name in value)


def unpinned_rows(block):
    """`[(tool, sentence)]` for `meta.coverage.tools_unpinned` (#3749), one per manifest:
    what could not be matched, and to what. Shared with the HTML page so the two say the
    same thing. Tolerant of a malformed or absent block: a row it cannot read is left out."""
    rows = []
    for tool, manifests in sorted(block.items()) if isinstance(block, dict) else ():
        for row in manifests if isinstance(manifests, list) else ():
            if not (isinstance(tool, str) and isinstance(row, dict)
                    and isinstance(row.get("manifest"), str)
                    and _names(row.get("packages")) and _names(row.get("ids"))
                    and all(_count(row.get(key))
                            for key in ("advisories", "packages_more", "ids_more"))):
                continue
            requirements = len(row["packages"]) + row["packages_more"]
            rows.append((tool, "%d requirement%s in %s ha%s no pinned version, so %d advisor%s "
                         "could not be matched to an installed version (%s: %s)" % (
                             requirements, "" if requirements == 1 else "s", row["manifest"],
                             "s" if requirements == 1 else "ve", row["advisories"],
                             "y" if row["advisories"] == 1 else "ies",
                             _named(row["packages"], row["packages_more"]),
                             _named(row["ids"], row["ids_more"]))))
    return rows


def _named(names, more):
    return ", ".join(names) + (" +%d more" % more if more else "")


_UNPINNED_LINE = ("**Unpinned requirements (%s):** %s. These are not findings: pin the "
                  "requirement to have it audited")


def _unpinned_lines(block):
    """#3749: one summary line per manifest with unpinned requirements. Not findings, and
    not a change to certification: the report says what the scanner could not tell."""
    return [_UNPINNED_LINE % row for row in unpinned_rows(block)]


def _context_not_gated_line(counts):
    """#3755: scanner findings that are in the report and that this run's gate did not
    count, because of where they are. Silent when there are none, and on a report from
    before the rule."""
    rows = _suppressed_rows(counts)
    if not rows:
        return ""
    total = sum(n for _rule, n in rows)
    return ("**Not counted toward the gate:** %d scanner finding%s in a test path or dev-only "
            "manifest %s reported and not counted toward the gate or health (%s). "
            "`--security redteam` counts those that are CRITICAL or secret-class"
            % (total, "" if total == 1 else "s", "is" if total == 1 else "are",
               "; ".join("%s: %d" % row for row in rows)))


def _code_span(text):
    """`text` in a Markdown code span whose fence is long enough that the text's
    own backticks stay inert -- for a glob or a path the TARGET authored.

    Callers JSON-quote the value first: that is what keeps a newline in a
    target-written path from forging a line of its own in this summary.
    """
    ticks = "`"
    while ticks in text:
        ticks += "`"
    return ticks + text + ticks


def _targeted_review_line(value):
    """One bounded human line for #3611's file-to-cell accounting."""
    if not isinstance(value, dict) or not isinstance(value.get("files"), list):
        return None
    rows = []
    for row in value["files"]:
        if not isinstance(row, dict) or not isinstance(row.get("file"), str):
            continue
        raw_cells = row.get("covered_by")
        cells: list = raw_cells if isinstance(raw_cells, list) else []
        covered = ", ".join("%s/%s" % tuple(cell) for cell in cells
                            if isinstance(cell, list) and len(cell) == 2)
        rows.append("%s (%s; %s)" % (
            _code_span(json.dumps(row["file"], ensure_ascii=False)),
            row.get("language") or "unknown",
            covered or ("not dispatched: over cap" if value.get("over_cap")
                        else "UNCOVERED")))
    omitted = value.get("files_omitted")
    if type(omitted) is int and omitted > 0:
        rows.append("%d more omitted" % omitted)
    sections = (["**Targeted manual security review:** " + "; ".join(rows)]
                if rows else [])
    outside = value.get("out_of_scope")
    outside_rows = outside.get("files") if isinstance(outside, dict) else None
    warnings = []
    for row in outside_rows if isinstance(outside_rows, list) else ():
        if not isinstance(row, dict) or not isinstance(row.get("file"), str):
            continue
        warnings.append("%s (%s)" % (
            _code_span(json.dumps(row["file"], ensure_ascii=False)),
            row.get("language") or "unknown"))
    outside_omitted = outside.get("files_omitted") if isinstance(outside, dict) else None
    if type(outside_omitted) is int and outside_omitted > 0:
        warnings.append("%d more omitted" % outside_omitted)
    if warnings:
        sections.append("**Semgrep parser gaps outside this run's reviewed universe "
                        "(warning only):** " + "; ".join(warnings))
    return " — ".join(sections) or None


def _excluded_tools_line(value):
    """Show a measured tool-policy exclusion without inventing legacy data."""
    if not isinstance(value, dict):
        return ""
    count, globs = value.get("count"), value.get("globs")
    if (not isinstance(count, int) or isinstance(count, bool) or count < 0
            or not isinstance(globs, list)
            or any(not isinstance(glob, str) or not glob for glob in globs)):
        return ""
    policy = ", ".join(_code_span(json.dumps(glob, ensure_ascii=False))
                       for glob in globs) if globs else "none"
    # Silent without a policy: the clause is a disclosure about THIS run.
    # #1757: "every domain but SEC" -- the clause used to end "not just this
    # axis", which read as SEC included, and the owner ruling of 2026-09-25 made
    # that false. The code it could not take out of SEC is the line ABOVE this one.
    cells = (" — a committed `exclude_paths:` prunes review CELLS too, not just"
             " this axis (every domain but SEC)") if globs else ""
    return "**Tool findings excluded by policy:** %d — globs: %s%s" % (count, policy, cells)


def _sec_carve_out_line(value):
    """#1757/#3338: code a target's committed `exclude_paths:` could not take
    out of the SEC domain.

    Owner ruling 2026-09-25 -- such an exclusion is DISCLOSED in the coverage
    section rather than silently applied, and this is that disclosure on the
    human surface. Silent without a measurement, like its sibling above: the key
    is absent entirely on a run with no committed pruning policy.
    """
    count = value.get("count") if isinstance(value, dict) else None
    if not isinstance(count, int) or isinstance(count, bool) or count < 0:
        return ""
    kept = [f for f in (value.get("files") or []) if isinstance(f, str) and f]
    # One LINE: 20 names, with the full list in the JSON block it summarizes --
    # and the tail SAID, the way the leftover line says it, so a reader can
    # never mistake a cut list for the whole carve-out.
    names = ", ".join(_code_span(json.dumps(f, ensure_ascii=False))
                      for f in kept[:20])
    if len(kept) > 20:
        names += " … (+%d more)" % (len(kept) - 20)
    return ("**`exclude_paths:` SEC carve-out:** %d file(s) kept for SEC review "
            "only: %s — a target's own exclusion cannot hide code-shaped files "
            "from SEC (#1757, #3338)" % (count, names or "none"))


def _config_line(config):
    """#1681 Plan 2: what the reviewed repository's own config asked for and
    did not get. Silent unless something was refused or clamped -- a config
    that asked for nothing odd says nothing here, so the line's presence
    always means a target tried to move its own review's settings.
    """
    # The KEY is target-authored too (fix round 2, M7), so this human-facing
    # renderer gives it the same inert, bounded treatment as the value.
    src = config if isinstance(config, dict) else {}
    parts = ["`%s: %s` refused" % (_cfg_value(r.get("key")), _cfg_value(r.get("value")))
             for r in (src.get("refused") or []) if isinstance(r, dict)]
    parts += ["`%s: %s` clamped to %s" % (_cfg_value(c.get("key")),
                                          _cfg_value(c.get("requested")),
                                          _cfg_value(c.get("effective")))
              for c in (src.get("clamped") or []) if isinstance(c, dict)]
    if not parts:
        return ""
    return ("**Target config:** %s — the reviewed repository's `settings:` "
            "asked for this and the run did not honour it" % ", ".join(parts))


_CFG_VALUE_MAX = 80


def _cfg_value(value):
    """The summary-line rendering of one config value. Belt-and-braces bound
    (#1681 Plan 2 fix round 1): the driver already bounds every value before
    writing the resolution artifact, but this human-facing line owns its own
    tighter cap and inert-text boundary too."""
    if isinstance(value, bool):
        return "true" if value else "false"
    if value is None:
        return "null"
    # Inert as well as bounded (#1829 SEC-798292895): the key and the value are
    # the target repository's own text, and this line is read in a terminal.
    return tool_base.inert_text(value, limit=_CFG_VALUE_MAX)


def _one_line(text):
    """Foreign text as part of one summary line: whitespace runs are one space and
    every other control character is spelled (`inert.inert_spelling`)."""
    return inert.inert_spelling(" ".join(str(text).split()))


_REJECTED_SCANNER_NOTE = ("An advisor answered REJECTED, so these are not counted by the gate "
                          "or health. Each is one advisor's reading of a scanner finding; "
                          "check it.")


def rejected_scanner_lines(listed):
    """The summary section for `meta.rejected_scanner_findings` (#3756), or [].

    One line per row. The advisor's reasoning is an agent's text about the target
    and the title is a scanner's, so neither may start a line of its own."""
    if not isinstance(listed, dict) or not listed.get("rows"):
        return []
    rows, count = listed["rows"], listed.get("count") or len(listed["rows"])
    lines = ["", "## Rejected scanner findings (HIGH and above): %d" % count,
             _REJECTED_SCANNER_NOTE]
    for row in rows:
        hits = row.get("occurrences") or 1
        lines.append("- `[%s]` **%s** %s:%s (%s %s%s) — advisor: %s" % (
            row.get("severity", ""), _one_line(row.get("title", "")),
            _one_line(row.get("file") or "?"),
            row.get("line_start") if row.get("line_start") is not None else "?",
            _one_line(row.get("tool", "")), _one_line(row.get("rule", "")),
            ", %d hits" % hits if hits > 1 else "",
            _one_line(row.get("reasoning") or "no reasoning given")))
    if count > len(rows):
        lines.append("... and %d more, in the report's discarded claims." % (count - len(rows)))
    return lines


def render_summary(report):
    """Render the markdown summary of a report: the health score, risk and gate, then
    stats, groups and top findings. #3672: no letter grade; the JSON keeps it."""
    s = report["summary"]
    gate_mode = report["meta"].get("gate_security_mode")
    health_line = _render_health(s.get("health"))
    basis_note = health_basis_mod.rendered_note(s.get("health"))
    unscored = report["meta"].get("cvss_unscored") or []      # #3162
    capped = report["meta"].get("severity_capped") or {}      # #3231
    ceilinged = report["meta"].get("severity_ceiling") or {}  # #3754
    outside = report["meta"].get("severity_outside_range") or []
    fallbacks = report["meta"].get("model_substitutions") or []   # #3582
    floor_note = severity_floor_note(report)                      # #3885
    aliases = report["meta"].get("provider_aliases") or []        # #3895
    lines = [
        # #1829 SEC-798292895: belt and braces for the two fields the
        # normalization boundary does not own -- the target path this run was
        # given, and a group name out of the reviewed repository's own group
        # table (`repo_config` names that file; this module does not).
        "# panopticon — %s" % tool_base.inert_text(report["meta"]["target"],
                                                 mode="path"),
        "",
        "**Health:** %s  **Risk:** %s  **Gate:** %s%s" % (
            health_score_text(s, held_back(s)),
            s["risk_level"] or "unknown", s["gate"],
            " (%s)" % gate_mode if gate_mode else ""),
        "",
        *(["**Unconfirmed:** %s" % unconfirmed, ""] if (unconfirmed := unconfirmed_text(s))
          else []),
        "**Health basis:** %s" % tool_base.inert_text(basis_note),
        "",
    ] + _render_severity_block(s.get("stats") or {}, s.get("gate_severities"),
                               rows=rows_by_severity(report["findings"])) + [
        "",
    ] + _render_advisories(report["findings"], s) + [
        "**Evidence:** %s" % ", ".join(
            "%s %d" % (k, v) for k, v in s["evidence_stats"].items() if v),
        "",
    ] + ([health_line, ""] if health_line else []) + ([
        "**Unscored:** %d high-severity security finding(s) carry no CVSS vector (omitted, not invented)"
        % len(unscored), ""] if unscored else []) + ([
        "**Capped at MEDIUM:** %d unconfirmed claim(s) (%s)" % (sum(map(len, capped.values())), ", ".join(
            "%s %d" % (k.replace("_", " "), len(v)) for k, v in sorted(capped.items()))), ""] if capped else []) + ([
        _CEILING_LINE % (sum(map(len, ceilinged.values())), ", ".join(
            "%s %d" % (k, len(v)) for k, v in sorted(ceilinged.items()))), ""]
        if ceilinged else []) + ([
        _OUTSIDE_LINE % (len(outside), ", ".join(outside[:5]) + (" ..." if len(outside) > 5 else "")), ""]
        if outside else []) + (["**Severity floor:** %s" % floor_note, ""]
                               if floor_note else []) + ([
        "**Model fallbacks:** %d dispatch(es) ran on a fallback, not the requested model (%s)" % (
            len(fallbacks), "; ".join(sorted({tool_base.inert_text(
                "%s -> %s (%s)" % (f.get("requested"), f.get("bound"), f.get("reason")))
                for f in fallbacks}))), ""] if fallbacks else []) + ([
        "**Retired model names:** %d dispatch(es) were sent under a retired name (%s)" % (
            len(aliases), "; ".join(sorted({tool_base.inert_text(
                "%s: the provider documents that %s answers this name since %s, %s"
                % (a.get("bound"), a.get("answered_by"), a.get("since"), a.get("source")))
                for a in aliases}))), ""] if aliases else []) + [
        "## Groups",
    ]
    if not s.get("coverage_certified", True):
        div = (report["meta"].get("coverage") or {}).get("divergence") or {}
        parts = []
        panels = div.get("panels") or {}
        if panels:
            parts.append("panels " + ", ".join(
                "%s %d/%d" % (p, v.get("executed", 0), v.get("planned", 0))
                for p, v in sorted(panels.items())))
        tools = div.get("tools") or {}
        if tools:
            # #3766: a capture's basename, a scout's request, a manifest's list --
            # none of these names is ours, and this is one line.
            parts.append("tools " + ", ".join(
                inert.inert_spelling(str(t)) for t in sorted(tools)))
        # #1644: the divergence map details a MEASURED gap; an unmeasurable one (an
        # unreadable tools manifest leaves both maps empty) is named by `coverage_note`.
        # A PEER of the divergence parts, not their fallback (#2013 review M5): a run
        # can carry both, and the caveat is seen nowhere else on the line.
        if s.get("coverage_note"):
            parts.append(s["coverage_note"])
        lines.insert(3, "**Coverage:** NOT CERTIFIED — %s"
                     % ("; ".join(parts) or "incomplete"))
    elif held_back(s) and s.get("coverage_note"):
        # #1495: coverage is certified but the result is held back (a non-default scan
        # profile), so the reason is not in a NOT CERTIFIED line; say it beside the score.
        lines.insert(3, "**Health provisional:** %s" % _one_line(
            _without_prefix(str(s["coverage_note"]), grading_mod.PROVISIONAL_PREFIX)))
    elif coverage_note_line(s):
        lines.insert(3, coverage_note_line(s))
    split = parts_line(report)
    if split:
        lines.insert(3, "**Report parts:** %s" % split)
    _cov = report["meta"].get("coverage") or {}
    targeted = _targeted_review_line(_cov.get("targeted_review"))
    if targeted:
        lines.insert(3, targeted)
    excluded = _excluded_tools_line(_cov.get("tools_excluded"))
    if excluded:
        lines.insert(3, excluded)
    # #1757: coded AFTER the exclusion line so it renders ABOVE it (every
    # `insert(3, …)` here lands above whatever was already there) -- an
    # exclusion that was REFUSED outranks one that was applied.
    carve = _sec_carve_out_line(_cov.get("exclude_paths_sec_carve_out"))
    if carve:
        lines.insert(3, carve)
    sup = _suppressed_line(_cov.get("tools_suppressed"),
                           _cov.get("tools_suppressed_not_gated"))
    if sup:
        lines.insert(3, sup)
    context = _context_not_gated_line(_cov.get("tools_context_not_gated"))
    if context:
        lines.insert(3, context)
    for unpinned in reversed(_unpinned_lines(_cov.get("tools_unpinned"))):
        lines.insert(3, unpinned)
    # #1701: inserted AFTER the line above so it lands ABOVE it -- a count that
    # moved this run's gate outranks a count that did not.
    sup_gated = _suppressed_gated_line(_cov.get("tools_suppressed_gated"))
    if sup_gated:
        lines.insert(3, sup_gated)
    cleanup = tool_cleanup.markdown_line(
        _cov.get("tools_cleanup_failures"), _code_span,
        _cov.get("language_detection_skips"))
    if cleanup:
        lines.insert(3, cleanup)
    # #3798: how old the scanners' advisory data was. The warning lands above the
    # dates, and neither moves the gate or certification.
    advisory = advisory_data.line(_cov.get("advisory_data"))
    if advisory:
        lines.insert(3, "**Advisory data:** %s" % advisory)
    stale = advisory_data.warning(_cov.get("advisory_data"))
    if stale:
        lines.insert(3, "**Advisory data warning:** %s" % stale)
    for line in reversed(build_disclosure.not_run_lines(_cov)):   # #3265
        lines.insert(3, "**Tool not run:** %s" % line)
    lines[3:3] = ["**Provenance:** %s" % _code_span(line)        # #3270
                  for line in build_disclosure.provenance_lines(report["meta"])]
    rz = (report["meta"].get("coverage") or {}).get("resume") or {}
    _fo = rz.get("fan_out") or {}
    _vf = rz.get("verify") or {}
    _fo_pending = _fo.get("pending") or 0
    _vf_pending = _vf.get("pending") or 0
    if _fo_pending or _vf_pending:
        total_pending = _fo_pending + _vf_pending
        resume_line = "**Resume:** fan-out %d/%d done, verify %d/%d done (%d pending)" % (
            _fo.get("done", 0), _fo.get("total", 0),
            _vf.get("done", 0), _vf.get("total", 0),
            total_pending)
        insert_idx = 4 if not s.get("coverage_certified", True) else 3
        lines.insert(insert_idx, resume_line)
    # #1681 Plan 2: coded BEFORE the integrity inserts below so integrity stays
    # on top of it -- each `lines.insert(3, …)` in this function lands ABOVE
    # whatever was already there (#1701's comment above pins the direction),
    # so the LATER an insert is coded, the HIGHER it renders. An artifact-trust
    # problem outranks a disclosure about a target's own config.
    cfg_line = _config_line(report["meta"].get("config"))
    if cfg_line:
        lines.insert(3, cfg_line)
    # 5.1 surface 3: a person reading the report must meet the host-capability
    # limitation without opening JSON -- the same reason tools_absent and
    # produced_noscan are surfaced in the body rather than buried in the
    # JSON. Rendered on EVERY report, including the all-proven one: 5.1's
    # inverse says the absence of a warning must mean "measured and proven",
    # which only holds if the proven case is stated here rather than left
    # implicit. `host_capabilities` may be absent, None, or a malformed
    # non-dict shape (a foreign report.json fed to --compare, or a hand-built
    # test fixture) -- fail closed to {} rather than raising; host_disclosure
    # itself then fails closed on a non-str host / non-dict capabilities.
    hc = report["meta"].get("host_capabilities")
    hc = hc if isinstance(hc, dict) else {}
    # D10 N3: `cli_flags` travels with the rest of the envelope. Rebuilding it
    # from two keys dropped every operational fact before this surface could
    # say it, so the one line an operator needed -- "replies are not
    # schema-constrained this run" -- reached stderr and nothing else.
    envelope = {"host": hc.get("host"), "capabilities": hc.get("capabilities"),
                hosts.CLI_FLAGS: hc.get(hosts.CLI_FLAGS)}
    lines.insert(3, "**Host capabilities:** %s" % host_disclosure.headline(envelope))
    for gap in reversed(host_disclosure.lines(envelope) + host_disclosure.notes(envelope)):
        lines.insert(4, "  - %s" % gap)
    # ARC-3284703909 (#1761): one loop over `integrity.INTEGRITY_KEYS`, which
    # owns both which keys sink certification and the line each one prints. The
    # three hand-written inserts this replaced named three of FOURTEEN sinking
    # keys, so ten had no line of their own on this summary and nine of those
    # were named nowhere on it at all -- it said the bare word "incomplete" for
    # them, the hole #1644 closed for `tools_manifest_invalid` alone.
    # A key renders on exactly the truthiness that sinks `integrity_ok`, so the
    # summary and the gate cannot drift; the table's comment owns the order.
    # `evidence_text` neutralizes and bounds its own return (#1829
    # SEC-798292895), so this loop composes only the table's own sentences.
    integ = report["meta"].get("integrity") or {}
    for key, spec in integrity_mod.INTEGRITY_KEYS.items():
        value = integ.get(key)
        if not value or not spec.sentence:
            continue
        body = spec.sentence
        if "%s" in body:
            body = body % integrity_mod.evidence_text(key, value)
        lines.insert(3, "**%s:** %s" % ("Integrity" if spec.sinks else "Note", body))
    # #3736: a report an earlier build made by a delta review still renders. Nothing of
    # the delta is drawn; one fixed line says what kind of report this is.
    if was_delta_review(report):
        lines.insert(3, "**Delta review:** %s" % DELTA_REVIEW_NOTE)
    for g in report["groups"]:
        # #3672: the worst gate-eligible severity per panel, read back from the stored
        # rollup letter. The JSON keeps `panel_grades`.
        pg = g.get("panel_grades") if isinstance(g.get("panel_grades"), dict) else {}
        worst = " / ".join("%s %s" % (p, grading_mod.worst_severity_of(pg.get(p)))
                           for p in findings_mod.PANEL_ORDER)
        lines.append("- **%s** — %s" % (tool_base.inert_text(g["name"]), worst))
    lines.append("")
    lines.append("## Top findings")
    for f in sorted(report["findings"], key=findings_mod._issue_sort)[:10]:
        loc = f.get("location") or {}
        where = "%s:%s" % (loc.get("file", "?"), loc.get("line_start", "?"))
        chips = []
        c = f.get("citations") or {}
        for w in (c.get("cwe") or []):
            chips.append(w.get("id", ""))
        chips += (c.get("owasp") or [])
        if c.get("ssvc"):
            chips.append("SSVC:%s" % c["ssvc"].get("decision", ""))
        if c.get("epss"):
            chips.append("EPSS:%.2f" % max(e.get("score", 0.0) for e in c["epss"]))
        ev_status = (f.get("evidence") or {}).get("status", "unverified")
        suffix = (" — " + ", ".join(x for x in chips if x)) if chips else ""
        cor = " ⁂corroborated" if f.get("corroborated") else ""
        lines.append("- `[%s]` **%s** %s (%s) [%s·%s%s]%s" % (
            f["severity"], f.get("title", ""), where, f["confidence"], ev_status,
            f.get("panel", ""), cor, suffix))
    lines.extend(rejected_scanner_lines(report["meta"].get("rejected_scanner_findings")))
    integ = (report.get("cross_panel") or {}).get("integration_findings") or []
    if integ:
        lines.append("")
        lines.append("## Cross-panel corroboration")
        for it in integ:
            loc = it.get("location") or {}
            lines.append("- `[%s]` %s:%s — %s (%s)" % (
                it.get("severity", ""), loc.get("file", "?"),
                loc.get("line_start", "?"), ", ".join(it.get("panels") or []),
                ", ".join(it.get("categories") or [])))
    # #3673: an OFF gate, or a refused request for one, is said FIRST: above the grade line
    # and above every insert made at index 3. Done last, so no other index moves.
    notices = config_schema.gate_notices(s, report["meta"].get("config"))
    lines[2:2] = [line for notice in notices for line in ("**%s**" % notice, "")]
    return "\n".join(lines)

def redact_report_secrets(report):
    """#run7 SEC-B2C: mask unambiguous secret formats (GitHub/OpenAI/AWS/Slack/
    Google tokens, PEM private keys) in EVERY string in the report, at any
    depth, BEFORE it reaches any shareable artifact -- report.json, the split
    parts, the -discarded.json sibling, report.json.html, the X0X candidates,
    the X0X failure sidecar and the terminal summary all read from this one
    dict. The failure sidecar also redacts its bounded diagnostic explicitly.

    Reviewers are instructed to write [REDACTED], but a credential one of them
    quoted-but-didn't-redact would otherwise flow verbatim into the pipeline's
    final, shareable output surface. Defense-in-depth backstop layered on the
    prompt-level instruction; single-sourced with the driver's tool-output
    redaction via scripts.redact so the two can never drift.

    #1634: this used to rewrite `findings` and `discarded_claims` only, which
    made it a list a producer had to be REMEMBERED for -- and build_report had
    already copied finding titles into `summary.top_issues` and
    `groups[].key_findings`, so a token in a title survived into the summary
    and the HTML. Walking the whole tree makes the backstop total: `meta`,
    `summary`, `groups`, `cross_panel` and anything a future producer
    adds are covered without being named here. Structured fields are safe by
    construction -- the patterns are anchored to well-formed secret formats, so
    ids, codes, grades, hashes, file paths and the verbatim
    `meta.host_capabilities` posture come back byte-identical (pinned by
    test_structured_sections_survive_the_walk).

    This is the second layer: synthesize also redacts the findings BEFORE
    build_report, so derived fields are computed from masked text rather than
    masked afterwards. Redaction is idempotent, so both running is a no-op on
    text the first pass already handled.

    Mutates `report` in place (callers keep reading the same dict) and returns
    it; key order is preserved, and it is part of the artifact."""
    redacted = redact.redact_tree(report)
    report.clear()
    report.update(redacted)
    # #3825 gates 1: the schema pins an advisory record's shape, and a mask can make
    # two distinct ids one, as a reviewer's finding can carry a record with none.
    # Such a record is dropped here, the last step before any artifact and after
    # the last thing that changes one, and the finding is kept.
    for key in ("findings", "discarded_claims"):
        evidence_mod.drop_unreadable_advisory_records(report.get(key))
    return report

PARTS_FINDINGS = "parts_findings"


def finding_origin(finding):
    """#3667: `tool:<name>` for a tool-sourced finding, else "agent"."""
    source = str(finding.get("source") or "")
    return source if source.startswith("tool:") else "agent"


def write_report(report, out_path, max_bytes=800000):
    """Write report to JSON file, splitting into parts if size exceeds max_bytes.
    Stage every file before publishing siblings, then the main report (#1124).

    #3667: a split report's main file says what each part holds,
    `meta.parts_findings` = {part basename: {origin: count}}, so a reader of the
    main file alone sees where every scanner's findings went. The same map is
    set on the CALLER's `report["meta"]` (popped when this write did not split),
    so the terminal summary and the HTML, rendered from the in-memory report,
    can say it too.
    """
    caller_meta = report.get("meta") if isinstance(report.get("meta"), dict) else None
    if caller_meta is not None:
        caller_meta.pop(PARTS_FINDINGS, None)
    out_dir = os.path.dirname(os.path.abspath(out_path)) or "."
    stem, ext = os.path.splitext(out_path)

    # #15: discarded_claims carries every rejected claim's full advisor prose and
    # grows with the REJECTED set — precisely when verification works well. Left
    # inline it blew base_bytes past max_bytes and floored chunk_limit to 1000, so
    # every finding became its own part (417 files on run-6). When the report won't
    # fit one file, write discarded to a sibling artifact and keep a pointer+count.
    discarded_sibling = None
    if len(json.dumps(report, indent=2).encode("utf-8")) > max_bytes and report.get("discarded_claims"):
        _disc = report.get("discarded_claims") or []
        report = dict(report)
        report["meta"] = dict(report.get("meta") or {})
        _dpath = "%s-discarded%s" % (stem, ext)
        report["meta"]["discarded_claims_file"] = os.path.basename(_dpath)
        report["meta"]["discarded_claims_count"] = len(_disc)
        report["discarded_claims"] = []
        discarded_sibling = (_dpath, {"discarded_claims": _disc})

    blob = json.dumps(report, indent=2)
    findings = list(report.get("findings") or [])
    if len(blob.encode("utf-8")) <= max_bytes or len(findings) <= 1:
        targets = [(out_path, blob)]
        if discarded_sibling:
            targets.append((discarded_sibling[0], json.dumps(discarded_sibling[1], indent=2)))
        return safe_write.publish_texts(
            (path, os.path.join(out_dir, ".report-%s.tmp" % uuid.uuid4().hex), text)
            for path, text in targets)
    main_report = dict(report)
    main_report["meta"] = dict(report.get("meta") or {})

    empty_doc = dict(report)
    empty_doc["findings"] = []
    base_bytes = len(json.dumps(empty_doc, indent=2).encode("utf-8"))
    if base_bytes >= max_bytes:
        # #15: even with findings removed (discarded_claims already split to a
        # sibling), the base exceeds the budget, so chunk_limit floors to 1000 and
        # findings pack ~1/part. Disclose it LOUDLY rather than silently floor; the
        # per-part sanity check below flags the degenerate output too. In practice
        # this only fires for a genuinely bloated meta or a deliberately tiny
        # max_bytes — the real run-6 cause (inline discarded_claims) is gone.
        print("WARNING (#15): report base is %d bytes >= max_bytes %d — findings "
              "will floor to ~1/part; discarded_claims already split out, so "
              "investigate meta bloat if this is a production report."
              % (base_bytes, max_bytes), file=sys.stderr)
    chunk_limit = max(1000, max_bytes - base_bytes - 500)

    chunks = []
    current_chunk: list[dict] = []
    # With indent=2, nesting one standalone finding adds four spaces to each
    # line. The non-empty wrapper is fixed; later items add a comma and newline.
    wrapper_bytes = len(b'{\n  "findings": [\n\n  ]\n}')
    current_bytes = wrapper_bytes
    for f in findings:
        item = json.dumps(f, indent=2)
        item_bytes = len(item.encode("utf-8")) + 4 * (item.count("\n") + 1)
        added_bytes = item_bytes + (2 if current_chunk else 0)
        if current_chunk and current_bytes + added_bytes > chunk_limit:
            chunks.append(current_chunk)
            current_chunk = [f]
            current_bytes = wrapper_bytes + item_bytes
        else:
            current_chunk.append(f)
            current_bytes += added_bytes
    if current_chunk:
        chunks.append(current_chunk)

    if len(chunks) <= 1:
        half = max(1, len(findings) // 2)
        chunks = [findings[:half], findings[half:]]

    if len(findings) >= 20 and len(chunks) * 2 > len(findings):
        # #15: a mean under 2 findings/part on a large report is the chunk-limit
        # pathology signature. The base_bytes guard above catches the extreme case;
        # this warns on the merely-degenerate one.
        print("WARNING (#15): %d findings split into %d parts (~%.1f/part) — "
              "possible chunk-limit pathology." % (len(findings), len(chunks),
              len(findings) / max(1, len(chunks))), file=sys.stderr)

    part_files = []
    part_paths = []
    for idx in range(1, len(chunks)):
        pname = "%s_part%d%s" % (stem, idx + 1, ext)
        part_paths.append(pname)
        part_files.append(os.path.basename(pname))

    main_report["meta"]["parts"] = part_files
    parts_findings = {}
    for idx in range(1, len(chunks)):
        counts: dict[str, int] = {}
        for f in chunks[idx]:
            origin = finding_origin(f)
            counts[origin] = counts.get(origin, 0) + 1
        parts_findings[part_files[idx - 1]] = {k: counts[k] for k in sorted(counts)}
    main_report["meta"][PARTS_FINDINGS] = parts_findings
    if caller_meta is not None:
        caller_meta[PARTS_FINDINGS] = parts_findings
    main_report["findings"] = chunks[0]

    all_targets = [(out_path, main_report)]
    for idx in range(1, len(chunks)):
        all_targets.append((part_paths[idx - 1], {"findings": chunks[idx]}))
    if discarded_sibling:
        all_targets.append(discarded_sibling)

    return safe_write.publish_texts(
        (path, os.path.join(out_dir, ".part-%s.tmp" % uuid.uuid4().hex),
         json.dumps(content, indent=2)) for path, content in all_targets)


def _derive_html_path(json_path):
    if json_path.lower().endswith(".json"):
        return json_path + ".html"
    return os.path.join(json_path, "report.html")

def _loads(text):
    """`json.loads`, refusing a document nested past the depth bound FIRST (#3741): the
    decoder recurses per bracket, so a 100,000-deep report raised RecursionError, which
    no reader of a report catches. The refusal is a `ValueError` like any bad JSON."""
    return json.loads(tolerant_json.depth_checked(text))


def _read_json_report(path):
    """Load a JSON report for --compare, MERGING meta.parts continuation files.

    #run7 ARC-D1A: a large report is split into `<stem>_partN.json` with the
    part list in meta.parts (write_report); a bare json.load here returned only
    the main file, so --compare silently dropped every part2+ finding and the
    new/resolved/severity-changed counts were wrong with no warning. Merge the
    parts' findings + discarded_claims (reusing reconcile's #1122 path
    confinement) while KEEPING the main report's meta/summary for the compare
    view. A referenced part that can't be read fails LOUD (None), never a silent
    partial compare. No lone surrogate (#2960). None (printed error) on any failure."""
    import scripts.reconcile as reconcile
    try:
        with open(path, encoding="utf-8") as fh:
            report = _loads(fh.read())
    except OSError as e:
        print("ERROR: cannot read %s: %s" % (path, e), file=sys.stderr)
        return None
    except ValueError as e:
        print("ERROR: invalid JSON in %s: %s" % (path, e), file=sys.stderr)
        return None
    meta = report.get("meta") or {}
    parts = meta.get("parts") or []
    # #run9 ARC-D1A: a large report ALSO spills discarded_claims to a
    # `<stem>-discarded.json` sibling with a meta.discarded_claims_file pointer
    # (write_report #15) -- independent of the meta.parts findings-chunking, so it
    # can appear with NO parts. Following only meta.parts silently dropped every
    # rejected claim from --compare. Merge the sibling too, same confinement.
    disc_file = meta.get("discarded_claims_file")
    if parts or disc_file:
        base_dir = os.path.dirname(os.path.abspath(path))
        findings = list(report.get("findings") or [])
        discarded = list(report.get("discarded_claims") or [])
        for part in parts:
            try:
                ppath = reconcile._resolve_part_path(base_dir, part)
                with open(ppath, encoding="utf-8") as fh:
                    pdata = _loads(fh.read())
            except (OSError, ValueError) as e:
                print("ERROR: --compare report %s references part %r that could not "
                      "be read (%s); the comparison would be incomplete"
                      % (path, part, e), file=sys.stderr)
                return None
            findings.extend(pdata.get("findings") or [])
            discarded.extend(pdata.get("discarded_claims") or [])
        if disc_file:
            try:
                dpath = reconcile._resolve_part_path(base_dir, disc_file)
                with open(dpath, encoding="utf-8") as fh:
                    ddata = _loads(fh.read())
            except (OSError, ValueError) as e:
                print("ERROR: --compare report %s references discarded_claims_file %r "
                      "that could not be read (%s); the comparison would be incomplete"
                      % (path, disc_file, e), file=sys.stderr)
                return None
            discarded.extend(ddata.get("discarded_claims") or [])
        report["findings"] = findings
        report["discarded_claims"] = discarded
    return inert.surrogate_free(report)

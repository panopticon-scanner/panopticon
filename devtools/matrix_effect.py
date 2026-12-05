#!/usr/bin/env python3
"""What a different setup draft does to a review, set against the review's own noise (#3729).

The measurement: a few repos, a few frozen setup drafts of each, and two or more full
reviews under each draft. This turns the saved reports into aggregates. It runs nothing,
imports nothing from the folder it reads, and prints no text a report holds.

    python3 devtools/matrix_effect.py ROOT [--out effect.json] [--line-bucket 20]
                                      [--dirt-is-state-folder]

INPUT. `ROOT/<repo>/<draft>/<run>/`, each run folder holding:

- the run's final report, as exactly one file: `report.json`, or a single
  `<tag>-report.json`. Two candidates are refused, because picking one would be a guess.
  Continuation parts its `meta.parts` names are read from the same folder, by file name
  only; a part that is the report itself, or is listed twice, is refused. Each part must
  hold the findings `meta.parts_findings` records for it, counted by origin: one finding
  more or fewer is refused, because a part cut short would score as a quieter run.
- the config that run used, under the name a repo commits it by
  (`repo_config.CONFIG_NAMES[0]`; `--help` and every refusal spell it).

Folder names are the only names printed, so each must be a plain label: letters, digits,
`.`, `_` and `-`, at most 64, starting with a letter or digit. A hidden entry (a leading
`.`) and a file where a folder is expected are ignored. A name that is no label is refused
by its level and position, and is not printed.

SYMLINKS. A symlink at ROOT or beneath it is never followed: not the last name of ROOT
itself, not a folder under it, not a report, a part or a config. The folders ABOVE ROOT
are not looked at: a link among them is followed as the system follows it, because that
path is the operator's own.

WHAT IT REPORTS, per repo. A WITHIN pair is two runs of one draft: the review's own noise.
A BETWEEN pair is two runs of different drafts.

- The HIGH+CRITICAL set per run, for two populations: ALL ACTIVE (every HIGH or CRITICAL
  finding the report holds, less any marked rejected) and GATE-ELIGIBLE (the ones the gate
  and the health score count). Per pair, the Jaccard similarity of the two sets; then its
  mean, lowest and highest within and between. Two empty sets are identical (1.0).
- GATE-ELIGIBLE is the gate's own rule (`verdicts.counts_on_its_own`), read off the
  report: a confirmed evidence status (`evidence.GATE_ELIGIBLE_DEFAULT`), or any status but
  rejected when the run's `summary.gate_policy` is `include_unverified`; and never a
  finding its path took out of the gate (`gate.eligible: false`, #3755). This differs on
  purpose from `matrix_stability.py`, which reads the evidence status alone: what the gate
  counted is what this measurement is about.
- The gate verdict per run, and how many pairs differ, within and between.
- The health score per run, and the absolute difference per pair: mean, lowest and highest
  within and between; with each draft's range and the range over all runs.
- The CRITICAL and HIGH counts per run, and the absolute difference per pair the same way.
- The HEADLINE: the between mean minus the within mean, for each measure. For Jaccard a
  negative headline means a different draft moves the set more than a rerun does; for
  every other measure a positive one does.
- Two drafts that realise one matrix (`meta.matrix.matrix_fingerprint`) are still counted
  as between, as the folders say, and named. The headline is given a second time with
  those pairs left out.

FINDING IDENTITY. What makes two findings from two runs the same finding:

- A tool finding (`source: tool:<name>`): its `fingerprint`.
- An agent finding: (`code`, `location.file` less a leading `./`, line bucket). The bucket
  is `(line_start - 1) // N`, N = `--line-bucket` (default 20), so lines 1-20 share one and
  21-40 the next. A finding with no line is in its file's one "no line" bucket, and one
  with no location in one "no file" bucket. With no `code`, `category` stands in, and the
  output counts those identities.
- A run's set holds each identity once.

A fixed bucket splits some citations that sit either side of an edge, and each split
scores as two findings. The splits do not cancel out of the headline: a draft whose runs
cite a finding one line further on than another draft's runs, across an edge, scores as
having found something else, and that between-draft difference is the edge's alone. Score
again with another `--line-bucket` to see how much of a number is edges.

MISSING, NOT SCORED. A run folder with no report file is a missing run. A draft with
fewer than 2 runs is listed as missing. A repo left with one scored draft gets its within
numbers and no between ones.

REFUSED, exit 2, nothing scored:

- a report that is not JSON, does not match `skill/reference/report-schema.json`, or lacks
  a field the scoring reads: `meta.matrix` with its `matrix_fingerprint` and
  `config_sha256`, `meta.target_commit`, `summary.gate_policy`, `summary.health` with its
  `score` and `basis.review_type`, and `fingerprint` on a HIGH or CRITICAL tool finding;
- a report whose gate counted findings the report does not hold (a positive count in
  `meta.coverage.tools_suppressed_gated`, which a redteam run writes for the vendored
  findings it kept out of the body): its gate verdict and health score rest on findings
  this tool cannot see, so its set would not be the one the run was graded on;
- within a repo: runs that differ in version, security mode, the gate's own security mode
  (`meta.gate_security_mode`), gate policy, `--fail-on` or profile, or a run that is not
  a full review. A report that does not HOLD one of those fields is refused too: two
  reports that both lack a field do not agree on it;
- a continuation part that does not hold the findings `meta.parts_findings` records for
  it, or a report with parts and no such record;
- within a draft: runs whose matrix differs (the draft was not frozen), or whose commit
  differs (they did not review one tree);
- a config file that is missing, or whose hash is not the report's
  `meta.matrix.config_sha256`: each report is tied to the config beside it;
- a dirty tree, with the two exceptions under DIRTY TREES;
- an output that cannot be written, `--out` or stdout. `--out` is written first, so when
  stdout fails the refusal says that `--out` was written.

A refusal names the run folder and, for a schema mismatch, the place in the SCHEMA. It
never quotes the report: jsonschema's own messages do, so they are not printed.

COMMITS. A draft's runs must name one commit. Two drafts may name two: a measurement that
commits each draft's config makes one commit per draft. The output then counts the
commits and says what it cannot check. A report names its commit and holds no digest of
the tree it reviewed, so nothing here shows that two drafts' commits differ only in the
config. That is the measurement's own setup to guarantee.

DIRTY TREES. A report says THAT its tree was dirty (`meta.target_dirty`), never what was
dirty. A dirty run is scored in two cases, and counted in the notes in both:

- the report says its matrix is a working-tree file: an uncommitted config is itself the
  dirt, though other changes cannot be ruled out;
- the operator passes `--dirt-is-state-folder`, which says: the only dirt in every tree
  was panopticon's own state folder, which a run writes inside the tree it reviews. The
  tool cannot check that. It takes the operator's word and prints that it did.

OUTPUT IS AGGREGATES ONLY: folder names, numbers, the four gate words and fixed text, on
stdout (markdown), in `--out` (JSON) and on stderr. No title, path, code, message, target
name, commit or hash. An unexpected error prints its type and line, never its text;
`--debug` shows the traceback, which may quote a report, for local reading.

`--out` is written to a new file beside its destination and moved into place. The
destination is never opened: a symlink there is replaced, not written through, and a write
that fails or is interrupted leaves the file that was there as it was. The file is the
user's alone to read (mode 0600).

EXIT CODES. 0 scored, 2 refused, 3 an error of the tool's own.

No pass/fail thresholds: those are the owner's to set from the numbers.
"""
import argparse
import itertools
import json
import os
import re
import stat
import sys
import tempfile
import traceback
if __name__ == "__main__":  # run by path: puts skill/ on sys.path (#3505)
    import runpy
    runpy.run_path(os.path.join(os.path.dirname(os.path.realpath(__file__)), "_skill_bootstrap.py"))
import scripts.evidence as evidence
import scripts.matrix_provenance as matrix_provenance
import scripts.repo_config as repo_config
import scripts.synth.validate_schema as validate_schema
import scripts.tolerant_json as tolerant_json

REFUSED = 2
INTERNAL_ERROR = 3
DEFAULT_LINE_BUCKET = 20
REPORT_NAME = "report.json"
REPORT_SUFFIX = "-report.json"          # `<tag>-report.json`, the name a run writes
REPORT = "the report"                   # what a refusal calls it: its file name is the run's
CONFIG_NAME = repo_config.CONFIG_NAMES[0]       # #1681: only repo_config spells the name
# A report file is split near 800 KB (`render.write_report`); this is far above any one file.
MAX_REPORT_BYTES = 64 * 1024 * 1024
LABEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
ESCALATION = ("CRITICAL", "HIGH")
GATES = ("PASS", "FAIL", "OFF", "INCONCLUSIVE")
ALL_ACTIVE, GATE_ELIGIBLE = "all_active", "gate_eligible"
POPULATIONS = (ALL_ACTIVE, GATE_ELIGIBLE)
POPULATION_WORDS = {ALL_ACTIVE: "all active", GATE_ELIGIBLE: "gate-eligible"}
WITHIN, BETWEEN, BETWEEN_DISTINCT = "within", "between", "between_distinct_matrices"
# Schema places shown in a refusal; the rest are counted.
PLACES_SHOWN = 5
# `meta.parts_findings`, as `render.write_report` names it: {part: {origin: count}}.
PARTS_FINDINGS = "parts_findings"
# `meta.coverage.tools_suppressed_gated`: {reason: count} of the findings a redteam gate
# counted and the report body does not hold. The reasons come from the target's paths, so
# only their sum is ever printed.
SUPPRESSED_GATED = "tools_suppressed_gated"
DIRT_FLAG = "--dirt-is-state-folder"
# What a repo's runs must share: (what the refusal calls it, the keys to the field). Every
# report must HOLD each field. Its value may be null where the schema lets it be (a run
# with no `--fail-on` records a null one); a field that is not there is refused, because
# two reports that both lack it would otherwise pass as agreeing.
SHARED = (
    ("the panopticon version", ("meta", "version")),
    ("the security mode", ("meta", "security_mode")),
    # The mode the gate ran under: the controller's own flag, never the target's file.
    ("the gate's security mode", ("meta", "gate_security_mode")),
    ("the gate policy", ("summary", "gate_policy")),
    ("--fail-on", ("summary", "gate_severities", "fail_on")),
    ("the profile", ("summary", "health", "basis", "profile")),
)
# What a DRAFT's runs must share: (the key in a read run, what the refusal says). Two drafts
# may differ in both: another matrix is what a draft is, and a measurement that commits each
# draft's config has one commit per draft.
FROZEN = (
    ("matrix", "its runs did not use one matrix, so the draft was not frozen"),
    ("commit", "its runs name more than one commit, so they did not review one tree"),
)


class Refused(Exception):
    """The input cannot be scored; the message says why, and quotes no report."""


def rules(bucket):
    """The rules the numbers were made by, printed at the top of both outputs."""
    return [
        "Finding identity: a tool finding by its fingerprint; an agent finding by (code, file, "
        "line bucket). With no code, the category stands in.",
        "Line bucket: (line_start - 1) // %d, so lines 1-%d share a bucket and %d-%d the next. "
        "A finding with no line is in its file's one no-line bucket." % (
            bucket, bucket, bucket + 1, 2 * bucket),
        "Populations: all active is every HIGH or CRITICAL finding the report holds, less any "
        "marked rejected; gate-eligible is the ones the gate and the health score count.",
        "Gate-eligible, as the gate itself decides it: evidence status %s; or any status but "
        "rejected when the run's gate policy is include_unverified; and never a finding its "
        "path took out of the gate (the report marks it gate.eligible false)." % (
            ", ".join(sorted(evidence.GATE_ELIGIBLE_DEFAULT))),
        "Pairs: within is two runs of one draft; between is two runs of different drafts.",
        "Jaccard: shared identities over all identities of the two sets; two empty sets "
        "score 1.0.",
        "Differences (health, CRITICAL, HIGH) are absolute, per pair. A gate change is a pair "
        "whose two verdicts differ.",
        "Headline: the between mean minus the within mean. For Jaccard a negative headline "
        "means a different draft moves the set more than a rerun does; for every other "
        "measure a positive one does.",
        "Drafts that realise one matrix are counted as between, as the folders say. The "
        "second headline leaves those pairs out.",
    ]


# ---------------------------------------------------------------------------
# Reading: files as data, never through a symlink at ROOT or beneath it, never quoted in
# an error.
# ---------------------------------------------------------------------------
def _is_symlink(root):
    """Is the ROOT argument a symlink? A trailing `/` or `/.` makes the system follow the
    link before it can be looked at, so those are taken off first."""
    while True:
        stem, last = os.path.split(root)
        if last not in ("", os.curdir) or stem == root:
            return os.path.islink(root)
        root = stem


def _folders(path, where, level):
    """The label-named folders in `path`, sorted; `level` is what they are (repo, draft or
    run). Hidden entries and files are ignored. A name that is no label is refused by its
    level and position, never printed: it has not passed the check that makes it printable."""
    try:
        entries = sorted(os.scandir(path), key=lambda entry: entry.name)
    except OSError as exc:
        raise Refused("%s cannot be listed (%s)" % (where, exc.strerror or "unreadable"))
    names = []
    for entry in entries:
        if entry.name.startswith("."):
            continue
        if entry.is_symlink():
            if os.path.isdir(entry.path):
                raise Refused("%s holds a symlinked %s folder; a symlink under ROOT is never "
                              "followed, so copy the folder in" % (where, level))
            continue
        if entry.is_dir(follow_symlinks=False):
            names.append(entry.name)
    for position, name in enumerate(names, 1):
        if not LABEL.fullmatch(name):
            raise Refused("%s: %s folder %d of %d (in name order) has a name that is not a plain "
                          "label: letters, digits, '.', '_' and '-', at most 64, starting with a "
                          "letter or digit" % (where, level, position, len(names)))
    return names


def _read(path, limit, what, where, missing_ok=False, seen=None):
    """The text of the regular file at `path`; None for an absent one when `missing_ok`.
    `seen` collects the identity of each file read for one run, and a file met twice is
    refused: read again, its findings would be counted twice."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(path, flags)
    except FileNotFoundError:
        if missing_ok:
            return None
        raise Refused("%s has no %s" % (where, what))
    except OSError as exc:
        raise Refused("%s: %s cannot be opened; it must be a regular file, not a symlink (%s)"
                      % (where, what, exc.strerror or "unreadable"))
    try:
        info = os.fstat(fd)
        regular = stat.S_ISREG(info.st_mode)
    except OSError:
        regular = False
    if not regular:
        os.close(fd)
        raise Refused("%s: %s is not a regular file" % (where, what))
    if seen is not None:
        if (info.st_dev, info.st_ino) in seen:
            os.close(fd)
            raise Refused("%s: %s is a file this run already read (the report itself, or a "
                          "part listed twice)" % (where, what))
        seen.add((info.st_dev, info.st_ino))
    with os.fdopen(fd, "rb") as handle:
        data = handle.read(limit + 1)
    if len(data) > limit:
        raise Refused("%s: %s is over %d bytes" % (where, what, limit))
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        raise Refused("%s: %s is not UTF-8" % (where, what))


def _no_constant(_name):
    raise ValueError("NaN or an infinity")


def _json(text, what, where):
    """`text` parsed. NaN, an infinity and nesting past the depth bound are malformed."""
    try:
        return json.loads(tolerant_json.depth_checked(text), parse_constant=_no_constant)
    except json.JSONDecodeError as exc:         # its message can quote a character: not printed
        why = ("nested deeper than %d levels" % tolerant_json.MAX_JSON_DEPTH
               if isinstance(exc, tolerant_json.TooDeep)
               else "line %d, column %d" % (exc.lineno, exc.colno))
        raise Refused("%s: %s is not valid JSON (%s)" % (where, what, why))
    except ValueError:
        raise Refused("%s: %s holds a number JSON does not allow (NaN, an infinity, or one "
                      "too long to read)" % (where, what))


def schema_validator():
    """A validator for `report-schema.json`. A report that cannot be validated is not scored."""
    try:
        import jsonschema
    except ImportError:
        raise Refused("jsonschema is not installed, so no report can be validated")
    path = os.path.join(validate_schema.REFERENCE_DIR, validate_schema.REPORT_SCHEMA)
    try:
        with open(path, encoding="utf-8") as handle:
            schema = json.load(handle)
    except (OSError, ValueError) as exc:        # our own file: its error text is ours
        raise Refused("%s cannot be read (%s)" % (validate_schema.REPORT_SCHEMA, exc))
    return jsonschema.Draft7Validator(schema)


def _validate(validator, report, where):
    """Refuse a report that does not match the schema, naming places in the SCHEMA only:
    each is built from the schema's own keywords and property names, never from the report."""
    places = sorted({"/".join(str(step) for step in error.absolute_schema_path)
                     for error in validator.iter_errors(report)})
    if places:
        more = len(places) - PLACES_SHOWN
        raise Refused("%s: %s does not match %s at: %s%s" % (
            where, REPORT, validate_schema.REPORT_SCHEMA, "; ".join(places[:PLACES_SHOWN]),
            " (and %d more)" % more if more > 0 else ""))


def origins(findings):
    """{origin: count}, as `render.write_report` counts a part into `meta.parts_findings`:
    a tool finding under its `tool:<name>` source, every other finding under "agent"."""
    counts: dict = {}
    for finding in findings:
        source = finding.get("source") if isinstance(finding, dict) else None
        origin = source if isinstance(source, str) and source.startswith("tool:") else "agent"
        counts[origin] = counts.get(origin, 0) + 1
    return counts


def _with_parts(report, folder, where, report_name, seen):
    """`report` with the findings of its continuation parts added, or None when it has none.
    A part that is the report itself, or is listed twice, is refused: either would count
    findings twice. So is a part that does not hold the findings the report records for it
    (`meta.parts_findings`): one cut short, or added to, would change every count."""
    parts = report["meta"].get("parts") or []
    recorded = report["meta"].get(PARTS_FINDINGS)
    if not parts:
        if recorded:                            # findings it holds no longer, in parts unnamed
            raise Refused("%s: %s records findings for %d continuation part(s) and lists none"
                          % (where, REPORT, len(recorded)))
        return None
    if not isinstance(recorded, dict):
        raise Refused("%s: %s names continuation parts and has no meta.%s to check them "
                      "against" % (where, REPORT, PARTS_FINDINGS))
    findings = list(report["findings"])
    for number, name in enumerate(parts, 1):
        what = "continuation part %d of %d" % (number, len(parts))
        if (not isinstance(name, str) or name in ("", ".", "..") or "\x00" in name
                or name != os.path.basename(name)):
            raise Refused("%s: %s is not named by a plain file name" % (where, what))
        if name == report_name:
            raise Refused("%s: %s names the report itself" % (where, what))
        if name in parts[:number - 1]:
            raise Refused("%s: %s is listed twice" % (where, what))
        part = _json(_read(os.path.join(folder, name), MAX_REPORT_BYTES, what, where, seen=seen),
                     what, where)
        if not isinstance(part, dict) or not isinstance(part.get("findings"), list):
            raise Refused("%s: %s has no findings list" % (where, what))
        if name not in recorded:
            raise Refused("%s: %s has no count in meta.%s" % (where, what, PARTS_FINDINGS))
        held, wanted = origins(part["findings"]), recorded[name]
        if held != wanted:
            total, expected = sum(held.values()), sum(wanted.values())
            if total != expected:
                raise Refused("%s: %s holds %d finding(s) where meta.%s records %d"
                              % (where, what, total, PARTS_FINDINGS, expected))
            raise Refused("%s: %s holds the %d finding(s) meta.%s records, but not from the "
                          "origins (which tool, or an agent) it records"
                          % (where, what, total, PARTS_FINDINGS))
        findings.extend(part["findings"])
    if len(recorded) != len(parts):             # every listed part is recorded, so: more
        raise Refused("%s: %s records findings for %d continuation part(s) and lists %d"
                      % (where, REPORT, len(recorded), len(parts)))
    return dict(report, findings=findings)


def _shared(report, where):
    """The value of each SHARED field, in order. A field that is not there is refused."""
    values = []
    for _what, keys in SHARED:
        value = report
        for key in keys:
            if not isinstance(value, dict) or key not in value:
                raise Refused("%s: %s has no %s" % (where, REPORT, ".".join(keys)))
            value = value[key]
        values.append(value)
    return values


def _need(mapping, key, field, where):
    if key not in mapping or mapping[key] is None:
        raise Refused("%s: %s has no %s" % (where, REPORT, field))
    return mapping[key]


def _report_name(folder, where):
    """The name of the run folder's ONE report file, or None for a folder with none (a
    missing run). It is `report.json` or a single `<tag>-report.json`; two candidates are
    refused, because picking one would be a guess."""
    try:
        names = sorted(name for name in os.listdir(folder) if not name.startswith("."))
    except OSError as exc:
        raise Refused("%s cannot be listed (%s)" % (where, exc.strerror or "unreadable"))
    found = [name for name in names if name == REPORT_NAME or name.endswith(REPORT_SUFFIX)]
    if len(found) > 1:
        raise Refused("%s holds %d report files; a run folder holds exactly one, named %s or "
                      "<tag>%s" % (where, len(found), REPORT_NAME, REPORT_SUFFIX))
    if found:
        return found[0]
    if any(name.endswith(".json") for name in names):
        raise Refused("%s holds JSON files but no report; save the run's final report as %s "
                      "or <tag>%s" % (where, REPORT_NAME, REPORT_SUFFIX))
    return None


# ---------------------------------------------------------------------------
# One run.
# ---------------------------------------------------------------------------
def identity(finding, bucket, where="the report"):
    """(the finding's identity, whether a code is part of it). See the module docstring."""
    if evidence.is_tool_sourced(finding):
        fingerprint = finding.get("fingerprint")
        if not isinstance(fingerprint, str) or not fingerprint:
            raise Refused("%s: %s has a HIGH or CRITICAL tool finding with no fingerprint"
                          % (where, REPORT))
        return ("tool", fingerprint), True
    code = finding.get("code")
    named = ("code", code) if code else ("category", finding["category"])
    location = finding.get("location")
    if location is None:
        return ("agent", named, None, None), bool(code)
    line = location.get("line_start")
    return ("agent", named, evidence.norm_path(location["file"]),
            None if line is None else (line - 1) // bucket), bool(code)


def counted(finding, policy):
    """Do the gate and the health score count this finding? `verdicts.counts_on_its_own`, read
    off the report: `gate` is on a finding only when its path took it out (#3755)."""
    if "gate" in finding:
        return False
    status = finding["evidence"]["status"]
    return status != "rejected" and (policy == "include_unverified"
                                     or status in evidence.GATE_ELIGIBLE_DEFAULT)


def populations(findings, policy, bucket, where="the report"):
    """Per population: the HIGH+CRITICAL identity set, the CRITICAL and HIGH counts, and
    how many of the identities had no code."""
    out: dict = {pop: {"set": set(), "CRITICAL": 0, "HIGH": 0, "uncoded": set()}
                 for pop in POPULATIONS}
    for finding in findings:
        severity = finding["severity"]
        if severity not in ESCALATION or finding["evidence"]["status"] == "rejected":
            continue
        key, coded = identity(finding, bucket, where)
        for pop in POPULATIONS:
            if pop == GATE_ELIGIBLE and not counted(finding, policy):
                continue
            out[pop]["set"].add(key)
            out[pop][severity] += 1
            if not coded:
                out[pop]["uncoded"].add(key)
    return {pop: {"set": frozenset(row["set"]), "CRITICAL": row["CRITICAL"], "HIGH": row["HIGH"],
                  "uncoded": len(row["uncoded"])} for pop, row in out.items()}


def read_run(folder, where, validator, bucket, dirt_is_state=False):
    """What one run folder says, or None when it holds no report (a missing run).
    `dirt_is_state` is the operator's word that a dirty tree was dirty only with
    panopticon's own state folder."""
    name = _report_name(folder, where)
    if name is None:
        return None
    seen: set = set()
    text = _read(os.path.join(folder, name), MAX_REPORT_BYTES, REPORT, where, seen=seen)
    config = _read(os.path.join(folder, CONFIG_NAME), repo_config.MAX_CONFIG_BYTES,
                   CONFIG_NAME, where)
    report = _json(text, REPORT, where)
    _validate(validator, report, where)
    merged = _with_parts(report, folder, where, name, seen)
    if merged is not None:
        _validate(validator, merged, where)
        report = merged
    meta, summary = report["meta"], report["summary"]
    unseen = sum((meta["coverage"].get(SUPPRESSED_GATED) or {}).values())
    if unseen:
        raise Refused("%s: the gate of %s counted %d finding(s) the report does not hold "
                      "(meta.coverage.%s), so its findings are not the set the run was "
                      "graded on" % (where, REPORT, unseen, SUPPRESSED_GATED))
    matrix = _need(meta, "matrix", "meta.matrix", where)
    fingerprint = _need(matrix, "matrix_fingerprint", "meta.matrix.matrix_fingerprint", where)
    recorded = _need(matrix, "config_sha256", "meta.matrix.config_sha256", where)
    commit = _need(meta, "target_commit", "meta.target_commit", where)
    policy = _need(summary, "gate_policy", "summary.gate_policy", where)
    health = _need(summary, "health", "summary.health", where)
    if "score" not in health:
        raise Refused("%s: %s has no summary.health.score" % (where, REPORT))
    basis = _need(health, "basis", "summary.health.basis", where)
    if basis["review_type"] != "full":
        raise Refused("%s is not a full review; only full reviews are scored" % where)
    gate = summary["gate"]
    if gate not in GATES:                       # the schema's own enum; never printed otherwise
        raise Refused("%s: %s has a gate verdict this tool does not know" % (where, REPORT))
    if matrix_provenance.text_digest(config) != recorded:
        raise Refused("%s: %s is not the config its report ran under (its hash is not the "
                      "report's meta.matrix.config_sha256)" % (where, CONFIG_NAME))
    fresh = matrix["origin"] == "working_tree"
    dirty = meta.get("target_dirty")
    if dirty and not fresh and not dirt_is_state:
        raise Refused("%s scanned a dirty tree and its matrix is not a working-tree file, so "
                      "the code it reviewed may not be the commit's. The report does not "
                      "record what was dirty: if it was only panopticon's own state folder, "
                      "say so with %s" % (where, DIRT_FLAG))
    return {"gate": gate, "health": health["score"], "matrix": fingerprint, "commit": commit,
            "dirty": dirty, "fresh": fresh, "shared": _shared(report, where),
            "populations": populations(report["findings"], policy, bucket, where)}


# ---------------------------------------------------------------------------
# One repo.
# ---------------------------------------------------------------------------
def jaccard(one, two):
    """|one & two| / |one | two|; two empty sets are identical."""
    union = one | two
    return 1.0 if not union else len(one & two) / len(union)


def _gap(one, two):
    """|one - two|, or None when either is not there to compare."""
    return None if one is None or two is None else abs(one - two)


def _mean(values):
    known = [value for value in values if value is not None]
    return sum(known) / len(known) if known else None


def _stats(values):
    """{pairs, mean, min, max} over the pairs that had a value."""
    known = [value for value in values if value is not None]
    if not known:
        return {"pairs": 0, "mean": None, "min": None, "max": None}
    return {"pairs": len(known), "mean": round(_mean(known), 4),
            "min": round(min(known), 4), "max": round(max(known), 4)}


def _range(values):
    known = [value for value in values if value is not None]
    return round(max(known) - min(known), 4) if known else None


def _measures(run_a, run_b):
    """Every measure of one pair of runs, keyed as the headline is."""
    row = {"gate": 1.0 if run_a["gate"] != run_b["gate"] else 0.0,
           "health": _gap(run_a["health"], run_b["health"])}
    for pop in POPULATIONS:
        a, b = run_a["populations"][pop], run_b["populations"][pop]
        row["%s.jaccard" % pop] = jaccard(a["set"], b["set"])
        row["%s.critical" % pop] = _gap(a["CRITICAL"], b["CRITICAL"])
        row["%s.high" % pop] = _gap(a["HIGH"], b["HIGH"])
    return row


MEASURES = (["%s.jaccard" % pop for pop in POPULATIONS] + ["gate", "health"]
            + ["%s.%s" % (pop, level) for pop in POPULATIONS for level in ("critical", "high")])


def _headline(groups, between):
    """Per measure, the `between` group's mean minus the within mean; None when either
    group has no pair with a value."""
    out = {}
    for measure in MEASURES:
        inside = _mean([row[measure] for row in groups[WITHIN]])
        across = _mean([row[measure] for row in groups[between]])
        out[measure] = None if inside is None or across is None else round(across - inside, 4)
    return out


def score_repo(name, drafts):
    """One repo's document. `drafts` is [(draft label, [(run label, run)])], every run read."""
    runs = [(draft, label, run) for draft, found in drafts for label, run in found]
    for position, (what, _keys) in enumerate(SHARED):
        if len({json.dumps(run["shared"][position]) for _d, _l, run in runs}) > 1:
            raise Refused("repo %s: its runs differ in %s, so they are not one measurement"
                          % (name, what))
    scored, missing = [], []
    for draft, found in drafts:
        if len(found) < 2:
            missing.append({"draft": draft, "runs_found": len(found)})
            continue
        for key, said in FROZEN:
            if len({run[key] for _label, run in found}) > 1:
                raise Refused("repo %s, draft %s: %s" % (name, draft, said))
        scored.append((draft, found))
    groups: dict = {WITHIN: [], BETWEEN: [], BETWEEN_DISTINCT: []}
    for _draft, found in scored:
        groups[WITHIN] += [_measures(a, b) for (_x, a), (_y, b)
                           in itertools.combinations(found, 2)]
    for (_one, found_a), (_two, found_b) in itertools.combinations(scored, 2):
        rows = [_measures(a, b) for (_x, a), (_y, b) in itertools.product(found_a, found_b)]
        groups[BETWEEN] += rows
        if found_a[0][1]["matrix"] != found_b[0][1]["matrix"]:
            groups[BETWEEN_DISTINCT] += rows
    by_matrix: dict = {}
    for draft, found in scored:
        by_matrix.setdefault(found[0][1]["matrix"], []).append(draft)
    scored_runs = [run for _draft, found in scored for _label, run in found]
    measures = {group: {measure: _stats([row[measure] for row in rows]) for measure in MEASURES}
                for group, rows in groups.items()}
    for group, rows in groups.items():
        measures[group]["gate"]["changed"] = int(sum(row["gate"] for row in rows))
    return {
        "repo": name,
        "drafts": [{"draft": draft, "runs": [{
            "run": label, "gate": run["gate"], "health": run["health"],
            **{pop: {"critical": run["populations"][pop]["CRITICAL"],
                     "high": run["populations"][pop]["HIGH"],
                     "set": len(run["populations"][pop]["set"]),
                     "no_code": run["populations"][pop]["uncoded"]} for pop in POPULATIONS}}
            for label, run in found]} for draft, found in scored],
        "missing": missing,
        "pairs": {group: len(rows) for group, rows in groups.items()},
        "notes": {
            "distinct_matrices": len(by_matrix),
            "same_matrix_drafts": sorted(names for names in by_matrix.values() if len(names) > 1),
            "commits": len({run["commit"] for run in scored_runs}),
            "dirty_tree_fresh_matrix_runs": sum(run["dirty"] is True and run["fresh"]
                                                for run in scored_runs),
            "dirty_tree_on_operator_word_runs": sum(run["dirty"] is True and not run["fresh"]
                                                    for run in scored_runs),
            "dirty_not_recorded_runs": sum(run["dirty"] is None for run in scored_runs),
            "health_none_runs": sum(run["health"] is None for run in scored_runs),
        },
        "measures": measures,
        "health_range": {"per_draft": {draft: _range([run["health"] for _label, run in found])
                                       for draft, found in scored},
                         "all_runs": _range([run["health"] for run in scored_runs])},
        "headline": _headline(groups, BETWEEN),
        "headline_distinct_matrices": _headline(groups, BETWEEN_DISTINCT),
    }


def measure(root, bucket=DEFAULT_LINE_BUCKET, dirt_is_state=False):
    """The whole document for the folder `root`. `dirt_is_state` is `--dirt-is-state-folder`."""
    if bucket < 1:
        raise Refused("--line-bucket must be 1 or more, got %d" % bucket)
    if _is_symlink(root):
        raise Refused("ROOT is a symlink; it is never followed, so name the folder itself")
    validator = schema_validator()
    repos = []
    for repo in _folders(root, "ROOT", "repo"):
        drafts = []
        for draft in _folders(os.path.join(root, repo), repo, "draft"):
            found = []
            where = "%s/%s" % (repo, draft)
            for label in _folders(os.path.join(root, repo, draft), where, "run"):
                run = read_run(os.path.join(root, repo, draft, label), "%s/%s" % (where, label),
                               validator, bucket, dirt_is_state)
                if run is not None:
                    found.append((label, run))
            drafts.append((draft, found))
        repos.append(score_repo(repo, drafts))
    if not repos:
        raise Refused("ROOT holds no repo folders")
    if not any(repo["drafts"] for repo in repos):
        raise Refused("no draft under ROOT has 2 runs, so there is nothing to score")
    measurable = {key: {measure_: [repo[key][measure_] for repo in repos
                                   if repo[key][measure_] is not None] for measure_ in MEASURES}
                  for key in ("headline", "headline_distinct_matrices")}
    return {
        "tool": "matrix_effect", "issue": 3729, "line_bucket": bucket, "rules": rules(bucket),
        "dirt_is_state_folder": bool(dirt_is_state),
        "repos": repos,
        "all_repos": {key: {measure_: {"repos": len(values),
                                       "mean": round(_mean(values), 4) if values else None}
                            for measure_, values in rows.items()}
                      for key, rows in measurable.items()},
    }


# ---------------------------------------------------------------------------
# The markdown: numbers, folder names, gate words and fixed text.
# ---------------------------------------------------------------------------
def _measure_words(measure_):
    if measure_ == "gate":
        return "Gate verdict changed (share of pairs)"
    if measure_ == "health":
        return "Health score difference"
    pop, kind = measure_.split(".")
    return {"jaccard": "HIGH+CRITICAL set Jaccard, %s",
            "critical": "CRITICAL count difference, %s",
            "high": "HIGH count difference, %s"}[kind] % POPULATION_WORDS[pop]


def _num(value, digits=3):
    if value is None:
        return "n/a"
    return str(value) if isinstance(value, int) else "%.*f" % (digits, value)


def _signed(value):
    return "n/a" if value is None else "%+.3f" % value


def _cell(stats, measure_):
    if not stats["pairs"]:
        return "n/a"
    if measure_ == "gate":
        return "%d of %d (%s)" % (stats["changed"], stats["pairs"], _num(stats["mean"]))
    return "%s (%s to %s) over %d" % (_num(stats["mean"]), _num(stats["min"]),
                                      _num(stats["max"]), stats["pairs"])


def _table(header, rows):
    return (["| " + " | ".join(header) + " |", "|" + "---|" * len(header)]
            + ["| " + " | ".join(row) + " |" for row in rows])


def _repo_lines(repo):
    pairs, notes = repo["pairs"], repo["notes"]
    lines = ["## Repo `%s`" % repo["repo"], ""]
    for row in repo["missing"]:
        lines.append("- MISSING: draft `%s` has %d run(s) and needs 2; it is not scored."
                     % (row["draft"], row["runs_found"]))
    if not repo["drafts"]:
        return lines + ["- No draft was scored.", ""]
    lines.append("- %d run(s) in %d scored draft(s), realising %d distinct matri%s. Pairs: %d "
                 "within, %d between." % (
                     sum(len(d["runs"]) for d in repo["drafts"]), len(repo["drafts"]),
                     notes["distinct_matrices"], "x" if notes["distinct_matrices"] == 1 else "ces",
                     pairs[WITHIN], pairs[BETWEEN]))
    if not pairs[BETWEEN]:
        lines.append("- BETWEEN NOT MEASURABLE: it needs 2 scored drafts.")
    for names in notes["same_matrix_drafts"]:
        lines.append("- SAME MATRIX: drafts %s realise one matrix. Their pairs are counted as "
                     "between; the second headline leaves them out (%d of %d between pairs "
                     "remain)." % (", ".join("`%s`" % n for n in names),
                                   pairs[BETWEEN_DISTINCT], pairs[BETWEEN]))
    if notes["commits"] > 1:
        lines.append("- COMMITS: the scored drafts were reviewed at %d commits. A report names "
                     "its commit and holds no digest of the tree, so nothing here checks that "
                     "the commits differ only in the config." % notes["commits"])
    if notes["dirty_tree_fresh_matrix_runs"]:
        lines.append("- %d run(s) scanned a dirty tree whose matrix is a working-tree file; "
                     "other uncommitted changes cannot be ruled out."
                     % notes["dirty_tree_fresh_matrix_runs"])
    if notes["dirty_tree_on_operator_word_runs"]:
        lines.append("- DIRTY, ON THE OPERATOR'S WORD: %d run(s) scanned a dirty tree whose "
                     "matrix is not a working-tree file. A report does not record what was "
                     "dirty; %s says it was only panopticon's own state folder, and that is "
                     "not checked." % (notes["dirty_tree_on_operator_word_runs"], DIRT_FLAG))
    if notes["dirty_not_recorded_runs"]:
        lines.append("- %d run(s) did not record whether the tree was dirty."
                     % notes["dirty_not_recorded_runs"])
    if notes["health_none_runs"]:
        lines.append("- %d run(s) have no health score; they are left out of its differences."
                     % notes["health_none_runs"])
    header = ["Draft", "Run", "Gate", "Health"]
    for pop in POPULATIONS:
        header += ["%s, %s" % (word, POPULATION_WORDS[pop])
                   for word in ("CRITICAL", "HIGH", "Set", "No code")]
    rows = []
    for draft in repo["drafts"]:
        for run in draft["runs"]:
            row = ["`%s`" % draft["draft"], "`%s`" % run["run"], run["gate"],
                   "none" if run["health"] is None else _num(run["health"], 1)]
            for pop in POPULATIONS:
                row += [str(run[pop][key]) for key in ("critical", "high", "set", "no_code")]
            rows.append(row)
    lines += [""] + _table(header, rows) + [""]
    measures = repo["measures"]
    lines += _table(
        ["Measure", "Within: mean (lowest to highest) over pairs",
         "Between: mean (lowest to highest) over pairs", "Headline",
         "Headline, same-matrix pairs left out"],
        [[_measure_words(m), _cell(measures[WITHIN][m], m), _cell(measures[BETWEEN][m], m),
          _signed(repo["headline"][m]), _signed(repo["headline_distinct_matrices"][m])]
         for m in MEASURES])
    ranges = repo["health_range"]
    lines += ["", "Health range: %s; over all runs %s." % (
        ", ".join("draft `%s` %s" % (draft, _num(value, 1))
                  for draft, value in ranges["per_draft"].items()),
        _num(ranges["all_runs"], 1)), ""]
    return lines


def markdown(doc):
    """The whole markdown report."""
    lines = ["# matrix_effect: what a different setup draft does to a review (#%d)" % doc["issue"],
             "", "Aggregates only. Rules:", ""]
    lines += ["- " + rule for rule in doc["rules"]] + [""]
    for repo in doc["repos"]:
        lines += _repo_lines(repo)
    lines += ["## All repos: the headline per repo", ""]
    for key, title in (("headline", "Between mean minus within mean."),
                       ("headline_distinct_matrices",
                        "The same, with pairs of drafts that realise one matrix left out.")):
        if key != "headline" and not any(r["notes"]["same_matrix_drafts"] for r in doc["repos"]):
            lines += ["No repo has two drafts that realise one matrix, so leaving such pairs "
                      "out changes nothing.", ""]
            continue
        rows = [["`%s`" % repo["repo"]] + [_signed(repo[key][m]) for m in MEASURES]
                for repo in doc["repos"]]
        rows.append(["mean (repos)"] + ["%s (%d)" % (_signed(doc["all_repos"][key][m]["mean"]),
                                                     doc["all_repos"][key][m]["repos"])
                                        for m in MEASURES])
        lines += [title, ""] + _table(["Repo"] + [_measure_words(m) for m in MEASURES], rows) + [""]
    return "\n".join(lines)


def write_out(path, doc):
    """Write `doc` as JSON at `path`: to a new file beside it (mode 0600, as `mkstemp` makes
    it), then moved into place. `path` itself is never opened, so a symlink there is replaced
    and not written through, and a write that fails or is interrupted leaves what was there
    as it was."""
    fd, staged = tempfile.mkstemp(prefix=".matrix_effect-", suffix=".tmp",
                                  dir=os.path.dirname(path) or os.curdir)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(doc, handle, indent=2, sort_keys=True)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(staged, path)
    except BaseException:                       # an interrupt too: leave no staged file
        try:
            os.unlink(staged)
        except OSError:
            pass
        raise


def _silence_stdout():
    """After a failed write the text is still in stdout's buffer, and the interpreter
    writes it once more as it exits. That fails again, prints an error of its own and turns
    the exit code into 120. Point stdout at the null device, so nothing is left to fail."""
    try:
        null = os.open(os.devnull, os.O_WRONLY)
        try:
            os.dup2(null, sys.stdout.fileno())
        finally:
            os.close(null)
    except (AttributeError, OSError, ValueError):
        pass


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("root", help="the folder laid out <repo>/<draft>/<run>/, each run folder "
                                 "holding %s (or one <tag>%s) and %s"
                                 % (REPORT_NAME, REPORT_SUFFIX, CONFIG_NAME))
    ap.add_argument("--out", help="write the JSON here")
    ap.add_argument("--line-bucket", type=int, default=DEFAULT_LINE_BUCKET,
                    help="lines per bucket in an agent finding's identity (default %(default)s)")
    ap.add_argument(DIRT_FLAG, action="store_true",
                    help="say that every dirty tree was dirty only with panopticon's own state "
                         "folder, which a run writes inside the tree it reviews. A report "
                         "records that its tree was dirty and not what was, so this is not "
                         "checked: such runs are scored on your word, and the output says so")
    ap.add_argument("--debug", action="store_true",
                    help="on an unexpected error, show the traceback (it may quote a report: "
                         "for local reading, not for sharing)")
    args = ap.parse_args(argv)
    try:
        doc = measure(args.root, args.line_bucket, args.dirt_is_state_folder)
        text = markdown(doc)
        if args.out:
            try:
                write_out(args.out, doc)
            except OSError as exc:
                raise Refused("cannot write --out (%s)" % (exc.strerror or "unwritable"))
        try:
            print(text, flush=True)             # flushed here, so a failure is met here
        except OSError as exc:
            _silence_stdout()
            raise Refused("cannot write the report to stdout (%s)%s" % (
                exc.strerror or "unwritable", "; --out was written" if args.out else ""))
    except Refused as exc:
        print("matrix_effect: refused: %s" % exc, file=sys.stderr)
        return REFUSED
    except Exception as exc:                    # noqa: BLE001 -- its text may quote a report
        if args.debug:
            raise
        frame = traceback.extract_tb(exc.__traceback__)[-1]
        print("matrix_effect: internal error (%s at %s:%d); nothing was scored. --debug shows "
              "the traceback, which may quote a report" % (
                  type(exc).__name__, os.path.basename(frame.filename), frame.lineno or 0),
              file=sys.stderr)
        return INTERNAL_ERROR
    return 0


if __name__ == "__main__":
    sys.exit(main())

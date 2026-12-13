#!/usr/bin/env python3
"""Evidence axis for panopticon findings: status derivation, verify-queue
triage, and advisor verdict ingestion. Stdlib-only.

Two-axis model: severity means "impact if true" and is never mutated here;
evidence.status records how hard the claim has been verified.
"""
from typing import Any

import hashlib
import json
import os
import re
import sys
import uuid

from scripts import findings_contract, inert, safe_write, tolerant_json
from scripts._version import __version__

# #1639 P15 F3: the pinned types live in ONE module (it both enforces them on
# the way out and normalizes to them on the way in), and the verdict boundary
# is one of the places that has to normalize. `validate_schema` imports nothing
# of ours, so this cannot cycle back through `synth`.
import scripts.synth.validate_schema as validate_schema_mod

SEV_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
# Canonical panel list, in display order. synthesize's VALID_PANELS/PANEL_ORDER
# and html_report's _PANEL_ORDER derive from this one definition; no findings
# FILENAME reader does any more (`findings_contract.cell_of` owns that, #1765).
PANELS = ["code", "test", "security", "architecture", "database", "redteam"]
# `backup_scope_limited` (#1638 P16, owner ruling D4): the PRIMARY advisor
# confirmed this claim and the backup could not check it, because the files it
# needed were outside the bounded evidence closure it was granted. It is a
# confirmed finding wearing a disclosure, not a contested one -- see
# `match_verdict_by_id`.
BACKUP_SCOPE_LIMITED = "backup_scope_limited"
EVIDENCE_STATUSES = ("tool_reported", "tool_confirmed", "advisor_confirmed",
                     "corroborated", "needs_more_info", "unverified",
                     "rejected", BACKUP_SCOPE_LIMITED)
# `backup_scope_limited` is gate-eligible for the same reason it exists: a
# primary CONFIRMED stands. Before #1638 P16 the same finding was demoted to
# `needs_more_info` and silently dropped out of the gate -- an evidence-scope
# failure quietly deciding a release gate is the defect, not the fix.
GATE_ELIGIBLE_DEFAULT = frozenset({"tool_confirmed", "advisor_confirmed",
                                   BACKUP_SCOPE_LIMITED})
VERDICT_VALUES = {"CONFIRMED", "REJECTED", "NEEDS_MORE_INFO"}
# One model-written verdict may quote source evidence and add structured
# reasoning, so it gets twice evidence_scope's 4 MiB per-source boundary. It is
# still one response, not the aggregate run metadata that receives 16 MiB.
MAX_VERDICT_BYTES = 8 * 1024 * 1024

# Internal carrier, underscore-prefixed like `_group`: the paths a
# scope-limited backup named, hung on the PRIMARY verdict that survived it so
# `derive_evidence` and the report can say what the backup could not see.
# CONTROLLER-OWNED: `match_verdict_by_id` is its only writer, which `_agent_verdict`
# below is what actually enforces -- fix round 1 F1 found the comment asserting
# it while both loaders copied an agent's object verbatim.
SCOPE_LIMITED_FIELD = "_backup_missing_evidence"
# #3231: how many of a tool advisor's `missing_evidence` names the report carries.
SCOPE_NAMES_SHOWN = 12

# #3593: a dependency scanner can report an advisory against the reviewed
# Cargo workspace's OWN package. In Cargo.lock, workspace and local path
# packages are the entries with no `source`; ingest then requires the exact
# name/version in one confined, bounded, in-tree Cargo.toml whose package is
# publishable. That combined match is a controller-checkable fact, not the tool
# advisor's usual question of whether a third-party dependency is actually
# used. Ingest is the sole writer. The exact value keeps malformed/near-miss
# tool evidence on the normal advisor path.
FIRST_PARTY_PACKAGE_ORIGIN = "first_party"


# Identity an advisor may not assert about its own verdict. `stage` decides how
# the verdict is READ rather than what it says: it picks which candidate is
# treated as the adversarial second opinion, and fix round 2 N2 demonstrated one
# PRIMARY bundle declaring a second entry `stage: "backup"` and fabricating a
# gate-eligible `backup_scope_limited` disclosure with no private key at all.
# The loaders put the controller's own value back -- from `_panopticon.stage`
# for a stamped bundle, from the controller-chosen FILENAME for a legacy
# single-verdict file.
#
# `run_id` is deliberately NOT here. On the bundle path the stamp overrides it
# anyway (`load_verdict_bundles` assigns rather than defaults), and on the legacy
# queue path there is no stamp to restore it from: it is an ECHO the advisor was
# handed and `match_verdict` checks, exactly like `finding_id`, and echoing it
# wrongly only drops the advisor's own verdict. An echo confers nothing; `stage`
# confers a round.
CONTROLLER_STAMPED = ("stage",)

# #3707: which CELL a finding or a verdict belongs to, as the controller knows it.
# A finding's is the findings file it was loaded from (`_group` and this), never the
# `domain` its reviewer wrote: filing under another domain's code is allowed. A
# bundle verdict's is its bundle's controller stamp. Both are `_`-prefixed carriers,
# so an agent that writes one has it stripped at the door.
CELL_DOMAIN_FIELD = "_cell_domain"
CELL_FIELD = "_cell"


def finding_cell(finding):
    """(group, domain) of the review cell `finding` was loaded from, or None for one
    that came from no cell (a tool finding, a hand-collected file)."""
    group, domain = finding.get("_group"), finding.get(CELL_DOMAIN_FIELD)
    return (group, domain) if group and domain else None


def _agent_verdict(raw):
    """THE trust boundary for an agent-written verdict. One sanitizer, used by
    every read path (`tests/test_agent_verdict_guard.py` walks the tree and
    fails if a fourth reader appears without it).

    Two jobs:

    (a) strip every private (`_`-prefixed) key. They are the pipeline's own
        carriers -- `_backup_missing_evidence` here, `_group`/`_absorbed` on
        findings -- so an advisor that plants one is asserting a controller
        decision (round 1 F1: a backup REJECTION laundered into a retained
        primary CONFIRMED, out of the gate -> in it; round 2 N1: a cell's whole
        backup scope emptied through `phases/verify._part_verdicts`);

    (b) drop `CONTROLLER_STAMPED` (`stage`), which is round 2 N2: an advisor may
        say what it concluded, never which ROUND it was.

    A rule at the door rather than a check at each reader, for the same reason
    the `_panopticon` stamp is controller-owned: per-reader discipline is what
    failed, twice. Everything an advisor is actually asked for -- including the
    public `missing_evidence` and `evidence_scope` -- passes through with its
    CONTENT untouched.

    Three jobs since #1639 P15 fix round 2 (F3). The third is TYPE repair: the
    verify round writes this verdict's `reasoning`, `model`, `code`,
    `references` and `citations` onto an already-normalized finding, into fields
    `report-schema.json` pins -- after the findings boundary, with nothing
    between (an advisor answering in a list where a string belongs ended a
    completed run in `error`). `validate_schema.repair_verdict` does it against
    the schema nodes those fields land in, so this boundary and the findings
    boundary cannot disagree about a type.

    A lone surrogate goes first (#2951, `inert.surrogate_free`), as it does for a
    finding: no encoder takes one, and this verdict's text is written into the
    report and the page. A verdict holding none is read as it always was.
    """
    raw = inert.surrogate_free(raw)
    clean = {k: v for k, v in raw.items()
             if not str(k).startswith("_") and k not in CONTROLLER_STAMPED}
    return validate_schema_mod.repair_verdict(clean)


# #3756: the lines of an aggregated scanner finding that a REJECTED verdict did not
# judge, recorded by `judged_only` on the verdict it rewrites. A controller carrier
# like `SCOPE_LIMITED_FIELD`: `_agent_verdict` strips every `_` key an advisor
# wrote, so only this module can set it.
UNJUDGED_FIELD = "_unjudged_loci"
# The advisor's own statement of which of the claim's lines it examined.
JUDGED_FIELD = "judged_loci"


def _line(value):
    """`value` as a line number, or None. An integer and nothing like one: `True`
    is not line 1, and `"12"` is not what the claim was written with."""
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _hit_lines(finding):
    """The distinct lines of an aggregated scanner finding's hits, or None for a
    finding this rule does not apply to: not a scanner's, or with one hit. A hit
    that carries no line is in the set as None."""
    if not isinstance(finding, dict) or not is_tool_sourced(finding):
        return None
    loci = finding.get("additional_loci")
    if not isinstance(loci, list) or not loci:
        return None
    hits = [location_of(finding).get("line_start")]
    hits += [locus.get("line_start") if isinstance(locus, dict) else None for locus in loci]
    return {_line(hit) for hit in hits}


def unjudged_loci(finding, verdict):
    """The lines of `finding` a REJECTED `verdict` does not cover, or [] (#3756).

    `synth.findings.aggregate_tool_findings` makes every hit of one scanner rule in
    one file ONE finding: a shown line and `additional_loci`. An advisor is handed
    all of them, and its REJECTED discarded all of them, whichever it had looked
    at -- nine hits, five judged, the real one among the four that were not. So a
    rejection of such a finding covers the lines the advisor NAMES in `judged_loci`
    and no others.

    [] means the verdict stands as written: it is not a REJECTED, the finding is
    not a scanner's, or it has one hit. Sorted line numbers otherwise, and a final
    None when some hit carries no line: nothing an advisor can write names that
    hit, so such a finding can be confirmed and can never be rejected.

    Defensive about shape, both sides: the verdict's list is agent-supplied, and a
    non-list is "said nothing" (never repaired into a list: `validate_schema`'s
    note on adjudication fields). A number that is not one of the claim's own
    lines counts for nothing.
    """
    if not isinstance(verdict, dict):
        return []
    if str(verdict.get("verdict", "")).upper() != "REJECTED":
        return []
    lines = _hit_lines(finding)
    if lines is None:
        return []
    said = verdict.get(JUDGED_FIELD)
    judged = {_line(n) for n in said} if isinstance(said, list) else set()
    left = sorted(n for n in lines if n is not None and n not in judged)
    return left + ([None] if None in lines else [])


def judged_only(finding, verdict):
    """`verdict` as it applies to `finding`: itself, or -- for a REJECTED that left
    some of an aggregated scanner finding's lines unjudged -- a copy that is NOT a
    rejection (#3756).

    The copy says NEEDS_MORE_INFO, which already means "an advisor answered, the
    claim is not verified and is not discarded" to every reader of a verdict's
    word (the gate, certification, dedupe's member rules, the severity cap), so
    none of them needs to learn about lines. It carries the unjudged lines in
    `UNJUDGED_FIELD` for `derive_evidence` to publish, and one fixed sentence
    ahead of the advisor's own reasoning. `missing_evidence` is dropped from it:
    on a NEEDS_MORE_INFO that field means "a file I was not granted", which this
    advisor did not say.
    """
    left = unjudged_loci(finding, verdict)
    if not left:
        return verdict
    total = len(_hit_lines(finding))
    said = verdict.get("reasoning")
    note = "The advisor judged %d of %d flagged lines safe; %d %s not judged." % (
        total - len(left), total, len(left), "was" if len(left) == 1 else "were")
    rewritten = {key: value for key, value in verdict.items() if key != "missing_evidence"}
    rewritten.update({"verdict": "NEEDS_MORE_INFO", UNJUDGED_FIELD: left,
                      "reasoning": "%s %s" % (note, said) if isinstance(said, str) and said
                      else note})
    return rewritten


def scope_limited_paths(verdict):
    """The files a NEEDS_MORE_INFO verdict says it was NOT granted, or [].

    The PUBLIC field only (`missing_evidence`), and only once the verdict is
    established as NEEDS_MORE_INFO: a CONFIRMED or REJECTED advisor decided, and
    whatever it did not read is not a scope failure. This is what
    `match_verdict_by_id` consults, so no agent-supplied key can reach the
    retain-the-primary branch. Defensive about shape -- the field is
    agent-supplied.
    """
    if not isinstance(verdict, dict):
        return []
    if str(verdict.get("verdict", "")).upper() != "NEEDS_MORE_INFO":
        return []
    missing = verdict.get("missing_evidence")
    if not isinstance(missing, list):
        return []
    return [p for p in missing if isinstance(p, str) and p]


def carried_paths(verdict):
    """What `match_verdict_by_id` RECORDED on the verdict it kept, or [].

    The controller carrier, read by `derive_evidence` and `synth.codes` alone.
    Separate from `scope_limited_paths` so the two directions cannot be confused:
    one reads what an agent said, the other what the controller decided.
    """
    if not isinstance(verdict, dict):
        return []
    carried = verdict.get(SCOPE_LIMITED_FIELD)
    if not isinstance(carried, list):
        return []
    return [p for p in carried if isinstance(p, str) and p]


def is_tool_sourced(finding):
    """Tool-emitted findings carry source='tool:<name>'; everything else is agentic."""
    return str(finding.get("source", "")).startswith("tool:")


def tool_name(finding):
    """The <name> of a tool-sourced finding's 'tool:<name>' source, else None."""
    src = str(finding.get("source", ""))
    return src[len("tool:"):] if src.startswith("tool:") else None


def _tool_evidence(finding):
    """`tool_evidence` as a dict, `{}` for absent or malformed (#2359)."""
    te = finding.get("tool_evidence")
    return te if isinstance(te, dict) else {}


#: #3747: `tool_evidence` key naming the lock and manifests the first-party proof
#: read for an advisory it did not mark (`first_party_advisory`). The advisor asked
#: about that advisory is granted them (`phases.verify_tools`).
IDENTITY_FILES = "identity_files"


def identity_files(finding):
    """The repository-relative paths in `tool_evidence.identity_files`, on a tool
    finding only; [] otherwise. An agent finding cannot claim files this way."""
    if not is_tool_sourced(finding):
        return []
    paths = _tool_evidence(finding).get(IDENTITY_FILES)
    if not isinstance(paths, list):
        return []
    return [path for path in paths if isinstance(path, str) and path]


def is_first_party_advisory(finding):
    """Whether ingest proved this tool advisory names the project's own package.

    Tool sourcing is part of the predicate: an agent-authored finding cannot
    self-assert the marker and acquire either the queue exemption or confirmed
    evidence. `agent_finding` strips `source`, and ingest writes the marker only
    after an exact sourceless Cargo.lock identity and in-tree publishable
    Cargo.toml package/version match (#3593), or the npm equivalent: a local
    package-lock entry and its in-tree publishable package.json (#3623), or the
    Python one: a local-path uv/poetry/pdm lock entry and its pyproject.toml (#3623).
    """
    return (is_tool_sourced(finding)
            and _tool_evidence(finding).get("package_origin")
            == FIRST_PARTY_PACKAGE_ORIGIN)


#: #3755: what the controller says about where a scanner finding is. `test`: under a
#: test directory. `dev_manifest`: a dependency advisory in a manifest that is only for
#: development. Set at ingest (`ingest_tools.mark_path_context`), from the path alone.
PATH_CONTEXT_TEST, PATH_CONTEXT_DEV_MANIFEST = "test", "dev_manifest"
#: The name the report gives the rule each one puts a finding under.
PATH_CONTEXT_RULES = {PATH_CONTEXT_TEST: "test-path", PATH_CONTEXT_DEV_MANIFEST: "dev-manifest"}


def path_context(finding):
    """The path context ingest stated for this scanner finding, or None (#3755).

    Tool sourcing is part of the predicate, as it is for `is_first_party_advisory`: an
    agent-authored finding cannot assert the mark and leave the gate by it."""
    context = _tool_evidence(finding).get("path_context")
    return (context if is_tool_sourced(finding) and isinstance(context, str)
            and context in PATH_CONTEXT_RULES else None)


def location_of(finding):
    """`location` as a dict (the finding's own, not a copy), `{}` for absent or malformed (#2365)."""
    loc = finding.get("location")
    return loc if isinstance(loc, dict) else {}


def provenance_of(finding):
    """`provenance` as a dict (the finding's own, no copy), `{}` for absent or malformed (#2372)."""
    prov = finding.get("provenance")
    return prov if isinstance(prov, dict) else {}


def tool_rule_id(finding):
    """The scanner rule a tool finding came from, wherever its adapter put it: the dependency
    scanners set `tool_evidence.rule_id`, the SARIF path `provenance.confirmation_reasoning`;
    reading only the first made SARIF findings rule-less."""
    return (_tool_evidence(finding).get("rule_id")
            or provenance_of(finding).get("confirmation_reasoning") or None)


def norm_path(p):
    """Canonicalize a finding path for identity/clustering comparisons.

    Finding paths use `/` separators; backslashes are literal filename bytes (#2988).
    ONLY a `./` prefix is stripped — `lstrip("./")` would eat the
    leading dot of every dotfile path, collapsing `.github/x` onto `github/x`. Deliberately NO
    os.path.normpath: collapsing `a/../a` would change finding_fingerprint identity for paths no
    real emitter produces (#977). Sole owner of this normalization — used by finding_fingerprint,
    reconcile_key and synthesize's clustering keys (dedupe / cross-panel corroboration / tool
    aggregation), which must all agree on when two spellings are the same file.
    """
    fpath = str(p or "")
    while fpath.startswith("./"):
        fpath = fpath[2:]
    return fpath


def artifact_term(finding):
    """`tool_evidence.package_name` when it names an artifact, else None.

    The ONE rule every identity and collapse stage uses (#2225/#2352): a non-empty
    string splits two findings at one locus; absent, empty, a non-string or a non-dict
    `tool_evidence` means "no artifact" and the finding keys exactly as it did before
    the term existed (absent-means-unchanged). Only a tool-sourced finding names an
    artifact; an agent-authored `tool_evidence` never reaches an identity (#914 guard).
    """
    if not is_tool_sourced(finding):
        return None
    pkg = _tool_evidence(finding).get("package_name")
    return pkg if isinstance(pkg, str) and pkg else None


def located_outside(finding):
    """Whether a scanner located this finding outside the scan mount (#3765):
    `tool_evidence.uri_base` is present on a tool-sourced finding, whatever its value.
    The first-party marker refuses such a finding on the same reading, and
    `advisory_groups` never groups it with one located in the tree."""
    return is_tool_sourced(finding) and "uri_base" in _tool_evidence(finding)


#: #3773: `tools.base.advisory_record` writes it; `advisory_record` below reads it.
ADVISORY_RECORD = "advisory_record"
ADVISORY_RECORD_KIND = "vulnerability"
_ADVISORY_RECORD_TEXT = ("ecosystem", "package", "version", "scanner_location")
#: #3846: the fields the writer was given and did not keep (`tools.base` writes it).
ADVISORY_DROPPED = "dropped"
_ADVISORY_DROPPED_FIELDS = frozenset(("ids",) + _ADVISORY_RECORD_TEXT)
_ADVISORY_RECORD_KEYS = frozenset(("kind", "ids", "ids_over_bound", ADVISORY_DROPPED)
                                  + _ADVISORY_RECORD_TEXT)
#: The most ids a record carries; `tools.base.ADVISORY_IDS_MAX` writes to it.
ADVISORY_IDS_MAX = 32
#: How a rule id reads once the display limit cut it: `tools.base.INERT_TEXT_MAX`
#: characters and then `tools.base.INERT_CUT` (held equal by
#: tests/test_first_party_trivy_record.py).
RULE_ID_MAX = 2000
RULE_ID_CUT = "\u2026"
#: What a record needs before two scanners' reports of it may be one release.
_RELEASE_FIELDS = ("ecosystem", "package", "version")


def advisory_record(finding):
    """A COPY of the advisory record a scanner's adapter set on this finding, or None
    (#3773).

    None unless the finding is tool-sourced -- an agent's `tool_evidence` never
    reaches an identity, as for `artifact_term` -- and the record is one the report
    schema accepts, which is what the one writer gives (#3825 r1 F5): only its own
    keys; kind `vulnerability`; `ids` a sorted, distinct list of 1 to
    `ADVISORY_IDS_MAX` non-empty strings; `ids_over_bound` an int above that bound
    and never beside `ids`; each text field a non-empty string; `dropped` (#3846) a
    sorted, distinct list of one or more of the writer's field names. A record in
    any other shape is unreadable, not partly read. Three of those rules a draft-07
    schema cannot state, and are the reader's alone: the order of `ids`, the order
    of `dropped`, and a bound written as a float (#3825 r2 N1). A copy, so no reader
    can change what the next one reads."""
    if not is_tool_sourced(finding):
        return None
    record = _tool_evidence(finding).get(ADVISORY_RECORD)
    if not _is_advisory_record(record):
        return None
    copy = dict(record)
    for key in ("ids", ADVISORY_DROPPED):
        if key in copy:
            copy[key] = list(copy[key])
    return copy


#: What the first-party marker matched, by the lock it read (#3824 gate 2): the
#: marker reads these locks and no others (`first_party_advisory.FIRST_PARTY_LOCKS`,
#: held equal by tests/test_first_party_trivy_record.py).
FIRST_PARTY_MEMBERS = {
    "Cargo.lock": "Cargo member",
    "package-lock.json": "npm package", "npm-shrinkwrap.json": "npm package",
    "uv.lock": "Python package", "poetry.lock": "Python package",
    "pdm.lock": "Python package",
}


def first_party_member(finding):
    """`Cargo member`, `npm package` or `Python package`: what a first-party
    advisory was matched against, read off the lock it is located at. The text
    named Cargo for every ecosystem. A location that is none of the marker's locks
    (a hand-built finding) is a plain `package`."""
    name = location_of(finding).get("file")
    base = name.replace("\\", "/").rsplit("/", 1)[-1] if isinstance(name, str) else ""
    return FIRST_PARTY_MEMBERS.get(base, "package")


def advisory_release(finding):
    """The (package, version) a readable advisory record names, else None (#3824).

    For a reader that compares the pair with a lock's own entry and builds no key
    from it. Both as the adapter wrote them: no case, separator or slash is folded
    here, so a caller's exact match is exact. A record that is unreadable, or holds
    no package or no version, names no release."""
    record = advisory_record(finding) or {}
    package, version = record.get("package"), record.get("version")
    return (package, version) if package and version else None


def advisory_names_whole(finding, package):
    """Whether a readable advisory record names, whole, this finding's rule id and
    exactly this (package, version) (#3824 gate 2).

    The record's writer keeps a value only as its scanner wrote it: an id, package
    or version the display limit would cut, or the neutralizer would change, is
    dropped from the record, never carried changed. So a rule id that is not among
    the record's ids, or a pair that is not the record's pair, is one this finding
    shows cut or changed somewhere, or has no record to show at all. What was cut
    away is not there to be read: a mask past the cut, say.

    A rule id that reads as a cut one is refused before the record is asked: it ends
    in the cut's mark, or is longer than the limit. The record can hold that very
    text, because an ALIAS a scanner wrote as 2,000 characters and the mark is kept
    as written, and it is what a longer rule id reads as once cut (final review).

    A record whose writer dropped ANY field is refused too (#3846), an alias
    included: an alias is no part of the pair or the rule id, so the checks above
    never miss it, and a mask in a dropped alias was in no text anyone read."""
    record = advisory_record(finding)
    if record is None or ADVISORY_DROPPED in record:
        return False
    rule = tool_rule_id(finding)
    if not isinstance(rule, str) or rule.endswith(RULE_ID_CUT) or len(rule) > RULE_ID_MAX:
        return False
    return (rule in record.get("ids", ())
            and (record.get("package"), record.get("version")) == tuple(package))


def carried_advisory_text(finding):
    """Every string a tool-sourced finding carries under `advisory_record`, keys
    included, whatever shape it has; None when it carries nothing there (#3835 gate 2).

    Not a reading of the record: `advisory_record` is the one reader, and a record it
    does not read names no advisory. This is for the one question that has to be
    asked of an unreadable record too, whether redaction touched it: two distinct ids
    that redact to one mask are a duplicate, and the record no longer parses."""
    if not is_tool_sourced(finding) or ADVISORY_RECORD not in _tool_evidence(finding):
        return None
    texts: list[str] = []
    pending = [_tool_evidence(finding)[ADVISORY_RECORD]]
    while pending:
        value = pending.pop()
        if isinstance(value, str):
            texts.append(value)
        elif isinstance(value, dict):
            pending.extend(key for key in value if isinstance(key, str))
            pending.extend(value.values())
        elif isinstance(value, list):
            pending.extend(value)
    return texts


def _is_advisory_record(record):
    """Whether `record` has the one shape `advisory_record` reads."""
    if (not isinstance(record, dict) or not set(record) <= _ADVISORY_RECORD_KEYS
            or record.get("kind") != ADVISORY_RECORD_KIND):
        return False
    if "ids" in record:
        ids = record["ids"]
        if not (isinstance(ids, list) and 1 <= len(ids) <= ADVISORY_IDS_MAX
                and all(isinstance(one, str) and one for one in ids)
                and ids == sorted(set(ids))):
            return False
    if "ids_over_bound" in record:
        over = record["ids_over_bound"]
        if ("ids" in record or isinstance(over, bool) or not isinstance(over, int)
                or over <= ADVISORY_IDS_MAX):
            return False
    if any(key in record and not (isinstance(record[key], str) and record[key])
           for key in _ADVISORY_RECORD_TEXT):
        return False
    if ADVISORY_DROPPED in record:
        names = record[ADVISORY_DROPPED]
        if not (isinstance(names, list) and names
                and all(isinstance(one, str) for one in names)
                and names == sorted(set(names))
                and set(names) <= _ADVISORY_DROPPED_FIELDS):
            return False
    return True


def drop_unreadable_advisory_records(findings):
    """Take off each finding the advisory record that `advisory_record` would not
    read, and keep the finding (#3825 gates 1). Returns how many were taken off.

    The report schema pins the record's shape, and a schema error ends the run. So
    the record must have that shape at the point the report is written, whoever
    set it and whatever changed it since: a reviewer's finding can carry one with
    no ids, and redaction can turn two distinct ids into the same mask. Neither is
    the scanner's record any more, and neither may cost the run its report. A
    record on a finding that is not tool-sourced is one nothing reads, and goes
    too. Never raises."""
    dropped = 0
    for finding in findings if isinstance(findings, list) else ():
        if not isinstance(finding, dict):
            continue
        carried = _tool_evidence(finding)
        if ADVISORY_RECORD in carried and advisory_record(finding) is None:
            del carried[ADVISORY_RECORD]
            dropped += 1
    return dropped


def has_release_identity(record):
    """Whether a record read by `advisory_record` may be joined with another
    scanner's report of the same release (#3773): it names at least one advisory id,
    an ecosystem, a package and an installed version. Trivy (no ecosystem), npm-audit
    v2 (ranges, no version), and a record missing an id or a package never may."""
    return (isinstance(record, dict) and record.get("kind") == ADVISORY_RECORD_KIND
            and bool(record.get("ids"))
            and all(isinstance(record.get(key), str) and record.get(key)
                    for key in _RELEASE_FIELDS))


# #3368: on a finding whose `category` the report filled in from the catalog. Ours, never an agent's.
CATEGORY_SOURCE = "category_source"


def finding_fingerprint(finding):
    """Stable cross-run identity for a finding.

    Keys on panel + category + normalized file + the discriminator that is
    actually stable for that source: a tool's rule_id, or an agent finding's
    title -- plus `tool_evidence.package_name` when the finding names an
    artifact, so two jars sharing one advisory at one manifest locus are two
    identities (#2352). Deliberately EXCLUDES line numbers (issues survive code
    moves) and free-text description (agent prose is re-worded every run). Also
    the verify-queue's queue_id (P2) — the same identity both passes compute.
    """
    loc = location_of(finding)
    fpath = norm_path(loc.get("file"))
    # Gate on tool-sourcing: on an AGENT finding, confirmation_reasoning holds
    # advisor prose, which would be a disastrous identity discriminator.
    rule = tool_rule_id(finding) if is_tool_sourced(finding) else None
    discriminator = str(rule) if rule else str(finding.get("title") or "")
    # #3368: a category the report filled in from the catalog is display, not identity. The fill
    # only ever replaces `general`, so this is the value the finding was stamped and filed under.
    category = "general" if finding.get(CATEGORY_SOURCE) else finding.get("category")
    parts = [str(finding.get("panel") or ""), str(category or ""), fpath, discriminator]
    pkg = artifact_term(finding)
    if pkg is not None:
        parts.append(pkg)
    payload = "|".join(parts).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()[:16]


def matrix_finding_id(finding):
    """Deterministic, schema-valid (^[A-Z]{2,8}-[0-9]{3,}$), stable per-finding
    identity for a matrix (domain-scoped) finding.

    Pure over the finding's OWN stable fields, so the driver (per-cell, Slice B)
    and synthesize (global) compute the SAME id independently. Callers MUST pass a
    finding already run through synth.findings.normalize_finding so title/category
    defaults agree on both sides. Deliberately NOT keyed on finding_fingerprint:
    that hashes `panel`, which a raw cell finding lacks but normalize derives, so
    the two views would diverge. Includes line_start so two findings sharing a
    (domain, category, file, title) but at different lines get distinct ids.
    """
    dom = finding.get("domain")
    if not dom:
        code = finding.get("code") or ""
        dom = code.split("-", 1)[0] if "-" in code else "GEN"
    if not (isinstance(dom, str) and re.fullmatch(r"[A-Z]{2,8}", dom)):
        dom = "GEN"
    loc = location_of(finding)
    title = " ".join(str(finding.get("title") or "").split())
    seed = "|".join([dom, str(finding.get("category") or ""),
                     norm_path(loc.get("file")), title,
                     str(loc.get("line_start"))])
    num = int(hashlib.sha256(seed.encode("utf-8")).hexdigest()[:8], 16)
    return "%s-%03d" % (dom, num)   # %03d: >=3 digits, never truncates a big num


def reconcile_key(finding):
    """Coarse CROSS-RUN identity: (file, panel, category), or (file, "code", code) with
    an OCRDb code, plus `tool_evidence.package_name` when it names an artifact -- two
    jars on one advisory at one manifest are two identities (#2352). Coarser than
    finding_fingerprint, so a re-worded finding matches (#914); a code-less or
    artifact-less finding keys as before, and panel=="code" aliasing (#1034) is benign.
    """
    loc = location_of(finding)
    code = finding.get("code")
    if code:
        key = (norm_path(loc.get("file")), "code", str(code))
    else:
        key = (norm_path(loc.get("file")), str(finding.get("panel") or ""),
               str(finding.get("category") or ""))
    pkg = artifact_term(finding)
    return (key + (pkg,)) if pkg is not None else key


def sev_rank(finding):
    """Lower is more severe; unknown severities sort last."""
    try:
        return SEV_ORDER.index(finding.get("severity", "INFO"))
    except ValueError:
        return len(SEV_ORDER)


def derive_evidence(finding, verdict=None):
    """Return the evidence dict for a finding.

    Precedence (P2, #446): an advisor VERDICT decides first, whatever the
    source. Without a verdict, a tool-sourced or reinforced finding is
    `tool_reported`: reported, not verified, and NOT gate-eligible. Never
    mutates the finding. Self-asserted provenance.confirmation_status is
    deliberately ignored — a reviewer cannot confirm its own finding.
    """
    quality = finding.get("citation_quality") or "none"
    prov = provenance_of(finding)
    reinforced = bool(finding.get("reinforced"))
    tool_like = is_tool_sourced(finding) or reinforced
    origin = "tool+agent" if reinforced else finding.get("source")

    v = str((verdict or {}).get("verdict", "")).upper()
    if v in VERDICT_VALUES:
        if v == "REJECTED":
            status = "rejected"
        elif v == "NEEDS_MORE_INFO":
            status = "needs_more_info"
        else:
            status = "tool_confirmed" if tool_like else "advisor_confirmed"
        derived = {"status": status,
                   "verified_by": ([origin, "agent:advisor"] if tool_like
                                   else "agent:advisor"),
                   "reasoning": (verdict or {}).get("reasoning"),
                   "citation_quality": quality}
        # #1638 P16: a CONFIRMED that survived a scope-limited backup is still
        # confirmed, and the report says which files the backup could not see.
        # #3756: set by `judged_only`, never by an advisor (`UNJUDGED_FIELD`).
        unjudged = (verdict or {}).get(UNJUDGED_FIELD)
        if isinstance(unjudged, list) and unjudged:
            derived["unjudged_loci"] = list(unjudged)
        missing = carried_paths(verdict or {})
        if missing and v == "CONFIRMED":
            derived["status"] = BACKUP_SCOPE_LIMITED
            derived["missing_evidence"] = list(missing)
        elif tool_like and (named := scope_limited_paths(verdict)):
            # #3231 A2: a tool advisor's NEEDS_MORE_INFO says which files it could
            # not reach, so the report can say what was missing.
            derived["missing_evidence"] = named[:SCOPE_NAMES_SHOWN]
        return derived

    if is_first_party_advisory(finding):
        return {
            "status": "tool_confirmed",
            "verified_by": origin,
            "reasoning": ("Advisory database matched the exact name and version "
                          "of this project's in-tree publishable %s."
                          % first_party_member(finding)),
            "citation_quality": quality,
        }

    if tool_like:
        return {"status": "tool_reported", "verified_by": origin,
                "reasoning": ("Same locus reported independently by a tool and "
                              "an agent" if reinforced
                              else prov.get("confirmation_reasoning")
                              or "Reported by static-analysis tool"),
                "citation_quality": quality}

    if finding.get("corroborated"):
        panels = list(finding.get("corroborated_by") or [])
        return {"status": "corroborated", "verified_by": panels,
                "reasoning": "Nearby locus independently flagged by panels: %s"
                % ", ".join(panels),
                "citation_quality": quality}
    return {"status": "unverified", "verified_by": None, "reasoning": None,
            "citation_quality": quality}


def triage_priority(finding, severity=None):
    """The verify queue's triage tier; lower verifies first.

    Spec order: corroborated CRITICAL/HIGH -> uncorroborated CRITICAL/HIGH ->
    corroborated MEDIUM -> everything else descending by severity. `severity` is
    the one to rank by, when it is not the finding's own (#3878: the queue ranks by
    the severity that would be published).

    The queue compares the published severity FIRST and this tier second, among
    findings published at one severity (`verify_queue_and_cut`). As the whole
    order it put a corroborated HIGH (0) ahead of an uncorroborated CRITICAL (1).
    """
    sev = str(finding.get("severity", "INFO") if severity is None else severity).upper()
    corroborated = bool(finding.get("corroborated") or finding.get("reinforced"))
    if sev in ("CRITICAL", "HIGH"):
        return 0 if corroborated else 1
    if sev == "MEDIUM" and corroborated:
        return 2
    try:
        return 3 + SEV_ORDER.index(sev)
    except ValueError:
        return 3 + len(SEV_ORDER)


def _queue_tiebreak(f):
    """Last-resort content discriminator for build_verify_queue's sort key.

    finding_fingerprint deliberately excludes line numbers, so two findings
    at different lines in the same file can share one fingerprint; if they
    also share (or both lack) an `id` -- normalize_finding never assigns a
    missing one -- the sort key up to this point ties completely. `sorted`
    is stable, so a total tie falls back to INPUT ORDER: exactly the
    invariant this module exists to remove, and it would decide which
    finding gets the bare fingerprint vs. the `-1` suffix, so a shuffled
    input could hand each finding the other's advisor verdict.

    Deliberately limited to fields BOTH synthesize passes see identically on
    the same finding object: location/severity/source/id survive unchanged
    from the --emit-verify-queue pass to the report-build pass. `_group` is
    NOT safe -- synth.report.build_report strips it (`f.pop("_group", None)`)
    before the second pass would ever see it -- and hashing the whole
    finding dict is NOT safe either, since later pipeline stages add keys
    (`evidence`, `fingerprint`) the emit pass never sees. Either would
    reintroduce pass divergence in a subtler form than the bug this fixes.
    A residual tie after this means the two findings are identical in every
    field that could distinguish them: genuinely fungible claims.
    """
    loc = location_of(f)
    return (str(loc.get("file") or ""), str(loc.get("line_start") or ""),
           str(f.get("severity") or ""), str(f.get("source") or ""))


def build_verify_queue(findings, max_verify=None, bundle=None):
    """Return (entries, cut) for findings that need an advisor, priority-sorted.
    `bundle` is the run's catalog, which the order is read against
    (`verify_queue_and_cut`).

    Entries hold REFERENCES to the original finding dicts (verdict application
    must mutate the real objects); tool-sourced and reinforced findings queue
    too, as claims like any other (P2, #446). The sole exception is #3593's
    ingest-proved first-party Cargo advisory: a sourceless lock identity also
    matched one in-tree publishable member manifest, so its claim is that THIS
    project version matches the advisory, not that a third-party dependency is
    used. `derive_evidence` confirms that deterministic match without an advisor.
    P2 (#443/#438): the sort key and queue_id are pure functions of finding
    CONTENT — no input index anywhere, including in the collision-suffix
    assignment (see `_queue_tiebreak`) — so both passes of a run compute the
    same ids and a --max-verify cut cannot depend on filename order.
    """
    entries, cut = verify_queue_and_cut(findings, max_verify, bundle)
    return entries, len(cut)


def verify_queue_and_cut(findings, max_verify=None, bundle=None):
    """`build_verify_queue`, with the findings `--max-verify` cut instead of their
    count (#3733): (entries, cut findings), the cut in queue order.

    A cut finding is one no advisor is asked about. It stays `unverified` or
    `tool_reported` and cannot gate, whatever it is, so what was cut has to be known
    to the run's accounting: a count alone cannot say whether a finding that could
    have failed the gate was among them.

    #3878: the queue is ordered by the severity each finding would be PUBLISHED at
    (`synth.codes.severity_after_discipline`, against `bundle`, the run's catalog;
    None is none, and then that is the severity claimed). Ordered by the claimed
    one, a cap kept a claim filed HIGH and cut one filed LOW that the report
    published CRITICAL. Every side that builds the queue hands it the same catalog:
    synthesis, its `--emit-verify-queue` pass, and the driver's tool-verify queue.

    The published severity is compared first, and the triage tier
    (`triage_priority`: corroborated before not) only among findings published at
    one severity. So a cap never keeps a finding published lower and cuts one
    published higher. With the tier first, two claims filed INFO that were
    published HIGH and corroborated each other took both slots of `--max-verify 2`
    from a CRITICAL its advisors would have confirmed (the review of #3882). An
    entry's `priority` is the tier, read on the same severity."""
    # Here and not at the top: `advisory_groups` reads its records through this
    # module, and `synth.codes` is built on it.
    from scripts import advisory_groups
    from scripts.synth import codes
    candidates = [f for f in findings if not is_first_party_advisory(f)]
    absorbed = absorbed_scanner_findings(candidates)
    published = {id(f): codes.severity_after_discipline(f, bundle)
                 for f in candidates + absorbed}

    def order_key(f):
        return (sev_rank({"severity": published[id(f)]}), triage_priority(f, published[id(f)]),
                finding_fingerprint(f), str(f.get("id") or ""), _queue_tiebreak(f))
    ordered = sorted(candidates, key=order_key)
    # #3773: one SLOT per advisory group, whatever the number of findings (rows) the
    # group has: the same release under one common id, at two files or from two
    # scanners, is asked about once. The slot stands where its first finding sorts.
    # Its id is the group's digest of what the records are, so it carries no ordinal
    # and does not move with the order. Every other finding is a slot of its
    # own under its fingerprint, as before.
    slots: list[dict] = []
    grouped: dict[str, dict] = {}
    seen: dict[str, int] = {}
    # #3734: the absorbed scanner findings take their ids after every other finding has
    # its own, so a finding keeps the id it had before they were asked about: an answer
    # already on disk is still found under it, and is not asked for again.
    for f in ordered + sorted(absorbed, key=order_key):
        group = advisory_groups.group_of(f)
        if group is not None:
            slot = grouped.get(group)
            if slot is None:
                slot = grouped[group] = {"queue_id": advisory_groups.queue_id(group),
                                         "members": [], "covers": []}
                slots.append(slot)
            slot["members"].append(f)
            slot["covers"].append(str(f.get("id")))
            # Its fingerprint is still counted (#3835 r1): a finding with no record
            # that shares it keeps the ordinal it had before advisories left them.
            fp = finding_fingerprint(f)
            seen[fp] = seen.get(fp, 0) + 1
            continue
        fp = finding_fingerprint(f)
        n = seen.get(fp, 0)
        seen[fp] = n + 1
        qid = fp if n == 0 else "%s-%d" % (fp, n)
        if n:
            # NOT evidence of a dedupe miss. finding_fingerprint deliberately
            # excludes line numbers, so two findings sharing
            # panel+category+file+discriminator at DIFFERENT lines collide by
            # construction, benignly and routinely (dedupe reinforces only on
            # an exact (file, line) match). The suffix keeps them separately
            # addressable by an advisor verdict; the log records that one
            # identity is now carrying more than one claim.
            #
            # KNOWN DIVERGENCE (unchanged behavior, recorded): the -<n> suffix
            # lives only in the queue. synth.report.build_report exports
            # `fingerprint` straight from finding_fingerprint, so BOTH members
            # of a colliding pair export the bare `fp` -- a
            # fingerprint -> queue_id lookup is ambiguous for them, and `fp-1`
            # never appears as an exported identity at all.
            print("evidence: fingerprint collision %s (finding %r) -> %s"
                  % (fp, f.get("id"), qid), file=sys.stderr)
        slots.append({"queue_id": qid, "members": [f], "covers": None})
    if absorbed:
        # ...and stand in the queue where their own severity puts them: one cut is
        # unanswered, and fails closed. (A stable sort: the others keep their order.)
        slots.sort(key=lambda slot: order_key(slot["members"][0]))
    cut: list = []
    if max_verify is not None and max_verify >= 0 and len(slots) > max_verify:
        # A cut slot is cut whole: every finding it covers is one no advisor is asked
        # about, and none of them reads as answered.
        cut = [f for slot in slots[max_verify:] for f in slot["members"]]
        slots = slots[:max_verify]
    entries = []
    for slot in slots:
        lead = slot["members"][0]
        for f in slot["members"]:
            entry = {"queue_id": slot["queue_id"],
                     "priority": triage_priority(lead, published[id(lead)]),
                     "finding": f}
            if slot["covers"] is not None:
                # `asks`: the finding the advisor is handed, whose id it echoes.
                # `covers`: every finding its answer is for, the handed one included.
                # ONE list, shared by every entry of the slot and never changed
                # (#3835 gate 3): a copy each was the square of a group's size.
                entry["asks"] = str(lead.get("id"))
                entry["covers"] = slot["covers"]
            entries.append(entry)
    return entries, cut


#: Where `synth.corroborate.dedupe` keeps what a survivor absorbed (its
#: `ABSORBED_FIELD`; that module is built on this one).
ABSORBED_FIELD = "_absorbed"


def absorbed_scanner_findings(findings):
    """The scanner findings a reviewer's claim among `findings` absorbed, each asked
    about under its own id (#3734).

    The queue is built on the merged list, and a claim at a scanner finding's line
    absorbs it. Its advisor was never asked, so a claim that said nothing over it
    owed an answer no one could give, and one that was CONFIRMED confirmed the
    scanner finding with it. Absorbed under a scanner finding it is not asked again:
    the two are one scanner issue, and its survivor is asked. Nor is an ingest-proved
    first-party advisory, which no advisor is asked about (`build_verify_queue`)."""
    return [member for survivor in findings if not is_tool_sourced(survivor)
            for member in survivor.get(ABSORBED_FIELD) or ()
            if is_tool_sourced(member) and not is_first_party_advisory(member)]


def queue_key(finding):
    """The queue id a finding is asked about under, before any ordinal: its advisory
    group's (#3773), else its fingerprint."""
    from scripts import advisory_groups
    group = advisory_groups.group_of(finding)
    return finding_fingerprint(finding) if group is None else advisory_groups.queue_id(group)


def is_lead(entry):
    """Whether a queue entry is the one its slot's advisor is handed: any entry that
    covers only itself, and the first finding of one that covers several."""
    asks = entry.get("asks")
    return asks is None or str(entry["finding"].get("id")) == asks


def slots(entries):
    """One entry per advisor slot, in queue order: the lead of each (`is_lead`)."""
    seen: set = set()
    leads = []
    for entry in entries:
        if is_lead(entry) and entry["queue_id"] not in seen:
            seen.add(entry["queue_id"])
            leads.append(entry)
    return leads


#: #3773: the shape of verify-queue.json. 2: an entry may carry `covers`, the ids of
#: every finding its one answer is for. A file with no `schema_version` is 1, written
#: before that, and is refused (`synth.integrity.load_verify_queue`): its ids are not
#: these ids, and nothing in it says what an entry covers.
QUEUE_SCHEMA_VERSION = 2


def write_verify_queue(entries, cut, path, run_id=None):
    """Serialize the queue for the orchestrating agent (pass 1 artifact)."""
    run_id = run_id or uuid.uuid4().hex
    payload = {
        "schema_version": QUEUE_SCHEMA_VERSION,
        "version": __version__,
        "run_id": run_id,
        "cut_by_max_verify": cut,
        # One entry per advisor slot (`slots`): the finding the advisor is handed,
        # and for an advisory group the ids of every finding the answer is for.
        "entries": [dict({"queue_id": e["queue_id"], "priority": e["priority"],
                          "finding": {k: v for k, v in e["finding"].items()
                                      if not k.startswith("_")}},
                         **({"covers": list(e["covers"])} if "covers" in e else {}))
                    for e in slots(entries)],
    }
    # #1735: `<run_dir>/verify-queue.json` sits in the reviewed tree's
    # `.panopticon`. Confine first -- the makedirs below would otherwise walk a
    # symlinked intermediate directory -- then open without following a link.
    safe_write.confine_artifact_path(path)
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with safe_write.open_w_nofollow(path) as fh:
        json.dump(payload, fh, indent=2)
        fh.write("\n")


def merge_citations(best, other):
    """Merge other['citations'] into best['citations'] without overwriting
    keys that already exist in best. (Moved from synthesize._merge_citations.)"""
    oc = other.get("citations")
    if not oc:
        return
    if not best.get("citations"):
        best["citations"] = {}
    bc = best["citations"]
    for key, value in oc.items():
        if not value:
            continue
        if key not in bc or not bc[key]:
            bc[key] = value


_first_balanced_json = tolerant_json.first_balanced_object


def _read_verdict_text(path):
    """Read a capped regular verdict, refusing symlink and special-file leaves."""
    return safe_write.read_regular_bytes(path, MAX_VERDICT_BYTES).decode("utf-8")


_verdict_failure_reason = safe_write.read_failure_reason


load_json_tolerant = tolerant_json.loads


def _iter_verdict_files(verdicts_dir):
    """Yield sorted ``(name, path)`` JSON files.

    Yield nothing when the directory is missing or falsey. Callers rely on this
    to preserve their empty-accumulator early-return behavior.
    """
    if not verdicts_dir or not os.path.isdir(verdicts_dir):
        return
    for name in sorted(os.listdir(verdicts_dir)):
        if not name.endswith(".json"):
            continue
        yield name, os.path.join(verdicts_dir, name)


def load_verdicts_detailed(verdicts_dir):
    """Load advisor verdict files, also reporting which ones could not be used.

    Returns (verdicts, unloadable). ``verdicts`` is keyed by queue_id (filename
    stem); ``unloadable`` is a list of {"file": name, "reason": str} for every
    ``*.json`` that failed to parse, was malformed, or lacked a valid verdict key
    or finding_id echo.

    Single-verdict files use strict JSON (#1193): a markdown fence or surrounding
    prose makes the file unloadable, so an LLM that broke the output contract
    cannot bypass the echo check by accident. The echo check in ``match_verdict``
    requires a ``finding_id``; enforcing it here also prevents a verdict without
    an id from being treated as done. Callers surface ``unloadable`` in the report
    so a corrupt verdict is visible instead of silently dropped (#938).

    A verdict BUNDLE ({"verdicts": [...], "_panopticon": {...}}, the P5 per-cell
    flow) is a different file shape, not a legacy single-verdict file, and is
    skipped here -- symmetric with how load_verdict_bundles skips single-verdict
    files -- so it is handled exactly once, by load_verdict_bundles, instead of
    being misreported here as "missing/invalid verdict key".
    """
    out = {}
    unloadable = []
    for name, path in _iter_verdict_files(verdicts_dir):
        try:
            data = json.loads(tolerant_json.depth_checked(_read_verdict_text(path)))   # #2959
        except (OSError, ValueError, RecursionError, MemoryError) as e:
            print("evidence: skipping malformed verdict %s: %s" % (name, e),
                  file=sys.stderr)
            unloadable.append({"file": name, "reason": _verdict_failure_reason(e)})
            continue
        if isinstance(data, dict) and isinstance(data.get("verdicts"), list):
            continue   # a verdict BUNDLE (handled by load_verdict_bundles); not a legacy single-verdict file
        if (not isinstance(data, dict)
                or str(data.get("verdict", "")).upper() not in VERDICT_VALUES):
            print("evidence: skipping verdict %s: missing/invalid verdict key" % name,
                  file=sys.stderr)
            unloadable.append({"file": name, "reason": "missing/invalid verdict key"})
            continue
        if not data.get("finding_id"):
            print("evidence: skipping verdict %s: missing/empty finding_id echo" % name,
                  file=sys.stderr)
            unloadable.append({"file": name, "reason": "missing/empty finding_id echo"})
            continue
        if findings_contract.schema_version_defect(data):   # #2104
            print("evidence: skipping verdict %s: unsupported schema_version" % name, file=sys.stderr)
            unloadable.append({"file": name, "reason": findings_contract.UNSUPPORTED_SCHEMA_VERSION})
            continue
        # F1: the same trust boundary as the bundle loader -- a single-verdict
        # file is agent-written too, and `match_verdict` feeds it to the same
        # `derive_evidence`. The stage this path has is PATH-derived (fix round
        # 2, N2): the controller chose the filename, so `-backup.json` is its
        # own stamp, and an advisor's declared `stage` is gone with the rest.
        queue_id = name[:-len(".json")]
        out[queue_id] = dict(_agent_verdict(data),
                             stage="backup" if queue_id.endswith("-backup")
                             else "primary")
    return out, unloadable


def load_verdicts(verdicts_dir):
    """Load advisor verdict files keyed by queue_id (filename stem).

    Verdicts-only wrapper over load_verdicts_detailed (unchanged contract for
    callers that don't need the un-loadable-file accounting).
    """
    return load_verdicts_detailed(verdicts_dir)[0]


def match_verdict(entry, verdicts, run_id=None, misrouted=None):
    """Return the verdict for a queue entry, enforcing the finding_id echo.

    A missing or mismatched echo means the verdict cannot be bound to the
    queued claim -> treated as malformed (None). Filename routing alone is not
    evidence that an advisor answered the intended finding.

    `misrouted` (optional list): when a verdict FILE exists for this cell but
    cannot be bound to it, a record is appended describing why.

    #1475: without that list, a rejection here is indistinguishable downstream
    from a cell no advisor ever answered -- both land in `unanswered`. Run-6
    lost its certification to exactly one such rejection (the advisor dispatched
    for SG-006 echoed ESS-036), and the report said only "1 unanswered", which
    reads as a dispatch that never happened. Diagnosing it took a hand-dig
    through the raw agent transcript to establish that the advisor HAD run,
    HAD adjudicated, and had simply mislabelled its answer. The rejection is
    correct; its invisibility was the defect.
    """
    v = verdicts.get(entry["queue_id"])
    if v is None:
        return None

    def _reject(reason, **extra):
        if not is_lead(entry):
            return None             # said once, for the slot's lead
        print("evidence: verdict %s %s; ignoring" % (entry["queue_id"], reason),
              file=sys.stderr)
        if misrouted is not None:
            rec = {"queue_id": entry["queue_id"], "reason": reason}
            rec.update(extra)
            misrouted.append(rec)
        return None

    # #3773: an entry that covers several findings is answered once, by the advisor
    # handed its lead: `asks` is the id that advisor echoes, for every member.
    fid = entry.get("asks", entry["finding"].get("id"))
    echoed = v.get("finding_id")
    if echoed is None:
        return _reject("has no finding_id echo", expected=fid, echoed=None)
    if str(echoed) != str(fid):
        return _reject("echoes finding_id %r, expected %r" % (echoed, fid),
                       expected=fid, echoed=str(echoed))
    if run_id is not None and v.get("run_id") != run_id:
        return _reject("has run_id %r, expected %r" % (v.get("run_id"), run_id),
                       expected_run_id=run_id, run_id=v.get("run_id"))
    defect = covers_defect(entry.get("covers"), v)
    if defect:
        return _reject(defect, expected=fid, echoed=str(echoed))
    return v


def covers_defect(covers, verdict):
    """Why `verdict` is not an answer for exactly the findings `covers` names, or None
    (#3773).

    An answer for an advisory group is for every finding the group's entry covers and
    no other, so the advisor echoes that list (`covers`) as it echoes the claim's id.
    A list naming another set is refused whole, never applied to the findings the two
    have in common. An entry that covers one finding names the same set as its
    `finding_id` echo does, so there the list may be left out or empty. An entry with
    no `covers` is not an advisory group's, and a list on its answer says nothing."""
    if covers is None:
        return None
    said = verdict.get("covers") if isinstance(verdict, dict) else None
    if said is None or said == []:
        # (An empty list is "none given": a host whose reply schema has no optional
        # field writes one.)
        return (None if len(covers) == 1
                else "has no covers echo for the %d findings it answers" % len(covers))
    if (not isinstance(said, list) or not all(isinstance(one, str) for one in said)
            or len(set(said)) != len(said) or set(said) != set(covers)):
        return "echoes covers that are not the %d finding(s) it was asked about" % len(covers)
    return None


def _bundle_entry_defect(raw):
    """Why a bundle's verdict entry cannot be used, as fixed text, or None."""
    if not isinstance(raw, dict):
        return "verdict entry is not an object"
    if str(raw.get("verdict", "")).upper() not in VERDICT_VALUES:
        return "verdict not one of %s" % ", ".join(sorted(VERDICT_VALUES))
    if not raw.get("finding_id"):
        return "missing/empty finding_id echo"
    return findings_contract.schema_version_defect(raw)   # #2104: this entry only


def load_verdict_bundles(verdicts_dir, accepted=None, scope=None):
    """Load per-cell verdict BUNDLES ({"verdicts": [...], "_panopticon": {...}})
    into a finding_id -> list of candidate verdicts map.

    A single-verdict file (top-level "verdict", the legacy queue_id flow) is NOT
    a bundle and is ignored here (handled by load_verdicts_detailed). Tolerant:
    unreadable/unparseable files land in `unloadable`, never raise. Each flattened
    verdict inherits the bundle's `_panopticon.run_id` and `stage` when its own are
    absent, so match_verdict_by_id can enforce the run_id. An ENTRY that is not
    an object, names no known verdict or echoes no finding_id lands in
    `unloadable` too, with its index as `entry` (#2990).

    Deliberately does NOT collapse multiple candidates for the same finding_id
    at load time -- backup-preference and run_id filtering both belong in
    match_verdict_by_id, where the caller's run_id is known. Collapsing here
    (e.g. backup-wins on stage alone) let a stale cross-run backup evict a
    valid same-run primary before run_id was ever consulted.

    #3676: `accepted`, when a dict, is filled per loadable bundle FILE with
    {"run_id", "stage", "kept": entries that passed the sanitizer, "finding_ids":
    the ids those entries echoed} -- the controller stamps, the count and the ids,
    never agent prose -- so `synth.backups` can tell an answered backup cell from
    one that never answered without reading a verdict file of its own. The ids are
    what the advisor wrote: `claims_unanswered` counts one only when the
    controller handed that claim out (#3695).

    #3702: `scope`, when given, is `(file name, the bundle's controller stamp) ->
    the claim ids that part was handed`, from the controller's own dispatch record
    (`synth.verdict_scope`). A verdict counts only for an id in that set: any
    other is dropped here, at the one bundle loader, so it reaches no matcher and
    no count. `None` from `scope` means the record holds no scope for that bundle,
    and then nothing in it counts. Both are tallied per file in `accepted`
    (`out_of_scope`, `scope_not_recorded`), and `kept` / `finding_ids` there cover
    only what counted. Synthesis always passes one; without it every sanitized
    entry is kept, which is for a caller that is not deciding what a verdict binds
    to.
    """
    by_fid: dict[str, list[dict[str, Any]]] = {}
    unloadable = []
    for name, path in _iter_verdict_files(verdicts_dir):
        try:
            data = load_json_tolerant(_read_verdict_text(path))
        except (OSError, ValueError, RecursionError, MemoryError) as e:
            unloadable.append({"file": name, "reason": _verdict_failure_reason(e)})
            continue
        if not isinstance(data, dict) or not isinstance(data.get("verdicts"), list):
            continue   # not a bundle
        if findings_contract.schema_version_defect(data):   # #2104: the bundle's own
            unloadable.append({"file": name, "reason": findings_contract.UNSUPPORTED_SCHEMA_VERSION})
            continue
        pano = data.get("_panopticon")
        if not isinstance(pano, dict):
            pano = {}
        run_id = pano.get("run_id")
        stage_default = pano.get("stage") or "primary"
        kept = outside = unrecorded = 0
        kept_ids: set[str] = set()
        group, domain = pano.get("group"), pano.get("domain")
        cell = ((group, domain) if isinstance(group, str) and group
                and isinstance(domain, str) and domain else None)
        handed = (scope(name, {"group": pano.get("group"), "domain": pano.get("domain"),
                               "stage": stage_default})
                  if scope is not None else None)
        for index, raw in enumerate(data["verdicts"]):
            reason = _bundle_entry_defect(raw)
            if reason:
                # #2990: a verdict lost inside a loadable bundle is lost
                # verification evidence like a corrupt file, so it is counted
                # in `unloadable` (and its finding stays unverified). The
                # reason is fixed text: the entry's own values are never echoed.
                print("evidence: skipping verdict entry %d in %s: %s"
                      % (index, name, reason), file=sys.stderr)
                unloadable.append({"file": name, "entry": index, "reason": reason})
                continue
            v = _agent_verdict(raw)
            if scope is not None and handed is None:
                unrecorded += 1      # #3702: no record of what this part was handed
                continue
            if scope is not None and claims_out_of_scope(handed, [v["finding_id"]]):
                outside += 1         # #3702: a claim this part was not handed
                continue
            # Assigned, not setdefault'ed (fix round 2, N2): the CONTROLLER
            # stamp is the only authority for either. The sanitizer has already
            # dropped any declared `stage`; `run_id` is overwritten here for the
            # same reason. An unstamped bundle gets run_id None and stage
            # "primary" -- fail closed, since there is no authority for "backup"
            # and persist refuses such a bundle anyway.
            v["run_id"], v["stage"] = run_id, stage_default
            # #3707: and which cell's advisor this is. A verdict speaks for its
            # own cell's instance of a claim only (`across_cells`).
            v[CELL_FIELD] = cell
            by_fid.setdefault(str(v["finding_id"]), []).append(v)
            kept += 1
            kept_ids.add(str(v["finding_id"]))
        if isinstance(accepted, dict):
            accepted[name] = {"run_id": run_id, "stage": stage_default, "kept": kept,
                              "finding_ids": sorted(kept_ids),
                              "out_of_scope": outside, "scope_not_recorded": unrecorded}
    return by_fid, unloadable


# #3202: #1476's dedupe aliases (`_merged_ids`, record_merged_id, merged_ids)
# are withdrawn. They let a survivor with no verdict of its own borrow a DROPPED
# claim's verdict: a REJECTED HIGH dismissed an unanswered CRITICAL, turning an
# INCONCLUSIVE gate into a PASS, and counted it "matched" besides. #1476's own
# concern -- a CONFIRMED twin's verdict binding to nothing -- is covered by
# synth.verdicts.restore_confirmed (#2991), which restores that claim as itself.
# A claim's verdict is its own.


# Least favourable to the FINDING, first. A BACKUP advisor that says two things
# about one claim has the more sceptical of them taken (fix round 2, N6):
# first-wins silently discarded a REJECTED that arrived after a
# NEEDS_MORE_INFO in the same bundle, which is a refutation thrown away. Ties
# and unknown values keep arrival order, so a single-candidate pool is unchanged.
#
# Deliberately NOT applied to duplicate PRIMARIES, and the asymmetry is the
# point. The backup round is adversarial by construction -- scepticism is what
# it is for, and a backup that wanted to refute could simply emit the REJECTED
# alone, so the rule hands a hostile backup nothing it did not already have. A
# primary is the round that establishes a finding, and demoting on contradiction
# there WOULD be a new lever: an advisor that disliked a claim could emit
# CONFIRMED + NEEDS_MORE_INFO and drop it out of the gate at no cost. Duplicate
# primaries keep today's first-wins.
# REJECTED > NEEDS_MORE_INFO (bare) > NEEDS_MORE_INFO (scope-limited) >
# CONFIRMED. The two NMI shapes are NOT equal (fix round 3, D4): a bare one says
# the advisor looked and the code does not say; a scope-limited one says it was
# not allowed to look. Scoring them the same left `min`'s stability -- i.e. the
# advisor's own array order -- deciding between factor 0.5 and out of the gate
# and factor 1.5 and in it, which is the rule not being applied rather than a
# rule with a tie in it.
_VERDICT_SCEPTICISM = {"REJECTED": 0, "NEEDS_MORE_INFO": 1, "CONFIRMED": 3}
_SCOPE_LIMITED_SCEPTICISM = 2
_UNKNOWN_SCEPTICISM = 4


def _scepticism(candidate):
    """How unfavourable to the finding this verdict is; lower wins."""
    verdict = str(candidate.get("verdict", "")).upper()
    rank = _VERDICT_SCEPTICISM.get(verdict, _UNKNOWN_SCEPTICISM)
    if verdict == "NEEDS_MORE_INFO" and scope_limited_paths(candidate):
        return _SCOPE_LIMITED_SCEPTICISM
    return rank


def _least_favourable(candidates):
    """The most sceptical of several BACKUP verdicts for one finding."""
    return min(candidates, key=_scepticism)


def resolve_duplicates(candidates, stage="primary"):
    """THE rule for several verdicts about one finding at one stage, or None.

    One definition, called by BOTH the driver (`verify._cell_backup_findings`,
    via `by_finding_id`) and synthesis (`match_verdict_by_id`) -- fix round 3,
    D1, where they disagreed. The driver's map was a dict comprehension
    (last-wins) and synthesis took `candidates[0]` (first-wins), so a primary
    bundle emitting CONFIRMED then REJECTED for one finding made the driver see
    `rejected`, drop the finding from the backup scope and dispatch NO
    adversarial round, while synthesis published `advisor_confirmed` at factor
    1.5 with nothing recording that the second opinion never happened. Two
    readers of one bundle must not answer differently.

    BACKUP duplicates take the least favourable to the finding (N6); PRIMARY
    duplicates keep first-wins. The asymmetry is deliberate and documented in
    `match_verdict_by_id`.
    """
    candidates = [c for c in candidates if isinstance(c, dict)]
    if not candidates:
        return None
    return (_least_favourable(candidates) if stage == "backup"
            else candidates[0])


def by_finding_id(verdicts, stage="primary"):
    """`finding_id -> the one verdict that counts`, duplicates resolved by
    `resolve_duplicates`. The driver's shape; synthesis keeps the candidate
    LISTS because it also filters them by run_id first."""
    pools: dict[str, list[dict[str, Any]]] = {}
    for v in verdicts:
        if not isinstance(v, dict):
            continue
        fid = v.get("finding_id")
        if fid is not None:
            pools.setdefault(str(fid), []).append(v)
    return {fid: resolve_duplicates(pool, stage) for fid, pool in pools.items()}


def claims_unanswered(claim_ids, verdict_ids):
    """THE rule for "did every claim an advisor was handed come back" (#3695): the
    ids in `claim_ids` that have no verdict in `verdict_ids`, in the order handed,
    each once. [] means every claim was answered.

    One definition, for the verify phase (`verify._chunk_answered`: is this part
    done, and `persist`: is this reply acceptable) and for synthesis
    (`synth.backups`: which scoped claims a backup advisor left unanswered). A
    backup part used to be done once its bundle was labelled, and a backup cell
    answered once a bundle kept ONE verdict, so an advisor that answered 1 of its
    20 claims read as answered in both places.

    `claim_ids` is the controller's list. `verdict_ids` comes from an advisor's
    file, so only an id the controller handed out can answer anything: an id
    nobody was asked about, or one id said twice, changes nothing here."""
    got = {str(i) for i in verdict_ids if i is not None}
    return [claim for claim in dict.fromkeys(map(str, claim_ids)) if claim not in got]


def claims_out_of_scope(claim_ids, verdict_ids):
    """THE rule for "did an advisor speak only of what it was handed" (#3702): the
    ids in `verdict_ids` that are not in `claim_ids`, in the order written, each
    once. [] means every verdict is for a claim that advisor was handed.

    The other half of `claims_unanswered`, and one definition for the same three
    readers. An advisor's verdict used to count for any claim in the run whose id
    it named: verdicts are pooled by finding id, so a backup advisor handed one
    claim could REJECT two claims no primary had answered, which discarded them
    and certified the run, and a primary could do the same to another cell's.

    `claim_ids` is the controller's list and `verdict_ids` an advisor's, so an id
    that names no claim anywhere is outside the scope like any other."""
    handed = {str(i) for i in claim_ids if i is not None}
    return [said for said in dict.fromkeys(str(i) for i in verdict_ids if i is not None)
            if said not in handed]


def _favour(verdict):
    """How favourable to the finding one cell's verdict is, for `across_cells`: the
    scepticism order read the other way, with a value nobody defined as a bare
    NEEDS_MORE_INFO (which is how `apply_verdict` records it)."""
    known = str(verdict.get("verdict", "")).upper() in _VERDICT_SCEPTICISM
    return _scepticism(verdict) if known else _VERDICT_SCEPTICISM["NEEDS_MORE_INFO"]


def across_cells(by_cell, own):
    """THE rule for a claim id that more than one cell holds (#3707): one verdict from
    what each holding cell's advisors said of ITS OWN instance, or None.

    `by_cell` is {cell: that cell's verdict, or None when it gave none}; `own` is the
    cell of the finding being decided. A claim id is derived from what a reviewer
    wrote -- domain, category, file, title, line, and no group -- so a reviewer can
    emit a copy of another cell's claim, and its cell's advisor is then handed that id
    as its own. Pooled by id, that advisor's REJECTED discarded a CRITICAL claim the
    other cell's own advisor had CONFIRMED: gate PASS, certified, no shortfall.

    - Any CONFIRMED keeps the claim: one cell's advisor found it real.
    - Otherwise a cell that gave no verdict leaves it unverified (None): a dismissal
      needs every holding cell, and that one has not dismissed it.
    - Otherwise the verdict most favourable to the finding stands, so only every
      cell saying REJECTED rejects it.

    Among equals the finding's own cell speaks, then the first cell by name. With one
    holding cell this is that cell's verdict, unchanged."""
    order = sorted(by_cell, key=lambda cell: (cell != own, cell is None, cell or ()))
    given = [by_cell[cell] for cell in order if by_cell[cell] is not None]
    confirmed = [v for v in given if str(v.get("verdict", "")).upper() == "CONFIRMED"]
    if confirmed:
        return confirmed[0]
    if len(given) < len(order) or not given:
        return None
    return max(given, key=_favour)      # `max` keeps the first of equals: `order`


def match_verdict_by_id(finding, by_fid, run_id=None):
    """Match a bundle verdict to a finding by its assigned `id`. by_fid maps a
    finding_id to a LIST of candidate verdicts (primary and/or backup, possibly
    across runs). When run_id is given, only same-run candidates are eligible
    (so a stale cross-run verdict can never evict a valid one); among the
    eligible, a backup-stage verdict wins over a primary -- EXCEPT when the
    backup's NEEDS_MORE_INFO is an evidence-SCOPE failure (#1638 P16, ruling 3).

    A backup that returns NEEDS_MORE_INFO naming the files it was not granted
    (`missing_evidence`) is not disagreeing with the primary; it is reporting
    that it could not look (run-13: a defect CONFIRMED and hand-reproduced, then
    published as unverifiable because the backup, granted the claim file alone,
    said NMI about a cross-file call order). So a scope-limited backup NMI
    displaces NO primary: the primary verdict is returned, carrying the paths the
    backup named, and `derive_evidence` spends that carrier only on a CONFIRMED
    -- which is what makes the honest `backup_scope_limited`, while a primary
    REJECTED stays `rejected` and a bare primary NMI stays `needs_more_info` (fix
    round 4, N1; the branch used to retain a CONFIRMED only, so a rejected
    finding was published as a gate-eligible disclosure instead). A backup NMI
    that names NOTHING is a substantive "the code does not say", and keeps
    today's backup-wins semantics.

    Where several BACKUP verdicts exist for one finding, the LEAST FAVOURABLE to
    it is the one that counts, and where several PRIMARY verdicts do, first-wins
    -- BOTH through `resolve_duplicates`, so the retained primary above is the
    same verdict the driver acted on. `stage` itself is controller-stamped at
    load, so "the backup" is a round the driver dispatched, never a label an
    advisor chose for itself -- which is also what makes the retained primary and
    the scope-limited backup necessarily different bundles.
    """
    fid = finding.get("id")
    if not fid:
        return None
    # #3202: the finding's OWN id only. #1476 also tried the ids dedupe
    # collapsed into it, which let one claim's verdict stand in for another's.
    candidates = by_fid.get(str(fid)) or []
    if run_id is not None:
        candidates = [c for c in candidates if c.get("run_id") == run_id]
    if not candidates:
        return None
    backups = [c for c in candidates if c.get("stage") == "backup"]
    if not backups:
        return resolve_duplicates(candidates, "primary")
    backup = resolve_duplicates(backups, "backup")
    missing = scope_limited_paths(backup)
    if missing:
        # Fix round 4, N1: WHICH primary is the shared rule's job, not a local
        # `next(... == "CONFIRMED")`. A primary bundle emitting REJECTED then
        # CONFIRMED for one finding used to hand this branch the CONFIRMED that
        # first-wins had already discarded -- publishing `backup_scope_limited`
        # (factor 1.5) where the driver said `rejected`.
        primary = resolve_duplicates(
            [c for c in candidates if c.get("stage") != "backup"], "primary")
        if primary is not None:
            # Whatever that verdict is: a scope failure is not a disagreement,
            # so it displaces NOTHING. The carrier rides along and
            # `derive_evidence` spends it only on a CONFIRMED, so a rejection
            # stays `rejected` and a bare NMI stays `needs_more_info` instead of
            # being upgraded into a gate-eligible disclosure.
            kept = dict(primary)
            kept[SCOPE_LIMITED_FIELD] = missing
            return kept
    return backup


def apply_verdict(finding, verdict):
    """Merge an advisor verdict into provenance/citations/references.

    Never touches severity or confidence — the two-axis invariant. Citation
    re-validation happens afterwards via citations.enrich_citations.

    The advisor's own `code` is RECORDED, never applied. An advisor that lands on a different
    OCRDb code than the panel did is stating a considered second opinion about the catalog — it
    re-read the code independently — and that disagreement is the only mis-fit signal the
    pipeline produces. It used to be dropped here: on btcpayserver run-1, 7 findings whose
    advisor said "this is actually a gap" (`<DOM>-X0X`) kept the panel's real code and never
    reached the gap pool, while 2 whose advisor found a real code for a panel-declared gap
    stayed in it — exactly the wrong half of the signal surviving.

    Recorded rather than applied for the same reason severity is untouched: one
    advisor is not an authority on the catalog, and silently re-coding a finding
    would change what the report claims on a single opinion. `advisor_code` is
    set only when it DIFFERS, so its presence is itself the strain flag.
    """
    prov = provenance_of(finding)
    finding["provenance"] = prov   # re-binds the same dict, or installs the fresh one
    advisor_code = verdict.get("code")
    if advisor_code and str(advisor_code) != str(finding.get("code") or ""):
        prov["advisor_code"] = str(advisor_code)
    v = str(verdict.get("verdict", "")).upper()
    prov["confirmation_status"] = {"CONFIRMED": "CONFIRMED",
                                   "REJECTED": "REJECTED"}.get(v, "NEEDS_MORE_INFO")
    prov["confirmed_by"] = "agent:advisor"
    prov["confirmation_reasoning"] = verdict.get("reasoning")
    if verdict.get("model"):
        prov["confirmed_by_model"] = verdict["model"]
    merge_citations(finding, {"citations": verdict.get("citations") or {}})
    existing = set(finding.get("references") or [])
    for ref in verdict.get("references") or []:
        if ref not in existing:
            finding.setdefault("references", []).append(ref)
            existing.add(ref)

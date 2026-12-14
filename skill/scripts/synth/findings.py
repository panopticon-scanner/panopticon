"""Finding ingestion and normalization.

Dedupe, cross-panel corroboration and the `prepare_*` pipeline live in
`synth/corroborate.py`, which reads three names back out of this module.
"""
from typing import Any
from dataclasses import dataclass, field
import fnmatch
import os
import re
import stat
import sys

import scripts.advisory_groups as advisory_groups
import scripts.citations as citations
import scripts.evidence as evidence_mod
import scripts.findings_contract as findings_contract
import scripts.inert as inert
import scripts.ocrdb as ocrdb
import scripts.redact as redact
import scripts.tools.base as tool_base
from . import artifacts as artifacts_mod
from . import validate_schema as validate_schema_mod
from . import verdict_scope as verdict_scope_mod


# evidence_mod owns the canonical severity and panel scales (#688's aliasing
# rationale: local copies of shared definitions drift).
SEV_ORDER = evidence_mod.SEV_ORDER

SEVERITIES = set(SEV_ORDER)

# #2990: where normalize_finding keeps a severity it did not recognise.
SEVERITY_AS_WRITTEN = "severity_as_written"
SEVERITY_AS_WRITTEN_MAX = 100

CONFIDENCES = {"CERTAIN", "LIKELY", "POSSIBLE", "NOTE"}

VERDICT_TO_CONFIDENCE = {"CONFIRMED": "CERTAIN", "PLAUSIBLE": "LIKELY"}

MODE_TO_REVIEW_TYPE = {
    "repo": "repo", "file": "file", "directory": "directory",
    # An inventory whose mode is `files` has always given a report typed `changes`.
    # (Discovery writes `repo` for every scope, so only a hand-made inventory says
    # `files`.) The delta modes (`changed`, `changes`, `pr`) went with #3736.
    "group": "group", "files": "changes",
}

PANEL_ORDER = evidence_mod.PANELS

VALID_PANELS = set(PANEL_ORDER)


@dataclass(frozen=True)
class FindingSet:
    """The findings a report is built from, plus the advisor verdicts that
    resolve them (WS-0 S2). Defaults mean what the omitted build_report
    keyword meant: no verdicts, no catalog (loaded on demand), no doc policy.

    `verdicts_supplied` records whether --verdicts-dir was passed at all
    (distinct from whether it yielded any verdicts) so the aggregate "no
    verdict" note still fires for an existing-but-empty dir."""
    findings: list
    verdicts: dict = field(default_factory=dict)
    verdicts_supplied: bool = False
    verdict_unloadable: list = field(default_factory=list)
    verdict_run_id: str | None = None
    verdict_bundles: dict = field(default_factory=dict)
    catalog: dict | None = None      # CWE catalog; None -> citations.load_cwe_catalog()
    doc_policy: dict | None = None   # apply_doc_severity_policy's disclosure
    severity_floor: dict | None = None    # #3880: what `--severity` left out
    # #3676: per loadable bundle file, {"run_id", "stage", "kept"} (the
    # controller stamps and a count; `evidence.load_verdict_bundles(accepted=)`),
    # and #3702's two counts of the verdicts in it that were not counted.
    bundle_files: dict = field(default_factory=dict)
    # #3707: the run's dispatch record (`verdict_scope.Scope`), for "was this cell
    # asked about this claim". None for a set built without one: nothing can be said.
    scope: Any = None
    # #3868 gate run 2: THE OCRDb catalog of this run, read once and validated by
    # whoever started it (`synthesize.main`), and handed to every rule that reads a
    # catalog: the doc-tree policy, the queue, the verdict stage. LOAD for a set
    # built without one: the reader then loads it.
    ocrdb_bundle: Any = ocrdb.LOAD

    @classmethod
    def prepare(cls, args, tool_findings, security_mode, bundle=ocrdb.LOAD):
        """The findings half of main()'s findings stage (WS-0 S3 fix #1):
        the reviewer findings files, the raw tool findings
        `ingest_tool_findings` handed over (normalized here), CWE/EPSS
        enrichment, the doc-tree severity policy (#487, with its stderr
        notice), and the --severity floor. Returns (findings, doc_policy,
        catalog, severity_floor): the last is what the floor left out (#3880,
        `floor_disclosure`), None with no floor.

        Split out of `load` so main() can run this BEFORE the
        --emit-verify-queue branch and read the verify queue / load verdicts
        (the rest of `load`) only AFTER it, as the old main() did --
        emit_verify_queue can DELETE a stale verify-queue.json left by a
        previous run, so reading the queue or verdicts before that branch
        runs would let stale state leak into verdict_run_id/resume/
        invalid_verify_queue on the "nothing to queue this run" path."""
        # #3207: the root the files are under -- grading's own rule (`--root`, else `--target`)
        floor: dict = {}
        findings, doc_policy, catalog = prepared_list(
            args.files, tool_findings, security_mode, args.severity,
            doc_globs=args.doc_paths,
            root=args.root if getattr(args, "root", None) is not None else getattr(args, "target", None),
            epss=args.epss, bundle=bundle, floor_out=floor)
        if doc_policy and doc_policy["downgraded"]:
            print("synthesize: %d code finding(s) under doc trees soft-downgraded "
                  "to INFO (#487; secrets exempt, redteam bypasses) -- see "
                  "meta.coverage.doc_policy" % doc_policy["downgraded"],
                  file=sys.stderr)
        if floor.get("left_out"):
            print("synthesize: %d finding(s) published below --severity %s left out of the "
                  "report (%d filed at or above it) -- see meta.coverage.severity_floor"
                  % (floor["left_out"], floor["level"].lower(), floor["claimed_at_or_above"]),
                  file=sys.stderr)
        return findings, doc_policy, catalog, floor or None

    @classmethod
    def load(cls, args, tool_findings, security_mode, verdict_run_id, prepared=None,
             run_dir=None, bundle=ocrdb.LOAD):
        """main()'s findings stage (WS-0 S3), in its original order: `prepare`
        (above) for the findings half, then the advisor verdicts and bundles.
        `verdict_run_id` is the verify queue's run_id (None without a queue)
        so a verdict from another run is rejected. `prepared` lets main()
        reuse a `prepare()` it already ran ahead of the --emit-verify-queue
        branch (WS-0 S3 fix #1) instead of re-deriving the same findings;
        when omitted `load` calls `prepare` itself, so this contract (and
        every existing caller) is unchanged. `run_dir` holds the verify phase's
        dispatch record (#3702): a bundle verdict counts only for a claim that
        record shows its advisor was handed, so with no `run_dir`, or no record
        in it, no bundle verdict counts."""
        if prepared is None:
            prepared = cls.prepare(args, tool_findings, security_mode, bundle=bundle)
        # (`severity_floor` is #3880's; a caller's own three values have none.)
        findings, doc_policy, catalog, *more = prepared
        severity_floor = more[0] if more else None
        verdicts, verdict_unloadable = evidence_mod.load_verdicts_detailed(args.verdicts_dir)
        bundle_files: dict[str, dict] = {}
        scope = verdict_scope_mod.Scope.load(run_dir)
        verdict_bundles, bundle_unloadable = evidence_mod.load_verdict_bundles(
            args.verdicts_dir, accepted=bundle_files, scope=scope.handed)
        # Both loaders scan the same verdicts_dir and independently attempt to
        # parse every *.json in it, so a single unparseable file is reported by
        # both -- dedupe on filename or a genuinely-corrupt file double-counts
        # in meta.coverage.verdicts.unloadable (#938 follow-on). Keyed on the
        # entry index too: a bad ENTRY of a bundle (#2990) is its own row.
        verdict_unloadable = verdict_unloadable or []
        already = {(u.get("file"), u.get("entry")) for u in verdict_unloadable}
        verdict_unloadable = verdict_unloadable + [
            u for u in bundle_unloadable
            if (u.get("file"), u.get("entry")) not in already]
        return cls(findings=findings, verdicts=verdicts,
                   verdicts_supplied=args.verdicts_dir is not None,
                   verdict_unloadable=verdict_unloadable, verdict_run_id=verdict_run_id,
                   verdict_bundles=verdict_bundles, catalog=catalog, doc_policy=doc_policy,
                   severity_floor=severity_floor,
                   bundle_files=bundle_files, scope=scope, ocrdb_bundle=bundle)


SHORT_TITLE_MAX = 100


class AsWritten:
    """What findings said BEFORE the bound and the redactor, as far as a rule has to
    know it: `tools.base.as_written_facts` for each finding, which says why (#3864).

    `prepared_list` makes one, `normalize_finding` records into it, and the doc-tree
    policy reads it. It is not a field of the finding, so no finding carries the
    facts into a report, a queue or a prompt, whoever normalized it. What is here is
    two booleans a finding at most, and no text. Each record holds its finding, so a
    finding's `id()` cannot be reused by another while the record is here.
    """

    def __init__(self):
        self._records = {}

    def record(self, finding, facts):
        if facts:
            self._records[id(finding)] = (finding, dict(facts))

    def of(self, finding):
        """The facts recorded for `finding`; `{}` when its own text says it all."""
        held = self._records.get(id(finding))
        return held[1] if held is not None and held[0] is finding else {}


def severity_unread(finding):
    """Did `normalize_finding` read this finding's severity as CRITICAL because its
    reviewer wrote one it does not know (#2990) or none at all (#3210)?

    #3860: that CRITICAL is the controller's reading, not a reviewer's claim, so no
    rule that judges a claim lowers it: the override and range discipline and the
    domain ceiling (`codes`), and the coverage-absence cap (`severity_cap`). Each
    did, and the gate passed on a finding whose severity nobody could read. A
    reviewer cannot set the field: `normalize_finding` drops it from every arriving
    finding before it decides (#2990 r1)."""
    return isinstance(finding, dict) and SEVERITY_AS_WRITTEN in finding


def normalize_finding(f, as_written=None):
    """Normalize and validate finding fields with sensible defaults.

    `as_written` (an `AsWritten`) is told what the title, the category and the path
    said before they were bounded and redacted here, for the caller that goes on to
    decide something by them (`prepared_list`). The finding comes back the same
    with or without it, and never holds those facts itself."""
    # #3864: a scanner finding's builder saw the capture's own text and may have left
    # what it learned. It comes off here whoever the caller is. A reviewer cannot
    # write one (`agent_finding` strips every `_` key), and only a scanner finding's
    # is read: `source` is not a reviewer's to set either.
    built = f.pop(tool_base.AS_WRITTEN, None)
    # #2992 M3: `line` is the legacy spelling of schema-owned `line_start`.
    # Bridge it BEFORE repair so a numeric spelling is coerced and one bad
    # value is dropped with disclosure, instead of being copied afterwards
    # into both line fields and making the completed artifact invalid.
    legacy_loc = f.get("location")
    if (isinstance(legacy_loc, dict) and "line_start" not in legacy_loc
            and legacy_loc.get("line") is not None):
        legacy_loc["line_start"] = legacy_loc.pop("line")
    # #1639 P15: pinned types first, at the boundary -- see validate_schema.repair_finding.
    validate_schema_mod.repair_finding(f)
    written = f.get("severity")
    sev = "" if written is None else str(written).upper()
    # #2990 r1: the field below is ours. A finding that ARRIVES carrying one
    # (a reviewer's, or a repo steering one) would be listed as read-as-CRITICAL
    # with raw text, so it is dropped first. Every caller normalizes a fresh
    # finding once; none re-normalizes, so nothing written here is lost.
    f.pop(SEVERITY_AS_WRITTEN, None)
    if sev not in SEVERITIES:
        # #2990: an unrecognised severity is read as CRITICAL, the one reading
        # that fails closed at every `--fail-on` (it used to read as INFO,
        # which no gate owes a verdict). The value as written stays on the
        # finding, inert and bounded, and the report lists the finding under
        # `meta.integrity.unknown_severity_findings`. #3210: a finding with NO
        # severity (key absent or null) is read the same way -- it used to
        # default to INFO -- and keeps None, so "none written" stays distinct
        # from a spelling. Only a reviewer can omit it: both tool builders
        # (`tools.base.make_finding`, `sarif_utils`) always set one.
        f[SEVERITY_AS_WRITTEN] = None if written is None else tool_base.inert_text(
            written, limit=SEVERITY_AS_WRITTEN_MAX)
        sev = "CRITICAL"
    f["severity"] = sev
    conf = str(f.get("confidence", "")).upper()
    if conf in CONFIDENCES:
        f["confidence"] = conf
    else:
        verdict = str(f.get("verdict", "")).upper()
        f["confidence"] = VERDICT_TO_CONFIDENCE.get(verdict, "POSSIBLE")
    # panel: keep a valid legacy panel; else derive from the finding's domain
    # (matrix cells are domain-scoped); else the historical "code" default.
    # #3254: an AGENT finding's panel is then replaced by its cell's
    # (`cell_panel`, in both agent loaders); a valid one stands for tool findings.
    panel = f.get("panel")
    if not isinstance(panel, str) or panel not in VALID_PANELS:
        domain = f.get("domain") or ocrdb.domain_of(f.get("code"))
        panel = ocrdb.DOMAIN_TO_PANEL.get(domain, "code")
    f["panel"] = panel
    # code/domain pass through untouched (validated at synthesize; never fabricated here)
    lens = f.get("lens")
    if lens:
        f["lens"] = str(lens)
    else:
        f.pop("lens", None)
    if not isinstance(f.get("location"), dict):
        f["location"] = {}
    loc = f["location"]
    # #1829 SEC-798292895: the path is TARGET-authored and the terminal summary
    # prints it. Inert before the emptiness rule below, which is unchanged: an
    # inert "" is still "".
    file_written = loc.get("file")
    if isinstance(loc.get("file"), str):
        loc["file"] = tool_base.inert_text(loc["file"], mode="path")
    # #1522 (COD-D1B): a location, if present, must identify a FILE -- the old
    # code left `{"line_end": null, "function": null}` behind for a payload with
    # no location, violating both the schema's required array and line_end's
    # integer type, and validate_report only WARNS so it reached the artifact.
    # A locus-free finding (repo-wide catalog/coverage gap) is legitimate and now
    # carries no location key, which validates; quarantining it would discard a
    # real result over a field it was never about. A whole-file finding keeps its
    # file without having a line number invented for it.
    if not loc.get("file"):
        f.pop("location", None)
    elif loc.get("line_start") is not None:
        loc.setdefault("line_end", loc.get("line_start"))
        # #3731: a range that ends before it starts is one line, the start, for every
        # reader of the range.
        if _inverted(loc):
            # Announced, as `validate_schema.repair_finding` announces its repairs.
            # (An agent's finding has no id yet: its file and line say which it is.)
            print("findings: %s: line_end %s is before line_start %s -- read as one line"
                  % (f.get("id") or "%s:%s" % (loc.get("file"), loc["line_start"]),
                     loc["line_end"], loc["line_start"]), file=sys.stderr)
            loc["line_end"] = loc["line_start"]
        loc.setdefault("function", None)
    else:
        loc.pop("line_start", None)
        loc.pop("line_end", None)
        loc.setdefault("function", None)
    f.setdefault("references", [])
    # #1829 SEC-798292895: prose an agent or a tool wrote about a target's code,
    # bounded and inert but keeping its line structure (`tool_base.inert_text`
    # is the one neutralizer, shared with both tool builders).
    for key in ("impact", "remediation"):
        f[key] = tool_base.inert_text(f.get(key) or "", mode="body",
                                      limit=tool_base.INERT_BODY_MAX)
    title = f.get("title")
    if not title:
        desc = str(f.get("description", "")).strip()
        title = desc.splitlines()[0].strip() if desc else "(untitled)"
    # #2971: REDACT FIRST, then bound. `inert_text` cuts at INERT_TEXT_MAX and the
    # short form below at SHORT_TITLE_MAX, and a cut through a credential leaves a
    # prefix no pattern recognises -- which `redact_tree`, running later, could
    # only pass. `redact_diagnostic` is the tree's redact-then-bound helper: the
    # whole title is redacted (an unterminated private-key header discards its
    # tail), so every bounded form below is cut from text that holds no secret.
    # #3864: the WHOLE title, of any length. The helper read its first 4 MiB only, and
    # that slice was a cut like the others.
    title_written = title
    title = redact.redact_diagnostic(title, len(str(title)))
    # The collapse this replaced was `" ".join(title.split())`, which splits on
    # whitespace ONLY: an ESC/NUL/BEL in a tool message or an agent's quotation
    # of target code reached `render_summary`'s Top-findings line alive, and a
    # crafted title could clear the operator's screen and reprint "** clean **".
    f["title"] = tool_base.inert_text(title)
    # Tool messages can be whole remediation paragraphs (observed: 438 chars);
    # issue titles need a short form with the full text kept in the body.
    if len(f["title"]) > SHORT_TITLE_MAX:
        f["short_title"] = f["title"][:SHORT_TITLE_MAX - 1].rstrip() + "\u2026"
    else:
        f["short_title"] = f["title"]
    category_written = f.get("category") or "general"
    f["category"] = tool_base.inert_text(category_written)
    if as_written is not None:
        as_written.record(f, _as_written_facts(f, built, title_written, category_written,
                                               file_written))
    return f


def _as_written_facts(f, built, title, category, file):
    """`tools.base.as_written_facts` for a finding `normalize_finding` has just
    bounded, from the `title`, `category` and `file` it was given.

    For a scanner finding those three are what its BUILDER kept, so two things are
    added. What the builder recorded (`built`) stands: it saw the capture's own
    text. And a path that shows a mask or the cut mark is not the path the scanner
    wrote, whichever step left it so: a builder, `norm_uri` in an adapter, or the
    driver, which redacts a capture before it writes it. Such a path names no file.
    A reviewer's path is known exactly, so one that happens to be spelled that way
    is read as it is written."""
    facts = tool_base.as_written_facts(f, title=title, category=category, file=file)
    if evidence_mod.is_tool_sourced(f):
        if isinstance(built, dict):
            if isinstance(built.get("credential"), bool):
                facts["credential"] = built["credential"]
            if built.get("file") is False:
                facts["file"] = False
        shown = (f.get("location") or {}).get("file")
        if isinstance(shown, str) and (redact.MASK in shown
                                       or shown.endswith(tool_base.INERT_CUT)):
            facts["file"] = False
    return facts

# Fields that confer trust and must NEVER come from an agent-authored payload
# (SEC-102, found by our own self-scan). P2 did NOT weaken this guard; it
# sharpened it. The original rationale is obsolete in all three clauses --
# `source` alone no longer confers tool_confirmed evidence (normally that needs
# an advisor verdict; #3593's first-party Cargo exception also needs a separate
# controller-derived package_origin marker), and it no longer confers gate
# eligibility -- but what replaced those old rules is worse:
#
#   `source`: finding_fingerprint keys a TOOL-sourced finding on
#     tool_rule_id(), which falls back to provenance.confirmation_reasoning --
#     free text from the same payload. So a forged `source: "tool:*"` lets the
#     author choose the finding's fingerprint, and with it its queue_id, which
#     advisor verdict it answers to, and the cross-run identity every filed
#     issue is keyed on. That is identity manipulation, not merely a status
#     claim, and it is the one thing a content-addressed pipeline cannot
#     tolerate.
#   `reinforced`: triage_priority ranks a reinforced CRITICAL/HIGH at 0, ahead
#     of every uncorroborated one, so a forged flag jumps the --max-verify cut
#     and starves genuine claims of the advisor budget. It also flips
#     derive_evidence's tool_like branch.
#   `corroborated`/`corroborated_by` (#983): derive_evidence maps a
#     corroborated finding straight to evidence status `corroborated` -- a
#     verification tier reached with no advisor -- and triage_priority ranks a
#     corroborated CRITICAL/HIGH at 0 alongside reinforced. cross_panel_
#     corroboration only ever SETS these on a real >=2-distinct-panel cluster
#     and never resets them to False, so a forged flag on a finding in no such
#     cluster is never cleared: the author self-certifies cross-panel
#     verification and jumps the --max-verify cut.
#   `evidence` (5.0 P5 Slice B, R1): evidence.status is ALWAYS derived by
#     derive_evidence from a real verdict bundle (or its absence), never
#     self-asserted by the panel that authored the finding. score_gate reads
#     evidence.status straight off the finding via EVIDENCE_FACTOR, so a
#     forged `evidence: {"status": "rejected"}` (factor 0.0) zeroes the
#     finding's score and lets it duck should_engage_primary/should_summon_
#     backup entirely -- the matrix's F_p/F_b verification gate itself.
#
# Only ingest_tools (tool output), dedupe's real merge branches, and
# cross_panel_corroboration may set these. `evidence` specifically is set
# only by derive_evidence, downstream of this strip.
#
# `code_corrected_by` is set by NOTHING since #2101 retired the mutation it
# marked (an advisor's differing OCRDb code is recorded, never applied). It
# stays on this list anyway: the finding definitions in
# findings-envelope-schema.json carry no `additionalProperties: false`, so this
# strip is the only thing standing between an agent-authored
# `code_corrected_by` and a published finding -- a forged authority claim that
# the report schema no longer even describes. Follow-up: envelope
# additionalProperties (no issue number yet) -- put `additionalProperties:
# false` on those two definitions and the barrier becomes structural, at which
# point this entry can go.
AGENT_FORBIDDEN_FIELDS = ("source", "reinforced", "corroborated", "corroborated_by",
                          "evidence", "fingerprint", "delta", "doc_policy",
                          "code_corrected_by", "backup_confirmed", evidence_mod.CATEGORY_SOURCE,
                          # #3731, #3732: what the controller says of a merge group's
                          # weight and of an aggregated finding's severity.
                          "weight_from", "weight_with", "severity_from",
                          # #3734: the hits of a scanner finding merged under a row.
                          "merged_scanner_hits",
                          # #3755: what the controller says of a row its gate left out.
                          "gate",
                          # #3754: what the controller and the advisor say of a severity.
                          "severity_ceiling", "severity_outside_range", "severity_assessed",
                          # #3811 r1 M-1: the cap a scanner's unconfirmed finding is
                          # held under; `if_confirmed` lifts it.
                          "severity_cap")


#: #3772: the `tool_evidence` keys ingest derives for a scanner's finding: a Trivy
#: record's kind, the first-party marker and its files, where the scanner located it,
#: and its record. An agent's finding does not carry them.
AGENT_FORBIDDEN_TOOL_EVIDENCE = ("kind", "package_origin", "advisory_package", "identity_files",
                                 "uri_base", "path_resolution", "path_context",
                                 "advisory_record")


def cell_panel(domain):
    """The panel an AGENT finding is filed under: its cell's (#3254).

    A reviewer's own `panel` is not read. Two adjacent findings one reviewer
    labelled with different panels used to come out corroborated, and the
    finding's `domain` is no better a source -- it is content, and filing
    across domains is allowed. The cell is the controller's out_file name, so
    every finding of one cell shares one panel and none corroborates another.
    A file whose name names no cell gets "code": one file, one source.
    """
    return ocrdb.DOMAIN_TO_PANEL.get(domain, "code") if domain else "code"


def agent_finding(raw, path="<agent payload>"):
    """Remove controller-owned fields before an agent finding is consumed.

    All private keys belong to the controller, including future carriers.
    `_panopticon` is an ENVELOPE stamp, checked by the transport; a finding's
    own copy confers nothing. The envelope itself is never modified here.
    Public finding ids are regenerated by both normalized loaders below.

    A lone surrogate goes first (#2951, `inert.surrogate_free`): every reader
    of an agent's findings takes them through here, so none reaches the id's
    hash, a report or the page. A payload holding none is copied as it always
    was -- `dict(raw)`, its nested values shared.
    """
    clean = dict(inert.surrogate_free(raw))
    for key in list(clean):
        if str(key).startswith("_") or key in AGENT_FORBIDDEN_FIELDS:
            print("synthesize: stripped self-asserted %r from %s in %s"
                  % (key, clean.get("id", "?"), path), file=sys.stderr)
            clean.pop(key)
    evidence_in = clean.get("tool_evidence")
    if isinstance(evidence_in, dict):
        # #3772: what ingest says of a SCANNER's finding. Every reader that acts on
        # these keys asks for a tool-sourced finding first, so an agent's copy is
        # inert today; it is not carried, so no later reader can be the first to trust it.
        clean["tool_evidence"] = dict(evidence_in)
        for key in AGENT_FORBIDDEN_TOOL_EVIDENCE:
            if key in evidence_in:
                print("synthesize: stripped self-asserted tool_evidence.%s from %s in %s"
                      % (key, clean.get("id", "?"), path), file=sys.stderr)
                clean["tool_evidence"].pop(key)
    prov = clean.get("provenance")
    if isinstance(prov, dict):
        clean["provenance"] = dict(prov)
        for key in ("confirmation_status", "confirmed_by", "confirmation_reasoning",
                    "confirmed_by_model", "advisor_code", "model", "model_version"):
            if key in prov:
                print("synthesize: stripped self-asserted provenance.%s from %s in %s"
                      % (key, clean.get("id", "?"), path), file=sys.stderr)
                clean["provenance"].pop(key)
    return clean

def load_findings(paths, as_written=None):
    """Load and normalize findings from agent-authored JSON files.

    Agent-settable trust fields are stripped here — see AGENT_FORBIDDEN_FIELDS.
    `as_written` is `normalize_finding`'s.
    """
    return load_findings_detailed(paths, as_written)[0]


def load_findings_detailed(paths, as_written=None):
    """``(findings, diagnostics)`` — the same load, plus what it had to drop.

    #1513: dropped source evidence used to exist only as a line on stderr, so a
    report built from a file whose entries were silently skipped looked exactly
    like one built from a clean file. `diagnostics` is one entry per REJECTED
    file: ``{"file", "cell", "defects"}``, where `cell` is ``[group, domain]``
    when the name identifies one. `meta.integrity` carries them, and they fail
    certification closed — a reviewer that returned garbage must not read as a
    reviewer that found nothing.

    Salvageable findings in a partly-bad file are still returned. Dropping them
    too would destroy real evidence to punish a protocol error; the file is
    recorded as defective AND its usable findings reported, which is an
    incomplete report rather than an empty one.

    Naming follows `ingest_tools.ingest_dir` / `ingest_dir_detailed`: the plain
    call keeps its list return for the ~20 callers that only want findings.
    """
    out = []
    diagnostics = []
    for path in paths:
        if not os.path.isfile(path):
            print("MISSING: %s" % path, file=sys.stderr)
            continue
        # One answer per path: the diagnostics below and the `_group` stamp are
        # keyed by the same cell, so nothing here can read as two cells.
        cell = findings_contract.cell_of(path)
        try:
            data = artifacts_mod.read_json(path, tolerant=True)
        except Exception as e:  # noqa: BLE001 - tolerant by design
            print("PARSE ERROR %s: %s" % (path, e), file=sys.stderr)
            diagnostics.append({"file": str(path), "cell": cell,
                                "defects": [{"index": None,
                                             "reason": "parse error: %s" % e}]})
            continue
        defects = findings_contract.payload_defects(data)
        if defects:
            for d in defects:
                print("synthesize: dropped %s in %s (%s)"
                      % ("finding %d" % d["index"] if d["index"] is not None
                         else "the payload", path, d["reason"]), file=sys.stderr)
            diagnostics.append({"file": str(path), "cell": cell,
                                "defects": defects})
        if any(d["index"] is None for d in defects):
            continue   # the payload itself is refused (#2104: an unknown version too)
        if not isinstance(data, dict):
            continue
        findings = data.get("findings", [])
        if not isinstance(findings, list):
            continue
        group = cell[0] if cell else None
        for f in findings:
            if not isinstance(f, dict):
                continue
            nf = normalize_finding(agent_finding(f, path), as_written)
            nf["panel"] = cell_panel(cell[1] if cell else None)
            # #1109: never trust an agent-supplied `id`. A well-formed but crafted
            # or colliding id would otherwise be kept verbatim and could inherit an
            # unrelated CONFIRMED verdict via match_verdict_by_id (a fake finding
            # made gate-eligible with no advisor). Always content-derive it; the
            # driver's _load_cell_findings regenerates identically so the advisor's
            # finding_id echo still binds.
            nf["id"] = evidence_mod.matrix_finding_id(nf)
            if group is not None:
                nf["_group"] = group
                # #3707: the cell is the FILE's. `nf["domain"]` is what the reviewer
                # wrote, and a verdict binds to the cell its advisor was dispatched for.
                nf[evidence_mod.CELL_DOMAIN_FIELD] = cell[1]
            out.append(nf)
    return out, diagnostics

# Alias the shared severity rank instead of re-implementing it — same
# rationale as corroborate._is_tool_sourced (#688: local copies of shared
# definitions drift).
_sev_rank = evidence_mod.sev_rank


def severity_floor_rank(fail_on):
    """The rank `--fail-on` names; raises `ValueError` on an unknown name (#2222).

    Resolved on its own so `grading.gate_verdict` can fail closed BEFORE any
    verdict: under `any()` an empty findings list never enters the predicate,
    and an uninterpretable threshold must not read as PASS on a clean run."""
    return SEV_ORDER.index(str(fail_on).upper())


def severity_floor_admits(finding, fail_on):
    """Is `finding` at or above the `--fail-on` severity floor? (#2222)

    THE definition of that floor, for the same #688 reason the rank above is
    aliased rather than copied. Its reader is `grading.gate_verdict`, which is
    this predicate under `any()` once the gate is armed.

    A falsy `fail_on` admits everything: `gate_verdict` returns OFF before
    reading a severity at all. An unknown severity NAME
    raises `ValueError` here exactly as the inline threshold this replaces did;
    argparse constrains the flag to the four real ones.
    """
    if not fail_on:
        return True
    return _sev_rank(finding) <= severity_floor_rank(fail_on)


def _norm_line(v):
    try:
        return int(v)
    except (TypeError, ValueError):
        return v


def _inverted(loc):
    """Does the range end before it starts?"""
    start, end = loc.get("line_start"), loc.get("line_end")
    return (isinstance(start, int) and isinstance(end, int)
            and not isinstance(start, bool) and not isinstance(end, bool) and end < start)


def _present(findings, sev):
    return any(f.get("severity") == sev for f in findings)

HIGH_VALUE_PANELS = {"security", "redteam", "architecture", "database"}

ID_RE = re.compile(r"\A[A-Z]{2,8}-\d{3,}\Z")  # {2,8}: real agents emit e.g. STRUCT-001

# #487: committed planning-doc trees (specs, plans, ADRs) are prose, not
# code -- code-oriented findings against them are noise. Path-scoped,
# mode-gated, severity-only soft downgrade with a secrets carve-out.
DOC_PATH_GLOBS = ["docs/*", "specs/*", "*/specs/*", "plans/*", "*/plans/*"]

# The words that name a credential (#487) are `tools.base`'s: the scanner builders ask
# them of a capture's text before they cut it (#3864), so there is one list.
names_a_credential = tool_base.names_a_credential


def credential_code(bundle, code):
    """Is `code` one the catalogue files as being about a credential?

    #3863 gate run 1: the doc-tree policy's secret exemption read a finding's title,
    category and source, and not its code. `SEC-B3A`
    (embedded-credential-or-api-key-in-repo) titled "Live AWS access key in deployment
    guide" holds none of the words, so it was downgraded to INFO and passed the gate.

    The set is DERIVED from the catalogue, by the words above, and listed nowhere: a
    code is in it when its catalogue NAME holds one of the words
    (`hardcoded-secret-heuristic-flag`), or the name of the CATEGORY the catalogue
    files it under does (`secrets-handling`). So a code a later catalogue adds under
    either is in the set without a change here. The words are the title's words, so
    the set is as wide as they are: it holds `csrf-missing-token-protection` too, which
    a title would have matched anyway. Too wide keeps a severity; too narrow passes a
    gate. A code the catalogue does not hold, a fallback code and no code at all are
    not in it.

    #3868 gate run 2: WHAT CANNOT BE READ COUNTS AS A CREDENTIAL. The set is read off
    two names, and a catalogue whose entry for `SEC-B3A` had no name, or a null one,
    or a number, and whose category was gone the same way, said "not a credential"
    of a code that is one. So a code is in the set unless the catalogue says, in
    words, what it is about and those words name no credential:

    - no catalogue at all, for any code;
    - a domain the catalogue holds but whose entries cannot be read;
    - an entry with no name, or one that is not text or is blank, or no category
      that is text and not blank.
    """
    if not isinstance(code, str) or not code:
        return False
    if not isinstance(bundle, dict):
        return True
    domain = ocrdb.domain_of(code)
    domains = bundle.get("domains")
    if not isinstance(domains, dict):
        return True
    if not domain or domain not in domains:
        return False                    # a domain the catalogue does not hold
    held = domains[domain]
    entries = held.get("entries") if isinstance(held, dict) else None
    if not isinstance(entries, dict):
        return True
    if code not in entries:
        return False                    # a fallback code, or one it does not hold
    name, category = ocrdb.code_name(bundle, code), ocrdb.category_of(bundle, code)
    # A name of nothing but spaces says nothing either.
    if not (name and name.strip() and category and category.strip()):
        return True
    return names_a_credential(name) or names_a_credential(category)


LOAD = ocrdb.LOAD      # `bundle=LOAD`: read the vendored catalogue (None is "no catalogue")


def _regular_file_in_tree(root, path):
    """Does `path` name an existing regular file under `root`, by exactly that
    spelling and through no symlink (#3207)?

    The doc policy matches a glob against the finding's SPELLING, and
    `evidence.norm_path` keeps `..` and a trailing `/` on purpose (#977), so
    `docs/../src.py`, `docs/x.py/` and `docs/missing.py` all read as a doc
    path. A committed `docs/link.py -> ../src.py`, or a `docs` that is itself a
    link, borrows the tree the same way. So the spelling must be clean (every
    component a real name) and every directory on it is opened with
    `O_NOFOLLOW` from the root, the leaf `lstat`ed without being opened: what
    the glob matched is then the in-tree file itself. No root, no file.
    """
    parts = path.split("/")
    if root is None or os.path.isabs(path) or any(p in ("", ".", "..") for p in parts):
        return False
    try:
        fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
    except (OSError, TypeError, ValueError):
        return False
    try:
        for part in parts[:-1]:
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = child
        info = os.stat(parts[-1], dir_fd=fd, follow_symlinks=False)
    except (OSError, ValueError):
        return False
    finally:
        os.close(fd)
    return stat.S_ISREG(info.st_mode)


def prepared_list(files, tool_findings, security_mode, severity, doc_globs=None, root=None,
                  epss=False, bundle=LOAD, floor_out=None):
    """THE list of findings a run judges: (findings, the doc policy's disclosure, the
    CWE catalog the citations were checked against).

    The reviewer findings files and the ingested tool findings, their citations
    enriched, then the docs-tree severity policy (#487), then the `--severity` floor,
    which reads the severity each would be published at (#3880). `floor_out`, a dict,
    is filled with what the floor left out (`floor_disclosure`).
    Everything after it -- the
    merge of a scanner finding with a claim at its line, the aggregation of one rule's
    hits, the verify queue's order and its ids -- is computed FROM this list, so every
    side that computes any of that must start from it.

    #3739: there were two. Synthesis applied the policy and the floor before its
    merge; the driver's tool-verify queue (`phases/verify_tools._tool_verify_queue`),
    which exists to ask an advisor about exactly the tool findings the report will
    carry, applied neither. One rule firing LOW at line 10 and CRITICAL at line 300 is
    one finding at line 10 without the floor and one at line 300 with it: under
    `--severity medium` the driver asked about the first, the report carried the
    second, and a CONFIRMED scanner CRITICAL read as unanswered. The docs policy
    changed which of a claim and a scanner finding survived at one line in the same
    way. Both failed closed. Now both sides call this.

    The enrichment is here too, though nothing the queue reads comes from it today
    (it writes `citations` and `citation_quality`): the driver's list is this list,
    not this list less the steps someone judged not to matter. `epss` is synthesis's
    `--epss`, a network lookup; the driver passes its child no `--epss`, and none here.

    Redaction is not here. `synthesize.main` redacts this list afterwards, because the
    policy reads a finding as it was written. The driver redacts the reviewers'
    findings at the same point and leaves the scanner findings as ingested: its tool
    advisor is scoped to the path it is handed (`_tool_verify_queue` says what that
    leaves open).

    #3864: "as it was written" is `AsWritten`'s record, which lives for this call. A
    value that had to be cut is redacted before it is cut, and a title always was,
    so a finding's own text is no longer what was written of either."""
    as_written = AsWritten()
    findings = load_findings(files, as_written)
    for tool_finding in tool_findings:
        findings.append(normalize_finding(tool_finding, as_written))
    catalog = citations.load_cwe_catalog()
    citations.enrich_citations(findings, catalog, epss_enabled=epss)
    # One catalog for the policy and the floor (#3868 gate run 2, #3880).
    bundle = ocrdb.load_bundle() if bundle is LOAD else bundle
    doc_policy = apply_doc_severity_policy(findings, security_mode, doc_globs=doc_globs,
                                           root=root, as_written=as_written, bundle=bundle)
    kept = above_severity_floor(findings, severity, bundle)
    if floor_out is not None:
        # #3880: what the floor left out, for the report (`floor_disclosure`).
        floor_out.update(floor_disclosure(findings, kept, severity) or {})
    return kept, doc_policy, catalog


def floor_disclosure(findings, kept, severity):
    """`meta.coverage.severity_floor` (#3880): `{level, left_out, claimed_at_or_above}`,
    or None with no floor.

    `left_out` is how many of `findings` the floor left out of `kept`, counted as
    loaded, before findings at one line are merged. `claimed_at_or_above` is how many
    of those were filed at or above the floor and are published below it: the claims
    the override discipline lowered, which a reader who knows what a reviewer filed
    would look for and not find. The report said nothing about either."""
    if not severity or str(severity).lower() == "all":
        return None
    threshold = SEV_ORDER.index(str(severity).upper())
    kept_ids = {id(f) for f in kept}
    left_out = [f for f in findings if id(f) not in kept_ids]
    return {"level": str(severity).upper(), "left_out": len(left_out),
            "claimed_at_or_above": sum(1 for f in left_out if _sev_rank(f) <= threshold)}


def above_severity_floor(findings, severity, bundle):
    """`findings` published at or above the `--severity` floor; all of them for no
    floor or `all`. `bundle` is the run's catalog (None is none).

    #3880: the floor is "the minimum severity to include in the report", and it reads
    the severity the report would publish (`codes.published_rank`), nothing else. It
    read the one the reviewer claimed, before the override discipline moved it:
    - `SEC-A2A` filed LOW is published CRITICAL (with no valid override where the
      catalog has ranges, with an override that gives no reason on any). Under
      `--severity medium` it was dropped as a LOW. Both advisors had been asked and
      had confirmed it, and the report had no findings and a gate that passed.
    - The other way about, a claim filed at or above the floor that the discipline
      lowers to below it was in the report, under the floor. It is left out now, as
      any other finding published there is.
    The override discipline does not move a scanner's finding, so nothing changes
    for one. The floor reads the severity BEFORE the two later caps
    (`synth/severity_cap.py`, #3231), which lower to MEDIUM an unverified heuristic
    scanner HIGH or CRITICAL and an unwitnessed `TST-A1*` HIGH: each needs the
    evidence status, which is not known here. So a finding one of them lowers is in a
    report under a floor of HIGH, as a MEDIUM, as it was.

    Case-blind, as the flag is (`type=str.lower`). A level that is not one raises
    `ValueError`: argparse constrains the flag, and the driver's manifest holds what
    its own parser took."""
    if not severity or str(severity).lower() == "all":
        return findings
    from . import codes as codes_mod      # here: `codes` is built on this module
    threshold = SEV_ORDER.index(str(severity).upper())
    return [f for f in findings if codes_mod.published_rank(f, bundle) <= threshold]


def apply_doc_severity_policy(findings, security_mode, doc_globs=None, root=None,
                              as_written=None, bundle=LOAD):
    """Soft-downgrade code findings under doc-classified paths to INFO (#487).

    Standard mode only -- redteam scans docs for planted content at full
    severity, so the policy is a no-op there (returns None = not applied).
    Secret/credential findings keep their severity (a real credential pasted
    into a plan is the one finding you most want OUT of a doc): one whose title,
    category or source holds a credential word (`names_a_credential`), and one whose
    code the catalogue files as being about a credential (`credential_code`), whatever
    its title says. `bundle` is that catalogue; by default the vendored one. Severity is
    never rewritten upward; the downgrade is recorded on the finding
    (doc_policy.downgraded_from) and disclosed in the returned summary, never
    silent. Mutates findings in place.

    #3207: only for a path that names a real regular file under `root`
    (`_regular_file_in_tree`); one that matches a doc glob and names none keeps
    its severity, counted in `not_a_doc_file` so a declined downgrade is seen.

    #3864: NEITHER THE BOUND NOR THE REDACTOR DECIDES ANYTHING HERE. A finding's
    text is what a report may show: cut, and masked. `as_written` (`AsWritten`)
    holds what that text can no longer say, and with no record of a finding its own
    text is what was written.

    - Whether it is about a credential is asked of the category and the title as
      they were written, whole. A word the redactor masked, or one past the cut,
      still counts; a mask's own name in a category does not, and no word is one
      because a cut ended it.
    - A path that is not, character for character, the path written names no file.
      Shown, it can be the name of another file that is there
      (`docs/[REDACTED_TOKEN]/guide.md`, or a control character's spelling), and it
      is not looked up. It is under a doc tree if what is shown of it is.
    - The title is ALSO asked as the redactor leaves it, whole. It has been redacted
      before this policy since #2971, so a title that quoted a token and used no
      credential word has been exempt by its mask's name ever since. Asking only
      what was written would take that away, and a finding about a live token in a
      doc would pass as INFO where it failed.
    """
    if security_mode == "redteam":
        return None
    globs = doc_globs or DOC_PATH_GLOBS
    downgraded = not_a_doc_file = 0
    examples: list[dict[str, str]] = []
    catalogue = LOAD
    for f in findings:
        if not isinstance(f, dict):
            continue
        loc = f.get("location") or {}
        path = evidence_mod.norm_path(loc.get("file"))
        if not path or not any(fnmatch.fnmatch(path, g) for g in globs):
            continue
        sev = str(f.get("severity", "")).upper()
        if not sev:
            continue
        written = as_written.of(f) if as_written is not None else {}
        title, source = f.get("title", ""), f.get("source", "")
        if written.get("credential", tool_base.about_a_credential(
                f.get("category", ""), title, source)):
            continue
        if f.get("code"):
            # #3863 gate run 1: and by its CODE, whatever its title says. Read once, and
            # only when a coded finding under a doc tree is still to be decided.
            # Gate run 2: a catalogue that cannot be read is an error here, as it is
            # everywhere, and never "no catalogue". A caller that starts a run reads
            # it once, refuses the run if it cannot, and passes it in.
            if catalogue is LOAD:
                catalogue = ocrdb.load_bundle() if bundle is LOAD else bundle
            if credential_code(catalogue, f.get("code")):
                continue
        names_a_file = (written.get("file") is not False
                        and _regular_file_in_tree(root, path))
        if sev == "INFO":
            # #3863: nothing to downgrade and nothing to disclose, but the policy
            # governs this finding all the same, and `governed_by_doc_policy` must say so.
            if names_a_file:
                f[DOC_TREE_FIELD] = True
            else:
                # Gate run 1: counted as the branch below counts it. An INFO at a doc
                # path that names no file is then held to its code's default, and the
                # report said nothing of why the policy had not answered.
                not_a_doc_file += 1
            continue
        if not names_a_file:
            not_a_doc_file += 1
            continue
        f["severity"] = "INFO"
        f["doc_policy"] = {"downgraded_from": sev}
        f[DOC_TREE_FIELD] = True
        downgraded += 1
        if len(examples) < 10:
            examples.append({"file": path, "from": sev})
    return {"downgraded": downgraded, "examples": examples, "not_a_doc_file": not_a_doc_file}


# #3863: on every finding `apply_doc_severity_policy` governs, the ones it downgraded
# and the ones their reviewer already wrote at INFO (those get no `doc_policy` record:
# nothing was downgraded). Private: `agent_finding` drops every `_` key from an
# arriving finding, so only the policy sets it, and `report.assemble` removes it.
DOC_TREE_FIELD = "_doc_tree"


def governed_by_doc_policy(finding):
    """Is this finding's INFO the doc-tree policy's answer (#487)?

    #3863: that INFO says where the file is, not what its reviewer claimed, so the
    override and range discipline does not hold it to its code's default
    (`codes._within_range`). It did, and a finding under `docs/` was published at
    the default again, with `doc_policy.downgraded_from` still on it: with an
    override object that has no reason on any catalog, and with none on a catalog
    whose codes have ranges."""
    return isinstance(finding, dict) and finding.get(DOC_TREE_FIELD) is True


def evidence_stats(findings):
    """Count findings by evidence status."""
    stats = {s: 0 for s in evidence_mod.EVIDENCE_STATUSES}
    for f in findings:
        st = (f.get("evidence") or {}).get("status")
        if st in stats:
            stats[st] += 1
    return stats

def _issue_sort(f):
    """Severity first; among equals, gate-eligible evidence leads."""
    eligible = ((f.get("evidence") or {}).get("status")
                in evidence_mod.GATE_ELIGIBLE_DEFAULT)
    return (_sev_rank(f), 0 if eligible else 1)

def aggregate_tool_findings(findings, assignment=None):
    """Collapse repeated tool hits of one rule in one file into a single finding.

    A scanner rule that fires 18 times in a workflow file is ONE issue with 18
    loci, not 18 issues. One rule against two different ARTIFACTS at one locus
    is two issues, though (#2225: a manifest-located dependency scanner reports
    every jar at `pom.xml:1`), so `tool_evidence.package_name` is part of the
    key -- findings naming no artifact share one bucket, as they always did.
    Only tool-sourced findings aggregate; agent findings
    are distinct judgements and pass through untouched. The survivor keeps the
    LOWEST LINE as its primary locus and records the rest in `additional_loci`.

    #3731: and nothing an agent wrote decides which hit that is. A locus an agent
    had also flagged used to win, so that the pair still reinforced in dedupe, which
    matches on an exact (file, line). That let one cell's claim move a scanner
    finding from one line to another, and so change how many findings sat on a line
    the cell never touched: the scanner-and-claim pair rule needs exactly two there,
    and a claim placed at a lower hit pulled the scanner finding away from a line
    where it was the third, leaving two other findings to collapse into one. A claim
    on a later hit of a rule is now its own row beside the scanner finding's, not
    `reinforced` by it (corroboration without the move is #3734). The shown line is
    the same on every run.

    `assignment` (#3748) is `advisory_groups.assign(findings)` when the caller made
    it already and keeps it. It is used only if it is of these findings as they
    stand; anything else raises ValueError.
    """
    def _sort_key(f):
        loc = f.get("location") or {}
        line = _norm_line(loc.get("line_start"))
        # #3649: two TOOLS reporting one advisory on one artifact (osv-scanner and
        # cargo-audit both at `Cargo.lock:1`) used to keep whichever came first in
        # input order -- so its severity, source and identity moved with the order.
        # Content decides instead: the LOWEST LINE, then the most severe, the source,
        # the reported version and the title. Every member of a group shares one
        # fingerprint (the group key holds its inputs), so the version and the title
        # are what separate two copies of one package. (Which hit is shown does not
        # decide the finding's severity: `_take_the_worst_hit`, #3732.)
        tool_evidence = f.get("tool_evidence")
        version = (tool_evidence.get("vulnerable_versions")
                   if isinstance(tool_evidence, dict) else None)
        return (line if isinstance(line, int) else 0,
                _sev_rank(f), str(f.get("source") or ""), str(version or ""),
                str(f.get("title") or ""))

    if assignment is None:
        advisory_groups.assign(findings)
    elif not assignment.is_of(findings):
        # #3840 review: the caller's assignment is used only when it is of THESE
        # findings as they stand. Another list's, or one made before a stamp
        # changed, would leave groups that a fresh assignment does not give.
        raise ValueError("the advisory assignment was not made from these findings")
    out = []
    groups: dict[tuple[str, str, str, str, str | None, bool, bool, str | None],
                 list[dict[str, Any]]] = {}
    order = []
    for f in findings:
        rule = evidence_mod.tool_rule_id(f)
        if not evidence_mod.is_tool_sourced(f) or not rule:
            out.append(f)
            continue
        # #2225: the ARTIFACT the advisory is about, read through
        # `evidence.artifact_term` -- the one definition `corroborate._by_package`
        # uses one stage later (#2352). dependency-check is located at the build
        # manifest it audited, so two DIFFERENT vulnerable jars sharing one CVE
        # reach one (panel, category, file, rule) key -- and aggregated into ONE
        # finding carrying `occurrences: 2` before dedupe ever saw them, which is
        # the same lost vulnerability one stage earlier. Naming no artifact means
        # one bucket, so every SARIF-path finding behaves exactly as before.
        #
        # #3655 review: the first-party mark is part of the key. A lock can hold the
        # project's own `workspace-app 1.2.3` AND a registry `workspace-app 0.9.0`;
        # keyed by name alone both copies landed in one group and one was dropped --
        # by input order (osv, both at line 1), or by an agent's line (Trivy).
        #
        # #3773: a finding that carries an advisory record is grouped by what the
        # record IS (`advisory_groups`, decided over the whole run), in place of the
        # rule, the artifact and the mark. Rows stay one per file.
        #
        # #3765: a finding with no record is still never one finding with a hit located
        # outside the scan mount (`evidence.located_outside`). `/Cargo.lock` and
        # `/src/Cargo.lock` both read `Cargo.lock`, and an advisor can reject the
        # outside one for a reason true only there. A group's digest already holds this.
        group = advisory_groups.group_of(f)
        key = (f.get("panel"), f.get("category"),
               evidence_mod.norm_path(((f.get("location") or {}).get("file"))),
               str(rule) if group is None else "",
               evidence_mod.artifact_term(f) if group is None else None,
               evidence_mod.is_first_party_advisory(f) if group is None else False,
               evidence_mod.located_outside(f) if group is None else False,
               group)
        if key not in groups:
            groups[key] = []
            order.append(key)
        groups[key].append(f)
    for key in order:
        members = sorted(groups[key], key=_sort_key)
        best = members[0]
        if len(members) > 1:
            rest = sorted(members[1:], key=lambda m: _sort_key(m)[0])
            best["additional_loci"] = [_locus(m) for m in rest]
            _take_the_worst_hit(best, members)
        best["occurrences"] = len(members)
        out.append(best)
    return out


def _locus(hit):
    """One hit of an aggregated rule, as `additional_loci` records it. The end line is
    kept where the hit spans more than its first line: every hit's lines count as
    touched in the healthy-code share (`grading.healthy_code`, #3839), whichever hit is
    the shown one."""
    loc = hit.get("location") or {}
    locus = {"file": loc.get("file"), "line_start": loc.get("line_start")}
    start, end = _norm_line(loc.get("line_start")), _norm_line(loc.get("line_end"))
    if isinstance(start, int) and isinstance(end, int) and end > start:
        locus["line_end"] = end
    return locus


def _take_the_worst_hit(best, members):
    """#3732: the collapsed finding carries the highest severity among its hits.

    The shown hit kept its own severity: a rule that fired LOW at line 10 and
    CRITICAL at line 300 was one LOW finding. (And while an agent's line could choose
    the shown hit, a claim filed at the right line chose which; the shown hit is the
    lowest line now, #3731.) `severity_from` names the hit, when it is not the shown
    one."""
    worst = min(members, key=_sev_rank)     # the first of the most severe, in sort order
    if _sev_rank(worst) < _sev_rank(best):
        best["severity_from"] = {"file": (worst.get("location") or {}).get("file"),
                                 "line_start": (worst.get("location") or {}).get("line_start"),
                                 "shown_hit_severity": best.get("severity")}
        best["severity"] = worst.get("severity")

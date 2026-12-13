"""Shared SARIF ingestion helpers used by scripts.ingest_tools and adapters.

This module exists to break the circular import between scripts.ingest_tools
and scripts.tools.legacy_sarif. It is stdlib-only.
"""
import functools
import json
import math
import os
import re
import sys
from urllib.parse import urlsplit

from scripts.provenance import tool_provenance
from .base import (ADVISORY_RECORD, AS_WRITTEN, COVERAGE_LOST, TARGET_MOUNT, SEV_MAP, advisory_record,
                   as_written_facts, cvss_bucket, inert_text, new_finding_id)


LEVEL_TO_SEV = {level: SEV_MAP[level] for level in ("error", "warning", "note", "none")}
#: `tool_evidence.path_resolution` of a finding whose file the scanner named and
#: nobody could place. `synth.report` counts these per tool.
PATH_UNRESOLVED = "unresolved"
SEVERITY_LABELS = {"CRITICAL": "CRITICAL", "HIGH": "HIGH", "MEDIUM": "MEDIUM",
                   "MODERATE": "MEDIUM", "LOW": "LOW"}
SEVERITY_RANK = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
PREFIX = {"semgrep": "SG", "trivy": "TR", "gitleaks": "GL", "bandit": "BN", "gosec": "GS"}
CWE_TAG = re.compile(r"(CWE-\d+)", re.IGNORECASE)
CVE_TAG = re.compile(r"(CVE-\d{4}-\d{4,})", re.IGNORECASE)
_TARGET_PREFIX = TARGET_MOUNT.rstrip("/") + "/"

# #1578 (SEC-G2B), owner ruling 2026-09-22 -- policy C, fix round 1. Adapters
# whose findings are secrets BY CONSTRUCTION: a hit is a credential someone
# committed, not an opinion about code. TWO rules read this one set, which is
# why it is a named constant and not a literal in either of them.
#   1. `sarif_to_findings` below grades them HIGH. Real gitleaks SARIF carries
#      NO `level` on its results and no `defaultConfiguration` on its rules
#      (tests/goldens/tool-raw/gitleaks.raw), so `LEVEL_TO_SEV`'s "warning"
#      default graded every committed credential MEDIUM -- below
#      `security_gate.GATE_SEVERITIES`, which meant the CI gate could not fail
#      on ANY gitleaks finding, suppressed or not. A leaked secret has no
#      lesser grade, and a grade the scanner never stated is not one.
#   2. `ingest_tools.gates_when_suppressed` re-admits one of theirs to the
#      redteam gate even when it sits under a suppressed directory name.
# Defined here, not beside that predicate, because this module exists to break
# the cycle back to `ingest_tools` -- and two copies of the list would drift.
SECRET_ADAPTERS = frozenset({"gitleaks"})
# #3361: mixed adapters cannot join SECRET_ADAPTERS. Trivy reports both
# vulnerabilities and credentials; only a result whose resolved rule carries
# Trivy's scanner-owned `secret` tag gets this per-finding kind. The value is a
# finding-kind tag, not a credential, so Bandit's B105 is a false positive.
SECRET_KIND = "secret"  # nosec B105
# #3765: the positive class the first-party advisory marker requires of a Trivy
# record before it reads a package identity out of that record's message.
VULNERABILITY_KIND = "vulnerability"
# The SARIF toolComponent name a CWE taxonomy uses. gosec names its taxonomy
# "CWE" and puts a BARE number under it, which is why `CWE_TAG` cannot see it.
CWE_TAXONOMY = "CWE"

# Bandit rules that are noise floor, not signal, on any codebase:
#   B101 assert-used         - fires on every pytest/unittest assertion
#   B404 import-subprocess    - flags the mere import of the subprocess module
#   B110 try-except-pass      - style nit, not a vulnerability
#   B112 try-except-continue  - style nit, not a vulnerability
# These are blunt heuristics that flood reports with low-value hits; the LLM
# security panel + advisor already review command-exec/error-handling with real
# context. B603 (subprocess-call-untrusted-input) and B607 (partial-exec-path)
# are deliberately NOT suppressed: they remain a tool-layer backstop for
# tool-only runs (no agentic review cells). Module constant so the suppression
# list is easy to extend later.
NOISE_RULES = {"B101", "B404", "B110", "B112"}

# Test-fixture corpus definition, kept in sync with orchestrator's
# FIXTURE_DIR_BASENAMES / FIXTURE_PARENT_DIRS / _is_fixture_dir (#434). The
# definition is mirrored here because this module exists to break the cycle
# back to `ingest_tools` and cannot reach `discovery`. Update both places
# together -- `tests/tools/test_sarif_utils.py` is what fails if you do not
# (#2234): it pins both frozensets against discovery's and both predicates
# against each other.
_FIXTURE_DIR_BASENAMES = frozenset({"testdata", "__fixtures__"})
_FIXTURE_PARENT_DIRS = frozenset({"tests", "test", "spec"})


def _is_test_path(path):
    """True if a (normalized) path looks like a test file, e.g. tests/foo.py,
    test_foo.py, foo_test.py."""
    if not isinstance(path, str):
        return False
    if path.startswith("tests/"):
        return True
    base = os.path.basename(path)
    return base.startswith("test_") or base.endswith("_test.py")


def _is_fixture_path(path):
    """True if a repo-relative file path lives under a test-fixture corpus dir
    (e.g. ``tests/fixtures/...``, ``testdata/...``, ``__fixtures__/...``).

    Mirrors ``discovery_scope._is_fixture_dir`` so the tool-ingest path prunes the
    same intentionally-vulnerable fixtures the agentic review path already
    prunes in standard mode (#434). The agentic path drops fixture FILES before
    review; the tool scanners (osv-scanner, trivy) still walk the whole repo and
    report real fixture paths, so this is where the tool path reaches parity.
    """
    if not isinstance(path, str):
        return False
    parts = path.split("/")
    # Inspect each ANCESTOR directory (everything but the file basename).
    for i in range(len(parts) - 1):
        name = parts[i]
        if name in _FIXTURE_DIR_BASENAMES:
            return True
        if name == "fixtures" and i >= 1 and parts[i - 1] in _FIXTURE_PARENT_DIRS:
            return True
    return False


is_test_path = _is_test_path
is_fixture_path = _is_fixture_path


_URI_SCHEME = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*:")


def is_scan_mount(base):
    """True only for a base uri that IS the scan mount (#3765, the gate ruling).

    Not a resolver, and deliberately so: an earlier draft of this change joined a uri
    onto its base by hand, and each review found another spelling it read differently
    from a real one (a query, a fragment, a scheme with no ``//``, a percent-escape,
    a control character). The runner scans one
    mount, so one base is inside and every other is outside. The standard library
    parses it; the base must have the scheme ``file`` or none, no authority, and a
    path that is exactly the mount with its trailing slash -- which, since nothing is
    decoded, also means no percent sign. A ``?`` or ``#`` anywhere (so no query and
    no fragment, not even an empty one), or a control character or space (which a
    URL parser strips before it looks), refuses it unparsed.

    #3772: answered once per base text. Every result under one base asked again, and
    each answer reads the whole base: a long base over many results was quadratic."""
    if not isinstance(base, str):
        return False
    return _is_scan_mount_text(base)


@functools.lru_cache(maxsize=256)
def _is_scan_mount_text(base):
    if any(ch in "?#" or ord(ch) <= 0x20 for ch in base):
        return False
    try:
        parts = urlsplit(base)
    except ValueError:
        return False
    return parts.scheme in ("", "file") and not parts.netloc and parts.path == _TARGET_PREFIX


URI_BASE_OUTSIDE = "outside"


def path_outside_mount(uri):
    """True when a scanner path names a place outside the scan mount (#3765).

    ``norm_uri`` strips a leading slash, so ``/Cargo.lock`` and the authority form
    ``file://Cargo.lock`` both read as the review root's ``Cargo.lock``, a file the
    scanner never named. The location is left exactly as it has always been spelled
    -- other readers key on it -- and this FACT is recorded beside it instead
    (``tool_evidence.uri_base``), for the one reader that confirms a finding on the
    strength of its path.

    Outside: an absolute path that does not begin with the mount (``/x``, ``//src/x``,
    ``/src``, ``/``) or that holds a parent segment (``/src/../outside/x``: nothing is
    resolved, so a path that climbs is not known to stay), and a ``file://`` uri with
    an authority. ``file:/etc/x``, the one-slash spelling of a ``file:`` uri, is the
    absolute path after its scheme. A relative path is not outside by itself; a SARIF
    base can make it so (``artifact_outside_mount``)."""
    if not isinstance(uri, str):
        return False
    if uri[:len("file:")].lower() == "file:":         # a scheme has no case
        uri = uri[len("file:"):]
        if uri.startswith("//"):
            uri = uri[len("//"):]
            if not uri.startswith("/"):
                return True                   # an authority: not a local path at all
    if not uri.startswith("/"):
        return False
    return not uri.startswith(_TARGET_PREFIX) or ".." in uri.split("/")


def artifact_outside_mount(artifact, run):
    """True when a SARIF ``artifactLocation`` names a place outside the scan mount.

    Trivy writes a RELATIVE uri (``Cargo.lock``) with ``uriBaseId: ROOTPATH`` and the
    base in the run's ``originalUriBaseIds``; read alone, that uri is the review
    root's file whatever the base says. Nothing is joined or resolved:

    - an absolute uri is judged for itself (``path_outside_mount``) and ignores its
      base, as SARIF says;
    - a relative uri under the scan mount itself (``is_scan_mount``) is inside;
    - under any other base the run DEFINES, whatever it says, or one that cannot be
      read (no string uri, a chained base, a table that is not an object, an id
      that is not a string), it is outside;
    - a base the run never defines (no table, a null table, no entry for the id) is
      a bare symbol -- semgrep and CodeQL write ``%SRCROOT%`` so -- and is read as
      no base.

    A non-object, or one with no string uri, locates nothing and is not outside.

    #3772, two more, each read as outside rather than resolved:
    - a path-absolute uri (``/src/x``) under a base the run DEFINES with an
      authority or a scheme other than ``file`` (``https://host/``, ``file://host/``),
      or one that cannot be read. A path-absolute reference keeps its base's scheme
      and authority (RFC 3986 5.2.2), so there it names another host's path. Under
      ``file:///anything/`` it is still this machine's path, judged for itself;
    - an ``index`` into ``run.artifacts``: the location that entry records is the
      artifact's too, so it is judged as well, and an entry that cannot be read is
      outside."""
    if not isinstance(artifact, dict):
        return False
    if "index" in artifact and _indexed_artifact_outside(artifact["index"], run):
        return True
    uri, base_id = artifact.get("uri"), artifact.get("uriBaseId")
    if not isinstance(uri, str):
        return False
    if uri.startswith("/") or _URI_SCHEME.match(uri):
        if path_outside_mount(uri):
            return True
        return (uri.startswith("/") and base_id is not None
                and _moves_a_path_elsewhere(_defined_base(run, base_id)))
    if base_id is None:
        return False
    base = _defined_base(run, base_id)
    if base is _UNDEFINED:
        return False
    return not is_scan_mount(base)


#: A base id the run does not define: a bare symbol (`%SRCROOT%`), read as no base.
_UNDEFINED = object()


def _moves_a_path_elsewhere(base):
    """#3772: whether a defined base gives a path-absolute uri another host or scheme:
    one with an authority, a scheme other than `file`, or one that cannot be read.
    An undefined base (`_UNDEFINED`) is no base."""
    if base is _UNDEFINED:
        return False
    if not isinstance(base, str):
        return True
    try:
        parts = urlsplit(base)
    except ValueError:
        return True
    return bool(parts.netloc) or parts.scheme.lower() not in ("", "file")


def _defined_base(run, base_id):
    """The uri of the base `base_id` names in the run's `originalUriBaseIds`;
    `_UNDEFINED` when the run defines none by that id (no table, a null table, no such
    entry); None for one it defines and that cannot be read (a chained base, an entry
    that is not an object, a table that is not an object, an id that is not a string)."""
    bases = run.get("originalUriBaseIds") if isinstance(run, dict) else None
    if bases is None or (isinstance(bases, dict) and isinstance(base_id, str)
                         and base_id not in bases):
        return _UNDEFINED
    entry = bases.get(base_id) if isinstance(bases, dict) and isinstance(base_id, str) else None
    return entry.get("uri") if isinstance(entry, dict) and "uriBaseId" not in entry else None


def _indexed_artifact_outside(index, run):
    """#3772: whether the `run.artifacts` entry an artifact location points to records
    a place outside the mount, or cannot be read at all (an index that is not an
    integer in range, an entry or a location that is not an object)."""
    artifacts = run.get("artifacts") if isinstance(run, dict) else None
    if (isinstance(index, bool) or not isinstance(index, int)
            or not isinstance(artifacts, list) or not 0 <= index < len(artifacts)):
        return True
    entry = artifacts[index]
    location = entry.get("location") if isinstance(entry, dict) else None
    if not isinstance(location, dict):
        return True
    return artifact_outside_mount({k: v for k, v in location.items() if k != "index"}, run)


def norm_uri(uri):
    """Normalize a SARIF artifactLocation URI to a repo-relative path.

    Strips the file:// scheme and the shared container-mount prefix, so tool
    findings share the same path space as agent findings. A plain relative
    path whose first component matches the mount basename is returned unchanged.

    The path is TARGET-authored text and lands in `location.file`, which the
    terminal summary prints, so it comes back INERT (#1829 SEC-4277410777): this
    is the one expression both finding builders' paths pass through -- the SARIF
    builder below, and the adapters that resolve their own locations (eslint,
    osv-scanner) before calling `make_finding`, which neutralizes the field
    again for the adapters that do not.
    """
    if not isinstance(uri, str):
        return uri
    return inert_text(uri_path(uri), mode="path")


def uri_path(uri):
    """`norm_uri`'s repo-relative path before it is made inert and bounded: the path
    the capture wrote, for `as_written_facts` (#3864). Not for a report."""
    if uri.startswith("file://"):
        uri = uri[len("file://"):]
    if uri.startswith(_TARGET_PREFIX):
        return uri[len(_TARGET_PREFIX):]
    return uri.lstrip("/")


_norm_uri = norm_uri


#: #3845: a capture's fixed words when it holds malformed records and not one that
#: could be read. Its `COVERAGE_LOST` fact, so the ingest records the scanner `failed`.
NOTHING_READABLE = ("%d malformed record(s) and no readable record: nothing in the capture "
                    "could be read")


class CaptureCoverage:
    """Bounded native-record diagnostics using the #2032 file-coverage hook.

    File counts cover distinct identifiable paths in the capture, not the
    scanner's full input tree. A path with any malformed record is partial even
    when its other findings survive. Unlocated records are counted separately;
    a malformed run is not evidence that exactly one source file failed.

    #3845: partial is for a capture in which something was read. A record is
    READABLE when the adapter read it to its end and found nothing malformed in it,
    at any depth, whether or not it led to a finding: a result dropped by policy, a
    package with no advisory, a run with an empty list of results. A capture with
    malformed records and no readable one is not partial. Nothing in it was read,
    and `finish` says so in a `COVERAGE_LOST` fact: the scanner is `failed`.
    """

    def __init__(self):
        self.paths: set[str] = set()
        self.failed_paths: set[str] = set()
        self.malformed_records = 0
        self.unlocated_records = 0
        self.readable_records = 0
        self.records: list[dict] = []

    def each(self, items):
        """`enumerate(items)`, counting the records that are readable: those during
        whose reading nothing was recorded malformed, in the record or beneath it.
        The count is taken when the loop asks for the next record, so it sees all
        the loop's body did, a `continue` included."""
        for index, item in enumerate(items):
            before = self.malformed_records
            yield index, item
            if self.malformed_records == before:
                self.readable_records += 1

    def seen(self, path):
        if not isinstance(path, str) or not path:
            return None
        # Keep full identities for counting; bound and neutralize display text
        # only when publishing it. A shared long prefix must not merge files.
        path = path.removeprefix("file://").removeprefix(_TARGET_PREFIX).lstrip("/")
        if not path:
            return None
        self.paths.add(path)
        return path

    def malformed(self, record, reason, path=None):
        self.malformed_records += 1
        path = self.seen(path)
        if path is None:
            self.unlocated_records += 1
        else:
            self.failed_paths.add(path)
        if len(self.records) < 100:
            # Callers supply structural JSON paths and fixed reason codes,
            # never values, exception text or property names from the capture.
            self.records.append({"record": record, "reason": reason})

    def array(self, value, record, path=None):
        if isinstance(value, list):
            return value
        self.malformed(record, "expected_array", path)
        return []

    def object(self, value, record, path=None):
        if isinstance(value, dict):
            return value
        self.malformed(record, "expected_object", path)
        return None

    def finish(self, tool):
        nothing_read = bool(self.malformed_records) and not self.readable_records
        if nothing_read:
            print("%s: %s" % (tool, NOTHING_READABLE % self.malformed_records), file=sys.stderr)
        elif self.malformed_records:
            print("%s: partial capture: %d malformed record(s), %d without an "
                  "identifiable source file; usable findings retained" % (
                      tool, self.malformed_records, self.unlocated_records), file=sys.stderr)
        files = sorted(self.failed_paths)
        return {
            # Present only when nothing was read (#3845): the ingest makes the
            # scanner `failed` of it, with these words as the reason.
            **({COVERAGE_LOST: NOTHING_READABLE % self.malformed_records} if nothing_read else {}),
            "status": "partial" if self.malformed_records else "complete",
            "parsed_files": len(self.paths - self.failed_paths),
            "unparsed_files": len(files), "unavailable_files": 0,
            "files": [{"file": inert_text(path, limit=239, mode="path"),
                       "reason": "parse_error"} for path in files[:100]],
            "files_omitted": max(0, len(files) - 100), "capabilities_unavailable": [],
            "malformed_records": self.malformed_records,
            "unlocated_records": self.unlocated_records,
            "records": self.records,
            "records_omitted": self.malformed_records - len(self.records),
        }


def rules_index(run):
    idx = {}
    for r in (run.get("tool", {}).get("driver", {}).get("rules") or []):
        if isinstance(r, dict):
            idx[r.get("id")] = r
    return idx


_rules_index = rules_index


def result_rule(run, rules, result):
    """The rule a result's severity, CWEs and properties are read from (#3256). Its `ruleId`
    names it when it has one, else SARIF's `ruleIndex` (or `rule.index`) points into the run's
    rules. An index out of range, or not an integer, is no rule at all. The result's own `ruleId`
    is never rewritten from this: a null rule id stays what the scanner said."""
    rule_id = result.get("ruleId")
    if rule_id is not None and rule_id in rules:
        return rules[rule_id]
    # #3772: SARIF also names a rule in `rule.id` (a reportingDescriptorReference).
    # With no `ruleId` that is the rule, when the driver lists it; it was never looked
    # up, so the result had no rule's severity, CWEs or tags.
    reference = _properties(result.get("rule"))
    if (rule_id is None and "toolComponent" not in reference
            and isinstance(reference.get("id"), str) and reference["id"] in rules):
        return rules[reference["id"]]
    index = result.get("ruleIndex", reference.get("index"))
    listed = _properties(_properties(run.get("tool")).get("driver")).get("rules")
    if (isinstance(index, bool) or not isinstance(index, int) or not isinstance(listed, list)
            or not 0 <= index < len(listed)):
        return {}
    return _properties(listed[index])


def _names_its_rule(result, rule):
    """#3772: whether `rule` is certainly the one `result` reports. A result whose
    `ruleId` the run's driver does not list, or that names its rule in a tool
    component (an extension), was matched to a driver rule by index alone, and an
    index that disagrees with the id is no evidence of either. Such a result keeps
    its severity as read, and gets no kind."""
    if not rule:
        return False
    reference = _properties(result.get("rule"))
    if "toolComponent" in reference:
        return False
    # A rule named by `rule.id` alone gives its severity and tags (#3772, part 3) but
    # no kind: such a result had none, and stays with the advisor as it did.
    if result.get("ruleId") is None and "id" in reference:
        return False
    rule_id = result.get("ruleId")
    return rule_id is None or rule.get("id") == rule_id


def _result_failed(result):
    """#3772: SARIF's `kind`: only `fail` (the default when absent) reports a
    problem. `pass`, `notApplicable`, `informational`, `review` and `open` do not,
    and anything else is unknown: none is read as an advisory."""
    return result.get("kind", "fail") == "fail"


def _is_trivy_run(run):
    """#3772: whether the run's driver is Trivy (its own spelling is `Trivy`). A
    `trivy.sarif` whose driver names another tool is not Trivy's output, and none of
    its results gets the Trivy kind."""
    name = _properties(_properties(run.get("tool")).get("driver")).get("name")
    return isinstance(name, str) and name.casefold() == "trivy"


def _properties(value):
    """Treat malformed optional SARIF property bags as absent."""
    return value if isinstance(value, dict) else {}


def _security_score(value):
    """SARIF security-severity 0 is absent, unlike an OSV zero group score."""
    if isinstance(value, bool) or not isinstance(value, (int, float, str)):
        return None
    try:
        score = float(value)
    except (TypeError, ValueError, OverflowError):
        return None
    return score if math.isfinite(score) and 0 < score <= 10 else None


def _severity_label(value):
    if not isinstance(value, str):
        return None
    return SEVERITY_LABELS.get(value.strip().upper())


def _metadata_severity(properties):
    score = _security_score(properties.get("security-severity"))
    if score is not None:
        return cvss_bucket(score)
    label = _severity_label(properties.get("severity"))
    if label is not None:
        return label
    tags = properties.get("tags")
    labels = (_severity_label(tag) for tag in tags if isinstance(tag, str)) \
        if isinstance(tags, list) else ()
    return max((label for label in labels if label is not None),
               key=SEVERITY_RANK.__getitem__, default=None)


def _sarif_severity(result, rule):
    """Four sources, in this order: explicit result metadata, explicit rule
    metadata, the result's own `level`, the rule's `defaultConfiguration.level`
    -- and "warning" when a document states none of them.

    The last step is #1790, and the order is the whole of it. A `level` the
    scanner put on THIS result is a statement about this hit and outranks a
    default the rule carries for every hit; a default the rule carries outranks
    a grade nobody stated. Semgrep is the case that makes the step load-
    bearing: it writes no `level` on any result and `defaultConfiguration.level:
    error` on every ERROR-severity rule, so the "warning" floor graded every one
    of them MEDIUM -- below `security_gate.GATE_SEVERITIES` -- and the CI gate
    could not fail on a semgrep finding at all. That is the hole #1578 closed
    for gitleaks, reached from the other side.

    It ships with the gate change that makes it safe to merge, not before it
    (#1964 was split for this). On this repository's own tree the step promotes
    24 findings the gate had never seen as HIGH, every one of them already
    adjudicated as a dismissed alert on GitHub -- so a strict pre-merge gate
    would have failed main the day this line landed. `security_gate
    --baseline-dir` counts only findings absent from the base commit's own
    scan, which is what lets a correct severity and a green main coexist.

    THE STEP GRADES DOWN AS WELL AS UP, and the downward half is the larger one
    (fix round 1, review M5). Measured on two real captures of this repo:
    semgrep states no result `level` at all, and its rule defaults there are
    `error` ~24, `warning` ~9 and `note` **241**. So beside the 24
    MEDIUM -> HIGH promotions, 241 findings go MEDIUM -> LOW, and a rule
    defaulting to `none` now yields INFO where the "warning" floor yielded
    MEDIUM. That is more faithful -- semgrep's `note` IS its INFO grade, and
    the floor was inventing a grade the scanner never stated -- and it has no
    CI-gate effect, since that floor is HIGH/CRITICAL. It DOES change what a
    `driver run --severity medium` or `--fail-on medium` sees on such a tree:
    241 fewer tool findings on the axis. Pinned by
    `test_the_rule_default_grades_DOWN_as_well_as_up`.
    """
    for owner in (result, rule):
        explicit = _metadata_severity(_properties(owner.get("properties")))
        if explicit is not None:
            return explicit
    default = _properties(rule.get("defaultConfiguration")).get("level")
    for level in (result.get("level"), default):
        if isinstance(level, str) and level.lower() in LEVEL_TO_SEV:
            return LEVEL_TO_SEV[level.lower()]
    return LEVEL_TO_SEV["warning"]


def relationship_cwes(rule):
    """CWE ids a SARIF rule carries in `relationships[]` instead of in its tags.

    #1578 fix round 1 (review I1). `sarif_to_findings` scrapes CWEs out of the
    rule id, the rule's `properties.tags` and the result's `properties`, which
    covers bandit (`external/cwe/cwe-259`) and semgrep (`CWE-798: ...`) and
    missed gosec entirely: gosec's tags are `["security", "HIGH"]` and the CWE
    sits at `relationships[].target.id` as a bare `"798"` under the `CWE`
    toolComponent. Every gosec finding therefore reached the report with no
    citation at all, and G101 ("Potential hardcoded credentials", CWE-798) was
    invisible to the secret-class gate rule -- on the one ecosystem whose
    `vendor/` is THE canonical vendoring directory, which is #1578's own
    scenario.

    Tolerant by construction, like the rest of this parser: anything that is
    not a `{target: {id, toolComponent: {name: "CWE"}}}` with a numeric id
    contributes nothing, and no shape raises -- including a SCALAR
    `relationships` (fix round 2), which `or []` let through to a `TypeError`
    that `sarif_to_findings`'s per-result `except` then swallowed by dropping
    every result citing that rule with one `skipping result` line.
    (Since #3842 that `except` fails the capture, so an error here would cost
    the whole scan and not one rule's results.)
    """
    out: list[str] = []
    if not isinstance(rule, dict):
        return out
    relationships = rule.get("relationships")
    for rel in (relationships if isinstance(relationships, list) else []):
        target = rel.get("target") if isinstance(rel, dict) else None
        if not isinstance(target, dict):
            continue
        component = target.get("toolComponent")
        if not isinstance(component, dict) or component.get("name") != CWE_TAXONOMY:
            continue
        ident = target.get("id")
        if isinstance(ident, bool) or not isinstance(ident, (str, int)):
            continue
        text = str(ident).strip()
        if text.upper().startswith("CWE-"):
            text = text[len("CWE-"):]
        if text.isdigit():
            out.append("CWE-%s" % text)
    return out


def is_suppressed_in_source(res):
    """Did the SCANNED TREE's own source suppress this result? (#1839)

    SARIF 2.1.0 §3.27.23: a result the tool still reports but marks as
    suppressed carries `suppressions`, each entry naming a `kind` --
    `inSource` is a comment in the scanned file itself (semgrep's
    `# nosemgrep`), `external` is a suppression the tool was handed. Only the
    first kind is the reviewed repository's to write, and only an entry the
    tool ACCEPTED counts: `status: "rejected"` means the suppression did not
    take effect, so the finding stands in every mode.
    """
    for entry in (res.get("suppressions") or []):
        if not isinstance(entry, dict) or entry.get("kind") != "inSource":
            continue
        if str(entry.get("status") or "accepted").lower() != "rejected":
            return True
    return False


#: #3773: Trivy's tag on a vulnerability rule, and the two lines of its RAW result
#: message that name the package and the installed version. Each pattern takes
#: EVERY line that starts with the label, an empty one included, so that a second
#: line is seen as a second line whatever it holds (#3825 gates 1).
TRIVY_VULNERABILITY_TAG = VULNERABILITY_KIND
_TRIVY_PACKAGE_LINE = re.compile(r"^Package:(.*)$", re.M)
_TRIVY_VERSION_LINE = re.compile(r"^Installed Version:(.*)$", re.M)
#: A URI that says where it is by itself: a scheme, an authority, or a rooted path.
_URI_SCHEME = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*:")
#: Where a URI reference's path ends: at its query or its fragment.
_URI_PATH = re.compile(r"[?#]")


def _trivy_location(run, res):
    """Where Trivy said a result is, WITH its base, or None.

    No `uriBaseId`: the artifact URI as written. With one: the base this run
    resolves it to, joined to the artifact URI as a URI (#3825 gates 1), which is
    one text after the other only when the base is a path that ends in `/` (SARIF
    2.1.0 §3.14.14 requires that of a base) and the artifact URI is a plain path
    under it. Anything else is refused, not resolved (#3825 gates 2), and gives
    None: an artifact URI that is already absolute (a scheme, `//host` or a rooted
    `/path`) or has a `.` or `..` segment, which does not sit where the text
    says; a base without the final `/`, which does not say where its last segment
    ends; a base with a query or a fragment, which a join would discard; and a
    base the run does not resolve.
    Never raises: the result this is read from is still a finding."""
    locs = res.get("locations")
    first = locs[0] if isinstance(locs, list) and locs and isinstance(locs[0], dict) else {}
    phys = first.get("physicalLocation")
    artifact = phys.get("artifactLocation") if isinstance(phys, dict) else None
    if not isinstance(artifact, dict):
        return None
    uri = artifact.get("uri")
    if not isinstance(uri, str) or not uri:
        return None
    base = artifact.get("uriBaseId")
    if base is None:
        return uri
    bases = run.get("originalUriBaseIds")
    resolved = bases.get(base) if isinstance(bases, dict) and isinstance(base, str) else None
    prefix = resolved.get("uri") if isinstance(resolved, dict) else None
    if (not isinstance(prefix, str) or not prefix.endswith("/")
            or "?" in prefix or "#" in prefix):
        return None
    if (uri.startswith("/") or _URI_SCHEME.match(uri)
            or any(segment in (".", "..") for segment in _URI_PATH.split(uri)[0].split("/"))):
        return None
    return prefix + uri


def _trivy_line(pattern, text):
    """The value of the ONE line of `text` that `pattern` labels, else None: no such
    line, more than one (an empty one counts, #3825 gates 1), or one that is not
    the label, a single space and a value."""
    lines = pattern.findall(text)
    if len(lines) != 1 or not lines[0].startswith(" "):
        return None
    return lines[0][1:] or None


def trivy_kind(rule_tags):
    """What a Trivy rule's own exact tags say its results are: `secret`,
    `vulnerability`, or None. `secret` wins: such a record is never an advisory,
    whatever else it is tagged. ONE reading, for `tool_evidence.kind` (#3765, which
    the first-party marker requires) and for the advisory record (#3773)."""
    if not isinstance(rule_tags, list):
        return None
    if any(tag == SECRET_KIND for tag in rule_tags):
        return SECRET_KIND
    if any(tag == TRIVY_VULNERABILITY_TAG for tag in rule_tags):
        return VULNERABILITY_KIND
    return None


def _trivy_record(run, res, rule_id, rule_tags):
    """#3773: a Trivy VULNERABILITY result's advisory record, else None.

    Only a rule tagged `vulnerability` and not `secret` is one (a misconfiguration
    has no capture and is left out). The package and the installed version are read
    here, from the raw message before any display limit, and nowhere else. Trivy's
    SARIF names no ecosystem, so the record has none. A package or version line the
    message holds more than once is left out."""
    if trivy_kind(rule_tags) != VULNERABILITY_KIND:
        return None
    message = res.get("message")
    text = message.get("text") if isinstance(message, dict) else None
    text = text if isinstance(text, str) else ""
    # A line that occurs twice is dropped, not guessed between (#3825 r1 F1).
    return advisory_record(ids=[rule_id],
                           package=_trivy_line(_TRIVY_PACKAGE_LINE, text),
                           version=_trivy_line(_TRIVY_VERSION_LINE, text),
                           scanner_location=_trivy_location(run, res))


def _unusable(tool_name, why):
    """The error for a SARIF capture that is not used: one that cannot be read whole,
    or one whose own scanner says the run failed (#3842).

    `ingest_dir_detailed` turns it into the adapter's `failed` disposition, and its
    text is the reason the report gives. So the text is fixed words, the adapter's
    own name and a structural place such as `runs[0].results[2]`: nothing from the
    capture.
    """
    return ValueError("%s: %s" % (tool_name, why))


def _failed_invocation(run):
    """The index of the first invocation of `run` that says the tool failed, or None.

    `executionSuccessful: false` is SARIF's own field for it. A run with no
    `invocations`, or an invocation that leaves the flag out, says nothing either
    way and is read as it always was. So is a flag that is not a boolean, and an
    `invocations` or an invocation of the wrong type: `legacy_sarif` reads those
    containers too, and tolerates them.
    """
    invocations = run.get("invocations")
    for index, invocation in enumerate(invocations if isinstance(invocations, list) else []):
        if isinstance(invocation, dict) and invocation.get("executionSuccessful") is False:
            return index
    return None


#: #3906: the refusal of a SARIF log whose list of runs is empty.
NO_RUN = "expected at least one run"


def _runs(sarif, tool_name):
    """The runs of a SARIF log; ValueError when the document has no list of them.

    #3842: `runs` missing, null, false, an object or a string used to read as a
    log with no runs. The adapter was then recorded `empty`, and a selected
    scanner whose output nobody could read certified a clean scan. Such a
    capture is malformed, as torn JSON is, and raising here is what makes the
    ingest record the adapter `failed`. This is the envelope rule #2105 gave
    the osv-scanner and roslyn-secguard adapters.

    #3906: and a log with NO run is not a clean scan. A scanner that was started
    writes one run, and one that finished with nothing to report writes it an empty
    `results` list. That is what each scanner on this converter writes at its pinned
    version, read from its own source: bandit 1.9.4 (`formatters/sarif.py` sets
    `run.results = []`), gitleaks 8.18.4 (`report/sarif.go`, `results :=
    []Results{}`), gosec 2.29.0 (`report/sarif/formatter.go`, `results :=
    []*Result{}`), trivy 0.76.2 (go-sarif 2.3.3, `NewRunWithInformationURI`) and
    semgrep 1.186.0 (`Sarif_output.ml`, `create_run ~results`). None leaves an
    empty list out, so none is excepted. A log with no run, like a run with no
    `results` (`sarif_to_findings`), does not say that a scan finished.
    """
    runs = sarif.get("runs") if isinstance(sarif, dict) else None
    if not isinstance(runs, list):
        raise _unusable(tool_name, "expected an object with a runs array")
    if not runs:
        raise _unusable(tool_name, NO_RUN)
    return runs


def sarif_to_findings(sarif, tool_name, group, prefix, start=1,
                      security_mode=None, suppressed_in_source=None):
    # SARIF in, NARF out. This is the second of the two envelope builders (see
    # make_finding); it emits a deliberately leaner envelope because a SARIF
    # result's message IS the title, with no separate prose body to carry.
    """Convert SARIF results to panopticon findings with normalized metadata.

    `security_mode` (#1839, run-14 SEC-284952751) decides what an INLINE
    suppression comment in the scanned tree's own source is worth here, which
    is where it is decided at all: semgrep 1.177.0 reports a `# nosemgrep`'d
    result WITH `suppressions: [{"kind": "inSource"}]` and `--disable-nosem`
    does not change that output at the pin, so no argv answers this. Under
    `"standard"` such a result is DROPPED -- an operator scanning their own
    repository made a reviewed, in-diff decision -- and the rule id is
    appended to `suppressed_in_source` when a caller passes a list, so the
    drop is counted rather than silent. Under `"redteam"` the tree is
    untrusted and the result is an ordinary finding. A caller naming NO mode
    drops nothing, which is the behaviour every caller had before this.

    A LOG THAT CANNOT BE READ WHOLE IS NOT USED AT ALL (#3842). ValueError,
    naming the place and nothing from the capture (`_unusable`), for:

    - a document without a list of runs (`_runs`);
    - a run that is not an object, or whose rules cannot be indexed;
    - a `results` that is present and not a list (a run may omit it: it then has
      no results, as the roslyn-secguard adapter reads it);
    - a result that is not an object;
    - a result that is an object and cannot be converted: a location that is
      null, a `message` that has a value and is not an object (the empty string
      included; a result may leave `message` out or give it as null), a `ruleId`
      that is null.

    Each of these used to be passed over, and the results beside it were kept.
    But a capture holding nothing else converted to no findings, the ingest
    recorded the scanner `empty`, and a scan nobody could read was certified
    clean. A place that could not be read is a place a finding may be missing
    from, so the capture is not this scanner's answer: the ingest records the
    scanner `failed` and takes no finding from it, as it does for torn JSON,
    whose readable part is not used either.

    #3713 ruled that a Semgrep capture holding such a result is taken the same
    way in a tree with a Dockerfile variant as in one without. That stands: it
    is `failed` in both.

    A RUN ITS OWN SCANNER CALLS FAILED IS NOT USED EITHER (#3844 review). An
    invocation with `executionSuccessful: false` is the scanner saying the run
    did not complete, and the converter never read it: such a run with no
    results was a clean scan. The capture fails in the same way, whatever
    results the run holds (`_failed_invocation`).
    """
    out = []
    n = start
    for run_index, run in enumerate(_runs(sarif, tool_name)):
        at = "runs[%d]" % run_index
        if not isinstance(run, dict):
            raise _unusable(tool_name, "expected an object at %s" % at)
        failed = _failed_invocation(run)
        if failed is not None:
            raise _unusable(tool_name, "the scanner reported a failed execution at "
                                       "%s.invocations[%d]" % (at, failed))
        # #3906: a run with no `results` key was read as one with none: a clean
        # scan. Left out, the list is no more there than when it is null.
        results = run.get("results")
        if not isinstance(results, list):
            raise _unusable(tool_name, "expected an array at %s.results" % at)
        try:
            rules = _rules_index(run)
        except Exception as exc:  # noqa: BLE001 - whatever it is, the run was not read
            raise _unusable(tool_name, "could not read %s" % at) from exc
        for result_index, res in enumerate(results):
            here = "%s.results[%d]" % (at, result_index)
            if not isinstance(res, dict):
                raise _unusable(tool_name, "expected an object at %s" % here)
            try:
                rule_id = res.get("ruleId")
                if tool_name == "bandit" and rule_id in NOISE_RULES:
                    continue
                if security_mode == "standard" and is_suppressed_in_source(res):
                    if suppressed_in_source is not None:
                        suppressed_in_source.append(rule_id)
                    continue
                rule = result_rule(run, rules, res)
                sev = _sarif_severity(res, rule)
                if tool_name in SECRET_ADAPTERS and SEVERITY_RANK[sev] < SEVERITY_RANK["HIGH"]:
                    # A committed secret has a minimum HIGH grade; explicit
                    # CRITICAL scanner metadata remains CRITICAL.
                    sev = "HIGH"
                # #run10 COD-C3A: a location-less SARIF result is VALID (a
                # config-wide or project-level finding from semgrep/bandit/trivy/
                # gitleaks/gosec -- all of which route through this one shared
                # converter). Emitting a bare {} left the finding with NO `file`
                # key at all, so every consumer that reads location.file saw a
                # different shape than the located case. Emit the same keys with
                # empty values instead: the finding stays reportable and readers
                # (ingest prune, reconcile's location_file) all
                # already treat "" as "no file".
                loc: dict[str, object] = {"file": "", "line_start": None}
                outside = False
                uri = None
                unplaced = False
                locs = res.get("locations") or []
                if locs:
                    phys = locs[0].get("physicalLocation", {})
                    outside = artifact_outside_mount(phys.get("artifactLocation"), run)
                    uri = phys.get("artifactLocation", {}).get("uri")
                    start = phys.get("region", {}).get("startLine")
                    # #3833: a wrong-typed value INSIDE a well-formed location went
                    # into the finding as written: `location.file: 12`, `line_start:
                    # "x"`. The report schema allows neither. The finding is the
                    # scanner's and is kept, at its own severity, with no file or no
                    # line in place of that value; one bad line must not lose a
                    # capture. A location that is not an object at all is still
                    # refused, with the capture (#3842).
                    unplaced = uri is not None and not isinstance(uri, str)
                    loc = {"file": _norm_uri(uri) if isinstance(uri, str) else "",
                           "line_start": start if type(start) is int and start >= 1 else None}
                rule_props = _properties(rule.get("properties"))
                result_props = _properties(res.get("properties"))
                rule_tags = rule_props.get("tags")
                tags = " ".join(str(t) for t in rule_tags) if isinstance(rule_tags, list) else ""
                # #3772: the kind decides the first-party marker and the advisory record,
                # so it is read only where the rule is certainly this result's own and the
                # run is Trivy's, from the tags Trivy wrote; else there is none.
                kind_tags = (rule_tags if tool_name == "trivy"
                             and _is_trivy_run(run) and _names_its_rule(res, rule)
                             and _result_failed(res) else None)
                finding_kind = trivy_kind(kind_tags) if tool_name == "trivy" else None
                blob = " ".join([res.get("ruleId", ""), tags,
                                 json.dumps(result_props, default=str)])
                # #1578 I1: the tag scrape, UNION the rule's CWE taxonomy
                # relationships -- gosec files its CWE only in the second.
                cwes = sorted(set(m.group(1).upper() for m in CWE_TAG.finditer(blob))
                              | set(relationship_cwes(rule)))
                cves = sorted(set(m.group(1).upper() for m in CVE_TAG.finditer(blob)))
                cites = {}
                if cwes:
                    cites["cwe"] = cwes
                if cves:
                    cites["cve"] = cves
                # A `message` that has a value is an object. `or {}` used to stand
                # in for one that was "", 0, false or an empty list, so the empty
                # string converted where any other string failed the capture (#3844
                # gate run 1). A result with no message, the key left out or null,
                # is titled by its rule as before; #3825 pins the null one for Trivy.
                message = res.get("message")
                title_text = ({} if message is None else message).get(
                    "text", res.get("ruleId", "finding"))
                # The rule id, inert for the ARTIFACT but NOT for the lookups
                # above: `rules_index` and NOISE_RULES key on what the SARIF
                # actually said. A null rule id stays null -- `evidence.
                # tool_rule_id` falls back to provenance.confirmation_reasoning,
                # so a "None" string here would forge a rule id, and with it the
                # finding's fingerprint.
                inert_rule_id = inert_text(rule_id) if isinstance(rule_id, str) else rule_id
                tool_evidence = {"rule_id": inert_rule_id}
                if finding_kind is not None:
                    tool_evidence["kind"] = finding_kind
                if outside:
                    # #3765: the scanner located this outside the scan mount. The
                    # location above is spelled as it always was; the marker reads
                    # this and never matches the finding against a lock.
                    tool_evidence["uri_base"] = URI_BASE_OUTSIDE
                if unplaced:
                    # #3833: the scanner named a file with something that is no
                    # path. Said the way SpotBugs says it of a path it cannot place,
                    # so the report counts it where it already counts those
                    # (`meta.tools.unplaceable`). No new counter.
                    tool_evidence["path_resolution"] = PATH_UNRESOLVED
                record = _trivy_record(run, res, rule_id, kind_tags) \
                    if tool_name == "trivy" else None
                if record is not None:
                    tool_evidence[ADVISORY_RECORD] = record
                finding = {
                    "id": new_finding_id(prefix, n),
                    # The message is target-derived text on its way to an
                    # operator's terminal: control chars are neutralized and the
                    # length is bounded, one neutralizer with make_finding
                    # (#1829 SEC-4277410777, #2069). The old collapse was
                    # `" ".join(split())`, which splits on whitespace only --
                    # ESC, NUL and BEL went straight through (CWE-117).
                    "title": inert_text(title_text),
                    "severity": sev,
                    "confidence": "CERTAIN",
                    "panel": "security",
                    # `or "tool"`: a category is what a finding is filed under,
                    # and a null or empty one names nothing.
                    "category": inert_text(rule_id or "tool"),
                    "source": "tool:%s" % tool_name,
                    "location": loc,
                    "_group": group,
                    # #467: the rule id is FIRST-CLASS tool evidence, matching
                    # the dependency adapters. provenance.confirmation_reasoning
                    # keeps carrying it too (back-compat: evidence.tool_rule_id
                    # falls back there for pre-#467 artifacts).
                    "tool_evidence": tool_evidence,
                }
                finding["provenance"] = tool_provenance(tool_name, reasoning=inert_rule_id)
                if cites:
                    finding["citations"] = cites
                # #3864: as `make_finding` does, for the message, the rule id and the uri.
                facts = as_written_facts(
                    finding, title=title_text, category=rule_id or "tool",
                    file=uri_path(uri) if isinstance(uri, str) else None)
                if facts:
                    finding[AS_WRITTEN] = facts
            except Exception as exc:  # noqa: BLE001 - whatever it is, the result was not read
                # This used to print the result's rule id and the error, both the
                # capture's words, and go on to the next result.
                raise _unusable(tool_name, "could not read %s" % here) from exc
            out.append(finding)
            n += 1
    return out

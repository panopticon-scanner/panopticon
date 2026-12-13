#!/usr/bin/env python3
"""Ingest raw static-analysis tool output into panopticon findings.

Files in *tools_dir* are matched by basename (without extension) against the
registered adapters in ``scripts.tools.ADAPTERS`` and routed to the matching
adapter for parsing. SARIF or JSON files whose basename has no registered
adapter are skipped with a diagnostic. Adapters own their third-party imports.
"""
import errno
import json
import os
import re
import sys
from typing import Any, NamedTuple

from scripts import evidence as evidence_mod
from scripts import first_party_advisory, groups_schema, plan_contract
from scripts.tools import ADAPTERS, ADVISORY_ADAPTERS, pip_audit
from scripts import redact, safe_write
from scripts.tools.base import (COVERAGE_LOST, inert_text, ingest_policy_cv, json_payload,
                                reads_json, target_root_cv)
from scripts.tools.sarif_utils import (
    CWE_TAG,
    CVE_TAG,
    LEVEL_TO_SEV,
    NOISE_RULES,
    PREFIX,
    SECRET_ADAPTERS,
    SECRET_KIND,
    is_fixture_path,
    is_test_path,
    norm_uri,
    rules_index,
    _is_fixture_path,
    _is_test_path,
    _norm_uri,
    _rules_index,
    sarif_to_findings,
)
from scripts.tool_capture import MAX_TOOL_OUTPUT_BYTES   # #run7 OPS-D1A: shared cap
# #1762 part 4: the virtualenv block left `run_tools` for `venv_scope`, so the
# marker token and the shape predicate come from their owner -- ONE definition of
# each, which is #1839's whole point (the scan side and this side must not drift).
from scripts.venv_scope import VENV_MARKER, has_venv_shape

# Re-export shared SARIF helpers so existing callers/tests keep working.
__all__ = [
    "CWE_TAG",
    "CVE_TAG",
    "LEVEL_TO_SEV",
    "NOISE_RULES",
    "PREFIX",
    "is_fixture_path",
    "is_test_path",
    "norm_uri",
    "rules_index",
    "_is_fixture_path",
    "_is_test_path",
    "_norm_uri",
    "_rules_index",
    "ingest_dir",
    "ingest_dir_detailed",
    "suppressed_counts",
    "suppression_class",
    "scan_skipped_venvs",
    "display_scan_skips",
    "MARKER_VENV_SEGMENT",
    "MARKER_VENV_PREFIX",
    "NAME_VENV_SEGMENT",
    "RUN_ARTIFACT_SEGMENT",
    "GENERATED_BYTECODE_SEGMENT",
    "SCAN_SKIP_SEGMENTS",
    "gates_when_suppressed",
    "SECRET_ADAPTERS",
    "SECRET_CWES",
    "sarif_to_findings",
]


# A receipt limits the files we ingest to outputs this run vouched for. Keep a
# separate disclosure bound for names the receipt did not vouch for: 100 is
# more than six times today's 15 registered adapters, leaving ample room for
# both supported suffixes and stale captures. The published list is the sorted
# prefix, so the disclosure stays reproducible across filesystem order (#3535).
MAX_UNBOUND_OUTPUT_NAMES = 100
_OUTPUT_SUFFIXES = (".sarif", ".json")


class ToolsListing(NamedTuple):
    """One look at a tools directory: capture basenames, or why there are none.

    `error` is the `OSError` that ended the listing, at the open or while the
    entries were read; `names` is then empty, because half a listing is not what
    the directory holds. Everyone who judges the directory reads this one answer
    (#3766): a second look can disagree with the first."""
    names: tuple
    error: Any = None
    # True only for "no such file" from the OPEN. Every other failure is a directory
    # that is there, or may be, and could not be read -- including a "no such file"
    # met while the entries were read, which is a directory that was there.
    missing: bool = False
    # #3785: names that are not read but would be a known adapter's capture with a
    # leading dot or another case of suffix (`.bandit.sarif`, `bandit.SARIF`). They
    # used to be skipped without a word; they are disclosed as unbound.
    misnamed: tuple = ()


def _misnamed_capture(name):
    """Whether `name`, which is not read as a capture, would be a known adapter's
    capture but for a leading dot or the case of its suffix. An ordinary dotfile
    (`.DS_Store`) or any other name is not."""
    bare = name.lstrip(".")
    lower = bare.lower()
    for suffix in _OUTPUT_SUFFIXES:
        if lower.endswith(suffix) and bare[:-len(suffix)] in ADAPTERS:
            return True
    return False


def list_tools_dir(tools_dir):
    """The capture-shaped basenames in `tools_dir`, sorted: not hidden, `.sarif` or `.json`."""
    names = []
    misnamed = []
    try:
        scan = os.scandir(tools_dir)
    except OSError as exc:
        return ToolsListing((), exc, isinstance(exc, FileNotFoundError))
    try:
        with scan:
            for entry in scan:
                if not entry.name.startswith(".") and entry.name.endswith(_OUTPUT_SUFFIXES):
                    names.append(entry.name)
                elif _misnamed_capture(entry.name):
                    misnamed.append(entry.name)
    except OSError as exc:
        return ToolsListing((), exc)
    return ToolsListing(tuple(sorted(names)), misnamed=tuple(sorted(misnamed)))


#: #3854: the reason for a capture that is a FIFO, a directory, a device, a socket
#: or a symbolic link. Fixed words: the capture's path is not in them.
NOT_A_REGULAR_FILE = "not a regular file"


def _reason_line(exc):
    """The first line of an exception's text, redacted WHOLE before it is cut, for a
    disposition's `reason`. An operating-system or parser error can quote the
    capture; the reason is stored, published and printed by the CI gate, so every
    reader gets this text and none redacts it again."""
    return (redact.redact_before_cut(str(exc)).splitlines() or [""])[0]


_MORE_THAN_ONE_CAPTURE = "more than one capture for one adapter: %s"
_CAPTURES_NAMED = 4


def _capture_names(names):
    """An adapter's capture names for its failure reason: sorted, made inert, the
    first few named and the rest counted. They are names from the tools directory."""
    named = sorted(names)
    more = len(named) - _CAPTURES_NAMED
    return ", ".join(inert_text(name, limit=80, mode="path")
                     for name in named[:_CAPTURES_NAMED]) + (" +%d more" % more if more > 0 else "")


def _output_files(tools_dir, allowed_outputs=None, unbound_out=None, listing=None):
    """Return receipt-selected output paths; disclose rejected names boundedly.

    No receipt preserves direct-ingestion compatibility. With a receipt, only
    its finite set of names can enter the returned list, regardless of how many
    unrelated files are present in the directory. `listing` is the caller's own
    look at the directory, when it has one to share; a failed listing, the
    caller's or this one's, yields nothing.
    """
    allowed = None if allowed_outputs is None else frozenset(allowed_outputs)
    looked = listing if listing is not None else list_tools_dir(tools_dir)
    names = looked.names
    kept = [os.path.join(tools_dir, name) for name in names
            if allowed is None or name in allowed]
    for name in looked.misnamed:
        # #3785: not read, and said so. A name that looks like a capture and is not
        # one could hold a selected scanner's output under a name nobody reads.
        print("ingest skip %s: not read as a capture (a leading dot, or the case of "
              "its suffix); named as unbound output"
              % inert_text(os.path.join(tools_dir, name), limit=240, mode="path"),
              file=sys.stderr)
    if unbound_out is not None:
        unbound = [name for name in names if allowed is not None and name not in allowed]
        unbound_out.extend((unbound + list(looked.misnamed))[:MAX_UNBOUND_OUTPUT_NAMES])
    return kept
# Top-level dirs that are never project source: a nested checkout, the git dir,
# and panopticon's OWN artifact tree.
_RUN_ARTIFACT_DIRS = {".worktrees", ".git", plan_contract.ARTIFACT_DIR}
# Dirs that are generated build output at ANY depth, plus their file extensions.
_GENERATED_DIRS = {"__pycache__"}
_GENERATED_SUFFIXES = (".pyc", ".pyo")
# #3269 G4: reserved reasons for the unconditional body drops above. These are
# rules, not target-authored path segments, so stable pseudo-segments keep the
# disclosure bounded while still distinguishing run artifacts from bytecode.
RUN_ARTIFACT_SEGMENT = "run-artifact"
GENERATED_BYTECODE_SEGMENT = "generated-bytecode"
# VENDORED third-party dependencies at any depth. Same class as generated
# bytecode: present in the tree, scanned by every tool, and not the project's
# code to fix. #calibration-5 (solidus) -- eslint-security emitted 623 messages
# and 592 of them (95%) were in `vendor/`, almost all one rule
# (security/detect-object-injection) firing on bundled jQuery and friends.
# Deliberately conservative: only the conventional dependency directories, and
# only as a PATH SEGMENT, so a project file named `vendor_test.rb` or a
# legitimate `app/vendors/` model is untouched.
_VENDORED_DIRS = {"vendor", "node_modules", "bower_components", "third_party",
                  "vendored", ".bundle", ".yarn"}
# VIRTUALENVS, at any depth -- #1638 P09 (owner ruling D8). A virtualenv is
# vendored code that happens to live in the checkout: run-13 ingested 58 bandit
# findings from `.venv/` and they bought 46 of 128 tool-advisor dispatches
# (35.9%), returning 2 confirmations against 32 rejections and 12 not-material.
# METADATA FIRST: `pyvenv.cfg` is the marker every creator writes (venv,
# virtualenv, uv, pipenv, poetry-in-project), so it catches the ones named
# `env/` or `.direnv/` that no name list would. #1839: the token comes from
# `venv_scope`, whose walk writes it into the manifest rows `scan_skipped_venvs`
# reads back -- two spellings of it could not be told apart when they drifted.
_VENV_MARKER = VENV_MARKER
_VENV_DIR_NAMES = {".venv", "venv"}
# NAMES SECOND, and unconditionally: ingest reads SARIF paths and often has no
# tree to stat (the CI gate points at a temp directory of artifacts). D8's
# accepted trade-off is that a `venv/` holding real tracked source is excluded
# anyway -- the name is reserved by convention. `site-packages` joins them: it
# is a virtualenv or a vendored install either way, and neither is ours to fix.
_VENV_NAME_SEGMENTS = _VENV_DIR_NAMES | {"site-packages"}
# The pseudo-segment the fixture-corpus prune is disclosed under (#1740). Not a
# directory name -- `tests/fixtures`, `spec/fixtures`, `testdata` and
# `__fixtures__` are one class with one rule -- so it names the RULE instead.
# It cannot collide with a real segment because no rule here can ever emit this
# token: the other two suppressions return a segment drawn from `_VENDORED_DIRS`
# or `_VENV_NAME_SEGMENTS`, and a directory in the tree literally named
# `fixture-corpus` matches neither list and is never suppressed at all.
FIXTURE_SEGMENT = "fixture-corpus"
# #1839 (run-14 SEC-1486247143): the pseudo-segment the SCAN-side virtualenv
# skip is disclosed under. Same device as `FIXTURE_SEGMENT` and it cannot
# collide for the same reason -- the three finding-level rules draw their keys
# from `_VENDORED_DIRS`, `_VENV_NAME_SEGMENTS` or that one reserved token, so no
# ingest can emit this one. It names the RULE rather than a directory because
# there is no finding to attribute: the runner told semgrep, trivy and bandit to
# skip the tree, so the count is of DIRECTORIES the scan never entered, and the
# names are on the manifest rows and on `security_gate`'s verdict line.
MARKER_VENV_SEGMENT = "virtualenv-by-marker"
# #1839: the INGEST half of the same class, one key per marker-confirmed
# virtualenv DIRECTORY, counting the findings dropped from it. Prefixed so
# `suppression_class` can place it without a name list -- no other rule can emit
# a key starting with this, for the same reason `FIXTURE_SEGMENT` cannot collide.
MARKER_VENV_PREFIX = "pyvenv.cfg:"
# #1839 (review round 1 I4): the SCAN skips a `venv`/`.venv` directory on its
# NAME alone under `--security standard` too, and that skip produced nothing at
# all -- no finding for the name rule below to disclose (the scanners never
# entered the tree) and no row in the marker tally. One `mkdir` was the cheapest
# lever in the whole class and the only one still silent. Reserved pseudo-segment
# again, equal to its own class name, for the same reason `FIXTURE_SEGMENT` is.
NAME_VENV_SEGMENT = "virtualenv-by-name"
# The two keys whose count is DIRECTORIES the scan was told to skip rather than
# findings the ingest dropped. Every other key in the tally counts findings; the
# rule a reader needs is "a key that names a CLASS counts directories".
SCAN_SKIP_SEGMENTS = (MARKER_VENV_SEGMENT, NAME_VENV_SEGMENT)
# Bounds on the directory names read back out of `tools-manifest.json`, which is
# written into the reviewed tree: the name is a target-carried input and it is
# printed on `security_gate`'s verdict line (review round 1 I3). The cut is
# MARKED, and it happens after deduplication so two long distinct names cannot
# collapse into one row and lose a directory from the count.
SCAN_SKIP_NAME_MAX = 120
SCAN_SKIP_NAMES_SHOWN = 10
# #1740: every suppression segment belongs to exactly one class, and the gate
# line names the class beside the segment. One definition, because the stderr
# note and `security_gate`'s own line both group by it.
SUPPRESSION_CLASSES = (RUN_ARTIFACT_SEGMENT, GENERATED_BYTECODE_SEGMENT,
                       "vendored", "virtualenv-by-name", MARKER_VENV_SEGMENT,
                       "fixture-corpus")
# Where a tools directory sits inside the scanned repo, used to derive the
# target root when no caller passes one.
_ARTIFACT_DIR = plan_contract.ARTIFACT_DIR
# The venv cache's slot for the RESOLVED root. A tuple, so it can never collide
# with the relative-directory strings that are the cache's other keys.
_REAL_ROOT_KEY = ("__realpath__",)


def _has_venv_marker(root, rel):
    """True when `<root>/<rel>` is a virtualenv: a `pyvenv.cfg`, the SHAPE of an
    installed environment, and a directory that really is inside root.

    The realpath check is the confinement: a symlinked directory in the target
    that resolves outside it is not a tree we let mark anything.

    #1839 (run-14 SEC-1486247143): the shape test is the same predicate the
    scan side uses (`venv_scope.has_venv_shape`), deliberately imported rather
    than restated. A bare `pyvenv.cfg` is ONE file the reviewed repository can
    commit, and on the strength of it this rule dropped every finding under the
    directory holding it -- `src/pyvenv.cfg` took `src/` out of the report at any
    depth, in both modes, silently. Tested last of the three: it is the only one
    that touches more than one path.
    """
    directory = os.path.join(root, *rel.split("/"))
    if not os.path.isfile(os.path.join(directory, _VENV_MARKER)):
        return False
    real = os.path.realpath(directory)
    if not (real == root or real.startswith(root + os.sep)):
        return False
    return has_venv_shape(directory)


def _virtualenv_ancestor(dirs, target_root, cache=None):
    """The nearest ancestor DIRECTORY of a finding that IS a virtualenv, or None.

    `dirs` is the finding's ancestor segments (no basename), so the marker is
    always `<ancestor>/pyvenv.cfg` -- a `pyvenv.cfg` planted anywhere else (a
    test fixture, say) marks its own directory and nothing above or beside it.
    A segment that could climb out of the root refuses before any stat. Lookups
    are memoized per directory for the whole ingest run: a venv holds thousands
    of files that would otherwise re-stat the same handful of directories. The
    ROOT's own resolution is memoized in the same cache (#1638 P09 F6) -- it was
    recomputed for every finding, and `realpath` is a syscall per path segment.

    #1839: returns the repo-relative PATH rather than a bool, because the drop is
    no longer silent and the disclosure has to say which directory did it -- the
    same reason `_vendored_segment` and `_venv_name_segment` return their
    segment. None, not False, when no ancestor qualifies.
    """
    cache = {} if cache is None else cache
    root = cache.get(_REAL_ROOT_KEY)
    if root is None:
        root = cache[_REAL_ROOT_KEY] = os.path.realpath(target_root)
    rel = ""
    for seg in dirs:
        if seg in ("", ".", ".."):
            return None
        rel = "%s/%s" % (rel, seg) if rel else seg
        hit = cache.get(rel)
        if hit is None:
            hit = cache[rel] = _has_venv_marker(root, rel)
        if hit:
            return rel
    return None


def _marker_venv_segment(fpath, target_root=None, cache=None):
    """The `pyvenv.cfg:<dir>` segment for the marker-confirmed virtualenv this
    finding sits under, or None -- the EVIDENCE half of the virtualenv rule
    (#1839, run-14 SEC-1486247143).

    #1638 P09 ruling D8 keeps the drop: a virtualenv is installed code, and
    run-13's 58 bandit findings from `.venv/` bought 46 of 128 advisor
    dispatches. What #1839 removes is its SILENCE. The marker is a file the
    reviewed repository can write, so #1740's ruling for a directory NAME --
    disclose the drop per segment and hand it back to a caller that must not
    lose it -- applies to it more strongly, not less: one committed
    `src/pyvenv.cfg` used to take every finding under `src/` out of the report
    and out of `security_gate --security redteam`'s reach, at any depth, with no
    number anywhere saying so.

    Needs *target_root*: without a tree to stat there is no marker to confirm,
    and the NAME rule (`_venv_name_segment`) is all there is -- which is the CI
    gate's case, where the tools directory is a bare temp dir of artifacts.
    """
    if not target_root:
        return None
    norm = str(fpath).replace(os.sep, "/").lstrip("/")
    rel = _virtualenv_ancestor(norm.split("/")[:-1], target_root, cache)
    return None if rel is None else MARKER_VENV_PREFIX + rel


def _target_root_for(tools_dir):
    """The scanned repo root implied by a tools directory, or None.

    Every ingest site points at `<target>/.panopticon/[runs/<tag>/]tools`, so
    the root is the parent of that `.panopticon`. Derived rather than demanded
    of each caller because the four ingest sites must resolve the SAME root for
    the same directory: phases/verify pins its ingest to synthesize's so the
    tool-verify queue and the report agree on every finding id, and a root that
    differed between them would split that identity. None when there is no
    `.panopticon` ancestor (the CI gate scans a temp dir) -- the name fallback
    alone decides then.

    The NEAREST `.panopticon` segment is the run's: a checkout that itself sits
    under a `.panopticon` path would otherwise resolve to the directory above
    that path and stat markers against the wrong tree.
    """
    parts = os.path.abspath(tools_dir).split(os.sep)
    if _ARTIFACT_DIR not in parts:
        return None
    cut = len(parts) - 1 - parts[::-1].index(_ARTIFACT_DIR)
    return os.sep.join(parts[:cut]) or os.sep


# #3771: what a location is written with when it is not a plain path in the tree.
# `%`, `?` and `#` are URI syntax, a backslash is a separator somewhere else (and how
# ingest spells an escaped control character), and a leading `name:` is a scheme or a
# drive. Each can make a location SPELL a directory the file is not in.
_NOT_PLAIN = re.compile(r"[%?#\\\x00-\x1f\x7f-\x9f]")
_SCHEME = re.compile(r"/*[A-Za-z][A-Za-z0-9+.\-]*:")


def _plain_path(fpath):
    """Whether `fpath` reads as the file it names: no `..` segment, no `%`, `?`, `#`,
    backslash or control character, no scheme (#3771).

    Every rule below, and the operator's globs, read `location.file` as text. The text
    is a scanner's, about a tree the target wrote: `#/tests/fixtures/Cargo.lock` and
    `tests/fixtures/../../Cargo.lock` both spell a fixture directory around a file that
    is not in one, and a HIGH finding there was dropped as `fixture-corpus`. A location
    that is not plain is suppressed and excluded by nothing: its finding is kept.

    A `.` segment, a doubled or leading slash and any other character are left alone.
    None of them moves a file out of the directory the path names, and scanners write
    `./vendor/lib.js`."""
    return not (_NOT_PLAIN.search(fpath) or _SCHEME.match(fpath)
                or ".." in fpath.split("/"))


# #3755: the directories whose contents are tests, by full path segment, exact and
# case-sensitive. The narrow list on purpose (coordinator, 2026-11-23): a wrong mark
# takes a finding OUT of the gate, which reads better than the truth. `testing` is
# often shipped library code and `specs` often holds API specifications, so neither is
# here; a file merely NAMED like a test (`test_x.py`, `x_test.go`) is not marked either.
TEST_DIRS = frozenset({"test", "tests", "spec", "__tests__", "e2e", "testdata",
                       "fixtures", "__fixtures__"})
# A requirements file that is only for development: by its own name, or `dev.txt` /
# `test.txt` in a directory named `requirements`.
_DEV_REQUIREMENTS = frozenset({"requirements-dev.txt", "dev-requirements.txt",
                               "requirements-test.txt", "test-requirements.txt"})
_DEV_REQUIREMENTS_IN_DIR = frozenset({"dev.txt", "test.txt"})


def _is_advisory(finding):
    """A dependency advisory: an advisory adapter's finding, or one of trivy's that
    names a package and a version (its secrets and misconfigurations do not)."""
    tool = evidence_mod.tool_name(finding)
    if tool in ADVISORY_ADAPTERS:
        return True
    return tool == "trivy" and first_party_advisory.advisory_package(finding) is not None


def _dev_only(rel):
    """Whether the manifest at root-relative `rel` is only for development, by its path:
    under a test directory, or a development requirements file."""
    *dirs, base = rel.split("/")
    return (any(segment in TEST_DIRS for segment in dirs) or base in _DEV_REQUIREMENTS
            or (base in _DEV_REQUIREMENTS_IN_DIR and dirs[-1:] == ["requirements"]))


def _path_context(finding, roots, target_root=None, closures=None, cache=None):
    """`evidence.PATH_CONTEXT_*` for one scanner finding, or None (#3755): decided from
    the path inside the review root. Nothing of the target is read but a requirements
    file's own include lines (below), and (#3788) the root npm lock, whose graph must
    prove the advisory's package is installed for development only."""
    fpath = str((finding.get("location") or {}).get("file") or "").replace(os.sep, "/")
    if not fpath or not _plain_path(fpath):
        return None                       # #3771: not a file in the tree, whatever it spells
    norm = fpath.lstrip("/")
    for root in roots:                    # a scanner that reported the host's own path
        if norm.startswith(root):
            norm = norm[len(root):]
            break
    *dirs, base = norm.split("/")
    in_tests = any(segment in TEST_DIRS for segment in dirs)
    if not _is_advisory(finding):
        return evidence_mod.PATH_CONTEXT_TEST if in_tests else None
    if not _dev_only(norm):
        # #3788: a shared lock, read for a dev-only package. Proved or not marked.
        if target_root and first_party_advisory.npm_dev_only(
                finding, target_root,
                cache if cache is not None else first_party_advisory.IngestCache()):
            return evidence_mod.PATH_CONTEXT_DEV_MANIFEST
        return None
    if base.endswith(".txt"):
        # A requirements file includes others (`-r`, `-c`), and the scanner labels every
        # finding with the one it was pointed at. EVERY file that produced the finding
        # must be dev-only (coordinator, 2026-11-23): `requirements-dev.txt` holding
        # `-r requirements-prod.txt` carries production's advisories. With no tree to
        # read, or a file that cannot be followed, nothing says which files they were.
        files = (pip_audit.requirement_files(os.path.join(target_root, *norm.split("/")),
                                             target_root, closures) if target_root else None)
        if files is None or not all(_dev_only(rel) for rel in files):
            return None
    return evidence_mod.PATH_CONTEXT_DEV_MANIFEST


def mark_path_context(findings, target_root=None, cache=None):
    """State, on each scanner finding, whether it sits in a test path or a dev-only
    manifest (#3755): `tool_evidence.path_context`.

    Whether a path is a test path is a fact. Each advisor used to decide it again
    ("or is it test scaffolding"), so one finding was confirmed in five runs and
    rejected in the sixth, and that verdict decided the gate. The controller states it
    here, once, for both synthesize passes and the driver's tool queue (they all ingest
    through this point, as #3593's first-party mark does), and `synth/verdicts` applies
    one rule to it.

    Not part of a finding's identity: fingerprints and reconciliation read other keys.
    A finding this cannot classify is left unmarked, which leaves it in the gate."""
    roots = []
    for resolve in (os.path.abspath, os.path.realpath):
        try:
            root = resolve(os.fspath(target_root)).replace(os.sep, "/").strip("/") + "/"
        except TypeError:                 # no root: paths are taken as they are
            target_root = None
            break
        if root != "/" and root not in roots:
            roots.append(root)
    closures: dict = {}                    # one walk per manifest, however many findings
    for finding in findings:
        try:
            context = _path_context(finding, roots, target_root, closures, cache)
        except Exception:  # noqa: BLE001 - classification fails closed: no mark
            continue
        if context is not None:
            marked = dict(evidence_mod._tool_evidence(finding))
            marked["path_context"] = context
            finding["tool_evidence"] = marked


# #3749: what osv-scanner reports as the version of a requirement that has none.
_NO_VERSION = "0.0.0"
# How many packages and advisory ids one manifest's row names before "+N more".
UNPINNED_NAMED = 20
_UNPINNED_TEXT_MAX = 200


def _without_unpinned(findings, target_root=None):
    """`(kept, rows)`: `findings` without the advisories osv-scanner matched against a
    version nobody has, and one row per manifest saying what was left out (#3749).

    osv-scanner gives a requirements-file entry with no `==` pin the version `0.0.0`,
    and every advisory whose range starts at zero then matches. Such a match is not a
    claim about the code: it is not a finding, it is never put to an advisor, and the
    report says it as coverage (`meta.coverage.tools_unpinned`). The 5.4 batch held
    135 of these rows, 120 rejected by the advisor and 15 left in reports.

    Only an osv-scanner PyPI row from a requirements-format (`.txt`) manifest at
    exactly that version, and only when the advisory's ranges for the package all end
    (`osv_scanner.every_range_ends`). An advisory with no fix, or a malicious-package
    record, is true of whatever version gets installed: it stays a finding, as does
    one whose ranges cannot be read. The adapter's `ranges_end` is taken off every
    finding here: it is this function's input and no part of the report.

    A row is also kept when the manifest, or a file it includes, really pins the
    package there (`==0.0.0` or `===0.0.0`). When the manifest cannot be read (no tree
    at hand, a missing or oversized file) the version is unknown: a real `==0.0.0`
    pin is rare, and an unknown version taken for a known one is the fault.

    Each row names at most `UNPINNED_NAMED` packages and ids, made inert and bounded
    (they are the scanner's text about the target), and counts the rest."""
    kept: list = []
    by_manifest: dict[str, tuple[set, list]] = {}
    pins: dict = {}
    for finding in findings:
        said = evidence_mod._tool_evidence(finding)
        ranges_end = said.get("ranges_end") is True
        if "ranges_end" in said:
            said = {key: value for key, value in said.items() if key != "ranges_end"}
            finding["tool_evidence"] = said
        manifest = str((finding.get("location") or {}).get("file") or "").replace(os.sep, "/")
        if not (evidence_mod.tool_name(finding) == "osv-scanner" and ranges_end
                and said.get("vulnerable_versions") == _NO_VERSION
                and said.get("ecosystem") == "PyPI" and manifest.endswith(".txt")
                and isinstance(said.get("package_name"), str)):
            kept.append(finding)
            continue
        if manifest not in pins:
            pins[manifest] = (pip_audit.requirement_pins(
                os.path.join(target_root, *manifest.lstrip("/").split("/")), target_root)
                if target_root and _plain_path(manifest) else None)
        if (pip_audit.pep503(said["package_name"]), _NO_VERSION) in (pins[manifest] or ()):
            kept.append(finding)
            continue
        packages, ids = by_manifest.setdefault(manifest, (set(), []))
        packages.add(said["package_name"])
        ids.append(str(said.get("rule_id") or ""))
    rows = []
    for manifest in sorted(by_manifest):
        packages, ids = by_manifest[manifest]
        named = sorted(packages)
        listed = sorted(set(ids) - {""})
        rows.append({
            "manifest": inert_text(manifest, limit=_UNPINNED_TEXT_MAX, mode="path"),
            "packages": [inert_text(name, limit=_UNPINNED_TEXT_MAX) for name in named[:UNPINNED_NAMED]],
            "packages_more": max(0, len(named) - UNPINNED_NAMED),
            "advisories": len(ids),
            "ids": [inert_text(one, limit=_UNPINNED_TEXT_MAX) for one in listed[:UNPINNED_NAMED]],
            "ids_more": max(0, len(listed) - UNPINNED_NAMED)})
    return kept, rows


def _run_artifact_segment(fpath):
    """The controlled suppression reason for a non-source artifact, or None.

    run_tools mounts the whole target read-only and the scanners walk ALL of it,
    while the agentic scan prunes these -- so the tool path re-finds what review
    never looks at. Three classes, all unconditional (unlike the fixture prune,
    which has an include_fixtures opt-in):

    - a NESTED CHECKOUT (`.worktrees/`) or the git dir -- run-9 E3.
    - `.panopticon/` -- panopticon's OWN artifact tree. run-10 D1: gitleaks
      flagged `private-key` inside
      `.panopticon/claude-redteam-repo-20260825-...-report-discarded.json`, i.e.
      THIS run re-found the rejected secret findings of a PREVIOUS run, and
      semgrep flagged the run's own `tools/gitleaks.sarif`. Every run left
      artifacts for the next run to re-adjudicate, so tool-axis noise compounded
      run over run instead of staying flat.
    - GENERATED bytecode (`__pycache__/`, `*.pyc`) at any depth -- a finding
      "in" compiled bytecode is unactionable and duplicates its own source file.

    #3269 G4 keeps both drops, but removes their silence: the returned reason is
    sent through the same `suppressed_out` channel as every other controlled
    source-scope rule. The report names the cost in both modes; unlike the
    other reasons, neither of these duplicate/non-source classes ever gates.
    """
    norm = str(fpath).replace(os.sep, "/").lstrip("/")
    parts = norm.split("/")
    dirs = parts[:-1]
    if parts[0] in _RUN_ARTIFACT_DIRS:
        return RUN_ARTIFACT_SEGMENT
    if (any(p in _GENERATED_DIRS for p in dirs)
            or norm.endswith(_GENERATED_SUFFIXES)):
        return GENERATED_BYTECODE_SEGMENT
    return None


def _is_run_artifact_path(fpath):
    """Compatibility predicate for callers that only need the body-drop fact."""
    return _run_artifact_segment(fpath) is not None


def _vendored_segment(fpath):
    """The `_VENDORED_DIRS` directory this finding sits under, or None (#1578).

    Third-party code the project ships but does not author: a finding there is
    not the project's to fix, and the dependency scanners (osv-scanner, trivy,
    bundler-audit) already cover that surface BY VERSION, which is the
    actionable form. #calibration-5 (solidus): eslint-security emitted 623
    messages and 592 of them (95%) were under `vendor/`, almost all one rule
    firing on bundled jQuery.

    Returning the SEGMENT rather than a bool is the whole of #1578's mechanics
    ruling. The match is on a conventional NAME, not on provenance -- no
    lockfile, no vendoring marker, no `.gitattributes linguist-vendored` -- so a
    file the target chose to put under a directory called `vendor` is dropped
    on that name alone. That is defensible only while an operator can SEE it
    happen, which means the name has to travel with the count: `{"vendor": 592}`
    in `meta.coverage.tools_suppressed` distinguishes a bundled library from an
    evasion, and an aggregate "excluded N finding(s)" never could.

    Matched as a full path SEGMENT and never as the basename, so `app/vendors/`,
    `vendor_test.rb` and a file literally named `vendor` are untouched.
    """
    norm = str(fpath).replace(os.sep, "/").lstrip("/")
    for seg in norm.split("/")[:-1]:
        if seg in _VENDORED_DIRS:
            return seg
    return None


def _venv_name_segment(fpath):
    """The `venv`/`.venv`/`site-packages` segment this finding sits under, or
    None (#1740) -- the NAME-ONLY half of the virtualenv rule.

    #1638 P09 ruling D8 keeps both halves, and they rest on different evidence.
    A `pyvenv.cfg` beside the tree is a fact about the tree
    (`_marker_venv_segment` -- disclosed too since #1839, under its own class,
    because the target writes that file). A directory merely
    NAMED `venv` is a convention -- exactly the evidence `_vendored_segment`
    matches on -- and #1578's ruling for that evidence is that the drop is
    disclosed per segment and handed back to any caller that must not lose it.
    Routing this rule into the silent predicate instead made `app/venv/x.py`
    the one place a payload passed a `--security redteam` gate outright while
    `app/vendor/x.rb` was re-admitted (run-14 ARC-F2A).

    Matched as a full path SEGMENT and never as the basename, so
    `src/venvutils.py`, `app/environments/` and a file named `venv` are
    untouched. Returns the SEGMENT, like `_vendored_segment`, because the
    disclosure has to say which name did it.
    """
    norm = str(fpath).replace(os.sep, "/").lstrip("/")
    for seg in norm.split("/")[:-1]:
        if seg in _VENV_NAME_SEGMENTS:
            return seg
    return None


def suppression_class(segment):
    """Which source-scope rule produced a `suppressed` segment.

    One definition, for the same reason `suppressed_counts` is one: the ingest
    stderr note and `security_gate`'s verdict line both group the tally by
    class, and an operator reading "3 suppressed" has to be able to tell a
    bundled library from bytecode, a run artifact, a directory someone named
    `venv`, or the project's own fixture corpus. Unknown segments read as
    vendored, the oldest class, so
    a future name added to `_VENDORED_DIRS` needs no change here. #1839 adds a
    fourth, `virtualenv-by-marker`, which is the SCAN's own skip rather than an
    ingest drop -- see `MARKER_VENV_SEGMENT`.
    """
    if segment in (RUN_ARTIFACT_SEGMENT, GENERATED_BYTECODE_SEGMENT):
        return segment
    if segment == FIXTURE_SEGMENT:
        return "fixture-corpus"
    if (segment == MARKER_VENV_SEGMENT                          # #1839
            or str(segment).startswith(MARKER_VENV_PREFIX)):
        return MARKER_VENV_SEGMENT
    if segment == NAME_VENV_SEGMENT:                            # #1839 round 1
        return NAME_VENV_SEGMENT
    if segment in _VENV_NAME_SEGMENTS:
        return "virtualenv-by-name"
    return "vendored"


# #1578 (SEC-G2B), owner ruling 2026-09-22 -- policy C. Both scanner-owned forms
# live in `sarif_utils`: SECRET_ADAPTERS for all-secret adapters (parse floor HIGH)
# and #3361's SECRET_KIND for credential results from mixed adapters such as Trivy.
# This module imports that owner. CWE fallbacks are provenance-free: CWE-798,
# CWE-259, CWE-321, and CWE-522.
SECRET_CWES = frozenset({"CWE-798", "CWE-259", "CWE-321", "CWE-522"})


def _rule_id(finding):
    """The finding's scanner rule as a STRING -- all `_cwe_tags` needs (#2366).

    `evidence.tool_rule_id` answers for any shape of the two fields it reads
    (#2359 / #2372: `tool_evidence` and `provenance` go through accessors that
    answer `{}` for a non-dict). But it returns the rule UNCONVERTED, and
    `CWE_TAG.finditer` takes only a string; an empty or absent rule is `""`.
    """
    return str(evidence_mod.tool_rule_id(finding) or "")


def _cwe_tags(finding):
    """Every CWE this finding carries, from both places an adapter puts one.

    `citations.cwe` is where `sarif_utils.sarif_to_findings` files the tags it
    scraped off the rule -- including, since fix round 1, gosec's
    `relationships` channel; the dependency adapters cite nothing and carry the
    rule in `tool_evidence.rule_id` (`evidence.tool_rule_id`), where a rule
    named for its CWE is the only tag there is.

    BOTH shapes of `citations.cwe` are read (review I2). `report-schema.json`
    pins the item as `anyOf: [string, object]`, `citations.enrich_citations`
    rewrites the list into `{"id", "name", "verified"}` objects on the way to
    the report, and both renderers already handle either. The gated-suppressed
    set bypasses enrichment today, so only the string shape is reachable -- and
    that is exactly the hazard: reading one shape is a security rule that turns
    itself off, silently, the day someone routes that set through enrichment.
    """
    cites = finding.get("citations")
    raw = cites.get("cwe") if isinstance(cites, dict) else None
    tags = []
    for entry in (raw if isinstance(raw, list) else []):
        ident = entry.get("id") if isinstance(entry, dict) else entry
        if isinstance(ident, str):
            tags.append(ident.upper())
    tags.extend(m.group(1).upper() for m in CWE_TAG.finditer(_rule_id(finding)))
    return tags


def secret_class(finding):
    """A secret adapter/kind or credential CWE: policy C and the cap exemption."""
    tool_evidence = finding.get("tool_evidence")
    kind = tool_evidence.get("kind") if isinstance(tool_evidence, dict) else None
    return (evidence_mod.tool_name(finding) in SECRET_ADAPTERS
            or kind == SECRET_KIND
            or any(tag in SECRET_CWES for tag in _cwe_tags(finding)))


def gates_when_suppressed(finding):
    """Does this source-scope-suppressed finding gate under redteam?

    #1578 owner ruling 2026-09-22, policy C, and the ONE definition of it: the
    driver's own report gate (`synth/verdicts`) and the CI gate
    (`security_gate.evaluate`) both ask this question, and two answers to it is
    a merge that blocks in CI and passes in the report, or the reverse.

    WHY C. Bundled-library lint noise must not drive a merge gate -- the
    exclusion exists because of it (calibration-5/solidus: 592 of
    eslint-security's 623 messages were one rule firing on jQuery under
    `vendor/`), and gating the whole suppressed set on severity alone (option
    B) hard-FAILed a vendor-heavy tree on unverified scanner output. A planted
    payload or a committed secret under `vendor/` still must gate, which is the
    defect #1578 is about. So: a CRITICAL of any provenance, or a secret-class
    finding -- from an all-secret adapter (`SECRET_ADAPTERS`), a mixed adapter's
    per-finding `SECRET_KIND`, or a credential CWE (`SECRET_CWES`) -- and nothing
    else. Option A (send the suppressed set through tool-verify) was rejected.

    #3269 G4's two disclosure-only reasons are the exception: `.panopticon` is
    prior output (#3271 halts on planted/tracked output); `.git` and `.worktrees`
    duplicate non-source state; and bytecode duplicates source. They remain
    disclosed in redteam but never gate, regardless of severity or provenance.

    Severity is compared EXACTLY, not case-folded (fix round 1, review M5).
    `security_gate` tests `severity in GATE_SEVERITIES` case-sensitively, and a
    predicate looser than the gate it feeds is answering a different question
    -- a lower-case `"critical"` admitted here and dropped there is precisely
    the divergence one predicate exists to prevent. Both ingest paths emit
    upper case (`LEVEL_TO_SEV`, `tools.base.normalize_severity`, and
    `findings.normalize_finding` on the driver side).

    Total on a malformed row rather than raising: the finding was built from
    scanner output about the reviewed tree, and a gate is not the place to
    discover that. The shared rule-id helper answers for any shape of the two
    fields it reads (#2359, #2372); `_rule_id` only makes that answer a string
    for the CWE regex. A row this cannot read does not gate -- the report
    still discloses it in `meta.coverage.tools_suppressed`.
    """
    if not isinstance(finding, dict):
        return False
    if finding.get("suppressed") in (RUN_ARTIFACT_SEGMENT,
                                      GENERATED_BYTECODE_SEGMENT):
        return False
    return finding.get("severity") == "CRITICAL" or secret_class(finding)


def _filter_parsed_findings(parsed, include_fixtures, exclude_globs,
                            target_root=None, venv_cache=None,
                            suppressed_out=None, excluded_out=None):
    """Split one adapter parse into (kept, policy-excluded, suppressed tally).

    #1578: a vendored drop is no longer anonymous. Each one is counted against
    the segment that caused it, and when `suppressed_out` is a list the finding
    itself is appended to it carrying a `suppressed` key naming that segment --
    which is how `security_gate` gets its findings back under redteam without
    the report having to publish them.

    #1740: the SAME channel carries every drop whose whole justification is a
    directory NAME: a name-only virtualenv
    (`_venv_name_segment`) and the fixture corpus (`_is_fixture_path`, under
    the reserved `FIXTURE_SEGMENT` pseudo-segment) join `_vendored_segment`.
    #3269 G4 adds run artifacts and generated bytecode under stable reason
    tokens. What stays outside is operator POLICY, `exclude_globs` (`gl`), which
    the gate must not overturn. That is why the glob is tested BEFORE every
    controlled suppression rule: a path matching both must remain the
    operator's exclusion rather than being handed back to a redteam gate.

    TWO drop buckets, and every dropped finding lands in exactly one: `gl` or
    one segment of `suppressed`. `len(suppressed_out)` therefore equals
    `sum(suppressed.values())`, which is what keeps the stderr note, the
    report's `meta.coverage.tools_suppressed` and the gate's own line from
    counting the same finding twice or not at all.
    """
    kept, gl_count = [], 0
    suppressed: dict[str, int] = {}
    for f in parsed:
        # #run7 QAL-D1A: normalize os.sep -> "/" before matching, mirroring
        # run_tools._is_excluded, so an exclude_glob behaves identically on both
        # the ingest and the scan path (a no-op on POSIX; correct on Windows).
        fpath = str((f.get("location") or {}).get("file", "")).replace(os.sep, "/")
        if not _plain_path(fpath):                                  # #3771
            kept.append(f)
            continue
        # #1740 fix round 2: gitignore semantics, through the translator
        # `discovery` compiles the SAME committed `exclude_paths:` lines with
        # -- `fnmatch` here made one committed line mean two different scopes.
        glob_hit = groups_schema.matched_glob(fpath, exclude_globs, "ingest")
        if glob_hit is not None:
            gl_count += 1                                           # operator policy
            if excluded_out is not None:
                # #1740 fix round 1 (ruling 3): the gate line has to be able to
                # say what the operator's own globs took off it. Rows, not a
                # count, for the same reason `suppressed_out` is rows: the glob
                # that matched is the part an operator needs to see.
                item = dict(f)
                item["excluded"] = glob_hit
                excluded_out.append(item)
            continue
        segment = _run_artifact_segment(fpath)                      # #3269 G4
        if segment is None:
            segment = _vendored_segment(fpath)                      # #1578
        if segment is None:
            # #1839: the EVIDENCE half first -- a `.venv/` with a marker behind
            # it is marker-confirmed, and reporting it under the weaker NAME
            # rule would understate what is known about the tree. Both rules are
            # the same disclosed channel and the same re-admission predicate, so
            # only the class an operator reads changes. AFTER the glob above:
            # a path the operator scoped out must be counted as their exclusion,
            # or redteam would hand the gate back the finding they scoped out of
            # it (#1740 fix round 1, ruling 3 -- which now covers this rule too,
            # because this drop became re-admittable).
            segment = _marker_venv_segment(fpath, target_root, venv_cache)
        if segment is None:
            segment = _venv_name_segment(fpath)                     # #1740
        if segment is None and not include_fixtures and _is_fixture_path(fpath):
            segment = FIXTURE_SEGMENT                               # #1740
        if segment is None:
            kept.append(f)
            continue
        suppressed[segment] = suppressed.get(segment, 0) + 1
        if suppressed_out is not None:
            item = dict(f)
            item["suppressed"] = segment
            suppressed_out.append(item)
    return kept, gl_count, suppressed


def network_exclusions(manifest):
    """Adapters refused safe egress, distinct from an operator's scope choice."""
    from scripts.tools import egress
    network = manifest.get("network") if isinstance(manifest, dict) else None
    if not isinstance(network, dict):
        return {}
    return {name: posture for name, posture in network.items()
            if isinstance(name, str) and isinstance(posture, str)
            and posture.startswith(egress.EXCLUDED_PREFIX)}


def lost_required_coverage(manifest, dispositions):
    """Scanners that did not deliver usable coverage, with reasons: the selected
    ones, and any other whose capture was read and could not be used.

    Returns an ordered ``{tool: {"kind": "absent"|"unusable", "reason": str}}``:
    the selected scanners in the manifest's own order, then the others by name.
    This is the single definition of
    "required coverage we did not get", shared by the CI gate
    (`security_gate.evaluate`) and the report's tool axis -- #1512 existed
    because those two had separate answers and the report's was derived from the
    manifest alone, so a scanner that wrote unparseable bytes still certified.

    - `absent`   -- named in the manifest's `missing`, or selected with no
                    disposition at all (an inconsistent manifest claiming
                    production that ingestion never saw).
    - `unusable` -- output exists but ingestion could not use it: malformed,
                    truncated, oversized, unreadable, or no registered adapter.

    Operator scope exclusions are never required. An adapter excluded because
    safe egress was unavailable is lost coverage and is named as `network`.
    `empty` is completed coverage -- a scanner that ran and found nothing is the
    outcome the pipeline hopes for. `noscan` is deliberately NOT lost coverage
    either: #1335 judged it separately as a no-surface disclosure
    (`produced_noscan`, non-gating), and folding it in here would silently
    re-gate it.

    A capture that was read and could not be used is `unusable` whoever selected
    its scanner (#3842): one from a scanner the manifest lists as out of scope, or
    does not list at all. The runner writes no capture for such a scanner, so the
    manifest and the capture disagree, and what the capture held is lost. This
    cost nothing while a capture that was unreadable in part still gave up its
    readable findings. Since #3842 it gives up none, and a capture holding a
    CRITICAL beside one unreadable result left a clean, certified scan.
    """
    missing = set(manifest.get("missing") or [])
    lost = {}
    for name in manifest.get("selected") or []:
        if not isinstance(name, str):
            continue
        disposition = dispositions.get(name) if dispositions else None
        if name in missing or disposition is None:
            lost[name] = {"kind": "absent", "reason": "no output"}
        elif disposition.get("status") == "failed":
            lost[name] = {"kind": "unusable",
                          "reason": disposition.get("reason") or "failed"}
    for name in sorted(dispositions or {}):
        disposition = dispositions[name]
        # A registered adapter's: a file with no adapter is not scanner output.
        if (name not in lost and name in ADAPTERS and isinstance(disposition, dict)
                and disposition.get("status") == "failed"):
            lost[name] = {"kind": "unusable",
                          "reason": disposition.get("reason") or "failed"}
    lost.update({name: {"kind": "network", "reason": reason}
                 for name, reason in network_exclusions(manifest).items()})
    return lost


def _scanned_files(raw):
    """The scanned-file count run_tools recorded on the artifact, or None.

    #1335: `runs[0].properties.panopticon_scanned_files` is stamped at capture
    time from a scanner's own stderr (semgrep today). None means the artifact
    makes no claim -- an older run, a tool with no such signal, or stderr that
    did not match. Only an explicit 0 is evidence of a no-op.
    """
    try:
        props = json.loads(raw)["runs"][0]["properties"]
        count = props["panopticon_scanned_files"]
    except (ValueError, KeyError, IndexError, TypeError):
        return None
    return count if isinstance(count, int) and not isinstance(count, bool) else None


# #1236 (OPS-D1B): no adapter capped its own result list. Filed against
# bundler-audit's advisory loop, but the class is generic and THIS is where
# every adapter's parse() is called, so the bound lives here once instead of
# once per adapter. 5,000 is above the measured expanded Semgrep self-scan
# (2,274 findings at #2109) while retaining a finite bound for pathological
# lockfiles and rule loops.
MAX_ADAPTER_FINDINGS = 5000

_SEVERITY_RANK = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}


def _cap_findings(parsed, tool):
    """Bound one adapter's POST-FILTER yield, keeping the most severe.
    Returns (kept, dropped).

    #1741: the caller runs this AFTER `_filter_parsed_findings`, not before --
    *parsed* here is already the exclusion-filtered list, so a flood of
    findings under a fixture/vendored/run-artifact/exclude-glob path can no
    longer spend the cap's slots and evict real project findings; an excluded
    finding is counted as excluded, never as capped.

    Severity-ordered rather than first-N: dropping a CRITICAL to keep a page of
    notes would be worse than not capping. The sort is stable, so within a
    severity the adapter's own order survives.
    """
    if len(parsed) <= MAX_ADAPTER_FINDINGS:
        return parsed, 0
    ordered = sorted(parsed, key=lambda f: _SEVERITY_RANK.get(
        str(f.get("severity", "INFO")).upper(), len(_SEVERITY_RANK)))
    dropped = len(parsed) - MAX_ADAPTER_FINDINGS
    print("ingest note %s: kept %d of %d findings after exclusions "
          "(cap %d), dropped %d (OPS-D1B #1236, #1741)"
          % (tool, MAX_ADAPTER_FINDINGS, len(parsed), MAX_ADAPTER_FINDINGS,
             dropped), file=sys.stderr)
    return ordered[:MAX_ADAPTER_FINDINGS], dropped


def ingest_dir_detailed(tools_dir, group, exclude_globs=None, include_fixtures=False,
                        target_root=None, suppressed_out=None, excluded_out=None,
                        security_mode="standard", allowed_outputs=None,
                        unbound_out=None, listing=None):
    """Ingest raw tool-output files and report each adapter's disposition.

    Returns (findings, dispositions). dispositions maps each output file's
    adapter name (its filename stem) to {"status": ok|empty|noscan|failed,
    "findings": int} plus a "reason" when failed and optional "file_coverage"
    facts. ok/empty describes usable output, not complete per-file coverage;
    file_coverage.status=partial discloses gaps without discarding findings.
    The legacy parse_with_coverage hook still makes its nonempty reason a
    whole-tool failure; parse_with_file_coverage returns (findings, facts).
    Facts that carry `COVERAGE_LOST` (#3842) make the same failure of their
    reason: the scanner is `failed` and the findings the capture holds are kept.
    An adapter with a `capture_problem(raw)` (#3862) is asked about the capture
    AS WRITTEN, before any prefix is left off it; a reason it returns fails the
    capture, which is then not parsed.
    This is the single
    authoritative walk — a file's disposition reflects exactly what parsing
    saw, so nothing downstream can classify it differently. `findings` is the
    adapter's raw yield BEFORE fixture exclusion, so an adapter whose findings
    were all fixture-noise still reads as having run (status/findings from the
    raw parse; only `out` is filtered).

    Fixture prune (default): unless *include_fixtures* is True, findings whose
    location.file lives under a test-fixture corpus dir (``_is_fixture_path``)
    are dropped — the tool-path equivalent of the agentic review-path prune
    (#434). The tool scanners (osv-scanner, trivy) walk the whole repo and
    report the intentionally-vulnerable fixtures under tests/fixtures/, which
    would otherwise dominate a self-scan. #1055: the prune is keyed on the
    explicit include_fixtures flag alone — redteam no longer auto-keeps fixture
    TOOL findings (that only re-adjudicated designed-vulnerable scaffolding);
    pass include_fixtures=True to opt in. Fixture CONTENT review is independent
    of this flag (it is governed by the config's routing on the review path).
    #1740: the prune is a DIRECTORY-NAME rule like the two below it, so its
    drops travel `suppressed_out` under the `FIXTURE_SEGMENT` pseudo-segment.
    They stay out of `findings` exactly as before; what changed is that a
    caller which may not lose a finding to a directory name can now ask for
    them, the same way it asks for the vendored ones.

    exclude_globs (F-CAL-2): additional gitignore-flavored path globs matched
    against each finding's location.file -- compiled by the same translator
    discovery reads `exclude_paths:` with (#1740 fix round 2), so `*` stays
    inside a segment, `**` crosses, and a trailing `/` claims a subtree;
    matches are dropped too. Both filters share one
    aggregate stderr note. #1740 fix round 1: `excluded_out`, when a list, is
    filled with those drops, each carrying an `excluded` key naming the GLOB
    that matched -- so a caller can say how much of its own policy applied.
    They are never gated: an `--exclude` glob is a decision the operator made
    about this run, and no security mode overturns it.

    suppressed_out (#1578, widened by #1740 and #3269 G4): an optional list
    every controlled source-scope drop is appended to, each carrying a
    `suppressed` key naming the reason -- a vendored or virtualenv segment,
    `FIXTURE_SEGMENT`, `RUN_ARTIFACT_SEGMENT`, or
    `GENERATED_BYTECODE_SEGMENT`. The returned `findings` never contain them --
    the report-side suppression is what makes tool output usable, and 95% of
    run-12's tool noise was `vendor/`. A caller that must not lose a finding to
    a controlled source-scope rule asks for them here, then
    `gates_when_suppressed` applies the shared redteam policy (including #3269
    G4's two disclosure-only exceptions). Only drops the OPERATOR asked for
    (`exclude_globs`) stay outside this list: that policy is not ours to overturn.

    target_root (#1638 P09): the scanned repo, against which a finding's
    ancestor directories are checked for a `pyvenv.cfg` virtualenv marker. It
    defaults to the root the tools directory itself implies, so every ingest
    site answers identically for the same directory whether or not it passed
    one; a caller that holds the root (the driver's phases do) passes it.

    security_mode (#1839, run-14 SEC-284952751): whether an INLINE suppression
    comment the scanned tree's own source carries is honoured HERE -- which is
    the only place it can be, because the pinned scanners report a suppressed
    result either way (semgrep marks it `suppressions: [{"kind": "inSource"}]`
    with and without `--disable-nosem`). Under `"standard"` -- the default, an
    operator scanning their own repository; this repository's own CI scans in
    `redteam` -- such a result is dropped as that operator's own reviewed
    in-diff decision, and `dispositions[tool]`
    carries `suppressed_in_source: N` so the drop is disclosed per tool rather
    than read as a cleaner scan; under `"redteam"` the tree is untrusted and
    those results are ordinary findings. The policy reaches each adapter's
    `parse` through `tools.base.ingest_policy_cv`, for the same reason
    `target_root_cv` exists: `parse(raw, group)` has nowhere else to take it.
    """
    out = []
    dispositions = {}
    root = target_root or _target_root_for(tools_dir)
    venv_cache: dict[str, bool] = {}   # per-run memo of the pyvenv.cfg lookups
    cargo_advisory_cache = first_party_advisory.IngestCache()
    gl_excluded = 0   # dropped by an explicit exclude_glob (operator policy)
    suppressed: dict[str, int] = {}   # {reason: count} controlled body drops
    paths = _output_files(tools_dir, allowed_outputs=allowed_outputs,
                          unbound_out=unbound_out, listing=listing)
    # #3780: the captures each adapter has. More than one is settled after the loop.
    captures: dict[str, list[str]] = {}
    for path in paths:
        captures.setdefault(os.path.splitext(os.path.basename(path))[0], []).append(
            os.path.basename(path))
    parsed_count: dict[str, int] = {}
    for path in paths:
        tool = os.path.splitext(os.path.basename(path))[0]
        adapter = ADAPTERS.get(tool)
        if adapter is None:
            print("ingest skip %s: no adapter registered" % path, file=sys.stderr)
            dispositions[tool] = {"status": "failed", "findings": 0,
                                  "reason": "no registered adapter"}
            continue
        try:
            # #run7 OPS-D1A: bound the read. This is a general entry point that
            # can be pointed at an arbitrary directory; the capped-writer feeds it
            # normally, but an oversized (or maliciously large) *.sarif/*.json
            # would otherwise be slurped whole into memory. Read one byte past the
            # cap to detect the overflow, then fail-closed on that file.
            #
            # #3854: and only a regular file is read. `open()` came before the cap,
            # and on a FIFO with no writer it never returns: one planted capture
            # stalled standalone synthesis with no outcome at all. The capture is
            # opened without blocking and through no link, and the open descriptor
            # is checked before a byte is read (`safe_write.read_regular_bytes`,
            # which also reads one byte past the cap and refuses what has it).
            raw = safe_write.read_regular_bytes(path, MAX_TOOL_OUTPUT_BYTES)
        except safe_write.ReadLimitExceeded:
            print("ingest skip %s: output exceeds the %d-byte cap"
                  % (path, MAX_TOOL_OUTPUT_BYTES), file=sys.stderr)
            dispositions[tool] = {"status": "failed", "findings": 0,
                                  "reason": "oversize: exceeds %d-byte cap"
                                  % MAX_TOOL_OUTPUT_BYTES}
            continue
        except OSError as e:
            if isinstance(e, safe_write.NonRegularFileError) or e.errno == errno.ELOOP:
                # A FIFO, a directory, a device or a socket by its descriptor; a
                # symbolic link by the open itself (ELOOP under O_NOFOLLOW).
                print("ingest skip %s: %s" % (path, NOT_A_REGULAR_FILE), file=sys.stderr)
                dispositions[tool] = {"status": "failed", "findings": 0,
                                      "reason": NOT_A_REGULAR_FILE}
                continue
            print("ingest skip %s: %s" % (path, redact.redact_before_cut(str(e))),
                  file=sys.stderr)
            dispositions[tool] = {"status": "failed", "findings": 0,
                                  "reason": "unparseable: %s" % _reason_line(e)}
            continue
        if not raw.strip():
            print("ingest skip %s: empty output file" % path, file=sys.stderr)
            dispositions[tool] = {"status": "failed", "findings": 0,
                                  "reason": "empty output file"}
            continue
        # Some tools decorate stdout around the JSON payload (calibration
        # 2026-08-03: bandit's progress bar corrupted its SARIF; pip-audit's
        # spinner). `json_payload` leaves off what stands before the first JSON
        # start token (object OR array; eslint emits a top-level array) and the
        # ANSI codes OUTSIDE JSON strings, so a cosmetic prefix never discards
        # real findings. #3852: it never changes a string. The codes used to be
        # stripped everywhere, here and again in `parse_json_bytes`, and a
        # string that held ESC before a redaction mask read as no mask at all.
        # A capture with a code inside a string now fails in its adapter.
        # #3862: before anything is left off, the adapter is asked about the capture
        # AS WRITTEN. What stands before the first bracket never reaches its parser,
        # and for one scanner that prefix can be a whole report of its own
        # (bundler-audit's text form, then `{"results": []}`: a clean scan). The reason
        # is the adapter's own fixed text; it repeats nothing from the capture.
        as_written = getattr(adapter, "capture_problem", None)
        problem = as_written(raw) if as_written is not None else None
        if problem:
            print("ingest error %s: %s" % (path, problem), file=sys.stderr)
            dispositions[tool] = {"status": "failed", "findings": 0,
                                  "reason": "unparseable: %s" % problem}
            continue
        # #3908: all of the above is the reading of a JSON capture. An adapter that
        # says its capture is something else (`capture_format`; SpotBugs' XML) gets
        # it as written: a `[` in an XML attribute is no payload's start.
        if reads_json(adapter):
            payload = json_payload(raw)
            if len(payload) != len(raw):
                print("ingest note %s: left off %d bytes of non-JSON prefix or escape codes"
                      % (path, len(raw) - len(payload)), file=sys.stderr)
            raw = payload
        # #1649: name the tree this parse is about. `invoke` ran in another
        # process (the tools container), so an adapter whose finding location
        # depends on WHICH manifest it audited resolves that here instead --
        # against the root this function already holds.
        token = target_root_cv.set(root)
        # #1839: name this run's suppression policy for the same parse. The
        # list travels back out filled with the rule ids the mode dropped.
        policy: dict = {"security_mode": security_mode,
                        "suppressed_in_source": []}
        policy_token = ingest_policy_cv.set(policy)
        try:
            file_coverage = None
            file_hook = getattr(adapter, "parse_with_file_coverage", None)
            hook = getattr(adapter, "parse_with_coverage", None)
            parsed, coverage_reason = (hook(raw, group) if hook is not None
                                       else ([], None))
            if file_hook is not None:
                parsed, file_coverage = file_hook(raw, group)
            elif hook is None:
                parsed = adapter.parse(raw, group)
        except Exception as e:  # noqa: BLE001 - tolerant by design
            # A parser's error can quote the scanner output it could not read.
            print("ingest error %s: %s" % (path, redact.redact_before_cut(str(e))),
                  file=sys.stderr)
            dispositions[tool] = {"status": "failed", "findings": 0,
                                  "reason": "unparseable: %s" % _reason_line(e)}
            continue
        finally:
            target_root_cv.reset(token)
            ingest_policy_cv.reset(policy_token)
        # #3593: before any finding can enter either synthesize pass, distinguish
        # an advisory against a sourceless Cargo workspace/path package (#3623: or
        # a linked npm workspace/local package, or a local-path Python package) whose
        # exact identity also has one in-tree publishable manifest from an
        # ordinary registry dependency. Both the driver's recomputed tool queue
        # and synthesis ingest through this one point, so the marker and the
        # resulting queue exemption cannot drift between them.
        prior_budget_exhaustions = cargo_advisory_cache.budget_exhaustion_count
        prior_unstable_denials = cargo_advisory_cache.unstable_denials
        first_party_advisory.mark(parsed, root, cargo_advisory_cache)
        unstable_denials = cargo_advisory_cache.unstable_denials - prior_unstable_denials
        mark_path_context(parsed, root, cargo_advisory_cache)        # #3755, #3788
        budget_exhaustions = (
            cargo_advisory_cache.budget_exhaustion_count
            - prior_budget_exhaustions
        )
        raw_count = len(parsed)
        parsed_count[tool] = parsed_count.get(tool, 0) + raw_count
        scanned = _scanned_files(raw)
        # #1741: filter BEFORE capping. `_cap_findings` used to run first, so a
        # flood of findings planted under a path the filter would have dropped
        # anyway (fixture corpus, vendored, run-artifact/venv, an exclude_glob)
        # could win the cap's top slots by severity and evict real,
        # lower-severity project findings that never even reached the filter —
        # gone, and never counted as excluded either. Filtering the raw parse
        # first means only in-scope findings ever compete for the cap.
        parsed, gl_cnt, sup_cnt = _filter_parsed_findings(
            parsed, include_fixtures, exclude_globs, root, venv_cache,
            suppressed_out, excluded_out)
        gl_excluded += gl_cnt
        for seg, n in sup_cnt.items():
            suppressed[seg] = suppressed.get(seg, 0) + n
        # #3749: after the operator's exclusions and the source-scope rules, so a
        # manifest they scoped out is counted as theirs and not disclosed twice.
        parsed, unpinned = _without_unpinned(parsed, root)
        parsed, truncated = _cap_findings(parsed, tool)
        out.extend(parsed)
        if raw_count:
            status, reason = "ok", None
        elif scanned == 0:
            # #1335: no findings AND a run-time witness that nothing was scanned.
            # "empty" would credit coverage this adapter never provided.
            status, reason = "noscan", "scanned 0 files"
        else:
            status, reason = "empty", None
        if coverage_reason:
            status, reason = "failed", coverage_reason
        if isinstance(file_coverage, dict) and file_coverage.get(COVERAGE_LOST):
            # #3842 (gate run 2): the adapter says output was dropped before this
            # capture was written (Semgrep's Dockerfile-only pass, not folded in).
            # That is not a file gap, which leaves the scan usable and is disclosed
            # as partial. What was dropped may have held findings, so the scanner
            # did not deliver its coverage: `failed`, the capture's findings kept,
            # as the hook's reason above has it.
            status, reason = "failed", file_coverage[COVERAGE_LOST]
        dispositions[tool] = {"status": status, "findings": raw_count}
        if budget_exhaustions:
            dispositions[tool]["advisory_manifest_budget_exhausted"] = (
                budget_exhaustions)
        if unstable_denials:
            # #3765: this tool's advisories whose lock, or a manifest consulted for
            # their package, could not be read stably. Counted here, before
            # exclusions, suppression and the cap, and per advisory, so a second tool
            # at the same lock says so too. What happened to the file, not why the
            # advisory stayed.
            dispositions[tool]["advisory_manifest_changed_during_read"] = unstable_denials
        if policy["suppressed_in_source"]:
            # #1839: what this mode honoured, per tool. Absent means nothing
            # was suppressed in the tree's own source -- deliberately not the
            # same claim as `0`, which no row ever carries.
            dispositions[tool]["suppressed_in_source"] = len(
                policy["suppressed_in_source"])
        if file_coverage is not None:
            dispositions[tool]["file_coverage"] = file_coverage
        if unpinned:
            dispositions[tool]["unpinned"] = unpinned               # #3749
        if truncated:
            # Disclosed, never silent: `findings` stays the RAW count, so a
            # report reads "N seen, M dropped" rather than looking like a
            # smaller clean scan (#1236). #1741: `truncated` now counts what
            # the cap dropped AFTER exclusions -- a finding the filter would
            # have dropped anyway is never counted here, it is counted in the
            # "ingest: excluded ..." line below instead.
            dispositions[tool]["truncated"] = truncated
        if reason:
            dispositions[tool]["reason"] = reason
    # #3780: `dispositions` is keyed by the capture's stem, so with `bandit.json` and
    # `bandit.sarif` both present the file read last decided the adapter's record, and
    # a clean capture overwrote a failed one. The runner writes one output per adapter:
    # a second capture is not this run's, and which one is the scan cannot be told. The
    # adapter failed, whatever each file holds and whatever order they were listed in.
    # The findings of every capture that parsed are already in `out`.
    for tool, names in captures.items():
        if len(names) > 1:
            reason = _MORE_THAN_ONE_CAPTURE % _capture_names(names)
            print("ingest: %s: %s" % (inert_text(tool), reason), file=sys.stderr)
            dispositions[tool] = {"status": "failed", "findings": parsed_count.get(tool, 0),
                                  "reason": reason}
    sup_total = sum(suppressed.values())
    if gl_excluded or sup_total:
        reasons = []
        # #1578: named per segment with its count, not folded into the
        # aggregate above. This line is the stderr half of the SUM of
        # `meta.coverage.tools_suppressed` and `tools_suppressed_gated`
        # (#1701 splits the tally by what the gate counted); all exist so an
        # operator can tell a bundled library from a payload parked under
        # `vendor/`. Grouped by CLASS because #1740/#1839/#3269 G4 widened the
        # tally and "suppressed" alone no longer says which rule fired.
        reasons.extend(_suppression_reasons(suppressed))
        if gl_excluded:
            reasons.append("exclude globs: " + ", ".join(exclude_globs))
        print("ingest: excluded %d finding(s) (%s)"
              % (gl_excluded + sup_total,
                 "; ".join(reasons)), file=sys.stderr)
    return out, dispositions


_SUPPRESSION_REASON = {
    RUN_ARTIFACT_SEGMENT: "run artifacts (%s)",
    GENERATED_BYTECODE_SEGMENT: "generated bytecode (%s)",
    "vendored": "vendored dependencies (%s)",
    "virtualenv-by-name": "virtualenvs matched by name alone (%s)",
    MARKER_VENV_SEGMENT: "virtualenvs confirmed by a pyvenv.cfg marker (%s)",
    "fixture-corpus": "test-fixture corpus: %s",
}


def _suppression_reasons(counts):
    """The stderr reason strings for a `{segment: count}` tally, one per class
    that actually fired, in `SUPPRESSION_CLASSES` order (#1740)."""
    by_class: dict[str, list[str]] = {}
    for segment in sorted(counts):
        by_class.setdefault(suppression_class(segment), []).append(
            str(counts[segment]) if segment == FIXTURE_SEGMENT
            else "%s: %d" % (segment, counts[segment]))
    return [_SUPPRESSION_REASON[cls] % ", ".join(by_class[cls])
            for cls in SUPPRESSION_CLASSES if cls in by_class]


# Which reserved scan-skip segment a manifest row's `reason` belongs to. A
# `pyvenv.cfg-without-shape` row is in neither: it is not a virtualenv, and
# `partition_venv_dirs` never skips it (#1839).
_SCAN_SKIP_REASONS = {_VENV_MARKER: MARKER_VENV_SEGMENT, "name": NAME_VENV_SEGMENT}


def scan_skipped_venvs(manifest):
    """The virtualenv directories THIS RUN'S SCAN was told to skip, as
    `{reserved segment: [directory, ...]}` (#1839, run-14 SEC-1486247143).

    `venv_scope.partition_venv_dirs` hands semgrep, trivy and bandit an exclusion
    for a `pyvenv.cfg`-confirmed directory AND for a `venv`/`.venv` name under
    `--security standard` -- the #1638 P09 walk saving -- and the scanners then
    report nothing from either, so there is no finding for `suppressed_counts` to
    count and no other artifact that says the tree left the scan. These rows are
    that disclosure's only source, which is why both kinds are read back here
    (review round 1 I4: the name-only half was the cheapest lever and the last
    silent one). A row the scan did NOT skip is not a loss, and a
    `pyvenv.cfg-without-shape` row is not a virtualenv at all.

    The manifest is written into the reviewed tree, so every row is a
    target-carried input: a malformed one costs the row, never the gate, and a
    name is deduplicated, then sorted, then CUT to `SCAN_SKIP_NAME_MAX` with a
    visible marker -- in that order, so the count of directories stays exact.
    """
    rows = manifest.get("excluded_dirs") if isinstance(manifest, dict) else None
    out: dict[str, list[str]] = {}
    for row in rows if isinstance(rows, list) else ():
        if not isinstance(row, dict) or not row.get("skipped"):
            continue
        reason = row.get("reason")
        segment = _SCAN_SKIP_REASONS.get(reason) if isinstance(reason, str) else None
        path = row.get("path")
        if segment and isinstance(path, str) and path:
            out.setdefault(segment, []).append(path)
    return {segment: [_cut_scan_skip_name(p) for p in sorted(dict.fromkeys(paths))]
            for segment, paths in sorted(out.items())}


def _cut_scan_skip_name(path):
    """One manifest directory name, bounded with a marked cut (#1839 round 1)."""
    if len(path) <= SCAN_SKIP_NAME_MAX:
        return path
    return path[:SCAN_SKIP_NAME_MAX - 1] + "\u2026"


def _bounded(shown):
    """Cut an ESCAPED name to `SCAN_SKIP_NAME_MAX`, marked: `ascii()` can
    quadruple a name, so the bound must apply to what is displayed."""
    if len(shown) <= SCAN_SKIP_NAME_MAX:
        return shown
    return shown[:SCAN_SKIP_NAME_MAX - 1] + "\u2026"


def display_scan_skips(names):
    """A one-line rendering of scan-skipped directory names for an operator.

    `ascii()`, not the bare name (review round 1 I3): these come from a file in
    the reviewed tree, and a name holding `\n` forged a second line that read
    exactly like a clean gate verdict while an ANSI escape recoloured the
    terminal. Non-ASCII is escaped too, so a bidi override cannot reorder the
    line. Capped at `SCAN_SKIP_NAMES_SHOWN` with the true remainder named, so a
    monorepo with forty virtualenvs cannot turn one verdict line into a page.
    """
    names = list(names)
    shown = [_bounded(ascii(name)) for name in names[:SCAN_SKIP_NAMES_SHOWN]]
    if len(names) > SCAN_SKIP_NAMES_SHOWN:
        shown.append("and %d more (see excluded_dirs)"
                     % (len(names) - SCAN_SKIP_NAMES_SHOWN))
    return ", ".join(shown)


def suppressed_counts(suppressed, scan_skipped=()):
    """`{segment: count}` from a `suppressed_out` list (#1578).

    One definition, because two consumers publish this number and they must not
    disagree about it: the report's `meta.coverage.tools_suppressed` and the CI
    gate's own line beside its verdict. `suppression_class` groups each stable
    reason for a reader.

    #1839: `scan_skipped` is the part that is not a finding at all -- the
    `{reserved segment: [directory, ...]}` mapping `scan_skipped_venvs` reads off
    the manifest, counted as DIRECTORIES under the two keys in
    `SCAN_SKIP_SEGMENTS`. It joins this dict rather than travelling beside it so
    that every consumer of the tally shows those classes without a second number
    to reconcile; a key that names a CLASS counts directories, and every other
    key counts findings.
    """
    counts: dict[str | None, int] = {}
    for finding in suppressed or []:
        seg = (finding or {}).get("suppressed")
        counts[seg] = counts.get(seg, 0) + 1
    for segment, names in (scan_skipped or {}).items():
        counts[segment] = counts.get(segment, 0) + len(names)
    return counts


def ingest_dir(tools_dir, group, exclude_globs=None, include_fixtures=False,
               target_root=None, suppressed_out=None, security_mode="standard",
               allowed_outputs=None, unbound_out=None):
    """Ingest raw tool-output files from a directory and route them to the
    registered adapter for parsing. Files without a registered adapter or that
    fail to parse are skipped with a stderr diagnostic.

    Findings-only wrapper over ingest_dir_detailed (unchanged contract).
    """
    findings, _dispositions = ingest_dir_detailed(
        tools_dir, group, exclude_globs, include_fixtures, target_root,
        suppressed_out, security_mode=security_mode,
        allowed_outputs=allowed_outputs, unbound_out=unbound_out)
    return findings

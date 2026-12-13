"""Shared base utilities for tool adapters."""
from __future__ import annotations
import contextlib
import contextvars
import functools
import json
import math
import os
import re
import shutil
import signal
import stat
import sys
import tempfile
from collections.abc import Iterator
from typing import Any, Protocol

from scripts import redact
from scripts.inert import INERT_ESCAPE_CODE_POINTS, escape_surrogates, spelled, surrogate_free
from scripts.provenance import tool_provenance
from scripts.tolerant_json import depth_checked


# The scanned repo root, set by the INGEST side around the parse it performs (#1649). `invoke` and
# `parse` never run in the same process on a real scan: run_tools dispatches each adapter as `docker
# run ... _run_adapter.py <tool>`, which calls only `invoke` and writes the raw bytes out, and
# `ingest_tools` later calls only `parse` on the host. So an adapter whose finding LOCATION depends
# on which manifest it audited cannot carry that answer across -- it has to resolve it a second
# time, from the tree, on the side that parses. `ingest_tools` is the one place that both parses and
# holds the root, so it is the one place that sets this.
target_root_cv: contextvars.ContextVar[str | None] = contextvars.ContextVar(
    "panopticon_target_root", default=None)


# The INGEST-side suppression policy for this parse (#1839, run-14
# SEC-284952751), set by `ingest_tools` around each adapter's `parse` for the
# reason above: `parse(raw, group)` takes no policy argument and the two halves
# of an adapter do not share a process. `{"security_mode": "standard" |
# "redteam", "suppressed_in_source": [<rule id>, ...]}` -- the mode travels IN
# and the rule ids of what the mode dropped travel back OUT through the same
# dict, because a drop that nobody can count is a silently smaller scan. None
# means no caller named a policy, and then nothing is dropped.
ingest_policy_cv: contextvars.ContextVar[dict[str, Any] | None] = (
    contextvars.ContextVar("panopticon_ingest_policy", default=None))

# #3842: a `file_coverage` fact an adapter's `parse_with_file_coverage` may return. Its
# value is the adapter's own fixed words for why the capture is not the whole of what
# the scanner wrote. Other facts name files the scanner did not read. This one says
# output was dropped before the capture was written, so the ingest records the scanner
# `failed` with these words as the reason, and keeps the findings the capture holds.
# #3845: also a capture with malformed records and not one readable record
# (`sarif_utils.CaptureCoverage`). There the scanner's output was never read at all.
COVERAGE_LOST = "coverage_lost"


# #3908: what an adapter's capture is. The ingest reads a capture as JSON unless its
# adapter says otherwise: it leaves off what stands before the first `{` or `[` and
# takes colour codes out (`json_payload`). That is right for JSON and cuts any other
# document in two at the first bracket in it. SpotBugs writes XML with each method's
# JVM signature, where an array type starts with `[` (`([Ljava/lang/String;)V` is
# every `main`), so one finding in such a method lost the whole scan. An adapter
# that sets `capture_format = CAPTURE_XML` gets its capture AS WRITTEN, every byte.
# Said here and on the adapter, never by a scanner's name in the ingest.
CAPTURE_JSON = "json"
CAPTURE_XML = "xml"


def reads_json(adapter: object) -> bool:
    """Whether the ingest should hand `adapter` its capture's JSON payload. The
    default: an adapter that declares nothing reads JSON, as every one did."""
    return getattr(adapter, "capture_format", CAPTURE_JSON) == CAPTURE_JSON


# Adapters may drop results with no actionable location, or synthesize one.
# Each adapter declares its policy explicitly.
DROP_IF_NO_LOCATION = False  # default; adapters override if needed
TARGET_MOUNT = "/src"  # Reviewed repository mount inside scanner containers.


# The `--security <mode>` contract on `_run_adapter.py`'s argv (#1839, run-14
# SEC-284952751). ONE definition of the two names, read by the dispatcher that
# writes the token (`run_tools`), the entry point that parses it
# (`_run_adapter`) and the adapters that act on it -- an explicit argv pair
# rather than an environment variable, which is a channel a target's own hooks
# could set. `run_tools.SECURITY_MODES` still spells the same two names for its
# argparse `choices` (it must not import the gate, and the gate imports it);
# `tests/test_run_adapter.py` pins the two tuples equal so they cannot drift.
SECURITY_FLAG = "--security"
STANDARD = "standard"
REDTEAM = "redteam"
SECURITY_MODES = (STANDARD, REDTEAM)


def omit_none(mapping: dict[str, Any]) -> dict[str, Any]:
    """Return a copy of *mapping* with keys whose values are None removed."""
    return {k: v for k, v in mapping.items() if v is not None}


def has_any_file(target: str, *names: str) -> bool:
    """True if any of *names* exists as a regular file directly under *target*."""
    return any(os.path.isfile(os.path.join(target, n)) for n in names)


def as_list(value: Any) -> list:
    """Wrap a single optional value as a one-item list, or [] when falsy."""
    return [value] if value else []


def attach_tool_provenance(finding: dict[str, Any], adapter_name: str,
                           reasoning: str | None = None) -> dict[str, Any]:
    """Attach tool provenance to *finding* and return the finding."""
    finding["provenance"] = tool_provenance(adapter_name, reasoning=reasoning)
    return finding


SEV_MAP = {
    "critical": "CRITICAL",
    "high": "HIGH",
    "severe": "HIGH",
    "important": "HIGH",
    "moderate": "MEDIUM",
    "medium": "MEDIUM",
    "low": "LOW",
    "info": "INFO",
    "informational": "INFO",
    "none": "INFO",
    # SARIF `level` (#1229). This is the format the pipeline ingests most, and
    # its whole vocabulary used to fall through to the INFO default.
    "error": "HIGH",
    "warning": "MEDIUM",
    "note": "LOW",
}

# Each distinct unmapped value is reported once, not once per finding.
_warned_severities: set[str] = set()
#: How much of an unmapped severity word the warning shows, after redaction.
SEVERITY_WORD_SHOWN = 200

ID_RE = re.compile(r"^[A-Z]{2,4}-\d{3,}$")


def normalize_severity(value: str | None) -> str:
    """Map a tool's severity word onto the pipeline's ladder.

    #1229 (COD-C1B): an UNMAPPED value used to become INFO in silence, which
    can bury a genuinely severe finding beneath the gate floor. An unmapped
    value is a gap in SEV_MAP -- not a tool saying "informational" -- so the
    fallback now says which word it could not place. The fallback itself is
    still INFO: changing it moves gate outcomes for every scan, which is an
    owner call, not a side effect of adding a warning.
    """
    if not isinstance(value, str):
        return "INFO"
    key = value.lower().strip()
    if not key:
        return "INFO"                # the tool said nothing; not a map gap
    if key in SEV_MAP:
        return SEV_MAP[key]
    if key not in _warned_severities:
        _warned_severities.add(key)
        # #3905: the word is the scanner's, and a target can shape it: in a text
        # report it is whatever stood after `Criticality:`. It was printed as
        # written. Redacted and bounded first, as Brakeman's unmapped warning type is.
        print("unmapped tool severity %s; grading it INFO. Add it to "
              "tools.base.SEV_MAP if it means something higher."
              % redact.redact_repr(value, SEVERITY_WORD_SHOWN),
              file=sys.stderr, flush=True)
    return "INFO"


def new_finding_id(prefix: str, n: int) -> str:
    return f"{prefix}-{n:03d}"


_ESC = b"\x1b"
# The ANSI CSI codes a tool decorates its output with: colour (`m`), erase (`K`,
# `J`), cursor (`H`, `A`..`G`, `?25l`). Parameters and one letter, and nothing
# else: CSI also allows intermediate bytes and other final bytes, `"` and `\`
# among them, and a code that held either could take a string's quote or an
# escape's backslash with it when it is removed. An ESC that starts none of these
# is left where it is, and the capture does not parse.
_CSI = rb'\x1b\[[0-9;?]*[A-Za-z]'
_CSI_RE = re.compile(_CSI)
# A code, or the start of one that never ends and stands directly before another
# ESC (`held`): the ESC alone, or with `[` and parameters. A code directly after
# one is not removed. Removed, it would let the start it stood behind join what
# followed it (`ESC[` + `ESC[0m` + `m`), and a second pass would take that for a
# code the capture never held. Tried first: both begin at an ESC.
_HELD_OR_CSI_RE = re.compile(rb'(?P<held>\x1b(?:\[[0-9;?]*)?(?=\x1b))|' + _CSI)
# Before the payload: a code, an ESC that starts none, or the bracket the payload
# starts at. A code is tried first, because `ESC[` holds a `[`; an ESC that is no
# code's is a token of its own, so the `[` or `]` behind it is never taken for
# the payload's start (`ESC[]` is no empty array).
_PAYLOAD_START_RE = re.compile(_CSI + rb'|\x1b|[{\[]')
# #3865: the C1 controls that introduce a sequence: DCS, SOS, CSI, OSC, PM, APC. A
# terminal reads what follows one as part of it (`CSI [` is one control: `[` is a
# final byte), so a bracket behind one is not the payload's start. Read as
# characters: the byte 0x9B in UTF-8 is U+009B (C2 9B) or, alone, no character at
# all (U+DC9B under surrogateescape); E2 80 9B is U+201B, a quotation mark.
_C1_INTRODUCERS = frozenset((0x90, 0x98, 0x9B, 0x9D, 0x9E, 0x9F))


def _c1_before(prefix: bytes) -> bool:
    """Does `prefix`, the bytes before the payload's start, hold a C1 control that
    introduces a sequence, as a character or as a byte that is no character?"""
    return any(ord(ch) in _C1_INTRODUCERS or ord(ch) - 0xDC00 in _C1_INTRODUCERS
               for ch in prefix.decode("utf-8", "surrogateescape"))


# UTF-16 with a byte order mark. Without one, and in UTF-32, every ASCII
# character of the JSON carries a NUL byte, which UTF-8 JSON never holds.
_UTF16_MARKS = (b"\xff\xfe", b"\xfe\xff")


def json_payload(raw: bytes) -> bytes:
    """A capture's JSON payload: what stands before the first `{` or `[` left off,
    and ANSI CSI codes removed OUTSIDE JSON strings only (#3852).

    Some tools decorate stdout around the JSON: pip-audit's spinner, bandit's
    progress bar, a banner line. Those codes stand before the payload or between
    its tokens, and are removed. A string is copied byte for byte, whatever it
    holds. The codes used to be removed everywhere, and that rewrote strings: an
    id written as ESC and then `[REDACTED_TOKEN]` lost `ESC[R`, read
    `EDACTED_TOKEN]`, was no mask and no control character, and was confirmed.

    A raw ESC inside a string is therefore still there when this returns, and
    `json.loads` refuses it: the capture FAILS, it is not repaired. So does any
    ESC outside a string that starts no code this removes (`_CSI`), and a code
    directly behind one (`_HELD_OR_CSI_RE`). A capture with
    no ESC byte is only trimmed; one that parses as it stands has none. A capture
    with no `{` or `[` is not JSON and has no strings, and its codes are removed
    throughout, as they always were (bundler-audit's text form).

    An ESC BEFORE the payload that starts no such code fails the capture too:
    the whole capture comes back as it is, banner and all, and does not parse.
    The bracket behind that ESC is not the payload's start. `ESC[]` read as an
    empty array, a clean run, with its ESC left off as decoration. So does a C1
    control before the payload that introduces a sequence (#3865, `_c1_before`):
    its 8-bit CSI, 0x9B, is `ESC[` in one byte, and `\x9b[]` read as an empty
    array the same way. None is removed: no tool decorates its output with them.

    Every byte here is read as UTF-8. A capture in another encoding (a UTF-16
    byte order mark, or any NUL byte: UTF-16 and UTF-32 put one in every ASCII
    character) comes back UNTOUCHED, prefix included. Its bytes are not this
    function's to read: in UTF-16, U+5B1B U+6D30 are the bytes of `ESC[0m`, and
    removing them rewrote a string. It parses as it stands or it fails.

    Whether a code is inside a string is the parity of the unescaped quotes
    before it. `shadow` is the payload with every escape pair blanked, at the same
    offsets, so every quote left in it is one that opens or closes a string. That
    reading holds up to the first backslash OUTSIDE a string, and past one it need
    not: no code holds a backslash, so that backslash is still in what this
    returns, and no JSON has one outside a string. The capture fails either way.

    One pass, linear in the capture, and the only per-item work is one step for
    each code. The ONE place a capture's bytes are changed before they are parsed:
    `ingest_tools.ingest_dir` and `parse_json_bytes` both come here, one after the
    other. What this returns it returns unchanged when handed it again, for every
    capture with no backslash outside a string; one with such a backslash parses
    on neither pass."""
    if b"\x00" in raw or raw[:2] in _UTF16_MARKS:
        return raw
    if _ESC not in raw:
        starts = [i for i in (raw.find(b"{"), raw.find(b"[")) if i != -1]
        if not starts or _c1_before(raw[:min(starts)]):
            return raw
        return raw[min(starts):]
    start, stray = None, False
    for found in _PAYLOAD_START_RE.finditer(raw):
        if found.group() == _ESC:
            stray = True
        elif found.group() in (b"{", b"["):
            start = found.start()
            break
    if start is None:
        return _CSI_RE.sub(b"", raw)
    if stray or _c1_before(raw[:start]):
        return raw
    payload = raw[start:]
    shadow = payload.replace(b"\\\\", b"__").replace(b'\\"', b"__")
    kept, copied, counted, inside, held = [], 0, 0, False, -1
    for code in _HELD_OR_CSI_RE.finditer(payload):
        inside ^= bool(shadow.count(b'"', counted, code.start()) & 1)
        counted = code.start()
        if code.lastgroup == "held":
            held = code.end()
        elif not inside and code.start() != held:
            kept.append(payload[copied:code.start()])
            copied = code.end()
    if not kept:
        return payload
    kept.append(payload[copied:])
    return b"".join(kept)


def left_off_before_payload(raw: bytes) -> bytes:
    """What `json_payload` leaves off BEFORE a capture's payload: the bytes ahead of
    the `{` or `[` it starts the payload at, with their colour codes removed (#3862).

    No reader of the payload ever sees these bytes. For most scanners they are a
    banner or a progress bar; an adapter whose scanner can write a whole report
    there asks for them (bundler-audit's text form). Empty when nothing is cut: no
    bracket in the capture, or one `json_payload` hands back whole (another
    encoding, an ESC before the bracket that starts no code, or a C1 control
    before it that introduces a sequence: #3865).

    The scan is `json_payload`'s own (`_PAYLOAD_START_RE`), so the two cannot
    disagree about where the payload starts: a colour code holds a `[` that is not
    it. One pass, linear in the capture."""
    if b"\x00" in raw or raw[:2] in _UTF16_MARKS:
        return b""
    for found in _PAYLOAD_START_RE.finditer(raw):
        if found.group() == _ESC:
            return b""
        if found.group() in (b"{", b"["):
            if _c1_before(raw[:found.start()]):
                return b""
            return _CSI_RE.sub(b"", raw[:found.start()])
    return b""


def unique_members(pairs):
    """`json.loads`'s `object_pairs_hook` for scanner output (#3772): one object from
    its members, refused (`ValueError`) when two members have one name. JSON leaves a
    repeated name undefined, the decoder keeps the last, and another reader of the
    same file may keep the first: a `uri` or a `tags` read either way is no reading.

    Also refused: two names that become one once their lone surrogates are spelled
    (`surrogate_free`, which every reader applies next), where the later would
    silently replace the earlier. A name with no surrogate is not respelled."""
    built = dict(pairs)
    if len(built) != len(pairs):
        raise ValueError("a JSON object in the capture names one member twice")
    if not all(name.isascii() for name in built):
        if len({escape_surrogates(name) for name in built}) != len(built):
            raise ValueError("two member names of a JSON object in the capture are the "
                             "same once spelled")
    return built


def loads_capture(text):
    """`json.loads` for a scanner's capture: nesting bounded (`depth_checked`, #2959),
    repeated member names refused (`unique_members`, #3772), and lone surrogates
    spelled (`surrogate_free`, #2951)."""
    return surrogate_free(json.loads(depth_checked(text), object_pairs_hook=unique_members))


def parse_json_bytes(raw: bytes) -> Any:
    """Decode scanner output bytes tolerantly and parse as JSON — the shared
    adapter idiom (one home for the decoding policy). Reads the payload
    `json_payload` gives, so decorated stdout still parses; non-JSON input, a
    control byte inside a string (#3852), or input nested deeper than
    MAX_JSON_DEPTH (#2959), still raises. A lone surrogate comes back spelled
    (#2951)."""
    cleaned = json_payload(raw)
    # #3772: strict. A byte that is not UTF-8 used to become U+FFFD, and a path
    # spelled with one can name a real directory. Such a capture is not read.
    return loads_capture(cleaned.decode("utf-8"))


def not_the_report(tool: str, what: str) -> ValueError:
    """The refusal for a capture that parses and is not its scanner's report (#3905).

    An adapter that asked a document for its records with a default
    (`data.get("warnings", [])`) read any other document as a report with none: an
    error object, `{}`, a report of some other tool. The capture was `empty`, the
    gate PASS and coverage certified. Each adapter now checks the container its
    scanner always writes before it reads a record, and raises this.

    `what` is the adapter's own fixed words and a structural path
    (`expected an object at warnings[3]`). Never a value, a key or an exception's
    text from the capture: the ingest stores the first line of this in the report."""
    return ValueError("%s: %s" % (tool, what))


#: #3910: the `file_coverage` fact that counts what a scanner's own report says went
#: wrong while it scanned (Brakeman's `errors`, dependency-check's
#: `analysisExceptions`). A count only: the entries are the scanner's words.
SCANNER_ERRORS = "scanner_errors"


def scanner_errors_said(tool: object, facts: object) -> str | None:
    """The one sentence the report and the CI gate both print for a scanner whose
    own report counted errors (#3910), or None when `facts` count none. A count and
    the tool's name only: no entry of the scanner's is repeated."""
    count = facts.get(SCANNER_ERRORS) if isinstance(facts, dict) else None
    if type(count) is not int or count <= 0:
        return None
    return "%s reported %d error(s) of its own while it scanned" % (tool, count)


def scanner_errors_coverage(count: int) -> dict | None:
    """The `file_coverage` facts of a capture whose scanner reported `count` errors
    of its own, or None when it reported none (#3910).

    The findings are kept, and the run is not certified: the ingest reads a
    `partial` status as partial scanner coverage. No file is named, because the
    entries are not reliably paths."""
    if not count:
        return None
    return {"status": "partial", SCANNER_ERRORS: count, "files": [], "files_omitted": 0,
            "capabilities_unavailable": []}


def cvss_bucket(score: float) -> str:
    """Map a numeric CVSS score to the pipeline's severity scale."""
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    return "LOW"


_CIA_WEIGHTS = {"N": 0, "L": 0.22, "H": 0.56}


def _cvss_v3_score(vector: str) -> float | None:
    """Calculate CVSS v3.1 base score from a vector string."""
    try:
        metrics = dict(part.split(":") for part in vector.replace("CVSS:3.1/", "").replace("CVSS:3.0/", "").split("/"))
        av = metrics.get("AV", "")
        ac = metrics.get("AC", "")
        pr = metrics.get("PR", "")
        ui = metrics.get("UI", "")
        s = metrics.get("S", "")
        c = metrics.get("C", "")
        i = metrics.get("I", "")
        a = metrics.get("A", "")
        if not all([av, ac, pr, ui, s, c, i, a]):
            return None
        iss = 1 - ((1 - _CIA_WEIGHTS.get(c, 0)) *
                   (1 - _CIA_WEIGHTS.get(i, 0)) *
                   (1 - _CIA_WEIGHTS.get(a, 0)))
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if s == "C" else 6.42 * iss
        av_score = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}.get(av, 0.85)
        ac_score = {"L": 0.77, "H": 0.44}.get(ac, 0.77)
        pr_weights: dict[str, float | dict[str, float]] = {
            "N": 0.85, "L": {"U": 0.62, "C": 0.68}, "H": {"U": 0.27, "C": 0.5}}
        pr_scores = pr_weights.get(pr, 0.85)
        pr_score = pr_scores.get(s, 0.85) if isinstance(pr_scores, dict) else pr_scores
        ui_score = {"N": 0.85, "R": 0.62}.get(ui, 0.85)
        exploitability = 8.22 * av_score * ac_score * pr_score * ui_score
        if impact <= 0:
            score = 0.0
        elif s == "C":
            score = min(1.08 * (impact + exploitability), 10.0)
        else:
            score = min(impact + exploitability, 10.0)
        # CVSS v3.1 spec: Roundup(x) = smallest 1-decimal >= x (#475). Without
        # it every boundary score under-reads (e.g. the textbook 9.8 vector
        # computed 9.76 -> reported 9.7-ish instead of 9.8), skewing severity
        # bucketing at HIGH/CRITICAL thresholds. Epsilon per the spec's
        # reference implementation to dodge float artifacts.
        return math.ceil(score * 10 - 1e-9) / 10 if score else 0.0
    except (ValueError, TypeError, KeyError, AttributeError):
        return None


def cve_ids(values: list | None) -> list[str]:
    """Uppercased CVE-* ids from a list of advisory ids/aliases."""
    return [v.upper() for v in values or []
            if isinstance(v, str) and v.upper().startswith("CVE-")]


INERT_TEXT_MAX = 2000        # a label: title, category, a path, a rule id
INERT_BODY_MAX = 20000       # prose: description, impact, remediation
INERT_CUT = "…"         # the cut is MARKED, so a cut value cannot read whole
INERT_KEEP = "\t\n"          # the only control chars that carry a document's
#                              own structure; a label collapses them to a space
# mode -> (what the escape leaves alone, whether whitespace collapses to one
# line). A PATH is the third mode and it keeps neither: a filename's own bytes
# are what every consumer resolves it by, so nothing but a control char may
# change -- `src/a  b.py`, a macOS `Screen\u202fShot.png`, an NBSP or a U+3000
# name must come back identical (#1829 fix round 1: `str.split()` splits on
# EVERY Unicode space, so the label form silently renamed them).
INERT_MODES: dict[str, tuple[str, bool]] = {
    "label": (INERT_KEEP, True),     # title, category, rule id, group name
    "body": (INERT_KEEP, False),     # description, impact, remediation
    "path": ("", False),             # location.file, a probe's relpath
}
# The tail of a cut that would leave one of this module's own escapes half
# written (`\`, `\x`, `\x1`, `\u`, `\u20`, ...). Dropped before the marker.
_INERT_PARTIAL_TAIL = re.compile(r"\\(x[0-9a-f]?|u[0-9a-f]{0,3})?$")


def inert_escape(text: str, keep: str = INERT_KEEP) -> str:
    r"""Render every character that can steer a terminal, a log line or a
    markdown document as an inert `\xNN` / `\uNNNN` escape: C0, DEL, C1, the
    line/paragraph separators, the bidi controls -- and a lone surrogate, which
    no encoder takes, as `U+NNNN` (``inert.spelled``). Ordinary characters,
    non-ASCII included, pass untouched: a legitimate path or name is unchanged.

    ESCAPED, not stripped, and that is the whole point (#1829): a stripped
    `\x1b[2J` leaves `[2J` reading as literal text the scanner wrote, while
    `\x1b[2J` says what actually arrived. This is also the ONE spelling of an
    inert control byte in the tree -- `phases/runio._prompt_safe` writes the
    same escapes for the reviewer's prompt (#1190 AGT-A1A), and
    tests/tools/test_base.py pins the two equal rather than letting a second
    spelling appear.
    """
    return text.translate(_inert_table(keep))


@functools.lru_cache(maxsize=8)
def _inert_table(keep: str) -> dict[int, str]:
    """`str.translate`'s table for `inert_escape`: each code point it spells, to its
    spelling. One pass in C where there was a Python loop over every character
    (#3864): `inert_whole` reads a value of any length, and the loop took nine
    seconds over 16 MiB of control characters."""
    return {cp: spelled(cp) for cp in INERT_ESCAPE_CODE_POINTS if chr(cp) not in keep}


def inert_text(value: Any, *, limit: int = INERT_TEXT_MAX,
               mode: str = "label") -> str:
    """UNTRUSTED tool/target text made safe to render, and bounded.

    The ONE neutralizer for every field a target or its scanner authored, at the
    normalization boundary both finding builders below are (#1829
    SEC-4277410777 / SEC-798292895 / SEC-2200312865, closing the #1752 residual
    filed as #2069): titles, categories, paths, rule ids, impact and
    remediation are built straight from scanned-repo strings (package/gem/crate
    names, dependency filenames, SARIF messages, a filename a target commits),
    and `synth/render.render_summary` prints several of them to an operator's
    terminal. Fixing them HERE is what lets every renderer inherit it instead of
    each one remembering.

    `mode` (see INERT_MODES) is how much of the text's own shape survives. A
    LABEL, the default, is single-line: tabs and newlines survive the escape and
    are then collapsed with the rest of the whitespace, because an ordinary
    multi-line tool message is not an attack and reads better as one line. A
    BODY keeps its line structure; only `\\r`, which moves the cursor back over
    what was already printed, is escaped there too. A PATH keeps every byte a
    real filename may hold -- the collapse would rename it, and `location.file`
    is resolved on disk (`evidence_scope._usable`) and compared for equality
    (`grading`'s group-file match) -- so a tab or newline in a name is escaped
    and nothing else moves. An unknown mode raises rather than defaulting to
    the loosest one.

    Bounded, with the cut MARKED: a SARIF `message.text` is unbounded inside the
    50 MiB ingest cap, and a value that was cut must not read as a whole one.
    The slice before the escape is `8 * limit` because the escape rebuilds the
    string and expands by at most 6 per character, so a wider window cannot
    change the answer (`phases/review._hit_text`'s measurement). The cut itself
    never splits an escape: a marker after `\\x1` would read as text the target
    wrote rather than as the six bytes this function replaced.

    NOTHING IS CUT BEFORE IT HAS BEEN REDACTED WHOLE (#3864). Most of what comes here
    has not been redacted yet: a reviewer's text is, as a list, after it is loaded,
    and a scanner's only when the driver wrote its capture (one can be put in the
    tools directory by hand, and a target repo can commit one). A cut through a
    credential leaves a prefix no pattern recognises, so every later pass could only
    let it through, and a key that straddled a bound was published up to the cut.

    A value that FITS is returned as it always was, and whoever redacts the caller's
    text redacts it whole: nothing was cut, so every token in it is still whole.
    Callers rely on that. The doc-tree policy resolves a `location.file` on disk
    before the findings are redacted. (What it must know of a value that did NOT fit
    it is told apart from the text: `as_written_facts`.) "Fits" means ALL of it
    comes back: it is within the window read here (eight times the limit) and, inert,
    within the limit. Past that window a label could come back within the limit and
    unmarked, its whitespace collapsed, with a key cut by the window's slice.

    A value that does NOT fit is:

    1. redacted WHOLE. Not a window of it: the redactor knows a JWT by its third
       segment, a URL's password by the `@` after it and a quoted key by its closing
       quote, each as far along as the value cares to put it, so for any fixed window
       there is a token `redact` would mask whole and the window would cut. The cost
       is one pass of the redactor over a value that is cut; a value that fits costs
       nothing new;
    2. cleared of everything from a private-key header that has no end, which
       `redact` leaves alone and the cut would publish the top of (both steps are
       `redact.redact_before_cut`);
    3. made inert and cut, as before;
    4. and redacted again, because a cut can also MAKE a match: a pattern that ends
       on "no more of these characters follow" starts to match where the cut removed
       them. That pass can only write a mask.
    """
    keep, collapse = _inert_mode(mode)
    cap = max(int(limit), 1)
    text = str(value)
    if len(text) <= 8 * cap:
        whole = _inert(text, keep, collapse)
        if len(whole) <= cap:
            return whole
    text = redact.redact_before_cut(text)
    text = _inert(text[:8 * cap], keep, collapse)
    if len(text) > cap:
        text = _INERT_PARTIAL_TAIL.sub("", text[:cap]) + INERT_CUT
    return redact.redact(text)


def inert_whole(value: Any, *, mode: str = "label") -> str:
    """`value` as `inert_text` reads it, WHOLE: inert, and neither cut nor redacted.

    FOR A DECISION ABOUT THE VALUE, NEVER FOR A REPORT (#3864). What `inert_text`
    returns for a value it had to cut is text for a person to read: part of the
    value, with a mask where a credential was. A rule that reads that text decides
    by the bound and by the redactor, not by what was written (`as_written_facts`
    is the caller, and says what went wrong). This is the same reading for a value
    of any length: for one that fits, it IS what `inert_text` returns.

    What comes back may hold a credential and has no bound. It is not to be kept on
    a finding, printed, or written anywhere: take the answer from it and drop it.
    """
    keep, collapse = _inert_mode(mode)
    return _inert(str(value), keep, collapse)


#: #3864: what a finding's own text can no longer tell a rule (`as_written_facts`), on
#: a scanner finding between its builder and `synth.findings.normalize_finding`,
#: which takes it off again. `_`-prefixed: a reviewer's copy is stripped at the door
#: (`synth.findings.agent_finding`) and the verify queue leaves every such key out.
AS_WRITTEN = "_as_written"

# #487: the words by which a finding's text says it is about a credential. The
# doc-tree policy (`synth.findings.apply_doc_severity_policy`) asks; the words are
# here because the answer has to be taken where the text is last whole, and for a
# scanner finding that is in the builders below.
#
# A credential word counts ANYWHERE in a word, as it always did: `authtoken`,
# `PGPASSWORD`, `SECRETKEY`, `passwordhash`, `tokenstore`, `password1`. A few whole
# words that hold one are not about a credential, and they are listed, each from its
# first letter to its last: `tokenizer`, `passwordless`, `secretary`. A word nobody
# listed keeps the finding's severity (#3868, owner ruling).
#
# Not on the list, though they look as if they belong: `tokenized`, `tokenised` and
# `credentialed`. Each can describe a real secret ("Tokenized webhook URL in the
# guide", "Credentialed database URL").
#
# "A whole word" is by ASCII letters and digits. A listed word with a letter of
# another alphabet against it (`tokenizer` and an accented letter) still reads as
# the listed word.
#
# It was the other way about for a while inside #3863: a word had to END with a
# credential word, so that a finding about a tokenizer was not read as one about a
# token. That also let `SECRETKEY` and `passwordhash` through, which main had kept.
_CREDENTIAL_WORDS = re.compile(
    r"secret|credential|token|password|api[-_ ]?key|private[-_ ]key", re.I)
_NOT_ABOUT_A_CREDENTIAL = re.compile(
    r"(?<![A-Za-z0-9])(?:"
    r"tokeni[sz](?:e|es|er|ers|ing|ation|ations)"       # tokenize, tokeniser, tokenization
    r"|passwordless"
    r"|secretar(?:y|ies|ial|iat)"
    r"|secretive"
    r"|secret(?:e|es|ed|ing|ion|ions)"                  # to secrete, a secretion
    r")(?![A-Za-z0-9])", re.I)
# `authToken` is two words, and so is `tokenizerConfig`: a capital after a lower-case
# letter or a digit starts one.
_CAMEL_HUMP = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")
_HUMP = "\x00"              # where a capital starts a word, while the list is applied


def names_a_credential(text: Any) -> bool:
    """Does `text` hold a credential word, in any word but the listed harmless ones?

    A listed word is taken out whole and what is left is searched, so it excuses
    only itself: `tokenizer password` still names a credential. It leaves a line
    break behind, which no credential word spans.

    A capital starts a word for the list, so `tokenizerConfig` is `tokenizer` and
    `Config`. It does not end a credential word that is written with one: what is
    left is searched with a space at each capital (`apiKey`, `privateKey`), and
    again as it was written (`PassWord`, which the space would break in two)."""
    humped = _CAMEL_HUMP.sub(_HUMP, str(text).replace(_HUMP, " "))
    left = _NOT_ABOUT_A_CREDENTIAL.sub("\n", humped)
    return bool(_CREDENTIAL_WORDS.search(left.replace(_HUMP, " "))
                or _CREDENTIAL_WORDS.search(left.replace(_HUMP, "")))


def about_a_credential(category: Any, title: Any, source: Any) -> bool:
    """The doc-tree policy's test of a finding's text (#487): do its category, its
    title and its source, read as one line, name a credential, or gitleaks?"""
    blob = " ".join([str(category), str(title), str(source)])
    return names_a_credential(blob) or "gitleaks" in blob


def as_written_facts(finding: dict, *, title: Any, category: Any, file: Any = None) -> dict:
    """What `finding`'s own text can no longer tell a rule about the `title`, the
    `category` and the path (`file`) it was built from (#3864).

    A finding holds those three as a report may show them: cut to a bound, with a
    mask where a credential was. A rule that reads that text decides by the bound
    and by the redactor. The doc-tree policy did. A category whose word `password`
    had been masked lost its exemption, and a CRITICAL passed as INFO; a mask's own
    name (`[REDACTED_TOKEN]`) read as a credential word; and a path that named no
    file came out, masked, as the name of another file that was there.

    So whoever bounds the three calls this with them AS THEY WERE WRITTEN, once the
    finding holds what it will show, and the rule is given the answer. The answer is
    taken from the whole text (`inert_whole`) and is not text: nothing that may
    hold a credential is kept. It is sparse. A fact is here only when the finding's
    own text would say otherwise:

    - `credential`: `about_a_credential` of the category and the title as written.
      The title is asked a second time as the redactor leaves it, whole: a title has
      been redacted before the policy read it since #2971, so one that quotes a
      token and uses no credential word has been exempt by its mask's name
      (`[REDACTED_TOKEN]`) ever since, and still is. Neither is asked after a cut,
      which can end a word where the writer did not.
    - `file`: False. The path the finding holds is not, character for character, the
      path written: it was cut, or masked, or a control character in it was spelled
      out. What it holds can be the name of another file, so it is not looked up:
      it names no file.
    """
    source = finding.get("source", "")
    facts: dict[str, bool] = {}
    whole_category = inert_whole(category)
    written = (about_a_credential(whole_category, inert_whole(title), source)
               or about_a_credential(
                   whole_category, inert_whole(redact.redact_before_cut(str(title))), source))
    if written != about_a_credential(finding.get("category", ""), finding.get("title", ""),
                                     source):
        facts["credential"] = written
    if isinstance(file, str) and file != (finding.get("location") or {}).get("file"):
        facts["file"] = False
    return facts


def _inert_mode(mode: str) -> tuple[str, bool]:
    try:
        return INERT_MODES[mode]
    except KeyError:
        raise ValueError("inert_text: unknown mode %r (have %s)"
                         % (mode, ", ".join(sorted(INERT_MODES)))) from None


def _inert(text: str, keep: str, collapse: bool) -> str:
    """`text` escaped and, for a label, its whitespace collapsed. Not bounded."""
    text = inert_escape(text, keep=keep)
    return " ".join(text.split()) if collapse else text


#: #3773: what an advisory record IS, as its scanner wrote it. This module's
#: `advisory_record` is the one writer; `evidence.advisory_record` the one reader.
ADVISORY_RECORD = "advisory_record"
ADVISORY_RECORD_KIND = "vulnerability"
#: More distinct ids than this and the record carries none: it joins nothing.
ADVISORY_IDS_MAX = 32
#: #3846: the record key naming the fields the writer was given and did not keep.
ADVISORY_DROPPED = "dropped"
#: The names it may hold: `ids` covers the primary id and every alias.
ADVISORY_DROPPED_FIELDS = ("ecosystem", "ids", "package", "scanner_location", "version")


def _kept_whole(value: Any, mode: str = "label") -> str | None:
    """`value` when it is a non-empty string `inert_text` leaves exactly as it is,
    else None. A value the neutralizer would escape or cut is dropped, not carried
    changed: a cut could make two records equal, and an escape could split one."""
    if not isinstance(value, str) or not value:
        return None
    return value if inert_text(value, mode=mode) == value else None


def _given(value: Any) -> bool:
    """Whether the scanner wrote something here at all. `None` and `""` are a field
    it did not write; they are left out, and are not a drop."""
    return value is not None and value != ""


def advisory_record(*, ids: Any, aliases: Any = None, ecosystem: Any = None,
                    package: Any = None, version: Any = None,
                    scanner_location: Any = None) -> dict[str, Any]:
    """#3773: the record identity an advisory adapter sets from its scanner's RAW
    fields, carried as `tool_evidence.advisory_record` beside the fingerprint (which
    it never enters, so fingerprints and reconcile keys do not move).

    Every field is the scanner's own value or absent: nothing is defaulted and
    nothing is normalised (comparing is the grouping stage's job). `ids` is the
    primary id with the aliases the scanner itself wrote, sorted and distinct. A
    record naming more than `ADVISORY_IDS_MAX` carries `ids_over_bound` instead,
    decided on the whole set, so nothing is cut and the answer does not depend on
    order. `scanner_location` is where the scanner said the record is, and only when it
    said so: a manifest name an adapter picks from the tree is not the scanner's.

    `aliases` is the scanner's alias value AS IT ARRIVED, a list or not (#3846): an
    adapter that kept only a list would hide from this writer a value it had to
    drop. `dropped` names, sorted, each field the scanner wrote that is not carried
    whole (`ids` for an id or an alias); it holds field names only, never the
    scanner's text, and is absent when nothing was dropped. A reader that confirms
    anything from the record must refuse one that has it: what was dropped is not
    there to be read, a mask in it included."""
    named = list(ids) if isinstance(ids, (list, tuple)) else []
    if isinstance(aliases, (list, tuple)):
        named.extend(aliases)
    dropped = set()
    if _given(aliases) and not isinstance(aliases, (list, tuple)):
        dropped.add("ids")
    distinct = set()
    for one in named:
        kept = _kept_whole(one)
        if kept is not None:
            distinct.add(kept)
        elif _given(one):
            dropped.add("ids")
    record: dict[str, Any] = {"kind": ADVISORY_RECORD_KIND}
    if len(distinct) > ADVISORY_IDS_MAX:
        record["ids_over_bound"] = len(distinct)
    elif distinct:
        record["ids"] = sorted(distinct)
    for key, value, mode in (("ecosystem", ecosystem, "label"),
                             ("package", package, "label"),
                             ("version", version, "label"),
                             ("scanner_location", scanner_location, "path")):
        kept = _kept_whole(value, mode)
        if kept is not None:
            record[key] = kept
        elif _given(value):
            dropped.add(key)
    if dropped:
        record[ADVISORY_DROPPED] = sorted(dropped)
    return record


def make_finding(adapter: Any, n: int, group: str, *, title: str, severity: str,
                 category: str, location: dict, description: str, impact: str,
                 remediation: str, references: list | None = None,
                 citations: dict | None = None, tool_evidence: dict | None = None,
                 confidence: str = "CERTAIN") -> dict:
    """Assemble the NARF finding envelope every adapter shares.

    NARF -- Normalized Analysis Result Format -- is the shape every finding
    takes once it is ours, whatever produced it: a static analyzer via an
    adapter, a domain panel, or an advisor. SARIF is the closest analogue and
    deliberately the closest name, but SARIF normalizes ANALYZER output, while
    a real run is overwhelmingly reviewer output -- gotify's report held 131
    panel findings to 1 tool finding, in one findings[] array with one shape.
    Hence "Analysis" rather than "Static Analysis": the S would describe the
    minority of what the format carries. Serialized as `.narf.json`.

    Owns the fields downstream stages key on — id, panel, source, _group,
    provenance (reasoning = the tool_evidence rule_id), and the citations rule
    (attached only when a citation list is non-empty) — so a schema change is
    one edit here instead of one per adapter. Adapter-specific content arrives
    via the keyword fields.
    """
    # #run9 SEC-B1C covered title and description; #1829 SEC-4277410777 / #2069
    # covers the rest of what a target or its scanner wrote. A COPY of the
    # location and the tool evidence: the adapter may keep and reuse its own dict
    # (osv/eslint build one per hit), and neutralizing is not ours to do to it.
    file_given = location.get("file") if isinstance(location, dict) else None
    if isinstance(file_given, str):
        location = dict(location, file=inert_text(file_given, mode="path"))
    tool_evidence = dict(tool_evidence or {})
    if isinstance(tool_evidence.get("rule_id"), str):
        tool_evidence["rule_id"] = inert_text(tool_evidence["rule_id"])
    finding: dict[str, Any] = {
        "id": new_finding_id(adapter.prefix, n),
        "title": inert_text("" if title is None else title),
        "severity": normalize_severity(severity),
        "confidence": confidence,
        "panel": "security",
        # #2118: an absent field is empty, never the word "None" -- and a falsy
        # non-string (`0`) is still its own text, not "".
        "category": inert_text("" if category is None else category),
        "source": f"tool:{adapter.name}",
        "location": location,
        "description": inert_text("" if description is None else description, limit=INERT_BODY_MAX, mode="body"),
        "impact": inert_text("" if impact is None else impact, limit=INERT_BODY_MAX, mode="body"),
        "remediation": inert_text("" if remediation is None else remediation, limit=INERT_BODY_MAX, mode="body"),
        "references": references or [],
        "tool_evidence": tool_evidence,
        "_group": group,
    }
    citations = {k: v for k, v in (citations or {}).items() if v}
    if citations:
        finding["citations"] = citations
    # #3864: the title, the category and the path as the adapter gave them are gone
    # after this. (An adapter may have bounded the path already, with `norm_uri`:
    # `synth.findings.normalize_finding` reads what such a path shows.)
    facts = as_written_facts(finding, title="" if title is None else title,
                             category="" if category is None else category, file=file_given)
    if facts:
        finding[AS_WRITTEN] = facts
    return attach_tool_provenance(finding, adapter.name,
                                  reasoning=finding["tool_evidence"].get("rule_id"))


class ToolAdapter(Protocol):
    name: str

    @property
    def prefix(self) -> str:
        ...

    def is_applicable(self, target: str) -> bool:
        ...

    def invoke(self, target: str) -> tuple[bytes, int]:
        ...

    def parse(self, raw: bytes, group: str) -> list[dict]:
        ...

MAX_TOOL_OUTPUT_BYTES = 50 * 1024 * 1024
# #1576 (run-13 OPS-3272189615 / OPS-2007447947): how often a watched scanner's
# own report is measured while it writes. read_capped_report's ceiling is a
# READ-time bound on a write that has already happened -- by the time it
# refuses an oversize report the temp volume is full and every concurrent scan
# on that worker is already affected. `run_tool(watch_path=...)` polls the path
# the scanner writes to and kills the child at the first poll that finds it over
# `watch_cap`, which defaults to the SAME 50 MiB: a report the reader would
# refuse is not worth letting the scanner finish. A poll is not an instant, so
# the effective ceiling is `watch_cap` plus whatever the scanner can write in
# one interval -- state it rather than imply a precision this cannot have.
#
# A poll rather than RLIMIT_FSIZE in a preexec_fn: RLIMIT_FSIZE caps the largest single FILE, not a
# multi-file report tree, and CPython documents preexec_fn as unsafe in the presence of threads --
# run_tool already runs a watchdog timer and a stderr drain thread.
OUTPUT_WATCH_INTERVAL = 0.5
# #run8 COD-A2A: stderr is only ever excerpted for diagnostics, so its drain buffer is capped far
# below stdout. A tool flooding stderr while writing stdout can't grow memory unbounded — the drain
# keeps reading past the cap (no pipe deadlock), it just stops accumulating.
MAX_TOOL_STDERR_BYTES = 1 * 1024 * 1024


def _drain(stream):
    """Read and discard the rest of a stream so the child is never left blocked
    on a full pipe."""
    while stream.read(64 * 1024):
        pass


def read_capped(stream, cap, chunks):
    """Append `stream`'s bytes to `chunks` until EOF or `cap`; True when capped.

    Stops AT the cap without draining (#3246): `run_tool` drains so the scanner
    finishes, while a host CLI launch kills its group instead. At most `cap`
    bytes are kept -- the chunk that crosses it is cut -- and `chunks` holds
    what was read so far even while this runs, for a caller reading it on a
    thread."""
    collected = 0
    while True:
        chunk = stream.read(64 * 1024)
        if not chunk:
            return False
        room = cap - collected
        chunks.append(chunk[:room])
        collected += min(len(chunk), room)
        if len(chunk) > room:
            return True


class OutputCapExceeded(RuntimeError):
    """A watched scanner blew past its write-time output cap and was killed.

    Raised by `run_tool` instead of returning, because there is no partial
    result to hand back: the report on disk is a fragment of one the reader
    would have refused. The adapter turns it into its own bounded failure
    disposition (recorded missing -> INCONCLUSIVE), never a clean empty scan.
    """

    def __init__(self, path, cap, size):
        super().__init__(
            "%s exceeded its write-time output cap (%d bytes written, cap %d)"
            % (path, size, cap))
        self.path, self.cap, self.size = path, cap, size


def _output_size(path, stop=None):
    """Bytes at `path`: a file's size, or the recursive sum of a directory's.

    Never follows symlinks (a scanned tree may link anywhere, and /etc is not
    the scanner's output) and never raises: the tree is changing underneath the
    walk, so an entry that vanished mid-scan is simply not counted. Stops
    adding once `stop` is passed, so one poll of a huge tree costs no more than
    it must to answer "over the cap?".
    """
    total = 0
    stack = [path]
    while stack:
        cur = stack.pop()
        try:
            st = os.lstat(cur)
        except OSError:
            continue
        if stat.S_ISDIR(st.st_mode):
            try:
                with os.scandir(cur) as entries:
                    stack.extend(e.path for e in entries)
            except OSError:
                pass
            continue
        total += st.st_size
        if stop is not None and total > stop:
            return total
    return total


def _kill_process_tree(proc):
    """SIGKILL `proc`, and its whole process group when it leads one.

    A scanner launched through a shell wrapper (dependency-check.sh) leaves the
    real worker as a grandchild that proc.kill() never reaches. Callers that
    pass `start_new_session=True` make the child a group leader, and then the
    group kill lands on the whole tree; without it this is exactly proc.kill()."""
    try:
        if os.getpgid(proc.pid) == proc.pid:
            os.killpg(proc.pid, signal.SIGKILL)
            return
    except (OSError, AttributeError):
        pass
    try:
        proc.kill()
    except Exception:                      # noqa: BLE001 - already gone is fine
        pass


def _raise_if_output_capped(watcher, path, cap):
    """Turn a watcher that fired into OutputCapExceeded (#1576).

    One helper because run_tool leaves by two doors -- the stdout-truncation
    early return and the normal one -- and both have to answer for the
    write-time cap the same way."""
    if watcher is not None and watcher.exceeded:
        raise OutputCapExceeded(path, cap, watcher.size)


@contextlib.contextmanager
def scratch_cwd(prefix: str) -> Iterator[str]:
    """Yield a fresh empty directory to run a scanner FROM, then remove it.

    A scanner's working directory is where its own config and dispatch
    resolution walk from -- `.npmrc`, `.semgrepignore`, `.gitleaksignore`,
    `.cargo/config.toml`, a brakeman/spotbugs/dependency-check ignore file --
    so a cwd inside the scanned tree lets a hostile target silence or redirect
    the scan for free (#1742). Passing no cwd is not neutral either: the tools
    image ends `WORKDIR /src` and `/src` IS the target mount, so "no cwd"
    means "the target" (#1877). Every adapter therefore names its own scratch
    directory here and names the target by absolute path in argv, which makes
    the whole class unreachable through the filesystem rather than only
    through each tool's grammar.

    PRECONDITION, since several adapters pass their `target` straight through
    to argv: the CALLER names the target by absolute path. `_run_adapter.py`
    does so for every dispatched scan; a caller that hands an adapter a
    relative path would have it resolved against this scratch, which by
    construction holds nothing.

    `rmtree(ignore_errors=True)`, never `rmdir` (#1646 F3): this directory
    exists PRECISELY to be where stray writes land -- a build backend's temp
    file, pip's legacy in-cwd artifacts -- so "something wrote there" is the
    expected case. `os.rmdir` raised `Directory not empty`, `_run_adapter`
    caught it and returned FAIL_RC, and pip-audit landed in the manifest's
    `missing`: the coverage gate degraded on a run whose audit had succeeded."""
    scratch = tempfile.mkdtemp(prefix=prefix)
    try:
        yield scratch
    finally:
        shutil.rmtree(scratch, ignore_errors=True)

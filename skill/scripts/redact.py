"""Single-source secret redaction for unambiguous credential formats.

The one owner of the redaction patterns shared by the driver (tool subprocess
output -> DriverError/status messages) and synthesize (reviewer finding text ->
the shareable report.json / report.html / X0X artifacts). Patterns are anchored
to token prefixes + lengths so they mask WELL-FORMED secrets, not prose that
merely mentions a token format (e.g. "a ghp_ token" is left untouched; a real
`ghp_<40 chars>` is masked). See #run7 SEC-B2C.
Slack incoming webhooks use their vendor host and three credential-bearing
path segments as the anchor; the bare documentation prefix stays readable.

Three rules are structural rather than prefix-anchored -- UUID, JWT, and the
`scheme://user:password@host` URL userinfo -- because a secret scanner's output
quotes the secret without its `NAME=` context, and because a connection string
IS its own context. See the comments on those entries.

There is deliberately NO entropy, long-hex, or long-base64 rule. Measured across
run-12 finding text, tracked source, and the goldens: hex>=32 matched git SHAs
and content hashes, base64>=32 matched file paths, entropy>=4.0 matched URLs and
paths -- hundreds of distinct false positives each. This project's text is
saturated with the shapes a generic detector keys on, and a redactor mangles
silently, so a noisy one is worse than a narrow one. Every format here was
FP-measured against those three corpora before being added, and must stay at
zero -- with the measurement run through plain grep, never `git grep -E`, whose
POSIX ERE silently ignores \b. See tests/test_redact.py::TestRedactRejectsGenericDetection.
"""
import re
from collections.abc import Callable, Iterator


# Possessive repeats are language-neutral because the segment class excludes
# the dot delimiter. They keep a chain with millions of tiny segments from
# building a backtracking stack proportional to its segment count.
_JWT_CHAINS = re.compile(
    r"(?<![A-Za-z0-9_-])[A-Za-z0-9_-]++"
    r"(?:\.[A-Za-z0-9_-]++){2,}+")
_JWT_MARKER = "[REDACTED_JWT]"


def _jwt_segment_spans(chain: str) -> Iterator[tuple[int, int]]:
    start = 0
    while True:
        end = chain.find(".", start)
        if end < 0:
            yield start, len(chain)
            return
        yield start, end
        start = end + 1


def _mask_jwt_chain(match: re.Match[str]) -> str:
    """Mask JWT triples with the legacy rule's exact leftmost semantics.

    The regex finds each maximal dot-separated base64url chain once. A rolling
    three-segment window avoids restarting at every embedded ``eyJ`` and avoids
    materializing every segment, while preserving text glued before the token.
    """
    chain = match.group(0)
    spans = iter(_jwt_segment_spans(chain))
    window: list[tuple[int, int]] = []
    masked: list[str] = []
    copied_through = 0
    while True:
        while len(window) < 3:
            try:
                window.append(next(spans))
            except StopIteration:
                if not masked:
                    return chain
                masked.append(chain[copied_through:])
                return "".join(masked)

        (first_start, first_end), (second_start, second_end), third = window
        opening = chain.find("eyJ", first_start, first_end)
        if (opening >= 0 and first_end - opening >= 13
                and chain.startswith("eyJ", second_start, second_end)
                and second_end - second_start >= 13
                and third[1] - third[0] >= 10):
            masked.extend((chain[copied_through:opening], _JWT_MARKER))
            copied_through = third[1]
            window.clear()
        else:
            window.pop(0)


# (compiled pattern, replacement). Replacements use \1 back-refs where the match
# keeps a benign prefix (Bearer). Ordered generic->specific; each is independent.
# The PEM rule's three fragments, ONE source for the rule and for
# `_mask_overlong_keys`, so the post-pass can never recognise a different block
# than the rule does (#2987). The labels need not agree -- an RSA BEGIN closed
# by an EC END is one block to both.
_PEM_BEGIN = r"-----BEGIN[A-Z ]*PRIVATE KEY-----"
_PEM_END = r"-----END[A-Z ]*PRIVATE KEY-----"
_ANY_BEGIN = "-----BEGIN"
_PEM_MARKER = "[REDACTED_PRIVATE_KEY]"


def _mask_gemini_env(match: re.Match[str]) -> str:
    prefix = match.group(1)
    if match.group(2) is not None:
        return f'{prefix}"[REDACTED_GOOGLE_KEY]"'
    if match.group(3) is not None:
        return f"{prefix}'[REDACTED_GOOGLE_KEY]'"
    lead_quote = match.group(4) or ""
    return f"{prefix}{lead_quote}[REDACTED_GOOGLE_KEY]"


_PATTERNS: list[tuple[re.Pattern[str], str | Callable[[re.Match[str]], str]]] = [
    (re.compile(r"(?:ghp|gho|ghu|ghs|ghr|github_pat)_[A-Za-z0-9_]{16,}"),
     "[REDACTED_TOKEN]"),                                   # GitHub PAT / OAuth
    # OpenAI-style key. #3291: left-anchored, because unanchored it matched
    # inside words -- every one of 33 hits in the #3173 audit was a semgrep rule
    # id (`flask-`, `risk-`, `mask-` + 16 id chars). The accepted miss: a key
    # glued directly after a word char, `-` or `_` is left as it is.
    (re.compile(r"(?<![A-Za-z0-9_-])sk-[A-Za-z0-9_-]{16,}"), "[REDACTED_KEY]"),
    (re.compile(r"(?i)(bearer\s+)[A-Za-z0-9._-]{16,}"), r"\1[REDACTED]"),
    (re.compile(r"AKIA[0-9A-Z]{16}"), "[REDACTED_AWS_KEY]"),   # AWS access-key id
    (re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"), "[REDACTED_SLACK_TOKEN]"),
    (re.compile(r"AIza[0-9A-Za-z_-]{35}"), "[REDACTED_GOOGLE_KEY]"),  # Google API
    (re.compile(
        r"(GEMINI_API_KEY[\"']?\s*[=:]\s*)"
        + r"(?:\"([^\r\n\",;)}\]]+)\"|'([^\r\n',;)}\]]+)'|([\"']?)([^\s\"',;)}\]]+))"
    ), _mask_gemini_env),
    (re.compile(r"xapp-[0-9]-[A-Za-z0-9-]{10,}"), "[REDACTED_SLACK_TOKEN]"),
    (re.compile(r"https://hooks\.slack\.com/services/"
                + r"[A-Za-z0-9]{8,}/[A-Za-z0-9]{8,}/[A-Za-z0-9]{20,}"),
     "[REDACTED_SLACK_WEBHOOK]"),
    (re.compile(r"glpat-[A-Za-z0-9_-]{20,}"), "[REDACTED_TOKEN]"),   # GitLab PAT
    (re.compile(r"npm_[A-Za-z0-9]{36}"), "[REDACTED_TOKEN]"),        # npm token
    (re.compile(r"hf_[A-Za-z0-9]{30,}"), "[REDACTED_TOKEN]"),        # HuggingFace
    (re.compile(r"pypi-[A-Za-z0-9_-]{32,}"), "[REDACTED_TOKEN]"),    # PyPI upload
    (re.compile(r"SG\.[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}"),
     "[REDACTED_KEY]"),                                              # SendGrid
    (re.compile(r"dop_v1_[a-f0-9]{64}"), "[REDACTED_KEY]"),          # DigitalOcean
    (re.compile(r"[rs]k_(?:live|test)_[A-Za-z0-9]{20,}"),
     "[REDACTED_KEY]"),                                              # Stripe
    # Structure-anchored, not prefix-anchored: three base64url segments, the
    # first two starting eyJ (base64 of '{"'). Distinctive enough to be safe.
    # Match a whole base64url chain once, then let _mask_jwt_chain preserve any
    # text before the legacy rule's leftmost JWT. This keeps glued credentials
    # masked without restarting at every embedded `eyJ` (#2986).
    (_JWT_CHAINS, _mask_jwt_chain),
    # Structure-anchored like the JWT above, and #1572's whole contribution: a
    # URL that carries a password in its userinfo (`scheme://user:pass@host`).
    # The finding's own example, and the one credential shape a reviewer is most
    # likely to quote verbatim while substantiating a finding -- a connection
    # string is evidence, not an aside. Any scheme, because the shape is the
    # anchor: postgres, jdbc:mysql, amqps, mongodb+srv, https-with-a-PAT.
    #
    # ONLY THE PASSWORD IS MASKED. `postgres://svc_reports:[REDACTED]@db.internal`
    # still says which credential leaked and where it points, which is the
    # difference between a finding an operator can act on and one they have to
    # re-derive. `scripts.tools.pip_audit._USERINFO` takes the whole userinfo
    # instead, and should: a dropped `--index-url` line has no locus worth
    # keeping, and it masks at the PRODUCER so no consumer has to remember to.
    # This is the backstop for everything that never passed through a producer.
    #
    # Every class excludes whitespace, `/`, `@` and both quote characters. The
    # quotes are what keep a match inside one JSON/XML field on the flat pass
    # (see TestOnlyThePemRuleMayCrossAQuote); `/` is what stops
    # `http://host:8080/u@v` -- a port and a path that happens to contain an `@`
    # -- from reading as a credential. FP-measured at zero over the whole repo
    # listing before it was added, and re-measured at zero after each widening;
    # see TestUrlCredentialShapeIsFpMeasured.
    #
    # The USER may be empty (R1-5). `redis://:pw@host` and `amqp://:guest@host`
    # are the documented forms for those two, not malformed ones, and a `+` on
    # the user class missed the whole shape -- the password is no less live for
    # having no account name beside it.
    #
    # The separator accepts `:\/\/` as well as `://` (R1-5), because this pass
    # runs FLAT over raw captures and a SARIF/JSON capture escapes the slashes
    # it was handed: the text reaching the redactor is literally
    # `postgres:\/\/u:pw@h`. Matching only the unescaped form left every
    # credential that arrived through a JSON tool report unmasked.
    #
    # The scheme is LENGTH-BOUNDED, and that is not cosmetic. `[A-Za-z0-9+.-]*`
    # before a literal `://` backtracks once per character of every alphanumeric
    # run in the document, which is O(n^2) on exactly the inputs this pass is
    # handed -- a 200 KB scanner capture, a PEM body quoted out of source. It
    # cost 0.2s on a 20 KB run of one letter and grows with the square; bounded,
    # the same input is 0.001s. 30 is above every scheme in the IANA registry;
    # a longer one simply does not match, which is the completeness limit.
    (re.compile(r"""([A-Za-z][A-Za-z0-9+.\-]{0,30}:(?:\\?/){2}[^\s/:@"']*:)[^\s/@"']+(@)"""),
     r"\1[REDACTED]\2"),
    # PEM private key. The body is BOUNDED two ways (#1639 P11), because it was
    # `.*?` under DOTALL -- the one rule here with nothing to stop it -- and a
    # raw scanner capture is where that bit: gitleaks quotes a truncated PEM
    # header line -- an RSA BEGIN marker with no END of its own (the committed
    # golden has one; the marker is not spelled out here because this file is
    # itself scanned, see #1578 fix round 2) -- so a flat pass over a document
    # ran from that snippet into a LATER result's END and collapsed every
    # result, rule id and
    # location in between into one token -- still valid JSON, so nothing
    # downstream noticed.
    #   `(?!-----BEGIN)` -- a match can never span two blocks, which is what
    #     that defect actually needed: an unterminated key stops at the next
    #     BEGIN instead of borrowing its END.
    #   `{1,16384}?`     -- and it can never run more than 16 KiB, so what a
    #     flat pass over a STRUCTURED document could swallow between two blocks
    #     is bounded. An RSA-4096 key is ~3.2 KiB; a body LONGER than the bound
    #     is not masked by this rule (no match, header included) -- which left a
    #     concatenated key block stored verbatim (#2987), so `_mask_overlong_keys`
    #     finishes the job after the pass, linearly and still one block at a time.
    # `[\s\S]` is DOTALL semantics without the flag, so the body crosses
    # newlines AND quotes. It must: a PEM embedded in C/Java/older-Python source
    # is written one double-quoted literal per line, and a `[^"]` bound (round 1
    # of this issue) silently stopped masking exactly that shape, publishing a
    # real key into report.json. Structure safety for a JSON capture comes from
    # PARSING (tool_capture._redact_capture) and for the report from the per-leaf
    # walk below -- never from this character class.
    (re.compile(_PEM_BEGIN + r"(?:(?!" + _ANY_BEGIN + r")[\s\S]){1,16384}?" + _PEM_END),
     _PEM_MARKER),
    # Shape-only, and last: every rule above needs a prefix or an assignment to
    # anchor on, but a secret SCANNER reports the secret with that context
    # stripped (gitleaks emitted a leaked API key as a bare snippet, matching
    # nothing here), so shape is all that is left. Scoped to the hyphenated
    # 8-4-4-4-12 form: a bare-32-hex rule would swallow md5 sums and blob ids.
    # Runs last so Bearer/sk- keep their more specific markers, and defers to
    # _mask_uuid for the one shape that is ambiguous. See #run12 SEC.
    (re.compile(r"(?<![0-9A-Za-z])"
                + r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
                + r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
                + r"(?![0-9A-Za-z])"), lambda m: _mask_uuid(m)),
]

# A UUID is the only shape here that is genuinely ambiguous: it is as often an
# identifier as a secret. The goldens settle it -- gosec's SARIF carries 24 rule
# `guid`s and dependency-check 12 CVE `source`s, all benign, while the one real
# leaked key sits under `text`, a snippet field. A legitimate UUID is introduced
# by a key that NAMES it as an identifier; a leaked secret is not. So exempt the
# naming keys and mask everything else, which fails closed on any key not listed
# (including ones we have never seen).
#
# The first cut of this rule masked those guids, because the measurement behind
# it used `git grep -E '\b...'` and git grep's POSIX ERE does not honour \b --
# it reported 0 where plain grep finds 11. Never trust a zero from that.
_UUID_IDENTITY_KEYS = ("guid", "uuid", "instanceGuid", "correlationGuid",
                       "automationId", "source")
_UUID_IDENTITY_KEY = re.compile(
    r'"(?:%s)"\s*:\s*"$' % "|".join(_UUID_IDENTITY_KEYS))
_BARE_UUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
                        r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")


# The last pattern above, the bare UUID: a KEY never gets it (#3235). Keys are paths and names,
# and a UUID-shaped directory in a bandit metrics key is an identifier, not a leak.
_UUID_PATTERN = _PATTERNS[-1][0]


def _redact_key(key):
    """A mapping key with every credential pattern masked except the bare UUID."""
    out = key
    for pat, repl in _PATTERNS:
        if pat is not _UUID_PATTERN:
            out = pat.sub(repl, out)
    return _mask_overlong_keys(out)


def _mask_uuid(m):
    """Mask a UUID unless it is the value of a self-declared identity key."""
    prefix = m.string[max(0, m.start() - 64):m.start()]
    return m.group(0) if _UUID_IDENTITY_KEY.search(prefix) else "[REDACTED_UUID]"



_PEM_BEGIN_RE = re.compile(_PEM_BEGIN)
_PEM_END_RE = re.compile(_PEM_END)


def _mask_overlong_keys(text):
    """Mask every private-key block the bounded rule left: one whose body runs
    past 16 KiB (#2987). A header that survives `_PATTERNS` and meets its own
    END before any other `-----BEGIN` is exactly the rule's block, unbounded;
    a header with no such END is left as the rule left it, so a match still
    never spans two blocks and an unterminated snippet swallows nothing.

    Linear. The next END is a cursor that only moves forward: searched once,
    re-searched only when a header has passed it, and the end of the pass when
    there is none. Searching for it from each header instead is O(n*h) -- every
    unterminated header in a capture would rescan to the end of the string. The
    next BEGIN needs no cursor: it never lies beyond the next header, so the
    per-header searches cover disjoint spans.
    """
    pieces, kept_to = [], 0
    end = None
    for header in _PEM_BEGIN_RE.finditer(text):
        if end is None or end.start() < header.end():
            end = _PEM_END_RE.search(text, header.end())
            if end is None:
                break                   # no END from here on: nothing left to close
        next_begin = text.find(_ANY_BEGIN, header.end())
        if next_begin < 0 or end.start() <= next_begin:
            pieces.append(text[kept_to:header.start()])
            pieces.append(_PEM_MARKER)
            kept_to = end.end()          # a closed block holds no BEGIN, so no header is skipped
    pieces.append(text[kept_to:])
    return "".join(pieces)


def redact(text):
    """Mask unambiguous secret formats in a string. Returns '' for falsy input;
    coerces non-str via str()."""
    if not text:
        return ""
    out = str(text)
    for pat, repl in _PATTERNS:
        out = pat.sub(repl, out)
    return _mask_overlong_keys(out)


#: Every mask `redact` writes starts so (pinned by tests/test_advisory_groups.py).
MASK = "[REDACTED"


def masked(text):
    """Whether `text` holds a mask, or `redact` would still change it. A text that
    holds a mask may once have been anything; one that would change is not yet what
    the report will say. Either way it identifies nothing (#3835, #3824)."""
    return MASK in text or redact(text) != text


# What is about to be CUT may discard the remainder of a capture; structured/general
# redaction above must preserve it. Never start at the tail: a key's opening
# delimiter may be far before the displayed suffix.
_DIAGNOSTIC_PEM = re.compile(r"-----BEGIN[A-Z ]*PRIVATE KEY-----")
_DIAGNOSTIC_PARTIAL_PEM = re.compile(r"-----BEGIN[A-Z -]*$")


def redact_before_cut(text) -> str:
    """`text` as it has to be BEFORE anything cuts it: redacted whole, with nothing
    kept from a private-key header that has no end.

    NOTHING IS CUT BEFORE IT HAS BEEN REDACTED WHOLE (#3864). Every pattern knows a
    credential by all of it: a key by its length, a JWT by its third segment, a URL's
    password by the `@` after it, a private key by its END line. A cut through one
    leaves a prefix no pattern recognises, so no later pass can mask it. This read
    only the first 4 MiB, and that slice was such a cut: a key that straddled it was
    published up to it, at the end of a tail excerpt or, behind a key block the
    redactor shortens to a mask, at the front of a head. So there is no horizon: for
    any one, there is a token `redact` would mask whole and the horizon would cut.

    The cost is one pass of the redactor over the text, which is linear in it: about
    a second for 16 MiB, the most a findings file holds, and two and a half for
    50 MiB, the most that is kept of a scanner's output.

    A private-key header surviving complete-token redaction denotes an incomplete
    or overlong key: everything from it onward is discarded, and so is a partial
    header at the very end. `redact` itself keeps both, for a caller that cuts nothing.
    """
    out = redact(text)
    dangling = _DIAGNOSTIC_PEM.search(out)
    if dangling is None:
        # Search once for the last candidate, then validate only that suffix.
        # A regex search restarts at every BEGIN in a near-match capture and
        # repeatedly scans/backtracks across the remaining suffix (quadratic).
        last_begin = out.rfind("-----BEGIN")
        if last_begin >= 0:
            dangling = _DIAGNOSTIC_PARTIAL_PEM.match(out, last_begin)
    if dangling:
        out = out[:dangling.start()] + "[REDACTED_PRIVATE_KEY]"
    return out


def redact_diagnostic(text, limit: int, *, tail: bool = False) -> str:
    """Redact a bounded operator excerpt, then select its head or tail.

    The whole text is redacted before either is selected (`redact_before_cut`), so
    a tail excerpt is the end of the text and not of a slice of it.
    """
    if limit <= 0 or not text:
        return ""
    out = redact_before_cut(text)
    return out[-limit:] if tail else out[:limit]


#: How far from a cut `whole_units` looks for a line break, a quote or a blank.
EDGE_WINDOW = 64 * 1024


def whole_units(text, *, lost_head=False, lost_tail=False, window=EDGE_WINDOW):
    """`text` with nothing kept of the unit a cut went through: for what a bounded
    read ALREADY cut, when the rest is gone and cannot be redacted first.

    `redact_before_cut` is the rule wherever the whole text is at hand. A capture
    that stops at its cap, or a drain that keeps its last megabyte, has only one
    side of the cut, and a credential the cut split is a fragment no pattern knows.
    So the fragment is dropped with the unit it is in, the nearest that exists
    within `window` characters of the cut:

    1. the LINE. Most patterns lie within one line.
    2. with no line break that near, the QUOTED STRING: back to the last quote.
       A compact one-line JSON document is cut inside a string value.
    3. with no quote either, the WORD: back to the last blank.

    With none of the three in the window the text is kept as cut. That is one
    unbroken run of over 64 KiB, which is no credential this module knows.

    Three patterns are wider than a line or a word, and this is what is left of
    each. The private-key block is many lines: `redact_cut` drops it. The bearer
    rule lets its token stand on the line after the word `Bearer`, so a head lost
    exactly between the two leaves the token with nothing to know it by. The
    `GEMINI_API_KEY` rule takes a quoted value with blanks in it, which the word
    step cuts inside when the quote lies outside the window. Both need the cut to
    fall in one place in a read of over a megabyte, and are accepted.

    `lost_tail`: the end was cut off, and the last unit goes. `lost_head`: the start
    was, and the first goes. For `str` or `bytes`; a private-key block the cut split
    is `redact_cut`'s to drop, which needs the redactor.

    VENDORED, with `_cut_unit`, into `guard_rules.py` (which may import nothing
    under `scripts`), byte for byte, and pinned by a test."""
    if lost_tail:
        text = text[:_cut_unit(text, window, last=True)]
    if lost_head:
        text = text[_cut_unit(text, window, last=False):]
    return text


def _cut_unit(text, window, last):
    """Where the unit at one end of `text` begins (`last`) or ends (not `last`), as
    an index to cut at; the end itself when no boundary is within `window`."""
    is_bytes = isinstance(text, bytes)
    line, quotes, blanks = ((b"\n", (b'"', b"'"), (b" ", b"\t", b"\r"))
                            if is_bytes else ("\n", ('"', "'"), (" ", "\t", "\r")))
    size = len(text)
    lo, hi = (max(0, size - window), size) if last else (0, min(size, window))
    for marks in ((line,), quotes, blanks):
        found = [i for i in ((text.rfind(m, lo, hi) if last else text.find(m, lo, hi))
                             for m in marks) if i != -1]
        if found:
            return (max(found) if last else min(found)) + 1
    return size if last else 0


_PEM_BEGIN_BYTES = re.compile(_PEM_BEGIN.encode())
_PEM_END_BYTES = re.compile(_PEM_END.encode())


def after_a_lost_head(text):
    """`text`, whose start a bounded read dropped, from where it may be kept: past
    the unit the cut went through (`whole_units`), and past a private key whose
    header went with the start. An END line with no BEGIN before it is the tail of a
    key, and no pattern masks a key by its tail. For `str` or `bytes`, and no
    redactor: what is returned is still to be redacted, and now can be."""
    text = whole_units(text, lost_head=True)
    begin, end = ((_PEM_BEGIN_BYTES, _PEM_END_BYTES) if isinstance(text, bytes)
                  else (_PEM_BEGIN_RE, _PEM_END_RE))
    closing = end.search(text)
    opening = begin.search(text)
    if closing is not None and (opening is None or closing.start() < opening.start()):
        text = text[closing.end():]
    return text


def redact_cut(text, *, lost_head=False, lost_tail=False) -> str:
    """What may be kept, redacted, of a text a bounded read already cut.

    Nothing of the unit a cut went through (`whole_units`, `after_a_lost_head`), so
    no pattern is asked about a fragment; then `redact_before_cut`, which also drops
    a private-key header whose END the cut took."""
    text = str(text or "")
    if lost_head:
        text = after_a_lost_head(text)
    return redact_before_cut(whole_units(text, lost_tail=lost_tail))


def redact_tree(obj, _key=None):
    """Return a copy of a JSON-ish structure with every string LEAF redacted.

    dicts and lists are rebuilt (the input is not mutated); non-string scalars
    (int/float/bool/None) pass through unchanged. Redaction runs per string
    leaf, so a multi-field structure can never let a pattern span two fields.
    Structured leaves (ids, codes, severities, file paths) do not match the
    anchored patterns, so walking the whole tree is safe.

    The leaf's own key travels down with it: redacting a leaf in isolation
    throws away the one thing that distinguishes a SARIF `guid` from a leaked
    key, and _mask_uuid's textual lookbehind cannot see a key that is not in
    the string. The exemption is UUID-only -- a real token parked under an
    identity key is still masked.
    """
    if isinstance(obj, str):
        if _key in _UUID_IDENTITY_KEYS and _BARE_UUID.match(obj):
            return obj
        return redact(obj)
    if isinstance(obj, list):
        return [redact_tree(v, _key) for v in obj]
    if isinstance(obj, dict):
        # #3235: a string KEY is redacted too. Only a key that changed is renamed, and two that
        # redact alike are kept apart (`[REDACTED_TOKEN] (2)`) rather than one overwriting the other.
        out = {}
        for k, v in obj.items():
            name = _redact_key(k) if isinstance(k, str) and k else k
            if name != k:
                base, n = name, 1
                while name in out or name in obj:
                    n += 1
                    name = "%s (%d)" % (base, n)
            out[name] = redact_tree(v, k)
        return out
    return obj


def _repr_value(obj):
    """A JSON-ish value with every original string redacted before `repr`."""
    if isinstance(obj, str):
        return redact(obj)
    if isinstance(obj, (list, tuple)):
        return type(obj)(_repr_value(item) for item in obj)
    if isinstance(obj, dict):
        return {_repr_value(key): _repr_value(value)
                for key, value in obj.items()}
    return obj


def redact_repr(obj, limit):
    """Represent a nested value only after redacting its original strings."""
    return redact_diagnostic(repr(_repr_value(obj)), limit)


# --- the stored-reply sanitizers (moved from phases/persist.py, #3277) ---
# 256 KiB of reply, after which the record says `truncated`. A refused reply is evidence, not an
# artifact: enough to see what shape came back and to quote the reason at the retry, bounded so one
# runaway agent cannot fill the run folder with the same megabyte three times.
REJECTED_CAP = 256 * 1024
# How much of an oversized reply the REDACTOR is allowed to scan before the cap applies (D10 F2).
# Redaction has to come first -- two of redact's rules (PEM and JWT) are delimiter-terminated, so a
# cut inside such a block removes the terminator, the pattern stops matching, and the surviving
# prefix stays in plaintext; measured, a PEM straddling the 256 KiB cut left 1531 characters of key
# material in the record. This bound is what keeps "redact first" from meaning "run a DOTALL `.*?`
# over an unbounded reply".
REDACT_CAP = 4 * 1024 * 1024
# The one rule whose opening delimiter can survive the final cut with its
# closing one beyond the REDACT_CAP horizon, i.e. unmasked. Nothing after a
# dangling header is kept.
_DANGLING_PEM = re.compile(r"-----BEGIN[A-Z ]*PRIVATE KEY-----")
# How much of a refusal reason the retry prompt may quote (D10 F3).
REASON_CAP = 200


def _cut(text, limit):
    """`text` clipped to `limit` BYTES of UTF-8, never splitting a character."""
    return text.encode("utf-8")[:limit].decode("utf-8", "ignore")


def _safe_reply(text):
    """(kept, truncated): the reply as it may be stored (D10 F2).

    Redacted BEFORE the cap, so the cap only ever cuts text that has already
    been through every pattern; pre-cut at REDACT_CAP first, so the redactor's
    DOTALL rules are never handed an unbounded body. Whatever survives the
    final cut is then swept for a private-key HEADER left without its `END`:
    the only way an unmasked secret can reach the record is a block whose
    terminator lay beyond the horizon, and a header with nothing to close it is
    the signature of exactly that.

    `truncated` compares what was KEPT against what there was to keep, at each
    of the three steps (D10 N4). Deriving it from `len(kept) == REJECTED_CAP`
    was wrong in both directions: a cut through a multibyte character leaves
    `kept` a byte or two short of the cap -- `_cut` drops the partial
    character -- so a truncated record claimed to be whole, and a reply that
    exactly filled the cap claimed a truncation that never happened.
    """
    scanned = _cut(text, REDACT_CAP)
    if scanned != text:
        # The pre-cut is a cut before the redactor: what it split is a fragment at
        # the very end of `scanned`, which is kept only when the 4 MiB redact down
        # to under the cap. Nothing of that last unit is kept (`whole_units`).
        scanned = whole_units(scanned, lost_tail=True)
    redacted = redact_tree(scanned)
    kept = _cut(redacted, REJECTED_CAP)
    dangling = [m for m in _DANGLING_PEM.finditer(kept)
                if "-----END" not in kept[m.end():]]
    if dangling:
        kept = kept[:dangling[0].start()]
    return kept, scanned != text or kept != redacted


def _reason_repr(value):
    """A reply-derived value redacted before representation and capping."""
    return redact_repr(value, REASON_CAP)

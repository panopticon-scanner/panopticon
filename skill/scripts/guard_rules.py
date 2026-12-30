"""The rules the three guard hooks share: read scope, binding, the findings
component walk, the v2 allowlist, and the settings plumbing (#3273 cut 11).

`read_guard_hook`, `write_guard_hook` and `kimi_guard_hook` each used to carry
their own copy of these, pinned AST-identical by tests, because a hook runs as
its own process (``<interpreter> -I <abs path>``) and cannot import a sibling
the ordinary way. Under ``-I`` sys.path is the stdlib plus site-packages: a bare
``import guard_rules`` raises, and ``from scripts import guard_rules`` would let
a foreign `scripts` package installed in site-packages answer for ours. So each
hook LOADS this file by path, from its own real directory, with the loader
stanza at the top of each hook -- and denies every tool call it guards when the
load fails, for any reason. Imported as part of our package (the driver, the
tests), a hook takes ``from . import guard_rules`` instead, so there is one
module object and a patch lands where the hook looks.

The file sits in the same directory as the hooks it serves, and they run in
place: whoever can rewrite it could already rewrite the hook. No new trust.

Rules for this module: stdlib-only, no import of anything under `scripts`, and
no `__file__` identity -- a function that needs to know WHICH hook is asking
takes the hook's script path as a parameter.

The Codex read broker (`codex_read_tools`) keeps its own byte-identical copy
of `SCOPE_KEYS`, `_under`, `_names_keychain` and `_in_dir_grant`, pinned in
tests/test_guard_rules.py: it is an MCP server rather than a hook, those 35
lines are all it shares, and a loader would cost it more lines than that plus
a second failure path in its protocol.
"""
import glob
import json
import os
import shlex
import stat
import sys
import unicodedata

MARKER_PREFIX = "panopticon-entry: "
# Spec 5.3 (plan 6): the headless runner exports this per subprocess, and it
# is the FIRST binding source -- a headless `claude -p` session is the
# reviewer itself, so a transcript-only rule would fail OPEN for every entry.
ENV_ENTRY_ID = "PANOPTICON_ENTRY_ID"
# #3271: a hard link out of the tree is a first-contact halt (H4), not a key
# here; a scope file from an older version may still carry `hard_linked`, and
# it is ignored.
SCOPE_KEYS = ("files", "dirs", "reads")
# #1571. Version 1 was a flat JSON list of writable paths, with nothing in it
# saying whose grant each path was; version 2 is
# ``{"version": 2, "entries": {<entry id>: [path, ...]}, "paths": [...]}``.
# The version is CHECKED, not sniffed: a stale v1 file left in a run folder
# must deny rather than quietly restore the batch-wide grant.
ALLOWLIST_VERSION = 2
# The bucket for a plan entry that declares no `id` (the probes' sandbox plans
# and much of the suite). Its paths stay writable by the unbound orchestrator
# and are reachable by NO bound agent: the driver's entry ids match
# ``^[A-Za-z0-9._:-]+$``, so the brackets cannot collide with a real id, and
# both write guards refuse this key explicitly rather than resting on that.
UNBOUND_ENTRY = "<unbound>"


# --- READ SCOPE -------------------------------------------------------------

def _under(path, directory):
    """Separator-bounded prefix test: /repo admits /repo/x, never /repo-other.

    The `or os.sep` is the ROOT edge: with `/` as the grant, `rstrip(os.sep)`
    leaves "" and every absolute path starts with os.sep, so without it the
    grant would admit the whole filesystem (ARC-1784455652/#1767)."""
    directory = directory.rstrip(os.sep) or os.sep
    return path == directory or path.startswith(directory + os.sep)


def _resolve_path(raw):
    """realpath of a payload path, or None when it cannot be resolved -- a
    non-string, empty or NUL-bearing path is malformed and fails closed."""
    if not isinstance(raw, str) or not raw:
        return None
    try:
        return os.path.realpath(os.path.abspath(raw))
    except (ValueError, OSError, TypeError):
        return None


def _names_keychain(path):
    """True when `path` lies under a `Library/Keychains` directory or names a
    `.keychain`/`.keychain-db` file (#3607): no grant covers the macOS Keychain.
    Folded, because APFS opens `library/KEYCHAINS` as the same directory."""
    parts = [part.casefold() for part in path.split(os.sep)]
    return (any(a == "library" and b == "keychains" for a, b in zip(parts, parts[1:]))
            or any(part.endswith((".keychain", ".keychain-db")) for part in parts))


def _in_dir_grant(target, directory):
    """`_under`, except that a directory grant never covers its own `.git`
    store (#3271 G-a): first contact does not count `<root>/.git`, so no grant
    may read it. A path COMPONENT, never a prefix: `.github/` still reads.
    Nor does it cover a Keychain path (#3607)."""
    if not _under(target, directory) or _names_keychain(target):
        return False
    rest = target[len(directory.rstrip(os.sep)):].lstrip(os.sep)
    first = rest.split(os.sep, 1)[0]
    if first.casefold() == ".git":      # `.GIT/config` opens `.git/config` on APFS/NTFS
        return False
    try:                                # and any other alias of the store the volume makes
        return not (first and os.path.samefile(os.path.join(directory, first),
                                               os.path.join(directory, ".git")))
    except (OSError, ValueError):
        return True


def _names_git_store(pattern):
    """True when a Glob pattern names a `.git` component (#3271 G-a)."""
    return isinstance(pattern, str) and ".git" in [
        part.casefold() for part in pattern.replace("\\", "/").split("/")]


def _readable(target, scope):
    # Byte-exact by design: folding a GRANT would widen it. A Keychain path is
    # refused even when a grant names it exactly (#3607).
    return not _names_keychain(target) and (
        target in scope["files"] or target in scope["reads"]
        or any(_in_dir_grant(target, d) for d in scope["dirs"]))


# #1917: Glob's SECOND argument. `path` says where the expansion starts and is
# adjudicated by each hook; the pattern says what it expands to, and it is a
# PATH pattern, so `../Src/*` under a clean granted directory names entries the
# grant never covered. One wording, both read guards, pinned in
# tests/test_codex_read_tools.py.
GLOB_PATTERN_DENIAL = ("Glob pattern %r is denied: patterns are relative to `path` and may "
                       "not climb out of it")
# #3271 G-a: and may not name the repository's `.git` store, which no directory
# grant covers. Same pinning as the line above.
GIT_STORE_DENIAL = "Glob pattern %r is denied: no directory grant covers the .git store"


def _glob_pattern_climbs(pattern):
    """True when a `Glob` pattern could name entries outside the `path` it is
    relative to (#1917).

    Glob is the one read primitive with TWO path-shaped arguments, and only the
    first was ever adjudicated: a pattern is expanded against `path`, so
    `../Src/*` under a granted directory names entries the `dirs` grant does not
    cover. Names, not content -- a following `Read` still meets the per-file
    rule -- but a confined cell should not be able to enumerate the tree.

    Absent, empty or non-string DENIES: there is no pattern to reason about,
    and fail-closed is the hooks' rule everywhere else. Absolute and
    `~`-rooted patterns ignore `path` outright. A `..` SEGMENT climbs; a name
    that merely begins with two dots (`..hidden`) does not, which is why this
    splits on separators instead of searching for the substring. Both
    separators, because a Windows-style pattern is still a pattern here.

    Grep's `pattern` is a REGEX over content, not a path, and is not this
    rule's subject."""
    if not isinstance(pattern, str) or not pattern:
        return True
    if pattern.startswith("~") or pattern.startswith("/") or os.path.isabs(pattern):
        return True
    return any(part == ".." for part in pattern.replace("\\", "/").split("/"))


# #2063: the check above is lexical, so `linkdir/*` (an in-grant symlink to outside) listed what
# the grant never covered. A Glob's literal prefix is realpath'd per call; a WILDCARD can descend
# a link unseen, so each dir grant's escaping links are walked once when the scope is built and a
# wildcard with one at or under its literal prefix is denied at any depth -- coarse on purpose. A
# capped or missing walk denies every wildcard there; a link planted later is caught only by the
# prefix. Listing only: a Read of a listed path still folds the link and is denied.
ESCAPES_KEY, ESCAPE_WALK_CAP, _GLOB_META = "escapes", 200000, frozenset("*?[{")
GLOB_ESCAPE_DENIAL = "Glob pattern %r is denied: it resolves outside your directory grant"
GLOB_LINK_DENIAL = ("Glob pattern %r is denied: a symlink under it leads outside your directory "
                    "grant -- pass an explicit path instead of a wildcard")


# #3616: the Keychain rule (#3607) is checked on the path a call NAMES, so a recursive search
# over an ANCESTOR of a Keychain directory -- a granted home -- let the host CLI walk into it
# itself. The same walk records each grant's Keychain paths (and in-grant links into one), and a
# directory-level search or listing with one at or under its target is denied. Compared by FILE
# IDENTITY, never by string: APFS opens `library` or an NFD spelling as `Library`. A capped walk
# denies the whole grant; a directory the walk could not read denies only searches on its line
# (at, above or below it). A Keychain or link created after the scope is built is a residual,
# as for #2063. Exact file reads are untouched.
KEYCHAINS_KEY, UNWALKED_KEY = "keychains", "unwalked"
KEYCHAIN_SEARCH_DENIAL = ("%s is denied: a macOS Keychain path lies under %s, and no grant covers "
                          "the Keychain -- search a narrower directory, or name files by path")
KEYCHAIN_WALK_DENIAL = ("%s is denied: the walk that records the Keychain paths under directory "
                        "grant %s was capped or is missing -- name files by path")
UNWALKED_DENIAL = ("%s is denied: %s could not be read when the scope was armed, so what lies "
                   "under it is unknown -- search a directory beside it, or name files by path")


def _fold(path):
    """A path as APFS compares names: NFC, case-folded."""
    return unicodedata.normalize("NFC", path).casefold()


def _keychain_homes():
    """The Keychain directories outside any grant a link may lead toward, as STRINGS: the
    system one and the user's. Never stat'd -- panopticon does not touch the Keychain."""
    homes = [os.path.join(os.sep, "Library", "Keychains")]
    try:
        home = os.path.realpath(os.path.expanduser("~"))
    except (OSError, ValueError):
        return homes
    return homes + ([os.path.join(home, "Library", "Keychains")] if os.path.isabs(home) else [])


# #3658: the one tree walk `grant_walk` and the discovery-surface probe (`probes/surface`) share.
# `os.walk` recurses a frame per level before Python 3.12, so a deep enough tree ended it in a
# RecursionError, and it reads a failed is-directory stat as "a file" -- a directory nobody
# visited and nobody was told about. This walk keeps its own stack and reports every failure.
def scan_directory(directory, on_error):
    """(real subdirectory names, every other name) in `directory`, each sorted, or None when
    it could not be listed.

    `is_dir(follow_symlinks=False)`: nothing is stat'd THROUGH a link, so a symlinked directory
    lands among the other names -- listed, never a directory to descend. Every failure goes to
    `on_error`: the listing itself, and one entry's own stat on a filesystem that does not say
    what an entry is. A link whose TARGET cannot be stat'd is not a failure here: it is a link."""
    subdirs: list[str] = []
    others: list[str] = []
    try:
        with os.scandir(directory) as entries:
            for entry in entries:
                try:
                    real_dir = entry.is_dir(follow_symlinks=False)
                except OSError as exc:
                    on_error(exc)
                    real_dir = False
                (subdirs if real_dir else others).append(entry.name)
    except OSError as exc:
        on_error(exc)
        return None
    return sorted(subdirs), sorted(others)


def iter_tree(top, on_error):
    """(directory, subdirs, others) for `top` and every real directory under it, top-down, in
    sorted order: `os.walk(followlinks=False)`'s contract without its recursion.

    `subdirs` is `scan_directory`'s first list and the caller prunes it IN PLACE to keep the
    walk out of a directory; leaving the loop stops the walk. A directory is asked again for a
    link at the moment of descent, as `os.walk` did: it was real when its parent was listed,
    and may have been swapped since. `top` is the caller's own path and is walked whatever it
    is."""
    pending = [top]
    while pending:
        directory = pending.pop()
        if directory != top and os.path.islink(directory):
            continue
        listing = scan_directory(directory, on_error)
        if listing is None:
            continue
        yield directory, listing[0], listing[1]
        # Reversed, so the stack pops them in sorted order -- and read AFTER the caller has
        # had the list, which is what makes its in-place pruning take effect.
        pending.extend(os.path.join(directory, name) for name in reversed(listing[0]))


def _links_to_a_directory(path):
    """True when `path` is a symlink to a directory. The one question `grant_walk` still asks
    THROUGH a link, and only of a top-level `.git`. A link whose target names a Keychain is
    never stat'd -- it answers False, so the walk records it as the Keychain link it is."""
    if not os.path.islink(path):
        return False
    if _names_keychain(path) or _names_keychain(os.path.realpath(path)):
        return False
    return os.path.isdir(path)


def grant_walk(dirs, cap=ESCAPE_WALK_CAP):
    """(escapes, keychains, unwalked), each {grant: sorted paths, or None when the walk passed
    `cap` entries}. One walk per grant; never follows a link, walks the `.git` store no grant
    covers, or descends into a Keychain directory.

    escapes (#2063): in-grant symlinks leaving the grant. keychains (#3616): Keychain paths under
    the grant, and in-grant links whose target names a Keychain or lies at or above one (an
    in-grant Keychain, or the system's or the user's, by string). unwalked (#3616): directories
    the walk could not read, and (#3658) entries it could not stat to learn what they were."""
    escapes: dict[str, list[str] | None] = {}
    keychains: dict[str, list[str] | None] = {}
    unwalked: dict[str, list[str] | None] = {}
    for grant in dirs:
        links: list[str] = []
        found: list[str] = []
        failed: list[str] = []
        pointing: list[tuple[str, str]] = []
        seen = 0

        def note(exc, failed=failed, grant=grant):
            failed.append(os.path.abspath(getattr(exc, "filename", None) or grant))

        for root, subdirs, others in iter_tree(grant, note):
            if root == grant:
                # The `.git` store, as a directory or as a link to one: `os.walk` listed both
                # among the directories, so both were pruned -- never counted, and the link
                # never recorded as an escape (which would deny every wildcard in the grant).
                subdirs[:] = [d for d in subdirs if d.casefold() != ".git"]
                others = [n for n in others if n.casefold() != ".git"
                          or not _links_to_a_directory(os.path.join(root, n))]
            seen += len(subdirs) + len(others)
            if seen > cap:
                break
            for name in subdirs + others:
                path = os.path.join(root, name)
                if not os.path.islink(path):
                    if _names_keychain(path):
                        found.append(path)
                    continue
                real = os.path.realpath(path)
                if not _under(real, grant):
                    links.append(path)
                if _names_keychain(path) or _names_keychain(real):
                    found.append(path)
                else:
                    pointing.append((path, real))
            subdirs[:] = [d for d in subdirs if not _names_keychain(os.path.join(root, d))]
        if seen > cap:
            escapes[grant] = keychains[grant] = unwalked[grant] = None
            continue
        if pointing:
            # Only now, and only for links. By folded name, and by FILE IDENTITY against the
            # directories ABOVE each Keychain (#3636: realpath keeps a firmlink spelling such
            # as `/System/Volumes/Data/Users/<me>`, which no string fold maps to `/Users/<me>`).
            # A Keychain directory itself is never stat'd.
            targets = [_fold(p) for p in found] + [_fold(p) for p in _keychain_homes()]
            above = _stats([step for p in found for step in _chain(grant, p)[:-1]]
                           + [step for home in _keychain_homes()
                              for step in _chain(os.sep, home)[:-1]])
            found += [path for path, real in pointing
                      if any(_under(t, _fold(real)) for t in targets)
                      or _identical(real, above)]
        escapes[grant] = sorted(links)
        keychains[grant] = sorted(found)
        unwalked[grant] = sorted(set(failed))
    return escapes, keychains, unwalked


def grant_escapes(dirs, cap=ESCAPE_WALK_CAP):
    """{grant: sorted in-grant symlinks leaving it, or None}: `grant_walk`'s first part."""
    return grant_walk(dirs, cap)[0]


def _chain(grant, path):
    """`grant`, then every directory from it down to `path` inclusive."""
    rest = [p for p in path[len(grant.rstrip(os.sep)):].split(os.sep) if p]
    return [os.path.join(grant, *rest[:i]) for i in range(len(rest) + 1)]


def _stats(paths):
    """The stat of every path that has one (duplicates and unstattable paths dropped)."""
    out = []
    for path in dict.fromkeys(paths):
        try:
            out.append(os.stat(path))
        except (OSError, ValueError):
            continue
    return out


def _identical(path, stats):
    """True when `path` is the same file as any of `stats` (False when it has no stat)."""
    try:
        own = os.stat(path)
    except (OSError, ValueError):
        return False
    return any(os.path.samestat(own, other) for other in stats)


def _same(a_stat, path):
    try:
        return os.path.samestat(a_stat, os.stat(path))
    except (OSError, ValueError):
        return False


def _on_line(target, path, grant, below=False):
    """True when `path` lies under directory `target` -- or, with `below`, when it is `target`
    or `target` lies under it -- by FILE IDENTITY, never by string (#3616: a case or NFD
    spelling of an ancestor is the same directory on APFS). `path` is a walk record under
    `grant`. A Keychain record itself is never stat'd: only the directories above it are, and
    a Keychain named directly is refused by name already (`_in_dir_grant`)."""
    try:
        target_stat = os.stat(target)
    except (OSError, ValueError):
        # #3636: fail closed on its own. Every hook gates on `isdir` first, but the refusal
        # must not rest on that: a target it cannot measure is on every record's line.
        return True
    # Only the directories ABOVE the record: `below` reaches the record itself from the other
    # side, through `target`'s own chain.
    if any(_same(target_stat, step) for step in _chain(grant, path)[:-1]):
        return True
    if below:
        try:
            path_stat = os.stat(path)
        except (OSError, ValueError):
            return False
        return any(_same(path_stat, step) for step in _chain(grant, target))
    return False


def _walk_record(scope, key):
    return scope.get(key) if isinstance(scope.get(key), dict) else {}


def _keychain_refusal(subject, target, scope):
    """The denial for a directory-level search or listing (`subject`, e.g. "Grep over /x") of
    directory `target`, or None (#3616): a grant covering it whose walk is unknown, a recorded
    Keychain path at or under it, or a directory the walk could not read on its line."""
    keychains, unwalked = _walk_record(scope, KEYCHAINS_KEY), _walk_record(scope, UNWALKED_KEY)
    for grant in scope["dirs"]:
        if not _in_dir_grant(target, grant):
            continue
        found, failed = keychains.get(grant), unwalked.get(grant)
        if found is None or failed is None:
            return KEYCHAIN_WALK_DENIAL % (subject, grant)
        if any(_on_line(target, path, grant) for path in found):
            return KEYCHAIN_SEARCH_DENIAL % (subject, target)
        bad = next((path for path in failed if _on_line(target, path, grant, below=True)), None)
        if bad is not None:
            return UNWALKED_DENIAL % (subject, bad)
    return None


def _glob_refusal(target, pattern, scope):
    """The denial for a Glob of `pattern` under granted directory `target`, or None (#1917,
    #3271 G-a, #2063)."""
    if _glob_pattern_climbs(pattern):
        return GLOB_PATTERN_DENIAL % (pattern,)
    if _names_git_store(pattern):
        return GIT_STORE_DENIAL % (pattern,)
    parts = [p for p in pattern.replace("\\", "/").split("/") if p not in ("", ".")]
    literal = []
    for part in parts:
        if _GLOB_META & set(part):
            break
        literal.append(part)
    base = os.path.realpath(os.path.join(target, *literal))
    grants = [d for d in scope["dirs"] if _in_dir_grant(base, d)]
    if not grants:
        return GLOB_ESCAPE_DENIAL % (pattern,)
    if len(literal) == len(parts):
        return None
    escapes = scope.get(ESCAPES_KEY) if isinstance(scope.get(ESCAPES_KEY), dict) else {}
    for grant in grants:
        links = escapes.get(grant)
        if links is None or any(_under(link, base) for link in links):
            return GLOB_LINK_DENIAL % (pattern,)
    # #3616: a wildcard lists names under its literal prefix, Keychain files included.
    return _keychain_refusal("Glob pattern %r" % (pattern,), base, scope)


def scope_paths_ok(val):
    """M1 (#3411): install() writes only absolute, normalised paths; any other was planted.
    `val` is one row's list for one SCOPE_KEYS key (None reads as empty)."""
    val = [] if val is None else val
    return isinstance(val, list) and not any(
        isinstance(p, str) and not (os.path.isabs(p) and os.path.normpath(p) == p) for p in val)


def _not_json(name):
    """`json`'s `parse_constant` for a policy file: NaN, Infinity and -Infinity are not
    JSON, so a file holding one is not JSON, for the hooks and for the driver alike."""
    raise ValueError("non-standard JSON constant %s" % name)


def _load_scope(scope_path):
    """(scopes, error): the armed {entry id: scope} map, or (None, why)."""
    try:
        with open(scope_path, encoding="utf-8") as fh:
            loaded = json.load(fh, parse_constant=_not_json)
    except (OSError, ValueError) as exc:
        return None, "read guard scope is unavailable: %s" % exc
    if not isinstance(loaded, dict):
        return None, "read guard scope is malformed"
    out = {}
    for eid, scope in loaded.items():
        if not isinstance(eid, str) or not isinstance(scope, dict):
            return None, "read guard scope is malformed"
        entry: dict[str, object] = {}
        for k in SCOPE_KEYS:
            val = scope.get(k)
            if not scope_paths_ok(val):
                return None, "read guard scope is malformed"
            entry[k] = [p for p in (val or []) if isinstance(p, str)]
        # #2063/#3616: {grant: [path, ...] | None}; anything else reads as no walk (denied).
        for key in (ESCAPES_KEY, KEYCHAINS_KEY, UNWALKED_KEY):
            raw = scope.get(key)
            entry[key] = ({g: ([p for p in v if isinstance(p, str)] if isinstance(v, list)
                               else None) for g, v in raw.items() if isinstance(g, str)}
                          if isinstance(raw, dict) else {})
        out[eid] = entry
    return out, ""


# --- BINDING (Claude's two hooks; Kimi binds by environment only) -----------

def marker_of(text):
    """The entry id `text`'s FIRST line names, or None. Only the first line:
    a marker anywhere else is content, not a binding."""
    if not isinstance(text, str):
        return None
    first = text.split("\n", 1)[0].rstrip("\r")
    if not first.startswith(MARKER_PREFIX):
        return None
    return first[len(MARKER_PREFIX):].strip() or None


def subagent_transcript(transcript_path, agent_id):
    """The calling subagent's own transcript, or None.

    The payload's `transcript_path` is the PARENT session's file (spike,
    design spec 3); the subagent's lives beside it, keyed by `agent_id`, in
    one of two layouts. `agent_id` is used as a path segment, so anything
    path-shaped is refused outright."""
    if not isinstance(transcript_path, str) or not isinstance(agent_id, str):
        return None
    if not agent_id or "/" in agent_id or os.sep in agent_id or agent_id in (".", ".."):
        return None
    stem = transcript_path[:-len(".jsonl")] if transcript_path.endswith(".jsonl") else transcript_path
    name = "agent-%s.jsonl" % agent_id
    direct = os.path.join(stem, "subagents", name)
    if os.path.isfile(direct):
        return direct
    found = sorted(glob.glob(os.path.join(glob.escape(stem), "subagents", "workflows", "*", name)))
    return found[0] if found else None


def _first_text(record):
    msg = record.get("message")
    content = msg.get("content") if isinstance(msg, dict) else None
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        for part in content:
            if (isinstance(part, dict) and part.get("type") == "text"
                    and isinstance(part.get("text"), str)):
                return part["text"]
    return ""


def bind(agent_id, transcript_path):
    """The entry id this subagent was dispatched for, or None (unbound).

    Reads the transcript only up to its FIRST `type: user` record -- the
    dispatch prompt -- and requires that record's `agentId` to be the caller.
    A later user turn is a tool result and can never re-bind (design 4.4)."""
    path = subagent_transcript(transcript_path, agent_id)
    if path is None:
        return None
    try:
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                try:
                    record = json.loads(line)
                except ValueError:
                    continue
                if not isinstance(record, dict) or record.get("type") != "user":
                    continue
                if record.get("agentId") != agent_id:
                    return None
                return marker_of(_first_text(record))
    except (OSError, ValueError):
        return None
    return None


# --- THE FINDINGS COMPONENT WALK (both write guards) ------------------------
#
# #1640 (run-13 AGT-861284148). The `.panopticon` segment is found LEXICALLY
# -- here and in `write_guard_hook._is_run_folder` -- so every directory
# between the review root and the findings file is a component whose NAME the
# guard trusted and whose target it never looked at. The old rule refused a
# symlink only when the out_file's IMMEDIATE parent was named `.panopticon`; a
# real findings path is `<root>/.panopticon/runs/<tag>/findings-<group>-<domain>.json`,
# whose immediate parent is the run folder, so a target repo that commits
# `.panopticon/runs` as a link had `allowlist_from_plan` store the EXTERNAL
# realpath as a grant and the write guard resolve the reviewer's Write to
# that same external path. Install and enforcement AGREED on a destination
# outside the artifact tree, which is what makes it a hole rather than a
# mismatch -- so both of them walk, and both of them anchor.
ARTIFACT_DIR = ".panopticon"
SYMLINKED_COMPONENT = "findings output cannot pass through a symlinked directory: %s"
UNMEASURABLE_COMPONENT = ("findings output cannot pass through a directory the guard "
                          "could not measure: %s (%s)")
ESCAPED_ARTIFACT_TREE = ("findings output resolves outside the review artifact tree: "
                         "%s is not a %s path under %s")
# Refused on the DECLARED path, before anything normalises it. `abspath`
# collapses `..` lexically, so `<root>/.panopticon/runs/r1/../../../src/x.json`
# arrives at `_components` as `<root>/src/x.json` -- no `.panopticon` segment,
# therefore no walk and no anchor, therefore a grant on a source file. Today
# that path cannot be built (`groups_schema._invalid_name` rejects `..` in a
# group name and out_files are `findings-<group>-<domain>.json`), and a guard
# whose correctness rests on an upstream regex is one edit from being a hole.
# The rule is the COMPONENT, not where it lands: a `..` that stays inside the
# tree is refused too, because a declared findings path has no business
# carrying one and deciding from the destination would have to be re-decided
# at every enforcement. It names the offending out_file like its three
# siblings name theirs: `allowlist_from_plan` re-raises these with no context
# of its own, so a fan-out aborting on one bad path out of two hundred would
# otherwise say only that a `..` exists somewhere in it.
PARENT_COMPONENT = "findings output cannot contain '..': %s"
# #3607: declared or resolved, a write into the macOS Keychain is refused before
# the anchor rules run -- they say nothing about a path with no `.panopticon`.
KEYCHAIN_COMPONENT = "findings output cannot be a macOS Keychain path: %s"


def _components(path):
    """(review root, [directory component, ...]) for a path anchored in a
    `.panopticon` tree: every directory from the `.panopticon` segment's
    PARENT -- the review root -- down to the file's own parent, outermost
    first.

    (None, []) when the path carries no `.panopticon` segment. There is no
    artifact tree to anchor on then, so there is nothing for this rule to say;
    `write_guard_hook._carried_paths_this_run_owns` already refuses to carry
    such a grant forward, and the probes' sandbox plans legitimately declare
    out_files that live nowhere near an artifact tree.

    The review root itself is the outermost component checked, and nothing
    ABOVE it is: `os.path.islink` tests only a path's final component, so a
    checkout reached through a symlinked ancestor (a macOS `/tmp`, a home
    directory on another volume) is not the subject -- a review root whose own
    name is a link is.
    """
    parts = os.path.abspath(path).split(os.sep)
    if ARTIFACT_DIR not in parts:
        return None, []
    start = parts.index(ARTIFACT_DIR)
    return (os.sep.join(parts[:start]) or os.sep,
            [os.sep.join(parts[:i + 1]) or os.sep for i in range(start - 1, len(parts) - 1)])


def _component_fault(component):
    """Why this directory component may not be traversed, or "".

    A component with NO INODE passes: the plan is written before the run
    folder is created, and refusing an absent component would refuse every
    first run. A component that exists but cannot be measured DENIES -- the
    same fail-closed rule the read guards apply (#1642, fix round 1):
    a guard may not answer "allowed" about something it could not look at.
    """
    try:
        info = os.lstat(component)
    except (FileNotFoundError, NotADirectoryError):
        return ""
    except (OSError, ValueError) as exc:
        return UNMEASURABLE_COMPONENT % (component, exc)
    if stat.S_ISLNK(info.st_mode):
        return SYMLINKED_COMPONENT % component
    return ""


def _escaped_component(path):
    """Why `path` may not be trusted as a findings destination, or "".

    Two rules, and the second is not redundant. The walk is a check at a
    moment in time; the ANCHOR is what the destination must satisfy whatever
    the components looked like -- a link swapped in after the walk, a bind
    mount, a leaf that is itself a link into another tree. So the resolved
    path must still carry a `.panopticon` segment and still lie under the
    resolved review root the declared path named.
    """
    if os.pardir in str(path).split(os.sep):
        return PARENT_COMPONENT % (path,)
    try:
        keychain = (_names_keychain(os.path.abspath(path))
                    or _names_keychain(os.path.realpath(path)))
    except (ValueError, OSError, TypeError):
        return UNMEASURABLE_COMPONENT % (path, "unresolvable")
    if keychain:
        return KEYCHAIN_COMPONENT % (path,)
    root, components = _components(path)
    if root is None:
        return ""
    for component in components:
        fault = _component_fault(component)
        if fault:
            return fault
    real = os.path.realpath(path)
    real_root = os.path.realpath(root)
    if ARTIFACT_DIR not in real.split(os.sep) or not (
            real == real_root or real.startswith(real_root + os.sep)):
        return ESCAPED_ARTIFACT_TREE % (real, ARTIFACT_DIR, real_root)
    return ""


# --- THE V2 WRITE ALLOWLIST (both write guards) -----------------------------

def _parse_allowlist(loaded):
    """(mapping, error) for a parsed allowlist document. Version 2 only.

    #1571: a version-1 file is a flat list with no attribution, so honouring
    one would silently restore the batch-wide grant this format exists to
    end. A stale file must never widen a guard -- name the version and deny.
    """
    if isinstance(loaded, list):
        return None, ("write guard allowlist is a version-1 flat list, not version "
                      "%d: it records no per-entry grants, so the guard cannot tell "
                      "whose out_file a path is and denies every write until the "
                      "loop re-arms it" % ALLOWLIST_VERSION)
    if not isinstance(loaded, dict):
        return None, "write guard allowlist is malformed"
    version = loaded.get("version")
    if version != ALLOWLIST_VERSION:
        return None, ("write guard allowlist is version %r, not version %d "
                      "(per-entry grants); re-arm the guard"
                      % (version, ALLOWLIST_VERSION))
    entries = loaded.get("entries")
    if not isinstance(entries, dict):
        return None, "write guard allowlist is malformed"
    out = {}
    for eid, paths in entries.items():
        if not isinstance(eid, str) or not isinstance(paths, list):
            return None, "write guard allowlist is malformed"
        out[eid] = [p for p in paths if isinstance(p, str)]
    return out, ""


def stored(path):
    """The JSON at `path` for a writer about to replace it: None when the file is absent,
    and RuntimeError when it cannot be read, is not UTF-8 or is not JSON -- what it holds
    is then unknown, and a union that took it for empty would drop every grant in it."""
    return _stored(path)[1]


def _stored(path):
    """(text, document) of the policy file at `path`, (None, None) when it is absent;
    `stored`'s RuntimeError otherwise."""
    try:
        with open(path, encoding="utf-8", newline="") as fh:
            text = fh.read()
        return text, json.loads(text, parse_constant=_not_json)
    except FileNotFoundError:
        return None, None
    except (OSError, ValueError) as exc:
        raise RuntimeError("refusing to overwrite unreadable %s: %s" % (path, exc)) from exc


def held_before(settings_path, policy_path, script):
    """What one guard holds before an arm touches it: its policy file's `text` and `doc`,
    and whether its hook is `registered`. Raises when either file cannot be read, so the
    arm is refused before it has written anything."""
    text, doc = _stored(policy_path)
    return {"text": text, "doc": doc, "registered": _registered(_load(settings_path), script)}


def put_back(rows, ids, before):
    """`rows` with each of `ids` as `before` had it, or absent when it was not there,
    in `before`'s order: another fan-out's change to its own rows is kept."""
    out = {key: before[key] if key in ids else rows[key]
           for key in before if key in ids or key in rows}
    out.update((key, row) for key, row in rows.items() if key not in ids and key not in out)
    return out


def undo_arm(settings_path, policy_path, script, held, rows, before, document):
    """Leave one guard as `held` found it, given its policy `rows` once this arm's are out
    of them (`put_back`) and `before`, the rows `held` had. A file that says again what it
    said gets its own bytes back. A hook goes only if this arm registered it, and only
    when no grant has joined since."""
    if rows == before:
        if held["text"] is None:
            remove_policy(policy_path)
        else:
            atomic_write_text(policy_path, held["text"])
        if not held["registered"]:
            _remove_hook_entry(settings_path, script)
    elif rows:
        atomic_write_json(policy_path, document(rows))
    else:
        remove_policy(policy_path)
        if not held["registered"]:
            _remove_hook_entry(settings_path, script)


def stored_for_teardown(path):
    """`stored`, for a scoped teardown: read once more when the first read fails. Still
    unreadable, it raises: no grant in it can be shown to be the caller's own, so the
    file and its hook stay as they are. The guard denies while it cannot read its policy,
    where unregistering it would leave another fan-out unguarded."""
    try:
        return stored(path)
    except RuntimeError:
        try:
            return stored(path)
        except RuntimeError as exc:
            raise RuntimeError("left %s and its guard in place, since its grants cannot be "
                               "told apart: %s" % (path, exc.__cause__ or exc)) from exc


def remove_policy(path):
    """Unlink a guard's policy file; one that is there and will not go is an error."""
    try:
        os.remove(path)
    except FileNotFoundError:
        pass
    except OSError as exc:
        raise RuntimeError("could not remove %s: %s" % (path, exc)) from exc


def _load_allowlist(allowlist_path):
    """(mapping, error): the armed {entry id: [path]} map, or (None, why)."""
    try:
        with open(allowlist_path, encoding="utf-8") as fh:
            loaded = json.load(fh, parse_constant=_not_json)
    except (OSError, ValueError) as exc:
        return None, "write guard allowlist is unavailable: %s" % exc
    return _parse_allowlist(loaded)


# --- SETTINGS PLUMBING (driver side: install, uninstall, is_armed) ----------
#
# Every function that has to know WHICH hook it is about takes that hook's
# script path: moved here naively, `__file__` would name this module, and
# `_is_our_entry` would stop recognising any hook's entry -- an uninstall that
# orphans the entry leaves the guard armed and every later call denied.

def hook_command(*argv):
    """One hook `command` string, every element shell-quoted (#1633, SEC-A1A).

    A registered PreToolUse command is SHELL SOURCE: the host runs it through
    `sh -c`, so an interpolated element is not an argument. The `"%s"` this
    replaces stopped a space and nothing else, so a `"`, a backtick or a
    `$(...)` in an install path -- the allowlist path, the scope path, the
    checkout a hook sits in -- executed on every tool call."""
    return " ".join(shlex.quote(a) for a in argv)


def _trusted_hook_argv(script, label):
    """THIS process's interpreter, `-I -B`, and `script`'s absolute path (#495).

    #2161: a bare `python3` resolves in the CHILD's rewritten PATH
    (`executable.resolve` drops the review root) -- a fail-OPEN. `-I` keeps
    PYTHONPATH, the user site and the script's directory out of sys.path
    (#1996); it does NOT stop the interpreter's own site-packages, its `.pth`
    files or a `sitecustomize` there, which is why the interpreter is the
    driver's own, resolved here, and never a name PATH picks. `label` names
    the guard in the refusal.

    #3848: `-B` beside it. Under `-I` the hook reads no PYTHON* variable,
    PYTHONDONTWRITEBYTECODE among them, so nothing but the flag stops a hook
    start from writing `__pycache__/` beside the script: into the install,
    whatever the operator's environment asked for."""
    executable = sys.executable
    if not executable or not os.path.isabs(executable):
        raise RuntimeError("%s interpreter is unavailable or not absolute: %r"
                           % (label, executable))
    executable = os.path.realpath(executable)
    if not os.path.isfile(executable) or not os.access(executable, os.X_OK):
        raise RuntimeError("%s interpreter is unavailable: %s" % (label, executable))
    return executable, "-I", "-B", os.path.abspath(script)


# What Claude Code does with a hook that cannot answer: without this key, a hook
# that fails to start, times out or exits with an unexpected code lets the tool
# call go ahead (a fail-OPEN). "block" makes that failure do what exit 2 does:
# refuse the call. Claude Code 2.1.295 or later.
ON_FAILURE = "block"
# The oldest Claude Code that honours it is `guard_floor.MIN_CLAUDE`; a Claude host
# below it is refused before launch.

# Every form of a guard's own entry that an install has armed, newest first. Only
# the first is ever written; the rest are read as ours (`first_contact`, a headless
# run's own settings) so an entry an earlier install left armed is recognised and
# replaced at the next arm, never orphaned or halted on.
#   current            -- `-I -B`, `onFailure: block`
#   before-on-failure  -- `-I -B`, no `onFailure` (#3848 until this change)
#   before-3848        -- `-I`,    no `onFailure`
HOOK_FORMS = ("current", "before-on-failure", "before-3848")


def hook_handler(argv, baked=(), form="current"):
    """The `{"type": "command", ...}` handler running a guard's trusted `argv` with
    the `baked` policy path(s) after it, in `form`."""
    if form not in HOOK_FORMS:
        raise ValueError("unknown hook form %r" % (form,))
    if form == "before-3848":
        argv = _earlier_hook_argv(argv)
    handler = {"type": "command", "command": hook_command(*argv, *baked)}
    if form == "current":
        handler["onFailure"] = ON_FAILURE
    return handler


def _earlier_hook_argv(argv):
    """`argv`, a `_trusted_hook_argv`, as an install before #3848 armed it: `-I` alone.

    The one earlier form `first_contact.assess_session_settings` still reads as an
    install's own. A session whose guard that install left armed would otherwise
    halt at its next contact (H6) until its owner edited the settings file by
    hand. Arming replaces the entry with today's (`_write_hook_entry`)."""
    executable, *_flags, script = argv
    return executable, "-I", script


def _runs_script(command, script):
    """True when `command` invokes `script` -- quoted (#1633) or in the bare
    form an earlier version wrote.

    Tokenizing is what keeps a hook's own entry recognisable once its path is
    quoted: an escaped checkout path no longer appears verbatim, and an entry
    uninstall cannot recognise is one it orphans, leaving the guard armed. The
    substring test is the fallback for a command no shell can parse: naming
    the script is ours, else False, never a raise."""
    mine = os.path.abspath(script)
    try:
        tokens = shlex.split(command)
    except ValueError:                  # unbalanced quotes in a foreign entry
        tokens = []
    return mine in tokens or mine in command


def _is_our_entry(entry, script):
    """True for any PreToolUse entry that runs `script`, with or without a
    data path baked in. Matched on the script path rather than on dict
    equality, so uninstall still clears an entry an earlier version wrote; and
    keyed per script, so the read and write guards coexist in one file."""
    if not isinstance(entry, dict):
        return False
    for h in entry.get("hooks", []) or []:
        if isinstance(h, dict) and _runs_script(str(h.get("command", "")), script):
            return True
    return False


def _load(settings_path):
    try:
        with open(settings_path, encoding="utf-8") as fh:
            return json.load(fh)
    except FileNotFoundError:
        return {}                       # absent is fine -> a fresh settings file
    except (OSError, ValueError) as exc:
        # #1098: present but unreadable/corrupt. Returning {} let install()
        # unconditionally re-serialize a minimal file, DESTROYING the user's
        # permissions.allow/deny and unrelated hooks (a fail-open that can widen
        # session policy). Refuse instead so install() never overwrites a file it
        # could not read.
        raise RuntimeError(
            "refusing to overwrite unreadable %s: %s" % (settings_path, exc)) from exc


def atomic_write_json(path, data, indent=None, landed=None):
    """`data` as JSON, through `atomic_write_text`."""
    atomic_write_text(path, json.dumps(data, indent=indent), landed)


def atomic_write_text(path, text, landed=None):
    """Stage at `<path>.tmp`, then rename -- never writing THROUGH a symlink
    planted at that temp name (I7).

    A plain `open(tmp, "w")` follows a link. The settings, allowlist and scope
    files this writes all live where an untrusted target can reach: the run
    folder sits inside the scanned tree, and a redteam target can commit
    `<name>.tmp` as a link to any file the invoking user can write (a dotfile,
    authorized_keys), whose contents this would then replace with the guard's
    own JSON. Same class as #run9 SEC-X0X, which `runio._open_w_nofollow`
    closed for `.panopticon` artifacts.

    Spelled with os flags rather than by calling that helper: this module may
    import nothing under `scripts` (see the module docstring).
    O_EXCL|O_NOFOLLOW refuses both a symlink and a stale regular leftover, so
    the leftover is removed first and the open then creates a fresh file or
    fails loudly -- it never silently writes somewhere else.

    `landed`, when given, is called with `path` once this write has REPLACED it, even
    when an interrupt arrives right after the rename: the staged file is then gone. A
    write that failed before the rename calls nothing.
    """
    parent = os.path.dirname(path) or "."
    os.makedirs(parent, exist_ok=True)
    tmp = path + ".tmp"
    if os.path.islink(tmp) or os.path.exists(tmp):
        os.unlink(tmp)                  # drop the LINK, never follow it
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL
                 | getattr(os, "O_NOFOLLOW", 0), 0o600)
    with os.fdopen(fd, "w", encoding="utf-8", newline="") as fh:
        fh.write(text)
        fh.flush()
        os.fsync(fh.fileno())
    try:
        os.replace(tmp, path)
    finally:
        if landed is not None and not os.path.lexists(tmp):
            landed(path)


def _write_hook_entry(settings_path, script, entry):
    """Register `entry` in place of every PreToolUse entry that runs `script`. A file that
    already registers exactly `entry` is left as it is, byte for byte."""
    settings = _load(settings_path)
    hooks = settings.setdefault("hooks", {})
    if [h for h in hooks.get("PreToolUse", []) if _is_our_entry(h, script)] == [entry]:
        return
    pre = [h for h in hooks.get("PreToolUse", []) if not _is_our_entry(h, script)]
    pre.append(entry)
    hooks["PreToolUse"] = pre
    atomic_write_json(settings_path, settings, indent=2)


def _remove_hook_entry(settings_path, script):
    settings = _load(settings_path)
    hooks = settings.get("hooks", {})
    if "PreToolUse" not in hooks:
        return
    hooks["PreToolUse"] = [h for h in hooks["PreToolUse"] if not _is_our_entry(h, script)]
    if not hooks["PreToolUse"]:
        del hooks["PreToolUse"]
    if not hooks:
        settings.pop("hooks", None)
    atomic_write_json(settings_path, settings, indent=2)


def _armed(settings_path, script):
    """Whether the settings file at `settings_path` registers `script`; an
    unreadable file is not armed."""
    try:
        with open(settings_path, encoding="utf-8") as fh:
            settings = json.load(fh)
    except (OSError, ValueError):
        return False
    # #1633: the same predicate uninstall removes by. A literal command comparison
    # read an entry written by ANY other version -- including every pre-quoting one
    # -- as disarmed, so a guard that was in fact armed reported clear.
    return _registered(settings, script)


def _registered(settings, script):
    hooks = (settings.get("hooks") or {}).get("PreToolUse") or []
    return any(_is_our_entry(entry, script) for entry in hooks)


# --- WHERE A HOOK'S POLICY FILE IS, AND WHAT IT DENIED -----------------------

def resolve_policy_path(env_name, argv_path, filename):
    """The env override, then the path `install()` baked into the hook command, then a
    walk up from the cwd: `_resolve_allowlist_path`'s order, whose docstring says why."""
    env_path = os.environ.get(env_name)
    if env_path and os.path.isfile(env_path):
        return env_path
    if argv_path:
        # Returned even when absent: the guard is fail-closed, and an install that named a file which
        # then vanished must DENY, never fall back to some other tree's policy and its grants.
        return argv_path
    cur = os.path.abspath(os.getcwd())
    while True:
        candidate = os.path.join(cur, ARTIFACT_DIR, filename)
        if os.path.isfile(candidate):
            return candidate
        parent = os.path.dirname(cur)
        if parent == cur:
            break
        cur = parent
    return os.path.join(ARTIFACT_DIR, filename)


# #3234: a host's denial row says what was denied, never why, and only the hook knows why. So the
# hook leaves its own reason beside the policy file, for `Ledger.record` to join by `tool_use_id`.
# Nothing else reads this file: no done predicate, no tally. A launched agent reaches it through no
# grant: its read scope is exact files, and its write grant is its own out_file.
# --- VENDORED from redact.py: `EDGE_WINDOW`, `whole_units` and `_cut_unit`, byte for
# byte, pinned in tests/tools/test_redact_before_cut.py. This module may import nothing under
# `scripts`, so a hook has no redactor: what it writes is redacted later, by the
# ledger, and a redactor can only mask a credential that is whole. So where a hook
# bounds a value it keeps nothing of the unit its cut went through (`cut_to`).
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


#: What `cut_to` leaves of a text it could keep no part of.
NOTHING_KEPT = "[cut: %d characters with no break in the first %d; none kept]"


def cut_to(text, cap):
    """`text` cut to `cap` characters, with nothing kept of the line, the quoted
    string or the word the cut went through (`whole_units`). A text that fits is
    returned as it is.

    With no line break, quote or blank in what the cut leaves, the whole of it is
    one run the cut went through, and none of it is kept: a marker with the length
    stands in its place. `whole_units` keeps such a run as cut, which is argued for
    its 64 KiB window; a hook cuts at a few hundred characters, and a URL with a
    token in its query is longer than that and has no break in it."""
    if len(text) <= cap:
        return text
    head = text[:cap]
    if not any(mark in head for mark in ("\n", '"', "'", " ", "\t", "\r")):
        return NOTHING_KEPT % (len(text), cap)
    return whole_units(head, lost_tail=True)


DENIALS_FILE = "guard-denials.jsonl"
DENIALS_CAP = 4 * 1024 * 1024         # one looping agent must not fill the run folder
DENIAL_REASON_CAP = 400
_DENIAL_ID_CAP = 128
_DENIAL_WAIT_SECONDS = 0.25


def _append_denial(path, line):
    """One `O_APPEND` write per line, so parallel launches sharing the file cannot interleave."""
    fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    try:
        info = os.fstat(fd)
        if (stat.S_ISREG(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o600
                and info.st_size < DENIALS_CAP):
            os.write(fd, line)
    finally:
        os.close(fd)


def _append_denial_quietly(path, line):
    try:
        _append_denial(path, line)
    except OSError:
        pass                          # the deny is already out; the record is only a record


def record_denial(policy_path, payload, reason):
    """Leave `reason` for the ledger, AFTER the hook has printed its deny. Never raises, and waits
    at most `_DENIAL_WAIT_SECONDS`: the host waits for this process, so a slow or full disk must
    not hold up a decision that is already made.

    Not in the flat `.panopticon/` of a setup run: `setup-scan` alone holds a directory grant, over
    the whole root, so that one role could read the file."""
    try:
        import threading              # here: an allowed call never pays for it
        run_dir = os.path.dirname(os.path.abspath(policy_path))
        tool_use_id = payload.get("tool_use_id")
        if os.path.basename(run_dir) == ARTIFACT_DIR or not isinstance(tool_use_id, str):
            return
        line = json.dumps({"tool_use_id": tool_use_id[:_DENIAL_ID_CAP],
                           "tool_name": str(payload.get("tool_name"))[:_DENIAL_ID_CAP],
                           "reason": cut_to(str(reason), DENIAL_REASON_CAP)}) + "\n"
        writer = threading.Thread(target=_append_denial_quietly, daemon=True,
                                  args=(os.path.join(run_dir, DENIALS_FILE), line.encode()))
        writer.start()
        writer.join(_DENIAL_WAIT_SECONDS)
    except Exception:  # noqa: BLE001 -- the deny is already printed; nothing here may change it
        pass


# --- THE LOADER --------------------------------------------------------------
#
# The loader stanza is the one piece that cannot live here, because it is what
# finds this file. Each guard hook carries it byte for byte between these two
# markers, and tests/test_guard_rules.py pins the three copies equal to each
# other: edit one, paste the result into the other two.
LOADER_BEGIN = "# --- GUARD RULES LOADER (#3273 cut 11) ---"
LOADER_END = "# --- END GUARD RULES LOADER ---"

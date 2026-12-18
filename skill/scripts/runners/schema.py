"""The output-schema argv rules (D10 ruling 3), split out of `runners/base.py`.

A cohesive piece with one subject: the ONE value on a launch's argv that did
not come from this process's own constants. `output_schema` travels on an
entry through `.panopticon/dispatch-request.json`, which lives INSIDE the
reviewed tree, so every rule about it -- may this path be read at all, does
this CLI take the file or its text, how big may that text be -- belongs
together rather than beside the pool and the process bookkeeping.

Moved here unchanged (#1732) because `base.py` sat at 695 of the 700-line
package ceiling and `RunResult.stderr` had to fit. #3272 moved Codex's
strict-subset compatibility screen to CI: runtime owns path containment and
argv shape, while tests prove the finite generation-schema set we ship. `base`
does not re-export these names (layout rule 4 -- one name, one module, one
patch target), so every caller names this module instead.
"""
import hashlib
import json
import os
import re
import stat

import scripts._version as version
import scripts.run_stamp as run_stamp


def published_schema(path):
    """`path` resolved, when it is one of the JSON Schemas panopticon PUBLISHES
    under `skill/reference/`, or an intact snapshot of one (`admitted_snapshot`, #3958);
    None for anything else.

    The containment rule for the one argv value a target could otherwise
    choose. An entry travels through `.panopticon/dispatch-request.json`, which
    lives inside the reviewed tree, so `output_schema` is the only path on a
    launch's argv that did not come from this process's own constants. Only a
    published schema is ever handed to a host CLI: a file that does not exist,
    or one outside that directory, reads as no schema at all rather than as an
    argument. `codex_host.validate_command` re-applies this to the FINISHED
    argv -- one rule, two places it has to hold.
    """
    if not isinstance(path, str) or not path:
        return None
    snapshot = admitted_snapshot(path)          # #3958: the one other admitted directory
    if snapshot is not None:
        return snapshot
    root = os.path.realpath(version.reference_path())
    real = os.path.realpath(path)
    if not real.startswith(root + os.sep) or not os.path.isfile(real):
        return None
    return real


# The largest token `inline_schema` will put on an argv. Linux caps a single
# argv string at MAX_ARG_STRLEN (128 KiB) and `execve` answers E2BIG, which
# the runner reports as a failed entry -- three burned launches per entry,
# the exact failure this helper exists to prevent. `skill/reference/` also
# publishes `ocrdb-0.7.0.json` (~590 KB compacted), and a rewritten
# `dispatch-request.json` can name any published file, so the cap is what
# keeps "published" from meaning "launchable". Half the kernel limit, well
# above every schema stamped on an entry today (the largest,
# report-schema.json, compacts to ~40 KB).
INLINE_SCHEMA_MAX = 65536


def inline_schema(path):
    """The published schema at `path` as one line of JSON, for a CLI that takes
    the schema TEXT on its argv; None when `path` is not a published schema
    (`published_schema` is applied HERE, not only by the caller: a helper that
    opened whatever it was handed would turn the one target-chosen argv value
    into an arbitrary-file read that reaches the CLI), when the file is not a
    JSON object, or when the text exceeds `INLINE_SCHEMA_MAX`.

    Two CLIs, two shapes, one helper that used to know only one of them:
    codex's `--output-schema <FILE>` takes a path, claude's `--json-schema
    <schema>` takes the JSON itself. MEASURED 2026-09-20 on claude 2.1.276:
    the path form is refused ("--json-schema is not valid JSON: JSON Parse
    error: Unrecognized token '/'"), exit 1 in ~120 ms with no envelope -- so
    every return_json entry of every checkpoint burned its three launches, and
    run 14's tool-verify round (103 entries) stopped the driver. The `--help`
    probe that marks the flag `advertised` reads the flag's NAME and cannot
    see its shape; this is where the shape lives, and `probes/shape.py` is
    where it is now MEASURED once per run rather than assumed.

    None, not a raise, for a file that does not parse: the persist layer
    independently validates the reply against its broad role schema on
    receipt, so a launch without the flag is the fail-safe and a launch the
    CLI refuses is not."""
    path = published_schema(path)
    if path is None:
        return None
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict):
        return None
    text = json.dumps(data, separators=(",", ":"))
    if len(text) > INLINE_SCHEMA_MAX:
        return None
    return text


def schema_argv(flag, entry, inline=False):
    """The two argv tokens that constrain one launch's output, or [] (D10
    ruling 3). Empty whenever the family declares no flag, the entry names no
    schema, or the path it names is not published -- so a caller can append the
    result unconditionally. `inline=True` hands the CLI the schema's JSON text
    instead of its path (`inline_schema`); the containment rule is the same
    either way, only a published file is ever read."""
    schema = published_schema(entry.get("output_schema") if isinstance(entry, dict) else None)
    if not (flag and schema):
        return []
    if inline:
        schema = inline_schema(schema)
        if schema is None:
            return []
    return [*flag, schema]


# #3958: the ONE other directory a schema on an argv may come from. The shape proof
# hashes the bytes it launches, and a published file can change between that read and
# the provider's: so the loop snapshots each schema it hands into this private,
# content-addressed directory and hands the snapshot instead. A snapshot is admitted
# only as exactly what its name says it is -- `<sha256 of its bytes>.json`, a regular
# file no larger than INLINE_SCHEMA_MAX, in a directory that is the operator's own and
# closed to everyone else. Nothing else under the state directory is admitted.
SNAPSHOT_DIRNAME = "schemas"
_SNAPSHOT_NAME = re.compile(r"\A[0-9a-f]{64}\.json\Z")


def snapshot_dir():
    """The realpath of the one snapshot directory, `$PANOPTICON_STATE_DIR/schemas`."""
    return os.path.realpath(os.path.join(run_stamp.state_dir(), SNAPSHOT_DIRNAME))


def _private_dir(path):
    """Whether `path` is a real directory, the current user's, with no group/other bits."""
    try:
        info = os.lstat(path)
    except OSError:
        return False
    return (stat.S_ISDIR(info.st_mode) and info.st_uid == os.getuid()
            and not info.st_mode & 0o077)


def _snapshot_root():
    """`snapshot_dir()` when it may admit anything: `$PANOPTICON_STATE_DIR/schemas` is
    itself no symlink and is private. The state directory above it may sit behind a
    link (macOS's /tmp); the one directory that admits files may not."""
    configured = os.path.join(run_stamp.state_dir(), SNAPSHOT_DIRNAME)
    root = os.path.realpath(configured)
    if os.path.islink(configured) or not _private_dir(root):
        return None
    return root


def _bounded_bytes(path):
    """The bytes of the regular file `path`, opened without following a link, or None
    when it is not one or exceeds INLINE_SCHEMA_MAX."""
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
                     | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NONBLOCK", 0))
    except OSError:
        return None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size > INLINE_SCHEMA_MAX:
            return None
        chunks, size = [], 0
        while size <= INLINE_SCHEMA_MAX:
            chunk = os.read(fd, INLINE_SCHEMA_MAX + 1 - size)
            if not chunk:
                break
            chunks.append(chunk)
            size += len(chunk)
        data = b"".join(chunks)
        return data if len(data) <= INLINE_SCHEMA_MAX else None
    except OSError:
        return None
    finally:
        os.close(fd)


def admitted_snapshot(path):
    """`path` when it is an intact snapshot in the one snapshot directory; else None.

    Checked on the path AS GIVEN, never repaired. It must already be spelled canonically
    -- normalized, and its realpath exactly `<snapshot dir>/<name>` -- so the file read,
    hashed and returned is the very file the argv names: `$STATE/lnk/../schemas/<sha>.json`
    normalizes to the right spelling but the OS resolves `lnk` first (#3958 review). Then
    the directory must be private, the name `<64 lowercase hex>.json`, the file regular and
    not a link, within INLINE_SCHEMA_MAX, and the sha256 of a bounded read equal to its name."""
    if not isinstance(path, str) or not path or not os.path.isabs(path):
        return None
    if os.path.normpath(path) != path:
        return None
    root = _snapshot_root()
    parent, name = os.path.split(path)
    if root is None or parent != root or not _SNAPSHOT_NAME.match(name):
        return None
    canonical = os.path.join(root, name)
    if os.path.realpath(path) != canonical:
        return None
    try:
        if not stat.S_ISREG(os.lstat(canonical).st_mode):
            return None
    except OSError:
        return None
    data = _bounded_bytes(canonical)
    if data is None or hashlib.sha256(data).hexdigest() + ".json" != name:
        return None
    return canonical


def snapshot_schema(path):
    """Snapshot the published schema at `path`: `(snapshot path, sha256)`, or None.

    The boundary is checked BEFORE any read (`published_schema`); the bytes are read
    once, bounded, and the digest is of exactly those bytes. An existing snapshot of the
    same name is reused only when it is admitted as intact, and is never overwritten:
    one whose bytes differ is refused. None means no snapshot, and the caller launches
    without the flag rather than hand bytes no proof is bound to."""
    source = published_schema(path)
    if source is None:
        return None
    return store_snapshot(_bounded_bytes(source))


def snapshot_bytes(path):
    """The bytes of the intact snapshot `path` (`admitted_snapshot`), or None (#3961)."""
    admitted = admitted_snapshot(path)
    return None if admitted is None else _bounded_bytes(admitted)


def store_snapshot(data):
    """Write `data` into the snapshot directory under its own sha256: `(path, sha256)`, or None.

    The one writer behind `snapshot_schema`, and (#3961) behind the per-cell targeted
    projections the loop derives from a snapshot it already holds. Bytes larger than
    INLINE_SCHEMA_MAX, or anything but bytes, are refused before anything is written."""
    if not isinstance(data, bytes) or len(data) > INLINE_SCHEMA_MAX:
        return None
    digest = hashlib.sha256(data).hexdigest()
    try:
        os.makedirs(snapshot_dir(), mode=0o700, exist_ok=True)
    except OSError:
        return None
    root = _snapshot_root()
    if root is None:
        return None
    target = os.path.join(root, digest + ".json")
    if os.path.lexists(target):
        return (target, digest) if admitted_snapshot(target) else None
    temporary = os.path.join(root, ".%s.%d.tmp" % (digest, os.getpid()))
    try:
        fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL
                     | getattr(os, "O_NOFOLLOW", 0), 0o600)
        try:
            view = memoryview(data)
            while view:                       # a short write must not become a snapshot
                written = os.write(fd, view)
                if written <= 0:
                    raise OSError("no progress writing the schema snapshot")
                view = view[written:]
            os.fchmod(fd, 0o400)
            os.fsync(fd)
        finally:
            os.close(fd)
        try:
            os.link(temporary, target)        # never replaces: EEXIST if one appeared
        except FileExistsError:
            pass
    except OSError:
        return None
    finally:
        try:
            os.unlink(temporary)
        except OSError:
            pass
    return (target, digest) if admitted_snapshot(target) else None

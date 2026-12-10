"""Codex's stdio MCP read surface, bound to one armed dispatch entry.

No host launch or review workflow lives here. Paths are matched lexically to
the driver's realpath-normalised grants, then opened component by component
without following links. Platforms without secure descriptor-relative opens
fail closed; a sandbox or a prompt is not this server's policy boundary.
"""
from typing import Any
from contextlib import contextmanager
import fnmatch
import json
import os
import stat
import sys


MAX_REQUEST_BYTES = 64 * 1024
MAX_FILE_BYTES = 1024 * 1024
MAX_OUTPUT_CHARS = 48 * 1024
MAX_FILES = 4096
MAX_DIRECTORIES = 512
MAX_ENTRIES = 20000
MAX_SEARCH_BYTES = 8 * MAX_FILE_BYTES
# The Codex config key becomes the namespace prefix for every broker tool.
# Launch policy, shell emission and live probes all consume this one value.
MCP_SERVER_KEY = "panopticon_scope"
SCOPE_KEYS = ("files", "dirs", "reads")
# Directory NAMES and basename GLOBS the walk skips at every depth. A directory
# grant is the whole repository for the setup scan, and a checkout's VCS store
# and dependency trees hold far more entries than its source does -- walking
# them exhausts the caps below before a single reviewable file is reached,
# which is what made list_files unusable on any real target.
#
# These MUST stay equal to discovery_scope.EXCLUDE_DIRS / EXCLUDE_DIR_GLOBS, which
# say what the agentic scan prunes and carry the "single maintenance point"
# comment: a name here that is not there means Codex and Claude cover the same
# tree differently, silently. They are duplicated rather than imported because
# codex_host.safety_config() launches this module as `sys.executable -I -B
# <path>`, and -I implies -P: the script's directory is off sys.path, so the
# broker is stdlib-only by construction. tests/test_codex_read_tools.py::
# test_the_exclusion_list_matches_the_one_discovery_prunes pins the equality.
#
# The two additions are `.panopticon` and `.worktrees`. Discovery reaches the
# same answer through git -- its surface is `git ls-files --exclude-standard`,
# so everything the target ignores is already gone -- and the broker has no
# git; both are in this repo's .gitignore, which that same test checks.
EXCLUDED_DIRECTORIES = (
    ".eggs", ".git", ".hg", ".mypy_cache", ".panopticon", ".pytest_cache",
    ".ruff_cache", ".svn", ".tox", ".venv", ".worktrees", "__pycache__",
    "htmlcov", "node_modules", "tmp", "venv",
)
EXCLUDED_DIRECTORY_GLOBS = ("*.egg-info",)
# N-M2: what the walk actually did. The old wording, "N of M entries
# shown", paired the PATTERN-FILTERED count with the ENUMERATED count --
# "1 of 5" over a thirteen-file tree -- which is two different questions.
TRUNCATION_NOTE = "[truncated: enumeration stopped at %d files; pass path= to narrow]"
# #2839: how `_open` opens the directories it only PASSES THROUGH -- every
# component above the one a call lists or reads. Opening a directory O_RDONLY
# needs READ permission on it, and passing through one needs only SEARCH, so a
# read-only walk from `/` refused a review root under a directory that grants
# `--x` and not `r` (`drwx--x--x`, the shape of a per-tenant parent) although
# the kernel let the path be traversed -- every tool, and `load_reader` before
# any of them, answered `Permission denied: '<that component>'`. O_PATH (Linux)
# and O_SEARCH (macOS, BSD; CPython exposes it on macOS from 3.13) open a
# directory for traversal alone. O_DIRECTORY and O_NOFOLLOW stay on every step,
# so a symlink component still fails (ENOTDIR), and the FINAL component is still
# opened O_RDONLY: `os.scandir(fd)` needs a readable descriptor and so does
# `os.read`. Where neither flag exists the walk stays read-only, as before, and
# such a root fails closed. Read at call time so a test can stand in the
# flagless branch on every platform.
TRAVERSAL_FLAG = getattr(os, "O_PATH", None)
if TRAVERSAL_FLAG is None:
    TRAVERSAL_FLAG = getattr(os, "O_SEARCH", None)


def _tool(name, description, properties, required=()):
    return {"name": name, "description": description, "annotations": {
        "readOnlyHint": True, "destructiveHint": False,
        "openWorldHint": False, "idempotentHint": True}, "inputSchema": {
        "type": "object", "properties": properties, "required": list(required),
        "additionalProperties": False}}


TOOLS = [
    _tool("read_file", "Read bounded, numbered lines of one file in this entry's scope.", {
        "path": {"type": "string"}, "offset": {"type": "integer", "minimum": 1},
        "limit": {"type": "integer", "minimum": 1, "maximum": 1000}}, ("path",)),
    _tool("search", "Literal substring search. File-only scopes require an explicit file path.", {
        "pattern": {"type": "string"}, "path": {"type": "string"}}, ("pattern",)),
    _tool("list_files", "List files within this entry's directory grants; no file-only listing. "
          + "Pass path to list one granted subdirectory.", {
        "pattern": {"type": "string"}, "path": {"type": "string"}}),
]


def _excluded_dir(name):
    """Discovery's `_is_excluded_dir`, over the copies above."""
    return (name in EXCLUDED_DIRECTORIES
            or any(fnmatch.fnmatchcase(name, glob) for glob in EXCLUDED_DIRECTORY_GLOBS))


def _path(value, cwd):
    if not isinstance(value, str) or not value or "\0" in value or len(value) > 8192:
        raise ValueError("invalid scope path")
    return os.path.abspath(os.path.join(cwd, value))


# --- VENDORED from guard_rules.py (#3273 cut 11): `_under`, `_names_keychain`,
# `_in_dir_grant` and `SCOPE_KEYS` above, byte for byte, pinned in
# tests/test_guard_rules.py.
# This broker is launched `sys.executable -I -B <path>` (codex_host.safety_config),
# so it cannot import a sibling either; it is an MCP server rather than a hook,
# and these 35 lines are all it shares -- less than the guard hooks' loader
# stanza and the second failure path it would add to the broker's protocol.
def _under(path, directory):
    """Separator-bounded prefix test: /repo admits /repo/x, never /repo-other.

    The `or os.sep` is the ROOT edge: with `/` as the grant, `rstrip(os.sep)`
    leaves "" and every absolute path starts with os.sep, so without it the
    grant would admit the whole filesystem (ARC-1784455652/#1767)."""
    directory = directory.rstrip(os.sep) or os.sep
    return path == directory or path.startswith(directory + os.sep)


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


@contextmanager
def _open(path, *, directory=False):
    """Open a regular file/directory without any symlink traversal, even races.

    O_NOFOLLOW stops symlinks; a hard link out of the reviewed tree is a
    first-contact halt (H4, #3271), so it never reaches a grant.

    #2839: the components above the last are opened with TRAVERSAL_FLAG where
    the platform has one, so a directory this walk only passes through needs
    search permission and not read; the last component is opened to read.
    """
    if (os.name != "posix" or not hasattr(os, "O_NOFOLLOW")
            or os.open not in os.supports_dir_fd or os.scandir not in os.supports_fd):
        raise ValueError("secure read scope opens unavailable on this platform")
    common = os.O_NOFOLLOW | os.O_NONBLOCK | getattr(os, "O_CLOEXEC", 0)
    read_flags = os.O_RDONLY | common
    walk_flags = read_flags if TRAVERSAL_FLAG is None else TRAVERSAL_FLAG | common
    parts = [part for part in path.split(os.sep) if part]
    # `/` itself is the last component of the root path and is then read.
    fd = os.open(os.sep, (walk_flags if parts else read_flags) | os.O_DIRECTORY)
    try:
        for index, part in enumerate(parts):
            last = index == len(parts) - 1
            flags = (read_flags if last else walk_flags) | (
                os.O_DIRECTORY if directory or not last else 0)
            child = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = child
        info = os.fstat(fd)
        if not (stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode)):
            raise ValueError("read scope permits regular files only")
        yield fd
    finally:
        os.close(fd)


def _read(path):
    with _open(path) as fd:
        chunks, remaining = [], MAX_FILE_BYTES + 1
        while remaining:
            chunk = os.read(fd, min(remaining, 65536))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
    data = b"".join(chunks)
    return data[:MAX_FILE_BYTES].decode("utf-8", errors="replace"), len(data) > MAX_FILE_BYTES


def _result(text, error=False):
    if len(text) > MAX_OUTPUT_CHARS:
        text = text[:MAX_OUTPUT_CHARS] + "\n[output truncated]"
    return {"content": [{"type": "text", "text": text}], "isError": error}


class Reader:
    def __init__(self, scope, cwd):
        self.cwd = os.path.realpath(cwd)
        if not isinstance(scope, dict):
            raise ValueError("missing or malformed read scope")
        self.scope = {}
        for key in SCOPE_KEYS:
            values = scope.get(key, [])
            if (not isinstance(values, list) or len(values) > MAX_FILES
                    or any(not isinstance(v, str) or not os.path.isabs(v) for v in values)):
                raise ValueError("malformed read scope " + key)
            self.scope[key] = frozenset(_path(value, self.cwd) for value in values)

    def _require(self, path, *, directory=False):
        """Refuse `path` unless a grant covers it. `directory=True` asks only
        about directory grants."""
        under = any(_in_dir_grant(path, d) for d in self.scope["dirs"])
        exact = not directory and (path in self.scope["files"] or path in self.scope["reads"])
        if _names_keychain(path) or not (under or exact):      # #3607
            raise ValueError("Denied: %s is outside this entry's read scope" % path)

    def _files(self, directories):
        """Bounded descriptor-based enumeration; never walk linked directories.

        Returns (files, truncated). A cap STOPS the walk and marks the answer
        truncated rather than refusing it: refusing made the only Glob a Codex
        reviewer has fail outright on every repository larger than the caps,
        while advising it to "narrow the path" -- which list_files had no way
        to accept. A bounded listing plus an explicit truncation line is both
        honest and actionable; `path` is how the reviewer narrows.
        """
        pending, found, visited, examined = sorted(directories, reverse=True), set(), 0, 0
        truncated = False
        while pending and not truncated:
            directory = pending.pop()
            visited += 1
            if visited > MAX_DIRECTORIES:
                truncated = True
                break
            children, here = [], []
            with _open(directory, directory=True) as fd, os.scandir(fd) as entries:
                for entry in entries:
                    examined += 1
                    if examined > MAX_ENTRIES:
                        truncated = True
                        break
                    path = os.path.join(directory, entry.name)
                    if _names_keychain(path):      # #3607: never listed, never searched
                        continue
                    if entry.is_dir(follow_symlinks=False):
                        if not _excluded_dir(entry.name):
                            children.append(path)
                    elif entry.is_file(follow_symlinks=False):
                        here.append(path)
            # R23-M1: the cap trips inside ONE directory, so that directory's
            # files have to be ordered before the cap sees them or which of
            # them survives is whatever readdir felt like -- the half of the
            # stability claim that pushing children reverse-sorted does not
            # buy. The whole directory is read first because a lexicographic
            # prefix cannot be known from a partial read.
            for path in sorted(here):
                found.add(path)
                # N-M1: `>` not `>=`. Stopping ON the MAX_FILES-th file marked
                # a listing truncated before anything had been dropped, and
                # told the reviewer to narrow a path that was already whole.
                if len(found) > MAX_FILES:
                    found.discard(path)
                    truncated = True
                    break
            # N-M2: `pending` is a LIFO stack, so pushing this directory's
            # children reverse-sorted makes the walk DESCEND lexicographically.
            # With the sort above, a truncated listing is the tree's true
            # lexicographic prefix on every filesystem, not a sorted view of an
            # arbitrary subset.
            pending.extend(sorted(children, reverse=True))
        return sorted(found), truncated

    def _roots(self, arguments):
        """The directory grants one enumeration walks: all of them, or the
        single granted subtree `path` names (checked exactly like a read)."""
        if "path" in arguments:
            path = _path(arguments["path"], self.cwd)
            self._require(path, directory=True)
            return [path]
        if not self.scope["dirs"]:
            raise ValueError("listing outside directory scope denied; use an explicit granted file")
        return sorted(self.scope["dirs"])

    def _read_file(self, arguments):
        path = _path(arguments["path"], self.cwd)
        self._require(path)
        offset, limit = arguments.get("offset", 1), arguments.get("limit", 200)
        if (type(offset) is not int or type(limit) is not int
                or not 1 <= offset <= 100000 or not 1 <= limit <= 1000):
            raise ValueError("offset/limit outside bounded read range")
        data, truncated = _read(path)
        lines = data.splitlines()
        text = "\n".join("%s:%d:%s" % (path, n + 1, lines[n])
                         for n in range(offset - 1, min(len(lines), offset - 1 + limit)))
        if truncated or len(lines) > offset - 1 + limit:
            text += "\n[file truncated; request a narrower line range]"
        return _result(text)

    def _list_files(self, arguments, pattern):
        files, truncated = self._files(self._roots(arguments))
        shown = [path for path in files
                 if fnmatch.fnmatchcase(os.path.relpath(path, self.cwd), pattern)]
        text = "\n".join(shown)
        if truncated:
            text += ("\n" if text else "") + TRUNCATION_NOTE % len(files)
        return _result(text)

    def _search_paths(self, arguments):
        """Select a file or bounded directory walk under the existing grants."""
        walk_truncated = False
        if "path" in arguments:
            path = _path(arguments["path"], self.cwd)
            self._require(path)
            # Directory classification also refuses symlinks and nonregular files.
            try:
                with _open(path):
                    pass
                files = [path]
            except (IsADirectoryError, ValueError):
                files, walk_truncated = self._files(self._roots(arguments))
        else:
            if not self.scope["dirs"]:
                raise ValueError("search outside directory scope denied; supply an explicit granted file")
            files, walk_truncated = self._files(self._roots(arguments))
        return files, walk_truncated

    def _search(self, arguments, pattern):
        files, walk_truncated = self._search_paths(arguments)
        matches = []
        total = 0
        for path in files:
            self._require(path)
            data, truncated = _read(path)
            total += len(data.encode("utf-8"))
            for number, line in enumerate(data.splitlines(), 1):
                if pattern in line:
                    matches.append("%s:%d:%s" % (path, number, line))
                    if len(matches) >= 200 or sum(map(len, matches)) >= MAX_OUTPUT_CHARS:
                        return _result("\n".join(matches + ["[search truncated]"]))
            if truncated or total >= MAX_SEARCH_BYTES:
                return _result("\n".join(matches + ["[search truncated; pass path= to narrow]"]))
        tail = [TRUNCATION_NOTE % len(files)] if walk_truncated else []
        return _result("\n".join(matches + tail))

    def call(self, name, arguments):
        try:
            descriptor = next((tool for tool in TOOLS if tool["name"] == name), None)
            if descriptor is None:
                raise ValueError("unknown read tool")
            schema = descriptor["inputSchema"]
            if (not isinstance(arguments, dict) or set(arguments) - set(schema["properties"])
                    or set(schema["required"]) - set(arguments)):
                raise ValueError("invalid read tool arguments")
            if name == "read_file":
                return self._read_file(arguments)
            pattern = arguments.get("pattern", "*")
            if not isinstance(pattern, str) or not pattern or len(pattern) > 4096:
                raise ValueError("invalid bounded search/list pattern")
            if name == "list_files":
                return self._list_files(arguments, pattern)
            return self._search(arguments, pattern)
        except (OSError, ValueError, TypeError) as exc:
            return _result("Read tool refused: " + str(exc), error=True)


def load_reader(env=None, cwd=None):
    env = os.environ if env is None else env
    entry_id, scope_path = env.get("PANOPTICON_ENTRY_ID"), env.get("PANOPTICON_READ_SCOPE")
    if (not isinstance(entry_id, str) or not entry_id or not isinstance(scope_path, str)
            or not scope_path or not os.path.isabs(scope_path)):
        raise ValueError("missing read scope entry/path binding")
    # The scope file is the env BINDING, named by PANOPTICON_READ_SCOPE, which
    # the launcher sets -- not something a grant admits.
    data, truncated = _read(scope_path)
    if truncated:
        raise ValueError("armed read scope is too large")
    scopes = json.loads(data)
    if not isinstance(scopes, dict) or entry_id not in scopes:
        raise ValueError("armed read scope does not name this entry")
    return Reader(scopes[entry_id], cwd or env.get("PANOPTICON_REVIEW_ROOT") or os.getcwd())


def serve(reader, source, sink, binding_error=None):
    """Newline-delimited MCP JSON-RPC; injectable streams keep tests offline."""
    while True:
        line = source.readline(MAX_REQUEST_BYTES + 1)
        if not line:
            return
        if len(line) > MAX_REQUEST_BYTES:
            sink.write(json.dumps({"jsonrpc": "2.0", "id": None, "error": {
                "code": -32700, "message": "request exceeds bounded input size"}}) + "\n")
            sink.flush()
            return
        request_id = None
        try:
            request = json.loads(line)
            if not isinstance(request, dict) or request.get("jsonrpc") != "2.0":
                raise ValueError("invalid JSON-RPC request")
            if "id" not in request:
                continue
            if type(request["id"]) not in (str, int, type(None)):
                raise ValueError("invalid request id")
            request_id = request["id"]
            method, params = request.get("method"), request.get("params", {})
            if not isinstance(params, dict):
                raise ValueError("invalid request parameters")
            if method == "initialize":
                version = params.get("protocolVersion")
                result: dict[str, Any] = {"protocolVersion": version if version in (
                    "2024-11-05", "2025-03-26", "2025-06-18") else "2025-06-18",
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "panopticon-read-scope", "version": "1.0"}}
            elif method == "ping":
                result = {}
            elif method == "tools/list":
                result = {"tools": TOOLS}
            elif method == "resources/list":
                result = {"resources": []}
            elif method == "resources/templates/list":
                result = {"resourceTemplates": []}
            elif method == "tools/call":
                result = (_result("Read scope binding unavailable: " + binding_error, error=True)
                          if binding_error else reader.call(params.get("name"), params.get("arguments", {})))
            else:
                sink.write(json.dumps({"jsonrpc": "2.0", "id": request_id, "error": {
                    "code": -32601, "message": "method not found"}}) + "\n")
                sink.flush()
                continue
            response = {"jsonrpc": "2.0", "id": request_id, "result": result}
        except json.JSONDecodeError:
            response = {"jsonrpc": "2.0", "id": request_id, "error": {
                "code": -32700, "message": "invalid JSON"}}
        except (ValueError, TypeError, RecursionError) as exc:
            response = {"jsonrpc": "2.0", "id": request_id, "error": {
                "code": -32600, "message": "invalid request: " + str(exc)}}
        sink.write(json.dumps(response) + "\n")
        sink.flush()


def main():
    try:
        reader = load_reader()
    except (OSError, ValueError, TypeError, RecursionError) as exc:
        print("panopticon read broker: read scope binding unavailable: %s" % exc,
              file=sys.stderr, flush=True)
        return 1
    serve(reader, sys.stdin, sys.stdout)
    return 0


if __name__ == "__main__":
    sys.exit(main())

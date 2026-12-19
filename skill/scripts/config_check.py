"""`driver config-check`: what the committed grouping misses, between runs (#3967).

Offline and model-free. It runs discovery's own listing and catalog matching
(`discovery.catalog_groups`) against the committed root config and reports:

- the files no group claims -- the residual that would fall to `Ungrouped_N`;
- the files taken out before grouping, by cause, so a stray exclude shows;
- stale patterns: a group's positive `match:`/`tests:` glob that matches no
  listed file, and groups that claim no file at all;
- shadowed files, matched by the patterns of more than one group (the first in
  catalog order wins, so this is information, not drift).

Drift is an ungrouped file or a stale pattern: exit 1. A config the readers
refuse, or a usage error, is exit 2. Nothing here launches a model, a host CLI
or any process but the `git ls-files` discovery itself runs.

`--update` and `--auto-update` assign ungrouped files to EXISTING groups only,
through `config_edit`, which edits the file's text so the operator's comments
and ordering survive, and refuses rather than rewrite it.
"""
import os
import sys

from scripts import discovery
from scripts import discovery_catalog
from scripts import exclude_carve_out
from scripts import groups_schema
from scripts import repo_config

EXIT_CLEAN = 0
EXIT_DRIFT = 1
EXIT_ERROR = 2


class ConfigError(ValueError):
    """The committed config cannot be checked: exit 2, nothing written."""


def _leaf_patterns(body):
    """The group's positive globs, tagged by axis, in authored order."""
    return ([("match", g) for g in body.get("match") or [] if not g.startswith("!")]
            + [("tests", g) for g in body.get("tests") or [] if not g.startswith("!")])


def _tagged(body):
    return ([(g, "match") for g in body.get("match") or []]
            + [(g, "tests") for g in body.get("tests") or []])


def survey(repo):
    """Everything the report and the suggestions need, read once.

    Raises ConfigError for a config nothing could check: none at all, one the
    readers refuse, or schema errors in it (a run degrades per entry; a check
    whose answer is "fix your config" says so with exit 2).
    """
    try:
        doc = discovery._committed_document(repo)
    except ValueError as exc:
        raise ConfigError(str(exc)) from None
    if doc.doc is None:
        raise ConfigError("no %s in %s; `driver setup` drafts one"
                          % (repo_config.CONFIG_NAMES[0], repo))
    try:
        exclude_globs = discovery._committed_exclude_paths(repo, doc)
        committed = discovery._committed_groups(repo, doc)
    except ValueError as exc:
        raise ConfigError(str(exc)) from None
    catalog, schema_errors = groups_schema.parse_groups({"groups": committed[1]})
    errors = list(committed[2]) + schema_errors
    if errors:
        raise ConfigError("; ".join(errors))
    if not any(body.get("match") for body in catalog.values()):
        raise ConfigError("%s declares no group with a `match:` list"
                          % os.path.basename(doc.path))

    info: dict = {}
    pruned_fixtures: list[str] = []
    listed = discovery.discover_repo_files(repo, pruned_fixtures=pruned_fixtures,
                                           info=info)
    exclude_re = [discovery_catalog._glob_to_re(g) for g in exclude_globs]
    kept, pruned, carved = exclude_carve_out.split(listed, exclude_re)
    loaded = os.path.basename(doc.path)
    files = [f for f in kept if f != loaded]

    groups, residual = discovery.catalog_groups(
        files, catalog, discovery.DEFAULT_MAX_PER_GROUP)
    owner: dict[str, str] = {}
    for g in groups:
        unit = g.get("chunk_of") or g["name"]
        for f in g["files"]:
            owner[f] = unit
    return {
        "config": doc.path,
        "catalog": catalog,
        "files": files,
        "owner": owner,
        "residual": list(residual),
        "excluded": _excluded(exclude_globs, exclude_re, pruned, carved, info,
                              pruned_fixtures, loaded if loaded in kept else None),
    }


def _excluded(globs, regexes, pruned, carved, info, fixtures, config):
    """The files taken out before grouping, kept apart by cause."""
    def glob_of(path):
        return next(g for g, rx in zip(globs, regexes) if rx.match(path))
    return {
        "exclude_paths": [{"path": f, "glob": glob_of(f)} for f in pruned],
        "exclude_paths_sec_only": [{"path": f, "glob": glob_of(f)} for f in carved],
        "discovery_pruned": info.get("pruned"),
        "fixture_dirs": sorted(fixtures),
        "scanner_config": [config] if config else [],
    }


def stale(catalog, files, owner):
    """Per committed group: its positive globs that match no listed file, and
    whether it claims no file at all. Only groups with something to say."""
    claimed: dict[str, int] = {}
    for unit in owner.values():
        claimed[unit] = claimed.get(unit, 0) + 1
    out = []
    for gid, body in catalog.items():
        dead = [{"axis": axis, "glob": glob} for axis, glob in _leaf_patterns(body)
                if not any(discovery_catalog.match_patterns(f, [glob]) for f in files)]
        empty = not claimed.get(gid)
        if dead or empty:
            out.append({"group": gid, "patterns": dead, "claims_no_file": empty})
    return out


def shadowed(catalog, files):
    """Files whose patterns match in more than one committed group."""
    out = []
    for f in files:
        hits = [gid for gid, body in catalog.items()
                if discovery_catalog._decide(f, _tagged(body))[0]]
        if len(hits) > 1:
            out.append({"path": f, "groups": hits})
    return out


def _dir(path):
    return os.path.dirname(path)


def suggest_group(path, owner, catalog):
    """The ONE suggestion rule (#3967): `(group id, reason)` or `(None, reason)`.

    The committed group holding most of the file's directory siblings; failing
    any, the one holding most of the nearest ancestor directory's subtree,
    never the repo root's (a new top-level directory has no evidence). A tie
    is no suggestion. Only committed groups are candidates: Commons, the Tests
    sweep and the Ungrouped sink are machine-minted. A smarter rule replaces
    this function and nothing else.

    A test-shaped file (the Tests sweep's own seed globs) follows the
    project's tests rule instead: the sweep's path affinity
    (`_test_affinity`), and it is written to the group's `tests:` list.
    """
    if test_shaped(path):
        return _test_affinity(path, catalog)
    committed = {f: g for f, g in owner.items() if g in catalog}
    d = _dir(path)
    level = d
    while level:
        if level == d:
            pool = [g for f, g in committed.items() if _dir(f) == d]
            where = "siblings in `%s/`" % d
        else:
            pool = [g for f, g in committed.items() if f.startswith(level + "/")]
            where = "files under `%s/`" % level
        if pool:
            counts: dict[str, int] = {}
            for g in pool:
                counts[g] = counts.get(g, 0) + 1
            ranked = sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))
            if len(ranked) > 1 and ranked[0][1] == ranked[1][1]:
                return None, "tie among %s: %s" % (where, ", ".join(
                    "%s (%d)" % kv for kv in ranked if kv[1] == ranked[0][1]))
            gid, n = ranked[0]
            return gid, "%d of %d %s are in %s" % (n, len(pool), where, gid)
        level = _dir(level)
    return None, "no grouped file shares a directory with it"


def test_shaped(path):
    """True when the Tests sweep would take `path`: its seed globs match."""
    seeds = (discovery.tests_catalog().get(discovery.TESTS_GROUP) or {}).get("match") or []
    return discovery_catalog.match_patterns(path, seeds)


def _test_affinity(path, catalog):
    """The sweep's path-affinity rule for one test file (5.2 §4.5): the group
    whose literal `match:` prefix shares the deepest directory with it (two
    segments at least -- one shared top-level directory says nothing), never a
    group whose own `match:` negates it. `tests_axis.attach_by_affinity`
    breaks a tie alphabetically; a suggestion does not guess, so a tie here
    is none."""
    from scripts import tests_axis
    homes = discovery.vertical_homes(catalog)
    depth = {gid: max(tests_axis.shared_dir_depth(path, p) for p in prefixes)
             for gid, prefixes in homes.items()
             if not discovery.negated_by_own_match(path, catalog[gid])}
    best = max(depth.values(), default=0)
    if best < 2:
        return None, "a test file, and no group's `match:` shares two directories with it"
    top = sorted(g for g, n in depth.items() if n == best)
    if len(top) > 1:
        return None, "a test file, tied on directory affinity: %s" % ", ".join(top)
    return top[0], ("a test file sharing %d directories with %s's `match:`"
                    % (best, top[0]))


def check(repo):
    """The read-only report as a dict, and its exit code."""
    s = survey(repo)
    suggestions = []
    for f in s["residual"]:
        gid, reason = suggest_group(f, s["owner"], s["catalog"])
        suggestions.append({"path": f, "suggested_group": gid, "reason": reason})
    stale_groups = stale(s["catalog"], s["files"], s["owner"])
    report = {
        "config": s["config"],
        "ungrouped": suggestions,
        "excluded": s["excluded"],
        "stale": stale_groups,
        "shadowed": shadowed(s["catalog"], s["files"]),
    }
    report["drift"] = bool(suggestions or stale_groups)
    return report, (EXIT_DRIFT if report["drift"] else EXIT_CLEAN), s


def render(report, out=None):
    """The human report."""
    out = out or sys.stdout
    w = out.write
    ex = report["excluded"]
    w("config-check: %s\n" % report["config"])
    w("ungrouped: %d file(s) match no group (they fall to Ungrouped_N)\n"
      % len(report["ungrouped"]))
    for u in report["ungrouped"]:
        hint = ("-> %s (%s)" % (u["suggested_group"], u["reason"])
                if u["suggested_group"] else "-> no suggestion (%s)" % u["reason"])
        w("  %s %s\n" % (u["path"], hint))
    w("excluded: %d by exclude_paths, %d kept for SEC review only\n"
      % (len(ex["exclude_paths"]), len(ex["exclude_paths_sec_only"])))
    for e in ex["exclude_paths"] + ex["exclude_paths_sec_only"]:
        w("  %s (exclude_paths: %s)\n" % (e["path"], e["glob"]))
    pruned = ex["discovery_pruned"]
    if pruned and any(pruned.values()):
        w("  discovery pruned: %s\n" % ", ".join(
            "%d %s" % (n, k) for k, n in sorted(pruned.items())))
    for d in ex["fixture_dirs"]:
        w("  %s/ (fixture corpus)\n" % d)
    for c in ex["scanner_config"]:
        w("  %s (the scanner's own config)\n" % c)
    w("stale: %d group(s)\n" % len(report["stale"]))
    for st in report["stale"]:
        if st["claims_no_file"]:
            w("  %s claims no file\n" % st["group"])
        for p in st["patterns"]:
            w("  %s %s: %s matches nothing\n" % (st["group"], p["axis"], p["glob"]))
    w("shadowed: %d file(s) match more than one group (first in order wins)\n"
      % len(report["shadowed"]))
    for sh in report["shadowed"]:
        w("  %s: %s\n" % (sh["path"], ", ".join(sh["groups"])))


# ---- assigning ungrouped files to existing groups (--update / --auto-update) ----

def _field_for(path):
    """Which list of the group takes the file: a test-shaped file goes to
    `tests:` (#3967 ruling), everything else to `match:`."""
    return "tests" if test_shaped(path) else "match"


def _quietly(fn, *args):
    """`fn(*args)` with discovery's own stderr chatter held back: a proof run
    of `catalog_groups` would repeat warnings the survey already printed."""
    import contextlib
    import io
    with contextlib.redirect_stderr(io.StringIO()):
        return fn(*args)


def _additions(s, assign, globs=True):
    """`{(group id, field): [entries]}` for `assign` (`{file: group id}`).

    A directory's files become one `dir/*` entry when every listed file
    directly in that directory is going to (or already is in) the same group;
    otherwise each file is its exact path. Proven afterwards either way."""
    by_dir: dict = {}
    for f, gid in sorted(assign.items()):
        by_dir.setdefault((gid, _dir(f)), []).append(f)
    out: dict = {}
    for (gid, d), fs in sorted(by_dir.items()):
        here = [f for f in s["files"] if _dir(f) == d]
        whole = globs and d and all(
            assign.get(f) == gid or s["owner"].get(f) == gid for f in here)
        key_of = {f: (gid, _field_for(f)) for f in fs}
        # `tests:` takes exact paths only: a literal `tests:` path always
        # credits, a wildcard one is scoped and may not.
        if whole and {k[1] for k in key_of.values()} == {"match"}:
            out.setdefault(key_of[fs[0]], []).append(d + "/*")
        else:
            for f in fs:
                out.setdefault(key_of[f], []).append(f)
    return out


def _prove(s, assign, text):
    """Refuse unless `text` validates like a committed config and moves
    exactly the assigned files, into exactly their groups, and nothing else."""
    from scripts import config_edit
    from scripts import setup_proposal  # noqa: F401 -- _committed_count_error's bounds
    doc = config_edit._load(text)
    problem = repo_config._committed_count_error(doc)
    catalog, errors = groups_schema.parse_groups(doc)
    _globs, exclude_errors = groups_schema.parse_exclude_paths(doc)
    errors = ([problem] if problem else []) + errors + exclude_errors
    if errors:
        raise config_edit.EditRefused("the edited config would not validate: %s"
                                      % "; ".join(errors))
    groups, residual = _quietly(discovery.catalog_groups, s["files"], catalog,
                                discovery.DEFAULT_MAX_PER_GROUP)
    owner: dict[str, str] = {}
    for g in groups:
        for f in g["files"]:
            owner[f] = g.get("chunk_of") or g["name"]
    want = dict(s["owner"], **assign)
    moved = sorted(f for f in set(owner) | set(want) if owner.get(f) != want.get(f))
    if moved or set(residual) != set(s["residual"]) - set(assign):
        raise config_edit.EditRefused(
            "the edit would also move %s; nothing was written"
            % (", ".join(moved[:5]) or "the residual"))


def plan_edit(s, assign):
    """(old text, new text) for `assign`, proven, or EditRefused."""
    from scripts import config_edit
    old = _read_config(s["config"])
    last = None
    for globs in (True, False):
        try:
            new = config_edit.append_entries(old, _additions(s, assign, globs))
            _prove(s, assign, new)
            return old, new
        except config_edit.EditRefused as exc:
            last = exc
    raise last  # type: ignore[misc]


def _read_config(path):
    with open(path, "rb") as fh:
        data = fh.read(repo_config.MAX_CONFIG_BYTES + 1)
    if len(data) > repo_config.MAX_CONFIG_BYTES:
        raise ConfigError("%s exceeds %d bytes" % (path, repo_config.MAX_CONFIG_BYTES))
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ConfigError("%s unreadable: %s" % (path, exc)) from None


def write_config(repo, path, old, new):
    """Replace the config through the safe writer, keeping its mode -- only if
    it is still the regular file the edit was planned against."""
    import stat
    from scripts import config_edit
    from scripts import safe_write
    res = repo_config.resolve(repo)
    if res.disclosures or res.path != path:
        raise config_edit.EditRefused("; ".join(res.disclosures)
                                      or "the config moved; nothing was written")
    if _read_config(path) != old:
        raise config_edit.EditRefused("%s changed while the edit was planned; "
                                      "nothing was written" % path)
    if os.path.lexists(path + ".tmp"):
        raise config_edit.EditRefused("%s.tmp exists; move it out of the way" % path)
    mode = stat.S_IMODE(os.stat(path).st_mode)
    safe_write.atomic_write(path, new.encode("utf-8"), mode=mode)
    # The staging file was created through the umask (0o664 came back 0o644
    # under umask 022): set the mode on the published inode itself, through a
    # descriptor that refuses a symlink.
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    try:
        os.fchmod(fd, mode)
    finally:
        os.close(fd)


def diff(path, old, new):
    import difflib
    name = os.path.basename(path)
    return "".join(difflib.unified_diff(old.splitlines(True), new.splitlines(True),
                                        "a/" + name, "b/" + name))


def _ask(prompt, read, out):
    out.write(prompt)
    out.flush()
    try:
        return read().strip()
    except EOFError:
        out.write("\n")
        return None


def update(repo, read=input, out=None):
    """`--update`: one ungrouped file at a time; existing groups only; a diff,
    then a final confirm. Quit, EOF or a `no` writes nothing."""
    from scripts import config_edit
    out = out or sys.stdout
    report, code, s = check(repo)
    leaves = sorted(s["catalog"])
    assign = {}
    for u in report["ungrouped"]:
        hint = ("suggested: %s (%s)" % (u["suggested_group"], u["reason"])
                if u["suggested_group"] else "no suggestion (%s)" % u["reason"])
        out.write("%s\n  %s\n" % (u["path"], hint))
        while True:
            answer = _ask("  [a]ccept, [g] <group>, [s]kip, [q]uit: ", read, out)
            if answer is None or answer == "q":
                out.write("quit: nothing written\n")
                return code
            if answer == "s":
                break
            if answer == "a" and u["suggested_group"]:
                assign[u["path"]] = u["suggested_group"]
                break
            if answer.startswith("g ") and answer[2:].strip() in s["catalog"]:
                assign[u["path"]] = answer[2:].strip()
                break
            if answer.startswith("g "):
                out.write("  no group `%s`; config-check never creates one. "
                          "Existing: %s\n" % (answer[2:].strip(), ", ".join(leaves)))
            else:
                out.write("  ?\n")
    if not assign:
        out.write("nothing to write\n")
        return code
    try:
        old, new = plan_edit(s, assign)
    except config_edit.EditRefused as exc:
        out.write("refused: %s\n" % exc)
        return EXIT_ERROR
    out.write(diff(s["config"], old, new))
    if _ask("write %s? [y/N]: " % s["config"], read, out) != "y":
        out.write("nothing written\n")
        return code
    return _write_and_recheck(repo, s, old, new, out)


def _write_and_recheck(repo, s, old, new, out):
    from scripts import config_edit
    try:
        write_config(repo, s["config"], old, new)
    except config_edit.EditRefused as exc:
        out.write("refused: %s\n" % exc)
        return EXIT_ERROR
    out.write("wrote %s\n" % s["config"])
    _report, code, _s = _quietly(check, repo)
    return code


def auto_update(repo, dry_run=False, out=None, as_json=False):
    """`--auto-update`: apply only suggestions with a single clear winner.
    Everything else stays ungrouped and is listed; exit 1 while any remains."""
    import json
    from scripts import config_edit
    out = out or sys.stdout
    report, code, s = check(repo)
    assign = {u["path"]: u["suggested_group"] for u in report["ungrouped"]
              if u["suggested_group"]}
    left = [u for u in report["ungrouped"] if not u["suggested_group"]]
    result = {"config": s["config"], "dry_run": dry_run,
              "assigned": [u for u in report["ungrouped"] if u["suggested_group"]],
              "left_ungrouped": left, "stale": report["stale"]}
    old = new = None
    if assign:
        try:
            old, new = plan_edit(s, assign)
        except config_edit.EditRefused as exc:
            print("config-check: refused: %s" % exc, file=sys.stderr)
            return EXIT_ERROR
    if as_json:
        result["diff"] = diff(s["config"], old, new) if assign else ""
    else:
        for u in result["assigned"]:
            out.write("%s %s -> %s (%s)\n" % ("would assign" if dry_run else "assigned",
                                              u["path"], u["suggested_group"], u["reason"]))
        for u in left:
            out.write("left ungrouped: %s (%s)\n" % (u["path"], u["reason"]))
        if assign and dry_run:
            out.write(diff(s["config"], old, new))
    if assign and not dry_run:
        try:
            write_config(repo, s["config"], old, new)
        except config_edit.EditRefused as exc:
            print("config-check: refused: %s" % exc, file=sys.stderr)
            return EXIT_ERROR
    if as_json:
        out.write(json.dumps(result, indent=2) + "\n")
    if dry_run:
        return code                     # nothing was written: the tree still drifts
    return EXIT_DRIFT if (left or report["stale"]) else EXIT_CLEAN


def main(target, as_json=False, mode=None, dry_run=False):
    """The verb. Exit 0 clean, 1 drift, 2 a config the check cannot read."""
    import json
    repo = os.path.abspath(target)
    try:
        if mode == "update":
            return update(repo)
        if mode == "auto":
            return auto_update(repo, dry_run=dry_run, as_json=as_json)
        report, code, _s = check(repo)
    except ConfigError as exc:
        print("config-check: %s" % exc, file=sys.stderr)
        return EXIT_ERROR
    if as_json:
        print(json.dumps(report, indent=2))
    else:
        render(report)
    return code

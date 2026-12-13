"""Semgrep target gaps and explicit Dockerfile-variant targets (#3193, #3579).

Semgrep skips every regular file over `--max-target-bytes` and says nothing in
its SARIF, so a payload parked in a 1.1 MB file loses every Semgrep finding in
silence. Measured with the pinned 1.179.0, the vendored rules and the adapter's
argv (`--x-ls-long`):

- the size check applies to every kind of file (no language filter: with this
  rule set every small file is selected, random binary included), AFTER the
  argv's `--exclude` patterns, and a file of exactly the limit is scanned;
- a symlink is never selected, to a file or a directory, inside or out;
- the target's `.semgrepignore`/`.gitignore` are off on the argv, so the
  argv's `--exclude` values are the whole exclusion policy.

So the walk below lists the regular files over the limit, reached without
following a symlink, minus those the argv's patterns exclude. Asking Semgrep
(`--x-ls-long`) instead costs a second container and ~20 s of rule loading,
needs an internal flag, and splits a file name holding a newline.

The matcher FAILS CLOSED (coordinator ruling): it drops a path only on a
pattern form `tests/test_semgrep_targets.py` pins against Semgrep's own answer.
Any other form keeps its candidates listed -- over-disclosure costs a
certification, under-disclosure hides a payload.

The listing is stamped on the capture (`STAMP_KEY`) the way #1335 stamps the
scanned-file count, so it travels with the artifact and a re-ingest reads the
same facts; `tools.legacy_sarif` turns it into partial file coverage.

Semgrep 1.183.0's ``--scan-unknown-extensions`` applies only to files named
directly on the command line. Its directory walk does not apply Dockerfile
rules to names such as ``Dockerfile.prod``. The host therefore keeps the
ordinary full-rules ``/src`` scan and runs each Dockerfile-like variant as an
explicit ``/src/...`` target in a second, Dockerfile-rules-only pass. A capture
stamp records the variants covered by that exact second argv; ingestion can
never mistake an omitted explicit target for complete Dockerfile-rule coverage.
"""
from __future__ import annotations

import json
import os
import re
from fnmatch import fnmatchcase

from scripts.tolerant_json import depth_checked

STAMP_KEY = "panopticon_size_skipped"
DOCKERFILE_STAMP_KEY = "panopticon_dockerfile_coverage"
SCAN_UNKNOWN_EXTENSIONS = "--scan-unknown-extensions"
DOCKERFILE_RULES_CONFIG = "/opt/semgrep-rules/dockerfile"
SCANNED_FILES_KEY = "panopticon_scanned_files"
MAX_LISTED = 100
# A bound on the walk itself. A tree past it is stamped incomplete, which the
# ingest reads as partial: a listing cut short never reads as "nothing skipped".
MAX_ENTRIES = 1_000_000

# Keep the scanner argv safely below ordinary exec limits even in a hostile
# repository. Variants beyond either bound remain in the capture's uncovered
# count, so an argv ceiling costs certification rather than hiding input.
MAX_DOCKERFILE_TARGETS = 1_000
MAX_DOCKERFILE_ARG_BYTES = 64 * 1024

# Glob syntax the differential did not measure. `*` is the only wildcard a
# measured form uses; `**` is measured only as a trailing `/**`.
_UNMEASURED = re.compile(r"[?\[\]!\\{}]")


def _form(pattern):
    """(parts, anchored, dir_only, inside_only) for a measured form, else None."""
    if not isinstance(pattern, str) or not pattern or _UNMEASURED.search(pattern):
        return None
    inside_only = pattern.endswith("/**")
    core = pattern[:-3] if inside_only else pattern
    dir_only = core.endswith("/")
    anchored = core.startswith("/") or inside_only
    parts = core.strip("/").split("/")
    if any(part in ("", ".", "..") or "**" in part for part in parts):
        return None
    return parts, anchored or len(parts) > 1, dir_only, inside_only


def pattern_drops(pattern, rel, is_dir):
    """Whether `--exclude=pattern` takes the path `rel` (a tuple of components
    from the scan root) out of Semgrep's scope: True or False, or None for a
    form outside the measured set, which the caller treats as "keep"."""
    form = _form(pattern)
    if form is None:
        return None
    parts, anchored, dir_only, inside_only = form
    if not anchored:
        # One component, matched at any depth, gitignore style.
        return any(fnmatchcase(name, parts[0])
                   and not (dir_only and i == len(rel) - 1 and not is_dir)
                   for i, name in enumerate(rel))
    k = len(parts)
    if len(rel) < k or not all(fnmatchcase(rel[i], parts[i]) for i in range(k)):
        return False
    if inside_only:
        return len(rel) > k
    return not (dir_only and len(rel) == k and not is_dir)


def excluded(rel, is_dir, patterns):
    return any(pattern_drops(pattern, rel, is_dir) is True for pattern in patterns)


def argv_excludes(cmd):
    return [arg.split("=", 1)[1] for arg in cmd if arg.startswith("--exclude=")]


def oversized(root, patterns, limit, max_entries=MAX_ENTRIES):
    """The listing: {"limit", "count", "files" (at most MAX_LISTED, sorted),
    "complete"}. `complete` is False when the walk hit `max_entries` or could
    not read a directory, so the count is a lower bound."""
    found, complete, seen = [], True, 0
    stack: list[tuple[str, tuple[str, ...]]] = [(root, ())]
    while stack:
        directory, rel = stack.pop()
        try:
            # #3246: iterated LAZILY under the entry cap -- `list(...)` first read
            # a whole directory into memory however far past the cap it ran.
            with os.scandir(directory) as entries:
                for entry in entries:
                    seen += 1
                    if seen > max_entries:
                        complete, stack = False, []
                        break
                    path = rel + (entry.name,)
                    try:
                        if entry.is_dir(follow_symlinks=False):
                            if not excluded(path, True, patterns):
                                stack.append((entry.path, path))
                        elif (entry.is_file(follow_symlinks=False)
                              and entry.stat(follow_symlinks=False).st_size > limit
                              and not excluded(path, False, patterns)):
                            found.append("/".join(path))
                    except OSError:
                        complete = False
        except OSError:                      # the open, or a read mid-directory
            complete = False
    found.sort()
    return {"limit": limit, "count": len(found), "files": found[:MAX_LISTED],
            "complete": complete}


def _is_dockerfile_variant(name):
    """Whether ``name`` needs forced Dockerfile-language selection.

    ``Containerfile*`` includes the plain name. The pinned Semgrep does not
    discover it as Dockerfile input, and forcing it is harmless if a later pin
    learns the name because merged results are deduplicated.
    """
    return (name.startswith("Dockerfile.")
            or name.endswith(".Dockerfile")
            or name.endswith(".dockerfile")
            or name.startswith("Containerfile"))


def _dockerfile_variants(root, patterns, max_entries=MAX_ENTRIES):
    """Return ``([(relative path, size)], complete)`` without following links.

    The traversal and exclusion semantics mirror :func:`oversized`: a target
    excluded from Semgrep's ordinary tree is not silently re-admitted by the
    explicit-target repair, and an unreadable or bounded walk is disclosed.
    """
    found: list[tuple[str, int]] = []
    complete, seen = True, 0
    stack: list[tuple[str, tuple[str, ...]]] = [(root, ())]
    while stack:
        directory, rel = stack.pop()
        try:
            with os.scandir(directory) as entries:
                for entry in entries:
                    seen += 1
                    if seen > max_entries:
                        complete, stack = False, []
                        break
                    path = rel + (entry.name,)
                    try:
                        if entry.is_dir(follow_symlinks=False):
                            if not excluded(path, True, patterns):
                                stack.append((entry.path, path))
                        elif (entry.is_file(follow_symlinks=False)
                              and _is_dockerfile_variant(entry.name)
                              and not excluded(path, False, patterns)):
                            found.append(("/".join(path),
                                          entry.stat(follow_symlinks=False).st_size))
                    except OSError:
                        complete = False
        except OSError:
            complete = False
    found.sort()
    return found, complete


def _container_target(rel):
    return "/src/" + rel


def with_dockerfile_targets(tool, cmd, root):
    """Build a Dockerfile-only Semgrep command for the forced variants.

    The main command stays untouched and scans the ordinary tree with the full
    ruleset. This second command replaces its config with the vendored
    Dockerfile subtree and replaces the directory target with explicit variant
    paths. Using the full config here makes every configured language parser
    inspect each forced file (#3579's real-image round produced six spurious
    syntax errors). Every inserted name is rooted under ``/src/``, so a hostile
    filename cannot become an option.
    """
    if tool != "semgrep":
        return cmd
    variants, _complete = _dockerfile_variants(root, argv_excludes(cmd))
    limit = argv_limit(cmd)
    targets: list[str] = []
    used = 0
    for rel, size in variants:
        target = _container_target(rel)
        cost = len(os.fsencode(target)) + 1
        if (size > limit or len(targets) >= MAX_DOCKERFILE_TARGETS
                or used + cost > MAX_DOCKERFILE_ARG_BYTES):
            continue
        targets.append(target)
        used += cost
    if not targets:
        return cmd
    # One config is the reviewed production shape. If another is ever added,
    # do not replace just one and accidentally force Dockerfiles through the
    # remaining cross-language config; skip this pass and disclose the gap.
    if cmd.count("--config") != 1:
        return cmd
    try:
        at = cmd.index("/src")
        config_at = cmd.index("--config") + 1
    except ValueError:
        return cmd
    if config_at >= len(cmd):
        return cmd
    dockerfile_cmd = list(cmd)
    dockerfile_cmd[config_at] = DOCKERFILE_RULES_CONFIG
    return (dockerfile_cmd[:at] + [SCAN_UNKNOWN_EXTENSIONS] + targets
            + dockerfile_cmd[at + 1:])


def dockerfile_coverage(root, cmd, max_entries=MAX_ENTRIES):
    """Coverage stamp for Dockerfile-like variants under the launched ``cmd``."""
    variants, complete = _dockerfile_variants(
        root, argv_excludes(cmd), max_entries=max_entries)
    direct = set(cmd) if SCAN_UNKNOWN_EXTENSIONS in cmd else set()
    limit = argv_limit(cmd)
    analyzed = [rel for rel, size in variants
                if size <= limit and _container_target(rel) in direct]
    analyzed_set = set(analyzed)
    uncovered = [rel for rel, _size in variants if rel not in analyzed_set]
    return {"count": len(variants), "analyzed": len(analyzed),
            "unanalyzed": len(uncovered), "files": uncovered[:MAX_LISTED],
            "complete": complete}


def stamp(payload, listing, dockerfile_listing=None):
    """`payload` with `listing` at runs[0].properties[STAMP_KEY]. Output that is
    not a SARIF document with a run object is returned untouched: the ingest
    already reports it, and without the stamp it reads as partial anyway."""
    try:
        doc = json.loads(depth_checked(payload))
        run = doc["runs"][0]
        if not isinstance(run, dict):
            return payload
    except (ValueError, KeyError, IndexError, TypeError):
        return payload
    properties = run.get("properties")
    if not isinstance(properties, dict):
        properties = run["properties"] = {}
    properties[STAMP_KEY] = listing
    if dockerfile_listing is not None:
        properties[DOCKERFILE_STAMP_KEY] = dockerfile_listing
    # #3718 N1: every capture passes through here, and only `note_declined`, after it,
    # says a merge was declined. A value Semgrep's own output carries at that key (in
    # either pass: the merge folds the second pass's properties in) is not ours.
    properties.pop(MERGE_DECLINED_KEY, None)
    return json.dumps(doc).encode("utf-8")


# #3713: why a Dockerfile-only pass was not folded into the capture, stamped on the
# primary that is kept (`note_declined`) so an operator can tell a malformed record
# from a pass that failed. Fixed words: nothing of the target's or the scanner's.
MERGE_DECLINED_KEY = "panopticon_dockerfile_merge_declined"
DECLINED_PASS_FAILED = "second_pass_failed"            # the pass itself did not complete
DECLINED_PASS_UNREADABLE = "second_pass_unreadable"    # its output could not be read back
DECLINED_RESULT_MALFORMED = "result_malformed"         # a result that cannot be compared
DECLINED_NOT_MERGEABLE = "not_mergeable"               # not two SARIF documents that fold
DECLINED_MERGE_ERROR = "merge_error"                   # anything the merge did not foresee
DECLINED_OVER_LIMIT = "merged_over_limit"              # the merged capture is too large
DECLINED_REASONS = (DECLINED_PASS_FAILED, DECLINED_PASS_UNREADABLE, DECLINED_RESULT_MALFORMED,
                    DECLINED_NOT_MERGEABLE, DECLINED_MERGE_ERROR, DECLINED_OVER_LIMIT)
# What `declined` reads for a value at the key that is none of those words. The runner
# writes only them, and `stamp` drops what a scanner wrote there, so this is a capture
# changed after it was written. Read as declined: the value is never repeated.
DECLINED_UNRECOGNIZED = "unrecognized"
#: #3842: the reason the ingest records for such a capture, with the word in it.
DECLINED_LOST = "Dockerfile-only pass not merged: %s"

# #3713: what `_result_identity` returns for a result it cannot compare: a field its
# identity is made of has a type no SARIF result gives it. Not None, which is a
# well-formed result with no location and is kept without deduplication.
UNMERGEABLE = object()
_REGION_FIELDS = ("startLine", "startColumn", "endLine", "endColumn")
#: #3851: what a result's own grade is read from, beside its rule's descriptor.
_GRADING_FIELDS = ("level", "kind", "properties", "suppressions")


def _twin_key(result):
    """`_result_identity` and how the result grades: None and `UNMERGEABLE` as that
    gives them. Two results are one only if both agree (#3851).

    The identity says the same finding; it holds no `level`, `kind`, `properties`
    or `suppressions`, which decide its severity and whether it was suppressed in
    source. Of two twins the merge kept the first, so a later twin that was more
    severe, or not suppressed, was dropped: one capture graded lower in a tree with a
    Dockerfile variant than in one without. Twins that grade differently are both
    kept, as a tree with no variant keeps them; twins that agree are one."""
    identity = _result_identity(result)
    if identity is None or identity is UNMERGEABLE:
        return identity
    return identity + tuple(json.dumps(result.get(field), sort_keys=True)
                            for field in _GRADING_FIELDS)


def _result_identity(result):
    """A stable finding identity across the tree and Dockerfile-only passes: a
    hashable tuple, None for a result with no location to compare (it is kept, never
    deduplicated), or `UNMERGEABLE`.

    #3713: the identity goes into a set, and a `ruleId`, `message.text` or region
    field that was a list or an object raised `TypeError: unhashable` there, as a
    `region` that was not an object raised `AttributeError` here. Either left
    `merge_sarif`, then the capture, then `run_tools`: later scanners never ran and
    no manifest was written. A result this cannot compare is now said to be so, and
    the merge declines; nothing is coerced into an identity it does not have.

    #3842 (gate run 2): nor is a result the shared converter cannot read given the
    identity of one it can. A duplicate is dropped from the merged capture, so such
    a result was dropped before the converter saw it: the capture was `failed` in a
    tree with no Dockerfile variant and a clean scan in a tree with one. Three
    shapes did that, and each is `UNMERGEABLE` now: a `message` that has a value
    and is not an object (a bare string compared as that object's text), and a
    `region` or a `ruleId` that is there and null (each compared as one left out).

    #3844 final review (F2): a fourth is a field the identity does not hold. Under
    `--security standard` the converter reads `suppressions` before anything else of
    a result, and fails on one that is a number or `true`. Any `suppressions` that
    has a value and is not a list is `UNMERGEABLE`: that declines a few the
    converter does read (a string, an object), and hides none."""
    if not isinstance(result, dict):
        return None
    try:
        physical = result["locations"][0]["physicalLocation"]
        uri = physical["artifactLocation"]["uri"]
        region = physical.get("region", {})
    except (KeyError, IndexError, TypeError, AttributeError):
        return None
    if not isinstance(region, dict):
        return UNMERGEABLE
    message = result.get("message")
    if message is not None and not isinstance(message, dict):
        return UNMERGEABLE
    if "ruleId" in result and result["ruleId"] is None:
        return UNMERGEABLE
    suppressions = result.get("suppressions")
    if suppressions is not None and not isinstance(suppressions, list):
        return UNMERGEABLE
    text = None if message is None else message.get("text")
    path = str(uri).removeprefix("file://").removeprefix("/src/").lstrip("/")
    identity = ((result.get("ruleId"), path)
                + tuple(region.get(field) for field in _REGION_FIELDS) + (text,))
    # A value that can be compared: text, a number, or absent. A list or an object
    # where one of these belongs is not a spelling of any of them.
    if not all(part is None or isinstance(part, (str, int, float)) for part in identity):
        return UNMERGEABLE
    return identity


def _run_list(run, field):
    """A mutable SARIF run list, creating an absent optional field."""
    value = run.get(field)
    if value is None:
        value = run[field] = []
    return value if isinstance(value, list) else None


def _run_results(run):
    """The run's mutable `results` list. None for a run that has no such list: the
    key left out, or a `results` that is not a list, `null` included.

    #3842: the shared converter fails a capture whose `results` is present and not a
    list. `_run_list` read a `null` one as absent and wrote `[]` in its place, so the
    merged capture converted: the same primary capture was `failed` in a tree with no
    Dockerfile variant and a clean scan in a tree with one. The merge repairs no
    shape. It declines this one, the primary is kept as it is, and the converter
    fails it in both trees, which is what #3713 asks of them. A second pass with
    such a `results` is declined too, and is not read as a pass that found nothing.

    #3906: the same for a run that leaves the key out. The converter now fails it,
    and this used to write `[]` there, which would have made the merged capture a
    clean scan again in a tree with a Dockerfile variant."""
    value = run.get("results")
    return value if isinstance(value, list) else None


def _run_rules(run):
    """The driver's rule list, or None when the run cannot be merged safely."""
    try:
        driver = run["tool"]["driver"]
    except (KeyError, TypeError):
        return None
    if not isinstance(driver, dict):
        return None
    rules = driver.get("rules")
    if rules is None:
        rules = driver["rules"] = []
    if (not isinstance(rules, list)
            or not all(isinstance(rule, dict)
                       and isinstance(rule.get("id"), str) and rule["id"]
                       for rule in rules)):
        return None
    return rules


def _merge_run(target, source, seen):
    """Fold one Semgrep run into ``target`` without losing its evidence. None when it
    is folded, else the `DECLINED_*` word for why it cannot be."""
    target_rules, source_rules = _run_rules(target), _run_rules(source)
    target_results = _run_results(target)
    source_results = _run_results(source)
    target_invocations = _run_list(target, "invocations")
    source_invocations = _run_list(source, "invocations")
    if any(value is None for value in (
            target_rules, source_rules, target_results, source_results,
            target_invocations, source_invocations)):
        return DECLINED_NOT_MERGEABLE

    # A result may carry a numeric ruleIndex as well as ruleId. Preserve the
    # primary config's rule order, append genuinely new rule descriptors, and
    # remap every source index into the combined list.
    by_id = {rule["id"]: index for index, rule in enumerate(target_rules)}
    source_indexes = {}
    for index, rule in enumerate(source_rules):
        rule_id = rule["id"]
        mapped = by_id.get(rule_id)
        if mapped is None:
            mapped = len(target_rules)
            target_rules.append(rule)
            by_id[rule_id] = mapped
        elif target_rules[mapped] != rule:
            # #3851: one rule id, two descriptors. A result that names the rule is
            # graded by its descriptor (`defaultConfiguration.level`, its metadata),
            # and the merge would keep one of the two: the other pass's results would
            # be graded by a descriptor that is not theirs. Declined, as two passes'
            # run `properties` that disagree are below.
            return DECLINED_NOT_MERGEABLE
        source_indexes[index] = mapped

    for result in source_results:
        if not isinstance(result, dict):
            return DECLINED_NOT_MERGEABLE
        rule_index = result.get("ruleIndex")
        if rule_index is not None:
            if type(rule_index) is not int or rule_index not in source_indexes:
                return DECLINED_NOT_MERGEABLE
            result["ruleIndex"] = source_indexes[rule_index]
        identity = _twin_key(result)
        if identity is UNMERGEABLE:
            return DECLINED_RESULT_MALFORMED
        if identity is not None and identity in seen:
            continue
        target_results.append(result)
        if identity is not None:
            seen.add(identity)

    # Each invocation retains its own executionSuccessful flag and complete
    # notification list. legacy_sarif already walks every invocation in a run.
    target_invocations.extend(source_invocations)

    target_properties = target.get("properties")
    source_properties = source.get("properties")
    if target_properties is None:
        target_properties = target["properties"] = {}
    if source_properties is None:
        source_properties = {}
    if not isinstance(target_properties, dict) or not isinstance(source_properties, dict):
        return DECLINED_NOT_MERGEABLE
    for key, value in source_properties.items():
        if key == SCANNED_FILES_KEY:
            continue
        if key in target_properties and target_properties[key] != value:
            return DECLINED_NOT_MERGEABLE
        target_properties[key] = value
    return None


def merge_sarif(primary, dockerfile):
    """`merge_sarif_detailed`'s merged document alone: bytes, or None when the two
    passes cannot be folded."""
    return merge_sarif_detailed(primary, dockerfile)[0]


def merge_sarif_detailed(primary, dockerfile):
    """Fold two Semgrep SARIF documents into one upload-compatible run:
    (merged bytes, None), or (None, the `DECLINED_*` word for why not).

    GitHub code scanning rejects multiple runs with the same category in one
    uploaded SARIF file. Rule descriptors are therefore combined (with numeric
    result indexes remapped), invocations and their notifications are appended,
    and results are deduplicated by rule, normalized path, region and message, and
    (#3851) only where they also grade alike: level, kind, properties and
    suppressions. A genuinely different finding is never folded away, and two twins
    that grade differently are both kept; a rule id with two different descriptors
    declines. The per-pass scanned-
    file witness is summed when every source run carries one, otherwise removed
    rather than publishing a lower bound as an exact count.

    Never raises. It declines a document that is not SARIF with runs, (#3713) a
    result in either pass whose identity cannot be compared, and (#3842) a run in
    either pass whose `results` is there and is not a list, `null` included
    (`_run_results`). The caller then keeps the primary capture as it is and says
    so on it, or publishes none where it cannot (`note_declined`): the second pass
    is lost coverage (`declined`).
    """
    try:
        doc = json.loads(depth_checked(primary))
        extra = json.loads(depth_checked(dockerfile))
        runs = doc["runs"]
        extra_runs = extra["runs"]
        if not (isinstance(doc, dict) and isinstance(extra, dict)
                and isinstance(runs, list) and runs
                and isinstance(extra_runs, list) and extra_runs
                and all(isinstance(run, dict) for run in runs + extra_runs)):
            return None, DECLINED_NOT_MERGEABLE
    except (ValueError, KeyError, TypeError):
        return None, DECLINED_NOT_MERGEABLE

    all_runs = runs + extra_runs
    counts: list[int] = []
    counts_complete = True
    for run in all_runs:
        properties = run.get("properties")
        count = properties.get(SCANNED_FILES_KEY) if isinstance(properties, dict) else None
        if type(count) is not int or count < 0:
            counts_complete = False
            break
        counts.append(count)

    target = runs[0]
    target_results = _run_results(target)
    if target_results is None or not all(isinstance(result, dict)
                                         for result in target_results):
        return None, DECLINED_NOT_MERGEABLE
    identities = [_twin_key(result) for result in target_results]
    if any(identity is UNMERGEABLE for identity in identities):
        return None, DECLINED_RESULT_MALFORMED
    seen = set(identities)
    seen.discard(None)
    for source in runs[1:] + extra_runs:
        declined = _merge_run(target, source, seen)
        if declined is not None:
            return None, declined
    doc["runs"] = [target]

    first_properties = target.get("properties")
    if first_properties is None:
        first_properties = target["properties"] = {}
    if not isinstance(first_properties, dict):
        return None, DECLINED_NOT_MERGEABLE
    if counts_complete:
        first_properties[SCANNED_FILES_KEY] = sum(counts)
    else:
        first_properties.pop(SCANNED_FILES_KEY, None)
    return json.dumps(doc).encode("utf-8"), None


def note_declined(payload, reason):
    """`payload` (the primary capture that is kept) with `reason` at
    runs[0].properties[MERGE_DECLINED_KEY] (#3713), or None when the word cannot be
    written there. The caller publishes no capture then.

    The word is how the ingest knows a second pass was dropped (`declined`), so a
    capture this hands back always carries it (#3842). It hands back none for:

    - a `reason` that is not one of `DECLINED_REASONS`. Only a fixed word is ever
      written.
    - a payload this cannot parse as it stands. The ingest reads more than this
      does: it strips ANSI codes, and whatever stands before the first bracket.
      Such a primary used to go back untouched. The ingest then read it without
      the word, as partial file coverage, and the CI gate exited 0 with the second
      pass gone (#3844 final review, F1).
    - a document with no run object at `runs[0]`. One of these the converter reads:
      a log whose `runs` is an empty list is a scan that found nothing."""
    if reason not in DECLINED_REASONS:
        return None
    try:
        doc = json.loads(depth_checked(payload))
        run = doc["runs"][0]
    except (ValueError, KeyError, IndexError, TypeError):
        return None
    if not isinstance(run, dict):
        return None
    properties = run.get("properties")
    if not isinstance(properties, dict):
        properties = run["properties"] = {}
    properties[MERGE_DECLINED_KEY] = reason
    return json.dumps(doc).encode("utf-8")


def declined(sarif):
    """The `DECLINED_*` word a parsed capture carries for a Dockerfile-only pass that
    was not folded into it, or None when it carries none.

    #3842 (gate run 2): a pass that is not folded in is dropped, with whatever it
    found. The capture that is kept then holds the primary pass alone, and it read as
    partial file coverage: a second pass holding a CRITICAL beside one run it could
    not fold left a scan with no findings and a CI gate that exited 0. The ingest
    reads the word here and records the scanner `failed` (`DECLINED_LOST`), with the
    primary's findings kept. Any value at the key counts, one of ours or not
    (`DECLINED_UNRECOGNIZED`)."""
    try:
        word = sarif["runs"][0]["properties"][MERGE_DECLINED_KEY]
    except (KeyError, IndexError, TypeError):
        return None         # no run, no properties, or properties without the key
    return word if word in DECLINED_REASONS else DECLINED_UNRECOGNIZED


# Semgrep's own default, for an argv that does not state the limit.
SEMGREP_DEFAULT_MAX_TARGET_BYTES = 1_000_000


def argv_limit(cmd):
    """The `--max-target-bytes=N` the launched argv states, else Semgrep's default."""
    for arg in cmd:
        value = arg[len("--max-target-bytes="):] if arg.startswith("--max-target-bytes=") else ""
        if value.isdigit():
            return int(value)
    return SEMGREP_DEFAULT_MAX_TARGET_BYTES


def stamper(tool, root, cmd):
    """The capture-time stamp for a Semgrep run over `root` with the launched
    `cmd` (its excludes and its limit), or None for any other tool. The walk
    runs when the capture lands."""
    if tool != "semgrep":
        return None
    patterns, limit = argv_excludes(cmd), argv_limit(cmd)
    return lambda payload: stamp(
        payload, oversized(root, patterns, limit), dockerfile_coverage(root, cmd))

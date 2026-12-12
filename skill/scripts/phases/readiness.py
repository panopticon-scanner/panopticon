"""Phase 0 -- readiness: the environment checkpoint that runs BEFORE any paid
scouting (#1637 P08, owner ruling D7).

Run-13 is the case this phase exists for. Twelve scouts were dispatched and
paid for; then `tools` found the `panopticon-tools` image absent (Docker itself
was up), wrote a `skipped: true` marker, and 85 review panels went out with no
scanner evidence at all -- and the marker made that skip permanent, so
installing the image afterwards would not have retried the scan. The scanner
posture was discovered halfway down a run that had already spent money on the
strength of it.

So it is a STEP, with a pre-requisite and a post-requisite, in the thin
deterministic layer -- not a flag, and not a warning:

* pre-requisite: the run manifest exists (it always does by the time the engine
  runs -- `driver.run` writes it before `run_engine`).
* post-requisite: `runs/<tag>/readiness.json`, the artifact the done predicate
  reads back.
* it fails CLOSED. Any gating check that answers `false` raises
  `runio.DriverError` -- before `discovery`, before `coverage`, and therefore
  before a single dispatch entry is written -- with every failed check's remedy
  in the message, verbatim and copy-pasteable.

`--no-tools` is the documented way past it: the docker rows become `ok: null`
("not applicable"), readiness passes, and the run reviews without scanner
evidence. That is a disclosed choice, not a silent one -- it is recorded in
`tools-ran.json`, in the report's tool coverage, and in
`meta.tools.panels_with_scanner_context`.

The environment checks themselves -- Docker and the tools image, the Python
packages, the host CLIs on PATH -- are `phases/readiness_checks.py`, and the
`DOCKER_RUNNER` test-only injection seam moved there with the check that
reads it. What is decided about those rows, and the artifact and the table
built out of them, stay here.

NO host binary and NO paid dispatch runs here (ruling 2). The capability
posture is already established by `driver._establish_host_posture` on every
invocation, so `setup_preflight._check_host_shells` -- which starts a host CLI -- is
deliberately not among the checks reused below; the artifact it writes is
recorded here as one INFORMATIONAL row and nothing more.
"""
import json
import os
import sys

import scripts.delta_withdrawn as delta_withdrawn
import scripts.discovery as discovery
import scripts.grouping_engine as grouping_engine
import scripts.host_disclosure as host_disclosure
import scripts.inert as inert
import scripts.hosts as hosts
import scripts.plan_contract as plan_contract
import scripts.redact as redact
import scripts.repo_config as repo_config
import scripts.run_manifest as run_manifest
import scripts.safe_glob as safe_glob
import scripts.setup_preflight as setup_preflight
from . import engine
from . import readiness_checks
from . import readiness_plan
# #1727: the `existing_run` row counts pending entries out of the dispatch
# request, so it reads it through the same bound reader the loop does.
from . import requests
from . import runio


READINESS = "readiness.json"
SCHEMA_VERSION = 1


def _host_row(review_root):
    """`host-capabilities.json`, INFORMATIONAL (`ok: null`) and never gating.

    Readiness does not probe: `driver._establish_host_posture` has already run
    by the time the engine reaches this phase, and re-deriving a posture here
    would either duplicate that work or -- via `setup_preflight._check_host_shells`
    -- launch a host CLI, which ruling 2 forbids. So this reads the artifact
    back and says what it says.

    The operational facts come from `host_disclosure.notes`, NOT from
    `lines()`: three consumers read that list as "capabilities this run does
    not verify", and a CLI-flag fact appended there would report as an
    unproven capability (D10 N2).
    """
    envelope = runio._load_json(runio._pano(review_root, runio.HOST_CAPABILITIES))
    if not isinstance(envelope, dict):
        return ("host-capabilities", None,
                "not recorded for this run yet -- the posture is established "
                "on every driver invocation, before any phase runs")
    return ("host-capabilities", None,
            "; ".join([host_disclosure.headline(envelope)]
                      + host_disclosure.notes(envelope)))


def _git_root_row(review_root):
    """`setup_preflight._check_git_root`, recorded but NOT gating.

    `runio.resolve_review_root` supports a non-git target BY DESIGN -- it falls
    back to reviewing the directory itself, and what degrades is the
    clean-tree baseline, not the review. A
    readiness step that refused one would invent a restriction the engine does
    not have, which is a product change rather than a preflight. `driver
    setup`'s own readiness keeps it gating, and should: setup is where an
    operator is still choosing the root.
    """
    name, ok, detail = setup_preflight._check_git_root(review_root)
    if ok:
        return (name, True, detail)
    return (name, None,
            "not a git repo root -- the run proceeds over the directory "
            "itself; the clean-tree baseline is what degrades")


def _checks(review_root, manifest):
    tools_flag = (manifest.get("flags") or {}).get("tools")
    checks = list(readiness_checks._docker_checks(tools_flag))
    # #3798: how old the image's advisory data is, asked before the first dispatch.
    checks.append(readiness_checks.advisory_data_row(
        tools_flag, any(name == "tools-image" and ok is True for name, ok, _detail in checks)))
    if (manifest.get("flags") or {}).get("online"):
        proxy = readiness_checks.egress_proxy_row(True, tools_flag)
        checks.append(("egress-proxy", "warn" if proxy["level"] == "warn" else proxy["ok"],
                       proxy["detail"]))
    checks.append(_git_root_row(review_root))
    checks.append(setup_preflight._check_groups_manifest(review_root))
    checks.append(_host_row(review_root))
    # #1639 P15 fix round 2, F7. GATING, and here rather than only in the
    # `preflight` verb: this phase is the pre-spend checkpoint `driver loop`
    # actually runs, and an operator who never types `driver readiness` gets
    # every check from it. A missing `jsonschema` does not surface until
    # synthesize refuses to publish an unvalidated artifact -- after the whole
    # review has been paid for -- so it belongs before the first dispatch.
    dependencies = readiness_checks._dependencies_row()
    checks.append(("dependencies", dependencies["ok"], dependencies["detail"]))
    hazard_code = setup_preflight.host_hazard_code(manifest.get("host"))
    if hazard_code in setup_preflight.HAZARD_MESSAGES:
        checks.append(("host-auth", False,
                       setup_preflight.HAZARD_MESSAGES[hazard_code]))
    return checks


# How many warnings one status carries, and how long each may be. A warning is this
# module's own sentence, so the bounds are a belt: nothing here is a target's text.
_WARNINGS_MAX = 8
_WARNING_CHARS = 600


def warnings(review_root):
    """The readiness warnings of this run, for every status the driver prints (#3798).

    A `warn` row was only ever said on stderr and in `readiness.json`. A host agent
    reads the status JSON, and the phase that warned is done long before the first
    checkpoint is printed, so the rows are read back from the artifact and carried on
    each status as `warnings`: the host shows them to the operator before it dispatches
    anything. Empty when there are none, and the status then has no such key.

    The artifact is in the run folder, and the host shows these to a person, so each
    line has its control and direction-override characters spelled out before it is
    bounded: a row cannot carry a terminal sequence into the status. It is redacted
    whole before that, since a check's detail can quote what a CLI said, and a
    credential the bound split would be a fragment no later pass knows."""
    body = runio._load_json(runio._pano(review_root, READINESS))
    rows = body.get("checks") if isinstance(body, dict) else None
    found = []
    for row in rows if isinstance(rows, list) else []:
        if (isinstance(row, dict) and row.get("level") == "warn"
                and isinstance(row.get("name"), str) and isinstance(row.get("detail"), str)):
            found.append(inert.inert_spelling(redact.redact_before_cut(
                "[%s] %s" % (row["name"], row["detail"])))[:_WARNING_CHARS])
    return found[:_WARNINGS_MAX]


def _refusal(failed):
    """The message the refusal carries: every failed row's remedy, verbatim.

    Verbatim because the remedy IS the check's output -- paraphrasing it here
    would give the operator two texts to reconcile, and the one printed by the
    thing that actually stopped the run is the one they will paste.
    """
    return ("readiness: refusing to start -- %d check(s) failed, and the first "
            "dispatch after this point is paid work done on an environment "
            "that cannot support it. %s"
            % (len(failed), " ".join("[%s] %s" % (name, detail)
                                     for name, detail in failed)))


def readiness_done(review_root, manifest):
    """The artifact parses, `ready` is true, it belongs to THIS run, and it was
    written under the tools flag this invocation is carrying.

    That last clause is what keeps a pass from becoming a cached one: a
    `--no-tools` run passes readiness without looking at Docker at all, and
    trusting that record after the operator switched tools back on would walk
    straight past the only check the switch made relevant.
    """
    body = runio._load_json(runio._pano(review_root, READINESS))
    if not isinstance(body, dict) or body.get("ready") is not True:
        return False
    if body.get("run_id") != manifest.get("run_id"):
        return False
    flags = body.get("flags")
    if not isinstance(flags, dict):
        return False
    expected = manifest.get("flags") or {}
    return (flags.get("tools") == expected.get("tools")
            and bool(flags.get("online")) == bool(expected.get("online")))


def readiness_execute(review_root, manifest):
    checks = _checks(review_root, manifest)
    failed = [(name, detail) for name, ok, detail in checks if ok is False]
    # Written BEFORE the refusal, deliberately: the operator's next question
    # after a one-line refusal is "what else did it look at", and an artifact
    # that exists only on the happy path cannot answer it. `ready: false` also
    # keeps the done predicate honest -- the next invocation re-evaluates.
    runio._write_json(
        runio._pano(review_root, READINESS),
        {"schema_version": SCHEMA_VERSION,
         "run_id": manifest.get("run_id"),
         "checked_at": run_manifest._now_iso(),
         "ready": not failed,
         "flags": {"tools": (manifest.get("flags") or {}).get("tools"),
                   "online": bool((manifest.get("flags") or {}).get("online"))},
         "checks": [{"name": name, "ok": None if ok == "warn" else ok,
                     "detail": detail, **({"level": "warn"} if ok == "warn" else {})}
                    for name, ok, detail in checks]})
    for name, ok, detail in checks:
        if ok == "warn":
            print("readiness: WARN [%s] %s" % (name, detail), file=sys.stderr)
    if failed:
        raise runio.DriverError(_refusal(failed))
    return engine.PhaseResult(
        kind="advanced",
        message="readiness: %d check(s), none failing" % len(checks))


# --- `driver readiness`: the preflight verb (#1637 P10) ---------------------
#
# The PHASE above answers one question inside a run that is already paying for
# itself. This answers the question a host has BEFORE it launches anything, and
# run-13 is again the case: its controller had no way to ask "can this machine
# run a review", so it answered by reading long documents and searching another
# host's plugin trees, and then started a run whose scanner image was absent.
#
# Three properties, each pinned by tests/phases/test_readiness_verb.py:
#
# * it LAUNCHES NOTHING. `shutil.which` is the only thing that looks at a host
#   binary, the docker probe goes through the phase's own seam, and the module
#   does not import `subprocess` -- so tests/test_host_launch_guard.py's walk
#   does not find a seam here, which is the structural half of the promise.
# * it WRITES NOTHING under the target. A preflight that leaves artifacts is a
#   run, and the operator asked for neither.
# * the EXIT CODE is the product. `driver readiness && driver loop` is the
#   whole point, so a gating row that fails takes it to 1 and an informational
#   one must never move it.

PREFLIGHT_SCHEMA_VERSION = 1

# Named in SKILL.md's "Required sub-skills" and searched for here.
REQUIRED_SUB_SKILLS = ("superpowers:writing-plans",
                       "superpowers:subagent-driven-development",
                       "superpowers:verification-before-completion")

# Where hosts TYPICALLY install them -- read-only, and never written. The same
# four roots SKILL.md's Dependencies section tells a host about (P02); the test
# pins the two lists together, because a doc that sends an operator to one
# directory while the verb searches another is worse than saying nothing.
SUB_SKILL_ROOTS = ("~/.claude/plugins", "~/.codex/skills",
                   "~/.agents/skills", "~/.kimi/skills")

# Bounded globs rather than a walk: a plugin cache can be enormous, this runs
# before every loop, and an unbounded `os.walk` over four roots is exactly the
# cost P10 exists to remove.
#
# Anchored on `skills/<leaf>` for everything below the top two levels, which is
# what makes the bound affordable: a host that nests plugins puts them under a
# `skills/` directory, so the measured layout on this workstation --
# `~/.claude/plugins/cache/<marketplace>/superpowers/<version>/skills/
# writing-plans/` -- is reached in one pattern rather than by growing the star
# ladder until it happens to be long enough. The two unanchored forms cover a
# flat root (`~/.codex/skills/<leaf>/`) and one directory of nesting.
_SUB_SKILL_GLOBS = ("%s", "*/%s", "skills/%s", "*/skills/%s", "*/*/skills/%s",
                    "*/*/*/skills/%s", "*/*/*/*/skills/%s")

NOT_MEASURED = "not measured — first `driver run` probes"
# #3668: a stored posture that is not this run's is not shown. Neither line names the stored host.
NOT_MEASURED_AFTER_RESET = ("not measured for this run — --reset discards the stored run and its "
                            "measured posture; first `driver run` probes")
# #3671: neither names anything found in the tree.
NOT_MEASURED_NOT_THIS_RUN = ("not measured for this run — the stored run folder is not one a run in "
                             "this checkout wrote; first `driver run` probes")
NO_RUN_OF_THIS_CHECKOUT = ("none -- no run of this checkout found; the stored run folder is not one "
                           "a run here wrote")
OUR_RUN_FOLDER_MISSING = ("none -- this checkout's run manifest names a run folder that is not "
                          "there, so there is no run to resume")
NOT_MEASURED_ON_HOST = ("not measured on host %s — the stored run measured another host; first "
                        "`driver run` probes")

# Fix round 1, F4: `tools_image`'s remedy names `--no-tools`, and this one has
# to name its own way out for the same reason. `-f`/`-d`/`-g` reviews run
# fine with no committed matrix (`discovery._declares_groups`' adopt-all
# fallback); only the whole-repo scope degrades to `<directory>_N` chunking. The verb
# shares no scope flag -- deliberately -- so it reports the whole-repo answer
# and says which scopes that answer does not apply to.
NO_GROUPS = ("no %s — run `driver setup`; a whole-repo review needs it, "
             "the -f / -d / -g scopes do not (this verb takes no scope "
             "flag, so it reports the whole-repo answer)" % repo_config.CONFIG_NAMES[0])

# Fix round 1, F2. `--host H` is a statement about how the run will be DRIVEN,
# and `loop_setup.resolve_mode` resolves it to headless whenever
# `skill/scripts/runners/<H>.py` exists -- a fact about this repo, never about
# this machine. So `driver readiness --host claude && driver loop --host claude`
# on a box with no `claude` used to greenlight a loop that resolves to headless
# and then has nothing to launch: the failure class P10 exists to remove.
# Both ways out, and the session invocation is `orchestrate`'s real one.
# How the resolved host was chosen, spelled for someone reading a table.
# `runio.HOST_SOURCES` owns the tokens; this only says what each one MEANS.
HOST_SOURCE_NOTES = {
    "--host": "--host",
    "manifest": "from this run's manifest, which is what a resumed "
                "`driver loop` uses",
    "default": "the driver's default; a bare `driver loop` would assume the "
               "same here, so pass --host to check a different one",
}


# The rows that GATE, in the order `failed` reports them -- and the ONE
# place their names are written. Module level so a doc-vs-code pin can read
# them: `tests/test_skill_md.py` asserts the guide's gating sentence names
# every one of them, which is how #2245 found `dependencies` missing from it.
# The hyphenated spelling is the table label; the `--json` document keys the
# same rows with underscores.
GATING_ROWS = ("guide", "dependencies", "matrix", "cli", "tools-image")


# Rendered width of the row label column, so the human form is a table and not
# a ragged list.
_LABEL = 13


def _find_sub_skill(leaf, unlistable=None):
    """The first `SKILL.md` for `leaf` under any documented root, or None. A directory
    on the way that could not be listed is appended to `unlistable`, when given, and
    the search goes on past it (#3706): the row is never a stop."""
    for root in SUB_SKILL_ROOTS:
        base = os.path.expanduser(root)
        if not os.path.isdir(base):
            continue
        for pattern in _SUB_SKILL_GLOBS:
            try:
                hits = sorted(safe_glob.under(base, pattern % leaf, "SKILL.md"))
            except safe_glob.Unlistable as exc:
                if unlistable is not None and exc.directory not in unlistable:
                    unlistable.append(exc.directory)
                continue
            if hits:
                return hits[0]
    return None


def _sub_skill_rows():
    """[{name, found_at}] -- never gating (SKILL.md ruling: a missing sub-skill
    is a documented default plus a disclosure, not a stop). A sub-skill that was not
    found past a directory that could not be listed carries `unlistable`, that
    directory: "not found" there is not "not installed" (#3706)."""
    rows = []
    for name in REQUIRED_SUB_SKILLS:
        unlistable: list[str] = []
        row = {"name": name, "found_at": _find_sub_skill(name.split(":", 1)[-1], unlistable)}
        if row["found_at"] is None and unlistable:
            row["unlistable"] = unlistable[0]
        rows.append(row)
    return rows


def _sub_skill_line(rows):
    """The sub-skill rows as the one line the human form prints."""
    def state(row):
        if row["found_at"]:
            return row["found_at"]
        if row.get("unlistable"):
            return "not found (%s could not be listed)" % safe_glob.shown(row["unlistable"])
        return "not found"
    return "; ".join("%s: %s" % (row["name"].split(":", 1)[-1], state(row)) for row in rows)


def _guide_row():
    """Gating: SKILL.md's first instruction is to read this file, and a host
    that cannot has no contract at all (#1637 P01).

    The guide is an index plus one chapter file per section since 2026-09-24,
    so the row checks `hosts.guide_documents()` and not just the index: a
    truncated install that kept `PANOPTICON.md` and lost `guide/output.md` has
    exactly the hole in its contract this row exists to refuse, and the host
    would otherwise meet it as a link that goes nowhere mid-review. The remedy
    NAMES the files that are not there -- "the guide is missing" is not
    actionable when eight of nine files are present."""
    documents = hosts.guide_documents()
    # Labelled off the paths themselves, never off GUIDE_CHAPTERS: a label that
    # comes from a parallel list names the wrong file the moment the two differ.
    missing = [os.path.join("docs", hosts.GUIDE) if position == 0
               else os.path.join("docs", "guide", os.path.basename(path))
               for position, path in enumerate(documents)
               if not os.path.isfile(path)]
    path = documents[0]
    return {"path": path, "exists": not missing, "ok": not missing,
            "detail": path if not missing else
                      "missing from this install: %s -- reinstall the skill; "
                      "the guide ships at skill/%s with one file per section "
                      "under skill/docs/guide/, and %s is a symlink onto it"
                      % (", ".join(missing), os.path.join("docs", hosts.GUIDE),
                         os.path.join("docs", hosts.GUIDE))}


#: The openings of the `repo_config` refusals that NAME THEIR OWN REMEDY, and
#: so must not have `driver setup` appended by `_with_remedy`: the missing
#: pyyaml refusal (exempted by #2384, which names `pip install pyyaml`) and
#: the legacy-only config refusal (exempted by #2453, which names
#: `migrate-config`). Both numbers are the EXEMPTIONS, like the docstring
#: below. The second opening is built from `repo_config.LEGACY_GROUPS_PATH`
#: rather than spelled, both because that module owns every config filename
#: and so that renaming the path reds this end too instead of quietly
#: restoring the tail.
_SELF_REMEDYING = ("pyyaml is not usable",
                   "`%s` is no longer read" % repo_config.LEGACY_GROUPS_PATH)


def _with_remedy(error):
    """One `repo_config` refusal, with the setup remedy appended unless it is
    one of the two refusals that name their own remedy -- missing pyyaml
    (`pip install pyyaml`, #2384) and a legacy-only config tree
    (`migrate-config`, #2453).

    `driver setup` is where a config problem is addressed: `setup_config.provision`
    refuses a config it cannot read -- with its own "fix it or delete it;
    nothing was written" -- and seeds a fresh one once it is gone, so the tail
    "fix it or re-run `driver setup`" is the right pointer for those refusals.
    It is the wrong pointer for the missing-pyyaml refusal #2369 added: that
    one names `pip install pyyaml`, because setup will not install a package.
    And it is the wrong pointer for the legacy-only tree, which that same
    `provision` refuses outright -- so the tail named a verb that will not
    move the file the refusal is asking for.

    Matched on the refusal's own OPENING, not on a remedy named anywhere in
    it: several refusals quote target-authored text (PyYAML echoes the
    offending line, the version refusal interpolates the committed value), so
    a substring rule let a planted config suppress the tail. The legacy
    DISCLOSURE ("present but no longer read; delete it") does not reach here
    at all, and not because of the anchor: `_matrix_row` passes only
    `doc.errors` and the `_matrix_catalog` refusal, and a disclosure is
    neither. The anchor is what keeps the rule correct if that ever changes.
    The pyyaml opening is pinned by equality in `tests/test_repo_config.py`,
    so a reword reds both ends rather than silently restoring the
    contradiction."""
    if error.startswith(_SELF_REMEDYING):
        return error
    return "%s -- fix it or re-run `driver setup`" % error


def _matrix_row(review_root):
    """The committed matrix and what it has to review. Gating: without a
    committed root config every file falls back to `<directory>_N` chunks, which is a
    different review from the one the operator thinks they asked for. Names
    the resolved config path (or "none") so the operator sees WHICH of
    `repo_config.CONFIG_NAMES` -- the primary name or its dot-prefixed
    alias -- the run will read.

    NEVER raises: `repo_config.resolve`/`read_document` hand back refusals
    (invalid document, legacy-only tree, a symlinked config name) as data, and
    this reports every one of them as a failed row rather than a traceback out
    of a preflight."""
    counts = {"groups": 0, "code_files": 0, "tests_files": 0, "config": "none"}
    doc = repo_config.read_document(review_root)
    if doc.errors:
        # Per refusal, not one tail for the whole join: #2384. The refusals
        # differ in what fixes them, and `_with_remedy` holds that rule.
        return dict(counts, ok=False,
                    detail="; ".join(_with_remedy(e) for e in doc.errors))
    if doc.path is None:
        # A REFUSAL resolves to no document and no error -- a symlink at
        # either config name is the case that matters (`repo_config.resolve`
        # declines to follow it). Falling through to NO_GROUPS would report
        # that planted link as "nothing configured yet".
        refusals = repo_config.resolve(review_root).disclosures
        if refusals:
            return dict(counts, ok=False, detail="; ".join(refusals))
        return dict(counts, ok=False, detail=NO_GROUPS)
    counts["config"] = doc.path
    try:
        catalog = discovery._matrix_catalog(review_root) or {}
    except ValueError as exc:
        # Through `_with_remedy` as well, so the tail literal has ONE owner
        # (#2384). `_matrix_catalog` re-reads the document and re-raises its
        # refusals; the ones that reach here are ordinary refusals (the first
        # read already proved yaml imports), and they get the same tail.
        return dict(counts, ok=False, detail=_with_remedy(str(exc)))
    code_files, _commons, tests_files = grouping_engine.count_code_files(
        discovery.discover_repo_files(review_root))
    counts = dict(counts, groups=len(catalog), code_files=code_files,
                  tests_files=tests_files)
    if not catalog:
        return dict(counts, ok=False,
                    detail="%s declares no groups — run `driver setup`"
                           % repo_config.CONFIG_NAMES[0])
    unmatched = sorted(name for name, group in catalog.items()
                       if not (group or {}).get("match"))
    if unmatched:
        return dict(counts, ok=False,
                    detail="group(s) with no match patterns: %s — fix it or re-run "
                           "`driver setup`" % ", ".join(map(str, unmatched)))
    return dict(counts, ok=True,
                detail="%d group(s), %d code file(s), %d test file(s)"
                       % (len(catalog), code_files, tests_files))


def _entry_pending(entry):
    """A floor, deliberately: the ENGINE additionally applies each role's
    acceptance to the parsed reply, and reaching that here would mean importing
    half of `phases/` (and, through `persist`, the probe machinery this module
    is forbidden) into a preflight. An out_file that is absent or does not
    parse is pending on anybody's reading."""
    out_file = entry.get("out_file") if isinstance(entry, dict) else None
    if not out_file or not os.path.isfile(out_file):
        return True
    return runio._load_return_json(out_file) is None


def _existing_run_row(review_root):
    """What a bare `driver loop` here would resume: the run this checkout's manifest names.

    `status` is the last state RECORDED for that run: `complete` (a durable
    report exists), `error` (the run stopped at the readiness checkpoint, which
    wrote its verdict; or it was started as a delta review, which is not
    resumed, #3735), `checkpoint` (a dispatch request with entries still
    pending), and `started` for a run folder that exists but has recorded none
    of those yet.

    `none` means exactly one thing -- there is no run of this checkout in this
    tree, whatever else the tree holds (#3671) -- and that is fix round 1's F3: it used to cover both that and "a run in progress with
    nothing pending", so a `--json` consumer keying on `status` alone could not
    tell them apart while the row's own `detail` said which. A non-null `tag`
    with `none` was the contradiction.

    `pending` is an int except in one case (#1727): `null` under `checkpoint`
    means the run IS at a checkpoint but its dispatch request no longer
    matches the hash the run recorded, so the count could not be established.
    `detail` carries the refusal.
    """
    runs = os.path.join(review_root, plan_contract.ARTIFACT_DIR, "runs")
    # #3671: the folder is the one this checkout's own manifest names. `runs/latest` is a
    # symlink in the reviewed tree, so the target can point it at a folder it committed; read
    # through it, this row said "complete" for a run nobody here did.
    manifest = _trusted_manifest(review_root)
    tag = run_manifest.run_tag(manifest)
    if tag and delta_withdrawn.is_delta_run(manifest):
        # #3735: `driver loop` refuses to resume it, so this row must not say it would.
        return {"tag": tag, "status": "error", "pending": 0,
                "detail": "%s was started as a delta review and cannot be resumed: delta "
                          "review was withdrawn in 5.4 (#3735) and removed in 5.5 (#3736); "
                          "`--reset` starts a whole-repository run" % tag}
    if tag and not os.path.isdir(os.path.join(runs, tag)):
        # Our own manifest, and the folder it names is gone: not a run to resume, and not
        # something the target shipped either.
        return {"tag": None, "status": "none", "pending": 0, "detail": OUR_RUN_FOLDER_MISSING}
    if not tag:
        return {"tag": None, "status": "none", "pending": 0,
                "detail": NO_RUN_OF_THIS_CHECKOUT if _anything_stored(runs)
                else "none -- no previous run in this tree"}
    folder = os.path.join(runs, tag)
    report = os.path.join(review_root, plan_contract.ARTIFACT_DIR, "%s-report.json" % tag)
    if os.path.isfile(report):
        return {"tag": tag, "status": "complete", "pending": 0,
                "detail": "complete: %s (`--reset` starts a new run)" % report}
    verdict = runio._load_json(os.path.join(folder, READINESS))
    if isinstance(verdict, dict) and verdict.get("ready") is False:
        failed = [row.get("name") for row in (verdict.get("checks") or [])
                  if isinstance(row, dict) and row.get("ok") is False]
        return {"tag": tag, "status": "error", "pending": 0,
                "detail": "%s stopped at readiness (%s)"
                          % (tag, ", ".join(map(str, failed)) or "no row named")}
    pending = 0
    path = os.path.join(folder, "dispatch-request.json")
    # #1727: this count is read out of a file in the REVIEWED tree, and it is
    # what tells an operator whether a resume has work left. Read it BOUND
    # whenever this row's folder is the one the run manifest anchors -- the
    # normal case, and the only one `load_bound_request` can resolve -- so a
    # request that no longer matches what the run recorded reports NO count
    # and says why, instead of a number derived from a file the run cannot
    # vouch for. Informational, never gating: the `existing-run` line carries
    # no ok-flag, and `driver loop` regenerates the request on its way past.
    # A run that recorded no hash (one written before the key existed) reads
    # exactly as it always did.
    bound = os.path.abspath(path) == os.path.abspath(requests.request_path(review_root))
    if bound and requests.recorded_request_hash(review_root)[0]:
        request, refusal = requests.load_bound_request(review_root)
        if refusal:
            return {"tag": tag, "status": "checkpoint", "pending": None,
                    "detail": "%s: pending count unknown -- %s" % (tag, refusal)}
    else:
        request = runio._load_json(path)
    entries = request.get("entries") if isinstance(request, dict) else None
    if isinstance(entries, list):
        pending = sum(1 for entry in entries if _entry_pending(entry))
    if pending:
        return {"tag": tag, "status": "checkpoint", "pending": pending,
                "detail": "%s: %d entry(ies) pending -- `driver loop` resumes it"
                          % (tag, pending)}
    return {"tag": tag, "status": "started", "pending": 0,
            "detail": "%s: started, nothing pending -- `driver loop` carries it "
                      "on" % tag}


def _trusted_manifest(review_root):
    """The run manifest, when a run in THIS checkout wrote it; else None (#3671).

    Everything under `.panopticon/` is in the reviewed tree, so the target can write it: a
    committed run folder, a `runs/latest` symlink to it, a manifest of its own. A manifest is
    trusted when it loads and is not foreign (`runio._foreign_manifest`: not git-tracked, and
    stamped for this checkout). Every row that reads a stored run reads the folder THIS
    manifest names (`run_manifest.run_tag`) and no other, so none of them can describe a run
    nobody here did: `driver loop` halts at first contact on a foreign manifest (#3271), and
    with no manifest it starts a new run."""
    manifest = run_manifest.load_manifest(review_root)
    if not isinstance(manifest, dict) or runio._foreign_manifest(
            manifest, review_root, run_manifest.manifest_path(review_root)):
        return None
    return manifest


def _anything_stored(runs):
    """Does the tree hold any run folder at all? Asked only to choose between two ways of
    saying "nothing of ours": no name found here is ever shown."""
    try:
        with os.scandir(runs) as entries:
            return any(True for _entry in entries)
    except OSError:
        return False


def _own_run(manifest, host, reset):
    """`(manifest, None)` when the stored run is the run this document is about, else
    `(None, why)` with the "not measured" line that says why not (#3668, #3671).

    `manifest` is `_trusted_manifest`'s answer. The stored run is this document's when there
    is one, it names the host the document is about, and `--reset` is not about to discard
    it. Every row that says "this run's" asks here."""
    if reset:
        return None, NOT_MEASURED_AFTER_RESET
    if manifest is None:
        return None, NOT_MEASURED_NOT_THIS_RUN
    if (manifest.get("host") or runio._DEFAULTS["host"]) != host:
        return None, NOT_MEASURED_ON_HOST % host
    return manifest, None


def _capabilities_row(review_root, host, own, why=None):
    """The stored run's measurement, read back -- and only where it is the measurement of the run
    being asked about (#3668, #3671). Never re-probed and never gating: probing is
    `driver._establish_host_posture`'s job on a real invocation, and doing it here would start a
    host CLI.

    `host` is the host this document is about; `own` and `why` are `_own_run`'s answer. The
    posture is read from the folder `own` names and shown only when it was measured on this
    host. Otherwise the row is "not measured" and none of the stored text is shown: not the
    stored host's name, and not a word of its notes."""
    runs = os.path.join(review_root, plan_contract.ARTIFACT_DIR, "runs")
    tag = run_manifest.run_tag(own)                 # None when there is no run of ours
    if not tag:
        detail = (why or NOT_MEASURED_NOT_THIS_RUN) if _anything_stored(runs) else NOT_MEASURED
        return {"measured": False, "host": None, "states": {}, "unproven": [], "detail": detail}
    envelope = runio._load_json(os.path.join(runs, tag, runio.HOST_CAPABILITIES))
    caps = envelope.get("capabilities") if isinstance(envelope, dict) else None
    who = host_disclosure.host_of(envelope)      # str or None, as headline() reads it
    detail = None
    if not isinstance(caps, dict) or not who:
        detail = NOT_MEASURED
    elif who != host:
        detail = NOT_MEASURED_ON_HOST % host
    if detail:
        return {"measured": False, "host": None, "states": {}, "unproven": [], "detail": detail}
    states = hosts.posture(who, caps)
    return {"measured": True, "host": who, "states": states,
            "unproven": hosts.unproven(states),
            "detail": "; ".join([host_disclosure.headline(envelope)]
                                + host_disclosure.notes(envelope))}


def preflight(target=".", host=None, online=None, plan=None):
    """The whole document. Reads; never writes, never launches.

    `host` is the raw `--host`, which is usually absent. The host this document
    is ABOUT is `runio.resolve_host`'s answer -- the same function
    `orchestrate.loop` asks, so the preflight cannot gate on a different host
    from the one the loop would drive (fix round 2, item 1). Without it a bare
    `driver readiness` had no selected row at all and passed a machine with no
    host CLI on it, while the equally bare `driver loop` resolved a host
    perfectly well and went looking for its binary.

    `selected_from` records WHICH rule answered, because "readiness said this
    machine was fine" is only useful if the operator can see which host it
    meant.
    """
    review_root = runio.resolve_review_root(target)
    reset = bool((plan or {}).get("reset"))
    # `reset` as `driver loop` passes it: a `--reset` run is minted from argv, so the outgoing
    # manifest's host must not be the host this document is about (#3671).
    host, selected_from = runio.resolve_host(host, review_root, reset)
    tools_flag = None
    own, why = _own_run(_trusted_manifest(review_root), host, reset)
    if own:
        tools_flag = (own.get("flags") or {}).get("tools")
        if online is None:
            online = bool((own.get("flags") or {}).get("online"))
    guide = _guide_row()
    matrix = _matrix_row(review_root)
    existing = _existing_run_row(review_root)
    tools_image = readiness_checks._tools_image_row()
    cli = readiness_checks._cli_rows(host)
    # Tri-state: True passes, False gates, None is INFORMATIONAL and passes.
    # `all(...)` would have read None as a failure, which is why this is a
    # `is False` filter and not a truthiness test.
    dependencies = readiness_checks._dependencies_row()
    # `strict=True`: a row added to the values without a name in GATING_ROWS
    # (or the reverse) raises here instead of silently not gating.
    gating = tuple(zip(GATING_ROWS,
                       (guide["ok"], dependencies["ok"], matrix["ok"],
                        readiness_checks._cli_gate(cli), tools_image["ok"]),
                       strict=True))
    failed = [name for name, ok in gating if ok is False]
    return {"schema_version": PREFLIGHT_SCHEMA_VERSION,
            "target": os.path.abspath(target),
            "review_root": review_root,
            "host": host,
            "selected_from": selected_from,
            "ready": not failed,
            "failed": failed,
            "guide": guide,
            "dependencies": dependencies,
            "sub_skills": _sub_skill_rows(),
            "matrix": matrix,
            "existing_run": existing,
            "cli": cli,
            "tools_image": tools_image,
            "egress_proxy": readiness_checks.egress_proxy_row(online, tools_flag),
            "capabilities": _capabilities_row(review_root, host, own, why),
            # #3233: what this run's flags describe, every row informational. `own`, not
            # whatever manifest the tree holds: a row about "this run's scan" is about this run.
            "run_plan": readiness_plan.rows(review_root, host, plan, own)}


def _row_lines(document):
    """(label, state, detail) per row. `--` is informational: it never moves
    the exit code, and rendering it as `ok` would tell an operator that a
    sub-skill they do not have is fine AND that it was checked for pass/fail."""
    sub_skills = _sub_skill_line(document["sub_skills"])
    return (("guide", document["guide"]["ok"], document["guide"]["detail"]),
            ("dependencies", document["dependencies"]["ok"],
             document["dependencies"]["detail"]),
            ("sub-skills", None, sub_skills),
            ("matrix", document["matrix"]["ok"],
             "%s · %s" % (document["matrix"]["detail"], document["matrix"]["config"])),
            ("existing-run", None, document["existing_run"]["detail"]),
            ("cli", readiness_checks._cli_gate(document["cli"]),
             _cli_cell(document["cli"])),
            ("tools-image", document["tools_image"]["ok"],
             document["tools_image"]["remedy"] or ""),
            ("egress-proxy", "warn" if document["egress_proxy"]["level"] == "warn"
             else document["egress_proxy"]["ok"], document["egress_proxy"]["detail"]),
            ("capabilities", None, document["capabilities"]["detail"]),
            *((name, row["ok"], row["detail"]) for name, row in document["run_plan"].items()))


def _cli_cell(rows):
    """`→ ` marks the host this invocation named (F2): without it the table was
    a flat list and the operator could not see which row `driver loop` would
    act on."""
    parts = []
    for row in rows:
        if row["remedy"]:
            what = row["remedy"]
        elif row["binary"] is None:
            what = "no CLI of ours — session mode only"
        else:
            what = row["path"] or "not on PATH"
        parts.append("%s%s: %s" % ("→ " if row["selected"] else "",
                                   row["host"], what))
    return "; ".join(parts)


def render(document):
    """One compact table: a header, one line per row, one verdict. No prose --
    a failing row's remedy IS its line."""
    lines = ["panopticon readiness — %s · host %s (%s)"
             % (document["review_root"], document["host"],
                HOST_SOURCE_NOTES.get(document["selected_from"],
                                      document["selected_from"]))]
    for label, ok, detail in _row_lines(document):
        state = "WARN" if ok == "warn" else ("--" if ok is None else ("ok" if ok else "FAIL"))
        # rstrip: a row with nothing to remedy ends at its verdict (F7), and a
        # line of trailing spaces is not a blank cell, it is invisible noise.
        lines.append(("  %-*s %-4s %s" % (_LABEL, label, state, detail)).rstrip())
    lines.append("READY" if document["ready"] else
                 "NOT READY — %d gating check(s) failed: %s"
                 % (len(document["failed"]), ", ".join(document["failed"])))
    return "\n".join(lines) + "\n"


def emit_preflight(target=".", host=None, as_json=False, stream=None, online=None, plan=None):
    """Print the document and return the process exit code (0 ready, 1 not),
    so `driver readiness && driver loop` is a correct thing for a host to
    write. `sys.stdout` is read at CALL time, not bound at import, so a caller
    that redirects it gets the output."""
    # #3452: the one verb that reads `.panopticon/` with no first contact, so a
    # planted one (a symlink, a non-directory, an escape) is refused here, before
    # `preflight` reads -- and prints -- anything through it. Not ready: 1.
    try:
        plan_contract.artifact_root(runio.resolve_review_root(target))
    except ValueError as exc:
        print("driver readiness: %s" % exc, file=sys.stderr)
        return 1
    document = preflight(target, host, online=online, plan=plan)
    out = stream if stream is not None else sys.stdout
    out.write(json.dumps(document, indent=2, sort_keys=True) + "\n"
              if as_json else render(document))
    return 0 if document["ready"] else 1

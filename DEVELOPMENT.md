# Panopticon — Development Notes

Ruthless, standards-cited code review skill; first-class support for the native
Agent-tool host, plus portable support for other SKILL.md-compatible agents. This file is the durable
design record that travels with the skill, so future work has context without the original
spec/plan docs. It records architecture, the design decisions that are settled, and the version
history. The live backlog is the issue tracker: every self-scan finding is filed with `severity:*`,
`evidence:*` and `panel:*` labels (`.github/labels.yml`), and nothing in this file is a to-do list.

**Current version: 5.4.0** (semver — see Versioning below).

## What it is
A **discovery → scout → fan-out → synthesis** pipeline. It profiles a target with a
cheap "scout" whose returned `domains` WIDEN a deterministic per-group domain floor
(`coverage_model.effective_panels`: the committed `GLOBAL_FLOOR` of COD/DAT/TST/ARC
plus `applicable_sec_floor`, minus any per-group `exclude`), then fans out one
rendered prompt per resulting `(domain, group)` matrix cell. `driver loop`
dispatches pending entries through a host runner or prints a batch in session
mode (`--host generic` uses that mode). Each cell is reviewed by the `domain-panel` agent
(`agents/domain-panel.md`); its verifier is `domain-advisor`.
Review is keyed on the ten OCRDb **domains** (`groups_schema.DOMAINS`: SEC, COD,
ARC, TST, QAL, AGT, DAT, OPS, ACC, LNG) — a `panopticon.yml` group's `panels:` key is
parsed as a domain set. The 4.x six-panel vocabulary (code/test/security/
architecture/database/redteam) survives only as a reporting axis.
Findings are grounded with static-analysis tools from a Docker container when
the normal driver's readiness check passes; `--no-tools` explicitly runs without
that layer. It synthesizes everything into a `CodeReviewReport` (terminal markdown
summary + JSON artifact) with standards citations and CI gating.

## Architecture
- `skill/` — the installable skill surface (symlink target); everything an agent loads lives here.
- `skill/SKILL.md` — driver run-loop spec (modes, driver verbs, flags). Instructions
  the host follows to drive the driver; not a runnable script.
- `skill/scripts/discovery.py` — resolve a target (`-f/-d/-g/--files`/repo) to cohesive
  ≤15-file groups (`groups.json`); extracted from the retired `orchestrator.py` (5.0 Slice A).
  Language-neutral, stdlib only.
- `skill/scripts/driver.py` — the resumable driver: a table-driven phase state machine
  (`readiness`→`discovery`→`coverage`→`tools`→`review`→`verify`→`synthesize`→`validate`) that runs
  `discovery.py`/`dispatch.py`/`synthesize.py`/`run_tools.py` itself and stops at each dispatch
  checkpoint; the phase cursor is recomputed from disk every invocation (crash/compaction-resumable).
  Thin entry script: the CLI, the `PHASES` table, `run()` and `main()`. Each phase lives in
  `skill/scripts/phases/` (one module per phase, plus `runio`/`engine`/`requests`/`setup`).
- `skill/scripts/phases/readiness.py` and `readiness_checks.py` — the first, pre-dispatch
  checkpoint records Docker/image, runtime dependency and other environment checks in
  `readiness.json`; a failing required check stops the normal driver run. Host capability
  posture is established before the phases and rechecked on each invocation.
- `skill/scripts/orchestrate.py` and `loop_batch.py` — `driver loop` repeatedly calls the
  driver, reads each bound dispatch request, arms guards, runs pending entries, persists
  results and returns to the driver's done predicates. Batch records track ownership,
  rollback and crash recovery; a live or unprovable foreign owner blocks resume.
- `skill/scripts/runners/` — the one-entry host runner interface and headless Claude,
  Kimi and Codex adapters; session mode prints a batch for host-side dispatch.
  `skill/scripts/hosts.py` holds host claims and selection, while `host_probes.py` and
  `probes/` measure this run's capabilities. A declaration alone grants no enforcement:
  unknown or refuted security posture needs the documented, disclosed unenforced path.
- `skill/scripts/synthesize.py` — merge per-panel finding files (+ optional `--tools-dir` tool
  findings) into a validated `CodeReviewReport`: dedupe/reinforce, grade, gate, citations.
  Thin entry script: the work lives in `skill/scripts/synth/`, one stage per module.
- `skill/scripts/dispatch.py` — agent-template renderer + host enforcement-shell emitter
  (host-neutral frontmatter parser, `render_prompt`, `--render-advisor`,
  `--emit-host-agents`). The 4.x DispatchPlan builder it was named for is retired;
  the driver builds its own matrix-cell plan. `--render-advisor QUEUE` confines every
  claim `location` to the review root and pins that root: `--review-root PATH` (an
  existing directory) when given, else the directory above the queue's own
  `.panopticon` segment, and it refuses to render when neither resolves (never the cwd).
- `skill/scripts/claim_scope.py` — the ONE claim-path confinement (an escaping
  `location.file` becomes a redaction marker), the `Repo root:` pin every advisor prompt
  builder uses, and `review_root_of_artifact_path`, the run-folder → review-root
  derivation `phases/persist` places a reply with. Stdlib-only, so the CLI renderer and
  `phases/*` can share it.
- `skill/scripts/model_resolver.py` — role+host → model resolution (profiles yml, env/CLI
  overrides, host-aware fallbacks).
- `skill/scripts/citations.py` — CWE validation (bundled catalog), OWASP derivation, reduced-SSVC,
  opt-in EPSS (`--epss`, stdlib urllib). Tolerant: a malformed citation never aborts a run.
- `skill/scripts/run_tools.py` — select scanners, run them against a read-only mount,
  and collect scanner captures. If Docker or the image is unavailable, a standalone
  invocation prints a skip warning and records missing coverage only when
  `--manifest` is supplied; the normal driver checks those prerequisites in readiness
  before dispatch.
- `skill/scripts/scanner_config.py` — the configuration the SCANNER owns, not the reviewed
  repository: the staged `bandit.ini`/`.trivyignore`, the `.gitleaksignore` overlay, the
  redteam inline-suppression knobs, and the posture the manifest publishes about them.
- `skill/scripts/tool_capture.py` — one container run supervised: the wall-clock watchdog and
  its `--cidfile` container kill, the byte cap and truncation marker, the exit-code
  classification, the stderr annotators, the redaction choke point and the atomic write.
- `skill/scripts/tools_manifest.py` — the one writer of `tools-manifest.json`: selected/produced/
  missing, the excluded scope and globs, the pruned virtualenv rows and depth bound, the eslint
  file-coverage read, and the network and ignore-file posture ledgers. Not `run_manifest.py`,
  which writes the review RUN's manifest and has a `write_manifest` of its own.
- `skill/scripts/venv_scope.py` — the virtualenv scope: the depth-bounded, confinement-checked
  walk that finds them, the security-mode and name-allowlist decision about which may be handed to
  a scanner's exclusion knob, and each tool's exclusion argv. The rows it returns are published by
  `tools_manifest.py`; `ingest_tools.py` shares its shape predicate and marker token.
- `skill/scripts/ingest_tools.py` — SARIF → normalized findings (source `tool:<name>`, CWE/CVE citations).
- `skill/scripts/evidence.py` — evidence axis: status derivation, verify-queue triage, verdict ingestion.
- `skill/scripts/advisory_groups.py` — which scanner advisories are one (#3773): the only place
  that builds a key from `tool_evidence.advisory_record`. The collapse stages and the verify queue
  read the group it assigns.
- `skill/scripts/group_runner.py` — fan-out resume + coverage primitives: `entry_is_done`/
  `pending_entries` (the done-predicate and resume set) and `fan_out_coverage` (planned-vs-executed,
  derived from the dispatch plan + the findings files on disk).
- `skill/scripts/write_guard_hook.py` and `read_guard_hook.py` — Claude `PreToolUse`
  hooks installed for dispatch: the former binds a reviewer to its own declared
  `out_file`; the latter confines `Read`/`Grep`/`Glob` to its entry scope. The loop
  installs and removes grants around batches; other hosts use their own runner controls.
- `skill/scripts/tools/__init__.py` — scanner adapter registry: semgrep, gitleaks,
  trivy, bandit, gosec, eslint-security, brakeman, bundler-audit, spotbugs,
  dependency-check, cargo-audit, roslyn-secguard, osv-scanner, pip-audit and
  npm-audit (the last two require `--online`). `Dockerfile` builds the
  `panopticon-tools` image: `docker build -t panopticon-tools <this dir>`.
- `skill/reference/` — `report-schema.json`, `scope-profile-schema.json`, `cwe-catalog.json`
  (curated CWE→OWASP map), `security-checklists.md`, `code-review-groups.example.yml`.
- `skill/agents/` — host-neutral role prompt templates: `scout.md`, `setup-scan.md`,
  `domain-panel.md`, `domain-advisor.md`, `advisor.md`.

## Bounded glob matching

`groups_schema.glob_to_re` uses literal comparisons and a bitset NFA; its
regex-shaped `.pattern` is diagnostic text, never an executable fallback.
The general matcher takes O(tokens × path length) bounded work and O(tokens)
bits of per-match state. Native integer operations process token states in
parallel, and anchored literal prefixes reject unrelated paths early.
Discovery still multiplies matching cost by files × configured patterns;
wildcard-heavy configurations cost more than literal-heavy ones.

Compilation caches at most 512 validated patterns, independently of caller
labels. The existing limits reject patterns above 256 characters or 20 stars
after redundant-star collapse; these validation limits are separate from the
execution bound. Trailing-directory expansion permits at most 258 characters
in a cache key and 258 bits per state. Character transition masks require up
to O(tokens²) bits per compiled entry; the fixed cache and pattern caps bound
retained compilation memory. Invalid-pattern warnings keep their existing
caller-specific behavior outside the cache. Newlines remain ordinary filename
characters, and matching consumes the whole path.

## Key design decisions (don't relitigate without reason)
- **Fan out via rendered prompts** dispatched through the host runner (`scout`, `domain-panel`, `domain-advisor`, `advisor`).
  One cell per `(domain, group)`: the domain set is the committed floor widened by the
  scout's returned `domains` (`coverage_model.effective_panels`). The scout's judgement
  can only ADD domains, never remove a floor domain — #1193.
- **The report grade is the health index's letter** (`grading.health_grade`, #1473). It replaced
  the worst-severity A–F rollup, which saturated (see 5.1.0 below). That rollup (`grading.grade`)
  still grades each group and panel. The grade is not the gate: `--fail-on` is what fails a build,
  so do NOT gate on a letter. Severity + CVSS follow industry scales; the letter grade is ours.
- **The gate keys on evidence, not just severity.** `evidence.status`
  (`tool_reported`/`tool_confirmed`/`advisor_confirmed`/`corroborated`/
  `needs_more_info`/`unverified`/`rejected`) is derived by checking any advisor
  verdict FIRST, whatever the finding's source (P2, #446). A tool-sourced or
  reinforced (tool+agent) finding with no verdict is `tool_reported` — reported,
  not verified — and is NOT gate-eligible by default; only `tool_confirmed`/
  `advisor_confirmed` are (`evidence.GATE_ELIGIBLE_DEFAULT`).
  `meta.coverage.tool_axis.rejection_rate` reports how often advisors refute scanners
  among DECIDED tool claims (`None` until something is decided, never a
  misleading `0%`). `--gate-unverified` is the escape hatch for pipelines
  that want every non-rejected finding — verified or not — to gate,
  restoring the old all-claims-gate behavior. Severity itself is never
  mutated by any of this. **The CI security workflow
  (`.github/workflows/security.yml`) deliberately adopts that
  `--gate-unverified` posture**: it runs no advisor phase, so every tool
  finding is unverified `tool_reported` and a confirmed-only gate would gate
  on nothing. CI therefore fails on any HIGH/CRITICAL tool finding on raw
  severity as a conservative pre-merge floor (fixture noise excluded via
  F-CAL-2) — a documented strict policy (#513), NOT the authority for the
  reported grade, which still comes from the evidence/advisor pipeline.
  The raw grade itself moved in #1790: a SARIF result stating no `level` of its
  own is now graded by its rule's `defaultConfiguration.level` rather than by an
  invented `warning` default. That is **bidirectional**, and the downward half is
  the larger one — on this repository's own captures semgrep's rule defaults are
  `error` ~24, `warning` ~9 and `note` **241**, so 24 findings went MEDIUM → HIGH
  and 241 went MEDIUM → LOW (a `none` default now yields INFO). No CI-gate effect,
  since that floor is HIGH/CRITICAL, but a `driver run --severity medium` or
  `--fail-on medium` sees a correspondingly smaller tool axis on such a tree.
  **That floor is applied to what a commit ADDS** (#1790, owner ruling
  2026-09-23; route coverage settled by the controller's C1 ruling the same
  day). Every delta route — same-repo PR, fork PR, the nightly `main-audit` — downloads a base
  commit's own `raw-scanner-captures` artifact and passes it to the gate as
  `--baseline-dir`/`--baseline-manifest`; the gate ingests it through the same
  call with the same `--exclude` globs and the same security mode, and a head
  finding matching one of the baseline's — same tool, rule, normalized path and
  message, matched as a MULTISET so a second identical hit is still new, and
  with line numbers deliberately excluded so an unrelated edit above a finding
  does not resurrect it — is printed under `pre-existing (in the base commit's
  scan; …)` and not counted. **A new HIGH/CRITICAL still fails the check.**
  Which commit is the base depends on the route: a PR compares against its
  `base.sha`; the nightly `main-audit` (#3292, which replaced the push route)
  against the commit the previous scheduled run scanned — the push route's
  "previous main head", one day wide. From there the workflow walks the base itself plus
  **up to five first-parent ancestors** looking for a **completed**
  `security.yml` run to download from — `completed`, not `successful`. A run
  whose gate went red still uploaded its captures (`if: always()`), and the
  gate refuses a *partial* baseline on its own terms anyway: `load_baseline`
  runs the same `lost_required_coverage` check over the baseline's manifest and
  dispositions that `evaluate` runs over the head, and rejects a baseline whose
  scan lost an adapter loudly and strictly. Filtering on `success` as well
  looked conservative and was in fact an absorbing state: a HIGH the owner
  dismisses on the Security tab rather than removing from tool output reds
  `main`'s own run, each following commit reaches the last green one a hop
  further back, and at the sixth nothing — no PR, no push — can find a baseline
  again. The walk is kept for the cases a status filter cannot help with: an
  artifact that has expired (90-day retention) and a cancelled run that has
  none. Downloadable is not the same as complete: the walk stops at the first
  artifact it can download, and it is the gate, not the run's conclusion,
  that decides whether that baseline is usable. A run that died mid-scan
  costs one strict, audible commit before the next hop heals it, and because
  `--limit 1` takes the newest completed run at a sha whatever its
  conclusion, a cancelled run costs one hop.

  **A merge commit inherits its PR's captures (#3292).** At each commit of the
  walk, a `security.yml` run *at* that commit is used first. Failing that, a
  merge commit can use the captures its own PR uploaded. That needs one
  completed `security.yml` `pull_request` run for the merge's second parent (the
  PR head), from a **same-repository** head, whose head tree is the merge
  commit's tree. Same tree, same scanned bytes, same findings, so this
  baseline is exact rather than older. The head-repository filter is the trust
  boundary: on a fork PR, GitHub runs the fork's own copy of `security.yml` on
  the `pull_request` route, and it can upload an artifact under the same name.
  A merge whose tree differs from its PR head (a branch not up to date at merge
  time) inherits nothing, and the walk takes its next first-parent hop, as
  before. This is what lets `main` stop rescanning every merge: a PR's own run
  already scanned the tree the merge produces.

  Every route is delta-aware because a half-delta eats itself: leaving the push
  to `main` strict means main's own gate fails on the standing set, the run's
  conclusion is `failure`, no PR's lookup can then find a usable run at its
  base, and every PR falls back to strict on findings its author cannot clear.
  The standing set on `main` is instead governed by the post-merge audit below
  and by the owner's own GitHub dismissals, and it is **disclosed** under the
  pre-existing heading on every single run rather than hidden: a finding listed
  there is fixed or dismissed on the Security tab, not on a commit whose diff
  never touched it.

  **No baseline, no delta.** A run whose walk-back found nothing (no run within
  five hops, artifacts expired, an event with no base commit at all), or whose
  baseline is unusable — unreadable directory, malformed manifest, or a
  baseline whose own scan lost an adapter's coverage — is gated strictly on the
  whole tree. The workflow says so with a `::notice::` and the gate with one
  stderr line naming what was wrong. It fails toward strictness in every
  direction and never toward silence.

  **One blind spot in the identity, inherent to the ruling.** Replacement
  *inside one file is invisible*: five findings in a file that share one
  identity are matched five-for-five, so a diff deleting all five and adding
  five fresh ones gates on nothing. What this gate promises is that the COUNT of
  a (tool, rule, path, message) did not increase. For lint-shaped adapters the
  message is rule-generic, so one `B603` deleted in a file excuses one `B603`
  added in the same file. It is the blind spot an author controls; a full-tree
  review, not this gate, is what catches it.

  **A RELOCATED finding is new at its new path** (#3273 cut 6B). The path is in
  the identity, so a verbatim extraction that carries a standing HIGH into
  another file reds the required `scan` (or `fork-scan`) check on that PR, even
  though the base carried the finding at the old path. #2309's move-aware pass,
  which paired such a finding with the base's unspent copy, was withdrawn: it
  let a deletion in one file excuse an addition in another, and nothing could
  tell that from a move. **There is no in-repo way through.** `# nosemgrep` is
  not one, because every CI route gates under `--security redteam`, which
  ignores in-source suppression comments. A Security-tab dismissal is not one,
  because the gate reads the run's own captures, not alerts. What remains is
  the owner's: branch protection on `main` does not enforce its required checks
  on admins, so the owner can merge the PR past the red check after reading
  the moved finding. The next PR is clean, because the merge's own captures (or
  main's next audit) carry the finding at its new path. The author's only other
  route is to fix the finding itself in the moved code, which is a behaviour
  change and belongs in its own PR, not in a verbatim extraction.

  **One residual to know about on `main`**: the tools image
  (`ghcr.io/…-tools:latest`) is unpinned, so an image that re-grades a semgrep
  rule from `warning` to `error` promotes every standing occurrence at once —
  severity is not part of the identity, so those are disclosed as pre-existing
  rather than counted, on every route. A scheduled strict full-tree lane that
  would count them is a follow-up.
  Supported release branches do not inherit that cost: their
  `scripts.tools_image.DEFAULT_IMAGE` is a GHCR manifest digest, and both
  readiness and scanner dispatch resolve that exact reference.
  After that gate reads the unchanged raw captures and manifest, the workflow
  runs `devtools/code_scanning_reports.py` in runner temporary storage. It
  keeps only the two named, note-level AI-usage rules from the exact supported
  `Semgrep OSS` driver in a separate JSON/Markdown inventory. A similar tool
  name, elevated severity, taxonomy relationship, or any metadata beyond the
  reviewed low-confidence inventory shape keeps the result in Security. The
  helper strictly decodes JSON, validates each complete capture offline against
  the fixed official SARIF 2.1.0 Draft 7 schema in `devtools/reference/`, and
  resolves localized result-message IDs through the rule or driver message
  strings before routing. All schema-defined property-bag carriers, taxa, and
  relationships are checked recursively. Shared document, run, tool, driver,
  and run-cache context is checked without traversing sibling results or
  rules. Metadata on an unreferenced shared cache can therefore keep every
  candidate in the run in Security; this conservative tradeoff avoids a
  partial SARIF reference resolver. Unsupported external, taxonomy,
  configuration-override, or indexed candidate references also remain in
  Security. ID-bearing nested `message`, `description`, and `label` objects
  remain there as unsupported references; only the root result message uses
  the rule/global message resolver. The conventional unbacked `%SRCROOT%` base
  used by current Semgrep captures remains eligible. Malformed captures and
  dangling root message IDs fail preparation before anything is published.
  The raw captures are retained as their own artifact, and the helper publishes
  the Security and inventory directories atomically so a preparation failure
  cannot appear as an empty successful analysis.
- **`meta.coverage` is the single home for what a run actually observed**:
  `adapters` (per-file disposition — `ok`/`empty`/`failed`, a findings count,
  and a `reason` when failed), `tools_ran`, `build_executing_tools`,
  `tool_policy_mode`, `tool_axis`, and `verdicts` all live under it. An
  adapter classified `failed` (0-byte output, unparseable, or no registered
  adapter) is excluded from `tools_ran`/`build_executing_tools` — it is no
  longer counted as having run. `verdicts.cut` records how many findings
  `--max-verify` dropped from the verify queue. `tool_policy_mode` reads
  `unknown` when no dispatch plan was found (distinct from `advisory`, a
  plan that enforced nothing). The terminal HTML report's header renders a
  coverage line (verified/unverified/tool-reported/cut counts plus gate
  policy) next to the grade badge, so a PASS can't hide low verification.
  `summary.gate_policy` (`confirmed_only`/`include_unverified`) is unchanged
  by this consolidation and stays under `summary`, not `coverage`.
- **Citations are hybrid**: tools emit CWE/OWASP/CVE natively (authoritative); agents assert;
  `synthesize` validates/enriches. Never emit a guessed citation (no CVE → no EPSS; unlisted
  CWE → kept but `verified:false`; missing SSVC inputs → omitted).
- **Normal driver tool coverage is checked before dispatch.** Readiness refuses
  missing Docker or the tools image by default; `--no-tools` is the explicit,
  report-disclosed choice to review without scanner evidence. Standalone
  `run_tools.py` instead skips when the image is unavailable and records missing
  coverage in its manifest when requested.
- **Offline scans have no network** (`--network none`); advisory/rules data is
  baked into the tools image (nightly rebuild, `docker-publish.yml` cron).
  Parse-only adapters never execute target code. roslyn-secguard executes
  target build logic inside the no-egress, no-secret, read-only-mount
  container — the report records it in `meta.coverage.build_executing_tools`.
  pip-audit/npm-audit run only under `run_tools.py --online`.
- **Every git call on the TARGET goes through `safe_git.probe`, and the target's
  own git drivers are suppressed, not obeyed (#1985/#2006/#2013).** The probe
  resolves a trusted git outside the target's outermost checkout, launches it
  with a fresh allowlisted environment, pins `core.fsmonitor=false` and an empty
  `core.hooksPath`, and preflights the effective repo-local config. A key that
  names a command the reviewed tree authored — `filter.*.clean/.process/.smudge`,
  `diff.external`, `diff.*.command/.textconv`, plus that filter driver's
  `required` flag — is EMPTIED with a `-c <key>=` override on every launch that
  follows, the override is proved effective by re-reading the config, and the
  keys are disclosed in `run-manifest.json` (`git_drivers_suppressed`), on one
  stderr line, and in the report (`meta.coverage.git_drivers_suppressed` plus a
  line beside the coverage line). Values are never printed: they are command
  lines the target wrote. `git lfs install --local` and `git-crypt init` are the
  concrete cases — both write `filter.*.clean` into `.git/config`, and #2006
  refused such a target outright, which made those projects unreviewable on
  every path that touches git. Refusal survives only where an override cannot be
  SHOWN effective (a subsection containing `=` is one such shape, because git
  cannot express the override token), and for repository shapes the probe cannot
  bound.
  **What suppression costs, measured:** a clean filter is what makes the index
  blob equal the worktree, so emptying it leaves git comparing raw worktree
  bytes against a filtered blob — *paths under a suppressed driver compare as
  modified: dirtiness for them is unknown.* It does
  NOT change what any reviewer read (agents read the worktree; the probe never
  checks anything out). That costs `target_dirty` and nothing the findings
  depend on, so the disclosure is the whole answer. (Until 5.5 a delta-scoped
  run was not certified under a suppressed driver, because that comparison chose
  its reviewed files; delta review is removed, #3736, and the
  `delta_scope_suppressed_git_drivers` key went with it.)
- **Tolerant by design**: `load_findings` and `enrich_citations` skip/log malformed input,
  never abort the run (a bad finding must not lose a real CRITICAL or skip the CI gate).
- **Fan-out resumes from artifacts, not an orchestrator's memory (P2 SP-A, #435,
  #444, #436).** `driver loop` owns pending-entry selection, bounded host launches,
  per-entry persistence and the ledger. `loop_batch` validates batch ownership and
  recovers interrupted work before another launch. A reviewer self-writes only when
  its host has both `self_write_delivery` and a proved artifact-write boundary;
  otherwise the entry returns JSON for the host to persist. Codex uses returned JSON.
  The runner's final text does not advance a phase until the driver's done predicate
  sees the required file on disk.
- **Write and read confinement follow proved host capabilities.** The installed
  Claude write hook keeps grants by entry ID and binds a reviewer through its dispatch
  marker (or the headless entry environment); a bound reviewer may write only its own
  `out_file`, never a sibling's. Its batch-wide union applies to the orchestrator, not
  to a bound reviewer. The Claude read hook similarly binds `Read`/`Grep`/`Glob` to
  the entry's declared scope. Kimi has its own read/write hook surface; Codex uses
  its read broker and returns findings for host persistence. `hosts.posture` uses
  probe evidence, not registry claims, to decide which controls a run can rely on.
- **Resume is a done-predicate, never a re-run-everything.** An entry is done iff its `out_file`
  exists AND parses as findings JSON (`group_runner.entry_is_done`) — missing, truncated, or
  corrupt is NOT done and is re-dispatched. `group_runner.pending_entries` is the exact resume set
  fan-out (re-)dispatches; status always comes from disk, never from what an agent claims to have
  done.
- **`meta.coverage.fan_out` is derived at synthesis, never trusted from a runner's return.**
  `synthesize` computes `{planned, executed, groups_complete, groups_partial}`
  (`group_runner.fan_out_coverage`) from the dispatch plan plus the findings files actually on
  disk, the same "classify/derive at synthesis" precedent as the rest of `meta.coverage`. This is
  the disclosure axis that makes a truncated run visible in the artifact instead of silently
  biased toward "no findings"; it only *produces* the signal — refuse-to-grade-on-divergence and
  panel reorder are SP-B policy, not SP-A.
- **One import mode, one module object per file (#3505, #3506).** `skill/scripts/` is the
  regular package `scripts` (the repo-root dev tools live in `devtools/`, #3504), reached with
  `skill/` on the path: every import is `from scripts import x` or `import scripts.x`. An entry
  script run by path (`python3 skill/scripts/driver.py ...`) runs `skill/scripts/_bootstrap.py`
  by its own `__file__` in its `if __name__ == "__main__":` block, before its first `scripts`
  import; that file drops `skill/scripts` from `sys.path` and puts `skill/` first, so no file
  can load under two names, and works under `python3 -P`. A devtools CLI runs
  `devtools/_skill_bootstrap.py`, which runs the same file. `tests/test_import_shape.py` keeps
  it that way: no other `sys.path` write, no import fallback, no bare import of a skill module,
  every entry script bootstraps, and the `noqa: E402` count only goes down; it also measures
  that a driver-shaped process and an installed copy of the skill load each file once.
  It is not a packaging artefact: `pyproject.toml` declares `py-modules = []`, so a build
  of this project ships no importable code at all — the skill directory and the tools image are
  the delivery vehicles, and `pip install -e ".[dev]"` is for the test and lint tooling.
- **One Dockerfile stage, and the split is 5.3's** (owner ruling 2026-09-27, #1772). Every
  toolchain the scanners need — Python, Ruby, Node, Go, the JDK, Rust, the .NET SDK — installs
  into the one `python:3.12-slim` stage, so an upstream break fails the whole build and no
  toolchain's layers survive it. Accepted for 5.2, because the base image is digest-pinned, the
  image is published publicly and rebuilt nightly, and `tools-image-health.yml` turns red if a
  break outlasts
  `MAX_AGE_DAYS: 3`. 5.3's brief: one stage per toolchain, still ONE published image, so a break
  in one toolchain cannot invalidate the others' layers.

## Running
Fresh session → `/panopticon` (`-f file`, `-d dir`, `-g <name>` one committed group, `--files`,
or whole repo — see `docs/PANOPTICON.md` "Modes" for the authoritative flag list; delta review,
`-c` and `--pr N`, was withdrawn in 5.4 (#3735) and its code removed in 5.5 (#3736): the flags are
still parsed, only to be refused by name). `--epss` enables EPSS lookups; `--fail-on high`
gates CI (keys off `summary.gate` in the JSON). Tool layer: build the image once (above);
normal runs require Docker and the tools image at readiness, or `--no-tools` to
skip the layer explicitly. `driver readiness` prints a read-only preflight.

### How old the image's advisory data is

Every advisory source a scan uses is frozen in the image at build time and read offline (#3798):
dependency-check's NVD database, Trivy's database, osv-scanner's offline databases, the RustSec
advisory database and ruby-advisory-db. The build records each one's date in
`/opt/panopticon/advisory-data.json` (`tools-image/advisory-data/record.py`, after the last data
layer): NVD's `nvd.api.last.modified`, Trivy's `UpdatedAt`, and a download time for the other
three. `run_tools` reads the file with one short launch of the image and writes it to the tools
manifest; the report shows it as `meta.coverage.advisory_data` and one line; and the readiness
phase reads it the same way to warn, before any agent is dispatched, when a source is older than
7 days (`advisory_data.STALE_AFTER_DAYS`) or has no readable date. A warning only: no gate and no
certification reads it. The file is text from an image, so the reader (`scripts/advisory_data.py`)
accepts only the recorder's exact timestamps and prints only dates it rebuilt.

- The published image is rebuilt daily from the daily NVD sync, so it is at most a day old.
- A local `docker build` is not: `ASSET_REFRESH` defaults to `local`, which keeps the Trivy, OSV,
  RustSec and Ruby layers cached, and `NVD_DATA_REF` is a pinned digest. An `ARG` default cannot be
  a date, so a local build refreshes only when it is told to:
  `docker build --build-arg ASSET_REFRESH="$(date -u +%F)" --build-arg
  NVD_DATA_REF=ghcr.io/panopticon-scanner/panopticon-tools-nvd:dc-<DEPENDENCY_CHECK_VERSION> -t
  panopticon-tools .` The record step prints the dates in the build output, and a scan on a stale
  image says so at its start.
- An image built before #3798 has no file: every source reads `unknown` and the run warns.

### Stable tools-image pins

The image reference is trusted branch policy, not target configuration.
`skill/scripts/tools_image.py` owns `DEFAULT_IMAGE`; `setup_preflight` and the
readiness phase inspect it, and `run_tools.py` resolves that same reference to
the immutable local image ID it records and dispatches. `panopticon.yml` is
target-authored grouping policy and deliberately has no image key. User-facing
setup docs describe main's moving tag and direct release users to the exact
pull command printed from the branch-owned default.

At a stable cut, replace main's `DEFAULT_IMAGE = LOCAL_NAME` with
`DEFAULT_IMAGE = REGISTRY_REPOSITORY + "@sha256:<manifest-digest>"` on the
release branch. A patch that does not alter the image keeps that digest. A
patch that does must build from the release branch, publish without moving
main's `:latest` or `:weekly` tags, and repin the new manifest digest in the
same backport PR. A digest-pinned readiness failure offers only the exact pull
or the disclosed `--no-tools` path; it does not offer a local rebuild.

### Comparing repeat runs
`python3 devtools/compare_runs.py A-report.json B-report.json [...] [--out cmp.json]` measures
reproducibility across repeat full reviews of one pinned commit (#3560). It refuses runs whose
version, OCRDb version, review type, layout fingerprint, profile or `meta.target_commit` differ,
and refuses any dirty run. A report with no recorded commit needs `--allow-unknown-commit`, and the
summary then opens with `COMMIT UNVERIFIED`. Agent findings match on file and category plus line
proximity (`--line-window`, default 5), and tool findings on their fingerprint. The module
docstring documents the key. It reports agreement, CRITICAL/HIGH consistency, score spread and
lost cells, and sets no thresholds. `--allow-different-layouts` (#3651) is the one opt-in for runs
whose layouts differ, which is what runs under different setup drafts are: the summary then opens
with `LAYOUTS DIFFER` and each run's fingerprint, and a dirty tree is accepted only for a run whose
report says its matrix is a working-tree file. Accepted is not verified: such a run is named under
`DIRTY TREE, FRESH MATRIX` and in `identity.dirty_excused`, `commit_verified` stays false, and the
`COMMIT UNVERIFIED` line stays.

### Measuring what a different matrix does
`python3 devtools/matrix_stability.py DRAFT-report.json [...] --baseline FROZEN-report.json [...]`
scores how much a review's results move when setup's draft does (#3651). The positional reports are
runs on one commit that each used its own draft; `--baseline` reports are repeat runs that all used
one frozen matrix, so they measure the review's own noise and the draft's effect is the difference.
`--baseline` takes every argument after it, so the draft reports come first.
For CRITICAL, HIGH and HIGH+ findings, gate-eligible and all active, it reports each group's
pairwise Jaccard similarity and found-by counts; then the gate, the letter and the health score;
each draft run against what most baseline runs found; and how far the drafts themselves differ
(group count, shared names, and the share of file pairs grouped together in both), with the
correlation between that and the findings' similarity. It reads finished reports and runs nothing.
**Its output is aggregates only** unless `--detail` is given: counts, ratios, hashes and run labels,
with no finding title, path, target name or commit, so the summary can be shared when the runs
cannot. It sets no thresholds.

### Scoring the draft-effect measurement
`python3 -I devtools/matrix_effect.py ROOT [--out effect.json] [--line-bucket 20]
[--dirt-is-state-folder]` scores the
#3729 measurement: a few repos, a few frozen setup drafts of each, and two or more full reviews
under each draft. `ROOT` is laid out `<repo>/<draft>/<run>/`. Each run folder holds the run's
report as exactly one file, `report.json` or a single `<tag>-report.json` (with any continuation
parts beside it), and the `panopticon.yml` it used. Folder names are plain labels and are the only
names printed.

- **What it compares.** A within pair is two runs of one draft, which is the review's own noise.
  A between pair is two runs of different drafts. For each it gives the Jaccard similarity of the
  HIGH+CRITICAL sets, how often the gate verdict differs, and the difference in health score,
  CRITICAL count and HIGH count. The headline is the between mean minus the within mean.
- **Two populations.** All active is every HIGH or CRITICAL finding in the report, less any
  marked rejected. Gate-eligible is the ones the gate and the health score count.
- **The gate-eligible rule is the gate's own** (`verdicts.counts_on_its_own`), read off the
  report: a confirmed evidence status (`tool_confirmed`, `advisor_confirmed` or
  `backup_scope_limited`), or any status but rejected when the run's `summary.gate_policy` is
  `include_unverified`; and never a finding its path took out of the gate (`gate.eligible: false`).
  This differs on purpose from `matrix_stability.py`, which reads the evidence status alone. The
  output's header states the rule.
- **Finding identity.** A tool finding is its `fingerprint`. An agent finding is its code, file
  and line bucket (`(line_start - 1) // 20` by default). The output prints the rule. The bucket's
  edges do not cancel out of the headline: a draft whose runs cite a finding one line further on,
  across an edge, scores as having found something else. Score again with another `--line-bucket`
  to see how much of a number is edges.
- **Missing, not scored.** A draft with fewer than 2 runs is listed as missing.
- **Refused, exit 2.** A report that is not JSON, does not match `report-schema.json` or lacks a
  field the scoring reads; a run folder with two report files; a continuation part that is the
  report itself, is listed twice, or does not hold the findings `meta.parts_findings` records for
  it; a report whose gate counted findings it does not hold (a positive count in
  `meta.coverage.tools_suppressed_gated`, which a redteam run writes); runs of one repo that
  differ in version, security mode, the gate's own security mode (`meta.gate_security_mode`),
  gate policy, `--fail-on` or profile, or a report that does not hold one of those fields at
  all; a draft whose runs used two matrices or name two commits; a `panopticon.yml` whose hash
  is not the report's `meta.matrix.config_sha256`; and an output that cannot be written, `--out`
  or stdout. A refusal names the run folder and the place in the schema, never the report's
  value. A folder whose name is not a plain label is refused by its level and position, and the
  name is not printed.
- **Symlinks.** A symlink at `ROOT` or beneath it is never followed: the last name of `ROOT`
  itself, a folder under it, a report, a part or a config that is one is refused. The folders
  above `ROOT` are not looked at; a link among them is followed as the system follows it.
- **Commits.** A draft's runs must name one commit. Two drafts may name two, because a
  measurement that commits each draft's config has one commit per draft; the output counts
  them. A report names its commit and holds no digest of the tree it reviewed, so the tool
  cannot check that two drafts' commits differ only in the config. The measurement's own setup
  has to guarantee that.
- **Dirty trees.** A report says that its tree was dirty (`meta.target_dirty`) and never what
  was dirty. A dirty run is refused, with two exceptions, both counted in the output. One: the
  report says its matrix is a working-tree file, so the uncommitted config is itself the dirt.
  Two: the operator passes `--dirt-is-state-folder`, which says the only dirt in every tree was
  panopticon's own state folder (a run writes it inside the tree it reviews). The tool cannot
  check that; it takes the operator's word, and both outputs say that it did.
- **Exit codes.** 0 scored, 2 refused, 3 an error of the tool's own.
- **Same matrix.** Two drafts that realise one matrix are counted as between and named. A second
  headline leaves those pairs out.

**Its output is aggregates only**: folder names, numbers, the four gate words and fixed text, on
stdout, in `--out` and on stderr. `--out` is written to a new file beside its destination and
moved into place, so a symlink there is replaced and not written through, and a failed or
interrupted write leaves the earlier file as it was. It imports nothing from `ROOT` and runs
nothing; `-I` also keeps the current directory and `PYTHONPATH` out of the import path. It imports
no sibling dev tool, so it starts under `-I`, which the tools that do import one do not (#3826).
It sets no thresholds.

### The Dockerfile PR build's disk
`docker-build-pr.yml` builds the tools image with `load: true`, so at the import the runner holds the
gha cache blobs, BuildKit's unpacked copy and the daemon's unpacked copy at once. Measured on the
#3562 runs, the two builds use about 19 GB. The current runner has a 145 GB root with about 88 GB
free, so the 2026-11-03/04 `no space left on device` failures most likely came from an older or
smaller runner image. The job's first step is insurance plus a visible margin: it removes
preinstalled toolchains the job never uses, printing each one's size (on the #3562 run: Android SDK
12 GB, .NET 5.8 GB, `.ghcup` 3.7 GB, hosted tool cache 5.3 GB, about 27 GB in all). `df -h /` lines
after each build show what is left: 91 GB on that run, against 65 GB without the step (#3441). The job
must not gain an action, a `setup-*` toolchain installer above all, without revisiting that list:
`tests/test_action_pins.py` pins the job's exact action set and the list. The step after the tools image prints
its `.Id` and RootFS diff IDs. Layers 26-37 rebuild on every run, so a change to the job's runner
setup is shown not to reach the image when its layers differ from the base only where a re-run of
the base differs from itself. The published image comes from `docker-publish.yml`, which pushes without loading.

### Test-only injection seams
Two module attributes exist so the unit suite can refuse a real launch, and neither may ever be
assigned outside `tests/`. `DEFAULT_RUNNER` (on each host-CLI launch seam —
`tests/conftest.py`'s `LAUNCH_SEAMS`, found by AST walk in `tests/test_host_launch_guard.py`) and
`skill/scripts/phases/readiness_checks.py`'s `DOCKER_RUNNER`, which the readiness phase resolves its
`docker version` / `docker image inspect` probes through. **Its production value is `None`**,
meaning "use `setup_preflight.DEFAULT_RUNNER`"; a non-`None` value left in shipped code would make the
readiness checkpoint answer "ok" off a fake without probing Docker at all — and that is the check
gating every paid dispatch. `tests/phases/test_readiness.py::test_the_docker_runner_seam_is_none_in_production`
asserts both halves (the shipped default, in a fresh interpreter, and that no module under
`skill/scripts/` or `devtools/` assigns it).

## Adding a new static-analysis tool

1. Create `skill/scripts/tools/<tool_name>.py` implementing `is_applicable()`, `invoke()`, and `parse()`.
2. Pick a finding-ID `prefix` no other adapter uses (legacy SARIF tools take
   theirs from `sarif_utils.PREFIX` — add an explicit entry, never rely on the
   `TL` fallback). `tests/tools/test_prefix_registry.py` fails on collisions.
3. Register it in `skill/scripts/tools/__init__.py` under `ADAPTERS`.
4. Add unit tests in `tests/tools/test_<tool_name>.py`.
5. If the tool needs installation, add it to `Dockerfile`.
6. Run `python3 -m pytest tests/tools/ tests/test_ingest_tools.py tests/test_run_tools_*.py -v`.

## Local scanner fixture suite

The `panopticon-fixtures` image contains vulnerable-by-design applications used to validate scanner adapters.

- Build: `docker build -f Dockerfile.fixtures -t panopticon-fixtures:latest .`
- Run tests: `python3 skill/scripts/run_fixture_tests.py`
- Force rebuild: `python3 skill/scripts/run_fixture_tests.py --rebuild`
- Tag snapshots: `docker tag panopticon-fixtures:latest panopticon-fixtures:YYYY-MM-DD`

Rebuild cadence: monthly, or whenever a new adapter is added — this LOCAL fixtures image, which no
schedule rebuilds for your checkout. The published `panopticon-tools` image is not on that cadence:
CI rebuilds and republishes it NIGHTLY (`.github/workflows/docker-publish.yml`, cron 06:00 UTC,
which also moves `:latest` and `:daily`), and `tools-image-health.yml` turns red once `:latest` goes
more than `MAX_AGE_DAYS: 3` without one. A local copy is as old as your last `docker pull`: adapter
CODE is mounted from the checkout at run time (never stale), but the scanner BINARIES and their
rule/advisory databases age with the image. The fixtures image pulls public fixtures at build time,
so test runs require no network.

### The containment lane

`.github/workflows/adapter-integration.yml` has two scheduled jobs. `integration` runs the whole
`tests/tools/` tree in the fixtures image under `PANOPTICON_REQUIRE_INTEGRATION=1`. `containment`
(#1655) runs one file — `tests/tools/test_hostile_csproj.py`, the only test that invokes an adapter
on a hostile project, executing `evil.csproj`'s MSBuild target with its live `curl` and its
marker-file write. That job adds two flags to the same `docker run`, and neither works without the
other: `-e PANOPTICON_CONTAINMENT_PROBE=1` is the opt-in, and `--network none` is what makes the
opt-in true. The probe does not trust the flag — before building it dials out, and if anything
answers it refuses and fails — so an accidentally networked lane fails closed. It is its own job
rather than a step in `integration` so that an adapter regression cannot hide a containment one.

The fixture it scans is baked into the fixtures image and `dotnet restore`d there (#1655):
`roslyn-secguard` refuses a C# target with no restore output, and a read-only mount with no network
cannot produce one at scan time. It is restored, never built — the hostile target is hooked
`BeforeTargets="Build"`, so it may only fire inside the no-egress container.

To run it by hand, reproduce the lane rather than setting the flag on your shell — the command
below is the job's `run:` line, with the two values the workflow keeps in its `env:` block written
out (`--user scanner` and `HOME=/home/scanner`: the fixtures image is built as root, so both lanes
run it as the user production scans run as, and assert `id -u` inside the container first —
ARC-2930403871, #1771). `Dockerfile.fixtures` is `FROM panopticon-tools:latest`,
so build or pull the tools image first (`docker build -t panopticon-tools:latest .`, or pull
`ghcr.io/<owner>/panopticon-tools:latest` and `docker tag` it).

```
docker build -f Dockerfile.fixtures -t panopticon-fixtures:latest .
docker run --rm \
  --network none \
  --user scanner \
  --cap-drop=ALL \
  --security-opt=no-new-privileges \
  -v "$PWD:/work:ro" -w /work \
  -e HOME=/home/scanner \
  -e FIXTURE_ROOT=/opt/panopticon-fixtures \
  -e PANOPTICON_REQUIRE_INTEGRATION=1 \
  -e PANOPTICON_CONTAINMENT_PROBE=1 \
  -e PYTHONDONTWRITEBYTECODE=1 \
  --entrypoint sh panopticon-fixtures:latest \
  -c "python3 -m pytest tests/tools/test_hostile_csproj.py -q -rs -p no:cacheprovider"
```

Drop nothing from it: without `PANOPTICON_REQUIRE_INTEGRATION=1` an unmet precondition *skips* where
the lane *fails*, and a hand run that disagrees with the lane is worse than no hand run. Reading a
red one: only `PANOPTICON_CONTAINMENT_PROBE is set but outbound egress is reachable` means the
containment control itself broke — every other failure means the probe never got to run (a missing
precondition, a fixture, the toolchain), so diagnose it as infrastructure before calling it a
containment regression.

## Pinned dependencies

Dependabot covers this repo's `pip` and `github-actions` dependencies. The families below sit outside it
and are maintained by `devtools/bump_pins.py <family> [--write]`. Families that write checksums
verify the publisher's HTTPS checksum against the downloaded artifact before editing a pin:

| Family | What it pins | Who bumps it |
|---|---|---|
| `rustup` | `Dockerfile`'s `ARG RUSTUP_VERSION` + its two init SHA256s | you, after `pin-freshness.yml` reports it (Mondays) |
| `trivy` | `Dockerfile`'s Trivy version + AMD64 and ARM64 archive SHA256s | you, after `pin-freshness.yml` reports it (Mondays) |
| `rust-toolchain` | `Dockerfile`'s `ARG RUST_TOOLCHAIN_VERSION` | you, after `pin-freshness.yml` reports it (Mondays) |
| `requirements` | the `--hash=sha256:` lines in `.github/requirements-gate.txt`, `requirements-fixtures.txt` and `requirements-tools.txt` | you, beside the version bump |
| `gems` | `Dockerfile`'s `ARG <GEM>_VERSION` + `ARG <GEM>_GEM_SHA256` pairs | you; nothing schedules it yet |

`pin-freshness.yml` also checks the egress sidecar's tinyproxy digest (`bump_pins.py tinyproxy`,
read-only). For each of its four families it runs `devtools/report_pin_bump.py <family>`, which
verifies the update with `bump_pins`' own checks and then keeps one open issue titled
`pin-freshness: <family> <pinned> -> <latest>` (#3420). The issue is edited when upstream moves
again, and closed once the pin catches up. The workflow opens no PR and pushes no branch: letting
Actions create PRs would also let workflows approve them, so that repository setting stays off.
Apply a reported bump by hand with `bump_pins.py <family> --write`, through the usual review.
Two reports are warnings rather than bumps: new checksums for the same version (a re-released
archive; verify it before applying), and a pin newer than upstream's latest (check whether the
release was yanked; `--write` would downgrade it).

### The monthly model-list sweep
Host model lists go stale as providers ship and retire models (#3563). `model-sweep.yml` runs
`devtools/report_model_sweep.py` on the 1st of each month. It keeps one issue,
`model-list sweep due: YYYY-MM`, listing every model table with its last-verified date, stalest
first, and every host's role -> model rows. It refreshes this month's issue on a re-dispatch,
leaves it alone once a human has closed it (it never reopens), and closes older sweep issues as
superseded. It calls no provider API and edits nothing. `python3 devtools/model_inventory.py
[--json]` prints the same inventory locally.

A table's date is a `models-verified` comment, exactly one line in the comment block directly
above the table (above a `hosts.<name>:` key in `skill/reference/model-profiles.yml`, or above
`KNOWN_MODELS` / `MODEL_ALIASES` in the runners):

    # models-verified: 2026-11-10 https://ai.google.dev/gemini-api/docs/models https://...

That is an ISO date and one or more `https://` URLs, nothing else on the line. A malformed or
doubled marker fails the inventory and the job, and so does a stray one that no table owns (above a
role key, or a blank line away from its table). A test requires a marker on every table. Temporary
exceptions live in `model_inventory.EXEMPT`, each naming the issue that decides it; a stale
exemption fails the same test (#3569). The set is currently empty after #3568 removed the
unregistered OpenRouter profile. The `_*_FALLBACK` dicts in `model_resolver.py` carry no marker:
they mirror the YAML under a parity pin. No age check fails a build. The job uses the runner
image's system `python3` and its python3-yaml: if an image drops PyYAML, the job fails naming it.

Codex has no `KNOWN_MODELS`. Its list is the installed CLI's catalog, which `codex_host` reads at
each launch, so a new Codex ID needs no table edit: `gpt-6.2-sol` and `gpt-6.2-astra` are named by
`PANOPTICON_MODEL_<ROLE>` and are no role's default (#3768). Only a change of default edits the
`codex` rows.

The gh plumbing both report scripts share (trusted gh, token-only environment, inert errors,
creator-filtered lookup that refuses a full page) is `devtools/issue_bot.py`. Each script keeps
its own command allowlist, and none may reopen an issue.

The `rustup` family pins only the bootstrap installer. The `rust-toolchain` family reads Rust's
stable channel manifest after checking its companion `.sha256` and requires both image Linux GNU
targets to be available. Changing the rustup installer does not upgrade Rust. Keep `CARGO_AUDIT_VERSION` explicit
as well. Its `cargo install --locked` uses the crate release's packaged `Cargo.lock`, so changing
the cargo-audit version is a deliberate dependency-graph refresh: check that release's lockfile and
build the image before accepting it. This is not a repository-owned hash closure.

Trivy is installed from its official release archives, outside the apt mirror's update policy.
Run `python3 devtools/bump_pins.py trivy` to check, then `python3 devtools/bump_pins.py trivy --write`
to update `TRIVY_VERSION` and both architecture SHA256s together. The command reads the official
release's `trivy_<version>_checksums.txt` over HTTPS and compares each entry with its downloaded
Linux archive. This checks publisher data against the bytes; it does not verify a release signature.
The Docker build checks the chosen archive's digest before extracting the `trivy` binary. Keep
ordinary distro apt packages unpinned so they continue to receive security updates.

The `gems` family also refuses to pin a release whose RUNTIME closure has grown past what the image
installs. The tools image installs each `.gem` with `--ignore-dependencies` (#1734), so the closure
is something this repo asserts rather than something RubyGems works out — and a release that
requires a new gem would carry a perfectly good digest and still be wrong to pin.

The two workflows that CONSUME the Dockerfile's dependency-check pins — `nvd-cache.yml` and
`docker-publish.yml` — read them with `python3 devtools/dockerfile_args.py read-arg <NAME>`,
which refuses a value that is not of its expected shape before it reaches an image tag or a
download (#1774).

### Regenerating the pinned dependency hashes

The three requirements files are what the repo's **privileged** builds install (#1641, #1734): the
`security-fork.yml` gate, which runs under `pull_request_target` and is reachable from a fork PR a
maintainer has opted in (below); the fixture image, which installs as root at image build; and the
tools image, which does the same and is then published publicly as the trust root of every scan.
All three use `--require-hashes`, so pip refuses any artifact whose sha256 is not written in the
file — which also means a version bump with stale digests fails the build rather than installing
something unpinned.

**Scanning a fork PR (#1900).** Two workflows, and which one speaks for a fork PR is the whole
design. `security.yml` (check name `scan`) runs on same-repo PRs only (plus main-only scheduled runs under their own names); on a
fork PR its job skips and says nothing. `security-fork.yml` (check name `fork-scan`) runs under
`pull_request_target` and is the fork PR's required check — the one to register in branch
protection.

Nothing scans a fork PR until you say so. From the moment it opens, `fork-scan` runs and **fails**:
a fork PR carries a real red check, never a skipped one, because a skipped check is what branch
protection counts as satisfied. Read the diff, then apply the `safe-to-scan` label — applying
*that label* is what starts the real scan, over the head you were looking at. Every new push to
the PR (and every reopen) revokes the label, so a force-push after your approval waits for you a
second time. `fork-scan` reports on the PR head because a `pull_request_target` run attaches its
checks to the PR head SHA.

Two consequences of "that label", which is a deliberately strict rule. **Applying any other label
to an already-scanned fork PR posts a fresh red `fork-scan`** over the earlier green; to clear it,
*remove* `safe-to-scan` and *add* it again, because GitHub does not fire a `labeled` event for a
label that is already present. The strictness buys the case it looks pedantic about: a looser rule
("any label, while `safe-to-scan` is standing") could green a head nobody reviewed, because the
gate reads the event payload — in the seconds between a push and the revoke finishing, the payload
still carries the label. And if the revoke ever *fails* rather than races, that window is not
seconds but indefinite: `unlabel` fails loudly on anything except a 404 (label already gone), but
it is **not a required check**, so a failed revoke shows up only in the Actions tab. Check there if
a fork PR is behaving oddly.

One caveat about the name. Branch protection matches a required check by name, and on the
`pull_request` route a fork PR runs its own workflow files — so a PR that *adds* a workflow with a
job named `fork-scan` can post a green check under that name. That is inherent to check names
rather than to this design, and it is why the outside-collaborator setting below is load-bearing:
the required `fork-scan` means what it says only while "require approval for all outside
collaborators" is on and the approving maintainer reads any workflow files the PR adds before
clicking *Approve and run*.

The fork path deliberately scans less than a main-branch run: no registry login, no `--deps` (so no
dependency scanner reading the PR's own lockfiles) and no SARIF upload, because under
`pull_request_target` the upload would be filed against `main`'s Security tab. The full set runs on
the nightly `main-audit` after the merge.

What the fork path does NOT scan less of is the delta. A fork PR is gated on exactly the same terms
as a same-repo one (#1790): `fork-scan` downloads the same base-commit `raw-scanner-captures`
artifact — from `security.yml`'s run on the base branch, which nothing in a fork can write — and
runs the same fetch step, with the same five-hop walk-back, and the same gate command. Both jobs
hold `actions: read` for that download and for nothing else. The fetch runs *between* the two
checkouts there, so the one step that carries a token runs before any fork-controlled content is on
disk, and `pull_request_target` is `branches: [main]`, so the sha it resolves is always a `main`
commit.

**Weekly strict security backstop.** `security.yml` also runs Mondays at 07:23 UTC
and accepts manual dispatch on `main`. These events use the distinct check name
`strict-full-tree`, even when a non-main dispatch skips; PR/push still uses `scan`
and the existing delta comparison. The full-tree verdict has no baseline: it
counts raw HIGH/CRITICAL findings regardless of GitHub dismissals or the
historical comparison, so accepted findings count too. That verdict is REPORTED,
not gating (owner, 2026-11-10): findings give a warning and a summary line, and
only a gate that could not evaluate the captures (incomplete required scanner
coverage, exit 2) fails the run. Existing fixture/golden scope exclusions and the
standard gate's suppression policy still apply.

Whatever the verdict, capture data with valid manifest and image provenance still
produces the `strict-security-snapshot` artifact and a job summary. The versioned
snapshot records the commit, actual local Docker image ID, coverage counts,
severity counts, and SHA-256 hashes of the gate's normalized finding identities;
it includes no finding messages or secret snippets. Image IDs disclose image
changes; the tools image remains unpinned. Duplicate identities retain counts.

Before checking out the target, the helper reads the latest completed **scheduled
main** run regardless of conclusion. It performs at most three read-only GitHub
requests, each bounded to 30 seconds and 8 MiB, and downloads only that run's
snapshot. First runs, expired/missing/corrupt snapshots and API failures report
comparison unavailable; they never invent an empty prior scan. Comparisons show
added/removed/regraded identities and count changes, with bounded summary lists.
Incomplete coverage on either side labels the comparison partial; removed
identities do not prove fixes. Reporting never changes the strict verdict. A
manual run does not replace scheduled history. A missing valid capture/image
identity leaves a summary explaining why no snapshot could be published.

**Post-merge zero-alert audit.** Nightly, on the `main-audit` route (#3292; until then every push to
`main` ran it), `security.yml` follows its actionable SARIF
upload with a read-only `devtools/code_scanning_audit.py` check. The check independently proves that
the Security upload and CodeQL's separate Python upload both finished for the exact current main
SHA, then reads every page of `state=open` code-scanning alerts without a severity or tool filter.
GitHub ingests a SARIF upload asynchronously, so each of those two proofs waits on the same
bound — six reads, ten seconds apart, so at most about a minute per wait — for the upload to
finish processing and for its analyses to appear; a Security upload still pending, or short of its
four analyses, is a stage rather than a verdict, and the failure at the bound names the tools it
did see against the four it expects (#2022). A `failed` upload, or a row whose identity is wrong,
fails at once.
Any open note, warning, or error fails. There is no alert-number baseline or allowlist: fixed and
dismissed findings pass because GitHub omits them from `state=open`, while a reopened or newly
fingerprinted alert is open again and fails.

`codeql.yml` runs nightly one hour earlier, so the two analyses normally share main's SHA. A merge
landing between the two runs leaves them at different SHAs, and the audit fails closed (main
moved); the next night retries, and dispatching `codeql.yml` and then `security.yml` with
`route: main-audit` re-runs it on demand. Its check name is `main-audit`, never `scan`: a dispatch
skipped on a branch must not post a green `scan` (#1900). The weekly `strict-full-tree` run is
unchanged, and its week-over-week history finds the previous strict run by its run title
(`Security Scan: strict-full-tree`), not merely as the newest scheduled run.

This is a post-merge detector, not universal pre-merge protection. The fork workflow intentionally
uploads no SARIF, so a fork warning/note may first turn the main audit red after merge; the raw
HIGH/CRITICAL gate remains the fork's pre-merge floor — applied, since #1790, to the findings the
fork PR adds to its base commit rather than to every finding in the tree. That division is the
point: **this audit is what speaks for the standing set on `main`**, which is why the pre-merge gate
on every route is free to stop failing over it. A pre-existing finding clears by being fixed, or by
being dismissed on the Security tab (GitHub omits a dismissed alert from `state=open`, so the audit
passes); it never clears by being ignored, and the gate prints it under the pre-existing heading on
every run so nobody has to remember it is there. For a read-only reproduction, take the singular
`sarif-id` output from the main Security upload and run:

```bash
GH_TOKEN="$(gh auth token)" python3 devtools/code_scanning_audit.py \
  --repository OWNER/REPOSITORY --server-url https://github.com \
  --ref refs/heads/main --sha FULL_40_HEX_MAIN_SHA --sarif-id SECURITY_UPLOAD_UUID
```

Treat a clean result as current only after all five analyses are complete and the script confirms
that main still points at the audited SHA. API failures, incomplete processing, malformed metadata,
pagination failures, and a moving main head fail closed rather than report zero.

One thing `security.yml` does **not** give you: a fork PR also raises `pull_request`, and on that
route GitHub runs the PR's *own* copy of the workflow file, with a read-only token and no secrets.
Nothing that file says binds a fork PR. What binds one is a required approving review, the required
`fork-scan` check above, and the repository setting "require approval for all outside
collaborators" — which, unlike `pull_request_target`, does cover the `pull_request` route and
holds the run as `action_required`.

The versions are the input and yours to choose; the digests are not. After changing a
`name==version` line (or adding a package), run:

```bash
python3 devtools/bump_pins.py requirements --write      # all four files
python3 devtools/bump_pins.py requirements --file .github/requirements-gate.txt --write
```

Dependabot proposes version bumps: the root `pip` entry sees `requirements.txt`,
`requirements-fixtures.txt`, `requirements-tools.txt`, and `pyproject.toml`; the `/.github` entry
sees the gate file. The root
entry groups routine Python version updates and filters proposals that would break the current
pinned tools graph: all version updates for `mcp`, `opentelemetry-*`, and `pydantic-core` (Pydantic
2.14.4 requires exactly pydantic-core 2.50.5); major updates for `peewee`, `boltons`, `protobuf`,
`pyjwt`, `wcmatch`, and `wrapt`; and major/minor updates for `click`, `jsonschema`,
`exceptiongroup`, `importlib-metadata`, `structlog`, and `tomli`. Semgrep 1.186.0 (whose
requirements are 1.183.0's plus `structlog~=26.1.0`, which 1.184.0 added)
constrains `boltons`, `exceptiongroup`, `pyjwt` (to its major line: `<3,>=2.15.0`, where 1.178.0 held it to 2.13.x),
`structlog` (`~=26.1.0`), `tomli` (`~=2.4.0`), and `wcmatch`; it also pins `mcp==1.29.0` and
`opentelemetry-api~=1.37.0`, so a security update for either cannot be taken until Semgrep moves
them (#3619; what the open advisories mean for a scan is assessed under "Advisories Semgrep's
pins hold open", below). Pinned OpenTelemetry packages constrain `importlib-metadata`,
`protobuf`, and `wrapt`. These filters match dependency names across the root entry, including the
same name in `pyproject.toml`; they are not specific to the tools file. Revisit them when upgrading
the scanner roots and other pinned parents together. They use `update-types`, so security updates
remain eligible, though a security fix that conflicts with this graph needs manual whole-graph
resolution.
The digests are still this script's job, and `--require-hashes` fails the build until they match.

It reads every artifact PyPI publishes for that release, keeps the ones a linux build may install
(the `any` wheels plus the linux `x86_64` and `aarch64` ones — `docker-publish.yml` builds the
images for both architectures, and an x86_64-only hash block fails `--require-hashes` on the arm64
leg alone), verifies each published digest against the downloaded wheel, and rewrites the hash
block. It refuses to write anything it could not verify, and
refuses a release that offers no installable wheel rather than letting pip fall back to building an
sdist. It needs the network, so it is an **operator** tool — the suite never runs it against the
live index (`tests/test_bump_pins.py` drives it off a canned PyPI document).

The differences between the files are deliberate:

- `.github/requirements-gate.txt` is installed with `--no-deps`, so it must list the COMPLETE
  closure (hence jsonschema's four runtime dependencies). A missing one fails loudly at import.
- `requirements.txt` (#3791) is Panopticon's own lockfile: the closure of `.[dev]` for linux and
  Python 3.11 to 3.14, without markers, which CI installs with `--require-hashes --no-deps` before
  `pip install --no-deps -e .`, and which the self-scan's offline osv-scanner audits. Resolve it
  with `uv pip compile pyproject.toml --extra dev --universal --python-version 3.11`, drop the
  Windows-only `colorama` and `actionlint-py` (an sdist only; the lint job installs it by its
  pyproject pin), and re-run `bump_pins.py requirements --file requirements.txt --write`.
  `tests/test_lockfile.py` fails when a declared requirement is unpinned or outside its specifier,
  and, in CI, when anything installed differs from it.
- `requirements-tools.txt` is also installed with `--no-deps`, and its closure is 92 packages, so
  it is not written by hand. Bandit's native SARIF formatter depends on `jschema-to-python` and
  `sarif-om`; both remain explicit in the closure because `--no-deps` will not install them. A normal
  `bump_pins.py requirements` refresh preserves every explicit pin. For a fresh dependency resolution,
  resolve the complete Semgrep, Bandit with `sarif` extra (to retain both formatter packages), and
  pip-audit roots together for Python 3.12 on both supported Linux architectures. Flat transitive
  pins must move together when upstream constraints change:
  valid hashes and a successful `--no-deps` install alone do not prove the graph is compatible.
  Update the corresponding Docker `ARG` pins when a scanner root changes. Resolve the closure with
  `uv pip compile --generate-hashes --python-version 3.12 --python-platform x86_64-unknown-linux-gnu`
  (and again for `aarch64-unknown-linux-gnu`; the two resolve to the same set today), then re-run
  `bump_pins.py requirements --file requirements-tools.txt --write` so the digests are ones this
  repo re-verified against downloaded artifacts. Build the tools image for both architectures;
  its install now runs `python3 -m pip check` to reject declared dependency conflicts, followed by
  the existing scanner smoke tests for real startup and output. Run the related Dockerfile,
  smoke-adapter, and bump-pins tests when changing this closure. Do NOT commit
  `uv pip compile --universal` output directly: it adds packages
  behind environment markers, and `rewrite_requirements` does not carry a marker through a rewrite,
  so a win32-only package would arrive as an unconditional pin the linux build cannot satisfy.
- `requirements-fixtures.txt` is installed without `--no-deps`, so pip resolves pytest's graph and
  `--require-hashes` turns a missing dependency into a loud install-time failure instead.

The tools image's Node closure is pinned the same way but by npm: `tools-image/node/package.json`
is the declared list and `tools-image/node/package-lock.json` the 131-package closure, regenerated
with `npm install --package-lock-only --ignore-scripts`. The image installs it with
`npm ci --ignore-scripts`, which fails rather than resolving anything if the two disagree.

`package.json` carries two `overrides`, and each keeps an advisory out of the closure (#3891):

- `minimatch`, held at one fixed release for every package that asks for any `minimatch`. Move it
  when an advisory names the held release.
- `flat-cache` 4.0.1, the release ESLint 10's own `file-entry-cache` already uses. The SARIF
  formatter depends on ESLint 8 and so nests a copy of it, whose `file-entry-cache` 6 asks for
  `flat-cache` 3, which needs `rimraf` 3 and through it `glob` 7. Nothing runs that nested ESLint:
  the formatter takes `eslint` from the CLI that loaded it (`require.main.require`), and the
  adapter does not use the formatter. The override removes `rimraf`, `glob` and six more packages
  from what the image installs. Drop it when the formatter no longer nests ESLint 8; a test fails
  then and says so.

`tests/test_workflow_allowlist.py` is the intentionally small structural check on GitHub Actions:
it YAML-parses every workflow, requires each `uses:` reference to carry a 40-hex commit SHA,
requires every job to inherit or declare `permissions:`, and confines `pull_request_target` to
`security-fork.yml`. The project does not interpret workflow `run:` shell in its Python test suite;
the actionlint/zizmor CI change is maintained separately from this test-only rule.

### Advisories Semgrep's pins hold open (#3762)

Semgrep pins three packages in the tools closure at versions with published advisories, and no
Semgrep release moves them yet (checked through 1.186.0). Assessed on 2026-11-24, at Semgrep
1.185.0, against the way the adapter runs it. **None is exploitable in a panopticon scan.** Seven
of the eight advisories are not reached at all. The eighth is reached, and the image build holds
the condition that keeps it harmless.

| Package (pin) | Advisory | What it needs | In our scan |
|---|---|---|---|
| mcp 1.29.0 | GHSA-qx49-fqc8-xw99 (high) | the SDK's OAuth **client** | not reached |
| mcp 1.29.0 | GHSA-5h93-6whr-6q8j | the SDK's HTTP **client** transports | not reached |
| mcp 1.29.0 | GHSA-rwrf-2pqf-9j8j | a **client** calling a server's tool | not reached |
| mcp 1.29.0 | GHSA-w4fh-qvv9-3v23 | an MCP **HTTP server** with bearer auth | not reached |
| mcp 1.29.0 | GHSA-84m7-p3x7-pcfv | an MCP **HTTP server**, stateful | not reached |
| opentelemetry-api 1.37.0 | GHSA-mf5v-w3w3-f6cg | parsing an untrusted `traceparent` | not reached |
| opentelemetry-api 1.37.0 | GHSA-xcq7-p3pf-p88h | parsing an untrusted `tracestate` | not reached |
| wcmatch 8.5.2 | GHSA-53pm-wgxf-c6qf | an untrusted name, a pattern with several `*` | reached; bounded by a build check |

**How the adapter runs Semgrep** (`tools/legacy_sarif.TOOL_CMD`, `run_tools.py`):

- `semgrep scan --config /opt/semgrep-rules --metrics=off --disable-version-check --jobs=3
  --x-ignore-semgrepignore-files --no-git-ignore --exclude=… --timeout=5 --timeout-threshold=3
  --max-target-bytes=1000000 --sarif /src`. Redteam adds `--disable-nosem`. A second pass over
  Dockerfile-like names uses a subset of the same rules.
- In a container with `--network none`, no `-e`, all capabilities dropped, the target mounted
  read-only and the working directory outside it. The image sets no `SEMGREP_*` or `OTEL_*`
  variable.
- `semgrep scan` without `--experimental` is handed to Semgrep's Python CLI
  (`Scan_subcommand.ml` raises `Pysemgrep.Fallback`), so these Python packages are loaded.

**mcp.** Semgrep imports the package when its CLI starts, and calls into it only from
`semgrep mcp`. Three advisories are in the SDK's client side, which no Semgrep code calls under
any command. The other two are in an MCP HTTP server, which only
`semgrep mcp --transport streamable-http` starts. The adapter runs `scan`, and the container has
no network.

**opentelemetry-api.** In a scan Semgrep calls the vulnerable parser in one place,
`telemetry.Telemetry.extract`. It runs only under `--trace`, which has no environment variable,
and it parses a `traceparent` built from `SEMGREP_TRACE_PARENT_TRACE_ID` and
`SEMGREP_TRACE_PARENT_SPAN_ID`. The adapter passes neither the flag nor any environment, and a
target cannot set either. The `tracestate` parser is never called there: the carrier holds no
`tracestate`.

**wcmatch.** This one is reached. For each rule, Semgrep matches every candidate file's path
against the rule's `paths.include` and `paths.exclude` with `wcmatch.glob.globmatch`
(`target_manager._globmatch`). The paths are the target's, so the input is the attacker's. The
patterns are ours: they come from the vendored rules, and a target cannot add a rule (the config
is explicit, and the working directory is not the target).

- The vendored rules at the pinned commit carry 111 distinct path patterns. None has more than
  two `*` in one path component. The advisory needs several: the cost is O(n^k) for k stars, and
  a name is at most 255 bytes.
- Measured with wcmatch 8.5.2, using Semgrep's own preprocessing and flags: 8,320 hostile paths
  at filesystem limits (255-byte names, 4,096-byte paths), built from each pattern's own text.
  The slowest match took 1.8 ms; none took 0.1 s.
- The same harness on the advisory's patterns: four stars, 1.7 s for one 255-byte name; five
  stars, 6.2 s at 150 bytes. So the pinned version is affected, and what bounds us is the shape
  of the patterns we ship.
- **The image build holds that shape.** `tools-image/semgrep/check_rule_paths.py` runs on the
  vendored tree, after the corrections, and fails the build when a rule has a `paths` pattern
  with more than two `*` in one path component (`**` counts as two). It fails closed: a rule file
  that does not parse, or a `paths` value that is not the shape Semgrep reads, fails the build
  too, and the message names the file. So a `SEMGREP_RULES_REF` bump cannot bring a slow pattern
  in unseen. If the build fails this way, do not raise the limit: correct or drop the rule
  through `tools-image/semgrep/corrections.json`, or wait for a Semgrep that admits wcmatch 11.2.
- Without the check, a pattern with four or more `*` in one component would let a target with
  crafted file names run the Semgrep pass into its 900 s timeout. The scanner is then recorded
  as missing and the run is not certified. It could not produce a wrong PASS.

**The `--exclude` patterns are a different matcher, and are not bounded here.** The run's exclude
globs reach Semgrep as `--exclude=` arguments (`legacy_sarif.with_semgrep_excludes`), and a
reviewed repository's own committed config can set them, so there the pattern and the file names
can both be the target's.

| Input to a matcher | Pattern from | Matched by | Bound |
|---|---|---|---|
| rule `paths.include` / `paths.exclude` | the vendored rules | wcmatch, in Semgrep's Python CLI | at most two `*` per path component, held by the image build |
| `--exclude=` on the command line | the fixed scanner list, virtualenv paths, the run's exclude globs | semgrep-core's own glob matcher (`libs/glob/Match.ml`: the glob compiled to a PCRE2 regex) | Semgrep's own `match_limit` (1,000,000) and `depth_limit` (10,000) on every regex |

- wcmatch is not involved: `target_manager.py` sends the `--exclude` patterns to semgrep-core
  (`TargetingConf.exclude`, over `rpc_call.get_targets`) and only reads back the skip reasons. So
  GHSA-53pm-wgxf-c6qf does not reach through them.
- PCRE2 backtracks on a many-star pattern too, but Semgrep caps each match (`Pcre2_.ml` sets the
  two limits on every regex it compiles). A match that hits the cap is logged and counts as no
  match: the file is **not** excluded and is scanned. It fails toward scanning.
- The cost of a capped match was not measured (Semgrep was not run). A target can already run
  the Semgrep pass into its timeout more cheaply, with files that hit the rule timeout, and the
  result is the same: the scanner is missing and the run is not certified.

**What was not determined.**

- Semgrep was not run. The dispatch to the Python CLI is read from Semgrep's source at tag
  `v1.185.0`; the `semgrep-core` binary in the wheel is assumed to be built from it.
- The match times were measured on macOS with CPython 3.14. The image is Linux with CPython
  3.12. The package files are identical (same hashes as the pinned wheel).
- The patterns were read from `semgrep/semgrep-rules` at `SEMGREP_RULES_REF`, not from a built
  image. The tree was rebuilt in a scratch directory the way the Dockerfile builds it (2,113
  rule files, 318 pattern uses), and the check passes on it. The five rule files
  `tools-image/semgrep` replaces carry no path pattern.
- Only the three packages named in #3762 were assessed, and only against the adapter's command.
  Anything that runs `semgrep mcp`, or `semgrep scan --trace`, from this image is outside it.

**Reassess when** the Semgrep pin moves, `SEMGREP_RULES_REF` moves, the adapter's Semgrep command
or container flags change, or a new advisory lands on one of the three packages.

**Retrying #3619.** The bumps become possible when a Semgrep release changes its requirements:
`mcp` to 1.30.0 or later, `opentelemetry-api` to a range that admits 1.45.2, and `wcmatch` to a
range that admits 11.2 (today `mcp==1.29.0`, `opentelemetry-api~=1.37.0`, `wcmatch~=8.3`). For
wcmatch, also watch for Semgrep dropping the Python matcher: its own comment says the filter is
duplicated in OCaml and is to be removed. To read a release's requirements:

```bash
curl -s https://pypi.org/pypi/semgrep/<version>/json \
  | python3 -c "import json,sys; print('\n'.join(r for r in json.load(sys.stdin)['info']['requires_dist'] if r.startswith(('mcp', 'opentelemetry-api', 'wcmatch'))))"
```

## Versioning
Scheme: a **minor** bump (2.x.0) per release round; **major** (x.0.0) reserved for breaking
changes to the report schema, CLI, or grade contract. The version is set in one place,
`skill/scripts/_version.py` (`__version__`): `synth.report.build_report`'s `meta.version` and
`evidence.write_verify_queue`'s payload `version` read it. A bump edits that file and the three
places that state the same value by hand, which `tests/test_version.py` holds to it:
`pyproject.toml`, the "Current version" line above, and `SKILL.md`'s `metadata.version`.
The same test wants a CHANGELOG section for the version: rename `## Unreleased` to
`## <version> — <title>`, leave an empty `## Unreleased` above it, and add the entry to the
History list below.

One exception, by owner ruling (2026-11-17): 5.4.0 is a minor release that withdraws delta
review (`--pr`, `--changes`, `--base`, `--gate-scope`, `--diff-context`; #3735), a breaking
CLI change. The mode had never been calibrated or stress-tested, so it was withdrawn where it
was found instead of waiting for a major. The rule above stands for everything else.

History:
- **5.4.0** (current) — verdict integrity and the whole-repository audit. A reviewer's
  verdict binds only to its own cell's findings, and no cell can make a run read better by
  what it adds (#3707, #3727, #3731, #3732). Delta review is withdrawn (#3735). Setup
  proposes the matrix once and a committed matrix is what a repeatable run needs (#3651).
  Model fallback ladders are disclosed per run (#3582). The release was held to a five-gate
  review: security, correctness, robustness, evidence, contract.
- **5.3.0** — red-team hardening and the armor audit. 191 pull requests, 119
  issues. Every MEDIUM and LOW from the 5.2 red-team triage is fixed or measured below its
  rating. First contact becomes the single trust check on `.panopticon/`. The #3173 audit
  retires armor that only guarded our own code or duplicated a stronger layer, and CI drops
  its self-lint for actionlint and zizmor (#3264). Google Antigravity (`agy`) is a 5/5 host
  (#3493), and the Gemini CLI returns as one (#3494). A full review at a non-default group
  size now reports its letter as provisional (#1495).
- **5.2.1** — security patch (GHSA-wjpr-jxg9-rmwh): a headless run's guard
  settings file is built fresh instead of merged from disk, and `driver setup --reset`
  clears setup's copy. No other change from 5.2.0.
- **5.2.0** — host expansion and hardening. 653 pull requests, 1,223 issues:
  the release where Panopticon runs on more than one host and each host's safety claims
  are proven by probe rather than declared. Claude, Codex and Kimi are first-class hosts
  behind a verified capability registry (#1344); Gemini stays registered but not
  selectable (#1621) and `--host generic` remains the acknowledged, unenforced fallback.
  `driver loop` puts the orchestrator on rails (#1615). Each headless entry reads only
  its own bounded scope (#3219), a review cell writes only its own out_file under a
  real-CLI write canary (#3218), and an all-exhausted run no longer reports success
  (#3220). Grouping becomes a designed engine (#1505) under a root `panopticon.yml`.
  Self-scan remediation ran through run 14, then a six-run red-team corpus plus two
  confirmation reruns: every HIGH was fixed before the cut or verified below HIGH. The
  review-quality theme moved to 5.3.
- **5.1.0** — measurement. 231 commits, 37 issues: the release where the
  scanner's own numbers became worth reading. The grade moves from a max-severity
  rollup that SATURATED (ten Ds and one F across eleven runs — it could not tell
  any two codebases apart) to a bounded health index that discriminates (#1473,
  #1456, #1146); `meta.cost.tokens` goes from usually-null to collected
  automatically, with a window bounded at both ends so a run's ledger reproduces
  after the fact (#1450, #1453, #1494). Grouping becomes controllable rather than
  implicit: `--max-per-group` is exposed and defaulted to 48 after a measured cap
  series (#1462, #1488), subgroups roll up to their parent in the report (#1305),
  and a chunk states its parentage instead of having it inferred from its name
  (#1480). Per-run folders (#1130) and X0X catalog-gap emission (#1132) land as
  planned; tool-aware review ships as a SEC-cell PoC (#1307) with the full
  treatment deferred to 5.2 (#1131). The tool axis is repaired end to end —
  dependency-check no longer certifies off a build file alone (#1474), a tool
  verdict is keyed to its dispatched cell rather than an echoed id (#1475), and
  the void gosec axes were re-measured rather than caveated (#1477).
  The remaining 136 fixes are self-scan remediation from runs 6-10 plus the
  calibration apparatus that made five targets measurable — including two
  pre-registered predictions, one of which failed and was recorded as failed.
- **5.0.1** — honest instrumentation. The first 5.0 point release,
  clearing the residuals from the BursarBuddy calibration and the 5.0 PR sweep.
  `meta.cost` now enumerates every driver dispatch class (#1030); the verify
  backup re-reads only its scoped files and the tool-advisor runs lighter, the
  biggest cost lever at zero coverage loss (#1029); tool coverage certifies
  against the runner's deterministic adapter manifest, not the scout's advisory
  list (#1031, #984); a nightly image keep-alive + freshness heartbeat (#1032);
  the clean-tree tamper guard reads `git status -z` and checks both rename
  endpoints (#1033); OCRDb-consumer hardening incl. a corrupt-bundle exit code,
  a `ZZZ-X0X` domainless sentinel, and the `{criteria}` advisor lens (#1034,
  #1035); `model_resolver` becomes the single owner of the claude role→model map
  (#1036); an explicit CRITICAL-vs-HIGH severity bar (#1038); and an
  `x0x-report-schema.json` for the Panopticon→OCRDb candidate-pool loop (schema
  only, emission is 5.1).
- **5.0.0** — the matrix flagship. The review pipeline is now a
  single resumable driver (`skill/scripts/driver.py`, subcommands
  `setup`/`run`/`next`) that the host drives through a status protocol:
  discovery → coverage (per-group scout + surface-gated universal floor) →
  tools → review → verify (primary + backup + per-finding tool advisors) →
  synthesize → validate. This is the 5.0.0 sequence; the current driver puts
  readiness first. The legacy orchestrator is retired (P6 collapse).
  Highlights: driver-path integrity controls wired (`dispatch-plan-driver.json`
  reconcile + `out-file-hashes.json` content snapshot, #1024); tool findings
  routed through the verify phase to reach `tool_confirmed` (#5.0-03); the
  universal floor `{COD,DAT,TST,ARC}` is gated per group on observable surface
  signals so surfaceless groups don't manufacture noise (#1025); hostile-target
  path confinement, status-protocol crash hardening, and delta/`--pr` gate
  correctness across the #1014-1027 series. Validated end-to-end against the
  BursarBuddy answer-key corpus (recall 8/11, precision 1.0, perfect decoy
  discrimination, all controls firing on a real hostile target).
- **4.3.2** — the 4.x freeze closer (5.x roadmap combined review,
  adopted 2026-08-10): `meta.cost` dispatch ledger — `{phase, role, model,
  count}` rows derived from scout profiles, the dispatch-plan union, and the
  verify queue, plus a `tokens` slot (null until a host exposes usage).
  Additive and typed in report-schema. This is the before-picture every 5.0
  economics exit criterion measures against; run-4 (2026-08-15, untouched
  4.3.x) records baseline #1. **Ledger fix (2026-08-14, surfaced BY run-4's
  self-scan):** `dispatch.build_plan` stamped `security_mode` on `lens_sweep`
  entries but omitted it from `panel_review` entries, so `plan_contract`
  flagged every plan with a panel as invalid and synthesize excluded it from
  cost derivation — silently dropping ALL fan-out rows (`panel_review` +
  `lens_sweep`) from `meta.cost` on every run. Corrected so the ledger counts
  the full fan-out. Freeze audit note: the roadmap review's three
  "run-3 confirmed HIGH" freeze items were all already resolved on main
  (README --mode/--target syntax gone, FindSecBugs jar SHA-256-pinned per
  #539, #513 CI posture ruled intentional in security.yml) — the freeze
  reduced to this ledger. 4.x is now CLOSED to features; 5.x sequencing:
  5.0 = driver state machine + verify-phase redesign + OCRDb identity spine
  (feature-flagged by bundle presence), 5.1 = trends + panel evolution +
  trust chain + incremental runs + panel collapsing, 5.2 = reach.
  **OCRDb prerequisite met (2026-08-11):** the identity-spine catalog
  shipped as OCRDb v0.2.0 (7 domains, 357 single-homed codes, tagged +
  released), with Gate A assignment-stability recorded. The
  4.x-freeze → OCRDb → 5.x work order now clears 5.x to begin (Track 1
  first); run-4 (2026-08-15) still records cost baseline #1 before any
  5.0 economics work merges.
- **4.3.1** — external-review point release (first outside audit,
  Gemini Pro 3.1, triaged claim-by-claim against the tree). Path-variant
  clustering: `evidence.norm_path` becomes the sole owner of finding-path
  normalization and `dedupe`/`cross_panel_corroboration`/
  `aggregate_tool_findings` key on it, so `./`-prefix or backslash dressing
  from one emitter can no longer split a cluster and cost a finding its
  reinforcement (#977). Delta discovery's changed-file diff gains
  `--find-renames` for rename-semantics parity with `diff_map.hunk_map`
  (#978). Un-loadable verdicts now count as a gate-relevant coverage gap in
  `certify`: a PASS with lost verdicts reads `INCONCLUSIVE` (#979).
- **4.3.0** — 4.x series wrap. Codex host support: `codex` host in
  model-profiles (gpt-5.6-luna/terra per role with reasoning-effort levels;
  the active profiles moved to gpt-6-luna/gpt-6.1-sol in #3563),
  `--emit-host-agents codex`, dispatch/model-resolver/orchestrator wiring +
  codex-runner tests; `meta.integrity.empty_dispatch_plans` joins the
  certification gate. Ships on top of the issue-clearing sprint (2026-08-09/10,
  404 open issues -> the 4 tech-debt epics): PR/branch delta review with loud-fail
  base anchors (#449), trustworthy cross-run reconcile identity + safety-first
  close gate (#914), fixture/tool noise precision (#946), verdict-loss and
  comment-injection hardening (#938/#953), write-guard absolute out_files
  (#935), plan-integrity re-verification + hash-bound acks + out-file content
  hashing (#493), coverage-honest HTML (#490), scout/reviewer scope contracts
  (#431/#441), doc-severity policy (#487), config-declared gh account (#486),
  `--setup` readiness gate (#485), installed-flow coherence (#495).
- **4.2.0** — tool-policy enforcement: uniform read-only/return-JSON
  role contracts; `--emit-host-agents` generates registered enforcement shells
  (claude/kimi dialects) from the host-neutral templates; per-role `enforced`
  plan entries dispatched via `subagent_type`; `meta.coverage.tool_policy_mode`
  (enforced/advisory/mixed/unknown) in the audit artifact; clean-tree check in the
  validate step. SEC-101 remediation.
- **4.1.0** — Claude Code port: all reviewer dispatch moves to
  deterministic rendered prompts (dispatch plan entries carry `prompt`;
  `--render-advisor` renders verify-queue entries). Agent templates get
  host-neutral frontmatter (`tool_policy` as data; advisory-by-prompt on
  raw-prompt hosts). Host selection is explicit (`--host`) with fixed
  env fallback (`CLAUDECODE`; unknown → generic, model inherited). Claude
  model policy: scout/lens=haiku, panel=sonnet, advisor=opus. SKILL.md
  description is trigger-only; Host dispatch section maps the per-host
  mechanisms (research: `docs/superpowers/specs/2026-08-03-host-portability-research.md`).
- **4.0.0** — epistemics core: two-axis severity × evidence model.
  Severity is never mutated; evidence.status (tool_confirmed/advisor_confirmed/
  corroborated/needs_more_info/unverified/rejected) is the pipeline's verdict.
  Verification moved out of synthesize (kimi-CLI subprocess loop deleted) into an
  orchestrator-dispatched verify phase (`--emit-verify-queue` → advisor fan-out →
  `--verdicts-dir`). Citations demoted to audit metadata. Gate/grades key on
  confirmed evidence (default) with `--gate-unverified` opt-in. GROUP_RE fixed for
  3.0 filenames; effort_to_remediate/recommendations schema theater removed.
  Reinforced (tool+agent) findings gate as tool_confirmed; the legacy dedupe/corroboration confidence bumps are removed (confidence is never pipeline-mutated).

  **Update (P2, #446):** the line above no longer holds unmodified. A tool-sourced
  or reinforced finding with no advisor verdict is now `tool_reported`, not
  `tool_confirmed` — it takes an actual advisor CONFIRMED verdict to promote it.
  This closed the gap where an unverified tool HIGH (e.g. a Bandit B105 flagging
  a `gate-pass` CSS-class string as a "hardcoded password") could fail a build
  under `--fail-on low` on tool say-so alone. See "Key design decisions" above
  for the current posture; `--gate-unverified` is unchanged as the opt-in that
  restores every-non-rejected-finding-gates behavior.
- **3.0.0** — Kimi port: introduces architecture, database, and redteam panels;
  replaces the fixed 9-lens catalog with a flexible lens model; rewrites orchestration for the
  Kimi Code agent platform; major version bump reflecting breaking changes to the skill contract.
- **2.3.0** — cross-dogfood round from a 61-panel run against a real 3-repo estate. Four
  fixes: (1) **cross-panel corroboration** — `synthesize` now runs a distinct agent-vs-agent pass
  (`cross_panel_corroboration`, keyed on file + line-proximity across DISTINCT panels, not category)
  that populates the previously-always-empty `cross_panel.integration_findings` and annotates
  `corroborated`/`corroborated_by` + a confidence bump, without collapsing the distinct lenses;
  extends the round-3 tool+agent dead-branch to agent+agent. (2) **discovery** —
  `discovery.discover_repo_files` (os.walk + prune; originally `orchestrator.discover_repo_files`,
  the module was later extracted to `discovery.py`) excludes noise (`tmp`/venv/`__pycache__`/
  `*.egg-info`/caches), targets `.github/workflows` back in (dotdirs were silently skipped → CI
  surface invisible), and surfaces real test files (were dropped in favor of their `__pycache__`).
  (3+4) **panel-prompt hardening** — the dispatch template now forbids any side effect beyond the
  findings file (no GitHub writes / dispatches), forbids claiming an unperformed action
  (confabulation), and forbids materializing a discovered secret value (cite file:line + class).
  +26 tests (153 total). Findings that drove this: a panel confabulated an issue-filing it never
  did; another copied a live DSN into its findings JSON; 3 scouts independently hit the discovery
  gaps; the reinforcement engine never fired despite heavy cross-lens agreement.
- **2.2.1** — four self-scan rounds of residual fixes; grade **F→D→C→C→B** on our own code.
  Round-2 residuals: `dedupe` no longer collapses no-line same-category findings (silent-drop);
  `load_cwe_catalog` is tolerant of a missing/corrupt catalog (upholds "never abort a run");
  `ingest_dir` logs skipped non-SARIF JSON instead of dropping it silently + docstrings corrected;
  `run_tools` tests tightened to exact argv/timeout + image-missing/bad-returncode branches.
  Round-3 residuals: **fixed the tool+agent reinforce branch, which had been dead since 2.2.0** —
  it required a literal `source:"agent:"` token, but real panel findings carry no `source` field,
  so cross-source corroboration never fired in production (only in tests that injected a synthetic
  source). Now classified by `_is_tool_sourced` (not-`tool:` ⇒ agent), matching the convention in
  `validate_report`/`render_summary`. Plus test coverage for the `_is_test_path` bandit branch and
  `load_json_tolerant`'s prose-fallback + `load_findings` malformed-input branches.
  Round-4 residuals: guarded the `--groups` load (last unguarded main-path load → tolerant);
  per-group grade attribution falls back to file-membership when a finding's `_group` token names
  no group in this run (overall grade/gate were already correct — this was display-only);
  reinforcement now generalizes to same-category tool+agent pairs inside >2-member clusters (was
  silently skipped whenever a third finding shared the line); + `run_tools` stdout-persist assertion
  and `orchestrator.main()` coverage for `--group`/`--files`/`--repo-scan` (now `discovery.main()`,
  since the module was extracted to `discovery.py`). **138 tests (was 125).**

  **Note on the treadmill:** each ruthless self-scan clears the prior MEDIUMs and surfaces a fresh,
  narrower batch (CRITICAL→HIGH→broad-MEDIUM→coverage-MEDIUM). We stopped at B by decision: all known
  MEDIUM+ are fixed and the code/security surfaces are clean; the residual LOW/INFO are logged below.
  Chasing empirical A/B round-by-round against our own reviewer does not obviously terminate.
- **2.2.0** — accumulated bug-fix round from the self-review + an internal-app dogfood: repo-root
  clamp (CWE-22), docker-run timeout, catalog tolerance, SARIF path-normalization + per-result
  tolerance, cross-source reinforce (2-member tool+agent), citations hardening (case-insensitive
  ids, CWE-95, EPSS size-cap/UA), DoS guards, bandit noise floor, id-uniqueness + panel label,
  `--max-per-group` guard, docstrings, and test-coverage for the non-deterministic seams.
- **2.1.0** — bug-fix round: must-fixes surfaced by the build's review gates and the
  live real-tool smoke.
- **2.0.0** — static-analysis upgrade: standards citations (CWE/OWASP/SSVC/EPSS) + the Docker
  tool container.

### Known limitations that are still true
Two notes from the 2.x self-scans that later releases did not change, kept because a reader
would otherwise have to rediscover them:
- SARIF-derived paths are interpolated into the terminal markdown summary without escaping
  (`synth/render.py`; display-only, the path is never opened from there). The HTML report
  escapes them (`html_report.py`).
- `gosec` is invoked with `./...` against the `/src` mount and relies on the container cwd
  (`tools/legacy_sarif.py`).
Everything else the 2.x rounds listed here has either shipped (see the version history above) or
lives as an issue with its evidence attached; the round-by-round remediation notes for 2.2.x were
removed from this file in the 5.2 docs pass.

One limitation from 5.3 (#3294): a descendant that calls `setsid()` or `setpgid()` leaves the
process group `procgroup.kill_group` signals. It outlives a timeout or a Ctrl-C, and nothing
reports it. No host can be told to start one. Every role grants Glob/Grep/Read/Write only,
Claude and Kimi deny their shell tools on every launch, and Codex runs with `shell_tool`,
`unified_exec` and `shell_snapshot` off. So today only a vendor CLI's own helper process can
escape. `tests/test_no_exec_grant.py` fails on any grant that changes that, and names the sweep
designed in #3294 as what has to land with it. `test_procgroup.TestTheEscapeIsADocumentedLimit`
pins the escape itself as a strict xfail.

## Ideas not scheduled (a future minor, or major if breaking)
- SonarQube per-axis A–E ratings; ISO 25010 mapping; **SARIF export** of our own report;
  OWASP Risk Rating scoring.
- SARIF `taxa`/relationships CWE extraction (for CodeQL-style tools).
- On-load usage hint / `argument-hint` (surface flags/modes when the skill loads).

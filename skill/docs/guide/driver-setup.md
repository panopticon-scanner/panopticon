## Driver setup (5.2)

`driver setup [target]` runs the one-time bootstrap that proposes the capability matrix for the root
`panopticon.yml`, as a separate two-phase flow on the same status protocol as `driver run` (it never
runs during a review). Setup is where the token spend is front-loaded: the groups it proposes are
reused by every later run.
1. **scan** — scaffolds the `.gitignore` entries (the run-artifact directory and the draft),
   computes the **spine** (`setup-spine.json`: depth-2 tree, languages, manifests/frameworks, what
   the committed `panopticon.yml` and the Commons classifier already claim, the test trees, and the
   size arithmetic — cap, ceiling, code-file count), renders the setup-scan brief (the spine, the
   full-prose capability and layer catalogs, the profile surfaces), and emits a `scan`
   **checkpoint** naming the read-only `setup-scan` agent. That agent has a **registered enforcement
   shell** like every other dispatched role (#1737, `panopticon-setup-scan`, tools
   `Read, Grep, Glob`, no bound model — the session's own model runs it), and the entry's `enforced`
   flag is derived from this invocation's own capability evidence, exactly as a review run's entries
   are. On a host that cannot enforce, or a machine that has not run `--emit-host-agents`, the
   dispatch falls back to a shell-less one — and `driver setup` **refuses** it unless the operator
   passes `--allow-unenforced`, which is recorded in `.panopticon/setup-unenforced-ack.json`
   (`--reset` discards that acceptance). This is the same acknowledgement every other unenforced
   dispatch has required since #1519; the one agent that reads the whole untrusted tree used to be
   the exception. `driver loop --setup` runs it on rails: the scan entry goes through the runner
   under the same read guard as scout (`read_guard_hook.install`/`read_guard_hook.uninstall` around
   the dispatch, scope `dirs=[review root]` since a setup scan surveys the whole tree) — or, in
   session mode, is printed for you to run and `driver persist setup-scan --setup` to persist — the
   proposal lands at `.panopticon/setup-proposal.json`, ingest runs, and the loop stops at the one
   genuinely human step — reviewing `panopticon.yml.draft` — printing the report path and the
   promotion command. The proposal names a catalog capability (or alias, or `custom:<Name>`) per
   group with `match`, scoped `tests`, optional `layers` for a vertical over the cap, and a
   `profile` (purpose, surfaces, entry points, trust boundaries). Neither setup artifact satisfies a
   phase unless THIS run wrote it (#1841, `phases/setup._unbound_setup_artifact`): a
   `.panopticon/setup-complete.json` carrying another run's `run_id` — or none — and any setup
   artifact that is **git-tracked** in the target (a driver-written one never is) are ignored, named
   on stderr with the remedy that can work, and the phase runs again. Before this, a planted
   `setup-complete.json` satisfied both predicates and `driver setup` reported "setup complete" over
   a tree nothing had classified.
2. **ingest** — on re-invoke, the driver validates and assembles the proposal (aliases normalized to
   catalog names; deterministic affinity floors, or the profile's surfaces mapped to domains for
   `custom:` groups), writes it **one way** whatever order and spelling the agent returned it in
   (#3651: a `match:` list sorted and de-duplicated unless a glob negates; new groups in name
   order, except that two groups keep the proposal's order whenever some path could match a glob
   of each, because groups claim files first-match-wins; a custom name spelled two ways takes the
   spelling that sorts first; a `match:` glob respelled only when the glob compiler makes the same
   matcher of both spellings; a `tests:` glob never respelled, and a `tests:` list sorted only
   when its globs are all literal or all wildcards — none of this rests on which files exist
   today, because the draft is reused on later commits, and a proposal whose canonical form
   would move a file today is used as written and the report says so),
   then applies the **size policy** over the whole repo: layers under 6 files
   merge back into their parent, a vertical over the cap is split by its layers (the residual is
   `Core`), and over the ceiling the smallest layers collapse first — verticals are never merged.
   Unit tests ride each vertical's `tests`; the cross-cutting test trees form a `Tests` group last;
   docs/CI/build/config/deps form `Commons`. It additive-merges the result against any committed
   `panopticon.yml` (committed groups always win) and writes `panopticon.yml.draft` at the repo root
   plus `.panopticon/setup-report.md` / `setup-report.json` (what was proposed, kept, layered,
   collapsed, dropped and why) → `complete`. **Readiness runs on every setup**, not only on the
   vocab-absent fallback (#1603): it is taken here, after the scan has come back and before the
   report and the draft are written, on the host the setup was invoked for, and its rows are written
   into `setup-report.json` (`readiness` / `gaps` / `limitations`) with a `## Readiness` section in
   `setup-report.md` and a `readiness OK` / `readiness gaps: … (fix before running a review)` clause
   on the completion line. It never fails setup — `driver setup` is a disclosure surface, and the
   run-time readiness phase is the one that fails closed — so a gap is disclosed three ways rather
   than refusing the bootstrap whose own report says how to fix it.

**Sizes.** The cap (files per review group) and the ceiling (**code** review groups the repo
affords) resolve CLI > `settings:` in `panopticon.yml` > default: `--max-per-group N` /
`"max_per_group"` (default 48) and `--max-groups N` / `"max_groups"` (default
`max(4, 2 * ceil(code_files / cap))`). Both accept only positive integers and both are resolved
(CLI, else `settings:`) and pinned in `setup-manifest.json` at scan time, so the arithmetic the
agent planned against is what ingest applies even if the config changes in between. `driver run`
resolves `max_per_group` the same way at run time (CLI, else the committed `settings:`, clamped),
and the effective value is what the run manifest records. `max_verify` is a GATE key, not a size
knob — see the trust classes below. The ceiling budgets the leaves that hold **code** — committed
groups, verticals and layers. `Tests` and the Commons categories are formed by the engine after the
proposal, hold exactly the files the ceiling's own numerator subtracts, and are not counted against
it (#1506); they still appear in the leaf total and in the estimated cell count. A group that
outgrows the cap splits into exactly `ceil(files / cap)` dispatch chunks of near-equal size,
whatever its directory shape (#1503).

**What a target may set: the `settings:` trust classes.** `panopticon.yml` is authored by the
repository being reviewed, and it is read before any reviewer is dispatched, so each key under
`settings:` is worth exactly what its class says. **Grain** keys change how the review is cut and
are honoured when well-typed, but the two size knobs are clamped to a band — `max_per_group` to 8-48
and `max_groups` to 4-64 — so a committed value cannot collapse the matrix into one unreadable cell
or starve it to a handful; an out-of-band value is clamped to the nearest bound and disclosed, and a
value too large to be an integer setting at all (beyond 53 bits) is refused as out of range rather
than clamped. **Gate (ratchet)** keys — `security`, `fail_on`, `severity`, `tools`,
`max_verify` — change how the review judges, and are honoured only
when the value is at least as
strict as panopticon's own default: a repository may tighten its own review and may never loosen it,
so `security: redteam` is honoured and `tools: false` is refused. `fail_on` defaults to `critical`:
`high`, `medium` and `low` tighten it and are honoured without a word, and `fail_on: off` is a
loosening like any other, so it is refused and the gate stays at CRITICAL. That refusal is loud —
the terminal summary and the HTML report carry a `GATE-OFF REQUEST REFUSED` notice and
`meta.config.refused` records it — because only the operator's own `--fail-on off` may disable
the gate. Two of them are already at their
strictest by default, so any value that moves them is refused: `severity` (default `all` — every
severity is reported) and `max_verify` (default uncapped — every queued finding is verified); the
refusal says so. A value equal to the default is neither honoured nor refused — it is disclosed as a
no-op and leaves no opinion behind, so committing `security: standard` can never conflict with a run
already under way. **Operator-only** keys — `allow_unenforced`, the
host/base/pr/reset selectors and every per-invocation bound — are refused on sight: they belong to
the person running the review. The command line beats all three classes in both directions and is
never clamped. **Retired** keys — `gate_scope` and `diff_context`, which were settings of delta
review (removed in 5.5, #3736) — are in none of the three. They stay valid, so a committed config
that still spells one is not broken by it; each is ignored, whatever its value, and disclosed with
one notice: `ignored since 5.5: delta review was removed (#3736), and every audit is
whole-repository`. Nothing here changes posture — a refused line never refutes `tool_policy_enforced` —
but nothing is silent either: every refusal and clamp is printed at run start, recorded in
`run-manifest.json` (`config_requested` / `config_effective` / `config_refused` / `config_clamped` /
`config_disclosures`), published as `meta.config` in the report, and summarised on a
`**Target config:**` line of the terminal summary.

**Upgrading from 5.1.** The matrix schema is unchanged and a 5.1 proposal still validates (it moves
under `groups:` in the root config); re-running setup is optional and never overwrites a committed
`panopticon.yml`. What changes at run time without re-running setup: a wildcard `tests:` glob is
scoped to the vertical's own directories and files that name it (the files it no longer credits are
reported to stderr and in `scoped_tests_warnings`), leftover test-tree files sweep into a `Tests`
group, and a committed `Tests` / `Tests:*` suppresses that sweep. If the old, unscoped crediting was
intended, move the glob from `tests:` to `match:`. `version: 1` is mandatory in the root config: a
5.1 `groups.yml` moved over by hand is refused (by setup, by readiness and by every run) until that
line is added — `driver migrate-config` adds it for you.

Setup writes a **draft**: read `.panopticon/setup-report.md`, review `panopticon.yml.draft`, move it
to `panopticon.yml`, and commit it (setup never overwrites a committed file). **Commit it before you
compare runs.** Repeatable results are claimed for a committed matrix: the same panopticon version,
the same pinned repository and the same committed `panopticon.yml`. A freshly proposed matrix is
not repeatable (#3729): two setups on one commit can differ in how the files are grouped, in how
many groups there are and in the groups' names, not only in their order or spelling. A run over a
config that is not in the reviewed commit reports its matrix as FRESH (`meta.matrix.origin:
working_tree`, and `origin=working_tree (FRESH: ...)` on the report's `Matrix:` line), with whether
it is still setup's last draft. Once committed it reads `committed` (`origin=committed (reused:
...)`), and every later run on that commit shares one `matrix_fingerprint` (#3651, see Output).

Repeatable does not mean identical. The README gives the measured figures for 5.4.0 (seven runs on
each of 16 repositories, #3584): scanner findings are steady, and 46% of reviewer-agent findings
appear in only one run of seven.

**Upgrading from a `.panopticon/groups.yml` tree.** Nothing reads that file any more.
`python3 skill/scripts/driver.py migrate-config .` writes `panopticon.yml` from it (group order
preserved — `panels:`/`exclude:` are domain sets and come out sorted — and `version: 1` added);
commit the new file and delete the old one. A tree that still carries only the old file is refused
by setup, readiness and every run with the same remedy.

**Keeping the grouping current (#3967).** New files keep arriving after the matrix is committed,
and a file no group claims is reviewed in `Ungrouped_N`, without its group's context.
`python3 skill/scripts/driver.py config-check .` checks the committed config against the tree
without a run, a host or a model. It lists the files no group claims, each with a suggested
group and the reason (the group holding most of its directory's siblings, or of the nearest
ancestor directory's files; a tie, or a new top-level directory, gets none). A test file (one
the Tests sweep's own globs match) follows the sweep's rule instead: the group whose `match:`
shares the deepest directory with it, at least two levels, and again a tie gets none. It also
lists the
files taken out before grouping, by cause (`exclude_paths:` with the glob that took each one,
discovery's own prunes, fixture corpora), so a stray exclude shows. Group patterns that now
match nothing are reported as stale, and files the patterns of more than one group match are
listed too (the first group wins). Two causes are not applicable and are never listed: binary
files, because discovery has no binary filter, and untracked `.gitignore`d files, because git
leaves them out of its listing (`ls-files --cached --others --exclude-standard`), so they never
reach discovery. A tracked file that `.gitignore` matches is still listed, and a target that is
not a git checkout is walked. It exits 0 when nothing is
ungrouped or stale, 1 on drift and 2 on a config or usage error, so CI or a pre-commit hook can
run it; `--json` is the machine form.

`--update` goes through the ungrouped files one at a time: accept the suggestion, pick another
existing group (`g <name>`), skip, or quit. It shows the change as a diff and writes only after a
final `y`. `--auto-update` applies only the suggestions with a single clear winner, prints what
it assigned and what it left, and exits 1 while anything is left; `--dry-run` shows the diff and
writes nothing. Neither creates or renames a group or touches an existing pattern. Each appends
the exact path, or `dir/*` when every file directly in that directory belongs to the group, to
the group's `match:` list. A test file is always its exact path, in the group's `tests:` list,
which is added after the group's last line if it has none. The edit is made in the file's
text, so comments and order survive. A list it cannot append to that way (flow style, an alias)
is refused, and nothing is written. The result must validate like any committed config and move
only the files assigned.

A repo with no capability vocabulary falls back to a flat top-dir seed + a readiness gate and
completes without a checkpoint. `driver setup --reset` clears the setup artifacts (brief, spine,
proposal, draft, report, manifest) and starts over. It also rotates the top-level spend record
(#3647): `.panopticon/dispatch-ledger.jsonl` and `usage.json` move aside as
`dispatch-ledger.<run_id>.jsonl` and `usage.<run_id>.json`, named by the outgoing setup run's
id, so the next setup's usage counts its own launches only and the previous cycle's spend is
kept, not deleted. Rotation was chosen over scoping `usage.json` by run tag: a setup run has no
`runs/<tag>/` folder, and the ledger is the one source both files are read from. Both files of a
cycle get one tag, and a name already taken (even by a dangling link) moves the pair to a fresh one.
While a `driver loop --setup` is still running on the tree, reset leaves both in place and says so:
that loop's `--max-budget-usd` reads the ledger's total. A move that fails stops the reset before anything
else is removed and is the reset's error status, so the next cycle never counts the old spend.

**Glob semantics.** `match:`, `tests:` and `exclude_paths:` take gitignore-flavored globs: `*` and
`?` stay inside a path segment, `**` crosses segments, a pattern with no `/` matches the basename at
any depth, a leading `/` anchors to the repo root, a trailing `/` claims a directory and everything
under it (`docs/` == `docs/**`), and `!` re-excludes with last-match-wins in `match:`/`tests:` (a
committed `exclude_paths:` entry may not start with `!`; it is refused, not dropped). Character
classes (`*.[ch]`, `file[0-9].txt`) are **not** supported — write each spelling as its own glob, or
use `?` for a single character. A literal bracket is the one exception (#3644): fnmatch's escapes
`[[]` (a literal `[`) and `[]]` (a literal `]`) each match exactly one character, so a Next.js
route directory is `app/users/[[]id]/**`, which claims `app/users/[id]/...` and nothing else.
Any other `[` is a class. One in a setup proposal fails the proposal outright; one in a
committed `panopticon.yml` is reported to stderr, and what happens next depends on the field. In
`match:`/`tests:` it is a per-entry error that does not block a run: the pattern matches nothing,
loudly, instead of matching the wrong files (#1501). In `exclude_paths:` it refuses the run
outright — a pruning policy nobody could read must not read as "prune nothing". And ANY committed
schema error refuses a `driver setup` write, naming it and writing no draft: that verb is about to
propose a file over yours (#2229). A document nothing can read at all — unparseable, no
`version: 1`, a `.panopticon/groups.yml`-only tree — is an error to every reader of it; a refused
symlink at the config path is a disclosure every reader prints and a refusal on the setup path.

**What discovery hands the matrix.** On a git target the surface is `git ls-files --cached --others
--exclude-standard`, so the target's own `.gitignore` scopes the review (#500); a non-git target is
walked instead. Either way, build/dependency/cache directories are pruned by name
(`node_modules`, `.venv`, `__pycache__`, …), and a path that starts with a dot is surface only when
the shipped catalogs or the explicit dot-path policy name it — or name its config family, so a
`.golangci.toml` rides in beside the `.golangci.yml` the catalog spells. The `.eslint` family is
the one exception: only the seven spellings the catalog names ride in, so the generated
`.eslintcache` beside them does not (#2330). `.netrc`, `.pgpass`, and the `.drone` family are the
three exact catalog-free exceptions kept as code-shaped SEC inputs; #3338's SEC floor otherwise
classifies files by shape and does not widen the dot-path allowlist.
Named: `.github/`, `.circleci/`, `.buildkite/`, `.devcontainer/`, `.husky/` and the other claimed
dot-directories, plus root dot-files such as `.env*`, `.npmrc`, `.travis.yml` and
`.pre-commit-config.yaml`. `.git/` and generated tool state stay out, and so does a
dot-directory nested below the root.
A claimed dot-path a group does not match lands in `Ungrouped`, which is the signal that the matrix
has a gap — not that the file was skipped.

**Two ways to narrow scope in `panopticon.yml` — pick the right one.** A per-group
`exclude: [DOMAIN, …]` is a *domain* filter: it drops named review domains for that group, but **SEC
is non-excludable** (#1084) — `exclude: [SEC]` on a group is *overridden* so a target can't opt its
own code out of security review (the override is disclosed as `exclude_rejected` in that group's
`coverage-<group>.json` and printed loudly to stderr). To drop *paths* entirely — e.g. a
deliberately-vulnerable test-fixture corpus that redteam mode would otherwise keep in scope — use
the **top-level `exclude_paths:`** list of gitignore-flavored globs (sibling to `groups:`).
`exclude_paths` prunes matching files *before* grouping, so they land in **no** review cell —
**except SEC** (see below). It prunes *discovery* only — the tool scanners read the tree
themselves, and their own findings are dropped with `--tools-exclude GLOB`. Prefer it over an
`exclude:`-everything sink group:

```yaml
groups:
  Auth:
    match: ['src/auth/**']
exclude_paths:
  - tests/fixtures/**   # deliberately-vulnerable corpora: reviewed by SEC only
```

**`exclude_paths` cannot hide code from SEC (#1757, #3338).** Every code-shaped file your globs
match is **not** pruned from SEC. It is moved into one dedicated review group named
`exclude_paths_sec_carve_out` that reviews **SEC and nothing else**; every other domain still
honours your exclusion, and the file joins no other group. Classification uses file shape only:
explicit documentation and known assets remain pruned, even when a PNG is named `auth-token.png`,
while an unknown extension fails toward code. An extensionless doc must have an exact conventional
basename (`README`, `LICENSE`, `SECURITY`, …); ambiguous `INSTALL` and prefix-like executable names
such as `security-scan` are code, while `license-mit.txt` remains documentation. The floor exists
so that nobody's taste about scope can hide code from security review (the same reason
`exclude: [SEC]` on a code group is
overridden), so this is deliberate, and it is **disclosed** rather than silent: the carved globs,
paths and count appear in `groups.json`, on discovery's stderr line, and in the report's coverage
section as
`meta.coverage.exclude_paths_sec_carve_out`. A
narrowing scope flag narrows the carve-out with the rest of the run: `--scope-dir` keeps the carved
files under that directory, `--scope-file` and `--scope-group` carve nothing, so a `count: 0` there
means "nothing in this run's scope" rather than "nothing in the repository".

To drop a path from SEC too, the exclusion has to stop being yours to make: remove the files from
the repository, or run with `--security standard`, which prunes a recognised
deliberately-vulnerable fixture corpus at discovery — before `exclude_paths` is consulted at all.

**The scanner's own config is not reviewed (#3642).** A full-repo scan leaves the root config it
loaded out of every group, and discloses it under `excluded.scanner_config` in `groups.json` and on
the scan's stderr. That is one file (#3708): `panopticon.yml`, or `.panopticon.yml` when it is the
only one there. Where the root holds both names, `panopticon.yml` is the config and
`.panopticon.yml` is an ordinary file that is reviewed. Where neither was loaded (a symlink at
either name is refused), nothing is left out. The report names the file too, in
`meta.coverage.scanner_config_excluded`; it does not change health, the certification or the
coverage note. A nested `sub/panopticon.yml` is not the scanner's config and is reviewed as
usual. Naming it explicitly still reviews it. The
driver's flag is `--files panopticon.yml`; `discovery.py`, run directly, takes `--scope-files`, and
the driver refuses that spelling. Tool scans are unchanged.

**What these settings do to the health score's standing (#3548).** On a full review, a per-group
`exclude:` that removes a domain the run would otherwise have used makes the result provisional,
the same way a non-default `--max-per-group` does (#1495): the score is shown as provisional
with the reason, and in the JSON the letter moves to `provisional_grade`. Here "would otherwise
have used" means the committed
`panels:`, the universal floor as gated by the group's files, or the SEC floor. An `exclude:` that
removes nothing leaves the result certified. So does one that removes only a domain the scout asked
for, because the scout's choice can change from run to run; it is named in `coverage_note` instead.
`panels:` only adds review, and `exclude_paths:` is how vendored or generated code is left out, so
neither makes the result provisional: `exclude_paths:` is named in `coverage_note` with its file counts. Each
setting is recorded under `summary.health.basis.config_levers`.

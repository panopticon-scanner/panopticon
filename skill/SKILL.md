---
name: panopticon
description: Use when a whole codebase needs a comprehensive, heavyweight multi-agent audit -- discovery, scouting, parallel specialized reviewers, and a validated CI-gating report -- and not for a quick, routine, or default code review.
type: prompt
whenToUse: Use when a whole codebase needs a comprehensive, heavyweight multi-agent audit -- discovery, scouting, parallel specialized reviewers, and a validated CI-gating report -- and not for a quick, routine, or default code review.
arguments:
  - target
  - host
  - security
disableModelInvocation: false
license: MIT
metadata:
  version: "5.4.0"
---

# panopticon

Discovery → scout → fan-out → synthesis code review. Profiles a target, groups
files, dispatches specialized reviewers in parallel, and synthesizes a validated
CodeReviewReport with CI gating.

The full user guide, driver run-loop spec, output schema, and role contracts
are kept in [`docs/PANOPTICON.md`](docs/PANOPTICON.md) so this skill metadata
file stays focused on the host-facing contract.

## Required sub-skills

- `superpowers:writing-plans` — before repo/directory reviews with >15 files.
  Save the review plan to `.panopticon/runs/<tag>/plan.md` once a run has a tag, which
  `.panopticon/runs/latest` points at. Before then, keep it outside the target, in a
  file from `mktemp`, and put nothing under `.panopticon/`: first contact halts on a
  `.panopticon/` it did not create. Never save it to `docs/superpowers/`, which is not
  this review's artifact space. Use only its task breakdown: what to review, and in what
  order. Skip its TDD steps and commits, because a review changes no code, and skip its
  handoff, which waits on a user and must never block an autonomous run.
- `superpowers:subagent-driven-development` — for matrix-cell and advisor dispatch.
- `superpowers:verification-before-completion` — before returning the report.

## Dependencies

Two kinds, and `driver readiness` reports both.

**Python packages** — `pyyaml`, `defusedxml` and `jsonschema`, declared in
`pyproject.toml` and imported by the run itself (`pyyaml` by discovery,
`defusedxml` by the spotbugs adapter's report parse, `jsonschema` by the
completion path that validates the published report against its schema).
Golden capture also imports `defusedxml`, but that runs outside a review, not
in one. None of the three is optional, and each is absent in a different way:
a missing `pyyaml` takes discovery down with a traceback; a missing
`jsonschema` is fail-closed by design, so the run exits `artifact invalid`
*after* the whole review has been paid for; and a missing `defusedxml` fails
the spotbugs adapter's report parse — loudly, on every path, before a single
finding is read. There is no stdlib fallback, so the paths that never run the
readiness phase — the CI gate `skill/scripts/security_gate.py`, which imports
`ingest_tools`, and a resumed run whose `readiness.json` already recorded
`ready: true` — stop with an `ImportError` naming the package instead of
parsing an untrusted scanner report with the hardening silently gone. The
gating `dependencies` row of `driver readiness` names an absent runtime package
— `pyyaml`, `defusedxml` or `jsonschema` — with the `pip install` that fixes it,
and since #2369 it is reached for all three: no module on the driver's import
chain imports a third-party package at module level, so a thin install reads
the preflight row instead of a traceback out of `import scripts.driver`. Run
`driver readiness` before you run anything.

**The three `superpowers:*` sub-skills above** are the only other external
things this skill asks for. Panopticon does not ship them and does not install
them, and a missing one is a disclosure rather than a stop. The lookup is
read-only: `driver readiness` reports which of the three it found and where,
and nothing in this skill ever writes to the roots below.

Where hosts typically look:

| Host | Root |
| --- | --- |
| Claude Code | `~/.claude/plugins/…/superpowers/` |
| Codex | `~/.codex/skills/` |
| Kimi | `~/.kimi/skills/` |
| Other agents | `~/.agents/skills/` |

**A missing sub-skill is not a stop, and not a reason to go hunting through a
host's plugin tree.** Proceed with the built-in default, which is what the
driver does anyway:

- `superpowers:writing-plans` → write the plan yourself to the same place: a file from
  `mktemp` outside the target, moved to `.panopticon/runs/<tag>/plan.md` once a run has a tag.
- `superpowers:subagent-driven-development` → dispatch per cell through the
  driver: `driver loop` in headless mode, or the printed `dispatch` batch
  through `skill/workflows/dispatch.js` in session mode.
- `superpowers:verification-before-completion` → the `validate` phase IS the
  verification; never return a report from a run whose `validate` did not pass.

Disclose in the report which sub-skill was unavailable — the review is still
valid, but a reader has to know which of these paths it took.

## Installed-flow substitution

`skill/` in every command means **this skill's install directory** — literally
`skill/` inside the panopticon repo, or the absolute path you installed it to
elsewhere (e.g., `~/.<agent-config>/skills/panopticon/`). Run every command from the
**target repo root** regardless — `.panopticon/` artifacts and the write-guard
resolve against cwd; only the script path substitutes.

**When the installed skill and a `skill/` in the target are different copies** (for example,
`~/.claude/skills/panopticon` is a symlink into another checkout), the copy you run decides the
rules and prompts, and the target only supplies what is reviewed. Use the installed copy to review
a project, and the target's own `skill/` to test changes to panopticon itself.

## Quick reference

`driver` below is short for `python3 skill/scripts/driver.py`, so the first command is
`python3 skill/scripts/driver.py readiness`, with `skill/` substituted as above.

- `driver readiness [target] [run flags] [--json]` — run this FIRST. The preflight, and
  the only verb that writes nothing under the target and launches nothing (host CLIs are
  looked up with `which`, never started): one compact table — or `--json` for the object —
  covering the guide's path, which required sub-skills are installed and where, the
  committed matrix's group/code/test counts, any run left to resume, which host CLIs are
  on PATH, the Docker daemon and the `panopticon-tools` image, and the last run's measured
  host capabilities. Every failing row carries its remedy on its own line. Exit 0 when
  nothing gating fails and 1 otherwise, so a host can `driver readiness && driver loop`.
  The host it reports on is resolved exactly as `driver loop` resolves one (`--host`, else
  the run's manifest, else the default), so a bare invocation still checks a real host; its
  row is marked `→` and GATES when its binary is off PATH — `driver loop` would resolve that
  host to headless and have nothing to launch. `--json` says which rule picked it
  (`selected_from`). It takes the same flags as `driver loop`, so one argv serves both,
  and reports what that run would meet, changing nothing: the groups discovery will
  dispatch, a gate left `OFF`, stale enforcement shells, dependency auditors withheld
  without `--online`, and which copy of the skill is running. `--reset` is reported, not
  acted on. Whether the loop will stop for `--allow-unenforced` it cannot say: that needs
  one launch, on the first run.
- `driver setup [target] [--max-per-group N] [--max-groups N] [--allow-unenforced]` — one-time
  bootstrap; produces `panopticon.yml.draft` (repo root) + `.panopticon/setup-report.md` (read
  the report first). It dispatches one agent over the whole untrusted tree, so it probes this
  host and **refuses** when `tool_policy_enforced` is not proven. Two remedies, and the refusal
  names both: register this host's shells first with the `dispatch.py` registration command
  (see the guide — the fix), or pass `--allow-unenforced` to accept a shell-less classifier
  explicitly (the acceptance, recorded in `.panopticon/setup-unenforced-ack.json` and discarded
  once the shells are registered).
- `driver migrate-config [target]` — one-way move of a legacy `.panopticon/groups.yml` into the
  root `panopticon.yml`. Nothing reads the old path any more; commit the new file and delete
  the old one.
- `driver config-check [target] [--json] [--update | --auto-update [--dry-run]]` — offline,
  model-free check of the committed grouping against today's tree: files no group claims,
  files excluded before grouping (and why), stale group patterns, and files more than one group
  matches. Exit 0 clean, 1 drift, 2 a config or usage error. `--update` assigns ungrouped files
  to existing groups one at a time; `--auto-update` applies only clear single-winner
  suggestions. Both append narrow `match:` entries (a test file: its exact path in `tests:`)
  and keep the file's comments, or refuse.
- `driver loop [target] [driver run flags] [--mode {headless,session}] [--concurrency N]
  [--max-iterations N] [--max-budget-usd X] [--setup]` — the whole review on rails (the host
  contract); session mode prints `dispatch` and you `driver persist <id> --file <reply>` each
  return-persist reply, then re-run. `--mode` defaults to headless when the host has a headless
  runner and session when it does not (Claude, Codex and Kimi have headless runners) — `--mode headless`
  on a host without one is an error, not a silent downgrade.
- `driver loop [target] --host codex --mode headless` — Codex's first-class path through
  the same loop, with scoped read/search/list tools and every role returning JSON for the
  loop to persist. Register the Codex shells first (see the guide): Codex is enforced-only, so
  the loop refuses up front when a role's shell is missing, except under `--setup` (whose
  setup-scan entry has a legitimate shell-less shape -- and since #1737 that shape needs
  `--allow-unenforced`). Manual session mode
  cannot prove these controls. The shared review gate still requires `--allow-unenforced`
  when `artifact_write_guard` is unproven; obtain the operator's explicit acceptance before
  using it. Codex reports tokens but not cost or effective model identity: dollar budgets
  cannot bound its spend, so also set `--max-iterations` and `--entry-timeout` and narrow scope.
- `driver persist ENTRY_ID [--file PATH] [--setup] [target]` — persist one
  return-persist reply (session mode).
- **Delta review was withdrawn in 5.4 (#3735) and removed in 5.5 (#3736). Never pass `--pr`,
  `--changes` (`-c`), `--base`, `--gate-scope` or `--diff-context`**, to any verb: each is
  refused at the command line, exit 2, before anything runs. Do not run `discovery.py` or `synthesize.py` by hand with a
  diff either; they refuse too. A run folder started as a delta review is not resumed: `--reset`
  starts a whole-repository run. To review less than the whole repository, scope with `-f`, `-d`,
  `-g` or `--files`. If the user asks for a PR or diff review, say that panopticon does not do
  one, and offer a whole-repository review or a scoped one.
- **Show the run's `warnings` before you dispatch.** A status may carry a `warnings` list: for
  example, that the advisory data in the tools image is older than 7 days, so newer advisories
  will not be reported (#3798). Show each warning to the operator before you dispatch any agent.
  A warning does not stop the run: go on unless the operator stops it (they can refresh the
  image and re-run with `--reset`).
- **Session mode on Claude Code is templated, never ad hoc.** Dispatch the printed batch with the
  shipped workflow: `Workflow({scriptPath: "skill/workflows/dispatch.js", args: {checkpoint,
  entries}})`, `entries` being the request's entries reduced to `id, agent, enforced, model,
  effort, marker, prompt_file, delivery, out_file` (never the inline `prompt`; `agent` is required on an
  `enforced` entry — it names the shell that IS the enforcement, and the workflow refuses the batch
  when an enforced entry arrives without it, or when an unenforced one names a shell anyway —
  the loop sets `agent` to null on those). It runs one subagent per entry — inside its registered
  `panopticon-*` shell when the entry is `enforced`, on the entry's
  `model` otherwise — marker line first (the read guard binds through the workflow transcript
  layout) and `prompt_file` second (granted to the entry's read scope), and returns `persist`
  (reply text per return-persist id, for `driver persist <id>`), `self_wrote` and `missing` (a
  skipped or dead subagent, re-emitted by the next loop entry).
  Do not hand-dispatch entries with one-off Agent calls.
- `driver run [target] [flags]` — the single-step primitive `driver loop` calls; drive by hand
  only when debugging a phase.
- Key flags: `--host NAME`, `--security {standard,redteam}`,
  `--fail-on {critical,high,medium,low,off}` (default `critical`; `off` disables the gate and
  the report says so), `--severity {all,medium,high,critical}`,
  `--tools`, `--no-tools`, `--max-per-group N`, `--max-verify N`,
  `--allow-unenforced` (required to
  dispatch write-capable reviewers when the artifact-write boundary is unproven).
- CI gate key: `summary.gate` (`PASS` / `FAIL` / `OFF` / `INCONCLUSIVE`).

See [`docs/PANOPTICON.md`](docs/PANOPTICON.md) for the complete contract.

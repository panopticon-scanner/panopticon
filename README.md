# Panopticon

A standards-cited code-review skill for AI coding agents. Point it at a repository and it profiles the code, groups it, fans out specialised reviewer agents in parallel, sends every claim that clears a verification floor to an independent advisor, grounds what it can in real static-analysis tools, and writes one validated `CodeReviewReport` with a health score, a CI gate, and a citation for every finding.

It is free and open source (MIT) and it will stay that way.

![Report dashboard from Panopticon reviewing itself](docs/samples/run14-dashboard.png)

*The dashboard of a real run: Panopticon reviewing its own repository, security mode `redteam`, with the scanner image on. The full readout and a findings excerpt are in [`docs/samples/`](docs/samples/README.md).*

New here? Read [Getting started](docs/GETTING-STARTED.md) first: what it does, what a run costs, how to run one, in two pages.

## What it does

- **Discovery → scout → fan-out → verify → synthesis.** A committed `panopticon.yml` at the repo root says how the code is grouped; a cheap scout per group picks the review domains; one reviewer runs per (domain, group) cell; every finding that clears the verification floor then goes to an independent advisor that confirms, rejects, or asks for more, and findings below the floor are published as `unverified` and do not count toward health or the gate; synthesis dedupes, scores, and gates.
- **Standards-cited.** Findings are keyed to the ten domains of OCRDb, a fixed catalog of code-review finding codes that ships with the skill (security, correctness, architecture, testing, quality-maintainability, agentic-trust, data-and-persistence, production-readiness, accessibility, language-and-internationalization), and carry CWE, OWASP, SSVC and EPSS citations where they apply.
- **Tool-grounded when possible.** An optional Docker image runs Bandit, Semgrep, gitleaks, osv-scanner, Trivy, ESLint security, and language-specific SAST and dependency auditors (gosec, SpotBugs, Brakeman, bundler-audit, cargo-audit, dependency-check, a Roslyn analyzer; pip-audit and npm-audit only under `--online`). Tool findings go through the same verification as agent findings, and an unverified tool hit does not count toward health or the gate. The one deliberate exception is `--security redteam`, where a CRITICAL or secret-class hit in an excluded path still blocks.
- **Honest about coverage.** A report says whether its coverage is certified, which host controls were proven rather than assumed, what was excluded, and why. The CI gate reads `INCONCLUSIVE` rather than `PASS` when gate-relevant coverage did not complete.
- **Resumable.** `driver loop` is a checkpointed state machine. A run that hits a session limit or a crash resumes where it stopped.

## Supported agent platforms

The skill uses the open `SKILL.md` format. Hosts are listed in the order we recommend them.

- `claude` — Claude Code. First-class and the reference host: parallel fan-out through the Agent tool. It claims all five run-time controls and ships a probe for each, including confining its reviewer write-tool surface to the declared output file; tool policy closes the separate Bash path. A run re-measures them and prints what was actually proven on your machine.
- `kimi` — enforced headless runner (`driver loop --host kimi`); every reviewer runs in a registered, tool-restricted shell with read and write guards in a per-run home. Kimi claims the same five controls and measures them with its own probes.
- `agy` — Google Antigravity CLI (`driver loop --host agy`); enforced headless runner with registered shells, a per-run `--gemini_dir` (the operator's HOME, so agy reads its own sign-in), and wildcard `PreToolUse` read/write guard hook. Agy claims all five controls and measures them with its own probes.
- `gemini` — Google Gemini CLI (`driver loop --host gemini`); enforced headless runner (#3494, restoring the row #1621 had retired) with TOML Tier 5 `--admin-policy` role shells in `~/.gemini/cli-agents`, isolated per-run home (`GEMINI_CLI_HOME`), and wildcard `BeforeTool` read/write guard hook. Gemini claims all five controls and measures them with its own probes.
- `codex` — enforced headless runner (`driver loop --host codex`); scoped read tools and JSON-returning roles. Its live omission probe proves that reviewers have no selectable artifact-write route, while controller/CLI housekeeping remains confined to controller-selected runtime paths.
- `generic` — the sequential session-mode fallback for any host that reads `SKILL.md` and has no headless runner. Unenforced and disclosed as such.

The artifact-write boundary is the control worth understanding before you adopt: reviewer-controlled artifact writes must be impossible or confined to the declared output file. Panopticon measures this per host, refuses write-capable roles where the boundary is unproven unless you accept that explicitly, and prints the posture on every report. Current Claude/Kimi proof covers their write-tool surface. When tool policy is REFUTED and the operator passes `--allow-unenforced`, `unenforced-ack.json` records the remaining Bash-path gap. For that PROVEN-boundary case, with no flag or with tool policy UNKNOWN, no acknowledgement is written; the gap appears only in the `tool_policy_enforced` posture line. See [`docs/guide/host-capabilities.md`](docs/guide/host-capabilities.md).

## Installation

Everything runs from a checkout; there is no package to install. Python 3.11 or newer plus three libraries:

```bash
git clone https://github.com/panopticon-scanner/panopticon.git
cd panopticon
python3 -m pip install pyyaml defusedxml jsonschema
```

`driver` in the prose below means `python3 skill/scripts/driver.py`; every code block spells it out.

### Claude Code (recommended)

Symlink the skill into Claude's skills directory and register the enforcement shells once (re-run after template changes):

```bash
ln -s "$(pwd)/skill" ~/.claude/skills/panopticon
python3 skill/scripts/dispatch.py --emit-host-agents claude
```

Claude Code loads registered agents at session start, so open a fresh session after registering. Then either type `/panopticon` inside the repository you want reviewed, or drive the loop directly (see Quick start).

### The scanner image (optional, recommended)

The tool axis runs inside a Docker image named `panopticon-tools`. CI publishes it to GitHub Container Registry as a public package, so pulling it takes minutes and needs no login:

```bash
docker pull ghcr.io/panopticon-scanner/panopticon-tools:latest
docker tag ghcr.io/panopticon-scanner/panopticon-tools:latest panopticon-tools
```

`latest` moves with every push to `main` and a daily asset refresh. To pin what you reviewed with, pull by digest instead; the digest behind `latest` when this README was written was `sha256:b5250bf0723a5dd65b715e02e4d0f172764051ca466c44439b23df8de77be5ef`, and `docker image inspect` prints the one you have.
Those `:latest` commands are for `main`. A supported `release/*` branch names
its exact image digest in `skill/scripts/tools_image.py`'s `DEFAULT_IMAGE`;
`driver readiness` prints the matching pull command. Do not substitute main's
moving tag or retag a different image. A target's `panopticon.yml` cannot
override the branch-owned image reference.
CI attests every `panopticon-tools` image it publishes, so an operator who wants a provenance check
can run `gh attestation verify oci://<image ref> --repo panopticon-scanner/panopticon`; no run does
it for you.

If you would rather build than pull, the build compiles several scanners from pinned sources and can take over an hour. It builds from the same pinned sources and hashes CI builds from; the published image additionally carries a freshly pinned vulnerability-data layer, so pull it when you can:

```bash
docker build -t panopticon-tools .
```

The scanners run offline against advisory data frozen in the image when it was built (NVD, OSV, Trivy, RustSec, ruby-advisory-db), so a scan can only report an advisory that data already held. The report says how old each source was (`Advisory data: NVD 2026-11-23, OSV 2026-11-23, …`), and a run warns before it dispatches any agent when a source is older than 7 days or its date cannot be read. The published image is rebuilt daily, so pulling it again is the refresh. A local build reuses its cached data layers and the NVD data pinned in the `Dockerfile` unless told otherwise; to refresh one:

```bash
docker build --build-arg ASSET_REFRESH="$(date -u +%F)" \
  --build-arg NVD_DATA_REF="ghcr.io/panopticon-scanner/panopticon-tools-nvd:dc-$(sed -n 's/^ARG DEPENDENCY_CHECK_VERSION=//p' Dockerfile)" \
  -t panopticon-tools .
```

Without the image, `driver readiness` fails closed and says so; re-run with `--no-tools` to review agent-only. That choice is recorded in the report, so it is never silent.

### Kimi Code CLI

```bash
mkdir -p ~/.kimi/skills
ln -s "$(pwd)/skill" ~/.kimi/skills/panopticon
python3 skill/scripts/dispatch.py --emit-host-agents kimi   # --agents-dir only for a non-default agents directory
```

Invoke with `kimi /panopticon`, or `python3 skill/scripts/driver.py loop <target> --host kimi`. [`docs/guide/driver-run-loop.md`](docs/guide/driver-run-loop.md) describes Kimi's headless contract (per-run credential home, read and write guards, MCP disabled in that home).

### OpenAI Codex CLI

```bash
mkdir -p ~/.agents/skills
ln -s "$(pwd)/skill" ~/.agents/skills/panopticon
python3 skill/scripts/dispatch.py --emit-host-agents codex
```

Invoke with `$panopticon`, select it from `/skills`, or run `python3 skill/scripts/driver.py loop <target> --host codex`. Codex is enforced-only: every reviewer launches through the registered shell, and the loop refuses up front when a role's shell is missing, or when the shells are there and the tool-policy check is not proven (a Codex CLI whose tool surface it does not know).

### Any other SKILL.md host

Symlink `skill/` wherever the host looks for skills and run with `--host generic`. Reviews run sequentially in session mode and the report discloses that no run-time control was proven.

## Quick start

From the root of the repository you want reviewed, with the skill checkout at `skill/` (or the absolute path you installed it to):

```bash
python3 skill/scripts/driver.py readiness .     # preflight: deps, image, host, resumable run
python3 skill/scripts/driver.py setup .         # one-time: proposes panopticon.yml.draft
python3 skill/scripts/driver.py loop .          # the whole review, resumable
```

Read `.panopticon/setup-report.md`, rename the draft to `panopticon.yml`, commit it, and the loop runs the committed matrix.

**Commit the draft before you compare runs.** Repeatable results are claimed for a committed matrix: the same panopticon version, the same pinned repository and the same committed `panopticon.yml`. A freshly proposed matrix is not repeatable. Two `setup` runs on one commit can group the files differently and give the groups different names, and a review's results move with the matrix. Every report says which kind it ran under: `meta.matrix.origin` is `committed` or `working_tree`, and the `Matrix:` line of the terminal summary and the HTML header reads `origin=committed (reused: the config is in the reviewed commit, unmodified)` or `origin=working_tree (FRESH: the config is not in the reviewed commit; ...)`. A fresh matrix adds `comparable only with runs on the same fingerprint`.

**How repeatable, measured.** For 5.4.0 the same review was run seven times on each of 16 pinned repositories with a committed matrix (112 runs, #3584). Scanner findings are steady: 83% appear in at least 5 of the 7 runs. Reviewer-agent findings are not: 8% appear in all 7 runs and 46% in only one. At CRITICAL and HIGH the agents agree more: 25% of those findings appear in all 7 runs and 21% in only one. Severity moves too: the letter grade those reports still printed (it left the terminal and the HTML in 5.5) was the same in all 7 runs for 5 of the 16 repositories. Recall was measured against 48 known bugs in 13 of the repositories, matched by title. That is an upper bound, because a title match also credits a related finding in the same code: 38 were matched in at least 5 of 7 runs and 6 never, and on reading the findings at least 4 of the 38 are a related finding, not the known bug itself. Of the 29 whose severity is HIGH or CRITICAL, 22 were matched in at least 5 of 7 runs (the same 4 among them) and 17 were rated HIGH or above that often. Treat one run as a sample: a finding that matters to a decision is worth a second run, and a clean run is not proof of absence.

Scope a review instead of running the whole repository:

```bash
python3 skill/scripts/driver.py loop . -f src/auth.py        # one file plus its tests and neighbours
python3 skill/scripts/driver.py loop . -d src/payments       # one directory
python3 skill/scripts/driver.py loop . --files a.py b.py     # the files you name
```

**Panopticon is a whole-repository audit. Delta review was withdrawn in 5.4 and removed in 5.5.** `--pr`, `--changes` (`-c`), `--base`, `--gate-scope` and `--diff-context` are refused at the command line, by name, and a run folder that was started as a delta review is not resumed (`--reset` starts a whole-repository run). Reviewing a diff was never calibrated or stress-tested, and a wrong PASS on a pull request is the worst failure this tool can have (#3735, #3736).

Useful flags: `--security redteam` for the adversarial security posture, `--fail-on high` to tighten the gate (it fails on a confirmed CRITICAL by default; `--fail-on off` disables it, loudly), `--tools` or `--no-tools`, `--max-budget-usd` and `--max-iterations` to bound spend, `--max-verify N` to cap the verification queue (a run that cuts any finding from it is not certified). The full list is in [`docs/PANOPTICON.md`](docs/PANOPTICON.md), "Global flags".

## What a review costs

This is a multi-agent fan-out, so the first question is the right one. One measured data point, the run whose dashboard is above:

| Run 14 (2026-09-20) | |
|---|---|
| Target | this repository, 135 K lines of code |
| Mode | `--security redteam --tools`, Claude Code, default model profile: Opus domain-advisors, Sonnet panels, Haiku scouts and per-finding advisors |
| Matrix | 8 groups, 85 reviewer cells |
| Agent launches | 916 |
| Tokens | 481 M (430 M of them cache reads) |
| Cost reported by the host | about $633 |
| Wall clock | 24.5 h, of which roughly 9 h was waiting on session quota |
| Result | 1,124 findings kept (0 critical, 13 high), 1,079 of them confirmed; coverage certified |

That is the most expensive shape the tool has: adversarial mode, every tool, the largest model tier for verification, on a repository that is itself a scanner. Levers, in order of effect: scope (`-d`, `-f`, `--files`), `--security standard`, `--max-verify` (the run is then not certified when the cap cuts a finding), a smaller advisor tier in the host's model profile, and `--max-budget-usd` on `driver loop` as the hard stop. Every report carries its own ledger under `meta.cost`, so your second run can be budgeted from your first.

## What you get

- `.panopticon/<run-tag>-report.json` (split into parts when large) and `.panopticon/<run-tag>-report.json.html`, plus a markdown summary on the terminal. The report validates against `skill/reference/report-schema.json`.
- `summary.gate` for CI: `PASS`, `FAIL`, `INCONCLUSIVE` (coverage did not complete; treat as not certified), or `OFF` (only with `--fail-on off`; `summary.gate_disabled` says so). With no `--fail-on` the gate is `critical`.
- Cross-run reconcile: against the previous run's report, findings recur, close, arrive as new, or land in `ambiguous`, the fail-closed bucket a person has to adjudicate.
- Optional issue filing to GitHub from a finished report (`devtools/`), with severity, evidence and panel labels. GitHub is the only tracker supported.

The HTML report is a single file with no sibling assets. Attach it to a message, mail it, or drop it in a shared folder. It contains no telemetry; the only thing it fetches when opened is its web font from Google Fonts, and it renders correctly offline without it.

## Scope and non-goals

- One repository per run. Cross-repository roll-ups and estate views are out of scope for the skill.
- Filing goes to GitHub issues only. Other trackers are not planned.
- Periodic and on-demand review. Wiring the gate into a target repository's CI is possible (read `summary.gate` from the report, or call the synthesizer directly for its exit code) but the shipped workflows here scan this repository, not yours.
- No hosted service, no telemetry. Outbound calls are only the ones you ask for: your agent host; `--online`, which lets the dependency auditors reach their advisory endpoints through an allowlisting proxy; `synthesize --epss` for EPSS scores; GitHub, when you file issues from a finished report; and the image pulls. Everything else, the scanner containers included, runs with `--network none`.
- The reviewed tree is treated as hostile: it cannot select scanners, parsers, git hooks or filters, and reviewers read it under confinement. That is a design goal, not a claim of completeness.

## Repository layout

| Path | Purpose |
|------|---------|
| `skill/` | The installable skill surface — symlink THIS directory into your agent's skills dir |
| `skill/SKILL.md` | Skill entry point (frontmatter + quick reference) |
| `docs/GETTING-STARTED.md` | Two-page introduction: what it does, what it costs, how to run it |
| `docs/PANOPTICON.md` | The user guide's front matter (modes, global flags) and its table of contents |
| `docs/guide/` | One file per section of the guide: the driver run-loop spec, setup, output and schema contracts, host capabilities, evidence, security notes |
| `docs/samples/` | A real report's readout and screenshots |
| `skill/scripts/` | Runnable Python modules (driver, discovery, synthesizer, dispatch, tools) |
| `skill/agents/` | Custom agent definitions (`advisor`, `domain-advisor`, `domain-panel`, `scout`, `setup-scan`) |
| `skill/reference/` | Schemas, CWE catalog, security checklists, example group profiles |
| `devtools/` | Project maintenance, issue filing, and triage CLI scripts |
| `tests/` | pytest suite |
| `Dockerfile` | `panopticon-tools` scanner image |
| `Dockerfile.fixtures` | Test fixture image definition |
| `requirements-fixtures.txt` | Hash-pinned dependencies the fixture image installs (see DEVELOPMENT.md) |
| `requirements-tools.txt` | Hash-pinned closure the scanner image installs, `--require-hashes --no-deps` |
| `tools-image/node/` | `package.json` + `package-lock.json` the scanner image installs with `npm ci` |
| `tools-image/semgrep/` | Five checked local corrections and engine controls for the pinned Semgrep rules bundle, including exact JSON parser source boundaries |

## Development

See [DEVELOPMENT.md](DEVELOPMENT.md) for the architecture and the design decisions, [CONTRIBUTING.md](CONTRIBUTING.md) for the workflow, and [SECURITY.md](SECURITY.md) for reporting a vulnerability in the tool itself.

```bash
python3 -m pip install -e ".[dev]"      # test and lint dependencies only; the code runs from the checkout
python3 -m pytest tests/ -q
python3 -m ruff check skill/scripts/ tests/
```

Running the scanners locally, once the image exists:

```bash
python3 skill/scripts/run_tools.py --deps
```

## Maintenance

Panopticon has one maintainer. Design specs are drafted in a private companion repository; the as-built record that matters for using or changing the tool is public: `DEVELOPMENT.md`, `docs/`, and the issue tracker, where every self-scan finding is filed with its severity and evidence labels.

## License

[MIT](LICENSE)

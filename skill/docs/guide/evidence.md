## Evidence

Findings carry two independent axes: **severity** (impact if true — rewritten only by the two
disclosed caps below) and **evidence.status** (how hard the claim was verified):
- `tool_reported` — a static-analysis tool emitted it (or a tool+agent same-locus merge did); no
  advisor has checked it. NOT gate-eligible.
- `tool_confirmed` — a tool reported it and the claim was independently confirmed. Normally that
  is an advisor verdict. A first-party Cargo advisory is the bounded exception (#3593): ingest
  confirms an exact package/version match against both a sourceless workspace/path entry in
  Cargo.lock and one confined, in-tree member manifest publishable to crates.io (`publish` absent
  or true, or a registry list containing `crates-io`). The claim is therefore that this project's
  own version is affected, not that a third-party dependency is used. A Cargo advisory the proof
  refuses (a crate with `publish = false`, set or inherited from the workspace, say) goes to the
  advisor, who is granted the lock and the manifests that declare its package (#3747,
  `tool_evidence.identity_files`) and answers `needs_more_info` when nothing in scope shows the
  released version. npm follows the same rule
  (#3623): an exact match against the review root's own `package-lock.json` /
  `npm-shrinkwrap.json` (lockfile v2+; a nested or vendored lock is somebody else's root) entry
  outside `node_modules` -- the root, or a workspace / `file:` package npm linked (#3653: every
  link must name such an entry and carry no `version` or `integrity`, or the lock fails) -- whose in-tree
  `package.json` has the same name and version and is publishable. `private: true` is npm's
  `publish = false` (only the review root itself is exempt), and a `publishConfig.registry` other
  than the public one is private-only. Only osv-scanner and Trivy are classified, because they
  report the installed version; npm-audit's `vulnerable_versions` is a range, even when it
  happens to name a single version, so its advisories stay with the advisor. Python follows it
  too (#3623): an exact match, under PEP 503 names, against the review root's own `uv.lock`,
  `poetry.lock` or `pdm.lock` where every entry with that identity is a local-path package (a uv
  `editable` / `directory` / `virtual` source, a Poetry `directory` source, a PDM `path`) whose
  realpath is inside the review root and whose own `pyproject.toml` (`[project]`, else Poetry's
  `[tool.poetry]`) has the same name and a static version and is publishable. A `Private ::`
  classifier, `package-mode = false`, `[tool.uv] package = false`, `[tool.pdm] distribution = false`,
  dynamic classifiers and a uv `virtual` source are unpublishable, except for the review root
  itself. A dynamic version, another PEP 440-equal spelling of the same release (local or not) and
  a lock entry whose name is not a PEP 508 name fail closed. A lock (any ecosystem) must resolve to
  a file of the name the scanner reported. `Pipfile.lock` and `requirements.txt` carry no versioned
  local identity and stay with the advisor, and so does pip-audit, which audits an environment, not
  the lock. Go classifies nothing (#3623): a go.mod declares no version of its own module, so a
  main module, a go.work `use` module and a local `replace` target (whose version is the consumer's
  `require`, not the module's) stay with the advisor under every scanner. Maven and Gradle classify
  nothing (#3623): a gradle.lockfile lists only external modules, never the build's own projects,
  and nothing shows the pinned scanners report a sibling Maven reactor module, so every pom.xml and
  Gradle advisory stays with the advisor under every scanner. In every ecosystem, a finding that
  declares an ecosystem other than its lock's own (`Maven` at a `Cargo.lock`) stays with the
  advisor (#3760), and so does an osv-scanner finding that declares none: osv-scanner always sets
  it, and only Trivy and the audit adapters, which carry no ecosystem, are judged by the lock
  alone. Three guards hold for every lock (#3765): a lock or manifest SEEN changing while it is read
  grants nothing (this narrows a race with a writer and cannot remove it, so the checkout must not
  be written to during a run; each tool's row in `meta.coverage.adapters` then carries
  `advisory_manifest_changed_during_read`, the number of its advisories whose lock, or a manifest
  consulted for their package, was not read stably, and the key is absent when there were none);
  a finding the scanner located outside the scan mount, by an absolute
  path (`/Cargo.lock`) or under a SARIF `uriBaseId` the run defines as anything but exactly the mount,
  carries `tool_evidence.uri_base: "outside"` and is never matched against a lock (a `uriBaseId` the
  run never defines, such as semgrep's `%SRCROOT%`, is read as no base), and neither is a path that
  is not plain (a scheme, `%`, `?`, `#`, a backslash, a control character); and a Trivy
  record is matched only when Trivy itself tagged it a vulnerability, by the package and the
  installed version its advisory record holds (#3824: each on its own line of Trivy's message, read
  before any display limit; a message in another form names no package). An advisory in which
  redaction masked the rule id, the package, the version or the record is never confirmed here,
  from any scanner, even where a lock spells the mask out; and a package at a Python lock is
  matched only when it is an ASCII PEP 508 project name, so `acme-lib` followed by U+212A is not
  the project's `acme-libk` (#3824). Nor is one whose record does not hold its rule id, package
  and version whole: a value past the 2,000-character display limit is shown cut and left out of
  the record, so what followed the cut cannot be checked. A rule id that reads as a cut one (it
  ends in `…` or is over the limit) is refused whatever the record holds, because an alias can be
  written as exactly that text. And a record that says it dropped any field (`dropped`, #3846) is
  refused: an alias is no part of the rule id or the pair, so a dropped one, and a mask in it,
  would otherwise go unseen. The readers under the proof refuse too (#3772): a Trivy result has a
  kind only when its rule is certainly its own, it reports a problem (SARIF `kind` absent or
  `fail`) and the run's driver is Trivy; a location pointing to a `run.artifacts` entry that is
  outside or unreadable, or a path-absolute uri under a base with an authority, is outside the
  mount; a capture with a repeated JSON member name, or that is not UTF-8, is not read; a lock
  path holding U+FFFD is not the project's lock; and a lock whose path names another file once
  the read is done is not confirmed. Gate-eligible.
- `advisor_confirmed` / `rejected` / `needs_more_info` — advisor verdicts from the verify phase.
  Rejected claims keep their severity and move to `discarded_claims`. A scanner finding that holds
  several hits of one rule is rejected only when the verdict's `judged_loci` names every hit;
  otherwise it is `needs_more_info` with `unjudged_loci` (#3756, see the output guide). A REJECTED
  verdict is settled by one advisor: the adversarial backup round is summoned only for
  primary-CONFIRMED findings in categories whose score reaches `score_gate.BACKUP_FLOOR`, so
  scepticism is spent on what would reach the gate, and the asymmetry is deliberate. A rejected
  scanner finding of HIGH or CRITICAL is also listed by name, with the advisor's reasoning, in the
  terminal summary, on the page and in `meta.rejected_scanner_findings` (#3756): one advisor's
  reading removed it from the gate, and the operator should see which. The rejection is auditable
  rather than silent — every rejected claim's full advisor prose lands in `discarded_claims`.
  Tool-sourced findings follow the same rule with no backup round at all: one advisor per finding,
  the first parseable verdict is terminal, and it lands as a single-verdict file under
  `verdicts/<queue_id>.json`. One scanner advisory against one release of one package is asked
  about once, however many rows it has (#3773): reported at two files, or by two scanners under a
  common advisory id, it is one advisor and one verdict file. The advisor is handed one of the
  rows, and its answer lists the finding ids it is for (`covers`), exactly as the request gave
  them. An answer that lists any other set is refused whole and counted in
  `meta.coverage.verdicts.misrouted`; it is never applied to part of the set. Two reports are one
  release only when ecosystem, package and version are equal as written (PyPI names and versions
  are compared as PyPI compares them), so `1.2` and `1.2.0` of an npm package are asked about
  twice. A report in which redaction masked the package, the version, an advisory id, the rule or
  the file is joined with nothing: two versions that held different tokens read alike once
  masked, so each is its own row and its own question. A report its scanner located outside the
  scan mount (`tool_evidence.uri_base`, #3765) is never asked about with one located in the tree,
  though both name one path: an advisor can reject the outside one for a reason that is true only
  there. That holds for a scanner finding with no advisory record too: an outside hit and an in-tree
  hit of one rule at one path are two findings. The severity counts are a third thing (#3748): one
  advisory, meaning scanner findings whose advisory ids overlap, is counted once in `summary.stats`
  at the highest severity among its active rows, whatever packages, versions, scanners, files and
  pools reported it. Its rows stay, each with its own answer, and each carries the same `advisory`
  value (a digest of the ids). `summary.counts.advisories` reconciles the count with the rows and
  says how many records were counted by themselves: masked, or over the 32-id bound. The gate,
  the health score and `evidence_stats` still read rows, and so do the gate marks beside the
  counts: a level that counts 0 and holds rows says so (`HIGH: 0 (2 rows)`). The values are made
  over every scanner record, so a rejected row can still join two advisories in the count; the
  count is for display, and no verdict or gate reads it. A verdict that lands unloadable (a
  parse/schema failure surfaced at
  `meta.coverage.verdicts.unloadable`, never silently dropped) and forces `INCONCLUSIVE` — lost
  verify coverage never certifies a clean gate (#979). That count includes a bad entry inside a
  loadable bundle (not an object, no known verdict, or no `finding_id` echo; #2990), counted per
  entry.
- `corroborated` — multi-panel agreement (correlated witnesses: prioritized for verification, not
  gate-eligible by default). An agent finding's panel is its review cell's (#3254), never the
  reviewer's own `panel` field, so one cell's findings cannot corroborate each other.
- `unverified` — no verification attempted.
- `backup_scope_limited` — the primary advisor confirmed the claim and the adversarial backup could
  not check it, because the files it needed lay outside the bounded evidence closure it was granted
  (#1638 P16). A confirmed finding wearing a disclosure, not a contested one: gate-eligible, and NOT
  counted as "verified" in the report's coverage line.

**A requirement with no pinned version is not version 0.0.0 (#3749).** osv-scanner reports a
requirements-file entry that has no `==` pin as version `0.0.0`, and every advisory whose range
starts at zero then matches. Such a match is not a claim about an installed version, so it is not a
finding: it is not in `findings[]` or `discarded_claims`, it is never put to an advisor, and the
gate and health read as if the scanner had not said it. The report says what was left out,
per manifest, in `meta.coverage.tools_unpinned` and in one line of the summary and the HTML page:
the packages, the number of advisories, and up to 20 advisory ids with the rest counted.
Certification is unchanged.
- Only an osv-scanner PyPI row from a requirements-format (`.txt`) manifest at exactly `0.0.0`.
  Lockfiles, other ecosystems and other scanners are untouched.
- Only an advisory whose ranges for the package all end: each `introduced` is followed by a
  `fixed`, `last_affected` or `limit`. An advisory with no fix covers whatever version gets
  installed, so it stays a finding and is gated as before: a malicious-package record (an id or
  alias starting `MAL-`), or an unfixed advisory on an abandoned package. So does an advisory
  that has no entry for the package, or one whose ranges cannot be read.
- "Pinned" is `==` or `===` to one version. `>=`, `~=`, `!=`, a bare name, a URL and `==1.0,<2`
  are unpinned. A requirement really pinned at `==0.0.0`, in the manifest or a file it includes,
  is kept as a finding.
- When the manifest cannot be read (no tree at hand, a missing or oversized file) the version is
  unknown and the row is left out.
- To have an unpinned requirement audited, pin it.

**A reviewer's severity is held to its code's range (#3330, #3856).** Since OCRDb 0.7.0 every
code in the shipped catalog has a `severity_range`: a floor, a ceiling, and the conditions under
which a finding may sit above its code's default (`raise_when`) or below it (`lower_when`). The
reviewer's menu shows them. A reviewer's coded finding is published at:
- its code's default, when that is the severity it claims, and also when it claims another and
  has no `severity_override` beside it, or one that gives no reason;
- its code's default again, when the override gives a reason and no rung, or a rung the code
  does not have. This is the commonest case: a reason alone moves nothing. `COD-A1A` (default
  MEDIUM) claimed HIGH with `{"reason": "any client can reach it"}` is published MEDIUM;
- the severity it claims, when its override gives a reason and cites the rung that reaches it
  (`"rung": "raise_when[0]"`). A claim that goes further than the cited rung is published at
  the rung's severity, and none goes above the ceiling or below the floor;
- the severity it claims, when that is below the default and the override's reason is one of
  the controlled modifiers (`test-or-fixture-scope: ...`).

Not held to a range: a scanner's finding, a finding with no code or with one the catalog does not
know, a severity nobody could read (below), and the doc-tree policy's INFO. Until 0.7.0 no shipped
code had a range, so of these rules only the one about an override with no reason applied.

**Four domains also have a ceiling (#3754).** It was written for the 0.6.0 catalog, where a
reviewer's claimed severity stood whatever its code: a copy-pasted docstring rated CRITICAL failed
the gate. Test quality (TST), accessibility (ACC) and operations and CI hygiene (OPS) stop at
HIGH, and code quality (QAL) at MEDIUM: the highest ceiling of each domain's codes.
- Since 0.7.0 a code's own range is applied first and is at or under its domain's ceiling, so the
  ceiling lowers no coded finding further and writes no `severity_ceiling` record for one. On a
  catalog whose code has no range, a finding rated above the ceiling is published at the
  ceiling, with `severity_ceiling: {from, domain, ceiling}` and its id in
  `meta.severity_ceiling`, and a `severity_override` does not lift it past the ceiling.
- The code's domain decides, not the reviewer's: a SEC code filed by a TST reviewer keeps
  CRITICAL.
- A claim with no code, or a code the catalog does not know, keeps its severity: lowering it
  could pass a gate on a real defect someone left uncoded. When its reviewer's domain is one of
  the four and it is rated above that ceiling, it carries `severity_outside_range: {domain,
  ceiling}` (ids in `meta.severity_outside_range`).
- Scanner findings are never touched.
- The terminal summary has one line for each list, and the finding's card on the page says it.

**Whether an advisor is asked about a claim is decided on the higher of its claimed and its
published severity (#3875).** A review cell gets a primary advisor, and a confirmed claim its
backup, when a score of the cell's claims reaches a floor. The score weighs each claim's
severity, and it reads the higher of two: the severity the reviewer wrote, and the one the
report publishes after the rules above. Only the decision to ask reads it: the advisor is shown
the claim as its reviewer filed it, with the severity claimed.
- A claim the rules raise is asked about as what it will be published at. `SEC-A2A` (default
  CRITICAL) filed LOW, with no `severity_override` or with one that gives no reason, is
  published CRITICAL. It goes to the primary advisor and, once confirmed, to the backup. Scored
  as LOW it went to neither, and was published CRITICAL and unverified in a run that passed.
- A claim the rules lower is asked about as before, on the severity its reviewer wrote. Nothing
  that was verified stops being verified.
- A claim under a planning-doc tree (#487) is scored before the doc-tree policy has spoken:
  the verify phase scores a cell as it was filed, and the policy's INFO is applied in the
  report. `SEC-A1A` (default HIGH) filed LOW under `src/plans/` is asked about as HIGH, and is
  still published INFO. That fails closed: an advisor is asked about a claim that could not
  have gated, and never the other way about.
- The report counts what was owed an answer by the same score (`coverage_certified`, and the
  `INCONCLUSIVE` gate for a claim that was owed one and has none).
- The published severity is not changed by any of this.

**`--severity` and `--max-verify` read the severity a finding is published at (#3880, #3878).**
Both act before the rules above are applied to a finding, and both read the severity its
reviewer claimed. They read the one the report would publish. Whether to ask an advisor is a
different question, and reads the higher of the two (above).
- `--severity` is the minimum severity to include in the report. `SEC-A2A` (default CRITICAL)
  filed LOW is published CRITICAL, so `--severity medium` keeps it. Read as the LOW it claimed
  it was dropped after both advisors had confirmed it: the report had no findings and the gate
  passed.
- The floor reads nothing else. A claim filed at or above the floor that the rules lower to
  below it is left out, as any finding published there is: `COD-A1A` (default MEDIUM) filed
  CRITICAL with no rung is not in a report under `--severity high`. It was, as a MEDIUM.
- `meta.coverage.severity_floor` counts what the floor left out: `{level, left_out,
  claimed_at_or_above}`, and null with no floor. `left_out` is the findings published below
  the floor, counted as loaded, before findings at one line are merged. `claimed_at_or_above`
  is how many of those were filed at or above it and lowered by the rules. Synthesis says the
  same in one line on stderr, which a driver run does not relay. So when the floor left
  something out, the terminal summary says it too (`**Severity floor:** --severity high left
  out 3 finding(s) published below it (1 filed at or above it, lowered by the severity
  rules)`), and the HTML page says it under the severity cards (#3885). With no floor, or
  when it left nothing out, neither says anything.
- `--max-verify N` keeps the first N questions of the verify queue. The queue compares the
  published severity first, and only among findings published at one severity puts a
  corroborated or reinforced one ahead. So a cap keeps a claim published CRITICAL ahead of one
  published HIGH, however each was filed and whatever corroborates it, and a claim the rules
  lower does not take the slot of a higher one. An entry's `priority` in `verify-queue.json` is
  read on the same severity.
- `meta.coverage.verdicts.cut_at_gate_level` counts the cut findings published at or above the
  `--fail-on` level.
- A claim the floor leaves out cannot fail a gate either, even one set below the floor:
  `COD-A1A` filed CRITICAL fails `--severity high --fail-on medium` no longer.
- Both flags read the severity before the two later caps (#3231), which lower to MEDIUM an
  unverified heuristic scanner HIGH or CRITICAL and an unwitnessed `TST-A1*` HIGH. The override
  rules do not move a scanner's finding, so that is the one way either flag reads a scanner's
  finding above what the report shows.

**A severity nobody could read is CRITICAL, and stays CRITICAL (#2990, #3210, #3860).** A
reviewer finding whose severity is not one of the five words, or is missing, is read as CRITICAL.
The finding keeps what was written in `severity_as_written` (null when nothing was; redacted, and
cut at 100 characters), and `meta.integrity.unknown_severity_findings` lists it.
- No rule that judges a reviewer's claim lowers it: not its code's default or range, not the
  domain ceiling above, not the coverage-absence cap below.
- A `severity_override` beside it is dropped, with a line on stderr. It explains a severity that
  was never read.
- It gates as a CRITICAL claim does, no more. Once it counts for the gate (an advisor CONFIRMED
  it, or the run passes `--gate-unverified`) it fails at every `--fail-on` but `off`. Otherwise it
  is CRITICAL in the report and does not fail the gate: on a NEEDS_MORE_INFO verdict the gate can
  PASS, and with no answer from the advisor it is INCONCLUSIVE.
- An advisor still decides whether the finding stands: REJECTED removes it, as for any claim.
- So a reviewer can hold a CRITICAL on any code by writing a severity nobody can read. That fails
  a gate and never passes one.
- One exception: under a doc tree the finding is INFO, as every severity is there (#487). That
  policy applies in `--security standard`, to a path that names a regular file in the tree, and
  not to a finding whose title or category names a credential. Under `--security redteam`, at a
  path that is no such file, or named as a credential, the finding stays CRITICAL.

**The advisor's view of a severity is recorded (#3754).** The domain advisor judges whether a
CRITICAL or HIGH claim's severity fits what the code does, and when it does not, says which it
would assign and why (`severity_assessed`). The finding carries it, the page shows it beside the
severity, and in 5.5 it changes nothing: no severity, gate or grade moves on one advisor's view. A
malformed assessment is not recorded, and does not refuse the rest of the bundle. The reason is
redacted, made inert and cut at 400 characters. A reviewer cannot write any of the three fields
itself: they are stripped from an agent finding on load.

**Where a scanner finding is can keep it out of the gate (#3755).** Whether a path is a test path
is a fact, and each advisor used to decide it again, so one finding was confirmed in some runs and
rejected in others and that verdict decided the gate. The controller now states it at ingest, in
`tool_evidence.path_context`, from the path inside the review root and nothing else:
- `test`: an ancestor directory is `test`, `tests`, `spec`, `__tests__`, `e2e`, `testdata`,
  `fixtures` or `__fixtures__` (exact, case-sensitive). A file only named like a test
  (`test_x.py`, `x_test.go`) is not marked, and neither is a location that is not a plain path
  (#3771).
- `dev_manifest`: a dependency advisory whose manifest is under such a directory, or is a
  development requirements file (`requirements-dev.txt`, `dev-requirements.txt`,
  `requirements-test.txt`, `test-requirements.txt`, `requirements/dev.txt`,
  `requirements/test.txt`). Every file that produced the finding must be dev-only: a requirements
  file is followed through its `-r` and `-c` includes to the end, and it is marked only when each
  file it draws on is dev-only too. `requirements-dev.txt` holding `-r requirements-prod.txt` is
  not marked, because the scanner labels production's advisories with the dev file. When the files
  cannot all be read (no tree at hand, a missing or oversized file, something that is not a regular
  file, an include outside the root, a cycle, or an include spelled in a way that cannot be
  followed, such as `-rprod.txt`) there is no mark. An included file is judged by where it really
  is, not by the name of a link to it. A package inside a shared lockfile is marked only where the
  lock proves it dev-only (#3788), and only in the root npm lock (`package-lock.json`, or a
  shrinkwrap) at lockfileVersion 2 or 3, for an osv-scanner or Trivy finding (npm-audit names a
  range, not the installed version): every entry of that name and version says `dev: true` and not
  `devOptional`, and none is reachable from the root through `dependencies`,
  `optionalDependencies` or `peerDependencies`, resolved as npm resolves them. The flag alone is a
  line anyone can write. A lock with a link, a workspace, an unreadable entry or a prod edge to
  nothing proves nothing. Other lock formats are not read for this yet.

The advisor is told this as settled and judges only whether the claim is true of what is at the
location. The rule for the gate (owner's ruling, 2026-11-23):
- In `--security standard` a finding with `path_context` is reported and not gate-eligible: it is
  out of the gate and health, whatever the advisor's verdict.
- In `--security redteam` it gates only when CRITICAL or secret-class, through
  `ingest_tools.gates_when_suppressed` itself (#1578 policy C), not a copy.

A row the rule took out carries `gate: {"eligible": false, "rule": "test-path" | "dev-manifest"}`,
`meta.coverage.tools_context_not_gated` counts them per rule (a marked finding that would not have
counted anyway, such as one no advisor answered, is neither marked so nor counted), and the terminal
summary and the HTML report say so in one line. Severity is not changed. An agent's own finding in a
test path is not covered by this rule: when a reviewer raises a claim at the same line as such a
scanner finding the two stay separate rows, the scanner's with its mark and the reviewer's standing
on its own verdict.

Health and the CI gate count `tool_confirmed`/`advisor_confirmed` findings, plus
`backup_scope_limited` (a primary CONFIRMED stands, #1638) — i.e. only claims an advisor verified,
plus #3593's exact first-party Cargo advisory match. Run a verify phase (or pass
`--gate-unverified`) or, absent that deterministic exception, the gate has nothing to fail on.

**Two severity caps (#3231).** The active report caps two kinds of claim at MEDIUM, because nothing
confirms the HIGH they arrived with. Each capped finding says so in `severity_cap`
(`{from, reason, ...}`), and `meta.severity_capped` lists the capped ids per reason; the summary
prints a `**Capped at MEDIUM:**` line.
- `unverified_tool` — a tool-sourced CRITICAL/HIGH whose status is `tool_reported` or
  `needs_more_info`: a scanner pattern hit no advisor confirmed (on a blind advisor, that was 30–40
  semgrep audit HIGHs per run). An advisor `CONFIRMED` (`tool_confirmed`) keeps the scanner's
  severity. Never capped: a secret (a secret adapter, or a credential CWE — 798, 259, 321, 522), a
  dependency advisory (pip-audit, npm-audit, osv-scanner, bundler-audit, cargo-audit,
  dependency-check, any finding citing a CVE, or a Trivy result Trivy itself classed a
  vulnerability, whatever form its advisory id takes, #3920). **Not under `--gate-unverified`:** that flag asks
  for the stricter policy, so there the active severity stays the scanner's and gates as such.
- `unconfirmed_coverage_absence` — an OCRDb TST-A1* ("untested-units") claim that a module has no
  test, made from a cell that cannot see the rest of the repository. It keeps HIGH only when the
  driver confirms no assigned test file anywhere is named after the module (`test_<stem>`) or
  imports it; otherwise it is capped and names up to five of those tests (`referenced_by`). The
  import witness is Python-only, so a module in any other language cannot be confirmed and is capped
  with `measured: false`. This cap applies under every gate policy: it is about the claim's premise,
  not its verification.

Under the default policy the `unverified_tool` cap changes no health or risk number — every
claim it caps is already outside the gate-eligible set those read. A capped coverage-absence finding
an advisor confirmed is gate-eligible, so that cap can move health.

`skill/scripts/evidence_sections.py` owns what the HTML report does with these statuses: the
header's "N verified" counts those same two, the collapsed "Unverified findings" section holds
`tool_reported`/`needs_more_info`/`unverified` plus any status it does not know, and the rest
(`corroborated`, `backup_scope_limited`; `rejected` never reaches the report's findings) are listed
with the findings.

Every finding that needs an advisor queues for verification, tool claims included, so
`--max-verify N` caps that combined set, counted in advisor questions: each ordinary tool finding
costs one advisor dispatch, except that the rows of one scanner advisory against one release share
one question and one dispatch (#3773), and a question that is cut is cut for every row it covers.
An unverified tool HIGH competes with an agent HIGH for the same capped budget. The exception is an
ingest-confirmed first-party Cargo advisory (#3593), which is already `tool_confirmed` and spends no
advisor slot. Size N with that in mind — anything cut stays `unverified` or `tool_reported` and
cannot gate. A cut is verify work left undone (#3733): a run that cut any finding is NOT CERTIFIED,
its health is provisional, a PASS gate reads INCONCLUSIVE, and the reason is named ("3 findings cut
from verification by --max-verify (2 at or above the --fail-on level)"). A FAIL stays a FAIL.
The queue is ordered by the severity each finding would be published at (#3878, above), and the
cap cuts its tail, so a cap smaller than the queue can still leave out a finding its own advisor
would have confirmed.
Citations (CWE/OWASP/CVE/EPSS) are audit metadata — they annotate findings but never
decide truth.

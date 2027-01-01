# Changelog

## Unreleased

- **Setup's readiness no longer asks for an NVD API key (#3997).** The `nvd-api-key` row said a
  missing key would skip or slow dependency-check. No scan reads one: the tools image ships the
  database, and the scan does not update it.

- **The guide records agy's key-route model binding as observed (#3895).** A live run on 2026-12-30
  (agy 1.6.6, on one account) bound Carbon at high and Hydrogen at medium with no substitution.

- **agy's API-key runs use Carbon, and no ladder names Argon (#3951).** The owner's `agy models`
  capture of 2026-12-30 shows the key route listing Gemini 4 Carbon and Hydrogen, so every role binds
  its own model there. The preflight turn moves from `gemini-4-argon-high` to `gemini-4-carbon-high`.
  The Carbon roles' Argon fallback is removed: if the route stops listing Carbon, the run is refused
  rather than moved to another model. The quick roles keep `gemini-3.8-flash-medium`, still listed.

- **Tools image: minimatch 11.0.31 and js-yaml 4.3.3 in the eslint closure.**

- **Gate requirements: pyyaml 6.0.5 and pip 26.3.1.** Nothing else in the gate's closure moved. The
  digests were written by `bump_pins.py`, wheels only, each recomputed from the downloaded wheel.

- **The guards refuse when they cannot answer.**
  - **Claude guard entries:** both now carry `"onFailure": "block"`. A guard that cannot start,
    times out or exits unexpectedly now refuses the tool call, where Claude Code let it through
    before.
  - **Older entries:** an entry an earlier install left armed, without the key (and, before
    #3848, without `-B`), is still read as panopticon's own and is rewritten at the next arm. A
    headless run folder's rebuild carries it as today's entry in the same write, so an
    interrupted re-arm never leaves the settings without a guard. If that file cannot be read or is
    not UTF-8, or the guards' command cannot be built, the arm is refused and the file is left as it
    is. So is an arm whose allowlist or read-scope file cannot be read, is not UTF-8 or is not JSON
    (NaN and Infinity are not), where the grants in it used to be dropped. The hooks deny under such
    a file too. Cleanup after a refused or interrupted arm puts the shared guard settings and
    policy files back to what that arm found. If it cannot read a file it has to take a grant out
    of, it leaves the file and its guard in place, and the run ends in an error that names it. A
    session re-entry drops the finished entries' grants before it arms anything, once the flag,
    first-contact and posture checks have accepted the re-entry. An entry id alone no longer takes
    down a read scope, which another review can share. Some interrupted and retried cases still
    leave a grant behind or remove one too many (#3985, #3986). The
    pending entries' grants now stay up until they are armed again, so agents still running keep
    their guards if the arm fails.
  - **Claude Code floor:** the key needs Claude Code 2.1.295 or later. What older builds do with
    it is undocumented, so a run now refuses a Claude host below 2.1.295, or one whose version
    cannot be read, before any probe launches it.
    - Only a whole release token counts. A prerelease such as `2.1.295-rc.1` is refused as
      unreadable.
    - `--allow-unenforced` does not lift this.
    - The version is read on the path PATH resolves `claude` to, and the complete first line is
      judged, from its bytes. A blank first line, or output that cannot be read to its end, is
      refused. That path is pinned: a later launch, or a `--help` probe, is refused if PATH then
      resolves `claude` to a different file path. A file replaced in place, at the same path, is
      not detected.
    - In session mode the version is that of the `claude` on PATH, not of the running session.
    - Readiness tells a machine with no `claude` to install Claude Code 2.1.295 or later rather
      than to fall back to session mode, which the floor refuses too.
  - **Unreadable payloads:** all five guards (Claude read and write, Kimi, agy, Gemini) now deny
    a hook payload they cannot read, each in its own host's deny shape: not JSON, JSON but not
    an object, NaN or Infinity, or a stdin that is closed or whose read fails. The Claude and
    Kimi guards also refuse bytes that are not UTF-8. They used to let an unreadable call through
    with no decision.
  - **Host launches:** on every host, a launch whose stdout cannot be read to its end, for any
    reason, now fails. The part that was read used to be returned as the whole reply.

- **The output-shape probe no longer reports PROVEN when the CLI refuses the schema (#3972).**
  agy 1.6.1 refuses a `--json-schema` it cannot validate at once, on stderr, with no JSON
  envelope. Its runner copies that stderr into the launch's error, and the probe read any such
  error as the CLI having accepted the argv, so the run summary said "replies are
  schema-constrained" while quoting agy's refusal. A stderr copy no longer counts as a reply or
  an error event on any host. A CLI's own `invalid --json-schema` refusal refutes the shape,
  whatever its duration, when it is a line of the CLI's own stderr beginning with the refusal and
  the launch printed no envelope. A reply, a parsed failure envelope, or a quotation of an earlier
  diagnostic does not refute, and the host-class, timeout and launch-refusal answers come first.
  A refuted shape takes `--json-schema` off the entries it was measured for, as before.

- **An agy series with no pinned tool vocabulary stops the run (#3962).** On host agy,
  `tool_policy_enforced` is proven only for a series `TOOL_VOCABULARY` pins, from that series'
  floor: "1.5" from 1.5.27, where a hook's deny is honoured headless, and "1.6" from 1.6.1. On an
  unpinned series, or below its floor, a run now stops before anything dispatches instead of
  warning, unless `--allow-unenforced` is given, and the acceptance is recorded in
  `unenforced-ack.json`. `cd skill && python3 -m scripts.probes.agy_capture` records the tool
  names an installed agy offers; the "1.6" entry comes from the owner's capture on 1.6.1, and its
  new tools (`run_workflow`, `swarm`, `update_steps`) are denied by the guard hook.
- **`driver config-check`: what the grouping misses, without a run (#3967).** A new verb
  checks the committed `panopticon.yml` against today's tree, offline and with no model or host
  CLI. It uses discovery's own listing and `catalog_groups`. It lists the files no group claims
  (each with a suggested existing group and the reason, or none on a tie or a new top-level
  directory), the files taken out before grouping and by what, group patterns that match
  nothing, and files more than one group matches. Exit 0 clean, 1 drift, 2 a config or usage
  error; `--json` for machines. `--update` assigns ungrouped files one at a time with a diff and
  a final confirm; `--auto-update` (with `--dry-run`) applies only single-winner suggestions.
  Both append narrow `match:` entries in the file's text, so comments and order survive. A test
  file is suggested by the Tests sweep's path affinity and goes, exact, to the group's `tests:`.
  Binary files and untracked `.gitignore`d files are not applicable: discovery never sees them. Each
  edit must validate and move only the assigned files, or nothing is written.

- **The #3961 pin, two review follow-ups.** The 15,000-character enum limit is now measured
  on the escaped text that is stored, so non-ASCII paths no longer slip past it. A pinned copy
  that would exceed the 64 KiB snapshot cap pins the count only, so the cell keeps a
  constraint instead of losing the flag. The targeted proof's stamp is now marked `pinned`.
  The host disclosure claims the pin only from a stamp so marked. A run resumed with a stamp
  from before #3961, whose later batches hand no list, now reads "unpinned". Its clause no
  longer says each cell got exactly its paths, since a cell past the limits gets the count only.

- **A Codex cell handed a `targeted_review` list can no longer echo it empty (#3961).** The
  targeted schema from #3954 only required `targeted_review` to be an array. So Codex answered
  a one-path list with `"findings": [], "targeted_review": []` on all three attempts, `persist`
  refused each one, and the run lost the cell. Each targeted cell is now handed that schema
  pinned to its own list: exactly as many items as it was handed, each one of those paths. The
  provider refuses an empty or foreign echo itself. Order and duplicates are still checked by
  `persist` after the reply, which stays the backstop. Past the provider's large-enum limits
  (250 paths, or 15,000 characters of paths) only the count is pinned. The shape is proven
  once per run, on the schema pinned to the probe's own path, and each cell's list rides on
  that proof; the host disclosure says so. A stamp from before this change hashed the unpinned
  file, so a resumed run proves the pinned shape once. The review prompt now says to echo the
  list exactly, in order, even when `findings` is empty.

- **A Codex security cell handed a `targeted_review` list can return it (#3954).** A SEC
  review cell handed files Semgrep could not parse must echo that list, and its reply is
  refused without it. Codex is given the review cell's generation schema as a strict
  `--output-schema`, and that schema was closed with no `targeted_review` property. So a Codex
  reviewer could never echo the list, every attempt was refused, and the run ended with the
  cell exhausted. A cell handed a list now gets a second published schema,
  `review-cell-targeted-generation-schema.json`: the same projection plus a required
  `targeted_review` array. The receipt check in `persist` still decides whether the paths and
  their order match. A cell handed no list keeps today's schema, byte for byte, and Claude's
  schema is unchanged. Codex's once-per-run schema proof now launches the targeted schema, the
  largest it can be handed. The retry note's stated envelope also named no `targeted_review`, so
  a reply that followed it was refused again. For a cell with a list, it now includes the field
  with the paths, up to 384 bytes, or a pointer to the prompt's list past that. A list is a
  targeted one only if it passes the rule its echo is held to (repository paths, no
  duplicates): a malformed list selects neither the targeted schema nor the targeted note. The
  review and verify notes now also name `_panopticon.role`, which the Codex projections
  require, so a reply that follows a note to the letter passes the schema it was launched under.
  The retry note's bound (`retry_block_max_bytes`, and so the verify phase's reserve) grows
  from 3,155 to 3,769 bytes.
  The output-schema proof now proves each schema a batch hands: the base review projection for
  ordinary cells, and on Codex the targeted one for a cell handed a list. Each gets its own run
  stamp, so a healthy targeted schema no longer vouches for a base one the provider refuses. A
  refused base takes the flag off every entry but a targeted one, and a refused targeted schema
  takes it off targeted entries only. Each stamp names the schema file and the sha256 of the bytes
  the provider read. The loop hands the probe and every launch a private snapshot of each schema,
  `$PANOPTICON_STATE_DIR/schemas/<sha256>.json`, so a published file changed after the read can
  no longer reach a provider under an old proof. The argv boundary now admits that one directory,
  and only an intact, regular, unlinked file in it whose name is the sha256 of its bytes, in a
  directory that is the operator's own and closed to everyone else. A run resumed after a schema
  changed proves the new bytes once; a refuted stamp is never measured again. A Codex `turn.failed`
  event whose error carries `invalid_json_schema` now refutes the proof; it used to count as an
  accepted argv, so the stamp said proven and every retry was spent. The host-capabilities line
  names the schema each stamp proved, and it claims provider constraint for a cell handed a list
  only when the targeted projection's own launch proved it. An install without that file says
  such a cell launches with no `--output-schema`.
- **A retired model name is recorded when launched, and a refusal says it is retired (#3895).**
  Google retires Gemini 4 Argon on 2026-12-15 and documents that Gemini 4 Carbon answers
  requests for it. On agy's API-key route the Carbon roles fell back to `gemini-4-argon-high`
  until #3951, above. A launch under a retired name now carries a `provider_alias` record on the ledger row, the run
  manifest and the report (a "Retired model names" line, the HTML report and both cross-run
  views). The record states what the provider documents, not which model replied: agy's envelope
  names none. If the route stops listing the name, the refusal says when it was retired and which
  model answers it. The owner's 2026-12-30 capture shows the route still listing the name.
- **agy's scout and advisor run Gemini 4 Hydrogen (#3944).** agy's sign-in route no longer
  offers Gemini 3.8 Flash, so every agy run failed at its first scout launch (`model
  gemini-3.8-flash-medium is not recognized`). The quick roles now run `gemini-4-hydrogen` at
  effort `medium`, the lowest Gemini 4 tier, as Claude's quick roles run Haiku. The read-guard
  probe's canary launches the same model. `gemini-4-hydrogen` and `gemini-4-neon`, with their
  `-low`, `-medium`, `-high` and `-xhigh` slugs, join the runner's model catalogue. The domain
  roles stay on Carbon at high. On the API-key route, which lists Hydrogen as of the owner's
  2026-12-30 capture, the quick roles keep `gemini-3.8-flash-medium` as a recorded fallback rung.
- **The CI gate reads the dependency-audit receipt (#3791, owner's ruling 2026-12-14, option (b)).**
  `security_gate.py` now fails (exit 2) where the report is not certified: an applicable tree on
  which no dependency auditor produced output (#3269), and an ecosystem recorded `needs_online` or
  `not_run` (#3700). The reasons and sentences are the report's own (`UNAUDITED_UNCERTIFIED`,
  `unaudited_sentence`); `no_auditable_file` is disclosed only; a manifest from before the receipt
  fails nothing; a malformed receipt fails. **A CI job that scans offline and passed before can
  fail now**: commit a lockfile an offline auditor reads, or scan with `--online`.
  - Panopticon commits its own: the root `requirements.txt`, the hash-pinned closure of `.[dev]`
    that CI installs, so its self-scan audits Python offline. `tests/test_lockfile.py` fails when
    it drifts from `pyproject.toml` or, in CI, from what was installed.

- **A Claude plan limit named after a model pauses the run (#3924).** When one model's
  allowance runs out, the Claude CLI prints `You've hit your Fable limit · resets Dec 19 at 12pm
  (America/Chicago). Switch to another model, ...`, with the model's name where the older line
  said "session" or "weekly". This was read as the review's own failure, so on a real run all
  30 review cells spent their three tries in eight minutes and the run could not be resumed.
  It is now a host failure, in both the classifier and the check on Claude's own error
  wording (`cli_error`): the run pauses, shows the reset time, and resumes without any cell
  charged. Any name of one to three words is recognised, with no list of model names. Unlike
  the session and weekly forms, this form must be followed at once by `· resets`, because
  "you've hit your retry limit" is ordinary English.
- **The risk score weighs a finding's severity, not its lines; an advisory once, plus a tenth per
  location; healthy code is its own number (#3839, owner's ruling 2026-12-13, option 3; 5.6).**
  - A finding weighs its severity alone (CRITICAL 875, HIGH 175, MEDIUM 35, LOW 7, INFO 0): a 2-line
    CRITICAL is as dangerous as a 100-line one. Lines no longer multiply the weight, and `span_cap`
    no longer touches the score. Merge groups still count once (#3731).
  - An advisory counts once, at its highest active severity, plus 10% of that weight per extra
    distinct location (another release, or another file), capped at +50%. A second scanner at the
    same location adds nothing. `weighted_defect` can carry a fraction.
  - `summary.health.healthy_code`: the share of nonblank lines no counted finding touches, spans
    capped at 50 lines. Coverage by findings, not safety; it feeds neither the grade nor the gate.
    Both views show it beside the score.
  - The weights are seven times the 1/5/25/125 they were (owner's refit, 2026-12-13): without line
    spans the median run's weight shrank 7.6x, and x7 keeps the cut-offs (90/80/70/60, S at 100)
    reading as before. Over 351 finished runs, 207 keep their band; saved baselines re-score.
- **An advisory on a dev-only package in the root npm lock is marked dev-only (#3788).** #3755
  marked an advisory dev-only by its manifest's path, so one on a `"dev": true` package in a
  shared `package-lock.json` was not marked, and its advisor's verdict decided the gate. The root
  npm lock (lockfileVersion 2 or 3) now marks it `dev_manifest` when the lock's own graph proves it:
  every entry of that release says `dev: true`, and none is reachable from the root through a prod
  edge. The flag alone, which a one-line edit sets, proves nothing; a lock that cannot be read whole
  as npm wrote it marks nothing. Only osv-scanner and Trivy findings, whose version is the installed
  one. Yarn, pnpm, poetry, Pipfile, uv, pdm and Cargo locks are not read for this.
- **A host CLI upgraded during a run is named at every version it ran at (#3829).** The record of
  the host's apps was rewritten only when a capability or a flag moved, so a CLI upgraded between
  two invocations of one resumed run was not written back, and the report named the first version
  for a run whose later dispatches ran under the second. `host-capabilities.json` keeps every app
  identity the run was probed under, in order; `meta.apps` lists each, and both views add `Host
  app changed during the run: claude <first> -> <second>`. Not recorded: which dispatches ran under
  which version, or a CLI that updates itself in the middle of one invocation.
- **The host guard probes hold a hook's registration to the exact command its builder writes
  (#3857).** Kimi's probes searched the registered command for the guard script, its mode and its
  data file, and Agy's searched `agy -p /hooks` for the script's path, so a command without `-I` or
  `-B`, under another interpreter, or with another flag passed; Gemini's held the flags but not the
  interpreter, and then launched whatever the home named. Each now requires the guard's own
  interpreter, `-I -B`, the script and its operands, exactly. For Agy that is read off the home's
  `hooks.json`; `agy -p /hooks` is still the evidence that agy loaded it.
- **The terminal `complete` status names every dispatch closed for good (#3870).** A verify
  cell closed because its prompt was too large to launch (#3861) was in no status: its claims read
  as unanswered, and only the ledger said why. The status now carries `dispatch_final: <n>` with
  each budget's name in the message (bounded, as `cells_exhausted` is), absent when there is none;
  the reasons are in `.panopticon/dispatch-final.json`. Session mode's dispatch status also gives
  such a budget nothing left.
- **The test suite's bytecode check (#3848) closes three gaps (#3859).** It runs as late as
  pytest allows, from a config cleanup, so a `-p` plugin's own `pytest_sessionfinish` or
  `pytest_unconfigure` no longer runs after it; it counts `.pyc` files only, so a `.DS_Store` under
  `__pycache__` no longer fails a session; and it follows a directory that is a link, a
  `__pycache__` or a package, so bytecode written through one is found, with a link loop walked
  once.
- **`meta.coverage.ocrdb.overrides` counts the direction the reviewer moved a severity (#3867).**
  A reasoned override under a docs tree was tallied after the doc-tree policy had written INFO,
  so it counted as the reviewer's lowering (`down`), a raise included. Its direction is now read
  from the severity the reviewer wrote (`doc_policy.downgraded_from`). The policy's own lowering
  is still counted at `meta.coverage.doc_policy.downgraded`. A count only: nothing that gates,
  grades or certifies reads it.
- **A C1 control before a capture's payload refuses the capture (#3865).** A C1 control that
  introduces a sequence (its 8-bit CSI, 0x9B, and DCS, SOS, OSC, PM and APC), as a byte or as the
  character, was left off before a JSON capture's payload as banner text, and the bracket after
  it became the payload's start: `\x9b[]` read as an empty array, a certified clean scan. To a
  terminal that bracket belongs to the control. Each now fails the capture, as an ESC that starts
  no code already did; none is removed. A character that merely ends in such a byte (U+201B) is
  read as before.
- **Semgrep's merged capture keeps both of two twins that grade differently (#3851).** In a tree
  with a Dockerfile variant, Semgrep's two passes are folded into one capture, and of two results
  that were one finding by rule, path, region and message the first was kept. A later copy that
  was more severe, or not suppressed in source, was dropped: the same capture read MEDIUM and PASS
  with a variant, HIGH and FAIL without one. Copies that differ in level, kind, properties or
  suppressions are now both kept; copies that agree are still one. One rule id with two different
  descriptors declines the merge, as two passes' run properties that disagree already did.
- **Lock, manifest and requirements files are read from the target root with no link followed
  below it, and only if they did not change while read (#3843).** The first-party proof's reads
  (Cargo, npm and Python locks and manifests) already refused a file that changed while it was
  read; they now also start at the target root and open each directory from the one above it, so
  a path checked to be inside the tree is read inside the tree. The requirements reader behind
  `path_context` and the unpinned-requirements check now does both too. A refused read proves
  nothing: no first-party mark, no development-only mark, no pins.
- **A Trivy vulnerability with a GHSA id is not capped while it waits for its advisor (#3920).**
  The unverified-scanner cap skips dependency advisories, and read a Trivy result as one only when
  it cited a CVE. A Trivy vulnerability known only by its GHSA id was published at MEDIUM while its
  CVE twin stayed HIGH. Now the class is the vulnerability kind ingest stamps on a Trivy result,
  whatever its id. A result that gets no kind (#3772: not a Trivy run, or a rule it does not
  certainly name) is capped as before.
- **#3734, first part: a scanner finding that a reviewer's claim absorbs is asked about.**
  - **Its own advisor is asked about it, under its own queue id.** A claim at a scanner finding's
    line absorbs it, and the verify queue was built on the merged list, so nobody was asked.
    - A claim answered `needs_more_info` over a scanner finding made a certified FAIL
      INCONCLUSIVE.
    - Under a CONFIRMED claim, the scanner finding was weighed as confirmed with no answer.
    - It now stands where its own severity puts it, inside `--max-verify`; one that is cut is
      unanswered.
    - Every other finding keeps its queue id, so a run resumed across this change asks only for
      the answers it does not have. This costs one more advisor call per absorbed scanner
      finding: 34 in 22,083 queued findings over 203 finished reports.
  - **It is published on its own answer.** Under a CONFIRMED claim, a scanner finding that its own
    advisor rejected, or did not answer, comes back as its own row. Neither row reads as
    `reinforced`: the two are one issue only when both are confirmed.
  - **A tie between a claim and a scanner finding at one line goes to the claim, in any order.**
    It went to the one loaded first: the claim in the driver's order, the scanner finding in
    another. Ties between two claims are unchanged.
- **#3734 D: a scanner rule's hits under a claim of another category are named.** A rule that
  fires several times in a file is one finding, with its other hits in `additional_loci`. A claim
  at its line absorbs it, and those hits were carried onto the claim's row only when the two shared
  a category: otherwise they were on no row, and the report said the rule fired once. They are now
  named on the row in `merged_scanner_hits` (the scanner, rule, category, count and each hit), apart
  from the row's own lines, and go with the scanner finding when it comes back as its own row. A
  reviewer cannot write the field.
- **#3734 C: a confirmed finding counts in its own group's panel grade, whichever row the merge
  kept.** When findings merged at one line, the surviving row's group and panel decided which
  group's panel grade counted them. A claim of another cell that won the merge took a confirmed
  finding out of its own group's grade (A where it was D) and into its own. Each confirmed finding
  that stays merged now also counts in its own group and panel, at its own published severity; a
  scanner finding in the group whose files hold it. The gate, certification, health and headline
  letter read the rows, and do not change. The cell-removal property now checks that no group's
  panel grade is better with another cell present.
- **#3734 B (#3742's leftover): the cell-removal property makes no exemption for a scanner
  finding.** Now that every scanner finding is asked, the property asserts it and compares the
  owed count, the gate, the certification, the weight and the letter with no exemption. The one
  narrowing rule left (a scanner row's unverified cap) is counted where it decides a check, with
  a lower and an upper bound, and a directed run builds the cases it and `ranked_below` are about.
- **The rest of #3772 (part 3).**
  - **An advisor asked about a finding located outside the scan mount is granted no files.**
    Such a finding names no file of the review root, but its advisor was granted the root's
    file of the same name and that file's review cell, and could confirm against them. It now
    answers `needs_more_info`.
  - An agent-authored finding no longer carries the `tool_evidence` facts ingest derives for a
    scanner's finding (its kind, the first-party marker, where it was located). Every reader of
    them already asked for a tool finding.
  - A SARIF result that names its rule only in `rule.id` gets that rule's severity, CWEs and
    tags. It gets no Trivy kind, so it stays with the advisor, as before.
  - Whether a SARIF base is the scan mount is decided once per base, not once per result: a
    long base over many results no longer slows ingest quadratically.
- **The stable file reader refuses a short read and keeps its own error (#3772, part 2).** The
  reader behind every lock and manifest the first-party marker reads now refuses a file whose
  size and times did not move but that was read to an end before its size: the bytes are a
  prefix. When the reader has already found a file unstable and closing it also fails, the
  unstable-read error is kept, so the bytes it read are still charged to the ingest's budget.
  An unstable read that spends exactly what was left of that budget is disclosed once, as
  unstable, and not also as a budget refusal.
- **Scanner readers refuse what they cannot read for certain (#3772, part 1).** An advisory
  against the project's own package is confirmed with no advisor only on what the SARIF and
  advisory readers say about it. These rules now decide when they say nothing, and the finding
  stays with the advisor or the capture is not read:
  - A Trivy result's kind is read only from a rule the result certainly names, only for a
    result that reports a problem (SARIF `kind` absent or `fail`), and only in a run whose
    driver is Trivy.
  - A location is outside the scan mount when it points to a `run.artifacts` entry that is
    outside or cannot be read, and when a path-absolute uri sits under a base with an
    authority or another scheme.
  - A JSON object with a repeated member name, or two names that are the same once their lone
    surrogates are spelled, fails the capture for every scanner. Parsing a 40 MB capture costs
    up to 0.45 s more.
  - A capture that is not UTF-8 is not read: a byte that is not UTF-8 is no longer replaced.
    A lock path holding U+FFFD is not the project's own lock.
  - A lock whose reported path no longer resolves to the file that was read, once the read is
    done, is not confirmed.
  No pinned scanner writes any of these: real output reads as before.
- **Tool coverage: seven leftovers that could certify, or crash, on damaged state
  (#3785).** Each needs a hand-edited or older manifest or marker, an I/O fault, or an
  archive from before the exclusion policy. Any doubt now reads as not certified, with the
  reason named.
  - **A tools marker without `outputs`** (`{"ran": false, "crashed": true}`) no longer drops
    `--tools-dir` from synthesis. Only the `--no-tools` marker is not a scan.
  - **A misnamed capture is named.** A file that would be a known scanner's capture but for a
    leading dot or the case of its suffix (`bandit.SARIF`, `.bandit.sarif`) is not read, and
    is now reported on stderr and as unbound output. An ordinary dotfile stays quiet.
  - **A tools manifest list that holds anything but tool names** (`"missing": [{}]`) makes the
    manifest invalid. It ended synthesis in a traceback.
  - **The dispatch ledger counts a scanner whose capture failed.** It ran.
  - **The no-scan exemption no longer erases a scanner the manifest records as `missing`.**
  - **An error examining the tools manifest** (EIO, EACCES) is an invalid manifest, not "no
    manifest". And when `--tools-dir` names a directory that is not there and the manifest
    selected scanners, each is lost coverage, as the CI gate already has it. With no
    manifest, or an empty selection, nothing changes.
  - **Replay of an archive with no exclusion policy** still leaves tool output out (#3388),
    and the replayed report is now not certified, with the reason in its coverage note.
- **A scanner's failure reason is redacted where it is made.** When a capture cannot be read or
  parsed, the first line of the error becomes that scanner's reason in the report and in the
  CI gate's output. It is now redacted before it is stored, so every reader gets the same safe
  text. The CI gate also redacts its other lines that can repeat text from a capture or a
  directory: an unreadable manifest, an unusable baseline, and its list of lost coverage.
- **The advisor asked about an own-crate advisory can read the manifest (#3747).** A Cargo
  advisory against the project's own package that the first-party proof refuses goes to an
  advisor. The advisor was granted the lock's review cell, so the `Cargo.toml` that declares
  the package was readable only when discovery put it beside the lock. Its reads were denied,
  and 4 of 7 such advisories changed verdict between runs in one sweep.
  - The proof now names, on the advisory, the lock and the manifests it read that declare the
    advisory's package (`tool_evidence.identity_files`). The advisor's read scope is widened by
    those files only, through the existing confinement.
  - The advisor is told that being the project's own package is never grounds for rejection,
    and that a crate the manifest does not publish (`publish = false`, set or inherited) with
    nothing else showing its released version is `needs_more_info`.
  - The proof itself does not change. A crate with an inherited `publish = false` is still
    refused, on purpose: its declared version may be a placeholder.
- **What four scanners say about their own run is read (#3910).**
  - **Brakeman: a Rails app with a file Brakeman cannot parse is no longer certified.**
    Brakeman lists in `errors` each Ruby file or template it could not parse, and each
    exception it met while processing a file or running a check. The list was never read, so
    such a report was a whole scan. Its findings are kept, its coverage is partial, and the
    coverage note says `brakeman reported N error(s) of its own while it scanned`. The
    entries themselves are not shown; to see which files, run `brakeman` on the same tree and
    read the Errors section of its report. A run with errors and no warning exits 7 and is
    recorded missing, as before:
    INCONCLUSIVE. Neither is certified.
  - **dependency-check:** a report with `scanInfo.analysisExceptions` is partial in the same
    way. dependency-check exits 14 when it writes one, and a driver run records that as
    missing, so this changes only a capture you hand to `--tools-dir` or a baseline.
  - **cargo-audit:** a report whose `found` or `count` disagrees with its list fails.
    cargo-audit builds both from the list, so `count: 3` beside an empty list is a report cut
    short. One that leaves them out is read by its list, as before.
  - **roslyn-secguard:** a log with no run, or a run with no `results`, is no longer a valid
    empty capture. The pinned scanner always writes one run and its `results` array. With
    nothing else readable in the capture, the scanner fails (#3845).
- **SARIF: a log with no run, or a run with no results, is no longer a clean scan (#3906).**
  For the scanners on the shared SARIF converter (bandit, gitleaks, gosec, semgrep, trivy),
  `{"runs": []}` and a run with no `results` key read as a scan that found nothing: `empty`,
  PASS, certified. Neither says that a scan finished.
  - Both now fail the scanner, with `expected at least one run` or `expected an array at
    runs[0].results`. The run is INCONCLUSIVE, coverage is not certified and `security_gate`
    exits 2.
  - A clean scan is one run with an empty `results` list. Each of the five writes exactly
    that for a clean target at its pinned version (bandit 1.9.4, gitleaks 8.18.4, gosec
    2.29.0, semgrep 1.186.0, trivy 0.76.2), read from its source. None leaves the list out,
    so none is excepted.
  - Semgrep's Dockerfile-only pass is no longer merged into a run that leaves `results` out.
    The merge used to write an empty list there, which would have made the same capture fail
    in a tree with no Dockerfile variant and pass in a tree with one.
  - roslyn-secguard has its own adapter and is not changed.
- **SARIF: a wrong-typed value in a location no longer reaches the report (#3833).** For the
  scanners on the shared SARIF converter (bandit, gitleaks, gosec, semgrep, trivy), a result's
  `uri` and `startLine` went into the finding as written. A `uri` of `12` gave
  `location.file: 12`, and a `startLine` of `"x"` gave `line_start: "x"`. The report schema
  allows neither.
  - The finding is kept, at its own severity, and gates as any other. A `uri` that is not a
    string leaves `location.file` empty. A `startLine` that is not a positive whole number
    leaves `line_start` absent.
  - A finding whose `uri` could not be used is counted in `meta.tools.unplaceable`, the count
    SpotBugs already feeds. There is no new field.
  - **What does not change:** a location that is not an object at all (`locations: [7]`, a
    numeric `physicalLocation`) fails the capture, as it has since #3842. A result with no
    location, or with a location that names no file, is kept with an empty `location.file` and
    is not counted.
- **A capture that is not a regular file fails at once and no longer stalls ingestion
  (#3854).** The ingest opened a capture before its byte cap applied, and `open()` on a FIFO
  with no writer never returns. With one such capture in the tools directory, standalone
  synthesis and `security_gate` waited for ever and produced no outcome. The driver's own
  600-second limit on synthesis was the only bound.
  - A capture is now opened without blocking and through no link, and the open file is
    checked before a byte is read. A FIFO, a directory, a device, a socket or a symbolic
    link fails that scanner with the reason `not a regular file`: the run is INCONCLUSIVE,
    coverage is not certified and `security_gate` exits 2.
  - **If a capture in your tools directory is a symbolic link:** it is no longer read, even
    when it points at a regular file. Copy the file there instead. The runner writes captures
    as files, so a run's own captures are not affected.
  - A directory in a capture's place used to fail with the operating system's message, which
    held the capture's full path. It now has the same fixed reason.
- **SpotBugs: a finding in a method with an array parameter no longer loses the whole scan
  (#3908).** The ingest read every capture as JSON and left off what stood before its first
  `{` or `[`. A SpotBugs report is XML, and it holds each method's JVM signature, where an
  array type starts with `[`: `([Ljava/lang/String;)V` is every `main(String[])`. The
  document was cut at that bracket, SpotBugs failed as `unparseable: syntax error: line 1,
  column 0`, and a run that would have been PASS was INCONCLUSIVE. Never a false PASS.
  - An adapter now says what its capture is (`capture_format`), and one that reads XML gets
    its capture as written. SpotBugs is the one such adapter. Every other adapter reads JSON,
    as before.
  - **If your SpotBugs capture carries colour codes inside the XML:** it now fails. They used
    to be removed from a capture with no bracket in it. Log lines before the document are
    still left off.
- **Five adapters no longer read a document that is not their scanner's report as a clean
  scan (#3905).** Brakeman, cargo-audit, dependency-check, pip-audit and SpotBugs asked a
  capture for its records with a default, so any other document that parsed was a report with
  none: `{}`, an error object, another tool's output, an HTML error page. The capture was
  `empty`, the gate PASS and coverage certified.
  - **Each adapter checks the container its scanner always writes before it reads a record:**
    `warnings` (Brakeman 8.0.6), `vulnerabilities.list` (cargo-audit 0.22.2), `dependencies`
    (dependency-check 10.0.3, pip-audit 2.10.1) and the `BugCollection` root element
    (SpotBugs 4.8.6). Without it, or with one of the wrong type, the scanner is `failed`: the
    run is INCONCLUSIVE, coverage is not certified and `security_gate` exits 2.
  - **The reason is ours and names the place:** `brakeman: expected an object with a warnings
    array`, `dependency-check: expected an object at dependencies[3]`. A record that cannot be
    read used to fail with Python's own error text, which can quote the capture and was stored
    in the report. It now says `could not read warnings[3]`.
  - **pip-audit:** a dependency with neither a `vulns` list nor a `skip_reason` is malformed.
    It was read as a dependency with no advisory.
  - **SpotBugs:** a capture that holds only colour codes fails. It read as a report with no
    bug.
  - **The unmapped-severity warning no longer prints the scanner's word as written.** A
    severity word with no place in the map is graded INFO with a warning on stderr that
    quoted it. The word is the scanner's, and a target can shape it, so it is redacted and
    cut to 200 characters first.
  - **What does not change:** the scanner's own report of a target with nothing to report is
    `empty` and certified, and a report with findings keeps them. A dependency-check
    dependency with no `vulnerabilities` key is one with none.
- **osv-scanner and roslyn-secguard: a capture in which nothing can be read fails the scanner
  (#3845).** Since #2105 a malformed record in one of these captures is counted, the readable
  records beside it are kept, and the report does not certify. When nothing beside it was
  readable the outcome was the same: the scanner was `empty`, the gate PASS and
  `security_gate` exited 0, with only certification withheld. A selected scanner wrote output
  nobody could read, and CI was green.
  - **At least one malformed record and no readable record: the scanner is `failed`.** The
    reason is `N malformed record(s) and no readable record: nothing in the capture could be
    read`. The gate is INCONCLUSIVE, coverage is not certified and `security_gate` exits 2, as
    for torn JSON and as the shared SARIF adapters have done since #3842. The capture's
    `file_coverage` facts are kept beside the reason.
  - **A record is readable when the adapter read it to its end and found nothing malformed in
    it, at any depth.** It need not lead to a finding: a Roslyn compiler diagnostic dropped by
    policy, an OSV package with no advisory, and a run with an empty list of results are
    readable.
  - **What does not change:** a capture with any readable record is partial as before, with
    its findings kept. A valid report with no results is `empty`, complete and certified.
  - **If your CI ran green on such a capture:** it now fails with exit 2. Examples are
    `{"runs": [null]}`, `{"runs": [{"results": [null]}]}` and `{"results": [null]}`.
- **bundler-audit: output nobody could read no longer counts as a clean scan (#3862).** The
  adapter's text reader searched a capture for advisory blocks and took everything else for
  nothing. A torn block, an error message, or colour codes and nothing else held no advisory,
  so the capture was `empty`, the gate PASS and coverage certified, with exit 0. Panopticon
  asks bundler-audit for JSON; this is the reading of a capture that is text instead.
  - **What is a reading now.** The line `No vulnerabilities found` alone, which is `empty` as
    before. Or complete advisory blocks closed by `Vulnerabilities found!`, each read in
    full. The format is the one bundler-audit 0.9.3 prints, the release the tools image pins.
  - **Everything else fails that scanner, with the reason in the report.** A block with a line
    missing or out of order, a line that is no line of a report, a report with no last line
    (cut short between two advisories), a last line that does not agree with the blocks
    before it, and blank or colour-only output. The run is INCONCLUSIVE where it would have
    been PASS, and its coverage is not certified. The reason names line numbers and fields;
    it repeats nothing the scanner wrote.
  - **Text before the JSON fails too.** The ingest reads a capture from its first `{` or `[`,
    so a text report with advisories followed by `{"results": []}` was read as that empty
    JSON report. A capture with any line of the text report before its first bracket now
    fails. A banner that holds no such line is still left off.
  - **If you relied on the text reading:** three things it accepted now fail. Advisory blocks
    with no `Vulnerabilities found!` after them. A report with an `Insecure Source URI
    found:` line, which the text reader makes no finding of (the JSON report carries it). And
    a whole report with the download or update banner before it (`Download ruby-advisory-db
    ...`, `Updating ruby-advisory-db ...`): the banner is no line of a report.
    `--verbose` output and bundler-audit 0.7's block (an `Advisory:` line) were never read:
    they counted as a clean scan, and now fail.
  - **An advisory with a GHSA and no CVE is read.** The old reader needed a `CVE:` line in
    every block, so such an advisory was dropped from a text report unsaid.
  - A zero-byte or blank capture was already refused by the ingest (`empty output file`). The
    adapter now refuses one too.
- **What the `--severity` floor left out is shown where a reader looks (#3885).** The report
  has counted it since #3882, in `meta.coverage.severity_floor`, and nothing else said so: a
  driver run does not relay the line synthesis prints on stderr. A reviewer's claim filed at
  CRITICAL, lowered by the severity rules and left out under `--severity high`, was simply
  not there.
  - The terminal summary has one line when the floor left something out: `**Severity floor:**
    --severity high left out 3 finding(s) published below it (1 filed at or above it, lowered
    by the severity rules)`.
  - The HTML page says the same sentence under the severity cards, beside the `--fail-on` it
    ran under.
  - With no floor, or when it left nothing out, neither says anything. Not a gate or coverage
    matter: what the floor leaves out is what the operator asked not to see.
- **Tests: four gaps in the usage accounting are pinned (#3770).** In each the code was right
  and a mutant passed every test. Tests only; no product code changed. None of the four touches
  a finding, the gate or certification: what they protect is the published `meta.cost.tokens`.
  - A phase with one measured launch beside an unmeasured one keeps its figure in every phase,
    not only in review.
  - On agy and Gemini, an envelope's own `usage` is not replaced by the per-model statistics
    beside it, in either order, and an explicit zero is a measurement.
  - A count of `Infinity` is no count: alone the launch is unmeasured, and beside a real
    counter that counter is still read.
  - A boolean in a model's figures is neither a token count nor a cost.
- **Tests: the run-lock tests no longer share a state folder (#3873).** A lock file is named
  by its root's device and inode and is never removed, and a folder made after another is
  deleted is handed the same inode. With one state folder for the whole suite, one test
  failed once in CI on a lock file an earlier test had left under its root's name. Each test
  in the file now has its own. No product code changed, beyond one sentence of documentation.
  - A real run was checked for the same thing. A leftover lock file that nobody holds refuses
    nothing: the next run on a folder with that inode takes it and writes its own record.
  - One case does refuse, and `run_lock` now lists it under what the lock does not cover: a
    process still running on a deleted target holds the lock of a new folder that reuses its
    inode. The run is refused until that process exits, and the refusal names it. Both cases
    have a test.
- **Tests: six guards in redaction and the CI runners are pinned (#3758).** Each guard was
  right, and removing it left every test green. Tests only; no product code changed.
  - The fixture runner exits with pytest's exit code: `main()` returning 0 whatever the tests
    did now fails a test, and so does a script that calls `main()` without exiting by it.
  - The issue filer hands `create()` a scrubbed title and body: a credential and a local path
    in a finding are checked on what reaches it.
  - A stored reply keeps nothing from a private-key header whose END is missing or lies past
    the scan horizon.
  - The fixture runner's `run()` raises on a command that fails, so a failed image build stops
    the run before any test.
  - A Python version that reported no shard manifest at all is a partition error.
  - The Bearer rule masks `bearer`, `BEARER` and any other letter case.
- **Tools image Node closure: the minimatch and glob advisories are out, by two overrides
  (#3891).** Dependabot could fix neither. No scanner version changes: ESLint, the security
  plugin, the TypeScript parser and the SARIF formatter are the releases they were.
  - `minimatch` 11.0.9 -> 11.0.10 (GHSA-3924-r96c-gp9w, low), by moving the override this repo
    already holds it with. The closure does not grow: 11.0.9 needed the same two packages.
  - `glob` 7.2.3 is no longer installed (GHSA-c6wh-w8c3-cv3g, medium). It came in through
    `rimraf` 3, which only `flat-cache` 3 asked for, and that came from the ESLint 8 the SARIF
    formatter nests, not from the ESLint 10 the image runs. A `flat-cache` override to 4.0.1,
    the release ESLint 10 already uses, takes `rimraf`, `glob` and six more packages out. The
    closure is 131 packages, from 140. Nothing runs the nested ESLint 8: the formatter takes
    `eslint` from the CLI that loaded it, and the adapter does not use the formatter. This also
    closes the limit #3419 accepted, that `glob` 7 throws on wildcard patterns under
    `minimatch` 11: the one path that could reach it is no longer installed.
  - ESLint through the old and the new closure gives byte-identical output on the JavaScript
    fixture and on a small JavaScript and TypeScript sample, in the adapter's JSON format and
    through the SARIF formatter. `npm audit` reports 7 vulnerable packages before and none after.
- **An effort in a model override is refused on a host that reads none, and `setup --reset`
  clears the settings copies (#3897).** Two leftovers from #3893. Neither changes a Claude, Codex
  or agy run.
  - With `PANOPTICON_MODEL_<ROLE>='{"effort":"high"}'` and no `--host` on the command line, a
    Gemini, Kimi or generic run ignored the effort and also lost the role's model, so the
    reviewer ran on the CLI's default model with nothing said. The override is now refused when
    the entry is built, with the sentence the start check already gives once the host is known.
    The same holds for a model and an effort together, and for Codex's `model_reasoning_effort`.
  - `driver setup --reset` now removes `.panopticon/host-settings-effort/` with the settings
    file it is copied from. A link planted at that name is removed and never followed.
- **Claude agents run at an effort the run sets, and the report records it (#3893).** Panopticon
  named no reasoning effort for its Claude agents, so each ran at whatever level its operator had
  last saved with `/effort` for that model. Two operators got different reviews from the same
  version and profile, at very different cost, and the report did not show why.
  - **Every Claude role names an effort in `model-profiles.yml`: `medium`**, the documented
    default of all four models. `setup_scan` has one too; it inherits the session's model and
    would otherwise inherit its saved effort.
  - **A headless launch sets it as `CLAUDE_CODE_EFFORT_LEVEL`**, which Claude Code reads above
    an agent's `effort:`, `--effort` and the saved settings. It is set in the child's
    environment and also in the `env` of the settings file the launch names, because an `env`
    entry in the operator's user settings replaces a variable the child merely inherits. That
    file is a per-level copy of the armed `host-settings.json`; the guards arm the file they
    always did. `--effort` rides on the argv where the CLI advertises it. A level the operator
    exported is replaced for the child, and the loop says so once on stderr.
  - **The setup scan, the write canary and the output-shape probe launch the same way.** The
    setup scan's entry now carries its effort; its model stays unbound.
  - **Still outside the run's control:** managed (enterprise) settings, and a `maxEffortLevel`
    cap in user or managed settings, which lowers a level above it.
  - **Session mode.** The shipped workflow passes each entry's effort on its launch, and each
    registered agent names its role's in its frontmatter. Run `--emit-host-agents claude` again
    after upgrading. The run cannot set the session's own environment, so when the session was
    started with `CLAUDE_CODE_EFFORT_LEVEL` the loop prints a NOTICE that it wins.
  - **To change a role's effort**, set `PANOPTICON_MODEL_<ROLE>` to
    `{"model":"<model>","effort":"<level>"}`, or to `{"effort":"<level>"}` alone. An override
    that names only one of the two keeps the role's own for the other. A value that is not
    `low`, `medium`, `high`, `xhigh` or `max` is refused.
  - **The report** carries `requested_effort` beside the model in `meta.models_used` and
    `meta.cost.dispatches`, from the ledger rows of a headless run. It is what the launch asked
    for; Claude Code reports no effort back.
  - One refusal is new: Codex's `model_reasoning_effort` in an override is refused on a Claude
    run at use as well as at start, as it already was on agy.
- **Codex CLI 0.177.3 runs again, and a refuted tool-policy check says what changed (#3892).**
  With 0.177.3 every Codex run stopped before its first model call. The CLI changed two names on
  its tool surface, so the three isolation checks were refuted, as they should be for a surface
  nobody had read. The run then told the operator to register shells that were registered, and
  attempted every entry three times.
  - **The probe accepts the 0.177.3 surface, whole.** The "ask the user" tool is no longer the
    direct tool `functions.request_user_input`; Code Mode lists it as
    `message_user__request_user_input`. And Code Mode has one more global, `content`, an output
    helper beside `text` and `image`: in Codex's source at `rust-v0.177.3` it normalises one MCP
    content block and hands it to the sink `text` uses, taking inline text, image and audio only
    and rejecting a file reference.
  - **A measurement must be one known surface in every part.** The older surface is still
    accepted, since no default role names a model that needs the newer CLI. The two are never
    joined: both "ask the user" tools, neither of them, or one surface's tools under the other's
    globals are each refuted. One more tool, global or MCP server refutes as before. What each
    check reads is unchanged: one more global alone refutes the write-surface proof, as it always
    has, and not the other two.
  - **One refusal, before any launch, that says what is true.** When every shell is registered
    and the run's tool-policy check is not proven, `driver loop --host codex` now stops once and
    says so, with what the check found: the nearest known surface and each tool or global that
    differs from it. It compares each shell with the one this version emits. A stale or damaged
    shell is named with `--emit-host-agents codex`, which fixes it; with every shell current it
    says that registering them again changes nothing.
  - **The posture line has a Codex remedy for the tool policy.** It printed Claude's: the emit
    command outright, "start a fresh session", and `--allow-unenforced`, which lets no reviewer
    launch on a host that is enforced-only. It now says how to tell a stale shell from a CLI
    whose tool surface is not known, and that `--allow-unenforced` does not help a review run.
    The read-scope line beside it no longer orders a registration that may be current.
  - The probe change is a commit of its own and applies alone to a checkout from before it. No
    Codex was launched for this; the live check on 0.177.3 is still to be run.
- **Tools closure re-resolved: eight of Dependabot #3869's nine bumps; Semgrep stays at 1.186.0.**
  - Taken as offered, in `requirements-tools.txt`: cryptography 50.0.2 -> 51.0.1;
    cyclonedx-python-lib 11.12.0 -> 11.14.0; filelock 4.3.1 -> 4.3.2; httpx 0.28.1 -> 0.29.0;
    idna 3.20 -> 3.21; platformdirs 4.14.8 -> 4.14.9; pydantic-settings 2.16.3 -> 2.16.4;
    uvicorn 0.54.0 -> 0.55.0. No other pin moves and the closure is still 92 packages.
  - Not taken: semgrep 1.186.0 -> 1.188.0. Two reasons. It cannot move alone: 1.188.0 requires
    OpenTelemetry 1.45 and 0.66b where 1.186.0 requires 1.37 and 0.58b, and it adds
    `opentelemetry-instrumentation-logging`. Resolved with it, the closure moves ten OpenTelemetry
    pins, gains three packages and loses three (`importlib-metadata`, `zipp`,
    `ruamel-yaml-clib`). And it changes what rules match, by its own release notes: a rule's
    `paths.include` or `paths.exclude` pattern with a slash inside it is now read from the
    project root and no longer at any depth, `$...X` inside a list literal now binds where it
    matched nothing, and `...` inside a list or tuple pattern stands for any number of elements.
    In the pinned rule pack `third-party-action-not-pinned-to-commit-sha` includes
    `.github/workflows`, which is such a pattern. That move wants a PR of its own that compares
    the two releases' findings.
  - So the advisories Semgrep's pins hold open are unchanged (`mcp==1.29.0`,
    `opentelemetry-api~=1.37.0`, `wcmatch~=8.3`). Semgrep 1.188.0 keeps the `mcp` and `wcmatch`
    pins and moves the OpenTelemetry one to `~=1.45.2`.
  - None of the eight is on the path of a scan's findings: `cryptography` comes in through
    `pyjwt`; `httpx`, `pydantic-settings` and `uvicorn` through `mcp`; `cyclonedx-python-lib`,
    `platformdirs` and `filelock` through pip-audit, for its CycloneDX format and its cache;
    `idna` through `requests` and `httpx`. The old and the new closure, each installed with
    `--require-hashes --no-deps`, pass `pip check`, and on the same small input Semgrep's SARIF
    is byte-identical and pip-audit's JSON names the same packages, advisories and fix versions.
  - The closure was re-resolved with `uv pip compile` for Python 3.12 on both linux architectures
    (identical results), and `bump_pins.py requirements --write` wrote the digests. Only the
    eight moved pins' digests changed.
- **Security: a target's names and a config's values are redacted before they are cut.** The
  last five places with the order the entry below describes, cut and then redact. Each bounds
  a text for a record the report or a run status carries, and the report's own redaction ran
  after the cut: a scanner rule's name in the suppression tallies and its label in the repair
  disclosure, a committed config's key or value recorded with a refusal, an app trace row's
  reason, a readiness warning carried on each status, and a setup limitation's detail. Each
  is redacted whole and then cut. A value that fits is as it was.
- **Security: text is redacted before it is cut outside the report too.** #3864 made the
  report redact a value whole before bounding it, because a credential that a cut splits is a
  fragment no pattern recognises. The same order, cut and then redact, or cut and never redact,
  stood in places that are not the report: driver and adapter messages, the dispatch ledger,
  two prompts, probe details and run-folder records. None of them puts a finding's text into
  `report.json`, the HTML page, `verify-queue.json` or the terminal summary.
  - **Where the whole text is at hand it is redacted whole, then cut:** a host CLI's or an
    agent's words quoted in an error, a scanner's stderr excerpt, docker's in an egress error,
    a scout's unknown domains in the coverage record, and a probe's detail.
  - **A read that was already cut keeps nothing of the unit the cut went through:** the line,
    or with no line break near the cut the quoted string, or the word. That is the rule for a
    scanner capture stopped at its size cap, a stderr drain that keeps its last megabyte, a
    phase child's captured output, and a refused reply over 4 MiB. A private key the cut split
    is dropped from either side, in a capture the cap cut as well.
  - **The guard hooks have no redactor,** by design, so where a hook bounds a denied call's
    arguments or its own reason it applies the same rule, and the ledger redacts what the hook
    left. A value with no line break, quote or blank in what the cut leaves is not kept in
    part: a marker with its length stands in its place. The ledger now redacts every value of
    a denial row, whatever the host calls the arguments; it redacted `tool_input` only.
  - **Two prompts change for a claim that holds a credential.** The advisor is handed a
    claim's description, category and override reason redacted, and the reviewer a scanner
    hit's rule and title. A text that fits is redacted as the report redacts it. One that is
    cut also keeps nothing after a private-key header with no end, so it can show less than
    the report does, and is marked as cut. A claim's id and location and a hit's path are
    untouched: the advisor is matched by the first, and the files are found by the others.
  - Messages that printed outside text as it came are redacted: a failed entry's error on the
    loop's stderr, the usage collector's notes, an ingest error, a capture that could not be
    run, and a scanner's unmapped warning type.
  - **Limits.** `guard-denials.jsonl`, the hooks' own file in the run folder, holds a reason as
    the hook wrote it, since the hook cannot redact; the ledger's copy is redacted. In a
    bounded read, a cut run of more than 64 KiB with no line break, quote or blank in it is
    kept as cut. Two patterns are wider than the unit dropped: a bearer token on the line
    after the word `Bearer`, when the head lost ends exactly between them, and a quoted
    `GEMINI_API_KEY` value with blanks in it, when its quote lies outside the window. Each
    needs the cut to fall in one place in a read of over a megabyte.
- **The dev tools start under `python3 -I` and `-P` (#3826).** Both modes leave a script's
  own directory off the import path, and the tools under `devtools/` import each other by bare
  name, so nine of them stopped with `ModuleNotFoundError` before they could print `--help`:
  `matrix_stability`, `bump_pins`, `report_pin_bump`, `report_model_sweep`, `file_issues`,
  `file_fixmes`, `code_scanning_audit`, `reconcile_apply` and `triage`. Isolated mode is how
  an operator keeps the working directory and the `PYTHON*` variables out of the import path
  while a tool reads a report or a requirements file they point it at.
  - `skill/scripts/_bootstrap.py` is still the one place that writes `sys.path`. It now takes
    directories to keep on the path, and `devtools/_skill_bootstrap.py` hands it the tools' own
    directory: after `skill/`, once, and left where it is when it is already there. It is
    never the working directory.
  - `bump_pins.py` did not run the bootstrap, having no skill import of its own. It does now.
  - Nothing changes for a tool run the documented way, without either flag.
- **`--severity` and `--max-verify` read the severity a finding is published at (#3880,
  #3878).** Both read the severity its reviewer claimed, before the override rules moved it. A
  reviewer's finding filed below its code's default is published at the default: with no valid
  override since OCRDb 0.7.0 (#3856), and with an override that gives no reason on any catalog.
  - **`--severity` dropped a confirmed finding that would have been published CRITICAL.**
    `SEC-A2A` (default CRITICAL) filed LOW, under `--severity medium --fail-on critical`: both
    advisors were asked and confirmed it, and the report had no findings, a gate that passed and
    `coverage_certified: true`. It is in the report at CRITICAL now, and the gate fails.
  - **This changes results the other way too.** The floor is the minimum severity to include in
    the report, and it reads the published severity and nothing else. A claim filed at or above
    the floor that the rules lower to below it was in the report, under the floor: `COD-A1A`
    (default MEDIUM) filed CRITICAL with no rung is published MEDIUM, and was shown under
    `--severity high`. It is left out now, as any other finding published MEDIUM is. A claim
    the floor leaves out cannot fail a gate either, even one set below the floor: that claim,
    confirmed, failed `--severity high --fail-on medium`, and the run passes now.
  - **The report counts what the floor left out,** which it never did:
    `meta.coverage.severity_floor` is `{level, left_out, claimed_at_or_above}`, and null with
    no floor. `left_out` is the findings published below the floor. `claimed_at_or_above` is
    how many of those were filed at or above it and lowered by the rules. Synthesis prints the
    same in one line on stderr.
  - **`--max-verify` kept a claim filed HIGH and cut one published CRITICAL.** The verify queue
    was ordered by the claimed severity and the cap cuts its tail. It is ordered by the
    published severity, so a cap cuts from the bottom of what the report will show. With
    `--max-verify 1`, a HIGH and a `SEC-A2A` filed LOW in one cell: the HIGH was kept and the
    claim published CRITICAL was cut and left unverified, INCONCLUSIVE. The CRITICAL is kept
    and confirmed now, and the gate fails.
  - **A claim the rules lower no longer takes the slot of a higher one.** `COD-A1A` filed
    CRITICAL (published MEDIUM) took the only slot from a HIGH that both advisors would have
    confirmed: INCONCLUSIVE at `--fail-on high`, where the uncapped run fails.
  - **The queue compares the published severity first.** It put a corroborated or reinforced
    HIGH ahead of an uncorroborated CRITICAL, so a cap could cut the CRITICAL. Corroboration
    now orders findings only among those published at one severity. An entry's `priority` in
    `verify-queue.json` is read on the published severity too.
  - `meta.coverage.verdicts.cut_at_gate_level` counts by the same severity. A cut claim filed
    LOW and published CRITICAL was counted as below a gate at CRITICAL.
  - With neither flag a run publishes the same findings, at the same severities and with the
    same verdicts; only the order of its verify queue moves.
  - Both flags read the severity before the two later caps (#3231), which lower to MEDIUM an
    unverified heuristic scanner HIGH or CRITICAL and an unwitnessed `TST-A1*` HIGH. The
    override rules do not move a scanner's finding, so for one nothing here changes.
- **`driver persist` and crash recovery name a catalog they cannot read (#3881).** Since #3875
  the check of a backup advisor's reply reads the OCRDb catalog. A catalog that could not be
  read, or was not there, ended `driver persist` in a Python traceback, and a `driver loop`
  that was recovering a crashed batch the same way.
  - `driver persist` prints one line, `driver persist: OCRDb bundle unreadable: ...`, and exits
    2. The reply is not judged: it is not written, not kept as a refused reply, and nothing is
    charged for it. With the install put right, the same reply is taken.
  - A resume that is recovering a crashed batch ends with `status: error` and the same named
    message, before anything is taken back: the crash record, the ledger and the settled
    artifacts are as they were, and the next resume recovers as it would have.
  - It needs a broken install, and it was never a silent skip.
- **The OCRDb catalog is 0.7.0 (#3856).** `skill/reference/ocrdb-0.7.0.json` is the release
  asset, byte for byte, in place of 0.6.0. It has 457 codes, 59 more than before, among them the
  new area `COD-H`. Every code now has a `severity_range` and `criteria`, and every domain, area
  and category has a guide. No code that 0.6.0 had changed its name or its default severity.
  The bump changes the catalog and one constant, `ocrdb.BUNDLE_VERSION`. No prompt, phase or
  synthesis code changed. What follows is the catalog taking effect through code that was
  already there:
  - **A reviewer's severity is held to its code's range (#3330).** Until now no shipped code
    had a range, so a claimed severity stood unless it sat beside a `severity_override` with
    no reason. Now a coded reviewer finding whose severity is not its code's default is
    published at the default, unless its override gives a reason and cites the rung that
    reaches the severity it claims; it never goes above the range's ceiling or below its
    floor, except down by one of the controlled modifiers. `COD-A1A` claimed HIGH with
    nothing beside it is MEDIUM; with `"rung": "raise_when[0]"` and a reason it is HIGH.
    Scanner findings, findings with no code, a severity nobody could read and the doc-tree
    policy's INFO are as they were. `skill/docs/guide/evidence.md` has the rule. Two things
    follow for anyone comparing runs across the bump:
    - **Claims move at every level, HIGH as well as CRITICAL.** A coded claim with no
      `severity_override` goes back to its code's default, and 5 codes default to CRITICAL,
      75 to HIGH, 247 to MEDIUM, 118 to LOW and 12 to INFO.
    - **Only 21 of the 457 codes can be published at CRITICAL:** 16 in SEC, 3 in COD and 2 in
      AGT. No code in ARC, DAT, LNG, TST, ACC, OPS or QAL has a ceiling of CRITICAL. So at the
      default gate (`--fail-on critical`) a reviewer finding under a catalog code of those
      seven domains, with a severity that could be read, cannot fail a run, whatever its
      reviewer claims. Three kinds still can: a finding with no code, one whose code the
      catalog does not hold (a `-X0X` code among them), and one whose severity nobody could
      read (#3860).
  - **The domain ceilings (#3754) lower no coded finding further.** Each code's own range is at
    or under its domain's ceiling and is applied first, so `severity_ceiling` is no longer
    written for a coded finding. The table stays for what it still decides: a claim with no
    code from one of the four domains, rated above the ceiling, is flagged
    `severity_outside_range`.
  - **The reviewer's and the advisor's prompts carry more of the catalog.** The code menu
    opens with the domain's guide, shows each code's default with its permitted range and
    rungs, and points at an all-domain routing guide that the review phase now writes into
    the run folder. Every code has criteria, where 129 had. The largest menu and criteria
    together are 87 KB (COD), where they were 12 KB (DAT).
  - **On Linux a COD cell fits an argument host only well under the caps.** agy and kimi take
    the prompt as one argument, with a budget of 96 KiB (98,304 bytes) there (#3861). The COD
    prompt is about 96 KB before its first file or claim. Measured under a 16-character review
    root; the prompt names each file by its full path, so a longer root leaves less:
    - **The reviewer.** A 10-file cell is 96,205 bytes and fits. A cell at the caps, 48 files
      and 48 tests, is 98,292 bytes: 12 under the budget, and over it under a longer root.
    - **The advisor.** No COD part fits with the room a retry's note needs (3,155 bytes), so
      every COD cell is cut to one claim a part. With 10 files a part fits while its claim's
      description is under about 1,500 characters, and is over at the 2,000-character cap.
      With 48 files it fits only under about 360 characters.
    - A prompt that is over is refused by name (`prompt-too-large`), not launched. A part that
      fits has no room left for a retry's note.
    - On macOS agy has 176 KiB (#3871): the reviewer at the caps fits with 80 KB to spare, and
      an advisor cell of 25 claims at the caps is cut into one to five parts that each fit
      with the room a retry needs.
    - Hosts that read the prompt on stdin (claude, codex, gemini) are not affected.
  - **Seventeen codes are about a credential, where twelve were (#3863).** The set is read off
    the catalog's names. `SEC-B3D`, `SEC-B3E`, `SEC-B3F`, `SEC-C3E` and `SEC-H3D` join it, and
    a finding under one of them keeps its severity under a doc tree.
  - **Reports are stamped `meta.ocrdb_version: 0.7.0`.**
  - **Finish a run that is in flight, or start it again with `--reset`, before updating.**
    Nothing pins a run to the catalog it started on. A run begun on 0.6.0 and resumed after
    the update goes on with 0.7.0 and says nothing: cells already reviewed were shown the old
    menu, and their findings are then held to the new ranges.
- **Whether an advisor is asked about a claim is decided on the higher of its claimed and its
  published severity (#3875).** Whether a review cell gets a primary advisor, and a confirmed
  claim a backup, was scored on the severity the reviewer claimed. The report publishes the
  severity the override rules leave, which can be higher, and it is raised after the verify
  phase has passed the claim by. The score now reads the higher of the two, in every place that
  scores: the verify phase's primary and backup rounds, its check that the phase is done, the
  check of a backup reply against the claims it was handed, and the report's count of what was
  owed an answer. Only the decision to ask changed: the advisor is still shown the claim as
  its reviewer filed it, with the severity claimed.
  - **On OCRDb 0.6.0, which had no ranges, one kind of claim moved:** a claim filed below its
    code's default with a `severity_override` that gives no reason. The override is dropped and
    the claim is published at the default. `SEC-A2A` (default CRITICAL) filed LOW that way was
    published CRITICAL and unverified, no advisor was asked, and the gate passed with
    `coverage_certified: true`. It now goes to the primary advisor and, confirmed, to the
    backup. Filed MEDIUM that way and confirmed by one advisor, it failed the gate without the
    second opinion a CRITICAL gets; it now gets one, and a backup that rejects it discards it.
  - **With OCRDb 0.7.0 (#3856, above) it is the common case.** Every claim filed below its
    code's default without a valid override is raised to the default by the range rule
    (#3330), and is asked about as that.
  - **Nothing that was verified stops being verified.** A claim the rules lower is scored on the
    severity its reviewer wrote, as before.
  - **A claim under a planning-doc tree (#487) is scored on a severity the report will not
    publish.** The verify phase scores a cell as it was filed, and the doc-tree policy's INFO
    is applied in the report. `SEC-A1A` (default HIGH) filed LOW under `src/plans/` is asked
    about as HIGH and is still published INFO. That fails closed: an advisor is asked about
    a claim that could not have gated.
  - **A claim that was owed an answer and has none makes the run INCONCLUSIVE** and its coverage
    not certified, where it passed as certified.
  - The published severity does not change. A run that holds such claims launches more advisors.
  - The verify phase's done check and the backup reply check now read the catalog, and refuse
    one they cannot read by name (`OCRDb bundle unreadable`).
- **The OCRDb guide's search example works on Codex (#3876).** With a catalog that has guides,
  a reviewer's and an advisor's prompt points at an all-domain routing guide and prints two
  searches to copy. The first was `grep '^SEC-A1' <guide>`. A reviewer on Codex has one search
  tool and it matches a literal substring, so `^SEC-A1` found no row and gave no error, which
  reads as "there is no such code". The example is now `grep 'SEC-A1' <guide>`, which finds the
  rows either way. No shipped catalog has had a guide, so the line has not been shown on a real
  run; OCRDb 0.7.0 (#3856) is the first that has one.
- **agy's prompt budget is 176 KiB on macOS (#3871, part 1).** agy takes its prompt as one
  command-line argument, and its budget was 96 KiB everywhere, from Linux's limit on one
  argument (131,071 bytes). With the OCRDb 0.7.0 catalogue a COD prompt is about 95 KB before
  its first claim, so most COD cells on agy would be refused as `prompt-too-large`.
  - **agy cuts a long prompt itself, without an error.** Measured on macOS on 2026-12-11 with
    `gemini-4-carbon`: a 520,142-byte prompt launched and the envelope said SUCCESS, but the
    model was handed the first 191,985 bytes and then `<truncated 328562 bytes>`. The cut is at
    192,000 bytes, and agy counts some text of its own against it. macOS's own limit, `ARG_MAX`
    (1 MiB for the arguments and the environment together), is far above that.
  - **So the budget for agy on macOS is 176 KiB (180,224 bytes),** 11,776 bytes under the cut.
    Linux and every other platform keep 96 KiB, so on Linux those COD cells are still refused,
    by name and without a launch, until the second part of #3871. A test holds every agy budget
    under the cut.
  - **Only agy moves.** kimi has not been measured past Linux's limit and keeps 96 KiB
    everywhere. claude, codex and gemini read their prompt on stdin and are unchanged.
  - **agy's budget is no longer the same on every platform,** as #3861 said every budget was.
    On macOS an agy advisor cell that was cut below 25 claims a part to fit 96 KiB now gets
    larger parts, up to 25. A cell's `part_size` is still recorded at its first dispatch and
    kept, so a run resumed on the other platform cuts its parts where it did: parts sized on
    Linux all launch on macOS, and a part sized on macOS that is over 96 KiB is refused on Linux
    as `prompt-too-large`, which closes its cell until `--reset`.

- **Under a doc tree a finding is INFO, and stays INFO (#3863).** The planning-doc policy
  (#487) publishes a non-secret code finding under `docs/*`, `specs/*`, `plans/*` or
  `--doc-paths` at INFO. The override and range rule ran after it, saw an INFO off the code's
  default, and reset the finding to that default. It was published at the default again,
  `SEC-A1A` at HIGH, and failed the gate at `--fail-on high`, while `doc_policy.downgraded_from`
  and `meta.coverage.doc_policy.downgraded` still said the policy had applied.
  - **On the shipped catalog (0.6.0)** this took a `severity_override` object with no reason
    beside the finding: `{}` was enough.
  - **On a catalog whose codes have a `severity_range`** it took nothing. Every coded reviewer
    finding under a doc tree came back at its default, with two exceptions. An override whose
    reason is a controlled modifier left it at INFO. One that cites a rung that lowers the code
    brought it back at that rung's severity: `SEC-A1A` at MEDIUM.
  - A finding its reviewer wrote at INFO was raised the same way.

  The policy's INFO now stands, whatever severity and override were written. The stderr line
  for a no-reason override no longer says such a finding was "reverted to code default".

  **A credential keeps its severity by its code, too.** The policy leaves a finding about a
  credential alone. It told one by a word in the finding's title, category or source, and never
  by its code. `SEC-B3A` (embedded-credential-or-api-key-in-repo) under `docs/`, titled "Live
  AWS access key in deployment guide", holds none of the words, so it was published INFO and
  passed the gate: on the shipped catalog, with no override or with one that gives a reason.
  Where the INFO was reset (an empty override, or any catalog with ranges) the reset hid it, and
  making the policy's INFO stand would have taken that cover away.
  - **By its code.** A finding whose code the catalogue files as being about a credential is
    exempt whatever its title says. The set is read off the catalogue and listed nowhere: a code
    whose name, or whose category's name, holds one of the credential words. On 0.6.0 that is 12
    of the 398 codes: `SEC-B3A`, `SEC-B3B`, `SEC-B3C`, `SEC-B2A`, `SEC-B2B`, `AGT-D1B`,
    `SEC-C2B`, `SEC-C3A`, `SEC-H2A`, `SEC-H3A`, `SEC-H3B` and `SEC-H3C`. The last six are there
    by the word (`csrf-missing-token-protection`, the `token-and-federation` category) and are
    not about a secret someone pasted. They keep their severity under a doc tree, which can
    fail a gate and cannot pass one. A code the catalogue cannot describe, because its name or
    its category is missing, blank or not text, counts as one about a credential.
  - **A few words that hold a credential word are not about one.** The words (secret,
    credential, token, password, API key, private key) count anywhere in a word, as before:
    `authtoken`, `PGPASSWORD`, `SECRETKEY`, `passwordhash`, `password1`. So a finding about a
    tokenizer was read as one about a credential, kept its HIGH under `docs/` and failed the
    gate. A list of 26 whole words no longer counts: `tokenize` and `tokenise` with `-s`, `-r`,
    `-rs`, `-ing`, `-ation` and `-ations`; `passwordless`; `secretary`, `secretaries`,
    `secretarial`, `secretariat`; `secretive`; `secrete`, `secretion` and their forms. A listed
    word excuses only itself (`tokenizer password` still names a credential),
    `tokenizerConfig` reads as `tokenizer`, and a word nobody listed keeps the finding's
    severity. `tokenized` and `credentialed` are not listed: each can describe a real secret.
  - **One catalogue for the run.** The policy reads the catalogue now. `synthesize` reads it
    once, before any rule does, and hands that one to the policy, the verify queue and the
    verdict stage, and the driver's tool-verify queue does the same. A catalogue that cannot
    be read, or is not there, refuses the run with exit 3. That now holds on the
    `--emit-verify-queue` pass as well, which did not check.
  - **A doc path that names no file is counted whatever was written there.** An INFO at such a
    path was left out of `doc_policy.not_a_doc_file` (#3207). It is held to its code's default
    like any finding the policy does not govern, and the report did not say why.
  - **Unchanged.** A secret under a doc tree keeps its severity and is held to its code's
    default and range like any finding. So is a finding whose doc path names no real file under
    the root (#3207), and every finding in redteam mode, where the policy does not apply.
  - **A reviewer cannot claim the policy for its own finding.** `doc_policy` and every key that
    starts with `_` are dropped from an arriving finding, with a line on stderr, as before.
- **Security: text on its way into a report is redacted before it is cut (#3864).** An older
  fault, in 5.2.0 to 5.4.0.
  `inert_text` bounds text on its way into a report, and most of that text has not been redacted
  when it arrives. A cut through a credential leaves a prefix no pattern recognises, so every
  later redaction pass let it through. A key that straddled a bound was published up to the cut,
  all but one character of it at worst: in `report.json`, in the HTML report and in
  `verify-queue.json`, which the advisor's prompt is built from, and for a title or a path in the
  terminal summary too. Two kinds of text were affected:
  - **What a reviewer writes.** A severity nobody could read (bound 100, #2990), `category` and
    `location.file` (2,000), and `impact` and `remediation` (20,000, #1829). The title was
    redacted first (#2971), by a helper that did not read all of a very long one: reviewer
    titles are now redacted whole before any cut.
  - **What a scanner writes, in a capture the driver did not write.** The driver redacts a
    capture before it writes it. A capture put in the tools directory by hand was never
    redacted, and neither is one a target repo commits (`.panopticon/tools/*.sarif`). Its
    titles, rule ids, paths, descriptions, impact and remediation text were bounded the same
    way, and so were the shorter lists built from it, such as the paths a scanner could not
    parse (239). The osv-scanner adapter also kept two bounds of its own, on an advisory's
    `details` (500) and on an ecosystem name (64), which now redact first too.

  A second way led to the same leak in single-line text: the value was sliced at eight times its
  bound and its whitespace collapsed afterwards, which could bring a key cut by that slice to the
  front, with no cut mark.
  - **Now** `inert_text` itself keeps the order, so every caller has it. A value that has to be
    cut is redacted whole, then cut, then redacted again. A private-key block with no end is
    dropped from its header on. `redact_diagnostic`, which bounds a title and the excerpts in
    operator messages, reads all of its text too, so a tail excerpt is the end of the text.
  - **Unchanged.** A value that fits its bound comes back exactly as before and is redacted with
    the rest, as before.
  - **No rule decides by what was cut or masked.** The doc-tree policy (#487) keeps a finding's
    severity when its category or title names a credential, and downgrades only at a path that
    names a file. It is answered from what was written, whole, and not from the text a report
    shows:
    - A credential word counts at any length of category or title, and when the redactor masks
      it. A mask's own name in a category (`[REDACTED_TOKEN]`) is not such a word, and a cut
      never ends one.
    - A path that is not, character for character, the path that was written names no file. That
      is a path that had to be cut or masked, as a cut path named none before, and a path with
      a control character in it, which a report spells out (`\x0a`): the spelling could be the
      name of another file, and was looked up. So does a scanner finding's path that shows a
      mask or the cut mark, whoever left it so. The finding keeps its severity and is counted
      in `not_a_doc_file`.
    - Two older faults go with this. A title has been redacted before the policy read it since
      #2971, so a title whose only credential word was inside something the redactor masks
      (the password in a connection string) lost its exemption, and the finding was INFO under
      a doc tree. And a title was read after its cut, so a word past 2,000 characters did not
      count. Both keep their severity now. A title that quotes a token and uses no such word
      is still exempt by its mask's name, as it has been, and now wherever in the title the
      token is.
  - **Cost.** A value that is cut is read whole by the redactor once: about a second for a
    16 MiB value. A category that long takes two to four seconds in all, and a title four to
    six, because each is also read whole for the answers above. It is the whole value and not a
    window of it because the redactor knows several tokens only by how they end (a JWT's third
    segment, the `@` after a URL's password), and that can be any distance along.
- **A severity nobody could read stays CRITICAL (#3860).** A reviewer finding whose severity is
  not one of the five words, or is missing, is read as CRITICAL, so that it fails the gate as a
  CRITICAL claim does (#2990, #3210). Four later rules lowered that CRITICAL again and the gate
  passed, with the finding still named in `meta.integrity.unknown_severity_findings`:
  - **An override object with no reason.** `"severity_override": {}` beside the unreadable
    severity reset it to its code's default. `COD-A1A` came out MEDIUM and passed at
    `--fail-on high` and `critical`.
  - **The domain ceiling (#3754).** On a TST, ACC or OPS code it was published HIGH and passed
    the default `--fail-on critical`. On a QAL code it was MEDIUM and passed at `high` too.
  - **The coverage-absence cap (#3231).** On a `TST-A1*` code it was capped at MEDIUM wherever
    a claimed HIGH would be.
  - **A code's `severity_range`.** The 0.6.0 catalog had none. On one that has, as 0.7.0
    does (#3856), the finding was reset to its code's default with no override object at all.

  None of the four reads such a finding now. It is published CRITICAL, and it ranks as CRITICAL
  when the findings at one line are merged. A `severity_override` beside it is dropped, with a
  line on stderr: it explains a severity that was never read. Nothing is counted for it in
  `meta.coverage.ocrdb.overrides`.
  - **When it fails the gate.** When it counts for the gate, as for any CRITICAL claim: an
    advisor CONFIRMED it, or the run passes `--gate-unverified`. It then fails at every
    `--fail-on` but `off`. Otherwise it is CRITICAL in the report and does not fail the gate: on
    a NEEDS_MORE_INFO verdict the gate can PASS, and with no answer from the advisor it is
    INCONCLUSIVE. None of that is new.
  - **What this costs.** A reviewer can hold a CRITICAL on any code by writing a severity nobody
    can read: its code's range and its domain's ceiling no longer bring it down. That fails a
    gate and never passes one, and the report names the finding.
  - **Unchanged.** An advisor's REJECTED still removes the finding. A finding with no code, or a
    code the catalog does not know, already kept its CRITICAL. Under a doc tree (`docs/*`,
    `specs/*`, `plans/*`, `--doc-paths`) the finding is INFO, as every severity is there (#487).
    That policy applies in `--security standard`, to a path that names a regular file in the
    tree, and not to a finding whose title or category names a credential. Under
    `--security redteam`, at a path that is no such file, or named as a credential, the finding
    stays CRITICAL and fails the gate as above.
- **A prompt larger than one command-line argument launches, or fails by name (#3861).** The claude,
  gemini, kimi and agy runners passed the whole prompt as one argument, and on Linux one argument
  holds 131,071 bytes (`MAX_ARG_STRLEN`; macOS takes larger ones, and a 163,840-byte argument
  launched there). On Linux a larger one never started: the launch failed with `Argument list too
  long`, was recorded as `could not launch <host>`, and was retried with the same prompt until the
  cell's three attempts were gone. Nothing said it was a matter of size. With the OCRDb 0.7.0 menu
  an advisor with 25 claims is about 159 KB, so this is a prerequisite for that bump (#3856).
  - **claude is handed its prompt on stdin.** `claude -p` with no prompt argument reads it
    there. The argv is otherwise unchanged. codex already did this.
  - **gemini is handed its prompt on stdin.** Its help says `-p` is "Appended to input on stdin
    (if any)", so the prompt is the stdin text, with every `@` escaped as before, and `-p` now
    carries one fixed sentence ("Carry out the task given above.") that keeps the launch
    headless. The rest of the argv is unchanged.
  - **kimi and agy still take an argument.** agy's help gives stdin one use, `--input-format
    stream-json`, which changes the envelope. kimi is left as it was.
  - The help captures these rest on are in `tests/fixtures/host-help/`. The gemini and agy
    captures were taken without their version lines and are named `-help-unversioned`.
  - **Every prompt has a byte budget:** 1 MiB on stdin, a stated bound and not a measured limit of
    any CLI; 96 KiB as an argument, on every platform. Sizes are counted in encoded bytes, of the
    text as the runner hands it over (gemini's has every `@` escaped).
  - **An advisor's claims are split by bytes as well as by count.** A cell's parts were 25
    claims each. They are now the largest equal size, at most 25, at which every part's prompt
    fits the host's budget. The size is chosen when the cell is first dispatched, recorded as
    its `part_size`, and kept on every re-dispatch, so synthesis reads the parts as before.
    Each part keeps about 3 KB spare (the largest note a retry can add to a prompt after a
    refused reply), so a part that fits on its first dispatch fits on its retries.
    On kimi and agy this means more, smaller advisor dispatches for a large cell.
  - **Output change: `prompt-too-large`.** A prompt over its budget is refused before launch. Its
    ledger row has `launched: false` and an `error` that starts `prompt-too-large:` and gives the
    prompt's size, the excess and the budget. It is never retried: a `review` or `verify` cell is
    closed for good in a record of its own (`.panopticon/dispatch-final.json`, which no refund,
    pause or resume reopens and `--reset` clears) and the cell is disclosed as any exhausted cell
    is; an entry of any other checkpoint ends the loop `error`, naming it. Only the runner's own
    refusal counts, recognised by a typed field on its result and never by the message: a host that
    prints the same words failed a launch and is retried. The cell is closed before the refusal's
    ledger row is written, so a part has at most one `prompt-too-large` row; a process killed
    between the two leaves the cell closed with no row, and the reason is in the record.
  - **Not split:** a reviewer's prompt (not an advisor's) has no claims to split, so one over
    its budget is `prompt-too-large`. With the 0.7.0 development bundle the largest menu and
    criteria are about 54 KB, under the argument budget.
- **A scanner capture's strings are never changed before they are parsed (#3852).** Some
  scanners decorate their output with terminal codes (a spinner, colours, a banner line), and
  the ingest removes those so the JSON still parses. It removed them anywhere in the capture,
  inside JSON strings too, and twice. A string that held a raw ESC is not JSON, and the
  capture should not have parsed. With the codes removed it did, with the string rewritten: an
  id written as ESC and then `[REDACTED_TOKEN]` lost its first three bytes, read
  `EDACTED_TOKEN]`, was no longer a mask or a control character, and its finding could be
  confirmed as the project's own with no advisor: a certified PASS at LOW, a FAIL at HIGH.
  Every scanner's capture went through this, SARIF included.
  - Codes are now removed only before the JSON and between its tokens. A string is read byte
    for byte.
  - **Output change, fail-closed:** a capture with a terminal code inside a string now fails
    that scanner, where before it was read with the string changed. Its capture is
    `failed: unparseable`, its coverage is lost and the run's coverage is not certified. A
    gate that would have been PASS is INCONCLUSIVE. FAIL (a confirmed finding at or above the
    threshold, from another scanner) and OFF still take precedence, with coverage uncertified
    in each case. Nothing is repaired, and the whole capture fails, not one finding.
  - Only the codes a tool decorates with are removed: parameters and one letter (`ESC[0m`,
    `ESC[2K`, `ESC[?25l`). A sequence with any other byte, `"` and `\` among them, is left in
    place, and so is a code directly behind the start of one that never ends. Either fails
    the capture. Other escape sequences (OSC, C1) were never removed and still are not.
  - **An ESC before the JSON that starts no such code fails the capture too.** The JSON was
    taken to start at the first `{` or `[` that was no part of a whole code, so the bracket of
    `ESC[`, or one behind a lone ESC, was a start: a capture of the three bytes `ESC[]` read as
    an empty array, a clean run. The capture now comes back whole and does not parse. This
    includes a capture decorated with a sequence that is not removed (an OSC window title,
    `ESC(B`) before its JSON, which used to parse.
  - **A capture in another encoding is not touched.** `json.loads` reads UTF-16 and UTF-32,
    so a SARIF capture in one of them is valid, and its bytes were scanned as UTF-8: in
    UTF-16 the characters U+5B1B U+6D30 are the bytes of `ESC[0m`, and they were removed from
    inside a string, which turned a package's name into the project's own. A capture with a
    UTF-16 byte order mark or any NUL byte is now handed on as it is, with nothing removed
    and no prefix left off. It parses as it stands or it fails; a decorated one fails.
  - **bundler-audit:** its adapter read a capture as the JSON report and, on any error, as the
    older text report. JSON that no longer parses would have been read as text, found empty
    and counted as a clean run. The text reading now applies only to a capture that is not
    JSON at all. These fail, and used to read as empty: JSON that does not parse; an object
    with no `results` array; an array; `null`, `true`, a number or a JSON string. No other
    adapter falls back to a second reading.
  - **If a capture holds bundler-audit's text report:** one with a `{` or `[` in an advisory
    (its title, say) now fails that scanner, and the gate is not PASS. Panopticon asks for
    JSON, and the ingest has always cut a capture at its first bracket, so such a report used
    to be read from that byte on, silently without the advisories before it. This left one
    case: a text report followed by a whole JSON report was still read as that JSON report.
    #3862 (above) fails it. bundler-audit writes JSON from 0.8 on (`--format json`).
  - **What does not change:** a UTF-8 capture with no ESC byte and no NUL byte is read exactly
    as before, but for the bundler-audit cases above. So is one decorated with the codes
    above before the JSON, between tokens or after it, and a string that holds a correctly
    escaped `\u001b`. A Semgrep primary the runner cannot read as it stands is still not
    published without its word (#3842).
- **The guard hooks no longer write bytecode into the install (#3848).** Every guard hook is
  now armed as `<python> -I -B <hook> ...`: the Claude read and write guards, and the Kimi,
  Gemini and Agy hooks. An isolated interpreter (`-I`) reads no `PYTHON*` variable,
  `PYTHONDONTWRITEBYTECODE` among them, so each hook start wrote
  `skill/scripts/__pycache__/guard_rules.*.pyc` beside the hook whatever the environment asked
  for. `-B` is the one setting such an interpreter still obeys. The Codex read broker is
  launched with the same flags; it imports only the standard library and wrote nothing before.
  A hook start that finds no cached copy of `guard_rules.py` now compiles it each time. Over 40
  starts per hook on a loaded host that was 3 to 8 ms at the median, inside the spread of
  single starts (about 50 to 150 ms).
  - **A session an earlier install left armed is not halted by the upgrade.** First contact
    halts (H6) on a guard hook entry in the session root's `.claude/settings.local.json` that
    is not the one arming writes. The entry an earlier install wrote, the same command without
    `-B`, is now read as an install's own as well, and the next arming replaces it with
    today's. Those two exact command strings are the only ones accepted: another policy file,
    interpreter or matcher, other flags, or the same tokens spaced differently still halt.
    Nothing else read an older command. `is_armed`, `install` and `uninstall` match a guard's
    entry by its script path. A headless run folder's settings are rebuilt at every arming.
    The Kimi, Gemini and Agy homes are built for each run, so their probes only ever read a
    command this install has just written. Only the Gemini probe checks that command's flags,
    and it holds them to `-I -B`. The Kimi probe finds its hook by script path, mode and data
    file, and the Agy probe by script path: neither reads the flags, and each still reports
    `proven` for a registration without `-B`.
  - **The test suite holds itself to the same rule.** With `PYTHONDONTWRITEBYTECODE` set, a
    test session now fails at its end if bytecode appeared under `skill/` or `devtools/`, and
    names the files. It also fails, in a section of its own, when a directory under either
    could not be listed, since it cannot then say that nothing was written there. Fifteen
    launches the tests build with `python -I` carry `-B`, and one test that cleared the
    environment keeps the setting for the children it starts. Before this, 17 of the 337 test
    files left bytecode in a clean clone; none does now.

- **An advisory whose record dropped an alias is no longer confirmed as the project's own
  (#3846, follow-up to #3824).** The first-party marker confirms an advisory only when its
  record holds the rule id, package and version whole. An alias is none of those. The record's
  writer leaves out any value the display neutralizer would change, so an alias over 2,000
  characters was left out, a mask inside it was in no text anything read, and the finding was
  confirmed with no advisor: a certified PASS at LOW, a FAIL at HIGH.
  - **Output change**, for osv-scanner and cargo-audit findings with a clean rule id and a
    matching lock entry. Each of these was confirmed and now stays with the advisor: an alias
    over 2,000 characters, or one with a control character, masked or not; an alias that is a
    list, an object or a number; and an `aliases` value that is not a list at all (an object
    or a string). An alias that is `null` or empty was never written, and changes nothing.
    A falsy value that is not a list (`0`, `0.0`, `false`, `{}`) is one the scanner wrote, and
    is counted as a drop too. One case is as it was: cargo-audit with an `aliases` that is a
    non-zero number or `true` still fails the whole capture before any record is written.
  - **Schema change:** `tool_evidence.advisory_record` gains an optional `dropped`: the
    sorted names of the fields the scanner wrote that the record does not carry whole, out of
    `ecosystem`, `ids` (an id or an alias), `package`, `scanner_location` and `version`. Field
    names only, never the scanner's text. It is absent when nothing was dropped, so every
    other record is unchanged. The marker refuses any record that has it.
  - **Grouping is unchanged within a pool.** A record with a dropped alias still joins on
    the ids it kept, and `dropped` is no part of any group's digest, so two reports of one
    advisory are still one question when only one of them had an alias dropped. The marker's
    refusal can separate two such reports, and that is intended: against the project's own
    package, the clean report is confirmed and the one with a dropped alias is queued for the
    advisor, so they are in two pools and are two rows, where both were confirmed and were
    one row before. Trivy's record holds one id, its rule id.
- **A SARIF capture that cannot be read whole no longer certifies a clean scan (#3842).** A
  capture was read as a clean scan when its `runs` was missing, `null`, `false`, an object or a
  string; when a run or a result was not an object; when a `results` was present and not a
  list; or when a result was an object the converter could not convert (a location that is
  `null`, a `physicalLocation` that is a string, a `message` that is a string, a `ruleId` that
  is `null`). The scanner was recorded `empty`, the gate was PASS, coverage was certified and
  the CI gate exited 0. Each is now a malformed capture, as torn JSON is: the scanner is
  recorded `failed` with a fixed reason that names the place (for example
  `unparseable: trivy: expected an object at runs[0].results[2]`), no finding is taken from
  the capture, the gate is INCONCLUSIVE, coverage is not certified and the CI gate exits 2.
  This holds for every scanner read through the shared SARIF converter (semgrep, bandit,
  trivy, gitleaks, gosec).
  - **A run its own scanner calls failed is not a clean scan either.** An invocation with
    `executionSuccessful: false` is SARIF's field for a run that did not complete, and the
    converter never read it: such a run with no results was recorded `empty` and could
    certify. It now fails the capture in the same way, whatever results the run holds
    (`the scanner reported a failed execution at runs[0].invocations[0]`). A run with no
    `invocations`, or whose invocation leaves the flag out, is read as before.
  - **A capture that cannot be used is lost coverage whoever selected its scanner.** The
    report counted lost coverage for the scanners its tools manifest selected and for no
    others. Once the whole capture fails, a capture the manifest binds and did not select, or
    lists in `excluded_scope`, could hold a confirmed CRITICAL beside one unreadable result
    and leave a certified PASS where main reports FAIL. Such a capture from an
    `excluded_scope` scanner is now `produced_unusable` in the report and a coverage failure
    in the CI gate. For a scanner the manifest does not list at all, the report applies the
    CI gate's "unexpected scanner output" rule: its capture, whatever it holds, is named in
    `meta.integrity.tools_manifest_invalid`, the gate is INCONCLUSIVE unless a finding
    already fails it, coverage is not certified, and `divergence.tools` names no scanner.
    The runner writes no such manifest.
  - **The Semgrep Dockerfile merge no longer repairs a `results` that is `null`.** It read
    one as absent and wrote `[]` in its place, so the same capture was `failed` in a tree with
    no Dockerfile variant and a clean scan in a tree with one. The merge is now declined, the
    primary capture is kept as Semgrep wrote it, and it is `failed` in both. A second pass
    with such a `results` is declined too, and is no longer read as a pass that found
    nothing.
  - **A Semgrep Dockerfile-only pass that is not merged is lost coverage. Output change.**
    When the second pass could not be folded in, the capture kept the first pass alone and
    was read as partial file coverage: not certified, but a PASS, and the CI gate exited 0.
    What the second pass found was dropped with it, so a pass holding a CRITICAL beside one
    run that could not be folded left no finding at all. Semgrep is now recorded `failed`
    with the reason `Dockerfile-only pass not merged: <word>`, whichever way the pass was
    dropped: it failed, its output could not be read or folded, a result could not be
    compared, or the merged capture was too large. The first pass's findings are kept and
    still gate. The report names Semgrep `produced_unusable`, the gate is INCONCLUSIVE
    unless a finding fails it, coverage is not certified and the CI gate exits 2. The same
    words are in Semgrep's `file_coverage` as `coverage_lost`, beside the file gap it
    already listed.
    - The word at `runs[0].properties.panopticon_dockerfile_merge_declined` is how the
      ingest knows, so it is always written. #3718 left it off a capture it would take
      over the output limit. The ingest fails a capture over the limit, which is lost
      coverage too. A value at that key that is none of the runner's words reads as
      `unrecognized` and is not repeated.
    - A primary capture the word cannot be written on is not published when its second
      pass is dropped. Semgrep is then `missing` (`requested_absent`), the gate is
      INCONCLUSIVE unless another scanner's finding fails it, and the CI gate exits 2. One
      such capture is a log whose `runs` is an empty list: it has no run to carry the
      word, and alone it reads as a scan that found nothing. The others are captures the
      ingest reads and the runner does not: one with a banner line or ANSI codes before
      the JSON, or ANSI codes inside it. The runner cannot fold such a primary, so its
      second pass is dropped whether that pass failed or succeeded. Published without the
      word, the primary read as partial file coverage and the CI gate exited 0. In a tree
      with no Dockerfile variant there is no second pass, and such a capture is published
      and read as before.
    - This moves #3713's two-trees pin where the merge declines a primary capture that
      the converter reads. It does for these result shapes the merge cannot compare: a
      `message.text` or a `startLine` that is a list or an object, an `endColumn` that is
      a list, and a `suppressions` that is a string or an object. The first pass's
      findings are still taken the same way in both kinds of tree. The tree with a
      Dockerfile variant is now `failed` for its dropped second pass, where the tree with
      none, which has no second pass, is `ok`.
    - The runner's stderr line for a dropped pass now ends
      `; keeping the primary capture, and Semgrep's coverage is lost`.
  - **The merge's duplicate removal no longer hides a result the converter cannot read.**
    The merge drops a result that has the identity of one it already holds. Four shapes
    the converter fails were given the identity of a result it reads: a `message` that is a
    bare string (compared as that text in an object), a `region` or a `ruleId` that is
    `null` (each compared as one left out), and a `suppressions` that is a number or `true`
    (no part of the identity; under `--security standard`, the default, it is the first
    field of a result the converter reads). Such a result was dropped before the converter
    saw it, so the same capture was `failed` in a tree with no Dockerfile variant and a
    certified PASS in a tree with one. The merge now declines each, in either pass, and
    with the last every `suppressions` that has a value and is not a list. In the primary,
    the capture is kept as Semgrep wrote it and is `failed` in both kinds of tree, wherever
    the converter reads the result. In the second pass, the pass is dropped and is lost
    coverage.
    - The converter does not read every result the merge declines. Under
      `--security standard` it passes over a result with an accepted in-source suppression
      before it reads the location, message or rule, and it reads `suppressions` in that
      mode alone. So a suppressed result with a `null` region, a bare-string message or a
      `null` `ruleId` (standard), or a `suppressions` that is a number
      (`--security redteam`), leaves the tree with no Dockerfile variant `ok`. The tree
      with one is `failed` for its dropped second pass. That fails closed.
  - **Three pins moved.** A run or a result that could not be read used to be passed over,
    and the results beside it were kept. It now costs the whole capture, the readable results
    with it. `test_ingest_dir_tolerant_of_structural_garbage`,
    `test_sarif_bad_result_does_not_drop_siblings` and
    `test_sarif_mid_parse_exception_does_not_drop_siblings` asserted the old behaviour; they
    assert the new one, under new names.
  - **#3713's ruling stands, and its pin moved.** #3713 ruled that a Semgrep capture holding
    a malformed result is taken the same way in a tree with a Dockerfile variant as in one
    without, and `test_a_malformed_primary_result_keeps_the_primary_too` pinned `ok` for it.
    For the six of its results the converter cannot convert, the capture is now `failed` in
    both kinds of tree. The merge still declines such a result and keeps the primary capture.
  - The stderr line `sarif_utils: skipping result <rule id>: <error>` is gone. It printed the
    capture's own rule id and error text.
  - Unchanged: a run with an empty `results` list, a run that leaves `results` out, and a log
    with an empty list of runs are clean scans.
  - The semgrep smoke check asked only for a `runs` key. It now asks for a list.
- **The severity counts count an advisory once, however many rows report it (#3748, the third
  part of #3773).** One advisory reported by two scanners against a workspace sub-package and
  the root was three CRITICAL rows and a headline of three criticals. The rows stay, each with
  its own advisor answer. `summary.stats`, the terminal summary's Findings block and the page's
  severity cards now count the advisory once, at the highest severity among its active rows.
  - **What one advisory is.** Scanner findings whose advisory ids overlap, closed transitively,
    across packages, versions, scanners, files and pools (first-party, outside the scan mount):
    the first rule of `advisory_groups`, which is the only place that decides it. Each such
    row carries the same `advisory` value, a 16-hex digest of the ids and never the ids.
  - **What is counted by itself, as before.** A finding with no advisory record or no ids, one
    whose record redaction masked, and one in a set over the 32-id bound carry no `advisory`
    value. So the counts can only be lower than the number of rows, and equal it when no
    advisory is reported twice.
  - **Output change:** `summary.stats` can read lower than `summary.counts.active`.
    `summary.counts.advisories` reconciles the two (`counted` advisories in `rows` rows) and
    publishes what the grouping left unjoined, which no report field carried before:
    `over_bound_groups`, `over_bound_records`, `counted_records` and `masked_records`.
    Scanner findings gain `advisory`. The terminal summary and the page list the rows of each
    advisory that was counted once, and say how many records were counted by themselves.
  - **The gate marks beside the counts read rows.** An advisory with one CRITICAL row and two
    HIGH rows is counted under CRITICAL alone. "In play, none found" and "fails the gate" are
    decided from the rows a level holds, and a level whose count and rows differ shows both
    (`HIGH: 0 (2 rows)`), so a level never reads as clear, or as failing with a count of 0,
    against its own rows. The `--compare` page says, under each report's counts, when they
    are rows (a report written before this change) and when advisories were counted once.
  - **What does not change:** the rows, their ids, fingerprints and verdicts; the gate and
    `gate_severities`; `evidence_stats`; `counts.active`, `discarded` and `total`; and the
    health score and the letter, which still weigh every row. An agent's own finding of the
    same advisory still stands beside it.
- **The first-party marker reads a Trivy finding's package and version from its advisory
  record, not from its title (#3824).** The adapter parses both once, from Trivy's raw
  message, into `tool_evidence.advisory_record` (#3773). The marker parsed them a second
  time from the finding's title, which is the message cut at 2,000 characters, with a looser
  pattern. It now reads the record, and so does the rule that puts an advisory in a test
  path or a dev-only manifest out of the gate (#3755). How other scanners' packages are
  read is unchanged; three faults closed with this, listed after the Trivy changes, change
  what osv-scanner and cargo-audit findings can be confirmed too.
  **Output change**, for Trivy findings:
  - A vulnerability whose `Package:` and `Installed Version:` lines sit past the first 2,000
    characters of its message was never matched. It is now: it can be confirmed as the
    project's own without an advisor, and in a dev-only manifest it is out of the gate.
  - A message the record does not read stays with the advisor, and is not a dev-manifest
    advisory, where it was matched before: both labels on one line, a label repeated, and a
    label followed by no space or by a tab. A value is the whole rest of its line, so
    `1.2.3 (cargo)` is no longer read as `1.2.3`. (A message with only one of the two labels
    was never matched, and still is not.)
  - A misconfiguration or licence record whose message names a package and a version is no
    longer treated as a dependency advisory by the dev-only path rule, so that rule can no
    longer put it out of the gate.
  - A finding whose record is absent, or in a shape the report schema refuses, names no
    package, whatever its title says.

  Three older faults on the same path are closed with it. **Output change** for every scanner
  the marker reads (Trivy, osv-scanner, cargo-audit and the other advisory adapters): each of
  these findings was confirmed as the project's own and now stays with the advisor.
  - **A masked advisory is never confirmed as the project's own.** A scanner's capture is
    redacted as it is written, so a rule id of `[REDACTED_TOKEN]`, or a version that ends in
    one, may once have been anything. Such a finding was still confirmed with no advisor
    when its package and version matched a lock entry, and that certified the gate: a PASS
    at LOW, a FAIL at HIGH. An advisory whose rule id, package, version or record holds a
    mask, or text that redaction would still mask, now stays with the advisor.
  - **A package name that is not an ASCII project name matches no Python lock entry.** The
    name was lowercased before it was checked, and U+212A (the Kelvin sign) lowercases to
    `k`, so `acme-lib` followed by it was confirmed as the project's own `acme-libk`. Only a
    PEP 508 project name is normalised and compared now.
  - **An advisory is confirmed only when its record holds its rule id, package and version
    whole.** A rule id longer than 2,000 characters is shown cut, and an id, package or
    version that long is left out of the record, so a mask past the cut was not there to be
    seen and the finding was confirmed. A finding whose rule id reads as a cut one (it ends
    in the cut's mark `…`, or is longer than the limit) now stays with the advisor, even
    when the record holds that same text as an alias the scanner wrote. So does one whose
    rule id is not among its record's ids, whose package and version are not its record's,
    that has no readable record, or whose scanner named more than 32 ids.

  And the confirmation's reasoning names what was matched: `Cargo member`, `npm package` or
  `Python package`. It said `Cargo member` for all three.
- **Three shared-reader faults behind first-party advisory marking are closed (#3765).** Each
  could put a scanner finding on the advisor-free path without having earned it, for every
  lock the marker reads (Cargo, npm, Python).
  - **A file seen changing while it is read grants nothing.** A lock or manifest was read
    once and believed. A writer racing the read could show a complete-looking prefix, or swap
    another file in and back, and the finding was confirmed. The reader now compares the
    file's identity, size, modification time and change time before and after the read, and
    checks that the path still names the file it read (`safe_write.read_stable_regular_bytes`).
    A mismatch discards the bytes and leaves the advisory with the advisor; the bytes read
    are still charged to the ingest's byte budget, up to the read's limit (the one extra byte
    the reader takes to detect an oversized file is not charged). Each tool's disposition
    counts, as
    `advisory_manifest_changed_during_read`, its advisories whose lock, or a manifest
    consulted for their package, could not be read stably. It is counted where the file is
    read. That is after a scanner's own inline suppressions, which depend on the security
    mode: under `--security standard` a result with an accepted inline suppression is dropped
    at the parse (it is counted in `suppressed_in_source`, never here), and under redteam it
    is kept and counted like any other. It is before path exclusions,
    fixture and vendored-path suppression and the finding cap, so it can exceed the findings
    the report shows, and is published even when none of them is left; a failure to look at
    the file again after the read counts as a change; and it names what happened to the file,
    not why the advisory stayed (it may have stayed for another reason as well).
    **What this does not do:** it catches a file SEEN changing; it narrows, and does not
    remove, a file changed between two reads that each look consistent. A reader cannot close
    that race. In the reviewer's measurement, a writer flipping a lock between an ambiguous
    full lock and a local-only prefix still got a finding wrongly confirmed in 15% of ingests
    by atomic replace (30% before) and 42% by in-place rewrite (46% before). The checkout must
    not be written to during a run.
  - **A finding a scanner located outside the scan mount is never matched against a lock.**
    `/Cargo.lock`, `//Cargo.lock`, `file:///Cargo.lock` and the authority form
    `file://Cargo.lock` are normalized to the review root's own `Cargo.lock`, and so is a
    SARIF result whose relative `uri` sits under a `uriBaseId` that is not the scan mount
    (which is how Trivy writes a location). A one-slash `file:/Cargo.lock` and an absolute
    path that climbs (`/src/../Cargo.lock`) are outside too. Those two are not normalized to
    `Cargo.lock`: they are shown as `file:/Cargo.lock` and `../Cargo.lock`, as before, and
    only gain the flag. The location is unchanged: `location.file`, the
    fingerprint, the reconcile key, suppression and file coverage are exactly what they were.
    The scanner adapter now records the fact beside it, `tool_evidence.uri_base: "outside"`,
    and the marker refuses a finding that carries it before any lock is read.
    Nothing is resolved: a SARIF base is inside only when it is exactly the scan mount
    (`file:///src/` or `/src/`: no authority, query, fragment, percent-escape or control
    character), and any other base the run defines is outside. A base the run never defines
    (semgrep's `%SRCROOT%` with no table) is read as no base, and an absolute `uri` ignores
    its base. Separately, a location is matched against a lock only when it is a plain
    relative path: one with a scheme, a `%`, `?`, `#`, a backslash, a control character or
    lone surrogate (or the escape one is shown as) or a `..` segment stays with the advisor.
    **Output change:** such findings gain `tool_evidence.uri_base`, and the report schema
    gains the field. osv-scanner sets it, and so does every adapter that uses the shared SARIF
    converter: Bandit, gosec, gitleaks, Semgrep and Trivy. Nothing else about them changes.
    One file-coverage detail does change: a result whose path is empty (`""`, `/`,
    `file:///`, `/src/`) is no longer counted as a parsed file. It is visible only where a
    `file_coverage` block is published, which today is Semgrep's: its `parsed_files` can read
    one lower for such a capture.
  - **A record located outside the scan mount is never answered with one in the tree.**
    Which advisories are one is decided from each finding's advisory record (#3773). One
    release under one advisory id, located once outside the mount and once in the tree, has
    the same record and normalizes to one path, so it would be one row and one advisor
    answer. An advisor can reject the outside one for a reason that is true only there, and
    that answer would settle the record in the tree. A finding that carries
    `tool_evidence.uri_base` is therefore grouped only with others that carry it. The same
    holds for a finding with no advisory record (a Trivy misconfiguration, say), which is
    still keyed by its rule, file and artifact: an outside hit and an in-tree hit of one
    rule at one path are never one finding with `occurrences: 2`.
    **Output change:** such a pair is two findings, each queued for its own answer.
  - **Only a Trivy vulnerability record is matched against a lock.** Trivy's package and
    version are parsed from its message, and a misconfiguration or licence record can carry
    the same text. `tool_evidence.kind` is now `vulnerability` when the record's rule carries
    Trivy's own `vulnerability` tag (`secret` still wins), and the marker requires it. That
    check replaces the marker's separate refusal of `kind: secret`, which it made unreachable:
    only Trivy sets a kind, and a secret record's kind is never `vulnerability`.
    **Output change:** Trivy vulnerability findings gain `tool_evidence.kind: "vulnerability"`
    and the report schema's `kind` enum gains that value. It is not part of the fingerprint
    or reconcile key.

- **One scanner advisory against one release is asked about once, and its answer is bound to
  what it was asked about (#3773, PR B of 3).** Which advisories are one is now decided in one
  place, from the record each scanner finding carries, and no longer from the rule id, the
  package name and the first-party mark at three separate stages.
  - Two reports are one when they name the same release (equal ecosystem, package and version)
    and share an advisory id. A chain is never one: two reports with no id in common stay apart
    whatever a third holds. Reports with no ecosystem or no installed version (Trivy, npm-audit)
    are never joined with another scanner's.
  - Rows stay one per file. One release at two files, or from two scanners, is one advisor
    question. `verify-queue.json` is now `schema_version: 2`: an entry lists the finding ids its
    answer is for (`covers`), and the advisor echoes that list. An answer that echoes any other
    list is refused whole. A queue file written by an earlier version is refused by name.
  - An advisory's queue id is a digest of the release and the shared id. It no longer carries
    an ordinal that followed input order. **Advisor answers saved before this change are not
    used:** a resumed run asks its tool advisors again.
  - `--max-verify` counts questions, not rows, and a question it cuts is cut for every row.
  - A reviewer's claim at an advisory's file and line is no longer merged into the advisory.
    Both rows are reported.
  - A run that wrote a verify queue and is finished with no `--verdicts-dir` is no longer
    certified; its unanswered findings are counted.
  - A report in which redaction masked the package, the version, an advisory id, the rule or
    the file is joined with nothing. Two versions that held different tokens read alike once
    masked, so each such report is its own row and its own question, whether or not its record
    still parses. An answer saved for one binds to that finding as the report shows it, id
    included: after the scanner's output is written again in another order it binds to nothing.
  - A `verify-queue.json` with no `run_id` is refused, and the run is not certified.
  - A PyPI name or version that is not ASCII is compared as written, never normalised.
  - Stated limits. Versions are compared as written outside PyPI, so `1.2` and `1.2.0` are two
    questions; that costs an advisor and never joins two releases. A Cargo path or git crate
    has no ecosystem in cargo-audit's report, so cargo-audit and osv-scanner report it as two
    rows.
- **`devtools/matrix_effect.py` scores what a different setup draft does to a review (#3729).**
  It reads a folder of finished reports laid out `<repo>/<draft>/<run>/` and compares pairs of
  runs of one draft (the review's own noise) with pairs of runs of different drafts. Per repo it
  gives the Jaccard similarity of the HIGH+CRITICAL sets, gate changes, and the differences in
  health score, CRITICAL count and HIGH count, with the between mean minus the within mean as the
  headline. Its output is aggregates only: no finding title, path, code, target name or commit.
  A report that does not match the schema, or a `panopticon.yml` that is not the one its report
  ran under, is refused. So are runs that do not share one version, security mode, gate
  security mode, gate policy, `--fail-on` and profile, a continuation part that does not hold
  the findings its report records for it, and a report whose gate counted findings it does not
  hold (a redteam run's suppressed ones). A draft's runs must name one commit; two drafts may
  name two, and the output says it cannot check that they differ only in the config. A report
  records that its tree was dirty and not what was dirty, so a dirty tree under a committed
  config is refused unless the operator passes `--dirt-is-state-folder`; the output then says
  the runs were scored on the operator's word. `--out` is written beside its destination and
  moved into place, so a symlink there is never written through. Dev tooling only; no scan
  behaviour changes.
- **Each scanner advisory now says what it is, from the scanner's own output (#3773, PR A of
  3).** Advisory adapters set `tool_evidence.advisory_record`. It holds the advisory ids (the
  primary id and the aliases the scanner wrote), the ecosystem in OSV's names, the package, the
  installed version, and `scanner_location` where the scanner wrote one. Nothing reads it yet:
  grouping and verdict binding (PR B) and the advisory count (PR C) come next.
  - Beside the fingerprint, not in it. Fingerprints, reconcile keys, first-party marking and the
    captures do not move.
  - Only what the scanner wrote. A missing field is absent, not defaulted. A value the display
    neutralizer would change (a control character, over 2,000 characters) is dropped, not cut. A
    record with more than 32 distinct ids carries their number (`ids_over_bound`) and no ids.
  - The ecosystem: as written by osv-scanner. A constant for the one-ecosystem tools: `PyPI`
    (pip-audit), `RubyGems` (bundler-audit), `npm` (npm-audit), and `crates.io` (cargo-audit,
    only for the crates.io registry source). For dependency-check, from its one purl at the
    highest confidence, through a fixed type table. Maven is written `namespace:name`, as OSV
    does, and a purl with `%`, `?`, `#`, no version or no Maven namespace is refused, not decoded.
    Its ecosystem, package and version come together or not at all. Trivy's SARIF names none.
  - Trivy's package and installed version are read from its raw message before the display
    limit, each from one whole line; a line the message holds twice is left out, an empty second line
    included. Only rules tagged `vulnerability` (and not `secret`) get a record.
  - Trivy's `scanner_location` is its base joined to the artifact URI as a URI. An artifact URI
    that is already absolute or has a `.` or `..` segment, or a base that does not end in `/` or
    has a query or a fragment, gives no location.
  - A record the reader would refuse never fails the report. Just before the report is written,
    such a record is dropped and its finding kept: redaction can mask two distinct ids alike,
    and a reviewer's finding can carry a malformed record. Before, either ended the run on a
    schema error (exit 4).
  - bundler-audit's `cve` and `ghsa` get their prefixes back only in their exact shape
    (`2026-33168`, `v55j-83pf-r9cq`); any other value is dropped.
  - No record: npm-audit v1 and bundler-audit's text fallback and `insecure_source` (none has a
    capture here), Trivy secrets and misconfigurations, and osv-scanner's informational
    advisories (`unmaintained`, `unsound`), as cargo-audit's warnings have none. A `MAL-`
    advisory is a vulnerability. npm-audit v2 has ids and no version
    (it writes ranges), so it is never one release with another scanner's report.
  - `evidence.advisory_record` reads it from tool-sourced findings only, refuses any record the
    report schema would refuse, and returns a copy. It also refuses the two things a schema
    cannot state: unsorted ids, and a bound written as a float. An agent's finding
    carrying one reads as none, through `agent_finding` and the loader alike.
- **Tools closure re-resolved: semgrep 1.186.0 (supersedes Dependabot #3816 and #3813).**
  - Taken as offered: semgrep 1.185.0 -> 1.186.0, with the Dockerfile `SEMGREP_VERSION` moved to
    match; bracex 3.2.2 -> 3.2.4; cachecontrol 0.14.4 -> 0.15.0; certifi 2026.10.23 ->
    2026.11.20; charset-normalizer 3.5.2 -> 3.5.3; click-option-group 0.5.9 -> 0.5.10; filelock
    4.2.10 -> 4.3.1; packaging 26.3 -> 26.4 (tools and fixtures images); platformdirs 4.14.5 ->
    4.14.8; pydantic 2.14.3 -> 2.14.4; pydantic-settings 2.16.2 -> 2.16.3; python-multipart
    0.0.33 -> 0.0.34; pyyaml 6.0.3 -> 6.0.4 (tools image and the security gate's file);
    sse-starlette 3.7.0 -> 3.7.1. In pyproject the pyyaml floor is now 6.0.4, the ruff floor
    0.17.6, and zizmor is 1.33.1.
  - One pin moved that Dependabot did not offer: pydantic 2.14.4 requires exactly pydantic-core
    2.50.5 (was 2.50.4). The closure is still 92 packages.
  - Semgrep 1.186.0 has the same requirements as 1.185.0, so the advisories its pins hold open
    are unchanged (`mcp==1.29.0`, `opentelemetry-api~=1.37.0`, `wcmatch~=8.3`).
  - Semgrep's SARIF writer, its error ids, its target selection and its rule reader are
    byte-identical between the two releases. On this repo's own fixtures the two give the same
    findings. One line of rule metadata differs, which nothing here reads: the pinned rule pack
    defines `csharp.lang.security.ssrf.ssrf` in four files, and 1.186.0 lists another of the
    four descriptions for it.
  - The closure was re-resolved with `uv pip compile` for Python 3.12 on both linux architectures
    (identical results), and `bump_pins.py requirements --write` wrote the digests.
- **The report says what the unconfirmed findings would do (#3750).** Health and the letter read
  only the findings an advisor confirmed, so in the 5.4.0 sweep one CRITICAL answered CONFIRMED in
  five runs and NEEDS_MORE_INFO in one moved the letter between D and B. `summary.if_confirmed`
  now gives the score and the letter with every unconfirmed finding taken as confirmed, with the
  worst severity, the counts and the ids. It is present only when something would differ.
  - Unconfirmed: active (not rejected), not kept out by the path-context
    rule (#3755), and not counted now (`needs_more_info`, `unverified`, `tool_reported`,
    `corroborated` under the default policy; nothing under `--gate-unverified`). A scanner hit
    capped at MEDIUM for want of a confirmation (#3231) counts at the scanner's severity.
  - The terminal and the page print it in the headline's block:
    `**Unconfirmed:** 1 CRITICAL: health 41.0 / 100 if confirmed`. The letter stays in the JSON.
  - A reviewer cannot write `severity_cap` itself: it is stripped from an agent finding on load,
    and only a scanner finding's cap is lifted.
  - Not changed: the gate, certification, health, the letter, `provisional_grade`.
- **Tools image: two Node advisories closed (#3819).** They turned the scheduled security scan
  red from 2026-12-02. ESLint, its security plugin and the SARIF formatter report as before.
  - `minimatch` 11.0.1 to 11.0.9, through the image's own override. 11.0.0 to 11.0.6 compile a
    long wildcard pattern in quadratic time (GHSA-cf2h-pxjq-68xw). 11.0.9 is also past the
    `escape()` advisory that 11.0.7 still carries (GHSA-c859-jr93-m5j4).
  - `cross-spawn` 7.0.6 to 7.1.2: command injection when spawning a batch file on Windows
    (GHSA-ghv9-86vm-4v8m). The image is Linux, so that path never ran.
  - `@isaacs/nonrecursive-glob-match` 1.0.3 to 1.1.0, which the new `minimatch` requires.
- **Codex: `gpt-6.2-sol` and `gpt-6.2-astra` can be named for a role (#3768).** Set
  `PANOPTICON_MODEL_<ROLE>` to either ID, or to
  `{"model":"gpt-6.2-sol","model_reasoning_effort":"xhigh"}` to name the effort too. No default
  changes: scout stays on `gpt-6-luna` and every other Codex role on `gpt-6.1-sol`. Panopticon
  keeps no list of allowed Codex models, so no code changed; the tests and the guide now cover both
  IDs. A Codex CLI whose catalog lacks the ID, or lists it without the effort, refuses the entry
  and names what to set. The model named is the model requested: Codex reports no model identity,
  so `model_binding` stays unclaimed and `unknown`.
- **A test-quality or hygiene finding can no longer be rated CRITICAL by its reviewer alone
  (#3754).** The OCRDb 0.6.0 catalog had no severity ranges, so a reviewer's severity stood
  whatever its code. In the 5.4.0 sweep one run rated four test-quality findings CRITICAL
  (one a copy-pasted docstring), the advisor confirmed three, and the run graded F. With 0.7.0
  (#3856, above) each code's own range now answers first; what this entry describes is what
  the ceiling still does where a code has no range.
  - **This changes results.** An agent finding whose catalog code is in test quality (TST),
    accessibility (ACC) or operations and CI hygiene (OPS) is published at HIGH at most, and one
    in code quality (QAL) at MEDIUM at most. These are the highest ceilings of those domains'
    codes in the 0.7 catalog. The table stays now that 0.7.0 has shipped: it still decides
    `severity_outside_range` for a claim with no code. Such a finding carries
    `severity_ceiling` and is listed in `meta.severity_ceiling`; the summary and the page say so.
    A TST-coded CRITICAL no longer fails the default gate (`--fail-on critical`).
  - A claim with no code, or one the catalog does not know, keeps its severity, so a real defect
    filed without a code is not lowered by which reviewer found it. When its reviewer's domain is
    one of the four and the rating is above that domain's ceiling, it is flagged
    `severity_outside_range` (and in `meta.severity_outside_range`).
  - The domain advisor now says, for a CRITICAL or HIGH claim, which severity it would assign
    when the claim's does not fit (`severity_assessed`). It is recorded beside the finding and
    applied to nothing in 5.5. The advisor verdict schema and the verdict bundle accept any object
    there (a malformed one is not recorded, and never refuses the bundle); the Codex verify
    projections require it, nullable. The reason is redacted, made inert and cut at 400.
  - A reviewer cannot write `severity_ceiling`, `severity_outside_range` or `severity_assessed`
    itself: all three are stripped from an agent finding on load.
  - Not changed: scanner findings; codes in SEC, COD, AGT, DAT, ARC and LNG.
- **Five smaller recovery faults from the 5.4 review (#3741).**
  - "synthesize produced no usable report.json" quotes the last line the child printed, where
    the cause is. It quoted the first 400 characters, which are warnings. A last line over
    400 characters keeps its start and its end, with the middle cut and marked ` [...] `;
    "synthesize wrote no report" quotes its last line the same way.
  - A `.panopticon/report.json` (or `report.json.html`) link that could not be made when a run
    ended is made by the next run. It was never retried: the next run said "already complete"
    with the documented path missing or still on an older report. When it still cannot be
    made, the message names the tag-named report itself.
  - A missing OCRDb catalog is refused. The driver ran on without it and the report was
    certified, with only `meta.ocrdb_version: null` to show that no finding's code had been
    checked. The driver now stops with "OCRDb bundle missing at <path>", and `synthesize.py`
    exits 3. A catalog that cannot be opened, or is nested past the stack, is "OCRDb bundle
    unreadable" like a corrupt one; it was an unnamed `PermissionError` or a `RecursionError`.
  - JSON nested past the stack is refused as malformed where it was a `RecursionError`
    traceback: a report, a continuation part or a discarded-claims file read back by
    `synthesize.py` (its own re-read, and `--compare`), by `compare_runs` and
    `matrix_stability`, and a SARIF file read by `code_scanning_reports`. A returned reply that
    is not UTF-8 reads as no reply; it raised `UnicodeDecodeError`.
  - The gemini runner no longer raises when its run home cannot be written: the entry fails
    with "could not launch gemini". Its launch-failure branch and its entry timeout (the whole
    process tree ends) have tests now, as the other families' do.
- **Three crash points recover on their own (#3741).** They were the "need a hand" items in the
  5.4.0 notes. Each failed closed.
  - **A write failure at the loop's teardown is a status, not a traceback.** With the disk full or
    the run folder read-only, disarming the guards raised `OSError` out of `driver loop`: a
    traceback and no status document. The status message now says `guards not disarmed: <error>`;
    a `complete` keeps its `teardown` field, and a session host gets one on `error` and `paused`.
    Nothing after the teardown can raise out of the loop either.
  - **An empty batch record no longer needs `--reset`.** A loop killed between reserving
    `batch-N.json` and writing it left a 0-byte record. Every later run said "cannot recover stale
    batch", and `--discard-batch N` was refused too, though nothing had been launched. The record
    is now created whole (written beside its name and linked into place, still exclusive), so the
    crash leaves no record at all. An empty record already on disk is refused by name, and
    `--discard-batch N` removes it; it is not removed automatically, because an empty record has
    no owner stamp to judge.
  - **A driver killed between the content snapshot and its stamp no longer reads as tampering.**
    `out-file-hashes.json` on disk with no stamp in the run manifest is what a pre-planted
    snapshot looks like, and it is also what that crash left: the re-run completed NOT CERTIFIED,
    "CONTENT SNAPSHOT CHANGED ... substituted or pre-planted evidence". The driver now records
    in the manifest that it has begun the snapshot (`out_file_snapshot_begun`) before it opens
    the file. Begun and not stamped is its own interrupted write, and the next pass takes the
    snapshot again and stamps it, before any advisor runs. A snapshot that is there with no
    such record is still reported as tampering, and a stamped snapshot that is gone is still
    never re-taken.
  - **A run folder from 5.4 that crashed there** has no "begun" record, so it still reads as
    tampering: it cannot be told from a planted snapshot. The remedy is the one in the 5.4
    notes: before re-running, delete `.panopticon/runs/<run-tag>/out-file-hashes.json` when
    `run-manifest.json` has no `out_file_snapshot` key; after a re-run that already reported
    it, `--reset`.
- **A dispatch is charged when it is handed out, not each time it is planned (#3740).** A review
  cell, a verify cell or backup, and a tool advisor each have a three-dispatch retry budget. The
  charge was made at planning, on every `driver run`, whether or not anything was then launched.
  This was the known issue in the 5.4.0 notes.
  - **Session mode:** re-running `driver loop --mode session` (or `driver run`) before the agents
    had finished charged every pending entry again. Three re-entries and every cell read 3 with no
    agent run; the fourth ended `complete`, `cells_exhausted`, exit 1. Only `--reset` recovered.
  - **Headless:** a loop stopped before its launch (`--max-budget-usd` already reached,
    `--max-iterations`, a refused request) did the same. Three stopped runs exhausted the cells,
    and raising the cap then completed with "no review cell answered".
  - **Now:** an entry emitted again with nothing changed on disk since it was handed out is the
    same dispatch, and is charged once. The next one is charged when the last has ended: the
    headless loop launched it, whatever came of it; or an output landed and the entry is still
    pending; or `driver persist` refused its reply and kept it; or the charge was given back (a
    pause, an outage, an interrupt); or the loop takes for done an entry the phase still emits
    (so that disagreement is still ended by the budget, as before).
  - **A budget is not spent while its last dispatch is still out.** A cell at 3 whose third
    dispatch was planned and never launched, or is still running, is not exhausted.
  - **The cap is still on:** a headless child that fails every time is exhausted after three
    launches, and so is a session agent that writes a bad file, or whose reply is refused, each
    round.
  - **The limit:** in session mode an agent that returns and writes nothing is the same on disk
    as one that has not finished. It is never charged, so the retry budget does not bound it; the
    session host's own loop does. The `dispatch` status makes it visible: `dispatches` carries,
    per pending entry, `left` and `reemitted`, and the message says "re-emitted N times,
    unchanged since handed out".
  - **On disk:** the counters (`cell-attempts.json`, `verify-attempts.json`) keep their shape. The
    marks are a new file in the run folder, `dispatch-handouts.json`; present but unreadable it
    refuses, naming `--reset`, like the counters. A run folder written by 5.4 has none: nothing is
    outstanding, the next planning charges once, and an old count stands, including any a 5.4
    re-entry over-charged.
- **The tool-verify queue and the report are built from one list (#3739).** The driver asks an
  advisor about each scanner finding the report will carry, so it builds the queue the way
  synthesis does. Synthesis applied the docs-tree severity policy and the `--severity` floor before
  merging findings; the driver's queue applied neither, so the two could pair, aggregate and number
  findings differently, and a verdict written under one queue id was looked up under another. Both
  forms failed closed. This was the known issue in the 5.4.0 notes.
  - One rule firing LOW at line 10 and CRITICAL at line 300, CONFIRMED by its advisor: FAIL with no
    flag, but under `--severity medium`, `high` or `critical` the run read INCONCLUSIVE, the
    CRITICAL was shown as MEDIUM `tool_reported`, with "1 tool finding unanswered" and
    `verdicts.misrouted` 1. It is FAIL now, `tool_confirmed`.
  - A reviewer's CRITICAL claim on a scanner HIGH's line under `docs/`: the scanner finding read as
    unanswered. It is asked about and bound now.
  - A cell's claim with a scanner finding's fingerprint, plus a LOW filler at the line, moved a
    confirmed scanner CRITICAL to another queue id under `--severity medium`. It no longer does.
  - Both sides now call `synth.findings.prepared_list`. The driver no longer pays an advisor
    dispatch for a finding below the floor. The report's own findings do not change.
  - Still open, and still failing closed: a scanner finding whose path or rule id itself reads as
    a credential (a file named `ghp_….py`) is published with that text redacted, while its advisor
    is asked about it under the real path, so it reads as unanswered.
  - A scanner finding under a docs tree is handed to its advisor at the severity the report
    publishes (INFO), where the advisor's prompt used to state the scanner's.
- **A finding cut by `--max-verify` is a shortfall: a run that cut anything is not certified (#3733,
  owner's ruling 2026-11-20).** The verify queue is sorted by claimed severity and `--max-verify N`
  cuts its tail. No advisor is asked about a cut finding, so it stays `unverified` and cannot gate,
  and that was not counted as undone work.
  - With `--max-verify 3`, three claims one cell filed at CRITICAL (which its own advisor rejected)
    pushed another cell's HIGH out of the queue. That finding's CONFIRMED was never bound: the run
    read PASS, certified, with no shortfall, where the uncapped run is FAIL.
  - It needed no hostile cell: any cap smaller than the queue could do it, and `--max-verify 0`
    certified a run that verified nothing.
  - Under the default `--fail-on critical`, three confirmed HIGH findings cut from the queue took
    the weighted defect from 75 to 0, certified.
  - Now any cut finding is a `summary.grade_shortfalls` reason, like the other undone verify work
    (#3667): the run is NOT CERTIFIED, its health is provisional, a PASS gate reads INCONCLUSIVE,
    and the reason is named: `3 findings cut from verification by --max-verify (2 at or above the
    --fail-on level)`. A FAIL stays a FAIL.
  - `meta.coverage.verdicts.cut_at_gate_level` (new) counts the cut findings at or above the
    `--fail-on` level, by the severity the queue was sorted on; 0 with the gate off.
  - **This changes results.** A capped run that cut a finding and read PASS, certified, now reads
    INCONCLUSIVE, not certified. A cap that cuts nothing changes nothing. The queue order and the
    queue ids are unchanged.
- **A rejected claim no longer shows a scanner's lines as its own (#3786).** When a reviewer's claim
  outranks an aggregated scanner finding at the same line, the claim's row carries the scanner's
  other lines and its count, because the scanner member leaves the report. If the claim is then
  REJECTED, or is unsure, the scanner finding comes back as its own row with all its lines (#3716),
  and the claim kept them too.
  - A rejected claim about one line was published in `discarded_claims` with the scanner's
    `occurrences` and `additional_loci`: it read as a rejection of every flagged line, while those
    lines were also in `findings[]` under the scanner's own row.
  - Under a NEEDS_MORE_INFO claim the hits were shown on two rows, once at the claim's severity.
  - A member that comes back now takes its lines with it: the claim's row holds its own line only.
    A claim whose scanner member stays merged (confirmed, or not answered) carries them as before.
  - The gate and certification do not change. #3786 as filed said the rejection discarded the
    carried lines; it does not, and tests now pin that the scanner finding returns whole, with
    its own tool, rule and severity, not verified.
- **The report says how old its advisory data is, and a run warns before it starts when the data is
  stale (#3798).** The scanners run offline against advisory data frozen in the tools image when it
  was built, so a run can only report an advisory that data already held. Nothing said how old it
  was: a run on a month-old image read exactly like a run on today's.
  - **The image records each source's date** at build time, in `/opt/panopticon/advisory-data.json`:
    NVD (`nvd.api.last.modified`), Trivy (`UpdatedAt`), and the download time of each OSV ecosystem
    database, of the RustSec advisory database and of ruby-advisory-db.
  - **The report carries them.** `meta.coverage.advisory_data`: per source the date, its age in days
    at scan time, and `current`, `stale` or `unknown`. The terminal summary and the HTML page show
    one line, for example `Advisory data: NVD 2026-11-23, OSV 2026-11-23, Trivy 2026-11-22, RustSec
    2026-11-23, ruby-advisory-db 2026-11-23`. The OSV date is its oldest ecosystem's, and OSV is
    `unknown` when any ecosystem database the image is meant to carry has no readable date.
  - **A run warns at its start**, before any agent is dispatched, when a source is older than 7 days
    or its date cannot be read: `readiness: WARN [advisory-data] …` on stderr, a row in
    `readiness.json`, and a new `warnings` list on every status the driver prints, which the host is
    told to show before it dispatches. The same warning is in the report.
  - **It is a warning only.** The gate, certification, the grade and health do not read it. A run
    with no warning has no `warnings` key, and a report with no advisory block is unchanged.
  - **A source with no readable date says `unknown`, never a date.** An image built before this
    change has no file, so it reads `unknown` for every source and warns. So does a read that fails
    or times out; it never fails the run.
  - **One new container launch** at readiness and one in `run_tools`, each a few hundred
    milliseconds: `docker run --rm --network none --read-only … <image> head …` with the scanners'
    privilege drop and nothing mounted. `driver readiness`, the verb, still launches nothing.
  - **Local images.** A local `docker build` keeps its cached data layers and the pinned NVD data.
    The README and `DEVELOPMENT.md` give the command that refreshes one.
- **The advisories Semgrep's pins hold open are assessed; none is exploitable in a scan (#3762).**
  Semgrep 1.185.0 pins `mcp==1.29.0`, `opentelemetry-api~=1.37.0` and `wcmatch~=8.3`, so the
  tools image carries eight published advisories that cannot be bumped away (#3619). Each was
  checked against the adapter's exact Semgrep command and container, from Semgrep's own source.
  - **mcp (five) and opentelemetry-api (two): not reached.** The mcp ones need the SDK's client
    side, which Semgrep never calls, or an MCP HTTP server, which only `semgrep mcp` starts. The
    OpenTelemetry parser is called only under `--trace`, on environment variables the adapter
    does not pass.
  - **wcmatch: reached, and now held by the image build.** Semgrep matches every target file
    name against each rule's `paths` patterns with wcmatch, which is polynomial in the number of
    `*` in a pattern. The vendored rules have at most two per path component (worst match
    measured: 1.8 ms; the advisory's four-star shape: 1.7 s for one file name). The build now
    runs `tools-image/semgrep/check_rule_paths.py` and fails if a rule carries a pattern with
    more than two `*` in one path component, or a rule file it cannot read. No scan result
    changes.
  - `DEVELOPMENT.md` ("Advisories Semgrep's pins hold open") has the table, what was not
    determined, and what to watch upstream before retrying #3619.
- **Delta review's code is deleted (#3736).** Delta review was a review of a diff: `--pr`,
  `--changes` (`-c`), `--base` and the on-diff gate scope. 5.4 withdrew it (#3735) and left its
  code in the tree behind a refusal. The code is now gone: `diff_map.py`, `synth/delta.py`, the
  PR worktree, the hunk map, the on-diff and off-diff classifier and the gate's diff scope.
  **A whole-repository run is unchanged**: its report is the same byte for byte, minus the
  removed fields below.
  - **The flags are still refused, by name.** `--pr`, `--changes` (`-c`), `--base`,
    `--gate-scope` and `--diff-context` on `driver run`, `loop`, `readiness` and `persist`, and
    the delta flags of `discovery.py` and `synthesize.py`, stop with exit 2 before anything is
    launched or written: "delta review was withdrawn in 5.4 (#3735) and removed in 5.5 (#3736):
    --pr is refused. Run a whole-repository review, or scope one with -f, -d, -g or --files."
    Never "unrecognized arguments".
    - Three spellings that used to get argparse's own error now get this message: a value the
      flag never took (`--gate-scope changed`, `--pr abc`), a flag typed with no value at all
      (`driver run . --pr`, `synthesize.py --diff-hunks`), and a delta flag typed beside a
      scope flag (`-c -d src`, `synthesize.py --repo --changes`).
    - A run folder that was started as a delta review is still not resumed (`--reset` discards
      it). The discovery phase now refuses such a manifest itself as well.
  - **Report JSON: the delta fields are removed from the schema.** `findings[].delta`,
    `summary.delta`, `meta.coverage.delta`, `meta.coverage.delta_artifact` and
    `meta.integrity.delta_scope_suppressed_git_drivers`. No report written by 5.5 carries them.
    - **An old report that carries them still renders.** The terminal summary and the HTML page
      (its compare panels too) each show one fixed line: "Delta review: this report was made by
      a delta review, which was withdrawn in 5.4 and removed in 5.5. It reviewed a diff, and by
      default its gate judged only findings on changed lines. It is not a whole-repository
      result." Nothing else is drawn from those fields: the "On-diff" and "Pre-existing"
      sections are gone.
    - `meta.review_type: "pr"` stays valid in the schema for such a report. 5.5 writes it in
      none.
  - **Config: `gate_scope` and `diff_context` are retired keys.** A committed `panopticon.yml`
    that still has one is not broken by it. The key is valid, is ignored whatever its value, and
    is disclosed: "ignored since 5.5: delta review was removed (#3736), and every audit is
    whole-repository". (`gate_scope: all` used to be honoured as a tightening; `diff_context`
    used to be refused as operator-only.)
  - **A hand-made `mode: "files"` inventory with a suppressed Git driver certifies now.** A
    `synthesize.py` run whose `groups.json` says `mode: "files"`, and that was passed
    `--git-drivers-suppressed`, is typed `changes`, the type a delta run had. The delta rule
    applied to it with no diff involved: NOT CERTIFIED, gate INCONCLUSIVE. With no diff an
    emptied driver cannot inflate what was reviewed, so the suppression is disclosed
    (`meta.coverage.git_drivers_suppressed`) and the run certifies. No driver run reaches this:
    discovery writes `mode: "repo"` for every scope, `--files` included.
  - **Run manifest.** `base`, `pr`, `pr_base`, `worktree`, `flags.gate_scope` and
    `flags.diff_context` are no longer written. A manifest from before that holds them and was
    not a delta run still resumes.
  - **Panopticon makes no Git write to a target repository.** The write door of the Git probe
    (`safe_git.mutate`, for `git worktree add` and `update-ref -d`) and the one fetch that kept
    the operator's environment served only `--pr`, and are removed. A write shape is refused by
    name.
  - **Wording.** The suppressed-driver disclosure (HTML page, run-start stderr) ended "and a
    delta may include them"; it now ends at "dirtiness for them is unknown". `groups.json`'s
    `discovery.surface` is always `repo`.
  - **Not changed.** `summary.health.basis.review_type` still reads `delta` for a report typed
    `changes` (the hand-made inventory above), as it did. The CI security gate's own
    "pre-existing" baseline (`security_gate.py`) is a different thing and is untouched.
- **A scout request that cannot be read no longer drops its scanners silently (#3780).** With no
  tools manifest the scouts' requests are the only required scanner set. A `scout-*.json` that
  failed to parse was warned about and ignored, so the scanners it asked for were required by
  no one: the run passed, certified, where the intact file gives INCONCLUSIVE. Reachable on a
  driver run with no tools manifest whose scout file is damaged after the coverage phase, and
  on any direct `synthesize` call.
  - Such a file is now an integrity failure: `meta.integrity.scout_files_unreadable` lists it,
    the run is NOT CERTIFIED, a PASS gate is INCONCLUSIVE, and the terminal and the HTML name
    the files ("SCOUT FILES UNREADABLE — …"). With a manifest too.
  - "Cannot be read" is: the read or parse fails, the content is not an object, or `tools` is
    present and is not a list of names. `tools: []` and a missing `tools` are still a decline.
  - What the other scout files asked for still counts.
  - **The coverage phase's scout retry counter is renamed** `scout_attempts.json` (it was
    `scout-attempts.json`). The old name matched the scouts' file pattern and is the scout
    output of a group named `attempts`, a valid name: the two shared one file and overwrote
    each other, and the counter was counted as a scout profile. So
    `meta.coverage.scout_profiles_seen` is lower by one on a run that retried a scout.
    - A run resumed across the upgrade keeps what it spent: the coverage phase moves a
      counter it finds under the old name to the new one.
    - Synthesis tells a counter left under the old name by its shape (an object of counts
      with no `tools` or `domains` key) and passes it over; anything else there is read as a
      scout's reply.
    - The one case that reads worse: a run in flight at the upgrade, with a group named
      `tools` or `domains` whose scout had been retried. Its old counter (`{"tools": 1}`)
      cannot be told from a scout's reply and is named as unreadable. Delete
      `scout-attempts.json` from the run folder, or re-run with `--reset`.
  - In the Integrity line and on the page, each name in a named list (these files, the
    groups with no SEC cell, the findings with an unknown severity) is now spelled inert and
    cut at 80 characters.
- **More than one capture for one scanner is that scanner's failure (#3780).** Ingest keyed
  its record by the capture's name without the extension, so with `bandit.json` and
  `bandit.sarif` both present the file read last decided: a clean capture overwrote the record
  of a failed one.
  - The runner writes one output per scanner, so a second capture is not this run's and which
    one is the scan cannot be told. The scanner's record is `failed`, reason "more than one
    capture for one adapter: bandit.json, bandit.sarif", in whatever order the files are read.
  - **This changes results on direct ingestion:** two captures that both parse cleanly now read
    `failed`. The findings of every capture that parsed are still reported.

- **The letter grade leaves everything a person reads; the health score leads (#3672).** Owner's
  ruling, 2026-11-23. Measured runs scoring from the mid-30s to 70 all landed on C, D or F, so
  the letter hid progress and headed nearly every first report with a low mark. Nothing is
  recomputed: the health score, the gate and certification are what they were.
  - **Terminal summary:** the headline is `**Health:** 63.2 / 100  **Risk:** HIGH  **Gate:** FAIL`
    (was `**Grade:** D …  **Risk:** …  **Gate:** …  **Health:** 63.2 / 100`). `**Grade basis:**`
    is `**Health basis:**` and `**Grade provisional:**` is `**Health provisional:**`.
  - **HTML report:** no Grade badge; the Health badge is first, in the header and in each
    `--compare` panel. A report with no score shows `Health: n/a`.
  - **A held-back result still says so, beside the score,** on the condition the letter used and
    with the same reasons: `63.2 / 100 (provisional; 145 tool findings unanswered by their
    advisors)`. With no score it reads `n/a (provisional)`.
  - **The cap sentence is gone** ("capped from A by 2 confirmed CRITICAL"). It described the
    letter; Risk names the worst confirmed severity.
  - **Groups section:** each panel shows the worst gate-eligible severity
    (`security CRITICAL / code none`) where it showed an A to F rollup letter.
  - **New:** a certified run that carries a `coverage_note` prints it as `**Coverage note:**`
    (terminal) and `Coverage note:` (HTML). Before, only the JSON showed it.
  - **The JSON keeps the letter for one release.** `summary.overall_grade`, `provisional_grade`,
    `grade_cap`, `grade_shortfalls` and each group's `panel_grades` are unchanged in name and
    value. **The letter fields are removed in 5.6**; anything scripted against them should read
    `summary.health.score`, `summary.gate` and `summary.coverage_certified`.
  - **Stored sentences reworded.** No key changed, but these string values did, in
    `summary.coverage_note` and wherever it is printed. Anything matching on the old text:
    - `grade provisional: <reason>` is now `health provisional: <reason>`;
    - `gate certified; grade provisional — low-value panel(s) incomplete: …` is now
      `gate certified; health provisional — low-value panel(s) incomplete: …`;
    - `no review cell answered: health and grade are unknown, and …` is now
      `no review cell answered: health is unknown, and …`;
    - `… A letter is certified only at the default scan settings, …` and
      `… A letter is certified only when every applicable review area ran, …` now begin
      `A health score is certified only …`.
  - **Printed lines reworded:** "not counted toward the gate, grade or health" is "… the gate or
    health"; "not counted by the gate or the grade" (rejected scanner findings) is "… the gate
    or health"; "risk level and health grade anyway" is "risk level and health anyway"; the
    terminal's provisional line no longer repeats the note's own "health provisional: "; the HTML
    class `provisional-grade` is `provisional-health` and `badge grade` is gone; `synthesize
    --help` no longer says "grades".
  - Not in this change: the health bar, the trend since the last run and the next-step list.
    They follow in their own change once their spec is approved. `devtools/compare_runs.py` and
    `devtools/matrix_stability.py` still print the letter from the JSON until 5.6. The sample
    run under `docs/samples/` is from before this change and still shows a letter; its page
    says so.

- **A tree with an ecosystem no auditor ran on is no longer certified (#3700).** A tree whose
  JavaScript lockfile osv-scanner audited, and whose `pyproject.toml` only pip-audit reads and
  only under `--online`, certified offline with PASS: the unaudited ecosystem was named in
  `coverage_note`, which the terminal and the HTML show only beside NOT CERTIFIED.
  - An applicable ecosystem recorded as `needs_online` or `not_run` is now a gate-relevant gap
    (owner's ruling, 2026-11-20): coverage is NOT CERTIFIED, a PASS gate is INCONCLUSIVE (exit
    2). The letter stands, as for a missing scanner or the whole-tree gap. A FAIL stays FAIL.
  - `no_auditable_file` (a `package.json` with no lockfile) is still disclosure only.
  - **This changes results:** an offline run of such a tree is INCONCLUSIVE until it runs with
    `--online`.
  - `security_gate.py` (the CI gate) does not read the dependency-audit receipt and is not
    changed (#3791).

- **An advisor's rejection no longer discards scanner hits it did not judge (#3756).** A scanner
  rule that fires several times in one file is one finding with several lines. The advisor was
  given all of them with nothing saying they were one claim, and one REJECTED discarded them all.
  In the 5.4.0 stability sweep a real command injection was lost this way in every run: nine hits,
  five judged safe (correctly), the real one named as "outside the claim" and discarded with the
  rest.
  - The advisor is now told that every hit is part of the claim, and its verdict names the lines
    it examined in a new field, `judged_loci`. REJECTED takes effect only when that list names
    every line of the finding. Otherwise the finding stays in the report as `needs_more_info`,
    with the lines nobody judged in `evidence.unjudged_loci` and a count at the start of
    `evidence.reasoning`.
  - **This changes results.** A scanner finding with more than one hit that an advisor rejected
    without naming every line is no longer in `discarded_claims`. It is in `findings`, not
    verified, capped at MEDIUM like any unverified pattern hit (kept at its own severity, and
    gating, under `--gate-unverified`). That includes every verdict written before this release:
    a resumed run or a replay of an archived run shows such findings again.
  - Not changed: CONFIRMED and NEEDS_MORE_INFO; a finding with one hit; an agent's claim.
  - Limits: a rule that fires on many lines of one file can be confirmed and will rarely be
    rejected, since every line must be named. A hit with no line number cannot be named, so a
    finding that holds one cannot be rejected.
  - The advisor verdict schema and the Codex generation schema gain `judged_loci`; the report
    schema gains `evidence.unjudged_loci`.
  - **A rejected scanner HIGH or CRITICAL is now shown as rejected.** A rejection takes a
    finding out of the gate and the grade, and it was visible only as a count on the terminal
    and inside the collapsed "Discarded claims" block of the page. Such findings are now listed
    in the terminal summary and, open, on the page, each with its location, scanner, rule, hit
    count and the advisor's reasoning. The report gains `meta.rejected_scanner_findings`
    (`count`, and up to 50 `rows`), which stays in the main report file when
    `discarded_claims` moves to a sibling file. Nothing counts differently.

- **A requirement with no pinned version is no longer scanned as version 0.0.0 (#3749).**
  osv-scanner reports a requirements-file entry that has no `==` pin as version `0.0.0`, and
  every advisory whose range starts at zero then matches. In the 5.4 batch that was 135 rows:
  the advisor rejected 120 and 15 stayed in reports as findings, some of them HIGH.
  - Such a match is not a claim about an installed version. It is no longer a finding: it is
    not in `findings[]` or `discarded_claims`, it is never put to an advisor, and the gate,
    grade and health read as if the scanner had not said it.
  - The report says what was left out, per manifest: `meta.coverage.tools_unpinned`, and one
    line in the summary and the HTML page, with the packages, the number of advisories and up
    to 20 advisory ids. Certification is unchanged.
  - An advisory with no fix is true of whatever version gets installed, so it stays a
    finding: a malicious-package record (`MAL-…`), or one whose range for the package never
    ends. Only an advisory whose ranges for the package all end (`fixed`, `last_affected` or
    `limit`) is left out; one whose ranges cannot be read stays.
  - Only osv-scanner's PyPI rows from a `.txt` requirements manifest at exactly `0.0.0`. A
    requirement really pinned at `==0.0.0` (or `===0.0.0`) is kept. Lockfiles, other
    ecosystems and other scanners are untouched.
  - To have an unpinned requirement audited, pin it.
- **A scanner finding in a test path or a dev-only manifest no longer decides the gate by which
  way its advisor leaned (#3755).** Whether a path is a test path is a fact, but each advisor
  decided it again ("or is it test scaffolding"). In the 5.4.0 sweep one repository failed its
  gate in every run on private keys under a test directory, each confirmed in only some runs, and
  another's only CRITICAL, an advisory in a test-tooling lockfile, was confirmed in five runs and
  rejected in the sixth, which graded two bands higher.
  - The controller now states the fact at ingest, as `tool_evidence.path_context`: `test` under
    a test directory (`test`, `tests`, `spec`, `__tests__`, `e2e`, `testdata`, `fixtures`,
    `__fixtures__`), `dev_manifest` for a dependency advisory in a manifest under one or in a
    development requirements file. It is decided from the path inside the review root.
  - A requirements file is dev-only only when every file it includes (`-r`, `-c`, followed to
    the end) is dev-only too. `requirements-dev.txt` holding `-r requirements-prod.txt` is not
    marked: the scanner labels production's advisories with the file it was pointed at. When
    the included files cannot all be read, there is no mark.
  - The advisor is told the fact as settled, and judges only whether the claim is true of what
    is at the location.
  - **The rule (owner's ruling, 2026-11-23).** In `--security standard` such a finding is
    reported and not gate-eligible: out of the gate, the grade and health. In `--security
    redteam` it gates only when CRITICAL or secret-class (#1578 policy C). Severity is unchanged.
  - The report shows it: the row carries `gate: {"eligible": false, "rule": ...}`,
    `meta.coverage.tools_context_not_gated` counts per rule, and the summary and HTML say so.
  - **This changes results.** A run that failed its gate only on scanner findings in test
    paths now passes in standard mode; use `--security redteam` to gate on secrets and
    CRITICALs there.
  - A reviewer's own claim at the same line as such a scanner finding stays a separate row.
    Merged into one, the scanner finding was in the gate whenever the claim was the more severe.
  - Not covered: a file only named like a test, an agent's own finding in a test path, and
    dev-only packages inside a shared lockfile.
- **A run's paths are settled once per invocation (#3779, part 2).** Every path lookup read
  `run-manifest.json` again, and a failed read meant "no manifest": the flat `.panopticon/` path,
  with no error. One failed read in the middle of synthesis sent the synthesize step to
  `.panopticon/report.json` while the driver checked the tagged report of an earlier attempt
  and then pointed the flat link at it.
  - `driver run` now reads the manifest once, when it starts or resumes the run, and uses that
    run's tag for every path until it returns. `driver loop` does so in each step and keeps the
    last step's tag between steps; `driver persist` reads it once for its paths. A phase
    function called directly, outside the driver, reads the manifest on every lookup as before.
  - **A new run does not take a tag an earlier run's files already use.** The tag holds eight
    characters of the run id, so two runs sharing them, with one host, mode, scope and date,
    shared every durable file name, and one could take the other's report for its own. A new run
    whose tag is on disk (`runs/<tag>` or any `<tag>-*` file) draws another id before it writes
    its manifest. After eight draws it stops with the reason.
- **Two drivers can no longer work on one review root at the same time (#3779, part 1).** Nothing
  stopped a second `driver run`, `loop` or `setup` on a root where one was already running. Each
  reads `.panopticon/`, decides and writes, so the second acted on what the first was changing: a
  second driver's `--reset` deleted the run folder under the first, and a driver that woke after
  a newer run had finished set that run's report aside.
  - Each of the three verbs now holds a lock on the review root from before it first reads
    `.panopticon/` until it returns. A second one changes nothing and ends in `error`: `another
    driver is running on this review root (pid <n>, `driver loop`, since <time>): wait for it to
    finish, or stop it, then run again`.
  - The lock is `flock` on a file under `$PANOPTICON_STATE_DIR/locks/`, outside the reviewed tree,
    named by the root directory's device and inode numbers: a link to the root, or the same
    directory typed in another letter case, is the same lock. The operating system releases it
    when the process exits, so a killed driver leaves no stale lock.
  - **The state directory must now be writable** for `run`, `loop` and `setup`. A read-only one,
    from which the stamp key alone could be read, is refused with the reason.
  - The driver's child steps hold the same lock. A synthesis step that outlives a killed driver
    keeps the root until it exits, so a retry cannot start beside it; the refusal names its pid
    and says `kill <pid>`. Reviewer agents and scanner containers never hold the lock.
  - A lock that cannot be used (a state directory that cannot be written, is not yours, or is on
    a filesystem that refuses `flock`) stops the driver before it touches the tree, with the
    reason and the remedy.
  - Not covered: `driver persist`, `driver readiness` and `driver migrate-config` take no lock,
    nor does an entry script run by hand (`synthesize.py`, `discovery.py`,
    `devtools/replay_report.py`). Two state directories (two machines or two users on one shared
    tree) do not exclude each other. A lock file deleted or replaced while it is held lets a
    second driver in, and so does replacing the root directory itself.
- **A tool finding is no longer dropped because its location spells a fixture, vendored or
  generated directory it is not in (#3771).** Suppression by path name read the scanner's reported
  location as text. A location carrying URI syntax or dot segments, such as
  `#/tests/fixtures/Cargo.lock`, `tests/fixtures/../../Cargo.lock` or its percent-escaped form,
  spelled a suppressed directory around a file that is not in one, and a HIGH finding there was
  dropped as `fixture-corpus`. The same held for vendored directories, virtualenvs, run artifacts
  and bytecode, and for an operator's `exclude_paths:` globs.
  - Suppression and exclusion by path now apply only to a plain path: no `..` segment, no `%`,
    `?`, `#`, backslash or control character, and no leading scheme or drive. A finding at any
    other location is kept and reported.
  - Plain paths are suppressed as before, including `./vendor/lib.js` and names with spaces,
    `@`, `+` or non-ASCII letters.
- **A synthesis retry that dies without writing a report no longer ends the run on an earlier
  attempt's (#3769).** The driver took any usable report at the run's report path for the one its
  synthesize step had just written. When an attempt had published a report and then not finished
  (an artifact that failed validation, a marker that could not be cleared, an interrupt), the
  retry's step could die before writing anything, with an uncaught exception (status 1) or a
  refusal (status 2), and the driver read that as a gate FAIL or INCONCLUSIVE beside a report:
  it cleared its retry marker and finished `complete` on the earlier attempt's verdict. A status 4
  without a report ended in `error`, with `.panopticon/report.json` pointed at the earlier report.
  #3706 closed this for status 3 and for statuses outside the list.
  - Before the step runs, the driver now moves what an earlier attempt published (the report,
    its HTML page, the X0X and its failure log) into `.panopticon/runs/<tag>/earlier-attempt/`.
    A report found afterwards is this attempt's. A step that publishes none ends the run in
    `error`, with the retry marker kept, whatever its status. The earlier files are kept in the
    run folder, which `--reset` clears; a later retry replaces them.
  - **A new run whose synthesis fails no longer leaves `.panopticon/report.json` on the run
    before it (#3778).** The flat `report.json` and `report.json.html` links stayed on the
    previous run's report, beside this run's `error`, so a reader of the flat path read another
    run's verdict. The driver now removes both links first, before anything is moved and
    whatever they point at. Until the attempt publishes, the two paths do not exist. The
    previous run's tag-named files are not touched. A regular file at a flat name, as a
    pre-5.1 run left, is moved with the earlier attempt's files.
  - A name that cannot be looked at, a link that cannot be removed or a file that cannot be
    moved stops the attempt before the step runs, with the reason, for example
    `synthesize could not set aside an earlier attempt's <file>: <reason>`. Only "no such
    file" counts as nothing there. Only regular files are moved. A link, a directory or a FIFO
    at a name the step publishes at is left for the step, which refuses it as before, and the
    driver takes no report through a link.
  - Not changed: split parts and a discarded-claims file of the earlier attempt stay where they
    are, since only a report names them. A split report that was set aside cannot be read whole
    from there.

- **No run id, no certification (#3766).** A `synthesize` call that is given a tools directory
  and no `--run-id` has nothing that binds the directory's scanner output to it. Such a call could
  read PASS, certified: with no `tools-manifest.json` a scanner nobody requested could fail
  (unparseable output, an adapter that raised, pip-audit's empty capture when it refuses to audit)
  and not count, and with a manifest the manifest's own lists decided what was required.
  - **This changes a verdict that was PASS.** A call with a tools directory that is there, without
    `--tools-skipped` and without a run id, never certifies tool coverage. It reports the new
    `meta.integrity.tools_run_unbound: true` and `summary.coverage_certified: false`. The gate is
    INCONCLUSIVE (exit 2) unless a finding already makes it FAIL (exit 1) or `--fail-on off`
    turns it off (exit 0). An empty `--run-id ""` is read as no run id: the driver sends it for a
    run manifest that carries no `run_id`.
  - Findings are still ingested and reported, and `meta.coverage` still says what was produced,
    failed or absent. A hand `run_tools.py` + `synthesize.py` pair has no run id and reads
    INCONCLUSIVE for coverage. A certified result comes from a driver run, which passes the run
    id.
  - Not changed by this rule: a run with a run id; a `--tools-skipped` run; a call with no tools
    directory, or one that is not there. A tools directory that cannot be listed is a separate
    change, below, and applies to each of these that is given one. A tools manifest is looked for
    in the run directory (`--run-dir`, or the directory of `--groups`), never in the tools
    directory. A `tools-manifest.json` inside `--tools-dir` is read as a JSON file with no
    registered adapter.
  - Two existing tests asserted the old exit code of such a hand call and now assert exit 2:
    `TestReport.test_main_tools_exclude_and_fixture_prune_wired_end_to_end` (was 0 or 1) and
    `TestToolsDirIntegration.test_direct_run_without_root_reclassifies_against_the_ingest_root`
    (was 0). Twelve more keep every assertion and run with a run id and its receipt, as the
    driver's runs do (`TestRedteamGatesVendoredToolFindings`, and
    `test_valid_zero_finding_output_still_certifies` in `TestUnusableScannerCertification`).
  - With no manifest, every registered adapter with a `failed` disposition is now named as lost
    coverage, `produced_unusable` in `meta.coverage.divergence.tools`. A `.json` or `.sarif` file
    with no registered adapter is listed as before and is not named there.
  - **A tools directory that cannot be listed is lost coverage.** A `--tools-dir` whose entries
    cannot be read looked like a directory with no scanner output, and the run was certified. It
    now reports the new `meta.integrity.tools_dir_unlistable` (the directory and the error,
    redacted, on one line) and is not certified, on every path: with a run id, without one, and
    with `--tools-skipped`, which was PASS, certified, and is INCONCLUSIVE. With a run id and its
    manifest, the scanners the manifest selected are still `requested_absent`, as before. This is
    any failure to list it except "no such file" when the directory is opened. An error part way
    through the entries counts, "no such file" included (that path was a traceback and no report).
    A directory that is not there is unchanged. The directory is listed once, and that listing is
    the one both the ingest and the report use. The report schema gains the key.
  - Tool names on the summary's coverage line are spelled on one line, control characters
    escaped.
  - Exposure: a driver run always passes a run id unless its run manifest has lost the key, so
    in practice this was a standalone `synthesize` call. The output guide says what such a call
    reports.

- **A local Python package with an over-long version number stays with the advisor (#3776).** A
  version holding a number past Python's integer digit limit (more than 4,300 digits) cannot be
  compared with other spellings of the same release, so a registry copy spelled differently was
  never found and the local package's advisory was confirmed as first-party. Such an identity is
  now unknown, for that package alone; the rest of the lock is read as before. Also pinned by a
  test, with no change in behaviour: a registry copy is recognised as the same release across
  spellings of the package name (`lib-x` and `Lib_X`).
- **A target whose path holds `[`, `*` or `?` is reviewed like any other (#3701).** The run looked
  for its own files with `glob`, and passed the run folder's path as part of the pattern. Under a
  review root such as `repo[x]/`, `[x]` was read as a character class, so nothing matched: the
  report held no agent finding and no reviewed cell, every verdict was counted as "unknown", and
  it said only "NOT CERTIFIED — incomplete". `--reset` there removed the run's own folder, left
  its flat artifacts in place, and deleted the flat artifacts of the sibling `repox/.panopticon/`,
  which is what the pattern matched. It said nothing.
  - Every such lookup now takes the directory as it is spelled: the findings files, dispatch
    plans, scout replies and coverage files of a run, the dispatch counts in `meta.cost`, the
    `--reset` sweep, the report parts surfaced from a `--pr` worktree (code no run reaches while
    delta review is withdrawn, #3735), and the host transcripts read for token usage.
  - pip-audit had the same fault in the other direction: an empty `repo[x]/` beside
    `repox/requirements-dev.txt` read as a Python tree, and the sibling's file was reported as a
    rejected requirements path. It now matches `requirements*.txt` under the target itself.
  - One helper does the matching (`scripts/safe_glob.py`), and a test fails if any module in
    `skill/scripts` calls `glob`. There is one exception, which the test names: `guard_rules.py`
    is loaded with the standard library alone, cannot import the helper, and escapes its
    directory itself.
  - **A directory that cannot be listed no longer reads as an empty one.** `glob` returns
    nothing for a directory it cannot read, so "no such file" and "could not look" were the same
    answer. This fault is older than #3701; it is fixed here because every listing now goes
    through the one helper. A directory that is not there still matches nothing. One that is
    there and cannot be listed is reported by each caller as something worse than the truth:
    - the dependency audit: an existing `requirements-dev.txt` was not seen, pip-audit read as
      not applicable, and the report showed no gap. The Python ecosystem now reads as
      applicable and pip-audit is selected. Where pip-audit cannot list the target either, it
      fails with the reason, and the report shows the ecosystem as applicable with nothing
      produced for it. A result pip-audit already captured is never lost to this: when the
      host parses it and cannot list the target to see which requirements file was audited,
      every finding is kept, located at `requirements.txt` (or `pyproject.toml` when there is
      one), and the reason is printed once;
    - `--reset`: it left every flat artifact in place and said nothing. It now stops with
      `unsafe reset cleanup: <directory> could not be listed: <reason>; nothing was cleared`
      and a non-zero exit, before removing anything;
    - a run folder: its findings files, plans, scout replies, coverage files and verdict
      bundles read as none. The synthesize step now stops with one line,
      `synthesize: <directory> could not be listed: <reason>`, and exit status 3. The driver
      ends the run in `error` with that line on any status of that step which publishes no
      report, and no longer takes a report an earlier attempt of the run left on disk for
      this attempt's: it used to clear its retry marker and finish `complete` on it;
    - `readiness`: a sub-skill row past such a directory says
      `not found (<directory> could not be listed)`, and its JSON row carries `unlistable`;
    - token usage: a failed listing costs the token count and never the review. The
      collector stops with `collect-usage: <directory> could not be listed: <reason>; usage
      was not collected`, the driver relays that line (it used to print the "wrong
      directory?" advice for every failure), and `meta.cost.tokens` stays null. A Kimi reply
      whose wire directory cannot be listed is kept, with its usage unknown and the reason on
      stderr. A `claude-<uid>` directory under the temp root that another user owns is passed
      over, as it cannot hold this session's transcripts. Our own stops the collection, closed
      to us or not.
  - Each of those lines is one line whatever the directory is named: a newline or an escape
    sequence in the path is spelled out (`\x0a`, `\x1b`), not printed. A backslash in the path
    is doubled and a byte that is not UTF-8 is spelled `\udcNN`, so two different names never
    print alike. A credential in the name is redacted, as in every other diagnostic.
  - The helper refuses a pattern that would leave its directory: an empty, absolute, `.` or
    `..` part, no pattern at all, or an empty directory is a `ValueError`. So is a part that
    holds a backslash or starts with a drive (`C:`), on every platform.

- **A reply whose token usage could not be measured is no longer counted as zero tokens
  (#3764).** The dispatch ledger records `usage: {}` for such a launch: a Kimi reply whose wire
  file is missing or, since #3701, whose directory cannot be listed, or a host that timed out
  before it printed its figures. `usage.json` and `meta.cost.tokens` summed that row as 0 and said
  nothing, so the total was too low with no sign of it.
  - `usage.json` now counts those launches in `unmeasured_rows`, split by host
    (`unmeasured_by_host`) and by phase (`unmeasured_by_phase`). They add to no figure.
  - `total_is_lower_bound` is true when `total` leaves some launches out. When no launch at all
    was measured, `total` is null, not 0; the same holds for one phase's figure in `by_phase`.
  - One rule decides whether a launch was measured, for every host: at least one of the four
    counters the ledger sums was reported as a number. A usage that held only nulls, only a
    total or a thinking count, or no counter at all was written as four zeros and read back as
    an exact 0. It is now written as `usage: {}` and counted as unmeasured, for a Claude
    envelope, a Codex turn, and an agy or Gemini envelope. Kimi's wire reader already worked
    this way.
  - What a measured row holds differs by host. A Claude row holds only the counters its envelope
    reported as integers; one that was not reported is left out. Codex, Kimi, agy and Gemini
    build all four from their own fields, so on a measured launch a counter they did not report
    reads 0.
  - A ledger written before this change is read as it was: a row that already holds four zeros
    is an exact zero, on a resumed run too.
  - A run that launched nothing still reads 0, and a launch that measured zero still counts as
    measured. The rows an interrupt writes are not launches and are not counted.
  - An entry the runner refused before it launched anything spent nothing, so it is not counted
    either: an unregistered enforcement shell, a model the host does not list, an argv the
    Claude runner will not launch. Its ledger row carries `launched: false`. A failure that
    cannot say whether a child started (a timeout, a crash, a launch that raised) is counted.
    So are Codex's own refusals before launch (a runner that was not prepared, an entry binding
    that does not match), which are raised beside the launch and carry no such mark.
  - `meta.cost.tokens` is that document unchanged, so a reader that summed `total` or a
    `by_phase` value must now expect null there. No finding, gate or certification reads it.

- **Maven and Gradle advisories always stay with the advisor (#3623, owner rulings).** Like Go,
  neither has a first-party marker. A gradle.lockfile lists only resolved external modules,
  never the build's own projects, so no lock entry is a local project a manifest proves. A Maven
  reactor module's pom.xml can state literal coordinates, but nothing shows the pinned scanners
  ever report a sibling module, so the owner ruled against building a marker for an unseen
  case; it is revisited only if a real run shows one. A reactor parent, a module, a Gradle
  project and a registry artifact are all pinned to the ordinary tool-advisor path under every
  advisory adapter, and nothing is read from the ingest budget.

- **An advisory's ecosystem must agree with its lock (#3760).** The first-party marker chose its
  parser from the lock's file name alone and never read the advisory's own ecosystem. A scanner
  record that said `Maven` (or `Go`) but named a `Cargo.lock`, an npm lock or a Python lock, with
  the name and version of a local package, was classified first-party and confirmed without an
  advisor. A declared ecosystem must now be exactly the lock's (`crates.io`, `npm`, `PyPI`), or
  the finding stays with the advisor, decided before the lock is read. osv-scanner always
  declares one, so an osv finding with none (or a JSON `null`) is refused too; only Trivy and
  the audit adapters, whose findings carry no ecosystem, are judged by the lock alone, as
  before. The osv-scanner adapter also no longer uses a record's bare ecosystem as its file
  when the record has no source path: it reports `manifest (<ecosystem>)`, with the ecosystem
  rendered inertly, which is never a lock name and keeps records of different ecosystems
  apart. `location.file` is part of the finding fingerprint, so such a sourceless record's
  fingerprint and reconcile key change once (from `npm` to `manifest (npm)`).

- **Tools closure re-resolved: semgrep 1.185.0 (supersedes Dependabot #3751; #3619 not taken).**
  - Taken as offered: semgrep 1.183.0 -> 1.185.0, with the Dockerfile `SEMGREP_VERSION` moved to
    match; bracex 3.2.1 -> 3.2.2; filelock 4.2.9 -> 4.2.10; markdown-it-py 4.2.0 -> 4.3.0;
    py-serializable 2.1.0 -> 2.2.0; pydantic 2.14.2 -> 2.14.3; sse-starlette 3.6.0 -> 3.7.0;
    stevedore 5.9.1 -> 5.10.0. The pyproject ruff floor is now 0.17.5.
  - Two pins moved that Dependabot did not offer. pydantic 2.14.3 requires exactly pydantic-core
    2.50.4 (was 2.50.2). Semgrep requires `structlog~=26.1.0` since 1.184.0, so structlog 26.1.0
    is new and the closure is 92 packages (was 91). Dependabot now offers only structlog's patch
    updates.
  - **Not taken: opentelemetry-api 1.37.0 -> 1.45.2 (#3619), a security update.** Semgrep 1.185.0
    requires `opentelemetry-api~=1.37.0`, and so does 1.186.0, the latest release. The two
    advisories it fixes stay open (GHSA-mf5v-w3w3-f6cg, GHSA-xcq7-p3pf-p88h), as do the mcp and
    wcmatch ones, which Semgrep pins the same way (`mcp==1.29.0`, `wcmatch~=8.3`).
  - Semgrep's SARIF writer, its error ids and its target selection are unchanged between the two
    releases, so the adapter reads 1.185.0's output as it read 1.183.0's.
  - The closure was re-resolved with `uv pip compile` for Python 3.12 on both linux architectures
    (identical results), and `bump_pins.py requirements --write` wrote the digests.
- **A resume under a live host limit stays paused instead of erroring (#3646).** A run paused
  for a host outage (a Claude weekly limit, in the owner's run) was resumed while the limit still
  held. Its capability probe could not launch the write/read canary, so both guards read unknown,
  and the proven -> unknown move was refused as "host posture changed mid-run" -- an `error` for
  a run that was only paused. The canary now classifies its own failed launch exactly as the loop
  classifies a reviewer's (`runners.outage.classify_failure`, via `Runner.parse_envelope`). When
  every moved guard is unknown for that host-class reason, the run stays `paused`, with the resume
  advice, the host's own redacted error, and the run folder byte-for-byte unchanged (the posture
  and the manifest's disclosure stamp included). A probe that ran and proved less is still drift.
  Limits: the limit is recognised only in the CLI's JSON envelope, as in the loop, so a limit
  printed as plain text or on stderr alone is still refused as drift. And a FIRST run under a
  limit is refused with the unmeasured posture already recorded, so its refusal (and #3220's,
  for a canary that measured nothing) now says to re-run with `--reset`: a plain re-run that
  measures the guard was itself refused as a posture change.

- **Python advisories against the project's own packages are first-party (#3623).** The Cargo
  and npm rule now has a Python twin. An osv-scanner or Trivy advisory naming an exact name
  (PEP 503 normalised) and version from the review root's own `uv.lock`, `poetry.lock` or
  `pdm.lock` is confirmed at ingest, without an advisor, when every lock entry with that identity
  is a local-path package -- a uv `editable` / `directory` / `virtual` source, a Poetry
  `directory` source, a PDM `path` -- whose realpath is inside the review root and whose own
  `pyproject.toml` has the same name and a static version and is publishable. `[project]` comes
  first; Poetry's legacy `[tool.poetry]` is read only without it.
  - **Unpublishable:** any `Private ::` classifier (PyPI refuses them all), `package-mode =
    false`, `[tool.uv] package = false`, `[tool.pdm] distribution = false`, a uv `virtual`
    source, and `dynamic = ["classifiers"]` (a private classifier filled in at build time could
    not be seen). The review root itself is exempt, as for npm's `private`; a member is not.
  - **Fails closed onto the advisor path:** a dynamic version, a registry / git / url / archive
    copy of the same identity (or of a PEP 440-equal spelling of it, such as `1.2.0-rc1` beside
    `1.2.0rc1`; confirmation itself stays an exact match), a second local spelling of the same
    release, an outside-tree package, a version mismatch, a lock entry whose name is not a PEP
    508 name, a malformed lock or manifest, and an unread manifest.
  - **Out of scope:** `Pipfile.lock` and `requirements.txt` (no versioned local identity), and
    pip-audit, which audits an environment rather than the lock.

  Every read spends #3634's shared ingest budget; fingerprints and reconcile keys are unchanged.
  - **All ecosystems:** a lock that resolves to a file of another name (`poetry.lock` symlinked
    to `pdm.lock`, `uv.lock` to `Cargo.lock`, `package-lock.json` to `npm-shrinkwrap.json`) is
    no longer read. The parser and its cache follow the resolved name, so such a lock could be
    parsed as a format no scanner read it as.

- **Go advisories always stay with the advisor (#3623, owner ruling).** Unlike Cargo, npm and
  Python, Go has no first-party marker: a go.mod declares `module M` but no version of its own
  (the main module's comes from VCS tags at build time), so there is no identity a manifest can
  prove. A main module, a go.work `use` module and a local `replace` target -- whose version is
  the consumer's `require` line, often a placeholder pseudo-version -- are all pinned to the
  ordinary tool-advisor path under osv-scanner and Trivy, and nothing Go is read from the
  ingest budget. No behaviour changes; this documents and pins it.

- **A host-cut-short verify phase now names the host and resume path (#3753).** The dispatch
  ledger preserves the loop's host/entry failure class, and synthesis joins each verify entry's
  latest result to the exact unresolved cell or tool claim before counting the never-launched
  tail. The JSON summary, HTML header and terminal grade line name those counts, the host class,
  and the same-command resume path; an unreadable/oversize ledger names its class as unknown
  instead of hiding the gap. A completed retry retires the old outage, entry-class failures do
  not trigger the reason, and the shared undone-work policy controls certification, gate, and
  provisional-grade posture. Unknown-shape entries are a conservative count and can overlap
  named pending work. A bare tool-stderr `quota reached.` sentence remains entry-class.

## 5.4.0 — Verdict integrity and the whole-repository audit

Cut after a five-gate review of everything since 5.3.0 (security, correctness, robustness,
evidence, contract), each gate by a reviewer who took no part in the work.

**Known issues in 5.4.0.** All but the last fail closed: the run reads worse than it is, never
better.

- **`--severity` or a docs tree can leave a confirmed scanner finding "unanswered" (#3739).**
  With `--severity` set to anything but `all`, or for findings under a docs tree, a scanner
  finding its advisor confirmed can be reported as unanswered: the run is NOT CERTIFIED
  (INCONCLUSIVE where nothing else fails the gate) and the finding shows as MEDIUM
  `tool_reported`. Run without `--severity` (`--reset` for a finished run); for a finding
  under a docs tree, check the unanswered scanner finding by hand.
- **Re-running a loop that still cannot launch spends dispatches (#3740).** Re-running
  `driver loop` while the `--max-budget-usd` cap is already reached, or in session mode before
  the agents finish, charges every pending review cell one of its three dispatches each time,
  with nothing launched. After three such re-runs the cells are exhausted, then the
  tool-advisor entries the same way, and the run completes INCONCLUSIVE, not certified. Only
  `--reset` recovers. After a budget stop, raise `--max-budget-usd` before you re-run.
- **Three crash points need a hand (#3741).**
  - If `driver loop` dies with an `OSError` traceback (disk full, read-only run folder), fix
    the cause and re-run the same command.
  - If the next run says "cannot recover stale batch batch-N.json" and
    `.panopticon/runs/<run-tag>/batch-N.json` is 0 bytes, delete that file and re-run.
    `--discard-batch` does not help.
  - If the driver was killed as review finished and `.panopticon/run-manifest.json` has no
    top-level `out_file_snapshot` key, delete
    `.panopticon/runs/<run-tag>/out-file-hashes.json` before re-running. If you already
    re-ran and the report says "CONTENT SNAPSHOT CHANGED",
    only `--reset` recovers. Never delete a snapshot the manifest has stamped.
- **No advisor is asked about a scanner finding that a reviewer's claim absorbed (#3734).**
  When a report says "1 tool finding unanswered by its advisor" (or "N tool findings
  unanswered by their advisors"), check those scanner findings by hand.
- **An advisory against the project's own package is not always confirmed (#3747).** When a
  scanner advisory matches the reviewed project's own package, the advisor can answer
  `needs_more_info` because it could not read the manifest, and the answer can differ between
  identical runs. Rarely it rejects the advisory as "not an external dependency", and then the
  finding is dropped: this is the one known issue where a run can read better than it is.
  Check advisories that name your own package by hand.

- **BREAKING: delta review is withdrawn (#3735). Panopticon 5.4 is a whole-repository audit.**
  `--pr`, `--changes` (`-c`), `--base` and `--gate-scope` are refused at the command line, with
  `--diff-context`, on `driver run`, `loop`, `readiness` and `persist`: exit 2, one message,
  before a root is resolved, a PR worktree acquired or a file written.
  - Why: reviewing a diff was never calibrated or stress-tested. Every measurement behind 5.4 is
    a whole-repository run. The five-gate review found a `--pr` run that passes, certified, with
    a new finding on a changed line (#3731, #3732), in one case with no hostile agent involved.
    A wrong PASS on a pull request is the worst failure this tool can have.
  - What to do instead: run a whole-repository review, or scope one with `-f`, `-d`, `-g` or
    `--files`. `--files` with no `--base` is unchanged.
  - A run folder that was started as a delta review is not resumed: `driver run`, `loop` and
    `persist` stop with the same reason, and `readiness` says so. `--reset` discards the folder
    and starts a whole-repository run.
  - `discovery.py` and `synthesize.py` refuse their delta flags when run by hand
    (`--scope-changed`, `--base`, `--pr-base`, `--pr-worktree`, `--diff-hunks`,
    `--diff-hunks-run-id`, `--changes`, `--gate-scope`, `--diff-context`).
  - A `diff-hunks.json` left in a run folder no longer turns the on-diff gate on. The driver
    handed it to `synthesize.py` whenever the file was there, whatever the run's manifest said.
  - `gate_scope` in a committed `panopticon.yml` stays a valid key and has no effect. No config
    key and no environment variable selected delta review, and none does now.
  - The delta code is still in the tree, unreachable, and is deleted in 5.5 (#3736). Delta review
    returns when it has been rebuilt and measured.

- **A scanner rule's hits are read at their worst, and a merge cannot lighten a confirmed
  finding (#3731, #3732, high).** Two things an honest run got wrong, with no hostile agent:
  - A scanner rule that fires several times in a file is one finding, shown at its lowest line,
    and it kept that hit's severity. A rule that fired LOW at line 10 and CRITICAL at line 300
    was one LOW finding: PASS, letter A. It now carries the highest severity among its hits,
    and `severity_from` names the hit when it is not the shown one.
  - The health score is a sum over rows of severity times lines spanned, and the merge kept the
    winning row whole. A one-line finding that won the merge over a confirmed finding spanning
    50 lines cut its weight to a fiftieth.
  - What a hostile reviewer cell could do with them:
    - File a one-line copy of another cell's confirmed HIGH over 50 lines. The letter went from
      F to B with the finding still in the report, certified.
    - File a claim at a rule's LOW hit. The scanner finding was shown there, at LOW, and its
      CRITICAL hit was only another line.
    - File a claim at a lower hit of a rule. The scanner finding moved to that line, away from
      a line where it had been the third finding, and the two left there collapsed into one
      row: the run weighed less for a claim that touched neither.
  - What changed:
    - **A merge group is counted once in the health score, at its heaviest counted finding.**
      The group is what the merge put together at one line. Its weight is the largest own
      weight (the severity a finding is published at, times its own lines) among its findings
      that count for the gate on their own. Nothing is mixed: it is one finding's weight. No
      row's range, severity or evidence changes. A row says `weight_from` when the weight it
      carries is not its own, and the group's other counted rows say `weight_with`.
    - **The shown hit of an aggregated scanner finding is always the lowest line.** A line an
      agent had flagged used to win. Nothing a reviewer writes moves a scanner finding now, so
      no cell changes how many findings sit on a line it never touched, and the shown line is
      the same on every run.
    - An aggregated scanner finding weighs as its widest hit. In 5.4 no scanner adapter
      reports a span, so every scanner hit is one line and this rule changes nothing yet.
    - A scanner finding that a CONFIRMED claim absorbed counts as confirmed with it. No advisor
      is asked about an absorbed scanner finding, so on its own missing verdict it weighed
      nothing, and a claim hid the scanner finding it sat on.
    - A range that ends before it starts is read as one line, the start, at load.
    - `additional_loci` on a reviewer's claim is not weighed. It is the scanner aggregation's
      field.
  - What an honest run can see change:
    - A scanner finding whose hits differ in severity reads higher: the worst hit's.
    - A claim on a later hit of a rule no longer pairs with the scanner finding. They are two
      rows. The claim is not `reinforced` and is not at the head of the verify queue. A claim
      on the first hit still pairs. Which of the two is the row can change where the hits
      differ in severity: the scanner finding ranks at its worst hit now, and can win a pair
      it used to lose. (Corroboration without the move is #3734.)
    - More scanner findings are asked about. A scanner finding that a claim on a later hit
      used to absorb is its own row now, so its advisor is asked, and its place in the verify
      queue follows its worst hit. A run that read INCONCLUSIVE because nobody had been asked
      can read PASS where that advisor rejects the finding, and FAIL where it confirms it.
    - A confirmed scanner-and-claim pair weighs as the heavier of the two. Scanner hits are
      one line each in 5.4, so the heavier is the claim wherever the claim spans more.
    - A merge group whose heaviest counted finding is merged under a lighter row weighs more.
    - **Health can rise** where one merge group has two counted rows: they were added and are
      now counted once, at the heavier. An uncapped `TST-A1*` HIGH that comes back beside the
      confirmed MEDIUM that won their tie (#3727) weighed 25 + 5 and weighs 25.
  - The group-weight rule itself changes no row: which findings are in the report, their
    ranges, severities and evidence, the gate and the certification are as they were. The
    scanner changes above do change rows, as listed.
  - The property that removing any one cell never makes the run stricter now also compares
    the letter and the health score, and a second property pins that adding a cell's findings
    never joins two other findings into one merge group.
  - Known and not fixed here: no advisor is asked about a scanner finding that a claim
    absorbed. The runs with and without a cell are the same once that finding's own answer is
    supplied in both; what differs is whether anybody asked. Three faces of it:
    - A cell files a claim at a scanner finding's line and does not confirm it. A certified
      FAIL becomes INCONCLUSIVE, not certified, with the scanner finding named as unanswered.
      This one cannot make a PASS.
    - A cell's claim breaks the pair that had absorbed a scanner finding, so its advisor is
      asked. The run is then judged on that answer: where the advisor rejects the finding,
      INCONCLUSIVE becomes PASS, certified. Under `--gate-unverified` the run without the cell
      is FAIL (the unanswered finding counts) and the run with it is PASS, certified.
    - A scanner finding that counted as confirmed with the claim over it is asked about once a
      cell's claim breaks the pair, and weighs nothing where its advisor does not confirm it.
    In each the cell gains only the tool advisor's own answer. Asking about every scanner
    finding, absorbed or not, is #3734.

- **The merge ranks a finding by the severity it will be published at (#3727, high).** Findings
  of one category at one line are merged into the most severe. "Most severe" was the severity a
  reviewer claimed, and the controller lowers a severity only afterwards: an override with no
  reason resets it to its code's default (127 of the 398 codes default to LOW or INFO), and a
  `TST-A1*` claim is capped at MEDIUM where no test can witness it. So a review cell could
  claim CRITICAL and CERTAIN at another cell's confirmed CRITICAL, or at a scanner finding, win
  the merge, and then be demoted. The real finding was in neither list: PASS, certified,
  letter A. It was as old as 5.3.0.
  - The merge now ranks by the severity a finding can finally have, as far as its own content
    says: after the override rule, and with a `TST-A1*` claim at CRITICAL or HIGH ranked at
    its cap. The same holds in the verify queue, which is built on the merged list.
  - After the merge, no finding that is not REJECTED stays under a row of lower final severity
    than its own. It comes back as its own finding, whatever the verdict of the row it was
    under.
  - A scanner finding nobody has confirmed is still capped at MEDIUM with the claim merged
    into it, as one row (#3231): a lone claim and a lone scanner finding at one line are
    merged whatever their categories. No review cell can bring that about. It holds for a
    claim the merge ranked where it ends. A `TST-A1*` claim that turns out uncapped ranked
    below where it ends, so it is not left under the scanner's MEDIUM row: it comes back.
  - What an honest run can see change:
    - A different row where the old one was demoted after winning: of two claims at one line,
      the row is the one the merge ranks higher, which is the severity each ends at as far as
      its own content says. (Beside a scanner finding that is not always the higher row in the
      end: see the claim an empty override lowers, below.)
    - A different row where nothing is demoted: a `TST-A1*` claim at HIGH that is not capped
      (a Python module no test names or imports) ranks at MEDIUM for the merge. It now loses
      to a plain HIGH claim at its line that it used to beat on confidence. They end at one
      severity, so it stays merged under that claim.
    - Two rows where there was one: such an uncapped `TST-A1*` claim comes back from under a
      MEDIUM row that won the tie, and from under a scanner finding of its own claimed
      severity or higher that nobody confirmed (the claim at HIGH beside the scanner's MEDIUM
      row, where there was one row at HIGH).
    - A claim that an empty `severity_override` raises now wins its pair. A lone claim written
      LOW or MEDIUM, on a code whose default is higher, ranks at that default. Beside a lone
      scanner finding at or below it on its line, the claim is the row, and when it is
      CONFIRMED it covers the scanner finding: one confirmed row and no tool shortfall, where
      there were two rows and one tool finding unanswered. That is what a claim written at
      the default already got.
    - A claim that an empty `severity_override` lowers can be shown as the scanner's row. A
      lone claim written CRITICAL, on a code whose default is HIGH, that nobody confirmed,
      ranks at HIGH. Beside an unconfirmed scanner finding on its line that outranks that
      (CRITICAL, or HIGH and the more confident of the two), it is merged under the scanner's
      row, which reads MEDIUM while it is unverified. The claim used to be shown at HIGH.
      That is the row a claim written at HIGH already got. With a catalog whose codes carry
      severity ranges, the same holds for such a claim with no override at all.
    - One id can be in the report at two severities: one claim filed twice under different
      codes, by two cells or by one, where the instance that is not capped comes back over
      the other. The two rows can differ in evidence status too.
    - In the verify queue a scanner finding gains or loses its own advisor the same way. A
      claim that ranks below a scanner finding at its line no longer absorbs it, so the
      scanner finding gains one: that is a claim that will be demoted, and also any `TST-A1*`
      claim at HIGH or CRITICAL, capped in the end or not. A claim an empty override raises
      now absorbs the scanner finding it outranks, so that scanner finding loses its own.
  - No finding is published at a severity it would not have had before.

- **Docs: repeatable results are claimed for a committed matrix (#3729).** The same version,
  the same pinned repository and the same committed `panopticon.yml`. A freshly proposed matrix
  can differ between two setups on one commit, in how files are grouped and in group names, so
  commit the draft before comparing runs. The README and the setup guide now say so, and point
  at where each report says which it ran under: `meta.matrix.origin` (`committed` or
  `working_tree`) and the `Matrix:` line (`origin=committed (reused: ...)` or
  `origin=working_tree (FRESH: ...)`). No behaviour change.

- **Merging findings at one line no longer changes what the run owes (#3716).** Findings of one
  category at one line are merged into the most severe before any verdict is read, and only the
  CONFIRMED findings under it came back (#2991). So a claim at another finding's line could take
  it out of the accounting: an unverified CRITICAL under a REJECTED claim was in neither
  `findings` nor `discarded_claims`, and under a NEEDS_MORE_INFO claim it read as "unsure". Either
  way the gate went from INCONCLUSIVE to PASS and the run certified. A HIGH tool finding with no
  verdict was lost the same way under an agent claim.
  - **What is owed is counted before anything is merged.** A claim that was owed an advisor's
    answer and has none is one unanswered finding whatever it is merged under. One claim held by
    several cells counts once.
  - **A silent advisor is a shortfall even when another cell confirmed the claim.** The claim is
    reported confirmed. The cell that was asked and said nothing still owes its answer, so the run
    is not certified. This changes an honest run: two cells report one claim, one advisor confirms
    it and the other never answers. That run certified before and does not now.
  - **A claim merged under a CONFIRMED finding is still owed.** Two different claims at one line,
    one confirmed and one never answered, used to certify. The unanswered one is now a shortfall,
    and two unanswered claims at one line count as two, where one was counted.
  - **What comes back out of a merge:** a CONFIRMED finding, as before; under a REJECTED finding,
    everything not itself REJECTED; and a finding that is owed an answer and has none, unless the
    one it is merged under is CONFIRMED or is itself owed and unanswered. A report can gain
    findings: each is one that used to disappear under another claim.
  - **A tool finding merged into an agent claim owes nothing while it is merged.** No advisor is
    asked about it; the claim's advisor answers for the one issue, as before. When it comes back
    it is `tool_reported` and unanswered, and the agent claim is no longer marked `reinforced`:
    `tool_axis.queued` counted that one scanner finding twice.
  - "Owed" follows what the controller asked. A claim's cell is the findings file it was loaded
    from, whatever domain its reviewer declared, and the cell is scored over every loaded claim,
    where it was scored after merging and by declared domain. A cell the dispatch record says
    was asked about a claim owes its answer whatever its claims score.

- **A verdict speaks only for its own cell's instance of a claim (#3707, high).** A claim id is
  derived from what a reviewer wrote (domain, category, file, title and line) and holds no group.
  So one cell's reviewer could emit a copy of another cell's claim, and the controller handed that
  id to the copying cell's advisors as one of the cell's own. Their REJECTED was in scope, and it
  discarded a CRITICAL claim the other cell's own advisor had CONFIRMED: gate PASS, certified, no
  shortfall. It worked through the copying cell's primary (its verdict file sorts first) and
  through its backup (a backup won over every primary).
  - A bundle verdict now counts for a finding only when the bundle is stamped for the cell that
    finding was loaded from. The cell is the findings file's, never the `domain` a reviewer wrote.
  - Where several cells hold one id, each cell's advisors answer for their own instance, and a
    backup stands over its own cell's primary only. Any CONFIRMED keeps the claim reported. A
    holding cell that gave no verdict leaves it unverified. Only every holding cell rejecting it
    discards it.
  - A cell that was never asked about the claim is not one of the cells that decide it: the
    dispatch record shows the id in none of that cell's scopes. That is a cell below the verify
    gate, and also a cell whose findings file was refused until its review budget ran out. Such a
    cell dismisses nothing, and no other cell dismisses its instance: the instance stays in the
    report as it would with no other cell holding the id, at its own severity. A CONFIRMED from a
    cell that was asked still reports the claim as confirmed. A cell that was asked and did not
    answer is one of the cells that decide, and so is one the record cannot speak for.
  - `meta.coverage.verdicts.ids_in_several_cells` counts the ids held by more than one cell. It is
    a disclosure and not a shortfall: two cells that really report one claim, and agree, decide it
    as before.
  - The id itself is unchanged, so baselines are not affected.
  - A verdict bundle now binds only to findings loaded from a cell's own file
    (`findings-<group>-<domain>.json`). Findings collected by hand into a file of another name
    get no bundle verdict.

- **A full scan leaves out of review only the config file it loaded, and the report names it
  (#3708).** Discovery dropped both root config names, `panopticon.yml` and `.panopticon.yml`,
  from every review group (#3642), whichever one was in use. A repo configured by
  `panopticon.yml` could carry anything in a file named `.panopticon.yml`, and no review agent
  read it. The only disclosure was in `groups.json` and one stderr line.
  - Only the file the scanner loaded as its config is left out. With both names at the root that
    is `panopticon.yml`, and `.panopticon.yml` goes to review like any other file. When neither
    was loaded (a symlink at either name is refused), neither is left out.
  - The report names the file in `meta.coverage.scanner_config_excluded`. It is a disclosure:
    the letter, the gate, the certification and `coverage_note` do not move.
  - Each name alone is left out as before. `--scope-*` runs and tool scans are unchanged.

- **A malformed Semgrep result no longer stops the tool scan (#3713).** In a tree with a
  Dockerfile variant Semgrep runs twice and the two captures are folded into one. A result
  whose `message.text`, `ruleId` or `startLine` was a list or an object, or whose `region` was
  not an object, raised out of that merge and then out of the whole tool run: the scanners
  after Semgrep never launched, no manifest was written and every scanner's output was lost.
  It failed closed (NOT CERTIFIED, with a reason), and only `--reset` retried it.
  - The merge now declines such a result, in either pass, and nothing raises out of the
    capture. The primary capture is kept as it is, with the Dockerfile variants stamped
    unanalyzed, so the report reads "partial scanner file coverage: semgrep", names the
    files and does not certify. The scanners after Semgrep run, and the manifest is written.
  - The kept capture says why the second pass was not folded in, as one fixed word at
    `runs[0].properties.panopticon_dockerfile_merge_declined`: `result_malformed`,
    `second_pass_failed`, `second_pass_unreadable`, `not_mergeable`, `merged_over_limit` or
    `merge_error`.
  - A malformed result in the primary is treated as it already is in a tree with no
    Dockerfile variant: the capture is ingested, and that one result is dropped or kept as
    the ingest decides.
  - The upgrade note under #3579 below now says what a 5.3.0 capture reads as on this
    version, and that the remedy is `--reset`, which discards that run's review work too.
  - A value Semgrep's own output carries at `panopticon_dockerfile_merge_declined` is dropped
    from every capture. Only a merge this version declined sets it.
  - A result whose `region` is `[]`, `""`, `0` or `false` is declined as malformed. It used to
    be read as a result with no region.

- **A review cell that owes the `targeted_review` echo is launched for every dispatch it is
  charged (#3709).** A SEC cell handed the files Semgrep could not parse is done only once its
  reviewer echoes that list exactly (#3614). Only the review phase asked. A reviewer that
  returned findings and no echo was "not done" to the phase, which charged another dispatch,
  and "done" to the loop, which launched nothing: charged 3, launched 1. The run then reported
  the cell as having spent its retry budget, on one launch. It failed closed: coverage was not
  certified.
  - The loop and the receipt of a returned reply now ask the phase's own rule
    (`findings_contract.echoes_targeted_review`): the exact list, in the order given, or no
    list for a cell that was handed none.
  - A returned reply without the echo is refused, and the refusal names it: "does not echo the
    `targeted_review` list it was handed (2 path(s), in the order given)". It used to be
    accepted, so a retry was never told what was wrong.
  - Cost: up to two more reviewer launches for a cell that keeps omitting the echo.

- **An advisor's verdict counts only for a claim that advisor was handed (#3702, high).** Verify
  verdicts are matched to findings by finding id across the whole run, and a backup advisor's
  verdict wins over a primary's. Nothing asked whether the advisor that wrote a verdict had been
  handed that claim. A backup handed one claim could say REJECTED about two that no primary had
  answered: both were discarded, "2 findings unanswered by their verify advisors" disappeared and
  the run certified. A primary could do the same to another cell's claims, and where two
  primaries spoke of one claim the first verdict file by name won, not the claim's own advisor.
  An honest advisor is shown only its own claims, but finding ids are derived from content, and
  an advisor's reply is untrusted text. This has been so since 5.0.0.
  - **Verify records what it hands out.** For each cell and stage it dispatches, primary and
    backup, `verify-attempts.json` now holds the claim ids, the number of parts and the part
    size (`<group>/<domain>/<stage>/claims`, `/parts`, `/part_size`), in the same write as the
    charge.
  - **A reply that names a claim it was not handed is refused.** A returned reply is refused
    whole, with a count and never the ids. A bundle an advisor wrote itself is asked for again.
    Both are on the usual budget of three dispatches. A claim is answered by its own part's
    bundle only: the parts of a split cell are no longer merged.
  - **Synthesis counts a bundle verdict only when the record shows its part was handed that
    claim.** Any other is dropped before anything is matched: another part's claim, another
    cell's, or an id that names no claim. `meta.coverage.verdicts.out_of_scope` counts them, and
    `summary.grade_shortfalls` says "2 advisor verdicts outside their handed scope". The letter
    is held back and coverage is NOT CERTIFIED, even when every advisor answered all it was
    asked.
  - **With no recorded scope, nothing in a bundle counts.** `meta.coverage.verdicts`'
    `scope_not_recorded` counts those verdicts, and the reason reads "verify scope not recorded:
    12 advisor verdicts not counted".
  - **Upgrading:** a run whose verify phase ran before this version has no such record. Its
    advisor verdicts are not counted and its report is NOT CERTIFIED, for the reason above.
    - **A run in flight at the upgrade is affected too.** If it is resumed on this version, the
      verify cells it finished before the upgrade are never dispatched again, so nothing records
      their scope and all their verdicts land in `scope_not_recorded`. Only what was dispatched
      after the upgrade counts.
    - **The remedy is a full re-run, not a re-verify:** `--reset` discards the whole run folder,
      the review as well as the verify phase, so the run starts again from discovery.
    - The same holds for a hand `synthesize.py --verdicts-dir` call over verdict bundles with no
      `verify-attempts.json` in the run folder.
    - Single-verdict files (the tool advisors' and the queue flow's) are not affected.

- **Every verify dispatch that is charged now launches its advisor (#3698).** A verify cell has a
  budget of three dispatches. When an advisor kept leaving a bundle that was short (verdicts for
  only some of its claims) or unloadable, the third dispatch was charged and launched nothing:
  charged 3, launched 2. The loop decided what to launch by asking whether the part was done, and
  that answer was also "yes" once the budget was spent, which the third charge had just made true.
  The loop now asks only whether this part's bundle answers its claims; whether a cell may be
  dispatched again stays the verify phase's decision, so a spent cell is still never dispatched.
  - Cost: one more advisor launch for a part still short or unloadable after two tries. A part that
    answers, or that leaves no file at all (it was already launched three times), is unchanged.
  - The same answer is read in four other places, each of which now sees a short bundle of a spent
    cell as not done: no settlement proof is recorded for it, its ledger row keeps the head of the
    advisor's reply, a returned reply is judged on its content (not refused as "already done"),
    and the progress line counts it as "to dispatch".

- **The report says why a dependency ecosystem was not audited (#3648).** A JavaScript tree with
  `package.json` and no lockfile is counted as having dependencies, and no auditor reads it:
  npm-audit needs `package-lock.json` or `npm-shrinkwrap.json`, and osv-scanner needs one of those
  or `yarn.lock` or `pnpm-lock.yaml`. `--online` does not change that. The report said only "no SCA
  tool produced output on an applicable tree". `coverage_note` now adds a fixed sentence per
  ecosystem: "javascript not audited: no npm-shrinkwrap.json, package-lock.json, yarn.lock or
  pnpm-lock.yaml; npm-audit and osv-scanner need one", or "python not audited: pip-audit needs
  --online". `meta.coverage.dependency_audit.unaudited` carries the same as `{ecosystem: reason}`.
  - The sentence is also written when another ecosystem's auditor answered and the tree certifies,
    for example `requirements.txt` beside a `package.json` with no lockfile. Before, nothing said
    JavaScript had gone unaudited there.
  - Disclosure only: the gate and `coverage_certified` are computed exactly as before.
  - `tools-manifest.json`'s `dependency_audit` gains the optional `unaudited` key. A manifest
    written before this still loads.

- **A backup advisor that answers part of its claims no longer counts as answered (#3695).** A
  backup that confirmed 1 of the 20 claims it was handed and said nothing of the other 19 was
  done for the verify phase and `answered` in the report: those 19 findings lost
  `backup_confirmed` and no surface named them. Backup coverage is now counted per claim.
  - **Verify** holds a backup part to the primary advisor's rule: every claim it was handed has
    a verdict. A short backup reply is refused or asked again, up to the verify budget of three
    dispatches. That is up to two more dispatches for a backup that keeps omitting claims.
  - **The report** adds `claims_scoped`, `claims_unanswered` and `scope_not_recorded` to
    `meta.coverage.backups`. A backup is `answered` only when every claim it was handed has a
    verdict, and `summary.grade_shortfalls` names the findings beside the advisors: "1 backup
    advisor unanswered", "19 findings unanswered by their backup advisors". The letter is held
    back and coverage is NOT CERTIFIED, as for any other shortfall.
  - Verify records the claim ids it hands each backup in `verify-attempts.json`
    (`<group>/<domain>/backup/claims`), in the same write as the charge. A verdict counts only
    for an id in that list. A record without one (a run started before this) is never
    `answered`: it reads `unanswered`, or `unloadable`, with "(1 scope not recorded)" beside it.
    `--reset` starts a run that records it.

- **The HTML report names each review cell that returned no answer (#3677).** With one review
  cell exhausted, the terminal said `panels COD 1/2` and the JSON listed the cell under
  `meta.coverage.cells.missing_floor`, but the HTML header said only "gate-relevant coverage
  did not complete". Its NOT CERTIFIED line now ends `review cell with no answer: 1 (app/COD)`:
  the count, then each cell as `group/domain`, at most twelve named and the rest counted. The
  fault-injection harness's known-gap row for this is removed, and the harness now checks that
  the HTML names every unanswered review cell exactly.

- **Fixed: a tracked-in-git check no longer depends on how the path is spelled (#3684).** A git
  pathspec is case-sensitive whatever the filesystem is. On one that ignores case (macOS by
  default), a committed `.Panopticon/` is the directory a run reads as `.panopticon/`, and git,
  asked about `.panopticon`, said nothing there was tracked. Three checks asked that way:
  - **First contact H1.** A committed `.Panopticon/` did not halt as tracked. Nothing planted
    was trusted (H2 still halted on its stamp), but `--reset` moved the tracked directory aside
    and ran on. H1 now asks under any case, and names the spelling the index holds, so the
    `git rm -r --cached` it suggests works: `".Panopticon" is tracked in the target's git index,
    and a filesystem that ignores case reads it as .panopticon/; ...`.
  - **`driver readiness`'s "is this manifest git-tracked".** #3671 made it ignore ASCII case.
    A filesystem folds more than that: APFS reads `run-manifeſt.json` (a long s) as
    `run-manifest.json`, and `run-manifeﬆ.json` (a ligature) too, so that committed file still
    read as this checkout's own untracked manifest. The check now compares the manifest with
    every path git tracks in its directory by file identity, so it holds for any spelling the
    filesystem reads as the same file. Two more ways to commit that file under another path
    read as tracked now: a submodule at `.panopticon` (it read as untracked, and its manifest
    chose the host `readiness` reported on), and a symlink on the way to the manifest (the
    verb already refused a linked `.panopticon`; the check no longer relies on that).
  - **`meta.matrix.origin`.** A config the commit holds as `Panopticon.yml` read as
    `working_tree`. It reads `committed` now, when its bytes are the commit's.

- **Summoned backup advisors that never answer hold the letter back (#3676).** A run whose
  backup advisors all failed (non-zero exit, empty reply, timeout) read as fully certified, and
  a malformed backup sank certification without naming a cause. `meta.coverage.backups`
  (`summoned`, `answered`, `unanswered`, `unloadable`, in cells, off the verify phase's own
  `verify-attempts.json`, where verify now also records each backup cell's part count) feeds
  the shared `grade_shortfalls` rule from #3667. A chunked cell (more than 25 claims, answered
  in parts) is answered only when every part is, and a backup binds to this run through the
  verify queue or the driver's `--run-id`; with neither, it is never answered. Unanswered
  and unloadable backups are named reasons, the letter is provisional ("S (provisional; 5
  backup advisors unanswered)"), coverage is NOT CERTIFIED and a PASS gate is INCONCLUSIVE. A
  run whose backups all answered is unchanged.

- **`driver readiness` reads a stored run only when a run in this checkout wrote it (#3671).** A
  target could commit a run folder holding a posture with every control PROVEN, and a
  `runs/latest` symlink to it. Readiness read through the symlink and printed that posture as
  this run's ("every control this run relies on was verified, not assumed"), and called a
  shipped report a `complete` run, for a run `driver loop` would halt on or never resume. Now
  every row that describes a stored run reads the folder this checkout's own manifest names,
  and only when that manifest loads and is not foreign (not git-tracked, and stamped for this
  checkout). `runs/latest` is never followed. Otherwise:
  - `capabilities` says `not measured` and shows none of the stored text.
  - `existing-run` says `none -- no run of this checkout found` and names nothing it found.
  - `tool-findings` gives no count, and `egress-proxy` does not inherit the stored flags.

  Under `--reset`, and for a host other than the stored run's, `tool-findings` and
  `egress-proxy` no longer describe the stored run either, and a bare `readiness --reset` now
  reports on the host `driver loop --reset` would drive, not the outgoing manifest's.
  The "is this manifest git-tracked" check now asks whatever the path's case: on a
  case-insensitive filesystem a committed `.panopticon/RUN-MANIFEST.json`, or
  `.Panopticon/run-manifest.json`, is the file being read, and the exact spelling had found
  no such tracked path.

- **Changed: `driver setup` writes a proposal one way, whatever order and spelling the agent
  returned it in (#3651, phase 2b).** The same matrix used to come out as a different draft each
  run: groups in the agent's order, globs in the agent's order, the same glob spelled two ways.
  Now a `match:` list is sorted and de-duplicated (unless a glob negates, where order is
  meaning), new groups are in name order, and three `match:` glob spellings are unified (a
  trailing `/` on an anchored pattern and `/**`; a run of `**/` or of stars; one leading `/`
  beside another `/`). **The draft is reused on every later commit, so no rule rests on which
  files exist at setup:**
  - A glob is respelled only when the glob compiler makes the same matcher of both spellings,
    checked each time.
  - Two groups keep the proposal's order whenever some path could match a glob of each, on
    any tree, because groups claim files first-match-wins.
  - A `tests:` glob is never respelled, since its spelling decides whether it is scoped. A
    `tests:` list is sorted only when its globs are all literal or all wildcards.
  - Setup also plans the proposal both ways on today's tree and keeps the canonical form only
    when every leaf has the same files; otherwise it uses the proposal as written and the
    report says so.

  Committed groups are never rewritten or moved, and a proposal for a group the config
  already has is not respelled. Two drafts that differ only in those ways are now byte-equal
  and share one `config_sha256`. This removes noise from comparing drafts; it does not make
  two drafts that cut the tree differently agree.
  - **Visible change:** a custom capability the agent spelled two ways (`custom:lib` and
    `custom:Lib`) is one group named by the spelling that sorts first. It used to be named by
    whichever the agent listed first, so setup may now write a different spelling than before.

- **`--setup --reset` rotates the top-level ledger and usage (#3647).** A setup run lives in
  the flat `.panopticon/`, so its `dispatch-ledger.jsonl` and `usage.json` accumulated across
  repeated setups, and `usage.json` -- derived from the whole ledger -- reported the running
  total. Reset now moves both aside as `dispatch-ledger.<run_id>.jsonl` / `usage.<run_id>.json`,
  named by the outgoing setup run's id (only a 32-hex id becomes a filename; anything else gets a
  fresh one, and a rotation never overwrites an earlier one). The next cycle's usage is its own
  rows only, and the previous cycle's spend is kept. Both files of a cycle share one tag. Under a
  still-running `driver loop --setup` the pair stays in place (its `--max-budget-usd` reads the
  ledger),
  and a failed move stops the reset with an error before anything else is removed.

- **Tool findings a split report put out of sight, and a letter that read as checked (#3667).**
  An owner run whose tool advisors all went unanswered seemed to keep almost none of its 145 tool
  findings. None were lost: the report was over the writer's byte budget, so `findings[]` was
  split into part files. Every tool finding came after every agent finding, so the main
  `report.json` held almost none of them. Meanwhile the letter printed as certified.
  - `findings[]` is now published worst first (gate-eligible, severity, evidence status, then the
    old order), split or not, so the main file carries what matters most.
  - A split main file names what each part holds (`meta.parts_findings`), and the terminal
    prints a `**Report parts:**` line; the HTML's reads `JSON report split:`.
  - `meta.coverage.tool_axis.by_tool` reconciles each scanner: ingested, in the report, merged
    into an agent finding, or dropped into another tool finding, with the reason.
  - Unanswered tool advisors hold the letter back as provisional with the reason
    (`summary.grade_shortfalls`, "S (provisional; 23 tool findings unanswered by their
    advisors)"), make coverage NOT CERTIFIED with that reason, and move a PASS gate to
    INCONCLUSIVE. The findings stay as `tool_reported`. `grade_shortfalls` is one shared rule
    (owner ruling): any undone verify work it lists holds the letter back the same way -- owed
    agent claims no verify advisor answered are its second reason, so a run whose every verify
    launch failed no longer prints S beside an INCONCLUSIVE gate.

- **`devtools/matrix_stability.py` measures what a different setup draft does to a review (#3651,
  phase 1).** Review-stability numbers so far froze one draft per target, so the draft's own
  effect was never measured. Given the reports of runs that each used its own draft, and of
  frozen-matrix repeat runs as a baseline, the script reports how much the CRITICAL and HIGH
  finding sets, the gate, the letter and the health score move in each group, each draft against
  the baseline, and how far the drafts themselves differ. It reads finished reports and runs
  nothing, and its output is aggregates only unless `--detail` is given. `devtools/compare_runs.py`
  gains `--allow-different-layouts`, the explicit opt-in for runs whose layouts differ; without
  it such runs are refused as before. Under it a dirty tree is accepted for a run whose report
  says its matrix is a working-tree file, and never called verified: `commit_verified` stays
  false, `dirty_excused` names the run, and the summary keeps its `COMMIT UNVERIFIED` line.

- **A report says which matrix it ran under (#3651, phase 3).** Setup proposes a different matrix
  nearly every time it is asked, and a review's results move with it, so two reports could not
  be compared honestly. Every report now carries `meta.matrix`, and a `Matrix:` line among the
  provenance lines of the terminal summary and the HTML header:
  - `matrix_fingerprint`: a hash of the matrix as applied (each group's files and floor panels
    on the reviewed tree). Group order in the config is semantic, because groups claim files
    first-match-wins, so the hash is effect-based: two orderings hash the same exactly when
    they realise the same cells. `summary.health.basis.layout_fingerprint` is unchanged.
  - `config_sha256`: a hash of the config as written, authored order kept.
  - `origin`: `committed` (reused: the config is in the reviewed commit, byte for byte),
    `working_tree` (FRESH: written after it) or `unknown` (not measured; never reported as
    reused). The driver measures it once, at run start, by comparing the commit's blob with the
    bytes on disk.
  - `setup_draft`: for a fresh config, whether it is `driver setup`'s last draft, `unchanged`
    or not. Setup records its draft's hash in the operator's state directory; nothing in the
    target is trusted for it.

- **A fault-injection harness drives the whole pipeline through host failures (#3669).** Tests
  only. `tests/test_fault_injection.py` reviews a small fixture target end to end with
  `driver loop` while a fake host fails a planned share of its launches: a non-zero exit, a
  quota outage, a malformed reply, an empty reply or a timeout, aimed at the scout, the review
  cells, the domain advisors, the backup advisors or the tool advisors, at 10%, 50% or 100%,
  persistently or once. Each completed run is checked against five invariants and against the
  fault-free control: no finding is lost silently, the tool-axis counts reconcile, undone work
  is never certified, the gate never passes over undone work, and the shortfall is disclosed on
  the terminal, in the JSON and in the HTML. No model, network or Docker is used. The default
  run is 56 of the 126 matrix cases (95 of the file's 165 tests);
  `PANOPTICON_FAULT_MATRIX=full` runs them all.
  Invariants that did not hold when the harness landed were strict `xfail`s naming their issue
  (#3641, #3667, #3676, #3677). Each has since been fixed and un-marked, so `KNOWN_GAPS` is empty.

- **Changed: the gate is armed at CRITICAL by default (#3673, owner ruling 2026-11-15).** With
  no `--fail-on` flag and no committed `fail_on`, a run used to gate nothing (`gate: OFF`) and
  said so nowhere. It now gates as `--fail-on critical` does. This changes what CI sees for a
  run that passes no flag:

  | Run with no `--fail-on` | Before | After |
  | --- | --- | --- |
  | Clean result | `gate: OFF`, `synthesize.py` exits 0 | `gate: PASS`, exits 0 |
  | A confirmed CRITICAL | `gate: OFF`, exits 0 | `gate: FAIL`, exits 1 |
  | A gate-relevant coverage gap (an unanswered verdict, a missing floor cell, an absent tool) | `gate: OFF`, exits 0 | `gate: INCONCLUSIVE`, exits 2 |

  The exit codes are `synthesize.py`'s. **`driver loop` does not move its exit code for the
  gate: a completed run exits 0 whether the gate reads PASS, FAIL or INCONCLUSIVE (it exits
  non-zero only for `error`, `paused` or an empty review axis). CI built on `driver loop` must
  read `summary.gate` in the report.** A confirmed HIGH still passes: the default is CRITICAL,
  not everything.
  - **To tighten,** pass `--fail-on high|medium|low` or commit `settings: fail_on:`. Tightening
    prints nothing.
  - **To opt out,** pass `--fail-on off`. It is the only way to an OFF gate, and it is loud: the
    terminal summary opens with `GATE DISABLED BY OPERATOR`, the JSON carries
    `summary.gate_disabled` (`{"disabled_by_operator": true, "source": "--fail-on off"}`, `null`
    while the gate is armed) and the HTML report carries a banner above its badges.
  - **A committed `fail_on: off` is refused.** The config is written by the repository under
    review, and a target may tighten its own review, never loosen it. The gate stays at CRITICAL
    and the refusal is as loud as the opt-out: `GATE-OFF REQUEST REFUSED` on the terminal summary
    and in the HTML, the reason in `meta.config.refused`, and the driver's own line at run start.
    YAML's bare `off` (the boolean `false`) is read as the same request.
  - **A run already in flight** resumes without a flag-drift refusal: its manifest recorded no
    threshold, and it gates at CRITICAL when it synthesizes.
  - `driver readiness` reports the default threshold on its `gate` row and warns only for
    `--fail-on off`. The delta-review notice (`DELTA REVIEW WITH Gate: OFF`) now fires only for
    `--fail-on off`. (Delta review is withdrawn in 5.4, #3735, so the notice cannot fire.)

- **`driver readiness` no longer shows another run's posture as this one's (#3668).** Its
  `capabilities` row read back whatever posture the target's run folder held. So
  `driver readiness . --host agy --reset`, over a folder left by a claude run, reported "all
  measured and PROVEN ... on host 'claude'" for an agy run that had measured nothing. The row now
  shows a stored posture only when it was measured on the host the document is about and `--reset`
  is not given. Otherwise it says `not measured`, reports `measured: false` with no states under
  `--json`, and shows none of the stored text.

- **The read guard's grant walk no longer recurses, and reports an entry it cannot stat
  (#3658).** `guard_rules.grant_walk` ran on `os.walk`, which recurses a frame per directory
  level before Python 3.12: a grant nested deeper than the recursion budget stopped setup with a
  traceback. It also read a failed is-directory stat as "a file", so a directory could go
  unvisited with nothing said. The walk now keeps its own stack and puts such an entry in
  `unwalked`, which denies searches on its line as an unreadable directory already did. What it
  records is otherwise unchanged: escapes, Keychain paths, the top-level `.git` prune and the
  entry cap all fall where they did. One difference: a top-level `.git` that is a symlink into a
  Keychain is now recorded as a Keychain link rather than stat'd and pruned. The walk is one
  definition (`guard_rules.iter_tree`) shared with the `target-discovery-surface` probe.

- **A confirmed CRITICAL or HIGH caps the letter grade (#3652).** The grade is the health band
  (#3328, unchanged), so a large codebase could grade A or B beside open confirmed CRITICALs. A
  severity cap now sits on top of the band: a confirmed CRITICAL caps the letter at D and a
  confirmed HIGH at B (owner ruling). The cap only lowers, and it is disclosed beside the band
  letter -- `summary.grade_cap` in the JSON, and "D (capped from A by 2 confirmed CRITICAL)" in
  the terminal and HTML grade. Confirmed means the default gate's population (`tool_confirmed`,
  `advisor_confirmed` or `backup_scope_limited`) under every gate policy, so an unconfirmed
  finding never caps. `devtools/compare_runs.py` records each run's band letter. Per-group
  panel grades were already the max-severity rollup of each group's own findings.

- **Own-package advisories are stable across identical runs (#3649).** On identical tool output a
  first-party advisory (#3593) could vanish or flip between `tool_confirmed` and
  `needs_more_info`. Trivy reports each package at its own Cargo.lock line, so its advisory can
  sit alone at a locus; when an agent flagged the same line, synthesis collapsed the tool+agent
  pair to the MORE SEVERE member, which was the agent's claim whenever it was more severe -- so
  the advisory disappeared, or was queued to the advisor in its place. A first-party advisory is
  now never collapsed into an agent finding: both survive, the advisory stays first-party (and
  reinforced when the agent agrees on category), and the agent claim queues on its own.
  Separately, two tools reporting one advisory on one package (osv-scanner and cargo-audit at
  `Cargo.lock:1`) kept whichever came first in input order, so the survivor's severity and source
  moved with the order. Content now decides: the hit at the lowest line is the row that is
  kept, and among hits on one line the most severe, then the source, the reported version and
  the title. The kept row carries the highest severity among its hits, and `severity_from`
  names that hit when it is not the shown one (#3732). (As first merged, an agent-corroborated locus came first, and a LOW
  at line 1 kept its own severity over a CRITICAL at line 5; #3731 removed the first and #3732
  the second before release.) And the first-party mark is part of the grouping key, so the
  project's own `workspace-app 1.2.3` and a registry `workspace-app 0.9.0` in the same lock stay
  two findings: before, one copy was dropped by input order or by an agent's line.
  **Intended gating change (owner ruling):** because the most severe duplicate now survives, a
  gate can turn from PASS to FAIL on the same tool output -- osv-scanner CRITICAL plus
  cargo-audit LOW for one advisory at one locus, with `--fail-on high`, now FAILs, where the
  input order used to let the LOW survive and PASS.

- **The instruction-file walk re-checks a directory for a link before descending it (#3645
  follow-up).** The entry-capped walk decided "real directory" when it listed the parent and
  descended later, so a directory swapped for a symlink in between was followed. It is now asked
  again at the moment of descent, as the previous `os.walk`-based walk did, and a link is left
  listed and not descended. The entry cap's exact boundary and its mid-tree stop are pinned.

- **A glob may name a bracketed directory with fnmatch's escapes (#3644).** Setup on a
  Next.js-style target proposed `users/[[]id]/route.ts` for a `[id]` route directory, and
  the glob compiler refused every `[`, so the whole proposal was rejected. `[[]` (a literal
  `[`) and `[]]` (a literal `]`) are now exact literals in the shared compiler, so a
  proposal, a committed `match:`/`tests:` entry and `exclude_paths:` all accept them and
  claim exactly the bracketed path. Every other `[` is still a refused character class.
  The setup-scan brief says how to write such a segment, and a test-scope literal prefix
  decodes the escape.

- **Setup no longer refuses a target for being more than 12 directories deep (#3645).** The
  `target-discovery-surface` probe bounded its instruction-file walk by depth, so any tree with a
  deep fixture was refused with `**/CLAUDE.md was not scanned past the cap (12 levels)` and ran
  only under `--allow-unenforced`. The walk is now bounded by its entry cap alone (unchanged:
  20,000 per pattern), still prunes the directories the review excludes, and still never follows a
  link. It no longer recurses, so a very deep tree cannot crash it on Python 3.11. An incomplete
  walk still refuses and says why: the entry cap, a directory it could not read, or -- new -- an
  entry whose stat failed, which the old walk silently treated as a file. One listing change: a
  symlink to a directory that is named like an excluded directory is now listed like any other
  link instead of being dropped.

- **A full-repo scan no longer reviews the scanner's own root config (#3642).** The root
  `panopticon.yml` / `.panopticon.yml` -- including the one setup-scan just wrote -- was reviewed
  like target code, and an owner-observed run graded a HIGH finding against the matrix itself.
  Discovery now leaves the same `repo_config.CONFIG_NAMES` that `--pr` mode dropped (#1681;
  delta review is withdrawn in 5.4, #3735) out of
  the whole-repo surface and discloses them under `excluded.scanner_config` and on stderr. A nested
  `sub/panopticon.yml` is still reviewed; naming the file explicitly (`--files` on the driver,
  `--scope-files` on `discovery.py` itself) is unchanged, as are tool scans. This supersedes
  #1681 Task 7's
  grouping of the root config under Commons `Config` in full-repo scans.

- **agy's `Individual quota reached` response now pauses as a host outage (#3640).** The
  free-text classifier recognizes that account-level sentence with or without agy's reset tail
  and a leading 429, so the failed launch is not charged to an entry. The match keeps agy's
  `Individual` scope and a sentence boundary: bare `quota reached` lines from tools inside kimi
  or codex stderr, identifiers, and ordinary discussion remain entry failures. Certification and
  grade behavior are unchanged here.

- **Cargo advisory budget diagnostics are pinned and documented per output (#3638).** An
  oversized manifest that spends the last byte of the shared ingest budget must increment the
  operator-visible exhaustion count, while a later tool output that only reuses the completed
  fail-closed origin result must not inherit that count. The report schema now describes the
  optional per-output disposition field and its absent-key meaning.
- **An npm link must name a real local entry of the lock (#3653).** A `link: true` entry whose
  `resolved` is not itself a lock key outside `node_modules` -- a leading-space, newline,
  percent-encoded or schemeless registry URL, a dangling path, or an install path -- now fails
  the whole lock, as does a link that carries its own `version` or `integrity`, which npm never
  writes on a link. Before, such an entry was skipped as a link, so a disguised registry copy
  beside a linked workspace member left the member first-party.

- **npm advisories against the project's own packages are first-party (#3623).** #3593's
  Cargo rule now has an npm twin. An osv-scanner or Trivy advisory naming an exact name and
  version from the review root's own `package-lock.json` / `npm-shrinkwrap.json` (lockfile v2+;
  a nested, vendored or tarball-shipped lock is never the reviewed project) is confirmed
  at ingest, without an advisor, when every lock entry with that identity is a local package --
  the root, or a workspace / `file:` package npm linked -- whose realpath is inside the review
  root and whose own `package.json` has the same name and version and is publishable.
  `private: true` counts as `publish = false` except for the review root itself, and a
  `publishConfig.registry` other than the public registry is private-only. A registry copy of
  the same identity, an outside-tree or unlinked package, a version mismatch, an install entry
  whose name or version cannot be read, a link that is not a relative path, a malformed or
  duplicate-keyed lock, an old lockfile v1, or an unread manifest all keep the ordinary advisor
  path. Every read spends #3634's shared ingest budget, and the parse cache is keyed by format
  as well as path; fingerprints and reconcile keys are unchanged. npm-audit is never classified:
  its `vulnerable_versions` is a range, even when it names a single version.

- **A link to a Keychain ancestor under a firmlink spelling is recorded (#3636).** #3616's walk
  matched an in-grant link's target against the Keychain homes as strings, and macOS `realpath`
  keeps the firmlink spelling (`/System/Volumes/Data/Users/<me>`), so such a link went
  unrecorded and a directory search over it was allowed. The link check now also compares by
  file identity against the directories above each Keychain, never the Keychain directory
  itself. The refusal also fails closed on its own: a target it cannot measure is denied, so a
  wildcard whose literal prefix does not exist is now refused under a grant with a Keychain
  record.

- **A recursive search over an ancestor of a Keychain directory is denied (#3616).** #3607's
  Keychain rule is checked on the path a tool call names, so a `Grep` over a granted home
  directory let the host CLI walk into `Library/Keychains` itself. Arming the read scope now walks
  each directory grant once, in the same bounded, link-free walk as #2063's escape check, and
  records its Keychain paths, plus any in-grant link into a Keychain or to an ancestor of one.
  Every host's directory-level search and listing (claude and kimi `Grep`/`Glob`, agy
  `grep_search`/`list_dir`/`find_by_name`, gemini `grep_search`/`list_directory`/`glob`) over a
  directory with one at or under it is denied, as is a wildcard whose literal prefix has one, and
  agy's `find_by_name` whatever its pattern. Paths are compared by file identity, so a case or NFD
  spelling of an ancestor cannot slip past on APFS. A capped or missing walk denies them all under
  that grant; a directory the walk could not read denies only searches at, above or below it.
  Exact reads of non-Keychain files are unchanged. A repository that ships its own
  `Library/Keychains` or a `*.keychain` fixture loses directory search over that path and its
  ancestors: search a narrower directory. A Keychain or link created after arming is a residual,
  as for #2063. The kimi read-guard probe now builds its scope the way the driver does.

- **Setup completes on agy: the setup-scan brief pins the absolute repo root, and persist
  validates the proposal (#3631).** agy starts its agent in a scratch workspace (the confinement
  design), and the setup-scan brief was the one prompt with no absolute review root. Its
  relative reads resolved in the scratch directory, the read guard refused them, and the agent
  returned `{}`. The brief now opens with the same `Repo root:` pin the advisors carry, plus a
  line saying reads use absolute paths while the proposed globs stay relative. Persist now
  validates a setup proposal with ingest's own `setup_proposal.validate_proposal`, so `{}` or
  `{"groups": []}` is a failed dispatch naming the role, not an accepted reply that setup
  rejects later. An audit of every role on every host found no other prompt that relies on a
  relative cwd; a test now pins the absolute root in each one.
- **Cross-run views disclose differing model fallbacks and strict state (#3626).**
  `devtools/compare_runs.py` and the HTML `--compare` view now say when the runs'
  `meta.model_strict` differ, or when any run ran a dispatch on a fallback rung: one line per
  entry with its role and requested model (each per run when the runs disagree), and what each run
  ran (the bound model and rung, with the route when routes differ, "as requested", or "not
  recorded"). Unreadable fallback records are counted and said, never read as "none". The
  comparison JSON gains a `models` block. A report from before #3582 reads as "not recorded",
  never as strict or as no fallbacks. Disclosure only: nothing is refused or altered.
- **Documented model fallbacks: a per-role ladder per route, never silent (#3582).**
  A role in `model-profiles.yml` may name `fallbacks: {<route>: [...]}`, tried in order only when
  the route's live model list lacks the requested model. Today only agy's API-key route has such a
  list, and #3576's Carbon -> `gemini-4-argon-high` choice is now that ladder's first rung. A
  ladder anywhere else, or a malformed one, is refused at run start, not ignored. Every
  substitution is recorded on the ledger row, in the run manifest (`model_substitutions`, beside
  the effective `model_strict`), in `meta.model_substitutions` with a "Model fallbacks" line in
  the markdown and HTML reports, and in the `agy-model-bound` proof. `PANOPTICON_MODEL_STRICT=1`
  turns ladders off, and CI is strict by default. A resume under a different strict state is
  refused as flag drift. An operator-named model never falls back, and quota never triggers a
  fallback. The host-capabilities guide gains a dated "Access and fallbacks" table.
- **Stable branches keep their tools image on an immutable digest (#3618).**
  Scanner readiness and dispatch now share one branch-owned image reference.
  Main retains the local development tag; a release-cut commit replaces it
  with the GHCR manifest digest and every 5.5.x patch either reuses that digest
  or rebuilds from the release branch and repins it. A missing release image
  offers only the exact digest pull or the disclosed `--no-tools` path, never
  main's moving `:latest`/`:weekly` tags or an unpinned local build. The
  target-authored `panopticon.yml` cannot select scanner bytes. CONTRIBUTING
  now records the main-first, one-fix-per-PR `git cherry-pick -x` backport flow.

- **agy's preflight no longer refuses a signed-in run (#3620).** Since #3613 every sign-in run
  refused with `AgyAuthUnreachable`: the preflight read agy's run log for "You are not logged
  into Antigravity", but `agy agents` writes that line there without signing in and the turn
  reuses the same log file. Sign-in is now judged only from the turn's own output, the
  interactive-auth stop and its envelope; a failed turn with a key set still names the key
  route. Every preflight refusal now ends `[preflight step: ...]`, naming the check that
  refused.

- **First-party Cargo advisory discovery now shares manifest parses and caps ingest reads
  (#3624).** One parsed-manifest cache, keyed by each confined real path, is shared across every
  Cargo.lock in an ingest. Cargo.lock and manifest reads share a named 48 MiB total budget;
  exhausting it leaves every new graph walk on the advisor path while safely reusing any complete
  lock-origin result already cached. The triggering tool disposition counts the exhaustion so the
  operator can see why classification stopped. Existing per-file bounds and fail-closed parsing,
  confinement, publishability, and per-finding isolation remain unchanged.

- **First-party Cargo advisories no longer depend on a third-party-usage verdict (#3593).**
  Tool ingest now matches an advisory's exact package and version against its
  Cargo.lock entry. When every matching entry is sourceless and exactly one
  confined in-tree member manifest has the same name/version and is publishable
  to crates.io (`publish` absent or true, or a list containing `crates-io`),
  the finding is reframed as an advisory against this
  project's own version, retained as `tool_confirmed`, and omitted from the
  tool-advisor queue; remediation calls for fixing and releasing the project
  instead of upgrading a dependency. Registry, ambiguous, outside-tree,
  unpublishable, unreadable, and malformed matches keep the existing advisor
  path. The shared ingest and queue predicates cover OSV Scanner, cargo-audit,
  and Trivy SARIF findings without changing Trivy's cross-run identity.

- **agy keeps the operator's HOME and isolates its configuration with `--gemini_dir` (#3613).**
  agy's 2026-11-13 self-update moved its consumer sign-in into the macOS login Keychain, which an
  isolated HOME cannot reach (#3605). Every agy launch now keeps the operator's HOME, so agy reads
  its own sign-in and panopticon never touches the Keychain, and every launch that loads
  configuration starts `agy --gemini_dir <run>/gemini`: a per-run directory holding only our guard
  hook, the emitted shells, an empty MCP list and two settings, in place of `~/.gemini`. Before
  any entry, a fail-closed preflight checks that `agy agents` lists exactly the run's shells and
  that agy's log recorded the hook load, then runs one minimal real turn (no agent shell; agy's
  default model on the sign-in route, `--model gemini-4-argon-high` on the API-key route, which
  refuses the run when `agy models` does not list that name); auth trouble raises
  `AgyAuthUnreachable`, as does an `agy models` that fails or lists nothing, anything else
  `AgyPreflightRefused`, and nothing falls back. The token file link is retired. The routes are now `signin` (the default)
  and `key`, and the key route runs only when `PANOPTICON_AGY_AUTH=key` names it. Off that route
  no agy child that loads the run's configuration holds `GEMINI_API_KEY` (the probes' `agy
  --version` and `agy --help` reads inherit the operator's environment: #3714), so an expired
  sign-in cannot fall back to it, and a failed
  sign-in with a key set says how to choose the key route and does not. For agy, the shadow-shell
  scan no longer reads `~/.gemini/agents`, which `--gemini_dir` replaces.

- **Setup-owned root writes no longer make repeat-run comparison refuse every run (#3602).**
  A fresh setup records a machine-stamped, content-and-mode-bound receipt for
  the `.gitignore` append and fallback `panopticon.yml` seed, but only when the
  path was clean before setup wrote it. Each path also binds its pre-write HEAD
  blob OID (or absence), so run provenance excludes those exact unstaged
  changes from `target_dirty` only while HEAD still matches that baseline.
  Edits, mode changes, staging, renamed paths, pre-existing dirt, a later HEAD,
  forged receipt fields, and every unrelated change still fail closed.
  `driver setup --reset` preserves only receipts whose stamp and current file
  identity still verify, retaining the original baseline unchanged.

- **Native Semgrep parse gaps receive targeted SEC review (#3611).** Located
  syntax failures in Markdown, HTML, configuration, and other non-native files
  remain warning-only. Native files are classified with setup's extension map;
  extensionless and unmapped-extension files use a bounded shebang read. Only
  gaps inside this run's reviewed universe count toward the 20-file cap and
  are routed to each covering group's effective SEC cell, whose findings
  envelope must echo the exact manual-review list. Tool and Git-index path
  spellings are matched under casefold plus NFC, so filesystem spelling
  variants cannot escape review. Out-of-delta and pruned fixture files are
  listed separately as warning-only and consume no cap. A missing or rejected
  groups inventory makes membership unknown and withholds certification. The
  producer publishes at most 1,000 native gaps; any remainder likewise sinks,
  whatever the reviewed universe. The report names every target plus its
  dispatched and completed cells. A missing/invalid in-scope cell, malformed
  producer facts, or more than 20 in-scope native gaps withholds certification;
  over-cap runs do not spend reviewer capacity.
  Rule/config notifications outside `/src` are unlocated scanner gaps, never
  repository targets.

- **No guard grant covers the macOS Keychain (#3607).** The #3605 research showed an isolated
  run home only hides the login keychain: any same-user process can name it by absolute path.
  Every host's read and write tools (claude, kimi, agy, gemini, and the Codex read broker) now
  refuse a path under `Library/Keychains/` or naming a `.keychain`/`.keychain-db` file, matched
  case-insensitively on the resolved path, so a granted directory, an exact grant and a symlink
  all deny. The Codex broker also leaves those paths out of its listings and searches. A target
  repository's files named `*.keychain`/`*.keychain-db`, and any `Library/Keychains` path, are
  therefore unreadable to reviewers even from an exact grant. One gap remains (#3616): a host's
  own recursive search over an ancestor of a Keychain directory, such as `Grep` over a granted
  home directory, still walks into it; the item secrets stay encrypted. No host child can run a
  shell, so there is no `security` call to refuse; pins now fail if a role template, a strict
  guard, Claude's unenforced deny list, kimi's disabled set or Codex's features ever grant one.

- **Unknown Semgrep execution notifications fail closed (#3610).** Semgrep's
  `Missing plugin` descriptor is now the sole explicit notification allowlist
  entry; `Timeout`, `Syntax error`, and `Other syntax error` keep their richer
  existing readers, and every other descriptor becomes partial file coverage.
  A source-shaped or standard-SARIF location produces a bounded
  `scanner_notification` file row whose inert descriptor id is named in the
  coverage note. An unreadable location or malformed descriptor increments
  `unlocated_records`, so it cannot certify. Diagnostic prose is never
  published. A file that also carries another coverage gap uses the
  `multiple_gaps` reason. Tests pin the complete descriptor-id set and both
  location-text forms from Semgrep v1.183.0 source.

- **The domain-panel severity bar no longer caps CRITICAL on authentication or library use (#3604).**
  The 5.4 small-corpus sweep found 41 CRITICAL-to-HIGH down-overrides, 37 of them wrong against
  the answer keys or on inspection: authenticated template/code execution, a library's default-on script lookup,
  and injection in a deliberately vulnerable app. The bar now keeps CRITICAL for code execution
  whether or not a login is needed. For a library it treats untrusted input reaching the public
  API as the threat model, and it gives no discount for a target's intent. Down-overrides remain
  for chaining, deploy-time operator input (never an in-app administrator or other logged-in
  role), non-default configuration and bounded blast radius, which covered all 7 correct cases.
  A non-exploitable defect is rated on its impact, down to the code's floor or below it with a
  controlled modifier. "When torn, choose HIGH" is unchanged. A template test pins every dropped
  and kept clause.

- **Located Semgrep parse notices are disclosure-only (#3603).** `Syntax error`
  and `Other syntax error` notifications now add the exact number of affected
  files and their bounded names to `coverage_note` without withholding coverage
  certification. Unlocated notices and any accompanying timeout, size,
  capability, or Dockerfile gap still fail closed; mixed captures disclose both
  the parse limitation and the certification gap.

- **Code-scanning stamp validation follows its producer (#3599).** The size-skip
  and Dockerfile-coverage listing bounds now share `semgrep_targets.MAX_LISTED`
  instead of duplicating its value. Producer-fed and targeted controls pin the
  Dockerfile stamp's unanalyzed-file bound, string names, and boolean completeness.

- **The fixtures image and local harness run as the production scan user (#3596).**
  `Dockerfile.fixtures` now returns from its build-only root layers to `USER scanner`.
  Both local harness launches still state `--user scanner`, set scanner's HOME, and
  loudly prove uid 1000 before the presence probe or adapter tests run; argv tests
  include a dropped-user mutant. Build steps use `WORKDIR` instead of `RUN cd`.
  Standalone builds use a digest-pinned tools image. The local harness and CI lanes
  explicitly override it with their just-built or authenticated current local image,
  preserving the PR and daily integration semantics without a mutable Dockerfile default.

- **First contact checks the session root's hook registration (#3541).** Session mode registers
  both guards in the session root's `.claude/settings.local.json`. A hook entry there that a guard
  claims but that is not exactly the entry arming writes now halts the run before anything is
  armed (H6), whatever the session root is, the review root included. Contact reads the file and
  never rewrites it: the message says to remove panopticon's entries and re-run. The owner's own
  entries, an absent file and a file with no guard entries pass as before. A file that cannot be
  read as a settings object halts as unassessable (H5).

- **Semgrep covers Dockerfile variants and discloses any remainder (#3579).**
  `Dockerfile.*`, `*.Dockerfile`, `*.dockerfile`, and `Containerfile*` files are
  passed as explicit targets under Semgrep 1.183.0's
  `--scan-unknown-extensions` in a Dockerfile-rules-only pass, while the ordinary
  full-rules `/src` tree scan remains intact. Findings keep the repository path
  and line, and only identical hits across the two passes are folded into one
  upload-compatible SARIF run. A strictly validated capture stamp counts variants
  that did and did not receive Dockerfile-rule analysis without making AI inventory
  notes actionable in code scanning; an
  uncovered, missing, malformed, incomplete, oversized, argv-bounded, or failed
  second-pass remainder is partial file coverage and its count reaches
  `coverage_note`. Re-ingesting an older capture without this stamp intentionally
  reads as partial. **Upgrading:** that includes a run whose tools phase ran on
  5.3.0 and is resumed on this version. Its report reads "partial scanner file
  coverage: semgrep" and is not certified. The remedy is to run it again with
  `--reset`, so the scanners run on this version. `--reset` discards the whole
  run folder, so the review and verify work of that run is done again too.
  Template-named variants such
  as `Dockerfile.j2`, `.tmpl`, and
  `.in` likewise disclose partial coverage if Semgrep cannot parse them as
  Dockerfiles. Tolerated fixture dependency-build failures use conditional forms
  so Dockerfile rules do not misclassify `||` as an unprotected pipeline. Trivy
  misconfiguration scanning remains a possible follow-up rather than a new scanner
  surface here.

- **Read-scope rows are no longer stamped (#3533 follow-up).** No guard checked the #3436 row
  stamp after the N+1 removal, so `install()`, the headless per-entry bindings and the agy and
  gemini probes write plain rows. Arming no longer needs the run-stamp key. A leftover `_by` in an
  older scope file is ignored. The key itself stays, because first contact, settlement and the
  batch records still sign with it. First contact (#3532), M1, ours-wins-on-a-shared-id and the
  guard-state rule (#3545) are unchanged.

- **agy can sign in with a Gemini API key, and those runs use Argon (High) (#3576).** With
  `PANOPTICON_AGY_AUTH=key`, agy runs on `GEMINI_API_KEY`, which reaches the child only through
  its environment and is never written to disk. Route selection is as #3613 left it: a key
  alone never selects this route, whether or not there is a consumer sign-in, and
  `PANOPTICON_AGY_AUTH=key` takes it even when there is one. (As first shipped, the key was
  also used when there was no consumer sign-in, and the sign-in won when both were present.)
  The API-key route does not offer Carbon, so its
  domain roles run `gemini-4-argon-high`. That route takes the effort as part of the model
  name, never as `--effort`, and a run checks every name against `agy models` before
  launching. Ledger rows record the requested and the bound model. A model named with
  `PANOPTICON_MODEL_*` is never substituted: if the route does not list it, the entry is
  refused. The binding is unverified on the API-key route until a live run proves it.

- **The two guard checks that ran log-only for a release are removed (#3533, N+1).** Across three
  redteam tags (clean, crash/resume/rollback, dirty folder) the shadow log stayed empty, so:
  - The read guard no longer checks a scope row's stamp (#3436), on a read or at install. A row is
    adjudicated as written and still confines its entry; a bound entry with no row still denies,
    ours still wins on a shared id, and a row whose paths fail the M1 shape check is still dropped
    at install. Rows are still stamped.
  - The write guard no longer has the finer #1831 rule. A carried grant must sit under one of this
    run's folders, and a grant on the guards' own state there is always dropped.
  - First contact's halt on a planted `read-scope.json` or `write-allowlist.json` (#3532) covers
    both. `shadow-denials.jsonl` and `guard_rules.record_shadow` are gone.

- **Scanner containers are reaped by run id (#3583).** Every scanner Docker
  invocation carries scanner-role and run-id labels. A tools-phase start removes
  only this run's labelled leftovers before dispatch, and SIGINT/SIGTERM performs
  the same cleanup. Interrupt teardown now kills the scanner before closing its
  captured pipes, so a blocked stderr pump cannot defer cleanup until the
  15-minute watchdog. An unverified lookup or removal skips fresh dispatch
  instead of risking two scanners writing the same capture; standalone scans
  get their own unique invocation label.

- **agy fails closed when its sign-in is unreachable (#3576).** When an interactive `agy`
  session refreshed its token, agy 1.5.6 moved the token into the macOS Keychain and deleted the
  token file a run home links. Every agy child after that opened a browser sign-in, and the probes
  timed out. As first shipped, a run home was refused before any child launched when the token
  file was missing or dangling. #3613 superseded that check: the token-file link is retired, and
  the refusal is now the preflight's (`agy is not authenticated: its preflight turn could not
  sign in`). What stands from this entry: an agy entry, a preflight child, or a probe child that
  loads the run's configuration is ended at agy's interactive-OAuth fallback line, before a
  browser opens. An entry ended that way is a host failure; a probe reads UNKNOWN. The probes'
  `agy --version` and `agy --help` reads carry no such stop line (#3714).

- **The egress sidecar uses the reviewed current tinyproxy image (#3558).**
  The new OCI index still provides `linux/amd64` and `linux/arm64`, and both
  image configs retain the same command, unprivileged user, `8888/tcp` port,
  and `/etc/tinyproxy/tinyproxy.conf` path.

- **Model resolution now refuses unregistered hosts (#3568).** Registration,
  ordinary resolution, hardcoded fallback, and the standalone CLI all consult
  the host registry before accepting overrides or profile data. The registered
  `generic` host still inherits the session model; the unregistered OpenRouter
  profile and its temporary inventory exemption are gone.

- **The agy effort is proven, not pending (#3564).** The owner's captures settled both open
  questions. With `--effort high`, `agy -p /model` reports `gemini-4-carbon-high` and
  `effort: "high"` in `command.data`. The `agy-model-bound` probe now accepts that id only when
  `data.effort` matches, and refutes anything else. `agy -p /effort` reports
  `{adjustable, current, available}`; the probe proves the level when it is current and
  available, and refutes it when the effort is not adjustable. The agy effort levels narrow to
  `low`, `medium` and `high`, the set the capture lists: an `xhigh` or `max` override is now
  refused.
- **agy ledger rows explain their null model (#3550).** agy's JSON envelope reports no
  answering model, so every agy row had `model: null` and `usage.json` had an empty `by_model`,
  with nothing saying why. Rows now carry the bound `requested_model` and `requested_effort`;
  `model` stays null rather than guessed, and the `agy-model-bound` and `agy-usage-envelope`
  probe details state the gap. The agy test envelopes now use agy's documented shape; they
  were Gemini CLI's, which is how the null passed every test. The Carbon effort slugs
  (`gemini-4-carbon-low`, `-medium`, `-high`) join the agy allowlist; they are not defaults.
- **agy's domain roles move to `gemini-4-carbon` at high effort (#3564).** `domain_panel` and
  `domain_advisor` on agy were `gemini-4-argon-high`; they are now the base model
  `gemini-4-carbon` with `effort: high`, which the runner passes as its own `--effort high`
  argument, as Google's Antigravity CLI documents. A model change can move findings. An unknown
  effort, or an effort beside a model that already names one, fails the entry before launch.
  The `agy-model-bound` probe passes `--effort` on its `/model` check and reads back
  `/effort`. Since the owner's capture the fields are known: `/model` must report
  `<model>-<effort>` with the level in `data.effort`, and `/effort` must report the level as
  current and available on a model whose effort is adjustable.
  A `PANOPTICON_MODEL_*` override that gives agy codex's `model_reasoning_effort` (or another
  host agy's `effort`), or an agy effort outside the documented levels, is refused at driver
  start instead of silently running at the model's default effort.

- **Every model table must carry a `models-verified` marker (#3569).** A test requires one on
  each table. The exemption mechanism remains available for a table whose fate has an open issue,
  and an exemption fails once it no longer applies. A marker that belongs to no table (above a
  role key, or a blank line away) now fails the inventory and the monthly sweep instead of being
  ignored. Marker age is still not checked in CI.

- **A monthly model-list sweep issue (#3563, part 2).** On the 1st of each month a workflow
  opens one `model-list sweep due: YYYY-MM` issue listing every host model table with its
  `models-verified` date, stalest first, so stale model lists get a regular review.
  `devtools/model_inventory.py` prints the same inventory locally. Nothing is edited
  automatically. The gh code shared with the pin-freshness report moved to `devtools/issue_bot.py`
  unchanged.

- **Claude roles now bind fixed Claude 5.5 IDs (#3563).** Scouts and advisors
  use `claude-haiku-5-5`, domain panels use `claude-sonnet-5-5`, and domain
  advisors use `claude-opus-5-5`, so a release no longer follows moving CLI aliases.
- **Kimi roles now use the current fixed model IDs (#3563).** Scouts bind
  `k3-256k`; advisors and both domain roles bind `k3.1-pro`. The installed
  `~/.kimi-code/config.toml` `[models]` table must define both aliases, or
  `resolve_cli_alias` refuses the launch.
- **Codex reviewer roles now bind GPT-6.1 Sol (#3563).** The scout remains on
  `gpt-6-luna`, and the existing per-role reasoning efforts are unchanged.
- **Gemini scout and advisor roles now bind Gemini 3.8 Flash (#3563).** The
  domain roles remain on Gemini 4 Carbon. `gemini-3.1-flash-lite-preview`,
  `gemini-3-pro-preview`, `gemini-3-flash`, and `auto-gemini-3` were removed;
  a config naming one now gets a loud refusal before launch.
- **Antigravity's model catalogue now covers its current models (#3563).**
  When this landed the Argon/3.8 defaults stayed fixed, because the runner did
  not yet carry a separate effort input. #3564 (above) added `--effort` and
  moved the domain roles to `gemini-4-carbon` at high effort. 4.6 and GPT-OSS
  remain until their 2026-11-18 removal.
- **More disk headroom for the Dockerfile PR build (#3441).** Its `load: true` import of
  the tools image intermittently ran out of space. The job now removes preinstalled
  toolchains it never uses before building, and logs the free disk and the image's layer IDs
  after each build. The published image is built elsewhere and is unchanged.

- **Compare repeat runs of one pinned repo (#3560).** `devtools/compare_runs.py` takes two or
  more full-review reports of one version and one commit. It reports which findings every run,
  most runs or only one run found, how consistently each CRITICAL/HIGH finding was caught and at
  what severity, the health score spread, and planned vs answered cells. Mixed inputs are refused.
  To make that check possible, the report now records the scanned tree's `meta.target_commit` and
  `meta.target_dirty`, copied from the run manifest. Both are absent when nothing recorded them,
  and an absent `target_dirty` means unknown, not clean.

- **Pin freshness reports through issues, not PRs (#3420).** The weekly check failed every run
  since 2026-10-05, because opening a PR needs the repository setting that also lets workflows
  approve PRs, and that stays off. `devtools/report_pin_bump.py` now verifies each family
  (tinyproxy, rustup, Trivy, Rust toolchain) with `bump_pins`' own checks and keeps one open
  issue per family: it is edited when upstream moves again and closed once the pin catches up.
  Nothing is pushed, so the orphan-branch failure is gone with `open_pin_pr.py`.

- **A target's own `exclude:` can no longer improve its certified letter (#3548).** On a full
  review, a per-group `exclude:` that removes a domain the run would otherwise have used makes
  the letter provisional, like a non-default group size (#1495). A domain only the scout asked
  for is named in `coverage_note` and leaves the letter alone, so the same pinned repo and
  config always get the same outcome. `exclude_paths:` is named with its file counts, and
  `panels:` (which only adds review) is recorded. All of them are in
  `summary.health.basis.config_levers`.

- **Setup readiness consumes the invocation's measured host envelope (#3535).** The live-probe
  fallback is gone, and both the readiness helper and its production caller require the envelope.
- **Eight single-artifact writers share one atomic write primitive (#3535).** It confines the final
  name before creating directories, stages text or bytes through the exclusive no-follow opener,
  cleans its own temporary file, and preserves tool-capture private mode/fsync and operator-selected
  outputs.
- **PR config sync always rewrites the operator config (#3535).** It no longer re-reads both files
  to prove byte equality; each sync publishes the selected config and emits one direct sync note.
- **The written artifact is the report schema authority (#3535).** The hydrated report and X0X
  siblings are schema-validated once after publication; `meta.schema_errors` is the count of
  those errors together with advisory in-memory semantic-policy errors, which remain separately
  labelled.
- **Tool receipts, not a directory-wide file cap, select ingestion inputs (#3535).** Unrecorded
  files cannot consume selected capacity, while their disclosed names retain a named bound well
  above the supported adapter set; direct ingestion without a receipt stays compatible.
- **`run_manifest.run_tag` solely owns the run-tag grammar (#3535).** Reset cleanup consumes the
  sanitized, bounded tag instead of maintaining a second regex that could drift from its producer.

## 5.3.0 — Red-team hardening and the armor audit

Cut after the 5.2 red-team triage and the #3173 armor audit. 191 pull requests, 119 issues.

- **The 5.2 red-team findings are closed.** Every MEDIUM and LOW from the triage
  (#3244–#3256) and the post-5.2 audit (#3264, #3265, #3269–#3273) is fixed, or measured
  below its rating.
- **First contact is the trust check.** It vets `.panopticon/` at every entrypoint, including
  the session root (#3532). It halts on hard links, an unreadable manifest, a foreign
  `.panopticon/`, and a PATH entry inside the target, and it replaces the older per-read
  provenance and symlink checks (#3271, #3270, #3452).
- **Armor audit (#3173).** Layers that only guarded our own finished refactors, or
  duplicated a stronger layer, are removed: duplicate config normalization, guard probes, and
  split-parity scaffolding. Two guard checks that duplicate first contact's halt run log-only
  for this release and record what they would have blocked in `shadow-denials.jsonl` (#3533).
  They are removed in a later release only if the shadow log stays clean.
- **CI at fighting weight (#3264).** The self-linting workflow guard and shell reader are gone.
  actionlint and zizmor gate the workflows in the required `lint` job, coverage is sharded, and
  main is audited nightly instead of on every push (#3292).
- **Two more first-class hosts.** Google Antigravity (`agy`, #3493) and the restored Gemini
  CLI (#3494) both prove 5/5 capabilities.
- **The health grade no longer rewards scanning less (#1495).** Every report records the run
  basis behind its grade (#3528). A full review at a non-default `max_per_group` reports a
  provisional letter that names the setting. The formula and bands are unchanged.
- **OCRDb 0.7** guides and severity ranges drive review and synthesis (#3330), and one
  finding's line span counts at most 50 lines in the health index (#3230).

- **actionlint and zizmor gate the workflows in the required `lint` job (#3264, audit I4).**
  They replace the removed workflow `run:` guard (#3513) beside the structural rules in
  `tests/test_workflow_allowlist.py`. actionlint checks syntax and expressions and runs the runner's
  shellcheck over every `run:` block; zizmor (`--offline`, failing on medium or higher) audits the
  security shape. Fixes for its findings: every checkout that pushes nothing sets
  `persist-credentials: false` (16 sites); the three pin-PR jobs keep their credentials, with the
  reason inline; `security-fork.yml`'s `pull_request_target` is ignored inline as the #1900 design;
  two intentional word splits carry scoped shellcheck disables. Both tools are pinned in the `dev`
  extra and group, where Dependabot updates them.
- **Armor audit retires #1762 split-parity scaffolding and devtools-only lock hardening (#3536; #3173).**
  Scanner config, tool capture, manifest and virtualenv tests now read their owning modules directly;
  `run_tools` no longer re-exports the split modules' constants or ledgers, and the obsolete move
  goldens/AST meta-tests are gone. The self-scan issue filer keeps its exclusive ledger lock and
  atomic replacement while using ordinary trusted-repository lock and staging files.
- **Two guard checks that only duplicate first contact's halt run log-only for one release (#3533, shadow release N).**
  First contact now also checks the session root (#3532), so a planted `read-scope.json` or
  `write-allowlist.json` halts the run before any guard reads it. Owner rule: log first, remove
  only if the shadow log stays clean across the redteam runs.
  - Read guard: a scope row without this machine's stamp (#3436), or an unreadable stamp key, no
    longer denies. The read is adjudicated against the row as written, and the failure is
    recorded. `install()` keeps a row it used to drop for a bad stamp, and records it. A bound
    entry with no row still denies; ours still wins on a shared id.
  - Write guard: the carried-grant filter now enforces "under one of this run's folders" (an
    absolute, normalised path only). The finer #1831 rule, the exact artifact the entry
    declares, is recorded instead of dropped for a path inside the run folder: for this release
    such a carried peer path is writable for the run. A grant on the guards' own state in the run
    folder (host settings, both policy files, the per-entry scope directory, the hook records) is
    always dropped and announced.
  - The records go to `shadow-denials.jsonl` in the run folder: kind (`read-stamp`,
    `install-union`, `carried-grant`), entry id and a short reason, never a path. In the flat
    `.panopticon/` (setup, session root) they go to stderr. A record that cannot be written
    prints one stderr line, so an empty log can't hide a broken writer. An id outside the entry-id
    grammar is recorded as `<invalid id>`. A row whose paths fail the M1 shape check is still
    dropped at install (and recorded).
- **A full review graded at a non-default group size reports its letter as provisional (#1495).**
  The health index moves with scan effort: on one commit, ripgrep graded F at `--max-per-group 15`
  and D at 48. The bands were kept (#3328) on runs at the default, so a letter is now certified only
  there; one commit yields one certified letter. The formula, bands, weights and gate are unchanged.
  - A full review whose effective `max_per_group` (after config clamps and flag precedence) is
    not the default 48 carries its letter in `provisional_grade`. `coverage_note` says which size
    was used and whether the run's flag or the target's `panopticon.yml` set it. An explicit 48 is
    the default.
  - `summary.health.basis.profile` is `default`, `custom` or `unknown` (no recorded cap, letter
    left alone). Reports without it re-render with their stored letter.
  - `max_groups` is not part of the profile: a review run never applies it (only setup does). It
    stays in the basis as provenance.
  - Out of scope: delta and file-scoped reviews keep their letter behaviour. Target-authored
    layout levers (`panels:`, `exclude_paths`) are #3548.
  - The HTML grade badge shows a provisional letter as "X (provisional)" instead of "-", as the
    terminal does, and both outputs say why when coverage is certified but the letter is held.
- **Armor audit removes duplicate config normalization and measures installed guard hooks (#3531, #3534; #3173 clusters A/E).**
  `load_resolution` now keeps the fail-closed read and five outer-shape checks while trusting the
  driver-bounded artifact instead of maintaining a second field-by-field schema. Headless Claude
  guard probes rely on their stronger real-CLI canary; session-mode probes still prove both guards,
  now by launching the exact installed hook command under the trusted interpreter for one allow and
  one deny. The exhaustive read/write rule matrices remain owned by the hook unit tests.
- **`.test_durations` refreshed after #3527 (#2933 phase-2 re-measure).** 10,344 tests from the
  3.12 coverage shards of main run 42950791473 (3c5d4659), merged by the `coverage` job. The
  committed profile scored 1.23x max/min there (the warning threshold is 1.15x), with 3.2% of the
  collection unknown to it. A least-duration split from the refreshed profile divides the
  measured test-seconds evenly for both 2 and 3 groups.
- **Google Gemini CLI (`gemini`, `@google/gemini-cli`) is restored as a 5/5 first-class host (#3494, restoring the row #1621 had retired).** `HOSTS["gemini"]` is driver-selectable with `self_write_delivery = True` and `self_write_requires_tool_policy = True`, backed by `skill/scripts/runners/gemini.py`, `skill/scripts/runners/gemini_home.py`, `skill/scripts/gemini_guard_hook.py` and five capability probes in `skill/scripts/probes/gemini.py` (`gemini-shell-surface`, `gemini-read-guard-armed`, `gemini-write-guard-armed`, `gemini-model-bound`, `gemini-usage-envelope`). Each headless run refuses at launch time if the system config dir contains `system-defaults.json`, `settings.json`, or `policies/` (`gemini-shell-surface` and `Runner.command()`), scrubs inherited `GEMINI_*`/`GEMINI_CLI_*` env vars (preserving only `ALLOWED_GEMINI_ENV_KEYS`), escapes `@` tokens in `-p` as `\@` so `handleAtCommand` cannot invoke `ReadManyFilesTool`, and builds an isolated per-run home (`GEMINI_CLI_HOME`) outside `review_root` and outside `.panopticon` that copies only `oauth_creds.json` and `google_accounts.json` (`0600`, `O_NOFOLLOW | O_NONBLOCK`, `S_ISREG`), writes `<run_home>/.gemini/settings.json` locking user-level MCP (`mcpServers = {}`, `mcp.allowed = []`), skills (`skills.enabled = false`), subagents (`experimental.enableAgents = false`), plan mode (`general.plan.enabled = false`), folder trust (`security.folderTrust.enabled = false`) and startup include-dir memory (`context.loadMemoryFromIncludeDirectories = false`, omitting `context.fileName` because `setGeminiMdFilename` is additive), seeds a minimal Git ceiling at `<run_home>/workspace/.git` (`cwd` on every launch), emits TOML Tier 5 `--admin-policy` role shells to `~/.gemini/cli-agents` (allow `priority = 900`, explicit deny `priority = 950`, catch-all `toolName = "*"` deny `priority = 100`, and MCP wildcard deny `priority = 950`, coexisting with `agy`, dropping `write_file` to read-only `unenforced.toml` whenever `tool_policy_enforced` is not `proven`), and arms a single wildcard `BeforeTool` hook (`"matcher": "*"`) enforcing a strict tool-name and per-tool `TOOL_INPUT_KEYS` parameter allowlist, `PANOPTICON_ENTRY_ID` binding, authoritative `argv` policy paths, explicit absolute paths, `include_pattern` / git-pathspec-magic refusal, per-entry read scope and v2 write allowlist grants.
- **The NVD cache workflow runs the seeded sync script; the weekly full-tree scan reports instead of failing (#3417 wiring half, owner 2026-11-10).**
  - `nvd-cache.yml` calls `.github/scripts/nvd-cache-sync.sh` (merged in #3523) instead of its inline sync,
    sets up Buildx before it (the seed is read with `docker buildx imagetools`), and gains a
    `full_rebuild` dispatch input for a forced full download.
  - The weekly `strict-full-tree` route counts accepted findings too, so it was red every week. Its gate
    step now reports: findings give a warning and a summary line, and only a gate that could not
    evaluate the captures (exit 2) fails the run. The nightly `main-audit` and the PR gate are unchanged.
  - The three code-scanning alerts #3523 brought in are fixed in the code: the optional
    `--nvdApiKey` argument is spelled out in two launches instead of an unquoted `${VAR:+...}`, and
    `devtools/nvd_cache_compare.py`'s fixed `java` call carries a `# nosec` with its reason.
  - Four workflow comments still named `tests/test_workflow_pins.py`, retired in #3527. They now name
    `tests/test_action_pins.py`, or say that the runtime `id -u` check is the whole proof of the
    container user, since no file test pins the `--user` flag any more.
- **Health grades now state the effective run basis that made them (#3528, part of #1495).**
  Report schema v2 records the normalized review type, group and cell counts, effective size
  policy, a stable group-to-files layout fingerprint, and the Panopticon/OCRDb versions under
  `summary.health.basis`. JSON, terminal and HTML output warn that the policy score is pending
  calibration and comparable only across matching bases; older reports still render and explicitly
  say their basis predates #3528. The score, bands, weights and gate are unchanged.
- **A code change no longer rebuilds most of the tools image (#2106, option A).**
  - `COPY skill/scripts` and its `ENV PYTHONPATH` move from the middle of the Dockerfile to just
    above the smoke test. Every layer below a COPY is rebuilt when the copied files change, so
    a docstring-only merge used to publish 21 of 38 layers, about 1.7 GiB per architecture.
  - The NVD database is copied with `--chown=scanner:scanner`, after the user is created. The
    `chown -R /opt/odc-data` it replaces stored the whole database a second time, about
    120 MiB per pull. Scanner still owns the database, which H2 needs (#451).
  - `tests/test_dockerfile.py::TestLayerOrder` pins both orders.
- **First contact checks the session root too (#3532).** Session-mode guards keep their state
  under the session root (`--session-dir`, else cwd), and first contact assessed only the review
  root and the `--pr` checkout. Kimi's and agy's hooks read the scope file there without its row
  stamp, so nothing stopped a pre-planted read-scope row under a separate session root.
  - `driver loop`, `driver run` and `driver setup` now halt on a `.panopticon/` there that no run
    of ours created (H2), or one that is tracked or holds a link (H1, H3). It is checked once
    when it is the review root or the `--pr` checkout (same realpath).
  - The check is read-only, so a run writes nothing into cwd. The session guards' first arm
    marks the directory ours (`orchestrate.Guards.arm`), so the state they leave there verifies
    on the next invocation. A row planted between the check and that arm halts there.
  - `--reset` moves an unverified one aside, as it does for the review root.
  - A session root that is the review root or the `--pr` checkout under another spelling (a
    symlinked `--session-dir`) is neither checked nor marked twice.
- **The replay tests no longer leak `sys.path`; pytest drops `skill/scripts` (#3522, part of #1516).**
  `devtools/replay_report.replay()` installs a checkout's `skill/` on `sys.path` in the calling
  process, and `tests/test_replay_report.py` called it in-process with nothing to put the list back,
  so every later test in that worker ran on a different import path. That is how an order-dependent
  bare import stayed green on main until #3521. An autouse fixture now hands each test there a copy
  of `sys.path`. Pytest's `pythonpath` drops `skill/scripts`: since #3505 nothing imports a skill
  module by its bare name, and the entry only let a new bare import pass in some test orders.
- **Dependabot's five tools-closure bumps and the gate's pip bump, re-resolved (supersedes #3524,
  #3525).**
  - anyio 4.15.1 -> 4.16.0; filelock 4.2.4 -> 4.2.7; pip 26.2.2 -> 26.3 (in both
    `requirements-tools.txt` and `.github/requirements-gate.txt`); platformdirs 4.14.0 -> 4.14.3;
    python-multipart 0.0.32 -> 0.0.33.
  - The closure was re-resolved with uv for Python 3.12 on both linux targets, and nothing else
    moved. The digests were written by `bump_pins.py`, wheels only: Dependabot had written sdist
    hashes, which failed `bump_pins.py requirements --check` in lint.
- **The NVD cache sync seeds from yesterday's database (#3417, script half).** The keyed sync
  moves into `.github/scripts/nvd-cache-sync.sh` and starts from the last published
  `panopticon-tools-nvd` image, pulled by digest from our own registry, so a normal day downloads
  only what NVD changed instead of all ~417,000 records. It falls back to a full download, saying
  why, when there is no seed, the seed carries no marker or was made by another dependency-check,
  its `nvd.api.last.modified` is over 90 days old, or its last full build is 30 days old; a
  scheduled run also rebuilds in full every Sunday once the last full build is a week old, and
  `NVD_FULL_REBUILD=1` forces one. Every update passes `--nvdValidForHours 0` (10.0.3 otherwise
  skips an update, exit 0, when the seed was checked under 4 h ago). The #3251 guard survives
  seeding: a seeded database is published only when the update exited 0 and
  `nvd.api.last.checked` moved past the seed's, which a day with no NVD changes still does.
  `devtools/nvd_cache_compare.py` compares a seeded and a fresh database on a CVE sample. The
  workflow switches to the script in a follow-up.
- **No more line-ceiling ratchets (#3515, part of #3264).** `tests/test_flat_module_ceiling.py` (the
  shrink-only 700-line allowlist for flat modules, devtools and adapters) and rule 5 of
  `tests/test_layout.py` (the 700-line ceiling for package modules) are gone; module size is a
  review call, not a test. `test_layout.py`'s import-shape rules and `OneScriptsNamespaceTest` stay.
  The code-layout guide drops its ceiling paragraph, and the module docstrings that gave the
  ratchet as a present-tense reason now say it is retired.
- **One import bootstrap, one module name per file (#3505, #3506, part of #1516).** Every
  module under `skill/scripts/` is now imported as `scripts.*` only, and `skill/scripts/` is a
  regular package. Each entry script run by path runs `skill/scripts/_bootstrap.py` by its own
  `__file__` (so it works under `python3 -P` too), which drops `skill/scripts` from `sys.path` and
  puts `skill/` first; devtools CLIs run it through `devtools/_skill_bootstrap.py`. Gone: the 20
  per-file `sys.path` writes, the 36 flat-import fallbacks (plus two `__package__` switches) and
  every `noqa: E402` in `skill/scripts` and `devtools`. Phase children no longer get
  `skill/scripts` on PYTHONPATH. Before this, an installed skill run by path loaded `diff_map`,
  `plan_contract` and `repo_config` twice, crashed under `-P` for `collect_usage` and
  `model_resolver`, and crashed whenever another regular `scripts` package was on PYTHONPATH.
  `tests/test_import_shape.py` replaces `tests/test_no_per_file_sys_path.py` and the import half
  of `tests/test_module_identity.py`: no other `sys.path` write, no fallback, no bare import, every
  entry script bootstraps, `run_path` only for the bootstrap, a shrink-only E402 count, plus the
  module-identity census and an installed-skill run.
- **Slimmer Dockerfile tests (#3514, part of #3264).** 25 tests (330 lines) that pinned workflow-file
  shape or tested a lint instead of the image are gone from `tests/test_dockerfile.py` and
  `tests/test_dockerfile_args.py`: the docker-build-pr/docker-publish wiring classes, the ARG
  reader's workflow-caller checks, the NuGet/piped-installer/OSV rule-mutation tests and one prose
  assertion. Every digest, pin and version check on the images stays, as do
  `TestDownloadChecksumGuard` and the pip/gem/npm closure checks.
- **CI lint covers `devtools/` (#3074).** The lint job's ruff step named only `skill/scripts/`
  and `tests/`, so the repo-root dev tools (the filing, triage and pin CLIs) were never linted in
  CI. It now names `devtools/` too, and `tests/test_layout.py` pins the step's targets.
- **Security-workflow meta-tests keep behavior and shed self-lint (#3512).**
  The three security/fork/strictness test modules now pin only gate exit-status
  propagation, the hostile fork's label/secret/untrusted-checkout boundary,
  `--security redteam` on every CI scanner and gate, and the runtime
  strict-integration flag. Broad workflow prose/shape readers and mutation tests
  of those readers are removed.
- **Workflow `run:` guard and shell reader retired (#3513, part of #3264).**
  The 49 `devtools/{workflow,shell}_*.py` modules (18,922 lines) and 49 reader-test
  modules (44,186 lines) are gone. Two product Workflow-template tests that the
  old filename glob over-matched are retained under accurate names. Non-shell
  import-closure, gate-package, containment-lane, scanner-UID, and pin-PR contracts
  move to `tests/test_action_pins.py`. A structural YAML allowlist now requires
  immutable action pins with version comments, effective permissions, and confines
  `pull_request_target` to `security-fork.yml`. The retained Dockerfile checksum/OSV
  and JSON scaling checks no longer import the deleted readers.
- **The `agy` guard's argv policy paths are authoritative (#3511).**
  `PANOPTICON_READ_SCOPE` and `PANOPTICON_WRITE_ALLOWLIST` can no longer replace the
  read scope or write allowlist named in the hook command, and an invocation without
  policy-path arguments now denies fail-closed.
- **Repo-root `scripts/` is now `devtools/` (#3504, part of #1516).** The dev and CI tooling
  (`bump_pins`, `ci_shards`, `workflow_guard`, `file_issues`, `replay_report`, ...) moved, so
  `scripts` names `skill/scripts` only and no longer merges two directories into one namespace
  package. Every reference moved with it: workflows, `pyproject.toml` (pytest `pythonpath`, mypy
  `files`, coverage `source`), `panopticon.yml`, `phases/child._child_env`'s child PYTHONPATH,
  tests and docs. Past CHANGELOG entries keep the old paths. `tests/test_layout.py` fails if a
  root `scripts/` comes back.
- **R2 affinity floors (#1133).** `skill/data/capability_affinity.yml` gains three floor domains from
  the R2 calibration (a three-family panel on the thin capabilities, corroborated against the bulk
  sweep, owner ruling 2026-11-08): Catalog now floors ACC and LNG, and Reporting floors LNG.
  Checkout keeps ACC; Fulfillment is unchanged. The scout already selected these domains on
  about 9 in 10 such targets, so the floor guards against a scout miss rather than adding coverage.
- **CI test sharding, phase 2 (#2933).** `ci.yml` now shards the 3.12 coverage run into three
  `test-cov` groups plus the serial leg, combines their data in a `coverage` job that holds the one
  90% gate (every `--cov` leg passes `--cov-fail-under=0`, overriding pyproject's floor), and checks
  the whole partition in `shard-check`. The workflow commit is the coordinator's, because dev tokens
  cannot push `.github/workflows`. The tooling is:
  - `scripts/ci_shards.py`, with three commands:
    - `check` proves from every job's manifest that each collected test ran exactly once per
      Python version, and that every version collected the same tests;
    - `coverage-files` refuses a partial coverage combine;
    - `merge-durations` builds this run's profile from the 3.12 coverage shards, and warns
      (never fails) when the committed `.test_durations` is stale.
  - `tests/ci_shard_manifest.py`, the pytest plugin that writes those manifests. It is loaded
    only by CI (`-p tests.ci_shard_manifest --shard-manifest PATH`) and is inert otherwise.
  - A refreshed `.test_durations`: 12,860 tests from the 3.12 parallel pass of main run
    42284360964, measured with coverage. Its source changes from #3085's 3.11 profile, and the
    325 stale entries are dropped.
  - Guard tests in `tests/test_ci_shards.py` on the job graph: `tests-passed` needs all five test
    jobs and always reports, only `coverage` holds a nonzero floor, every `--cov` leg disables
    pyproject's, and every directory the workflow creates is gitignored.
  - `.gitignore` gains `/shards/` and `/merged/`: the jobs write them in the checkout while the
    suite runs, and discovery would otherwise list them as repo files.
- **Google Antigravity CLI (`agy`) is a 5/5 first-class host (#3493).** `HOSTS["agy"]` is
  driver-selectable with `self_write_delivery = True`, backed by `skill/scripts/runners/agy.py`,
  `skill/scripts/runners/agy_home.py`, `skill/scripts/agy_guard_hook.py` and five capability probes
  in `skill/scripts/probes/agy.py` (`agy-shell-surface`, `agy-read-guard-armed`,
  `agy-write-guard-armed`, `agy-model-bound`, `agy-usage-envelope`). Each headless run builds an
  isolated per-run home that links only `~/.gemini/antigravity-cli/antigravity-oauth-token` and the
  registered shells at `~/.gemini/config/agents`, writes `<run_home>/.gemini/antigravity-cli/settings.json`
  with `{"agentMode": "accept-edits", "allowNonWorkspaceAccess": true}` (`allowNonWorkspaceAccess: true`
  turns off `agy`'s own workspace sandbox so the child in `<run_home>/workspace` can reach `review_root`,
  making the `PreToolUse` hook the only read/write boundary), seeds a minimal Git ceiling at
  `<run_home>/workspace/.git` (`cwd` on every launch and effective-loader probe), and arms a single
  wildcard `PreToolUse` hook (`"matcher": "*"`) enforcing a strict tool-name allowlist,
  `PANOPTICON_ENTRY_ID` binding, absolute-only tool paths, per-entry read scope and v2 write allowlist grants.
- **Discovery no longer publishes a dead per-group `panels` schedule (#3485).** Normal groups and
  the reserved SEC carve-out now omit the key; the carve-out's `sec_carve_out` marker still pins
  its effective domains to SEC only. Old `groups.json` artifacts carrying `panels` remain valid
  and route byte-identically because consumers have always ignored the field. The unused schedule
  derivation and its duplicate database/architecture classifiers are deleted; coverage remains the
  sole owner of objective routing signals.
- **The Codex write-surface omission proof now tests blanket import denial (#3056).** Beside its
  curated filesystem/process/network modules and real `file:` URL, every measured role attempts
  the otherwise-unlisted `node:http2` builtin and must receive the same `unsupported import`
  refusal. The six host globals whose non-write status rests on live function-body inspection are
  now classified explicitly as ephemeral store, output/control, or Promise settlement helpers.
- **The advisors are asked for `schema_version: 1`, and Codex requires it (#3482, owner-approved).**
  Each is its own commit:
  - **P1:** domain-advisor's bundle example leads with `"schema_version": 1`.
  - **P2:** advisor.md's verdict example does too.
  - **P4:** Codex's verify-primary, verify-backup and tool-advisor generation schemas require a
    top-level `schema_version` with `const: 1`, as review-cell's already did.

  The #2104 window stays OPEN: admission still reads a versionless reply as v1. Closing it is
  a separate ruling, after one minor release and a kit run showing every host emits the version.
- **Reviewer prompts close the four integrity gaps #2098 found (#3488, owner-approved).** Each is
  its own commit:
  - **G1:** domain-advisor and advisor now redact in `reasoning`, `references` and every other
    text field they return, instead of a finding's fields.
  - **G2:** setup-scan redacts in `profile.purpose` and `profile.trust_boundaries`.
  - **G3:** advisor.md gains domain-advisor's "never echo such directions in your reasoning"
    clause.
  - **G4:** the panel's tool-hit block frames scanner titles and paths as UNTRUSTED DATA. Its
    caps are unchanged.

  Rendered prompts change for domain-panel (only cells with tool hits), domain-advisor,
  advisor (tool-advisor) and setup-scan. Scout's is unchanged.
- **The DAT and TST file hints match words, not substrings (#3484 R2, R3, owner ruling).** This
  REMOVES floors from false positives and adds none.
  - DAT: `schema`, `seed` and `entity`/`entities` must start a path segment or follow a dot, and
    end at `/`, `.` or `_`. A CamelCase `Entity` also counts.
    - Kept: `db/schema.rb`, `db/seeds.rb`, `src/entities/`, `user.entity.ts`, `UserEntity.java`.
    - Dropped: `identity.py`, `random_seed.py`, `jsonschema_util.py`, and JSON-Schema files such
      as `report-schema.json`.
  - TST: `test_` must start a path segment, which drops `latest_version.py` and
    `contest_results.py`. `.spec.` no longer matches yaml, yml or json, which drops
    `openapi.spec.yaml`. JS/TS spec tests are unaffected: `discovery.TEST_PATTERNS` decides
    them first.
  - Corpus: railsgoat's `config/initializers/html_entities.rb` loses DAT. This repo's
    JSON-Schema files take DAT off 7 of its own groups, so the matrix pin drops from 111/115 to
    104/108. WebGoat, AspGoat, vulnerable-rust and hostile-csproj are unchanged.
- **Python dependency bumps, re-resolved (supersedes Dependabot #3491).** The tools closure:
  - semgrep 1.182.1 -> 1.183.0, with the Dockerfile `SEMGREP_VERSION` moved to match;
  - msgpack 1.2.3 -> 1.2.4; platformdirs 4.13.5 -> 4.14.0;
  - pydantic 2.14.1 -> 2.14.2 and pydantic-settings 2.16.1 -> 2.16.2.

  pydantic 2.14.2 requires exactly pydantic-core 2.50.2, so pydantic-core moves too (2.50.1 ->
  2.50.2). It is the only package outside the eight that changes. The fixture image moves to
  pytest 9.2.0. The pyproject floors are now pytest>=9.2.0, ruff>=0.17.3 and mypy>=2.4.1.
  The closures were re-resolved with `uv pip compile` for Python 3.12 on both linux architectures,
  and `bump_pins.py requirements --write` wrote the digests.
- **Discovery surface filtering and scope resolution have one owner (#3457).** The
  exclusion/fixture policy, target-Git delta collection, related-test expansion, base
  resolution, reviewable-file filtering, scope-path confinement and five scope resolvers
  moved to `discovery_scope.py`. Discovery and tests call that owner directly, every patch
  target follows the runtime lookup, and there are no compatibility aliases. The
  `discovery.py` flat-module pin falls from 1803 to 1273 lines.
- **A `migrate/` directory now draws the DAT floor (#3484 R1, owner-approved).** Rails keeps
  migrations in `db/migrate/` under names that contain no `migration`, so a group whose only database
  surface was its migrations got no DAT cell. `coverage_model` now treats a `migrate` path SEGMENT
  as a database hint. `immigrate.py`, `migrated_users.py` and a file named `migrate.rb` still don't
  match. This is a routing change: it adds DAT and removes nothing. The other #3484 items (R2, R3)
  stay pending.
- **Discovery catalog matching has one owner (#3457).** `_glob_to_re`, `match_patterns`,
  `_decide`, `_VOCAB_PATH`, `_capability_aliases`, `assign_scoped` and `assign_by_catalog`
  moved byte-identically to `discovery_catalog.py`; discovery, grouping, setup and tests now
  call that owner, with no compatibility aliases. The `discovery.py` flat-module pin falls from
  1956 to 1803 lines.
- **Reviewer prompts' integrity instructions have a tested contract (#2098).** No prompt text
  changes. `tests/test_prompt_integrity_contract.py` pins:
  - the three sentences all five role templates share word for word;
  - each role's own clauses;
  - for every production builder on every host (claude, codex, kimi, gemini, generic), that the
    prompt a host is handed carries its role's untrusted-content section whole, before any
    untrusted payload, including with a retry note and a hostile payload that spells the heading.

  Four wording gaps are pinned as they stand and wait on #3488.
- **Docs: the guide no longer lists a global `--full` flag (#3486).** No parser has ever defined
  it, and nothing replaced it. `tests/test_skill_md.py` now asserts its absence instead of its
  presence.
- **Discovery's and coverage's file signals have a written, tested contract (#2099).** No routing
  changes.
  - Only `coverage_model` decides a group's objective floor. The now-retired groups.json `panels`
    schedule was read by nothing, and a test proves omitting it or listing every domain in it routes
    identically (#3485).
  - `discovery.is_test_file` is the one shared predicate.
  - Coverage's routing signals are pinned directly, including the #3484 word and segment rules; the
    retired schedule remains only as legacy fixture data.
- **Agent findings and verdict records have a format-version policy (#2104).** A findings
  envelope, a verdict bundle (and each verdict in it) or a tool verdict that declares a
  `schema_version` other than the int `1` is refused, fail-closed:
  - at receipt, and the retry runs;
  - in the done predicates, and the cell is re-dispatched;
  - at synthesis, where a findings file is malformed and the run isn't certified, and a verdict is
    unloadable.
  Before this, `2` and `1.0` were accepted everywhere, and on the self-write path any value was.
  A record with **no** version still reads as version 1, a window open through 5.x (#3482 holds
  closing it). The receipt schemas now say `"enum": [1]`. Claude receives them verbatim as
  `--json-schema`, so **Claude's generation constraint changes**, though a reply with no version or
  with `1` still validates. Retry prompts show `"schema_version": 1` in each role's shape.
- **Trivy 0.76.2, Rust 1.99.1 and rustup 1.29.3 (#3420).** The pin-freshness workflow could not
  open its PRs, so these were bumped by hand with `scripts/bump_pins.py <family> --write`, and
  every checksum was verified against the downloaded artifacts. On the repo's vulnerable-python,
  -node and -rust fixtures, with the same day's DB and the adapter's argv, Trivy 0.74.0 and 0.76.2
  give the same 11 results, and the SARIF differs only in its version string. 0.76.2 still reads
  the default `.trivyignore` from the working directory, and the scanner-owned `--ignorefile`
  still replaces it.
- **`driver run --progress` and `driver loop --progress` report phases and entries as they go
  (#2108).** Off by default, with each verb's output unchanged without it. The flag adds
  `driver: progress: ` lines on stderr:
  - phases a resumed run finds already complete;
  - each checkpoint's size, and how many entries an earlier run settled;
  - each settled entry's ok/failed count;
  - a heartbeat at most every 60 s while a batch waits;
  - per-phase and terminal totals.

  Counts and static names only. Under `run` the flag also installs the `loop` verb's stamped
  stderr wrapper (#3232).

- **The tools-image smoke gate reports each check as it runs (#1993).** `smoke_adapters.py`, the
  Dockerfile's last build gate, printed nothing until the end, so a hanging probe sat silent under its
  timeout. It now prints a flushed stderr line as each check starts and finishes, with its elapsed
  time (`smoke-adapters: [ 2/19] semgrep ...`, then `... ok (1.8s)`), for the writable paths, every
  probe and both SARIF scans. Lines carry the check's name only. The stdout summary and the failure
  block are unchanged.

- **Codex honours the reasoning effort of a `PANOPTICON_MODEL_<ROLE>` JSON override (#2879).** The
  effort now binds from the entry beside its model (`requests.bound_policy`), as the model already
  did; the registered shell's effort is the fallback for an entry without one. Whichever binds must
  be a lowercase word (checked at launch, since the request file is target-writable, and at
  `validate_env_overrides` for an override), and a launch refuses an effort the model's catalog row
  does not list in `supported_reasoning_levels`. Emission and every other host are unchanged.

- **synthesize names a writer's encoding failure for what it is (#3472).** The four writer sites
  caught `ValueError` for a raw confinement refusal, and a `UnicodeError` (also a `ValueError`) was
  reported as "artifact path refused". It now reads "artifact not written: its text cannot be
  encoded"; the exit stays 4 (`ARTIFACT_INVALID`), and path refusals are unchanged in message and code.

- **synthesize finishes a run whose `--out` name is not UTF-8 (#2961).** Under a strict UTF-8 stdout
  (`en_US.UTF-8`), printing the X0X path raised after the report was written, so the run ended with
  the gate's FAIL status and no page. The stdout lines that name a written path now go through one
  helper that spells an unencodable character as stderr does (`backslashreplace`), so the page is
  written and the run ends as its gate decides.

- **`synthesize --compare` reads a report on disk through the lone-surrogate pass (#2960).** A report
  written before #2951 can hold a lone surrogate's JSON escape; `--compare` handed it to the page
  writer, which could not encode it (exit 4, "artifact path refused", no page). The reader now runs
  the merged report, continuation parts included, through `inert.surrogate_free`, as every other
  report reader does, so the comparison completes and the page matches its spelled twin's.

- **driver.py and run_tools.py pay back their pins (#3460).** Two pure moves: the `--reset` sweep
  (`_RESET_GLOBS`, `_clear_run_artifacts`) goes whole to `phases/run_artifacts.py`, and
  `collect_sanitization` goes whole to `tools_manifest.py`, beside the `sanitized` field it fills.
  `driver.py` drops 760 to 670 and leaves the flat-module PENDING list; `run_tools.py` drops 792 to
  757 and its pin follows. No behaviour change.

- **The retained-rejected-reply family moved to `phases/rejected_replies.py` (#3467).** A pure
  move out of `phases/persist.py` (700 to 485 lines): the D10 refusal constants, the retry block
  and `retain_rejected` with its readers, byte-identical apart from four `persist.` prefixes on the
  names that stay behind. persist never imports the new module. No behaviour change.

- **No cwd-relative `.panopticon` defaults left on the artifact readers (#3465).**
  `group_runner.snapshot_out_files` / `verify_out_file_hashes`, `synth/integrity.read_unenforced_ack`
  and `synth/plan.load_dispatch_plans[_detailed]` now require their path; `derive_tool_policy_mode`
  needs a directory or the plans. Every caller already passed one, so behaviour is unchanged; a
  future caller that forgets fails at the call instead of reading the cwd's `.panopticon/`.

- **`driver persist` writes a reply only inside the tree's own `.panopticon/` (#3464).** The
  request's `out_file` must resolve inside the review root's artifact directory, measured from the
  resolved root, never from the path. An out-of-tree path, another tree's `.panopticon/` or a `..`
  escape is refused with one line and exit 1, and nothing is written.

- **The four entrypoints that skipped first contact now vet `.panopticon` (#3452).** `driver
  readiness` (exit 1), `driver persist` (exit 2; full read-only first contact, so an unstamped
  manifest halts on H2), a direct `collect_usage.py` and a standalone `run_tools.py` (exit 2)
  refuse a symlinked, non-directory or escaping artifact directory in one stderr line before
  reading or writing through it. `run_tools` now vets the tree that owns `--out`, which for the
  default is the cwd. Every other `.panopticon` join was audited as already covered.

- **`driver.run` is split along its two seams (#3396).** The manifest lifecycle and drift policy moved
  into `_manifest_for_run`, which returns `(manifest, None)` or `(None, status)`, and the terminal
  `complete` message into `_complete_message`; `run` is 107 lines, down from 227. Status JSON, exit
  codes, stderr and written files are byte-identical on a before/after kit. The flat-module pin for
  `driver.py` rises once, 741 -> 760, for the two new definitions and their calls (coordinator
  ruling).

- **`host_probes.run_probes` walks a module-level runner registry (#3399).** The 13 probe runners
  now receive a fresh invocation context from `_PROBE_RUNNERS`; Codex and Claude's shared
  measurements remain local to that context. Probe order, arguments, cache policy and artifact
  shape are unchanged, while `run_probes` is 180 lines, down from 237.

- **`discovery._repo_scan` is split along its seams (#3395).** The parser and argument checks moved
  unchanged into `_repo_scan_args`, the five `--scope-*` resolvers into one dispatcher
  `_resolve_scope`, the catalog grouping into `_group_by_catalog` and the JSON emit into
  `_write_result`; `_repo_scan` is 132 lines, down from 319. `--help`, exit codes and stderr are
  unchanged. The flat-module pin for `discovery.py` rises once, 1926 -> 1956, for the four new
  definitions and their calls (coordinator ruling).

- **`synthesize.main` is split along two seams (#3398).** `--compare` moved unchanged into its own
  `_compare(args)`, and the inline host-capabilities loader moved unchanged into
  `synth/plan.load_host_capabilities(run_dir)`. `main` is 291 lines, down from 326. `--help`, exit
  codes, stderr and every written file are byte-identical on the run and `--compare` paths.

- **`tool_capture._stream_and_write` is split along two seams (#3397).** The watchdog and container
  kill moved unchanged into `_start_watchdog`, and the capped stdout spool into `_spool_under_cap`;
  classification and persistence stay in `_stream_and_write`. Behaviour is unchanged.

- **One owner for the Codex read-broker key (#3408).** `codex_read_tools.MCP_SERVER_KEY`
  now supplies the MCP config key, derived tool namespace, prompt prose and live surface probe;
  launch policy, shell emission and probe validation no longer spell independent copies.

- **The Codex surface probe has its own module (#3403).** The localhost Responses fixture,
  inspection script and effective-surface parser moved unchanged from `codex_host.py` to
  `probes/codex_surface.py`. Callers and patches now name that owner; `codex_host` does not
  re-export the six moved names.

- **Tool execution has its own module (#3406).** `run_tool`, `_OutputSizeWatcher`,
  `drain_stderr_async` and `read_capped_report` moved unchanged from `tools/base.py` to
  `tools/exec.py`. Callers and patches now name the module that owns them; `tools.base` does not
  re-export the moved names, and the shared base module is back under the flat-module ceiling.

- **A ratchet on the `.panopticon` literal (#3409).** `tests/test_panopticon_literal_ratchet.py`
  pins, per `skill/scripts` file, how many string constants spell `.panopticon` (90 in 35 files on
  main 72b0083f). A count may only go down, and a new file starts at 0. The sweep onto
  `plan_contract.artifact_root` follows, directory by directory, lowering the pins as it goes.

- **The `.panopticon` sweep, `phases/` (#3409).** The artifact directory's name is now
  `plan_contract.ARTIFACT_DIR`, which `artifact_root` builds on. All 19 sites in `skill/scripts/phases/`
  read it: the joins, the dir_fd-relative opens, the never-evidence set, the prefix check and four
  operator messages, whose text is unchanged. The six `phases/` pins leave the ratchet. Behaviour
  is unchanged: no site gained `artifact_root`'s refusals.

- **The `.panopticon` sweep, `synth/` (#3409).** The six default arguments in `synth/coverage_io`,
  `synth/integrity` and `synth/plan` that spelled the artifact directory now read
  `plan_contract.ARTIFACT_DIR`; their values are unchanged and the three pins leave the ratchet.

- **The `.panopticon` sweep, setup side (#3409).** The 22 sites in `setup_config` (the `.gitignore`
  patterns and the two blanket regexes, built from `re.escape(ARTIFACT_DIR)` with the same pattern
  text), `setup_flow`, `setup_spine`, `first_contact` (whose `PANO` is now an alias of the constant,
  with its operator messages %-built and unchanged) and `probes/common` read
  `plan_contract.ARTIFACT_DIR`. The ratchet now also lists, apart from the debt, the hook-process
  literals that stay by design and the two constants that only contain the string, and pins that
  the standalone ones agree with `ARTIFACT_DIR`.

- **The `.panopticon` sweep, run side (#3409).** 27 sites in `discovery`, `dispatch`, `driver`,
  `group_runner`, `ingest_tools` (whose `_ARTIFACT_DIR` is now an alias), `language_detection`
  (package-first, with the flat fallback its standalone `html_report` path needs), `run_manifest`,
  `run_tools`, `safe_write` and `synthesize` read `plan_contract.ARTIFACT_DIR`, with their messages
  and `--help` text unchanged. `build_disclosure` (import-free by design) and `claim_scope` (a
  stdlib-only leaf) keep their literal under `STANDALONE`, pinned to agree with the constant.

- **The `.panopticon` sweep, `tools/`, and its end (#3409).** `tools/dependency_check`'s walk-skip set
  and `tools/legacy_sarif`'s semgrep exclude read `plan_contract.ARTIFACT_DIR`, with the same
  values. The ratchet's `PENDING` map is now empty; `plan_contract`'s own four sit under `HOME`.

- **One home for the repo slug and the image names (#3407).** The GitHub repository is
  `gh_transport.REPO_SLUG`, read by `triage`, `file_issues`, `file_fixmes` and `reconcile_apply`
  (the report and doc URLs are built from it); `triage.REPO_SLUG` and `file_issues.REPO_SLUG` are
  gone. The local tools image, its registry ref, and the fixtures image and root are
  `tools_image.LOCAL_NAME`, `REGISTRY_IMAGE`, `FIXTURES_IMAGE` and `FIXTURES_ROOT`. Every value is
  unchanged, and `tests/test_project_names.py` fails on a new hard-coded spelling.

- **`setup_flow.py` split along its three seams (#3405).** The readiness checks moved to
  `setup_preflight.py`, the `.gitignore` block, manifest seed, `provision`, `migrate_config` and
  committed `settings:` reads to `setup_config.py`, and the spine, bundled vocabularies and scan
  brief to `setup_spine.py`; `setup_flow.py` keeps the proposal ingest. Behaviour is unchanged.
  Nothing is re-exported: code that called or patched a moved name through `setup_flow` must use
  its new module, and `tests/test_setup_split.py` fails on a reference that still goes through
  `setup_flow`.

- **Refactor: isolate the driver's host-posture subsystem (#3402).** Host
  capability assessment, drift/refusal decisions and disclosure now live in
  `host_posture.py`; the driver keeps its existing compatibility names and
  behavior while dropping below its flat-module size pin.

- **The filing tools' gh transport moved to `scripts/gh_transport.py` (#3404).** `triage.py`'s
  trusted `gh` resolution, account environment and retry ladder now live in their own module, which
  `file_issues`, `file_fixmes`, `code_scanning_audit` and `reconcile_apply` import directly.
  Behaviour is unchanged. `triage` re-exports the names for one release; code that patches one must
  patch `gh_transport`.

- **Read-guard scope rows are stamped (#3436).** `install` signs each read-scope row with this
  machine's run-stamp key, and the hook denies an agent bound to a row without a valid stamp.
  On arming, `install` keeps an on-disk row only if its stamp verifies, so an id planted in the
  scope file no longer survives the union, while a concurrent fan-out's rows still do. A missing
  key refuses to arm and denies bound reads.

- **Read-guard hygiene (#3411).** The read guard now refuses a scope file holding a path
  `install()` never writes (relative, or not normalised) as malformed, which denies, instead of
  keeping it as a grant that matches nothing. `marker_line` refuses an entry id with outer
  whitespace, which `marker_of` would strip and so bind to nothing. The Claude read-guard probe
  also checks that the installed command bakes in its scope file, and that a Glob of a granted
  file is denied.

- **Retention for `rejected/` records (#1664).** The loop, after each batch, and `driver
  persist` keep each entry's last 3 refused or failed replies and cap a run's records at 32 MiB,
  evicting the oldest first. An entry's newest record, any record a batch manifest still lists,
  and files that are not this run's own records are never removed. Each removal is logged to
  `rejected/pruned.jsonl` first, so a ledger row's `rejected_file` either exists or reads as
  pruned.

- **Fix: Claude proves the production output-schema shape (#3394).** Its
  once-per-run proof now launches the same published review-cell role schema
  that returning production cells send inline, including the real finding
  combinator. A CLI that refutes that shape has the schema flag removed from
  every remaining entry in the current batch.

- **Drain-and-pause for a headless loop (#3350).** `SIGUSR1` makes `driver loop` stop
  launching, let the running entries finish and be recorded as usual, give back the attempts
  of entries it never launched and exit `paused`, resumable without `--reset`. The launch gate
  sits in the worker before `run_entry`, so not even a freed worker's next entry starts.
  Ctrl-C and SIGTERM are unchanged.

- **Fix: replay preserves the target's tool-exclusion policy (#3388).** Replay now
  takes the effective exclude globs recorded in the archived tools manifest instead
  of re-reading a target config absent from archive-only roots. If that policy is
  unavailable, replay discloses it and omits archived tool ingestion rather than
  reattributing excluded findings to the `fixture-corpus` suppression.

- **Update the tools-image Python dependency closure (#3416).** The privileged
  requirements now pin certifi 2026.10.23, sse-starlette 3.6.0 and starlette
  1.10.0. Their allowed hashes were re-resolved through `bump_pins.py`, which
  downloaded and verified the installable wheel bytes rather than admitting the
  releases' source distributions.

- **Fix: the tools image overrides vulnerable minimatch copies (#3419).** The
  reviewed Node closure now resolves every minimatch copy to fixed 11.0.1. The
  security adapter and the bundled ESLint 8 SARIF formatter continue to parse
  and report findings. `glob` 7, reached only through the formatter's
  `flat-cache` -> `rimraf` cache-deletion path, throws on wildcard patterns with
  minimatch 11; panopticon never lints with ESLint 8 and does not reach that path.

- **Fix: dispatch-ledger denial inputs are redacted and bounded (#3366).** Denied
  tool inputs now have secret-shaped string leaves masked and capped in the
  persisted ledger copy, while the host's original denial rows remain intact for
  write-denial classification.

- **Fix: Trivy secret findings retain their secret class (#3361).** The SARIF adapter
  carries Trivy's scanner-owned `secret` rule tag as per-finding evidence, so an
  unverified credential keeps its scanner severity and policy C still gates it under
  a suppressed path. Trivy vulnerability findings remain advisory-class and unchanged.

- **Fix: Semgrep partial coverage names the affected files and rules (#3229).** Rule
  timeouts and both pinned syntax-error notifications now publish bounded file/rule
  identities in the coverage facts and on stderr. A parser failure with no named rule
  explicitly applies to all applicable rules; malformed notifications remain private,
  unlocated gaps and still withhold coverage certification.

- **Fix: crash recovery keeps entries that had durably settled (#3351).** After a completed
  batch entry's row, the loop best-effort records a machine-keyed receipt for that exact row and artifact bytes.
  A restart keeps only receipts that still match the bound request, ledger, and schema-valid
  artifacts; missing or changed evidence rolls back conservatively and is counted on stderr.

- **The NVD cache no longer publishes an unfinished or stale database (#3251).** `nvd-cache.yml` judged
  a sync on database size alone, so a failed update over 100 MiB could be published. The step now also
  requires dependency-check's `nvd.api.last.modified`, which is saved only when an update finishes, to
  be present and at most 72 hours old. The workflow guard now treats `java` as an interpreter.

- **Fix: the JavaScript self-scan now parses both shipped Workflow-tool scripts (#3228).** Their
  marked host dialect (exported metadata plus top-level `await`/`return`) is adapted only under
  `skill/workflows/*.js`; unmarked or malformed JavaScript still fails closed. Security rules and
  original line numbers survive the adaptation, and any future per-file parse failure is disclosed
  on stderr once per driver-loop run as partial coverage.

- **Hardening batch from the 5.2 redteam triage (#3235, part B).** None is reachable by a hostile
  target under default use:
  - a redteam direct caller of `run_tools` gets no virtualenv skip by default;
  - pip-audit discloses an invalid or Poetry-only `pyproject.toml`, instead of auditing nothing;
  - a failed scanner's stderr excerpt is redacted on both capture paths;
  - artifact writers refuse a hard-linked file before truncating or appending;
  - the kimi shell-surface probe compares every child's snapshot, and refutes an unregistered
    agent that carries a tool no template grants;
  - `redact_tree` masks a credential-shaped mapping key.

- **Hardening: validation and tool verification bind to what they measured (#3235, part A).** A
  tool-advisor verdict counts only when it echoes the finding it was asked about, so a mislabelled
  reply is retried rather than lost. Validation re-takes the tree delta instead of trusting its
  own `validate.json` marker. Neither is reachable by a hostile target under default use.

- **Hardening batch from the 5.2 confirmation reruns (#3256).** None of these is reachable by a
  hostile target under default use:
  - the shell probe reads `tools:` only inside the frontmatter;
  - a SARIF result that names its rule by `ruleIndex` keeps the rule's severity;
  - session dispatch keeps at most 16 subagents in flight;
  - Semgrep controls must name the results they expect;
  - `bump_pins rustup` fails when a checksum pin is missing;
  - the issue ledger and strain report never write through a planted link;
  - `replay_report diff` compares every report part;
  - `safe_git.probe` runs only read-only shapes;
  - the kimi credential home never lands inside the reviewed tree.

- **Fix: with no committed matrix, groups are named after the directory, not `._N` (#3376).** The
  name comes from the target's real path, cut to the alphabet a committed group name must use, and
  is `root` when nothing usable is left. Fingerprints, finding ids and cross-run keys don't include
  the group name, so they don't move. A run already past discovery keeps the names in its
  `groups.json`.

- **Fix: session-mode usage puts a layered group's tokens in their phase (#3373).** An entry id
  holding a `:`, such as every leaf of `Reporting:Core`, is stored under its hash, so its subagent's
  tokens landed in `unattributed`. `collect_usage` now reads the run's `_prompts/index.json`, and
  counts a row only when its id hashes to the file's name. The total is unchanged. A run from before
  the index, and any replay, reads as it did.

- **Change: `driver readiness` takes `driver loop`'s flags and says what that run would meet (#3233).**
  `driver readiness . --security redteam` used to exit 2 with `unrecognized arguments`. The new
  `run_plan` rows are informational and never move the exit code: the groups discovery will dispatch,
  a gate left `OFF`, stale enforcement shells, tool findings on a resume, withheld online adapters,
  and which copy of the skill is running. Readiness still writes nothing under the target and starts
  no host CLI.
  - The tools phase now says, when it ends, how many tool findings will each get an advisor, before
    review merges.

- **Change: a run's prompts can be found by entry name (#3233).** `runs/<tag>/_prompts/index.json`
  maps each entry id to its prompt file, because an id holding a `:` is stored under a hash. It is
  for an operator: no run reads it, and no agent is granted it.

- **Change: host posture probes run once per unchanged assessment (#3272).** Their results are
  cached under `$PANOPTICON_STATE_DIR` (default `~/.local/state/panopticon`), never in the reviewed
  tree, by host, CLI `(sha256, version)`, installed measuring-code digest and the
  registration/settings inputs each probe reads. Only conclusive `proven`/`refuted` measurements
  are reused; `unknown` is tried again. A changed identity, source or setting, an entry older than
  24 hours, or a future timestamp re-probes. Target-authored shadow/discovery surfaces are still
  scanned every driver call. This removes repeated paid Claude canaries and repeated Codex runtime
  measurements from resumable-loop iterations without preserving a transient failure.
  - Claude's one real-CLI canary now also attempts an out-of-scope Read. `read_scope_confined`
    proves only when the real `claude -p` denial row names that path; the same launch continues to
    prove the own-file/peer-file Write boundary.
  - Codex launch-time validation still confines `--output-schema` to published schemas, while the
    200-line strict-provider compatibility walk now runs in CI over every production generation
    projection instead of reparsing a shipped schema for every entry. Runtime disclosure is
    unchanged.

- **Docs: gaps operators hit in the 5.2 redteam runs (#3233).** SKILL.md now spells out the
  executable, says to keep a pre-run plan outside the target (first contact halts on a
  `.panopticon/` it did not create), says which parts of `superpowers:writing-plans` apply to a review, and says which copy to drive with when the
  installed skill and the target's `skill/` differ. The guide names run artifacts under
  `.panopticon/runs/<tag>/`, where they are.

- **Change: four report fields now say what they claim (#3368).** No prompt or review schema changes.
  - `meta.models_used` and `meta.cost.dispatches[*].model` read the dispatch ledger. A role that ran
    two models has `model: null`, and `models_used` lists both. In session mode there is no ledger:
    `models_used` lists any names in the host's `usage.json` with role `unknown`, and otherwise stays
    empty. Neither field ever reads what a run requested.
  - **A model name an agent wrote about itself no longer reaches a report or a filed issue:**
    `provenance.model` and `provenance.model_version` are stripped when findings load.
  - `summary.top_issues` shows the 100-character `short_title`. The stored `title` is unchanged.
  - `findings[].category` shows the catalog's category when it would have said `general` and the
    finding's `code` is a real catalog entry, marked by a new optional `category_source: "catalog"`.
    A category an agent wrote stays, and `X0X` findings stay `general`.
  - **`fingerprint` does not change,** so a filled finding is not filed again. Ids, counts, verdicts,
    grades and citations do not change either.
  - **The HTML compare view can show one finding as removed plus new** when comparing a report from
    before this change with one after it, because its own key includes `category`.
  - Replaying an older run now differs from its stored report in those fields and in any stripped
    `provenance.model`.

- **Change: the `complete` status names what the run produced (#3367).**
  - **One non-additive change: `driver loop`'s `complete` status no longer carries `teardown`** once
    its disarm has succeeded, because it has already done that. `driver run` and `driver setup` keep
    it. A script that reads `teardown` from a loop's status should stop.
  - New on `complete`, for `driver run` and `driver loop`: `artifacts`, absolute paths of the files
    that exist.
  - New in `run-manifest.json`: an optional `completed_at`. A run that ended `error` or `paused` has
    none, so it still can't be told apart from one in flight by the manifest alone.

- **Change: `driver loop` says what it is doing on stderr (#3232).** Stdout's status JSON and every
  artifact are unchanged.
  - **Every stderr line now starts with a UTC timestamp, so `grep '^driver'` stops matching.** Drop
    the `^`, or match `Z driver`.
  - New: phase start and finish lines, a 60-second heartbeat while a phase's child runs, and the
    synthesize summary at the end, each line prefixed `summary: `.
  - `host capabilities`, `target ships`, `semgrep: partial file coverage` and `ingest: excluded` no
    longer repeat when their text is unchanged.
  - The `ingest: excluded` line now says `test-fixture corpus: 28` and `exclude globs: ...`.

- **Fix: the ledger can say why a call was denied and why a launch wasted its turn (#3234).**
  - A denial row now carries the guard hook's own `reason`. The hook leaves it in
    `guard-denials.jsonl` in the run folder, after it has already printed its decision, so a slow
    or full disk cannot delay or change a deny. Setup runs keep no such file.
  - A Claude return-persist row records `reply_via`: `structured_output` or `result`.
  - A self-writing launch that left no good artifact keeps a bounded, redacted `result_head`.
  - The advisor and scout prompts now say up front that the grant is a list of files, and that a
    directory search is denied. The read guard itself is unchanged.

- **Fix: a tool claim's advisor can reach the evidence its claim crosses into (#3231, part 2 of 2).**
  The tool-verify advisor's read fence used to be just the group holding the cited file, so a claim
  whose behaviour crossed into another group came back `NEEDS_MORE_INFO`.
  - The advisor now also gets the claim's bounded closure, the same one the backup round gets: the
    files the claim names and the cited file's one-hop imports, capped at 12.
  - A `NEEDS_MORE_INFO` must list the files it could not reach in `missing_evidence`. The driver
    re-dispatches once with those files added, if they grant anything new, and charges that to the
    item's own verify budget. Each name is resolved whole, whatever its extension, and is granted
    only if this run discovered that file, so an untracked `.env` is never granted.
  - No read fence reaches a `.git` or `.panopticon` path, as written or through a symlink. This
    covers the backup round too, whether a claim names the path or is located there.
  - The second answer is written to `verdicts/lift/` and replaces the first only when it is a valid
    verdict. A failed lift leaves the first answer standing; an interrupted one is owed again.
  - The report carries the names (`evidence.missing_evidence`), and the HTML card shows them as
    "Advisor could not see".
- **Change: Codex production replies are now constrained at generation (#3241).** Review,
  primary verify, backup verify and tool-advisor entries select separate strict provider schemas;
  the largest production projection is proved once per run before any constrained cell launches.
  A refusal falls back to fenced JSON and the unchanged broad receipt schemas. Claude continues to
  receive its original inline schemas byte-for-byte. Because provider constraints can change model
  output, Codex results produced before and after this release are not directly reproducible.
- **Fix: unconfirmed HIGHs no longer reach the active report at full severity (#3231, part 1 of 2).**
  The active report now caps two kinds of claim at MEDIUM, because nothing confirms their HIGH. Both
  caps are disclosed on the finding (`severity_cap`), in `meta.severity_capped`, and in a summary line.
  - **Unverified heuristic tool claims.** A scanner CRITICAL/HIGH that no advisor confirmed
    (`tool_reported` or `needs_more_info`) is capped, so a semgrep audit rule hit no longer lands as
    HIGH just because the advisor was blind. Some findings are never capped:
    - secrets and credential CWEs;
    - dependency advisories, including any finding that cites a CVE;
    - anything under `--gate-unverified`, where the active severity stays the scanner's.
  - **Coverage-absence claims.** An OCRDb TST-A1* claim that a module is untested keeps HIGH only
    when the driver confirms that no assigned test is named after the module or imports it.
    Otherwise it is capped, and it names the tests that do reference the module. A non-Python
    module can't be confirmed (there is no import witness), so it is capped and says so.
  - **The test inventory.** A cell is now `split` when another group's test *imports* one of its
    modules, not only when a test is named after one. The import resolver this uses moved out of
    `phases/evidence_scope.py` into `scripts/py_imports.py`, unchanged, so inventory and synthesis
    share it.
- **Security: privileged requirements hashes can now be checked against their
  published PyPI filenames (#2877).** `bump_pins.py requirements --check` is a
  read-only, stdlib-only CI gate: it rejects sdists, unknown digests and wheels
  outside each file's platform policy, while requiring every pin to retain an
  x86_64-or-universal wheel. Gate hashes remain x86_64-only; tools and fixtures
  also permit aarch64. Release metadata is fetched once per pin with bounded
  retries, and an upstream outage has a distinct diagnostic and exit status
  from a committed policy violation. The check fails closed on every non-pin
  line and every hash option that is not lowercase SHA-256, and write mode now
  uses the same per-file architecture policy as the check.
- **Fix: a graceful Ctrl-C or SIGTERM no longer deletes the entries that had already settled in the active batch (#3349).**
  Stopping a live headless review used to roll back the whole checkpoint batch. On a
  1,000-cell review checkpoint, an emergency stop near the end deleted hundreds of
  persisted, ledgered, paid-for findings, and every one of them had to be bought again.
  The rollback now covers only what had not settled. An entry settles once this process
  has appended its real ledger row in this batch; that record lives in the controller's
  memory and is never read back from the reviewed tree. A settled entry ends exactly as a
  clean batch close leaves it: a success keeps its artifact, row and charge; a failure
  keeps its row, its retained reply and its charge, and is retried as before; and a
  host-class failure's charge is given back, as the clean close gives it back. In-flight
  and never-launched entries are cancelled, removed and refunded. The batch record is
  narrowed to them and flagged in one write, so a second interrupt during cleanup is
  finished by the next loop without double rows or refunds. The `interrupted:` message
  now says how many entries were kept and how many were rolled back. At that release a crash
  (SIGKILL or power loss) still rolled back the whole batch; #3351 above adds durable proof.
- **Fix: malformed legacy finding lines no longer invalidate synthesis, and exact
  locus-free duplicates collapse (#2992).** Legacy `location.line` now crosses
  the schema repair boundary as `line_start`: numeric spellings are coerced,
  while strings, non-integral floats and negative values lose only that field
  with a disclosure. The otherwise-sound finding and run survive. Two
  locus-free findings with identical normalized public content now produce one
  finding instead of one duplicate-id schema error; distinct locus-free claims
  remain separate.
- **Fix: a reviewer that omits a CVSS vector it can't justify, as its prompt says to, no longer fails the report's schema (#3162).** An agent-sourced security/redteam CRITICAL/HIGH finding without `cvss` (or with an empty one) is disclosed in the new `meta.cvss_unscored` (finding ids, present only when non-empty) and in a Markdown summary line, instead of counting in `meta.schema_errors`. A malformed `cvss` in a report is still a schema error.
- **Security: every deterministic code group now receives the non-excludable SEC floor (#3338).**
  The floor no longer depends on security vocabulary appearing in filenames:
  file shape alone classifies code, while explicit documentation and known
  asset-only groups remain SEC-free and unknown extensions fail toward review.
  Extensionless docs require an exact conventional basename: ambiguous
  `INSTALL` and prefix-like names such as `security-scan` fail toward review;
  variants such as `license-mit` require a documentation extension or `.txt`.
  This widens the self-scan's signal-floor reach from 14 of 27 groups to 26
  (+12); eight already committed SEC, so the paid matrix moves from 113 to 117
  cells (+4). The same classifier stops an `auth`/`token`-named PNG from being
  re-admitted through the SEC-only `exclude_paths` carve-out.
- **Fix: a planted OCRDb guide path now uses the uniform artifact-write refusal (#3335).**
  A symlink, directory, or other non-regular file at the run's
  `ocrdb-guide.tsv` used to fail during the guide's idempotence pre-read and
  escape as a bare filesystem error. The pre-read now treats any filesystem
  refusal as absent and normalizes the guarded writer's refusal as
  `ArtifactPathError`; a symlink is never followed or removed, and its target
  remains unchanged.
- **OCRDb 0.7 guides and severity ranges now drive review and synthesis (#3330).**
  - A 0.7-shaped bundle keeps each domain guide beside its code menu and writes
    all domain/area/category routing prose once to the run-owned, greppable
    `ocrdb-guide.tsv`. Panels and advisors receive that artifact in their
    confined read scope. The routing prose never replaces a code's criteria,
    and the shipped OCRDb bundle remains pinned to 0.6.0 until the upstream
    release is cut; pre-0.7 runs write no guide and render menus byte-for-byte
    as before.
  - Menus show each code's default, permitted floor/ceiling and citable
    raise/lower conditions. Panel overrides carry the cited rung into the
    advisor prompt, where the advisor checks the condition itself rather than
    accepting free-form justification.
  - Synthesis clamps unsupported raises or lowers to the cited rung (or the
    default), clamps above-ceiling and unmodified below-floor overrides, and
    reverts an agent's undeclared off-default severity. Fixed stderr disclosures
    and `meta.coverage.ocrdb.overrides.{clamped,missing}` count both paths; tool
    severities remain independent. Controlled OCRDb severity-modifier reasons
    are the explicit downward exception. Bundles with no `severity_range`
    retain the prior override behavior.
- **Fix: `scripts/replay_report.py` replays again; a foreign archive now needs `--trust-archive` (#3332).**
  - Since #3271 every replay failed. The scratch root linked `runs/<tag>`, which the artifact confinement refuses. Its symlinked source counted 0 lines, so health came out null, a silent wrong answer. And the run's own stamp never verifies at the scratch root's new path.
  - The scratch root is now built from copies, skipping `.git`; links inside a copied tree stay links. Every stamp in a replay is signed and checked under a throwaway key that lives in the replay's temp dir, so the operator's state dir is never written.
  - Without the flag, replay first runs first contact's own read-only check on `<review-root>` with this machine's key, and replays only a verified run of ours whose manifest is the one being replayed. It refuses anything else, including a missing key or a moved tree, and names the flag. Nothing is created to verify against. Such a replay prints nothing extra and is unmarked, so the WS-0 oracle compares as before.
  - `--trust-archive` replays a foreign archive without that check and without reading any operator key. It says so on stderr and marks the report `meta.unverified_archive: true`, a new schema-declared field absent from every real run's report.
- **Git listing failures no longer disclose a target-authored gitdir on Git 2.56 (#3329).**
  Discovery now classifies a failed `git ls-files` structurally: no `.git` entry on the target's
  resolved ancestor chain is an ordinary non-worktree, while a present entry is a broken
  enclosing worktree whose fallback is disclosed in Panopticon's own fixed words. Git's stderr
  is never repeated for that case, whether it uses 2.55's “not a git repository” wording or
  2.56's “gitfile does not point to a valid repository”, so the path written by the target cannot
  reach the operator's terminal or report metadata.
- **Change: one finding's line span counts at most 50 lines in the health index (#3230).**
  - `weighted_defect` multiplied each finding's severity weight by every line it spanned. So whether a reviewer cited a whole file decided the headline grade. On one commit, a single 7,458-line "monolithic module" MEDIUM was a third of a run's total, and two runs of the same commit graded A (health 90.38) and C (73.25).
  - A finding's span now counts at most `SPAN_CAP` = 50 lines, about one function. A MEDIUM at any span is worth at most ten one-line HIGHs, and a localized multi-line defect still outweighs a one-liner. Owner ruling: the A/B/C bands are kept as set, and recalibrating them is a follow-up.
  - Replaying the two corpus runs' synthesis exactly: health 90.38 A becomes 96.38 A, and 73.25 C becomes 94.76 A.
  - **Every report's health rises.** Span weight was most of every run's footprint. The gate, certification and severity are unchanged; only the health index and the letter it drives move.
  - The report says so about itself: `summary.health.span_cap` is new (schema-optional), `formula` names the cap, and the Markdown and HTML explanations state it. A report written before the cap keeps its numbers and its wording.
- **Vendored OCRDb catalog bumped from 0.5.0 to 0.6.0.**
  - `skill/reference/ocrdb-0.6.0.json` is the shipped v0.6.0 bundle, byte-identical to the release asset. It has 398 codes, 3 more than before: COD-B2F (unguarded web-storage access), COD-F2C (unbounded collection rendered in one pass) and COD-F3E (async action without an in-flight guard), absorbed from the FRN calibration domain.
  - Reports now stamp `meta.ocrdb_version` = 0.6.0, and reviewers' menus offer the new codes. No existing code was renamed or removed.
- **Fix: a full disk or I/O error at run start is a status, not a traceback (#2094).**
  - `driver.run` writes two things into the reviewed tree before any phase: the `runs/latest` link and the clean-tree baseline. It turned a planted-path refusal from either into a status, but an `OSError` (ENOSPC, EIO, a read-only mount) escaped as a Python traceback with no status JSON. Since #1809 the disk state after such a failure was already right; only the operator's diagnostic was wrong.
  - It is now `status: error`, naming which write failed ("capturing the clean-tree baseline" or "creating the run links"), the path, and the system's error text.
  - For the baseline it also says what to do: nothing partial was left and no reviewer has run, so free the space or fix the filesystem and rerun. The rerun captures the baseline again, since a missing baseline is still captured before the first dispatch (#3255).
- **Fix: `--reset` no longer ends as `unsafe reset cleanup` on a directory the tree planted at one of its file names (#2095).**
  - The legacy flat sweep globs `.panopticon/` for the names in `_RESET_GLOBS` (`coverage-*.json`, `tree-baseline.txt*`, ...) and removed each match with `os.remove`. A directory at such a name raised there, after the run folder was already gone, and the run ended with the generic cleanup refusal.
  - A real directory at a reset name is now left alone and named on stderr (`driver: --reset left <path> alone`): every one of those names is a file of ours, so a directory there is the tree's, never ours to delete. The rest of the sweep and the run go on as normal. A link at a reset name is still unlinked, never followed.
  - A planted `.panopticon/tree-baseline.txt/` never meets the next baseline write. The baseline is per-run (`runio._pano` routes it to `runs/<tag>/`), and the run after a reset writes into a fresh run folder.
- **Fix: a `--no-tools` run now discloses scanner output a target planted under `.panopticon/tools/` (#3197).**
  - Such output was already refused by every consumer. It was not disclosed, though: synthesize was never handed the directory on a `--no-tools` run, so `meta.integrity.unbound_tool_outputs` stayed `[]` and the run stayed certified, where the same plant under `--tools` is named and costs certification (#2070).
  - The driver now passes the directory with a new internal `--tools-skipped`, keyed on the run manifest's own `flags.tools`, never the target-writable marker. Synthesize then ingests nothing and lists every present output as unbound, which sinks certification with #2070's message. None of the file's text is published.
  - The missing output receipt on such a run is the operator's choice, not a failed read, so a clean `--no-tools` run keeps its certification, coverage and integrity exactly as before.
  - A run whose scan ran before a mid-run `--no-tools` keeps its own receipt-bound outputs. `tools_done` stops at `ran`, so its marker is never rewritten as a skip.
- **Fix: a batch record's owner check fails closed on a planted pid and on another container's pid namespace (#2065).**
  - **A planted huge pid.** A target-planted `pid` beyond the C int range made `os.kill` raise `OverflowError`, which escaped `owner_state` and ended the loop as `driver loop: OverflowError: ...`. It is now the `unstamped` verdict and the "no owner stamp" refusal, never `dead`, the one verdict recovery acts on.
  - **Another pid namespace.** Containers on `--network host` share the MAC that `machine_id` reads, so each read the other's batch record as same-machine and asked `os.kill` about a pid from another namespace. A pid that happened to be dead here read as a crash, and recovery rolled back a live sibling's batch.
    - On Linux the record now also carries `pidns` (`/proc/self/ns/pid`). One that differs from this process's makes the record foreign.
    - An unreadable namespace omits the field and is never a refusal. A record without the field is judged by hostname and machine id exactly as before.
    - **A restarted container reads its old record as foreign; discard it explicitly with `--discard-batch N`.**
  - **Discard wording.** `--discard-batch` on an unstamped record now names "no usable owner stamp" instead of `pid None on host None`.
  - **`flag_changes`.** A malformed `flag_changes` (a non-list) is replaced rather than turned into its characters or keys, and `tools_downgraded_mid_run` no longer raises on a non-iterable one.
- **Fix: a finding path that only looks like a doc path no longer borrows the doc policy's INFO downgrade (#3207).**
  - The planning-doc policy (#487) downgrades a non-secret finding to INFO when its path matches a doc glob (`docs/*`, `specs/*`, `plans/*`, `--doc-paths`). It matched the SPELLING only, and `norm_path` keeps `..` and a trailing `/` on purpose. So a HIGH at `docs/../src.py` (root-level code), `docs/x.py/` (not a file) or `docs/missing.py` (no file) became INFO, and the gate passed. A committed `docs/link.py -> ../src.py`, or a doc tree that is itself a symlink, borrowed it the same way.
  - The downgrade now also needs the path to name an existing regular file under `--root` (else `--target`, the same root LOC grading uses). The path must be spelled with no `.`, `..` or empty component, and every directory on it is opened with `O_NOFOLLOW` from the root, so it is reached through no symlink. Anything else keeps its severity and is counted in the new `meta.coverage.doc_policy.not_a_doc_file`. The doc policy is an open object, so there is no schema change.
  - Unchanged: the secrets and gitleaks carve-out, the redteam bypass, genuine doc files, and `norm_path`'s identity contract. A standalone `synthesize.py` with neither `--root` nor a `--target` directory downgrades nothing, failing closed.
- **Fix: a private key longer than 16 KiB is no longer stored, reported or published unmasked (#2987).**
  - The PEM rule's body is bounded at 16 KiB (#1639), so a flat pass cannot swallow the fields between two blocks. A body over the bound was not matched at all, header included. A concatenated key block over 16 KiB, with its END present, therefore reached three places verbatim: the stored retained reply (`_safe_reply` drops only a header with no END), every report.json string leaf, and a non-JSON tool capture.
  - `redact()` now finishes the job after its pattern pass. Any surviving private-key header that meets its own END before any other `-----BEGIN` becomes `[REDACTED_PRIVATE_KEY]`. The header and END come from the same fragments as the rule, so the two recognise the same blocks, labels included.
  - The pass is linear (a forward-only END cursor), and an unterminated header is left exactly as before, so a match still never spans two blocks. No schema change, and the committed scanner goldens are byte-identical.
- **Fix: a session dispatch no longer runs unenforced, write-capable reviewers over the Bash gap without an acknowledgement (#3226).**
  - On Claude and Kimi, a PROVEN `artifact_write_guard` covers the write tools only. A headless loop closes the Bash path on every launch (Claude's `--tools`/`--disallowedTools`, Kimi's `tools.disabled`). A session dispatch does not: an entry with no registered shell goes to a default subagent, and its Bash reaches neither guard hook. Nothing refused that, and nothing recorded it.
  - A session dispatch (`driver loop --mode session`, or a plain `driver run`) over `hosts.write_boundary_gaps` now refuses, unless tool policy is PROVEN. The refusal names three remedies: `driver setup`, the headless loop, or `--allow-unenforced`. The flag writes `unenforced-ack.json` with `write_guard_covers_bash: false` and the named gap, at REFUTED or UNKNOWN alike.
  - The predicate is the gap and the dispatch path, not the host, so Kimi session dispatches refuse too. If a session-side Kimi subagent proves unable to reach Bash, the fix is a probe that proves tool policy, not a host exemption.
  - Headless is unchanged. `driver.run` marks each invocation's dispatch in the in-memory manifest, as it already does for `session_dir`. A manifest without the mark reads as a session, and the mark is never written to `run-manifest.json`.
- **Fix: a second headless `driver loop` on the same run no longer re-arms, and then disarms, the live loop's guards (#3227).**
  - The batch record's O_EXCL create is the batch's lock, but it came after `Guards.arm`, the launch backoff and the shape proof. A loop that lost the race had already rebuilt the run folder's settings file and re-installed the same entries' grants. It was then refused, and its exit took those grants down under the loop still running.
  - Headless mode now opens the batch record first, so a refused loop has armed nothing. If arming, the backoff or the proof raises after the open (an interrupt included), the record is closed and the failure reads as before. A process killed in that window leaves a record with no artifacts and a dead owner, and the next loop rolls it back as an ordinary stale batch.
  - The guards now come down before the record is released, on the clean end of a batch and in that failure window, as the interrupt path already did. Released first, the lock let a second loop open in the gap and arm the same ids, only to have them stripped.
  - `Guards.disarm` now drops what it disarms from `armed_entries`. The error-exit teardown no longer takes down ids this loop had already disarmed, which may by then be another loop's.
  - Session mode is unchanged: it arms and prints the batch without opening a record.
- **Fix: `--pr` no longer launches `gh` and the PR fetch's `git` by bare name from the operator's PATH (#3222).**
  - These are the two launches that keep the operator's environment, which the credential helper needs. They were found on the inherited PATH and ran before #3270's PATH check, which applies only once the worktree is acquired. A `.` or `<repo>/bin` entry could run a binary the target planted.
  - Both now go through the new `executable.operator_launch`, which resolves them the way `safe_git` resolves its own git (against the checkout boundary). Relative entries are dropped, and an entry inside the checkout halts with `TargetPathEntry` before anything launches. They launch by absolute path with PATH replaced by the resolved one.
  - Their environment also goes through `sanitize_startup_environment`, the existing policy for trusted CLI launches. It removes loader and interpreter startup hooks (`LD_*`, `DYLD_*`, `PYTHONPATH`, `NODE_OPTIONS`, ...), and `GIT_EXEC_PATH` is removed too: a fetch execs its transport helpers from there, and `-C` does not override it. HOME, `GH_*` and other `GIT_*` variables still arrive, so private-repository auth is unchanged.
- **Fix: a findings link re-pointed after the fan-out snapshot no longer drops out of the integrity check (#3249).**
  - The snapshot records each review cell by its realpath. A link re-pointed afterwards resolved to a key the snapshot never saw, so `verify_out_file_hashes` skipped it and the recorded cell went unverified. `reconcile_findings_files` could not see it either, because it realpaths the plan and the ingested path at the same moment, so both moved together.
  - Every recorded cell must now be re-read. One that no ingested path resolves to is listed in `meta.integrity.content_mismatched_files` under its recorded path, and the run is not certified. No legitimate path removes, renames or rewrites a recorded findings file between the snapshot and synthesize, so a clean run is unchanged. No schema change.
- **Fix: a `--pr` run no longer writes its reports through a `.panopticon` the target committed (#3225).**
  - In `--pr` mode first contact vets the throwaway worktree, never the caller checkout, so the caller's `.panopticon` is whatever the target's default branch committed. A committed `.panopticon -> /elsewhere` link redirected the surfaced `<tag>-report*.json` and `.html` there.
  - The surface now checks the root (`plan_contract.artifact_root`) and then holds it open (`O_DIRECTORY|O_NOFOLLOW`). Every staging write, publish and `report.json` relink is made relative to that directory fd, so a swap of the name after the check cannot move a write out of the tree. A path-based confinement check (`safe_write.confine_artifact_path`) would not catch that swap, because it anchors on the link's own target.
  - A refused root, a source over 16 MiB, a platform without the `*at` calls, or a relink that cannot land is now a failed surface. The worktree is kept and stderr says why, instead of a partial copy or a traceback after the copies.
- **Tests: the kill path's known escape is pinned, and so is what keeps the reviewed tree out of it (#3294).**
  - A descendant that calls `setsid()` or `setpgid()` leaves the process group `procgroup.kill_group` signals, so it outlives a timeout or a Ctrl-C. `test_procgroup.py` now pins that as a strict xfail, so a future sweep has to update the docs it would make wrong.
  - The reviewed tree cannot start such a descendant: no role grants an exec tool, Claude and Kimi deny their shell tools on every launch (the setup scan included), and Codex runs with `shell_tool`, `unified_exec` and `shell_snapshot` off. The new `tests/test_no_exec_grant.py` fails on any change to that, and its message names the sweep designed in #3294 as what has to land with the grant.
  - Today only a vendor CLI's own helper process can escape. `procgroup.kill_group`'s docstring and DEVELOPMENT.md's known-limitations section say so. No runtime behaviour changes.
- **CI: the security gate no longer excuses a HIGH that changed file, and the one-time Semgrep scope rescan is gone (#3273 cut 6).**
  - Withdrawn: #2309's "pre-existing (moved)" category. A head finding the exact baseline match leaves new used to pair with an unspent base copy of the same tool, rule and message at another path, and did not gate. That let a deletion in one file excuse an addition in another, which on a fork PR is a placement the author picks. The identity is path-keyed again, so a relocated HIGH is new.
  - The cost: a verbatim extraction that carries a standing HIGH into another file reds the required `scan`/`fork-scan` check on that PR, as it did for #2305. There is no in-repo way through: `# nosemgrep` is ignored under the `--security redteam` every CI route passes, and the gate does not read Security-tab dismissals. The owner can merge past the red check (branch protection on `main` does not enforce it on admins). The next PR is clean, because the merge's own captures carry the finding at its new path. `DEVELOPMENT.md` says the same.
  - Removed: the #2109 Semgrep scope transition (`tools_manifest.py`'s `semgrep-scope-transition-needed` / `prepare-semgrep-scope-baseline` CLI and the three workflow steps that called it on each route). It rescanned the base commit only when main's artifact predated the `test-paths-v1` marker, and every main capture since b8ddb8e2 carries it. The manifest's `scanner_scope` field and its validation stay.
  - Unchanged: the exact baseline match (#1790), its multiset rule, the five-ancestor walk, and every fail-strict path for an unusable baseline.
- **Changed: a `paused` run no longer prints a composed resume command, and the "uniform instant failure" stop is gone (#3273 cut 10).**
  - The host-outage pause now ends with the way back in words: re-run the same command with the same flags once the host is back, the bounds included (`--max-budget-usd`, `--max-iterations`, `--concurrency`, `--entry-timeout`, `--max-turns`). `runners/resume.py` is deleted. The engine still refuses a resume that changed an anti-drift flag.
  - The second stop rule (#1732: a batch whose first results were one identical sub-2-second entry-class failure) is removed. A broken launch of our own is now stopped by the per-entry cap after three rounds, as before #1732. The host-outage classifier, the trailing-run tally, the budget stop and the launch backoff are unchanged.
  - Tests: the classifier's five test classes are one table of 150 cases, each tagged with the review finding it came from, and none was dropped. The 50 KB backtracking bound stays its own test. About 9 s comes off the suite.
- **Internal: `procgroup` docstrings trimmed (#3273 cut 13).** The own-group check in `_pgid` stays: a reaped pid recycled to one of the driver's own same-group children can reach it while `terminate_children` races `launch`'s reaping thread.
- **Internal: the three guard hooks share one `guard_rules.py` instead of three copies (#3273 cut 11).**
  - The read scope, the binding, the findings component walk, the v2 allowlist and the settings plumbing now live once, in `skill/scripts/guard_rules.py`. `read_guard_hook`, `write_guard_hook` and `kimi_guard_hook` load it by path from their own directory when they run as hooks (`<python> -I <abs path>`). They never use `import scripts.*`, which a foreign `scripts` package in site-packages could answer. Imported under our package, they take the sibling module, so a patch lands where the hook looks.
  - Any failure to load it (a missing file, a raise or a SyntaxError in it, a name it lacks) denies every call the hook guards, exit 0 with the deny JSON. Never a crash, which would fail open.
  - The settings helpers take the hook's script path as a parameter. The Codex broker keeps its 24-line copy of `_under`, `_in_dir_grant` and `SCOPE_KEYS`, now byte-identical and pinned by the same single test as the three hooks' loader stanza.
  - The hooks' docstrings no longer overstate `-I`: it keeps PYTHONPATH, the user site and the script's directory off `sys.path`, not the interpreter's own site-packages.
  - `read_guard_hook.py` goes from 726 to 486 lines and leaves the ceiling list; `write_guard_hook.py` goes from 1184 to 875; `kimi_guard_hook.py` from 571 to 344.
- **CI: the AI-usage inventory leaves the Security tab again.**
  - Since #1335 and #3193, every Semgrep capture carries Panopticon's own run stamps, `panopticon_scanned_files` and `panopticon_size_skipped`. `code_scanning_reports.py` read them as unreviewed metadata and failed closed, so all 270 `detect-generic-ai-*` notes stayed on the Security tab and kept main's alert audit red.
  - Those two keys, in exactly their writers' shapes, are now a reviewed run context. Any other key or shape still keeps the run actionable.
  - On the live captures, 1,544 inventory results now route to the AI inventory; 0 did before.

- **Fix: the fixture runner no longer leaves a container running after a timeout (#3246 S4, #3273).**
  - On a timeout, `subprocess.run` kills the `docker run` client, which cannot forward the kill, so the `--rm` container kept running and was never removed. For `run_tests` that was a 30-minute pytest container with CPU and memory caps.
  - Both `run_fixture_tests.py` launches now name their container. A timeout or an interrupt removes it with `docker rm -f <name>`. A failed removal is reported with that command.
  - Tests: `tests/test_orchestrate_outage.py` stubs the backoff sleep (the schedule is still the shipped one), so it runs in about 10 s instead of 37 s.
- **Internal: `safe_git` stops policing its callers' argv (#3273 cut 17).**
  - Removed: the refusal of redirecting global options (`-C`, `--git-dir`, ...), of a caller `-c` that undoes a pin or re-enables a neutralized driver, of `--ext-diff`/`--textconv`, and `mutate`'s three-shape allowlist. Every caller is our own code and puts a literal subcommand first, so no target-derived token reaches a global-option position.
  - Unchanged: everything that bounds the target's repository, namely the environment scrub, the trusted git outside the checkout, the fsmonitor and hooks pins, driver neutralization with its confirmation re-read, the submodule bounds, `--ignore-submodules=none` on `status`, the shared deadline, and `mutate`'s unskippable preflight.
  - A target file named like a global option (`-C`) after `--` is no longer falsely refused. `safe_git.py` goes from 852 to 745 lines, and its ceiling pin moves down to match.
- **Internal: synthesis drops read-side repairs that first contact made dead weight (#3273 cuts 12 and 16).**
  - The tools manifest's `sanitized`, `network`, `cleanup_failures` and `language_detection_skips` blocks are read as written. Their producers bound each one, and first contact (#3271, #3296) halts on any `.panopticon/` this machine did not create. An honest run's coverage output is byte-identical.
  - `groups.json` is no longer repaired row by row. A file whose shape the report cannot carry (`groups` not a list, a row not `{name, files, parent}` strings, a non-string `mode`, or an unknown `security_mode`) is rejected whole and announced like an unreadable one. This matters only for a hand-named `--groups`: the driver's own file is discovery's.
  - The repairs of target-carried text stay: exclusion globs, the SEC carve-out, Git-driver keys and suppression counts.
- **CI: main is gated and audited nightly, not on every push (#3292, cut 18).**
  - `security.yml` and `codeql.yml` drop their `push` triggers; a merge commit's baseline is its PR's own captures (#3295).
  - New nightly `main-audit` route (06:41 UTC): delta gate against the commit the previous scheduled run scanned, Security tab upload, raw captures, and the zero-alert audit. Its check name is `main-audit`.
  - CodeQL runs nightly at 05:41 UTC, plus on dispatch.
  - A merge between the two nightly runs reds that night's audit (fail-closed); the next night retries.
  - The weekly `strict-full-tree` run is unchanged; its history lookup now selects the previous strict run by run title.
  - Each step selects on one job-level `ROUTE`.

- **CI: a merge commit inherits its PR's scanner captures as the security gate's baseline (#3292).**
  The baseline walk in `security.yml` and `security-fork.yml` falls back, at each main commit with
  no run of its own, to the merged PR's own `security.yml` run. It accepts that run only when it is
  a same-repository `pull_request` run for the merge's second parent and its head tree is the merge
  commit's tree, so the capture is exact. A fork's run is never read. This is the first step toward
  dropping the full rescan on every push to `main`; the push trigger is unchanged in this change.
- **Fix: a large setup proposal wrapped in prose or code fences is read as its OUTER document.**
  `tolerant_json.first_balanced_object` kept at most 256 closed spans in closing order, so a reply
  nesting more than that (a monorepo proposal: one object per group, layer and profile) lost the
  outermost object, and ingest refused the proposal ("'groups' must be a non-empty list") after
  a paid setup dispatch. Seen twice on langfuse in the 2026-10-24 calibration batch. A closing span
  now supersedes the inner spans it encloses.
- **Operator-visible: hand-run `synthesize.py` and `discovery.py` make first contact's `.panopticon/` half (#3273 P1).**
  Before they read or write a run artifact, they check H1-H3 and the ownership mark on every tree
  one of their artifact paths lies in (`--groups`, `--run-dir`, `--tools-dir`, `--verdicts-dir`,
  `--diff-hunks`, `--out`, as spelled and as resolved), and `synthesize.py` checks its cwd too. A
  tracked, planted or foreign `.panopticon/` now exits 2 with the first-contact line instead of
  being read.
  - An absent or empty `.panopticon/` is marked ours only when that invocation writes into it.
    The mark is the one first contact writes, and on a new machine this creates the stamp key.
    So `discovery.py` → `synthesize.py` by hand, and synthesize's two passes, keep working.
  - Findings collected by hand belong outside an unmarked `.panopticon/`.
  - A link planted in `.panopticon/` now halts synthesis at first contact (H3), before the
    writers that refuse it. The halt leaves the link in place for the operator to remove.
  - `run_tools.py` (CI) stays markless. The driver's own steps are unchanged: their tree is
    already ours.
- **Operator-visible: a resumed run no longer trusts two stored files it did not bind (#3280, GHSA-wjpr-jxg9-rmwh's family).**
  - **The readiness tail on `driver setup` / `driver loop --setup` completion.** It is read off
    `setup-report.json` only when those bytes are the ones this setup run recorded (their sha256, in
    the stamped setup manifest). A replaced, deleted or unrecorded report now ends the line with
    "— readiness: not verified for this run; see setup-report.md", never a stored "readiness OK".
  - **The output-schema shape verdict (#1732)** is now a once-per-run stamp in the run's manifest,
    or in setup's own manifest. Every reader decides from the stamp. `host-capabilities.json` only
    displays the verdict, so a replaced one can neither skip the run's one shape proof nor strip
    `--output-schema` from its entries.
- **Operator-visible: first contact replaces the older provenance and symlink checks (#3271 B2).**
  `driver loop` and `driver loop --setup` now make first contact (H1-H3, and on the operator's
  checkout too under `--pr`) before they read the run's host off the manifest, read the outgoing
  dispatch request, or recover a crash record. A planted or tracked `.panopticon/` halts the loop
  there, before any runner is built.
  - The "ignoring foreign run-manifest.json / setup-manifest.json" stderr lines are gone. Such a
    manifest halts at first contact (H1 or H2) instead of being discarded and rebuilt.
  - **Contract change:** a directory symlink planted at the active run folder (`runs/<tag>`),
    `tools/` or `verdicts/` used to be unlinked by `--reset` cleanup while the run went on. It
    now halts the run (H3). `--reset` moves the whole `.panopticon/` aside, and the link's
    referent is never read or deleted.
  - When trusted git cannot be launched for first contact's tracked-path check, the run now halts
    with one H5 line rather than raising.
  - Standalone `run_tools.py` (CI runs it directly) does not make first contact. It keeps its
    read-only check that `.panopticon` is a real in-tree directory, and writes no stamp key and no
    mark. (Standalone `discovery.py` and `synthesize.py` make the `.panopticon/` half since #3273.)
  - `driver readiness` keeps its own foreign-manifest check, since it writes nothing.
- **Operator-visible: a manifest first contact cannot read whole halts the run (#3271 F0).**
  A `run-manifest.json` or `setup-manifest.json` that is present but oversize (over 1 MiB),
  not a regular file (a FIFO no longer hangs the run), unreadable, not valid JSON, nested past
  the JSON depth bound, or not a JSON object now halts with H2 (`--reset` discards it). Before
  this, such a file could pass first contact as "no manifest". Only an absent manifest means
  "no manifest". Every reader of the two manifests (first contact, the driver's own loaders,
  and `collect_usage`) now shares one bounded reader and one cap, so the manifest first
  contact verifies is the one a resume acts on.
- **Operator-visible: hard links are a first-contact halt, not a per-read rule (#3271 B1).**
  The read guards (Claude, Kimi) and the Codex read broker no longer refuse a multiply-linked file
  inside a directory grant, and `driver setup` no longer walks the tree for them or prints the
  "re-clone without hard links" line: a file hard-linked out of the tree halts the run at first
  contact (H4), and `driver setup` now runs that walk on every invocation. So:
  - an in-tree pair (a `cp -al` fixture, a pnpm store) reads like any file, Codex included;
  - the Codex `[skipped ...]` search note is gone;
  - a directory grant never covers its own `.git` store. Every reader refuses a path under
    `<grant>/.git`, and a `Glob` pattern naming `.git` is denied. `.github/` and `.gitignore` still read;
  - the Codex read-scope probe makes two reads instead of three, and Claude's `read-guard-armed`
    probe drives eighteen payloads instead of seventeen.
- **Tool findings in run artifacts and generated bytecode no longer disappear silently
  (#3269 G4, 5.3).** Findings under top-level `.panopticon/`, `.worktrees/` and `.git/`,
  or under `__pycache__/` / ending in `.pyc` or `.pyo`, remain out of the report body but
  now enter the disclosed suppression channel as `run-artifact` or `generated-bytecode`.
  Their counts and reasons appear in `meta.coverage.tools_suppressed` and both rendered
  reports. Both reasons are disclosed in both modes and gated in neither; under redteam,
  they are also counted in `tools_suppressed_not_gated`. Other suppression reasons retain
  policy C, and explicit operator exclusion globs retain precedence.
- **Artifact writers loudly refuse final symlinks instead of deleting them (#3269 G9, 5.3).**
  The overwrite and append guards no longer unlink and replace a symlink at a `.panopticon`
  artifact path. They leave the link and its referent untouched and return one typed refusal,
  which the driver reports as `status:error`. First contact remains the run-level halt for a
  planted link. Explicit output paths outside `.panopticon` retain their safe replace-without-
  following behavior; intentional artifact removal and the run's owned compatibility links are
  unchanged.
- **bundler-audit never retries without its scanner-owned config (#3269 G6, 5.3).**
  The image-pinned 0.9.3 invocation runs once with the generated empty `--config`. A rejected
  option or scanner failure now remains a coverage failure instead of launching a legacy second
  command that could read the target's `.bundler-audit.yml` ignore list. The legacy text parser
  remains for existing captures; the runner no longer downgrades to an unpinned command shape.
- **The HTML report CSP authorizes only its exact built-in script (#3269 G11, 5.3).**
  `script-src` no longer admits every inline script or same-origin script. Its sole source is a
  SHA-256 hash derived from the exact `_JS` bytes embedded in the self-contained report, so a
  script injected into report content does not share the authorized digest. Editing `_JS`
  automatically updates the policy instead of leaving a copied hash stale.
- **Clean-tree baselines never block while opening a special file (#3269 G10, 5.3).**
  A FIFO, socket or device named by the target's Git status is recorded as non-regular without
  reading it. Regular candidates are opened nonblocking and without following a final symlink,
  then checked again on the descriptor before their streaming digest is read. This also closes
  the race where a regular path becomes a FIFO between classification and open; replacing a
  recorded non-regular leaf with a regular file remains a visible content-type change.
- **Reviewer JSON fallback and findings-file reads are bounded (#3269 G7, 5.3).**
  A miss in the linear tolerant-JSON scanner now refuses the reply instead of replaying it through
  a quadratic greedy regex. Driver completion, resume completion, and canonical synthesis ingestion
  share the existing 16 MiB regular-file boundary, so an oversized reviewer file is never called
  complete or loaded into a report. The G12 count walker now also imports the schema's leaf-field
  vocabulary instead of copying it.
- **EPSS cache hits come only from bounded operator state (#3269 G8, 5.3).**
  The cross-run cache now lives under `PANOPTICON_STATE_DIR` (by default
  `~/.local/state/panopticon`) instead of the reviewed tree's cwd-relative `.panopticon/`, so a
  committed cache cannot plant a score in a report. Cache reads are regular-file-only, no-follow,
  capped at 4 MiB and 10,000 rows, depth checked, and accepted only when every row has the exact
  writer shape, matching canonical CVE, FIRST.org source, and finite score and percentile in
  `[0, 1]`. An invalid cache is a miss; live lookup remains best-effort.
- **Committed group matrices have count bounds, not only a byte bound (#3269 G12, 5.3).**
  The committed reader now reuses the setup proposal's 500-group and 1,000-entry limits instead of
  relying on the byte cap alone. Both mapping and legacy-list groups are bounded, one parent cannot
  hide more than 500 subgroups, and leaf, subgroup, and `exclude_paths` glob lists are checked. An
  over-count document is refused whole at the read boundary; counts exactly at either limit remain
  accepted.
- **Dependency coverage is now a visible, certifying receipt (#3269 SCA, 5.3).**
  `meta.coverage.dependency_audit` records which dependency ecosystems were applicable and which
  dedicated SCA adapters were selected and produced output. If a dependency surface exists but no
  dedicated adapter produces output, coverage is NOT CERTIFIED, a would-be PASS is INCONCLUSIVE,
  and both rendered reports say “no SCA tool produced output on an applicable tree”. An empty
  generic Trivy SARIF earns no SCA credit.
  - osv-scanner applicability now matches the automatic parsers in the pinned v1.8.2 binary and
    the npm, PyPI, Go, RubyGems, crates.io and Maven databases baked into the tools image.
    `pyproject.toml` is covered by pip-audit when online; without that output it is not audited and
    the receipt is NOT CERTIFIED. `Cargo.toml` and `go.sum` alone are not audited and are NOT
    CERTIFIED (their `Cargo.lock` and `go.mod` counterparts select the offline scanners).
    `build.gradle` requires resolved JVM artifacts for dependency-check; without them it is not
    audited and is NOT CERTIFIED. `npm-shrinkwrap.json`, also absent from v1.8.2's parser table, is
    covered by npm-audit when online and otherwise is not audited and NOT CERTIFIED.

- **Operator-visible: first contact halts on a `.panopticon/` this machine did not start (#3271).**
  `driver run` and `driver setup` now assess the target once, before any phase writes, and halt
  with one fixed line on: a `.panopticon/` tracked in git; a `.panopticon/` holding anything but
  no `owner.json` carrying this machine's run stamp (planted, copied from another checkout, or
  left by a run from before this change); a symlink under it other than the run's own
  `runs/latest` and `report.json` links; or a file hard-linked to something outside the target
  (a git work tree's own `.git/` is not counted). The stamp is an HMAC keyed by 32 random bytes under
  `$PANOPTICON_STATE_DIR` (default `~/.local/state/panopticon`, 0700/0600), so a target cannot mint
  one. **Upgrading:** a checkout with a `.panopticon/` from an earlier version halts once; move it
  aside (`mv .panopticon .panopticon.old`) or pass `--reset`, which moves it aside for you and
  starts fresh. A tracked `.panopticon/` is never moved; remove it from the index. Starting over an
  earlier run by another host on the same machine is disclosed (`meta.prior_run`), not halted on.
  The published report now spells the operator's home as `~` in `meta.apps[].path`.
- **Operator-visible: a PATH entry inside the target now halts the run (#3270, owner ruling D2).**
  An entry inside the reviewed tree -- or one whose program is a symlink into it -- used to be
  skipped silently. It is hostility or a badly broken machine, and most often the operator
  activated the target's own virtualenv or the target's direnv `.envrc` ran. The run now stops at
  first contact with one line naming the entry and the fix: "PATH entry <entry> is inside the
  target; remove it (deactivate the target's virtualenv or direnv) and re-run". Empty and relative
  entries are still ignored.
- **The tools image is named by its id, and the scan runs by that id (#3270).** `run_tools` resolves
  the `panopticon-tools` tag to the image ID (`docker image inspect`'s `.Id`, which every local
  image has, offline included) and dispatches every container by it, so a tag moved mid-run cannot
  swap the image. `tools-manifest.json` and the report's `meta.tools.image` record the id, any
  registry digests (informational; a local build has none) and `adapter_code`, one sha256 over the
  checkout's `skill/scripts` that every dispatch mounts over the image's baked copy. An image whose
  id cannot be read halts the run; no docker or no image is still the disclosed skip.
- **Every external app a run launches is named (#3270).** The host CLI (claude, codex or kimi) and
  docker are recorded with their path, version (`--version`) and sha256 -- in
  `host-capabilities.json`, `tools-manifest.json` and the report's `meta.apps` -- and each gets one
  line on both views. The host probes now launch through the hardened launcher (trusted PATH,
  own session, group kill, bounded capture) instead of a bare `subprocess.run`.
- **roslyn-secguard is opt-in, off by default (#3265, owner ruling 2026-10-23).** It is the only
  adapter that executes the target's own code (its MSBuild/analyzer build), so a hostile repository
  got code execution inside the tools container. It now runs only with the operator flag
  `--allow-target-build` on `driver run`/`loop` (carried to `run_tools` off the run manifest, and
  into a resume). A target's `panopticon.yml` cannot set it: the key is operator-only and refused.
  Without the flag a C# target is still covered by Semgrep, and the report says once, in
  `meta.coverage.target_build_not_run` and on both views: "roslyn-secguard not run: it executes the
  target's build; pass --allow-target-build to enable." Off by default never counts as a coverage
  loss. The containment armor stays for the opt-in path.
- **roslyn-secguard names the projects its one build does not reach (#3248).** It analyses one
  solution or project. The `.csproj` files that solution does not reference -- found by the same
  pruned walk, never read off the solution's text -- are now listed in the coverage manifest's
  `sanitized` block and on the coverage line ("N projects not analysed"), not only on stderr.
- **Language-keyed scanners no longer disappear silently behind the selection prune (#3247,
  5.3).** Automatic language detection still keeps #1138's vendored/generated/sample-directory
  prune, so a stray foreign-language file does not select a scanner that can produce no useful
  output. It now observes that reviewable surface in the same walk and records bounded
  `meta.coverage.language_detection_skips` rows when a language exists only there, naming the
  scanner not selected and the fixed reason. The terminal and HTML reports render the disclosure
  on one coverage line. Explicit `--languages` remains authoritative and omits this automatic
  measurement; dot directories and dependency/cache trees remain noise. The disclosure changes
  neither automatically selected tools nor certification.

- **`--online` pip-audit no longer builds a target-named source distribution (#3223, 5.3).**
  pip-audit resolves the generated requirements with pip in a temporary venv, and for a name
  published only as an sdist pip ran that package's `setup.py` / PEP 517 hook inside the online
  container. The launch now sets `PIP_ONLY_BINARY=:all:` (measured: pip-audit's inner pip reads
  it) and drops any inherited `PIP_NO_BINARY`. Cost: one name with no wheel fails pip's whole
  resolution, so pip-audit audits nothing for that target. That is still fail-closed, and the
  tool is now recorded `failed` with one fixed reason (no package name from the target);
  osv-scanner still covers the requirements. The `egress.py` disclosure of the Docker-gateway
  route now says it relies on this.

- **A host CLI that launches while a batch is being interrupted is ended (#3250, 5.3).**
  `terminate_children` copied the child registry and then replaced it with no lock, so a
  registration landing between the two went onto a list nobody read again; and a worker whose
  `Popen` returned after the terminate registered into the fresh list. Either way that child
  outlived the guard files. The registry now has one re-entrant lock (kimi's SIGTERM stripper
  terminates from a signal handler on the main thread, which also launches) and a closed flag:
  `terminate_children` closes it, and a later registration ends the child through
  `procgroup.kill_group` and fails the launch the normal way.

- **A host CLI's output is bounded (#3246, 5.3).** Every family launches through
  `HostRunner.launch`, which used `communicate()`: both streams kept in full, with no byte cap, up
  to eight launches at once. Codex `exec --json` and Kimi `stream-json` echo tool results, so a
  hostile target could steer a reviewer into printing whole files. The launch now reads both pipes
  through the scanner runner's own bounded pumps (`tools/base.read_capped`, lifted out of
  `run_tool`, and `drain_stderr_async`): stdout up to 50 MiB, stderr's last 1 MiB. A CLI that
  prints past the stdout cap is stopped (its whole process group) and its reply refused as a
  launch failure, never parsed from a prefix. Timeouts behave as before. Known cost: the ledger's
  stderr excerpt is the HEAD of what is kept, so for a CLI that prints over 1 MiB to stderr it now
  starts mid-stream. Also: `semgrep_targets.oversized` iterates each directory lazily under its
  entry cap.

- **A code group with no security review cell is now named (#3245, 5.3).** SEC reaches a group from
  its committed `panels:`, the filename-keyed SEC floor, or the scout, so a config that never lists
  SEC plus a scout steered off it left a group of ordinary-named web handlers with no SEC cell, and
  only `coverage-<group>.json` said so. `meta.integrity.sec_less_groups` now names every group whose
  plan has no SEC cell and whose files have code (or whose file list is unknown), and both the
  terminal summary (`**Note:**`) and the HTML report print it, on certified runs too. It is a
  disclosure, not a gate: SEC was never those groups' floor, so certification is unchanged. The
  floor itself is unchanged: a content signal (framework imports, route decorators) was declined as
  a heuristic catalogue a hostile target dodges by renaming an import, and SEC on every code group
  (+13 cells on this repository's 27-group plan) is left as a cost ruling.

- **SpotBugs skips empty bytecode roots and discloses no-scan outcomes (#3252, 5.3).**
  The first existing `target/classes` or `build/classes` directory used to win even when empty,
  letting an empty Maven directory hide populated Gradle output. SpotBugs now receives every
  candidate containing a `.class` file at any depth, which its XML records under
  `Project/Jar`. With no populated candidate, automatic selection says `none scanned` and an
  explicit invocation exits non-zero instead of silently scanning nothing.

- **A deleted or gutted tree baseline no longer reads as a clean tree (#3255, 5.3).** Three ways to
  get "clean" from a baseline that measured nothing are closed. (1) `driver run` captures the
  baseline at the start of every invocation, so one deleted mid-run was re-captured by the next
  invocation with the reviewer's writes in it, as clean; it is now re-captured only until the run's
  first dispatch is recorded. (2) A missing baseline at validate read as a non-git target; on a git
  target it now reports the clean-tree check NOT MEASURED. (3) A v2 baseline without an `entries`
  object skipped the content-digest pass; it now reads as CORRUPT. All three fail validate closed,
  the way every other unmeasured baseline state already does, and name `--reset` as the remedy. No
  new manifest field: the dispatch signal is the existing #1727 request record.

- **One reviewer can no longer corroborate itself (#3254, 5.3).** A finding kept the `panel` its
  reviewer wrote, so one cell could label two adjacent findings with different panels and both came
  out `corroborated`: that evidence status with no advisor, at triage priority 0, spending the
  `--max-verify` budget on them. An agent finding's panel now comes from its review cell, the
  `findings-<group>-<domain>.json` name the controller chose; the reviewer's own `panel` value is
  not read, and the finding's `domain` is not used either, because filing across domains is
  allowed. A file whose name names no cell is one source, panel `code`. Findings from two
  different cells, or a tool and a reviewer, at one spot corroborate as before. Consequences: a
  cross-domain finding is shown under its writer's panel; the cvss/exploit rule for agent security
  HIGHs follows the cell; agent findings no longer carry the `redteam` panel. A finding whose
  reviewer-chosen panel differed from its cell's changes identity once across this upgrade: its
  `fingerprint`, which reconciliation groups runs by, includes the panel, and so does the coarse
  cross-run key of a finding with no OCRDb code.

- **A refusal note the target planted no longer reaches the setup retry (#3253, 5.3).** A refused
  reply is kept under `rejected/`, and the entry's next prompt quoted that record's reason as the
  controller's own words. Under `--setup` the run folder is the flat `.panopticon/` and the entry id
  is the fixed `setup-scan`, so a target that committed `.panopticon/rejected/setup-scan-1.json`
  spoke in the controller's voice on the first setup dispatch. The record now carries the run's
  `run_id`, both writers stamp it (the loop and `driver persist`), and the retry quotes a record
  only when that id is this request's: a planted record, one from an earlier run, or one written
  before this change gets no note. The reason itself is quoted as a JSON string, one line, because
  it can still echo a hostile reply.

- **Codex advisor instructions match the advisor verdict envelope (#3221, 5.3).** The shared
  Codex charter told every role to include `_panopticon`, but `panopticon-advisor` serves both
  single-finding and tool-finding checks whose seven-field schema forbids that extra property. In
  the owner's arm64 Ubuntu confirmation run, 211 of 588 first replies paid for this contradiction.
  The advisor shell no longer requests the stamp; domain-panel and domain-advisor shells still do,
  and the host profiles were re-emitted. An isolated replay of the 133 macOS entries that had
  previously failed for `_panopticon` accepted all 133 on their first pass, with zero rejected
  replies and zero returned stamps. All three production receipt schemas remain outside Codex's
  strict generation subset; the exact blockers and compatible provider-schema directions are
  recorded in the host-capabilities guide and follow-up #3241.

## 5.2.1 — Security patch

Fixes [GHSA-wjpr-jxg9-rmwh](https://github.com/panopticon-scanner/panopticon/security/advisories/GHSA-wjpr-jxg9-rmwh)
(high). Affects 5.1.0 through 5.2.0. Upgrade before running headless setup or review
on a tree you do not trust.

- **Headless guard settings are built fresh, not merged from disk.** A headless run's
  `host-settings.json` (setup's in `.panopticon/`, a review's in `runs/<tag>/`) now
  holds only the read and write guards' own entries, exactly as their installers write
  them, so nothing else a file on disk held reaches the host CLI's `--settings`. A
  session's `.claude/settings.local.json` is the operator's and is still merged.
- **`driver setup --reset` clears setup's `host-settings.json`.**

## 5.2.0 — Host expansion and hardening

The release where Panopticon runs on more than one host, and each host's
safety claims are proven by probe rather than declared. 653 pull requests,
1,223 issues.

- **Three first-class hosts:** Claude, Codex and Kimi each ship a family runner, and
  their capabilities come from a verified registry: a probe either PROVES a claim or the
  run says it does not hold (#1344). Gemini stays registered but not selectable (#1621);
  `--host generic` remains the unenforced, acknowledgement-gated fallback.
- **The orchestrator is on rails:** `driver loop` runs every step in order, headless or
  in session, so no step depends on the operator remembering it (#1615).
- **Read and write guards:** each headless entry reads only its own bounded scope (#3219),
  a review cell can write only its own out_file, proven by a real-CLI write canary (#3218),
  and a guard hook denies a payload too deep to parse instead of crashing open (#3186).
- **Grouping becomes a designed engine** (#1505), configured by a root `panopticon.yml`
  with a settings ratchet, and requests carry integrity checks end to end.
- **An all-exhausted run no longer reports success** (#3220): it exits non-zero with null
  grade and health instead of health 100, risk LOW, grade S.
- **Self-scan remediation through run 14**, then a red-team corpus of six runs on three
  platforms and two hosts plus two confirmation reruns. Every HIGH was fixed before the
  cut or verified below HIGH on the tagged commit.

The review-quality theme (tool-aware review, roster R2, economics, health-grade tuning,
multi-seat) moved to 5.3.

### 5.2 Claude first-class host (#1344, family PR)

The Claude family's first-class-host PR under `docs/FAMILY-PR-GUARDRAILS.md`:
Claude already shipped its runner, probes, emit branch, registry row and both
guards, so this PR is the evidence a real `driver loop` gives, plus what that
evidence exposed.

- **Codex readers bind one bounded scope document per entry (#3219, 5.2 blocker).**
  Whole-repository tool verification put every entry's grants into one shared file; at 584 entries
  it crossed the broker's 1 MiB input limit, so every advisor was blind and most returned noisy
  NEEDS_MORE_INFO verdicts. Headless launches now bind `read-scope/<entry-id>.json`, containing
  only that entry's normalized grants, while the shared hook registry remains available for
  session enforcement. The Codex runner validates the binding before launch, and the required MCP
  broker exits on a startup binding error, so a missing, malformed, or oversized binding is a
  retried and ledgered entry failure rather than a verdict. A 600-entry regression keeps the
  deliberately oversized shared registry while successfully loading all 600 isolated readers.

- **Codex shape proof distinguishes stderr from a structured error event (#2940).**
  A Codex launch rejected before JSONL could copy bare stderr into `host_error`, making the
  output-schema probe report `proven` without evidence that Codex accepted the argv. The result
  now records that provenance: a fast stderr-only failure refutes the shape and a slower one is
  unmeasured. A slow failure with neither stderr nor any JSONL event is likewise unmeasured, while
  ok launches, reply envelopes, and structured JSONL error events remain proven. Outage
  classification and other host families are unchanged, and disclosure names the actual
  stderr-only observation.

- **The NVD cache sync verifies the DependencyCheck zip fail-closed (#3224).** The keyed sync
  step in `nvd-cache.yml` ran without `set -e`, so a failed download or a `sha256sum -c`
  mismatch did not stop it, and the unverified zip ran with `NVD_API_KEY` in its environment. The
  step now runs under `set -euo pipefail`; the sync's own exit status is still captured as before.
  A test runs the step's real script against stub tools.

- **An empty review round stops and says so (#3220).** A run whose every review cell was
  exhausted ended `complete` with exit 0, and its report read health 100, risk LOW, grade S over
  zero review findings. A batch whose every self-writing entry was denied its own `out_file` was
  dispatched three times over (the 5.2 redteam amd64 run: about $14 on two identical rounds), because
  nothing read `denials`. Now such a batch stops after that attempt with an `error`. On Claude only:
  Codex's denial rows are read-broker failures and Kimi reports none, so the rule cannot fire there.
  A `complete` with every review cell exhausted carries `review_axis_empty: true` and exits 1.
  Partial exhaustion is unchanged. When no review cell answered, the report's `health.score`,
  `overall_grade` and `provisional_grade` are null; `risk_level` is the worst gate-eligible finding
  (a lower bound), or null when there is none; `coverage_note` leads with "no review cell answered".
  The gate is untouched: with `--fail-on` the missing floor cells still read INCONCLUSIVE. A write
  guard the #3218 canary left UNKNOWN because it measured nothing now asks for a re-run before
  `--allow-unenforced`.
- **Enforced Claude reviewers can write their own findings file (#3218, 5.2 blocker).** `claude -p`
  auto-denies a Write nothing approved, and the enforced launch kept only the operator's user scope
  (`--setting-sources user`), so on a box whose user settings grant no Write every enforced review
  cell was denied its own `out_file` (a 5.2 redteam run: 498/498 rows, no review at all). The
  enforced argv now carries one `--allowedTools=Edit(//<absolute out_file>)` token naming exactly
  that file. Measured on Claude Code 2.1.305 with no permissions in user scope: the create is
  allowed and a peer path stays denied; `Write(...)` grants nothing. The write guard still denies
  first. An `out_file` path holding `* ? [ ] { }` or a backslash is refused before launch, because
  the rule reads those as a pattern (an unescaped `*` granted a peer) and the escape cannot express
  `?` or a backslash. The unenforced argv is unchanged. `artifact_write_guard` on a headless Claude
  run now also takes one real `claude -p` canary launch (about $0.0005 on haiku), so a CLI that denies
  every granted Write no longer proves it. The canary is REFUTED only on evidence (a denial row naming
  its own file, or a peer written); a launch that measured nothing is retried once, then UNKNOWN.

- **Semgrep 1.181.0 (supersedes #3216).** The tools image ships semgrep 1.181.0, re-resolved
  the #3214 way; its declared requirements are 1.179.0's, unchanged. Also filelock 4.2.0 and
  pydantic-settings 2.16.0. tomli stays on 2.4.x (`tomli~=2.4.0`), and Dependabot no longer offers
  its minor or major updates. Measured with 1.181.0 on the pinned rules corpus: the corpus
  validates, and the timeout (#2957), size-skip (#3193) and scanned-file (#3194) readings are
  unchanged.

- **Semgrep 1.180.0 and a coherent Python closure (supersedes #3063, #3172, #3189, #3213).** The tools
  image ships semgrep 1.180.0 (was 1.179.0); its declared requirements are 1.179.0's, unchanged. The
  closure was re-resolved as a whole (`uv pip compile`, Python 3.12, both linux targets, the
  7-day cooldown): bracex 3.1, filelock 4.1.1, jsonpickle 4.1.3, pbr 7.1.3, platformdirs 4.13.0,
  pycparser 3.11, pydantic 2.14.1 with its exact partner pydantic-core 2.50.1, rpds-py 2026.9.1
  (also in the gate's closure), starlette 1.8.0 and zipp 4.1.1, plus certifi 2026.10.19 (a
  Dependabot security update, exempt from the cooldown); the fixtures image takes
  iniconfig 2.3.1, and the ruff floor is 0.17.0. Not taken, because semgrep 1.180.0 still
  requires the old line: mcp 1.30.0 (`mcp==1.29.0`) and tomli 2.5.0 (`tomli~=2.4.0`). Measured
  with 1.180.0 on the pinned rules corpus: the corpus validates, and the timeout (#2957) and
  size-skip (#3193) disclosures and #3194's scanned-file count read as they did under 1.179.0.

- **An absent severity fails closed too (#3210).** A reviewer finding with no `severity` (the
  key missing or null) used to read as INFO, so verify never engaged it and the gate PASSED,
  measured through the real driver at `--fail-on high` and `critical`. It is now read as CRITICAL,
  as #2990 reads an unknown spelling, and listed in `meta.integrity.unknown_severity_findings`.
  Its `severity_as_written` is null (the schema now allows it), so "none written" stays distinct
  from a spelling, and a new stderr line counts the two kinds apart. Tool findings are unchanged:
  both tool builders always set a severity.

- **An unknown severity fails closed, and a bad verdict entry is counted (#2990).** A finding
  whose severity is not one of CRITICAL, HIGH, MEDIUM, LOW or INFO (in any case) used to read as
  INFO. INFO is not owed a verdict, so on main a reviewer's `SEVERE` finding was never verified and
  the gate PASSED, measured through the real driver at `--fail-on high`. It now reads as CRITICAL,
  the one reading that fails closed at every `--fail-on`: verify engages it and the advisor's
  answer decides. The value as written stays on the finding as `severity_as_written` (inert,
  bounded), and the new non-gating `meta.integrity.unknown_severity_findings` lists those findings'
  ids, on the terminal summary and in the HTML report. A finding with no severity at all is
  covered by #3210 (next entry).
  Contract change: `meta.coverage.verdicts.unloadable` now counts verdict files or ENTRIES. A
  bundle entry that is not an object, names no known verdict, or echoes no `finding_id` used to be
  skipped and named nowhere; it is now counted per entry with a fixed reason (its values are never
  echoed), and the stderr line names files and entries apart. A non-zero count already makes a PASS
  INCONCLUSIVE, so such a bundle no longer certifies. Its finding stays unverified, as before.

- **Literal backslashes no longer select another tree's policy (#2988).** Finding paths and
  diff-map keys now treat only `/` as a separator. A HIGH finding on a root-level POSIX file
  named `docs\x.py` keeps its severity and fails a HIGH gate, instead of borrowing `docs/*`'s
  INFO downgrade. Literal backslashes also stay distinct in finding identities and clustering.
  Contract change: the old raw-backslash/slash alias is retired. Current Linux-image producers
  emit slash-separated repository paths; any producer with a different separator convention
  must convert at its own boundary before publishing a finding. Existing `./` prefix and
  in-repository absolute-path handling remain supported.

- **JWT redaction stays linear on repeated opening prefixes (#2986).** The JWT rule
  restarted at every embedded `eyJ` in a delimiter-free run and rescanned the remaining
  suffix, making a crafted 4 MiB refused reply take quadratic time before persistence.
  The rule now visits each maximal dot-separated base64url chain once and masks its
  legacy leftmost token in a linear segment walk. Text glued before the token is kept,
  while every token shape the old rule masked stays masked. A 256 KiB equal-size timing
  ratio pins both standalone and glued prefix runs, and the 4 MiB allowance is unchanged.
- **A failed synthesis stays pending on resume (#2930).** The driver records a pending attempt
  before launching synthesis and clears it only after an accepted result and a usable report.
  Invalid artifacts, scope refusals beside an old report, and interrupted children therefore
  retry on resume instead of silently skipping to complete. Reports remain available for diagnosis;
  a successful retry clears the marker, and a fresh run uses its own run folder.
  Compatibility: a run started before this version is not covered; an unmarked old report on
  first entry is also outside this guarantee.

- **A finding no longer borrows another claim's verdict (#3202).** When dedupe kept a survivor with no
  verdict of its own, #1476's id aliases let it take the verdict of a claim dedupe had dropped.
  Measured by id on main: an unanswered CRITICAL beside a REJECTED HIGH at one locus was published
  as rejected and the gate PASSED, where the CRITICAL alone is INCONCLUSIVE. The same happened for
  #1476's own pinned pair (an agent HIGH and a tool MEDIUM), for two equal-severity twins, and with
  NEEDS_MORE_INFO. The borrowed verdict was also counted as matched, which hid the survivor from
  `unanswered`.
  - **Contract change: #1476's alias binding is withdrawn; #2991's restore covers its
    CONFIRMED-loss case.** `evidence.match_verdict_by_id` binds a finding's own id only. The
    `_merged_ids` carrier (`record_merged_id`, `merged_ids`, the report strip) is retired. Nothing
    outside binding read it: a grep of code, tests and fixtures found only binding, #2991's alias
    cleanup and the tests pinning them. A collapsed member is still kept, as #2991's `_absorbed`.
  - An unanswered survivor is now unverified (or `tool_reported` where a tool reinforced it), and
    counted in `unanswered`. The gate is INCONCLUSIVE when the survivor is owed a verdict, and FAIL
    under `--gate-unverified`. A survivor's own verdict binds as before.
  - The verify queue's fingerprint path (`evidence.match_verdict`) never read aliases, so it is
    unchanged.
  Pins: `tests/synth/test_report_evidence.py::TestAClaimsVerdictIsItsOwn` covers the four cases,
  `unanswered`, and a survivor's own verdict. `tests/test_verdict_binding.py` is rewritten to the
  new contract and keeps #1476's concern: a collapsed CONFIRMED is still reported confirmed,
  through the restore. `tests/test_driver.py` runs the real driver with an advisor that answers the
  HIGH and leaves the CRITICAL unanswered: on main the report PASSES, now it is INCONCLUSIVE.
- **A confirmed finding is no longer absorbed by a decoy at the same locus (#2991).** Dedupe keeps
  the most severe finding at a file, line and category, and runs before any verdict is bound. A
  REJECTED CRITICAL "decoy" beside an honest CONFIRMED HIGH therefore survived, bound its own
  REJECTED, and took the HIGH out of the report: the gate PASSED where the HIGH alone FAILs.
  - Measured on main through the report builder, by fingerprint and by the driver's per-cell id
    bundles. A NEEDS_MORE_INFO or unverified CRITICAL absorbed the CONFIRMED HIGH the same way, and
    so did a tool's REJECTED CRITICAL beside an agent's HIGH (that pair collapses across
    categories). By id, an unverified CRITICAL survivor instead took the HIGH's CONFIRMED through
    its #1476 alias and was published as a confirmed CRITICAL.
  - Dedupe now keeps each dropped member on its survivor; what survives, and the pass-1 queue,
    are unchanged. After the queue is built, a dropped member whose OWN verdict (its own id or
    queue id, never an alias) is CONFIRMED is restored as its own finding and queued. That happens
    unless the survivor's own verdict is CONFIRMED too. The restored member's ids leave the
    survivor's aliases, so its CONFIRMED no longer stands in for a different claim.
  - Unchanged: two REJECTEDs collapse as before, and a CONFIRMED survivor still absorbs. A stale
    (other-run) or misrouted CONFIRMED restores nothing.
  Pins: `tests/synth/test_report_evidence.py::TestAConfirmedFindingIsNotAbsorbed` covers both
  binding paths and both orders, the NEEDS_MORE_INFO, unverified and tool-decoy variants, the
  unchanged collapses, stale and misrouted verdicts, and the carrier never reaching the report.
  `tests/test_driver.py` runs the real driver: per-cell verify lands both verdicts by the ids the
  driver assigned. On main the report PASSES with no findings; now it FAILS on the HIGH.
- **Semgrep's scanned-file count is read from what its real argv prints (#3194).** #1335 reads
  Semgrep's closing "Ran N rules on M files" line from stderr, so that a run that scanned nothing
  gets the `noscan` disposition instead of coverage credit. The adapter passed `--quiet`, which
  removes that line, so the reader never matched in production and `noscan` could never fire. The
  tests stayed green only because they fed the line in directly.
  - Measured with the pinned Semgrep 1.179.0 and the adapter's argv: under `--quiet` the line is
    missing on every target. Without it, the line is stderr's last (681 files on this repository;
    0 on an empty, an all-excluded, or an over-limit-only tree), in about 3 to 5 KB of stderr.
    That is well inside the capture's retained 1 MB tail.
  - The argv drops `--quiet`. The reader now takes the LAST line that starts with the summary, so
    target-authored text earlier on stderr, such as a file name in an error message, cannot stand
    in for the count.
  - Probed alongside, as asked: no other capture signal is parsed from stderr. At the time of this
    fix, bundler-audit's `Unknown switches` compatibility fallback read stderr; #3269 G6 later
    removes that fallback entirely.
  Pins: `tests/test_tool_capture.py` holds that the argv carries no `--quiet` and that the closing
  line wins. `tests/tools/test_legacy_sarif_integration.py` runs the real argv in the tools image,
  where the count is the number of files scanned and a real zero-file run reaches `noscan`.
- **A file over Semgrep's size limit is disclosed, not silently skipped (#3193).** Semgrep skips every
  regular file over 1,000,000 bytes and leaves no trace in its SARIF, so a target could hide a payload
  from every Semgrep rule simply by making its file large.
  - Measured with the pinned Semgrep, the vendored rules and the adapter's argv: the size check
    applies to any kind of file, binary included. It applies after the argv's `--exclude` patterns,
    and a symlink is never selected.
  - The host now lists those files when the capture lands (`scripts/semgrep_targets.py`) and stamps
    the capture with them. The walk never follows a symlink. It drops a path only for one of the
    argv's own exclude patterns, in a form whose result was compared row by row with Semgrep's own
    target listing; any other form keeps the file listed.
  - Each file lands in the semgrep `file_coverage` as `size_skipped`, so it reaches
    `meta.coverage.tools_file_partial` and coverage is not certified. A capture with no listing,
    a malformed listing, or a walk cut short counts as partial too.
  - The argv now states `--max-target-bytes=1000000`, Semgrep's default.
  - This repository excludes `.test_durations` (pytest-split timing data, 1.3 MB). It was the only
    file Semgrep skipped in the self-scan.
  Pins (`tests/test_semgrep_targets.py`): the matcher against the measured table, row for row; an
  unmeasured pattern form leaves its file listed; the symlink, exact-limit, awkward-name and bound
  cases; and a file over 1 MB with a canary goes through the stamp, ingest and report and is listed,
  with certification withheld.
- **Fixed-name staging writes refuse planted FIFOs and hard links (#2093).** The generic
  `.panopticon` writer opened `<path>.tmp` with `O_TRUNC` but not `O_EXCL`, as did the manifest,
  X0X and tree-baseline paths through that same primitive. A hard link at any of those names
  was therefore truncated along with its victim; FIFO opens were only bounded by the later
  nonblocking artifact fix. One shared staging opener now creates with
  `O_CREAT|O_EXCL|O_NOFOLLOW|O_NONBLOCK`, reusing a leftover only when `lstat` proves it is a
  singly-linked regular file. The four writers use that opener, and reject symlinks, special
  files and multiply-linked files before writing. Pins in `tests/test_artifact_write_symlinks.py`
  put a FIFO and hard link at every fixed staging name, enforce a deadline and preserve the
  victim; `tests/test_safe_write.py` pins the exact flags and `tests/test_run_manifest.py` pins
  safe stale-file reuse and the stronger internal-symlink refusal.
- **A file Semgrep gives up on is disclosed, not silently dropped (#2957).** Semgrep stops running a
  rule on a file after 5 seconds, and it abandons the file once 3 rules have timed out on it. Either
  way that file's findings were missing, Semgrep still exited 0, and nothing in the report said so.
  - Measured on an idle machine with the pinned Semgrep and the vendored rules, using the adapter's
    command line: a target file holding one long string expression was abandoned on every run at
    400 KB. Every finding in it was lost, including the rule meant to flag `eval`.
  - Ingest now reads Semgrep's `Timeout` notifications from the SARIF, where the file is named only
    in the message text. Each timed-out file is listed in the adapter's `file_coverage` as
    `rule_timeout` or `timeout_abandoned`, with its count. That lands in the existing
    `meta.coverage.tools_file_partial`, so coverage is not certified and the coverage note names
    semgrep. Findings and the gate are unchanged.
  - A timeout whose file cannot be read off the message is still partial, counted as unlocated,
    and its text is never published. Semgrep's other notifications, such as `Missing plugin`, are
    not coverage gaps.
  - The limits are now stated on the argv at Semgrep's own values, `--timeout=5` and
    `--timeout-threshold=3`, and the guide says what each one does. They are not raised: with both
    off, a 900 KB file ran past 400 seconds, beyond the adapter's 300-second cap, which would lose
    the whole Semgrep run.
  - Not covered here: files over Semgrep's 1 MB limit are skipped with no SARIF trace (#3193).
  Pins (`tests/tools/test_legacy_sarif.py`): the real notification texts go through ingest into a
  report, which shows the gap, withholds certification, and keeps the same gate. A run with only
  `Missing plugin` notes stays complete. Unreadable notes count as partial and unlocated. The
  argv pins the two limits.
- **Review scope labels are complete and explicit (#2088).** Inventory mode `changed` now
  publishes `review_type: changes`, and mode `pr` publishes `pr`. Missing, unsupported or
  repaired-away modes halt synthesis with a named reason before writing a report. Standalone
  synthesis must declare its scope with `--repo` or `--changes`, or supply a groups inventory
  with a known mode; the two explicit scope flags are mutually exclusive.

- **A verify return that never answers is dispatched at most three times (#3185).** Verify charged
  an attempt only to a labeled bundle that answered nothing. A return that never loaded (nested past
  the depth bound, not JSON, or never written) re-dispatched its cell on every resume, so the run
  never ended: 44 dispatches over 25 resumes, still at the verify checkpoint.
  - Every verify dispatch is now charged when it is sent, the first one included, for primary and
    backup cells and for the tool round (key `tool/<queue_id>`). The cap is verify's own
    `_MAX_VERIFY_ATTEMPTS`, 3. A cell at its cap counts as done, and the run completes.
  - The labeled bundle that answers nothing is charged at dispatch too, so it now gets 3 dispatches
    instead of 4.
  - Nothing new is added to the report. The cell shows up in the existing keys:
    `meta.coverage.verdicts.unanswered`, `verify_matrix.unverified_engaged` and, for the tool
    round, `tool_axis.unanswered`. Coverage is not certified.
  - A paused verify checkpoint gives its charge back, as review's does.
  - Behaviour change: a verify entry that is refused or fails every time now ends the phase
    `complete` and uncertified at this cap, before the orchestrate loop's per-entry error cap is
    reached. The loop-cap tests lift the phase cap so they still test their own mechanism.
  Pins: the driver end to end, per return shape (`tests/test_driver.py`): exactly 3 dispatches per
  cell, then complete with the cell disclosed. The tool round, a backup cell, the pause refund, and
  charging from the first dispatch (`tests/test_driver_tool_verify.py`, `tests/phases/test_verify.py`,
  `tests/test_driver_verify.py`).
- **Tool output is bound to the scan invocation that wrote it (#2070).**
  `tools-manifest.json` now records the exact canonical capture basenames beside its run id. The
  tools marker, review prompt map, verification queue, synthesis, and security gate all filter
  through that receipt before the directory cap is counted; direct ingestion without a receipt
  remains compatible. Stale, unselected, alternate-suffix, or otherwise unreceipted captures are
  never parsed. Reports disclose them as certification-sinking
  `meta.integrity.unbound_tool_outputs`; a missing or foreign driver receipt also fails closed, and
  an unbound baseline makes the security gate fall back to strict gating.
- **A guard hook denies a payload too deep to parse instead of crashing open (#3186).** The read,
  write and kimi guard hooks parsed their stdin OUTSIDE their fail-closed envelope and caught
  `ValueError` only. A deeply nested payload raised `RecursionError`: a traceback and exit 1, which
  Claude Code and Kimi both treat as NON-blocking, so the tool call went ahead unguarded.
  - Measured: N=1,000 on 3.11 and N=100,000 on 3.14.
  - `RecursionError` and `MemoryError` at the parse now DENY on each hook's own channel, the deny
    JSON with rc 0, as their crash envelopes already do. The reason is named: "<read|write|kimi>
    guard: payload too deep to adjudicate (<error>)". Exit 2 was ruled out because it is fail-open
    on Kimi.
  - The tolerated malformed-JSON path is unchanged, and so is an ordinary payload. Where the
    interpreter parses the payload (N=1,000 on 3.12+), it is adjudicated like any other.
  - Whether a host passes a model-chosen nested value through to the hook was not measured.
  Pins: one per hook (`tests/test_{read,write,kimi}_guard_hook.py`): a `json.load` raising
  RecursionError or MemoryError gets the named deny; real payloads at N=1,000 and 100,000 never crash,
  getting either the deny or an ordinary adjudication where the interpreter parses them (the
  overflowing depth depends on the platform's C stack: 100,000 parses on x64 3.14).
- **A value nested past the interpreter's stack no longer ends a run in a traceback (#2959).**
  A finding or a verdict can carry one through the schema: a finding is an open object, and a
  verdict's `citations` is open. At 1,000 levels and past, the run died with `RecursionError`, status
  1 and no report.
  - Where it died: the driver's review and verify done checks (`runio._load_json`), synthesize's
    `redact_tree` and `group_runner.entry_is_done`. `persist.write_reply` RAISED out of both of its
    callers instead of refusing.
  - Onset by interpreter: 900 levels on 3.11, 1,000 on 3.12+, the codec alone at 20,000 on
    3.12/3.13 and at 100,000 on 3.14.
  - The fix is one primitive, `tolerant_json.depth_checked`, with `MAX_JSON_DEPTH = 64`; the deepest
    document this tree carries nests 13. It is an iterative scan run BEFORE every decode of an agent's
    or a scanner's document. Past the bound it raises the `JSONDecodeError` each reader already treats
    as malformed, so no new key is added. The scan is linear: a LONE quote, a string that never closes,
    ends it, so a truncated reply full of escaped quotes no longer rescans to the end at each one
    (review round 1: 64 KB took 5.8 s, quadratic).
  - What that does to each case:
    - a self-written cell is re-dispatched to its cap, then listed in
      `meta.integrity.malformed_findings_files`, and the run is not certified;
    - a reply is refused and retained, its reason naming the bound;
    - a scanner capture is `failed: unparseable: nested deeper than 64 levels`, and the other tools
      keep their findings;
    - the tolerant reader no longer digs a shallow inner object out of a too-deep reply, while #2531's
      prose braces before a real bundle still give it up.
  Pins (RED on main):
  - `tests/test_json_depth.py`: the bound, strings and escapes, one row per decoder at 65 and 100,000
    levels, and linear growth on an unterminated string of escaped quotes (str and bytes);
  - `tests/phases/test_persist.py`, `tests/test_ingest_tools.py` and `tests/test_tools_manifest.py`;
  - `tests/test_driver.py`: a self-written findings file reaches a report, and a verdict bundle is an
    ordinary checkpoint; its uncapped re-dispatch is #3185.
- **A target holding a file or directory whose name is not UTF-8 gets a report that says so
  (#2962).** On Linux such a name is legal, and the first run died on `UnicodeDecodeError` with
  no report: `safe_git` launched git in text mode, which decodes strict UTF-8, and its preflight
  `ls-files --stage` (under `status`, from `run_manifest`, discovery and `diff_map`) printed the
  name.
  - Both text launches now decode with `errors="surrogateescape"`, as `os.fsdecode` decodes a
    name, so `os.fsencode` returns the exact bytes and `_encoded` already round-trips them.
  - Behind the crash, #2964's key never saw such a name. `synth/artifacts.read_json` spells every
    lone surrogate (#2951) before `unreadable_name_files` read `groups.json`, so `caf<0xff>.py`
    arrived as the carryable `cafU+DCFF.py`, and the run was certified though no prompt could
    name the file.
  - `plan.load_groups_json` now reads once through the same capped regular-file read with
    `spell=False`, and hands the unspelled cell lists to that one check. Every other reader
    keeps the spelled document.
  - This closes #3183's surrogate path end to end.
  Pins: `tests/test_safe_git.py` (an index path with byte 0xff, on the unguarded and the guarded
  launch, on every platform); `tests/test_lone_surrogates.py` (the real synthesize child lists a
  lone-surrogate file and withholds certification, while its spelled twin is listed nowhere; a
  group NAME stays byte-for-byte its twin); `tests/test_driver.py` (a full run to `complete` that
  lists both names and is not certified, while a file literally named `okU+DCFF.py` stays out;
  Linux only, since macOS refuses the name).
- **A file named with a character the prompt escapes no longer goes unreviewed in silence
  (#2964).** A reviewer is handed only its prompt, which spells a TAB, a bidi control or a lone
  surrogate in a path inertly (`runio._prompt_safe`), and that spelling names no file on disk.
  Nothing compared the files a reviewer opened with the files it was given.
  - `meta.integrity.unreadable_name_files` now lists, in that inert spelling, every file in the
    run's own `groups.json` cell lists whose prompt spelling is not its name. It is read in
    `synth/integrity.py` through `scripts.inert.inert_spelling`, pinned equal to `_prompt_safe`.
  - It is a sinking `IntegrityKey`, "NAMES THE PROMPT CANNOT CARRY", so the run is not certified
    and the summary and HTML name the files.
  - The prompt is unchanged.
  Pins: `tests/synth/test_report_coverage.py`, covering a TAB, U+202E and a lone surrogate, plus
  the well-named control.
- **A finding's title is redacted before it is cut (#2971).** `normalize_finding` bounded the
  title (`inert_text`, 2,000 characters) and cut `short_title` (100) from the RAW title, and
  `redact_tree` ran later. A credential across either cut was left as a prefix no pattern
  recognises, and was published in `report.json` (`findings[].short_title`, `title`) and in the
  X0X (`candidates[].summary` and `proposed_name`). The title now goes through
  `redact.redact_diagnostic` first, the tree's redact-then-bound helper, so every bounded form is
  cut from redacted text; an unterminated private-key header discards its tail. Pins
  (`tests/synth/test_findings.py::TestATitleIsRedactedBeforeItIsCut`, fake tokens built at run
  time) cover a key across each cut, a PEM block whose END is past the cut, an unterminated header
  and the X0X candidate.
- **Workflow guard: in this repo's own lint, a step a download reaches reads UNVERIFIED outside the
  understood subset (#3141).** The guard runs only as this repo's CI lint over its ten workflows
  (`tests/test_workflow_pins.py`), never on a target, so the owner scoped #3141's fail-closed rule
  to a minimal self-lint. `scripts/workflow_subset.py` holds a small understood subset derived from
  what those workflows run where a download reaches -- the step that fetches and every step after it
  in its job, today five steps (`docker-build-pr.yml`'s hadolint steps, `nvd-cache.yml`'s sync and
  image steps): sixteen commands and the one path the NVD sync runs from its checked archive,
  wrappers such as `sudo` and `timeout` taken off; `if` and `case` with their arms and `{ }` groups;
  assignments, pipes, lists, and command substitutions held to the same rule.
  `fully_read(statements, script)` names the first construct outside it, with its line found in the
  step's text: a private-use character anywhere in the step first, then another command (a command
  word built from an expansion or a substitution among them), another keyword (a loop, `!`), a
  function definition, a process substitution. `job_defects(steps, subset=True)`, which the fleet
  lint alone calls, adds `step not fully read: <construct> at line N; review by hand` for each such
  step no finding names: a step the guard reports keeps its REPORT alone, and every other caller
  reads as before. `EXEMPT_UNVERIFIED` (workflow, step, reason) in `tests/test_workflow_pins.py`
  excuses such a step and is held to `EXEMPT_FETCHES`'s checks (no stale entry, no privileged
  workflow); it is empty, and the fleet passes. Pins: `tests/test_workflow_subset.py` (in-subset
  CLEAN, each construct UNVERIFIED at its line, the private-use check first, a REPORT kept alone, a
  download reaching forward only, the gate off elsewhere, one linear pass) and
  `TestEveryStepADownloadReachesIsFullyRead` (the lint reads the fleet through the subset; the
  exemption checks). Sizes: `scripts/workflow_guard.py` 677, `scripts/workflow_subset.py` 87.
- **`driver setup` reads a setup proposal only as the return of its own scan dispatch (#2130).** An
  untracked `.panopticon/setup-proposal.json`, and on a non-git target any proposal, was read as
  this run's scan result. A target could ship one and have its own grouping ingested.
  - A proposal now satisfies `scan_done` only when setup's sha-bound dispatch request
    (`requests.load_bound_request`, #1727) carries this run's id and names that path as its
    setup-scan `out_file`.
  - `scan_execute` clears the path before it writes that request, so what is there afterwards came
    after this run's dispatch.
  - Otherwise the proposal is ignored with the `driver setup --reset` remedy, and the scan runs.
  Pins: `tests/phases/test_setup.py::TestSetupDonePredicatesBindToThisRun` (git and non-git
  targets). Five `TestDriverSetup` tests that played the host's return without a dispatch now use
  the registered-machine fixture, so their first invocation really dispatches.
- **Skipped coverage artifacts prevent certification (#2080).** Unreadable, malformed,
  oversized, non-object and group-less coverage files are disclosed in
  `meta.integrity.coverage_files_skipped` and make an otherwise passing gate INCONCLUSIVE,
  including when valid coverage files remain. Rejected scout domains are capped at 32 entries
  of 120 characters with an explicit truncation marker, keeping coverage records readable.

- **An unenforced claude launch is checked for its tool controls before it starts (#2061).**
  `--tools=` and `--disallowedTools=` remove tools rather than deny calls, so neither ever shows
  in `permission_denials`. A run whose argv lost or altered either token would ledger exactly like
  one that kept it. Both are now `probes/common.CONTROLS` rows (`--flag=` prefix form, pinned
  live in `tests/probes/test_discovery_surface.py`). `runners/claude.unenforced_argv_problem`
  checks every unenforced argv against them, each token present once with exactly the derived
  value. `run_entry` refuses a failing argv before launch. Pins:
  `tests/runners/test_claude.py::TestAnUnenforcedArgvWithoutItsToolControlsNeverLaunches`.
- **The driver binds `out-file-hashes.json` to the exact bytes it wrote (#2115).** A writer in
  the run folder could replace the snapshot with hashes of substituted findings; because the
  snapshot's manifest stamp recorded only its cell count, synthesis verified the forged findings
  against the forged baseline and certified the run. A snapshot planted before the
  review-to-verify boundary was cheaper still: the idempotent writer left it in place and never
  stamped it. `group_runner.snapshot_out_files` now serializes canonical, newline-free JSON and
  returns its sha256 with the per-cell hashes; `run_manifest.claim_artifact` stamps evidence
  derived from that writer result only after the file lands. The synthesis child receives the
  stamped digest and publishes sinking `content_snapshot_mismatched` when a plan-owed run's
  present snapshot differs or has no driver-written digest, so both substitution forms make the
  gate INCONCLUSIVE and coverage uncertified. The shared integrity registry carries that reason
  through `integrity_ok`, terminal and HTML output, and the report schema. The artifact helpers
  moved mechanically from the 700-line `phases/requests.py` into `phases/run_artifacts.py`, with
  their old names re-exported. Pins: exact serialized-byte digest and post-write stamp; CLI/plan
  threading; honest, deleted, unreadable, legacy/manual, forged-replacement, and pre-planted
  snapshots; the live review-to-verify-to-synthesis rows; schema, key order, gate, and both human
  renderers.

- **The unenforced claude launch holds the role templates' tool grant as an allow-list (#2060).**
  The `--model` and model-less launches carried only a deny-list, which cannot close a tool name it
  has never heard of that the operator allowed at user scope. MEASURED on claude 2.1.304 with the
  run's own argv: eleven such names were live (CronCreate, CronDelete, CronList, RemoteTrigger,
  ScheduleWakeup, PushNotification, DesignSync, ListAgents, ReportFindings, ToolSearch, Edit).
  Changes:
  - The unenforced argv now carries `--tools=Glob,Grep,Read,Write` as one token. It is derived from
    the templates (`dispatch.allowed_tool_union`, which Kimi's deny-list now reads too) and leaves
    exactly those four tools; the `--settings` guard still fires.
  - The deny-list stays as belt and braces.
  - `prepare` refuses a run whose CLI does not offer `--tools`, rather than launch unconfined.
  - `--restricted` was measured for the record. It removes only CronCreate and RemoteTrigger, so it
    is not adopted.
- **The verify advisors are handed each claim's title bounded and inert (#2074).** A title is
  reviewer- or tool-authored text about the target, yet it reached both advisor prompts whole and
  raw while the description was capped. `runio.capped_title` now renders control characters inert
  (`_prompt_safe`) and cuts the title at 200 characters with a marked cut. It is used by
  `verify._render_findings` and by the tool-advisor claim (`verify_tools._tool_verify_entry`).
  Pins: `tests/phases/test_verify_backpressure.py::TestClaimTitleIsBounded` (a 20 kB title holding
  `\x1b[2K`, through both renderers).
- **Scanners no longer take their config from the scan root they review (#2055).** Three scanners
  read files the reviewed repository commits, so it could narrow or silence them. Measured on the
  pinned tools:
  (1) npm audit ran with `--prefix <target>` and read its `.npmrc`, so `omit=dev` dropped the whole
  dev tree (npm 10.9.9: a dev-only minimist gave two advisories, and none with that file). It now
  audits a scratch project staged with `package.json` and the lockfiles only.
  (2) osv-scanner's walk honoured the target's `.gitignore` in a git checkout (1.8.2: a committed,
  gitignored `requirements.txt` beside a second manifest gave 4 advisories instead of 10). It now
  runs with `--no-ignore`.
  (3) dependency-check's bundle-audit and go-mod analyzers ran bundle-audit and go inside the
  target, where those tools read its `.bundler-audit.yml` and `go.work`. Both analyzers are now off
  (`--disableBundleAudit`, `--disableGolangMod`); the bundler_audit adapter and osv-scanner audit
  those manifests.
  Already closed on `main` and pinned:
  - semgrep's `.semgrepignore` and `.gitignore` (#2462);
  - osv-scanner's `osv-scanner.toml` (#1839);
  - brakeman's `config/brakeman.yml` and `config/brakeman.ignore`: owned `--config-file` and
    `--ignore-config`, and brakeman 8.0.6 reads only the first config file it finds;
  - eslint's argued exception.
- **A finding names a substitution run as a standard-input runner `$(...)`, never the reader's
  marker (#3156).** `workflow_uses.use`'s standard-input branch named the runner by
  `os.path.basename(argv[0])`; for a command substitution as the command word (`$(echo sh)`, its
  backquoted form or `"$(command -v sh)"` handed the download as `3<> tool <&3` or `3< tool <&3`:
  std.tsv `own:AV011`, `own:AV013`, `own:AV015`, `owntw:AV011`, `owntw:AV013`, `owntw:AV015`) that
  word is the reader's marker, `@@shell-<hex>-N@@`, whose hex each parse mints afresh: no two runs
  printed the reason alike, and the main pass and the guard's second walk gave the one finding two
  texts, so the job held it twice. The branch renders the token with `shell_reader.readable` before
  taking its basename, so the reason reads "running it under `$(...)` from standard input", and a
  nonce duplicate collapses: each of the six rows reports one finding where it reported two, in
  every setting and layout. No reading moves. On `main` 117b11d4 the std rows (31,046 rows, 714,930
  cells) print 300 marker lines, the six rows by 25 cells by two; with this line on 117b11d4 the
  whole mkkit assembly (88,902 rows, 2,139,850 cells) prints none. Pins:
  `tests/test_workflow_reason_markers.py` (the six rows in five settings, two fresh interpreters
  byte for byte, a runner the step names as the control).

- **Workflow reader keeps the reader's attributes on a word it weighs (#3164).** Since #3153 a
  printer's word whose value fetches gets its `weighed` text on a fresh token in three places: a
  forked child's printer, a test's, and rule 6's take-back (`_as_weighed`). That fresh token
  dropped every attribute the reader had set on the word as written (`double`, `kept`,
  `live_dollar`, `exact_dollar` on a `"$X"`), so a later reader branching on one would read the
  weighed word as unquoted. `workflow_annotate._rebuilt` now makes annotate's tokens: a `weighed`
  one keeps every attribute and reads as written. A `spelled` one stays the bare token it always
  was: it is read as its value, and `main`'s answers rest on that bare token, so it stays as
  `main` has it. Pins: `TestAWeighedWordReadsAsWritten` (each of the three places against the
  word a fresh parse writes, the spelled word, and `_rebuilt`'s own two: a word the reader left a
  plain string, a word's markers). Core sample `core-20261018` (10,000 rows) plus the 4 pins as
  rows, head against `main`: byte-identical (nonce-normalized), 0 REPORT->CLEAN, no main-pass
  movers; 68 core rows go through a weighed rebuild.
- **Workflow trap and option-word matching avoid quadratic backtracking (#2981).** A long
  `rm -r ... !` trap action or `$aaaa...!` option word repeatedly split the same text between
  overlapping regex repetitions. Trap options now use the existing path-word repetition, and
  variable names and parameter sequences are consumed possessively. Both keep the same accepted
  language; serial regression tests check scaling when a failing input doubles.
- **Workflow guard reads a command word it cannot resolve as a possible runner of the fetched file
  that is its first operand (#3143).** `curl -fsSLo t URL` then `$SHELL ./t` ran the download under
  every parent and read CLEAN: `workflow_uses.use` reported a run only where the command word named
  an interpreter, so `$SHELL`, its braced form, `"$SHELL"`, `$RUN` (unset, or set by the runner or
  `env:`), `"$@"`, an expansion in front of `sh` and a modified reference fell through, and `cat t |
  $SHELL` with them -- the #3140 seat's N1 root. `RUN=sh` set in the step resolved through the
  table, a shell's default read as `sh`, a spliced array at its splice, and `$SHELL < t` read the
  value word as a stdin runner already. Now, in the guard's second walk, a command word holding a
  live `$` expansion whose name may end as a shell's does (`_value_command`: the text after its last
  expansion ends a shell's name and holds no `/`) and that the value table gives no value at all
  (`_unvalued`) reports as running the fetched, unchecked file that is its first non-option operand
  ("a command word this guard cannot resolve"), and behind `cat t |`, with nothing but options after
  it, as piping it: the union rule, fail-closed. The main pass stays `main`'s answer word for word,
  and the walk's use follows every one `main` names, so `main`'s finding stands wherever it names
  one -- a body's `$RUN` its call resolves to `sh`, a locale string read bash's way. What stays as
  `main` reads it: a default the reader reads its own way (`${X:-cat} ./t`; `cat t |
  x"${SH:-bash}"`, read as `xbash`), a spliced array, a value in front of a name the reader knows
  (`$S head -n 99 t`), a value after a value, a value the table names (`cmd='$1'` then `"$cmd"`), a
  value handed no fetched file, a name no shell's can be (`$S/x ./t`, `a$ ./t`, `$'bash\ue004'
  ./t`), and a command substitution as the command word (`` `echo sh` ./t ``, `$(which sh) ./t`),
  which the reader lifts before the walk: #3157's limit, named. With a credited check before the use
  the step reads as the gate rows do (CCCRR). The prices, named: a value naming a non-runner or
  nothing -- `$EDITOR ./t`; `${X#y} ./t` with `X` unset; `${A:+echo} t`, an alternate, which reads
  as the bare reference in its place (#3003), and with it a quoted alternate whose value holds a
  blank -- is an over-report, as #3141 would read it UNVERIFIED; `$"sh"` gains a second finding
  beside `main`'s, the walk reading dash's kept `$` as the reference `$sh` (#3048); and in a folded
  job the first fold's held fallback text takes its place over a later fold's main-logic text: fuzz
  `F09407`, whose words that may be nothing are read in halves folds, names its use `${C+true}` in
  the job where `main` named it `bash`. The row reports in every cell as before and every step
  `main` reports still reports; the text changes in all 25 cells (45 findings), and in the 20 of one
  step a line the job also gains a finding for step `s4`. The core differential at this head
  (a757ba32 against `main` 68f11045: the core sample, 10,000 rows, and this issue's 44): 108 rows
  move, 62 with cells from CLEAN to REPORT (1,336 cells) and 48 with a second finding (765 cells;
  #3127's two `p.alt` rows are both), none from REPORT to CLEAN, and the main pass is unchanged on
  every row -- this issue's rows and the core's copies of them, #3140's `$RUN`/`$SHELL` rows,
  seat-hunt13's whose shell is set in a step of its own, seat-hunt16's, seat-hunt18's two quoted
  alternates (the price), #3127's `p.alt` rows and 15 fuzz rows; F09407 is the one text price. Pins:
  `tests/test_workflow_guard_reader_forms.py::TestAValueCommandWordMayRunTheFetchedFile` (thirteen
  rows report in all five settings, six that reported already still do, sixteen controls stay CLEAN,
  the checked row reads CCCRR, `main`'s finding stands, the main pass is unchanged, the predicate,
  and the second walk's lookup sharing `uses()`'s one lazy table, #3145's). Sizes:
  `scripts/workflow_uses.py` 670 (699 on `main`: the command-word block moved whole to
  `scripts/workflow_use_words.py`, 132).

- **Workflow uses shares one value-table walk and one fork index across sibling calls (#3145).** A
  step with `n` function definitions followed by `n` calls rebuilt `static_values` at every call:
  each rebuild walked all earlier calls and `_forked` rescanned every statement through `_openers`.
  Doubling 16 to 32 siblings therefore raised value-walk visits 136 to 528 and opener visits 784
  to 3,104, nearly 4x. The first value lookup still takes the exact fresh path, and `uses` builds no
  `_StaticValues` object before a second lookup can reuse it; only then does it classify the bodies,
  index the child ranges and advance a compatible top-level table through statements not already
  read. `_ForkedIndex` represents the ranges covering a statement and the target's same-child ranges
  as integer bit sets. Reuse requires every step-defined call to leave values unchanged; a body that
  may assign, `eval` or source a file keeps the previous fresh walk, `record_called` budget and
  stand-ins. The pins measure 17 to 33 value visits and 98 to 194 opener visits for 16 to 32
  siblings, while one call among 32 definitions takes zero whole-step `_writes` classifications
  (64 before the lazy boundary). On current `main`, a parsed sibling pass at 80 / 160 / 320 / 640
  took 0.139 / 0.635 / 2.725 / 13.099 CPU seconds; it now takes 0.020 / 0.037 / 0.058 / 0.112.
  Serial n=640 pass/job minima, base to head, are: siblings 23.046/23.945 to 0.332/1.139;
  nested 0.092/1.317 to 0.072/1.215; three-line bodies 0.083/7.373 to 0.078/7.002;
  one called 0.123/0.725 to 0.090/0.570; none called 0.079/0.560 to 0.071/0.479. No
  shape slows; the three-line job remains superlinear in gating (#3128 item 2), outside this pass.
  No readings move: a refreshed 1,340-row mixed-body value/use differential, including every
  statement's table, is byte-identical. Pins: `tests/test_workflow_positional_handoff.py`; sizes:
  `scripts/workflow_uses.py` 699, `scripts/workflow_use_scopes.py` 222.
- **Driver reports measure LOC from the review root, keeping the target name for display
  (#3163).** From 2026-09-24 (#2038) until this fix, synthesis treated the target's display name
  as a filesystem root beneath the reviewed tree, producing zero LOC and a null grade or counting
  a same-named subdirectory instead. The driver now passes the actual review root through
  `--root` for grading; PR worktrees retain the original target name in JSON and HTML.
  Standalone synthesis without `--root` keeps using its `--target` path.
- **Workflow reader reads what #3117 named and `main` reads CLEAN while the payload runs (#3153).**
  Beside `main`'s reading, never instead. (1) A printer of a variable whose value fetches, where a
  forked child inherits the value (a piped brace group, a subshell, a compound body), in a test (`if
  echo "$X" | sh`), on a `then` or `do` line, or with a lifted `$(...)` in it: the value is WEIGHED
  beside the printer's unspelled words, never spelled -- `workflow_annotate._spell` sets it on the
  word as `weighed` (`_Fold.at`'s `forks`; `workflow_values._lifted` writes a lifted substitution as
  `$(...)`, text no one knows) and `workflow_printers._inherited` hands it to the printer's weighing
  in the second walk, so a value that fetches makes that reading LOUD while every other reader reads
  the word as written and the main pass gives `main`'s answer; where rule 6 takes a spelling back
  the value is weighed too (`_as_weighed`), and a weighed word is no mark (it vetoes nothing, and a
  step no mark stands in still weighs). In a forked child the fold holds the values from before the
  fork and the child's own assignments unsure, so a name the child assigns holds two candidates and
  none is taken -- pinned against `static_values` over 406 steps, 400 of them seeded random. (2) A
  compound header's own test command writes to the pipe too (`if echo P; then :; fi | sh` runs P):
  read as a pipeline of the compound (`workflow_groups._Header`, asked for by `group_reading` alone)
  beside the body's reading (`_beside`), unless it is a test that writes nothing (`_SILENT_TESTS`),
  a no-op of the body passed over in that reading only (`_noop`). (3) #3095's pairing reaches the
  closer through pass-through stages (`} | cat | sh`): the carried finding alone, as for a brace
  group. (4) A piped call whose definition lies past `_CALL_REACH` reads LOUD (`_past`'s stand-in),
  as main read it CLEAN while the body ran. (5) `_GROUP_LINES` counts parsed statements, not lines
  (documented in the code). Prices, named: a header test that writes nothing but is no known silent
  one (`grep -q`) reads LOUD, as #3026 reads a group holding a statement no printer's; a clean call,
  or any one-word program, piped to a shell past the reach reads LOUD; a weighed value behind a
  stage that rewrites it reads as its literal twin does (LOUD where the text fetches); the pairing
  through pass-through stages drops the duplicate `main` gave (2 findings to 1). Limits that stay,
  CLEAN on `main` and here: a printer in a loop body (an earlier pass may have changed the value),
  in a step that defines a function (rule 7), or inside a command substitution's script (no table
  reaches it), and a header's output inside a substitution's script or a written file. Differential
  against `main` 117b11d4, pinned nonce, five postures: #3153's 1,215 rows (26 families x 46 and 19
  controls and prices; truth under the eight parents: 888 run, `main` misses 809, this reading 102
  -- the three limits) and the #3117 and #3142 rows (4,419): 0 REPORT->CLEAN, every new family
  reading as its literal twin variant by variant; the full review kit as assembled before these rows
  joined it (`kit-adds/mkkit.py`, 86,382 rows): 0 REPORT->CLEAN, no verdict moved and no finding of
  `main`'s lost. Kit rows added (`kit-adds/3153-*-rows.tsv`): typed 1,067, nested 34, forged 24,
  planted 968, typed-closer 132, and #3153's own 1,215 with the #3117 kit's 644 and 1,114. Pins:
  `tests/test_workflow_printers.py` (`TestTheLimitsOf3117AreRead`; the four #3117 limit rows leave
  `LIMITS`). Sizes: `_literal`, its name patterns and the names bash sets moved from
  `scripts/workflow_annotate.py` (691) to `scripts/workflow_values.py` (580), imported back under
  each name's own; `scripts/workflow_printers.py` 691, `scripts/workflow_groups.py` 401,
  `scripts/workflow_forms.py` 461.
- **Large written shell programs stay linear through workflow job analysis (#3128, items 1, 3 and
  4).** A quoted 1 MiB heredoc written to a file and then run still grew superlinearly after
  #3105: `workflow_forms.flattened` and the guard walk copied the growing statement prefix once a
  stage, and the written-file binding wrapped an already-spelled output in one synthetic `printf`
  whose megabyte argument the shell reader parsed before it parsed the file itself. The program
  readers now receive a `StatementFront` view, readable in either direction, only where a pipeline
  can consume it, and an exact sequence of written-file printers whose output contains no `$`
  carries its `SpelledOutput` to `substituted`, `unsubstituted` and `fed`. Dollar-bearing
  output keeps the old synthetic-`printf` parse, including its existing cost, because its dynamic
  argument produces an observable fail-closed reading. The round-two seat measured the 1 MiB job at
  51 s here against 362 s on main when the output contains no `$`; the retained dollar-bearing path
  costs 241 s at 1 MiB and remains superlinear as on main. The round-two full kit was byte-identical
  over 86,765 rows after nonce normalization. A size-scaled structural pin forbids re-entering the
  printer parser, so the proof does not depend on a machine-speed budget. #3105's read pin uses
  300 -> 1,200 program forms so its old quadratic tree fails with margin; and a committed corpus
  compares all 13 analysis-aware helper answers with and without a shared statement analysis over
  both parsed and handed-program statement lists.
- **Function-body gates index their calls and closing runs once per statement list (#3128, item
  2).** `_gating_function_call` and `_piped_function_end` each scanned the suffix after a function
  body, once per body, to find a redefinition, a call, or a shell-posture change; `_stops_step`
  likewise walked the remaining `}` / `)` run once per statement. The shared function index now
  records definitions, direct calls, posture barriers, and the structural group around each call;
  those two proofs visit only events for the function they are answering. A separate lightweight
  closing index records each closer run and memoizes its first detached or uncredited-pipeline
  boundary for the caller's pipefail posture. The all-on/all-off posture vectors are shared, a
  recursive wrapper call carries one backtracked name set, and the existing later-command index
  answers whether a wrapper returns its call's status. The index also records the legacy net group
  depth and the depth of the nearest piped frame, so an unmatched closer handed in by a child shell
  stops the lookup at the same fail-closed boundary instead of reaching an outer pipeline. One
  production caller deliberately retains the `analysis=None` scan: `swallowed` asks about a
  zero-based `stmts[index:]` carrier slice that excludes enclosing context and cannot reuse the
  full-list analysis. A structural pin counts both formerly
  repeated predicates as definitions double, independently of machine speed; the sampled helper
  corpus still compares every indexed answer, including the reported call chain, with the legacy
  path. A committed deterministic 153-program sample separately compares 4,465 indexed group
  answers and 4,465 `_piped_function_end` answers with the legacy scans over source and handed
  statements, including the review seat's exact 22 `div*` / `hp*` rows and three generated movers.
  A direct recheck of the seat's 3,000 generated rows compares another 113,229 group answers and
  113,229 function-end answers with zero mismatches.
  On the forge, serial process CPU at 160, 320 and 640 definitions was
  0.160/0.331/0.731 s for nested bodies, 0.161/0.335/0.737 s for one-line nested bodies,
  0.250/0.497/0.989 s with one function called, 0.239/0.478/0.951 s with none called, and
  0.281/0.560/1.117 s for three-line bodies. The sibling-call shape remains superlinear at
  2.184/7.915/30.002 s in the separate `workflow_uses` pass (#3145): its profile spends 6.07 of
  7.09 s there at 160 definitions, while indexed function gating takes 0.06 of 1.98 s for 640
  nested bodies. The original 86,382-row corpus has no answer differences after normalizing six
  rows that carry per-process parse nonces, and the separately deduplicated 2,520-row addition is
  raw byte-identical.
- **Workflow reader follows a group piped to a shell through what #3026 passed over (#3117).** #3026
  read `{ P; } | sh` and `( P; ) | sh` back from the closer to the opener, one level; the #3111
  seat's rows and the kit's twins ran the download under every parent and read CLEAN: a nested group
  (`{ { P; }; } | sh`), a keyword compound's body (`if`, `while`, `until`, `for`, `case`, piped at
  `fi`, `done` or `esac`), a step-defined function's body at its piped call (`f | sh`, in every form
  of header and body), a compound inside a string a shell is handed (`eval`, `sh -c`), a group as a
  substitution's script (`sh <({ P; })`, `x=$({ P; } | sh)`), `source /dev/stdin` and `. /dev/stdin`
  fed by a group, and a group piped on through a pass-through stage (`{ P; } | cat | sh`).
  `workflow_printers._walk` now reads back through the structure a stage carries (`_structure`:
  braces, subshells, headers and their closers), each body statement's pipeline once its opening
  words are dropped (`_stripped`: `{`, `then`, `do`, `else`, `time`, a case arm, a function header),
  a nested group's body kept where its closer hands the stdout on (`| cat` passes, `| tr` stands in
  LOUD, `> f` drops it), every branch of an `if` or `case` (fail-closed), a loop body's `break` or
  `continue` as writing nothing, and a function's body from the closer of the definition last met
  before the call (`_function_body`). BESIDE `main`'s reading, never instead: every finding `main`
  gives stands (pinned per shape and posture). Statements read into place from a string now carry
  their script's `key` (`Inlined.key`, granted), so the walk inside a string never meets the program
  the group's own text hands on -- read into place before the closer's statement under the same
  region -- and a body statement inside an `if` within the string is kept; and #3095's pairing
  reaches a `fi`, `done` or `esac` closer (granted), so a carried printer in a compound body gives
  the one carried finding, as in a brace group. Bounded, fail-closed: a group of more than 64
  statements (`_GROUP_LINES`) is read LOUD as "a group of more statements than this guard follows",
  never read, never CLEAN; a function body whose closer lies further back is the same; a piped call
  looks for its definition 256 statements back (`_CALL_REACH`), beyond which the word reads as
  `main` reads it; the stand-in word the walk leaves past the bound is told by its type
  (`_PastGroup`), never by its text, so a step typing that text reads as any other word reads (round
  1). A `{ }` or `( )` group is read as `main` reads one, wherever it stands: braces and subshells
  its only structure and every statement a pipeline (`strict`), since the reader hands a keyword a
  step types as a quoted word back as the keyword's text, and a walk reading such a group by its
  keywords lost `main`'s findings to typed ones (round 2; 1,067 typed-word rows, 0 REPORT->CLEAN
  now); a compound piped at its own closer is read in full, a closer counting only as a statement's
  sole word, a header word alone a word, no printer's, and a walk that popped a nested level and ran
  out reading LOUD. A case arm's marker is the parser's own (`shell_reader.is_arm`, nonce-aware),
  never a typed lookalike (round 2's N4: a typed marker emptied its statement and cleared `main`'s
  report). Named limits, filed: (a) a printer of a variable holding a literal download text inside a
  piped brace group or compound body stays CLEAN -- `workflow_annotate._Fold.at` holds no value in a
  forked child (the var-group family's 34 running rows, the seat's `p.var-assign` rows); a printer
  FIRST in a piped subshell is spelled and reported; (b) the pairing does not reach through a
  pass-through stage (`} | cat | sh`: two findings); (c) a compound header's own test command writes
  to the pipe too and is not read; where the reader keeps no quoting, a word typed in a keyword's
  shape where `main` reads nothing reads as the keyword: (d) `then`, `do` or `else` alone inside a
  compound body at its own closer, (e) `break` or `continue` alone in a loop body, (f) `{` alone in
  any group, the opener to `main` too (a quoted-word mark in the lexer would close them). Prices: a
  group holding a statement no printer's reads LOUD as #3026 read it (a `break` outside a loop among
  them), now inside a string too (the seat's five `brace-cat` holder twins of a shape `main` reports
  plain); the bounds report a clean group of 65 statements and a clean 65-line function body; a
  group inside a function body is reported once at its definition, and the per-call copies `main`
  gave are dropped by #3050's rule (#3130's `m2.func-body-group2` probe: 3 findings to 2; verdict,
  reasons and the carried statement unchanged); a keyword compound nested in a `{ }` or `( )` group
  reads LOUD wherever the group stands, as `main` reads one at the top of a step (the kit's clean
  `eval-if-body` twins: CLEAN -> REPORT); a group written to a file and holding a statement no
  printer's is handed on LOUD beside `main`'s forwarding finding (#3125's PR-A-025 and R2-F-034
  rows: two findings, as `main` gives `{ F; echo ok; } > tool` then `sh tool`). Differential against
  `main` 4285dc5e, the base #3142 merged on, pinned nonce, five postures: 3,273 rows -- the kit's
  644 (14 families x 46), 1,114 more (24 families x 46 + 10 controls), the seat's 390 re-read from
  its TSVs, and the round-2 typed, nested and forged rows (1,125) -- 0 REPORT->CLEAN; misses by
  truth 34 + 34 + 4, all limit (a) and (c), read since #3153; the seat's full kit (36,144 rows): 0
  REPORT->CLEAN; the pairing line changes no kit row's finding count; the reading costs 1.33x to
  1.39x `main`'s time on the group-heavy rows (the three rounds' chains and the seat's), the suite's
  time unchanged. Pins: `tests/test_workflow_printers.py` (`TestTheGroupsThisGuardFollowsNow`,
  `TestTheGroupWalksParts`; the #3026 classes moved to the new reading),
  `tests/test_workflow_guard.py` (#2430's compound pin, one finding under #3095),
  `tests/test_workflow_written_files.py` (the nested group, #3110's named limit, read now). Sizes:
  `scripts/workflow_groups.py` 382 (new: the walk and the pipe's plumbing, split out of the printers
  module at its size and imported back under each name's own, as #3013 did),
  `scripts/workflow_printers.py` 591 (-31), `scripts/workflow_forms.py` 454 (+1),
  `scripts/workflow_annotate.py` 699 (+0), `scripts/workflow_programs.py` 496 (+2).
- **Workflow reader marks the direct `$?` inside `[[ ... ]]` with a mark of its own, from the step's
  text (#3116 item 1 and the reader part of item 2).** The lexer escapes every pattern character
  inside a conditional, so a direct `$?` reached the exact-dollar pass as `$\?` and was never
  marked, while `$"?"`, `$""?` and `"$"?` lex to the same bare `$?` word -- and a user's own `$\?`
  reaches the stage spelled as the lexer spells the direct one, which bash rejects there (`[[: $?:
  syntax error`, status 1: a handler behind it never runs). Now `shell_reader` records whether the
  step's text spells `$\?` anywhere, and where it does not, the direct `$?` of a stage that is a
  conditional at its head -- behind `if`, `!`, a function header -- and ends with `]]` carries
  `conditional_status`: a `_Token`, never `_Expanded` (bash expands no pattern there), and neither
  `exact_dollar` nor `live_dollar`, so the status gate, which credits an exact, live `[[ ]]` operand
  in bash steps today, credits nothing until item 2 (Daybreak's) reads the mark: no verdict moves,
  the 36 gate-reaching rows (six spellings, three handlers, with and without `set +e`) read as they
  did. `"$?"` keeps the exact, live mark it had; `$"?"`, `$""?`, `"$"?`, `$'?'`, `$?x` and `${?}`
  keep their types and stay unmarked; a user's `$\?` is never marked, inside a conditional or out
  (`echo [[ $\? ]]`, `printf '%s' [[ $\? ]]`, `eval [[ $\? -ne 0 ]]`); an arithmetic command and an
  array literal are untouched. The mark asks only whether the stage is a conditional, one pass over
  its words: no span is searched for (a `[[` with no closer, n times in one stage, reads in linear
  time, pinned). Prices, named: a step that spells `$\?` anywhere marks no conditional's `$?`; one
  that types the mark itself -- U+E008 before a word, round 2's seat's `<U+E008>exit`, which
  `_stage` stripped to `exit` and the status gate then credited as a stop under the `{0}` settings,
  fail-open -- keeps every typed word whole as a plain literal and reads the rest as any step
  (#3138's rule, `_STATUS` in `_MARKS`; round 3 read such a step with no conditional's `$?` marked,
  a price gone with the fold, its gate dead code under the translation and removed); a conditional
  spanning lines, one that is not the whole stage (a trailing redirection), one whose words tabs
  part, a second conditional in a list (`[[ a ]] && [[ $? -ne 0 ]]`), one inside `{ }` or `( )` or
  after `time`, and one in a `case` arm are unmarked -- fail-closed each. Item 1's audit of the
  str-to-`_Token` re-wrap of exact words: the seven callers that test `type(word) is str`
  (`shell_command` 267, `workflow_options` 136, 164, 225, 350, 507, `workflow_programs` 408; the
  seat's six more, none affected) ask of a word whether it is `bash`/`sh`, a `--`/`++` option, an
  exit-or-file option, `--pretty-print`, or a command name that spells no option -- none of which an
  exact word (`$NAME`, its braced form, `X=$Y`, `$?`) can be -- so the re-wrap changes no answer.
  Forge differential of 4ea470db against `main` b61bbc76 over the 27,612-row kit (the kit's rows,
  the 13 status rows, the 36 gate rows and the 23 forged rows; three readings a cell, 2,045,220 in
  all, 80 min): byte-identical dumps -- no row differs, no multiplicity gained or lost in the job,
  main-pass or walk readings: the mark credits nothing yet, and a typed mark reads as `main` reads
  it. `tests/test_shell_reader.py` pins the mark, the lookalikes, the user's escape, a typed mark
  kept whole, the named prices, what else stays unmarked and the linear reading;
  `tests/test_workflow_positional_handoff.py` the 36 gate rows and the twelve forged forms as on
  `main`. Sizes: `scripts/shell_reader.py` 553 (+29).

- **Workflow reader reads a private-use mark the step types itself as a plain literal -- every mark,
  in one place (#3138).** The reader puts eight private-use characters into a step's text while it
  reads it -- `MARK`, `QUOTED`, `QUOTED_DOLLAR`, `DOUBLE_DOLLAR` (`shell_patterns`), `_ESCAPED`,
  `_BLANK` (`shell_split`), `_NAMED`, `_EXACT_DOLLAR` (`shell_reader`) -- each a mark one pass
  writes and another reads off a word. One the step typed itself was read as the reader's own and
  taken off: `<U+E007>exit` read as `exit`, so a handler behind a check was credited as a stop where
  bash prints "command not found" and runs the payload, and `sh <U+E007>$T` as a run of the fetched
  file where bash finds no such file -- six of the eight (U+E000, U+E001, U+E003, U+E005, U+E006,
  U+E007), fail-open on `main` (the #3131 round-2 seat's finding, filed as #3138); `_ESCAPED` and
  `_BLANK` read as a plain literal already (#2856 round 8). Now `statements` moves every typed mark,
  once, where the text enters, to the private-use character 0x100 past it (`_MARKS`,
  `_LITERAL_MARKS`), which no pass writes or reads: the step reads as `main` reads one that spells a
  plain literal character there -- U+E0FF, the reference the pins use: `<mark>exit` behind a check
  CCCRR (the `{0}` settings report, where the check does not stop the step), a typed mark before a
  fetched file's name or inside a word CLEAN, as the file bash would run is another -- and the rest
  of the step reads as any step does (the exact-dollar and named-command readings of the other words
  stay). The round-8 guard that read a whole step as `main` read before its kept-whole words, where
  it spelled any of five marks (`context.blanks`), goes: its one pin moves, under the rule the
  coordinator set for this issue ("a step whose text spells a mark must read as main would read it
  if the character were a plain literal"): `${SH:-bash -s}` behind a typed mark keeps its kept-whole
  reading, `bash`, `-s`. Forge differential of ea49b4f2 (the code; the two test commits after it
  leave `scripts/` the same by patch-id) against `main` b61bbc76 over the 27,644-row kit (the kit's
  rows and this issue's 55; three readings a cell, 2,047,620 in all, 84 min): 27,480 rows identical,
  164 move -- every one a step that types a reader mark: this issue's 29 and 135 of the #2856
  round-8 seat's rows in the kit (`cost-std-sample.tsv`, the `seat-hunt` families) -- and none a
  control. 34 CLEAN->REPORT: the round-8 rows where a mark sits in an `echo`, a comment, a heredoc
  body or an `X<mark>=1` word and `${X:-bash -s} <<EOF`, `${RUN:-sh tool}` or `| ${SH:-bash -s}`
  runs the download, which the whole-step guard read as `main` read before its kept-whole words (22
  rows; truth: the payload runs under bash 3.2.57 and dash, the three `X<mark>=1` rows without
  `-e`), and the twelve forged handlers (truth: the payload runs where the check does not stop the
  step). 32 REPORT->CLEAN: the round-8 rows whose mark sits in the download's name alone -- `-o
  <mark>tool`, `> tool<mark>`, `wget -O <mark>tool`, then `sh tool` -- where `main` took the mark
  off and matched the names (15 rows; truth: what was fetched is not run), and this issue's `sh
  <mark>$T`, `sh <mark>t`, `s<mark>h t` (17; truth: nothing runs). 98 REPORT->REPORT with the
  finding's text changed: the mark in the name on both sides (`tool<mark>x`, `${D:-tool<mark> }`,
  `bash -s<mark>`, a URL) now shows as the literal where `main`'s text had it taken off or the word
  split (the round-8 families 11, 15, 17 and `m06`; truth: the payload runs where both names carry
  it, nothing for `bash -s<mark>`, an over-report on both trees). No row loses a report in one
  setting and keeps it in another. Pins: `tests/test_shell_reader.py` (every private-use constant of
  the reader's eleven modules is in `_MARKS` and moves to a non-mark -- the test that fails when a
  module gains one; a typed mark stays a literal in its word; it decides no reading of the rest) and
  `tests/test_workflow_positional_handoff.py` (each mark, five shapes, as U+E0FF reads; the controls
  as they did), RED on `main`. Sizes: `scripts/shell_reader.py` 529 (+5).
- **Workflow guard reads a step's function definitions once a pass, not once a use or a body
  (#3124).** A step of n siblings each called cost the job about x6 a doubling on `main` (1.2 / 6.6
  / 46.5 s at 80 / 160 / 320; the #3132 seat's rows read cubic) and n nested definitions x3 (0.03 /
  0.09 / 0.23 s at 40 / 80 / 160): `workflow_uses.static_values`, run once a call or a statement
  holding `$`, rebuilt `_function_ranges` without #3126's shared analysis (a `_function_scope` scan
  of the step a definition), `_body_end` a definition and its nested set at every use;
  `_possible_called_readonly`, run once a definition by the carried pass, rebuilt `_function_ranges`
  a body; and `_reached` and `_calls` walked every definition a call site and a reached body. Now
  `workflow_called._Definitions` indexes the step's definitions once a pass on the per-step memo
  (`_Step.definitions`; `_Step.ranges` is `_function_ranges` with the shared analysis, once): each
  name's definitions and, for each statement, the innermost body holding it -- three sweeps: ends as
  `_body_end` finds them, as the `}` was found, found bodies only -- asked a statement by
  `_reached`, `_calls`, `_possible_called_readonly` and, granted, by `static_values` and `uses`
  (`workflow_uses`) and `_called_assignments` and `carried` (`workflow_carried`). Readings unchanged
  by construction: Forge differential of a8ff2aa7 against `main` 5c88603d over the 27,657-row kit
  (the kit's rows and this issue's 45; three readings a cell, 2,048,295 in all, 83 min):
  byte-identical dumps -- no row differs, no multiplicity gained or lost in the job, main-pass or
  walk readings. Measured, `job_defects` CPU, `main` -> here: siblings each called 80 / 160 / 320:
  1.2 / 6.6 / 46.5 s -> 0.34 / 1.1 / 3.9 s, still x3.2-3.6 a doubling, since the uses pass walks
  every earlier statement a use (`walk`) and scans the step a use (`_forked`) -- `main`'s design
  (round 8: "`main` is quadratic"), a follow-up for Blue; nested 40 / 80 / 160: 0.03 / 0.09 / 0.23
  -> 0.03 / 0.05 / 0.12 s; one of n called, or none, 80 / 160: 0.08 / 0.18 -> 0.07 / 0.12 s (0.23 s
  at 320). What the job still grows past that is the gating side's (`_gating_function_call` once a
  definition, each a scan of the step: #3128). Pins:
  `tests/test_workflow_positional_handoff.py::TestEachDefinitionIsIndexedOnceAPass`, `static_values`
  at the step's last statement past n definitions and n calls (640 -> 2560: `main` 0.33 -> 4.5 s,
  the bound 2.9 s; here 0.07 -> 0.30 s) and `_possible_called_readonly` over n bodies (80 -> 320:
  `main` 0.30 -> 18.1 s, the bound 2.6 s; here 0.01 -> 0.07 s), both RED on `main`; no job-level pin
  until #3128 makes the gating side linear. Sizes: `scripts/workflow_called.py` 561 (+76),
  `scripts/workflow_uses.py` 593 (-4), `scripts/workflow_carried.py` 676 (-2).

- **Workflow reader parts a nested function header behind a group's `{` in a one-line body
  (#3123).** `f() { { g() { sh t; }; g; }; }` ⏎ `f` ran the download under every parent and read
  CLEAN: the splitter parted a header's `{` from a nested header after it (`f() { g() {`, #2975 part
  A) and a group's `{` from a header after it (`{ g() {`, #2664), but not a run of braces, so `f() {
  { g() {` kept `{`, `{` and `g` -- its `()` lost -- as words of the header's statement, and no
  reader found `g`; the own-line twin and the top-level group reported. Now
  `shell_split._NESTED_HEADER` takes a run of `{` words: the statement ends after the header's `{`,
  the next starts at the group's `{`, which ends after the brace, and the nested header stands as it
  does on a line of its own -- the row and a run of three braces report, the twins and the controls
  read as they did (a group with no header in it, a subshell with one, stay one statement). The
  issue's second row, a never-called gate in a subshell inside a body (`f() { ( g() { sha256sum -c
  sums || exit 1; }; ); }`), reads REPORT on `main` 68c75d2c already (its CCCRR was an earlier
  `main`'s) and is pinned so it stays. Forge differential of fd7140ff against `main` 68c75d2c over
  the 27,627-row kit (every reader; the parse changed): 27,625 rows identical, 2 moved -- both this
  issue's (row 1 and the three-brace run), CLEAN to REPORT under every parent in the job, main-pass
  and walk readings -- 50 cells gain a finding, none loses one, no multiplicity lost. Pins:
  `tests/test_shell_reader.py` (the parse) and `tests/test_workflow_positional_handoff.py` (the
  rows' marks). Sizes: `scripts/shell_split.py` 431 (+0: one regex).
- **Grouped quiet printer reasons pair with loud reasons at the printer's statement (#3095).**
  A carried download printed through `{ echo "$payload"; } | sh` produced two findings: `carried`
  put the loud hand-off reason on the printer's statement, while #3026 put the quiet unread-printer
  reason on the group's closing shell statement, so `kept` could not pair them as it does for the
  plain `echo "$payload" | sh` twin. A quiet grouped answer now records its printer's source
  statement, and `kept` uses that source when looking for a louder reason. The brace, newline,
  subshell, and stderr-redirection forms return the one carried finding; no verdict changes.
- **Workflow reader follows the function calls the #3047 fold did not (#3127).** The #3121 seat's
  rows and its combined-tree round ran under every parent and read CLEAN: a positional with a
  default (`f() { sh "${1:-t}"; }; f`), a slice of the call's words (`"${@:2}"`), `$10`, an unquoted
  positional holding a command (`f() { $1; }; f 'sh t'`), a one-line body opening a subshell or a
  group (`f() { ( sh "$1" ); }`, `run() { ( "$@" ); }`, `f() { { echo P; echo hi; } | sh; }`), a
  definition inside `if`, a call inside `eval 'f t'`, and a forwarding `f() { cat; }` between a
  printer group and a shell. Now `workflow_called_fetches` binds `${N:-d}` / `${N-d}` to the call's
  word or the default and `${N:+x}` / `${N+x}` to the alternative where the word is given,
  `"${@:N}"` / `"${@:N:M}"` to the slice, `$10` to the first word with a `0` behind it as bash and
  dash read it (`${10}` the tenth; zsh's tenth for `$10` named), and splits an unquoted positional's
  word on blanks as bash and dash do (zsh does not: named); reads a `{` body whose first statement
  is a subshell on the header's line like any brace body (`f() ( … )`, a subshell body, stays
  `main`'s) and stands for a body holding a group piped on (`{ P; echo hi; } | sh`) even where it
  reads nothing of its call (`main` reads the group behind the header's words, `f() { {`, so #3111's
  reading never found the opener; no other such body is: a gate in it keeps `main`'s reading); reads
  an `eval` of one literal word that is one statement of one stage as that statement's call (a live
  `$`, a substitution, two statements or two stages -- `eval 'f t | cat'` -- stay `main`'s, named;
  `bash -c 'f t'` runs a child shell without the function, nothing); and takes a one-stage `cat`
  body out of the pipe at its call, so `{ P; } | f | sh` reads as `{ P; } | sh` (#3111's group; `tee
  f` stays in place -- the `| tee |` and `| cat |` links are #3111's `_grouped`, which reads the
  stage in front of the shell alone: named). A definition that may not have run -- under `if`, in a
  loop, behind `&&` -- stays no function to stand for (#3047's rule and the guard's B43 pins: `main`
  installs none from it; an `unset -f` takes a name away only where it surely ran, as `main` reads
  it), so `if true; then f() { sh "$1"; }; fi; f t` is the issue's one row left, a named limit. The
  issue's cost: `called()` was quadratic on `main` (Blue's `_function_ranges` asked
  `_function_scope` once a definition without #3126's shared analysis); now `CalledFetches` builds
  the shared analysis once (`statement_analysis`) and `_function_ranges` takes it -- two lines in
  `workflow_use_scopes.py`, granted -- so a chain of n definitions is read in time linear in n
  (x21.8 -> x4.1 for 200 -> 800; n unrelated definitions x16.8 -> x4.2), pinned; the names defined
  at each statement are a dict, not a scan a statement. `alias r=sh; r t` runs under dash alone: a
  reading that needs the step's shell, which the fold is not handed -- a named limit. Forge
  differential, fd7ca507 against `main` 68c75d2c over the 27,612-row kit (the kit's rows and this
  issue's 61; three readings a cell, 2,045,040 in all, 79 min): 33 rows differ -- 30 CLEAN->REPORT,
  the issue's and the seat's rows and the kit's `coll.18` (`run() { ( "$@" ); }`), every one a run
  under bash and sh; 3 REPORT->CLEAN, the `$10` rows, where `main` took `$10` for the tenth word and
  bash and dash read `${1}0` and run nothing (zsh runs the tenth: named); the other 27,578 rows
  byte-identical; the multiplicity audit: those three alone lose a text, `main`'s over-report. Pins:
  `tests/test_workflow_positional_handoff.py::TestTheCallsTheFoldDidNotFollow`, truth in the
  comments. No pin moved. Sizes: `scripts/workflow_called_fetches.py` 593 (+86),
  `scripts/workflow_use_scopes.py` 154 (+1, the two granted lines).
- **Workflow written files: a group of printers written to a file and then run is read as their text
  (#3110).** `{ echo "sh -c 'curl … | sh'"; echo ok; } > s.sh` ⏎ `sh s.sh`, and the `{ echo P; } >
  s.sh` and `( echo P; ) > s.sh` forms, ran the download under every parent and read CLEAN
  (Claudia's 138 rows from the #3026 kit, 102 running), while the single printer written so was
  reported: `workflow_written._writer` took the stage that writes the file for the printer, and for
  a group that is the closer -- `}`, or the empty stage that closes a subshell -- which prints
  nothing. Now `_writers` reads a closer's writers through #3026's group reading
  (`workflow_printers._grouped`, `_printer_of`): the printer of each pipeline of the group, in
  order, each a writer of the file, so `_script` spells the file as it spells any sequence of
  writers and `stdin_scripts` reads the run; the group reads exactly as its single-printer twin
  reads, the lifted letter (`sh -$(echo c)`, #3065) included. A pipeline of the group that is no
  printer's (`{ echo ok; cat f; } > s.sh`) stands in as a writer the printers cannot spell, so the
  whole group is handed on as the expanding heredoc behind `$UNSPELLED_WRITER` -- reported as any
  expanding body a shell runs, fail-closed, the spelled payload beside it kept, as #3026's
  `_GROUPED` reads the pipe twin; a group with no printer in it binds nothing, as `cat f > s.sh`
  binds nothing (a limit, `main`'s). The walk back to a group's opener reads the statements in front
  of the closer through a view, no copy, and only where the closer writes a file -- the first cut
  copied the front once a closer, quadratic in the step (round 1's seat: x8.6 for 3,200 -> 12,800 on
  4n plain lines then n groups) -- so the binder stays linear: that shape binds in linear time at
  3,200 and 12,800, and n groups written and run read in linear time (pinned beside #3126's). Limits
  and prices, named: a nested group (`{ { echo P; }; echo ok; } > s.sh`) is #3117's shape and reads
  CLEAN; the lifted-letter rows the printers cannot spell (`sh -$(echo x) '…'`: 18 of the 138,
  nothing runs) read LOUD, as their single-printer twins do on `main` -- its price, inherited; every
  write is still an append (#3027). Forge differential, 65e56576 against `main` 9a2a7257 over the
  27,538-row kit (the kit's 27,372 rows, Claudia's 138, ten controls and the 18 single-printer
  twins; three readings a cell, 2,039,670 in all): 124 rows differ, every one CLEAN->REPORT -- the
  102 running rows, the 18 lifted-letter rows (LOUD, as their twins read on `main`), and four
  controls (`{ echo ok; cat f; }`, `. ./s.sh`, `bash s.sh`, `>> s.sh`); 0 REPORT->CLEAN; the 27,372
  rows of the kit and the 18 twins read byte-identical; 0 rows lose a same-text multiplicity in the
  job, main-pass or walk reading. Pin moved, authorized by its own comment: the `written-group` row
  of `tests/test_workflow_printers.py` (#3026's named limit, "A limit of #3027's reader, not this
  reading's: #3110") from CLEAN to REPORT. `tests/test_workflow_written_files.py`: the issue's rows,
  the LOUD and no-printer controls, the twins, the nested limit, two growth pins. Sizes:
  `scripts/workflow_written.py` 193 (+19).

- **Workflow reader reads a call of a function the step defines as its body, the call's words in its
  positionals (#3047, the function half; #3091).** `run() { "$@"; }; run sh cuda_1.run`, a retry
  loop around `"$@"`, `f() { sh "$1"; }; f cuda_1.run` and a fetched file handed to a body
  indirectly (`f tool`, `cat tool | f`, `T=tool; f $T`, `f ~/tool`, a heredoc or here-string of
  `$(cat tool)`, `f <(cat tool)`, a nested `f() { g "$1"; }`) ran under every shell and read CLEAN:
  no reader took a call's words for the body's `"$@"` or `$1`. Now, in a fold of its own beside
  `main`'s (`shell_folds._CALLED`, read only for a job that holds such a call), each call of a
  function the step certainly defines before it whose body reads the call's words (a positional,
  `"$@"`, `$*`, `$#`, a `shift`) -- or, one stage reading standard input as a shell, its input,
  where the call gives one -- stands for that body as the call makes it
  (`workflow_called_fetches.called`): `$N` the call's word, `"$@"`, `$@` and `$*` the words spliced
  in, `NAME=$N` (`local` or not) the name set to the word, a `shift` of the body's own dropping the
  words for the statements after it, a `set --` giving the body its own, a `cd` leaving the absolute
  ones live (a relative word named a file where the call stood), the header's words and the `}` off,
  the definition stood for emptied where it stands (its header's words and its `}` kept, so the step
  still defines the name; the body read at its calls alone, so a body that fetches after it runs is
  no run of its own fetch where one call makes it, and two calls are that run, once -- a definition
  inside a body stood for emptied in the copy the same way), a certain `unset -f` leaving no
  function to stand for, the call's keywords in front and its separator behind; a one-stage body
  takes the call's place in its pipeline with the call's input (`with_call_stdin`, as #2973 binds
  it), output and substitutions; calls among the body followed `_DEPTH` (8) deep, the step grown by
  `_INLINED` (64) statements at most. `main`'s reading of the call is untouched, so a check a body
  credits is credited in the fold alone and takes no report away (the issue's trap), and a body that
  reads nothing of its call is read where it stands, as `main` reads it: the carries, checks and
  gates of a call keep their readings. The guard reports where either fold reads a run. The prices,
  named: `"$*"` (one word) is read spliced, an over-read; a `return` or a `local` stands at the
  step's top level in the fold; a call in a pipeline or under a redirection around a body of more
  than one statement, a call inside `$(…)` or a `-c` string, a body whose header's line opens a
  group (`f() (…)`), and the rest past the depth or the budget read as `main` reads them; a
  definition after the call is no function, and the last before it is the body; a definition inside
  `if`, `&&` or a loop is not certain and not followed (#3127); a body that does `exit 0` or `return
  0` before its run is read past them, an over-report; a call before its definition under `-e` stops
  the step at `f: command not found`, which the guard does not model (`main`'s reading too);
  `function f`, `time f` and a `declare -f` are read bash's way, where dash takes none of them (a
  syntax error, the external `time`, which runs no function, and a command not found): over-reports
  under `sh`; a `shift` in a branch is read as written; the fold is not combined with the
  read-through or the locale fold (#3118's shape); `sh < <(cat tool)` and its call twin stay CLEAN
  (#3120). Forge differential, d9ba0c0e against `main` 7771fc2a over the 27,372-row kit (the kit's
  rows, the issue's 59 and ten emptying rows): 433 rows differ -- 37 CLEAN->REPORT: 33 where truth
  runs (the 16 `fn` rows, 11 of the 12 #3091 rows, `coll.16` and `coll.19`, two seat-hunt rows of
  the `f() { sh $1; }; f tool` shape, `ae.function-value`, and one row where two calls make a body's
  run of its own fetch), and four over-reports, prices named: `ae.function-value-quoted` (`f "$p"`
  with `p=./cuda_*.run`, a quoted glob that names no file) and `reg:s56:seat-hunt13:SC53d` (`>
  ${D:-tool x}`, a redirection to two words) never run; `emp.twice` and `emp.nested-twice` (two
  calls of a body that runs `t` before it fetches it) run under the two plain settings alone, the
  step stopping at the first call's failed `sh t` under the three `-e` settings; 0 REPORT->CLEAN; 24
  REPORT rows gain a finding read at the call that `main` lacks (a bound word named, `t` beside
  `main`'s `$1`; `verifies t only AFTER` a body's run; a bound printer's run), 126 repeated a
  finding `main` has with the same text (the guard keys a finding by its fetch's statement index,
  and the fold's list ran the body's copy, or an emptied multi-line definition, ahead of that
  fetch): the called fold's same-step, same-text repeat is dropped now
  (`workflow_guard._job_defects`, the `texts` set beside `seen`, read in that fold alone, granted as
  #3111's duplicates were ruled) -- `main`'s folds are filtered by key alone, as before, so a text
  `main` finds under two keys across its halves keeps its multiplicity (the first cut filtered every
  fold, and lost one in 86 rows of the kit; review round 1), and a later fold's finding of another
  text is kept; seven rows repeat a text once more than `main`'s job (a body with two identical
  `"$@" eval 'curl … | sh'` statements, read at the call as two findings, both runs real: a price,
  pinned); the key stays positional, so a called-fold finding whose fetch of the same tool, url and
  destination stands at the shifted index would be dropped as `main`'s -- none in the kit, a limit
  named; 18 reorder theirs, 228 change a pass's reading alone, the job's kept. Pins moved,
  authorized: the two #3091 rows of `tests/test_workflow_called_bodies.py` report; the five `w() {
  "$@"; }` rows of `tests/test_workflow_printers.py` gain the download-runs finding beside `main`'s
  unread one, and the four `w env 'A=…' curl …` gap rows (two words, two shells) close; the `sudo()
  { "$@"; }` row of `tests/test_workflow_behind_a_wrapper.py` with `sudo -s eval 'T=x'` in front
  reports: the fold reads the function as bash runs it, `-s` no command, the `eval` never run, `T`
  kept and `t` run (truth CCCRR; an over-report under the three `-e` settings, where the step stops
  at `-s: command not found`, which the guard does not model -- a price). `workflow_guard.read`
  wraps the statements in `called` and imports it, two lines granted, and `_job_defects` drops the
  called fold's same-step, same-text repeat, three lines granted (the ruling of #3111's duplicates;
  review round 1 scoped it to that fold, `main`'s folds filtered by key alone, as before);
  `shell_folds._locale` is `_flip(state, on)` now, clearing `_STALE` for either flag. Sizes:
  `scripts/workflow_called_fetches.py` 507 (+275), `scripts/shell_folds.py` 204 (+14),
  `scripts/workflow_guard.py` 646 (+3). `tests/test_workflow_positional_handoff.py`.
- **Workflow program flattening grows linearly with the text a job hands to shells (#3105).**
  `flattened` asked `swallowed` how each handed program's parent command failed, and that proof
  rescanned the outer statement list twice even when the list contained no structural group or
  function definition. Jobs with repeated `echo … | sh`, process-substitution, heredoc, or
  written-file programs therefore grew superlinearly. The shared source-order statement analysis
  now indexes each statement's structural depth, next executable command, enclosing piped group,
  and function definition. The status proof uses that same index for conditional group tails,
  function scopes, and step stops; each function body also shares one cached call proof.
  Indexed and legacy answers match across 23,948 statements and 95,792 step-stop comparisons from
  the workflow test corpus. Three serial pins cover `read`, all four program forms at job level,
  and repeated programs inside one piped group and one function body. For fourfold input locally,
  those paths grew 0.400→3.568, 1.671→15.784, and 1.016→12.514 seconds on `main`; here they grow
  0.238→0.951, 0.903→3.551, and 0.303→1.180 seconds, with no finding in either job reading.
- **Workflow reader reads a group's printed text down the pipe (#3026).** `{ echo "sh -c '...'"; } |
  sh` ran the download the string names under every parent shell and read CLEAN, and so did `( P; )
  | sh` and a group of two statements with the printer first: the parser keeps `{` as a word and a
  `;` or a newline before the closer ends the statement, so the pipe into the shell had no printer
  in front, and the subshell twin was read only with no `;` before its `)`.
  `workflow_printers.group_reading` reads such a group BESIDE the pipe's own reading, never instead
  of it: `producer` and the readers above it answer as on `main`, so where `main` reads the closer's
  own pipeline (`( X; echo P ) | sh`) its finding stands, inline strings included. `_grouped` walks
  back from a group's closer -- a bare `}`, or a stage closing a subshell -- through the statements
  in front of its own to the opener, and hands back the pipelines `main`'s walk never reaches,
  passing over the statements `workflow_forms.flattened` reads into place, a pipeline whose stdout
  goes elsewhere (`> f`, #2430) and an opener alone on its line. Where each ends in an `echo` or
  `printf` (through pass-through stages), their texts are joined in order once per reading of the
  runner -- the printers of one group run under one shell, so two texts at most, and each is handed
  on once; where a reading spells none, their words are weighed as an unspelled printer's, quiet;
  where one is no printer, the answer is LOUD, fail-closed; with none a printer, the group is the
  stream reader's (#2430). The readers take the statements from their callers: four argument-only
  lines in `workflow_forms.py` and `workflow_guard.py`, granted under this issue. The issue's first
  shape, a word that may be nothing in front of the printer (`${S:-} echo ... | sh`), was read
  before this change by #3007's second walk: 276 derived rows with truth from eight parents, the 240
  that run all reported at the job, pinned here as a control. Measured against `main` on the review
  kit's printer families and the rows derived from them (`k3026`, truth from eight parents): the
  brace group's 34 running rows and the derived group families' go CLEAN -> REPORT, and no report of
  `main`'s is lost. The price, named: an option made of a substitution that prints `x`, `s` or
  nothing (`sh -$(echo x) '...'`) leaves the string a file and runs nothing, and the group reads as
  its written twin, which `main` reports; a group holding a statement no printer spells beside a
  printer (`{ echo ok; cat f; } | sh`) is LOUD, and beside a stream `main` reports (`{ curl ... &&
  echo ok; } | sh`) it is a second finding; and #2430's carried twins (`{ echo "$payload"; } | sh`
  after `payload=$(curl ...)`) carry one more finding, the quiet printer reason the plain pipe makes
  too, which `kept` cannot pair here, the shell standing at the closer's statement: #3095 pairs
  them. Open, filed: a nested group, a compound or function body, other consumers (#3117); a group
  written to a file and then run (#3110).

- **Workflow guard carries a compound's closing output by stage (#2937).** A keyword compound
  closed beside a subshell, such as `{ for ...; done | ( curl ...; ); } > tool`, and a fetch after
  an inner file close, such as `{ if ...; fi > /dev/null | curl ...; } > tool`, both ran the
  downloaded `tool` under every parent but read CLEAN. The output map kept one depth and one close
  for the whole pipeline statement: it ignored the subshell boundary in the first form and lent
  the inner `/dev/null` close to the following fetch in the second. Compound-output accounting is
  now stage-level. It includes executable group markers while subtracting array-literal
  parentheses, retains the function-header balancing from #3069, and reverse-walks the closing
  stage's suffix so an inner close applies only to stages inside it while a following fetch
  inherits the outer close. The three M5a rows HNP-012/013/014 and six M9c rows
  HNC-403/412/421/430/439/448 now report in all five shell settings (45 cells). An inner
  subshell's own file, array literal, disconnected close, and later sibling remain cut off. The
  stage-level map also avoids the old `level = after` alternative's named no-run price:
  HNP-016, `{ for ...; done | ( curl ...; ) > f; } > tool; sh tool`, fetches in all eight parents
  but runs in none because the download went to `f` and `tool` stayed empty, and remains CLEAN in
  all five settings. Its no-fetch twin remains CLEAN too. Review found that an inner close piped
  through a forwarding `cat`, `tee`, group, subshell, or loop then stopped at that consumer and
  lost the consumer stage's own outer `> tool`. The stage map now retains the local pipe beside
  that consumer route, but restores it only when it reaches the same unshadowed file boundary
  `main` carried; all 24 forwarding rows from review report again without reopening the accepted
  no-run cells or the out-of-scope top-level forms. Finally, dash 0.5.12 drops `> f`, `>> f`, or
  `> /dev/null` from a subshell that is the last command of a redirected group, sending the bytes
  to the group's outer file. Those three `ffffRffR` truth rows keep `main`'s RRRRR reading. The
  corresponding bash over-report is an existing, named fail-closed price. The round-two seat's
  wider compound hunt found two more forwarding routes through a brace producer and a compound
  consumer (R2-F-034/037), plus dash's descriptor close and an intervening unredirected brace
  (R2-G-013/023). They now keep `main`'s RRRRR reading: a forwarding brace route is admitted only
  when its pipeline enters another compound, and the dash fallback crosses only consecutive
  lexical `}` closes to the first redirected brace. A reader stage that combines two subshell
  closes and their inner and outer files is instead cut at the inner file, keeping the all-no-run
  R2-G-007 CLEAN in all five settings. A descriptor dup or close (`>&N`, `1>&2`, `>&-`) on an
  inner subshell wrapped in further subshells and redirected to a file is reported, though the
  outer file stays empty: an over-report beyond main, named. The previous 667-row probe and 1,106
  HN/HNP rows are unchanged from the round-two head; the accepted baseline loss set in the former
  is 44 rows / 220 no-run cells, not 44 cells. Compound-output tracking moved without other
  behavior changes to `workflow_compound_outputs.py`, restoring the helper documentation while
  leaving `workflow_fetch.py` at 477 lines (the new module is 272).
- **Workflow reader reads a function header immediately after an outer function's opening brace
  (#2975 part A).** `f() { g() { sh t; }; g; }` ran the downloaded file under every parent and
  read CLEAN: the splitter took the inner `()` as a subshell and the rest of the inner body as
  arguments to `g`. The outer header now ends at its `{`, as it does at a newline, when the next
  words form a nested header; the inner header and body therefore become their own statements and
  both definitions enter the function table. This covers the spaced and tight `name()` forms and
  the `function name {` form without changing a group's existing `{ name() {` reading. A gate in
  the inner body belongs only to that function: an outer call with no inner call still reports,
  while an inner call before the use receives its gate. Calls lexically inside a nested definition
  are likewise excluded from the outer body's direct-call set and followed only through an
  explicit call, so a parenthesized nested body cannot make its child's `readonly` effect escape
  into the caller. The #2954-side kit's five S6 rows now report under every setting (the download
  runs in 16 of 16 runtime pairings), their five already-reported controls keep their marks, and
  #3069's nested one-line compound-balance pin reports under all five shells.
- **Workflow reader reads a locale string `$"…"` both ways, as bash and as dash read it (#3048).**
  `sh $"cuda_1.run"` ran the download under the bash parents and read CLEAN: the reader kept the `$`
  -- dash's reading -- and read `$cuda_1.run`, a name the step never sets. Bash drops the `$` of
  `$"…"`; dash keeps it. The reader now reads both: `main`'s fold as it did (dash's), and, where a
  job holds one, a fold of its own bash's way (`shell_folds.folds`, `shell_folds._LOCALE`), the
  guard reporting where either reads a run -- the union, `main`'s reading never lost. So `sh
  $"cuda_1.run"`, `sh $"$T"`, `$"sh" cuda_1.run` and `sh -c $"sh cuda_1.run"` report; and a file the
  step downloaded to a name with a `$` in it, run as `sh $"NAME"`, still reports, as on `main` (dash
  runs it). The price, named: the bash reading reports under a dash parent, where `sh` keeps the `$`
  and runs nothing, and the dash reading under bash. `$'…'` is read as on `main` (its dash reading
  stays #3115's). Differential on the 27,308-row forge kit, 0e576f6f against `main` 90272a5f: 8 rows
  CLEAN->REPORT (the issue's four, each held twice), 0 REPORT->CLEAN, 27,300 identical; the seat's
  27,426-row run the same. One pin pair moves, authorized: `wget $"-qO-" URL | sh` and its `$""`
  twin report (the download runs under bash). `workflow_programs._parsed`, a cache keyed on the text
  alone, held bash's reading of a `$"…"` past the fold for the jobs after it (review round 2); the
  fold's flip clears it (`shell_folds._STALE`, `_locale`), so each fold reads a string its own way.
  `tests/test_workflow_locale_strings.py`. After the #3112 split (`folds` in
  `scripts/shell_folds.py`): `scripts/shell_split.py` is 415 lines (+9), `shell_folds.py` 190 (+25),
  `workflow_programs.py` 488 (+4).

- **Workflow guard: an immediately handled checksum status, or a top-level Bash `ERR` trap, is a
  failure gate (#2440).** Under `set +e` and a shell template without `-e`, the guard refused
  `CHECK; rc=$?; if [ "$rc" -ne 0 ]; then exit 1; fi`, its `[ "$rc" -ne 0 ] && exit 1` and
  `[ "$rc" -eq 0 ] || exit 1` spellings, a direct `$?` test, and `trap 'exit 1' ERR` before the
  check, although each stops the shell before a later use. `workflow_status` now gives only an
  immediate, live `$?` capture in an ordinary lowercase variable to a numeric zero test whose
  failed-check path reaches a literal non-zero `exit`; the bound keeps a use inside the handler
  reported, and a soft step clears only
  its own later use. It also follows a literal top-level `ERR` trap through Bash steps, stopping at
  a replacement, a scope or step boundary, sourced/evaluated text, a dynamic command, or a
  shadowed primitive at any brace depth. Status operands receive credit only for the exact `$?`,
  `"$?"`, `$NAME`, `"$NAME"`, `${NAME}`, and `"${NAME}"` lexemes. A failure-true `[ ]` test used by
  `&& exit` or `if` must quote that complete operand; an unquoted success-true test used by
  `|| exit` remains a gate because splitting makes the test fail and takes the exit path, and
  Bash `[[ ]]` does not split. This structural rule covers every way the step can write `IFS`
  without enumerating writers. Bash alias and builtin lookup state anywhere in the step still
  withholds both status and trap credit. The declared step shell travels with the checksum:
  default, `bash`, and `bash {0}` receive trap credit, while `sh` and `sh {0}` remain reported;
  inlined child shells inherit none. Literal or escaped `$?`, an intervening command or
  reassignment, a readonly or nameref capture, wrong polarity, `exit 0`, wrapped or redirected
  test/exit/trap commands, a subshell, non-stopping/replaced traps, and `continue-on-error` across
  steps all stay fail-closed. Named conservative prices are an unquoted operand in the `&&` or
  `if` polarity, `"${?}"`, and `declare rc=$?`. Runtime
  evidence on Bash 3.2.57, Bash 5.2.21 (default, template, and POSIX modes), and dash confirms all
  five POSIX status forms and their success/non-stopping controls. It also corrects the issue
  text: dash rejects the non-POSIX `ERR` signal and carries on to the payload, so only Bash gets
  that credit. A 900-row grid over two fetchers, three use forms, five shell postures, and 30
  target/control handlers is byte-identical on the issue's three historical baselines and current
  `main`; the branch changes only 234 intended REPORT -> CLEAN rows, with 636 REPORT -> REPORT and
  30 CLEAN -> CLEAN.
- **Workflow reader reads a heredoc reached through its descriptor path as the program (#2972).** `.
  /dev/stdin <<'EOF'`, `source /dev/stdin <<'EOF'` and `sh /dev/fd/3 3<<'EOF'` ran the body under
  every parent (`source`: bash) and read CLEAN: a shell's own stdin operand was read as its program,
  but `.`'s and `source`'s FILE operand was read as a file, and a body on a descriptor other than 0
  was exposed by no field of the stage. `shell_reader` now keeps every descriptor's final heredoc or
  here-string body but 0's on the stage (`fd_bodies`, last, with a default; fd 0's is
  `stdin_heredoc`) and resolves `/proc/self/fd/N` and `/proc/thread-self/fd/N` to N, as
  `output_alias_fd` already reads them; `workflow_written.bind_written` binds a FILE operand whose
  descriptor path names such a descriptor to that body, read as #3098 reads a file the step writes.
  `. /proc/self/fd/0 <<'EOF'` and its thread-self twin, CLEAN on `main` and running on Linux, report
  too. The prices, named: an expanding body is read as `sh <<EOF` is on `main`, so `. /dev/stdin
  <<EOF` holding `echo $(date)` or `echo $HOME` reports; and `source /dev/stdin` reports under the
  `sh` settings, where dash has no `source` and nothing runs. `cat /proc/self/fd/5 | sh` with fd 5
  not open now reads CLEAN, as `main` reads `/dev/fd/5` (nothing runs; with `5<&0` both report).
  Differential on the forge, 95eb83ab against main a16e0fa3 on 27,293 rows: 0 failures, **0
  REPORT->CLEAN cells**, 27,282 rows identical, **11 rows CLEAN->REPORT** -- the #2939 kit's six
  rows, three of this PR's, and two of the kit's own of the same shape, each running.
  `tests/test_workflow_descriptor_heredocs.py`; the Stage field-count pin moves to 15, authorized.
  `scripts/shell_reader.py` is 494 lines (+4), `workflow_written.py` 174 (+22).

- **Workflow reader reads a file the step writes with its own printer, and then runs, as the
  writer's text (#3027).** `echo 'curl … | sh' > s.sh` ⏎ `sh s.sh` ran the download under every
  parent and read CLEAN: the reader bound a `<(…)` FILE operand to the printer that fills it, and a
  fetched file to the run that uses it, but nothing bound a path the step itself WROTE -- with
  `echo`, `printf`, a `cat` and its heredoc, or `tee` -- to the later run of that path.
  `workflow_written.bind_written` now marks, in statement order, a FILE operand (a shell's, `.`'s or
  `source`'s) that names a path an earlier stage wrote, with the writer's script on the word;
  `workflow_printers._filed` reads it as it reads a `<(…)` FILE's script, and `workflow_guard.read`
  binds before it flattens, so `stdin_scripts` reads the file's text and the walk reads its
  statements. The writers' texts are joined in order under one `printf`; a writer the printers
  cannot spell (`echo "$T"`, a `printf` with two words, a printed word holding `$(…)`) is handed on
  as written, each lifted substitution restored around its own script, so a lifted letter in it is
  read as the letter (#3065); beside other writers, or past 64 of them, every text is kept in an
  expanding heredoc the guard reports, so an unspelled line never hides a spelled payload (and two
  benign writers one of which is unspelled report: a price). A lone unspelled writer (`echo "$T" >
  s.sh`) stays unread, a limit: `main` reports the pipe twin, its value reading spelling `$T`. The
  prices, fail-closed where the reader cannot know: every write is read as an append (the stage
  keeps the written words, not the operator), so a benign re-write after the payload still reads it;
  a write under a condition counts; a write in a function body counts where the definition stands
  before the run (never called, or called after the run, over-reports); a write after the run binds
  nothing. A `cat` writing an EXPANDING heredoc (`cat > s.sh <<EOF` ⏎ `curl … | sh $(echo -s)` ⏎
  `EOF` ⏎ `sh s.sh`) is read as its `cat <<EOF | sh` and `. <(cat <<EOF …)` twins are on `main`:
  reported -- and so, as there, is a benign expanding body (`echo $(date)`). Limits named and
  pinned: a command-word run of the written file (`chmod +x s.sh` ⏎ `./s.sh`), a run inside a `-c`
  string (`bash -c 'sh s.sh'`), a value path (`echo … > "$F"` ⏎ `sh "$F"`). The issue's four rows
  and 33 more (every writer, `>>`, `tee -a`, a subdirectory, a subshell or group, a conditional or
  function-body write, the payload written last) report under every setting; the controls (another
  file, a benign file, the run before the write) read as they did; `. s.sh` runs under bash and sh
  (zsh's `.` searches PATH), `echo -e` under bash and zsh. Differential on the forge, 76a4c705
  against main 3e083f96 on 27,258 rows (the 26,982-row kit, 15 of the #2973 rows, the 103-row
  #2954-side kit, this PR's 37 and the 121 file-then-run rows of the #3020 hunt): 0 failures, **0
  REPORT->CLEAN cells**, 27,166 rows identical, **92 rows CLEAN->REPORT** (460 cells) -- 27 of this
  PR's rows (the 10 that stay CLEAN are the controls, the limits and the unspelled writers), 61 of
  the hunt's (a written file that runs the payload, and the lifted-letter rows), and 4 of the kit's,
  each a write-then-run the download runs under (the two rows of the pin that names #3027, and
  `export T=cuda_1.run` ⏎ `echo 'sh $T' > run.sh` ⏎ `sh run.sh` and its `.` twin); 4,478 s wall on
  eight shards at nice 10. `tests/test_workflow_written_files.py`, with a growth pin (n writes then
  n runs, CPU time). Three pins of the old gap move with it, authorized by name, and one that names
  #3027 (the PR body quotes each). `scripts/workflow_written.py` is new (129 lines);
  `workflow_printers.py` 523 and `workflow_guard.py` 639 (+1, the import).

- **Workflow reader reads a function header behind a group's `(` and a name bash takes, and the
  header test costs one lookup a `(` (#2977; #2975 parts B and C).** `( f() { sh t; }; f )` and
  `a.b() { sh t; }` ⏎ `a.b` ran the download under every parent (the bash parents for the name: dash
  refuses it) and read CLEAN: the splitter asked, at every `(` behind a `()`, whether every word in
  front was a keyword, and the group's own token stood in front; and `shell_command._NAME` stopped
  at `[A-Za-z0-9_-]`, where bash takes `.`, `:`, `+` and `@`. To ask, the test joined and split the
  whole stage buffer, and the `esac` test at every `)` joined it again, so one statement of n
  headers cost n joins and a walk over n words each: 8,000 `f() ` took 6.1 s on the forge, about
  x3.4 a doubling (#2977). The three facts the header test asks -- the word the `(` closes, whether
  every word in front is a keyword, whether the one before is `function` -- and the one the `esac`
  test asks are carried word to word now; a group's `(` starts the front over, a closed group `)`
  and any other word end it, and a case arm's token starts it over as `main`'s slice did. `_NAME`,
  `_FUNCTION` and the function table's two patterns (`workflow_function_calls`, by grant) take the
  four characters, so a never-called `a.b() { CHECK || exit 1; }` is no gate, as `f() { … }` is none
  (#2949). The #2954-side kit's three S2 and six S3 rows report under every setting; its own-line,
  `function` and substitution twins read as they did (the S3 own-line rows over-report under `sh` as
  they did: `main`'s posture); `( f() { CHECK || exit 1; }; f )` ⏎ `sh t` reads as the plain `(
  CHECK || exit 1 )` ⏎ `sh t` does on `main` (CLEAN under the `-e` settings, where bash 5.2.21 and
  dash stop the step at the subshell's status and bash 3.2.57 runs on -- #2846, inherited, on both
  trees; REPORTED under `{0}`), where `main` reported it with the function unread. Part A, a header
  on the line of another header's `{` (`f() { g() { sh t; }; g; }`, the five S6 rows), is held back
  and pinned as a limit: read as a header there, a gate in the inner body is credited as the outer
  body's own -- the function table holds no nested one-line definition -- and `f() { g() { CHECK ||
  exit 1; }; }` ⏎ `f` ⏎ `sh t` (`g` never called, every parent runs the download) would read CLEAN;
  #2975 stays open for it. Differential on the forge, 61d0db7c against main d88f89c8 on 27,100 rows
  (the 26,982-row kit, 15 of the #2973 rows and the 103-row #2954-side kit): 0 failures, **0
  REPORT->CLEAN cells**, 27,091 rows identical, **9 rows CLEAN->REPORT** (225 cells) -- the three S2
  and six S3 rows -- and nothing else; no REPORT->REPORT change; 4,378 s wall on eight shards at
  nice 10. The growth pin's text on the forge (CPU time, load 14-17): `f() ` x 1,000 / 2,000 / 4,000
  / 8,000 reads in 0.10 / 0.21 / 0.41 / 0.82 s here, x2.0 a doubling, where `main` takes 0.19 / 0.57
  / 1.93 / 6.91 s, x3.1 to x3.6. `shell_reader.output_alias_fd` drops its unreachable `or "/"` (the
  root is dropped only in front of a `/`). Pins: `tests/test_workflow_function_headers.py`, and the
  growth pin in `tests/test_shell_reader.py` (`f() ` x 1,500 and x 6,000, `main`'s shape, CPU time).
  `scripts/shell_split.py` is 406 lines (+15); `shell_command.py` 699 and `shell_reader.py` 490 (0
  net); `workflow_function_calls.py` 0 net.

- **Workflow reader reads an expansion in FRONT of an option word as that option word too (#3042).**
  `sh $X-c 'curl ... | sh'` runs the string under every parent shell with `X` unset, and read CLEAN,
  and so did `wget $X-qO- URL | sh`, `wget $X-O f URL && sh f` and `sh $(true)-s <<'EOF'` with a
  download in its body: every reader took an option word to be one that begins with a written `-` or
  `+`, so `$X-c` was the FILE the shell runs and the string that FILE's parameter.
  `workflow_option_words.uncovered` reads a word whose leading expansions may print nothing -- `$X`,
  `${X:-}`, `"$X"`, `$X$Y`, `$(true)`, `$1`, `$@` -- as the option word written behind them, where
  that begins with `-` or `+`. The search for the `-c` string, the second walk's strings, the search
  for a value and the second walk's program on stdin read the words that way too, after reading them
  as written, and hand on the step's own words alone; the fetch reader takes the transfer the words
  then name where it has a URL, its stream beside the first. The reading has a switch of its own
  (`as_main`), because `main` has had #2889's rule on since that merged: with it off every reader
  answers as `main` does, and wherever it answered the job's floor reads `main`'s whole answer first
  -- the job with this reading off, #2889's floor in it -- so what `main` reports stands first and
  whole (an independent pre-review found fourteen steps a floor of #2889's one switch would have
  lost). Measured against `main` `c4690b3c`: on 421 rows in seven hunts with truth from eight parent
  shells, 249 rows a parent runs and `main` reads CLEAN report, 60 that run nothing are newly
  reported (the price above), 5 stay open (`main`'s own limits: a dynamic program beside no
  download, and `wget $""-qO-`, `$"-qO-"` and `{,}-qO-`), and no report of `main`'s is lost; on the
  14,322 rows of #2889's thirteen grids no row moves, under either marker (195 stay open on both
  trees, as #2889 left them); with the reading off the findings equal `main`'s byte for byte on
  240,847 rows in 111 sets, in strict mode too; where it answered, 550 rows, the head reports more
  in 458 and loses none; in 36,000 fuzzed steps a third of whose option words are fronted the job
  loses no report of `main`'s -- the first pass alone reads 221 fetcher steps quieter, and the job's
  floor keeps `main`'s marks in every one -- and reports 648 more, 116 of which a parent runs. The
  price, as #2889's: the guard follows no value, so `X=x; sh $X-c '...'` is reported and runs
  nothing; a quoted or escaped `$` reaches the readers unquoted; an expansion that always prints
  (`$0`, `$_`, `${#+c}`, `<(...)`) is read as any other; and a word after such a word is read as one
  that may be the string or a value, as its written twin is on `main` (`bash
  ${TOOL}-${VERSION}/install.sh "$PREFIX"` beside a download is reported, as `bash
  -${VERSION}/install.sh "$PREFIX"` is).
  `workflow_guard.py` and `workflow_options.py` are untouched.

- **Workflow reader reads a call of a function the step defines as the body's shell reading the
  call's input, and as the body's use of the file (#2973, #2982).** `f() { bash -s; }` ⏎ `curl … |
  f` ran the download under every parent and read CLEAN: the fetch's consumer is the call's command
  word, `f`, which names no executor. And `f() { sh tool; }` ⏎ `curl -fsSLo tool …` ⏎ `f` ran it and
  read CLEAN: the use reader weighed a body's stage as written only on a call that passes the file,
  and a body before the fetch is one the walk never reaches.
  `workflow_called.CalledFetches.consumers` now puts, where a call stands behind a fetch -- or a
  bare `{` or `(` that opens a group on its own -- the stage of the body (the group's statements,
  and the bodies they call, eight deep) that reads the call's standard input as a shell: the first
  such stage, or the first behind one that pipes on (`cat | sh`, `tee log | sh`); one reading a file
  or a heredoc of its own, or no shell at all, is passed over, fail-closed. One price, named: where
  the call redirects the fetched file in, a body whose shell runs a file other than the call's input
  (`f() { sh other; }` ⏎ `f < tool`) is still read as the call's consumer, as `main` reads `sh other
  < tool` -- an over-report, fail-closed. The stage carries the call's own input (`with_call_stdin`:
  the pipe, a file, a here-string, the descriptors its redirections leave), and
  `workflow_guard._walk` hands the fetch's following stages and a stage's substitutions through it
  (`f <<< "$(curl …)"`, `f < <(curl …)`). `workflow_uses._function_use` weighs each body stage as
  written on any call, with the call's input (`f < t`). The kit's twenty S9 rows and Z01 report
  under every setting; s9.benign (a body that counts lines), the group and inline controls and Z02
  read as they did; a piped group on lines of its own with a plain shell inside, CLEAN on `main` by
  the same cut, reports now. Differential on the forge, c4d29f3b against main c3528daa on 27,020
  rows (the 26,982-row kit and 38 of this PR's own): 0 failures, **0 REPORT->CLEAN cells**, 26,995
  rows identical, **25 rows CLEAN->REPORT** (185 cells) and nothing else -- the kit's twenty S9
  rows, Z01, its check-between twin (an unbound `sha256sum -c sums || exit 1` between the fetch and
  the call: reported as `main` reports it before a plain `sh tool`, no `sums` written), the kit's
  owntw:AV036 (`f() { sh "$@"; }` ⏎ `f /dev/fd/3 3< tool`: the body's `sh` on the call's descriptor,
  runs), and the two own-line piped group rows. No REPORT->REPORT change. The first run, at
  2ec9f11b, had moved ten more rows of the halves kit's `xr.*.function` family -- a body that holds
  the fetch behind a run of the file, called once, which runs nothing -- and that is 668d15cb's fix
  (the definition must close before the fetch); 4,379 s wall on eight shards at nice 10; run 2, at
  668d15cb, moved the same 25 rows (4,475 s). `tests/test_workflow_called_bodies.py`.
  `scripts/workflow_called.py` is 589 lines (+98), `workflow_guard.py` 629 (+5), `workflow_uses.py`
  597 (+7).
- **Workflow guard fails closed when a whole-word expansion may name `wget`'s output
  (#3034).** `X='-O tool'; wget $X URL; sh tool` read CLEAN under all five `shell:`
  settings while every truth runner wrote and ran `tool`; so did the quoted attached form
  (`X=-Otool`), an unquoted substitution, a bare `-O` before a written name, and the row whose
  checksum names the URL basename that was never written. The file reading now refuses a bounded
  basename where an expansion operand stands beside a written-scheme URL and stdout has no pipe or
  redirect, yielding the existing unresolved-transfer finding. That reading is under #2889's
  switch and therefore stands beside the old basename view; its separate stream reading opts out,
  preserving every direct-pipe report and leaving #3035's routed `tee`/redirect shapes pinned.
  The price, named: an otherwise unused `wget $OPTS URL` now reports; a `wget` whose words hold an
  expansion stays reported even where a bound checksum of the named file precedes its run, as
  `curl` already does; and so do #3045's two dynamic process-substitution rows through the
  unresolved file view (their direct stream binding remains the more precise follow-up). Two
  unknown operands with no written URL remain bounded CLEAN.
  Local differential on 14 rows under five settings and both guard passes: the five issue rows,
  unused-options price and two #3045 rows move CLEAN -> REPORT (80 cells, 40 in the job reading),
  six controls are unchanged (60 cells), and 0 cells move REPORT -> CLEAN.
- **Workflow compound depth stays balanced after a function definition (#3069).** A definition
  such as `f() { :; }` was read as an opening statement with delta zero and a later `}` with delta
  -1. The negative depth made a subsequent brace group, `if`, or `while` lose the pipe or redirect
  on its own close, so downloads inside it read CLEAN. `_compound_delta` now uses the existing
  function-syntax reader to count every compound opener after `f()` / `function f` in the header's
  statement: both the structural `{` and an immediate `if`, `while`, `for`, or `until`. Twenty-three
  issue shapes—including multiline and consecutive definitions, each keyword-body form, nested
  groups, pipes, and a file redirect—now report under all five shell settings; this also retires
  #3050's named `{ f; } | sh` limit. A nested one-line definition remains a named CLEAN limit of
  #2975 part A rather than treating its inner header's `{` as an ordinary group. The #3034 wget
  expansion rule also distinguishes a fetch stage's own output from a pipe or redirect inherited
  from its enclosing compound: five definition/compound interaction rows keep `main`'s REPORT, the
  group redirect, tee and discard twins now report, and a harmless inherited `| cat` is the named
  fail-closed price; the corresponding stage-owned outputs remain #3035's CLEAN limits. A
  subshell's trailing redirect is attached to its inner stage, so its redirect and discard rows
  report too; the indistinguishable `( wget $X URL > tool )` is the named fallback price. Local
  differential on 47 pinned row IDs (46 distinct scripts), under the direct reader plus five job
  settings: 180 CLEAN -> REPORT cells across 30 issue/price rows, 102 unchanged cells across nine
  prior controls/limits, five interaction IDs and three #3035 limits, and 0 REPORT -> CLEAN cells.

- **Workflow reader keeps a stage's second `${…}` word whole where it still stands before the
  command word (#2976).** `curl -fsSLo t …` ⏎ `${Y:+/usr/bin/env true} ${Z:+/usr/bin/env true} sh t`
  ran the download under every parent and read CLEAN: `shell_split._split` kept a `${…}` with bare
  blanks whole only while no word kept whole stood in front of it (#2856 round 8's one command word;
  the #3002 round's `leads` flag stopped at a word kept whole, naming this as #2976's), so the first
  word was read whole, the second cut at its blanks, and the reading in which both are nothing --
  `sh t` -- was never read. The flag now carries past a word kept whole as it carries past any word
  bash may make nothing of, so a `${…}` word is whole wherever it still stands before the command
  word; the round-8 invariant holds -- once the command word is set, every later `${…}` word is
  `main`'s split words -- and `shell_command._command_result` reads the second word as it reads the
  first (the empty half on to the next word, the W half to its words). The kit's six rows (s7.two,
  s7.three, s7.two-fetch, s7.two-pipe, s7.two-same, s7.two-sudo) report under every setting; s7.one,
  s7.sudo-two, s7.two-default and s7.two-check read as they did. The price, named: both halves of
  every such word are read whatever the step sets (#2856 round 13), so `Y=1` ⏎ `${Y:+…} ${Z:+…} sh
  t` (s7.two-set, nothing runs) now reports as its one-word twin did on `main`; a read that knows a
  name set for sure before the stage is #3077's. Differential on the forge, b449b260 against main
  1cfb16de on 27,010 rows (the 26,946-row kit and 64 of this PR's own): 0 failures, 0 REPORT->CLEAN
  cells, 26,139 rows identical, 156 rows CLEAN->REPORT -- 150 where a parent runs (138 of them the
  halves kit's rows that carry `${S:- } $T ${U:+sudo -E} sh -c '…'`, the #3002 shape whose pin named
  #2976), 6 where nothing runs (s7.two-set and five set-before twins, the price) -- and 717 rows
  REPORT->REPORT with a finding added or sharpened. `tests/test_workflow_second_whole_word.py`, and
  the splitter's side in `tests/test_shell_reader.py`; the two pins of the named limit (#2954's in
  that file, #3002's in `tests/test_workflow_words_that_are_nothing.py`) move with it.
  `scripts/shell_split.py` is 391 lines (+1, the comment); the reader's other modules are untouched.

- **Skill: `description`/`whenToUse` scoped to what Panopticon is -- a comprehensive, heavyweight
  multi-agent audit, not a default review.** The frontmatter listed "code, pull requests, branches,
  security posture, test quality, architecture, or database surfaces", which reads as "use for any
  review" and drew agents to Panopticon as a first-reach tool for small or routine work. The line
  now names the shape -- discovery, scouting, parallel specialized reviewers, a validated CI-gating
  synthesis -- and says to reach for it when breadth and depth justify the cost. The line keeps the
  `Use when` trigger form, so `test_skill_md.py`'s trigger-only/host-neutral guard holds. No
  behaviour change; `dispatch` still mirrors `whenToUse` from the description.
- **CI: the `test` job timeout is 60 -> 90 minutes (stopgap, #2933).** The 3.11 matrix leg
  was cancelled at the 60-minute job limit when its parallel pass ran slow under runner
  contention, leaving no room for the serial timing pass. 90 minutes restores headroom while
  the suite stays unsharded, and drops back once #2933 shards it.
- **CI records per-test durations for the coming shard split (#2933).** The parallel test
  pass now runs under `pytest-split`'s `--store-durations`, writing `.test_durations` and
  uploading it per Python version. The data lets the eventual shard split balance groups by
  measured time rather than test count; no gate or behaviour change.
- **CI: the test suite is sharded (#2933, rough first cut).** One job per Python version ran
  both passes, and the 3.11 leg took 18 to 56 minutes depending on runner contention. Now
  `test-cov` (3.12, unsharded) carries both passes, the single 90% coverage gate and the
  complete `.test_durations` profile; `test` runs the parallel pass for 3.11/3.13/3.14 in two
  groups balanced by the committed `.test_durations` (`pytest-split`, `least_duration`);
  `test-serial` runs the timing-bound tests alone on a fresh runner; and `tests-passed` is the
  one always-reporting gate over all of them, so branch protection names a single check from
  here. Coverage is interpreter-independent in this repo (no version-gated branches), so gating
  it on one version loses nothing. The matrices no longer fail-fast, so one red leg no longer
  cancels the others. Expected: about 12 minutes per 3.11 shard.
- **Workflow reader: a written path a pattern, a `cd`, a link or `/proc/self/root` gives names the
  descriptor it reaches (#3051).** `curl -fsSL URL > /dev/stdou[t] | sh`, `cd /dev` then `> stdout |
  sh`, `ln -s /dev/stdout o` then `> o | sh`, and `> /proc/self/root/dev/stdout | sh` read CLEAN
  while every shell ran the download (the pattern: under bash): #2744's reader read a written path
  as written. `output_alias_fd` now reads an unquoted pattern bash expands as the one listed
  descriptor name it matches, where it matches one (dash expands no redirection's pattern, a price
  under `sh`), and drops `/proc/self/root` and `/proc/thread-self/root`, the process's own root, in
  front of a path as often as they stand; and the stage's redirections ask `sources` for a written
  path as they do for a read one (#2919), so a `cd` or a link the step may have made adds the
  descriptor's reading beside the file's, fail-closed as the reads are (a `cd` in a subshell, or one
  a later `cd` replaced, still counts: two prices, pinned). Measured on 26,946 rows, `main` f5c66d7f
  against this change, under each of the five `shell:` settings, in three readings (the job, its
  main pass, its walk pass) and, for a row of 2 to 12 lines, in four step forms beside the one-step
  reading: 26,924 rows read the same, byte for byte -- #3064's kit of 26,836 and #3050's 63 among
  them -- and 22 move CLEAN -> REPORT (390 cells): the issue's 16 rows whose truth runs (the four
  patterns, `>` and `>>` to `/dev/stdou[t]` and `/dev/fd/[1]`; `cd /dev` then `> stdout` and `cd /`
  then `> dev/stdout`; `ln -s /dev/stdout o` and `ln -s /proc/self/fd/1 o` then `> o`; eight
  spellings through the own root, `-o` and a `tee` operand among them) and six twins (`2>&1 >
  /dev/fd/[2]`, `2>&1 > /proc/self/root/dev/stderr`, `cd /proc/self/root` then `> dev/stdout`, `ln
  -sf`, and the two prices, `( cd /dev )` and `cd /dev; cd /tmp`); none moves the other way or
  changes a finding it had. The 160 cells of those rows that stay CLEAN are the pattern rows under
  `sh` and the `cd` or link rows split so the `cd` or link is a step of its own. 1,996,230 cells, 0
  failures. Limits, pinned: `-o o` behind a link (`stdout_named` asks the path alone), and a link to
  a link (`sources` follows one). Sizes: shell_reader.py 466 -> 484.

- **Workflow reader: a function that streams a download is read where a shell reads its output
  (#3050).** `f() { curl -fsSL URL; }` then `f | sh` -- and `sh <(f)`, `eval "$(f)"`, `sh -c
  "$(f)"`, `f > t; sh t`, a download helper `dl() { curl -fsSL "$1" -o "$2"; }; dl URL t; sh t`, a
  body of several statements, and a function the body calls -- read CLEAN while every shell runs the
  download: the stream rule asked the stage's command, the function's name, and a `$(f)` was a
  substitution the guard did not follow into the body. A call of a function the step defines is now
  read as the body's fetches where the call stands (`workflow_called.CalledFetches`, the walk): the
  last stage of each statement of the body, and of the bodies it calls `_DEPTH` deep, with the
  call's words in its positionals (`$1`, `"$1"`, `$@`; in single quotes none). A stage whose output
  leaves on the function's standard output -- `stdout_to_pipe` at every link, so `> /dev/null` and
  `g() { f > /dev/null; }` leave nothing -- takes the call's stage, so the call's pipe, substitution
  or redirect is its consumer, and its own redirects read as the inline twin's do (`2>&1 >
  /dev/stderr` streams, `> /dev/stderr` does not, #2744); one that writes elsewhere keeps its own
  stage. A file the body names as written (`-o t`) was read at the definition and is not read again
  at the call; a wrapper in front of the name runs no function (`env f`); a definition after the
  call is no function yet. Measured on 26,899 rows, `main` 04e06272 against this change, under each
  of the five `shell:` settings, in three readings (the job, its main pass, its walk pass) and, for
  a row of 2 to 12 lines, in four step forms beside the one-step reading: #3064's kit of 26,836 rows
  reads the same, byte for byte, and of this lane's 63 -- the issue's 17, their 14 context rows, 32
  inline and compound twins -- 27 move CLEAN -> REPORT as one step (135 cells: 11 of the issue's 12
  CLEAN rows, 12 of the 14 context rows, and `f 2>/dev/null | sh`, `f | tee t | sh`, a body of
  several statements and a body with `&&`), each as its inline twin reads, and none moves the other
  way or changes a finding it had; split one step a line they stay CLEAN, a function not crossing
  steps. 1,992,705 cells, 0 failures. Limits, pinned: a download held in a variable (`x=$(f)`, `eval
  "$x"`: `workflow_forms.carried` reads `$(f)` as no fetch), a body's own `| tee t` (the file, not
  the stream), and a `{ f; } | sh` group behind a definition, whose consumer the compound reader
  loses as it does the inline group's. Sizes: workflow_called.py 388 -> 491, workflow_guard.py 586
  -> 601.

- **Workflow guard recognizes bounded, named download clients (#2829, adapter slice).** aria2c,
  Axel, FreeBSD `fetch`, HTTPie `http`/`https`, `gh release download`, network `git clone`, and a
  direct `pip download --no-deps` archive now bind the URL to the file or fetched tree their own
  option grammar names. Documented stdout forms bind a following shell, exact checks clear exact
  files, and an unknown
  option fails closed as an unresolved transfer. Tool-specific controls keep diagnostics, HTTPie
  offline/quiet output, plain local clones, non-download subcommands, and literal `-` output files
  clean.
  A file checksum cannot bless a cloned tree, including one moved or copied before execution;
  server-chosen HTTPie filenames and dependency- or index-selected pip artifacts remain
  deliberately unresolved; the raw-stream complement is the next entry.
  The Dockerfile integrity suite documents one owner-accepted exception: the exact RustSec
  `advisory-db` clone into `/home/scanner/.cargo/advisory-db` is fresh-required security-advisory
  data, not a binary, and checksum-pinning it would stale the advisories the scan depends on. No
  other recognized fetch is exempt.
  Across 165 targeted cells under five workflow shell settings, report cells rise 15 -> 105 with
  90 new detections, no REPORT -> CLEAN cell, and no pre-existing reason lost; `aws s3 cp` stays
  CLEAN while `gh release download` moves to REPORT in all five settings.
- **Workflow guard fails closed on raw network streams handed to executors (#2829, network
  slice).** `/dev/tcp` and `/dev/udp` input, connecting `nc`/`ncat`/`netcat` and `socat` forms,
  `openssl s_client`, and foreign one-liners naming `urllib`, `requests`, HTTP modules or `fetch(`
  now become destination-less fetch records when their bytes feed a shell directly, through
  pass-through stages, inside a literal child-shell body, or through command/process substitution.
  Explicit netcat/socat listeners, other OpenSSL subcommands, plain foreign code, redirected output
  and producers not feeding an executor remain clean. The descriptor form
  `exec 3<>/dev/tcp/...; cat <&3 | sh` is paired conservatively: because the flattened reader does
  not retain descriptor numbers across statements, a hidden close or reassignment can over-report.
- **Workflow guard keeps an explicit stdout download through an adjacent `tee` (#2916).** `curl`
  or `wget` naming `-`, `/dev/stdout`, or descriptor 1 now binds the file `tee` writes before the
  stdout marker is discarded; `/dev/null` and an inferred remote filename `-` remain non-streams.
- **Workflow guard recognizes four more shells that consume downloaded programs (#2792).** `csh`,
  `tcsh`, `fish`, and `mksh` now bind fetched stdin and file operands without claiming support for
  their command-string option grammars; non-shell consumers and unsupported option forms stay clean.
- **Workflow guard resolves fetch commands held in array command words (#2770).** A whole
  `${array[@]}` or `${array[*]}` command word is read through the step's value table when an
  alternative starts with a modeled fetcher; scalar defaults and unrelated dynamic commands keep
  their existing boundaries.
- **`scripts/workflow_guard.py` splits the judgment of one fetch into `scripts/workflow_defect.py`
  (for #3050, #3051 and #2433, reader lane).** A pure move at the module's size: 700 of its 700
  lines, before #3040 and after it. Two pieces move, each byte for byte with the comments above it
  and in their old order. Lines 405 to 422 (of `main` after #3040) hold the three reasons a checksum
  the job ran clears nothing (`_SOFT_STEP`, `_UNSHARED_IF`, `_UNSHARED_BRANCH`) and `_unshared`,
  which picks the half of a check's condition that a use lacks. Lines 427 to 521 hold
  `_runs_after_failure`, `_binds` (whether a check may clear a use) and `_defect` (why one fetch is
  unverified). The new module imports nothing from `workflow_guard`, which imports all seven back
  under their own names. Each of the new module's 14 imports is the import `workflow_guard` held, so
  every name the moved code reads is the object it read before. `uses as _uses` stays importable
  from `workflow_guard` for `tests/test_dockerfile.py`. No caller moved and no test moved. The tests
  swap five names on `workflow_guard`: `_job_defects`, `read`, `_defects` and `statements` by patch,
  and `folds` by assignment. The new module binds none of them, so each swap still reaches every
  lookup. The step walk stays where it is, because it looks up `statements` there. The new test
  module holds these facts. No verdict changes, on 26,836 rows: this lane's kit, the #2942 seat's
  three samples, and 360 rows that put a checksum in a branch its use is not in. Every finding of
  every row, its name and its reason, is the same under `main`'s scripts (d8581828, after #3040) and
  under the move's. That holds under each of the five `shell:` settings and in each of three
  readings (the job, its main pass, its walk pass). Each row is read as one step and, where it has 2
  to 12 lines, also as a job of one step a line in four forms: no `if:`; every other step under
  `always()`; every step but the last under one `if:`; and every step but the last under
  `continue-on-error: true`. That is 1,989,000 cells holding 1,570,117 findings under each tree. Of
  the job's 619,284 findings, 533,960 are `_defect`'s, and 28,180 carry a moved reason: 15,497
  `_SOFT_STEP`, 12,203 `_UNSHARED_IF` and 480 `_UNSHARED_BRANCH`. The two dumps are equal byte for
  byte. The guard's command line, run as a script over 4,635 jobs, prints the same 4,256 findings
  under both. Sizes: 700 -> 586, and 138 for the new module.

- **Workflow guard retires a carried stdout download after a certain same-shell replacement
  (#2437).** A plain `x=1` or `unset x`, an assignment in `{ ...; }`, and an assignment in a
  function the step then calls all left `x=$(curl ...)` held at a later `eval "$x"`; a literal
  argument `{`, balanced `{}` arguments, and a line-only closing `)` exposed the same stale
  answer through either the carried-download reason or #2483's generic dynamic-program fallback.
  The carried-value walk now records the exact `(statement, variable)` where an expansion-free
  replacement proves that fallback cannot be the download, and the existing quiet reason carries
  the variable metadata needed to remove only that reason. A brace compound is read as the step's
  shell unless its enclosing list can skip it, a boundary redirection can stop it, or the shell
  forks it. A directly called function contributes
  only caller-visible, unconditional assignments from one top-level definition that still exists;
  a local, return path, branch, nested compound, child definition, `unset -f`, `eval`/source, or an
  intervening known function keeps the old value fail-closed. Failed redirections, unseen writes
  (`read`, arithmetic and parameter assignments), tilde expansion, aliases and traps retain the
  generic reason. The child and skipped controls still
  report, byte for byte: a 675-cell extension covering those boundaries under three fetch forms,
  five uses, and five `shell:` settings is identical to `main`.
  Across the 2,175-cell target/control cross-product against `main` 1cfb16de, 1,275 reports are
  identical, 780 target reports become CLEAN, no CLEAN row becomes a report, and 120 reports keep
  reporting with a narrower reason. Those 120 are the eight brace/function/literal target
  spellings printed through `printf ... | sh`: the stale carried reason leaves while the existing
  conservative printer fallback remains, a retained price. Runtime truth on Bash 3.2.57, GNU Bash
  5.2.21 in default and POSIX modes, and dash suppresses the payload for all seven target families
  and runs it for all seven must-trip controls. The state layer moved from the 700-line
  `workflow_forms.py` into `workflow_carried.py` (441 and 655 lines) so the new proof stays below
  the flat-module ceiling; the compatibility imports remain in `workflow_forms`. Review round 2
  found that the performance gate used a file destination where the holder uses stream capability:
  a wget option supplied through `$WOPTS` may write stdout while its parallel file reading names the
  URL basename. The gate now calls the holder's own assignment predicate, restoring the carried
  verdict for that form while file-only fetches retain the fast path. Replacement state is also
  shell-aware at a POSIX special-builtin prefix (kept under the two `sh` postures, discarded under
  the three Bash postures), and stays fail-closed after a Bash nameref target, a possibly-readonly
  name, `time` around an assignment, `command read`, or a dynamic command/function call. On the
  review seat's 189 rows under five shell settings (945 cells), 675 remain REPORT and 30 remain
  CLEAN across `main`, round 1 and round 2; 139 intended REPORT -> CLEAN cells remain, and round 2
  restores all 101 unsafe round-1 CLEAN cells to `main`'s REPORT, with no errors. The 150-line,
  150-call file-fetch timing guard still passes; the measured stdout-fetch state pass costs about
  14% over `main`, the bounded cost of tracking values that can actually carry a download. Review
  round 3 carries a certain called body's global `readonly` or `declare -gr` attribute back to its
  caller, so an assignment that can fail there cannot retire the held download; local and child
  attributes still do not escape the body. Both review rows and their late-call control report
  under all five shell postures. Review round 4 applies that rule fail-closed when either the call
  or the caller-visible readonly declaration is conditional, nested, redirected, or found through
  multiple definitions. All seven review shapes now REPORT under all five shell postures; a prior
  pipeline call also retains #3083's finding and the later eval refusal. Dead and child calls,
  local attributes, and a replacement made in the body before readonly remain CLEAN. A
  caller-side assignment after that last control conservatively over-reports because the readonly
  makes the assignment uncertain. After folding #3086, the expanded 1,000-cell review matrix has
  811 cells that stay REPORT, 139 intended cells that stay CLEAN, 15 controls that stay CLEAN, and
  35 round-4 target cells that move from CLEAN to REPORT. The 960 previously banked cells and all
  120 workflow-guard cells from #3083 are byte-identical. Round-4 module sizes are 699 lines for
  `workflow_carried.py`, 607 for `workflow_called.py`, 441 for `workflow_forms.py`, and 638 for
  `workflow_guard.py`. Review round 5 makes the skip exception a proof: negated conditions and a
  step-defined `true` or `false` cannot prove a call dead. A dynamic command word now makes later
  plain replacements uncertain for the rest of the step, and the once-per-body attribute scan
  reads readonly declarations folded into one-line nested definitions. The complete 54-row review
  seat has 270 cells under the five shell postures: 195 expected reports and 75 expected clean
  readings, with no mismatches. Exactly the 11 rejected rows, 55 cells, move from round 4's CLEAN
  to REPORT; all other seat cells keep round 4's answer. An expanded 1,150-cell differential keeps
  all prior 1,000 cells byte-identical, moves 75 target cells to REPORT (the 11 rows plus nested
  declaration spellings and a redefined-`true` boundary), and leaves 70 clean control cells plus
  the five accepted `while false` reports unchanged. The cached scan keeps the existing serial
  cost gate green; alternating round-4/round-5 measurements were +4.6% for the file-only shape and
  -5.7% for the stdout-holder shape. Round-5 module sizes were 677 lines for
  `workflow_carried.py` and 663 for `workflow_called.py`; the other two remained 441 and 638
  lines. Review round 6 follows a known function command folded behind an inner definition's
  opening brace as a possible transitive call, rather than losing that call with the nested
  function header. A certain `return` ends only the body at its own function depth, so a nested
  body's return cannot stop the outer body's readonly scan. In a 285-cell round-5/round-6
  differential, all 270 banked seat cells are byte-identical, Q14 and Q20 supply the only ten
  CLEAN-to-REPORT changes, Q21 remains REPORT under all five shell postures, and no cell errors.
  Review round 7 takes option A: one command-view enumeration applies the call, status-shadow,
  negation, dynamic-command and readonly proofs at every brace depth, including definitions folded
  into an outer header stage. A nested redefinition of `true` now defeats the dead-branch proof,
  and a dynamic command inside an inner function makes the reachable body unknown; nested calls in
  pipelines, background lists and parenthesized bodies remain CLEAN. In a 1,515-cell replay of all
  posted seat rows, only W609b and W616 change from CLEAN to REPORT under the five shell postures.
  Final module sizes are 678 lines for `workflow_carried.py` and 686 for `workflow_called.py`; the
  other two remain 441 and 638 lines.

- **Workflow guard applies a prefix assignment after its command's words expand (#2433).**
  `x=$(curl ...) eval "$x"` and its `sh -c` twin reported as handing the new value straight to
  the executor, although the live `$x` expands before the assignment applies; both now read CLEAN,
  as does a prefix before `true`, while `x=$(curl ...); eval "$x"` remains the must-trip control.
  The reader gives each quoted dollar its own live-double-quote provenance, so embedded strings and
  equal-looking arguments retain their lexical distinction: single-quoted and escaped references
  are re-read after the prefix applies and still REPORT. The hand-off follows only a substitution
  that contributes to the final scalar assignment; a replacing assignment drops earlier values,
  while `+=` keeps them. A live reference can still read the old value, which remains reported when
  an earlier statement supplied a download. The issue's claim that every prefix expires with its
  command has a POSIX boundary: dash and Bash POSIX mode retain assignments before special builtins.
  The guard therefore carries those values to later commands, while `command eval`, `unset x`, and
  `export x=...` discard or replace them as the shells do. Conservative readings remain for an
  executor with no known script word and for a program string whose construction loses quote
  provenance. On a 154-row cross-product, the 63 base-REPORT/head-CLEAN rows produced zero payload
  runs in 189 executions across Bash 3.2.57, GNU Bash 5.2.21, and dash. Eight additional rows now
  report; all eight run under dash and Bash 5.2.21 in POSIX mode and stop under both default Bash
  versions.

- **Workflow reader reads an expansion in a shell's option word as text the word does not write
  (#2889).** `X=c; sh -$X 'curl ... | sh'` runs the string under every parent shell and read CLEAN,
  and so did `HOME=-c; sh ~ '...'`, `sh -$(echo oc) errexit '...'` and `wget $(echo -qO-) URL | sh`.
  The readers of the programs lane asked an option word for its letters, and `-$X` writes none: they
  read the NAME's instead, so `-$cmd` was a `-c` and `-$s` was not. #3020 gave a lifted `$(...)` in
  such a word both readings a shell may give it; this is that rule for every other expansion, in
  four parts. A parameter reference in an option word -- `$X`, `${...}`, `$1`, `$@`, `$-` -- is
  text the word does not write, as a marker is (`workflow_option_words`), so every reader of #3020
  reads the word both ways and a name's letters are no option letters; a reference that prints
  digits alone (`$#`, `$?`, `$$`, `$!`, `${#X}`) stays written. A word that holds an expansion may
  print an `o` or an `O`, which takes the next word: each word after it that may be a NAME may be
  its value, however many, at every option word the walk passes -- one search beside `main`'s own
  walk past the options (`_reached`), `main`'s operand first -- and a refusal by NAME is read only
  from an `o` written before the word's first expansion (`X=O; bash -c${X}o extglob errexit '...'`
  runs the string, and read CLEAN as a refusal). No table of names is asked: bash's `-O` takes a
  shopt name and zsh's `-o` one of its own, so a word shaped as a name may be one. A tilde alone
  (`~`, `~+`, `~-`, `~1`) is a value, as `$X` is, read beside `main`'s reading of it as an operand.
  And `wget` handed a whole-word expansion may be handed `-O-`: where its stdout is piped the
  stream view is added, and the file view stays `main`'s. Every new reading stands BESIDE `main`'s,
  never instead of it -- and since a reader handed more may still choose a quieter reading of a
  step (an independent pre-review of the first build found 13 shapes `main` reports that it read
  CLEAN: two `-c` strings joined into one, a quiet stdin hand-off before the loud reason, a
  candidate where the dynamic program was), the JOB is the floor. The rule has one switch
  (`workflow_option_words.ruled`, off under `as_before`) that every reader it changed answers
  through, and where it answers in a job, `job_defects` reads the job again with it off and keeps
  those findings first and whole (`passes`; in strict mode a text only the rule reads that the
  reader refuses leaves `main`'s reading the answer). What `main` reports is reported, in `main`'s
  words, by construction: with the rule off the findings equal `main`'s tree byte for byte wherever
  `main` answers, on 224,074 rows -- the grids, my standing sets, the #2942 seat's, and the first
  pre-review's own texts -- where the rule's reading alone would have read a setting `main` reports
  CLEAN on 305. The walks are loops that read each word a bounded number of times (a standing
  test), and the readers they feed look words up in sets: a command of 8,000 option words reads in
  seconds (the first build took 178 s on 200 pairs and raised RecursionError at 1,100 words). The
  floor's price is that second reading, about 1.6x over the cost sets: #3020's and #3019's
  grids hold such a word in most jobs, my standing sets in almost none, and none of the seat's sets
  or of this repository's workflows does. The rule's price was
  measured and ruled before the code: the guard follows no
  value, so a word that MAY spell `-c` is read as one whatever the step assigns -- `X=e; sh -$X
  '...'` is reported and runs nothing, as its whole-word twin `X=-e; sh $X '...'` has been since
  #2344. On 14,322 rows in 13 grids with truth from eight parent shells, the rows a
  parent runs and the guard read CLEAN go 699 -> 195, each one left another
  issue's or open with its letter written out too; 507 rows that run are newly reported
  and 1,089 that run nothing, of which 937 are steps that fail where they stand (the
  shell takes the program text for a FILE's name) and 139 more are the `X=s` rows, whose
  string is a positional parameter; no report of `main`'s is lost, and no mark depends on a
  marker. The issue's own rows -- 36 of PR #2858's round-5 matrix and round 9's
  tilde case -- all report. Left for other issues: a `$` command word whose cluster is not its
  first word (#2671, #2900), three shapes of `wget` (#3033, #3034, #3035), four families a probe
  of the rule's own nouns found open on `main` as well -- an expansion in FRONT of a written
  option word (`sh $X-c '...'`, #3042), a substitution where the `-c` string stands (#3043), the
  value of a written `-O` (#3044), a stream read through a `<(...)` (#3045) -- and the tightening
  that would follow the step's own assignment, which needs the value table.
- **Workflow reader: the other words bash makes nothing of in front of a command (#3002, #3007,
  #3038).** `$T ${S:+sudo -E} sh -c 'curl ... | sh'`, `${S:- } sh -c '...'`, `${SUDO:-sudo} -E sh
  -c '...'`, `$SUDO echo '...' | sh` and `S=command; ${S:-sudo} eval '...'` each read CLEAN under
  every `shell:` setting while the parent shells ran the pipeline: three holes in one reader,
  `shell_defaults._optional`, which drops a `$` word in front of a name it knows. It kept only a
  stage's first `${…}` with a bare blank whole, and read an empty default but not one that is only
  a blank (#3002); it dropped a default naming a wrapper only where the very next word is a known
  name, and knew no printer behind a dropped word (#3007); and it read such a default as its
  wrapper whatever the step set its name to (#3038). The limits #2997's and #3003's fixes pinned as
  shared with `main` were the same reader's: the other words that are nothing with their name
  unset -- `$1`, `$@` and a double-quoted `"$@"`, an array, an indirection, a pattern taken off, a
  substring, a case change, a default that holds one more name, an alternate of any of them. The
  second walk reads them all now, **in folds of its own** (`_drops`, `_masks`): every fold `main`
  reads is read as it was, and each once more with these words read as nothing, so the guard
  reports where either reading does and the main pass is `main`'s. That is what keeps a check
  behind such a word from taking a report (#3037's class): a first port that dropped the words in
  every fold of the second walk turned 195 of 4,960 check rows from REPORT to CLEAN, and this one
  turns none. The reader now says where a kept word stood whole in double quotes (`double`), as
  `'$@'` is two characters; `_split` keeps a `${…}` whole behind words that may each be nothing;
  and the names a job's steps set to `command`, to `builtin` or to nothing are read beside the
  wrappers they define (`shell_wrappers.set_to`). Five pins move from limit to fixed, three of them
  by the coordinator's ruling as they name no issue; `shell_command.py` stays at 699 lines. Against
  `main` on 12,502 rows with 16-run truth -- the three issues' kits, a hunt of the new rule's whole
  grammar, a hunt of checks behind each new word, and every row the new tests assert: **no cell
  goes from REPORT to CLEAN**, the main pass's own marks move on none, and 15,139 cells report that
  a parent runs. The price, named and pinned: a form dash refuses reports under the two `sh`
  settings too, as #2997's `source` does (the reader has one grammar); a word is read as nothing
  whatever the step did to its name, so `set -- echo; $1 sh -c '...'` reports though it only
  prints; and a check the guard does not credit still stops the step where its written twin
  reports the same. Left for their own issues: a substitution that prints nothing (#2693), two
  references glued (#3016), `coproc` (#2894), a quoted reference to a name the step set (#2769),
  and the shapes the hunt found and this PR pins as limits, a double-quoted default naming a
  wrapper (`"${SUDO:-sudo}" sh -c '...'`), a `$` word where a default wrapper's own words end and
  an alternate naming a wrapper in front of its own words among them.
- **Workflow guard binds downloaded files whose bytes become a shell program (#2428).** After
  `curl -o tool …`, `eval "$(cat tool)"`, `sh -c "$(cat tool)"`, and
  `echo "$(cat tool)" | sh` reported only through a generic dynamic-program fallback, which also
  reported the unrelated `cat other.sh` twin and could not name the file a checksum must gate;
  `bash <(cat tool)` remained CLEAN. A new file-reader layer now carries the exact inputs of
  `cat`, `head`, `tail`, `sed`, `tr`, and Bash's `$(< file)` shorthand from a command substitution
  to the `eval`/`-c`/printed program that executes their bytes. The same source binding follows an
  input process substitution used as a shell or `source` script operand. A checksum of that file
  ahead of the handoff clears it and one after the handoff does not. The existing generic verdict
  remains beside the exact source-bound verdict so the change is a strict reporting superset; an
  unrelated reader beside a download keeps that generic verdict, while a job with no download
  stays CLEAN. Narrowing that pre-existing generic over-report is tracked separately in #3059.
  Dynamic reader paths, unsupported reader arguments, output
  discarded inside the substitution, in-place `sed`, non-stdin descriptors, and a reader file an
  earlier redirect or bounded writer generated retain the generic fail-safe. `shell_text.Process`
  now records `<` or `>`: the input form binds, while `bash >(cat tool)` stays CLEAN as runtime
  does; the older printer rule's documented output-side over-report is unchanged. The narrower
  `bash < <(cat tool)` stdin-redirection form remains a pre-existing CLEAN gap. A 16-row
  no-network probe under GNU Bash 5.2.21, GNU Bash 3.2.57, and dash marked the payload for the
  direct command-substitution forms under all three, and for the process-substitution target
  under both bashes; dash refuses that syntax. It never marked the output-side or unrelated-file
  controls; the failing checksum control ran and stopped the payload under every shell.
- **Workflow reader: `cat` reads a download on redirected standard input (#2884; the pipe half of
  #2793).** `cat < tool | sh`, `cat 0< tool | sh`, `cat 3< tool <&3 | sh` and
  `cat 3<> tool <&3 | sh` read CLEAN although all four run the download: 32 of 32 runtime cells
  across eight parent-shell postures. `Stage.stdin_reads` now records the ordinary-file origins
  descriptor 0 finally reads, following opens, descriptor copies and moves, descriptor-path
  aliases, replacement and close in shell order; a heredoc replaces the origin too. That fact is
  separate from the broad `reads` and `writes` lists: an `N<>` path remains one write and one
  standard-input origin, while an unused side-descriptor read or a write-only redirect is not a
  `cat` input. `workflow_uses` adds those origins to a `cat`'s mentions only when its existing
  `_cat_reads_stdin` predicate says it reads standard input and its standard output still reaches
  the next pipeline stage. Thus a later fd-0 replacement, a file-only operand, an unused side fd,
  a write-only fd and disconnected stdout remain CLEAN, while `cat - other < tool | sh` reports.
  The predicate's documented conservative option price remains deliberate: 11 report-only rows
  (`-n`, `-b`, `-e`, `-E`, `-A`, `-l`, `--number`, `--number-nonblank`, `--show-ends`, `--help`
  and `--version`) account for 55 guard cells and zero of 88 runtime cells; the transforming
  options still expose the downloaded content, and distinguishing the two GNU informational
  options would make this shared GNU/BSD rule platform-specific. Six byte-preserving option rows
  (`-T`, `-v`, `-s`, `-u`, `--show-tabs`, `--show-nonprinting`) run in all 48 runtime cells. On a
  5,948-row targeted, product and fuzz differential, reports across five shell settings rise from
  2,535 to 9,715 -- 7,180 gained cells out of 29,740, with no lost verdict or reason. Six mutants
  show each boundary matters: substituting broad reads, substituting writes, dropping the `cat`
  stdin predicate, dropping the stdout-pipe gate, dropping `<>` input provenance, or dropping
  descriptor-copy provenance each fails its own pin. Copy-then-run and intermediate-command forms
  remain the unclosed parts of #2793.
- **Workflow reader: a written path of one of the stage's own descriptors (#2744).** `curl -fsSL U
  > //dev/stdout | sh` read CLEAN and runs under every shell: the reader knew `/dev/stdout` and
  `/dev/fd/1` as written, and descriptor 1 alone, so `> /proc/self/fd/1`, `2>&1 > /dev/stderr |
  sh`, `3>&1 > /dev/fd/3 | sh` and `2> t > /dev/stderr; sh t` (the download lands in `t`) read
  CLEAN too, and so did the issue's own rows, `tee //dev/stdout` and `tee /dev/stderr 2>&1`
  between a printer and a shell. `shell_reader.output_alias_fd` reads a path a stage writes as the
  descriptor of its own that it names -- `/dev/stdout`, `/dev/stderr`, `/dev/fd/N`,
  `/proc/self/fd/N`, `/proc/thread-self/fd/N`, in any spelling a kernel opens as that file:
  repeated slashes, `.` and `..` among them, a climb to the root -- and `_stage` sends what is
  written there where THAT descriptor points when the redirection is read: the pipe, a file,
  nowhere. Linux refuses `/dev/stdout/` and `/dev/fd/01`, which macOS opens, and macOS has no
  `/proc`; the reading is of either kernel, measured on both. The stage now says which descriptors
  feed the next stage (`Stage.pipe_output_fds`, the twin of `pipe_input_fds`), and two readers
  that asked the literal tables ask the reader by one line each, as the coordinator ruled:
  `workflow_printers._passes_through` for a `tee` operand that is the pipe (`writes_pipe`), and
  `workflow_fetch` for a `-o` that spells descriptor 1 or another descriptor on the pipe beside it
  (`stdout_named`: `curl -o //dev/stdout U | sh`, `curl -o /dev/stderr U 2>&1 | sh`). One pin of
  another lane moves by that ruling, the `Stage` shape from 12 fields to 13; the six-argument
  shape still builds. On a 635-row hunt with 16-run truth against `main`: 1,229 cells in 261 rows
  report that a parent runs, 10 in 2 rows stop reporting a file `main` took the path for (`curl …
  > //dev/stdout; sh //dev/stdout`: the fetch alone), and none goes from REPORT to CLEAN where a
  parent runs. The price, REPORT where no parent of that setting runs, is 256 cells in 74 rows: a
  spelling Linux refuses, of which macOS opens two of the three (165), a dash setting of a
  bash-only form such as `&>` or `|&` (76), and a climb from `~` that the harness's home is too
  deep for (15). A fuzz of 3,000 random redirection chains with truth: 765 cells in 175 rows
  report, none stops, and none goes from REPORT to CLEAN; 500 cells in 133 rows are price -- a
  redirection that fails, so that the command never runs (360), the dash settings of bash's forms
  (110), a group's own redirection read behind the ones inside it (20), a closed descriptor (10)
  -- as `main` reads the same shapes for a dup or a listed spelling. Its 265 cells still CLEAN
  where a parent runs are three classes with no path of a descriptor in what makes them: a file's
  or a printer's text through `cat` or `tee` to a shell, a group whose own redirection carries
  another descriptor, and a printer's text into a file a later line runs (#3027). None of the
  31,046 standing rows, the #2939 seat's 2,164 class rows or its 20,000 fuzz rows moves, with the
  parse nonce pinned under `0` and under `c`: 93 standing rows redirect to a path of a descriptor,
  4 hand one to `tee` and 14 give one to a fetcher's `-o`, and each reads as it did. Still as
  `main` reads them, each pinned and named: a target a value or a pattern decides (`> $O`, `>
  /dev/stdou[t]`), a path a `cd` or a link gives, a group whose own redirection carries another
  descriptor (`( curl … >&2 ) 2>&1 | sh`), a fetcher or a `tee` that writes the pipe by another
  descriptor while its standard output is elsewhere. The cost, `job_defects` against `main` on the
  forge, three passes, each a process of its own: the standing sample (3,881 rows) 67.09 / 66.86 /
  66.23 s on `main` and 67.58 / 66.72 / 66.81 s on the head (-0.1% by the medians); the hunt (635
  rows) 8.93 / 9.09 / 8.99 s on `main` and 9.16 / 9.10 / 9.10 s on the head (+1.3% by the
  medians); my fuzz's first 1,500 rows 26.97 / 27.08 / 26.97 s on `main` and 27.02 / 26.73 / 27.00
  s on the head (+0.1% by the medians) (32 cores, Neoverse-N2, Python 3.12.3; load 14.31 to 3.61).
  The load at the start was another run's marks; `main` and the head alternate within each pass.
- **`scripts/workflow_options.py` splits the readers of a word in a shell's option slot into
  `scripts/workflow_option_slots.py` (for #2889, programs lane).** A pure move at the module's size
  (699 of its 700 lines), in two pieces, each byte for byte with the comments above it and the two
  in their old order: lines 534 to 586, the patterns `_ONE_PARAMETER`, `_ONE_DEFAULT` and
  `_DEFAULT_PARAMETER` with `_one_word` and `_literal`, which the second walk asks of a word that
  may expand (#2858); and lines 664 to 699, `_VALUE` and `_value`, `_BARE` and `_before_operand`,
  and `_may_spell_option`, the three readers of a value where a shell reads its options (#2344).
  The ten names are a leaf of the module -- none reads one of the 38 defined outside them -- so
  the new module imports `re` and `shell_reader` and nothing from `workflow_options`, which
  imports every moved name back under its own; `workflow_programs` re-exports the five it did
  before. No caller moved and no test moved. #2858's watch table (`WALK_ONLY`) patches each of
  the walk's readers on the module that LOOKS IT UP: the two that moved are looked up by readers
  that stayed (`_run`, `_in_every_reading`, `_stdin_walk`, `_value_after_dash_c`), and no reader
  that moved calls anything the table watches; its tables are watched by object, every binding
  wrapped, and the three patterns are one object under both modules' names. The new test module
  holds both facts. Before the first push every test module that reads `workflow_options` or
  `workflow_programs` was run on the move. No verdict changes: on 6,180 rows in 34 sets -- the row
  sets of #2955, #2963 and #2997, and the probes behind #3002, #3003 and #3007 -- every finding of
  every row, its name and its reason, is the same under `main`'s scripts and the move's, under
  each of the five `shell:` settings and in each of three readings (the job, its main pass, its
  walk pass): 92,700 cells holding 56,153 findings under each tree (56,528 before #2861 was
  folded in, the count this entry first carried), and the two dumps are
  equal byte for byte; and the eleven grids of #3019, #3020 and #2889, 14,238 rows that put an
  expansion in or beside a shell's option words, read the same under each of two pinned markers,
  marks and findings. The room is for #2889's rule, the next change to this module. Sizes:
  699 -> 612, and 112 for the new module.
- **Workflow reader: who runs the word behind a wrapper (#2670, #2836).** `env eval 'curl … | sh'`
  was reported though no shell runs it, and `T=t; curl -o t U; env unset T; sh $T` read CLEAN
  though every shell without `-e` runs the download: the reader read a builtin through any
  wrapper, and a wrapper that execs looks for a program. `_command_result` now carries who runs
  the word behind each wrapper (`shell_wrappers.behind`): the step's own shell, a program a
  wrapper execs, or a shell handed the words. Behind a wrapper that execs -- `env`, `sudo`,
  `nice`, `nohup`, `exec`, `timeout`, `xargs` and their kind -- a builtin's name that is no
  program leaves the stage the wrapper's own (`runs_behind`): nothing behind it is read as run,
  and nothing it would set is set. `[`, `echo`, `false`, `kill`, `printf`, `pwd`, `test` and
  `true` are programs and read as before; `command` and `jobs` are scripts on macOS (`builtin NAME
  "$@"` under /bin/sh) that hand their words to a shell of their own, where `env command eval 'P'`
  runs, and stay read. A shell handed the words runs a builtin in itself: what its `eval`, `.`,
  `source` or `builtin` reads is read in the folds that read a `builtin` through (#2665) and the
  stage is the wrapper's in the others, so `sudo -s eval 'P'` reports and `sudo -s eval 'T=x'`
  sets nothing of the step's. That `sudo -s`, `-i`, `--shell` and `--login` hand the words to a
  shell is sudo's manual, doc-pinned and not forge-verified (the forge's `sudo` is a stand-in
  written from it); `doas -s` is read as sudo's is. `time` is bash's keyword only where a command
  starts: behind an assignment, a `$` word bash drops, `command`, `jobs -x` or a `|` it is
  /usr/bin/time, which execs, so `echo x | time eval 'P'` reads CLEAN and `X=1 time unset T`
  unsets nothing; the reader marks the first word of a pipeline's later stage for it. `jobs -x
  curl … | sh` read CLEAN while both bashes run the pipe (#2836): the reader follows bash's own
  reading of the options -- clusters of the letters `lnprsx`, an `x` among them, no `l`, `n` or
  `p` in front of it; 50 spellings measured under 5.2.21 and 3.2.57 -- in folds of their own
  beside the ones that leave the word alone, as for `builtin`, since dash has no `jobs -x`. A
  wrapper that may not be the program it names is read both ways, as `main` reads it and as
  written in the folds that read a `builtin` through, so that no report of `main`'s is cleared: a
  word a table or a default made (`workflow_uses._resolved` hands `command()` the argv it made one
  of), the W of a word a parameter expansion decides, and a wrapper's name the job's steps define
  as a function or an alias (`shell_wrappers.shadows`; behind `sudo() { "$@"; }` an `eval` runs).
  `${S:-sudo eval} 'P'` shows why: nothing runs with `S` unset, and the string runs with `S='sh
  -c'`. On a 5,008-row hunt with 16-run truth against `main`: 1,874 cells in 648 rows report that
  a parent runs (two of them only the forge's GNU bash 3.2.57, which under `-e` goes on past a
  failing subshell where Apple's 3.2.57 stops), 2,038 in 434 rows stop reporting what no shell
  runs, and none goes from REPORT to CLEAN where a parent runs. The price, REPORT where no parent
  of that setting runs, is 2,420 cells in 802 rows: a `-e` setting of a step that runs without
  `-e` (1,331: under `-e` the step stops at the command not found, which the guard does not know);
  macOS's scripts (520: a Mac's own bash 5.2.21, bash 3.2.57 and dash run 495 of the cells
  reported among the 579 rows measured there, and none this fix quiets); the dash settings of a
  step bash runs (306; bash started as `sh` runs 600 of the 608 dash-setting cells a bash parent
  runs); a word that may not be the program it names, read as written beside `main`'s reading
  (165); `exec` of a builtin's name, where the step ends (46); a check behind such a wrapper then
  `|| exit 1` (35); and 17 others. A fuzz of 6,000 random steps with truth: 496 cells in 223 rows
  report, 671 in 142 stop, and two go from REPORT to CLEAN under `sh {0}` where dash runs -- `time
  unset T` under dash, #3024's class, beside an `eval` no shell runs: with that `eval` replaced by
  a command no shell finds, truth is the same and `main` reads both rows CLEAN. The fuzz also
  found why a word in doubt is read both ways and not as `main` reads it alone: `alias sudo=''` in
  front of `sudo -s unset T` kept `main`'s own miss. None of the 31,046 standing rows, the #2939
  seat's 2,164 class rows or its 20,000 fuzz rows moves, with the parse nonce pinned under `0` and
  under `c`: none of them holds these words. Pins that move: three of batch C's own (`sudo -s
  builtin`, which waited for this rule; `sudo command builtin`; a fold's stage), the `find` action
  forms (a builtin's name is no program behind a wrapper that execs either), the names a statement
  may set (`nohup unset T` sets none), and one row of the annotate tests that keeps its two
  sentences and gains "cannot read command" (#2836's fix shape). Still as `main` reads them, each
  pinned and named: `time` as the keyword under every shell (#3024's class), a quoted `time`,
  `time` in a `find` action, a word in doubt in front of a shell handed the words, a function of a
  wrapper's name in front of `builtin`, a shim of a wrapper's name the step's text does not spell.
  `scripts/shell_command.py` stands at 699 of 700 lines, four of them taken from three comment
  windows, every word kept. The cost, `job_defects` against `main` on the forge, three passes,
  each a process of its own: the standing sample (3,881 rows) 65.81 / 64.89 / 65.22 s on `main`
  and 65.57 / 65.86 / 66.28 s on the head (+1.0% by the medians); the hunt's first 1,500 rows
  35.82 / 35.65 / 35.68 s on `main` and 34.20 / 34.66 / 34.26 s on the head (-4.0% by the
  medians); my fuzz's first 1,500 rows 55.14 / 54.64 / 54.81 s on `main` and 62.32 / 62.99 / 63.08
  s on the head (+14.9% by the medians) (32 cores, Neoverse-N2, Python 3.12.3; load 7.40 to 1.23).
  The fuzz pays for the folds its rows are read in a second time (a `jobs`, a shell handed the
  words, a word in doubt), as a row with `builtin` has since #2665; no standing row holds such a
  word.
- **A checksum gate inside a shell function is credited only where the function is proved to run
  (#2949).** `f() { sha256sum -c sums || exit 1; }; sh tool` read CLEAN even when `f` was never
  called, was called after the use, or appeared only as `find -exec f`: the stopping-rescue path
  returned before the existing function-call bound was applied. That rescue now carries its
  outside reach through the same `_function_status` bound as an unrescued check. On 65,894 standing
  rows and five `shell:` settings (329,470 cells), 18 rows move, all in this class: 86 CLEAN to
  REPORT, no REPORT to CLEAN, and no reason-only changes. All 288 Bash 5.2.21, Bash 3.2.57 and dash
  truth cells for those rows run the payload. Called-after, one-line and skipped-call extensions
  add 30 true CLEAN-to-REPORT cells across six bad/right-digest rows. Bash's `function f { ...; }`
  spelling adds ten more; its two explicit-`sh` settings are the bounded fail-closed price (four
  scanner cells), because dash fetches the file but refuses that syntax before running it. A proved
  call before the use, a bare uncalled check and an inline rescue keep all 30 existing answers.
- **Workflow reader asks an option word for its letters, never its parse marker (#3020, #3023).**
  `sh -$(echo c) 'curl ... | sh'` runs the string under every parent shell and read CLEAN in one
  call and reported in the next; `curl -fsSL$(true) URL | sh` runs and read CLEAN in every call. A
  lifted substitution stands in a word as a marker of its parse, `@@shell-<hex>-N@@`, and the
  readers of the programs lane asked an option word for its letters as text: the hex is drawn at
  random for every parse, so a shell's word held a `c` or none by chance, and the marker's fixed
  text spells `h`, which is `curl -h`. Each reader now asks the word (`workflow_option_words`,
  new): what is written in it, and whether lifted text begins in it, anywhere or where a letter
  would be read. `main` had two readings of such a word and chance chose between them; the job now
  reads both. A finder of a `-c` cluster (`_after_dash_c`, `_candidates`' `$` rule,
  `_dash_c_operand`) takes a word that holds lifted text for one, `main`'s reading under a marker
  with a `c`; and where no `c` is written in the word the search goes on past it, as past `-x`,
  and so do the two walks for a value among a shell's options, `main`'s reading under a marker
  without -- the second beside the first, never instead of it (`Y=-c; sh -$(echo x) $Y '...'` and
  `sh -$(echo x) w.sh -c '...'`, `w.sh` an `eval "$2"`, run the string). The walks for the program
  on stdin read `c` as written and `s` as written or lifted, so a `c` the word only may print
  never makes them drop the body. The fetch reader leaves a transfer unread where lifted text
  stands among an option's letters or in a long option's name, as it does for a `$X` there; in an
  option's value it is a value still (`-o"$(mktemp)"`). A marker is known by the word that carries
  it and, in a text the guard reads again -- `echo "sh -$(echo c) '...'" | sh`, a candidate behind
  a `$X` option, what a `$(echo ...)` prints, where the first parse's marker stands in plain words
  -- by its shape and the nonce this process alone mints, so text the target writes in a marker's
  shape stays its text. Measured with the marker pinned, all `0`s and all `c`s, on five grids
  (6,540 rows, each run under eight parent shells in two passes): a shell's option word that holds
  a substitution or a variable, in six frames (4,356 rows: 636 read by the marker on `main`, 138
  open there under a marker without a `c`, 54 still, each a letter a VARIABLE makes, #2889); a
  fetcher's (77 rows: 39 open on `main` under every marker, 2 still, a variable in wget's word and
  a word that is all substitution); a text read again, each row beside a twin whose letter is
  written (1,150 rows: 206 read by the marker, and now 477 of the 575 read as their twin and the
  rest, whose substitution no printer spells, as a possible `-c`); a check behind the word (375);
  a word that prints no `c` (582). At the head no reading depends on the marker, no report `main`
  makes under either marker is lost in either pass, and no row is newly open. A seeded fuzz of
  12,000 steps -- up to three option words from a pool of 46 for a shell, up to four of 37 for a
  fetcher, in ten kinds of step -- run twice: the job's marks never depend on the marker, and a
  cell `main`'s job reports under any of five markers the job reports. The first pass gives one
  answer for stdin and cannot hold both readings: on 18 and 14 of those steps it reads CLEAN where
  `main`'s first pass reports under one of the markers, and the job reports every one. On the
  53,210 standing, class and fuzz rows the issue was measured on, the 12 rows `main` reads by the
  marker go from CLEAN to reported under a marker without a `c` and nothing else moves; on the
  #2942 seat's 68,248 round-2 rows and on 10,664 rows of this lane's own sets no row moves at all.
  The price: a shell's row `main` reported under one marker is reported under both -- most in 199
  calls of 200 already -- and a fetch whose option letters hold lifted text is reported as unread
  though nothing may run it (`curl -s$(true) URL`), as `curl -s$X URL` is on `main`. Left for
  other issues: a letter a variable makes, and a value a word may owe for an `o` it prints (`sh
  -$(echo oc) errexit '...'`, #2889); a `$` command word whose cluster is not its first word
  (#2671); the other readers that ask a marker for letters. `job_defects` costs 0.99x on the 35
  standing sets.
- **Workflow reader: an array literal's word carries its `elements` (the array-literal cluster,
  #2772, #2783, #2784, #2812; reader half).** A folded `NAME=(…)` / `NAME+=(…)` word, and the
  `NAME=` opener where a statement that only assigns is still handed unfolded, now carry the
  literal's words as bash splits them -- each the token of the same parse, a lifted `$(…)` keeping
  its marker -- beside the text they always read as; a word that only looks like a literal (`T='(x
  y)'`, a subshell's `T=`) carries none. Additive: nothing folds or unfolds differently and no
  verdict moves. With the parse nonce pinned, none of 64,031 rows reads differently: the standing
  sets, the #2939 seat's class and fuzz rows, the hunt and the fuzz of #2857, and 2,982 array
  literals -- 27 shapes behind 12 words by 9 uses, and in 11 places. `workflow_values` reads
  `elements` only when the cluster's switch lands.
- **Workflow reader: three words in front of a command (#2665, #2648, #2480).** `builtin eval
  'curl … | sh'` read CLEAN while both bashes run the pipe: the reader left `builtin` where it
  stood, a command the guard does not follow. Bash runs `builtin NAME …` as the builtin NAME; dash
  has no `builtin`, takes the word for a command not found, and without `-e` goes on. Taking the
  word off, as `command` is taken off, reads the step as bash runs it and forgets dash: read that
  way alone, 35 rows of the hunt below lose a report `main` gives, 13 of them in the cell whose
  shell runs the download, dash without `-e`, where under bash the builtin behind the word sets a
  name, leaves the directory or counts a check. So the reading is added. `shell_command.folds`
  reads a job that holds such a word in every fold it reads any job in, the word left alone, then
  in each of them once more with the word read through to the builtin it names; the second walk
  alone, the main pass as `main`. The word is read through in front of a builtin's name (`builtin
  sh tool` runs nothing; the 61 names of bash 5.2.21), past `--` and the `$` words that may each
  be nothing, behind a keyword, an assignment, `command`, the keyword `time` or a `$` word bash
  may drop, and where a one-word default names it or the builtin behind it; not behind a wrapper
  that execs (`sudo builtin`, `env builtin`, `command time builtin`), nor as the word a `find`
  action starts with, nor to an `exec` with nothing to run, whose redirections bash undoes behind
  `builtin` and keeps behind `command`. `env SHELLOPTS=noexec bash -s` credited a check no shell
  runs: bash takes `SHELLOPTS` from its environment, runs nothing of its program under `noexec`
  and its first command alone under `onecmd`, and exits 0. The reader now marks the `bash` or `sh`
  such an assignment stands in front of -- the step's own prefix, or one `env` or `sudo` hands on;
  the last decides; a value the guard cannot read counts (`shell_wrappers.idles`) -- and `unsure`
  and `sure_reader` make that shell's scripts ones no shell is sure to read, as for a `find`
  action: read, since dash ignores the variable and a bash step refuses to assign it, and nothing
  in them the step's own. And `"X=1" sh tool` reported though every shell runs a command named
  `X=1` and nothing of `tool`: a quote or a backslash in the name or the operator makes a word no
  assignment, and the reader took the quotes off first. `shell_reader._named` marks such a word
  where a command word may stand -- behind a keyword, an assignment, a function's header, a `(`, a
  `case` arm's token or a redirection -- and `_command_result` does not pop it; a quote in the
  value or a subscript leaves an assignment one, and a wrapper is handed the word with its quotes
  off. On a 1,839-row hunt with 16-run truth (the harness's `env` and `sudo` stubs drop the
  assignments they are handed, so this truth was taken with two that apply them) against `main`:
  1,078 cells in 370 rows report that a parent runs, 715 in 143 rows stop reporting what no shell
  runs, and none goes from REPORT to CLEAN where a parent runs. The price, REPORT where no parent
  of that setting runs, is 748 cells in 338 rows: the dash settings of a step bash runs (544; bash
  5.2.21 and 3.2.57 started as `sh`, the `sh` of a macOS runner, run every one), `command` by path
  (55, #2997's stance), the step's own prefix, which a bash step refuses to assign (48), a value
  the guard cannot read (24), `onecmd` over a script of one command (21), what the same step reads
  without `builtin` (20), an `sh` that is dash (19), `sudo` between the assignment and the shell
  (12) and a function named `builtin` (5). A fuzz of 6,000 random steps with truth, mixing the
  three words with the others the reader takes off the front of a command: 166 cells in 64 rows
  report, 717 in 148 stop, and one goes from REPORT to CLEAN under `sh {0}` where dash runs --
  `main` reported that row for the mis-read word and never saw the run, which stands behind
  `builtin read T`: the value table reads that as `read T` under every shell (#3024), and `main`
  reads the row CLEAN once the word is replaced by a command no shell finds. On the standing sets,
  the #2939 seat's class rows and its fuzz rows, marked with the parse nonce pinned, 8 of 53,210
  rows move, all from CLEAN to REPORT and each run by both bashes. Still CLEAN, each pinned and
  named: a wrapper that hands its words to a shell (`sudo -s builtin eval 'P'`, for #2861's rule);
  a function that hands its words to `builtin`; a step that exports `SHELLOPTS` earlier; `bash -t
  -s`, `main`'s gap already. Pins that waited for #2665 move with it
  (`test_builtin_in_front_was_2665`, its printer twin, the `builtin eval sh tool` row of the
  printers' catch-all test, `builtin command sh +c` in the plus cluster's), `SHELLOPTS=noexec bash
  -s` leaves the list of `main`'s gaps for the reported one, and `builtin` joins the words no
  `find` can run, with its row. The cost, `job_defects` against `main` on the forge, three passes,
  each a process of its own: 1.01x to 1.02x on the #2942 seat's 3,881-row sample of the standing
  rows, where `_named` looks at the head of every stage; 1.44x to 1.47x on the hunt and 1.31x to
  1.33x on the fuzz, whose rows all hold the words -- a job with a `builtin` it may read through
  is read in twice the second walk's folds, and no other job.
- **Workflow guard: downloaded-use scope readers move to
  `scripts/workflow_use_scopes.py`.** A pure move out of `scripts/workflow_uses.py`, which stood at
  its 699-line ceiling: function ranges and removal, the compound/group walk whose assignments
  live in another shell, and function-body bounds now live in a 153-line leaf. The old module
  re-exports every moved name and falls to 563 lines; no expectation moved.
- **Workflow reader reads a shell's `c` in a `+` cluster as its `-c` (#3019).** `sh +c 'curl ... |
  sh'` and `bash +xc '...'` read CLEAN under every `shell:` setting while every parent shell runs
  the string: a `+` turns an option OFF and `c` is none to turn, so bash, dash, zsh, ksh and
  busybox's ash all take the letter as `-c`. The three finders of a `-c` cluster asked for a
  leading `-` (`workflow_program_strings._after_dash_c` and `_candidates`,
  `workflow_options._dash_c_operand`) and now read the sign as they read the `-`: one `+`, not
  two, and a `c` anywhere after it. Two of them are `main`'s own finders, so the main pass reads
  the string too, and a check inside it counts where one in a `-c` string does. Where the sign
  turns a letter round it was read already: `+nc` runs the string and reports, `+ec 'check; use'`
  reports where `-ec` is CLEAN. The string is read BESIDE the one `main` found, never instead of
  it -- a FILE may run any parameter it is handed (`sh w.sh +check x -c P`), and an expansion may
  make the cluster take its string for a name (`X=o; sh +${X}c errexit -c P`) -- so the reader
  reads more than it did and never less: over every argv of one to four words from a 14-word
  alphabet, what `main`'s finders find is among what these find. Measured on a grid of 1,481
  pairs, the same step written `+` and `-`, each row run under eight parent shells in two passes
  (the cluster's other letter, a character that is no letter, `o` and `O` with their names, noexec
  and errexit, where the cluster stands, a `$` command word, a cluster an expansion makes, shell
  names, a long option's name behind a `+`, an `s` beside the `c`, statements, wrappers, strings
  and bodies) and on 1,645 rows that put a `+` word in front of words `main` already reads. Of the
  grid's 1,481 `+` rows, 638 that a parent runs read CLEAN on `main` and none does now; none is
  newly fail-open; 16 stay so, 15 where the `-` twin is too (a `$` word whose cluster is not its
  first word, #2671; a letter an expansion makes, #2889; zsh's `O`; `builtin command sh`; `busybox
  sh`; a value for a string) and one through #2671's hole. No report `main` makes is lost on
  either set but 21 rows where a check inside a `+c` string the shell is sure to run is now
  counted. The price is the mirror's: the sign is read whatever else the word holds, because `sh
  +c$X`, `sh +{c,x}` and zsh's `+c7` run, so 421 rows whose word every shell refuses are newly
  reported -- 417 as their `-` twin is on `main`, four alone (`+-c`) -- and a `$` word that is no
  shell, handed a `+` argument holding a `c` (`$TOOL +check all`), keeps its hand-off beside a
  reported fetch as `$TOOL -check all` does. On the standing row sets (4,848 rows in 28 sets, none
  holding a `+` word with a `c`) no row moves in either pass, and `job_defects` costs 0.99x on
  them.
- **Workflow reader drops an alternate that names no wrapper (#2943, #3003).** `${DRY_RUN:+echo}
  sh -c 'curl … | sh'` ran the pipeline under every parent and read CLEAN: with its name unset an
  alternate is nothing whatever it names, and `shell_defaults._optional`, which drops a `$` word
  in front of a name the reader knows, took an alternate for such a word only where it names a
  wrapper -- the test it applies to a default, whose word stays. The second walk now goes on past
  an alternate that names no wrapper, as it does past a bare reference: in front of a shell, a
  wrapper, an interpreter, a fetcher, `eval`, `.` and `source`, wherever the statement stands. It
  stops, as `main` does, at one the reader reads as the command it names (`_shell_default`: a
  shell, a fetcher, `eval`): `$T ${X:+sh} -c 'P'` is `sh -c 'P'` where `X` is set and reads so,
  now behind a dropped alternate too. The main pass reads as `main` does. So the job reads a step
  with such an alternate as it reads the same step with `$T` in its place (pinned; 596 of the 596
  rows that move in the hunt's third part). Two designs were measured and not taken. Keeping the
  blank-free word whole, the direction #2943 names, reports four lines of `${DRY_RUN:+echo} git
  push …` with nothing fetched -- the fourth word whose halves read apart is past the folds' cap
  -- and on the #2939 round-1 seat's fuzz rows adds 5,727 cells where no parent runs. Dropping the
  longest run of such words a known name stands behind lost 197 of 5,733 rows: a wrapper word
  counted as a known name, and the `eval` in `${E:+eval} ${V:+sudo} t` went with the run. On a
  6,879-row hunt with 16-run truth, in four parts -- 51 words in front by 14 commands; 28 places a
  statement stands and 29 runs of words; every run of one to three words of nine kinds in front of
  seven tails; the word in a stage a download is handed to -- against `main`: 3,750 cells in 760
  rows report that a parent runs, and none goes from REPORT to CLEAN. The price, REPORT though no
  parent of that setting runs, is 1,105 cells in 236 rows: an alternate that is the shell behind a
  dropped word, which runs where its own name is set (675 cells; `main` reports it behind `$T`);
  the step that set the name -- `S=1`, then `${S:+echo} sh -c 'P'` prints -- the word being
  dropped whatever the step did to its name, as `$S` is (150); a `python3 t` behind the word,
  which the harness's shell payload cannot show running (120); what `main` reports of the command
  behind (110); and a setting whose parent refuses the row, `source` under `sh` (50). On the
  seat's 10,004 fuzz rows with truth, where `main` misses 3,268 cells in 909 rows, 2,337 cells in
  616 rows report and 3,064 are added where none runs, in 722 rows; `main` reports 678 of those
  rows once the alternates are taken out of their text. Still missed, each for an issue of its
  own: an alternate naming a shell, a fetcher or `eval` in front of another command (`${X:+sh}
  curl … | sh`), read the one way `main` reads it (224 rows of the hunt); an alternate of a
  positional parameter, an indirection or an element, or whose word holds a reference (39 rows); a
  pattern or case operator, and `.`, `source` or `eval` inside a word (#2944), in the fuzz.
  #3003's ten pinned limits move with it (`test_an_alternate_naming_no_wrapper_was_3003`). On the
  standing sets and the seat's class rows, marked with the parse nonce pinned, 2 of 33,210 rows
  move, both from CLEAN to REPORT and both run under all 16. The cost, `job_defects` against
  `main` on the forge, three passes, each a process of its own: flat on the #2942 seat's 3,881-row
  sample of the standing rows (0.99x to 1.01x) and on the hunt's fourth part (1.00x to 1.02x), and
  1.10x to 1.11x on its first part, where the commands behind the words are read now.
- **`scripts/workflow_printers.py` splits how a printer's text is decoded into
  `scripts/workflow_printer_writes.py` (#3013, printers lane).** A pure move at the module's size
  (700 of its 700 lines), in two pieces, each byte for byte with the comments above it and the two
  in their old order: lines 90 to 136, the table `_ESCAPES`, `_OCTAL` and `_decoded`, which
  decodes an `echo`'s or a `printf`'s text under ONE reading for `printed`; and lines 434 to 570,
  what an unspelled printer WRITES (#2955) -- the tables `_CONVERSION`, `_ESCAPE`, `_PLAIN`,
  `_COUNT`, `_KNOWN`, `_PAD`, `_LONG` and `_WRITERS`, and `_written`, `_formatted` and `_echoed`,
  which render one text a shell family for the second walk. The 14 names are a leaf of the module
  -- none reads one of the 28 defined outside them; the writers alone are not, since `_written`
  reads the table `_decoded` reads -- so the new module imports `re` and `shell_reader` and
  nothing from `workflow_printers`, which imports every moved name back under its own; no caller
  moved and no test moved. What stays reads commands: which one prints, and what it hands a shell.
  No import leaves the source, and its docstring says where the half went. Before the first push,
  every test module that reads `workflow_printers` or `workflow_programs` was run on the move, and
  each was read for a `getattr` or a `patch.object` driven from a table of names (#3011's first
  head missed two): none reaches a moved name. No verdict changes: on 6,180 rows in 34 sets -- the
  row sets of #2955, #2963 and #2997, and the probes behind #3002, #3003 and #3007 -- every
  finding of every row, its name and its reason, is the same under `main`'s scripts and the
  move's, under each of the five `shell:` settings and in each of three readings (the job, its
  main pass, its walk pass): 92,700 cells holding 54,238 findings under each tree, and the two
  dumps are equal byte for byte. Sizes: 700 -> 523, and 208 for the new module.
- **Workflow branch and step credit has its own bounded module (#3005).** The
  byte-identical branch-region and shell-option credit readers now live in
  `scripts/workflow_step_credit.py`; `workflow_forms` re-exports the same
  objects, preserving every existing caller and answer while restoring
  headroom for the carried-download fixes.
- **Workflow reader reads a command glued to its `case` arm's `)` (#3014).** `case x in x)curl
  -fsSL … | sh ;; esac` ran the download under every parent and read CLEAN: at the `)` that ends
  an arm's pattern `_split` made one token of the arm's mark, the pattern and the `)`, and the
  word glued behind the `)` went into it, so the arm's first command lost its name and what was
  left of the stage was its arguments (#2715, closed into this). The token is now a word of its
  own, and that reads three things. A command glued to its arm's `)` reads as the arm with a blank
  reads, and as the same words read on a line of their own: a pipe to a shell, a fetch run behind
  the `case`, `bash -c '…'`, `eval "$(curl …)"`; behind `a|x)`, `(x)` and `*)`; in a second arm,
  nested, in a `$( … )`, in a program string, in a `;&` or `;;&` arm. A `${…}` at the head of an
  arm that starts its line is the command word it is on the `case` line or behind an indent: with
  nothing in front of it on its line the token counted as a word the stage had closed, so in `x)
  ${SUDO:+sudo -E} sh t ;;` the `${…}` was no command word and its empty half was never read. And
  a function's header at an arm's head (`x) f() { sh t; }; f ;;`) is a header, the header test
  passing the token by: it was a name and a subshell (a fourth spelling of #2975). On 211 rows
  with 16-run truth -- 15 commands by 6 layouts, #2715's acceptance shapes, and the probes around
  them -- against `main`: 385 cells in 79 rows report that a parent runs, and 15 in 6 that no
  parent of that setting does (an arm not taken; `function` under `sh`, which dash refuses; a `;&`
  or `;;&` arm under `sh`). `main` read a glued arm as the words behind its first one, so it also
  reported an arm by the word left behind, and such a report goes wherever `main` reads the whole
  words CLEAN on a line of their own (the coordinator's ruling on the class, quoted in the PR). On
  two more hunts built to find them, 1,207 rows with truth: 616 cells in 128 rows where nothing
  runs (`x)echo sh t`, `x)cat t`), and 134 in 30 where a parent does, each `main`'s own miss
  wherever the words stand and a named limit here -- a name bash sets, in front of the fetched
  file (`x)$SHELL t`, #2808); a substitution that prints the interpreter there (`x)$(echo sh) t`,
  #2695); a substitution that prints nothing, in front of a command (`x)$(true) sh t`, #2693); two
  values glued there (`x)$X$Y sh t`, #3016); an interpreter the table does not name, in front of
  the fetched file (`x)busybox sh t`, which all 16 runs run, #3017; `x)lua t` by its marks alone).
  Each kind is pinned as the equality it is. A check in a function an arm defines is credited no
  more than before (pinned). On the standing sets, the #2939 round-1 seat's class and fuzz rows
  (53,210 rows) and #2974's 943-row hunt nothing moves. The cost, `job_defects` against `main` on
  the forge, three passes, each a process of its own: flat on the #2942 seat's 3,881-row sample of
  the standing rows and on #2974's hunt (1.00x to 1.01x), and 1.15x to 1.16x on the 211-row hunt,
  whose glued arms are read now.
- **`scripts/workflow_programs.py` splits the program handed as a string into
  `scripts/workflow_program_strings.py` (#3011, programs lane).** A pure move at the module's size
  (700 of its 700 lines): `scripts`, `candidates` and `dynamic_program`, which read the program a
  command hands a shell as a STRING (`eval "…"`, `sh -c "…"`), the class `Opaque`, the eight
  readers they ask (`_main_scripts`, `_added_strings`, `_program_words`, `_joined`, `_script`,
  `_after_dash_c`, `_candidates`, `_all_expansion`) and the three tables those read
  (`_SHELL_STRING`, `_EDGE`, `_NAME`) now live in the new module, byte for byte with the comments
  above each and in their old order: lines 72 to 323, moved by number. The block is a leaf of the
  module -- no name in it reads one of the 22 defined outside it -- so the new module imports
  nothing from `workflow_programs`, which imports every moved name back under its own; no caller
  moved. What stays is the half that reads the program on standard input. The source drops five
  imports only the block read (`re`, `Process`, `Handed`, `_shell_candidates`, `_sure_string`) and
  keeps two it no longer uses, `_before_operand` and `_past_options`, as re-exports: PR #2850's
  move of the option grammar pins every name of that move through this module. One test moved with
  the readers. #2858's watch table (`WALK_ONLY`) patches each of the walk's own readers on the
  module that LOOKS IT UP, and fails a watcher that sees nothing run; it now names
  `_added_strings`, `_shell_candidates`, `_sure_string` and `Handed` on the new module, where
  `scripts`, `candidates` and `dynamic_program` look them up, and `_dash_c_strings` on both, each
  watcher counted by its module and its name. Its two assertions stand as they were: nothing of
  the walk runs in the main pass, and every watcher but the two tripwires is seen to run in the
  walk's. No verdict changes: on 6,180 rows in 34 sets -- the row sets of #2955, #2963 and #2997,
  and the probes behind #3002, #3003 and #3007 -- every finding of every row, its name and its
  reason, is the same under `main`'s scripts and the move's, under each of the five `shell:`
  settings and in each of three readings (the job, its main pass, its walk pass): 92,700 cells
  holding 54,238 findings under each tree, and the two dumps are equal byte for byte. Sizes: 700
  -> 455, and 280 for the new module.
- **Workflow reader reads a `case` that is not its statement's first word (#2974).** `curl -fsSLo
  t …` ⏎ `if true; then case x in x) sh t ;; esac; fi` ran the download under every parent and
  read CLEAN: `_split` looked for a `case` header only where `case` was its statement's first
  word, so behind `then`, `else`, `do`, `{`, `!` or a function's header the first command of an
  arm was read as the pattern's argument (a second command there was read). The header is now
  found behind what a command may stand behind -- a keyword, a function's header (`f() { case`,
  and `f() case`, where the `case` is the body), `time` -- each passed by without a probe, so a
  run of them is still read once (`header_at`). What stands in front of the header ends as a
  statement of its own, as on a line of its own, so each row reads as its own-line twin reads, the
  gates in its arms too: with those words left on the header's statement an arm was no arm to what
  reads a `case`, and a check in it was credited behind `!`, in a condition and in a function
  never called while all 16 runs ran the download (pinned). `time` is read through instead: a
  statement of its own, it is a wrapper with no command, and a `time case …` that runs nothing
  would report. No lead: `case` itself, so a keyword may be its subject; `for`, whose next word is
  a name, and `in`; an assignment, behind which bash reads `case` as a command's name. On a
  943-row hunt with 16-run truth -- 32 leads by 14 arm bodies, each with the `case` on the lead's
  line, with its arms below, and with the lead on a line of its own -- against `main`: 1,365 cells
  in 295 rows report that a parent runs (the issue's 17 rows and 83 cells among them), none that a
  parent runs reads CLEAN, and 584 of the 608 one-line rows read as their own-line twin reads on
  `main` (255 before; the other 24 stand behind an assignment, `time` or `time -p`, where the twin
  is another step). The price, REPORT though no parent of that setting runs: 215 cells in 76 rows,
  each a cell the own-line twin reports on `main` -- an arm that is not taken (70 cells, 14 rows),
  a one-line `case` with no `;;` before its `esac` (35, 7), and `function f`, `my-fn()` or `time`
  under `sh`, which dash refuses (110, 55). 125 cells in 25 rows go from REPORT to CLEAN, no
  parent running: a pattern that is the fetched file's name, on a line below a header behind a
  lead, which `main` read as a command. `time -p case …` is still unread (10 rows, 30 cells,
  bash's alone): `time`'s option is no lead. On the standing sets and the #2939 round-1 seat's
  class and fuzz rows (53,210 rows) nothing moves. The cost, `job_defects` against `main` on the
  forge, three passes, each a process of its own: 1.12x to 1.14x on the hunt, whose arms are read
  now, and flat on the #2942 seat's 3,881-row sample of the standing rows (0.99x to 1.00x); a
  `case` behind n keywords is read in linear time (pinned).
- **Workflow reader drops a word bash may drop in front of `eval`, `.` and `source` (#2997).**
  `$SUDO eval 'curl … | sh'` read CLEAN under every `shell:` setting while every parent shell runs
  the pipeline, and so did `$SUDO . ./t` and `$SUDO source ./t` after a fetch. The reader dropped
  an unquoted `$` word only in front of a shell, a wrapper, an interpreter or a fetcher (#2472),
  and no builtin was among them. The second walk now knows the three behind such words, by name or
  by a one-word default naming them (`${X:-eval}`, #2963), where EVERY word in front may be
  nothing with its name unset -- a bare reference, an empty default, an alternate naming a wrapper
  (`${S:+sudo}`) -- or is `command`, which runs a builtin. A default naming a wrapper that execs
  is not dropped there (`${S:-sudo} eval '…'`): `sudo`, `env`, `nohup`, `exec` and `time` look for
  a file named `eval`, and nothing of the program runs. The main pass reads as `main` does
  (`shell_defaults.WALKED_DEFAULTS`), so the job REPORTs wherever either reading does and no cell
  can go from REPORT to CLEAN. On a hunt of 992 rows -- 47 kinds of front under 16 runners, and
  eight places the statement can stand -- 327 of the 442 rows a parent runs that read CLEAN now
  report. The 115 left are not this fix's and are pinned as they read: `builtin` in front (#2665,
  43 rows), and three fronts `main` does not drop in front of a shell either -- one that is no
  name (`$1`, `"$@"`; 48), a substitution that prints nothing (12), two references glued (12).
  Three probes after the hunt (1,708 rows) found more of that kind, each CLEAN in front of a shell
  on `main` too and pinned as it reads: a default that is only a blank and a `$` word in front of
  a default or an alternate of several words (`${S:- }`, `$T ${S:+sudo -E}`; #3002), an alternate
  naming a word that is no wrapper (`${DRY_RUN:+echo}`; #3003), and the other words that are
  nothing with their name unset -- a pattern taken off, a substring, an array, a default that
  holds a reference. Alone, a default or an alternate of several words is read by `main` already,
  in front of a builtin too (#2731). The price, named and pinned, is rows that report though no
  parent runs the program: the word is read whatever the step did to its name, so `S=sudo` then
  `$S eval '…'` reports (6 rows of the hunt); a default naming `command` by a path reports though
  the forge has no `/usr/bin/command` (5 rows; macOS has one, and it runs the builtin); and a
  quoted nothing beside the word (`$S"" eval '…'`) leaves an empty argument that bash fails to
  run, where the reader takes the quotes off first, as `main` does in front of a shell (9 rows of
  the last probe). Against `main` on 5,782 rows in 30 sets -- the hunt, a sweep of 32 runners, the
  probes, the test module's own texts, and #2963's and #2955's sets -- no cell goes CLEAN where it
  reported and the main pass is `main`'s on every row; `job_defects` over them costs 1.070x in one
  process, all of it on the rows where a builtin's program is now read (1.21x on the hunt), and
  nothing on the sets where no row moves. A `trap`'s action is still not read (#2830), nor a
  fetched file's text that the parent splices into a `-c` string (#2693).
- **`scripts/shell_reader.py` splits its statement splitter into `scripts/shell_split.py` (#3001,
  reader lane).** A pure move at the module's size (700 of its 700 lines, with #2974 to edit
  `_split`): `_split`, which cuts a lexed `run:` text into statements and pipeline stages, the two
  readers it asks (`_negated`, `_bare_blanks`) and the six tables they read (`_REDIRECT`,
  `_HEADER`, `_BRACED_HEADER`, `_NESTED_CASE`, `_ESCAPED`, `_BLANK`) now live in the new module,
  byte for byte with the comments above each and in their old order; `shell_reader` imports every
  name back under its own, so no caller and no test moved, and the new module sits between
  `shell_command` and the reader and imports nothing from the reader. The reader drops the three
  imports only the splitter read, and its docstring says where the splitter went. No verdict
  changes: on 108,094 rows (540,470 cells) -- the sets #2993's move was measured on, #2954's hunts
  and #2974's -- every finding of every row, its name and its reason, is the same under `main`'s
  scripts and the move's under each of the five `shell:` settings, but for 2 rows of #2911's,
  which read differently from run to run under either: each lost one cell in one of the two long
  passes, and in 6 fresh processes a tree every cell of both reports, the same under both. 6 rows
  hold the reader's parse nonce in a finding's reason, which is put aside before the comparison.
  Sizes: 700 -> 363, and 362 for the new module.
- **Reply-derived refusal reasons redact before their display cap (#2948).** A contradictory
  `_panopticon` stamp or invalid tool-advisor verdict could put a credential in its rejection
  reason, and the former `%.200r` formatting cut the value before downstream redaction saw it.
  Whole credentials reached the immediate refusal and stderr, while credentials crossing that
  boundary left sensitive prefixes in those surfaces, the rejection record and the ledger. Both
  reasons now redact every original string (including nested keys and values) before representation
  can rewrite token boundaries, then apply the incomplete-key guard and bounded excerpt. The
  verdict reason uses the reply's value rather than its upper-cased comparison copy; the retained
  reply and retry prompt remain redacted as well.
- **Workflow reader reads the first word of a function body on its header's line as a command word
  (#2954).** `curl -fsSLo t …` ⏎ `f() { ${Y:+/usr/bin/env true} sh t; }` ⏎ `f` ran the download
  under every parent and read CLEAN: `_split` kept a `${…}` whole only where every word its stage
  had closed was a keyword or an assignment, and a function's header is neither, so the word
  behind `f() {` was cut at its blanks and its empty half never read -- the same body on lines of
  its own reports. A header (`f()`, `f ()`, `f ( )`, the name after `function`, a tab for any of
  its blanks, behind a keyword too) now leaves the next word where a command word stands, as a
  keyword does (`shell_command.fronts`), carried from word to word in a flag of its own
  (`in_front`), through the keywords and assignments a body may open with. The flag is the whole
  word's alone, and behind a header only a default or an alternate is whole (`${X:-W}`, `${X-W}`,
  `${X:=W}`, `${X=W}`, `${X:+W}`, `${X+W}`), the word whose two halves the reader reads. `[[` at a
  body's head and a header on another header's line still read through `at_head`, as on `main`:
  with one flag for all three, `f() { g() { CHECK || exit 1; }; }` ⏎ `f` ⏎ RUN would read as
  `main` reads it on lines of its own, CLEAN while every parent runs the download (#2949: a gate
  in a function never called, or called after the run), where `main` reports it on one line; both
  rows are pinned as they report. And a pattern taken off or replaced (`${X#W}`, `${X/p/W}`) keeps
  `main`'s words behind a header: read whole, `D=x` ⏎ `g() { ${D/x/curl -fsSLo t …}; }` ⏎ `g` ⏎
  `sh t` would read as `main` reads that word on a line of its own, CLEAN while bash runs the
  download, where its cut words report it (pinned; the #2939 round-1 seat's fuzz row F06204 is
  one). So a word of that kind that vanishes on its header's line (`f() { ${Y#/usr/bin/env true}
  sh t; }`) is still unread there, as on `main`: the named limit (8 rows of an 80-row hunt over
  the kinds, 32 cells, their own-line twins reporting; the kinds read whole bring 26 cells in 6 of
  its rows back and report 14 in 4 that no parent of that setting runs, as their twins do). On 772
  hunt rows with 8-parent truth -- ten header spellings by 22 bodies, each beside the same body on
  lines of its own, headers behind keywords and in program strings, bodies that open with `[[`,
  nested and gating bodies -- against `main`: 561 cells in 129 rows report that a parent runs
  (FN1-union and FN1-mixed-run under every setting), none that a parent runs reads CLEAN, and 351
  of the 381 one-line rows read as their own-line twin reads on `main` (211 before). The price,
  REPORT here though no parent of that setting runs: 149 cells in 55 rows, each a cell the
  own-line twin reports on `main` -- a function never called, `${X:+sh t}` with `X` unset and the
  cap (65 cells, 13 rows), and `function f` or `my-fn()` under `sh`, which dash refuses (84, 42).
  And CPH15 and CPP14, #2856 round 9's rows for the head test, move from CLEAN to REPORT though no
  parent runs them (10 cells; the coordinator's ruling: the gate that kept them CLEAN is the one
  that hid their twins): `function f { ${X:-bash -s} <<'EOF'; }` ⏎ `f` ⏎ … ⏎ `EOF`, the call the
  heredoc's first line, beside the same with the call behind the heredoc, which every bash parent
  runs; and `curl … | f() { ${SH:-bash -s}; }` ⏎ `f`, the definition lost in the pipeline, beside
  one `lastpipe` keeps, which bash 5.2.21 runs -- `main` reports both shapes with a plain `bash
  -s`. 5 cells in 1 row go from REPORT to CLEAN, no parent running: a gate behind `${SUDO:+sudo
  -E}` on its header's line, read as `main` reads it on a line of its own. On the standing sets
  (31,046 rows) 9 rows of #2856's seat hunts 16 and 25 move, all to REPORT: 21 cells in 5 rows
  that a parent runs (`f() { ${RUN:-sh tool}; }`, `f() { ${X:-sh -c} '…'; }`), and 24 that none of
  that setting does (CPH14, CPH15, CPP14 and CPP15, the two ruled shapes in both spellings, 20;
  `function` under `sh`, 4); nothing else moves but one row of #2911's, which differs between two
  runs of one tree. On the #2939 round-1 seat's 20,000 fuzz rows, 2,091 of them with a body on its
  header's line, 154 rows move, all to REPORT -- 185 cells in 49 rows that a parent runs, 585 in
  127 that none of that setting does -- and each reads as its own-line twin reads on `main` (2,065
  of the 2,091 do now, 1,911 before; the other 26 hold a pattern taken off or replaced); none of
  its 2,164 class rows moves. The cost, `job_defects` against `main` on the forge, three passes,
  each a process of its own: 1.23x to 1.24x on the 574 rows of the first hunt and on the 62 nested
  bodies, where the words now read both ways, and flat on the 347 standing rows with a body on its
  header's line (1.00x to 1.02x), on the 136 rows whose body opens with `[[` and on the #2942
  seat's 3,881-row sample of the standing rows (1.00x to 1.01x each); a statement of `function f`
  after `function f` is read in linear time (pinned). `shell_reader.py` stays at 700 lines: the
  module's and `_split`'s docstrings close on their last lines, every word kept, for the line that
  carries the flag and the one that names it.
- **Workflow reader reads a one-word default as the command it names (#2963).** `${X:-curl} -fsSL
  URL | sh` read CLEAN under every `shell:` setting while every parent shell runs the download, with
  no printer near it. A command word that is ONE default-value word was followed only where its
  default names a shell (`${X:-sh}`, #2337) or holds a blank (#2731). Naming a fetcher (`curl`,
  `wget`, by name or by path) or `eval`, it stayed a word the guard does not follow -- written
  directly, in a `-c` or `eval` string, a heredoc, a group, a branch, a substitution, behind a
  wrapper -- and a `$` word in front of it (`$SUDO ${X:-curl} …`) was not dropped, since the reader
  drops one only in front of a name it knows. The second walk now reads such a default as the
  command it names, under each of the six operators (`:-`, `-`, `:=`, `=`, and `:+`, `+`), and knows
  the word after the ones it may drop by its one-word default too. The main pass reads the word as
  `main` does (`shell_defaults.WALKED_DEFAULTS`, off under `workflow_options.mains_answer`), so the
  job REPORTs wherever either reading does and no cell can go from REPORT to CLEAN. Of the issue's
  73 staged rows, the 30 that read CLEAN while every parent runs (22 fetchers, 4 `eval`, 4 behind a
  `$` word) now report and the other 43 are unmoved. On a hunt of 297 rows -- 26 places a fetch can
  stand, each under up to twelve spellings of the default beside its literal twin, and 48 rows that
  assign the default's name first -- the 220 rows a parent runs that `main` reads CLEAN now report;
  213 of 217 spellings read as their literal twin reads on `main`, with the twin's truth; one
  running row stays CLEAN as on `main`, a function's body (#2954's class). The price, named and
  pinned: the default is read whatever the step did to its name, as `main` reads a shell's default,
  so 28 of those 48 rows (`X=echo; ${X:-curl} …`) report though no parent runs the download, and so
  do an alternate whose name nothing sets (`${X:+curl} …`) and one in a child shell whose name the
  step set and did not export (4 rows of the hunt). Against `main` on 1,372 rows -- the hunt with
  seven more alternates, the issue's rows and #2955's twelve sets -- no cell goes CLEAN where it
  reported and the main pass is `main`'s on every row; `job_defects` over them costs 1.015x in one
  process, and 1.13x on the hunt's own rows. A printed line that begins with such a default needs
  #2979's printer readings as well, and with both it reports: #2955's PF-fetch-run and
  EVS-fetch-run, which both test modules pin, and all 184 such rows of that issue's first hunt, each
  one a row a parent runs. Not among the issue's rows, the same reading takes in a default naming a
  shell behind a word bash may drop: `$SUDO ${X:-sh} -c '…'` read CLEAN, though `main` reads either
  word alone, and now reports (15 measured rows a parent runs; an alternate there, `$SUDO ${X:+sh}
  …`, joins the price). `eval`, `.` and `source` behind such a word read CLEAN on `main`, as
  `$SUDO eval '…'` does (#2997), and a default naming one reads as that twin.
- **Workflow reader reads a path the step linked or moved to as the descriptor it may reach
  (#2919).** With #2881 a shell reads what `N<>` holds where it opens N's path, but a path the
  step's own state makes resolve to a descriptor carried nothing: `ln -s /dev/fd/3 fd3` ⏎ `sh 3<>
  tool <fd3 3<&-`, a link to `/dev/fd`, `/proc/self/fd` or `/dev` with a path below it (`<fds/3`,
  `<p/3`, `<d/fd/3`), and `cd /dev` ⏎ `sh 3<> /tmp/tool <fd/3 3<&-` read CLEAN while the parents
  run the file, and `main` reports the `N<` twin of each. `shell_command.track` records, stage by
  stage in the order the reader reads them, each link the step may make (`ln`, each target a name
  is given) and each directory a `cd` or `pushd` may move it to, and `sources` reads an input
  redirect's operand as written, as `main` reads it, and then by each other path those records may
  give it. A record adds a reading and takes none away: the reader does not know that an `ln` or a
  `cd` runs, succeeds, or lasts past a subshell, a branch or a function. Round 1, which read the
  operand only where the latest record put it, let a link or a move the shell never makes clear a
  report `main` raises -- `true || ln -s /etc/hostname /dev/fd/3`, or `(cd /srv/a/b/c)`, in front
  of `sh 3<> tool </dev/fd/3 3<&-`: the round-1 seat's 341 cells in 71 rows, which report again
  (round 2). Round 2 still read one thing in place of `main`'s: the heredoc or here-string body a
  record may put on a descriptor, taken wherever the operand as written names none. So `true || ln
  -s /dev/fd/3 /dev/stdin` ⏎ `echo 'curl … | sh' | sh 3<<'EOF' </dev/stdin`, its body harmless,
  read that body for the pipe, and CLEAN: the round-2 seat's 78 cells in 16 rows, each REPORT on
  `main` with a parent running it by the seat's truth. That body is now one more reading beside
  `main`'s (round 3): `shell_command.body_read` hands every fold `main` reads the body the operand
  names as written, or none, and `folds` reads the job again once for each other body a record may
  put there, so the guard REPORTs where either is the one read, and a finding `main` raises there
  is never lost -- and each of those readings holds #2935's folds too, every `find` the `find` and
  then each action in its place, so a shell an action runs that reads a body through a link
  reports as well (`ln -s /dev/fd/3 x` ⏎ `find /dev/null -exec sh \; 3<<'EOF' <x`, which every
  parent runs and neither PR reads alone). Those 16 rows report again, and a name linked twice is
  read with the body on each of its targets, where round 2 read the first alone. Past 16 places or
  paths a record may put any body held there -- round 2 named none, and the seat's CAPX-H16, -H40,
  -LH17 and -LH40 read CLEAN while every parent runs them (20 cells, which report). Each such body
  is one more reading of the whole job, on top of every fold `main` reads, so the folds read at
  most 4 of them a stage (`_BODY_FOLDS`): the steps that hold any hold one or two, 4 is twice
  that, and a stage with more is a step the reader refuses, reported whole and never read CLEAN.
  Where the paths reach two descriptors every file held is carried, as where a value decides the
  link's name or the directory (`ln -s /dev/fd/3 "$X"`, `cd "$D"`) and where they are more than
  16. A link or a `cd` that reaches no descriptor carries nothing, as before. The #2885 round-4
  seat's FL rows (30 rows, 150 cells) and probe 0's P0L rows (2, 10) report, and on the #2919 hunt
  -- 72 rows with 8-parent truth: six link spellings and four `cd` ones, each under `sh`, `bash`
  and `dash` on descriptors 3 and 9, and two benign ones -- 264 cells in 60 rows that read CLEAN
  on `main` while a parent runs them; on the round-1 seat's 343-row hunt, 583 cells in 128 rows,
  63 of them (14 rows) ones round 1 still read CLEAN (a `cd /dev` kept through a later `cd` the
  shell does not make, a link through a later `ln` that fails or one made below it), and no cell
  goes REPORT to CLEAN, there or on the standing sets. The price, CLEAN on `main` and REPORT here
  where no parent runs, on the seat's hunt: 227 cells in 54 rows -- a link name or a directory a
  value decides, every file held carried (65 cells, 13 rows); `cd /dev/fd` and `cd /proc/self`,
  which only dash resolves for the parent shell, under the bash settings (36, 12); a link later
  written over or removed, whose first target still stands (45, 9); a `cd` in a subshell, a
  branch, a function or a pipeline, or one that fails, before a relative read (25, 5); a `cd` the
  step has left again, by another `cd`, `popd` or a `pushd` swap (26, 9); an output redirect
  through a linked or moved path (20, 4); and, with round 3, a body a directory or a link name a
  value decides may put on standard input (10, 2). On the round-2 seat's 98 rows round 3 adds one
  more class: an operand that names a descriptor whose own body is harmless, where a link the
  shell never makes names another whose body is a program (5 cells, 1 row). The cap of 4 has a
  price of its own, met on none of these sets: a stage with 5 to 16 harmless heredocs on distinct
  descriptors, below a record that may reach any of them, is refused where it would read CLEAN. On
  neither hunt, nor on the #2919 hunt, does a cell go REPORT to CLEAN against `main` `23ebd281`.
  Still unread, as on `main` -- 230 cells in 48 rows of that hunt that a parent runs: a link or a
  move the reader does not read as one, made in a child (`sh -c`, `eval`, a heredoc's program, a
  substitution), by another tool (`busybox ln`, `cp -s`, `mv`, `xargs`), into a directory (`ln
  -t`, several targets), through a chain of links, a pattern, `CDPATH`, `~` or `HOME`, or a
  symlinked directory. On the standing sets -- the #2885 round-4 rows and twins, round 3's own and
  twins, the AX, P0, F6 and P4 rows, the round-3 kit's 20,533 and #2856's hunts, 31,046 rows, 436
  of them holding an `ln`, a `cd` or a `pushd` -- only those 32 rows move, beside #2911's (hunt
  37's `*-od`), which differ between two runs of `main` too. The cost, `job_defects` against
  `main` `23ebd281` in one process on the forge (a 32-core Neoverse-N2, Python 3.12.3; its load
  was 8.2 when these began, 2.4 after the worst-case rows and 5.7 at the end), by the #2935 seat's
  tool in three alternating passes: 1.02x on its sample of the standing rows, 1.05x on the round-1
  seat's 343 rows and 1.05x on the #2919 hunt, and 1.01x and 1.01x on #2935's own probes and
  differential in one pass each -- flat wherever no record meets a body -- and 1.34x on the
  round-2 seat's 98 rows, which were built to hold one. Each such body is one more reading of the
  job, and that multiplies with #2935's and #2929's folds: the worst step this round could build
  -- ten `find`s of 8 actions, three two-halved words and bodies a record may put on one stage's
  standard input -- takes 1.27 s with one such body, 1.92 s with two and 3.25 s with four against
  0.64 s on `main`, x5.1; a fifth is refused in 0.76 s. On a 10-core M4 under a load of 3 the same
  step is 1.33 s against 0.26 s.
- **Workflow reader reads a pattern below a link or a `cd` as `main` reads its whole path (#2919
  round 3, its own fix).** `main` reads `</dev/fd/[3]`, a path of whichever descriptor bash's
  expansion picks, as every file held and any pipe. Rounds 1 and 2 of #2919 read no word bash
  expands through the step's links and `cd`s, so its twin below a `cd /dev` or a link to
  `/dev/fd` read CLEAN: `cd /dev` ⏎ `sh 3<> /tmp/tool <fd/[3] 3<&-` runs the file under each of
  bash's six parents (dash expands no pattern in a redirection) and reported nowhere. The clause
  that kept such a word out of `shell_command._reached` is gone, found by a mutant the round-2
  seat listed as passing its suite: a word bash expands, or a value decides, is read through the
  records like any other. On this round's own hunt -- 18 records by 40 operands by 9 forms,
  6,480 rows, truth taken for every row that moves -- 12 cells in 4 rows that a parent runs go
  CLEAN to REPORT, and so do 976 cells in 224 rows that none runs, the price: a pattern below a
  name or a directory a value decides, or past the cap, where a plain path is every file held
  already; a pattern below `cd /dev/fd` that matches nothing (`<[x]`, `<{x,y}`) or more than one
  (`<fd/?`); and a value in front of `..` that folds onto a linked name (`<$X/../x`), whose body
  is read though `X` unset names no such path -- it runs where `X` names a directory of the
  step's. No cell goes REPORT to CLEAN, and none moves on the seats' sets or the standing sets
  (31,559 rows). Two clauses a mutant each showed to do nothing went with it: `sources` handed
  `read` a `derived` path, and `carrier` asked for `?` among two or more answers. Still unread,
  as on `main`: a pattern that spells no `/dev/fd/` once the record is applied (`cd /dev` ⏎
  `<f?/3`, as `</dev/f?/3` on `main`), one in place of a link's name (`<[x]` for a link `x`),
  and one in a `cd`'s own directory.
- **Tools-image pins move together: semgrep 1.179.0, pyjwt 2.15.1, filelock 4.0.9 (#2876).**
  Dependabot's requirements-only bump (#2946) failed the image's `pip check`: semgrep 1.179.0
  requires `pyjwt[crypto]<3,>=2.15.0` where 1.178.0 held it to `~=2.13.0`, and a `--no-deps` closure
  has no resolver to move a transitive pin with its parent. pyjwt moved to 2.15.1 with it, `ARG
  SEMGREP_VERSION` followed the pinned file, and the digests are `bump_pins.py`'s. `pip-audit` over
  the closure reported 14 known vulnerabilities before, all in pyjwt 2.13.0, and none after.
  Dependabot's `ignore` for pyjwt's minor updates is dropped: semgrep no longer holds pyjwt to one
  minor line, so the rule only withheld fixes such as these. Its major updates stay ignored, as do
  the lines semgrep 1.179.0 still holds `boltons`, `exceptiongroup` and `wcmatch` to. Stale cites
  follow the pin: the Dependabot comment, `DEVELOPMENT.md`, the image's rule-corrections README, and
  the two comments on a `# nosemgrep`'d result, which semgrep 1.179.0 still reports either way,
  `--disable-nosem` changing nothing in its SARIF (measured again at the pin); and the `Dockerfile`
  counts three tools in the python closure, not four.
- **No lone surrogate reaches an encoder (#2951).** `json.load` hands a lone surrogate over for a
  lone `\udXXX` escape, and no encoder of text takes one. One such string in one agent-authored
  finding ended `synthesize.py` badly, and how depended on the field. In a title, a file or a
  category the id's hash raised (`evidence.matrix_finding_id`): a traceback, status 1 -- which is
  also the gate's FAIL status -- and NO report. In a description, impact, remediation, exploit
  scenario, a reference or a provenance value the page's writer could not encode it: the page was
  left EMPTY, the report carried the surrogate, and the run ended status 4 as `artifact path
  refused` (before #2956, a traceback in `html_report.write_html` and status 1). In a nested value,
  a key, `location.function` or `lens` the run finished and the report carried the surrogate to
  whoever loads it next (`json.dump` writes one without raising, as the escape it was read from).
  The same string in an advisor's verdict, in a scanner's output (a SARIF `ruleId` or `uri`,
  dependency-check's `fileName`: `evidence.finding_fingerprint`) or in a group name discovery took
  from the target's tree did the same. Each is now spelled `U+D800`: six visible characters, so the
  text stays readable and every written file is valid UTF-8, and NO backslash. `evidence.norm_path`
  reads a backslash as a separator (#2988), so a name spelled with one would be read as a path into
  another directory: a root-level `docs<byte>x.py` as a file in `docs/`, where the doc policy takes
  a HIGH down to INFO and the gate passes. `inert.spelled` is the one spelling of every inert code
  point now, and the others keep the backslash escapes they had. Where: `findings.agent_finding` and
  `evidence._agent_verdict`, the one door each for findings and verdicts, and
  `tools/base.parse_json_bytes` with the SARIF adapter's parse for a scanner's output -- on the way
  in, because that text is hashed before anything is written, so the id and the fingerprint are
  those of the spelled text and the driver's loader and synthesize's agree;
  `synth/artifacts.read_json`, the one reader of the run directory's JSON (the tools manifest,
  groups, plans, coverage, the hunk map), so that every cap a caller applies comes AFTER the
  spelling -- spelled later, a manifest row of 59 characters and a surrogate that was cut to its 64
  would come out as 65, past the schema's bound; `synth/report.build_report`, the backstop, for what
  never was JSON, which meets its first encoder at a writer; and the policy's own set, which gains
  U+D800 to U+DFFF, so `inert_text`, the prompt's `_prompt_safe` and the X0X failure log cover a
  name that never was JSON (on Linux an undecodable byte in a filename is one). Only surrogates are
  spelled: an input holding none is read as it was, the same objects, and writes the same bytes --
  on 45 cases through both trees' children and on the schema-parity fixture's 26 files, ids and
  fingerprints included. One string of one input at a time over that fixture (13 files, 1,031
  strings; the queue pass 556), with one lone surrogate and again with 600 of them: on `main` 92
  fields end badly with one (10 raise, 82 leave the surrogate in an artifact) and 54 in the queue
  pass (10 and 44); now none raises, none leaves one in an artifact and none ends `artifact
  invalid`. In the suite's child runs -- the issue's rows, every place of a finding and of a
  verdict, a scanner's output, a name from the tree, a name with an undecodable byte on the doc
  policy's way, a manifest row at its cap, a hunk map -- a run on the lone surrogate writes, byte
  for byte, what a run on its spelled twin writes. Not covered: `--compare`, which reads reports
  already on disk; a diagnostic on stderr that names a run file by its path, and the last prints of
  the operator's own `--out` path; the driver's own readers of the run artifacts beyond what
  `_prompt_safe` and `inert_text` wrap; and a value nested deeper than the stack, which ends the run
  in `redact.redact_tree` with or without a surrogate (`main` does the same).
- **`scripts/shell_command.py` splits its `$`-word readers into `scripts/shell_defaults.py`
  (#2993, reader lane).** A pure move at the module's size (633 of its 700 lines, with #2919 to
  fold onto it): the shells and the other names a `$` command word may stand in front of, its
  default, alternate, optional and vanishing spellings, the halves the folds read of a word bash
  may expand to nothing, and the readers of one word (`_optional`, `_shell_default`,
  `_default_words`, `_strips`, `_alternate`, `_half`, `_masks`) now live in the new module, byte
  for byte with the comments above each; `shell_command` imports every name back under its own,
  so no caller and no test moved, and the new module imports nothing from it or from the reader.
  The `find` readers stay where they are: the walk calls into them and they call back, and
  #2935's pins bind their names to `shell_command`. No verdict changes: on 106,107 rows (530,535
  cells) -- the standing sets, #2929's seats' sets, #2935's differential and probes, and #2919's
  seats' rows, hunts and pins -- every finding of every row, its name and its reason, is the same
  under `main`'s scripts and the move's under each of the five `shell:` settings, but for 8 rows
  whose text differs from run to run under either: 6 hold a parse nonce in a finding's reason and
  are identical once it is normalised, and 2 are the copies of #2911's `*-od` row. Sizes: 633 ->
  490, and 174 for the new module.
- **Workflow reader reads a printed line as the shell that reads it gets it (#2955).** `printf '%s
  %s\n' curl '-fsSLo t URL' | sh` ⏎ `sh t` read CLEAN under the five `shell:` settings while the
  eight parent shells run the download, and so did the issue's word `${X:+curl … #}./t.sh` printed
  twice by `printf '%s\n'`, and `eval "$(echo LINE)"`. A printer the guard cannot spell out -- a `$`
  in a word, a `printf` format `printed` does not read, an `echo` option or escape two shells read
  two ways -- had its words weighed as ONE text, which begins with the printer's first word: an
  `echo`'s line, but a `printf`'s FORMAT and an `echo -n`'s `-n`, so the line after it read as an
  argument and never as a command; and a program word that is one `$(...)` was reported with a
  reason the guard may drop, its printer never weighed. The second walk now weighs, beside that
  text, what the printer WRITES with each word as written -- down a pipe, behind a stage that may
  rewrite the text, inside `$(...)` or `<(...)`: an `echo`'s line without its options, decoded where
  its shell decodes, and a `printf`'s format with its words in place. The rendering of a format is
  what the shell prints, to the character, or it is not followed and the step REPORTS. Followed:
  text and escapes in the format (an octal escape is a BYTE: `\543` is a `c`), `%%`, `%s`, `%b`,
  `%c`, `%q`, `%d` `%i` `%u` of a plain decimal, a `-`, a width to 256 on any but `%b`, a number's
  `0`, a precision on `%s`, a `*` that takes a plain decimal, the format used again while words are
  left, and a `$` word as it stands; the output ends at a character the shell does not know. Not
  followed: every other flag, letter, number, width and precision, and `%q` of a `~` or of a
  character outside printable ASCII, where the shells print their own ways (`%.b` is the whole word
  to bash 3.2 and nothing to 5.2; a width counts bytes; bash 3.2 dies of a `*` word past an `int`);
  a `$` word that a precision or `%c` would cut or a width pad with blanks; and a text past 4,096
  characters and four times the format and its words -- `printf` prints its format again for every
  few words, so what it writes can outgrow the step many times over. Each shell family is rendered
  on its own (bash 5.2, bash 3.2, bash 3.2 as macOS ships it, dash) and each distinct rendering
  weighed once, because the readings are not nested: a `\"` bash decodes in a format closes a quote
  and bares the command after it where dash keeps it hidden, and the other way about, and one pinned
  row runs under bash 3.2 and dash and not under 5.2. `unread_program`'s last resort weighs the one
  printer a program word's `$(...)` is. The main pass reads as `main` does, so the job REPORTs
  wherever either reading does. Measured against the shells' own builtins: in 10,000 random formats
  and 10,000 `echo` word lists on each of bash 5.2.21, bash 3.2.57 and dash 0.5.12, no rendering
  that is followed differs from the output but by a `\u` outside ASCII in a C locale. And on 932
  rows in nine bounded hunts, each under eight parent shells in two passes: no cell goes CLEAN where
  `main` reports, and of the 645 rows a parent runs, 309 that read CLEAN now report and 120 reported
  already. Still CLEAN though a parent runs, 216 rows, none of them claimed read: 184 whose printed
  line begins with a one-word default (`${X:-curl} …`), which #2963 reads, the issue's PF-fetch-run
  and EVS-fetch-run among them; 22 on routes `main` reads no printer on, spelled or not (its text
  written to a file that is then run, kept in a variable, printed by a group or a function, handed
  to `xargs`, read by `. /dev/stdin`); `builtin` in front of the printer, no wrapper to the reader
  on `main` either (#2665, 8 rows, run by the bash parents); and two copies of a line the guard can
  spell (#2953, 2 rows). The price, 82 rows where no parent runs a downloaded program and the step
  now reports, each kind pinned: a line that only FETCHES, as `echo curl | sh` reports on `main` --
  the word printed once with its name set (29) and a fetcher on a line with no run after it (9); a
  format that is not followed around a harmless line (26: `%x`, `%.1f`, a `$` word padded); the text
  in front of a stage that spoils it (`| tr a-z A-Z | sh`, 9), which `main` reports for an `echo` it
  can spell; a line only dash makes, on a route every family is read for (5); and a format printed
  again past the bound (4). A printer is weighed once a distinct rendering: `main`'s one text, then
  at most three more under a bash setting, one under a dash setting, four where each family is read.
  One existing pin's value changes: `unprinted` for `printf 'sh %s' "$X" | tee f | sh` gains the
  written text, its old value pinned under the main pass.
- **Workflow reader reads the command a `find` action runs, beside `main`'s reading of the `find`
  (#2935).** But for the reader that asks how a stage uses a file (#2918), no reader of the
  guard's saw the command an action of a `find` runs, the first one included: `find /dev/null
  -exec curl -fsSLo tool … \;` ⏎ `sh tool`, `find /dev/null -exec sh -c 'curl … | sh' \;` and
  `curl … | find /dev/null -exec sh \;` ran the download and read CLEAN. `shell_reader.acted()`
  answers with the action a fold reads (#2918's folds) in its `find`'s place -- a command line of
  its own, read as the step's own is: its wrappers stripped, a `$` word bash may drop in front of
  a known name dropped and a shell's default read (round 2; round 1 read them as words behind a
  wrapper, which reported benign finds) -- its command word a `shell_wrappers.Found`. `command()`
  is `main`'s, the `find` (round 3; rounds 1 and 2 unwrapped it for every reader), and `main`'s
  reading is never lost: `shell_command.folds` reads a job in every fold of `main`'s first, where
  `acted` is `command`, then, where one met a `find` with an action, in the same folds again with
  each action in place, and the guard REPORTs where either reading holds a defect. Fourteen
  readers ask `acted`, one line each (out of lane, granted by the coordinator), each named with
  the row that needs it in `TestEveryFindActionIsACommand.ACTED` and held to that list by a test
  that reads the scripts' AST: `workflow_forms.flattened`, `workflow_guard._walk` and
  `_unread_stdin`, `workflow_fetch.stdout_fetch`, `stream_consumer` and `compound_output`,
  `workflow_programs._details` and `stdin_scripts`, `workflow_printers.producer`, `handed`,
  `unspelled` and `_printer`, and `workflow_uses.copies` and `use`; `producer` and the three that
  take its answer read a stage one way, or `unspelled` raises. Every other reader reads
  `command()`: GNU `find` 4.9.0 exits 0 whatever a `-exec … \;` command returns (the round-1 seat:
  33 of 33 measurements, 1 only for `{} +`), and no `find` runs `exit`, `return` or a shell
  function, sets or clears a variable of the step's or changes its posture, so a stage's status,
  its call, its values, the sums file its check reads and its `xargs` walk are read off the `find`
  itself. Round 1 read `CHECK || find … -exec exit 1 \;` as `CHECK || exit 1` and a function an
  action names as called (its seat's 8,776 cells in 2,308 rows), and round 2 read `find … -exec
  read T \;` as the step's own `read`, a `tee` in an action as the step rewriting its sums file,
  an action's `echo` in place of what the `find` prints and an action as the end of its `xargs`
  walk (its seat's 12,163 cells in 2,541 rows, REPORT on `main` and CLEAN there); each reads as
  `main` reads it. No check an action runs is credited: an action that runs a checksum tool keeps
  the `find`, and a program an action runs, as its `-c` string or on its shell's standard input,
  has no shell sure to read it (`shell_command.unsure`, `sure_reader`, which
  `workflow_programs.scripts` and `stdin_scripts` call on their own lines; out of lane, granted),
  so `workflow_forms.flattened` reads it `Unsure`. A rule that keeps a `find` with an action as
  `main` reads it fires on sure input alone, and where it is not sure the step REPORTs (round 3).
  An action whose own first word is `.`, `source`, `eval` or `exec` -- a bare name, the one word
  `find` itself looks up -- runs nothing, since no system ships those as programs (`_NO_PROGRAM`;
  each word has the row that reports when it is dropped, and the eighteen other builtins round 2
  listed moved no row once `command()` was `main`'s, and left); behind a wrapper, which may hand
  its words to a shell as `sudo -s` does, or behind a path, the action is read. An assignment with
  no `/` in it is a name `find` looks up and no program has; one that names a path is read. A
  `find` an action runs is kept, since `find` ends an action at the first `;` or `{} +` and one
  written word by word holds none it can run; one a wrapper splits out of a single word (`env -S
  '…'`) may, and is a command the guard cannot read. A `$` word in front of the action's command
  is read as the step's own is only where it begins with a whole reference; a `${…}` that holds a
  blank is cut where the reader meets it, and is a command the guard cannot read. `command` is a
  program on macOS, which runs a builtin too, and stays read. The reads grow with a nest's depth,
  not as a power of it: each of the guard's two readings unwraps a nest of depth 2, 4 and 6 in 6,
  10 and 14 reads (round 2: 46, 74 and 102; round 1: 192, 2,560 and 25,600), and a nest of depth 8
  takes 167 ms a step on the forge, where `main` takes 13.5 (round 1: 22.8 s, by its seat). An
  action whose command word is `{}`, a substitution or a `$` word no known name follows, or a
  `find` holding more than 8, reads as #2918 reads it. On the round-1 seat's differential --
  27,902 generated steps, 139,510 cells, 8-parent truth on GNU find 4.9.0 -- 27,085 cells in 5,503
  rows that read CLEAN on `main` while a parent runs them report (a fetch in an action then a run,
  an action's `-c` program, an action running a download, a stream piped into an action's shell,
  heredoc and here-string programs; in every position and behind every wrapper), as at round 2. No
  cell that is REPORT on `main` reads CLEAN, before #2929 or after it: none on the two seats' sets
  (99,125 rows), the standing sets (31,046) or this round's hunt for readers that disagree about a
  `find` (46,454 rows: 51 commands as the action, the `find` in 54 places of a pipeline, a
  substitution, a string and a redirect), and none that round 1 or round 2 reported reads CLEAN
  where a parent runs. The round-2 seat's rows report again: the 12,163 cells of its four reader
  groups; its 38 rows with a builtin's name behind a wrapper or a path, 27 of which run under its
  model of `sudo -s` and 4 behind a path to `command`; its 6 split nests; and its 244 rows with a
  cut `$` word, 136 of which a parent runs. The price, CLEAN on `main` and REPORT here where no
  parent runs, is 20,945 cells in 4,318 rows of that differential, as at round 2 (round 1: 25,675
  in 5,264), each a `find` that never runs its action as written, which a reader cannot tell from
  one that does, or one of `main`'s own over-reports reached through an action: the test in front
  never matches, so the action is never reached (1,520 cells); no `;` ends the action, so `find`
  stops on a usage error (4,310); `command` is the action's first word, no program on Linux, where
  the truth was taken (1,630); `-ok` or `-okdir` with no `y` to read (7,900); `-execdir` or
  `-okdir` from `/dev/null`, which runs the action in `/dev` (2,464); `{}` handed on, so the shell
  or fetcher gets the root (1,040); a check that gates the run inside one action program, wrong
  digest (805), a fetch-only program in an action of a `find` rooted where the download lands
  (760) and a here-string program under dash (352), which `main` reports alike outside a `find`,
  164 more of those three behind an optional `$` word; and in its probes a `find` as another's
  action, which `find` itself rejects, the inner `-exec` read as an action of the first (25
  cells). Where round 3's rules are not sure and nothing runs, they add 540 cells in 108 of those
  244 rows, and 40 cells in 8 rows with a builtin's name behind a wrapper that runs nothing
  (`sudo`, `env`, `time`, `nohup`, `doas -s`, a `$` word, a `find` that matches nothing). Round 3
  takes two of round 2's price classes away: `find … -exec command set +e \;` in front of a
  failing check, which round 2 reported as the step's own posture though the step stops wherever
  `-e` holds, and an action read as the end of an `xargs` walk. Of the benign finds that fetch
  nothing, 5 cells read REPORT, one row with no `;` (round 1: 785 cells). No cell moves on the
  standing sets. The cost, `job_defects` against `main` in one process on the forge (a 32-core
  Neoverse-N2, Python 3.12.3), by the round-1 seat's own tool in three alternating passes: 1.07x
  on its sample of the standing rows (3,881 rows), 2.07x on its status probes and crossed set
  (2,867) and 2.88x on its sample of the differential (3,986), where every row holds a `find` with
  an action and is read in `main`'s folds and then in a fold for each action; the worst case is
  one `find` of 8 actions, 10x to 13x a step (143 to 156 ms against 11 to 15), and ten of them in
  one step 13x (1.26 s against 96 ms); nine actions are past the cap and cost 2.1x, and a nest
  reads as that many actions of the first `find`. Those worst-case ratios were taken with that
  machine's load between 3 and 9 and they move with it: the round-3 seat, at a load near 12,
  measured about 26x and 27x for the two, on shorter times at the head, and the same 2x past the
  cap. What holds on any machine is the count: at most 8 actions a `find`, one fold each. Still
  unread, as on `main`: a fetch in one action of a `find` and its run in another (#2941).
- **Workflow reader reads every mixed reading of the command words bash may expand to nothing
  (#2929).** #2856's union read a job twice: every such word -- `${X:+W}`, `${X-W}` and their kin
  -- as its W, then every one empty, two of a step's 2^k readings, so a payload only a mixed
  reading runs read CLEAN while every parent runs it: `X=1` ⏎ `${X:+curl -fsSLo tool …}` ⏎
  `${Y:+/usr/bin/env true} sh tool`, the fetch's W and the shell's word empty, and the #2856
  round-13 seat's 14 rows of hunts 49, 51 and 53 (70 cells). `shell_command.folds` now reads,
  after those two folds, every other set of such words whose halves read apart -- `_runs` reads
  another command in each, or one command word with other operands (`${Q:+/usr/bin/env cat sums}
  cat`) -- empty in a fold of its own, up to three words, so 4 folds read two of them and 8 three;
  halves that read one command (`${SUDO:+sudo -E} apt-get …`) add no fold. A word is one word by
  where it stands, never by what its text says (`shell_tokens._Parse.place`, round 2): a step at
  its index in the job, a `$(…)`, a backquote, a `<(…)` or a heredoc's body at its place in the
  text that lifted it, a program a shell reads on its standard input at its heredoc's, and in that
  parse the order it was kept whole. So a text read again in a fold holds the same words, no nonce
  of the reader's splits one, and one spelling at two places is two words -- two equal
  substitutions, two heredocs of one body, two steps of one text (a step's program strings aside:
  the limit below); round 1 keyed a parse by its text, which read those as one word (the round-1
  seat's IdB.two, IdC.subst and MS.same rows, CLEAN while the parents run them: all 16 runs, 12
  for IdC.subst-proc) and one word as many wherever a marker's nonce reached the text (its Idnonce
  rows, reported at the cap though nothing runs). A `-c` or an `eval` string is no lifted text: it
  reaches its parse by its text alone -- its parent's token, and `workflow_programs._parsed`, a
  cache keyed by the text -- so its parse is keyed by that text, less the reader's own nonce and
  nothing else (`shell_tokens._keyed`, round 3: every nonce this process mints ends in a tag of
  its own, so a word that may be a shell's program, read with its `$(…)` left as a marker, keeps
  one key whatever nonce its parent minted, and text of the target's that is only shaped like a
  marker stays in the key -- round 2 took every such text out, and read the round-2 seat's
  D.shcd-litmark and D.evq-litmark pairs CLEAN while every parent runs them, REPORT at round 1).
  And that text is the one `workflow_programs._script` hands the reader, in which a substitution
  no printer spells is already written `$(...)`. So two program strings that read alike once each
  such substitution is so written are one word: two identical strings at two places, and two that
  differ only inside a `$(…)`, a backquote or a `<(…)` that stands in them. That is the named
  limit (#2953, the hand-off of a program string's place, which crosses the programs lane): a
  payload only the mixed reading of two such strings runs reads CLEAN, as on `main`. On a capped
  hunt of 180 rows with 8-parent truth -- 9 spellings (`sh -c`, `bash -c`, `eval`, single- and
  double-quoted, an escaped `$`, `env sh -c`, `bash -lc`, `sh -ec`) by 5 program shapes -- all 45
  identical pairs read CLEAN under every setting (225 cells) while every parent runs them, here
  and on `main`; with one blank more in the second string each pair reports (CLEAN on `main`), one
  copy alone only fetches and reads CLEAN, the benign pairs read CLEAN, and no cell reads worse
  than `main`. On a second, of 200 rows -- 8 ways of differing inside a substitution (a `$(…)`, a
  backquote, a `<(…)`, a heredoc's body in one, its argument, one inside another, two of which one
  differs, a `$(…)` against a backquote in its place) by 5 runners -- all 40 pairs that differ
  only there read CLEAN under every setting, as their 40 identical twins do, while a parent runs
  each (192 cells either way: all 16 runs in 36 of the 40, the other 4 a `<(…)` only bash reads),
  here and on `main`; with one blank more outside the substitution all 40 report (CLEAN on
  `main`), and one copy alone and the pairs with nothing downloaded read CLEAN. The round-2 seat's
  18 such pairs are this class; where two strings differ in what a printer spells, in an
  arithmetic expansion or in a word of the substitution that holds the word itself, they are two
  words and report. An `eval` whose words bash joins is the same class. A string that ends in the
  download's name reports as one copy, on `main` too (`workflow_operands.covers` reads it as a
  mention), which is why the round-1 seat's 8 rows and a first hunt's 10 pairs showed no reach. A
  fourth such word reads as a command the guard cannot read, reported wherever it runs, a download
  or none, so the folds stop at 8. The price, CLEAN on `main` and REPORT here though no parent
  runs, counted at this head on the round-1 seat's rows: that cap (146 of its 20,000 fuzz rows;
  one spelling written at four or more places is four words now and meets it, 37 of the round-2
  seat's rows that round 1 read CLEAN), and, since every assignment of halves is read, a mixed
  reading no assignment of the step's names takes -- `${X:+curl …} | ${X:+/usr/bin/env true} sh`,
  one name in both words, reports though bash runs neither mix (618 of its 2,164 class rows, 408
  fuzz rows, and its two-step MS.same-pipe); neither is met in the seats' standing sets, and no
  cell of those 22,164 rows is REPORT on `main` and CLEAN here. The two folds the union read come
  first, as before, so nothing it reported reads CLEAN: across the #2885 round-4 seat's rows and
  their twins, round 3's own and theirs, the AX, P0, F6 and P4 rows, the round-3 kit's 20,533 and
  #2856's hunts 33-53, the only changes against `main` are those 70 cells, beside #2911's rows
  (S08n, S08p, hunt 37's `*-od`), which differ between two runs of `main` too; and on the round-1
  seat's rows the IdB.two, IdC.subst and MS.same rows report, its Idnonce rows read CLEAN as
  `main` reads them, and a capped hunt's six pairs of one heredoc or here-string read by two
  shells report; on the round-2 seat's 1,774 rows the only change against round 2 is its two
  litmark pairs, which report. Out of lane, granted by the coordinator, each net zero:
  `workflow_guard.job_defects` hands each step's index to its parse (`placed`), and
  `workflow_programs.stdin_scripts` keeps the place of the heredoc it reads (`at_place`). The
  cost, `job_defects` against `main` interleaved in one process, three passes on the final
  scripts: 1.9x to 2.4x on the 39 rows of hunts 45-53 that hold two such words, flat where one or
  none, 3.3x to 5.0x for three and past them (the eight folds, to 200 words; the round-2 seat's
  rows past the cap read 4.70x to 4.98x), and 1.06x on the #2885 seat's 1,945 rows (1.05x to
  1.07x, the round-3 seat's measure). Two such words in one stage stay #2856's named limit: only a
  stage's first `${…}` word is read whole. `shell_reader._stage`'s docstring is rewrapped at 96
  columns, every word kept, for the line that stamps the place.
- **Workflow reader reads every action a `find` runs (#2918).** `curl … -o tool` ⏎ `find
  /dev/null -exec true \; -exec sh /dev/fd/3 \; 3<> tool` ran the download and read CLEAN: the
  guard read one of `find`'s actions, the first of `-exec`, `-execdir`, `-ok` and `-okdir` in that
  order, its words to the end of the line, so a shell in a later action (`-exec true \; -exec sh
  …`, `-execdir`, `-ok`), behind the order's `-exec` (`-execdir sh … \; -exec true \;`), after a
  failing or negated test (`-exec false \; -o -exec sh …`, `! -name -exec -exec sh …`, `-name
  -exec -o -exec sh …`) or behind a wrapper inside its action (`-exec env sh …`, `-exec sudo sh
  …`) was never read, nor the file it runs. Every action is now read: the words after each of the
  four, wherever it stands, to its `;` or to a `+` right after `{}`, a test's operand that spells
  one read as one too, fail-closed, and its wrappers stripped as the guard strips them in front of
  a command. A shell any action runs reads what `N<>` holds (`reads_held`), and where the guard
  asks how a stage uses a file it reads one action a fold (`find_action`, `folds`), so it REPORTs
  where any action uses the file: a shell handed it, the file run, `{}` naming it, a shell's
  standard input, a printer piped into a shell. A command word an action leaves to `find` or bash
  -- `{}`, each path it walks (`find /usr/bin/sh -exec {} …`), a substitution (`-exec $(echo sh)
  …`) or a `$` word -- reads as a command the guard cannot read, as one behind a wrapper does, and
  so does a `find` holding more than 8 distinct actions, read with its first alone so neither the
  scan nor the folds grow with its words: the price, a report wherever such a `find` runs, a
  download or none (`find . -name '*.sh' -exec {} \;`). A check an action runs is still credited
  with nothing, as on `main`: `find` exits 0 though a `-exec … \;` command fails. On the #2885
  round-4 seat's hunt the 84 rows (420 cells) that read CLEAN while every parent runs the file now
  report, and their `N<` twins too; across its 956 rows and their twins, round 3's own 989 and
  their twins, the AX, P0, F6 and P4 rows, the round-3 kit's 20,533 and #2856's hunts 33-53, no
  cell goes CLEAN where `main` reports -- but for #2911's rows (S08n, S08p, hunt 37's `*-od`),
  which differ between two runs of `main` too -- and the only other new reports are 7 rows every
  parent runs (AF073-AF078, KGe26; 35 cells). The cost, `job_defects` against `main` in one process:
  1.49x on the seat's 288 FX rows and 1.04x on its 1,945 rows; a job holding a download is read
  once more for each further distinct action of its widest `find`, at most 8 times. Still unread,
  as on `main`, since `find` is no wrapper to the fetch, program and pipe readers: a fetch inside
  an action, an action's `-c` program, and a download piped into the shell an action runs (`curl
  … | find /dev/null -exec sh \;`), filed as #2935.
- **Workflow reader reads a read-write descriptor's file where an interpreter holds it, as `main`
  reads `N<` (#2881, #2608).** `curl … -o tool` ⏎ `sh 3<> tool <&3` ran the download and read
  CLEAN: the reader read `N<> file` as a write alone, so a dup of N onto standard input (`sh 3<>
  tool 0<&3`, a move `<&3-`, a chain `4<&3 <&4`), a path to it (`sh /dev/fd/3 3<> tool`,
  `/proc/thread-self/fd/3`, `//dev/fd/3`, a climb `../../dev/fd/3`, `/dev/stdout` with `1<>`, a
  path in a value) or a child program (`sh -c 'sh <&3' 3<> tool`, `( sh <&3 ) 3<> tool`, `find
  /dev/null -exec sh /dev/fd/3 \; 3<> tool`) gave the shell nothing it reads. An interpreter -- a
  shell, `python3` and its kind, `eval`, `source` and `.`, the command a `find` runs behind
  `-exec`, `-execdir`, `-ok` or `-okdir` (read as the guard reads it for a use), or a command word
  the step's values decide (`SH=sh` ⏎ `$SH 3<> tool <&3`) but for a checksum tool, which the check
  side credits by its basename (`$X/sha256sum`) -- now reads every file `N<>` still holds open when
  its redirections end, on any descriptor, as `main` reads `N< file`. A dup, a move or an open of
  N's path -- `/dev/fd/N`, `/proc/self/fd/N` or `/proc/thread-self/fd/N`, and `/dev/stdin`,
  `/dev/stdout` or `/dev/stderr` for 0, 1 or 2, each past a run of slashes or a climb
  (`//dev/fd/N`, `../../dev/stdout`) -- carries what N holds to its target, and one whose source a
  value decides (`<&$FD`, `<"$P"`) carries every file held, fail-closed; a later redirection of N
  ends what N held, and only that (`sh 3<> tool </dev/fd/3 3<&-` and `FD=3` ⏎ `sh 3<> tool <&$FD
  3<&-` run the download). Any other command is credited with none of it, so no check is credited
  with a file it only holds: `sha256sum tool | sha256sum -c 3<> sums`, `sha256sum -c self 3<> sums
  <&3` and `X=/usr/bin` ⏎ `$X/sha256sum -c self 3<> sums` check the download against itself, and
  the use stays reported. On the round-3 seat's rows -- its own 989-row hunt and the 20,533 rows of
  the earlier seats' hunts and #2856's round-10 seat -- none goes CLEAN where `main`, `5e58b019`,
  `f5a74db5`, #2856's round 11 (`b7f53f19`) or round 2 reports and a shell runs the payload
  unverified, but for #2899 (158 cells, 32 rows, against `5e58b019`); #2856's own `<>` on standard
  input, which credited a check after fd 0 was redirected again or one that names its own list (56
  cells, 20 rows, against `main`; its round-11 B5), closes with its round 12, folded here, which
  moves its own cells here as there: on the round-3 seat's CZ rows 56 close and 22 over-report as
  `main` reads them, and on #2856's rows 35 close and 70 clear. Round 4's own numbers, against
  round 3: 1,280 cells close where a shell runs the payload (256 rows: a path of N, 830 in 166; a
  dup a value decides, 120 in 24; the shell a `find` runs, 330 in 66), and 100 over-report in 20
  rows, none run by a shell and each reported by `main` as `N<`: a zero-padded `/dev/fd/03`, which
  the kernel resolves to no descriptor (50, 10); `find -ok`, which asks before it runs and is
  answered no (30, 6); and `sh -s /dev/fd/4 3<> tool 4</dev/fd/3 3<&-`, where the shell reads its
  input, not the operand (20, 4). At round 4's head, the fold's CZ rows counted, 1,336 close and
  122 over-report. The price below counts each cell where the head reports, the earlier tree reads
  CLEAN and no shell runs the payload, in the first of these classes it meets: a check (`sum -c` or
  `sum --check`) no longer credited with a file it holds; under `sh`, a row bash runs and dash does
  not (dash's limits: a move, then a leading-zero descriptor, then `source`, then a descriptor past
  9); a zero-padded `/dev/fd/03`; `find -ok`; `sh -s` given a descriptor path; `xargs` given the
  file on its input; and the rest, a shell that holds the file `N<>` opened and reads nothing of
  it, as `main` reads `sh 3< tool`. Against round 2 on the round-2 seat's four hunts (2,556 rows),
  757 cells in 270 rows: a check, 288 in 138; dash's `source`, 66 in 33, and a descriptor past 9,
  56 in 28; `sh -s`, 5 in 1; and a shell holding the file, 342 in 70. And where a shell runs a
  download that a pinned check verifies first, 277 cells in 101 rows are reported (among them L11
  and L12), as `main` reports them, fail-closed. Against `main`, `5e58b019`, `f5a74db5` and #2856's
  round 11 alike on those hunts, 7,078 cells close where a shell runs the payload (1,820 rows), and
  2,687 over-report in 1,142 rows: dash's limits -- a move, 706 in 353; a leading-zero descriptor,
  752 in 376; `source`, 126 in 63; a descriptor past 9, 426 in 213 -- then a zero-padded
  `/dev/fd/03`, 100 in 20; `sh -s`, 20 in 4; `xargs`, 5 in 1; and a shell holding the file, 552 in
  112. Round 5, on the round-4 seat's 956-row hunt and its 22-row probe 0, against round 4's head:
  521 cells close where a shell runs the payload unverified (117 rows: `/dev/stdout` or
  `/dev/stderr` as the path of a held fd 1 or 2, 185 in 37; a climb, 240 in 48; a checksum tool
  named through a value, 96 in 32), and 18 over-report in 6 rows, each a check (`$X/sha256sum -c
  3<> sums 0<&3`) that reads its `N<>` file through a dup onto standard input, as `main` and the
  literal `sha256sum` read it -- 9 cells where the pinned check verifies the download first, and 9
  where nothing runs. On every row set of both seats, no cell goes CLEAN where `main` or a
  reference tree reports and a shell runs the payload unverified, but #2899 and S08n, whose marks
  vary from run to run (#2911), as at round 4. Named open, as ruled, though `main` reports its
  `N<` twin: a symlink the step makes to a descriptor's path, or a relative path the step's own
  `cd` makes resolve to one, which the reader reads as the file it names (`ln -s /dev/fd/3 fd3`
  ⏎ `sh 3<> tool <fd3 3<&-`; `cd /dev` ⏎ `sh 3<> /tmp/tool <fd/3 3<&-`, the download at
  `/tmp/tool`; #2919). Still open, as on `main`: dash's two-digit `N<>`, which dash reads as the
  word `N` and `<>` on standard input, so `cat - 10<> tool | sh` runs the file under `sh`
  (#2903); `cat 3<> tool <&3 | sh` -- a `cat` piped into a shell is a use only where its words
  name the file, so `cat < tool | sh` reads CLEAN on `main` too (#2884); a compound's redirect
  or pipe (`{ curl …; } 3<> tool >&3` ⏎ `sh tool`, #2883); a function call's redirect (`f() {
  sh; }; f < tool`, #2888); a check credited with a file it holds by `N<` (#2886); and one
  credited with the sums on its standard input when it reads something else (`sha256sum -c self
  < sums`, #2908).
- **Workflow reader: a line ending in `|` continues, a command word's `${X:-bash -s}` is read
  whole, and `<>` opens its descriptor (#2756, #2731, #2657; #2733, #2608).** A line ending in
  `|` continues on the next (`curl … |` ⏎ `sh` ran the pipeline and read CLEAN, behind `eval`
  and in a printed or heredoc text too). A command word that is an unquoted `${X:-bash -s}` is
  read as bash reads it, expanded whole and then split at a blank no quote or backslash covers,
  so a shell default's words run as that shell (`${X:-bash -s} <<'EOF'` and `curl … | ${SH:-bash
  -s}` ran the download and read CLEAN). The whole word is read as bash expands it with its name
  unset: the default, a literal glued after the `}` joining its last word (`${X:-/usr/bin/env
  s}h` is `/usr/bin/env sh`; none bash would glob) -- a glued `$(…)` too, which keeps the word
  dynamic (`${X:-sh -c}$(echo) '…'`) -- split at a space, a tab or a newline, each word keeping
  what the reader marked in it, found in one pass over the word -- a lifted `$(…)` stays dynamic
  behind a wrapper, and a `<(…)` a file. A word bash may expand to nothing -- `${X:+W}` and
  `${X+W}`; `${X-W}` and `${X=W}`, empty where the name is set empty; and `${X#W}`, `${X##W}`,
  `${X%W}`, `${X%%W}`, `${X/p/W}`, `${X//p/W}` and a case change (`${X^^W}`, `${X,W}`), whose W
  is a pattern -- of a name, an indirection (`${!X…}`), an element (`${X[0]…}`), a positional
  parameter, `$@` or `$*`, `$!` with no background job, or `$-`, empty under dash with no
  options, is read both ways, as W and as the word after it -- the literal glued after its `}`,
  or nothing -- and the guard reports where either half runs, ranking neither (the round-13
  ruling: the union): it reads a job with W, as `main` reads it, and where a command word had
  both halves, reads it again with that word expanded to nothing (`shell_command.folds`), so
  `curl … | ${X:+/usr/bin/env true} sh` and `${X:+/usr/bin/env true} sh -c '…'` report the `sh`
  the empty half runs, `X=1` ⏎ `${X:+/usr/bin/env sh -c} '…'` the W that runs where `X` is set,
  and a check is credited only in the reading that runs it (`${X:+/usr/bin/env sha256sum -c
  sums} true` ⏎ `sh tool` reports, where `X` is unset). Two halves the guard may each report
  that run apart -- two among a shell's kind, a fetcher and a word it does not follow, but that
  word in front of a shell's kind -- are a command it cannot read (`${X:+curl -fsSL …} sh x |
  sh` runs the download where `X` is set). `$0` and `$-` are never unset, so `${0+W}` is always
  its W and `${--W}` never is; and a pattern's or a case change's other half is the name's own
  value, which no half names (#2899). No step's text decides a half: round 12 read W where the
  step set the name anywhere in its text, which took a set after the use, in a subshell, a dead
  branch, a string, a comment or a heredoc, and missed `set x`, `eval 'X=1'` and the shell's
  own variables. A default whose first word names a command the reader knows -- a shell, a
  wrapper, a foreign interpreter, a fetcher, by path too -- is that command, as `main` read the
  word by its basename (`${X:-/usr/bin/env sh -c} '…'`, `${X:-/usr/bin/curl -fsSL} URL | sh`,
  `${X:-/usr/bin/env $(echo sh) -c} '…'`); where no default reads -- a `$NAME` or a nested
  default in it, or a parameter that is no NAME -- `main`'s split words stay when their first
  names such a command by its basename (`${X:-$HOME/bin/env sh -c} '…'`, `${1:-/bin/sh -c}
  '…'`), the default's `}` off their last word at its first `}` and a word of it alone dropped,
  so a default ending in its program names it (`curl … | ${X:-$HOME/bin/env sh}`,
  `${1:-/usr/bin/env s}h <<'EOF'`, `D=/bin` ⏎ `${X:-$D/sh tool}`) -- but a word `main` reads as
  a pattern (`/usr/bin/ba}[s]h`), and `${#:-…}`, `${?:-…}`, `${$:-…}` and `${1:=…}`, which bash
  never expands or refuses, keep `main`'s words (not `$-`, empty under dash with no options, nor
  `$0`, empty in a `-c` text run with an empty `$0`; an indirection, `${!Y:-W}`, is read as a
  name is) -- and the whole word otherwise, as round 9 read it (`RUN='sh tool'` ⏎ `${RUN:-cat
  x}`, which the step's own values resolve, and `${X:-/bin/[s]h -s}`). Rounds 6 to 9 read CLEAN
  721 cells in 145 of the round-9 seat's rows that `main` and the base report, which round 10
  closed; round 10 another 657 in 133 of the round-10 seat's, which round 11 closed (180 of
  them, in 36 rows, a lifted `$(…)` round 10 read as a plain word); and round 11 another 843 in
  175 of the round-11 seat's that rounds 9 and 10 report (`main`'s split words kept the
  default's `}`) and 696 in 152 that round 10 reports (`${X:+W}`, `${X#W}`; 801 in 173 against
  round 9), which round 12 closed; and round 12 read CLEAN, of the round-12 seat's hunts 45-48,
  a default of `$-`, `$0` or an indirection (46 cells in 16 rows that round 10 reports), the
  spellings it did not read as expanding to nothing (110 in 38), the alternate where a set
  elsewhere in the step's text left the name unset (832 in 168), the next word where it missed a
  set (10 in 2 that `main` reports) and a checker naming its list (65 in 22 that `main`
  reports), all of which this round closes, a parent running the payload -- 1,456 cells in 335
  rows against round 12, none of round 12's going CLEAN. On the round-12 seat's 17,810 rows (the
  15,937 and hunts 33-48, its 12 rows whose reading changes from parse to parse aside), none
  goes CLEAN where `main`, either base or rounds 9 to 11 report and a parent runs the payload
  but #2899's (158 in 32 against round 9, and four of hunt 47, below) and #2906's two of hunt
  45; and on the #2885 round-3 kit's 989 own rows this round reads as round 12. Any other word
  is read as it always was, its default holding no blank, so `cat tool | "${SH:-bash}"` and
  `SH=1` ⏎ `"${SH:+sh}" tool` run the shell they name, as on `main`, and `${X:-"sh -c"}`,
  `${X:-sh\ -c}` and `"${SH:- bash}"` name none -- unless a bare blank stands beside the quoted
  one, as the whole word is read dequoted (below). `N<> file` opens the file on descriptor N for
  reading and writing: on 0 it redirects standard input as `<` does, so `bash -s <<'EOF'
  <>/dev/null` no longer credits a check no shell reads, and a check is credited with the file
  `0<>` opens only where fd 0 still holds it when the checker runs and the checker reads its
  standard input -- no list but `-`, `/dev/stdin` or `/dev/fd/0`, a word of digits an option's
  only right after `-a` or `--algorithm`, and every word past `--` an operand (`sha256sum -c 0<>
  sums 1`, `-c -- -x 0<> sums`) -- and reads `0<>` as `main` does, a write, otherwise
  (`sha256sum -c 0<> sums < self`, `-c <> sums 0< self`, `-c 4< self 0<> sums <&4`, `-c self 0<>
  sums`: 56 cells in 20 of the #2885 round-3 seat's CZ rows read CLEAN where `main` reports and
  the unverified download runs; `sha256sum -c <> sums` ⏎ `sh tool`, CK010-CK012 and CK22h, stays
  credited); on any other descriptor a later `>&N` or `1>&N` writes to it, so `curl … 3<> tool
  >&3` ⏎ `sh tool` reports (`main` read `3<` and a `> tool` the dup overrides: 32 rows, every
  shell running the payload), and with no dup nothing lands in it, which `main` and the base
  reported (`curl … 2<> tool` ⏎ `sh tool`, `9<>`, `10<>`, and `>/dev/fd/3 3<> tool`: 65 cells of
  the round-8 seat's rows). `&&` at a line's end and `${X:-bash} -s` read as they did. The whole
  word is the command word's alone (round 8, the coordinator's ruling): the reader keeps a
  `${…}` whole only where it starts a command -- a stage's first word past its keywords and
  assignments, no `case` subject, holding no newline or operator -- and every other word holding
  one is the words `main` split it into, so a download destination and its use, `xargs`'s input,
  a carrier, a value and a redirect's target all meet as on `main`, and every statement and
  stage is `main`'s. A program text that spells a mark the reader puts in its text
  (U+E000-U+E004) is read as `main` reads it, its command word too, and each text is its own:
  the step's, and each it hands a shell (`bash -c`, `eval`, a heredoc), so an inner text that
  spells none is still read whole. `$$` is bash's PID, read in the splitter as the pair before
  anything the second `$` could open, so `$${ | sh` and `${a:-$${b} x; sh tool; echo }` keep
  their pipe and their use; and only a space or a tab no quote covers is a blank, not `\v`, `\f`
  or a Unicode space -- to the reader's scan, and in a default's words, which bash splits at a
  newline too. On the round-8 seat's 13,052 rows, against the base (#2855's head `7fa1e0a8`,
  this PR's base since round 10's fold): 2,467 cells close where a shell runs the payload (511
  rows), none goes CLEAN where the base or `main` reports and a shell runs it, and 231 clear
  where the base reported and nothing runs (55 rows: the two-line check gate, `<>`, `$$`) --
  against `ca232d12`, the base before that fold, 2,481 close (515 rows) and the same 231 clear;
  and on 1,119 rows of my own of `N<>` and its dups, 302 close, none opens, and 240 clear. On
  the round-9 seat's 14,904 rows, none goes CLEAN where `main`, the base or round 9 reports and
  a shell runs it; against round 9, on its seat's hunts 18-23, 909 cells close (183 rows: the
  721 above, and 188 that `main` reads CLEAN too, `cat tool | ${X:-/usr/bin/env sh}`) and 45
  clear (9 rows: `${V:-python3 -m json.tool} <<'EOF'`, and `${X:+bash -s}`, `${X+bash -s}`,
  `${X#bash -s}` and `${X/x/bash -s}` with `X` unset). On the round-10 seat's 15,937 rows, none
  goes CLEAN where `main`, the base or round 10 reports and a shell runs it, nor where round 9
  does but #2899's (158 cells, 32 rows); against round 10, 1,117 cells close (225 rows: the 657
  above, 425 that `main` reads CLEAN too, and 35 in 7 of #2905's that the default's `}` and a
  glued `$(…)` close) and 100 clear (20 rows: a default holding a Unicode or vertical space,
  which bash does not split at, 30 in 6; `${X:+…}`, `${X+…}`, `${X#…}` and `${X/x/…}` with `X`
  unset, 70 in 14). Still CLEAN, as on `main`, where rounds 6 and 7 read them whole -- the
  ruling's re-opens, 1,400 cells of the round-6 head's (305 rows) and 1,759 of the round-7
  head's (396), each row in the first of these it meets: a step that spells a reader mark (`echo
  <U+E004>` ⏎ `curl … | ${SH:-bash -s}`; 710 cells and 151 rows of round 6's, 564 and 120 of
  round 7's), a `${…}` spanning a line (`-o ${D:-tool` ⏎ `}`, `${X:-bash` ⏎ `-s}`; 500 and 108,
  676 and 154), a dup of a `<>` descriptor onto fd 0 (`sh 3<> tool <&3`; 15 and 3 of round 6's),
  a function body on its header's line (`f() { ${RUN:-sh tool}; }`; 16 and 4 each) or a command
  word after a leading redirect (`2>/dev/null ${X:-bash -s} <<'EOF'`; 45 and 9 each; #2907), a
  `for` list or a `case` subject (h21, h22; 10 and 2 each), an assignment `NAME=` whose value
  reaches, before a blank or `;`, a `${` holding a blank or newline ahead of its first `}`
  (`CMD=${CMD:-sh tool}; $CMD`, `F=${D:-"tool" x}` ⏎ `sh $F`; 20 and 4, 349 and 78), a `${…}`
  holding a blank inside double quotes on one line, or a default opening with `"` (`> ${D:-tool
  }` ⏎ `sh "${D:-tool }"`; 21 and 9, 27 and 11), and every other row: an operand or destination
  whose default holds a blank (`sh ${F:-tool }`; 63 and 15, 72 and 18). Open on `main` too, and
  left to their own fix: a nested default (`${X:-${Y:-bash} -s}`), a braced partial word
  (`${X:-bash -s}{,}`), `coproc` (#2894), a pipe into a compound command (#2896), a dup of a
  `<>` descriptor onto fd 0 in the same command (`sh 3<> tool <&3`) or read by a path (`sh
  /dev/fd/3 3<> tool`) and a group's redirect (`{ curl …; } 3<> tool >&3`), filed as #2881; the
  write side of `<>` (`curl … 0<> tool >&0` ⏎ `sh tool`, `>&3-`, `exec {fd}<>`; #2898); an
  expansion that decides a default's command or an option (`${X:-env $E sh -c}`,
  `${X:-${Y:-/usr/bin/env} sh -c}`, `${X:-sh $F -c}`; 80 cells, 16 rows of the round-10 seat's
  -- #2905's 115 and 23, but 25 in 5 the default's `}` closed and 10 in 2 a glued `$(…)` -- and
  45, 9 of the round-11 seat's -- nn-k and nn-w of hunt 33 (`${X:-$E env curl}`), K16 of hunt 35
  (`${X:-sh -}${Y:-c}`), and F1, F2, no-fw, no-p2, no-pg and no-pn of hunt 37 (`${X:-$(echo env)
  sh -c}`) -- or 85, 17 with hunt 34's W14 and W15, a nested default (`${X:-${Y:-/usr/bin/env
  sh}}`); #2905), `${1:-env sh} tool` and `${1:-sh -c '…'}`, a positional parameter's default
  whose first word names its command by no path, read whole as a command the guard does not
  follow (20 / 4 at this head; the seat's 20 / 4 at round 11: n1-f, n1-k and n1-w of hunt 33,
  and Q10 of hunt 41), an `IFS` the step sets (10, 2), a default of blanks alone (10, 2), a
  one-word alternate (`${X:+true} sh -c '…'`, a `$` word `main` reads in front of a command it
  does not know; 5, 1), a pattern in a default's command word (`${X:-/bin/s[h] -c}`; 85, 17, and
  r1 and r3 of the round-12 seat's hunt 45, `curl … | ${X:-$HOME/bin/env /bin/s[h]}`, 10 and 2
  that rounds 9 and 10 report; #2906), and, `main`'s documented gap and #2601's price, a foreign
  interpreter's program text, its default or written out (`${X:-python3 -c} 'import os;
  os.system("curl … | sh")'`, `perl -e`, `node -e`; 184, 37), as a fetch inside `python3 -c`
  needs another language entirely; and a whole default read where the step sets its name, whose
  value bash runs instead (`RUN='sh tool'` ⏎ `${RUN:-bash -s}`, as `main` reads `${RUN:-bash}`
  since #2337; #2899) -- its wrappers' half rounds 6 to 9 reported, the step's values reading
  their whole word, and round 10 reads it as `main` does: 45 cells in 9 rows of my own (`RUN='sh
  tool'` ⏎ `${RUN:-/usr/bin/env true}`, `env -S true`, `timeout 9 true`, `python3 -V`, and
  `RUN='sh -s'` ⏎ `curl … | ${RUN:-/usr/bin/env cat}`) and 158 in 32 of the round-10 seat's --
  and a pattern taken off or replaced, `#`, `%` and `/`, whose other half is the name's own
  value (`X=sh` ⏎ `curl … | ${X#a b}`, `${X%%a b}`, `${X/a b/c}` and `${X#a b} -c '…'`:
  seth1-seth4 of the round-12 seat's hunt 47, 18 cells in 4 rows that rounds 9 to 11 report and
  `main` reads CLEAN; #2899). New fail-closed over-reports against the base, none run by a shell
  (206 cells in 57 of the round-8 seat's rows -- 232 in 63 against `ca232d12` -- and 28 in 14 of
  the `N<>` rows): the continuation's -- a CRLF after `|`, `|&` ⏎ `sh` under dash, `|` ⏎ `$$ sh`
  (26 cells, 7 rows); a `<>` that bash or dash does not read as standard input -- `bash -s
  <>tool <<'EOF'` and `bash -s 0<> tool <<'EOF'` (the heredoc is the input), `source /dev/stdin
  <> tool` and `bash -s <<'EOF' <>${N:-/dev/null }` under `sh`, `sh {v}<> tool` (bash opens a
  new descriptor), `sh <> tool 0<&-` and `sh 0<> tool 0<&-`, and `sh 00<> tool` under dash (30,
  8) -- and a descriptor past 9 under dash, which opens none (`curl … 10<> tool >&10` ⏎ `sh
  tool`; 28, 14); and the whole word's (150, 42), all but two rows `main`'s own reading of the
  default written out: a default dash reads otherwise (`${X:-$'bash' -s}`, `$'-s'` and `$'-c'`,
  which dash keeps with their `$`, and `${RUN:-source ./tool}`; 20, 10), an `IFS` the step sets
  (5, 1), a name the step assigns (`RUN=cat` ⏎ `${RUN:-sh tool}`; 15, 3), `$$` in the default
  (`${X:-bash $$ -s}`; 40, 8), `sh -c "… \$0"` or a backquote in the default (20, 4), `curl … |
  ! ${SH:-bash -s}`, which no shell parses (5, 1), and an inner program behind a line that stops
  `-e` shells first (`X=1` ⏎ `bash -c '… | ${SH:-bash -s}'`; 45, 15) -- the two new beside
  `main`'s reading are `${X:-$$ bash -s} <<'EOF'` and `${X:-sh -c "echo \`id\`"} <<'EOF'`. On
  the round-9 seat's hunts 18-23, against the base, 643 cells in 161 rows, none run by a shell:
  a download fed to a whole default that names no shell (`curl … | ${V:-jq -r .}`, `${V:-less
  -R} <<< "$(curl …)"`; 245, 49), the guard's catch-all for a command word it does not follow --
  or, for `python3`, its reading of the interpreter -- where `main` reads all but `python3 -m
  json.tool` and `tar -tz` CLEAN written out; a quoted or escaped blank beside a bare one, the
  whole word read dequoted (`${X:-"" bash -s}`, `${X:-\ bash -s}`, `${X:-"bash -s" }`; 170, 40
  -- bash 3.2 runs `${X:-"" bash -s}` and `${X:-'' bash -s}`); `$'…'` and `$"…"` under dash, and
  inside a single-quoted `eval` or `bash -c` text (38, 16); `| !` at more positions (55, 11);
  `${X:?bash -s}`, which stops the shell with `X` unset (10, 2); `${X:-/bin/sh* -s}` (10, 2); a
  here-string into a wrapper's default under dash (`${X:-/usr/bin/env bash} <<< "$(curl …)"`;
  32, 16); `/usr/bin/xargs` (15, 3) and `/usr/bin/sudo`, which the harness's sudo refuses and a
  hosted runner's runs (30, 6); `>&03` and `10<>` under dash (24, 12); `sh 0<> tool 0<&-`, `sh
  00<> tool` and `sh 0<> tool 3<> /dev/null 0<&3`, a dup onto fd 0 after its read (12, 3); and
  `bash <(${X:-/usr/bin/wget -qO-} …)` under dash (2, 1). Round 10's own, against round 9, are
  21 cells in 6 of the round-9 seat's rows: `/usr/bin/sudo` (15, 3) and `bash <(…)` under dash
  (6, 3). On the round-10 seat's hunts 24-32, against the base, 126 cells in 35 rows, none run
  by a shell: a quoted or escaped blank beside a bare one (`${X:-"/usr/bin/env sh" -c}`; 56,
  13), `xargs` with no input (25, 5), `bash <(…)` under dash (22, 11), a tilde in a later word
  (`${X:-./env ~/bin/nice sh -c}`; 10, 2), a name the step sets (10, 2), `exec -a` under dash
  (2, 1) and `function f { … }` under dash with `-e` (1, 1); and against round 10, 8 cells in 4
  rows, `main`'s own reading of an array element under dash (`${X[0]:-/usr/bin/env sh -c}`),
  which dash rejects. On the round-11 seat's hunts 33-44 (its 11 rows whose reading changes from
  parse to parse aside, and S08n, which joins them: a lifted `$(…)` read as an option's letters,
  `main`'s own, #2911), against the base, 360 cells in 120 rows, none run by a shell: a default
  holding a Unicode or control character, which bash does not split at (`${X:-bash<U+00A0>-s
  x}`; 110, 22), a pattern substitution under dash, which rejects it (`${X/a/env true} sh -c
  '…'`; 96, 48), a process substitution (`${X:-env bash}<(curl …)`, glued on, which runs a
  `bash/dev/fd/63` no system has, and `${X:-env bash -s <(curl …)}` under dash, which has no
  `<(…)`; 40, 11), `${X:?env true} sh`, which stops the shell (40, 8), an array element under
  dash (`${X[0]:-/usr/bin/env sh} tool`; 28, 14), a here-string under dash (`${1:-/usr/bin/env
  bash} <<< "$(curl …)"`; 20, 10), a quoted empty word beside a blank (4, 2), a heredoc inside
  `$(…)` under dash (2, 1), and `${X:-env s}$Y`, an `IFS` the step sets, `/usr/bin/tee -a log`
  and `env -i sh` (5, 1 each); against round 10, 76 cells in 29 of those rows -- the pattern
  substitution (32, 16), a brace or glob glued after the `}` (`${X:-/usr/bin/env sh -s}{,}`,
  `}?`; 12, 3), the array element (10, 5), the process substitution (10, 2), a carriage return
  in the default (10, 2) and the here-string (2, 1) -- and against round 11, 143 cells in 70:
  the pattern substitution (96, 48), the array element (28, 14), the here-string (14, 7) and
  `${X:-env bash}<(…)` (5, 1); and on the CZ rows, against round 11, 22 cells in 10, as `main`
  reads them: a later redirection, dup or close of fd 0 that fails the check round 11 credited
  (`-c 0<> sums 0<&-`, `-c 0<> sums < /dev/null`, `-c 0<> sums 0<&4 4< self`; 18, 6), and a
  here-string or `00<>` that dash refuses or reads otherwise (4, 4). On the round-12 seat's
  rows, against round 12 -- the union's price, beside #2912's below; the #2885 round-3 kit's
  20,533 regression rows hold ten of these rows and no other -- 474 cells in 134 rows, none run
  by a shell, each a half no parent runs: the next word where the step sets the name and the
  alternate runs nothing (`X=1` ⏎ `${X:+/usr/bin/env true} sh -c '…'`, the ruling's
  `SET_RUNS_NOTHING`; `set -- 1`, `X=$(true)`, `read X < /dev/null`; 172, 38); W where nothing
  sets the name -- a positional parameter (`${1:+/usr/bin/env sh} -c '…'`, `${@+…}`, `${10:+…}`;
  77, 17), a name (`${X:+bash -s} <<'EOF'`, `main`'s reading; 55, 11) and one only bash sets
  (`${BASH:+…}` under dash; 12, 6); `$-` holding bash's options (`${-:-/usr/bin/env sh}`,
  `${-:+…}`, `${-#…}`; 52, 13); `$0` where it is not empty (`${0:+…}`, `${0=…}`; 10, 2); an
  indirection, an element or a case change under dash, which rejects it (86, 43); and a checker
  naming its list where the list fails the check under `-e` (`sha256sum -c 0<> sums 1`; 10, 4,
  which `main` reports). `SH=1` ⏎ `bash -c '"${SH:+sh}" tool'` reports again, as on `main` and
  the base (their over-report: the `-c` shell sees no `SH`), which round 8's kept test had
  cleared. The cost, measured on the forge against the base `ca232d12`: 1.04-1.07x for a
  pipeline or `||` list of unterminated `${` to 8,000 stages, where round 8 grew to 143x -- the
  scan runs only at a command word now, and ends with its stage; 0.98-1.02x for an unterminated
  `${` per line, statement, `&&`, `&`, subshell, quote or nested default and for the single
  unterminated line, where round 8 paid 1.5-7.6x; 0.04-0.12x for unterminated `echo ${x |`
  lines, one statement by the continuation; 0.98-1.07x for the closed and quoted cases and on
  rounds 3-7's shapes. At a command word the whole default is one shlex token, built a character
  at a time, which `main` pays for the double-quoted spelling of the same default (`"${X:-…}"`:
  0.21 s at 8,000 words and 8.05 s at 64,000 on `main`, the head and the base alike; #2912):
  against the base's reading, `main`'s split words, the unquoted spelling costs 1.45x at 1,000
  plain words, 1.83x at 8,000 and 6.87x at 64,000, 1.11x to 6.50x for case C's words
  (`${X:-$HOME/bin/env a0 …}`) and 1.23x at 1,000 to 1.84x at 128,000 for a glued suffix, as the
  round-11 seat measured it -- `main`'s quoted-word cost on the unquoted spelling. A default's
  words take their marks in one pass, where round 11 tested every mark of the whole word against
  each (4.6x the base at 1,000 `$(…)` words, 15.7x at 4,000; the round-11 verdict's B3), so such
  a default costs that shlex token alone -- at 16,000, 6.9x the base for `$(…)` words, 7.5x for
  backquotes, 7.2x for `<(…)`, 5.5x for the three mixed and 2.3x for a glued suffix, each within
  1.04-1.15x of `main`'s own double-quoted spelling (#2912). Both halves read no step text,
  where round 12 scanned it for the names a step sets (7.24x the base at 16,000 unclosed `x[`
  before a `${X:+…}` command word; 0.99-1.11x now), and a checker's reads on fd 0 are dropped by
  a set (round 12: 2.48x at 64,000 `0<>` on one checker; 0.59-0.69x now). The union reads a job
  again where a command word has both halves: at most twice the folds of one reading -- two, or
  four with an `Unsure` statement -- a factor that does not grow with the step (on the forge,
  interleaved, median of 3: 1.94-2.02x one reading for n words, n `$(…)` or a W of 64,000
  characters in the word; n uses of `${X:+/usr/bin/env true} sh -c 'echo'` after `X=1` cost
  3.2-3.3x the base, which reads `true` there; and on the round-12 seat's hunts 33-48, 1.30x
  round 12 and 1.76x `main` in all, and on hunts 42, 43 and 46, the ones dense in such words,
  1.58-1.74x the ranked draft's one reading (2.29-2.51x W's fold alone); the round-13 seat's n
  lines of one such word each cost 2.83-2.98x one reading from 250 to 2,000 lines, flat against
  `main`).
- **Codex model profiles move to GPT-6 (#2872).** Pinned role defaults now use `gpt-6-luna` or
  `gpt-6-sol`; set `PANOPTICON_MODEL_<ROLE>` to pin another installed model.
- **Codex headless probes reach panels without invocation-local workarounds (#2923).** The
  registered, model-neutral `setup_scan` surface probe now keeps its intentional inherited model;
  the localhost-only effective-surface probe and bundled-catalog read have a 180-second bound after
  one observed valid inspection took 64.8 seconds; and `codex exec --output-schema` is omitted for
  a published schema whose root, recursive objects, references, or composition are not strict-output
  compatible. After controller stamping, `phases.persist.write_reply` validates every returned role
  that has a published schema against its unmodified Draft-7 `role_schema(entry)` before writing.
  Consequently, a lowercase or otherwise bare tool-advisor verdict that the older acceptance check
  normalized now fails the published contract and spends a D10 retry. The 180-second bounds limit a
  slow probe, and the compatibility screen keeps an incompatible production schema off the provider
  argv, so neither can fan a rejection out across a matrix batch. The Codex disclosure separately
  reports that its successful toy proof constrains no production reply in this build.
- **X0X identifiers reject control and bidirectional code points (#2712).** The report schema now
  refuses C0 controls other than tab and line feed, DEL/C1 controls, Arabic Letter Mark, bidi
  marks, embeddings, overrides, and isolates in occurrence paths, candidate areas, and proposed
  names. The shared inert renderer now escapes those bidi controls in target-authored paths before
  report emission, with one code-point policy shared by report and prompt rendering (#2118 items
  1-2), so a hostile filename cannot suppress the X0X artifact. Honest emitter output remains
  valid, and `synthesize.py` keeps its ASCII-escaped, multi-line JSON serialization.
- **X0X candidate names and array order are reproducible (#2713).** Proposed names are now
  schema-pinned to kebab case and 60 characters, and the emitter applies that same bound. Candidate
  arrays sort by severity, domain, proposed name, and cluster key; equal-severity cluster leads use
  a stable finding fingerprint, while occurrences and CWE identifiers receive canonical orders.
  Reordering the input findings therefore leaves the emitted candidate array unchanged, and
  `generated_at` remains optional. `cwe` remains optional and is omitted when empty; the open-object
  extension contract remains explicit, with `evidence_status` undeclared until its vocabulary and
  type are standardized. A catalog-gap finding without `location.file` remains in the full findings
  report but is excluded from the occurrence-bearing X0X candidate set and written to a
  deterministic, redacted `-x0x-failures.json` sidecar with its own write-time schema. The log keeps
  duplicate ids, and an unlocated member of a mixed cluster cannot lead its located siblings,
  resolving #2090.
  Synthesize and the driver disclose the exact count and path even after child stderr flooding or a
  resume, clean runs safely remove regular or symlinked stale sidecars, and the remaining X0X is
  byte-identical to a run without the unrepresentable finding. The discard does not introduce a new
  exit status; the report gate still selects `0`, `1`, or `2`.
- **Workflow guard reads a function header in the spellings bash takes at a statement's head
  (#2664, #2608; #2785).** `f(){ curl … | sh; }` ⏎ `f`, `f ( ) { … }`, and a header after
  `then`, `do` or an opened `{` ran the pipe under bash 5.2.21, 3.2.57 and dash and read CLEAN:
  the reader knew a header only as `f()` at a statement's start, so `f(){` was one command word,
  `f ( )` a subshell, and `then f() {` the command `f` -- the body's first command on the
  header's line became that header's argument, and the call ran a function the guard had no body
  for. The splitter now reads `()` and `( )` after a name wherever bash does, ends a group's `{`
  before a header on its line as its own statement, and keeps `function NAME ()` to the name.
  Three readings move with it, each to bash's: a block nested in a one-line function's body
  inside a forked group no longer closes that body, a group's `{` before a header is the
  group's, and `function f ( )` defines `f`. 60 cells go CLEAN -> REPORT with no shell running
  the payload -- a function defined in one of the new spellings and never called, defined in a
  branch that does not run, backgrounded, after `unset -f` or redefined to `:` -- each as `main`
  already reports the `f() {` spelling, fail-closed. Still CLEAN while the shells run them
  (limits, named in the PR): a body that is a `case`, a function defined inside a function body
  or a `case` arm or a `( … )` subshell, `time f() {`, `function g { f() {`, and the names
  `a.b`, `a:b` and `1f`. Two fix rounds closed what the seats found. A negated group holding a
  header (`! { f() { CHECK; }; f; }` ⏎ USE) had its `!` stranded on the `{`, so the check read
  as gated: the `!` is now carried onto every statement the group holds, as bash runs a negated
  compound with errexit off, placed past the keywords that open the statement so `then`, `do`,
  `case` and an arm are still read first -- which also closes the own-line `! {` ⏎ `CHECK` ⏎ `}`
  form `main` missed; `! !` is read as one negation (bash XORs: fail-closed), and a
  short-circuit inside a negated group, a call in a branch that does not run or in a child, a
  call after `unset -f` and a prefix assignment are read under the `!` too (214 hunt cells and
  36 harness cells on the round-2 rows, 110 more on the round-3 families: 324 fail-closed cells
  in all). A called function's assignment (`T=/dev/null; f(){ :; T=tool; }; f; sh "$T"`) never
  reached the use, `main` reporting it only because the misread header made it the step's own
  statement; carrying the body's value out surely read past what the shells do (a `return` the
  body takes, a wrapper that runs no function, a later redefinition, a stand-in, a `declare -g`
  bash 3.2 and dash lack), so a call now adds what the body may assign as UNSURE candidates and
  keeps the caller's own (`scripts/workflow_called.py`; every definition before the call, and
  the functions the body calls, eight deep; `local` dies with the call, a subshell body reaches
  nothing (one whose first command opens with a `{` word too: `f() ( { T=x; } )`, `f() ( echo {
  ; T=x )`), and a call the step backgrounds (`f &`) carries nothing back -- a one-line `( f )`
  still does, fail-closed; `time` -- one `-p`, then one `--`, before a group, a `!`, an
  assignment or an `if` -- and `eval` (one `--`) run the function, as bash 5.2.21 reads them
  (bash 3.2.57 runs neither `time --` spelling, dash no `time` call at all: read as calls,
  fail-closed); the arm of a one-line `case` is stepped past first; a function named like a
  wrapper, `sudo() { … }; sudo x`, is the call bash makes of it, where `env f` with no `env`
  function runs none; a body's call in a list it backgrounds, `g() { f & wait; }` or `g() { f &&
  : & wait; }`, carries nothing, as at the top level; and a call site carries its bodies eight
  times a step -- `static_values` rebuilds the table at each statement that reads it, so a site
  is visited at each rebuild after it, and a memo of the carries, keyed on the state of the
  names they read or set, grew past `main` where the step assigns the words a body spells (round
  10) -- walking only the statements that may write, and every one where bash may write a name
  the step does not read (`${X:=v}`, arithmetic, `let`), copying and merging back only the names
  its bodies spell or set, and not at all where no body may write; a carry costs the statements
  it walks and the names it copies, and one costing more than 128 counts as more than one, so a
  site's carries cost 1,024 at most (round 11's walked a body's K statements eight times a site
  where the body set K names: 3.9x `main` at K = 50, 5.7x at 3,200); where a body may set any
  name (`eval`, `source`, a name taken from a value), a carry gives every other held name its
  own stand-in, as `record` does, once a walk and then to the names changed since; past a site's
  carries, each name its bodies may set holds the cap's stand-in on both sides, its word-lists
  too, so `${A[1]}` reads it, and where a body may set any name every name the table holds does,
  as the round-9 head had it -- each once a walk and then, at a later visit, those changed
  since, as the walk writes them: a statement that may set any name sets its plain names too
  (`export "$K=v" X=P` sets `X`), and a `read`, `unset` or `local` behind a wrapper (`command`,
  `nohup`, `nice`, `env`, `timeout`, `stdbuf`, `setsid`, `flock`, `xargs`) the names it names,
  as the walk's `_cleared` reads it through `shell_command.command` and takes the stand-in away
  (round 11 missed that write, and the use read the step's own value while every shell ran the
  payload: 195 cells in 53 rows of the round-11 seat's hunt, and 78 in 16 more, #2910's, that
  every tree read CLEAN: a body that may set any name with a wrapped `read` between two calls),
  so no name a carry sets escapes it; and a stand-in makes no list where the name held none,
  sharing one read-only list, so the names a walk stands in leave the collector nothing to walk;
  so a step reads within a constant factor of `main`'s time -- 1.01-1.34x on the forge, `main`
  and the head interleaved in one process a size (the round-11 seat's `seat-cost18.py`, medians
  of three, the collector on), over the round-11 seat's 20 shapes to K = 1,600 (200 where `main`
  turns cubic, 800 for `wideassigned`) but for `calls`, and on the six that grew in round 11 to
  3,200: `calls` falls from 3.88x at K = 50 to 1.12x as its carries outgrow `_WORK`; `evalwide`
  and `evalbetween` fall from 1.17-1.19x to 1.08-1.09x, `srcwide` and `srcbetween` from
  1.17-1.20x to 1.08-1.10x, and `wide` holds at 1.04-1.05x -- each within about 0.01 of flat
  from K = 800, the order of the two trees in a process moving it that much (a process's second
  run is its slower, the head's the more so: averaged over both orders `wide` reads 1.036, 1.043
  and 1.042 at 800, 1,600 and 3,200) -- at a price: past the budget a use of a name the bodies
  may set reads every download, where no shell runs one -- a call followed by more than eight
  statements that read the table (`g() { eval :; }; g`, twelve `: "$T"`, `sh "$T"`: 30 cells in
  6 rows of the round-10 seat's 3,701, MP07-MP09 and MV01, MV02 and MV06), a body that may set
  any name in a loop changing a name twelve times (`. ./env.sh`: 15 in 3, the round-9 seat's
  BU78-80), an array's whole-array use (`sh ${A[@]}`, `sh ${A[*]}`) at nine and twelve states
  (90 cells in 18 rows of the round-10 seat's, BB120-BB128 and BB136-BB144: 54 under bash, and
  36 under `sh`, which has no arrays; at eight, it reports as `main` reads the array written
  out), and under `sh`, where dash has no arrays, an array's element (68 cells in 34 rows of the
  round-9 seat's 2,903); within one read, no site in the round-8 seat's 2,667 rows is visited
  past the budget (eight visits at most, in 2 rows), and none reads otherwise than the round-10
  head reads it; at a price, round 12's, where a wrapped `read`, `unset` or `local` stands its
  names in again though a wrapper that runs no builtin leaves them alone -- under `-e`, where
  the failing wrapper stops the step (`nohup unset T`: 66 cells in 22 rows of the round-11
  seat's hunt), and under `sh` an array, which dash lacks (6 in 3) -- and where a body's carry
  costs more than 128, carried fewer than eight times a site, or never past 1,024, so every name
  it may set holds the stand-in from its first call (none of the 4,095 rows of the two seats
  reaches it: the dearest carry there costs 89); at a price too, now that a fresh carry reads
  the plain names of a statement that may set any name: under `sh`, a carry through a bashism
  dash rejects (`declare`, `typeset`, `printf -v`, `source`, an array: 60 cells in 30 rows of
  the round-10 seat's), and a `readonly` name assigned again, which bash refuses (`readonly
  "$K=v" X=P` twice: 20 in 4) -- and at a price besides: `T=P; f() { T=/dev/null; }; f; sh
  "$T"`, and #2785's `g() { T=x; }; T=P; g; sh "$T"`, are reported though no shell runs `P`, as
  are a never-run decoy in a called body (`if false; then T=P; fi`), an assignment a body makes
  only in a subshell, a pipe stage, a background job or a child shell, read as the step's own
  statement is (`( T=P )`, `( T=P; )`, `( :; T=P )`, `( T=P ) & wait`, `( T=P ) || :`, `if ( T=P
  ); then`, `( ( T=P ) )` and `( T=P ); :`, their two-line spellings with them: 85 cells in 17
  rows of the round-8 seat's 2,667; `{ T=P; } | cat`, `: | T=P`, `T=P & wait`, `{ T=P; } &
  wait`, `eval '( T=P )'`, `bash -c 'T=P'` and `sh -c 'T=P'`: 55 in 11; and a subshell body on
  its header's next line, `f()` ⏎ `( T=P )`, or after `function f()`: 10 in 2), a call after
  `unset -f f`, `bash -c f` or `export -f f; bash -c f` (15 in 3), under `sh` a body whose
  header dash rejects (`function f { …; }`, `function f () { …; }`: 29 cells in 17 rows), a call
  in a `{ …; } &` group the body backgrounds, and under `sh` a call behind `&>`, `>&`, `&>>`,
  `;&` or `;;&` (dash reads `&>` as `&` then `>`); and `eval -p f` or `eval -- -- f` reads as a
  call of `f` (the guard's `eval` reader keeps the words not led by `-` as the program) though
  bash rejects `-p` and dash runs `--` as a command. The sure carry is #2785's own PR. The value
  table's candidate cap moves with it, in the values lane, on the coordinator's rulings (#2871):
  every truncation keeps what it can beside the cap's stand-in -- a name its first eight
  candidates (`workflow_values._update`), a word's or an argv's product its first 64 (`valued`,
  `valued_argvs`), so an installer's honest OS-by-arch product written inline (`unzip
  "tool-$V-$ARCH.zip"`, 3 x 3) reads CLEAN as on `main`, where stored in a name first or walked
  by a `for` (`F="tool-$V-$ARCH.zip"; unzip "$F"`) the name holds nine and pays the name's price
  (30 cells in 6 rows of the round-8 seat's) -- and a use holding the stand-in reads as every
  download the step holds there, so it reports wherever an unverified download can reach it. A
  write of the whole value or a sure `unset` ends it; a write of word 0 (`T=y`, which bash makes
  `T[0]=y`) keeps it at the other keys; an array keeps its word-lists beside it; and the order
  kept carries no safety. `main` held the stand-in alone, which a use reads as nothing, so a
  payload anywhere among nine or more candidates now reports -- the round-4 seat's 7-arm `uname`
  and `$RUNNER_OS` dispatchers with an OVERRIDE line after them, `main`'s own x20 rows, the
  ninth candidate of #2871 (`for T in a b c d e f g h P`; seven conditional reassignments, then
  `[ -z "$NOPE" ] && T=P`): true reports, every shell running the payload; the array rows report
  under `sh` too, where dash has no arrays and runs nothing. The price, measured: a use of a
  name with nine or more candidates reports where no shell runs a download -- 26 cells in 6 rows
  of the round-6 seat's 1,823, 196 in 53 of the round-7 seat's 2,136 (`for T in a b c d e f g h
  i; do :; done; sh "$T"`) -- as does a use of a product past 64 (65 cells in 13 rows of the
  round-8 seat's hunt: PB107-PB118, PB120), and a step that spells the reserved name
  `${__panopticon_past_the_cap}` itself reads it as the stand-in (15 cells in 3 rows). Against
  the round-5 seat's 1,697 rows the head closes 1,804 cells `main` leaves CLEAN and adds 542
  fail-closed ones (177 since the round-4 head, 68 since the round-5 head, 25 since the round-6
  head); against the round-6 seat's 1,823, 2,055 and 596; against the round-7 seat's 2,136,
  2,479 and 757 (35 since the round-7 head, which this one clears of 82: the products within
  64); against the round-8 seat's 2,667, 3,282 and 1,104 (none since the round-8 head, which
  this one clears of 35: subshell bodies whose first command opens with a `{` word); against the
  round-9 seat's 2,903, 3,804 and 1,317 (83 since the round-9 head: the array stand-in's 68
  under `sh` and MP07-MP09's 15, both priced above); against the round-10 seat's 3,701, 5,229
  and 1,967 (125 since the round-10 head, the budget's price and the two above, which closes 360
  the round-10 head left CLEAN while a shell ran the payload: a name only a statement that may
  set any name sets, which its shared carry restored stale, and a body that may set any name
  past the budget); against the round-11 seat's 394 hunt rows, 273 close (its B1's 195 and
  #2910's 78) and 72 are added, round 12's price above; and none goes CLEAN where `main` reports
  and a shell runs the payload (16 cells do where none runs). A text the table would build past
  4,096 characters is still dropped, as on `main` (a limit, kept for a follow-up). Still CLEAN
  while a shell runs the payload, each as on `main`: a `case` whose header shares a one-line
  body's line (`g() { case x in x) f;; esac; }`) is not read as one; nor is a call made through
  a value (`F=f; $F`), one in a `case` behind `time`, one a loop's body makes before its own
  definition (`for …; do f; f() { … }; done`), one to a function the step names `eval` or `time`
  (`eval() { … }; eval f`, and a bare `eval`; a bare `time` is read as the call), or one a
  function makes of its own arguments (`sudo() { "$@"; }; sudo f`); an array past the cap loses
  the stand-in at its other keys where a later `T[0]=y`, `read T`, `printf -v T`, `mapfile T`,
  `unset 'T[0]'` or `( T= )` writes it, each still ending it; a body's `T=$1` holds no argument
  of its call, its `T=$(…)` and `printf -v T` no value, and a body that sets `T=P` before its
  `local T` is read as leaving `T` alone; a body whose only write is `${T:=…}` or `${T=…}`
  (#2781), or a `command`-wrapped `read T`, is read as setting nothing, within the budget and
  past it; and a check whose failure a subshell, a pipe, an `if` condition, `time` or `!` keeps
  from stopping the step (`( { f() { CHECK; }; f; } )`, `{ …; CHECK; } | cat`) still clears the
  download. And the header test at every `(` had joined and split the whole buffer before the
  match, about x4 per doubling of one `(( … ))` statement, now computed only behind a match.
  Still CLEAN as on `main` (#2928): a check in a group piped into another command inside a `bash
  -ec` or `bash -s` child, the function form among them (`bash -ec '{ f() { CHECK; }; f; } |
  cat; USE'` and its `bash -e -s` heredoc twin), which `main` since #2849 reports only by
  failing closed on the `f()` header it misreads.
- **Reviewer write safety separates the boundary from its transport (#1622).**
  `artifact_write_guard` now means reviewer-controlled artifact writes are impossible or confined.
  The static `self_write_delivery` fact is true only for Claude and Kimi, and a write-capable role
  self-writes only when that fact and a proven boundary both hold; all other cases remain
  return-persist. Current Claude/Kimi proof covers the write-tool surface. When tool policy is
  REFUTED and the operator passes `--allow-unenforced`, `unenforced-ack.json` names the remaining
  Bash-path gap. For that PROVEN-boundary case, with no flag or with tool policy UNKNOWN, no
  acknowledgement is written; the gap appears only in the `tool_policy_enforced` posture line. An
  unproven boundary (including generic) still requires `--allow-unenforced`. Codex gains no
  capability claim in this policy-only half; the family proof below adds it.
- **Codex now proves its reviewer write surface absent (#1622).**
  `codex-write-surface-absent` shares the live six-shape Codex measurement and proves
  `artifact_write_guard` only when the exact tool surfaces, Code Mode host globals/imports and MCP
  resource routes expose no reviewer-selectable write path. Codex remains return-persist, a proven
  omission needs no `--allow-unenforced`, and controller/CLI housekeeping at controller-selected
  runtime paths is explicitly outside the capability.
- **Workflow guard: the stdin and `-c` string walks read a shell's options as the shell does, and
  the guard only adds reports (#2616, #2864, #2647, #2654; #2858).** `job_defects` returns `main`'s
  findings -- a pass in which every join of the stdin and string walks answers as `main` does
  (`workflow_options.mains_answer`) -- then those of a second walk that the first pass does not
  make, so every finding `main` makes stands. The second walk skips a long option's FILE (`bash
  --rcfile /dev/null <<'EOF'` and `--init-file` ran the heredoc and read CLEAN: #2616) and reads
  bash's one-dash long words in the leading run (`bash -norc <<'EOF'`, `bash -norc -c '…'`: #2864);
  reads options on after `-s`, so `bash -s -c true <<'EOF' <check>` counts no check bash never
  reads (#2647) and dash's `sh -s -c true` reads the heredoc after the string; counts none after a
  lone `-` with a word behind it (`bash - /dev/null`: #2654), where the shell runs none of the body
  (`-n`, `-o noexec`, `-D`, `--version`, `-version`, `--pretty-print` but under `-i`) or where the
  option run holds a word that may expand (`-o $X`, a `~`, a pattern); seeks the `-c` string in
  every reading of such a word; and weighs a `$Y` after `-c` or `-c --` as a value in the option
  slot. Nothing is cleared: a body under a refused option, an exit or noexec stays reported though
  nothing runs (#2603, #2606), and so do the over-report halves of #2647 and #2654.
- **Workflow guard: what the second walk adds, and what it costs (#2858 rounds 10-11).** On the
  round-5 to round-8 seats' sets (80,514; 29,639; 18,548; 15,713 steps), their 222 direct cases and
  round 10's seat hunt (4,276 rows), the first pass gives `main`'s findings exactly and the job
  holds every one of them. Joining the walks at their inputs (round 10) was not enough: four
  consumers read less given an added reading -- `_on_stdin` and annotate's `_complete`,
  `substitution_script`, a printer-fed body read under both shells, an added `}` regrouping the
  first fold -- and 850 of the seat's rows read CLEAN where `main` reported; a union of findings
  ends that class. Against `main` the walk adds reports on 9,328 steps where a payload or an
  unverified use runs and 24,516 where nothing does, on the four sets (posture-blind step counts,
  every `shell:` setting read; a `noe` step judged on its two `{0}` settings alone gives 9,057 /
  24,515): a body only it reads 2,414 / 6,858, a check only `main` counted 2,529 / 4,605, a string
  only it reads 1,973 / 2,809, a check in a string `main` reads 1,696 / 7,752, a candidate only it
  weighs 691 / 2,447, several 25 / 45 (46 of the 222 cases; 6 of the hunt's rows, a withheld string
  read under both shells' printers). The over-reports
  are fail-closed: a word that may expand may be the FILE, `-n` or `-c` (`bash $X -c "<check>"`,
  `bash -o $X -s`), a FILE may hand its parameters on (`bash w.sh -c '…'`), a body or string whose
  check is withheld reads under both shells' printers (`bash -s -c 'echo hi' <<'EOF' echo 'sh\ttool'
  | sh`), and a long option read on past its FILE meets one that refuses or exits (`bash --rcfile
  /dev/null --version`). The cost: the job reads a step twice, so every ratio to `main` rises by
  about one and stays flat with n -- on round 10's seat shapes at 1,000 to 8,000 words, 2-3x for
  most, 3.4-3.8x for a long option's FILE, 3.5-4.4x for one-dash runs, 4.5-5.6x for `-o $X`, and
  11-16x for the two `-c --` shapes (`Y=; Z=; bash -c -- $Y $Z… 'P'`, `X=; bash -c -- $X… sh
  <<'EOF'`), which `main` reads CLEAN though bash runs the payload, every word a candidate weighed
  as `main` weighs its own; each range spans a Linux aarch64 box (its low end) and a Mac. #2855's
  pins that count a step's carries and time its reading hold each of the job's two passes on its
  own, the passes asserted to be two, where one reading was the whole. The job keys each finding
  with its step's name, so it stays linear wherever the name is one the workflow schema takes, a
  string (8,000 steps sharing one finding: 2.7x `main` on the Linux box, 3.3x on the Mac). Open,
  and this PR's own: a `name:` the schema refuses -- a list or a mapping -- is compared with the
  others under its finding, so where many share one finding the cost grows fourfold with each
  doubling (4,000 such steps: 0.14 s with list names and 0.20 s with mapping names on the Linux
  box, 0.10 s and 0.13 s on the Mac; `main` 0.005 s and 0.002 s); the guard pins in
  `tests/test_workflow_options.py` hold two things about the stdin walk's nesting. The recursive
  call: its argv is its own frame's one `command()` result, its depth and its walk are what the
  parent was entered with (an entry stack, never a frame's live locals) and the walk is the pass's
  own, at every depth to the bound of 64, and `_details`' own text binds neither `depth` nor `walk`
  and makes its one self-call with exactly `inner`, `depth + 1` and `walk`. And the verdict at
  every nesting level, at the job and in each of its two passes: a family of eight holders in
  sixteen nests behind one to five `bash -c`, `sh -c` and `eval` strings, read under every `shell:`
  setting, and one holder behind one to 64 `eval` words, read under every setting at seven depths
  (1, 8, 16, 32, 40, 63 and 64) and under the default setting alone at the other 57. The job's
  marks and the main pass's are `main`'s own on each of those rows; the walk's pass is this PR's
  reading, pinned as it reads. What is pinned is that call and those rows' verdicts: a change
  beside the call that moves none of those rows is not seen, and it can read running rows CLEAN: a
  one-line change keyed on a depth and one more dimension (an inner shell, a holder, a member, a
  run length) passes the suite, and round 20's seat built six. Open, as on `main`:
  a check counted under a refused shell where errexit is off (round 9 withheld it: 14 rows of round
  5's matrix), #2608's `-s $X` and `-c $X` rows, `-c $(…)`, #2900's one-dash long option behind a
  shell the step names through a variable (`CMD=bash; $CMD -norc <<'EOF'`), and the guard's other
  named gaps.
- **Workflow guard carries a compound command's closing output to its inner fetch (#2883).**
  A fetch whose own stdout is not redirected now inherits the first redirect or pipeline on the
  close of its enclosing `{ }`, `if`, `for`, `while`/`until` or `case`, so `> tool`,
  `>> tool` and adjacent `| tee tool` followed by `sh tool` report. An inner stdout boundary on the
  fetch itself or a disconnected closing pipeline stops the file handoff; a nested transparent
  keyword close passes the outer destination inward. An outer logging redirect does not hide an
  inner `( curl ...; ) | sh`, and an inner close before a later fetch does not hide the enclosing
  `| sh`; the inherited stage deliberately omits the close's `stdout_to_pipe` bit, preserving those
  cases. A closing `| tee tool` that still forwards stdout is represented as both a file destination
  and a stream: `bash`/`sh`/`source` consuming it through process substitution still report, while
  `tee tool > /dev/null` remains disconnected.

  On a 43-row / 387-cell matrix using bash 5.2.21, bash 3.2.57 and dash as both parent and child,
  this closes 279 executing cells / 31 rows with no REPORT-to-CLEAN flip measured on that matrix.
  Its known price there is 36 fail-closed cells / four rows: a false branch, zero-iteration loop or
  unmatched `case` arm that never fetches, and a later overwrite of `tool`. The broader seat hunt
  also records a multi-statement subshell's own redirect (11 cells / three rows), a fetch after a
  close mapped to that inner close (five / one), and `done | while ...; done > tool` (five / one).
  Bash-only `&>` parsed under dash adds 240 / 120, which main's simple-command twin also reports;
  a failing check or `sh -c` under `-e` adds seven / two.

  A round-two process-substitution matrix restores 369 running cells / 123 rows across HNE/HNT and
  18 / six on HN, while retaining the 55 / 11 compound-tee file-use closures. Its disconnected
  controls stay clean. Main's analogous simple-command gap is separate (#2921). HN also measures
  48 newly fail-closed no-run cells / 15 rows: substitution bodies consumed by `eval` or `sh -c`
  (30 / six), function/time forms under dash (four), `&>`/`>&` under dash (eight), process-
  substitution redirects under dash (four), and `source f` under dash (two); each matches main's
  simple-command behavior.

  An HNX/HNY extension restores the remaining 30 running cells / ten rows that main reports when
  `$BASH`, `"$BASH"` or `$SHELL` consumes that forwarded tee through `<( ... )` or `< <( ... )`;
  it adds no report where no parent runs against main. Pins cover a stage after the tee, redirects
  on the compound close, tee and consumer, a consumer inside a substitution, two-level compound
  nesting, and path-named executors and `tee`, so narrowing any one of those classes fails.

  Compound output depth deliberately follows keyword compounds, not lexical group markers that the
  reader also uses for array assignments. That preserves the array boundary but leaves 15 running
  cells / three mixed keyword-close/subshell rows unclaimed. Keeping the enclosing level at
  `max(before, after)` likewise avoids lending an outer destination across an inner file redirect;
  the alternate reading would close 30 running cells / six HN rows but add a no-run over-report.

  With main's #2856 reader folded via `50acb79e`, this change closes all 161 running cells / 35
  rows in #2883's numbered-descriptor source set; #2885 moves none of them. The seven `10<> tool
  >&10` rows add 14 no-run cells under dash (`sh` and `sh {0}`), as main's simple-command twins
  already do. Four pass-through-filter rows / 36 cells remain open under #2904 because
  their simple twins are open too: an inner `curl | cat` or `curl | tee`, and a closing
  `| cat > tool` or two-`tee` pipeline. The reverse output map stays 1.00–1.02x main at n = 8,000;
  one substitution holding many statements is 1.29x. Bound compound fetches now reach main's
  existing per-bound-file use scan: S3's growth rises from 8.6x to 12.1x and S5a's from 15x to 50x,
  while compound forms remain within 1.0–1.5x of their simple twins, whose scan scales about n^1.9.
  That existing scan cost is tracked by #2917 and #2436.
- **Workflow guard: what `eval`'s words and a `-c` string hand on (#2673, #2683, #2684, #2764,
  #2669, #2331).** `eval 'curl … |' 'sh'` ran the pipe and read CLEAN: `eval` joins its words before
  it runs them, and the guard read them one by one. Where a word begins or ends with an operator the
  words are now joined, with each word's lifted text kept, so a statement split across them reads as
  written (a join the reader refuses is refused on this path as on the stdin walk's, one answer);
  elsewhere they read one by one as they did. The stdin walk's own join renders a word holding a
  `$(…)` instead of dropping it -- `eval "sh $(echo -s)"` is `sh -s`, `"sh $(cat f)"` a `sh`
  handed a word that may vanish, `"$(echo 'sh')"` the shell `sh` -- so the heredoc each of them
  reads is reported; a FILE program beside a heredoc (`bash <(echo 'sh') <<'EOF'`) hands the body
  to the shell the FILE names; and a `-c` string holding a `<(…)` beside a `$(…)` is a script
  after all, the file rendered as an operand (`bash -c "sh $(echo tool) <(echo x)"` ran `tool`
  and read CLEAN). #2685 is already closed on main and pinned.
- **Workflow guard: the shell option grammar moves to `scripts/workflow_options.py` (#2331).** A
  pure move out of `scripts/workflow_programs.py`, which stood at the 700-line ceiling: the option
  letter and name tables, the refusal readers (`_refused`, `_refused_name`), `_past_options` and the
  three option-slot word readers (`_value`, `_before_operand`, `_may_spell_option`), byte for byte,
  with every name re-exported from `workflow_programs` so no importer changed. Guard answers are
  identical before and after over the 6,803 inputs the guard test families feed `job_defects` and
  `fetch_exec_defects`; no expectation moved. Sizes: 700 -> 559, and 166 for the new module.
- **`scripts/shell_reader.py` splits its command layer into `scripts/shell_command.py` (reader
  lane).** A pure move at the reader's size (699 of 700 lines): the keywords, assignment and
  function-header spellings a statement may open with, the shells and the default or optional `$`
  words that may stand for one, and the `_command_result` walk behind `command`,
  `command_as_written`, `unresolved_wrapper`, `wrapper_words`, `negated` and `conditional` now
  live in the new module, byte for byte; the reader imports every name back under its own, so no
  caller moved, and the new module imports nothing from the reader. No verdict changes: every
  `job_defects` answer the guard's test suite produces is identical before and after.
- **Child scripts keep their own failure reach when the parent shell carries on (#2423,
  #2331).** A check inside `sh -ec 'CHECK; USE'` now clears that child's later use even when the
  step has run `set +e`, starts from a no-errexit `shell:` template, or pipes the child's enclosing
  group without pipefail. The parent's refusal remains bounded to the command that runs the child,
  so a use after it is still reported; a child without its own `-e` remains reported too. Checks
  whose `-e` is suspended by an `&&`/`||` list or condition, or whose status is hidden by a later
  pipeline stage without child pipefail, also remain reported when execution reaches a later use.
- **Child-script `&&` lists keep their failure reach inside the list (#2416, #2653, #2331).** A
  failed checksum ahead of `&&` inside `sh -ec`, `eval`, or a `bash -e -s` body now certifies only
  the suffix that depends on it. A use in that skipped suffix remains gated, including one in a
  nested script; a use after the list is reported. This closes #2653's five stdin/`-c` forms.
  #2416 remains open: set 3's `v2` and `v6` rows, where the list is a called function's body, still
  read CLEAN and need their own follow-up.

  One list-scoped pass records case and group state without a process cache. Explicit braces keep
  their source positions. Because the reader retains only aggregate parenthesis counts, a hidden
  open/close pair in one stage, or a hidden opener beside leading `!` operators, is marked
  ambiguous instead of being assigned an order. A handed check keeps an existing parent `Reach` or
  a specific parent refusal; only when it has neither does the affected frame get a conservative
  refusal that names hidden parenthesis order, explicit compound negation, or a compound condition.
  That mark belongs to the innermost frame opened or enclosing the uncertain stage, so it ends
  before a sibling list; a direct check keeps main's bounded answer while it remains in the marked
  frame. No negation, condition, or function-call credit is inferred from an unplaced compound
  boundary, while a function check once again reads the enclosing negation or condition around
  every proved call in its wrapper chain. Explicit even parity such as `! ! { ...; }` keeps the
  shell's ordinary answer; the final gate contains 2,499 such CLEAN cells, 2,211 of them where main
  reports, and no measured parent runs the payload in any of them.

  The Bash `time` option skip is restored. A `coproc` after a marked or unmarked `case` arm is
  recognized, so B42's a19 family keeps its asynchronous refusal instead of exporting child-local
  reach. This is narrower than the general `coproc` gap: 250 payload-running cells in sets 21 and
  31, including function-called and `bash -ec` forms, remain CLEAN as on main (#2894). The no-digest
  refusal is applied before any context gate, and a bare function header spends its reader-hidden
  pair once when that pair is the evidence for the header. The 18 removed round-five and round-six
  test methods return with 136 original assertions; four more assertions are replaced by stronger
  step pins. Seven reason checks name the current refusal, and only the three CLEAN checks
  superseded by the accepted frame boundary are omitted. The clean-parent refusal is pinned by
  `test_b32_ambiguous_child_keeps_mains_report_when_the_parent_is_clean`;
  `test_b30_function_checks_read_the_call_sites_enclosing_context` restores all 31 round-six #2855
  call-context cells and adds direct-setting coverage for nested wrappers. The D1-D3 boundary
  controls and D8 refusal-off control fail focused tests. Focused pins also kill K2, N07, D14, S2,
  S3, the L20 asynchronous-function-gate edit, and the ME11 re-cut. Of the nested-call-chain edits,
  L15 and L24 fail pins; L14 (innermost call context only), L23 (no call collection through wrapper
  recursion), and L25 (negation refusal at the step only) pass the full suite and take back
  round-eight REPORT-side gains where main is CLEAN (F34). B1 and B8 remain with direct pins; D7,
  B10, B14, N08, N10, and S5 are removed or folded into the simpler source-order walk. The former
  N18 close-carry branch is also omitted; its removal gives N13 and four spelling variants back to
  CLEAN, matching main (five rows, F32). D9's `why is None` fold keeps 285 measured no-run cells on
  their parent-`Reach` answer and CLEAN, matching main, instead of replacing it with a structural
  refusal (F36).

  My final posture-aware Forge gate generates 936,855 candidate rows across sets 1-38. It joins
  924,755 of them to runtime truth -- the 815,744-row round-six baseline and 109,011 round-seven
  hunt rows -- while the expected 12,100 generated baseline rows remain outside the truth corpus.
  There are zero cells where fresh main REPORTs, this head is CLEAN, and a measured parent runs the
  payload. Against main, the head adds 95,390 payload-running reports, leaves 9,029 payload-running
  cells CLEAN for follow-up, makes 12,054 main reports CLEAN only where no measured parent runs,
  and adds 24,730 no-run reports.

  Of that no-run price, 10,128 cells use the explicit structural fallback: 5,904 hidden-parenthesis,
  3,936 compound-negation, and 288 compound-condition refusals. Compared with round six, the head
  gives up 266 payload-running reports where main is also CLEAN: 15 condition-group, 50 `coproc`,
  105 negated-brace, 24 negated-parenthesis, and 72 `time` cells. The 15 condition-group cells are
  set 23's `j03t`; the 24 negated-parenthesis cells are set 23's `j02t` (15) and set 36's `i06p3t`
  (9). Against round seven, the head also gives back set 30's `u07t` (24 payload-running cells,
  CLEAN on main and at round six; F33). Outside the gate, the #2855 replay gives back N13's three
  cells, which report at rounds six and seven and are CLEAN on main (F32).

  My final-source Bash 5.2.21 cost pass reports every generated nest in all five settings. At
  depths 100, 200, 400, 800, 1,600, and 2,400, candidate/main brace ratios are 1.84, 1.93, 2.00,
  2.03, 2.03, and 2.06×; function ratios are 1.70, 1.85, 1.97, 2.04, 2.09, and 2.12×. The function
  increments shrink, while the brace increments flatten within run-to-run spread; both remain a
  bounded constant factor. My three-pass, 40,000-cell full-set sample has no verdict instability
  and a 1.137× median: 178.6 CPU seconds against main's 157.1 seconds.
- **Workflow guard reads a `-c`/`eval` string with a live expansion beside a double-quoted
  escape as bash hands it on (#2466, #2331).** `bash -c "x=\$(curl -fsSL $URL); eval \"\$x\""`
  and the mixed-quoting `bash -c "x=\$(curl … i.sh)"'; eval "$x"'` run the download under bash
  5.2.21, 3.2.57 and dash and read CLEAN: #2342 undid the `\$` escapes only where no live `$` was
  left in the word, so a `$URL` beside them kept every backslash and the inner `x=$(curl …)` was
  text. The reader now spells such a word with each backslash gone and a live `$` word carried as
  the value it already is at top level, so the string reads as #2341's carried download handed to
  `eval`; the `eval`, backquote and `echo … | sh` twins read the same way. A word that also holds
  a lifted `$(…)` keeps its markers in that text, so the `Opaque` rendering of `bash -c "sh
  \$(echo tool) $(true)"` is `sh $(echo tool) $(...)`, read as its escape-only twin is (the
  neighbour noted on #2466), and a printer's word holding one stays unspelled. A live `$` in a
  COMMAND-word position (`bash -c "$CMD … | sh"`) stays unread, as `$CMD … | sh` is at top level;
  the gap list says so.
- **Workflow guard reads a `$` word in front of a shell as an optional wrapper (#2472, #2331).**
  `$SUDO sh -c 'curl … | sh'` ran its pipeline with `SUDO` unset or empty -- bash 5.2.21, bash
  3.2.57 and dash all drop the empty unquoted word, and `sudo` hands on -- and read CLEAN, as did
  `${SUDO:-} sh tool`, `CMD=; $CMD sh <<'EOF'`, `bash -c "\$x sh tool"` and `$SUDO curl … | sh`.
  The reader now drops an unquoted `$` word that is one reference, with no default or a wrapper's,
  in front of a name it knows (a shell, an interpreter, a wrapper, a fetcher) and reads the rest as
  the command, fail-closed. A quoted `"$SUDO"` keeps its word (bash runs `''` and stops), and so
  does a word the step's own table resolves to a literal that is no wrapper (`SUDO=echo` prints,
  `A=X=1` runs `X=1`): `workflow_annotate` marks it `kept`, and its rule-7 veto now fires for a
  value-reached builtin that may assign (`R=read; $R CMD`) rather than for any name outside the
  ones it reads. The price: a value set outside the step that runs nothing of what follows
  over-reports, and a checksum behind such a word is still not credited.
- **Codex read broker passes through a search-only directory (#2839).** `_open` opened every
  component from `/` read-only, so a review root under a directory that grants `--x` and not `r`
  (`drwx--x--x`, a per-tenant parent) refused every `read_file`, `search` and `list_files` -- and
  the scope binding before them -- although the kernel let the path be traversed. Directories the
  walk only passes through are now opened for search alone (`O_PATH` on Linux, `O_SEARCH` where
  CPython exposes it; macOS from 3.13), with `O_DIRECTORY | O_NOFOLLOW` kept on every step so a
  symlink component still fails, and the last component still opened to read. Without either flag
  the walk is the old read-only one and such a root still fails closed. The hard-link rule (#1642)
  is untouched.
- **Workflow guard reads a printer's `$X` and a `$CMD` through the step's values (#2468, #2600,
  #2601, #2331).** Where the step assigns a name one literal no shell expands, `echo "$X" | sh`
  weighs that text as its program (`X='curl … | sh'` reports as its literal twin), and a `$CMD`
  command word reads as the name it holds: `CMD=sh; $CMD <<'EOF'` credits its check under `sh`'s
  `-e`, `CMD=true`, `cat` or `PYTHON=python3` read as theirs. The step is marked once before
  `flattened`, the one place a value body's credit is not yet fixed; any other value -- one with a
  `$`, a backquote or a `<(` in it too -- reads as before, a quoted `'$X'` over-reports, and a
  `$(...)` or handed script inherits no mark yet. A resolved word reads as its literal twin, the
  twin's filed gaps included, so a command word is marked only where the step surely runs it, for
  a name the guard reads, and a printer's value only where its text fetches -- each only where
  every program the statement hands a shell is plain.
- **Workflow guard follows a download through the step's own values (#2425, #2489, #2331).**
  Where a use as written names no download, a name the step itself assigns a literal or an array
  literal is read through that value (`T=cuda_1.run; sh "$T"`, `declare -a a=(sh tool); "${a[@]}"`,
  a `for` header's words), and a call hands the values it sees to the function body; the use as
  written keeps main's reading. Quotes are gone to the reader, so a quoted twin over-reports, as
  does a reassignment the shell may skip; a table kept statement by statement was rejected because
  it cannot repeat the loop, condition and function-body walks of one asked per use.
- **Fail-closed workflow messages now identify guard readings (#2424, #2331).** Carried
  variables and conditional checksum rescues say when scope or status comes from a conservative
  reading. Direct carries and proven non-stopping rescues keep their existing wording; verdicts
  do not change.
- **Workflow guard now lets bound downloads own value-form stdin (#2607, #2331).**
  When `curl -o "$T"` is followed by `$T <<'EOF'`, the existing run finding now stands alone and
  the heredoc is treated as payload input, so its text cannot invent a shell stream finding or keep
  a checked download flagged. Unknown `$CMD` bodies stay fail-closed; disabling all value-body
  reads was rejected because it would hide their real `curl … | sh` executions.
- **Four Bash 3.2-only substitution-heredoc parse gaps are now explicit (#2626, #2608).** A body
  line with an apostrophe, unbalanced double quote, backquote, or bare `$(` can make Bash 3.2
  reject text Bash 5.2 accepts, but none of the measured shapes runs a payload under 3.2. The
  #2493 refusal stays limited to `)` because widening it would report parse-only differences.
- **`eval` brace alternatives bind only downloads they can name (#2624, #2608).** The
  second parse now expands bounded brace lists and numeric ranges before matching a fetched
  path, because treating every brace group as `*` misses real uses and binds excluded names;
  unbounded expansion was rejected because workflow text controls its cost.
- **Compound-command streams now reach their closing executor (#2430, #2331).** Fetches and
  carried downloads printed inside `{ }`, `( )`, `if`, loops, or `case` now bind to a shell after
  the compound's closing pipe. File redirects, disconnected input, and nonexecutors stay clean.
- **Multiline `case` headers stay visible (#2429, #2331).** A literal `in` on the line after
  its subject now reaches the statement reader, so commands in those arms remain visible to
  the workflow guard.
- **Workflow guard: a `cat` with a quoted heredoc on its stdin and an `echo` read as the step's
  shell prints it are printers too, through a substitution as well (#2467, #2476, #2478, #2487,
  #2495, #2728).** `cat <<'EOF' | sh` is read as `sh <<'EOF'` is, a `cat` with an option too (its
  body read whole: `-n` over-reports), and an EXPANDING `cat <<EOF | sh` is reported as `sh <<EOF`
  is; `echo`'s backslashes read as bash prints them (literal unless `-e`) or as `sh`/dash decode
  them, and a `printf` format's always. A shell a `-c`/`eval` string names, or a `${X:-sh}` default
  stands for, reads them both ways, as does one inside a `$(…)` in a script handed on or in a script
  a `$(…)` hands a shell (#2728); the step's own `$(…)` reads per the step's shell. A pass-through
  between the printer and the shell -- `tee` writing plain files with `-a`/`-p`/`-i`, `--append` or
  `--output-error[=MODE]` at most; a `cat` whose only operands are `-` (and one `--`) -- is read
  through (#2478); any other `tee`/`cat` spelling, or a stage that rewrites the stream (`tr`,
  `base64 -d`), leaves the program unread, reported where its words or the printer's text fetch, or
  beside a reported download. A printer inside a `$(…)` or a `<(…)` is read as the text the shell
  runs where every reading agrees on it (#2487, #2495): `eval "$(echo 'sh tool')"`,
  `sh <(echo 'sh tool')` and `bash <(cat <<'EOF' … EOF)` report the download they run, and the
  documented `eval "$(cat <<'EOF' … EOF)"` gap closes; an unquoted `$(…)` is read unsplit (`eval`
  joins bash's fields; `-c` runs the first alone, an over-report), a backquote whose text escapes
  `$`, `` ` ``, `"`, `\` or a newline, and a text the reader refuses, are not rendered, and
  the catch-all row for a word all substitution stays beside every such read. Named gaps:
  `shopt -s xpg_echo` turns bash's `echo` into a decoder, which this rule does not
  follow; a word the shell reads specially once unquoted (a quote, space, newline,
  `#`, `\`, `<`, `>`, an open `$(`) or a lifted `$(…)` word inside the unread stage's words still
  hides the fetch that follows; and a substitution's printer the readings disagree on
  (`sh -c "$(echo 'sh\ttool')"`) stays unread.
- **Pipeline uses after `case` compounds reach the workflow guard (#2610, #2608).** A
  literal `esac` now closes its case before a following redirect or pipe, so `| sh payload`
  is a real stage instead of one argv hidden in case-pattern state. Closing every `esac`
  spelling earlier was rejected because quoted and escaped forms can still be arm patterns.
- **Workflow glob matches now reach loop, positional and function values (#2585, #2331).**
  A live pattern such as `./cuda_*.run` stays tied to the download when `for`, `set --`, or a
  direct function call stores it. Literal `shift` commands reindex that value, while `$@` and
  `$*` retain it for loops and first-script uses. Quoted and nonmatching patterns, reassignment,
  step boundaries, and relative path changes retain bounded controls.
- **Nested `case` arms expose their commands to the workflow guard (#2617, #2608).** The
  reader keeps a parent arm separate from the inner `case` header, so two- and three-level
  bodies no longer hide a fetch-and-execute pipeline. Retaining the parent arm also keeps an
  inner checksum from clearing execution in the parent's sibling arm.
- **Workflow guard: value stdin inherited through `eval` or `sh -c` is read (#2599).** A quoted
  heredoc handed to an inner `$CMD` now gets shell analysis and names that word, closing a CLEAN
  `curl | sh` path; an unset `sh -c "$P"` is deliberately reported fail-closed rather than
  treating an unknown value as data.
- **Checks inside command substitutions now gate the uses beside them (#2435, #2331).**
  `x=$(CHECK && bash t.sh)` credits `CHECK` under that substitution shell's own failure reach;
  `CHECK; bash t.sh`, a plain use, and a check in a sibling substitution remain reported.
  Check discovery moved to `workflow_checks.py`, taking `workflow_guard.py` to 700 lines.
- **ANSI-C words no longer hide adjacent workflow findings (#2614, #2470).** A non-ASCII
  escape now leaves only its word unknown, so ordinary CI prose does not replace a nearby
  fetch-and-execute finding with a whole-step refusal. Backslash-newline also stays literal
  inside `$'...'`, matching both bashes instead of joining text they keep separate.
- **Workflow guard keeps stdin possible after a value-form shell option (#2605).**
  `sh $X file.sh <<'EOF'` no longer hides its body when `$X` may be `-s` or `--rcfile`;
  `X=-e` is the disclosed fail-closed cost, because always treating the bare word as a script
  file would reopen the execution defect.
- **Workflow guard: value-form consumers no longer hide streamed or redirected downloads
  (#2602).** Direct, carried and pass-through streams, plus fetched file stdin, now report under
  `$CMD`, closing a CLEAN execution path; a `$CMD` holding `cat` is deliberately reported
  fail-closed because assuming an unknown command only reads data would reopen the defect.
- **Workflow guard now reads `$` command stdin inside substitutions (#2598, #2331).**
  `x=$($CMD <<'EOF' …)` no longer hides a written `curl … | sh`: the program reader now speaks
  before the stdin hand-off only inside substitutions. Top-level wording and option-value priority
  stay unchanged; directly prioritizing the body reader was rejected because it hid louder reasons.
- **Line-only subshell rescues keep their enclosing status context (#2579, #2331).** When `(` is
  on the line before a checksum, its `|| exit` now carries through `)` into an outer `||`, so a
  swallowing branch no longer certifies later execution. Unrescued and piped diagnoses remain.
- **Workflow paths now follow a static working directory (#2427, #2331).** A literal `cd` binds
  relative fetches, checks, aliases and uses to the file they reach. Each step starts at the
  workspace; subshells and command substitutions inherit, then restore, their caller. A branched
  or dynamic `cd` stays fail-closed as an unknown directory. Known different paths remain clean.
- **Workflow guard now reads expanding heredocs under `$` command words (#2597, #2331).**
  `$CMD <<EOF` no longer hides a written `curl … | sh`; substitutions stay values in this second
  read to avoid duplicate findings. This fail-closed reading can flag non-shell bodies whose text
  resembles shell, while preserving innocent `$PYTHON`; a blanket unread warning was rejected
  because it would flag that control.
- **Workflow guard: the printer rules move to `scripts/workflow_printers.py` (#2331).** A pure move
  of `printed`, `_piped` and `_PRINTERS` out of `workflow_programs`, which re-exports them, so the
  printer follow-ups have room; the guard's answers are byte-identical before and after.
- **Workflow guard: a value in a shell's options is weighed to its first operand, or past a word
  that may re-open it (#2490, #2479, #2484, #2486).** A louder reason drops a statement's `Idle`
  one, `sh $X "$x"` names its carried download, a `-c`/`eval` string holding a `$(…)` is read
  opaque, and `sh -c "$(cat f)"`, blanks around it too, is reported unread beside a download.
- **Line-only subshell boundaries now retain their shell status (#2420, #2331).**
  The workflow reader keeps lone `(` and `)`, including `esac )`, so a following `||`, `&&`,
  pipeline or background separator reaches the gate. Subshell-local options and assignments no
  longer leak into the enclosing step's model.
- **Interpreter redirections now bind expanded paths to fetched scripts (#2426, #2331).**
  `bash < "$PWD/x.sh"` and a literal redirect after a fetch to `"$PWD/x.sh"` use the same
  last-part path binding as interpreter operands. Other basenames and non-interpreters stay clean.
- **Function checks now count only after a failure-gating call (#2421, #2331).**
  Definitions, rescued calls, and child scripts inside them no longer certify later execution;
  a plain call still credits a check whose failure stops that function and the step.
- **Conditional carriers no longer hide a failed checksum behind a later command (#2418, #2331).**
  Brace groups, subshells and functions tested by `&&` or `||` now report a check whose status a
  later command replaces. A plain function call still gates uses that occur after that call.
- **Nested conditional groups no longer inherit an earlier checksum status (#2578, #2331).**
  When a later command replaces a checksum's status before an enclosing group reaches `&&` or
  `||`, the guard reports the later use. Checks that remain the group's final status still gate.
- **Conditional checks no longer certify uses that can outlive their list (#2419, #2331).**
  A checksum behind `A &&` or `A ||` clears only paths that require the check to run. A final
  `A && CHECK` can still gate a later job step, while `A || CHECK` cannot. Literal commands get
  no special exit-status proof, keeping the rule fail-closed.
- **Checksum rescues no longer certify their own failure-only body (#2417, #2331).** A use
  inside the check's `||` branch is reported even when that branch later exits. The same
  stopping rescue still certifies uses after it, and unrelated checks retain their existing
  ordering and file-binding diagnoses.
- **Workflow guard: a stdin program is read behind `eval`/`-c`, past a value in the option slot, and
  under a `$` command word (#2500, #2485, #2473).** The quoted heredoc `eval 'bash -s'`, `sh $X` and
  `$CMD` run is caught.
  A check behind an `eval`/`-c` string counts for nothing; the body is still read. Nor does a check
  count past `$X` or under `$CMD`: one clears a download only in the body of a shell written at its
  own level, as before. Nothing else in a body behind a string, past `$X` or under `$CMD` is taken
  for the step's own either (bar one whose holder's own options read stdin, `bash -s -c 'sh'`): the
  job is read with such bodies and without them, and a defect of either reading is reported.
  `X=script.sh` over-reports; `$CMD` itself is `Idle` beside a reported fetch.
- **A checksum rescue inside a piped group is not credited without pipefail (#2630, #2608).**
  `{ CHECK || exit 1; } | cat`, its multi-line and subshell spellings, a `{ f; } | cat` call and
  a `|| return 1` twin leave only the piped stage's subshell, so without `pipefail` the pipeline
  takes the last stage's status and bash 3.2.57/5.2.21 and dash run the payload; the default and
  `shell: sh` postures now report them, while `shell: bash` (`-eo pipefail`) still clears them.
  The nested-paren spelling #2627 fixed, the `set -o pipefail` form and the no-pipe rescue keep
  their verdicts. 0 occurrences in the 11 corpora and the calibration pool.
- **Bare-subshell rescues piped onward clear only when pipefail stops the step (#2631, #2608).**
  The `( CHECK || exit 1 ) | cat` family -- the bare-`( )` sibling of the `{ ... }` forms #2582 and
  #2630 handle -- now reads CLEAN under `shell: bash` (`-eo pipefail`), where the failed group stops
  the step and no shell runs the payload, matching its brace twin; 19 such spellings (a trailer after
  the rescue, a `|| return 1`, a subshell stage, a called function body, `if`/`while` conditions) are
  covered. Where the failure is swallowed (`|| true`) or the exit masked by a command on an `&&`
  list's errexit-suspended left side, the payload still runs on bash 3.2.57/5.2.21 and the guard
  keeps reporting it -- the subshell's abort is resolved before the concurrent-stage break, and a
  `return` does not leave its subshell. The 10 named clears, the `( CHECK || exit 1 ) | cat` posture
  split, and the `{ ... } | cat` must-stays are unchanged. 0 occurrences in the corpora and the pool.
- **A use step that runs after a failed step is no longer cleared by an earlier step's check
  (#2632, #2608).** A plain `CHECK` or `CHECK || exit 1` in step a stops step a, but a later step
  whose `if:` runs after a failure -- `always()`, `failure()` or `!cancelled()` -- still runs the
  payload; the default, `bash` and `sh` now report it. `success()`, a plain expression, no `if:`,
  and a check that shares the use's own `always()` step keep their clear. 0 occurrences in the 11
  corpora and the calibration pool.
- **Workflow function gates reach proved later calls (#2586, #2331).** The guard recovers 8 of
  56 previously declined real call sites (25 to 33 of 105 scopes), including grouped calls and
  one proved wrapper. The other 48 remain fail-closed, chiefly on multi-helper steps. Distant
  piped calls retain their concurrent-use bound; posture changes, removals, redefinitions, and
  conditional calls still refuse the proof. An `||`-suppressed call is credited only when the
  gate remains the function's final status; the conservative `unset` barrier is disclosed. The
  mutually recursive function/status proof now lives in `workflow_function_calls.py`, leaving
  both proof modules room under the 700-line ceiling. A success handler after the inner
  subshell's nonzero exit invalidates each supported call form; assignment-only handlers do not
  inherit that failure. `continue-on-error` keeps the shell's posture and bounds credit after the
  proved call and before the end of its own step.
- **Tab-prefixed substitution heredoc delimiters have a regression pin (#2584, #2331).**
  A `<<-` word starting with a tab bypasses the `EOF)` terminator reading, but #2493 already
  refuses the `)` retained in its body. The pin preserves that protection because Bash 3.2
  runs the following payload where Bash 5.2 treats it as data; no new lexer rule is needed.
- **`[[ ... ]]` is one statement to the workflow reader (#2441, #2331).** The `&&`, `||`, `(`,
  `)`, `<` and `>` inside a conditional are its operators, not list separators, subshells or
  redirections, so `CHECK && [[ -f a || -f b ]] || exit 1` no longer reaches the guard as three
  statements with the `|| exit 1` rescue that ends the real list lost -- the step was refused
  where bash stops dead. `[[ $a < $b ]]` records no redirection either, and a `=~` alternation
  leaves the compound-command count balanced. Bash 3.2.57 and 5.2.21 agree on 23 probes; dash
  has no `[[`. A newline after an inner `&&` still ends the statement, as it did.
- **`shell_reader.py`'s token layer moved to `scripts/shell_tokens.py` (#2628, pure move).**
  `_Token`, `_Parse`, `derived`, `readable`, `is_marker`, `has_substitution` and `yields_words` now
  live in the new module and are imported back into the reader under their own names, so no caller
  changed; the reader goes from 683 to 599 lines, making room for #2441 and the reader half of
  #2617.
- **Substitution heredocs whose bodies contain `)` now fail closed (#2493, #2331).** Bash 3.2 may
  close the substitution there and execute later body text as code, so the lexer now names the
  ambiguity instead of accepting one reading. Selecting a parser by runner was rejected because
  the owner ruled one conservative answer for every workflow.
- **Candidate programs now expose code around substitutions (#2482, #2331).** A dynamic `-c`
  option made the guard discard an entire program word containing `$(...)`, so its visible fetch
  pipeline read clean. It now reads the outer program with the substitution opaque while the
  normal walk reads the inner script. Evaluating substitution output was rejected because that
  would invent commands from runtime values.
- **Enclosing checksum groups retain the step's pipefail state (#2582, #2331).** The workflow
  guard credits `{ ( CHECK || exit 1 ); } | cat` under `shell: bash`, where pipefail carries the
  group's failure and stops the step, while default and `sh` modes still report it.
- **Case-arm closes no longer truncate command substitutions (#2474, #2580, #2331).** The matcher
  took an unparenthesized `case` pattern's `)` for its surrounding `$()` close, so a fetched
  pipeline in the arm—including a later arm on an `EOF)` rest—escaped the substitution parse
  and read clean. It now follows nested case phases and balanced patterns, while subjects needing
  another parse fail closed by name. Treating every `)` after `case` as an arm close was rejected
  because it could hide later shell code.
- The `set`-posture reading (`seed`, `_errexit`, `_rejected`, `_takes_value`) moves from
  `scripts/workflow_gating.py` to a new `scripts/workflow_posture.py`, a pure move with re-exports,
  so the gating module has room again under the 700-line ceiling (#2620).
- **Quoted workflow globs stay literal (#2432, #2331).** The guard now uses lexer pattern
  provenance when matching fetched paths, so `sh "./cuda_*.run"` does not claim to run a
  download while unquoted and partly quoted patterns still do. Bash 3.2.57, Bash 5.2.21 and
  dash agree; 439,716 frozen corpus rows and 4,642 real jobs keep identical answers.
- **Shell quoting now has a dedicated flat module (#2615, #2608).** ANSI-C decoding and
  quote-aware heredoc and here-string word spelling moved unchanged from `shell_lex.py` to
  `shell_quote.py`, restoring lexer headroom. Further compression of the lexer's governing
  contract was rejected because a line budget must not choose which behavior stays documented.
- **Checks do not gate concurrent stages in their own pipeline (#2422, #2331).** The workflow
  guard reports a downloaded payload used by another stage of its checksum group's pipeline,
  including a checksum ahead of `&&` under every supported shell. It still credits a use after
  a failing pipefail pipeline and a use gated by `} &&`.
- **ANSI-C numeric escapes now expose shell program options (#2470, #2331).** The lexer left
  `\\xHH`, `\\nnn`, `\\uHHHH`, and `\\UHHHHHHHH` encoded, so a decoded `-c` could run a fetched
  script while the guard read the step clean. It now shares Bash's ASCII escape table across
  words, heredoc delimiters, and here-strings, and fails closed beyond ASCII. Keeping only the
  four identity escapes was rejected because it hid executable option words.
- **A `set` is read the way bash counts it (#2559, #2560, #2561, #2331).** A `set`'s option values
  now count one per `o` LETTER, as bash counts them and as the program readers already did, and a
  `-o` value that is no option NAME refuses the whole `set`, as an unknown option LETTER already
  did (#2443). So `set -oo pipefail errexit` arms errexit -- the second `o` takes `errexit`, and
  `$#` stays 0 -- and `set -o foo -e` arms nothing, where bash answers `set: foo: invalid option
  name` and changes nothing. That second one was a fail-open: the guard credited a check bash
  never armed, and passed a step that runs its download with the checksum failing. A shell's
  command line is read the same way, so `bash -c -o foo P` hands over no program; the names were
  measured as the letters were -- bash 3.2.57 and 5.2.21 for the builtin, their union with dash
  for a command line, which takes `-o stdin` where bash exits 2 -- and the measured-shells list
  is now pinned against the two shell-name lists it has to agree with (#2561). Rejected: keeping
  the per-WORD value count the #2551 docstring defended, which is what read `set -oo pipefail
  errexit` as arming nothing at all.
- **A heredoc whose substitution closes before its body is read like Bash 5.2 (#2498, #2331).**
  The lexer refused `$(cat <<EOF)` before reading the lines below it, so one generic finding
  replaced the fetch sentence in every affected step. It now files that body first and skips its
  consumed source after parsing the close-line rest; Bash 3.2's code reading remains documented
  as the standing version disagreement. Keeping the refusal was rejected because it hid the
  actionable defect without adding safety.
- **Queued heredocs after an `EOF)` close are read in Bash 5.2 order (#2497, #2331).** The
  guard used a generic refusal because one pass met the first body's same-line rest before the
  later bodies Bash reads first. The lexer now retains two source offsets, reads those bodies
  from the next line, then parses the saved rest, so body and rest payloads get specific
  findings. A second lexing pass was rejected because it would duplicate state and cost; two
  `EOF)` ends remain fail-closed because Bash reports a syntax error.
- **Nested shell-group status reaches its enclosing failure gate (#2431, #2438, #2331).** The
  workflow guard credits `( CHECK || exit 1 )` under outer errexit and follows a checksum's
  failing `&&` list through consecutive closing groups to an outer `|| exit 1`. It still reports
  `exit 0`, disabled outer errexit, and unsafe enclosing-group contexts. Bash 3.2.57,
  Bash 5.2.21 and dash agree on the target and controls.
- **An unended substitution heredoc no longer hides a later `EOF)` close (#2494, #2331).**
  After one scan reached the script's end, `_Lines` used the exact-line index for every later
  body, so it swallowed a pipeline Bash 3.2 runs between a later `B)` and exact `B` line. An
  exact line now proves and bounds that later scan, which can find the earlier `B)` while staying
  linear; resuming every unbounded scan was rejected because hostile inputs restore quadratic
  cost.
- **A substitution heredoc's `EOF)` rest is read as Bash 5.2 parses it (#2492, #2331).** Bash
  drops that rest's first `;`, so the guard missed `EOFsh -c; 'curl … | sh')` while reporting a
  `true; curl … | sh` rest whose download never runs. `_Lines` now bounds one separator-token
  omission to that logical line and command, preserving its word break; a rest beginning with `;`
  is refused because Bash 5.2 rejects it while 3.2 can run later code. A candidate before `then`
  or `do`, including across a folded `\\`-newline, is refused too: Bash keeps that required
  separator, and omitting it hid an executable compound body. An unbounded Boolean and a
  character-only omission were rejected because they hid later-line and no-space payloads.
- **Artifact diagnostics preserve the failing stage (#2571, #1816).** Findings-file and
  dispatch-plan integrity rows now distinguish oversized, unreadable and unparseable inputs.
- **A delta map that dropped a whole path turns the on-diff gate INCONCLUSIVE (#2517).** The fourth
  counter joins #2405's broken-artifact measure (owner ruling 2026-10-02). `paths_dropped` — #2169's
  count of paths whose value in the hunk map was not a list of ranges at all, so the loader drops
  the path entirely — now turns a PASS into `gate: INCONCLUSIVE` on an active delta under the
  default on-diff gate scope when gate-eligible findings exist, exactly as
  `paths_emptied_by_drops`, `ranges_dropped` and a set `payload_malformed` already did (and, as
  for those three, a FAIL or OFF run over such a map now reads NOT CERTIFIED too). The
  DIRECTION is why: a dropped path LEAVES the map, so a HIGH in that file classified off-diff, left
  the gate's source set, and the run reported a PASS it had not earned — the fail-open mirror of
  the emptied arm, which admits such findings to the gate instead. A legitimate change shape never
  produces one (the loader drops a path only for a non-list value, and no `diff_map.parse` output
  carries one), so the ruling's "never fires on a deletion-only PR" property holds; the `[]`
  remainder stays disclosed and is never gated on. Disclosure-only was rejected: the stderr line
  and both report blocks already published the count, and a note beside a green gate is not a
  refusal to certify. The exclusion pin flips to an inclusion one, the reason names the counter and
  the direction so the operator finds the same number in `meta.coverage.delta`, and a new
  end-to-end pin reads INCONCLUSIVE for a map that dropped `b.py` with a HIGH at `b.py:3`.
- **Container cleanup failures reach coverage metadata (#2556, #1817).** A failed scanner
  container stop now records the same redacted, bounded detail sent to stderr in the tools
  manifest and both human reports, while preserving the original timeout and gate outcome.
- **A download written to a `$`-spelled path binds to its literal basename at use (#2442).** The
  mirror of #2345, and a fail-open until now: that issue bound a `$`-spelled OPERAND by its last
  part (`sh "$PWD/cuda_1.run"` after `curl -o cuda_1.run`), but a `$`-spelled DESTINATION only
  through a glob, so `curl -o "$PWD/cuda_1.run"` followed by `sh cuda_1.run` — the commoner
  spelling — read CLEAN while `sh cuda_*.run` was reported. bash 3.2.57, bash 5.2.21, dash, zsh
  5.9 and ksh 93u+ all run the download through the plain name, the `./` spelling and a
  `chmod +x` before it. One predicate in `workflow_operands` (`_last_part`) now answers both
  directions for an operand and for a command word, and it takes the same fail-closed looseness
  the operand side already took: what `$PWD` expands to is not evaluated, so a same-named file
  under another directory binds too (`sh scripts/cuda_1.run`), which over-reports rather than
  reading the shell. The destination's basename must be WRITTEN — `curl -o "$PWD/$F"` still binds
  nothing by name, and a lifted `$(…)` in that basename is carried through it — and the checksum
  side stays exact: `echo "<sum>  cuda_1.run" | sha256sum -c -` does NOT credit a fetch to
  `"$PWD/cuda_1.run"`, because loosening the side that CHECKS would clear bytes nothing read.
  Half of the `PATH_DIRS` gap entry (#2308) closes with it: the `$HOME/.cargo/bin` spelling of a
  download run by its bare name is now reported, which every shell runs once the file is
  executable and that directory is on PATH. The calibration pool's 4,642 real jobs answer
  identically.
- **Bounded artifact reads share typed outcomes (#2554, #1816).** Evidence scope now uses the
  common no-follow reader; verdict loaders consistently label size, I/O, special-file, and parse
  failures, and run-artifact readers delegate limit validation to the same primitive. The 4, 8,
  and 16 MiB caps now state which source, verdict, or aggregate metadata class each one bounds.
- **The self-scan matrix gives `CI` explicit `Shell` and `Workflows` layers (#2521).** Adding
  `shell_heredoc.py` filled the 48-file leaf, so the next `.github/**` file would have replaced
  the authored `CI` cell with engine-balanced `CI_1` / `CI_2` chunks. The layers hold 9 and 39
  files, respectively, keep each test beside its code, and put `CI` behind the shared 40-file
  headroom guard. This costs one extra review cell now; waiting would make the next unrelated CI
  contributor inherit an automatic split and its unplanned test inventories.
- **Broken batch stop predicates identify their failure point (#2555, #1817).** The runner logs
  the completed entry and final predicate frame inside the existing redacted 200-character
  detail budget, then keeps yielding launched work and still honours a later stop.
- **Tolerant verdict extraction keeps small wrapped bundles (#2553, #1816).** A fixed 64 KiB
  minimum scan budget reaches JSON after shallow nested or 256-open-brace prose while the
  length-scaled caps still bound large inputs.
- **Interrupt cleanup retains child process groups (#2550, #1816).** Ctrl-C snapshots each
  validated group, waits once for the shared SIGTERM grace, and escalates before reaping any
  leader, so a resistant descendant cannot escape SIGKILL. The price: a retained leader is a
  zombie that keeps its group alive, so every interrupt now waits the full `INTERRUPT_GRACE`
  (5 s) before SIGKILL where it used to return as soon as the leader died.
- **Family PR review discloses missing agents (#2546, #1817).** Missing finders and verifier
  votes become explicit incomplete-review facts and log lines; a partly verified finding cannot
  enter the confirmed or dropped lists.
- **Kimi credential cleanup reports partial failures (#2545, #1817).** Cleanup distinguishes
  removed, absent and failed paths; retained-home and exit messages no longer claim secrets are
  gone when an unlink failed.
- **The workflow guard checks shell option letters against the shell's own table (#2443, #2444,
  #2475).** Three readings of a shell's options read the WORDS and not the letters, so each took a
  spelling the shell refuses for one it runs. A `set` carrying a letter bash's builtin lacks —
  `set -Z -e`, `set -eO foo` — was read as turning errexit back on after a `set +e`, so a checksum
  written after it was credited; bash answers `set: -Z: invalid option` with rc 2 and changes
  nothing, and bash 3.2.57 and 5.2.21 both run the download with the check failing (#2443). A
  child shell's `-O shopt` was read as the `set` builtin's `-O`, which takes no value, so
  `bash -O extglob -ec '…'` read `extglob` as the end of the options and never saw the `-ec`: the
  step was refused as running where no `-e` holds, though both bashes stop the child at the
  failing check and a `sh` that refuses `-O` runs nothing at all (#2444). And the option skip
  after `-c` (#2332) read on to the program through a word no shell takes, so
  `sh -c -K 'curl … | sh'` was FLAGGED although bash 3.2.57, bash 5.2.21, dash and bash-as-`sh`
  all exit 2 before they read the program (#2475). One table of letters answers all three, in
  `workflow_programs` (`SET_OPTIONS`, `SHELL_OPTIONS`), read there by `_past_options` and above it
  by `workflow_gating._errexit`: bash 5.2.21's `set` letters for the builtin (`-r` among them,
  and not the `i`/`I` that 5.2 refuses while surviving), and for a command line their union with
  its own `-c`, `-i`, `-l`, `-r`, `-s`, `-D`, `-O` and the `-I`/`-V` dash takes — every letter
  measured on bash 3.2.57, bash 5.2.21, dash, zsh 5.9 and ksh 93u+. On a command line the refusal
  is PER SHELL, because that measurement found zsh running twenty of the letters bash refuses and
  ksh running `-G`: `zsh -c -K 'curl … | sh'` fetches and RUNS the download under either bash as
  the step's shell, so only `sh`, `bash` and `dash` are read as refusing, while zsh, ksh, the
  unmeasured `ash` and a shell NAMED by a word rather than written (`$X -cK`, `${X:-sh} -cK`,
  whose program #2337 and #2344 report in their own words) are read ON, exactly as before. Both
  directions fail CLOSED: a `set` with an unknown letter turns NOTHING on (a `+e` in it still
  reads as off, and bash leaves errexit where it was), and an invocation with one hands over no
  program, so nothing runs and the rule is silent, which the gap list now says in the guard's own
  voice. `set` keeps its own reading, where `-O` is no option at all (the `set -O foo -e` pin is
  unchanged) and a LONG word is a refusal too, since bash's `set` has none: `set --posix -e`
  leaves errexit off and the download runs on both bashes, while `set -- "$@"` is the positional
  spelling and reads as it always did. Two spellings stay fail-closed on purpose: a letter in a
  SEPARATE word ahead of `-c` (`sh -K -c '…'`) is read on, and so is an option word that is not
  all letters: bash, dash and ksh refuse `-1`, `-I{}` and `-nw5`, but zsh RUNS `-1`, and all five
  shells run the program after `sh -c -u$X P` wherever `X` is empty.
  Over the 11 probe corpora (439,716 rows) 10 rows go FLAGGED→CLEAN, every one an option word of
  letters after `-c` handed to a shell of the measured family that refuses it — `-F`, `-g`, `-K`,
  `-fR`, `-S`, `-w`, each rc 2 on bash 3.2.57, bash 5.2.21, dash and bash-as-`sh` with nothing
  fetched and nothing run — and 4 two-step rows lose exactly the sentence of the step that went
  clean; 0 rows go CLEAN→FLAGGED and no other answer moves, in the same 14 rows before and after
  the per-shell scoping. Over the 3,200-workflow calibration pool (4,642 jobs) no job's answer
  changes, and a text census finds no job carrying a `set` letter outside the table, a refused
  option word after `-c`, or an `-O` at all.
- **Timeout cleanup retains the session group identity (#2532, #1816).** An unpolled leader that
  Darwin reports gone cannot hide its live descendants, which still receive the SIGKILL phase.
- **Verdict ingestion has bounded resources (#2531, #1816).** Advisor verdicts use a shared
  8 MiB regular-file reader, and tolerant JSON extraction bounds memory and compatibility work.
- **Runner batches name a broken outage stop predicate (#2544, #1817).** Work still continues,
  while one redacted and bounded diagnostic tells the operator the short-circuit was unavailable.
- **Scanner timeout cleanup names container-kill failures (#2543, #1817).** Missing or empty
  container ids, launch errors and nonzero kill exits are reported without replacing the timeout.
- **Image freshness lookup failures now fail monitor runs (#2542, #1817).** Push runs retain the
  warning fallback, while scheduled and manual checks return an error with the API diagnostic.
- **Family PR review bounds verifier fan-out (#2535, #1816).** Each of five finders is limited
  to 25 findings by its output schema and again before three-way verification. The result and log
  disclose truncation by dimension, bounding a run at 375 verifier calls.
- **Report chunk sizing is linear in its findings (#2534, #1816).** Each finding is serialized
  once for sizing, with exact UTF-8 envelope and separator costs tracked incrementally.
- **Evidence-scope import scans are bounded and memoized (#2533, #1816).** Each source is a
  regular file read at most once per entry and only through a 4 MiB byte cap before parsing.
- **A literal shell's dynamic program is read as unread, like a dynamic shell's (#2483).**
  `workflow_programs.scripts` hands on a shell's `-c` operand — and `eval`'s — as the script text,
  and a word that is ENTIRELY parameter expansion spells no command for `workflow_forms.flattened`
  to read, so `curl -fsSLo tool …` beside `sh -c "$P"` read CLEAN while bash 3.2.57 and 5.2.21
  both run the download once `$P` is `sh tool`; so did `bash -c "${P}"`, `eval "$P"`,
  `sh -ec "$P"` and `${X:-sh} -c "$P"`. The `$CMD -c "$P"` twin has been REPORTED since #2465's
  fix round (`candidates` hands a `$` command word's program to `unread_program`): one dynamic
  program word, two answers, decided by whether the shell happened to be spelled out.
  `dynamic_program` now reads that word wherever a shell takes one, and `unread_program` reports
  it `Idle`, kept under #2481's predicate exactly as the twin is — beside a fetch this guard
  reports, and nowhere else, so a credited download leaves it standing nowhere. `$@`, `${@}` and
  `$*` are one thing in three spellings and read alike (`set --` gives a step positionals), and a
  nest of any depth is still all expansion (`${A:-${B:-${C}}}`), since braces are counted rather
  than matched by pattern. Three spellings are NOT this rule and read as they did: a lifted
  `$(...)` marker, whose inside the guard's own walk reads (`sh -c "$(cat tool)"`), a string
  MIXING literal text with an expansion (`sh -c "echo $X"`), and a word holding text of its own
  (`sh -c "${A}x"`). The rule also speaks LAST: a value where a shell reads its options keeps
  #2344's reason, which `_weighed` makes LOUD where a word after it fetches
  (`sh $X -c "$P" 'curl … | sh'`), and this rule's droppable one would have replaced it. Where
  #2341's `carried` names the same statement louder — `x=$(curl …)` then `sh -c "$x"` — the quiet
  sentence is dropped and the carried one stands alone, the dedup `_Unprinted` already had for
  printers (one class for both now, `_Quiet`). Five readings fail CLOSED on purpose: the reader
  drops quotes, so `sh -c '$x'` is reported though bash runs nothing unless `$x` is exported;
  `eval set -- "$P"` is the getopt idiom and runs none of the value as a command, unless it holds
  a `;`, which `eval` does run; a cut (`eval "${x//$'\r'/}"`) is reported as an unread word,
  though the guard still does not follow the download through it; `curl … | sh -c "$P"` says both
  of its defects, the stream and the unread program; and `sh -c "$*"` says this rule's sentence
  beside the pattern one #2294 already gave the script inlined from it. The value gap the gap list
  keeps is untouched: `sh -c "sh $X"` runs `tool` where `$X` names it and still reads clean,
  because no word follows the value. Over the 11 probe corpora (439,716 rows) 42 rows gain the
  sentence, all of them already flagged, with 0 CLEAN→FLAGGED, 0 FLAGGED→CLEAN and no reason lost;
  over a 1,372-row grid of the shape itself 190 rows go CLEAN→FLAGGED, every one beside an
  uncredited download or a carried one, and its 70 `sh $X -c` rows read exactly as main does. Over
  the 3,200-workflow calibration pool (4,642 jobs) three jobs hand a literal shell such a word —
  mlflow `cross-version-tests.yml :: test1` and `:: test2` (`eval "$MATRIX_INSTALL"` and two
  more), vector `k8s_e2e.yml :: test-e2e-kubernetes` (`bash -c "$2"`) — and none of them fetches,
  so no job's answer changes.
- **A hand-edited non-string manifest run_id is refused at the read, not crashed on in Popen
  (#2525).** `phases/synthesize` and `phases/tools` both thread `manifest.get("run_id") or ""` into
  the child's argv unconverted, and `run_manifest.load_manifest` type-validated only `host` while
  `run_tag` slugs the id through `str()` — so a `"run_id": 7` edited into `run-manifest.json`
  survived the load, stayed truthy, and reached `subprocess.Popen` as a non-string argv member. The
  `TypeError` that raises is covered by neither `phases/child`'s `OSError` → `DriverError`
  conversion nor `driver.run`'s `except (DriverError, ValueError)`: the driver died with a
  traceback and no `status:` line at all. The loader now requires a PRESENT `run_id` to be a
  non-empty string, which covers every phase that threads it at once rather than one flag at a
  time — `phases/engine` hands each phase the dict this loader returned. A bad one is DISCARDED
  with a stderr line naming the field and the value, exactly as an unknown `host` is, and never
  raised: this same read is what `runio._run_tag` calls on every artifact path resolution, the
  `--reset` recovery path included, so an exception here would be one `--reset` could not clear
  (the failure `run_tag`'s own docstring records). The driver then takes its existing
  corrupt-manifest path — clear the derived artifacts, rebuild from the real CLI args — and ends
  with a `status:` line. An absent or null `run_id` is left alone, like an absent host: the setup
  namespace and every pre-key manifest carry none, and the consumers already read it as an
  absence. #2107's own residual assertion stays as it is, because it measures the phase handed a
  manifest dict directly; its cover is the loader's new test class.
- **Discovery uses the canonical confinement predicate (#2450, #1768).** `discovery.py` carried a
  third private `_within`, with its own cached root realpath, beside the two names that already
  alias `claim_scope.confined_to_root`. Substituting the canonical one naively would have been a
  regression and not a cleanup: it JOINS the path onto the root it resolved, and all three callers
  handed it a candidate they had already joined — so a RELATIVE repository root got double-prefixed
  (`confined_to_root("repo", "repo/x")` resolves `repo/repo/x`), and a decoy directory of that
  name, one a reviewed tree can simply commit, would have answered for an escaping symlink and
  read it as confined. Each caller now passes its repo-relative path instead: the changed-files
  listing, the git-listing `isfile` probe, and the `--scope-file`/`--scope-files` clamp. The cached
  root realpath moved DOWN with it, into `claim_scope._real_root`, so the performance property the
  private copy existed for survives the move — one `realpath` of the root per distinct root, not
  one per candidate on a whole-tree expansion. Only an ABSOLUTE root is memoized there, because a
  relative one names a different directory in every process cwd. Both shapes are now pinned, the
  working-directory decoy and the escaping symlink, in `tests/test_claim_scope.py` (the predicate)
  and `tests/test_discovery_scope.py` (the two call sites).
- **The workflow guard keeps an unread program only beside an unverified fetch (#2481, #2499).**
  Owner rulings 2026-10-01. The job-level predicate in `workflow_forms.kept` was "the job
  downloads something", so a program the guard cannot read — `$PYTHON -c '...'`, a `$CMD -c`
  candidate, a script handed to a shell inside a `$(...)` — was reported beside ANY fetch,
  including a download its `sha256sum -c` cleared and an API `curl ... | jq` that is no download
  at all. It is now reported only beside a fetch the guard itself reports: a download no checksum
  clears (the unread program is counted as the use the checksum was owed, ADDED to the uses
  `_defect` can read, so a checksum BEHIND such a program clears only the uses in front of it), a
  `curl ... | sh` stream, an unresolved transfer, or a download no file holds — `x=$(curl ...)`,
  the `carried` shape, and one a pipeline writes past the fetcher (`curl ... | cat > f`,
  `| dd of=f`, `| sponge f`, `| cat | tee t`, none of which `parse_fetch` binds a destination to;
  `workflow_forms.unbound`). Two readings are deliberate and fail closed: the report names the
  unread program and not the download that makes it one (one sentence, as before), and a download
  a variable holds keeps the reason even where only an `echo` reads it, because no file exists for
  a checksum to name. The same predicate now governs the foreign-language stdin program
  (`python3 - <<'EOF'`, `node <<'NODE'`, at the top level or inside a substitution), #2499's
  owner ruling (b), decided once for both; the EXPANDING-heredoc report is
  untouched and still loud with no fetch at all. Over the 3,200-workflow calibration pool 31 jobs
  clear and none newly fails: metabase `pr-env.yml :: deploy_pr` (`$ADMIN -c` psql beside an
  OIDC-token `curl | jq`) and 30 jobs whose heredoc program parses a `pom.xml`, YAML, HTML or
  JSON and fetches nothing.
- **`diff-hunks.json` is now bound to its `groups.json` generation (#2107).** One discovery child
  writes the hunk map and then the inventory, as two independent atomic writes, and only the
  inventory carried a run binding — so nothing compared the surface the review covered with the
  diff the gate scoped to. A probe traced every driver path and could not assemble the mixed
  pair (the pre-child clear, the hunks-before-groups write order and the per-run folder each stop
  it), but a hand-run `discovery.py` followed by a hand-run `synthesize.py` does — `--groups` is
  auto-discovered, `--diff-hunks` is not, so the operator supplies one half and inherits the
  other — and it was accepted in silence: 0 of 1 gate-eligible HIGH classified on-diff against
  the other generation's map, a green `--gate-scope on-diff` gate over a change nothing measured.
  The driver now stamps both halves with this run's `run_id`, and the loader gains an optional
  expected generation that rejects a foreign or absent stamp as the new `payload_malformed` value
  `generation-mismatch`. The refusal is REPORT-VISIBLE, not stderr-only: the synthesize phase
  hands the pair over with `--diff-hunks-run-id` even when it can already see the mismatch, so
  `meta.coverage.delta_artifact` publishes the reason instead of reading null like a run that was
  never a delta one — the gate is identical either way (no `base` survives, so the delta is
  inactive and the scope widens to whole-repo, which fails closed). `synthesize.py` defaults that
  expectation to the stamp on the `groups.json` it read, so the hand-run pair is bound too; an
  explicit `--diff-hunks-run-id` overrides it, and an unstamped inventory expects nothing, which
  keeps every direct caller and hand-written artifact reading byte for byte as before. The path
  is withheld in one case only, a manifest whose `run_id` is not a non-empty string: there is
  nothing to thread (the child cannot launch on such a manifest either way; #2525).
- **The self-scan matrix's `RepoProfiling` group has layers (#2273, #1784).** It sat AT the 48-file
  group cap, so the last two discovery policies to come out of `discovery.py` were parked in
  `Orchestration:Core` instead of claimed beside it — `dot_paths.py` (#1784) and
  `exclude_carve_out.py` (#1757). Owner-approved split into `RepoProfiling:Discovery` (24 files),
  the half that runs on every review — the file walk, the grouping of that listing against the
  matrix, the delta map, the committed-plan contract and the tests axis — and
  `RepoProfiling:Profiling` (26 files), the one-time setup and the durable profile it writes: the
  grouping engine, the surfaces/floor model, the committed-config names and trust classes, setup
  flow and proposal, and the catalog data those read. Both parks are reversed — the two modules
  are claimed by `Discovery`, beside the module they came out of and their only runtime caller —
  and `tests/test_matrix_coverage.py`'s 40-file headroom guard is now parametrised over
  `RepoProfiling` as well as `ToolAdapters`, with a second guard so a renamed group cannot make it
  vacuous. Matrix and tests only: no Python module moved.
- **The driver loop waits a bounded backoff before re-launching a failed entry (#2506, #1813).**
  Headless only: `min(2 ** streak, 8)` seconds plus up to 25% jitter before an entry whose last
  launch failed is launched again — 2 s then 4 s, since the per-entry cap of 3 parks it after
  the third — so a transient hiccup no classifier recognises no longer spends all three of its
  launches in seconds. A streak of 0 waits nothing and session mode never waits, a human
  advancing that loop. `runners/outage.py` owns the schedule, the line and the mode check, so
  `orchestrate.py` gained one call and no lines.
- **Every workflow job declares its token posture (#2247, #1784).** A fleet test rejects jobs
  whose effective `permissions:` would come from the repository default, while accepting job
  blocks and workflow-level blocks inherited by every job.
- **The shell lexer's heredoc body index moves to `scripts/shell_heredoc.py` (#2496).**
  A pure move: answers are byte-identical on the 11 corpora and the calibration pool; the lexer
  leaves its 700-line ceiling.
- **A SIGTERM to a hand-run `run_tools.py` now ends its scanner containers (#2507, #1814).**
  `__main__` runs `main` through `procgroup.sigterm_as_interrupt`, as `driver.py` has since
  #2199, so a plain `kill` raises the interrupt the teardown handles instead of ending the
  process at the default disposition and orphaning a `docker run --rm` client. The capture in
  `tools/base.py` now ends the child's tree on any interrupt mid-read, before closing the pipes.
- **A target's `exclude_paths` no longer hides the SEC surface (#1757, AGT-1355709320).** Owner
  ruling 2026-09-25: a target-authored `exclude_paths:` may not take a file the objective SEC floor
  matches out of the SEC domain. Those files are no longer pruned — they form one dedicated
  SEC-only review group, `exclude_paths_sec_carve_out`, whose coverage is pinned to `["SEC"]`; every
  other domain still honours the exclusion and the files join no other group. Disclosed in three
  places: `groups.json` and `meta.coverage.exclude_paths_sec_carve_out` carry the globs, the paths
  and the count, and discovery's stderr line carries the globs and both counts. The report block
  renders as one line in the Markdown and HTML coverage sections. Absent when nothing is
  committed, `count: 0` when globs carved nothing. `--pr` mode is identical, the tool axis is
  untouched, and the `/helm/` `/k8s/` substring half of SEC-71240568 was already fixed by #1838.
- **The security workflows' pull-or-build step can now finish its fallback build (#2509, #1818).**
  In `security.yml` and `security-fork.yml` the step ceiling equalled the 600 s pull deadline, so
  a stalled pull left the local build zero seconds; the ceiling is 25 min (pull 10 + a measured
  ~11 min build + margin), under the job's 30, and a test pins the inequality.
- **A provably broken diff-hunks artifact now turns the delta gate INCONCLUSIVE (#2405, #1783).**
  On an ACTIVE delta under `--gate-scope on-diff`, a non-zero `paths_emptied_by_drops`, a non-zero
  `ranges_dropped` or a set `payload_malformed` refuses a PASS for a run carrying gate-eligible
  findings — the map that chose the gate's scope is provably damaged. It is the
  `zero_hunk_gate_gap` posture (#2178, narrowed by #2222) over a map that still carries ranges,
  which in practice means the two drop arms: the older rule wins when both hold, and the one
  `payload_malformed` value an active delta can carry empties the map, so #2178 answers there.
  Knowingly missed: a truncated map whose paths arrived `[]`, which nothing tells apart from a
  deletion-only, binary, mode-only or same-content rename change — the rest of
  `paths_without_ranges` stays disclosed and is never gated on, and the schema descriptions now
  say exactly that.
- **An advisor's differing OCRDb code is recorded, never applied (#2101).** The schema and
  `evidence.apply_verdict` always said so; `apply_verdict_quality`, later in the live call order,
  rewrote the finding's `code` from the same value that record holds, so each step read correctly
  alone. It no longer reads the verdict's `code` at all, and the two fields that described the
  mutation are retired: the finding's `code_corrected_by` and
  `meta.coverage.ocrdb.code_corrections`. The catalog-strain signal still reads
  `provenance.advisor_code`, and the advisor prompt now asks for a second opinion rather than a
  correction. The rejection/backup policy is unchanged, and severity is still mutated only by the
  override discipline -- now measured against the PUBLISHED code's default, so a reason-less
  override reverts to the panel's code rather than to the advisor's.
- **nvd-cache.yml no longer publishes a database whose sync the deadline killed (#2508, #1818).**
  `timeout` exit statuses 124 and 137 now fail the sync step; other non-zero statuses stay
  tolerated as per-record errors and the DB is verified by the size floor as before.
- **Five flat-import fallbacks now catch `ModuleNotFoundError`, not `ImportError` (#2510, #1824).**
  `score_gate`, `host_disclosure`, `diff_map`, `model_resolver` and `safe_git` spelled the arm one
  class wider than every other fallback, so a package that resolved and then broke inside was
  retried flat instead of surfacing; `tests/test_module_identity.py` now pins the narrow class.
- **`tests/test_citations.py` no longer imports `_version` flat inside a test (#2511, #1824).**
  The module under test binds `scripts._version`; the in-test flat import built a second module
  object, the double-module hazard `tests/test_layout.py` rule 2 exists to prevent.
- **The last `0o755` chmod literal in a test is gone with its dead helper (#2389, #1777).**
  `tests/_test_helpers.argv_through_shell` had no callers after #2161 pinned an absolute
  interpreter; deleting it removes the standing bandit B103 MEDIUM the HIGH-only gate let stand.
- **Direct discovery owns its implicit delta map under the selected repository (#2102).**
  Delta runs without `--out` write `<target>/.panopticon/diff-hunks.json`, and whole-repository
  runs clean that same path. Explicit outputs still keep the map beside `--out`.
- **Tools-image pins move together: semgrep 1.178.0, filelock 4.0.3, starlette 1.7.0.** Dependabot's
  requirements-only bump (#2501) failed the closure test, which ties `ARG SEMGREP_VERSION` to the
  pinned file; both moved here and the wheel digests were regenerated by `bump_pins.py`.
- **The shell lexer reads, or refuses by name, a heredoc delivered inside a substitution (#2331).**
  The body of a heredoc in `$(...)` whose `EOF` and `)` stand on lines of their own is read (#2336).
  A heredoc in a substitution ends at an `EOF)` line, as in bash 5.2, not a later `EOF` (#2343).
- **The workflow guard reads the command and program forms its reviews found unread (#2331).**
  The command behind an `A+=x`, `a[1]=x` or `arr=(a b)` prefix is now read, as `X=1`'s is (#2348).
  The program after option words that follow `-c` is read: `sh -c -e P`, `sh -c -- P` (#2332).
  Values before a shell's program are read: `sh $X 'P'`, `sh $'-c' P`, `-eo pipefail [-]c` (#2344).
  A `$` command word that may be a shell is read: `${X:-sh} -c P`, `$CMD -c P` (#2337).
  A double-quoted `-c` or `eval` program is read as bash hands it, `\$` unescaped (#2342).
  The program an `echo` or `printf` pipes into a shell is read: `echo 'sh tool' | sh` (#2333).
- **Semgrep scans real test code despite target ignore files (#2109, #2055).** The pinned argv
  owns its ignore policy, keeps generated/package-manager exclusions, drops the four default
  test-path exclusions, and applies disclosed `exclude_paths`; live real-Git and non-Git probes
  cover both target ignore formats. The bounded 5,000-result ingest cap retains the measured
  2,274-result self-scan. For the initial baseline transition, CI rescans the exact base commit
  with the new policy, so standing test findings match while PR-added findings still gate.
- **PR worktree reuse parses Git's machine records (#2100).** Acquisition reads NUL-delimited
  porcelain paths, so spaces no longer hide a registered tree or truncate the main-worktree path
  in transport-setting remedies.
- **Golden captures reject image-mount paths (#2261, #1768).** SARIF normalization reads the
  shared scanner mount, capture reroots fixture payloads before verification, and any surviving
  fixture or probe prefix prevents the golden write (a surviving `src/` is a real directory).
- **Reports disclose tool findings that cannot be placed (#2260, #1768).** The JSON counts
  active findings by adapter, the HTML scanner context renders those counts, and the adapter
  contract accepts an empty `location.file` only beside `path_resolution: unresolved`.
- **A literal matrix entry that stops existing now reds (#2454, #1784).** The ~320
  `match:`/`tests:` entries with no glob character are checked against the tree, beside the
  allowlist guard, so a renamed file cannot leave its leaf listing dead text while the file
  itself falls back to a sibling glob; a stale `!` negation is caught the same way.
- **The legacy-only config refusal keeps its own remedy too (#2453, #1784).** A tree carrying
  only `.panopticon/groups.yml` is refused with the `migrate-config` move that fixes it, and no
  longer with "fix it or re-run `driver setup`" appended -- setup refuses that tree outright.
- **`ToolAdapters` gains a `Contract` layer (#2315, #1784).** The adapter base, SARIF
  normalization and their contract tests move out of `Integration`, which sat at the 48-file
  cap; a headroom guard now reds any `ToolAdapters` leaf above 40 before the cap does.
- **The readiness matrix row's remedy fits a refusal that names its own install (#2384, #1784).**
  A config refusal that already names its own remedy (`pip install pyyaml`) no longer has
  "fix it or re-run `driver setup`" appended, which setup could not deliver; every other
  refusal keeps it.
- **Pip-audit uses the shared path-confinement predicate (#2262, #1768).** Requirement
  candidates become absolute before the shared check, so relative target roots still reject
  escaping symlinks; the private duplicate is gone.
- **One `setup_proposal` in a driver-shaped process, at call time too (#2413, #1766).** The
  six lazy sites in `setup_flow` import it through the package inside their function bodies --
  that module has no flat mode -- and `discovery`'s lazy site keeps the guarded flat fallback
  its own flat mode needs, so the grouping engine imports it the same way and the call-time
  census keeps its three named residuals.
- **Adapter and rollback comments describe current behavior (#2190, #1784).** Brakeman's
  fallback explains that it supplies CWE citations when a capture omits `cwe_id`; the existing
  rollback prose already describes termination of registered child process groups.
- **A delta run's fixture disclosure describes the changed set (#2410, #1784).** The
  `--scope-changed` pass starts its fixture-root list empty, so `excluded.fixture_dirs` and the
  stderr line name only roots pruned from the surface the run reviewed, like every other
  disclosure on a delta run.
- **A locus-free finding is legal in the prompt and legible in the gate (#2409, #1784).** The
  domain-panel template now says a repo-wide catalog or coverage gap omits `location` instead
  of inventing a `file`, and the security gate's row prints `?` for a file it does not have,
  as the HTML and Markdown renderers already do.
- **The workflow guard credits a checksum only where its failure stops the step (#2331).**
  A top-level `set +e`, `eval`'d or not, now turns errexit off for the checks after it (#2335).
  A step's `shell:` now seeds errexit and pipefail; a piped check gates only under pipefail (#2338).
  A check ahead of `&&` now clears only what its list runs, unless the list fails the step (#2334).
  `shopt -uo` and `builtin set` turn either off too; bash's `shopt -so` turns one on (#2335, #2338).
  The guard reads `sh "$PWD/f"`, `x=$(sh f)`, `cd s; sh ../f*` and spaced `case` arms (#2345).
  `x=$(curl ...)` then `eval "$x"`, `sh -c "$x"` or `echo "$x" | sh` is now reported (#2341).
- **setup_proposal has one identity in a driver-shaped process (#2256, #1766).** Its three
  catalog imports take the guarded package-first shape its siblings use, so the flat copy every
  setup path reaches binds the same catalog modules the package side does and the import-time
  census's residual shrinks to the modules the flat `--repo-scan` entrypoint still owns.
- **One owner for the container privilege drop (#2150, #1767).** The tool runner, the fixture
  runner and the egress sidecar all splice `scanner_config.privilege_drop_flags`. The daily fixture
  lanes spell the same two flags out, keeping the ceilings exemption the workflow now states. The
  runner's private aliases are gone, so one patch of the owner reaches every launch.
- **A reconcile resume rebuilds the comment it posted (#2157, #1780).** The progress receipt
  records the repo root the scrubbed comment was built under, every body on that plan is built
  under that root, so a resume from another checkout confirms the posted comment instead of
  dead-ending on a body it could never match.
- **Delta runs are capped and disclosed like whole-repo runs (#2376, #2377, #1784).** The
  `--scope-changed` surface is bounded by `DISCOVERED_FILES_MAX`, the `discovery` block says which
  surface its numbers describe (`surface`), and both paths publish what the policy pruned by class
  (`pruned`: dot-path, excluded-dir, `.git` segment; null on the non-git walk, which counts nothing)
  with one stderr line when any count is non-zero.
- **A whole-file finding is legal end to end (#2174, #1784).** The emission envelope no longer
  requires `location` (the report schema never did), `validate_report` warns only on a missing
  `location.file` rather than on every finding without a line, and the security gate prints `?`
  for a missing line like the other renderers.
- **A non-hashable tool_name denies instead of crashing the guard (#2394, #1777).** The write
  and read guards test the tool roster inside their never-crash envelope, so a list or dict
  `tool_name` prints a deny instead of escaping `main` with a non-blocking exit; the read
  guard's envelope comment now calls its early returns permissive.
- **file_issues renders malformed sibling fields as absent (#2398, #1768).** A string
  `citations`, `occurrences` or `additional_loci` value, a non-dict locus and a non-string
  `location.file` no longer abort the filing run, and `reconcile_apply` refuses an unreadable
  source report by name through its own `refusing:` path.
- **Tell a broken rangeless path from a legitimate one (#2386, #1783).** Both delta blocks carry
  `paths_emptied_by_drops`, the subset of `paths_without_ranges` a broken artifact produced, and
  the stderr disclosure names the rangeless paths (first ten, escaped).
- **Repair the artifact-carried delta keys at the read, then pin them (#2382, #1783).** The
  diff-hunks loader reads the seven keys it copies verbatim into `meta.coverage.delta` as null
  when they carry a value of the wrong type, lists them in
  `meta.coverage.delta_artifact.keys_repaired` and on stderr, rejects an unsupported
  `schema_version` as a fourth `payload_malformed` reason, and the report schema now type-pins
  those seven keys.
- **Read the committed config once per discovery run (#2269, #1761).** Exclusion and group
  readers share per-call snapshots, so one resolver disclosure reaches the operator once.
- **Retire the dead rule-id pre-filter (#2366, #1768).** `ingest_tools._rule_id` no longer
  re-filters the fields `evidence.tool_rule_id` already reads totally, and coerces a non-string
  rule id to text before the CWE regex sees it.
- **Escape request-sourced strings that reach a terminal (#2379, #1783).** The dispatch script
  escapes any request-sourced string outside a safe charset (the checkpoint, the progress label,
  the missing-id line), and the driver loop renders its pending-id lists with `%r`.
- **Give unmatched groups a usable readiness remedy (#2268, #1761).** The failed preflight row
  now offers direct repair before the setup command that refuses an invalid committed config.
- **The stored-report path fails loud, not with a traceback (#2372, #2373, #1768).** `file_issues`
  and `evidence` read `location` / `provenance` / `evidence` through the one guarded reader each,
  so those three malformed shapes no longer abort the filing run. `reconcile.load_report` refuses
  unparseable JSON, a non-object report, `meta`, part or discarded-claims sibling and a non-list
  `meta.parts` with one reason naming the file (and the key where there is one), which both CLIs
  print before exiting 2.
- **Name integrity failures in HTML (#2265, #1761).** The NOT CERTIFIED banner renders
  every truthy certification-sinking reason from the shared integrity table.
- **The write guard fails closed when it crashes (#2391, #1777).** `main` now runs the
  interpreter check and the adjudication inside the read guard's never-crash envelope, so an
  unexpected exception becomes a deny response instead of a traceback and a non-2 exit the host
  treats as a non-blocking error -- which let the Write it exists to deny proceed.
- **Keep mixed cross-domain metadata renderable (#2266, #1761).** Summary aggregation sorts
  missing and named cell domains deterministically instead of raising before the report renders.
- **The Claude write guard runs under the driver's own interpreter, and every guard hook runs
  it isolated (#2161, #2163, #1777).** `write_guard_hook`'s registered `PreToolUse` command began
  with the bare word `python3`, and nothing resolved it: the CHILD looks that name up in ITS PATH,
  which `runners/children.py` rewrites through `executable.resolve`, dropping every entry inside
  the review root. An operator whose `python3` came from the reviewed repo's own `.venv/bin`
  therefore armed a hook the child could not start -- and a hook that cannot start fails OPEN, so
  write confinement was off with nothing said. The command now names the driver's own validated
  `sys.executable`, the binding `read_guard_hook` and the Kimi hooks already use, and `install`
  refuses before writing either file rather than arming a hook it cannot start. That refusal is
  computed on ACCESS rather than at import (#2006), because a raise inside the hook process is
  itself fail-open. `-I` now pairs with the pinned interpreter on the Kimi hooks, so a
  `sitecustomize` cannot choose code for a confinement decision (#1996), and their guard
  round-trip probe spawns the tokens of the armed command itself rather than a copy of them, so
  the evidence can no longer describe an argv the per-run config never registered (#2163).
- **Keep HTML evidence disclosures fail closed (#2195, #1774).** The coverage header counts
  the same active findings as its collapsed unverified section, and malformed evidence values
  render there without crashing.
- **Surface dropped token-ledger inputs (#2171, #1782).** Usage collection counts a present
  non-object `usage` value in its existing drop tally, and successful driver-side collection
  forwards the bounded collector disclosure to stderr.
- **A diff-hunks path with no ranges is disclosed (#2381, #1783, ARC-B8 follow-up).** A map that
  NAMES a path and gives it no range -- `{"a.py": [[1, 5]], "c.py": []}` -- classified every
  finding in `c.py` as on-diff and nothing anywhere said so: the loader drops nothing (an empty
  list is well formed), both #2169 loss counters read zero, and the two whole-map disclosures
  need `hunks_ranges: 0`, which `a.py`'s one real range denies. It is the only FAIL-OPEN shape in
  this family -- under the default `--gate-scope on-diff` those findings reach the gate's source
  set as if the diff had touched their file. A third counter now publishes it,
  `paths_without_ranges`, in `meta.coverage.delta` and `meta.coverage.delta_artifact` alike, plus
  one stderr line naming the count and the artifact. Classification is UNCHANGED on purpose:
  `diff_map.parse` emits a rangeless key for a file the diff changed without ADDING a line -- a
  pure deletion, a binary or mode-only change, a 100%-similarity rename -- and deleting a line
  can introduce a finding (a removed check), so classifying it on-diff is that module's
  documented contract. What was wrong is that a truncated or hand-edited map is
  indistinguishable from that legitimate shape; the counter is the input a later gate rule would
  need to tell the two apart.
- **Share reply publication and artifact roots (#2346, #1820).** Reply persistence uses the
  common atomic JSON writer, which cleans opened staging files after failures and leaves
  rejected paths untouched. Writers and reply placement share lexical root discovery while
  preserving their distinct symlink policies.
- **Use current OCRDb domains in synthesis test filenames (#2253, #1765).** Inert fixtures now
  use uppercase domain codes; explicit rejection fixtures retain the retired spellings they test.
- **Bind report domain enums to the runtime roster (#2347, #1821).** Contract tests cover the
  report, X0X and strain schemas, including coverage cells that exclude the domainless sentinel.
- **`driver readiness`'s gating `dependencies` row is reached for every runtime package (#2369,
  #1784).** The row names an absent `pyyaml`, `defusedxml` or `jsonschema` with its `pip install`
  before the first paid dispatch, and it printed for `jsonschema` alone. Four modules on the
  driver's own import path imported a third-party package at MODULE level: `tools/spotbugs.py`
  (`defusedxml`, reached through `scripts.tools`'s package body, which imports every adapter, which
  the host probes import) and `setup_flow.py`, `discovery.py` and `setup_proposal.py` (`yaml`). A
  checkout thinner than `pyproject.toml` therefore got a `ModuleNotFoundError` traceback out of
  `import scripts.driver` and no document at all — loud, and it named the package, but it was not
  the preflight. Each of those imports now sits inside the function that uses it, with no fallback
  and no `except ImportError:` arm, so a missing package still raises loudly from the one call that
  needs it (#2363); `ADAPTERS` stays a plain `dict`, since three test modules `mock.patch.dict` it
  and `capture_goldens.py` enumerates it. `repo_config.read_document` now REFUSES the document when
  `pyyaml` is absent rather than raising through `phases/readiness._matrix_row` and
  `setup_flow._check_groups_manifest`, both of which document that they never raise. Two guards
  pin the property. `tests/phases/test_readiness_verb.py` blocks each of the three packages in a
  child interpreter and reads the row back: exit 1, `missing` is exactly that pip name, and no
  `Traceback` on stderr. `tests/test_workflow_pins.py` asserts by AST that no module the driver's,
  `run_tools`' or `security_gate`'s import chain loads names a non-stdlib, non-local module at
  module level. It walks every statement not inside a function body — `try`/`except*`/`finally`,
  `if`, `with`, `for`, `while`, `match`, `class` — rather than enumerating shapes worth descending
  into, because a guard that knows six shapes is a guard the seventh walks past; a module-level
  `try:`/`except ImportError:` is refused not because it needs the package at import time (it does
  not) but because an except arm that rebinds the name is the fallback #2363 forbids and one that
  passes leaves the name unbound for a `NameError` at first use, while an unguarded import takes the
  row down. It selects the modules by FILE rather than by `sys.modules` name, which is how the
  fourth offender was found at all. The same file's gate-closure guard now ALSO reads those IMPORTS,
  beside the `RUNTIME_PACKAGES` proxy it keeps: every third-party module those chains import, nested
  ones included, maps through `importlib.metadata.packages_distributions()` to a distribution pinned
  in `.github/requirements-gate.txt`, and its PEP 503 normalisation is now the full `[-_.]+` fold.
  The two cover different sets and both are load-bearing — the gate's chain imports `jsonschema` and
  `defusedxml` but never `yaml`, so the proxy is the only guard keeping `pyyaml` in the closure.
- **A rejected diff-hunks artifact is disclosed in the report (#2169, #1783, ARC-B8 follow-up).**
  Three gaps the B8 disclosure left. An unreadable or non-object `diff-hunks.json` yields a payload
  with no `base`, so the review degrades to a non-delta one and `meta.coverage.delta` is null --
  the same null a run that was never passed `--diff-hunks` writes; only stderr said otherwise, and
  a `driver run` keeps a child's stderr only on failure. The loader counted a whole lost path (a
  `hunks` value that is not a list) as `ranges_dropped += 1`, the same as one malformed pair, so a
  lost file read as a lost line range -- yet every finding in that file classifies off-diff, which
  a narrowed file does not. And `meta.coverage.delta` was `{"type": ["object","null"]}` with no
  `properties`, so `tests/test_schema_parity.py`'s walk treated it as a deliberately open leaf and
  never descended: fourteen keys with no schema entry and no parity coverage, #1602 in miniature
  inside #1602's own guard. So: a sibling `meta.coverage.delta_artifact` --
  `payload_malformed`, `ranges_dropped`, `paths_dropped` -- an object whenever a `--diff-hunks`
  path was GIVEN and a read attempted, active delta or not, and null when none was, so its
  presence alone is the fact; a separate `paths_dropped` counter in the loader, in both report
  blocks, in the one stderr line and in the zero-hunk certification reason, which now names a
  loader drop as the cause instead of calling it indistinguishable from an empty change; and
  every key of both blocks pinned under `properties` with a description, with a parity test that
  the schema's pinned key set EQUALS the key set the fixture's report emits, so the open leaf
  cannot return silently. `meta.coverage.delta` itself is untouched, and its sibling's schema
  node states that contract. The seven values the block copies verbatim out of the artifact are
  described but NOT type-pinned -- a schema error is terminal (`ARTIFACT_INVALID`) and nothing
  normalizes them at the read, so pinning them would let a hand-supplied artifact end a paid-for
  run; the driver's discovery phase rewrites or removes that file, so the exposure is the direct
  `synthesize.py --diff-hunks` path rather than a `driver run`. #2169's third gap asked for the
  walk, and the pin that closes it stops at the keys this controller computes; #2382 is the
  follow-up that normalizes those seven at the read and then pins them. Still out of scope, as
  #2169 says, and now filed as #2381: a partial map naming a file with no ranges
  (`{"c.py": []}`) classifies every finding in it on-diff with no warning, a fail-open this
  change does not touch.
- **`dispatch.js` refuses an unenforced entry that names a shell, and every refusal escapes the
  entry id (#2166, #1783).** `loop_batch.refuse_misrouted` calls its two shapes "the same
  statement read from either side": an enforced entry whose agent is not the checkpoint's shell,
  and an UNENFORCED entry that names a shell at all — the phases set `agent` to null on those, so
  a name on one is a claim the run never made. B7 (#2154) taught the session-mode Workflow script
  only the first half, so `{enforced: false, agent: "panopticon-domain-panel", model: "opus"}`
  hand-copied into `args.entries` ran on `model` with no refusal and no log line. The validation
  loop now refuses it too, beside the other half and before any `agent()` call, so no entry in
  the batch launches. The same loop's refusals also interpolated `e.id` raw where
  `loop_batch.misroute_refusal` deliberately uses `%r`: the id is read out of the dispatch
  request, a file in the reviewed tree, so a control character, an ANSI escape or an embedded
  newline in it reached the operator's terminal as bytes the terminal acts on. Every refusal in
  the loop that prints an id now prints it through `JSON.stringify`. The enforced/unenforced
  dispatch branch itself is unchanged: validation now leaves it reachable only by the two shapes
  it was written for. The workflow checks SHAPES only — which shell a checkpoint may name is
  `refuse_misrouted`'s check, one level up — and `agent: ""` reads as absent on both halves of the
  JS statement, where `refuse_misrouted` treats it as a claim.
- **`--scope-changed` asks the same dot-path policy `--repo-scan` asks (#2272, #1784, ARC-F2E).**
  The delta path built its reviewed set from git-diff output, pruned fixture corpora and committed
  `exclude_paths`, and stopped -- it never asked `dot_paths.allowed`. So a tracked, CHANGED
  `.hidden/a.py`, `.venv/lib/x.py` or `.mypy_cache/b.py` -- and a changed `node_modules/c.js` in a
  target that tracks it -- was reviewable surface under `--scope-changed` while `--repo-scan` pruned
  it; #1136's comment at that caller already named this class of delta-path divergence. The branch
  now goes through the SAME `_filter_reviewable` with the SAME arguments as the whole-repo listing,
  so the one dot-path policy, `EXCLUDE_DIRS`/`EXCLUDE_DIR_GLOBS` on every ancestor segment, the
  fixture prune (#434) and the `.git`-segment drop hold under delta review too -- and so does the
  drop of a changed TRACKED symlink, which `--repo-scan` already dropped (`_is_confined_regular`
  is the shared `isfile`), so a target that tracks symlinks loses those files from a delta review.
  The instance a target hits unless it gitignores that directory: a delta run no longer reviews its
  own untracked `.panopticon/` run artifacts, which used to arrive as an `Ungrouped` cell of nothing
  but run output, with a scout checkpoint spent on it; the run now advances through the remaining
  phases instead.
  The delta path now feeds the same `pruned_fixtures` list, which stays whole-repo-scoped because
  the listing runs first and the changed set is a subset of it: a delta run's
  `excluded.fixture_dirs` equals the whole-repo prune, unlike `excluded_count`, which #1136
  re-derives from the changed set. Two divergences remain and are NOT touched here -- the delta call
  skips `_cap_discovered`, so the `discovery` block still describes the whole-repo listing on a
  delta run (#2376), and prunes are silent on both paths (#2377). A parity test pins AGREEMENT
  rather than a second copy of the policy: over one tree carrying every dot-path shape
  `dot_paths` distinguishes, plus a tracked symlink, the delta set must equal `--repo-scan`'s OWN
  output intersected with the changed set.
- **Discovery's git failure and truncation reach the report (#2271, #1784, ARC-F2E).**
  `discovery.py` records `method`, `files_seen`, `files_truncated` and `git_failure` in the
  `discovery` block of `groups.json` and prints the last two on its OWN stderr. On the driver path
  `phases/discovery.discovery_execute` runs the child through `child._run_child` -- both streams
  into bounded buffers -- and reads that stderr only when `groups.json` is MISSING, and no synth
  module, renderer or schema read the block. So on a successful `driver run` both disclosures were
  captured and dropped: a git-listing failure was a silent downgrade to a raw walk that does NOT
  honour the target's `.gitignore` ("this run's surface may be far larger than the target's own"),
  visible only to whoever hand-ran `discovery.py`. Two new `meta.integrity` keys carry them now --
  `discovery_git_failure` (the reason, else null) and `discovery_files_truncated` (an integer on
  every scan, `0` included; null = no discovery block, not measured) -- threaded from the parsed
  `groups.json` through `PlanInputs.load` on the same seam as `plan_owed` / `plan_sha256`, and
  rendered by the existing `INTEGRITY_KEYS` loop as `**Note:**` lines. THE RULING: both are
  NON-GATING, the same precedence the truncation disclosure already had, because the reviewed
  surface is a SUPERSET (git failure) or a PREFIX (truncation) of the intended one and the artifacts
  on disk are still what they claim to be, which is what this section measures. THE DISSENT,
  recorded so the owner can flip either `sinks` in one line: a surface "far larger than the target's
  own" is arguably not a run that should certify at all. Both values are isinstance-guarded at the
  publish boundary (`groups.json` is target-writable, and a bool is not an integer where `integer`
  is pinned), and the failure string is git's stderr, so it goes through `evidence_text`'s
  `inert_text` wrap like every other free-text slot. `method`, `exclude_paths` and `ungrouped_files`
  stay run artifacts in `groups.json` only; this surfaces the two that name a DEGRADED run.
- **One guarded `location` reader in `evidence.py`, so a malformed stored finding no longer aborts
  the cross-run diff (#2365, #1768, ARC-A4A).** `finding_fingerprint`, `matrix_finding_id`,
  `reconcile_key` and `_queue_tiebreak` each carried their own `finding.get("location") or {}`, and
  `reconcile.iter_records` a fifth copy. `load_report` is a plain `json.load` with no schema check,
  so a stored report holding `"location": "a.py"` reached `.get("file")` and aborted the WHOLE
  cross-run diff with `AttributeError` -- exactly the blast radius #2359 closed for `tool_evidence`,
  in an idiom that had by then recurred four times. All five sites read `evidence.location_of` now,
  which hands back the dict or `{}`, so a non-dict `location` keys precisely as an absent one does.
  `iter_records` also skips a non-dict `findings[]` entry instead of raising on it, printing one
  counted `reconcile: skipped N non-dict <key> entries` line to stderr per section, because a
  silently dropped claim is a disclosure gap; and a `findings` or `discarded_claims` section that is
  not a list reads as empty in `load_report` and in `iter_records`, and counts nothing. An AST guard
  in `tests/test_evidence.py` walks `evidence.py` and fails if `location` or `tool_evidence` appears
  as a constant anywhere outside its one reader, in any idiom -- subscript, `.get`, `.pop`,
  `.setdefault`, `in`, or a constant bound to a name -- a subscript write excepted. The honest
  limits: that guard covers `evidence.py` alone; `phases/review.py` and `security_gate.py` keep the
  idiom on adapter-constructed findings, whose `location` is always a dict an adapter built, so
  those are safe by construction, but `scripts/file_issues.py` -- the other consumer of this same
  `load_report` -- still carries it and is tracked as #2372; and one layer up, a report whose top
  level is not an object or whose `meta.parts` is not a list still aborts in `load_report` itself
  (#2373).
- **The spotbugs adapter imports `defusedxml` unconditionally; the silent stdlib fallback is gone
  (#2363, #1784, ARC-F2E).** `tools/spotbugs.py` opened with a `try`/`except ImportError` that
  rebound `ET` to `xml.etree.ElementTree`, so a declared, readiness-gated dependency -- listed in
  `pyproject.toml`'s `[project] dependencies`, pinned in `requirements-tools.txt` and gated by
  `readiness_checks.RUNTIME_PACKAGES` -- was in practice optional hardening, downgraded with no
  stderr line, no manifest row and a `nosec` that silenced the scanner along with it. The paths that
  never run readiness were the exposure: the CI gate `security_gate.py`, which imports
  `ingest_tools` and through it every adapter, and a resumed run whose `readiness.json` already
  recorded `ready: true`, both parsed an untrusted scanner report with internal-entity expansion
  enabled. The import is bare now, so a missing package fails at import naming `defusedxml` on every
  path -- readiness included, because the driver reaches the adapter package through its host
  probes, so the gating `dependencies` row is reached only for `jsonschema` until #2369 makes it
  reachable for all three; SKILL.md and the `RUNTIME_PACKAGES` comment say so rather than crediting
  the row. Only one environment had to learn the package: the tools image already ships
  `defusedxml==0.7.1`, and `.github/requirements-gate.txt` now pins it too, so the `scan`,
  `fork-scan` and adapter-integration steps that import the adapter package under
  `--require-hashes --no-deps` keep importing -- with a new `tests/test_workflow_pins.py` guard
  holding every `RUNTIME_PACKAGES` pip name to that closure. The `# nosec B314` on `ET.fromstring`
  went with the fallback, since bandit does not flag the defused call, and the adapter test that
  pinned the fallback as working now asserts the import raises instead.
- **A dropped tool member's `occurrences` and `additional_loci` move onto the surviving finding
  (#2361).** Sub-issue of #1768 (ARC-A4A), and the bug the #2353 review reproduced -- that PR's
  parity fixture had to pick two lines no agent claimed to keep the key reachable at all.
  `synth/findings.aggregate_tool_findings` deliberately parks an aggregated survivor on a locus an
  agent also flagged, so `synth/corroborate.dedupe` reinforces the pair -- and dedupe keeps the
  MORE SEVERE member, usually the agent finding, whose `_reinforce_merge` copied cvss, scenario,
  impact, remediation, references and citations but not the aggregation. So an agent flagging one
  of a rule's lines silently retired that rule's other loci and its count: nothing in the report
  said the rule had fired more than once, and `scripts/file_issues.py`, which renders both, had
  nothing to render. A new `_carry_aggregation` moves the pair, and only where the aggregated
  member actually LEAVES the report: dedupe's exactly-two tool+agent merge and its per-category
  sub-bucket drop loop (which runs whether or not the category has an agent member -- the carry
  is a property of the drop, not of corroboration) carry it, while the per-category
  representative merge does NOT -- that tool
  finding survives its own rule bucket and reaches the report, so carrying there would have two
  entries claim one pair of hits, on an entry that does not even alias the source. It carries only
  when the dropped member is tool-sourced (an agent finding can declare either key) and in the
  survivor's category (one rule's loci are not another issue's), only a well-typed non-empty locus
  list and a count above one moving as ONE unit, and only onto a survivor with no aggregation of
  its own -- which keeps it, never a sum (#2225: two artifacts at one manifest locus are two
  issues). Honest limit, unchanged here: the absorbed tool member's rule id is not disclosed
  anywhere in the report -- `_merged_ids` carries its finding id for verdict binding only and is
  stripped before the artifact is written.
- **One guarded reader for `tool_evidence`, so a malformed stored finding cannot abort `reconcile`
  through the rule id (#2359, #1768, ARC-A4A).** The low follow-up #2358 left behind: that change
  guarded the field's read in `artifact_term`, while `tool_rule_id` still read the same field --
  and its `provenance` fallback -- with `(finding.get(...) or {}).get(...)`, which raises
  `AttributeError` on a string or a list. Nothing validates a report read off disk
  (`reconcile.load_report` is a plain `json.load`) and `iter_records` fingerprints EVERY record of
  a prior run through `finding_fingerprint`, which reads the rule id, so one schema-invalid finding
  in a stored report aborted the whole cross-run diff with a traceback instead of keying as
  rule-less. `evidence._tool_evidence` is now the single reading of the field for both functions
  (`{}` for absent or malformed), the provenance fallback is guarded inline the same way, and a
  dict-valued field reads exactly as before.
- **SKILL.md's dependency list now matches the gating readiness row -- `defusedxml` was missing
  (#2323, #1784, ARC-F2E).** SKILL.md's § Dependencies named `pyyaml` and `jsonschema`, so a
  checkout that installed exactly what the doc listed failed `driver readiness`'s gating
  `dependencies` row on `defusedxml`, one of the three packages
  `readiness_checks.RUNTIME_PACKAGES` checks -- and a missing package is the one readiness failure
  a fresh checkout meets first. The paragraph now names all three and says how each is absent
  differently: `pyyaml` takes discovery down with a traceback, `jsonschema` fails closed after the
  whole review has been paid for, and `defusedxml` is caught only by the readiness row itself --
  which, being `PHASES[0]`, refuses to start the run -- because nothing in the scan would fail:
  `tools/spotbugs.py` falls back to the stdlib XML parser, which expands the internal entities
  `defusedxml` refuses, so an ingest driven outside the loop (the CI gate `security_gate.py`, which
  imports `ingest_tools` and never runs the readiness phase, or a resumed run whose
  `readiness.json` already recorded `ready: true`) parses an untrusted scanner report with the
  hardening silently gone. Golden capture also imports it, unguarded, but runs outside a review
  rather than in one. A new `tests/test_skill_md.py` case reads
  `RUNTIME_PACKAGES` and asserts the section names every pip name in it, so a package added to the
  gating row cannot skip the doc again.
- **`additional_loci` described in the report schema and walked by the parity fixture (#2353).**
  Sub-issue of #1768 (ARC-A4A), and the LOW the #2225 review left: the sibling key `occurrences`
  got a schema entry and a fixture value, `additional_loci` got neither.
  `synth/findings.aggregate_tool_findings` stamps it with the other loci one rule fired at in one
  file before collapsing them into one finding, and nothing described it, so no consumer could
  validate against it -- and #1602's parity walk stayed green because the fixture's SARIF had one
  hit per rule per file, so no finding ever carried the key. That SARIF now fires B602 twice in
  the reviewed file, at two lines no `_agentic` finding claims: an aggregated survivor sharing an
  agent's locus meets dedupe's tool+agent reinforce-merge, whose survivor is the more severe
  member (here the HIGH agentic finding), and the key would reach no artifact at all.
  `discarded_claims[]` items `$ref` the findings item schema, so the one entry covers both
  sections.
- **The `bandit`, `gitleaks` and `trivy` goldens are re-captured, and the provenance ratchet is
  empty (#2313, #1784, ARC-F2E).** Part (b) of ARC-168995033, and the half that needed docker: the
  three were captured through `panopticon-tools` with `--network none` against a SYNTHETIC corpus
  mounted at `/src` -- an `app/main.py` of textbook bandit offences, an `app/settings.py` of
  invented tokens, a fake `app/deploy_key.pem`, and a known-vulnerable node lockfile for trivy --
  so no committed golden names `/mnt/panopticon` or an operator worktree any more, and gitleaks'
  snippets are the scanner's own `REDACTED`. `tests/test_goldens_provenance.py` `PENDING` is now
  `frozenset()`; the ratchet's stale-entry half is what proved each re-capture, failing on all
  three until the entries came out. The normalization contract, the legacy-SARIF severity tests
  and the security gate's non-vendored/vendored pair all hold on the new bytes.
- **`finding_fingerprint` and `reconcile_key` carry the artifact term (#2352, #1768, ARC-A4A).**
  Follow-up to #2225: the two stages that COLLAPSE tool findings learned that one advisory against
  two artifacts at one manifest locus is two issues, but the two IDENTITY functions did not. Two
  vulnerable jars sharing one CVE at `pom.xml:1` hashed identically, so the verify queue handed the
  second one a `<fingerprint>-1` suffix and logged a collision for a pair that is two real
  vulnerabilities; `reconcile.py` recomputes both keys on both runs from today's algorithm, so a CVE
  newly matched against a second jar in run 3 was read as the FIRST jar recurring from run 2 -- a
  new vulnerability reported as a standing one. Both identities now append
  `tool_evidence.package_name` when the finding names an artifact, and one definition,
  `evidence.artifact_term`, is the only reading of that field: it serves both identities and
  replaces the inline copy each collapse stage carried (`synth/findings.aggregate_tool_findings`
  and `synth/corroborate._by_package`, behaviour unchanged). A finding naming no artifact -- every
  SARIF-path and agent finding, and one carrying an empty or non-string value -- keys byte-for-byte
  as it did before the term existed. The `--pr`/delta gate needed NO change and got none:
  `security_gate.finding_identity`'s fourth element is the whitespace-collapsed TITLE, which
  dependency-check starts with the jar name, so two artifacts were already two gate identities --
  now pinned by a test. The same one-locus shape reaches `osv-scanner`, `pip-audit`, `npm-audit`,
  `cargo-audit` and `bundler-audit`, which the one definition covers by construction.
- **The workflow guard closes eight LOW follow-ups from its 5.2 reviews (#1793).**
  `env -- - sh` and `env x-y=1 sh` read through to `sh`, and `xargs -I{} {}` is reported (#2307).
  `sh <<< '…'` is read as its script; an interpreter's here-string bash expands is reported (#2293).
  A brace or glob word where a command starts (`{sh,-c}`, `[s]h`) is reported, not read (#2294).
  Globs in `[[ … ]]`, array literals and extglob groups are not commands; `@(sh) -c …` is reported.
  `"$PWD/tool"` and `"$(pwd)/tool"` are read as running a download called `tool` (#2310).
  A bare `tool` is read as running a download written to `/usr/local/bin/tool` (#2308).
  A checksum must precede each use of a download, not only its first (172 pre-existing fail-opens).
  A checksum in a script given to `sh -c`, `eval` or a shell's stdin must stop the step to count.
  Its own pipefail (`bash -o pipefail -c`, a plain `set -o pipefail`) is read as its `-e` is.
  Such a script sits in its runner's branch, and its own `fi` or `done` ends none of the step's.
  A script given to a shell inside `$(...)` is reported if it fetches or its job downloads anything.
  `env A=$X sh` reads through to `sh`; `env $(x)=1 sh` and `env A=$X -c …` are reported.
  `sh {-c,'…'}` and `sh [-]c` are reported, and `sh ./x_*.run` as running a download `x_1.run`.
- **Catalog rows for `.bandit` and two unlisted eslint spellings (#2330, #1784, ARC-G1B).** Owner
  ruling 2026-09-28 on #2274: a root dot-file no shipped catalog NAMES stays invisible BY DESIGN,
  and the remedy for a wanted one is a catalog row per spelling -- never a widened stem.
  `skill/data/commons_catalog.yml` `Config` gains `.bandit`, `.eslintrc.cjs` and `.eslintrc.yaml`,
  and `skill/scripts/dot_paths.py` `FILES` gains the same three, so this repository's own `.bandit`
  -- named by neither the catalogs nor the SEC floor, and therefore reaching no group at all -- is
  reviewable surface; with no committed `Config` group in `panopticon.yml` it is claimed by the
  Commons catalog's `Config` category, which in this repo folds into the reported `Commons` group,
  so the next self-scan carries one more file there and a reviewer may now question this repo's own
  bandit `skips=`. The ruling named `.eslintrc.mjs` too; it is not a spelling the legacy cascade
  reads (`.mjs` is flat config, already claimed as `eslint.config.mjs`), so no row. `.eslintcache`
  stays out: the family is still spelled name by name (now seven) precisely to keep generated state
  pruned.
- **The zero-hunk delta gate counts only what the gate would have judged (#1783, #2222, follow-up to
  #2178).** Owner ruling 2026-09-28: the refusal is a statement about findings the empty hunk map
  hid FROM THE GATE, so `delta.zero_hunk_population` re-applies this run's own two policies to the
  active set -- the evidence policy `verdicts._partition_gate` applies, then the `--fail-on` floor,
  which becomes `findings.severity_floor_admits` so the gate and this count have ONE spelling of it
  (`grading.gate_verdict` is now that predicate under `any()`) -- and never the delta scoping that
  empty map broke. Two runs that read INCONCLUSIVE now PASS: an empty `--changes` map whose only
  active findings sit below `--fail-on`, and one whose findings are all unverified under the default
  `confirmed_only` policy. A CONFIRMED finding at or above the floor still reads INCONCLUSIVE, an
  OFF gate is still preserved, and the `coverage_note` clause now says `gate-eligible` instead of
  `active`.
- **dependency-check locates a finding at the build manifest, not the jar (#2225, #1768,
  ARC-1020240040).** The scanner analyses ARTIFACTS, so `location.file` was
  `angus-activation-2.0.1.jar` -- a name that exists nowhere in the reviewed repository, and the
  delta/`--pr` gate, the tool-verify advisor's read grant, grading's group attribution and every
  exclude glob all resolve that against the repo root. Owner ruling: MANIFEST PROXY. The location is
  now the build manifest the scan audited, resolved `pom.xml` -> `build.gradle` ->
  `build.gradle.kts` (`BUILD_MANIFESTS`, the same tuple `is_applicable` selects on) through the
  two routes and the last resort `tools/pip_audit.py` already uses -- the manifest `invoke`
  recorded, else the first one under the root `ingest_tools` names around its parse, else
  `DEFAULT_MANIFEST` ("pom.xml") for a caller holding bytes and no tree. The jar still names the
  vulnerable artifact in `title`, `impact` and `tool_evidence.package_name`; a dependency's
  `includedBy` references are surfaced as `tool_evidence.included_by`, which is EVIDENCE ONLY and is
  never used as a location whatever the tool emits in it -- inert (`inert_text`, like every other
  target-authored string) and bounded to 16 entries with a marked cut, and described in
  `report-schema.json`. Two vulnerable artifacts that share one advisory used to collapse to ONE
  finding once they arrived at the same manifest locus, and BOTH stages that collapse tool findings
  now carry the artifact: `tool_evidence.package_name` joins the aggregate key in
  `synth/findings.aggregate_tool_findings` (which ran first and merged the pair into one
  `occurrences: 2` finding) and splits the rule bucket in `synth/corroborate.dedupe`. Findings
  naming no artifact keep their single bucket at both stages -- every SARIF-path and agent finding.
  `line_start` stays 1 and no argv byte, cwd or `-w` changed, so no real-image round is owed. The
  `PATH_DEBT` register in `tests/tools/test_normalization_contract.py` is empty again: the entry and
  the self-liquidating expiry test that owed it are gone, its meta-tests hold on the empty register.
- **The virtualenv scope leaves `run_tools.py` (#1762, #2306, ARC-2609514778; part 4).** Finding the
  virtualenvs under the target (`pyvenv.cfg` plus the SHAPE of an environment, depth-bounded and
  confined), deciding which of them a scanner's exclusion knob may be handed (the security mode, the
  name allowlist) and rendering that onto each tool's argv move to `skill/scripts/venv_scope.py`
  whole; the rows it produces are still published by `tools_manifest.write_manifest`, and
  `ingest_tools` imports its `has_venv_shape` and `VENV_MARKER` so the scan side and the ingest side
  cannot drift. `run_tools.py` goes from 1136 to 838 lines and the new module is 376, under the
  700-line ceiling; the pin STAYS in `tests/test_flat_module_ceiling.py`, lowered to 838, holding
  docker detection, language detection, selection, the argv and the CLI. No argv byte, no manifest
  row and no message changed -- `tests/test_venv_scope.py` compares the walk, both partitions and
  twenty-four argv shapes (every tool with a repeatable knob, bandit's comma-joined value, a tool
  with none; zero, one and two directories; `target` set and unset) against a golden captured before
  the move, and the patch-rule guard derives all four modules' names from their own ASTs.
- **Malformed OSV and Roslyn records disclose partial coverage (#2105).** Usable sibling
  findings remain available to reports and the security gate. Bounded diagnostics and coverage
  facts distinguish malformed records, including those without an identifiable source file,
  from valid empty results. Invalid top-level capture containers fail ingestion.
- **Separate verdict resolution stages (#2318, #1826).** Matching, evidence and gate partitions
  retain fingerprint identity, delta scope, accounting and suppressed-finding policy.
- **Separate reconciliation decisions (#2317, #1826).** Indexing, recurring matches and close
  checks retain coverage guards, reason text, collision disclosure and output ordering.
- **Share staged report publication (#2316, #1820).** Clean partial staging writes before
  propagating failures; publish report siblings before the main report.
- **A HIGH a verbatim extraction MOVES is pre-existing (moved), not new (#2309).** The pre-merge
  gate's delta pass keys on the path, so a refactor that relocated a `docker kill` call reddened the
  required `scan` check on a diff that changed no behaviour (#2305). After the exact pass, a head
  finding still counted new pairs with ONE unmatched base finding of the same tool, rule and message
  — one the base carried one more copy of than the head has here — and prints under its own
  `pre-existing (moved: …)` heading. One orphan excuses one occurrence: a second copy, or any
  occurrence the base has no orphan left for, is still new and still gates, and the pairing never
  crosses the suppression (a vendored orphan cannot excuse a first-party finding). What it
  establishes is a COUNT, not a verified move; `DEVELOPMENT.md` says what that leaves invisible. The
  strict route's verdict line is byte-identical.
- **roslyn-secguard cites the vendor's CWE for all 31 DotnetariumSCS rules (#1795).** SCS0026 is
  CWE-90 (LDAP injection), not CWE-79 (cross-site scripting, which is SCS0029); 23 of the 31
  rules shipped uncited, and SCS0041 never existed. A test now pins the table's version to the
  Dockerfile's `ARG DOTNETARIUM_SCS_VERSION` pin.
- **Per-repo configuration moved to a root `panopticon.yml` (#1681).** BREAKING for an existing
  tree: the committed matrix lives at `<repo>/panopticon.yml` (or the read-only alias
  `.panopticon.yml`) under `version: 1` with `groups:`, `exclude_paths:` and `settings:` keys, and
  `.panopticon/` now holds run artifacts only. `.panopticon/groups.yml` is no longer read by any
  phase — alone it is an error naming the remedy, beside a root config it is disclosed and ignored —
  and `.panopticon/config.json` is no longer read either, its keys having become `settings:`.
  `python3 skill/scripts/driver.py migrate-config <repo>` writes the root file from the legacy one,
  preserving committed order, refusing if a root config already exists, and leaving the old file for
  you to delete.
- **The single-stage tools image is a decision, and its split is 5.3's (#1772, #2242).** Every
  toolchain installs into one stage, so one upstream break fails the whole build; the accepted cost
  is written down in `Dockerfile` and `DEVELOPMENT.md` now, with 5.3's brief (one stage per
  toolchain, still one published image).
- **Documentation corrections where a reader looks (#2238, #2239, #2240, #2241, #2242, #2243,
  #2244, #2245).** Comments, docstrings and guide prose the code had outgrown: the `nvd-cache.yml`
  workflow ordering claim, the packaging intent in `pyproject.toml`, `integrity._plan_hash`'s
  vanished twin, what `RunResult.denials` counts per host family, why the driver re-derives
  synthesize's verify queue, what else shares synthesize's exit `2`, the `dependencies` gating row,
  the eighth evidence status, and `synthesize.py`'s "stdlib-only" claim. Two of these are pinned:
  `readiness.GATING_ROWS` against the guide's gating sentence, and
  `evidence.EVIDENCE_STATUSES`/`GATE_ELIGIBLE_DEFAULT` against the evidence chapter.
- **Parity pins for the mirrored tables, the fixture corpus and the goldens (#2234, #2235, #2236,
  #2237).** Four LOW/MEDIUM findings, one shape: a definition kept in two places with nothing
  comparing them. `sarif_utils`' hand-mirrored fixture corpus is pinned against `discovery`'s,
  value for value and predicate against predicate, so the #434 tool/agentic parity is a test and
  not a comment (ARC-1496429894). The four parallel legacy-SARIF tables -- `LEGACY_SARIF_TOOLS`,
  `TOOL_CMD`, the registered `LegacySarifAdapter` rows and `sarif_utils.PREFIX` -- are asserted
  EQUAL, as are the tool registry and the recommendable set, which closes the directions nobody
  had pinned (ARC-3428598333, ARC-1125964489). `file_issues` derives its two label tables from
  `evidence.SEV_ORDER`/`EVIDENCE_STATUSES` instead of hand-copying them, and now RAISES on an
  unknown severity or evidence status: a ninth status used to be filed as `evidence:unverified`,
  a label asserting the opposite of what happened (ARC-1576523829). `x0x_report` and
  `strain_report` share one gap predicate and one roster clamp (`ocrdb.is_fallback_code`,
  `ocrdb.clamp_domain`), so `is_fallback` is now CASE-INSENSITIVE and whitespace-stripped, and
  strain's published `domain` can no longer leave the roster enum that its own schema declares
  (ARC-101960059). A `domain` claim that is not a roster domain is still clamped to `ZZZ` and
  disclosed, never reinterpreted as the domain before its first hyphen -- `clamp_domain` validates
  a domain and `roster_domain` is the wrapper for a caller holding a code. `cross_domain` is
  decided on the RAW claims (`ocrdb.domain_claim`), not the clamped ones: two codes claiming two
  different off-roster domains are cross-domain strain, and comparing clamped values would publish
  "same domain". And `tests/test_goldens_provenance.py` refuses any file under `tests/goldens/`
  that names `/mnt/panopticon` or a `.worktrees/` path segment -- no per-file exemption; the
  directory's README was reworded so it no longer needs one -- with today's three offending goldens
  (`bandit.raw`, `gitleaks.raw`, `trivy.raw`) in a shrink-only `PENDING` set that empties when
  #2313 re-captures them against a synthetic corpus (ARC-168995033).
- **The workflow guard sees through setsid, ionice, taskset, flock, chrt and unbuffer (#1795).**
  Each was read as the command itself, so `setsid curl … | sh` and `curl … | chrt 10 sh` passed
  clean. `scripts/shell_wrappers.py`, which now holds the reader's wrapper table, reads each by
  its own grammar and reports what it cannot settle, such as a `taskset -p` pid that may be 0.
  Behind `xargs`, which appends words, a wrapper that runs nothing as written is reported too.
  A download run as a wrapper, as in `curl -o flock …; ./flock 9`, counts as running it.
  A `$` word behind a wrapper is reported even if it ends in a wrapper's name (`sudo "$PWD/env"`).
- **Separate Codex event parsing and usage accounting (#2299, #1826).** Completed turns,
  messages and final results keep recovery ordering, partial usage and host-error precedence.
- **Separate confined read-tool operations (#2298, #1826).** Read, list and search handlers
  retain the common argument/refusal boundary, grant checks and bounded result disclosures.
- **Reuse the published report schema location in tests (#2297, #1821).** Split-report,
  parity and verdict-binding checks use the validator's reference directory and schema name.
- **Derive the health explanation from grading weights (#2296, #1821).** The terminal
  summary reads the canonical severity weights in display order, preserving its current wording.
- **The workflow guard names the step it cannot read, and refuses a heredoc delimiter bash
  must parse (#1793).** A `shell_lex.Unreadable` escaped `main` as a traceback that named no
  step and hid every other step's defect (#2252); it is now that step's defect. A delimiter
  bash parses to spell (`<<$(...)`) was read as code, so a quote left open in its body hid the
  payload after the terminator (#2224); the reader now refuses it, naming the word.
  A `\`-newline before the word no longer reads as an empty delimiter, which hid the payload.
  A `<<`, `<<-` or `<<<` split by a `\`-newline reads as the one operator bash makes (#2291).
  The closing count says "N defect(s)" where it said "N unverified fetch-and-exec step(s)".
- **SpotBugs findings cite the CWE SpotBugs or FindSecBugs assigns to the pattern (#1795;
  COD-1501398192).** `_SPOTBUGS_CWE` was a hand-written table of seven bug patterns; one of
  them, HARDCODED_KEY, named a pattern neither vendor has ever emitted, so a suppressed
  hard-coded password never reached policy C's gate. The table is now the union of core
  SpotBugs 4.8.6's and the FindSecBugs 1.13.0 plugin's own `findbugs.xml` mappings -- 145
  patterns across both vendors; what neither maps stays uncited, on purpose.
- **Keep score-gate imports from changing the search path (#2279, #1823).** Package and flat
  imports retain evidence module identity without modifying `sys.path`. Direct file execution
  remains supported, and the bootstrap allowance is removed from the import guard.
- **Reuse the coverage string-list filter (#2278, #1822).** Coverage delegates list filtering
  to the schema helper while still accepting a lone string. Manifest inputs remain list-only.
- **Share bounded manifest name validation (#2277, #1820).** Tool repairers share object,
  row-count and name checks. Overlong tool identities are still dropped; suppression names are
  still cut and colliding counts summed, with the same warnings and value checks.
- **Use current tool-policy test fixtures (#2276, #1820).** One driver-plan fixture and case
  table cover enforced, advisory, mixed and unknown modes, retaining the report metadata check.
- **The scanner-owned config leaves `run_tools.py` (#1762, ARC-2609514778; part 1 of 3).**
  The staged `bandit.ini`/`.trivyignore`, the suppression posture, the ignore overlays and
  two of the four ledgers the manifest reads back move to `skill/scripts/scanner_config.py`
  whole: `run_tools.py` goes from 2215 to 1774 lines and the new module is 518, under the
  700-line ceiling. No argv, flag, path or message changed — `tests/test_scanner_config.py`
  pins the docker argv of both staged tools, in both security modes, with and without the
  target's own `.bandit`, against a golden captured before the move. `ToolAdapters` gains
  an `Image` layer so the matrix can claim the new files without passing the 48-file cap.
- **The capture path leaves `run_tools.py` (#1762, ARC-2609514778, ARC-3243338950; part 2 of 3).**
  One container run supervised, bounded, classified, redacted and persisted — `_capture_run` through
  `_atomic_write`: the `threading.Timer` watchdog with the `--cidfile` kill that stops the container
  and not just the CLI client, the concurrent stderr drain, the stdout spool under
  `MAX_TOOL_OUTPUT_BYTES` with its truncation marker, the exit-code classification (timeout,
  non-`(0, 1)`, empty-output fail-closed), the semgrep stderr annotator and the one redaction choke
  point — moves to `skill/scripts/tool_capture.py` whole. `_stream_and_write` moved entire rather
  than being split: the watchdog and the kill path are bound by the cidfile contract.
  `run_tools.py` goes from 1774 to 1322 lines and the new module is 524, under the 700-line
  ceiling. No argv, flag, path, byte, message or file format changed — `tests/test_tool_capture.py`
  compares the bytes written, the rows returned and the lines printed for fifteen capture shapes
  against a golden captured before the move, and the patch-rule guard now derives BOTH modules'
  names, and the `run_tools` aliases each test file really binds, instead of a fixed list.
- **The tools manifest leaves `run_tools.py` (#1762, ARC-2609514778; part 3 of 3).**
  `tools-manifest.json`'s schema -- selected/produced/missing, the `excluded_dirs` rows, the run id
  and scope, the eslint `file_coverage` read and the four posture ledgers it reads back -- moves to
  `skill/scripts/tools_manifest.py` whole, and the two ledgers whose only reader is the writer (the
  network posture and the gitleaks ignore-file posture) move with it; `run_tools` binds them back,
  and still clears and fills both where the argv is built. `run_tools.py` goes from 1322 to 1136
  lines and the new module is 265, under the 700-line ceiling. The pin STAYS in
  `tests/test_flat_module_ceiling.py`, lowered to 1136: all three extractions have now landed and
  the module is still over the ceiling, holding detection, virtualenv partitioning, selection, the
  docker argv and the CLI. No manifest key, value, order or byte changed, no argv and no message --
  `tests/test_tools_manifest.py` compares the exact bytes of seven manifests (both security modes,
  `run_id` set and unset, the eslint coverage read, an adapter refused its egress, and the
  docker-absent shape) against a golden captured before the move, and the patch-rule guard derives
  all three modules' names from their own ASTs.
- **Discovery surfaces the dot-paths the shipped catalogs and the SEC floor claim, and both
  discovery paths apply one policy (#1784, #1771; ARC-124841687, ARC-1940929242).** The policy was
  `ALLOWED_DOTDIR_SUBTREES = (".github/workflows",)` plus a blanket skip of every other root
  dot-path, so 73 of the 74 dot-leading globs `skill/data/commons_catalog.yml` claims --
  `.circleci/**`, `.buildkite/**`, `.github/actions/**`, `.github/*.yml`, `.env*`, `.npmrc`,
  `.eslintrc`, `.husky/**`, `.mvn/**`, `.goreleaser.yml`, `.panopticon.yml` and the rest -- named
  files no group could ever receive, and so did the deterministic SEC floor's own `.circleci`,
  `.buildkite/`, `.github/actions/`, `.travis.yml`, `.drone.yml`, `.pre-commit-config.yaml`,
  `.devcontainer/`, `.env`, `.npmrc`, `.netrc`, `.pgpass` and `.htaccess` hints. A file discovery
  never returns is never `Ungrouped` either, so nothing reported the gap: #1508 (top-level
  `.github/*.yml`) and #1838 (the CI and secret-file floor) both rest on claims that could not
  fire. Owner ruling 2026-09-27, allowlist widen in 5.2 (pruning the claims was rejected): one
  policy in `skill/scripts/dot_paths.py` naming exactly the root dot-directories and dot-files
  those two enumerations spell out, and nothing else -- `.git`, `.venv`, `.tox`, the tool caches,
  `.panopticon/` and any unclaimed dot-path stay pruned, as does a dot-directory nested below the
  root. Both paths now ask that one rule on the same segment: the git-listing filter tested each
  ancestor DIRECTORY while the walk tested the whole FILE path, so every file directly under
  `.github/` was reviewable surface on a git target and invisible on a non-git one -- against two
  docstrings that said both methods shared one policy. The durable guard derives its samples from
  the shipped catalog and the floor hints themselves and asserts both paths keep each one, so a
  claim discovery cannot surface fails in the PR that adds it. `_git_listed_files` also swallowed a
  bare `Exception` into `None`, and the caller then walked -- which stops honouring the target's
  `.gitignore`, the surface policy #500 exists for; "not a git worktree" and "git failed on a
  worktree" are now told apart, the failure is named on stderr and published as the discovery
  block's `git_failure`, and the scan still runs. **Discovered file sets grow on every target**:
  CI, config and secret-bearing files now reach a group, so group and cell counts move -- land this
  before a run, not during one.
- **Share synthesis test isolation (#2204, #1822, #1823).** Synthesis tests reuse the cwd
  guard and one autouse isolation fixture at the same package and module scopes. Report tests
  import mocks explicitly, preserving assertions and removing reliance on prior test imports.
- **Share OCRDb report record helpers (#2203, #1822).** Gap and strain reports use one
  occurrence builder and the catalog's raw domain-prefix helper. Missing-file handling, optional
  strain run IDs, each caller's domain policy and flat imports retain their existing behavior.
- **Derive SARIF levels from the adapter severity map (#2202, #1821).** SARIF retains its
  four allowed level names while sharing their grades with tool normalization. Missing and
  unknown levels, metadata precedence and secret grading keep their existing behavior.
- **Share token usage vocabulary (#2201, #1821).** The dispatch ledger imports usage fields
  and phases from the usage collector, keeping totals, checkpoint mapping, model attribution
  and corrupt-row accounting unchanged.
- **A refused `CODEX_HOME` is the remedy readiness and the setup acknowledgment show (#1803;
  COD-1638371699).** `host_disclosure.remedy` named `--emit-host-agents codex`, and
  `setup_ack._remedy_clause` named it or `driver loop --setup --host codex --mode headless`,
  even though the row's own `registration_refusal` meant that exact command would refuse with
  the same message one step later. A refused `CODEX_HOME` reaches both surfaces as UNKNOWN,
  never as REFUTED, so the acknowledgment yields to the refusal on every branch; both read it
  off `hosts.HostSpec`, and `host_disclosure.lines` prints it once rather than once per
  capability line. Every other host, and codex with no refusal, is unchanged.
- **A SIGTERM the driver did not arm ends the Kimi runner's children before the home strip
  (#1805).** The stripper's SIG_DFL/C-installed branch restored the default disposition and
  re-raised the signal without ending the runner's registered children first, so a process whose
  SIGTERM was never wired to the driver's own handler could die and leave them running against a
  home whose guard hooks had just been stripped. It now calls `terminate_children` -- the same
  bounded termination the interrupt path uses -- before the strip; the chained-predecessor branch
  is unchanged.
- **The workflow guard reads comments, continuations and heredocs the way bash does (#1793;
  COD-3418139920, COD-3636110933).** `shell_reader.statements()` settled all three in passes
  that ran before any quote tracking, so a `#` line inside a multi-line string, a `<<WORD`
  inside quotes, in a comment or at the tail of a `<<<`, and a backslash ending a comment or a
  quoted heredoc line each hid a statement bash runs, and the guard reported the step clean.
  `scripts/shell_lex.py` now reads them in one quote-aware forward pass: heredocs queue until
  the newline, a body ends at the line bash compares, and a delimiter bash must parse to spell
  (`<<$(...)`) stays text. A command's `((` is arithmetic or two subshells, whose heredocs are
  real, by the character after its first group, as bash decides it; nesting that would take
  over eight re-readings of the script to decide raises `shell_lex.Unreadable` rather than
  guess. An `a[...]` subscript, where `<<` is a shift, opens only where bash reads an
  assignment -- across lines, and inside `a=(...)` -- so among a command's arguments
  (`echo a[1<<X]`) `<<` is a heredoc. The scanners after the lexer now agree on `\"`
  inside "...", `$'...'` and an apostrophe inside "...": misread, each hid what followed it.
  Every heredoc on a line is read and filed under its descriptor, so the guard reads the
  script `bash -s <<'A' 3<<'B'` runs (#2128).
  A heredoc opened inside a `$(...)`, `<(...)` or `>(...)` that closes before the newline its
  body would follow raises `shell_lex.Unreadable` too: bash 5.2 takes that body from the lines
  below and runs what follows its terminator, which the guard does not model. Inside `$((...))`
  a `$(...)` is read as the commands bash runs there.
- **A Ctrl-C during a fresh run's first phase ends with the `interrupted:` status (#1805).**
  `orchestrate.loop` called `_first_run`, and the resume seam's `_run`, before its own `try`, so
  a Ctrl-C there escaped as a traceback and `_finish` never ran. Both calls now live inside the
  same `try`, so the loop's existing handlers cover them; nothing before `_first_run` changed.
- **One owner reads the committed config; errors refuse and disclosures print on both paths (#2229,
  #2189; ARC-1814846877, epic #1761).** Five readers each normalized the legacy `groups:` list form
  themselves -- `groups_schema.parse_groups`, `discovery.load_catalog`, `_committed_matrix`,
  `_declares_groups` (a DIFFERENT predicate: does any entry carry a name?) and
  `setup_flow.migrate_config` -- three re-implemented the leaf-vs-parent rule, and the two
  `_committed_exclude_paths` copies each printed the disclosure channel the other dropped, with
  docstrings citing each other wrongly. `groups_schema` owns all of it now
  (`normalize_groups_mapping`, `is_leaf_body`, `committed_bodies`) and every reader calls it.
  Per the owner ruling (2026-09-27) a document with `doc.errors` -- unreadable, no `version: 1`, a
  legacy-only tree -- RAISES on every reader instead of reading as "nothing committed" on some of
  them, and every reader prints `doc.disclosures`, so a refused symlink at the config path can no
  longer be visible on the setup path and silent on the run path. `_committed_matrix` is
  `_matrix_catalog` un-flattened rather than a second pass over the authored bodies, which is #2189:
  a scalar `match: src/**` used to become six one-character globs, a name the schema had just
  rejected came back anyway, and a non-mapping `groups:` value, a `match: [1]` or a `tests: [[a]]`
  crashed `driver setup` with an AttributeError and no JSON status. **Behaviour change:** a setup
  run over a config the schema rejects now refuses with the named error and writes no draft
  (`config_refusal`), where it used to merge against the authored bodies exactly as written --
  char-split globs, rejected names and all -- and tell the operator to move the result over their
  own file; a `driver run` still degrades per entry, one bad group at a time. `panels:`/`exclude:`
  come back from the validated domain sets, so a draft -- and `migrate-config`'s own output --
  renders them sorted rather than in authored order.
- **Every integrity failure that sinks certification is named on the terminal summary (#1761;
  ARC-3284703909).** The rule lived in three places with three memberships: `synth/integrity`
  published ~20 `meta.integrity` keys, `tool_axis.reconcile` re-spelled fourteen of them in a
  hand-written `or` chain, and `render_summary` named four — one of which deliberately does not
  gate. So ten of the fourteen sinking keys had no summary line of their own: nine were named
  nowhere on it, and one (`delta_scope_suppressed_git_drivers`) only inside `coverage_note`. The
  reasons went to stderr and the summary said the bare word `incomplete` — the hole #1644 closed
  for `tools_manifest_invalid` alone. The ten: `content_mismatched_files` (the #493 R4 tamper
  check — bytes that no longer match the fan-out snapshot), `content_snapshot_missing`,
  `content_snapshot_unreadable`, `malformed_findings_files`, `empty_dispatch_plans`,
  `invalid_dispatch_plans`, `invalid_verify_queue`, `dispatch_plan_missing`,
  `dispatch_plan_mismatched` and `delta_scope_suppressed_git_drivers`. One `INTEGRITY_KEYS` table
  in `synth/integrity` owns both facts: whether a truthy value sinks `integrity_ok`, and the
  operator sentence the summary prints for it. `reconcile` reads it as a comprehension,
  `render_summary` as one loop, so a key renders on exactly the truthiness that sinks the gate and
  the summary cannot drift from it again; a certification failure now outranks the non-gating
  cross-domain note, and the report schema's own property list is pinned to the table. The gate
  itself is unchanged — the sinking set is pinned key-by-key against the chain it replaced.
  `report.json` always carried the whole section; the HTML report is #2265.
- **spotbugs and pip-audit emit a repo-relative `location.file`, and the contract says so (#1768,
  #2188; ARC-284455831, ARC-2852754506).** SpotBugs nests a `SourceLine` inside the enclosing
  `<Class>` and another inside each `<Method>` before emitting the bug's own as a DIRECT child, so
  the `.//SourceLine` the adapter read was always the class's: on the pinned golden all three
  findings landed on line 11 of a class spanning 11-75 instead of 65, 69 and 66. It reads the bug's
  own now, falls back to the class's span only when the bug has none, and never a `<Method>`'s — a
  `role="METHOD_CALLED"` one names the CALLEE's file, a JDK source in no repository. The
  `sourcepath` beside it is relative to the SOURCE root (`org/dummy/App.java`), never the repo, so
  on a Maven or Gradle layout it matched no diff hunk and no read grant while the adapter's own
  comment claimed it stayed matchable; it is resolved against the target root by probing the
  conventional Maven/Gradle source roots — `src/main/java`, `src/test/java`, `src/main/kotlin`,
  `src/test/kotlin`, `src`, then the root itself — refusing an absolute or `..`
  sourcepath outright and refusing to follow a symlink out of the tree
  (`claim_scope.confined_to_root`, not a fourth copy of it). When nothing resolves the package path
  is kept and the finding says why in `tool_evidence.path_resolution`, so an unplaceable location
  has a stated cause. The `SourceLine start` that names the bug's line is read tolerantly with it:
  the report schema gives `location.line_start` `minimum: 1`, and SpotBugs' own unknown-line
  sentinel is `-1`, so one bug at an unknown line used to make a whole real Java report
  schema-invalid — absent, `-1`, `0` and an unparseable value now all clamp to 1, the way an
  unparseable rank already falls to MEDIUM rather than raising out of `parse` (which ingest reads as
  "unparseable" and loses the whole document). pip-audit stored the ABSOLUTE host path of the
  manifest it audited in its
  ContextVar and `_located_at` returns what it holds — unreachable on the production path, where
  invoke and parse run in different processes, and a scanner-host layout leak for any caller that
  shares one; it records the repo-relative path now, which is npm-audit's shape already. The
  normalization contract asserts a normalized relative `location.file` for EVERY adapter, with
  dependency-check's jar basename recorded as a disclosed debt naming #2225 — a debt, not an
  allowlist: the shape rule still holds it, and a self-liquidating test FAILS, saying to drop the
  entry, the day that adapter stops emitting a bare jar name.
- **No module is loaded twice, and the `sys.path` bootstrap gets a ceiling (#1766; ARC-188610019,
  ARC-2452079063, ARC-3214704952, ARC-11100703).** A driver-shaped process built two module
  objects from one file for NINE modules — `config_schema`, `coverage_model`, `diff_map`,
  `discovery`, `grouping_engine`, `groups_schema`, `model_resolver`, `plan_contract` and
  `repo_config` — each copy with its own module state and its own patch targets, so
  `dispatch.registration_model` ran on a `model_resolver` whose profile cache
  `mock.patch.object(scripts.model_resolver, …)` could not reach. `dispatch.py`,
  `setup_flow.py` and `grouping_engine.py` now import those siblings from the package, which
  retires four of the nine; the five that remain are the flat-import mode's own
  (`discovery.py` and `setup_proposal.py` must still import with only `skill/scripts` on the
  path) and are named, with their owner, in the new guard. `setup_flow.py`'s two CALL-time
  `import dispatch` statements went with them: each minted a second `dispatch`, with its own
  cached template loader, the first time a setup path ran. `synth/report.py`'s unreachable
  `except ModuleNotFoundError: from _version import __version__` arm is gone.
  `tests/test_module_identity.py` pins all four halves: the import-time census; a SHRINK-ONLY
  per-module ceiling on the `sys.path` write sites under `skill/scripts/` and `scripts/`, so a
  third insert inside an already-permitted module fails too, with each site reported against the
  root it adds (the flat root mints a second name; the `skill/` root is what grants the package
  one); the two `scripts` portions being name-disjoint; and no import fallback in a package
  module, keyed on a handler that imports and accepting `ImportError` alongside
  `ModuleNotFoundError`. A site that GOES AWAY fails a separate staleness test, not the ceiling —
  removing a bootstrap is the guard working. `tests/test_phases_child.py` pins the child
  PYTHONPATH contract by what a child can import rather than by the list of roots. Consolidation,
  including the call-time class the census cannot see, continues in #1516.
- **An interrupted or terminated driver ends its phase child and its runner children (#1805;
  COD-869076756).** A phase child (discovery, tools, synthesize) leads its own session, so the
  terminal's Ctrl-C never reached it, and `_run_child` ended its group only on a timeout: an
  interrupt waited out the 5 s reader join, then left the child running and writing into the run
  folder. A SIGTERM (a supervisor's stop, a CI cancel) killed the driver outright and left the
  phase child and every registered runner child running. `_run_child` now ends the group on any
  exception while its readers start or while it waits, and by the owner's ruling a SIGTERM takes
  the Ctrl-C path: the CLI runs `main` under `procgroup.sigterm_as_interrupt`, which raises it as
  the same interrupt and absorbs every later one until `main` returns; a SIGTERM that nothing
  handles prints `driver: stopped by SIGTERM` and exits 143 on every supported Python. The Kimi
  runner's SIGTERM secret-stripper now lets that interrupt run first and leaves the strip to
  `teardown`, after the children its `config.toml` guards are gone; it still strips before a
  default-disposition SIGTERM ends the process, and at an ignored one it no longer strips a run
  that carries on with entries still in flight (`teardown` or `atexit` strips it later).
- **A refused ledger recovery names the issue it could not read (#1805; COD-273223337).**
  Recovering the filed-issues ledger from GitHub refused the whole batch, anonymously, when a
  quoted marker block in one issue's own text tripped the check; `refusing:` now prefixes that
  issue's URL, and the exactly-once marker, source-report and location rules stay unchanged.
- **An empty `CODEX_HOME` means `~/.codex`; a relative one is refused (#1803; COD-1638371699).**
  `hosts.py` fell back to `~/.codex` only when `CODEX_HOME` was unset, so an empty value made the
  Codex registration directory `agents` and a relative one stayed relative, and every Codex consumer
  resolved it against the working directory -- in the documented flow, the reviewed tree. Under an
  empty value, a target shipping `agents/panopticon-*.toml` passed the runner's up-front check and
  supplied every role's `developer_instructions`; the codex probes inspected those shells, readiness
  called them registered, and `--emit-host-agents codex` wrote `agents/` into the working directory.
  Owner ruling 2026-09-27: empty means unset, and a relative value is refused with "CODEX_HOME must
  be an absolute path (it is 'rel/home'); unset it to use ~/.codex" -- by the runner and its shell
  loader, both codex probes, emission (exit 1, nothing written) and the readiness row. An explicit
  directory still wins, and importing `hosts` never raises.
- **One parser for the `findings-<group>-<domain>` cell identity (#1765, ARC-3899903550).** Four
  modules read that name independently and disagreed at the edges: `findings_contract.cell_of` did
  not validate the domain, `synth/coverage_io.present_cells` and
  `synth/integrity._expected_from_filename` did, and `synth/findings.GROUP_RE` also accepted the
  4.x panel names and their retired `-panel_review` / `-lens_sweep-<lens>` suffixes. On an
  off-roster or mistyped domain -- `findings-App-XYZ.json` -- ingest stamped no `_group`, the
  mislabel guard said "nothing wrong", the floor audit could not see the cell, and the defect
  diagnostic claimed a cell for it anyway: every branch failed toward invisible, in four different
  directions. `cell_of` now validates the trailing token against `groups_schema.DOMAINS` and owns
  the parse; the other three call it, and so does `synth/plan.out_of_scope_findings`. The 4.x
  alternation is DROPPED rather than moved into it: the roles retired in #1441, `plan_contract`
  pins every reviewer `out_file` to `findings-<group>-<domain>.json`, and nothing in the 5.x
  pipeline can produce the old spelling. A file whose trailing token is no domain code now names no
  cell: one whose PAYLOAD was rejected is still named without a cell
  (`malformed_findings_files`), and one that parses cleanly is surfaced by
  `unexpected_findings_files` wherever a dispatch plan exists.
- **Setup's flat seed drops the group names a run would refuse (#1788; COD-2612640453).**
  The vocabulary-absent fallback kept every name `parse_groups` returned, even one it only flags
  as an error: a case twin, a chunk twin, or the reserved `Ungrouped` sink. `groups_schema` now
  exposes `colliding_ids`, and the seed drops those names too.
- **`defang` neutralises issue references and URLs in every form GitHub links (#1793;
  COD-3436467706).** `GH-N` links in any letter case beside `/`, `-` or `.`, and `#N`
  shares its "before" boundary: no ASCII letter, digit or underscore immediately
  precedes either, and no word character follows `GH-N`'s number. `http(s)://` links
  unless an ASCII letter (not a digit or underscore) sits right before the scheme. Case
  insensitivity no longer folds those ASCII checks, and the `GH-N` substitution keeps the
  matched text's own letters, as the `http(s)://` one already did.
- **The Kimi probes report a hung doctor, a failing home writer and a malformed config (#1788;
  COD-2149752625).** Three posture probes on `--host kimi` let an exception escape where their
  siblings already turn it into a reported state: `_kimi_home_arms_and_validates` caught only
  `OSError` around `kimi doctor`, so a doctor that outlives its timeout or writes output that
  does not decode escaped as a traceback; `_kimi_hooks_are_armed` caught only
  `(OSError, RuntimeError)` around the per-run home writer, so a `ValueError` or `TypeError` from
  it escaped too; and `probe_kimi_model_alias` let a malformed or unreadable operator
  `config.toml` escape the same way. All three now report instead of raising, and the writer's
  exception tuple is defined once (`kimi_snapshot._HOME_WRITER_EXCEPTIONS`) so the two probes
  that drive it cannot drift apart again.
- **A sentence-final file name reaches the backup's evidence closure (#1793; COD-148287761).**
  `evidence_scope._PATH_RE` vetoed a sentence-final `.` like any other path character, so a claim
  naming a file only at a sentence's end never reached the closure. A `.` now ends a name unless
  another path character follows, so `grading.py.bak` and `notafile.python` still yield nothing.
- **The category-to-CWE table holds only overrides the catalog can deliver (#1795;
  COD-4238512708).** `config`, `logging` and `headers` named CWE ids `cwe-catalog.json` never
  carried, so those three entries never derived a citation and dropping them changes no output.
  A new test now pins every remaining entry in `CATEGORY_CWE_OVERRIDES` to the catalog.
- **One owner for the persisted retry budgets (#1767, ARC-655791509).** Five phase modules
  hand-copied the same read-bump-write over a counter file under `.panopticon/` in the reviewed
  tree, and the #1809 round consolidated only the READ -- `runio._load_state_json` refuses a
  present-but-torn document -- so the arithmetic on top of it kept THREE answers to the same
  planted value. `coverage._bump_scout_attempts`, `discovery._bump_discovery_attempts` and
  `verify._bump_verify_attempts` raised a bare `ValueError` out of `int()`, a message an operator
  cannot act on where the read one line away would have named the file and `--reset`;
  `review._record_attempts` RESET the cell's tally to 1, refunding every attempt the run really
  spent, which is the one outcome #1809 says the ledger exists to prevent; and
  `persist._give_back_attempts` silently `continue`d, which made a planted value
  indistinguishable from a key nothing had ever charged. The new `phases/budget.py` owns the
  arithmetic -- `count` / `bump` / `bump_many` / `give_back` -- and answers all three the same
  way: a value that is not a non-negative `int` (`bool` excluded, since `isinstance(True, int)`
  is True) is UNREADABLE exactly like a torn document, and refuses with the same actionable
  shape, naming the file, the offending key and `--reset`. Never a reset, never a skip. Each
  caller keeps its own file name, key scheme and description, because those are the on-disk
  contract a RESUMED run reads back; reads still go through `runio._load_state_json` and writes
  through `runio._write_json`, so the symlink refusal at an artifact path is not re-implemented
  behind the new names. `review._cell_exhausted` was the sixth site and the quietest: an
  unreadable value read as "not exhausted" made a spent cell dispatchable again, silently.
- **`ci.yml` states its token posture instead of inheriting one (#1784, ARC-3955973987).**
  `tests/test_workflow_pins.py`'s `privilege_defect` asserts the posture the three `ci.yml` install
  exemptions are written against -- unprivileged trigger, read-only token -- but it read an ABSENT
  `permissions:` block as unprivileged, because a block that does not exist grants no `write` scope.
  So "the default read-only token" in those exemptions meant the repository's `GITHUB_TOKEN`
  setting: not in this tree, not reviewable in a PR, and one settings change away from a write token
  that would keep four unpinned installs exempt. A job with no `permissions:` of its own and no
  workflow-level block to inherit is now a defect naming that job; a block at either level satisfies
  it, which is how `codeql.yml`, `nvd-cache.yml`, `security.yml` and `docker-publish.yml` already
  stood. `ci.yml` and `docker-build-pr.yml`, the only two files that declared nothing, now carry a
  top-level `permissions: contents: read` -- neither pushes, logs in to a registry, nor publishes.
- **A zero-hunk active delta gate reads INCONCLUSIVE, not PASS (#2178; refs #1783).**
  #1783 disclosed the shape on stderr and left the policy open. A diff-hunks artifact that resolves
  a base but carries no diff ranges keeps the delta ACTIVE while matching nothing, so under the
  default `--gate-scope on-diff` the gate's source set is not a measured diff, and a change
  carrying active findings reported a green `PASS` on findings that were never gated.
  OWNER RULING 2026-09-27: refuse to certify. `summary.gate` now reads `INCONCLUSIVE` and
  `summary.coverage_note` names the zero-hunk map plus the remedy (regenerate the diff-hunks
  artifact; the driver's discovery phase writes it) -- or names the REJECTED payload instead, when
  that is why the map is empty, rather than sending the operator to compare a known-broken artifact
  against itself. Two carve-outs are part of the ruling: an empty legitimate change with NO active
  findings still passes, and falling back to the wider scope was REJECTED, because a benign empty
  `--changes` run would then go red on pre-existing findings it did not introduce. `ranges == 0` is
  the measure, not `files == 0`: a map that names a file and gives it no range scopes the gate by
  `diff_map.classify`'s two FAIL-OPEN arms, which is not a measured diff either.
  `delta.zero_hunk_gate_gap` is the one place that decides whether there is a gap, and `certify`'s
  new `delta_zero_hunks` reason joins `gate_relevant_gap` -- so a real FAIL and an armed-but-OFF
  gate are untouched, and `coverage_certified` is false either way. No new report key: the reason
  rides the existing certification note, placed after the unreadable-manifest note (which names a
  broken file) and before every other caveat, since an empty gate scope invalidates the gate
  wholesale.
- **One tested reader for the Dockerfile's dependency-check pins (#1774, ARC-261650949).**
  `docker-publish.yml`'s "Resolve NVD data image digest (content-pin the cache)" step and
  `nvd-cache.yml`'s "Read dependency-check version from the Dockerfile" step each re-derived
  `DEPENDENCY_CHECK_VERSION` -- and one of them `DEPENDENCY_CHECK_SHA256` -- with its own
  `grep | head -1 | cut -d= -f2` and its own inline shape check. Both now call `python3
  scripts/dockerfile_args.py read-arg <NAME>`. The shape checks MOVED there, they were not
  dropped: the module is a closed map of ARG name to anchored pattern, it refuses a name with
  no registered shape, and it exits 2 so `set -euo pipefail` still fails the step -- the
  control nvd-cache.yml described as "constrain to expected shapes so a tampered ARG can't
  inject downstream". The version shape is STRICTER than the grep it replaces, which also
  accepted `10.0.3.` and `1..2`, and a value carrying a second `=` is now refused rather than
  truncated to the part before it. `tests/test_dockerfile_args.py` covers the reader, both
  callers, and the committed Dockerfile's own two pins.
- **One owner decides which evidence statuses count as verified (#1774; ARC-3073755386).**
  `html_report` derived it twice, differently. `_render_header` counted an INCLUSION of two statuses
  (`tool_confirmed` + `advisor_confirmed`) while `_render_findings` split the tabs on an EXCLUSION
  of three (`tool_reported`, `needs_more_info`, `unverified`), so five of the ten possible inputs
  fell on one side of the word in the header and the other side in the tabs -- and the exclusion
  form failed OPEN: a status added to `evidence.EVIDENCE_STATUSES` later would have joined the main
  list silently. Both vocabularies are now closed sets in the new
  `skill/scripts/evidence_sections.py`, which partitions `EVIDENCE_STATUSES` and raises at import if
  it ever stops doing so, the way `score_gate.EVIDENCE_FACTOR` already did. They answer two
  different questions, so neither is the other's complement: `VERIFIED_STATUSES` is the header's
  WORD -- a second opinion agreed, which is why `backup_scope_limited` is not in it (#1638 P16) and
  keeps its own disclosed segment -- and `UNVERIFIED_STATUSES` is the report's SPLIT, what the
  collapsed "Unverified findings" section holds. `corroborated`, `rejected` and
  `backup_scope_limited` are the named remainder that stays in the main severity tabs; `rejected`
  cannot reach them anyway, because `synth/report.py` publishes `resolve_findings`'s `active` list
  as `findings` and the rejected half goes to `discarded_claims` and its own section. **Nothing
  moves for the eight known statuses**: both rules were run over each of them and agree, the
  header's count is the same sum of the same two keys, and
  `test_the_eight_known_statuses_do_not_move` pins that table. What changes is the tenth input -- a
  finding whose `evidence.status` is unknown or missing now lands in the "Unverified findings"
  section instead of the main list, disclosed rather than read as reviewed. The sets live in their
  own module rather than in `evidence.py` because that module and `html_report.py` are both pinned
  at their exact current size by the shrink-only ratchet in `tests/test_flat_module_ceiling.py`,
  whose stated remedy for a module that needs room is a new module; `html_report.py` came down two
  lines and its pin came down with it.
- **Give the issue-ledger default one owner (#1821).** Reconciliation now obtains its default
  ledger path from `file_issues.LEDGER`, matching the loader it already shares. Recovery writes
  and the plan CLI keep the same default, and explicit ledger paths behave as before.
- **Use one owner for runner and adapter vocabulary (#1821).** The loop, Codex preparation
  and session instructions share the runner's setup namespace. Brakeman applicability uses the
  same Rails markers as staging. The Semgrep smoke scan reads the production adapter command
  when invoked and substitutes only its fixture target, so adapter flag changes reach the smoke
  check automatically. Existing setup behavior, scanner arguments and security modes are retained.
- **Bound synthesis run metadata before JSON parsing (#1820, #1825).** A shared reader
  limits ordinary run artifacts to 16 MiB and keeps coverage records at their existing 1 MiB
  limit. It refuses final-component symlinks and nonregular files without waiting for a FIFO
  writer, and turns JSON recursion/memory failures into the caller's normal unreadable-input
  path. Strict metadata and tolerant agent-envelope parsing keep their existing formats.
  Callers retain their shape checks, fallback values and invalid-artifact disclosures; an
  unreadable manifest or verify queue cannot become an absent one. Parent-directory aliases
  such as macOS `/var` remain supported. This supplies the shared reader requested by #2081
  and #2082; changing the existing coverage-skip certification policy remains #2080.
- **Align implementation documentation with the current contracts (#1819).** Kimi preparation
  always creates a fresh home, including on resume; the recorded pointer is informational.
  Report grades use health when available and display n/a without reviewed lines to grade; the
  gate keeps its own policy. Repair documentation names the boundaries and distinguishes content
  bounds from byte limits at the caller. These changes affect comments and docstrings only.
- **`file_fixmes.parse` refuses a heading or a rule it cannot parse (#1765, ARC-4143722514).**
  `HEAD_RE` requires an em dash, so `## FIXME-3 - title` did not match it, and with a section open
  the line was appended to the PREVIOUS FIXME's body -- one issue silently lost, another silently
  doubled; a `---` inside a body closed the section and dropped the rest of it. Neither case said
  anything, and these sections become GitHub issues out of a hand-written doc, so input the parser
  could not read became wrong issues. A second regex, `HEAD_LIKE_RE` ("looks like a FIXME
  heading"), now makes the disagreement loud: a line it matches while `HEAD_RE` does not raises
  `ValueError` naming the line of the doc, its text, and the required `## FIXME-<n> — <title>`
  form. A rule while a section is open raises only when body text sits between it and the next
  heading-like line, which is what makes that rule INSIDE the body; a rule followed by blank lines
  and the next heading is a separator and closes the section, and the trailing rule that ends the
  list -- the documented behaviour -- still stops the parse there and leaves the 'Already fixed'
  commentary unfiled. `main` parses before it loads the ledger or reads the `gh` environment, so a
  refusal precedes every GitHub call (now pinned by a test), and no doc under `docs/` or
  `skill/docs/` mentions this script.
- **A whole-file finding no longer has to invent a line number (#1784; ARC-2002725967).**
  `skill/reference/findings-envelope-schema.json` required `location.line_start` on BOTH of its
  finding definitions (`legacyPanelFinding`, `domainRoleFinding`), while the published
  `report-schema.json` requires only `file` there and says in that `location`'s own description
  (#1522) that a whole-file finding -- a missing header, a bad config -- is legitimate and must
  not have a line number invented for it. The envelope is the stricter of the two AND the one
  that governs emission: `phases/persist.py`'s `ROLE_SCHEMAS` maps the `review-cell` role to it,
  `role_schema` hands it to the runner as the CLI's output schema, and
  `ENVELOPE_SHAPES`/`RETRY_PROMPT_BLOCK` re-prompt a refused reply. So on a host whose CLI
  enforces that schema (claude, codex) a legitimate whole-file finding was either refused or
  re-emitted with a fabricated line, in a pipeline whose premise is that evidence is not
  invented. Both `required` lists are now `["file"]`, and `line_start` keeps
  `{"type": "integer", "minimum": 1}` so an invented `0` -- or a string -- still fails. Nothing
  downstream needed changing: `synth/findings.py` already DROPS a `line_start` a finding does not
  carry rather than filling one in, and every other consumer reads it through `.get`. Two
  residuals are disclosed, not fixed, here (follow-up #2174): `synth/report.py` still WARNs
  `missing location.file/line_start` on the now-sanctioned whole-file finding until that check
  is split, and the envelope still requires `location` itself while the report schema does not,
  so a locus-free catalog-gap finding is still refused. `skill/agents/domain-panel.md` now tells
  the reviewer to omit `line_start`/`line_end` entirely (not `null`) for a whole-file finding
  rather than invent one, and the new `test_envelope_location_required_matches_report` pins each
  envelope `location` `required` set to the report schema's, extending #1602's parity guard
  (`tests/test_schema_parity.py`, report vs schema) to the emission envelope.
- **`collect_usage` counts the input it drops, and the summary line says so (#1782,
  ARC-2134807886).** Three drops were silent: `_iter_records` returned on an `OSError` (an
  unreadable transcript yielded nothing at all, and `collect`'s `if not n: continue` then did not
  even count it), it skipped a line `json.loads` rejected, and `_add` ignored a usage value that
  was not an `int` -- so `total` read as authoritative while being a floor, the one thing the
  module docstring promises against ("an absent number stays absent rather than becoming a
  fabricated zero"). `sources` already held the channel and the precedent:
  `subagent_transcripts_truncated` (#1576) is the number that keeps the rest of the document honest
  when the cap binds. Three counters join it, always present and 0 on a clean run.
  `unreadable_transcripts` counts the FILE once, controller or subagent, and deliberately does NOT
  fold into `subagent_transcripts`: that count has to keep re-summing to
  `subagent_transcripts_by_phase` and to the transcripts actually summed, and an unreadable file
  contributed no record to either. `undecodable_lines` counts each torn line, once per file rather
  than once per read -- `classify_transcript` re-reads a subagent transcript for its first prompt
  and is not given the accounting dict. `non_integer_usage_fields` counts each present-but-not-int
  value, a `bool` included: `bool` is an `int` subclass, so `"output_tokens": true` used to pass the
  isinstance check and add one fabricated token, and it now adds none. An ABSENT field is still not
  a drop. The counts surface in `sources`, and so in the report's `meta.cost.tokens.sources`.
  `main` also prints ONE stderr line naming all three when any is non-zero, before the document is
  written or dumped; a clean run prints nothing new. That line reaches a terminal on a DIRECT run
  of the script: synthesize captures the collector's stderr and reads only its exit code -- #1576's
  own FLOOR line is swallowed the same way -- so on the wired path `sources` is the half that
  reaches an operator (follow-up #2171). No schema change was needed: `meta.cost.tokens` is an
  unconstrained object in `report-schema.json` and `load_run_usage` surfaces the document verbatim.
- **A malformed or empty diff-hunks payload is disclosed, not swallowed (#1783; ARC-2340795244).**
  `synth/delta.py`'s loader is total by design -- an unreadable or non-object `diff-hunks.json`
  yields `{}`, a non-object `hunks` becomes `{}`, and every range that is not a two-integer pair is
  dropped -- and it said none of that anywhere. The consequence is asymmetric. A payload with no
  `base` degrades to a full-repo review, which is the WIDER gate; a payload WITH a base and an
  empty hunk map stays an ACTIVE delta that matches no finding at all, so every finding classifies
  off-diff, `--gate-scope on-diff` scopes the gate to that empty set, and a change with findings
  reports a green gate -- indistinguishable from a genuinely empty diff, over an artifact the
  driver hands synthesize on file existence alone, from a fixed path inside the reviewed tree's own
  `.panopticon/`. The loader now returns a `HunksLoad` beside its data (the old name delegates to
  it, so every caller is unchanged), and `from_args` prints in the #957 register: the rejection
  reason with the path, a ZERO HUNKS warning naming what that costs the gate and how to tell an
  empty change from a broken artifact, and a count of the ranges dropped. The warning distinguishes
  the two shapes zero ranges can take, because `diff_map.classify` fails OPEN for a lined finding
  in a file the map NAMES without a range. `meta.coverage.delta` carries the same four facts --
  `hunks_files`, `hunks_ranges`, `ranges_dropped`, `payload_malformed` -- whenever the payload
  resolved a `base`, with `files_changed` left as the artifact's own claim beside the map actually
  classified against; a payload rejected outright leaves the review non-delta and that block null,
  so there only stderr carries it. The gate's scoping RULE is untouched: this is disclosure, and
  what an empty on-diff gate should DO is a policy call.
- **`dispatch.js` refuses an entry marked enforced that names no registered shell (#1783,
  ARC-204863095).** The session-mode Workflow script validated each entry's `id`, `marker` and
  `prompt_file`, then branched on `e.enforced && e.agent` -- so an entry carrying `enforced: true`
  with a missing or empty `agent` fell through to the UNENFORCED branch in silence: no registered
  `panopticon-*` shell, no host-enforced tool grant, no log line, while the request on disk still
  recorded that entry's launch shape as enforced. The driver holds the same rule one level up
  (`loop_batch.refuse_misrouted` refuses a request whose enforced entry does not name the shell its
  output role and checkpoint expect), so the reachable path was a session hand-copying the request's
  entries into `args.entries` -- exactly the reduction the script's own header asks for. The
  validation loop now refuses such an entry in the register of `loop_batch.misroute_refusal`, and it
  refuses THERE rather than in the dispatch loop: an integrity refusal must not leave a batch half
  launched, so no `agent()` call is made for any entry in it. No production path emits such an entry
  (all five request builders set `agent` to the registered name exactly when the entry is enforced),
  so the refusal costs no real request. The pin that had recorded the old fall-through as behaviour
  now pins the refusal, beside an empty-`agent` case and a two-entry case proving the good entry
  ahead of the bad one never launched.
- **The Kimi guard hooks run the driver's own interpreter, and `prepare` refuses one that cannot
  start (#1777; ARC-1774133676).** Both PreToolUse hooks in the per-run `config.toml` named the bare
  word `python3`, and nothing resolved it: the CHILD looks that name up in its own PATH, and the
  launcher rewrites PATH -- `runners/children.py` sanitizes the startup environment and then sets it
  from `executable.resolve`, which drops every entry inside the review root. An operator whose
  `python3` came from the reviewed repo's own `.venv/bin` therefore armed two hooks with a name the
  child resolves differently, or not at all, and a Kimi hook that does not start fails OPEN: read
  and write confinement silently unarmed -- the exact residual the runner's own C3 comment named
  while checking only the guard SCRIPT. The interpreter is `sys.executable` now (this process,
  chosen by neither PATH nor the target -- the binding `read_guard_hook` and `codex_host` already
  use), armed as its `realpath` so a venv symlink resolves to the binary that actually runs and the
  reviewed tree's own `site-packages` never joins the guard's `sys.path`; an empty, relative or
  unrunnable one is REFUSED rather than swapped back for a bare name. One function asks that whole
  question and returns the path it validated, so what was checked
  is what the hooks are armed with; `KimiRunner.prepare` asks it, with the guard script's presence,
  before any child launches, and the two probes that build the same home report the refusal instead
  of ending posture establishment in a traceback. Pinned with PATH emptied, so no `python3` shim on
  the machine running the suite can stand in for the name the child could not resolve, and with the
  interpreter path's own quoting -- it is interpolated into a shell string too, and one under a
  directory with a space in it is ordinary. What remains is stated where it was: a hook can still
  die for a reason no pre-flight sees (script or interpreter replaced mid-run, an exec that fails
  under load, an adjudication past the hook's 30-second timeout), so the shells' tool allowlists
  stay the primary control.
- **The scrub funnel binds a deterministic repo root, and reconcile's comments go through it
  (#1777 ARC-1735086130, #1780 ARC-163067013).** `sanitize._detect_repo_root` fell back to
  `os.getcwd()` and nothing refused a degenerate root. Probed with an empty PATH at `/`, `scrub()`
  deleted every `/` in the text it was handed (the literal `str.replace`), `re.escape("")` left the
  second substitution an empty-match pattern, and `repo_relative` ate the leading slash. The mirror
  is worse: a filer run from another checkout gets a prefix that strips nothing, so the operator's
  absolute paths land in a public, permanent issue, which is the one thing that module exists to
  prevent. Both detection branches now go through one normaliser that REFUSES a filesystem root, a
  non-absolute root and a root that is not an existing directory, and returns a realpath'd prefix
  (realpath normalises an operator-supplied LOGICAL root to the physical form locations carry;
  measured here, `git rev-parse --show-toplevel` and `os.getcwd()` both report the physical path
  already, so it is a no-op on the two detection branches and defence should a git report a logical
  one). `scrub`/`repo_relative` take an explicit `root=` that REPLACES the detected root, normalised
  and refused alike but with its own remedy, since a caller who passed a root cannot act on "pass
  the root explicitly"; the cached detection stays the default, so no filer changes a call. That
  determinism is what the second half needs. The module header claimed `scrub()` is the one point
  every filer shares, but `reconcile_apply._comment_body` posted `action["comment"]` with only
  `neutralize`'s markdown pass -- no path stripping, no redaction -- while the `reason` it
  interpolates is built from report locations that `_source_records` proves can be absolute. The
  comment is now scrubbed BEFORE the `<!-- panopticon-reconcile:KEY -->` marker is appended, so the
  marker (keyed on the raw action, so no receipt is rebound) survives byte-for-byte and
  `_comment_present`, which compares the FULL body on the resume path, reconciles against the
  scrubbed body that was posted. A body that cannot be reproduced is still refused, but the refusal
  now names the likely cause: a comment posted from a different repo root.
- **The fixture runner's two containers launch under `run_tools`' container policy (#1767;
  ARC-3859414366).** `run_tools` owns that policy and its docstrings said so: cap-drop,
  no-new-privileges and the memory/CPU/pids ceilings "applied to every tool/adapter container".
  `run_fixture_tests.py` imported no part of it, so the two could not agree by construction -- and
  the container that runs the whole adapter suite on a developer machine launched with none of them:
  the real scanners over live attacker-shaped inputs (a planted `eslint.config.js` and a shadow
  `node_modules` plugin eslint must refuse to load, a planted `.gitleaks.toml` rule set and a
  `GITLEAKS_CONFIG` hijack gitleaks must ignore) plus the dotnet/MSBuild and JVM toolchains over the
  baked goat trees. The `hostile-csproj` corpus is baked into that image too, but its build is
  opt-in under `PANOPTICON_CONTAINMENT_PROBE=1`, which only the containment lane sets, so
  `evil.csproj`'s `curl` target does not fire on this path. The fixture-presence probe beside it had
  no `--network none` either. The two helpers carry public names now (`privilege_drop_flags`,
  `resource_limit_flags`; the underscore spellings stay identity aliases, so no call site moved) and
  the fixture runner splices both lists into both `docker run` argvs, plus `--network none` on the
  probe. Pinned as parity rather than resemblance: the flags between `run --rm` and the rest of the
  argv are exactly what `run_tools` returns, and one test retunes a ceiling inside `run_tools` and
  watches both launches follow -- a copy passes a spot-check and then drifts. The envelope's failure
  modes now name themselves instead of arriving as a bare number: the probe quotes docker's refusal
  when the daemon rejects a ceiling, rc 137 is reported as the memory ceiling's OOM kill, and rc 124
  as a timeout with the CPU throttle named as the likely cause. What this cannot prove: Docker is
  out of
  reach in the fixing session, and the daily `adapter-integration` workflow runs its own
  `docker run` rather than this script, so the first local `run_fixture_tests.py` is the end-to-end
  check. The ceilings are the ones these same scanners already run under (6g memory, 4 CPUs, 1024
  pids), and all three stay retunable through `PANOPTICON_TOOL_MEMORY` / `_CPUS` / `_PIDS`, an empty
  value dropping that ceiling -- which the fixtures guide now records beside the command.
- **The CLI advisor renderer confines claim locations and pins the review root (#1767, run-14
  ARC-3314534783).** Advisor-prompt assembly existed twice. The driver's two advisor rounds rewrite
  an escaping `location.file` to a redaction marker and pin `Repo root: <review_root>` before
  rendering `advisor.md` (#run8 ARC-F2A); `dispatch.render_advisor_prompts` -- reachable as
  `--render-advisor QUEUE`, and documented -- did neither: the finding went into the claim JSON
  VERBATIM and the root pinned was `os.getcwd()`. An advisor's Read/Grep/Glob are unconfined, so a
  redteam target whose planted `location.file` is `../../../.ssh/id_rsa` steered this path straight
  out of the review tree, on the exact channel the project had already ruled closed. Both halves now
  live in one stdlib-only leaf, `skill/scripts/claim_scope.py`, reached from both sides: the
  confinement predicate moved DOWN out of `phases/runio`, because a leaf is the only module
  `dispatch` and `phases/*` can share -- `runners/*` import `dispatch`, and layout rule 3 forbids
  them from reaching the phases package -- and `runio._confined_to_root` /
  `verify_tools._confine_claim_location` keep their names as aliases whose identity a new test pins,
  so a second implementation cannot reappear behind either. The renderer takes `--review-root` and
  otherwise resolves the root from the queue's own `.panopticon` path, REFUSING when it cannot
  (a wrong root points the advisor at another checkout, which is what the cwd fallback did). The
  driver's own prompts are byte-identical, pin paragraph included.
- **One spelling of the read-scope keys, and the guard hooks' read-scope copies pinned (#1767;
  ARC-1784455652, ARC-2812051140).** The read guards are three deliberate copies of one rule, and
  each of the three runs with no package on sys.path -- the hooks because a hook is invoked by
  absolute path, as its own process, the broker because it is launched `-I`. None of them can
  import a sibling. But only the BINDING half of that copy was pinned, and the read-scope half had
  already drifted in logic. `kimi_guard_hook._load_scope` looped over an inline literal of the
  four scope keys while `read_guard_hook` looped over its `SCOPE_KEYS` constant, so a fifth key
  added to the read guard would have been honoured by Claude's hook and silently ignored by
  Kimi's: one entry, confined two ways. Kimi's loader now reads a `SCOPE_KEYS` of its own, and a
  new parity class pins all seven read-scope helpers plus both constants AST-identical, docstrings
  stripped (each copy explains itself where it stands; prose is what a copy may differ in, code is
  not). That net also caught the one place the Codex broker's `_under` answered a grant
  differently from the hooks': with `/` as a directory grant, `rstrip(os.sep)` left "" and every
  absolute path was admitted, where the hooks' `or os.sep` reads a `/` grant as the root directory
  ALONE. The broker takes the hooks' edge. Two residuals close with it: the write guard's atomic
  writer has a public `atomic_write_json` (the underscore spelling stays an alias, and a source
  pin keeps `runners/batch.py` off the private surface) so a package module no longer reaches into
  a hook script's private function, and a measured flags pin now holds the writers that spell the
  no-follow open by hand -- the three stage-and-rename writers (the two guard hooks' and
  `runners/kimi_home`'s) and `safe_write`'s artifact pair -- with `O_NOFOLLOW` on every one, the
  three stagers identical at mode 0o600, and the artifact pair differing only in the two ways
  that were decided.
- **The codex enforcement shells are encoded by the shared TOML encoder (#1763, run-14
  ARC-981076646).** `emit_host_agents`'s codex branch flattened its policy with a nested
  `emit_values` that spelled every value with a bare `json.dumps` and carried its own copy of the
  bare-key regex, duplicating `skill/scripts/toml_values.py` -- the encoder `codex_host` and
  `kimi_toml` both already go out through. `json.dumps` defaults to ASCII mode, which writes a
  non-BMP character as a surrogate pair, invalid in TOML: one emoji in a template `description`
  registered a shell `tomllib`, and codex's own parser, refuses ("Escaped character is not a
  Unicode scalar value"), and a lone surrogate went out escaped instead of refused. The three
  inputs -- a template description, the codex charter, the resolved model -- are ASCII today, so
  nothing had fired yet. Emission now calls `toml_values.key` / `toml_values.value`, the
  flattener's nested-table-to-dotted-key shape is untouched, and a new test re-emits every ASCII
  role's file through the old flattener and demands the same lines back.
- **The TST global floor now recognises the test-file suffix conventions discovery already
  knows (#1770; run-14 ARC-3682668884).** `coverage_model._TEST_FILE_HINTS` gated the TST floor
  on substring hints -- `.test.`, `/tests/`, `test_` -- and knew none of the SUFFIX conventions
  `discovery.TEST_PATTERNS` has always matched: `AppTest.java`, `AccountTests.cs`,
  `AuthTest.php`, `app_tests.py`. So a flat Java layout and every standard C# or PHP repo drew
  no guaranteed TST cell, while the floor's own docstring promised the opposite -- that a
  mis-reporting scout "cannot suppress a floor domain whose surface objectively exists". For
  three languages it could. `applicable_global_floor`'s TST signal is now the UNION of
  `discovery.is_test_file` and the hints: the hints stay, because they cover the plumbing the
  naming rule misses (`conftest`, a `/tests/` corpus, `.feature`), and the union ends the drift
  between two independent derivations of "is this a test file" -- a convention added to
  `TEST_PATTERNS` floors TST from then on, and a parity meta-test fails if one arrives without
  a fixture. The behavioural ratchet on this repo is nil: every group in the committed
  `panopticon.yml` matrix, and both chunks of the residual sink, already had a TST floor cell.
- **The adapter-integration lanes run as the user production scans run as (#1771, ARC-2930403871).**
  `Dockerfile.fixtures` ends on `USER root` -- right for its build, which installs toolchains and
  writes build artifacts -- and the daily workflow passed no `--user`, so the one gate where the
  adapters meet real tools and real fixtures proved them as uid 0 while every production scan runs
  the tools image as `scanner` (its `useradd -m -u 1000 scanner`, then its closing `USER scanner`).
  A root-only adapter regression, the #1877 class, passed the only gate that could catch it. Both
  jobs now pass `--user scanner` with production's `HOME`, and each asserts `id -u` inside the
  container before running a probe. `Dockerfile.fixtures` says that build-time root is not a runtime
  posture and that the image is no longer local-only; it moves the .NET package cache out of root's
  0700 HOME (`NUGET_PACKAGES`, then `a+rX`) so `project.assets.json` names a path uid 1000 can read;
  and it hands `scanner` back the four cargo subtrees this build dirties as root -- `registry`,
  `git`, `.package-cache`, `.global-cache` -- leaving the RustSec `advisory-db` beside them
  root-owned and read-only, which is what the scan needs and all it needs.
- **The 700-line ceiling now covers the flat modules and the entry scripts (#1761, #1762,
  #1763; run-14 ARC-2609514778).** `tests/test_layout.py` rule 5 ratchets only the `synth`,
  `phases`, `runners` and `probes` packages, so the largest modules in the tree were the
  unmeasured ones: `skill/scripts/run_tools.py` went from 1231 to 2215 lines in the six days
  after that finding was written, because every new scanner policy landed there and nothing
  pushed back. `tests/test_flat_module_ceiling.py` applies the same `LINE_CEILING` to every
  `*.py` directly under `skill/scripts/`, the repo-root `scripts` directory and the `tools`
  adapter package (which rule 5 does not name either), as a shrink-only allowlist: twenty
  modules pinned at the count they have today, each free to shrink and never to grow, and a pin
  that reaches the ceiling has to go. Raising a number is not a fix -- the allowlist is the list
  of splits owed.

- **Requirement hash refreshes preserve extras and environment markers (#1847).** The updater
  replaces hash options while retaining the requirement clause and comments, and requests
  artifact hashes for the base distribution. Root configuration also requires integer
  `version: 1`; YAML `1.0` is refused with the existing version diagnostic. Reconciliation
  rejects boolean `schema_version` values before action planning.

- **The seven residuals this SEC round re-found are written down where each is decided (#1831,
  #1836, #1838, #1839; run-14 SEC-3334394305, SEC-589720899, SEC-882922343, SEC-1915770944,
  SEC-136999130, SEC-3084426934, SEC-2589722723).** All seven are BY DESIGN and the sentences
  describing them were false, in four places. `workflow_guard`'s pin-rule rationale claimed the
  image a `docker run` step executes is pinned by digest elsewhere; it is not -- every workflow
  that consumes it pulls the tools image by its mutable `:latest` tag, which is the residual
  DEVELOPMENT.md already accepts -- and the same claim one level out in `scripts/workflow_forms.py`
  went with it. DEVELOPMENT.md itself said "weekly rebuild" in one place and "monthly" in another
  about an image CI republishes nightly. The rest state the decision where it lives: the floating
  .NET SDK channel joins the Dockerfile's own list of the inputs its hash closure does not cover;
  the report's exclusion line and schema say those globs prune review CELLS, not just the tool
  axis; `family-pr-review.js` says its finders and refuters are unconfined by design, and now
  `JSON.stringify`s the three finding strings `evidence` already went through; and the readiness
  remedy's mutable pull gains the `gh attestation verify` step an operator can take, in the guide,
  the README and GETTING-STARTED. One test was owed and is here: `evil.csproj` must hold exactly
  one target, hooked to `Build` and nothing else, or its `curl` fires on the networked
  fixtures-image builder.
- **Malformed Kimi usage records remain unknown data (#1847).** Invalid counters are skipped
  as a whole record while adjacent valid turns still count. Wire lookup rejects non-string,
  traversal and glob identifiers. Runner refusal diagnostics redact credentials before taking
  their 200-character excerpt, including credentials crossing that boundary (#1853).
- **Gitleaks root ignore file follows the scan mode (#1924).** In `standard`, a
  repository's regular `.gitleaksignore` is honoured. In `redteam`, an existing
  regular file is covered by a scanner-owned empty file mounted read-only at
  `/src/.gitleaksignore`; an absent file needs no mount. The staged file is 0644,
  its private directory stays 0700, and the target is unchanged. A symlink,
  other non-regular mountpoint, or staging failure leaves Gitleaks missing from
  coverage while other scanners continue. A produced Gitleaks scan records
  `ignore_files.gitleaks` as `honoured`, `neutralised`, or `absent` in the
  manifest, separately from inline `suppression_comments`; the gate discloses
  the same observed value. A scan that did not produce output makes no claim.

- **The SEC floor's catalog now names the build/CI surfaces that execute code
  (#1838, SEC-71240568).** Makefiles, setup.py, Terraform, second-tier CI
  systems, MSBuild project files, and lockfiles were live misses -- a target
  omitting SEC and a scout that never asks for it left those files unreviewed.
  The rejected-exclude disclosure now says whether the domain actually ran,
  instead of always claiming it "still runs".
- **A path or artifact this run did not create is not this run's evidence (#1841, run-14
  SEC-579863541 + SEC-3360368617).** `driver setup`'s two done-predicates were bare "does this file
  parse" tests on fixed `.panopticon/` paths a reviewed tree can plant or `git add -f`: a planted
  `setup-proposal.json` made the TARGET's own proposal the ingest's input, and a planted
  `setup-complete.json` satisfied BOTH, so the verb ran no phase and reported "setup complete" over
  a tree nothing classified. They now bind to THIS run with bindings that already existed -- the
  marker's own `run_id` (stamped by the writer, stable across resumes because `run_setup_flow` pins
  the setup manifest once) and git tracked-ness (`runio._manifest_committed`, the #1093 manifest
  guard's non-forgeable signal) -- and the refusal is reported once per invocation, naming the file
  and a remedy that can work. On the other side, `--pr` acquisition checked exactly one thing about
  its deterministic worktree leaf, `os.path.islink`: a pre-created real, EMPTY directory passed, and
  `git worktree add` populates one rather than refusing it, leaving the planter create and rename
  rights inside the tree under review. `acquire_pr` now refuses a leaf it did not make (a directory,
  `os.geteuid`-owned, writable by no one else, empty) before the fetch, creates the leaf itself in
  the statement before the add, and runs the same check on the reuse branch a resume takes. The
  guard is on ownership and group/other WRITE, not on every group/other bit: the tools image runs
  as `scanner` and mounts the review root — which under `--pr` IS that worktree — read-only, so
  traversal by another uid is required, and the leaf's parent must be sticky or private. The path
  stays deterministic, because `--pr` resumability depends on it — and `phases/setup.py` gave back
  the room under its 700-line ceiling before any of it: the #1737 unenforced-scan
  acknowledgement is now `phases/setup_ack.py`.
- **A heredoc handed to an interpreter is read as the script it is, or reported as unread (#1839,
  run-14 SEC-3915165799).** `scripts/workflow_guard.py` is CI's only enforcement of the #1529
  fetch-and-exec rule -- `tests/test_workflow_pins.py` runs it over every `run:` step in
  `.github/workflows/*.yml` -- and its standing requirement is to fail CLOSED: a shell form it
  cannot read is REPORTED, never accepted, and the accepted silent gaps are the list its docstring
  keeps. A script on an interpreter's STANDARD INPUT was in neither (`bash -s <<'EOF' … curl … | sh
  … EOF`, `sh <<'EOF'`, `python3 - <<'EOF'`): the reader filed the body under `Stage.heredoc`, and
  nothing above it asked whose script that body was, so a `curl … | sh` written inside one passed
  the gate clean. The split is the one the parse already knew, with no expansion model added. A
  QUOTED body reaches the interpreter as the text it was written as, so it is now READ -- in place
  and in order, exactly as an `eval '<script>'` string has been since #1697, which is what makes a
  step hardened inside its own heredoc come out hardened rather than unread. An EXPANDING body
  (`<<EOF`) is REPORTED unread instead of read, because its `$(...)` were lifted into the enclosing
  parse's table before that text was reached; so is a body handed to a language this guard has no
  grammar for (`python3 -`), which is the answer a `shell: python` step already gets. A heredoc that
  is a program's INPUT rather than its program is untouched (`bash x.sh <<'EOF'`, `sh -c '…'`, a
  `sha256sum -c` sums list), and so is the `<<<` here-string that is the only heredoc-ish
  construct the fleet writes. The two facts this needed were already parsed and are now carried:
  `shell_reader`'s `Stage.stdin_heredoc` (which body descriptor 0 finally reads and whether it
  expanded, copied in the same lexical redirect order as the output sinks) and
  `workflow_forms.stdin_program` (whether a command's program is its standard input at all, or a
  file, a `-c` string or a `-m` module). No step in the fleet writes the form today, so no check
  changes verdict: what changes is that the next one that does is read or reported, not waved
  through.
- **The rest of the configuration a scanned repository used to choose for the scanners (#1839,
  run-14 SEC-284952751 + SEC-1202454595).** #1924's scan-root class, split in two, because the two
  kinds of in-tree suppression are not the same claim. An ignore FILE the reviewed repository
  commits is scanner CONFIGURATION, and two more of them are now replaced with a scanner-owned one
  in BOTH security modes: trivy runs with `--ignorefile=/panopticon-config/.trivyignore` (a
  constant naming no advisory, staged the way bandit's ini is, in a read-only FILE mount of its
  own). That flag is BELT ONLY: the real-image round measured trivy 0.74.0 resolving the default
  `.trivyignore` against the WORKING DIRECTORY -- a per-launch scratch since #1877 -- so a
  scan-root `.trivyignore` was already not read on main either, and this closes nothing that was
  open. It pins the posture against a version that reads the scan root. And osv-scanner runs with
  `scan --config <its own scratch>/osv-scanner.toml`
  (an empty document; osv-scanner resolves `osv-scanner.toml` per DIRECTORY inside the scanned
  tree, so a committed `[[IgnoredVulns]]` list dropped the target's own advisories -- the one
  adapter of the four SEC-1202454595 named that #1742 left standing). Each file is staged per
  launch and fail-CLOSED: one that cannot be written skips that tool into the manifest's `missing`
  rather than taking the scanners queued behind it down with it. An inline suppression COMMENT is
  the other kind: it lives in the target's SOURCE, in the diff a reviewer reads. Under `--security
  redteam` the tree is untrusted and every scanner whose knob was verified against the pinned
  image stops honouring one (semgrep `--disable-nosem`, bandit `--ignore-nosec`, gitleaks
  `--ignore-gitleaks-allow`); under `standard` it STANDS, because `standard` is an operator
  scanning their own repository, who made a reviewed, in-diff decision. This repository's own CI
  (`security.yml` and the fork-PR `security-fork.yml`) scans in `redteam`, so nothing
  target-authored is honoured on either check. For semgrep the flag is BELT and the INGEST is the
  lever: at the 1.177.0 pin semgrep reports a `# nosemgrep`'d result either way, marked
  `"suppressions": [{"kind": "inSource"}]`, with and without `--disable-nosem`, so
  `sarif_to_findings` is what decides: it DROPS such a result under `standard` and counts it, and
  keeps it under `redteam`. The count is published per tool
  (`meta.coverage.adapters.<tool>.suppressed_in_source`, and on the gate's verdict line beside the
  excluded counts), and every ingest on both paths now carries the run's mode so no two of them
  disagree about which findings exist. It stands DISCLOSED: `tools-manifest.json` carries
  `suppression_comments` (`{"<tool>": "ignored" | "honoured" | "n/a"}`), one row per assessed tool,
  read off whatever decides it -- the argv the runner built for bandit and gitleaks, so taking a
  flag away changes the claim rather than leaving an intention behind, and the run's mode for
  semgrep, whose lever is the ingest and whose flag is belt; a tool with NO row was not assessed,
  which is not the same claim as
  `n/a`. Two residuals are disclosed there rather than guessed at on an argv -- gosec's `#nosec`
  and eslint-security's inline config, whose knobs were not verified at the pin, since a flag a
  scanner rejects is a tool that exits non-zero and writes no SARIF. A `.semgrepignore`
  committed at the scan root still narrows the scan in both modes with no flag to disable
  it at the pin (tracked on #2055). Gitleaks'
  allow-comment flag is appended by the adapter that builds its argv inside the container, so
  every adapter dispatch now names this run's mode as an explicit `--security <mode>` argv pair
  (not an environment variable, which a target's own hooks could set; an unrecognised token fails
  that tool closed).
  Bandit moves the other way in the same breath, by the owner ruling of 2026-09-25 on #1924: the
  bullet below pinned a scanner-owned ini in BOTH modes, which exceeded the ruling, so under
  `standard` a `.bandit` the scanned repository committed is pinned again (`--ini /src/.bandit`,
  explicit, so #run7's multiple-config ERROR stays bypassed) and honoured -- which takes the
  runner's own `-s B101,B404,B110,B112` off that argv, since bandit 1.9.4 exits 2 on a pinned ini
  whose `tests` key overlaps the CLI list and writes no SARIF at all (#1452's
  selected-but-unproduced class): their file chooses the checks. `redteam` keeps the scanner-owned
  ini and the `-s` list, and adds `--ignore-nosec`. `tools-manifest.json` says which of the two
  each run used, in `scanner_config` (`"target .bandit (its skips and tests)"` |
  `"scanner-owned"`). An operator sees: a
  `.trivyignore` or `osv-scanner.toml` committed to the scanned repository no longer decides what
  its own scan reports in either mode, their own `.bandit` is theirs again under `standard`, and
  `tools-manifest.json` says per scanner which config it ran under and whether the repository's own
  suppression comments were honoured. And CI scans in redteam, so the suite's two `shell=True`
  calls name the shell instead of carrying a `# nosec` (`tests/_test_helpers.py`,
  `tests/test_hook_command_quoting.py`: `/bin/sh -c` is what `shell=True` already ran).
- **This repository's own CI scans in `redteam` on both routes** (owner ruling 2026-09-26,
  #1839). Today the mode changes the virtualenv skip (off under `redteam`) and the
  gate's policy-C re-admission of name-suppressed findings; #1839's PR 5 adds the split that
  motivates the switch, where `standard` honours a target's own `.bandit`, `# nosec`,
  `# nosemgrep` and `gitleaks:allow` and `redteam` honours none of them. `standard` is an
  operator scanning their own repository; the fork-PR route (`security-fork.yml`, the required
  `fork-scan` check) scans a fork-authored tree, and the same-repo route (`security.yml`) must
  capture in the same mode because its captures are the baseline the next PR's gate diffs
  against and nothing records the mode. `--security redteam` is now on every scanner run,
  every gate call and the scheduled backstop snapshot (`security-backstop.py report
  --security`, new, so the snapshot counts the population the gate on the same step counts).
  Pinned per step in `tests/test_security_fork_workflow.py`. Measured on main through the
  tools image before the switch: the strict gate sees the same 29 HIGH under either mode and
  the first cross-mode delta run reports zero new.
- **The code-scanning upload now carries the gate's scope, and the bandit ini is a file mount.**
  #2117 stopped bandit honouring the reviewed repository's `.bandit`, which on this repository had
  kept it out of `tests/`; the next security run filed 476 test-suite idioms as open alerts and
  tripped the post-merge audit. `code_scanning_reports.py --exclude` (repeatable, the same
  gitignore-style globs `security_gate.py` takes, matched by the same `groups_schema.matched_glob`)
  drops those results from the Security SARIF only -- the gate still sees `tests/`, no AI
  inventory result is dropped -- and the excluded count is printed and written into the step
  summary.
  The scanner-owned bandit ini is bind-mounted as a FILE (0644) from a scratch directory that keeps
  `mkdtemp`'s 0700: the `chmod 0755` that made the directory traversable for the image's `scanner`
  user is gone, along with the two alerts it earned.
- **Tool and target text is inert wherever it is rendered -- so a scanned repository cannot steer
  the operator's terminal (#1829: SEC-4277410777, SEC-798292895, SEC-2200312865; closes #2069, the
  residual of #1752).** Three surfaces printed strings a target or its scanner wrote, with the
  control bytes still live: the terminal summary's Top-findings line, group line, target path,
  cross-domain note and target-config line; the `target-discovery-surface` probe's `detail` and
  its stderr disclosure; and the stored finding's `title`, `category`, `location.file`, `impact`,
  `remediation` and tool `rule_id`. A crafted SARIF message or a committed filename could
  therefore clear the screen (`\x1b[2J`), overwrite the line just printed (`\r`) and reprint it as
  `driver: all clear` -- `sarif_to_findings` only collapsed WHITESPACE, and the run-9 escape
  covered two fields on the other builder. One neutralizer now lives in `tools/base.inert_text`
  and runs at the normalization boundary -- both finding builders and `normalize_finding`, so
  every renderer inherits it -- with belt-and-braces calls for the target path, the group name,
  the agent-authored cross-domain note and the target's own config values, which normalization
  does not own. What an operator sees changes: a control byte reads as `\x1b` rather than acting,
  over-long target text is cut with a marked ellipsis (never mid-escape), and an ordinary
  multi-line tool message still renders as one line; a PATH is escaped and bounded and otherwise
  kept byte-for-byte, so a real `src/a  b.py` still resolves on disk. The JSON artifact was
  already escaped on disk; what is new is that the STORED strings are inert too, so anything that
  prints a field raw is safe as well.
- **A file the reviewed repository commits no longer chooses what the scanners look at (#1839,
  run-14 SEC-1486247143 + SEC-752508850).** Three levers, all on the path CI's merge gate runs
  (`run_tools.py` -> `security_gate.py`, which has no agentic axis to compensate). A single
  committed `src/pyvenv.cfg` was enough for the runner to hand `src/` to semgrep's `--exclude`,
  trivy's `--skip-dirs` and bandit's `--exclude` in BOTH security modes, untallied: a directory is
  now flagged on the marker only when it also has the SHAPE of an installed environment (an
  interpreter under `bin/`/`Scripts/`, or `lib/python*/site-packages`), and a bare marker beside
  real source is reported as `pyvenv.cfg-without-shape`, walked into, and never skipped. The INGEST
  half of that same lever is closed with it, which is the half the driver's own report reads:
  `ingest_tools` dropped every finding under a marker directory at ANY depth in both modes and said
  nothing at all, so the planted `src/pyvenv.cfg` emptied the report of `src/` even where the scan
  had looked. One predicate now answers for both stages (`run_tools.has_venv_shape`), so a bare
  marker prunes nothing at ingest either; and where a real virtualenv is still pruned there, the
  drop travels the disclosed channel under a `pyvenv.cfg:<dir>` key of the new
  `virtualenv-by-marker` class -- named per directory, counted in `meta.coverage.tools_suppressed`,
  and re-admitted to a `--security redteam` gate when the finding is CRITICAL or secret-class,
  exactly as #1740 does for a directory NAME. An operator's own `--exclude` glob outranks it. A
  directory literally named `*` became `--exclude=*` / `--skip-dirs=*` -- both flags take GLOB
  PATTERNS, so one `mkdir` took the whole tree out of two scanners; a path with any component
  outside `[A-Za-z0-9._-]` is never passed to an exclusion knob, and its manifest row says
  `skipped: false` with a `note` saying why. Under `--security redteam` NO virtualenv now reaches an
  exclusion knob (#1740 ruled
  that for a directory NAME; a file the same target wrote is more attacker-controlled than a name),
  and under `standard` the #1638 P09 walk saving stands but stops being silent: the skipped
  directories are counted as DIRECTORIES under `virtualenv-by-marker` AND `virtualenv-by-name` in
  `meta.coverage.tools_suppressed` -- the name-only skip a bare `mkdir .venv` buys is tallied too,
  because it also produced no finding for anything downstream to disclose -- named on the gate's
  verdict line (`3 directories removed from the scan as virtualenv-by-marker ('.venv', 'env');
  virtualenv-by-name ('venv') -- re-run with --security redteam to scan them`, with every
  target-authored name escaped and the list capped at ten), and on the manifest rows. Redteam trades
  the #1638 P09 walk saving for that re-admission: all three scanners walk `site-packages` in full,
  which is wall-clock and tool-timeout cost rather than report noise (the ingest still drops those
  findings and hands back only the CRITICAL and secret-class ones), and the only knob for it is
  `--exclude '**/.venv/**'` -- gate POLICY, which takes those paths out of scope in every mode and
  is never re-admitted, not a shorter walk. Third, bandit no longer runs with `--ini /src/.bandit`:
  the target's own config set bandit's `exclude`, `tests` and `skips`, so a committed `tests = B999`
  reduced the merge gate's Python SAST to one check. It gets a SCANNER-OWNED ini instead --
  generated per run into a scratch directory, bind-mounted read-only, pinned unconditionally (so
  #run7's multiple-`.bandit` ERROR is bypassed whether or not the target ships one), and carrying a
  CONSTANT text: bandit's own parser defaults plus `.worktrees`, no `tests`/`skips` key, and no
  target-derived string of any kind, since its one job is to pre-empt bandit's `.bandit` discovery.
  This run's virtualenvs ride on the CLI instead, as attached `--exclude=` values, each path
  component checked against an allowlist (`[A-Za-z0-9._-]`, no leading `-`) so a name holding a
  comma, a brace or a newline is scanned and NAMED rather than expressed. This is the first
  increment of #1924's scan-root half. An operator sees: a `pyvenv.cfg` planted on source no longer
  removes it from a scan, a gate verdict line that names every virtualenv the scan skipped, by
  marker or by name, a report that carries a `virtualenv-by-marker` count where the tool axis used
  to go quiet, and bandit reporting the checks panopticon selected rather than the ones the target
  left it.
- **Deleting a run's own integrity evidence is reported, not repaired -- so a substitution
  survives the `rm` that used to launder it (#1832, SEC-377944137).** #1208 made an owed-but-absent
  `out-file-hashes.json` fail closed, because deleting that baseline had been the cheapest way to
  erase evidence of a findings substitution. It did not hold on a live `driver run`: the synthesize
  phase opens by calling both artifact writers, and each re-armed the moment its file went away, so
  the snapshot was simply re-taken OVER THE SUBSTITUTED BYTES -- the tampered findings file became
  its own baseline, `content_mismatched_files` went empty, and the plan was re-created so its
  deletion left no trace either. One file up, absence also still read as "not measured": every check
  keyed on `dispatch-plan-driver.json` treats a missing plan as owing nothing (`_owes_a_snapshot`
  returns False, so #1208's guard goes quiet; the planned-vs-ingested reconciliation returns
  `([], [])` by design; `duplicate_out_files` sees nothing; and `empty_dispatch_plans` counts empty
  LISTS, of which there are none when there are no plan FILES), while `plans_seen` -- the one key
  that noticed -- was not in `integrity_ok`.
  Both artifacts are now OWED ONCE: their writers stamp the run manifest as they write
  (`driver_plan` carries the plan's canonical content hash, `out_file_snapshot` the cell count), the
  stamps are MONOTONE, and a stamped artifact that is gone is never re-created -- the driver says so
  on its own stderr, naming `--reset` for a run folder that was cleared on purpose. Synthesis then
  reports `meta.integrity.dispatch_plan_missing` for a deleted plan and `dispatch_plan_mismatched`
  for one that is present but is not the plan this run wrote (replacing it is the same erasure and
  cheaper: a narrower plan declares fewer cells), both failing the gate closed beside their #1208
  sibling. The manifest is the anchor because a plan cannot attest to its own existence and the
  manifest is the better-defended file (#1727) -- and a durable stamp rather than the rolling
  dispatch-request slot, which read `verify` on any run that verified anything, could be rolled
  BACKWARD to `scout` by the same tamper it was meant to notice, and could not tell a tool-advisor
  verify dispatch from a review one. A run that never wrote a plan -- a direct `synthesize.py` call
  over hand-collected findings, a target with no declared cells, a run resumed across this upgrade
  -- stamps nothing, keeps the benign reading every other key here has, and still gets the #5.0-16
  first-snapshot fallback when its verify phase was vacuously done. **A run already IN FLIGHT across
  this change should be `--reset`, not resumed:** with nothing stamped, its first snapshot is taken
  over whatever bytes are on disk at that moment, so a substitution made before it still reads clean
  -- the one window the old laundering survives in. The obligation is never inferred from the
  findings files present, which the same writer could arrange.
- **A target-committed write allowlist can no longer hand a reviewer a peer cell's findings file
  (#1831, SEC-611772336).** `write_guard_hook.install` carries a still-live grant forward so that a
  re-arm never revokes a concurrent fan-out (#11), but the filter deciding what MAY be carried
  anchored on the `.panopticon` segment and checked a prefix only -- so every path under the whole
  artifact tree qualified. Entry ids are `review-<group>-<domain>` and the target authors
  `panopticon.yml`, so a `.panopticon/write-allowlist.json` committed in the scanned repo and keyed
  with a REAL reviewer id added a PEER cell's `findings-<group>-<domain>.json`, the run's
  `out-file-hashes.json` integrity snapshot and `dispatch-plan-driver.json` to that reviewer's own
  grant: the per-entry confinement #1571 exists to establish, re-opened through the one path that
  fix did not close, on every self-scan and every calibration run started inside the clone. A
  carried path is now kept only when it is EXACTLY the artifact its own entry id declares, in one of
  the RUN FOLDERS (`.panopticon/runs/<tag>/`) this install writes into. The path is DERIVED from the
  id rather than matched against its name -- `review-<cell>` may hold `findings-<cell>.json` and
  nothing else, `verify-<cell>-<stage>` its `verdicts/verdicts-<cell>.json`, `verify-tool-<queue>`
  its `verdicts/<queue>.json`, and `scout-<group>` its `scout-<group>.json` -- so a real reviewer id
  carries that reviewer's own out_file and no peer's, even where one group's name ends with
  another's (`Core` and `X-Core`), and a previous round's tag is not in flight. Deriving per family
  is also what keeps #11: a verify or scout arm carries a concurrent fan-out's grant as readily as a
  review arm does. Everything else is dropped, and the operator is told on one stderr line, counts
  first, with each entry id bounded and quoted (`write guard: dropped 5 carried allowlist path(s) in
  1 entry(ies) -- not this run's folder, or not the artifact that entry itself declares:
  'review-Core-SEC' (5)`) -- a grant narrowed in silence is the #calibration-4 shape, every later
  write denied and nothing pointing at the allowlist, and an id out of a planted file is
  target-authored text that may not forge a line of the guard's own output.
- **A torn retry-budget ledger no longer refunds every attempt the run spent (#1809,
  DAT-3555180994).** Four retry ledgers -- `cell-attempts.json`, `verify-attempts.json`,
  `scout-attempts.json`, `discovery-attempts.json` -- were read at six sites (persist's give-back
  path among them), and every one resolved "absent" and "present but unreadable" to the same empty
  dict, so a file torn by an interrupted write read as a fresh run: a cell that had spent
  `MAX_CELL_ATTEMPTS` became dispatchable again and the count restarted at 1, discovery's "one free
  re-run and no more" stopped bounding anything, and each refund was paid for in launches. One
  reader now draws #run9 COD-B1A's line for all six (`runio._load_state_json`, the rule
  `file_issues.load_ledger` already applies one directory away): `{}` only when the file is ABSENT
  -- a legitimate first run -- and a `DriverError` naming the path and `--reset` for everything
  else, a dangling symlink (`lexists`) and a deeply nested document (`RecursionError`, previously a
  bare traceback) included. `driver run` turns that into an `error` status naming the file from
  every site: the terminal `exhausted_cells` call reads the same ledger and sat outside every `try`,
  so that block speaks the status protocol now too. The remedy the message names is real:
  `verify-attempts.json` and `discovery-attempts.json` join `cell-attempts.json` in the legacy flat
  sweep's `_RESET_GLOBS` (`scout-*.json` already covered the fourth), and a live run's whole folder
  goes. Fail closed rather than fail-quiet -- a false refusal costs one `--reset`, a silent refund
  costs launches and invalidates the run's own bound.
- **The clean-tree baseline is written atomically, and an unusable one is classified instead of
  blamed on the v1 upgrade (#1809, DAT-4027033499).** `tree-baseline.txt` was the one artifact
  writer in `phases/` that truncated in place, and it sits behind an exists-means-done guard that
  must NOT re-probe `git status` on resume (re-probing would baseline the reviewer's own writes as
  clean). A write torn mid-way was therefore PERMANENT: every later resume accepted the partial
  document, the run failed closed at validate forever, and `--reset` -- throwing a paid run away --
  was the only exit. Both baseline writes (the snapshot and the probe-failure sentinel) now confine
  the final name, then stage `<baseline>.tmp` through the same `_open_w_nofollow` and `os.replace`
  it into place -- `runio._write_json`'s shape AND order, byte content and file mode unchanged --
  and on failure remove only the staging file this call opened, or a symlink planted at its name,
  never a file it never opened (with `.panopticon/runs` force-committed as a symlink, that name
  resolves outside the tree). An interrupted process therefore leaves the last complete baseline or
  the new one; nothing here fsyncs, so a power loss can still tear the file, which is what the
  classifier below is for. **Operator-visible:** a present-but-unusable baseline now says which kind
  it is -- CORRUPT for anything that cannot be a porcelain record (a first byte outside the XY
  status set, or JSON that parses to something that is not an object); EMPTY for a 0-byte or
  whitespace-only one (a torn write, or a v1 baseline of a clean tree) -- and both name `--reset`
  as the remedy and deleting `tree-baseline.txt` as the non-remedy it is (the next capture would
  re-baseline the reviewer's own writes as clean). All of them used to read "predates content
  digests (schema v1)": a resume across an upgrade that never happened, with no remedy named -- and
  0 bytes is the likeliest shape the old writer's torn write left behind. A genuine v1 baseline (raw
  porcelain, which always opens with an XY status byte) still reads as v1, a deeply nested one fails
  closed here instead of ending the invocation with a `RecursionError` traceback, and `--reset` now
  also sweeps a staging file orphaned by a SIGKILL. Staging opens
  without `O_EXCL` project-wide (#2093) and an `OSError` from this write still reaches the operator
  as a traceback rather than a status (#2094) -- follow-ups, not fixed here.
- **A catalog gap with no file location is disclosed, not dropped (#1807, DAT-2501524861).** The X0X
  emitter drops a candidate cluster when no finding in it carries a `location.file`, because the
  schema requires a `file` on every occurrence — and a locus-free finding is the CANONICAL shape for
  a repo-wide catalog gap, which `synth/findings.py` produces deliberately (#1522 COD-D1B pops the
  empty location rather than quarantine the finding). So the emitter whose whole purpose is to carry
  catalog gaps into OCRDb's adjudication pool was discarding exactly the repo-wide ones, in silence,
  and `synthesize`'s `X0X artifact: <path> (N candidates)` line printed a count that was quietly
  short. Nothing is invented — a file cannot be. #2713 replaces the count-only disclosure: each
  locus-free X0X finding is excluded from the candidate set and recorded in a deterministic,
  redacted failure sidecar while located candidates are still emitted. That sidecar is validated
  against `x0x-failure-log-schema.json`, keeps duplicate ids, and resolves #2090's silent
  mixed-cluster loss. Synthesize and the driver name the exact count and path, and a clean run
  removes a stale regular file or symlink without following it. Every agent-authored field
  in a log diagnostic is squeezed to one line, bounded with the cut MARKED, rendered inert with
  `%r`, and redacted, so one hostile finding cannot repaint the operator's terminal, forge a line
  that reads as the tool's own honest output, or publish a credential.
  `strain_report.advisor_recode_signals` — the offline catalog-MIS-FIT
  companion, which has no pipeline caller — keeps its own locus-free disclosure;
  `cross_run_signals`'s line-window join is left alone, being intrinsically file-keyed.
- **A run3 that never reviewed the file can no longer corroborate a "fixed" close (#1807,
  DAT-1268532600).** Stage 1 (`skill/scripts/reconcile.py diff`) read "no run3 record on this (file,
  panel)" as evidence of a fix, and its two whole-run guards only fired when run3 was EMPTY or
  shared no path at all with run2 -- so a NARROWER re-run (`--scope-file a.py`, one directory, one
  group, a PR diff) overlaps on a single path, defeats both, and every still-unfixed finding on the
  files it never opened landed in the `closed` cohort, which `scripts/reconcile_apply.py apply
  --confirm-close` turns into a real GitHub close commented "**Reconciliation: fixed (area
  clear).**". That `(file, panel)`-clear read is now gated on ONE further thing, and only that
  thing: run3's own claim to have reviewed the file -- `groups[].files`, merged across the report
  and every part. Nothing stands in for the claim, a record on the file included: a record proves
  some scanner or cell read the path, not that the (file, panel) whose silence is read as a fix was
  reviewed. So the diff refuses three ways: a finding on a file run3 does not list goes to
  `ambiguous` (kept open), reading "<file> was not reviewed in run3 -- absence of findings is not a
  fix", or, when run3 does carry a record on that path, "run3 produced records on <file> but its
  report does not list it among the files it reviewed (groups[].files)" -- an under-stated
  `groups[].files` is a report-side bug, named rather than trusted; a run3 whose report states no
  files at all guards the whole run (`run3_files_unstated`); and a run3 whose report does not
  declare `meta.review_type: "repo"` -- a scoped review, an absent, empty or unreadable value, or a
  part contradicting it -- guards it too (`run3_not_repo_wide`). Missing information fails CLOSED,
  with no flag to opt back into the old reading. Stage 2 words every one of those refusals as
  "**Reconciliation: not corroborated.**", where it used to claim the area was still active and the
  finding probably re-worded -- which for a zero-record or path-drifted run3 was simply false.
  **Operator-visible:** a close now needs a repo-wide run3 that says what it looked at, and the
  summary names an active guard once on its own `guard:` line instead of only repeating it per
  finding; a run3 that is merely NARROWER by file list still closes the findings on the files it
  does list. Still open as follow-ups: #2084 -- a run3 that declared itself repo-wide but LOST cells
  (`meta.coverage.cells.missing_floor` non-empty, `summary.coverage_certified` false) still lists
  every file in `groups`, so it can corroborate closes on files no review cell actually reached; and
  #2087 -- the claim is per FILE and per RUN while the silence read as a fix is per `(file, panel)`,
  so a panel or tool axis that never ran on a listed file still reads as clear.
- **Three run-artifact readers in `synth/` no longer end a run on a file a target can pre-commit
  (#1811, #1812 — DAT-2808086775, DAT-3713947858, DAT-1553408299).** `coverage-*.json`,
  `dispatch-plan-driver.json` and the agent findings files are read back out of the run folder,
  which on the agentic path is globbed out of the SCANNED repository — and all three readers
  announced a "tolerant: never abort a run" contract their guards were narrower than. A deeply
  nested document raised `RecursionError` (a `RuntimeError`, so outside
  `except (OSError, ValueError)`) in every one of them, and nothing bounded the coverage read at
  all; a scalar dispatch plan (`5`, `true`, `null`, `1.5`) raised `TypeError` on the iteration that
  counts review cells; and the out-of-scope counter re-read the findings files with neither the
  parser nor the shape repair the canonical loader uses, so a fence-wrapped file — the shape run-9
  saw from 94 of 95 tool advisors — silently disclosed ZERO out-of-lane findings while the report
  ingested them, and a mistyped `location` (string, list, number) or a non-list `findings` raised
  out of `PlanInputs.load`. That second read now goes through `evidence.load_json_tolerant` and
  `normalize_finding`, the same two the first read uses, so these two readers of the same files
  cannot disagree about what the file IS or about what a row means. **Operator-visible:** a report
  that used to be lost after every dispatch had already been paid for is produced instead — the
  coverage file skipped and NAMED on stderr (its READ bounded to 1 MiB, so a symlink to a bigger
  file or to a character device is bounded too, not just one whose declared size is honest), the
  plan counted as 0 review cells and said so, the fence-wrapped file's out-of-lane findings
  actually counted, and one unusable finding row costing nothing but itself. Scope: these three
  readers. Sibling readers in `synth/plan.py`, `synth/cost.py` (`usage.json`) and
  `synth/integrity.py` still catch only `(OSError, ValueError)` (#2081), a skipped coverage record
  still fails OPEN on the floor audit rather than recording itself in `meta.integrity` (#2080), and
  a FIFO named like an artifact still blocks at `open()` (#2082) — follow-ups, not fixed here.
- **`--max-budget-usd` is re-read after every entry, not once per checkpoint (#1760,
  AGT-4265600920).** The cap was compared with the ledger exactly once per loop iteration, at the
  top and ahead of arming — and a checkpoint is ONE batch, so a whole review round (every pending
  cell, each charged at dispatch) launched before the cap was looked at a second time, where the
  guide promises launching stops once the ledger's cumulative reported cost crosses it. It is now
  the batch's THIRD stop rule, beside the host-outage and identical-launch-failure ones (#1721,
  #1732): the queue is cancelled the moment the ledger reaches the cap, whatever is already in
  flight drains, persists and is charged as usual, and the run still ends on the same terminal
  `--max-budget-usd X reached` error one iteration later, off the same gate and the same ledger. So
  the overshoot falls from the whole checkpoint to the pool — up to `--concurrency` launches
  already in flight, plus the one worker that can turn over while the loop is still ledgering the
  result that reached the cap, which is the bound an outage has. The predicate fails CLOSED on a
  ledger line whose cost cannot be read as money, because `iter_batch` reads a `stop` that raises
  as "carry on" — #1648's fail-open one level down. **Operator-visible:** the batch's stderr line
  names the rule that stopped it as `the --max-budget-usd cap`, where a cap used to be rendered as
  "0 host-class failure(s)" — a host to go and wait out.
- **Two prompt boundaries now bound the untrusted text they quote (#1752,
  AGT-1863884584 and AGT-2822331063).** A retry prompt quotes the rejected
  record's `attempt`, and the tool-aware review map quotes each tool hit's path,
  rule id and title. Both are written by something outside the run — the record
  is a file, and for `driver setup` it is a file at a FIXED path in the flat
  `.panopticon/` (`rejected/setup-scan-1.json`) that a target repo can commit;
  the hits come from scanner output, and `.panopticon/tools/*.sarif` is another
  path a target can commit — and both were interpolated with no type and no
  bound, beside neighbours that had one (`reason` at `REASON_CAP`, the 40-line
  `_TOOL_HITS_CAP`). A planted `attempt` put 10 kB of prose into the prompt, into
  `prompt_file`, and into the entry's `prior_rejection` stamp, which is hashed
  into the dispatch request; one hostile hit put 20 kB into a review prompt under
  "verified independently … do **not** re-file them", and forty put ~760 kB.
  `attempt` is now an int in `1..ATTEMPT_CAP` (99) or nothing at all — the block
  then reads "Your previous attempt was refused", with no number, because an
  unusable field must not be paraphrased into a claim about the run — and
  `prior_rejection` carries that same sanitized value, so the prompt and the
  request cannot disagree. The map's three untrusted columns go through one
  helper at the rendering boundary: `runio._prompt_safe`, whitespace collapse,
  and a per-column cap (200 / 120 / 200) whose cut is MARKED with `…`, so a
  truncated line cannot read as a complete one, and an empty column reads `?`.
  **Residual, filed separately:** the generic SARIF path still leaves control
  bytes in the ARTIFACT's `title`/`rule_id`/`category` (this fix cleans the
  prompt, not the normalization contract; #2069), and `.panopticon/tools/*.sarif`
  is still ingested with no run binding (#2070).
- **The guide now says where the second witness is spent (#1759, AGT-1456823651 /
  AGT-381210818).** A REJECTED advisor verdict was always settled by one advisor — the
  adversarial backup round is summoned only for primary-CONFIRMED findings in categories at or
  above `score_gate.BACKUP_FLOOR`, and the tool axis has no backup round at all — but the
  evidence chapter never stated the asymmetry or why it is deliberate. It does now, beside the
  sentence that says rejected claims keep their full advisor prose in `discarded_claims`.
- **A batch record names its MACHINE, and one record can be discarded without
  the run (#1912).** The owner stamp that `driver loop` recovers a crashed batch
  from carried the pid and `socket.gethostname()`, and a hostname is not a machine
  identity: on macOS the same laptop answers `mac.local`, `mac.lan` or a
  DHCP-assigned name depending on the network it woke up on, so a crash and the
  resume after it saw two different names — the resume read its own record as
  another machine's and offered `--reset`, the whole run of paid cells, as the
  only way forward. The record now carries a hardware machine id
  (`uuid.getnode()`, absent when that function falls back to its random
  multicast value) beside the hostname, and either id matching means this
  machine; a record from before the field, or one whose field is unusable, is
  judged by its hostname exactly as before. Comparing the first DNS label is
  deliberately NOT done — this repo lives on a mounted volume, so `mac.office`
  and `mac.home` really can be two machines sharing one run folder.
  **Operator-visible:** `driver loop --discard-batch N` is a new, narrow remedy
  for the two refusals that mean "the liveness question could not be answered"
  (another machine / no owner stamp). After confirming no other loop is working
  on the folder, it gives record `batch-N.json` exactly the rollback a dead
  owner's gets — artifacts deleted, entries ledgered as cancelled/rolled back,
  attempts refunded, record unlinked — and the invocation carries on with the
  rest of the run. It applies to that one number: a live owner still refuses (no
  flag can help), a dead one needs no acceptance, a second unreadable record
  still refuses, and an absent one is an error naming the folder. Both refusals
  now name `--discard-batch N` first and `--reset` second, the acceptance is
  recorded in `discarded-batches.json` in the run folder (with the owner stamp as
  found) and counted on the run manifest, and `--discard-batch` with `--reset` is
  refused as contradictory.
- **An unenforced claude launch now denies the tools a reviewer must not hold
  (#1753, AGT-4053314873).** An `--agent` launch lands in a registered shell
  whose `tools:` frontmatter the host enforces; the `--model` fall-through
  binds no shell, and `--setting-sources user` deliberately keeps the
  OPERATOR's user-scope `permissions.allow` — so a `Bash(*)` convenience rule
  in the operator's own settings reached a reviewer whose job is reading
  hostile content. That argv now carries
  `runners/claude.UNENFORCED_DENIED_TOOLS` — 24 names, grouped by what each
  would hand a reviewer: code execution, delegation, egress and off-machine
  publication, the write tools no reviewer role is granted, and the two
  read tools its `Read|Grep|Glob` matcher never sees — and deny rules beat
  allow rules, which is the point. **Measured on 2.1.276, and the reason for
  the `=` form:** `--disallowedTools` is VARIADIC, so the space form eats every
  following non-flag token including the prompt — `claude -p --output-format
  json --max-turns 2 --disallowedTools Bash "<prompt>"` exits 1 with no
  envelope and "Input must be provided either through stdin or as a prompt
  argument" — while `--disallowedTools=Bash,Glob "<prompt>"` runs and the
  reviewer reports "I have Read available; Bash and Glob are not in my current
  tool set". One token cannot swallow a neighbour, wherever it is placed. The
  ENFORCED argv is byte-identical to before: it is measured behaviour and its
  shell is already the control. **Residual:** a tool name this list has not
  heard of that the operator has allowed at user scope — a CLI upgrade is how
  one arrives. MCP tools are not part of it, since the same argv passes
  `--strict-mcp-config` with no `--mcp-config`.
- **`driver setup` refuses an unenforceable setup-scan (#1737, AGT-B1D).** The
  one dispatch that reads the whole untrusted tree was the only role with no
  registered shell: its tool grant was whatever the host hands a
  general-purpose agent, and the template's `Read, Grep, Glob` travelled as
  advisory prose in the brief. `setup_scan` is a driver role now, so
  `--emit-host-agents` writes `panopticon-setup-scan` for every host that
  registers shells (tools `Read, Grep, Glob`; **no bound model** — the
  session's own model runs the classification, R-F4-2), `registered-shell-tools`
  proves it grants no Bash, and the `scan` checkpoint dispatches that shell and
  only that one. `enforced` is derived from this invocation's measured posture
  like every other dispatch, and both entrypoints — `driver setup` as much as
  `driver loop --setup` — probe the host for themselves before the gate reads
  the evidence. **Operator-visible:** on a machine that has not registered its
  shells, `driver setup` now stops and names two remedies —
  `python3 skill/scripts/dispatch.py --emit-host-agents <host>` (the fix) or
  `--allow-unenforced` (the acceptance, recorded in
  `.panopticon/setup-unenforced-ack.json` and discarded once the posture
  proves enforcement). Registering the shells is a one-time step; until it is
  done `tool_policy_enforced` reads REFUTED for review runs too, which is the
  registry honestly reporting itself incomplete. The refusal names the remedy
  that can actually change the answer: emitting shells where the capability is
  REFUTED, and `driver loop --setup --host <h> --mode headless` where nothing
  measured it at all — on Codex that is the ONLY invocation that can, since its
  tool-policy probe needs a headless settings path and `driver setup` has no
  `--mode`. Probing costs no paid turn and, Kimi's `kimi --version` and `kimi doctor` reads aside,
  launches no host CLI at all: everything `driver setup` measures is a
  filesystem read.
- **`usage_ledger` follows the mode.** The probe is now `usage-source` (was
  `transcript-dir`): in headless mode it measures the launch envelope path —
  a run folder that can hold `dispatch-ledger.jsonl`, the host CLI on PATH,
  that CLI's `--help` advertising the runner's own `ENVELOPE_FLAGS` (`-p`,
  `--output-format`; an executable merely named `claude` is refuted), and,
  once launches are ledgered, their envelopes having carried usage — and never
  consults transcripts; in session mode it measures the session's transcript
  directory exactly as before. A headless run launched from any directory
  without transcripts (every fresh target) used to be *refuted* while its
  ledger was exact. The `--help` interrogation goes through the runner's own
  launcher, the seam the suite refuses real launches at.
  `runners.base.LEDGER_FILE` is the one owner of the ledger's name (the
  `Ledger` and `usage.json`'s `source` both read it); the remedy line names
  both modes' fixes.
- **`driver loop --reset` resets once.** The flag reached `driver.run` on every
  iteration, so each one cleared the run folder and re-minted the manifest and
  the loop re-launched its first checkpoint until `--max-iterations` (this
  branch's second real run: the same three scouts ten times). The first call
  consumes it.
- **`prompt_file` is granted to the entry's read scope.** The guide let a host
  point an agent at `prompt_file` (marker line first, pointer second), but every
  entry's `scope.reads` was empty, so the read guard denied the agent its own
  prompt. Stamping the file now grants it through `reads`.
- **The SEC cell may read the checklist its prompt points at.** The first real
  headless run's ledger recorded the SEC reviewer's Read of
  `skill/reference/security-checklists.md` as a denial: the prompt named the
  file, the scope did not. `review._cell_reads` grants it through `reads`,
  from the one path the pointer is rendered from.
- **Session-mode dispatch on Claude Code is templated.** `skill/workflows/dispatch.js`
  runs one workflow subagent per pending entry — inside its registered shell
  when the entry is enforced, on the entry's model otherwise — marker line
  first, and returns replies keyed by id, a skipped or dead subagent under
  `missing`; SKILL.md mandates it over one-off Agent calls. The read-guard
  probe's round trip now also binds a fake subagent through the Workflow
  transcript layout (16 rows).
- **The suite refuses the real `claude` binary by default.**
  `runners.claude.DEFAULT_RUNNER` is read at construction and `tests/conftest.py`
  swaps it for a refusal on every test (was per-test discipline; #1616); only a
  launcher a test injects explicitly runs, and none injects the real one. The
  same file now also points `HOME` at one throwaway directory for the whole
  process, before the registry expands `~`, so no probe or test reads the
  operator's real `~/.claude`.
- **`Glob`'s pattern is adjudicated (#1917).** Both read guards decided a
  `Glob` on its `path` alone, and the pattern is a PATH pattern expanded
  against it, so `Glob(path=<granted dir>, pattern="../Src/*")` could name
  entries outside the `dirs` grant — names, not content, since a following
  `Read` still meets the per-file rule, but it was the one read primitive whose
  second argument nothing looked at. Over a granted directory a pattern that is
  absent, empty, non-string, absolute, `~`-rooted or holds a `..` segment is now
  denied. `Grep`'s pattern is a regex over content and stays unadjudicated.
- **In-tree hard links keep their directory `Grep` (#1917).** The walk behind a
  directory read grant recorded every regular file with `st_nlink > 1`, so a
  `cp -al` fixture or a pnpm store — whose links all sit inside the review
  root, naming content the grant already covers — denied every directory
  `Grep`/`Glob` above it for nothing. It now counts the in-tree names of each
  inode and records a file only when its link count EXCEEDS them. A `git clone
  --local` target is deliberately NOT cleared: its links name the source
  repository's objects, it still overflows the cap and still loses its
  directory `Grep`, with `--no-hardlinks` named on stderr as the remedy.
  **Operator-visible:** the walk is now always complete (the count is only
  known at the end), so `CAP` bounds the findings rather than the files walked.
- **`read-guard-armed` measures the planted hard link (#1917).** The Claude
  readiness probe now does what the Codex one has done since #1642: it plants a
  hard link inside a directory grant naming a file outside it, records it with
  the driver's own walker, and requires the directory `Grep` to be refused **by
  the hard-link rule** rather than merely denied. A volume that cannot plant a
  link — or that plants one and then reports `st_nlink=1`, as some FUSE and
  network mounts do — makes that sub-check `unknown` instead of refuting a
  healthy host.
- **The guide is an index plus one chapter per section.**
  `skill/docs/PANOPTICON.md` keeps Overview, Required sub-skills, Modes and
  Global flags plus a Contents list; each H2 lives in `skill/docs/guide/`
  (`docs/guide` is symlinked onto it), wrapped at 100 columns with no prose
  changed. `driver readiness`'s `guide` row is true only when every chapter
  file is present (`hosts.guide_documents()`), and its remedy names the
  missing ones.

### 5.2 grouping engine, plan 1

Setup now front-loads the grouping work so every later run reuses it
(spec: panopticon-docs `superpowers/specs/2026-09-06-panopticon-5.2-grouping-engine-design.md`).

- **Catalogs, full prose:** the capability roster grows from the R1 13 to 45
  entries harvested from the 5.2.0 vocab panel (>= 10 repos each), every entry
  carrying `definition`/`boundary`/`aliases`/`examples`; a 9-entry **layer**
  catalog (`layer_vocabulary.yml`) for splitting one oversize vertical; a
  `tests_catalog.yml` for the test-tree seeds. Both catalogs render into the
  setup-scan brief in full — the calibrated prose finally reaches the
  classifier (#1500). Proposed labels normalize through aliases. The reserved
  names `Tests`, `Commons`, `Ungrouped` and `Core` may not be catalog entries,
  aliases, or proposed layers; a proposal may name a `Tests` group (a committed
  `Tests` suppresses the run-time sweep) but not `Commons` or `Ungrouped`,
  which the engine mints.
- **Proposal v2:** per group, optional `layers` (`{layer, match}`) and a
  `profile` (`purpose`, `surfaces`, `entry_points`, `trust_boundaries`);
  `custom:` groups and catalog entries without an affinity row get their
  review floor from the profile's surfaces (#1490 for setup-time groups).
- **Size policy (stage 3)** — superseded by #1681, which moved both keys out of
  `.panopticon/config.json` and under `settings:` in the root `panopticon.yml`:
  cap = `--max-per-group` > `config.json
  max_per_group` > 48; ceiling = `--max-groups` > `config.json max_groups` >
  `max(4, 2 * ceil(code_files / cap))`. A layer under 6 files merges back, a
  vertical over the cap splits by its layers (residual `Core`), over the
  ceiling the smallest layers collapse first, verticals are never merged.
  Committed groups always win; the outcome is written to `setup-report.md`
  / `setup-report.json`.
- **Setup engine fixes (from the first 5.2 self-scan, run-11):** the ceiling
  budgets CODE leaves only — `Tests` and the Commons categories hold exactly
  the files its numerator subtracts, so charging them to it made any repo of
  <= 96 code files with two verticals "over ceiling" by construction and told
  the owner to merge verticals (#1506). `chunk_files` packs to decided sizes,
  so an oversize group splits into exactly `ceil(files / cap)` near-equal
  chunks whatever its directory shape — it used to emit a phantom cell, and a
  starved trailing chunk, depending only on directory names (#1503). The
  Commons `CI` category claims the top level of `.github` (`*.yml`, `*.yaml`,
  `*.sh`, `*.json`), so `labels.yml` and friends stop reading as a catalog
  coverage gap (#1508). Globs: a trailing-slash directory pattern (`docs/`)
  now compiles as gitignore reads it instead of silently matching nothing,
  and a character class (`*.[ch]`) is refused at validation time instead of
  being escaped into a literal that claims the wrong files (#1501).
- **Tests axis:** a vertical's wildcard `tests` glob is scoped (under its
  `match` dirs or naming the vertical/an alias); the cross-cutting test trees
  form a `Tests` group last, at run time, from the leftovers.
- **Stage 1 spine:** `setup-spine.json` — depth-2 tree, languages, manifests
  and frameworks, already-claimed counts, test trees and the size arithmetic,
  bounded and sanitized (#1120) — is computed once with the sizes pinned in
  `setup-manifest.json` and rendered into the brief.
- **Compatibility (5.1 -> 5.2)** — superseded by #1681: the schema below is
  unchanged, but the file moved to the root `panopticon.yml` under a `groups:`
  key, so an upgrade now runs `driver migrate-config` rather than nothing. The
  original note: the `groups.yml` schema is unchanged and a
  5.1 setup proposal still validates; re-running `driver setup` is optional
  and never overwrites a committed `groups.yml`. Three run-time behaviours DO
  change without re-running setup: a wildcard `tests:` glob (`**/*_test.go`)
  is scoped to the vertical's own directories and files that name it (the
  files it used to credit elsewhere are reported once, to stderr and
  `scoped_tests_warnings`); leftover test-tree files sweep into a `Tests`
  group; a committed `Tests` (or `Tests:*`) suppresses that sweep. Escape
  hatch when the old crediting was intended: move the glob from `tests:` to
  `match:`.
- Deferred: `driver run --max-per-group` still chunks at run time and does
  not read `config.json`; the durable profile (`profiles.yml`) and the scout
  short-circuit, and `--seats` calibration, are plan 2.

## 5.1.0 — Measurement

The release where the scanner's own numbers became worth reading. 231 commits,
37 issues.

- **A grade that discriminates:** the max-severity rollup had SATURATED — ten Ds
  and one F across eleven runs, unable to tell any two codebases apart. It is
  replaced by a bounded health index (#1473, #1456, #1146).
- **A cost ledger that reproduces:** `meta.cost.tokens` goes from usually-null to
  collected automatically, over a window bounded at BOTH ends, so a run's ledger
  still reproduces after the fact (#1450, #1453, #1494).
- **Grouping becomes controllable rather than implicit:** `--max-per-group` is
  exposed and defaulted to 48 after a measured cap series (#1462, #1488),
  subgroups roll up to their parent in the report (#1305), and a chunk states its
  parentage instead of having it inferred from its name (#1480).
- **Per-run folders** (#1130) and **X0X catalog-gap emission** (#1132) land as
  planned. Tool-aware review ships as a SEC-cell proof of concept (#1307); the
  full treatment is deferred to 5.2 (#1131).
- **The tool axis is repaired end to end:** dependency-check no longer certifies
  off a build file alone (#1474), a tool verdict is keyed to its dispatched cell
  rather than an echoed id (#1475), and the void gosec axes were re-measured
  rather than caveated (#1477).
- **The remaining 136 fixes** are self-scan remediation from runs 6-10, plus the
  calibration apparatus that made five targets measurable — including two
  pre-registered predictions, one of which failed and was recorded as failed.

## 5.0.1 — Honest instrumentation

The first 5.0 point release: the residuals surfaced by the BursarBuddy
calibration and the 5.0 PR sweep, all keeping the pipeline's self-reporting and
gating honest.

- **Honest cost ledger:** `meta.cost` enumerates every 5.0 driver dispatch class
  from its own on-disk artifact — review cells, verify primary/backup, the tool
  round, and the scan — instead of only scout + a lumped advisor row (#1030).
- **Cheaper verify:** the second-witness backup re-reads only its scoped claims'
  files (not the whole cell), and the per-finding tool-advisor runs on a lighter
  model — the biggest cost lever, with zero coverage loss (#1029).
- **Honest tool certification:** coverage certifies against the runner's
  deterministic adapter manifest (`selected/produced/missing`), not the scout's
  free-form tool list, so a scout naming an absent/inapplicable tool no longer
  sinks the gate (#1031); `eslint-security` reports empty-valid on a
  nothing-to-lint target instead of a skip (#984).
- **Nightly image health:** a push-triggered keep-alive re-enables the
  `panopticon-tools` schedule, and a freshness heartbeat fails loudly on a stale
  image (#1032).
- **Driver robustness:** the clean-tree tamper guard reads `git status -z` and
  checks both rename endpoints, plus atomic manifest writes, spawn-error
  wrapping, and a tools crash-vs-skip marker (#1033).
- **OCRDb consumer & matrix hardening:** a distinct exit code for a corrupt
  bundle, a `ZZZ-X0X` sentinel for a domainless code, `code_domain_mismatch`
  disclosure, and the `{criteria}` advisor lens — the domain-advisor now grades
  against a code's explicit pass/fail criteria where defined (#1034, #1035).
- **Config dedup:** `model_resolver` is the single owner of the host
  role→model map; the duplicate `EMIT_MODEL_POLICY` is retired (#1036).
- **Severity discipline:** an explicit CRITICAL-vs-HIGH bar in the reviewer
  prompt so CRITICAL is earned, not defaulted-to (#1038).
- **OCRDb feedback groundwork:** an `x0x-report-schema.json` — Panopticon's
  catalog-gap findings as candidate records for OCRDb's new-code pool (schema
  only; emission wires up in 5.1).

## 5.0.0 — The matrix flagship

- Review is now a single resumable **driver** (`skill/scripts/driver.py`,
  subcommands `setup`/`run`/`next`) that the host drives through a status
  protocol; the legacy orchestrator is retired (P6 collapse). Phases:
  discovery → coverage → tools → review → verify → synthesize → validate.
- **Coverage:** per-group `scout` profiles widen a committed capability floor;
  the universal-tier floor `{COD,DAT,TST,ARC}` is injected but **surface-gated**
  per group — a testless / db-free / single-module group drops the floor cells
  it has nothing to review, disclosed at `global_floor_suppressed` (#5.0-19).
- **Verify:** every finding is adjudicated by an independent advisor; gate-
  eligible findings get a second (backup) witness, and deterministic tool
  (SARIF) findings are routed through a per-finding advisor so they can reach
  `tool_confirmed` and stop forcing spurious `INCONCLUSIVE` (#5.0-03).
- **Integrity:** driver-path anti-tamper controls are wired —
  `dispatch-plan-driver.json` declares every review cell (undeclared-file
  reconcile) and `out-file-hashes.json` snapshots each cell's bytes at the
  review→verify boundary (content-substitution check) (#5.0-16).
- **Enforcement:** fan-out reviewers/advisors hold a write-guarded, single-file
  `Write`; hostile-target path confinement and status-protocol crash hardening
  across the #1014–1027 series.
- **Reporting:** every report carries `meta.cost` (dispatch ledger) and
  `meta.integrity`; the CI gate keys on `summary.gate` + `summary.coverage_certified`.
- Validated end-to-end against the BursarBuddy answer-key corpus: recall 8/11,
  precision 1.0, perfect decoy discrimination, all controls firing on a real
  hostile target.

## 4.3.2 — 4.x freeze closer

- Added `meta.cost` dispatch ledger — `{phase, role, model, count}` rows derived
  from scout profiles, dispatch-plan union, and verify queue, plus a `tokens`
  slot reserved for host-reported usage.
- Fixed a ledger bug: `dispatch.build_plan` stamped `security_mode` on
  `lens_sweep` but omitted it from `panel_review`, so `plan_contract` rejected
  every plan with a panel and synthesize silently dropped all fan-out rows.

## 4.3.1 — External review point release

- Path-variant clustering: `evidence.norm_path` is the single owner of finding-path
  normalization so prefix/backslash dressing cannot split clusters.
- Delta discovery uses `--find-renames` for rename-semantics parity with
  `diff_map.hunk_map`.
- Un-loadable verdicts count as a gate-relevant coverage gap: a PASS with lost
  verdicts reads `INCONCLUSIVE`.

## 4.3.0 — 4.x series wrap

- Codex host support: `codex` model profiles, `--emit-host-agents codex`, and
  codex-runner wiring.
- Added `meta.integrity.empty_dispatch_plans` to the certification gate.

## 4.2.0 — Tool-policy enforcement

- Uniform read-only/return-JSON role contracts for every reviewer role.
- `--emit-host-agents` generates registered enforcement shells (claude/kimi
  dialects) from host-neutral templates.
- Per-role `enforced` plan entries dispatched via `subagent_type`;
  `meta.coverage.tool_policy_mode` records the runtime posture.
- Added clean-tree check in the validate step.

## 4.1.0 — Claude Code port

- Deterministic rendered prompts: dispatch-plan entries carry `prompt`, and
  `--render-advisor` renders verify-queue entries.
- Agent templates get host-neutral frontmatter (`tool_policy` as data);
  advisory-by-prompt on raw-prompt hosts.
- Explicit host selection (`--host`) with fixed env fallback (`CLAUDECODE`).

## 4.0.0 — Epistemics core

- Two-axis severity × evidence model: severity is never mutated; evidence.status
  is the pipeline verdict.
- Verification moved out of synthesize into an orchestrator-dispatched verify
  phase (`--emit-verify-queue` → advisor fan-out → `--verdicts-dir`).
- Gate/grades key on confirmed evidence by default, with `--gate-unverified` opt-in.
- Reinforced (tool+agent) findings gate as `tool_confirmed`; legacy confidence
  bumps removed.

## 3.0.0 — Multi-model reviewer dispatch

- Added role-based dispatch layer: `scout`, `lens_sweep`, `panel_review`, `advisor`.
- Added `scripts/model_resolver.py` for cross-platform model selection (Kimi / Claude / OpenRouter).
- Added `scripts/depth_planner.py` for depth-aware lens spawning.
- Added `scripts/dispatch.py` to emit `DispatchPlan` JSON for agent fan-out.
- Added `scripts/synthesize.py` advisor trigger and verdict application.
- Added Kimi Code custom agent files under `agents/`.
- Updated `SKILL.md` frontmatter and fan-out step.
- Added CI workflows for tests, lint, CodeQL, and full static-analysis scans.
- Updated `pyproject.toml` with project metadata; added `LICENSE`, `README.md`, `CODEOWNERS`, `CONTRIBUTORS.md`, `CONTRIBUTING.md`.

## Earlier releases

See [DEVELOPMENT.md](DEVELOPMENT.md) for the detailed pre-3.x version history.

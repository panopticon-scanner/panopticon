## Driver run-loop (5.0)

The 5.0 driver (`skill/scripts/driver.py`) runs every mode from Modes above — whole-repo
committed-matrix review and `-f`/`-d`/`-g`/`--files` scope — as one resumable state machine;
the host drives it through its status protocol.

**Delta review was withdrawn in 5.4 (#3735) and its code removed in 5.5 (#3736).** `--pr`,
`--changes` (`-c`), `--base`, `--gate-scope` and `--diff-context` are still parsed on `run`, `loop`,
`readiness` and `persist`, so that each is refused by name, whatever value it is given, before a
root is resolved or a file written (exit 2, one message). A run folder that was started as a delta
review is refused on resume with the same reason; `--reset` discards it. `discovery.py` and
`synthesize.py`, run by hand, refuse their delta flags the same way. Nothing reads or writes
`diff-hunks.json`, no PR worktree is created, and panopticon makes no Git write to a target
repository.

**Installed-flow substitution (#495):** `skill/` in every command below means THIS SKILL'S INSTALL
DIRECTORY — literally `skill/` inside the panopticon repo, or the absolute path you installed it to
elsewhere (e.g. `~/.<agent-config>/skills/panopticon/`). Run every command from the TARGET repo root
regardless — `.panopticon/` artifacts and the write-guard resolve against cwd; only the script path
substitutes. When the installed skill and a `skill/` in the target are different copies (for
example, `~/.claude/skills/panopticon` is a symlink into another checkout), the copy you run decides
the rules and prompts, and the target only supplies what is reviewed: use the installed copy to review
a project, and the target's own `skill/` to test changes to panopticon itself.

The host contract (5.2, plan 6):

- **Headless (default):** `python3 skill/scripts/driver.py loop <target> [flags]` from the target
  repo root. One process runs the whole review: it calls the engine in-process, and at every
  checkpoint arms the guards, runs each entry through the host's runner
  (`skill/scripts/runners/<host>.py` — `claude -p` per entry for Claude, `codex exec` for Codex,
  `kimi -p` per entry for Kimi), tears the guards down, and calls the engine again until `complete`,
  `error` or `paused`. Read the report. Replies are persisted, ledgered and counted into
  `usage.json` **as each entry completes**, not when the batch does (#1636): the entries in a
  checkpoint run concurrently and finish out of order, each one printing a
  `driver loop: <id> done (<ms> ms, <k>/<n>)` progress line on stderr as it lands, so a crash, a
  `kill -9` or a compaction mid-batch keeps everything a batch that had already CLOSED had finished,
  and re-running resumes from disk without repeating those; what the killed batch itself had in
  flight is taken back on the next run rather than left half-done (#1698, below). **Ctrl-C keeps
  more than that** (#1662, #3349): it means complete stoppage, and cancellation of what had not yet
  settled. No entry still queued is launched. Every running child is terminated before anything
  else, and as a whole **process group** (SIGTERM to the group, then SIGKILL to whatever has not
  exited within one shared grace window). All three shipped runners register their children for this
  (#1575): Claude, Codex and Kimi launch through the seam's own `HostRunner.launch`, a `Popen` with
  `start_new_session=True`, so each CLI leads its own group and one signal reaches the workers it
  spawned rather than only its own pid. That no longer depends on the terminal's process-group
  SIGINT — which a Ctrl-C at a terminal does deliver, but a Ctrl-C sent to the loop process alone
  does not, and which was the only thing reaching those children while the runners launched through
  a blocking `subprocess.run` that hands back no handle. The same group kill bounds a per-entry
  **timeout**: `--entry-timeout` now ends the tree, not just the CLI at the root of it. Both guards
  then come down **before** any artifact is deleted, so a child that outlived either route is denied
  its write rather than allowed to re-create what is being rolled back. The batch's entries then
  fall into three cases. An entry whose reply was persisted (or refused and retained) **and** whose
  real ledger row this process appended has **settled**, and is kept exactly as a batch that closed
  cleanly keeps it: a success keeps its artifact, its row and its spend, and is done; a failure keeps
  its row, its retained reply and its attempt charge, and is retried on the next `driver loop` as it
  would have been anyway (a host-class failure's charge is given back, as a clean close gives it
  back). Which entries settled is the controller's own memory of the rows it appended — never read
  back from a file in the reviewed tree. Every other entry, in flight or never launched, is
  **unfinished**: it is written to the ledger as a `cancelled` row at the interrupt's own timestamp,
  with `cost_usd: null` and `ok: false`, so `total_cost`, `usage.json` and the usage probe read what
  they always did; the artifacts it had written are deleted **as a unit**; and its attempt is given
  back, because an operator's interrupt is not a cell failing. The deletion goes by the list in
  `runs/<tag>/batch-<n>.json` — which the loop writes before its first launch, narrows to the
  unfinished entries and flags in ONE write before it deletes anything, and removes when the batch
  ends — never by a glob over the run folder, so a record still on disk is a batch that ended
  NEITHER way, and the next `driver loop` is what settles it (below). That next `driver loop`
  resumes the interrupted **phase** where it stopped, dispatching only the unfinished entries and the
  settled failures owed a retry; phases completed before it are untouched, and `usage.json` keeps
  whatever spend the host had already reported, because spend is a fact and is never rolled back.
  The run ends `error` with a message beginning `interrupted:` that says how many of how many
  entries had settled and were kept, and how many unfinished entries were rolled back to the
  checkpoint. To discard the **whole** run instead, re-run with `--reset`.
- **Session mode:** `driver loop --mode session <target>`, and the automatic fallback. When no
  headless runner exists for the host — every host but Claude, Codex and Kimi today, `generic`
  included — the loop degrades to session mode on its own and says so on stderr; pass
  `--mode headless` to require a runner instead, which on such a host is an `error` naming the
  missing `runners/<host>.py`. Either way, or when you simply want to dispatch the agents yourself,
  the loop prints a `dispatch` status naming the pending entry ids and each entry's `prompt_file`,
  leaves the guards armed, and exits 0. A status may also carry a `warnings` list (#3798: the
  readiness phase's warn rows, such as advisory data older than 7 days): show each one to the
  operator before you dispatch anything; a warning does not stop the run, so go on unless the
  operator stops it. Cross-reference those ids against the request file the
  status's own `dispatch_request` field names — read the field, never a fixed path: a review's
  request is per-run (`.panopticon/runs/<tag>/dispatch-request.json`) and `--setup`'s is its own
  top-level `.panopticon/setup-dispatch-request.json`. On Claude Code, run those entries with the
  shipped workflow `skill/workflows/dispatch.js` (`skill/SKILL.md` names the call; it is the
  mandated, templated path — not one-off Agent calls; its enforced/agentType branch, marker-first
  prompt and reply routing are pinned by `tests/test_dispatch_workflow_script.py`, run through a
  small Node harness rather than left untested as Workflow-tool source usually is; the workflow also
  validates the batch BEFORE it launches anything, so an entry marked `enforced` naming no
  registered shell in `agent` refuses the whole batch instead of quietly running as an unenforced
  subagent while the run's accounting calls it enforced, #1783 — and so does the mirror, an entry
  that is NOT `enforced` but names a shell in `agent` at all: the loop sets `agent` to null on
  those, so a name on one is a claim the run never made, and it used to run on the entry's `model`
  with no shell, no refusal and no log line, #2166). Both refusals, and the marker and `prompt_file`
  ones beside them, print the entry id through `JSON.stringify`, so a control character, an ANSI
  escape or a newline in a target-written id reaches your terminal as an escape sequence rather than
  as bytes it acts on. On another host, dispatch them however that host likes — but
  whatever text you dispatch an agent with must begin with
  `entry["marker"]` (`panopticon-entry: <id>`, the first line of `entry["prompt"]`): it already does
  when you pass `entry["prompt"]` verbatim; if you point the agent at `prompt_file` instead, put the
  marker line first and the pointer second — the file is granted to the entry's read scope
  (`scope.reads`, stamped alongside `prompt_file`), so the guard allows that read; `reads` is the
  entry's extra-file allowance, and a builder may grant more there (a SEC cell's prompt points at
  `skill/reference/security-checklists.md`, which its `reads` carries too). On Claude, this is how
  session mode binds an agent to its entry — the read guard reads the marker back from the agent's
  own transcript when `PANOPTICON_ENTRY_ID` is not in its environment (headless mode binds through
  that env var instead, so no marker is needed there); an agent dispatched without the marker is
  denied every read, with a reason naming it. Codex's manual-session posture remains unproven: its
  headless runner supplies the controls described below. Pipe each **return-persist** reply into
  `driver persist <id> --file <reply.txt>` (fully:
  `python3 skill/scripts/driver.py persist <id> --file <reply.txt>`), then re-run
  `driver loop --mode session <target>` with the same flags. Under `--setup`, BOTH commands need
  `--setup` too, so they resolve setup's namespace rather than the review's — the printed status's
  `persist` and `then` hints already carry it.
  The loop **refuses to advance** until the
  entries' out files exist on disk and pass the phase's own done predicate — a re-entry with nothing
  done re-emits the same set; there is no way to advance on a claim.
  A re-entry **does not spend a dispatch** (#3740): an entry emitted again with nothing changed on
  disk since it was handed out is the same dispatch, and its three-dispatch retry budget is charged
  once. The next dispatch is charged when the last one has ended: an output landed and the entry is
  still pending (a findings file the controller would not take), or `driver persist` refused its
  reply. The status and the printed batch carry `dispatches`, per pending entry:
  `{"left": <dispatches its budget still allows>, "reemitted": <times it was emitted again
  unchanged>}`, and the message names each entry "re-emitted N times, unchanged since handed out".
  **The limit:** an agent that returns and writes nothing looks, on disk, like one that has not
  finished, so in session mode it is never charged and the retry budget does not bound it. Your own
  loop does: an entry whose `reemitted` keeps growing after its agent has returned is stuck, and is
  yours to stop. The same holds for a reply `driver persist` refuses **without keeping it**: an
  empty reply, or one whose record under `rejected/` could not be written, leaves nothing on disk,
  so it is not charged either.
  `driver persist` exits 1 for a reply it refuses and 2 when it cannot judge one at all: first
  contact halts, or a read of the run's own fails, such as an OCRDb catalog that cannot be read
  (#3881; the check of a backup reply reads it). On 2 it prints one line, writes and keeps
  nothing, and charges nothing: put the install right and persist the same reply again.
- **`driver readiness [target] [run flags] [--json]` is the preflight, and it is not part of the
  loop.** Run it before you launch anything. It writes nothing under the target and launches nothing
  — host CLIs are located with `shutil.which` and never started, and the Docker probe is the
  readiness phase's own — and prints ONE compact document (a table, or the object under `--json`):
  `guide` (the absolute path of `PANOPTICON.md` inside this install, and whether it exists),
  `dependencies` (the Python packages a run imports, which are missing, and the `pip install` that
  fixes it), `sub_skills` (each required `superpowers:*` sub-skill and where it was found, or null),
  `matrix` (the resolved config path, plus groups, code files and test files from the committed
  `panopticon.yml`, or the remedy when there is none), `existing_run` (the tag of the run this
  checkout's own manifest names — never the `runs/latest` symlink, which the target can write —
  the last state recorded for that run — `complete`, `checkpoint`, `error`, `started` for a run
  folder that has recorded none of those yet, and `none` for no run of this checkout, which is
  also what a run folder the target shipped reads as — and how
  many dispatch entries are still pending, or `null` when that run's request no longer matches the
  hash its manifest recorded, in which case the row says why), `cli` (each host whose registry row
  names a headless binary, plus the selected host always, and whether it is on PATH), `tools_image`
  (the daemon, the image, and the same copy-pasteable remedy the readiness checkpoint refuses with)
  and `capabilities` (what the stored run MEASURED, read back from that run's
  `host-capabilities.json`, never re-probed; shown only when a run in this checkout wrote the
  manifest that names the folder, that run measured the host this document is about and `--reset`
  is not given, and `not measured` otherwise, because a posture the target shipped, another
  host's, or one `--reset` discards, is not this run's; the `tool-findings` and `egress-proxy`
  rows read the stored run by the same rule). The host the document is ABOUT is resolved
  by `runio.resolve_host` — the very function `driver loop` asks, in the same order: `--host`, else
  this run's manifest, else the driver's default. So a BARE `driver readiness <target>` reports on
  the same host a bare `driver loop <target>` would drive, and `selected_from` (`"--host"` |
  `"manifest"` | `"default"`, echoed in the table header) says which of the three answered. Gating
  rows are `guide`, `dependencies`, `matrix`, `tools_image` and the resolved host's own `cli` row,
  marked `→` in the table: `driver loop` resolves a host to headless whenever
  `skill/scripts/runners/<H>.py` exists, which is a fact about this repo and not about this machine,
  so a binary that is not there is a
  loop that cannot start, and the row's remedy names both ways out (install it, or
  `driver loop --host H --mode session`). Claude is the exception: a run refuses a Claude host
  when the `claude` on PATH is below Claude Code 2.1.295, or has no version it can read. It measures
  that binary, not the running session, so with no `claude` on PATH session mode is refused too, and
  the remedy is to install Claude Code 2.1.295 or later. A run pins the path PATH resolved `claude`
  to, and refuses a later launch if PATH then resolves it to a different file path; a file replaced in
  place, at the same path, is not detected. A resolved host that names no CLI of ours — `generic` —
  passes: session mode needs no binary. Every OTHER host's `cli` row, and every `sub_skills` row, is
  reported and never gates — session mode and the built-in defaults in SKILL.md's Dependencies
  section respectively cover them. A row with nothing to remedy carries `null` there and renders
  blank; only the three rows nothing is checked against render `--`. Exit 0 when nothing gating
  fails, 1 otherwise — `driver readiness && driver loop`.
  Since the guide became an index plus chapters (2026-09-24), that `guide` row's `exists` is true
  only when every chapter file is present too, and its remedy names the ones that are not.
  **It takes `driver loop`'s flags (#3233)**, so `driver readiness . --security redteam && driver
  loop . --security redteam` is one argv twice, and a `run_plan` object reports what that run would
  meet. Every row is informational and none moves the exit code: `flags` (what the run would use;
  `--reset` is reported, never acted on), `gate` (the threshold the run would use, `critical` when
  no `--fail-on` is given or committed; `WARN` only for `--fail-on off`, because the run would end
  `gate: OFF`), `groups` (discovery run into a temp directory: committed
  leaves and their chunks, plus what it derives, such as `Commons`, `Docs` and `Tests`), `shells`
  (the registered enforcement shells compared byte for byte with a fresh render into a temp directory), `enforcement`
  (`tool_policy_enforced` from the registered shells with no launch; whether the loop will stop for
  `--allow-unenforced` is never answered, because `artifact_write_guard` is measured by one launch on
  the first run), `tool-findings` (how many tool findings will each get an advisor: unknown until the
  tools phase runs, and counted on a resume whose scan already ran; the tools phase prints the same
  count when it ends, labelled "before review merges"), `online-tools` (the adapters withheld without
  `--online`) and `install` (which copy of the skill is running, and any other copy the target's
  `skill/` or `~/.claude/skills/panopticon` resolves to).
- **The loop's first step is the readiness checkpoint.** Before any paid dispatch — before the loop
  arms a guard or runs an entry — the engine runs `readiness` (below). (It is not the very first
  thing the process does: `driver run` establishes the host capability posture first, which on a
  host whose probes interrogate its CLI costs a `--help`-class launch. Readiness itself launches
  nothing, and nothing is *dispatched* before it.): Docker daemon, `panopticon-tools` image, the
  committed `panopticon.yml`, plus this run's host posture and target root as informational rows. It
  **fails closed** — a missing image with tools enabled ends the loop as `error`, with the
  pull/build/`--no-tools` remedies in the message and nothing dispatched — because the alternative
  is what run-13 did: pay for twelve scouts, discover the image was absent, and send 85 panels out
  with no scanner evidence. `--no-tools` is the disclosed opt-out, not a way to silence the check.
- `driver run <target>` remains the single-step primitive underneath both (one status line per
  invocation: `complete`, `error`, or `checkpoint`). It is what the loop calls; drive it by hand
  only when debugging a phase. Re-invoking on an **already-complete** run refuses with an `error`
  naming `--reset` (#1), in every mode.
- **One driver at a time on a review root (#3779).** `driver run`, `driver loop` and `driver setup`
  hold a lock on the review root from before they first read `.panopticon/` until they return. A
  second one started meanwhile changes nothing and ends in `error`: `another driver is running on
  this review root (pid <n>, `driver loop`, since <time>): wait for it to finish, or stop it, then
  run again`.
  - The lock is a file under `$PANOPTICON_STATE_DIR/locks/` (default
    `~/.local/state/panopticon/locks/`). It is not in the reviewed tree. It is named by the root
    directory's device and inode numbers, not by its path, so a link to the root, a path through
    `..`, and the same directory typed in another letter case on a case-insensitive volume are all
    one lock. The operating system releases it when the process exits, however it exits, so a
    killed driver leaves nothing to clear. The file itself stays: about a kilobyte per root.
  - **The state directory must be writable** for `run`, `loop` and `setup`: the lock makes
    `locks/` and one file per root there. A read-only state directory, from which the stamp key
    alone could be read, is refused with the reason.
  - The driver's own child steps (discovery, the scanner runner, usage collection, synthesis) hold
    the same lock. If a driver is killed outright while one is running, that step carries on, and
    the root stays held until it exits. The next driver says so and names it: `a synthesize child
    (pid <n>) left by a driver that is no longer running (pid <m>, ...) still holds this review
    root: wait for it to exit, or stop it (`kill <n>`), then run again`. Reviewer agents and
    scanner containers never hold the lock.
  - If the lock cannot be used, the driver stops before it touches the tree: `the run lock cannot
    be used: <reason>. ...`. The usual reasons are a state directory that cannot be written and one
    on a filesystem that refuses `flock`; point `PANOPTICON_STATE_DIR` at a directory you own and
    can write, on a local disk.
  - Not covered:
    - `driver persist` and `driver readiness` take no lock (a session host persists several
      replies at once, and `readiness` only reads). `driver migrate-config` and
      `driver config-check --update`/`--auto-update` take none either, and they write the root
      config.
    - An entry script run by hand (`synthesize.py`, `discovery.py`, `devtools/replay_report.py`)
      takes no lock, so it can write beside a running driver.
    - Two state directories do not see each other's locks, so two machines, or two users,
      working on one shared tree are not excluded.
    - A lock file deleted or replaced while a driver holds it lets a second driver in. Nothing
      in the driver removes one; leave `locks/` alone while a run is going.
    - Replacing the root directory itself while a driver runs (moving it away and making a new
      one at the same path) gives a second driver another lock: the lock is named for the
      directory, which is what lets every spelling of its path share one.
    - `PANOPTICON_STATE_DIR` also holds the stamp key that marks a `.panopticon/` as this
      machine's. Pointing it somewhere else, as the refusal suggests, changes that key too, so
      a run already in progress is not recognised from the new directory. Change it between
      runs.
    - A state directory inside the reviewed tree puts the lock in the tree, where the target
      can reach it. Keep it outside.
- **A run's paths are settled once per invocation (#3779).** The run folder
  (`.panopticon/runs/<tag>/`) and the report name (`<tag>-report.json`) come from the run manifest.
  `driver run` reads the manifest once, when it starts or resumes the run, and uses that tag for
  every path until it returns; `driver loop` does the same in each step and keeps the last step's
  tag for its own work between steps; `driver persist` reads it once for its paths. A manifest that cannot be
  read later in the same invocation no longer sends one step to `.panopticon/report.json` and
  the next to the tagged report. A new run whose tag is already used by an earlier run's files
  (the tag holds eight characters of the run id) draws another id before it writes anything.
- **The dispatch request is bound to the run that wrote it (#1727).** `dispatch-request.json` lives
  inside the REVIEWED tree, so the driver hashes the exact bytes it writes and records that sha256
  in the run manifest — `.panopticon/run-manifest.json`, or `setup-manifest.json` under `--setup`,
  which keeps its own request. Every reader checks the file against that record before it trusts a
  single field: the loop (which also carries the hash its own writing phase returned in memory, so a
  manifest edited afterwards is caught too), the re-entry read that decides which grants to disarm,
  and `driver persist`. A file that no longer matches is refused — nothing is armed, launched,
  charged or persisted — and the remedy is always the same, because the request is rolling: re-run
  `driver run`/`driver loop` and the next invocation regenerates both the file and the record.
  Session mode prints the hash as `request_sha256` beside `dispatch_request`, so a host that reads
  the file itself can make the same check (`sha256sum` on the path the status names). The loop also
  refuses an entry whose `agent` names an enforcement shell its checkpoint does not dispatch — a
  `verify` entry naming `panopticon-domain-panel` is a registered shell, but it is the review
  round's write-granting charter, and the routing is the driver's to state, not the request's.

`driver loop` flags, on top of every `driver run` flag: `--mode {headless,session}` (default:
headless when the host has a headless runner, otherwise session), `--concurrency N` (the pool width;
per-host default, 8 for Claude and 4 for Codex and Kimi — and whichever of the two applies is
clamped to `MAX_CONCURRENCY`, 8, the one ceiling the runner seam applies to the flag and the default
alike, with a single `concurrency N clamped to the ceiling 8` line on stderr when it bites (#1576)),
`--max-iterations N` (default 50 — after that the loop exits `error` naming the entries that never
became done), `--max-budget-usd X` (headless; stops launching once the ledger's cumulative reported
cost crosses it and exits `error` naming the ledger. The cap is re-read after every entry
**completes**, not once per checkpoint, so what it can overshoot is the pool rather than the round:
up to `--concurrency` launches were already in flight when the ledger reached it, plus the one
worker that can turn over while the loop is still ledgering the result that reached it — the same
bound an outage has (#1760, #1721). That batch's stderr line names the cap as the rule that stopped
it, and the `error` above is the next iteration's, once the batch has drained. The ledgered costs
are summed as **exact decimal** money, never as floats, so the boundary is the amount you typed —
three $0.15 entries reach a $0.45 budget, where a float sum of them is 0.44999999999999996 and buys
one more entry. A **non-finite** cost — `NaN`, `±Infinity` — never enters the ledger: it is stored
as `null`, noted in that row's `error`, and reported on stderr. A ledger line whose cost cannot be
read back as money stops the run instead (`error`, naming the line), because a gate that cannot see
what it has spent must not go on spending — it used to sum such a line as `NaN`, and `NaN >= budget`
is false, so the gate simply went quiet. It cannot bound spend when the host reports no cost),
`--max-turns N` and `--entry-timeout SECONDS` (per entry, headless; Codex uses the timeout, not a
native turn limit), `--setup` (run `driver setup`'s flow on rails). None of them is an anti-drift
key — they say how this invocation runs entries, not what the run is.

**Codex headless host.** Register its five role shells with
`python3 skill/scripts/dispatch.py --emit-host-agents codex`, then use
`python3 skill/scripts/driver.py loop <target> --host codex --mode headless`. Registration writes
only the owned `panopticon-*` TOML files under the configured Codex agents directory; it does not
edit global Codex settings. The TOML carries the role instructions, native feature restrictions, and
the scoped MCP tool mapping. The runner consumes that role configuration as launch-local settings
rather than dispatching an unrestricted child from the calling session. Setup-scan has a registered
shell of its own (#1737) but no bound role model — its shell binds none, so the session's model runs
it — and `driver loop --setup --host codex` gives that entry the same controls with a
repository-directory scope. Codex runs **enforced-only**: every reviewer entry launches through its
registered shell, and there is no unenforced fallback the way there is on Claude — the shell is
where the tool restriction lives, so a launch without one would be an unrestricted child, not a
degraded reviewer. `driver loop` therefore refuses once, up front, when a role's shell is missing
from the registration directory (a machine that has not run `--emit-host-agents codex`, or one whose
shells were pruned), naming that command rather than failing every entry three times. It refuses
once, up front, for the other reason too (#3892): every shell is there and the run's tool-policy
check is still not proven. Two things read so, and the refusal tells them apart by comparing each
shell with the one this version emits, as `driver readiness` does. A shell that is stale or damaged
is named, with the emit command. If every shell is current, the refusal says that registering them
again changes nothing: this is how a Codex CLI whose tool surface this version does not know reads.
Either way it repeats what the check found: the nearest known surface and each tool that differs
from it. `--allow-unenforced` does not help a review run here, and the posture line says so.
`--setup` is
exempt from that up-front refusal, and stays exempt after #1737 gave `setup-scan` a shell of its
own: a fresh machine can still run `driver loop --setup --host codex` before it has registered
anything, because that dispatch has a legitimate shell-less shape — but it is no longer a silent
one. The entry names `panopticon-setup-scan` when the posture proves enforcement, and when it does
not, `driver setup` refuses unless the operator passes `--allow-unenforced`.

The headless capability measurement inspects the registered `setup_scan` shell without inventing a
model override, alongside the native setup fallback and the other registered roles. The localhost
surface launches and bundled-model catalog dump share a 180-second bound. One Codex 0.161.0 surface
inspection was observed at 64.8 seconds; exhausting the bound records both `tool_policy` and
`read_scope` as `unknown` with the timeout reason (#2923).

Codex exposes only the bounded MCP tools `read_file`, `search`, and `list_files`, served by
`skill/scripts/codex_read_tools.py`. Each launch binds `PANOPTICON_ENTRY_ID` to its row in the
loop's `PANOPTICON_READ_SCOPE` file: exact `scope.files` and `scope.reads`, or descendants of
`scope.dirs` for setup. Escaping paths, symlinks outside the scope, and missing or malformed grants
are denied. Directories above a grant are only passed through: the broker opens them for search
alone (`O_PATH` on Linux, `O_SEARCH` where CPython exposes it — macOS from 3.13), so a review root
under a directory that grants `--x` and not `r` is readable; on an interpreter with neither flag the
walk stays read-only and such a root fails closed (#2839). A **hard link** out of the reviewed tree
never reaches a grant: it is a first-contact halt (H4, #3271). `driver run` and `driver setup` walk
the tree before any phase writes, and a regular file whose link count exceeds its in-tree name count
stops the run with one line naming it. `driver setup`, whose scan holds the one directory grant over
the whole tree, walks on every invocation; `driver run` walks once per run. `driver loop` and
`driver loop --setup` make the `.panopticon/` half (H1-H3) before they read a manifest or a crash
record or delete anything one names. Standalone tool entries do not run the whole first contact;
driver run/setup/loop do. `run_tools.py` run
directly (as CI runs it) keeps only a read-only check that `.panopticon` is a real in-tree
directory, and writes no mark and no key. `discovery.py` and `synthesize.py` run directly make
first contact's `.panopticon/` half (#3273, ruling R1): H1-H3 and the mark, read-only, on every
tree one of their artifact paths lies in (as spelled and as resolved), and for `synthesize.py` on
its cwd, before they read or write any of them. A non-empty `.panopticon/` that is not this
machine's halts. One that was absent or empty is marked ours, through the driver's own writer and
creating the stamp key on a new machine, only when that invocation writes into it
(`discovery.py --out` inside it; `synthesize.py`'s report or
pass 1's verify queue). So a hand-run `discovery.py` → `synthesize.py` pair, and synthesize's two
passes, trust what the earlier step wrote, while findings collected by hand into an unmarked
`.panopticon/` halt. In-tree pairs (a `cp -al`
fixture, a pnpm store) read like any other file. A git work tree's own `.git/` is not counted —
`git clone <local path>` hard-links its object store into the source repository — so **a dirs grant
never covers <root>/.git; first contact does not count it.** Every reader refuses a path whose first
component under the grant is `.git` (`.github/` and `.gitignore` still read), and a `Glob` pattern
naming `.git` is denied. A directory `Grep` or `Glob` over the grant itself is adjudicated by its path
argument and then traversed by the host's own tool, so what that traversal reaches is the host's
rule. Links created mid-run are out of scope: nothing in a review can make one — the target is
static content, and no reviewer has a link-making tool. `Glob`'s second argument is adjudicated too (#1917),
since a pattern is a PATH pattern expanded against `path`: over a granted directory, a pattern that
is absent, empty, absolute, `~`-rooted or holds a `..` segment is denied, so `Glob(path=<granted
dir>, pattern="../Src/*")` can no longer name entries outside the grant — names, not content, but a
confined cell does not get to enumerate the tree. `Grep`'s pattern is a regex over content and stays
unadjudicated. There is no reviewer shell command, patch, browser, write, or agent-spawning tool. The
native read-only sandbox is defense in depth; `--add-dir` grants writable roots, not a read fence,
so it is not the confinement primitive. A launch-local copy of the CLI's bundled model catalog
removes tool-enabling patch, multi-agent, and experimental-tool metadata while retaining model
identity and reasoning settings; effective-surface probes check the result rather than trusting TOML
alone. Nothing changes another host's runner or the calling session's configuration.

The role profile keeps scout on `gpt-6-luna`/medium. Advisor, domain-panel, and domain-advisor use
the explicit `gpt-6.1-sol`/high slug. An unavailable or ambiguous model fails closed rather than
silently selecting another tier; if your Codex build's catalog (`codex debug models --bundled`)
spells the tier differently, set `PANOPTICON_MODEL_<ROLE>` — e.g. `PANOPTICON_MODEL_DOMAIN_PANEL` —
to a slug it lists, which is what the refusal itself names.
Each override accepts either a plain model ID or a JSON object such as
`{"model":"gpt-6.1-sol","model_reasoning_effort":"high"}`. Surrounding whitespace is allowed.
On Codex the effort binds beside the model (#2879): it must be a lowercase word, and a launch
refuses an effort the model's catalog row does not list in `supported_reasoning_levels`, naming
the model and the levels it does list.
`gpt-6.2-sol` and `gpt-6.2-astra` are chosen the same way (#3768). Panopticon keeps no list of
allowed Codex models: an override may name any slug the installed catalog lists, and no role
defaults to either ID. A plain ID keeps the role's own effort (scout medium, the others high); the
JSON form names another. A Codex build whose catalog lacks the ID, or lists it without that
effort, refuses the entry as above. The capability probes launch with the override's model, so on
a build that lacks the ID they read `unknown` and give that refusal as the reason. They do not
carry an effort named in the JSON form: that effort is checked at launch only.
An override beginning with `{` must be valid JSON; a malformed object stops `driver run` or
`driver loop` before host work and the error names the environment key without printing its value.

Every Codex role uses `delivery: return_json`; the shared loop validates and persists replies,
records launches and denials, and handles retries. Delivery is transport, not evidence. Codex
separately claims `artifact_write_guard` through `codex-write-surface-absent`, which proves that the
effective reviewer surface has no selectable artifact-write route. A healthy headless run therefore
needs no `--allow-unenforced`; an unknown or refuted omission proof still refuses unless the operator
explicitly accepts and records that unproven boundary. Generic has no corresponding proof and keeps
the refusal even though its roles also return JSON.

Codex's `--output-schema` accepts only the provider's strict subset: the root must be an object;
recursively, every property must also be required and each object must set
`additionalProperties: false`; nested `anyOf` and local `$defs` are allowed, while draft-07
`definitions`, unsupported composition, external references, malformed or unknown keywords, and
shapes over the documented provider limits are refused. Before building an argv, the runner checks
the published schema named by the entry. An incompatible schema stays on the entry but is omitted
from the Codex argv. Codex entries select one of five strict generation projections (review,
targeted review, primary verify, backup verify and tool-advisor); Claude keeps the original role schema byte-for-byte.
After the controller stamps any omitted cell identity, `phases.persist.write_reply` independently
validates every returned role against the unmodified Draft-7 `role_schema(entry)` before writing it.
The generation projection is an optimization and the broad receipt contract remains authoritative
(#2923, #3241).

**Format versions of agent records (#2104).** A findings envelope, a verdict bundle (and each
verdict in it) and a tool verdict may declare `schema_version`. One rule,
`findings_contract.schema_version_defect`, decides it everywhere such a record is admitted or read:

- **Absent** reads as version 1. Verify and tool replies carry none today: their prompts ask for
  none, and Codex's generation schemas leave no room for one. Old run folders are versionless too.
  This window stays open through 5.x and has no date. Closing it is a separate ruling (#3482),
  after the prompts and the Codex schemas emit the version and a forge-kit run shows every host
  does.
- **Exactly the int `1`** is supported. `true`, `1.0` and `"1"` are not versions.
- **Anything else is refused, fail-closed,** with the fixed reason `unsupported schema_version`,
  never the value.
  - At receipt, `write_reply` refuses before the schema check (whose message would echo the
    value), and the retry runs.
  - In the done predicates, the cell is not done and is re-dispatched under its budget.
  - A verdict bundle with one unknown verdict version is refused whole at both of those points.
  - At synthesis, a findings file lands in `malformed_findings_files`, which sinks certification.
    A bundle's own unknown version makes the file unloadable. A single verdict's makes only that
    entry unloadable, so its finding stays unverified.

The version is the writer's claim about its format, so the controller never fills it. It is
checked beside the run/cell identity stamp, never inside it: a reply wrong on both is refused, and
each check names its own reason. The receipt schemas pin `"enum": [1]`. Claude receives those
files verbatim as `--json-schema`, so its generation is constrained the same way, and a reply with
no version or with `1` still validates.

Codex's JSONL envelope reports token usage but not measured dollars or the effective model identity.
The runner therefore returns `cost_usd: null` and `model: null`; `model_binding` and `usage_ledger`
remain unclaimed and `unknown`. Cached input is a subset of input: it is subtracted from
`input_tokens` before being recorded as `cache_read_input_tokens`, so the shared ledger does not
count it twice. Use `--max-iterations`, `--entry-timeout`, and `-d`/`-g` scoping to bound work;
`--max-budget-usd` alone cannot stop Codex spend while every reported cost is null. Concurrency
defaults to four and remains controlled by the shared pool.

What the loop does at every checkpoint (the duties that used to be prose for the host to remember):

**What a headless launch refuses to discover (#1657).** Every reviewer child starts in, or beside,
the tree under review, and all three CLIs discover configuration from the current directory — so a
hostile target can ship `.claude/settings.local.json`, `.mcp.json`, `.codex/skills/<x>/SKILL.md`,
`.kimi-code/mcp.json` or an `AGENTS.md` and have it loaded as instructions rather than read as data.
The launch surface is narrowed per host. **Claude:** `--setting-sources user` (the target's project
and local settings, and any hooks they declare, are not read), `--strict-mcp-config` (no
`--mcp-config` is passed, so the reviewer gets no MCP servers at all) and `--disable-slash-commands`
("Disable all skills" per `claude --help`, so it is what closes a planted
`.claude/skills/<x>/SKILL.md` as well as `.claude/commands`), on top of the
`--settings <run>/host-settings.json` that arms the two guards — `--settings` is a separate channel
that still applies under `--setting-sources user`, which is what keeps the guards armed. An
unenforced launch also carries `--disallowedTools=<UNENFORCED_DENIED_TOOLS>`, which closes the
operator's own user-scope allow rules (#1753). `--bare`
and `--safe-mode` are never passed: both disable hooks, and either would silently un-arm the read
and write guards. `--setting-sources user` also keeps the reasoning effort the operator last saved
with `/effort`, so every launch names its role's effort itself (#3893), as
`CLAUDE_CODE_EFFORT_LEVEL`, which Claude Code puts above an agent's `effort:`, `--effort` and the
saved settings. It is set in two places, because an `env` entry in the operator's user settings
replaces a variable the child merely inherits: in the child's environment, and as an `env` entry
in the settings file the launch names. That file is `host-settings-effort/<level>.json` in the run
folder, a copy of the armed `host-settings.json` made at launch, one per level since a batch can
mix them; the guards go on arming `host-settings.json`, and the copies are guard state like it.
`--effort <level>` rides on the argv too where the CLI advertises the flag. A level the operator
exported is replaced for the child, and the loop says so once on stderr. **Codex:** the child's
process cwd is the same empty, run-owned scratch directory
`--cd` names, outside the review root — not the review root itself — so whichever root the CLI keys
its discovery off, it finds nothing of the target's; `project_doc_max_bytes = 0` suppresses
`AGENTS.md`, while `features.skip_host_skill_discovery` is measured **not** to suppress project
skills and is not what protects a run. **Kimi:** `--skills-dir=<per-run home>/no-skills` replaces
both auto-discovered skill roots with one empty run-owned directory (the config's
`merge_all_available_skills = false` covers the operator's skills, not the target's), and reads go
through the per-run `$KIMI_CODE_HOME`. **Still open and tracked on #1657:** a target's `AGENTS.md`
under kimi (loaded root-to-leaf into the system prompt; no flag or config key disables it, and the
kimi child's cwd is deliberately still the review root) and `.claude/agents/*.md` plus the
plugin/workflow directories under claude (only `--safe-mode` closes them, and it unarms the guards).
This paragraph is what is narrowed, not what is closed; the `target-discovery-surface` probe (#1657
step 3) is what reports a target's discoverable files run by run, and it **refuses the run when the
target ships a file no control closes** — an `AGENTS.md` under kimi, a `.claude/agents/*.md` or a
hook/workflow/plugin directory under claude. Files a control DOES close are disclosed instead, on
stderr and in `host-capabilities.json`, naming the control that closed them. `--allow-unenforced`
runs it unenforced: the run proceeds with `tool_policy_enforced` refuted and the report says so.

The hook names and `--agent`/`--settings` examples below describe Claude's adapter. Codex consumes
the same entries and neutral guard files through its scoped read tools; it does not install or rely
on Claude hooks, and always uses the return-persist path.

- **The loop re-checks the pending set on disk** before every batch and after it — a runner that
  lost entries to a concurrency cap, a crash or a budget stop simply gets them re-emitted next
  iteration. Nothing advances on a runner's claim; the engine's done predicates are the only way
  forward. - **The loop arms both guards** for exactly the pending entries, and only the loop does:
  `write_guard_hook.install` confines each agent's Write to its declared `out_file`;
  `read_guard_hook.install` confines its Read/Grep/Glob to its entry's `scope`. **No grant covers
  the macOS Keychain** (#3607): panopticon never needs it from a child, so every host's read and
  write tools refuse a path under `Library/Keychains/` or naming a `.keychain`/`.keychain-db` file,
  inside a granted directory, named exactly or reached through a symlink. A repository's own
  `*.keychain`/`*.keychain-db` files are unreadable to reviewers for the same reason. A host's own
  recursive search walks the tree itself, so the rule also covers ancestors (#3616): arming walks
  each directory grant once and records its Keychain paths, plus any in-grant link into a Keychain
  or to an ancestor of one. A directory-level search or listing (Grep, Glob, `grep_search`,
  `list_dir`, `list_directory`, `find_by_name`, `glob`) whose target, or a wildcard's literal
  prefix, has one at or under it is denied. Paths are compared by file identity, so a case or
  Unicode spelling of an ancestor (`library`, an NFD name) or a firmlink spelling
  (`/System/Volumes/Data/...`, #3636) is the same directory, as APFS treats it. A walk that hits
  the cap denies every directory-level search under that grant; a directory the walk could not
  read denies only searches at, above or below it. Exact file reads are
  unaffected. This over-blocks a repository that ships its own `Library/Keychains` or a committed
  `*.keychain` (a Swift or iOS test fixture): directory search over that path and its ancestors
  is refused, so search a narrower directory beside it, or name files by path. A Keychain or link
  created after the scope is built is a known residual, as for #2063's link walk. No host child
  has a shell
  (pinned in `tests/test_guard_rules.py`), so there is no `security` call to refuse. Write
  confinement is
  **per entry, not per batch** (#1571): the allowlist is a version-2 document keyed by entry id —
  `{"version": 2, "entries": {"<entry id>": ["<path>", …]}, "paths": […]}` — and a writer is **bound
  to the entry** it was dispatched for (`PANOPTICON_ENTRY_ID` in headless mode; the
  `panopticon-entry:` marker read back from its own transcript in session mode) and may write only
  that entry's `out_file` — **a peer entry's artifact is not writable**, on the Claude guard and on
  Kimi's alike; an agent nothing could bind is denied; the orchestrator, which is bound to no entry,
  keeps the batch-wide union. A stale version-1 (flat-list) allowlist denies every write and names
  the version rather than silently restoring that union. A findings path is also checked **component
  by component** (#1640): every directory from the review root down to the file's own parent must be
  a real directory, not a symlink; no component may be `..`; and the resolved destination must still
  sit inside that root's `.panopticon` tree — so a target repo that commits `.panopticon/runs` (or
  any other intermediate directory) as a link to somewhere else does not get a grant at one end and
  an authorized write at the other; the run stops with a message naming the component. Both the
  Claude guard and Kimi's apply that walk. **Headless:** on Claude both hooks register in
  `runs/<tag>/host-settings.json`, passed to the host with `--settings` (on Kimi they register in
  the per-run Kimi home's `config.toml`, which `runners/kimi.py` builds from the operator's own plus
  the two hook entries — Kimi has no `--settings` flag, only `$KIMI_CODE_HOME/config.toml`; that
  home is built under your temp root rather than in the run folder, because it carries your
  credential surface and the children's transcripts, and the run folder keeps only a
  `kimi-home-path` pointer to it. **Operator MCP servers are disabled in the per-run home** (#1640):
  whatever `~/.kimi-code/config.toml` holds, the generated one carries `mcp.enabled = false` and an
  empty `mcp.servers`, because an MCP server's tools are supplied at runtime by another process,
  under names neither `tools.disabled` nor the guard hooks have heard — so the home carries no
  surface it cannot mediate. A **target-planted** MCP file is stopped by something else, measured on
  a real launch 2026-09-18: the 0.42.0 CLI reads `<git root>/.mcp.json` and
  `<cwd>/.kimi-code/mcp.json` only when a workspace-trust record for the cwd exists under
  `KIMI_CODE_HOME`, and the per-run home is a fresh directory that links only the credential stores
  — so no record exists, the files are never read, and the planted servers never spawn. The inert
  `[mcp]` block is a second layer, not that mechanism; adding `workspace-trust` to what the home
  carries would undo it. The runner says on stderr how many servers it dropped, as a count; the two
  guard-armed probes REFUTE an armed config whose `[mcp]` block is live. The run removes the home
  when it completes, and strips its `config.toml` and credential symlinks — keeping the transcripts
  — when it errors, is interrupted or is `kill`ed. A run ended with `SIGKILL` (or a power loss)
  reaches none of that: it can leave a `$TMPDIR/panopticon-kimi-*` directory holding your `api_key`
  and live OAuth symlinks, and nothing prunes it afterwards, so remove those by hand), with the
  allowlist (`runs/<tag>/write-allowlist.json`) and scope file (`runs/<tag>/read-scope.json`) bound
  absolutely into the hook commands and exported to each entry's process as
  `PANOPTICON_WRITE_ALLOWLIST` / `PANOPTICON_READ_SCOPE`, plus `PANOPTICON_ENTRY_ID` — the target's
  own `.claude/settings.local.json` is **never touched**, so the session-root class of failure
  (#1493, #calibration-4) cannot occur. **Session mode:** the session root's
  `.claude/settings.local.json` and `<session>/.panopticon/…`, as before; the loop arms before it
  prints `dispatch`, drops the finished entries' grants on the next re-entry, and disarms everything
  on `complete`. Both guards are **fail-closed while registered**: an absent, unreadable, or
  malformed allowlist/scope file denies guarded access with a loud reason instead of silently
  allowing it. A planted scope file or allowlist halts the run at first contact, before any guard
  reads it (#3532); `install` keeps a concurrent fan-out's rows and lets ours win on a shared
  id (the read-scope row stamp of #3436 was removed in #3533). First contact also reads the session
  root's `.claude/settings.local.json` (#3541): a guard hook entry there other than the one arming
  writes halts the run (H6), with nothing rewritten; remove panopticon's entries from its
  `hooks.PreToolUse` and re-run. The owner's own entries never halt it. Nor do the two earlier
  forms: the armed entry is `<python> -I -B <hook> <policy file>` with `"onFailure": "block"`, and
  an entry an earlier install left there is read as arming's own in either earlier form, the same
  command without `onFailure` (`before-on-failure`) or, before #3848, without `-B` as well
  (`before-3848`). The next arming replaces it with today's entry, which carries
  `"onFailure": "block"`: a guard that cannot start, times out or exits unexpectedly then refuses
  the tool call.
- **The loop dispatches one agent per entry** through the runner: `enforced` →
  `--agent entry["agent"]` (a registered `panopticon-*` shell, tools+model host-enforced) plus one
  `--allowedTools=Edit(//<absolute out_file>)` token, the Write permission for that entry's own file
  (#3218: `claude -p` auto-denies an unapproved Write, and `Edit` is the rule a create needs; an
  `out_file` path holding `* ? [ ] { }` or a backslash is refused before launch, since the rule reads
  those as a pattern); else
  `--model entry["model"]` and no agent, plus the `--disallowedTools=` deny-list that closes the
  operator's own user-scope allow rules (#1753). Prompts go inline (there is no controller context
  to protect across a process boundary); `prompt_file` remains on every entry for session mode, and
  `files` (present on scout, review-cell, and verify-cell entries) is the entry's absolute file list
  — the read scope the read guard confines it to. `output_schema` is on a return-persist entry when
  its role publishes a JSON Schema for the reply AND this machine's CLI advertises the flag that
  takes one (recorded by the **cli-flags probe** — one `<cli> --help` read per headless run for
  every host whose runner declares such a flag, claude and codex today — in the evidence artifact's
  `cli_flags` block, beside `capabilities` rather than in it, so a CLI upgraded mid-run is not
  posture drift; absent or unknown means no schema is passed, which is the fail-safe — a CLI that
  does not know the option exits non-zero on it). Codex receives its strict generation projection;
  Claude receives the broad receipt schema it used before #3241. The same block is carried into
  `meta.host_capabilities` and said on all four disclosure surfaces by `host_disclosure.notes`,
  which is separate from the capability lines because the fact gates nothing. `entry["delivery"] ==
  "return_json"` marks a **return-persist** entry — set on any entry whose role's template grants no
  `Write`, or whose host does not have both `self_write_delivery` and a proven
  `artifact_write_guard`; absent means the agent self-writes under that proven boundary. A
  self-writing entry **self-writes** its own `entry["out_file"]` (a
  findings file for review, a verdict bundle for verify) and returns a one-line confirmation —
  findings/verdicts never transit the loop. - **The loop persists** every `delivery: "return_json"`
  reply through `phases.persist` — the same tolerant parse and the same shape check the phase's done
  predicate applies (scout shape, findings contract + `_panopticon` stamp, verdict list + stamp, a
  valid tool verdict) — and writes `out_file` atomically. For a **review-cell or verify-cell** reply
  the `_panopticon` stamp is the DRIVER's to fill: it wrote those keys onto the entry, it is holding
  the entry, and it is choosing the path, so a returned reply that omits
  `run_id`/`group`/`domain`/`stage` is stamped from the entry and marked `stamped_by: "controller"`.
  A key the reply DOES carry and that contradicts the entry is never overwritten — that reply is
  still refused. The stamp remains **mandatory** for a **self-written** file (a reviewer or advisor
  writing its own `out_file` under the write guard): nobody checked that file's identity on the way
  in, so its own stamp is the only thing that says which cell it belongs to, and
  `_cell_done`/`_verify_cell_done` still require it. A reply that fails is refused and written
  nowhere; the entry stays pending, and the loop's per-entry failure cap (Errors, below) bounds the
  retries — the phase's own attempt budget cannot, because it only counts an out_file that actually
  reached disk. The refused reply itself is kept, redacted, at
  `runs/<tag>/rejected/<entry-id>-<attempt>.json`, the launch's ledger row names it as
  `rejected_file`, and the entry's NEXT prompt carries the reason and a `prior_rejection` stamp so
  the retry is told what to fix. The record carries the run's `run_id` and only a record with THIS
  run's id is quoted, as a JSON string (#3253): `rejected/` is in the reviewed tree, so a record
  the target committed, or one an earlier run left, earns no note.
- **How long `rejected/` records stay (#1664).** The loop, after each batch closes, and `driver
  persist`, after it keeps a record, apply one rule. Each entry keeps its last 3 records, and an
  entry's newest is never removed: attempt numbers are read back from the folder, and the newest
  is the one the retry quotes. Past 32 MiB per run the oldest records go first, still never an
  entry's newest, so the folder can exceed 32 MiB by at most one record per entry. Only this run's
  own records are counted or removed: a file that does not parse as a record with this run's
  `run_id` and its own name is the target's, so it neither counts toward the 32 MiB nor is ever
  evicted, and a planted 1 GiB file cannot push real evidence out. A record any batch manifest on
  disk still lists is never removed, because that batch's settlement receipt proves its artifacts
  by path and digest, and an unreadable manifest stops pruning altogether. Each removal first
  appends a row to `rejected/pruned.jsonl` carrying the run's id, the path, the attempt, the digest
  and the rule. A ledger row's `rejected_file` therefore names a file that exists, or one a
  `pruned.jsonl` row of THIS run names exactly; anything else reads as missing, since the tombstone
  sits in the reviewed tree too.
- **What `complete` tells a reader (#3367).** The status's `artifacts` gives absolute paths for the
  files that exist: `report`, and `parts`, `discarded`, `x0x` and `html` when there are any. Each is
  a regular file, not a symlink, and `parts` and `discarded` come from the report's own meta. The
  manifest gains an optional `completed_at`, first write wins. It marks success only, so a run that
  ended `error` or `paused` has none and still reads as unfinished there.
- **What `driver loop` says on stderr (#3232).** The `loop` verb alone stamps every stderr line with
  UTC time, so `grep '^driver'` no longer matches them. `driver: phase <name> started` and `finished
  (<n> s)` mark each transition, and `driver: <phase> still running (<n> s)` beats every 60 s while
  a phase child runs: that shows the child is alive, not that it is progressing. Four classes print
  once when the text repeats exactly: `host capabilities` and `target ships` per phase, `semgrep:
  partial file coverage` and `ingest: excluded` per process, so a changed line always prints, and a
  resumed run prints each once more. On a usable report the synthesize summary follows, each line
  prefixed `summary: ` with its control characters spelled out, because it quotes text a reviewed
  repo can steer. Stdout's status JSON and every artifact are unchanged.
- **`--progress` (#2108), on `driver run` and `driver loop`, off by default.** It adds stderr lines
  that each begin `driver: progress: `, a prefix no other diagnostic uses:
  - `phase <P> already complete`, for each phase this process's first pass found done;
  - `phase <P> checkpoint <K>: <n> to dispatch, <m> already settled earlier`;
  - `batch <k>/<n> settled: <ok> ok, <f> failed`, once per entry. An entry is ok when it returned
    and its reply persisted;
  - `batch <k>/<n> settled, <r> still to settle, <s> s since the last`, at most once every 60 s,
    and only while nothing settles;
  - `phase <P> complete: <u> unit(s), no entries`, or with `<e> entries (<ok> ok, <f> failed)`;
  - `run <status>: <e> entries this process (<ok> ok, <f> failed)`.

  The lines carry phase names, checkpoint kinds, status words and counts only, never an entry id,
  a path or a message. **Under `driver run`, the flag also installs the `loop` verb's stderr
  wrapper above,** so every stderr line of that run is UTC-stamped, gets the phase and heartbeat
  lines, and has the once-per-phase repeats dropped. Without the flag, `driver run` is unchanged.
  No child is told about the flag, and a child's captured stderr is what it was. `driver readiness`
  accepts the flag, so one argv still serves both verbs, and ignores it.
- **The loop ledgers** every launch in
  `runs/<tag>/dispatch-ledger.jsonl` (entry id, checkpoint, mode, model, usage, cost, `denials`,
  `error`, and on a FAILED row `stderr`: the
  first 200 characters of what the CLI printed on stderr, redacted before they are cut and redacted
  again at the ledger, which is the one thing that appends to this file. A successful row carries no
  `stderr` key at all, so its shape is unchanged. Three more keys appear only when set (#3234): a
  denial row's `reason`, the guard hook's own words, redacted and bounded at this writer, joined by
  `tool_use_id` from `guard-denials.jsonl` beside the ledger (a row there matching no denial is
  ignored; no `reason` means no hook of ours denied it, or a setup run, which keeps no such file;
  the row's `tool_input` stays as the host wrote it); `reply_via` on a Claude return-persist row,
  `structured_output` or `result`; and `result_head` on a self-writing row whose launch came back
  fine and left no good artifact, bounded and redacted like `stderr`, its `ok` unchanged. No done
  predicate reads any of them. Run 14 is why: 309 launches were ledgered as
  `claude -p printed no JSON envelope (exit 1)` — the symptom — while the diagnosis (`--json-schema
  is not valid JSON: JSON Parse error: Unrecognized token '/'`) went to a stream nothing kept). The
  `denials` column is what the host reported as BLOCKED, and it is NOT one measurement across the
  families (#2241): on `claude` it is the envelope's `permission_denials` verbatim; on `codex` it is
  the failed `mcp_tool_call` items of panopticon's OWN `panopticon_scope` read broker — the one MCP
  server a codex launch binds, and the launch is refused if it binds any other — so the column holds
  that broker's read-scope refusals plus any other error it returns, a SUPERSET of permission
  decisions and not something other than them; `kimi` always writes `[]` because its runner reads no
  denial surface, so its column is silent even though `kimi_guard_hook` does deny — and Kimi hooks
  fail OPEN when the hook cannot start, which is exactly the state a silent column cannot tell from
  a quiet one. So an empty column means "none reported", not "none happened", and on `claude` or
  `codex` an all-`[]` column beside replies that carry findings is the smell of a guard that never
  armed. The loop also
  rewrites `runs/<tag>/usage.json` (`{"total", "by_phase", "corrupt_rows"}` — `corrupt_rows` counts
  the ledger lines whose cost could not be read as money, whose tokens are still counted because
  they were still spent) from it after every batch, so `meta.cost.tokens` is exact and host-supplied
  on the headless path. A launch whose usage could not be measured is not counted as zero (#3764):
  its row holds `usage: {}` (a Kimi reply whose wire file is missing or whose directory cannot be
  listed, a host that timed out before it printed its figures), and the document counts it in
  `unmeasured_rows`, split in `unmeasured_by_host` and `unmeasured_by_phase`. It adds to no figure.
  When that count is not zero and at least one launch was measured, `total_is_lower_bound` is true
  and `total` is a floor. When nothing at all was measured, `total` is null and the flag is false:
  there is no total to bound. A phase's figure is null the same way when none of its launches was
  measured. A launch is measured when its host reported at least one of the four summed counters
  as a number; a null, a total alone, or a usage object with no counter in it is not a zero. A
  Claude row holds only the counters that were reported; Codex, Kimi, agy and Gemini fill the rest
  of a measured row with 0. A row written before #3764 that holds four zeros still reads as an
  exact zero, on a resumed run too.
  The rows an interrupt writes are not launches and are not counted. Neither is an entry the
  runner refused before it launched anything (an unregistered enforcement shell, a model the host
  does not list): its row carries `launched: false`, written only then. A failure that cannot say
  whether a child started, such as a timeout, is counted.
  In session mode `collect_usage.py` still runs from synthesize as before,
  and its `usage.json` discloses its own drops too: `sources` counts the transcripts it
  could not read, the lines JSON rejected and the non-integer usage fields it ignored, so a
  non-zero count there marks `total` as a floor (#1782). A subagent's phase comes from the prompt
  file it was dispatched with. An entry id holding a `:` is stored under its hash, and is read back
  through the run's own `_prompts/index.json`, counted only when the id hashes to the file's name
  (#3373). A run from before that index reports those tokens as `unattributed`, as it did.
  Usage is never estimated from counts. - **The loop tears the guards down** scoped after each batch
  and unconditionally on `complete`, so `driver loop`'s terminal status carries no `teardown` field
  once that disarm has succeeded (#3367). `driver run` and `driver setup` never disarm, and keep
  it. A disarm that fails (a full disk, a read-only settings file) does not end the loop with a
  traceback (#3741): the status message says `guards not disarmed: <error>`, a `complete` keeps
  its `teardown` field, and in session mode an `error` or `paused` status is given one, because
  the grants still up are in your own settings. - **The loop rolls a crashed batch back before it
  resumes**
  — a `batch-<n>.json` still on disk means a run that reached no teardown at all (`SIGKILL`, an OOM
  kill, a power loss), and the next `driver loop` takes that batch back BEFORE the engine can read a
  half-written artifact as a finished cell (#1698). Since #3351, after each real row the loop
  best-effort records a machine-keyed settlement receipt bound to this run's dispatch request, the
  exact ledger bytes and every artifact byte. Recovery keeps an entry only when that receipt verifies
  with the operator-side run-stamp key, its artifacts still pass the phase's own done predicate, and every digest still
  matches. A missing, changed or incomplete receipt proves nothing: that entry is rolled back,
  gets a `cancelled` row or a `rolled_back` marker beside its proved real row, with `previous process
  stopped` as the reason, and its review/verify dispatch charge is given back. A proved host-class
  failure is kept but refunded, as on a clean close or graceful interrupt. Recovery prints
  kept/rolled-back totals plus counts for no receipt, ledger mismatch and artifact mismatch; it never
  prints a path from the record. The
  operator-side key has the same boundary as #3271: another process running as that user can read it
  and forge either stamp. The leftover used to be simply OVERWRITTEN by the next batch that happened
  to carry the same iteration number, so a reply the killed run had half-written stayed on disk and
  the phase read it as done. Nothing is deleted or kept on the record's own unsigned say-so — it
  lives inside the reviewed tree — so
  every entry id, `out_file` and checkpoint in it must match the dispatch request this run is
  hash-bound to, and a record naming anything else is refused with nothing deleted. Under `--reset`
  no recovery is attempted at all: that flag discards the whole run instead. - **The record names
  its owning process**, and only a dead owner is recovered — a manifest on disk is a CRASHED batch
  only when the process that opened it is gone, and a loop that is still running has one for as long
  as its batch is in flight (#1698). It carries the pid, the hostname and — where the machine has
  one — a hardware machine id (`uuid.getnode()`, #1912) of whichever process last wrote it, and a
  record is this machine's when EITHER id matches. That second id is there because a hostname is not
  a machine identity: on macOS the same laptop answers `mac.local`, `mac.lan` or a DHCP-assigned
  name depending on the network it woke up on, so a crash and the resume after it saw two different
  names, and the resume read its own record as another machine's. Comparing only the first label of
  the name is deliberately NOT done — this repo lives on a mounted volume, so `mac.office` and
  `mac.home` can really be two machines sharing one run folder. A record from before the field
  existed, or one whose id is unusable (`getnode()`'s random multicast fallback among them), is
  judged by its hostname exactly as it was. The resume then asks the operating system. Three
  refusals come out of that answer, each printed and exiting non-zero before a single grant is
  installed or a single entry is launched. **The owner is still running here** — another `driver
  loop` holds this run folder; wait for it to finish, or stop it and re-run. `--reset` is
  deliberately not offered there, because resetting a run folder another loop is working in is the
  accident being prevented: a second loop used to delete the first's in-flight artifacts, cancel its
  entries, refund their attempts and unlink its record, after which the first's own Ctrl-C found
  nothing to take back. **The owner is a pid on another machine** — the record names a host that is
  not this machine, and a machine id that is not this machine's either, so this one cannot ask that
  one whether the process is still running; a pid number from over there names some unrelated local
  process here, so the loop refuses to decide either way. The same refusal covers **a pid from another
  pid namespace** (#2065): on Linux the record also names its pid namespace, and two containers that
  share the host's network (and so its machine id) under separate pid namespaces read each other's
  records as foreign rather than asking about a pid that means something else here. A restarted
  container gets a new pid namespace, so it reads its old record as foreign too: discard it
  explicitly with `--discard-batch N`. **The record carries no owner stamp** — an absent or malformed
  owner (a pid too large for the OS to hold included) is either a record from before the field
  existed or one the target wrote, and neither is evidence that a crash happened. **An empty
  record** (#3741) is a `batch-N.json` of 0 bytes, left by a loop stopped between reserving the
  name and writing the record, before it launched anything. The loop writes the record whole
  now, so only a run folder from an earlier build, or a damaged one, holds any. It has no owner
  stamp either, so the refusal names `--discard-batch N`, which removes that file and nothing
  else: there is nothing to roll back. A record with bytes that do not read is still refused as
  invalid. A fourth refusal
  guards the other end: **a record this batch would overwrite**, a leftover carrying the iteration
  number this batch is about to open, refused before the guards are armed rather than silently
  replaced (that `O_EXCL` used to
  escape as a `FileExistsError` traceback with the write guard still armed). Under `--setup` these
  records live in the flat `.panopticon/` beside setup's other artifacts rather than in a run
  folder, and `--setup --reset` sweeps them — all but one whose owner is still running, which it
  leaves alone and says so on stderr. - **`--discard-batch N` throws away one record instead of the
  run** (#1912) — the remedy the `another machine` and `no owner stamp` refusals name FIRST, with
  `--reset` second. Both of those verdicts mean the loop could not answer the liveness question, not
  that anything is running: once you have confirmed no other `driver loop` is working on this
  folder, `driver loop --discard-batch N` gives record `batch-N.json` exactly the rollback a dead
  owner's gets — its artifacts deleted, its entries ledgered as cancelled/rolled back, their
  attempts refunded, the record unlinked — and the invocation then carries on with the rest of the
  run instead of discarding every paid cell in it. It applies to that one number and nothing else: a
  second unreadable record still refuses, a live owner still refuses (no flag can help, and the live
  refusal names none), a dead owner needs no acceptance because it already recovers, and a number
  with no record on disk is an error naming the folder it looked in. What the flag accepts is the
  liveness question ALONE — the artifacts are still re-derived from the bound dispatch request
  before a single file is deleted, so a record that disagrees with the request is refused as before.
  The acceptance is written down: `discarded-batches.json` in the run folder carries the batch
  number, the owner stamp as it was found and when you accepted it, and the run manifest carries the
  count. `--discard-batch` together with `--reset` is refused as contradictory, and the flag is
  `driver loop`'s alone — `driver run` writes no batch records. It is also SINGLE-USE: the record it
  named is gone afterwards, so drop it from the next command line or that invocation ends as an
  error naming a record that is not there. It is never carried into the resume line the loop prints,
  for the same reason `--reset` is not. - **Errors:** a launch failure, non-zero exit, `is_error` or
  non-JSON envelope is a failed entry (ledgered, re-emitted next iteration). So is a reply persist
  refuses — the runner reported success but the entry did not advance, so the ledger row is written
  `ok: false` with the refusal as its `error` (the usage and cost stay the real launch's: those
  tokens were spent either way). Either kind counts toward a **per-entry cap of 3 consecutive failed
  launches**, after which the loop exits `error` naming the entry, the count and its last error; a
  clean, accepted launch clears that entry's streak, so the cap bounds an entry that is stuck rather
  than one that is merely flaky. Before re-launching an entry whose last launch failed, the
  **automatic** loop waits `min(2 ** streak, 8)` seconds plus up to 25% jitter first — 2 s
  then 4 s, six seconds plus jitter in all before the cap parks it — and prints the wait on
  `stderr`; a streak of 0 waits nothing, and session mode never waits, since a human advances
  that loop (#2506). **A prompt over its host's byte budget is not one of these (#3861):** it is
  refused before launch as `prompt-too-large`, with the prompt's size and the budget in the row's
  `error` and `launched: false`, and it is never retried, since the next dispatch would build the
  same prompt. A `review` or `verify` entry's cell is closed for good in a record of its own
  (`.panopticon/dispatch-final.json`), which a sibling's refund, a pause and a resume all leave
  alone and `--reset` clears, so the cell is disclosed as any exhausted cell is and the run goes
  on; an entry of any other checkpoint ends the
  loop `error`, naming it. The budget is 1 MiB where the host CLI reads its prompt on stdin (claude,
  codex, gemini). Where it is one command-line argument (kimi, agy) it is 96 KiB, since on Linux one
  argument holds 131,071 bytes (`MAX_ARG_STRLEN`). agy on macOS is the exception, at 176 KiB
  (#3871): macOS has no such limit, but agy itself cuts a prompt at 192,000 bytes and reports
  success, so its budget stays under that cut on every platform. So an agy
  run started on macOS and resumed on Linux can hold a part that Linux refuses; a cell's part size
  is kept from its first dispatch. An advisor's claims are split into smaller, equal parts until
  each part's prompt fits with about 3 KB to spare for a retry's note. So this is reached in two
  cases: the menu and one claim are over the budget, or an agy cell was sized on macOS and the run
  resumed on Linux, where a smaller split would have fitted but the part size is kept. The size
  counted is the text as the host is handed it, and only the
  runner's own refusal ends the retries: a host that prints `prompt-too-large` itself failed a
  launch, and is retried like any other.
  The per-entry cap is not a flag — re-run to resume from disk, which starts every
  streak at zero. In session mode the streak is per-invocation, since nothing there advances except
  a human persisting a reply that passes the phase's done predicate. A failure the **host** caused —
  an auth refusal, a quota, a plan or session limit, a rate limit, or the provider itself being down
  — is not that entry's failure and is never counted toward that cap (#1623). It is recognised from
  the **host's own error surface** — the CLI's error line or the provider error object it printed,
  never the agent's reply, which on two of the three families is quoted into the failure message and
  routinely mentions quotas, 403s and authentication because that is what the reviewed code is about
  — and only from a structured shape in it: an error kind the provider names
  (`authentication_error`, `insufficient_quota`) or a status touching its reason (`403 Forbidden`,
  `auth_error: 403`), never a bare word or a bare number. The loop stops **launching** as soon as
  the batch's most recent launches are host-class — two of them, or one full `--concurrency` round,
  whichever is larger — cancelling whatever is still queued and draining what is already in flight,
  so an outage that begins at entry 12 of 78 costs the pool's width in further launches rather than
  66 (#1721). It then ends with the terminal status `paused` whenever the batch **ends** in
  host-class failures, even when an earlier launch in it failed for its own reasons — that one keeps
  its charge, and a success from a launch made *after* the first host-class failure is what says the
  host is back and cancels the pause. The status names the host, the failure class, how many
  launches it took down and how many of the batch's entries were never launched at all, and it tells
  you to re-run the same command with the same flags once the host is back, the bounds included
  (`--max-budget-usd`, `--max-iterations`, `--concurrency`, `--entry-timeout`, `--max-turns`):
  the engine refuses a resume that changed an anti-drift flag, but a re-run that dropped a bound
  would run unbounded. Nothing is lost by stopping: no entry's attempt budget was charged and the failed
  launches left nothing behind, so every reply that did land is kept and re-running the loop resumes
  this run where it stopped; the interrupted checkpoint's per-cell attempt marker is given back
  exactly as a Ctrl-C gives it back, for the cells the host failed and the cells the stop never
  launched (neither was ever given a turn) — and that give-back happens whenever the stop cancelled
  anything, not only when the batch ends `paused`, since a later launch answering cleanly can close
  the run after the stop has already fired, so three paused runs during one outage do not drop the
  cells the way three automatic iterations of it used to. A **resume** run while the host is still
  limited stays `paused` too (#3646): its capability probe could not launch, so a guard that read
  unknown for that reason is not posture drift. The stored posture is left as it was, nothing is
  dispatched, and the same resume advice applies. A probe that ran and proved less is still drift.
  `paused` exits **non-zero**, so a CI job
  cannot read an outage as a clean review. A batch that mixes the two classes charges only the
  entry-class failures, and the cap above is unchanged for them. A **second** stop rule — the
  `--max-budget-usd` cap described with the flags above — stops launching the same way, and the
  stop inside a batch charges no one; the loop's own "stopped launching after …" line names which
  of the two fired, so a budget stop does not read as a host outage. Re-running a loop that is
  already at its cap charges no one either (#3740): a dispatch is charged when it is handed out,
  once, and the launch it finally gets is that charge. (Until 5.5 each such re-run charged every
  pending cell with nothing launched, and three of them exhausted the cells.) A cell whose third
  dispatch was planned and never launched is not exhausted: it is launched when the cap is raised.
  A **third** rule is yours: a
  **drain-and-pause** (#3350). A headless loop prints `driver loop: pid N; kill -USR1 N drains and
  pauses` when it starts; send it `SIGUSR1` and it launches nothing more — not even the next queued
  entry a freed worker would pick up — lets the running entries finish within `--entry-timeout`,
  persists and ledgers them as usual, gives back the attempts of every entry it never launched and
  exits `paused`, so re-running the same command without `--reset` resumes where it stopped.
  Between batches it exits before arming the next one. The request only sets a flag: Ctrl-C and
  SIGTERM still stop the loop immediately, before or after it, and a second `SIGUSR1` is ignored. If
  the run reaches `complete` first, it completes. A platform without `SIGUSR1`, or a process whose
  `SIGUSR1` already has a handler, says `pause unavailable` in that line instead.
  A **review cell** is bounded separately, by its
  own three-dispatch retry budget: once a cell has spent it the phase advances rather than wedging
  on a cell that cannot be recovered, so the run reaches `complete` having lost it. That is not a
  clean run and the terminal status says so — `cells_exhausted: <n>`, with the same count and each
  cell's `group/domain` in the message. The key is ABSENT, not zero, when nothing was lost, so a
  clean run's status is unchanged for everything that already parses it. When EVERY review cell is
  exhausted the status also carries `review_axis_empty: true` and the run exits 1 (#3220): it is
  still `complete`, and the report is written, but no review cell answered, so its health and
  risk read unknown (risk keeps only the worst tool finding, a lower bound). A dispatch closed for
  good before an answer (a prompt too large to launch, #3861), a review cell's or a verify cell's,
  is named the same way: `dispatch_final: <n>`, each budget's name in the message, and its reason
  in `.panopticon/dispatch-final.json`. Absent when none was (#3870). Before that point, a
  batch whose every self-writing entry came back with a permission denial naming its own `out_file`
  stops the loop with an `error` after that attempt, rather than spending the other two rounds on
  the same denial. Only Claude reports a Write denial by path, so on Codex and Kimi that rule
  cannot fire. A budget file that is
  PRESENT but unreadable — a torn write — refuses instead, naming the file and `--reset`: read as
  empty it would refund every attempt the run really spent (#1809). One module owns every budget's
  arithmetic, so a VALUE that is not a count refuses the same way, naming the offending key as well
  as the file (#1767). **A dispatch entry does not get to describe itself** (#1720): the request
  travels through `.panopticon/runs/<tag>/dispatch-request.json`, a file inside the reviewed tree, so an
  entry's `agent` must be one of the registered panopticon shell names (`panopticon-scout`,
  `panopticon-domain-panel`, `panopticon-domain-advisor`, `panopticon-advisor`,
  `panopticon-setup-scan` — and on kimi, where the name becomes a `--agent-file=` path, that path
  must still resolve inside the registration directory), and an entry's `enforced` flag must agree
  with the posture this run's own capability evidence proves. A foreign, traversing or absent
  `agent` refuses the ENTRY — never a quiet fall-back to a bare, unenforced launch; a disagreeing
  `enforced` flag refuses the whole RUN before the batch opens, so nothing is launched and nothing
  is charged, and the remedy is `--reset` or a fresh readiness run rather than a retry. The engine's
  own refusals (flag drift, posture drift, shadow shells, an unproven write boundary) surface unchanged;
  Ctrl-C in headless mode — or a SIGTERM, which the driver raises as the same interrupt (every later
  SIGTERM while it cleans up is ignored) — cancels the queue, terminates any child its runner
  registered a handle for and the running phase child's whole process group (each leads its own
  session, which the terminal's process-group SIGINT never reaches), ledgers what it cut, disarms
  both guards, keeps every entry that had settled, rolls the unfinished ones back to the checkpoint,
  and exits `error` with a message beginning "interrupted:" — the next `driver loop` resumes that
  phase with only the unfinished entries (and any settled failure owed a retry), and `--reset`
  discards the whole run instead. A `SIGKILL` or a power loss reaches none of that teardown, so it
  leaves the batch's own record behind instead, and the next `driver loop` rolls that batch back
  before it resumes (#1698, above).

Phases run in order — `readiness` → `discovery` → `coverage` → `tools` → `review` → `verify` →
`synthesize` → `validate`:
- **`readiness`** — the scanner/environment checkpoint, and deliberately the FIRST step, because
  `coverage` is the first one that spends money (#1637 P08). It probes the Docker daemon and the
  `panopticon-tools` image, re-reads the committed `panopticon.yml`, and records this run's host
  posture and target root as informational rows; the verdict lands at
  `.panopticon/runs/<tag>/readiness.json`
  (`{schema_version, run_id, checked_at, ready, flags: {tools}, checks: [{name, ok, detail}]}`). It
  **fails closed**: a missing image with tools enabled is an `error` before a single dispatch entry
  is written, carrying every failed row's remedy verbatim —
  `docker pull ghcr.io/panopticon-scanner/panopticon-tools:latest && docker tag ghcr.io/panopticon-scanner/panopticon-tools:latest panopticon-tools:latest`,
  or `docker build -t panopticon-tools <the panopticon repo root>`, or `--no-tools`. **`--no-tools`
  is the disclosed opt-out**: the two docker rows become `ok: null` ("not applicable"), the run
  proceeds without scanner evidence, and that choice is stated in `tools-ran.json`, in the report's
  tool coverage and in `meta.tools.panels_with_scanner_context` — it is never silent. It launches no
  host binary and dispatches nothing (the capability posture is already established, on every
  invocation, before any phase runs), and its pass is re-evaluated whenever the manifest's `tools`
  flag differs from the one the artifact was written under, so a `--no-tools` pass can never stand
  in for a tools-enabled run.
  **Advisory data (#3798).** The scanners run offline against advisory data frozen in the image
  when it was built (NVD, OSV, Trivy, RustSec, ruby-advisory-db), so a run can only report an
  advisory that data already held. With tools enabled, readiness reads the dates the image build
  recorded, with one short launch of the image (no network, read-only, nothing mounted, the
  scanners' own privilege drop) that prints `/opt/panopticon/advisory-data.json`. The
  `advisory-data` row is the dates when every source is current. It is a **warning** when a source
  is older than 7 days or its date cannot be read (an image built before #3798 has no file, and a
  launch that fails or times out reads the same): printed as `readiness: WARN [advisory-data] …`
  before any agent is dispatched, recorded in `readiness.json`, and carried as `warnings` on every
  status of the run, which the host shows to the operator before it dispatches. It never fails
  readiness and moves neither the gate nor certification. To refresh: pull the published image
  (rebuilt daily), or rebuild a local one with the command in the README. `driver readiness`, the
  verb, launches nothing and has no such row.
  On `main`, the remedy names a MUTABLE tag on purpose — it has to be runnable from the line it is
  printed on, and DEVELOPMENT.md's "One residual to know about" accepts the unpinned tools image
  as a development-line cost. A supported release branch instead sets
  `scripts.tools_image.DEFAULT_IMAGE` to its cut's manifest digest; the same readiness row names
  only that exact pull and never offers main's moving tag or a local rebuild. `panopticon.yml`
  cannot override the branch-owned reference. The trust step is there for an
  operator who wants one, and readiness does not take it for them: CI attests every
  `panopticon-tools` image it publishes (`docker-publish.yml`'s `attest-build-provenance` step,
  subject `ghcr.io/panopticon-scanner/panopticon-tools`, pushed to the registry), so
  `gh attestation verify oci://<image ref> --repo panopticon-scanner/panopticon` says whether the
  bytes that arrived came out of this repository's build. That step is `continue-on-error: true`, so
  a missing attestation reads as unknown, not as tampered.
- **`discovery`** — `discovery.py --repo-scan` writes `.panopticon/runs/<tag>/groups.json` against
  the committed `panopticon.yml`. **Discovery completes only on a well-formed groups artifact**
  (#1643): the driver stamps the artifact with this run's `run_id` and then requires it — a `groups`
  LIST whose every record carries a non-empty `name` and a `files` list of strings, and at least one
  group carrying at least one file (an empty leaf beside real ones is normal; an artifact whose
  every record is empty is the same empty success as no record at all) unless the scope legitimately
  selected nothing (`--files` whose list pruned to nothing) —
  because the predicate used to be "it parses", and `{}` parses, so a corrupt or truncated child
  output completed the phase, coverage derived zero groups and every later `all(...)` over that
  empty collection was true by definition; one malformed round is re-run, and a second identical one
  ends the run `error` (`discovery produced no usable groups`) rather than letting it walk to a
  report having dispatched no review cell. The same rule holds for the other two phases whose
  predicate was parse-only: `coverage` counts a group covered only when `coverage-<group>.json`
  carries this run's `run_id` and an `effective` list (an empty list is a real answer; an absent one
  is the file not having been computed), and `synthesize` is done only on a report carrying a
  `summary` — the phase validates its own artifact against the published schema, and a parse-only
  predicate let any parseable file at that path skip that check entirely. In all three the execute
  side applies the SAME test, so a predicate cannot refuse a file its own phase then declines to
  recompute.
- **`coverage`** — one batched `scout` checkpoint carrying every pending group's scout (below), then
  widens each group's floor panels by its scout's valid domains.
  - **What decides the objective floor (#2099):** only `coverage_model`'s file signals (the gated
    COD/DAT/TST/ARC floor and the SEC floor), with the one predicate it shares with discovery,
    `discovery.is_test_file`.
  - **What doesn't (#3485):** discovery no longer writes the dead per-group `panels` schedule to
    `groups.json`. Older artifacts that carry it remain valid and the field is ignored; the legacy
    schedule, its omission and a list of every domain route byte-identically in
    `tests/test_surface_signal_contract.py`.
  - **Where signals live:** that test pins coverage's routing signals and the single naming
    predicate it shares with discovery.
- **`tools`** — deterministic, not discretionary: runs
  `python3 skill/scripts/run_tools.py --target . --out .panopticon/runs/<tag>/tools --deps` unless `--no-tools`
  was passed; a skip is never silent — it's always recorded in `tools-ran.json` and surfaced in the
  phase status message, and a no-output / Docker-absent skip additionally writes LOUDLY to stderr.
  An **environmental** skip is not done (#1637 P08): the phase counts as complete only when the scan
  RAN, CRASHED, or was switched off with `--no-tools`, so a marker written because Docker or the
  image went missing mid-run is re-evaluated on the next `driver run` — one `docker image inspect` —
  and installing the image retries the scan while every scout and review artifact already on disk
  stays there. With `readiness` failing closed ahead of it, that branch is only reachable when the
  environment moved underneath a run in flight. The retry is scoped to the **invocation**, not to
  the engine step: each `driver run` mints one token, the marker records which invocation attempted
  the scan, and a skip carrying the current token is done for that invocation — without which the
  engine, which recomputes its cursor every step, would re-select `tools` immediately and spin.
  **`--no-tools` is the non-destructive rescue** when the environment will not come back: it is the
  one anti-drift flag a run in flight may relax (OFF only — turning tools back on stays drift,
  because the panels already dispatched cannot un-see what they were shown), the manifest records
  the change with its previous value and a timestamp in `flag_changes`, and the report discloses it
  as `meta.tools.disabled_mid_run` and in the body. `--reset`, which throws every paid scout away,
  is no longer the only exit. Every mode prunes tool findings under fixture-corpus paths by default
  — both standard and redteam (#1055: redteam no longer auto-includes them in the report BODY;
  fixture CONTENT injection-hunting stays a review-panel job via `panopticon.yml`) — for tool-path
  parity with the review-side prune (#434); `--include-fixtures` opts in. Python **virtualenvs are
  excluded from the tool axis** in every mode — any directory carrying a `pyvenv.cfg` **and the
  shape of an installed environment** (an interpreter under `bin/`/`Scripts/`, or
  `lib/python*/site-packages` — #1839: a bare marker beside real source is one committed file, not
  an environment), plus the conventional `.venv`/`venv` names (#1638 P09) — both at ingest, at any
  depth, and — for the scanners that expose the knob (semgrep `--exclude`, trivy `--skip-dirs`,
  bandit's `--exclude` plus a **scanner-owned** `--ini`) — in the scan itself, where the virtualenvs
  are the ones found near the target root: `tools-manifest.json` lists each directory the scan
  DETECTED with its reason under `excluded_dirs` and a `skipped` flag saying whether the scanners
  were told to leave it alone, and the `depth_bound` beside it says how deep that walk looked, so
  the manifest list is a bounded subset of what ingest prunes. **A prune by path name applies only
  to a plain path (#3771):** a location with a `..` segment, a `%`, `?`, `#`, backslash or control
  character, or a leading scheme or drive (`https:`, `C:`) names no file in the tree, so its
  finding is kept and reported whatever directory the text spells, and no `exclude_paths:` glob
  excludes it. **Three of those prunes rest on a
  directory NAME and nothing else** — a vendored directory (#1578), a `venv`/`.venv`/`site-packages`
  segment with no `pyvenv.cfg` behind it, and the fixture corpus — and #1839 adds a fourth class on
  different evidence, a `pyvenv.cfg` MARKER the target wrote (`virtualenv-by-marker`), so each one
  is disclosed per segment in `meta.coverage.tools_suppressed`, on the ingest's stderr line and on
  the gate's own verdict line, grouped by class (`vendored` / `virtualenv-by-name` /
  `virtualenv-by-marker` / `fixture-corpus`), and under `--security redteam` all of them are **gated
  anyway when the finding is CRITICAL or secret-class** (#1740 widens #1578's one class to all of
  them; the #1578 owner ruling of 2026-09-22 -- policy C -- narrows WHICH findings, to a CRITICAL or
  a secret adapter's hit or a credential CWE, so bundled-library lint noise cannot drive a merge
  gate while a planted payload or a committed secret under `vendor/` still can; a **secret adapter's
  findings are graded HIGH at the parse** (`tools/sarif_utils.py` `SECRET_ADAPTERS`), because real
  gitleaks SARIF states no `level` at all and the `warning` default had been grading every committed
  credential MEDIUM -- below the gate floor, so the CI gate could not fail on one at any path): one
  predicate, `ingest_tools.gates_when_suppressed`, answers for both gates, `security_gate` counts
  them and prints how many it counted against how many it disclosed only,
  `meta.coverage.tools_suppressed_gated` publishes the counted half and `tools_suppressed_not_gated`
  the declined half (a subset of `tools_suppressed`), and under `--security redteam` the runner
  hands the scanners' exclusion knobs **no virtualenv at all** — #1740 stopped at the name-only
  kind, and #1839 extended it to the marker-confirmed kind, because a `pyvenv.cfg` the same target
  WROTE is more attacker-controlled than a directory name it chose — so there is a finding left to
  re-admit: semgrep and trivy scan it, and so does bandit, whose config is now the **scanner's
  own**. That re-admission costs the #1638 P09 walk saving under redteam: all three scanners walk
  `site-packages` in full, which is wall-clock and tool-timeout cost rather than report noise (the
  ingest still drops those findings and hands back only the CRITICAL and secret-class ones), and the
  only knob for it is `--exclude '**/.venv/**'` — gate POLICY, out of scope in every mode and never
  re-admitted, not a shorter walk. **bandit always runs with an EXPLICIT `--ini`, and the mode says
  whose.** Under `--security redteam` it is `/panopticon-config/bandit.ini`, a file staged per run
  into a scratch directory and bind-mounted read-only, whose text is a CONSTANT — bandit's parser
  defaults plus `.worktrees`, **no `tests`/`skips` key at all**, and no target-derived string of any
  kind (an ini that fails to arrive or fails to parse is fail-OPEN in bandit, so nothing
  load-bearing may live only there). Under `standard`, a `.bandit` the scanned repository committed
  is pinned instead (`--ini /src/.bandit`) and nothing of ours is staged: that is an operator
  scanning their own repository, and the owner ruling of 2026-09-25 on #1924 leaves their file to
  them, the same standard/redteam split the gate already uses — and this repository's own CI
  (`security.yml` and the fork-PR `security-fork.yml`) scans in `redteam`, so a `.bandit` is
  honoured only on an operator's own `standard` run and never on either check. Honouring it takes
  the runner's own
  `-s B101,B404,B110,B112` OFF that launch's argv: measured at the pin, bandit 1.9.4 exits 2
  ("Non-exclusive include/exclude test sets") and writes no SARIF at all whenever a pinned ini's
  `tests` key overlaps the CLI list, and a selected-but-unproduced scanner (#1452) is not what
  honouring the operator's file means -- their file chooses the checks, ours chooses them in every
  other case. The `--exclude=` values stay either way; a CLI exclusion merges with an ini cleanly
  at the pin. A target with no `.bandit` of its own gets ours in either mode, and because the
  `--ini` is explicit in every case, #run7's multiple-`.bandit` discovery ERROR stays bypassed
  whether or not the target ships one. `tools-manifest.json` says which of the two the scan ran
  under, per tool, in `scanner_config` (`"target .bandit (its skips and tests)"` or
  `"scanner-owned"`), so "bandit reported little" can be read against it.
  This run's virtualenvs ride on the CLI either way, as attached
  `--exclude=` values, each path component checked against an allowlist (`[A-Za-z0-9._-]`, no
  leading `-`, never `.` or `..`) so a directory named `a,b` or `{src,q}` is scanned and NAMED
  rather than expressed. The redteam half is what #1839 changed: the target's copy used to be
  pinned whenever it existed, in every mode, which let the reviewed repository choose bandit's
  `exclude` — and through the same file its `tests`, which no exclusion merge mitigates (#1839,
  run-14 SEC-752508850: a committed `tests = B999` reduced the merge gate's Python SAST to one
  check). That was the first increment of the
  target-controlled-configuration class tracked under #1924 (the scan-root half; #1877 closed the
  cwd half), and the rest of that class follows it — SPLIT IN TWO, because the two kinds of in-tree
  suppression are not the same claim (#1839, run-14 SEC-284952751 + SEC-1202454595). An ignore FILE
  the reviewed repository commits is scanner CONFIGURATION. **Trivy** replaces its file with a
  scanner-owned one in BOTH modes: `--ignorefile=/panopticon-config/.trivyignore`, a constant
  naming no advisory, staged the way bandit's ini is — one read-only FILE mount per launch, the
  scratch holding it left at its own 0700 because the container reads the bind target. That flag is
  **belt only**, in those words: the real-image round measured trivy 0.74.0 resolving the default
  `.trivyignore` against the WORKING DIRECTORY (0.76.2 the same, re-measured for #3420), a
  per-launch scratch since #1877, so a
  `.trivyignore` committed at the scan root was already not read on main either. The flag closes
  nothing that was open; it pins the posture explicitly against a version that reads the scan root.
  **osv-scanner** runs with
  `scan --config <its own scratch>/osv-scanner.toml`, an empty document that overrides the
  per-DIRECTORY `osv-scanner.toml` lookup osv-scanner does inside the scanned tree (the one adapter
  of the four SEC-1202454595 named that #1742 left standing — cargo-audit, bundler-audit and
  brakeman already generate their own). Each file is staged per launch and fail-CLOSED: one
  that cannot be written skips that tool, which then lands in the manifest's `missing`, and never
  the scanners queued behind it. An inline suppression COMMENT is the other kind, and it lives in
  the target's SOURCE rather than its config — in the diff a reviewer reads. Under `--security
  redteam` the tree is untrusted and every scanner whose knob was verified against the pinned image
  is told to stop honouring one: semgrep `--disable-nosem`, bandit `--ignore-nosec`, gitleaks
  `--ignore-gitleaks-allow`. **For semgrep that flag is belt and the INGEST is the lever**, and the
  real-image round is why the distinction is stated rather than implied: at the 1.179.0 pin semgrep
  REPORTS a `# nosemgrep`'d result either way, marking it
  `"suppressions": [{"kind": "inSource"}]` in its SARIF, with and without `--disable-nosem` —
  identical output. So the decision is made where the SARIF is read: under `standard`
  `tools/sarif_utils.sarif_to_findings` DROPS a result carrying an accepted `inSource` suppression
  (a `status: "rejected"` entry never took effect, and an `external` kind is not the tree's to
  write) and COUNTS it; under `redteam` it is an ordinary finding. The count is published per tool —
  `meta.coverage.adapters.<tool>.suppressed_in_source` in the report, and on `security_gate`'s own
  verdict line beside the excluded and directory-name counts — because a honoured suppression that
  nobody can count is just a smaller scan. Every ingest carries this run's mode for that reason: the
  gate's head AND baseline reads, the report's `--tools-dir` ingest, the driver's independent
  tool-verify queue and the review-time "don't re-derive" map, so no two of them disagree about
  which findings exist. That last one is appended by the ADAPTER, which builds gitleaks' argv
  inside the container, so every adapter dispatch now carries this run's mode as an explicit
  `--security <mode>` argv pair — an argv pair rather than an environment variable, which a target's
  own hooks could set, and a token the entry point does not recognise fails that tool closed. Under
  `standard` the comment STANDS: `standard` is an operator scanning their own repository, who made a
  reviewed, in-diff decision, and the scan is not the place to overrule it. **This repository's own
  CI (`.github/workflows/security.yml` and the fork-PR `.github/workflows/security-fork.yml`) scans
  in `redteam`**, so nothing target-authored is honoured on either check — neither an inline comment
  nor a root `.bandit` — and a `standard` run is an operator's own, deliberately. It stands
  DISCLOSED rather than silently: `tools-manifest.json` carries `suppression_comments`,
  `{"<tool>": "ignored" | "honoured" | "n/a"}`, one row per assessed tool, read off whatever
  DECIDES it — the argv the runner actually built for bandit and gitleaks, so taking a flag away
  changes the claim instead of leaving an intention behind, and the run's MODE for semgrep, whose
  lever is the ingest and whose flag is belt (reading that row off the belt would say `honoured` on
  a redteam run the moment the belt came off). Same construction as `network` and `redacted` **in
  `tools-manifest.json`** (`network` also reaches the report's `meta.tools`; these two rows live in
  the manifest only). `n/a` is a tool
  whose argv honours no such comment at all; a tool with NO row was not assessed, which is
  deliberately not the same claim. Two residuals are disclosed on that line rather than guessed at
  on an argv: gosec's
  `// #nosec` and eslint-security's `/* eslint-disable */` stand in both modes, because neither
  tool's knob was verified against the pinned image in this round and a flag a scanner rejects is a
  tool that exits non-zero and writes no SARIF (the #1452 selected-but-unproduced class). Two ignore
  FILES have separate rules. **Gitleaks** v8.18.4 always loads a source-root
  `.gitleaksignore` (#1957). At this pin the adapter gives Gitleaks an explicit
  scanner config and no ignore-path override, while its scratch cwd still
  permits the binary's source-root read. That makes the source-root overlay
  sufficient for this launch; it does not prove every possible ignore path is
  covered. Under `standard`, `honoured` means the operator's path is left in
  place for Gitleaks. It does not promise the binary can consume a non-regular
  file. An unreadable path is likewise left in place and does not stop the scan.
  Under `redteam`,
  an existing regular file is covered by a scanner-owned empty file mounted read-only at
  `/src/.gitleaksignore`. The empty file is 0644; its private directory remains 0700; the target
  tree is untouched. An absent ignore file needs no mount. A symlink or other non-regular
  mountpoint is unsafe because Docker can follow it and hide source, so Gitleaks is recorded
  missing rather than launched in redteam. Staging failure has the same result, while other
  scanners continue. The mountpoint is checked again after capture; a changed
  or unreadable identity discards that capture. A transient swap and restore
  between checks remains possible. Only a produced Gitleaks scan records
  `ignore_files.gitleaks` as
  `honoured`, `neutralised`, or `absent` in `tools-manifest.json`; the gate discloses that
  observed value beside its verdict. This field concerns an ignore FILE and stays separate
  from `suppression_comments`, which concerns inline source comments. **Semgrep 1.177.0 ignores
  target-authored `.semgrepignore` and `.gitignore` files in both modes.** Its argv carries
  `--x-ignore-semgrepignore-files` and `--no-git-ignore`, then repeats the pin's administrative,
  generated-code and package-manager exclusions explicitly. The repeated list deliberately omits
  Semgrep's four common-test defaults (`test/`, `tests/`, `testsuite/`, `*_test.go`) so real test
  code is scanned. Three jobs fit the runner's four-CPU ceiling without Semgrep's nine-job default
  oversubscription. The list also excludes Panopticon run/worktree/design data and generated Python
  caches, so disabling Git ignores does not turn those artifacts into source. The x-flag is
  internal and therefore guarded by the pinned live-tool regression. Committed `exclude_paths`
  values are attached to Semgrep as `--exclude=` arguments and recorded in the manifest, so an
  intentional fixture or golden corpus does not consume the expanded scan; ingest applies the same
  disclosed policy to every tool. A target Semgrep file cannot make that choice. A produced capture
  records `scanner_scope.semgrep: test-paths-v1` only when every scanner-owned scope argument was on
  the launched argv.
  **Semgrep's per-file limits are stated, and every hit is disclosed (#2957).** The argv passes
  `--timeout=5` and `--timeout-threshold=3`, Semgrep's own defaults. A rule that runs longer than
  5 seconds on one file loses its findings in that file. A file on which 3 rules time out is
  abandoned, and no rule's findings from it survive. Semgrep still exits 0 in both cases. A target
  can cause it: a 400 KB file holding one long expression was abandoned on every run on an idle
  machine. The limits are not raised, because that only moves the file size a target needs. With
  both off, a 900 KB file still ran past 400 seconds, which is beyond `TOOL_TIMEOUT` and would lose
  the whole Semgrep run. Instead, ingest reads Semgrep's `Timeout` notifications from the SARIF. The
  file is named only in the message text. Each timed-out file is listed in the adapter's
  `file_coverage` as `rule_timeout` or `timeout_abandoned`, with its count, and so lands in
  `meta.coverage.tools_file_partial`. `summary.coverage_certified` is then false. A timeout whose
  file cannot be read off the message is counted as unlocated and is still partial. Semgrep's
  `Syntax error` and `Other syntax error` notifications are likewise partial coverage of the named
  file (#3229), either for the named rule or for all applicable rules when the file parser failed;
  `syntax_error_files` distinguishes the exact number of located files from the number of
  diagnostics. Those parser limitations remain in `meta.coverage.tools_file_partial`, but their
  bounded file names are disclosure-only in `summary.coverage_note` and do not withhold
  certification by themselves (#3603). The native-language refinement (#3611) uses the same
  extension map as the setup spine; an extensionless file or one with an unmapped extension is
  classified by a bounded shebang read (that probe can promote, never demote, an extension).
  A parser gap in Markdown, HTML, config, or another non-native file stays warning-only. A native
  parser gap inside this run's reviewed universe (the `groups.json` file lists, including SEC
  carve-out groups) is identified across casefold-plus-NFC spelling differences between Git's
  index path and Semgrep's on-disk path. It is added only to its covering effective SEC cell when
  that in-universe set is at or below the absolute run cap of 20. The cell receives an explicit
  manual-security-review instruction and its findings envelope must echo the exact
  `targeted_review` path list.
  `meta.coverage.targeted_review` names each target, its language, where it was dispatched, and
  which valid completed SEC cell covered it. A native gap outside the reviewed universe -- a
  pruned fixture-corpus file, for one -- is warning-only, consumes none
  of the cap, and appears in the separately capped `targeted_review.out_of_scope` list. No SEC cell,
  a failed or malformed cell, or an incorrect attestation leaves an in-universe file uncovered and
  withholds certification. A missing or rejected groups inventory makes membership unknown and
  withholds certification; a valid `groups: []` instead proves every row is outside the universe.
  The producer publishes at most 1,000 native parser-gap rows, and a 1,001st withholds certification
  whatever the eventual universe because its membership cannot be recovered. More than 20
  in-universe native parser-gap files is a scanner-coverage failure: it withholds certification
  without dispatching bulk work to reviewers. An unlocated
  syntax notice, or a syntax notice accompanied by a timeout,
  size skip, unavailable capability, Dockerfile gap, or unknown/malformed coverage fact, still
  fails closed; a mixed capture names both the parse limitation and the certifying gap. Semgrep's
  `Missing plugin` notification is the sole explicit notification allowlist entry (#3610).
  `Timeout`, `Syntax error`, and `Other syntax error` retain the classifications above; every other
  descriptor id is a certifying coverage gap. If the notification has a standard SARIF location,
  or its message uses one of Semgrep v1.183.0's two source-pinned location forms, the bounded file
  appears as `scanner_notification` with bounded inert `notification_ids`, and the coverage note
  names both. The location must resolve below the scanner's `/src` target: an `Invalid YAML`, rule
  parse, or other notification naming `/opt/semgrep-rules` is unlocated and can never become a
  target-repository review file. Otherwise it increments `unlocated_records`. A malformed note or
  descriptor likewise fails closed as unlocated. The notification's diagnostic prose is never
  published.
  **Files over Semgrep's size limit are listed by the host (#3193).** The argv also passes
  `--max-target-bytes=1000000`, Semgrep's own default. Semgrep skips every regular file larger than
  that, of any kind, binary included, and its SARIF says nothing about it. So when the capture lands,
  `semgrep_targets` walks the target on the host and stamps the capture with the files over the
  limit. The walk never follows a symlink, which Semgrep never selects either. It drops a path only
  when one of the argv's own `--exclude` patterns matches it, in a pattern form that was measured
  against Semgrep's own target listing. A path under any other form stays listed. Each listed file
  appears in `file_coverage` as `size_skipped` and so in `meta.coverage.tools_file_partial`. A
  capture with no listing, a malformed one, or a walk cut short is partial too, never "nothing
  skipped". A large asset or data file therefore withholds certification unless it is excluded
  through `exclude_paths`, which is disclosed.
  **A directory whose name cannot be expressed as an exclusion (a path component outside
  `[A-Za-z0-9._-]`) is never passed to an exclusion knob** in either mode: `--exclude`/`--skip-dirs`
  take PATTERNS, so a directory named `*` was
  `--exclude=*` and one `mkdir` emptied semgrep's and trivy's scope. It is scanned instead, and its
  manifest row carries `skipped: false` and a `note` saying why — as does a `pyvenv.cfg` with no
  environment under it. In `standard` mode the virtualenv skip that DOES stand is no longer silent
  either: the directories are counted under the two reserved CLASS keys, `virtualenv-by-marker` and
  `virtualenv-by-name`, in `meta.coverage.tools_suppressed` and named on the gate's verdict line (`3
  directories removed from the scan as virtualenv-by-marker ('.venv', 'env'); virtualenv-by-name
  ('venv') — re-run with --security redteam to scan them`), counted in DIRECTORIES rather than
  findings because the scanners never entered the tree — the rule for reading that tally is that a
  key which names a CLASS counts directories and every other key counts findings. Both halves are
  counted, the name-only skip a bare `mkdir .venv` buys included, and every target-authored name on
  those lines is `ascii()`-escaped with the list capped at ten and the remainder named:
  `excluded_dirs` is written into the reviewed tree, and a directory name holding a newline forged a
  second line that read like a clean verdict. The ingest side of the marker rule moved with it
  (#1839, the half the driver's own report reads): a finding under a marker-confirmed virtualenv is
  dropped at ANY depth as before, but it is now counted under a `pyvenv.cfg:<dir>` key of that
  fourth class and handed back for a redteam gate to re-admit, and a bare `pyvenv.cfg` with no
  interpreter or `site-packages` under it prunes NOTHING at either stage — one predicate,
  `venv_scope.has_venv_shape`, answers for the scan and the ingest. Finding the virtualenvs,
  deciding which of them a scanner may be told to skip and rendering that onto each tool's argv
  all live in `skill/scripts/venv_scope.py` (#1762 part 4); `run_tools.py` calls them and
  `ingest_tools.py` imports the predicate. An operator's own
  `--tools-exclude`/`--exclude` glob outranks it, like the name rules. A prune that rests on
  evidence nobody disputes — a nested `.worktrees` checkout, `.git`, panopticon's own `.panopticon/`
  artifacts, generated bytecode — stays silent in both modes, and `--tools-exclude`/`--exclude`
  globs stay operator policy: excluded, counted, and never re-admitted by any mode. dependency
  AUDITING is untouched, since pip-audit/osv-scanner/trivy read `requirements*.txt`,
  `pyproject.toml` and the lockfiles at the target root rather than the venv tree.
  **pip-audit audits a GENERATED, sanitized requirements
  list** (#1646), never the repository's own file: `pip-audit --requirement <path>` RESOLVES what
  that file names, and requirements syntax admits `-e .`, `./local/path`, `git+https://…`,
  `https://…/x.tar.gz`, `--index-url`, `--find-links`, `-r` and `-c` — resolving any of the first
  four invokes the reviewed repository's **PEP 517** metadata/build hooks, so the target's own code
  ran under the scanner account, online (pip-audit is the one ONLINE_ONLY adapter). Both branches —
  `requirements*.txt` and the static `[project.dependencies]` read — now write a temp file holding
  only lines that parse as a bare **PEP 508** requirement (`name[extras] specifier ; marker`, no
  URL, no path, no option line); `\`-continuations are joined BEFORE classification, the way pip
  joins them, so `--extra\` + `-index-url …` is judged as the option line it reassembles into;
  `--hash=` tokens are stripped from a kept line; and `-r`/`-c` includes are followed **one level**,
  confined to the target root, so the ordinary `requirements.txt → -r requirements-base.txt` layout
  still audits. "No path" has a trap in it: pip decides a requirement is a local archive on a
  **suffix match** (`is_archive_file`, against its `ARCHIVE_EXTENSIONS`) *before* it considers
  whether the string looks like a path at all, so a bare `evil.tar.gz` with no separator resolves to
  `file://<cwd>/evil.tar.gz` and runs its build backend — such a name is dropped as `archive name`,
  and, belt and braces, pip-audit is given an explicitly empty **working directory** (`-w` on the
  container, `cwd=` on the process) so cwd-relative resolution has nothing to find even if the
  grammar ever slips. The manifest it reads must itself resolve inside the target: a symlinked
  `requirements.txt` pointing out of the tree is treated as absent and named in `source` as
  `outside target`, never read. The fix is the generated file, not a pip-audit flag — `--no-deps`
  was the rejected alternative. That makes the dependency audit PARTIAL, so it is disclosed rather
  than left silent: `tools-manifest.json` carries `sanitized.pip-audit`
  (`{source, kept, dropped: [{line, reason}], hashes_stripped}`, credentials masked at the
  producer), the report copies it to `meta.tools.sanitized`, `report.json.html` prints *pip-audit: N
  requirement lines not audited (editable/local/VCS)* beside the coverage line, and the per-finding
  tool advisor is told the same before it is asked whether a package is present. Those dropped lines
  are target-authored text bound for two published artifacts, so the disclosure is **bounded** like
  every other path here: the manifest is read to at most **1 MiB** or 20,000 lines
  (`truncated: true` when that bit), at most **200** rows are listed with the remainder counted in
  `dropped_truncated` (the printed N is the true total, not the listed rows), and each row is
  redacted and then cut to 200 characters. `tools-ran.json` is unchanged. **The two online adapters
  reach their advisory endpoints, and reach them only through the proxy** (#1645): `--network none`
  covers every other scanner, and pip-audit/npm-audit got Docker's *default bridge* instead — every
  service reachable from the runner's network, private ones included — because `--online` decides
  *whether* they run and never *where* they may connect. A run that selects one now creates a
  per-run `--internal` network with no external route and one digest-pinned **tinyproxy** sidecar
  bridging it to the internet under `FilterDefaultDeny Yes`, and each online container runs on that
  network alone with `HTTP_PROXY`/`HTTPS_PROXY` pointed at the sidecar and an explicitly empty
  `NO_PROXY` (the first and only environment ever passed into a scanner container, composed from the
  sidecar's address rather than read from the host): pip-audit may reach `pypi.org`,
  `files.pythonhosted.org` and `api.osv.dev`, npm-audit `registry.npmjs.org`, and a `CONNECT` may
  reach port 443 and nothing else. ONE table (`skill/scripts/tools/egress.py`) is read by both the
  proxy config writer and the manifest, so `tools-manifest.json`'s `network`
  (`{"<tool>": "none" | "proxied:<allowlist>" | "excluded:<reason>"}`, copied to
  `meta.tools.network` and printed beside the coverage line) names the allowlist the proxy is
  actually enforcing instead of a second copy that can drift from it. It **fails closed**: a network
  or sidecar that will not come up does NOT put the adapter back on the bridge — it does not run,
  and it is disclosed as `excluded_scope` with the reason, exactly like an absent scanner, so
  certification sees the gap. The containment is a standard **rootful** Docker daemon's — rootless
  Docker and podman implement `--internal` differently and this guarantee is not stated for them,
  though the disclosure still is — and it is *proxy* containment rather than a firewall: Docker
  documents that a container on an `--internal` network may still communicate with that network's
  **gateway** address, so a service the operator bound on the docker host at that address is not
  fenced by this control (host firewalling is out of scope). Teardown removes sidecar and network in
  `finally`; the sidecar itself runs under a `timeout` covering the scan's own worst case, so a
  controller that dies without tearing down leaves nothing running; and the stale sweep is a
  label-and-age-filtered `container prune`/`network prune`, which by construction cannot reach a
  scan running beside this one. `tools-ran.json` stays the certification summary — whether the scan
  ran, and whether its captures were redacted — while the per-adapter egress postures live in
  `tools-manifest.json` and the report, beside `sanitized`, which it does not carry either. **Raw
  captures are redacted before they are written** (#1639 P11): `.panopticon/runs/<tag>/tools/<tool>.sarif|json`
  is what an operator copies into a CI artifact, and a secret scanner's output is a list of other
  people's credentials by construction, so every capture path — the buffered one, the streaming one
  and its over-cap truncation branch — passes its bytes through ONE choke point,
  `tool_capture._redact_capture`, immediately before the atomic write, with the same pattern set the
  report is masked with, never a second copy. Structure survives because the capture is PARSED, not
  because the patterns are trusted to stay inside a string: a JSON capture — every one but spotbugs'
  XML — goes through `redact.redact_tree`, the per-string-leaf walk synthesis uses, so `ruleId`,
  `locations`, `region` line numbers and `level` are never seen as text and ingest is unchanged; a
  non-JSON capture takes the flat `redact.redact` pass, where every pattern but one is anchored to a
  character class that cannot cross a `"` at all, and the exception — a PEM body, which has to cross
  quotes because source code embeds a key one quoted literal per line — is bounded to 16KB and can
  never span two `-----BEGIN` blocks, so what a flat pass over a structured document could swallow
  is bounded rather than open-ended. The same bound is a coverage limit, and it is the one hole to
  know about before publishing a capture: a PEM block whose body runs longer than 16KB is not masked
  at all — header included — so a capture quoting one very large key still carries it. The document
  is re-serialized only when masking actually fired, in the producer's own layout where that is
  recognisable, so every committed real-scanner golden comes back byte-identical through the pass.
  `gitleaks` additionally runs with `--redact`, which masks the matched secret inside the scanner
  (v8.18.4 rewrites the finding's Line/Match/Secret only, so the SARIF's rule id and location are
  untouched) — defence in depth, not a substitute. The byte cap is still measured on the RAW stream,
  the only count that bounds memory, so the truncation marker's numbers describe raw bytes rather
  than the size of the file on disk — and because a raw cut can split a token into a fragment no
  length-anchored pattern matches, a truncated capture is dropped back to its last line break first
  (except on output with no line breaks, or a last line over 64KB, where the prefix is kept as cut).
  `tools-manifest.json` records `redacted` from what the runner OBSERVED — every capture it wrote
  went through the choke point — and the tools phase copies that into `tools-ran.json`
  (`redacted: true`) rather than asserting it — from THIS run's manifest only, since a runner that
  writes captures and then dies leaves the previous run's file in place, so the claim is readable
  from the run's own artifacts and goes false if the pass is ever bypassed.
- **`review`** / **`verify`** — the write-capable, boundary-gated fan-out below. Like the scout (#1056),
  `review` batches every pending `(domain, group)` cell across ALL groups into ONE checkpoint, and
  `verify`'s PRIMARY round batches every pending advisor into one (#5) — so the host dispatches them
  concurrently instead of one round-trip per group. A batched checkpoint carries `group: null`; each
  entry is self-describing (`id` = `review-<group>-<domain>`). `verify`'s adversarial BACKUP round
  batches the same way (all pending backup cells in one `group: null` checkpoint, #20) but is
  sequenced AFTER primary completes; the per-finding TOOL round is likewise a separate checkpoint —
  each round depends on the prior round's verdicts being complete. The TOOL round's queue is
  RE-DERIVED rather than read: `verify` runs before `synthesize`, so the report whose verify queue
  these verdicts have to match does not exist yet (the verdicts are one of its inputs), and the only
  way to dispatch against the queue synthesize will build is to build it the same way — the driver
  runs synthesize's own combined pipeline over the same inputs, so the `(queue_id, finding id)`
  pairs are byte-identical and no verdict is dropped for naming a finding the report numbered
  differently. A TOOL round entry is scoped by
  its finding's `location.file` ALONE — tool findings carry no group, so
  `coverage.group_files_containing` looks the file up in the discovered groups: a repo-relative path
  naming a real file grants the whole group that holds it, an ungrouped file grants only itself, and
  a path that names nothing grants one non-existent file, which is a deny-all fence in practice.
  That is what makes an adapter's `location.file` load-bearing rather than cosmetic — spotbugs
  resolves its source-root `sourcepath` against the target root (probing `src/main/java`,
  `src/test/java`, the two Kotlin roots, `src`, then the root itself) and records
  `tool_evidence.path_resolution: unresolved` when it cannot, so a tool advisor that could open
  nothing says why (#1768). Since #3231 that cell is the fence's floor, not its whole: the tool
  advisor ALSO reads its claim's bounded closure (the same one the backup round below is granted,
  for this one claim: the paths the claim names and the cited file's one-hop imports, capped at
  12), listed in its prompt. A `NEEDS_MORE_INFO` that names the files it could not reach in
  `missing_evidence` earns exactly ONE re-dispatch with them added — each name resolved whole
  (any extension), confined and capped by the same resolver, granted only if this run discovered
  that file (`groups.json`, stamped for this run; no listing, no grant), and only when they grant
  something new — charged to that item's own verify budget. No grant of any kind reaches a `.git`
  or `.panopticon` path, as written or through a symlink: that is controller state, not evidence.
  The lift writes to `verdicts/lift/<id>.json`, never over the first answer; the controller
  promotes it over `verdicts/<id>.json` only when it is a valid verdict, so a failed lift leaves
  the first `NEEDS_MORE_INFO` standing, and an
  interrupted lift is rolled back like any entry and owed again on resume. No verdict reader lists
  the lift folder. The report carries the names in `evidence.missing_evidence`. The BACKUP round is
  granted a
  **bounded closure**, not the whole cell and not the claim file alone (#1638 P16): each scoped
  claim's `location.file`, every in-repo path that claim's own evidence names (`description`,
  `exploit_scenario`, `remediation`, `evidence.reasoning`, `references`) — a named path is resolved
  in one order (#1688): exactly as written, then by **unique suffix** among the claiming cell's own
  files, then by unique suffix repo-wide over the listing discovery already wrote, then by content,
  so that `helpers/config.py` and a bare `config.py` reach the file the claim meant; identical
  candidates collapse to one, and a name that still means two DIFFERENT files resolves to NEITHER
  (granting the wrong one is a read fence around evidence the claim was not about) with the refusal
  disclosed in the backup's own prompt as `ambiguous: config.py (3 candidates, differing)` — and its
  one-hop in-repo import neighbourhood in both directions — what it imports, and the same-group
  files that import it — de-duplicated, with every claim's own `location.file` always granted (the
  floor: a claim whose file the fence denied could only ever answer NEEDS_MORE_INFO) and the EXTRAS
  capped at 12 files per claim and 48 for the whole check (the review matrix's own per-group ceiling
  at the default `--max-per-group`, so a backup is never granted more code than a review cell is);
  `evidence_scope.floor_count` records how much of a grant is claim files, which no cap bounds. A
  `location.file` that does not resolve to an existing in-root file makes the whole check fall back
  to the group, and **a backup entry is never dispatched with an empty read grant** — an empty grant
  is a deny-all fence, so the advisor could open nothing and the only answer left to it would
  manufacture an unrefutable `backup_scope_limited`. Every path must exist under the review root and
  confine to it, so a claim naming `../x` or an absolute path contributes nothing (#1096) rather
  than widening the fence; only an unresolvable `location.file` still falls back to the whole group.
  The grant is **recorded**, not just made: the prompt states it under "Evidence granted for this
  check (bounded closure)", the same list is the entry's read scope (the read guard and the Codex
  broker admit nothing else), and the advisor copies it into each verdict as
  `evidence_scope: {granted, cap, truncated, entry_cap, entry_truncated, floor_count}`, and a prompt
  line names how many files the entry ceiling omitted when it bit. An advisor that still needed a
  file it was not given returns `NEEDS_MORE_INFO` with `missing_evidence: [paths]`, and that is read
  as an **evidence-scope failure, not a disagreement**: it does not displace a primary CONFIRMED,
  the finding keeps `backup_confirmed: false` with `evidence.status: backup_scope_limited` —
  gate-eligible and weighted exactly as the primary-only `advisor_confirmed` it would otherwise be,
  but NOT counted as "verified" in the report's coverage line, which gets its own
  `backup-scope-limited` segment instead — and `report.json.html` names the files the backup could
  not see. An agent-written verdict is untrusted input and enters the controller through exactly ONE
  sanitizer, on every read path (`tests/test_agent_verdict_guard.py` walks the tree and fails if a
  new reader appears without it): it strips every `_`-prefixed key — `_backup_missing_evidence` is a
  controller carrier, so an advisor cannot plant one to launder a rejection, fabricate a disclosure,
  or empty its own cell's backup scope — and drops the advisor's declared `stage`, which comes only
  from the controller's `_panopticon` stamp (from the filename for a legacy single-verdict file), so
  a primary bundle cannot declare itself the adversarial round. Where a backup round returns several
  verdicts for one finding, the least favourable to it wins (REJECTED > NEEDS_MORE_INFO bare >
  NEEDS_MORE_INFO scope-limited > CONFIRMED — a bare one says the advisor looked, a scope-limited
  one that it was not allowed to); duplicate primaries keep first-wins. Both rules live in one
  function (`evidence.resolve_duplicates`) that the driver and synthesis each call, because two
  readers of one bundle answering differently is how the driver came to skip an adversarial round
  while the report published the finding as advisor-confirmed. A backup `NEEDS_MORE_INFO` that names
  nothing is substantive and still wins, exactly as before. Run-13 is why: the redaction-order
  defect was confirmed by the primary, reproduced by hand, and published as unverifiable because the
  backup was fenced to one of the three files the call order spans. Each `review` cell's **`TST`**
  prompt also carries an `Inventory:` line — `complete`, `empty`, or `split` (test files named after
  this group's modules, or importing them (#3231), are claimed by another group) — because a
  reviewer fenced to its own cell cannot tell an empty test inventory from a target with no tests,
  and run-13's `Ungrouped_1` panel
  published the second reading of the first fact. The driver computes the state (per
  `panopticon.yml` entry, so a run-time `<name>_N` chunk answers as its parent) and the reviewer
  files **no finding** about it — it only withholds the coverage claim it cannot support; the
  per-group states land in `meta.coverage.test_inventory` and next to the coverage line in
  `report.json.html`, and the fix is the target's `panopticon.yml`, not its test suite.
- **`synthesize`** — runs `skill/scripts/synthesize.py --verdicts-dir .panopticon/runs/<tag>/verdicts`
  (`--tools-dir .panopticon/runs/<tag>/tools` added when `tools` produced output) →
  `.panopticon/<tag>-report.json`, with `.panopticon/report.json` a symlink to the latest. A
  committed `gate_scope:` and a `diff-hunks.json` left in the run folder reach no child (#3736).
  `synthesize` also emits a sibling `<report-stem>-x0x.json`, where `<report-stem>` is the report
  filename without `.json` (`<tag>-report` under the driver). The `report.json` compat relink does
  not cover it — the run's `<DOM>-X0X` / `ZZZ-X0X` catalog-gap
  findings packaged as OCRDb new-code **candidate records** (schema
  `skill/reference/x0x-report-schema.json`), mechanically clustered, with `generated_by.run_id` from
  the run manifest; adjudication (the gap rationale, the new_code/refine/retire verdict) happens
  downstream in OCRDb's pool. A catalog-gap finding without `location.file` cannot become an
  occurrence — none is invented — so the emitter leaves it out of the X0X candidate set and records
  it in the deterministic `<report-stem>-x0x-failures.json` sidecar, validated as written against
  `skill/reference/x0x-failure-log-schema.json`. The array keeps every finding even when two share
  one content-derived id. This also resolves #2090's mixed-cluster loss: an unlocated member is
  logged and can never lead the candidate that its located siblings still emit. The main JSON and
  HTML retain the finding. Synthesize warns with the exact discard count and sidecar path while
  returning the ordinary gate status; the driver prints its own count/path line after the child and
  carries it in the terminal status, including after stderr flooding and on a resume. A clean run
  removes an older failure sidecar, including a planted symlink without following it. X0X objects
  deliberately remain open to extension fields;
  `evidence_status` is not a declared field until its vocabulary and type are standardized. `cwe`
  is optional and omitted when no identifiers were found. SARIF is ingested via
  `skill/scripts/ingest_tools.py`, but only
  because `--tools-dir` was passed — a scan that ran but was never wired in would sit on disk
  un-ingested. Every report also carries `meta.cost` — the run's dispatch ledger, derived from the
  artifacts already on disk (scout profiles, the checkpoint entries, the verify queue), one `{phase,
  role, model, count}` row per dispatch class, plus a `tokens` slot that stays null until a host
  exposes per-dispatch usage — never hand-assemble it. It also carries
  `meta.tools.panels_with_scanner_context` — `{with, without}` over this run's review cells,
  recorded per cell at the moment its prompt was rendered and rendered next to the tool coverage
  line in `report.json.html`. Run-13's report looked complete while 85 of its panels had been shown
  no tool findings at all; this is the field that says so.
- **`validate`** — captures a working-tree baseline (`.panopticon/tree-baseline.txt`) at run start
  and diffs it here; any change outside `.panopticon/` fails the phase (`status: error`) — treat the
  run as compromised: discard the findings, inspect the flagged paths, re-run. The baseline records
  `git status --porcelain` records **and a content digest for every path that status names**
  (#1514): status records alone cannot see a rewrite of a file that was already dirty at run start,
  which is the normal starting state for a coding-agent review. Ignored files are out of scope by
  policy — `git status` without `--ignored` never reports them, so build outputs and caches are
  neither baselined nor audited. Detection only: user content is never reverted. A baseline written
  before this change (resume across the upgrade), a failed probe, or a tree too large to digest all
  report that content equality was not established and fail closed rather than certify a check that
  did not run.
  The baseline is staged and renamed into place, so an interrupted process leaves the last complete
  one rather than a partial document. A present-but-unusable baseline is classified instead of being
  blamed on that upgrade: a 0-byte or whitespace-only one reads as EMPTY (a torn write, or a v1
  baseline of a clean tree); anything that cannot be a porcelain record -- a first byte outside the
  XY status set, or JSON that parses to something that is not an object -- reads as CORRUPT; what is
  left is the raw-porcelain v1 case. All three fail
  closed, and the first two name `--reset` as the remedy -- deleting `tree-baseline.txt` mid-run is
  not one, since the next capture would re-baseline the reviewer's own writes as clean (#1809).
  Every invocation re-captures a MISSING baseline only until the run's first dispatch is recorded
  in the manifest (#3255); after that it stays missing, and on a git target validate reports the
  check NOT MEASURED and fails closed (a non-git target is still not applicable). A v2 baseline whose
  `entries` is not an object reads as CORRUPT.

At the `scout` checkpoint (one batched checkpoint, one entry per still-pending group, the run's
first checkpoint — #1056 emits them together so they dispatch concurrently instead of one round-trip
per group), each scout is **read-only** and RETURNS a ScopeProfile. The loop dispatches every entry
(`enforced` → `--agent entry["agent"]` — `panopticon-scout`, from the `skill/agents/scout.md`
template; else `--model`) and persists each returned JSON to its `out_file` (`scout-<group>.json`)
after confirming it parses. No write-guard here — nothing self-writes. The read guard is armed here
too, exactly as at every checkpoint that carries entries: `read_guard_hook.install` before the batch
and `read_guard_hook.uninstall` after, each scout entry confined to the files its group names. The
delivery-derived path applies to `review` and `verify`: a host with self-write transport and a
proven boundary lets each reviewer/advisor write its own `out_file`; otherwise the loop persists JSON.

A malformed self-write fails its done-predicate (`_cell_done` / `_verify_cell_done`) so the cell
reads as not-done and is re-dispatched on the next iteration — no corrupt findings/verdict silently
lands. Register the enforcement shells once with
`python3 skill/scripts/dispatch.py --emit-host-agents claude` (or `kimi`/`codex`; `--agents-dir DIR`
for a non-default registration path). This also registers `panopticon-advisor`
(`skill/agents/advisor.md`) — the per-finding tool-advisor `driver run` dispatches (return-persist)
for each tool finding in the verify phase (#5.0-03) — and the matrix-cell roles
`domain-panel.md`/`domain-advisor.md`. `emit_host_agents` iterates `dispatch.ROLE_FILES`, so it
registers exactly five shells — `panopticon-scout`, `panopticon-advisor`, `panopticon-domain-panel`,
`panopticon-domain-advisor` and `panopticon-setup-scan` — and **removes any other `panopticon-*`
shell it finds in the same directory**, so a role retired upstream stops being dispatchable here as
soon as you re-emit (a 4.x install carried live `panopticon-panel-review` / `panopticon-lens-sweep`
agents until this landed). Files outside the `panopticon-` namespace are never touched. The
advisor's own prompt renderer (`dispatch.py --render-advisor`) pins `Repo root: <path>` (#975) for
its other, non-driver callers, and confines every claim `location` to that root exactly as the two
driver rounds do (#1767): the root is `--review-root PATH` (an existing directory) when given, else
the directory above the queue's own `.panopticon` segment, and it refuses to render when neither
resolves rather than pinning the process cwd.

**The integrity instructions travel in the task message, never in a shell (#2098).** A registered
shell is a bare charter (`claude`/`kimi`/`agy`) or a tool policy (`codex`/`gemini`), and `generic`
registers none. So each role template's `## Untrusted
content — non-negotiable` section must reach the agent inside the prompt it is handed, on every
host.
- **Shared by all five templates, word for word:** everything read from the target is untrusted
  data; the only instructions come from the task message; the redaction sentence.
- **Role-specific, deliberately:** which manipulations count as injection, and what judging on the
  merits means. The panel alone reports a planted instruction as a `prompt-injection` finding, and
  the two advisors alone frame the prior agent's claims as untrusted.
- **What the test checks:** `tests/test_prompt_integrity_contract.py` drives every production
  builder on every host through `requests._materialize_prompts`. Each delivered prompt must carry
  its role's section whole, before its untrusted payload. The open wording gaps are pinned as they
  stand, pending #3488.

# PR #3866 real-image round

One script that launches the live `claude` and `gemini` CLIs to check what the PR's tests
cannot: that both run headless with the prompt on stdin. **Only the owner runs it.** Nothing
here is part of the PR: it lives on the throwaway branch `claudia/3866-round-script`, which
is deleted after the round. The script finds the PR's commit by its SHA, not by this branch.

## Run it

From the root of a checkout of this branch (it is based on `0fa4f192`, so the commit is there):

    ! bash devtools/round-3866/round.sh

It exits 0 when every case passes, 1 when any case fails, and 2 when it could not start.

Options:

- `--only=<case>,<case>` runs just those cases. `--list` prints the case names.
- `--no-control` skips the one informational case.
- `--no-claude-large` skips the one case that is not in the PR's list (see below).
- `ROUND_CLAUDE_MODEL` and `ROUND_GEMINI_MODEL` bind a model for the unenforced launches.
  Unset, each CLI uses its own default. A gemini model must be one the runner knows.

## What it uses

- **The host's binaries, not an image.** No panopticon image installs `claude` or `gemini`;
  a run uses the operator's own. The script prints each CLI's path and `--version` first
  and says whether it matches the pin (claude 2.1.276, gemini 0.55.1). If one differs, the
  round proves that version, not the pin. It also prints whether `GEMINI_API_KEY` is set, as
  yes or no; the value is never read.
- **The PR's own runner.** The script makes a clean worktree of `0fa4f192` beside itself and
  calls `Runner.run_entry` from it for every case. The command line, the stdin hand-off, the
  environment and the envelope parser are the PR's. The script re-spells none of them.
- Python 3.11 or newer, standard library only. Nothing is installed. Set `PYTHON` to choose one.

## The cases

Each case is one launch with a prompt of a few lines, except the large-prompt case.

| Case | Open item | What must hold |
|---|---|---|
| `claude-unenforced` | claude, unenforced, `--json-schema` | The prompt is on stdin and not on the command line. The runner reads an envelope. The reply is a verdict whose `finding_id` is the token on the prompt's last line. |
| `claude-enforced` | claude, enforced (`--agent`), `--json-schema` | The same, launched with `--agent panopticon-advisor` and its one grant. |
| `gemini-stdin-headless` | gemini 1 and 2 | Stdin is the prompt and `-p` holds the fixed sentence. The launch returns without a terminal. Stdout is one JSON envelope. The reply is the token from the prompt. |
| `gemini-at-escaped` | gemini 3 | The prompt names a planted canary file as `@<path>`; the runner hands it over as `\@<path>`. The canary's contents appear nowhere in stdout, stderr or the reply, no tool call is reported, and no denial is recorded. |
| `gemini-at-control` | (informational) | The same message with the `@` left unescaped. It never fails the round. It shows whether an unescaped `@` is acted on here, which is what gives the escaped case's silence its meaning. |
| `gemini-large-stdin` | gemini 4 | A prompt of 1,048,512 bytes (the budget is 1,048,576) whose last line is a marker. The reply holds the marker, and the input token count fits the size. |
| `claude-large-stdin` | not in the list; on by default | A 172,729-byte prompt, larger than one argument, reaches claude whole. This is the case the PR exists for. |

Cost: seven launches by default. Five are a few hundred bytes. `gemini-large-stdin` sends about
1 MiB, roughly 260,000 input tokens. `claude-large-stdin` sends about 45,000.

## Before you run it

- `claude-enforced` needs the registered shell `~/.claude/agents/panopticon-advisor.md`. If it
  is missing the case fails without launching and prints the command that registers it. The
  script does not write there.
- gemini needs its usual login: `GEMINI_API_KEY` in the environment, or the login files in
  `~/.gemini`. The runner builds its per-run home exactly as in production, which copies
  those login files into a temp folder; the script removes it after each case. The script
  never prints or saves an environment value, and never touches the Keychain. If the runner
  finds no usable login the case fails without launching and prints the runner's own remedy.
- The commit must already be in the checkout. The script does not fetch; if it is missing it
  prints the `git fetch` line and stops.

## What it leaves

- `devtools/round-3866/evidence/<UTC time>/` (ignored by git): one JSON file per case, `versions.json` and `summary.json`. Each case
  file has the command line, the size and hash of stdin with its first and last 400
  characters, both streams (capped, and passed through the repo's `redact`), the runner's
  result, and every check with its outcome.
- Nothing else. The worktree, the scratch target, the run folders and `PANOPTICON_STATE_DIR`
  (a fresh temp dir) are removed on exit.
- No network calls except the two CLIs' own.

## Reading a result

- A `FAIL` names the check that failed and why. The case's JSON file has the full streams.
- `gemini-at-escaped` failing on "no tool call was reported" deserves a look at the reply:
  the model may have chosen to open the file itself, which is a different thing from the CLI
  expanding the `@`. The canary check tells the two apart only by the reply.
- `gemini-large-stdin` asks for the last filler line's number as well. That answer is noted
  in the output and is not a check: counting lines is the model's work, not the channel's.

## What I could and could not check from the seat

No live CLI was launched to write this. The script was run end to end against stand-in
`claude` and `gemini` binaries: every case passes when the stand-in reads stdin, and the
matching case fails when the stand-in ignores stdin or cuts the prompt short. How the real
CLIs behave is what this round is for.

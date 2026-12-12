# Capture for #3871 part 2: agy's prompt on stdin

For the owner only. It launches the live `agy`, on macOS, signed in as usual.

## Run it

From the root of a checkout of this branch:

```
python3 devtools/round_3871.py          # the plan; launches nothing
python3 devtools/round_3871.py --run    # the capture
```

Then paste the block between `==== ... paste from here ====` and `==== to here ====`.

It needs Python 3.11 or newer and nothing installed. The agy shells must be registered
(`python3 skill/scripts/dispatch.py --emit-host-agents agy`), as for any agy run.

## What it launches

Model `gemini-4-carbon`, effort `high`. Each turn has a time limit (`--timeout`, 600 seconds).

- **The runner's own preflight,** as every agy run makes: one `agy agents` listing, which is not
  a model call, and one "Reply with the single word OK." turn.
- **Five check turns.** Each prompt has a random marker at each end and pad words between.

| Check | Prompt | How it is handed over | What it answers |
|---|---|---|---|
| C1 | 180,222 bytes | stdin, no agent, no schema | Does a prompt on stdin arrive whole? |
| C2 | 300,142 bytes | stdin, no agent, no schema | Is stdin cut at 192,000 bytes, as `-p` is? |
| C3 | 180,222 bytes | stdin, a two-field schema | Does the `result` event carry `structured_output`? |
| C4 | 180,224 bytes | `-p`, with `--agent` and the real schema | Is today's macOS route whole with the shipped flags? |
| C5 | 180,224 bytes | stdin, with `--agent` and the real schema | The command line part 2 would ship. |

A check passes when both markers come back in the `result`. C2 is a question, not a pass or
fail: one marker and a `<truncated ...>` note means stdin has the same cut.

The script exits 1 if any check lacks a marker, so a cut on C2 gives exit 1.

`--only c1,c5` runs some of them. A check that fails or times out does not stop the rest.

## What is the runner's own, and what is not

- The run's `--gemini_dir`, the preflight, the child's environment, the working directory, the
  launcher and the time limit are `runners.agy.Runner`'s.
- C4 is `Runner.run_entry`, whole.
- The stdin checks cannot use the runner, which has no stdin route yet. Their command line is
  `Runner.command`'s with `-p <prompt>` removed and both formats set to `stream-json`. The one
  input line is `{"event":"user","message":{"content":"<prompt>"}}`, from agy's headless docs.

## What it writes

One fresh directory outside the repo, mode 0700, every file 0600. Its path is printed.

- `summary.txt`: the block to paste. `summary.json`: the same as data.
- `cN.raw.ndjson`: agy's stdout as it came. **Not for the repo.**
- `cN.clean.ndjson`: the same stream with the conversation id, every absolute path, the user
  name, e-mail addresses and the pad text replaced. `c3.clean.ndjson` is the one wanted as a
  test fixture; please look it over before it is shared.
- `cN.stderr.txt`: agy's stderr, redacted.
- `c4.raw.json`: the `-p` envelope. Not for the repo.

It never prints or saves an environment value, and never opens a file under `~/.gemini`. The
run links the agents directory there, as production does.

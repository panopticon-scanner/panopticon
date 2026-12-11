"""How a host CLI is handed its prompt, and how large the prompt may be (#3861).

The claude, gemini, kimi and agy runners passed the whole prompt as ONE
command-line argument. One argument holds at most 131,071 bytes (Linux
`MAX_ARG_STRLEN` is 32 pages, and the issue measured the same figure on macOS).
A larger one fails in `execve` with `E2BIG`, which the runners reported as a
failed launch ("could not launch claude: Argument list too long"). Every retry
rebuilt the same prompt, so an advisor's three attempts were all spent on it,
and nothing said it was a matter of size.

Three rules, and this module is their one home:

- A host whose CLI is KNOWN to read the prompt on stdin is handed it there.
  "Known" means a `--help` capture of that CLI in `tests/fixtures/host-help/`
  advertises it, or the runner already did it (codex). Docs alone move no host.
- Every prompt has a byte budget, by channel. The phases that can split a
  prompt (the advisor's parts, `phases/verify.py`) split it to fit.
- A prompt over its budget is never launched. It is a refusal with a name of
  its own, `prompt-too-large`, and it is final: nothing retries it.

Pure data and arithmetic: the phases read it as the runners do, and the
runners package may not be imported by a phase.
"""

ARGV = "argv"
STDIN = "stdin"

# One argument's limit is 131,071 bytes. 96 KiB leaves a quarter of that as
# headroom: a budget set at the limit itself would make any byte a runner adds
# between this measurement and the launch a failed launch again.
ARGV_BUDGET_BYTES = 96 * 1024

# A STATED bound, not a measured limit of any CLI: none documents one. It is
# here so that "on stdin" does not mean "of any size": a prompt this large is a
# defect upstream (a menu, a file list or a claim nobody capped), and it should
# fail by name before it is paid for.
STDIN_BUDGET_BYTES = 1024 * 1024

#: The channel each headless family uses. A host that is not named is handed
#: its prompt as an argument, the narrower budget.
#:
#: - claude: stdin. `claude -p` with no prompt argument reads it there
#:   (`tests/fixtures/host-help/`; the CLI's own error on 2.1.276 names both:
#:   "Input must be provided either through stdin or as a prompt argument when
#:   using --print").
#: - codex: stdin, as it always was (`codex exec` reads `-`).
#: - gemini: stdin. Its help says of `-p`: "Appended to input on stdin (if
#:   any)", so the prompt is the stdin text and `-p` carries a fixed sentence
#:   (`runners.gemini.STDIN_PROMPT_ARG`). The CLI itself stops reading stdin at
#:   8 MiB (`readStdin.ts`, read 2026-12-11), eight times this budget.
#: - agy: argument. Its help gives stdin one use, `--input-format stream-json`,
#:   which also changes the envelope; the default `text` format documents none.
#: - kimi: argument. The owner no longer runs it; it keeps the byte split and
#:   gets no capture.
CHANNELS = {
    "claude": STDIN,
    "codex": STDIN,
    "gemini": STDIN,
    "kimi": ARGV,
    "agy": ARGV,
}

_BUDGETS = {ARGV: ARGV_BUDGET_BYTES, STDIN: STDIN_BUDGET_BYTES}

#: The failure's name: the first token of the refusal's message, and what the
#: loop looks for to end the entry's retries.
TOO_LARGE = "prompt-too-large"


def channel(host):
    """`STDIN` or `ARGV` for this host family."""
    return CHANNELS.get(host, ARGV)


def budget(host):
    """The most bytes one prompt for this host may be."""
    return _BUDGETS[channel(host)]


def size(prompt):
    """A prompt's size in encoded bytes, which is what both limits count.

    `surrogatepass`, so a lone surrogate is counted (three bytes) and never
    raises: this is a measurement, and what the launch does with such a prompt
    is the launch's business."""
    return len(str(prompt or "").encode("utf-8", "surrogatepass"))


def fits(host, prompt):
    return size(prompt) <= budget(host)


def problem(host, prompt):
    """Why this prompt may not be launched on this host, or None.

    The message starts with `TOO_LARGE` and states the three numbers an operator
    needs: how large, how much over, and which budget."""
    limit = budget(host)
    measured = size(prompt)
    if measured <= limit:
        return None
    return ("%s: the prompt is %d bytes, %d over the %d-byte %s budget of the %s host; "
            "not launched and not retried (#3861)"
            % (TOO_LARGE, measured, measured - limit, limit, channel(host), host))


def is_too_large(error):
    """True for the message `problem` writes, wherever it has been carried to (a
    runner's result, a ledger row)."""
    return isinstance(error, str) and error.startswith(TOO_LARGE + ":")

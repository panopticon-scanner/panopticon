"""How a host CLI is handed its prompt, and how large the prompt may be (#3861).

The claude, gemini, kimi and agy runners passed the whole prompt as ONE
command-line argument. On Linux one argument holds at most 131,071 bytes
(`MAX_ARG_STRLEN` is 32 pages). That limit is Linux's: macOS has no per-argument
limit of that size, and a 163,840-byte argument launched there (gate run 2). On
Linux a larger one fails in `execve` with `E2BIG`, which the runners reported as a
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

What is measured is the text AS LAUNCHED (`launched`), which for one host is
not the entry's prompt: gemini escapes every `@`. The splitter and the runner's
refusal both go through `fits`/`problem`, so they cannot measure differently.

Pure data and arithmetic: the phases read it as the runners do, and the
runners package may not be imported by a phase.
"""
import re
import sys

ARGV = "argv"
STDIN = "stdin"

# One argument's limit on Linux is 131,071 bytes. 96 KiB leaves a quarter of that as
# headroom: a budget set at the limit itself would make any byte a runner adds
# between this measurement and the launch a failed launch again. This is the
# budget of every argument host on every platform, but for agy on macOS.
ARGV_BUDGET_BYTES = 96 * 1024

# agy cuts a long prompt itself, and says nothing (#3871). Measured by the owner
# on 2026-12-11, on macOS, with `--model gemini-4-carbon --effort high`: a
# 520,142-byte `-p` argument launched and the envelope said SUCCESS, but the model
# was handed the first 191,985 bytes of it and then `<truncated 328562 bytes>`,
# and gave the cut as 192,000 bytes. The truncated count is about 420 bytes more
# than the prompt alone explains, so agy counts some text of its own against the
# same limit. A prompt cut without a word is worse than one refused, so no agy
# prompt may reach this figure on any platform, by any channel.
AGY_PROMPT_CUT_BYTES = 192000

# agy's budget on macOS: 176 KiB, which leaves 11,776 bytes under the cut for
# whatever agy adds. Measured end to end the same day, same platform and model:
# a 180,222-byte `-p` argument with a marker at each end came back with both
# (47,201 input tokens). macOS has no limit on one argument, only `ARG_MAX`
# (1,048,576 bytes) on the arguments, the environment and their pointer tables
# together, so `execve` is not what bounds this: agy's cut is. Nothing measures
# the environment at launch. One that fills what is left of `ARG_MAX` still
# fails in `execve` with `E2BIG`, reported as a failed launch, as loudly as
# before #3861.
#
# So agy's budget is NOT the same everywhere, and an agy run splits its parts
# by the platform it was first dispatched on. A part's size is recorded then and
# kept (`phases.verify._part_size`), so a run resumed on the other platform cuts
# its parts where it did; a part sized on macOS that is over the Linux budget is
# refused there by name (`problem`), never launched.
AGY_MACOS_ARGV_BUDGET_BYTES = 176 * 1024

#: (host, `sys.platform`) pairs with a measured budget of their own for an
#: argument. One CLI's measurement moves that CLI only: kimi has never been
#: measured past Linux's limit, and keeps 96 KiB everywhere.
_ARGV_BUDGETS_MEASURED = {("agy", "darwin"): AGY_MACOS_ARGV_BUDGET_BYTES}

# A STATED bound, not a measured limit of any CLI: none documents one. It is
# here so that "on stdin" does not mean "of any size": a prompt this large is a
# defect upstream (a menu, a file list or a claim nobody capped), and it should
# fail by name before it is paid for. What has been shown (#3871, the owner on
# macOS, 2026-12-11): claude (claude-fable-5-2) and codex 0.177.3
# (gpt-6.2-astra) each returned both end markers of a 300,143-byte prompt on
# stdin. Above that the budget is still stated, not measured, and gemini has
# not been checked at any size.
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
#:   With the OCRDb 0.7.0 catalogue an empty COD prompt is about 95 KB, so on
#:   Linux most COD cells are refused until #3871's second part. Whatever
#:   channel that part takes, it stays under `AGY_PROMPT_CUT_BYTES`.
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

#: The failure's name: the first token of the refusal's message, and the value
#: of the result's typed `refusal` field (`runners.base.RunResult.refused`). The
#: loop ends an entry's retries on that field, never on the message: a host can
#: print any text it likes.
TOO_LARGE = "prompt-too-large"

_UNESCAPED_AT_RE = re.compile(r"(?<!\\)@")


def escape_at(prompt):
    """Every unescaped `@` as `\\@`: what the gemini runner does to a prompt on
    its way to the CLI (`runners.gemini.escape_prompt_at_tokens`). One more byte
    for each."""
    return _UNESCAPED_AT_RE.sub(r"\\@", prompt)


#: What a runner does to the entry's prompt before it hands it to the CLI, for
#: the hosts that change it. Here and not in the runners because a phase sizes
#: its parts by it and may not import them; `tests/test_prompt_budget.py` holds
#: every runner to handing its launcher exactly `launched(host, prompt)`.
_AS_LAUNCHED = {"gemini": escape_at}


def launched(host, prompt):
    """The text this host's runner hands its CLI for this prompt."""
    text = str(prompt or "")
    change = _AS_LAUNCHED.get(host)
    return change(text) if change else text


def channel(host):
    """`STDIN` or `ARGV` for this host family."""
    return CHANNELS.get(host, ARGV)


def platform():
    """The platform the prompt is launched on: `sys.platform`, behind a name a
    test can stand in for (#3871)."""
    return sys.platform


def budget(host):
    """The most bytes one prompt for this host may be, on this platform. Only an
    argument's budget can differ by platform, and only where it was measured."""
    how = channel(host)
    if how == ARGV:
        return _ARGV_BUDGETS_MEASURED.get((host, platform()), _BUDGETS[ARGV])
    return _BUDGETS[how]


def size(prompt):
    """A prompt's size in encoded bytes, which is what both limits count.

    `surrogatepass`, so a lone surrogate is counted (three bytes) and never
    raises: this is a measurement, and what the launch does with such a prompt
    is the launch's business."""
    return len(str(prompt or "").encode("utf-8", "surrogatepass"))


def launch_size(host, prompt):
    """The bytes this host's CLI is handed for this prompt."""
    return size(launched(host, prompt))


def fits(host, prompt, reserve=0):
    """Whether this prompt, as launched, is within the host's budget with
    `reserve` bytes to spare. The reserve is for text a later dispatch of the
    same entry appends (`phases.verify.retry_feedback_reserve`)."""
    return launch_size(host, prompt) + reserve <= budget(host)


def problem(host, prompt):
    """Why this prompt may not be launched on this host, or None.

    The message starts with `TOO_LARGE` and states the three numbers an operator
    needs: how large, how much over, and which budget."""
    limit = budget(host)
    measured = launch_size(host, prompt)
    if measured <= limit:
        return None
    return ("%s: the prompt is %d bytes, %d over the %d-byte %s budget of the %s host; "
            "not launched and not retried (#3861)"
            % (TOO_LARGE, measured, measured - limit, limit, channel(host), host))

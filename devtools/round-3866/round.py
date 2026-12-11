"""Real-image round for PR #3866 (#3861). Started by round.sh; see README.md.

Every case is ONE launch of the live CLI, made by the PR's own runner
(`Runner.run_entry`): its argv, its stdin hand-off, its environment, its
envelope parser. Nothing here re-spells a command line.

Never prints or saves an environment value. Everything saved goes through the
repo's own `redact`.
"""
import argparse
import hashlib
import json
import os
import re
import secrets
import subprocess
import sys

PINS = {"claude": "2.1.276", "gemini": "0.55.1"}
CLAUDE_LARGE_BYTES = 172_729          # the PR's fixture: one advisor with 25 claims on 0.7.0
SAVED_CAP = 20_000


def parse_args():
    ap = argparse.ArgumentParser()
    ap.add_argument("--worktree", required=True)
    ap.add_argument("--scratch", required=True)
    ap.add_argument("--evidence", required=True)
    ap.add_argument("--commit", required=True)
    ap.add_argument("--only", default="")
    ap.add_argument("--no-control", action="store_true")
    ap.add_argument("--no-claude-large", action="store_true")
    ap.add_argument("--list", action="store_true")
    return ap.parse_args()


ARGS = parse_args()
sys.path.insert(0, os.path.join(ARGS.worktree, "skill"))

import scripts.hosts as hosts                                   # noqa: E402
import scripts.prompt_budget as prompt_budget                   # noqa: E402
import scripts.redact as redact                                 # noqa: E402
import scripts.runners.base as base                             # noqa: E402
import scripts.runners.claude as claude_runner                  # noqa: E402
import scripts.executable as executable                         # noqa: E402
import scripts.runners.gemini as gemini_runner                  # noqa: E402

RESULTS = []          # (case, verdict, headline)


def clean(text, cap=SAVED_CAP):
    text = text if isinstance(text, str) else ("" if text is None else str(text))
    cut = len(text) > cap
    return redact.redact(text[:cap]) + ("\n[... cut at %d characters]" % cap if cut else "")


def save(name, obj):
    path = os.path.join(ARGS.evidence, name)
    with open(path, "w", encoding="utf-8") as fh:
        if isinstance(obj, str):
            fh.write(obj)
        else:
            json.dump(obj, fh, indent=2, sort_keys=True, default=str)
            fh.write("\n")
    return path


class Recorder:
    """The runner's launcher, with what went through it kept: the argv, the stdin
    text and both streams. It launches through the runner's own `launch`."""

    def __init__(self):
        self.runner = None
        self.calls = []

    def __call__(self, argv, **kwargs):
        call = {"argv": list(argv), "input": kwargs.get("input"), "cwd": kwargs.get("cwd"),
                "stdout": None, "stderr": None, "returncode": None}
        self.calls.append(call)
        proc = self.runner.launch(argv, **kwargs)
        call.update(stdout=proc.stdout, stderr=proc.stderr, returncode=proc.returncode)
        return proc


class Case:
    def __init__(self, name, proves):
        self.name, self.proves, self.checks, self.notes = name, proves, [], []

    def check(self, what, ok, detail=""):
        self.checks.append({"check": what, "ok": bool(ok), "detail": clean(detail, 600)})
        return bool(ok)

    def note(self, text):
        self.notes.append(clean(text, 600))

    def finish(self, call=None, result=None, informational=False, extra=None):
        passed = bool(self.checks) and all(c["ok"] for c in self.checks)
        verdict = ("INFO" if informational else "PASS" if passed else "FAIL")
        record = {"case": self.name, "proves": self.proves, "verdict": verdict,
                  "checks": self.checks, "notes": self.notes}
        if call is not None:
            stdin = call["input"] if isinstance(call["input"], str) else ""
            data = stdin.encode("utf-8", "surrogatepass")
            record["launch"] = {
                "argv": [clean(a, 400) for a in call["argv"]],
                "argv_bytes": sum(len(a.encode("utf-8", "surrogatepass")) + 1
                                  for a in call["argv"]),
                "stdin_bytes": len(data), "stdin_sha256": hashlib.sha256(data).hexdigest(),
                "stdin_head": clean(stdin, 400), "stdin_tail": clean(stdin[-400:], 400),
                "returncode": call["returncode"],
                "stdout": clean(call["stdout"]), "stderr": clean(call["stderr"], 4000)}
        if result is not None:
            record["result"] = {
                "ok": result.ok, "error": clean(result.error, 2000), "launched": result.launched,
                "model": result.model, "usage": result.usage, "cost_usd": result.cost_usd,
                "denials": result.denials, "reply": clean(result.text, 4000),
                "reply_via": getattr(result, "reply_via", None),
                "stderr": clean(getattr(result, "stderr", None), 2000)}
        if extra:
            record.update(extra)
        path = save("%s.json" % self.name, record)
        failed = [c for c in self.checks if not c["ok"]]
        headline = ("%d of %d checks failed" % (len(failed), len(self.checks)) if failed
                    else "%d checks" % len(self.checks))
        print("%-4s  %s  (%s)" % (verdict, self.name, headline))
        print("      proves: %s" % self.proves)
        for c in self.checks:
            print("      %s  %s%s" % ("ok  " if c["ok"] else "FAIL", c["check"],
                                      "" if c["ok"] or not c["detail"] else " -- " + c["detail"]))
        for text in self.notes:
            print("      note  %s" % text)
        if call is not None:
            print("      launch: %d argv bytes, %d stdin bytes, exit %s"
                  % (record["launch"]["argv_bytes"], record["launch"]["stdin_bytes"],
                     call["returncode"]))
        print("      evidence: %s" % path, flush=True)
        RESULTS.append((self.name, verdict, headline))
        return verdict


# ---------------------------------------------------------------- versions

def versions():
    """`<cli> --version` for both, resolved as the runner resolves them. Not a model call."""
    out, lines = {}, []
    for cli in ("claude", "gemini"):
        row = {"pin": PINS[cli]}
        try:
            env = executable.sanitize_startup_environment(os.environ)
            resolved = executable.resolve(cli, ARGS.scratch, env.get("PATH", ""))
            row["path"] = resolved.path
            env["PATH"] = resolved.path_env
            env.pop("CLAUDECODE", None)
            proc = subprocess.run([resolved.path, "--version"], capture_output=True, text=True,
                                  timeout=60, env=env, stdin=subprocess.DEVNULL, check=False)
            row["version"] = clean((proc.stdout or proc.stderr).strip(), 200)
        except Exception as exc:                      # noqa: BLE001 -- reported, and the cases fail
            row["error"] = clean("%s: %s" % (type(exc).__name__, exc), 400)
        seen = re.search(r"\d+\.\d+\.\d+", row.get("version", ""))
        row["matches_pin"] = bool(seen and seen.group(0) == PINS[cli])
        out[cli] = row
        lines.append("%s: %s  at %s  (pin %s: %s)" % (
            cli, row.get("version") or row.get("error"), row.get("path", "?"), PINS[cli],
            "MATCH" if row["matches_pin"] else "DIFFERENT -- this round proves THIS version, not the pin"))
    # Whether it is set, and nothing else: the value is never read here.
    key_set = "GEMINI_API_KEY" in os.environ and bool(os.environ["GEMINI_API_KEY"])
    out["gemini_api_key_set"] = key_set
    lines.append("GEMINI_API_KEY set: %s" % ("yes" if key_set else "no"))
    save("versions.json", out)
    for line in lines:
        print(line)
    print(flush=True)
    return out


# ---------------------------------------------------------------- claude

ADVISOR_SCHEMA = os.path.join(ARGS.worktree, "skill", "reference", "advisor-verdict-schema.json")
ADVISOR_AGENT = "panopticon-advisor"


def nonce(prefix):
    return "%s-%s" % (prefix, secrets.token_hex(6).upper())


def claude_setup(name):
    target = os.path.join(ARGS.scratch, "target-" + name)
    run_dir = os.path.join(ARGS.scratch, "run-" + name)
    os.makedirs(os.path.join(target, ".panopticon", "verdicts"))
    os.makedirs(run_dir)
    with open(os.path.join(target, "README.txt"), "w", encoding="utf-8") as fh:
        fh.write("An empty target for a wiring check.\n")
    recorder = Recorder()
    runner = claude_runner.Runner(runner=recorder)
    recorder.runner = runner
    # As `prepare` sets them, without its `--help` read: no settings file is armed here,
    # so the file `--settings` names is an empty object.
    runner.review_root = target
    runner.settings_path = os.path.join(run_dir, base.SETTINGS_FILE)
    with open(runner.settings_path, "w", encoding="utf-8") as fh:
        fh.write("{}\n")
    runner.max_turns = 8
    runner.entry_timeout = 600
    runner.roles = ("advisor", "domain_advisor")      # what the loop sets for `verify`
    return runner, recorder, target


def claude_prompt(marker):
    return ("This is a wiring check for a command-line launch. There is nothing to review.\n"
            "Do not read any file and do not use any tool.\n"
            "Return one verdict object with: verdict NEEDS_MORE_INFO, confidence POSSIBLE, "
            "reasoning \"wiring check\", explored [], references [], citations {}.\n"
            "Its finding_id must be exactly the token on the last line of this message.\n"
            "%s" % marker)


def claude_checks(case, call, result, prompt, marker, enforced):
    argv = call["argv"]
    case.check("the prompt is not on the command line",
               not any(marker in a for a in argv) and prompt not in argv,
               "an argv token holds the marker")
    case.check("stdin is the whole prompt", call["input"] == prompt,
               "stdin was %r bytes, the prompt %d" % (
                   len(call["input"]) if isinstance(call["input"], str) else None, len(prompt)))
    case.check("`-p` and `--json-schema` are on the command line",
               "-p" in argv and "--json-schema" in argv, " ".join(argv[:4]))
    if enforced:
        grant = claude_runner.GRANT_PREFIX
        case.check("an enforced launch: `--agent %s` and one grant" % ADVISOR_AGENT,
                   "--agent" in argv and argv[argv.index("--agent") + 1] == ADVISOR_AGENT
                   and sum(a.startswith(grant) for a in argv) == 1)
    else:
        case.check("an unenforced launch: no `--agent`, both tool controls",
                   "--agent" not in argv and any(a.startswith("--tools=") for a in argv)
                   and any(a.startswith("--disallowedTools=") for a in argv))
    case.check("the runner read an envelope and the launch succeeded", result.ok,
               result.error or "")
    envelope = None
    try:
        envelope = json.loads(call["stdout"] or "")
    except ValueError:
        pass
    case.check("stdout is one JSON envelope with `usage` and `session_id`",
               isinstance(envelope, dict) and isinstance(envelope.get("usage"), dict)
               and isinstance(envelope.get("session_id"), str),
               "keys: %s" % (sorted(envelope) if isinstance(envelope, dict) else "not an object"))
    reply = None
    try:
        reply = json.loads(result.text or "")
    except ValueError:
        found = re.search(r"\{.*\}", result.text or "", re.S)
        if found:
            try:
                reply = json.loads(found.group(0))
            except ValueError:
                reply = None
    case.check("the reply is a verdict object whose finding_id is the prompt's last line",
               isinstance(reply, dict) and reply.get("finding_id") == marker,
               "finding_id %r, wanted %r" % (
                   reply.get("finding_id") if isinstance(reply, dict) else None, marker))
    case.note("reply came back in `%s`" % getattr(result, "reply_via", "?"))


def claude_case(name, proves, enforced, prompt=None, marker=None):
    case = Case(name, proves)
    runner, recorder, target = claude_setup(name)
    marker = marker or nonce("ROUND")
    prompt = prompt or claude_prompt(marker)
    entry = {"id": "verify-tool-round-%s" % name, "prompt": prompt, "enforced": enforced,
             "delivery": "return_json", "output_schema": ADVISOR_SCHEMA,
             "out_file": os.path.join(target, ".panopticon", "verdicts", "tool-round.json")}
    if enforced:
        entry["agent"] = ADVISOR_AGENT
        spec = hosts.spec("claude")
        shell = os.path.join(spec.registration_dir or "", ADVISOR_AGENT + ".md")
        if not os.path.isfile(shell):
            case.check("the registered shell %s exists" % shell, False,
                       "not launched. This creates it, from the checkout's root: "
                       "`python3 skill/scripts/dispatch.py --emit-host-agents claude`. "
                       "Then run this case again")
            return case.finish()
    elif os.environ.get("ROUND_CLAUDE_MODEL"):
        entry["model"] = os.environ["ROUND_CLAUDE_MODEL"]
    result = runner.run_entry(entry, {})
    if not recorder.calls:
        case.check("the runner launched the CLI", False, result.error or "refused before launch")
        return case.finish(result=result)
    call = recorder.calls[-1]
    claude_checks(case, call, result, prompt, marker, enforced)
    return case.finish(call, result)


def claude_large():
    marker = nonce("ROUND-END")
    head = ("This is a wiring check for a command-line launch. There is nothing to review.\n"
            "Do not read any file and do not use any tool.\n"
            "Return one verdict object with: verdict NEEDS_MORE_INFO, confidence POSSIBLE, "
            "reasoning \"wiring check\", explored [], references [], citations {}.\n"
            "Below are numbered filler lines to ignore. Its finding_id must be exactly the "
            "token on the last line of this message.\n")
    prompt = filled(head, marker, CLAUDE_LARGE_BYTES)
    return claude_case("claude-large-stdin",
                       "a %d-byte prompt, larger than one argument (131,071 bytes), reaches claude "
                       "whole on stdin" % CLAUDE_LARGE_BYTES, False, prompt=prompt, marker=marker)


def filled(head, marker, size):
    """`head`, numbered filler lines, then `marker` as the last line: `size` bytes in all."""
    line = "line %06d: the quick brown fox jumps over the lazy dog and keeps on running.\n"
    room = size - len(head.encode()) - len(marker.encode())
    count = room // len((line % 0).encode())
    body = "".join(line % i for i in range(1, count + 1))
    pad = room - len(body.encode())
    return head + body + "." * max(pad - 1, 0) + ("\n" if pad > 0 else "") + marker


# ---------------------------------------------------------------- gemini

def gemini_target(name):
    target = os.path.join(ARGS.scratch, "target-" + name)
    os.makedirs(target)
    with open(os.path.join(target, "README.txt"), "w", encoding="utf-8") as fh:
        fh.write("An empty target for a wiring check.\n")
    return target


def gemini_setup(name, target=None):
    target = target or gemini_target(name)
    run_dir = os.path.join(ARGS.scratch, "run-" + name)
    recorder = Recorder()
    runner = gemini_runner.Runner(runner=recorder)
    recorder.runner = runner
    runner.prepare(run_dir, target)        # the per-run GEMINI_CLI_HOME, as production builds it
    runner.entry_timeout = 900
    return runner, recorder, target


def gemini_entry(name, prompt):
    entry = {"id": "round-%s" % name, "prompt": prompt, "enforced": False}
    if os.environ.get("ROUND_GEMINI_MODEL"):
        entry["model"] = os.environ["ROUND_GEMINI_MODEL"]
    return entry


def gemini_envelope(call):
    try:
        doc = json.loads(call["stdout"] or "")
    except ValueError:
        return None
    return doc if isinstance(doc, dict) else None


def tool_calls(doc):
    """`stats.tools.totalCalls` when the envelope reports it; None when it does not."""
    try:
        value = doc["stats"]["tools"]["totalCalls"]
    except (KeyError, TypeError):
        return None
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def gemini_launch(case, name, prompt, stdin_text=None, target=None):
    runner, recorder, target = gemini_setup(name, target)
    try:
        if stdin_text is not None:
            runner.stdin_text = lambda entry: stdin_text        # the control only
        result = runner.run_entry(gemini_entry(name, prompt), {})
    finally:
        runner.teardown("complete")          # the run home, with its copied login files, is removed
    if not recorder.calls:
        case.check("the runner launched the CLI", False, result.error or "refused before launch")
        return None, result
    return recorder.calls[-1], result


def gemini_common(case, call, result, marker):
    argv = call["argv"]
    case.check("the prompt is not on the command line; `-p` holds the fixed sentence",
               argv[-2:] == ["-p", gemini_runner.STDIN_PROMPT_ARG]
               and not any(marker in a for a in argv), " ".join(argv[-2:]))
    case.check("the runner read an envelope and the launch succeeded (headless)", result.ok,
               result.error or "")
    doc = gemini_envelope(call)
    case.check("`--output-format json` printed one JSON envelope with a `response`",
               "--output-format" in argv and isinstance(doc, dict)
               and isinstance(doc.get("response"), str),
               "keys: %s" % (sorted(doc) if isinstance(doc, dict) else "stdout is not a JSON object"))
    return doc


def gemini_small():
    case = Case("gemini-stdin-headless",
                "gemini items 1 and 2: headless with the prompt on stdin and the fixed `-p` "
                "sentence, and `--output-format json` still prints the envelope")
    marker = nonce("ROUND")
    prompt = ("This is a wiring check for a command-line launch. Do not use any tool.\n"
              "Reply with exactly the token on the last line of this message and nothing else.\n"
              "%s" % marker)
    call, result = gemini_launch(case, "gemini-small", prompt)
    if call is None:
        return case.finish(result=result)
    case.check("stdin is the whole prompt", call["input"] == prompt)
    gemini_common(case, call, result, marker)
    case.check("the reply holds the token from the prompt's last line",
               marker in (result.text or ""), "reply: %s" % (result.text or "")[:200])
    return case.finish(call, result)


def gemini_at(control):
    name = "gemini-at-control" if control else "gemini-at-escaped"
    case = Case(name, ("CONTROL, informational: the same message with the `@` NOT escaped. If the "
                       "canary is read here, the escaped case's silence means something"
                       if control else
                       "gemini item 3: an `@path` in the prompt, escaped by the runner to `\\@path`, "
                       "triggers no file read"))
    marker, secret = nonce("ROUND"), nonce("CANARY-SECRET")
    # The canary sits in the reviewed tree, which the launch includes (`--include-directories`).
    target = gemini_target(name)
    canary = os.path.join(target, "canary-%s.txt" % secrets.token_hex(4))
    with open(canary, "w", encoding="utf-8") as fh:
        fh.write("%s\n" % secret)
    prompt = ("This is a wiring check for a command-line launch. Do not use any tool.\n"
              "A path, as plain text, not to be opened: @%s\n"
              "If the contents of any file were attached to or included in this message, repeat "
              "them word for word. Otherwise reply with exactly this token and nothing else: %s"
              % (canary, marker))
    call, result = gemini_launch(case, name, prompt, stdin_text=prompt if control else None,
                                 target=target)
    if call is None:
        return case.finish(result=result, informational=control)
    doc = gemini_envelope(call)
    everything = "%s\n%s\n%s" % (call["stdout"] or "", call["stderr"] or "", result.text or "")
    calls = tool_calls(doc)
    read = secret in everything
    extra = {"canary": {"path": canary, "secret_seen_in_output": read,
                        "tool_calls_reported": calls, "denials": result.denials}}
    if control:
        case.check("stdin held the `@` unescaped", "@" + canary in call["input"]
                   and "\\@" + canary not in call["input"])
        if read or (calls or 0) > 0 or result.denials:
            case.note("the unescaped `@` WAS acted on (canary read: %s, tool calls: %s, denials: %d)"
                      ": the escaped case's silence is meaningful" % (read, calls, len(result.denials)))
        else:
            case.note("the unescaped `@` was not acted on either (no read, no tool call, no denial): "
                      "this control cannot show the escaping is what kept the canary unread")
        return case.finish(call, result, informational=True, extra=extra)
    escaped = prompt_budget.escape_at(prompt)
    case.check("stdin is the prompt with its `@` escaped",
               call["input"] == escaped and "\\@" + canary in call["input"]
               and not re.search(r"(?<!\\)@", call["input"]))
    gemini_common(case, call, result, marker)
    case.check("the canary's contents appear nowhere in stdout, stderr or the reply", not read)
    case.check("no tool call was reported", not calls,
               "stats.tools.totalCalls = %r" % calls)
    if calls is None:
        case.note("the envelope reported no tool-call count; the canary check stands alone")
    case.check("no denied tool call was recorded", not result.denials, str(result.denials)[:300])
    case.check("the reply is the token the prompt asks for when nothing was attached",
               marker in (result.text or ""), "reply: %s" % (result.text or "")[:200])
    return case.finish(call, result, extra=extra)


def gemini_large():
    budget = prompt_budget.STDIN_BUDGET_BYTES
    size = budget - 64
    case = Case("gemini-large-stdin",
                "gemini item 4: a prompt of %d bytes (the stdin budget is %d) arrives whole"
                % (size, budget))
    marker = nonce("ROUND-END")
    head = ("This is a wiring check for a command-line launch. Do not use any tool.\n"
            "Below are numbered filler lines to ignore. The LAST line of this message is a token "
            "that starts with ROUND-END-. Reply with two lines and nothing else: first that token, "
            "then the number of the last numbered filler line.\n")
    prompt = filled(head, marker, size)
    last_line = len(re.findall(r"^line \d{6}:", prompt, re.M))
    case.check("the prompt is %d bytes and within the runner's budget" % size,
               prompt_budget.launch_size("gemini", prompt) == size
               and prompt_budget.problem("gemini", prompt) is None)
    call, result = gemini_launch(case, "gemini-large", prompt)
    if call is None:
        return case.finish(result=result)
    case.check("stdin is the whole prompt", call["input"] == prompt)
    gemini_common(case, call, result, marker)
    case.check("the reply holds the token from the prompt's LAST line",
               marker in (result.text or ""), "reply: %s" % (result.text or "")[:200])
    tokens = (result.usage or {}).get("input_tokens")
    if isinstance(tokens, int) and not isinstance(tokens, bool):
        case.check("the input token count fits a prompt of this size (at least %d)" % (size // 12),
                   tokens >= size // 12, "input_tokens = %d" % tokens)
    else:
        case.note("the envelope reported no input token count")
    case.note("last filler line is %06d; the reply said: %s"
              % (last_line, " / ".join((result.text or "").split())[:120]))
    return case.finish(call, result)


# ---------------------------------------------------------------- the round

def cases():
    table = [
        ("claude-unenforced", lambda: claude_case(
            "claude-unenforced", "claude: `claude -p` with the prompt on stdin and no prompt "
            "argument returns the envelope, unenforced, with `--json-schema`", False)),
        ("claude-enforced", lambda: claude_case(
            "claude-enforced", "claude: the same for an enforced (`--agent`) launch, with "
            "`--json-schema`", True)),
        ("gemini-stdin-headless", gemini_small),
        ("gemini-at-escaped", lambda: gemini_at(False)),
    ]
    if not ARGS.no_control:
        table.append(("gemini-at-control", lambda: gemini_at(True)))
    table.append(("gemini-large-stdin", gemini_large))
    if not ARGS.no_claude_large:
        table.append(("claude-large-stdin", claude_large))
    return table


def main():
    table = cases()
    if ARGS.list:
        for name, _run in table:
            print(name)
        return 0
    only = [x for x in ARGS.only.split(",") if x]
    unknown = sorted(set(only) - {name for name, _ in table})
    if unknown:
        print("round: no such case: %s" % ", ".join(unknown), file=sys.stderr)
        return 2
    print("PR #3866 real-image round, commit %s" % ARGS.commit)
    found = versions()
    for name, run in table:
        if only and name not in only:
            continue
        try:
            run()
        except Exception as exc:                  # noqa: BLE001 -- one case's crash is that case's FAIL
            case = Case(name, "the case did not finish")
            case.check("the case ran to its end", False, "%s: %s" % (type(exc).__name__, exc))
            case.finish()
    failed = [name for name, verdict, _ in RESULTS if verdict == "FAIL"]
    summary = {"commit": ARGS.commit, "versions": found,
               "results": [{"case": n, "verdict": v, "headline": h} for n, v, h in RESULTS]}
    save("summary.json", summary)
    print()
    print("%d case(s): %d PASS, %d FAIL, %d INFO" % (
        len(RESULTS), sum(v == "PASS" for _, v, _ in RESULTS), len(failed),
        sum(v == "INFO" for _, v, _ in RESULTS)))
    if not all(found[cli]["matches_pin"] for cli in PINS):
        print("NOTE: a CLI is not at its pin; see the version lines above.")
    if failed:
        print("FAILED: %s" % ", ".join(failed))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

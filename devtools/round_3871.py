"""Owner's capture for #3871 part 2: can agy be handed its prompt on stdin?

Run by the OWNER only, on macOS, from the root of a checkout of this branch:

    python3 devtools/round_3871.py          # prints the plan, launches nothing
    python3 devtools/round_3871.py --run    # launches the live `agy`

`round_3871.md` beside this file says what each check answers and what it costs.

What is the runner's own code and what is not:

- The run's `--gemini_dir`, its preflight, the child's environment, the working
  directory, the launcher and its time limit are `runners.agy.Runner`'s own.
- C4 is `Runner.run_entry`, whole: the command line panopticon ships today.
- C1, C2, C3 and C5 hand the prompt on stdin, which the runner cannot do yet.
  Their argv is `Runner.command`'s, with `-p <prompt>` taken off and the two
  format flags set to `stream-json`. That change and the one input line are
  spelled HERE, from agy's headless docs; the capture is what tests them.

Never prints or saves an environment value. Never opens a file under
`~/.gemini`: the run links the agents directory there, as production does, and
this script only asks whether one shell file exists.
"""
import argparse
import collections
import getpass
import json
import os
import re
import secrets
import stat
import subprocess
import sys
import tempfile

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

MODEL = "gemini-4-carbon"
EFFORT = "high"
STDIN_FLAGS = ("--input-format", "stream-json")
SMALL_SCHEMA = {"type": "object", "required": ["first", "last"],
                "properties": {"first": {"type": "string"}, "last": {"type": "string"}}}
C2_BYTES = 300_142            # over agy's 192,000-byte cut on `-p`
TRUNCATED = "<truncated"
PAD = "pad "


def parse_args(argv):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--run", action="store_true",
                    help="launch the live agy. Without it nothing is launched")
    ap.add_argument("--out", help="a new or empty directory outside the repo for the evidence "
                                  "(default: a fresh one under the temp directory)")
    ap.add_argument("--timeout", type=int, default=600, help="seconds allowed for each turn")
    ap.add_argument("--only", default="", help="comma-separated checks, e.g. c1,c5")
    ap.add_argument("--registration-dir",
                    help="the directory holding agy's emitted shells (default: the host's own)")
    return ap.parse_args(argv)


def say(text=""):
    print(text, flush=True)


# ------------------------------------------------------------------ prompts

def marker(word):
    return "%s-%s" % (word, secrets.token_hex(4).upper())


def padded(head, tail, size):
    """`head`, pad words, `tail`: exactly `size` bytes of ASCII."""
    room = size - len(head) - len(tail)
    if room < 0:
        raise ValueError("a %d-byte prompt cannot hold its own instructions" % size)
    return head + PAD * (room // len(PAD)) + " " * (room % len(PAD)) + tail


def plain_prompt(first, last, size):
    return padded("The first marker is %s. " % first,
                  "The last marker is %s. Ignore the padding. Reply with the first marker "
                  "and the last marker, and nothing else." % last, size)


def small_schema_prompt(first, last, size):
    return padded("The first marker is %s. " % first,
                  "The last marker is %s. Ignore the padding. Report the first marker as "
                  "`first` and the last marker as `last`." % last, size)


def bundle_prompt(first, last, size):
    """For the verdict-bundle schema: both markers go in `_panopticon`."""
    return padded("This is a wiring check for a command-line launch. There is nothing to "
                  "review. Do not read any file and do not use any tool. "
                  "The first marker is %s. " % first,
                  "The last marker is %s. Ignore the padding. Return one object with "
                  "schema_version 1, an empty `verdicts` list, and `_panopticon` holding "
                  "run_id set to the first marker and group set to the last marker."
                  % last, size)


# ------------------------------------------------------------------ evidence

_PATH_RE = re.compile(r"(?:file://)?/(?:Users|home|private|var|tmp|opt|Volumes|root)"
                      r"/[^\s\"'`<>)\],;]*")
_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_PAD_RE = re.compile(r"(?:pad ){20,}")
_ID_KEYS = ("conversation_id", "session_id", "log_uri")


class Cleaner:
    """A stream made safe for a public repo: no conversation id, no absolute
    path, no user name, no pad text. The raw file is never committed."""

    def __init__(self, redact, private=()):
        self.redact = redact
        self.private = sorted({p for p in private if p and len(p) > 2}, key=len, reverse=True)
        self.ids = {}

    def text(self, value):
        value = _PAD_RE.sub(lambda m: "pad pad [%d pad words cut] " % (len(m.group(0)) // 4),
                            value)
        for known, name in self.ids.items():
            value = value.replace(known, name)
        value = _PATH_RE.sub("<path>", value)
        for word in self.private:
            value = value.replace(word, "<private>")
        value = _EMAIL_RE.sub("<email>", value)
        return self.redact(value)

    def walk(self, node, key=None):
        if isinstance(node, dict):
            return {k: self.walk(v, k) for k, v in node.items()}
        if isinstance(node, list):
            return [self.walk(v, key) for v in node]
        if isinstance(node, str):
            if key in _ID_KEYS and node:
                return self.ids.setdefault(node, "<%s-%d>" % (key, len(self.ids) + 1))
            return self.text(node)
        return node

    def stream(self, raw):
        # Two passes, so an id met late is also replaced where it was quoted early.
        docs = []
        for line in (raw or "").splitlines():
            if not line.strip():
                continue
            try:
                docs.append(json.loads(line))
            except ValueError:
                docs.append({"unparsed_line": line[:2000]})
        for doc in docs:
            self.walk(doc)
        return "".join(json.dumps(self.walk(doc), sort_keys=True) + "\n" for doc in docs)


def write_private(path, text):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8", errors="surrogatepass") as fh:
        fh.write(text)


def evidence_dir(wanted):
    if wanted:
        path = os.path.abspath(wanted)
        os.makedirs(path, mode=0o700, exist_ok=True)
        if os.listdir(path):
            raise SystemExit("round: %s is not empty" % path)
    else:
        path = tempfile.mkdtemp(prefix="pano-3871-round-")
    real = os.path.realpath(path)
    if real == os.path.realpath(REPO) or real.startswith(os.path.realpath(REPO) + os.sep):
        raise SystemExit("round: the evidence directory must be outside the repo")
    os.chmod(path, stat.S_IRWXU)
    return real


# ------------------------------------------------------------------ reading a reply

def stream_events(stdout):
    events = []
    for line in (stdout or "").splitlines():
        try:
            doc = json.loads(line)
        except ValueError:
            continue
        if isinstance(doc, dict):
            events.append(doc)
    return events


def result_of(stdout, stream):
    """(the `result` payload or the json envelope, the model agy reports, event counts).

    Markers are judged from this payload only: a `step_update` can echo the
    prompt, and both markers are in the prompt."""
    if not stream:
        try:
            doc = json.loads(stdout or "")
        except ValueError:
            doc = None
        return (doc if isinstance(doc, dict) else None), None, {}
    events = stream_events(stdout)
    counts = collections.Counter(str(e.get("event")) for e in events)
    final, model = None, None
    for event in events:
        if event.get("event") == "result":
            payload = event.get("result")
            final = payload if isinstance(payload, dict) else event
        elif event.get("event") == "init":
            payload = event.get("init")
            model = (payload if isinstance(payload, dict) else event).get("model")
    return final, model, dict(counts)


def judge(row, payload, first, last):
    structured = payload.get("structured_output") if isinstance(payload, dict) else None
    response = payload.get("response") if isinstance(payload, dict) else None
    seen = (response if isinstance(response, str) else "") + (
        json.dumps(structured) if structured is not None else "")
    usage = payload.get("usage") if isinstance(payload, dict) else None
    row.update(
        result=payload is not None,
        status=payload.get("status") if isinstance(payload, dict) else None,
        first=first in seen, last=last in seen,
        structured=isinstance(structured, (dict, list)),
        truncated=TRUNCATED in seen,
        input_tokens=usage.get("input_tokens") if isinstance(usage, dict) else None)
    cut = re.search(re.escape(TRUNCATED) + r"[^>]{0,60}>?", seen)
    if cut:
        row["truncated_text"] = cut.group(0)
    return row


# ------------------------------------------------------------------ the checks

class Round:
    def __init__(self, args, launcher=None):
        self.args = args
        import scripts._version as version
        import scripts.dispatch as dispatch
        import scripts.phases.persist as persist
        import scripts.prompt_budget as prompt_budget
        import scripts.redact as redact
        import scripts.runners.agy as agy
        import scripts.runners.agy_home as agy_home
        self.agy, self.agy_home, self.redact = agy, agy_home, redact.redact
        self.budget = prompt_budget.AGY_MACOS_ARGV_BUDGET_BYTES
        self.argv_budget_here = prompt_budget.budget("agy")
        self.agent = dispatch.registered_agent_name(dispatch.ROLE_FILES["domain_advisor"])
        # What `persist.launch_schema` hands agy for a verify cell: agy is not a
        # strict-generation host, so it is the role's receipt schema, the largest
        # schema any agy entry carries.
        if "agy" in persist.STRICT_GENERATION_HOSTS:
            raise SystemExit("round: agy now takes generation schemas; pick the schema again")
        self.schema = os.path.abspath(
            version.reference_path(persist.ROLE_SCHEMAS["verify-cell"]))
        self.runner = agy.Runner("agy", runner=launcher)
        self.runner.entry_timeout = args.timeout
        # What the loop sets for `verify`.
        setattr(self.runner, "roles", ("advisor", "domain_advisor"))
        if args.registration_dir:
            self.runner.registration_dir = os.path.abspath(args.registration_dir)
        self.rows: list[dict] = []
        self.out = ""
        self.cleaner = Cleaner(self.redact)
        self.checks = [
            ("c1", "stdin, no agent, no schema", self.budget - 2, False, None, plain_prompt),
            ("c2", "stdin, over the `-p` cut", C2_BYTES, False, "none", plain_prompt),
            ("c3", "stdin, a two-field schema", self.budget - 2, False, "small",
             small_schema_prompt),
            ("c4", "`-p`, as shipped: --agent and the real schema", self.budget, True, "real",
             bundle_prompt),
            ("c5", "stdin, --agent and the real schema", self.budget, True, "real",
             bundle_prompt),
        ]
        only = {c.strip().lower() for c in args.only.split(",") if c.strip()}
        if only:
            self.checks = [c for c in self.checks if c[0] in only]

    # -- argv

    def entry(self, name, prompt, production):
        entry = {"id": "verify-round-%s" % name, "prompt": prompt, "model": MODEL,
                 "effort": EFFORT, "delivery": "return_json"}
        if production:
            entry.update(enforced=True, agent=self.agent, output_schema=self.schema)
        return entry

    def stdin_argv(self, entry, schema):
        """`Runner.command`'s argv for this entry, moved to stdin: no `-p <prompt>`,
        both formats `stream-json`. The only command line spelled outside the runner."""
        cmd = self.runner.command(entry, entry.get("model"))
        if cmd[-2:] != ["-p", entry["prompt"]]:
            raise RuntimeError("the runner's argv no longer ends in `-p <prompt>`")
        cmd = cmd[:-2]
        at = cmd.index("--output-format")
        cmd[at + 1] = "stream-json"
        cmd[at + 2:at + 2] = list(STDIN_FLAGS)
        if schema == "small":
            cmd += [self.runner.OUTPUT_SCHEMA_FLAG[0], json.dumps(SMALL_SCHEMA, separators=(",", ":"))]
        return cmd

    @staticmethod
    def stdin_line(prompt):
        return json.dumps({"event": "user", "message": {"content": prompt}},
                          ensure_ascii=False) + "\n"

    def shown(self, cmd):
        """An argv for the screen: long values and the run's own path cut."""
        out = []
        for arg in cmd:
            if self.runner.agy_home and self.runner.agy_home in arg:
                arg = arg.replace(self.runner.agy_home, "<run>")
            out.append(arg if len(arg) <= 60 else "<%d bytes>" % len(arg.encode()))
        return " ".join(out)

    # -- the plan

    def plan(self):
        say("#3871 part 2 capture. Checkout: %s" % self.head())
        say("Model %s, effort %s. Each turn is limited to %d seconds."
            % (MODEL, EFFORT, self.args.timeout))
        say("%d check turns, plus the runner's own preflight before them: one `agy agents` "
            "listing (no model call) and one \"Reply with the single word OK.\" turn."
            % len(self.checks))
        say()
        for name, what, size, production, schema, build in self.checks:
            entry = self.entry(name, build("KESTREL-00000000", "OSPREY-00000000", size),
                               production)
            stdin = name != "c4"
            try:
                cmd = (self.stdin_argv(entry, schema) if stdin
                       else self.runner.command(entry, MODEL))
            except Exception as exc:                      # noqa: BLE001 -- shown, not raised
                cmd = ["(the runner refused to build it: %s)" % exc]
            say("%s  %s" % (name.upper(), what))
            say("    prompt: %d bytes, on %s" % (size, "stdin as one JSON line" if stdin
                                                  else "the command line"))
            say("    argv:   <run's --gemini_dir first> %s" % self.shown(cmd))
        say()
        say("The real schema is %s. The agent is %s."
            % (os.path.basename(self.schema or "(none)"), self.agent))

    def head(self):
        try:
            proc = subprocess.run(["git", "-C", REPO, "rev-parse", "--short=12", "HEAD"],
                                  capture_output=True, text=True, timeout=30, check=False)
            return proc.stdout.strip() or "unknown"
        except (OSError, subprocess.SubprocessError):
            return "unknown"

    # -- the run

    def prepare(self):
        self.out = evidence_dir(self.args.out)
        target = os.path.join(self.out, "target")
        os.makedirs(os.path.join(target, ".panopticon"), mode=0o700)
        write_private(os.path.join(target, "README.txt"), "An empty target for a wiring check.\n")
        self.runner.prepare(os.path.join(self.out, "run"), review_root=target)
        self.cleaner = Cleaner(self.redact, private=(
            os.path.expanduser("~"), getpass.getuser(), self.out, self.runner.agy_home or ""))

    def launch_stdin(self, entry, schema):
        """As `Runner.run_entry` launches, with the prompt on stdin."""
        runner = self.runner
        if entry.get("enforced"):
            shell = runner._shell_path(entry)
            if shell is None or not os.path.isfile(shell):
                raise RuntimeError("the shell for %s is not registered; run "
                                   "`python3 skill/scripts/dispatch.py --emit-host-agents agy`"
                                   % entry.get("agent"))
        env = runner.launch_env({})
        return runner._launch_callable()(
            self.stdin_argv(entry, schema), cwd=runner.workspace_dir, env=env,
            capture_output=True, text=True, timeout=runner.entry_timeout,
            stop_on=self.agy.INTERACTIVE_AUTH, input=self.stdin_line(entry["prompt"]))

    def one(self, name, what, size, production, schema, build):
        first, last = marker("KESTREL"), marker("OSPREY")
        prompt = build(first, last, size)
        entry = self.entry(name, prompt, production)
        row = {"check": name, "what": what, "prompt_bytes": len(prompt.encode()),
               "channel": "argv" if name == "c4" else "stdin"}
        if name == "c4":
            if self.argv_budget_here < size:
                row["skipped"] = ("this platform's agy budget is %d bytes; C4 is the macOS "
                                  "`-p` route" % self.argv_budget_here)
                return row
            seen: dict = {}
            real = self.runner._launch_callable()

            def recording(cmd, **kwargs):
                proc = real(cmd, **kwargs)
                seen.update(stdout=getattr(proc, "stdout", ""), stderr=getattr(proc, "stderr", ""),
                            rc=getattr(proc, "returncode", None))
                return proc
            self.runner.runner = recording
            try:
                result = self.runner.run_entry(entry, {})
            finally:
                self.runner.runner = real
            row.update(exit=seen.get("rc"), sent_bytes=len(prompt.encode()))
            if "stdout" not in seen:
                row["error"] = self.redact(str(result.error))[:300]
            write_private(os.path.join(self.out, "c4.raw.json"), seen.get("stdout") or "")
            payload, model, counts = result_of(seen.get("stdout"), stream=False)
        else:
            line = self.stdin_line(prompt)
            row["sent_bytes"] = len(line.encode())
            proc = self.launch_stdin(entry, schema)
            row["exit"] = getattr(proc, "returncode", None)
            stdout = getattr(proc, "stdout", "") or ""
            write_private(os.path.join(self.out, "%s.raw.ndjson" % name), stdout)
            write_private(os.path.join(self.out, "%s.clean.ndjson" % name),
                          self.cleaner.stream(stdout))
            write_private(os.path.join(self.out, "%s.stderr.txt" % name),
                          self.redact(getattr(proc, "stderr", "") or "")[:20000])
            payload, model, counts = result_of(stdout, stream=True)
            row.update(events=counts, stdout_bytes=len(stdout.encode("utf-8", "replace")))
        row["model_reported"] = model
        return judge(row, payload, first, last)

    def run(self):
        self.plan()
        say()
        try:
            self.prepare()
        except Exception as exc:                          # noqa: BLE001 -- reported as the outcome
            say("PREFLIGHT FAILED, nothing else was launched: %s: %s"
                % (type(exc).__name__, self.redact(str(exc))[:600]))
            return 2
        say("Preflight passed. Evidence: %s" % self.out)
        for check in self.checks:
            say("running %s ..." % check[0])
            try:
                row = self.one(*check)
            except Exception as exc:                      # noqa: BLE001 -- the next check still runs
                row = {"check": check[0], "what": check[1],
                       "error": "%s: %s" % (type(exc).__name__, self.redact(str(exc))[:300])}
            self.rows.append(row)
        try:
            self.runner.teardown("complete")
        except Exception:                                 # noqa: BLE001 -- the summary still prints
            pass
        return self.summary()

    def summary(self):
        lines = ["==== #3871 part 2 capture: paste from here ====",
                 "checkout %s, platform %s, model %s, effort %s"
                 % (self.head(), sys.platform, MODEL, EFFORT)]
        for row in self.rows:
            lines.append("%s  %s" % (row["check"].upper(), row.get("what", "")))
            if "skipped" in row:
                lines.append("    SKIPPED: %s" % row["skipped"])
                continue
            if "error" in row:
                lines.append("    ERROR: %s" % row["error"])
            if "exit" not in row:
                continue
            lines.append("    exit %s, %s prompt bytes, %s bytes sent on %s"
                         % (row.get("exit"), row.get("prompt_bytes"), row.get("sent_bytes"),
                            row.get("channel")))
            lines.append("    result event: %s, status %s, first marker: %s, last marker: %s"
                         % ("yes" if row.get("result") else "NO", row.get("status"),
                            "yes" if row.get("first") else "NO",
                            "yes" if row.get("last") else "NO"))
            lines.append("    structured_output: %s, truncated text: %s, input tokens: %s, "
                         "model agy reports: %s"
                         % ("yes" if row.get("structured") else "no",
                            row.get("truncated_text") or ("yes" if row.get("truncated") else "no"),
                            row.get("input_tokens"), row.get("model_reported") or "not reported"))
            if row.get("events") is not None:
                lines.append("    events: %s, %s stdout bytes"
                             % (json.dumps(row["events"], sort_keys=True), row.get("stdout_bytes")))
        lines.append("==== to here ====")
        text = "\n".join(lines) + "\n"
        write_private(os.path.join(self.out, "summary.txt"), text)
        write_private(os.path.join(self.out, "summary.json"),
                      json.dumps(self.rows, indent=2, sort_keys=True) + "\n")
        say()
        say(text)
        say("Evidence, readable only by you: %s" % self.out)
        say("The `*.clean.ndjson` files are the ones that may be shared. The `*.raw.*` files "
            "are not for the repo.")
        ran = [r for r in self.rows if "skipped" not in r]
        return 0 if ran and all(r.get("first") and r.get("last") for r in ran) else 1


def main(argv=None, launcher=None):
    args = parse_args(sys.argv[1:] if argv is None else argv)
    os.umask(0o077)
    if "PANOPTICON_STATE_DIR" not in os.environ:
        os.environ["PANOPTICON_STATE_DIR"] = tempfile.mkdtemp(prefix="pano-3871-state-")
    round_ = Round(args, launcher)
    if not args.run:
        round_.plan()
        say()
        say("Nothing was launched. Add --run to launch the live agy.")
        return 0
    return round_.run()


if __name__ == "__main__":
    import runpy
    sys.dont_write_bytecode = True
    # `skill/` onto sys.path, by the one file allowed to put it there (#3505).
    runpy.run_path(os.path.join(os.path.dirname(os.path.realpath(__file__)),
                                "_skill_bootstrap.py"))
    raise SystemExit(main())

"""The Kimi headless runner (spec 4.4): one `kimi -p` per entry, a per-run
KIMI_CODE_HOME carrying the guard hooks, usage from the session's wire file.

THE PER-RUN HOME -- why it exists, what the regenerated `config.toml` holds
and what is stripped from it on the way out -- is `runners/kimi_home.py`.
`prepare`/`teardown` below are its only callers here; PR evidence must
quote capabilities, never that directory.

MODEL BINDING. Entry models are the primary/secondary TIERS
(phases/requests.bound_policy via model_resolver). Kimi agent files cannot bind
a model (unknown frontmatter fields are ignored), so the runner binds ``-m
<alias>`` on every entry -- enforced or not -- resolving tier -> profile alias
-> the full alias the installed config's [models] table defines (``k3.1-pro`` ->
``kimi-code/k3.1-pro``). An unresolvable model is a failed entry, never a silent
session-model fallback. The alias that REALLY ran is read back from the
session's wire file, which is also the usage ledger's source:
``usage.record{usageScope: "turn"}`` events, one per LLM request, summed.

Residuals, stated plainly: Kimi hooks fail OPEN when the guard does not start
(kimi_guard_hook.py's docstring), and the interpreter that starts it is the
DRIVER's own -- `sys.executable`, resolved, not a `python3` the child's PATH resolves --
checked together with the guard script by `prepare` before anything launches.
What remains is a hook that dies for a reason no pre-flight can see: script or
interpreter replaced or removed mid-run, an exec that fails under load, or an
adjudication that outruns the hook's 30-second timeout, each of which the CLI
treats as allow. The shells' tool allowlists stay the primary control. And
`kimi -p` gives no USD metering on an OAuth plan, so cost_usd is None -- the
ledger's token figures are the honest cost signal.
"""
import atexit
import json
import os
import re
import shutil
import signal
import subprocess
import sys
from collections.abc import Callable
from types import FrameType
from typing import Any, Protocol, cast

import scripts.dispatch as dispatch
import scripts.hosts as hosts
import scripts.model_resolver as model_resolver
import scripts.redact as redact
import scripts.runners.base as base
# `kimi_home_mod`, not `kimi_home`: `wire_path`'s first parameter and
# `Runner.kimi_home` already own that name in this file.
import scripts.runners.kimi_home as kimi_home_mod
import scripts.safe_glob as safe_glob


class _SignalStripper(Protocol):
    """A signal callback whose predecessor can be relinked during teardown."""

    previous: Callable[[int, FrameType | None], Any] | int | None

    def __call__(self, signum: int, frame: FrameType | None) -> None: ...

# I3 (gate review): the launcher is a MODULE ATTRIBUTE, never a default argument, and every spawn
# resolves it inside the body. A default argument binds `subprocess.run` at import time, where
# `monkeypatch.setattr` cannot reach it -- so tests/conftest.py's autouse `_no_live_host_launches`
# can only refuse a real `kimi` launch if the name is looked up per call, here. The sibling family
# PRs bind their own module attribute the same way.
# #1575: None is the SENTINEL for "this runner's own `HostRunner.launch`" --
# a process-group-aware Popen that registers its child, so a family-side
# timeout reaches the workers `kimi -p` spawns and not just its own pid. The
# attribute keeps its name, its place in LAUNCH_SEAMS and its LATE resolution
# (below); only its value changed.
DEFAULT_RUNNER = None
# N1, done: the rebase step this class's docstring asked for. There is ONE
# LaunchRefused, `base.LaunchRefused`, raised by the suite's guard through
# every seam and re-raised by every launch path; no alias is bound here
# because layout rule 4 bans a package module re-exporting a SIBLING's name.


# Session markers of an enclosing Kimi session. A nested `kimi -p` launches
# fine with them set (measured on 0.42.0), but they are dropped so no future
# version can read the child as attached to the parent session.
_NESTED_MARKERS = ("KIMI_SESSION_ID", "KIMI_CODE_VERSION")


# --- model aliases ------------------------------------------------------------

def _tier_aliases():
    """{tier: profile alias} from the one resolver, over every driver role --
    {primary: k3-256k, secondary: k3.1-pro} today. Derived, never hand-kept:
    model-profiles.yml is the source of truth and a profile change must not
    strand this runner on a stale table."""
    out: dict[str, str] = {}
    for role in dispatch.ROLE_FILES:
        cfg = model_resolver.resolve_model("kimi", role)
        tier, alias = cfg.get("model"), cfg.get("alias")
        if tier and alias:
            out.setdefault(tier, alias)
    return out


def resolve_cli_alias(model, configured, tier_aliases=None):
    """The full alias the installed CLI knows for an entry's model, or None.

    `model` is what the entry carries: a tier (primary|secondary), a profile
    alias (k3.1-pro), or a full configured alias (kimi-code/k3.1-pro). `configured` is the
    set of alias names the installed config's [models] table defines. No
    guessing: anything that does not resolve is None, and the runner fails
    the entry rather than letting the session's default model silently win.
    """
    if not model or not isinstance(model, str):
        return None
    tier_aliases = _tier_aliases() if tier_aliases is None else tier_aliases
    alias = tier_aliases.get(model, model)
    candidates = (alias, "kimi-code/%s" % alias)
    for candidate in candidates:
        if candidate in configured:
            return candidate
    return None


def configured_models(real_home=None):
    """The alias names the installed config's [models] table defines."""
    real_home = real_home or os.environ.get("KIMI_CODE_HOME") or os.path.expanduser("~/.kimi-code")
    source, _path = kimi_home_mod._read_source_config(real_home)
    models = source.get("models")
    return set(models) if isinstance(models, dict) else set()


# --- wire file ----------------------------------------------------------------

USAGE_RECORD = "usage.record"
_LLM_REQUEST = "llm.request"
_TOKEN_FIELDS = {"inputOther": "input_tokens", "output": "output_tokens",
                 "inputCacheRead": "cache_read_input_tokens",
                 "inputCacheCreation": "cache_creation_input_tokens"}


def wire_path(kimi_home, session_id):
    """The child session's wire file under the per-run home, or None."""
    if not isinstance(session_id, str) or not re.fullmatch(r"[A-Za-z0-9_-]+", session_id):
        return None
    found = sorted(safe_glob.under(kimi_home, "sessions", "*", session_id,
                                   "agents", "main", "wire.jsonl"))
    return found[0] if found else None


def parse_wire(path):
    """(usage, model) from a session wire file.

    usage: one `usage.record` per LLM request (`usageScope: "turn"`, measured
    on 0.42.0), summed into the ledger's four fields. Other scopes are not
    summed -- an unmeasured record shape is unknown data, not a figure. Invalid
    records are skipped whole; known counters must be non-negative integers.
    model: the alias the last `usage.record`/`llm.request` names, i.e. what
    REALLY ran, never what was requested.
    """
    usage = {"input_tokens": 0, "output_tokens": 0,
             "cache_read_input_tokens": 0, "cache_creation_input_tokens": 0}
    model = None
    found = False
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            for line in fh:
                try:
                    record = json.loads(line)
                except ValueError:
                    continue
                if not isinstance(record, dict):
                    continue
                alias = record.get("modelAlias")
                if record.get("type") == _LLM_REQUEST and isinstance(alias, str) and alias.strip():
                    model = alias
                if record.get("type") != USAGE_RECORD or record.get("usageScope") != "turn":
                    continue
                body = record.get("usage")
                if not isinstance(body, dict) or not any(key in body for key in _TOKEN_FIELDS):
                    continue
                counters = {dest: body.get(key, 0) for key, dest in _TOKEN_FIELDS.items()}
                if any(type(value) is not int or value < 0 for value in counters.values()):
                    continue
                found = True
                alias = record.get("model")
                if isinstance(alias, str) and alias.strip():
                    model = alias
                for key, count in counters.items():
                    usage[key] += count
    except OSError:
        return {}, None
    return (usage if found else {}), model


def _read_stream(stdout):
    """(the last assistant content, the resume hint's session id, whether any record
    parsed) from kimi's stream-json stdout. #3972: a parsed record is an envelope."""
    text, session_id, parsed = "", None, False
    for line in (stdout or "").splitlines():
        try:
            record = json.loads(line)
        except ValueError:
            continue
        if not isinstance(record, dict):
            continue
        parsed = True
        if record.get("role") == "assistant" and isinstance(record.get("content"), str):
            text = record["content"]
        elif (record.get("role") == "meta"
              and record.get("type") == "session.resume_hint"
              and isinstance(record.get("session_id"), str)):
            session_id = record["session_id"]
    return text, session_id, parsed


class Runner(base.HostRunner):
    CLI = "kimi"
    mode = "headless"
    default_concurrency = 4        # the managed gateway rate-limits; 8 bursted into exit-1s (measured)

    def __init__(self, host="kimi", runner=None):
        super().__init__(host)
        # None means "the module's DEFAULT_RUNNER, resolved at launch time"
        # (I3); an injected fake stays exactly what the caller passed.
        self.runner = runner
        self.kimi_home = None
        self.run_home = None           # the seam's name for it (base.HostRunner)
        self.skills_dir = None         # the empty run-owned dir `--skills-dir` names
        self.home_pointer = None
        self._crash_strip = None       # the atexit callback, while one is armed
        self._signal_handlers: dict[int, _SignalStripper] = {}
        self.review_root = None
        self.configured = None
        self.max_turns = 60
        self.entry_timeout = 1800          # seconds per entry; a stuck agent is a failed entry

    def prepare(self, run_dir, review_root):
        """Build the per-run Kimi home (idempotent) and snapshot the installed
        CLI's model table for alias resolution.

        The home lives under the temp root (C1); `run_dir` -- inside the
        reviewed tree -- gets a pointer file naming it, which nothing reads
        back (N2). Every prepare, a resume's included, mints a FRESH home:
        reuse would re-derive the path from that untrusted file, and
        `mkdtemp`'s exclusivity is the only thing that makes "this directory is
        ours" true. The probes get the live path in-process (`run_home`).
        """
        self.review_root = os.path.abspath(review_root)
        # C3: a Kimi hook that cannot start fails OPEN, so a missing guard
        # SCRIPT or an interpreter that cannot run it is a SILENT
        # un-confinement -- the residual the hook itself cannot catch. Both
        # halves of the command the per-run config arms are checked here, before
        # anything launches; `loop` turns either refusal into a reported `error`.
        if not os.path.isfile(kimi_home_mod._GUARD):
            raise RuntimeError(
                "the kimi guard hook is absent at %s; refusing to launch "
                "reviewers whose read/write confinement would be unarmed"
                % kimi_home_mod._GUARD)
        # ARC-1774133676: the interpreter is this process's own, never a
        # `python3` the CHILD's rewritten PATH resolves. R1-4: the check is
        # `kimi_home._interpreter`'s, asked here so the answer is a reported
        # `error` instead of a raise from inside the home build -- and asked of
        # the function that ARMS it, so this cannot vet one value while the
        # arming path validates another.
        try:
            kimi_home_mod._interpreter()
        except RuntimeError as exc:
            raise RuntimeError(
                "%s -- refusing to launch reviewers whose read/write "
                "confinement would be unarmed" % exc) from exc
        scope_path = os.path.join(run_dir, base.SCOPE_FILE)
        allowlist_path = os.path.join(run_dir, base.ALLOWLIST_FILE)
        self.kimi_home = kimi_home_mod.build_kimi_home(
            kimi_home_mod.new_kimi_home(self.review_root), scope_path, allowlist_path)
        # KM-1 (#1657): with no `--skills-dir` the CLI auto-discovers its USER
        # and PROJECT skill roots, and the project ones are inside the tree
        # under review -- `.kimi-code/skills/*/SKILL.md`, `.agents/skills/
        # */SKILL.md` -- so a hostile target ships instructions straight into a
        # reviewer. One explicit directory replaces both roots, and this one is
        # empty, run-owned and thrown away with the home.
        self.skills_dir = kimi_home_mod.new_skills_dir(self.kimi_home)
        # `run_home` is the seam's own name for it: the loop reads it off the
        # runner and hands it to the probes, so an effective-surface probe can
        # find this run's children without opening anything in the target.
        self.run_home = self.kimi_home
        self.home_pointer = kimi_home_mod.pointer_path(run_dir)
        os.makedirs(run_dir, exist_ok=True)
        kimi_home_mod._write_text(self.home_pointer, self.kimi_home + "\n")
        self._arm_crash_strippers()
        self.configured = configured_models()

    def _strip_on_exit(self):
        """Take the credential files out of THIS process's home. Idempotent and
        bounded by `is_temp_home` exactly as `teardown` is; it touches no other
        home, so two runs on one machine cannot interfere."""
        home = self.kimi_home
        if home and kimi_home_mod.is_temp_home(home):
            result = kimi_home_mod.strip_secrets(home)
            if result.failures:
                print("%s: %s" % (self.host or "runner", self._strip_note(result)),
                      file=sys.stderr, flush=True)

    @staticmethod
    def _strip_note(result):
        """A content-free account of one credential cleanup attempt."""
        if result.failures:
            total = result.removed + result.absent + len(result.failures)
            kinds = ", ".join(sorted(set(result.failures)))
            return ("credential cleanup was incomplete: %d of %d paths failed (%s), "
                    "so this home may still carry a credential"
                    % (len(result.failures), total, kinds))
        if result.removed:
            return ("its config.toml and credential links were removed, so nothing left "
                    "there carries a credential")
        return "it held no credential files"

    def _arm_crash_strippers(self):
        """Strip the secrets on the ways out that never reach `teardown` (R2-2):
        `teardown` runs from orchestrate._finish, so a death by signal, an OOM
        kill or a power loss leaves the home behind -- and since N2 removed
        reuse, no later run adopts it. `atexit` covers a normal-ish exit and an
        unhandled exception; SIGTERM goes on top, CHAINING to whatever was
        there, and what that is decides the order (#2199). A callable runs
        FIRST and the strip is left to `teardown`: under the driver's CLI it is
        `procgroup.sigterm_as_interrupt`'s handler, which raises the interrupt
        a Ctrl-C raises, so stripping here would strip before the termination
        -- the hazard below. SIG_DFL, or a handler installed from C, means the
        process dies with no teardown at all: strip, then die as it would have,
        and nothing launches after it. SIG_IGN means the run carries on, and
        its home with it. SIGINT is deliberately NOT here (R3-1, as amended by
        #1662): KeyboardInterrupt is already routed by orchestrate.loop to
        teardown("error") AFTER `iter_batch` has cancelled the queue and
        terminated what was running, and a handler would strip BEFORE that --
        the entries the interrupt catches mid-flight would finish against a
        home with no config.toml, i.e. no guard hooks. SIGKILL nobody can
        catch: that residual is in docs/guide/driver-run-loop.md."""
        if self._crash_strip is not None:
            return
        self._crash_strip = self._strip_on_exit
        atexit.register(self._crash_strip)
        for name in ("SIGTERM",):
            signum = getattr(signal, name, None)
            if signum is None:
                continue
            try:
                previous = signal.getsignal(signum)
                handler = self._signal_stripper(previous)
                signal.signal(signum, handler)
            except (ValueError, OSError, RuntimeError):
                continue          # not the main thread, or no such signal here
            self._signal_handlers[signum] = handler

    def _signal_stripper(self, previous):
        def callback(signum, frame):
            previous = handler.previous       # R3-3: read live, a disarm may have relinked it
            if callable(previous):
                previous(signum, frame)       # chained, and no strip: `teardown` does it after
            elif previous == signal.SIG_DFL or previous is None:   # R3-4: None = C-installed
                # #2219: no teardown is coming on this branch either, so the
                # same bounded termination `iter_batch`'s interrupt path gets
                # from `terminate_children` has to run HERE, before the strip
                # -- otherwise a registered child, leading its own session
                # (#1575), outlives the `os.kill` below and keeps running
                # against a home whose guard hooks were just stripped.
                try:
                    self.terminate_children()
                except Exception as exc:      # noqa: BLE001 -- still strip and die below
                    print("%s: terminating this runner's children failed: %s: %s"
                          % (self.host or "runner", type(exc).__name__, exc),
                          file=sys.stderr, flush=True)
                self._strip_on_exit()         # no teardown is coming
                signal.signal(signum, signal.SIG_DFL)
                os.kill(os.getpid(), signum)  # die as we would have
        # Functions carry attributes at runtime; describe that callable contract
        # once, at the point where this wrapper gains its relinkable predecessor.
        handler = cast(_SignalStripper, callback)
        handler.previous = previous
        return handler

    def _disarm_crash_strippers(self):
        """The run is over: take ours back off (and the atexit callback, so a
        torn-down Runner does not pin itself). R3-3: ours may no longer be on
        top -- a later `prepare` chains to it -- so it is unlinked from
        whichever wrapper holds it rather than left installed for good."""
        if self._crash_strip is not None:
            atexit.unregister(self._crash_strip)
            self._crash_strip = None
        for signum, ours in list(self._signal_handlers.items()):
            try:
                previous = ours.previous
                node = signal.getsignal(signum)
                if node is ours:      # NEW-6: None (C-installed) means the default
                    signal.signal(signum, signal.SIG_DFL if previous is None else previous)
                while callable(node) and hasattr(node, "previous") and node is not ours:
                    if node.previous is ours:
                        node.previous = previous
                    node = node.previous
            except (ValueError, OSError, RuntimeError):
                pass
        self._signal_handlers.clear()

    def teardown(self, status=None):
        """Drop the per-run home on a clean finish; keep it, stripped, on an error.
        Bounded by `is_temp_home` on the path THIS process built (never on the
        pointer file's contents, which the reviewed tree could have rewritten
        between prepare and teardown). N6: a run that ends any other way than
        `complete` keeps its home so the children's wire files can be read
        afterwards -- but the SECRETS go anyway. Nothing prunes a kept home, so
        its config.toml (`api_key` verbatim) and its OAuth symlinks would
        otherwise accumulate under a path every process of that uid can see.
        The debugging value is in the transcripts, not the credential surface."""
        home = self.kimi_home
        if home and kimi_home_mod.is_temp_home(home):
            if status == "complete":
                shutil.rmtree(home, ignore_errors=True)
                self._drop_pointer()
                # skills_dir too: it lives inside the tree just removed, and
                # a runner holding a deleted path beside two honest `None`s is
                # how a later `--skills-dir=<gone>` would get built (R1-7).
                self.kimi_home = self.run_home = self.skills_dir = None
            else:
                result = kimi_home_mod.strip_secrets(home)
                note = self._strip_note(result)  # R3-6: counts/types only, never path names
                print("driver loop: the kimi run home is kept for debugging at %s; %s"
                      % (home, note), file=sys.stderr, flush=True)
        self._disarm_crash_strippers()    # LAST (#1662): a Ctrl-C above leaves the exit stripper armed

    def _drop_pointer(self):
        """A pointer that outlives the home it names is a lie in the run
        folder."""
        try:
            if self.home_pointer:
                os.unlink(self.home_pointer)
        except OSError:
            pass

    def _shell_path(self, entry):
        """The registered shell this entry names, or None when there is no
        such shell inside the registration directory (#1720).

        Two gates, because the value comes out of
        `.panopticon/dispatch-request.json` inside the reviewed tree and is
        the ONE entry-derived path this family puts on an argv --
        `--agent-file=` is the reviewer's governing instructions, so a target
        that chose it would be writing the reviewer's charter:

        * the name must be one of `base.REGISTERED_AGENT_NAMES` (that alone
          stops `../../tmp/evil` and `/tmp/x`);
        * the path it RESOLVES to must still be under the registration
          directory -- `runners.schema.published_schema`'s realpath containment, second
          application -- so a registered name symlinked out of that directory
          fails closed too.
        """
        name = base.registered_agent(entry, roles=self.roles)
        if name is None:
            return None
        directory = hosts.spec(self.host).registration_dir
        root = os.path.realpath(directory)
        real = os.path.realpath(os.path.join(directory, "%s.md" % name))
        return real if real.startswith(root + os.sep) else None

    def command(self, entry, alias):
        """The argv for one entry. `--agent-file=<abs shell>` (equals form:
        0.42.0 misparses the space form after -p) gives the shell EXPLICIT
        precedence over any project-scoped shadow file in the reviewed tree,
        which is the point of registering enforcement shells. `-m` binds the
        model on EVERY entry that names one.

        `--skills-dir=<dir>` ("Load skills from this directory instead of
        auto-discovered user and project directories", `kimi --help`) points
        the CLI at THIS run's empty directory, so neither the operator's
        skills nor the reviewed tree's are loaded (KM-1, #1657). Equals form
        for the same 0.42.0 reason as `--agent-file=`, and before `-p`, which
        takes the prompt."""
        if not self.skills_dir:
            # LOUD, not silent: an argv without this flag is a launchable one
            # whose skill discovery falls back to the auto-discovered user AND
            # project roots -- the target's `.kimi-code/skills/*/SKILL.md`
            # back in play. Same refusal shape as `prepare`'s missing-guard
            # check: a control that cannot be armed stops the launch.
            raise RuntimeError(
                "the kimi runner was not prepared; refusing to launch a reviewer whose "
                "skill discovery would fall back to the target's project roots (KM-1, #1657)")
        cmd = [self.CLI, "--output-format", "stream-json",
               "--skills-dir=%s" % self.skills_dir]
        if entry.get("enforced"):
            shell = self._shell_path(entry)
            if shell is None:
                # LOUD, like the `--skills-dir` refusal above and for the same
                # reason: an enforced entry whose shell does not resolve has no
                # legal argv, and the one thing that must NOT happen is the
                # `--agent-file=` flag quietly falling off -- that is a bare,
                # unenforced launch reported as an enforced one. `run_entry`
                # refuses such an entry before it ever gets here; this is the
                # second wall, for any other caller.
                raise RuntimeError(base.UNREGISTERED_AGENT
                                   % redact.redact_diagnostic(str(entry.get("agent")), 200))
            cmd.append("--agent-file=%s" % shell)
        if alias:
            cmd += ["-m", alias]
        cmd += ["-p", entry["prompt"]]
        return cmd

    def parse_envelope(self, entry_id, stdout, returncode, stderr=None):
        """stream-json lines: the last assistant content is the reply; the
        session.resume_hint meta names the session id the wire file keys on.
        A failed launch's reason lives on stderr (an empty stdout tail reads as
        'exited 1: ' and diagnoses nothing -- the 2026-09-13 burst rate-limit
        failure was invisible until stderr was included)."""
        text, session_id, parsed = _read_stream(stdout)
        if returncode != 0:
            host = (stderr or "").strip()      # #1623: the HOST's surface; `text` is the AGENT's
            # #1719: partial assistant output is evidence about the turn, not
            # the host's failure reason. Keep it for the rejected-reply record;
            # an empty host surface cannot prove an auth/quota outage.
            detail = base.stderr_head(host)[:200] if host else "host provided no failure reason"
            if text:
                detail += "; partial assistant output retained separately"
            result = base.RunResult.failed(entry_id, "kimi -p exited %s: %s"
                                            % (returncode, detail), text=text,
                                            host_error=host or None,
                                            stderr=base.stderr_head(stderr))
            result.session_id = session_id
            result.envelope_parsed = parsed
            return result
        return text, session_id

    def launch_env(self, overlay=None):
        """The seam's preparation plus this family's three rules: point the child
        at THIS run's Kimi home, cap its steps, drop the markers saying it is
        already inside a Kimi session. Extracted from run_entry unchanged (#1626
        I2) so one method answers for every launch, a probe's included."""
        run_env = super().launch_env(overlay)
        run_env["KIMI_CODE_HOME"] = self.kimi_home
        run_env["KIMI_LOOP_MAX_STEPS_PER_TURN"] = str(int(self.max_turns))
        for marker in _NESTED_MARKERS:
            run_env.pop(marker, None)
        return run_env

    def run_entry(self, entry, env):
        # `env` is the loop's three-key BINDING OVERLAY (spec 4.4), never a
        # whole environment -- the child inherits os.environ and the overlay
        # goes ON TOP (C1: an overlay-only child has no PATH and cannot start).
        # `launch_env` above is where that merge and this family's own go, once.
        entry_id = entry.get("id")
        too_large = base.refuse_oversized_prompt(self.host, entry)
        if too_large is not None:       # #3861: named, never launched, never retried
            return too_large
        if entry.get("enforced"):
            # #1720, in order: is the NAME one of ours, does the path it
            # resolves to stay inside the registration directory, and only
            # then is there a file there. `enforced and entry.get("agent")`
            # used to gate all three -- so an enforced entry with no agent,
            # or with one this driver never registers, skipped the check and
            # launched bare.
            if base.registered_agent(entry, roles=self.roles) is None:
                return base.refuse_unregistered_agent(entry, roles=self.roles)
            shell = self._shell_path(entry)
            if shell is None:
                return base.RunResult.refused(
                    entry_id, "entry's enforcement shell resolves outside the registered "
                    "shell directory %s: %r"
                    % (hosts.spec(self.host).registration_dir,
                       redact.redact_diagnostic(str(entry.get("agent")), 200)))
            if not os.path.isfile(shell):
                return base.RunResult.refused(
                    entry_id, "enforcement shell not registered at %s "
                    "(run dispatch.py --emit-host-agents kimi)" % shell)
        alias = None
        if entry.get("model"):
            alias = resolve_cli_alias(entry["model"], self.configured or set())
            if alias is None:
                return base.RunResult.refused(
                    entry_id, "entry model %r does not resolve to a model alias "
                    "the installed Kimi CLI has configured" % entry["model"])
        launcher = self.launcher(self.runner, DEFAULT_RUNNER)
        try:
            # Inside the try on purpose: `command()` refuses an unprepared
            # runner (no `--skills-dir`), and that refusal is a launch failure
            # like any other -- a failed RunResult, never an exception out of
            # run_entry (spec 4.4; codex's "not prepared" raise sits in its
            # try for the same reason).
            run_env = self.launch_env(env)
            cmd = self.command(entry, alias)
            proc = launcher(cmd, cwd=self.review_root, env=run_env, capture_output=True,
                            text=True, timeout=self.entry_timeout)
        except base.LaunchRefused:        # I3: the suite's guard, never a run state
            raise                         # (first, so no later clause can absorb it)
        except subprocess.TimeoutExpired as exc:
            # D10 ruling 5: the stream it printed is kept; usage is not, because
            # this family reads it from the session wire file, not from stdout.
            return base.RunResult.failed(entry_id, "kimi -p timed out after %ss" % self.entry_timeout,
                                          text=base.partial_output(exc),
                                          stderr=base.stderr_head(getattr(exc, "stderr", None)))
        except OSError as exc:
            return base.RunResult.failed(entry_id, "could not launch %s: %s" % (self.CLI, exc))
        except Exception as exc:          # run_entry never raises (spec 4.4)
            return base.RunResult.failed(entry_id,
                                          "kimi -p launch raised %s: %s" % (type(exc).__name__, exc))
        outcome = self.parse_envelope(entry_id, proc.stdout, proc.returncode,
                                      stderr=proc.stderr)
        if isinstance(outcome, base.RunResult):
            return outcome
        text, session_id = outcome
        usage, model = {}, None
        try:
            wire = wire_path(self.kimi_home, session_id)
        except safe_glob.Unlistable as exc:
            # #3706: the reply is in hand. A wire directory that cannot be listed costs
            # the token count, never the review: usage stays unknown (empty, not zero),
            # and the reason is said once. `run_entry` never raises (spec 4.4).
            print("kimi: %s; the reply is kept and its token usage is unknown" % exc,
                  file=sys.stderr, flush=True)
            wire = None
        if wire:
            usage, model = parse_wire(wire)
        return base.RunResult(entry_id=entry_id, ok=True, text=text,
                              usage=usage, cost_usd=None, model=model,
                              session_id=session_id, denials=[], error=None,
                              envelope_parsed=_read_stream(proc.stdout)[2])

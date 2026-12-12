#!/usr/bin/env python3
"""One container run, supervised: bounded, classified, redacted, persisted.

Everything between handing a built docker argv to a runner and the capture
landing on disk. The wall-clock watchdog and the `--cidfile` kill it uses to
stop the CONTAINER rather than just the CLI client; the concurrent stderr
drain; the stdout spool under `MAX_TOOL_OUTPUT_BYTES` with its truncation
marker; the exit-code classification (timeout, non-`(0, 1)`, empty-output
fail-closed); the per-tool annotation read off a stderr that exists only while
the child runs; the bounded, redacted cleanup-failure ledger the manifest reads;
the ONE redaction choke point every capture goes through; and the atomic write.

`_stream_and_write` is 152 lines and stays ONE function (#1762,
ARC-3243338950). The watchdog and `_kill_container` are bound together by the
cidfile contract -- the timer fires, the client is killed so the blocking read
unblocks at EOF, and the container that client launched is stopped through the
id file its own argv named -- so splitting supervision from the kill path would
separate the two halves of one contract and leave a `--rm` container running on
every timeout.

Separate from `run_tools` since #1762 (ARC-2609514778), when that dispatcher
exceeded this repo's own 700-line ratchet.

The arrow points ONE way: nothing here imports `run_tools`, which imports this.
That is why the two ceilings live here -- `TOOL_TIMEOUT` is the watchdog's
default and `MAX_TOOL_OUTPUT_BYTES` the spool's cap, both read on this side of
the seam -- while the docker argv, the runner seam and the dispatch loop that
calls `_capture_run` stayed behind (the manifest writer, which reads the cap and
the redaction ledger back, is `tools_manifest`). `run_tools` reads both ceilings
and the redaction ledger through this module. Stdlib-only.
"""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading

from scripts import redact
from scripts import safe_write
from scripts.tolerant_json import depth_checked
from scripts.tools.exec import drain_stderr_async

# Max seconds to let a single docker-run tool invocation run before it's killed;
# prevents a hung tool from blocking the whole batch (CD-007).
TOOL_TIMEOUT = 900

MAX_TOOL_OUTPUT_BYTES = 50 * 1024 * 1024

# The scanner's RAW stream is capped above. A landed capture can be slightly
# larger after the controller appends its truncation marker and bounded host
# stamps (at most 100 disclosed paths per Semgrep listing, with JSON escaping).
# Multi-pass dispatchers may reread and republish that already-supervised file,
# so give those controller additions a separate, still-hard memory envelope.
CAPTURE_POSTPROCESS_ALLOWANCE = 8 * 1024 * 1024


def capture_file_limit():
    return MAX_TOOL_OUTPUT_BYTES + CAPTURE_POSTPROCESS_ALLOWANCE

# A cleanup diagnostic reaches stderr and the tools manifest. Bound and redact
# it once before either sink so the human line and structured fact cannot
# disagree about what was safe to publish. One scanner launches once per run;
# setdefault below keeps the first cleanup failure if a Popen-shaped test or a
# racy shutdown makes the best-effort path run twice.
CONTAINER_CLEANUP_DETAIL_MAX = 500
_CONTAINER_CLEANUP_FAILURES: dict[str, dict[str, str]] = {}


def _capture_run(label, tool, docker, out_path, runner, docker_context=None, stamp=None):
    """Run one docker tool/adapter invocation and land its stdout at out_path.

    `stamp` (#3193), when given, rewrites a whole capture before redaction: the
    host's facts about this run that the scanner's own output cannot carry.

    Streams stdout into a bounded sink so adversarial/large target output does
    not accumulate unbounded in orchestrator memory (#1111). On exceeding the
    byte cap the output is truncated with a marker and a stderr notice, but the
    file is still written so the tool is recorded as produced rather than
    silently skipped.
    """
    try:
        os.remove(out_path)
    except OSError:
        pass
    # #run9 OPS-D1A: give a `docker run` a --cidfile so _stream_and_write can
    # `docker kill` the real container on a watchdog timeout -- proc.kill() reaches
    # only the CLI client. The cidfile must NOT pre-exist (docker refuses to start),
    # so it lives in a fresh temp dir cleaned up here. Inserted right after `run`.
    docker_bin = cidfile = cid_dir = None
    if (docker_context is not None and len(docker) >= 2
            and docker[0] == docker_context.executable and docker[1] == "run"):
        docker_bin = docker_context.executable
        cid_dir = tempfile.mkdtemp(prefix="pano-cid-")
        cidfile = os.path.join(cid_dir, "cid")
        docker = docker[:2] + ["--cidfile", cidfile] + docker[2:]
    try:
        proc = runner(docker, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                      timeout=TOOL_TIMEOUT)
        # Backward compat: tests may inject a CompletedProcess-like runner.
        if hasattr(proc, "stdout") and isinstance(proc.stdout, (bytes, type(None))):
            return _write_completed(label, tool, proc, out_path, stamp)
        return _stream_and_write(label, tool, proc, out_path, stamp=stamp,
                                 docker_bin=docker_bin, cidfile=cidfile,
                                 docker_env=(docker_context.env
                                             if docker_context is not None else None))
    except subprocess.TimeoutExpired:
        print("%s %s timed out after %ss; skipping" % (label, tool, TOOL_TIMEOUT),
              file=sys.stderr)
    except Exception as e:  # noqa: BLE001
        print("%s %s failed: %s; skipping"
              % (label, tool, redact.redact_before_cut(str(e))), file=sys.stderr)
    finally:
        if cid_dir:
            shutil.rmtree(cid_dir, ignore_errors=True)
    return None


def _stderr_excerpt(raw):
    """The last 500 characters of a failed scanner's stderr, REDACTED (#3235), the way the
    docker-kill diagnostic below already is: the redactor sees the source before the tail is cut,
    so a credential's prefix is never discarded and its suffix published."""
    text = raw.decode("utf-8", errors="replace") if isinstance(raw, bytes) else str(raw or "")
    return redact.redact_diagnostic(text, 500, tail=True).strip()


def _write_completed(label, tool, res, out_path, stamp=None):
    """Legacy path for runner callables that return a CompletedProcess."""
    if getattr(res, "returncode", 1) not in (0, 1):
        excerpt = _stderr_excerpt(getattr(res, "stderr", b"") or b"")
        print("%s %s exited %s; skipping%s" % (
            label, tool, res.returncode,
            (" — " + excerpt) if excerpt else ""), file=sys.stderr)
        return None
    out_bytes = res.stdout or b""
    if len(out_bytes) > MAX_TOOL_OUTPUT_BYTES:
        print("%s %s output exceeded %d byte limit; skipping" % (
            label, tool, MAX_TOOL_OUTPUT_BYTES), file=sys.stderr)
        return None
    if not out_bytes.strip():
        print("%s %s produced no output on a selected target; recording as "
              "missing (fail-closed, #1051)" % (label, tool), file=sys.stderr)
        return None
    return _atomic_write(out_path, _redact_capture(tool, stamp(out_bytes) if stamp else out_bytes))


def publish_capture(tool, out_path, payload):
    """Publish a controller-composed capture through the ordinary safeguards.

    Multi-pass scanners assemble their final document after each supervised
    child capture has landed. Re-impose the output ceiling and, critically,
    keep redaction immediately adjacent to the atomic final write so merging
    or host-side stamps cannot reopen the raw-capture disclosure path.
    """
    try:
        os.remove(out_path)
    except OSError:
        pass
    if len(payload) > capture_file_limit():
        print("tool %s merged output exceeded %d byte limit; skipping" % (
            tool, capture_file_limit()), file=sys.stderr)
        return None
    if not payload.strip():
        print("tool %s produced no merged output; recording as missing" % tool,
              file=sys.stderr)
        return None
    return _atomic_write(out_path, _redact_capture(tool, payload))


# #1335: semgrep's SARIF carries NO scanned-files signal -- `invocations` is
# just {executionSuccessful: true}, and tool.driver.rules lists the CONFIG's
# rules whether or not any file matched. So a semgrep whose ruleset covers none
# of the target's languages scans 0 files and emits an artifact byte-identical
# in shape to a genuinely clean run. The one witness is semgrep's own stderr,
# which exists only at run time -- capture it into the artifact while we have it.
# #3194: a LINE that starts with it, and the LAST such line. Semgrep prints the
# summary as its closing line; anything target-authored on stderr (a file name
# in an error message) comes before it, so it cannot stand in for the count.
_SEMGREP_SCANNED = re.compile(rb"^ran\s+\d+\s+rules?\s+on\s+(\d+)\s+files?\b",
                              re.IGNORECASE | re.MULTILINE)


def _semgrep_scanned_files(stderr):
    """The M in semgrep's `Ran N rules on M files`, or None if it isn't there.

    None means "no claim": semgrep's summary wording is English prose and has
    drifted across versions, so an unrecognised line must leave the artifact
    unannotated and the disposition exactly as it is today. Fabricating a 0
    would strip coverage credit from a scanner that really did run.
    """
    counts = _SEMGREP_SCANNED.findall(stderr or b"")
    return int(counts[-1]) if counts else None


def _annotate_scanned_files(payload, count):
    """Record `count` as runs[0].properties.panopticon_scanned_files.

    Tolerant by design: output that is not a SARIF document with at least one
    run object is returned untouched. This runs on every semgrep capture, and a
    malformed artifact is already handled (and reported) by the ingest walk --
    it must not become a write failure here.
    """
    try:
        doc = json.loads(depth_checked(payload))         # #2959: as malformed
        run = doc["runs"][0]
        if not isinstance(run, dict):
            return payload
    except (ValueError, KeyError, IndexError, TypeError):
        return payload
    run.setdefault("properties", {})["panopticon_scanned_files"] = count
    return json.dumps(doc).encode("utf-8")


# Per-tool post-capture annotation, keyed by tool name: signals that exist only
# while the child runs and would otherwise be lost to the artifact.
_STDERR_ANNOTATORS = {"semgrep": _semgrep_scanned_files}


def _annotate_from_stderr(tool, payload, stderr):
    """Apply `tool`'s stderr annotation, if it has one. Identity otherwise."""
    reader = _STDERR_ANNOTATORS.get(tool)
    if reader is None:
        return payload
    count = reader(stderr)
    return payload if count is None else _annotate_scanned_files(payload, count)


def _drain(stream):
    """Read and discard the rest of a stream past the byte cap so the child is
    never left blocked on a full pipe. #run7 QAL-D1A: shared by both truncation
    branches in _spool_under_cap (previously an inline duplicate)."""
    while stream.read(64 * 1024):
        pass


def _start_watchdog(label, tool, proc, timeout, docker_bin, cidfile, docker_env):
    """Arm the wall-clock deadline for `proc`: (timer, timed_out, _kill_container) (#3397:
    moved out of _stream_and_write unchanged)."""
    timed_out = {"hit": False}

    def _cleanup_diagnostic(kind, reason):
        detail = redact.redact_diagnostic(
            reason, CONTAINER_CLEANUP_DETAIL_MAX)
        detail = " ".join(detail.split())
        _CONTAINER_CLEANUP_FAILURES.setdefault(
            tool, {"kind": kind, "detail": detail})
        print("%s %s container cleanup incomplete: %s" % (label, tool, detail),
              file=sys.stderr)

    def _kill_container():
        # #run9 OPS-D1A: proc.kill() SIGKILLs the `docker run` CLI client, which
        # cannot forward the signal to the daemon -- the `--rm` container keeps
        # running (and is never removed). When we recorded its id via --cidfile,
        # stop it directly. Cleanup remains best-effort, but a cidfile or Docker
        # failure is named so an ordinary timeout never implies cleanup succeeded.
        if not (docker_bin and cidfile):
            return
        try:
            with open(cidfile, encoding="utf-8") as fh:
                cid = fh.read().strip()
        except OSError as e:
            _cleanup_diagnostic(
                "cidfile_unreadable",
                "container id file could not be read (%s)" % type(e).__name__)
            return
        if not cid:
            _cleanup_diagnostic("cidfile_empty", "container id file was empty")
            return
        try:
            result = subprocess.run(
                [docker_bin, "kill", cid], capture_output=True, timeout=10,
                env=docker_env)
        except (subprocess.SubprocessError, OSError) as e:
            _cleanup_diagnostic(
                "kill_launch_failed",
                "docker kill could not run (%s)" % type(e).__name__)
            return
        if result.returncode:
            raw = result.stderr or b""
            text = (raw.decode("utf-8", errors="replace")
                    if isinstance(raw, bytes) else str(raw))
            # Let the diagnostic redactor see the bounded SOURCE before it
            # selects a suffix. Cutting bytes first could discard a credential's
            # prefix and publish an unrecognisable tail fragment.
            excerpt = redact.redact_diagnostic(text, 400, tail=True)
            excerpt = " ".join(excerpt.split())
            _cleanup_diagnostic(
                "kill_failed", "docker kill exited %s%s" % (
                    result.returncode, (" — " + excerpt) if excerpt else ""))

    def _watchdog():
        # Kill the child so the blocking read()/drain unblocks at EOF, and stop the
        # container it launched (OPS-D1A) so a hung tool leaves nothing running.
        timed_out["hit"] = True
        try:
            proc.kill()
        except Exception:
            pass
        _kill_container()

    timer = threading.Timer(timeout, _watchdog)
    timer.daemon = True
    timer.start()
    return timer, timed_out, _kill_container


def _spool_under_cap(proc, spool):
    """Copy `proc.stdout` into `spool` up to MAX_TOOL_OUTPUT_BYTES, draining the rest; True
    when it was cut (#3397: moved out of _stream_and_write unchanged)."""
    truncated = False
    while True:
        chunk = proc.stdout.read(64 * 1024)
        if not chunk:
            break
        room = MAX_TOOL_OUTPUT_BYTES - spool.tell()
        if room <= 0:
            truncated = True
            _drain(proc.stdout)   # discard remaining stdout, unstored
            break
        if len(chunk) > room:
            spool.write(chunk[:room])
            truncated = True
            _drain(proc.stdout)
            break
        spool.write(chunk)
    return truncated


def _stream_and_write(label, tool, proc, out_path, timeout=TOOL_TIMEOUT,
                      docker_bin=None, cidfile=None, docker_env=None, stamp=None):
    """Stream stdout from a Popen-like object with an explicit byte cap AND a
    wall-clock deadline.

    The byte cap keeps a large/adversarial target's output from accumulating in
    memory (#1111). The deadline is enforced by a watchdog that kills the child
    at `timeout`: a Popen has no ``timeout=`` of its own, so without it a hung or
    trickle-slow tool would block the streaming ``read()`` (or the post-cap
    ``_drain`` of an infinite producer) forever -- restoring the bound that the
    old buffered ``subprocess.run(timeout=...)`` path provided (#run7 COD-A2A)."""
    timer, timed_out, _kill_container = _start_watchdog(
        label, tool, proc, timeout, docker_bin, cidfile, docker_env)
    # #1510: drain stderr concurrently from the start. Reading stdout to EOF
    # first deadlocks against any scanner that fills its 64KB stderr pipe before
    # emitting stdout -- the parent waits on stdout the blocked child cannot
    # write, and only the watchdog breaks it, costing the whole scan timeout and
    # that tool's coverage. Shared with tools/exec.run_tool, which already had it.
    join_stderr = drain_stderr_async(proc)
    try:
        with tempfile.SpooledTemporaryFile(max_size=1024 * 1024) as spool:
            try:
                truncated = _spool_under_cap(proc, spool)
                # The watchdog guarantees the child terminates, so wait() is bounded.
                rc = proc.wait()
                stderr = join_stderr()
            finally:
                # #3583: end the producer BEFORE closing either pipe.  The
                # concurrent stderr pump can be blocked in BufferedReader.read
                # while holding that stream's lock; close() would then wait for
                # the scanner (or the 900s watchdog) instead of propagating an
                # operator's SIGINT/SIGTERM.  Killing first gives the pump EOF.
                if proc.poll() is None:
                    try:
                        proc.kill()
                    except Exception:
                        pass
                    _kill_container()      # OPS-D1A: stop the container, not just the client
                try:
                    proc.stdout.close()
                except Exception:
                    pass
                try:
                    proc.stderr.close()
                except Exception:
                    pass

            # A watchdog kill lands rc < 0 (signal). Only treat it as a timeout
            # when the child did NOT finish cleanly first -- else a tool that
            # completed a hair before the deadline (rc 0/1) would be misreported.
            if timed_out["hit"] and rc not in (0, 1):
                print("%s %s timed out after %ss; skipping" % (label, tool, timeout),
                      file=sys.stderr)
                return None

            if rc not in (0, 1):
                excerpt = _stderr_excerpt(stderr or b"")
                print("%s %s exited %s; skipping%s" % (
                    label, tool, rc,
                    (" — " + excerpt) if excerpt else ""), file=sys.stderr)
                return None

            if spool.tell() == 0:
                print("%s %s produced no output on a selected target; recording as "
                      "missing (fail-closed, #1051)" % (label, tool), file=sys.stderr)
                return None

            if truncated:
                # Both numbers describe RAW bytes: the cap is measured on the
                # stream as it arrives (above), which is the only count that
                # bounds memory. `_whole_lines` and `_redact_capture` run after,
                # and either can change the retained prefix's length, so the
                # marker is a statement about what the child produced and what
                # was kept -- not about the size of the file on disk (#1639 P11).
                # Cutting on a raw byte count can also split a token in half,
                # and a fragment matches none of the length-anchored patterns:
                # `_whole_lines` drops the partial last line so the fragment
                # goes with it. On output with no line break near the cut (a
                # compact single-line SARIF) it drops the string value or the
                # word the cap split instead.
                marker = (
                    "\n\n[TRUNCATED by panopticon: output exceeded %d byte limit; "
                    "only the first %d bytes were retained]\n" % (
                        MAX_TOOL_OUTPUT_BYTES, MAX_TOOL_OUTPUT_BYTES)
                ).encode("utf-8")
                print("%s %s output exceeded %d byte limit; truncated and retained "
                      "with marker" % (label, tool, MAX_TOOL_OUTPUT_BYTES),
                      file=sys.stderr)
                # Write only up to the cap, redacted, then append the marker for
                # the tail -- appended AFTER the pass so panopticon's own text
                # is never rewritten by it.
                spool.seek(0)
                return _atomic_write(
                    out_path,
                    _redact_capture(
                        tool, _whole_lines(spool.read(MAX_TOOL_OUTPUT_BYTES)), cut=True)
                    + marker)

            spool.seek(0)
            # Redaction is LAST: the semgrep annotator and the #3193 stamp
            # rewrite the payload on its way out, so a choke point ahead of
            # them could be reopened by them.
            payload = _annotate_from_stderr(tool, spool.read(), stderr)
            return _atomic_write(
                out_path, _redact_capture(tool, stamp(payload) if stamp else payload))
    finally:
        timer.cancel()


# Which tools' captures this run put through `_redact_capture`. A run_tools()
# call clears it and `write_manifest` reads it back, so the artifact reports what
# the runner OBSERVED itself doing rather than restating an intention (#1639 P11
# F5): replace the choke point with identity and the manifest's claim goes false.
# Module-level because the pass runs three call frames below the run loop --
# threading a ledger through _capture_run/_write_completed/_stream_and_write
# would put plumbing in five signatures to carry one bit.
_REDACTED_CAPTURES: set[str] = set()

# Above this size a capture is re-serialized in json.dumps' default layout
# instead of the producer's own: matching the layout costs one extra
# serialization of the ORIGINAL document to verify the guess, which is free on a
# normal capture and not worth it on a huge one (only reached when redaction
# fired, and every consumer parses the file rather than reading it).
_STYLE_PROBE_MAX_BYTES = 4 * 1024 * 1024
# The producer's indentation, read off the head of the document.
_JSON_INDENT = re.compile(r"[\[{]\n(\x20+)\S")


def _json_style(text):
    """`json.dumps` kwargs guessed from how `text` itself is laid out.

    A guess: the caller VERIFIES it reproduces the original before using it, so
    being wrong costs one comparison rather than a reformatted file.
    """
    head = text[:4096]
    m = _JSON_INDENT.search(head)
    if m:
        return {"indent": len(m.group(1))}
    return {} if '": ' in head or '", "' in head else {"separators": (",", ":")}


# How much of a retained prefix `_whole_lines` may give up to end on a line
# boundary. A last line longer than this is not line-oriented output, and the
# evidence in it is worth more than the fragment risk.
_TRUNCATE_TRIM_MAX = 64 * 1024


def _whole_lines(prefix):
    """Drop a trailing partial line from a capture the byte cap cut (#1639 P11
    F2).

    The cap is measured on the RAW stream -- the only count that bounds memory
    (ruling 4) -- so it can land in the middle of a token, and the length-
    anchored patterns do not match a fragment: `ghp_QQQQQQQQQQ` is not a
    credential but it is not masked either. Scanner output is line-oriented, so
    ending on the last newline drops the split value instead of keeping half of
    it.

    Bounded both ways: the trim must never empty a file or throw away megabytes
    of retained evidence to tidy one line. So a capture with no newline within
    `_TRUNCATE_TRIM_MAX` of the cut (a compact single-line SARIF) is cut back to the
    last quote there, which drops the string value the cap split and keeps the rest,
    or with no quote to the last blank (`redact.whole_units`, the one rule for a
    read that was already cut). Only a last run of over `_TRUNCATE_TRIM_MAX` with
    none of the three keeps its prefix exactly as cut.
    """
    return redact.whole_units(prefix, lost_tail=True, window=_TRUNCATE_TRIM_MAX)


def _redact_capture(tool, data, cut=False):
    """The ONE redaction choke point for a raw scanner capture (#1639 P11).
    `cut` says the size cap cut this capture: its flat pass then keeps nothing from
    a private-key header with no END (`redact.redact_before_cut`).

    `.panopticon/tools/<tool>.sarif|json` is what an operator copies into a CI
    job's artifacts, and nothing masked it: the report's pass
    (`redact.redact_tree`, #1634) walks the REPORT tree, which these files are
    not part of, and a secret scanner's output is a file full of other people's
    credentials by construction. Every write path calls this immediately before
    `_atomic_write`, and `TestRawCaptureRedaction` reads this module's own AST
    to keep it that way for the next path somebody adds.

    Structure is preserved by PARSING, not by trusting the patterns to stay
    inside a string (fix round 1 F1). A JSON capture -- which is every capture
    but spotbugs' XML -- goes through `redact.redact_tree`, the same per-leaf
    walk the report uses since #1661, so a pattern can never span two fields:
    `ruleId`, `locations`, `region` line numbers and `level` survive because the
    walk never sees them as text. The flat pass had no such guarantee, and the
    PEM rule broke it -- an unterminated `-----BEGIN` in one snippet closed on a
    later result's `-----END` and swallowed every result in between. Non-JSON
    captures (spotbugs' XML) still take the flat pass, where every pattern but
    the PEM body is anchored to a character class that cannot cross a `"`, and
    the PEM body -- which has to cross quotes, since source code embeds a key
    one quoted literal per line -- is bounded to 16 KiB and cannot span two
    `-----BEGIN` blocks. So a flat-pass match over a structured document is
    bounded rather than open-ended; it is not the guarantee parsing gives, which
    is why JSON never takes this path. A PEM block whose body runs longer than
    that bound is masked too, by `redact._mask_overlong_keys` after the pattern
    pass (#2987; it used to reach the capture verbatim, header included), and
    still one block at a time: only a header that meets its own END before any
    other `-----BEGIN`.

    Whichever path runs, it is `scripts/redact.py`'s pattern set -- never a
    second copy: two redactors drift, and the one reached only by raw captures
    would drift silently.

    The tree walk masks string LEAVES, not dict KEYS -- the report's contract
    since #1661, and the right one here: a SARIF key comes from the tool's own
    schema, and the target-derived keys that do exist (npm-audit's per-package
    objects) are identifiers, not quoted secrets. The flat pass did mask a key,
    but only as a side effect of not knowing what a key was, which is the same
    blindness that let it eat three results.

    Bytes in, bytes out, because bytes are what the writer holds. The document
    is re-serialized ONLY when redaction actually fired, in the producer's own
    layout where that is recognisable; a capture with nothing to mask is
    returned as the exact bytes the scanner produced, so all fifteen committed
    real-scanner goldens are byte-identical through this function and a payload
    that is not valid UTF-8 (decoded here with errors="replace") is never
    rewritten by a pass that had nothing to do. When the pass DOES fire on such
    a payload its bytes are not preserved: it was decoded with replacement, so
    every byte that was not valid UTF-8 comes back as U+FFFD alongside the
    masked secret.
    """
    _REDACTED_CAPTURES.add(tool)
    text = data.decode("utf-8", errors="replace")
    try:
        parsed = json.loads(depth_checked(text))         # #2959: as malformed
    except ValueError:
        if tool == "eslint-security":
            # Broken scanner JSON can contain arbitrary source fragments too.
            # Discard it without converting whole-capture failure into a clean scan.
            return b"panopticon: unusable ESLint capture\n"
        # XML and plain-text captures, and any capture the cap cut (it no longer
        # parses). A cut one keeps nothing from a private-key header whose END the
        # cap took: `_whole_lines` drops the line the cut went through, and a key
        # is many lines.
        masked = redact.redact_before_cut(text) if cut else redact.redact(text)
    else:
        # The parse is bounded by MAX_TOOL_OUTPUT_BYTES, and ingest already
        # parses this same file, so it adds no ceiling the pipeline lacked.
        if tool == "eslint-security":
            from scripts.tools.eslint_security import sanitize_capture
            try:
                # Work on a copy so changed source diagnostics force serialization.
                cleaned = sanitize_capture(json.loads(text))
            except ValueError:
                # Invalid metadata or a malformed neighboring row must not
                # disable parser-text sanitization. No trustworthy document
                # can be retained; publish only an unparseable static marker.
                return b"panopticon: unusable ESLint capture\n"
        else:
            cleaned = parsed
        scrubbed = redact.redact_tree(cleaned)
        if scrubbed == parsed:
            return data
        style = {}
        if len(text) <= _STYLE_PROBE_MAX_BYTES:
            probe = _json_style(text)
            if json.dumps(parsed, **probe) == text:
                style = probe
        masked = json.dumps(scrubbed, **style)
    if masked == text:
        return data
    # Disclosed, not silent: for most scanners a secret in the capture means the
    # scan surface was wrong. Only ever reached when a capture is being written,
    # so it cannot crowd out the driver's no-output failure note (#1317).
    note = ("capture diagnostics or secret-shaped values sanitized before writing"
            if tool == "eslint-security" else
            "capture carried secret-shaped values; masked before writing")
    print("%s %s" % (tool, note), file=sys.stderr)
    return masked.encode("utf-8")


def _atomic_write(out_path, data):
    """Atomically replace a capture, preserving its private mode and fsync."""
    return safe_write.atomic_write(out_path, data, fsync=True, mode=0o600)

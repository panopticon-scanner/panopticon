"""bundler-audit adapter for Ruby dependency CVEs."""
from __future__ import annotations
import json
import os
import re
from .base import (ADVISORY_RECORD, advisory_record, cve_ids, json_payload, left_off_before_payload,
                   make_finding, normalize_severity, omit_none,
                   parse_json_bytes, scratch_cwd, surrogate_free)
from .exec import run_tool

# #3862: bundler-audit's TEXT report, as its own formatter prints it. Read from
# `lib/bundler/audit/cli/formats/text.rb` at v0.9.3, the release the tools image
# pins (`BUNDLER_AUDIT_VERSION`), not from memory:
#
#   * for each advisory against an installed gem, in this order and one to a line:
#     `Name:`, `Version:`, `CVE:` (only when the advisory has one), `GHSA:` (the
#     same), `Criticality:`, `URL:`, `Title:`, `Solution:`, then a blank line;
#   * for each insecure gem source, `Insecure Source URI found: <uri>`;
#   * then ONE last line: `Vulnerabilities found!` when there was any result,
#     `No vulnerabilities found` when there was none.
#
# The reader used to be one regular expression searched for anywhere in the text.
# Whatever it did not match it did not see, so output it could not read at all (a
# torn block, an error message, nothing but colour codes) had no advisory in it
# and counted as a clean scan: capture `empty`, gate PASS, coverage certified.
# Only two things are a reading now: the clean line alone, and complete blocks
# closed by the other last line. Everything else raises, with a reason.
CLEAN_TEXT = "No vulnerabilities found"
FOUND_TEXT = "Vulnerabilities found!"
_INSECURE_SOURCE = "Insecure Source URI found:"
#: An advisory's lines in the order the formatter prints them, and whether each
#: is always printed.
_BLOCK_LINES = (("Name", True), ("Version", True), ("CVE", False), ("GHSA", False),
                ("Criticality", True), ("URL", True), ("Title", True), ("Solution", True))
_TEXT = "bundler-audit text report: "
#: Lines of the text report stand before the capture's first `{` or `[`. The ingest
#: reads every capture as JSON from that bracket on, so the text was never read:
#: advisories, and `{"results": []}` behind them, made a clean scan.
TEXT_BEFORE_JSON = ("bundler-audit: lines of its text report stand before the first `{` or `[` "
                    "of this capture; the JSON reading starts at that bracket and would "
                    "leave them unread")


#: How a line of the text report starts, other than its two last lines.
_REPORT_LINE_STARTS = (_INSECURE_SOURCE, *(label + ":" for label, _always in _BLOCK_LINES))


def _is_report_line(line: str) -> bool:
    """Whether `line` is one the text formatter prints: a field of an advisory, an
    insecure-source warning, or either last line. Leading and trailing blanks are
    not the line's: an indented field is still a field.

    A blank line is answered first and cheaply. A capture can be megabytes of
    newlines before its first bracket, and each one used to cost ten string tests
    (#3904 review: 53 s on 50 MB). No regular expression: one that began with
    optional blanks would be quadratic on the same capture."""
    line = line.strip()
    return bool(line) and (line in (CLEAN_TEXT, FOUND_TEXT)
                           or line.startswith(_REPORT_LINE_STARTS))


def _text_problem(why: str) -> ValueError:
    """The refusal for a text report that is not one. The reason is ours, with line
    numbers and field names: no line of the capture is repeated in it."""
    return ValueError(_TEXT + why)


def _read_block(lines: list[str], at: int) -> tuple[dict[str, str], int]:
    """One advisory, from its `Name:` line at `lines[at]`: its fields, and the index
    of the line after its last. Complete or refused: every line the formatter always
    prints must be there, in order, with a value."""
    first = at
    fields: dict[str, str] = {}
    for label, always in _BLOCK_LINES:
        line = lines[at] if at < len(lines) else ""
        if line.startswith(label + ":"):
            value = line[len(label) + 1:].strip()
            if not value:
                raise _text_problem("the advisory at line %d is not complete: `%s:` on line %d "
                                    "has no value" % (first + 1, label, at + 1))
            fields[label] = value
            at += 1
        elif always:
            raise _text_problem(
                "the advisory at line %d is not complete: %s should be `%s:`"
                % (first + 1, "line %d" % (at + 1) if at < len(lines) else "the line after "
                   "the last", label))
    return fields, at


_NOT_A_REPORT = "bundler-audit: expected an object with a results array"


def _no_number(_digits: str) -> int:
    """A JSON number is not converted: only whether the capture is JSON is asked,
    and a long enough run of digits fails `int` with the same error as bad JSON."""
    return 0


#: #3773: the OSV name of the one ecosystem bundler-audit audits (an assumption its
#: output cannot check: nothing in it tells a private gem server from RubyGems), and
#: the one result type that is an advisory against an installed gem.
RUBYGEMS = "RubyGems"
UNPATCHED_GEM = "unpatched_gem"


_UNPREFIXED = {"CVE-": re.compile(r"\d{4}-\d+"),
               "GHSA-": re.compile(r"[23456789cfghjmpqrvwx]{4}(?:-[23456789cfghjmpqrvwx]{4}){2}")}


def _prefixed(prefix, value):
    """bundler-audit writes `cve` and `ghsa` without their prefixes (`2026-33168`,
    `v55j-83pf-r9cq`). The prefix is put back on a value of exactly that shape;
    anything else is dropped, so no id is written that the scanner did not write
    (#3825 r1 F4)."""
    if not isinstance(value, str) or not _UNPREFIXED[prefix].fullmatch(value):
        return None
    return prefix + value

class BundlerAuditAdapter:
    name = "bundler-audit"
    prefix = "BA"
    # #3648: the root files this adapter reads, by ecosystem. `is_applicable` reads
    # it, and `tools_manifest` builds the "why was this ecosystem not audited"
    # reason from the same tuple, so the two cannot disagree.
    audit_files = {"ruby": ("Gemfile.lock",)}

    @staticmethod
    def has_audit_file(target: str, name: str) -> bool:
        """This adapter's own test for one of `audit_files` being in the tree. Read
        by `is_applicable` and by `tools_manifest`'s reason, so "an auditor reads
        this file" means the same in both (#3699 L1): the path exists."""
        return os.path.exists(os.path.join(target, name))

    def is_applicable(self, target: str) -> bool:
        return any(self.has_audit_file(target, name) for name in self.audit_files["ruby"])

    def invoke(self, target: str) -> tuple[bytes, int]:
        # ---------------------------------------------------------------
        # #1742 (SEC-E3A neighbour) -- lesser road than cargo-audit's:
        # `bundle-audit` is a real binary, not a dispatcher with an alias
        # table, so `cwd=target` cannot hand the target code execution. But
        # bundle-audit's `check` command reads a config file, defaulting to
        # `.bundler-audit.yml` resolved against the directory it scans --
        # which used to be `cwd` (the target itself, implicitly, via
        # `Dir.pwd`). A target-committed `.bundler-audit.yml` with an
        # `[ignore]` list silently drops advisories from the report the same
        # way a target's `.cargo/audit.toml` does for cargo-audit.
        #
        # The fix: name the target EXPLICITLY as bundle-audit's positional
        # `dir` argument (absolute, so it does not depend on cwd either),
        # and pin `--config` to a generated, EMPTY config file in a scratch
        # directory the target never controls -- mirroring cargo-audit /
        # pip-audit's scratch-cwd pattern. bundle-audit resolves the
        # Gemfile.lock it audits against the positional `dir`
        # (Scanner#initialize joins `gemfile_lock` onto `root`), so the real
        # lockfile is still read from the target; only the ignore-list
        # config is redirected. Verified against bundler-audit 0.9.3's own
        # source (cli.rb's `check(dir=Dir.pwd)` / scanner.rb's
        # `Scanner#initialize`): `--config`/`-c` exists (default
        # '.bundler-audit.yml'), and an ABSOLUTE config path is used as-is
        # (`File.absolute_path` is a no-op on an already-absolute path), so
        # it is never rejoined onto the target.
        # ---------------------------------------------------------------
        abs_target = os.path.abspath(target)
        with scratch_cwd("bundler-audit-cwd-") as scratch:
            config_path = os.path.join(scratch, "empty-bundler-audit.yml")
            # An empty MAPPING, not an empty file: bundler-audit's config
            # loader requires the parsed YAML root to be a Hash, and rejects
            # a genuinely empty document.
            with open(config_path, "w", encoding="utf-8") as fh:
                fh.write("{}\n")
            json_cmd = ["bundle-audit", "check", abs_target, "--config", config_path,
                        "--format", "json", "--no-update"]
            return run_tool(json_cmd, timeout=300, cwd=scratch)

    def capture_problem(self, raw: bytes) -> str | None:
        """Why this capture, AS WRITTEN, is not one report, or None (#3862).

        Asked before anything is left off it. The ingest starts every capture at its
        first `{` or `[` (`json_payload`), because scanners decorate their JSON with
        banners; what stood before never reaches `parse`. For this scanner that
        prefix can be its own text report: advisories, then `{"results": []}`, read
        as a clean scan. A capture is refused when any line the text formatter
        prints stands before that bracket: the text would go unread. That is also
        every text report with a bracket in it (an advisory's title, say). A banner
        that holds no such line is left off as before."""
        head = left_off_before_payload(raw).decode("utf-8", errors="replace")
        # `splitlines`, so a line ended by a bare CR is a line too. An empty line is
        # passed over here, without a call.
        if any(line and _is_report_line(line) for line in head.splitlines()):
            return TEXT_BEFORE_JSON
        return None

    def parse(self, raw: bytes, group: str) -> list[dict]:
        # #3852: the text reading is for a capture that is not JSON at all: no
        # `{` or `[` anywhere in its payload, and no JSON scalar either. A capture
        # that starts as JSON and does not parse (a raw ESC inside a string, say)
        # is NOT handed to the text reader: that reads no advisory in it, and the
        # capture would count as a clean run. It fails here instead, and so does
        # any JSON that is not a report: an array, `null`, `true`, a number, a
        # string, an object with no `results` array.
        problem = self.capture_problem(raw)
        if problem:
            raise ValueError(problem)
        payload = json_payload(raw)
        if b"{" not in payload and b"[" not in payload:
            try:
                surrogate_free(json.loads(payload, parse_int=_no_number, parse_float=_no_number))
            except ValueError:
                # #3862: the payload, not the capture: `json_payload` has taken the
                # colour codes out of a capture that is not JSON, and one that held
                # nothing else is empty here, and refused.
                return self._parse_text(payload.decode("utf-8", errors="replace"), group)
            raise ValueError(_NOT_A_REPORT)
        data = parse_json_bytes(raw)
        if not isinstance(data, dict) or not isinstance(data.get("results"), list):
            raise ValueError(_NOT_A_REPORT)
        return self._parse_json(data, group)

    def _parse_json(self, data: dict, group: str) -> list[dict]:
        out = []
        n = 1
        for vuln in data.get("results", []):
            gem = vuln.get("gem") or {}
            advisory = vuln.get("advisory") or {}
            advisory_id = advisory.get("id", "")
            package_name = gem.get("name", "gem")
            package_version = gem.get("version", "")
            title = advisory.get("title", "No description provided.")
            url = advisory.get("url")
            patched = advisory.get("patched_versions", [])
            out.append(make_finding(
                self, n, group,
                title=f"{package_name} {package_version}: {title}",
                severity=normalize_severity(advisory.get("criticality")),
                category="dependency_vulnerability",
                location={"file": "Gemfile.lock", "line_start": 1},
                description=title,
                impact=f"Vulnerable dependency {package_name}=={package_version} is used.",
                remediation=f"Upgrade to a fixed version: {', '.join(patched) or 'see advisory'}",
                references=[url] if url else [],
                citations={"cve": cve_ids([advisory_id])},
                tool_evidence=omit_none({
                    "rule_id": advisory_id or None,
                    "package_name": package_name,
                    "vulnerable_versions": package_version or None,
                    "advisory_url": url,
                    # #3773: only an advisory against an installed gem is a record.
                    # `insecure_source` names a source, not a gem (and has no
                    # capture); the text fallback has the CVE line alone.
                    ADVISORY_RECORD: (advisory_record(
                        ids=[advisory_id, _prefixed("CVE-", advisory.get("cve")),
                             _prefixed("GHSA-", advisory.get("ghsa"))],
                        ecosystem=RUBYGEMS, package=gem.get("name"),
                        version=gem.get("version"))
                        if vuln.get("type") == UNPATCHED_GEM else None),
                }),
            ))
            n += 1
        return out

    def _parse_text(self, text: str, group: str) -> list[dict]:
        """The text report (#3862): the clean line alone, or complete advisories
        closed by `Vulnerabilities found!`. Anything else raises `ValueError`, which
        the ingest records as a FAILED capture: the run is INCONCLUSIVE and its
        coverage is not certified. Never an empty list for text nobody could read.

        The last line is required, and it must agree with what stands before it. The
        formatter always prints one of the two, so a report without it was cut short
        or is not a report, and advisories may be missing from it."""
        lines = [line.rstrip() for line in text.splitlines()]
        blocks: list[dict[str, str]] = []
        last = None
        at = 0
        while at < len(lines):
            line = lines[at]
            if not line:
                at += 1
            elif last is not None:
                raise _text_problem("line %d follows the report's last line (`%s`)"
                                    % (at + 1, last))
            elif line in (CLEAN_TEXT, FOUND_TEXT):
                last = line
                at += 1
            elif line.startswith("Name:"):
                fields, at = _read_block(lines, at)
                blocks.append(fields)
            elif line.startswith(_INSECURE_SOURCE):
                # A result of its own in the formatter, and no advisory block: the
                # JSON report carries it, this reader does not. Not dropped unsaid.
                raise _text_problem("line %d is an insecure-source warning, which this reader "
                                    "does not turn into a finding; ask bundler-audit for "
                                    "`--format json`" % (at + 1))
            else:
                raise _text_problem("line %d is not a line of a bundler-audit report" % (at + 1))
        if last is None:
            raise _text_problem(
                "it holds no line at all" if not any(lines) else
                "it does not end with `%s` or `%s`, so it was cut short or is not a report"
                % (FOUND_TEXT, CLEAN_TEXT))
        if last == CLEAN_TEXT and blocks:
            raise _text_problem("it says `%s` after %d advisory block(s)" % (CLEAN_TEXT, len(blocks)))
        if last == FOUND_TEXT and not blocks:
            raise _text_problem("it says `%s` and holds no advisory" % FOUND_TEXT)
        out = []
        for n, fields in enumerate(blocks, 1):
            name, version, title = fields["Name"], fields["Version"], fields["Title"]
            cve = fields.get("CVE")
            out.append(make_finding(
                self, n, group,
                title=f"{name} {version}: {title}",
                severity=normalize_severity(fields["Criticality"]),
                category="dependency_vulnerability",
                location={"file": "Gemfile.lock", "line_start": 1},
                description=title,
                impact=f"Vulnerable dependency {name}=={version} is used.",
                remediation=f"Upgrade: {fields['Solution']}",
                references=[fields["URL"]],
                citations={"cve": [cve] if cve and cve.upper().startswith("CVE-") else []},
                tool_evidence=omit_none({
                    # The CVE line where the advisory has one, as before; else its GHSA.
                    "rule_id": cve or fields.get("GHSA"),
                    "package_name": name,
                    "vulnerable_versions": version,
                    "advisory_url": fields["URL"],
                }),
            ))
        return out

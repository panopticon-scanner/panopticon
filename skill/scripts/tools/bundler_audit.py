"""bundler-audit adapter for Ruby dependency CVEs."""
from __future__ import annotations
import json
import os
import re
import sys
from .base import (ADVISORY_RECORD, advisory_record, cve_ids, json_payload, make_finding, normalize_severity,
                   omit_none,
                   parse_json_bytes, scratch_cwd, surrogate_free)
from .exec import run_tool

_BLOCK_RE = re.compile(
    r"Name:\s*(?P<name>[^\n]+)\n"
    r"Version:\s*(?P<version>[^\n]+)\n"
    r"CVE:\s*(?P<cve>[^\n]+)\n"
    r"(?:GHSA:\s*(?P<ghsa>[^\n]+)\n)?"
    r"Criticality:\s*(?P<criticality>[^\n]+)\n"
    r"URL:\s*(?P<url>[^\n]+)\n"
    r"Title:\s*(?P<title>[^\n]+)\n"
    r"Solution:\s*(?P<solution>[^\n]+)",
    re.VERBOSE,
)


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

    def parse(self, raw: bytes, group: str) -> list[dict]:
        # #3852: the text reading is for a capture that is not JSON at all: no
        # `{` or `[` anywhere in its payload, and no JSON scalar either. A capture
        # that starts as JSON and does not parse (a raw ESC inside a string, say)
        # is NOT handed to the text reader: that reads no advisory in it, and the
        # capture would count as a clean run. It fails here instead, and so does
        # any JSON that is not a report: an array, `null`, `true`, a number, a
        # string, an object with no `results` array.
        payload = json_payload(raw)
        if b"{" not in payload and b"[" not in payload:
            try:
                surrogate_free(json.loads(payload, parse_int=_no_number, parse_float=_no_number))
            except ValueError:
                return self._parse_text(raw.decode("utf-8", errors="replace"), group, raw)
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

    def _parse_text(self, text: str, group: str, raw: bytes) -> list[dict]:
        out = []
        n = 1
        for m in _BLOCK_RE.finditer(text):
            cve = m.group("cve").strip()
            out.append(make_finding(
                self, n, group,
                title=f"{m.group('name').strip()} {m.group('version').strip()}: {m.group('title').strip()}",
                severity=normalize_severity(m.group("criticality")),
                category="dependency_vulnerability",
                location={"file": "Gemfile.lock", "line_start": 1},
                description=m.group("title").strip(),
                impact=f"Vulnerable dependency {m.group('name').strip()}=={m.group('version').strip()} is used.",
                remediation=f"Upgrade: {m.group('solution').strip()}",
                references=[m.group("url").strip()],
                citations={"cve": [cve] if cve.upper().startswith("CVE-") else []},
                tool_evidence=omit_none({
                    "rule_id": cve,
                    "package_name": m.group("name").strip(),
                    "vulnerable_versions": m.group("version").strip(),
                    "advisory_url": m.group("url").strip(),
                }),
            ))
            n += 1

        if not out and raw.strip():
            print(
                f"bundler-audit: no advisories parsed from non-empty output ({len(raw)} bytes)",
                file=sys.stderr,
            )
        return out

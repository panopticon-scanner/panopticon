"""Brakeman adapter for Ruby on Rails security findings."""
from __future__ import annotations
import os
import re
import sys
from scripts import redact
from .base import (as_list, make_finding, not_the_report, omit_none, parse_json_bytes,
                   scanner_errors_coverage, scratch_cwd)
from .exec import run_tool


_CONFIDENCE_MAP = {
    "high": "CERTAIN",
    "medium": "LIKELY",
    "low": "POSSIBLE",
}


def _normalize_confidence(value: str | None) -> str:
    if not isinstance(value, str):
        return "POSSIBLE"
    return _CONFIDENCE_MAP.get(value.lower().strip(), "POSSIBLE")


_BRAKEMAN_CWE = {
    "SQL Injection": "CWE-89",
    "Cross-Site Scripting": "CWE-79",
    "Cross-Site Request Forgery": "CWE-352",
    "Mass Assignment": "CWE-915",
    "Redirect": "CWE-601",
    "Dynamic Render Path": "CWE-22",
    "File Access": "CWE-22",
    "Session Setting": "CWE-614",
    "Basic Auth": "CWE-522",
    "Dangerous Eval": "CWE-94",
    "Command Injection": "CWE-78",
    "Unsafe Reflection": "CWE-470",
    # Every remaining warning_type _BRAKEMAN_SEVERITY knows about, plus the
    # types railsgoat actually produces. The fixture asserts a CWE on EVERY
    # finding, and it was failing: railsgoat's top two types (Weak Hash x5,
    # Remote Code Execution x4) had a severity but no fallback CWE, so a capture
    # that omitted `cwe_id` could not give those findings a CWE citation.
    "Weak Hash": "CWE-328",
    "Remote Code Execution": "CWE-94",
    "Unscoped Find": "CWE-639",
    "Dangerous Send": "CWE-470",
    "Missing Encryption": "CWE-311",
    "Format Validation": "CWE-20",
    "SSL Verification Bypass": "CWE-295",
    "LDAP Injection": "CWE-90",
    "Path Traversal": "CWE-22",
    "Insecure Cryptography Algorithm": "CWE-327",
    "Regex Denial of Service": "CWE-1333",
    "Timing Attack": "CWE-208",
    # Found by the first real Ruby target (solidus): 8 of its 38 brakeman
    # findings, 21%, were landing uncitable on a default MEDIUM.
    "Denial of Service": "CWE-400",
    "Reverse Tabnabbing": "CWE-1022",
}



def _cwe_citations(w, wtype):
    """CWE ids for one warning: the tool's own answer first, the map second.

    Brakeman reports `cwe_id` on every warning it raises, and has for years.
    _BRAKEMAN_CWE predates that and re-derives it by hand -- which is why it had
    to be extended twice (railsgoat, then solidus; both recorded above) and was
    stale again by brakeman 8.0.6, whose `Unmaintained Dependency` (CWE-1104)
    landed uncitable. It also DISAGREES on four types it does cover, and
    brakeman is the more precise one each time, because it knows which check
    fired: Command Injection 77 not 78, Remote Code Execution 502 not 94,
    Session Setting 1004 not 614, Dangerous Send 77 not 470.

    So the map stays only as the fallback for warnings that carry no cwe_id --
    an older brakeman, and every hand-built fixture in the test suite.
    """
    ids = w.get("cwe_id")
    if isinstance(ids, (int, str)):
        ids = [ids]          # a scalar is one id, not a sequence of characters
    cited = ["CWE-%s" % i for i in (ids or []) if str(i).strip()]
    return cited or as_list(_BRAKEMAN_CWE.get(wtype))


_BRAKEMAN_SEVERITY = {
    "Remote Code Execution": "CRITICAL",
    "Dangerous Eval": "HIGH",
    "Command Injection": "HIGH",
    "SQL Injection": "HIGH",
    "Cross-Site Scripting": "MEDIUM",
    "Cross-Site Request Forgery": "MEDIUM",
    "Mass Assignment": "MEDIUM",
    "File Access": "MEDIUM",
    "Dynamic Render Path": "MEDIUM",
    "Redirect": "LOW",
    "Session Setting": "LOW",
    "Basic Auth": "LOW",
    "Unsafe Reflection": "MEDIUM",
    # #run7 review: additional warning types. These were a guarded `.update()`
    # whose Command Injection/Unsafe Reflection/Mass Assignment entries were
    # DEAD -- they re-declared keys above with conflicting values (CRITICAL/HIGH
    # vs the effective HIGH/MEDIUM), so the map read one severity while resolving
    # to another. Merged the genuinely-new types in directly; behavior unchanged.
    # (Escalating Command Injection/Unsafe Reflection is a separate calibration
    # decision, deliberately not made here.)
    "SSL Verification Bypass": "MEDIUM",
    "LDAP Injection": "HIGH",
    "Weak Hash": "MEDIUM",
    "Path Traversal": "HIGH",
    "Insecure Cryptography Algorithm": "HIGH",
    "Regex Denial of Service": "MEDIUM",
    "Timing Attack": "LOW",
    # Types railsgoat emits that had no severity entry either, so parse() was
    # warning "unmapped warning_type" and silently defaulting them to MEDIUM.
    "Unscoped Find": "MEDIUM",
    "Dangerous Send": "MEDIUM",
    "Missing Encryption": "MEDIUM",
    "Format Validation": "LOW",
    "Denial of Service": "MEDIUM",
    "Reverse Tabnabbing": "LOW",
}


class BrakemanAdapter:
    name = "brakeman"
    prefix = "BK"

    def is_applicable(self, target: str) -> bool:
        """True only for an actual RAILS app -- brakeman scans nothing else.

        #calibration-1 (fzf): this used to return True for a bare `Gemfile`, an
        `app/` directory, or any `*.gemspec`. fzf is a Go program that keeps a
        Gemfile for its Ruby test harness, so brakeman was SELECTED, refused to
        run ("Please supply the path to a Rails application", exit 4), produced
        no output, and therefore landed in `tool_manifest.missing` -- which
        gates. A tool that cannot run on the target must not be selected for it:
        the resulting `tools_absent` reads as lost coverage when nothing was
        ever lost.

        Rails markers are the config/ files Rails itself generates, or an
        `app/` tree with the MVC subdirectories brakeman expects, or a Gemfile
        that actually depends on rails. A plain Ruby gem or a Ruby test suite
        is deliberately NOT a brakeman target.
        """
        if not os.path.isdir(target):
            return False
        for marker in self._RAILS_ROOT_MARKERS:
            if os.path.isfile(os.path.join(target, marker)):
                return True
        app = os.path.join(target, "app")
        if any(os.path.isdir(os.path.join(app, sub))
               for sub in ("controllers", "models", "views")):
            return True
        # A Gemfile only counts when it actually pulls in rails.
        for gemfile in ("Gemfile", "gems.rb"):
            path = os.path.join(target, gemfile)
            if not os.path.isfile(path):
                continue
            try:
                with open(path, encoding="utf-8", errors="replace") as fh:
                    body = fh.read(200_000)
            except OSError:
                continue
            for line in body.splitlines():
                line = line.strip()
                if line.startswith("#"):
                    continue
                if re.search(r"""\bgem\s+['"]rails['"]""", line):
                    return True
        return False

    _RAILS_ROOT_MARKERS = ("config/routes.rb", "config/application.rb",
                           "config/environment.rb")

    def _is_canonical_rails_root(self, target: str) -> bool:
        return any(os.path.isfile(os.path.join(target, m))
                   for m in self._RAILS_ROOT_MARKERS)

    def invoke(self, target: str) -> tuple[bytes, int]:
        cmd = ["brakeman", "--format", "json", "--quiet", "--run-all-checks", target]
        # A Rails ENGINE (or a monorepo of them) has app/controllers and a
        # rails Gemfile but no config/routes.rb, so brakeman refuses it --
        # "Please supply the path to a Rails application" -- writes nothing, and
        # lands in tool_manifest.missing, which GATES. That is the fzf failure
        # (#1452) recurring on a repo shape is_applicable is right to accept.
        #
        # `--force` is exactly the escape hatch brakeman names in that message,
        # and the coverage is real rather than nominal: on solidus it turns 0
        # findings into 38, across 160 controllers and 289 models. Only added
        # when the canonical markers are absent, so a normal Rails app keeps its
        # default, stricter behaviour.
        if not self._is_canonical_rails_root(target):
            cmd.insert(1, "--force")
        # Brakeman also discovers config and ignored warnings from the app path.
        # Explicit scanner-owned files take precedence over both target files.
        with scratch_cwd("brakeman-cwd-") as cwd:
            config_path = os.path.join(cwd, "brakeman.yml")
            ignore_path = os.path.join(cwd, "brakeman.ignore")
            with open(config_path, "w", encoding="utf-8") as fh:
                fh.write("{}")
            with open(ignore_path, "w", encoding="utf-8") as fh:
                fh.write('{"ignored_warnings": []}')
            cmd += ["--config-file", config_path,
                    "--ignore-config", ignore_path]
            stdout, rc = run_tool(cmd, timeout=300, ok_codes=(0, 1, 2, 3), cwd=cwd)
        # Brakeman 8.0.6 (`lib/brakeman.rb`) exits 3 when it found warnings and 7
        # when it met errors; there is no 2. Warnings are checked first, so a
        # report with both exits 3. Exit 3 is a scan, and its `errors` are read by
        # `parse_with_file_coverage` (#3910). Exit 7 (errors and no warning) is not
        # accepted, and the run is recorded missing: accepting it would turn an
        # INCONCLUSIVE into a partial PASS, and how often it happens is not
        # measured. 2 is kept as it was, in case an older Brakeman uses it.
        if rc in (2, 3):
            rc = 0
        return stdout, rc

    def parse(self, raw: bytes, group: str) -> list[dict]:
        return self.parse_with_file_coverage(raw, group)[0]

    def parse_with_file_coverage(self, raw: bytes, group: str) -> tuple[list[dict], dict | None]:
        """The findings, and partial coverage when Brakeman reports errors (#3910)."""
        data = parse_json_bytes(raw)
        # #3905: Brakeman's JSON report always has `warnings`, a list (8.0.6,
        # `lib/brakeman/report/report_json.rb`: `scan_info`, `warnings`,
        # `ignored_warnings`, `errors`, `obsolete`). `data.get("warnings", [])` read
        # every other object as a report with no warning: a clean scan.
        if not isinstance(data, dict) or not isinstance(data.get("warnings"), list):
            raise not_the_report(self.name, "expected an object with a warnings array")
        out = []
        n = 1
        for index, w in enumerate(data["warnings"]):
            if not isinstance(w, dict):
                raise not_the_report(self.name, "expected an object at warnings[%d]" % index)
            try:
                finding = self._finding(w, n, group)
            except (AttributeError, KeyError, TypeError, ValueError):
                # Not the exception's own text: it can quote the capture.
                raise not_the_report(self.name, "could not read warnings[%d]" % index) from None
            out.append(finding)
            n += 1
        # #3910: `errors` is what `tracker.error` collected (8.0.6): a Ruby file or
        # template that could not be parsed, an exception while a file or the
        # Gemfile was processed, an exception inside a check. Each is code that was
        # not analysed, and was read as a whole scan. Only a report that also has
        # a warning reaches here with errors: Brakeman exits 7 for errors with no
        # warning, which the runner does not accept, and that run stays missing and
        # INCONCLUSIVE. Neither outcome is certified. Brakeman always writes the
        # list; a report that leaves it out is read as having none.
        errors = data.get("errors", [])
        if not isinstance(errors, list):
            raise not_the_report(self.name, "expected an array at errors")
        return out, scanner_errors_coverage(len(errors))

    def _finding(self, w: dict, n: int, group: str) -> dict:
        wtype = w.get("warning_type", "")
        cwe = _cwe_citations(w, wtype)
        if wtype not in _BRAKEMAN_SEVERITY:
            # The scanner's own word for it, which a target's code can shape:
            # redacted and bounded before it is printed.
            print("brakeman: unmapped warning_type %s; using MEDIUM"
                  % redact.redact_repr(wtype, 200), file=sys.stderr)
        sev = _BRAKEMAN_SEVERITY.get(wtype, "MEDIUM")
        return make_finding(
            self, n, group,
            title=f"{wtype}: {w.get('message', '')}",
            severity=sev,
            confidence=_normalize_confidence(w.get("confidence", "medium")),
            category="rails_security",
            location={
                "file": w.get("file", ""),
                "line_start": w.get("line") or 1,
            },
            description=w.get("message", "No description provided."),
            impact=f"Rails security issue of type {wtype}.",
            remediation="Review the linked Brakeman documentation and refactor the affected code.",
            references=as_list(w.get("link")),
            citations={"cwe": cwe},
            tool_evidence=omit_none({"rule_id": wtype, "advisory_url": w.get("link")}),
        )

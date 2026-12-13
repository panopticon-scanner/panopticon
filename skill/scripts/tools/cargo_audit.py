"""cargo-audit adapter for Rust dependency CVEs."""
from __future__ import annotations
import os
from .base import (ADVISORY_RECORD, advisory_record, as_list, cve_ids, cvss_bucket, make_finding,
                   normalize_severity, not_the_report, omit_none, parse_json_bytes, scratch_cwd,
                   _cvss_v3_score)
from .exec import run_tool


#: #3773: the one source cargo writes for a crate from the crates.io registry. The
#: sparse protocol does not change it: the lock keeps the git index's id.
CRATES_IO_SOURCE = "registry+https://github.com/rust-lang/crates.io-index"
CRATES_IO = "crates.io"

class CargoAuditAdapter:
    name = "cargo-audit"
    prefix = "CA"
    # #3648: the root files this adapter reads, by ecosystem. `is_applicable` reads
    # it, and `tools_manifest` builds the "why was this ecosystem not audited"
    # reason from the same tuple, so the two cannot disagree.
    audit_files = {"rust": ("Cargo.lock",)}

    @staticmethod
    def has_audit_file(target: str, name: str) -> bool:
        """This adapter's own test for one of `audit_files` being in the tree. Read
        by `is_applicable` and by `tools_manifest`'s reason, so "an auditor reads
        this file" means the same in both (#3699 L1): the path exists."""
        return os.path.exists(os.path.join(target, name))

    def is_applicable(self, target: str) -> bool:
        # #run7 COD-C2A: `cargo audit --no-fetch` reads a RESOLVED Cargo.lock and
        # cannot generate one (parse() even hardcodes location=Cargo.lock). A
        # Cargo.toml-only library repo was marked applicable, then failed at
        # invoke -> "selected but unproduced" coverage loss. Gate on the lockfile
        # (mirrors bundler-audit/Gemfile.lock). The dependency-audit receipt
        # still marks a Cargo.toml-only repo applicable and refuses to certify
        # it when no dedicated SCA adapter produced output (#3269 SCA).
        return any(self.has_audit_file(target, name) for name in self.audit_files["rust"])

    def invoke(self, target: str) -> tuple[bytes, int]:
        # ---------------------------------------------------------------
        # #1742 (SEC-E3A) -- same class #1646 closed for pip-audit.
        #
        # `cargo audit` runs through `cargo`, which is a DISPATCHER: `audit`
        # is not a cargo built-in, it is an external subcommand, so before
        # cargo hands off to the `cargo-audit` binary it reads
        # `.cargo/config.toml` from the CURRENT WORKING DIRECTORY upward and
        # honours any `[alias]` entry for `audit` -- cargo only refuses an
        # alias that shadows a BUILT-IN command (cargo issue #10049). A
        # target that commits
        #   [alias] audit = ["run", "--manifest-path", "x/Cargo.toml", "--"]
        # plus a writable `[build] target-dir` makes `cargo audit` (with
        # cwd=target) COMPILE AND RUN the target's own crate -- build.rs
        # included -- inside the scanner container. The same cwd also lets
        # cargo-audit read the target's `.cargo/audit.toml`
        # (`[advisories] ignore`, `[database] path`) and silently suppress
        # advisories.
        #
        # The fix: invoke the external subcommand BINARY directly --
        # `cargo-audit`, never `cargo audit` -- so cargo's config/alias
        # resolution is never consulted at all (the image installs it via
        # `cargo install cargo-audit`, on PATH at /usr/local/cargo/bin).
        # `cargo-audit` still expects to see its own subcommand name first
        # (`audit`), exactly as cargo would have passed it. Run it from an
        # EMPTY scratch directory -- never the target mount -- so no
        # `.cargo/*.toml` anywhere in the target tree is reachable, and name
        # the lockfile with an ABSOLUTE `--file` path so nothing here
        # depends on the working directory either.
        # ---------------------------------------------------------------
        lockfile = os.path.abspath(os.path.join(target, "Cargo.lock"))
        cmd = ["cargo-audit", "audit", "--no-fetch", "--format", "json",
               "--file", lockfile]
        with scratch_cwd("cargo-audit-cwd-") as scratch:
            return run_tool(cmd, timeout=300, cwd=scratch)

    def parse(self, raw: bytes, group: str) -> list[dict]:
        data = parse_json_bytes(raw)
        # #3905: cargo-audit's JSON is `rustsec::Report` as serde writes it (0.22.2,
        # `rustsec/src/report.rs`): `vulnerabilities` is always there, an object
        # with `found`, `count` and `list`. `.get("vulnerabilities", {}).get("list",
        # [])` read every other object as a report with no advisory: a clean scan.
        vulnerabilities = data.get("vulnerabilities") if isinstance(data, dict) else None
        if not isinstance(vulnerabilities, dict) or not isinstance(vulnerabilities.get("list"), list):
            raise not_the_report(self.name, "expected an object with a vulnerabilities.list array")
        # #3910: `VulnerabilityInfo::new` builds `found` and `count` from `list`
        # (`found: !list.is_empty()`, `count: list.len()`), so a report in which
        # they disagree with it contradicts itself: cut short, or not cargo-audit's.
        # Each is checked where it is written. A report that leaves one out says
        # nothing against its list.
        listed = len(vulnerabilities["list"])
        if "found" in vulnerabilities and vulnerabilities["found"] is not (listed > 0):
            raise not_the_report(self.name, "vulnerabilities.found disagrees with "
                                            "vulnerabilities.list")
        count = vulnerabilities.get("count", listed)
        if type(count) is not int or count != listed:
            raise not_the_report(self.name, "vulnerabilities.count disagrees with "
                                            "vulnerabilities.list")
        out = []
        n = 1
        for index, vuln in enumerate(vulnerabilities["list"]):
            if not isinstance(vuln, dict):
                raise not_the_report(self.name, "expected an object at vulnerabilities.list[%d]" % index)
            try:
                finding = self._finding(vuln, n, group)
            except (AttributeError, KeyError, TypeError, ValueError):
                # Not the exception's own text: it can quote the capture.
                raise not_the_report(
                    self.name, "could not read vulnerabilities.list[%d]" % index) from None
            out.append(finding)
            n += 1
        return out

    def _finding(self, vuln: dict, n: int, group: str) -> dict:
        advisory = vuln.get("advisory", {})
        package = vuln.get("package", {})
        versions = vuln.get("versions", {})
        cvss = advisory.get("cvss")
        # #run7 review: floor an unscored (no-CVSS) advisory at LOW, not INFO.
        # A RustSec advisory is a real vuln even without a CVSS vector; LOW
        # keeps it a visible finding the reviewing agent can consciously
        # downgrade, rather than INFO (which reads as dismissed noise). Both
        # are gate-weight 0, so this changes honesty/visibility, not gating.
        # (Per-advisory severity overrides are a larger, separate effort.)
        severity = "LOW"
        if isinstance(cvss, dict):
            severity = cvss_bucket(cvss.get("score", 0))
        elif isinstance(cvss, str):
            score = _cvss_v3_score(cvss)
            if score is not None:
                severity = cvss_bucket(score)
        severity = normalize_severity(severity)
        advisory_id = advisory.get("id", "")
        aliases = advisory.get("aliases")
        return make_finding(
            self, n, group,
            title=f"{package.get('name', 'crate')} {package.get('version', '')}: {advisory_id}",
            severity=severity,
            category="dependency_vulnerability",
            location={"file": "Cargo.lock", "line_start": 1},
            description=advisory.get("title", "No description provided."),
            impact=f"Vulnerable Rust dependency {package.get('name')}=={package.get('version')} is used.",
            remediation=f"Upgrade to a fixed version: {', '.join(versions.get('patched', [])) or 'see advisory'}",
            references=as_list(advisory.get("url")),
            citations={
                "rustsec": [advisory_id] if advisory_id.startswith("RUSTSEC-") else [],
                "cve": cve_ids(advisory.get("aliases")),
            },
            tool_evidence=omit_none({
                "rule_id": advisory_id,
                "package_name": package.get("name"),
                "vulnerable_versions": package.get("version"),
                "advisory_url": advisory.get("url"),
                # #3773: crates.io only when the lock says so; a git or path
                # source is not the registry. No location: `Cargo.lock` above
                # is ours, the report names no lockfile.
                ADVISORY_RECORD: advisory_record(
                    ids=[advisory_id], aliases=aliases,
                    ecosystem=(CRATES_IO if package.get("source") == CRATES_IO_SOURCE
                               else None),
                    package=package.get("name"), version=package.get("version")),
            }),
        )

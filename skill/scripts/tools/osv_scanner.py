"""OSV scanner adapter for cross-ecosystem dependency advisories."""
from __future__ import annotations
import re
import math
import os
from scripts import redact
from .base import (ADVISORY_RECORD, advisory_record, cve_ids, cvss_bucket,
                   has_any_file, inert_text, make_finding, omit_none, parse_json_bytes,
                   scratch_cwd, _cvss_v3_score)
from .exec import run_tool
from .sarif_utils import URI_BASE_OUTSIDE, CaptureCoverage, _norm_uri, path_outside_mount


_DATABASE_SEVERITIES = {"CRITICAL": "CRITICAL", "HIGH": "HIGH",
                        "MEDIUM": "MEDIUM", "MODERATE": "MEDIUM", "LOW": "LOW"}

# #3760: the file a record with no source path is reported at. A placeholder that
# can never be a lock name: the record's own ecosystem string used to stand in, so a
# record saying `ecosystem: "Cargo.lock"` became a lock the first-party marker would
# read.
NO_SOURCE_PATH = "manifest"
NO_SOURCE_ECOSYSTEM_CHARS = 64


def no_source_path(ecosystem):
    """Where a record with no source path is reported: ``manifest (<ecosystem>)``.

    Distinct per ecosystem (#3696 five-gate review): the location is part of the
    aggregation key, the fingerprint and the reconcile key, so one fixed placeholder
    merged an npm and a PyPI record for the same package name and advisory into one
    finding and lost an advisor entry. The ecosystem is rendered inertly -- ASCII
    letters, digits and ``._:-`` only, anything else ``_``, bounded -- and wrapped in
    the parentheses, so the result holds no ``/`` and ends in ``)``: it is no lock's
    name whatever the ecosystem says. No usable ecosystem gives bare ``manifest``.

    #3864: redacted before it is bounded. The bound was a cut through whatever the
    capture put here, and what is left of a key is letters and digits."""
    if not isinstance(ecosystem, str) or not ecosystem:
        return NO_SOURCE_PATH
    rendered = "".join(
        ch if ch.isascii() and (ch.isalnum() or ch in "._:-") else "_"
        for ch in redact.redact_before_cut(ecosystem)[:NO_SOURCE_ECOSYSTEM_CHARS])
    return "%s (%s)" % (NO_SOURCE_PATH, rendered)

# The config osv-scanner is pinned to, generated per scan into the adapter's own
# scratch directory (#1839, run-14 SEC-1202454595). A CONSTANT with no ignore
# entry in it, and nothing target-derived: the scan's ignore list is the
# scanner's to choose.
#
# osv-scanner resolves `osv-scanner.toml` from the SCANNED tree -- one per
# directory, beside each lockfile it finds -- so #1877's scratch cwd never
# reached it, and a committed `[[IgnoredVulns]]` list dropped the target's own
# advisories from the scan with nothing on stderr to say so. `scan --config`
# (v1.8.2: "set/override config file") replaces that per-directory lookup for
# every package in the scan. Same shape as `bundler_audit.py`, `brakeman.py`
# and `cargo_audit.py`, which answer the same problem the same way.
OWNED_CONFIG_NAME = "osv-scanner.toml"
OWNED_CONFIG_TEXT = ("# panopticon: the scan's ignore list is the scanner's,\n"
                     "# not the reviewed repository's (#1839). Deliberately an\n"
                     "# empty document -- it declares nothing at all.\n")


def _group_score(raw: object) -> float | None:
    """OSV group scores include zero, which the existing CVSS bucket grades LOW."""
    if isinstance(raw, bool) or not isinstance(raw, (int, float, str)):
        return None
    try:
        score = float(raw)
    except (TypeError, ValueError, OverflowError):
        return None
    return score if math.isfinite(score) and 0 <= score <= 10 else None


_RANGE_ENDS = ("fixed", "last_affected", "limit")


def _pep503(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def every_range_ends(vuln: dict, package: dict) -> bool:
    """True only when the advisory says, for THIS package, that each affected range
    stops: every `introduced` is followed by a `fixed`, `last_affected` or `limit`.

    #3749 reads it for a requirement with no version, which osv-scanner reports as
    `0.0.0`. An advisory with no fix covers whatever version gets installed (a
    malicious package, an unfixed CVE on an abandoned one), so it is a true claim
    with no version known. One whose ranges all end is a claim about versions nobody
    has been shown to have.

    False for anything short of that being read: a `MAL-` record (by id or alias), no
    `affected` entry for the package (its name as PyPI compares names, its ecosystem
    exactly), an entry or a range or an event that is not what the OSV schema says,
    a range with nothing introduced, and an entry that lists no ranges."""
    aliases = vuln.get("aliases")
    names = [vuln.get("id"), *(aliases if isinstance(aliases, list) else [])]
    if any(isinstance(name, str) and name.startswith("MAL-") for name in names):
        return False
    name, ecosystem = package.get("name"), package.get("ecosystem")
    affected = vuln.get("affected")
    if not (isinstance(name, str) and isinstance(ecosystem, str)
            and isinstance(affected, list)):
        return False
    ours = 0
    for entry in affected:
        about = entry.get("package") if isinstance(entry, dict) else None
        if not (isinstance(about, dict) and isinstance(about.get("name"), str)
                and isinstance(about.get("ecosystem"), str)):
            return False                  # whose ranges these are cannot be told
        if about["ecosystem"] != ecosystem or _pep503(about["name"]) != _pep503(name):
            continue
        ours += 1
        ranges = entry.get("ranges")
        if not isinstance(ranges, list) or not ranges:
            return False
        for one in ranges:
            events = one.get("events") if isinstance(one, dict) else None
            if not isinstance(events, list):
                return False
            introduced, is_open = 0, False
            for event in events:
                if not isinstance(event, dict) or len(event) != 1:
                    return False
                kind = next(iter(event))
                if kind == "introduced":
                    introduced, is_open = introduced + 1, True
                elif kind in _RANGE_ENDS and introduced:
                    is_open = False
                else:
                    return False
            if is_open or not introduced:
                return False
    return ours > 0


def _informational(vuln: dict) -> bool:
    """#3825 r1 F6: a notice, not a vulnerability -- `database_specific.informational`
    set (RustSec's `unmaintained`, `unsound`). It gets no advisory record, as
    cargo-audit leaves its `warnings` unparsed, so the two scanners agree and the
    count is of vulnerabilities. A `MAL-` advisory is not informational."""
    metadata = vuln.get("database_specific")
    return isinstance(metadata, dict) and bool(metadata.get("informational"))


def _database_severity(vuln: dict) -> str | None:
    metadata = vuln.get("database_specific")
    if not isinstance(metadata, dict):
        return None
    label = metadata.get("severity")
    if not isinstance(label, str):
        return None
    return _DATABASE_SEVERITIES.get(label.strip().upper())


class OsvScannerAdapter:
    name = "osv-scanner"
    prefix = "OS"
    # Exact intersection of v1.8.2's automatic parser basenames and the
    # npm/PyPI/Go/RubyGems/crates.io/Maven databases Dockerfile bakes.
    # A broader dependency surface belongs in dependency_audit.applicable;
    # claiming it here makes "selected but no bytes" depend on a parser the
    # pinned binary does not have (#3269 SCA).
    # #3648: keyed by ecosystem, and read by `is_applicable` and by
    # `tools_manifest`'s "why was this ecosystem not audited" reason alike.
    audit_files = {
        "javascript": ("package-lock.json", "yarn.lock", "pnpm-lock.yaml"),
        "python": ("requirements.txt", "Pipfile.lock", "poetry.lock", "pdm.lock"),
        "go": ("go.mod",),
        "rust": ("Cargo.lock",),
        "ruby": ("Gemfile.lock",),
        "java": ("pom.xml", "buildscript-gradle.lockfile", "gradle.lockfile",
                 "gradle/verification-metadata.xml"),
    }

    @staticmethod
    def has_audit_file(target: str, name: str) -> bool:
        """This adapter's own test for one of `audit_files` being in the tree. Read
        by `is_applicable` and by `tools_manifest`'s reason, so "an auditor reads
        this file" means the same in both (#3699 L1): a regular file at that path."""
        return has_any_file(target, name)

    def is_applicable(self, target: str) -> bool:
        return any(self.has_audit_file(target, name)
                   for names in self.audit_files.values() for name in names)

    def invoke(self, target: str) -> tuple[bytes, int]:
        # v1.8.2 spells it --experimental-offline, and exposes `--config` on the
        # `scan` SUBCOMMAND rather than on the bare root command this used to
        # call; re-check both spellings when OSV_SCANNER_VERSION bumps (the
        # Dockerfile's offline-DB warm-up is the other reader of them).
        # #1877: never the target as cwd. The scan root is named on argv, so
        # apart from `scan`, the `--config` pair and `--no-ignore` the argv is
        # unchanged.
        with scratch_cwd("osv-scanner-cwd-") as cwd:
            config_path = os.path.join(cwd, OWNED_CONFIG_NAME)
            with open(config_path, "w", encoding="utf-8") as fh:
                fh.write(OWNED_CONFIG_TEXT)
            cmd = ["osv-scanner", "scan", "--format", "json",
                   "--experimental-offline", "--recursive",
                   "--config", config_path,
                   # #2055: the recursive walk also honours the target's own
                   # `.gitignore`, so one committed line kept a lockfile out
                   # of the scan. v1.8.2's `--no-ignore` ("also scan files
                   # that would be ignored by .gitignore") makes the scanned
                   # set the scanner's; gitignored vendored lockfiles come
                   # into scope with it, which a scan of hostile input wants.
                   "--no-ignore", target]
            return run_tool(cmd, timeout=300, cwd=cwd)

    def parse(self, raw: bytes, group: str) -> list[dict]:
        """Parse real osv-scanner --format json output.

        Real shape (verified against a live run, 2026-08-03):
        results[] -> {source: {path}, packages[] -> {package, vulnerabilities[],
        groups[] -> {ids[], max_severity}}}. Severity comes from the numeric
        CVSS in groups[].max_severity (vulnerabilities[].severity is a list of
        CVSS vector dicts, not a label). source.path carries the container
        mount prefix and is normalized like SARIF artifact URIs.
        """
        return self.parse_with_file_coverage(raw, group)[0]

    def parse_with_file_coverage(self, raw: bytes, group: str) -> tuple[list[dict], dict]:
        data = parse_json_bytes(raw)
        if not isinstance(data, dict) or not isinstance(data.get("results"), list):
            raise ValueError("osv-scanner: expected an object with a results array")
        coverage = CaptureCoverage()
        out = []
        n = 1
        for ri, result in coverage.each(data["results"]):
            record = "results[%d]" % ri
            result = coverage.object(result, record)
            if result is None:
                continue
            source = coverage.object(result.get("source"), record + ".source")
            path = source.get("path") if source is not None else None
            if source is not None and (not isinstance(path, str) or not path):
                coverage.malformed(record + ".source.path", "expected_path")
            coverage.seen(path)
            src_path = _norm_uri(path) if isinstance(path, str) else ""
            # #3765: `/Cargo.lock` is normalised to `Cargo.lock`, as it always was;
            # that it was reported OUTSIDE the scan mount is recorded beside it.
            outside = path_outside_mount(path)
            packages = coverage.array(result.get("packages"), record + ".packages", path)
            for pi, pkg_entry in coverage.each(packages):
                package_record = record + ".packages[%d]" % pi
                pkg_entry = coverage.object(pkg_entry, package_record, path)
                if pkg_entry is None:
                    continue
                pkg = coverage.object(pkg_entry.get("package"), package_record + ".package", path)
                if pkg is None:
                    continue
                sev_by_id: dict[str, float] = {}
                groups = pkg_entry.get("groups")
                for grp in groups if isinstance(groups, list) else []:
                    if not isinstance(grp, dict):
                        continue
                    score = _group_score(grp.get("max_severity"))
                    if score is None:
                        continue
                    ids = grp.get("ids")
                    for vid in ids if isinstance(ids, list) else []:
                        if isinstance(vid, str):
                            sev_by_id[vid] = max(score, sev_by_id.get(vid, score))
                vulnerabilities = coverage.array(pkg_entry.get("vulnerabilities"),
                    package_record + ".vulnerabilities", path)
                for vi, vuln in coverage.each(vulnerabilities):
                    vuln_record = package_record + ".vulnerabilities[%d]" % vi
                    vuln = coverage.object(vuln, vuln_record, path)
                    if vuln is None:
                        continue
                    vuln_id = vuln.get("id")
                    if not isinstance(vuln_id, str) or not vuln_id:
                        coverage.malformed(vuln_record + ".id", "expected_identifier", path)
                        continue
                    vuln_score = sev_by_id.get(vuln_id) if isinstance(vuln_id, str) else None
                    if vuln_score is not None:
                        severity = cvss_bucket(vuln_score)
                    else:
                        raw_sev = vuln.get("severity") or []
                        severity = None
                        if isinstance(raw_sev, list):
                            for entry in raw_sev:
                                if isinstance(entry, dict) and entry.get("type") == "CVSS_V3":
                                    vector = entry.get("score") or entry.get("score_vector") or ""
                                    entry_score = _cvss_v3_score(vector) if isinstance(vector, str) else None
                                    if entry_score is not None:
                                        severity = cvss_bucket(entry_score)
                                        break
                    if severity is None:
                        severity = _database_severity(vuln)
                    if severity is None:
                        # #run7 review: floor an unscored advisory at LOW, not
                        # INFO -- a real vuln with no CVSS stays a visible
                        # finding the agent can downgrade, not dismissed noise.
                        severity = "LOW"
                    description = vuln.get("summary") or vuln.get("details")
                    if not isinstance(description, str):
                        description = "No description provided."
                    aliases = vuln.get("aliases")
                    out.append(make_finding(
                        self, n, group,
                        title=f"{pkg.get('name')} {pkg.get('version')}: {vuln.get('id', 'vulnerability')}",
                        severity=severity,
                        category="dependency_vulnerability",
                        location={"file": src_path or no_source_path(pkg.get("ecosystem")),
                                  "line_start": 1},
                        # #3864: `details` is bounded by the one neutralizer, which
                        # redacts before it cuts. It was sliced here, unredacted.
                        description=(description if vuln.get("summary")
                                     else inert_text(description, limit=500, mode="body")),
                        impact=f"Vulnerable dependency {pkg.get('name')}=={pkg.get('version')} is used.",
                        remediation="Upgrade to a patched version or see the OSV advisory.",
                        citations={"cve": cve_ids(aliases if isinstance(aliases, list) else None)},
                        tool_evidence=omit_none({
                            "rule_id": vuln.get("id"),
                            "package_name": pkg.get("name"),
                            "vulnerable_versions": pkg.get("version"),
                            "ecosystem": pkg.get("ecosystem"),
                            "cvss_max_severity": vuln_score,
                            "uri_base": URI_BASE_OUTSIDE if outside else None,
                            # #3749: read once here, where the advisory's ranges are;
                            # ingest takes it off again (`_without_unpinned`).
                            "ranges_end": every_range_ends(vuln, pkg) or None,
                            # #3773: as written -- the ecosystem suffix (`Debian:12`)
                            # kept, the source path with its mount prefix.
                            ADVISORY_RECORD: None if _informational(vuln) else advisory_record(
                                ids=[vuln_id], aliases=aliases,
                                ecosystem=pkg.get("ecosystem"), package=pkg.get("name"),
                                version=pkg.get("version"), scanner_location=path),
                        }),
                    ))
                    n += 1
        return out, coverage.finish(self.name)

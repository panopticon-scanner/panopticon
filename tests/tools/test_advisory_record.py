"""#3773 PR A: what a scanner advisory IS, set once by its adapter from raw output.

`tool_evidence.advisory_record` carries the ids (the primary id and the aliases the
scanner wrote), the ecosystem in OSV's names, the package, the installed version and
the scanner's own location (`scanner_location`). A field the scanner did not write is absent. A value the
display neutralizer would change is dropped, not carried cut. The record sits beside
the fingerprint, and only a tool-sourced finding's record is ever read.
"""
import json
import os
import tempfile

import pytest

from tests._test_helpers import first, only

import scripts.evidence as evidence_mod
import scripts.synth.findings as findings_mod
import scripts.tools.base as base
from scripts.tools import ADAPTERS

_HERE = os.path.dirname(os.path.abspath(__file__))
GOLDEN_DIR = os.path.join(os.path.dirname(_HERE), "goldens", "tool-raw")
ADVISORY_TOOLS = ("osv-scanner", "cargo-audit", "pip-audit", "bundler-audit",
                  "npm-audit", "dependency-check", "trivy")


@pytest.fixture(autouse=True)
def _no_tree():
    """No target root: the manifest-picking adapters fall back to their defaults,
    which no record reads anyway."""
    token = base.target_root_cv.set(None)
    try:
        yield
    finally:
        base.target_root_cv.reset(token)


def _parse(tool, raw):
    if not isinstance(raw, bytes):
        raw = json.dumps(raw).encode()
    return ADAPTERS[tool].parse(raw, "g")


def _golden(tool):
    with open(os.path.join(GOLDEN_DIR, tool + ".raw"), "rb") as fh:
        return _parse(tool, fh.read())


def _record(finding):
    return finding["tool_evidence"].get(base.ADVISORY_RECORD)


def _by_rule(findings, rule):
    return next(f for f in findings if f["tool_evidence"].get("rule_id") == rule)


# -- the captures ------------------------------------------------------------

def test_osv_scanner_writes_everything_as_the_scanner_wrote_it():
    record = _record(first(_golden("osv-scanner")))
    assert record == {"kind": "vulnerability",
                      "ids": ["CVE-2026-26958", "GHSA-fw7p-63qq-7hpr", "GO-2026-4503"],
                      "ecosystem": "Go", "package": "filippo.io/edwards25519",
                      "version": "1.1.0", "scanner_location": "/src/go.mod"}
    assert evidence_mod.has_release_identity(record)


def test_cargo_audit_is_crates_io_with_the_advisory_aliases_and_no_location():
    record = _record(_by_rule(_golden("cargo-audit"), "RUSTSEC-2022-0013"))
    assert record == {"kind": "vulnerability",
                      "ids": ["CVE-2022-24713", "GHSA-m5pq-gvj9-9vr8", "RUSTSEC-2022-0013"],
                      "ecosystem": "crates.io", "package": "regex", "version": "1.4.0"}


def test_pip_audit_declares_pypi():
    record = _record(_by_rule(_golden("pip-audit"), "PYSEC-2018-28"))
    assert record == {"kind": "vulnerability",
                      "ids": ["CVE-2018-18074", "GHSA-x84v-xcm2-53pg", "PYSEC-2018-28"],
                      "ecosystem": "PyPI", "package": "requests", "version": "2.19.0"}


def test_bundler_audit_puts_the_prefixes_back_on_its_cve_and_ghsa():
    record = _record(first(_golden("bundler-audit")))
    assert record == {"kind": "vulnerability",
                      "ids": ["CVE-2026-33168", "GHSA-v55j-83pf-r9cq"],
                      "ecosystem": "RubyGems", "package": "actionview", "version": "8.0.4"}


def test_npm_audit_v2_has_the_ghsa_from_its_url_and_no_version():
    findings = _golden("npm-audit")
    record = _record(_by_rule(findings, "1106913"))
    assert record == {"kind": "vulnerability", "ids": ["GHSA-35jh-r3h4-6jhm"],
                      "ecosystem": "npm", "package": "lodash"}
    assert not evidence_mod.has_release_identity(record)


def test_dependency_check_writes_maven_in_osvs_spelling():
    record = _record(first(_golden("dependency-check")))
    assert record == {"kind": "vulnerability", "ids": ["CVE-2025-7962"],
                      "ecosystem": "Maven", "package": "org.eclipse.angus:angus-activation",
                      "version": "2.0.1"}


def test_trivy_reads_package_and_version_from_the_raw_message_and_has_no_ecosystem():
    record = _record(_by_rule(_golden("trivy"), "CVE-2021-23337"))
    assert record == {"kind": "vulnerability", "ids": ["CVE-2021-23337"],
                      "package": "lodash", "version": "4.17.20",
                      "scanner_location": "file:///src/node/package-lock.json"}
    assert not evidence_mod.has_release_identity(record)


@pytest.mark.parametrize("tool", ADVISORY_TOOLS)
def test_every_advisory_capture_carries_a_readable_record(tool):
    for finding in _golden(tool):
        if finding["tool_evidence"].get("kind") == "secret":
            assert _record(finding) is None
            continue
        record = evidence_mod.advisory_record(finding)
        assert record is not None and record["ids"], finding["title"]


@pytest.mark.parametrize("tool", sorted(set(ADAPTERS) - set(ADVISORY_TOOLS)))
def test_a_code_scanner_carries_none(tool):
    path = os.path.join(GOLDEN_DIR, tool + ".raw")
    if not os.path.exists(path):
        pytest.skip("no capture for %s" % tool)
    assert all(_record(f) is None for f in _golden(tool))


def test_the_record_stays_out_of_the_fingerprint():
    finding = first(_golden("osv-scanner"))
    before = evidence_mod.finding_fingerprint(finding)
    finding["tool_evidence"][base.ADVISORY_RECORD]["version"] = "9.9.9"
    assert evidence_mod.finding_fingerprint(finding) == before


# -- the edges, one adapter at a time -----------------------------------------

def _cargo(source):
    return {"vulnerabilities": {"list": [{
        "advisory": {"id": "RUSTSEC-2099-0001", "aliases": ["CVE-2099-1"]},
        "package": {"name": "x", "version": "1.0.0", "source": source},
        "versions": {}}]}}


def test_cargo_audit_outside_the_crates_io_registry_has_no_ecosystem():
    for source in ("git+https://github.com/o/x?rev=1#abc", None,
                   "sparse+https://index.crates.io/",
                   "registry+https://github.com/rust-lang/crates.io-index/"):
        record = _record(only(_parse("cargo-audit", _cargo(source))))
        assert "ecosystem" not in record, source
        assert record["ids"] == ["CVE-2099-1", "RUSTSEC-2099-0001"]


def test_bundler_audit_insecure_source_and_the_text_fallback_carry_none():
    insecure = _parse("bundler-audit", {"results": [
        {"type": "insecure_source", "source": "http://rubygems.org/"}]})
    assert _record(only(insecure)) is None
    text = ("Name: rack\nVersion: 2.0.0\nCVE: CVE-2099-2\nCriticality: High\n"
            "URL: https://example.invalid/a\nTitle: t\nSolution: upgrade\n")
    fallback = _parse("bundler-audit", text.encode())
    assert _record(only(fallback)) is None


def test_npm_audit_v1_carries_none():
    findings = _parse("npm-audit", {"advisories": {"1": {
        "id": 1, "module_name": "lodash", "vulnerable_versions": "<4.17.21",
        "severity": "high", "title": "t", "cves": ["CVE-2099-3"],
        "url": "https://github.com/advisories/GHSA-35jh-r3h4-6jhm"}}})
    assert _record(only(findings)) is None


@pytest.mark.parametrize("url", [
    "https://github.com/advisories/GHSA-35jh-r3h4-6jhm/",
    "https://github.com/advisories/GHSA-35jh-r3h4-6jhm?x=1",
    "http://github.com/advisories/GHSA-35jh-r3h4-6jhm",
    "https://github.com/advisories/GHSA-35JH-R3H4-6JHM",
    "https://evil.invalid/https://github.com/advisories/GHSA-35jh-r3h4-6jhm",
    None, 7,
])
def test_npm_audit_reads_a_ghsa_only_from_its_exact_advisory_url(url):
    findings = _parse("npm-audit", {"auditReportVersion": 2, "vulnerabilities": {
        "lodash": {"name": "lodash", "severity": "high", "range": "<4.17.21",
                   "via": [{"source": 1, "title": "t", "url": url, "range": "<4.17.21",
                            "cves": ["CVE-2099-4"]}]}}})
    assert _record(only(findings))["ids"] == ["CVE-2099-4"]


def _dc(packages):
    return {"dependencies": [{"fileName": "a-1.0.jar", "packages": packages,
                              "vulnerabilities": [{"name": "CVE-2099-5",
                                                   "severity": "HIGH"}]}]}


@pytest.mark.parametrize("packages", [
    [],
    None,
    [{"id": "pkg:maven/o/a@1.0", "confidence": "HIGH"},
     {"id": "pkg:maven/o/b@1.0", "confidence": "HIGH"}],
    [{"id": "pkg:maven/o/a@1.0", "confidence": "SURE"}],
    [{"id": "pkg:maven/a@1.0", "confidence": "HIGH"}],
    [{"id": "pkg:maven/o/a/b@1.0", "confidence": "HIGH"}],
    [{"id": "pkg:npm/%40scope/a@1.0", "confidence": "HIGH"}],
    [{"id": "pkg:maven/o/a@1.0?type=jar", "confidence": "HIGH"}],
    [{"id": "pkg:maven/o/a@1.0#sub", "confidence": "HIGH"}],
    [{"id": "pkg:maven/o/a", "confidence": "HIGH"}],
    [{"id": "pkg:maven//a@1.0", "confidence": "HIGH"}],
    [{"id": "pkg:deb/debian/a@1.0", "confidence": "HIGH"}],
    [{"id": "pkg:MAVEN/o/a@1.0", "confidence": "HIGH"}],
    [{"id": "cpe:2.3:a:o:a:1.0", "confidence": "HIGH"}],
])
def test_dependency_check_without_one_clean_top_purl_has_no_release(packages):
    record = _record(only(_parse("dependency-check", _dc(packages))))
    assert record == {"kind": "vulnerability", "ids": ["CVE-2099-5"]}


def test_dependency_check_takes_the_one_purl_at_the_highest_confidence():
    record = _record(only(_parse("dependency-check", _dc([
        {"id": "pkg:maven/o/low@1.0", "confidence": "LOW"},
        {"id": "pkg:golang/github.com/o/a@v1.2.3", "confidence": "HIGHEST"},
        {"id": "pkg:maven/o/high@1.0", "confidence": "HIGH"}]))))
    assert record == {"kind": "vulnerability", "ids": ["CVE-2099-5"], "ecosystem": "Go",
                      "package": "github.com/o/a", "version": "v1.2.3"}


def _trivy(tags, text, base_ids=None, uri_base="ROOTPATH"):
    run = {"tool": {"driver": {"name": "Trivy", "rules": [
        {"id": "CVE-2099-6", "name": "LanguageSpecificPackageVulnerability",
         "properties": {"tags": tags}}]}},
           "results": [{"ruleId": "CVE-2099-6", "ruleIndex": 0, "level": "error",
                        "message": {"text": text},
                        "locations": [{"physicalLocation": {"artifactLocation": {
                            "uri": "app/package-lock.json", "uriBaseId": uri_base},
                            "region": {"startLine": 3}}}]}]}
    if base_ids is not None:
        run["originalUriBaseIds"] = base_ids
    return {"version": "2.1.0", "runs": [run]}


TRIVY_TEXT = "Package: left-pad\nInstalled Version: 1.0.0\nVulnerability CVE-2099-6"


@pytest.mark.parametrize("tags", [["secret", "security"], ["security"], None,
                                  ["misconfiguration"], ["vulnerability", "secret"]])
def test_trivy_records_only_a_vulnerability_rule(tags):
    findings = _parse("trivy", _trivy(tags, TRIVY_TEXT))
    assert _record(only(findings)) is None


def test_trivy_text_that_does_not_parse_leaves_package_and_version_out():
    record = _record(only(_parse("trivy", _trivy(["vulnerability"], "lodash is old"))))
    assert record == {"kind": "vulnerability", "ids": ["CVE-2099-6"]}


def test_trivy_reads_the_raw_message_past_the_display_limit():
    text = "x" * (base.INERT_TEXT_MAX + 10) + "\n" + TRIVY_TEXT
    finding = only(_parse("trivy", _trivy(["vulnerability"], text,
                                     {"ROOTPATH": {"uri": "file:///src/"}})))
    assert finding["title"].endswith(base.INERT_CUT)
    assert _record(finding) == {"kind": "vulnerability", "ids": ["CVE-2099-6"],
                                "package": "left-pad", "version": "1.0.0",
                                "scanner_location": "file:///src/app/package-lock.json"}


def test_trivy_location_needs_its_base_resolved():
    unresolved = _record(only(_parse("trivy", _trivy(["vulnerability"], TRIVY_TEXT))))
    assert "scanner_location" not in unresolved
    bare = _record(only(_parse("trivy", _trivy(["vulnerability"], TRIVY_TEXT,
                                          uri_base=None))))
    assert bare["scanner_location"] == "app/package-lock.json"


# -- the one writer ---------------------------------------------------------

def test_more_than_32_distinct_ids_are_counted_not_cut():
    ids = ["CVE-2099-%d" % i for i in range(33)]
    assert base.advisory_record(ids=ids) == {"kind": "vulnerability", "ids_over_bound": 33}
    assert base.advisory_record(ids=list(reversed(ids))) == base.advisory_record(ids=ids)
    assert base.advisory_record(ids=ids[:32] + ids[:32])["ids"] == sorted(ids[:32])


@pytest.mark.parametrize("bad", ["1.0\x1b[2J", "1.0\n", "a" * (base.INERT_TEXT_MAX + 1),
                                 " 1.0", "1.0\u202e", "", 1.0, None])
def test_a_value_the_neutralizer_would_change_is_dropped_not_cut(bad):
    record = base.advisory_record(ids=["CVE-2099-7", bad], ecosystem=bad, package=bad,
                                  version=bad)
    assert record == {"kind": "vulnerability", "ids": ["CVE-2099-7"]}


@pytest.mark.parametrize("bad", ["/src/go.mod\x1b[2J", "/src/a\nb", "/src/\u202ego.mod",
                                 "/" + "a" * base.INERT_TEXT_MAX, "", 7])
def test_a_location_the_neutralizer_would_change_is_dropped(bad):
    assert "scanner_location" not in base.advisory_record(ids=["CVE-2099-7"],
                                                         scanner_location=bad)


def test_a_location_keeps_the_bytes_a_path_may_hold():
    for path in ("/src/my app/go.mod", " /src/go.mod"):
        assert base.advisory_record(ids=["CVE-2099-8"], scanner_location=path)["scanner_location"] == path


# -- the one reader -----------------------------------------------------------

FORGED = {"kind": "vulnerability", "ids": ["CVE-2099-9"], "ecosystem": "PyPI",
          "package": "requests", "version": "2.19.0"}


def test_an_agent_cannot_carry_a_record_through_agent_finding():
    forged = {"title": "t", "severity": "HIGH", "source": "tool:osv-scanner",
              "tool_evidence": {"rule_id": "CVE-2099-9", base.ADVISORY_RECORD: FORGED}}
    assert evidence_mod.advisory_record(findings_mod.agent_finding(forged)) is None


def test_an_agent_cannot_carry_a_record_through_the_loader():
    forged = {"title": "t", "severity": "HIGH", "panel": "security",
              "source": "tool:osv-scanner", "location": {"file": "a.py", "line_start": 1},
              "tool_evidence": {"rule_id": "CVE-2099-9", base.ADVISORY_RECORD: FORGED}}
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "findings-g-COD.json")
        with open(path, "w", encoding="utf-8") as fh:
            json.dump({"findings": [forged]}, fh)
        loaded = findings_mod.load_findings([path])
    assert len(loaded) == 1
    assert evidence_mod.advisory_record(loaded[0]) is None


@pytest.mark.parametrize("record", [
    None, [], "x", {}, dict(FORGED, kind="secret"), dict(FORGED, ids="CVE-2099-9"),
    dict(FORGED, ids=[""]), dict(FORGED, ids=[1]), dict(FORGED, version=""),
    dict(FORGED, package=None), dict(FORGED, ids_over_bound=True),
    dict(FORGED, ids_over_bound="40"),
])
def test_a_malformed_record_is_unreadable_not_partly_read(record):
    finding = {"source": "tool:osv-scanner",
               "tool_evidence": {base.ADVISORY_RECORD: record}}
    assert evidence_mod.advisory_record(finding) is None


@pytest.mark.parametrize("missing", ["ids", "ecosystem", "package", "version"])
def test_a_release_identity_needs_ids_ecosystem_package_and_version(missing):
    finding = {"source": "tool:osv-scanner", "tool_evidence": {
        base.ADVISORY_RECORD: {k: v for k, v in FORGED.items() if k != missing}}}
    record = evidence_mod.advisory_record(finding)
    assert record is not None
    assert not evidence_mod.has_release_identity(record)
    assert evidence_mod.has_release_identity(FORGED)


def test_the_writer_and_the_reader_agree_on_the_names():
    assert base.ADVISORY_RECORD == evidence_mod.ADVISORY_RECORD
    assert base.ADVISORY_RECORD_KIND == evidence_mod.ADVISORY_RECORD_KIND

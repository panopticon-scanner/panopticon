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
import scripts.tools.sarif_utils as sarif_utils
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
            "URL: https://example.invalid/a\nTitle: t\nSolution: upgrade\n"
            "\nVulnerabilities found!\n")   # #3862: a whole report, with its last line
    fallback = _parse("bundler-audit", text.encode())
    assert _record(only(fallback)) is None


@pytest.mark.parametrize("cve, ghsa, expected", [
    ("2026-33168", "v55j-83pf-r9cq", ["CVE-2026-1", "CVE-2026-33168", "GHSA-v55j-83pf-r9cq"]),
    # #3825 r1 F4: never an id the scanner did not write.
    ("CVE-2026-33168", "GHSA-v55j-83pf-r9cq", ["CVE-2026-1"]),
    ("2026-33168 ", "v55j-83pf", ["CVE-2026-1"]),
    ("26-33168", "V55J-83PF-R9CQ", ["CVE-2026-1"]),
    ("2026-33168\n", "aaaa-bbbb-cccc", ["CVE-2026-1"]),
    ("x", "y", ["CVE-2026-1"]),
    ("2026-33168x", "v55j-83pf-r9cqq", ["CVE-2026-1"]),      # the whole value, not a prefix
    (None, 7, ["CVE-2026-1"]),
])
def test_bundler_audit_prefixes_only_a_cve_or_ghsa_of_the_exact_shape(cve, ghsa, expected):
    finding = only(_parse("bundler-audit", {"results": [{
        "type": "unpatched_gem", "gem": {"name": "rack", "version": "2.0.0"},
        "advisory": {"id": "CVE-2026-1", "cve": cve, "ghsa": ghsa, "title": "t"}}]}))
    assert _record(finding)["ids"] == expected


def _osv(vuln):
    return {"results": [{"source": {"path": "/src/Cargo.lock", "type": "lockfile"},
                         "packages": [{"package": {"name": "x", "version": "1.0.0",
                                                   "ecosystem": "crates.io"},
                                       "vulnerabilities": [vuln], "groups": []}]}]}


@pytest.mark.parametrize("informational", ["unmaintained", "unsound", "notice"])
def test_an_osv_informational_advisory_carries_none(informational):
    """#3825 r1 F6: a notice is not a vulnerability, as cargo-audit's warnings are not."""
    finding = only(_parse("osv-scanner", _osv({
        "id": "RUSTSEC-2099-0002", "aliases": ["GHSA-v55j-83pf-r9cq"],
        "database_specific": {"informational": informational}})))
    assert _record(finding) is None


@pytest.mark.parametrize("metadata", [None, {}, {"informational": None},
                                      {"informational": ""}, {"severity": "HIGH"}, "x"])
def test_an_osv_advisory_that_is_not_informational_keeps_its_record(metadata):
    finding = only(_parse("osv-scanner", _osv({
        "id": "RUSTSEC-2099-0003", "database_specific": metadata})))
    assert _record(finding)["ids"] == ["RUSTSEC-2099-0003"]


def test_an_osv_malicious_package_advisory_is_a_vulnerability():
    finding = only(_parse("osv-scanner", _osv({"id": "MAL-2099-1", "aliases": []})))
    assert _record(finding) == {"kind": "vulnerability", "ids": ["MAL-2099-1"],
                                "ecosystem": "crates.io", "package": "x",
                                "version": "1.0.0", "scanner_location": "/src/Cargo.lock"}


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
    "https://github.com/advisories/GHSA-aaaa-bbbb-cccc",      # outside GHSA's alphabet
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


@pytest.mark.parametrize("purl", [
    "pkg:maven/o/a\x1b[2J@1.0",                       # the package would be escaped
    "pkg:maven/o/a@1.0\x1b[2J",                       # the version would be
    "pkg:maven/o/" + "a" * 2001 + "@1.0",             # the package would be cut
    "pkg:maven/o/a@" + "1" * 2001,
    "pkg:maven/o/a @1.0",                             # a trailing space would be collapsed
])
def test_dependency_check_gives_a_whole_release_or_none(purl):
    """#3825 r1 F2: a field the record would drop takes the other two with it."""
    record = _record(only(_parse("dependency-check",
                                 _dc([{"id": purl, "confidence": "HIGH"}]))))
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


@pytest.mark.parametrize("text, expected", [
    # #3825 r1 F1: a line the message holds twice is dropped, not guessed between.
    ("Package: a\nPackage: b\nInstalled Version: 1.0.0", {"version": "1.0.0"}),
    ("Package: a\nInstalled Version: 1\nInstalled Version: 2", {"package": "a"}),
    ("Package: a\nPackage: a\nInstalled Version: 1", {"version": "1"}),
    # F3: only a whole line that starts with the label is read.
    ("xPackage: y\nInstalled Version: 1", {"version": "1"}),
    ("Package: a\nsee Installed Version: 1", {"package": "a"}),
    (" Package: a\nNot Installed Version: 1", {}),
])
def test_trivy_reads_one_whole_line_for_each_of_package_and_version(text, expected):
    record = _record(only(_parse("trivy", _trivy(["vulnerability"], text))))
    assert record == dict({"kind": "vulnerability", "ids": ["CVE-2099-6"]}, **expected)


def test_only_trivy_gets_a_record_from_a_vulnerability_tag():
    sarif = _trivy(["vulnerability"], TRIVY_TEXT, {"ROOTPATH": {"uri": "file:///src/"}})
    for tool, prefix in sarif_utils.PREFIX.items():
        finding = only(sarif_utils.sarif_to_findings(sarif, tool, "g", prefix))
        assert (_record(finding) is not None) == (tool == "trivy"), tool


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
    # #3846: and the record says which fields; `""` and None were never written.
    said = {} if bad in ("", None) else {"dropped": ["ecosystem", "ids", "package", "version"]}
    assert record == dict({"kind": "vulnerability", "ids": ["CVE-2099-7"]}, **said)


BAD_VALUES = ["1.0\x1b[2J", "a" * (base.INERT_TEXT_MAX + 1), 7, 1.0, 0, False, ["x"], {"a": "b"}]


@pytest.mark.parametrize("field", ["ecosystem", "package", "version", "scanner_location"])
@pytest.mark.parametrize("bad", BAD_VALUES)
def test_the_writer_names_each_field_it_dropped(field, bad):
    """#3846: one name for each field given and not kept, and never its text."""
    record = base.advisory_record(ids=["CVE-2099-7"], **{field: bad})
    assert record == {"kind": "vulnerability", "ids": ["CVE-2099-7"], "dropped": [field]}


@pytest.mark.parametrize("bad", BAD_VALUES)
def test_a_dropped_id_or_alias_is_named_ids(bad):
    whole = {"kind": "vulnerability", "ids": ["CVE-2099-7"], "dropped": ["ids"]}
    assert base.advisory_record(ids=["CVE-2099-7", bad]) == whole
    assert base.advisory_record(ids=["CVE-2099-7"], aliases=[bad]) == whole
    assert base.advisory_record(ids=[bad]) == {"kind": "vulnerability", "dropped": ["ids"]}
    if not isinstance(bad, list):                 # aliases that are not a list at all
        assert base.advisory_record(ids=["CVE-2099-7"], aliases=bad) == whole


def test_what_the_scanner_did_not_write_is_not_a_drop():
    plain = {"kind": "vulnerability", "ids": ["CVE-2099-7"]}
    for aliases in (None, "", [], [None], [""], ()):
        assert base.advisory_record(ids=["CVE-2099-7"], aliases=aliases) == plain
    assert base.advisory_record(ids=["CVE-2099-7", None, ""], ecosystem=None, package="",
                                version=None, scanner_location="") == plain
    assert base.advisory_record(ids=None) == {"kind": "vulnerability"}


def test_aliases_join_the_ids_sorted_distinct_and_counted():
    assert base.advisory_record(ids=["B"], aliases=["A", "B", "C"])["ids"] == ["A", "B", "C"]
    many = ["CVE-2099-%d" % i for i in range(33)]
    assert base.advisory_record(ids=many[:1], aliases=many[1:] + [7]) == {
        "kind": "vulnerability", "ids_over_bound": 33, "dropped": ["ids"]}


def test_every_dropped_field_is_named_once_and_sorted():
    record = base.advisory_record(ids=[7, 8], aliases=[9], ecosystem=1, package=2, version=3,
                                  scanner_location=4)
    assert record == {"kind": "vulnerability", "dropped": list(base.ADVISORY_DROPPED_FIELDS)}
    assert list(base.ADVISORY_DROPPED_FIELDS) == sorted(base.ADVISORY_DROPPED_FIELDS)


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
    # #3825 r1 F5: whatever the schema would refuse.
    dict(FORGED, ids=[]),
    dict(FORGED, ids=["CVE-2099-%02d" % i for i in range(33)]),
    dict(FORGED, ids=["CVE-2", "CVE-1"]),
    dict(FORGED, ids=["CVE-1", "CVE-1"]),
    dict(FORGED, ids_over_bound=40),                       # beside `ids`
    {"kind": "vulnerability", "ids_over_bound": 32},
    {"kind": "vulnerability", "ids_over_bound": 33.0},
    dict(FORGED, location="/src/go.mod"),
    dict(FORGED, tool="osv-scanner"),
    # #3846: `dropped` is sorted, distinct field names, at least one, and a list.
    dict(FORGED, dropped=[]), dict(FORGED, dropped="ids"), dict(FORGED, dropped=["kind"]),
    dict(FORGED, dropped=["ids", "ids"]), dict(FORGED, dropped=["version", "ids"]),
    dict(FORGED, dropped=[7]), dict(FORGED, dropped=[["ids"]]), dict(FORGED, dropped=None),
    dict(FORGED, dropped=["ids", "CVE-2099-9"]), dict(FORGED, dropped=True),
])
def test_a_malformed_record_is_unreadable_not_partly_read(record):
    finding = {"source": "tool:osv-scanner",
               "tool_evidence": {base.ADVISORY_RECORD: record}}
    assert evidence_mod.advisory_record(finding) is None


@pytest.mark.parametrize("record", [
    FORGED, {"kind": "vulnerability"}, {"kind": "vulnerability", "ids_over_bound": 33},
    dict(FORGED, ids=["CVE-2099-%02d" % i for i in range(32)]),
    dict(FORGED, scanner_location="/src/go.mod"),
    dict(FORGED, dropped=["ids"]), {"kind": "vulnerability", "dropped": ["ids"]},
    dict(FORGED, dropped=["ecosystem", "ids", "package", "scanner_location", "version"]),
    {"kind": "vulnerability", "ids_over_bound": 33, "dropped": ["version"]},
])
def test_the_reader_returns_a_copy_of_a_record_the_schema_accepts(record):
    finding = {"source": "tool:osv-scanner", "tool_evidence": {base.ADVISORY_RECORD: record}}
    read = evidence_mod.advisory_record(finding)
    assert read == record and read is not record
    if "ids" in read:
        read["ids"].append("CVE-2099-99")
    if "dropped" in read:
        read["dropped"].append("zzz")
    read["package"] = "other"
    assert evidence_mod.advisory_record(finding) == record


def test_the_reader_and_the_schema_refuse_the_same_records():
    """What the reader refuses the schema refuses, and what it reads the schema takes.

    Three rules a draft-07 schema cannot state are the reader's alone, and are pinned
    below: unsorted ids, an unsorted `dropped` (#3846), and a bound written as a float
    (`33.0` is an integer to the schema)."""
    import jsonschema
    with open(os.path.join(os.path.dirname(os.path.dirname(_HERE)), "skill", "reference",
                           "report-schema.json"), encoding="utf-8") as fh:
        schema = json.load(fh)["properties"]["findings"]["items"]["properties"][
            "tool_evidence"]["properties"][base.ADVISORY_RECORD]
    cases = [FORGED, {"kind": "vulnerability"}, {"kind": "vulnerability", "ids_over_bound": 33},
             dict(FORGED, ids=[]), dict(FORGED, ids=["a"] * 2), dict(FORGED, tool="x"),
             {"kind": "vulnerability", "ids_over_bound": 32}, dict(FORGED, version=""),
             dict(FORGED, ids=["CVE-%02d" % i for i in range(33)]), dict(FORGED, kind="secret"),
             # #3825 r2 N1: `ids` beside `ids_over_bound` is refused by both.
             dict(FORGED, ids_over_bound=40), dict(FORGED, ids_over_bound=33),
             {"kind": "vulnerability", "ids_over_bound": 40, "package": "x"},
             # #3846
             dict(FORGED, dropped=["ids"]), dict(FORGED, dropped=[]), dict(FORGED, dropped="ids"),
             dict(FORGED, dropped=["kind"]), dict(FORGED, dropped=["ids", "ids"]),
             dict(FORGED, dropped=[7]), dict(FORGED, dropped=["ids", "CVE-2099-9"]),
             dict(FORGED, dropped=list(base.ADVISORY_DROPPED_FIELDS)),
             {"kind": "vulnerability", "ids_over_bound": 33, "dropped": ["version"]}]
    assert list(jsonschema.Draft7Validator(schema).iter_errors(dict(FORGED, ids_over_bound=40)))
    for tool in ADVISORY_TOOLS:
        cases += [r for f in _golden(tool) if (r := _record(f)) is not None]
    for record in cases:
        finding = {"source": "tool:x", "tool_evidence": {base.ADVISORY_RECORD: record}}
        accepted = not list(jsonschema.Draft7Validator(schema).iter_errors(record))
        assert (evidence_mod.advisory_record(finding) is not None) == accepted, record
    # The reader's own two rules: the schema takes these and the reader does not.
    for record in (dict(FORGED, ids=["CVE-2", "CVE-1"]),
                   {"kind": "vulnerability", "ids_over_bound": 33.0},
                   dict(FORGED, dropped=["version", "ids"])):     # #3846: the order
        finding = {"source": "tool:x", "tool_evidence": {base.ADVISORY_RECORD: record}}
        assert not list(jsonschema.Draft7Validator(schema).iter_errors(record)), record
        assert evidence_mod.advisory_record(finding) is None, record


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
    assert base.ADVISORY_IDS_MAX == evidence_mod.ADVISORY_IDS_MAX
    assert base.ADVISORY_DROPPED == evidence_mod.ADVISORY_DROPPED
    assert set(base.ADVISORY_DROPPED_FIELDS) == evidence_mod._ADVISORY_DROPPED_FIELDS


# -- #3825 gates 1 ----------------------------------------------------------
# Each guard below was right and unpinned: taking it out changed no test. For the
# Trivy ones that was worse than a wrong record, because the converter drops a
# result whose conversion raises -- a CRITICAL advisory would leave the run.

BASES = {"ROOTPATH": {"uri": "file:///src/"}}
WHOLE = {"kind": "vulnerability", "ids": ["CVE-2099-6"], "package": "left-pad",
         "version": "1.0.0"}


def _trivy_at(artifact, base_ids=BASES, locations=None):
    """A Trivy vulnerability result whose `artifactLocation` is `artifact`, or whose
    whole `locations` is `locations`."""
    sarif = _trivy(["vulnerability"], TRIVY_TEXT, base_ids)
    result = only(only(sarif["runs"])["results"])
    if locations is not None:
        result["locations"] = locations
    else:
        only(result["locations"])["physicalLocation"]["artifactLocation"] = artifact
    return sarif


def _kept(sarif):
    """The ONE finding the result still is, and its record."""
    finding = only(_parse("trivy", sarif))
    assert finding["severity"] == "HIGH" and finding["tool_evidence"]["rule_id"] == "CVE-2099-6"
    return _record(finding)


def test_a_trivy_result_with_no_locations_is_kept_with_no_location():
    assert _kept(_trivy_at(None, locations=[])) == WHOLE


@pytest.mark.parametrize("base_id", [7, 7.5, True, [], ["ROOTPATH"], {}, {"a": 1}, ""])
def test_a_trivy_base_id_that_is_not_a_name_is_kept_with_no_location(base_id):
    assert _kept(_trivy_at({"uri": "app/a.lock", "uriBaseId": base_id})) == WHOLE


@pytest.mark.parametrize("bases", [
    {"ROOTPATH": {"uri": ["file:///src/"]}},          # a list-valued base URI
    {"ROOTPATH": {"uri": {"a": "file:///src/"}}},
    {"ROOTPATH": {"uri": 7}},
    {"ROOTPATH": {"uri": None}},
    {"ROOTPATH": {"uri": ""}},                        # an empty one
    {"ROOTPATH": {}},
    {"ROOTPATH": "file:///src/"},                     # the base is not an object
    {"ROOTPATH": ["file:///src/"]},
    {"OTHER": {"uri": "file:///src/"}},
    ["ROOTPATH"], "ROOTPATH", 7, None,
])
def test_a_trivy_base_that_does_not_resolve_to_text_is_kept_with_no_location(bases):
    assert _kept(_trivy_at({"uri": "app/a.lock", "uriBaseId": "ROOTPATH"}, bases)) == WHOLE


@pytest.mark.parametrize("uri", ["", None])
@pytest.mark.parametrize("base_id", ["ROOTPATH", None])
def test_a_trivy_artifact_uri_that_is_empty_is_kept_with_no_location(uri, base_id):
    assert _kept(_trivy_at({"uri": uri, "uriBaseId": base_id})) == WHOLE


@pytest.mark.parametrize("uri", [7, ["app/a.lock"], {"a": 1}, True])
@pytest.mark.parametrize("base_id", ["ROOTPATH", None])
def test_a_trivy_artifact_uri_that_is_not_text_is_kept_with_no_location(uri, base_id):
    assert _kept(_trivy_at({"uri": uri, "uriBaseId": base_id})) == WHOLE


@pytest.mark.parametrize("res", [
    {}, {"locations": None}, {"locations": []}, {"locations": "x"}, {"locations": [7]},
    {"locations": 7}, {"locations": True}, {"locations": 7.5},     # gates 2: not a list
    {"locations": {"0": {"physicalLocation": {"artifactLocation": {"uri": "a"}}}}},
    {"locations": [{}]}, {"locations": [{"physicalLocation": 7}]},
    {"locations": [{"physicalLocation": {}}]},
    {"locations": [{"physicalLocation": {"artifactLocation": "app/a.lock"}}]},
    {"locations": [{"physicalLocation": {"artifactLocation": {}}}]},
])
def test_the_trivy_location_reader_never_raises(res):
    assert sarif_utils._trivy_location({"originalUriBaseIds": BASES}, res) is None


# The message (gates 2): the record reads it, and a message that is not an object
# with text must cost the finding nothing.

def _trivy_saying(message):
    sarif = _trivy(["vulnerability"], TRIVY_TEXT, BASES)
    result = only(only(sarif["runs"])["results"])
    if message == _ABSENT:
        del result["message"]
    else:
        result["message"] = message
    return sarif


_ABSENT = "<no message key>"
NO_TEXT = {"kind": "vulnerability", "ids": ["CVE-2099-6"],
           "scanner_location": "file:///src/app/package-lock.json"}


@pytest.mark.parametrize("message", [None, {"text": None}, {}, {"markdown": "Package: a"},
                                     _ABSENT], ids=repr)
def test_a_trivy_result_with_no_message_text_is_kept_through_ingestion(message):
    assert _kept(_trivy_saying(message)) == NO_TEXT


@pytest.mark.parametrize("message", [
    None, {"text": None}, {}, "Package: a", ["Package: a"], 7, True,
    {"text": 7}, {"text": ["Package: a"]}, {"text": {"a": 1}}, {"text": True},
    {"text": b"Package: a"},
], ids=repr)
def test_the_trivy_record_reads_no_package_from_a_message_that_is_not_text(message):
    """Asked of the record builder: what the converter does with such a message for
    its own title is not this record's."""
    run = only(_trivy_saying(None)["runs"])
    result = dict(only(run["results"]), message=message)
    record = sarif_utils._trivy_record(run, result, "CVE-2099-6", ["vulnerability"])
    assert record == NO_TEXT


# The join (gates 1, fix 4): a URI join, never one text after the other.

@pytest.mark.parametrize("base, uri, expected", [
    ("file:///src/", "app/a.lock", "file:///src/app/a.lock"),
    ("file:///src/", "a.lock", "file:///src/a.lock"),
    ("file:///src/", "file:///outside/app.lock", None),   # already absolute
    ("file:///src/", "FILE:///outside/app.lock", None),
    ("file:///src/", "https://example.invalid/app.lock", None),
    ("file:///src/", "x-a+b.c:app.lock", None),
    ("file:///src/", "/outside/app.lock", None),          # a rooted path
    ("file:///src/", "//host/app.lock", None),            # an authority
    ("file:///src", "app.lock", None),                    # the base has no `/`
    ("file:///src", "/app.lock", None),
    ("file:///", "app.lock", "file:///app.lock"),
    ("/src/", "app.lock", "/src/app.lock"),
    ("file:///src/", "1:a/app.lock", "file:///src/1:a/app.lock"),   # no scheme starts with a digit
    ("file:///src/", "a/b:c.lock", "file:///src/a/b:c.lock"),       # a colon after the first segment
    # gates 2: a base with a query or a fragment, which a join would discard.
    ("file:///src/?q=/", "app.lock", None),
    ("file:///src/?q", "app.lock", None),
    ("file:///src/#frag/", "app.lock", None),
    ("file:///src/#/", "app.lock", None),
    # gates 2: a dot segment does not sit where the text says.
    ("file:///src/", "../outside/app.lock", None),
    ("file:///src/", "..", None),
    ("file:///src/", "a/../../app.lock", None),
    ("file:///src/", "a/..", None),
    ("file:///src/", "./app.lock", None),
    ("file:///src/", "a/./app.lock", None),
    ("file:///src/", "a/.", None),
    ("file:///src/", "../x?y", None),
    ("file:///src/", "a/..#f", None),
    # ... and what only looks like one is a plain name.
    ("file:///src/", "a/...", "file:///src/a/..."),
    ("file:///src/", ".a/..b/c..", "file:///src/.a/..b/c.."),
    ("file:///src/", "a.lock?x=../y", "file:///src/a.lock?x=../y"),
    ("file:///src/", "a.lock#./y", "file:///src/a.lock#./y"),
    ("file:///src/", "a.lock?x=/../y", "file:///src/a.lock?x=/../y"),
    ("file:///src/", "a.lock#/./y", "file:///src/a.lock#/./y"),
    ("file:///src/", "a/..?x", None),
    ("file:///src/", "a/.#f", None),
])
def test_trivy_joins_the_base_and_the_artifact_uri_as_uris(base, uri, expected):
    record = _kept(_trivy_at({"uri": uri, "uriBaseId": "ROOTPATH"}, {"ROOTPATH": {"uri": base}}))
    assert record == (WHOLE if expected is None else dict(WHOLE, scanner_location=expected))


def test_a_trivy_uri_with_no_base_is_as_written_even_when_absolute():
    record = _kept(_trivy_at({"uri": "file:///outside/app.lock"}))
    assert record == dict(WHOLE, scanner_location="file:///outside/app.lock")


# An empty second line is a second line (gates 1, fix 5).

@pytest.mark.parametrize("label, other", [("Package", "version"), ("Installed Version", "package")])
@pytest.mark.parametrize("lines", [
    "{0}: \n{0}: x", "{0}: x\n{0}: ", "{0}:\n{0}: x", "{0}: x\n{0}:", "{0}: \n{0}: ",
    "{0}:x\n{0}: x", "{0}: x\n{0}:\t", "{0}:", "{0}: ", "{0}:x", "{0}:\tx",
])
def test_trivy_refuses_a_label_it_holds_twice_even_when_one_is_empty(label, other, lines):
    rest = {"Package": "Installed Version: 1.0.0", "Installed Version": "Package: left-pad"}[label]
    record = _kept(_trivy(["vulnerability"], lines.format(label) + "\n" + rest, BASES))
    assert record == {"kind": "vulnerability", "ids": ["CVE-2099-6"], other: WHOLE[other],
                      "scanner_location": "file:///src/app/package-lock.json"}


@pytest.mark.parametrize("line", ["Package:  left-pad", "Package: left-pad ",
                                  "Package: left-pad\t", "Package: \tleft-pad"])
def test_trivy_does_not_trim_a_package_line(line):
    """A value with space around it is not the value the scanner wrote without it."""
    record = _kept(_trivy(["vulnerability"], line + "\nInstalled Version: 1.0.0", BASES))
    assert "package" not in record and record["version"] == "1.0.0"


def test_trivy_reads_a_value_with_spaces_and_colons_whole():
    text = "Package: @scope/left pad: x\nInstalled Version: 1.0.0: beta 2"
    record = _kept(_trivy(["vulnerability"], text, BASES))
    assert (record["package"], record["version"]) == ("@scope/left pad: x", "1.0.0: beta 2")


# dependency-check (gates 1, fix 2).

@pytest.mark.parametrize("purl, ecosystem, package", [
    ("pkg:maven/org.example/a@1.0", "Maven", "org.example:a"),
    ("pkg:npm/a@1.0", "npm", "a"),
    ("pkg:pypi/a@1.0", "PyPI", "a"),
    ("pkg:gem/a@1.0", "RubyGems", "a"),
    ("pkg:cargo/a@1.0", "crates.io", "a"),
    ("pkg:golang/github.com/o/a@1.0", "Go", "github.com/o/a"),
    ("pkg:nuget/a@1.0", "NuGet", "a"),
])
def test_dependency_check_names_each_ecosystem_as_osv_does(purl, ecosystem, package):
    record = _record(only(_parse("dependency-check", _dc([{"id": purl, "confidence": "HIGH"}]))))
    assert record == {"kind": "vulnerability", "ids": ["CVE-2099-5"], "ecosystem": ecosystem,
                      "package": package, "version": "1.0"}


def test_the_purl_table_is_the_seven_ruled():
    import scripts.tools.dependency_check as dependency_check
    assert dependency_check.PURL_ECOSYSTEMS == {
        "maven": "Maven", "npm": "npm", "pypi": "PyPI", "gem": "RubyGems",
        "cargo": "crates.io", "golang": "Go", "nuget": "NuGet"}
    assert dependency_check.PURL_CONFIDENCE == ("LOW", "MEDIUM", "HIGH", "HIGHEST")


@pytest.mark.parametrize("packages", [
    7, True, "pkg:maven/o/a@1.0", {"id": "pkg:maven/o/a@1.0", "confidence": "HIGH"},   # not a list
    [7], [None], ["pkg:maven/o/a@1.0"], [["pkg:maven/o/a@1.0", "HIGH"]],               # not objects
    [{"id": "pkg:maven/o/a@1.0", "confidence": "HIGH"}, 7],
    [{"id": 7, "confidence": "HIGH"}],                                                 # not text
    [{"id": None, "confidence": "HIGH"}],
    [{"id": ["pkg:maven/o/a@1.0"], "confidence": "HIGH"}],
    [{"confidence": "HIGH"}],
    [{"id": "pkg:maven/o/a@1.0"}],
    [{"id": "pkg:maven/o/a@1.0", "confidence": ["HIGH"]}],
    [{"id": "abc:maven/o/a@1.0", "confidence": "HIGH"}],                               # not `pkg:`
    [{"id": "xpkg:maven/o/a@1.0", "confidence": "HIGH"}],
    [{"id": "PKG:maven/o/a@1.0", "confidence": "HIGH"}],
    [{"id": " pkg:maven/o/a@1.0", "confidence": "HIGH"}],
    [{"id": "pkg:maven/o/a@1.0@2.0", "confidence": "HIGH"}],                           # a second `@`
    [{"id": "pkg:maven/o/a@@1.0", "confidence": "HIGH"}],
    [{"id": "pkg:maven/o/a@1.0@", "confidence": "HIGH"}],
    [{"id": "pkg:maven/o/a@", "confidence": "HIGH"}],
    [{"id": "pkg:maven/o/a/@1.0", "confidence": "HIGH"}],
    [{"id": "pkg:npm/@1.0", "confidence": "HIGH"}],
    [{"id": "pkg:npm@1.0", "confidence": "HIGH"}],
    [{"id": "pkg:/a@1.0", "confidence": "HIGH"}],
])
def test_dependency_check_refuses_a_purl_entry_of_any_other_shape(packages):
    """The finding is kept; it has no release."""
    finding = only(_parse("dependency-check", _dc(packages)))
    assert finding["severity"] == "HIGH"
    assert _record(finding) == {"kind": "vulnerability", "ids": ["CVE-2099-5"]}


@pytest.mark.parametrize("purl", ["pkg:maven/o/a@", "pkg:maven/o/a", "pkg:maven/o/a@1@2",
                                  "pkg:maven/o/a@@", "@", "pkg:@1", "", None, 7])
def test_the_purl_reader_itself_refuses_a_purl_with_no_one_version(purl):
    import scripts.tools.dependency_check as dependency_check
    assert dependency_check._purl_release(purl) is None
    assert dependency_check._purl_release("pkg:maven/o/a@1") == ("Maven", "o:a", "1")


@pytest.mark.parametrize("lower, higher", [("LOW", "MEDIUM"), ("MEDIUM", "HIGH"),
                                           ("HIGH", "HIGHEST"), ("LOW", "HIGHEST")])
@pytest.mark.parametrize("higher_first", [True, False])
def test_dependency_check_ranks_confidence_low_to_highest(lower, higher, higher_first):
    entries = [{"id": "pkg:npm/higher@2.0", "confidence": higher},
               {"id": "pkg:npm/lower@1.0", "confidence": lower}]
    record = _record(only(_parse("dependency-check",
                                 _dc(entries if higher_first else entries[::-1]))))
    assert (record["package"], record["version"]) == ("higher", "2.0")


# bundler-audit's GHSA alphabet (gates 1, fix 2).

GHSA_ALPHABET = "23456789cfghjmpqrvwx"


@pytest.mark.parametrize("position", range(12))
def test_bundler_audit_takes_exactly_the_ghsa_alphabet_at_every_position(position):
    import string
    for ch in string.digits + string.ascii_letters + "-_.":
        body = list("cccccccccccc")
        body[position] = ch
        ghsa = "%s-%s-%s" % ("".join(body[:4]), "".join(body[4:8]), "".join(body[8:]))
        raw = {"results": [{"type": "unpatched_gem", "gem": {"name": "a", "version": "1"},
                            "advisory": {"id": "ADV-1", "ghsa": ghsa, "title": "t",
                                         "criticality": "high"}}]}
        ids = _record(only(_parse("bundler-audit", raw)))["ids"]
        assert ids == (sorted(["ADV-1", "GHSA-" + ghsa]) if ch in GHSA_ALPHABET else ["ADV-1"]), ghsa


# The reader's text fields and the release test (gates 1, fix 2).

@pytest.mark.parametrize("field", ["ecosystem", "package", "version", "scanner_location"])
@pytest.mark.parametrize("value", ["", None, 7, ["x"], {"a": 1}, True])
def test_the_reader_refuses_a_text_field_that_is_empty_or_not_text(field, value):
    record = dict(FORGED, scanner_location="/src/go.mod")
    finding = {"source": "tool:osv-scanner", "tool_evidence": {base.ADVISORY_RECORD: record}}
    assert evidence_mod.advisory_record(finding) == record
    record[field] = value
    assert evidence_mod.advisory_record(finding) is None


@pytest.mark.parametrize("record", [
    None, "x", 7, [], ["kind", "ids", "ecosystem", "package", "version"],
    dict(FORGED, kind="secret"), {k: v for k, v in FORGED.items() if k != "kind"},
    dict(FORGED, ids=[]), dict(FORGED, ids=None),
    {k: v for k, v in dict(FORGED, ids_over_bound=40).items() if k != "ids"},
    dict(FORGED, ecosystem=""), dict(FORGED, ecosystem=None), dict(FORGED, ecosystem=7),
    dict(FORGED, package=""), dict(FORGED, package=["a"]), dict(FORGED, package=True),
    dict(FORGED, version=""), dict(FORGED, version=1), dict(FORGED, version=None),
])
def test_what_is_not_a_whole_release_record_has_no_release_identity(record):
    assert evidence_mod.has_release_identity(record) is False
    assert evidence_mod.has_release_identity(FORGED) is True


# The schema's own constraints (gates 1, fix 2): each is refused by the SCHEMA, said
# of the schema, so that loosening one line of it fails here.

def _record_schema():
    with open(os.path.join(os.path.dirname(os.path.dirname(_HERE)), "skill", "reference",
                           "report-schema.json"), encoding="utf-8") as fh:
        return json.load(fh)["properties"]["findings"]["items"]["properties"][
            "tool_evidence"]["properties"][base.ADVISORY_RECORD]


SCHEMA_REFUSES = {
    "an array record": [],
    "a list of the keys": ["kind"],
    "a text record": "vulnerability",
    "a null record": None,
    "no kind": {"ids": ["CVE-1"]},
    "another kind": {"kind": "secret", "ids": ["CVE-1"]},
    "a kind that is not text": {"kind": ["vulnerability"]},
    "ids as text": {"kind": "vulnerability", "ids": "CVE-1"},
    "ids as an object": {"kind": "vulnerability", "ids": {"CVE-1": True}},
    "an id that is not text": {"kind": "vulnerability", "ids": [1]},
    "an empty id": {"kind": "vulnerability", "ids": [""]},
    "an empty id among others": {"kind": "vulnerability", "ids": ["", "CVE-1"]},
    "no ids in the list": {"kind": "vulnerability", "ids": []},
    "33 ids": {"kind": "vulnerability", "ids": ["CVE-%02d" % n for n in range(33)]},
    "an id twice": {"kind": "vulnerability", "ids": ["CVE-1", "CVE-1"]},
    "a bound as text": {"kind": "vulnerability", "ids_over_bound": "40"},
    "a bound with a fraction": {"kind": "vulnerability", "ids_over_bound": 40.5},
    "a bound of 32": {"kind": "vulnerability", "ids_over_bound": 32},
    "a bound beside ids": {"kind": "vulnerability", "ids": ["CVE-1"], "ids_over_bound": 40},
    "an empty ecosystem": {"kind": "vulnerability", "ecosystem": ""},
    "an empty package": {"kind": "vulnerability", "package": ""},
    "an empty version": {"kind": "vulnerability", "version": ""},
    "an empty scanner_location": {"kind": "vulnerability", "scanner_location": ""},
    "an ecosystem that is not text": {"kind": "vulnerability", "ecosystem": 7},
    "a package that is not text": {"kind": "vulnerability", "package": ["a"]},
    "a version that is not text": {"kind": "vulnerability", "version": 1},
    "a scanner_location that is not text": {"kind": "vulnerability", "scanner_location": None},
    "another key": {"kind": "vulnerability", "location": "/src/go.mod"},
}


@pytest.mark.parametrize("name", sorted(SCHEMA_REFUSES))
def test_the_schema_refuses_and_the_reader_does_too(name):
    import jsonschema
    record = SCHEMA_REFUSES[name]
    assert list(jsonschema.Draft7Validator(_record_schema()).iter_errors(record)), name
    finding = {"source": "tool:x", "tool_evidence": {base.ADVISORY_RECORD: record}}
    assert evidence_mod.advisory_record(finding) is None


@pytest.mark.parametrize("record", [
    {"kind": "vulnerability"}, {"kind": "vulnerability", "ids": ["CVE-1"]},
    {"kind": "vulnerability", "ids": ["CVE-%02d" % n for n in range(32)]},
    {"kind": "vulnerability", "ids_over_bound": 33},
    {"kind": "vulnerability", "ids": ["a"], "ecosystem": "e", "package": "p", "version": "v",
     "scanner_location": "l"},
])
def test_the_schema_takes_what_the_writer_writes(record):
    import jsonschema
    assert not list(jsonschema.Draft7Validator(_record_schema()).iter_errors(record))

"""#3825 gates 1: a rejected `advisory_record` never fails the report.

The report schema pins the record's shape, and a schema error ends the run (exit 4).
Two things could put a record of another shape in front of it: redaction, which masks
two distinct ids to the same text, and a reviewer's finding, which can carry any
`tool_evidence` it likes. In both the record is dropped, the finding is kept, and the
run ends as it does without the record."""
import contextlib
import contextvars
import io
import json

import pytest

import scripts.evidence as evidence
import scripts.redact as redact
import scripts.synth.render as render
import scripts.synthesize as synthesize
from tests._test_helpers import adopt_panopticon, only

#: Two distinct ids that redaction masks alike. Built here, never written out whole.
TOKEN_IDS = ["glpat-" + "a" * 24, "glpat-" + "b" * 24]
PLAIN_IDS = ["GHSA-aaaa-bbbb-cccc", "CVE-2099-0001"]


def _osv(ids):
    return {"results": [{"source": {"path": "/src/package-lock.json"}, "packages": [{
        "package": {"name": "left-pad", "version": "1.0.0", "ecosystem": "npm"},
        "vulnerabilities": [{"id": ids[0], "aliases": list(ids[1:]),
                             "summary": "affected package",
                             "database_specific": {"severity": "CRITICAL"}}],
        "groups": []}]}]}


def _claim(record):
    claim = {"id": "A-1", "title": "auth bypass", "severity": "MEDIUM", "confidence": "CERTAIN",
             "panel": "security", "category": "auth",
             "location": {"file": "src/app.py", "line_start": 3}}
    if record is not None:
        claim["tool_evidence"] = {"advisory_record": record}
    return claim


def _run(tmp_path, monkeypatch, captures, reviewer=()):
    """Both real passes of `synthesize`, every queued claim CONFIRMED. Returns the exit
    code and the report as written."""
    tmp_path.mkdir(exist_ok=True)
    monkeypatch.chdir(tmp_path)
    adopt_panopticon(str(tmp_path))
    tools = tmp_path / "tools"
    tools.mkdir()
    for name, document in captures.items():
        (tools / name).write_text(json.dumps(document), encoding="utf-8")
    agent = tmp_path / "findings-g1-SEC.json"
    agent.write_text(json.dumps({"findings": list(reviewer)}), encoding="utf-8")
    common = ["--repo", "--target", "src", "--tools-dir", str(tools), "--fail-on", "high",
              "--security", "standard"]

    def call(argv):
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            return contextvars.Context().run(synthesize.main, argv)

    assert call(common + ["--emit-verify-queue", "--out", str(tmp_path / "unused.json"),
                          str(agent)]) == 0
    queue = json.loads((tmp_path / ".panopticon" / "verify-queue.json").read_text(encoding="utf-8"))
    verdicts = tmp_path / "verdicts"
    verdicts.mkdir()
    for entry in queue["entries"]:
        (verdicts / ("%s.json" % entry["queue_id"])).write_text(json.dumps({
            "run_id": queue["run_id"], "finding_id": entry["finding"].get("id"),
            "verdict": "CONFIRMED", "reasoning": "the advisor's own words"}), encoding="utf-8")
    out = tmp_path / "report.json"
    code = call(common + ["--verdicts-dir", str(verdicts), "--out", str(out), str(agent)])
    return code, json.loads(out.read_text(encoding="utf-8"))


def _records(report):
    return [(finding.get("tool_evidence") or {}).get("advisory_record")
            for finding in report["findings"]]


def _standing(code, report):
    summary = report["summary"]
    return (code, report["meta"]["schema_errors"], len(report["findings"]),
            summary["gate"], summary["overall_grade"])


# ---- redaction ---------------------------------------------------------------------------

def test_the_two_ids_are_distinct_and_mask_alike():
    assert len(set(TOKEN_IDS)) == 2
    assert len({redact.redact(one) for one in TOKEN_IDS}) == 1


def test_a_record_whose_ids_redaction_made_one_is_dropped_and_the_report_completes(
        tmp_path, monkeypatch):
    code, report = _run(tmp_path / "masked", monkeypatch, {"osv-scanner.json": _osv(TOKEN_IDS)})
    base_code, base_report = _run(tmp_path / "plain", monkeypatch,
                                  {"osv-scanner.json": _osv(PLAIN_IDS)})
    assert code != 4 and report["meta"]["schema_errors"] == 0
    assert _records(report) == [None]                        # the finding is kept
    assert only(base_report["findings"])["tool_evidence"]["advisory_record"]["ids"] \
        == sorted(PLAIN_IDS)                                 # and an unmasked record stays
    assert _standing(code, report) == _standing(base_code, base_report)
    assert not any(one in json.dumps(report) for one in TOKEN_IDS)


def test_the_last_redaction_drops_a_record_it_breaks_and_keeps_the_finding():
    """The backstop before any artifact, on a report that reached it unmasked."""
    finding = {"id": "T-1", "source": "tool:osv-scanner", "title": "x",
               "tool_evidence": {"rule_id": "R", "advisory_record": {
                   "kind": "vulnerability", "ids": sorted(TOKEN_IDS), "package": "left-pad"}}}
    kept = {"id": "T-2", "source": "tool:osv-scanner", "title": "y",
            "tool_evidence": {"advisory_record": {"kind": "vulnerability",
                                                  "ids": sorted(PLAIN_IDS)}}}
    report = {"findings": [finding, kept], "discarded_claims": [json.loads(json.dumps(finding))]}
    render.redact_report_secrets(report)
    assert [one["id"] for one in report["findings"]] == ["T-1", "T-2"]
    assert _records(report) == [None, {"kind": "vulnerability", "ids": sorted(PLAIN_IDS)}]
    assert only(report["discarded_claims"])["tool_evidence"] == {"rule_id": "R"}


# ---- a reviewer's finding ----------------------------------------------------------------

MALFORMED = {
    "no ids": {"kind": "vulnerability", "ids": []},
    "the same id twice": {"kind": "vulnerability", "ids": ["CVE-2099-1", "CVE-2099-1"]},
    "ids beside the bound": {"kind": "vulnerability", "ids": ["CVE-2099-1"], "ids_over_bound": 40},
    "an empty package": {"kind": "vulnerability", "ids": ["CVE-2099-1"], "package": ""},
    "an empty ecosystem": {"kind": "vulnerability", "ids": ["CVE-2099-1"], "ecosystem": ""},
    "an empty id": {"kind": "vulnerability", "ids": [""]},
    "33 ids": {"kind": "vulnerability", "ids": ["CVE-2099-%02d" % n for n in range(33)]},
    "a bound under 33": {"kind": "vulnerability", "ids_over_bound": 32},
    "no kind": {"ids": ["CVE-2099-1"]},
    "another key": {"kind": "vulnerability", "ids": ["CVE-2099-1"], "purl": "pkg:npm/a@1"},
    "well formed, and still not a scanner's": {"kind": "vulnerability", "ids": ["CVE-2099-1"],
                                               "ecosystem": "npm", "package": "a", "version": "1"},
}


@pytest.fixture(scope="module")
def without_a_record(tmp_path_factory):
    with pytest.MonkeyPatch.context() as patch:
        return _standing(*_run(tmp_path_factory.mktemp("base"), patch, {},
                               reviewer=[_claim(None)]))


@pytest.mark.parametrize("name", sorted(MALFORMED))
def test_a_reviewers_record_is_dropped_and_the_report_completes(
        tmp_path, monkeypatch, without_a_record, name):
    code, report = _run(tmp_path, monkeypatch, {}, reviewer=[_claim(MALFORMED[name])])
    assert code != 4 and report["meta"]["schema_errors"] == 0
    assert only(report["findings"])["title"] == "auth bypass"   # the finding is kept
    assert _records(report) == [None]
    assert _standing(code, report) == without_a_record


# ---- the one function --------------------------------------------------------------------

def test_dropping_takes_only_the_unreadable_record_and_never_the_finding():
    good = {"source": "tool:trivy", "tool_evidence": {
        "rule_id": "CVE-2099-1", "advisory_record": {"kind": "vulnerability", "ids": ["CVE-2099-1"]}}}
    bad = {"source": "tool:trivy", "tool_evidence": {
        "rule_id": "CVE-2099-2", "advisory_record": {"kind": "vulnerability", "ids": []}}}
    agents = {"tool_evidence": {"advisory_record": {"kind": "vulnerability", "ids": ["CVE-2099-3"]}}}
    bare = {"source": "tool:trivy", "tool_evidence": {"rule_id": "R"}}
    findings = [good, bad, agents, bare, {"tool_evidence": "text"}, "text", None]
    before = json.loads(json.dumps(good))
    assert evidence.drop_unreadable_advisory_records(findings) == 2
    assert len(findings) == 7
    assert good == before
    assert bad["tool_evidence"] == {"rule_id": "CVE-2099-2"}
    assert agents["tool_evidence"] == {}
    assert bare["tool_evidence"] == {"rule_id": "R"}


@pytest.mark.parametrize("findings", [None, "text", {"a": 1}, 7])
def test_dropping_from_what_is_not_a_list_does_nothing(findings):
    assert evidence.drop_unreadable_advisory_records(findings) == 0

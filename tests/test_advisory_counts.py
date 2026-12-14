"""#3748 (#3773 PR C): the headline counts advisories, not rows.

One advisory reported by two scanners against a sub-package and the root was three
CRITICAL rows and a count of three. The rows stay, each with its own verdict;
`summary.stats` counts the advisory once, at the highest severity among its active
rows. Which rows are one advisory is `advisory_groups`' to say (the `advisory`
label), and what it would not join is counted by itself and disclosed. Fixtures only.
"""

import json
import os
import random
import re

import pytest

import scripts.advisory_groups as groups
import scripts.html_report as html_report
import scripts.redact as redact
import scripts.synth.grading as grading_mod
import scripts.synth.render as render_mod
from tests.test_advisory_groups import _f
from tests.test_advisory_queue import _report, _statuses

LABEL = re.compile(r"\A[0-9a-f]{16}\Z")
ZERO = {"over_bound_groups": 0, "over_bound_records": 0, "counted_records": 0,
        "masked_records": 0}


def _three_rows(severities=("CRITICAL", "CRITICAL", "CRITICAL")):
    """The #3748 case: one advisory, two scanners, a sub-package and the root."""
    return [
        _f("osv-scanner", ["CVE-2099-1", "RUSTSEC-2099-0001"], "crates.io", "sub", "1.0.0",
           "Cargo.lock", severity=severities[0]),
        _f("cargo-audit", ["RUSTSEC-2099-0001"], "crates.io", "sub", "1.0.1",
           "sub/Cargo.lock", severity=severities[1]),
        _f("cargo-audit", ["RUSTSEC-2099-0001"], "crates.io", "root", "2.0.0",
           "Cargo.lock", severity=severities[2])]


def _other(severity="HIGH", ids=("GHSA-9999-9999-9999",)):
    return _f("osv-scanner", list(ids), "crates.io", "other", "3.0.0", "Cargo.lock",
              severity=severity)


def _claim(fid="SEC-001", severity="HIGH", line=40):
    return {"id": fid, "title": "auth bypass", "severity": severity, "confidence": "HIGH",
            "panel": "security", "category": "auth",
            "location": {"file": "app.py", "line_start": line}}


def _stats(report):
    return {level: count for level, count in report["summary"]["stats"].items() if count}


def _labels(report):
    rows = list(report["findings"]) + list(report.get("discarded_claims") or [])
    return {row["id"]: row.get("advisory") for row in rows}


def _reconciles(report):
    summary = report["summary"]
    counts, advisories = summary["counts"], summary["counts"]["advisories"]
    assert counts["active"] == len(report["findings"])
    assert sum(summary["stats"].values()) == (
        counts["active"] - advisories["rows"] + advisories["counted"])
    assert sum(summary["stats"].values()) <= counts["active"]
    labels = [row["advisory"] for row in report["findings"] if "advisory" in row]
    assert (advisories["counted"], advisories["rows"]) == (len(set(labels)), len(labels))


def test_one_advisory_in_three_critical_rows_is_counted_once():
    report = _report(_three_rows() + [_other()], {})
    assert _stats(report) == {"critical": 1, "high": 1}
    assert len(report["findings"]) == 4
    assert report["summary"]["counts"] == {
        "active": 4, "discarded": 0, "total": 4,
        "advisories": {"counted": 2, "rows": 4, **ZERO}}
    labels = _labels(report)
    three = [labels[row["id"]] for row in _three_rows()]
    assert len(set(three)) == 1 and LABEL.match(three[0])
    assert labels[_other()["id"]] not in (None, three[0])
    _reconciles(report)


def test_the_rows_keep_their_own_verdicts():
    """Counting once never lets one answer cover another release: three releases are
    three advisor slots, and rejecting one leaves two rows and one advisory."""
    rows = _three_rows()
    queue = json.loads(json.dumps(_queue_ids(rows)))
    assert len(set(queue.values())) == 3
    first = rows[0]["id"]
    report = _report(rows, {queue[first]: {"finding_id": first, "verdict": "REJECTED",
                                           "reasoning": "not reachable"}})
    statuses = _statuses(report)
    assert statuses[first] == "rejected"
    assert sorted(statuses[row["id"]] for row in rows[1:]) == ["tool_reported"] * 2
    assert _stats(report) == {"critical": 1}
    assert report["summary"]["counts"]["advisories"] == {"counted": 1, "rows": 2, **ZERO}
    # A rejected row keeps its label, among the discarded claims.
    assert len(set(_labels(report).values())) == 1
    _reconciles(report)


def _queue_ids(rows):
    import copy

    import scripts.evidence as evidence
    import scripts.synth.corroborate as corroborate
    prepared, _integration = corroborate.prepare_for_queue(copy.deepcopy(rows))
    entries, _cut = evidence.build_verify_queue(prepared)
    return {one: entry["queue_id"] for entry in entries
            for one in entry.get("covers") or [entry["finding"]["id"]]}


def test_an_advisory_counts_at_its_highest_active_severity():
    rows = _three_rows(("LOW", "CRITICAL", "MEDIUM"))
    assert _stats(_report(rows, {})) == {"critical": 1}
    # Reject the CRITICAL row: the advisory is the next highest of what is left.
    critical = rows[1]["id"]
    queue = _queue_ids(rows)
    report = _report(rows, {queue[critical]: {"finding_id": critical, "verdict": "REJECTED",
                                              "reasoning": "not reachable"}})
    assert _stats(report) == {"medium": 1}
    # Every row rejected: nothing is counted.
    report = _report(rows, {queue[row["id"]]: {"finding_id": row["id"], "verdict": "REJECTED",
                                               "reasoning": "no"} for row in rows})
    assert _stats(report) == {} and report["summary"]["counts"]["active"] == 0
    assert report["summary"]["counts"]["advisories"] == {"counted": 0, "rows": 0, **ZERO}


def test_ids_that_overlap_through_a_third_record_are_one_advisory():
    rows = [_f("osv-scanner", ["A-1", "B-1"], package="a", severity="HIGH"),
            _f("npm-audit", ["B-1", "C-1"], package="b", severity="MEDIUM"),
            _f("cargo-audit", ["C-1"], package="c", severity="CRITICAL")]
    report = _report(rows, {})
    assert _stats(report) == {"critical": 1}
    assert len(set(_labels(report).values())) == 1
    # Without the record in the middle they are two.
    report = _report([rows[0], rows[2]], {})
    assert _stats(report) == {"critical": 1, "high": 1}
    assert len(set(_labels(report).values())) == 2


def test_first_party_and_outside_rows_count_with_the_rest():
    """The pools keep advisor answers apart. They are not what the advisory is."""
    marked = _f("osv-scanner", ["CVE-1"], package="own", marked=True, severity="HIGH")
    outside = _f("osv-scanner", ["CVE-1"], package="left-pad", file="other-lock.json",
                 severity="CRITICAL")
    outside["tool_evidence"]["uri_base"] = "outside"
    inside = _f("npm-audit", ["CVE-1"], package="left-pad", severity="MEDIUM")
    report = _report([marked, outside, inside], {})
    assert len(report["findings"]) == 3
    assert len(set(_labels(report).values())) == 1
    assert _stats(report) == {"critical": 1}
    assert len({groups.group_of(dict(row, **{groups.GROUP_FIELD: ""})) for row in
                (marked, outside, inside)}) == 3


def test_a_run_with_no_advisory_reads_as_before():
    rows = [_claim("SEC-001", "HIGH", 10), _claim("SEC-002", "HIGH", 80),
            _claim("SEC-003", "LOW", 150)]
    report = _report(rows, {})
    assert _stats(report) == {"high": 2, "low": 1}
    assert report["summary"]["counts"]["advisories"] == {"counted": 0, "rows": 0, **ZERO}
    assert sum(report["summary"]["stats"].values()) == report["summary"]["counts"]["active"] == 3
    assert all("advisory" not in row for row in report["findings"])
    # A scanner finding with no record is a row like any other.
    semgrep = {"id": "SG-001", "source": "tool:semgrep", "title": "eval", "severity": "MEDIUM",
               "confidence": "CERTAIN", "panel": "security", "category": "injection",
               "location": {"file": "a.py", "line_start": 3},
               "tool_evidence": {"rule_id": "py.eval"}}
    report = _report(rows + [semgrep], {})
    assert _stats(report) == {"high": 2, "medium": 1, "low": 1}
    assert _labels(report)["SG-001"] is None


def test_one_advisory_in_one_row_is_counted_once_and_labelled():
    report = _report([_other("CRITICAL")], {})
    assert _stats(report) == {"critical": 1}
    assert report["summary"]["counts"]["advisories"] == {"counted": 1, "rows": 1, **ZERO}
    assert LABEL.match(report["findings"][0]["advisory"])


# ---- what the grouping will not join is counted by itself, and disclosed ----

def test_a_set_over_the_id_bound_is_counted_row_by_row():
    over = groups.IDS_MAX + 1
    chain = [_f("osv-scanner", ["ID-%03d" % index, "ID-%03d" % (index + 1)],
                package="p%03d" % index, severity="CRITICAL") for index in range(over)]
    report = _report(chain, {})
    assert len(report["findings"]) == over
    assert _stats(report) == {"critical": over}
    assert set(_labels(report).values()) == {None}
    assert report["summary"]["counts"]["advisories"] == {
        "counted": 0, "rows": 0, **dict(ZERO, over_bound_groups=1, over_bound_records=over)}
    _reconciles(report)
    # One record fewer is within the bound: one advisory.
    report = _report(chain[:-2], {})
    assert _stats(report) == {"critical": 1}
    assert report["summary"]["counts"]["advisories"] == {
        "counted": 1, "rows": over - 2, **ZERO}


def test_a_record_whose_scanner_counted_too_many_ids_is_counted_by_itself():
    def counted(package):
        finding = _f("osv-scanner", [], package=package, severity="HIGH")
        finding["tool_evidence"]["advisory_record"]["ids_over_bound"] = groups.IDS_MAX + 8
        return finding
    report = _report([counted("a"), counted("b")], {})
    assert _stats(report) == {"high": 2}
    assert set(_labels(report).values()) == {None}
    assert report["summary"]["counts"]["advisories"] == {
        "counted": 0, "rows": 0, **dict(ZERO, counted_records=2)}


def test_a_record_with_no_ids_is_counted_by_itself():
    rows = [_f("dependency-check", [], package="a", rule="R-1", severity="HIGH"),
            _f("dependency-check", [], package="b", rule="R-1", severity="HIGH")]
    report = _report(rows, {})
    assert _stats(report) == {"high": 2}
    assert set(_labels(report).values()) == {None}


def test_a_masked_row_gets_no_label_and_is_counted_by_itself():
    token_a, token_b = "ghp_" + "A" * 24, "ghp_" + "B" * 24
    rows = [_f("osv-scanner", ["CVE-1"], version="1.0+" + token_a, severity="CRITICAL"),
            _f("osv-scanner", ["CVE-1"], version="1.0+" + token_b, severity="CRITICAL"),
            _f("npm-audit", ["CVE-1"], version="2.0.0", file="b/package-lock.json",
               severity="CRITICAL"),
            _f("trivy", ["CVE-1"], ecosystem=None, version="2.0.1", file="c/package-lock.json",
               severity="HIGH")]
    # Synthesis redacts every finding before it groups any.
    report = _report(redact.redact_tree(rows), {})
    assert "ghp_" not in json.dumps(report)
    labels = _labels(report)
    masked = [row["id"] for row in report["findings"]
              if "[REDACTED" in json.dumps(row["tool_evidence"])]
    assert len(masked) == 2 and all(labels[one] is None for one in masked)
    clear = [labels[one] for one in labels if one not in masked]
    assert len(clear) == 2 and len(set(clear)) == 1 and LABEL.match(clear[0])
    # The two masked rows, and the one advisory of the other two.
    assert _stats(report) == {"critical": 3}
    assert report["summary"]["counts"]["advisories"] == {
        "counted": 1, "rows": 2, **dict(ZERO, masked_records=2)}
    _reconciles(report)


# ---- the label ----

def test_the_label_is_a_digest_and_never_the_ids():
    rows = _three_rows()
    report = _report(rows, {})
    label = report["findings"][0]["advisory"]
    assert LABEL.match(label)
    for text in ("CVE", "RUSTSEC", "2099", "sub", "root", "crates"):
        assert text not in label
    # It is of the ids alone: other packages, versions and scanners, the same label.
    again = _report([_f("npm-audit", ["CVE-2099-1"], package="zzz", version="9"),
                     _f("trivy", ["RUSTSEC-2099-0001", "CVE-2099-1"], ecosystem=None)], {})
    assert {row["advisory"] for row in again["findings"]} == {label}
    # And of all of them: one more id is another label.
    more = _report(rows + [_f("trivy", ["RUSTSEC-2099-0001", "GHSA-1"], ecosystem=None,
                              file="z.lock")], {})
    assert {row["advisory"] for row in more["findings"]} != {label}
    assert len({row["advisory"] for row in more["findings"]}) == 1


def test_only_the_groupings_own_stamp_is_published():
    """A value that arrives under the public name, or under the private stamp, on a
    finding that carries no record is not a label and is counted with nothing."""
    forged = "0123456789abcdef"
    agent = dict(_claim("SEC-001", "CRITICAL", 10), advisory=forged)
    stamped = dict(_claim("SEC-002", "CRITICAL", 80), **{groups.LABEL_FIELD: forged})
    semgrep = {"id": "SG-001", "source": "tool:semgrep", "title": "eval", "severity": "CRITICAL",
               "confidence": "CERTAIN", "panel": "security", "category": "injection",
               "location": {"file": "a.py", "line_start": 3},
               "tool_evidence": {"rule_id": "py.eval"}, "advisory": forged,
               groups.LABEL_FIELD: forged}
    real = dict(_other("CRITICAL"), advisory=forged, **{groups.LABEL_FIELD: forged})
    report = _report([agent, stamped, semgrep, real], {})
    labels = _labels(report)
    assert [labels[one] for one in ("SEC-001", "SEC-002", "SG-001")] == [None, None, None]
    assert labels[real["id"]] not in (None, forged)
    assert sum(report["summary"]["stats"].values()) == 4 == len(report["findings"])
    assert all(groups.LABEL_FIELD not in row for row in report["findings"])
    assert groups.advisory_of(agent) is None and groups.advisory_of(semgrep) is None


def test_assign_stamps_and_clears_the_label():
    a, b = _other("HIGH"), _claim()
    b[groups.LABEL_FIELD] = "stale"
    plan = groups.assign([a, b])
    assert LABEL.match(a[groups.LABEL_FIELD]) and groups.LABEL_FIELD not in b
    assert groups.advisory_of(a) == a[groups.LABEL_FIELD] == plan.labels[id(a)]
    # A finding that was never stamped names no advisory.
    assert groups.advisory_of(_other("HIGH")) is None
    assert plan.unjoined() == ZERO


def test_the_label_stamp_is_not_part_of_a_masked_findings_group():
    token = "ghp_" + "A" * 24
    one = _f("osv-scanner", ["CVE-1"], version="1.0+" + token)
    two = dict(one, **{groups.LABEL_FIELD: "0123456789abcdef"})
    assert groups.group_of(one) == groups.group_of(two)


# ---- order, and the bound on the count ----

def test_no_count_depends_on_input_order():
    rows = (_three_rows(("LOW", "CRITICAL", "MEDIUM")) + [_other("HIGH"), _other("LOW", ("X-1",)),
            _claim("SEC-001", "HIGH", 10), _claim("SEC-002", "MEDIUM", 90)])
    expected = None
    for seed in range(12):
        shuffled = list(rows)
        random.Random(seed).shuffle(shuffled)
        report = _report(shuffled, {})
        seen = (report["summary"]["stats"], report["summary"]["counts"],
                sorted(_labels(report).items()))
        expected = expected or seen
        assert seen == expected
        _reconciles(report)


def test_the_count_is_never_above_the_rows():
    randomly = random.Random(3748)
    severities = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
    for _round in range(25):
        rows = []
        for index in range(randomly.randint(1, 14)):
            ids = randomly.sample(["I-%d" % one for one in range(6)], randomly.randint(0, 3))
            rows.append(_f(randomly.choice(["osv-scanner", "npm-audit"]), ids,
                           package="p%d" % randomly.randint(0, 3),
                           version="%d.0.0" % randomly.randint(1, 2),
                           file="lock-%d.json" % index, severity=randomly.choice(severities)))
        report = _report(rows, {})
        _reconciles(report)
        by_row = grading_mod.severity_stats([dict(row, tool_evidence={}) for row in rows])
        assert sum(report["summary"]["stats"].values()) <= sum(by_row.values())


def test_severity_stats_counts_plain_findings_as_before():
    assert grading_mod.severity_stats(
        [{"severity": "HIGH"}, {"severity": "HIGH"}, {"severity": "LOW"}, {"severity": "odd"}]
    ) == {"critical": 0, "high": 2, "medium": 0, "low": 1, "info": 0}


# ---- what else still reads rows ----

def test_the_gate_and_evidence_counts_read_rows_and_health_weighs_the_advisory_once():
    rows = _three_rows()
    queue = _queue_ids(rows)
    answers = {queue[row["id"]]: {"finding_id": row["id"], "verdict": "CONFIRMED",
                                  "reasoning": "reachable"} for row in rows}
    report = _report(rows, answers)
    summary = report["summary"]
    assert summary["gate"] == "FAIL" and _stats(report) == {"critical": 1}
    assert summary["evidence_stats"]["tool_confirmed"] == 3
    assert summary["gate_severities"]["contributing"] == ["CRITICAL"]
    # #3839 (owner ruling, option 3): one advisory, at its highest active severity, plus
    # 10% of it for each extra distinct location. These three rows are three releases
    # (a sub-package at two versions, and the root), so 875 + 2 x 87.5.
    assert summary["health"]["weighted_defect"] == 1050

def _confirmed_report(rows):
    """Every advisor slot answered CONFIRMED, echoing the finding it asks about and the
    findings it covers: the rows of one release share one slot (#3773)."""
    import copy

    import scripts.evidence as evidence
    import scripts.synth.corroborate as corroborate
    prepared, _integration = corroborate.prepare_for_queue(copy.deepcopy(rows))
    entries, _cut = evidence.build_verify_queue(prepared)
    answers = {}
    for entry in entries:
        answers[entry["queue_id"]] = dict(
            {"finding_id": entry.get("asks") or entry["finding"]["id"], "verdict": "CONFIRMED",
             "reasoning": "reachable"},
            **({"covers": list(entry["covers"])} if "covers" in entry else {}))
    return _report(rows, answers)


def _health(report):
    return report["summary"]["health"]["weighted_defect"]


def _weighed(rows):
    """`weighted_defect` over rows as the report groups them (`advisory_groups.assign`)."""
    import scripts.advisory_groups as advisory_groups
    from scripts.synth import grading
    advisory_groups.assign(rows)
    return grading.weighted_defect(rows)


def _critical(tool, path="Cargo.lock", package="sub", version="1.0.0"):
    return _f(tool, ["RUSTSEC-2099-0001"], "crates.io", package, version, path,
              severity="CRITICAL")


def test_one_advisory_at_one_location_weighs_once_whoever_reports_it():
    # #3839: three rows, two scanners, one release at one file: one location, 875.
    rows = [_critical("osv-scanner"), _critical("cargo-audit"), _critical("osv-scanner")]
    assert _weighed(rows) == 875


def test_each_extra_location_adds_a_tenth_of_its_weight():
    # Three distinct locations: 875 + 2 x 87.5. Another file is another location, and so
    # is another release at one file.
    rows = [_critical("osv-scanner"), _critical("osv-scanner", path="sub/Cargo.lock"),
            _critical("cargo-audit", version="1.0.1")]
    assert _weighed(rows) == 1050


def test_the_extra_is_capped_at_half_its_weight():
    rows = [_critical("osv-scanner", path="p%d/Cargo.lock" % n) for n in range(9)]
    assert _weighed(rows) == 1312.5                      # 875 + 50%, not 875 + 80%


def test_one_advisory_at_two_files_weighs_once_and_a_tenth():
    """End to end: one scanner at two files, and two scanners at two files."""
    alone = _confirmed_report([_f("osv-scanner", ["CVE-2099-1"], "crates.io", "sub", "1.0.0",
                                  "Cargo.lock", severity="HIGH")])
    assert _health(alone) == 175
    for name, rows in {
            "one scanner, two files": [
                _f("osv-scanner", ["CVE-2099-1"], "crates.io", "sub", "1.0.0", "Cargo.lock",
                   severity="HIGH"),
                _f("osv-scanner", ["CVE-2099-1"], "crates.io", "sub", "1.0.0", "sub/Cargo.lock",
                   severity="HIGH")],
            "two scanners, two files": [
                _f("osv-scanner", ["CVE-2099-1"], "crates.io", "sub", "1.0.0", "Cargo.lock",
                   severity="HIGH"),
                _f("cargo-audit", ["CVE-2099-1"], "crates.io", "sub", "1.0.0", "sub/Cargo.lock",
                   severity="HIGH")]}.items():
        report = _confirmed_report(rows)
        assert len(report["findings"]) == 2, name
        assert _health(report) == 192.5, name

def test_two_advisories_still_weigh_twice():
    one = _confirmed_report([_other()])
    two = _confirmed_report([_other(), _other(ids=("GHSA-8888-8888-8888",))])
    assert _health(two) == 2 * _health(one)


def test_the_grade_cap_counts_an_advisory_once():
    from scripts.synth import grading
    rows = [dict(row, evidence={"status": "tool_confirmed"}) for row in _three_rows()]
    import scripts.advisory_groups as advisory_groups
    advisory_groups.assign(rows)
    assert {advisory_groups.advisory_of(row) for row in rows} != {None}
    assert grading.severity_cap(rows)["count"] == 1


def test_a_merge_group_with_an_advisory_row_is_counted_with_the_advisory_only():
    # A merge group stamp shared by a labelled row and an unlabelled one is not
    # counted twice: once through the advisory, once as a group.
    from scripts.synth import grading
    import scripts.advisory_groups as advisory_groups
    labelled = dict(_other(), **{grading.GROUP_WEIGHT: ("g1", 30)})
    advisory_groups.assign([labelled])
    plain = dict(_claim(), **{grading.GROUP_WEIGHT: ("g1", 30)})
    assert advisory_groups.advisory_of(labelled) is not None
    assert grading.weighted_defect([labelled, plain]) == 30


# ---- the renderers and the schema ----

def test_the_markdown_summary_lists_the_rows_of_one_advisory_together():
    report = _report(_three_rows(("LOW", "CRITICAL", "MEDIUM")) + [_other()], {})
    text = render_mod.render_summary(report)
    label = report["findings"][0]["advisory"]
    assert "- **CRITICAL: 1**" in text or "CRITICAL: 1" in text
    assert "**Advisories counted once:** 2 advisory(ies) are reported in 4 rows" in text
    line = next(line for line in text.splitlines() if line.startswith("- `%s`" % label))
    assert "CRITICAL, 3 rows" in line
    for row in _three_rows():
        assert row["id"] in line
    # The advisory in one row has no line of its own.
    assert _labels(report)[_other()["id"]] not in text


def test_the_markdown_summary_says_nothing_when_nothing_was_counted_once():
    for rows in ([_claim()], [_other()], [_other(), _other("LOW", ("X-1",))]):
        text = render_mod.render_summary(_report(rows, {}))
        assert "Advisories counted once" not in text and "Advisories not joined" not in text


def test_both_renderers_disclose_what_was_not_joined():
    token = "ghp_" + "A" * 24
    report = _report(redact.redact_tree([_f("osv-scanner", ["CVE-1"],
                                            version="1.0+" + token)]), {})
    text = render_mod.render_summary(report)
    assert "**Advisories not joined:** scanner records counted by themselves: 1 masked" in text
    page = html_report.render(report)
    assert "Scanner records counted by themselves: 1 masked by redaction." in page


def test_the_html_dashboard_lists_the_rows_of_one_advisory_together():
    report = _report(_three_rows() + [_other()], {})
    page = html_report.render(report)
    label = report["findings"][0]["advisory"]
    assert "2 advisory(ies) are reported in 4 rows" in page
    assert "<code>%s</code> CRITICAL, 3 rows" % label in page
    # The advisory in one row has no line of its own.
    assert "<code>%s</code>" % _labels(report)[_other()["id"]] not in page
    plain = html_report.render(_report([_claim()], {}))
    assert "advisory(ies) are reported" not in plain


def test_the_html_note_escapes_a_row_id():
    report = _report(_three_rows(), {})
    for row in report["findings"]:
        row["id"] = "<b>%s" % row["id"]
    page = html_report.render(report)
    assert "<b>osv" not in page and "&lt;b&gt;" in page


def test_the_report_schema_names_the_label_and_the_counts():
    path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                        "skill", "reference", "report-schema.json")
    with open(path, encoding="utf-8") as fh:
        schema = json.load(fh)
    label = schema["properties"]["findings"]["items"]["properties"]["advisory"]
    assert label["pattern"] == "^[0-9a-f]{16}$"
    advisories = schema["properties"]["summary"]["properties"]["counts"]["properties"]["advisories"]
    report = _report(_three_rows(), {})
    assert set(advisories["required"]) == set(report["summary"]["counts"]["advisories"])
    assert advisories["additionalProperties"] is False


@pytest.mark.parametrize("rows", [_three_rows() + [_other()], [_claim()]])
def test_a_report_with_and_without_advisories_is_valid(rows):
    import jsonschema
    path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                        "skill", "reference", "report-schema.json")
    with open(path, encoding="utf-8") as fh:
        schema = json.load(fh)
    report = _report(rows, {})
    counts = schema["properties"]["summary"]["properties"]["counts"]
    jsonschema.validate(report["summary"]["counts"], counts)
    item = schema["properties"]["findings"]["items"]["properties"]["advisory"]
    for row in report["findings"]:
        if "advisory" in row:
            jsonschema.validate(row["advisory"], item)


# ---- #3840 review round 1 ----

def _spanning():
    """One advisory whose rows span two levels in play under `--fail-on high`."""
    return _three_rows(("CRITICAL", "HIGH", "HIGH"))


def _severity_lines(text):
    return {line.split(":")[0].strip("-* "): line for line in text.splitlines()
            if line.startswith("- ") and line.split(":")[0].strip("-* ") in
            ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")}


def _card(page, severity):
    start = page.index("<div class='stat-label'>%s</div>" % severity)
    return page[start:page.index("</div></div>", start)]


def test_a_level_that_counts_nothing_and_holds_rows_is_not_none_found():
    """F1. The advisory is counted under CRITICAL alone, and the marks read the
    count: HIGH said `0, in play, none found` with two active HIGH rows."""
    report = _report(_spanning(), {})
    assert report["summary"]["gate"] == "INCONCLUSIVE" and _stats(report) == {"critical": 1}
    lines = _severity_lines(render_mod.render_summary(report))
    assert "HIGH: 0 (2 rows)" in lines["HIGH"] and "none found" not in lines["HIGH"]
    assert "in play, nothing confirmed here" in lines["HIGH"]
    assert "CRITICAL: 1**" in lines["CRITICAL"] and "row" not in lines["CRITICAL"]
    page = html_report.render(report)
    high = _card(page, "HIGH")
    assert "<div class='stat-value'>0</div>" in high
    assert "2 rows; in play, none confirmed" in high and "none found" not in high
    assert "row" not in _card(page, "CRITICAL")


def test_a_level_that_fails_the_gate_shows_its_rows_beside_a_count_of_nothing():
    """F1. With one HIGH row confirmed the summary said `HIGH: 0, FAILS THE GATE`."""
    rows = _spanning()
    queue = _queue_ids(rows)
    report = _report(rows, {queue[rows[1]["id"]]: {
        "finding_id": rows[1]["id"], "verdict": "CONFIRMED", "reasoning": "reachable"}})
    assert report["summary"]["gate"] == "FAIL" and _stats(report) == {"critical": 1}
    assert report["summary"]["gate_severities"]["contributing"] == ["HIGH"]
    lines = _severity_lines(render_mod.render_summary(report))
    assert "**HIGH: 0 (2 rows)**" in lines["HIGH"] and "FAILS THE GATE" in lines["HIGH"]
    high = _card(html_report.render(report), "HIGH")
    assert "2 rows; fails gate" in high


def test_a_level_with_no_rows_in_play_still_reads_none_found():
    report = _report([_other("CRITICAL")], {})
    lines = _severity_lines(render_mod.render_summary(report))
    assert "HIGH: 0**" in lines["HIGH"] and "in play, none found" in lines["HIGH"]
    assert "in play, none found" in _card(html_report.render(report), "HIGH")
    # One row per advisory: a count is its rows, and no level shows both.
    assert "row" not in "".join(lines.values())


def test_the_severity_block_without_rows_reads_the_count_as_before():
    roles = {"fail_on": "HIGH", "in_play": ["CRITICAL", "HIGH"], "contributing": []}
    block = render_mod._render_severity_block({"critical": 0, "high": 2}, roles)
    assert "- **CRITICAL: 0** \u2014 in play, none found" in block
    assert not any("row" in line for line in block)
    assert render_mod.rows_by_severity([{"severity": "HIGH"}, {"severity": "odd"}, "x"]) == {
        "CRITICAL": 0, "HIGH": 1, "MEDIUM": 0, "LOW": 0, "INFO": 0}


def test_the_compare_page_says_what_each_reports_counts_are():
    """F2. A report from before the change counts rows; beside a newer one the
    criticals fell with nothing to say why."""
    head = _report(_three_rows(), {})
    base = json.loads(json.dumps(head))
    del base["summary"]["counts"]["advisories"]
    base["summary"]["stats"]["critical"] = 3
    page = html_report.render(head, compare_report=base)
    assert page.count("These counts are rows: this report was written before") == 1
    assert page.count("1 advisory(ies) are reported in 3 rows; each is counted once") == 1
    # Two reports of one kind, with nothing counted once, say nothing.
    plain = _report([_claim()], {})
    page = html_report.render(plain, compare_report=json.loads(json.dumps(plain)))
    assert "These counts are rows" not in page and "advisory(ies) are reported" not in page


def test_an_assignment_made_from_other_findings_is_refused():
    """F3. Any value passed as the assignment skipped the grouping."""
    import copy

    import scripts.synth.corroborate as corroborate
    import scripts.synth.findings as findings_mod
    rows = _three_rows()
    plan = groups.assign(rows)
    assert plan.is_of(rows) and plan.is_of(list(reversed(rows)))
    assert len(findings_mod.aggregate_tool_findings(rows, plan)) == 3
    for other, why in (
            (copy.deepcopy(rows), "copies"),
            (rows[:2], "one fewer"),
            (rows + [_other()], "one more"),
            (_three_rows(), "the same content, never assigned")):
        with pytest.raises(ValueError, match="not made from these findings"):
            findings_mod.aggregate_tool_findings(other, plan)
        with pytest.raises(ValueError):
            corroborate.prepare_for_queue(other, None, plan)
    # A stamp changed after the assignment.
    for field in (groups.GROUP_FIELD, groups.LABEL_FIELD):
        rows = _three_rows()
        plan = groups.assign(rows)
        rows[0][field] = "0123456789abcdef"
        with pytest.raises(ValueError):
            findings_mod.aggregate_tool_findings(rows, plan)
    rows = _three_rows()
    plan = groups.assign(rows)
    del rows[1][groups.LABEL_FIELD]
    assert not plan.is_of(rows)
    with pytest.raises(AttributeError):
        findings_mod.aggregate_tool_findings(_three_rows(), True)


# ---- #3840 gate run 1 ----

COUNTED_ONCE = "advisory(ies) are reported in"
BAD_COUNTS = [("counted", "1"), ("counted", None), ("rows", "3"), ("rows", None),
              ("counted", [1]), ("rows", {"n": 3})]


@pytest.mark.parametrize("field,value", BAD_COUNTS)
def test_compare_with_a_count_that_is_not_a_number_says_nothing_and_completes(
        tmp_path, field, value):
    """G4-052/053. `--compare` reads any report.json. With the int checks gone, a
    string or null beside a number raised TypeError out of the command."""
    import scripts.synthesize as synthesize
    head = _report(_three_rows(), {})
    assert html_report._render_compare_counts_note(head["summary"]).count(COUNTED_ONCE) == 1
    base = json.loads(json.dumps(head))
    base["summary"]["counts"]["advisories"][field] = value
    assert html_report._render_compare_counts_note(base["summary"]) == ""
    paths = []
    for name, report in (("base.json", base), ("head.json", head)):
        paths.append(str(tmp_path / name))
        with open(paths[-1], "w", encoding="utf-8") as fh:
            json.dump(report, fh)
    out = str(tmp_path / "compare.html")
    assert synthesize.main(["--compare", paths[0], paths[1], "--html-out", out]) == 0
    with open(out, encoding="utf-8") as fh:
        page = fh.read()
    # The good panel's note, once, and nothing from the other.
    assert page.count("1 advisory(ies) are reported in 3 rows; each is counted once, at") == 1
    assert "These counts are rows" not in page
    # And either way round.
    assert synthesize.main(["--compare", paths[1], paths[0], "--html-out", out]) == 0


def test_two_counts_that_are_both_text_are_not_compared_as_text():
    summary = {"counts": {"advisories": {"counted": "1", "rows": "3"}}}
    assert html_report._render_compare_counts_note(summary) == ""
    summary = {"counts": {"advisories": {"counted": 1, "rows": 3}}}
    assert COUNTED_ONCE in html_report._render_compare_counts_note(summary)


def _with_labels(first, second):
    """Four plain rows: two labelled `first`, two labelled `second`."""
    report = _report([_claim("SEC-00%d" % n, line=10 * n) for n in range(1, 5)], {})
    assert len(report["findings"]) == 4
    for row, label in zip(report["findings"], (first, first, second, second)):
        row["advisory"] = label
    return report


@pytest.mark.parametrize("label", [7, "", None, 0, True], ids=repr)
def test_a_label_that_is_not_a_text_or_is_empty_joins_no_rows(label):
    """G4-055/056/061/062. Two rows whose `advisory` is the same number, or both
    empty, are not one advisory: neither renderer lists them together."""
    good = "0123456789abcdef"
    report = _with_labels(label, good)
    ids = [row["id"] for row in report["findings"]]
    shared = render_mod.advisory_rows(report["findings"])
    assert [(one, rows) for one, _worst, rows in shared] == [(good, ids[2:])]
    text = "\n".join(render_mod._render_advisories(report["findings"], report["summary"]))
    assert text.count(" rows: ") == 1 and "`%s`" % good in text
    note = html_report._render_advisory_note(report["findings"], report["summary"])
    assert note.count("<li>") == 1 and "<code>%s</code>" % good in note
    # With no well-formed label there is nothing to list.
    report = _with_labels(label, label)
    assert render_mod.advisory_rows(report["findings"]) == []
    assert COUNTED_ONCE not in html_report._render_advisory_note(
        report["findings"], report["summary"])
    assert COUNTED_ONCE not in html_report.render(report)


@pytest.mark.parametrize("label", [["a"], {"a": 1}], ids=repr)
def test_a_label_that_cannot_be_a_key_does_not_stop_either_renderer(label):
    report = _with_labels(label, label)
    assert render_mod.advisory_rows(report["findings"]) == []
    assert html_report._render_advisory_note(report["findings"], report["summary"]) == ""
    assert COUNTED_ONCE not in html_report.render(report)


@pytest.mark.parametrize("stamp", [7, "", None, ["a"], True], ids=repr)
def test_a_stamp_that_is_not_a_text_or_is_empty_is_no_advisory(stamp):
    """G4-050/051: `advisory_of` reads only a non-empty text stamp."""
    row = _other()
    groups.assign([row])
    assert LABEL.match(groups.advisory_of(row))
    row[groups.LABEL_FIELD] = stamp
    assert groups.advisory_of(row) is None
    # So such rows are counted one by one.
    rows = [_other(), _other(ids=("GHSA-8888-8888-8888",))]
    for one in rows:
        one[groups.LABEL_FIELD] = stamp
    assert grading_mod.severity_stats(rows)["high"] == 2


def _advisories_schema():
    path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                        "skill", "reference", "report-schema.json")
    with open(path, encoding="utf-8") as fh:
        schema = json.load(fh)
    return schema["properties"]["summary"]["properties"]["counts"]["properties"]["advisories"]


@pytest.mark.parametrize("field", ["counted", "rows", "over_bound_groups", "over_bound_records",
                                   "counted_records", "masked_records"])
def test_the_schema_refuses_a_count_below_nothing(field):
    """G4-080 to 090: each of the six bounds, one at a time."""
    import jsonschema
    schema = _advisories_schema()
    assert sorted(schema["properties"]) == sorted(schema["required"])
    assert field in schema["required"]
    block = dict(_report(_three_rows(), {})["summary"]["counts"]["advisories"])
    jsonschema.validate(block, schema)
    jsonschema.validate(dict(block, **{field: 0}), schema)
    with pytest.raises(jsonschema.ValidationError, match="minimum"):
        jsonschema.validate(dict(block, **{field: -1}), schema)
    for wrong in ("1", None, 1.5):
        with pytest.raises(jsonschema.ValidationError):
            jsonschema.validate(dict(block, **{field: wrong}), schema)


def test_the_severity_chart_shows_the_rows_beside_a_count_that_is_not_its_rows():
    """Seat r2 nit: the bar chart plotted the advisory counts with no row note."""
    page = html_report.render(_report(_spanning(), {}))
    chart = page[page.index("Findings by severity"):page.index("Findings by panel")]
    assert "<span class='chart-value'>0 (2 rows)</span>" in chart      # HIGH
    assert "<span class='chart-value'>1</span>" in chart               # CRITICAL: one row
    assert chart.count("rows)") == 1
    # The other charts count rows already, and one row per advisory shows no note.
    assert "rows)" not in page[page.index("Findings by panel"):]
    plain = html_report.render(_report([_other("CRITICAL"), _claim()], {}))
    assert "rows)" not in plain[plain.index("Findings by severity"):]
    assert html_report._rows_beside(1, 1) == "" and html_report._rows_beside(1, None) == ""
    assert html_report._rows_beside(0, 1) == " (1 row)"


def test_an_assignment_is_refused_when_what_it_read_has_changed():
    """Seat r2 nit: `is_of` compared which findings and stamps were present. A
    record changed after `assign` kept its stamps, which were no longer its own."""
    import scripts.synth.findings as findings_mod

    def changed(change):
        rows = _three_rows()
        plan = groups.assign(rows)
        assert plan.is_of(rows)
        change(rows[0])
        return rows, plan

    def record(row):
        return row["tool_evidence"]["advisory_record"]
    changes = {
        "an id": lambda row: record(row)["ids"].append("ZZZ-1"),
        "the package": lambda row: record(row).__setitem__("package", "other"),
        "the version": lambda row: record(row).__setitem__("version", "9.9.9"),
        "the record": lambda row: row["tool_evidence"].__setitem__("advisory_record", "gone"),
        "the rule id": lambda row: row["tool_evidence"].__setitem__("rule_id", "OTHER"),
        "the file": lambda row: row["location"].__setitem__("file", "other/Cargo.lock"),
        "the pool": lambda row: row["tool_evidence"].__setitem__("package_origin", "first_party"),
        # G4-011: the artifact alone (a dependency-check record's jar, say). The record
        # is as it was.
        "the artifact": lambda row: row["tool_evidence"].__setitem__("package_name", "b.jar"),
        "no artifact": lambda row: row["tool_evidence"].pop("package_name"),
    }
    for name, change in changes.items():
        rows, plan = changed(change)
        assert not plan.is_of(rows), name
        with pytest.raises(ValueError, match="not made from these findings"):
            findings_mod.aggregate_tool_findings(rows, plan)
    # What the assignment never read changes nothing.
    rows, plan = changed(lambda row: row.__setitem__("title", "another title"))
    assert plan.is_of(rows)
    rows, plan = changed(lambda row: row.__setitem__("severity", "LOW"))
    assert plan.is_of(rows)


# ---- #3840 gate run 2 (final) ----

def test_the_html_note_gives_an_advisory_its_highest_severity():
    """G4-059: with the lowest taken for the highest, the note read `LOW, 3 rows`."""
    for severities in (("CRITICAL", "HIGH", "LOW"), ("LOW", "HIGH", "CRITICAL"),
                       ("HIGH", "CRITICAL", "LOW")):
        report = _report(_three_rows(severities), {})
        assert sorted(row["severity"] for row in report["findings"]) == ["CRITICAL", "HIGH", "LOW"]
        label = report["findings"][0]["advisory"]
        note = html_report._render_advisory_note(report["findings"], report["summary"])
        assert "<code>%s</code> CRITICAL, 3 rows" % label in note
        assert "LOW, 3 rows" not in note and "HIGH, 3 rows" not in note
        assert "<code>%s</code> CRITICAL, 3 rows" % label in html_report.render(report)
        # The markdown summary says the same.
        text = "\n".join(render_mod._render_advisories(report["findings"], report["summary"]))
        assert "`%s` CRITICAL, 3 rows" % label in text
    # Two advisories: each at its own highest, the worse one first.
    report = _report(_three_rows(("MEDIUM", "LOW", "LOW")) + [
        _other("HIGH"), _f("cargo-audit", ["GHSA-9999-9999-9999"], "crates.io", "other", "3.0.1",
                           "sub/Cargo.lock", severity="INFO")], {})
    note = html_report._render_advisory_note(report["findings"], report["summary"])
    assert note.index(" HIGH, 2 rows") < note.index(" MEDIUM, 3 rows")
    assert note.count("<li>") == 2


@pytest.mark.parametrize("block", [1, [1], True, "", "text", 0, None, 1.5], ids=repr)
def test_compare_with_an_advisories_block_that_is_not_an_object(tmp_path, block):
    """G4-083: without the type check `--compare` raised on a block of 1, [1], true
    or "". Such a panel gets no note: the block is there, so the report is not one
    from before advisories were counted once, and it says nothing that can be read."""
    import scripts.synthesize as synthesize
    head = _report(_three_rows(), {})
    base = json.loads(json.dumps(head))
    base["summary"]["counts"]["advisories"] = block
    assert html_report._advisory_counts(base["summary"]) is None
    paths = []
    for name, report in (("base.json", base), ("head.json", head)):
        paths.append(str(tmp_path / name))
        with open(paths[-1], "w", encoding="utf-8") as fh:
            json.dump(report, fh)
    out = str(tmp_path / "compare.html")
    for first, second in (paths, reversed(paths)):
        assert synthesize.main(["--compare", first, second, "--html-out", out]) == 0
        with open(out, encoding="utf-8") as fh:
            page = fh.read()
        # The good panel's note once, and nothing from the other.
        assert page.count("1 advisory(ies) are reported in 3 rows; each is counted once, at") == 1
        assert "These counts are rows" not in page
    assert html_report._render_compare_counts_note(base["summary"]) == ""
    # A report with no block at all is still one from before the change.
    del base["summary"]["counts"]["advisories"]
    assert "These counts are rows" in html_report._render_compare_counts_note(base["summary"])
    base["summary"]["counts"]["advisories"] = block
    # And the dashboard of such a report, by itself, lists the rows and no count.
    assert html_report.render(base)
    for summary in (None, [], "x", {"counts": None}, {"counts": [1]}, {"counts": {}}):
        assert html_report._advisory_counts(summary) is None

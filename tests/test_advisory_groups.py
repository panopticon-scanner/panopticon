"""#3773 PR B: one grouping function.

Which scanner advisories are one is decided once, over the whole run, from each
finding's `advisory_record`, and the three collapse stages read that decision."""
import ast
import itertools
import os
import random

import pytest

import scripts.advisory_groups as groups
import scripts.evidence as evidence
import scripts.synth.corroborate as corroborate
import scripts.synth.findings as findings_mod
from tests._test_helpers import only

_SKILL = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "skill", "scripts")


def _f(tool, ids, ecosystem="npm", package="left-pad", version="1.0.0", file="package-lock.json",
       line=1, marked=False, severity="HIGH", rule=None, location=None, fid=None):
    """A normalized scanner advisory carrying its record."""
    record = {"kind": "vulnerability"}
    if ids:
        record["ids"] = sorted(ids)
    for key, value in (("ecosystem", ecosystem), ("package", package), ("version", version),
                       ("scanner_location", location)):
        if value is not None:
            record[key] = value
    tool_evidence = {"rule_id": rule or (sorted(ids)[0] if ids else "R"), "advisory_record": record}
    if package is not None:
        tool_evidence["package_name"] = package
    if marked:
        tool_evidence["package_origin"] = evidence.FIRST_PARTY_PACKAGE_ORIGIN
    return {"id": fid or "%s-%s-%s-%d" % (tool, "".join(ids)[:12], file, line),
            "source": "tool:%s" % tool, "title": "advisory", "severity": severity,
            "confidence": "CERTAIN", "panel": "security", "category": "dependency",
            "location": {"file": file, "line_start": line}, "tool_evidence": tool_evidence}


def _groups(findings):
    groups.assign(findings)
    return [groups.group_of(finding) for finding in findings]


def _partition(findings):
    """The findings' ids, as the sets `assign` put together."""
    assigned = _groups(findings)
    together: dict = {}
    for finding, group in zip(findings, assigned):
        together.setdefault(group, set()).add(finding["id"])
    return sorted(sorted(members) for members in together.values())


# ---- one answer: one release and one id common to every member ------------------------

def test_two_scanners_reporting_one_release_under_a_common_id_are_one_group():
    a = _f("osv-scanner", ["GHSA-1", "CVE-1"], ecosystem="crates.io", fid="A")
    b = _f("cargo-audit", ["RUSTSEC-1", "CVE-1"], ecosystem="crates.io", fid="B")
    first, second = _groups([a, b])
    assert first == second and first.startswith("adv-")


@pytest.mark.parametrize("change", [{"ecosystem": "crates.io"}, {"package": "leftpad"},
                                    {"version": "1.0.1"}, {"version": "1.0"}])
def test_another_release_is_another_group_whatever_the_ids(change):
    a = _f("osv-scanner", ["CVE-1"], fid="A")
    b = _f("npm-thing", ["CVE-1"], fid="B", **change)
    assert _partition([a, b]) == [["A"], ["B"]]


def test_one_release_with_no_common_id_is_two_groups():
    a = _f("osv-scanner", ["GHSA-1"], fid="A")
    b = _f("trivy-like", ["CVE-1"], fid="B")
    assert _partition([a, b]) == [["A"], ["B"]]


def test_a_chain_is_never_one_answer():
    """A and C share no id. B holds one of each. One rejection must not clear both."""
    a = _f("t1", ["GHSA-1", "CVE-1"], fid="A")
    b = _f("t2", ["CVE-1", "CVE-2"], fid="B")
    c = _f("t3", ["CVE-2"], fid="C")
    parts = _partition([a, b, c])
    assert ["A", "C"] not in parts and not any({"A", "C"} <= set(part) for part in parts)
    assert parts == [["A", "B"], ["C"]]         # CVE-1 and CVE-2 tie; the lowest is taken


def test_the_id_held_by_the_most_records_is_taken_first():
    a = _f("t1", ["CVE-1", "CVE-9"], fid="A")
    b = _f("t2", ["CVE-9"], fid="B")
    c = _f("t3", ["CVE-9", "CVE-2"], fid="C")
    d = _f("t4", ["CVE-1"], fid="D")
    assert _partition([a, b, c, d]) == [["A", "B", "C"], ["D"]]


def test_what_is_left_after_the_first_group_is_grouped_among_itself():
    """Not each left alone: C would then be asked about under CVE-2 and D under CVE-3."""
    a, b = _f("t1", ["CVE-1"], fid="A"), _f("t2", ["CVE-1"], fid="B")
    c = _f("t3", ["CVE-2", "CVE-3"], fid="C")
    d, e = _f("t4", ["CVE-3"], fid="D"), _f("t5", ["CVE-3"], fid="E")
    f = _f("t6", ["CVE-1"], fid="F")
    assert _partition([a, b, c, d, e, f]) == [["A", "B", "F"], ["C", "D", "E"]]
    assert groups.group_of(c) == "adv-" + groups.release_digest("npm", "left-pad", "1.0.0", "CVE-3")


def test_every_member_of_a_group_holds_one_common_id():
    rng = random.Random(3773)
    ids = ["CVE-%d" % n for n in range(6)]
    for _round in range(40):
        findings = [_f("t%d" % n, rng.sample(ids, rng.randint(1, 3)), fid="F%d" % n)
                    for n in range(rng.randint(2, 9))]
        assigned = _groups(findings)
        for group in set(assigned):
            members = [f for f, g in zip(findings, assigned) if g == group]
            common = set.intersection(*(set(m["tool_evidence"]["advisory_record"]["ids"])
                                        for m in members))
            assert common, members


def test_the_groups_do_not_depend_on_input_order():
    findings = [_f("t1", ["GHSA-1", "CVE-1"], fid="A"), _f("t2", ["CVE-1", "CVE-2"], fid="B"),
                _f("t3", ["CVE-2"], fid="C"), _f("t4", ["CVE-2", "CVE-3"], fid="D"),
                _f("t5", ["CVE-3"], version="2.0.0", fid="E")]
    expected = {f["id"]: g for f, g in zip(findings, _groups(findings))}
    for order in itertools.permutations(findings):
        order = list(order)
        assert {f["id"]: g for f, g in zip(order, _groups(order))} == expected


def test_a_group_id_is_a_digest_of_the_release_and_the_lowest_common_id():
    a = _f("t1", ["CVE-2", "CVE-1"], fid="A")
    b = _f("t2", ["CVE-1", "CVE-2", "CVE-3"], fid="B")
    group = only(sorted(set(_groups([a, b]))))
    assert group == "adv-" + groups.release_digest("npm", "left-pad", "1.0.0", "CVE-1")
    # ... and not of who reported it, where, or in what order.
    c = _f("t9", ["CVE-1", "CVE-2"], file="other/package-lock.json", line=40, fid="C")
    assert only(sorted(set(_groups([c])))) == group


def test_the_digest_cannot_be_spelled_by_moving_text_between_parts():
    assert groups._digest("a", "bc") != groups._digest("ab", "c")
    assert groups._digest("a|b", "c") != groups._digest("a", "b|c")
    assert groups._digest("", "a") != groups._digest("a", "")
    assert groups._digest("1:a", "") != groups._digest("a")


def test_a_second_scanner_that_changes_the_common_id_changes_the_group_id():
    """Written down in the design: the saved answer then binds to nothing, and the
    entry is asked again."""
    a = _f("t1", ["CVE-5", "GHSA-1"], fid="A")
    alone = only(_groups([a]))
    b = _f("t2", ["GHSA-1"], fid="B")
    assert only(sorted(set(_groups([a, b])))) != alone
    c = _f("t3", ["CVE-5", "GHSA-1"], fid="C")
    assert only(sorted(set(_groups([a, c])))) == alone


# ---- what stands alone ----------------------------------------------------------------

@pytest.mark.parametrize("missing", [{"ecosystem": None}, {"version": None}, {"package": None}])
def test_a_record_that_is_not_one_release_is_never_joined_with_another_scanners(missing):
    a = _f("trivy", ["CVE-1"], fid="A", **missing)
    b = _f("osv-scanner", ["CVE-1"], fid="B")
    c = _f("grype-like", ["CVE-1"], fid="C", **missing)
    first, second, third = _groups([a, b, c])
    assert first.startswith("rec-") and third.startswith("rec-") and second.startswith("adv-")
    assert len({first, second, third}) == 3


def test_a_record_with_no_ids_stands_alone():
    a = _f("bundler-audit", [], fid="A")
    b = _f("osv-scanner", ["CVE-1"], fid="B")
    assert _partition([a, b]) == [["A"], ["B"]]
    assert _groups([a])[0].startswith("rec-")


def test_two_findings_with_one_whole_record_from_one_scanner_are_one_group():
    a = _f("trivy", ["CVE-1"], ecosystem=None, location="file:///src/a.lock", line=3, fid="A")
    b = _f("trivy", ["CVE-1"], ecosystem=None, location="file:///src/a.lock", line=9, fid="B")
    c = _f("trivy", ["CVE-1"], ecosystem=None, location="file:///src/b.lock", fid="C")
    d = _f("other", ["CVE-1"], ecosystem=None, location="file:///src/a.lock", fid="D")
    assert _partition([a, b, c, d]) == [["A", "B"], ["C"], ["D"]]


# #3835 r1 F1: a record that is not one release has lost what told two findings apart.
# The rule id and the artifact still do, as they did before the record (#2225, #2352).

def _jar(name, cve="CVE-2020-1", fid=None):
    """dependency-check with no purl: the record is the id and nothing else."""
    finding = _f("dependency-check", [cve], ecosystem=None, package=None, version=None,
                 file="pom.xml", fid=fid or name)
    finding["tool_evidence"]["package_name"] = name
    return finding


def test_two_jars_with_no_purl_under_one_cve_are_two_groups_two_rows_and_two_slots():
    a, b = _jar("a-1.0.jar"), _jar("b-2.0.jar")
    assert a["tool_evidence"]["advisory_record"] == b["tool_evidence"]["advisory_record"] \
        == {"kind": "vulnerability", "ids": ["CVE-2020-1"]}
    assert _partition([a, b]) == [["a-1.0.jar"], ["b-2.0.jar"]]
    rows, _ = corroborate.prepare_for_queue([a, b], None)
    assert sorted(row["id"] for row in rows) == ["a-1.0.jar", "b-2.0.jar"]
    entries, cut = evidence.build_verify_queue(rows)
    assert cut == 0 and len({e["queue_id"] for e in entries}) == 2
    assert sorted(e["covers"] for e in entries) == [["a-1.0.jar"], ["b-2.0.jar"]]


def test_two_advisories_whose_ids_were_counted_are_two_groups_two_rows_and_two_slots():
    """osv-scanner, GHSA-A and GHSA-B on one package, each with 40 aliases: both
    records read `ids_over_bound: 41` and nothing else that differs."""
    pair = []
    for rule in ("GHSA-A", "GHSA-B"):
        finding = _f("osv-scanner", [], rule=rule, fid=rule)
        finding["tool_evidence"]["advisory_record"]["ids_over_bound"] = 41
        pair.append(finding)
    assert pair[0]["tool_evidence"]["advisory_record"] == pair[1]["tool_evidence"]["advisory_record"]
    assert _partition(pair) == [["GHSA-A"], ["GHSA-B"]]
    rows, _ = corroborate.prepare_for_queue(pair, None)
    assert sorted(row["id"] for row in rows) == ["GHSA-A", "GHSA-B"]
    entries, _cut = evidence.build_verify_queue(rows)
    assert len({e["queue_id"] for e in entries}) == 2


def test_one_rule_on_one_artifact_with_one_whole_record_is_still_one_group():
    assert len(set(_groups([_jar("a-1.0.jar", fid="A"), _jar("a-1.0.jar", fid="B")]))) == 1
    assert _partition([_jar("a-1.0.jar", fid="A"), _jar("a-1.0.jar", "CVE-2020-2", fid="B")]) \
        == [["A"], ["B"]]


def test_a_record_whose_adapter_counted_its_ids_stands_alone_and_is_counted():
    a = _f("osv-scanner", [], fid="A")
    a["tool_evidence"]["advisory_record"]["ids_over_bound"] = 40
    b = _f("osv-scanner", ["CVE-1"], fid="B")
    plan = groups.assign([a, b])
    assert plan.counted_records == 1
    assert groups.group_of(a).startswith("rec-") and groups.group_of(a) != groups.group_of(b)


# ---- the bound on a connected group ----------------------------------------------------

def _chain(length):
    """`length` records of one release, each sharing one id with the next."""
    return [_f("t%d" % n, ["CVE-%03d" % n, "CVE-%03d" % (n + 1)], fid="F%03d" % n)
            for n in range(length)]


def test_a_connected_group_of_32_distinct_ids_is_joined():
    findings = _chain(31)                              # ids 000..031: 32 of them
    plan = groups.assign(findings)
    assert (plan.over_bound_groups, plan.over_bound_records) == (0, 0)
    assert all(groups.group_of(f).startswith("adv-") for f in findings)


def test_a_connected_group_of_33_distinct_ids_is_left_as_single_records_and_disclosed():
    findings = _chain(32)                              # ids 000..032: 33 of them
    plan = groups.assign(findings)
    assert (plan.over_bound_groups, plan.over_bound_records) == (1, 32)
    assigned = [groups.group_of(f) for f in findings]
    assert all(group.startswith("rec-") for group in assigned) and len(set(assigned)) == 32


def test_the_bound_is_decided_on_the_whole_group_whatever_the_order():
    findings = _chain(32) + [_f("solo", ["GHSA-9"], fid="S"), _f("solo2", ["GHSA-9"], fid="S2")]
    expected = {f["id"]: g for f, g in zip(findings, _groups(findings))}
    rng = random.Random(1)
    for _round in range(10):
        order = findings[:]
        rng.shuffle(order)
        assert {f["id"]: g for f, g in zip(order, _groups(order))} == expected
    assert expected["S"] == expected["S2"] and expected["S"].startswith("adv-")


def test_identical_id_sets_always_join_whatever_their_number():
    findings = [_f("osv-scanner", ["CVE-1", "GHSA-1"], file="svc%d/package-lock.json" % n,
                   fid="F%d" % n) for n in range(50)]
    assert len(set(_groups(findings))) == 1


def test_connected_closes_transitively_and_keeps_empty_records_apart():
    assert sorted(map(sorted, groups.connected([["a"], ["a", "b"], ["b"], ["c"], [], []]))) \
        == [[0, 1, 2], [3], [4], [5]]


# ---- the first-party mark ---------------------------------------------------------------

def test_a_marked_finding_is_never_grouped_with_an_unmarked_one():
    """Two scanners, one release, one marked: the unmarked one is queued alone."""
    marked = _f("osv-scanner", ["CVE-1"], ecosystem="crates.io", marked=True, fid="M")
    plain = _f("cargo-audit", ["CVE-1"], ecosystem="crates.io", fid="P")
    first, second = _groups([marked, plain])
    assert first != second
    assert first.startswith("own-adv-") and second.startswith("adv-")
    assert second == only(_groups([_f("cargo-audit", ["CVE-1"], ecosystem="crates.io")]))
    # #3835 r1 F4: and they are two digests, so two queue ids, not one id in two pools.
    assert groups.queue_id(first) != groups.queue_id(second)


def test_two_marked_findings_of_one_release_are_one_group():
    a = _f("osv-scanner", ["CVE-1"], marked=True, fid="A")
    b = _f("npm-audit", ["CVE-1"], marked=True, fid="B")
    assert len(set(_groups([a, b]))) == 1


def test_a_marked_record_with_no_release_keeps_its_mark_in_its_group():
    marked = _f("trivy", ["CVE-1"], ecosystem=None, marked=True, fid="M")
    plain = _f("trivy", ["CVE-1"], ecosystem=None, fid="P")
    first, second = _groups([marked, plain])
    assert first.startswith("own-rec-") and second.startswith("rec-")
    assert groups.queue_id(first) != groups.queue_id(second)


# ---- versions and names -----------------------------------------------------------------

def test_pypi_names_and_versions_are_compared_as_pypi_compares_them():
    a = _f("pip-audit", ["PYSEC-1"], ecosystem="PyPI", package="Left_Pad", version="1.2.0", fid="A")
    b = _f("osv-scanner", ["PYSEC-1"], ecosystem="PyPI", package="left-pad", version="1.2", fid="B")
    c = _f("osv-scanner", ["PYSEC-1"], ecosystem="PyPI", package="left.pad", version="v1.2.0.0",
           fid="C")
    assert len(set(_groups([a, b, c]))) == 1
    d = _f("osv-scanner", ["PYSEC-1"], ecosystem="PyPI", package="left-pad", version="1.2.1", fid="D")
    assert _groups([a, d])[0] != _groups([a, d])[1]


def test_a_pypi_version_that_is_not_pep_440_is_compared_as_written():
    a = _f("pip-audit", ["PYSEC-1"], ecosystem="PyPI", version="Banana", fid="A")
    b = _f("osv-scanner", ["PYSEC-1"], ecosystem="PyPI", version="banana", fid="B")
    assert _partition([a, b]) == [["A"], ["B"]]
    assert groups.release_key(a["tool_evidence"]["advisory_record"]) == ("PyPI", "left-pad", "Banana")


@pytest.mark.parametrize("ecosystem", ["npm", "crates.io", "RubyGems", "Maven", "Go", "NuGet",
                                       "Debian:12", "pypi"])
def test_outside_pypi_names_and_versions_are_compared_as_written(ecosystem):
    """A stated limit: `1.2` and `1.2.0` are two groups. It costs an advisor slot and
    never joins two releases."""
    a = _f("t1", ["CVE-1"], ecosystem=ecosystem, package="Left_Pad", version="1.2.0", fid="A")
    for change in ({"version": "1.2"}, {"version": "v1.2.0"}, {"package": "left-pad"},
                   {"package": "left_pad"}):
        b = _f("t2", ["CVE-1"], fid="B", **dict({"ecosystem": ecosystem, "package": "Left_Pad",
                                                 "version": "1.2.0"}, **change))
        assert _partition([a, b]) == [["A"], ["B"]], change


def test_a_record_that_is_not_one_release_has_no_release_key():
    assert groups.release_key({"kind": "vulnerability", "ids": ["CVE-1"], "package": "a",
                               "version": "1"}) is None
    assert groups.release_key(None) is None


# ---- only a scanner's own record is grouped ----------------------------------------------

def test_a_finding_with_no_readable_record_has_no_group_and_keeps_no_stamp():
    agent = dict(_f("osv-scanner", ["CVE-1"]), source="agent")
    agent[groups.GROUP_FIELD] = "adv-forged"
    semgrep = {"id": "S-1", "source": "tool:semgrep", "tool_evidence": {"rule_id": "R"},
               groups.GROUP_FIELD: "adv-stale"}
    broken = _f("osv-scanner", ["CVE-1"])
    broken["tool_evidence"]["advisory_record"]["ids"] = []
    for finding in (agent, semgrep, broken):
        assert groups.group_of(finding) is None
    groups.assign([agent, semgrep, broken, "text", None])
    assert all(groups.GROUP_FIELD not in finding for finding in (agent, semgrep, broken))


def test_a_finding_never_stamped_is_grouped_as_if_alone():
    a = _f("osv-scanner", ["CVE-2", "CVE-1"])
    assert groups.GROUP_FIELD not in a
    assert groups.group_of(a) == "adv-" + groups.release_digest("npm", "left-pad", "1.0.0", "CVE-1")
    assert groups.GROUP_FIELD not in a


# ---- the three collapse stages read it ---------------------------------------------------

def _one_release_two_scanners(file_b="Cargo.lock"):
    """Two scanners that name one advisory by two rule ids, under a common alias."""
    return [_f("osv-scanner", ["GHSA-1", "CVE-1"], ecosystem="crates.io", file="Cargo.lock",
               rule="GHSA-1", fid="A"),
            _f("cargo-audit", ["RUSTSEC-1", "CVE-1"], ecosystem="crates.io", file=file_b,
               rule="RUSTSEC-1", fid="B")]


def test_two_scanners_at_one_file_are_one_row_and_at_two_files_two_rows():
    same = _one_release_two_scanners()
    assert evidence.tool_rule_id(same[0]) != evidence.tool_rule_id(same[1])
    rows, _ = corroborate.prepare_for_queue(same, None)
    assert len(rows) == 1


def test_each_collapse_stage_joins_one_group_by_itself():
    """Two rule ids, and for PyPI two spellings of one name: neither splits a group at
    the aggregation stage, nor at dedupe when it is handed the findings directly."""
    spelled = [_f("pip-audit", ["PYSEC-1"], ecosystem="PyPI", package="Left_Pad", version="1.2.0",
                  file="requirements.txt", rule="PYSEC-1", fid="A"),
               _f("osv-scanner", ["GHSA-1", "PYSEC-1"], ecosystem="PyPI", package="left-pad",
                  version="1.2", file="requirements.txt", rule="GHSA-1", fid="B")]
    assert evidence.artifact_term(spelled[0]) != evidence.artifact_term(spelled[1])
    for pair in (_one_release_two_scanners, lambda: [dict(f) for f in spelled]):
        assert len(findings_mod.aggregate_tool_findings(pair())) == 1
        stamped = pair()
        groups.assign(stamped)
        assert len(corroborate.dedupe(stamped, None)) == 1


def test_the_collapse_stages_use_the_whole_runs_groups_not_each_findings_own():
    """C alone would be grouped under CVE-2; in this run it is one with D and E, CVE-3."""
    run = [_f("t3", ["CVE-2", "CVE-3"], rule="CVE-2", fid="C"),
           _f("t4", ["CVE-3"], rule="CVE-3", fid="D"), _f("t5", ["CVE-3"], rule="CVE-3", fid="E")]
    assert len(findings_mod.aggregate_tool_findings(run)) == 1
    apart = _one_release_two_scanners(file_b="svc/Cargo.lock")
    rows, _ = corroborate.prepare_for_queue(apart, None)
    assert sorted(row["id"] for row in rows) == ["A", "B"]
    assert len({groups.group_of(row) for row in rows}) == 1


def test_one_rule_id_against_two_releases_at_one_line_stays_two_rows():
    """What the rule id, the package name and the mark used to keep apart."""
    for change in ({"version": "2.0.0"}, {"ecosystem": "crates.io"}, {"package": "right-pad"}):
        pair = [_f("osv-scanner", ["CVE-1"], fid="A"), _f("osv-scanner", ["CVE-1"], fid="B", **change)]
        rows, _ = corroborate.prepare_for_queue(pair, None)
        assert sorted(row["id"] for row in rows) == ["A", "B"], change


def test_the_same_name_marked_and_unmarked_stay_two_rows():
    pair = [_f("osv-scanner", ["CVE-1"], marked=True, fid="A"), _f("osv-scanner", ["CVE-1"], fid="B")]
    rows, _ = corroborate.prepare_for_queue(pair, None)
    assert sorted(row["id"] for row in rows) == ["A", "B"]


def test_several_hits_of_one_record_in_one_file_are_one_row_with_its_loci():
    hits = [_f("trivy", ["CVE-1"], ecosystem=None, location="file:///src/a.lock", file="a.lock",
               line=line, fid="H%d" % line) for line in (9, 3, 5)]
    row = only(findings_mod.aggregate_tool_findings(hits))
    assert (row["id"], row["occurrences"]) == ("H3", 3)
    assert [locus["line_start"] for locus in row["additional_loci"]] == [5, 9]


def test_a_reviewers_claim_at_an_advisorys_line_stays_its_own_row():
    """Decision E. The two-member merge kept the more severe of the pair as the one row."""
    advisory = _f("osv-scanner", ["CVE-1"], severity="MEDIUM", fid="A")
    claim = {"id": "SEC-001", "title": "left-pad is exploitable here", "severity": "CRITICAL",
             "confidence": "CERTAIN", "panel": "security", "category": "auth",
             "location": {"file": "package-lock.json", "line_start": 1}}
    rows, _ = corroborate.prepare_for_queue([advisory, claim], None)
    assert sorted(row["id"] for row in rows) == ["A", "SEC-001"]
    assert not any(row.get(corroborate.ABSORBED_FIELD) for row in rows)


def test_a_claim_at_a_code_scanners_line_still_merges_with_it():
    scanner = {"id": "SG-1", "source": "tool:semgrep", "title": "sqli", "severity": "MEDIUM",
               "confidence": "CERTAIN", "panel": "security", "category": "injection",
               "location": {"file": "app.py", "line_start": 3}, "tool_evidence": {"rule_id": "R"}}
    claim = {"id": "SEC-001", "title": "sql injection", "severity": "HIGH", "confidence": "CERTAIN",
             "panel": "security", "category": "auth", "location": {"file": "app.py", "line_start": 3}}
    rows, _ = corroborate.prepare_for_queue([scanner, claim], None)
    assert [row["id"] for row in rows] == ["SEC-001"]


# ---- one place builds the key ------------------------------------------------------------

def _calls(path, names):
    with open(path, encoding="utf-8") as fh:
        tree = ast.parse(fh.read())
    found = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            func = node.func
            name = func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", None)
            if name in names:
                found.add(name)
    return found


def test_only_the_grouping_module_reads_an_advisory_record():
    """The design's own tripwire: a second place that builds a key from a record's
    fields is the fault this issue was opened for."""
    readers = {}
    for folder, _dirs, files in os.walk(_SKILL):
        for name in files:
            if name.endswith(".py"):
                path = os.path.join(folder, name)
                found = _calls(path, {"advisory_record", "has_release_identity", "release_key"})
                if found:
                    readers[os.path.relpath(path, _SKILL)] = found
    writers = {os.path.join("tools", name) for name in (
        "base.py", "osv_scanner.py", "cargo_audit.py", "pip_audit.py", "bundler_audit.py",
        "npm_audit.py", "dependency_check.py", "sarif_utils.py")}
    # The adapters call the WRITER of the same name (`tools.base.advisory_record`).
    assert {path for path in readers if path not in writers} == {"advisory_groups.py", "evidence.py"}
    assert readers["evidence.py"] == {"advisory_record"}      # its own drop of an unreadable one
    for path in writers & set(readers):
        assert readers[path] == {"advisory_record"}, path

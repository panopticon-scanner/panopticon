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
    assert groups.group_of(c) == "adv-" + groups.release_digest("npm", "left-pad", ("raw", "1.0.0"), "CVE-3")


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
    assert group == "adv-" + groups.release_digest("npm", "left-pad", ("raw", "1.0.0"), "CVE-1")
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
    assert groups.release_key(a["tool_evidence"]["advisory_record"]) == ("PyPI", "left-pad", ("raw", "Banana"))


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
    assert groups.group_of(a) == "adv-" + groups.release_digest("npm", "left-pad", ("raw", "1.0.0"), "CVE-1")
    assert groups.GROUP_FIELD not in a


# ---- the three collapse stages read it ---------------------------------------------------

def _one_release_two_scanners(file_b="Cargo.lock"):
    """Two scanners that name one advisory by two rule ids, under a common alias."""
    return [_f("osv-scanner", ["GHSA-1", "CVE-1"], ecosystem="crates.io", file="Cargo.lock",
               rule="GHSA-1", fid="A"),
            _f("cargo-audit", ["RUSTSEC-1", "CVE-1"], ecosystem="crates.io", file=file_b,
               rule="RUSTSEC-1", fid="B")]


@pytest.mark.parametrize("ecosystem", [None, "npm"])
@pytest.mark.parametrize("dropped", [["ids"], ["scanner_location"],
                                     ["ecosystem", "ids", "package", "scanner_location", "version"]])
def test_what_the_writer_dropped_is_no_part_of_a_group(ecosystem, dropped):
    """#3846 gate 1: `dropped` says what a record does not carry, not what the
    advisory is. With it or without, a record is in the group it was in before the
    key existed: by its release, and with no ecosystem by the whole record."""
    def pair(said):
        both = [_f("cargo-audit", ["CVE-1"], ecosystem=ecosystem, fid="A"),
                _f("cargo-audit", ["CVE-1"], ecosystem=ecosystem, fid="B")]
        if said:
            both[1]["tool_evidence"]["advisory_record"]["dropped"] = said
        return both
    before, after = _groups(pair(None)), _groups(pair(dropped))
    assert before == after and len(set(after)) == 1
    rows, _ = corroborate.prepare_for_queue(pair(dropped), None)
    assert len(rows) == 1
    # What the record does carry still tells two apart.
    apart = pair(dropped)
    apart[1]["tool_evidence"]["advisory_record"]["version"] = "2.0.0"
    assert len(set(_groups(apart))) == 2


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
                found = _calls(path, {"advisory_record", "advisory_release",
                                      "advisory_names_whole",
                                      "has_release_identity", "release_key",
                                      "carried_advisory_text"})
                if found:
                    readers[os.path.relpath(path, _SKILL)] = found
    writers = {os.path.join("tools", name) for name in (
        "base.py", "osv_scanner.py", "cargo_audit.py", "pip_audit.py", "bundler_audit.py",
        "npm_audit.py", "dependency_check.py", "sarif_utils.py")}
    # The adapters call the WRITER of the same name (`tools.base.advisory_record`).
    assert {path for path in readers if path not in writers} == {
        "advisory_groups.py", "evidence.py", "first_party_advisory.py"}
    assert readers["evidence.py"] == {"advisory_record"}      # its own drop of an unreadable one
    # #3824: the first-party marker reads a Trivy record's package and version, to
    # compare them with a lock's own entry (`evidence.advisory_release`, which keeps
    # the record's field names in `evidence.py`), and asks whether redaction touched
    # the record. It builds no key from either, and the grouping module imports it,
    # so it cannot read them through that module.
    assert readers["first_party_advisory.py"] == {
        "advisory_release", "advisory_names_whole", "carried_advisory_text"}
    for path in writers & set(readers):
        assert readers[path] == {"advisory_record"}, path


# ---- #3835 gate run 1 -------------------------------------------------------------------

def _pypi(version, fid):
    return _f("pip-audit", ["PYSEC-1"], ecosystem="PyPI", version=version, fid=fid)


def test_a_version_written_as_a_pep_440_key_is_not_that_version():
    """`1.0` was compared as the repr of its key, beside versions kept as written."""
    from scripts import first_party_advisory
    spelled = repr(first_party_advisory.pep440_keyed("1.0")[0])
    assert spelled == "(0, (1,), None, None, None, None)"
    a, b = _pypi("1.0", "A"), _pypi(spelled, "B")
    assert _partition([a, b]) == [["A"], ["B"]]
    first, second = (groups.release_key(f["tool_evidence"]["advisory_record"]) for f in (a, b))
    assert first == ("PyPI", "left-pad", (groups.PEP440, spelled))
    assert second == ("PyPI", "left-pad", (groups.RAW, spelled))
    assert groups.queue_id(groups.group_of(a)) != groups.queue_id(groups.group_of(b))
    # ... and the queue asks about each.
    queue, _cut = evidence.verify_queue_and_cut([a, b], None)
    assert len(evidence.slots(queue)) == 2


def test_the_kind_of_version_is_part_of_the_digest():
    assert groups.release_digest("PyPI", "p", (groups.PEP440, "x"), "CVE-1") \
        != groups.release_digest("PyPI", "p", (groups.RAW, "x"), "CVE-1")
    # No two splits of the same text agree either.
    assert groups.release_digest("PyPI", "p", (groups.RAW, "x1"), "CVE-1") \
        != groups.release_digest("PyPI", "p", (groups.RAW, "x"), "1CVE-1")


_TOKEN_A, _TOKEN_B = "ghp_" + "A" * 24, "ghp_" + "B" * 24


def _masked_change(field, token):
    """`_f` arguments that put `token` in one of the fields an advisory is told by."""
    return {"version": {"version": "1.0+%s" % token},
            "package": {"package": "pad-%s" % token},
            "ids": {"ids": ["CVE-1", "X-%s" % token]},
            "file": {"file": "%s/package-lock.json" % token},
            "rule": {"rule": "R-%s" % token},
            "scanner_location": {"location": "/src/%s/package-lock.json" % token}}[field]


def _told_by(field, token, fid):
    change = dict({"ids": ["CVE-1"]}, **_masked_change(field, token))
    return _f("osv-scanner", change.pop("ids"), fid=fid, **change)


@pytest.mark.parametrize("field", ["version", "package", "ids", "file", "rule",
                                   "scanner_location"])
def test_two_records_that_redaction_made_alike_are_two_groups(field):
    """Synthesis redacts before it groups: two tokens are one mask by then."""
    from scripts import redact
    findings = redact.redact_tree([_told_by(field, _TOKEN_A, "A"), _told_by(field, _TOKEN_B, "B")])
    assert "ghp_" not in repr(findings) and "[REDACTED_TOKEN]" in repr(findings)
    without_ids = [dict(f, id="same") for f in findings]
    assert without_ids[0] == without_ids[1]                # nothing left tells them apart
    plan = groups.assign(findings)
    first, second = (groups.group_of(f) for f in findings)
    assert first != second
    assert first.startswith("rec-") and second.startswith("rec-")
    assert groups.queue_id(first) != groups.queue_id(second)
    assert plan.masked_records == 2
    # Each is a row of its own and a slot of its own.
    rows = findings_mod.aggregate_tool_findings(findings)
    assert [row.get("occurrences") for row in rows] == [1, 1]
    queue, _cut = evidence.verify_queue_and_cut(rows, None)
    assert [entry["covers"] for entry in queue] == [["A"], ["B"]]
    assert len({entry["queue_id"] for entry in queue}) == 2


def test_a_record_that_redaction_would_still_change_is_joined_with_nothing():
    """The driver's list is not redacted: the same rule, read off the text."""
    a, b = _told_by("version", _TOKEN_A, "A"), _told_by("version", _TOKEN_A, "B")
    plan = groups.assign([a, b])
    assert groups.group_of(a) != groups.group_of(b)
    assert plan.masked_records == 2


def test_a_masked_record_is_not_joined_to_an_unmasked_one_of_the_same_release():
    from scripts import redact
    masked = redact.redact_tree(_f("osv-scanner", ["CVE-1", "X-%s" % _TOKEN_A], fid="M"))
    plain = _f("npm-audit", ["CVE-1"], fid="P")
    twin = _f("trivy", ["CVE-1"], fid="T")
    assert _partition([masked, plain, twin]) == [["M"], ["P", "T"]]


def test_an_unmasked_record_is_grouped_as_before_and_none_is_counted_masked():
    a = _f("osv-scanner", ["CVE-1"], fid="A")
    b = _f("npm-audit", ["CVE-1"], file="svc/package-lock.json", fid="B")
    plan = groups.assign([a, b])
    assert plan.masked_records == 0
    assert groups.group_of(a) == groups.group_of(b)
    assert groups.group_of(a).startswith("adv-")


def test_a_masked_marked_finding_stays_in_the_first_party_pool():
    from scripts import redact
    marked = redact.redact_tree(_told_by("version", _TOKEN_A, "M"))
    marked["tool_evidence"]["package_origin"] = evidence.FIRST_PARTY_PACKAGE_ORIGIN
    plain = redact.redact_tree(_told_by("version", _TOKEN_B, "P"))
    first, second = _groups([marked, plain])
    assert first.startswith("own-rec-") and second.startswith("rec-")
    assert groups.queue_id(first) != groups.queue_id(second)


def test_every_mask_redaction_writes_is_one_the_grouping_reads():
    """`_masked` reads a mask off the text, so every replacement has to carry it."""
    from scripts import redact
    for _pattern, replacement in redact._PATTERNS:
        if isinstance(replacement, str):
            assert groups._MASK in replacement, replacement
    samples = ["ghp_" + "a" * 36, "sk-" + "a" * 40, "Bearer " + "a" * 40, "AKIA" + "A" * 16,
               "xoxb-" + "1" * 12, "AIza" + "a" * 35, "GEMINI_API_KEY=" + "a" * 20,
               "glpat-" + "a" * 20, "npm_" + "a" * 36, "hf_" + "a" * 30, "pypi-" + "a" * 32,
               "postgres://user:" + "hunter2" + "@db.internal/x",
               "0f8fad5b-d9cb-469f-a165-70867728950e",
               "eyJhbGciOiJIUzI1NiJ9." + "eyJzdWIiOiIxIn0." + "c2lnbmF0dXJlc2lnbmF0dXJl",
               "%s\nabc\n%s" % tuple("-----%s RSA PRIVATE %s-----" % (edge, "KEY")
                                        for edge in ("BEGIN", "END"))]
    for sample in samples:
        masked = redact.redact(sample)
        assert masked != sample, sample
        assert groups._MASK in masked, masked


def _naive_plan(findings):
    """The release rule as it was first written, one rescan per group taken."""
    out = {}
    pools: dict = {}
    for finding in findings:
        record = evidence.advisory_record(finding)
        pools.setdefault(groups.release_key(record), []).append(finding)
    for release, members in pools.items():
        left = list(members)
        while left:
            held: dict = {}
            for finding in left:
                for one in evidence.advisory_record(finding)["ids"]:
                    held[one] = held.get(one, 0) + 1
            common = min(held, key=lambda one: (-held[one], one))
            taken = [f for f in left if common in evidence.advisory_record(f)["ids"]]
            for finding in taken:
                out[finding["id"]] = "adv-" + groups.release_digest(*release, common)
            left = [f for f in left if f not in taken]
    return out


def test_the_one_pass_release_rule_decides_what_the_rescan_decided():
    rng = random.Random(3835)
    for _round in range(200):
        names = ["CVE-%d" % n for n in range(rng.randint(1, 7))]
        findings = [_f("t%d" % n, rng.sample(names, rng.randint(1, min(3, len(names)))),
                       version=rng.choice(["1.0.0", "2.0.0"]), fid="F%d" % n)
                    for n in range(rng.randint(1, 14))]
        rng.shuffle(findings)
        groups.assign(findings)
        assert {f["id"]: groups.group_of(f) for f in findings} == _naive_plan(findings)


def test_grouping_one_release_is_not_the_square_of_its_advisories():
    """8,000 one-id advisories of one release took 18 seconds: each group taken
    recounted every record left. Counted here in id reads, not in seconds."""
    def cost(size):
        findings = [_f("osv-scanner", ["CVE-%05d" % n], fid="F%d" % n) for n in range(size)]
        reads = [0]

        class Counting(list):
            def __iter__(self):
                reads[0] += 1
                return super().__iter__()

        for finding in findings:
            record = finding["tool_evidence"]["advisory_record"]
            record["ids"] = Counting(record["ids"])
        carrying = [(finding, finding["tool_evidence"]["advisory_record"]) for finding in findings]
        original = evidence.advisory_record
        by_id = {id(finding): record for finding, record in carrying}
        evidence.advisory_record = lambda finding: by_id.get(id(finding), None)
        try:
            plan = groups._plan(findings)
        finally:
            evidence.advisory_record = original
        assert len(set(plan.groups.values())) == size
        return reads[0]

    small, large = cost(200), cost(2000)
    assert large <= small * 12, (small, large)            # ten times the size, linear cost



def test_a_masked_artifact_name_is_enough_to_stand_alone():
    """The artifact a finding is keyed by is not in its record."""
    from scripts import redact
    pair = [_f("dependency-check", ["CVE-1"], fid="A"), _f("dependency-check", ["CVE-1"], fid="B")]
    for finding, token in zip(pair, (_TOKEN_A, _TOKEN_B)):
        finding["tool_evidence"]["package_name"] = "pad-%s.jar" % token
    pair = redact.redact_tree(pair)
    assert pair[0]["tool_evidence"]["advisory_record"]["package"] == "left-pad"
    assert _partition(pair) == [["A"], ["B"]]


# ---- #3835 gate run 2 -------------------------------------------------------------------

def _unreadable_once_masked(version, fid):
    """A record with two aliases that are different tokens: one mask twice, once redacted."""
    from scripts import redact
    finding = redact.redact_tree(_f("osv-scanner", ["CVE-1", "X-" + _TOKEN_A, "X-" + _TOKEN_B],
                                    version=version, rule="CVE-1", fid=fid))
    assert finding["tool_evidence"]["advisory_record"]["ids"].count("X-[REDACTED_TOKEN]") == 2
    assert evidence.advisory_record(finding) is None
    return finding


def test_a_record_redaction_made_unreadable_is_still_joined_with_nothing():
    a, b = _unreadable_once_masked("1.0", "A"), _unreadable_once_masked("2.0", "B")
    plan = groups.assign([a, b])
    first, second = groups.group_of(a), groups.group_of(b)
    assert first and second and first != second
    assert first.startswith("rec-") and groups.queue_id(first) != groups.queue_id(second)
    assert plan.masked_records == 2
    rows = findings_mod.aggregate_tool_findings([a, b])
    assert [(row["id"], row["occurrences"]) for row in rows] == [("A", 1), ("B", 1)]
    queue, _cut = evidence.verify_queue_and_cut(rows, None)
    assert [entry["covers"] for entry in queue] == [["A"], ["B"]]


def test_an_unreadable_record_that_holds_no_mask_has_no_group():
    finding = _f("osv-scanner", ["CVE-2", "CVE-1"], fid="A")
    finding["tool_evidence"]["advisory_record"]["ids"] = ["CVE-2", "CVE-1"]      # not sorted
    assert evidence.advisory_record(finding) is None
    finding[groups.GROUP_FIELD] = "adv-0123456789abcdef"
    plan = groups.assign([finding])
    assert plan.groups == {} and groups.GROUP_FIELD not in finding
    assert groups.group_of(finding) is None


@pytest.mark.parametrize("record", [{"kind": "vulnerability", "[REDACTED_TOKEN]": "x"},
                                    ["CVE-1", "[REDACTED_TOKEN]"], "[REDACTED_TOKEN]",
                                    {"kind": "vulnerability", "ids": [["[REDACTED_TOKEN]"]]}])
def test_a_mask_anywhere_in_what_a_finding_carries_as_its_record_is_read(record):
    finding = _f("osv-scanner", ["CVE-1"], fid="A")
    finding["tool_evidence"]["advisory_record"] = record
    assert evidence.advisory_record(finding) is None
    assert groups.group_of(finding).startswith("rec-")


def test_a_finding_that_carries_no_record_has_no_group_whatever_it_holds():
    """A secret scanner's finding is full of masks, and is no advisory."""
    finding = _f("gitleaks", ["CVE-1"], rule="[REDACTED_TOKEN]", fid="A")
    del finding["tool_evidence"]["advisory_record"]
    finding[groups.GROUP_FIELD] = "rec-0123456789abcdef"
    assert groups.group_of(finding) is None
    agent = dict(_f("osv-scanner", ["CVE-1", "[REDACTED_TOKEN]"], fid="B"), source="agent")
    agent[groups.GROUP_FIELD] = "rec-0123456789abcdef"
    assert evidence.carried_advisory_text(agent) is None and groups.group_of(agent) is None


def test_a_masked_record_is_not_counted_toward_another_groups_bound():
    """Compared with nothing: its ids join no connected group."""
    from scripts import redact
    shared = ["CVE-%02d" % n for n in range(20)]
    masked = redact.redact_tree(_f("t0", shared[:10] + ["X-" + _TOKEN_A], fid="M"))
    left = _f("t1", shared[:17], fid="L")
    right = _f("t2", shared[3:] + ["CVE-90", "CVE-91", "CVE-92", "CVE-93", "CVE-94", "CVE-95",
                                   "CVE-96", "CVE-97", "CVE-98", "CVE-99", "CVE-A0", "CVE-A1"],
               fid="R")
    plan = groups.assign([masked, left, right])
    assert plan.over_bound_groups == 0 and plan.masked_records == 1
    assert groups.group_of(left) == groups.group_of(right)


@pytest.mark.parametrize("plain, folded", [("1.0+k", "1.0+\u212a"), ("1.0", "1.0\u2003"),
                                           ("1.0", "\uff11.0"), ("1.0rc1", "1.0\u212ac1")])
def test_a_pypi_version_that_is_not_ascii_is_compared_as_written(plain, folded):
    """Lower-casing folds a Kelvin sign to `k`; the key was made after that."""
    a, b = _pypi(plain, "A"), _pypi(folded, "B")
    assert _partition([a, b]) == [["A"], ["B"]]
    key = groups.release_key(b["tool_evidence"]["advisory_record"])
    assert key == ("PyPI", "left-pad", (groups.RAW, folded))
    assert groups.release_key(a["tool_evidence"]["advisory_record"])[2][0] in (groups.PEP440,
                                                                               groups.RAW)
    queue, _cut = evidence.verify_queue_and_cut([a, b], None)
    assert len(evidence.slots(queue)) == 2


def test_a_pypi_name_that_is_not_ascii_is_compared_as_written():
    a = _f("pip-audit", ["PYSEC-1"], ecosystem="PyPI", package="package", fid="A")
    b = _f("osv-scanner", ["PYSEC-1"], ecosystem="PyPI", package="pac\u212aage", fid="B")
    assert _partition([a, b]) == [["A"], ["B"]]
    assert groups.release_key(b["tool_evidence"]["advisory_record"])[1] == "pac\u212aage"


def test_a_normalised_pypi_version_is_one_packaging_accepts_as_written():
    """The key is used only for a version `packaging` reads, and agrees with it on
    which spellings are one release."""
    version = pytest.importorskip("packaging.version")
    spellings = ["1.0", "1.0.0", "v1.0", " 1.0 ", "1.0+k", "1.0+K", "1.0+\u212a", "1.0\u2003",
                 "\uff11.0", "1.0rc1", "1.0-RC1", "1.0\u212ac1", "1!1.0", "1.0.post1", "1.0-1",
                 "1.0.dev0", "Banana", "1.0+a.b", "1.0+a-b", "1.0+a_b", "2.0", "1..0", ""]
    keyed = {}
    for spelling in spellings:
        if not spelling:
            continue
        key = groups.release_key(_pypi(spelling, "A")["tool_evidence"]["advisory_record"])[2]
        try:
            parsed = version.Version(spelling)
        except version.InvalidVersion:
            parsed = None
        if key[0] == groups.PEP440:
            assert parsed is not None and spelling.isascii(), spelling
            keyed[spelling] = (key, parsed)
        else:
            assert key == (groups.RAW, spelling)
    assert len(keyed) >= 12
    for (one, (key_one, parsed_one)), (two, (key_two, parsed_two)) in itertools.combinations(
            keyed.items(), 2):
        assert (key_one == key_two) == (parsed_one == parsed_two), (one, two)


def test_a_digest_frames_each_part_by_its_length():
    """`npm` + `foo0:bar` and `npm0:foo` + `bar` spell one text under a fixed frame."""
    assert groups._digest("npm", "foo0:bar") != groups._digest("npm0:foo", "bar")
    assert groups._digest("3:npm", "x") != groups._digest("npm", "x")
    a = _f("t1", ["CVE-1"], ecosystem="npm", package="foo0:bar", fid="A")
    b = _f("t2", ["CVE-1"], ecosystem="npm0:foo", package="bar", fid="B")
    assert _partition([a, b]) == [["A"], ["B"]]
    assert groups.queue_id(groups.group_of(a)) != groups.queue_id(groups.group_of(b))
    queue, _cut = evidence.verify_queue_and_cut([a, b], None)
    assert len(evidence.slots(queue)) == 2


def test_only_a_record_whose_adapter_counted_its_ids_is_counted():
    counted = _f("osv-scanner", [], fid="C")
    counted["tool_evidence"]["advisory_record"]["ids_over_bound"] = 40
    assert evidence.advisory_record(counted) is not None
    plan = groups.assign([counted, _f("t1", ["CVE-1"], fid="A"), _f("t2", ["CVE-2"], fid="B")])
    assert plan.counted_records == 1


def test_no_fixed_frame_tells_two_splits_of_one_text_apart():
    for frame in range(12):
        assert groups._digest("x", "y%d:z" % frame) != groups._digest("x%d:y" % frame, "z"), frame


def test_a_masked_finding_keeps_its_group_when_it_is_grouped_again():
    """The stamp is not part of what the finding is."""
    from scripts import redact
    findings = redact.redact_tree([_told_by("version", _TOKEN_A, "A"),
                                   _told_by("version", _TOKEN_B, "B")])
    first = _groups(findings)
    assert _groups(findings) == first and _groups(findings[::-1]) == first[::-1]


def test_the_driver_and_synthesis_give_a_masked_finding_one_group():
    """The driver's scanner findings are not redacted and synthesis's are."""
    from scripts import redact
    raw = _told_by("version", _TOKEN_A, "A")
    assert _groups([raw]) == _groups([redact.redact_tree(raw)])


# ---- #3765: a record located outside the scan mount is a pool of its own ---------------------

def _outside(finding, value="outside"):
    finding["tool_evidence"]["uri_base"] = value
    return finding


def test_an_outside_record_is_never_grouped_with_one_in_the_tree():
    inside = _f("osv-scanner", ["CVE-1"], ecosystem="crates.io", fid="I")
    outside = _outside(_f("osv-scanner", ["CVE-1"], ecosystem="crates.io", fid="O"))
    first, second = _groups([inside, outside])
    assert first.startswith("adv-") and second.startswith("out-adv-")
    assert groups.queue_id(first) != groups.queue_id(second)
    assert first == only(_groups([_f("osv-scanner", ["CVE-1"], ecosystem="crates.io")]))
    queue, _cut = evidence.verify_queue_and_cut([inside, outside], None)
    assert [entry["covers"] for entry in queue] == [["I"], ["O"]]


def test_two_outside_records_of_one_release_are_one_group():
    a = _outside(_f("osv-scanner", ["CVE-1", "GHSA-1"], fid="A"))
    b = _outside(_f("npm-audit", ["CVE-1"], file="svc/package-lock.json", fid="B"))
    first, second = _groups([a, b])
    assert first == second and first.startswith("out-adv-")


@pytest.mark.parametrize("value", ["outside", "", None, 0, "inside"])
def test_any_value_of_the_flag_is_outside_as_the_marker_reads_it(value):
    finding = _outside(_f("osv-scanner", ["CVE-1"], fid="O"), value)
    assert evidence.located_outside(finding) is True
    assert groups.group_of(finding).startswith("out-adv-")


def test_the_outside_pool_holds_for_a_record_that_is_not_one_release_and_for_a_mark():
    inside = _f("trivy", ["CVE-1"], ecosystem=None, fid="I")
    outside = _outside(_f("trivy", ["CVE-1"], ecosystem=None, fid="O"))
    first, second = _groups([inside, outside])
    assert first.startswith("rec-") and second.startswith("out-rec-")
    assert groups.queue_id(first) != groups.queue_id(second)
    # The marker never marks an outside record; if one were, it is still its own pool.
    both = _outside(_f("osv-scanner", ["CVE-1"], marked=True, fid="B"))
    assert only(_groups([both])).startswith("own-out-adv-")


def test_only_a_scanner_finding_is_located_outside():
    agent = dict(_outside(_f("osv-scanner", ["CVE-1"], fid="A")), source="agent")
    assert evidence.located_outside(agent) is False
    assert evidence.located_outside(_f("osv-scanner", ["CVE-1"])) is False
    assert evidence.located_outside({"source": "tool:osv-scanner", "tool_evidence": None}) is False

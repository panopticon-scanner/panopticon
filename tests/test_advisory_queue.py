"""#3773 PR B: the verify queue and verdict binding for scanner advisories.

One advisor slot per advisory group, whatever the number of rows it has. The slot's
id is a digest of what the records are, never an ordinal. Its answer is for exactly
the findings the entry covers."""
import contextlib
import io
import json
import os
import random
import re
import tempfile

import pytest

import scripts.advisory_groups as groups
import scripts.dispatch as dispatch
import scripts.evidence as evidence
import scripts.synth.findings as findings_mod
import scripts.synth.integrity as integrity_mod
import scripts.synth.report as report_mod
import scripts.synthesize as synthesize
from scripts.phases import runio, verify, verify_tools
from scripts.phases import synthesize as synthesize_phase
from tests._test_helpers import adopt_panopticon, only
from tests.test_advisory_groups import _f
from tests.test_driver_tool_verify import RUN_ID, _ToolVerifyBase

QUEUE_ID = re.compile(r"\A[0-9a-f]{16}\Z")


def _pair(**change):
    """One release under one common id, reported at two files."""
    return [_f("osv-scanner", ["GHSA-1", "CVE-1"], file="svc/package-lock.json", fid="A", **change),
            _f("osv-scanner", ["GHSA-1", "CVE-1"], file="package-lock.json", fid="B", **change)]


def _claim(fid="SEC-001", file="app.py", line=3, severity="HIGH"):
    return {"id": fid, "title": "auth bypass %s" % fid, "severity": severity, "confidence": "CERTAIN",
            "panel": "security", "category": "auth", "location": {"file": file, "line_start": line}}


def _queue(findings, max_verify=None):
    groups.assign(findings)
    return evidence.verify_queue_and_cut(findings, max_verify)


# ---- one slot per group ----------------------------------------------------------------

def test_one_release_at_two_files_is_one_slot_that_covers_both():
    entries, cut = _queue(_pair())
    assert cut == []
    assert [(e["finding"]["id"], e["asks"], e["covers"]) for e in entries] \
        == [("A", "A", ["A", "B"]), ("B", "A", ["A", "B"])]
    assert len({e["queue_id"] for e in entries}) == 1
    assert [e["finding"]["id"] for e in evidence.slots(entries)] == ["A"]
    assert [evidence.is_lead(e) for e in entries] == [True, False]


def test_an_advisory_queue_id_is_its_groups_digest_and_never_an_ordinal():
    pair = _pair()
    entries, _ = _queue(pair)
    queue_id = only(sorted({e["queue_id"] for e in entries}))
    assert QUEUE_ID.match(queue_id)
    assert queue_id == groups.release_digest("npm", "left-pad", ("raw", "1.0.0"), "CVE-1")
    assert queue_id == groups.queue_id(groups.group_of(pair[0])) == evidence.queue_key(pair[0])
    # Not the fingerprint, which an answer saved before this change is filed under.
    assert queue_id not in {evidence.finding_fingerprint(f) for f in pair}


def test_two_advisories_with_one_fingerprint_get_no_ordinal():
    """Before: `<fingerprint>` and `<fingerprint>-1`, by sort order."""
    same_rule = [_f("osv-scanner", ["CVE-1"], line=3, fid="A"),
                 _f("osv-scanner", ["CVE-1"], line=9, version="2.0.0", fid="B")]
    assert len({evidence.finding_fingerprint(f) for f in same_rule}) == 1
    entries, _ = _queue(same_rule)
    assert all(QUEUE_ID.match(e["queue_id"]) for e in entries)
    assert len({e["queue_id"] for e in entries}) == 2


def test_the_queue_ids_do_not_depend_on_input_order():
    findings = _pair() + [_f("cargo-audit", ["RUSTSEC-1"], ecosystem="crates.io", fid="C"),
                          _f("trivy", ["CVE-1"], ecosystem=None, fid="D"), _claim()]
    expected = {e["finding"]["id"]: (e["queue_id"], e.get("asks")) for e in _queue(findings)[0]}
    rng = random.Random(7)
    for _round in range(20):
        order = [dict(f) for f in findings]
        rng.shuffle(order)
        assert {e["finding"]["id"]: (e["queue_id"], e.get("asks"))
                for e in _queue(order)[0]} == expected


def test_a_finding_with_no_record_is_queued_as_before():
    claims = [_claim("SEC-001", line=3), _claim("SEC-001", line=9)]
    for claim in claims:
        claim["title"] = "one title"
    with contextlib.redirect_stderr(io.StringIO()):
        entries, _ = _queue(claims)
    fingerprint = evidence.finding_fingerprint(claims[0])
    assert [e["queue_id"] for e in entries] == [fingerprint, fingerprint + "-1"]
    assert all("covers" not in e and "asks" not in e and evidence.is_lead(e) for e in entries)
    assert evidence.queue_key(claims[0]) == fingerprint


def test_a_finding_with_no_record_keeps_its_ordinal_beside_an_advisory():
    """#3835 r1: an advisory no longer takes an ordinal, and its fingerprint is still
    counted, so a finding with no record that shares it is filed where it was."""
    advisory = _f("osv-scanner", ["CVE-1"], severity="CRITICAL", fid="A")
    bare = dict(_f("osv-scanner", ["CVE-1"], severity="LOW", line=9, fid="B"))
    bare["tool_evidence"] = {key: value for key, value in bare["tool_evidence"].items()
                             if key != "advisory_record"}
    fingerprint = evidence.finding_fingerprint(advisory)
    assert evidence.finding_fingerprint(bare) == fingerprint
    with contextlib.redirect_stderr(io.StringIO()):
        entries, _ = _queue([advisory, bare])
    ids = {e["finding"]["id"]: e["queue_id"] for e in entries}
    assert ids["B"] == fingerprint + "-1"
    assert QUEUE_ID.match(ids["A"]) and ids["A"] != fingerprint


def test_a_marked_finding_is_never_queued_and_never_covered():
    """Two scanners, one release, one marked: the unmarked one is queued alone."""
    marked = _f("osv-scanner", ["CVE-1"], ecosystem="crates.io", marked=True, fid="M")
    plain = _f("cargo-audit", ["CVE-1"], ecosystem="crates.io", file="svc/Cargo.lock", fid="P")
    for order in ([marked, plain], [plain, marked]):
        entries, cut = _queue(order)
        assert cut == []
        assert [(e["finding"]["id"], e["covers"]) for e in entries] == [("P", ["P"])]


# ---- the cap ------------------------------------------------------------------------------

def test_the_cap_counts_slots_not_findings():
    findings = _pair(severity="CRITICAL") + [_claim(severity="LOW")]
    entries, cut = _queue(findings, max_verify=2)
    assert cut == [] and len(entries) == 3 and len(evidence.slots(entries)) == 2
    assert evidence.build_verify_queue(findings, max_verify=2)[1] == 0


def test_a_cut_slot_is_cut_whole():
    """Every finding a cut entry covers reads as cut, and none is in the queue."""
    findings = [_claim(severity="CRITICAL")] + _pair(severity="LOW")
    entries, cut = _queue(findings, max_verify=1)
    assert [e["finding"]["id"] for e in entries] == ["SEC-001"]
    assert sorted(f["id"] for f in cut) == ["A", "B"]
    assert evidence.build_verify_queue(findings, max_verify=1)[1] == 2


def test_a_cut_slot_reads_as_cut_in_the_report_and_holds_certification_back():
    findings = [_claim(severity="CRITICAL")] + _pair(severity="HIGH")
    report = _report(findings, {}, max_verify=1)
    stats = report["meta"]["coverage"]["verdicts"]
    assert (stats["queued"], stats["cut"], stats["cut_at_gate_level"]) == (1, 2, 2)
    assert {f["id"]: f["evidence"]["status"] for f in report["findings"]
            if f["id"] in "AB"} == {"A": "tool_reported", "B": "tool_reported"}
    assert any("cut from verification" in why for why in report["summary"]["grade_shortfalls"])


# ---- the file -----------------------------------------------------------------------------

def test_the_queue_file_is_schema_version_2_with_one_entry_per_slot():
    findings = _pair() + [_claim()]
    entries, cut = _queue(findings)
    with tempfile.TemporaryDirectory() as root:
        adopt_panopticon(root)
        path = os.path.join(root, ".panopticon", "verify-queue.json")
        evidence.write_verify_queue(entries, len(cut), path, run_id="r1")
        with open(path, encoding="utf-8") as fh:
            written = json.load(fh)
    assert written["schema_version"] == evidence.QUEUE_SCHEMA_VERSION == 2
    by_id = {entry["finding"]["id"]: entry for entry in written["entries"]}
    assert sorted(by_id) == ["A", "SEC-001"]
    assert by_id["A"]["covers"] == ["A", "B"]
    assert "covers" not in by_id["SEC-001"]
    assert not any(key.startswith("_") for entry in written["entries"] for key in entry["finding"])
    assert set(by_id["A"]) == {"queue_id", "priority", "finding", "covers"}


def _v1_queue(root, queue_id="0123456789abcdef"):
    """verify-queue.json as it was written before `schema_version`."""
    path = os.path.join(root, ".panopticon", "verify-queue.json")
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump({"version": "5.4.0", "run_id": "r1", "cut_by_max_verify": 0,
                   "entries": [{"queue_id": queue_id, "priority": 1,
                                "finding": {"id": "OSV-001", "title": "t",
                                            "location": {"file": "a.lock", "line_start": 1}}}]}, fh)
    return path


def test_a_queue_written_before_the_change_is_refused_by_synthesis_and_by_name():
    with tempfile.TemporaryDirectory() as root:
        _v1_queue(root)
        queue, invalid = integrity_mod.load_verify_queue(os.path.join(root, ".panopticon"))
    assert queue is None
    assert invalid == ("verify queue is not schema_version 2 (it was written by another version); "
                       "run --emit-verify-queue again")


def test_a_queue_written_before_the_change_is_never_rendered_into_advisor_prompts():
    with tempfile.TemporaryDirectory() as root:
        path = _v1_queue(root)
        out = os.path.join(root, "prompts")
        with pytest.raises(ValueError, match="is not schema_version 2"):
            dispatch.render_advisor_prompts(path, out, review_root=root)
        assert not os.path.isdir(out) or os.listdir(out) == []


def test_the_rendered_prompt_tells_the_advisor_what_its_answer_covers():
    findings = _pair() + [_claim()]
    entries, cut = _queue(findings)
    with tempfile.TemporaryDirectory() as root:
        adopt_panopticon(root)
        path = os.path.join(root, ".panopticon", "verify-queue.json")
        evidence.write_verify_queue(entries, len(cut), path, run_id="r1")
        written = dispatch.render_advisor_prompts(path, os.path.join(root, "prompts"),
                                                  review_root=root)
        prompts = {}
        for name in written:
            with open(name, encoding="utf-8") as fh:
                prompts[os.path.basename(name)[:-3]] = fh.read()
    covering = only(sorted({e["queue_id"] for e in entries if "covers" in e}))
    advisory = prompts[covering]
    assert "One answer for 2 findings" in advisory and '"covers": ["A", "B"]' in advisory
    claim = only([text for qid, text in prompts.items() if qid != covering])
    assert "One answer for 1 " not in claim and "\"covers\": [\"" not in claim


@pytest.mark.parametrize("covers", [[], "A", ["A", 7], {"A": 1}, 7])
def test_a_queue_entry_whose_covers_is_not_a_list_of_ids_is_not_rendered(covers):
    entries, cut = _queue(_pair())
    with tempfile.TemporaryDirectory() as root:
        adopt_panopticon(root)
        path = os.path.join(root, ".panopticon", "verify-queue.json")
        evidence.write_verify_queue(entries, len(cut), path, run_id="r1")
        with open(path, encoding="utf-8") as fh:
            document = json.load(fh)
        only(document["entries"])["covers"] = covers
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(document, fh)
        with pytest.raises(ValueError, match="`covers`"):
            dispatch.render_advisor_prompts(path, os.path.join(root, "prompts"), review_root=root)


@pytest.mark.parametrize("covers", [None, [], ["A"]])
def test_an_answer_for_one_finding_gets_no_covers_paragraph(covers):
    assert dispatch.covers_paragraph(covers) == ""


# ---- the echo -----------------------------------------------------------------------------

def _answer(**fields):
    return dict({"finding_id": "A", "verdict": "REJECTED", "reasoning": "not reachable"}, **fields)


def _bind(findings, answer):
    """The verdict each finding binds, by id, and what was recorded as misrouted."""
    entries, _ = _queue(findings)
    misrouted: list = []
    verdicts = {entries[0]["queue_id"]: answer}
    with contextlib.redirect_stderr(io.StringIO()):
        bound = {e["finding"]["id"]: evidence.match_verdict(e, verdicts, misrouted=misrouted)
                 for e in entries}
    return bound, misrouted


@pytest.mark.parametrize("covers", [["A", "B"], ["B", "A"]])
def test_an_answer_that_echoes_exactly_what_it_covers_binds_every_member(covers):
    answer = _answer(covers=covers)
    bound, misrouted = _bind(_pair(), answer)
    assert bound == {"A": answer, "B": answer} and misrouted == []


@pytest.mark.parametrize("covers", [
    None, [], ["A"], ["B"], ["A", "B", "C"], ["A", "C"], ["A", "B", "B"], ["A", "A"],
    "A,B", ["A", 7], [["A", "B"]], {"A": 1, "B": 1}, 2, True,
])
def test_an_answer_that_echoes_any_other_set_is_refused_whole(covers):
    """Never applied to the findings the two lists share."""
    answer = _answer() if covers is None else _answer(covers=covers)
    bound, misrouted = _bind(_pair(), answer)
    assert bound == {"A": None, "B": None}
    assert len(misrouted) == 1                       # said once, for the slot
    assert "covers" in only(misrouted)["reason"]
    assert only(misrouted)["queue_id"] == evidence.queue_key(_pair()[0])


@pytest.mark.parametrize("fields", [{"finding_id": "B", "covers": ["A", "B"]},
                                    {"finding_id": "C", "covers": ["A", "B"]},
                                    {"finding_id": None, "covers": ["A", "B"]}])
def test_the_answer_echoes_the_id_of_the_finding_its_advisor_was_handed(fields):
    bound, misrouted = _bind(_pair(), _answer(**fields))
    assert bound == {"A": None, "B": None} and len(misrouted) == 1


@pytest.mark.parametrize("fields", [{}, {"covers": []}, {"covers": ["A"]}])
def test_an_entry_that_covers_one_finding_needs_no_list(fields):
    alone = [_f("osv-scanner", ["CVE-1"], fid="A")]
    answer = _answer(**fields)
    assert _bind(alone, answer) == ({"A": answer}, [])


@pytest.mark.parametrize("covers", [["B"], ["A", "B"], "A", [7]])
def test_an_entry_that_covers_one_finding_refuses_another_list(covers):
    alone = [_f("osv-scanner", ["CVE-1"], fid="A")]
    bound, misrouted = _bind(alone, _answer(covers=covers))
    assert bound == {"A": None} and len(misrouted) == 1


def test_a_list_on_an_answer_about_a_finding_with_no_record_says_nothing():
    claim = _claim()
    answer = {"finding_id": "SEC-001", "verdict": "CONFIRMED", "reasoning": "r", "covers": ["X"]}
    assert _bind([claim], answer) == ({"SEC-001": answer}, [])
    assert evidence.covers_defect(None, answer) is None
    assert evidence.covers_defect(["A", "B"], None) is not None


# ---- through to the report ----------------------------------------------------------------

def _report(findings, verdicts, supplied=True, max_verify=None, run_id=None):
    with contextlib.redirect_stderr(io.StringIO()):
        return report_mod.build_report(report_mod.ReportInputs(
            run=report_mod.RunConfig(target="project", fail_on="high", max_verify=max_verify,
                                     timestamp="2026-12-04T00:00:00Z"),
            findings=findings_mod.FindingSet(findings=[dict(f) for f in findings],
                                             verdicts=verdicts, verdicts_supplied=supplied,
                                             verdict_run_id=run_id)))


def _statuses(report):
    rows = list(report["findings"]) + list(report.get("discarded_claims") or [])
    return {row["id"]: row["evidence"]["status"] for row in rows}


def _queue_id(findings):
    return only(sorted({e["queue_id"] for e in _queue([dict(f) for f in findings])[0]
                        if "covers" in e}))


@pytest.mark.parametrize("verdict, status", [("CONFIRMED", "tool_confirmed"),
                                             ("REJECTED", "rejected"),
                                             ("NEEDS_MORE_INFO", "needs_more_info")])
def test_one_answer_settles_every_row_it_covers(verdict, status):
    pair = _pair()
    report = _report(pair, {_queue_id(pair): _answer(verdict=verdict, covers=["A", "B"])})
    assert _statuses(report) == {"A": status, "B": status}
    stats = report["meta"]["coverage"]["verdicts"]
    assert (stats["queued"], stats["supplied"], stats["matched"], stats["unknown"],
            stats["misrouted"], stats["unanswered"]) == (1, 1, 1, 0, 0, 0)
    assert not any(groups.GROUP_FIELD in row for row in report["findings"])
    assert groups.GROUP_FIELD not in json.dumps(report)


def test_an_answer_for_another_set_settles_no_row_and_is_named():
    pair = _pair()
    report = _report(pair, {_queue_id(pair): _answer(covers=["A"])})
    assert _statuses(report) == {"A": "tool_reported", "B": "tool_reported"}
    stats = report["meta"]["coverage"]["verdicts"]
    assert (stats["matched"], stats["misrouted"], stats["unanswered"]) == (0, 1, 2)
    assert any("tool finding" in why for why in report["summary"]["grade_shortfalls"])


def test_an_answer_saved_before_the_change_is_refused_and_named():
    """Decision D. It is filed under the finding's fingerprint, as the queue id was."""
    pair = _pair()
    old = {evidence.finding_fingerprint(pair[0]): {"finding_id": "A", "verdict": "REJECTED",
                                                    "reasoning": "saved by 5.4"}}
    report = _report(pair, old)
    assert _statuses(report) == {"A": "tool_reported", "B": "tool_reported"}
    stats = report["meta"]["coverage"]["verdicts"]
    assert (stats["supplied"], stats["matched"], stats["unknown"], stats["unanswered"]) == (1, 0, 1, 2)
    assert any("unanswered" in why for why in report["summary"]["grade_shortfalls"])


def test_two_scanners_at_one_file_are_one_row_and_one_answer():
    same = [_f("osv-scanner", ["GHSA-1", "CVE-1"], ecosystem="crates.io", file="Cargo.lock",
               severity="CRITICAL", fid="A"),
            _f("cargo-audit", ["RUSTSEC-1", "CVE-1"], ecosystem="crates.io", file="Cargo.lock",
               severity="LOW", fid="B")]
    queue_id = _queue_id(findings_mod.aggregate_tool_findings([dict(f) for f in same]))
    assert queue_id == groups.release_digest("crates.io", "left-pad", ("raw", "1.0.0"), "CVE-1")
    report = _report(same, {queue_id: _answer(verdict="CONFIRMED")})
    assert _statuses(report) == {"A": "tool_confirmed"}
    assert only(report["findings"])["severity"] == "CRITICAL"


def test_a_rejection_holds_only_when_every_covered_hit_was_judged():
    """#3756 over a group: a REJECTED says every hit is safe. The advisor is handed the
    lead and can name its lines; a covered finding with several hits of its own has
    lines nobody named, so the rejection is held for the whole entry."""
    lead = _f("trivy", ["CVE-1"], file="a.lock", line=1, severity="CRITICAL", fid="A")
    other = [_f("trivy", ["CVE-1"], file="svc/a.lock", line=line, fid="B%d" % line)
             for line in (3, 9)]
    findings = [lead] + other
    prepared = findings_mod.aggregate_tool_findings([dict(f) for f in findings])
    assert sorted(f["id"] for f in prepared) == ["A", "B3"]
    entries, _ = _queue(prepared)
    assert [(e["finding"]["id"], e["asks"]) for e in entries] == [("A", "A"), ("B3", "A")]
    answer = _answer(covers=["A", "B3"], judged_loci=[1])
    report = _report(findings, {entries[0]["queue_id"]: answer})
    assert _statuses(report) == {"A": "needs_more_info", "B3": "needs_more_info"}
    # With one hit each, the same answer rejects both.
    single = [lead, other[0]]
    report = _report(single, {_queue_id(single): answer})
    assert _statuses(report) == {"A": "rejected", "B3": "rejected"}


def test_lines_an_advisor_names_are_lines_of_the_file_it_was_handed():
    """#3835 r1 F3: a covered finding in another file with hits at the SAME line
    numbers is not named by them."""
    lead = [_f("trivy", ["CVE-1"], file="a.lock", line=line, severity="CRITICAL", fid="A%d" % line)
            for line in (3, 9)]
    other = [_f("trivy", ["CVE-1"], file="svc/a.lock", line=line, fid="B%d" % line)
             for line in (3, 9)]
    findings = lead + other
    prepared = findings_mod.aggregate_tool_findings([dict(f) for f in findings])
    entries, _ = _queue(prepared)
    assert [(e["finding"]["id"], e["asks"]) for e in entries] == [("A3", "A3"), ("B3", "A3")]
    answer = _answer(finding_id="A3", covers=["A3", "B3"], judged_loci=[3, 9])
    report = _report(findings, {entries[0]["queue_id"]: answer})
    assert _statuses(report) == {"A3": "needs_more_info", "B3": "needs_more_info"}
    held = {row["id"]: row["evidence"].get("unjudged_loci") for row in report["findings"]}
    assert held["B3"] == [3, 9]
    # The lead alone, with every one of its lines named, is rejected.
    report = _report(lead, {_queue_id(findings_mod.aggregate_tool_findings(
        [dict(f) for f in lead])): _answer(finding_id="A3", judged_loci=[3, 9])})
    assert _statuses(report) == {"A3": "rejected"}


# ---- the resume disclosure ----------------------------------------------------------------

def test_an_answer_for_another_set_is_still_pending_on_resume():
    """#3835 r1 F2: `group_runner.pending_verdicts` reads `covers` as synthesis does."""
    import scripts.group_runner as group_runner
    entries, cut = _queue(_pair() + [_claim()])
    with tempfile.TemporaryDirectory() as root:
        adopt_panopticon(root)
        path = os.path.join(root, ".panopticon", "verify-queue.json")
        evidence.write_verify_queue(entries, len(cut), path, run_id="r1")
        with open(path, encoding="utf-8") as fh:
            queue = json.load(fh)
    group = only([e for e in queue["entries"] if "covers" in e])
    claim = only([e for e in queue["entries"] if "covers" not in e])
    base = {"run_id": "r1", "verdict": "CONFIRMED", "reasoning": "r"}

    def pending(answer, entry=group):
        verdicts = {entry["queue_id"]: dict(base, **answer)}
        return [e["queue_id"] for e in group_runner.pending_verdicts(queue, None, _verdicts=verdicts)
                if e["queue_id"] == entry["queue_id"]]

    assert pending({"finding_id": "A", "covers": ["A", "B"]}) == []
    assert pending({"finding_id": "A", "covers": ["B", "A"]}) == []
    for wrong in ({"finding_id": "A"}, {"finding_id": "A", "covers": []},
                  {"finding_id": "A", "covers": ["A"]}, {"finding_id": "A", "covers": ["A", "B", "C"]},
                  {"finding_id": "B", "covers": ["A", "B"]}):
        assert pending(wrong) == [group["queue_id"]], wrong
    assert pending({"finding_id": "SEC-001"}, claim) == []
    assert pending({"finding_id": "SEC-001", "covers": ["X"]}, claim) == []
    stats = group_runner.resume_stats([], queue, None, _verdicts={
        group["queue_id"]: dict(base, finding_id="A", covers=["A"])})
    assert stats["verify"] == {"total": 2, "done": 0, "pending": 2}


@pytest.mark.parametrize("covers", [[], "A", ["A", 7], {"A": 1}, 7, None])
def test_a_queue_entry_whose_covers_is_not_a_list_of_ids_is_never_done(covers):
    import scripts.group_runner as group_runner
    queue = {"run_id": "r1", "entries": [{"queue_id": "0123456789abcdef", "covers": covers,
                                          "finding": {"id": "A"}}]}
    answer = {"run_id": "r1", "finding_id": "A", "verdict": "CONFIRMED", "covers": covers}
    assert len(group_runner.pending_verdicts(queue, None,
                                             _verdicts={"0123456789abcdef": answer})) == 1


# ---- a member that comes back -------------------------------------------------------------

def test_an_advisory_that_comes_back_is_asked_under_its_groups_entry():
    """#3835 r1 F5. A merged member that returns as its own finding is queued again. An
    advisory returns under its group's id, answered by that entry's answer: no
    ordinal, and the echo its slot's advisor was given."""
    import scripts.synth.verdicts as verdicts_mod
    pair = _pair()
    entries, _ = _queue(pair)
    queue_id = entries[0]["queue_id"]
    member = _f("cargo-audit", ["GHSA-1", "CVE-1"], file="svc/package-lock.json", fid="M")
    groups.assign(pair + [member])
    assert evidence.queue_key(member) == queue_id
    taken = {e["queue_id"] for e in entries}
    entry = verdicts_mod._returning_entry(member, queue_id, entries, taken)
    assert entry == {"queue_id": queue_id, "priority": evidence.triage_priority(member),
                     "finding": member, "asks": "A", "covers": ["A", "B"]}
    assert not evidence.is_lead(entry)
    answer = _answer(covers=["A", "B"])
    assert evidence.match_verdict(entry, {queue_id: answer}) is answer
    # With no entry for its group in the queue (the slot was cut), it leads its own.
    alone = verdicts_mod._returning_entry(member, queue_id, [], set())
    assert (alone["queue_id"], alone["asks"], alone["covers"]) == (queue_id, "M", ["M"])
    # A finding with no record still takes its fingerprint and the first free ordinal.
    claim = _claim()
    fingerprint = evidence.finding_fingerprint(claim)
    taken = {fingerprint, fingerprint + "-1"}
    back = verdicts_mod._returning_entry(claim, fingerprint, entries, taken)
    assert back == {"queue_id": fingerprint + "-2", "priority": evidence.triage_priority(claim),
                    "finding": claim}
    assert fingerprint + "-2" in taken


# ---- no verdict directory -----------------------------------------------------------------

def test_a_run_that_emitted_a_queue_and_got_no_verdict_directory_is_not_certified():
    pair = _pair()
    report = _report(pair, {}, supplied=False, run_id="r1")       # the queue's run id was read
    stats = report["meta"]["coverage"]["verdicts"]
    assert stats["unanswered"] == 2
    assert any("unanswered" in why for why in report["summary"]["grade_shortfalls"])
    assert report["summary"]["coverage_certified"] is False


def test_a_run_with_no_verify_phase_is_still_not_measured():
    report = _report(_pair(), {}, supplied=False)
    assert report["meta"]["coverage"]["verdicts"]["unanswered"] is None
    assert not any("unanswered" in why for why in report["summary"]["grade_shortfalls"])


def test_both_passes_of_synthesize_agree_and_the_second_without_verdicts_is_not_certified(
        tmp_path, monkeypatch):
    """The emit pass writes the queue; the final pass is given no `--verdicts-dir`."""
    monkeypatch.chdir(tmp_path)
    adopt_panopticon(str(tmp_path))
    tools = tmp_path / "tools"
    tools.mkdir()
    (tools / "osv-scanner.json").write_text(json.dumps({"results": [
        {"source": {"path": "/src/%spackage-lock.json" % where}, "packages": [{
            "package": {"name": "left-pad", "version": "1.0.0", "ecosystem": "npm"},
            "vulnerabilities": [{"id": "GHSA-aaaa-bbbb-cccc", "aliases": ["CVE-2099-1"],
                                 "summary": "affected", "database_specific": {"severity": "CRITICAL"}}],
            "groups": []}]} for where in ("", "svc/")]}), encoding="utf-8")
    agent = tmp_path / "findings-g1-SEC.json"
    agent.write_text(json.dumps({"findings": []}), encoding="utf-8")
    common = ["--repo", "--target", "src", "--tools-dir", str(tools), "--fail-on", "high"]

    def call(argv):
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            return synthesize.main(argv)

    assert call(common + ["--emit-verify-queue", "--out", str(tmp_path / "unused.json"),
                          str(agent)]) == 0
    queue = json.loads((tmp_path / ".panopticon" / "verify-queue.json").read_text(encoding="utf-8"))
    entry = only(queue["entries"])
    assert queue["schema_version"] == 2 and len(entry["covers"]) == 2
    assert entry["finding"]["id"] in entry["covers"]
    out = tmp_path / "report.json"
    call(common + ["--out", str(out), str(agent)])
    report = json.loads(out.read_text(encoding="utf-8"))
    assert report["meta"]["coverage"]["verdicts"]["unanswered"] == 2
    assert report["summary"]["coverage_certified"] is False
    # ... and with the answer the queue asked for, both rows are settled.
    verdicts = tmp_path / "verdicts"
    verdicts.mkdir()
    (verdicts / ("%s.json" % entry["queue_id"])).write_text(json.dumps({
        "run_id": queue["run_id"], "finding_id": entry["finding"]["id"], "covers": entry["covers"],
        "verdict": "CONFIRMED", "reasoning": "reachable"}), encoding="utf-8")
    call(common + ["--verdicts-dir", str(verdicts), "--out", str(out), str(agent)])
    report = json.loads(out.read_text(encoding="utf-8"))
    assert sorted(_statuses(report).values()) == ["tool_confirmed", "tool_confirmed"]
    assert report["meta"]["coverage"]["verdicts"]["unanswered"] == 0


# ---- the driver's tool advisor ------------------------------------------------------------

class TestTheDriverAsksOnceForOneRelease(_ToolVerifyBase):
    """The driver builds its tool queue as synthesis does: one slot, one request, and
    an answer that names what it covers."""

    def _tree(self):
        d = self._repo([])
        for rel in ("package-lock.json", "svc/package-lock.json"):
            os.makedirs(os.path.dirname(os.path.join(d, rel)), exist_ok=True)
            with open(os.path.join(d, rel), "w", encoding="utf-8") as fh:
                fh.write("{}\n")
        with open(runio._pano(d, "tools", "osv-scanner.json"), "w", encoding="utf-8") as fh:
            json.dump({"results": [
                {"source": {"path": "/src/%spackage-lock.json" % where}, "packages": [{
                    "package": {"name": "left-pad", "version": "1.0.0", "ecosystem": "npm"},
                    "vulnerabilities": [{"id": "GHSA-aaaa-bbbb-cccc", "aliases": ["CVE-2099-1"],
                                         "summary": "affected",
                                         "database_specific": {"severity": "CRITICAL"}}],
                    "groups": []}]} for where in ("", "svc/")]}, fh)
        runio._write_json(runio._pano(d, "tools-manifest.json"),
                          {"schema_version": 1, "run_id": RUN_ID,
                           "selected": ["semgrep", "osv-scanner"],
                           "produced": ["semgrep", "osv-scanner"], "missing": [],
                           "outputs": ["semgrep.sarif", "osv-scanner.json"]})
        runio._write_json(runio._pano(d, "groups.json"), {"mode": "repo", "groups": [
            {"name": "app", "files": ["src/app.py", "package-lock.json", "svc/package-lock.json"]}]})
        return d

    def _asked(self, d):
        with contextlib.redirect_stderr(io.StringIO()):
            return verify_tools._tool_verify_queue(d, self._manifest())

    def _answer(self, d, queue_id, **fields):
        os.makedirs(runio._pano(d, "verdicts"), exist_ok=True)
        with open(verify_tools._tool_verdict_out_file(d, queue_id), "w", encoding="utf-8") as fh:
            json.dump(dict({"verdict": "CONFIRMED", "reasoning": "reachable"}, **fields), fh)

    def _tools(self, d):
        with contextlib.redirect_stderr(io.StringIO()):
            synthesize_phase.synthesize_execute(d, self._manifest())
        report = runio._load_json(runio._pano(d, "report.json"))
        return report, {f["id"]: f["evidence"]["status"] for f in report["findings"]
                        if evidence.is_tool_sourced(f)}

    def test_two_rows_of_one_release_are_one_tool_advisor(self):
        d = self._tree()
        queue_id, finding = only(self._asked(d))
        covers = verify_tools._covers(finding)
        self.assertTrue(QUEUE_ID.match(queue_id))
        self.assertEqual(2, len(covers))
        self.assertIn(finding["id"], covers)
        with self._bundle():
            verify.verify_execute(d, self._manifest())
        entry = only(runio._load_json(runio._pano(d, "dispatch-request.json"))["entries"])
        self.assertEqual((covers, finding["id"]), (entry["covers"], entry["finding_id"]))
        self.assertIn("One answer for 2 findings", entry["prompt"])
        self.assertIn('"covers": %s' % json.dumps(covers), entry["prompt"])
        # The controller's carriers are not part of the claim the advisor reads.
        self.assertNotIn(verify_tools.COVERS_FIELD, entry["prompt"])
        self.assertNotIn(groups.GROUP_FIELD, entry["prompt"])
        self.assertNotIn(groups.LABEL_FIELD, entry["prompt"])       # #3748

    def test_an_answer_that_names_what_it_covers_is_done_and_settles_both_rows(self):
        d = self._tree()
        queue_id, finding = only(self._asked(d))
        covers = verify_tools._covers(finding)
        self._answer(d, queue_id, finding_id=finding["id"], covers=covers)
        self.assertTrue(verify_tools._tool_verdict_done(d, queue_id, finding))
        self.assertTrue(verify_tools._verify_tools_done(d, self._manifest()))
        report, statuses = self._tools(d)
        self.assertEqual({one: "tool_confirmed" for one in covers}, statuses)
        self.assertEqual([], [why for why in report["summary"]["grade_shortfalls"]
                              if "tool finding" in why])

    def test_an_answer_for_another_set_is_not_done_and_settles_neither_row(self):
        d = self._tree()
        queue_id, finding = only(self._asked(d))
        covers = verify_tools._covers(finding)
        for wrong in (None, [], covers[:1], covers + ["X"]):
            with self.subTest(covers=wrong):
                fields = {"finding_id": finding["id"]}
                if wrong is not None:
                    fields["covers"] = wrong
                self._answer(d, queue_id, **fields)
                self.assertFalse(verify_tools._tool_verdict_done(d, queue_id, finding))
                ok, reason = verify_tools.echo_matches(
                    {"finding_id": finding["id"], "covers": covers}, fields)
                self.assertFalse(ok)
                self.assertIn("covers", reason)
                self.assertNotIn("X", reason)                   # fixed text: it echoes no id
                _report_doc, statuses = self._tools(d)
                self.assertEqual({one: "tool_reported" for one in covers}, statuses)

    def test_the_receipt_check_still_refuses_another_findings_id(self):
        self.assertEqual((True, ""), verify_tools.echo_matches({"finding_id": "A"},
                                                               {"finding_id": "A"}))
        ok, reason = verify_tools.echo_matches({"finding_id": "A", "covers": ["A", "B"]},
                                               {"finding_id": "B", "covers": ["A", "B"]})
        self.assertFalse(ok)
        self.assertIn("finding_id", reason)


# ---- a member's own verdict ---------------------------------------------------------------

def test_a_findings_own_verdict_is_its_groups_answer_by_the_same_echo_rule():
    """`verdicts._own_verdict` decides what a merged member comes back on. It reads an
    advisory group's answer by the rule `match_verdict` binds it with: the lead's id,
    and exactly the findings covered."""
    import scripts.synth.verdicts as verdicts_mod
    pair = _pair()
    entries, _ = _queue(pair)
    queue_id = entries[0]["queue_id"]
    slots = verdicts_mod._group_slots(entries)
    assert set(slots) == {queue_id}

    def own(finding, answer, run_id=None):
        fs = findings_mod.FindingSet(findings=pair, verdicts={queue_id: answer},
                                     verdicts_supplied=True, verdict_run_id=run_id)
        return verdicts_mod._own_verdict(fs, finding, queue_id, {}, slots)

    good = _answer(covers=["B", "A"])
    assert own(pair[0], good) is good and own(pair[1], good) is good
    for bad in (_answer(), _answer(covers=["A"]), _answer(covers=["A", "B", "C"]),
                _answer(finding_id="B", covers=["A", "B"])):
        assert own(pair[0], bad) is None and own(pair[1], bad) is None, bad
    assert own(pair[1], dict(good, run_id="r1"), run_id="r1") is not None
    assert own(pair[1], good, run_id="r1") is None
    # A finding with no record is still read by its own id.
    claim = _claim()
    fs = findings_mod.FindingSet(findings=[claim], verdicts={"q": {"finding_id": "SEC-001"}},
                                 verdicts_supplied=True)
    assert verdicts_mod._own_verdict(fs, claim, "q", {}, slots) == {"finding_id": "SEC-001"}
    assert verdicts_mod._own_verdict(fs, claim, "q", {}) == {"finding_id": "SEC-001"}


# ---- #3835 gate run 1 -------------------------------------------------------------------

def _no_record(fid, line, severity, marked):
    """A scanner finding with no advisory record: the keys it had before #3773."""
    finding = _f("osv-scanner", ["CVE-1"], fid=fid, line=line, severity=severity, marked=marked)
    del finding["tool_evidence"]["advisory_record"]
    assert groups.group_of(finding) is None
    return finding


@pytest.mark.parametrize("marked_first", [False, True])
@pytest.mark.parametrize("marked_is_worse", [True, False])
def test_with_no_record_the_first_party_mark_still_keeps_two_findings_apart(marked_first,
                                                                           marked_is_worse):
    """One rule, one package, one category, one file: a marked finding and an unmarked
    one are two rows. Merged, the row took the unmarked one's place in the queue and
    the marked CRITICAL no longer failed the gate."""
    worse, milder = ("CRITICAL", "LOW") if marked_is_worse else ("LOW", "CRITICAL")
    pair = [_no_record("PLAIN", 3, milder, False), _no_record("OWN", 9, worse, True)]
    if marked_first:
        pair.reverse()
    rows = findings_mod.aggregate_tool_findings([dict(f) for f in pair])
    assert sorted((row["id"], row["occurrences"]) for row in rows) == [("OWN", 1), ("PLAIN", 1)]
    report = _report(pair, {})
    assert _statuses(report) == {"OWN": "tool_confirmed", "PLAIN": "tool_reported"}
    assert {row["id"]: row["severity"] for row in report["findings"]} \
        == {"OWN": worse, "PLAIN": milder}
    # A confirmed first-party CRITICAL fails. An unanswered scanner CRITICAL cannot,
    # and it cannot pass either.
    assert report["summary"]["gate"] == ("FAIL" if marked_is_worse else "INCONCLUSIVE")


def test_every_entry_of_a_slot_shares_one_covers_list():
    """A copy for each entry was the square of the group's size: 535 MB at 8,000."""
    size = 8000
    findings = [_f("osv-scanner", ["CVE-1"], file="svc%d/package-lock.json" % n, fid="F%d" % n)
                for n in range(size)]
    entries, cut = _queue(findings)
    assert cut == [] and len(entries) == size
    assert len({entry["queue_id"] for entry in entries}) == 1
    assert len({id(entry["covers"]) for entry in entries}) == 1
    assert len(entries[0]["covers"]) == size


def test_the_queue_file_still_holds_its_own_copy_of_what_a_slot_covers(tmp_path):
    entries, cut = _queue(_pair())
    path = tmp_path / "verify-queue.json"
    evidence.write_verify_queue(entries, cut, str(path), run_id="r1")
    entry = only(json.loads(path.read_text(encoding="utf-8"))["entries"])
    assert entry["covers"] == ["A", "B"]
    assert entries[0]["covers"] == ["A", "B"]


@pytest.mark.parametrize("change", [{"run_id": None}, {"run_id": ""}, {"run_id": 7}, "absent"])
def test_a_queue_that_does_not_say_which_run_wrote_it_is_refused(tmp_path, change):
    entries, cut = _queue(_pair())
    path = tmp_path / "verify-queue.json"
    evidence.write_verify_queue(entries, cut, str(path), run_id="r1")
    assert integrity_mod.load_verify_queue(str(tmp_path))[1] is None
    document = json.loads(path.read_text(encoding="utf-8"))
    if change == "absent":
        del document["run_id"]
    else:
        document.update(change)
    path.write_text(json.dumps(document), encoding="utf-8")
    assert integrity_mod.load_verify_queue(str(tmp_path)) == (None, "verify queue has no run_id")


def _osv_capture(tools, packages, aliases=("CVE-2099-1",)):
    """`packages`: (name, version) or (name, version, severity), in the capture's order."""
    tools.mkdir(exist_ok=True)
    (tools / "osv-scanner.json").write_text(json.dumps({"results": [
        {"source": {"path": "/src/package-lock.json"}, "packages": [{
            "package": {"name": package[0], "version": package[1], "ecosystem": "npm"},
            "vulnerabilities": [{"id": "GHSA-aaaa-bbbb-cccc", "aliases": list(aliases),
                                 "summary": "affected",
                                 "database_specific": {"severity": (package[2:] or ("CRITICAL",))[0]}}],
            "groups": []} for package in packages]}]}), encoding="utf-8")


def _two_passes(tmp_path, monkeypatch, packages, aliases=("CVE-2099-1",)):
    """The emit pass of `synthesize`, then a function that runs the final pass."""
    monkeypatch.chdir(tmp_path)
    adopt_panopticon(str(tmp_path))
    tools = tmp_path / "tools"
    _osv_capture(tools, packages, aliases)
    agent = tmp_path / "findings-g1-SEC.json"
    agent.write_text(json.dumps({"findings": []}), encoding="utf-8")
    common = ["--repo", "--target", "src", "--tools-dir", str(tools), "--fail-on", "high"]
    out = tmp_path / "report.json"

    def call(argv):
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            return synthesize.main(argv)

    assert call(common + ["--emit-verify-queue", "--out", str(tmp_path / "unused.json"),
                          str(agent)]) == 0
    queue_path = tmp_path / ".panopticon" / "verify-queue.json"

    def final(verdicts_dir=None):
        extra = ["--verdicts-dir", str(verdicts_dir)] if verdicts_dir is not None else []
        code = call(common + extra + ["--out", str(out), str(agent)])
        return code, json.loads(out.read_text(encoding="utf-8"))

    return queue_path, final


@pytest.mark.parametrize("change", [{"run_id": None}, "absent"])
def test_a_run_whose_queue_lost_its_run_id_is_inconclusive_and_not_certified(
        tmp_path, monkeypatch, change):
    """Without the run id nothing said the run owed its findings an answer: every
    entry was unanswered and the report read certified."""
    queue_path, final = _two_passes(tmp_path, monkeypatch, [("left-pad", "1.0.0")])
    document = json.loads(queue_path.read_text(encoding="utf-8"))
    if change == "absent":
        del document["run_id"]
    else:
        document.update(change)
    queue_path.write_text(json.dumps(document), encoding="utf-8")
    _code, report = final()
    assert report["meta"]["integrity"]["invalid_verify_queue"] == "verify queue has no run_id"
    assert report["summary"]["coverage_certified"] is False
    assert report["summary"]["gate"] == "INCONCLUSIVE"


def test_two_versions_that_redaction_makes_alike_are_asked_about_apart(tmp_path, monkeypatch):
    """Both passes of `synthesize` over two releases whose versions hold different
    tokens. Redacted, they read alike; one slot for both let one answer settle two
    releases. Rejecting one leaves the other unanswered."""
    token_a, token_b = "ghp_" + "A" * 24, "ghp_" + "B" * 24
    queue_path, final = _two_passes(tmp_path, monkeypatch, [("left-pad", "1.0+" + token_a),
                                                            ("left-pad", "1.0+" + token_b)])
    text = queue_path.read_text(encoding="utf-8")
    assert "ghp_" not in text and "[REDACTED_TOKEN]" in text
    queue = json.loads(text)
    first, second = queue["entries"]
    assert first["queue_id"] != second["queue_id"]
    assert QUEUE_ID.match(first["queue_id"]) and QUEUE_ID.match(second["queue_id"])
    assert first["covers"] == [first["finding"]["id"]]
    assert second["covers"] == [second["finding"]["id"]]
    assert first["finding"]["id"] != second["finding"]["id"]
    verdicts = tmp_path / "verdicts"
    verdicts.mkdir()
    (verdicts / ("%s.json" % first["queue_id"])).write_text(json.dumps({
        "run_id": queue["run_id"], "finding_id": first["finding"]["id"], "covers": first["covers"],
        "verdict": "REJECTED", "reasoning": "not reachable"}), encoding="utf-8")
    _code, report = final(verdicts)
    assert _statuses(report) == {first["finding"]["id"]: "rejected",
                                 second["finding"]["id"]: "tool_reported"}
    stats = report["meta"]["coverage"]["verdicts"]
    assert (stats["queued"], stats["matched"], stats["unanswered"]) == (2, 1, 1)
    assert report["summary"]["coverage_certified"] is False
    assert "ghp_" not in json.dumps(report)


def test_the_report_schema_says_when_unanswered_is_measured():
    path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                        "skill", "reference", "report-schema.json")
    with open(path, encoding="utf-8") as fh:
        text = fh.read()
    described = only(re.findall(r'"unanswered": \{.*?"description": "([^"]*)"', text, re.S)[-1:])
    assert described.startswith("Queued findings left without a verdict.")
    assert "null when no --verdicts-dir was supplied" not in described
    assert "wrote no verify queue" in described and "with or without --verdicts-dir" in described


@pytest.mark.parametrize("change", ["rule", "artifact"])
def test_with_no_record_the_rule_and_the_artifact_still_keep_two_findings_apart(change):
    first, second = _no_record("A", 3, "HIGH", False), _no_record("B", 9, "HIGH", False)
    if change == "rule":
        second["tool_evidence"]["rule_id"] = "CVE-2"
    else:
        second["tool_evidence"]["package_name"] = "right-pad"
    rows = findings_mod.aggregate_tool_findings([first, second])
    assert sorted((row["id"], row["occurrences"]) for row in rows) == [("A", 1), ("B", 1)]
    # ... and with neither changed they are two hits of one row.
    rows = findings_mod.aggregate_tool_findings([_no_record("A", 3, "HIGH", False),
                                                 _no_record("B", 9, "HIGH", False)])
    assert [(row["id"], row["occurrences"]) for row in rows] == [("A", 2)]


@pytest.mark.parametrize("echoed, status, checks", [("all", "tool_confirmed", 3),
                                                    ("one", "tool_reported", 1)])
def test_an_answer_is_read_against_what_it_covers_once_for_the_slot(monkeypatch, echoed, status,
                                                                    checks):
    """The check is as long as the group. Made again for every member it was the
    square of the group's size: 25 seconds at 8,000 findings."""
    def run(size):
        findings = [_f("osv-scanner", ["CVE-1"], file="svc%d/package-lock.json" % n,
                       fid="F%d" % n) for n in range(size)]
        entries, _cut = _queue([dict(f) for f in findings])
        covers = list(entries[0]["covers"]) if echoed == "all" else [entries[0]["asks"]]
        answer = {"finding_id": entries[0]["asks"], "verdict": "CONFIRMED", "reasoning": "r",
                  "covers": covers}
        calls = []
        original = evidence.covers_defect
        monkeypatch.setattr(evidence, "covers_defect",
                            lambda *args: calls.append(1) or original(*args))
        report = _report(findings, {entries[0]["queue_id"]: answer})
        monkeypatch.setattr(evidence, "covers_defect", original)
        assert set(_statuses(report).values()) == {status} and len(_statuses(report)) == size
        stats = report["meta"]["coverage"]["verdicts"]
        assert (stats["matched"], stats["misrouted"]) == ((1, 0) if echoed == "all" else (0, 1))
        return len(calls)

    assert run(3) == run(60) <= checks


# ---- #3835 gate run 2 -------------------------------------------------------------------

_GHP_A, _GHP_B = "ghp_" + "A" * 24, "ghp_" + "B" * 24


def _save(verdicts, queue, entry, verdict):
    verdicts.mkdir(exist_ok=True)
    (verdicts / ("%s.json" % entry["queue_id"])).write_text(json.dumps({
        "run_id": queue["run_id"], "finding_id": entry["finding"]["id"],
        "covers": entry["covers"], "verdict": verdict, "reasoning": "read"}), encoding="utf-8")


@pytest.mark.parametrize("critical, low, gate", [("REJECTED", "CONFIRMED", "INCONCLUSIVE"),
                                                 ("CONFIRMED", "REJECTED", "FAIL")])
def test_answers_saved_for_masked_releases_settle_nothing_once_the_capture_is_reordered(
        tmp_path, monkeypatch, critical, low, gate):
    """Two releases whose versions hold different tokens: one CRITICAL, one LOW. Their
    slots were told apart by place in the capture, and scanner ids are places too. With
    the capture written again in the other order, the answer saved for the CRITICAL one
    bound to the LOW one: a FAIL became a PASS, and a PASS a FAIL. (A direct
    `synthesize` certifies nothing, so a PASS reads INCONCLUSIVE here.)"""
    packages = [("left-pad", "1.0+" + _GHP_A, "CRITICAL"), ("left-pad", "1.0+" + _GHP_B, "LOW")]
    queue_path, final = _two_passes(tmp_path, monkeypatch, packages)
    queue = json.loads(queue_path.read_text(encoding="utf-8"))
    by_severity = {entry["finding"]["severity"]: entry for entry in queue["entries"]}
    assert sorted(by_severity) == ["CRITICAL", "LOW"]
    verdicts = tmp_path / "verdicts"
    _save(verdicts, queue, by_severity["CRITICAL"], critical)
    _save(verdicts, queue, by_severity["LOW"], low)
    _code, report = final(verdicts)
    words = {"REJECTED": "rejected", "CONFIRMED": "tool_confirmed"}
    assert _statuses(report) == {by_severity["CRITICAL"]["finding"]["id"]: words[critical],
                                 by_severity["LOW"]["finding"]["id"]: words[low]}
    assert report["summary"]["gate"] == gate                 # as answered, in the order asked
    assert report["meta"]["coverage"]["verdicts"]["matched"] == 2
    # The same two releases, the other way round. Nothing else changes.
    _osv_capture(tmp_path / "tools", packages[::-1])
    _code, report = final(verdicts)
    stats = report["meta"]["coverage"]["verdicts"]
    assert (stats["matched"], stats["unanswered"]) == (0, 2)
    assert set(_statuses(report).values()) == {"tool_reported"}
    assert report["summary"]["gate"] == "INCONCLUSIVE"
    assert report["summary"]["coverage_certified"] is False


def test_a_masked_findings_slot_does_not_depend_on_where_it_is_in_the_list():
    from scripts import redact
    a = _f("osv-scanner", ["CVE-1"], version="1.0+" + _GHP_A, severity="CRITICAL", fid="A")
    b = _f("osv-scanner", ["CVE-1"], version="1.0+" + _GHP_B, severity="LOW", fid="B")

    def slots_of(findings):
        findings = redact.redact_tree(findings)
        entries, _cut = _queue(findings)
        return {entry["finding"]["id"]: entry["queue_id"] for entry in entries}

    forward, backward = slots_of([a, b]), slots_of([b, a])
    assert forward == backward and len(set(forward.values())) == 2
    # Scanner ids follow the order: with the ids the other way round, the CRITICAL
    # release is asked about under an id no saved answer was given.
    swapped = slots_of([dict(b, id="A"), dict(a, id="B")])
    assert not set(swapped.values()) & set(forward.values())


def test_two_masked_findings_alike_in_every_field_are_still_two_slots():
    from scripts import redact
    twins = redact.redact_tree([_f("osv-scanner", ["CVE-1"], version="1.0+" + token, fid="T")
                                for token in (_GHP_A, _GHP_B)])
    assert twins[0] == twins[1]
    entries, _cut = _queue(twins)
    assert len({entry["queue_id"] for entry in entries}) == 2
    assert all(QUEUE_ID.match(entry["queue_id"]) for entry in entries)


def test_releases_whose_aliases_redact_alike_are_two_rows_and_two_slots(tmp_path, monkeypatch):
    """Two aliases that are different tokens are one mask, twice: the record's ids are
    a duplicate and it is unreadable. Such a finding fell back to the rule, package
    and file, which made 1.0 and 2.0 one row: one rejection, and a certified PASS."""
    queue_path, final = _two_passes(tmp_path, monkeypatch,
                                    [("left-pad", "1.0"), ("left-pad", "2.0")],
                                    aliases=(_GHP_A, _GHP_B))
    text = queue_path.read_text(encoding="utf-8")
    assert "ghp_" not in text and "[REDACTED_TOKEN]" in text
    queue = json.loads(text)
    first, second = queue["entries"]
    assert first["queue_id"] != second["queue_id"]
    assert first["covers"] == [first["finding"]["id"]]
    assert second["covers"] == [second["finding"]["id"]]
    verdicts = tmp_path / "verdicts"
    _save(verdicts, queue, first, "REJECTED")
    _code, report = final(verdicts)
    assert _statuses(report) == {first["finding"]["id"]: "rejected",
                                 second["finding"]["id"]: "tool_reported"}
    assert [row["occurrences"] for row in report["findings"]] == [1]
    stats = report["meta"]["coverage"]["verdicts"]
    assert (stats["queued"], stats["matched"], stats["unanswered"]) == (2, 1, 1)
    assert report["summary"]["gate"] == "INCONCLUSIVE"
    assert report["summary"]["coverage_certified"] is False


def test_the_console_counts_slots_as_the_queue_file_does(tmp_path):
    """One release at two files is two entries in memory, one slot, one line in the file."""
    import scripts.synth.verdicts as verdicts_mod
    out = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
        assert verdicts_mod.emit_verify_queue(_pair() + [_claim()], str(tmp_path), None) is True
    written = json.loads((tmp_path / "verify-queue.json").read_text(encoding="utf-8"))
    assert len(written["entries"]) == 2
    assert out.getvalue().startswith("verify queue: 2 entries (0 cut by --max-verify) -> ")

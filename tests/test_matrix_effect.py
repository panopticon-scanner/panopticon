"""#3729 step 1: `devtools/matrix_effect.py`, the scoring for the draft-effect measurement.

Every report here is synthetic and built in the test: no setup or review runs, and no real
run data is read. Each report a test lays down is checked against the published schema
first, so a refusal a test expects is the tool's and not a slip in the builder.
"""
import contextlib
import errno
import io
import json
import os
import subprocess
import sys

import jsonschema
import pytest

import matrix_effect as me
import scripts.matrix_provenance as matrix_provenance
import scripts.synth.findings as findings_mod
import scripts.synth.plan as plan_mod
import scripts.synth.render as render
import scripts.synth.report as report_mod
import scripts.synth.tool_axis as tool_axis_mod
import scripts.synth.validate_schema as validate_schema

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CANARY = "CANARY-7f3a"
SHA, OTHER_SHA, THIRD_SHA = "0123456789abcdef0123456789abcdef01234567", "f" * 40, "a" * 40
FA, FB, FC = ("sha256:" + letter * 64 for letter in "abc")
DROP = object()         # a value that means: leave the key out
W, B, D = me.WITHIN, me.BETWEEN, me.BETWEEN_DISTINCT

with open(os.path.join(validate_schema.REFERENCE_DIR, validate_schema.REPORT_SCHEMA),
          encoding="utf-8") as _fh:
    SCHEMA = jsonschema.Draft7Validator(json.load(_fh))


# ---------------------------------------------------------------------------
# Builders. Every field the schema leaves free holds `text`, the canary.
# ---------------------------------------------------------------------------
def config(name="one", text=CANARY):
    """A config a run would accept. Another `name` is another draft."""
    return "# %s\nversion: 1\ngroups:\n  %s:\n    match: ['%s/src/**']\n" % (text, name, text)


def agent(code="A", line=5, file="src/a.py", severity="HIGH", status="advisor_confirmed",
          text=CANARY, **over):
    finding = {
        "id": "SEC-001", "severity": severity, "confidence": "LIKELY", "panel": "security",
        "title": "%s title" % text, "short_title": text, "lens": text,
        "category": "%s category" % text,
        "code": DROP if code is DROP else "%s-%s" % (text, code),
        "source": "%s agent" % text, "description": text, "impact": text, "remediation": text,
        "exploit_scenario": text, "references": [text],
        "location": {"file": "%s/%s" % (text, file), "line_start": line, "function": text},
        "evidence": {"status": status, "reasoning": text}}
    finding.update(over)
    return {key: value for key, value in finding.items() if value is not DROP}


def tool(fingerprint="fp", line=5, severity="HIGH", status="tool_confirmed", text=CANARY, **over):
    return agent(line=line, severity=severity, status=status, text=text,
                 source="tool:%s" % text, fingerprint="%s-%s" % (text, fingerprint), **over)


def run(findings=(), cfg=None, matrix=FA, gate="PASS", score=90.0, text=CANARY, **meta):
    """(report, config text) for one run folder. `meta` adds to or replaces its meta."""
    cfg = config(text=text) if cfg is None else cfg
    version = "5.5.0 %s" % text
    doc = {
        "schema_version": 2,
        "meta": {"target": text, "review_type": "repo", "timestamp": text, "version": version,
                 "security_mode": "standard", "gate_security_mode": "standard",
                 "coverage": {}, "target_commit": SHA,
                 "target_dirty": True,
                 "matrix": {"origin": "working_tree", "matrix_fingerprint": matrix,
                            "config_sha256": matrix_provenance.text_digest(cfg),
                            "setup_draft": None}},
        "summary": {"overall_grade": None, "risk_level": None, "top_issues": [text],
                    "gate": gate, "gate_policy": "confirmed_only", "coverage_note": text,
                    "gate_severities": {"fail_on": "HIGH"},
                    "health": {"score": score, "note": text, "basis": {
                        "review_type": "full", "groups": 1, "cells_planned": 6,
                        "cells_answered": 6, "max_per_group": 48, "max_groups": None,
                        "layout_fingerprint": matrix, "profile": "default",
                        "version": version, "ocrdb_version": text}}},
        "groups": [{"name": text, "files": ["%s/src/a.py" % text], "panel_grades": {},
                    "key_findings": [text]}],
        "findings": list(findings),
        "cross_panel": {"integration_findings": []},
    }
    doc["meta"].update(meta)
    doc["meta"] = {key: value for key, value in doc["meta"].items() if value is not DROP}
    return doc, cfg


def lay(root, tree):
    """Write `{repo: {draft: {run: (report, config text)}}}` under `root`. A report that is a
    dict must match the schema; a str is written as it is."""
    for repo, drafts in tree.items():
        for draft, runs in drafts.items():
            for label, (doc, cfg) in runs.items():
                folder = root / repo / draft / label
                folder.mkdir(parents=True)
                if isinstance(doc, dict):
                    assert not list(SCHEMA.iter_errors(doc)), "the builder made a bad report"
                    doc = json.dumps(doc)
                if doc is not None:
                    (folder / me.REPORT_NAME).write_text(doc, encoding="utf-8")
                if cfg is not None:
                    (folder / me.CONFIG_NAME).write_text(cfg, encoding="utf-8")
    return str(root)


def rewrite(root, where, change):
    """Apply `change` to the report at `where` (`repo/draft/run`), with no schema check."""
    path = root / where / me.REPORT_NAME
    doc = json.loads(path.read_text(encoding="utf-8"))
    change(doc)
    path.write_text(json.dumps(doc), encoding="utf-8")


def rewrite_all(root, change):
    """Apply `change` to every report under `root`."""
    for path in sorted(root.glob("*/*/*/%s" % me.REPORT_NAME)):
        rewrite(root, path.parent.relative_to(root), change)


ONE, TWO, THREE = (config(name) for name in ("one", "two", "three"))
A = dict(code="A", severity="CRITICAL")
BB = dict(code="B", file="src/b.py")
C = dict(code="C", file="src/c.py")


def worked(text=CANARY):
    """One repo, three drafts of two runs, with sets small enough to score by hand:

        d1: {A, B} and {A, B}        gates PASS, PASS    health 90, 88
        d2: {A, C} and {A}           gates FAIL, PASS    health 70, 80
        d3: {} and {}                gates PASS, PASS    health 95, 95

    A is CRITICAL; B and C are HIGH. Every finding is confirmed, so the two populations
    are the same here."""
    one, two, three = (config(name, text) for name in ("one", "two", "three"))

    def found(*specs):
        return [agent(text=text, **spec) for spec in specs]
    return {"repo1": {
        "d1": {"r1": run(found(A, BB), one, FA, score=90.0, text=text),
               "r2": run(found(A, BB), one, FA, score=88.0, text=text)},
        "d2": {"r1": run(found(A, C), two, FB, gate="FAIL", score=70.0, text=text),
               "r2": run(found(A), two, FB, score=80.0, text=text)},
        "d3": {"r1": run([], three, FC, score=95.0, text=text),
               "r2": run([], three, FC, score=95.0, text=text)}}}


def refusal(capsys, root, *flags):
    """The stderr of a run that must be refused, having printed nothing else."""
    assert me.main([str(root), *flags]) == me.REFUSED
    out, err = capsys.readouterr()
    assert out == "" and err.startswith("matrix_effect: refused: ")
    assert CANARY not in err
    return err


# ---------------------------------------------------------------------------
# The maths, on the hand-worked repo.
# ---------------------------------------------------------------------------
def test_the_jaccard_of_the_high_and_critical_sets_within_and_between(tmp_path):
    repo = me.measure(lay(tmp_path, worked()))["repos"][0]
    assert repo["pairs"] == {W: 3, B: 12, D: 12}
    for pop in me.POPULATIONS:
        key = "%s.jaccard" % pop
        # within: 1, 1/2 and (two empty sets) 1
        assert repo["measures"][W][key] == {"pairs": 3, "mean": 0.8333, "min": 0.5, "max": 1.0}
        # between: d1 x d2 is 1/3, 1/2, 1/3, 1/2; every pair with d3 is 0
        assert repo["measures"][B][key] == {"pairs": 12, "mean": 0.1389, "min": 0.0, "max": 0.5}
        assert repo["headline"][key] == round(5 / 36 - 5 / 6, 4) == -0.6944


def test_two_runs_that_found_nothing_are_identical():
    assert me.jaccard(frozenset(), frozenset()) == 1.0
    assert me.jaccard(frozenset("ab"), frozenset()) == 0.0
    assert me.jaccard(frozenset("ab"), frozenset("bc")) == 1 / 3


def test_the_gate_changes_within_and_between(tmp_path):
    repo = me.measure(lay(tmp_path, worked()))["repos"][0]
    assert [run_["gate"] for draft in repo["drafts"] for run_ in draft["runs"]] == [
        "PASS", "PASS", "FAIL", "PASS", "PASS", "PASS"]
    within, between = repo["measures"][W]["gate"], repo["measures"][B]["gate"]
    assert (within["changed"], within["pairs"], within["mean"]) == (1, 3, 0.3333)
    assert (between["changed"], between["pairs"], between["mean"]) == (4, 12, 0.3333)
    assert repo["headline"]["gate"] == 0.0


def test_a_draft_of_three_runs_gives_three_within_pairs(tmp_path):
    """Every run of a draft is paired with every other: three runs are three pairs, and
    each of them is paired with each run of another draft."""
    tree = {"repo1": {
        "d1": {"r1": run([agent(**A)], ONE, FA, score=90.0),
               "r2": run([agent(**A)], ONE, FA, score=80.0),
               "r3": run([agent(**A), agent(**BB)], ONE, FA, gate="FAIL", score=60.0)},
        "d2": {"r1": run([agent(**A)], TWO, FB, score=90.0),
               "r2": run([agent(**A)], TWO, FB, score=90.0)}}}
    repo = me.measure(lay(tmp_path, tree))["repos"][0]
    first = repo["drafts"][0]["runs"]
    assert [(run_["run"], run_["gate"]) for run_ in first] == [
        ("r1", "PASS"), ("r2", "PASS"), ("r3", "FAIL")]
    assert repo["pairs"] == {W: 4, B: 6, D: 6}             # 3 in d1 and 1 in d2; 3 x 2
    within, between = repo["measures"][W], repo["measures"][B]
    # d1: PASS/PASS, PASS/FAIL, PASS/FAIL; d2: PASS/PASS
    assert (within["gate"]["changed"], within["gate"]["pairs"], within["gate"]["mean"]) == (
        2, 4, 0.5)
    assert (between["gate"]["changed"], between["gate"]["pairs"]) == (2, 6)    # r3 with d2's two
    assert within["all_active.jaccard"] == {"pairs": 4, "mean": 0.75, "min": 0.5, "max": 1.0}
    assert within["health"] == {"pairs": 4, "mean": 15.0, "min": 0.0, "max": 30.0}   # 10 30 20 0
    assert repo["health_range"]["per_draft"] == {"d1": 30.0, "d2": 0.0}
    # One draft alone: its three runs are its three pairs.
    del tree["repo1"]["d2"]
    alone = me.measure(lay(tmp_path / "alone", tree))["repos"][0]
    assert alone["pairs"] == {W: 3, B: 0, D: 0}
    gate = alone["measures"][W]["gate"]
    assert (gate["changed"], gate["pairs"], gate["mean"]) == (2, 3, 0.6667)


def test_the_health_differences_and_ranges_within_and_between(tmp_path):
    repo = me.measure(lay(tmp_path, worked()))["repos"][0]
    assert repo["measures"][W]["health"] == {"pairs": 3, "mean": 4.0, "min": 0.0, "max": 10.0}
    # d1 x d2: 20, 10, 18, 8; d1 x d3: 5, 5, 7, 7; d2 x d3: 25, 25, 15, 15
    assert repo["measures"][B]["health"] == {"pairs": 12, "mean": 13.3333, "min": 5.0,
                                             "max": 25.0}
    assert repo["headline"]["health"] == 9.3333
    assert repo["health_range"] == {"per_draft": {"d1": 2.0, "d2": 10.0, "d3": 0.0},
                                    "all_runs": 25.0}


def test_the_critical_and_high_counts_per_run_and_their_differences(tmp_path):
    repo = me.measure(lay(tmp_path, worked()))["repos"][0]
    rows = [run_ for draft in repo["drafts"] for run_ in draft["runs"]]
    for pop in me.POPULATIONS:
        assert [(r[pop]["critical"], r[pop]["high"], r[pop]["set"]) for r in rows] == [
            (1, 1, 2), (1, 1, 2), (1, 1, 2), (1, 0, 1), (0, 0, 0), (0, 0, 0)]
        assert repo["measures"][W]["%s.critical" % pop]["mean"] == 0.0
        assert repo["measures"][W]["%s.high" % pop]["mean"] == 0.3333      # 0, 1, 0
        assert repo["measures"][B]["%s.critical" % pop]["mean"] == 0.6667  # 8 of 12 pairs
        assert repo["measures"][B]["%s.high" % pop]["mean"] == 0.6667
        assert repo["headline"]["%s.critical" % pop] == 0.6667
        assert repo["headline"]["%s.high" % pop] == 0.3333


def test_a_run_without_a_health_score_is_left_out_of_its_differences(tmp_path, capsys):
    tree = worked()
    tree["repo1"]["d1"]["r1"] = run([agent(**A), agent(**BB)], ONE, FA, score=None)
    root = lay(tmp_path, tree)
    assert me.main([root]) == 0
    out = capsys.readouterr().out
    assert "| `d1` | `r1` | PASS | none |" in out
    assert "- 1 run(s) have no health score; they are left out of its differences." in out
    repo = me.measure(root)["repos"][0]
    assert repo["drafts"][0]["runs"][0]["health"] is None
    assert repo["notes"]["health_none_runs"] == 1
    assert repo["measures"][W]["health"] == {"pairs": 2, "mean": 5.0, "min": 0.0, "max": 10.0}
    assert repo["measures"][B]["health"]["pairs"] == 8
    assert repo["health_range"]["per_draft"]["d1"] == 0.0


def test_the_gate_eligible_population_is_the_one_the_gate_counts(tmp_path):
    """Unconfirmed, rejected-by-path and include-unverified: `verdicts.counts_on_its_own`."""
    findings = [agent("A"), agent("B", status="unverified"), agent("C", status="needs_more_info"),
                tool("t1", status="tool_reported"), tool("t2"),
                tool("t3", gate={"eligible": False, "rule": "test-path"}),
                agent("D", status="backup_scope_limited"), agent("E", severity="MEDIUM")]
    counted = me.populations(findings, "confirmed_only", 20)
    assert (counted[me.ALL_ACTIVE]["HIGH"], len(counted[me.ALL_ACTIVE]["set"])) == (7, 7)
    assert (counted[me.GATE_ELIGIBLE]["HIGH"], len(counted[me.GATE_ELIGIBLE]["set"])) == (3, 3)
    # --gate-unverified counts every active finding its path did not take out.
    loose = me.populations(findings, "include_unverified", 20)
    assert len(loose[me.GATE_ELIGIBLE]["set"]) == 6


def test_the_two_populations_are_scored_apart(tmp_path):
    tree = {"repo1": {
        "d1": {"r1": run([agent("A"), agent("B", status="unverified")], ONE, FA),
               "r2": run([agent("A")], ONE, FA)},
        "d2": {"r1": run([agent("A")], TWO, FB), "r2": run([agent("A")], TWO, FB)}}}
    repo = me.measure(lay(tmp_path, tree))["repos"][0]
    assert repo["measures"][W]["all_active.jaccard"]["mean"] == 0.75        # 1/2 and 1
    assert repo["measures"][W]["gate_eligible.jaccard"]["mean"] == 1.0
    assert repo["drafts"][0]["runs"][0]["all_active"]["high"] == 2
    assert repo["drafts"][0]["runs"][0]["gate_eligible"]["high"] == 1


# ---------------------------------------------------------------------------
# Identity.
# ---------------------------------------------------------------------------
def same(one, two, bucket=20):
    return me.identity(one, bucket)[0] == me.identity(two, bucket)[0]


def test_a_line_moved_inside_its_bucket_is_the_same_finding():
    assert same(agent(line=1), agent(line=20))
    assert same(agent(line=21), agent(line=40))
    assert not same(agent(line=20), agent(line=21))         # the bucket's edge
    assert same(agent(line=20), agent(line=21), bucket=50)
    assert not same(agent(line=1), agent(line=2), bucket=1)


def test_another_code_or_another_file_is_another_finding():
    assert not same(agent("A"), agent("B"))
    assert not same(agent(file="src/a.py"), agent(file="src/b.py"))
    assert same(agent(file="src/a.py"), agent(location={"file": "./%s/src/a.py" % CANARY,
                                                        "line_start": 5}))
    # Title, category and panel are not part of an agent finding's identity.
    assert same(agent(), agent(title="reworded", category="other", panel="code"))


def test_a_tool_finding_is_its_fingerprint_whatever_its_line():
    assert same(tool("fp", line=5), tool("fp", line=900, code="X"))
    assert not same(tool("fp"), tool("other"))
    assert not same(tool("fp"), agent())


def test_no_line_no_location_and_no_code():
    no_line = agent(location={"file": "src/a.py"})
    assert same(no_line, agent(location={"file": "src/a.py"}))
    assert not same(no_line, agent(location={"file": "src/a.py", "line_start": 1}))
    assert same(agent(location=DROP), agent(location=DROP))
    assert not same(agent(location=DROP), no_line)
    # With no code the category stands in, and the identity is counted as uncoded.
    uncoded = agent(code=DROP)
    assert me.identity(uncoded, 20)[1] is False and me.identity(agent(), 20)[1] is True
    assert same(uncoded, agent(code=DROP)) and not same(uncoded, agent(code=DROP, category="x"))
    assert not same(uncoded, agent())
    row = me.populations([uncoded, agent(code=DROP, line=6), agent()], "confirmed_only", 20)
    assert row[me.ALL_ACTIVE]["uncoded"] == 1 and len(row[me.ALL_ACTIVE]["set"]) == 2


def test_a_rejected_finding_is_in_neither_population():
    """`findings` is the active list, and a report may still mark a row rejected there."""
    row = me.populations([agent("A"), agent("R", status="rejected"),
                          tool("t", status="rejected")], "include_unverified", 20)
    for pop in me.POPULATIONS:
        assert (row[pop]["HIGH"], len(row[pop]["set"])) == (1, 1)
    # The gate's own rule says so too, whatever the policy.
    assert not me.counted(agent(status="rejected"), "include_unverified")
    assert me.counted(agent(status="unverified"), "include_unverified")
    assert not me.counted(agent(status="unverified"), "confirmed_only")


def test_a_runs_set_holds_each_identity_once_and_only_high_and_critical(tmp_path):
    findings = [agent(line=3), agent(line=17), agent(severity="MEDIUM", code="M"),
                agent(severity="CRITICAL", code="K")]
    row = me.populations(findings, "confirmed_only", 20)[me.ALL_ACTIVE]
    assert (row["HIGH"], row["CRITICAL"], len(row["set"])) == (2, 1, 2)


def test_the_bucket_is_an_option_and_is_printed(tmp_path, capsys):
    tree = {"repo1": {"d1": {"r1": run([agent(line=5)], ONE), "r2": run([agent(line=15)], ONE)}}}
    root = lay(tmp_path, tree)
    assert me.measure(root)["repos"][0]["measures"][W]["all_active.jaccard"]["mean"] == 1.0
    assert me.measure(root, 10)["repos"][0]["measures"][W]["all_active.jaccard"]["mean"] == 0.0
    assert me.main([root, "--line-bucket", "10"]) == 0
    assert "(line_start - 1) // 10, so lines 1-10 share a bucket and 11-20" in capsys.readouterr().out
    assert "must be 1 or more" in refusal(capsys, root, "--line-bucket", "0")


def test_a_bucket_edge_between_two_drafts_citations_moves_the_headline(tmp_path):
    """The edge does not cancel out: a draft that cites one finding a line further on, across
    an edge, scores as having found something else."""
    tree = {"repo1": {
        "d1": {"r1": run([agent(line=20)], ONE, FA), "r2": run([agent(line=20)], ONE, FA)},
        "d2": {"r1": run([agent(line=21)], TWO, FB), "r2": run([agent(line=21)], TWO, FB)}}}
    root = lay(tmp_path, tree)
    for bucket, between, headline in ((20, 0.0, -1.0), (50, 1.0, 0.0)):
        repo = me.measure(root, bucket)["repos"][0]
        assert repo["measures"][W]["all_active.jaccard"]["mean"] == 1.0
        assert repo["measures"][B]["all_active.jaccard"]["mean"] == between
        assert repo["headline"]["all_active.jaccard"] == headline


# ---------------------------------------------------------------------------
# Drafts that realise one matrix.
# ---------------------------------------------------------------------------
def test_drafts_that_realise_one_matrix_are_between_named_and_left_out_of_the_second_headline(
        tmp_path, capsys):
    tree = worked()
    for label in ("r1", "r2"):          # d2 now realises d1's matrix, under its own config
        tree["repo1"]["d2"][label][0]["meta"]["matrix"]["matrix_fingerprint"] = FA
    root = lay(tmp_path, tree)
    repo = me.measure(root)["repos"][0]
    assert repo["notes"]["distinct_matrices"] == 2
    assert repo["notes"]["same_matrix_drafts"] == [["d1", "d2"]]
    assert repo["pairs"] == {W: 3, B: 12, D: 8}
    assert repo["headline"]["all_active.jaccard"] == -0.6944           # as the folders say
    # Without d1 x d2 every between pair is with d3: Jaccard 0.
    assert repo["measures"][D]["all_active.jaccard"] == {"pairs": 8, "mean": 0.0, "min": 0.0,
                                                         "max": 0.0}
    assert repo["headline_distinct_matrices"]["all_active.jaccard"] == -0.8333
    assert me.main([root]) == 0
    out = capsys.readouterr().out
    assert "SAME MATRIX: drafts `d1`, `d2` realise one matrix" in out
    assert "(8 of 12 between pairs remain)" in out
    assert "The same, with pairs of drafts that realise one matrix left out." in out


def test_with_every_matrix_distinct_the_two_headlines_agree(tmp_path, capsys):
    root = lay(tmp_path, worked())
    doc = me.measure(root)
    assert doc["repos"][0]["headline"] == doc["repos"][0]["headline_distinct_matrices"]
    assert doc["repos"][0]["notes"]["same_matrix_drafts"] == []
    assert me.main([root]) == 0
    assert "No repo has two drafts that realise one matrix" in capsys.readouterr().out


# ---------------------------------------------------------------------------
# Missing, not scored.
# ---------------------------------------------------------------------------
def test_a_run_folder_with_no_report_is_a_missing_run(tmp_path, capsys):
    tree = worked()
    tree["repo1"]["d3"]["r2"] = (None, THREE)           # the run left its config and no report
    root = lay(tmp_path, tree)
    repo = me.measure(root)["repos"][0]
    assert repo["missing"] == [{"draft": "d3", "runs_found": 1}]
    assert [draft["draft"] for draft in repo["drafts"]] == ["d1", "d2"]
    assert repo["pairs"] == {W: 2, B: 4, D: 4}
    assert me.main([root]) == 0
    assert "MISSING: draft `d3` has 1 run(s) and needs 2; it is not scored." in (
        capsys.readouterr().out)


def test_a_repo_with_one_scored_draft_has_no_between_numbers(tmp_path, capsys):
    tree = worked()
    del tree["repo1"]["d2"]["r2"], tree["repo1"]["d3"]
    root = lay(tmp_path, tree)
    repo = me.measure(root)["repos"][0]
    assert repo["pairs"] == {W: 1, B: 0, D: 0}
    assert repo["measures"][B]["all_active.jaccard"] == {"pairs": 0, "mean": None, "min": None,
                                                         "max": None}
    assert repo["measures"][W]["all_active.jaccard"]["mean"] == 1.0
    assert set(repo["headline"].values()) == {None}
    assert me.main([root]) == 0
    out = capsys.readouterr().out
    assert "BETWEEN NOT MEASURABLE: it needs 2 scored drafts." in out
    assert "MISSING: draft `d2` has 1 run(s)" in out


def test_a_repo_with_nothing_scored_is_listed_and_the_others_still_score(tmp_path, capsys):
    tree = worked()
    tree["repo2"] = {"d1": {"r1": run([], ONE)}}
    root = lay(tmp_path, tree)
    doc = me.measure(root)
    assert [repo["repo"] for repo in doc["repos"]] == ["repo1", "repo2"]
    assert doc["repos"][1]["drafts"] == [] and doc["repos"][1]["missing"][0]["runs_found"] == 1
    assert doc["all_repos"]["headline"]["health"] == {"repos": 1, "mean": 9.3333}
    assert me.main([root]) == 0
    assert "No draft was scored." in capsys.readouterr().out


def test_nothing_to_score_is_refused(tmp_path, capsys):
    assert "ROOT holds no repo folders" in refusal(capsys, tmp_path)
    lay(tmp_path, {"repo1": {"d1": {"r1": run([], ONE)}}})
    assert "no draft under ROOT has 2 runs" in refusal(capsys, tmp_path)


def test_all_repos_is_the_mean_of_the_repos_headlines(tmp_path):
    tree = worked()
    tree["repo2"] = {"d1": {"r1": run([], ONE, score=50.0), "r2": run([], ONE, score=50.0)},
                     "d2": {"r1": run([], TWO, FB, score=60.0), "r2": run([], TWO, FB, score=60.0)}}
    doc = me.measure(lay(tmp_path, tree))
    assert doc["repos"][1]["headline"]["health"] == 10.0
    assert doc["all_repos"]["headline"]["health"] == {"repos": 2, "mean": 9.6667}
    assert doc["all_repos"]["headline"]["all_active.jaccard"] == {"repos": 2, "mean": -0.3472}


# ---------------------------------------------------------------------------
# Malformed reports: refused loudly, and never quoted.
# ---------------------------------------------------------------------------
def test_a_report_that_is_not_json_is_refused(tmp_path, capsys):
    lay(tmp_path, worked())
    (tmp_path / "repo1/d2/r1" / me.REPORT_NAME).write_text('{"meta": "%s' % CANARY)
    err = refusal(capsys, tmp_path)
    assert "repo1/d2/r1: the report is not valid JSON (line 1, column " in err


def test_a_report_that_fails_the_schema_is_refused_by_place_never_by_value(tmp_path, capsys):
    lay(tmp_path, worked())

    def spoil(doc):
        doc["findings"][0]["severity"] = "%s severity" % CANARY
        del doc["summary"]["gate"]
    rewrite(tmp_path, "repo1/d1/r2", spoil)
    err = refusal(capsys, tmp_path)
    assert "repo1/d1/r2: the report does not match report-schema.json at: " in err
    assert "properties/findings/items/properties/severity/enum" in err
    assert "properties/summary/required" in err


def test_a_long_list_of_schema_failures_is_counted_not_printed(tmp_path, capsys):
    lay(tmp_path, worked())

    def spoil(doc):
        for key in ("severity", "confidence", "panel", "title", "category", "id", "evidence"):
            doc["findings"][0][key] = 7
    rewrite(tmp_path, "repo1/d1/r1", spoil)
    err = refusal(capsys, tmp_path)
    assert err.count("properties/findings/items/properties/") == me.PLACES_SHOWN
    assert "(and " in err and " more)" in err


@pytest.mark.parametrize("change, said", [
    (lambda d: d["meta"].pop("matrix"), "has no meta.matrix"),
    (lambda d: d["meta"]["matrix"].update(matrix_fingerprint=None),
     "has no meta.matrix.matrix_fingerprint"),
    (lambda d: d["meta"]["matrix"].update(config_sha256=None), "has no meta.matrix.config_sha256"),
    (lambda d: d["meta"].pop("target_commit"), "has no meta.target_commit"),
    (lambda d: d["summary"].pop("gate_policy"), "has no summary.gate_policy"),
    (lambda d: d["summary"]["health"].pop("score"), "has no summary.health.score"),
    # A legacy envelope: the schema asks for no health at all before version 2.
    (lambda d: (d.pop("schema_version"), d["summary"].pop("health")), "has no summary.health"),
    (lambda d: (d.pop("schema_version"), d["summary"]["health"].pop("basis")),
     "has no summary.health.basis"),
    (lambda d: d["findings"][0].update(source="tool:%s" % CANARY),
     "has a HIGH or CRITICAL tool finding with no fingerprint"),
    # An empty fingerprint is none: every such finding would be one identity.
    (lambda d: d["findings"][0].update(source="tool:%s" % CANARY, fingerprint=""),
     "has a HIGH or CRITICAL tool finding with no fingerprint"),
])
def test_a_report_lacking_a_field_the_scoring_reads_is_refused(tmp_path, capsys, change, said):
    lay(tmp_path, worked())
    rewrite(tmp_path, "repo1/d1/r1", change)
    assert "repo1/d1/r1: the report %s" % said in refusal(capsys, tmp_path)


def test_an_empty_fingerprint_is_no_identity():
    for fingerprint in ("", None, 7):
        with pytest.raises(me.Refused, match="tool finding with no fingerprint"):
            me.identity(dict(tool(), fingerprint=fingerprint), 20)
    with pytest.raises(me.Refused, match="tool finding with no fingerprint"):
        me.identity({key: value for key, value in tool().items() if key != "fingerprint"}, 20)
    assert me.identity(dict(tool(), fingerprint="x"), 20) == (("tool", "x"), True)


def test_a_tool_finding_below_high_needs_no_fingerprint(tmp_path):
    tree = worked()
    tree["repo1"]["d1"]["r1"][0]["findings"].append(tool(severity="LOW", fingerprint=DROP))
    assert me.measure(lay(tmp_path, tree))["repos"][0]["pairs"][W] == 3


@pytest.mark.parametrize("number", ["NaN", "Infinity", "-Infinity", "1" + "0" * 5000])
def test_a_number_json_does_not_allow_is_refused(tmp_path, capsys, number):
    lay(tmp_path, worked())
    path = tmp_path / "repo1/d3/r1" / me.REPORT_NAME
    text = path.read_text()
    assert '"score": 95.0' in text
    path.write_text(text.replace('"score": 95.0', '"score": %s' % number))
    err = refusal(capsys, tmp_path)
    assert ("repo1/d3/r1: the report holds a number JSON does not allow" in err
            or "repo1/d3/r1: the report does not match" in err)


def test_a_report_nested_past_the_stack_is_refused(tmp_path, capsys):
    lay(tmp_path, worked())
    (tmp_path / "repo1/d1/r1" / me.REPORT_NAME).write_text(
        '{"meta": ' + "[" * 100000 + "]" * 100000 + "}")
    assert ("repo1/d1/r1: the report is not valid JSON (nested deeper than 64 levels)"
            in refusal(capsys, tmp_path))


def test_a_report_that_is_not_utf8_or_not_a_regular_file_is_refused(tmp_path, capsys):
    lay(tmp_path, worked())
    path = tmp_path / "repo1/d1/r1" / me.REPORT_NAME
    good = path.read_bytes()
    path.write_bytes(b"\xff\xfe" + good)
    assert "repo1/d1/r1: the report is not UTF-8" in refusal(capsys, tmp_path)
    path.unlink()
    elsewhere = tmp_path.parent / ("%s-elsewhere.json" % tmp_path.name)
    elsewhere.write_bytes(good)
    path.symlink_to(elsewhere)
    assert "it must be a regular file, not a symlink" in refusal(capsys, tmp_path)
    path.unlink()
    path.mkdir()
    assert "repo1/d1/r1: the report is not a regular file" in refusal(capsys, tmp_path)


@pytest.mark.parametrize("which", ["the report", "panopticon.yml", "continuation part 1 of 1"])
def test_a_fifo_where_a_file_is_expected_is_refused_and_never_waited_on(tmp_path, which):
    """Opening a FIFO to read waits for a writer that never comes. The tool opens without
    waiting and then refuses what is not a regular file; a real process, so a wait would
    show as a timeout here and not as a hung test run."""
    root = lay(tmp_path / "root", worked())
    folder = tmp_path / "root" / "repo1" / "d1" / "r1"
    part = "%s_part2.json" % CANARY
    if which.startswith("continuation"):
        split(tmp_path / "root", "repo1/d1/r1", part)
    path = folder / {"the report": me.REPORT_NAME, "panopticon.yml": me.CONFIG_NAME}.get(which, part)
    path.unlink()
    os.mkfifo(path)
    done = subprocess.run(
        ["/usr/bin/env", os.path.abspath(sys.executable), "-I", "-B",
         os.path.join(ROOT, "devtools", "matrix_effect.py"), root],
        cwd=tmp_path, capture_output=True, text=True, timeout=30)
    assert done.returncode == 2, done.stderr
    assert done.stdout == ""
    assert done.stderr == "matrix_effect: refused: repo1/d1/r1: %s is not a regular file\n" % which


def test_a_file_over_its_size_bound_is_refused(tmp_path, capsys, monkeypatch):
    lay(tmp_path, worked())
    monkeypatch.setattr(me, "MAX_REPORT_BYTES", 64)
    assert "repo1/d1/r1: the report is over 64 bytes" in refusal(capsys, tmp_path)


def test_a_continuation_part_has_the_reports_size_bound(tmp_path, capsys, monkeypatch):
    lay(tmp_path, worked())
    part = "%s_part2.json" % CANARY
    split(tmp_path, "repo1/d1/r1", part)
    limit = max(path.stat().st_size for path in tmp_path.glob("*/*/*/%s" % me.REPORT_NAME))
    monkeypatch.setattr(me, "MAX_REPORT_BYTES", limit)      # every report is within it
    path = tmp_path / "repo1/d1/r1" / part
    text = path.read_text()
    path.write_text(text + " " * (limit - len(text.encode())))
    assert path.stat().st_size == limit and me.main([str(tmp_path)]) == 0   # at the bound
    capsys.readouterr()
    path.write_text(text + " " * (limit + 1 - len(text.encode())))          # one byte over
    assert ("repo1/d1/r1: continuation part 1 of 1 is over %d bytes" % limit
            in refusal(capsys, tmp_path))


def test_without_jsonschema_nothing_is_scored(tmp_path, capsys, monkeypatch):
    lay(tmp_path, worked())
    monkeypatch.setitem(sys.modules, "jsonschema", None)        # makes the import fail
    assert "jsonschema is not installed, so no report can be validated" in (
        refusal(capsys, tmp_path))


def test_a_gate_word_this_tool_does_not_know_is_refused_never_printed(
        tmp_path, capsys, monkeypatch):
    """The schema's enum is the first guard. This is the second, should the enum ever widen."""
    lay(tmp_path, worked())
    monkeypatch.setattr(me, "GATES", ("PASS",))
    assert "repo1/d2/r1: the report has a gate verdict this tool does not know" in (
        refusal(capsys, tmp_path))


def test_an_unexpected_error_prints_its_type_and_line_never_its_text(tmp_path, capsys, monkeypatch):
    root = lay(tmp_path, worked())

    def broken(_name, _drafts):
        raise KeyError("%s title" % CANARY)
    monkeypatch.setattr(me, "score_repo", broken)
    assert me.main([root]) == me.INTERNAL_ERROR
    out, err = capsys.readouterr()
    assert out == "" and CANARY not in err
    assert "internal error (KeyError at test_matrix_effect.py:" in err
    with pytest.raises(KeyError):       # --debug is the operator's way to the traceback
        me.main([root, "--debug"])


# ---------------------------------------------------------------------------
# Continuation parts.
# ---------------------------------------------------------------------------
def split(tmp_path, where, name):
    """Move the report's last finding into a continuation part called `name`, recorded as
    the writer records it."""
    def change(doc):
        moved = doc["findings"].pop()
        doc["meta"]["parts"] = [name]
        doc["meta"][render.PARTS_FINDINGS] = {name: {render.finding_origin(moved): 1}}
        (tmp_path / where / name).write_text(json.dumps({"findings": [moved]}))
    rewrite(tmp_path, where, change)


def test_a_reports_continuation_parts_are_read_with_it(tmp_path):
    whole = me.measure(lay(tmp_path / "whole", worked()))
    lay(tmp_path / "split", worked())
    split(tmp_path / "split", "repo1/d1/r1", "%s_part2.json" % CANARY)
    assert me.measure(str(tmp_path / "split")) == whole


def test_a_part_that_is_missing_bad_or_not_a_plain_name_is_refused(tmp_path, capsys):
    lay(tmp_path, worked())
    part = "%s_part2.json" % CANARY
    split(tmp_path, "repo1/d1/r1", part)
    path = tmp_path / "repo1/d1/r1" / part
    good = json.loads(path.read_text())
    good["findings"][0]["severity"] = "%s severity" % CANARY
    path.write_text(json.dumps(good))
    assert "properties/findings/items/properties/severity/enum" in refusal(capsys, tmp_path)
    path.write_text(json.dumps({"claims": []}))
    assert "repo1/d1/r1: continuation part 1 of 1 has no findings list" in refusal(capsys, tmp_path)
    path.unlink()
    assert "repo1/d1/r1 has no continuation part 1 of 1" in refusal(capsys, tmp_path)
    rewrite(tmp_path, "repo1/d1/r1", lambda d: d["meta"].update(parts=["../%s" % part]))
    assert "continuation part 1 of 1 is not named by a plain file name" in refusal(capsys, tmp_path)


def test_a_part_that_is_the_report_or_is_listed_twice_is_refused_never_counted_twice(
        tmp_path, capsys):
    lay(tmp_path, worked())
    part = "%s_part2.json" % CANARY
    split(tmp_path, "repo1/d1/r1", part)
    folder = tmp_path / "repo1/d1/r1"
    rewrite(tmp_path, "repo1/d1/r1", lambda d: d["meta"].update(parts=[part, me.REPORT_NAME]))
    assert "repo1/d1/r1: continuation part 2 of 2 names the report itself" in (
        refusal(capsys, tmp_path))
    rewrite(tmp_path, "repo1/d1/r1", lambda d: d["meta"].update(parts=[part, part]))
    assert "repo1/d1/r1: continuation part 2 of 2 is listed twice" in refusal(capsys, tmp_path)
    # The same file under another name: a hard link to the part, and one to the report.
    os.link(folder / part, folder / "again.json")
    rewrite(tmp_path, "repo1/d1/r1", lambda d: d["meta"].update(parts=[part, "again.json"]))
    assert ("repo1/d1/r1: continuation part 2 of 2 is a file this run already read"
            in refusal(capsys, tmp_path))
    (folder / "again.json").unlink()
    os.link(folder / me.REPORT_NAME, folder / "again.json")
    assert ("repo1/d1/r1: continuation part 2 of 2 is a file this run already read"
            in refusal(capsys, tmp_path))


def test_a_part_must_hold_the_findings_the_report_records_for_it(tmp_path, capsys):
    """`meta.parts_findings` says what each part holds. One finding fewer or one more, and
    the run is refused: a part cut short would score as a quieter run."""
    lay(tmp_path, worked())
    part = "%s_part2.json" % CANARY
    split(tmp_path, "repo1/d1/r1", part)
    path = tmp_path / "repo1/d1/r1" / part
    held = json.loads(path.read_text())["findings"]
    said = "repo1/d1/r1: continuation part 1 of 1 holds %s"
    path.write_text(json.dumps({"findings": []}))                           # one fewer
    assert said % "0 finding(s) where meta.parts_findings records 1" in refusal(capsys, tmp_path)
    path.write_text(json.dumps({"findings": held + [agent("Z", file="src/z.py")]}))   # one more
    assert said % "2 finding(s) where meta.parts_findings records 1" in refusal(capsys, tmp_path)
    path.write_text(json.dumps({"findings": [tool("t9")]}))                 # as many, another origin
    assert (said % "the 1 finding(s) meta.parts_findings records, but not from the origins"
            in refusal(capsys, tmp_path))
    path.write_text(json.dumps({"findings": [7]}))          # as many, and not a finding at all
    assert "properties/findings/items/type" in refusal(capsys, tmp_path)
    path.write_text(json.dumps({"findings": held}))
    assert me.main([str(tmp_path)]) == 0


def test_the_record_of_the_parts_must_be_there_and_name_the_listed_parts(tmp_path, capsys):
    lay(tmp_path, worked())
    part = "%s_part2.json" % CANARY
    split(tmp_path, "repo1/d1/r1", part)
    record = {part: {"agent": 1}}
    rewrite(tmp_path, "repo1/d1/r1", lambda d: d["meta"].pop("parts_findings"))
    assert ("repo1/d1/r1: the report names continuation parts and has no meta.parts_findings "
            "to check them against") in refusal(capsys, tmp_path)
    rewrite(tmp_path, "repo1/d1/r1",
            lambda d: d["meta"].update(parts_findings={"other_part2.json": {"agent": 1}}))
    assert ("repo1/d1/r1: continuation part 1 of 1 has no count in meta.parts_findings"
            in refusal(capsys, tmp_path))
    rewrite(tmp_path, "repo1/d1/r1", lambda d: d["meta"].update(
        parts_findings=dict(record, **{"%s_part3.json" % CANARY: {"agent": 2}})))
    assert ("repo1/d1/r1: the report records findings for 2 continuation part(s) and lists 1"
            in refusal(capsys, tmp_path))
    rewrite(tmp_path, "repo1/d1/r1", lambda d: d["meta"].update(parts_findings=record))
    assert me.main([str(tmp_path)]) == 0
    capsys.readouterr()
    # The list of parts cut away and the record left: the findings are gone unseen.
    rewrite(tmp_path, "repo1/d1/r1", lambda d: d["meta"].pop("parts"))
    assert ("repo1/d1/r1: the report records findings for 1 continuation part(s) and lists none"
            in refusal(capsys, tmp_path))
    rewrite(tmp_path, "repo1/d1/r1", lambda d: d["meta"].update(parts=[], parts_findings={}))
    assert me.main([str(tmp_path)]) == 0                    # no parts, and none recorded


def test_origins_are_counted_as_the_report_writer_counts_them():
    assert me.PARTS_FINDINGS == render.PARTS_FINDINGS
    findings = [agent("A"), agent("B", source=DROP), agent("C", source=None), tool("t1"),
                tool("t2"), agent("D", source="tool:other"), agent("E", source="not a tool:x")]
    wanted: dict = {}
    for finding in findings:
        origin = render.finding_origin(finding)
        wanted[origin] = wanted.get(origin, 0) + 1
    assert me.origins(findings) == wanted == {"agent": 4, "tool:%s" % CANARY: 2, "tool:other": 1}
    assert me.origins([7, None, "tool:x"]) == {"agent": 3}      # no finding: counted, not read


def test_a_report_the_real_writer_split_is_read_whole(tmp_path):
    """`render.write_report` splits a large report and records what each part holds. The
    tool reads its files as they are, and scores them as the unsplit report."""
    findings = [agent("K%d" % number, file="src/k%d.py" % number, description="x" * 2000)
                for number in range(6)] + [tool("t%d" % number, description="x" * 2000)
                                           for number in range(3)]
    tree = worked()
    tree["repo1"]["d1"]["r1"] = run(findings, ONE, FA)
    whole = me.measure(lay(tmp_path / "whole", tree))
    lay(tmp_path / "split", tree)
    folder = tmp_path / "split" / "repo1/d1/r1"
    doc = json.loads((folder / me.REPORT_NAME).read_text())
    (folder / me.REPORT_NAME).unlink()
    written = render.write_report(doc, str(folder / "20261203-report.json"), max_bytes=12000)
    assert len(written) >= 3                                # the report and two parts or more
    main = json.loads((folder / "20261203-report.json").read_text())
    assert len(main["findings"]) < 9 and len(main["meta"]["parts"]) == len(written) - 1
    assert me.measure(str(tmp_path / "split")) == whole
    assert whole["repos"][0]["drafts"][0]["runs"][0]["all_active"]["high"] == 9


# ---------------------------------------------------------------------------
# What a repo's runs must share, and what ties a report to its folder.
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("change, what", [
    (lambda d: d["meta"].update(version="5.4.0"), "the panopticon version"),
    (lambda d: d["meta"].update(security_mode="redteam"), "the security mode"),
    (lambda d: d["meta"].update(gate_security_mode="redteam"), "the gate's security mode"),
    (lambda d: d["summary"].update(gate_policy="include_unverified"), "the gate policy"),
    (lambda d: d["summary"]["gate_severities"].update(fail_on="CRITICAL"), "--fail-on"),
    (lambda d: d["summary"]["gate_severities"].update(fail_on=None), "--fail-on"),
    (lambda d: d["summary"]["health"]["basis"].update(profile="custom"), "the profile"),
])
def test_runs_that_are_not_one_measurement_are_refused(tmp_path, capsys, change, what):
    lay(tmp_path, worked())
    rewrite(tmp_path, "repo1/d2/r2", change)
    assert "repo repo1: its runs differ in %s" % what in refusal(capsys, tmp_path)


@pytest.mark.parametrize("wheres", [("repo1/d2/r2",), ("repo1/d2/r1", "repo1/d2/r2")],
                         ids=["within a draft", "across drafts"])
def test_runs_whose_gates_ran_under_two_security_modes_are_refused(tmp_path, capsys, wheres):
    """`meta.gate_security_mode` is the mode the gate ran under, whatever `security_mode`
    says. Both runs of one draft under another mode is still two modes in one repo."""
    lay(tmp_path, worked())
    for where in wheres:
        rewrite(tmp_path, where, lambda d: d["meta"].update(gate_security_mode="redteam"))
    assert ("repo repo1: its runs differ in the gate's security mode, so they are not one "
            "measurement") in refusal(capsys, tmp_path)


def without(keys):
    """A change that takes the field at `keys` out of a report."""
    def change(doc):
        holder = doc
        for key in keys[:-1]:
            holder = holder[key]
        del holder[keys[-1]]
    return change


# The schema itself requires these two, so its refusal comes first.
SCHEMA_REQUIRED = {("meta", "version"): "properties/meta/required",
                   ("meta", "security_mode"): "properties/meta/required"}


@pytest.mark.parametrize("keys", [keys for _what, keys in me.SHARED]
                         + [("summary", "gate_severities")], ids=".".join)
def test_a_comparison_field_missing_on_every_report_is_refused(tmp_path, capsys, keys):
    """Absent everywhere is not agreement: nothing says the runs shared it."""
    lay(tmp_path, worked())
    rewrite_all(tmp_path, without(keys))
    err = refusal(capsys, tmp_path)
    if keys in SCHEMA_REQUIRED:
        assert "repo1/d1/r1: the report does not match report-schema.json at: " in err
        assert SCHEMA_REQUIRED[keys] in err
    else:
        field = ".".join(keys + ("fail_on",) if keys[-1] == "gate_severities" else keys)
        assert "repo1/d1/r1: the report has no %s" % field in err


@pytest.mark.parametrize("keys", [keys for _what, keys in me.SHARED], ids=".".join)
def test_every_comparison_field_is_refused_when_absent_whatever_the_schema_says(keys):
    doc = run()[0]
    assert len(me._shared(doc, "here")) == len(me.SHARED)
    without(keys)(doc)
    with pytest.raises(me.Refused) as refused:
        me._shared(doc, "here")
    assert str(refused.value) == "here: the report has no %s" % ".".join(keys)


def test_no_fail_on_is_a_value_every_run_may_share(tmp_path):
    """A run with no `--fail-on` records a null one. That is a value, not a gap."""
    lay(tmp_path, worked())
    rewrite_all(tmp_path, lambda d: d["summary"]["gate_severities"].update(fail_on=None))
    assert me.measure(str(tmp_path))["repos"][0]["pairs"] == {W: 3, B: 12, D: 12}


def test_two_repos_may_differ_in_what_one_repos_runs_must_share(tmp_path):
    tree = worked()
    tree["repo2"] = {"d1": {label: run([], ONE, target_commit=OTHER_SHA, version="5.4.0")
                            for label in ("r1", "r2")}}
    assert len(me.measure(lay(tmp_path, tree))["repos"]) == 2


def test_a_run_that_is_not_a_full_review_is_refused(tmp_path, capsys):
    lay(tmp_path, worked())
    rewrite(tmp_path, "repo1/d1/r1",
            lambda d: d["summary"]["health"]["basis"].update(review_type="delta"))
    assert "repo1/d1/r1 is not a full review" in refusal(capsys, tmp_path)


def test_a_draft_whose_runs_used_two_matrices_was_not_frozen(tmp_path, capsys):
    lay(tmp_path, worked())
    rewrite(tmp_path, "repo1/d1/r2", lambda d: d["meta"]["matrix"].update(matrix_fingerprint=FC))
    assert ("repo repo1, draft d1: its runs did not use one matrix, so the draft was not frozen"
            in refusal(capsys, tmp_path))


def test_each_report_is_tied_to_the_config_beside_it(tmp_path, capsys):
    lay(tmp_path, worked())
    beside = tmp_path / "repo1/d1/r1" / me.CONFIG_NAME
    beside.write_text(TWO)              # another draft's config
    assert ("repo1/d1/r1: panopticon.yml is not the config its report ran under"
            in refusal(capsys, tmp_path))
    beside.write_text("groups: [%s" % CANARY)       # not a config at all
    assert "is not the config its report ran under" in refusal(capsys, tmp_path)
    beside.write_text(ONE + "\n# a comment and a blank line do not change the config\n")
    assert me.main([str(tmp_path)]) == 0
    capsys.readouterr()
    beside.unlink()
    assert "repo1/d1/r1 has no panopticon.yml" in refusal(capsys, tmp_path)


def test_a_dirty_tree_is_accepted_only_for_a_working_tree_matrix_and_counted(tmp_path, capsys):
    tree = worked()
    tree["repo1"]["d3"] = {label: run([], THREE, FC, score=95.0, target_dirty=DROP)
                           for label in ("r1", "r2")}
    # A draft of one run is not scored, so its unrecorded run is in neither count.
    tree["repo1"]["d4"] = {"r1": run([], config("four"), "sha256:" + "d" * 64,
                                     target_dirty=DROP)}
    root = lay(tmp_path, tree)
    notes = me.measure(root)["repos"][0]["notes"]
    assert notes["dirty_tree_fresh_matrix_runs"] == 4 and notes["dirty_not_recorded_runs"] == 2
    assert me.main([root]) == 0
    out = capsys.readouterr().out
    assert "4 run(s) scanned a dirty tree whose matrix is a working-tree file" in out
    assert "2 run(s) did not record whether the tree was dirty" in out
    # Nor does a draft that loses a run: d2's remaining dirty run drops out with it.
    (tmp_path / "repo1/d2/r2" / me.REPORT_NAME).unlink()
    notes = me.measure(root)["repos"][0]["notes"]
    assert notes["dirty_tree_fresh_matrix_runs"] == 2 and notes["dirty_not_recorded_runs"] == 2
    rewrite(tmp_path, "repo1/d1/r1", lambda d: d["meta"]["matrix"].update(origin="committed"))
    assert "repo1/d1/r1 scanned a dirty tree and its matrix is not a working-tree file" in (
        refusal(capsys, tmp_path))
    rewrite(tmp_path, "repo1/d1/r1", lambda d: d["meta"].update(target_dirty=False))
    assert me.main([root]) == 0


# ---------------------------------------------------------------------------
# Reports as the pipeline writes them: made by its own report builder, from what the
# driver hands it (the commit and the dirty flag off the run manifest, and where the
# config came from). Still synthetic: nothing is reviewed, and no real run is read.
# ---------------------------------------------------------------------------
WHOLE = [{"name": "g1", "files": ["src/a.py", "src/b.py"]}]
HALVES = [{"name": "g1", "files": ["src/a.py"]}, {"name": "g2", "files": ["src/b.py"]}]


def filed(number, file="src/a.py", line=5, severity="HIGH"):
    """A finding as a review cell files it, under a code the catalog knows (the builder
    rewrites any other). The builder gives it its evidence status."""
    return {"id": "COD-%03d" % number, "title": "%s title" % CANARY, "severity": severity,
            "confidence": "POSSIBLE", "panel": "code", "category": "%s category" % CANARY,
            "code": "COD-X0X", "location": {"file": file, "line_start": line}}


@pytest.fixture
def built(tmp_path, monkeypatch):
    """`built(cfg, groups, ...)`: (report, config text) for one run folder, the report from
    `synth.report.build_report`. The defaults are the measurement's own shape: the draft's
    config committed, and the tree dirty with the run's own state folder."""
    monkeypatch.chdir(tmp_path)         # the builder looks for run artifacts from the cwd
    reviewed = tmp_path / "reviewed"

    def build(cfg, groups, findings=(), commit=SHA, dirty=True, origin="committed",
              mode="standard", suppressed=()):
        for group in groups:
            for name in group["files"]:
                (reviewed / name).parent.mkdir(parents=True, exist_ok=True)
                (reviewed / name).write_text("x = 1\n" * 200)
        inputs = report_mod.ReportInputs(
            run=report_mod.RunConfig(
                target=CANARY, root=str(reviewed), fail_on="high",
                timestamp="2026-12-04T00:00:00Z", security_mode=mode, gate_security_mode=mode,
                target_commit=commit, target_dirty=dirty, matrix_origin=origin,
                matrix_config_sha256=matrix_provenance.text_digest(cfg)),
            findings=findings_mod.FindingSet(findings=[dict(finding) for finding in findings]),
            tools=tool_axis_mod.ToolAxis(gated_suppressed=[dict(row) for row in suppressed]),
            plan=plan_mod.PlanInputs(groups_meta=groups))
        with contextlib.redirect_stderr(io.StringIO()):     # the builder's own progress notes
            report = report_mod.build_report(inputs)
        return json.loads(json.dumps(report)), cfg
    return build


def measured(built, **over):
    """Two drafts of two runs, as the measurement leaves them: each draft's config committed
    in its own single-commit copy, so one commit per draft; every tree dirty."""
    return {"repo1": {
        "d1": {"r1": built(ONE, WHOLE, [filed(1), filed(2, "src/b.py")], **over),
               "r2": built(ONE, WHOLE, [filed(1)], **over)},
        "d2": {"r1": built(TWO, HALVES, [filed(1)], **dict(over, commit=OTHER_SHA)),
               "r2": built(TWO, HALVES, [filed(1)], **dict(over, commit=OTHER_SHA))}}}


def test_the_pipelines_own_reports_have_the_shape_these_tests_stand_on(built):
    doc, _cfg = built(ONE, WHOLE, [filed(1)])
    meta = doc["meta"]
    assert (meta["target_commit"], meta["target_dirty"]) == (SHA, True)
    assert meta["matrix"]["origin"] == "committed"
    assert meta["matrix"]["config_sha256"] == matrix_provenance.text_digest(ONE)
    assert meta["coverage"][me.SUPPRESSED_GATED] == {}
    assert doc["summary"]["health"]["basis"]["review_type"] == "full"
    assert [finding["evidence"]["status"] for finding in doc["findings"]] == ["unverified"]
    # Two drafts cut one tree two ways: two matrices.
    assert meta["matrix"]["matrix_fingerprint"] != (
        built(TWO, HALVES)[0]["meta"]["matrix"]["matrix_fingerprint"])
    # What says a tree was dirty is one true-or-false: nothing names what was dirty.
    assert sorted(key for key in meta if "dirty" in key) == ["target_dirty"]
    # And nothing in a report is a digest of the reviewed tree: with the commit left out,
    # two reports of two commits are the same report.
    other = built(ONE, WHOLE, [filed(1)], commit=OTHER_SHA)[0]
    assert other["meta"].pop("target_commit") == OTHER_SHA and meta.pop("target_commit") == SHA
    assert other == doc


def test_a_tree_dirty_under_a_committed_config_is_scored_only_on_the_operators_word(
        tmp_path, capsys, built):
    """Every run of the measurement reports a dirty tree: the run's own state folder is in
    it. The report does not say what was dirty, so the tool cannot tell that from real
    edits. It refuses, says why, and names the flag by which the operator says so."""
    root = lay(tmp_path / "root", measured(built))
    err = refusal(capsys, root)
    assert err == (
        "matrix_effect: refused: repo1/d1/r1 scanned a dirty tree and its matrix is not a "
        "working-tree file, so the code it reviewed may not be the commit's. The report does "
        "not record what was dirty: if it was only panopticon's own state folder, say so with "
        "--dirt-is-state-folder\n")
    assert me.main([root, "--dirt-is-state-folder", "--out", str(tmp_path / "effect.json")]) == 0
    out, err = capsys.readouterr()
    doc = json.loads((tmp_path / "effect.json").read_text())
    assert err == "" and doc == me.measure(root, dirt_is_state=True)
    assert doc["dirt_is_state_folder"] is True
    notes = doc["repos"][0]["notes"]
    assert notes["dirty_tree_on_operator_word_runs"] == 4
    assert notes["dirty_tree_fresh_matrix_runs"] == 0 and notes["dirty_not_recorded_runs"] == 0
    assert ("- DIRTY, ON THE OPERATOR'S WORD: 4 run(s) scanned a dirty tree whose matrix is not "
            "a working-tree file. A report does not record what was dirty; "
            "--dirt-is-state-folder says it was only panopticon's own state folder, and that "
            "is not checked.") in out
    assert doc["repos"][0]["pairs"] == {W: 2, B: 4, D: 4}
    assert doc["repos"][0]["measures"][W]["all_active.jaccard"]["mean"] == 0.75    # 1/2 and 1


def test_the_operators_word_covers_dirt_and_nothing_else(tmp_path, capsys, built):
    # Clean trees: nothing to take on anyone's word, with the flag or without.
    root = lay(tmp_path / "clean", measured(built, dirty=False))
    for flags in ([], ["--dirt-is-state-folder"]):
        assert me.main([root, *flags]) == 0
        assert "DIRTY" not in capsys.readouterr().out
    assert me.measure(root)["dirt_is_state_folder"] is False
    notes = me.measure(root, dirt_is_state=True)["repos"][0]["notes"]
    assert notes["dirty_tree_on_operator_word_runs"] == 0
    # A dirty tree under an uncommitted config is counted as that, flag or no flag.
    root = lay(tmp_path / "fresh", measured(built, origin="working_tree"))
    for word in (False, True):
        notes = me.measure(root, dirt_is_state=word)["repos"][0]["notes"]
        assert (notes["dirty_tree_fresh_matrix_runs"],
                notes["dirty_tree_on_operator_word_runs"]) == (4, 0)
    # A tree whose dirtiness was not recorded stays "not recorded".
    root = lay(tmp_path / "unknown", measured(built, dirty=None))
    notes = me.measure(root, dirt_is_state=True)["repos"][0]["notes"]
    assert (notes["dirty_not_recorded_runs"], notes["dirty_tree_on_operator_word_runs"]) == (4, 0)
    # And the flag lets nothing else through: a config that is not the report's is refused.
    root = lay(tmp_path / "root", measured(built))
    (tmp_path / "root/repo1/d1/r1" / me.CONFIG_NAME).write_text(TWO)
    assert "is not the config its report ran under" in refusal(
        capsys, root, "--dirt-is-state-folder")


def test_two_drafts_may_name_two_commits_and_the_output_says_what_it_cannot_check(
        tmp_path, capsys, built):
    """The measurement commits each draft in its own copy: one commit per draft."""
    root = lay(tmp_path / "root", measured(built))
    assert me.main([root, "--dirt-is-state-folder"]) == 0
    out, err = capsys.readouterr()
    assert err == "" and SHA not in out and OTHER_SHA not in out
    assert ("- COMMITS: the scored drafts were reviewed at 2 commits. A report names its commit "
            "and holds no digest of the tree, so nothing here checks that the commits differ "
            "only in the config.") in out
    repo = me.measure(root, dirt_is_state=True)["repos"][0]
    assert repo["notes"]["commits"] == 2 and repo["pairs"] == {W: 2, B: 4, D: 4}
    # d1 x d2: {A, B} and {A} against {A} twice
    assert repo["measures"][B]["all_active.jaccard"] == {"pairs": 4, "mean": 0.75, "min": 0.5,
                                                         "max": 1.0}
    # One commit under every draft: counted as one, and nothing is said.
    one = lay(tmp_path / "one", {"repo1": {
        draft: {label: built(cfg, groups, dirty=False) for label in ("r1", "r2")}
        for draft, cfg, groups in (("d1", ONE, WHOLE), ("d2", TWO, HALVES))}})
    assert me.measure(one)["repos"][0]["notes"]["commits"] == 1
    assert me.main([one]) == 0
    assert "COMMITS" not in capsys.readouterr().out


def test_a_drafts_runs_must_name_one_commit(tmp_path, capsys, built):
    tree = measured(built)
    tree["repo1"]["d2"]["r2"] = built(TWO, HALVES, [filed(1)], commit=THIRD_SHA)
    root = lay(tmp_path / "root", tree)
    err = refusal(capsys, root, "--dirt-is-state-folder")
    assert err == ("matrix_effect: refused: repo repo1, draft d2: its runs name more than one "
                   "commit, so they did not review one tree\n")
    # A draft with one run is not scored: its commit is compared with nothing, and is not
    # one of the commits the output counts.
    del tree["repo1"]["d2"]["r1"]
    tree["repo1"]["d3"] = {label: built(THREE, HALVES, commit=OTHER_SHA) for label in ("r1", "r2")}
    repo = me.measure(lay(tmp_path / "again", tree), dirt_is_state=True)["repos"][0]
    assert repo["missing"] == [{"draft": "d2", "runs_found": 1}] and repo["notes"]["commits"] == 2


def vendored_critical():
    """A scanner's CRITICAL under a vendored path, as ingest hands the gate a finding it
    kept out of the report body."""
    return dict(filed(9, "vendor/lib/x.py", severity="CRITICAL"), source="tool:bandit",
                suppressed="vendor", fingerprint="%s-vendored" % CANARY)


def test_a_report_whose_gate_counted_findings_it_does_not_hold_is_refused(
        tmp_path, capsys, built):
    """Under redteam the gate and the health score count a CRITICAL the report keeps out of
    its findings. Scored from the findings alone, that run would look quieter than the run
    its own gate failed."""
    quiet = dict(mode="redteam", dirty=False)
    tree = {"repo1": {"d1": {"r1": built(ONE, WHOLE, **quiet),
                             "r2": built(ONE, WHOLE, suppressed=[vendored_critical()], **quiet)}}}
    held, counted = (tree["repo1"]["d1"][label][0] for label in ("r1", "r2"))
    assert held["meta"]["coverage"][me.SUPPRESSED_GATED] == {}
    assert counted["meta"]["coverage"][me.SUPPRESSED_GATED] == {"vendor": 1}
    assert counted["findings"] == [] and (held["summary"]["gate"], counted["summary"]["gate"]) == (
        "PASS", "FAIL")
    assert counted["summary"]["health"]["score"] < held["summary"]["health"]["score"] == 100.0
    root = lay(tmp_path / "root", tree)
    err = refusal(capsys, root)
    assert err == ("matrix_effect: refused: repo1/d1/r2: the gate of the report counted 1 "
                   "finding(s) the report does not hold (meta.coverage.tools_suppressed_gated), "
                   "so its findings are not the set the run was graded on\n")
    assert "vendor" not in err                              # the reason is the target's word


def test_a_zero_count_of_suppressed_gated_findings_is_scored(tmp_path, capsys, built):
    quiet = dict(mode="redteam", dirty=False)
    root = lay(tmp_path / "root", {"repo1": {"d1": {
        label: built(ONE, WHOLE, [filed(1)], **quiet) for label in ("r1", "r2")}}})
    assert me.measure(root)["repos"][0]["pairs"][W] == 1                # {} on both

    def counts(value):
        return lambda d: d["meta"]["coverage"].update({me.SUPPRESSED_GATED: value})
    rewrite(tmp_path / "root", "repo1/d1/r1", counts({"%s-vendor" % CANARY: 0, "venv": 0}))
    assert me.measure(root)["repos"][0]["pairs"][W] == 1                # reasons, counting none
    rewrite(tmp_path / "root", "repo1/d1/r1",
            lambda d: d["meta"]["coverage"].pop(me.SUPPRESSED_GATED))
    assert me.measure(root)["repos"][0]["pairs"][W] == 1                # an older report: no map
    rewrite(tmp_path / "root", "repo1/d1/r1", counts({"%s-vendor" % CANARY: 2, "venv": 1}))
    assert "repo1/d1/r1: the gate of the report counted 3 finding(s)" in refusal(capsys, root)


# ---------------------------------------------------------------------------
# The folders.
# ---------------------------------------------------------------------------
def test_files_and_hidden_entries_are_ignored_where_a_folder_is_expected(tmp_path):
    plain = me.measure(lay(tmp_path / "plain", worked()))
    root = tmp_path / "noisy"
    lay(root, worked())
    for folder in (root, root / "repo1", root / "repo1/d1"):
        (folder / "notes.txt").write_text(CANARY)
        (folder / ".hidden").mkdir()
        (folder / ".DS_Store").write_text(CANARY)
    (root / "repo1/d1/r1" / "extra.json").write_text(CANARY)
    (root / "repo1/d1/r1" / "subfolder").mkdir()
    assert me.measure(str(root)) == plain


@pytest.mark.parametrize("name", ["has space", "a|b", "-leading", "x" * 65, "caf\u00e9",
                                  "%s title" % CANARY])
def test_a_folder_name_that_is_no_label_is_refused_by_level_and_position_never_printed(
        tmp_path, capsys, name):
    lay(tmp_path, worked())
    (tmp_path / "repo1" / name).mkdir()
    position = sorted(["d1", "d2", "d3", name]).index(name) + 1
    err = refusal(capsys, tmp_path)
    assert ("repo1: draft folder %d of 4 (in name order) has a name that is not a plain label"
            % position) in err
    assert name not in err and ascii(name) not in err


def test_the_refusal_says_which_level_the_bad_name_is_at(tmp_path, capsys):
    lay(tmp_path, worked())
    (tmp_path / "repo1/d2" / "run two").mkdir()
    assert "repo1/d2: run folder 3 of 3 (in name order)" in refusal(capsys, tmp_path)
    (tmp_path / "repo1/d2" / "run two").rmdir()
    (tmp_path / "a repo").mkdir()
    assert "ROOT: repo folder 1 of 2 (in name order)" in refusal(capsys, tmp_path)


def test_a_symlinked_folder_is_refused_never_followed(tmp_path, capsys):
    lay(tmp_path / "root", worked())
    lay(tmp_path / "elsewhere", {"repo9": {"d1": {"r1": run([], ONE), "r2": run([], ONE)}}})
    (tmp_path / "root" / "linked").symlink_to(tmp_path / "elsewhere" / "repo9")
    assert ("ROOT holds a symlinked repo folder; a symlink under ROOT is never followed, so "
            "copy the folder in") in refusal(capsys, tmp_path / "root")
    (tmp_path / "root" / "linked").unlink()
    (tmp_path / "root" / "notes").symlink_to(tmp_path / "elsewhere" / "nothing-there")
    assert me.main([str(tmp_path / "root")]) == 0       # a dangling link is no folder


@pytest.mark.parametrize("tail", ["", "/", "/.", "//", "/./"])
def test_a_root_that_is_a_symlink_is_refused_never_followed(tmp_path, capsys, monkeypatch, tail):
    """ROOT is the first folder read. A trailing `/`, as a shell's completion adds, makes
    the system follow the link, so it is looked at without one."""
    lay(tmp_path / "real", worked())
    (tmp_path / "link").symlink_to(tmp_path / "real")
    said = "ROOT is a symlink; it is never followed, so name the folder itself"
    assert said in refusal(capsys, str(tmp_path / "link") + tail)
    monkeypatch.chdir(tmp_path)
    assert said in refusal(capsys, "link" + tail)           # by a relative name too
    assert me.main(["real" + tail]) == 0                    # the folder itself is read
    assert me.main([str(tmp_path / "real") + tail]) == 0


def test_a_root_reached_through_a_dangling_link_is_refused_as_a_symlink(tmp_path, capsys):
    (tmp_path / "link").symlink_to(tmp_path / "nothing-there")
    assert "ROOT is a symlink" in refusal(capsys, tmp_path / "link")


@pytest.mark.parametrize("name", ["", ".", "./", "/", "//", "///", "/.", "/./"])
def test_a_root_with_no_last_name_to_look_at_is_no_symlink(name):
    assert me._is_symlink(name) is False


def test_a_run_folder_holds_exactly_one_report_file(tmp_path, capsys):
    """`report.json`, or a single `<tag>-report.json`; two candidates are never chosen between."""
    named = me.measure(lay(tmp_path, worked()))                     # only report.json
    folder = tmp_path / "repo1/d1/r1"
    tagged = folder / ("20261203-%s-report.json" % CANARY)
    (folder / me.REPORT_NAME).rename(tagged)
    assert me.measure(str(tmp_path)) == named                       # only <tag>-report.json
    (folder / me.REPORT_NAME).write_text(tagged.read_text())
    err = refusal(capsys, tmp_path)                                 # both
    assert ("repo1/d1/r1 holds 2 report files; a run folder holds exactly one, named "
            "report.json or <tag>-report.json") in err
    (folder / me.REPORT_NAME).unlink()
    (folder / "another-report.json").write_text(tagged.read_text())
    assert "repo1/d1/r1 holds 2 report files" in refusal(capsys, tmp_path)   # two tagged ones


def test_a_run_folder_with_json_files_and_no_report_is_refused_not_missing(tmp_path, capsys):
    lay(tmp_path, worked())
    folder = tmp_path / "repo1/d1/r1"
    (folder / me.REPORT_NAME).rename(folder / ("%s-final.json" % CANARY))
    assert ("repo1/d1/r1 holds JSON files but no report; save the run's final report as "
            "report.json or <tag>-report.json") in refusal(capsys, tmp_path)


def test_a_tagged_reports_parts_are_read_by_the_names_it_gives(tmp_path):
    whole = me.measure(lay(tmp_path / "whole", worked()))
    lay(tmp_path / "split", worked())
    folder = tmp_path / "split" / "repo1/d1/r1"
    split(tmp_path / "split", "repo1/d1/r1", "tag-report_part2.json")
    (folder / me.REPORT_NAME).rename(folder / "tag-report.json")
    assert me.measure(str(tmp_path / "split")) == whole


def test_a_root_that_cannot_be_listed_is_refused(tmp_path, capsys):
    assert "ROOT cannot be listed" in refusal(capsys, tmp_path / "absent")


# ---------------------------------------------------------------------------
# The outputs.
# ---------------------------------------------------------------------------
def test_the_markdown_and_the_json_say_the_same(tmp_path, capsys):
    root = lay(tmp_path / "root", worked())
    out_path = tmp_path / "effect.json"
    assert me.main([root, "--out", str(out_path)]) == 0
    out, err = capsys.readouterr()
    doc = json.loads(out_path.read_text())
    assert err == "" and doc == me.measure(root)
    assert doc["tool"] == "matrix_effect" and doc["line_bucket"] == 20
    for rule in doc["rules"]:
        assert "- " + rule in out
    assert ("- Gate-eligible, as the gate itself decides it: evidence status advisor_confirmed, "
            "backup_scope_limited, tool_confirmed; or any status but rejected when the run's "
            "gate policy is include_unverified; and never a finding its path took out of the "
            "gate (the report marks it gate.eligible false).") in out
    assert "## Repo `repo1`" in out
    assert "- 6 run(s) in 3 scored draft(s), realising 3 distinct matrices. Pairs: 3 within, 12 between." in out
    assert "| `d2` | `r1` | FAIL | 70.0 | 1 | 1 | 2 | 0 | 1 | 1 | 2 | 0 |" in out
    assert ("| HIGH+CRITICAL set Jaccard, all active | 0.833 (0.500 to 1.000) over 3 "
            "| 0.139 (0.000 to 0.500) over 12 | -0.694 | -0.694 |") in out
    assert ("| Gate verdict changed (share of pairs) | 1 of 3 (0.333) | 4 of 12 (0.333) "
            "| +0.000 | +0.000 |") in out
    assert ("| Health score difference | 4.000 (0.000 to 10.000) over 3 "
            "| 13.333 (5.000 to 25.000) over 12 | +9.333 | +9.333 |") in out
    assert "Health range: draft `d1` 2.0, draft `d2` 10.0, draft `d3` 0.0; over all runs 25.0." in out
    assert "| `repo1` | -0.694 | -0.694 | +0.000 | +9.333 |" in out
    assert "| mean (repos) | -0.694 (1) |" in out
    # Every table row has its header's width.
    table = [line for line in out.splitlines() if line.startswith("|")]
    widths = [line.count("|") for line in table]
    assert widths and all(line.endswith("|") for line in table)
    assert sorted(set(widths)) == [6, 10, 13]
    assert out.isascii()                # so no terminal's encoding can refuse it


def test_an_out_file_that_cannot_be_written_is_said_plainly(tmp_path, capsys):
    root = lay(tmp_path / "root", worked())
    assert me.main([root, "--out", str(tmp_path / "absent" / "effect.json")]) == 2
    out, err = capsys.readouterr()
    assert out == "" and "cannot write --out (No such file or directory)" in err
    (tmp_path / "a-folder").mkdir()                         # a folder where the file would go
    assert me.main([root, "--out", str(tmp_path / "a-folder")]) == 2
    out, err = capsys.readouterr()
    assert out == "" and "cannot write --out" in err
    assert sorted(os.listdir(tmp_path)) == ["a-folder", "root"]     # and no staged file is left


def test_out_replaces_a_symlink_and_never_writes_through_it(tmp_path, capsys):
    """A link planted at `--out` points at a file of the operator's. The link is replaced
    by the output; the file it pointed at is not touched."""
    root = lay(tmp_path / "root", worked())
    (tmp_path / "elsewhere").mkdir()
    victim = tmp_path / "elsewhere" / "victim.txt"
    victim.write_text("the operator's own file\n")
    out_path = tmp_path / "effect.json"
    out_path.symlink_to(victim)
    assert me.main([root, "--out", str(out_path)]) == 0
    assert victim.read_text() == "the operator's own file\n"
    assert out_path.is_file() and not out_path.is_symlink()
    assert out_path.stat().st_mode & 0o777 == 0o600
    assert json.loads(out_path.read_text()) == me.measure(root)
    assert sorted(os.listdir(tmp_path)) == ["effect.json", "elsewhere", "root"]
    assert os.listdir(tmp_path / "elsewhere") == ["victim.txt"]
    # A link to a file that is not there yet: the output does not create that file.
    out_path.unlink()
    out_path.symlink_to(tmp_path / "elsewhere" / "not-yet.txt")
    assert me.main([root, "--out", str(out_path)]) == 0
    assert out_path.is_file() and not out_path.is_symlink()
    assert os.listdir(tmp_path / "elsewhere") == ["victim.txt"]
    capsys.readouterr()


def test_out_is_staged_beside_its_destination_whatever_the_current_folder(
        tmp_path, capsys, monkeypatch):
    """Beside it, so the move is one rename on one filesystem; and by a bare name too."""
    root = lay(tmp_path / "root", worked())
    (tmp_path / "work").mkdir()
    monkeypatch.chdir(tmp_path / "work")
    moves, replace = [], os.replace

    def spy(staged, final, **more):
        moves.append((os.path.abspath(staged), os.path.abspath(final)))
        return replace(staged, final, **more)
    monkeypatch.setattr(me.os, "replace", spy)
    assert me.main([root, "--out", "effect.json"]) == 0
    assert me.main([root, "--out", str(tmp_path / "there.json")]) == 0
    capsys.readouterr()
    assert [(os.path.dirname(staged), final) for staged, final in moves] == [
        (str(tmp_path / "work"), str(tmp_path / "work" / "effect.json")),
        (str(tmp_path), str(tmp_path / "there.json"))]
    assert os.listdir(tmp_path / "work") == ["effect.json"]
    assert json.loads((tmp_path / "work" / "effect.json").read_text()) == me.measure(root)


def half_then(error):
    """A `json.dump` that writes part of a document and then fails with `error`."""
    def dump(_doc, handle, **_how):
        handle.write('{"all_repos": {"headline"')
        raise error
    return dump


def no_space(*_args, **_more):
    raise OSError(errno.ENOSPC, os.strerror(errno.ENOSPC))


@pytest.mark.parametrize("where, broken", [
    ((json, "dump"), half_then(OSError(errno.ENOSPC, os.strerror(errno.ENOSPC)))),
    ((os, "fsync"), no_space),
    ((os, "replace"), no_space),
], ids=["the disk fills mid-write", "the flush to disk fails", "the move into place fails"])
def test_a_failed_write_leaves_the_previous_out_file_as_it_was(
        tmp_path, capsys, monkeypatch, where, broken):
    root = lay(tmp_path / "root", worked())
    out_path = tmp_path / "effect.json"
    assert me.main([root, "--out", str(out_path)]) == 0
    capsys.readouterr()
    before = out_path.read_bytes()
    assert json.loads(before) == me.measure(root)
    monkeypatch.setattr(*where, broken)
    assert me.main([root, "--out", str(out_path)]) == 2
    monkeypatch.undo()
    out, err = capsys.readouterr()
    assert out == "" and err == ("matrix_effect: refused: cannot write --out (No space left "
                                 "on device)\n")
    assert out_path.read_bytes() == before
    assert sorted(os.listdir(tmp_path)) == ["effect.json", "root"]      # no staged file left


def test_an_interrupted_write_leaves_the_previous_out_file_as_it_was(
        tmp_path, capsys, monkeypatch):
    root = lay(tmp_path / "root", worked())
    out_path = tmp_path / "effect.json"
    out_path.write_text("the last good output\n")
    monkeypatch.setattr(json, "dump", half_then(KeyboardInterrupt()))
    with pytest.raises(KeyboardInterrupt):
        me.main([root, "--out", str(out_path)])
    monkeypatch.undo()
    assert capsys.readouterr().out == ""
    assert out_path.read_text() == "the last good output\n"
    assert sorted(os.listdir(tmp_path)) == ["effect.json", "root"]


class NoRoom:
    """A stdout on a full disk: the write fails, or (buffered) the flush after it does."""

    def __init__(self, fails_at):
        self.fails_at = fails_at

    def write(self, _text):
        if self.fails_at == "write":
            no_space()

    def flush(self):
        no_space()


@pytest.mark.parametrize("fails_at", ["write", "flush"])
def test_a_stdout_that_cannot_be_written_is_refused_like_any_other_output(
        tmp_path, capsys, monkeypatch, fails_at):
    """The markdown is the last thing written. A disk that fills under it is a refusal in
    one line, as for `--out`: no traceback, and the exit code a script reads."""
    root = lay(tmp_path / "root", worked())
    out_path = tmp_path / "effect.json"
    for flags, tail in (([], ""), (["--out", str(out_path)], "; --out was written")):
        monkeypatch.setattr(sys, "stdout", NoRoom(fails_at))
        assert me.main([root, *flags]) == 2
        monkeypatch.undo()
        out, err = capsys.readouterr()
        assert out == "" and err == ("matrix_effect: refused: cannot write the report to stdout "
                                     "(No space left on device)%s\n" % tail)
    assert json.loads(out_path.read_text()) == me.measure(root)     # as the refusal said


def test_an_unexpected_error_while_writing_is_the_tools_own_error(tmp_path, capsys, monkeypatch):
    """Not an OSError: nothing the system refused. Exit 3 and no text of the error."""
    root = lay(tmp_path / "root", worked())

    def broken(_doc, _handle, **_how):
        raise TypeError("%s title" % CANARY)
    monkeypatch.setattr(json, "dump", broken)
    assert me.main([root, "--out", str(tmp_path / "effect.json")]) == 3
    monkeypatch.undo()
    out, err = capsys.readouterr()
    assert out == "" and CANARY not in err
    assert err.startswith("matrix_effect: internal error (TypeError at test_matrix_effect.py:")
    assert os.listdir(tmp_path) == ["root"]                 # no --out, and no staged file


def sink(kind):
    """A file descriptor no write can succeed on."""
    if kind == "a full disk":
        if not os.path.exists("/dev/full"):
            pytest.skip("this system has no /dev/full")
        return os.open("/dev/full", os.O_WRONLY)
    reader, writer = os.pipe()
    os.close(reader)                                        # nobody is reading
    return writer


@pytest.mark.parametrize("kind, said", [("a full disk", "No space left on device"),
                                        ("a closed pipe", "Broken pipe")])
def test_a_real_stdout_that_fails_gives_exit_2_and_one_line(tmp_path, kind, said):
    """On a real process: the interpreter flushes stdout once more as it exits, and a
    second failure there would print an error of its own and exit 120."""
    root = lay(tmp_path / "root", worked())
    stdout = sink(kind)
    try:
        done = subprocess.run(
            ["/usr/bin/env", os.path.abspath(sys.executable), "-I", "-B",
             os.path.join(ROOT, "devtools", "matrix_effect.py"), root],
            cwd=tmp_path, stdout=stdout, stderr=subprocess.PIPE, text=True, timeout=120)
    finally:
        os.close(stdout)
    assert done.returncode == 2, done.stderr
    assert done.stderr == ("matrix_effect: refused: cannot write the report to stdout (%s)\n"
                           % said)


def free_strings(value):
    """Every string VALUE in a document (keys are the schema's own names)."""
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for item in value.values():
            yield from free_strings(item)
    elif isinstance(value, list):
        for item in value:
            yield from free_strings(item)


# The strings the schema binds to a vocabulary or a pattern, so they cannot hold a canary.
BOUND = {"repo", "standard", "working_tree", "confirmed_only", "full", "default", "SEC-001",
         "LIKELY", "security", "HIGH", "CRITICAL", "PASS", "FAIL", "advisor_confirmed",
         "tool_confirmed", "unverified", SHA, FA, FB, FC}


def canaried():
    """The hand-worked repo with a tool finding and an unconfirmed one added."""
    tree = worked()
    tree["repo1"]["d1"]["r1"][0]["findings"] += [tool("t1"), agent("U", status="unverified")]
    tree["repo1"]["d1"]["r2"][0]["findings"] += [tool("t1", line=77)]
    return tree


def test_the_canary_is_in_every_free_text_field_of_every_report():
    for drafts in canaried().values():
        for runs in drafts.values():
            for doc, cfg in runs.values():
                loose = [text for text in free_strings(doc)
                         if CANARY not in text and text not in BOUND
                         and not text.startswith("sha256:")]
                assert loose == [] and CANARY in cfg


def test_no_text_from_a_report_or_a_config_reaches_any_output(tmp_path, capsys):
    root = lay(tmp_path / "root", canaried())
    out_path = tmp_path / "effect.json"
    assert me.main([root, "--out", str(out_path)]) == 0
    out, err = capsys.readouterr()
    written = out_path.read_text()
    for text in (out, err, written):
        assert CANARY not in text and CANARY.lower() not in text.lower()
    # Nor a commit, a hash or a version.
    for secret in (SHA, FA[7:], "5.5.0", "sha256"):
        assert secret not in out and secret not in written


def test_the_outputs_do_not_change_when_every_free_text_does(tmp_path, capsys):
    """Stronger than a canary: two measurements alike in everything but their text give the
    same bytes, so nothing a report says in words can be in them."""
    outputs = []
    for text in ("ALPHA one", "BRAVO-two/three"):
        root = lay(tmp_path / text.split()[0][:5], worked(text))
        out_path = tmp_path / ("%s.json" % text[:5])
        assert me.main([root, "--out", str(out_path)]) == 0
        outputs.append((capsys.readouterr().out, out_path.read_text()))
    assert outputs[0] == outputs[1]


# ---------------------------------------------------------------------------
# Nothing from the input folder is imported or run.
# ---------------------------------------------------------------------------
PLANTED = ("json", "yaml", "jsonschema", "sitecustomize", "usercustomize", "compare_runs",
           "matrix_effect", "_skill_bootstrap", "argparse")


def plant(folder, marker):
    """Modules that would leave `marker` behind if anything imported them."""
    body = "open(%r, 'a').write(__name__ + '\\n')\n" % str(marker)
    for name in PLANTED:
        (folder / ("%s.py" % name)).write_text(body)
    package = folder / "scripts"
    package.mkdir()
    for name in ("__init__", "evidence", "matrix_provenance", "tolerant_json"):
        (package / ("%s.py" % name)).write_text(body)


@pytest.mark.parametrize("flags, with_pythonpath", [(["-I", "-B"], True), ([], False)])
def test_run_by_path_from_inside_the_input_it_imports_nothing_planted_there(
        tmp_path, flags, with_pythonpath):
    """`-I` is the documented safe way to run it: the current directory, PYTHONPATH and
    the user site are all out of the import path, and the tool needs none of them."""
    root = lay(tmp_path / "root", worked())
    marker = tmp_path / "IMPORTED"
    run_folder = tmp_path / "root" / "repo1" / "d1" / "r1"
    plant(run_folder, marker)
    env = {key: value for key, value in os.environ.items() if key != "PYTHONPATH"}
    if with_pythonpath:
        env["PYTHONPATH"] = str(run_folder)
    out_path = tmp_path / "effect.json"
    # `env` with an ABSOLUTE interpreter runs exactly that file, with no PATH search, under a
    # literal launcher. Not its realpath: in a venv that is the base interpreter, which has
    # none of the venv's packages.
    done = subprocess.run(
        ["/usr/bin/env", os.path.abspath(sys.executable), *flags,
         os.path.join(ROOT, "devtools", "matrix_effect.py"), root, "--out", str(out_path)],
        cwd=run_folder, env=env, capture_output=True, text=True, timeout=120)
    assert done.returncode == 0, done.stderr
    assert not marker.exists()
    assert "## Repo `repo1`" in done.stdout and done.stderr == ""
    assert json.loads(out_path.read_text())["repos"][0]["pairs"] == {W: 3, B: 12, D: 12}


# An error no input should cause, put where the scoring will meet it. The tool then runs as
# it does from a shell: by path, as `__main__`.
INJECTED = """
import itertools, runpy, sys
def broken(*_args):
    raise KeyError(%r)
itertools.combinations = broken
sys.argv = sys.argv[1:]
runpy.run_path(sys.argv[0], run_name="__main__")
""" % ("%s title" % CANARY)


@pytest.mark.parametrize("before, layout, code, said", [
    ([], None, 2, "matrix_effect: refused: ROOT cannot be listed"),
    ([], "one run", 2, "matrix_effect: refused: no draft under ROOT has 2 runs"),
    (["-c", INJECTED], "worked", 3, "matrix_effect: internal error (KeyError at <string>:4)"),
    ([], "worked", 0, ""),
], ids=["no such root", "nothing to score", "an injected error", "scored"])
def test_the_exit_codes_a_shell_sees(tmp_path, before, layout, code, said):
    """2 is a refused input, 3 an error of the tool's own, 0 a scored measurement. Asserted as
    numbers, on a real process: a script reads these, never the names in the module."""
    root = tmp_path / "root"
    if layout == "worked":
        lay(root, worked())
    elif layout == "one run":
        lay(root, {"repo1": {"d1": {"r1": run([], ONE)}}})
    done = subprocess.run(
        ["/usr/bin/env", os.path.abspath(sys.executable), "-I", "-B", *before,
         os.path.join(ROOT, "devtools", "matrix_effect.py"), str(root)],
        cwd=tmp_path, capture_output=True, text=True, timeout=120)
    assert done.returncode == code, done.stderr
    assert CANARY not in done.stderr and CANARY not in done.stdout
    if code:
        assert done.stdout == "" and done.stderr.startswith(said)
    else:
        assert done.stderr == "" and "## Repo `repo1`" in done.stdout

"""`driver config-check` (#3967): the grouping-drift check and its two writers."""
import io
import json
import os
import subprocess

import pytest
import yaml

from scripts import config_check
from scripts import config_edit
from scripts import discovery
from scripts import driver
from scripts import groups_schema
from tests.tools.git_repo import make_git_repo

CONFIG = """\
# top comment: who owns what
groups:
  Api:
    # api comment, kept
    match:
    - src/api/a.py
    - src/api/b.py
  Web:
    match:
    - src/web/**   # trailing comment, kept
exclude_paths:
- docs/**
"""

FILES = {"src/api/a.py": "x = 1\n", "src/api/b.py": "x = 1\n",
         "src/web/w.py": "x = 1\n", "docs/guide.md": "# g\n"}


def _repo(tmp_path, files=None, config=CONFIG):
    return make_git_repo(tmp_path=tmp_path, files=dict(FILES, **(files or {})),
                         groups_yml=config)


def _config(repo):
    with open(os.path.join(repo, "panopticon.yml"), encoding="utf-8") as fh:
        return fh.read()


def _run(argv, capsys):
    rc = driver.main(["config-check", *argv])
    out = capsys.readouterr()
    return rc, out.out, out.err


def _json(repo, capsys):
    rc, out, _err = _run([repo, "--json"], capsys)
    return rc, json.loads(out)


class TestReadOnly:
    def test_a_clean_repo_exits_0(self, tmp_path, capsys):
        repo = _repo(tmp_path)
        rc, report = _json(repo, capsys)
        assert rc == 0
        assert report["ungrouped"] == [] and report["stale"] == []
        assert report["drift"] is False

    def test_a_new_file_in_a_grouped_directory_is_suggested_to_that_group(
            self, tmp_path, capsys):
        repo = _repo(tmp_path, {"src/api/new.py": "x = 1\n"})
        rc, report = _json(repo, capsys)
        assert rc == 1
        assert report["ungrouped"] == [{
            "path": "src/api/new.py", "suggested_group": "Api",
            "reason": "2 of 2 siblings in `src/api/` are in Api"}]

    def test_a_new_top_level_directory_is_listed_with_no_suggestion(
            self, tmp_path, capsys):
        repo = _repo(tmp_path, {"newtop/x.py": "x = 1\n"})
        rc, report = _json(repo, capsys)
        assert rc == 1
        [u] = report["ungrouped"]
        assert u["path"] == "newtop/x.py" and u["suggested_group"] is None

    def test_a_stale_group_pattern_is_reported(self, tmp_path, capsys):
        repo = _repo(tmp_path, config=CONFIG.replace(
            "    - src/web/**   # trailing comment, kept\n",
            "    - src/web/**   # trailing comment, kept\n    - src/gone/**\n"))
        rc, report = _json(repo, capsys)
        assert rc == 1
        assert report["stale"] == [{"group": "Web", "claims_no_file": False,
                                    "patterns": [{"axis": "match", "glob": "src/gone/**"}]}]

    def test_a_group_that_claims_nothing_is_stale(self, tmp_path, capsys):
        config = CONFIG + "  Gone:\n    match:\n    - gone/**\n"
        config = config.replace("exclude_paths:\n- docs/**\n", "") + \
            "exclude_paths:\n- docs/**\n"
        repo = _repo(tmp_path, config=config)
        rc, report = _json(repo, capsys)
        assert rc == 1
        assert {"group": "Gone", "claims_no_file": True,
                "patterns": [{"axis": "match", "glob": "gone/**"}]} in report["stale"]

    def test_an_excluded_file_is_reported_as_excluded_not_ungrouped(
            self, tmp_path, capsys):
        repo = _repo(tmp_path)
        rc, report = _json(repo, capsys)
        assert rc == 0
        assert report["excluded"]["exclude_paths"] == [
            {"path": "docs/guide.md", "glob": "docs/**"}]
        assert "docs/guide.md" not in [u["path"] for u in report["ungrouped"]]

    def test_a_shadowed_file_is_reported_but_is_not_drift(self, tmp_path, capsys):
        config = CONFIG.replace("    - src/web/**   # trailing comment, kept\n",
                                "    - src/web/**   # trailing comment, kept\n"
                                "    - src/api/a.py\n")
        repo = _repo(tmp_path, config=config)
        rc, report = _json(repo, capsys)
        assert rc == 0
        assert report["shadowed"] == [{"path": "src/api/a.py", "groups": ["Api", "Web"]}]

    def test_the_ungrouped_set_is_discoverys_own(self, tmp_path, capsys):
        repo = _repo(tmp_path, {"src/api/new.py": "", "newtop/x.py": "",
                                "README.md": "# r\n", "tests/test_x.py": ""})
        _rc, report = _json(repo, capsys)
        out = tmp_path / "groups.json"
        assert discovery.main(["--repo-scan", repo, "--out", str(out)]) == 0
        scanned = json.loads(out.read_text())
        assert sorted(u["path"] for u in report["ungrouped"]) == \
            scanned["ungrouped_files"]
        assert scanned["ungrouped_files"]

    def test_the_human_report_names_each_section(self, tmp_path, capsys):
        repo = _repo(tmp_path, {"src/api/new.py": ""})
        rc, out, _err = _run([repo], capsys)
        assert rc == 1
        assert "src/api/new.py -> Api" in out
        assert "docs/guide.md (exclude_paths: docs/**)" in out

    @pytest.mark.parametrize("config", [
        "groups: API\n",                                     # schema error
        "groups:\n  Api:\n    match: src/**\n",             # scalar match
    ])
    def test_a_config_error_exits_2(self, tmp_path, capsys, config):
        repo = _repo(tmp_path, config=config)
        rc, _out, err = _run([repo], capsys)
        assert rc == 2 and "config-check:" in err

    def test_no_config_exits_2(self, tmp_path, capsys):
        repo = make_git_repo(tmp_path=tmp_path, files=FILES)
        rc, _out, err = _run([repo], capsys)
        assert rc == 2 and "driver setup" in err

    @pytest.mark.parametrize("argv", [["--dry-run"], ["--update", "--json"],
                                      ["--update", "--auto-update"]])
    def test_a_usage_error_exits_2(self, tmp_path, capsys, argv):
        repo = _repo(tmp_path)
        try:
            rc = driver.main(["config-check", repo, *argv])
        except SystemExit as exc:                 # argparse's own usage error
            rc = exc.code
        assert rc == 2


class TestSuggestion:
    OWNER = {"src/api/a.py": "Api", "src/api/b.py": "Web",
             "src/lib/x/one.py": "Lib", "src/lib/y/two.py": "Lib",
             "src/lib/z/three.py": "Web", "README.md": "Docs"}
    CATALOG = {"Api": {}, "Web": {}, "Lib": {}}

    def test_a_tie_is_no_suggestion(self):
        gid, reason = config_check.suggest_group("src/api/c.py", self.OWNER, self.CATALOG)
        assert gid is None and reason.startswith("tie")

    def test_the_nearest_ancestor_decides_when_no_sibling_is_grouped(self):
        gid, reason = config_check.suggest_group("src/lib/new/q.py", self.OWNER,
                                                 self.CATALOG)
        assert (gid, reason) == ("Lib", "2 of 3 files under `src/lib/` are in Lib")

    def test_the_repo_root_is_never_evidence(self):
        assert config_check.suggest_group("top.py", self.OWNER, self.CATALOG)[0] is None

    def test_only_committed_groups_are_candidates(self):
        owner = {"docs/a.md": "Docs", "docs/b.md": "Docs"}
        assert config_check.suggest_group("docs/c.md", owner, self.CATALOG)[0] is None


def _feed(*answers):
    it = iter(answers)

    def read():
        try:
            return next(it)
        except StopIteration:
            raise EOFError from None
    return read


class TestUpdate:
    def test_picking_a_group_that_does_not_exist_is_refused(self, tmp_path):
        repo = _repo(tmp_path, {"newtop/x.py": ""})
        before = _config(repo)
        out = io.StringIO()
        rc = config_check.update(repo, read=_feed("g Nope", "q"), out=out)
        assert "no group `Nope`; config-check never creates one" in out.getvalue()
        assert rc == 1 and _config(repo) == before

    def test_quit_writes_nothing(self, tmp_path):
        repo = _repo(tmp_path, {"src/api/new.py": ""})
        before = _config(repo)
        rc = config_check.update(repo, read=_feed("a", "q"), out=io.StringIO())
        assert rc == 1 and _config(repo) == before

    def test_declining_the_final_confirm_writes_nothing(self, tmp_path):
        repo = _repo(tmp_path, {"src/api/new.py": ""})
        before = _config(repo)
        out = io.StringIO()
        rc = config_check.update(repo, read=_feed("a", "n"), out=out)
        assert "+    - src/api/*" in out.getvalue()        # the diff came first
        assert rc == 1 and _config(repo) == before

    def test_an_accepted_pick_is_written_after_the_confirm(self, tmp_path):
        repo = _repo(tmp_path, {"newtop/x.py": ""})
        rc = config_check.update(repo, read=_feed("g Web", "y"), out=io.StringIO())
        assert rc == 0
        assert "    - src/web/**   # trailing comment, kept\n    - newtop/*\n" \
            in _config(repo)


class TestAutoUpdate:
    def test_it_applies_only_a_clear_winner_and_comments_survive(self, tmp_path, capsys):
        repo = _repo(tmp_path, {"src/api/new.py": "", "newtop/x.py": ""})
        before = _config(repo)
        rc, out, _err = _run([repo, "--auto-update"], capsys)
        assert rc == 1                                    # newtop/x.py is left
        assert "left ungrouped: newtop/x.py" in out
        after = _config(repo)
        assert after == before.replace("    - src/api/b.py\n",
                                       "    - src/api/b.py\n    - src/api/*\n")
        for line in before.splitlines():
            assert line in after.splitlines()

    def test_the_written_config_round_trips_and_a_rerun_is_clean(self, tmp_path, capsys):
        repo = _repo(tmp_path, {"src/api/new.py": ""})
        assert _run([repo, "--auto-update"], capsys)[0] == 0
        _groups, errors = groups_schema.parse_groups(yaml.safe_load(_config(repo)))
        assert errors == []
        rc, report = _json(repo, capsys)
        assert rc == 0 and report["ungrouped"] == []

    def test_a_tie_is_left_alone(self, tmp_path, capsys):
        config = CONFIG.replace("    - src/api/b.py\n", "") + ""
        config = config.replace("    - src/web/**   # trailing comment, kept\n",
                                "    - src/web/**   # trailing comment, kept\n"
                                "    - src/api/b.py\n")
        repo = _repo(tmp_path, {"src/api/new.py": ""}, config=config)
        before = _config(repo)
        rc, out, _err = _run([repo, "--auto-update"], capsys)
        assert rc == 1 and "left ungrouped: src/api/new.py (tie" in out
        assert _config(repo) == before

    def test_dry_run_prints_the_diff_and_writes_nothing(self, tmp_path, capsys):
        repo = _repo(tmp_path, {"src/api/new.py": ""})
        before = _config(repo)
        rc, out, _err = _run([repo, "--auto-update", "--dry-run"], capsys)
        assert "would assign src/api/new.py -> Api" in out and "+    - src/api/*" in out
        assert rc == 1 and _config(repo) == before

    def test_a_directory_shared_with_another_group_gets_exact_paths(self, tmp_path,
                                                                     capsys):
        config = CONFIG.replace("    - src/web/**   # trailing comment, kept\n",
                                "    - src/web/**   # trailing comment, kept\n"
                                "    - src/api/c.py\n")
        repo = _repo(tmp_path, {"src/api/c.py": "", "src/api/new.py": ""},
                     config=config)
        assert _run([repo, "--auto-update"], capsys)[0] == 0
        assert "    - src/api/b.py\n    - src/api/new.py\n" in _config(repo)

    def test_a_flow_style_list_is_refused_and_nothing_written(self, tmp_path, capsys):
        config = CONFIG.replace("    match:\n    - src/api/a.py\n    - src/api/b.py\n",
                                "    match: [src/api/a.py, src/api/b.py]\n")
        repo = _repo(tmp_path, {"src/api/new.py": ""}, config=config)
        before = _config(repo)
        rc, _out, err = _run([repo, "--auto-update"], capsys)
        assert rc == 2 and "flow style" in err
        assert _config(repo) == before

    def test_the_file_mode_is_kept(self, tmp_path, capsys):
        repo = _repo(tmp_path, {"src/api/new.py": ""})
        os.chmod(os.path.join(repo, "panopticon.yml"), 0o600)
        assert _run([repo, "--auto-update"], capsys)[0] == 0
        assert os.stat(os.path.join(repo, "panopticon.yml")).st_mode & 0o777 == 0o600

    def test_a_symlinked_config_is_refused(self, tmp_path, capsys):
        repo = _repo(tmp_path, {"src/api/new.py": ""})
        real = os.path.join(repo, "real.yml")
        os.rename(os.path.join(repo, "panopticon.yml"), real)
        os.symlink("real.yml", os.path.join(repo, "panopticon.yml"))
        rc, _out, _err = _run([repo, "--auto-update"], capsys)
        assert rc == 2
        assert os.path.islink(os.path.join(repo, "panopticon.yml"))

    def test_a_config_edited_meanwhile_is_not_overwritten(self, tmp_path):
        repo = _repo(tmp_path, {"src/api/new.py": ""})
        _report, _code, s = config_check.check(repo)
        old, new = config_check.plan_edit(s, {"src/api/new.py": "Api"})
        with open(s["config"], "a", encoding="utf-8") as fh:
            fh.write("# someone else\n")
        with pytest.raises(config_edit.EditRefused, match="changed"):
            config_check.write_config(repo, s["config"], old, new)


class TestNoLaunch:
    @pytest.mark.parametrize("argv", [[], ["--auto-update"], ["--auto-update", "--dry-run"]])
    def test_only_git_is_ever_started(self, tmp_path, capsys, monkeypatch, argv):
        repo = _repo(tmp_path, {"src/api/new.py": ""})
        started = []
        real = subprocess.Popen.__init__

        def spy(self, args, *a, **kw):
            started.append(os.path.basename(args[0] if isinstance(args, (list, tuple))
                                            else str(args).split()[0]))
            return real(self, args, *a, **kw)
        monkeypatch.setattr(subprocess.Popen, "__init__", spy)
        _run([repo, *argv], capsys)
        assert started and set(started) == {"git"}


class TestEditor:
    def test_a_subgroup_list_at_its_keys_indent_is_appended(self):
        text = ("version: 1\ngroups:\n  UI:\n    Admin:\n      match:\n      - ui/admin/**\n"
                "      tests:\n      - t/admin/**\n    Public:\n      match:\n"
                "      - ui/pub/**\n")
        new = config_edit.append_entries(text, {("UI:Admin", "match"): ["ui/x.py"]})
        assert new == text.replace("      - ui/admin/**\n",
                                   "      - ui/admin/**\n      - ui/x.py\n")

    def test_an_entry_that_needs_quoting_is_quoted(self):
        text = "groups:\n  A:\n    match:\n      - a\n"
        new = config_edit.append_entries(text, {("A", "match"): ["b: c"]})
        assert yaml.safe_load(new)["groups"]["A"]["match"] == ["a", "b: c"]

    def test_a_missing_final_newline_stays_missing(self):
        text = "groups:\n  A:\n    match:\n      - a"
        assert config_edit.append_entries(text, {("A", "match"): ["b"]}) == \
            "groups:\n  A:\n    match:\n      - a\n      - b"

    def test_an_aliased_list_is_refused(self):
        text = "x: &l\n  - a\ngroups:\n  A:\n    match: *l\n"
        with pytest.raises(config_edit.EditRefused):
            config_edit.append_entries(text, {("A", "match"): ["b"]})

    def test_a_group_without_a_match_list_is_refused(self):
        text = "groups:\n  A:\n    tests:\n      - t\n"
        with pytest.raises(config_edit.EditRefused):
            config_edit.append_entries(text, {("A", "match"): ["b"]})

    def test_a_group_without_a_tests_list_gets_one_after_its_last_line(self):
        text = ("groups:\n  A:\n    match:\n    - a\n    # trailing\n"
                "  # B's comment\n  B:\n    match:\n    - b\n")
        new = config_edit.append_entries(text, {("A", "match"): ["c"],
                                                ("A", "tests"): ["t/x.py"]})
        assert new == text.replace("    - a\n", "    - a\n    - c\n    tests:\n"
                                   "      - t/x.py\n")


class TestProof:
    def _survey(self, tmp_path):
        repo = _repo(tmp_path, {"src/api/new.py": ""})
        return config_check.check(repo)[2]

    def test_an_edit_that_moves_another_file_is_refused(self, tmp_path):
        s = self._survey(tmp_path)
        text = _config(os.path.dirname(s["config"])).replace(
            "    - src/api/b.py\n", "    - src/api/b.py\n    - src/**\n")
        with pytest.raises(config_edit.EditRefused, match="src/web/w.py"):
            config_check._prove(s, {"src/api/new.py": "Api"}, text)

    def test_an_edit_that_does_not_validate_is_refused(self, tmp_path):
        s = self._survey(tmp_path)
        text = _config(os.path.dirname(s["config"])).replace(
            "    - src/api/b.py\n", "    - src/api/b.py\n    - src/api/new.py\n    - ''\n")
        with pytest.raises(config_edit.EditRefused, match="would not validate"):
            config_check._prove(s, {"src/api/new.py": "Api"}, text)

    def test_an_edit_that_leaves_an_assigned_file_ungrouped_is_refused(self, tmp_path):
        s = self._survey(tmp_path)
        text = _config(os.path.dirname(s["config"]))
        with pytest.raises(config_edit.EditRefused):
            config_check._prove(s, {"src/api/new.py": "Api"}, text)

    def test_the_planned_edit_passes_its_own_proof(self, tmp_path):
        s = self._survey(tmp_path)
        _old, new = config_check.plan_edit(s, {"src/api/new.py": "Api"})
        config_check._prove(s, {"src/api/new.py": "Api"}, new)

    def test_text_that_does_not_load_as_the_planned_document_is_refused(self, monkeypatch):
        # The backstop behind the locator: whatever the text insert produced,
        # it must load as the old document plus exactly the new entries.
        monkeypatch.setattr(config_edit, "_item_text", lambda entry: "[%s]" % entry)
        with pytest.raises(config_edit.EditRefused, match="does not load"):
            config_edit.append_entries("groups:\n  A:\n    match:\n      - a\n",
                                       {("A", "match"): ["b"]})


TESTS_OWNED = CONFIG.replace("exclude_paths:", "  Tests:\n    match:\n    - tests/**\nexclude_paths:")


class TestTestShapedFiles:
    """#3967 ruling: a test-shaped file follows the sweep's path affinity and
    is written, exact, to the group's `tests:` list."""

    def _repo(self, tmp_path, files):
        return _repo(tmp_path, dict({"tests/test_a.py": ""}, **files), config=TESTS_OWNED)

    def test_it_is_suggested_by_path_affinity(self, tmp_path, capsys):
        repo = self._repo(tmp_path, {"src/api/__tests__/new.test.js": ""})
        rc, report = _json(repo, capsys)
        assert rc == 1
        assert report["ungrouped"] == [{
            "path": "src/api/__tests__/new.test.js", "suggested_group": "Api",
            "reason": "a test file sharing 2 directories with Api's `match:`"}]

    def test_a_tie_on_affinity_is_no_suggestion(self):
        catalog = {"A": {"match": ["src/x/a.py"]}, "B": {"match": ["src/x/b.py"]}}
        gid, reason = config_check.suggest_group("src/x/__tests__/t.js", {}, catalog)
        assert gid is None and "tied" in reason

    def test_siblings_do_not_decide_for_a_test_file(self):
        catalog = {"A": {"match": ["src/x/a.py"]}, "B": {"match": ["lib/**"]}}
        owner = {"src/x/__tests__/one.js": "B", "src/x/__tests__/two.js": "B"}
        assert config_check.suggest_group("src/x/__tests__/t.js", owner, catalog)[0] == "A"

    def test_auto_update_writes_the_exact_path_to_tests(self, tmp_path, capsys):
        repo = self._repo(tmp_path, {"src/api/__tests__/new.test.js": "",
                                     "src/api/__tests__/two.test.js": ""})
        before = _config(repo)
        assert _run([repo, "--auto-update"], capsys)[0] == 0
        assert _config(repo) == before.replace(
            "    - src/api/b.py\n",
            "    - src/api/b.py\n    tests:\n      - src/api/__tests__/new.test.js\n"
            "      - src/api/__tests__/two.test.js\n")
        rc, report = _json(repo, capsys)
        assert rc == 0 and report["ungrouped"] == []


class TestReviewRound1:
    """#3968 seat review: the anchored-body MEDIUM and the guards it found unpinned."""

    @pytest.mark.parametrize("api", [
        "  Api: &b\n    match:\n    - src/api/a.py\n    - src/api/b.py\n",
        "  Api: &b {match: [src/api/a.py, src/api/b.py]}\n",
    ])
    @pytest.mark.parametrize("alias", ["  Web2: *b\n", "  Web2:\n    <<: *b\n"])
    def test_an_anchored_group_is_not_edited(self, tmp_path, capsys, api, alias):
        config = CONFIG.replace(
            "  Api:\n    # api comment, kept\n    match:\n    - src/api/a.py\n"
            "    - src/api/b.py\n", api + alias)
        repo = _repo(tmp_path, {"src/api/new.py": ""}, config=config)
        before = _config(repo)
        rc, _out, err = _run([repo, "--auto-update"], capsys)
        assert rc == 2 and "anchored" in err
        assert _config(repo) == before

    @pytest.mark.parametrize("alias", ["  B: *b\n", "  B:\n    <<: *b\n"])
    def test_the_backstop_refuses_a_change_that_reaches_another_group(
            self, monkeypatch, alias):
        monkeypatch.setattr(config_edit, "_plain_key", lambda line, gid: None)
        text = "groups:\n  A: &b\n    match:\n    - a\n" + alias
        with pytest.raises(config_edit.EditRefused, match="group B"):
            config_edit.append_entries(text, {("A", "match"): ["c"]})

    def test_the_backstop_compares_subgroups_one_by_one(self, monkeypatch):
        monkeypatch.setattr(config_edit, "_plain_key", lambda line, gid: None)
        text = "groups:\n  P:\n    X: &s\n      match:\n      - a\n    Y: *s\n"
        with pytest.raises(config_edit.EditRefused, match="group P:Y"):
            config_edit.append_entries(text, {("P:X", "match"): ["c"]})

    @pytest.mark.parametrize("alias", ["    Public: *a\n", "    Public:\n      <<: *a\n"])
    def test_an_anchored_subgroup_is_refused_at_its_key_line(self, alias):
        # The subgroup-level `_plain_key`, not the backstop: the message names
        # the anchor, which the backstop's own refusal does not.
        text = ("groups:\n  UI:\n    Admin: &a\n      match:\n      - ui/admin/**\n"
                + alias)
        with pytest.raises(config_edit.EditRefused, match="group `UI:Admin` is anchored"):
            config_edit.append_entries(text, {("UI:Admin", "match"): ["ui/x.py"]})

    def test_a_group_mode_survives_the_umask(self, tmp_path, capsys):
        repo = _repo(tmp_path, {"src/api/new.py": ""})
        os.chmod(os.path.join(repo, "panopticon.yml"), 0o664)
        old = os.umask(0o022)
        try:
            assert _run([repo, "--auto-update"], capsys)[0] == 0
        finally:
            os.umask(old)
        assert os.stat(os.path.join(repo, "panopticon.yml")).st_mode & 0o777 == 0o664

    def test_eof_at_the_first_prompt_quits_and_writes_nothing(self, tmp_path):
        repo = _repo(tmp_path, {"src/api/new.py": ""})
        before = _config(repo)
        out = io.StringIO()
        assert config_check.update(repo, read=_feed(), out=out) == 1
        assert "quit: nothing written" in out.getvalue() and _config(repo) == before

    def test_eof_at_the_confirm_writes_nothing(self, tmp_path):
        repo = _repo(tmp_path, {"src/api/new.py": ""})
        before = _config(repo)
        out = io.StringIO()
        assert config_check.update(repo, read=_feed("a"), out=out) == 1
        assert "nothing written" in out.getvalue() and _config(repo) == before

    def test_crlf_line_endings_are_kept(self, tmp_path, capsys):
        repo = _repo(tmp_path, {"src/api/new.py": ""}, config=CONFIG.replace("\n", "\r\n"))
        assert _run([repo, "--auto-update"], capsys)[0] == 0
        with open(os.path.join(repo, "panopticon.yml"), "rb") as fh:
            data = fh.read()
        assert b"    - src/api/b.py\r\n    - src/api/*\r\n" in data
        # The fixture's own `version: 1` line is LF; every other line stays CRLF.
        assert b"\n" not in data.removeprefix(b"version: 1\n").replace(b"\r\n", b"")

    def test_a_leftover_staging_file_is_refused_and_kept(self, tmp_path):
        repo = _repo(tmp_path, {"src/api/new.py": ""})
        _report, _code, s = config_check.check(repo)
        old, new = config_check.plan_edit(s, {"src/api/new.py": "Api"})
        with open(s["config"] + ".tmp", "w", encoding="utf-8") as fh:
            fh.write("mine\n")
        with pytest.raises(config_edit.EditRefused, match=r"\.tmp exists"):
            config_check.write_config(repo, s["config"], old, new)
        assert _config(repo) == old
        with open(s["config"] + ".tmp", encoding="utf-8") as fh:
            assert fh.read() == "mine\n"

    def test_a_config_turned_symlink_after_planning_is_refused(self, tmp_path):
        repo = _repo(tmp_path, {"src/api/new.py": ""})
        _report, _code, s = config_check.check(repo)
        old, new = config_check.plan_edit(s, {"src/api/new.py": "Api"})
        real = os.path.join(repo, "real.yml")
        os.rename(s["config"], real)
        os.symlink("real.yml", s["config"])
        with pytest.raises(config_edit.EditRefused, match="symlink"):
            config_check.write_config(repo, s["config"], old, new)
        assert os.path.islink(s["config"])
        with open(real, encoding="utf-8") as fh:
            assert fh.read() == old

    def test_prove_refuses_a_group_over_the_entry_cap(self, tmp_path):
        from scripts import setup_proposal
        repo = _repo(tmp_path, {"src/api/new.py": ""})
        _report, _code, s = config_check.check(repo)
        many = "".join("    - src/api/x%d.py\n" % i
                       for i in range(setup_proposal._MAX_GROUP_ENTRIES))
        text = _config(repo).replace("    - src/api/b.py\n",
                                     "    - src/api/b.py\n    - src/api/new.py\n" + many)
        with pytest.raises(config_edit.EditRefused, match="too many match entries"):
            config_check._prove(s, {"src/api/new.py": "Api"}, text)

    def test_prove_refuses_an_exclude_paths_error(self, tmp_path):
        repo = _repo(tmp_path, {"src/api/new.py": ""})
        _report, _code, s = config_check.check(repo)
        text = _config(repo).replace(
            "    - src/api/b.py\n", "    - src/api/b.py\n    - src/api/new.py\n"
        ).replace("- docs/**\n", "- docs/**\n- ''\n")
        with pytest.raises(config_edit.EditRefused, match="exclude_paths"):
            config_check._prove(s, {"src/api/new.py": "Api"}, text)

    def test_an_item_continued_onto_the_next_line_is_appended_after(self):
        text = "groups:\n  A:\n    match:\n    - a\n      b\n  B:\n    match:\n    - z\n"
        new = config_edit.append_entries(text, {("A", "match"): ["c"]})
        assert new == text.replace("      b\n", "      b\n    - c\n")
        assert yaml.safe_load(new)["groups"]["A"]["match"] == ["a b", "c"]

    def test_a_duplicated_group_key_is_refused(self):
        text = "groups:\n  A:\n    match:\n    - a\n  A:\n    match:\n    - b\n"
        with pytest.raises(config_edit.EditRefused, match="appears twice"):
            config_edit.append_entries(text, {("A", "match"): ["c"]})

    def test_a_second_config_name_appearing_after_planning_is_refused(self, tmp_path):
        # The resolver still answers with the same path, so only its disclosure
        # ("both ... present") stops the write.
        repo = _repo(tmp_path, {"src/api/new.py": ""})
        _report, _code, s = config_check.check(repo)
        old, new = config_check.plan_edit(s, {"src/api/new.py": "Api"})
        with open(os.path.join(repo, ".panopticon.yml"), "w", encoding="utf-8") as fh:
            fh.write("version: 1\n")
        with pytest.raises(config_edit.EditRefused, match="both"):
            config_check.write_config(repo, s["config"], old, new)
        assert _config(repo) == old

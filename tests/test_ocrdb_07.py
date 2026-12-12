"""OCRDb 0.7 guides and ranges, on the shipped bundle.

#3330 wrote these against a development snapshot of the 0.7 schema while 0.6.0
shipped. #3856 vendored the 0.7.0 release, so they run on the catalog a review
uses. A bundle that predates guides still takes the legacy menu path, which is
tested on the shipped bundle with its guides removed.
"""

import copy
import hashlib
import json
import os
import tempfile
from unittest import mock

import pytest

from scripts import dispatch, ocrdb, safe_write
from scripts.phases import review, runio, verify


def _bundle_07():
    """The shipped bundle, a copy the test may change."""
    bundle = ocrdb.load_bundle()
    assert bundle is not None and bundle["version"] == "0.7.0"
    return bundle


def _bundle_without_guides():
    """The shipped bundle as a catalog that predates guides, which 0.6.0 was: no
    domain, area or category guide. Its ranges stay, and the legacy menu ignores them."""
    bundle = _bundle_07()
    for block in bundle["domains"].values():
        block.pop("guide", None)
        for area in block["areas"].values():
            area.pop("guide", None)
            area.pop("category_guides", None)
    return bundle


def test_a_bundle_without_guides_keeps_the_legacy_menu_line_for_line():
    """#3330: a pre-guide bundle keeps the menu 0.6.0 reviewers saw, one
    `CODE name (SEVERITY)` line per code and nothing else."""
    bundle = _bundle_without_guides()
    assert ocrdb.domain_outline(bundle, "TST") is None
    rendered = review._render_menu(bundle, "TST")
    entries = bundle["domains"]["TST"]["entries"]
    assert rendered.split("\n") == [
        "%s %s (%s)" % (code, entries[code]["name"], entries[code]["default_severity"])
        for code in sorted(entries)]
    # The 76 codes 0.6.0 had are unchanged in 0.7.0, so their lines are the bytes
    # #3330 pinned for the 0.6.0 menu. TST-F1G is the one code 0.7.0 added.
    legacy = "\n".join(line for line in rendered.split("\n")
                       if not line.startswith("TST-F1G "))
    assert len(legacy) == 3759
    assert hashlib.sha256(legacy.encode()).hexdigest() == (
        "252ed791a4a6efc2a6f1f33788285024a8bcd7dc2ef0dfcdcfd788a1a698bcad"
    )


def test_07_tst_prompt_keeps_only_the_domain_guide_before_every_code():
    bundle = _bundle_07()
    rendered = review._render_menu(bundle, "TST")
    domain = "Domain guide — " + bundle["domains"]["TST"]["guide"]
    area = bundle["domains"]["TST"]["areas"]["A"]
    area_line = "Area A coverage — " + area["guide"]
    category_line = "Category A1 untested-units — " + area["category_guides"]["1"]
    entry_line = "TST-A1A zero-coverage-script (default HIGH; permitted LOW..HIGH)"
    assert rendered.index(domain) < rendered.index(entry_line)
    assert area_line not in rendered
    assert category_line not in rendered

    codes = list(bundle["domains"]["TST"]["entries"])
    assert len(codes) == 77
    lines = rendered.splitlines()
    assert all(sum(line.startswith(code + " ") for line in lines) == 1 for code in codes)


def test_07_menu_names_ranges_and_citable_conditions():
    bundle = _bundle_07()
    rendered = review._render_menu(bundle, "TST")
    severity_range = bundle["domains"]["TST"]["entries"]["TST-A2E"][
        "severity_range"
    ]
    assert "TST-A2E single-case-enum-mapping-coverage (default LOW; permitted INFO..MEDIUM)" in rendered
    assert (
        "lower_when[0] -> INFO — " + severity_range["lower_when"][0]["condition"]
        in rendered
    )
    assert (
        "raise_when[0] -> MEDIUM — " + severity_range["raise_when"][0]["condition"]
        in rendered
    )
    assert ocrdb.severity_range(bundle, "TST-A2E") == severity_range
    del bundle["domains"]["TST"]["entries"]["TST-A2E"]["severity_range"]
    assert ocrdb.severity_range(bundle, "TST-A2E") is None


def test_07_guide_tsv_is_deterministic_one_record_per_line_and_all_domain():
    bundle = _bundle_07()
    first = ocrdb.render_guide_tsv(bundle)
    second = ocrdb.render_guide_tsv(copy.deepcopy(bundle))
    assert first == second
    assert first is not None
    lines = first.splitlines()
    assert first.endswith("\n")
    assert lines
    assert all(line and line.count("\t") in (3, 4) for line in lines)
    assert [line.split("\t", 1)[0] for line in lines
            if line.split("\t", 2)[1] == "domain"] == sorted(bundle["domains"])
    assert {line.split("\t", 1)[0] for line in lines
            if line.split("\t", 2)[1] == "domain"} == set(bundle["domains"])


def test_07_guide_tsv_collapses_embedded_tabs_and_newlines_without_wrapping():
    bundle = copy.deepcopy(_bundle_07())
    bundle["domains"]["TST"]["guide"] = "first\nsecond\tthird"
    bundle["domains"]["TST"]["areas"]["F"]["category_guides"]["1"] = (
        "timeouts\r\n retries\tand clocks"
    )
    rendered = ocrdb.render_guide_tsv(bundle)
    assert rendered is not None
    rows = rendered.splitlines()
    domain = next(row for row in rows if row.startswith("TST\tdomain\t"))
    category = next(row for row in rows if row.startswith("TST-F1\tcategory\t"))
    assert domain.endswith("\tfirst second third")
    assert category.endswith("\ttimeouts retries and clocks")
    assert all(row.count("\t") in (3, 4) for row in rows)


def test_07_guide_tsv_supports_prefix_subtree_and_cross_domain_grep_shapes():
    rendered = ocrdb.render_guide_tsv(_bundle_07())
    assert rendered is not None
    rows = rendered.splitlines()
    subtree = [row for row in rows if row.startswith("TST-F1")]
    assert subtree[0].startswith("TST-F1\tcategory\t")
    assert any(row.startswith("TST-F1A\tcode\t") for row in subtree)
    timeout_domains = {row.split("-", 1)[0].split("\t", 1)[0]
                       for row in rows if "timeout" in row.lower()}
    assert {"AGT", "COD", "OPS", "SEC", "TST"} <= timeout_domains


def test_07_guide_tsv_sorts_areas_categories_numerically_and_codes():
    bundle = {"domains": {"TST": {
        "name": "testing",
        "guide": "domain",
        "areas": {
            "B": {"name": "later", "guide": "later", "categories": {},
                  "category_guides": {}},
            "A": {"name": "first", "guide": "first",
                  "categories": {"10": "ten", "2": "two"},
                  "category_guides": {"10": "ten guide", "2": "two guide"}},
        },
        "entries": {
            "TST-A2B": {"name": "second-code", "default_severity": "LOW",
                         "severity_range": {"floor": "INFO", "ceiling": "LOW"}},
            "TST-A10A": {"name": "tenth", "default_severity": "MEDIUM",
                          "severity_range": {"floor": "LOW", "ceiling": "HIGH"}},
            "TST-A2A": {"name": "first-code", "default_severity": "LOW",
                         "severity_range": {"floor": "INFO", "ceiling": "LOW"}},
        },
    }}}
    rendered = ocrdb.render_guide_tsv(bundle)
    assert rendered is not None
    assert [row.split("\t", 1)[0] for row in rendered.splitlines()] == [
        "TST", "TST-A", "TST-A2", "TST-A2A", "TST-A2B",
        "TST-A10", "TST-A10A", "TST-B",
    ]


def test_07_code_rows_are_compact_and_omit_criteria_but_keep_cross_references():
    rendered = ocrdb.render_guide_tsv(_bundle_07())
    assert rendered is not None
    row = next(line for line in rendered.splitlines()
               if line.startswith("ACC-A1A\tcode\t"))
    assert row.split("\t") == [
        "ACC-A1A",
        "code",
        "Icon only control missing accessible name",
        "HIGH (MEDIUM-HIGH)",
        "see_also: ACC-A1B, ACC-A2A, ACC-A2B, ACC-B1A, ACC-B1C, ACC-C1A, LNG-A1A",
    ]
    criteria = _bundle_07()["domains"]["ACC"]["entries"]["ACC-A1A"]["criteria"]
    assert criteria not in row


def test_a_bundle_without_guides_has_no_guide_document_or_pointer(tmp_path):
    bundle = _bundle_without_guides()
    assert ocrdb.render_guide_tsv(bundle) is None
    assert review._ensure_ocrdb_guide(str(tmp_path), bundle) is None
    absent = tmp_path / "ocrdb-guide.tsv"
    rendered = review._render_menu(bundle, "TST", str(absent))
    assert "ocrdb-guide.tsv" not in rendered
    assert "grep 'TST-F1'" not in rendered


def test_07_pointer_requires_the_document_and_immediately_follows_domain_guide(tmp_path):
    bundle = _bundle_07()
    guide = tmp_path / "ocrdb-guide.tsv"
    without = review._render_menu(bundle, "TST", str(guide))
    assert "grep 'TST-F1'" not in without
    guide.write_text(ocrdb.render_guide_tsv(bundle), encoding="utf-8")
    rendered = review._render_menu(bundle, "TST", str(guide))
    lines = rendered.splitlines()
    domain_index = next(i for i, line in enumerate(lines)
                        if line.startswith("Domain guide — "))
    pointer_index = next(i for i, line in enumerate(lines)
                         if "ocrdb-guide.tsv" in line)
    assert pointer_index == domain_index + 1
    assert "grep 'TST-F1'" in rendered
    assert "grep -i 'timeout'" in rendered
    assert "Before choosing between close codes or citing outside TST" in rendered


def test_07_run_guide_is_written_once_and_granted_to_panel_and_advisor():
    bundle = _bundle_07()
    with tempfile.TemporaryDirectory() as root:
        os.makedirs(os.path.join(root, ".panopticon"))
        with mock.patch("scripts.phases.review.safe_write.write_text",
                        wraps=review.safe_write.write_text) as writer:
            guide = review._ensure_ocrdb_guide(root, bundle)
            assert review._ensure_ocrdb_guide(root, bundle) == guide
        assert writer.call_count == 1
        assert guide == os.path.abspath(runio._pano(root, "ocrdb-guide.tsv"))

        manifest = {"run_id": "R", "host": "claude", "security_mode": "standard"}
        panel = review._cell_entry(
            root, manifest, "tests", "TST", [], [], "claude", bundle,
            inventory=("complete", "inventory complete"), guide_path=guide,
        )
        advisor = verify._verify_entry(
            root, manifest, "tests", "TST", [], [], "claude", bundle,
            "primary", guide_path=guide,
        )
        for entry in (panel, advisor):
            assert guide in entry["scope"]["reads"]
            assert guide in entry["prompt"]


def test_07_guide_preread_symlink_uses_uniform_artifact_path_error(tmp_path):
    bundle = _bundle_07()
    pano = tmp_path / ".panopticon"
    pano.mkdir()
    victim = pano / "precious"
    victim.write_text("PRECIOUS", encoding="utf-8")
    guide = pano / "ocrdb-guide.tsv"
    guide.symlink_to(victim.name)

    with pytest.raises(safe_write.ArtifactPathError) as raised:
        review._ensure_ocrdb_guide(str(tmp_path), bundle)

    assert type(raised.value) is safe_write.ArtifactPathError
    assert raised.value.action == "write"
    assert guide.is_symlink()
    assert victim.read_text(encoding="utf-8") == "PRECIOUS"


def test_advisor_receives_the_panel_rung_and_grades_its_condition():
    bundle = _bundle_07()
    finding = {
        "id": "TST-1",
        "code": "TST-A1D",
        "severity": "MEDIUM",
        "title": "flag is untested",
        "category": "coverage",
        "description": "the enforcement flag is not exercised",
        "location": {"file": "tests/test_cli.py", "line_start": 10},
        "severity_override": {
            "from": "LOW",
            "to": "MEDIUM",
            "reason": "the flag controls an enforcement mode",
            "rung": "raise_when[0]",
        },
    }
    rendered_claim = json.loads(verify._render_findings("/repo", [finding]))[0]
    assert rendered_claim["severity_override"]["rung"] == "raise_when[0]"

    entry = verify._verify_entry(
        "/repo",
        {"run_id": "R", "host": "claude"},
        "tests",
        "TST",
        ["tests/test_cli.py"],
        [finding],
        "claude",
        bundle,
        "primary",
    )
    assert "raise_when[0]" in entry["prompt"]
    assert "condition actually holds" in entry["prompt"]


def test_panel_prompt_requires_citable_rungs_and_controlled_modifiers():
    template = dispatch.load_template("domain-panel.md")[1]
    assert '"rung": "raise_when[0]"' in template
    assert "test-or-fixture-scope" in template
    assert "criteria win" in template
    assert "linked all-domain routing guide" in template
    advisor = dispatch.load_template("domain-advisor.md")[1]
    assert "linked all-domain routing guide" in advisor


def _guide_searches(rendered_menu):
    """The search commands the guide pointer prints, each as an argument list."""
    import shlex
    return [shlex.split(line) for line in rendered_menu.splitlines()
            if line.strip().startswith("grep ")]


def test_each_search_the_pointer_prints_finds_rows_by_regex_and_by_literal_match(tmp_path):
    """#3876: `grep '^SEC-A1' <guide>` finds rows with grep and none with a search
    that matches a literal substring, which is all a reviewer on Codex has. No row
    and no error reads as "there is no such code". Every domain's two examples are
    run both ways, as they are printed."""
    import subprocess
    from scripts import codex_read_tools
    bundle = _bundle_07()
    guide = tmp_path / "ocrdb-guide.tsv"
    guide.write_text(ocrdb.render_guide_tsv(bundle), encoding="utf-8")
    codex = codex_read_tools.Reader({"reads": [str(guide)]}, str(tmp_path))
    assert len(bundle["domains"]) == 10
    for domain in sorted(bundle["domains"]):
        searches = _guide_searches(review._render_menu(bundle, domain, str(guide)))
        assert len(searches) == 2, (domain, searches)
        for command in searches:
            program, *flags, pattern, path = command
            # The one program this test runs, named here and not read off the prompt.
            assert program == "grep" and path == str(guide), command
            with_grep = subprocess.run(["grep", *flags, pattern, path],
                                       capture_output=True, text=True, check=False)
            assert with_grep.returncode == 0 and with_grep.stdout.strip(), (domain, command)
            found = codex.call("search", {"pattern": pattern, "path": str(guide)})
            assert not found.get("isError"), (domain, pattern, found)
            literal = "".join(part.get("text", "") for part in found["content"])
            assert literal.strip(), "a literal search for %r finds no row" % pattern
            # And why: plain text, with nothing a regular expression reads specially.
            assert pattern == pattern.strip() and not set(pattern) & set("^$.*+?[](){}|\\"), pattern
            # The domain's own example leads to the domain's own rows, both ways.
            if pattern.startswith(domain):
                assert any(row.startswith(pattern) for row in with_grep.stdout.splitlines())
                assert ":%s" % pattern in literal

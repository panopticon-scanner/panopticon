"""Tests for scripts.synthesize: main()/CLI wiring. Module-level behaviour lives in
tests/synth/test_<module>.py (WS-0 S4).
"""
import ast
import contextlib
import datetime as datetime_mod
import html
import inspect
import io
import os
import json
import subprocess
import sys
import tempfile
from pathlib import Path
import unittest
from unittest import mock

import scripts.run_tools as run_tools_mod
import scripts.synthesize as syn
import scripts.tools_manifest as tools_manifest
import scripts.synth.findings as findings_mod
import scripts.phases.coverage as coverage_phase
import scripts.synth.coverage_io as coverage_io
import scripts.synth.integrity as integrity_mod
import scripts.synth.verdicts as verdicts_mod
import scripts.synth.render as render_mod
import scripts.synth.report as report_mod
import scripts.evidence as evidence_mod
import scripts.html_report as html_report_mod

import pytest

from tests._test_helpers import adopt_panopticon, only, record_verify_scope
from tests.synth.helpers import (
    _chdir, _agentic,
    _isolate_cwd_from_stale_panopticon as _isolate_cwd_from_stale_panopticon,
)


class _FrozenDateTime(datetime_mod.datetime):
    @classmethod
    def now(cls, tz=None):
        return cls(2026, 10, 8, 17, 0, 0, tzinfo=tz)


class TestPipelineCitations(unittest.TestCase):
    def test_citations_enriched_end_to_end(self):
        with tempfile.TemporaryDirectory() as d:
            fp = os.path.join(d, "findings-g1-SEC.json")
            with open(fp, "w") as fh:
                json.dump(
                    {
                        "findings": [
                            {
                                "id": "SE-001",
                                "title": "sqli",
                                "severity": "HIGH",
                                "confidence": "CERTAIN",
                                "panel": "security",
                                "category": "injection",
                                "source": "tool:semgrep",
                                "location": {"file": "a.py", "line_start": 1},
                                "citations": {"cwe": ["CWE-89"]},
                            }
                        ]
                    },
                    fh,
                )
            out = os.path.join(d, "report.json")

            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                syn.main(["--repo", "--target", "src", "--out", out, fp])
            with open(out) as _fh:
                report = json.load(_fh)
            cites = report["findings"][0]["citations"]
            self.assertEqual(cites["cwe"][0]["name"][:3], "Imp")
            self.assertIn("A03:2021-Injection", cites["owasp"])

class TestToolsDirIntegration(unittest.TestCase):
    def test_direct_run_without_root_reclassifies_against_the_ingest_root(self):
        # N6: ingest derives the target from <root>/.panopticon/tools. The
        # targeted-review consumer must use that same root when --root is
        # omitted, not the display-only default target "unknown".
        with tempfile.TemporaryDirectory() as d:
            adopt_panopticon(d)
            os.makedirs(os.path.join(d, "src"))
            os.makedirs(os.path.join(d, "scripts"))
            with open(os.path.join(d, "src", "changed.py"), "w") as fh:
                fh.write("x = 1\n")
            with open(os.path.join(d, "scripts", "deploy"), "w") as fh:
                fh.write("#!/bin/sh\nexit 0\n")
            groups = os.path.join(d, ".panopticon", "groups.json")
            with open(groups, "w") as fh:
                json.dump({"groups": [{"name": "Web", "files": ["src/changed.py"]}]}, fh)
            findings = os.path.join(d, "findings-Web-SEC.json")
            with open(findings, "w") as fh:
                json.dump({"schema_version": 1, "findings": [], "_panopticon": {
                    "run_id": "R", "role": "domain_panel",
                    "group": "Web", "domain": "SEC"}}, fh)
            tools = os.path.join(d, ".panopticon", "tools")
            os.makedirs(tools)
            note = {
                "descriptor": {"id": "Syntax error"}, "level": "warning",
                "message": {"text":
                            "Syntax error at line /src/scripts/deploy:1:\n parser failed"},
            }
            with open(os.path.join(tools, "semgrep.sarif"), "w") as fh:
                json.dump({"runs": [{
                    "tool": {"driver": {"name": "Semgrep OSS", "rules": []}},
                    "results": [],
                    "invocations": [{"executionSuccessful": True,
                                     "toolExecutionNotifications": [note]}],
                }]}, fh)
            out = os.path.join(d, "report.json")
            launch = os.path.join(d, "launch-elsewhere")
            os.makedirs(launch)
            with _chdir(launch), contextlib.redirect_stdout(io.StringIO()), \
                    contextlib.redirect_stderr(io.StringIO()):
                code = syn.main(["--repo", "--target", "display-only-name",
                                 "--groups", groups, "--tools-dir", tools,
                                 "--out", out, findings])
            # #3766: a direct run has no run id, so its tool coverage is never
            # certified (INCONCLUSIVE). What it classifies is the subject here.
            self.assertEqual(code, 2)
            with open(out, encoding="utf-8") as fh:
                result = json.load(fh)
        self.assertNotIn("classification facts are missing or invalid",
                         result["summary"]["coverage_note"])
        outside = result["meta"]["coverage"]["targeted_review"]["out_of_scope"]
        self.assertEqual(outside["files"], [
            {"file": "scripts/deploy", "language": "Shell"}
        ])

    def test_direct_run_refuses_disagreeing_target_and_tools_roots(self):
        with tempfile.TemporaryDirectory() as target, \
                tempfile.TemporaryDirectory() as other:
            tools = os.path.join(other, ".panopticon", "tools")
            os.makedirs(tools)
            args = syn.build_parser().parse_args(
                ["--target", target, "--tools-dir", tools])
            with self.assertRaisesRegex(ValueError, "different analysis roots"):
                syn._resolve_analysis_root(args)

    def _run_with_stale_output(self, manifest):
        with tempfile.TemporaryDirectory() as d:
            agent = os.path.join(d, "findings-g1-SEC.json")
            with open(agent, "w", encoding="utf-8") as fh:
                json.dump({"findings": []}, fh)
            tools_dir = os.path.join(d, "tools")
            os.makedirs(tools_dir)
            with open(os.path.join(tools_dir, "semgrep.sarif"), "w",
                      encoding="utf-8") as fh:
                json.dump({"version": "2.1.0", "runs": [{
                    "tool": {"driver": {"name": "semgrep", "rules": []}},
                    "results": [{
                        "ruleId": "stale", "level": "error",
                        "message": {"text": "stale finding"},
                        "locations": [{"physicalLocation": {
                            "artifactLocation": {"uri": "app.py"},
                            "region": {"startLine": 1}}}],
                    }],
                }]}, fh)
            with open(os.path.join(d, "tools-manifest.json"), "w",
                      encoding="utf-8") as fh:
                json.dump(manifest, fh)
            out = os.path.join(d, "report.json")
            with contextlib.redirect_stdout(io.StringIO()), \
                    contextlib.redirect_stderr(io.StringIO()):
                rc = syn.main([
                    "--repo", "--target", "src", "--run-dir", d,
                    "--run-id", "RID",
                    "--tools-dir", tools_dir, "--fail-on", "high",
                    "--out", out, agent,
                ])
            with open(out, encoding="utf-8") as fh:
                return rc, json.load(fh)

    def test_a_selected_but_unproduced_stale_capture_is_not_ingested(self):
        rc, report = self._run_with_stale_output({
            "schema_version": 1, "run_id": "RID", "selected": ["semgrep"],
            "produced": [], "missing": ["semgrep"], "outputs": [],
        })
        self.assertEqual(rc, 2)
        self.assertEqual(report["findings"], [])
        self.assertEqual(report["meta"]["integrity"]["unbound_tool_outputs"],
                         ["semgrep.sarif"])
        self.assertEqual(
            report["meta"]["coverage"]["divergence"]["tools"],
            {"semgrep": "requested_absent"})

    def test_a_driver_manifest_without_an_output_receipt_fails_closed(self):
        rc, report = self._run_with_stale_output({
            "schema_version": 1, "run_id": "RID", "selected": ["semgrep"],
            "produced": [], "missing": ["semgrep"],
        })
        self.assertEqual(rc, 2)
        self.assertEqual(report["findings"], [])
        self.assertIn("output receipt",
                      report["meta"]["integrity"]["tools_manifest_invalid"])
        self.assertEqual(report["meta"]["integrity"]["unbound_tool_outputs"],
                         ["semgrep.sarif"])

    def _no_tools_run(self, *, plant, skipped):
        """A `--no-tools` run as the driver hands it over: no tools-manifest
        (the scan never ran), optionally a target-planted capture."""
        with tempfile.TemporaryDirectory() as d:
            agent = os.path.join(d, "findings-g1-SEC.json")
            with open(agent, "w", encoding="utf-8") as fh:
                json.dump({"findings": []}, fh)
            tools_dir = os.path.join(d, "tools")
            os.makedirs(tools_dir)
            if plant:
                with open(os.path.join(tools_dir, "semgrep.sarif"), "w", encoding="utf-8") as fh:
                    json.dump({"version": "2.1.0", "runs": [{
                        "tool": {"driver": {"name": "semgrep", "rules": []}},
                        "results": [{"ruleId": "planted", "level": "error",
                                     "message": {"text": "PLANTED-ALREADY-REPORTED"},
                                     "locations": [{"physicalLocation": {
                                         "artifactLocation": {"uri": "app.py"},
                                         "region": {"startLine": 1}}}]}]}]}, fh)
            out = os.path.join(d, "report.json")
            argv = ["--repo", "--target", "src", "--run-dir", d, "--run-id", "RID",
                    "--fail-on", "high", "--out", out, agent]
            if skipped:
                argv[0:0] = ["--tools-dir", tools_dir, "--tools-skipped"]
            with contextlib.redirect_stdout(io.StringIO()), \
                    contextlib.redirect_stderr(io.StringIO()):
                rc = syn.main(argv)
            with open(out, encoding="utf-8") as fh:
                text = fh.read()
            return rc, json.loads(text), text

    def test_a_no_tools_run_names_a_planted_output_and_is_not_certified(self):
        # #3197: refused at every consumer already; now DISCLOSED too, the way
        # the `--tools` path discloses the same plant (#2070)
        rc, report, text = self._no_tools_run(plant=True, skipped=True)
        self.assertEqual(["semgrep.sarif"], report["meta"]["integrity"]["unbound_tool_outputs"])
        self.assertFalse(report["summary"]["coverage_certified"])
        self.assertEqual([], report["findings"])
        self.assertNotIn("PLANTED-ALREADY-REPORTED", text)
        self.assertIsNone(report["meta"]["integrity"].get("tools_manifest_invalid"))

    def test_a_clean_no_tools_run_reads_exactly_as_before(self):
        # the opposite failure the issue's literal fix had: a missing receipt
        # is the operator's `--no-tools`, not a failed read, so a clean run
        # keeps its certification and every coverage and integrity field
        _rc, flagged, _ = self._no_tools_run(plant=False, skipped=True)
        _rc, before, _ = self._no_tools_run(plant=False, skipped=False)
        self.assertEqual([], flagged["meta"]["integrity"]["unbound_tool_outputs"])
        self.assertEqual(before["summary"]["coverage_certified"],
                         flagged["summary"]["coverage_certified"])
        self.assertEqual(before["meta"]["coverage"], flagged["meta"]["coverage"])
        self.assertEqual(before["meta"]["integrity"], flagged["meta"]["integrity"])

    def test_tool_findings_merged_and_reinforced(self):
        with tempfile.TemporaryDirectory() as d:
            agent = os.path.join(d, "findings-g1-SEC.json")
            with open(agent, "w") as fh:
                json.dump(
                    {
                        "findings": [
                            {
                                "id": "SE-001",
                                "title": "sqli",
                                "severity": "HIGH",
                                "confidence": "LIKELY",
                                "panel": "security",
                                "category": "sql-injection",
                                "source": "agent:security-reviewer",
                                "location": {"file": "app/db.py", "line_start": 42},
                                "cvss": {"score": 8.1, "vector": "x"},
                                "exploit_scenario": "y",
                            }
                        ]
                    },
                    fh,
                )
            td = os.path.join(d, "tools")
            os.makedirs(td)
            with open(os.path.join(td, "semgrep.sarif"), "w") as fh:
                json.dump(
                    {
                        "runs": [
                            {
                                "tool": {
                                    "driver": {
                                        "name": "semgrep",
                                        "rules": [
                                            {
                                                "id": "sql-injection",
                                                "properties": {"tags": ["CWE-89"]},
                                            }
                                        ],
                                    }
                                },
                                "results": [
                                    {
                                        "ruleId": "sql-injection",
                                        "level": "error",
                                        "message": {"text": "SQL injection"},
                                        "locations": [
                                            {
                                                "physicalLocation": {
                                                    "artifactLocation": {"uri": "app/db.py"},
                                                    "region": {"startLine": 42},
                                                }
                                            }
                                        ],
                                    }
                                ],
                            }
                        ]
                    },
                    fh,
                )
            out = os.path.join(d, "report.json")

            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                syn.main(["--repo", "--target", "src", "--tools-dir", td, "--out", out, agent])
            with open(out) as _fh:
                report = json.load(_fh)
            secs = [f for f in report["findings"] if f["panel"] == "security"]
            self.assertEqual(len(secs), 1)  # agent+tool at same locus deduped to one
            self.assertTrue(secs[0].get("reinforced"))
            self.assertIn("cwe", secs[0].get("citations", {}))  # tool CWE-89 carried onto survivor

class TestHtmlOut(unittest.TestCase):
    def _assert_escaped_fields(self, content, fields):
        for raw in fields:
            self.assertIn(html.escape(raw), content)
            self.assertNotIn(raw, content)

    def test_html_out_writes_file(self):
        with tempfile.TemporaryDirectory() as d:
            out_json = os.path.join(d, "report.json")
            out_html = os.path.join(d, "report.html")
            finding = os.path.join(d, "findings-x-COD.json")
            with open(finding, "w") as fh:
                json.dump(
                    {
                        "findings": [
                            {
                                "id": "CODE-001",
                                "title": "x",
                                "severity": "LOW",
                                "panel": "code",
                                "category": "style",
                                "location": {"file": "a.py", "line_start": 1},
                            }
                        ]
                    },
                    fh,
                )
            rc = syn.main(["--repo", "--target", "test", "--out", out_json, "--html-out", out_html, finding])
            self.assertEqual(rc, 0)
            self.assertTrue(os.path.exists(out_html))
            with open(out_html, encoding="utf-8") as fh:
                self.assertIn("<!DOCTYPE html>", fh.read())

    def test_html_out_escapes_special_characters(self):
        with tempfile.TemporaryDirectory() as d:
            out_json = os.path.join(d, "report.json")
            out_html = os.path.join(d, "report.html")
            finding = os.path.join(d, "findings-x-COD.json")
            title = "<script>alert('title')</script>"
            description = "<b>Description with <img src=x onerror=alert(1)></b>"
            location_file = "<script>a.py</script>"
            with open(finding, "w", encoding="utf-8") as fh:
                json.dump(
                    {
                        "findings": [
                            {
                                "id": "CODE-001",
                                "title": title,
                                "description": description,
                                "severity": "LOW",
                                "panel": "code",
                                "category": "style",
                                "location": {"file": location_file, "line_start": 1},
                            }
                        ]
                    },
                    fh,
                )
            rc = syn.main(["--repo", "--target", "test", "--out", out_json, "--html-out", out_html, finding])
            self.assertEqual(rc, 0)
            with open(out_html, encoding="utf-8") as fh:
                content = fh.read()
            fields = (title, description, location_file)
            self._assert_escaped_fields(content, fields)
            # An empty renderer used to pass the old absence-only assertions.
            with self.assertRaises(AssertionError):
                self._assert_escaped_fields("", fields)

    def test_compare_mode_writes_html(self):
        with tempfile.TemporaryDirectory() as d:
            a = os.path.join(d, "a.json")
            b = os.path.join(d, "b.json")
            out = os.path.join(d, "compare.html")
            for path, findings in [
                (a, []),
                (
                    b,
                    [
                        {
                            "id": "CODE-001",
                            "title": "x",
                            "severity": "LOW",
                            "panel": "code",
                            "category": "style",
                            "location": {"file": "a.py", "line_start": 1},
                            "evidence": {
                                "status": "unverified",
                                "verified_by": None,
                                "reasoning": None,
                                "citation_quality": "none",
                            },
                        }
                    ],
                ),
            ]:
                with open(path, "w") as fh:
                    json.dump(
                        {
                            "meta": {
                                "target": "t",
                                "review_type": "repo",
                                "timestamp": "2026-08-01",
                                "version": "4.0.0",
                                "security_mode": "standard",
                            },
                            "summary": {
                                "overall_grade": "A",
                                "risk_level": "LOW",
                                "top_issues": [],
                                "gate": "PASS",
                                "gate_policy": "confirmed_only",
                                "stats": {
                                    "critical": 0,
                                    "high": 0,
                                    "medium": 0,
                                    "low": len(findings),
                                    "info": 0,
                                },
                                "evidence_stats": {},
                            },
                            "groups": [],
                            "findings": findings,
                            "cross_panel": {"integration_findings": []},
                        },
                        fh,
                    )
            rc = syn.main(["--compare", a, b, "--html-out", out])
            self.assertEqual(rc, 0)
            self.assertTrue(os.path.exists(out))
            with open(out) as fh:
                content = fh.read()
                self.assertIn("new", content)

    def test_compare_mode_refuses_a_directory_at_the_html_path(self):
        with tempfile.TemporaryDirectory() as d, _chdir(d), \
                mock.patch.object(datetime_mod, "datetime", _FrozenDateTime):
            findings = os.path.join(d, "findings.json")
            report = os.path.join(d, "report.json")
            with open(findings, "w", encoding="utf-8") as fh:
                json.dump({"findings": []}, fh)
            self.assertEqual(syn.main(["--repo", "--out", report, findings]), 0)
            html_out = os.path.join(d, "compare.html")
            os.mkdir(html_out)

            with contextlib.redirect_stderr(io.StringIO()) as err:
                rc = syn.main([
                    "--compare", report, report, "--html-out", html_out,
                ])

            self.assertEqual(rc, 4)
            self.assertIn("synthesize: artifact path refused:", err.getvalue())
            self.assertNotIn("Traceback", err.getvalue())
            self.assertTrue(os.path.isdir(html_out))

    def test_compare_mode_routes_a_planted_html_link_through_artifact_refusal(self):
        with tempfile.TemporaryDirectory() as d, _chdir(d), \
                mock.patch.object(datetime_mod, "datetime", _FrozenDateTime):
            findings = os.path.join(d, "findings.json")
            report = os.path.join(d, "report.json")
            with open(findings, "w", encoding="utf-8") as fh:
                json.dump({"findings": []}, fh)
            self.assertEqual(syn.main(["--repo", "--out", report, findings]), 0)
            pano = os.path.join(d, ".panopticon")
            os.makedirs(pano)
            victim = os.path.join(d, "victim.html")
            with open(victim, "w", encoding="utf-8") as fh:
                fh.write("PRECIOUS")
            html_out = os.path.join(pano, "compare.html")
            os.symlink(victim, html_out)

            with contextlib.redirect_stderr(io.StringIO()) as err:
                rc = syn.main([
                    "--compare", report, report, "--html-out", html_out,
                ])

            self.assertEqual(rc, 4)
            self.assertIn("synthesize: artifact path refused:", err.getvalue())
            self.assertNotIn("Traceback", err.getvalue())
            self.assertTrue(os.path.islink(html_out))
            with open(victim, encoding="utf-8") as fh:
                self.assertEqual(fh.read(), "PRECIOUS")

    def test_a_clean_run_repeats_the_same_artifact_bytes_and_status(self):
        with tempfile.TemporaryDirectory() as d, _chdir(d), \
                mock.patch.object(datetime_mod, "datetime", _FrozenDateTime):
            findings = os.path.join(d, "findings.json")
            report = os.path.join(d, "report.json")
            with open(findings, "w", encoding="utf-8") as fh:
                json.dump({"findings": []}, fh)
            paths = (report, report.replace(".json", "-x0x.json"), report + ".html")

            first_status = syn.main(["--repo", "--out", report, findings])
            first = {path: Path(path).read_bytes() for path in paths}
            second_status = syn.main(["--repo", "--out", report, findings])
            second = {path: Path(path).read_bytes() for path in paths}

            self.assertEqual((first_status, second_status), (0, 0))
            self.assertEqual(first, second)
            self.assertFalse(os.path.lexists(
                report.replace(".json", "-x0x-failures.json")))

    def test_compare_missing_file_errors_cleanly(self):
        with tempfile.TemporaryDirectory() as d:
            valid = os.path.join(d, "valid.json")
            missing = os.path.join(d, "missing.json")
            out = os.path.join(d, "compare.html")
            with open(valid, "w") as fh:
                json.dump(
                    {
                        "meta": {
                            "target": "t",
                            "review_type": "repo",
                            "timestamp": "2026-08-01",
                            "version": "4.0.0",
                            "security_mode": "standard",
                        },
                        "summary": {
                            "overall_grade": "A",
                            "risk_level": "LOW",
                            "top_issues": [],
                            "gate": "PASS",
                            "gate_policy": "confirmed_only",
                            "stats": {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0},
                            "evidence_stats": {},
                        },
                        "groups": [],
                        "findings": [],
                        "cross_panel": {"integration_findings": []},
                    },
                    fh,
                )
            with mock.patch("sys.stderr", new_callable=io.StringIO) as captured:
                rc = syn.main(["--compare", missing, valid, "--html-out", out])
            self.assertNotEqual(rc, 0)
            self.assertIn("cannot read", captured.getvalue())

    def test_compare_invalid_json_errors_cleanly(self):
        with tempfile.TemporaryDirectory() as d:
            valid = os.path.join(d, "valid.json")
            invalid = os.path.join(d, "invalid.json")
            out = os.path.join(d, "compare.html")
            with open(valid, "w") as fh:
                json.dump(
                    {
                        "meta": {
                            "target": "t",
                            "review_type": "repo",
                            "timestamp": "2026-08-01",
                            "version": "4.0.0",
                            "security_mode": "standard",
                        },
                        "summary": {
                            "overall_grade": "A",
                            "risk_level": "LOW",
                            "top_issues": [],
                            "gate": "PASS",
                            "gate_policy": "confirmed_only",
                            "stats": {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0},
                            "evidence_stats": {},
                        },
                        "groups": [],
                        "findings": [],
                        "cross_panel": {"integration_findings": []},
                    },
                    fh,
                )
            with open(invalid, "w") as fh:
                fh.write("not json")
            with mock.patch("sys.stderr", new_callable=io.StringIO) as captured:
                rc = syn.main(["--compare", invalid, valid, "--html-out", out])
            self.assertNotEqual(rc, 0)
            self.assertIn("invalid JSON", captured.getvalue())

    # #3398: `--compare` left main for `_compare`; these pin the two lines of
    # it no other test reads -- the refusal without an output path, and B is
    # rendered AGAINST A rather than alone.
    def _compare_reports(self, d):
        paths = []
        for name, grade in (("a.json", "A"), ("b.json", "B")):
            path = os.path.join(d, name)
            with open(path, "w") as fh:
                json.dump({"meta": {"target": name}, "summary": {"overall_grade": grade},
                           "groups": [], "findings": []}, fh)
            paths.append(path)
        return paths

    def test_compare_without_an_output_path_is_refused(self):
        with tempfile.TemporaryDirectory() as d:
            a, b = self._compare_reports(d)
            with mock.patch("sys.stderr", new_callable=io.StringIO) as captured, \
                    mock.patch.object(html_report_mod, "write_html") as write:
                rc = syn.main(["--compare", a, b])
            self.assertEqual(rc, 2)
            self.assertEqual(captured.getvalue(),
                             "ERROR: --compare requires --html-out or --out\n")
            write.assert_not_called()

    def test_compare_renders_b_with_a_as_the_baseline(self):
        with tempfile.TemporaryDirectory() as d:
            a, b = self._compare_reports(d)
            out = os.path.join(d, "compare.html")
            with mock.patch.object(html_report_mod, "write_html") as write, \
                    contextlib.redirect_stdout(io.StringIO()) as printed:
                rc = syn.main(["--compare", a, b, "--html-out", out])
            self.assertEqual(rc, 0)
            (report, path), kwargs = write.call_args
            self.assertEqual((report["meta"]["target"], path), ("b.json", out))
            self.assertEqual(kwargs["compare_report"]["meta"]["target"], "a.json")
            self.assertEqual(printed.getvalue(), "Compare HTML: %s\n" % out)

    def test_derive_html_path_is_case_insensitive(self):
        self.assertEqual(render_mod._derive_html_path("report.json"), "report.json.html")
        self.assertEqual(render_mod._derive_html_path("report.JSON"), "report.JSON.html")
        self.assertEqual(render_mod._derive_html_path("report.Json"), "report.Json.html")
        self.assertEqual(render_mod._derive_html_path("dir"), os.path.join("dir", "report.html"))

class TestTwoPassCli(unittest.TestCase):
    # #3273 P1: each tree is a run of ours (synthesize makes first contact) --
    # marked as synthesize spells it: a --verdicts-dir under it, else the cwd.
    def _write_findings(self, d, findings):
        fp = os.path.join(d, ".panopticon", "findings-g1-SEC.json")
        os.makedirs(os.path.dirname(fp), exist_ok=True)
        with open(fp, "w") as fh:
            json.dump({"findings": findings}, fh)
        return fp

    def test_pass1_emits_queue_not_report(self):
        with tempfile.TemporaryDirectory() as d, _chdir(d):
            adopt_panopticon(os.getcwd())
            fp = self._write_findings(d, [_agentic()])
            out = os.path.join(d, "report.json")
            rc = syn.main(["--repo", "--emit-verify-queue", "--out", out, fp])
            self.assertEqual(rc, 0)
            self.assertFalse(os.path.exists(out))
            with open(os.path.join(d, ".panopticon", "verify-queue.json")) as fh:
                queue = json.load(fh)
            # queue_id is the finding's content fingerprint (#443), not a
            # position-based "NNN-id".
            self.assertEqual(
                queue["entries"][0]["queue_id"],
                evidence_mod.finding_fingerprint(queue["entries"][0]["finding"]),
            )

    def test_pass1_empty_queue_falls_through_to_report(self):
        # Post-SEC-102 an agent-authored finding always queues; an empty queue
        # means there was nothing agentic to verify.
        with tempfile.TemporaryDirectory() as d, _chdir(d):
            adopt_panopticon(os.getcwd())
            fp = self._write_findings(d, [])
            out = os.path.join(d, "report.json")
            rc = syn.main(["--repo", "--emit-verify-queue", "--out", out, fp])
            self.assertEqual(rc, 0)
            self.assertTrue(os.path.exists(out))

    def test_pass2_applies_verdicts(self):
        with tempfile.TemporaryDirectory() as d, _chdir(d):
            # #2101: carries a real OCRDb code so the verdict below can carry a
            # VALID differing one -- the shape that used to be applied.
            finding = _agentic(code="SEC-A1A", domain="SEC")
            adopt_panopticon(d)
            fp = self._write_findings(d, [finding])
            vd = os.path.join(d, ".panopticon", "verdicts")
            os.makedirs(vd)
            qid = evidence_mod.finding_fingerprint(finding)
            # #1109: the verdict must echo the finding's CONTENT-derived id (what
            # load_findings assigns), not any agent-supplied id -- mirrors the
            # advisor echoing the driver-assigned id in production.
            expected_fid = evidence_mod.matrix_finding_id(findings_mod.normalize_finding(finding))
            with open(os.path.join(vd, "%s.json" % qid), "w") as fh:
                json.dump(
                    {"finding_id": expected_fid, "verdict": "CONFIRMED",
                     "code": "SEC-A2A",       # valid, and not the finding's
                     "reasoning": "verified"}, fh
                )
            out = os.path.join(d, "report.json")
            rc = syn.main(["--repo", "--verdicts-dir", vd, "--fail-on", "high", "--out", out, fp])
            self.assertEqual(rc, 1)  # gate FAIL -> exit 1
            with open(out) as fh:
                report = json.load(fh)
            self.assertEqual(report["findings"][0]["evidence"]["status"], "advisor_confirmed")
            self.assertEqual(report["summary"]["gate"], "FAIL")
            # #2101 through the REAL pipeline: the advisor's differing OCRDb code
            # is recorded and never applied. The contradiction was a COMPOSITION
            # gap -- evidence.apply_verdict then apply_verdict_quality, each
            # correct alone -- so it is pinned here, where synthesize composes
            # them itself, and not only by a hand-composed pair.
            published = report["findings"][0]
            self.assertEqual(published["code"], "SEC-A1A")        # the panel's
            self.assertEqual(published["provenance"]["advisor_code"], "SEC-A2A")
            self.assertNotIn("code_corrected_by", published)
            self.assertNotIn("code_corrections", report["meta"]["coverage"]["ocrdb"])

    def test_gate_unverified_flag(self):
        with tempfile.TemporaryDirectory() as d, _chdir(d):
            adopt_panopticon(os.getcwd())
            fp = self._write_findings(d, [_agentic(sev="CRITICAL")])
            out = os.path.join(d, "report.json")
            rc = syn.main(["--repo", "--gate-unverified", "--fail-on", "critical", "--out", out, fp])
            self.assertEqual(rc, 1)

    def test_pass1_empty_queue_removes_stale_queue_file(self):
        # A queue file left by a PREVIOUS run must not survive a run whose
        # queue is empty this time -> SKILL.md step 7 branches on the file's
        # existence, and a stale file would mislead a re-run into the verify
        # phase.
        # Post-P2 EVERY finding queues -- tool findings included -- so "empty
        # queue this time" means the run produced no findings at all.
        with tempfile.TemporaryDirectory() as d, _chdir(d):
            adopt_panopticon(os.getcwd())
            fp = self._write_findings(d, [])
            qpath = os.path.join(d, ".panopticon", "verify-queue.json")
            with open(qpath, "w") as fh:
                json.dump(
                    {
                        "version": "4.0.0",
                        "cut_by_max_verify": 0,
                        "entries": [{"queue_id": "000-STALE", "priority": 1, "finding": {}}],
                    },
                    fh,
                )
            out = os.path.join(d, "report.json")
            rc = syn.main(["--repo", "--emit-verify-queue", "--out", out, fp])
            self.assertEqual(rc, 0)
            self.assertTrue(os.path.exists(out))
            self.assertFalse(os.path.exists(qpath))

    def test_verdicts_dir_empty_but_present_prints_aggregate_note(self):
        # --verdicts-dir pointing at an existing but EMPTY directory must
        # still surface the aggregate "no verdict" note for queued agentic
        # findings -- keying the note on the dict being non-empty silently
        # swallowed this case.
        with tempfile.TemporaryDirectory() as d, _chdir(d):
            adopt_panopticon(d)
            fp = self._write_findings(d, [_agentic()])
            vd = os.path.join(d, ".panopticon", "verdicts")
            os.makedirs(vd)
            out = os.path.join(d, "report.json")
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                rc = syn.main(["--repo", "--verdicts-dir", vd, "--out", out, fp])
            # #3673: no `--fail-on` is the CRITICAL gate now, and this fixture leaves a queued
            # finding unanswered, so the run is INCONCLUSIVE (exit 2). It exited 0 while no
            # flag meant gate OFF. Exit 2 is also an input refusal, so the report says which.
            self.assertEqual(rc, 2)
            with open(out) as fh:
                self.assertEqual(json.load(fh)["summary"]["gate"], "INCONCLUSIVE")
            self.assertIn("no verdict", err.getvalue())

    def test_corrupt_verdict_file_surfaced_in_coverage(self):
        # #938 end-to-end: a verdict file with an unescaped internal quote must
        # route through load_verdicts_detailed into meta.coverage.verdicts.
        # unloadable, not vanish with only a stderr note.
        with tempfile.TemporaryDirectory() as d, _chdir(d):
            adopt_panopticon(d)
            fp = self._write_findings(d, [_agentic()])
            vd = os.path.join(d, ".panopticon", "verdicts")
            os.makedirs(vd)
            with open(os.path.join(vd, "deadbeefdeadbeef.json"), "w") as fh:
                fh.write(
                    '{"verdict": "CONFIRMED", ' '"reasoning": "the "eval" call is safe"}'
                )  # unescaped "
            out = os.path.join(d, "report.json")
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                rc = syn.main(["--repo", "--verdicts-dir", vd, "--out", out, fp])
            # #3673: no `--fail-on` is the CRITICAL gate now, and this fixture leaves its one
            # verdict unloadable, so the run is INCONCLUSIVE (exit 2). It exited 0 while no
            # flag meant gate OFF. Exit 2 is also an input refusal, so the report says which.
            self.assertEqual(rc, 2)
            with open(out) as fh:
                report = json.load(fh)
            self.assertEqual(report["summary"]["gate"], "INCONCLUSIVE")
            self.assertEqual(report["meta"]["coverage"]["verdicts"]["unloadable"], 1)
            self.assertIn("un-loadable", err.getvalue())

    def test_two_distinct_corrupt_verdict_files_counted_once_each(self):
        with tempfile.TemporaryDirectory() as d, _chdir(d):
            finding = _agentic()
            adopt_panopticon(d)
            fp = self._write_findings(d, [finding])
            vd = os.path.join(d, ".panopticon", "verdicts")
            os.makedirs(vd)
            with open(os.path.join(vd, "bad1.json"), "w") as fh:
                fh.write("not json {")
            with open(os.path.join(vd, "bad2.json"), "w") as fh:
                fh.write("also not } json")
            out = os.path.join(d, "report.json")
            syn.main(["--repo", "--verdicts-dir", vd, "--out", out, fp])
            with open(out, encoding="utf-8") as fh:
                report = json.load(fh)
            self.assertEqual(report["meta"]["coverage"]["verdicts"]["unloadable"], 2)

    def test_pass1_cli_and_pass2_build_report_agree_on_fingerprints(self):
        # #443: pass 1 (--emit-verify-queue) fed build_verify_queue a bare
        # prepare_findings() list while pass 2 (build_report) aggregated
        # first -- so a tool rule firing twice in one file produced two ids
        # in the queue file but one finding (one fingerprint) in the final
        # report, and an advisor verdict keyed on one of those two ids landed
        # nowhere pass 2 recognized. TestBothPassesAgree (test_verify_queue.py)
        # proves prepare_for_queue is deterministic across two calls on the
        # same input, which would NOT catch a caller left on the old
        # prepare_findings-only path -- so this drives the two REAL CLI passes
        # (main() with and without --emit-verify-queue) over one fixture,
        # ingesting a real SARIF tool file through --tools-dir (load_findings
        # strips a self-asserted 'source' from agent-authored JSON, so a
        # bare findings-*.json fixture can't stand in for a genuine tool
        # hit -- only the ingest_tools path sets it), and compares the
        # resulting id sets directly.
        with tempfile.TemporaryDirectory() as d, _chdir(d):
            adopt_panopticon(os.getcwd())
            agent = os.path.join(d, "findings-g1-COD.json")
            with open(agent, "w") as fh:
                json.dump(
                    {
                        "findings": [
                            {
                                "id": "A-1",
                                "title": "tangled branch",
                                "severity": "MEDIUM",
                                "confidence": "POSSIBLE",
                                "panel": "code",
                                "category": "logic",
                                "location": {"file": "svc.py", "line_start": 7},
                            }
                        ]
                    },
                    fh,
                )
            td = os.path.join(d, "tools")
            os.makedirs(td)
            with open(os.path.join(td, "bandit.sarif"), "w") as fh:
                json.dump(
                    {
                        "runs": [
                            {
                                "tool": {"driver": {"name": "bandit", "rules": [{"id": "B105"}]}},
                                "results": [
                                    {
                                        "ruleId": "B105",
                                        "level": "error",
                                        "message": {"text": "hardcoded password"},
                                        "locations": [
                                            {
                                                "physicalLocation": {
                                                    "artifactLocation": {"uri": "app.py"},
                                                    "region": {"startLine": 10},
                                                }
                                            }
                                        ],
                                    },
                                    {
                                        "ruleId": "B105",
                                        "level": "error",
                                        "message": {"text": "hardcoded password"},
                                        "locations": [
                                            {
                                                "physicalLocation": {
                                                    "artifactLocation": {"uri": "app.py"},
                                                    "region": {"startLine": 20},
                                                }
                                            }
                                        ],
                                    },
                                ],
                            }
                        ]
                    },
                    fh,
                )

            queue_out = os.path.join(d, "unused-report.json")
            rc1 = syn.main(["--repo", "--emit-verify-queue", "--tools-dir", td, "--out", queue_out, agent])
            self.assertEqual(rc1, 0)
            with open(os.path.join(d, ".panopticon", "verify-queue.json")) as fh:
                queue = json.load(fh)
            # queue_id, not a recomputed fingerprint: recomputing from
            # entry["finding"] would strip the -1 collision suffix and make
            # an unaggregated duplicate pair indistinguishable from one
            # aggregated survivor, hiding exactly the bug this guards.
            pass1_qids = {e["queue_id"] for e in queue["entries"]}

            # Verdict the TOOL entry -- the normal pass-2 path now that every
            # finding queues, and the one that used to rot the exported
            # identity. apply_verdict overwrites provenance.
            # confirmation_reasoning, which is exactly where the SARIF
            # adapters park the rule id that finding_fingerprint reads back
            # for a tool finding (evidence.tool_rule_id's fallback). Assigning
            # f["fingerprint"] from a fingerprint recomputed AFTER the verdict
            # loop therefore hashed the advisor's prose: a fresh "stable
            # cross-run identity" every time an advisor re-worded itself.
            tool_entries = [
                e
                for e in queue["entries"]
                if str(e["finding"].get("source", "")).startswith("tool:")
            ]
            self.assertEqual(len(tool_entries), 1)
            tool_qid = tool_entries[0]["queue_id"]
            vd = os.path.join(d, "verdicts")
            os.makedirs(vd)
            with open(os.path.join(vd, "%s.json" % tool_qid), "w") as fh:
                json.dump(
                    {
                        "run_id": queue["run_id"],
                        "finding_id": tool_entries[0]["finding"].get("id"),
                        "verdict": "CONFIRMED",
                        "reasoning": "Advisor prose, deliberately nothing "
                        "like the rule id B105.",
                    },
                    fh,
                )

            report_out = os.path.join(d, "report.json")
            rc2 = syn.main(["--repo", "--tools-dir", td, "--verdicts-dir", vd, "--out", report_out, agent])
            # #3673: no `--fail-on` is the CRITICAL gate now, and this fixture leaves one of two
            # queued findings unanswered, so the run is INCONCLUSIVE (exit 2). It exited 0
            # while no flag meant gate OFF. Exit 2 is also an input refusal, so the report
            # says which.
            self.assertEqual(rc2, 2)
            with open(report_out) as fh:
                report = json.load(fh)
            self.assertEqual(report["summary"]["gate"], "INCONCLUSIVE")
            emitted = report["findings"] + report["discarded_claims"]
            tool_out = [f for f in emitted if str(f.get("source", "")).startswith("tool:")]
            self.assertEqual(len(tool_out), 1)
            self.assertEqual(tool_out[0]["evidence"]["status"], "tool_confirmed")
            # Applying a verdict must not move the exported identity off the
            # queue id the run already committed to (and that scripts/
            # file_issues.py keys its resume ledger and issue bodies on).
            self.assertEqual(tool_out[0]["fingerprint"], tool_qid)

            pass2_fps = {f["fingerprint"] for f in emitted}
            self.assertTrue(pass1_qids)
            # Exact only because nothing in this fixture collides. Adding a
            # COLLIDING pair would break this for a reason unrelated to #443:
            # the queue ids would be {fp, fp-1} while both findings export
            # fingerprint fp (see the divergence comments in
            # evidence.build_verify_queue and report_mod.build_report).
            self.assertEqual(pass1_qids, pass2_fps)

class TestToolsDirSilentSkipGuard(unittest.TestCase):
    def test_warns_when_tools_present_but_not_ingested(self):
        with tempfile.TemporaryDirectory() as d, _chdir(d):
            adopt_panopticon(os.getcwd())   # #3273 P1: a run of ours
            os.makedirs(os.path.join(d, ".panopticon", "tools"))
            with open(os.path.join(d, ".panopticon", "tools", "semgrep.sarif"), "w") as fh:
                fh.write("{}")
            fp = os.path.join(d, "findings-g1-COD.json")
            with open(fp, "w") as fh:
                json.dump({"findings": []}, fh)
            err = io.StringIO()
            with contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
                syn.main(["--repo", "--target", ".", "--out", os.path.join(d, "r.json"), fp])
        self.assertIn("--tools-dir", err.getvalue())

    def test_no_warning_when_tools_dir_supplied(self):
        with tempfile.TemporaryDirectory() as d, _chdir(d):
            adopt_panopticon(d)   # #3273 P1: a run of ours
            tools = os.path.join(d, ".panopticon", "tools")
            os.makedirs(tools)
            with open(os.path.join(tools, "semgrep.sarif"), "w") as fh:
                fh.write('{"runs":[]}')
            fp = os.path.join(d, "findings-g1-COD.json")
            with open(fp, "w") as fh:
                json.dump({"findings": []}, fh)
            err = io.StringIO()
            with contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
                syn.main(
                    ["--repo", "--target", ".", "--tools-dir", tools, "--out", os.path.join(d, "r.json"), fp]
                )
        self.assertNotIn("appears un-ingested", err.getvalue())

class TestMainExitAndScout(unittest.TestCase):
    def test_inconclusive_from_scout_requested_tool_absent_exits_2(self):
        import tempfile, json as _json

        with tempfile.TemporaryDirectory() as d:
            adopt_panopticon(d)   # #3273 P1: a run of ours
            pan = os.path.join(d, ".panopticon")
            os.makedirs(os.path.join(pan, "tools"), exist_ok=True)
            # a scout requested semgrep; no tool output will exist for it
            with open(os.path.join(pan, "scout-g1.json"), "w") as fh:
                _json.dump({"group": "g1", "tools": ["semgrep"], "files": ["a.py"]}, fh)
            with open(os.path.join(pan, "groups.json"), "w") as fh:
                _json.dump({"groups": [{"name": "g1", "files": ["a.py"]}]}, fh)
            findings = os.path.join(pan, "findings-g1-COD.json")
            with open(findings, "w") as fh:
                _json.dump({"findings": []}, fh)
            with _chdir(d):
                rc = syn.main(
                    ["--repo",
                        "--target",
                        "t",
                        "--fail-on",
                        "high",
                        "--out",
                        os.path.join(pan, "report.json"),
                        findings,
                    ]
                )
            self.assertEqual(rc, 2)  # INCONCLUSIVE -> exit 2
            with open(os.path.join(pan, "report.json")) as fh:
                rep = _json.load(fh)
            self.assertEqual(
                rep["meta"]["coverage"]["divergence"]["tools"], {"semgrep": "requested_absent"}
            )

    def test_malformed_scout_tools_are_tolerated(self):
        """Scout files are agent-authored/untrusted. A non-list `tools` (or a
        list with non-string items) must never abort the run -- see the
        scout-discovery loop's type guard in main()."""
        with tempfile.TemporaryDirectory() as d:
            adopt_panopticon(d)   # #3273 P1: a run of ours
            pan = os.path.join(d, ".panopticon")
            os.makedirs(pan, exist_ok=True)
            with open(os.path.join(pan, "scout-a.json"), "w", encoding="utf-8") as fh:
                json.dump({"group": "a", "tools": 5}, fh)
            with open(os.path.join(pan, "scout-b.json"), "w", encoding="utf-8") as fh:
                json.dump({"group": "b", "tools": "semgrep"}, fh)
            with open(os.path.join(pan, "scout-c.json"), "w", encoding="utf-8") as fh:
                json.dump({"group": "c", "tools": ["trivy", None]}, fh)
            with open(os.path.join(pan, "groups.json"), "w", encoding="utf-8") as fh:
                json.dump({"groups": [{"name": "a", "files": ["x.py"]}]}, fh)
            findings = os.path.join(pan, "findings-a-COD.json")
            with open(findings, "w", encoding="utf-8") as fh:
                json.dump({"findings": []}, fh)
            out_path = os.path.join(pan, "report.json")
            with _chdir(d):
                rc = syn.main(["--repo", "--target", "t", "--out", out_path, findings])
            # (a) run completed: no exception, an artifact was written.
            self.assertIsInstance(rc, int)
            self.assertTrue(os.path.isfile(out_path))
            with open(out_path, encoding="utf-8") as fh:
                report = json.load(fh)
            tools_div = report["meta"]["coverage"]["divergence"]["tools"]
            # (b) the one valid list-string requested tool is disclosed absent.
            self.assertIn("trivy", tools_div)
            # (c) the bare-string "semgrep" must never explode per-character.
            self.assertNotIn("s", tools_div)
            self.assertNotIn("e", tools_div)

class TestScoutToolDisclosure(unittest.TestCase):
    """#471 remainder: a scout returning tools:[] is a silent decline of the
    tool layer -- must be disclosed on stderr and readable from the artifact
    (scout_profiles_seen > 0 with scout_requested [])."""

    def test_scout_declining_tools_is_disclosed(self):

        with tempfile.TemporaryDirectory() as d, _chdir(d):
            os.makedirs(".panopticon")
            adopt_panopticon(os.getcwd())   # #3273 P1: a run of ours
            with open(os.path.join(".panopticon", "scout-g1.json"), "w") as fh:
                json.dump({"group": "g1", "tools": [], "panels": ["code"]}, fh)
            fp = os.path.join(d, "findings-g1-COD.json")
            with open(fp, "w") as fh:
                json.dump({"findings": []}, fh)
            out = os.path.join(d, "r.json")
            err = io.StringIO()
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err):
                rc = syn.main(["--repo", "--target", "src", "--out", out, fp])
            self.assertEqual(rc, 0)
            self.assertIn("requested NO tools", err.getvalue())
            with open(out) as fh:
                report = json.load(fh)
            cov = report["meta"]["coverage"]
            self.assertEqual(cov["scout_profiles_seen"], 1)
            self.assertEqual(cov["scout_requested"], [])

    def test_no_scout_profiles_no_disclosure(self):

        with tempfile.TemporaryDirectory() as d, _chdir(d):
            fp = os.path.join(d, "findings-g1-COD.json")
            with open(fp, "w") as fh:
                json.dump({"findings": []}, fh)
            out = os.path.join(d, "r.json")
            err = io.StringIO()
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err):
                rc = syn.main(["--repo", "--target", "src", "--out", out, fp])
            self.assertEqual(rc, 0)
            self.assertNotIn("requested NO tools", err.getvalue())
            with open(out) as fh:
                report = json.load(fh)
            self.assertEqual(report["meta"]["coverage"]["scout_profiles_seen"], 0)

class TestManifestlessCertification(unittest.TestCase):
    """#3766. A tools directory with NO tools-manifest.json, and no run id: the
    standalone `synthesize` call. The runner's selection is unknown there, so the
    only required set was the scout's request -- and an adapter whose capture was
    ingested and recorded `failed` was required by nobody. The report read PASS,
    certified, while disclosing the failure two keys away."""

    EMPTY_SARIF = json.dumps({"version": "2.1.0", "runs": [
        {"tool": {"driver": {"name": "bandit", "rules": []}}, "results": []}]}).encode()

    def _run(self, d, captures, extra=(), manifest=None, scout=None, tools_dir=None,
             out=None):
        td = os.path.join(d, "tools")
        os.makedirs(td, exist_ok=True)
        for name, payload in captures.items():
            with open(os.path.join(td, name), "wb") as fh:
                fh.write(payload)
        if manifest is not None:
            with open(os.path.join(d, "tools-manifest.json"), "w", encoding="utf-8") as fh:
                json.dump(manifest, fh)
        if scout is not None:
            with open(os.path.join(d, "scout-COD.json"), "w", encoding="utf-8") as fh:
                json.dump({"tools": list(scout)}, fh)
        fp = os.path.join(d, "findings-g1-COD.json")
        with open(fp, "w", encoding="utf-8") as fh:
            json.dump({"findings": []}, fh)
        err, self.stdout = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(self.stdout), contextlib.redirect_stderr(err):
            rc = syn.main(["--repo", "--target", "src", "--run-dir", d,
                           "--tools-dir", tools_dir or td,
                           "--fail-on", "high", "--out", out or os.path.join(d, "r.json"),
                           *extra, fp])
        with open(out or os.path.join(d, "r.json"), encoding="utf-8") as fh:
            return rc, json.load(fh), err.getvalue()

    @staticmethod
    def _listing_raises(target, error):
        """Patch `os.scandir` to raise `error` for `target` alone."""
        real = os.scandir

        def scandir(path="."):
            if os.path.realpath(os.fspath(path)) == os.path.realpath(target):
                raise error
            return real(path)
        return mock.patch("os.scandir", side_effect=scandir)

    # A run the driver made: the id, and a manifest whose receipt names the capture.
    BOUND = ("--run-id", "rid-1")
    BOUND_MANIFEST = {"schema_version": 1, "run_id": "rid-1", "selected": ["bandit"],
                      "produced": ["bandit"], "missing": [], "outputs": ["bandit.sarif"]}

    def assert_unbound(self, rc, report, only=True, divergence=None):
        """Not certified for having no run id -- and, with `only`, for nothing else."""
        import scripts.integrity_messages as integrity_messages
        integrity = report["meta"]["integrity"]
        self.assertIs(True, integrity["tools_run_unbound"])
        self.assertFalse(report["summary"]["coverage_certified"])
        self.assertEqual("INCONCLUSIVE", report["summary"]["gate"])
        self.assertEqual(2, rc)
        if only:
            self.assertEqual(["tools_run_unbound"], sorted(
                key for key, spec in integrity_messages.INTEGRITY_KEYS.items()
                if spec.sinks and integrity.get(key)))
            self.assertEqual(divergence or {},
                             report["meta"]["coverage"]["divergence"]["tools"])

    def assert_not_certified(self, rc, report, tools):
        cov = report["meta"]["coverage"]
        for tool in tools:
            self.assertEqual("failed", cov["adapters"][tool]["status"])
            self.assertEqual("produced_unusable", cov["divergence"]["tools"][tool])
            self.assertNotIn(tool, cov["tools_ran"])
        self.assertFalse(report["summary"]["coverage_certified"])
        self.assertEqual("INCONCLUSIVE", report["summary"]["gate"])
        self.assertEqual(2, rc)

    def test_a_failed_adapter_cannot_certify_without_a_manifest(self):
        # The two paths the reviews reached this by: a capture that cannot be parsed,
        # and pip-audit's refusal to audit (an EMPTY capture, exit 2; #3706).
        for label, captures in (
                ("unparseable", {"bandit.sarif": b"not JSON"}),
                ("pip-audit refused", {"pip-audit.json": b""}),
                ("one of two", {"bandit.sarif": self.EMPTY_SARIF, "pip-audit.json": b""}),
                ("both", {"bandit.sarif": b"{", "pip-audit.json": b""})):
            with self.subTest(case=label), tempfile.TemporaryDirectory() as d:
                rc, report, _err = self._run(d, captures)
                failed = sorted(name.split(".")[0] for name, payload in captures.items()
                                if payload != self.EMPTY_SARIF)
                self.assert_not_certified(rc, report, failed)
                self.assertEqual(failed, sorted(report["meta"]["coverage"]["divergence"]["tools"]))
                self.assertIsNone(report["meta"]["integrity"]["tools_manifest_invalid"])

    def test_an_adapter_that_raises_while_parsing_cannot_certify(self):
        import scripts.ingest_tools as ingest_tools
        adapter = ingest_tools.ADAPTERS["bandit"]
        hook = ("parse_with_file_coverage" if hasattr(adapter, "parse_with_file_coverage")
                else "parse")
        with tempfile.TemporaryDirectory() as d, \
                mock.patch.object(adapter, hook, side_effect=RuntimeError("boom")):
            rc, report, _err = self._run(d, {"bandit.sarif": self.EMPTY_SARIF})
        self.assert_not_certified(rc, report, ["bandit"])

    def test_no_run_id_no_certification(self):
        # Owner ruling, 2026-11-23, on the gates at 10d3b3fb. A tools directory that
        # is there and no run id to bind it: read, reported, never certified.
        for label, extra in (("no run id", ()), ("an empty run id", ("--run-id", ""))):
            with self.subTest(case=label), tempfile.TemporaryDirectory() as d:
                rc, report, err = self._run(d, {"bandit.sarif": self.EMPTY_SARIF}, extra=extra)
                self.assert_unbound(rc, report)
                # The findings are still ingested and the report still says what ran.
                cov = report["meta"]["coverage"]
                self.assertEqual("empty", cov["adapters"]["bandit"]["status"])
                self.assertEqual(["bandit"], cov["tools_ran"])
                self.assertIsNone(report["meta"]["integrity"]["tools_manifest_invalid"])
                self.assertEqual([], report["meta"]["integrity"]["unbound_tool_outputs"])
                said = [line for line in err.splitlines() if "no run id" in line]
                self.assertEqual(1, len(said), err)
                self.assertIn("NOT certified", said[0])
                self.assertIn("NO RUN ID", self.stdout.getvalue())
        # An empty directory is a directory that is there.
        with tempfile.TemporaryDirectory() as d:
            rc, report, _err = self._run(d, {})
            self.assert_unbound(rc, report)

    def test_a_run_with_its_run_id_certifies_as_on_main(self):
        with tempfile.TemporaryDirectory() as d:
            rc, report, err = self._run(d, {"bandit.sarif": self.EMPTY_SARIF},
                                        extra=self.BOUND, manifest=self.BOUND_MANIFEST)
        cov = report["meta"]["coverage"]
        self.assertEqual("empty", cov["adapters"]["bandit"]["status"])
        self.assertEqual(["bandit"], cov["tools_ran"])
        self.assertEqual({}, cov["divergence"]["tools"])
        self.assertIs(False, report["meta"]["integrity"]["tools_run_unbound"])
        self.assertTrue(report["summary"]["coverage_certified"])
        self.assertEqual("PASS", report["summary"]["gate"])
        self.assertEqual(0, rc)
        self.assertNotIn("no run id", err)

    def test_no_manifest_can_certify_a_call_with_no_run_id(self):
        # The three consumers the gates found, and the rule that needs none of them
        # closed one at a time: whatever the manifest beside the directory says.
        selected = {"schema_version": 1, "selected": ["bandit"], "produced": ["bandit"],
                    "missing": []}
        cases = (
            ("everything it selected was produced", selected,
             {"bandit.sarif": self.EMPTY_SARIF}, ["bandit"]),
            # 10d3b3fb: `produced` named a scanner with no capture, and that removed
            # the scout's request for it -- PASS, certified, over an empty directory.
            ("it says produced and there is no capture", selected, {}, ["bandit"]),
            # 93300f1b: a request it did not select was demoted to non-gating.
            ("the scout asked for one it did not select", selected,
             {"bandit.sarif": self.EMPTY_SARIF}, ["bandit", "gitleaks"]),
            # r1: an empty selection beside a capture nobody can read.
            ("it selects nothing", dict(selected, selected=[], produced=[]),
             {"semgrep.sarif": b"not JSON"}, None),
            ("it names a run itself", dict(selected, run_id="rid-1", outputs=["bandit.sarif"]),
             {"bandit.sarif": self.EMPTY_SARIF}, ["bandit"]))
        for label, manifest, captures, scout in cases:
            for extra in ((), ("--run-id", "")):
                with self.subTest(case=label, extra=extra), tempfile.TemporaryDirectory() as d:
                    rc, report, _err = self._run(d, captures, extra=extra, manifest=manifest,
                                                 scout=scout)
                    self.assert_unbound(rc, report, only=False)

    def test_the_gate_follows_the_existing_precedence(self):
        # A FAIL stays FAIL and `--fail-on off` stays OFF; only a PASS is taken away.
        high = {"id": "SE-001", "title": "sqli", "severity": "HIGH", "confidence": "CERTAIN",
                "panel": "security", "category": "injection", "source": "tool:semgrep",
                "location": {"file": "a.py", "line_start": 1}, "citations": {"cwe": ["CWE-89"]}}

        def run(d, findings, extra):
            td = os.path.join(d, "tools")
            os.makedirs(td)
            fp = os.path.join(d, "findings-g1-SEC.json")
            with open(fp, "w", encoding="utf-8") as fh:
                json.dump({"findings": findings}, fh)
            out = os.path.join(d, "r.json")
            with contextlib.redirect_stdout(io.StringIO()), \
                    contextlib.redirect_stderr(io.StringIO()):
                rc = syn.main(["--repo", "--target", "src", "--run-dir", d, "--tools-dir", td,
                               "--out", out, *extra, fp])
            with open(out, encoding="utf-8") as fh:
                return rc, json.load(fh)
        for label, findings, extra, gate, code in (
                ("a blocking finding", [high], ("--fail-on", "high", "--gate-unverified"),
                 "FAIL", 1),
                ("the gate is off", [], ("--fail-on", "off"), "OFF", 0),
                ("otherwise", [], ("--fail-on", "high"), "INCONCLUSIVE", 2)):
            with self.subTest(case=label), tempfile.TemporaryDirectory() as d:
                rc, report = run(d, findings, extra)
                self.assertEqual(gate, report["summary"]["gate"])
                self.assertEqual(code, rc)
                self.assertIs(True, report["meta"]["integrity"]["tools_run_unbound"])
                self.assertFalse(report["summary"]["coverage_certified"])

    def test_the_scouts_request_still_gates_and_a_failed_one_says_why(self):
        # Requested and failed: `produced_unusable`, the more exact reason, not
        # `requested_absent`. Requested and never produced: `requested_absent`, as before.
        with tempfile.TemporaryDirectory() as d:
            rc, report, _err = self._run(d, {"bandit.sarif": b"not JSON"},
                                         scout=("bandit", "semgrep"))
        cov = report["meta"]["coverage"]
        self.assertEqual({"bandit": "produced_unusable", "semgrep": "requested_absent"},
                         cov["divergence"]["tools"])
        self.assertEqual("INCONCLUSIVE", report["summary"]["gate"])
        self.assertEqual(2, rc)

    def test_a_no_surface_scan_is_still_disclosed_and_not_gated(self):
        # #1335, unchanged on this path: `noscan` is not lost coverage.
        import scripts.ingest_tools as ingest_tools
        real = ingest_tools.ingest_dir_detailed

        def noscan(*args, **kwargs):
            findings, dispositions = real(*args, **kwargs)
            dispositions["bandit"] = {"status": "noscan", "findings": 0,
                                      "reason": "scanned 0 files"}
            return findings, dispositions
        with tempfile.TemporaryDirectory() as d, \
                mock.patch.object(ingest_tools, "ingest_dir_detailed", side_effect=noscan):
            rc, report, _err = self._run(d, {"bandit.sarif": self.EMPTY_SARIF})
        cov = report["meta"]["coverage"]
        self.assertEqual({"bandit": "produced_noscan"}, cov["divergence"]["tools"])
        # Not certified for having no run id, and for nothing else: `noscan` sank no
        # key and put nothing among the absent tools.
        self.assert_unbound(rc, report, divergence={"bandit": "produced_noscan"})

    def test_an_empty_run_id_is_no_run_id(self):
        # The driver passes `--run-id <manifest run_id or "">`. A run manifest that
        # carries no run_id therefore sends "", and a MISSING tools manifest then took
        # the permissive path: PASS, certified. "" is read exactly as no run id is.
        for label, captures in (("clean", {"bandit.sarif": self.EMPTY_SARIF}),
                                ("failed", {"bandit.sarif": b"not JSON"})):
            with self.subTest(case=label), tempfile.TemporaryDirectory() as d:
                rc, report, err = self._run(d, captures, extra=("--run-id", ""))
                self.assert_unbound(rc, report, only=False)
                self.assertIsNone(report["meta"]["integrity"]["tools_manifest_invalid"])
                self.assertIn("tool coverage is NOT certified", err)
                self.assertEqual("bandit", "".join(report["meta"]["coverage"]["adapters"]))
        # A manifest that is unreadable keeps its own reason beside this one.
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "tools-manifest.json"), "w", encoding="utf-8") as fh:
                fh.write("not JSON")
            rc, report, _err = self._run(d, {"bandit.sarif": self.EMPTY_SARIF},
                                         extra=("--run-id", ""))
        self.assertIn("unreadable", report["meta"]["integrity"]["tools_manifest_invalid"])
        self.assert_unbound(rc, report, only=False)

    def test_an_empty_run_id_asks_nothing_of_a_run_with_no_tools(self):
        # `--tools-skipped` (the operator's --no-tools) and a call with no tools
        # directory have no tool output to bind, with or without a run id.
        with tempfile.TemporaryDirectory() as d:
            rc, report, err = self._run(d, {}, extra=("--run-id", "", "--tools-skipped"))
        self.assertIsNone(report["meta"]["integrity"]["tools_manifest_invalid"])
        self.assertIs(False, report["meta"]["integrity"]["tools_run_unbound"])
        self.assertTrue(report["summary"]["coverage_certified"])
        self.assertEqual(0, rc)
        self.assertNotIn("no run id", err)
        with tempfile.TemporaryDirectory() as d:
            rc, report, _err = self._run(d, {}, extra=("--tools-skipped",))
        self.assertIs(False, report["meta"]["integrity"]["tools_run_unbound"])
        self.assertEqual(0, rc)
        with tempfile.TemporaryDirectory() as d:
            fp = os.path.join(d, "findings-g1-COD.json")
            with open(fp, "w", encoding="utf-8") as fh:
                json.dump({"findings": []}, fh)
            out = os.path.join(d, "r.json")
            with contextlib.redirect_stdout(io.StringIO()), \
                    contextlib.redirect_stderr(io.StringIO()):
                rc = syn.main(["--repo", "--target", "src", "--run-dir", d, "--run-id", "",
                               "--fail-on", "high", "--out", out, fp])
            with open(out, encoding="utf-8") as fh:
                report = json.load(fh)
        self.assertEqual(0, rc)
        self.assertIsNone(report["meta"]["integrity"]["tools_manifest_invalid"])
        self.assertIs(False, report["meta"]["integrity"]["tools_run_unbound"])

    def test_a_run_manifest_without_a_run_id_survives_the_read(self):
        # Half of the fact the test above rests on, where it is decided: the read
        # keeps a run manifest whose run_id is absent or null. (The other half, the
        # argv the phase then builds, is pinned in tests/phases/test_synthesize.py.)
        import scripts.run_manifest as run_manifest
        for document in ({"schema_version": 1}, {"schema_version": 1, "run_id": None}):
            with self.subTest(document=document), tempfile.TemporaryDirectory() as d:
                path = run_manifest.manifest_path(d)
                os.makedirs(os.path.dirname(path), exist_ok=True)
                with open(path, "w", encoding="utf-8") as fh:
                    json.dump(dict(document, target=d), fh)
                loaded = run_manifest.load_manifest(d)
                self.assertIsInstance(loaded, dict)
                self.assertIsNone(loaded.get("run_id"))

    def test_a_tools_directory_that_cannot_be_listed_cannot_certify(self):
        # Seat r1 item 1. `--tools-dir` was given, the directory is there, and its
        # entries cannot be read: whatever the scanners wrote was present and could not
        # be used. An empty listing said "no scanner output" and the run was certified.
        real = os.scandir

        def refuses(target):
            def scandir(path="."):
                if os.path.realpath(os.fspath(path)) == os.path.realpath(target):
                    raise PermissionError(13, "Permission denied", os.fspath(path))
                return real(path)
            return mock.patch("os.scandir", side_effect=scandir)
        manifest = {"schema_version": 1, "run_id": "rid-1", "selected": ["bandit"],
                    "produced": ["bandit"], "missing": [], "outputs": ["bandit.sarif"]}
        for label, extra, with_manifest in (
                ("standalone", (), False),
                ("an empty run id", ("--run-id", ""), False),
                ("tools skipped", ("--tools-skipped",), False),
                ("a run id and its manifest", ("--run-id", "rid-1"), True)):
            with self.subTest(case=label), tempfile.TemporaryDirectory() as d:
                with refuses(os.path.join(d, "tools")):
                    rc, report, err = self._run(d, {"bandit.sarif": self.EMPTY_SARIF},
                                                extra=extra,
                                                manifest=manifest if with_manifest else None)
                reason = report["meta"]["integrity"]["tools_dir_unlistable"]
                self.assertIn("tools", reason)
                self.assertIn("Permission denied", reason)
                self.assertEqual([], report["meta"]["coverage"]["tools_ran"])
                self.assertFalse(report["summary"]["coverage_certified"])
                self.assertEqual("INCONCLUSIVE", report["summary"]["gate"])
                self.assertEqual(2, rc)
                self.assertIn("cannot be listed", err)
                # A directory that cannot be listed is not one that is not there: a
                # call with no run id is unbound for it as well.
                self.assertIs(label in ("standalone", "an empty run id"),
                              report["meta"]["integrity"]["tools_run_unbound"])
        # A listable directory says nothing under the key.
        with tempfile.TemporaryDirectory() as d:
            rc, report, _err = self._run(d, {"bandit.sarif": self.EMPTY_SARIF},
                                         extra=self.BOUND, manifest=self.BOUND_MANIFEST)
        self.assertIsNone(report["meta"]["integrity"]["tools_dir_unlistable"])
        self.assertEqual(0, rc)

    @unittest.skipIf(not hasattr(os, "geteuid") or os.geteuid() == 0,
                     "needs a user that permissions apply to")
    def test_a_tools_directory_with_no_read_permission_cannot_certify(self):
        # The same on a real directory, with no patched listing.
        with tempfile.TemporaryDirectory() as d:
            td = os.path.join(d, "tools")
            self.addCleanup(lambda: os.path.isdir(td) and os.chmod(td, 0o700))
            real_main = syn.main

            def locked(argv):
                os.chmod(td, 0)
                try:
                    return real_main(argv)
                finally:
                    os.chmod(td, 0o700)
            with mock.patch.object(syn, "main", side_effect=locked):
                rc, report, _err = self._run(d, {"bandit.sarif": self.EMPTY_SARIF})
        self.assertIn("tools", report["meta"]["integrity"]["tools_dir_unlistable"])
        self.assertEqual("INCONCLUSIVE", report["summary"]["gate"])
        self.assertEqual(2, rc)

    def test_an_unlistable_directory_still_owes_what_a_bound_manifest_selected(self):
        # Seat of record at aaf02ea1. With a run id and its manifest, a directory that
        # cannot be listed produced nothing anyone can read, and the selected scanner
        # is `requested_absent`, as on main. "No tool axis" is a MISSING directory.
        def check(rc, report):
            self.assertEqual({"bandit": "requested_absent"},
                             report["meta"]["coverage"]["divergence"]["tools"])
            self.assertEqual([], report["meta"]["coverage"]["tools_ran"])
            self.assertTrue(report["meta"]["integrity"]["tools_dir_unlistable"])
            self.assertIs(False, report["meta"]["integrity"]["tools_run_unbound"])
            self.assertEqual("INCONCLUSIVE", report["summary"]["gate"])
            self.assertEqual(2, rc)
        with self.subTest("a regular file"), tempfile.TemporaryDirectory() as d:
            a_file = os.path.join(d, "given")
            with open(a_file, "w", encoding="utf-8"):
                pass
            rc, report, _err = self._run(d, {}, extra=self.BOUND,
                                         manifest=self.BOUND_MANIFEST, tools_dir=a_file)
            check(rc, report)
        if hasattr(os, "geteuid") and os.geteuid() != 0:
            with self.subTest("mode 000"), tempfile.TemporaryDirectory() as d:
                td = os.path.join(d, "tools")
                self.addCleanup(lambda: os.path.isdir(td) and os.chmod(td, 0o700))
                real_main = syn.main

                def locked(argv):
                    os.chmod(td, 0)
                    try:
                        return real_main(argv)
                    finally:
                        os.chmod(td, 0o700)
                with mock.patch.object(syn, "main", side_effect=locked):
                    rc, report, _err = self._run(d, {"bandit.sarif": self.EMPTY_SARIF},
                                                 extra=self.BOUND,
                                                 manifest=self.BOUND_MANIFEST)
                check(rc, report)
        # A directory that is not there is not unlistable. #3785 (coordinator ruling): with a
        # manifest that selected a scanner it is still lost coverage, as the CI gate
        # has it; it was no tool axis, and certified. With no manifest, or an empty
        # selection, it is still no tool axis
        # (`test_a_missing_directory_says_nothing_with_an_empty_run_id_too`).
        with tempfile.TemporaryDirectory() as d:
            rc, report, _err = self._run(d, {}, extra=self.BOUND,
                                         manifest=self.BOUND_MANIFEST,
                                         tools_dir=os.path.join(d, "absent"))
        self.assertIsNone(report["meta"]["integrity"]["tools_dir_unlistable"])
        self.assertEqual({"bandit": "requested_absent"},
                         report["meta"]["coverage"]["divergence"]["tools"])
        self.assertEqual(("INCONCLUSIVE", 2), (report["summary"]["gate"], rc))

    def test_the_reason_names_the_directory_redacted_bounded_and_on_one_line(self):
        import scripts.synth.tool_axis as tool_axis
        denied = PermissionError(13, "Permission denied")
        secret = "ghp_" + "A" * 36
        reason = tool_axis.listing_failure(os.path.join("/srv", secret), denied)
        self.assertNotIn(secret, reason)
        self.assertIn("Permission denied", reason)
        # Gates item 7: the bound is 400, and a long name is cut to exactly it. What
        # is cut is the NAME: a reason that lost its error names no failure.
        long_name = os.path.join("/srv", "d" * 250, "e" * 250)
        for error, said in ((denied, "Permission denied"),
                            (NotADirectoryError(20, "Not a directory"), "Not a directory"),
                            (OSError(), "OSError")):
            reason = tool_axis.listing_failure(long_name, error)
            self.assertEqual(400, len(reason))
            self.assertTrue(reason.endswith("d: " + said) or reason.endswith("e: " + said),
                            reason[-40:])
            self.assertTrue(reason.startswith("/srv/ddd"))
        # The error has a bound of its own, inside the 400.
        wordy = tool_axis.listing_failure(long_name, OSError(5, "x" * 900))
        self.assertEqual(400, len(wordy))
        self.assertTrue(wordy.endswith(": " + "x" * tool_axis.LISTING_ERROR_MAX))
        self.assertTrue(wordy.startswith("/srv/ddd"))
        self.assertEqual("/srv/tools: " + "x" * tool_axis.LISTING_ERROR_MAX,
                         tool_axis.listing_failure("/srv/tools", OSError(5, "x" * 900)))
        self.assertEqual(120, tool_axis.LISTING_ERROR_MAX)
        self.assertEqual("/srv/tools: Permission denied",
                         tool_axis.listing_failure("/srv/tools", denied))
        # ... and still is when spelling its control characters made it longer.
        spelled = tool_axis.listing_failure("/srv/" + "\n" * 300, denied)
        self.assertEqual(400, len(spelled))
        self.assertTrue(spelled.startswith("/srv/\\x0a\\x0a"))
        self.assertTrue(spelled.endswith(": Permission denied"))
        # An error with no message of its own is named by its type.
        self.assertEqual("/srv/tools: OSError", tool_axis.listing_failure("/srv/tools", OSError()))
        # Gates item 5: a control character in the name cannot split the line. The
        # spelling is the one the rest of the report uses (`inert.inert_spelling`).
        for raw, shown in (("\n", "\\x0a"), ("\r", "\\x0d"), ("\x1b", "\\x1b"),
                           ("\u2028", "\\u2028")):
            reason = tool_axis.listing_failure("/srv/to" + raw + "ols", denied)
            self.assertEqual("/srv/to" + shown + "ols: Permission denied", reason)

    def test_a_control_character_in_the_directory_name_stays_on_one_line(self):
        # Gates item 5, end to end: the stderr warning and the report's reason.
        with tempfile.TemporaryDirectory() as d:
            td = os.path.join(d, "to\nols")
            os.makedirs(td)
            with self._listing_raises(td, PermissionError(13, "Permission denied")):
                rc, report, err = self._run(d, {}, tools_dir=td)
        reason = report["meta"]["integrity"]["tools_dir_unlistable"]
        self.assertNotIn("\n", reason)
        self.assertIn("to\\x0aols", reason)
        warning = [line for line in err.splitlines() if "cannot be listed" in line]
        self.assertEqual(1, len(warning))
        self.assertIn("to\\x0aols", warning[0])
        self.assertIn("NOT certified", warning[0])
        self.assertEqual(2, rc)

    def test_a_control_character_in_a_tool_name_stays_on_one_line_of_the_summary(self):
        # Gates item 5. The names on the coverage line are a capture's basename, the
        # scout's request and the manifest's lists: none of them is ours.
        manifest = {"schema_version": 1, "selected": ["bandit", "se\nmgrep"],
                    "produced": ["bandit"], "missing": ["se\nmgrep"]}
        with tempfile.TemporaryDirectory() as d:
            rc, _report, _err = self._run(d, {"bandit.sarif": self.EMPTY_SARIF},
                                          manifest=manifest)
        self.assertEqual(2, rc)
        lines = self.stdout.getvalue().splitlines()
        named = [line for line in lines if "mgrep" in line]
        self.assertTrue(named)
        for line in named:
            self.assertIn("se\\x0amgrep", line)
        self.assertFalse([line for line in lines if line.startswith("mgrep")])

    def test_the_listing_the_report_judges_is_the_one_ingest_read(self):
        # Gates item 2. The directory was opened twice, once to read and once to ask
        # whether it could be read, and the two answers could differ in both directions.
        real = os.scandir

        def scandir_failing_on(calls_that_fail, target, seen):
            def scandir(path="."):
                if os.path.realpath(os.fspath(path)) != os.path.realpath(target):
                    return real(path)
                seen.append(path)
                if len(seen) in calls_that_fail:
                    raise PermissionError(13, "Permission denied", os.fspath(path))
                return real(path)
            return mock.patch("os.scandir", side_effect=scandir)
        with self.subTest("the read fails, a later look would succeed"), \
                tempfile.TemporaryDirectory() as d:
            seen = []
            with scandir_failing_on({1}, os.path.join(d, "tools"), seen):
                rc, report, _err = self._run(d, {"bandit.sarif": self.EMPTY_SARIF})
            self.assertIn("Permission denied", report["meta"]["integrity"]["tools_dir_unlistable"])
            self.assertEqual([], report["meta"]["coverage"]["tools_ran"])
            self.assertEqual("INCONCLUSIVE", report["summary"]["gate"])
            self.assertEqual(2, rc)
            self.assertEqual(1, len(seen))
        with self.subTest("the read succeeds, a later look would fail"), \
                tempfile.TemporaryDirectory() as d:
            seen = []
            with scandir_failing_on({2, 3, 4}, os.path.join(d, "tools"), seen):
                rc, report, err = self._run(d, {"bandit.sarif": self.EMPTY_SARIF},
                                            extra=self.BOUND, manifest=self.BOUND_MANIFEST)
            self.assertIsNone(report["meta"]["integrity"]["tools_dir_unlistable"])
            self.assertEqual(["bandit"], report["meta"]["coverage"]["tools_ran"])
            self.assertTrue(report["summary"]["coverage_certified"])
            self.assertEqual(0, rc)
            self.assertNotIn("cannot be listed", err)
            self.assertEqual(1, len(seen))
        # One look on every path that judges the directory.
        for label, extra, read in (("no run id", (), True),
                                   ("an empty run id", ("--run-id", ""), True),
                                   ("tools skipped", ("--tools-skipped",), False),
                                   ("a run id and no manifest", ("--run-id", "rid-1"), False)):
            with self.subTest(case=label), tempfile.TemporaryDirectory() as d:
                seen = []
                with scandir_failing_on({2, 3, 4}, os.path.join(d, "tools"), seen):
                    _rc, report, _err = self._run(d, {"bandit.sarif": self.EMPTY_SARIF},
                                                  extra=extra)
                self.assertIsNone(report["meta"]["integrity"]["tools_dir_unlistable"])
                self.assertEqual([] if read else ["bandit.sarif"],
                                 report["meta"]["integrity"]["unbound_tool_outputs"])
                self.assertEqual(["bandit"] if read else [],
                                 report["meta"]["coverage"]["tools_ran"])
                self.assertIs(read, report["meta"]["integrity"]["tools_run_unbound"])
                self.assertEqual(1, len(seen))

    def test_an_error_while_reading_the_entries_is_a_failed_listing(self):
        # Gates item 2. The open succeeded and the iteration failed: a traceback, exit
        # 1 and no report. It is the same loss as a directory that would not open.
        real = os.scandir

        class Breaks:
            def __init__(self, inner):
                self.inner = inner

            def __enter__(self):
                self.inner.__enter__()
                return self

            def __exit__(self, *exc):
                return self.inner.__exit__(*exc)

            def __iter__(self):
                yield next(iter(self.inner))
                raise OSError(5, "Input/output error")
        with tempfile.TemporaryDirectory() as d:
            target = os.path.join(d, "tools")

            def scandir(path="."):
                if os.path.realpath(os.fspath(path)) == os.path.realpath(target):
                    return Breaks(real(path))
                return real(path)
            with mock.patch("os.scandir", side_effect=scandir):
                rc, report, _err = self._run(
                    d, {"bandit.sarif": self.EMPTY_SARIF, "gitleaks.sarif": self.EMPTY_SARIF})
        self.assertIn("Input/output error", report["meta"]["integrity"]["tools_dir_unlistable"])
        # Nothing of a listing that did not finish is read: half of it is not coverage.
        self.assertEqual([], report["meta"]["coverage"]["tools_ran"])
        self.assertEqual({}, report["meta"]["coverage"]["adapters"])
        self.assertEqual("INCONCLUSIVE", report["summary"]["gate"])
        self.assertEqual(2, rc)

    def test_only_no_such_file_means_the_directory_is_not_there(self):
        # Gates items 3 and 7. Every other failure to list is lost coverage.
        import errno
        for code in (errno.EIO, errno.ELOOP, errno.EACCES, errno.ENOTDIR, errno.ENAMETOOLONG):
            with self.subTest(errno=code), tempfile.TemporaryDirectory() as d, \
                    self._listing_raises(os.path.join(d, "tools"),
                                         OSError(code, os.strerror(code))):
                rc, report, _err = self._run(d, {"bandit.sarif": self.EMPTY_SARIF})
                self.assertIn(os.strerror(code),
                              report["meta"]["integrity"]["tools_dir_unlistable"])
                self.assertEqual("INCONCLUSIVE", report["summary"]["gate"])
                self.assertEqual(2, rc)
        with tempfile.TemporaryDirectory() as d, \
                self._listing_raises(os.path.join(d, "tools"),
                                     FileNotFoundError(2, "No such file")):
            rc, report, err = self._run(d, {"bandit.sarif": self.EMPTY_SARIF})
        self.assertIsNone(report["meta"]["integrity"]["tools_dir_unlistable"])
        self.assertIs(False, report["meta"]["integrity"]["tools_run_unbound"])
        self.assertTrue(report["summary"]["coverage_certified"])
        self.assertEqual(0, rc)
        self.assertNotIn("cannot be listed", err)
        self.assertNotIn("no run id", err)

    def test_no_such_file_after_the_open_is_a_directory_that_was_there(self):
        # Gates at 10d3b3fb, item 1. "Missing" read the exception's type alone, so a
        # listing that opened, yielded a capture and then raised "no such file" was a
        # directory that is not there: PASS, certified, with a bound receipt as well.
        real = os.scandir

        class Vanishes:
            def __init__(self, inner):
                self.inner = inner

            def __enter__(self):
                self.inner.__enter__()
                return self

            def __exit__(self, *exc):
                return self.inner.__exit__(*exc)

            def __iter__(self):
                yield next(iter(self.inner))
                raise FileNotFoundError(2, "No such file or directory")
        for label, extra, manifest in (("no run id", (), None),
                                       ("a bound receipt", self.BOUND, self.BOUND_MANIFEST)):
            with self.subTest(case=label), tempfile.TemporaryDirectory() as d:
                target = os.path.join(d, "tools")

                def scandir(path=".", target=target):
                    if os.path.realpath(os.fspath(path)) == os.path.realpath(target):
                        return Vanishes(real(path))
                    return real(path)
                with mock.patch("os.scandir", side_effect=scandir):
                    rc, report, _err = self._run(d, {"bandit.sarif": self.EMPTY_SARIF},
                                                 extra=extra, manifest=manifest)
                self.assertIn("No such file",
                              report["meta"]["integrity"]["tools_dir_unlistable"])
                self.assertEqual([], report["meta"]["coverage"]["tools_ran"])
                self.assertFalse(report["summary"]["coverage_certified"])
                self.assertEqual("INCONCLUSIVE", report["summary"]["gate"])
                self.assertEqual(2, rc)
                self.assertIs(not extra, report["meta"]["integrity"]["tools_run_unbound"])

    @unittest.skipIf(not hasattr(os, "geteuid") or os.geteuid() == 0,
                     "needs a user that permissions apply to")
    def test_a_parent_that_denies_search_is_not_a_missing_directory(self):
        # Gates item 3. `lexists` is false there, so an existing tools directory read
        # as absent and the run was PASS, certified.
        with tempfile.TemporaryDirectory() as d:
            parent = os.path.join(d, "locked")
            td = os.path.join(parent, "tools")
            os.makedirs(td)
            with open(os.path.join(td, "bandit.sarif"), "wb") as fh:
                fh.write(self.EMPTY_SARIF)
            self.addCleanup(lambda: os.path.isdir(parent) and os.chmod(parent, 0o700))
            real_main = syn.main

            def locked(argv):
                os.chmod(parent, 0)
                try:
                    return real_main(argv)
                finally:
                    os.chmod(parent, 0o700)
            with mock.patch.object(syn, "main", side_effect=locked):
                rc, report, _err = self._run(d, {}, tools_dir=td)
        self.assertIn("Permission denied", report["meta"]["integrity"]["tools_dir_unlistable"])
        self.assertFalse(report["summary"]["coverage_certified"])
        self.assertEqual("INCONCLUSIVE", report["summary"]["gate"])
        self.assertEqual(2, rc)

    def test_a_trailing_slash_does_not_change_the_answer(self):
        # Gates item 3. A regular file cannot be listed, a dangling link is not there,
        # and neither answer depends on how the path was spelled.
        for label, make, unlistable in (
                ("a regular file", lambda p: open(p, "w", encoding="utf-8").close(), True),
                ("a dangling link", lambda p: os.symlink(p + "-gone", p), False)):
            for slash in ("", os.sep):
                with self.subTest(case=label, slash=slash), tempfile.TemporaryDirectory() as d:
                    path = os.path.join(d, "given")
                    make(path)
                    rc, report, _err = self._run(d, {}, tools_dir=path + slash)
                    reason = report["meta"]["integrity"]["tools_dir_unlistable"]
                    if unlistable:
                        self.assertIn("given", reason)
                        self.assertEqual("INCONCLUSIVE", report["summary"]["gate"])
                        self.assertEqual(2, rc)
                    else:
                        self.assertIsNone(reason)
                        self.assertTrue(report["summary"]["coverage_certified"])
                        self.assertEqual(0, rc)

    def test_a_file_that_is_no_capture_does_not_gate(self):
        # Gates item 4. Ingest gives every JSON with no registered adapter a `failed`
        # disposition, and the rule of this issue gave that weight: the report this
        # command writes, its X0X file and a tools manifest are not scanner output.
        with self.subTest("--out inside the tools directory, run twice"), \
                tempfile.TemporaryDirectory() as d:
            out = os.path.join(d, "tools", "report.json")
            first = self._run(d, {"bandit.sarif": self.EMPTY_SARIF}, out=out)
            second = self._run(d, {"bandit.sarif": self.EMPTY_SARIF}, out=out)
            for rc, report, _err in (first, second):
                # Not certified for having no run id, and for nothing else.
                self.assert_unbound(rc, report)
            # Disclosed as before: the second call saw the first one's files.
            adapters = second[1]["meta"]["coverage"]["adapters"]
            self.assertEqual({"status": "failed", "findings": 0,
                              "reason": "no registered adapter"}, adapters["report"])
            self.assertEqual(["bandit"], second[1]["meta"]["coverage"]["tools_ran"])
        for name in ("tools-manifest.json", "notes.json", "report-x0x.json"):
            with self.subTest(name=name), tempfile.TemporaryDirectory() as d:
                rc, report, _err = self._run(
                    d, {"bandit.sarif": self.EMPTY_SARIF, name: b"{}"})
                self.assertEqual("failed", report["meta"]["coverage"]["adapters"][
                    name[:-len(".json")]]["status"])
                self.assert_unbound(rc, report)

    def test_a_missing_directory_says_nothing_with_an_empty_run_id_too(self):
        # Gates item 6: PASS on main. The empty run id is refused for what is in the
        # tools directory, and a directory that is not there holds nothing.
        manifest = {"schema_version": 1, "selected": [], "produced": [], "missing": []}
        for label, document in (("no manifest", None), ("a manifest", manifest)):
            with self.subTest(case=label), tempfile.TemporaryDirectory() as d:
                rc, report, err = self._run(d, {}, extra=("--run-id", ""), manifest=document,
                                            tools_dir=os.path.join(d, "absent"))
                self.assertIsNone(report["meta"]["integrity"]["tools_manifest_invalid"])
                self.assertIsNone(report["meta"]["integrity"]["tools_dir_unlistable"])
                self.assertTrue(report["summary"]["coverage_certified"])
                self.assertEqual("PASS", report["summary"]["gate"])
                self.assertEqual(0, rc)
                self.assertNotIn("no run id", err)
        # "Says nothing" is main's reading, whole: with no directory a manifest in
        # the run folder is read as main reads it (#3780 has what that still excuses).
        with tempfile.TemporaryDirectory() as d:
            rc, report, _err = self._run(d, {}, extra=("--run-id", ""), manifest=manifest,
                                         scout=["gitleaks"],
                                         tools_dir=os.path.join(d, "absent"))
        self.assertEqual({"gitleaks": "requested_unavailable"},
                         report["meta"]["coverage"]["divergence"]["tools"])
        self.assertIs(False, report["meta"]["integrity"]["tools_run_unbound"])
        self.assertEqual(0, rc)
        # The directory there: never certified.
        with tempfile.TemporaryDirectory() as d:
            rc, report, _err = self._run(d, {"bandit.sarif": self.EMPTY_SARIF},
                                         extra=("--run-id", ""))
        self.assert_unbound(rc, report)

    def test_a_missing_tools_directory_is_unchanged(self):
        # No directory is no tool axis, as it has always been; only one that is there
        # and cannot be read is lost coverage.
        with tempfile.TemporaryDirectory() as d:
            fp = os.path.join(d, "findings-g1-COD.json")
            with open(fp, "w", encoding="utf-8") as fh:
                json.dump({"findings": []}, fh)
            out = os.path.join(d, "r.json")
            with contextlib.redirect_stdout(io.StringIO()), \
                    contextlib.redirect_stderr(io.StringIO()):
                rc = syn.main(["--repo", "--target", "src", "--run-dir", d, "--tools-dir",
                               os.path.join(d, "absent"), "--fail-on", "high", "--out", out, fp])
            with open(out, encoding="utf-8") as fh:
                report = json.load(fh)
        self.assertEqual(0, rc)
        self.assertIsNone(report["meta"]["integrity"]["tools_dir_unlistable"])
        self.assertIs(False, report["meta"]["integrity"]["tools_run_unbound"])
        self.assertTrue(report["summary"]["coverage_certified"])

    MANIFEST = {"schema_version": 1, "selected": ["bandit"], "produced": ["bandit"],
                "missing": []}

    def test_a_bound_manifest_still_excuses_a_request_it_did_not_select(self):
        # The control, as on main (#1031): with a run id the runner's selection is the
        # required set and the scout's extra request is disclosed, never gating.
        manifest = dict(self.MANIFEST, run_id="rid-1", outputs=["bandit.sarif"])
        with tempfile.TemporaryDirectory() as d:
            rc, report, _err = self._run(d, {"bandit.sarif": self.EMPTY_SARIF},
                                         extra=("--run-id", "rid-1"), manifest=manifest,
                                         scout=["bandit", "gitleaks"])
        self.assertEqual({"gitleaks": "requested_unavailable"},
                         report["meta"]["coverage"]["divergence"]["tools"])
        self.assertTrue(report["summary"]["coverage_certified"])
        self.assertEqual(0, rc)

    def test_what_a_manifest_records_as_lost_is_still_reported_with_no_run_id(self):
        # The report still says what was produced, failed or absent, as main does;
        # the call is not certified whatever that comes to.
        cases = (
            ("a selected scanner left no output",
             dict(self.MANIFEST, selected=["bandit", "gitleaks"], missing=["gitleaks"]),
             {"gitleaks": "requested_absent"}, {}),
            ("a scanner was refused the network",
             dict(self.MANIFEST, network={"trivy": "excluded:no-proxy"}),
             {"trivy": "network_unavailable"}, {}),
            ("a capture its receipt does not name",
             dict(self.MANIFEST, outputs=["bandit.sarif"]), {},
             {"gitleaks.sarif": self.EMPTY_SARIF}),
            ("a request it did not select", self.MANIFEST,
             {"gitleaks": "requested_unavailable"}, {}))
        for label, manifest, divergence, more in cases:
            with self.subTest(case=label), tempfile.TemporaryDirectory() as d:
                rc, report, _err = self._run(
                    d, dict({"bandit.sarif": self.EMPTY_SARIF}, **more), manifest=manifest,
                    scout=["bandit", "gitleaks"] if "request" in label else ["bandit"])
                self.assertEqual(divergence, report["meta"]["coverage"]["divergence"]["tools"])
                self.assert_unbound(rc, report, only=False)

    def test_a_run_with_a_run_id_never_reads_an_unselected_capture(self):
        # ... and must stay so: there an unselected capture is UNBOUND (#2070). It is
        # named, never parsed, and so has no disposition for the rule above to count.
        manifest = {"schema_version": 1, "run_id": "rid-1", "selected": ["bandit"],
                    "produced": ["bandit"], "missing": [], "outputs": ["bandit.sarif"]}
        with tempfile.TemporaryDirectory() as d:
            rc, report, _err = self._run(
                d, {"bandit.sarif": self.EMPTY_SARIF, "semgrep.sarif": b"not JSON"},
                extra=("--run-id", "rid-1"), manifest=manifest)
        cov = report["meta"]["coverage"]
        self.assertEqual(["bandit"], cov["tools_ran"])
        self.assertNotIn("semgrep", cov["adapters"])
        self.assertEqual({}, cov["divergence"]["tools"])
        self.assertEqual(["semgrep.sarif"], report["meta"]["integrity"]["unbound_tool_outputs"])
        self.assertEqual("INCONCLUSIVE", report["summary"]["gate"])     # for being unbound
        # A selected capture that failed is lost coverage there, as it always was.
        with tempfile.TemporaryDirectory() as d:
            rc, report, _err = self._run(d, {"bandit.sarif": b"not JSON"},
                                         extra=("--run-id", "rid-1"), manifest=manifest)
        self.assertEqual({"bandit": "produced_unusable"},
                         report["meta"]["coverage"]["divergence"]["tools"])
        self.assertEqual(2, rc)

    def test_a_receipt_that_binds_a_capture_nobody_selected_does_not_certify(self):
        # #3844 gate run 1. The receipt names the capture, so it is read: this is
        # not the unbound capture above. The manifest selected Bandit alone, and the
        # runner writes no capture for a scanner it did not select. `security_gate`
        # calls that unexpected scanner output and refuses it; the report took it.
        # Since #3842 a capture that cannot be read whole gives up no finding, so
        # one holding a CRITICAL beside an unreadable result read PASS, certified.
        manifest = {"schema_version": 1, "run_id": "rid-1", "selected": ["bandit"],
                    "produced": ["bandit", "trivy"], "missing": [],
                    "outputs": ["bandit.sarif", "trivy.sarif"]}
        critical = {"ruleId": "CVE-2099-1", "level": "error",
                    "message": {"text": "Vulnerability CVE-2099-1"},
                    "locations": [{"physicalLocation": {
                        "artifactLocation": {"uri": "package-lock.json"}}}]}

        def trivy(*results):
            return json.dumps({"version": "2.1.0", "runs": [{
                "tool": {"driver": {"name": "Trivy", "rules": [{
                    "id": "CVE-2099-1", "properties": {"security-severity": "9.8"}}]}},
                "results": list(results)}]}).encode()
        reason = "tools-manifest.json binds output from a scanner it did not select: trivy"
        for label, capture, status in (
                ("the critical, then a result that cannot be read", trivy(critical, None),
                 "failed"),
                ("a result that cannot be read, then the critical", trivy(None, critical),
                 "failed"),
                ("torn", b'{"runs": [', "failed"),
                ("clean", trivy(), "empty")):
            with self.subTest(capture=label), tempfile.TemporaryDirectory() as d:
                rc, report, _err = self._run(
                    d, {"bandit.sarif": self.EMPTY_SARIF, "trivy.sarif": capture},
                    extra=("--run-id", "rid-1"), manifest=manifest)
                integrity = report["meta"]["integrity"]
                self.assertEqual(reason, integrity["tools_manifest_invalid"])
                self.assertEqual([], integrity["unbound_tool_outputs"])
                self.assertEqual(status, report["meta"]["coverage"]["adapters"]["trivy"]["status"])
                self.assertFalse(report["summary"]["coverage_certified"])
                self.assertEqual("INCONCLUSIVE", report["summary"]["gate"])
                self.assertEqual(2, rc)
                # The summary says why, in the line every sinking integrity key has.
                self.assertIn("TOOLS MANIFEST UNREADABLE/INVALID", self.stdout.getvalue())
                self.assertIn(reason, self.stdout.getvalue())
        # The control: the same captures, with Trivy selected, are judged on what they
        # hold. A clean pair certifies, and a capture that cannot be read is Trivy's
        # lost coverage and nothing is said against the manifest.
        selected = dict(manifest, selected=["bandit", "trivy"])
        for capture, certified, divergence in (
                (trivy(), True, {}), (trivy(critical, None), False,
                                      {"trivy": "produced_unusable"})):
            with self.subTest(selected=True, certified=certified), \
                    tempfile.TemporaryDirectory() as d:
                rc, report, _err = self._run(
                    d, {"bandit.sarif": self.EMPTY_SARIF, "trivy.sarif": capture},
                    extra=("--run-id", "rid-1"), manifest=selected)
                self.assertIsNone(report["meta"]["integrity"]["tools_manifest_invalid"])
                self.assertEqual(certified, report["summary"]["coverage_certified"])
                self.assertEqual(divergence, report["meta"]["coverage"]["divergence"]["tools"])
                self.assertEqual(0 if certified else 2, rc)


class TestAScoutRequestThatCannotBeRead(unittest.TestCase):
    """#3780. With no tools manifest the scouts' requests are the only required set. A
    scout file that could not be read was warned about and ignored, so the scanners it
    asked for were required by no one: PASS, certified, where the intact file gives
    INCONCLUSIVE. The read failure is an integrity failure now, with or without a
    manifest: a run artifact that cannot be read is damage, not absence (#1644)."""

    GOOD = json.dumps({"tools": ["bandit"]})
    EMPTY_SARIF = json.dumps({"version": "2.1.0", "runs": [
        {"tool": {"driver": {"name": "bandit", "rules": []}}, "results": []}]}).encode()

    def _run(self, scouts, extra=(), manifest=None, captures=None):
        with tempfile.TemporaryDirectory() as d:
            for name, text in scouts.items():
                with open(os.path.join(d, name), "w", encoding="utf-8") as fh:
                    fh.write(text)
            args = ["--repo", "--target", "src", "--run-dir", d, "--fail-on", "high",
                    "--out", os.path.join(d, "r.json")]
            if captures is not None:
                os.makedirs(os.path.join(d, "tools"))
                for name, payload in captures.items():
                    with open(os.path.join(d, "tools", name), "wb") as fh:
                        fh.write(payload)
                args += ["--tools-dir", os.path.join(d, "tools")]
            if manifest is not None:
                with open(os.path.join(d, "tools-manifest.json"), "w", encoding="utf-8") as fh:
                    json.dump(manifest, fh)
            fp = os.path.join(d, "findings-g1-COD.json")
            with open(fp, "w", encoding="utf-8") as fh:
                json.dump({"findings": []}, fh)
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                rc = syn.main([*args, *extra, fp])
            with open(os.path.join(d, "r.json"), encoding="utf-8") as fh:
                report = json.load(fh)
            with open(os.path.join(d, "r.json.html"), encoding="utf-8") as fh:
                page = fh.read()
        return rc, report, out.getvalue(), err.getvalue(), page

    def _sinking(self, report):
        import scripts.integrity_messages as integrity_messages
        return sorted(key for key, spec in integrity_messages.INTEGRITY_KEYS.items()
                      if spec.sinks and report["meta"]["integrity"].get(key))

    def test_the_intact_request_is_what_it_was(self):
        rc, report, _out, _err, _page = self._run({"scout-COD.json": self.GOOD})
        self.assertEqual((2, "INCONCLUSIVE", False), (
            rc, report["summary"]["gate"], report["summary"]["coverage_certified"]))
        self.assertEqual([], report["meta"]["integrity"]["scout_files_unreadable"])
        self.assertEqual([], self._sinking(report))
        self.assertEqual(["bandit"], report["meta"]["coverage"]["scout_requested"])

    def test_a_torn_request_is_not_a_pass(self):
        for label, text in (("its last byte missing", self.GOOD[:-1]),
                            ("not an object", "[]"),
                            ("tools of the wrong type", json.dumps({"tools": "bandit"})),
                            ("an entry that is not text", json.dumps({"tools": [3]})),
                            ("empty", "")):
            with self.subTest(case=label):
                rc, report, out, err, page = self._run({"scout-COD.json": text})
                self.assertEqual((2, "INCONCLUSIVE", False), (
                    rc, report["summary"]["gate"], report["summary"]["coverage_certified"]))
                self.assertEqual(["scout-COD.json"],
                                 report["meta"]["integrity"]["scout_files_unreadable"])
                self.assertEqual(["scout_files_unreadable"], self._sinking(report))
                self.assertFalse(report["meta"]["integrity_ok"]
                                 if "integrity_ok" in report["meta"] else False)
                for text_out in (out, page):
                    self.assertIn("SCOUT FILES UNREADABLE", text_out)
                    self.assertIn("scout-COD.json", text_out)
                self.assertIn("scout-COD.json", err)

    def test_a_group_named_tools_with_a_retried_scout_certifies(self):
        """Seat review of #3797: the coverage phase's retry counter is `{"tools": 1}`
        for such a group. It is not a scout, and the run is what it was."""
        import scripts.plan_contract as plan_contract
        rc, report, out, _err, _page = self._run({
            "scout-tools.json": json.dumps({"tools": []}),
            plan_contract.SCOUT_ATTEMPTS_NAME: json.dumps({"tools": 1})})
        self.assertEqual((0, "PASS", True), (
            rc, report["summary"]["gate"], report["summary"]["coverage_certified"]))
        self.assertEqual([], report["meta"]["integrity"]["scout_files_unreadable"])
        self.assertEqual(1, report["meta"]["coverage"]["scout_profiles_seen"])
        self.assertNotIn("SCOUT FILES UNREADABLE", out)

    def test_a_counter_left_under_the_old_name_is_not_a_scout(self):
        rc, report, _out, _err, _page = self._run({
            "scout-Web.json": json.dumps({"tools": []}),
            "scout-attempts.json": json.dumps({"Web": 2})})
        self.assertEqual((0, "PASS", True), (
            rc, report["summary"]["gate"], report["summary"]["coverage_certified"]))
        self.assertEqual(1, report["meta"]["coverage"]["scout_profiles_seen"])

    def test_a_group_named_attempts_is_held_to_what_its_scout_asked_for(self):
        """The delta check on #3797. `attempts` is a valid group name and its scout
        writes `scout-attempts.json`. Passed over by name, its request was dropped and
        the run certified: the silence this issue exists to remove."""
        rc, report, _out, _err, _page = self._run(
            {"scout-attempts.json": json.dumps({"domains": ["SEC"], "tools": ["bandit"]})})
        self.assertEqual(["bandit"], report["meta"]["coverage"]["scout_requested"])
        self.assertEqual(1, report["meta"]["coverage"]["scout_profiles_seen"])
        self.assertEqual((2, "INCONCLUSIVE", False), (
            rc, report["summary"]["gate"], report["summary"]["coverage_certified"]))
        self.assertEqual([], report["meta"]["integrity"]["scout_files_unreadable"])
        # And torn, it is named.
        rc, report, out, _err, _page = self._run({"scout-attempts.json": '{"tools": ["bandit"]'})
        self.assertEqual(["scout-attempts.json"],
                         report["meta"]["integrity"]["scout_files_unreadable"])
        self.assertEqual(2, rc)
        self.assertIn("SCOUT FILES UNREADABLE", out)

    def test_a_decline_is_still_a_decline(self):
        for text in (json.dumps({"tools": []}), json.dumps({"domains": ["COD"]}),
                     json.dumps({"tools": None})):
            with self.subTest(scout=text):
                rc, report, out, _err, _page = self._run({"scout-COD.json": text})
                self.assertEqual((0, "PASS", True), (
                    rc, report["summary"]["gate"], report["summary"]["coverage_certified"]))
                self.assertEqual([], report["meta"]["integrity"]["scout_files_unreadable"])
                self.assertNotIn("SCOUT FILES UNREADABLE", out)

    def test_a_fenced_request_still_reads(self):
        rc, report, _out, _err, _page = self._run(
            {"scout-COD.json": "```json\n%s\n```\n" % self.GOOD})
        self.assertEqual(["bandit"], report["meta"]["coverage"]["scout_requested"])
        self.assertEqual([], report["meta"]["integrity"]["scout_files_unreadable"])
        self.assertEqual(2, rc)                   # bandit was requested and did not run

    def test_one_torn_request_among_good_ones_keeps_the_others(self):
        rc, report, _out, _err, _page = self._run({
            "scout-COD.json": self.GOOD, "scout-SEC.json": self.GOOD[:-1],
            "scout-ARC.json": json.dumps({"tools": ["gitleaks"]})})
        self.assertEqual(["bandit", "gitleaks"], report["meta"]["coverage"]["scout_requested"])
        self.assertEqual(["scout-SEC.json"],
                         report["meta"]["integrity"]["scout_files_unreadable"])
        self.assertEqual(2, rc)

    def test_it_sinks_with_a_manifest_too(self):
        """With a manifest the request is advisory; the file is still damage."""
        bound = ("--run-id", "rid-1")
        manifest = {"schema_version": 1, "run_id": "rid-1", "selected": ["bandit"],
                    "produced": ["bandit"], "missing": [], "outputs": ["bandit.sarif"]}
        captures = {"bandit.sarif": self.EMPTY_SARIF}
        rc, report, _out, _err, _page = self._run(
            {"scout-COD.json": self.GOOD}, bound, manifest, captures)
        self.assertEqual((0, "PASS", True), (
            rc, report["summary"]["gate"], report["summary"]["coverage_certified"]))
        rc, report, out, _err, _page = self._run(
            {"scout-COD.json": self.GOOD[:-1]}, bound, manifest, captures)
        self.assertEqual((2, "INCONCLUSIVE", False), (
            rc, report["summary"]["gate"], report["summary"]["coverage_certified"]))
        self.assertEqual(["scout_files_unreadable"], self._sinking(report))
        self.assertIn("SCOUT FILES UNREADABLE", out)

    def test_a_failed_gate_stays_failed(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "scout-COD.json"), "w", encoding="utf-8") as fh:
                fh.write(self.GOOD[:-1])
            fp = os.path.join(d, "findings-g1-COD.json")
            finding = _agentic(fid="AG-001", sev="CRITICAL")
            with open(fp, "w", encoding="utf-8") as fh:
                json.dump({"findings": [finding]}, fh)
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(
                    io.StringIO()):
                rc = syn.main(["--repo", "--target", "src", "--run-dir", d, "--fail-on", "high",
                               "--gate-unverified", "--out", os.path.join(d, "r.json"), fp])
            with open(os.path.join(d, "r.json"), encoding="utf-8") as fh:
                report = json.load(fh)
        self.assertEqual((1, "FAIL"), (rc, report["summary"]["gate"]))

    def test_the_names_are_bounded_and_inert_where_they_are_printed(self):
        scouts = {"scout-%03d.json" % n: "{" for n in range(60)}
        scouts["scout-a\x1b[2Jb.json"] = "{"
        _rc, report, out, _err, page = self._run(scouts)
        self.assertEqual(61, len(report["meta"]["integrity"]["scout_files_unreadable"]))
        line = next(line for line in out.splitlines() if "SCOUT FILES UNREADABLE" in line)
        self.assertNotIn("\x1b", line)
        self.assertIn("61 scout file(s)", line)
        self.assertLess(line.count("scout-"), 20)
        self.assertNotIn("\x1b", page)

    def test_each_name_is_cut_and_inert_on_the_page_too(self):
        """Seat review of #3797: the page escaped these names and did not spell them, so
        a right-to-left override or a newline in a file name reached it; and one long
        name made a 2,102-character Integrity line."""
        import scripts.integrity_messages as integrity_messages
        long_name = "scout-" + "x" * 240 + ".json"
        scouts = {long_name: "{", "scout-a\u202eb\nc.json": "{"}
        _rc, report, out, _err, page = self._run(scouts)
        self.assertEqual(sorted(scouts), report["meta"]["integrity"]["scout_files_unreadable"])
        line = next(line for line in out.splitlines() if "SCOUT FILES UNREADABLE" in line)
        for text in (line, page):
            self.assertNotIn("\u202e", text)
            self.assertIn("scout-a\\u202eb\\x0ac.json", text)
            self.assertNotIn("x" * integrity_messages.NAMED_ROW_MAX, text)
            self.assertIn("x" * (integrity_messages.NAMED_ROW_MAX - 10), text)
        self.assertLess(len(line), 400)


class TestUnusableScannerCertification(unittest.TestCase):
    """#1512 / Codex BR-02, end to end on real artifacts.

    The acceptance asks for a REAL raw output file and a REAL manifest rather
    than a hand-built build_report input, because the defect lived precisely in
    the gap between what the runner wrote and what ingestion could read -- a
    pre-built input closes that gap by construction and cannot fail."""

    def _run(self, d, payload):
        td = os.path.join(d, "tools")
        os.makedirs(td)
        with open(os.path.join(td, "bandit.sarif"), "wb") as fh:
            fh.write(payload)
        # The real writer's own manifest: bandit selected AND produced, nothing
        # missing -- which is the truth about bytes, and a lie about coverage.
        tools_manifest.write_manifest(os.path.join(d, "tools-manifest.json"),
                                      ["bandit"], [os.path.join(td, "bandit.sarif")],
                                      run_id="rid-1")
        fp = os.path.join(d, "findings-g1-COD.json")
        with open(fp, "w") as fh:
            json.dump({"findings": []}, fh)
        out = os.path.join(d, "r.json")
        with contextlib.redirect_stdout(io.StringIO()), \
                contextlib.redirect_stderr(io.StringIO()):
            rc = syn.main(["--repo", "--target", "src", "--run-dir", d, "--tools-dir", td,
                           "--run-id", "rid-1",     # #3766: the id the manifest names
                           "--fail-on", "high", "--out", out, fp])
        with open(out, encoding="utf-8") as fh:
            return rc, json.load(fh)

    def test_unparseable_scanner_output_cannot_certify(self):
        with tempfile.TemporaryDirectory() as d:
            rc, report = self._run(d, b"not JSON")
        cov = report["meta"]["coverage"]
        self.assertEqual(cov["adapters"]["bandit"]["status"], "failed")
        self.assertEqual(cov["tools_ran"], [])
        self.assertEqual(cov["divergence"]["tools"], {"bandit": "produced_unusable"})
        self.assertFalse(report["summary"]["coverage_certified"])
        self.assertEqual(report["summary"]["gate"], "INCONCLUSIVE")
        self.assertEqual(rc, 2)

    def test_valid_zero_finding_output_still_certifies(self):
        # `empty` is completed coverage, not lost coverage -- a scanner that ran
        # and found nothing is the outcome the whole pipeline hopes for.
        sarif = json.dumps({"runs": [{"tool": {"driver": {"name": "bandit",
                                                          "rules": []}},
                                      "results": []}]}).encode("utf-8")
        with tempfile.TemporaryDirectory() as d:
            rc, report = self._run(d, sarif)
        cov = report["meta"]["coverage"]
        self.assertEqual(cov["adapters"]["bandit"]["status"], "empty")
        self.assertEqual(cov["tools_ran"], ["bandit"])
        self.assertEqual(cov["divergence"]["tools"], {})
        self.assertTrue(report["summary"]["coverage_certified"])
        self.assertEqual(rc, 0)


class TestUnusableScannerCertificationAfterAnEarlierScan(TestUnusableScannerCertification):
    """#2873: the pair above, run again after an earlier scan left its ledgers
    full. `run_tools()` empties them when a run starts and nothing empties them
    when it ends, so under xdist the pair read another test's network posture on
    some orderings only (`'pip-audit': 'network_unavailable'` in its divergence).
    Here every ledger `run_tools()` empties -- the `.clear()` calls written in
    its own body, so one more written there is found, though one emptied through
    a helper would not be -- is filled first, in the class setup, which runs
    before each test's fixtures wherever the test lands. The pair passes, and
    the ledgers read empty, only if every test starts as a fresh scan does
    (`_fresh_run_ledgers`, tests/conftest.py)."""

    @staticmethod
    def _ledgers():
        ledgers = []
        for node in ast.walk(ast.parse(inspect.getsource(run_tools_mod.run_tools))):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "clear":
                ledger = run_tools_mod
                for name in ast.unparse(node.func.value).split("."):
                    ledger = getattr(ledger, name)
                ledgers.append(ledger)
        return ledgers

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        for ledger in cls._ledgers():    # what an earlier test's scan leaves, for a tool this pair never runs
            if isinstance(ledger, set):
                ledger.add("pip-audit")
            else:
                ledger["pip-audit"] = "left by an earlier scan"
        # and the posture #2873's pair inherited: that scan's online egress was refused
        tools_manifest._NETWORK_POSTURE["pip-audit"] = run_tools_mod.egress.UNAVAILABLE

    @classmethod
    def tearDownClass(cls):
        for ledger in cls._ledgers():
            ledger.clear()
        super().tearDownClass()

    def test_every_ledger_a_scan_empties_is_empty_when_a_test_starts(self):
        ledgers = self._ledgers()
        self.assertEqual(7, len(ledgers))
        self.assertEqual([], [ledger for ledger in ledgers if ledger])


class TestAScanLeavesTheLedgersToTheNextClassSetup(unittest.TestCase):
    """#2873, the fixture's other half (round 1, B1): what a test's scan leaves
    in the ledgers is emptied when the test ENDS, not only when the next one
    starts, because a class setup runs between the two and may read them
    (`TestSchemaParity.setUpClass` writes a manifest that takes five of them by
    default). This class's one test leaves every ledger full; its class
    teardown runs right after that test's fixtures tear down, wherever xdist
    places it, and requires them empty."""

    def test_a_scan_leaves_every_ledger_full(self):
        for ledger in TestUnusableScannerCertificationAfterAnEarlierScan._ledgers():
            if isinstance(ledger, set):
                ledger.add("pip-audit")
            else:
                ledger["pip-audit"] = "left by this test's scan"

    @classmethod
    def tearDownClass(cls):
        ledgers = TestUnusableScannerCertificationAfterAnEarlierScan._ledgers()
        full = [ledger for ledger in ledgers if ledger]
        for ledger in ledgers:
            ledger.clear()
        super().tearDownClass()
        if full:
            raise AssertionError("left full after the test that filled them: %r" % (full,))


class TestAScanStartsWithEveryLedgerEmpty(unittest.TestCase):
    """#2873 (round 1, F1): `run_tools()`'s own start-of-run reset, as behaviour.
    The harness now empties the ledgers around every test, so a reset that stops
    running while its `.clear()` stays in the source would otherwise go unseen:
    a run over no tools must leave every ledger empty."""

    def test_a_run_over_no_tools_empties_every_ledger(self):
        ledgers = TestUnusableScannerCertificationAfterAnEarlierScan._ledgers()
        for ledger in ledgers:
            if isinstance(ledger, set):
                ledger.add("pip-audit")
            else:
                ledger["pip-audit"] = "left by an earlier scan"
        with tempfile.TemporaryDirectory() as d, contextlib.redirect_stderr(io.StringIO()):
            run_tools_mod.run_tools(d, [], os.path.join(d, "tools"), runner=lambda *args, **kwargs: None)
        self.assertEqual([], [ledger for ledger in ledgers if ledger])


class TestRunDirArtifactResolution(unittest.TestCase):
    """#17/#16: under 5.1 per-run folders synthesize must resolve run artifacts
    (scout-*, tools-manifest, ...) from dirname(--groups), NOT flat .panopticon.
    Reading them flat zeroed scout coverage (#16) and certified tool coverage
    against a stale/foreign manifest (#17)."""

    def _layout(self, d, manifest=None):
        adopt_panopticon(d)   # #3273 P1: a run of ours (synthesize makes first contact)
        run_dir = os.path.join(d, ".panopticon", "runs", "tag")
        os.makedirs(run_dir)
        with open(os.path.join(run_dir, "groups.json"), "w") as fh:
            json.dump({"groups": [{"name": "g1", "files": []},
                                   {"name": "g2", "files": []}]}, fh)
        for g in ("g1", "g2"):
            with open(os.path.join(run_dir, "scout-%s.json" % g), "w") as fh:
                json.dump({"group": g, "tools": ["semgrep"], "panels": ["code"]}, fh)
        tm = manifest if manifest is not None else {
            "schema_version": 1, "run_id": "rid-1", "selected": ["semgrep"],
            "produced": ["semgrep"], "missing": [], "excluded_scope": []}
        with open(os.path.join(run_dir, "tools-manifest.json"), "w") as fh:
            json.dump(tm, fh)
        fp = os.path.join(d, "findings-g1-COD.json")
        with open(fp, "w") as fh:
            json.dump({"findings": []}, fh)
        return os.path.join(run_dir, "groups.json"), fp

    def _run(self, groups, fp, out):
        return syn.main(["--repo", "--target", "src", "--groups", groups,
                         "--run-id", "rid-1", "--out", out, fp])

    def test_scouts_resolved_from_run_dir_not_flat(self):
        with tempfile.TemporaryDirectory() as d, _chdir(d):
            groups, fp = self._layout(d)
            # a STALE flat manifest (pre-5.1, no schema_version) the OLD code read;
            # the fix must ignore it — if it read flat here the schema assertion
            # below would fire and this test would fail loudly.
            os.makedirs(".panopticon", exist_ok=True)
            with open(os.path.join(".panopticon", "tools-manifest.json"), "w") as fh:
                json.dump({"selected": ["bandit"], "produced": ["bandit"]}, fh)
            out = os.path.join(d, "r.json")
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                rc = self._run(groups, fp, out)
            self.assertEqual(rc, 0)
            cov = json.load(open(out))["meta"]["coverage"]
            self.assertEqual(cov["scout_profiles_seen"], 2)   # old flat glob => 0
            self.assertIn("semgrep", cov["scout_requested"])

    def test_driver_cost_ledger_resolved_from_run_dir_not_flat(self):
        # #21: the driver cost ledger (dispatch-plan-driver.json + verdicts/) must
        # resolve under run_dir like every other 5.1 artifact. Read flat, the plan
        # is absent -> driver_cost_counts returns None -> cost_dispatches falls back
        # to the empty 4.x shape, silently falsifying meta.cost on EVERY 5.1 run.
        with tempfile.TemporaryDirectory() as d, _chdir(d):
            adopt_panopticon(d)   # #3273 P1: a run of ours
            run_dir = os.path.join(d, ".panopticon", "runs", "tag")
            os.makedirs(os.path.join(run_dir, "verdicts"))
            with open(os.path.join(run_dir, "groups.json"), "w") as fh:
                json.dump({"groups": [{"name": "g1", "files": []},
                                      {"name": "g2", "files": []}]}, fh)
            for g in ("g1", "g2"):
                with open(os.path.join(run_dir, "scout-%s.json" % g), "w") as fh:
                    json.dump({"group": g, "panels": ["code"]}, fh)
            with open(os.path.join(run_dir, "tools-manifest.json"), "w") as fh:
                json.dump({"schema_version": 1, "run_id": "rid-1",
                           "selected": [], "produced": [], "missing": []}, fh)
            fcod = os.path.join(d, "findings-g1-COD.json")
            fsec = os.path.join(d, "findings-g2-SEC.json")
            for f in (fcod, fsec):
                with open(f, "w") as fh:
                    json.dump({"findings": []}, fh)
            with open(os.path.join(run_dir, "dispatch-plan-driver.json"), "w") as fh:
                json.dump([{"group": "g1", "domain": "COD", "out_file": fcod},
                           {"group": "g2", "domain": "SEC", "out_file": fsec}], fh)
            with open(os.path.join(run_dir, "verdicts", "verdicts-g1-COD.json"), "w") as fh:
                json.dump({"verdicts": []}, fh)   # one primary bundle
            # a STALE flat plan the OLD code would have read -- the fix must ignore it
            os.makedirs(".panopticon", exist_ok=True)
            with open(os.path.join(".panopticon", "dispatch-plan-driver.json"), "w") as fh:
                json.dump([{"group": "STALE", "domain": "X", "out_file": "x"}], fh)
            out = os.path.join(d, "r.json")
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                rc = syn.main(["--repo", "--target", "src",
                               "--groups", os.path.join(run_dir, "groups.json"),
                               "--run-id", "rid-1", "--out", out, fcod, fsec])
            # #3673: no `--fail-on` is the CRITICAL gate now, and this fixture leaves a
            # gate-relevant coverage gap, so the run is INCONCLUSIVE (exit 2). It exited 0
            # while no flag meant gate OFF. Exit 2 is also an input refusal, so the report
            # says which.
            self.assertEqual(rc, 2)
            self.assertEqual(json.load(open(out))["summary"]["gate"], "INCONCLUSIVE")
            rows = json.load(open(out))["meta"]["cost"]["dispatches"]
            by_role = {r["role"]: r["count"] for r in rows}
            # driver-path shape from the run_dir plan -- NOT the legacy None fallback
            self.assertEqual(by_role.get("domain_panel"), 2)     # 2 plan cells
            self.assertEqual(by_role.get("domain_advisor"), 1)   # 1 primary verify bundle
            self.assertNotIn("advisor", by_role)                 # legacy shape would have this

    def test_a_missing_ocrdb_catalog_is_exit_3_and_no_report(self):
        # #3741: it wrote a certified report with `meta.ocrdb_version: null`.
        with tempfile.TemporaryDirectory() as d, _chdir(d):
            groups, fp = self._layout(d)
            out, err = os.path.join(d, "r.json"), io.StringIO()
            with mock.patch("scripts.ocrdb.load_bundle", return_value=None), \
                    contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err):
                self.assertEqual(self._run(groups, fp, out), 3)
            self.assertFalse(os.path.exists(out))
            self.assertIn("synthesize: OCRDb bundle missing", err.getvalue())
            self.assertIn("Reinstall it", err.getvalue())

    def test_foreign_run_id_manifest_is_a_loud_error(self):
        with tempfile.TemporaryDirectory() as d, _chdir(d):
            groups, fp = self._layout(d, manifest={
                "schema_version": 1, "run_id": "SOME-OTHER-RUN",
                "selected": [], "produced": [], "missing": []})
            out = os.path.join(d, "r.json")
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(self._run(groups, fp, out), 3)
            self.assertFalse(os.path.exists(out))

    def test_pre_5_1_schemaless_manifest_in_run_dir_is_a_loud_error(self):
        with tempfile.TemporaryDirectory() as d, _chdir(d):
            groups, fp = self._layout(d, manifest={
                "selected": ["bandit"], "produced": ["bandit"]})   # no schema_version
            out = os.path.join(d, "r.json")
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(self._run(groups, fp, out), 3)
            self.assertFalse(os.path.exists(out))

    def test_run_id_without_run_dir_warns_loudly(self):
        # #17 fail-open guard: a 5.1 run (--run-id) that falls back to flat
        # .panopticon must say so loudly rather than silently read stale artifacts.
        with tempfile.TemporaryDirectory() as d, _chdir(d):
            os.makedirs(".panopticon")
            fp = os.path.join(d, "findings-g1-COD.json")
            with open(fp, "w") as fh:
                json.dump({"findings": []}, fh)
            out = os.path.join(d, "r.json")
            err = io.StringIO()
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err):
                rc = syn.main(["--repo", "--target", "src", "--run-id", "rid-1", "--out", out, fp])
            self.assertEqual(rc, 0)
            self.assertIn("no run directory resolved", err.getvalue())

class MainLoaderOrderTest(unittest.TestCase):
    """WS-0 S3 fix #1: main() must run FindingSet.prepare()/the
    --emit-verify-queue branch BEFORE integrity_mod.load_verify_queue() (and
    FindingSet.load()'s verdicts read) -- the old main() prepared findings,
    branched on --emit-verify-queue (which can DELETE a stale
    verify-queue.json left by a PREVIOUS run), and only THEN read the queue
    file and loaded verdicts. Reading the queue before the branch runs would
    let a stale queue leak into verdict_run_id/resume/invalid_verify_queue on
    the "nothing to queue this run" path even though emit_verify_queue just
    removed the file."""

    def test_verify_queue_is_read_after_the_emit_branch_runs(self):
        calls = []
        real_emit = verdicts_mod.emit_verify_queue
        real_load_queue = integrity_mod.load_verify_queue

        def spy_emit(findings, run_dir, max_verify, **more):
            # `more`: the run's catalogue (#3868), handed on as main() gave it.
            calls.append("emit")
            return real_emit(findings, run_dir, max_verify, **more)

        def spy_load_queue(run_dir):
            calls.append("load_queue")
            return real_load_queue(run_dir)

        with tempfile.TemporaryDirectory() as d, _chdir(d):
            fp = os.path.join(d, "findings-g1-COD.json")
            with open(fp, "w") as fh:
                json.dump({"findings": []}, fh)   # nothing to queue this run
            panopticon_dir = os.path.join(d, ".panopticon")
            os.makedirs(panopticon_dir)
            adopt_panopticon(os.getcwd())   # #3273 P1: a run of ours
            qpath = os.path.join(panopticon_dir, "verify-queue.json")
            with open(qpath, "w") as fh:
                # A leftover queue from a PREVIOUS run -- a real run_id and
                # entries, so a stale READ (not just a missed delete) would be
                # observable, not just a file-existence check.
                json.dump({"run_id": "stale-run", "entries": [{"queue_id": "STALE"}]}, fh)
            out = os.path.join(d, "report.json")
            with mock.patch.object(verdicts_mod, "emit_verify_queue", side_effect=spy_emit), \
                    mock.patch.object(integrity_mod, "load_verify_queue",
                                      side_effect=spy_load_queue):
                rc = syn.main(["--repo", "--emit-verify-queue", "--out", out, fp])
            self.assertEqual(rc, 0)
            self.assertTrue(os.path.exists(out))
            # The old main()'s order: emit_verify_queue's stale-queue deletion
            # runs BEFORE anything reads the queue file.
            self.assertEqual(calls, ["emit", "load_queue"])
            # And the deletion is real: a fresh read after main() returns sees
            # no queue at all, exactly like a run with no leftover file.
            self.assertEqual(integrity_mod.load_verify_queue(panopticon_dir),
                             (None, None))


class TestTheCompletionPathValidatesWhatItWrote(unittest.TestCase):
    """#1639 P15 ruling 2: the artifacts AS WRITTEN are validated, and an
    invalid one is a terminal status of its own.

    Three facts a consumer must be able to tell apart, and each now has its own
    channel: terminal completion (this exit status), artifact validity (this
    exit status too, distinctly -- code 4, "artifact invalid"), and coverage
    certification (`summary.gate` / `summary.coverage_certified`, codes 1 and
    2, both of them VALID reports about a coverage question). Validating the
    in-memory report only would miss the two artifacts a consumer actually
    reads: the HYDRATED union of the split parts, and the X0X sibling.
    """

    def _fixture(self, d):
        fp = os.path.join(d, "findings-g1-SEC.json")
        with open(fp, "w") as fh:
            json.dump({"findings": [_agentic("SE-001")]}, fh)
        return fp, os.path.join(d, "report.json")

    def _run(self, args):
        buf, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(err):
            rc = syn.main(["--repo", *args])
        return rc, buf.getvalue(), err.getvalue()

    def test_a_valid_run_is_unaffected(self):
        with tempfile.TemporaryDirectory() as d, _chdir(d):
            fp, out = self._fixture(d)
            rc, stdout, stderr = self._run(["--target", "src", "--out", out, fp])
        self.assertEqual(rc, 0)
        self.assertNotIn("artifact invalid", stderr)
        self.assertIn("**Health:**", stdout)

    def test_duplicate_id_policy_error_remains_recorded_in_the_artifact(self):
        # #3535 review r1: policy stays advisory for the exit code, but its
        # errors are part of the published meta.schema_errors count as before.
        real_build = report_mod.build_report

        def build_with_duplicate(inputs):
            report = real_build(inputs)
            duplicate = dict(report["findings"][0])
            duplicate["title"] = "second"
            duplicate["location"] = {"file": "b.py", "line_start": 2}
            report["findings"].append(duplicate)
            return report

        with tempfile.TemporaryDirectory() as d, _chdir(d):
            fp = os.path.join(d, "findings-g1-COD.json")
            with open(fp, "w", encoding="utf-8") as stream:
                json.dump({"findings": [_agentic(
                    "CD-001", sev="LOW", panel="code", title="first",
                    location={"file": "a.py", "line_start": 1})]}, stream)
            out = os.path.join(d, "report.json")
            with mock.patch.object(report_mod, "build_report",
                                   side_effect=build_with_duplicate):
                rc, _stdout, stderr = self._run(
                    ["--target", "src", "--out", out, fp])
            with open(out, encoding="utf-8") as stream:
                written = json.load(stream)

        self.assertEqual(rc, 0, stderr)
        self.assertIn("REPORT policy: duplicate finding id:", stderr)
        self.assertGreaterEqual(written["meta"]["schema_errors"], 1)

    def test_x0x_serialization_stays_ascii_escaped_and_multiline(self):
        import scripts.x0x_report as x0x_report

        x0x = {
            "schema_version": 1,
            "generated_by": {"panopticon_version": "test", "run_id": "run-1"},
            "ocrdb_version": "test",
            "candidates": [{
                "domain": "SEC",
                "summary": "caf\u00e9",
                "severity": "LOW",
                "occurrences": [{"file": "src/example.py"}],
            }],
        }
        with tempfile.TemporaryDirectory() as d, _chdir(d):
            fp, out = self._fixture(d)
            with mock.patch.object(x0x_report, "build_emission",
                                   return_value=(x0x, None)):
                rc, _stdout, stderr = self._run(["--target", "src", "--out", out, fp])
            raw = Path(out.replace(".json", "-x0x.json")).read_text(encoding="utf-8")
        self.assertEqual(rc, 0, stderr)
        self.assertGreater(len(raw.splitlines()), 1)
        self.assertIn("\\u00e9", raw)
        self.assertNotIn("\u00e9", raw)
        self.assertEqual(json.loads(raw), x0x)

    def test_bidi_path_controls_are_inert_before_x0x_validation(self):
        # #2712 review round 2 / #2118 items 1-2: every bidi control that can
        # occur in a repository path reaches the finding normalizer, is
        # preserved as an inert spelling in both artifacts, and cannot make
        # synthesize exit ARTIFACT_INVALID.
        points = (
            0x061C,
            0x200E, 0x200F,
            0x202A, 0x202B, 0x202C, 0x202D, 0x202E,
            0x2066, 0x2067, 0x2068, 0x2069,
        )
        findings = [
            _agentic(
                "SE-%03d" % (index + 1), sev="LOW", code="SEC-X0X",
                domain="SEC", title="catalog gap %d" % index,
                short_title="catalog gap %d" % index,
                location={"file": "src/x%sy.py" % chr(point), "line_start": 1},
            )
            for index, point in enumerate(points)
        ]
        with tempfile.TemporaryDirectory() as d, _chdir(d):
            fp = os.path.join(d, "findings-g1-SEC.json")
            with open(fp, "w", encoding="utf-8") as fh:
                json.dump({"findings": findings}, fh, ensure_ascii=False)
            out = os.path.join(d, "report.json")
            rc, _stdout, stderr = self._run(
                ["--target", "src", "--run-id", "run-1", "--out", out, fp])
            x0x_path = out.replace(".json", "-x0x.json")
            with open(x0x_path, encoding="utf-8") as fh:
                x0x = json.load(fh)

            self.assertEqual(syn.validate_artifacts(out, x0x_path), [])
            # #3741: an x0x sibling nested past the stack is an unreadable artifact,
            # named, where its re-read raised RecursionError.
            with open(x0x_path, "w", encoding="utf-8") as fh:
                fh.write('{"deep": %s}' % ("[" * 100_000 + "]" * 100_000))
            (problem,) = syn.validate_artifacts(out, x0x_path)
            self.assertIn("report-x0x.json: schema: unreadable", problem)
            self.assertIn("nested", problem)

        self.assertEqual(rc, 0, stderr)
        self.assertEqual(
            {occurrence["file"]
             for candidate in x0x["candidates"]
             for occurrence in candidate["occurrences"]},
            {"src/x\\u%04xy.py" % point for point in points},
        )

    def test_an_invalid_part_is_caught_through_the_hydrated_union(self):
        # The MAIN report stays valid; the defect is in a `_partN.json`, which
        # is exactly the artifact a consumer hydrates and validates and which
        # nothing on this path had ever read back.
        real_write = render_mod.write_report

        def _corrupting_write(report, out_path, max_bytes=None):
            paths = real_write(report, out_path)
            part = out_path.replace(".json", "_part2.json")
            with open(part, "w", encoding="utf-8") as fh:
                json.dump({"findings": [{"id": "SE-002", "title": "t",
                                         "severity": "SEVERE",   # not a severity
                                         "confidence": "LIKELY", "panel": "security",
                                         "category": "injection",
                                         "evidence": {"status": "unverified"}}]}, fh)
            report["meta"]["parts"] = [os.path.basename(part)]
            with open(out_path, "w", encoding="utf-8") as fh:
                json.dump(report, fh)
            return paths

        with tempfile.TemporaryDirectory() as d, _chdir(d):
            fp, out = self._fixture(d)
            with mock.patch.object(render_mod, "write_report",
                                   side_effect=_corrupting_write):
                rc, stdout, stderr = self._run(["--target", "src", "--out", out, fp])
        self.assertEqual(rc, 4)
        self.assertIn("artifact invalid: 1 schema errors", stderr)
        self.assertIn("SEVERE", stderr)
        # The gate/certification story is untouched: a different question,
        # separately answered, still printed.
        self.assertIn("**Health:**", stdout)
        self.assertIn("Gate:", stdout)

    def test_an_invalid_x0x_artifact_fails_the_run(self):
        import scripts.x0x_report as x0x_report

        with tempfile.TemporaryDirectory() as d, _chdir(d):
            fp, out = self._fixture(d)
            with mock.patch.object(
                    x0x_report, "build_emission",
                    return_value=({"candidates": []}, None)):   # no schema_version
                rc, stdout, stderr = self._run(["--target", "src", "--out", out, fp])
        self.assertEqual(rc, 4)
        self.assertIn("artifact invalid:", stderr)
        self.assertIn("report-x0x.json", stderr)
        self.assertIn("**Health:**", stdout)

    def test_an_invalid_x0x_failure_log_fails_the_run(self):
        import scripts.x0x_report as x0x_report

        x0x = x0x_report.build_report([], {}, run_id="run-1")
        invalid_log = {"discarded_findings": [{"finding_id": "SE-077"}]}
        with tempfile.TemporaryDirectory() as d, _chdir(d):
            fp, out = self._fixture(d)
            with mock.patch.object(
                    x0x_report, "build_emission",
                    return_value=(x0x, invalid_log)):
                rc, stdout, stderr = self._run(
                    ["--target", "src", "--out", out, fp])
        self.assertEqual(rc, 4)
        self.assertIn("artifact invalid:", stderr)
        self.assertIn("report-x0x-failures.json", stderr)
        self.assertIn("**Health:**", stdout)

    def test_a_locus_free_gap_is_logged_while_the_rest_of_x0x_is_emitted(self):
        # #2713 revised owner ruling: discard only the unrepresentable finding,
        # log it separately, and leave the candidate artifact byte-identical to
        # the same run without that finding. Re-running is deterministic, and a
        # later clean run removes the stale failure log.
        with tempfile.TemporaryDirectory() as d, _chdir(d):
            fp = os.path.join(d, "findings-g1-SEC.json")
            located = _agentic(
                "SE-076", sev="LOW", code="SEC-X0X", domain="SEC",
                title="located catalog gap", short_title="located gap",
                location={"file": "src/app.py", "line_start": 7},
            )
            locus_free = _agentic(
                "SE-077", sev="LOW", code="SEC-X0X", domain="SEC",
                title="repo-wide dependency gap", short_title="dependency gap",
                location={},
            )
            with open(fp, "w", encoding="utf-8") as fh:
                json.dump({"findings": [located, locus_free]}, fh)
            out = os.path.join(d, "report.json")
            x0x_path = out.replace(".json", "-x0x.json")
            failure_path = x0x_path.replace(".json", "-failures.json")

            with mock.patch.object(datetime_mod, "datetime", _FrozenDateTime):
                rc, stdout, stderr = self._run(
                    ["--target", "src", "--run-id", "run-1", "--out", out, fp])
            x0x_bytes = Path(x0x_path).read_bytes()
            failure_bytes = Path(failure_path).read_bytes()

            self.assertEqual(rc, 0, stderr)
            self.assertEqual(
                syn.validate_artifacts(out, x0x_path, failure_path), [])
            self.assertTrue(os.path.isfile(out + ".html"))
            self.assertIn(
                "repo-wide dependency gap",
                Path(out + ".html").read_text(encoding="utf-8"),
            )
            with open(out, encoding="utf-8") as fh:
                report = json.load(fh)
            x0x = json.loads(x0x_bytes)
            failure_log = json.loads(failure_bytes)

            self.assertEqual(len(report["findings"]), 2)
            candidate = only(x0x["candidates"], "candidate")
            self.assertEqual(
                only(candidate["occurrences"], "occurrence")["file"], "src/app.py")
            failure = only(
                failure_log["discarded_findings"], "discarded finding")
            self.assertEqual(failure["reason"], "no file locus")
            self.assertIn("repo-wide dependency gap", failure["diagnostic"])
            self.assertIn("discarded 1 locus-free", stderr)
            self.assertIn(failure_path, stderr)
            self.assertIn("X0X artifact:", stdout)
            self.assertNotIn("artifact invalid", stderr)

            # A resume/replay over unchanged inputs reproduces both artifacts.
            with mock.patch.object(datetime_mod, "datetime", _FrozenDateTime):
                rc, _stdout, stderr = self._run(
                    ["--target", "src", "--run-id", "run-1", "--out", out, fp])
            self.assertEqual(rc, 0, stderr)
            self.assertEqual(Path(x0x_path).read_bytes(), x0x_bytes)
            self.assertEqual(Path(failure_path).read_bytes(), failure_bytes)

            # Removing only the offending finding cannot perturb X0X bytes and
            # must remove the now-stale sidecar.
            with open(fp, "w", encoding="utf-8") as fh:
                json.dump({"findings": [located]}, fh)
            with mock.patch.object(datetime_mod, "datetime", _FrozenDateTime):
                rc, _stdout, stderr = self._run(
                    ["--target", "src", "--run-id", "run-1", "--out", out, fp])
            self.assertEqual(rc, 0, stderr)
            self.assertEqual(Path(x0x_path).read_bytes(), x0x_bytes)
            self.assertFalse(os.path.lexists(failure_path))
            self.assertNotIn("locus-free", stderr)

    def test_locus_free_log_redacts_a_token_crossing_the_short_title_cut(self):
        secret = "".join(chr(ord("A") + offset) for offset in range(20))
        token = "".join(chr(code) for code in (115, 107, 45)) + secret
        # #3291: a space before the token. The sk- pattern is left-anchored,
        # so a key glued straight onto a word (`pppsk-...`) is its accepted miss.
        title = "p" * 87 + " " + token + " after token"
        token_start = title.index(token)
        self.assertLess(token_start, 99)
        self.assertGreater(token_start + len(token), 99)

        with tempfile.TemporaryDirectory() as d:
            fp = os.path.join(d, "findings-g1-SEC.json")
            finding = _agentic(
                "SE-077", sev="LOW", code="SEC-X0X", domain="SEC",
                title=title, location={},
            )
            with open(fp, "w", encoding="utf-8") as fh:
                json.dump({"findings": [finding]}, fh)
            out = os.path.join(d, "report.json")
            decoy_bin = Path(d, "decoy-bin")
            decoy_bin.mkdir()
            decoy_python = decoy_bin / "python3"
            decoy_python.write_text("#!/bin/sh\nexit 97\n", encoding="utf-8")
            decoy_python.chmod(0o755)
            child_env = dict(os.environ)
            child_env["PATH"] = str(decoy_bin)
            child_env["PYTHONPATH"] = str(Path(syn.__file__).resolve().parents[1])
            completed = subprocess.run(
                ["/usr/bin/env", sys.executable, "-m", "scripts.synthesize",
                 "--repo", "--target", "src", "--out", out, fp],
                cwd=d, env=child_env, capture_output=True, text=True, check=False,
            )
            # #2989: env execs its absolute command operand as the completion
            # child's argv[0]. The PATH decoy makes a name-based launch a
            # different executable as well.
            self.assertEqual(completed.args[:2], ["/usr/bin/env", sys.executable])
            self.assertEqual(completed.returncode, 0, completed.stderr)
            failure_path = out.replace(".json", "-x0x-failures.json")
            failure_log = json.loads(Path(failure_path).read_text(encoding="utf-8"))

        diagnostic = only(
            failure_log["discarded_findings"], "discarded finding")["diagnostic"]
        self.assertIn("[REDACTED_KEY]", diagnostic)
        for start in range(len(secret) - 7):
            with self.subTest(start=start):
                self.assertNotIn(secret[start:start + 8], diagnostic)

    def test_equal_locus_free_duplicates_are_deduped_before_failure_log(self):
        with tempfile.TemporaryDirectory() as d, _chdir(d):
            fp = os.path.join(d, "findings-g1-SEC.json")
            located = _agentic(
                "SE-076", sev="LOW", code="SEC-X0X", domain="SEC",
                title="located gap", short_title="located gap",
                location={"file": "src/app.py", "line_start": 7},
            )
            missing = _agentic(
                "SE-077", sev="LOW", code="SEC-X0X", domain="SEC",
                title="same missing gap", short_title="same missing gap",
                location={},
            )
            with open(fp, "w", encoding="utf-8") as fh:
                json.dump({"findings": [located, missing, dict(missing)]}, fh)
            out = os.path.join(d, "report.json")
            failure_path = out.replace(".json", "-x0x-failures.json")

            rc, _stdout, stderr = self._run(
                ["--target", "src", "--out", out, fp])
            with open(failure_path, encoding="utf-8") as fh:
                failure_log = json.load(fh)
            with open(out, encoding="utf-8") as fh:
                report = json.load(fh)

        self.assertEqual(rc, 0, stderr)
        rows = failure_log["discarded_findings"]
        self.assertEqual(len(rows), 1)
        self.assertIn("discarded 1 locus-free", stderr)
        self.assertEqual(len(report["findings"]), 2)
        self.assertEqual(report["meta"]["schema_errors"], 0)

    def test_an_unhydratable_part_is_an_invalid_artifact_not_a_silent_pass(self):
        # A `meta.parts` pointer at a file that cannot be read makes the union
        # unknowable. Fail closed: the run cannot claim its artifact is valid.
        real_write = render_mod.write_report

        def _dangling_write(report, out_path, max_bytes=None):
            paths = real_write(report, out_path)
            report["meta"]["parts"] = ["report_part2.json"]   # never written
            with open(out_path, "w", encoding="utf-8") as fh:
                json.dump(report, fh)
            return paths

        with tempfile.TemporaryDirectory() as d, _chdir(d):
            fp, out = self._fixture(d)
            with mock.patch.object(render_mod, "write_report",
                                   side_effect=_dangling_write):
                rc, _stdout, stderr = self._run(["--target", "src", "--out", out, fp])
        self.assertEqual(rc, 4)
        self.assertIn("artifact invalid:", stderr)

    def test_only_the_written_artifact_emits_schema_errors(self):
        # #3535: policy is checked in memory; the published schema is checked
        # once, against the hydrated artifact a consumer actually reads.
        real_write = render_mod.write_report

        def _passthrough(report, out_path, max_bytes=None):
            return real_write(report, out_path)

        with tempfile.TemporaryDirectory() as d, _chdir(d):
            fp = os.path.join(d, "findings-g1-COD.json")
            with open(fp, "w") as fh:
                json.dump({"findings": [_agentic("SE-001")]}, fh)
            out = os.path.join(d, "report.json")
            # Make the built report schema-invalid while preserving the real
            # writer, so the sole artifact pass diagnoses what landed on disk.
            with mock.patch.object(
                    render_mod, "write_report", side_effect=_passthrough), \
                    mock.patch.object(report_mod, "REPORT_SCHEMA_VERSION", "one"):
                rc, _stdout, stderr = self._run(["--target", "src", "--out", out, fp])
            with open(out, encoding="utf-8") as stream:
                written = json.load(stream)
        self.assertEqual(rc, 4, stderr)
        self.assertNotIn("SCHEMA pre-write:", stderr)
        self.assertNotIn("already listed above as pre-write", stderr)
        self.assertEqual(stderr.count("$.schema_version:"), 1, stderr)
        self.assertIn("SCHEMA artifact: report.json: schema: $.schema_version", stderr)
        self.assertIn("artifact invalid: 1 schema errors", stderr)
        self.assertEqual(1, written["meta"]["schema_errors"])

    def test_the_gate_still_owns_codes_1_and_2(self):
        # Artifact validity must not shadow the gate's own verdicts.
        with tempfile.TemporaryDirectory() as d, _chdir(d):
            fp, out = self._fixture(d)
            with open(fp, encoding="utf-8") as fh:
                document = json.load(fh)
            document["findings"].append(_agentic(
                "SE-077", sev="LOW", code="SEC-X0X", domain="SEC",
                title="repo-wide dependency gap", short_title="dependency gap",
                location={},
            ))
            with open(fp, "w", encoding="utf-8") as fh:
                json.dump(document, fh)
            rc, _stdout, stderr = self._run(
                ["--target", "src", "--fail-on", "high", "--gate-unverified",
                 "--out", out, fp])
            failure_log_exists = os.path.isfile(out.replace(
                ".json", "-x0x-failures.json"))
        self.assertEqual(rc, 1)
        self.assertNotIn("artifact invalid", stderr)
        self.assertIn("discarded 1 locus-free", stderr)
        self.assertTrue(failure_log_exists)


# #1639 P15 fix round 1, C1. The shapes a review agent can write that the
# published schema does not permit -- every one of them observed or probed
# against a real `synthesize.main()`. Before the type-repair pass, 15 of these
# turned a completed run into terminal `error` (rc 4): an untrusted writer
# decided whether a paid-for run produced a result. The principle is in
# `synth/validate_schema.py`: the schema pins the CONTROLLER's output, so
# everything an agent writes is normalized to the pinned types first.
#
# The third column is the stderr fragment the run must ANNOUNCE for that
# shape -- `PINS` for the schema-driven repair pass, a boundary's own text for
# the boundaries that do their own normalizing, and `None` only for the shapes
# some other normalizer already handled, which are here as regression guards
# rather than as new coverage. No silent repair: a value we changed or dropped
# is a fact about the reviewer's output.
PINS = "report-schema.json pins"

_SLOPPY_AGENT_SHAPES = [
    ("location.file int", {"location": {"file": 7, "line_start": 3}}, PINS),
    ("location.file dict", {"location": {"file": {"path": "a.py"}}}, PINS),
    ("location.file list", {"location": {"file": ["a.py"]}}, PINS),
    ("location.line_start string", {"location": {"file": "a.py", "line_start": "42"}}, PINS),
    ("location.line_start zero", {"location": {"file": "a.py", "line_start": 0}}, PINS),
    ("location.line_start negative", {"location": {"file": "a.py", "line_start": -1}}, PINS),
    ("location.line_start float", {"location": {"file": "a.py", "line_start": 4.5}}, PINS),
    ("location.function int", {"location": {"file": "a.py", "line_start": 3, "function": 7}}, PINS),
    ("description int", {"description": 7}, PINS),
    ("impact list", {"impact": ["bad"]}, PINS),
    ("remediation dict", {"remediation": {"do": "this"}}, PINS),
    ("references bare string", {"references": "CWE-89"}, PINS),
    ("references int items", {"references": [1, 2]}, PINS),
    ("cvss bare float", {"cvss": 7.5}, PINS),
    ("cvss numeric string", {"cvss": "9.8"}, PINS),
    ("cvss.score string", {"cvss": {"score": "9.8"}}, PINS),
    ("domain off-enum", {"domain": "XYZ"}, PINS),
    ("depth off-enum", {"depth": "profound"}, PINS),
    ("source_role off-enum", {"source_role": "ninja"}, PINS),
    ("provenance.discovered_by int", {"provenance": {"discovered_by": 5}}, PINS),
    ("severity_override string", {"severity_override": "yes"}, PINS),
    ("backup_confirmed string", {"backup_confirmed": "yes"}, "stripped self-asserted"),
    ("tool_evidence.rule_id int", {"tool_evidence": {"rule_id": 5}}, PINS),
    ("code int", {"code": 7}, PINS),
    ("category int", {"category": 7}, PINS),
    # Fix round 2: four more boundaries the round-1 pass never saw.
    ("code with a non-roster domain prefix", {"code": "CWE-798"},
     "names no OCRDb domain"),                                          # F1
    ("domain off-enum with a matching code", {"domain": "XYZ", "code": "XYZ-A1A"},
     "names no OCRDb domain"),                                          # F1
    ("provenance.model with no discovered_by",
     {"provenance": {"model": "gpt-6"}}, "stripped self-asserted"),     # F2, #3368
    ("provenance.discovered_by dict",
     {"provenance": {"model": "m", "discovered_by": {"a": 1}}}, PINS),  # F2
    ("agent-supplied delta outside delta mode",
     {"delta": {"on_diff": "yes", "hunk": "a", "distance": "x"}},
     "stripped self-asserted"),  # F4
    # Fix round 3, R2-1: the two `_OWNED_DOWNSTREAM` entries whose declared
    # normalizer RAISES on the value it is declared to normalize. `panel` is
    # tested for set membership (unhashable -> TypeError) before any derivation,
    # and the `epss` consumer in citations.py assumes objects.
    ("panel dict", {"panel": {"a": 1}}, PINS),
    ("panel list", {"panel": [1]}, PINS),
    ("citations.epss dict", {"citations": {"epss": {"a": 1}}}, PINS),
    ("citations.epss string", {"citations": {"epss": "x"}}, PINS),
    ("citations.epss string items", {"citations": {"epss": ["x"]}}, PINS),
    ("citations.epss list items", {"citations": {"epss": [[1]]}}, PINS),
    # Already handled elsewhere -- regression guards.
    ("location empty", {"location": {}}, None),
    ("citations.owasp int items", {"citations": {"owasp": [1]}}, None),
    ("unknown extra key", {"invented_by_the_agent": {"x": 1}}, None),
]


@pytest.mark.parametrize("label,patch,announces",
                         _SLOPPY_AGENT_SHAPES,
                         ids=[s[0] for s in _SLOPPY_AGENT_SHAPES])
def test_a_sloppy_agent_finding_never_ends_the_run(label, patch, announces, tmp_path):
    finding = {"id": "SE-001", "title": "sqli", "severity": "MEDIUM",
               "confidence": "LIKELY", "panel": "code", "category": "injection",
               "location": {"file": "a.py", "line_start": 1}}
    finding.update(patch)
    fp = tmp_path / "findings-g1-COD.json"
    fp.write_text(json.dumps({"findings": [finding]}), encoding="utf-8")
    out = tmp_path / "report.json"
    buf, err = io.StringIO(), io.StringIO()
    with _chdir(str(tmp_path)), contextlib.redirect_stdout(buf), \
            contextlib.redirect_stderr(err):
        rc = syn.main(["--repo", "--target", "src", "--out", str(out), str(fp)])
    assert rc == 0, "%s ended the run (rc=%s): %s" % (label, rc, err.getvalue())
    assert "artifact invalid" not in err.getvalue(), label
    if announces:
        assert announces in err.getvalue(), \
            "%s was accepted silently; the boundary must say what it changed" % label


@pytest.mark.parametrize(
    "legacy_line,expected_line,action",
    [
        pytest.param("three", None, "dropped", id="string"),
        pytest.param(4.5, None, "dropped", id="non-integral-float"),
        pytest.param(-1, None, "dropped", id="negative"),
        pytest.param("42", 42, "repaired", id="numeric-string-control"),
    ],
)
def test_legacy_location_line_is_repaired_before_schema_write(
        legacy_line, expected_line, action, tmp_path):
    # #2992 M3: legacy `line` must cross the same schema-owned boundary as
    # canonical `line_start`. One bad field is dropped, not the whole finding
    # (or the whole paid-for run); a numeric spelling is retained as an int.
    finding = {
        "id": "SE-001",
        "title": "legacy location survives",
        "severity": "MEDIUM",
        "confidence": "LIKELY",
        "panel": "code",
        "category": "correctness",
        "location": {"file": "a.py", "line": legacy_line},
    }
    fp = tmp_path / "findings-g1-COD.json"
    fp.write_text(json.dumps({"findings": [finding]}), encoding="utf-8")
    out = tmp_path / "report.json"
    stdout, stderr = io.StringIO(), io.StringIO()
    with _chdir(str(tmp_path)), contextlib.redirect_stdout(stdout), \
            contextlib.redirect_stderr(stderr):
        rc = syn.main(["--repo", "--target", "src", "--out", str(out), str(fp)])

    assert rc == 0, stderr.getvalue()
    report = json.loads(out.read_text(encoding="utf-8"))
    kept = only(report["findings"], "kept finding")
    assert kept["title"] == "legacy location survives"
    assert kept["location"]["file"] == "a.py"
    if expected_line is None:
        assert "line_start" not in kept["location"]
        assert "line_end" not in kept["location"]
    else:
        assert kept["location"]["line_start"] == expected_line
        assert kept["location"]["line_end"] == expected_line
    assert "findings: SE-001: %s location.line_start" % action in stderr.getvalue()
    assert "artifact invalid" not in stderr.getvalue()


def test_a_target_pre_committed_coverage_file_cannot_end_the_run(tmp_path):
    # #1639 P15 C1 vector 3: `<run_dir>/coverage-*.json` is globbed straight
    # out of the scanned repository on the agentic path, so a hostile target
    # can pre-commit one. `meta.coverage.cells.missing_floor` publishes its
    # group/domain pair as two strings -- a non-string pair must be dropped
    # here, not carried into the artifact and rejected at the exit.
    adopt_panopticon(str(tmp_path))   # #3273 P1: a run of ours
    run_dir = tmp_path / ".panopticon"
    (run_dir / "coverage-evil.json").write_text(
        json.dumps({"group": 7, "floor": ["SEC"], "effective": ["SEC"]}), encoding="utf-8")
    (run_dir / "coverage-ok.json").write_text(
        json.dumps({"group": "app", "floor": [9, "SEC"], "effective": ["SEC"]}),
        encoding="utf-8")
    fp = tmp_path / "findings-app-COD.json"
    fp.write_text(json.dumps({"findings": []}), encoding="utf-8")
    out = tmp_path / "report.json"
    buf, err = io.StringIO(), io.StringIO()
    with _chdir(str(tmp_path)), contextlib.redirect_stdout(buf), \
            contextlib.redirect_stderr(err):
        rc = syn.main(["--repo", "--target", "src", "--run-dir", str(run_dir),
                       "--out", str(out), str(fp)])
    assert rc in (0, 2), err.getvalue()      # 2 = INCONCLUSIVE, a GATE verdict
    assert "artifact invalid" not in err.getvalue()
    report = json.loads(out.read_text(encoding="utf-8"))
    for pair in report["meta"]["coverage"]["cells"]["missing_floor"]:
        assert all(isinstance(x, str) for x in pair), pair


# Fix round 3, R2-2. Round 1 pinned what `missing_floor` PUBLISHES; the READ
# was still raw, and the real record shape is `{group, floor, excluded,
# effective}` -- `group` is used as a dict key, `floor` is iterated and
# `excluded` becomes a set, so eleven ordinary wrong types ended the run in
# TypeError before the published pair was ever built.
_HOSTILE_COVERAGE_CELLS = [
    ("group dict", {"group": {"a": 1}, "floor": ["SEC"]}),
    ("group list", {"group": [1], "floor": ["SEC"]}),
    ("group int", {"group": 7, "floor": ["SEC"]}),
    ("floor int", {"group": "g1", "floor": 7}),
    ("floor bool", {"group": "g1", "floor": True}),
    ("floor bare string", {"group": "g1", "floor": "SEC"}),
    ("floor nested list", {"group": "g1", "floor": [[1]]}),
    ("floor dict", {"group": "g1", "floor": {"SEC": 1}}),
    ("excluded int", {"group": "g1", "floor": ["SEC"], "excluded": 7}),
    ("excluded float", {"group": "g1", "floor": ["SEC"], "excluded": 1.5}),
    ("excluded nested list", {"group": "g1", "floor": ["SEC"], "excluded": [[1]]}),
]


@pytest.mark.parametrize("label,cell", _HOSTILE_COVERAGE_CELLS,
                         ids=[x[0] for x in _HOSTILE_COVERAGE_CELLS])
def test_no_coverage_cell_a_target_can_write_ends_the_run(tmp_path, label, cell):
    run_dir = tmp_path / "run"
    run_dir.mkdir()
    (run_dir / "coverage-g1.json").write_text(json.dumps(cell), encoding="utf-8")
    fp = run_dir / "findings-g1-SEC.json"
    fp.write_text(json.dumps({"findings": []}), encoding="utf-8")
    out = tmp_path / "report.json"
    buf, err = io.StringIO(), io.StringIO()
    with _chdir(str(tmp_path)), contextlib.redirect_stdout(buf), \
            contextlib.redirect_stderr(err):
        rc = syn.main(["--repo", "--target", "src", "--run-dir", str(run_dir),
                       "--out", str(out), str(fp)])
    assert rc in (0, 2), err.getvalue()      # 2 = INCONCLUSIVE, a GATE verdict
    assert "artifact invalid" not in err.getvalue()
    report = json.loads(out.read_text(encoding="utf-8"))
    for pair in report["meta"]["coverage"]["cells"]["missing_floor"]:
        assert all(isinstance(x, str) for x in pair), pair


def test_the_coverage_reader_reads_the_shape_the_phase_writes(tmp_path):
    from scripts.phases import runio
    root = str(tmp_path)
    runio._write_json(runio._pano(root, "groups.json"), {
        "groups": [{"name": "g1", "files": ["app.py"]}]})
    runio._write_json(runio._pano(root, "scout-g1.json"), {"domains": ["OPS"]})
    matrix = {"g1": {"floor": {"COD", "TST"}, "exclude": {"TST"}}}
    with mock.patch.object(runio, "load_committed_groups", return_value=(matrix, [])):
        result = coverage_phase.coverage_execute(root, {"run_id": "round-trip"})
    assert result.kind == "advanced"
    directory = runio._pano(root)
    records = coverage_io.load_coverage_files(directory)
    assert len(records) == 1
    cell = records[0]
    assert cell["group"] == "g1"
    assert cell["floor"] == ["COD", "SEC", "TST"]
    assert cell["excluded"] == ["TST"]
    assert cell["sec_floor_applied"] == ["SEC"]
    assert cell["effective"] == ["COD", "OPS", "SEC"]
    assert cell["run_id"] == "round-trip"
    assert coverage_io.audit_floor_cells(records, {}) == {
        "missing_floor": [["g1", "COD"], ["g1", "SEC"]]}
    findings = []
    for domain in ("COD", "SEC"):
        path = tmp_path / ("findings-g1-%s.json" % domain)
        path.write_text('{"findings": []}')
        findings.append(str(path))
    assert coverage_io.audit_floor_cells(records, coverage_io.present_cells(findings)) == {
        "missing_floor": []}
    assert coverage_io.audit_floor_cells(records, {"other": {"COD"}}) == {
        "missing_floor": [["g1", "COD"], ["g1", "SEC"]]}
    (Path(directory) / "coverage-malformed.json").write_text('{broken')
    assert coverage_io.load_coverage_files(directory) == records


def test_a_cross_domain_finding_with_a_mistyped_code_cannot_end_the_run(tmp_path):
    # #1639 P15 C1 vector 2: integrity.cross_domain_findings copies `code` and
    # `domain` verbatim off the agent payload into a section the schema types.
    fp = tmp_path / "findings-g1-SEC.json"
    fp.write_text(json.dumps({"findings": [
        {"id": "TS-001", "title": "t", "severity": "LOW", "confidence": "POSSIBLE",
         "panel": "test", "category": "coverage", "domain": "TST", "code": 7,
         "location": {"file": "a.py", "line_start": 1}}]}), encoding="utf-8")
    out = tmp_path / "report.json"
    buf, err = io.StringIO(), io.StringIO()
    with _chdir(str(tmp_path)), contextlib.redirect_stdout(buf), \
            contextlib.redirect_stderr(err):
        rc = syn.main(["--repo", "--target", "src", "--out", str(out), str(fp)])
    assert rc == 0, err.getvalue()
    assert "artifact invalid" not in err.getvalue()
    for row in json.loads(out.read_text(encoding="utf-8"))["meta"]["integrity"]["cross_domain_findings"]:
        assert isinstance(row["finding_domain"], str), row
        assert row["code"] is None or isinstance(row["code"], str), row


def test_a_code_with_no_ocrdb_domain_files_under_the_ZZZ_sentinel(tmp_path):
    # #1639 P15 fix round 2, F1. `repair_finding` derives its rules from
    # report-schema.json, but the completion path enforces TWO schemas, and the
    # X0X sibling pins `candidates[].domain` to the 11-domain roster. Its value
    # came straight off the agent's `code` prefix with no roster check, so
    # `"code": "CWE-798"` -- the CWE id in the OCRDb code field, the single most
    # plausible slip there is -- emitted `domain: "CWE"` and ended the run.
    # Silently: `code` is a perfectly good string, so the repair pass had
    # nothing to say about it.
    fp = tmp_path / "findings-g1-COD.json"
    fp.write_text(json.dumps({"findings": [
        {"id": "SE-001", "title": "hardcoded key", "severity": "HIGH",
         "confidence": "LIKELY", "panel": "code", "category": "secrets",
         "code": "CWE-798", "location": {"file": "a.py", "line_start": 1}}]}),
        encoding="utf-8")
    out = tmp_path / "report.json"
    buf, err = io.StringIO(), io.StringIO()
    with _chdir(str(tmp_path)), contextlib.redirect_stdout(buf), \
            contextlib.redirect_stderr(err):
        rc = syn.main(["--repo", "--target", "src", "--out", str(out), str(fp)])
    assert rc == 0, err.getvalue()
    assert "artifact invalid" not in err.getvalue()
    assert "names no OCRDb domain" in err.getvalue(), err.getvalue()
    x0x = json.loads((tmp_path / "report-x0x.json").read_text(encoding="utf-8"))
    assert [c["domain"] for c in x0x["candidates"]] == ["ZZZ"], x0x
    report = json.loads(out.read_text(encoding="utf-8"))
    assert report["findings"][0]["code"] == "ZZZ-X0X"


def test_an_advisor_verdict_with_mistyped_prose_cannot_end_the_run(tmp_path):
    # #1639 P15 fix round 2, F3: the verify round writes THREE type-pinned
    # fields onto an already-normalized finding from a SECOND agent-authored
    # source -- the advisor's verdict JSON -- after the findings boundary. One
    # advisor typing a list where a string belongs produced four schema errors
    # and a terminal `error`.
    run_dir = tmp_path / "run"
    vdir = tmp_path / "verdicts"
    run_dir.mkdir()
    vdir.mkdir()
    fp = run_dir / "findings-g1-SEC.json"
    fp.write_text(json.dumps({"findings": [_agentic("SE-001")]}), encoding="utf-8")
    out = tmp_path / "report.json"
    buf, err = io.StringIO(), io.StringIO()
    with _chdir(str(tmp_path)), contextlib.redirect_stdout(buf), \
            contextlib.redirect_stderr(err):
        syn.main(["--repo", "--target", "src", "--run-dir", str(run_dir),
                  "--emit-verify-queue", str(fp)])
        queue = json.loads((run_dir / "verify-queue.json").read_text(encoding="utf-8"))
        fid = queue["entries"][0]["finding"]["id"]
        (vdir / "verdicts-g1-SEC.json").write_text(json.dumps(
            {"verdicts": [{"finding_id": fid, "verdict": "CONFIRMED",
                           "reasoning": [1, 2], "model": 7}],
             "_panopticon": {"run_id": queue["run_id"], "role": "domain_advisor",
                             "domain": "SEC", "group": "g1", "stage": "primary"}}),
            encoding="utf-8")
        record_verify_scope(str(run_dir), "g1", "SEC", [fid])   # #3702: what it was handed
        rc = syn.main(["--repo", "--target", "src", "--run-dir", str(run_dir),
                       "--verdicts-dir", str(vdir), "--out", str(out), str(fp)])
    assert rc == 0, err.getvalue()
    assert "artifact invalid" not in err.getvalue()
    report = json.loads(out.read_text(encoding="utf-8"))
    # The verdict still BOUND -- the repair must not cost the run its verification.
    assert report["meta"]["coverage"]["verdicts"]["matched"] == 1, report["meta"]["coverage"]["verdicts"]
    finding = report["findings"][0]
    assert finding["evidence"]["status"] == "advisor_confirmed", finding["evidence"]
    assert isinstance(finding["evidence"]["reasoning"], str), finding["evidence"]
    assert isinstance(finding["provenance"]["confirmed_by_model"], str)


def test_a_mistyped_groups_json_cannot_end_the_run(tmp_path):
    # #1639 P15 fix round 2, F6: `.panopticon/groups.json` sits in the same
    # target-writable directory as `coverage-*.json`, and `load_groups_json` is
    # tolerant BY DESIGN ("never abort a run"). `groups[].files` is pinned as an
    # array, so a bare string aborted the run two hundred lines later -- the
    # loader's promise broken by a validator it never heard of.
    groups = tmp_path / "groups.json"
    groups.write_text(json.dumps({"groups": [
        {"name": "g1", "files": "a.py"},
        {"name": 7, "files": ["b.py"]},
        {"name": "g3", "files": ["c.py", 9]}]}), encoding="utf-8")
    fp = tmp_path / "findings-g1-COD.json"
    fp.write_text(json.dumps({"findings": []}), encoding="utf-8")
    out = tmp_path / "report.json"
    buf, err = io.StringIO(), io.StringIO()
    with _chdir(str(tmp_path)), contextlib.redirect_stdout(buf), \
            contextlib.redirect_stderr(err):
        rc = syn.main(["--repo", "--target", "src", "--groups", str(groups),
                       "--out", str(out), str(fp)])
    assert rc == 0, err.getvalue()
    assert "artifact invalid" not in err.getvalue()
    report = json.loads(out.read_text(encoding="utf-8"))
    for group in report["groups"]:
        assert isinstance(group["name"], str), group
        assert isinstance(group["files"], list), group
        assert all(isinstance(f, str) for f in group["files"]), group


# The rest of what a target can write into `.panopticon/groups.json`: `files`
# omitted (`grading` subscripts it), `parent` and `groups` mistyped (both are
# subscripted or regexed), `mode` read as a dict KEY (unhashable -> TypeError),
# and `security_mode` copied into an enum-pinned `meta` field.
_HOSTILE_GROUPS_JSON = [
    ("files omitted", {"groups": [{"name": "g1"}]}),
    ("groups not a list", {"groups": "g1"}),
    ("a group that is not an object", {"groups": [7, {"name": "g1", "files": []}]}),
    ("parent mistyped", {"groups": [{"name": "g1", "files": ["a.py"], "parent": 7}]}),
    ("mode mistyped", {"groups": [], "mode": ["repo"]}),
    ("security_mode mistyped", {"groups": [], "security_mode": 7}),
    ("security_mode off-enum", {"groups": [], "security_mode": "wide-open"}),
]


@pytest.mark.parametrize("label,groups_json", _HOSTILE_GROUPS_JSON,
                         ids=[x[0] for x in _HOSTILE_GROUPS_JSON])
def test_no_groups_json_a_target_can_write_ends_the_run(tmp_path, label, groups_json):
    groups = tmp_path / "groups.json"
    groups.write_text(json.dumps(groups_json), encoding="utf-8")
    fp = tmp_path / "findings-g1-COD.json"
    fp.write_text(json.dumps({"findings": []}), encoding="utf-8")
    out = tmp_path / "report.json"
    buf, err = io.StringIO(), io.StringIO()
    with _chdir(str(tmp_path)), contextlib.redirect_stdout(buf), \
            contextlib.redirect_stderr(err):
        rc = syn.main(["--repo", "--target", "src", "--groups", str(groups),
                       "--out", str(out), str(fp)])
    assert rc == 0, err.getvalue()
    assert "artifact invalid" not in err.getvalue()
    # #3273 cut 16 (ruling K): rejected whole, announced as an unreadable file is.
    assert "could not read %s (" % groups in err.getvalue(), err.getvalue()
    report = json.loads(out.read_text(encoding="utf-8"))
    assert report["meta"]["security_mode"] in ("standard", "redteam")


# The rest of the run folder, swept field by field against both schemas
# (#1639 P15 fix round 2, the implementer's own trace). Everything under
# `.panopticon` is readable and pre-committable by the reviewed repository, so
# every artifact synthesize reads gets one deliberately wrong-typed value here.
# The two that were NOT tolerant: a verify-queue entry whose `finding` is not
# an object (AttributeError in `group_runner.pending_verdicts`, whose docstring
# already promised to skip malformed entries) and a tools-manifest whose
# `selected` names are not strings (TypeError joining them in
# `render.render_summary`, on a report that had already validated).
_HOSTILE_RUN_ARTIFACTS = [
    ("host-capabilities.json", {"host": 7, "capabilities": [], "cli_flags": 3}),
    ("panel-tools-context.json", {"with": "many", "without": None}),
    ("usage.json", {"total": "lots", "by_phase": 7}),
    ("unenforced-ack.json", {"acknowledged": 7, "hashes": "x"}),
    ("panel-test-inventory.json", {"g1": 7}),
    ("scout-g1.json", {"tools": [7, "semgrep"], "domains": 7}),
    ("dispatch-plan-driver.json", {"cells": 7}),
    ("verify-queue.json", {"entries": [{"queue_id": 7, "finding": 9}], "run_id": 7}),
    # The REAL record shape (R2-2): `{group, floor, excluded, effective}` is
    # what `phases.coverage` writes and `coverage_io` reads. The row that
    # named `cells`/`missing_floor` exercised nothing.
    ("coverage-g1.json", {"group": {"a": 1}, "floor": 7, "excluded": [[1]],
                          "effective": ["SEC"]}),
    ("tools-manifest.json", {"schema_version": 1, "selected": [7], "missing": 8}),
]


@pytest.mark.parametrize("name,body", _HOSTILE_RUN_ARTIFACTS,
                         ids=[x[0] for x in _HOSTILE_RUN_ARTIFACTS])
def test_no_run_artifact_a_target_can_write_ends_the_run(tmp_path, name, body):
    run_dir = tmp_path / "run"
    run_dir.mkdir()
    (run_dir / name).write_text(json.dumps(body), encoding="utf-8")
    fp = run_dir / "findings-g1-SEC.json"
    fp.write_text(json.dumps({"findings": [_agentic("SE-001")]}), encoding="utf-8")
    out = tmp_path / "report.json"
    buf, err = io.StringIO(), io.StringIO()
    with _chdir(str(tmp_path)), contextlib.redirect_stdout(buf), \
            contextlib.redirect_stderr(err):
        rc = syn.main(["--repo", "--target", "src", "--run-dir", str(run_dir),
                       "--out", str(out), str(fp)])
    assert rc != 4, err.getvalue()
    assert "artifact invalid" not in err.getvalue()
    # No JSON-path (type) error from either schema. `meta.schema_errors` also
    # counts the advisory domain checks, which this fixture deliberately trips.
    assert "schema: $." not in err.getvalue()
    json.loads(out.read_text(encoding="utf-8"))


class TestAWriterFailureIsNamedForWhatFailed(unittest.TestCase):
    """#3472: every writer site answers exit 4, but text that could not be encoded is not a refused PATH.
    `UnicodeError` is a `ValueError`, which the sites also catch for a raw confinement refusal."""

    _fixture = TestTheCompletionPathValidatesWhatItWrote._fixture
    _run = TestTheCompletionPathValidatesWhatItWrote._run
    ENCODE = UnicodeEncodeError("utf-8", "\ud800", 0, 1, "surrogates not allowed")
    ESCAPE = ValueError("artifact path escapes .panopticon via a symlinked component: 'x'")

    def site(self, which, error):
        """(status, stderr) of a run whose writer at `which` raises `error`."""
        import scripts.safe_write as safe_write
        real_publish = safe_write.publish_texts

        def publish(targets):
            targets = list(targets)                     # the report's writer hands a generator
            if targets[0][0].endswith("-x0x.json"):
                raise error
            return real_publish(targets)

        planted = {"report": mock.patch.object(render_mod, "write_report", side_effect=error),
                   "x0x": mock.patch.object(safe_write, "publish_texts", side_effect=publish),
                   "page": mock.patch.object(html_report_mod, "write_html", side_effect=error),
                   "compare": mock.patch.object(html_report_mod, "write_html", side_effect=error)}[which]
        with tempfile.TemporaryDirectory() as d, _chdir(d):
            fp, out = self._fixture(d)
            if which == "compare":
                self.assertEqual(0, self._run(["--target", "src", "--out", out, fp])[0])
                argv = ["--compare", out, out, "--html-out", os.path.join(d, "compare.html")]
            else:
                argv = ["--target", "src", "--out", out, "--html-out", os.path.join(d, "report.html"), fp]
            with planted:
                rc, _stdout, stderr = self._run(argv) if which != "compare" else self._compare(argv)
        return rc, stderr

    def _compare(self, argv):
        err = io.StringIO()
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err):
            rc = syn.main(argv)
        return rc, "", err.getvalue()

    def test_text_that_cannot_be_encoded_is_named_at_every_site(self):
        for which in ("report", "x0x", "page", "compare"):
            with self.subTest(site=which):
                rc, stderr = self.site(which, self.ENCODE)
                self.assertEqual(4, rc, stderr)
                self.assertIn("synthesize: artifact not written: its text cannot be encoded:", stderr)
                self.assertNotIn("artifact path refused", stderr)
                self.assertNotIn("Traceback", stderr)

    def test_a_raw_confinement_refusal_is_still_the_path_refusal(self):
        # The two sites whose writers (`publish_texts`, `remove_artifact`) let confinement's ValueError out raw.
        for which in ("report", "x0x"):
            with self.subTest(site=which):
                rc, stderr = self.site(which, self.ESCAPE)
                self.assertEqual(4, rc, stderr)
                self.assertIn("synthesize: artifact path refused: artifact path escapes .panopticon", stderr)
                self.assertNotIn("cannot be encoded", stderr)


class TestACorruptToolsManifestCannotCertify(unittest.TestCase):
    """#1644: corruption was treated as absence, and absence chose the
    permissive path.

    `ToolAxis.load` turned an unreadable / invalid-JSON / non-object
    `tools-manifest.json` into `manifest=None` without recording anything, and
    `reconcile` then took the NO-manifest branch: `tools_absent` =
    scout_requested - produced. A scanner the runner SELECTED but the scout
    never requested therefore vanished from `tools_absent`, and the
    certification input looked complete.

    End to end on real artifacts, like #1512's neighbour above: the defect is in
    what a read does with a file on disk, and a hand-built `build_report` input
    closes that gap by construction.
    """

    def _run(self, d, manifest_bytes=None, scout_tools=("semgrep",)):
        run_dir = os.path.join(d, "run")
        tools_dir = os.path.join(run_dir, "tools")
        os.makedirs(tools_dir)
        # A scout that asked for semgrep, and no tool output at all: on the
        # no-manifest path that is one lost tool and an INCONCLUSIVE gate.
        with open(os.path.join(run_dir, "scout-g1.json"), "w") as fh:
            json.dump({"group": "g1", "tools": list(scout_tools), "domains": []}, fh)
        if manifest_bytes is not None:
            with open(os.path.join(run_dir, "tools-manifest.json"), "wb") as fh:
                fh.write(manifest_bytes)
        fp = os.path.join(run_dir, "findings-g1-COD.json")
        with open(fp, "w") as fh:
            json.dump({"findings": []}, fh)
        out = os.path.join(d, "r.json")
        with contextlib.redirect_stdout(io.StringIO()), \
                contextlib.redirect_stderr(io.StringIO()) as err:
            rc = syn.main(["--repo", "--target", "src", "--run-dir", run_dir,
                           "--tools-dir", tools_dir, "--fail-on", "critical",
                           "--out", out, fp])
        with open(out, encoding="utf-8") as fh:
            return rc, json.load(fh), err.getvalue()

    def test_an_unparseable_manifest_is_an_integrity_failure_not_a_fallback(self):
        with tempfile.TemporaryDirectory() as d:
            rc, report, err = self._run(d, b"not json")
        reason = report["meta"]["integrity"]["tools_manifest_invalid"]
        self.assertTrue(reason, "the corrupt manifest was not recorded anywhere")
        self.assertIn("tools-manifest", reason)
        self.assertFalse(report["summary"]["coverage_certified"])
        self.assertIn("tools manifest unreadable", report["summary"]["coverage_note"])
        # The permissive fallback is what #1644 is about: with no readable
        # manifest the required set is unknown, so `tools_absent` is not
        # invented from the scout's advisory list.
        self.assertEqual(report["meta"]["coverage"]["divergence"]["tools"], {})
        # Fix round 1 F1: it is an INTEGRITY failure, and every integrity
        # failure forces INCONCLUSIVE (`invalid_verify_queue`,
        # `content_snapshot_unreadable`, ...). Anything softer is a lever: the
        # same inputs gated INCONCLUSIVE before the manifest was corrupted, so
        # a PASS here would mean one byte of a target-writable file buys a
        # clean CI gate.
        self.assertEqual(report["summary"]["gate"], "INCONCLUSIVE")
        self.assertEqual(rc, 2)
        self.assertIn("tools-manifest", err)

    def test_a_scanner_the_scout_never_asked_for_no_longer_vanishes(self):
        """The exact mechanism, with nothing else able to fail the run.

        The runner selected a scanner and wrote no output; the scout never
        requested it. With the manifest readable that is one lost tool. Corrupt
        the manifest and the scout-derived fallback computes
        `[] - produced == []` -- no gap, certification complete, and the only
        record that a scanner was ever selected is the file that cannot be read.
        """
        with tempfile.TemporaryDirectory() as d:
            _rc, report, _err = self._run(d, b"not json", scout_tools=())
        self.assertFalse(report["summary"]["coverage_certified"])
        self.assertTrue(report["meta"]["integrity"]["tools_manifest_invalid"])

    def test_a_non_object_manifest_is_the_same_failure(self):
        with tempfile.TemporaryDirectory() as d:
            _rc, report, _err = self._run(d, b'["semgrep"]')
        self.assertIn("not a JSON object",
                      report["meta"]["integrity"]["tools_manifest_invalid"])
        self.assertFalse(report["summary"]["coverage_certified"])

    def test_an_ABSENT_manifest_keeps_the_scout_derived_gate(self):
        # A pre-#1031 run, or `--no-tools`: nothing was corrupted, so the 4.x
        # scout-derived path stands exactly as it did.
        with tempfile.TemporaryDirectory() as d:
            rc, report, _err = self._run(d, None)
        self.assertIsNone(report["meta"]["integrity"]["tools_manifest_invalid"])
        self.assertEqual(report["meta"]["coverage"]["divergence"]["tools"],
                         {"semgrep": "requested_absent"})
        self.assertFalse(report["summary"]["coverage_certified"])
        self.assertEqual(report["summary"]["gate"], "INCONCLUSIVE")
        self.assertEqual(rc, 2)


class TestDiscoveryDisclosuresReachTheReport(unittest.TestCase):
    """#2271: discovery's degradation disclosures, end to end through main().

    `discovery.py` writes `method` / `files_seen` / `files_truncated` /
    `git_failure` into the `discovery` block of `groups.json` and prints the
    last two on its OWN stderr. On the driver path `phases/discovery` runs the
    child through `child._run_child` (both streams into bounded buffers) and
    reads that stderr only when `groups.json` is MISSING, and no synth module,
    renderer or schema read the block -- so on a successful `driver run` a git
    listing failure (a raw walk that does not honour the target's `.gitignore`,
    "this run's surface may be far larger than the target's own") and a
    truncated surface were captured and dropped.

    End to end rather than through a hand-built `build_report` input: the
    defect was a value that existed on disk and reached no seam, so only a run
    that really reads the file can prove the thread.
    """

    DISCOVERY = {"method": "walk", "files_seen": 3, "files_truncated": 2,
                 "git_failure": "exit 128: fatal: <ROOT>/.git: not a directory"}

    def _run(self, d, discovery):
        adopt_panopticon(d)   # #3273 P1: a run of ours (synthesize makes first contact)
        run_dir = os.path.join(d, ".panopticon", "runs", "tag")
        os.makedirs(run_dir)
        groups = {"groups": [{"name": "g1", "files": ["a.py"]}]}
        if discovery is not None:
            groups["discovery"] = discovery
        with open(os.path.join(run_dir, "groups.json"), "w", encoding="utf-8") as fh:
            json.dump(groups, fh)
        with open(os.path.join(run_dir, "tools-manifest.json"), "w",
                  encoding="utf-8") as fh:
            json.dump({"schema_version": 1, "run_id": "rid-1", "selected": [],
                       "produced": [], "missing": [], "excluded_scope": []}, fh)
        fp = os.path.join(run_dir, "findings-g1-COD.json")
        with open(fp, "w", encoding="utf-8") as fh:
            json.dump({"findings": []}, fh)
        out = os.path.join(d, "r.json")
        with contextlib.redirect_stdout(io.StringIO()), \
                contextlib.redirect_stderr(io.StringIO()):
            rc = syn.main(["--repo", "--target", "src",
                           "--groups", os.path.join(run_dir, "groups.json"),
                           "--run-id", "rid-1", "--fail-on", "critical",
                           "--out", out, fp])
        with open(out, encoding="utf-8") as fh:
            report = json.load(fh)
        return rc, report, render_mod.render_summary(report)

    def test_a_degraded_discovery_is_published_and_rendered(self):
        with tempfile.TemporaryDirectory() as d, _chdir(d):
            rc, report, md = self._run(d, self.DISCOVERY)
        integ = report["meta"]["integrity"]
        self.assertEqual(integ["discovery_git_failure"],
                         "exit 128: fatal: <ROOT>/.git: not a directory")
        self.assertEqual(integ["discovery_files_truncated"], 2)
        # Non-gating, and the same precedence the existing truncation
        # disclosure already had: the reviewed surface is a SUPERSET (git
        # failure) or a PREFIX (truncation) of the intended one, and the
        # artifacts on disk are what they claim to be.
        self.assertEqual(rc, 0)
        self.assertEqual(report["summary"]["gate"], "PASS")
        self.assertNotIn("NOT CERTIFIED", md)
        self.assertIn("**Note:** DISCOVERY FELL BACK TO A RAW WALK — exit 128: "
                      "fatal: <ROOT>/.git: not a directory", md)
        self.assertIn("**Note:** DISCOVERY TRUNCATED — 2 files beyond the cap "
                      "were not reviewed", md)

    def test_no_discovery_block_publishes_null_and_renders_nothing(self):
        # A pre-#1576 run folder, and a direct `synthesize.py` call over
        # hand-collected findings: not measured, never a zero nobody measured.
        with tempfile.TemporaryDirectory() as d, _chdir(d):
            rc, report, md = self._run(d, None)
        integ = report["meta"]["integrity"]
        self.assertIsNone(integ["discovery_git_failure"])
        self.assertIsNone(integ["discovery_files_truncated"])
        self.assertEqual(rc, 0)
        self.assertNotIn("DISCOVERY", md)

    def test_a_clean_git_discovery_renders_neither_line(self):
        # The COMMON case: `_discovery_block` publishes `files_truncated: 0` on
        # every scan and `git_failure: null` on every git-listed one, so a
        # healthy run must add no line at all -- and the measured zero still
        # reaches the artifact, where it reads apart from the null above.
        with tempfile.TemporaryDirectory() as d, _chdir(d):
            _rc, report, md = self._run(d, {"method": "git", "files_seen": 3,
                                            "files_truncated": 0,
                                            "git_failure": None})
        self.assertIsNone(report["meta"]["integrity"]["discovery_git_failure"])
        self.assertEqual(report["meta"]["integrity"]["discovery_files_truncated"], 0)
        self.assertNotIn("DISCOVERY", md)


class TestSecCarveOutDisclosureReachesTheReport(unittest.TestCase):
    """#1757 (AGT-1355709320), owner ruling 2026-09-25: a target-authored
    `exclude_paths:` may not remove code-shaped files from the SEC domain, and
    *such an exclusion is disclosed in the report's coverage section instead of
    silently applied*. The disclosure is the half of the
    ruling that only the report can keep, so it is proved end to end through
    `main()` -- discovery writes the block into `groups.json`, this is the thread
    that carries it to `meta.coverage` and to the rendered summary.
    """

    CARVE = {"globs": ["vendor/**"], "files": ["vendor/requirements.txt"],
             "count": 1}

    def _run(self, d, carve):
        adopt_panopticon(d)   # #3273 P1: a run of ours (synthesize makes first contact)
        run_dir = os.path.join(d, ".panopticon", "runs", "tag")
        os.makedirs(run_dir)
        groups = {"groups": [{"name": "g1", "files": ["a.py"]}]}
        if carve is not None:
            groups["exclude_paths"] = carve.get("globs") or []
            groups["exclude_paths_sec_carve_out"] = carve
        with open(os.path.join(run_dir, "groups.json"), "w", encoding="utf-8") as fh:
            json.dump(groups, fh)
        with open(os.path.join(run_dir, "tools-manifest.json"), "w",
                  encoding="utf-8") as fh:
            json.dump({"schema_version": 1, "run_id": "rid-1", "selected": [],
                       "produced": [], "missing": [], "excluded_scope": []}, fh)
        fp = os.path.join(run_dir, "findings-g1-COD.json")
        with open(fp, "w", encoding="utf-8") as fh:
            json.dump({"findings": []}, fh)
        out = os.path.join(d, "r.json")
        with contextlib.redirect_stdout(io.StringIO()), \
                contextlib.redirect_stderr(io.StringIO()):
            rc = syn.main(["--repo", "--target", "src",
                           "--groups", os.path.join(run_dir, "groups.json"),
                           "--run-id", "rid-1", "--fail-on", "critical",
                           "--out", out, fp])
        with open(out, encoding="utf-8") as fh:
            report = json.load(fh)
        return rc, report, render_mod.render_summary(report)

    def test_the_block_reaches_meta_coverage_and_the_summary(self):
        with tempfile.TemporaryDirectory() as d, _chdir(d):
            rc, report, md = self._run(d, self.CARVE)
        self.assertEqual(rc, 0)
        self.assertEqual(report["meta"]["coverage"]["exclude_paths_sec_carve_out"],
                         self.CARVE)
        self.assertIn("1 file(s) kept for SEC review only", md)

    def test_no_pruning_policy_publishes_no_key_and_renders_nothing(self):
        # Zero behaviour change is zero OUTPUT change, the rule `exclude_paths`
        # itself follows in `groups.json`: a run with nothing committed carries
        # no key at all rather than a zero nobody measured.
        with tempfile.TemporaryDirectory() as d, _chdir(d):
            _rc, report, md = self._run(d, None)
        self.assertNotIn("exclude_paths_sec_carve_out", report["meta"]["coverage"])
        self.assertNotIn("kept for SEC review only", md)

    def test_a_target_authored_block_is_repaired_at_the_read(self):
        # `groups.json` is read out of the target's own `.panopticon/`, and both
        # lists here are target-authored, so the block is repaired on the way in
        # exactly as `tools_excluded` is -- never published as it was written.
        with tempfile.TemporaryDirectory() as d, _chdir(d):
            _rc, report, _md = self._run(d, {"globs": ["vendor/**", 7],
                                             "files": ["ok.yaml", None],
                                             "count": "lots"})
        self.assertEqual(report["meta"]["coverage"]["exclude_paths_sec_carve_out"],
                         {"globs": ["vendor/**"], "files": ["ok.yaml"], "count": 0})

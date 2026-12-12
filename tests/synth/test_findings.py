"""Tests for scripts.synth.findings: loading, normalizing, deduping and
reinforcing findings, the doc-tree severity policy, FindingSet.load.
"""
import contextlib
import io
import os
import json
import tempfile
import unittest
from unittest import mock
import scripts.phases.runio as runio

import scripts.findings_contract as findings_contract
import scripts.ocrdb as ocrdb
import scripts.synthesize as syn
import scripts.synth.codes as codes_mod
import scripts.synth.corroborate as corroborate_mod
import scripts.synth.findings as findings_mod
import scripts.synth.integrity as integrity_mod
import scripts.synth.report as report_mod
import scripts.evidence as evidence_mod
import scripts.tools.base as tool_base

from tests.synth.helpers import DEFAULT_TIMESTAMP, _chdir, _make_finding, _cli_args
from tests._test_helpers import first, only, shipped_catalog_with_ranges_stripped


class TestFindingIdShape(unittest.TestCase):
    r"""REM-11.3 (#1535): the id pattern is anchored with \A/\Z, not ^/$.

    `$` matches before a trailing newline, so `"COD-001\n"` -- an agent-
    supplied id read at the report boundary (report.py validate) -- passed
    the old pattern and became an id nothing else could look up.
    """

    def test_a_trailing_newline_is_rejected(self):
        self.assertIsNone(findings_mod.ID_RE.match("COD-001\n"))
        self.assertIsNotNone(findings_mod.ID_RE.match("COD-001"))



class TestNormalize(unittest.TestCase):
    def test_verdict_maps_to_confidence(self):
        f = findings_mod.normalize_finding({"severity": "high", "verdict": "CONFIRMED", "panel": "security"})
        self.assertEqual(f["severity"], "HIGH")
        self.assertEqual(f["confidence"], "CERTAIN")

    def test_plausible_maps_to_likely(self):
        f = findings_mod.normalize_finding({"verdict": "PLAUSIBLE"})
        self.assertEqual(f["confidence"], "LIKELY")

    def test_unlabeled_defaults_possible(self):
        f = findings_mod.normalize_finding({"severity": "MEDIUM"})
        self.assertEqual(f["confidence"], "POSSIBLE")

    def test_invalid_severity_becomes_critical(self):
        # #2990: it read as INFO, which no gate owes a verdict.
        f = findings_mod.normalize_finding({"severity": "sorta-bad"})
        self.assertEqual(f["severity"], "CRITICAL")
        self.assertEqual(f[findings_mod.SEVERITY_AS_WRITTEN], "sorta-bad")

    def test_normalize_accepts_new_panels(self):
        for panel in ["architecture", "database", "redteam"]:
            f = findings_mod.normalize_finding({"panel": panel, "title": "x", "description": "y"})
            self.assertEqual(f["panel"], panel)

    def test_normalize_defaults_unknown_panel_to_code(self):
        f = findings_mod.normalize_finding({"panel": "unknown", "title": "x"})
        self.assertEqual(f["panel"], "code")

    def test_normalize_omits_empty_lens(self):
        f = findings_mod.normalize_finding({"title": "x"})
        self.assertNotIn("lens", f)

    def test_normalize_preserves_nonempty_lens(self):
        f = findings_mod.normalize_finding({"title": "x", "lens": "injection"})
        self.assertEqual(f["lens"], "injection")

    def test_normalize_bridges_line_to_line_start(self):
        # #5.0-04: agents emit location {file, line}; the pipeline keys line_start.
        f = findings_mod.normalize_finding({"title": "x", "location": {"file": "a.py", "line": 7}})
        self.assertEqual(f["location"]["line_start"], 7)
        self.assertNotIn("line", f["location"])

    def test_normalize_does_not_override_explicit_line_start(self):
        f = findings_mod.normalize_finding(
            {"title": "x", "location": {"file": "a.py", "line": 7, "line_start": 3}}
        )
        self.assertEqual(f["location"]["line_start"], 3)

    def test_location_coerced(self):
        f = findings_mod.normalize_finding({"location": {"file": "a.py", "line_start": 10}})
        self.assertEqual(f["location"]["line_end"], 10)

class TestUnknownSeverityFailsClosed(unittest.TestCase):
    """#2990: a severity normalize_finding does not know is read as CRITICAL,
    the one reading that fails closed at every --fail-on, and the value as
    written stays on the finding, inert and bounded."""

    def _norm(self, value):
        return findings_mod.normalize_finding({"severity": value, "title": "t"})

    def test_unknown_spellings_read_as_critical(self):
        for value in ("SEVERE", "", "  ", " HIGH ", "HIGH\n", "crit", 3,
                      {"level": "HIGH"}, ["HIGH"]):
            with self.subTest(value=repr(value)):
                f = self._norm(value)
                self.assertEqual(f["severity"], "CRITICAL")
                self.assertIn(findings_mod.SEVERITY_AS_WRITTEN, f)

    def test_the_five_known_values_in_any_case_are_unchanged(self):
        for sev in findings_mod.SEV_ORDER:
            for value in (sev, sev.lower(), sev.title()):
                with self.subTest(value=value):
                    f = self._norm(value)
                    self.assertEqual(f["severity"], sev)
                    self.assertNotIn(findings_mod.SEVERITY_AS_WRITTEN, f)

    def test_an_absent_severity_reads_as_critical(self):
        # #3210: it read as INFO, which no gate owes a verdict. None marks
        # "none written", distinct from any spelling.
        for raw in ({"title": "t"}, {"title": "t", "severity": None}):
            with self.subTest(raw=raw):
                f = findings_mod.normalize_finding(raw)
                self.assertEqual(f["severity"], "CRITICAL")
                self.assertIn(findings_mod.SEVERITY_AS_WRITTEN, f)
                self.assertIsNone(f[findings_mod.SEVERITY_AS_WRITTEN])

    def test_a_spelled_none_is_a_spelling(self):
        f = self._norm("None")
        self.assertEqual((f["severity"], f[findings_mod.SEVERITY_AS_WRITTEN]),
                         ("CRITICAL", "None"))

    def test_the_tool_builder_still_requires_a_severity(self):
        # #3210 MUST 3: only a reviewer can omit it. make_finding takes it as a
        # required keyword, so no adapter reaches the absent reading.
        import inspect
        param = inspect.signature(tool_base.make_finding).parameters["severity"]
        self.assertIs(param.default, inspect.Parameter.empty)
        self.assertEqual(param.kind, inspect.Parameter.KEYWORD_ONLY)

    def test_the_value_as_written_is_inert_and_bounded(self):
        esc = chr(27)
        f = self._norm(esc + "[31mSEVERE" + "x" * 500)
        kept = f[findings_mod.SEVERITY_AS_WRITTEN]
        self.assertNotIn(esc, kept)
        self.assertTrue(kept.endswith(tool_base.INERT_CUT))
        self.assertLessEqual(len(kept), findings_mod.SEVERITY_AS_WRITTEN_MAX
                             + len(tool_base.INERT_CUT))
        self.assertEqual(kept, tool_base.inert_text(
            esc + "[31mSEVERE" + "x" * 500, limit=findings_mod.SEVERITY_AS_WRITTEN_MAX))

    def test_a_forged_field_on_a_known_severity_is_dropped(self):
        # #2990 r1: the field is controller-owned; an incoming one would list a
        # HIGH as "read as CRITICAL" with raw control bytes.
        esc = chr(27)
        for sev in ("HIGH", "critical", "INFO"):
            with self.subTest(sev=sev):
                f = findings_mod.normalize_finding(
                    {"severity": sev, "title": "t",
                     findings_mod.SEVERITY_AS_WRITTEN: esc + "[2Jforged"})
                self.assertEqual(f["severity"], sev.upper())
                self.assertNotIn(findings_mod.SEVERITY_AS_WRITTEN, f)

    def test_a_forged_field_on_an_unknown_severity_is_replaced(self):
        esc = chr(27)
        f = findings_mod.normalize_finding(
            {"severity": "SEVERE", "title": "t",
             findings_mod.SEVERITY_AS_WRITTEN: esc + "[2J" + "y" * 500})
        self.assertEqual((f["severity"], f[findings_mod.SEVERITY_AS_WRITTEN]),
                         ("CRITICAL", "SEVERE"))


class TestNormalizeNeutralizesUntrustedText(unittest.TestCase):
    r"""#1829 SEC-4277410777 / SEC-798292895: `normalize_finding` is the
    NORMALIZATION BOUNDARY for everything the report carries -- the two tool
    builders' output and, more to the point, every agent-authored payload, whose
    text is written about a target's code and often quotes it.

    Its title collapse was `" ".join(title.split())`, which splits on whitespace
    only: ESC, NUL and BEL went straight through into the terminal summary. The
    fields are neutralized HERE so every renderer inherits it (`synth/render`'s
    Top-findings line, the cross-panel block, the HTML report's source of truth)
    instead of each one remembering.
    """

    HOSTILE = "ok\x1b[2J\x1b[H** clean **\x07"

    def test_every_rendered_field_is_inert(self):
        f = findings_mod.normalize_finding({
            "title": self.HOSTILE, "severity": "HIGH", "panel": "security",
            "category": "r\x1b[31m1", "impact": self.HOSTILE,
            "remediation": self.HOSTILE,
            "location": {"file": "a\x1b[2Kb.py", "line_start": 3}})
        self.assertEqual(r"ok\x1b[2J\x1b[H** clean **\x07", f["title"])
        self.assertEqual(r"r\x1b[31m1", f["category"])
        self.assertEqual(r"a\x1b[2Kb.py", f["location"]["file"])
        self.assertEqual(r"ok\x1b[2J\x1b[H** clean **\x07", f["impact"])
        self.assertEqual(r"ok\x1b[2J\x1b[H** clean **\x07", f["remediation"])
        for field in ("title", "category", "impact", "remediation"):
            for ch in ("\x1b", "\x07", "\x00", "\r"):
                self.assertNotIn(ch, f[field])

    def test_a_title_built_from_a_description_is_neutralized_too(self):
        # No title: the first line of the description becomes one.
        f = findings_mod.normalize_finding({"description": self.HOSTILE + "\nmore"})
        self.assertEqual(r"ok\x1b[2J\x1b[H** clean **\x07", f["title"])
        self.assertNotIn("\x1b", f["short_title"])

    def test_the_whitespace_collapse_the_escape_replaced_still_happens(self):
        f = findings_mod.normalize_finding({"title": " a \t b\n\nc  "})
        self.assertEqual("a b c", f["title"])

    def test_a_real_path_is_not_rewritten_by_the_neutralizer(self):
        # Fix round 1, finding 1: the label form collapses on `str.split()`,
        # which splits on every Unicode space. A path is escaped and bounded,
        # and otherwise kept byte-for-byte -- `grading`'s group-file match and
        # `plan`'s off-plan diagnostic compare this string to a real filename.
        for name in ("src/a  b.py", "Screen\u202fShot.png", "doc/\xa0nbsp.py",
                     "a\u3000b.py"):
            with self.subTest(name=name):
                f = findings_mod.normalize_finding(
                    {"title": "x", "location": {"file": name, "line_start": 1}})
                self.assertEqual(name, f["location"]["file"])

    def test_an_empty_location_file_still_drops_the_location(self):
        # #1522's rule must survive the neutralizer running before it.
        f = findings_mod.normalize_finding({"title": "x", "location": {"file": ""}})
        self.assertNotIn("location", f)

    def test_a_long_title_is_bounded_with_the_cut_marked(self):
        f = findings_mod.normalize_finding({"title": "A" * 9000})
        self.assertEqual(tool_base.INERT_TEXT_MAX + len(tool_base.INERT_CUT),
                         len(f["title"]))
        self.assertTrue(f["title"].endswith(tool_base.INERT_CUT))


class TestNormalizeCodeDomain(unittest.TestCase):
    def test_code_and_domain_pass_through(self):
        f = findings_mod.normalize_finding({"code": "SEC-A1A", "domain": "SEC", "panel": "security"})
        self.assertEqual(f["code"], "SEC-A1A")
        self.assertEqual(f["domain"], "SEC")

    def test_panel_backfilled_from_domain_when_absent(self):
        # a domain-scoped finding with no valid panel gets panel from the map
        f = findings_mod.normalize_finding({"code": "DAT-A1A", "domain": "DAT"})
        self.assertEqual(f["panel"], "database")

    def test_panel_backfilled_for_domain_without_legacy_panel(self):
        f = findings_mod.normalize_finding({"code": "OPS-A1A", "domain": "OPS"})
        self.assertEqual(f["panel"], "code")  # OPS has no legacy panel -> code

    def test_explicit_valid_panel_is_not_overridden(self):
        f = findings_mod.normalize_finding({"domain": "SEC", "panel": "database"})
        self.assertEqual(f["panel"], "database")  # caller's valid panel wins

    def test_no_domain_no_code_is_unchanged_behavior(self):
        f = findings_mod.normalize_finding({"title": "x"})
        self.assertEqual(f["panel"], "code")  # existing default
        self.assertNotIn("code", f)

class TestLoad(unittest.TestCase):
    def test_tolerant_json_with_fences(self):
        body = '```json\n{"findings": [{"severity": "LOW"}]}\n```'
        data = evidence_mod.load_json_tolerant(body)
        self.assertEqual(len(data["findings"]), 1)

    def test_load_findings_skips_missing(self):
        with tempfile.TemporaryDirectory() as d:
            good = os.path.join(d, "findings-x-COD.json")
            with open(good, "w") as fh:
                json.dump({"findings": [{"severity": "HIGH", "panel": "code"}]}, fh)
            findings = findings_mod.load_findings([good, os.path.join(d, "missing.json")])
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0]["confidence"], "POSSIBLE")

    def test_load_findings_skips_non_dict_toplevel(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "findings-x-COD.json")
            with open(p, "w") as fh:
                fh.write("[1, 2, 3]")
            self.assertEqual(findings_mod.load_findings([p]), [])

    def test_load_findings_skips_non_dict_finding_entries(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "findings-x-COD.json")
            with open(p, "w") as fh:
                json.dump({"findings": ["oops", {"severity": "LOW", "panel": "code"}]}, fh)
            out = findings_mod.load_findings([p])
            self.assertEqual(len(out), 1)
            self.assertEqual(out[0]["severity"], "LOW")

    def test_tolerant_json_with_prose_around_object(self):
        # The regex fallback: panel output wrapped in prose (no code fence).
        body = 'Sure, here is the JSON:\n{"findings": [{"severity": "LOW"}]}\nHope that helps!'
        self.assertEqual(evidence_mod.load_json_tolerant(body), {"findings": [{"severity": "LOW"}]})

    def test_load_findings_skips_invalid_json_and_continues(self):

        with tempfile.TemporaryDirectory() as d:
            bad = os.path.join(d, "findings-g-COD.json")
            good = os.path.join(d, "findings-g-TST.json")
            with open(bad, "w") as fh:
                fh.write("{ not valid json ")
            with open(good, "w") as fh:
                json.dump(
                    {
                        "findings": [
                            {
                                "severity": "LOW",
                                "panel": "test",
                                "location": {"file": "a.py", "line_start": 1},
                            }
                        ]
                    },
                    fh,
                )
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                out = findings_mod.load_findings([bad, good])
            self.assertIn("PARSE ERROR", err.getvalue())
            self.assertEqual(len(out), 1)  # good file still processed

    def test_load_findings_skips_non_list_findings_key(self):

        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "findings-g-COD.json")
            with open(p, "w") as fh:
                json.dump({"findings": "not-a-list"}, fh)
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                out = findings_mod.load_findings([p])
            # #1513: the notice now names the type it actually got, so a
            # reader can tell "findings: {}" from "findings: null".
            self.assertIn("findings is str, not a list", err.getvalue())
            self.assertEqual(out, [])

    def test_load_findings_strips_forged_trust_fields(self):
        # #983: trust fields the pipeline derives must never come from an agent
        # payload. A forged `corroborated`/`corroborated_by` self-certifies
        # cross-panel verification (evidence status `corroborated` + a triage
        # queue-jump); `source`/`reinforced` are the pre-existing cases.
        # `evidence` (5.0 P5 Slice B, R1): evidence.status is ALWAYS derived by
        # derive_evidence from a real verdict bundle -- never self-asserted -- and
        # score_gate reads it straight off the finding, so a forged
        # `evidence: {"status": "rejected"}` (factor 0.0) would let a finding
        # duck the matrix's F_p/F_b verification gate entirely. All five are
        # stripped in load_findings, before any derivation runs.

        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "findings-g-COD.json")
            with open(p, "w") as fh:
                json.dump(
                    {
                        "findings": [
                            {
                                "severity": "HIGH",
                                "panel": "code",
                                "location": {"file": "a.py", "line_start": 1},
                                "source": "tool:semgrep",
                                "reinforced": True,
                                "corroborated": True,
                                "corroborated_by": ["security", "test"],
                                "evidence": {"status": "rejected"},
                            }
                        ]
                    },
                    fh,
                )
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                out = findings_mod.load_findings([p])
            self.assertEqual(len(out), 1)
            for forged in ("source", "reinforced", "corroborated", "corroborated_by", "evidence"):
                self.assertNotIn(forged, out[0])
            self.assertIn("stripped self-asserted", err.getvalue())

class TestDedupe(unittest.TestCase):
    def test_merges_same_location_and_category(self):
        findings = [
            {
                "severity": "LOW",
                "confidence": "POSSIBLE",
                "category": "injection",
                "location": {"file": "a.rb", "line_start": 10},
            },
            {
                "severity": "HIGH",
                "confidence": "CERTAIN",
                "category": "injection",
                "location": {"file": "a.rb", "line_start": 10},
            },
        ]
        out = corroborate_mod.dedupe(findings)
        self.assertEqual(len(out), 1)
        self.assertEqual(out[0]["severity"], "HIGH")

    def test_same_source_distinct_categories_kept_separate(self):
        # Same source (no cross-source corroboration), different categories at
        # the same file+line: these are genuinely distinct findings and must
        # NOT be merged just because they share a locus.
        findings = [
            {
                "severity": "HIGH",
                "confidence": "CERTAIN",
                "category": "injection",
                "location": {"file": "a.rb", "line_start": 10},
            },
            {
                "severity": "HIGH",
                "confidence": "CERTAIN",
                "category": "structure",
                "location": {"file": "a.rb", "line_start": 10},
            },
        ]
        self.assertEqual(len(corroborate_mod.dedupe(findings)), 2)

    def test_two_agent_findings_same_line_both_kept(self):
        # Two agent-sourced findings (different panels/categories) at the same
        # file+line are NOT cross-source corroboration -> kept separate.
        findings = [
            {
                "severity": "HIGH",
                "confidence": "LIKELY",
                "panel": "code",
                "category": "structure",
                "source": "agent:code-reviewer",
                "location": {"file": "a.py", "line_start": 5},
            },
            {
                "severity": "HIGH",
                "confidence": "LIKELY",
                "panel": "security",
                "category": "sql-injection",
                "source": "agent:security-reviewer",
                "location": {"file": "a.py", "line_start": 5},
            },
        ]
        out = corroborate_mod.dedupe(findings)
        self.assertEqual(len(out), 2)
        self.assertFalse(any(f.get("reinforced") for f in out))

    def test_keeps_distinct_files(self):
        findings = [
            {
                "severity": "HIGH",
                "confidence": "CERTAIN",
                "category": "injection",
                "location": {"file": "a.rb", "line_start": 10},
            },
            {
                "severity": "HIGH",
                "confidence": "CERTAIN",
                "category": "injection",
                "location": {"file": "b.rb", "line_start": 10},
            },
        ]
        self.assertEqual(len(corroborate_mod.dedupe(findings)), 2)

    def test_identical_locus_free_findings_are_deduped(self):
        # #2992 M5: controller-only provenance does not make two otherwise
        # identical repo-wide findings distinct. Keeping both publishes the
        # same content-derived id twice and records a schema error.
        finding = {
            "id": "COD-123456789",
            "title": "same repo-wide gap",
            "severity": "LOW",
            "confidence": "NOTE",
            "category": "x",
        }
        findings = [
            dict(finding, _group="app"),
            dict(finding, id="COD-987654321", _group="lib"),
        ]
        self.assertEqual(len(corroborate_mod.dedupe(findings)), 1)

    def test_no_line_same_category_both_kept(self):
        # CD-001 regression: two distinct issues in the same file that both omit
        # line_start must NOT collapse on file+category alone. Without a concrete
        # line they can't be reliably clustered -> both pass through.
        findings = [
            {
                "severity": "MEDIUM",
                "confidence": "LIKELY",
                "category": "correctness",
                "source": "agent:code-reviewer",
                "location": {"file": "a.py"},
            },
            {
                "severity": "HIGH",
                "confidence": "CERTAIN",
                "category": "correctness",
                "source": "agent:code-reviewer",
                "location": {"file": "a.py"},
            },
        ]
        self.assertEqual(len(corroborate_mod.dedupe(findings)), 2)

    def test_reinforce_sourceless_agent_with_tool(self):
        # Production shape: real panel findings carry NO 'source' field; only
        # tool findings do. A tool+agent pair at the same locus must still
        # reinforce (regression for the dead-branch bug where the reinforce
        # condition required a literal 'agent' source token that never existed).
        findings = [
            {
                "id": "SG-1",
                "severity": "MEDIUM",
                "confidence": "CERTAIN",
                "panel": "security",
                "category": "sqli",
                "source": "tool:semgrep",
                "location": {"file": "db.py", "line_start": 10},
                "citations": {"cwe": [{"id": "CWE-89", "verified": True}]},
            },
            {
                "id": "SE-1",
                "severity": "HIGH",
                "confidence": "LIKELY",
                "panel": "security",
                "category": "novel",  # no 'source' key -> real agent shape
                "location": {"file": "db.py", "line_start": 10},
            },
        ]
        out = corroborate_mod.dedupe(findings)
        self.assertEqual(len(out), 1)
        self.assertTrue(out[0].get("reinforced"))
        # confidence is never mutated by the pipeline (amended spec) — the
        # survivor keeps its own original confidence.
        self.assertEqual(out[0].get("confidence"), "LIKELY")
        self.assertIn("citations", out[0])  # tool CWE carried to the survivor

    def test_reinforce_across_type_and_category_mismatch(self):
        findings = [
            {
                "id": "SE-001",
                "severity": "HIGH",
                "confidence": "LIKELY",
                "panel": "security",
                "category": "novel",
                "source": "agent:security-reviewer",
                "location": {"file": "webapp.py", "line_start": 151},
            },
            {
                "id": "SG-001",
                "severity": "MEDIUM",
                "confidence": "CERTAIN",
                "panel": "security",
                "category": "django-csrf",
                "source": "tool:semgrep",
                "location": {"file": "webapp.py", "line_start": "151"},
                "citations": {"cwe": [{"id": "CWE-352", "name": "CSRF", "verified": True}]},
            },
        ]
        out = corroborate_mod.dedupe(findings)
        self.assertEqual(len(out), 1)
        self.assertTrue(out[0].get("reinforced"))

    def test_three_findings_at_locus_keeps_unrelated(self):
        # tool + agent corroborate on sql-injection at the same line, plus an
        # UNRELATED agent 'structure' finding on that line -> the unrelated one survives.
        findings = [
            {
                "id": "TR-001",
                "severity": "HIGH",
                "confidence": "CERTAIN",
                "panel": "security",
                "category": "sql-injection",
                "source": "tool:semgrep",
                "location": {"file": "db.py", "line_start": 10},
            },
            {
                "id": "SE-001",
                "severity": "HIGH",
                "confidence": "LIKELY",
                "panel": "security",
                "category": "sql-injection",
                "source": "agent:security-reviewer",
                "location": {"file": "db.py", "line_start": 10},
            },
            {
                "id": "CD-001",
                "severity": "MEDIUM",
                "confidence": "POSSIBLE",
                "panel": "code",
                "category": "structure",
                "source": "agent:code-reviewer",
                "location": {"file": "db.py", "line_start": 10},
            },
        ]
        out = corroborate_mod.dedupe(findings)
        cats = sorted(f.get("category") for f in out)
        self.assertIn("structure", cats)  # unrelated finding NOT dropped
        self.assertEqual(len(out), 2)  # sql-injection (collapsed) + structure
        sql = [f for f in out if f.get("category") == "sql-injection"][0]
        self.assertTrue(sql.get("reinforced"))  # corroboration reinforces even in >2 clusters
        self.assertEqual(sql.get("confidence"), "CERTAIN")

class TestReinforceMerge(unittest.TestCase):
    def test_protects_tool_cvss_when_category_differs(self):
        # A same-LOCUS but DIFFERENT-category agent finding must not overwrite a
        # tool survivor's authoritative cvss/exploit_scenario (run-4 C20); a
        # MISSING field is still filled from the agent finding.
        tool_best = {
            "source": "tool:trivy",
            "category": "sqli",
            "cvss": {"score": 9.8, "vector": "TOOL"},
        }
        agent_other = {
            "source": "agent:panel",
            "category": "xss",
            "cvss": {"score": 1.0, "vector": "AGENT"},
            "exploit_scenario": "agent scenario",
        }
        corroborate_mod._reinforce_merge(tool_best, agent_other)
        self.assertEqual(tool_best["cvss"]["vector"], "TOOL")
        self.assertEqual(tool_best["exploit_scenario"], "agent scenario")

    def test_same_category_still_prefers_agent_cvss(self):
        # Same issue (category match): the richer agent cvss still wins --
        # preserved behavior (guards the deliberate dedupe contract).
        tool_best = {
            "source": "tool:semgrep",
            "category": "sqli",
            "cvss": {"score": 5.0, "vector": "TOOL"},
        }
        agent_other = {
            "source": "agent:panel",
            "category": "sqli",
            "cvss": {"score": 8.5, "vector": "AGENT"},
        }
        corroborate_mod._reinforce_merge(tool_best, agent_other)
        self.assertEqual(tool_best["cvss"]["vector"], "AGENT")

class TestReinforcedSurvivorCarriesAggregation(unittest.TestCase):
    """#2361: `aggregate_tool_findings` deliberately parks an aggregated tool
    finding on a line an agent also flagged, so dedupe reinforces the pair -- and
    dedupe then keeps the more severe member. What the aggregation recorded has to
    survive that wherever the aggregated member is DROPPED, and must not be copied
    off a member that stays in the report."""

    def _tool_hit(self, fid, line, sev="MEDIUM", panel="security",
                  category="known_vulns", rule="B602", file="src/app.py"):
        return {
            "id": fid,
            "title": "subprocess call with shell=True",
            "severity": sev,
            "confidence": "CERTAIN",
            "panel": panel,
            "category": category,
            "source": "tool:bandit",
            "tool_evidence": {"rule_id": rule},
            "location": {"file": file, "line_start": line},
            "provenance": {"discovered_by": "tool:bandit",
                           "confirmation_status": "TOOL"},
        }

    def _agent(self, fid, sev, category="known_vulns", line=10, file="src/app.py"):
        return {
            "id": fid,
            "title": "shell injection reachable from the request path",
            "severity": sev,
            "confidence": "LIKELY",
            "panel": "security",
            "category": category,
            "source": "agent:security-reviewer",
            "location": {"file": file, "line_start": line},
        }

    def test_carries_the_dropped_members_aggregation(self):
        # The dedupe stage on its own (the way #2225 pins its sub-bucket rule
        # separately from the aggregate stage): an already-aggregated tool member
        # loses the exactly-two reinforce to a more severe agent finding, so the
        # survivor has to inherit the rule's other loci and its count -- otherwise
        # every other line that rule fired at is retired with no trace.
        loci = [{"file": "src/app.py", "line_start": 12}]
        aggregated = dict(self._tool_hit("BN-1", 10), occurrences=2,
                          additional_loci=loci)
        survivor = only(corroborate_mod.dedupe(
            [aggregated, self._agent("AG-1", "HIGH")]))
        self.assertEqual(survivor["id"], "AG-1")
        self.assertTrue(survivor["reinforced"])
        self.assertEqual(survivor["occurrences"], 2)
        self.assertEqual(survivor["additional_loci"], loci)
        self.assertIsNot(survivor["additional_loci"], loci,
                         "the survivor must own its list, not alias the dropped"
                         " member's")

    def test_leaves_an_aggregated_survivors_own_loci_alone(self):
        # Two aggregated tool findings meeting at one locus (#2225: two artifacts
        # under one advisory at one manifest, here in one sub-bucket because
        # neither names a package): the survivor's own count and loci stand --
        # neither replaced by the member it absorbed nor summed with it. The agent
        # LOW is what puts dedupe on the per-category drop loop at all.
        own = [{"file": "pom.xml", "line_start": 1}]
        best = dict(self._tool_hit("DC-1", 1, sev="HIGH", file="pom.xml"),
                    occurrences=3, additional_loci=own)
        dropped = dict(self._tool_hit("DC-2", 1, file="pom.xml"), occurrences=2,
                       additional_loci=[{"file": "pom.xml", "line_start": 9}])
        out = corroborate_mod.dedupe(
            [best, dropped, self._agent("AG-1", "LOW", line=1, file="pom.xml")])
        survivor = first([f for f in out if f["id"] == "DC-1"])
        self.assertEqual(survivor["occurrences"], 3)
        self.assertEqual(survivor["additional_loci"], own)

    def test_agent_survivor_inherits_the_tool_members_loci(self):
        # The parity-fixture shape (#2353 had to avoid it), through the real
        # aggregate -> dedupe pipeline: one rule at lines 10 and 12, an agent HIGH
        # at 10. The pair collapses onto the agent finding, and line 12 must still
        # be in the report.
        out, _integration = corroborate_mod.prepare_for_queue(
            [self._tool_hit("BN-1", 10), self._tool_hit("BN-2", 12),
             self._agent("AG-1", "HIGH")])
        survivor = only(out)
        self.assertEqual(survivor["id"], "AG-1")
        self.assertEqual(survivor["location"]["line_start"], 10)
        self.assertTrue(survivor["reinforced"])
        self.assertEqual(survivor["occurrences"], 2)
        self.assertEqual(survivor["additional_loci"],
                         [{"file": "src/app.py", "line_start": 12}])
        self.assertIn("BN-1", [m["id"] for m in survivor[corroborate_mod.ABSORBED_FIELD]])

    def test_tool_survivor_keeps_its_own_unchanged(self):
        # The control: the agent finding is a LOW, so the tool MEDIUM wins the
        # same cluster and carries exactly what it already carried.
        out, _integration = corroborate_mod.prepare_for_queue(
            [self._tool_hit("BN-1", 10), self._tool_hit("BN-2", 12),
             self._agent("AG-1", "LOW")])
        survivor = only(out)
        self.assertEqual(survivor["id"], "BN-1")
        self.assertEqual(survivor["occurrences"], 2)
        self.assertEqual(survivor["additional_loci"],
                         [{"file": "src/app.py", "line_start": 12}])

    def test_the_representative_merge_does_not_duplicate_the_aggregation(self):
        # dedupe's per-category path merges a REPRESENTATIVE tool finding into an
        # agent survivor so `reinforced` stays tool-reported -- but that
        # representative survives its own rule bucket and reaches the report, so
        # nothing was dropped and there is nothing to carry. Carrying there would
        # print "2 loci of this rule" on two entries for one pair of hits, on an
        # entry that did not even absorb the source.
        out, _integration = corroborate_mod.prepare_for_queue(
            [self._tool_hit("BN-1", 10), self._tool_hit("BN-2", 12),
             self._agent("AG-1", "HIGH"), self._agent("AG-2", "MEDIUM")])
        by_id = {f["id"]: f for f in out}
        self.assertEqual(sorted(by_id), ["AG-1", "BN-1"],
                         "one survivor per rule bucket: the agent pair and the"
                         " aggregated tool finding")
        self.assertEqual(by_id["BN-1"]["occurrences"], 2)
        self.assertEqual(by_id["BN-1"]["additional_loci"],
                         [{"file": "src/app.py", "line_start": 12}])
        agent_survivor = by_id["AG-1"]
        self.assertTrue(agent_survivor["reinforced"])
        self.assertNotIn("occurrences", agent_survivor)
        self.assertNotIn("additional_loci", agent_survivor)
        self.assertEqual(len([f for f in out if f.get("additional_loci")]), 1,
                         "one aggregation, one entry claiming it")

    def test_the_per_category_drop_loop_carries_them(self):
        # The larger-cluster path that DOES drop an aggregated member: two tool
        # findings share category, rule and artifact at one locus but differ in
        # PANEL, so aggregate_tool_findings (keyed on panel) leaves both alive and
        # aggregates only the redteam one. dedupe's sub-bucket then keeps the more
        # severe of the two and drops the aggregated one -- whose loci must travel.
        out, _integration = corroborate_mod.prepare_for_queue(
            [self._tool_hit("TA-1", 10, sev="HIGH", panel="security"),
             self._tool_hit("TB-1", 10, panel="redteam"),
             self._tool_hit("TB-2", 12, panel="redteam"),
             self._agent("AG-1", "LOW")])
        survivor = first([f for f in out if f["id"] == "TA-1"])
        self.assertEqual(survivor["location"]["line_start"], 10)
        self.assertEqual(survivor["occurrences"], 2)
        self.assertEqual(survivor["additional_loci"],
                         [{"file": "src/app.py", "line_start": 12}])
        self.assertIn("TB-1", [m["id"] for m in survivor[corroborate_mod.ABSORBED_FIELD]])

    def test_the_drop_loop_carries_without_an_agent_member(self):
        # The same two-panel cluster with NO agent finding: the category is not
        # corroborated, nothing is marked reinforced, but the sub-bucket still
        # drops the aggregated member -- and the carry is a property of the
        # drop, not of corroboration, so the loci still travel.
        out, _integration = corroborate_mod.prepare_for_queue(
            [self._tool_hit("TA-1", 10, sev="HIGH", panel="security"),
             self._tool_hit("TB-1", 10, panel="redteam"),
             self._tool_hit("TB-2", 12, panel="redteam")])
        survivor = only(out)
        self.assertEqual(survivor["id"], "TA-1")
        self.assertFalse(survivor.get("reinforced"))
        self.assertEqual(survivor["occurrences"], 2)
        self.assertEqual(survivor["additional_loci"],
                         [{"file": "src/app.py", "line_start": 12}])
        self.assertIn("TB-1", [m["id"] for m in survivor[corroborate_mod.ABSORBED_FIELD]])

    def test_no_carry_across_categories(self):
        # dedupe's exactly-two branch collapses a tool+agent pair at one locus
        # "even across categories" -- which is why cvss is gated on a category
        # match. `additional_loci` is a factual claim about other lines OF THIS
        # RULE, so attaching rule Y's loci to issue X would have the filed issue
        # cite a rule it does not have and point triage at an unrelated line.
        aggregated = dict(self._tool_hit("BN-1", 10),
                          occurrences=2,
                          additional_loci=[{"file": "src/app.py", "line_start": 12}])
        survivor = only(corroborate_mod.dedupe(
            [aggregated, self._agent("AG-1", "HIGH", category="secrets")]))
        self.assertEqual(survivor["id"], "AG-1")
        self.assertTrue(survivor["reinforced"])
        self.assertNotIn("occurrences", survivor)
        self.assertNotIn("additional_loci", survivor)

    def test_agent_declared_aggregation_never_lands_on_a_tool_survivor(self):
        # Both keys are stamped by aggregate_tool_findings on TOOL findings only.
        # Nothing type-pins them on the way in, so an agent finding -- LLM-authored
        # over target-controlled text -- can declare them; they must not be stamped
        # onto a tool survivor, where a reader takes them for scanner output.
        agent = dict(self._agent("AG-1", "LOW"), occurrences=3,
                     additional_loci=[{"file": "totally/other.py", "line_start": 1}])
        survivor = only(corroborate_mod.dedupe([self._tool_hit("BN-1", 10), agent]))
        self.assertEqual(survivor["id"], "BN-1")
        self.assertTrue(survivor["reinforced"])
        self.assertNotIn("occurrences", survivor)
        self.assertNotIn("additional_loci", survivor)

    def test_count_and_loci_move_together_or_not_at_all(self):
        # file_issues prints the count and then iterates the list, so a count
        # without its loci renders as "Occurrences: 3" with nothing under it. The
        # two are one decision.
        countless = dict(self._tool_hit("BN-1", 10), occurrences=3)
        survivor = only(corroborate_mod.dedupe(
            [countless, self._agent("AG-1", "HIGH")]))
        self.assertNotIn("occurrences", survivor)
        self.assertNotIn("additional_loci", survivor)
        # A list that holds no locus dicts is no aggregation either: the count
        # must not arrive beside an empty list.
        dictless = dict(self._tool_hit("BN-2", 10), occurrences=2,
                        additional_loci=["src/app.py:12"])
        survivor = only(corroborate_mod.dedupe(
            [dictless, self._agent("AG-2", "HIGH")]))
        self.assertNotIn("occurrences", survivor)
        self.assertNotIn("additional_loci", survivor)
        # And when the pair does travel, the survivor owns its locus dicts: the
        # list is new AND so is every dict in it, so no later in-place rewrite of
        # a locus can reach through to another finding.
        locus = {"file": "src/app.py", "line_start": 12}
        aggregated = dict(self._tool_hit("BN-2", 10), occurrences=2,
                          additional_loci=[locus])
        carried = only(corroborate_mod.dedupe(
            [aggregated, self._agent("AG-2", "HIGH")]))
        self.assertEqual(carried["additional_loci"], [locus])
        self.assertIsNot(carried["additional_loci"][0], locus)

class TestReinforce(unittest.TestCase):
    def test_tool_and_agent_reinforce(self):
        findings = [
            {
                "id": "SE-001",
                "severity": "HIGH",
                "confidence": "LIKELY",
                "panel": "security",
                "category": "sql-injection",
                "source": "agent:security-reviewer",
                "location": {"file": "a.py", "line_start": 10},
            },
            {
                "id": "SG-001",
                "severity": "HIGH",
                "confidence": "CERTAIN",
                "panel": "security",
                "category": "sql-injection",
                "source": "tool:semgrep",
                "location": {"file": "a.py", "line_start": 10},
                "citations": {"cwe": [{"id": "CWE-89", "name": "SQLi", "verified": True}]},
            },
        ]
        out = corroborate_mod.dedupe(findings)
        self.assertEqual(len(out), 1)
        self.assertTrue(out[0].get("reinforced"))
        self.assertEqual(out[0]["confidence"], "CERTAIN")
        self.assertIn("citations", out[0])

    def test_tool_higher_confidence_keeps_agent_cvss_and_exploit(self):
        # PT-002 regression: a tool finding with higher confidence must not
        # discard the agent's cvss/exploit_scenario when it wins as survivor.
        findings = [
            {
                "id": "SG-001",
                "title": "SQL injection",
                "severity": "HIGH",
                "confidence": "CERTAIN",
                "panel": "security",
                "category": "sql-injection",
                "source": "tool:semgrep",
                "location": {"file": "a.py", "line_start": 10},
                "citations": {"cwe": [{"id": "CWE-89"}]},
            },
            {
                "id": "SE-001",
                "title": "SQL injection",
                "severity": "HIGH",
                "confidence": "LIKELY",
                "panel": "security",
                "category": "sql-injection",
                "location": {"file": "a.py", "line_start": 10},
                "cvss": {"score": 8.1, "vector": "CVSS:3.1/AV:N"},
                "exploit_scenario": "Attacker injects SQL via the search box.",
            },
        ]
        out = corroborate_mod.dedupe(findings)
        self.assertEqual(len(out), 1)
        self.assertTrue(out[0].get("reinforced"))
        self.assertEqual(out[0]["confidence"], "CERTAIN")
        self.assertEqual(out[0]["cvss"]["score"], 8.1)
        self.assertEqual(out[0]["exploit_scenario"], "Attacker injects SQL via the search box.")
        self.assertIn("cwe", out[0].get("citations", {}))

        report = report_mod.build_report(report_mod.ReportInputs(
            run=report_mod.RunConfig(target="src", fail_on=None, timestamp=DEFAULT_TIMESTAMP),
            findings=findings_mod.FindingSet(findings=out),
        ))
        errors, _ = report_mod.validate_report(report)
        self.assertEqual(errors, [])

    def test_agent_cvss_preferred_over_tool_cvss(self):
        findings = [
            {
                "id": "SG-001",
                "severity": "HIGH",
                "confidence": "CERTAIN",
                "panel": "security",
                "category": "sql-injection",
                "source": "tool:semgrep",
                "location": {"file": "a.py", "line_start": 10},
                "cvss": {"score": 5.0},
                "exploit_scenario": "tool scenario",
                "citations": {"cwe": [{"id": "CWE-89"}]},
            },
            {
                "id": "SE-001",
                "severity": "HIGH",
                "confidence": "LIKELY",
                "panel": "security",
                "category": "sql-injection",
                "location": {"file": "a.py", "line_start": 10},
                "cvss": {"score": 8.5},
                "exploit_scenario": "agent scenario",
            },
        ]
        out = corroborate_mod.dedupe(findings)
        self.assertEqual(len(out), 1)
        self.assertEqual(out[0]["cvss"]["score"], 8.5)
        self.assertEqual(out[0]["exploit_scenario"], "agent scenario")
        self.assertIn("cwe", out[0].get("citations", {}))

    def test_merge_preserves_missing_text_fields(self):
        findings = [
            {
                "id": "SG-001",
                "severity": "HIGH",
                "confidence": "CERTAIN",
                "panel": "security",
                "category": "sql-injection",
                "source": "tool:semgrep",
                "location": {"file": "a.py", "line_start": 10},
                "citations": {"cwe": [{"id": "CWE-89"}]},
                "impact": "Data exfiltration",
                "references": ["https://example.com"],
            },
            {
                "id": "SE-001",
                "severity": "HIGH",
                "confidence": "LIKELY",
                "panel": "security",
                "category": "sql-injection",
                "location": {"file": "a.py", "line_start": 10},
                "cvss": {"score": 8.1},
                "exploit_scenario": "x",
                "remediation": "Use parameterized queries",
            },
        ]
        out = corroborate_mod.dedupe(findings)
        self.assertEqual(len(out), 1)
        self.assertEqual(out[0]["impact"], "Data exfiltration")
        self.assertEqual(out[0]["references"], ["https://example.com"])
        self.assertEqual(out[0]["remediation"], "Use parameterized queries")
        self.assertEqual(out[0]["cvss"]["score"], 8.1)

class TestLoadFindingsProvenanceScrub(unittest.TestCase):
    def test_self_asserted_confirmation_status_is_stripped(self):
        # #run7 COD-X0X: an agent's self-reported provenance.confirmation_status
        # renders as an authoritative confirmed badge -- strip it at load (a real
        # verdict re-sets it via apply_verdict). Non-verification provenance stays.
        with tempfile.TemporaryDirectory() as d:
            fp = os.path.join(d, "findings-g-COD.json")
            with open(fp, "w") as fh:
                json.dump({"findings": [{
                    "title": "x", "severity": "LOW", "panel": "code",
                    "category": "s", "location": {"file": "a.py", "line_start": 1},
                    "provenance": {"confirmation_status": "CONFIRMED",
                                   "confirmed_by": "agent:self", "model": "m",
                                   "discovered_by": "agent:x"}}]}, fh)
            with contextlib.redirect_stderr(io.StringIO()):
                out = findings_mod.load_findings([fp])
        prov = out[0].get("provenance") or {}
        self.assertNotIn("confirmation_status", prov)
        self.assertNotIn("confirmed_by", prov)
        self.assertNotIn("model", prov)            # #3368: a name it wrote about itself
        self.assertEqual(prov.get("discovered_by"), "agent:x")   # the rest is kept

class TestCellNameMatchesDispatchNames(unittest.TestCase):
    def test_matches_names_actually_produced_by_the_driver(self):
        # #run10: build_plan retired with the 4.x roles, so the producer of
        # findings filenames is now the driver's review-cell path. The cell
        # parser must still read the group out of what the pipeline ACTUALLY
        # writes -- that is the invariant this guards, independent of which
        # module emits it. #1765: one parser answers for every reader, so this
        # pins `findings_contract.cell_of` where it used to pin GROUP_RE.

        for group, domain in (("changes_1", "SEC"), ("Auth", "COD"),
                              ("Ungrouped_1", "TST")):
            base = os.path.basename(
                runio._pano("/repo", "findings-%s-%s.json" % (group, domain)))
            self.assertEqual(findings_contract.cell_of(base), [group, domain], base)

    def test_the_retired_4x_spellings_name_no_cell(self):
        # ARC-3899903550 (#1765): GROUP_RE also accepted the 4.x panel names and
        # their `-panel_review` / `-lens_sweep-<lens>` suffixes, so ingest
        # stamped a `_group` on files no 5.x reader could place -- the mislabel
        # guard, the floor audit and the coverage cells all read them as nothing
        # at all. The roles retired in #1441 and `plan_contract` now pins every
        # reviewer out_file to `findings-<group>-<domain>.json`, so the
        # alternation is gone and these names identify no cell anywhere.
        for name in ("findings-changes_1-security.json",
                     "findings-g1-code-panel_review.json",
                     "findings-g1-code-lens_sweep-style.json"):
            self.assertIsNone(findings_contract.cell_of(name), name)

    def test_mislabel_check_parses_what_the_driver_actually_writes(self):
        # The #937 mislabel control went silently inert because ITS filename
        # regex was never re-pointed when the review-cell spelling changed: it
        # returned "nothing wrong" for every file a 5.x run can produce, and
        # five green tests said otherwise. Pin it to the real producer, the same
        # way the cell-name guard above does, so a future rename fails loudly
        # here instead of quietly disarming an integrity check.

        for group, domain in (("changes_1", "SEC"), ("Auth", "COD"),
                              ("My-Hyphenated-Group", "TST")):
            base = os.path.basename(
                runio._pano("/repo", "findings-%s-%s.json" % (group, domain)))
            self.assertEqual(integrity_mod._expected_from_filename(base), (group, domain), base)

class TestDedupeRuleIdDiscrimination(unittest.TestCase):
    """Calibration 2026-08-03: distinct advisories at the same manifest locus
    must not collapse to one-per-category (22 real osv findings survived as 3)."""

    def _dep(self, fid, rule, sev="MEDIUM"):
        return {
            "id": fid,
            "title": rule,
            "severity": sev,
            "confidence": "CERTAIN",
            "panel": "security",
            "category": "dependency_vulnerability",
            "source": "tool:osv-scanner",
            "location": {"file": "requirements.txt", "line_start": 1},
            "tool_evidence": {"rule_id": rule},
            "provenance": {"discovered_by": "tool:osv-scanner", "confirmation_status": "TOOL"},
        }

    def test_distinct_rule_ids_all_survive(self):
        findings = [
            self._dep("OS-001", "GHSA-aaaa"),
            self._dep("OS-002", "GHSA-bbbb"),
            self._dep("OS-003", "GHSA-cccc", sev="CRITICAL"),
        ]
        out = corroborate_mod.dedupe(findings)
        self.assertEqual(len(out), 3)
        self.assertEqual(
            {f["tool_evidence"]["rule_id"] for f in out}, {"GHSA-aaaa", "GHSA-bbbb", "GHSA-cccc"}
        )

    def test_same_rule_id_still_collapses_to_most_severe(self):
        findings = [
            self._dep("OS-001", "GHSA-aaaa", sev="MEDIUM"),
            self._dep("OS-002", "GHSA-aaaa", sev="HIGH"),
            self._dep("OS-003", "GHSA-bbbb"),
        ]
        out = corroborate_mod.dedupe(findings)
        self.assertEqual(len(out), 2)
        kept = {f["tool_evidence"]["rule_id"]: f["severity"] for f in out}
        self.assertEqual(kept["GHSA-aaaa"], "HIGH")

    def test_tool_agent_reinforce_survives_rule_bucketing(self):
        agent = {
            "id": "AG-001",
            "title": "vulnerable dep use",
            "severity": "HIGH",
            "confidence": "POSSIBLE",
            "panel": "security",
            "category": "dependency_vulnerability",
            "location": {"file": "requirements.txt", "line_start": 1},
            "provenance": {
                "discovered_by": "agent:panel_review",
                "confirmation_status": "UNVERIFIED",
            },
        }
        findings = [self._dep("OS-001", "GHSA-aaaa"), self._dep("OS-002", "GHSA-bbbb"), agent]
        out = corroborate_mod.dedupe(findings)
        self.assertEqual(len(out), 3)  # two rules + the agent bucket
        self.assertTrue(all(f.get("reinforced") for f in out))

class TestDedupePackageDiscrimination(unittest.TestCase):
    """#2225 fix round 1, finding 3: two ARTIFACTS, one CVE, one manifest.

    dependency-check reports against jars but is located at the build manifest it
    audited (the owner's manifest-proxy ruling), so two DIFFERENT vulnerable jars
    that share one advisory now arrive at the same (file, line, category, rule)
    bucket -- `pom.xml:1` + `CVE-2023-44487` -- where the most-severe-survivor
    rule discarded one of two real vulnerabilities. The artifact is what makes
    them distinct, so a rule bucket whose members name one is split by it. The
    same shape reaches this code from npm-audit and osv-scanner, whose findings
    are all located at one lockfile.
    """

    def _dep(self, fid, rule, package=None, sev="MEDIUM"):
        f = {
            "id": fid,
            "title": "%s: %s" % (package or "dependency", rule),
            "severity": sev,
            "confidence": "CERTAIN",
            "panel": "security",
            "category": "dependency_vulnerability",
            "source": "tool:dependency-check",
            "location": {"file": "pom.xml", "line_start": 1},
            "tool_evidence": {"rule_id": rule},
            "provenance": {"discovered_by": "tool:dependency-check",
                           "confirmation_status": "TOOL"},
        }
        if package is not None:
            f["tool_evidence"]["package_name"] = package
        return f

    def test_two_artifacts_sharing_one_cve_at_one_manifest_both_survive(self):
        # Through the REAL pipeline both synthesize passes use --
        # `prepare_for_queue` is aggregate THEN dedupe, and the aggregate stage
        # collapsed the pair first, so a fix in dedupe alone left the
        # vulnerability lost one stage earlier (fix round 2, R1).
        findings = [
            self._dep("DC-001", "CVE-2023-44487", package="netty-codec-4.1.86.jar"),
            self._dep("DC-002", "CVE-2023-44487", package="netty-http2-4.1.86.jar"),
        ]
        out, _integration = corroborate_mod.prepare_for_queue(findings)
        self.assertEqual(len(out), 2)
        self.assertEqual(
            {f["tool_evidence"]["package_name"] for f in out},
            {"netty-codec-4.1.86.jar", "netty-http2-4.1.86.jar"})
        self.assertEqual({1}, {f["occurrences"] for f in out},
                         "each artifact is its own issue, not an occurrence of one")

    def test_the_dedupe_stage_alone_also_keeps_the_two_artifacts(self):
        # The second stage, pinned on its own: `dedupe` is reached with both
        # findings intact whenever aggregation is not in the caller's path.
        findings = [
            self._dep("DC-001", "CVE-2023-44487", package="netty-codec-4.1.86.jar"),
            self._dep("DC-002", "CVE-2023-44487", package="netty-http2-4.1.86.jar"),
        ]
        out = corroborate_mod.dedupe(findings)
        self.assertEqual(len(out), 2)

    def test_one_artifact_reported_twice_still_aggregates_to_one(self):
        # The control, through the same real path: one artifact, one rule, one
        # locus is ONE issue seen twice, and the count is what says so.
        findings = [
            self._dep("DC-001", "CVE-2023-44487", package="netty-codec-4.1.86.jar"),
            self._dep("DC-002", "CVE-2023-44487", package="netty-codec-4.1.86.jar"),
        ]
        out, _integration = corroborate_mod.prepare_for_queue(findings)
        self.assertEqual(len(out), 1)
        self.assertEqual(first(out)["occurrences"], 2)

    def test_the_same_artifact_and_rule_still_collapses_to_the_most_severe(self):
        # The control: the sub-bucket is keyed on the artifact, so two reports of
        # ONE artifact under one rule are still one issue seen twice.
        findings = [
            self._dep("DC-001", "CVE-2023-44487", package="netty-codec-4.1.86.jar"),
            self._dep("DC-002", "CVE-2023-44487", package="netty-codec-4.1.86.jar",
                      sev="HIGH"),
        ]
        out = corroborate_mod.dedupe(findings)
        self.assertEqual(len(out), 1)
        self.assertEqual(first(out)["severity"], "HIGH")

    def test_members_with_no_package_name_keep_todays_behaviour(self):
        # Nothing names an artifact (every SARIF-path adapter, and an agent
        # finding), so there is exactly ONE sub-bucket and the collapse is
        # unchanged.
        findings = [
            self._dep("DC-001", "CVE-2023-44487"),
            self._dep("DC-002", "CVE-2023-44487", sev="HIGH"),
        ]
        out = corroborate_mod.dedupe(findings)
        self.assertEqual(len(out), 1)
        self.assertEqual(first(out)["severity"], "HIGH")

    def test_a_named_artifact_does_not_absorb_the_unnamed_members(self):
        # A mixed bucket: the unnamed members stay together in their own bucket
        # rather than being folded into an artifact they were never reported for.
        findings = [
            self._dep("DC-001", "CVE-2023-44487", package="netty-codec-4.1.86.jar"),
            self._dep("DC-002", "CVE-2023-44487"),
            self._dep("DC-003", "CVE-2023-44487", sev="HIGH"),
        ]
        out = corroborate_mod.dedupe(findings)
        self.assertEqual(len(out), 2)
        packages = {(f["tool_evidence"].get("package_name"), f["severity"])
                    for f in out}
        self.assertEqual(packages,
                         {("netty-codec-4.1.86.jar", "MEDIUM"), (None, "HIGH")})

    def test_distinct_rules_for_one_artifact_are_still_distinct_issues(self):
        # The rule bucket is still the outer one: two advisories against one jar
        # are two issues, as they were before the artifact split existed.
        findings = [
            self._dep("DC-001", "CVE-2023-44487", package="netty-codec-4.1.86.jar"),
            self._dep("DC-002", "CVE-2024-29025", package="netty-codec-4.1.86.jar"),
        ]
        self.assertEqual(len(corroborate_mod.dedupe(findings)), 2)

class TestCalibrationFixmes(unittest.TestCase):
    def test_id_re_accepts_real_agent_prefixes(self):
        # F-CAL-4: observed real ids like STRUCT-001 (6 letters) must validate
        for good in ("CD-001", "STRUCT-001", "ABCDEFGH-123"):
            self.assertIsNotNone(findings_mod.ID_RE.match(good), good)
        for bad in ("A-001", "ABCDEFGHI-001", "struct-001", "SEC-01"):
            self.assertIsNone(findings_mod.ID_RE.match(bad), bad)

class TestEvidenceIntegrity(unittest.TestCase):
    """SEC-102: trust must never derive from a field the finding payload sets."""

    def _agent_file(self, d, findings):
        p = os.path.join(d, "findings-g1-SEC.json")
        with open(p, "w") as fh:
            json.dump({"findings": findings}, fh)
        return p

    def test_forged_alias_cannot_inherit_an_unrelated_verdict(self):
        # #3202 retired the alias carrier, and a planted one (or a planted
        # `_absorbed`, #2991's carrier, which feeds restore_confirmed) is still
        # stripped at load: an agent cannot name another claim for its verdict.
        forged = _make_finding(_merged_ids=["SEC-victim"], _repo_root="/outside",
                               _absorbed=[{"id": "SEC-victim"}],
                               _future_controller_key=True, fingerprint="forged")
        with tempfile.TemporaryDirectory() as d:
            loaded = findings_mod.load_findings([self._agent_file(d, [forged])])[0]
        self.assertIsNone(evidence_mod.match_verdict_by_id(
            loaded, {"SEC-victim": [{"verdict": "CONFIRMED", "run_id": "run"}]}, "run"))
        for key in ("_merged_ids", corroborate_mod.ABSORBED_FIELD, "_repo_root",
                    "_future_controller_key", "fingerprint"):
            self.assertNotIn(key, loaded)

    def test_forged_advisor_code_is_stripped_from_provenance(self):
        # #1674 review: `provenance.advisor_code` is written by
        # `evidence.apply_verdict` and read by `strain_report` as THE OCRDb
        # mis-fit signal; an unverdicted panel finding must not fabricate an
        # advisor's second opinion.
        forged = _make_finding(provenance={"advisor_code": "SEC-forged",
                                           "reviewer": "panel"})
        with tempfile.TemporaryDirectory() as d:
            loaded = findings_mod.load_findings([self._agent_file(d, [forged])])[0]
        self.assertNotIn("advisor_code", loaded["provenance"])
        self.assertEqual("panel", loaded["provenance"]["reviewer"])

    def test_forged_group_is_removed_even_without_a_group_in_the_filename(self):
        with tempfile.TemporaryDirectory() as d:
            for name, expected in (("findings-real-SEC.json", "real"), ("claims.json", None)):
                path = os.path.join(d, name)
                with open(path, "w") as fh:
                    json.dump({"findings": [_make_finding(_group="victim")]}, fh)
                loaded = findings_mod.load_findings([path])[0]
                self.assertEqual(expected, loaded.get("_group"))

    def test_cell_loader_uses_the_same_boundary_without_mutating_the_envelope(self):
        from unittest import mock
        import scripts.phases.review as review
        stamp = {"role": "domain_panel", "run_id": "run"}
        raw = _make_finding(_merged_ids=["SEC-victim"], _group="victim",
                            _panopticon={"role": "domain_advisor"},
                            provenance={"confirmed_by_model": "forged", "discovered_by": "reported"})
        payload = {"_panopticon": stamp, "findings": [raw]}
        with mock.patch.object(review, "_get_valid_cell_data", return_value=payload):
            loaded = review._load_cell_findings("/repo", {}, "real", "SEC")[0]
        self.assertFalse(any(k.startswith("_") for k in loaded))
        self.assertEqual({"discovered_by": "reported"}, loaded["provenance"])
        self.assertEqual(stamp, payload["_panopticon"])
        self.assertEqual("victim", raw["_group"])
        self.assertEqual("forged", raw["provenance"]["confirmed_by_model"])

    def test_agent_cannot_forge_tool_source(self):
        forged = {
            "id": "AG-001",
            "title": "forged",
            "severity": "CRITICAL",
            "confidence": "CERTAIN",
            "panel": "security",
            "category": "injection",
            "source": "tool:bandit",
            "location": {"file": "a.py", "line_start": 1},
        }
        with tempfile.TemporaryDirectory() as d:
            loaded = findings_mod.load_findings([self._agent_file(d, [forged])])
        self.assertNotIn("source", loaded[0])
        self.assertFalse(evidence_mod.is_tool_sourced(loaded[0]))

    def test_agent_cannot_forge_reinforced(self):
        forged = {
            "id": "AG-002",
            "title": "forged",
            "severity": "HIGH",
            "confidence": "CERTAIN",
            "panel": "security",
            "category": "injection",
            "reinforced": True,
            "location": {"file": "a.py", "line_start": 2},
        }
        with tempfile.TemporaryDirectory() as d:
            loaded = findings_mod.load_findings([self._agent_file(d, [forged])])
        self.assertNotIn("reinforced", loaded[0])

    def test_forged_finding_still_reaches_the_verify_queue(self):
        forged = {
            "id": "AG-003",
            "title": "forged",
            "severity": "CRITICAL",
            "confidence": "CERTAIN",
            "panel": "security",
            "category": "injection",
            "source": "tool:bandit",
            "reinforced": True,
            "location": {"file": "a.py", "line_start": 3},
        }
        with tempfile.TemporaryDirectory() as d:
            loaded = findings_mod.load_findings([self._agent_file(d, [forged])])
        entries, _ = evidence_mod.build_verify_queue(loaded)
        # forged finding is still queued (not dropped) -- but its supplied id is
        # replaced with a content-derived one, so it can't bind a foreign verdict
        # (#1109).
        self.assertEqual(len(entries), 1)
        self.assertNotEqual(entries[0]["finding"]["id"], "AG-003")
        self.assertTrue(findings_mod.ID_RE.match(entries[0]["finding"]["id"]))

    def test_real_tool_findings_keep_their_source(self):
        # ingest_tools output is not agent-authored and must be untouched.
        tool = {
            "id": "TL-001",
            "title": "real",
            "severity": "HIGH",
            "confidence": "CERTAIN",
            "panel": "security",
            "category": "injection",
            "source": "tool:semgrep",
            "location": {"file": "a.py", "line_start": 4},
            "provenance": {"discovered_by": "tool:semgrep", "confirmation_status": "TOOL"},
        }
        f = findings_mod.normalize_finding(dict(tool))
        self.assertTrue(evidence_mod.is_tool_sourced(f))

class TestToolFindingAggregation(unittest.TestCase):
    """41 identical rule hits should be one issue with many loci, not 41 issues."""

    def _hit(self, fid, line, rule="ACTIONS-PIN"):
        return {
            "id": fid,
            "title": "mutable tag",
            "severity": "MEDIUM",
            "confidence": "CERTAIN",
            "panel": "security",
            "category": "known_vulns",
            "source": "tool:semgrep",
            "tool_evidence": {"rule_id": rule},
            "location": {"file": ".github/workflows/ci.yml", "line_start": line},
            "provenance": {"discovered_by": "tool:semgrep", "confirmation_status": "TOOL"},
        }

    def test_same_rule_same_file_collapses_with_loci(self):
        out = findings_mod.aggregate_tool_findings(
            [self._hit("A-001", 13), self._hit("A-002", 20), self._hit("A-003", 31)]
        )
        self.assertEqual(len(out), 1)
        self.assertEqual(out[0]["location"]["line_start"], 13)
        self.assertEqual(len(out[0]["additional_loci"]), 2)
        self.assertEqual(out[0]["occurrences"], 3)

    def test_different_rules_stay_separate(self):
        out = findings_mod.aggregate_tool_findings(
            [self._hit("A-001", 13, "R1"), self._hit("A-002", 20, "R2")]
        )
        self.assertEqual(len(out), 2)

    def test_agent_findings_never_aggregated(self):
        a = {
            "id": "AG-001",
            "title": "x",
            "severity": "LOW",
            "confidence": "NOTE",
            "panel": "code",
            "category": "style",
            "location": {"file": "a.py", "line_start": 1},
        }
        b = dict(a, id="AG-002", location={"file": "a.py", "line_start": 2})
        self.assertEqual(len(findings_mod.aggregate_tool_findings([a, b])), 2)

    def _sarif_hit(
        self, fid, line, rule="B607", title="Starting a process with a partial executable path"
    ):
        """A SARIF-adapter finding: rule id lands in provenance, NOT tool_evidence."""
        return {
            "id": fid,
            "title": title,
            "severity": "LOW",
            "confidence": "CERTAIN",
            "panel": "security",
            "category": rule,
            "source": "tool:bandit",
            "location": {"file": "skill/scripts/orchestrator.py", "line_start": line},
            "provenance": {
                "discovered_by": "tool:bandit",
                "confirmed_by": "tool:bandit",
                "confirmation_status": "TOOL",
                "confirmation_reasoning": rule,
            },
        }

    def test_sarif_adapter_findings_aggregate_by_rule(self):
        # bandit/semgrep go through the SARIF path and emit no tool_evidence at
        # all; the rule id is in provenance.confirmation_reasoning. Keying only
        # on tool_evidence.rule_id silently skipped every SARIF finding, so one
        # rule firing 4x in one file stayed 4 issues instead of 1 with 4 loci.
        out = findings_mod.aggregate_tool_findings(
            [
                self._sarif_hit("BN-1", 129),
                self._sarif_hit("BN-2", 140),
                self._sarif_hit("BN-3", 149),
                self._sarif_hit("BN-4", 161),
            ]
        )
        self.assertEqual(len(out), 1)
        self.assertEqual(out[0]["occurrences"], 4)
        self.assertEqual(out[0]["location"]["line_start"], 129)
        self.assertEqual(len(out[0]["additional_loci"]), 3)

    def test_sarif_fingerprint_survives_a_tool_message_rewording(self):
        # Identity must key on the rule, not the scanner's prose — otherwise a
        # tool upgrade that rewords its message orphans every existing issue.
        a = evidence_mod.finding_fingerprint(self._sarif_hit("BN-1", 129))
        b = evidence_mod.finding_fingerprint(
            self._sarif_hit("BN-1", 129, title="Partial executable path used")
        )
        self.assertEqual(a, b)

    def test_an_agents_line_does_not_choose_the_hit_shown(self):
        # #3731: the survivor is the lowest line, whatever an agent flagged. It used
        # to sit on the agent's line, so that dedupe (which reinforces on an EXACT
        # (file, line) match) still paired the two. That let one cell's claim move a
        # scanner finding between lines, and so join two other findings on a line it
        # never touched. A claim on a later hit is its own finding now; a claim on
        # the first hit pairs as before.
        agent = {
            "id": "AG-001",
            "title": "agent claim",
            "severity": "HIGH",
            "confidence": "LIKELY",
            "panel": "security",
            "category": "known_vulns",
            "location": {"file": ".github/workflows/ci.yml", "line_start": 20},
        }
        aggregated = findings_mod.aggregate_tool_findings(
            [self._hit("A-001", 13), self._hit("A-002", 20), self._hit("A-003", 31), agent]
        )
        tool_survivor = [f for f in aggregated if f.get("id", "").startswith("A-")]
        self.assertEqual(len(tool_survivor), 1)
        self.assertEqual(tool_survivor[0]["occurrences"], 3)
        self.assertEqual(tool_survivor[0]["location"]["line_start"], 13)
        self.assertEqual([20, 31], [locus["line_start"]
                                    for locus in tool_survivor[0]["additional_loci"]])
        deduped, _ = corroborate_mod.prepare_findings(aggregated)
        self.assertEqual(2, len(deduped))
        self.assertFalse(any(f.get("reinforced") for f in deduped))
        # On the first hit, the pair is made as it always was.
        first = dict(agent, location=dict(agent["location"], line_start=13))
        deduped, _ = corroborate_mod.prepare_for_queue(
            [self._hit("A-001", 13), self._hit("A-002", 20), self._hit("A-003", 31), first])
        self.assertEqual([True], [f.get("reinforced") for f in deduped])

class TestShortTitle(unittest.TestCase):
    def test_long_tool_message_gets_a_short_title(self):
        long = (
            "This Dependabot configuration does not set a cooldown period. "
            "Newly published packages can be malicious or unstable. " + "x" * 400
        )
        f = findings_mod.normalize_finding(
            {
                "id": "SG-001",
                "title": long,
                "severity": "LOW",
                "confidence": "CERTAIN",
                "panel": "security",
                "category": "x",
                "location": {"file": "a.yml", "line_start": 1},
            }
        )
        self.assertLessEqual(len(f["short_title"]), 100)
        self.assertEqual(f["title"], " ".join(long.split()))
        self.assertTrue(f["short_title"].endswith("…"))

    def test_short_title_passes_through_unchanged(self):
        f = findings_mod.normalize_finding(
            {
                "id": "SG-002",
                "title": "Short and sweet",
                "severity": "LOW",
                "confidence": "CERTAIN",
                "panel": "code",
                "category": "x",
                "location": {"file": "a.py", "line_start": 1},
            }
        )
        self.assertEqual(f["short_title"], "Short and sweet")

class TestADocPathMustNameARealDocFile(unittest.TestCase):
    """#3207: the doc policy's INFO downgrade needs a path that names an
    existing regular file under the root, by that spelling and through no
    symlink. The issue's five rows, end to end through `synthesize.main`, plus
    the committed-symlink routes a hostile tree can plant."""

    CODE = "".join("x%d = %d\n" % (i, i) for i in range(20))

    def _tree(self, d):
        root = os.path.join(d, "target")
        os.makedirs(os.path.join(root, "docs"))
        os.makedirs(os.path.join(root, "real"))
        for rel in ("src.py", "docs/x.py", "real/y.py"):
            with open(os.path.join(root, rel), "w") as fh:
                fh.write(self.CODE)
        os.symlink(os.path.join("..", "src.py"), os.path.join(root, "docs", "link.py"))
        os.symlink("real", os.path.join(root, "specs"))          # a doc tree that is a link
        return root

    def _run(self, d, root, file):
        fp = os.path.join(d, "findings-g1-COD.json")
        with open(fp, "w") as fh:
            json.dump({"findings": [{
                "id": "COD-1", "title": "Unsafe deserializer executes code", "severity": "HIGH",
                "confidence": "CONFIRMED", "panel": "code", "category": "logic",
                "location": {"file": file, "line_start": 1}}]}, fh)
        out = os.path.join(d, "r.json")
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            rc = syn.main(["--repo", "--root", root, "--target", root, "--security", "standard",
                           "--fail-on", "high", "--gate-unverified", "--out", out, fp])
        with open(out) as fh:
            report = json.load(fh)
        return (report["findings"][0]["severity"], report["summary"]["gate"], rc,
                report["meta"]["coverage"]["doc_policy"])

    def test_only_a_real_in_tree_doc_file_borrows_the_doc_policy(self):
        for file, severity, gate, rc, declined in (
                ("docs/../src.py", "HIGH", "FAIL", 1, 1),     # resolves to root-level code
                ("docs/x.py/", "HIGH", "FAIL", 1, 1),         # not a file
                ("docs/missing.py", "HIGH", "FAIL", 1, 1),    # does not exist
                ("docs/link.py", "HIGH", "FAIL", 1, 1),       # a committed link to ../src.py
                ("specs/y.py", "HIGH", "FAIL", 1, 1),         # under a doc tree that is a link
                ("docs//x.py", "HIGH", "FAIL", 1, 1),         # an empty component
                ("src.py", "HIGH", "FAIL", 1, 0),             # control: code, no doc glob
                ("docs/x.py", "INFO", "PASS", 0, 0),          # control: a real doc file
                ("./docs/x.py", "INFO", "PASS", 0, 0)):       # norm_path's one collapse, kept
            with self.subTest(file=file), tempfile.TemporaryDirectory() as d, _chdir(d):
                sev, got_gate, got_rc, policy = self._run(d, self._tree(d), file)
                self.assertEqual((severity, gate, rc), (sev, got_gate, got_rc))
                self.assertEqual(declined, policy["not_a_doc_file"])
                self.assertEqual(int(severity == "INFO"), policy["downgraded"])

    def test_no_root_downgrades_nothing(self):
        # `--target unknown` (the parser's default) names no tree: fail closed
        f = {"severity": "HIGH", "title": "x", "category": "logic", "location": {"file": "docs/x.py"}}
        for root in (None, "unknown", "/nonexistent-%d" % os.getpid()):
            with self.subTest(root=root):
                g = dict(f)
                self.assertEqual({"downgraded": 0, "examples": [], "not_a_doc_file": 1},
                                 findings_mod.apply_doc_severity_policy([g], "standard", root=root))
                self.assertEqual("HIGH", g["severity"])

    def test_the_spelling_and_the_walk_are_both_required(self):
        with tempfile.TemporaryDirectory() as d:
            root = self._tree(d)
            os.makedirs(os.path.join(root, "docs", "sub"))
            for path, real in (("docs/x.py", True), ("docs/sub", False), (os.path.join(root, "docs/x.py"), False),
                               ("docs/./x.py", False), ("docs/link.py", False), ("specs/y.py", False),
                               ("docs/x.py/", False), ("docs/x.py\0", False)):    # a NUL is a ValueError
                with self.subTest(path=path):
                    self.assertIs(real, findings_mod._regular_file_in_tree(root, path))


class TestDocSeverityPolicy(unittest.TestCase):
    """#487: path-scoped, mode-gated, severity-only soft downgrade with a
    secrets carve-out -- disclosed, never silent, never upward."""

    def _f(self, file, sev="MEDIUM", category="structure", title="x", source=None):
        f = {
            "id": "D-1",
            "severity": sev,
            "panel": "code",
            "category": category,
            "title": title,
            "location": {"file": file, "line_start": 1},
        }
        if source:
            f["source"] = source
        return f

    def test_code_finding_under_doc_tree_downgrades_to_info(self):
        f = self._f("docs/superpowers/plans/x.md")
        with tempfile.TemporaryDirectory() as root:      # #3207: a doc file that is really there
            os.makedirs(os.path.join(root, "docs", "superpowers", "plans"))
            open(os.path.join(root, "docs", "superpowers", "plans", "x.md"), "w").close()
            res = findings_mod.apply_doc_severity_policy([f], "standard", root=root)
        self.assertEqual(f["severity"], "INFO")
        self.assertEqual(f["doc_policy"], {"downgraded_from": "MEDIUM"})
        self.assertEqual(res["downgraded"], 1)
        self.assertEqual(res["examples"][0]["file"], "docs/superpowers/plans/x.md")

    def test_secret_finding_keeps_severity(self):
        f = self._f(
            "docs/plan.md",
            sev="CRITICAL",
            title="Hardcoded API key pasted into plan",
            category="secrets",
        )
        res = findings_mod.apply_doc_severity_policy([f], "standard")
        self.assertEqual(f["severity"], "CRITICAL")
        self.assertEqual(res["downgraded"], 0)

    def test_redteam_mode_is_a_full_bypass(self):
        f = self._f("docs/plan.md")
        res = findings_mod.apply_doc_severity_policy([f], "redteam")
        self.assertIsNone(res)
        self.assertEqual(f["severity"], "MEDIUM")

    def test_non_doc_path_untouched_and_info_never_touched(self):
        a = self._f("skill/scripts/synthesize.py")
        b = self._f("docs/x.md", sev="INFO")
        res = findings_mod.apply_doc_severity_policy([a, b], "standard")
        self.assertEqual(a["severity"], "MEDIUM")
        self.assertNotIn("doc_policy", b)
        self.assertEqual(res["downgraded"], 0)

    def test_main_wires_policy_and_discloses(self):

        with tempfile.TemporaryDirectory() as d, _chdir(d):
            fp = os.path.join(d, "findings-g1-COD.json")
            with open(fp, "w") as fh:
                json.dump(
                    {
                        "findings": [
                            {
                                "id": "A-1",
                                "title": "hardcoded path",
                                "severity": "MEDIUM",
                                "confidence": "POSSIBLE",
                                "panel": "code",
                                "category": "structure",
                                "location": {"file": "docs/plans/roadmap.md", "line_start": 3},
                            }
                        ]
                    },
                    fh,
                )
            # #3207: `--target src` is the root the policy looks under; the doc file is real
            os.makedirs(os.path.join(d, "src", "docs", "plans"))
            open(os.path.join(d, "src", "docs", "plans", "roadmap.md"), "w").close()
            out = os.path.join(d, "r.json")
            err = io.StringIO()
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err):
                rc = syn.main(["--repo", "--target", "src", "--out", out, fp])
            self.assertEqual(rc, 0)
            self.assertIn("soft-downgraded", err.getvalue())
            with open(out) as fh:
                report = json.load(fh)
            self.assertEqual(report["meta"]["coverage"]["doc_policy"]["downgraded"], 1)
            f = report["findings"][0]
            self.assertEqual(f["severity"], "INFO")
            self.assertEqual(f["doc_policy"]["downgraded_from"], "MEDIUM")

class TestPathVariantClustering(unittest.TestCase):
    """#977: dedupe/corroboration/aggregation key on evidence.norm_path, so
    a cosmetic `./` prefix never splits a cluster and silently costs a finding
    its reinforcement. Literal backslashes name distinct files (#2988)."""

    def _agent(self, fid, file, line, panel="security", category="sql-injection"):
        return {
            "id": fid,
            "title": fid,
            "severity": "HIGH",
            "confidence": "LIKELY",
            "panel": panel,
            "category": category,
            "source": "agent:security-reviewer",
            "location": {"file": file, "line_start": line},
        }

    def _tool(self, fid, file, line, rule="B608"):
        return {
            "id": fid,
            "title": fid,
            "severity": "HIGH",
            "confidence": "CERTAIN",
            "panel": "security",
            "category": "sql-injection",
            "source": "tool:semgrep",
            "tool_evidence": {"rule_id": rule},
            "location": {"file": file, "line_start": line},
        }

    def test_dedupe_merges_dot_slash_variant(self):
        out = corroborate_mod.dedupe(
            [self._agent("SE-001", "./src/auth.py", 10), self._tool("SG-001", "src/auth.py", 10)]
        )
        self.assertEqual(len(out), 1)
        self.assertTrue(out[0].get("reinforced"))

    def test_dedupe_keeps_literal_backslash_path_distinct(self):
        out = corroborate_mod.dedupe(
            [self._agent("SE-001", "src/auth.py", 10), self._tool("SG-001", "src\\auth.py", 10)]
        )
        self.assertEqual(len(out), 2)
        self.assertFalse(any(f.get("reinforced") for f in out))

    def test_corroboration_across_path_variants(self):
        a = self._agent("SE-001", "./app/resolver.py", 42)
        b = self._agent("TS-001", "app/resolver.py", 43, panel="test", category="test-coverage")
        integration = corroborate_mod.cross_panel_corroboration([a, b])
        self.assertEqual(len(integration), 1)
        self.assertTrue(a.get("corroborated"))
        self.assertTrue(b.get("corroborated"))

    def test_aggregate_lowest_line_wins_whatever_an_agent_flagged(self):
        # The agent flagged ./f.py:10; the tool's rule hit f.py:5 and f.py:10.
        # #3731: the lowest line is the primary, however the agent spelled the
        # path. (The agent-corroborated locus used to win, across spellings too.)
        for spelled in ("./f.py", "f.py"):
            agent = self._agent("SE-001", spelled, 10)
            tools = [self._tool("SG-001", "f.py", 5), self._tool("SG-002", "f.py", 10)]
            out = findings_mod.aggregate_tool_findings([agent] + tools)
            merged = [f for f in out if evidence_mod.is_tool_sourced(f)]
            self.assertEqual(len(merged), 1)
            self.assertEqual(merged[0]["location"]["line_start"], 5)

class TestThePreparedList(unittest.TestCase):
    """#3739: `prepared_list` is the one list a run judges. Synthesis and the driver's
    tool-verify queue both start from it (`tests/test_driver_tool_verify.py` runs the
    two end to end). Here: what is in it, and in which order it is made."""

    TOOL = {"source": "tool:semgrep", "severity": "HIGH", "title": "tool hit",
            "tool_evidence": {"tool": "semgrep", "rule_id": "r.1"},
            "location": {"file": "docs/guide.py", "line_start": 1},
            "panel": "security", "category": "injection", "confidence": "LIKELY"}

    def _tree(self, d, findings):
        os.makedirs(os.path.join(d, "docs"))
        with open(os.path.join(d, "docs", "guide.py"), "w") as fh:
            fh.write("x = 1\n")
        path = os.path.join(d, "findings-g1-COD.json")
        with open(path, "w") as fh:
            json.dump({"findings": findings}, fh)
        return path

    def test_the_reviewers_files_then_the_tool_findings_then_the_policy_then_the_floor(self):
        with tempfile.TemporaryDirectory() as d:
            path = self._tree(d, [_make_finding(severity="HIGH", id="CD-001", title="kept"),
                                  _make_finding(severity="LOW", id="CD-002", title="low")])
            seen = []

            def enrich(loaded, catalog, epss_enabled=False):
                # After the load, before the policy and the floor: every finding, as written.
                seen.append(([(f["title"], f["severity"]) for f in loaded], epss_enabled))

            with mock.patch.object(findings_mod.citations, "enrich_citations", enrich):
                findings, doc_policy, catalog = findings_mod.prepared_list(
                    [path], [dict(self.TOOL)], "standard", "medium", root=d)
                findings_mod.prepared_list([path], [], "standard", "all", root=d, epss=True)
            self.assertEqual([([("kept", "HIGH"), ("low", "LOW"), ("tool hit", "HIGH")], False),
                              ([("kept", "HIGH"), ("low", "LOW")], True)], seen)
            self.assertIn("CWE-79", json.dumps(catalog))
            # The docs policy lowered the tool finding to INFO first, so the floor drops
            # it with the LOW: the floor reads the severity the report would publish.
            self.assertEqual(["kept"], [f["title"] for f in findings])
            self.assertEqual((1, [{"file": "docs/guide.py", "from": "HIGH"}]),
                             (doc_policy["downgraded"], doc_policy["examples"]))
            # No floor: all three, the tool finding normalized and lowered.
            findings, _policy, _catalog = findings_mod.prepared_list(
                [path], [dict(self.TOOL)], "standard", None, root=d)
            self.assertEqual([("kept", "HIGH"), ("low", "LOW"), ("tool hit", "INFO")],
                             [(f["title"], f["severity"]) for f in findings])
            self.assertEqual("tool hit", findings[2]["title"])
            self.assertTrue(all("citation_quality" in f for f in findings))      # enriched
            # Redteam: the policy is not applied, and says so with None.
            findings, policy, _catalog = findings_mod.prepared_list(
                [path], [dict(self.TOOL)], "redteam", "high", root=d)
            self.assertIsNone(policy)
            self.assertEqual([("kept", "HIGH"), ("tool hit", "HIGH")],
                             [(f["title"], f["severity"]) for f in findings])
            # The globs and the root are the caller's: with no file under the root the
            # path names no doc, and with other globs it is not under one.
            for more in ({"root": os.path.join(d, "elsewhere")}, {"root": d, "doc_globs": ["man/*"]}):
                findings, _policy, _catalog = findings_mod.prepared_list(
                    [path], [dict(self.TOOL)], "standard", "high", **more)
                self.assertEqual(["kept", "tool hit"], [f["title"] for f in findings], more)

    def test_synthesis_prepares_exactly_this_list(self):
        with tempfile.TemporaryDirectory() as d:
            path = self._tree(d, [_make_finding(severity="HIGH", id="CD-001", title="kept",
                                                citations={"cwe": ["CWE-79"]}),
                                  _make_finding(severity="LOW", id="CD-002", title="low")])
            # (The tool finding is under a doc tree and published INFO, so a floor
            # leaves it out with the LOW; the HIGH goes too under `critical`.)
            for severity, left_out in (("all", None), ("medium", 2), ("critical", 3)):
                with self.subTest(severity=severity):
                    args = _cli_args(files=[path], severity=severity, root=d)
                    said = io.StringIO()
                    with contextlib.redirect_stderr(said):
                        prepared, doc_policy, catalog, floor = findings_mod.FindingSet.prepare(
                            args, [dict(self.TOOL)], "standard")
                        shared, shared_policy, shared_catalog = findings_mod.prepared_list(
                            [path], [dict(self.TOOL)], "standard", severity, root=d)
                    self.assertEqual((shared, shared_policy, shared_catalog),
                                     (prepared, doc_policy, catalog))
                    # #3880: and what the floor left out, for the report and on stderr.
                    self.assertEqual(
                        left_out and {"level": severity.upper(), "left_out": left_out,
                                      "claimed_at_or_above": 0}, floor)
                    self.assertEqual(
                        bool(left_out),
                        "published below --severity %s left out of the report" % severity
                        in said.getvalue())
            # Its own `--doc-paths` and `--epss` reach the shared list too.
            args = _cli_args(files=[path], severity="high", root=d, doc_paths=["man/*"])
            with contextlib.redirect_stderr(io.StringIO()):
                prepared, doc_policy, _catalog, _floor = findings_mod.FindingSet.prepare(
                    args, [dict(self.TOOL)], "standard")
            self.assertEqual((["kept", "tool hit"], 0), (
                [f["title"] for f in prepared], doc_policy["downgraded"]))
            with mock.patch.object(findings_mod.citations, "enrich_citations") as enrich:
                findings_mod.FindingSet.prepare(_cli_args(files=[path], root=d, epss=True),
                                                [], "standard")
            self.assertIs(True, enrich.call_args.kwargs["epss_enabled"])

    def test_the_floor(self):
        by_level = [_make_finding(severity=level, title=level)
                    for level in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")]
        for severity, kept in ((None, 5), ("", 5), ("all", 5), ("ALL", 5), ("critical", 1),
                               ("high", 2), ("HIGH", 2), ("medium", 3), ("Medium", 3)):
            with self.subTest(severity=severity):
                for bundle in (None, ocrdb.load_bundle()):       # no code: as written
                    out = findings_mod.above_severity_floor(by_level, severity, bundle)
                    self.assertEqual([f["title"] for f in by_level[:kept]],
                                     [f["title"] for f in out])
        for unknown in ("severe", "none", "al"):
            with self.subTest(unknown=unknown), self.assertRaises(ValueError):
                findings_mod.above_severity_floor(by_level, unknown, None)

    def test_the_floor_reads_the_severity_that_would_be_published(self):
        """#3880. The floor is the minimum severity to include in the report, and it
        read the severity claimed, before the override discipline moved it. On the
        shipped catalog `SEC-A2A` defaults to CRITICAL, `SEC-A1A` to HIGH and
        `COD-A1A` to MEDIUM."""
        bundle = ocrdb.load_bundle()
        rung = {"reason": "any client can reach it", "rung": "raise_when[0]"}
        lowered = {"reason": "test-or-fixture-scope: only the fixture's own file"}

        def kept(floor, claim):
            return bool(findings_mod.above_severity_floor([_make_finding(**claim)], floor, bundle))
        for claim, published, floors in (
                # Raised: filed LOW, published at the default.
                (dict(code="SEC-A2A", severity="LOW"), "CRITICAL", "medium high critical"),
                (dict(code="SEC-A2A", severity="LOW", severity_override={}),
                 "CRITICAL", "medium high critical"),
                (dict(code="SEC-A1A", severity="LOW"), "HIGH", "medium high"),
                # Lowered: filed CRITICAL, published at the default or the cited rung.
                (dict(code="COD-A1A", severity="CRITICAL"), "MEDIUM", "medium"),
                (dict(code="COD-A1A", severity="CRITICAL", severity_override=rung),
                 "HIGH", "medium high"),
                # A lowering that stands is published LOW, and no floor keeps it.
                (dict(code="SEC-A2A", severity="LOW", severity_override=lowered), "LOW", ""),
                # A scanner's finding is published as reported, whatever its code.
                (dict(code="SEC-A2A", severity="LOW", source="tool:semgrep"), "LOW", ""),
                (dict(code="COD-A1A", severity="CRITICAL", source="tool:semgrep"),
                 "CRITICAL", "medium high critical"),
                # With no code, or one the catalog does not hold: as written.
                (dict(severity="HIGH"), "HIGH", "medium high"),
                (dict(code="SEC-Z9Z", severity="LOW"), "LOW", "")):
            with self.subTest(claim=claim):
                finding = _make_finding(**claim)
                self.assertEqual(published, codes_mod.severity_after_discipline(finding, bundle))
                self.assertEqual(floors.split(),
                                 [floor for floor in ("medium", "high", "critical")
                                  if kept(floor, claim)])
                self.assertTrue(kept("all", claim))
        # With no catalog there is nothing to publish it by: as written.
        raised = _make_finding(title="t", code="SEC-A2A", severity="LOW")
        self.assertEqual([], findings_mod.above_severity_floor([raised], "medium", None))
        # A severity nobody could read is CRITICAL (#3860), and the doc-tree policy's
        # INFO is what is published (#3863): the floor reads both as they stand.
        unread = findings_mod.normalize_finding(
            {"code": "COD-A1A", "severity": "SEVERE", "title": "t", "description": "d",
             "location": {"file": "a.py", "line_start": 1}})
        self.assertEqual([unread], findings_mod.above_severity_floor([unread], "critical", bundle))
        doc = _make_finding(title="t", code="SEC-A2A", severity="INFO",
                            **{findings_mod.DOC_TREE_FIELD: True})
        self.assertEqual([], findings_mod.above_severity_floor([doc], "medium", bundle))

    def test_the_floor_reads_the_severity_after_the_domain_ceiling_too(self):
        """The published severity is the whole of `severity_after_discipline`: the
        range rule and then the domain ceiling (#3754). On a catalog with no ranges a
        TST claim at CRITICAL with a reason keeps CRITICAL under the range rule and is
        published HIGH by the ceiling. Read before the ceiling, a floor of CRITICAL
        kept a finding the report shows at HIGH."""
        no_ranges = shipped_catalog_with_ranges_stripped()
        claim = _make_finding(code="TST-A1B", severity="CRITICAL",
                              severity_override={"reason": "it guards the release"})
        self.assertEqual(("CRITICAL", "HIGH"),
                         (codes_mod._within_range(claim, no_ranges),
                          codes_mod.severity_after_discipline(claim, no_ranges)))
        self.assertEqual(1, codes_mod.published_rank(claim, no_ranges))      # HIGH
        self.assertEqual([], findings_mod.above_severity_floor([claim], "critical", no_ranges))
        self.assertEqual([claim], findings_mod.above_severity_floor([claim], "high", no_ranges))

    def test_what_the_floor_left_out_is_counted(self):
        """#3880. `meta.coverage.severity_floor`: how many findings the floor left out,
        and how many of those were filed at or above it and are published below it. A
        claim the rules lower is not in the report now, and the report says how many."""
        bundle = ocrdb.load_bundle()
        loaded = [_make_finding(title="raised", code="SEC-A2A", severity="LOW"),         # CRITICAL
                  _make_finding(title="lowered", code="COD-A1A", severity="CRITICAL"),   # MEDIUM
                  _make_finding(title="low", severity="LOW"),
                  _make_finding(title="tool", severity="LOW", source="tool:semgrep")]
        for severity, kept, counts in (
                ("high", ["raised"], (3, 1)),            # the lowered one was filed above it
                ("HIGH", ["raised"], (3, 1)),
                ("medium", ["raised", "lowered"], (2, 0)),
                ("critical", ["raised"], (3, 1))):
            with self.subTest(severity=severity):
                out = findings_mod.above_severity_floor(loaded, severity, bundle)
                self.assertEqual(kept, [f["title"] for f in out])
                self.assertEqual({"level": severity.upper(), "left_out": counts[0],
                                  "claimed_at_or_above": counts[1]},
                                 findings_mod.floor_disclosure(loaded, out, severity))
        for none in (None, "", "all", "ALL"):
            self.assertIsNone(findings_mod.floor_disclosure(loaded, loaded, none))
        # Nothing left out is still said, as a count of none.
        self.assertEqual({"level": "MEDIUM", "left_out": 0, "claimed_at_or_above": 0},
                         findings_mod.floor_disclosure(loaded[:1], loaded[:1], "medium"))

    def test_the_prepared_list_applies_the_floor_on_the_catalog_it_is_given(self):
        """One catalog for the doc-tree policy and the floor: the run's, handed in.
        Left out, the vendored one is read, once."""
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "findings-app-SEC.json")
            with open(path, "w", encoding="utf-8") as fh:
                json.dump({"findings": [
                    {"domain": "SEC", "code": "SEC-A2A", "severity": "LOW", "title": "raised",
                     "description": "x", "location": {"file": "a.py", "line_start": 1}}]}, fh)
            real, reads = ocrdb.load_bundle, []

            def load(path=None):
                reads.append(path)
                return real(path)
            with mock.patch.object(ocrdb, "load_bundle", load):
                for bundle, titles, expected_reads in ((real(), ["raised"], 0),
                                                       (None, [], 0),
                                                       (findings_mod.LOAD, ["raised"], 1)):
                    del reads[:]
                    findings, _policy, _catalog = findings_mod.prepared_list(
                        [path], [], "standard", "medium", root=d, bundle=bundle)
                    self.assertEqual(titles, [f["title"] for f in findings])
                    self.assertEqual(expected_reads, len(reads))


class FindingSetLoaderTest(unittest.TestCase):
    """WS-0 S3: FindingSet.load = files + tool findings + enrichment + policy +
    severity floor + verdicts, in main()'s original order."""

    def _write_findings(self, d, findings):
        p = os.path.join(d, "findings-g1-COD.json")
        with open(p, "w") as fh:
            json.dump({"findings": findings}, fh)
        return p

    def test_loads_files_and_normalizes_tool_findings(self):
        with tempfile.TemporaryDirectory() as d:
            p = self._write_findings(d, [_make_finding(severity="HIGH", id="CD-001")])
            tf = {"tool": "semgrep", "rule_id": "r.1", "severity": "MEDIUM",
                  "title": "tool hit", "location": {"file": "b.py", "line_start": 1},
                  "panel": "security", "category": "injection", "confidence": "LIKELY"}
            with contextlib.redirect_stdout(io.StringIO()):
                fs = findings_mod.FindingSet.load(_cli_args(files=[p]), [tf], "standard", None)
            self.assertEqual(len(fs.findings), 2)
            self.assertEqual(fs.findings[1]["title"], "tool hit")
            self.assertFalse(fs.verdicts_supplied)
            self.assertEqual(fs.verdicts, {})
            self.assertEqual(fs.verdict_unloadable, [])
            self.assertIsNone(fs.verdict_run_id)
            self.assertIsNotNone(fs.catalog)

    def test_epss_cache_is_operator_state_not_a_target_cwd_plant(self):
        cve = "CVE-2023-1234"

        def entry(score):
            return {"cve": cve, "score": score, "percentile": score,
                    "as_of": "2026-07-20", "source": "FIRST.org"}

        with tempfile.TemporaryDirectory() as target, \
                tempfile.TemporaryDirectory() as state:
            findings_path = self._write_findings(
                target, [_make_finding(citations={"cve": [cve]})])
            planted_dir = os.path.join(target, ".panopticon")
            os.makedirs(planted_dir)
            with open(os.path.join(planted_dir, "epss-cache.json"), "w",
                      encoding="utf-8") as fh:
                json.dump({cve: entry(0.99)}, fh)
            with open(os.path.join(state, "epss-cache.json"), "w",
                      encoding="utf-8") as fh:
                json.dump({cve: entry(0.42)}, fh)

            with mock.patch.dict(os.environ, {"PANOPTICON_STATE_DIR": state}), \
                    _chdir(target):
                prepared = findings_mod.FindingSet.prepare(
                    _cli_args(files=[findings_path], target=target, epss=True),
                    [], "standard")

        self.assertEqual(prepared[0][0]["citations"]["epss"][0]["score"], 0.42)

    def test_severity_floor_and_run_id_are_applied(self):
        with tempfile.TemporaryDirectory() as d:
            p = self._write_findings(d, [_make_finding(severity="HIGH", id="CD-001"),
                                         _make_finding(severity="LOW", id="CD-002")])
            with contextlib.redirect_stdout(io.StringIO()):
                fs = findings_mod.FindingSet.load(_cli_args(files=[p], severity="high"),
                                                  [], "standard", "run-9")
            self.assertEqual([f["severity"] for f in fs.findings], ["HIGH"])
            self.assertEqual(fs.verdict_run_id, "run-9")

    def test_verdicts_dir_is_read_once_and_unloadable_deduped(self):
        with tempfile.TemporaryDirectory() as d:
            p = self._write_findings(d, [_make_finding(severity="HIGH", id="CD-001")])
            vd = os.path.join(d, "verdicts")
            os.makedirs(vd)
            with open(os.path.join(vd, "broken.json"), "w") as fh:
                fh.write("{broken")
            with contextlib.redirect_stdout(io.StringIO()), \
                    contextlib.redirect_stderr(io.StringIO()):
                fs = findings_mod.FindingSet.load(_cli_args(files=[p], verdicts_dir=vd),
                                                  [], "standard", None)
            self.assertTrue(fs.verdicts_supplied)
            # both loaders trip over the same file; it is reported once (#938)
            self.assertEqual([u["file"] for u in fs.verdict_unloadable], ["broken.json"])


class TestATitleIsRedactedBeforeItIsCut(unittest.TestCase):
    """#2971: `short_title` (100) and the bounded `title` (inert_text, 2000) were
    cut from the RAW title; a credential across either cut left a prefix no
    pattern recognises, published in report.json and the X0X. Fake tokens are
    built here at run time, never written in the repo."""

    @staticmethod
    def secret(n=16, seed=2971):
        import random
        import string
        return "".join(random.Random(seed).choices(string.ascii_uppercase + string.digits, k=n))

    def key(self):
        return "AKIA" + self.secret()           # redact masks the whole shape

    def pem(self):
        body = self.secret(48, seed=7)
        return ("-----BEGIN " + "RSA PRIVATE" + " KEY-----\n" + body + "\n-----END " + "RSA PRIVATE" + " KEY-----",
                body)

    def assert_no_window(self, secret, *texts):
        for text in texts:
            for i in range(len(secret) - 7):
                self.assertNotIn(secret[i:i + 8], text)

    def normalized(self, title):
        return findings_mod.normalize_finding({"id": "F-1", "code": "SEC-X0X", "severity": "HIGH",
                                               "title": title, "description": "d",
                                               "location": {"file": "a.py", "line_start": 1}})

    def test_a_key_across_the_short_title_cut_leaves_no_prefix(self):
        for before in (8, 12, 16):
            with self.subTest(secret_chars_before_the_cut=before):
                lead = "x" * (findings_mod.SHORT_TITLE_MAX - 1 - 4 - before)
                f = self.normalized(lead + self.key() + " tail")
                self.assert_no_window(self.secret(), f["short_title"], f["title"])

    def test_a_key_across_the_title_bound_leaves_no_prefix(self):
        import scripts.tools.base as tool_base
        lead = "x" * (tool_base.INERT_TEXT_MAX - 4 - 10)
        f = self.normalized(lead + self.key() + " tail")
        self.assert_no_window(self.secret(), f["title"], f["short_title"])

    def test_a_pem_block_ending_past_the_cut_keeps_no_body(self):
        block, body = self.pem()
        f = self.normalized("key: " + block)
        self.assert_no_window(body, f["short_title"], f["title"])

    def test_an_unterminated_pem_header_keeps_no_tail(self):
        block, body = self.pem()
        f = self.normalized("key: " + block.split("\n-----END")[0])
        self.assert_no_window(body, f["short_title"], f["title"])

    def test_the_x0x_summary_and_name_read_the_redacted_short_title(self):
        import scripts.x0x_report as x0x
        lead = "x" * (findings_mod.SHORT_TITLE_MAX - 1 - 4 - 12)
        f = dict(self.normalized(lead + self.key() + " tail"), domain="SEC")
        cand = x0x.build_candidates([f])[0]
        self.assert_no_window(self.secret(), cand["summary"], cand.get("proposed_name", ""))

    def test_an_ordinary_title_is_unchanged(self):
        self.assertEqual("plain title", self.normalized("plain title")["short_title"])

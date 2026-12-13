"""#3862: bundler-audit's text report is read in full, or the capture fails.

The text reader was one regular expression searched for anywhere in the capture.
What it did not match it did not see, so output nobody could read (a torn block, an
error message, colour codes and nothing else) held no advisory and counted as a
clean scan: capture `empty`, gate PASS, coverage certified, exit 0.

Only two things are a reading now: the formatter's clean line alone, and complete
advisory blocks closed by its other last line. The formats here are the ones
`lib/bundler/audit/cli/formats/text.rb` prints at v0.9.3, the release the tools
image pins. Fixtures only: no scanner runs.
"""

import json
import unittest

import scripts.ingest_tools as ingest_tools
import scripts.security_gate as gate
import scripts.tools.base as base
import scripts.tools.bundler_audit as ba
from tests._test_helpers import first
from tests.test_ansi_in_capture import _Capture

TOOL, CAPTURE = "bundler-audit", "bundler-audit.json"
TEXT = "bundler-audit text report: "

#: One advisory as 0.9.3 prints it: every field, then a blank line.
BLOCK = """\
Name: rack
Version: 1.0.0
CVE: CVE-2099-1
GHSA: GHSA-2345-6789-cfgh
Criticality: High
URL: https://example.test/advisory
Title: affected
Solution: update to '>= 2.0'

"""
SECOND = """\
Name: nokogiri
Version: 1.10.9
GHSA: GHSA-7553-jr98-vx47
Criticality: Medium
URL: https://example.test/second
Title: also affected
Solution: remove or disable this gem until a patch is available!

"""
FOUND = "Vulnerabilities found!\n"
CLEAN = "No vulnerabilities found\n"
REPORT = BLOCK + FOUND
#: The issue's torn block.
TORN = "Name: rack\nVersion: 1.0.0\nCVE: CVE-2099-1\nCriticality: High\n"
#: The scanner's own error text for a lockfile it cannot find.
NO_LOCKFILE = 'Could not find "Gemfile.lock" in "/work/target"\n'
#: The same report as Thor's colour shell writes it.
COLOURED = (REPORT.replace("Name: ", "\x1b[31mName: \x1b[0m")
            .replace("Criticality: High", "\x1b[31mCriticality: \x1b[0m\x1b[31m\x1b[1mHigh\x1b[0m")
            .replace("Vulnerabilities found!", "\x1b[31mVulnerabilities found!\x1b[0m"))


def _without(label):
    """`BLOCK` with one of its lines left out."""
    kept = [line for line in BLOCK.splitlines(keepends=True) if not line.startswith(label + ":")]
    assert len(kept) == len(BLOCK.splitlines()) - 1, label
    return "".join(kept)


def _refusal(text):
    """The reason the adapter refuses `text` with."""
    try:
        ba.BundlerAuditAdapter().parse(text.encode("utf-8"), "g1")
    except ValueError as refused:
        return str(refused)
    return None


class TestOnlyAWholeReportIsAReading(unittest.TestCase):
    """The adapter alone: what it reads, and the reason it gives for the rest."""

    #: capture -> the reason, after "bundler-audit text report: ".
    REFUSED = {
        # The issue's three.
        TORN: "the advisory at line 1 is not complete: the line after the last should be `URL:`",
        "Authentication failed: bad credentials for gems.example.test\n":
            "line 1 is not a line of a bundler-audit report",
        "\x1b[31m\x1b[0m\n\x1b[1m\n": "it holds no line at all",
        # Nothing, and nothing but blank lines.
        "": "it holds no line at all",
        "\n \n\t\n": "it holds no line at all",
        # The scanner's own error text.
        NO_LOCKFILE: "line 1 is not a line of a bundler-audit report",
        # Complete blocks with no last line: cut short between two advisories.
        BLOCK: "it does not end with `Vulnerabilities found!` or `No vulnerabilities found`, "
               "so it was cut short or is not a report",
        BLOCK + SECOND: "it does not end with `Vulnerabilities found!` or `No vulnerabilities "
                        "found`, so it was cut short or is not a report",
        # A last line that does not agree with what stands before it.
        BLOCK + CLEAN: "it says `No vulnerabilities found` after 1 advisory block(s)",
        FOUND: "it says `Vulnerabilities found!` and holds no advisory",
        # Anything after the last line, another report included.
        CLEAN + "warning: something else\n":
            "line 2 follows the report's last line (`No vulnerabilities found`)",
        CLEAN + CLEAN: "line 2 follows the report's last line (`No vulnerabilities found`)",
        REPORT + BLOCK: "line 11 follows the report's last line (`Vulnerabilities found!`)",
        # A line that is no line of a report: before, between and after blocks.
        "Updating ruby-advisory-db ...\n" + CLEAN: "line 1 is not a line of a bundler-audit report",
        BLOCK + "fatal: unable to access the advisory database\n" + SECOND + FOUND:
            "line 10 is not a line of a bundler-audit report",
        BLOCK + "Traceback (most recent call last):\n":
            "line 10 is not a line of a bundler-audit report",
        # The clean line is that line and nothing else.
        "no vulnerabilities found\n": "line 1 is not a line of a bundler-audit report",
        "No vulnerabilities found, but 3 gems were not checked\n":
            "line 1 is not a line of a bundler-audit report",
        "  No vulnerabilities found\n": "line 1 is not a line of a bundler-audit report",
        "﻿" + CLEAN: "line 1 is not a line of a bundler-audit report",
        # A torn second block, with a whole first one.
        BLOCK + "Name: nokogiri\nVersion: 1.10.9\n" + FOUND:
            "the advisory at line 10 is not complete: line 12 should be `Criticality:`",
        # A field with nothing in it, fields out of order, and one given twice.
        BLOCK.replace("Title: affected", "Title:") + FOUND:
            "the advisory at line 1 is not complete: `Title:` on line 7 has no value",
        BLOCK.replace("Name: rack\nVersion: 1.0.0\n", "Version: 1.0.0\nName: rack\n") + FOUND:
            "line 1 is not a line of a bundler-audit report",
        BLOCK.replace("CVE: CVE-2099-1\n", "CVE: CVE-2099-1\nCVE: CVE-2099-2\n") + FOUND:
            "the advisory at line 1 is not complete: line 4 should be `Criticality:`",
        # A blank line inside a block.
        BLOCK.replace("Criticality: High\n", "Criticality: High\n\n") + FOUND:
            "the advisory at line 1 is not complete: line 6 should be `URL:`",
        # `--verbose` prints a description where the title stands. Not asked for.
        BLOCK.replace("Title: affected\n", "Description:\n\n  affected, at length\n\n") + FOUND:
            "the advisory at line 1 is not complete: line 7 should be `Title:`",
        # bundler-audit 0.7's block, which has `Advisory:` and no `CVE:` or `GHSA:`.
        BLOCK.replace("CVE: CVE-2099-1\nGHSA: GHSA-2345-6789-cfgh\n", "Advisory: CVE-2099-1\n")
        + FOUND: "the advisory at line 1 is not complete: line 3 should be `Criticality:`",
        # A result the text reader makes no finding of is not dropped unsaid.
        "Insecure Source URI found: http://gems.example.test/\n" + FOUND:
            "line 1 is an insecure-source warning, which this reader does not turn into a "
            "finding; ask bundler-audit for `--format json`",
        BLOCK + "Insecure Source URI found: git://example.test/x.git\n" + FOUND:
            "line 10 is an insecure-source warning, which this reader does not turn into a "
            "finding; ask bundler-audit for `--format json`",
    }

    def test_each_capture_that_is_no_whole_report_is_refused_with_its_reason(self):
        for text, why in self.REFUSED.items():
            with self.subTest(capture=text[:60]):
                self.assertEqual(TEXT + why, _refusal(text))

    def test_a_block_missing_any_line_the_formatter_always_prints_is_refused(self):
        after = {"Name": None, "Version": 2, "Criticality": 5, "URL": 6, "Title": 7, "Solution": 8}
        for label, line in after.items():
            with self.subTest(missing=label):
                why = _refusal(_without(label) + FOUND)
                if label == "Name":
                    # With no `Name:` nothing starts a block.
                    self.assertEqual(TEXT + "line 1 is not a line of a bundler-audit report", why)
                else:
                    self.assertEqual(TEXT + "the advisory at line 1 is not complete: line %d "
                                     "should be `%s:`" % (line, label), why)

    def test_the_clean_line_alone_is_a_clean_report(self):
        for text in (CLEAN, CLEAN.strip(), "\n" + CLEAN + "\n", "No vulnerabilities found\r\n",
                     "\x1b[32mNo vulnerabilities found\x1b[0m\n"):
            with self.subTest(capture=text):
                self.assertEqual([], ba.BundlerAuditAdapter().parse(text.encode("utf-8"), "g1"))

    def test_a_whole_report_keeps_every_advisory(self):
        adapter = ba.BundlerAuditAdapter()
        for text in (BLOCK + SECOND + FOUND, (BLOCK + SECOND + FOUND).replace("\n", "\r\n"),
                     COLOURED.replace(FOUND.strip(), SECOND + FOUND.strip())):
            with self.subTest(capture=text[:20]):
                rack, nokogiri = adapter.parse(text.encode("utf-8"), "g1")
                self.assertEqual("rack 1.0.0: affected", rack["title"])
                self.assertEqual("HIGH", rack["severity"])
                self.assertEqual(["CVE-2099-1"], rack["citations"]["cve"])
                self.assertEqual(["https://example.test/advisory"], rack["references"])
                self.assertEqual("Upgrade: update to '>= 2.0'", rack["remediation"])
                self.assertEqual({"rule_id": "CVE-2099-1", "package_name": "rack",
                                  "vulnerable_versions": "1.0.0",
                                  "advisory_url": "https://example.test/advisory"},
                                 rack["tool_evidence"])
                self.assertEqual("nokogiri 1.10.9: also affected", nokogiri["title"])
                self.assertEqual("MEDIUM", nokogiri["severity"])
                self.assertEqual("Upgrade: remove or disable this gem until a patch is available!",
                                 nokogiri["remediation"])
                self.assertEqual([rack["id"], nokogiri["id"]], ["BA-001", "BA-002"])

    def test_an_advisory_with_no_cve_is_named_by_its_ghsa_and_one_with_neither_by_nothing(self):
        """The formatter prints `CVE:` and `GHSA:` only for an advisory that has one."""
        adapter = ba.BundlerAuditAdapter()
        (ghsa,) = adapter.parse((SECOND + FOUND).encode("utf-8"), "g1")
        self.assertEqual("GHSA-7553-jr98-vx47", ghsa["tool_evidence"]["rule_id"])
        self.assertNotIn("citations", ghsa)
        neither = SECOND.replace("GHSA: GHSA-7553-jr98-vx47\n", "")
        self.assertNotIn("GHSA", neither)
        (unnamed,) = adapter.parse((neither + FOUND).encode("utf-8"), "g1")
        self.assertNotIn("rule_id", unnamed["tool_evidence"])
        self.assertEqual("nokogiri", unnamed["tool_evidence"]["package_name"])

    def test_a_reason_repeats_no_line_of_the_capture(self):
        """The reason is stored in the report. What the scanner wrote is not."""
        # Named for what it is here: a string the scanner wrote. The reader hands
        # a capture's lines on, and a name that says more reads as a logged secret
        # to the data-flow check in CI.
        written = "ghp_" + "a1B2" * 9
        for text in ("Authentication failed for token %s\n" % written,
                     BLOCK.replace("Title: affected", "Title:") + written + "\n",
                     BLOCK + written + "\n", CLEAN + written + "\n",
                     "Name: %s\nVersion: 1\n" % written,
                     "Insecure Source URI found: http://example.test/%s\n" % written):
            with self.subTest(capture=text[:30]):
                why = _refusal(text)
                self.assertTrue(why.startswith(TEXT), why)
                self.assertNotIn(written, why)
                self.assertNotIn("example.test", why)

    def test_text_in_another_encoding_is_not_the_clean_line(self):
        for encoding in ("utf-16", "utf-16-le", "utf-16-be", "utf-32"):
            with self.subTest(encoding=encoding):
                with self.assertRaises(ValueError):
                    ba.BundlerAuditAdapter().parse(CLEAN.encode(encoding), "g1")


class TestTextBeforeTheJson(unittest.TestCase):
    """The ingest starts a capture at its first bracket. What stood before is never
    read, and for this scanner it can be a report."""

    EMPTY_JSON = '{"results": []}'
    #: Captures in which report text stands before the first bracket.
    TWO_REPORTS = {
        "advisories, then an empty JSON report": REPORT + EMPTY_JSON,
        "the same in colour": COLOURED + EMPTY_JSON,
        "a torn block, then an empty JSON report": TORN + EMPTY_JSON,
        "the clean line, then a JSON report": CLEAN + EMPTY_JSON,
        "one line of a block": "Solution: none\n" + EMPTY_JSON,
        # #3904 review: two guards no test noticed the loss of.
        "an indented line of a block": "  Solution: none\n" + EMPTY_JSON,
        "lines ended by a bare CR": "banner\rSolution: none\r" + EMPTY_JSON,
        "a line of a block after megabytes of blank lines":
            "\n" * 200_000 + " \n\t\n" + "Solution: none\n" + EMPTY_JSON,
        "an insecure source": "Insecure Source URI found: http://x.test/\n" + EMPTY_JSON,
        "a title with a bracket in it": REPORT.replace("affected", "affected [upstream]"),
        "a name with a brace in it": REPORT.replace("rack", "rack{x}"),
        "advisories, then an array": REPORT + "[]",
    }

    def test_the_adapter_refuses_each(self):
        adapter = ba.BundlerAuditAdapter()
        for name, text in self.TWO_REPORTS.items():
            with self.subTest(capture=name):
                raw = text.encode("utf-8")
                self.assertEqual(ba.TEXT_BEFORE_JSON, adapter.capture_problem(raw))
                with self.assertRaises(ValueError) as refused:
                    adapter.parse(raw, "g1")
                self.assertEqual(ba.TEXT_BEFORE_JSON, str(refused.exception))

    def test_a_banner_before_the_json_is_still_left_off(self):
        """What 0.9.3 prints when it downloads its database first, and other lines
        that are no line of a report."""
        adapter = ba.BundlerAuditAdapter()
        document = json.dumps({"version": "0.9.3", "results": []})
        for banner in ("", "Download ruby-advisory-db ...\nruby-advisory-db:\n  advisories:\t934\n",
                       "warning: something deprecated\n", "\x1b[33mwarning\x1b[0m\n",
                       "warning\n \n\t\n\n", " \n",          # a blank line is no line of a report
                       "Names: a\nTitled: b\nVersion 3\n"):
            with self.subTest(banner=banner):
                raw = (banner + document).encode("utf-8")
                self.assertIsNone(adapter.capture_problem(raw))
                self.assertEqual([], adapter.parse(raw, "g1"))

    def test_a_capture_with_no_bracket_has_nothing_before_one(self):
        adapter = ba.BundlerAuditAdapter()
        for text in (REPORT, COLOURED, CLEAN, TORN, ""):
            with self.subTest(capture=text[:20]):
                self.assertIsNone(adapter.capture_problem(text.encode("utf-8")))

    def test_what_is_left_off_before_a_payload(self):
        cases = {
            b"": b"",
            b"no bracket at all": b"",
            b'{"a": 1}': b"",
            b'banner\n{"a": 1}': b"banner\n",
            b'banner [x] {"a": 1}': b"banner ",
            b'\x1b[31mred\x1b[0m\n[1]': b"red\n",
            b"\x1b[31mred\x1b[0m and no bracket": b"",
            # Handed back whole by `json_payload`, so nothing is left off.
            b'text \x1b {"a": 1}': b"",
            b'text\x00 {"a": 1}': b"",
            'text {"a": 1}'.encode("utf-16"): b"",
        }
        for raw, left_off in cases.items():
            with self.subTest(raw=raw):
                self.assertEqual(left_off, base.left_off_before_payload(raw))

    def test_what_is_left_off_and_the_payload_are_the_capture(self):
        """With no ESC in it a capture is only cut, and the two halves are all of it."""
        for raw in (b'banner\n{"a": [1, 2]}', b'[1]', b'a{b[c', b"x" * 50 + b"[" + b"y" * 50,
                    b"nothing"):
            with self.subTest(raw=raw[:20]):
                payload = base.json_payload(raw)
                left_off = base.left_off_before_payload(raw)
                self.assertEqual(raw, left_off + payload if left_off else payload)


class TestTheRunIsNotCertified(_Capture):
    """The issue's cases through the ingest, the report and the CI gate."""

    def assert_no_reading(self, raw, reason):
        findings, dispositions, tools, manifest = self.ingest(TOOL, CAPTURE, raw)
        self.assertEqual([], findings)
        self.assertEqual(("failed", 0, reason),
                         tuple(dispositions[TOOL].get(key) for key in ("status", "findings", "reason")))
        lost = ingest_tools.lost_required_coverage({"selected": [TOOL]}, dispositions)
        self.assertEqual(reason, lost[TOOL]["reason"])
        report = self.report(TOOL, findings, dispositions)
        self.assertEqual("INCONCLUSIVE", report["summary"]["gate"])
        self.assertIs(False, report["summary"]["coverage_certified"])
        self.assertEqual([], report["findings"])
        _f, _d, failures, _high, _s = gate.evaluate(tools, manifest)
        self.assertTrue(failures)

    def test_each_of_the_issues_captures_fails_and_the_run_is_inconclusive(self):
        cases = {
            "a torn advisory block": (
                TORN, "unparseable: " + TEXT + "the advisory at line 1 is not complete: the line "
                "after the last should be `URL:`"),
            "an authentication error": (
                "Authentication failed: bad credentials for gems.example.test\n",
                "unparseable: " + TEXT + "line 1 is not a line of a bundler-audit report"),
            "colour codes and nothing else": (
                "\x1b[31m\x1b[0m\n\x1b[1m", "unparseable: " + TEXT + "it holds no line at all"),
            "a HIGH advisory in text, then an empty JSON report": (
                REPORT + '{"results":[]}', "unparseable: " + ba.TEXT_BEFORE_JSON),
            "the same in colour": (
                COLOURED + '{"results":[]}', "unparseable: " + ba.TEXT_BEFORE_JSON),
            "a torn block, then an empty JSON report": (
                TORN + '{"results":[]}', "unparseable: " + ba.TEXT_BEFORE_JSON),
            "blocks cut short before the last line": (
                BLOCK + SECOND, "unparseable: " + TEXT + "it does not end with `Vulnerabilities "
                "found!` or `No vulnerabilities found`, so it was cut short or is not a report"),
            "the scanner's own error for a lockfile it cannot find": (
                NO_LOCKFILE, "unparseable: " + TEXT + "line 1 is not a line of a bundler-audit report"),
            # Refused before the adapter is asked.
            "no bytes at all": ("", "empty output file"),
            "blank lines": ("\n \n\t\n", "empty output file"),
        }
        for name, (text, reason) in cases.items():
            with self.subTest(capture=name):
                self.assert_no_reading(text.encode("utf-8"), reason)

    def test_the_clean_report_is_still_a_certified_pass(self):
        """The control: the formatter's clean line, plain and in colour."""
        for text in (CLEAN, "\x1b[32mNo vulnerabilities found\x1b[0m\n"):
            with self.subTest(capture=text):
                findings, dispositions, tools, manifest = self.ingest(
                    TOOL, CAPTURE, text.encode("utf-8"))
                self.assertEqual(([], {"status": "empty", "findings": 0}),
                                 (findings, dispositions[TOOL]))
                self.assertEqual({}, ingest_tools.lost_required_coverage({"selected": [TOOL]},
                                                                         dispositions))
                report = self.report(TOOL, findings, dispositions)
                self.assertEqual("PASS", report["summary"]["gate"])
                self.assertIs(True, report["summary"]["coverage_certified"])
                _f, _d, failures, _high, _s = gate.evaluate(tools, manifest)
                self.assertEqual([], failures)

    def test_a_whole_report_keeps_its_findings(self):
        for text in (BLOCK + SECOND + FOUND, COLOURED):
            with self.subTest(capture=text[:20]):
                findings, dispositions, _tools, _manifest = self.ingest(
                    TOOL, CAPTURE, text.encode("utf-8"))
                self.assertEqual("ok", dispositions[TOOL]["status"])
                self.assertEqual(len(findings), dispositions[TOOL]["findings"])
                self.assertEqual("rack 1.0.0: affected", first(findings)["title"])
                self.assertEqual({}, ingest_tools.lost_required_coverage({"selected": [TOOL]},
                                                                         dispositions))
                report = self.report(TOOL, findings, dispositions)
                self.assertEqual(len(findings), len(report["findings"]))

    def test_the_ingest_asks_about_the_capture_before_it_cuts_it(self):
        """The adapter is asked about the bytes as written, and what it answers is
        the capture's reason. An adapter with no such question is not asked."""
        seen = []

        class Adapter:
            name, prefix = TOOL, "BA"

            def capture_problem(self, raw):
                seen.append(raw)
                return "not this one"

            def parse(self, raw, group):
                raise AssertionError("a refused capture is not parsed")

        real = ingest_tools.ADAPTERS[TOOL]
        self.addCleanup(ingest_tools.ADAPTERS.__setitem__, TOOL, real)
        ingest_tools.ADAPTERS[TOOL] = Adapter()
        raw = b'banner\n{"results": []}'
        findings, dispositions, _tools, _manifest = self.ingest(TOOL, CAPTURE, raw)
        self.assertEqual([raw], seen)
        self.assertEqual(([], {"status": "failed", "findings": 0, "reason": "unparseable: not this one"}),
                         (findings, dispositions[TOOL]))


if __name__ == "__main__":
    unittest.main()

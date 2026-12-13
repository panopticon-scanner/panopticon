"""#3852: a capture's bytes are never changed inside a JSON string.

The ingest stripped ANSI CSI codes anywhere in a capture, twice: in `ingest_dir`
and again in `parse_json_bytes`. A raw ESC inside a string is not JSON, so the
capture should not parse. Stripped, it did, with the string rewritten: an id
written as ESC and then `[REDACTED_TOKEN]` lost `ESC[R`, was no mask and no control
character, and its finding was confirmed with no advisor.

`tools.base.json_payload` is now the one place a capture's bytes change, and it
removes a code only outside a string. Fixtures only: no scanner runs.
"""

import copy
import json
import os
import random
import tempfile
import time
import unittest

import scripts.evidence as evidence
import scripts.ingest_tools as ingest_tools
import scripts.security_gate as gate
import scripts.synth.findings as findings_mod
import scripts.synth.report as report_mod
import scripts.synth.tool_axis as tool_axis_mod
import scripts.tools.base as base
from tests.test_first_party_shared_readers import CARGO, _osv, _tree, _trivy

NAME, VERSION = CARGO
ESC = "\x1b"
MASK = "[REDACTED_TOKEN]"
CAP = ingest_tools.MAX_TOOL_OUTPUT_BYTES
#: What a raw ESC in a string is written as by `json.dumps`, and so what `_raw`
#: turns back into the byte itself.
ESCAPED = b"\\u001b"
HIGH = {"tags": ("vulnerability", "security", "HIGH"), "severity": "8.1"}


def _raw(document):
    """`document` as capture bytes with every ESC in it written RAW, which no JSON
    writer does and a hostile or broken scanner can."""
    return json.dumps(document).encode("utf-8").replace(ESCAPED, ESC.encode())


def _osv_with(field, value, severity):
    package = {"package": (value, VERSION), "version": (NAME, value)}.get(field, CARGO)
    document = _osv(package, "crates.io", "/src/Cargo.lock", severity=severity)
    vuln = document["results"][0]["packages"][0]["vulnerabilities"][0]
    vuln["id"] = value if field == "rule id" else "GHSA-1"
    vuln["aliases"] = [value] if field == "alias" else ["CVE-2099-1"]
    return "osv-scanner", "osv-scanner.json", document


def _cargo_audit_with(field, value, severity):
    cvss = {"LOW": None, "HIGH": {"score": 8.1}}[severity]
    return "cargo-audit", "cargo-audit.json", {"vulnerabilities": {"list": [{
        "advisory": {"id": value if field == "rule id" else "RUSTSEC-2099-0001",
                     "aliases": [value] if field == "alias" else ["CVE-2099-1"],
                     "title": "affected", "cvss": cvss},
        "package": {"name": value if field == "package" else NAME,
                    "version": value if field == "version" else VERSION},
        "versions": {}}]}}


def _bundler_audit_with(field, value, severity):
    """bundler-audit's JSON report. Its adapter had a second reading, of the text
    report, and used to hand it any JSON that did not parse."""
    advisory = {"id": value if field == "rule id" else "CVE-2099-1",
                "cve": value if field == "alias" else "2099-1", "ghsa": None,
                "url": "https://example.com/advisory", "title": "affected",
                "patched_versions": [">= 2.0"], "criticality": severity.lower()}
    if field in advisory:
        advisory[field] = value
    return "bundler-audit", "bundler-audit.json", {"version": "0.9.3", "results": [{
        "type": "unpatched_gem",
        "gem": {"name": value if field == "package" else "rack",
                "version": value if field == "version" else "1.0.0"},
        "advisory": advisory}]}


ADAPTERS = (_osv_with, _cargo_audit_with)
#: Every adapter the failing cases run on. bundler-audit is here and not above
#: because its findings are never the scanned project's own advisory.
FAILING = ADAPTERS + (_bundler_audit_with,)
FIELDS = ("alias", "rule id", "package", "version")
#: bundler-audit's other strings.
BUNDLER_FIELDS = FIELDS + ("title", "url", "criticality")

BUNDLER_TEXT = b"""\
Name: rack
Version: 1.0.0
CVE: CVE-2099-1
Criticality: High
URL: https://example.com/advisory
Title: affected
Solution: upgrade to >= 2.0

Vulnerabilities found!
"""


class _Capture(unittest.TestCase):

    def ingest(self, tool, name, raw, root=None):
        """(findings, dispositions, tools dir, manifest path) of one capture."""
        root = root or _tree(self, "Cargo.lock")
        tools = tempfile.mkdtemp(prefix="tools-out-", dir=root)
        with open(os.path.join(tools, name), "wb") as fh:
            fh.write(raw)
        manifest = os.path.join(root, "manifest.json")
        with open(manifest, "w", encoding="utf-8") as fh:
            json.dump({"schema_version": 1, "selected": [tool], "produced": [tool],
                       "missing": [], "excluded_scope": []}, fh)
        findings, dispositions = ingest_tools.ingest_dir_detailed(tools, "g1", target_root=root)
        return findings, dispositions, tools, manifest

    def report(self, tool, findings, dispositions):
        return report_mod.build_report(report_mod.ReportInputs(
            run=report_mod.RunConfig(target="project", fail_on="high",
                                     timestamp="2026-12-10T00:00:00Z"),
            findings=findings_mod.FindingSet(findings=copy.deepcopy(findings), verdicts={},
                                             verdicts_supplied=True),
            tools=tool_axis_mod.ToolAxis(
                tools_ran={tool}, dispositions=dispositions,
                manifest={"schema_version": 1, "selected": [tool], "produced": [tool],
                          "missing": [], "excluded_scope": []})))

    def assert_capture_failed(self, tool, name, raw):
        """The capture is not read at all: no finding, the scanner's coverage is
        lost, the report is INCONCLUSIVE and the CI gate does not pass."""
        findings, dispositions, tools, manifest = self.ingest(tool, name, raw)
        self.assertEqual([], findings)
        self.assertEqual("failed", dispositions[tool]["status"])
        self.assertTrue(dispositions[tool]["reason"].startswith("unparseable"), dispositions)
        lost = ingest_tools.lost_required_coverage({"selected": [tool]}, dispositions)
        self.assertEqual("unusable", lost[tool]["kind"])
        report = self.report(tool, findings, dispositions)
        self.assertEqual("INCONCLUSIVE", report["summary"]["gate"])
        self.assertEqual([], report["findings"])
        _f, _d, failures, _high, _s = gate.evaluate(tools, manifest)
        self.assertTrue(failures)


class TestARawEscapeInsideAStringFailsTheCapture(_Capture):
    """The issue's cases. On main each of these parsed with the string rewritten."""

    #: What stands in the string, by what main turned it into.
    VALUES = {
        "ESC and a mask": ESC + MASK,                    # read `EDACTED_TOKEN]`
        "a mask after text": "CVE-2099-7" + ESC + MASK,
        "a colour code": "CVE-" + ESC + "[31m2099-7",      # read `CVE-2099-7`
        "an erase code": "1.2.3" + ESC + "[2K",
    }

    def test_each_adapter_at_low_and_high(self):
        for adapter in FAILING:
            for field in (BUNDLER_FIELDS if adapter is _bundler_audit_with else FIELDS):
                for name, value in self.VALUES.items():
                    for severity in ("LOW", "HIGH"):
                        with self.subTest(adapter=adapter.__name__, field=field, value=name,
                                          severity=severity):
                            tool, capture, document = adapter(field, value, severity)
                            raw = _raw(document)
                            self.assertIn(ESC.encode(), raw)
                            self.assert_capture_failed(tool, capture, raw)

    def test_the_issues_case_was_confirmed_with_the_mask_gone(self):
        """What the string must never read as: main's reading of ESC and a mask,
        written out. That capture is the project's own advisory and is confirmed,
        which is why the ESC must not be taken out to make it."""
        for adapter in ADAPTERS:
            for severity in ("LOW", "HIGH"):
                with self.subTest(adapter=adapter.__name__, severity=severity):
                    tool, capture, document = adapter("alias", "EDACTED_TOKEN]", severity)
                    findings, dispositions, _t, _m = self.ingest(tool, capture, _raw(document))
                    self.assertTrue(evidence.is_first_party_advisory(findings[0]))
                    self.assertEqual("PASS" if severity == "LOW" else "FAIL",
                                     self.report(tool, findings, dispositions)["summary"]["gate"])

    def test_a_sarif_capture_too(self):
        """Trivy's SARIF never reaches `parse_json_bytes`: `ingest_dir` alone
        stripped it."""
        for where in ("rule id", "message"):
            for severity, tags in (("LOW", {}), ("HIGH", HIGH)):
                with self.subTest(where=where, severity=severity):
                    text = ("Package: %s\nInstalled Version: %s\nVulnerability CVE-2099-12345\n"
                            % CARGO)
                    document = _trivy(CARGO, "Cargo.lock",
                                      text=text + (ESC + MASK if where == "message" else ""),
                                      **tags)
                    if where == "rule id":
                        run = document["runs"][0]
                        run["tool"]["driver"]["rules"][0]["id"] = ESC + MASK
                        run["results"][0]["ruleId"] = ESC + MASK
                    self.assert_capture_failed("trivy", "trivy.sarif", _raw(document))

    def test_a_code_that_holds_a_quote_or_a_backslash_is_not_a_code(self):
        """Between two tokens, `ESC["x` taken out would take a string's opening
        quote with it, and `ESC[\\` an escape's backslash. Neither is removed, so
        the ESC is still there and the capture fails."""
        for adapter in FAILING:
            tool, capture, document = adapter("alias", "CVE-2099-1", "LOW")
            clean = json.dumps(document).encode("utf-8")
            for code in (b'\x1b["', b"\x1b[\\", b'\x1b[0"m', b"\x1b[ m", b"\x1b[!p", b"\x1b[0~"):
                with self.subTest(adapter=adapter.__name__, code=code):
                    raw = clean.replace(b'"CVE-2099-1"', code + b'"CVE-2099-1"')
                    self.assertNotEqual(clean, raw)
                    self.assert_capture_failed(tool, capture, raw)


class TestBundlerAuditsTextReadingIsForTextOnly(_Capture):
    """Gate run 1 on #3855. `BundlerAuditAdapter.parse` caught every error of the
    JSON reading and tried the text reading instead. JSON with a raw ESC in a
    string no longer parses, the text reading found no advisory in it, and the
    capture was `empty`: a clean run, certified, with its HIGH finding gone."""

    def test_json_that_does_not_parse_is_never_read_as_text(self):
        tool, capture, document = _bundler_audit_with("title", "x", "HIGH")
        clean = json.dumps(document).encode("utf-8")
        broken = {
            "a raw ESC in a string": _raw(_bundler_audit_with("title", ESC + MASK, "HIGH")[2]),
            "cut short": clean[:-2],
            "cut short, behind a banner": b"bundle-audit 0.9.3\n" + clean[:-2],
            "cut short, behind a code": b"\x1b[0m" + clean[:-2],
            "an array": b"[]",
            # Gate run 2, item 3: JSON with no bracket in it is still JSON.
            "null": b"null",
            "true": b"true",
            "a number": b"42",
            "a number too long to convert": b"1" * 5000,
            "a string": b'"No vulnerabilities found"',
            "null behind a code": b"\x1b[0mnull\n",
            "null in UTF-16": "null".encode("utf-16"),
            "an object in UTF-16": clean.decode("utf-8").encode("utf-16-le"),
            # The payload does not START at a bracket, and still is no text.
            "an object in UTF-16, high byte first": clean.decode("utf-8").encode("utf-16-be"),
            "ESC[]": b"\x1b[]",
            "a lone ESC and the report": b"\x1b" + clean,
            "ESC] and the report": b"\x1b]" + clean,
            "an object with no results": b'{"version": "0.9.3"}',
            "results that are no array": b'{"results": {}}',
            "an advisory block inside a string that never ends":
                b'{"results": [], "x": "\n' + BUNDLER_TEXT,
        }
        for name, raw in broken.items():
            with self.subTest(capture=name):
                self.assert_capture_failed(tool, capture, raw)
                with self.assertRaises(ValueError):
                    ingest_tools.ADAPTERS[tool].parse(raw, "g1")

    def test_the_text_report_is_still_read_as_text(self):
        """Controls: a capture with no JSON in it. Colour codes are no part of it."""
        tool = "bundler-audit"
        coloured = BUNDLER_TEXT.replace(b"Name:", b"\x1b[31mName:\x1b[0m")
        expected = None
        for name, raw in (("plain", BUNDLER_TEXT), ("coloured", coloured)):
            with self.subTest(capture=name):
                findings, dispositions, _t, _m = self.ingest(tool, "bundler-audit.json", raw)
                self.assertEqual("ok", dispositions[tool]["status"])
                self.assertEqual(["rack 1.0.0: affected"], [f["title"] for f in findings])
                self.assertEqual("HIGH", findings[0]["severity"])
                self.assertEqual(1, len(self.report(tool, findings, dispositions)["findings"]))
                expected = expected or findings
                self.assertEqual(expected, findings)

    def test_a_clean_text_report_is_an_empty_capture(self):
        tool = "bundler-audit"
        findings, dispositions, _t, _m = self.ingest(tool, "bundler-audit.json",
                                                     b"No vulnerabilities found\n")
        self.assertEqual(([], "empty"), (findings, dispositions[tool]["status"]))

    def test_a_text_report_with_a_bracket_in_it_fails(self):
        """The ingest starts a capture at its first `{` or `[`, so this one always
        reached the adapter cut: read as text from the bracket on, the advisory
        before it was lost with no word. The adapter now refuses a capture with
        report text before its first bracket, whatever follows it (#3862)."""
        tool = "bundler-audit"
        raw = BUNDLER_TEXT.replace(b"Title: affected", b"Title: affected [upstream]")
        self.assertNotEqual(BUNDLER_TEXT, raw)
        self.assert_capture_failed(tool, "bundler-audit.json", raw)

    def test_the_json_report_reads_the_same_decorated(self):
        tool, capture, document = _bundler_audit_with("title", "affected", "HIGH")
        clean = json.dumps(document).encode("utf-8")
        root = _tree(self, "Cargo.lock")
        expected, dispositions, _t, _m = self.ingest(tool, capture, clean, root)
        self.assertEqual(["rack 1.0.0: affected"], [f["title"] for f in expected])
        self.assertEqual(1, len(self.report(tool, expected, dispositions)["findings"]))
        for name, decorate in TestADecoratedCaptureStillParses.DECORATIONS.items():
            with self.subTest(how=name):
                findings, dispositions, _t, _m = self.ingest(tool, capture, decorate(clean), root)
                self.assertEqual("ok", dispositions[tool]["status"])
                self.assertEqual(expected, findings)

    def test_no_other_adapter_catches_the_json_readings_error(self):
        """The audit, kept: under skill/scripts/tools the one `except` on the same
        logical line group as `parse_json_bytes` is roslyn's URI rewrite, which
        returns the capture unchanged for `parse` to fail."""
        folder = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                              "skill", "scripts", "tools")
        caught = []
        for name in sorted(os.listdir(folder)):
            if not name.endswith(".py") or name == "base.py":
                continue
            with open(os.path.join(folder, name), encoding="utf-8") as fh:
                lines = fh.read().splitlines()
            for at, line in enumerate(lines):
                if "parse_json_bytes(" in line and lines[at - 1].strip() == "try:":
                    caught.append((name, lines[at + 1].strip(), lines[at + 2].strip()))
        self.assertEqual([("roslyn_secguard.py",
                           "except Exception:  # noqa: BLE001 - tolerant: leave unparseable "
                           "SARIF untouched", "return raw")], caught)

    def test_roslyns_rewrite_leaves_a_capture_it_cannot_parse_for_parse_to_fail(self):
        import scripts.tools.roslyn_secguard as roslyn
        raw = b'{"runs": [{"results": [{"ruleId": "\x1b[REDACTED_TOKEN]"}]}]}'
        self.assertIs(raw, roslyn._rebase_sarif_uris(raw, "/tmp/roslyn-x"))
        with self.assertRaises(ValueError):
            roslyn.RoslynSecGuardAdapter().parse(raw, "g1")


class TestAnEscapeBeforeThePayloadThatIsNoCode(_Capture):
    """Gate run 2 on #3855, item 1. The payload started at the first `{` or `[`
    that was no part of a whole code, so the bracket of `ESC[` or behind an ESC
    was a start: `ESC[]` as eslint-security.json read as `[]`, an empty array,
    and the run was a certified PASS. main removed `ESC[]` whole and failed."""

    ESLINT = [{"filePath": "/src/app.js", "messages": [{
        "ruleId": "security/detect-eval-with-expression", "severity": 2,
        "message": "eval with expression", "line": 1, "column": 1}]}]

    def captures(self):
        array = json.dumps(self.ESLINT).encode("utf-8")
        osv = json.dumps(_osv(CARGO, "crates.io", "/src/Cargo.lock")).encode("utf-8")
        return {
            "ESC[]": ("eslint-security", b"\x1b[]"),
            "ESC[ and an array": ("eslint-security", b"\x1b[" + array),
            "a lone ESC and an array": ("eslint-security", b"\x1b" + array),
            "ESC] and an array": ("eslint-security", b"\x1b]" + array),
            "ESC[] and a newline": ("eslint-security", b"\x1b[]\n"),
            "a lone ESC and an object": ("osv-scanner", b"\x1b" + osv),
            "ESC[ and an object": ("osv-scanner", b"\x1b[" + osv),
            "ESC] and an object": ("osv-scanner", b"\x1b]" + osv),
            "a banner, a code, a lone ESC and an object":
                ("osv-scanner", b"scanning\n\x1b[0m\x1b" + osv),
            "an OSC title and an object": ("osv-scanner", b"\x1b]0;scan\x07" + osv),
        }

    def test_each_fails_the_capture(self):
        for name, (tool, raw) in self.captures().items():
            with self.subTest(capture=name):
                self.assertEqual(raw, base.json_payload(raw))
                self.assert_capture_failed(tool, tool + ".json", raw)

    def test_the_same_captures_without_the_escape_are_read(self):
        """Controls, so the cases above fail for the ESC and nothing else."""
        array = json.dumps(self.ESLINT).encode("utf-8")
        osv = json.dumps(_osv(CARGO, "crates.io", "/src/Cargo.lock")).encode("utf-8")
        for tool, raw, status, count in (
                ("eslint-security", b"[]", "empty", 0),
                ("eslint-security", array, "ok", 1),
                ("eslint-security", b"\x1b[0m" + array, "ok", 1),
                ("eslint-security", b"lint\n\x1b[?25l\x1b[2K" + array + b"\x1b[?25h", "ok", 1),
                ("osv-scanner", b"scanning\n\x1b[0m" + osv, "ok", 1)):
            with self.subTest(tool=tool, raw=raw[:24]):
                findings, dispositions, _t, _m = self.ingest(tool, tool + ".json", raw)
                self.assertEqual((status, count),
                                 (dispositions[tool]["status"], len(findings)))


class TestAC1ControlBeforeThePayload(TestAnEscapeBeforeThePayloadThatIsNoCode):
    """#3865. The C1 controls that introduce a sequence (DCS, SOS, CSI, OSC, PM,
    APC: 0x90, 0x98, 0x9B, 0x9D, 0x9E, 0x9F) were not seen at all before the
    payload: they were left off as banner text, and the bracket after one was the
    payload's start. CSI is `ESC[` in one byte, and to a terminal `\x9b[` is one
    control, so `\x9b[]` read as `[]`: an empty array, a certified PASS. Each
    refuses the capture now, as an ESC that starts no code does; none is removed.
    Read as characters: as the byte, which is no UTF-8 character, or as U+009B."""

    def captures(self):
        array = json.dumps(self.ESLINT).encode("utf-8")
        osv = json.dumps(_osv(CARGO, "crates.io", "/src/Cargo.lock")).encode("utf-8")
        sarif = json.dumps({"version": "2.1.0", "runs": [
            {"tool": {"driver": {"name": "Trivy"}}, "results": []}]}).encode("utf-8")
        cases = {
            "CSI []": ("eslint-security", b"\x9b[]"),
            "U+009B []": ("eslint-security", "\u009b".encode("utf-8") + b"[]"),
            "CSI and an array": ("eslint-security", b"\x9b" + array),
            "a colour in CSI and an array": ("eslint-security", b"\x9b31m" + array),
            "a banner, CSI and []": ("eslint-security", b"lint\n\x9b[]"),
            "a code, then CSI []": ("eslint-security", b"\x1b[0m\x9b[]"),
            "CSI and an object": ("osv-scanner", b"\x9b" + osv),
            "CSI and SARIF": ("trivy", b"\x9b" + sarif),
            "U+009B and SARIF": ("trivy", "\u009b".encode("utf-8") + sarif),
        }
        for byte in (0x90, 0x98, 0x9D, 0x9E, 0x9F):
            cases["0x%02X []" % byte] = ("eslint-security", bytes([byte]) + b"[]")
        return cases

    def test_each_fails_the_capture(self):
        for name, (tool, raw) in self.captures().items():
            with self.subTest(capture=name):
                self.assertEqual(raw, base.json_payload(raw))
                self.assertEqual(b"", base.left_off_before_payload(raw))
                extension = ".sarif" if tool == "trivy" else ".json"
                self.assert_capture_failed(tool, tool + extension, raw)

    def test_a_quotation_mark_that_ends_in_the_same_byte_is_read(self):
        # U+201B is E2 80 9B: the byte 0x9B, inside a character that is no control.
        array = json.dumps(self.ESLINT).encode("utf-8")
        raw = "lint \u201b ok\n".encode("utf-8") + array
        findings, dispositions, _t, _m = self.ingest("eslint-security", "eslint-security.json", raw)
        self.assertEqual(("ok", 1), (dispositions["eslint-security"]["status"], len(findings)))
        self.assertEqual("lint \u201b ok\n".encode("utf-8"), base.left_off_before_payload(raw))


class TestACaptureInAnotherEncodingIsNotTouched(_Capture):
    """Gate run 2 on #3855, item 2. `json.loads` reads UTF-16, so a UTF-16 SARIF
    capture is a valid one. Its bytes were scanned as UTF-8: U+5B1B U+6D30 are
    the bytes ESC `[` `0` `m`, an escaped quote is `\\`, NUL, `"`, NUL and so
    was counted as a quote, and the "code" was then outside a string and removed.
    The id it stood in read as another, clean one, and the finding was confirmed
    as the project's own."""

    #: U+5B1B U+6D30. In UTF-16LE that is the bytes 1B 5B 30 6D: ESC `[` `0` `m`.
    DISGUISE = "\u5b1b\u6d30"
    #: An escaped quote in UTF-16LE: 5C 00 22 00. No `\\"` pair of bytes, so the
    #: byte reading counted its quote and was out of step from there on.
    QUOTE = 'trivy 5"'

    def document(self, where="package", **tags):
        """An advisory against a package that is the project's own but for two
        characters behind its name, or behind its version."""
        package = (NAME + (self.DISGUISE if where == "package" else ""),
                   VERSION + (self.DISGUISE if where == "version" else ""))
        text = "Package: %s\nInstalled Version: %s\nVulnerability CVE-2099-12345\n" % package
        document = _trivy(CARGO, "Cargo.lock", text=text, **tags)
        # Before the name, ONE escaped quote, in a driver string. #3772: not in
        # `driver.name`, which must say Trivy for its results to be Trivy's.
        document["runs"][0]["tool"]["driver"]["fullName"] = self.QUOTE
        return document

    def encodings(self):
        return {"UTF-16LE": lambda text: text.encode("utf-16-le"),
                "UTF-16BE": lambda text: text.encode("utf-16-be"),
                "UTF-16 with a byte order mark": lambda text: text.encode("utf-16"),
                "UTF-32": lambda text: text.encode("utf-32-le")}

    def test_the_id_is_read_as_written_and_is_not_the_projects_own(self):
        for where, severity, tags in (("package", "LOW", {}), ("package", "HIGH", HIGH),
                                      ("version", "LOW", {}), ("version", "HIGH", HIGH)):
            document = self.document(where, **tags)
            text = json.dumps(document, ensure_ascii=False)
            root = _tree(self, "Cargo.lock")
            expected, _d, _t, _m = self.ingest("trivy", "trivy.sarif", text.encode("utf-8"), root)
            self.assertEqual(1, len(expected))
            self.assertIn((NAME if where == "package" else VERSION) + self.DISGUISE,
                          json.dumps(expected, ensure_ascii=False))
            self.assertFalse(evidence.is_first_party_advisory(expected[0]))
            for name, encode in self.encodings().items():
                with self.subTest(encoding=name, where=where, severity=severity):
                    raw = encode(text)
                    # Valid as it stands: `json.loads` reads it with nothing done.
                    self.assertEqual(document, json.loads(raw))
                    if name.startswith("UTF-16"):
                        self.assertIn(b"\x1b[0m" if "BE" not in name else b"[\x1b", raw)
                        self.assertIn(b"\\\x00\"\x00" if "BE" not in name
                                      else b"\x00\\\x00\"", raw)
                    findings, dispositions, _t, _m = self.ingest("trivy", "trivy.sarif", raw, root)
                    self.assertEqual("ok", dispositions["trivy"]["status"])
                    self.assertEqual(expected, findings)
                    self.assertFalse(evidence.is_first_party_advisory(findings[0]))
                    self.assertEqual("INCONCLUSIVE", self.report(
                        "trivy", findings, dispositions)["summary"]["gate"])
                    self.assertIs(raw, base.json_payload(raw))

    def test_the_undisguised_id_is_the_projects_own(self):
        """Control: without the two characters this is the advisory the stripped
        bytes read as, and it is confirmed. That is what must not be made."""
        text = json.dumps(self.document(), ensure_ascii=False).replace(self.DISGUISE, "")
        findings, _d, _t, _m = self.ingest("trivy", "trivy.sarif", text.encode("utf-8"))
        self.assertTrue(evidence.is_first_party_advisory(findings[0]))

    def test_one_that_does_not_parse_fails_with_nothing_removed(self):
        text = json.dumps(self.document(), ensure_ascii=False)
        broken = {
            "UTF-16 cut short": text.encode("utf-16-le")[:-4],
            "UTF-16 with a mark, cut short": text.encode("utf-16")[:-4],
            "UTF-16 behind a UTF-16 banner": ("scan\n" + text).encode("utf-16-le"),
            "UTF-16 behind a UTF-8 banner": b"scan\n" + text.encode("utf-16-le"),
            "UTF-16 with a raw ESC in a string":
                text.replace("Package:", "\x1b[0mPackage:").encode("utf-16-le"),
            "UTF-16 with a code between tokens":
                text.replace('", "', '",\x1b[0m "').encode("utf-16-le"),
            "a mark and then UTF-8": b"\xff\xfe" + text.encode("utf-8"),
            "UTF-8 with a NUL in its banner": b"scan\x00\n" + text.encode("utf-8"),
        }
        for name, raw in broken.items():
            with self.subTest(capture=name):
                self.assert_capture_failed("trivy", "trivy.sarif", raw)
                self.assertIs(raw, base.json_payload(raw))

    def test_an_adapter_that_reads_utf8_fails_it(self):
        """`parse_json_bytes` decodes UTF-8, as it did: for these adapters a
        UTF-16 capture never parsed, and it is not stripped into one that does."""
        for adapter in FAILING:
            tool, capture, document = adapter("package", NAME + self.DISGUISE, "HIGH")
            for name, encode in self.encodings().items():
                with self.subTest(adapter=adapter.__name__, encoding=name):
                    self.assert_capture_failed(
                        tool, capture, encode(json.dumps(document, ensure_ascii=False)))


class TestADecoratedCaptureStillParses(_Capture):
    """Controls: what the stripping was for still works, and reads the same
    findings as the clean capture."""

    DECORATIONS = {
        "a banner line": lambda raw: b"osv-scanner 2.0 starting\n" + raw,
        "a spinner": lambda raw: (b"\x1b[?25l\x1b[32m-\x1b[0m Collecting inputs\r\x1b[2K" + raw
                                  + b"\x1b[?25h"),
        "codes between tokens": lambda raw: (raw.replace(b'": ', b'":\x1b[32m \x1b[0m')
                                             .replace(b", ", b",\x1b[0m ")),
        # ECMA-48 8.3.117: SGR with no parameter at all is a whole code.
        "codes with no parameter between tokens": lambda raw: (
            raw.replace(b'": ', b'":\x1b[m \x1b[K').replace(b", ", b",\x1b[m ")),
        "a code after each string": lambda raw: raw.replace(b'",', b'"\x1b[0m,'),
        "a code after the last bracket": lambda raw: raw + b"\x1b[0m\n",
    }

    def test_each_decoration_reads_the_clean_captures_findings(self):
        for adapter in ADAPTERS:
            for severity in ("LOW", "HIGH"):
                tool, capture, document = adapter("alias", "CVE-2099-1", severity)
                clean = json.dumps(document).encode("utf-8")
                root = _tree(self, "Cargo.lock")
                expected, _d, _t, _m = self.ingest(tool, capture, clean, root)
                self.assertTrue(evidence.is_first_party_advisory(expected[0]))
                for name, decorate in self.DECORATIONS.items():
                    with self.subTest(adapter=adapter.__name__, severity=severity, how=name):
                        raw = decorate(clean)
                        self.assertNotEqual(clean, raw)
                        self.assertIn(ESC.encode(), raw + (b"" if name != "a banner line"
                                                           else ESC.encode()))
                        findings, dispositions, _t, _m = self.ingest(tool, capture, raw, root)
                        self.assertEqual("ok", dispositions[tool]["status"])
                        self.assertEqual(expected, findings)

    def test_a_decorated_sarif_capture(self):
        clean = json.dumps(_trivy(CARGO, "Cargo.lock")).encode("utf-8")
        root = _tree(self, "Cargo.lock")
        expected, _d, _t, _m = self.ingest("trivy", "trivy.sarif", clean, root)
        self.assertEqual(1, len(expected))
        for name, decorate in self.DECORATIONS.items():
            with self.subTest(how=name):
                findings, dispositions, _t, _m = self.ingest("trivy", "trivy.sarif",
                                                             decorate(clean), root)
                self.assertEqual("ok", dispositions["trivy"]["status"])
                self.assertEqual(expected, findings)

    def test_an_escaped_escape_in_a_string_is_read_as_it_was(self):
        """`\\u001b` is JSON, and no byte of it is ESC: nothing is stripped and
        the value arrives whole. It holds a mask and a control character, so the
        finding stays with the advisor (#3824, #3846)."""
        for adapter in ADAPTERS:
            for severity in ("LOW", "HIGH"):
                with self.subTest(adapter=adapter.__name__, severity=severity):
                    tool, capture, document = adapter("alias", ESC + MASK, severity)
                    raw = json.dumps(document).encode("utf-8")
                    self.assertIn(ESCAPED, raw)
                    self.assertNotIn(ESC.encode(), raw)
                    self.assertEqual(raw, base.json_payload(raw))
                    findings, dispositions, _t, _m = self.ingest(tool, capture, raw)
                    self.assertEqual("ok", dispositions[tool]["status"])
                    self.assertEqual(1, len(findings))
                    self.assertFalse(evidence.is_first_party_advisory(findings[0]))
                    self.assertEqual(["ids"], evidence.advisory_record(findings[0])["dropped"])
                    self.assertEqual(1, len(evidence.build_verify_queue(findings)[0]))
                    self.assertEqual("INCONCLUSIVE",
                                     self.report(tool, findings, dispositions)["summary"]["gate"])

    def test_a_text_capture_has_its_codes_removed_throughout(self):
        """No `{` and no `[` that is not a code's: not JSON, so no strings."""
        text = b'\x1b[31mName: "rack"\x1b[0m\nVersion: 1.0\x1b[2K\n'
        self.assertEqual(b'Name: "rack"\nVersion: 1.0\n', base.json_payload(text))


def _reference(raw):
    """`json_payload` one byte at a time, the slow way: the specification."""
    return _read(raw)[0]


#: ECMA-48 5.4: a control sequence is CSI (here ESC and `[`), any number of
#: parameter bytes 03/00 to 03/15, any number of intermediate bytes 02/00 to
#: 02/15, and one final byte 04/00 to 07/14. `json_payload` removes the ones a
#: terminal decoration is made of and no others: parameters of digits, `;` and
#: `?` (none is allowed: `ESC[m`), no intermediate byte, a letter to end. Written
#: out here by hand, sharing nothing with the function's own pattern.
PARAMETERS = frozenset(b"0123456789;?")
FINALS = frozenset(range(0x41, 0x5B)) | frozenset(range(0x61, 0x7B))


def _code_end(raw, at):
    """Where the code that starts at `at` ends, or None if none starts there."""
    if raw[at:at + 2] != b"\x1b[":
        return None
    at += 2
    while at < len(raw) and raw[at] in PARAMETERS:
        at += 1
    return at + 1 if at < len(raw) and raw[at] in FINALS else None


def _without_codes(raw):
    out, at = bytearray(), 0
    while at < len(raw):
        end = _code_end(raw, at)
        if end is None:
            out.append(raw[at])
            at += 1
        else:
            at = end
    return bytes(out)


def _read(raw):
    """(the payload, whether it holds a backslash outside a string)."""
    if 0 in raw or raw[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return raw, False                      # not UTF-8: not read at all
    start, i, unsupported = None, 0, False
    while i < len(raw):
        end = _code_end(raw, i)
        if end is not None:
            i = end
            continue
        if raw[i] == 0x1B:
            unsupported = True                 # and the byte behind it starts nothing
        elif raw[i:i + 1] in (b"{", b"["):
            start = i
            break
        i += 1
    if start is None:
        return _without_codes(raw), False
    if unsupported:
        return raw, False
    out, i, inside, held, stray = bytearray(), start, False, -1, False
    while i < len(raw):
        byte = raw[i:i + 1]
        if inside:
            if byte == b"\\":
                out += raw[i:i + 2]
                i += 2
                continue
            inside = byte != b'"'
        elif byte == b'"':
            inside = True
        elif byte == b"\x1b":
            # The start of a code that never ends, directly before another ESC:
            # the code behind it stays.
            j = i + 1
            if raw[j:j + 1] == b"[":
                j += 1
                while raw[j:j + 1] and raw[j:j + 1] in b"0123456789;?":
                    j += 1
            if raw[j:j + 1] == b"\x1b":
                out += raw[i:j]
                i = held = j
                continue
            end = _code_end(raw, i)
            if end is not None and i != held:
                i = end
                continue
        elif byte == b"\\":
            stray = True
        out += byte
        i += 1
    return bytes(out), stray


class TestThePayloadFunction(unittest.TestCase):

    CASES = {
        b'{"a": 1}': b'{"a": 1}',
        b'log\n{"a": 1}': b'{"a": 1}',
        b'\x1b[32m{"a": 1}\x1b[0m': b'{"a": 1}',
        b'{"a":\x1b[0m 1}': b'{"a": 1}',
        # A code needs no parameter, and takes any letter to end.
        b'{"a":\x1b[m 1}': b'{"a": 1}',
        b'\x1b[m{"a":\x1b[K 1\x1b[?25h}\x1b[m': b'{"a": 1}',
        b'no json \x1b[mhere\x1b[Z': b"no json here",
        # Inside a string nothing moves.
        b'{"a": "\x1b[31mx"}': b'{"a": "\x1b[31mx"}',
        b'{"a": "\x1b[REDACTED_TOKEN]"}': b'{"a": "\x1b[REDACTED_TOKEN]"}',
        # An escaped quote does not end the string; an escaped backslash does not
        # escape the quote after it.
        b'{"a": "x\\"\x1b[0m"}': b'{"a": "x\\"\x1b[0m"}',
        b'{"a": "x\\\\"\x1b[0m}': b'{"a": "x\\\\"}',
        b'{"a": "x\\\\\\"\x1b[0m"}': b'{"a": "x\\\\\\"\x1b[0m"}',
        # Directly after a closing quote, and directly before an opening one.
        b'["a"\x1b[0m,\x1b[1m"b"]': b'["a","b"]',
        # A string that never ends holds everything after it.
        b'{"a": "x\x1b[0m': b'{"a": "x\x1b[0m',
        # An ESC that starts no code stays, wherever it is.
        b'{"a":\x1b 1}': b'{"a":\x1b 1}',
        b'{"a":\x1b[ 1}': b'{"a":\x1b[ 1}',
        b'{"a":\x1b]0;t\x07 1}': b'{"a":\x1b]0;t\x07 1}',
        b'[\x1b["a", "b\x1b[0m"]': b'[\x1b["a", "b\x1b[0m"]',
        # A code behind the start of one that never ends stays: taken out, the
        # start would join what followed, and a second pass would remove that.
        b'[\x1b[\x1b[0mm1]': b'[\x1b[\x1b[0mm1]',
        b'[\x1b\x1b[0m[0m1]': b'[\x1b\x1b[0m[0m1]',
        b'[\x1b[3\x1b[0m\x1b[1m1m1]': b'[\x1b[3\x1b[0m1m1]',
        b"no json \x1b[0mhere": b"no json here",
        # Gate run 2. An ESC before the payload that starts no code: the capture
        # comes back whole, and the bracket behind the ESC starts nothing.
        b"\x1b[]": b"\x1b[]",
        b"\x1b[[1]": b"\x1b[[1]",
        b'\x1b{"a": 1}': b'\x1b{"a": 1}',
        b"\x1b][1]": b"\x1b][1]",
        b'banner \x1b(B\x1b[0m{"a":\x1b[0m 1}': b'banner \x1b(B\x1b[0m{"a":\x1b[0m 1}',
        b'\x1b[0m\x1b[ {"a": 1}': b'\x1b[0m\x1b[ {"a": 1}',
        b"text \x1b(B and \x1b[0mno json": b"text \x1b(B and no json",
        # Not UTF-8: nothing is removed and nothing is left off.
        '\ufeff{"a": "\u5b1b\u6d30"}'.encode("utf-16-le"):
            '\ufeff{"a": "\u5b1b\u6d30"}'.encode("utf-16-le"),
        'log {"a": 1, "\\"": [\u5b1b\u6d30]}'.encode("utf-16-be"):
            'log {"a": 1, "\\"": [\u5b1b\u6d30]}'.encode("utf-16-be"),
        b'log\x00\x1b[0m{"a":\x1b[0m 1}': b'log\x00\x1b[0m{"a":\x1b[0m 1}',
        b"\xff\xfe\x1b[0m{}": b"\xff\xfe\x1b[0m{}",
        b"": b"",
    }

    def test_each_case(self):
        for raw, expected in self.CASES.items():
            with self.subTest(raw=raw):
                self.assertEqual(expected, base.json_payload(raw))
                self.assertEqual(expected, _reference(raw))

    def test_a_capture_with_no_escape_is_only_trimmed(self):
        document = json.dumps(_osv(CARGO, "crates.io", "/src/Cargo.lock")).encode("utf-8")
        self.assertIs(document, base.json_payload(document))
        self.assertEqual(document, base.json_payload(b"banner\n" + document))

    def test_it_agrees_with_the_byte_at_a_time_reading(self):
        """Random captures over the bytes that matter, against the reference. The
        two agree on every capture with no backslash outside a string, and what
        comes back is then unchanged when handed in again. Past such a backslash
        the fast reading may differ, and it does not matter: the backslash is
        still in both, and neither parses, on the first pass or on a second."""
        rng = random.Random(3852)
        atoms = [b'"', b"\\", b"\x1b[0m", b"\x1b[", b"\x1b", b"[", b"{", b"}", b"]", b",", b":",
                 b"a", b"m", b"R", b" ", b"\x1b[31;1m", b"\x1b[?25l", b'\\"', b"\\\\", b"1",
                 b"\x1b[m", b"\x1b[0~", b"\x1b[ m", b"@", b";"]

        def parses(payload):
            try:
                json.loads(payload.decode("utf-8"))
            except ValueError:
                return False
            return True
        agreed = strays = differed = 0
        for _ in range(40000):
            raw = b"".join(rng.choice(atoms) for _ in range(rng.randrange(0, 24)))
            got, (expected, stray) = base.json_payload(raw), _read(raw)
            if not stray:
                agreed += 1
                self.assertEqual(expected, got, raw)
                self.assertEqual(got, base.json_payload(got), raw)
                continue
            strays += 1
            differed += got != expected
            self.assertIn(b"\\", got, raw)
            for payload in (got, expected, base.json_payload(got)):
                self.assertFalse(parses(payload), raw)
        self.assertGreater(agreed, 10000)
        self.assertGreater(strays, 5000)
        self.assertGreater(differed, 100)

    def test_a_capture_with_a_nul_or_a_utf16_mark_comes_back_itself(self):
        rng = random.Random(38552)
        atoms = [b'"', b"\x1b[0m", b"\x1b[", b"\x1b", b"[", b"{", b"}", b",", b"a",
                 b"m", b" ", b"\x00", b"\xff\xfe", b"\xfe\xff", b"\xff", b"\xfe"]
        other = touched = 0
        for _ in range(20000):
            raw = b"".join(rng.choice(atoms) for _ in range(rng.randrange(0, 12)))
            got = base.json_payload(raw)
            self.assertEqual(_reference(raw), got, raw)
            if b"\x00" in raw or raw[:2] in (b"\xff\xfe", b"\xfe\xff"):
                other += 1
                self.assertIs(raw, got)
            else:
                touched += got != raw
        self.assertGreater(other, 5000)
        self.assertGreater(touched, 2000)

    def test_a_string_of_a_capture_that_parses_is_the_raw_captures_own(self):
        """Every string the parsed payload holds stands, byte for byte and between
        quotes, in the raw capture."""
        rng = random.Random(38520)
        codes = [b"\x1b[0m", b"\x1b[31;1m", b"\x1b[2K", b"\x1b[?25l"]
        words = ["a", "b\\c", 'q"q', "[REDACTED_TOKEN]", "m", "x[0my", "é", ""]

        def strings(value):
            if isinstance(value, str):
                yield value
            elif isinstance(value, list):
                for one in value:
                    yield from strings(one)
            elif isinstance(value, dict):
                for key, one in value.items():
                    yield key
                    yield from strings(one)
        for _ in range(3000):
            document = [{rng.choice(words): [rng.choice(words) for _ in range(rng.randrange(3))]}
                        for _ in range(rng.randrange(1, 4))]
            raw = json.dumps(document, ensure_ascii=False).encode("utf-8")
            pieces = raw.replace(b", ", b"\0, ").replace(b": ", b"\0: ").split(b"\0")
            raw = rng.choice(codes).join(pieces) if len(pieces) > 1 else rng.choice(codes) + raw
            parsed = base.parse_json_bytes(raw)
            self.assertEqual(document, parsed)
            for text in strings(parsed):
                self.assertIn(json.dumps(text, ensure_ascii=False).encode("utf-8"), raw)


class TestThereIsOneStripper(_Capture):
    """The double strip is how this hid: `ingest_dir` stripped, and
    `parse_json_bytes` stripped again. Both now come to one function, and a strip
    put back at either site fails here."""

    INSIDE = b'{"a": "\x1b[REDACTED_TOKEN]"}'

    def test_both_sites_use_the_one_function(self):
        self.assertIs(base.json_payload, ingest_tools.json_payload)
        self.assertFalse(hasattr(base, "strip_ansi"))
        self.assertFalse(hasattr(ingest_tools, "strip_ansi"))

    def test_parse_json_bytes_refuses_a_code_inside_a_string(self):
        with self.assertRaises(ValueError):
            base.parse_json_bytes(self.INSIDE)
        self.assertEqual({"a": 1}, base.parse_json_bytes(b'\x1b[32m{"a":\x1b[0m 1}'))

    def test_ingest_dir_hands_its_adapter_the_functions_own_bytes(self):
        """What the adapter is given is `json_payload` of the file, and nothing
        else has touched it: a string with a code in it arrives with the code."""
        seen = []

        class Adapter:
            name, prefix = "osv-scanner", "OSV"

            def parse(self, raw, group):
                seen.append(raw)
                return []
        real = ingest_tools.ADAPTERS["osv-scanner"]
        self.addCleanup(ingest_tools.ADAPTERS.__setitem__, "osv-scanner", real)
        ingest_tools.ADAPTERS["osv-scanner"] = Adapter()
        for raw in (self.INSIDE, b'banner\n\x1b[0m{"a":\x1b[0m "\x1b[0m"}', b'{"a": 1}'):
            self.ingest("osv-scanner", "osv-scanner.json", raw)
            self.assertEqual(base.json_payload(raw), seen[-1])
        self.assertEqual(self.INSIDE, seen[0])

    def test_no_other_module_strips_a_capture(self):
        """No other code under skill/scripts names an ESC-and-bracket pattern of
        its own, or the retired function."""
        root = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                            "skill", "scripts")
        named = []
        for folder, _dirs, files in os.walk(root):
            for name in files:
                if name.endswith(".py"):
                    with open(os.path.join(folder, name), encoding="utf-8") as fh:
                        text = fh.read()
                    if "strip_ansi" in text or "json_payload" in text or "_CSI" in text:
                        named.append(os.path.relpath(os.path.join(folder, name), root))
                    if name != "base.py":
                        self.assertNotIn("_CSI", text, name)
                        self.assertNotIn("\\x1b", text, name)
        # bundler-audit asks the function whether its capture is JSON at all.
        self.assertEqual(["ingest_tools.py", os.path.join("tools", "base.py"),
                          os.path.join("tools", "bundler_audit.py")], sorted(named))


class TestTheCostIsLinear(unittest.TestCase):
    """At the capture cap, on the shapes built to make a matcher go back over its
    work. Each takes well under a second here; the bound is for a slow runner."""

    BOUND_SECONDS = 60

    def shapes(self):
        return {
            "codes that never end": b"{" + b"\x1b[" * (CAP // 2),
            "codes with long parameters": b"{" + (b"\x1b[" + b"0;" * 500) * (CAP // 1002),
            "a string of backslashes": b'{"a": "\x1b' + b"\\" * CAP,
            "a string of escaped quotes": b'{"a": "\x1b' + b'\\"' * (CAP // 2),
            "quotes and nothing else": b"{\x1b[0m" + b'"' * CAP,
            "many short strings": b"[\x1b[0m" + b'"abc",' * (CAP // 6) + b'"z"]',
            "one long string": b'{"a": "' + b"x" * CAP + b'\x1b[0m"}',
            # Gate run 1: every one of these codes is removed, so what is kept is
            # that many pieces. Joining them one at a time is quadratic.
            "whole codes between tokens": b"[" + (b"1,\x1b[0m" + b" " * 18) * (CAP // 24) + b"1]",
        }

    def test_each_shape_at_the_cap(self):
        for name, raw in self.shapes().items():
            with self.subTest(shape=name):
                began = time.monotonic()
                out = base.json_payload(raw)
                self.assertLess(time.monotonic() - began, self.BOUND_SECONDS)
                self.assertLessEqual(len(out), len(raw))
                del out


if __name__ == "__main__":
    unittest.main()

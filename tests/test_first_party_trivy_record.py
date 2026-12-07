"""#3824: the first-party marker reads a Trivy finding's package and version from
the advisory record its adapter wrote (#3773), not from the title.

The title is the message after the display limit, and the marker parsed it with a
looser pattern than the adapter's. One parse now feeds the marker and the dev-only
path rule (`ingest_tools._is_advisory`, pinned in tests/test_tool_path_context.py).
Each change is pinned in both directions, through `ingest_dir`. Fixtures only.
"""

import scripts.evidence as evidence
import scripts.first_party_advisory as first_party_advisory
from tests.test_first_party_shared_readers import CARGO, _Case, _ingest, _osv, _tree, _trivy

NAME, VERSION = CARGO
NORMAL = "Package: %s\nInstalled Version: %s\nVulnerability CVE-2099-12345\nSeverity: LOW" % CARGO
# Messages the title pattern parsed and the adapter's record does not.
NOT_THE_RECORDS_FORM = {
    "one line": "Package: %s Installed Version: %s Vulnerability CVE-2099-12345" % CARGO,
    "two package lines": "Package: %s\nInstalled Version: %s\nPackage: other\n" % CARGO,
    "two version lines": "Package: %s\nInstalled Version: %s\nInstalled Version: 9\n" % CARGO,
    "no space after the label": "Package:%s\nInstalled Version:%s\n" % CARGO,
    "a tab after the label": "Package:\t%s\nInstalled Version:\t%s\n" % CARGO,
}


class TestTheMarkerReadsTheRecord(_Case):

    def _one(self, text):
        return _ingest(_tree(self, "Cargo.lock"), "trivy.sarif",
                       _trivy(CARGO, "Cargo.lock", text=text))

    def test_the_usual_message_is_confirmed_as_before(self):
        findings = self._one(NORMAL)
        self.assert_first_party(findings)
        self.assertEqual({"name": NAME, "version": VERSION},
                         findings[0]["tool_evidence"]["advisory_package"])
        self.assertEqual((NAME, VERSION), first_party_advisory.advisory_package(findings[0]))

    def test_a_package_past_the_titles_cut_is_read(self):
        """The title is cut at the display limit, and held no package: the project's
        own advisory went to the advisor."""
        findings = self._one("x" * 2100 + "\n" + NORMAL)
        self.assertNotIn("Package:", findings[0]["title"])
        record = evidence.advisory_record(findings[0])
        self.assertEqual((NAME, VERSION), (record["package"], record["version"]))
        self.assert_first_party(findings)

    def test_a_message_that_is_not_the_records_form_stays_with_the_advisor(self):
        """Each of these was parsed from the title and confirmed."""
        for name, text in NOT_THE_RECORDS_FORM.items():
            with self.subTest(message=name):
                findings = self._one(text)
                self.assertIn(NAME, findings[0]["title"])
                record = evidence.advisory_record(findings[0])
                self.assertFalse(record.get("package") and record.get("version"))
                self.assertIsNone(first_party_advisory.advisory_package(findings[0]))
                self.assert_advisor_path(findings)

    def test_a_package_with_no_version_stays_with_the_advisor(self):
        findings = self._one("Package: %s\nVulnerability CVE-2099-12345" % NAME)
        record = evidence.advisory_record(findings[0])
        self.assertEqual(NAME, record["package"])
        self.assertNotIn("version", record)
        self.assert_advisor_path(findings)
        # And a version with no package.
        findings = self._one("Installed Version: %s\nVulnerability CVE-2099-12345" % VERSION)
        self.assertEqual(VERSION, evidence.advisory_record(findings[0])["version"])
        self.assert_advisor_path(findings)

    def test_the_whole_line_is_the_value(self):
        # A value is the rest of its line. The title pattern stopped a version at its
        # first space, which matched the lock; a package with a space it did not parse.
        for text in ("Package: %s extra\nInstalled Version: %s\n" % CARGO,
                     "Package: %s\nInstalled Version: %s (cargo)\n" % CARGO):
            with self.subTest(text=text):
                findings = self._one(text)
                self.assertIsNotNone(first_party_advisory.advisory_package(findings[0]))
                self.assertNotEqual(CARGO, first_party_advisory.advisory_package(findings[0]))
                self.assert_advisor_path(findings)

    def test_a_masked_record_stays_with_the_advisor(self):
        for text in ("Package: [REDACTED_TOKEN]\nInstalled Version: %s\n" % VERSION,
                     "Package: %s\nInstalled Version: [REDACTED_TOKEN]\n" % NAME):
            with self.subTest(text=text):
                findings = self._one(text)
                self.assertTrue(any("[REDACTED" in text for text in
                                    evidence.carried_advisory_text(findings[0])))
                self.assert_advisor_path(findings)

    def test_a_finding_with_no_readable_record_names_no_package(self):
        """The title alone decides nothing, whatever it says."""
        root = _tree(self, "Cargo.lock")
        good = {"kind": "vulnerability", "ids": ["X"], "package": NAME, "version": VERSION}

        def marked(record):
            tool_evidence = {"rule_id": "X", "kind": "vulnerability"}
            if record is not None:
                tool_evidence["advisory_record"] = record
            finding = {"id": "TV-001", "title": NORMAL, "source": "tool:trivy",
                       "location": {"file": "Cargo.lock", "line_start": 1},
                       "tool_evidence": tool_evidence}
            package = first_party_advisory.advisory_package(finding)
            first_party_advisory.mark([finding], root, first_party_advisory.IngestCache())
            return package, finding["tool_evidence"].get("package_origin")
        self.assertEqual(((NAME, VERSION), "first_party"), marked(good))
        for name, record in (
                ("absent", None),
                ("not an object", [NAME, VERSION]),
                ("another kind", dict(good, kind="secret")),
                ("an extra key", dict(good, note="x")),
                ("unsorted ids", dict(good, ids=["B", "A"])),
                ("an empty package", dict(good, package="")),
                ("a package that is not text", dict(good, package=[NAME])),
                ("a version that is not text", dict(good, version=1))):
            with self.subTest(record=name):
                self.assertEqual((None, None), marked(record))

    def test_an_adapter_that_names_its_package_is_read_as_before(self):
        findings = _ingest(_tree(self, "Cargo.lock"), "osv-scanner.json",
                           _osv(CARGO, "crates.io", "/src/Cargo.lock"))
        self.assertEqual(CARGO, first_party_advisory.advisory_package(findings[0]))
        self.assert_first_party(findings)
        # Its record is not what names it: without the two fields there is no package.
        del findings[0]["tool_evidence"]["package_name"]
        self.assertIsNone(first_party_advisory.advisory_package(findings[0]))

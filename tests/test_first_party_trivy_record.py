"""#3824: the first-party marker reads a Trivy finding's package and version from
the advisory record its adapter wrote (#3773), not from the title.

The title is the message after the display limit, and the marker parsed it with a
looser pattern than the adapter's. One parse now feeds the marker and the dev-only
path rule (`ingest_tools._is_advisory`, pinned in tests/test_tool_path_context.py).
Each change is pinned in both directions, through `ingest_dir`. Fixtures only.
"""

import os
import tempfile

import scripts.evidence as evidence
import scripts.first_party_advisory as first_party_advisory
from tests.test_first_party_advisories import (
    PY_REGISTRY, PY_ROOT, _UV_REGISTRY, _py_tree, _pyproject, _uv_entry)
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
# Past the title's cut, so only the record names the package.
PAST_THE_CUT = "x" * 2100 + "\n"
MASK = "[REDACTED_TOKEN]"
HIGH = {"tags": ("vulnerability", "security", "HIGH"), "severity": "8.1"}


def _cargo_tree(test, name, version):
    """A Cargo project whose one in-tree, publishable package is (name, version)."""
    d = tempfile.TemporaryDirectory()
    test.addCleanup(d.cleanup)
    root = os.path.realpath(d.name)
    entry = 'name = "%s"\nversion = "%s"\n' % (name, version)
    with open(os.path.join(root, "Cargo.lock"), "w", encoding="utf-8") as fh:
        fh.write("version = 3\n\n[[package]]\n" + entry)
    with open(os.path.join(root, "Cargo.toml"), "w", encoding="utf-8") as fh:
        fh.write("[package]\n" + entry)
    return root


def _text(package, lead=""):
    return lead + ("Package: %s\nInstalled Version: %s\nVulnerability CVE-2099-12345\n"
                   % package)


def _with_rule(document, rule_id):
    run = document["runs"][0]
    run["tool"]["driver"]["rules"][0]["id"] = rule_id
    run["results"][0]["ruleId"] = rule_id
    return document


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


class TestAMaskedRecordIsNeverConfirmed(_Case):
    """Gate run 1, item 1. The marker checked the record's shape and not whether
    redaction had touched it. A rule id of `[REDACTED_TOKEN]` beside a package past
    the title's cut was confirmed with no advisor: LOW a certified PASS and HIGH a
    certified FAIL, where main reports INCONCLUSIVE. A mask in the rule id, the
    package or the version now leaves the finding with the advisor, at any length."""

    def assert_queued(self, findings):
        """`assert_advisor_path` for any severity: not marked, queued, not certified."""
        self.assertEqual(1, len(findings))
        self.assertFalse(evidence.is_first_party_advisory(findings[0]))
        self.assertNotIn("package_origin", findings[0]["tool_evidence"])
        self.assertEqual(1, len(evidence.build_verify_queue(findings)[0]))

    def test_a_masked_rule_id_at_low_and_high(self):
        for lead in (PAST_THE_CUT, ""):
            for name, severity in (("LOW", {}), ("HIGH", HIGH)):
                with self.subTest(long=bool(lead), severity=name):
                    document = _with_rule(
                        _trivy(CARGO, "Cargo.lock", text=_text(CARGO, lead), **severity), MASK)
                    findings = _ingest(_tree(self, "Cargo.lock"), "trivy.sarif", document)
                    self.assertEqual(MASK, evidence.tool_rule_id(findings[0]))
                    self.assertEqual(CARGO, first_party_advisory.advisory_package(findings[0]))
                    if name == "LOW":
                        self.assert_advisor_path(findings)
                    else:
                        self.assert_queued(findings)
                        self.assertEqual("HIGH", findings[0]["severity"])
                    # The same finding under its real id is the project's own.
                    document = _trivy(CARGO, "Cargo.lock", text=_text(CARGO, lead), **severity)
                    findings = _ingest(_tree(self, "Cargo.lock"), "trivy.sarif", document)
                    self.assertTrue(evidence.is_first_party_advisory(findings[0]))

    def test_a_mask_the_lock_spells_out_is_still_a_mask(self):
        """The lock holds the literal mask, so the pair matches it exactly. (The
        earlier form of this test put the mask in the message only, where no lock
        could match, and so guarded nothing.)"""
        for package in ((NAME, "1.2.3+" + MASK), (NAME + "-" + MASK, VERSION)):
            for lead in (PAST_THE_CUT, ""):
                with self.subTest(package=package, long=bool(lead)):
                    root = _cargo_tree(self, *package)
                    findings = _ingest(root, "trivy.sarif",
                                       _trivy(package, "Cargo.lock", text=_text(package, lead)))
                    self.assertEqual(package, first_party_advisory.advisory_package(findings[0]))
                    self.assert_advisor_path(findings)
        # The fixture does confirm a pair with no mask in it.
        package = (NAME, "1.2.3+build")
        findings = _ingest(_cargo_tree(self, *package), "trivy.sarif",
                           _trivy(package, "Cargo.lock", text=_text(package)))
        self.assert_first_party(findings)

    def _marked(self, package, rule_id="X", ids=("X",)):
        """Whether the marker confirms a hand-built Trivy finding for `package`."""
        finding = {"id": "TV-001", "title": "t", "source": "tool:trivy",
                   "location": {"file": "Cargo.lock", "line_start": 1},
                   "tool_evidence": {"rule_id": rule_id, "kind": "vulnerability",
                                     "advisory_record": {
                                         "kind": "vulnerability", "ids": list(ids),
                                         "package": package[0], "version": package[1]}}}
        first_party_advisory.mark([finding], _cargo_tree(self, *package),
                                  first_party_advisory.IngestCache())
        return "package_origin" in finding["tool_evidence"]

    def test_a_text_redaction_would_still_change_is_masked_too(self):
        token = "ghp_" + "a" * 36            # built here: no secret-shaped literal
        self.assertTrue(self._marked(CARGO))
        self.assertFalse(self._marked((NAME, "1.2.3+" + token)))
        self.assertFalse(self._marked(CARGO, rule_id=token, ids=(token,)))

    def test_each_place_a_mask_can_sit(self):
        """The rule id and the record's ids are separate texts, and either decides."""
        self.assertFalse(self._marked(CARGO, rule_id=MASK))
        self.assertFalse(self._marked(CARGO, ids=(MASK,)))
        self.assertFalse(self._marked(CARGO, ids=("A", MASK + " (2)")))

    def test_another_adapters_masked_advisory_is_not_confirmed_either(self):
        package = (NAME, "1.2.3+" + MASK)
        findings = _ingest(_cargo_tree(self, *package), "osv-scanner.json",
                           _osv(package, "crates.io", "/src/Cargo.lock"))
        self.assertEqual(package, first_party_advisory.advisory_package(findings[0]))
        self.assert_advisor_path(findings)


class TestTheRecordsPairIsComparedAsWritten(_Case):
    """Gate run 1, item 3. Nothing failed when the package or version read from the
    record was lowercased, or the package lost a trailing slash (M11, M12, M13). The
    lock's entry and the record's pair are compared as each was written."""

    def test_another_spelling_of_the_locks_entry_stays_with_the_advisor(self):
        lock = ("workspace-app", "1.2.3-rc")
        cases = {
            "the version in another case": ("workspace-app", "1.2.3-RC"),
            "the package in another case": ("Workspace-App", "1.2.3-rc"),
            "a trailing slash on the package": ("workspace-app/", "1.2.3-rc"),
            "a trailing slash on the version": ("workspace-app", "1.2.3-rc/"),
        }
        for lead in ("", PAST_THE_CUT):
            for name, package in cases.items():
                with self.subTest(case=name, long=bool(lead)):
                    findings = _ingest(_cargo_tree(self, *lock), "trivy.sarif",
                                       _trivy(package, "Cargo.lock", text=_text(package, lead)))
                    self.assertEqual(package, first_party_advisory.advisory_package(findings[0]))
                    self.assertEqual(package, evidence.advisory_release(findings[0]))
                    self.assert_advisor_path(findings)
            with self.subTest(case="the lock's own spelling", long=bool(lead)):
                findings = _ingest(_cargo_tree(self, *lock), "trivy.sarif",
                                   _trivy(lock, "Cargo.lock", text=_text(lock, lead)))
                self.assert_first_party(findings)

    def test_the_locks_entry_in_upper_case_is_not_the_records_lower_case(self):
        lock = ("Workspace-App", "1.2.3-RC")
        for package in (("workspace-app", "1.2.3-RC"), ("Workspace-App", "1.2.3-rc")):
            with self.subTest(package=package):
                findings = _ingest(_cargo_tree(self, *lock), "trivy.sarif",
                                   _trivy(package, "Cargo.lock", text=_text(package)))
                self.assert_advisor_path(findings)


KELVIN = "\u212a"                     # KELVIN SIGN: `str.lower` gives an ASCII `k`
PY_K = ("acme-libk", "1.2.0")


def _py_k_tree(test):
    """A uv project whose editable member is `acme-libk`."""
    d = tempfile.TemporaryDirectory()
    test.addCleanup(d.cleanup)
    root = os.path.realpath(d.name)
    lock = ('version = 1\nrequires-python = ">=3.11"\n\n'
            + _uv_entry(*PY_ROOT, '{ editable = "." }')
            + _uv_entry(*PY_K, '{ editable = "packages/lib" }')
            + _uv_entry(*PY_REGISTRY, _UV_REGISTRY))
    _py_tree(root, lock=lock, member=_pyproject(*PY_K))
    return root


class TestANameThatIsNotAProjectNameFoldsOntoNothing(_Case):
    """Gate run 1, item 2. The marker lowercased the package before any ASCII check,
    so `acme-lib` + U+212A matched the project's own `acme-libk`. Only an ASCII name
    that is a PEP 508 project name is normalised; any other gets no mark."""

    def test_the_kelvin_sign_long_and_short(self):
        self.assertEqual("k", KELVIN.lower())
        package = ("acme-lib" + KELVIN, PY_K[1])
        for lead in ("", PAST_THE_CUT):
            with self.subTest(long=bool(lead)):
                findings = _ingest(_py_k_tree(self), "trivy.sarif",
                                   _trivy(package, "uv.lock", text=_text(package, lead)))
                self.assertEqual(package, first_party_advisory.advisory_package(findings[0]))
                self.assert_advisor_path(findings)

    def test_from_another_adapter_too(self):
        package = ("acme-lib" + KELVIN, PY_K[1])
        findings = _ingest(_py_k_tree(self), "osv-scanner.json",
                           _osv(package, "PyPI", "/src/uv.lock"))
        self.assert_advisor_path(findings)

    def test_an_ascii_spelling_of_the_project_is_still_its_own(self):
        for name in ("acme-libk", "Acme_LibK", "ACME.LIBK"):
            for lead in ("", PAST_THE_CUT):
                with self.subTest(name=name, long=bool(lead)):
                    package = (name, PY_K[1])
                    findings = _ingest(_py_k_tree(self), "trivy.sarif",
                                       _trivy(package, "uv.lock", text=_text(package, lead)))
                    self.assert_first_party(findings)

"""#3824: the first-party marker reads a Trivy finding's package and version from
the advisory record its adapter wrote (#3773), not from the title.

The title is the message after the display limit, and the marker parsed it with a
looser pattern than the adapter's. One parse now feeds the marker and the dev-only
path rule (`ingest_tools._is_advisory`, pinned in tests/test_tool_path_context.py).
Each change is pinned in both directions, through `ingest_dir`. Fixtures only.
"""

import os
import tempfile

import copy
import json

import scripts.advisory_groups as groups_mod
import scripts.evidence as evidence
import scripts.first_party_advisory as first_party_advisory
import scripts.synth.corroborate as corroborate
import scripts.synth.findings as findings_mod
import scripts.synth.report as report_mod
from scripts.tools.base import INERT_CUT, INERT_TEXT_MAX, inert_text
from tests.test_first_party_advisories import (
    NPM_MEMBER, PY_MEMBER, PY_REGISTRY, PY_ROOT, _UV_REGISTRY, _py_tree, _pyproject, _uv_entry)
from tests.test_first_party_shared_readers import (
    CARGO, _Case, _ingest, _osv, _tree, _trivy, _verdict)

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


class TestAnIdentityThatIsNotSeenWholeIsNeverConfirmed(_Case):
    """Final gate run, items 1 and 2. The mask check read the rule id after the
    display cut, and a record whose writer had dropped an oversized id: a mask past
    the cut was not there to be seen, and the finding was confirmed with no advisor.
    A finding whose rule id, package or version its record does not hold whole now
    stays with the advisor."""

    def assert_queued(self, findings, severity):
        self.assertEqual(1, len(findings))
        self.assertEqual(severity, findings[0]["severity"])
        self.assertFalse(evidence.is_first_party_advisory(findings[0]))
        self.assertNotIn("package_origin", findings[0]["tool_evidence"])
        self.assertEqual(1, len(evidence.build_verify_queue(findings)[0]))
        self.assertEqual(("INCONCLUSIVE", ["tool_reported"]), _verdict(findings))

    def test_a_mask_past_the_cut_of_an_oversized_rule_id(self):
        """The gate 1 and gate 4 probe: Trivy, a Cargo lock, LOW and HIGH."""
        rule = "CVE-" + "a" * 2100 + MASK
        for lead in ("", PAST_THE_CUT):
            for severity, tags in (("LOW", {}), ("HIGH", HIGH)):
                with self.subTest(long=bool(lead), severity=severity):
                    document = _with_rule(
                        _trivy(CARGO, "Cargo.lock", text=_text(CARGO, lead), **tags), rule)
                    findings = _ingest(_tree(self, "Cargo.lock"), "trivy.sarif", document)
                    shown = evidence.tool_rule_id(findings[0])
                    self.assertNotIn(MASK, shown)              # cut away, not there to read
                    self.assertLess(len(shown), len(rule))
                    self.assertNotIn(MASK, "".join(evidence.carried_advisory_text(findings[0])))
                    self.assertEqual(CARGO, first_party_advisory.advisory_package(findings[0]))
                    self.assert_queued(findings, severity)

    def test_an_oversized_rule_id_with_no_mask_is_not_confirmed_either(self):
        """What followed the cut is unknown, so the cut decides, not the mask."""
        for size, whole in ((INERT_TEXT_MAX - 4, True), (INERT_TEXT_MAX - 3, False)):
            with self.subTest(size=size):
                rule = "CVE-" + "a" * size
                findings = _ingest(_tree(self, "Cargo.lock"), "trivy.sarif",
                                   _with_rule(_trivy(CARGO, "Cargo.lock"), rule))
                self.assertEqual(whole, evidence.tool_rule_id(findings[0]) == rule)
                if whole:
                    self.assert_first_party(findings)
                else:
                    self.assert_advisor_path(findings)

    def test_a_rule_id_the_neutralizer_changes_is_not_confirmed(self):
        findings = _ingest(_tree(self, "Cargo.lock"), "trivy.sarif",
                           _with_rule(_trivy(CARGO, "Cargo.lock"), "CVE-2099\x1b[2K-1"))
        self.assertNotIn("ids", evidence.advisory_record(findings[0]))
        self.assert_advisor_path(findings)

    def test_an_oversized_masked_version_the_lock_spells_out(self):
        """Item 2: osv-scanner, whose record writer drops the oversized version. The
        finding's own `vulnerable_versions` is the lock's literal value."""
        for package in ((NAME, "1.2.3+" + "x" * 2100 + MASK), (NAME, "1.2.3+" + "x" * 2100),
                        (NAME + "-" + "x" * 2100 + MASK, VERSION)):
            for severity in ("LOW", "HIGH"):
                with self.subTest(package=[part[-20:] for part in package], severity=severity):
                    findings = _ingest(_cargo_tree(self, *package), "osv-scanner.json",
                                       _osv(package, "crates.io", "/src/Cargo.lock",
                                            severity=severity))
                    self.assertEqual(package, first_party_advisory.advisory_package(findings[0]))
                    self.assertIsNone(evidence.advisory_release(findings[0]))
                    self.assert_queued(findings, severity)
        # The same lock entry at a length the record holds is the project's own.
        package = (NAME, "1.2.3+" + "x" * 100)
        findings = _ingest(_cargo_tree(self, *package), "osv-scanner.json",
                           _osv(package, "crates.io", "/src/Cargo.lock"))
        self.assert_first_party(findings)

    def test_a_cut_rule_id_that_reads_as_one_of_its_aliases(self):
        """Final review. The record keeps an alias written as 2,000 characters and
        the cut's mark, which is what a longer rule id reads as once cut: the cut id
        was then among the record's ids."""
        self.assertEqual((INERT_TEXT_MAX, INERT_CUT),
                         (evidence.RULE_ID_MAX, evidence.RULE_ID_CUT))
        rules = {"a mask past the cut": "A" * 2100 + MASK,
                 "an escape at the cut": "A" * 1998 + "\x1b" + "B" * 200 + MASK}

        def osv(rule, alias, severity):
            document = _osv(CARGO, "crates.io", "/src/Cargo.lock", severity=severity)
            vuln = document["results"][0]["packages"][0]["vulnerabilities"][0]
            vuln["id"], vuln["aliases"] = rule, [alias]
            return "osv-scanner.json", document

        def cargo_audit(rule, alias, severity):
            cvss = {"LOW": None, "HIGH": {"score": 8.1}}[severity]
            return "cargo-audit.json", {"vulnerabilities": {"list": [{
                "advisory": {"id": rule, "aliases": [alias], "title": "affected", "cvss": cvss},
                "package": {"name": NAME, "version": VERSION}, "versions": {}}]}}
        for adapter in (osv, cargo_audit):
            for name, rule in rules.items():
                for severity in ("LOW", "HIGH"):
                    with self.subTest(adapter=adapter.__name__, rule=name, severity=severity):
                        shown = inert_text(rule)
                        self.assertTrue(shown.endswith(INERT_CUT) and MASK not in shown)
                        findings = _ingest(_tree(self, "Cargo.lock"), *adapter(rule, shown, severity))
                        self.assertEqual(shown, evidence.tool_rule_id(findings[0]))
                        self.assertEqual([shown], evidence.advisory_record(findings[0])["ids"])
                        self.assertNotIn(MASK, json.dumps(findings[0]))
                        self.assert_queued(findings, severity)
            # The same report under an id of ordinary length is the project's own.
            for severity in ("LOW", "HIGH"):
                findings = _ingest(_tree(self, "Cargo.lock"),
                                   *adapter("RUSTSEC-2099-0001", "CVE-2099-1", severity))
                self.assertEqual(severity, findings[0]["severity"])
                self.assertTrue(evidence.is_first_party_advisory(findings[0]))

    def test_a_rule_id_that_reads_as_cut_is_refused_whatever_the_record_holds(self):
        package = (NAME, VERSION)

        def whole(rule, ids=None):
            return evidence.advisory_names_whole(
                {"source": "tool:osv-scanner", "tool_evidence": {
                    "rule_id": rule, "advisory_record": {
                        "kind": "vulnerability", "ids": sorted(ids or [rule]),
                        "package": NAME, "version": VERSION}}}, package)
        self.assertTrue(whole("X"))
        self.assertTrue(whole("A" * INERT_TEXT_MAX))
        self.assertTrue(whole("X" + INERT_CUT + "Y"))               # the mark inside an id
        self.assertFalse(whole("A" * INERT_TEXT_MAX + INERT_CUT))    # as a cut id reads
        self.assertFalse(whole("X" + INERT_CUT))                     # any id ending in the mark
        self.assertFalse(whole("A" * (INERT_TEXT_MAX + 1)))          # over the limit, unmarked

    def test_the_record_must_hold_the_rule_id_and_the_pair(self):
        root = _tree(self, "Cargo.lock")

        def marked(source="tool:osv-scanner", rule="X", **record):
            held = {"kind": "vulnerability", "ids": ["X"], "package": NAME, "version": VERSION}
            held.update(record)
            held = {key: value for key, value in held.items() if value is not None}
            tool_evidence = {"rule_id": rule, "package_name": NAME,
                             "vulnerable_versions": VERSION, "advisory_record": held}
            if source == "tool:osv-scanner":
                tool_evidence["ecosystem"] = "crates.io"
            if record.get("drop"):
                del tool_evidence["advisory_record"]
            finding = {"id": "OS-001", "title": "t", "source": source,
                       "location": {"file": "Cargo.lock", "line_start": 1},
                       "tool_evidence": tool_evidence}
            first_party_advisory.mark([finding], root, first_party_advisory.IngestCache())
            return "package_origin" in finding["tool_evidence"]
        self.assertTrue(marked())
        self.assertTrue(marked(source="tool:cargo-audit"))
        self.assertTrue(marked(ids=["A", "X"]))
        for name, record in (
                ("another id", {"ids": ["Y"]}), ("no ids", {"ids": None}),
                ("ids over the bound", {"ids": None, "ids_over_bound": 40}),
                ("another package", {"package": NAME + "x"}), ("no package", {"package": None}),
                ("another version", {"version": VERSION + "0"}), ("no version", {"version": None}),
                ("an unreadable record", {"note": "x"})):
            with self.subTest(record=name):
                self.assertFalse(marked(**record))
        self.assertFalse(marked(rule="X" + "\u2026"))
        self.assertFalse(marked(rule=None, ids=["X"]))


def _osv_aliased(aliases, severity):
    document = _osv(CARGO, "crates.io", "/src/Cargo.lock", severity=severity)
    vuln = document["results"][0]["packages"][0]["vulnerabilities"][0]
    vuln["id"], vuln["aliases"] = "GHSA-1", aliases
    return "osv-scanner.json", document


def _cargo_audit_aliased(aliases, severity):
    cvss = {"LOW": None, "HIGH": {"score": 8.1}}[severity]
    return "cargo-audit.json", {"vulnerabilities": {"list": [{
        "advisory": {"id": "RUSTSEC-2099-0001", "aliases": aliases, "title": "affected",
                     "cvss": cvss},
        "package": {"name": NAME, "version": VERSION}, "versions": {}}]}}


class TestADroppedAliasIsNeverConfirmed(_Case):
    """#3846. An alias is no part of the rule id or the pair, so #3838's checks never
    missed one the record's writer dropped: a mask in it was in no text anyone read,
    and the finding was confirmed with no advisor. The writer now says it dropped a
    field (`dropped`), and such a finding stays with the advisor."""

    assert_queued = TestAnIdentityThatIsNotSeenWholeIsNeverConfirmed.assert_queued
    ADAPTERS = (_osv_aliased, _cargo_audit_aliased)
    #: Every one of these was confirmed on main, at LOW and at HIGH.
    DROPPED = {
        "oversized, masked (the issue)": ["C" * 2100 + MASK],
        "oversized": ["C" * 2100],
        "a control character and a mask": ["\x1b" + MASK],
        "a control character": ["CVE\x1b-1"],
        "a list": [[MASK]],
        "an object": [{"a": MASK}],
        "a number": [7],
        "beside a clean alias": ["CVE-2099-1", "C" * 2100 + MASK],
        "aliases that are an object": {"a": MASK},
        "aliases that are text": "C" * 2100 + MASK,
        # Gate run 2: a value that is falsy and is not a list is still one the
        # scanner wrote. `aliases or None` in an adapter would hide each of these.
        "aliases that are 0": 0, "aliases that are 0.0": 0.0,
        "aliases that are false": False, "aliases that are an empty object": {},
    }
    #: What the scanner did not write is not a drop: these stay the project's own.
    NOT_DROPPED = {
        "an ordinary alias": ["CVE-2099-1"], "no aliases": None, "an empty list": [],
        "a null alias": [None], "an empty alias": [""], "empty text": "",
    }

    def test_an_alias_the_writer_dropped_at_low_and_high(self):
        for adapter in self.ADAPTERS:
            for name, aliases in self.DROPPED.items():
                for severity in ("LOW", "HIGH"):
                    with self.subTest(adapter=adapter.__name__, aliases=name, severity=severity):
                        findings = _ingest(_tree(self, "Cargo.lock"), *adapter(aliases, severity))
                        record = evidence.advisory_record(findings[0])
                        self.assertEqual(["ids"], record["dropped"])
                        self.assertEqual((NAME, VERSION), (record["package"], record["version"]))
                        self.assertIn(evidence.tool_rule_id(findings[0]), record["ids"])
                        self.assertNotIn(MASK, "".join(evidence.carried_advisory_text(findings[0])))
                        self.assert_queued(findings, severity)

    def test_an_alias_the_scanner_did_not_write_is_not_a_drop(self):
        for adapter in self.ADAPTERS:
            for name, aliases in self.NOT_DROPPED.items():
                for severity in ("LOW", "HIGH"):
                    with self.subTest(adapter=adapter.__name__, aliases=name, severity=severity):
                        findings = _ingest(_tree(self, "Cargo.lock"), *adapter(aliases, severity))
                        self.assertNotIn("dropped", evidence.advisory_record(findings[0]))
                        self.assertEqual(severity, findings[0]["severity"])
                        self.assertTrue(evidence.is_first_party_advisory(findings[0]))

    def test_cargo_audit_aliases_that_cannot_be_read_through_fail_the_capture(self):
        """Gate runs 1 and 2, as on main: a number or a boolean that is TRUTHY
        raises in cargo-audit's parse before any record is written, and the capture
        yields no finding to confirm. A falsy one (`0`, `0.0`, `false`) does not
        raise: it reaches the writer and is a dropped alias, above. osv-scanner
        reads every one of these as a dropped alias."""
        for aliases in (7, 1.5, True):
            with self.subTest(aliases=aliases):
                self.assertEqual([], _ingest(_tree(self, "Cargo.lock"),
                                             *_cargo_audit_aliased(aliases, "LOW")))
                findings = _ingest(_tree(self, "Cargo.lock"), *_osv_aliased(aliases, "LOW"))
                self.assertEqual(["ids"], evidence.advisory_record(findings[0])["dropped"])
                self.assert_queued(findings, "LOW")

    def test_any_dropped_field_refuses_whatever_else_the_record_holds(self):
        """The marker's own check, apart from the adapters: a record that names the
        rule id and the pair whole is refused for a drop of any field."""
        def finding(**more):
            return {"source": "tool:osv-scanner", "tool_evidence": {
                "rule_id": "X", "advisory_record": dict(
                    {"kind": "vulnerability", "ids": ["X"], "package": NAME,
                     "version": VERSION}, **more)}}
        self.assertTrue(evidence.advisory_names_whole(finding(), CARGO))
        for field in ("ecosystem", "ids", "package", "scanner_location", "version"):
            with self.subTest(field=field):
                self.assertFalse(evidence.advisory_names_whole(finding(dropped=[field]), CARGO))


OTHER = ("serde", "1.0.0")                 # a registry crate: no package of the project's


def _osv_twice(package, severity, ecosystem=None):
    """One osv result naming one advisory against one package twice: once with a
    clean alias list, once with an alias the record's writer drops."""
    document = _osv(package, ecosystem, "/src/Cargo.lock", severity=severity)
    packages = document["results"][0]["packages"]
    packages.append(copy.deepcopy(packages[0]))
    for entry, aliases in zip(packages, (["CVE-2099-1"], ["CVE-2099-1", "C" * 2100 + MASK])):
        entry["vulnerabilities"][0].update(id="GHSA-1", aliases=aliases)
    return "osv-scanner.json", document


def _cargo_audit_twice(package, severity, ecosystem=None):
    cvss = {"LOW": None, "HIGH": {"score": 8.1}}[severity]
    source = {"crates.io": "registry+https://github.com/rust-lang/crates.io-index"}.get(ecosystem)
    return "cargo-audit.json", {"vulnerabilities": {"list": [{
        "advisory": {"id": "RUSTSEC-2099-0001", "aliases": aliases, "title": "affected",
                     "cvss": cvss},
        "package": dict({"name": package[0], "version": package[1]},
                        **({"source": source} if source else {})),
        "versions": {}} for aliases in (["CVE-2099-1"], ["CVE-2099-1", "C" * 2100 + MASK])]}}


class TestADroppedAliasDoesNotSplitAnAdvisory(_Case):
    """#3846 gate run 1. A record with no ecosystem is grouped by a digest of the
    whole record, and `dropped` was in it: two reports of one advisory, one with an
    oversized alias, became two questions and two advisor slots. `dropped` is no
    part of any group, so the grouping is what it was before the key existed."""

    ADAPTERS = (_osv_twice, _cargo_audit_twice)

    def test_two_reports_of_one_advisory_are_one_question_and_one_row(self):
        for adapter in self.ADAPTERS:
            for ecosystem in (None, "crates.io"):       # by the record, and by the release
                for severity in ("LOW", "HIGH"):
                    with self.subTest(adapter=adapter.__name__, ecosystem=ecosystem,
                                      severity=severity):
                        findings = _ingest(_tree(self, "Cargo.lock"),
                                           *adapter(OTHER, severity, ecosystem))
                        said = [evidence.advisory_record(f).get("dropped") for f in findings]
                        if len(findings) == 2:
                            self.assertEqual([None, ["ids"]], sorted(said, key=bool))
                        groups_mod.assign(findings)
                        self.assertEqual(1, len({groups_mod.group_of(f) for f in findings}))
                        rows, _ = corroborate.prepare_for_queue(copy.deepcopy(findings), None)
                        self.assertEqual(1, len(rows))
                        self.assertEqual(1, len(evidence.build_verify_queue(rows)[0]))
                        report = _report(findings)
                        self.assertEqual(1, len(report["findings"]))

    def test_the_marker_still_refuses_the_report_whose_alias_was_dropped(self):
        """Against the project's own package the two are told apart, by the marker:
        the clean report is confirmed and the other stays with the advisor."""
        for adapter in self.ADAPTERS:
            for severity in ("LOW", "HIGH"):
                with self.subTest(adapter=adapter.__name__, severity=severity):
                    findings = _ingest(_tree(self, "Cargo.lock"),
                                       *adapter(CARGO, severity, "crates.io"))
                    own = {bool(evidence.advisory_record(f).get("dropped")):
                           evidence.is_first_party_advisory(f) for f in findings}
                    self.assertEqual({False: True, True: False}, own)
                    queue = evidence.build_verify_queue(findings)[0]
                    self.assertEqual(1, len(queue))
                    self.assertIn("dropped", evidence.advisory_record(queue[0]["finding"]))


def _report(findings):
    return report_mod.build_report(report_mod.ReportInputs(
        run=report_mod.RunConfig(target="project", fail_on="high",
                                 timestamp="2026-11-22T00:00:00Z"),
        findings=findings_mod.FindingSet(findings=copy.deepcopy(findings), verdicts={},
                                         verdicts_supplied=True)))


def _reasoning(findings):
    report = report_mod.build_report(report_mod.ReportInputs(
        run=report_mod.RunConfig(target="project", fail_on="high",
                                 timestamp="2026-11-22T00:00:00Z"),
        findings=findings_mod.FindingSet(findings=copy.deepcopy(findings), verdicts={},
                                         verdicts_supplied=True)))
    return [row["evidence"]["reasoning"] for row in report["findings"]]


class TestTheConfirmationNamesWhatWasMatched(_Case):
    """Final gate run, item 3: the reasoning said `Cargo member` for an npm or a
    Python match."""

    def test_each_ecosystems_reasoning(self):
        said = "Advisory database matched the exact name and version of this project's " \
               "in-tree publishable %s."
        for lock, package, member in (("Cargo.lock", CARGO, "Cargo member"),
                                      ("package-lock.json", NPM_MEMBER, "npm package"),
                                      ("uv.lock", PY_MEMBER, "Python package")):
            for lead in (PAST_THE_CUT, ""):
                with self.subTest(lock=lock, long=bool(lead)):
                    findings = _ingest(_tree(self, lock), "trivy.sarif",
                                       _trivy(package, lock, text=_text(package, lead)))
                    self.assert_first_party(findings)
                    self.assertEqual([said % member], _reasoning(findings))

    def test_every_lock_the_marker_reads_has_its_name(self):
        self.assertEqual(set(first_party_advisory.FIRST_PARTY_LOCKS),
                         set(evidence.FIRST_PARTY_MEMBERS))
        for lock, member in evidence.FIRST_PARTY_MEMBERS.items():
            ecosystem = first_party_advisory.LOCK_ECOSYSTEMS[lock]
            self.assertEqual({"crates.io": "Cargo member", "npm": "npm package",
                              "PyPI": "Python package"}[ecosystem], member)
            for path in (lock, "sub/" + lock):
                self.assertEqual(member, evidence.first_party_member(
                    {"location": {"file": path}}))
        # A path spelled with backslashes names the same lock.
        self.assertEqual("npm package", evidence.first_party_member(
            {"location": {"file": "sub\\package-lock.json"}}))
        for location in (None, {}, {"file": None}, {"file": "go.sum"}, {"file": "Cargo.lock.bak"}):
            self.assertEqual("package", evidence.first_party_member({"location": location}))

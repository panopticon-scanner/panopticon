"""#3863: under a doc tree a finding is INFO, and stays INFO.

The doc-tree policy (#487) publishes a code finding under `docs/` at INFO. The
override and range discipline (#3330) ran after it, saw an INFO off its code's
default, and reset it to that default: with an override object that has no reason
on any catalog, and with none at all on a catalog whose codes have a
`severity_range`. The finding was published HIGH again and failed the gate, with
`doc_policy.downgraded_from` still on it.

Every test runs on the shipped catalog and on one that has ranges.
"""
import contextlib
import functools
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

import scripts.evidence as evidence_mod
import scripts.ocrdb as ocrdb
import scripts.synth.codes as codes_mod
import scripts.synth.corroborate as corroborate_mod
import scripts.synth.findings as findings_mod

# A code of each default severity, one of them in a ceilinged domain (TST).
DEFAULTS = {"SEC-A1A": "HIGH", "COD-A1A": "MEDIUM", "COD-B2B": "LOW", "TST-B1A": "MEDIUM"}
WRITTEN = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
ABSENT = object()
OVERRIDES = (
    ("no override object", ABSENT),
    ("an empty override object", {}),
    ("an override with a reason", {"reason": "it is worse here"}),
    ("an override citing a raise rung", {"reason": "the condition holds", "rung": "raise_when[0]"}),
    ("an override citing a lower rung", {"reason": "the condition holds", "rung": "lower_when[0]"}),
    ("an override with a modifier reason", {"reason": "test-or-fixture-scope: only a doc"}),
)
MARKER = findings_mod.DOC_TREE_FIELD


@functools.lru_cache(maxsize=1)
def _ranged():
    """A catalog whose every code has a `severity_range`, as OCRDb 0.7.0 does."""
    path = Path(__file__).parent.parent / "fixtures" / "ocrdb-0.7.0-dev.json"
    with path.open(encoding="utf-8") as fh:
        return json.load(fh)


def _catalogs():
    return (("the shipped catalog", ocrdb.load_bundle()), ("a catalog with ranges", _ranged()))


def _raw(code, written, override=ABSENT, path="docs/guide.md", **more):
    """A finding as a reviewer's file holds it."""
    raw = {"title": "the finding", "description": "d", "confidence": "CERTAIN",
           "category": "quality", "exploit_scenario": "s", "severity": written,
           "location": {"file": path, "line_start": 1}}
    if code is not None:
        raw["code"] = code
    if override is not ABSENT:
        raw["severity_override"] = dict(override)
    raw.update(more)
    return raw


def _keys(value):
    """Every key anywhere in a JSON value."""
    if isinstance(value, dict):
        for key, inner in value.items():
            yield key
            yield from _keys(inner)
    elif isinstance(value, list):
        for inner in value:
            yield from _keys(inner)


class _Tree(unittest.TestCase):
    """A reviewed tree with one doc file, one source file and no `docs/missing.md`."""

    @classmethod
    def setUpClass(cls):
        tree = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tree.cleanup)
        cls.root = tree.name
        for rel in ("docs/guide.md", "src/app.py"):
            os.makedirs(os.path.dirname(os.path.join(cls.root, rel)), exist_ok=True)
            with open(os.path.join(cls.root, rel), "w", encoding="utf-8") as fh:
                fh.write("x = 1\n")

    def synthesize(self, bundle, claim, cell="SEC", extra=()):
        """`(exit code, report, stderr)` for one reviewer file holding `claim`."""
        import scripts.synthesize as syn
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "findings-app-%s.json" % cell)
            with open(path, "w", encoding="utf-8") as fh:
                json.dump({"findings": [claim]}, fh)
            out, err = os.path.join(d, "report.json"), io.StringIO()
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err), \
                    mock.patch("scripts.ocrdb.load_bundle", return_value=bundle):
                code = syn.main(["--repo", "--target", self.root, "--root", self.root,
                                 "--gate-unverified", "--fail-on", "high", "--out", out,
                                 *extra, path])
            with open(out, encoding="utf-8") as fh:
                return code, json.load(fh), err.getvalue()

    def governed(self, code, written, override=ABSENT, path="docs/guide.md", **more):
        """The finding as synthesis holds it once the doc-tree policy has run."""
        finding = findings_mod.normalize_finding(
            findings_mod.agent_finding(dict(_raw(code, written, override, path, **more), id="F-1")))
        findings_mod.apply_doc_severity_policy([finding], "standard", root=self.root)
        return finding


class TestTheDocTreeInfoStands(_Tree):
    """The claim, through `synthesize.main`: the gate, the report and the counters."""

    def test_a_coded_finding_is_info_whatever_was_written_beside_any_override(self):
        for name, bundle in _catalogs():
            for code in DEFAULTS:
                for written in WRITTEN:
                    for shape, override in OVERRIDES:
                        with self.subTest(catalog=name, code=code, written=written, override=shape):
                            exit_code, report, _ = self.synthesize(
                                bundle, _raw(code, written, override), code[:3])
                            finding, = report["findings"]
                            self.assertEqual("INFO", finding["severity"])
                            # Only a real downgrade is recorded, and counted.
                            record = None if written == "INFO" else {"downgraded_from": written}
                            self.assertEqual(record, finding.get("doc_policy"))
                            self.assertEqual(0 if written == "INFO" else 1,
                                             report["meta"]["coverage"]["doc_policy"]["downgraded"])
                            self.assertEqual(("PASS", 0), (report["summary"]["gate"], exit_code))
                            counters = report["meta"]["coverage"]["ocrdb"]["overrides"]
                            self.assertEqual((0, 0, 0), (counters["missing"], counters["clamped"],
                                                         counters["up"]))
                            self.assertNotIn("severity_ceiling", finding)

    def test_the_marker_is_never_published(self):
        for name, bundle in _catalogs():
            for written in ("HIGH", "INFO"):
                with self.subTest(catalog=name, written=written):
                    _, report, _ = self.synthesize(bundle, _raw("SEC-A1A", written))
                    self.assertEqual([], [key for key in _keys(report) if str(key).startswith("_doc")])

    def test_stderr_no_longer_says_a_doc_tree_finding_was_reverted(self):
        for name, bundle in _catalogs():
            with self.subTest(catalog=name):
                _, _, err = self.synthesize(bundle, _raw("SEC-A1A", "HIGH", {}))
                self.assertIn("dropped; the doc-tree policy's INFO stands", err)
                self.assertNotIn("reverted", err)
                _, _, err = self.synthesize(bundle, _raw("SEC-A1A", "CRITICAL", {}, path="src/app.py"))
                self.assertIn("dropped; reverted to code default 'HIGH'", err)

    def test_the_discipline_and_the_merge_see_info(self):
        for name, bundle in _catalogs():
            for code in DEFAULTS:
                for written in WRITTEN:
                    for shape, override in OVERRIDES:
                        with self.subTest(catalog=name, code=code, written=written, override=shape):
                            finding = self.governed(code, written, override)
                            self.assertEqual("INFO", finding["severity"])
                            self.assertEqual(
                                "INFO", codes_mod.severity_after_discipline(finding, bundle))
                            self.assertEqual(evidence_mod.sev_rank({"severity": "INFO"}),
                                             corroborate_mod.merge_rank(finding, bundle)[0])


class TestTheMarker(_Tree):
    """What `apply_doc_severity_policy` marks, and that nobody else can."""

    def test_the_policy_marks_what_it_downgrades_and_what_is_already_info(self):
        for written in WRITTEN:
            with self.subTest(written=written):
                finding = self.governed("SEC-A1A", written)
                self.assertIs(True, finding[MARKER])
                self.assertTrue(findings_mod.governed_by_doc_policy(finding))

    def test_it_marks_nothing_it_does_not_govern(self):
        cases = (
            ("a source file", dict(path="src/app.py")),
            ("a doc path that names no file", dict(path="docs/missing.md")),
            ("a doc path that leaves the tree", dict(path="docs/../src/app.py")),
            ("a secret", dict(category="secrets", title="hardcoded API key")),
        )
        for label, more in cases:
            for written in ("HIGH", "INFO"):
                with self.subTest(case=label, written=written):
                    finding = self.governed("SEC-A1A", written, **more)
                    self.assertNotIn(MARKER, finding)
                    self.assertNotIn("doc_policy", finding)
                    self.assertEqual(written, finding["severity"])

    def test_redteam_mode_marks_nothing(self):
        finding = findings_mod.normalize_finding(dict(_raw("SEC-A1A", "INFO"), id="F-1"))
        self.assertIsNone(findings_mod.apply_doc_severity_policy([finding], "redteam", root=self.root))
        self.assertNotIn(MARKER, finding)

    def test_a_reviewer_cannot_write_the_marker_or_the_record(self):
        # `agent_finding` drops every `_` key and `doc_policy` from an arriving finding,
        # so a CRITICAL in a source file that claims to be a doc-tree finding is held
        # to the rule like any other.
        forged = {MARKER: True, "doc_policy": {"downgraded_from": "CRITICAL"}}
        for name, bundle in _catalogs():
            with self.subTest(catalog=name):
                claim = _raw("COD-A1A", "CRITICAL", {}, path="src/app.py", **forged)
                exit_code, report, err = self.synthesize(bundle, claim, "COD")
                finding, = report["findings"]
                self.assertEqual("MEDIUM", finding["severity"])       # COD-A1A's default
                self.assertNotIn("doc_policy", finding)
                for key in (MARKER, "doc_policy"):
                    self.assertIn("stripped self-asserted %r" % key, err)
        # And with no override object: reset on the catalog that has ranges.
        _, report, _ = self.synthesize(_ranged(), _raw("COD-A1A", "CRITICAL", path="src/app.py", **forged),
                                       "COD")
        self.assertEqual("MEDIUM", report["findings"][0]["severity"])

    def test_the_forged_marker_does_not_survive_the_loaders(self):
        loaded = findings_mod.agent_finding(_raw("COD-A1A", "CRITICAL", path="src/app.py",
                                                 **{MARKER: True}))
        self.assertNotIn(MARKER, loaded)


class TestWhatThePolicyDoesNotGovernIsStillHeldToTheRule(_Tree):
    """Controls: the guard is no wider than the policy."""

    def test_a_finding_in_a_source_file_written_info_is_still_reset(self):
        # An INFO off its code's default with no override object is reset wherever the
        # doc-tree policy has not answered.
        _, report, _ = self.synthesize(_ranged(), _raw("SEC-A1A", "INFO", path="src/app.py"))
        finding, = report["findings"]
        self.assertEqual("HIGH", finding["severity"])
        self.assertEqual(1, report["meta"]["coverage"]["ocrdb"]["overrides"]["missing"])

    def test_a_doc_path_that_names_no_file_is_still_reset(self):
        # #3207: only a real file under the root borrows the policy.
        for written in ("LOW", "INFO"):
            with self.subTest(written=written):
                _, report, _ = self.synthesize(_ranged(), _raw("SEC-A1A", written,
                                                               path="docs/missing.md"))
                self.assertEqual("HIGH", report["findings"][0]["severity"])

    def test_a_secret_under_a_doc_tree_keeps_its_severity_and_the_rule(self):
        secret = dict(category="secrets", title="hardcoded API key")
        for name, bundle in _catalogs():
            with self.subTest(catalog=name):
                # At its code's default it stands on either catalog.
                _, report, _ = self.synthesize(bundle, _raw("SEC-A1A", "HIGH", **secret))
                finding, = report["findings"]
                self.assertEqual(("HIGH", None), (finding["severity"], finding.get("doc_policy")))
        # Off its default with an empty override it is reset, as anywhere else.
        _, report, _ = self.synthesize(_ranged(), _raw("SEC-A1A", "LOW", {}, **secret))
        self.assertEqual("HIGH", report["findings"][0]["severity"])

    def test_redteam_mode_leaves_the_rule_in_force(self):
        # The policy does not apply there, so a doc-tree CRITICAL with an empty
        # override is reset to its code's default, not to INFO.
        for name, bundle in _catalogs():
            with self.subTest(catalog=name):
                _, report, _ = self.synthesize(bundle, _raw("SEC-A1A", "CRITICAL", {}),
                                               extra=("--security", "redteam"))
                finding, = report["findings"]
                self.assertEqual(("HIGH", None), (finding["severity"], finding.get("doc_policy")))

    def test_an_uncoded_finding_under_a_doc_tree_is_info_as_it_was(self):
        for name, bundle in _catalogs():
            for written in ("CRITICAL", "INFO"):
                with self.subTest(catalog=name, written=written):
                    _, report, _ = self.synthesize(bundle, _raw(None, written))
                    self.assertEqual("INFO", report["findings"][0]["severity"])


# Gate run 1. A finding the catalogue files under a credential code, with a title that
# holds none of the credential words, and one that is not about a credential with a
# title that holds a longer word.
KEY_IN_A_GUIDE = dict(category="security", title="Live AWS access key in deployment guide")
TOKENIZER = dict(category="security", title="Shell example mishandles tokenizer input")


class TestACredentialKeepsItsSeverity(_Tree):
    """The policy's one exemption: by the finding's words, and by its code."""

    def test_a_credential_code_is_exempt_whatever_its_title_says(self):
        # `SEC-B3A` is embedded-credential-or-api-key-in-repo. The exemption read the
        # title, category and source and not the code, so this was INFO and passed.
        for name, bundle in _catalogs():
            self.assertEqual("HIGH", ocrdb.default_severity(bundle, "SEC-B3A"))
            for shape, override in OVERRIDES:
                with self.subTest(catalog=name, override=shape):
                    exit_code, report, _ = self.synthesize(
                        bundle, _raw("SEC-B3A", "HIGH", override, **KEY_IN_A_GUIDE))
                    finding, = report["findings"]
                    self.assertEqual(("HIGH", None), (finding["severity"], finding.get("doc_policy")))
                    self.assertEqual(("FAIL", 1), (report["summary"]["gate"], exit_code))
                    self.assertEqual(0, report["meta"]["coverage"]["doc_policy"]["downgraded"])

    def test_it_is_then_held_to_its_code_like_any_finding(self):
        # Exempt is not untouched: written off its default beside an empty override
        # it is reset to that default, as anywhere else.
        for name, bundle in _catalogs():
            for written in ("CRITICAL", "LOW", "INFO"):
                with self.subTest(catalog=name, written=written):
                    _, report, _ = self.synthesize(
                        bundle, _raw("SEC-B3A", written, {}, **KEY_IN_A_GUIDE))
                    finding, = report["findings"]
                    self.assertEqual(("HIGH", None), (finding["severity"], finding.get("doc_policy")))

    def test_a_word_that_only_starts_with_a_credential_word_is_not_one(self):
        # `tokenizer` holds `token`. Matched anywhere in a word, this finding was
        # exempt, kept its HIGH under `docs/` and failed the gate.
        for name, bundle in _catalogs():
            for shape, override in OVERRIDES:
                with self.subTest(catalog=name, override=shape):
                    exit_code, report, _ = self.synthesize(
                        bundle, _raw("SEC-A1A", "HIGH", override, **TOKENIZER))
                    finding, = report["findings"]
                    self.assertEqual(("INFO", {"downgraded_from": "HIGH"}),
                                     (finding["severity"], finding.get("doc_policy")))
                    self.assertEqual(("PASS", 0), (report["summary"]["gate"], exit_code))

    def test_the_words(self):
        yes = ("hardcoded password", "Passwords in the guide", "API key in guide", "api_key",
               "apikey", "API-KEYS", "private key", "private_key", "the secrets file",
               "AWS credentials", "a credential.", "auth_token", "authToken", "authtoken",
               "PGPASSWORD", "GITHUB_TOKEN", "clientSecret", "dbPassword", "a token", "Tokens",
               # A capital starts a word, so the word before it has ended.
               "secretKey", "passwordField", "apiKeyValue", "tokenValue")
        no = ("tokenizer", "tokenization", "Tokenize the input", "tokenizerInput",
              "passwordless login", "the secretary", "secretive", "credentialed scan",
              "Live AWS access key", "keyboard", "an api keyring", "", "quality")
        for text in yes:
            with self.subTest(names_one=text):
                self.assertTrue(findings_mod.names_a_credential(text))
        for text in no:
            with self.subTest(names_none=text):
                self.assertFalse(findings_mod.names_a_credential(text))

    def test_the_set_of_codes_is_read_off_the_catalogue(self):
        for name, bundle in _catalogs():
            with self.subTest(catalog=name):
                # By the category the catalogue files them under: secrets-handling.
                self.assertEqual("secrets-handling", ocrdb.category_of(bundle, "SEC-B3B"))
                for code in ("SEC-B3A", "SEC-B3B", "SEC-B3C"):
                    self.assertTrue(findings_mod.credential_code(bundle, code), code)
                # By their own names: credentials-printed-to-output-or-logs,
                # debug-endpoint-secret-exposure, secret-materialized-into-agent-output.
                for code in ("SEC-B2B", "SEC-B2A", "AGT-D1B"):
                    self.assertTrue(findings_mod.names_a_credential(ocrdb.code_name(bundle, code)))
                    self.assertTrue(findings_mod.credential_code(bundle, code), code)
                # Not a code about a credential, a fallback code, an unknown one, none.
                for code in ("SEC-A1A", "COD-A1A", "TST-B1A", "SEC-X0X", "SEC-Z9Z", "", None, 7):
                    self.assertFalse(findings_mod.credential_code(bundle, code), code)

    def test_a_code_a_later_catalogue_adds_is_in_the_set_unlisted(self):
        later = {"domains": {"SEC": {
            "areas": {"A": {"name": "a", "categories": {"1": "secrets-handling", "2": "parsing"}}},
            "entries": {"SEC-A1A": {"name": "anything-at-all"},
                        "SEC-A2A": {"name": "leaked-password-in-config"},
                        "SEC-A2B": {"name": "tokenizer-crash-on-long-input"}}}}}
        self.assertEqual([True, True, False], [
            findings_mod.credential_code(later, code) for code in ("SEC-A1A", "SEC-A2A", "SEC-A2B")])
        for nothing in (None, {}, {"domains": None}):
            self.assertFalse(findings_mod.credential_code(nothing, "SEC-B3A"))

    def test_with_no_catalogue_only_the_words_exempt(self):
        # A run with no catalogue is refused where it is reported; the policy itself
        # then has the finding's words and nothing else.
        for bundle, severity in ((None, "INFO"), (ocrdb.load_bundle(), "HIGH")):
            with self.subTest(catalogue=bundle is not None):
                finding = findings_mod.normalize_finding(findings_mod.agent_finding(
                    dict(_raw("SEC-B3A", "HIGH", **KEY_IN_A_GUIDE), id="F-1")))
                findings_mod.apply_doc_severity_policy([finding], "standard", root=self.root,
                                                       bundle=bundle)
                self.assertEqual(severity, finding["severity"])


class TestADocPathThatNamesNoFileIsCounted(_Tree):
    """`doc_policy.not_a_doc_file` (#3207): a downgrade the policy declined is seen."""

    def test_whatever_severity_was_written_there(self):
        # An INFO there was not counted: it is then held to its code's default, and the
        # report said nothing of why the policy had not answered.
        for written in WRITTEN:
            with self.subTest(written=written):
                finding = findings_mod.normalize_finding(findings_mod.agent_finding(
                    dict(_raw("SEC-A1A", written, path="docs/missing.md"), id="F-1")))
                summary = findings_mod.apply_doc_severity_policy(
                    [finding], "standard", root=self.root)
                self.assertEqual({"downgraded": 0, "examples": [], "not_a_doc_file": 1}, summary)
                self.assertEqual(written, finding["severity"])

    def test_the_report_says_so(self):
        for name, bundle in _catalogs():
            for written in ("HIGH", "INFO"):
                with self.subTest(catalog=name, written=written):
                    _, report, _ = self.synthesize(
                        bundle, _raw("SEC-A1A", written, path="docs/missing.md"))
                    self.assertEqual(1, report["meta"]["coverage"]["doc_policy"]["not_a_doc_file"])

    def test_a_real_doc_file_and_a_source_file_are_not_counted(self):
        for path in ("docs/guide.md", "src/app.py"):
            for written in ("HIGH", "INFO"):
                with self.subTest(path=path, written=written):
                    finding = findings_mod.normalize_finding(findings_mod.agent_finding(
                        dict(_raw("SEC-A1A", written, path=path), id="F-1")))
                    summary = findings_mod.apply_doc_severity_policy(
                        [finding], "standard", root=self.root)
                    self.assertEqual(0, summary["not_a_doc_file"])


if __name__ == "__main__":
    unittest.main()

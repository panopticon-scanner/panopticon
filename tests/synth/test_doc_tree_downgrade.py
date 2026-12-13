"""#3863: under a doc tree a finding is INFO, and stays INFO.

The doc-tree policy (#487) publishes a code finding under `docs/` at INFO. The
override and range discipline (#3330) ran after it, saw an INFO off its code's
default, and reset it to that default: with an override object that has no reason
on any catalog, and with none at all on a catalog whose codes have a
`severity_range`. The finding was published HIGH again and failed the gate, with
`doc_policy.downgraded_from` still on it.

Every test runs on the shipped catalog, whose codes have had ranges since OCRDb 0.7.0
(#3856), and on the same catalog with them stripped, as it was before.
"""
import contextlib
import copy
import errno
import functools
import io
import json
import os
import re
import tempfile
import unittest
from unittest import mock

import scripts.evidence as evidence_mod
import scripts.ocrdb as ocrdb
import scripts.synth.codes as codes_mod
import scripts.synth.corroborate as corroborate_mod
import scripts.synth.findings as findings_mod
import scripts.tools.base as tool_base
from tests._test_helpers import shipped_catalog_with_ranges_stripped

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
def _no_ranges():
    """The shipped catalog with its ranges stripped: as it was until 0.7.0 (#3856)."""
    return shipped_catalog_with_ranges_stripped()


def _catalogs():
    """The shipped catalog, whose every code has a `severity_range`, and the same one
    without them. The fault this file is about took a different input on each."""
    return (("the shipped catalog", ocrdb.load_bundle()),
            ("the shipped catalog with its ranges stripped", _no_ranges()))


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
                            self.assertEqual((0, 0), (counters["missing"], counters["clamped"]))
                            # #3867: a reasoned override is counted in the direction its
                            # reviewer moved it from the code's default, as written. The
                            # policy's INFO is not the reviewer's: it was counted `down`,
                            # a raise included. (This pinned `up == 0` for every case.)
                            reasoned = isinstance(override, dict) and bool(override.get("reason"))
                            rank = WRITTEN.index
                            moved = rank(written) - rank(DEFAULTS[code]) if reasoned else 0
                            self.assertEqual((int(reasoned), int(moved < 0), int(moved > 0)),
                                             (counters["count"], counters["up"],
                                              counters["down"]))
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
        _, report, _ = self.synthesize(ocrdb.load_bundle(), _raw("COD-A1A", "CRITICAL", path="src/app.py", **forged),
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
        _, report, _ = self.synthesize(ocrdb.load_bundle(), _raw("SEC-A1A", "INFO", path="src/app.py"))
        finding, = report["findings"]
        self.assertEqual("HIGH", finding["severity"])
        self.assertEqual(1, report["meta"]["coverage"]["ocrdb"]["overrides"]["missing"])

    def test_a_doc_path_that_names_no_file_is_still_reset(self):
        # #3207: only a real file under the root borrows the policy.
        for written in ("LOW", "INFO"):
            with self.subTest(written=written):
                _, report, _ = self.synthesize(ocrdb.load_bundle(), _raw("SEC-A1A", written,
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
        _, report, _ = self.synthesize(ocrdb.load_bundle(), _raw("SEC-A1A", "LOW", {}, **secret))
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

    def test_a_word_listed_as_harmless_does_not_exempt(self):
        # `tokenizer` holds `token`, and a credential word counts anywhere in a word.
        # This finding was exempt for it, kept its HIGH under `docs/` and failed the
        # gate. `tokenizer` is on the short list of words that are not about one.
        for name, bundle in _catalogs():
            for shape, override in OVERRIDES:
                with self.subTest(catalog=name, override=shape):
                    exit_code, report, _ = self.synthesize(
                        bundle, _raw("SEC-A1A", "HIGH", override, **TOKENIZER))
                    finding, = report["findings"]
                    self.assertEqual(("INFO", {"downgraded_from": "HIGH"}),
                                     (finding["severity"], finding.get("doc_policy")))
                    self.assertEqual(("PASS", 0), (report["summary"]["gate"], exit_code))

    # Whole words that hold a credential word and are not about a credential: the
    # list the owner ruled, 26 words. `tokenized`, `tokenised` and `credentialed` came
    # off it again: each can describe a real secret.
    HARMLESS = ("tokenize", "tokenizes", "tokenizer", "tokenizers", "tokenizing",
                "tokenization", "tokenizations", "tokenise", "tokenises",
                "tokeniser", "tokenisers", "tokenising", "tokenisation", "tokenisations",
                "passwordless", "secretary", "secretaries", "secretarial", "secretariat",
                "secretive", "secrete", "secretes", "secreted", "secreting", "secretion",
                "secretions")

    def test_the_words(self):
        yes = ("hardcoded password", "Passwords in the guide", "API key in guide", "api_key",
               "apikey", "API-KEYS", "private key", "private_key", "the secrets file",
               "AWS credentials", "a credential.", "auth_token", "authToken", "authtoken",
               "PGPASSWORD", "GITHUB_TOKEN", "clientSecret", "dbPassword", "a token", "Tokens",
               "secretKey", "passwordField", "apiKeyValue", "tokenValue",
               # Run together with another word, in either case (seat review of
               # `21689805`): main kept each of these, and so does this.
               "SECRETKEY", "secretkey", "passwordhash", "passwordfile", "tokenstore",
               "APIKEYVALUE", "TOKENVALUE", "aws_secretkey", "secretaccesskey",
               "credentialsfile", "tokenissuer", "tokeniv", "passwordedit",
               "password1", "token123", "apikey2", "secrets2", "PRIVATE_KEY_1",
               "Hardcoded SECRETKEY in the deployment guide",
               "Hardcoded secretkey in the deployment guide",
               "Production passwordhash in guide",
               # A harmless word excuses only itself.
               "tokenizer password", "a secretary's token", "passwordless API key",
               "an api keyring", "TokenizerPassword",
               # A capital inside a credential word does not break it in two, as it
               # does on main; and a capital between its two words joins them.
               "PassWord", "passWord", "Leaked PassWord in the guide", "SecRet", "ToKen",
               "CredEntials", "privateKey", "PrivateKey", "apiKEY",
               # Taken off the list again: each can describe a real secret.
               "tokenized", "tokenised", "credentialed", "TOKENIZED", "Credentialed",
               "Tokenized webhook URL in the guide",
               "Credentialed database URL in the deployment guide", "a credentialed scan",
               # A digit in front makes it another word, as a letter does.
               "2tokenizer")
        no = ("Tokenize the input", "tokenizerInput", "tokenizerConfig", "TokenizerV2",
              "passwordless login", "the secretary",
              "a tokenizer, a secretary and a secretion", "TOKENIZER-based", "tokenizer_config",
              # A listed word taken out leaves a gap: what stood either side of it does
              # not close up into a credential word.
              "apiTokenizerKey", "passTokenizerWord",
              "Live AWS access key", "keyboard", "", "quality")
        for text in yes:
            with self.subTest(names_one=text):
                self.assertTrue(findings_mod.names_a_credential(text))
        for text in no:
            with self.subTest(names_none=text):
                self.assertFalse(findings_mod.names_a_credential(text))
        # One list: the scanner builders ask the same words (#3864).
        self.assertIs(tool_base.names_a_credential, findings_mod.names_a_credential)

    def test_what_main_counted_still_counts(self):
        # The rule on main, before this PR: a credential word anywhere in the text.
        # Whatever it counted still counts, however the word is cased and whatever is
        # run together with it, unless the word is one of the listed ones.
        on_main = re.compile(r"secret|credential|token|password|api[-_ ]?key|private[-_ ]key", re.I)
        credential_words = ("secret", "credential", "token", "password", "apikey", "api key",
                            "api_key", "api-key", "private key", "private_key", "private-key")
        checked = 0
        for word in credential_words:
            casings = {word, word.upper(), word.capitalize()}
            # A capital at each place inside it: `pAssword`, `paSsword`, `passWord`.
            casings.update(word[:at] + word[at].upper() + word[at + 1:] for at in range(1, len(word)))
            for cased in sorted(casings):
                for before in ("", "x", "X", "my", "aws_", "db", "the "):
                    for after in ("", "s", "x", "X", "1", "hash", "Value", "_id", " here"):
                        text = before + cased + after
                        if any(part.lower() in self.HARMLESS for part in re.split(r"[^A-Za-z0-9]+", text)):
                            continue
                        self.assertTrue(on_main.search(text), text)
                        checked += 1
                        if not findings_mod.names_a_credential(text):
                            self.fail("main counted %r and this does not" % text)
        self.assertGreater(checked, 5000)

    def test_every_listed_word_is_harmless_in_any_case(self):
        for word in self.HARMLESS:
            for form in (word, word.upper(), word.capitalize()):
                with self.subTest(word=form):
                    self.assertFalse(findings_mod.names_a_credential(form))
                    self.assertFalse(findings_mod.names_a_credential("the %s is slow" % form))

    def test_a_listed_word_is_listed_from_its_first_letter_to_its_last(self):
        # An exception is a whole word. With a letter or a digit on either side of it,
        # it is another word, which nobody listed, and that keeps the severity.
        for word in self.HARMLESS:
            for longer in (word + "x", word + "s2", word + "2", "x" + word, "de" + word,
                           "2" + word, word + "password", word.upper() + "X"):
                if longer.lower() in self.HARMLESS:
                    continue                # `tokenizer` + `s` is `tokenizers`
                with self.subTest(word=longer):
                    self.assertTrue(findings_mod.names_a_credential(longer))
        for word in ("passwordlessness", "secretariats", "secretaryship", "secretively",
                     "tokenizable", "HTMLTokenizer", "detokenizer", "credentialedscan"):
            with self.subTest(word=word):
                self.assertTrue(findings_mod.names_a_credential(word))

    def test_a_credential_word_run_together_with_another_keeps_the_severity(self):
        # Seat review of `21689805`. While a word had to END with a credential word,
        # each of these was INFO and passed; on main each kept its HIGH and failed.
        for name, bundle in _catalogs():
            for title in ("Hardcoded SECRETKEY in the deployment guide",
                          "Hardcoded secretkey in the deployment guide",
                          "Production passwordhash in guide",
                          # And one this PR's capital-letter split had broken in two.
                          "Leaked PassWord in the guide",
                          # And two whose word was on the list of harmless ones.
                          "Tokenized webhook URL in the guide",
                          "Credentialed database URL in the deployment guide"):
                with self.subTest(catalog=name, title=title):
                    exit_code, report, _ = self.synthesize(
                        bundle, _raw("SEC-A1A", "HIGH", title=title, category="security"))
                    finding, = report["findings"]
                    self.assertEqual(("HIGH", None),
                                     (finding["severity"], finding.get("doc_policy")))
                    self.assertEqual(("FAIL", 1), (report["summary"]["gate"], exit_code))

    def test_a_digit_after_a_credential_word_still_names_one(self):
        # Gate run 2: while a word had to end with a credential word, `password1`
        # exempted nothing, and this was INFO and passed. With no code, and with a
        # fallback code, so only the title can keep it.
        for name, bundle in _catalogs():
            for code in (None, "SEC-X0X"):
                for title in ("Hardcoded password1 in the deployment guide",
                              "The guide's example uses token123"):
                    with self.subTest(catalog=name, code=code, title=title):
                        exit_code, report, _ = self.synthesize(
                            bundle, _raw(code, "HIGH", title=title))
                        finding, = report["findings"]
                        self.assertEqual(("HIGH", None),
                                         (finding["severity"], finding.get("doc_policy")))
                        self.assertEqual(("FAIL", 1), (report["summary"]["gate"], exit_code))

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

    def test_with_no_catalogue_a_coded_finding_keeps_its_severity(self):
        # A run with no catalogue is refused where it starts. Should the policy be
        # asked without one all the same, nothing says the code is not about a
        # credential, so it is (gate run 2). It was the other way about.
        for nothing in (None, {}, {"domains": None}, "a catalogue", 7):
            with self.subTest(catalogue=repr(nothing)):
                for code in ("SEC-B3A", "SEC-A1A", "COD-A1A"):
                    self.assertTrue(findings_mod.credential_code(nothing, code), code)
                for code in ("", None, 7):
                    self.assertFalse(findings_mod.credential_code(nothing, code), repr(code))
        for bundle in (None, ocrdb.load_bundle()):
            with self.subTest(catalogue=bundle is not None):
                finding = findings_mod.normalize_finding(findings_mod.agent_finding(
                    dict(_raw("SEC-B3A", "HIGH", **KEY_IN_A_GUIDE), id="F-1")))
                findings_mod.apply_doc_severity_policy([finding], "standard", root=self.root,
                                                       bundle=bundle)
                self.assertEqual("HIGH", finding["severity"])
                self.assertNotIn(MARKER, finding)


def _sec(bundle, change):
    """A copy of `bundle` with `change` applied to its SEC domain."""
    changed = copy.deepcopy(bundle)
    change(changed["domains"]["SEC"])
    return changed


def _set(path, value):
    """A change that puts `value` at `path` under the SEC domain."""
    *above, last = path

    def change(sec):
        for key in above:
            sec = sec[key]
        sec[last] = value
    return change


def _drop(path):
    *above, last = path

    def change(sec):
        for key in above:
            sec = sec[key]
        del sec[last]
    return change


# What a value in the catalogue can be when it is not text, and when it is not a name:
# text that is blank names nothing either (seat review of `21689805`).
NOT_TEXT = (None, "", 0, 7, ["secret"], {"name": "secret"}, True)
NOT_A_NAME = NOT_TEXT + (" ", "\t\n")


class TestACodeTheCatalogueCannotDescribeIsACredential(_Tree):
    """Gate run 2. The set of credential codes is read off two names in the catalogue.
    A catalogue whose name or category for a code was missing, null, empty or a
    number said "not a credential" of a code that is one, and its finding was INFO."""

    # A code that is in the set by its NAME only, one by its CATEGORY only, and the
    # gate's, which is in it by both. Each has a default of HIGH.
    BY_NAME = ("SEC-B2A", ("entries", "SEC-B2A", "name"))
    BY_CATEGORY = ("SEC-H3A", ("areas", "H", "categories", "3"))

    def test_the_three_codes_are_what_this_class_says(self):
        for name, bundle in _catalogs():
            with self.subTest(catalog=name):
                self.assertEqual([(True, False), (False, True), (True, True)], [
                    (findings_mod.names_a_credential(ocrdb.code_name(bundle, code)),
                     findings_mod.names_a_credential(ocrdb.category_of(bundle, code)))
                    for code in ("SEC-B2A", "SEC-H3A", "SEC-B3A")])
                for code in ("SEC-B2A", "SEC-H3A", "SEC-B3A"):
                    self.assertEqual("HIGH", ocrdb.default_severity(bundle, code))

    def changes(self):
        """`(what is wrong, the code it is wrong for, the change)`."""
        for code, path in (self.BY_NAME, self.BY_CATEGORY):
            yield "%s is gone" % ".".join(path), code, _drop(path)
            for value in NOT_A_NAME:
                yield "%s is %r" % (".".join(path), value), code, _set(path, value)
        yield "the entry is null", "SEC-B2A", _set(("entries", "SEC-B2A"), None)
        yield "the entry is a number", "SEC-B2A", _set(("entries", "SEC-B2A"), 7)
        yield "the entry is text", "SEC-B2A", _set(("entries", "SEC-B2A"), "secret")
        yield "the area has no categories", "SEC-H3A", _drop(("areas", "H", "categories"))
        yield "the area's categories are a list", "SEC-H3A", _set(("areas", "H", "categories"), [])
        yield "the area is gone", "SEC-H3A", _drop(("areas", "H"))
        yield "the domain has no areas", "SEC-H3A", _drop(("areas",))
        yield "the domain's entries are null", "SEC-B2A", _set(("entries",), None)
        yield "the domain's entries are a list", "SEC-B2A", _set(("entries",), ["SEC-B2A"])

    def test_a_name_or_a_category_that_cannot_be_read_counts(self):
        for name, bundle in _catalogs():
            for what, code, change in self.changes():
                with self.subTest(catalog=name, wrong=what):
                    self.assertTrue(findings_mod.credential_code(_sec(bundle, change), code))

    def test_a_domain_that_is_not_an_object_counts(self):
        for name, bundle in _catalogs():
            for value in (None, 7, "SEC", []):
                with self.subTest(catalog=name, domain=repr(value)):
                    changed = copy.deepcopy(bundle)
                    changed["domains"]["SEC"] = value
                    self.assertTrue(findings_mod.credential_code(changed, "SEC-B3A"))
                    # The other domains are as they were.
                    self.assertFalse(findings_mod.credential_code(changed, "COD-A1A"))

    def test_what_the_catalogue_does_describe_is_read_as_before(self):
        # The damage is to one code. One the catalogue still describes in words that
        # name no credential is not in the set, and nor is a code it does not hold: a
        # fallback code, an unknown one. Unless the domain's entries cannot be read at
        # all: then nothing says what the domain holds, and every code of it counts.
        for name, bundle in _catalogs():
            for what, _code, change in self.changes():
                changed = _sec(bundle, change)
                no_entries = what.startswith("the domain's entries")
                with self.subTest(catalog=name, wrong=what):
                    for code in ("SEC-X0X", "SEC-Z9Z"):
                        self.assertIs(no_entries, findings_mod.credential_code(changed, code), code)
                    for code in ("ZZZ-A1A", "COD-A1A", "COD-X0X"):
                        self.assertFalse(findings_mod.credential_code(changed, code), code)

    def test_the_gate_s_proof_keeps_its_severity_and_fails(self):
        # `SEC-B3A` with its name AND its category gone, null, empty or a number, and
        # a title that holds none of the words. INFO and a certified PASS, before.
        for name, bundle in _catalogs():
            for value in (ABSENT, None, "", 7):
                with self.subTest(catalog=name, value=repr(value) if value is not ABSENT else "gone"):
                    changed = copy.deepcopy(bundle)
                    sec = changed["domains"]["SEC"]
                    if value is ABSENT:
                        del sec["entries"]["SEC-B3A"]["name"]
                        del sec["areas"]["B"]["categories"]["3"]
                    else:
                        sec["entries"]["SEC-B3A"]["name"] = value
                        sec["areas"]["B"]["categories"]["3"] = value
                    exit_code, report, _ = self.synthesize(
                        changed, _raw("SEC-B3A", "HIGH", **KEY_IN_A_GUIDE))
                    finding, = report["findings"]
                    self.assertEqual(("HIGH", None), (finding["severity"], finding.get("doc_policy")))
                    self.assertEqual(("FAIL", 1), (report["summary"]["gate"], exit_code))


class TestTheCataloguesReaders(unittest.TestCase):
    """What the readers say of a value that is not what they read (gate run 2: each of
    these could be taken out and no test failed)."""

    def test_code_name_names_only_an_entry_s_text(self):
        bundle = ocrdb.load_bundle()
        self.assertEqual("embedded-credential-or-api-key-in-repo",
                         ocrdb.code_name(bundle, "SEC-B3A"))
        # Not an entry: a fallback code, an unknown one, and a value that is no code.
        # A list is not hashable, so it must be refused before anything looks it up.
        for code in ("SEC-X0X", "SEC-Z9Z", "", None, 7, ["SEC-B3A"], {"code": "SEC-B3A"}):
            with self.subTest(code=repr(code)):
                self.assertIsNone(ocrdb.code_name(bundle, code))
        for nothing in (None, {}, [], "bundle"):
            with self.subTest(bundle=repr(nothing)):
                self.assertIsNone(ocrdb.code_name(nothing, "SEC-B3A"))

    def test_code_name_is_none_for_a_name_that_is_not_text(self):
        # A truthy value that is not a string is not a name: handed on, a list of
        # words or a number would be searched as its `str`.
        for value in NOT_TEXT:
            with self.subTest(name=repr(value)):
                changed = _sec(ocrdb.load_bundle(), _set(("entries", "SEC-B3A", "name"), value))
                self.assertIsNone(ocrdb.code_name(changed, "SEC-B3A"))

    def test_governed_by_doc_policy_is_false_of_what_is_not_a_finding(self):
        for value in (None, "finding", 7, [], [MARKER], (MARKER, True)):
            with self.subTest(value=repr(value)):
                self.assertIs(False, findings_mod.governed_by_doc_policy(value))
        # And of a marker that is not exactly True.
        for marker in (1, "true", [True], None):
            with self.subTest(marker=repr(marker)):
                self.assertIs(False, findings_mod.governed_by_doc_policy({MARKER: marker}))
        self.assertIs(True, findings_mod.governed_by_doc_policy({MARKER: True}))


class TestOneCatalogueForTheRun(_Tree):
    """Gate run 2. The doc-tree policy read the catalogue itself, first of three
    readers, and took one it could not read for none: the finding under a credential
    code was INFO, and the later reads succeeded. A run now reads it once, before
    anything else does, and a catalogue that cannot be read refuses the run."""

    CLAIM = _raw("SEC-B3A", "HIGH", **KEY_IN_A_GUIDE)

    def run_main(self, load, queue=False, claim=None):
        """`(exit code, stderr, files written)` of one pass with `load` as the loader."""
        import scripts.synthesize as syn
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "findings-app-SEC.json")
            with open(path, "w", encoding="utf-8") as fh:
                json.dump({"findings": [claim or self.CLAIM]}, fh)
            run_dir = os.path.join(d, "run")
            os.mkdir(run_dir)
            argv = ["--repo", "--target", self.root, "--root", self.root,
                    "--out", os.path.join(d, "report.json")]
            argv += (["--run-dir", run_dir, "--emit-verify-queue"] if queue
                     else ["--gate-unverified", "--fail-on", "high"])
            err = io.StringIO()
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err), \
                    mock.patch("scripts.ocrdb.load_bundle", side_effect=load):
                code = syn.main(argv + [path])
            written = sorted(name for folder in (d, run_dir) for name in os.listdir(folder)
                             if name in ("report.json", "verify-queue.json"))
            return code, err.getvalue(), written

    @staticmethod
    def failing_first(fail):
        """A loader whose FIRST read fails as `fail(real loader)` does, and whose later
        reads are the real ones. Returns it with the list of reads made."""
        real, reads = ocrdb.load_bundle, []

        def load(path=None):
            reads.append(path)
            return fail(real) if len(reads) == 1 else real(path)
        return load, reads

    @staticmethod
    def failures(folder):
        """The four ways the gate made the first read fail, each through the real
        loader: `(name, fail, what stderr says)`."""
        cut_short = os.path.join(folder, "cut-short.json")
        with open(ocrdb.DEFAULT_BUNDLE_PATH, "rb") as fh:
            whole = fh.read()
        with open(cut_short, "wb") as fh:
            fh.write(whole[:len(whole) // 2])

        def refused(error):
            def fail(real):
                with mock.patch("scripts.ocrdb.open", create=True, side_effect=error):
                    return real()
            return fail
        return (
            ("a catalogue cut short", lambda real: real(cut_short), "OCRDb bundle unreadable"),
            ("no catalogue", lambda real: real(os.path.join(folder, "absent.json")),
             "OCRDb bundle missing"),
            ("permission denied", refused(PermissionError(errno.EACCES, "Permission denied")),
             "OCRDb bundle unreadable"),
            ("an input/output error", refused(OSError(errno.EIO, "Input/output error")),
             "OCRDb bundle unreadable"),
        )

    def test_a_first_read_that_fails_refuses_the_run(self):
        with tempfile.TemporaryDirectory() as folder:
            for name, fail, says in self.failures(folder):
                for queue in (False, True):
                    with self.subTest(failure=name, queue_pass=queue):
                        load, reads = self.failing_first(fail)
                        code, stderr, written = self.run_main(load, queue=queue)
                        # Exit 3 and nothing written: no report to certify, no queue
                        # to answer. And no second read, which would have succeeded.
                        self.assertEqual((3, [], 1), (code, written, len(reads)))
                        self.assertIn(says, stderr)

    def test_each_failure_is_the_loader_s_own(self):
        # The four are not stand-ins: the real loader raises, or says there is none.
        with tempfile.TemporaryDirectory() as folder:
            for name, fail, _says in self.failures(folder):
                with self.subTest(failure=name):
                    if name == "no catalogue":
                        self.assertIsNone(fail(ocrdb.load_bundle))
                    else:
                        with self.assertRaises(ValueError):
                            fail(ocrdb.load_bundle)

    def test_a_run_reads_the_catalogue_once(self):
        real = ocrdb.load_bundle
        for queue in (False, True):
            with self.subTest(queue_pass=queue):
                reads = []

                def load(path=None, reads=reads):
                    reads.append(path)
                    return real(path)
                code, _stderr, written = self.run_main(load, queue=queue)
                self.assertEqual(1, len(reads))
                self.assertEqual((0, ["verify-queue.json"]) if queue else (1, ["report.json"]),
                                 (code, written))

    def test_the_whole_run_is_judged_by_the_catalogue_it_read(self):
        # The gate's reverse case: a first read that files `SEC-A1A` as a credential,
        # and later reads of the shipped catalogue. There is no later read. The policy
        # and the range rule are answered from the one catalogue, so they agree.
        first = _sec(ocrdb.load_bundle(),
                     _set(("entries", "SEC-A1A", "name"), "hardcoded-password-in-config"))
        real, reads = ocrdb.load_bundle, []

        def load(path=None):
            reads.append(path)
            return first if len(reads) == 1 else real(path)
        code, _stderr, written = self.run_main(load, claim=_raw("SEC-A1A", "HIGH"))
        self.assertEqual((1, ["report.json"], 1), (code, written, len(reads)))

    def test_the_policy_asked_alone_does_not_take_an_unreadable_catalogue_for_none(self):
        finding = findings_mod.normalize_finding(findings_mod.agent_finding(
            dict(self.CLAIM, id="F-1")))
        with mock.patch("scripts.ocrdb.load_bundle", side_effect=ValueError("cut short")):
            with self.assertRaises(ValueError):
                findings_mod.apply_doc_severity_policy([finding], "standard", root=self.root)
        self.assertEqual("HIGH", finding["severity"])


class TestWhatWasWrittenDecidesTheMarker(_Tree):
    """Gate run 2, items 3 and 5: #3864's rule, against this PR's marker. Neither a
    cut nor a spelling decides what the doc-tree policy governs."""

    # `docs/alias\x0a.md`, in those characters: a regular file whose name is how a
    # line feed is spelled out. And the same for an escape character.
    SPELLED = {chr(10): "docs/alias" + "\\x0a" + ".md", chr(27): "docs/alias" + "\\x1b" + ".md"}

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        for control, spelled in cls.SPELLED.items():
            with open(os.path.join(cls.root, spelled), "w", encoding="utf-8") as fh:
                fh.write("x = 1\n")
            # Beside it, a link out of the doc tree whose name holds the character.
            os.symlink(os.path.join("..", "src", "app.py"),
                       os.path.join(cls.root, "docs", "alias%s.md" % control))

    def test_a_credential_word_past_a_title_s_cut_keeps_the_severity(self):
        title = "x" * 2100 + " hardcoded password in the guide"
        for name, bundle in _catalogs():
            for shape, override in OVERRIDES:
                with self.subTest(catalog=name, override=shape):
                    exit_code, report, _ = self.synthesize(
                        bundle, _raw("SEC-A1A", "HIGH", override, title=title))
                    finding, = report["findings"]
                    self.assertEqual(("HIGH", None), (finding["severity"], finding.get("doc_policy")))
                    self.assertEqual(("FAIL", 1), (report["summary"]["gate"], exit_code))
        finding, _summary = self.governed_as_loaded("SEC-A1A", "HIGH", title=title)
        self.assertEqual(("HIGH", False), (finding["severity"], MARKER in finding))

    def test_a_cut_does_not_make_a_credential_word(self):
        # 1,994 characters, a space and `tokenizer`: cut at 2,000 the title ends in
        # the word `token`, and whole it ends in `tokenizer`, which is not about one.
        title = "x" * 1994 + " tokenizer"
        self.assertTrue(tool_base.inert_text(title).endswith("x token" + tool_base.INERT_CUT))
        self.assertTrue(findings_mod.names_a_credential(tool_base.inert_text(title)))
        self.assertFalse(findings_mod.names_a_credential(title))
        for name, bundle in _catalogs():
            for shape, override in OVERRIDES:
                with self.subTest(catalog=name, override=shape):
                    exit_code, report, _ = self.synthesize(
                        bundle, _raw("SEC-A1A", "HIGH", override, title=title))
                    finding, = report["findings"]
                    self.assertEqual(("INFO", {"downgraded_from": "HIGH"}),
                                     (finding["severity"], finding.get("doc_policy")))
                    self.assertEqual(("PASS", 0), (report["summary"]["gate"], exit_code))

    def governed_as_loaded(self, code, written, path="docs/guide.md", **more):
        """As `prepared_list` does it: the policy is told what was written."""
        record = findings_mod.AsWritten()
        finding = findings_mod.normalize_finding(findings_mod.agent_finding(
            dict(_raw(code, written, path=path, **more), id="F-1")), record)
        summary = findings_mod.apply_doc_severity_policy(
            [finding], "standard", root=self.root, as_written=record)
        return finding, summary

    def test_a_spelled_out_path_does_not_get_the_marker(self):
        for control, spelled in self.SPELLED.items():
            written_path = "docs/alias%s.md" % control
            self.assertTrue(os.path.islink(os.path.join(self.root, written_path)))
            self.assertTrue(os.path.isfile(os.path.join(self.root, spelled)))
            for written in WRITTEN:
                with self.subTest(control=repr(control), written=written):
                    finding, summary = self.governed_as_loaded("SEC-A1A", written, written_path)
                    # What the finding holds is the regular sibling's name.
                    self.assertEqual(spelled, finding["location"]["file"])
                    self.assertNotIn(MARKER, finding)
                    self.assertEqual(written, finding["severity"])
                    self.assertEqual({"downgraded": 0, "examples": [], "not_a_doc_file": 1}, summary)

    def test_so_its_info_is_held_to_its_code_and_fails(self):
        # Written INFO at the link, beside an empty override. With the marker the INFO
        # stood and the gate passed; without it the finding is reset to its code's HIGH.
        for name, bundle in _catalogs():
            for control in self.SPELLED:
                with self.subTest(catalog=name, control=repr(control)):
                    exit_code, report, _ = self.synthesize(
                        bundle, _raw("SEC-A1A", "INFO", {}, path="docs/alias%s.md" % control))
                    finding, = report["findings"]
                    self.assertEqual(("HIGH", None), (finding["severity"], finding.get("doc_policy")))
                    self.assertEqual(("FAIL", 1), (report["summary"]["gate"], exit_code))
                    self.assertEqual(1, report["meta"]["coverage"]["doc_policy"]["not_a_doc_file"])

    def test_the_regular_file_written_by_its_own_name_is_governed(self):
        # A control: the sibling is a doc file, when that is the path that was written.
        for spelled in self.SPELLED.values():
            with self.subTest(path=spelled):
                finding, summary = self.governed_as_loaded("SEC-A1A", "HIGH", spelled)
                self.assertEqual(("INFO", True), (finding["severity"], finding.get(MARKER)))
                self.assertEqual(1, summary["downgraded"])


class TestAScannerOfSecretsIsExempt(_Tree):
    """The other half of the policy's exemption: a finding from gitleaks, whatever its
    words. Nothing tested it (gate run 2)."""

    def scanned(self, tool, bundle):
        """The one finding of a SARIF capture from `tool`, titled without a credential
        word, at `docs/guide.md`."""
        import scripts.synthesize as syn
        capture = {"version": "2.1.0", "runs": [{
            "tool": {"driver": {"name": tool, "rules": [
                {"id": "aws-access-key-id", "shortDescription": {"text": "rule"}}]}},
            "results": [{"ruleId": "aws-access-key-id", "level": "error",
                         "message": {"text": KEY_IN_A_GUIDE["title"]},
                         "locations": [{"physicalLocation": {
                             "artifactLocation": {"uri": "docs/guide.md"},
                             "region": {"startLine": 1}}}]}]}]}
        with tempfile.TemporaryDirectory() as d:
            path, tools = os.path.join(d, "findings-app-SEC.json"), os.path.join(d, "tools")
            os.mkdir(tools)
            with open(path, "w", encoding="utf-8") as fh:
                json.dump({"findings": []}, fh)
            with open(os.path.join(tools, "%s.sarif" % tool), "w", encoding="utf-8") as fh:
                json.dump(capture, fh)
            out = os.path.join(d, "report.json")
            with contextlib.redirect_stdout(io.StringIO()), \
                    contextlib.redirect_stderr(io.StringIO()), \
                    mock.patch("scripts.ocrdb.load_bundle", return_value=bundle):
                syn.main(["--repo", "--target", self.root, "--root", self.root, "--tools-dir", tools,
                          "--gate-unverified", "--fail-on", "high", "--out", out, path])
            with open(out, encoding="utf-8") as fh:
                finding, = json.load(fh)["findings"]
            return finding

    def test_a_gitleaks_finding_with_no_credential_word_keeps_its_severity(self):
        self.assertFalse(findings_mod.names_a_credential(
            "aws-access-key-id " + KEY_IN_A_GUIDE["title"]))
        for name, bundle in _catalogs():
            with self.subTest(catalog=name):
                finding = self.scanned("gitleaks", bundle)
                self.assertEqual(("tool:gitleaks", "HIGH", None),
                                 (finding["source"], finding["severity"], finding.get("doc_policy")))
                # The same capture from a scanner that is not one of secrets is INFO.
                other = self.scanned("semgrep", bundle)
                self.assertEqual(("tool:semgrep", "INFO", {"downgraded_from": "HIGH"}),
                                 (other["source"], other["severity"], other.get("doc_policy")))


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

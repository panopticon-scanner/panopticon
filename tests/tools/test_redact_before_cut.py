"""#3864: nothing is cut before it has been redacted whole.

`tools.base.inert_text` bounds text nobody has redacted yet: a reviewer's (the
findings are redacted as a list after they are loaded) and a scanner's, when its
capture did not come through the driver, which redacts one before writing it. A
capture can be put in the tools directory by hand, and a target repo can commit one.

A cut through a key leaves a prefix no pattern recognises, so a key that straddled a
bound was published up to the cut: in `report.json`, in the HTML, in
`verify-queue.json` (which the advisor's prompt is built from) and, for a title or a
path, in the terminal summary. The fault is as old as each bound (#1829, #2990), and
is in 5.2.0 to 5.4.0.

Every key, private-key header, credential URL and UUID here is built at run time:
this file is scanned too.
"""
import contextlib
import io
import json
import os
import tempfile
import time
import unittest

import pytest

import scripts.redact as redact
import scripts.synth.findings as findings_mod
import scripts.tools.base as tool_base

KEY = "AIza" + "Q" * 35
MASK = "[REDACTED_GOOGLE_KEY]"
UUID = "-".join(("0a1b2c3d", "4e5f", "4a6b", "8c7d", "9e0f1a2b3c4d"))
PEM_BEGIN = "-----BEGIN " + "RSA PRIVATE KEY-----"
PEM_END = "-----END " + "RSA PRIVATE KEY-----"
DB_URL = "postgres" + "://admin:" + "%s" + "@db.internal/app"
TITLE = "a finding whose text holds a key"

MODES = (("label", " "), ("body", " "), ("path", "/"))
LIMITS = (80, 100, 239, 2000, 20000)

# The five things `normalize_finding` bounds of what a reviewer writes: the field, its
# bound, how `inert_text` reads it, and what may stand before a key in it.
REVIEWER_FIELDS = (
    ("severity", findings_mod.SEVERITY_AS_WRITTEN_MAX, "label", " "),
    ("category", tool_base.INERT_TEXT_MAX, "label", " "),
    ("location.file", tool_base.INERT_TEXT_MAX, "path", "/"),
    ("impact", tool_base.INERT_BODY_MAX, "body", " "),
    ("remediation", tool_base.INERT_BODY_MAX, "body", " "),
)


def _straddling(limit, sep=" ", beyond=1, lead=0):
    """A value whose key has `beyond` of its characters past `limit`, once `lead`
    characters stand in front of the value."""
    return "X" * (limit - lead - len(sep) - (len(KEY) - beyond)) + sep + KEY


def _as_before(value, limit, mode):
    """`inert_text` as it was before #3864: the escape, the collapse and the cut."""
    keep, collapse = tool_base.INERT_MODES[mode]
    text = tool_base.inert_escape(str(value)[:8 * limit], keep=keep)
    if collapse:
        text = " ".join(text.split())
    if len(text) <= limit:
        return text
    return tool_base._INERT_PARTIAL_TAIL.sub("", text[:limit]) + tool_base.INERT_CUT


class TestInertText(unittest.TestCase):
    """The function itself, which every caller's bound goes through."""

    def test_the_bounds_and_the_key_are_what_this_file_says(self):
        self.assertEqual((100, 2000, 20000), (findings_mod.SEVERITY_AS_WRITTEN_MAX,
                                              tool_base.INERT_TEXT_MAX, tool_base.INERT_BODY_MAX))
        self.assertEqual((39, MASK), (len(KEY), redact.redact(KEY)))

    def test_a_key_across_the_cut_is_masked_wherever_the_cut_falls_in_it(self):
        for mode, sep in MODES:
            for limit in LIMITS:
                for beyond in range(1, len(KEY)):
                    with self.subTest(mode=mode, limit=limit, beyond=beyond):
                        value = _straddling(limit, sep, beyond)
                        kept = tool_base.inert_text(value, limit=limit, mode=mode)
                        self.assertNotIn(KEY[:5], kept)
                        # The mask stands where the key did, and is itself cut if it must be.
                        self.assertEqual(_as_before(value.replace(KEY, MASK), limit, mode), kept)

    def test_a_key_wholly_inside_a_value_that_is_cut_is_masked(self):
        for mode, sep in MODES:
            for limit in LIMITS:
                with self.subTest(mode=mode, limit=limit):
                    value = "X" * 20 + sep + KEY + sep + "Y" * limit
                    kept = tool_base.inert_text(value, limit=limit, mode=mode)
                    self.assertTrue(kept.startswith("X" * 20 + sep + MASK + sep), kept[:70])
                    self.assertTrue(kept.endswith(tool_base.INERT_CUT))

    def test_a_key_entirely_after_the_cut_is_not_published(self):
        for mode, sep in MODES:
            for limit in LIMITS:
                with self.subTest(mode=mode, limit=limit):
                    value = "X" * (limit + 50) + sep + KEY
                    self.assertEqual("X" * limit + tool_base.INERT_CUT,
                                     tool_base.inert_text(value, limit=limit, mode=mode))

    def test_a_value_that_fits_comes_back_exactly_as_it_did(self):
        # Nothing was cut, so nothing is redacted here: whoever redacts the caller's
        # text does it whole. A key that fits is still a key when this returns.
        esc = chr(27)
        values = ("", "  ", "SEVERE", "two  words\tand\na line", esc + "[31mred", KEY,
                  "see " + KEY + " here", "docs/" + UUID + "/guide.md", DB_URL % "password",
                  PEM_BEGIN + "\nMMMM", "X" * 80, 3, ["HIGH"], None)
        for mode, _sep in MODES:
            for limit in LIMITS:
                for value in values:
                    with self.subTest(mode=mode, limit=limit, value=repr(value)[:40]):
                        self.assertEqual(_as_before(value, limit, mode),
                                         tool_base.inert_text(value, limit=limit, mode=mode))

    def test_a_cut_value_with_nothing_to_redact_comes_back_exactly_as_it_did(self):
        esc = chr(27)
        for mode, sep in MODES:
            for limit in LIMITS:
                for value in (esc + "[2J" + sep.join(["word"] * limit), "X" * (limit + 1),
                              "\r\n".join(["line"] * limit), "\\" * (limit + 3),
                              "X" * (limit - 2) + esc * 4, " " * (9 * limit) + "tail"):
                    with self.subTest(mode=mode, limit=limit, value=repr(value)[:30]):
                        kept = tool_base.inert_text(value, limit=limit, mode=mode)
                        self.assertEqual(_as_before(value, limit, mode), kept)
                        self.assertNotIn(esc, kept)
                        self.assertLessEqual(len(kept), limit + len(tool_base.INERT_CUT))

    def test_a_key_past_the_window_it_reads_is_masked(self):
        # The second way to the same leak: the value is sliced to eight times the
        # limit, and a label's whitespace collapsed afterwards. This came back as `X`
        # and 34 characters of the key: within the limit, and with no cut mark.
        value = "X" + " " * (8 * 100 - 35) + KEY
        self.assertEqual("X " + KEY[:34], _as_before(value, 100, "label"))
        self.assertEqual("X " + MASK, tool_base.inert_text(value, limit=100))

    def test_a_private_key_block_across_the_cut_is_masked_whole(self):
        value = "the deploy key is " + PEM_BEGIN + "\n" + "M" * 400 + "\n" + PEM_END + " (prod)"
        for mode in ("label", "body"):
            with self.subTest(mode=mode):
                self.assertEqual("the deploy key is [REDACTED_PRIVATE_KEY] (prod)",
                                 tool_base.inert_text(value, limit=100, mode=mode))

    def test_an_unterminated_private_key_is_dropped_from_its_header(self):
        # `redact` masks a key block that ends. One that does not is left to its
        # caller, and the cut published the top of it.
        value = "the deploy key is " + PEM_BEGIN + "\n" + "M" * 400
        for mode in ("label", "body"):
            with self.subTest(mode=mode):
                self.assertEqual("the deploy key is [REDACTED_PRIVATE_KEY]",
                                 tool_base.inert_text(value, limit=100, mode=mode))

    def test_a_match_the_cut_itself_makes_is_masked(self):
        # The UUID rule needs no letter or digit after the 36 characters. Whole, this
        # value is not a match. Cut after the 36th, it is one.
        value = "X" * 63 + " " + UUID + "zz" + "Y" * 50
        self.assertEqual(value, redact.redact(value))
        self.assertEqual("X" * 63 + " [REDACTED_UUID]" + tool_base.INERT_CUT,
                         tool_base.inert_text(value, limit=100))

    def test_a_key_is_masked_however_far_along_the_value_its_end_is(self):
        # Why the WHOLE value is redacted and not a window of it. `redact_diagnostic`
        # reads no further than its horizon; a key that straddles the horizon, behind
        # a key block the redactor shortens to a mask, would come to the front of the
        # value with its tail gone.
        horizon = redact._DIAGNOSTIC_SCAN_LIMIT
        head, tail = PEM_BEGIN + "\n", "\n" + PEM_END + " "
        value = head + "M" * (horizon - 20 - len(head) - len(tail)) + tail + KEY
        self.assertEqual((horizon - 20, horizon + 19), (value.index(KEY), len(value)))
        self.assertEqual("[REDACTED_PRIVATE_KEY] " + MASK, tool_base.inert_text(value, limit=100))

    def test_a_token_known_only_by_its_far_end_is_masked(self):
        # No fixed window does: the redactor knows a URL's password by the `@` after
        # it, as far along as the value puts it.
        for length in (150, 5000, 200000):
            with self.subTest(password=length):
                value = "see " + DB_URL % ("p" * length) + " for the rest"
                self.assertEqual("see " + DB_URL % "[REDACTED]" + " for the rest",
                                 tool_base.inert_text(value, limit=100))

    def test_what_comes_back_is_what_the_redactor_would_leave(self):
        for mode, sep in MODES:
            for limit in LIMITS:
                for value in (_straddling(limit, sep), "X" * (limit + 50) + sep + KEY,
                              KEY + sep + "X" * (limit + 50), (KEY + sep) * (limit // 20 + 2)):
                    with self.subTest(mode=mode, limit=limit, value=value[:20]):
                        kept = tool_base.inert_text(value, limit=limit, mode=mode)
                        self.assertEqual(kept, redact.redact(kept))
                        self.assertNotIn(KEY[:5], kept)

    def test_an_unknown_mode_still_raises(self):
        with self.assertRaises(ValueError):
            tool_base.inert_text("X" * 5000, mode="loose")

    @pytest.mark.serial
    def test_many_large_values_cost_no_more_than_a_few_passes_of_the_redactor(self):
        # The budget for redacting whole: a value that is cut costs one pass of the
        # redactor over it and one more over its first 4 MiB. Here, 16 values of
        # 512 KiB that all have to be cut (8 MiB) take less than four such passes
        # plus a second. A value that fits is not read by the redactor at all.
        values = [("word%d " % i) * (512 * 1024 // 6) for i in range(16)]
        start = time.perf_counter()
        for value in values:
            redact.redact(value)
        one_pass = time.perf_counter() - start
        start = time.perf_counter()
        for value in values:
            tool_base.inert_text(value)
        took = time.perf_counter() - start
        self.assertLess(took, 4 * one_pass + 1.0, "one pass of the redactor took %.2fs" % one_pass)


def _claim(field=None, value=None, **more):
    """A finding as a reviewer's file holds it, with `value` in `field`."""
    claim = {"title": TITLE, "description": "d", "confidence": "CERTAIN", "category": "quality",
             "code": "COD-A1A", "severity": "HIGH",
             "location": {"file": "src/app.py", "line_start": 1}}
    claim.update(more)
    if field == "location.file":
        claim["location"]["file"] = value
    elif field is not None:
        claim[field] = value
    return claim


def _kept(finding, field):
    """What the finding holds for `field` once it is normalized or published."""
    if field == "severity":
        return finding[findings_mod.SEVERITY_AS_WRITTEN]
    if field == "location.file":
        return finding["location"]["file"]
    return finding[field]


def _normalized(field, value):
    """`field` as `normalize_finding` leaves it, before the list is redacted."""
    return _kept(findings_mod.normalize_finding(_claim(field, value)), field)


class TestWhatAReviewerWrites(unittest.TestCase):
    """`normalize_finding` alone: what it cuts of a reviewer's text, it has redacted."""

    def test_a_key_across_the_cut_is_masked_in_each_bounded_field(self):
        for field, limit, mode, sep in REVIEWER_FIELDS:
            for beyond in (1, 2, 19, 34, 38):
                with self.subTest(field=field, beyond=beyond):
                    value = _straddling(limit, sep, beyond)
                    kept = _normalized(field, value)
                    self.assertNotIn(KEY[:5], kept)
                    self.assertEqual(_as_before(value.replace(KEY, MASK), limit, mode), kept)

    def test_a_value_that_fits_is_kept_as_it_was_written(self):
        # The doc-tree policy reads a category, and resolves a path on disk, before
        # the findings are redacted.
        esc = chr(27)
        values = ("SEVERE", "two  words\tand\na line", esc + "[31mred", KEY, "see " + KEY + " here",
                  "docs/" + UUID + "/guide.md", DB_URL % "password", "X" * 100)
        for field, limit, mode, _sep in REVIEWER_FIELDS:
            for value in values:
                with self.subTest(field=field, value=repr(value)[:40]):
                    self.assertEqual(_as_before(value, limit, mode), _normalized(field, value))

    def test_a_severity_that_is_not_text_is_kept_as_its_text(self):
        for value in (3, ["HIGH"], {"level": "HIGH"}, "", "  "):
            with self.subTest(value=repr(value)):
                self.assertEqual(_as_before(value, 100, "label"), _normalized("severity", value))


class TestMakeFinding(unittest.TestCase):
    """`tools.base.make_finding`, which most scanner adapters build a finding with."""

    class _Adapter:
        name, prefix = "stub", "STUB"

    def build(self, **text):
        fields = {"title": "t", "category": "c", "description": "d", "impact": "i",
                  "remediation": "r"}
        location = {"file": text.pop("file", "src/app.py"), "line_start": 1}
        evidence = {"rule_id": text.pop("rule_id", "rule")}
        fields.update(text)
        return tool_base.make_finding(self._Adapter(), 1, "app", severity="HIGH",
                                      location=location, tool_evidence=evidence, **fields)

    def test_a_key_across_the_cut_is_masked_in_every_text_field(self):
        cases = (("title", 2000, " ", lambda f: f["title"]),
                 ("category", 2000, " ", lambda f: f["category"]),
                 ("description", 20000, " ", lambda f: f["description"]),
                 ("impact", 20000, " ", lambda f: f["impact"]),
                 ("remediation", 20000, " ", lambda f: f["remediation"]),
                 ("file", 2000, "/", lambda f: f["location"]["file"]),
                 ("rule_id", 2000, " ", lambda f: f["tool_evidence"]["rule_id"]))
        for field, limit, sep, read in cases:
            with self.subTest(field=field):
                finding = self.build(**{field: _straddling(limit, sep)})
                self.assertNotIn(KEY[:5], json.dumps(finding))
                self.assertTrue(read(finding).endswith(sep + MASK))


class _Published(unittest.TestCase):
    """Through `synthesize.main`: a report run and a verify-queue run over the same
    inputs, and every text the two publish."""

    @classmethod
    def setUpClass(cls):
        cls._tree = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls._tree.cleanup)
        cls.root = cls._tree.name
        for rel in ("src/app.py", "docs/guide.md", "docs/%s/guide.md" % UUID):
            os.makedirs(os.path.dirname(os.path.join(cls.root, rel)), exist_ok=True)
            with open(os.path.join(cls.root, rel), "w", encoding="utf-8") as fh:
                fh.write("x = 1\n")

    def publish(self, claims=(), capture=None):
        """`(exit codes, report, {what was published: its text})` for one reviewer file
        holding `claims` and, with `capture`, a `(file name, document)` put in the
        tools directory by hand."""
        import scripts.synthesize as syn
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "findings-app-COD.json")
            with open(path, "w", encoding="utf-8") as fh:
                json.dump({"findings": list(claims)}, fh)
            out, html = os.path.join(d, "report.json"), os.path.join(d, "report.html")
            run_dir, tools = os.path.join(d, "run"), os.path.join(d, "tools")
            os.mkdir(run_dir)
            common = ["--repo", "--target", self.root, "--root", self.root, "--out", out]
            if capture is not None:
                capture_name, document = capture
                os.mkdir(tools)
                with open(os.path.join(tools, capture_name), "w", encoding="utf-8") as fh:
                    json.dump(document, fh)
                common += ["--tools-dir", tools]
            texts, codes = {}, {}
            for run, argv in (("report", ["--gate-unverified", "--fail-on", "high",
                                          "--html-out", html, path]),
                              ("queue", ["--run-dir", run_dir, "--emit-verify-queue", path])):
                stdout, stderr = io.StringIO(), io.StringIO()
                with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                    codes[run] = syn.main(common + argv)
                texts["the terminal summary" if run == "report" else "the queue run's terminal"] = (
                    stdout.getvalue())
                texts["stderr of the %s run" % run] = stderr.getvalue()
            for name, written in (("report.json", out), ("report.html", html),
                                  ("verify-queue.json", os.path.join(run_dir, "verify-queue.json"))):
                if os.path.exists(written):
                    with open(written, encoding="utf-8") as fh:
                        texts[name] = fh.read()
            return codes, json.loads(texts["report.json"]), texts

    def assert_no_key_text(self, texts):
        # Each of these did carry the finding, so an absent key is not an absent finding.
        for name in ("report.json", "report.html", "verify-queue.json", "the terminal summary"):
            self.assertIn(TITLE, texts[name], name)
        for name, text in texts.items():
            self.assertNotIn(KEY[:12], text, name)


class TestNoKeyOfAReviewersIsPublished(_Published):
    def test_a_key_that_straddles_the_bound_by_one_character(self):
        for field, limit, _mode, sep in REVIEWER_FIELDS:
            with self.subTest(field=field):
                value = _straddling(limit, sep)
                self.assertEqual(limit + 1, len(value))
                _codes, report, texts = self.publish([_claim(field, value)])
                self.assert_no_key_text(texts)
                finding, = report["findings"]
                self.assertTrue(_kept(finding, field).endswith(sep + MASK))

    def test_a_key_wholly_inside_the_bound(self):
        for field, _limit, _mode, sep in REVIEWER_FIELDS:
            with self.subTest(field=field):
                _codes, report, texts = self.publish([_claim(field, "X" * 20 + sep + KEY)])
                self.assert_no_key_text(texts)
                finding, = report["findings"]
                self.assertEqual("X" * 20 + sep + MASK, _kept(finding, field))

    def test_a_key_entirely_after_the_cut(self):
        for field, limit, _mode, sep in REVIEWER_FIELDS:
            with self.subTest(field=field):
                _codes, report, texts = self.publish(
                    [_claim(field, "X" * (limit + 50) + sep + KEY)])
                self.assert_no_key_text(texts)
                finding, = report["findings"]
                self.assertEqual("X" * limit + tool_base.INERT_CUT, _kept(finding, field))

    def test_a_key_past_the_window_behind_whitespace(self):
        _codes, report, texts = self.publish([_claim("severity", "X" + " " * 765 + KEY)])
        self.assert_no_key_text(texts)
        finding, = report["findings"]
        self.assertEqual(("CRITICAL", "X " + MASK),
                         (finding["severity"], finding["severity_as_written"]))

    def test_the_unread_severity_of_the_gate_s_proof(self):
        # The case the fault was found with: `{}` beside a severity of 61 characters,
        # a space and the key. It fails closed (#3860) and names no key.
        claim = _claim("severity", "X" * 61 + " " + KEY, severity_override={})
        codes, report, texts = self.publish([claim])
        self.assert_no_key_text(texts)
        finding, = report["findings"]
        self.assertEqual((1, "CRITICAL", "X" * 61 + " " + MASK),
                         (codes["report"], finding["severity"], finding["severity_as_written"]))


class TestNoKeyOfAScannersIsPublished(_Published):
    """A capture put in the tools directory by hand: nothing redacted it on the way in."""

    @staticmethod
    def sarif(message="m", rule="r1", uri="src/app.py"):
        return "semgrep.sarif", {"version": "2.1.0", "runs": [{
            "tool": {"driver": {"name": "semgrep", "rules": [
                {"id": rule, "shortDescription": {"text": "rule"}}]}},
            "results": [{"ruleId": rule, "level": "error", "message": {"text": message},
                         "locations": [{"physicalLocation": {
                             "artifactLocation": {"uri": uri}, "region": {"startLine": 1}}}]}]}]}

    @staticmethod
    def cargo_audit(advisory="RUSTSEC-2020-0001", title="t", package="p", patched="2.0.0"):
        return "cargo-audit.json", {"vulnerabilities": {"list": [{
            "advisory": {"id": advisory, "title": title, "url": "https://example.invalid/a"},
            "package": {"name": package, "version": "1.0.0"},
            "versions": {"patched": [patched]}}]}}

    @staticmethod
    def brakeman(file):
        return "brakeman.json", {"warnings": [{
            "warning_type": "SQL Injection", "message": "m", "file": file, "line": 1,
            "confidence": "High", "link": "https://example.invalid/b"}]}

    def one_finding(self, capture):
        codes, report, texts = self.publish(capture=capture)
        self.assertEqual(0, codes["queue"])
        finding, = report["findings"]
        for name, text in texts.items():
            self.assertNotIn(KEY[:12], text, name)
        for name in ("report.json", "report.html", "verify-queue.json"):
            self.assertIn(finding["id"], texts[name], name)
        return finding

    def test_the_sarif_builder_s_fields(self):
        cases = (
            ("message.text, the title", self.sarif(message=_straddling(2000)),
             lambda f: f["title"], " "),
            ("ruleId, the category", self.sarif(rule=_straddling(2000)),
             lambda f: f["category"], " "),
            ("ruleId, the rule id", self.sarif(rule=_straddling(2000)),
             lambda f: f["tool_evidence"]["rule_id"], " "),
            ("the artifact's uri, the file", self.sarif(uri=_straddling(2000, "/")),
             lambda f: f["location"]["file"], "/"),
        )
        for name, capture, read, sep in cases:
            with self.subTest(field=name):
                self.assertTrue(read(self.one_finding(capture)).endswith(sep + MASK))

    def test_make_finding_s_fields(self):
        # No adapter passes a capture's text as `category`: `TestMakeFinding` covers it.
        cases = (
            ("the title", self.cargo_audit(advisory=_straddling(2000, lead=len("p 1.0.0: "))),
             lambda f: f["title"]),
            ("the rule id", self.cargo_audit(advisory=_straddling(2000)),
             lambda f: f["tool_evidence"]["rule_id"]),
            ("the description", self.cargo_audit(title=_straddling(20000)),
             lambda f: f["description"]),
            ("the impact", self.cargo_audit(package=_straddling(
                20000, lead=len("Vulnerable Rust dependency "))), lambda f: f["impact"]),
            ("the remediation", self.cargo_audit(patched=_straddling(
                20000, lead=len("Upgrade to a fixed version: "))), lambda f: f["remediation"]),
            ("the file", self.brakeman(_straddling(2000, "/")),
             lambda f: f["location"]["file"]),
        )
        for name, capture, read in cases:
            with self.subTest(field=name):
                self.assertIn(MASK, read(self.one_finding(capture)))

    def test_a_path_the_scanner_could_not_parse_which_is_bounded_at_239(self):
        # One of six more places that bound a capture's text with a limit of their own
        # (unparsed paths, disclosed rule ids, unpinned package names, references).
        # None has a rule of its own: each calls `inert_text`.
        path = _straddling(239, "/")
        capture = "osv-scanner.json", {"results": [{"source": {"path": path},
                                                    "packages": "not a list"}]}
        _codes, _report, texts = self.publish(capture=capture)
        for name, text in texts.items():
            self.assertNotIn(KEY[:12], text, name)
        self.assertIn("X" * 200 + "/" + MASK, texts["report.json"])


class TestWhatFitsIsReadAsWritten(_Published):
    """Controls. A value that fits is not redacted before the doc-tree policy reads it."""

    def test_a_doc_file_under_a_uuid_directory_is_still_found_on_disk(self):
        # Redacted first, the path would name no file, and the policy would not apply.
        codes, report, _texts = self.publish([_claim("location.file", "docs/%s/guide.md" % UUID)])
        finding, = report["findings"]
        self.assertEqual((0, "INFO", {"downgraded_from": "HIGH"}),
                         (codes["report"], finding["severity"], finding["doc_policy"]))
        self.assertEqual("docs/[REDACTED_UUID]/guide.md", finding["location"]["file"])

    def test_the_policy_reads_a_category_as_it_was_written(self):
        # The policy leaves a finding about a credential alone, by a word in its
        # category or title. Redacted first, this category would have lost the word.
        claim = _claim("category", DB_URL % "password",
                       location={"file": "docs/guide.md", "line_start": 1})
        codes, report, _texts = self.publish([claim])
        finding, = report["findings"]
        self.assertEqual((1, "HIGH"), (codes["report"], finding["severity"]))
        self.assertNotIn("doc_policy", finding)
        self.assertEqual(DB_URL % "[REDACTED]", finding["category"])


if __name__ == "__main__":
    unittest.main()

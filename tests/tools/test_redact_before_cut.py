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

Gate run 2 found two more things, and both are here.

- A title was redacted first, but by a helper that read no further than its first
  4 MiB (`redact.redact_diagnostic`). That slice was a cut like the others.
- A value that has to be cut is redacted before it is cut, so a rule that read the
  finding's text afterwards decided by the bound and by the redactor. The doc-tree
  policy did, and passed a CRITICAL as INFO. It is now told what was written
  (`tools.base.as_written_facts`).

Every key, private-key header, credential URL and UUID here is built at run time:
this file is scanned too.
"""
import ast
import contextlib
import inspect
import io
import json
import os
import tempfile
import time
import types
import unittest
from pathlib import Path

import pytest

import scripts.guard_rules as guard_rules
import scripts.redact as redact
import scripts.synth.findings as findings_mod
import scripts.tools.base as tool_base
from scripts.inert import INERT_ESCAPE_CODE_POINTS, spelled

KEY = "AIza" + "Q" * 35
MASK = "[REDACTED_GOOGLE_KEY]"
UUID = "-".join(("0a1b2c3d", "4e5f", "4a6b", "8c7d", "9e0f1a2b3c4d"))
PEM_BEGIN = "-----BEGIN " + "RSA PRIVATE KEY-----"
PEM_END = "-----END " + "RSA PRIVATE KEY-----"
DB_URL = "postgres" + "://admin:" + "%s" + "@db.internal/app"
GHP = "ghp_" + "Q" * 40
TOKEN_MASK = "[REDACTED_TOKEN]"
TITLE = "a finding whose text holds a key"
# How far `redact.redact_diagnostic` read before gate run 2: its first 4 MiB.
WAS_HORIZON = 4 * 1024 * 1024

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
        # Why the WHOLE value is redacted and not a window of it. A key that straddles
        # the end of any window, behind a key block the redactor shortens to a mask,
        # would come to the front of the value with its tail gone.
        horizon = WAS_HORIZON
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
        # redactor over it. Here, 16 values of 512 KiB that all have to be cut (8 MiB)
        # take less than three such passes plus a second. A value that fits is not
        # read by the redactor at all.
        values = [("word%d " % i) * (512 * 1024 // 6) for i in range(16)]
        start = time.perf_counter()
        for value in values:
            redact.redact(value)
        one_pass = time.perf_counter() - start
        start = time.perf_counter()
        for value in values:
            tool_base.inert_text(value)
        took = time.perf_counter() - start
        self.assertLess(took, 3 * one_pass + 1.0, "one pass of the redactor took %.2fs" % one_pass)

    def test_a_value_exactly_as_long_as_its_bound_fits(self):
        # `<=`, not `<`: at the bound nothing is cut, so nothing is redacted.
        for mode, sep in MODES:
            for limit in LIMITS:
                with self.subTest(mode=mode, limit=limit):
                    value = "X" * (limit - len(sep) - len(KEY)) + sep + KEY
                    self.assertEqual(limit, len(value))
                    self.assertEqual(value, tool_base.inert_text(value, limit=limit, mode=mode))
                    self.assertEqual(("X" + value).replace(KEY, MASK),
                                     tool_base.inert_text("X" + value, limit=limit, mode=mode))

    def test_a_label_exactly_as_long_as_the_window_fits(self):
        # And `<=` for the window too, which is eight times the bound: a label that
        # long whose whitespace collapses to within the bound is all there.
        for limit in LIMITS:
            with self.subTest(limit=limit):
                value = KEY + " " * (8 * limit - len(KEY))
                self.assertEqual(8 * limit, len(value))
                self.assertEqual(KEY, tool_base.inert_text(value, limit=limit))
                self.assertEqual(MASK, tool_base.inert_text(value + " ", limit=limit))


class TestInertWhole(unittest.TestCase):
    """`tools.base.inert_whole`: a value as `inert_text` reads it, with no bound and
    no redactor. What a rule is answered from, and never what a report shows."""

    def test_it_is_what_inert_text_returns_for_a_value_that_fits(self):
        esc = chr(27)
        values = ("plain", "two  words\tand\na line", esc + "[31mred", KEY,
                  "docs/" + UUID + "/guide.md", DB_URL % "password", 3, None)
        for mode, _sep in MODES:
            for value in values:
                with self.subTest(mode=mode, value=repr(value)[:30]):
                    self.assertEqual(tool_base.inert_text(value, mode=mode),
                                     tool_base.inert_whole(value, mode=mode))

    def test_it_neither_cuts_nor_redacts(self):
        for mode, sep in MODES:
            with self.subTest(mode=mode):
                value = "X" * 30000 + sep + KEY + sep + DB_URL % "password"
                self.assertEqual(value, tool_base.inert_whole(value, mode=mode))

    def test_an_unknown_mode_raises(self):
        with self.assertRaises(ValueError):
            tool_base.inert_whole("X", mode="loose")

    @staticmethod
    def loop(text, keep):
        """`inert_escape` as it was: a Python loop over every character."""
        return "".join(spelled(ord(ch)) if ord(ch) in INERT_ESCAPE_CODE_POINTS and ch not in keep
                       else ch for ch in text)

    def test_the_escape_is_the_loop_it_replaced(self):
        # Reading a value whole is one pass in C now (`str.translate`). Every code
        # point the escape spells, and some it does not, under each `keep`.
        every = "".join(chr(cp) for cp in sorted(INERT_ESCAPE_CODE_POINTS))
        self.assertGreater(len(every), 2000)
        text = every + " plain \u00e9 \u6587 a\tb\nc " + every[::-1]
        for keep in (tool_base.INERT_KEEP, "", "\t", chr(27)):
            with self.subTest(keep=repr(keep)):
                self.assertEqual(self.loop(text, keep), tool_base.inert_escape(text, keep=keep))

    @pytest.mark.serial
    def test_a_megabyte_of_control_characters_is_read_much_faster_than_the_loop_read_it(self):
        """About eleven times faster, held to five. The two are timed on the CPU clock
        and the fast one is the best of three: it takes 20 ms, so on the wall clock one
        turn off the processor was a quarter of the margin, and under four test workers
        it lost the comparison once (0.086s against the loop's 0.21s). A slow reading
        of the loop only makes the comparison easier, so it is taken once."""
        value = chr(127) * (1024 * 1024)

        def cpu_seconds(read):
            start = time.process_time()
            result = read()
            return time.process_time() - start, result
        slow, expected = cpu_seconds(lambda: self.loop(value, tool_base.INERT_KEEP))
        timed = [cpu_seconds(lambda: tool_base.inert_whole(value)) for _ in range(3)]
        fast = min(seconds for seconds, _whole in timed)
        for _seconds, whole in timed:
            self.assertEqual(expected, whole)
        self.assertLess(5 * fast, slow, "the loop took %.2fs and the fast read %.3fs"
                        % (slow, fast))


class TestADiagnosticExcerpt(unittest.TestCase):
    """`redact.redact_diagnostic`, which bounds some forty messages and a reviewer's
    title. It read the first 4 MiB of its text and cut the rest away unread."""

    def test_a_key_across_where_it_stopped_reading_is_masked_in_a_tail(self):
        for beyond in (1, 2, 19, 38):
            with self.subTest(beyond=beyond):
                text = "x" * (WAS_HORIZON - (len(KEY) - beyond) - 1) + " " + KEY
                self.assertEqual(WAS_HORIZON + beyond, len(text))
                out = redact.redact_diagnostic(text, 400, tail=True)
                self.assertNotIn(KEY[:5], out)
                self.assertTrue(out.endswith("x " + MASK))

    def test_a_key_behind_a_key_block_is_masked_in_a_head(self):
        head, tail = PEM_BEGIN + "\n", "\n" + PEM_END + " "
        text = head + "M" * (WAS_HORIZON - (len(KEY) - 1) - len(head) - len(tail)) + tail + KEY
        self.assertEqual(WAS_HORIZON + 1, len(text))
        self.assertEqual("[REDACTED_PRIVATE_KEY] " + MASK, redact.redact_diagnostic(text, 400))

    def test_a_password_whose_end_is_past_it_is_masked(self):
        text = "see " + DB_URL % ("p" * WAS_HORIZON) + " for the rest"
        self.assertEqual("see " + DB_URL % "[REDACTED]" + " for the rest",
                         redact.redact_diagnostic(text, 400))

    def test_a_tail_is_the_end_of_the_text(self):
        text = "x" * WAS_HORIZON + " and the end"
        self.assertEqual("the end", redact.redact_diagnostic(text, 7, tail=True))

    def test_a_key_header_with_no_end_is_dropped_wherever_it_is(self):
        text = "x" * (WAS_HORIZON + 10) + " " + PEM_BEGIN + "\n" + "A" * 2000
        out = redact.redact_diagnostic(text, 400, tail=True)
        self.assertNotIn("AAAA", out)
        self.assertTrue(out.endswith("x [REDACTED_PRIVATE_KEY]"))

    def test_before_a_cut_is_the_redactor_and_the_header_rule(self):
        for text in ("plain", "see " + KEY + " here", "a " + PEM_BEGIN + "\nMII\n" + PEM_END + " b"):
            with self.subTest(text=text[:12]):
                self.assertEqual(redact.redact(text), redact.redact_before_cut(text))
        open_block = "kept " + PEM_BEGIN + "\n" + "A" * 50
        self.assertEqual(open_block, redact.redact(open_block))
        self.assertEqual("kept [REDACTED_PRIVATE_KEY]", redact.redact_before_cut(open_block))

    @pytest.mark.serial
    def test_it_costs_one_pass_of_the_redactor(self):
        text = "word " * (2 * WAS_HORIZON // 5)
        start = time.perf_counter()
        redact.redact(text)
        one_pass = time.perf_counter() - start
        start = time.perf_counter()
        redact.redact_diagnostic(text, 400, tail=True)
        took = time.perf_counter() - start
        self.assertLess(took, 2 * one_pass + 1.0, "one pass of the redactor took %.2fs" % one_pass)


def _claim(field=None, value=None, **more):
    """A finding as a reviewer's file holds it, with `value` in `field`."""
    claim = {"title": TITLE, "description": "d", "confidence": "CERTAIN", "category": "quality",
             "code": "COD-B1A", "severity": "HIGH",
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

    FILES: tuple = ("src/app.py", "docs/guide.md", "docs/%s/guide.md" % UUID)

    @classmethod
    def setUpClass(cls):
        cls._tree = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls._tree.cleanup)
        cls.root = cls._tree.name
        for rel in cls.FILES:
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

    @staticmethod
    def osv(details="d", ecosystem="PyPI", path="requirements.txt"):
        result = {"packages": [{
            "package": {"name": "p", "version": "1.0.0", "ecosystem": ecosystem},
            "vulnerabilities": [{"id": "OSV-2020-1", "details": details}],
            "groups": [{"ids": ["OSV-2020-1"]}]}]}
        if path is not None:
            result["source"] = {"path": path, "type": "lockfile"}
        return "osv-scanner.json", {"results": [result]}

    def test_two_bounds_an_adapter_kept_of_its_own(self):
        # Gate run 2's sweep: osv-scanner sliced an advisory's `details` at 500 and an
        # ecosystem at 64 before either reached the neutralizer.
        finding = self.one_finding(self.osv(details=_straddling(500)))
        self.assertTrue(finding["description"].endswith(" " + MASK), finding["description"][-60:])
        finding = self.one_finding(self.osv(ecosystem=_straddling(64, "."), path=None))
        self.assertEqual("manifest (%s._REDACTED_GOOGLE_KEY_)" % ("X" * 25),
                         finding["location"]["file"])
        self.assertEqual("manifest (PyPI)",
                         self.one_finding(self.osv(path=None))["location"]["file"])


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


class TestNoKeyOfATitlesIsPublished(_Published):
    """A reviewer's title is redacted whole before anything cuts it, at any length."""

    def published(self, title):
        _codes, report, texts = self.publish([_claim(title=title)])
        finding, = report["findings"]
        for name in ("report.json", "report.html", "verify-queue.json", "the terminal summary"):
            self.assertIn(finding["title"], texts[name], name)
        return finding["title"], texts

    def test_a_key_across_where_the_title_s_redactor_stopped_reading(self):
        head, tail = PEM_BEGIN + "\n", "\n" + PEM_END + " "
        title = head + "M" * (WAS_HORIZON - (len(KEY) - 1) - len(head) - len(tail)) + tail + KEY
        self.assertEqual(WAS_HORIZON + 1, len(title))
        kept, texts = self.published(title)
        self.assertEqual("[REDACTED_PRIVATE_KEY] " + MASK, kept)
        for name, text in texts.items():
            self.assertNotIn(KEY[:12], text, name)

    def test_a_password_whose_end_is_past_it(self):
        kept, texts = self.published("see " + DB_URL % ("p" * WAS_HORIZON) + " in the guide")
        self.assertEqual("see " + DB_URL % "[REDACTED]" + " in the guide", kept)
        for name, text in texts.items():
            self.assertNotIn("p" * 40, text, name)


class TestWhatARuleIsTold(unittest.TestCase):
    """`tools.base.as_written_facts`: what a finding's own text can no longer say,
    recorded by whoever bounded it and never kept on the finding."""

    def told(self, **claim):
        record = findings_mod.AsWritten()
        finding = findings_mod.normalize_finding(_claim(**claim), record)
        self.assertEqual([], [key for key in finding if key.startswith("_")])
        self.assertEqual(finding, findings_mod.normalize_finding(_claim(**claim)))
        return record.of(finding)

    def test_a_finding_whose_text_says_it_all_has_no_record(self):
        for claim in ({}, {"category": DB_URL % "password"}, {"category": GHP},
                      {"category": "X" * 5000}, {"title": "plain " * 1000},
                      # Exempt by its mask's name, as written and as shown alike.
                      {"title": "see " + GHP + " in the guide"},
                      {"location": {"file": "docs/%s/guide.md" % UUID, "line_start": 1}},
                      {"location": {"file": "docs/%s/guide.md" % TOKEN_MASK, "line_start": 1}}):
            with self.subTest(claim=repr(claim)[:50]):
                self.assertEqual({}, self.told(**claim))

    def test_a_credential_word_the_text_has_lost_is_told(self):
        url = DB_URL % "password"
        for name, claim in (("masked in a category", {"category": url + " " + "X" * 2001}),
                            ("past a category's cut", {"category": "X" * 3000 + " password"}),
                            ("masked in a title", {"title": "see " + url + " in the guide"}),
                            ("past a title's cut", {"title": "X" * 3000 + " password"}),
                            ("a mask's name past a title's cut", {"title": "X" * 3000 + " " + GHP})):
            with self.subTest(word=name):
                self.assertEqual({"credential": True}, self.told(**claim))

    def test_a_mask_s_name_in_a_category_is_told_to_be_no_word(self):
        self.assertEqual({"credential": False}, self.told(category=GHP + " " + "x" * 2001))

    def test_a_path_that_is_not_the_path_written_is_told(self):
        # Masked, cut, and one character too long (cut and marked, that one is as long
        # as it was). Then two that fit and hold a control character, which is spelled
        # out: what the finding holds is the name of some other file.
        one_over = "docs/" + "x" * (tool_base.INERT_TEXT_MAX - 4)
        self.assertEqual(len(one_over), len(tool_base.inert_text(one_over, mode="path")))
        for path in ("docs/ghp_" + "Q" * 2100 + "/guide.md", "docs/" + "x" * 3000, one_over,
                     "docs/alias\n.md", "docs/alias" + chr(27) + ".md"):
            with self.subTest(path=repr(path)[:20], length=len(path)):
                self.assertEqual({"file": False},
                                 self.told(location={"file": path, "line_start": 1}))

    class _Adapter:
        name, prefix = "stub", "STUB"

    def built(self, title="t", category="c", file="src/app.py"):
        return tool_base.make_finding(
            self._Adapter(), 1, "app", title=title, severity="HIGH", category=category,
            location={"file": file, "line_start": 1}, description="d", impact="i",
            remediation="r", tool_evidence={"rule_id": "rule"})

    def test_a_builder_leaves_what_it_learned_and_normalizing_takes_it_off(self):
        url = DB_URL % "password"
        for name, text, facts in (("nothing to tell", {}, {}),
                                  ("a masked word", {"title": url + " " + "X" * 2001},
                                   {"credential": True}),
                                  ("a mask's name", {"category": GHP + " " + "x" * 2001},
                                   {"credential": False})):
            with self.subTest(built=name):
                finding = self.built(**text)
                self.assertEqual(facts, finding.get(tool_base.AS_WRITTEN, {}))
                record = findings_mod.AsWritten()
                normalized = findings_mod.normalize_finding(dict(finding), record)
                self.assertNotIn(tool_base.AS_WRITTEN, normalized)
                self.assertEqual(facts, record.of(normalized))
                self.assertNotIn(tool_base.AS_WRITTEN,
                                 findings_mod.normalize_finding(dict(finding)))

    def test_a_scanner_s_path_that_shows_a_mask_or_a_cut_names_no_file(self):
        # Whoever left it so: a builder, `norm_uri` in an adapter, or the driver, which
        # redacts a capture before it writes it.
        for path, facts in (("docs/guide.md", {}),
                            ("docs/%s/guide.md" % TOKEN_MASK, {"file": False}),
                            ("docs/ghp_" + "Q" * 2100 + "/guide.md", {"file": False}),
                            ("docs/" + "x" * 3000, {"file": False}),
                            ("docs/alias\n.md", {"file": False}),
                            # Cut before the builder saw it, as `norm_uri` cuts one for
                            # the adapters that call it: only the cut mark says so.
                            (tool_base.inert_text("docs/" + "x" * 3000, mode="path"),
                             {"file": False})):
            with self.subTest(path=path[:24]):
                record = findings_mod.AsWritten()
                finding = findings_mod.normalize_finding(self.built(file=path), record)
                self.assertEqual(facts, record.of(finding))

    def test_only_a_scanner_finding_s_own_record_is_read(self):
        # `agent_finding` strips a reviewer's; this is the second lock.
        record = findings_mod.AsWritten()
        claim = _claim(category="password handling")
        claim[tool_base.AS_WRITTEN] = {"credential": False, "file": False}
        finding = findings_mod.normalize_finding(claim, record)
        self.assertNotIn(tool_base.AS_WRITTEN, finding)
        self.assertEqual({}, record.of(finding))

    @pytest.mark.serial
    def test_what_it_costs_to_be_told_is_a_few_passes_of_the_redactor(self):
        # A title is read by the redactor three times (for what is shown, twice, and
        # for the answer) and a category once, and each is read whole for the answer.
        # Eight findings of 256 KiB each way: well under twelve passes over all of it.
        texts = [("word%d " % i) * (256 * 1024 // 6) for i in range(8)]
        start = time.perf_counter()
        for text in texts:
            redact.redact(text)
            redact.redact(text)
        one_pass = time.perf_counter() - start
        start = time.perf_counter()
        for text in texts:
            findings_mod.normalize_finding(_claim(title=text, category=text),
                                           findings_mod.AsWritten())
        took = time.perf_counter() - start
        self.assertLess(took, 12 * one_pass + 2.0, "one pass of the redactor took %.2fs" % one_pass)

    def test_a_record_is_of_the_finding_it_was_made_for(self):
        record = findings_mod.AsWritten()
        one, other = {"title": "t"}, {"title": "t"}
        record.record(one, {"credential": True})
        record.record(other, {})
        self.assertEqual(({"credential": True}, {}), (record.of(one), record.of(other)))


DOC = {"file": "docs/guide.md", "line_start": 1}
# A doc file whose path is longer than the bound on a path, and longer than one call
# may name: 1,024 characters on macOS, 4,096 on Linux. Each component is a legal name.
LONG_DOC = "docs/" + "/".join("d" * 250 for _ in range(17)) + "/guide.md"


def _deep_file(root, rel, remove=False):
    """Make the file `rel` under `root`, or remove it and the directories made for it,
    one component at a time, each named relative to its parent's descriptor. No call
    is handed the whole path, which the platform would refuse (`File name too long`)."""
    *dirs, leaf = rel.split("/")
    _deep_step(os.open(root, os.O_RDONLY | os.O_DIRECTORY), dirs, leaf, remove)


def _deep_step(fd, dirs, leaf, remove):
    try:
        if not dirs:
            if remove:
                os.unlink(leaf, dir_fd=fd)
            else:
                os.close(os.open(leaf, os.O_WRONLY | os.O_CREAT, 0o644, dir_fd=fd))
            return
        name, *rest = dirs
        if not remove:
            with contextlib.suppress(FileExistsError):
                os.mkdir(name, dir_fd=fd)
        _deep_step(os.open(name, os.O_RDONLY | os.O_DIRECTORY, dir_fd=fd), rest, leaf, remove)
        if remove:
            # `docs` itself holds other files, and stays.
            with contextlib.suppress(OSError):
                os.rmdir(name, dir_fd=fd)
    finally:
        os.close(fd)
KEPT = (1, "HIGH", None)
DOWN = (0, "INFO", {"downgraded_from": "HIGH"})


class TestTheDocPolicyAsksWhatWasWritten(_Published):
    """Gate run 2. Under a doc tree a finding is INFO (#487), unless it is about a
    credential or its path names no file. Neither answer may come from the bound or
    from the redactor: with `--fail-on high`, each of these was a PASS that should
    have failed, or a failure that should have passed."""

    # `docs/alias\x0a.md`, in those eighteen characters: a regular file whose name is
    # how a line feed is spelled out.
    SPELLED = "docs/alias" + "\\x0a" + ".md"
    FILES = _Published.FILES + ("docs/%s/guide.md" % TOKEN_MASK, "specs/%s" % TOKEN_MASK,
                                SPELLED)

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        # And beside it `docs/alias<LF>.md`, a link out of the doc tree.
        os.symlink(os.path.join("..", "src", "app.py"), os.path.join(cls.root, "docs", "alias\n.md"))

    def outcome(self, claim=None, **text):
        """`(exit code, severity, doc_policy)` of one claim under `docs/`."""
        if claim is None:
            text.setdefault("location", dict(DOC))
            claim = _claim(**text)
        codes, report, _texts = self.publish([claim])
        finding, = report["findings"]
        self.assertEqual([], [key for key in finding if key.startswith("_")])
        return codes["report"], finding["severity"], finding.get("doc_policy")

    def test_a_credential_word_the_redactor_masks_still_exempts(self):
        url = DB_URL % "password"
        for name, category in (("the gate's proof", url + " " + "X" * 2001),
                               ("the gate's other proof", "X" * 1974 + " " + url),
                               ("a word past the cut", "X" * 3000 + " password"),
                               ("a word past the window", "quality" + " " * 16000 + "password")):
            with self.subTest(category=name):
                self.assertEqual(KEPT, self.outcome(category=category))

    def test_with_each_severity_the_gate_proved_it_with(self):
        category = DB_URL % "password" + " " + "X" * 2001
        # A severity nobody could read stays CRITICAL (#3860). One a reviewer wrote is a
        # claim, and the catalog holds it to its code: `COD-B1A` goes no higher than HIGH.
        for name, written, published in (("unreadable", "SEVERE", "CRITICAL"),
                                         ("CRITICAL", "CRITICAL", "HIGH"),
                                         ("null", None, "CRITICAL"), ("missing", ..., "CRITICAL")):
            with self.subTest(severity=name):
                claim = _claim(category=category, location=dict(DOC), severity=written)
                if written is ...:
                    del claim["severity"]
                self.assertEqual((1, published, None), self.outcome(claim))

    def test_a_mask_s_own_name_is_no_credential_word(self):
        for name, category in (("a token that fits", GHP),
                               ("the gate's proof", GHP + " " + "x" * 2001)):
            with self.subTest(category=name):
                self.assertEqual(DOWN, self.outcome(category=category))

    def test_a_path_that_names_no_file_is_not_the_file_its_mask_names(self):
        for shown, path in (("docs/%s/guide.md" % TOKEN_MASK, "docs/ghp_" + "Q" * 2100 + "/guide.md"),
                            ("specs/%s" % TOKEN_MASK, "specs/ghp_" + "Q" * 2100)):
            with self.subTest(shown=shown):
                codes, report, _texts = self.publish(
                    [_claim(location={"file": path, "line_start": 1})])
                finding, = report["findings"]
                # What the report shows of the path is the name of a file that is there.
                self.assertEqual(shown, finding["location"]["file"])
                self.assertTrue(os.path.isfile(os.path.join(self.root, shown)))
                self.assertEqual(KEPT + (1,), (
                    codes["report"], finding["severity"], finding.get("doc_policy"),
                    report["meta"]["coverage"]["doc_policy"]["not_a_doc_file"]))

    def test_a_path_is_not_the_file_a_control_character_s_spelling_names(self):
        self.assertTrue(os.path.isfile(os.path.join(self.root, self.SPELLED)))
        self.assertTrue(os.path.islink(os.path.join(self.root, "docs", "alias\n.md")))
        codes, report, _texts = self.publish(
            [_claim(location={"file": "docs/alias\n.md", "line_start": 1})])
        finding, = report["findings"]
        self.assertEqual(self.SPELLED, finding["location"]["file"])
        self.assertEqual(KEPT + (1,), (
            codes["report"], finding["severity"], finding.get("doc_policy"),
            report["meta"]["coverage"]["doc_policy"]["not_a_doc_file"]))
        # A finding that is written at the regular file's own name is under the policy.
        self.assertEqual(DOWN, self.outcome(location={"file": self.SPELLED, "line_start": 1}))

    def test_a_path_that_was_cut_names_no_file_though_the_whole_of_it_does(self):
        # As before this PR, when the cut path named none. It is not looked up.
        # The file is made here and not with the class's tree, and taken away again:
        # nothing else has to cope with a path this long. The policy's own check
        # walks it a component at a time, so it can say the whole path names a file.
        self.assertGreater(len(LONG_DOC), 4096)
        _deep_file(self.root, LONG_DOC)
        self.addCleanup(_deep_file, self.root, LONG_DOC, remove=True)
        self.assertTrue(findings_mod._regular_file_in_tree(self.root, LONG_DOC))
        codes, report, _texts = self.publish([_claim(location={"file": LONG_DOC, "line_start": 1})])
        finding, = report["findings"]
        self.assertTrue(finding["location"]["file"].endswith(tool_base.INERT_CUT))
        self.assertEqual(KEPT + (1,), (
            codes["report"], finding["severity"], finding.get("doc_policy"),
            report["meta"]["coverage"]["doc_policy"]["not_a_doc_file"]))

    def test_a_category_reads_the_same_at_any_length(self):
        # Exactly the bound, one past it, exactly the window, one past it, and with
        # the padding in front: none of them changes the answer.
        bound = tool_base.INERT_TEXT_MAX
        answers = {"quality": DOWN, DB_URL % "password": KEPT, GHP: DOWN, "api key rotation": KEPT}
        for category, answer in answers.items():
            self.assertEqual(answer, self.outcome(category=category), category)
            for name, padded in (
                    ("exactly the bound", category + " " + "X" * (bound - len(category) - 1)),
                    ("one past the bound", category + " " + "X" * (bound - len(category))),
                    ("exactly the window", category + " " * (8 * bound - len(category))),
                    ("one past the window", category + " " * (8 * bound - len(category) + 1)),
                    ("behind the padding", "X" * bound + " " + category)):
                with self.subTest(category=category[:12], padded=name):
                    self.assertEqual(answer, self.outcome(category=padded))

    def test_a_title_is_asked_as_written_and_as_the_redactor_leaves_it(self):
        for name, title, answer in (
                ("a word the redactor masks", "see " + DB_URL % "password" + " in the guide", KEPT),
                ("a word past the cut", "X" * 3000 + " password", KEPT),
                ("a token and no word: exempt by its mask's name, as before",
                 "see " + GHP + " in the guide", KEPT),
                ("the same token past the cut: a title reads the same at any length",
                 "X" * 3000 + " " + GHP, KEPT),
                ("no word and no token", "a plain title", DOWN),
                ("no word and no token, and cut", "plain " * 1000, DOWN)):
            with self.subTest(title=name):
                self.assertEqual(answer, self.outcome(title=title))

    def test_a_reviewer_cannot_write_what_the_policy_is_told(self):
        for name, category, forged, answer in (
                ("to lose an exemption", "password handling", {"credential": False}, KEPT),
                ("to gain one", "quality", {"credential": True}, DOWN),
                ("to unname a file", "quality", {"file": False}, DOWN)):
            with self.subTest(forged=name):
                claim = _claim(category=category, location=dict(DOC))
                claim[tool_base.AS_WRITTEN] = forged
                self.assertEqual(answer, self.outcome(claim))


class TestTheDocPolicyAsksWhatAScannerWrote(_Published):
    """The same, for a capture nobody redacted. Its text reaches the policy through a
    builder that has bounded it already, so the builder says what it was."""

    FILES = _Published.FILES + ("docs/%s/guide.md" % TOKEN_MASK,
                                TestTheDocPolicyAsksWhatWasWritten.SPELLED)
    KEPT, DOWN = ("HIGH", None), ("INFO", {"downgraded_from": "HIGH"})

    @staticmethod
    def brakeman(message="m", file="docs/guide.md"):
        return "brakeman.json", {"warnings": [{
            "warning_type": "SQL Injection", "message": message, "file": file, "line": 1,
            "confidence": "High", "link": "https://example.invalid/b"}]}

    def outcome(self, capture):
        """`(severity, doc_policy, not_a_doc_file)` of the capture's one finding."""
        _codes, report, _texts = self.publish(capture=capture)
        finding, = report["findings"]
        self.assertEqual([], [key for key in finding if key.startswith("_")])
        return (finding["severity"], finding.get("doc_policy"),
                report["meta"]["coverage"]["doc_policy"]["not_a_doc_file"])

    def test_the_sarif_builder(self):
        sarif = TestNoKeyOfAScannersIsPublished.sarif
        url = DB_URL % "password"
        for name, capture, answer in (
                ("nothing about a credential", sarif(uri="docs/guide.md"), self.DOWN + (0,)),
                ("a word the redactor masks in a message that is cut",
                 sarif(message=url + " " + "X" * 2001, uri="docs/guide.md"), self.KEPT + (0,)),
                ("a mask's name in a rule id that is cut",
                 sarif(rule=GHP + " " + "x" * 2001, uri="docs/guide.md"), self.DOWN + (0,)),
                ("a token in a rule id that fits", sarif(rule=GHP, uri="docs/guide.md"),
                 self.DOWN + (0,)),
                ("a path that names no file, shown as one that is there",
                 sarif(uri="docs/ghp_" + "Q" * 2100 + "/guide.md"), self.KEPT + (1,)),
                ("a path that shows a mask as the capture wrote it",
                 sarif(uri="docs/%s/guide.md" % TOKEN_MASK), self.KEPT + (1,)),
                ("a path with a control character, spelled as a file that is there",
                 sarif(uri="docs/alias\n.md"), self.KEPT + (1,))):
            with self.subTest(capture=name):
                self.assertEqual(answer, self.outcome(capture))

    def test_make_finding(self):
        url = DB_URL % "password"
        plain = self.outcome(self.brakeman())
        shown, policy, declined = plain
        self.assertEqual(("INFO", 0), (shown, declined))
        severity = policy["downgraded_from"]
        for name, capture, answer in (
                ("a word the redactor masks in a message that is cut",
                 self.brakeman(message=url + " " + "X" * 2001), (severity, None, 0)),
                ("a token past the cut of a message: a title reads the same at any length",
                 self.brakeman(message="X" * 2100 + " " + GHP), (severity, None, 0)),
                ("a message that is cut and holds neither",
                 self.brakeman(message="X" * 2100 + " plain words"), plain),
                ("a path that names no file, shown as one that is there",
                 self.brakeman(file="docs/ghp_" + "Q" * 2100 + "/guide.md"), (severity, None, 1)),
                ("a path with a control character, spelled as a file that is there",
                 self.brakeman(file="docs/alias\n.md"), (severity, None, 1))):
            with self.subTest(capture=name):
                self.assertEqual(answer, self.outcome(capture))


if __name__ == "__main__":
    unittest.main()


# --- The sites #3864 did not reach, and a read that has already been cut ----------------
#
# #3864 fixed what reaches the report. The same order, cut and then redact, stood in
# driver messages, the dispatch ledger, two prompts, probe details and run-folder
# records. Each is redacted whole and then cut now, through `redact.redact_diagnostic`
# or `redact.redact_before_cut`. Where only one side of a cut exists (a capture that
# stops at its cap, a drain that keeps its last megabyte, a hook that has no redactor)
# nothing is kept of the unit the cut went through: `redact.whole_units`.

SCRIPTS = Path(redact.__file__).resolve().parent
BEARER = "Q7" * 20                                   # after "Bearer ", a token
URL_PASSWORD = "p4ss" + "W0rd" * 6
JWT = ".".join(("eyJ" + "a" * 20, "eyJ" + "b" * 30, "c" * 24))
SPACED = "alpha beta gamma " + "delta" * 4           # a quoted value with blanks in it
# Each credential as text holds it: (what is written, the part that must not be shown).
CREDENTIALS = (
    ("a key", GHP, GHP[4:]),
    ("a Google key", KEY, KEY[4:]),
    ("a bearer token", "Authorization: Bearer " + BEARER, BEARER),
    ("a URL's password", DB_URL % URL_PASSWORD, URL_PASSWORD),
    ("a JWT", JWT, JWT[3:]),
    ("a quoted value with blanks", 'GEMINI_API_KEY="%s"' % SPACED, SPACED),
)
# What stands around it: lines of text, one compact JSON line, and bare words.
SHAPES = (
    ("lines", "first line\nsecond line holds %s and more\nthird line\n"),
    ("compact JSON", '{"a":"b","message":"see %s here","n":1}'),
    ("words", "some text then %s and then others"),
)


def _shown(secret, text, least=6):
    """Whether `text` shows `least` characters in a row of `secret`."""
    return any(secret[i:i + least] in text for i in range(len(secret) - least + 1))


class TestAReadThatWasAlreadyCut(unittest.TestCase):
    """`redact.whole_units` and `redact.redact_cut`: a bounded read has one side of
    its cut, and a credential the cut split is a fragment no pattern knows."""

    def test_nothing_is_kept_of_the_line_the_quoted_string_or_the_word(self):
        for text, tail, head in (
                ("one\ntwo thr", "one\n", "two thr"),
                ("one\ntwo\n", "one\ntwo\n", "two\n"),           # a whole last line is kept
                ('{"a":"b","m":"see x', '{"a":"b","m":"', 'a":"b","m":"see x'),
                ("plain words he", "plain words ", "words he"),
                ("oneunbrokenrun", "oneunbrokenrun", "oneunbrokenrun")):
            with self.subTest(text=text):
                self.assertEqual(tail, redact.whole_units(text, lost_tail=True))
                self.assertEqual(head, redact.whole_units(text, lost_head=True))
                self.assertEqual(text, redact.whole_units(text))
                data = text.encode()
                self.assertEqual(tail.encode(), redact.whole_units(data, lost_tail=True))
                self.assertEqual(head.encode(), redact.whole_units(data, lost_head=True))

    def test_each_mark_that_ends_a_unit(self):
        """A line break; then either quote; then a blank, a tab or a carriage return."""
        for mark in ('"', "'", " ", "\t", "\r"):
            with self.subTest(mark=repr(mark)):
                text = "lead" + mark + "fragment"
                self.assertEqual("lead" + mark, redact.whole_units(text, lost_tail=True))
                self.assertEqual("fragment", redact.whole_units(text, lost_head=True))
                self.assertEqual(("lead" + mark).encode(),
                                 redact.whole_units(text.encode(), lost_tail=True))
        # The line comes first, then the quote, then the blank: the nearest of a
        # kind, never the nearest of any.
        self.assertEqual("a\n", redact.whole_units("a\nb \"c d", lost_tail=True))
        self.assertEqual('b "', redact.whole_units('b "c d', lost_tail=True))
        self.assertEqual(" d", redact.whole_units('a\tb"c\n d', lost_head=True))

    def test_the_window_is_sixty_four_kibibytes_and_is_counted_from_the_cut(self):
        self.assertEqual(64 * 1024, redact.EDGE_WINDOW)
        run = "x" * (redact.EDGE_WINDOW - 1)
        inside, outside = "lead\n" + run, "lead\n" + run + "x"
        self.assertEqual("lead\n", redact.whole_units(inside, lost_tail=True))
        self.assertEqual(outside, redact.whole_units(outside, lost_tail=True))
        inside, outside = run + "\ntail", run + "x\ntail"
        self.assertEqual("tail", redact.whole_units(inside, lost_head=True))
        self.assertEqual(outside, redact.whole_units(outside, lost_head=True))

    def test_the_line_is_looked_for_only_near_the_cut(self):
        far = "first\n" + "x" * 50 + ' "quoted" ' + "y" * 20
        self.assertEqual("first\n", redact.whole_units(far, lost_tail=True))
        self.assertEqual("first\n" + "x" * 50 + ' "quoted"',
                         redact.whole_units(far, lost_tail=True, window=40))
        # Nothing in the window at all: kept as cut, which is one run that long.
        self.assertEqual(far, redact.whole_units(far, lost_tail=True, window=5))

    def test_no_cut_through_a_credential_leaves_any_of_it(self):
        """Every credential, in every shape of text, cut at every place inside it,
        with either side of the cut lost. On the text as cut, `redact` masks nothing:
        the fragment is no token to it."""
        cuts = unmasked = 0
        for kind, written, secret in CREDENTIALS:
            for shape, around in SHAPES:
                text = around % written
                at = text.index(secret)
                for cut in range(at + 1, at + len(secret)):
                    cuts += 1
                    head, tail = text[:cut], text[cut:]
                    unmasked += _shown(secret, redact.redact(head)) or _shown(
                        secret, redact.redact(tail))
                    kept = redact.redact_cut(head, lost_tail=True)
                    self.assertFalse(_shown(secret, kept), (kind, shape, cut, kept))
                    kept = redact.redact_cut(tail, lost_head=True)
                    self.assertFalse(_shown(secret, kept), (kind, shape, cut, kept))
                    # Bytes, as a drain and a capture hold them.
                    data = redact.whole_units(head.encode(), lost_tail=True)
                    self.assertFalse(_shown(secret, redact.redact(data.decode())), (kind, shape))
        self.assertGreater(cuts, 500)
        self.assertGreater(unmasked, cuts // 2)        # the fault, on most of them

    def test_a_private_key_the_cut_split_is_dropped_from_either_side(self):
        body = "\n".join("MII" + "A" * 60 for _ in range(6))
        block = "%s\n%s\n%s" % (PEM_BEGIN, body, PEM_END)
        text = "before the key\n%s\nafter the key %s\n" % (block, GHP)
        for cut in range(text.index(body) + 5, text.index(PEM_END), 37):
            with self.subTest(cut=cut):
                kept = redact.redact_cut(text[:cut], lost_tail=True)
                self.assertEqual("before the key\n[REDACTED_PRIVATE_KEY]", kept)
                kept = redact.redact_cut(text[cut:], lost_head=True)
                self.assertNotIn("MIIA", kept)
                self.assertNotIn(PEM_END, kept)
                self.assertTrue(kept.endswith("after the key %s\n" % TOKEN_MASK), kept)
        # A whole block after a lost head is still one block, masked as one.
        kept = redact.redact_cut("cut line\n" + text, lost_head=True)
        self.assertEqual("before the key\n[REDACTED_PRIVATE_KEY]\nafter the key %s\n" % TOKEN_MASK,
                         kept)
        self.assertEqual(b"\nnext\n", redact.after_a_lost_head(
            b"cut\nMIIA\n" + PEM_END.encode() + b"\nnext\n"))

    def test_the_hooks_copy_of_the_rule_is_the_redactors(self):
        """`guard_rules` may import nothing under `scripts`, so it holds the two
        functions byte for byte."""
        for name in ("whole_units", "_cut_unit"):
            self.assertEqual(inspect.getsource(getattr(redact, name)),
                             inspect.getsource(getattr(guard_rules, name)), name)
        self.assertEqual(redact.EDGE_WINDOW, guard_rules.EDGE_WINDOW)
        text = "Authorization: Bearer " + BEARER + " tail"
        for cap in range(len("Authorization: "), len(text) + 2):
            cut = guard_rules.cut_to(text, cap)
            if cap >= len(text):
                self.assertEqual(text, cut)
                continue
            self.assertLessEqual(len(cut), cap)
            self.assertTrue(text.startswith(cut), (cap, cut))
            self.assertFalse(_shown(BEARER, redact.redact(cut)), (cap, cut))

    def test_a_hooks_cut_with_no_break_in_it_keeps_nothing(self):
        """The seat's M2. `whole_units` keeps a run with no line break, quote or
        blank as cut, which is argued for its 64 KiB window. A hook cuts at 200
        characters, and a URL with a token in its query has no break in it: 200
        characters of it went to the ledger, and the redactor masks it only whole."""
        url = ("https://api.example.test/v1/" + "p" * 145 + "?access_token=" + JWT
               + "&page=2&" + "q" * 90)
        self.assertEqual(187, url.index(JWT))                # the token lies across 200
        self.assertEqual(367, len(url))
        self.assertFalse(_shown(JWT[3:], redact.redact(url)))            # whole: masked
        self.assertTrue(_shown(JWT[3:], redact.redact(url[:200])))       # cut: not
        for text, cap in ((url, 200), (url + "r" * 100, guard_rules.DENIAL_REASON_CAP)):
            with self.subTest(cap=cap):
                cut = guard_rules.cut_to(text, cap)
                self.assertEqual(guard_rules.NOTHING_KEPT % (len(text), cap), cut)
                self.assertLessEqual(len(cut), cap)
                self.assertFalse(_shown(JWT[3:], cut))
                self.assertNotIn("example", cut)
        self.assertEqual(guard_rules.NOTHING_KEPT % (504, 200),
                         guard_rules.cut_to("oneunbrokenrun" * 36, 200))
        # A break anywhere in what is kept, and the rule is the word's again.
        for mark in ("\n", '"', "'", " ", "\t", "\r"):
            with self.subTest(mark=repr(mark)):
                self.assertEqual("lead" + mark, guard_rules.cut_to("lead" + mark + url, 200))
        # And a text that fits is as it was, break or none.
        self.assertEqual(url[:200], guard_rules.cut_to(url[:200], 200))

    def test_a_refused_reply_cut_before_the_redactor_keeps_nothing_of_the_cut(self):
        """`redact._safe_reply` hands the redactor the first 4 MiB of a reply. A key
        across that edge is kept only when those 4 MiB redact down to under the
        record's cap: here they are private-key blocks, each one mask."""
        block = "%s\n%s\n%s\n" % (PEM_BEGIN, "A" * 16000, PEM_END)
        filler = block * (redact.REDACT_CAP // len(block))
        pad = redact.REDACT_CAP - len(filler) - 30
        reply = filler + "x" * (pad - 1) + "\n" + "the key is " + GHP + " and more\n" + "z" * 5000
        self.assertLess(reply.index(GHP), redact.REDACT_CAP)
        self.assertGreater(reply.index(GHP) + len(GHP), redact.REDACT_CAP)
        kept, truncated = redact._safe_reply(reply)
        self.assertTrue(truncated)
        self.assertLess(len(kept), redact.REJECTED_CAP)
        self.assertFalse(_shown(GHP[4:], kept), kept[-80:])
        self.assertNotIn("the key is", kept)                  # the line the cut went through
        # A reply that fits is as it was.
        self.assertEqual(("say " + TOKEN_MASK, False), redact._safe_reply("say " + GHP))


def _across(limit, secret=GHP, before="x "):
    """Text in which `secret` lies across character `limit`, ten characters of it
    before: a fragment that short is no token to any pattern."""
    lead = before * (limit // len(before) + 1)
    return lead[:limit - 11] + " " + secret + " and after"


class TestEachCutThatCameBeforeTheRedactor(unittest.TestCase):
    """One test a site: a credential across the cut, and nothing of it shown."""

    def assert_hidden(self, text, secret=GHP):
        self.assertFalse(_shown(secret[4:], text), text[-120:])

    def test_geminis_stderr_tail(self):
        import scripts.runners.base as base
        import scripts.runners.gemini as gemini
        noise = "\n".join("log line %d of the run" % i for i in range(40))
        stderr = noise + "\nthe token was %s\n" % GHP + "y" * (base.STDERR_HEAD - 30)
        # The key lies across the start of the last STDERR_HEAD characters.
        self.assertLess(stderr.index(GHP), len(stderr) - base.STDERR_HEAD)
        self.assertGreater(stderr.index(GHP) + len(GHP), len(stderr) - base.STDERR_HEAD)
        said = gemini._stderr_diagnosis(stderr)
        self.assertLessEqual(len(said), base.STDERR_HEAD)
        self.assert_hidden(said)

    def test_a_claims_description_and_its_other_words_in_the_advisors_prompt(self):
        import scripts.phases.verify as verify
        description = _across(verify._CLAIM_DESC_CAP)
        capped = verify._capped_description(description)
        self.assert_hidden(capped)
        self.assertIn("[truncated: %d of " % verify._CLAIM_DESC_CAP, capped)
        self.assertEqual("short and whole", verify._capped_description("short and whole"))
        # The seat's M1: a claim that QUOTES a private-key header and fits is shown
        # whole, as the report shows it. The rule that keeps nothing after such a
        # header is for a text that is really cut.
        quoted = ("config/deploy.pem line 1 is `%s`, a committed key. "
                  "app/tls.py:40 loads it, and the token is %s." % (PEM_BEGIN, GHP))
        shown = verify._capped_description(quoted)
        self.assertEqual(redact.redact(quoted), shown)
        self.assertIn("app/tls.py:40 loads it", shown)
        self.assert_hidden(shown)
        long = quoted + " " + "and more to say " * 200
        self.assertGreater(len(redact.redact(long)), verify._CLAIM_DESC_CAP)
        cut = verify._capped_description(long)
        self.assertNotIn("app/tls.py:40", cut)
        self.assertIn("[REDACTED_PRIVATE_KEY]\n\n[truncated: ", cut)
        self.assertIn(" of %d characters shown." % len(redact.redact(long)), cut)
        with tempfile.TemporaryDirectory() as root:
            claim = {"id": "COD-1", "code": "COD-A1A", "severity": "HIGH", "title": "t",
                     "category": "leak of " + GHP, "description": "it is " + GHP,
                     "location": {"file": "src/" + UUID + "/app.py", "line_start": 3},
                     "severity_override": {"reason": "because " + GHP,
                                           "rung": "the rung it cites", "to": "HIGH", "else": GHP}}
            shown, = json.loads(verify._render_findings(root, [claim]))
        self.assert_hidden(json.dumps(shown))
        self.assertEqual(("COD-1", "COD-A1A", "HIGH"), (shown["id"], shown["code"], shown["severity"]))
        self.assertEqual({"reason": "because " + TOKEN_MASK, "rung": "the rung it cites", "to": "HIGH"},
                         shown["severity_override"])
        # The location is where the advisor opens the file, and is as written.
        self.assertEqual("src/" + UUID + "/app.py", shown["location"]["file"])

    def test_a_scanners_hit_in_the_reviewers_prompt(self):
        import scripts.phases.review as review
        for cap in (40, 160):
            with self.subTest(cap=cap):
                self.assert_hidden(review._hit_text(_across(cap), cap))
                self.assert_hidden(review._hit_text(_across(8 * cap), cap))
        self.assertEqual("a plain title", review._hit_text("a  plain   title", 40))
        self.assertEqual("?", review._hit_text("", 40))
        # A title that quotes a key header and fits is all shown (the seat's M1).
        quoted = "the file starts with %s and is committed" % PEM_BEGIN
        self.assertEqual(quoted, review._hit_text(quoted, 160))
        self.assertTrue(review._hit_text(quoted + " " + "x" * 200, 160)
                        .endswith("[REDACTED_PRIVATE_KEY]\u2026"))
        # The path is where the reviewer finds the file, and is as written (L3).
        hit = {"location": {"file": "srv/" + UUID + "/app.py", "line_start": 7},
               "tool_evidence": {"rule_id": "rule-" + GHP}, "title": "leaks " + GHP}
        rendered = review._format_tool_hits([hit])
        self.assertIn("srv/" + UUID + "/app.py:7", rendered)
        self.assert_hidden(rendered)
        self.assertEqual(2, rendered.count(TOKEN_MASK))

    def test_a_phase_childs_capture_that_stopped_in_a_line(self):
        import scripts.phases.child as child
        head = child._Head()
        head.parts += ["a whole line\n", "the key is " + GHP[:20]]
        head.cut, head.complete = 500, True
        text = head.text()
        self.assertTrue(text.startswith("a whole line\n\n… [cut 500 characters]"), text)
        self.assert_hidden(text)
        head = child._Head()                       # a reader that never saw the end
        head.parts += ["a whole line\n", "the key is " + GHP[:20]]
        self.assert_hidden(head.text())
        self.assertIn("a whole line", head.text())
        head = child._Head()                       # read to its end: as it came
        head.parts += ["a whole line\n", "no newline at the end"]
        head.complete = True
        self.assertEqual("a whole line\nno newline at the end", head.text())

    def test_a_scanner_capture_cut_inside_one_long_line(self):
        import scripts.tool_capture as tool_capture
        compact = ('{"runs":[{"results":[{"message":{"text":"see ' + GHP[:22]).encode()
        kept = tool_capture._whole_lines(compact)
        self.assertEqual(b'{"runs":[{"results":[{"message":{"text":"', kept)
        lines = b"line one\nline two " + GHP[:22].encode()
        self.assertEqual(b"line one\n", tool_capture._whole_lines(lines))
        # Megabytes are not thrown away to tidy one line: with nothing to cut at
        # within the window, the prefix is kept as cut.
        run = b"x" * (tool_capture._TRUNCATE_TRIM_MAX + 10)
        self.assertEqual(b"first\n" + run, tool_capture._whole_lines(b"first\n" + run))

    def test_a_scanners_stderr_whose_head_the_drain_dropped(self):
        import scripts.tools.exec as tools_exec
        second = b"FRAGMENT" + GHP[20:].encode() + b" end of that line\nkept line\n" + b"z" * 100
        proc = types.SimpleNamespace(stderr=io.BytesIO(b"h" * 65536 + second))
        data = tools_exec.drain_stderr_async(proc, cap=1000)()
        self.assertEqual(b"kept line\n" + b"z" * 100, data)
        # Nothing dropped, nothing trimmed.
        proc = types.SimpleNamespace(stderr=io.BytesIO(b"partial " + GHP.encode()))
        self.assertEqual(b"partial " + GHP.encode(), tools_exec.drain_stderr_async(proc)())

    def test_a_denied_calls_arguments_as_the_hooks_bound_them(self):
        import scripts.agy_guard_hook as agy_hook
        import scripts.gemini_guard_hook as gemini_hook
        command = _across(200, before="echo ")
        for hook in (gemini_hook, agy_hook):
            with self.subTest(hook=hook.__name__):
                args = hook._sanitize_denial_args({"command": command, "path": "a.py", "n": 3})
                self.assertEqual(("a.py", 3), (args["path"], args["n"]))
                self.assertLessEqual(len(args["command"]), 200)
                self.assertTrue(command.startswith(args["command"]))
                # The hook has no redactor; what it leaves, the ledger can redact.
                self.assert_hidden(redact.redact(args["command"]))
                self.assertIn("cut_to", hook._GUARD_RULES_USED)

    def test_the_ledgers_copy_of_a_denial_row_is_redacted_whatever_its_keys(self):
        import scripts.ledger as ledger
        rows = [{"tool": "run_shell", "args": {"command": "curl -H 'x: %s'" % GHP},
                 "reason": "denied: " + GHP + " " + "r" * 600},
                {"tool_name": "Bash", "tool_use_id": UUID, "tool_input": {"command": GHP}},
                "not a row"]
        copied = ledger._with_reasons(os.path.join(tempfile.gettempdir(), "no-such-sidecar"), rows)
        self.assert_hidden(json.dumps(copied))
        gemini, claude, other = copied
        self.assertEqual("curl -H 'x: %s'" % TOKEN_MASK, gemini["args"]["command"])
        self.assertEqual(guard_rules.DENIAL_REASON_CAP, len(gemini["reason"]))
        self.assertEqual((UUID, {"command": TOKEN_MASK}),
                         (claude["tool_use_id"], claude["tool_input"]))
        self.assertEqual("not a row", other)
        hosts_row, _claude, _other = rows                       # the host's rows: untouched
        self.assertIn(GHP, hosts_row["args"]["command"])

    def test_a_hooks_reason_joined_to_its_row(self):
        import scripts.ledger as ledger
        # One key whole, which the ledger has to mask, and one across the hook's cut.
        reason = "saw " + GHP + " and " + _across(guard_rules.DENIAL_REASON_CAP - 50)
        with tempfile.TemporaryDirectory() as d:
            policy = os.path.join(d, "run", "policy.json")
            os.makedirs(os.path.dirname(policy))
            guard_rules.record_denial(policy, {"tool_use_id": "toolu_1", "tool_name": "Read"},
                                      reason)
            sidecar = os.path.join(d, "run", guard_rules.DENIALS_FILE)
            with open(sidecar, encoding="utf-8") as fh:
                written = json.loads(fh.read())["reason"]
            self.assertLessEqual(len(written), guard_rules.DENIAL_REASON_CAP)
            self.assertIn(GHP, written)                  # the hook has no redactor
            self.assertEqual(1, written.count("ghp_"))   # and keeps nothing of the cut one
            self.assert_hidden(redact.redact(written))
            copied = ledger._with_reasons(sidecar, [{"tool_use_id": "toolu_1", "tool_name": "Read"}])
        row, = copied
        self.assert_hidden(row["reason"])
        self.assertTrue(row["reason"])

    def test_codexs_launch_error(self):
        import scripts.probes.codex_surface as codex_surface
        proc = types.SimpleNamespace(returncode=2, stderr=_across(2000))
        self.assert_hidden(codex_surface._launch_error(proc))


# The modules this change touched. A new cut-before-redact call in one of them fails
# the test below.
GUARDED = (
    "redact.py", "ledger.py", "loop_batch.py", "ingest_tools.py", "tool_capture.py",
    "guard_rules.py", "gemini_guard_hook.py", "agy_guard_hook.py",
    "runners/claude.py", "runners/gemini.py", "runners/agy.py", "runners/kimi.py",
    "phases/verify.py", "phases/review.py", "phases/coverage.py", "phases/child.py",
    "phases/synthesize.py", "probes/agy.py", "probes/kimi.py", "probes/codex_surface.py",
    "tools/exec.py", "tools/brakeman.py", "tools/egress.py",
    "synth/repair.py", "config_schema.py", "app_trace.py", "phases/readiness.py",
    "phases/setup_readiness.py",
)
REDACTORS = {"redact", "redact_tree", "redact_before_cut", "redact_diagnostic", "redact_repr",
             "redact_cut"}


def _is_redactor(node):
    return (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
            and node.func.attr in REDACTORS and isinstance(node.func.value, ast.Name)
            and node.func.value.id == "redact")


def _takes_a_slice(node):
    """Whether `node` slices something that is not a redactor's own result."""
    return any(isinstance(sub, ast.Subscript) and isinstance(sub.slice, ast.Slice)
               and not _is_redactor(sub.value) for sub in ast.walk(node))


def cut_before_redact(source):
    """The redactor calls in `source` that are handed text already cut: a slice in
    the argument itself, or a name the same function bound to one. As (line, call)."""
    found = set()
    tree = ast.parse(source)
    scopes = [tree] + [node for node in ast.walk(tree)
                       if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda))]
    for scope in scopes:
        cut = {target.id for node in ast.walk(scope)
               if isinstance(node, ast.Assign) and _takes_a_slice(node.value)
               for target in node.targets if isinstance(target, ast.Name)}
        for node in ast.walk(scope):
            if not _is_redactor(node):
                continue
            for arg in list(node.args) + [keyword.value for keyword in node.keywords]:
                names = {name.id for name in ast.walk(arg) if isinstance(name, ast.Name)}
                if _takes_a_slice(arg) or (scope is not tree and names & cut):
                    found.add((node.lineno, ast.unparse(node)))
    return sorted(found)


class TestNoNewCutBeforeTheRedactor(unittest.TestCase):
    """Read from the AST of the modules this change touched.

    What it sees is ONE shape: a call `redact.<redactor>(...)` whose argument holds a
    slice, or a name the same function assigned from one. It is a tripwire for that
    shape and not a proof. It does not see:

    - a cut that is never redacted at all, which is most of what this change fixed
      (the plain tests above hold each of those);
    - a second hop (`a = text[:9]; b = a; redact.redact(b)`), or a walrus;
    - a bounded read (`fh.read(n)`) or a format that cuts (`'%.200s'`);
    - a redactor imported bare (`from scripts.redact import redact`);
    - anything in a module with no such call, which is several of those listed.
    """

    def test_the_reader_knows_the_two_shapes_and_leaves_the_right_order_alone(self):
        wrong = ("def f(text):\n    return redact.redact(text[:200])\n",
                 "def f(text):\n    tail = text[-200:]\n    return redact.redact(tail)\n",
                 "def f(e):\n    return redact.redact_tree(str(e.get('a'))[:9])\n",
                 "x = redact.redact_diagnostic(y[4:], 9)\n")
        right = ("def f(text):\n    return redact.redact(text)[:200]\n",
                 "def f(text):\n    return redact.redact_diagnostic(text, 200, tail=True)\n",
                 "def f(lines):\n    return redact.redact(lines[-1])\n",
                 "def f(text):\n    head = text[:9]\n    return head, redact.redact(text)\n",
                 "def f(t):\n    return g(redact.redact_before_cut(str(t))[:8 * 40])\n")
        for source in wrong:
            self.assertEqual(1, len(cut_before_redact(source)), source)
        for source in right:
            self.assertEqual([], cut_before_redact(source), source)
        # And what it is known not to see, pinned so that nobody takes it for more.
        unseen = ("def f(t):\n    a = t[:9]\n    b = a\n    return redact.redact(b)\n",
                  "def f(t):\n    if (a := t[:9]):\n        return redact.redact(a)\n",
                  "def f(fh):\n    return redact.redact(fh.read(9))\n",
                  "def f(t):\n    return redact.redact('%.200s' % t)\n",
                  "from scripts.redact import redact\ndef f(t):\n    return redact(t[:9])\n",
                  "def f(t):\n    return t[:9]\n")
        for source in unseen:
            self.assertEqual([], cut_before_redact(source), source)

    def test_no_guarded_module_hands_the_redactor_text_it_has_cut(self):
        for name in GUARDED:
            with self.subTest(module=name):
                path = SCRIPTS / name
                self.assertEqual([], cut_before_redact(path.read_text(encoding="utf-8")),
                                 "redact whole, then cut: redact.redact_diagnostic")


class TestTheHostRunnersAndProbes(unittest.TestCase):
    """The same, where a host CLI's or an agent's own words are quoted in an error."""

    def assert_hidden(self, text, secret=GHP):
        self.assertTrue(text)
        self.assertFalse(_shown(secret[4:], text), text[-160:])

    def test_claudes_reply_quoted_in_its_error(self):
        import scripts.runners.claude as claude_runner
        runner = claude_runner.Runner("claude")
        reply = _across(200)
        for envelope, returncode in (({"result": reply, "is_error": True}, 0),
                                     ({"result": reply}, 2)):
            with self.subTest(returncode=returncode):
                result = runner.parse_envelope("e1", json.dumps(envelope), returncode)
                self.assertFalse(result.ok)
                self.assert_hidden(result.error)
                self.assertIn(reply[:150], result.error)        # the head is still quoted

    def test_geminis_unparsed_stdout(self):
        import scripts.runners.gemini as gemini_runner
        result = gemini_runner.parse_envelope(_across(200), returncode=2, entry_id="e1")
        self.assertFalse(result.ok)
        self.assert_hidden(result.text)

    def test_an_agent_name_no_runner_has_registered(self):
        import scripts.runners.agy as agy_runner
        import scripts.runners.gemini as gemini_runner
        import scripts.runners.kimi as kimi_runner
        entry = {"id": "e1", "enforced": True, "agent": _across(200), "prompt": "p"}
        for name, build in (("gemini", lambda: gemini_runner.Runner("gemini").command(entry)),
                            ("agy", lambda: agy_runner.Runner("agy").command(entry)),
                            ("kimi", lambda: kimi_runner.Runner("kimi").command(entry, None))):
            with self.subTest(runner=name):
                with self.assertRaises(RuntimeError) as raised:
                    build()
                self.assert_hidden(str(raised.exception))

    def test_agys_hook_listing_quoted_by_its_probe(self):
        import scripts.probes.agy as agy_probes
        said = _across(200)
        with tempfile.TemporaryDirectory() as home:
            for proc in (types.SimpleNamespace(returncode=3, stdout="", stderr=said),
                         types.SimpleNamespace(returncode=0, stderr="",
                                               stdout=json.dumps({"response": said}))):
                with self.subTest(returncode=proc.returncode):
                    found = agy_probes._check_hooks_registered(
                        home, "probe-id", runner=lambda *a, proc=proc, **k: proc)
                    self.assertIsNotNone(found)
                    self.assert_hidden(found[2])

    def test_kimis_doctor_quoted_by_its_probe(self):
        import scripts.probes.kimi as kimi_probes
        lead = len("kimi doctor rejected the generated per-run config: ")
        proc = types.SimpleNamespace(returncode=1, stdout=_across(300 - lead), stderr="")
        ok, detail = kimi_probes._kimi_home_arms_and_validates(runner=lambda *a, **k: proc)
        self.assertIs(False, ok)
        self.assertLessEqual(len(detail), 300)
        self.assert_hidden(detail)


class TestWhatWasPrintedWithNoRedaction(unittest.TestCase):
    """Outside text the driver or an adapter printed as it came."""

    def assert_hidden(self, text, secret=GHP):
        self.assertTrue(text)
        self.assertFalse(_shown(secret[4:], text), text[-200:])

    def test_the_stderr_excerpt_of_a_scanner_that_failed(self):
        from unittest import mock
        import scripts.tools.exec as tools_exec
        from tests.tools.test_base import FakePopen
        # The key lies across the start of the last 1,000 characters.
        stderr = ("noise\n" * 50 + "token " + GHP[:12] + GHP[12:] + " " + "y" * 980).encode()
        self.assertLess(stderr.index(GHP.encode()), len(stderr) - 1000)
        self.assertGreater(stderr.index(GHP.encode()) + len(GHP), len(stderr) - 1000)
        err = io.StringIO()
        fake = FakePopen(stdout=b"", stderr=stderr, returncode=2)
        with mock.patch("scripts.tools.exec.subprocess.Popen", return_value=fake), \
                contextlib.redirect_stderr(err):
            tools_exec.run_tool(["tool"], timeout=5)
        self.assertIn("tool tool exited 2", err.getvalue())
        self.assert_hidden(err.getvalue())
        self.assertIn("y" * 900, err.getvalue())

    def test_brakemans_word_for_a_warning_it_does_not_map(self):
        import scripts.tools.brakeman as brakeman
        warning = {"warning_type": "leak of " + GHP + " " + "w" * 900, "message": "m",
                   "file": "app/x.rb", "line": 1, "confidence": "High"}
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            brakeman.BrakemanAdapter().parse(json.dumps({"warnings": [warning]}).encode(), "g1")
        self.assertIn("unmapped warning_type", err.getvalue())
        self.assert_hidden(err.getvalue())
        self.assertLess(len(err.getvalue()), 400)

    def test_a_capture_that_could_not_be_run(self):
        import scripts.tool_capture as tool_capture

        def runner(*_args, **_kwargs):
            raise RuntimeError("could not start with token " + GHP)
        err = io.StringIO()
        with tempfile.TemporaryDirectory() as d, contextlib.redirect_stderr(err):
            self.assertIsNone(tool_capture._capture_run(
                "scan", "semgrep", ["docker", "run", "image"], os.path.join(d, "out.json"), runner))
        self.assertIn("scan semgrep failed: could not start with token", err.getvalue())
        self.assert_hidden(err.getvalue())

    def test_a_parsers_error_about_a_capture(self):
        from unittest import mock
        import scripts.ingest_tools as ingest_tools
        import scripts.tools.brakeman as brakeman
        err = io.StringIO()
        with tempfile.TemporaryDirectory() as d, contextlib.redirect_stderr(err), \
                mock.patch.object(brakeman.BrakemanAdapter, "parse_with_file_coverage",
                                  side_effect=ValueError("cannot read " + GHP)):
            Path(d, "brakeman.json").write_text(json.dumps({"warnings": []}))
            _findings, dispositions = ingest_tools.ingest_dir_detailed(d, "g1")
        self.assertEqual("failed", dispositions["brakeman"]["status"])
        self.assertIn("ingest error", err.getvalue())
        self.assert_hidden(err.getvalue())

    def test_a_capture_that_could_not_be_opened(self):
        from unittest import mock
        import scripts.ingest_tools as ingest_tools
        real_read = ingest_tools.safe_write.read_regular_bytes

        # #3854: the ingest reads a capture through this reader, not `open()`.
        def refusing(path, limit):
            if str(path).endswith("brakeman.json"):
                raise OSError("the device said " + GHP)
            return real_read(path, limit)
        err = io.StringIO()
        with tempfile.TemporaryDirectory() as d:
            Path(d, "brakeman.json").write_text(json.dumps({"warnings": []}))
            with contextlib.redirect_stderr(err), mock.patch.object(
                    ingest_tools.safe_write, "read_regular_bytes", refusing):
                _findings, dispositions = ingest_tools.ingest_dir_detailed(d, "g1")
        self.assertEqual("failed", dispositions["brakeman"]["status"])
        self.assertIn("ingest skip", err.getvalue())
        self.assertIn("the device said", err.getvalue())
        self.assert_hidden(err.getvalue())

    def test_dockers_stderr_in_an_egress_error(self):
        import scripts.tools.egress as egress
        said = _across(200)
        proc = types.SimpleNamespace(stdout=b"", stderr=said.encode(), returncode=1)
        with self.assertRaises(egress._Unavailable) as raised:
            egress._require(lambda *a, **k: proc, ["docker", "network", "create"], "no network")
        self.assertIn("no network (docker exited 1: ", str(raised.exception))
        self.assert_hidden(str(raised.exception))

    def test_an_entrys_failure_as_the_loop_prints_it(self):
        """Read from the AST, since the function needs a live batch: wherever
        `record_entry` prints a runner's error, a redactor stands between the two."""
        import scripts.loop_batch as loop_batch
        function, = ast.parse(inspect.getsource(loop_batch.record_entry)).body
        printed = bare = 0
        for call in ast.walk(function):
            if not (isinstance(call, ast.Call) and isinstance(call.func, ast.Name)
                    and call.func.id == "print"):
                continue
            covered = {id(node) for inner in ast.walk(call) if _is_redactor(inner)
                       for node in ast.walk(inner)}
            for node in ast.walk(call):
                if isinstance(node, ast.Attribute) and node.attr == "error":
                    printed += 1
                    bare += id(node) not in covered
        self.assertEqual((1, 0), (printed, bare))


class TestATargetsNamesAndValuesAreRedactedBeforeTheyAreCut(unittest.TestCase):
    """The same order on a target's names, a committed config's values and a check's
    detail. Each is cut for a record the report or a status carries, and the report's
    own redaction runs after the cut."""

    def assert_hidden(self, text, secret=GHP):
        self.assertTrue(text)
        self.assertFalse(_shown(secret[4:], text), text[-160:])

    def test_a_name_cut_for_a_tally_and_its_label_in_the_disclosure(self):
        import scripts.synth.repair as repair
        changes = []
        long = _across(repair.NAME_MAX - 1) + "x" * 100
        (kept, count), = repair._named_rows({long: 3}, "tools_suppressed", changes,
                                            cut_names=True)
        self.assertEqual(3, count)
        self.assertEqual((repair.NAME_MAX, "…"), (len(kept), kept[-1]))
        self.assert_hidden(kept)
        self.assertEqual(1, len(changes))
        # The label quotes the name's first forty characters, redacted whole too.
        changes = []
        dropped = _across(40) + "x" * 300
        self.assertEqual([], list(repair._named_rows({dropped: 1}, "tools", changes)))
        self.assert_hidden(json.dumps(changes))
        # A name that fits is as it was.
        self.assertEqual([("a short name", 1)],
                         list(repair._named_rows({"a short name": 1}, "tools", [])))

    def test_a_recorded_config_value(self):
        import scripts.config_schema as config_schema
        cut = config_schema._bounded(_across(config_schema.MAX_RECORDED_CHARS) + "y" * 50)
        self.assertEqual(config_schema.MAX_RECORDED_CHARS + 1, len(cut))
        self.assert_hidden(cut)
        self.assertEqual("fits as it is", config_schema._bounded("fits as it is"))
        # One that fits is not redacted here: nothing was cut, and the report redacts
        # it whole. (Redacted here as well, what the config said could not be compared.)
        self.assertEqual("holds " + GHP, config_schema._bounded("holds " + GHP))

    def test_a_trace_rows_reason(self):
        import scripts.app_trace as app_trace
        row = {"name": "docker", "path": "/usr/bin/docker", "version": None, "sha256": None,
               "size": 1, "reason": _across(200)}
        repaired = app_trace.repair([row])
        self.assertEqual(1, len(repaired))
        (kept,) = repaired
        self.assertLessEqual(len(kept["reason"]), 200)
        self.assert_hidden(kept["reason"])
        (plain,) = app_trace.repair([dict(row, reason="not on PATH")])
        self.assertEqual("not on PATH", plain["reason"])

    def test_a_readiness_warning_carried_on_a_status(self):
        import scripts.phases.readiness as readiness
        import scripts.phases.runio as runio
        with tempfile.TemporaryDirectory() as root:
            os.makedirs(runio._pano(root), exist_ok=True)
            lead = len("[docker] ")
            runio._write_json(runio._pano(root, readiness.READINESS), {"checks": [
                {"name": "docker", "level": "warn",
                 "detail": _across(readiness._WARNING_CHARS - lead) + "z" * 50},
                {"name": "plain", "level": "warn", "detail": "all of this is shown"}]})
            cut, plain = readiness.warnings(root)
        self.assertEqual(readiness._WARNING_CHARS, len(cut))
        self.assert_hidden(cut)
        self.assertEqual("[plain] all of this is shown", plain)

    def test_a_setup_limitations_detail(self):
        import scripts.phases.setup_readiness as setup_readiness
        head = len("  - a-check (")
        room = setup_readiness._LIMITATION_LINE - head - len(setup_readiness._TRUNCATED) - 1
        line = setup_readiness._limitation_line("a-check", _across(room) + "w" * 60)
        self.assertEqual(setup_readiness._LIMITATION_LINE, len(line))
        self.assert_hidden(line)
        self.assertTrue(line.endswith(setup_readiness._TRUNCATED + ")"))
        self.assertEqual("  - a-check (short)", setup_readiness._limitation_line("a-check", "short"))

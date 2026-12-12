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

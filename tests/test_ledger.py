"""The dispatch ledger's own behaviour (#1648): a non-finite cost never
reaches the file, a line that cannot be read back as money raises
`money.LedgerCorrupt` rather than being summed past, and `usage_document`
counts what `total_cost` refuses.

Split out of tests/test_orchestrate.py alongside `Ledger` itself (item 21b,
a pure move -- the class's own tests, unchanged in substance). The loop
tests that merely READ a ledger row to check what a run wrote stay in
tests/test_orchestrate.py, now through `ledger_mod.Ledger` too.
"""
import contextlib
import concurrent.futures
import hashlib
import io
import json
import os
import threading
import time
from unittest import mock

import scripts.ledger as ledger_mod
import scripts.money as money
import scripts.runners.base as base
import scripts.runners.agy as agy_runner
import scripts.runners.claude as claude_runner
import scripts.runners.codex as codex_runner
import scripts.runners.gemini as gemini_runner
import scripts.runners.outage as outage
import scripts.synth.cost as cost_mod
from tests.orchestrate_helpers import LoopCase


class TestLedgerSettlementSpan(LoopCase):
    """#3351: a durable receipt identifies the exact real row this append wrote.

    The host workers finish concurrently even though the loop normally consumes
    their results serially.  Keep the primitive honest under direct contention:
    no two callers may receive the same span, and every returned digest must name
    exactly one complete JSONL row on disk.
    """

    def _result(self, entry_id):
        return base.RunResult(entry_id=entry_id, ok=True, text="", usage={},
                              cost_usd=0.01, model="m", session_id="s-" + entry_id,
                              denials=[], error=None)

    def test_concurrent_appends_return_exact_non_overlapping_byte_spans(self):
        run_dir, _floor = self._repo()
        ledger = ledger_mod.Ledger(run_dir)
        barrier = threading.Barrier(12)

        def append(index):
            entry_id = "entry-%02d-λ" % index
            barrier.wait()
            return entry_id, ledger.record(
                {"id": entry_id}, "review", self._result(entry_id),
                "headless", "claude")

        with concurrent.futures.ThreadPoolExecutor(max_workers=12) as pool:
            receipts = list(pool.map(append, range(12)))
        with open(ledger.path, "rb") as fh:
            raw = fh.read()

        spans = []
        for entry_id, receipt in receipts:
            self.assertEqual(1, receipt["version"])
            start, end = receipt["start"], receipt["end"]
            line = raw[start:end]
            self.assertTrue(line.endswith(b"\n"))
            self.assertEqual(receipt["sha256"], hashlib.sha256(line).hexdigest())
            self.assertEqual(entry_id, json.loads(line)["entry_id"])
            spans.append((start, end))
        self.assertEqual([(a, b) for (_pa, a), (b, _nb) in zip(
            sorted(spans), sorted(spans)[1:]) if a != b], [])
        self.assertEqual((0, len(raw)), (min(a for a, _b in spans),
                                        max(b for _a, b in spans)))

    def test_settlement_matching_binds_entry_and_checkpoint_at_the_ledger_layer(self):
        run_dir, _floor = self._repo()
        ledger = ledger_mod.Ledger(run_dir)
        span = ledger.record({"id": "entry-a"}, "review", self._result("entry-a"),
                             "headless", "claude")
        self.assertTrue(ledger.matches_settlement(span, "entry-a", "review"))
        for entry_id, checkpoint in (("entry-b", "review"),
                                     ("entry-a", "verify"),
                                     ("entry-b", "verify")):
            with self.subTest(entry_id=entry_id, checkpoint=checkpoint):
                self.assertFalse(ledger.matches_settlement(span, entry_id, checkpoint))

    def test_interrupt_rows_cannot_be_used_as_settlement_rows(self):
        run_dir, _floor = self._repo()
        ledger = ledger_mod.Ledger(run_dir)
        status_span = ledger.record(
            {"id": "status-row"}, "review", self._result("status-row"),
            "headless", "claude", status=ledger_mod.CANCELLED)
        rollback_span = ledger.record(
            {"id": "rollback-row"}, "review", self._result("rollback-row"),
            "headless", "claude", rolled_back=True)
        self.assertFalse(ledger.matches_settlement(status_span, "status-row", "review"))
        self.assertFalse(ledger.matches_settlement(rollback_span, "rollback-row", "review"))

    def test_settlement_span_must_contain_exactly_one_jsonl_line(self):
        run_dir, _floor = self._repo()
        ledger = ledger_mod.Ledger(run_dir)
        span = ledger.record({"id": "entry-a"}, "review", self._result("entry-a"),
                             "headless", "claude")
        with open(ledger.path, "ab") as fh:
            fh.write(b"\n")
        with open(ledger.path, "rb") as fh:
            raw = fh.read(span["end"] + 1)
        widened = dict(span, end=span["end"] + 1,
                       sha256=hashlib.sha256(raw).hexdigest())
        self.assertFalse(ledger.matches_settlement(widened, "entry-a", "review"))


class TestLedgerMoney(LoopCase):
    """#1648: the ledger is the budget gate's only evidence, so it stores
    nothing it cannot read back as money, and refuses to sum past a line it
    cannot read at all."""

    def _ledger(self):
        d, _floor = self._repo()
        return ledger_mod.Ledger(d)

    def _result(self, cost, error=None):
        return base.RunResult(entry_id="e", ok=True, text="", usage={}, cost_usd=cost,
                              model=None, session_id=None, denials=[], error=error)

    def test_rows_persist_the_loop_failure_class_not_the_display_error(self):
        ledger = self._ledger()
        host = base.RunResult.failed(
            "host", "agy exited 1", host_error="Individual quota reached")
        own = base.RunResult.failed(
            "entry", "codex stderr: quota reached.",
            host_error="codex stderr: quota reached.")
        ok = base.RunResult(
            entry_id="ok", ok=True, text="", usage={}, cost_usd=0,
            model=None, session_id=None, denials=[], error=None)
        for result, refusal in ((host, None), (own, None), (ok, None),
                                (host, "reply refused")):
            ledger.record({"id": result.entry_id}, "verify", result,
                          "headless", "agy", refusal=refusal)
        self.assertEqual(
            [outage.HOST_FAILURE, outage.ENTRY_FAILURE, None, outage.ENTRY_FAILURE],
            [row["failure_class"] for row in ledger.lines()],
        )

    def test_claude_models_reach_usage_and_meta_cost_without_changing_aggregates(self):
        run_dir, _floor = self._repo()
        ledger = ledger_mod.Ledger(run_dir)
        runner = claude_runner.Runner("claude")
        models = {
            "helper": {"inputTokens": 3, "outputTokens": 1,
                       "cacheReadInputTokens": 2, "costUSD": 0.01},
            "main": {"inputTokens": 5, "outputTokens": 10,
                     "cacheCreationInputTokens": 4, "costUSD": 0.2},
        }
        for entry_id, failed in (("success", False), ("error", True)):
            envelope = {"result": "reply", "is_error": failed,
                        "usage": {"input_tokens": 8, "output_tokens": 11,
                                  "cache_read_input_tokens": 2,
                                  "cache_creation_input_tokens": 4},
                        "total_cost_usd": 0.21, "modelUsage": models}
            result = runner.parse_envelope(entry_id, json.dumps(envelope), int(failed))
            ledger.record({"id": entry_id}, "review", result, "headless", "claude")
        # A pre-change single-model row must remain readable and count toward
        # the existing aggregate without attributing its lumped usage by model.
        ledger.record({"id": "legacy"}, "verify",
                      base.RunResult(entry_id="legacy", ok=True, text="",
                                     usage={"input_tokens": 7}, cost_usd=0.03,
                                     model="old", session_id=None, denials=[], error=None),
                      "headless", "claude")
        rows = ledger.lines()
        self.assertEqual([models, models], [row["models"] for row in rows[:2]])
        self.assertNotIn("models", rows[2])
        self.assertEqual([True, False, True], [row["ok"] for row in rows])
        doc = ledger.usage_document()
        self.assertEqual(57, doc["total"])
        self.assertEqual({"review": 50, "verify": 7, "scout": 0,
                          "unattributed": 0}, doc["by_phase"])
        self.assertEqual({"input_tokens": 23, "output_tokens": 22,
                          "cache_read_input_tokens": 4,
                          "cache_creation_input_tokens": 8}, doc["by_field"])
        self.assertEqual({
            "helper": {"input_tokens": 6, "output_tokens": 2,
                       "cache_read_input_tokens": 4, "cost_usd": 0.02},
            "main": {"input_tokens": 10, "output_tokens": 20,
                     "cache_creation_input_tokens": 8, "cost_usd": 0.4},
        }, doc["by_model"])
        self.assertEqual(money._money("0.45"), ledger.total_cost())
        with open(os.path.join(run_dir, "usage.json"), "w", encoding="utf-8") as fh:
            json.dump(doc, fh)
        meta = cost_mod.cost_section(cost_mod.CostInputs(
            run_usage=cost_mod.load_run_usage(run_dir)), 0, 0)
        self.assertEqual(doc, meta["tokens"])

    def test_a_non_finite_cost_never_enters_the_ledger(self):
        ledger = self._ledger()
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            ledger.record({"id": "e"}, "review", self._result(float("inf")),
                          "headless", "claude")
        row = ledger.lines()[0]
        self.assertIsNone(row["cost_usd"])
        self.assertIn("cost_usd non-finite (inf) dropped", row["error"])
        with open(ledger.path, encoding="utf-8") as fh:
            self.assertNotIn("Infinity", fh.read())
        self.assertIn("cost_usd non-finite", err.getvalue())
        self.assertEqual(money.ZERO, ledger.total_cost())

    def test_a_dropped_cost_keeps_the_launch_error_it_was_written_with(self):
        ledger = self._ledger()
        with contextlib.redirect_stderr(io.StringIO()):
            ledger.record({"id": "e"}, "review", self._result(float("nan"), "is_error"),
                          "headless", "claude")
        row = ledger.lines()[0]
        self.assertIn("is_error", row["error"])
        self.assertIn("cost_usd non-finite (nan) dropped", row["error"])

    def test_error_and_refusal_are_redacted_before_the_row_is_written(self):
        key = "sk-ant-" + "A" * 32
        password = "ledger-fixture-password"
        error = "Incorrect API key provided: %s; postgres://worker:%s@db.invalid" % (key, password)
        for refusal in (None, error):
            with self.subTest(refusal=refusal is not None):
                ledger = self._ledger()
                result = self._result(0.25, error if refusal is None else "original failure")
                ledger.record({"id": "e"}, "review", result, "headless", "claude",
                              refusal=refusal)
                with open(ledger.path, encoding="utf-8") as fh:
                    written = fh.read()
                self.assertNotIn(key, written)
                self.assertNotIn(password, written)
                row = ledger.lines()[0]
                self.assertEqual("Incorrect API key provided: [REDACTED_KEY]; "
                                 "postgres://worker:[REDACTED]@db.invalid", row["error"])
                self.assertEqual(0.25, row["cost_usd"])
                self.assertEqual(error if refusal is None else "original failure", result.error)

    def test_absent_error_remains_null(self):
        ledger = self._ledger()
        ledger.record({"id": "e"}, "review", self._result(0.25), "headless", "claude")
        self.assertIsNone(ledger.lines()[0]["error"])

    def test_a_good_cost_is_ledgered_and_summed_unchanged(self):
        ledger = self._ledger()
        for _ in range(3):
            ledger.record({"id": "e"}, "review", self._result(0.15), "headless", "claude")
        self.assertEqual([0.15] * 3, [row["cost_usd"] for row in ledger.lines()])
        self.assertEqual(money._money("0.45"), ledger.total_cost())

    def test_total_cost_refuses_a_ledger_line_it_cannot_read(self):
        ledger = self._ledger()
        with open(ledger.path, "w", encoding="utf-8") as fh:
            fh.write(json.dumps({"cost_usd": 0.1, "phase": "review", "usage": {}}) + "\n")
            fh.write('{"cost_usd": NaN, "phase": "review", "usage": {}}\n')
        with self.assertRaises(money.LedgerCorrupt) as caught:
            ledger.total_cost()
        self.assertEqual(2, caught.exception.line_no)

    def test_a_ledger_that_is_there_but_unreadable_is_a_fault_not_a_zero(self):
        # Fix round 1, M2: `except OSError: return []` answered "nothing spent"
        # for a ledger that EXISTS and cannot be read -- the one answer that is
        # certainly wrong, and the gate went on launching. A directory in its
        # place is the portable way to make the read fail (a chmod 000 file is
        # vacuous for root); a permission change mid-run is the real case.
        ledger = self._ledger()
        os.makedirs(ledger.path)
        with self.assertRaises(money.LedgerCorrupt) as caught:
            ledger.total_cost()
        self.assertIn("ledger unreadable", str(caught.exception))
        self.assertNotIn("line 0", str(caught.exception))   # file-level, not a line
        self.assertEqual([], ledger.lines())                # other readers: still tolerant
        self.assertEqual(1, ledger.usage_document()["corrupt_rows"])

    def test_an_absent_ledger_is_still_nothing_spent(self):
        # The other half of the M2 split: a run that has launched nothing has a
        # ledger that is not there, and that is not a fault.
        ledger = self._ledger()
        self.assertFalse(os.path.exists(ledger.path))
        self.assertEqual(money.ZERO, ledger.total_cost())
        self.assertEqual([], ledger.lines())
        self.assertEqual(0, ledger.usage_document()["corrupt_rows"])

    def test_lines_still_tolerates_a_bad_line_for_every_other_reader(self):
        ledger = self._ledger()
        with open(ledger.path, "w", encoding="utf-8") as fh:
            fh.write("not json\n")
            fh.write(json.dumps({"entry_id": "e", "cost_usd": 0.1}) + "\n")
        self.assertEqual(["e"], [row["entry_id"] for row in ledger.lines()])

    def test_usage_document_counts_the_corrupt_rows_it_tolerated(self):
        # The tokens were really spent (M2), so a row whose MONEY is unreadable
        # still contributes its usage -- and the document says how many such
        # rows it read, rather than quietly under-reporting the run.
        ledger = self._ledger()
        with open(ledger.path, "w", encoding="utf-8") as fh:
            fh.write('{"cost_usd": NaN, "phase": "review", "usage": {"input_tokens": 9}}\n')
            fh.write(json.dumps({"phase": "review", "cost_usd": "NaN",
                                 "usage": {"input_tokens": 5}}) + "\n")
            fh.write(json.dumps({"phase": "verify", "cost_usd": 0.1,
                                 "usage": {"input_tokens": 3}}) + "\n")
        doc = ledger.usage_document()
        self.assertEqual(2, doc["corrupt_rows"])     # the unparseable line and the string NaN
        self.assertEqual(8, doc["total"])            # the readable rows' tokens, both of them
        self.assertEqual(5, doc["by_phase"]["review"])
        with self.assertRaises(money.LedgerCorrupt):
            ledger.total_cost()

    def test_a_clean_run_reports_no_corrupt_rows(self):
        ledger = self._ledger()
        ledger.record({"id": "e"}, "review", self._result(0.1), "headless", "claude")
        self.assertEqual(0, ledger.usage_document()["corrupt_rows"])


class TestUnmeasuredUsage(LoopCase):
    """#3764: a launch whose usage could not be measured is not a launch that used
    nothing. Its row holds `usage: {}`; summed as zero, it made the total too low and
    nothing in the document said so."""

    def _ledger(self):
        d, _floor = self._repo()
        return ledger_mod.Ledger(d)

    def _record(self, ledger, entry_id, checkpoint, host, usage, ok=True):
        ledger.record({"id": entry_id}, checkpoint,
                      base.RunResult(entry_id=entry_id, ok=ok, text="", usage=usage,
                                     cost_usd=None, model=None, session_id=None, denials=[],
                                     error=None if ok else "timed out"),
                      "headless", host)

    def test_an_unmeasured_row_is_counted_and_the_total_is_a_floor(self):
        ledger = self._ledger()
        self._record(ledger, "review-a", "review", "kimi",
                     {"input_tokens": 10, "output_tokens": 7})
        self._record(ledger, "review-b", "review", "kimi", {})
        self._record(ledger, "verify-a", "verify", "kimi", {})
        self._record(ledger, "verify-b", "verify", "codex", {}, ok=False)
        doc = ledger.usage_document()
        self.assertEqual((17, True), (doc["total"], doc["total_is_lower_bound"]))
        self.assertEqual(3, doc["unmeasured_rows"])
        self.assertEqual({"kimi": 2, "codex": 1}, doc["unmeasured_by_host"])
        self.assertEqual({"review": 1, "verify": 2}, doc["unmeasured_by_phase"])
        # Review has a measured row, so its figure is a floor. Verify has none: null,
        # not zero. A phase with no rows at all spent nothing.
        self.assertEqual({"scout": 0, "review": 17, "verify": None, "unattributed": 0},
                         doc["by_phase"])
        self.assertEqual({"input_tokens": 10, "output_tokens": 7,
                          "cache_creation_input_tokens": 0, "cache_read_input_tokens": 0},
                         doc["by_field"])

    def test_nothing_measured_is_null_and_not_zero(self):
        ledger = self._ledger()
        self._record(ledger, "review-a", "review", "kimi", {})
        doc = ledger.usage_document()
        self.assertEqual((None, False, 1), (doc["total"], doc["total_is_lower_bound"],
                                            doc["unmeasured_rows"]))
        self.assertEqual({"scout": 0, "review": None, "verify": 0, "unattributed": 0},
                         doc["by_phase"])
        self.assertEqual(dict.fromkeys(doc["by_field"]), doc["by_field"])
        self.assertEqual(4, len(doc["by_field"]))

    def test_a_measured_zero_is_zero(self):
        ledger = self._ledger()
        self._record(ledger, "review-a", "review", "kimi", {"input_tokens": 0})
        doc = ledger.usage_document()
        self.assertEqual((0, False, 0, {}, {}),
                         (doc["total"], doc["total_is_lower_bound"], doc["unmeasured_rows"],
                          doc["unmeasured_by_host"], doc["unmeasured_by_phase"]))
        self.assertEqual({"scout": 0, "review": 0, "verify": 0, "unattributed": 0},
                         doc["by_phase"])
        self.assertEqual({0}, set(doc["by_field"].values()))

    def test_a_run_that_launched_nothing_spent_nothing(self):
        doc = self._ledger().usage_document()
        self.assertEqual((0, False, 0), (doc["total"], doc["total_is_lower_bound"],
                                         doc["unmeasured_rows"]))
        self.assertEqual({0}, set(doc["by_phase"].values()) | set(doc["by_field"].values()))

    def test_the_rows_an_interrupt_writes_are_not_launches(self):
        """A marker row sits beside the real row of an entry that completed, or stands
        for one that was cut. Neither is a launch that went unmeasured."""
        ledger = self._ledger()
        self._record(ledger, "e1", "review", "kimi", {"input_tokens": 5})
        ledger.rollback_rows([{"id": "e1"}, {"id": "e2"}], {"e1"}, "review", "headless", "kimi")
        doc = ledger.usage_document()
        self.assertEqual((5, False, 0, {}),
                         (doc["total"], doc["total_is_lower_bound"], doc["unmeasured_rows"],
                          doc["unmeasured_by_host"]))

    def test_an_entry_refused_before_launch_spent_nothing(self):
        """#3706 seat review at eccba175, item 1. The loop records every result, and a
        refusal before launch ("enforcement shell not registered") has no usage. It was
        counted as a launch that went unmeasured, so a run in which every token was
        counted published a lower bound, or null."""
        ledger = self._ledger()
        ledger.record({"id": "review-a"}, "review",
                      base.RunResult.refused("review-a", "enforcement shell not registered"),
                      "headless", "kimi")
        self.assertIs(False, ledger.lines()[0]["launched"])
        doc = ledger.usage_document()
        self.assertEqual((0, False, 0, {}, {}),
                         (doc["total"], doc["total_is_lower_bound"], doc["unmeasured_rows"],
                          doc["unmeasured_by_host"], doc["unmeasured_by_phase"]))
        self.assertEqual({"scout": 0, "review": 0, "verify": 0, "unattributed": 0},
                         doc["by_phase"])
        self._record(ledger, "review-b", "review", "kimi", {"input_tokens": 9})
        doc = ledger.usage_document()
        self.assertEqual((9, False, 0), (doc["total"], doc["total_is_lower_bound"],
                                         doc["unmeasured_rows"]))
        # A failure that does not say it never launched may have spent tokens.
        ledger.record({"id": "review-c"}, "review",
                      base.RunResult.failed("review-c", "kimi -p timed out after 5s"),
                      "headless", "kimi")
        doc = ledger.usage_document()
        self.assertEqual((9, True, 1, {"kimi": 1}),
                         (doc["total"], doc["total_is_lower_bound"], doc["unmeasured_rows"],
                          doc["unmeasured_by_host"]))
        # Written only when set: no other row carries the key.
        self.assertEqual([False, None, None],
                         [row.get("launched", None) for row in ledger.lines()])
        self.assertEqual([True, False, False], ["launched" in row for row in ledger.lines()])

    def test_only_an_explicit_false_marks_a_row_as_never_launched(self):
        ledger = self._ledger()
        with open(ledger.path, "w", encoding="utf-8") as fh:
            for launched in (False, True, None, 0, "false"):
                fh.write(json.dumps({"phase": "review", "host": "kimi", "usage": {},
                                     "launched": launched}) + "\n")
        self.assertEqual(4, ledger.usage_document()["unmeasured_rows"])

    #: A Claude envelope's `usage`, and the usage its ledger row must hold. Five gates at
    #: 908f005e, item 2: the writer filled all four counters from any non-empty usage,
    #: so the first four of these were written as four zeros and read back as an exact 0.
    CLAUDE_USAGE = (
        ("every counter null", {"input_tokens": None, "output_tokens": None,
                                "cache_read_input_tokens": None,
                                "cache_creation_input_tokens": None}, {}),
        ("no counter at all", {"service_tier": "standard",
                               "server_tool_use": {"web_search_requests": 3}}, {}),
        ("nothing that is an integer", {"input_tokens": "12", "output_tokens": True,
                                        "cache_read_input_tokens": [4],
                                        "cache_creation_input_tokens": 1.5}, {}),
        ("no usage object", None, {}),
        ("one counter, the others null", {"input_tokens": 5, "output_tokens": None,
                                          "cache_read_input_tokens": None},
         {"input_tokens": 5}),
        ("a measured zero", {"input_tokens": 0, "output_tokens": 0},
         {"input_tokens": 0, "output_tokens": 0}),
        ("all four", {"input_tokens": 8, "output_tokens": 11, "cache_read_input_tokens": 2,
                      "cache_creation_input_tokens": 4, "service_tier": "standard"},
         {"input_tokens": 8, "output_tokens": 11, "cache_read_input_tokens": 2,
          "cache_creation_input_tokens": 4}))

    def _claude_result(self, entry_id, usage):
        envelope = {"result": "reply", "is_error": False, "total_cost_usd": 0.01}
        if usage is not None:
            envelope["usage"] = usage
        return claude_runner.Runner("claude").parse_envelope(entry_id, json.dumps(envelope), 0)

    def test_the_writer_records_what_the_host_measured_and_nothing_else(self):
        ledger = self._ledger()
        for n, (_what, usage, _row) in enumerate(self.CLAUDE_USAGE):
            result = self._claude_result("review-%d" % n, usage)
            self.assertTrue(result.ok, result.error)
            ledger.record({"id": "review-%d" % n}, "review", result, "headless", "claude")
        self.assertEqual([row for _what, _usage, row in self.CLAUDE_USAGE],
                         [row["usage"] for row in ledger.lines()])
        doc = ledger.usage_document()
        self.assertEqual((5 + 0 + 25, True, 4, {"claude": 4}, {"review": 4}),
                         (doc["total"], doc["total_is_lower_bound"], doc["unmeasured_rows"],
                          doc["unmeasured_by_host"], doc["unmeasured_by_phase"]))
        self.assertEqual({"input_tokens": 13, "output_tokens": 11, "cache_read_input_tokens": 2,
                          "cache_creation_input_tokens": 4}, doc["by_field"])

    def test_launches_nobody_measured_are_not_an_exact_zero(self):
        """The gate's case: every launch of a run with a usage of nulls. `total: 0`,
        not a lower bound, nothing unmeasured, is what it published."""
        ledger = self._ledger()
        for n in range(24):
            what, usage, _row = self.CLAUDE_USAGE[n % 4]
            ledger.record({"id": "review-%d" % n}, "review",
                          self._claude_result("review-%d" % n, usage), "headless", "claude")
        doc = ledger.usage_document()
        self.assertEqual((None, False, 24, {"claude": 24}),
                         (doc["total"], doc["total_is_lower_bound"], doc["unmeasured_rows"],
                          doc["unmeasured_by_host"]))
        self.assertIsNone(doc["by_phase"]["review"])
        self.assertEqual({None}, set(doc["by_field"].values()))

    def test_a_result_whose_usage_is_not_an_object_is_unmeasured(self):
        ledger = self._ledger()
        for n, usage in enumerate((None, [], "many", 7, {})):
            self._record(ledger, "review-%d" % n, "review", "kimi", usage)
        self.assertEqual([{}] * 5, [row["usage"] for row in ledger.lines()])
        self.assertEqual(5, ledger.usage_document()["unmeasured_rows"])

    def test_the_other_families_hand_the_writer_no_made_up_zero(self):
        """agy and Gemini read their counters with a null-is-zero conversion, so an
        envelope that reported none reached the writer as zeros, where nothing could
        tell it from a measurement. Each now hands over no usage for it."""
        def gemini(doc):
            return gemini_runner.parse_envelope(json.dumps(dict(doc, response="reply")), 0,
                                                entry_id="e")

        def agy(doc):
            return agy_runner.parse_envelope(json.dumps(dict(
                doc, status="SUCCESS", response="reply", conversation_id="c")), 0, entry_id="e")
        unmeasured = ({"usage": {"input_tokens": None, "output_tokens": None}},
                      {"usage": {}},
                      {"usage": {"note": "n/a"}},
                      {"usage": {"input_tokens": "n/a", "output_tokens": [1]}},
                      {"usage": {"input_tokens": False, "output_tokens": True}},
                      {"stats": {"models": {"m": {"tokens": {"input": True, "total": "?"}}}}},
                      {"stats": {"models": {"m": {"tokens": {"input": None, "total": None}}}}},
                      {"stats": {"models": {"m": {"tokens": {}}}}},
                      {"stats": {"models": {"m": {"api": {"totalRequests": 1}}}}},
                      {})
        measured = (({"usage": {"input_tokens": 0, "output_tokens": 0}}, 0),
                    ({"usage": {"input_tokens": 7, "output_tokens": None}}, 7),
                    ({"stats": {"models": {"m": {"tokens": {"input": 3, "candidates": 4,
                                                           "cached": None}}}}}, 7),
                    ({"usage": {"input_tokens": None},
                      "stats": {"models": {"m": {"tokens": {"input": 3, "candidates": 4}}}}}, 7),
                    # One counter that is a number is enough, wherever it stands: after a
                    # field that is not one, and in a model listed before one with none.
                    ({"usage": {"input_tokens": "n/a", "output_tokens": 7}}, 7),
                    ({"stats": {"models": {"a": {"tokens": {"input": 3, "candidates": 4}},
                                           "b": {"tokens": {"input": None}},
                                           "c": {"api": {}}}}}, 7))
        for host, parse in (("gemini", gemini), ("agy", agy)):
            with self.subTest(host=host):
                ledger = self._ledger()
                for n, doc in enumerate(unmeasured):
                    result = parse(doc)
                    self.assertEqual((True, {}), (result.ok, result.usage), doc)
                    ledger.record({"id": "review-%d" % n}, "review", result, "headless", host)
                doc = ledger.usage_document()
                self.assertEqual((None, len(unmeasured), {host: len(unmeasured)}),
                                 (doc["total"], doc["unmeasured_rows"],
                                  doc["unmeasured_by_host"]))
                for n, (envelope, tokens) in enumerate(measured):
                    result = parse(envelope)
                    ledger.record({"id": "verify-%d" % n}, "verify", result, "headless", host)
                    self.assertEqual(tokens, sum(ledger.lines()[-1]["usage"].values()), envelope)
                doc = ledger.usage_document()
                self.assertEqual((35, True, len(unmeasured)),
                                 (doc["total"], doc["total_is_lower_bound"],
                                  doc["unmeasured_rows"]))

    #: Seat review at 89cf0c5d: ONE rule for "measured", in every family. A launch is
    #: measured when at least one of the four counters the ledger sums was reported as a
    #: number. These are the fields that feed those four, per family, spelled here so a
    #: name cannot leave a family's tuple unseen; and beside them, fields a host reports
    #: that feed none of the four.
    FEEDS_THE_LEDGER = {
        "agy": (("input_tokens", "output_tokens", "cache_read_input_tokens", "cache_read_tokens",
                 "cache_creation_input_tokens", "cache_write_tokens"),
                ("input", "candidates", "cached")),
        "gemini": (("input_tokens", "output_tokens", "cache_read_input_tokens",
                    "cache_read_tokens", "cache_creation_input_tokens", "cache_write_tokens"),
                   ("input", "prompt", "candidates", "cached", "thoughts")),
    }
    FEEDS_NOTHING = {
        "agy": (("total_tokens", "thinking_tokens", "reasoning_tokens", "note"),
                ("total", "thoughts", "prompt", "tool")),
        "gemini": (("total_tokens", "thinking_tokens", "reasoning_tokens", "note"),
                   ("total", "tool")),
    }

    def _family_result(self, host, doc):
        if host == "gemini":
            return gemini_runner.parse_envelope(json.dumps(dict(doc, response="reply")), 0,
                                                entry_id="e")
        return agy_runner.parse_envelope(json.dumps(dict(
            doc, status="SUCCESS", response="reply", conversation_id="c")), 0, entry_id="e")

    def _recorded(self, host, result):
        """(the row's usage, the document) after this one result is recorded alone."""
        ledger = self._ledger()
        ledger.record({"id": "review-a"}, "review", result, "headless", host)
        return ledger.lines()[0]["usage"], ledger.usage_document()

    def test_each_field_that_feeds_the_ledger_makes_a_launch_measured(self):
        for host, module in (("agy", agy_runner), ("gemini", gemini_runner)):
            usage_names, model_names = self.FEEDS_THE_LEDGER[host]
            self.assertEqual((usage_names, model_names),
                             (module._USAGE_COUNTERS, module._MODEL_COUNTERS))
            # A number is what the family's own reader takes for one: `"12"` is twelve.
            for count, read_as in ((7, 7), (0, 0), ("12", 12), (7.0, 7)):
                shapes = ([({"usage": {name: count}}, name) for name in usage_names]
                          + [({"stats": {"models": {"m": {"tokens": {name: count}}}}}, name)
                             for name in model_names])
                for doc, name in shapes:
                    with self.subTest(host=host, name=name, count=count):
                        result = self._family_result(host, doc)
                        row, document = self._recorded(host, result)
                        self.assertEqual((True, read_as, 4), (result.ok, sum(row.values()), len(row)))
                        self.assertEqual((read_as, False, 0),
                                         (document["total"], document["total_is_lower_bound"],
                                          document["unmeasured_rows"]))

    def test_a_field_that_feeds_nothing_the_ledger_sums_measures_nothing(self):
        """`{"total_tokens": 500}`, or a thinking count alone, was written as four zeros."""
        for host in ("agy", "gemini"):
            usage_names, model_names = self.FEEDS_NOTHING[host]
            shapes = ([{"usage": {name: 500}} for name in usage_names]
                      + [{"usage": dict.fromkeys(usage_names, 500)}]
                      + [{"stats": {"models": {"m": {"tokens": {name: 500}}}}}
                         for name in model_names]
                      + [{"stats": {"models": {"m": {"tokens": dict.fromkeys(model_names, 500)}}}}])
            for doc in shapes:
                with self.subTest(host=host, doc=doc):
                    result = self._family_result(host, doc)
                    row, document = self._recorded(host, result)
                    self.assertEqual((True, {}, {}), (result.ok, result.usage, row))
                    self.assertEqual((None, 1, {host: 1}),
                                     (document["total"], document["unmeasured_rows"],
                                      document["unmeasured_by_host"]))

    def _codex_result(self, *usages):
        events = [{"type": "item.completed",
                   "item": {"type": "agent_message", "text": '{"domains": []}'}}]
        events += [{"type": "turn.completed", "usage": usage} for usage in usages]
        return codex_runner.Runner.parse_envelope(
            "e", "\n".join(json.dumps(event) for event in events), 0)

    def test_codex_measures_a_turn_by_its_own_three_counters(self):
        """A `turn.completed` usage holding only other fields was written as four zeros,
        because each counter Codex reads defaults to 0 when it is absent."""
        self.assertEqual(("input_tokens", "cached_input_tokens", "output_tokens"),
                         codex_runner._USAGE_COUNTERS)
        for usage in ({"reasoning_tokens": 40}, {"total_tokens": 500},
                      {"reasoning_tokens": 40, "total_tokens": 500}, {}, None):
            with self.subTest(usage=usage):
                result = self._codex_result(usage)
                row, document = self._recorded("codex", result)
                self.assertEqual((True, {}, {}), (result.ok, result.usage, row), result.error)
                self.assertEqual((None, 1, {"codex": 1}),
                                 (document["total"], document["unmeasured_rows"],
                                  document["unmeasured_by_host"]))
        for usage, tokens in (({"input_tokens": 7}, 7), ({"output_tokens": 7}, 7),
                              ({"input_tokens": 0}, 0), ({"output_tokens": 0}, 0),
                              ({"cached_input_tokens": 0}, 0),
                              ({"input_tokens": 9, "cached_input_tokens": 2}, 9),
                              ({"output_tokens": 3, "total_tokens": 500}, 3)):
            with self.subTest(usage=usage):
                result = self._codex_result(usage)
                row, document = self._recorded("codex", result)
                self.assertEqual((True, tokens, 4), (result.ok, sum(row.values()), len(row)))
                self.assertEqual((tokens, 0), (document["total"], document["unmeasured_rows"]))
        # A turn that measured nothing adds nothing to one that did, either way round.
        for usages in (({"total_tokens": 500}, {"output_tokens": 5}),
                       ({"output_tokens": 5}, {"total_tokens": 500})):
            self.assertEqual(5, sum(self._codex_result(*usages).usage.values()))
        # A counter that is present and is not a count is still a broken envelope.
        for usage in ({"cached_input_tokens": 7}, {"input_tokens": None}, {"output_tokens": "5"}):
            self.assertEqual((False, {}), (self._codex_result(usage).ok,
                                           self._codex_result(usage).usage), usage)

    def test_a_launch_with_no_host_is_counted_under_unknown(self):
        """Five gates at 908f005e, item 3. The bucket is the word `unknown`, and a host
        that is absent, null, empty or not a string all land in it, beside a real one."""
        ledger = self._ledger()
        hosts = ("kimi", None, "", 7, ["kimi"], {"host": "kimi"}, True)
        with open(ledger.path, "w", encoding="utf-8") as fh:
            fh.write(json.dumps({"phase": "review", "usage": {}}) + "\n")      # absent
            for host in hosts:
                fh.write(json.dumps({"phase": "review", "host": host, "usage": {}}) + "\n")
        doc = ledger.usage_document()
        self.assertEqual({"kimi": 1, "unknown": len(hosts)}, doc["unmeasured_by_host"])
        self.assertEqual("unknown", ledger_mod.UNKNOWN_HOST)
        self.assertEqual(len(hosts) + 1, doc["unmeasured_rows"])

    def test_rows_no_writer_of_ours_made(self):
        """A row with no host is counted under `unknown`. One whose usage is not an
        object, or holds none of the four fields, is unmeasured, not a crash."""
        ledger = self._ledger()
        with open(ledger.path, "w", encoding="utf-8") as fh:
            for row in ({"phase": "review", "usage": {}},
                        {"phase": "review", "host": 7, "usage": "many"},
                        {"phase": "review", "host": "agy", "usage": {"other": 3}},
                        {"phase": "review", "host": "agy",
                         "usage": {"input_tokens": None, "output_tokens": None}},
                        {"host": "agy"},
                        {"phase": "review", "host": "agy", "usage": {"output_tokens": 2}}):
                fh.write(json.dumps(row) + "\n")
        doc = ledger.usage_document()
        self.assertEqual((2, True, 5), (doc["total"], doc["total_is_lower_bound"],
                                        doc["unmeasured_rows"]))
        self.assertEqual({ledger_mod.UNKNOWN_HOST: 2, "agy": 3}, doc["unmeasured_by_host"])
        self.assertEqual({"review": 4, "unattributed": 1}, doc["unmeasured_by_phase"])
        self.assertEqual({"scout": 0, "review": 2, "verify": 0, "unattributed": None},
                         doc["by_phase"])

    def test_the_document_says_what_its_figures_leave_out(self):
        doc = self._ledger().usage_document()
        self.assertTrue(doc["definition"].endswith(
            "; a launch whose usage was not measured is in unmeasured_rows and in no "
            "figure, and a figure with nothing measured behind it is null"), doc["definition"])


class TestFourUsageGapsNoTestWouldNotice(LoopCase):
    """#3770: four places in the usage accounting where the code was right and a mutant
    passed every test. None touches a finding, the gate or certification; what they
    protect is the published `meta.cost.tokens`."""

    # The helpers of the class above, borrowed and not inherited: its tests run once.
    _ledger = TestUnmeasuredUsage._ledger
    _record = TestUnmeasuredUsage._record
    _family_result = TestUnmeasuredUsage._family_result
    _recorded = TestUnmeasuredUsage._recorded

    # --- 1. a measured launch beside an unmeasured one, in EVERY phase -----------------------

    PHASES = {"scout": "scout", "review": "review", "verify": "verify", "scan": "unattributed"}

    def test_a_phase_with_one_measured_launch_keeps_its_figure_whichever_phase_it_is(self):
        """`measured_phases` records the phase a measured row is in. The pair was tested
        in review alone, so recording "review" whatever the phase passed: scout, verify
        and the unattributed phase would each have published null beside a real figure."""
        self.assertEqual(self.PHASES, ledger_mod.PHASE_OF_CHECKPOINT)
        for checkpoint, phase in self.PHASES.items():
            with self.subTest(phase=phase):
                ledger = self._ledger()
                self._record(ledger, checkpoint + "-a", checkpoint, "kimi",
                             {"input_tokens": 10, "output_tokens": 7})
                self._record(ledger, checkpoint + "-b", checkpoint, "kimi", {})
                doc = ledger.usage_document()
                expected = dict.fromkeys(("scout", "review", "verify", "unattributed"), 0)
                expected[phase] = 17                # a floor, and never null
                self.assertEqual(expected, doc["by_phase"])
                self.assertEqual((17, True, {phase: 1}),
                                 (doc["total"], doc["total_is_lower_bound"],
                                  doc["unmeasured_by_phase"]))

    def test_a_measured_phase_does_not_stand_in_for_an_unmeasured_one(self):
        """The other side of the same set: a phase is null when ITS rows measured nothing,
        whatever another phase measured."""
        for measured_in, unmeasured_in in (("scout", "review"), ("review", "scout"),
                                           ("verify", "scan"), ("scan", "verify")):
            with self.subTest(measured=measured_in, unmeasured=unmeasured_in):
                ledger = self._ledger()
                self._record(ledger, "a", measured_in, "kimi", {"output_tokens": 5})
                self._record(ledger, "b", unmeasured_in, "kimi", {})
                by_phase = ledger.usage_document()["by_phase"]
                self.assertEqual(5, by_phase[self.PHASES[measured_in]])
                self.assertIsNone(by_phase[self.PHASES[unmeasured_in]])

    # --- 2. an explicit usage is not overwritten by the model statistics ---------------------

    def _row_usage(self, host, doc):
        row, _document = self._recorded(host, self._family_result(host, doc))
        return row

    def test_an_explicit_usage_wins_over_the_model_statistics_in_both_orders(self):
        """An envelope can carry both: its own `usage`, and per-model figures under
        `stats.models`. The explicit one is the launch's usage. `if not usage and counted`
        is what keeps the statistics from replacing it; loosened to `if counted`, they did,
        and nothing tested the two together."""
        for host in ("agy", "gemini"):
            for explicit, statistics in ((1, 120), (120, 1)):
                with self.subTest(host=host, explicit=explicit):
                    for doc in (
                            {"usage": {"input_tokens": explicit},
                             "stats": {"models": {"m": {"tokens": {"input": statistics}}}}},
                            # ...whichever comes first in the document.
                            {"stats": {"models": {"m": {"tokens": {"input": statistics}}}},
                             "usage": {"input_tokens": explicit}}):
                        row = self._row_usage(host, doc)
                        self.assertEqual(explicit, row["input_tokens"])
                        self.assertEqual(explicit, sum(row.values()))

    def test_an_explicit_zero_is_a_measurement_the_statistics_do_not_replace(self):
        """Zero tokens reported is a usage of zero, not an absent one: `usage` then holds
        four zeros and is still the launch's own."""
        for host in ("agy", "gemini"):
            with self.subTest(host=host):
                doc = {"usage": {"input_tokens": 0, "output_tokens": 0},
                       "stats": {"models": {"m": {"tokens": {"input": 120, "candidates": 5,
                                                             "cached": 3}}}}}
                row, document = self._recorded(host, self._family_result(host, doc))
                self.assertEqual({"input_tokens": 0, "output_tokens": 0,
                                  "cache_creation_input_tokens": 0,
                                  "cache_read_input_tokens": 0}, row)
                self.assertEqual((0, False, 0), (document["total"],
                                                 document["total_is_lower_bound"],
                                                 document["unmeasured_rows"]))
                # With no explicit usage the same statistics ARE the measurement.
                alone = self._row_usage(host, {"stats": doc["stats"]})
                self.assertEqual(128, sum(alone.values()))

    # --- 3. a count that is not finite is not a count ----------------------------------------

    def test_an_infinite_count_is_no_count_alone_and_does_not_hide_one_after_it(self):
        """`int(float("inf"))` raises OverflowError, not ValueError. `_reports_a_count`
        catches it and looks at the next field; without that catch the reader raised on an
        envelope that says `Infinity`, which JSON from a host may."""
        for host, module in (("agy", agy_runner), ("gemini", gemini_runner)):
            for infinite in (float("inf"), float("-inf")):
                with self.subTest(host=host, infinite=infinite):
                    names = module._USAGE_COUNTERS
                    self.assertFalse(module._reports_a_count({names[0]: infinite}, names))
                    self.assertFalse(module._reports_a_count(
                        dict.fromkeys(names, infinite), names))
                    # Before a measured counter: the loop goes on and finds it.
                    self.assertTrue(module._reports_a_count(
                        {names[0]: infinite, names[1]: 5}, names))
                    self.assertFalse(module._reports_a_count({names[0]: float("nan")}, names))

    def test_an_envelope_that_says_infinity_is_unmeasured_or_counts_what_is_beside_it(self):
        for host in ("agy", "gemini"):
            with self.subTest(host=host):
                for doc in ({"usage": {"input_tokens": float("inf")}},
                            {"stats": {"models": {"m": {"tokens": {"input": float("inf")}}}}}):
                    self.assertIn("Infinity", json.dumps(doc))      # what the host would print
                    result = self._family_result(host, doc)
                    row, document = self._recorded(host, result)
                    self.assertEqual((True, {}), (result.ok, row), doc)
                    self.assertEqual((None, 1), (document["total"], document["unmeasured_rows"]))
                for doc in ({"usage": {"input_tokens": float("inf"), "output_tokens": 5}},
                            {"stats": {"models": {"m": {"tokens": {"input": float("inf"),
                                                                   "candidates": 5}}}}}):
                    row = self._row_usage(host, doc)
                    self.assertEqual((0, 5), (row["input_tokens"], row["output_tokens"]), doc)

    # --- 4. a boolean is not a figure in a model roll-up -------------------------------------

    def test_a_boolean_is_not_a_token_count_or_a_cost_in_a_models_figures(self):
        """`True` is an `int` in Python, and `1` when summed. `_measured_model_fields`
        leaves a boolean out of both the token fields and the cost; without that, a model
        whose host reported `true` was published as one token, and one dollar."""
        self.assertEqual({"output_tokens": 5}, ledger_mod._measured_model_fields(
            {"inputTokens": True, "outputTokens": 5, "cacheReadInputTokens": False,
             "costUSD": True}))
        self.assertEqual({}, ledger_mod._measured_model_fields(
            {"inputTokens": True, "outputTokens": True, "cacheCreationInputTokens": True,
             "cacheReadInputTokens": True, "costUSD": True}))
        self.assertEqual({}, ledger_mod._measured_model_fields({"costUSD": False}))
        # A real zero and a real cost are figures.
        self.assertEqual({"input_tokens": 0, "cost_usd": 0},
                         ledger_mod._measured_model_fields({"inputTokens": 0, "costUSD": 0}))

    def test_a_boolean_in_a_models_figures_reaches_no_published_total(self):
        ledger = self._ledger()
        for entry_id, models in (
                ("review-a", {"m": {"inputTokens": True, "outputTokens": 5, "costUSD": True}}),
                ("review-b", {"m": {"inputTokens": 2, "outputTokens": True, "costUSD": 0.5},
                              "all-booleans": {"inputTokens": True, "costUSD": True}})):
            result = base.RunResult(entry_id=entry_id, ok=True, text="",
                                    usage={"input_tokens": 1}, cost_usd=None, model="m",
                                    session_id=None, denials=[], error=None, models=models)
            ledger.record({"id": entry_id}, "review", result, "headless", "claude")
        self.assertEqual({"m": {"input_tokens": 2, "output_tokens": 5, "cost_usd": 0.5}},
                         ledger.usage_document()["by_model"])


class TestCancelledRows(LoopCase):
    """#1662: what a Ctrl-C cut is written into the run's history, through
    `Ledger.record` -- the ledger's ONE writer -- and never by a second one.
    The row carries no cost, because nothing was spent on an entry that never
    ran, and a null cost must not trip the money reader that the budget gate
    fails closed on."""

    def _ledger(self):
        d, _floor = self._repo()
        return ledger_mod.Ledger(d)

    def _cancel(self, ledger, entry_id="review-app-SEC"):
        ledger.record({"id": entry_id}, "review",
                      base.RunResult.failed(entry_id, "cancelled"),
                      "headless", "claude", status=ledger_mod.CANCELLED,
                      rolled_back=True)
        return ledger.lines()[0]

    def test_a_cancelled_row_says_so_and_carries_the_interrupt_stamp(self):
        ledger = self._ledger()
        row = self._cancel(ledger)
        self.assertEqual("cancelled", row["status"])
        self.assertIs(True, row["rolled_back"])
        self.assertFalse(row["ok"])
        self.assertIsNone(row["cost_usd"])
        self.assertRegex(row["ts"], r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")

    def test_a_cancelled_row_does_not_trip_the_budget_gate(self):
        # `money.cost_fault` reads a null cost as "no cost", not as a fault:
        # the gate fails CLOSED on an unreadable one, so a cancelled row that
        # looked unreadable would end every interrupted run with "refusing to
        # spend past an unreadable cost" instead of the interrupt's own
        # message.
        ledger = self._ledger()
        row = self._cancel(ledger)
        self.assertIsNone(money.cost_fault(row, None))
        self.assertEqual(money.ZERO, ledger.total_cost())
        self.assertEqual(0, ledger.usage_document()["corrupt_rows"])

    def test_a_handled_entry_gets_a_rolled_back_marker_row(self):
        # The spec clause "tagged `rolled_back: true` on those rows" applied to
        # the rows carrying the KEPT spend as well -- and the ledger is
        # append-only with exactly one writer, so the tag arrives as its own
        # marker row rather than as a retro-edit of the paid one. Without it no
        # reader can tell which paid rows bought artifacts that were then
        # taken back.
        ledger = self._ledger()
        paid = base.RunResult(entry_id="e1", ok=True, text="", usage={"input_tokens": 100},
                              cost_usd=0.01, model="m", session_id="s", denials=[],
                              error=None)
        ledger.record({"id": "e1"}, "review", paid, "headless", "claude")
        ledger.rollback_rows([{"id": "e1"}, {"id": "e2"}], {"e1"},
                             "review", "headless", "claude")
        rows = ledger.lines()
        self.assertEqual([None, "rolled_back", "cancelled"],
                         [row.get("status") for row in rows])
        marker = rows[1]
        self.assertIs(True, marker["rolled_back"])
        self.assertEqual(("e1", False, None, {}),
                         (marker["entry_id"], marker["ok"], marker["cost_usd"],
                          marker["usage"]))
        self.assertIn("rolled back", marker["error"])

    def test_the_marker_rows_are_invisible_to_every_ledger_reader(self):
        ledger = self._ledger()
        paid = base.RunResult(entry_id="e1", ok=True, text="",
                              usage={"input_tokens": 100, "output_tokens": 10},
                              cost_usd=0.25, model="m", session_id="s", denials=[],
                              error=None)
        ledger.record({"id": "e1"}, "review", paid, "headless", "claude")
        before = (ledger.total_cost(), ledger.usage_document())
        ledger.rollback_rows([{"id": "e1"}, {"id": "e2"}], {"e1"},
                             "review", "headless", "claude")
        self.assertEqual(before, (ledger.total_cost(), ledger.usage_document()))
        self.assertEqual(0, ledger.usage_document()["corrupt_rows"])
        # the usage probe's own read filters on `ok`, so neither row is
        # counted as a launch whose envelope carried no usage
        import scripts.probes.claude as claude_probe
        verdict, how = claude_probe._ledger_carries_usage(ledger.path)
        self.assertIs(True, verdict)
        # "1 of 1": the one real launch. The two rows the interrupt appended
        # are `ok: false`, so the probe never counts them as launches whose
        # envelope carried no usage -- which would have REFUTED the capability.
        self.assertIn("1 of 1 successful launch", how)

    def test_a_completed_row_gains_neither_key(self):
        # The format of a COMPLETED row is unchanged (#1662 ruling 5): only
        # the rows the interrupt writes carry `status`/`rolled_back`, so every
        # existing reader of the older shape sees exactly what it always did.
        ledger = self._ledger()
        ledger.record({"id": "e"}, "review",
                      base.RunResult(entry_id="e", ok=True, text="", usage={},
                                     cost_usd=0.01, model=None, session_id=None,
                                     denials=[], error=None),
                      "headless", "claude")
        row = ledger.lines()[0]
        self.assertNotIn("status", row)
        self.assertNotIn("rolled_back", row)


class TestLedgerRowTime(LoopCase):
    """#1685: when the row says it was written, and why that is the entry's own
    finish rather than a second clock read.

    The per-entry row carries `ts` (the row's write time) and `started_at` /
    `finished_at` (measured inside the worker around `run_entry`). All three
    are second-resolution ISO strings, and `ts` came from its own
    `time.gmtime()`. Two reads that straddle a second boundary truncate to
    different seconds, so a row could -- and on CI did -- say it was written
    one second BEFORE the entry it records started. The ordering the test
    asserted was not one the code guaranteed; now `ts` IS `finished_at`, so it
    holds by construction rather than by luck.
    """

    TIMING = {"started_at": "2026-09-16T18:27:42Z",
              "finished_at": "2026-09-16T18:27:43Z", "duration_ms": 900}

    class _FrozenClock:
        """A stand-in for the `time` module `ledger` reaches through.

        Swapped as a MODULE ATTRIBUTE on `ledger`, never by patching
        `time.gmtime` itself: `ledger_mod.time` IS the stdlib module, so
        patching through it mutates the clock for everything else in the
        process -- harmless under a single-threaded runner, a cross-test
        hazard under xdist or threads.
        """

        def __init__(self, struct):
            self._struct = struct

        def gmtime(self, *_args):
            return self._struct

        def strftime(self, fmt, struct=None):
            return time.strftime(fmt, self._struct if struct is None else struct)

    def _record(self, timing=None, frozen=None):
        ledger = ledger_mod.Ledger(self._repo()[0])
        with contextlib.ExitStack() as stack:
            if frozen is not None:
                stack.enter_context(mock.patch.object(ledger_mod, "time",
                                                      self._FrozenClock(frozen)))
            ledger.record({"id": "review-app-SEC"}, "review",
                          base.RunResult.failed("review-app-SEC", "x"),
                          "headless", "claude", timing=timing)
        return ledger.lines()[0]

    def test_the_row_time_is_the_entry_s_finish_whatever_the_wall_clock_says(self):
        # The clock is frozen at the epoch across the record call: any row that
        # read it again would stamp 1970 and land before its own start.
        row = self._record(timing=self.TIMING, frozen=time.gmtime(0))
        self.assertEqual(self.TIMING["finished_at"], row["ts"])
        self.assertLessEqual(row["started_at"], row["ts"])

    def test_a_row_with_no_timing_still_stamps_the_write_time(self):
        # The interrupt's rows (`rollback_rows`) pass no timing, and `ts` there
        # is the interrupt's own moment. That path is deliberately unchanged.
        row = self._record(timing=None, frozen=time.gmtime(0))
        self.assertEqual("1970-01-01T00:00:00Z", row["ts"])
        self.assertIsNone(row["started_at"])


class TestTheStderrRow(LoopCase):
    """#1732 part 3: a failed row says what the CLI printed on stderr.

    Run 14 lost 309 launches to one wrong argv while every ledger row said
    `claude -p printed no JSON envelope (exit 1)` -- the symptom. The
    diagnosis (`--json-schema is not valid JSON: JSON Parse error:
    Unrecognized token '/'`) was on stderr and no row carried it.
    """

    def _ledger(self):
        d, _floor = self._repo()
        return ledger_mod.Ledger(d)

    def _row(self, **kw):
        ledger = self._ledger()
        ledger.record({"id": "e"}, "review",
                      base.RunResult(entry_id="e", text="", usage={}, cost_usd=None,
                                     model=None, session_id=None, denials=[], **kw),
                      "headless", "claude")
        return ledger.lines()[0]

    def test_a_failed_row_carries_the_launchs_stderr(self):
        row = self._row(ok=False, error="claude -p printed no JSON envelope (exit 1)",
                        stderr="--json-schema is not valid JSON")
        self.assertEqual("--json-schema is not valid JSON", row["stderr"])
        # the composed error is unchanged: the row's `stderr` is the diagnosis
        self.assertEqual("claude -p printed no JSON envelope (exit 1)", row["error"])

    def test_the_ledger_redacts_again_at_the_chokepoint(self):
        # A family is where the first redaction happens; this is the one place
        # every row goes through, so it redacts too rather than trusting six
        # call sites to have done it.
        row = self._row(ok=False, error="boom",
                        stderr="Incorrect API key provided: sk-ant-api03-AAAABBBBCCCCDDDD")
        self.assertNotIn("sk-ant-", row["stderr"])

    def test_the_ledger_bounds_it_at_the_seams_own_constant(self):
        row = self._row(ok=False, error="boom", stderr="x" * (base.STDERR_HEAD * 4))
        self.assertEqual(base.STDERR_HEAD, len(row["stderr"]))

    def test_a_successful_row_has_no_stderr_key_at_all(self):
        # ruling 5 of #1662 restated: a completed row's shape is what every
        # existing reader already parses.
        row = self._row(ok=True, error=None, stderr="a warning nobody needs")
        self.assertNotIn("stderr", row)

    def test_a_failed_row_with_no_stderr_has_no_key_either(self):
        row = self._row(ok=False, error="boom")
        self.assertNotIn("stderr", row)

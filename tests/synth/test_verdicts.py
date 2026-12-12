"""Tests for scripts.synth.verdicts: the verify queue and verdict resolution.
"""
import contextlib
import io
import os
import json
import tempfile
import unittest

import scripts.synth.verdicts as verdicts_mod

from tests.synth.helpers import _make_finding


class EmitVerifyQueueTest(unittest.TestCase):
    """WS-0 S3: the --emit-verify-queue exit main() branches on."""

    def test_writes_the_queue_and_returns_true(self):
        f = _make_finding(severity="HIGH", id="CD-007")
        with tempfile.TemporaryDirectory() as d:
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                self.assertTrue(verdicts_mod.emit_verify_queue([f], d, None))
            qp = os.path.join(d, "verify-queue.json")
            self.assertTrue(os.path.isfile(qp))
            with open(qp) as fh:
                self.assertEqual(len(json.load(fh)["entries"]), 1)
            self.assertIn("verify queue: 1 entries", out.getvalue())

    def test_nothing_to_queue_removes_a_stale_queue_and_returns_false(self):
        with tempfile.TemporaryDirectory() as d:
            qp = os.path.join(d, "verify-queue.json")
            with open(qp, "w") as fh:
                json.dump({"entries": [{"queue_id": "stale"}]}, fh)
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                self.assertFalse(verdicts_mod.emit_verify_queue([], d, None))
            self.assertFalse(os.path.exists(qp))
            self.assertIn("verify queue empty; emitting final report", err.getvalue())

    def test_the_capped_queue_is_ranked_on_the_catalog_it_is_given(self):
        """#3878. `SEC-A2A` filed LOW is published CRITICAL on the shipped catalog, so
        under a cap of one it is the entry kept, ahead of a HIGH. The catalog is the
        one handed in; left out, the vendored one is read, once; with none, the queue
        is ranked as the claims were filed."""
        from unittest import mock
        import scripts.ocrdb as ocrdb
        plain = _make_finding(severity="HIGH", id="CD-001", title="plain")
        raised = _make_finding(severity="LOW", id="CD-002", title="raised", code="SEC-A2A",
                               location={"file": "a.py", "line_start": 9})
        real, reads = ocrdb.load_bundle, []

        def load(path=None):
            reads.append(path)
            return real(path)
        for name, more, kept, expected_reads in (("the run's", (real(),), "raised", 0),
                                                 ("left out", (), "raised", 1),
                                                 ("none", (None,), "plain", 0)):
            with self.subTest(catalog=name), tempfile.TemporaryDirectory() as d:
                del reads[:]
                with mock.patch.object(ocrdb, "load_bundle", load), \
                        contextlib.redirect_stdout(io.StringIO()):
                    self.assertTrue(verdicts_mod.emit_verify_queue([plain, raised], d, 1, *more))
                with open(os.path.join(d, "verify-queue.json")) as fh:
                    queue = json.load(fh)
                self.assertEqual([kept], [e["finding"]["title"] for e in queue["entries"]])
                self.assertEqual(1, queue["cut_by_max_verify"])
                self.assertEqual(expected_reads, len(reads))

    def test_a_returning_members_priority_is_read_on_the_published_severity(self):
        """A member that comes back as its own finding is queued as the queue would
        have queued it: `SEC-A2A` filed LOW is published CRITICAL, tier 1, not the
        tier of a LOW."""
        import scripts.ocrdb as ocrdb
        raised = _make_finding(severity="LOW", id="CD-002", title="raised", code="SEC-A2A")
        for bundle, tier in ((ocrdb.load_bundle(), 1), (None, 6)):
            entry = verdicts_mod._returning_entry(raised, "fp", [], set(), bundle)
            self.assertEqual((tier, raised), (entry["priority"], entry["finding"]))
        self.assertEqual(6, verdicts_mod._returning_entry(raised, "fp", [], set())["priority"])

    def test_does_not_mutate_the_findings(self):
        f = _make_finding(severity="HIGH", id="CD-007")
        before = json.dumps(f, sort_keys=True)
        with tempfile.TemporaryDirectory() as d:
            with contextlib.redirect_stdout(io.StringIO()):
                verdicts_mod.emit_verify_queue([f], d, None)
        self.assertEqual(json.dumps(f, sort_keys=True), before)

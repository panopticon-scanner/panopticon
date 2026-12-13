"""A scanner's failure reason is redacted where it is made.

The ingest stores, for a capture it could not read or parse, the first line of the
error as the disposition's `reason`. The report and the CI gate both repeat it, and
the CI gate prints it to a build log. An error can quote what it read, so the reason
is redacted whole before it is cut, and the gate's other lines that can carry text
from a capture or a directory are redacted before they are printed. Fixtures only.
"""

import contextlib
import io
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import scripts.ingest_tools as ingest_tools
import scripts.safe_write as safe_write
import scripts.security_gate as gate
import scripts.tools.brakeman as brakeman

GHP = "ghp_" + "Q7x" * 12
AWS = "AKIA" + "QZ7X" * 4
SECRETS = (GHP, AWS)
SAID = "the parser could not read %s near %s" % (GHP, AWS)


def _hidden(test, text):
    test.assertTrue(text)
    for secret in SECRETS:
        test.assertNotIn(secret, text)
        test.assertNotIn(secret[4:], text)


class _Gate(unittest.TestCase):
    def _run(self, head=True, base=False, baseline=True):
        """`security_gate.main` on a Brakeman capture, with or without a baseline.
        `head` and `base`: whether the failure is planted on that side."""
        with tempfile.TemporaryDirectory() as directory:
            argv = []
            sides = (("head", head), ("base", base)) if baseline else (("head", head),)
            for name, _planted in sides:
                captures = Path(directory) / name
                captures.mkdir()
                (captures / "brakeman.json").write_text(json.dumps({"warnings": []}))
                manifest = Path(directory) / (name + ".json")
                manifest.write_text(json.dumps({"selected": ["brakeman"],
                                                "produced": ["brakeman"], "missing": []}))
                argv += (["--tools-dir", str(captures), "--manifest", str(manifest)]
                         if name == "head" else
                         ["--baseline-dir", str(captures), "--baseline-manifest", str(manifest)])
            planted = {os.path.join(directory, name) for name, on in sides if on}
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err), \
                    self._fault(planted):
                code = gate.main(argv)
        return code, out.getvalue() + err.getvalue()


class TestAParserError(_Gate):
    def _fault(self, planted):
        """Every Brakeman parse raises an error that quotes the capture."""
        def parse(adapter, raw, group):
            raise ValueError(SAID + "\nsecond line")
        return mock.patch.object(brakeman.BrakemanAdapter, "parse_with_file_coverage", parse)

    def test_the_stored_reason_is_redacted(self):
        with tempfile.TemporaryDirectory() as directory:
            Path(directory, "brakeman.json").write_text(json.dumps({"warnings": []}))
            with self._fault({directory}), contextlib.redirect_stderr(io.StringIO()):
                _findings, dispositions = ingest_tools.ingest_dir_detailed(directory, "g1")
        reason = dispositions["brakeman"]["reason"]
        self.assertTrue(reason.startswith("unparseable: the parser could not read"), reason)
        self.assertNotIn("second line", reason)
        _hidden(self, reason)

    def test_the_gate_prints_it_redacted(self):
        code, said = self._run(head=True, baseline=False)
        self.assertEqual(code, 2, said)
        self.assertIn("security-gate: scanner coverage incomplete:", said)
        self.assertIn("  - brakeman: unparseable: the parser could not read", said)
        _hidden(self, said)


class TestAReadError(_Gate):
    def _fault(self, planted):
        real = safe_write.read_regular_bytes

        def read(path, limit):
            if os.path.basename(path) == "brakeman.json" and any(
                    str(path).startswith(root) for root in planted):
                raise OSError("device error reading %s" % SAID)
            return real(path, limit)
        return mock.patch.object(safe_write, "read_regular_bytes", side_effect=read)

    def test_the_head_capture(self):
        code, said = self._run(head=True, baseline=False)
        self.assertEqual(code, 2, said)
        self.assertIn("  - brakeman: unparseable: device error reading", said)
        _hidden(self, said)

    def test_the_baseline_capture(self):
        code, said = self._run(head=False, base=True)
        self.assertNotIn("Traceback", said)
        _hidden(self, said)

    def test_both(self):
        code, said = self._run(head=True, base=True)
        self.assertEqual(code, 2, said)
        _hidden(self, said)


class TestABaselineThatCannotBeIngested(_Gate):
    def _fault(self, planted):
        real = ingest_tools.ingest_dir_detailed

        def ingest(tools_dir, *args, **kwargs):
            if any(str(tools_dir).startswith(root) for root in planted):
                raise RuntimeError(SAID)
            return real(tools_dir, *args, **kwargs)
        return mock.patch.object(ingest_tools, "ingest_dir_detailed", side_effect=ingest)

    def test_the_reason_it_is_unusable_is_redacted(self):
        _code, said = self._run(head=False, base=True)
        self.assertIn("security-gate: baseline unusable, gating strictly on the whole tree", said)
        _hidden(self, said)


if __name__ == "__main__":
    unittest.main()

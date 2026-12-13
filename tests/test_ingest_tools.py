import contextlib, io, os, json, inspect, tempfile, unittest
from unittest.mock import patch

import scripts.ingest_tools as it
from tests._test_helpers import first, only, semgrep_size_stamped
import json as _json
import scripts.evidence as ev
import scripts.scanner_config as scanner_config
import scripts.tools as tools_mod
import scripts.tools.base as tool_base
import scripts.tools.sarif_utils as sarif_utils

SARIF = {
  "runs": [{
    "tool": {"driver": {"name": "semgrep", "rules": [
      {"id": "sql-injection", "properties": {"tags": ["CWE-89", "OWASP-A03"]}}]}},
    "results": [{
      "ruleId": "sql-injection", "level": "error",
      "message": {"text": "SQL injection"},
      "locations": [{"physicalLocation": {
        "artifactLocation": {"uri": "app/db.py"},
        "region": {"startLine": 42}}}]}]}]
}
# The place a refused capture names for its first result (#3842). Built, because the
# rule against unguarded indexing (test_no_unguarded_parse_index) reads this file as
# text and takes the place's own brackets for an index into a parse result.
FIRST_RESULT = "runs[0].results[%d]" % 0


class TestIngest(unittest.TestCase):
    @staticmethod
    def _severity_sarif(rule_properties=None, result_properties=None,
                        level="error", default_level=None):
        rule = {"id": "CVE-2026-1234"}
        if rule_properties is not None:
            rule["properties"] = rule_properties
        if default_level is not None:
            rule["defaultConfiguration"] = {"level": default_level}
        result = {"ruleId": rule["id"], "message": {"text": "Example"},
                  "locations": [{"physicalLocation": {
                      "artifactLocation": {"uri": "/src/app.py"},
                      "region": {"startLine": 7}}}]}
        if level is not None:
            result["level"] = level
        if result_properties is not None:
            result["properties"] = result_properties
        return {"runs": [{"tool": {"driver": {"rules": [rule]}},
                          "results": [result]}]}

    def test_sarif_trivy_rule_security_severity_preserves_critical(self):
        sarif = self._severity_sarif(
            rule_properties={"security-severity": "9.8",
                             "tags": ["vulnerability", "security", "CRITICAL"]})
        finding = first(it.sarif_to_findings(sarif, "trivy", "g1", "TR"))
        self.assertEqual(finding["severity"], "CRITICAL")
        self.assertEqual(finding["location"], {"file": "app.py", "line_start": 7})
        self.assertEqual(finding["tool_evidence"]["rule_id"], "CVE-2026-1234")
        self.assertEqual(finding["citations"]["cve"], ["CVE-2026-1234"])

    def test_a_result_naming_its_rule_by_index_keeps_the_rules_severity(self):
        # #3256: SARIF lets a result point at its rule by `ruleIndex` alone. Its severity and CWE
        # come from that rule; its rule id stays what the result said, which is nothing.
        for ref in ({"ruleIndex": 1}, {"rule": {"index": 1}}):
            with self.subTest(ref=ref):
                sarif = self._severity_sarif(level=None)
                rules = only(sarif["runs"], "run")["tool"]["driver"]["rules"]
                rules.insert(0, {"id": "other", "properties": {"security-severity": "2.0"}})
                rules[1]["properties"] = {"security-severity": "9.8", "tags": ["external/cwe/cwe-89"]}
                result = only(only(sarif["runs"], "run")["results"], "result")
                del result["ruleId"]
                result.update(ref)
                finding = first(it.sarif_to_findings(sarif, "semgrep", "g1", "SG"))
                self.assertEqual("CRITICAL", finding["severity"])
                self.assertIsNone(finding["tool_evidence"]["rule_id"])

    def test_a_rule_index_that_names_no_rule_is_no_rule(self):
        for index in (5, -1, True, "0", None):
            with self.subTest(index=index):
                sarif = self._severity_sarif(level=None,
                                             rule_properties={"security-severity": "9.8"})
                result = only(only(sarif["runs"], "run")["results"], "result")
                del result["ruleId"]
                result["ruleIndex"] = index
                self.assertEqual("MEDIUM", first(
                    it.sarif_to_findings(sarif, "semgrep", "g1", "SG"))["severity"])

    def test_a_boolean_rule_index_is_not_index_one(self):
        sarif = self._severity_sarif(level=None)
        rules = only(sarif["runs"], "run")["tool"]["driver"]["rules"]
        rules.append({"id": "second", "properties": {"security-severity": "9.8"}})
        result = only(only(sarif["runs"], "run")["results"], "result")
        del result["ruleId"]
        result["ruleIndex"] = True
        self.assertEqual("MEDIUM", first(it.sarif_to_findings(sarif, "semgrep", "g1", "SG"))["severity"])
        result["ruleIndex"] = 1
        self.assertEqual("CRITICAL", first(it.sarif_to_findings(sarif, "semgrep", "g1", "SG"))["severity"])

    def test_a_rule_id_wins_over_its_index_and_an_id_less_rule_is_never_borrowed(self):
        sarif = self._severity_sarif(level=None, rule_properties={"security-severity": "9.8"})
        rules = only(sarif["runs"], "run")["tool"]["driver"]["rules"]
        rules.append({"properties": {"security-severity": "1.0"}})
        only(only(sarif["runs"], "run")["results"], "result")["ruleIndex"] = 1
        self.assertEqual("CRITICAL", first(
            it.sarif_to_findings(sarif, "semgrep", "g1", "SG"))["severity"])
        del only(only(sarif["runs"], "run")["results"], "result")["ruleId"]
        del only(only(sarif["runs"], "run")["results"], "result")["ruleIndex"]
        self.assertEqual("MEDIUM", first(
            it.sarif_to_findings(sarif, "semgrep", "g1", "SG"))["severity"])

    def test_sarif_result_metadata_precedes_rule_and_level(self):
        cases = [({"security-severity": "5.3"}, "MEDIUM"),
                 ({"security-severity": 9.8, "severity": "LOW"}, "CRITICAL"),
                 ({"severity": "CRITICAL"}, "CRITICAL"),
                 ({"tags": ["medium", "CRITICAL", "not-high"]}, "CRITICAL")]
        for props, expected in cases:
            with self.subTest(props=props):
                sarif = self._severity_sarif(
                    rule_properties={"security-severity": "7.5"},
                    result_properties=props, level="note")
                finding = first(it.sarif_to_findings(sarif, "semgrep", "g1", "SG"))
                self.assertEqual(finding["severity"], expected)

    def test_sarif_rule_metadata_and_default_level_fallback(self):
        cases = [({"severity": "MODERATE"}, "MEDIUM"),
                 ({"tags": ["security", "critical"]}, "CRITICAL"),
                 ({"tags": ["critical vulnerability"]}, "LOW"),
                 ({"security-severity": "0", "severity": "HIGH"}, "HIGH")]
        for props, expected in cases:
            with self.subTest(props=props):
                sarif = self._severity_sarif(rule_properties=props, level="note")
                self.assertEqual(first(it.sarif_to_findings(sarif, "trivy", "g1", "TR"))
                                 ["severity"], expected)
        # #1790: the rule's `defaultConfiguration.level` is the LAST fallback,
        # read only when the result states no usable `level` of its own.
        # Semgrep states none on any result and `error` on every
        # ERROR-severity rule, so without this line the CI gate graded every
        # one of them MEDIUM and could not fail on a single semgrep finding --
        # the hole #1578 closed for gitleaks, in the other direction. It lands
        # with the delta-aware gate (`security_gate --baseline-dir`), which is
        # what keeps the findings it promotes on an already-scanned tree from
        # turning that tree red the day it merges.
        sarif = self._severity_sarif(level=None, default_level="error")
        self.assertEqual(first(it.sarif_to_findings(sarif, "semgrep", "g1", "SG"))
                         ["severity"], "HIGH")
        sarif = self._severity_sarif(level="bogus", default_level="note")
        self.assertEqual(first(it.sarif_to_findings(sarif, "semgrep", "g1", "SG"))
                         ["severity"], "LOW")

    def test_the_rule_default_grades_DOWN_as_well_as_up(self):
        """#1790 fix round 1 (review M5): the fallback is bidirectional.

        The promotion is the half everyone costed -- 24 findings on this repo's
        own tree went MEDIUM -> HIGH and needed the delta gate to ship. The
        other half was measured only in review: semgrep states no result
        `level` at all, and on the same two captures its rule defaults are
        `error: ~24`, `warning: ~9` and `note: 241`. So 241 findings went the
        other way, MEDIUM -> LOW, and a rule defaulting to `none` now yields
        INFO where the "warning" floor used to yield MEDIUM.

        No CI-gate effect (that floor is HIGH/CRITICAL) and arguably more
        correct -- semgrep's `note` IS its INFO grade -- but a
        `driver run --severity medium` / `--fail-on medium` sees a smaller tool
        axis on such a tree, and that is a behaviour change nothing else in
        this file pins.
        """
        for default_level, expected in (("error", "HIGH"), ("warning", "MEDIUM"),
                                        ("note", "LOW"), ("none", "INFO")):
            with self.subTest(default_level=default_level):
                sarif = self._severity_sarif(level=None,
                                             default_level=default_level)
                self.assertEqual(
                    first(it.sarif_to_findings(sarif, "semgrep", "g1", "SG"))
                    ["severity"], expected)

    def test_sarif_malformed_optional_metadata_preserves_findings(self):
        bad_scores = [0, -1, 10.1, True, "nan", "inf", {}, []]
        sarif = self._severity_sarif(
            rule_properties={"tags": "CRITICAL"},
            result_properties={"security-severity": first(bad_scores), "severity": "LOW"},
            level="warning")
        results = first(sarif["runs"])["results"]
        base_result = first(results)
        for index, score in enumerate(bad_scores):
            sibling = dict(base_result, ruleId=f"R{index}",
                           properties={"security-severity": score, "severity": "LOW"})
            results.append(sibling)
        results.append(dict(base_result, ruleId="bag", properties=["CRITICAL"]))
        sarif["runs"][0]["tool"]["driver"]["rules"].append(
            {"id": "bag", "properties": ["CRITICAL"]})
        findings = it.sarif_to_findings(sarif, "semgrep", "g1", "SG")
        self.assertEqual(len(findings), len(results))
        self.assertEqual([f["severity"] for f in findings[:-1]],
                         ["LOW"] * (len(results) - 1))
        self.assertEqual(findings[-1]["severity"], "MEDIUM")

    def test_overflowing_json_security_score_keeps_result_and_valid_sibling(self):
        sarif = self._severity_sarif(
            result_properties={"security-severity": 10 ** 400,
                               "severity": "CRITICAL"}, level="error")
        results = first(sarif["runs"])["results"]
        results.append(dict(first(results), ruleId="R-SIBLING",
                            properties={"security-severity": "7.5"}))
        parsed = json.loads(json.dumps(sarif))
        findings = it.sarif_to_findings(parsed, "trivy", "g1", "TR")
        self.assertEqual(len(findings), 2)
        by_rule = {f["tool_evidence"]["rule_id"]: f for f in findings}
        self.assertEqual(by_rule["CVE-2026-1234"]["severity"], "CRITICAL")
        self.assertEqual(by_rule["R-SIBLING"]["severity"], "HIGH")
        self.assertEqual(by_rule["CVE-2026-1234"]["location"],
                         {"file": "app.py", "line_start": 7})
        self.assertEqual(by_rule["CVE-2026-1234"]["citations"]["cve"],
                         ["CVE-2026-1234"])

    def test_gitleaks_severity_floor_preserves_critical(self):
        for props, expected in [({"severity": "LOW"}, "HIGH"),
                                ({"security-severity": "9.8"}, "CRITICAL")]:
            with self.subTest(props=props):
                sarif = self._severity_sarif(result_properties=props, level="note")
                self.assertEqual(first(it.sarif_to_findings(sarif, "gitleaks", "g1", "GL"))
                                 ["severity"], expected)

    def test_sarif_to_findings(self):
        out = it.sarif_to_findings(SARIF, "semgrep", "g1", "SG")
        self.assertEqual(len(out), 1)
        f = out[0]
        self.assertEqual(f["source"], "tool:semgrep")
        self.assertEqual(f["severity"], "HIGH")
        self.assertEqual(f["confidence"], "CERTAIN")
        self.assertEqual(f["location"], {"file": "app/db.py", "line_start": 42})
        self.assertEqual(f["_group"], "g1")
        self.assertTrue(f["id"].startswith("SG-"))
        self.assertIn("CWE-89", f["citations"]["cwe"])

    def _disposition_for(self, scanned, results):
        sarif = {"runs": [{"tool": {"driver": {"name": "semgrep", "rules": []}},
                           "results": results}]}
        if scanned is not None:
            sarif["runs"][0]["properties"] = {"panopticon_scanned_files": scanned}
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "semgrep.sarif"), "w") as fh:
                json.dump(sarif, fh)
            _, disp = it.ingest_dir_detailed(d, "g1")
        return disp["semgrep"]

    def test_scanned_zero_is_noscan_not_empty(self):
        # #1335: 0 files scanned is a silent no-op. Recording it as "empty"
        # credits SEC coverage semgrep never provided (false-clean).
        d = self._disposition_for(0, [])
        self.assertEqual(d["status"], "noscan")
        self.assertEqual(d["findings"], 0)
        self.assertIn("0 files", d.get("reason", ""))

    def test_scanned_some_files_with_no_findings_stays_empty(self):
        # A genuine clean run. Unchanged behaviour.
        self.assertEqual(self._disposition_for(137, [])["status"], "empty")

    def test_no_scanned_signal_stays_empty(self):
        # No annotation (older artifact, non-semgrep tool, unrecognised stderr)
        # must not become noscan -- absence of evidence is not evidence.
        self.assertEqual(self._disposition_for(None, [])["status"], "empty")

    def test_findings_outrank_a_zero_scan_count(self):
        # Contradictory artifact: trust the findings, which are proof of a scan.
        r = SARIF["runs"][0]["results"]
        self.assertEqual(self._disposition_for(0, r)["status"], "ok")

    def test_lost_required_coverage_names_absent_and_unusable_with_reasons(self):
        # #1512 / Codex BR-02: the manifest says a scanner produced bytes; the
        # dispositions say those bytes did not parse. Bytes on disk are not
        # coverage, and the two views have to be reconciled somewhere -- this is
        # the one definition, shared by the CI gate and the report.
        manifest = {"selected": ["bandit", "gitleaks", "npm-audit", "trivy"],
                    "produced": ["bandit", "gitleaks", "trivy"],
                    "missing": ["npm-audit"], "excluded_scope": ["eslint-security"]}
        dispositions = {
            "bandit": {"status": "failed", "findings": 0, "reason": "unparseable: x"},
            "gitleaks": {"status": "ok", "findings": 2},
            "trivy": {"status": "empty", "findings": 0},
        }
        lost = it.lost_required_coverage(manifest, dispositions)
        self.assertEqual(sorted(lost), ["bandit", "npm-audit"])
        self.assertEqual(lost["bandit"]["kind"], "unusable")
        self.assertIn("unparseable", lost["bandit"]["reason"])
        self.assertEqual(lost["npm-audit"]["kind"], "absent")
        self.assertNotIn("eslint-security", lost)   # excluded_scope is never required

    def test_lost_required_coverage_treats_a_selected_tool_with_no_disposition_as_absent(self):
        # An inconsistent manifest (claims produced, nothing ingested) must not
        # read as coverage.
        manifest = {"selected": ["bandit"], "produced": ["bandit"], "missing": [],
                    "excluded_scope": []}
        lost = it.lost_required_coverage(manifest, {})
        self.assertEqual(lost["bandit"]["kind"], "absent")

    def test_lost_required_coverage_does_not_claim_a_noscan_scanner(self):
        # #1335 decided noscan separately: it produced a valid document and is a
        # no-surface signal, disclosed as produced_noscan and NON-gating. Folding
        # it in here would silently re-gate it.
        manifest = {"selected": ["semgrep"], "produced": ["semgrep"], "missing": [],
                    "excluded_scope": []}
        lost = it.lost_required_coverage(
            manifest, {"semgrep": {"status": "noscan", "findings": 0}})
        self.assertEqual(lost, {})

    def test_ingest_dir_tolerant(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "semgrep.sarif"), "w") as fh:
                json.dump(SARIF, fh)
            with open(os.path.join(d, "broken.sarif"), "w") as fh:
                fh.write("{not json")
            out = it.ingest_dir(d, "g1")
            self.assertEqual(len(out), 1)

    def test_ingest_dir_skips_non_sarif_json_with_diagnostic(self):
        # Files without a registered adapter are skipped with a diagnostic.
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "custom.json"), "w") as fh:
                json.dump({"findings": [{"id": "X-1"}]}, fh)
            stderr = io.StringIO()
            with contextlib.redirect_stderr(stderr):
                out = it.ingest_dir(d, "g1")
            self.assertEqual(out, [])
            self.assertIn("custom.json", stderr.getvalue())
            self.assertIn("no adapter registered", stderr.getvalue())

    def test_ingest_dir_detailed_rejects_oversized_file(self):
        # #run7 OPS-D1A: a *.sarif/*.json above the byte cap is failed-closed,
        # not slurped whole into memory. (cap patched small to keep the test cheap)
        from unittest import mock
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "semgrep.sarif"), "wb") as fh:
                fh.write(b"x" * 400)
            stderr = io.StringIO()
            with mock.patch.object(it, "MAX_TOOL_OUTPUT_BYTES", 100):
                with contextlib.redirect_stderr(stderr):
                    findings, disp = it.ingest_dir_detailed(d, "g1")
        self.assertEqual(findings, [])
        self.assertEqual(disp["semgrep"]["status"], "failed")
        self.assertIn("oversize", disp["semgrep"]["reason"])
        self.assertIn("exceeds", stderr.getvalue())

    def test_ingest_dir_detailed_reports_unreadable_registered_capture_and_continues(self):
        with tempfile.TemporaryDirectory() as d:
            unreadable = os.path.join(d, "semgrep.sarif")
            valid = os.path.join(d, "trivy.sarif")
            with open(unreadable, "w", encoding="utf-8") as fh:
                json.dump(SARIF, fh)
            with open(valid, "w", encoding="utf-8") as fh:
                json.dump(SARIF, fh)
            real_read = it.safe_write.read_regular_bytes

            # #3854: a capture is read through `safe_write.read_regular_bytes`,
            # no longer through `open()`.
            def selective_read(path, limit):
                if os.fspath(path) == unreadable:
                    raise OSError("capture read failed\nprivate detail")
                return real_read(path, limit)

            stderr = io.StringIO()
            with patch.object(it.safe_write, "read_regular_bytes", side_effect=selective_read), \
                    contextlib.redirect_stderr(stderr):
                findings, dispositions = it.ingest_dir_detailed(d, "g1")
            self.assertEqual(dispositions["semgrep"], {
                "status": "failed", "findings": 0,
                "reason": "unparseable: capture read failed"})
            self.assertIn("semgrep.sarif", stderr.getvalue())
            self.assertIn("capture read failed", stderr.getvalue())
            self.assertEqual(dispositions["trivy"]["status"], "ok")
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0]["source"], "tool:trivy")

    def test_sarif_uri_normalized_to_repo_relative(self):
        sarif = _sarif_fixture("file:///src/db/engine.py")
        out = it.sarif_to_findings(sarif, "semgrep", "g1", "SG")
        self.assertEqual(first(out)["location"]["file"], "db/engine.py")

    def test_ingest_dir_fails_structural_garbage_and_does_not_raise(self):
        # #3842: this was `test_ingest_dir_tolerant_of_structural_garbage`, which asserted
        # that nothing raised and nothing was found. Both still hold. But a run or a
        # result that is not an object was passed over, so each scanner was recorded
        # `empty` and a capture nobody could read certified a clean scan. Each is a
        # failed capture now.
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "semgrep.sarif"), "w") as fh:
                json.dump({"runs": [None]}, fh)
            with open(os.path.join(d, "trivy.sarif"), "w") as fh:
                json.dump({"runs": [{"results": [None]}]}, fh)
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(it.ingest_dir(d, "g1"), [])  # no raise
                findings, dispositions = it.ingest_dir_detailed(d, "g1")
        self.assertEqual(findings, [])
        self.assertEqual(dispositions, {
            "semgrep": {"status": "failed", "findings": 0,
                        "reason": "unparseable: semgrep: expected an object at runs[0]"},
            "trivy": {"status": "failed", "findings": 0,
                      "reason": "unparseable: trivy: expected an object at " + FIRST_RESULT}})

    def test_sarif_bad_result_fails_the_capture_with_its_siblings(self):
        # #3842: this was `test_sarif_bad_result_does_not_drop_siblings`. A result that is
        # not an object was passed over and the good one beside it kept; alone, it left a
        # capture that read as a clean scan. The capture is refused now, and the good
        # result with it, as the readable part of torn JSON is.
        sarif = _sarif_fixture("a.py")
        sarif["runs"][0]["results"].insert(0, 123)  # 123 is a malformed (non-dict) result
        with self.assertRaises(ValueError) as refused:
            it.sarif_to_findings(sarif, "semgrep", "g1", "SG")
        self.assertEqual(str(refused.exception),
                         "semgrep: expected an object at " + FIRST_RESULT)

    def test_sarif_mid_parse_exception_fails_the_capture_with_its_siblings(self):
        # #3842: this was `test_sarif_mid_parse_exception_does_not_drop_siblings`. The
        # result is dict-shaped (passes the isinstance guard) but its nested
        # "physicalLocation" is a string, not a dict -> .get() raises AttributeError
        # mid-processing. A per-result try/except used to skip it, print its rule id and
        # the error, and keep the good result; alone, such a result left a capture that
        # read as a clean scan. The capture is refused now, in fixed words, and nothing
        # of the capture's is printed.
        sarif = _sarif_fixture("a.py")
        bad = {"ruleId":"bad","level":"warning","message":{"text":"m"},
               "locations":[{"physicalLocation": "not-a-dict"}]}
        sarif["runs"][0]["results"].append(bad)
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr), self.assertRaises(ValueError) as refused:
            it.sarif_to_findings(sarif, "semgrep", "g1", "SG")
        self.assertEqual(str(refused.exception), "semgrep: could not read runs[0].results[1]")
        self.assertEqual(stderr.getvalue(), "")

    def test_ingest_dir_logs_skipped_file_to_stderr(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "broken.sarif"), "w") as fh:
                fh.write("{not json")
            stderr = io.StringIO()
            with contextlib.redirect_stderr(stderr):
                out = it.ingest_dir(d, "g1")
            self.assertEqual(out, [])
            self.assertIn("broken.sarif", stderr.getvalue())

    def test_norm_uri_variants(self):
        mount = getattr(tool_base, "TARGET_MOUNT", None)
        self.assertEqual(mount, scanner_config.TARGET_MOUNT)
        self.assertEqual(it._norm_uri("file://%s/db/engine.py" % mount),
                         "db/engine.py")
        self.assertEqual(it._norm_uri("src/main.py"), "src/main.py")          # top-level src/ preserved
        self.assertEqual(it._norm_uri("backend/src/handlers/db.py"), "backend/src/handlers/db.py")
        self.assertEqual(it._norm_uri("app/db.py"), "app/db.py")
        self.assertEqual(it._norm_uri("/abs/x.py"), "abs/x.py")
        self.assertIsNone(it._norm_uri(None))
        self.assertNotIn('"/src/"', inspect.getsource(sarif_utils))

    def test_ingest_dir_survives_deeply_nested_json(self):
        with tempfile.TemporaryDirectory() as d:
            payload = "[" * 20000 + "]" * 20000
            with open(os.path.join(d, "semgrep.sarif"), "w") as fh:
                fh.write(payload)
            self.assertEqual(it.ingest_dir(d, "g1"), [])   # skipped, no RecursionError

    def test_ingest_filters_bandit_b101_and_test_paths(self):
        b101 = _sarif_fixture("tests/test_x.py")
        b101["runs"][0]["tool"]["driver"]["name"] = "bandit"
        b101["runs"][0]["results"][0].update(
            {"ruleId": "B101", "level": "note", "message": {"text": "assert used"}})
        b608 = _sarif_fixture("db/x.py")
        b608["runs"][0]["tool"]["driver"]["name"] = "bandit"
        b608["runs"][0]["results"][0].update(
            {"ruleId": "B608", "level": "warning", "message": {"text": "sql"}})
        sarif = {"runs": [{"tool": {"driver": {"name": "bandit", "rules": []}},
                           "results": b101["runs"][0]["results"] + b608["runs"][0]["results"]}]}
        out = it.sarif_to_findings(sarif, "bandit", "g1", "BN")
        ids = [f["category"] for f in out]
        self.assertNotIn("B101", ids)      # assert-noise dropped
        self.assertIn("B608", ids)         # real finding kept

    def test_sarif_findings_carry_first_class_rule_id(self):
        # #467: the SARIF path must set tool_evidence.rule_id like the
        # dependency adapters do -- provenance.confirmation_reasoning keeps
        # carrying it only as the back-compat fallback for old artifacts.
        out = it.sarif_to_findings(SARIF, "semgrep", "g1", "SG")
        f = first(out)
        self.assertEqual(f["tool_evidence"]["rule_id"], "sql-injection")
        self.assertEqual(ev.tool_rule_id(f), "sql-injection")

    def test_noise_rules_suppress_low_value_bandit_but_keep_backstop(self):
        # B404/B110/B112 are blunt heuristics -> suppressed on any codebase.
        # B603/B607 stay a tool-layer backstop for panel-less runs -> kept.
        def _res(rule):
            return {"ruleId": rule, "level": "warning", "message": {"text": rule},
                    "locations": [{"physicalLocation": {
                        "artifactLocation": {"uri": "skill/scripts/orchestrator.py"},
                        "region": {"startLine": 9}}}]}
        sarif = {"runs": [{"tool": {"driver": {"name": "bandit", "rules": []}},
                           "results": [_res(r) for r in
                                       ("B404", "B110", "B112", "B603", "B607")]}]}
        ids = [f["category"] for f in it.sarif_to_findings(sarif, "bandit", "g1", "BN")]
        for suppressed in ("B404", "B110", "B112"):
            self.assertNotIn(suppressed, ids)
        for kept in ("B603", "B607"):
            self.assertIn(kept, ids)

    def test_ingest_preserves_nonnoise_bandit_under_test_path(self):
        # Non-noise bandit rules (e.g. B608) located in test paths are preserved (#1120)
        sarif = _sarif_fixture("tests/test_x.py")
        sarif["runs"][0]["tool"]["driver"]["name"] = "bandit"
        sarif["runs"][0]["results"][0]["ruleId"] = "B608"
        findings = it.sarif_to_findings(sarif, "bandit", "g1", "BN")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["category"], "B608")

    def test_ingest_real_semgrep_fixture(self):
        # tests/fixtures/ holds a realistic semgrep SARIF (one run, one rule,
        # one result) shaped from real semgrep output, with a container-mount-
        # prefixed artifactLocation.uri ("/src/..."); proves normalization
        # survives real tool output shape, not just hand-built test SARIF.
        here = os.path.dirname(__file__)
        out = it.ingest_dir(os.path.join(here, "fixtures"), "g1")
        self.assertEqual(len(out), 1)
        finding = out[0]
        rule = "python.django.security.django-no-csrf-token.django-no-csrf-token"
        self.assertEqual(finding["source"], "tool:semgrep")
        self.assertEqual(finding["category"], rule)
        self.assertEqual(finding["tool_evidence"]["rule_id"], rule)
        self.assertEqual(finding["location"], {
            "file": "templates/example_form.html", "line_start": 63})
        self.assertEqual(finding["severity"], "MEDIUM")
        self.assertEqual(finding["_group"], "g1")
        self.assertIn("csrf_token", finding["title"])
        self.assertEqual(finding["citations"]["cwe"], ["CWE-352"])
        self.assertEqual(finding["provenance"]["discovered_by"], "tool:semgrep")
        for f in out:
            self.assertFalse(f["location"]["file"].startswith("/src"))
            self.assertFalse(f["location"]["file"].startswith("file://"))

    def test_sarif_message_with_control_chars_collapsed_in_title(self):
        # #1829 SEC-4277410777: the tabs and newlines of an ordinary multi-line
        # tool message still collapse to single spaces. `\r` no longer does: it
        # moves the cursor back over what was already printed, so it is rendered
        # as an inert escape instead -- deleting it would hide that it arrived.
        sarif = _sarif_fixture("a.py")
        sarif["runs"][0]["results"][0]["message"]["text"] = "line one\nline\ttwo\r\nline three"
        out = it.sarif_to_findings(sarif, "semgrep", "g1", "SG")
        self.assertEqual(first(out)["title"], r"line one line two\x0d line three")

    def test_ingest_tools_and_legacy_adapter_share_sarif_utils(self):
        # The legacy adapter and ingest_tools must both use the shared SARIF
        # utilities without a circular import between the two modules.
        import scripts.tools.legacy_sarif as ls
        import scripts.tools.sarif_utils as su
        self.assertTrue(hasattr(ls, "LegacySarifAdapter"))
        self.assertIs(it.sarif_to_findings, su.sarif_to_findings)
        self.assertEqual(it.PREFIX, su.PREFIX)


class TestAdapterRouting(unittest.TestCase):
    def test_pip_skipped_dependency_retains_finding_but_loses_coverage(self):
        payload = {"dependencies": [
            {"name": "unavailable", "version": "1", "skip_reason": "secret=" + "x" * 10000},
            {"name": "vulnerable", "version": "1", "vulns": [{
                "id": "CVE-2099-0001", "description": "fixture", "fix_versions": ["2"]}]},
        ]}
        manifest = {"selected": ["pip-audit"], "produced": ["pip-audit"], "missing": []}
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "pip-audit.json"), "w") as fh:
                json.dump(payload, fh)
            findings, dispositions = it.ingest_dir_detailed(d, "g1")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["tool_evidence"]["rule_id"], "CVE-2099-0001")
        self.assertEqual(dispositions["pip-audit"], {
            "status": "failed", "findings": 1,
            "reason": "1 dependency could not be audited"})
        self.assertEqual(it.lost_required_coverage(manifest, dispositions), {
            "pip-audit": {"kind": "unusable", "reason": "1 dependency could not be audited"}})
        self.assertNotIn("secret=", str(dispositions))

    def test_pip_skipped_only_and_clean_controls(self):
        cases = [([{"name": "x", "skip_reason": None}], "failed"),
                 ([], "empty"),
                 ([{"name": "x", "version": "1", "vulns": [{
                     "id": "CVE-2099-0002", "fix_versions": []}]}], "ok")]
        for deps, expected in cases:
            with self.subTest(expected=expected), tempfile.TemporaryDirectory() as d:
                with open(os.path.join(d, "pip-audit.json"), "w") as fh:
                    json.dump({"dependencies": deps}, fh)
                findings, dispositions = it.ingest_dir_detailed(d, "g1")
            self.assertEqual(dispositions["pip-audit"]["status"], expected)
            self.assertEqual(len(findings), int(expected == "ok"))

    def test_ingest_routes_json_to_adapter(self):
        raw = json.dumps({"dependencies": [{"name": "x", "version": "1.0", "vulns": []}]})
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "pip-audit.json"), "w") as fh:
                fh.write(raw)
            stderr = io.StringIO()
            with contextlib.redirect_stderr(stderr):
                out = it.ingest_dir(d, "g1")
            self.assertEqual(out, [])
            self.assertNotIn("not SARIF", stderr.getvalue())
            self.assertNotIn("no adapter registered", stderr.getvalue())


class TestNonJsonPrefixTolerance(unittest.TestCase):
    """Calibration 2026-08-03: bandit's stdout progress bar preceded its SARIF;
    the trim must not behead array-payload tools (eslint emits a top-level list)."""

    def test_object_payload_with_progress_prefix_is_ingested(self):
        sarif = _sarif_fixture("a.py")
        sarif["runs"][0]["tool"]["driver"]["name"] = "Bandit"
        sarif["runs"][0]["results"] = []
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "bandit.sarif"), "wb") as fh:
                fh.write(b"Working... 100% 0:00:00\n" + json.dumps(sarif).encode())
            findings, disp = it.ingest_dir_detailed(d, "g1")
        self.assertEqual(findings, [])  # parsed cleanly (no results), not an error
        self.assertEqual(disp["bandit"]["status"], "empty")
        self.assertNotIn("not SARIF", disp["bandit"].get("reason", ""))

    def test_array_payload_is_not_trimmed(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "eslint-security.json"), "wb") as fh:
                fh.write(json.dumps([{"filePath": "/src/a.js", "messages": []}]).encode())
            findings, disp = it.ingest_dir_detailed(d, "g1")
        self.assertEqual(findings, [])  # array payload reaches the adapter intact
        self.assertEqual(disp["eslint-security"]["status"], "empty")
        self.assertNotIn("not SARIF", disp["eslint-security"].get("reason", ""))


def _sarif_fixture(path):
    return {"runs": [semgrep_size_stamped({
        "tool": {"driver": {"name": "t", "rules": []}},
        "results": [{"ruleId": "R1", "level": "warning", "message": {"text": "m"},
                     "locations": [{"physicalLocation": {"artifactLocation": {"uri": path},
                                                         "region": {"startLine": 1}}}]}]})]}


class TestExcludeGlobs(unittest.TestCase):
    """F-CAL-2: fixture-noise exclusion is a standard ingest mechanism."""

    def test_excluded_paths_dropped_with_note(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "semgrep.sarif"), "w") as fh:
                json.dump(_sarif_fixture("tests/fixtures/insecure-js/app.js"), fh)
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                out = it.ingest_dir(d, "g1", exclude_globs=["tests/fixtures/*"])
        self.assertEqual(out, [])
        self.assertIn("excluded 1 finding", err.getvalue())

    def test_non_matching_paths_kept(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "semgrep.sarif"), "w") as fh:
                json.dump(_sarif_fixture("skill/scripts/dispatch.py"), fh)
            out = it.ingest_dir(d, "g1", exclude_globs=["tests/fixtures/*"],
                                include_fixtures=True)
        self.assertEqual(len(out), 1)


class TestFixturePrune(unittest.TestCase):
    """Tool-path parity with the #434 agentic review prune: standard-mode
    ingestion drops findings located under a test-fixture corpus by default,
    so osv-scanner/trivy CVEs on the intentionally-vulnerable fixtures don't
    dominate a self-scan. Redteam (include_fixtures=True) keeps them."""

    def test_is_fixture_path(self):
        for p in ("tests/fixtures/vulnerable-node/package-lock.json",
                  "test/fixtures/x/main.rs",
                  "spec/fixtures/y.js",
                  "pkg/testdata/seed.json",
                  "app/__fixtures__/case.py"):
            self.assertTrue(it._is_fixture_path(p), p)
        for p in ("skill/scripts/orchestrator.py",
                  "tests/test_orchestrator.py",   # a test FILE is not a fixture corpus
                  "src/fixtures/real.py",         # 'fixtures' but parent not tests/test/spec
                  "package.json"):
            self.assertFalse(it._is_fixture_path(p), p)

    def test_fixture_findings_pruned_by_default(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "semgrep.sarif"), "w") as fh:
                json.dump(_sarif_fixture("tests/fixtures/vulnerable-node/package-lock.json"), fh)
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                out = it.ingest_dir(d, "g1")           # standard mode: no flag
        self.assertEqual(out, [])
        self.assertIn("test-fixture corpus", err.getvalue())

    def test_fixture_findings_kept_with_include_fixtures(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "semgrep.sarif"), "w") as fh:
                json.dump(_sarif_fixture("tests/fixtures/vulnerable-node/package-lock.json"), fh)
            out = it.ingest_dir(d, "g1", include_fixtures=True)   # redteam
        self.assertEqual(len(out), 1)

    def test_non_fixture_findings_kept_by_default(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "semgrep.sarif"), "w") as fh:
                json.dump(_sarif_fixture("skill/scripts/orchestrator.py"), fh)
            out = it.ingest_dir(d, "g1")
        self.assertEqual(len(out), 1)

    def test_glob_only_exclusion_note_does_not_blame_fixtures(self):
        # Honesty of the stderr note: when include_fixtures=True (prune off) and
        # only an exclude_glob matched, the note must not list "test-fixture
        # corpus" as a reason.
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "semgrep.sarif"), "w") as fh:
                json.dump(_sarif_fixture("vendor/gen.js"), fh)
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                out = it.ingest_dir(d, "g1", exclude_globs=["vendor/*"],
                                    include_fixtures=True)
        self.assertEqual(out, [])
        self.assertIn("excluded 1 finding", err.getvalue())
        self.assertNotIn("test-fixture corpus", err.getvalue())

    def test_worktree_findings_pruned_unconditionally(self):
        # run-9 E3: a nested checkout under .worktrees/ is never project source.
        # Dropped in standard mode AND in redteam (include_fixtures=True) -- the
        # prune has no opt-out, so a stray worktree can't feed the tool-verify
        # round the noise run-9 paid 96 advisor dispatches to re-adjudicate.
        for kw in ({}, {"include_fixtures": True}):
            with tempfile.TemporaryDirectory() as d:
                with open(os.path.join(d, "semgrep.sarif"), "w") as fh:
                    json.dump(_sarif_fixture(
                        ".worktrees/a2-streaming/tests/__pycache__/x.pyc"), fh)
                err = io.StringIO()
                with contextlib.redirect_stderr(err):
                    out = it.ingest_dir(d, "g1", **kw)
                self.assertEqual(out, [], "kw=%r" % kw)
                self.assertIn("run-artifact: 1", err.getvalue())

    def test_is_run_artifact_path_matches_top_level_only(self):
        for p in (".worktrees/x/a.py", ".git/config", ".worktrees/a2/b.pyc"):
            self.assertTrue(it._is_run_artifact_path(p), p)
        for p in ("skill/scripts/driver.py", "src/.worktrees/x.py",  # not top-level
                  "a/.git/b", "worktrees/x.py", ".gitignore"):
            self.assertFalse(it._is_run_artifact_path(p), p)

    def test_vendored_dependencies_are_not_source(self):
        # #calibration-5 (solidus): eslint-security emitted 623 messages and 592
        # of them (95%) were in `vendor/` -- bundled jQuery and friends, almost
        # all one noisy rule (security/detect-object-injection). Third-party code
        # the project ships but does not author is not the project's to fix, and
        # the DEPENDENCY scanners already cover that surface by version, which is
        # the actionable form. Matched at any depth, like generated bytecode.
        # #1578 moved this class out of `_is_run_artifact_path` into
        # `_vendored_segment`, which returns the NAME that matched so the drop
        # can be disclosed per segment instead of vanishing into an aggregate.
        for p in ("vendor/assets/javascripts/jquery.payment.js",
                  "core/vendor/assets/javascripts/jsuri.js",
                  "node_modules/lodash/lodash.js",
                  "ui/node_modules/x/y.js",
                  "third_party/zlib/deflate.c",
                  "bower_components/a/b.js"):
            self.assertIsNotNone(it._vendored_segment(p), p)

    def test_vendor_matches_only_as_a_path_segment(self):
        # Conservative by design: a project file whose NAME contains "vendor",
        # or a legitimate app directory like `app/models/vendors/`, is real
        # source and must stay reviewable. Only the conventional dependency
        # directories, and only as a full path segment.
        for p in ("app/models/vendor.rb", "lib/vendor_sync.rb",
                  "app/models/vendors/invoice.rb",   # plural: not a dep dir
                  "spec/vendor_spec.rb", "src/node_modules_helper.js"):
            self.assertIsNone(it._vendored_segment(p), p)

    def test_a_vendored_finding_is_dropped_at_ingest(self):
        # End-to-end through the real ingest path, not just the predicate.
        with tempfile.TemporaryDirectory() as d:
            sarif = {"runs": [{"tool": {"driver": {"name": "semgrep"}},
                               "results": [
                {"ruleId": "r1", "level": "error",
                 "message": {"text": "vendored"},
                 "locations": [{"physicalLocation": {
                     "artifactLocation": {"uri": "vendor/assets/j.js"},
                     "region": {"startLine": 1}}}]},
                {"ruleId": "r1", "level": "error",
                 "message": {"text": "ours"},
                 "locations": [{"physicalLocation": {
                     "artifactLocation": {"uri": "app/models/order.rb"},
                     "region": {"startLine": 2}}}]}]}]}
            with open(os.path.join(d, "semgrep.sarif"), "w", encoding="utf-8") as fh:
                json.dump(sarif, fh)
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                out = it.ingest_dir(d, "g1")
            files = [(f.get("location") or {}).get("file") for f in out]
            self.assertEqual(files, ["app/models/order.rb"],
                             "the vendored finding should not survive ingest")
            self.assertIn("vendored dependencies (vendor: 1)", err.getvalue())

    def test_own_artifacts_and_bytecode_are_not_source(self):
        # #run10 D1: 16 of 54 rejected tool findings were located in things that
        # are not project source. `.panopticon/` is the compounding one -- gitleaks
        # flagged a private-key inside a PREVIOUS run's report-discarded.json, so
        # each run re-adjudicated the last run's rejections and the noise grew run
        # over run.
        for p in (".panopticon/claude-redteam-20260825-report-discarded.json",
                  ".panopticon/runs/tag/tools/gitleaks.sarif",
                  "tests/__pycache__/test_redact.cpython-314.pyc",
                  "skill/scripts/__pycache__/driver.cpython-314.pyc",
                  "a/b/c.pyc", "x.pyo"):
            self.assertTrue(it._is_run_artifact_path(p), p)
        # real source with similar-looking names stays reviewable
        for p in ("skill/scripts/redact.py", "docs/panopticon.md",
                  "tests/test_pycache_helper.py", "src/pycache/mod.py"):
            self.assertFalse(it._is_run_artifact_path(p), p)

    def test_own_artifact_findings_are_pruned_unconditionally(self):
        for kw in ({}, {"include_fixtures": True}):
            with tempfile.TemporaryDirectory() as d:
                with open(os.path.join(d, "gitleaks.sarif"), "w") as fh:
                    json.dump(_sarif_fixture(
                        ".panopticon/claude-redteam-20260825-report-discarded.json"), fh)
                err = io.StringIO()
                with contextlib.redirect_stderr(err):
                    out = it.ingest_dir(d, "g1", **kw)
                self.assertEqual(out, [], "kw=%r" % kw)
                self.assertIn("run-artifact: 1", err.getvalue())


class TestVendoredSuppressionIsDisclosed(unittest.TestCase):
    """#1578 (SEC-G2B): the vendored-path exclusion earns its keep -- 592 of
    solidus's 623 eslint-security messages sat under `vendor/` -- but the
    PROVENANCE-FREE form of it did not.

    It matched seven conventional directory names as a path segment at any
    depth, with no per-item disclosure and no opt-out in any mode, and
    `security_gate.evaluate` reused the same call with the same defaults, so a
    payload under `app/vendor/` was dropped from the merge-blocking CI gate as
    well as from the report. The only signal was an aggregate stderr line that
    named no file, so a real vendored library and an evasion looked identical.

    The suppression stays (report-side) and becomes accountable: each dropped
    finding is attributed to the SEGMENT that dropped it, the counts reach
    `meta.coverage.tools_suppressed`, and a caller that must not lose a finding
    -- the gate under redteam -- asks for them back through `suppressed_out`.

    The verification of the original finding recorded a correction worth
    keeping: the two tests that were cited as proving unconditionality exercise
    the SIBLING classes (`.worktrees/`, `.panopticon/`). The vendored class
    itself was only ever tested in default mode. That test is here.
    """

    def _ingest(self, path, **kw):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "semgrep.sarif"), "w", encoding="utf-8") as fh:
                json.dump(_sarif_fixture(path), fh)
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                out, _disp = it.ingest_dir_detailed(d, "g1", **kw)
            return out, err.getvalue()

    def test_vendored_findings_are_pruned_unconditionally(self):
        # The missing test the verification named: the vendored class in BOTH
        # modes, not just the default one.
        for kw in ({}, {"include_fixtures": True}):
            out, err = self._ingest("app/vendor/patched_auth.rb", **kw)
            self.assertEqual(out, [], "kw=%r" % kw)
            self.assertIn("vendor", err)

    def test_each_suppressed_finding_is_attributed_to_its_segment(self):
        suppressed = []
        out, _err = self._ingest("app/vendor/patched_auth.rb",
                                 suppressed_out=suppressed)
        self.assertEqual(out, [])
        self.assertEqual(len(suppressed), 1)
        self.assertEqual(suppressed[0]["suppressed"], "vendor")
        self.assertEqual((suppressed[0]["location"] or {})["file"],
                         "app/vendor/patched_auth.rb")

    def test_the_stderr_note_names_the_segment_and_the_count(self):
        _out, err = self._ingest("lib/third_party/exec_helper.py")
        self.assertIn("third_party", err)
        self.assertIn("1", err)

    def test_the_other_not_source_classes_are_not_counted_as_vendored(self):
        # Precedence is unchanged: an own artifact containing `vendor` is
        # disclosed under its body-drop reason, never as a dependency guess.
        suppressed = []
        out, _err = self._ingest(".panopticon/runs/t/vendor/old-report.json",
                                 suppressed_out=suppressed)
        self.assertEqual(out, [])
        self.assertEqual([f["suppressed"] for f in suppressed], ["run-artifact"])
        self.assertEqual(
            [it.suppression_class(f["suppressed"]) for f in suppressed],
            ["run-artifact"],
        )

    def test_project_source_is_untouched(self):
        suppressed = []
        out, _err = self._ingest("app/models/order.rb", suppressed_out=suppressed)
        self.assertEqual(len(out), 1)
        self.assertEqual(suppressed, [])
        self.assertNotIn("suppressed", out[0])

    def test_vendored_segment_matches_a_full_segment_only(self):
        self.assertEqual("vendor", it._vendored_segment("app/vendor/j.js"))
        self.assertEqual("node_modules", it._vendored_segment("a/node_modules/b/c.js"))
        for p in ("app/vendors/model.rb", "src/vendor_test.rb", "vendor.js",
                  "app/vendor"):          # the BASENAME never counts
            self.assertIsNone(it._vendored_segment(p), p)


class TestIngestDispositions(unittest.TestCase):
    def _write(self, d, name, content):
        p = os.path.join(d, name)
        with open(p, "wb") as fh:
            fh.write(content if isinstance(content, bytes)
                     else content.encode("utf-8"))
        return p

    def test_ok_empty_and_failed_are_distinguished(self):
        with tempfile.TemporaryDirectory() as d:
            # bandit SARIF with one result -> ok
            sarif = _sarif_fixture("a.py")
            sarif["runs"][0]["tool"]["driver"]["name"] = "bandit"
            sarif["runs"][0]["tool"]["driver"]["rules"] = [{"id": "B105"}]
            sarif["runs"][0]["results"][0].update(
                {"ruleId": "B105", "level": "error", "message": {"text": "x"}})
            self._write(d, "bandit.sarif", _json.dumps(sarif))
            # valid SARIF, zero results -> empty
            empty = _sarif_fixture("a.py")
            empty["runs"][0]["tool"]["driver"]["name"] = "gitleaks"
            empty["runs"][0]["results"] = []
            self._write(d, "gitleaks.sarif", _json.dumps(empty))
            # 0-byte file -> failed
            self._write(d, "semgrep.sarif", b"")
            # unparseable -> failed
            self._write(d, "trivy.sarif", b"{not json")

            findings, disp = it.ingest_dir_detailed(d, "g1")

        self.assertEqual(disp["bandit"]["status"], "ok")
        self.assertGreaterEqual(disp["bandit"]["findings"], 1)
        self.assertEqual(disp["gitleaks"]["status"], "empty")
        self.assertEqual(disp["gitleaks"]["findings"], 0)
        self.assertEqual(disp["semgrep"]["status"], "failed")
        self.assertIn("empty output file", disp["semgrep"]["reason"])
        self.assertEqual(disp["trivy"]["status"], "failed")
        self.assertIn("unparseable", disp["trivy"]["reason"])

    def test_a_scanner_output_nested_past_the_bound_fails_by_name_and_spares_the_rest(self):
        """#2959 (M4): 100,000 levels used to surface as `unparseable: maximum recursion depth
        exceeded`, a RecursionError text that varied by interpreter. It now fails on the depth bound
        by name, and the tool beside it keeps its finding."""
        with tempfile.TemporaryDirectory() as d:
            sarif = _sarif_fixture("a.py")
            sarif["runs"][0]["tool"]["driver"]["name"] = "bandit"
            sarif["runs"][0]["tool"]["driver"]["rules"] = [{"id": "B105"}]
            sarif["runs"][0]["results"][0].update(
                {"ruleId": "B105", "level": "error", "message": {"text": "x"}})
            self._write(d, "bandit.sarif", _json.dumps(sarif))
            deep = _json.dumps(_sarif_fixture("a.py"))[:-1] + ', "deep": %s}' % ("[" * 100_000 + "]" * 100_000)
            self._write(d, "trivy.sarif", deep)
            _findings, disp = it.ingest_dir_detailed(d, "g1")
        self.assertEqual(disp["bandit"]["status"], "ok")
        self.assertGreaterEqual(disp["bandit"]["findings"], 1)
        self.assertEqual(disp["trivy"]["status"], "failed")
        self.assertIn("unparseable: nested deeper than 64 levels", disp["trivy"]["reason"])

    def test_no_registered_adapter_is_failed(self):
        with tempfile.TemporaryDirectory() as d:
            self._write(d, "notatool.json", b"{}")
            _findings, disp = it.ingest_dir_detailed(d, "g1")
        self.assertEqual(disp["notatool"]["status"], "failed")
        self.assertIn("no registered adapter", disp["notatool"]["reason"])

    def test_empty_message_exception_does_not_crash_disposition_reason(self):
        # An adapter that raises with an EMPTY str(e) (e.g. a bare
        # ValueError("")) must still be tolerated: "".splitlines() == [],
        # so a naive str(e).splitlines()[0] raises IndexError from inside
        # the except handler itself, turning a supposed-to-be-tolerant skip
        # into a hard crash. Registers a real (if fake) adapter into
        # scripts.tools.ADAPTERS rather than mocking ingest_dir_detailed
        # itself, so the real except-handler code under test still runs.

        class _EmptyMessageAdapter:
            def parse(self, raw, group):
                raise ValueError("")

        with tempfile.TemporaryDirectory() as d:
            self._write(d, "emptymsgtool.sarif", b'{"x": 1}')
            with patch.dict(tools_mod.ADAPTERS,
                             {"emptymsgtool": _EmptyMessageAdapter()}):
                findings, disp = it.ingest_dir_detailed(d, "g1")  # must not raise

        self.assertEqual(findings, [])
        self.assertEqual(disp["emptymsgtool"]["status"], "failed")
        self.assertTrue(disp["emptymsgtool"]["reason"].startswith("unparseable:"))

    def test_ingest_dir_wrapper_returns_only_findings(self):
        with tempfile.TemporaryDirectory() as d:
            out = it.ingest_dir(d, "g1")
        self.assertEqual(out, [])  # unchanged contract: a bare list

    def test_ingest_strips_ansi_progress_preamble(self):
        # A tool (e.g. pip-audit's progress spinner) decorates its stdout with
        # ANSI CSI sequences before the JSON. The CSI introducer '\x1b[' must
        # not fool the first-JSON-token scan (its '[' would otherwise win).
        payload = {
            "dependencies": [
                {"name": "requests", "version": "2.0.0",
                 "vulns": [{"id": "PYSEC-0000-1", "description": "x",
                            "fix_versions": ["2.1"],
                            "aliases": ["CVE-0000-0001"]}]},
            ],
            "fixes": [],
        }
        ansi = b"\x1b[?25l\x1b[32m-\x1b[0m Collecting inputs\r\x1b[2K"
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "pip-audit.json"), "wb") as fh:
                fh.write(ansi + json.dumps(payload).encode())
            findings = it.ingest_dir(d, "g1", include_fixtures=True)
        self.assertTrue(findings)
        self.assertEqual(first(findings)["citations"]["cve"], ["CVE-0000-0001"])


class TestTwoCapturesForOneAdapter(unittest.TestCase):
    """#3780: dispositions are keyed by the capture's stem, and each file assigned its
    own. With `bandit.json` and `bandit.sarif` both present the one read last won: a
    clean capture overwrote the record of a failed one. The runner writes one output
    per adapter, so a second capture is not this run's and which is the scan cannot be
    told: the adapter's disposition is `failed`, whatever each file holds."""

    FAILED = b"{not json"

    @staticmethod
    def _sarif(tool, results):
        doc = _sarif_fixture("a.py")
        run = only(doc["runs"], "run")
        run["tool"]["driver"]["name"] = tool
        run["tool"]["driver"]["rules"] = [{"id": "B105"}]
        result = dict(only(run["results"], "result"), ruleId="B105", level="error",
                      message={"text": "x"})
        run["results"] = [dict(result) for _ in range(results)]
        return _json.dumps(doc).encode("utf-8")

    def _ingest(self, captures, names=None):
        """Ingest a directory holding `captures`, listed in the order of `names`."""
        with tempfile.TemporaryDirectory() as d:
            for name, payload in captures.items():
                with open(os.path.join(d, name), "wb") as fh:
                    fh.write(payload)
            listing = None if names is None else it.ToolsListing(tuple(names), None)
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                found, dispositions = it.ingest_dir_detailed(d, "g", listing=listing)
        return found, dispositions, err.getvalue()

    def test_a_clean_capture_does_not_overwrite_a_failed_one(self):
        captures = {"bandit.json": self.FAILED, "bandit.sarif": self._sarif("bandit", 0)}
        for names in (["bandit.json", "bandit.sarif"], ["bandit.sarif", "bandit.json"]):
            with self.subTest(order=names):
                _found, dispositions, err = self._ingest(captures, names)
                self.assertEqual(["bandit"], sorted(dispositions))
                self.assertEqual("failed", dispositions["bandit"]["status"])
                self.assertEqual("more than one capture for one adapter: bandit.json, bandit.sarif",
                                 dispositions["bandit"]["reason"])
                self.assertIn("bandit.json", err)
                self.assertIn("bandit.sarif", err)

    def test_two_clean_captures_are_a_failure_too(self):
        captures = {"bandit.json": self._sarif("bandit", 0),
                    "bandit.sarif": self._sarif("bandit", 0)}
        for names in (["bandit.json", "bandit.sarif"], ["bandit.sarif", "bandit.json"]):
            with self.subTest(order=names):
                _found, dispositions, _err = self._ingest(captures, names)
                self.assertEqual(
                    {"bandit": {"status": "failed", "findings": 0, "reason":
                                "more than one capture for one adapter: bandit.json, bandit.sarif"}},
                    dispositions)

    def test_the_findings_of_every_capture_that_parsed_are_kept(self):
        captures = {"bandit.json": self._sarif("bandit", 2),
                    "bandit.sarif": self._sarif("bandit", 1)}
        for names in (["bandit.json", "bandit.sarif"], ["bandit.sarif", "bandit.json"]):
            with self.subTest(order=names):
                found, dispositions, _err = self._ingest(captures, names)
                self.assertEqual(3, len(found))
                self.assertEqual(("failed", 3), (dispositions["bandit"]["status"],
                                                 dispositions["bandit"]["findings"]))
        found, dispositions, _err = self._ingest(
            {"bandit.json": self.FAILED, "bandit.sarif": self._sarif("bandit", 2)})
        self.assertEqual(2, len(found))
        self.assertEqual(("failed", 2), (dispositions["bandit"]["status"],
                                         dispositions["bandit"]["findings"]))

    def test_three_captures_are_all_named(self):
        captures = {"bandit.json": self.FAILED, "bandit.sarif": self._sarif("bandit", 0),
                    "bandit.txt": b"x"}
        _found, dispositions, _err = self._ingest(
            captures, ["bandit.txt", "bandit.sarif", "bandit.json"])
        self.assertEqual("more than one capture for one adapter: bandit.json, bandit.sarif, bandit.txt",
                         dispositions["bandit"]["reason"])

    def test_one_capture_per_adapter_is_untouched(self):
        captures = {"bandit.sarif": self._sarif("bandit", 1),
                    "gitleaks.sarif": self._sarif("gitleaks", 0),
                    "semgrep.sarif": self.FAILED}
        found, dispositions, _err = self._ingest(captures)
        self.assertEqual({"bandit": "ok", "gitleaks": "empty", "semgrep": "failed"},
                         {tool: row["status"] for tool, row in dispositions.items()})
        self.assertNotIn("reason", dispositions["bandit"])
        self.assertIn("unparseable", dispositions["semgrep"]["reason"])
        self.assertEqual(1, len(found))

    def test_a_second_capture_for_one_adapter_leaves_the_others_alone(self):
        captures = {"bandit.json": self._sarif("bandit", 0),
                    "bandit.sarif": self._sarif("bandit", 0),
                    "gitleaks.sarif": self._sarif("gitleaks", 0)}
        _found, dispositions, _err = self._ingest(captures)
        self.assertEqual({"bandit": "failed", "gitleaks": "empty"},
                         {tool: row["status"] for tool, row in dispositions.items()})

    def test_the_other_facts_of_a_capture_do_not_outlive_the_failure(self):
        """`failed` carries a status, a count and a reason, as every other failure
        does: no file coverage or cap count that would read as a completed scan."""
        _found, dispositions, _err = self._ingest(
            {"bandit.json": self._sarif("bandit", 1), "bandit.sarif": self._sarif("bandit", 1)})
        self.assertEqual({"status", "findings", "reason"}, set(dispositions["bandit"]))
        # osv-scanner's record carries its file coverage; one capture of it still does.
        osv = _json.dumps({"results": [{"source": {"path": "/src/poetry.lock"}, "packages": [
            {"package": {"name": "p", "version": "1.0", "ecosystem": "PyPI"},
             "vulnerabilities": [{"id": "GHSA-aaaa-0001", "summary": "s"}], "groups": []}]}]}
                          ).encode("utf-8")
        _found, alone, _err = self._ingest({"osv-scanner.json": osv})
        self.assertIn("file_coverage", alone["osv-scanner"])
        for names in (["osv-scanner.json", "osv-scanner.sarif"],
                      ["osv-scanner.sarif", "osv-scanner.json"]):
            _found, both, _err = self._ingest(
                {"osv-scanner.json": osv, "osv-scanner.sarif": osv}, names)
            self.assertEqual({"status", "findings", "reason"}, set(both["osv-scanner"]), names)
            self.assertEqual(("failed", 2), (both["osv-scanner"]["status"],
                                             both["osv-scanner"]["findings"]))

    def test_the_names_are_bounded_and_made_inert(self):
        # A caller's own listing can name more than the two suffixes the directory
        # listing admits, so the reason does not trust there to be two.
        captures = {"bandit.x%02d" % n: b"x" for n in range(40)}
        _found, dispositions, _err = self._ingest(captures, sorted(captures))
        reason = dispositions["bandit"]["reason"]
        self.assertEqual("more than one capture for one adapter: bandit.x00, bandit.x01, "
                         "bandit.x02, bandit.x03 +36 more", reason)
        # A stem is whatever precedes the last dot, so it can carry an escape.
        stem = "ban\x1b[2Jdit"
        _found, dispositions, err = self._ingest({stem + ".json": b"x", stem + ".sarif": b"x"})
        reason = dispositions[stem]["reason"]
        self.assertNotIn("\x1b", reason)
        self.assertIn("\\x1b[2Jdit.json", reason)
        # This change's own line. (The loop's "ingest skip <path>" lines print the path as
        # it is; that is on #3785's list.)
        mine = [line for line in err.splitlines() if "more than one capture" in line]
        self.assertEqual(1, len(mine))
        self.assertNotIn("\x1b", mine[0])

    def test_an_adapter_nobody_registered_is_still_named_once(self):
        _found, dispositions, _err = self._ingest({"nosuch.json": b"{}", "nosuch.sarif": b"{}"})
        self.assertEqual("failed", dispositions["nosuch"]["status"])
        self.assertIn("more than one capture for one adapter", dispositions["nosuch"]["reason"])


class TestAdapterFindingCap(unittest.TestCase):
    """#1236 (OPS-D1B): an adapter's parse() emitted every advisory block with
    no result cap. Filed against bundler-audit, but nothing capped ANY adapter,
    and ingest_dir_detailed is where every adapter's parse() is called -- so the
    bound belongs here, once, rather than in the one adapter that got filed.

    Truncation must never be silent: a dropped tool finding nobody is told about
    is indistinguishable from a clean scan.
    """

    def _results(self, n, level="error"):
        return [{"ruleId": "R%04d" % i, "level": level,
                 "message": {"text": "finding %d" % i},
                 "locations": [{"physicalLocation": {
                     "artifactLocation": {"uri": "src/app.py"},
                     "region": {"startLine": i + 1}}}]}
                for i in range(n)]

    def _ingest(self, results, cap):
        sarif = {"runs": [semgrep_size_stamped(
            {"tool": {"driver": {"name": "semgrep", "rules": []}}, "results": results})]}
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "semgrep.sarif"), "w") as fh:
                json.dump(sarif, fh)
            with patch.object(it, "MAX_ADAPTER_FINDINGS", cap), \
                 contextlib.redirect_stderr(io.StringIO()) as err:
                findings, disp = it.ingest_dir_detailed(d, "g1")
        return findings, disp, err.getvalue()

    def test_an_adapter_under_the_cap_is_untouched(self):
        findings, disp, err = self._ingest(self._results(3), cap=10)
        self.assertEqual(len(findings), 3)
        self.assertNotIn("truncated", disp["semgrep"])
        self.assertEqual(err, "")

    def test_an_oversized_adapter_is_capped(self):
        findings, _disp, _err = self._ingest(self._results(25), cap=10)
        self.assertEqual(len(findings), 10)

    def test_the_truncation_is_disclosed_in_the_disposition(self):
        _findings, disp, _err = self._ingest(self._results(25), cap=10)
        self.assertEqual(disp["semgrep"]["truncated"], 15)
        # `findings` stays the RAW count, so a report can read 25 seen / 10 kept.
        self.assertEqual(disp["semgrep"]["findings"], 25)

    def test_the_truncation_is_loud_on_stderr(self):
        _findings, _disp, err = self._ingest(self._results(25), cap=10)
        self.assertIn("semgrep", err)
        self.assertIn("25", err)

    def test_the_cap_keeps_the_most_severe(self):
        # Dropping the one CRITICAL to keep ten notes would be worse than not
        # capping at all.
        results = self._results(20, level="note")
        results.append({"ruleId": "BAD", "level": "error",
                        "message": {"text": "the serious one"},
                        "locations": [{"physicalLocation": {
                            "artifactLocation": {"uri": "src/app.py"},
                            "region": {"startLine": 99}}}]})
        findings, _disp, _err = self._ingest(results, cap=3)
        self.assertIn("the serious one", " ".join(f["title"] for f in findings))

    def test_the_default_cap_is_not_reachable_by_an_ordinary_scan(self):
        # A bound that fires on a normal repo would silently degrade every run.
        self.assertGreaterEqual(it.MAX_ADAPTER_FINDINGS, 1000)

    def test_the_cap_runs_after_the_exclusion_filter(self):
        # #1741: a target that plants noise under an excluded path must not be
        # able to evict real project findings from the cap. Raw yield =
        # MAX_ADAPTER_FINDINGS + 50; the first 100 (highest severity) sit under
        # a fixture-corpus dir and a vendored dir, the rest are real,
        # lower-severity project findings. Capping the RAW list (the old,
        # buggy order) sorts the 100 excluded findings to the front by
        # severity and keeps the first 1900 of the 1950 real ones, silently
        # evicting the last 50 real findings before the filter ever sees them.
        # Filtering first means the excluded 100 never compete for the cap, so
        # all 1950 real findings survive untouched (well under the cap).
        cap = it.MAX_ADAPTER_FINDINGS
        noise = [{"ruleId": "NOISE%04d" % i, "level": "error",
                 "message": {"text": "planted noise %d" % i},
                 "locations": [{"physicalLocation": {
                     "artifactLocation": {"uri": (
                         "tests/fixtures/corpus/n%d.py" % i if i < 50
                         else "vendor/lib/n%d.py" % i)},
                     "region": {"startLine": i + 1}}}]}
                 for i in range(100)]
        real = self._results(cap + 50 - 100, level="note")
        findings, disp, err = self._ingest(noise + real, cap=cap)
        self.assertEqual(len(findings), len(real))
        self.assertTrue(all(f["title"].startswith("finding ") for f in findings))
        # Raw yield is unaffected by the reorder -- still the adapter's true
        # pre-filter, pre-cap count.
        self.assertEqual(disp["semgrep"]["findings"], len(noise) + len(real))
        # Nothing was capped: the 1950 real findings fit comfortably under the
        # cap once the 100 excluded ones are out of contention.
        self.assertNotIn("truncated", disp["semgrep"])
        # The 100 planted findings are accounted for as excluded, not silently
        # lost to the cap.
        self.assertIn("excluded 100", err)

    def test_the_cap_notice_names_the_post_filter_count(self):
        # #1741: when the exclusion filter removes some of an adapter's raw
        # yield and what remains STILL exceeds the cap, the stderr note and
        # disposition['truncated'] must describe the post-filter total, never
        # the raw (pre-filter) one -- otherwise "kept N of M" names an M that
        # was never really in contention.
        noise = [{"ruleId": "NOISE%d" % i, "level": "error",
                 "message": {"text": "planted noise %d" % i},
                 "locations": [{"physicalLocation": {
                     "artifactLocation": {"uri": "vendor/lib/n%d.py" % i},
                     "region": {"startLine": i + 1}}}]}
                 for i in range(3)]
        real = self._results(10, level="note")
        findings, disp, err = self._ingest(noise + real, cap=5)
        self.assertEqual(len(findings), 5)
        # 13 raw, 3 excluded, 10 survive the filter, 5 of those are kept: the
        # cap dropped 5 (10 - 5), not 8 (13 - 5).
        self.assertEqual(disp["semgrep"]["truncated"], 5)
        self.assertEqual(disp["semgrep"]["findings"], 13)  # raw_count, unchanged
        self.assertIn("10", err)      # the post-filter total the cap saw
        self.assertNotIn("13", err)   # never the pre-filter (raw) total


class TestVirtualenvExclusion(unittest.TestCase):
    """#1638 P09 (D8): a virtualenv is vendored code -- drop it on the tool axis.

    Run-13: 58 bandit findings under `.venv/` survived ingestion and bought 46
    of 128 tool-advisor dispatches (35.9%), returning 2 confirmations against 32
    rejections and 12 not-material. Metadata first (`pyvenv.cfg`, which every
    creator writes -- venv, virtualenv, uv, pipenv, poetry-in-project), the
    conventional names second.
    """

    def _venv(self, root, rel, shape=True):
        """Plant a real venv at <root>/<rel>: the marker AND an interpreter.

        #1839: the marker alone is one file the reviewed repository can commit,
        so it no longer marks anything by itself; `shape=False` plants that bare
        form, which must prune nothing.
        """
        os.makedirs(os.path.join(root, rel), exist_ok=True)
        with open(os.path.join(root, rel, "pyvenv.cfg"), "w", encoding="utf-8") as fh:
            fh.write("home = /usr/bin\nversion = 3.12.0\n")
        if shape:
            os.makedirs(os.path.join(root, rel, "bin"), exist_ok=True)
            with open(os.path.join(root, rel, "bin", "python"), "w") as fh:
                fh.write("")

    def test_conventional_venv_paths_drop_without_any_tree_to_stat(self):
        # The name fallback: ingest reads SARIF paths and may have no target
        # root at all (the CI gate points at a temp dir of artifacts). #1740
        # moved it out of the silent predicate into the DISCLOSED one -- the
        # finding is still dropped, and now it says which name dropped it.
        for p in (".venv/lib/python3.12/site-packages/x.py",
                  "venv/lib/python3.11/site-packages/requests/api.py",
                  "venv/bin/rst2html.py",
                  "tools/.venv/lib/python3.12/site-packages/y.py",
                  "build/site-packages/z.py"):
            self.assertFalse(it._is_run_artifact_path(p), p)
            self.assertIsNotNone(it._venv_name_segment(p), p)

    def test_metadata_marks_a_venv_with_an_unconventional_name(self):
        # `python -m venv env` is as common as `.venv`; only pyvenv.cfg knows.
        # #1839: the marker rule moved out of `_is_run_artifact_path` into the
        # DISCLOSED channel, so the question is now which directory it names.
        with tempfile.TemporaryDirectory() as root:
            self._venv(root, "env")
            p = "env/lib/python3.12/parser.py"
            self.assertFalse(it._is_run_artifact_path(p))          # never silent now
            self.assertIsNone(it._marker_venv_segment(p))          # no root: no claim
            self.assertEqual(it._marker_venv_segment(p, root),
                             it.MARKER_VENV_PREFIX + "env")        # marker + shape
            # ...and the bare marker on its own is not an environment (#1839).
            self._venv(root, "claim", shape=False)
            self.assertIsNone(it._marker_venv_segment("claim/app.py", root))

    def test_name_fallback_applies_even_when_the_tree_says_nothing(self):
        # D8's accepted trade-off: a `venv/` with no marker is excluded anyway.
        # #1740: excluded from the report, DISCLOSED to the gate -- the tree
        # said nothing, so only the name justifies the drop.
        with tempfile.TemporaryDirectory() as root:
            os.makedirs(os.path.join(root, "venv"))
            self.assertFalse(it._is_run_artifact_path("venv/app.py"))
            self.assertIsNone(it._marker_venv_segment("venv/app.py", root))
            self.assertEqual(it._venv_name_segment("venv/app.py"), "venv")

    def test_the_name_matches_a_segment_never_a_substring(self):
        with tempfile.TemporaryDirectory() as root:
            for p in ("src/venvutils.py", "app/environments/prod.py",
                      "convenience/helpers.py", "venv_tools/build.py",
                      "docs/venv.md", "scripts/make-venv.sh"):
                self.assertIsNone(it._marker_venv_segment(p, root), p)
                self.assertFalse(it._is_run_artifact_path(p), p)

    def test_a_planted_marker_does_not_poison_the_whole_tree(self):
        # The marker is <dir>/pyvenv.cfg and <dir> must be an ANCESTOR of the
        # finding: a fixture file elsewhere cannot mark a sibling as vendored.
        with tempfile.TemporaryDirectory() as root:
            self._venv(root, os.path.join("tests", "fixtures"))
            for p in ("src/app.py", "tests/test_app.py", "skill/scripts/x.py"):
                self.assertIsNone(it._marker_venv_segment(p, root), p)
                self.assertFalse(it._is_run_artifact_path(p), p)

    def test_the_marker_lookup_never_resolves_outside_the_root(self):
        with tempfile.TemporaryDirectory() as root:
            cache = {}
            self.assertIsNone(it._marker_venv_segment("../outside/x.py", root, cache))
            # Refused before any stat: no directory was ever looked up (the
            # cache's only entry is the resolved root itself).
            self.assertEqual([k for k in cache if isinstance(k, str)], [])

    def test_external_symlink_marker_cannot_prune_apparent_project_source(self):
        # Both URIs look root-relative. Only the marker reached through the
        # symlink resolves outside the scanned root; the real in-root marker
        # must still prune its finding during the public ingest operation.
        with tempfile.TemporaryDirectory() as root, \
                tempfile.TemporaryDirectory() as outside:
            os.makedirs(os.path.join(root, "app", "installed"))
            self._venv(root, "app/installed")
            self._venv(outside, ".")
            os.symlink(outside, os.path.join(root, "app", "linked"))
            tools_dir = os.path.join(root, ".panopticon", "runs", "t", "tools")
            os.makedirs(tools_dir)
            sarif = _sarif_fixture("app/linked/auth.py")
            in_root = _sarif_fixture("app/installed/auth.py")
            self.assertEqual(len(sarif["runs"]), 1)
            self.assertEqual(len(in_root["runs"]), 1)
            sarif["runs"][0]["results"].extend(
                in_root["runs"][0]["results"])
            with open(os.path.join(tools_dir, "semgrep.sarif"), "w",
                      encoding="utf-8") as fh:
                json.dump(sarif, fh)
            suppressed = []
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                findings, dispositions = it.ingest_dir_detailed(
                    tools_dir, "g1", target_root=root, suppressed_out=suppressed)
        self.assertEqual(dispositions["semgrep"], {"status": "ok", "findings": 2})
        self.assertEqual([f["location"]["file"] for f in findings],
                         ["app/linked/auth.py"])
        # #1839: the in-root marker still prunes, and now says which directory.
        self.assertEqual([f["suppressed"] for f in suppressed],
                         [it.MARKER_VENV_PREFIX + "app/installed"])
        self.assertIn("app/installed", err.getvalue())

    def test_marker_lookups_are_cached_per_directory(self):
        with tempfile.TemporaryDirectory() as root:
            cache = {"lib": True}          # seeded; nothing on disk
            self.assertEqual(it._marker_venv_segment("lib/x.py", root, cache),
                             it.MARKER_VENV_PREFIX + "lib")
            fresh = {}
            self._venv(root, "env")
            self.assertEqual(it._marker_venv_segment("env/a/b.py", root, fresh),
                             it.MARKER_VENV_PREFIX + "env")
            self.assertTrue(fresh["env"])
            self.assertNotIn("env/a", fresh)         # short-circuits at the hit

    def test_the_root_is_resolved_once_per_ingest_run(self):
        # #1638 P09 F6: `realpath` ran once per FINDING (and again per ancestor
        # inside the marker check). It is memoized in the same per-run cache the
        # directory lookups use, under a key no relative path can collide with.
        with tempfile.TemporaryDirectory() as root:
            self._venv(root, "env")
            cache = {}
            with patch.object(it.os.path, "realpath",
                              side_effect=os.path.realpath) as rp:
                for i in range(5):
                    it._marker_venv_segment("env/lib/m%d.py" % i, root, cache)
            root_calls = [c for c in rp.call_args_list
                          if c.args and c.args[0] == root]
            self.assertEqual(len(root_calls), 1,
                             "the root was re-resolved per finding: %r"
                             % (rp.call_args_list,))

    def test_both_virtualenv_layouts_drop_on_their_marker(self):
        # stdlib `python -m venv venv` and pipenv/poetry in-project `.venv`.
        with tempfile.TemporaryDirectory() as root:
            self._venv(root, "venv")
            self._venv(root, ".venv")
            for spelling in ("venv", ".venv"):
                self.assertEqual(
                    it._marker_venv_segment(
                        "%s/lib/python3.12/site-packages/urllib3/util/ssl_.py"
                        % spelling, root),
                    it.MARKER_VENV_PREFIX + spelling)

    def test_venv_findings_are_dropped_at_ingest_in_every_mode(self):
        # End-to-end: the target root is the parent of the `.panopticon` tree
        # the tools dir lives in, so every ingest site resolves the same root.
        for kw in ({}, {"include_fixtures": True}):
            with tempfile.TemporaryDirectory() as root:
                self._venv(root, "env")
                tools_dir = os.path.join(root, ".panopticon", "runs", "t", "tools")
                os.makedirs(tools_dir)
                with open(os.path.join(tools_dir, "bandit.sarif"), "w") as fh:
                    json.dump(_sarif_fixture("env/lib/python3.12/site.py"), fh)
                err = io.StringIO()
                with contextlib.redirect_stderr(err):
                    out = it.ingest_dir(tools_dir, "g1", **kw)
                self.assertEqual(out, [], "kw=%r" % kw)
                self.assertIn("virtualenv", err.getvalue())

    def test_an_explicit_target_root_is_honored(self):
        with tempfile.TemporaryDirectory() as root, \
                tempfile.TemporaryDirectory() as tools_dir:
            self._venv(root, "env")
            with open(os.path.join(tools_dir, "bandit.sarif"), "w") as fh:
                json.dump(_sarif_fixture("env/lib/python3.12/site.py"), fh)
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(it.ingest_dir(tools_dir, "g1", target_root=root), [])
                kept = it.ingest_dir(tools_dir, "g1")   # no root anywhere: kept
            self.assertEqual([(f.get("location") or {}).get("file") for f in kept],
                             ["env/lib/python3.12/site.py"])

    def test_project_source_beside_a_venv_survives_ingest(self):
        with tempfile.TemporaryDirectory() as root:
            self._venv(root, ".venv")
            tools_dir = os.path.join(root, ".panopticon", "tools")
            os.makedirs(tools_dir)
            sarif = _sarif_fixture(".venv/lib/python3.12/site-packages/dep.py")
            sarif["runs"][0]["results"].append(
                {"ruleId": "r1", "level": "error", "message": {"text": "ours"},
                 "locations": [{"physicalLocation": {
                     "artifactLocation": {"uri": "src/app.py"},
                     "region": {"startLine": 2}}}]})
            with open(os.path.join(tools_dir, "bandit.sarif"), "w") as fh:
                json.dump(sarif, fh)
            with contextlib.redirect_stderr(io.StringIO()):
                out = it.ingest_dir(tools_dir, "g1")
            self.assertEqual([(f.get("location") or {}).get("file") for f in out],
                             ["src/app.py"])

    def test_the_root_is_the_nearest_artifact_dir_not_the_outermost(self):
        # A target that itself lives under a `.panopticon` path (a checkout at
        # `/x/.panopticon/repo`) must still resolve to the target, not to `/x`:
        # the tools dir is always `<target>/.panopticon/...`, so the LAST
        # segment is the run's, and an earlier one belongs to the path above it.
        self.assertEqual(
            it._target_root_for("/x/.panopticon/repo/.panopticon/runs/t/tools"),
            "/x/.panopticon/repo")
        self.assertEqual(it._target_root_for("/repo/.panopticon/tools"), "/repo")
        self.assertIsNone(it._target_root_for("/tmp/ci-artifacts/tools"))


class TestRedactedCaptureStillIngests(unittest.TestCase):
    """#1639 P11 ruling 3: the capture-time redaction pass must cost the tool
    axis nothing it uses. Ingest reads `message.text` (title), `ruleId` and
    `locations[].physicalLocation` (rule + location) -- the tool-advisor round
    needs those, never the secret -- so a redacted gitleaks SARIF has to ingest
    exactly as the unredacted one did, minus the credential.

    Gitleaks' OWN sarif writer puts the secret in `region.snippet.text` and
    builds the message from the rule id and the file, but the fixture plants it
    in BOTH: the choke point must not depend on which field a scanner chose,
    and no adapter reads `snippet` today (so this pins the masking, not a
    parse).
    """

    MARKER = "ghp_" + "INGEST" + "B" * 30

    def _sarif(self, secret):
        return {"runs": [{
            "tool": {"driver": {"name": "gitleaks", "rules": [
                {"id": "github-pat", "properties": {"tags": ["CWE-798"]}}]}},
            "results": [{
                "ruleId": "github-pat", "level": "error",
                "message": {"text": "github-pat has detected secret %s" % secret},
                "locations": [{"physicalLocation": {
                    "artifactLocation": {"uri": "app/settings.py"},
                    "region": {"startLine": 7, "endLine": 7,
                               "snippet": {"text": "TOKEN = '%s'" % secret}}}}],
            }]}]}

    def test_rule_and_location_survive_the_capture_redaction(self):
        import scripts.tool_capture as tc
        raw = _json.dumps(self._sarif(self.MARKER)).encode("utf-8")
        redacted = tc._redact_capture("gitleaks", raw)
        self.assertNotIn(self.MARKER.encode(), redacted)

        doc = _json.loads(redacted)
        res = only(first(doc["runs"], "run")["results"], "result")
        phys = only(res["locations"], "location")["physicalLocation"]
        # Structure is untouched: only token-shaped substrings inside strings move.
        self.assertEqual(res["ruleId"], "github-pat")
        self.assertEqual(res["level"], "error")
        self.assertEqual(phys["artifactLocation"]["uri"], "app/settings.py")
        self.assertEqual(phys["region"]["startLine"], 7)
        # Both secret-bearing fields are masked, snippet included.
        self.assertIn("[REDACTED_TOKEN]", res["message"]["text"])
        self.assertIn("[REDACTED_TOKEN]", phys["region"]["snippet"]["text"])

        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "gitleaks.sarif"), "wb") as fh:
                fh.write(redacted)
            with contextlib.redirect_stderr(io.StringIO()):
                out = it.ingest_dir(d, "g1")
        self.assertEqual(len(out), 1, out)
        f = first(out)
        self.assertEqual(f["tool_evidence"]["rule_id"], "github-pat")
        self.assertEqual(f["location"], {"file": "app/settings.py", "line_start": 7})
        self.assertEqual(f["source"], "tool:gitleaks")
        self.assertEqual(f["severity"], "HIGH")
        self.assertIn("CWE-798", f["citations"]["cwe"])
        self.assertIn("[REDACTED_TOKEN]", f["title"])
        self.assertNotIn(self.MARKER, f["title"])

    def test_the_same_finding_ingests_identically_before_redaction(self):
        """Non-vacuity: rule, location, severity and citations above are what
        the UNREDACTED capture yields too, so the assertions pin survival
        rather than describing a finding redaction happened to reshape."""
        import scripts.tool_capture as tc
        raw = _json.dumps(self._sarif(self.MARKER)).encode("utf-8")
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "gitleaks.sarif"), "wb") as fh:
                fh.write(raw)
            with contextlib.redirect_stderr(io.StringIO()):
                plain = first(it.ingest_dir(d, "g1"))
            with open(os.path.join(d, "gitleaks.sarif"), "wb") as fh:
                fh.write(tc._redact_capture("gitleaks", raw))
            with contextlib.redirect_stderr(io.StringIO()):
                masked = first(it.ingest_dir(d, "g1"))
        for key in ("tool_evidence", "location", "source", "severity",
                    "citations", "category", "confidence"):
            self.assertEqual(plain[key], masked[key], key)
        self.assertIn(self.MARKER, plain["title"])       # the hole this closes
        self.assertNotIn(self.MARKER, masked["title"])



class TestACaptureThatIsNotARegularFile(unittest.TestCase):
    """#3854: the ingest opened a capture before its byte cap applied, and `open()`
    on a FIFO with no writer never returns. One planted capture stalled standalone
    synthesis with no outcome. A capture is now opened without blocking and through
    no link, and anything but a regular file fails with a named reason."""

    SECONDS = 20
    OSV_EMPTY = b'{"results": []}'

    def _within_the_time(self, call, fifo=None):
        """`call()`'s result. Fails when it has not returned in `SECONDS`, and then
        lets a reader that waits on `fifo` go, so no thread outlives the test."""
        import threading
        box = {}

        def run():
            try:
                box["result"] = call()
            except BaseException as raised:      # noqa: BLE001 - handed to the test
                box["raised"] = raised

        thread = threading.Thread(target=run, daemon=True)
        thread.start()
        thread.join(self.SECONDS)
        waiting = thread.is_alive()
        if waiting and fifo is not None:
            # A writer lets the blocked `open()` return; closing it is end of file.
            os.close(os.open(fifo, os.O_WRONLY | os.O_NONBLOCK))
            thread.join(self.SECONDS)
        self.assertFalse(waiting, "still waiting on the capture after %d s" % self.SECONDS)
        if "raised" in box:
            raise box["raised"]
        return box["result"]

    def _make(self, directory, kind, name="osv-scanner.json"):
        """A capture of `kind` in `directory`. Returns (its path, the FIFO to release)."""
        path = os.path.join(directory, name)
        other = os.path.join(directory, "elsewhere")
        if kind == "a FIFO":
            os.mkfifo(path)
            return path, path
        if kind == "a directory":
            os.mkdir(path)
        elif kind == "a link to a regular capture":
            with open(other, "wb") as fh:
                fh.write(self.OSV_EMPTY)
            os.symlink(other, path)
        elif kind == "a link to a FIFO":
            os.mkfifo(other)
            os.symlink(other, path)
            return path, other
        elif kind == "a link to nothing":
            os.symlink(os.path.join(directory, "absent"), path)
        elif kind == "a link to a device":
            os.symlink("/dev/zero", path)
        else:
            raise AssertionError(kind)
        return path, None

    KINDS = ("a FIFO", "a directory", "a link to a regular capture", "a link to a FIFO",
             "a link to nothing", "a link to a device")

    @unittest.skipUnless(hasattr(os, "mkfifo"), "needs FIFOs")
    def test_each_fails_at_once_with_the_reason_and_the_other_captures_are_read(self):
        for kind in self.KINDS:
            with self.subTest(capture=kind), tempfile.TemporaryDirectory() as d:
                path, fifo = self._make(d, kind)
                with open(os.path.join(d, "trivy.sarif"), "w", encoding="utf-8") as fh:
                    json.dump(SARIF, fh)
                stderr = io.StringIO()
                with contextlib.redirect_stderr(stderr):
                    findings, dispositions = self._within_the_time(
                        lambda d=d: it.ingest_dir_detailed(d, "g1"), fifo)
                self.assertEqual(dispositions["osv-scanner"], {
                    "status": "failed", "findings": 0, "reason": "not a regular file"})
                self.assertEqual(it.NOT_A_REGULAR_FILE, "not a regular file")
                self.assertIn("ingest skip %s: not a regular file" % path, stderr.getvalue())
                self.assertEqual(dispositions["trivy"]["status"], "ok")
                self.assertTrue(findings)
                self.assertEqual(
                    it.lost_required_coverage({"selected": ["osv-scanner"]}, dispositions),
                    {"osv-scanner": {"kind": "unusable", "reason": "not a regular file"}})

    @unittest.skipUnless(hasattr(os, "mkfifo"), "needs FIFOs")
    def test_the_ci_gate_exits_2_in_bounded_time_on_a_fifo(self):
        import scripts.security_gate as gate
        with tempfile.TemporaryDirectory() as d:
            captures = os.path.join(d, "captures")
            os.mkdir(captures)
            _path, fifo = self._make(captures, "a FIFO")
            manifest = os.path.join(d, "manifest.json")
            with open(manifest, "w", encoding="utf-8") as fh:
                json.dump({"selected": ["osv-scanner"], "produced": ["osv-scanner"],
                           "missing": []}, fh)
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = self._within_the_time(
                    lambda: gate.main(["--tools-dir", captures, "--manifest", manifest]), fifo)
            self.assertEqual(code, 2, out.getvalue() + err.getvalue())
            self.assertIn("  - osv-scanner: not a regular file", out.getvalue() + err.getvalue())

    def test_a_regular_capture_is_read_as_it_was(self):
        """The control, and a second name for the same file is still that file."""
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "elsewhere"), "wb") as fh:
                fh.write(self.OSV_EMPTY)
            os.link(os.path.join(d, "elsewhere"), os.path.join(d, "osv-scanner.json"))
            with contextlib.redirect_stderr(io.StringIO()):
                findings, dispositions = self._within_the_time(
                    lambda: it.ingest_dir_detailed(d, "g1"))
            self.assertEqual((findings, dispositions["osv-scanner"]["status"]), ([], "empty"))

    def test_a_capture_one_byte_over_the_cap_is_still_oversize_and_one_at_it_is_read(self):
        from unittest import mock
        for size, status in ((len(self.OSV_EMPTY), "empty"), (len(self.OSV_EMPTY) + 1, "failed")):
            with self.subTest(size=size), tempfile.TemporaryDirectory() as d:
                with open(os.path.join(d, "osv-scanner.json"), "wb") as fh:
                    fh.write(self.OSV_EMPTY + b" " * (size - len(self.OSV_EMPTY)))
                with mock.patch.object(it, "MAX_TOOL_OUTPUT_BYTES", len(self.OSV_EMPTY)), \
                        contextlib.redirect_stderr(io.StringIO()):
                    _findings, dispositions = it.ingest_dir_detailed(d, "g1")
                self.assertEqual(dispositions["osv-scanner"]["status"], status)
                if status == "failed":
                    self.assertEqual(dispositions["osv-scanner"]["reason"],
                                     "oversize: exceeds %d-byte cap" % len(self.OSV_EMPTY))



class TestTheReceiptSelectsTheInputs(unittest.TestCase):
    """#3742 (#3535): the run's receipt, not a file cap, says which captures are read.
    A cap re-added on receipt-named files passed every test."""

    def test_every_name_the_receipt_binds_is_read_however_many(self):
        with tempfile.TemporaryDirectory() as d:
            names = ["scanner-%03d.json" % i for i in range(300)]
            for name in names + ["unbound-%d.json" % i for i in range(5)]:
                with open(os.path.join(d, name), "w", encoding="utf-8") as fh:
                    fh.write("{}")
            unbound = []
            kept = it._output_files(d, allowed_outputs=names, unbound_out=unbound)
        self.assertEqual(sorted(os.path.join(d, n) for n in names), sorted(kept))
        self.assertEqual(["unbound-%d.json" % i for i in range(5)], sorted(unbound))

class TestEveryNameBasedDropIsDisclosed(unittest.TestCase):
    """#1740 (ARC-F2A): #1578 gave ONE name-based drop class a disclosed
    channel; the rest stayed silent.

    `_is_run_artifact_path` dropped any `venv`/`.venv`/`site-packages` segment
    at any depth on the NAME alone -- no `pyvenv.cfg` needed -- and the
    fixture-corpus prune dropped a whole directory tree the same way, both
    invisibly: they fed one aggregate stderr count, never `suppressed_out`, so
    `security_gate --security redteam` re-admitted a payload under
    `app/vendor/` and lost the identical payload under `app/venv/`.

    #1839 moved marker-confirmed virtualenvs into the same disclosed channel.
    #3269 G4 completes it for the scanner's own run artifacts and generated
    bytecode: both remain absent from the report body but now carry stable
    reasons and partition as not gated under redteam. Operator policy
    (`exclude_globs`) is separate: it is excluded and counted, never handed
    back, and outranks every controlled suppression rule.
    """

    def _venv(self, root, rel, shape=True):
        """A virtualenv as a creator leaves one: the marker AND an interpreter.

        #1839: `shape=False` plants the bare marker a target can commit in one
        file, which is not an environment and must not prune anything.
        """
        os.makedirs(os.path.join(root, rel), exist_ok=True)
        with open(os.path.join(root, rel, "pyvenv.cfg"), "w",
                  encoding="utf-8") as fh:
            fh.write("home = /usr/bin\nversion = 3.12.0\n")
        if shape:
            os.makedirs(os.path.join(root, rel, "bin"), exist_ok=True)
            with open(os.path.join(root, rel, "bin", "python"), "w") as fh:
                fh.write("")

    def _ingest(self, path, **kw):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "semgrep.sarif"), "w", encoding="utf-8") as fh:
                json.dump(_sarif_fixture(path), fh)
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                out, _disp = it.ingest_dir_detailed(d, "g1", **kw)
            return out, err.getvalue()

    def test_a_name_only_virtualenv_is_suppressed_not_silent(self):
        for path, segment in (("app/venv/patched_auth.py", "venv"),
                              ("tools/.venv/lib/x.py", ".venv"),
                              ("lib/site-packages/requests/api.py", "site-packages")):
            suppressed = []
            out, err = self._ingest(path, suppressed_out=suppressed)
            self.assertEqual(out, [], path)
            self.assertEqual([f["suppressed"] for f in suppressed], [segment], path)
            self.assertIn(segment, err, path)

    def test_a_marker_confirmed_virtualenv_is_suppressed_not_silent(self):
        # #1839 ruling 2: the drop travels the DISCLOSED channel in both modes,
        # keyed by the directory the marker is in, so `--security redteam` can
        # re-admit a CRITICAL or secret-class finding from it and `standard`
        # keeps the saving while the tally says what it cost. Was
        # `test_a_marker_confirmed_virtualenv_stays_silent`.
        with tempfile.TemporaryDirectory() as root:
            self._venv(root, os.path.join("app", "venv"))
            suppressed = []
            out, err = self._ingest("app/venv/patched_auth.py",
                                    target_root=root, suppressed_out=suppressed)
        self.assertEqual(out, [])
        self.assertEqual([f["suppressed"] for f in suppressed],
                         [it.MARKER_VENV_PREFIX + "app/venv"])
        self.assertEqual([it.suppression_class(f["suppressed"]) for f in suppressed],
                         [it.MARKER_VENV_SEGMENT])
        self.assertIn("app/venv", err)                   # named, per directory
        self.assertNotIn("not project source", err)      # no longer that class

    def test_a_bare_marker_beside_real_source_prunes_nothing_at_ingest(self):
        # #1839 rulings 1 and 3: the planted `src/pyvenv.cfg` that removed `src/`
        # from the SCAN also removed every finding under it from the REPORT, at
        # any depth and in both modes -- the ingest half of the same defect, and
        # the driver's report is the operator-facing surface. A marker with no
        # environment under it is not a virtualenv here either, so the finding is
        # KEPT rather than dropped-and-tallied.
        with tempfile.TemporaryDirectory() as root:
            self._venv(root, "src", shape=False)
            with open(os.path.join(root, "src", "app.py"), "w") as fh:
                fh.write("import os\n")
            suppressed = []
            out, _err = self._ingest("src/app.py", target_root=root,
                                     suppressed_out=suppressed)
        self.assertEqual([(f.get("location") or {}).get("file") for f in out],
                         ["src/app.py"])
        self.assertEqual(suppressed, [])

    def test_a_deep_marker_still_prunes_and_still_says_which_directory(self):
        # The ingest rule is depth-UNBOUNDED, unlike the scan's depth-3 walk, so
        # this is the half no manifest row can disclose: the directory is named
        # by the segment itself.
        with tempfile.TemporaryDirectory() as root:
            self._venv(root, os.path.join("a", "b", "c", "env"))
            suppressed = []
            out, err = self._ingest("a/b/c/env/lib/python3.12/site.py",
                                    target_root=root, suppressed_out=suppressed)
        self.assertEqual(out, [])
        self.assertEqual([f["suppressed"] for f in suppressed],
                         [it.MARKER_VENV_PREFIX + "a/b/c/env"])
        self.assertIn("a/b/c/env", err)

    def test_the_marker_rule_yields_to_the_operators_own_globs(self):
        # #1740 fix round 1 ruling 3, now that this drop is re-admittable: a path
        # the OPERATOR scoped out must be counted as their exclusion, or redteam
        # would hand the gate back the very finding they scoped out of it.
        with tempfile.TemporaryDirectory() as root:
            self._venv(root, "env")
            suppressed, excluded = [], []
            out, _err = self._ingest("env/lib/x.py", target_root=root,
                                     exclude_globs=["env/**"],
                                     suppressed_out=suppressed,
                                     excluded_out=excluded)
        self.assertEqual(out, [])
        self.assertEqual(suppressed, [])
        self.assertEqual([f["excluded"] for f in excluded], ["env/**"])

    def test_the_scan_side_virtualenv_skip_is_tallied_from_the_manifest(self):
        # #1839 (run-14 SEC-1486247143): a virtualenv the RUNNER was told to
        # skip yields no finding for `suppressed_counts` to count, so the tally
        # reads the manifest rows -- the same channel the other three classes
        # use, so the gate line and `meta.coverage.tools_suppressed` show it
        # without a second number beside them. `report-schema.json` used to say
        # this drop "is dropped silently and is not in this tally".
        manifest = {"excluded_dirs": [
            {"path": ".venv", "reason": "pyvenv.cfg", "skipped": True},
            {"path": "env", "reason": "pyvenv.cfg", "skipped": True},
            {"path": "scanned", "reason": "pyvenv.cfg", "skipped": False},
            {"path": "venv", "reason": "name", "skipped": True},
            {"path": "src", "reason": "pyvenv.cfg-without-shape", "skipped": False}]}
        skipped = it.scan_skipped_venvs(manifest)
        self.assertEqual(skipped, {it.MARKER_VENV_SEGMENT: [".venv", "env"],
                                   it.NAME_VENV_SEGMENT: ["venv"]})
        counts = it.suppressed_counts([], skipped)
        self.assertEqual(counts[it.MARKER_VENV_SEGMENT], 2)
        self.assertEqual(it.suppression_class(it.MARKER_VENV_SEGMENT),
                         "virtualenv-by-marker")
        self.assertIn("virtualenv-by-marker", it.SUPPRESSION_CLASSES)

    def test_the_scan_side_tally_joins_the_finding_tally(self):
        # One dict, so the stderr note, the gate line and the report cannot
        # disagree about which classes fired on this run.
        suppressed = [{"suppressed": "vendor"}, {"suppressed": "venv"}]
        counts = it.suppressed_counts(
            suppressed, {it.MARKER_VENV_SEGMENT: [".venv"]})
        self.assertEqual(counts, {"vendor": 1, "venv": 1,
                                  it.MARKER_VENV_SEGMENT: 1})
        self.assertEqual(it.suppressed_counts(suppressed), {"vendor": 1, "venv": 1})

    def test_a_malformed_manifest_row_tallies_nothing(self):
        # The manifest is written into the reviewed tree, so every row is a
        # target-carried input: a bad one costs the row, never the gate.
        for rows in (None, "lots", [None], [{"reason": "pyvenv.cfg"}],
                     [{"path": "", "reason": "pyvenv.cfg", "skipped": True}],
                     [{"path": [".venv"], "reason": "pyvenv.cfg", "skipped": True}]):
            with self.subTest(rows=rows):
                self.assertEqual(it.scan_skipped_venvs({"excluded_dirs": rows}), {})
        self.assertEqual(it.scan_skipped_venvs(None), {})
        self.assertEqual(it.scan_skipped_venvs("lots"), {})

    def test_the_scan_skip_tally_covers_the_name_only_skips_too(self):
        # Review round 1 I4: a bare `mkdir .venv` -- no marker, no shape -- is
        # still skipped by all three scanners under `standard`, and because the
        # scanners never entered it there is no finding for the
        # `virtualenv-by-name` FINDING tally either. So the cheapest lever in the
        # class stayed completely silent while the dearest one was named.
        manifest = {"excluded_dirs": [
            {"path": ".venv", "reason": "pyvenv.cfg", "skipped": True},
            {"path": "venv", "reason": "name", "skipped": True},
            {"path": "tools/.venv", "reason": "name", "skipped": True},
            {"path": "scanned", "reason": "name", "skipped": False},
            {"path": "src", "reason": "pyvenv.cfg-without-shape", "skipped": False}]}
        self.assertEqual(it.scan_skipped_venvs(manifest),
                         {it.MARKER_VENV_SEGMENT: [".venv"],
                          it.NAME_VENV_SEGMENT: ["tools/.venv", "venv"]})
        counts = it.suppressed_counts([], it.scan_skipped_venvs(manifest))
        self.assertEqual(counts, {it.MARKER_VENV_SEGMENT: 1,
                                  it.NAME_VENV_SEGMENT: 2})
        for segment in it.SCAN_SKIP_SEGMENTS:
            self.assertEqual(it.suppression_class(segment), segment)

    def test_a_scan_skip_name_is_bounded_at_the_boundary(self):
        # Review round 1 I3: `tools-manifest.json` is written into the reviewed
        # tree, so every row is a target-carried input -- and this one is printed
        # on the gate's verdict line. Deduplicated BEFORE the cut, so two long
        # distinct names cannot become one row and lose a directory from the count.
        long_a = "a" * 300
        long_b = "a" * 299 + "b"
        manifest = {"excluded_dirs": [
            {"path": long_a, "reason": "name", "skipped": True},
            {"path": long_b, "reason": "name", "skipped": True},
            {"path": long_a, "reason": "name", "skipped": True}]}
        names = it.scan_skipped_venvs(manifest)[it.NAME_VENV_SEGMENT]
        self.assertEqual(len(names), 2)                      # deduped, not merged
        for name in names:
            self.assertLessEqual(len(name), it.SCAN_SKIP_NAME_MAX)
            self.assertTrue(name.endswith("\u2026"), name)    # a MARKED cut

    def test_a_control_character_cannot_leave_the_quotes(self):
        # A name holding `\n` forged a second line that read exactly like a clean
        # gate verdict; an ANSI escape recoloured the operator's terminal.
        names = ["ok", "a\nIngested 0 non-excluded tool findings; 0 HIGH/CRITICAL",
                 "\x1b[2Jcleared", "caf\u00e9"]
        shown = it.display_scan_skips(names)
        self.assertNotIn("\n", shown)
        self.assertNotIn("\x1b", shown)
        self.assertNotIn("caf\u00e9", shown)                  # non-ASCII escaped too
        self.assertIn("'ok'", shown)

    def test_an_escaped_name_is_bounded_after_escaping_not_before(self):
        # `ascii()` can quadruple a name (`\u00e9` is six bytes for one char), so
        # a cut applied BEFORE escaping still let ten 120-char non-ASCII names
        # make a 4,890-character verdict line. The bound applies to what is shown.
        names = ["caf\u00e9" * 30 for _ in range(it.SCAN_SKIP_NAMES_SHOWN)]
        shown = it.display_scan_skips(names)
        self.assertLessEqual(
            len(shown), it.SCAN_SKIP_NAMES_SHOWN * (it.SCAN_SKIP_NAME_MAX + 4))
        self.assertIn("\u2026", shown)                        # a MARKED cut

    def test_the_name_list_is_capped_with_the_count_kept_honest(self):
        names = ["pkg%02d/.venv" % i for i in range(40)]
        shown = it.display_scan_skips(names)
        self.assertEqual(shown.count("'"), it.SCAN_SKIP_NAMES_SHOWN * 2)
        self.assertIn("and %d more" % (40 - it.SCAN_SKIP_NAMES_SHOWN), shown)
        self.assertLess(len(shown), 400)

    def test_the_renderers_name_the_scan_side_classes_by_the_same_tokens(self):
        # #1839: both renderers mirror these tokens rather than import this
        # module (one is a package renderer, the other renders standalone with
        # guarded imports), and each carries a clause that would be wrong for any
        # other segment -- so they must not drift from the tally's. Review round 1
        # I4 added the second reserved key, and it must reach the clause too.
        import scripts.html_report as html_report
        import scripts.synth.render as render
        for module in (render, html_report):
            self.assertEqual(module.MARKER_VENV_SEGMENT, it.MARKER_VENV_SEGMENT,
                             module.__name__)
            self.assertEqual(module.MARKER_VENV_PREFIX, it.MARKER_VENV_PREFIX,
                             module.__name__)
            self.assertEqual(module.NAME_VENV_SEGMENT, it.NAME_VENV_SEGMENT,
                             module.__name__)
            for token in it.SCAN_SKIP_SEGMENTS:
                self.assertIn(token, module._VENV_TALLY_CLAUSE, module.__name__)
            # Every key shape reaches the clause, or the report explains one row
            # of the class and misstates the other.
            for segment in (it.MARKER_VENV_SEGMENT, it.NAME_VENV_SEGMENT,
                            it.MARKER_VENV_PREFIX + "app/venv"):
                self.assertTrue(module._is_venv_tally_row(segment),
                                "%s: %s" % (module.__name__, segment))
            self.assertFalse(module._is_venv_tally_row("vendor"),
                             module.__name__)

    def test_the_fixture_prune_routes_through_the_same_channel(self):
        suppressed = []
        out, err = self._ingest("tests/fixtures/vulnerable-node/app.js",
                                suppressed_out=suppressed)
        self.assertEqual(out, [])
        self.assertEqual([f["suppressed"] for f in suppressed],
                         [it.FIXTURE_SEGMENT])
        self.assertIn("test-fixture corpus", err)

    def test_include_fixtures_keeps_them_instead_of_suppressing_them(self):
        suppressed = []
        out, _err = self._ingest("tests/fixtures/vulnerable-node/app.js",
                                 include_fixtures=True, suppressed_out=suppressed)
        self.assertEqual(len(out), 1)
        self.assertEqual(suppressed, [])

    def test_operator_exclude_globs_are_excluded_and_never_handed_back(self):
        # `--exclude` is operator POLICY, not a guess from a directory name:
        # the operator said this path is out of scope, so it is counted and
        # dropped in every mode -- the gate must not re-admit it.
        suppressed = []
        out, err = self._ingest("ops/deploy.py", exclude_globs=["ops/*"],
                                suppressed_out=suppressed)
        self.assertEqual(out, [])
        self.assertEqual(suppressed, [])
        self.assertIn("excluded 1 finding", err)

    def test_run_artifact_and_bytecode_drops_enter_the_disclosed_channel(self):
        """#3269 G4: every unconditional body drop names its stable reason."""
        cases = (
            (".panopticon/runs/t/report-discarded.json", "run-artifact"),
            (".worktrees/a2/app/auth.py", "run-artifact"),
            (".git/config", "run-artifact"),
            ("skill/scripts/__pycache__/driver.cpython-314.pyc",
             "generated-bytecode"),
            ("a/b/c.pyc", "generated-bytecode"),
            ("a/b/c.pyo", "generated-bytecode"),
        )
        for path, reason in cases:
            for kw in ({}, {"include_fixtures": True}):
                with self.subTest(path=path, kw=kw):
                    suppressed = []
                    out, err = self._ingest(path, suppressed_out=suppressed, **kw)
                    self.assertEqual(out, [])
                    self.assertEqual([f["suppressed"] for f in suppressed],
                                     [reason])
                    self.assertIn("%s: 1" % reason, err)

    def test_operator_glob_outranks_run_artifact_suppression(self):
        """A disclosed drop must not undo the operator's explicit gate scope."""
        suppressed, excluded = [], []
        out, err = self._ingest(
            ".panopticon/old-report.json",
            exclude_globs=[".panopticon/**"],
            suppressed_out=suppressed,
            excluded_out=excluded,
        )
        self.assertEqual(out, [])
        self.assertEqual(suppressed, [])
        self.assertEqual([f["excluded"] for f in excluded], [".panopticon/**"])
        self.assertIn(".panopticon/**", err)

    def test_the_name_only_venv_predicate_matches_segments_only(self):
        for p in ("app/venv/x.py", "a/.venv/b/c.py", "lib/site-packages/x.py"):
            self.assertIsNotNone(it._venv_name_segment(p), p)
        for p in ("src/venvutils.py", "app/environments/x.py", "venv.py",
                  "app/venv",                       # the BASENAME never counts
                  "src/site_packages/x.py"):
            self.assertIsNone(it._venv_name_segment(p), p)

    def test_every_dropped_finding_is_counted_in_exactly_one_bucket(self):
        # Honesty of the tally: the stderr line's total is the sum of the
        # buckets, and `suppressed_out` holds exactly the suppressed ones.
        parsed = [{"location": {"file": p}} for p in (
            "app/models/order.rb",                     # kept
            "app/vendor/j.js",                         # suppressed: vendored
            "app/venv/x.py",                           # suppressed: venv name
            "lib/site-packages/y.py",                  # suppressed: venv name
            "tests/fixtures/node/app.js",              # suppressed: fixtures
            ".panopticon/old-report.json",             # suppressed: run artifact
            "a/__pycache__/x.pyc",                     # suppressed: bytecode
            "ops/deploy.py",                           # excluded: operator glob
        )]
        suppressed_out = []
        kept, gl, suppressed = it._filter_parsed_findings(
            parsed, False, ["ops/*"], None, None, suppressed_out)
        self.assertEqual(len(kept), 1)
        self.assertEqual(gl, 1)
        self.assertEqual(suppressed, {"vendor": 1, "venv": 1,
                                      "site-packages": 1,
                                      it.FIXTURE_SEGMENT: 1,
                                      it.RUN_ARTIFACT_SEGMENT: 1,
                                      it.GENERATED_BYTECODE_SEGMENT: 1})
        self.assertEqual(len(suppressed_out), sum(suppressed.values()))
        self.assertEqual(len(kept) + gl + sum(suppressed.values()),
                         len(parsed))

    def test_each_suppression_names_its_class(self):
        self.assertEqual(it.suppression_class("vendor"), "vendored")
        self.assertEqual(it.suppression_class("node_modules"), "vendored")
        self.assertEqual(it.suppression_class("venv"), "virtualenv-by-name")
        self.assertEqual(it.suppression_class("site-packages"), "virtualenv-by-name")
        self.assertEqual(it.suppression_class(it.FIXTURE_SEGMENT), "fixture-corpus")
        self.assertEqual(it.suppression_class(it.RUN_ARTIFACT_SEGMENT),
                         "run-artifact")
        self.assertEqual(it.suppression_class(it.GENERATED_BYTECODE_SEGMENT),
                         "generated-bytecode")

    def test_the_stderr_line_names_each_class_with_its_count(self):
        with tempfile.TemporaryDirectory() as d:
            sarif = {"runs": [{"tool": {"driver": {"name": "semgrep", "rules": []}},
                               "results": [
                {"ruleId": "r1", "level": "error", "message": {"text": "m"},
                 "locations": [{"physicalLocation": {
                     "artifactLocation": {"uri": uri},
                     "region": {"startLine": 1}}}]}
                for uri in ("app/vendor/j.js", "app/venv/x.py",
                            "tests/fixtures/n/app.js")]}]}
            with open(os.path.join(d, "semgrep.sarif"), "w", encoding="utf-8") as fh:
                json.dump(sarif, fh)
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                it.ingest_dir(d, "g1")
        text = err.getvalue()
        self.assertIn("excluded 3 finding", text)
        self.assertIn("vendored dependencies (vendor: 1)", text)
        self.assertIn("venv: 1", text)
        self.assertIn("test-fixture corpus", text)


class TestToolOutputSelection(unittest.TestCase):
    """#3535: receipts bound selection; disclosures, not the directory, cap."""

    def _dir(self, d, n):
        for i in range(n):
            with open(os.path.join(d, "t%03d.sarif" % i), "w",
                      encoding="utf-8") as fh:
                fh.write("{}")

    def test_receipt_bounds_selection_and_unbound_names_are_disclosure_bounded(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "semgrep.sarif"), "w",
                      encoding="utf-8") as fh:
                json.dump(SARIF, fh)
            for i in range(it.MAX_UNBOUND_OUTPUT_NAMES + 5):
                with open(os.path.join(d, "junk%03d.json" % i), "w",
                          encoding="utf-8") as fh:
                    fh.write("{}")
            unbound = []
            findings, dispositions = it.ingest_dir_detailed(
                d, "g1", allowed_outputs=("semgrep.sarif",),
                unbound_out=unbound)
        self.assertTrue(findings)
        self.assertEqual({"semgrep"}, set(dispositions))
        self.assertEqual(it.MAX_UNBOUND_OUTPUT_NAMES, len(unbound))

    def test_unbound_name_truncation_keeps_the_sorted_prefix(self):
        count = it.MAX_UNBOUND_OUTPUT_NAMES + 5
        names = ["junk%03d.json" % i for i in range(count)]
        with tempfile.TemporaryDirectory() as d:
            for name in reversed(names):
                with open(os.path.join(d, name), "w", encoding="utf-8") as fh:
                    fh.write("{}")
            unbound = []
            it._output_files(d, allowed_outputs=(), unbound_out=unbound)
        self.assertEqual(names[:it.MAX_UNBOUND_OUTPUT_NAMES], unbound)

    def test_the_listing_names_capture_shaped_files_only(self):
        # #3766: the one look at a tools directory. Sorted, no hidden names, and
        # only the two suffixes a capture has.
        with tempfile.TemporaryDirectory() as d:
            for name in ("b.json", "a.sarif", "c.txt", ".h.json", "noext"):
                with open(os.path.join(d, name), "w", encoding="utf-8") as fh:
                    fh.write("{}")
            listing = it.list_tools_dir(d)
            self.assertEqual(("a.sarif", "b.json"), listing.names)
            self.assertIsNone(listing.error)
            self.assertFalse(listing.missing)
            gone = it.list_tools_dir(os.path.join(d, "gone"))
            self.assertEqual(((), True), (gone.names, gone.missing))
            a_file = it.list_tools_dir(os.path.join(d, "c.txt"))
            self.assertIsInstance(a_file.error, NotADirectoryError)
            self.assertEqual(((), False), (a_file.names, a_file.missing))

    def test_a_listing_that_fails_part_way_names_nothing(self):
        # #3766: half a listing is not what the directory holds. This was an
        # uncaught error for every caller of `_output_files`.
        real = os.scandir

        class Breaks:
            def __init__(self, inner):
                self.inner = inner

            def __enter__(self):
                self.inner.__enter__()
                return self

            def __exit__(self, *exc):
                return self.inner.__exit__(*exc)

            def __iter__(self):
                yield next(iter(self.inner))
                raise OSError(5, "Input/output error")
        with tempfile.TemporaryDirectory() as d:
            for name in ("semgrep.sarif", "bandit.sarif"):
                with open(os.path.join(d, name), "w", encoding="utf-8") as fh:
                    json.dump(SARIF, fh)
            with patch("os.scandir", side_effect=lambda path: Breaks(real(path))):
                listing = it.list_tools_dir(d)
                self.assertEqual([], it._output_files(d))
            self.assertEqual((), listing.names)
            self.assertEqual(5, listing.error.errno)
            self.assertFalse(listing.missing)
            # "Missing" is "no such file" from the OPEN. The same error met while the
            # entries were read is a directory that was there.
            Breaks.__iter__ = lambda self: (_ for _ in ()).throw(
                FileNotFoundError(2, "No such file or directory"))
            with patch("os.scandir", side_effect=lambda path: Breaks(real(path))):
                vanished = it.list_tools_dir(d)
            self.assertEqual(((), False), (vanished.names, vanished.missing))
            self.assertIsInstance(vanished.error, FileNotFoundError)
            with patch("os.scandir", side_effect=FileNotFoundError(2, "No such file")):
                self.assertIs(True, it.list_tools_dir(d).missing)
            with patch("os.scandir", side_effect=PermissionError(13, "Permission denied")):
                self.assertIs(False, it.list_tools_dir(d).missing)
            # A caller's own listing is the one used: no second look.
            with patch("os.scandir", side_effect=AssertionError("looked again")):
                self.assertEqual([], it._output_files(d, listing=listing))
                self.assertEqual(
                    [os.path.join(d, "bandit.sarif")],
                    it._output_files(d, listing=it.ToolsListing(("bandit.sarif",))))

    def test_glob_parity_dotfiles_still_skipped(self):
        # `glob.glob("*.json")` never matched a leading-dot name; the scandir
        # walk must not start ingesting `.hidden.json`.
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, ".hidden.json"), "w", encoding="utf-8") as fh:
                fh.write("{}")
            with open(os.path.join(d, "semgrep.sarif"), "w", encoding="utf-8") as fh:
                json.dump(SARIF, fh)
            paths = it._output_files(d)
        self.assertEqual([os.path.basename(p) for p in paths], ["semgrep.sarif"])

    def test_disclosure_bound_clears_several_real_tools_directories(self):
        self.assertGreaterEqual(it.MAX_UNBOUND_OUTPUT_NAMES,
                                6 * len(tools_mod.ADAPTERS))

    def test_a_receipt_quarantines_unrecorded_and_alternate_suffix_outputs(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "semgrep.sarif"), "w",
                      encoding="utf-8") as fh:
                json.dump(SARIF, fh)
            for name in ("bandit.sarif", "semgrep.json"):
                with open(os.path.join(d, name), "w", encoding="utf-8") as fh:
                    json.dump(SARIF, fh)
            unbound = []
            findings, dispositions = it.ingest_dir_detailed(
                d, "g1", allowed_outputs=("semgrep.sarif",),
                unbound_out=unbound)
        self.assertTrue(findings)
        self.assertEqual(set(dispositions), {"semgrep"})
        self.assertEqual(unbound, ["bandit.sarif", "semgrep.json"])

    def test_unbound_junk_cannot_affect_receipt_selected_files(self):
        with tempfile.TemporaryDirectory() as d:
            self._dir(d, 12)
            with open(os.path.join(d, "semgrep.sarif"), "w",
                      encoding="utf-8") as fh:
                json.dump(SARIF, fh)
            unbound = []
            paths = it._output_files(
                d, allowed_outputs=("semgrep.sarif",),
                unbound_out=unbound)
        self.assertEqual([os.path.basename(path) for path in paths],
                         ["semgrep.sarif"])
        self.assertIn("t000.sarif", unbound)

    def test_no_receipt_keeps_direct_ingestion_compatible(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "semgrep.sarif"), "w",
                      encoding="utf-8") as fh:
                json.dump(SARIF, fh)
            findings, dispositions = it.ingest_dir_detailed(d, "g1")
        self.assertTrue(findings)
        self.assertEqual(set(dispositions), {"semgrep"})


def _tool_finding(tool="semgrep", severity="HIGH", rule="test.rule", cwe=None):
    """One tool-shaped finding, in the shape the adapters actually emit.

    `citations.cwe` is where `sarif_utils.sarif_to_findings` puts the CWE tags
    it scraped out of the rule, and `tool_evidence.rule_id` is where every
    adapter puts the rule -- both are what `gates_when_suppressed` reads.
    """
    finding = {"id": "T-1", "severity": severity, "source": "tool:%s" % tool,
               "title": "t", "location": {"file": "app/vendor/x.py",
                                          "line_start": 1},
               "tool_evidence": {"rule_id": rule}}
    if cwe:
        finding["citations"] = {"cwe": list(cwe)}
    return finding


class TestGatesWhenSuppressed(unittest.TestCase):
    """#1578 owner ruling 2026-09-22 (policy C): which name-suppressed findings
    still gate under `--security redteam`.

    Option B gated the whole suppressed set on severity alone, so a
    vendor-heavy tree hard-FAILed on bundled-library lint noise -- the very
    noise the exclusion exists to keep out (calibration-5/solidus: 592 of
    eslint-security's 623 messages were jQuery under `vendor/`). C narrows it:
    a CRITICAL, or a secret-class finding, still gates; a HIGH lint opinion
    does not. #3269's run-artifact and bytecode reasons are always disclosed
    rather than gated because they duplicate source or non-source state.
    """

    def test_a_critical_gates_whatever_produced_it(self):
        self.assertTrue(it.gates_when_suppressed(
            _tool_finding(severity="CRITICAL")))

    def test_a_high_lint_finding_does_not(self):
        self.assertFalse(it.gates_when_suppressed(
            _tool_finding(severity="HIGH", rule="detect-object-injection")))

    def test_a_secret_adapters_high_gates(self):
        self.assertTrue(it.gates_when_suppressed(
            _tool_finding(tool="gitleaks", severity="HIGH")))

    def test_a_secret_cwe_gates_whichever_adapter_carried_it(self):
        self.assertTrue(it.gates_when_suppressed(
            _tool_finding(tool="semgrep", severity="HIGH",
                          cwe=["CWE-798"])))

    def test_run_artifacts_and_bytecode_never_gate_even_when_secret_or_critical(self):
        for reason in (it.RUN_ARTIFACT_SEGMENT,
                       it.GENERATED_BYTECODE_SEGMENT):
            for finding in (_tool_finding(tool="gitleaks", severity="HIGH"),
                            _tool_finding(severity="CRITICAL")):
                finding["suppressed"] = reason
                with self.subTest(reason=reason, finding=finding):
                    self.assertFalse(it.gates_when_suppressed(finding))

    def test_a_non_secret_cwe_does_not(self):
        self.assertFalse(it.gates_when_suppressed(
            _tool_finding(tool="semgrep", severity="HIGH",
                          cwe=["CWE-79"])))

    def test_the_enriched_object_shape_of_a_citation_is_read_too(self):
        # Review I2: `report-schema.json` pins `citations.cwe.items` as
        # `anyOf: [string, object]`, and `citations.enrich_citations` rewrites
        # the list into `{"id", "name", "verified"}` objects -- both renderers
        # read both shapes. Reading only the string shape is a security rule
        # that switches itself off, silently, the day the gated set is routed
        # through enrichment (which #1578's own option A would have done).
        self.assertTrue(it.gates_when_suppressed(
            _tool_finding(cwe=[{"id": "CWE-798", "name": "Hard-coded "
                                "Credentials", "verified": True}])))
        self.assertFalse(it.gates_when_suppressed(
            _tool_finding(cwe=[{"id": "CWE-79", "name": "XSS"}])))

    def test_a_lower_case_severity_answers_the_way_the_gate_does(self):
        # Review M5: `security_gate` tests `severity in GATE_SEVERITIES`
        # case-sensitively, so a predicate that case-folded was ANSWERING A
        # DIFFERENT QUESTION than the gate it feeds -- the exact divergence one
        # predicate exists to prevent. Both ingest paths emit upper case.
        self.assertFalse(it.gates_when_suppressed(
            _tool_finding(severity="critical")))
        self.assertTrue(it.gates_when_suppressed(
            _tool_finding(severity="CRITICAL")))

    def test_the_cwe_is_read_off_the_rule_id_too(self):
        # The dependency adapters put the rule id in `tool_evidence.rule_id`
        # and cite nothing; a rule named for its CWE must still be recognised.
        self.assertTrue(it.gates_when_suppressed(
            _tool_finding(rule="CWE-522: insufficiently protected credentials")))

    def test_the_constants_are_the_ruling_verbatim(self):
        self.assertEqual(it.SECRET_ADAPTERS, frozenset({"gitleaks"}))
        self.assertEqual(it.SECRET_CWES,
                         frozenset({"CWE-798", "CWE-259", "CWE-321", "CWE-522"}))

    def test_a_malformed_finding_never_gates_and_never_raises(self):
        # The tally and the set are derived from scanner output; a renderer or
        # a gate is not the place to discover a bad row.
        for bad in (None, {}, {"severity": None}, {"citations": "lots"},
                    {"citations": {"cwe": "CWE-798"}},
                    {"citations": {"cwe": [None, 798]}},
                    # These three pin the SHARED helper, not a local
                    # workaround: `evidence.tool_rule_id` reads both fields
                    # through `_tool_evidence` / `provenance_of`, each of which
                    # answers `{}` for a non-dict (#2359, #2372).
                    {"tool_evidence": "nope"}, {"provenance": "nope"},
                    {"tool_evidence": ["nope"], "provenance": 3},
                    # #2366: that helper returns the rule id UNCONVERTED, so a
                    # numeric one reached `CWE_TAG.finditer` and raised
                    # `TypeError`. `_rule_id` is the boundary that guarantees
                    # the regex a string.
                    {"tool_evidence": {"rule_id": 5}}):
            with self.subTest(bad=bad):
                self.assertFalse(it.gates_when_suppressed(bad))
        # The string boundary itself: an absent rule is "", never "None" (#2366).
        self.assertEqual(it._rule_id({}), "")


class TestInSourceSuppressionIsAnIngestPolicy(unittest.TestCase):
    """The mode reaches the parse, and what it drops is counted (#1839).

    Fix round 1 §B: semgrep 1.177.0 REPORTS a `# nosemgrep`'d result, marked
    `suppressions: [{"kind": "inSource"}]`, with or without `--disable-nosem`,
    so honouring that comment is the ingest's decision. This is the seam where
    the mode meets the SARIF: `ingest_dir_detailed` sets the policy around each
    adapter's `parse` and reads the per-tool count back off it.
    """

    @staticmethod
    def _sarif():
        def result(rule, suppressions=None):
            res = {"ruleId": rule, "level": "error",
                   "message": {"text": rule},
                   "locations": [{"physicalLocation": {
                       "artifactLocation": {"uri": "app/%s.py" % rule},
                       "region": {"startLine": 3}}}]}
            if suppressions is not None:
                res["suppressions"] = suppressions
            return res
        return {"runs": [{
            "tool": {"driver": {"name": "semgrep", "rules": [
                {"id": "nosemd"}, {"id": "plain"}]}},
            "results": [result("nosemd", [{"kind": "inSource"}]),
                        result("plain")]}]}

    def _ingest(self, **kw):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "semgrep.sarif"), "w") as fh:
                json.dump(self._sarif(), fh)
            with contextlib.redirect_stderr(io.StringIO()):
                return it.ingest_dir_detailed(d, "g1", **kw)

    def test_standard_drops_the_suppressed_result_and_counts_it_per_tool(self):
        findings, disp = self._ingest(security_mode="standard")
        self.assertEqual(["plain"], [f["category"] for f in findings])
        self.assertEqual(1, disp["semgrep"]["suppressed_in_source"])
        # The tool still RAN and still produced: only the operator's own
        # suppression came off, and the row says how much.
        self.assertEqual("ok", disp["semgrep"]["status"])

    def test_redteam_ingests_it_and_counts_nothing(self):
        findings, disp = self._ingest(security_mode="redteam")
        self.assertEqual(["nosemd", "plain"], [f["category"] for f in findings])
        self.assertNotIn("suppressed_in_source", disp["semgrep"])

    def test_the_default_is_standard_like_the_gate_s(self):
        # `security_gate.evaluate` defaults to standard, and an ingest that
        # defaulted the other way would honour nothing on the merge-gate path.
        findings, disp = self._ingest()
        self.assertEqual(["plain"], [f["category"] for f in findings])
        self.assertEqual(1, disp["semgrep"]["suppressed_in_source"])

    def test_a_tool_that_suppressed_nothing_carries_no_row(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "semgrep.sarif"), "w") as fh:
                json.dump(SARIF, fh)
            with contextlib.redirect_stderr(io.StringIO()):
                _findings, disp = it.ingest_dir_detailed(
                    d, "g1", security_mode="standard")
        self.assertNotIn("suppressed_in_source", disp["semgrep"])


# BOTH public entry points into an ingest (#1839 fix round 2, re-review finding
# 4). `ingest_dir` is in `ingest_tools.__all__`, takes `security_mode` and
# defaults it to `standard` exactly as the detailed one does, so a mode-blind
# production call through the wrapper is the same defect wearing a shorter name.
INGEST_ENTRY_POINTS = ("ingest_dir_detailed", "ingest_dir")


def ingest_calls_without_a_mode(root):
    """`(seen, missing)` for every ingest entry-point call under *root*.

    `seen` is `(relative path, line, names the keyword)` per call and exists so
    a caller can tell "the guard found nothing" from "everything passed";
    `missing` is the subset that would honour the standard-mode policy whatever
    the run's mode. Taken by ROOT rather than hard-coding one, so the red proof
    for this guard can run it against a copy of the tree with a mode-blind call
    planted in it instead of planting one here.
    """
    import ast
    seen = []
    for dirpath, _dirs, names in os.walk(root):
        for name in sorted(names):
            if not name.endswith(".py"):
                continue
            path = os.path.join(dirpath, name)
            with open(path, encoding="utf-8") as fh:
                tree = ast.parse(fh.read(), filename=path)
            for node in ast.walk(tree):
                if not isinstance(node, ast.Call):
                    continue
                func = node.func
                called = (func.attr if isinstance(func, ast.Attribute)
                          else getattr(func, "id", None))
                if called not in INGEST_ENTRY_POINTS:
                    continue
                kwargs = {kw.arg for kw in node.keywords}
                seen.append((os.path.relpath(path, root), node.lineno,
                             "security_mode" in kwargs))
    return seen, [(f, line) for f, line, ok in seen if not ok]


class TestEveryProductionIngestNamesAMode(unittest.TestCase):
    """A call site that omits `security_mode` honours nothing (#1839).

    The default is `standard`, so a driver run under `--security redteam` whose
    ingest forgot to say so would silently DROP the very findings redteam
    exists to surface -- an inline `# nosemgrep` in the reviewed tree. There is
    no text to grep for that, so this reads the AST of every call in
    `skill/scripts` and requires the keyword by name (the tests/ tree is
    exempt: a test names the mode it is about, or deliberately omits it).

    BOTH entry points count: `ingest_dir_detailed` and the public `ingest_dir`
    wrapper, which the first version of this guard did not match at all.
    """

    def test_every_call_in_skill_scripts_passes_security_mode(self):
        root = os.path.join(os.path.dirname(os.path.dirname(
            os.path.abspath(__file__))), "skill", "scripts")
        seen, missing = ingest_calls_without_a_mode(root)
        self.assertTrue(seen, "no ingest call found at all")
        self.assertEqual([], missing,
                         "these ingests would honour the standard-mode policy "
                         "whatever the run's mode: %r" % (missing,))

    def test_the_guard_watches_the_wrapper_too(self):
        # The wrapper is public and defaults the mode, so it is the same defect
        # under a shorter name. Pinned on the NAMES the walk matches, because
        # the tree has no mode-blind call to catch -- the red proof for this
        # plants one in a copy (see the round report).
        self.assertEqual(("ingest_dir_detailed", "ingest_dir"),
                         INGEST_ENTRY_POINTS)
        self.assertTrue(hasattr(it, "ingest_dir"))
        self.assertIn("ingest_dir", it.__all__)

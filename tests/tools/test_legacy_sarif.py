import contextlib
import io
import json
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

from tests._test_helpers import FakePopen, first, only, semgrep_size_stamped
import scripts.tools.base as base
import scripts.tools.legacy_sarif as legacy
import scripts.tools.sarif_utils as su
from scripts.tools import ADAPTERS
from tests.tools.helpers import assert_scratch_cwd, scratch_cwd_recorder
import scripts.ingest_tools as ingest
import scripts.security_gate as gate
from scripts.synth import findings as findings_mod, plan, report, tool_axis
from scripts.synth import severity_cap


SARIF = {
    "runs": [{
        "tool": {"driver": {"name": "semgrep", "rules": [
            {"id": "sql-injection", "properties": {"tags": ["CWE-89"]}}]}},
        "results": [{
            "ruleId": "sql-injection", "level": "error",
            "message": {"text": "SQL injection"},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": "app/db.py"},
                "region": {"startLine": 42}}}]}]}]
}


class TestLegacySarifAdapter(unittest.TestCase):
    def test_parse_returns_findings(self):
        adapter = legacy.LegacySarifAdapter("semgrep")
        raw = json.dumps(SARIF).encode("utf-8")
        findings = adapter.parse(raw, "g1")
        self.assertEqual(len(findings), 1)
        f = findings[0]
        self.assertEqual(f["source"], "tool:semgrep")
        self.assertEqual(f["severity"], "HIGH")
        self.assertEqual(f["location"], {"file": "app/db.py", "line_start": 42})
        self.assertTrue(f["id"].startswith("SG-"))
        self.assertIn("CWE-89", f["citations"]["cwe"])

    def test_parse_attaches_tool_provenance(self):
        adapter = legacy.LegacySarifAdapter("semgrep")
        raw = json.dumps(SARIF).encode("utf-8")
        findings = adapter.parse(raw, "g1")
        self.assertEqual(len(findings), 1)
        prov = findings[0].get("provenance")
        self.assertIsNotNone(prov)
        self.assertEqual(prov["discovered_by"], "tool:semgrep")
        self.assertEqual(prov["confirmation_status"], "TOOL")

    def test_invoke_runs_tool_command(self):
        adapter = legacy.LegacySarifAdapter("bandit")
        mock_stdout = json.dumps(SARIF).encode("utf-8")
        calls = []
        with mock.patch("scripts.tools.exec.subprocess.Popen",
                        side_effect=scratch_cwd_recorder(
                            calls, stdout=mock_stdout, returncode=1)):
            stdout, rc = adapter.invoke("/some/target")
        self.assertEqual(rc, 1)
        self.assertEqual(stdout, mock_stdout)
        launch = only(calls, "bandit launch")
        self.assertIn("/some/target", launch["argv"])
        # #1877: every legacy tool but gosec names its scan root on argv and
        # runs from a scratch, so cwd-relative config is isolated. Gitleaks
        # still reads source-root `.gitleaksignore` independently.
        assert_scratch_cwd(self, launch, "/some/target")

    def test_invoke_runs_gosec_in_target_directory(self):
        adapter = legacy.LegacySarifAdapter("gosec")
        with mock.patch("scripts.tools.exec.subprocess.Popen") as popen_mock:
            popen_mock.return_value = FakePopen(
                stdout=b"{}", stderr=b"", returncode=0)
            adapter.invoke("/go/project")
        called_args, called_kwargs = popen_mock.call_args
        # The ONE documented exception (#1877): gosec's argv is the
        # cwd-relative go package pattern `./...`, so the module root has to
        # be the working directory.
        self.assertEqual(called_kwargs.get("cwd"), "/go/project")
        self.assertNotIn("/src", first(called_args))

    def test_invoke_raises_not_implemented_for_unknown_tool(self):
        adapter = legacy.LegacySarifAdapter("unknown")
        with self.assertRaises(NotImplementedError):
            adapter.invoke(".")

    def test_prefix_defaults_to_tl_for_unknown_tool(self):
        adapter = legacy.LegacySarifAdapter("unknown")
        self.assertEqual(adapter.prefix, "TL")

    def test_registry_contains_legacy_adapters(self):
        for name in ("semgrep", "bandit", "trivy", "gitleaks", "gosec"):
            self.assertIn(name, ADAPTERS)
            self.assertIsInstance(ADAPTERS[name], legacy.LegacySarifAdapter)
            self.assertEqual(ADAPTERS[name].name, name)
        self.assertNotIn("eslint", ADAPTERS)

    def test_semgrep_argv_has_offline_flags(self):
        expected = ["semgrep", "scan", "--config", "/opt/semgrep-rules",
                    "--metrics=off", "--disable-version-check"]
        expected += legacy.SEMGREP_SCANNER_SCOPE_ARGS
        # #2957, #3193: the per-file limits, stated at Semgrep's own defaults.
        expected += ["--timeout=5", "--timeout-threshold=3", "--max-target-bytes=1000000"]
        expected += ["--sarif", "/src"]   # #3194: no --quiet
        self.assertEqual(legacy.TOOL_CMD["semgrep"], expected)

    def test_semgrep_argv_suppresses_both_call_home_paths(self):
        # They are separate calls: --metrics=off does not stop the version
        # check, and in a --network none container that check blocks until it
        # times out (measured 2m10s -> 35s on one trivial file).
        argv = legacy.TOOL_CMD["semgrep"]
        self.assertIn("--metrics=off", argv)
        self.assertIn("--disable-version-check", argv)

    def test_trivy_argv_has_offline_flags(self):
        expected = ["trivy", "fs", "--skip-db-update", "--offline-scan",
                    "--format", "sarif", "/src"]
        self.assertEqual(legacy.TOOL_CMD["trivy"], expected)

    def test_gitleaks_argv_redacts_in_the_scanner(self):
        # #1639 P11 ruling 2: scanner-native redaction where it exists. gitleaks
        # masks the matched secret in its OWN report, so the credential never
        # leaves the container -- and it keeps the evidence panopticon actually
        # ingests. v8.18.4 (the Dockerfile pin, ARG GITLEAKS_VERSION=8.18.4):
        #   cmd/root.go   rootCmd.PersistentFlags().Uint("redact", 0, "redact
        #                 secrets from logs and stdout...") with
        #                 rootCmd.Flag("redact").NoOptDefVal = "100", read back
        #                 as `detector.Redact, err = cmd.Flags().GetUint("redact")`
        #                 -- a persistent flag, so `detect` inherits it, and the
        #                 bare form means 100%% (no `=value`, which an older
        #                 Bool spelling would reject).
        #   report/finding.go  func (f *Finding) Redact(percent uint) rewrites
        #                 Line, Match and Secret ONLY; RuleID, File, StartLine
        #                 and the rest are untouched.
        #   report/sarif.go    maps Secret -> region.snippet.text and
        #                 RuleID/File -> ruleId, message.text, physicalLocation,
        #                 so what is masked is exactly the snippet.
        # This is defence in depth, not a replacement: _redact_capture still
        # runs over every capture, including gitleaks'.
        argv = legacy.TOOL_CMD["gitleaks"]
        self.assertIn("--redact", argv)
        self.assertNotIn("--redact=100", argv)   # bare form: NoOptDefVal is 100

    def test_gitleaks_argv_is_pinned_whole(self):
        expected = ["gitleaks", "detect", "--no-git", "--source", "/src",
                    "--report-format", "sarif", "--report-path", "/dev/stdout",
                    "--no-banner", "--redact"]
        self.assertEqual(legacy.TOOL_CMD["gitleaks"], expected)

    def test_bandit_argv_has_noise_suppression_flags(self):
        argv = legacy.TOOL_CMD["bandit"]
        self.assertIn("-s", argv)
        self.assertIn("B101,B404,B110,B112", argv)

    def test_parse_malformed_json_raises(self):
        adapter = legacy.LegacySarifAdapter("semgrep")
        with self.assertRaises(json.JSONDecodeError):
            adapter.parse(b"{not valid sarif", "g1")

    def test_parse_a_log_with_no_run_is_refused(self):
        # #3906: it read as a scan that found nothing. A scanner that ran writes a run.
        adapter = legacy.LegacySarifAdapter("semgrep")
        with self.assertRaisesRegex(ValueError, "^semgrep: expected at least one run$"):
            adapter.parse(json.dumps({"runs": []}).encode(), "g1")

    def test_parse_empty_results_returns_empty(self):
        adapter = legacy.LegacySarifAdapter("semgrep")
        sarif = {"runs": [{"tool": {"driver": {"name": "semgrep", "rules": []}},
                           "results": []}]}
        findings = adapter.parse(json.dumps(sarif).encode(), "g1")
        self.assertEqual(findings, [])

    def test_parse_missing_result_fields_returns_finding(self):
        # SARIF results with minimal fields should still produce a finding,
        # defaulting severity and tolerating absent locations (#1196).
        adapter = legacy.LegacySarifAdapter("semgrep")
        sarif = {"runs": [{"tool": {"driver": {"name": "semgrep", "rules": []}},
                           "results": [{"ruleId": "bare-rule"}]}]}
        findings = adapter.parse(json.dumps(sarif).encode(), "g1")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["severity"], "MEDIUM")
        # #run10 COD-C3A: a location-less result keeps the SAME key shape as a
        # located one (empty values, not a missing `file` key), so every consumer
        # that reads location.file sees one shape. Was a bare {}.
        self.assertEqual(findings[0]["location"], {"file": "", "line_start": None})
        self.assertIn("file", findings[0]["location"])

    def test_parse_unknown_level_defaults_to_warning(self):
        adapter = legacy.LegacySarifAdapter("semgrep")
        sarif = {"runs": [{"tool": {"driver": {"name": "semgrep", "rules": []}},
                           "results": [{"ruleId": "weird", "level": "banana"}]}]}
        findings = adapter.parse(json.dumps(sarif).encode(), "g1")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["severity"], "MEDIUM")


class TestGitleaksSuppressionPosture(unittest.TestCase):
    """#1839 (run-14 SEC-284952751): two kinds of in-tree suppression, two rules.

    An inline suppression COMMENT (`gitleaks:allow`) is in the target's SOURCE,
    and under `standard` -- an operator scanning their own repository -- it is
    their reviewed, in-diff decision, so it is HONOURED and the manifest says
    so. This repository's own CI (`security.yml` and the fork-PR
    `security-fork.yml`) scans in `redteam` (#2125), so nothing target-authored
    is honoured on either check. Under `--security redteam` the reviewed tree is
    untrusted and the comment buys nothing.

    The other kind, the source-root `.gitleaksignore`, is handled by the host
    dispatcher's conditional redteam mount, separate from this adapter's argv.
    #1957 measured why an ignore-path flag does not replace that mount.
    These tests pin only the adapter's own launches.
    """

    def _launch(self, **kwargs):
        calls = []
        with mock.patch("scripts.tools.exec.subprocess.Popen",
                        side_effect=scratch_cwd_recorder(calls)):
            legacy.LegacySarifAdapter("gitleaks").invoke("/some/target", **kwargs)
        return only(calls, "gitleaks launch")

    def test_no_ignore_path_flag_is_passed_in_either_mode(self):
        # At this pin, the explicit scanner config, scratch cwd and absence of
        # an ignore-path override make the host's source-root overlay sufficient.
        # This test pins the last part of that argv, not every possible read.
        for mode in ("standard", "redteam"):
            with self.subTest(mode=mode):
                argv = self._launch(security_mode=mode)["argv"]
                self.assertNotIn("--gitleaks-ignore-path", argv)
                self.assertNotIn("-i", argv)

    def test_an_inline_allow_is_ignored_under_redteam(self):
        self.assertIn("--ignore-gitleaks-allow",
                      self._launch(security_mode="redteam")["argv"])

    def test_an_inline_allow_is_honoured_under_standard(self):
        self.assertNotIn("--ignore-gitleaks-allow",
                         self._launch(security_mode="standard")["argv"])

    def test_the_default_mode_is_standard(self):
        # A caller that names no mode gets the conservative one, the same
        # default `run_tools --security` and `partition_venv_dirs` take.
        self.assertNotIn("--ignore-gitleaks-allow", self._launch()["argv"])

    def test_the_adapter_declares_that_it_reads_the_mode(self):
        # `_run_adapter` hands the keyword only to adapters that declare it.
        self.assertTrue(legacy.LegacySarifAdapter("gitleaks").reads_security_mode)

    def test_the_mode_grows_no_flag_on_any_other_tool_here(self):
        # semgrep's and bandit's suppression flags are appended by the
        # DISPATCHER (`run_tools._with_suppression_flags`), which builds their
        # argv; nothing here may add a second copy, and trivy/gosec take none.
        for tool in ("semgrep", "bandit", "trivy"):
            with self.subTest(tool=tool):
                calls = []
                with mock.patch("scripts.tools.exec.subprocess.Popen",
                                side_effect=scratch_cwd_recorder(calls)):
                    legacy.LegacySarifAdapter(tool).invoke(
                        "/some/target", security_mode="redteam")
                argv = only(calls, "%s launch" % tool)["argv"]
                self.assertEqual(argv, [("/some/target" if a == "/src" else a)
                                        for a in legacy.TOOL_CMD[tool]])


GOLDEN_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                          "goldens", "tool-raw")


def _golden(name):
    """The committed capture of real `name` output (tests/goldens/tool-raw)."""
    with open(os.path.join(GOLDEN_DIR, "%s.raw" % name), "rb") as fh:
        return fh.read()


class TestSecretAdapterSeverityIsNormalized(unittest.TestCase):
    """#1578 fix round 1 (review C1): a leaked secret has no lesser grade.

    Real gitleaks SARIF carries NO `level` on its results and no
    `defaultConfiguration` on its rules, so `LEVEL_TO_SEV`'s "warning" default
    graded every committed credential MEDIUM -- below
    `security_gate.GATE_SEVERITIES`, which meant the CI gate could not fail on
    ANY gitleaks finding, suppressed or not. `sarif_utils.SECRET_ADAPTERS` now
    normalises the adapters whose output is credentials by construction.

    Driven by the committed capture, never a hand-built SARIF with an invented
    `level`: per tests/goldens/tool-raw/README.md, the contract is that the
    parser handles what the tool genuinely emits, and a fixture that supplies
    the missing field is a fixture that cannot see this defect.
    """

    def test_the_capture_really_omits_the_level_this_test_is_about(self):
        # Non-vacuity, first: if a refreshed golden ever starts carrying
        # `level`, the assertion below stops proving the normalization.
        sarif = json.loads(_golden("gitleaks"))
        run = only(sarif["runs"])
        self.assertTrue(run["results"], "the gitleaks golden holds no results")
        for res in run["results"]:
            self.assertNotIn("level", res)
        for rule in run["tool"]["driver"]["rules"]:
            self.assertNotIn("defaultConfiguration", rule)

    def test_every_real_gitleaks_finding_is_high(self):
        findings = ADAPTERS["gitleaks"].parse(_golden("gitleaks"), "g1")
        self.assertEqual(len(findings), 3)
        self.assertEqual([f["severity"] for f in findings], ["HIGH"] * 3)

    def test_the_normalization_is_scoped_to_the_secret_adapters(self):
        # bandit's capture grades itself, and must keep doing so -- the rule is
        # "this adapter's findings are secrets", not "raise everything".
        findings = ADAPTERS["bandit"].parse(_golden("bandit"), "g1")
        self.assertTrue(findings)
        self.assertTrue({f["severity"] for f in findings} - {"HIGH"},
                        "bandit's own grades were flattened too")


class TestTrivySecretClass(unittest.TestCase):
    """#3361: Trivy is mixed: CVEs are advisories and secret-rule hits are
    credentials. Its captured rule tag is the discriminator between them."""

    @staticmethod
    def _finding_for(rule_id, *, adapter_name="trivy", tags=None):
        sarif = json.loads(_golden("trivy"))
        run = only(sarif["runs"], "captured Trivy run")
        indexed = only([(index, rule) for index, rule in
                        enumerate(run["tool"]["driver"]["rules"])
                        if rule.get("id") == rule_id], "captured Trivy rule")
        index, rule = indexed
        if tags is not None:
            rule = dict(rule, properties=dict(rule.get("properties") or {}, tags=tags))
            run["tool"]["driver"]["rules"][index] = rule
        # The golden trim kept its first three vulnerability results but ten
        # rules, including Trivy's real secret rules. Compose only captured
        # nodes: its result envelope/location plus the selected rule and help.
        result = dict(first(run["results"], "captured Trivy result envelope"))
        result.update({"ruleId": rule_id, "ruleIndex": index,
                       "message": rule["help"]})
        run["results"] = [result]
        finding = only(ADAPTERS[adapter_name].parse(json.dumps(sarif).encode(), "g1"),
                       "normalized SARIF finding")
        return finding, rule

    def test_the_captured_secret_rule_tag_reaches_the_finding(self):
        finding, rule = self._finding_for("private-key")
        self.assertEqual(rule["properties"]["tags"], ["secret", "security", "HIGH"])
        self.assertEqual(finding["tool_evidence"],
                         {"rule_id": "private-key", "kind": "secret"})

    def test_the_shared_secret_predicate_drives_both_policies(self):
        finding, _ = self._finding_for("private-key")
        self.assertTrue(ingest.secret_class(finding))
        self.assertTrue(ingest.gates_when_suppressed(finding))
        finding["evidence"] = {"status": "tool_reported"}
        severity_cap.apply(
            [finding], SimpleNamespace(gate_unverified=False, root=None, target="t"), [])
        self.assertEqual((finding["severity"], finding.get("severity_cap")), ("HIGH", None))

    def test_the_secret_tag_is_scoped_to_the_trivy_adapter(self):
        finding, rule = self._finding_for("private-key", adapter_name="semgrep")
        self.assertEqual(rule["properties"]["tags"], ["secret", "security", "HIGH"])
        self.assertEqual(finding["tool_evidence"], {"rule_id": "private-key"})
        self.assertFalse(ingest.secret_class(finding))

    def test_near_miss_tags_do_not_create_a_secret_kind(self):
        for tag in ("secrets", "no-secret"):
            with self.subTest(tag=tag):
                finding, rule = self._finding_for(
                    "private-key", tags=[tag, "security", "HIGH"])
                self.assertNotIn("secret", rule["properties"]["tags"])
                self.assertEqual(finding["tool_evidence"], {"rule_id": "private-key"})
                self.assertFalse(ingest.secret_class(finding))

    def test_the_shared_predicate_accepts_only_the_exact_secret_kind(self):
        finding, _ = self._finding_for("private-key")
        finding["tool_evidence"]["kind"] = "credential"
        self.assertFalse(ingest.secret_class(finding))

    def test_a_captured_trivy_vulnerability_carries_its_own_class(self):
        # #3765: the rule's exact `vulnerability` tag, as `secret` is carried above.
        finding = first(ADAPTERS["trivy"].parse(_golden("trivy"), "g1"),
                        "captured Trivy vulnerability")
        # #3773: a vulnerability carries its advisory record
        # (tests/tools/test_advisory_record.py pins its content), and #3765: its kind.
        self.assertEqual(set(finding["tool_evidence"]), {"rule_id", "kind", "advisory_record"})
        self.assertEqual(finding["tool_evidence"]["rule_id"], "CVE-2021-23337")
        self.assertEqual(finding["tool_evidence"]["kind"], "vulnerability")
        self.assertEqual(finding["citations"]["cve"], ["CVE-2021-23337"])
        self.assertFalse(ingest.secret_class(finding))


class TestCweFromSarifRelationships(unittest.TestCase):
    """#1578 fix round 1 (review I1): gosec files its CWE where nothing looked.

    `sarif_to_findings` scrapes CWEs out of the rule id, the rule's
    `properties.tags` and the result's `properties` -- which covers bandit
    (`external/cwe/cwe-259`) and semgrep (`CWE-798: ...`) and missed gosec
    entirely: its tags are `["security", "HIGH"]` and the CWE sits at
    `relationships[].target.id` as a bare number under the `CWE` toolComponent.
    So every gosec finding reached the report with no citation, and G101
    ("Potential hardcoded credentials", CWE-798) was invisible to the
    secret-class gate rule -- on the ecosystem whose `vendor/` is THE canonical
    vendoring directory.
    """

    def _by_rule(self):
        return {(f.get("tool_evidence") or {}).get("rule_id"): f
                for f in ADAPTERS["gosec"].parse(_golden("gosec"), "g1")}

    def test_the_capture_hides_its_cwe_from_the_tag_scrape(self):
        # Non-vacuity: the tags really do carry no CWE, so the assertions below
        # pin the relationships channel and not a second path to the same tag.
        sarif = json.loads(_golden("gosec"))
        rules = only(sarif["runs"])["tool"]["driver"]["rules"]
        for rule in rules:
            tags = " ".join(str(t) for t in (rule.get("properties") or {}).get("tags") or [])
            self.assertNotIn("CWE", tags.upper(), rule.get("id"))

    def test_gosecs_hardcoded_credential_rule_cites_cwe_798(self):
        self.assertIn("CWE-798",
                      self._by_rule()["G101"]["citations"]["cwe"])

    def test_the_other_rules_citations_come_through_too(self):
        self.assertIn("CWE-190", self._by_rule()["G115"]["citations"]["cwe"])

    def test_a_relationship_to_another_taxonomy_is_ignored(self):
        rule = {"relationships": [
            {"target": {"id": "798", "toolComponent": {"name": "OWASP"}}},
            {"target": {"id": "259", "toolComponent": {"name": "CWE"}}},
            {"target": {"id": "not-a-number", "toolComponent": {"name": "CWE"}}},
            {"target": "junk"},
            "junk"]}
        self.assertEqual(su.relationship_cwes(rule), ["CWE-259"])

    def test_a_rule_with_no_relationships_contributes_nothing(self):
        for rule in ({}, {"relationships": None}, {"relationships": "junk"},
                     # A SCALAR raised `TypeError` through `or []` until fix
                     # round 2, and `sarif_to_findings` swallowed it by
                     # dropping every result that cited the rule.
                     {"relationships": 5}, {"relationships": True}, "junk"):
            with self.subTest(rule=rule):
                self.assertEqual(su.relationship_cwes(rule), [])


class TestLegacySarifIsApplicable(unittest.TestCase):
    def test_is_always_applicable(self):
        adapter = legacy.LegacySarifAdapter("semgrep")
        self.assertTrue(adapter.is_applicable("/any/path"))
        self.assertTrue(adapter.is_applicable("/another/path"))


if __name__ == "__main__":
    unittest.main()


class TestScannerRuleTagsOutrankTheSarifLevel(unittest.TestCase):
    """#1790 (review of the #1964 split, Minor 1): a scanner's own grade wins.

    gosec writes `level: error` on every result -- that is its SARIF envelope,
    not its opinion -- and puts its opinion in the rule tags (`HIGH`, `MEDIUM`,
    `LOW`). Before #1790 the envelope won and a MEDIUM-tagged rule (G112, G301,
    G304, G124 in real gosec output) graded HIGH. Now the tag outranks the
    level, so those grade MEDIUM. Pinned on the real capture's shape, with one
    rule's tag rewritten in memory, because the capture itself holds only
    HIGH-tagged rules -- which the first test proves, so the second cannot pass
    by accident.
    """

    def _sarif(self):
        return json.loads(_golden("gosec"))

    def _fired_rules(self, sarif):
        run = only(sarif["runs"])
        fired = {r["ruleId"] for r in run["results"]}
        return [rule for rule in run["tool"]["driver"]["rules"] if rule["id"] in fired]

    def test_the_capture_is_high_tagged_and_grades_high(self):
        sarif = self._sarif()
        rules = self._fired_rules(sarif)
        self.assertTrue(rules)
        for rule in rules:
            self.assertIn("HIGH", (rule.get("properties") or {}).get("tags") or [], rule.get("id"))
        findings = su.sarif_to_findings(sarif, "gosec", "g1", "GS")
        self.assertTrue(findings)
        for f in findings:
            self.assertEqual("HIGH", f["severity"], f)

    def test_a_medium_tagged_rule_grades_medium_despite_level_error(self):
        sarif = self._sarif()
        run = only(sarif["runs"])
        rule = first(self._fired_rules(sarif))
        rule["properties"]["tags"] = ["security", "MEDIUM"]
        graded = {(f.get("tool_evidence") or {}).get("rule_id"): f["severity"]
                  for f in su.sarif_to_findings(sarif, "gosec", "g1", "GS")}
        self.assertEqual("MEDIUM", graded[rule["id"]])
        self.assertIn("HIGH", graded.values(), "the untouched rules still grade HIGH")
        for res in run["results"]:
            self.assertEqual("error", res.get("level"), "the envelope really says error")


def _suppressed_sarif(*suppressions):
    """Semgrep-shaped SARIF: one suppressed result, one plain control.

    The shape is semgrep 1.177.0's own, measured on the #1839 real-image round:
    a `# nosemgrep`'d finding is REPORTED, carrying
    `"suppressions": [{"kind": "inSource"}]`, and `--disable-nosem` does not
    change that output at the pin. So the argv is not the lever -- the ingest
    is, and this fixture is what the ingest sees in either mode.
    """
    def result(rule, line, suppressions=None):
        res = {"ruleId": rule, "level": "error",
               "message": {"text": rule.replace("-", " ")},
               "locations": [{"physicalLocation": {
                   "artifactLocation": {"uri": "app/%s.py" % rule},
                   "region": {"startLine": line}}}]}
        if suppressions is not None:
            res["suppressions"] = list(suppressions)
        return res
    return {"runs": [{
        "tool": {"driver": {"name": "semgrep", "rules": [
            {"id": "sql-injection"}, {"id": "weak-hash"}]}},
        "results": [result("sql-injection", 42, suppressions),
                    result("weak-hash", 7)]}]}


class TestAnInSourceSuppressionIsAnIngestDecision(unittest.TestCase):
    """`# nosemgrep` is honoured (or not) where the SARIF is READ (#1839).

    Fix round 1 §B: the pinned scanner marks a nosem-suppressed result and
    reports it anyway, so `--disable-nosem` decides nothing and this converter
    decides everything. Under `standard` an in-source suppression is the
    operator's reviewed decision about their own repository and the result is
    dropped -- counted, never silent. Under `redteam` the tree is untrusted and
    the same result is an ordinary finding.
    """

    def _rules(self, findings):
        return [f["category"] for f in findings]

    def test_standard_drops_the_suppressed_result_and_counts_it(self):
        dropped = []
        findings = su.sarif_to_findings(
            _suppressed_sarif({"kind": "inSource"}), "semgrep", "g1", "SG",
            security_mode="standard", suppressed_in_source=dropped)
        self.assertEqual(["weak-hash"], self._rules(findings))
        self.assertEqual(["sql-injection"], dropped)

    def test_redteam_keeps_it_as_an_ordinary_finding(self):
        dropped = []
        findings = su.sarif_to_findings(
            _suppressed_sarif({"kind": "inSource"}), "semgrep", "g1", "SG",
            security_mode="redteam", suppressed_in_source=dropped)
        self.assertEqual(["sql-injection", "weak-hash"], self._rules(findings))
        self.assertEqual([], dropped)

    def test_a_suppression_the_tool_rejected_never_took_effect(self):
        findings = su.sarif_to_findings(
            _suppressed_sarif({"kind": "inSource", "status": "rejected"}),
            "semgrep", "g1", "SG", security_mode="standard")
        self.assertEqual(["sql-injection", "weak-hash"], self._rules(findings))

    def test_only_the_in_source_kind_is_the_target_s_to_write(self):
        # An `external` suppression comes from a suppression file the SCANNER
        # was given, not from the reviewed repository's source.
        findings = su.sarif_to_findings(
            _suppressed_sarif({"kind": "external"}), "semgrep", "g1", "SG",
            security_mode="standard")
        self.assertEqual(["sql-injection", "weak-hash"], self._rules(findings))

    def test_a_caller_that_names_no_mode_drops_nothing(self):
        # The converter is shared by every SARIF adapter and by callers outside
        # the gate. Naming no mode keeps the pre-#1839 behaviour -- every
        # result ingested -- so a forgotten argument can never silently lose a
        # finding; `ingest_dir_detailed` is the one that defaults to standard.
        findings = su.sarif_to_findings(
            _suppressed_sarif({"kind": "inSource"}), "semgrep", "g1", "SG")
        self.assertEqual(["sql-injection", "weak-hash"], self._rules(findings))


class TestTheAdapterReadsTheIngestPolicy(unittest.TestCase):
    """`parse` takes (raw, group) and nothing else, so the mode travels the way
    the scanned root does (#1649): a ContextVar the ingest sets around the
    parse it performs. The count travels back through the same dict."""

    def _parse(self, mode):
        policy = {"security_mode": mode, "suppressed_in_source": []}
        token = base.ingest_policy_cv.set(policy)
        try:
            raw = json.dumps(_suppressed_sarif({"kind": "inSource"})).encode()
            findings = legacy.LegacySarifAdapter("semgrep").parse(raw, "g1")
        finally:
            base.ingest_policy_cv.reset(token)
        return findings, policy

    def test_standard_drops_and_reports_the_count_back(self):
        findings, policy = self._parse("standard")
        self.assertEqual(["weak-hash"], [f["category"] for f in findings])
        self.assertEqual(["sql-injection"], policy["suppressed_in_source"])

    def test_redteam_keeps_the_result(self):
        findings, policy = self._parse("redteam")
        self.assertEqual(["sql-injection", "weak-hash"],
                         [f["category"] for f in findings])
        self.assertEqual([], policy["suppressed_in_source"])

    def test_no_policy_set_keeps_the_result(self):
        raw = json.dumps(_suppressed_sarif({"kind": "inSource"})).encode()
        findings = legacy.LegacySarifAdapter("semgrep").parse(raw, "g1")
        self.assertEqual(["sql-injection", "weak-hash"],
                         [f["category"] for f in findings])


# #2957: the notification shapes Semgrep 1.179.0 wrote on the forge (the pinned
# scanner, the vendored rules, the adapter's argv). The roots are respelled to
# the container's and the retired workflow-guard path to a retained test path.
# Three timeouts on one file abandon it; one does not.
_RULES = "opt.semgrep-rules.python."
_TIMED_OUT = (
    ("boto3.security.hardcoded-token", "big_concat.py"),
    ("lang.security.audit.eval-detected", "big_concat.py"),
    ("lang.security.audit.insecure-file-permissions", "big_concat.py"),
    ("lang.security.audit.dangerous-system-call-tainted-env-args", "tests/_test_helpers.py"),
)
_MISSING_PLUGIN = {"descriptor": {"id": "Missing plugin"}, "level": "note", "message": {"text": (
    "Missing plugin for rule opt.semgrep-rules.elixir.lang.best-practice.deprecated_bnot_operator:\n"
    " Missing Semgrep extension needed for parsing Elixir target. Try adding `--pro-languages` to "
    "your command.")}}

# #3610: every descriptor id Semgrep v1.183.0 can write, read from commit
# 4fe07d805dd2a4b64fed486e95136923f08648d0 at
# cli/src/semgrep/semgrep_interfaces/semgrep_output_v1.atd and its
# src/osemgrep/core/Error.ml string projection.  Timeout and the two syntax
# ids have dedicated readers; Missing plugin is the one reviewed allowlist
# entry.  Every remaining id must fail closed even before Semgrep adds another.
_SEMGREP_1_183_NOTIFICATION_IDS = frozenset({
    "AST builder error",
    "Dependency resolution error",
    "Fatal error",
    "Fixpoint timeout",
    "Incompatible rule",
    "Internal matching error",
    "Invalid YAML",
    "InvalidRuleSchemaError",
    "Lexical error",
    "Missing plugin",
    "OOM during interfile analysis",
    "Other syntax error",
    "Out of memory",
    "Pattern parse error",
    "Rule parse error",
    "Semgrep match found",
    "SemgrepError",
    "SemgrepWarning",
    "Stack overflow",
    "Syntax error",
    "Timeout",
    "Timeout during interfile analysis",
    "Too many matches",
    "UnknownLanguageError",
})


def _timeout_note(text):
    return {"descriptor": {"id": "Timeout"}, "level": "warning", "message": {"text": text}}


def _notification_note(notification_id, text):
    return {"descriptor": {"id": notification_id}, "level": "warning",
            "message": {"text": text}}


def _real_timeouts():
    return [_timeout_note("Timeout when running %s%s on /src/%s:\n " % (_RULES, rule, path))
            for rule, path in _TIMED_OUT]


def _semgrep_capture(notes, paths=("small.py",)):
    """One eval() result per path in `paths` (a file that lost ONE rule to a
    timeout still carries the others' results, as the real run's did)."""
    rule = _RULES + "lang.security.audit.eval-detected"
    return {"runs": [semgrep_size_stamped({
        "tool": {"driver": {"name": "Semgrep OSS", "rules": [
            {"id": rule, "defaultConfiguration": {"level": "error"}}]}},
        "results": [{"ruleId": rule, "message": {"text": "Detected the use of eval()."},
                     "locations": [{"physicalLocation": {
                         "artifactLocation": {"uri": "/src/" + path, "uriBaseId": "%SRCROOT%"},
                         "region": {"startLine": 2}}}]} for path in paths],
        "invocations": [{"executionSuccessful": True, "toolExecutionNotifications": notes}],
    })]}


class TestSemgrepTimeoutsAreDisclosed(unittest.TestCase):
    """#2957: a rule timeout cost that file's findings and the report never said
    so. Each one is now partial file coverage in `tools_file_partial`."""

    def _ingest(self, payload, tool="semgrep"):
        with tempfile.TemporaryDirectory() as directory:
            (Path(directory) / (tool + ".sarif")).write_text(json.dumps(payload))
            stderr = io.StringIO()
            with contextlib.redirect_stderr(stderr):
                findings, dispositions = ingest.ingest_dir_detailed(directory, "g1")
        return findings, dispositions[tool], stderr.getvalue()

    def _report(self, findings, disposition, tool="semgrep"):
        dispositions = {tool: disposition}
        return report.build_report(report.ReportInputs(
            run=report.RunConfig(target="t", fail_on="high", timestamp="2026-10-20T00:00:00Z"),
            findings=findings_mod.FindingSet(findings=findings),
            plan=plan.PlanInputs(scout_requested=[tool]),
            tools=tool_axis.ToolAxis(
                tools_ran=tool_axis.tools_ran_from_dispositions(dispositions),
                dispositions=dispositions)))

    def test_real_timeout_notes_reach_the_report_and_withhold_certification(self):
        paths = ("small.py", "tests/_test_helpers.py")
        findings, disposition, diagnostic = self._ingest(
            _semgrep_capture(_real_timeouts() + [_MISSING_PLUGIN], paths))
        facts = disposition["file_coverage"]
        self.assertEqual(facts, {
            "status": "partial", "parsed_files": 1, "unparsed_files": 2, "unavailable_files": 0,
            "files": [{"file": "big_concat.py", "reason": "timeout_abandoned",
                       "rule_timeouts": 3,
                       "rules": [
                           _RULES + "boto3.security.hardcoded-token",
                           _RULES + "lang.security.audit.eval-detected",
                           _RULES + "lang.security.audit.insecure-file-permissions",
                       ], "rules_omitted": 0},
                      {"file": "tests/_test_helpers.py", "reason": "rule_timeout",
                       "rule_timeouts": 1,
                       "rules": [_RULES +
                                 "lang.security.audit.dangerous-system-call-tainted-env-args"],
                       "rules_omitted": 0}],
            "files_omitted": 0, "capabilities_unavailable": [], "rule_timeouts": 4,
            "syntax_errors": 0,
            "size_skipped": 0, "size_limit": 1000000, "size_listing": "listed",
            "unlocated_records": 0})
        self.assertEqual((disposition["status"], disposition["findings"]), ("ok", 2))
        self.assertIn("semgrep: partial file coverage: 4 rule timeout(s) on 2 file(s)", diagnostic)
        for rule, path in _TIMED_OUT:
            self.assertIn(path, diagnostic)
            self.assertIn(_RULES + rule, diagnostic)
        # The gaps qualify coverage only: the same findings gate the same way.
        clean_findings, clean, _ = self._ingest(_semgrep_capture([_MISSING_PLUGIN], paths))
        self.assertEqual(findings, clean_findings)
        published = self._report(findings, disposition)
        self.assertEqual(published["meta"]["coverage"]["tools_file_partial"], {"semgrep": facts})
        self.assertFalse(published["summary"]["coverage_certified"])
        self.assertIn("partial scanner file coverage: semgrep", published["summary"]["coverage_note"])
        self.assertEqual(published["summary"]["gate"], self._report(clean_findings, clean)["summary"]["gate"])

    def test_two_timeouts_on_a_file_do_not_abandon_it(self):
        notes = _real_timeouts()[:2]
        _, disposition, _ = self._ingest(_semgrep_capture(notes))
        self.assertEqual(disposition["file_coverage"]["files"],
                         [{"file": "big_concat.py", "reason": "rule_timeout",
                           "rule_timeouts": 2,
                           "rules": [_RULES + "boto3.security.hardcoded-token",
                                     _RULES + "lang.security.audit.eval-detected"],
                           "rules_omitted": 0}])

    def test_real_syntax_error_notes_are_named_partial_file_coverage(self):
        payload = json.loads(_golden("semgrep"))
        semgrep_size_stamped(first(payload["runs"]))
        findings, disposition, diagnostic = self._ingest(payload)
        facts = disposition["file_coverage"]
        rows = {row["file"]: row for row in facts["files"]}
        self.assertEqual(rows["app/views/sessions/new.html.erb"], {
            "file": "app/views/sessions/new.html.erb", "reason": "syntax_error",
            "syntax_errors": 1,
            "rules": [(_RULES.removesuffix("python.") +
                       "ruby.rails.security.brakeman.check-reverse-tabnabbing")],
            "rules_omitted": 0,
        })
        self.assertEqual(rows["config/database.yml"], {
            "file": "config/database.yml", "reason": "syntax_error",
            "syntax_errors": 1, "rules": [], "rules_omitted": 0,
            "rule_scope": "all_applicable",
        })
        self.assertEqual((facts["syntax_errors"], facts["rule_timeouts"],
                          facts["syntax_error_files"], facts["unlocated_records"]),
                         (2, 0, 2, 0))
        self.assertTrue(findings)
        self.assertIn("app/views/sessions/new.html.erb", diagnostic)
        self.assertIn("ruby.rails.security.brakeman.check-reverse-tabnabbing", diagnostic)
        self.assertIn("config/database.yml", diagnostic)
        self.assertIn("all applicable rules", diagnostic)
        summary = self._report(findings, disposition)["summary"]
        # #3603: the two named parser limitations are disclosed but no longer
        # masquerade as missing Semgrep execution.
        self.assertTrue(summary["coverage_certified"])
        self.assertIn("2 file(s) semgrep could not parse", summary["coverage_note"])
        self.assertIn("app/views/sessions/new.html.erb", summary["coverage_note"])
        self.assertIn("config/database.yml", summary["coverage_note"])

    def test_syntax_error_plus_timeout_discloses_both_and_decertifies(self):
        notes = [
            {"descriptor": {"id": "Other syntax error"},
             "message": {"text":
                         "Other syntax error at line /src/templates/page.html:1:\n parser failed"}},
            _timeout_note("Timeout when running synthetic.rule on /src/scripts/slow.py:\n "),
        ]
        findings, disposition, _diagnostic = self._ingest(
            _semgrep_capture(notes, paths=("templates/page.html", "scripts/slow.py")))
        summary = self._report(findings, disposition)["summary"]
        self.assertFalse(summary["coverage_certified"])
        self.assertIn("partial scanner file coverage: semgrep", summary["coverage_note"])
        self.assertIn("1 file(s) semgrep could not parse", summary["coverage_note"])
        self.assertIn("templates/page.html", summary["coverage_note"])

    def test_an_unreadable_syntax_notification_fails_closed_without_leaking_text(self):
        private = "PRIVATE-SYNTAX-DIAGNOSTIC"
        notes = [{"descriptor": {"id": "Syntax error"},
                  "level": "warning", "message": {"text": private}},
                 {"descriptor": {"id": "Other syntax error"}, "message": None}]
        findings, disposition, diagnostic = self._ingest(_semgrep_capture(notes))
        facts = disposition["file_coverage"]
        self.assertEqual((facts["syntax_errors"], facts["syntax_error_files"],
                          facts["unparsed_files"],
                          facts["unlocated_records"], facts["files"]),
                         (2, 0, 0, 2, []))
        self.assertNotIn(private, diagnostic + json.dumps(disposition))
        self.assertFalse(self._report(findings, disposition)["summary"]["coverage_certified"])

    def test_parser_text_cannot_spoof_a_rule_identity(self):
        private = "parser echoed for metavariable-pattern in rule 'spoof-rule'"
        notes = [{"descriptor": {"id": "Other syntax error"},
                  "message": {"text": "Other syntax error at line /src/a.py:1:\n " + private}}]
        _, disposition, diagnostic = self._ingest(_semgrep_capture(notes))
        row = only(disposition["file_coverage"]["files"])
        self.assertEqual((row["rules"], row["rule_scope"]), ([], "all_applicable"))
        self.assertNotIn(private, diagnostic + json.dumps(disposition))

    def test_a_rule_phrase_inside_the_path_is_not_a_rule_identity(self):
        path = "dir/ When parsing a snippet as Ruby for metavariable-pattern in rule 'spoof'/a.py"
        notes = [{"descriptor": {"id": "Other syntax error"},
                  "message": {"text": "Other syntax error at line /src/%s:1:\n parser failed"
                              % path}}]
        _, disposition, _ = self._ingest(_semgrep_capture(notes))
        row = only(disposition["file_coverage"]["files"])
        self.assertEqual((row["file"], row["rules"], row["rule_scope"]),
                         (path, [], "all_applicable"))

    def test_a_syntax_failed_result_is_not_counted_as_parsed(self):
        notes = [{"descriptor": {"id": "Other syntax error"},
                  "message": {"text":
                              "Other syntax error at line /src/small.py:1:\n parser failed"}}]
        _, disposition, _ = self._ingest(_semgrep_capture(notes))
        facts = disposition["file_coverage"]
        self.assertEqual((facts["parsed_files"], facts["unparsed_files"]), (0, 1))

    def test_one_file_with_timeout_and_size_gaps_is_counted_once(self):
        payload = _semgrep_capture([
            _timeout_note("Timeout when running r on /src/a.py:\n ")], paths=("a.py",))
        stamp = first(payload["runs"])["properties"]["panopticon_size_skipped"]
        stamp.update({"count": 1, "files": ["a.py"]})
        _, disposition, _ = self._ingest(payload)
        facts = disposition["file_coverage"]
        row = only(facts["files"])
        self.assertEqual((row["reason"], row["size_skipped"], facts["unparsed_files"]),
                         ("multiple_gaps", True, 1))

    def test_a_notification_beside_a_timeout_on_one_file_is_multiple_gaps(self):
        # #3742: the notification is named, and so is the other gap on the same row.
        payload = _semgrep_capture([
            _timeout_note("Timeout when running r on /src/a.py:\n "),
            _notification_note("Stack overflow", "Stack overflow at line /src/a.py:1:\n ")],
            paths=("a.py",))
        _, disposition, _ = self._ingest(payload)
        row = only(disposition["file_coverage"]["files"])
        self.assertEqual((row["reason"], row["rule_timeouts"], row["scanner_notifications"]),
                         ("multiple_gaps", 1, 1))

    def test_one_file_with_timeout_and_dockerfile_gaps_is_multiple_gaps(self):
        payload = _semgrep_capture([
            _timeout_note("Timeout when running r on /src/a.py:\n ")], paths=("a.py",))
        first(payload["runs"])["properties"]["panopticon_dockerfile_coverage"] = {
            "count": 1, "analyzed": 0, "unanalyzed": 1, "files": ["a.py"], "complete": True}
        _, disposition, _ = self._ingest(payload)
        row = only(disposition["file_coverage"]["files"])
        self.assertEqual((row["reason"], row["dockerfile_rules_skipped"]),
                         ("multiple_gaps", True))

    def test_missing_plugin_notes_alone_stay_complete(self):
        findings, disposition, diagnostic = self._ingest(_semgrep_capture([_MISSING_PLUGIN]))
        self.assertNotIn("file_coverage", disposition)
        self.assertEqual(diagnostic, "")
        self.assertEqual(self._report(findings, disposition)["meta"]["coverage"]["tools_file_partial"], {})

    def test_stack_overflow_is_a_named_scanner_notification_gap(self):
        # Semgrep's v1.183.0 Cli_json_output.error_message renders a located
        # StackOverflow this way; Sarif_output then drops cli_error.path and
        # carries only this message plus the descriptor id.
        private = "PRIVATE-STACK-DIAGNOSTIC"
        note = _notification_note(
            "Stack overflow", "Stack overflow at line /src/nested/deep.py:1:\n " + private)
        findings, disposition, diagnostic = self._ingest(
            _semgrep_capture([note], paths=("nested/deep.py",)))
        facts = disposition["file_coverage"]
        self.assertEqual(only(facts["files"]), {
            "file": "nested/deep.py", "reason": "scanner_notification",
            "scanner_notifications": 1,
            "notification_ids": ["Stack overflow"], "notification_ids_omitted": 0,
        })
        self.assertEqual((facts["scanner_notifications"], facts["unlocated_records"]), (1, 0))
        self.assertIn("nested/deep.py", diagnostic)
        self.assertIn("Stack overflow", diagnostic)
        self.assertNotIn(private, diagnostic + json.dumps(disposition))
        summary = self._report(findings, disposition)["summary"]
        self.assertFalse(summary["coverage_certified"])
        self.assertIn("nested/deep.py", summary["coverage_note"])
        self.assertIn("Stack overflow", summary["coverage_note"])
        self.assertNotIn(private, summary["coverage_note"])

    def test_out_of_memory_when_running_uses_the_other_pinned_location_shape(self):
        private = "PRIVATE-OOM-DIAGNOSTIC"
        note = _notification_note(
            "Out of memory", "Out of memory when running synthetic.rule on /src/memory.py:\n "
            + private)
        _, disposition, diagnostic = self._ingest(
            _semgrep_capture([note], paths=("memory.py",)))
        row = only(disposition["file_coverage"]["files"])
        self.assertEqual((row["file"], row["notification_ids"]),
                         ("memory.py", ["Out of memory"]))
        self.assertNotIn(private, diagnostic + json.dumps(disposition))

    def test_standard_sarif_notification_location_wins_over_private_prose(self):
        private = "PRIVATE-FUTURE-DIAGNOSTIC"
        note = _notification_note("Future scanner failure", private)
        note["locations"] = [{"physicalLocation": {
            "artifactLocation": {"uri": "/src/future.py"}}}]
        _, disposition, diagnostic = self._ingest(
            _semgrep_capture([note], paths=("future.py",)))
        row = only(disposition["file_coverage"]["files"])
        self.assertEqual((row["file"], row["notification_ids"]),
                         ("future.py", ["Future scanner failure"]))
        self.assertNotIn(private, diagnostic + json.dumps(disposition))

    def test_standard_sarif_rule_config_location_outside_src_is_unlocated(self):
        private = "PRIVATE-RULE-CONFIG-DIAGNOSTIC"
        note = _notification_note(
            "Invalid YAML", "Invalid YAML at line /src/spoof.py:1:\n" + private)
        note["locations"] = [{"physicalLocation": {
            "artifactLocation": {"uri": "/opt/semgrep-rules/broken.yml"}}}]
        _, disposition, diagnostic = self._ingest(_semgrep_capture([note]))
        facts = disposition["file_coverage"]
        self.assertEqual((facts["files"], facts["scanner_notifications_unlocated"],
                          facts["unlocated_records"]), ([], 1, 1))
        self.assertNotIn("semgrep-rules", diagnostic + json.dumps(disposition))
        self.assertNotIn(private, diagnostic + json.dumps(disposition))

    def test_dedicated_syntax_notification_outside_src_is_unlocated_not_targeted(self):
        private = "PRIVATE-RULE-CONFIG-DIAGNOSTIC"
        note = _notification_note(
            "Syntax error",
            "Syntax error at line /opt/semgrep-rules/broken.py:7:\n" + private)
        _, disposition, diagnostic = self._ingest(_semgrep_capture([note]))
        facts = disposition["file_coverage"]
        self.assertEqual((facts["files"], facts["syntax_error_files"],
                          facts["native_syntax_files"], facts["unlocated_records"]),
                         ([], 0, 0, 1))
        self.assertNotIn("semgrep-rules", diagnostic + json.dumps(disposition))
        self.assertNotIn(private, diagnostic + json.dumps(disposition))

    def test_standard_rule_config_location_beats_target_looking_syntax_prose(self):
        private = "PRIVATE-RULE-CONFIG-DIAGNOSTIC"
        note = _notification_note(
            "Syntax error", "Syntax error at line /src/spoof.py:1:\n" + private)
        note["locations"] = [{"physicalLocation": {
            "artifactLocation": {"uri": "/opt/semgrep-rules/broken.py"}}}]
        _, disposition, diagnostic = self._ingest(_semgrep_capture([note]))
        facts = disposition["file_coverage"]
        self.assertEqual((facts["files"], facts["native_syntax_files"],
                          facts["unlocated_records"]), ([], 0, 1))
        self.assertNotIn("spoof.py", diagnostic + json.dumps(disposition))
        self.assertNotIn(private, diagnostic + json.dumps(disposition))

    def test_rule_config_notification_outside_src_is_unlocated(self):
        private = "PRIVATE-RULE-CONFIG-DIAGNOSTIC"
        note = _notification_note(
            "Invalid YAML",
            "Invalid YAML at line /opt/semgrep-rules/broken.yml:7:\n" + private)
        _, disposition, diagnostic = self._ingest(_semgrep_capture([note]))
        facts = disposition["file_coverage"]
        self.assertEqual((facts["files"], facts["scanner_notifications_unlocated"],
                          facts["unlocated_records"]), ([], 1, 1))
        self.assertNotIn("semgrep-rules", diagnostic + json.dumps(disposition))
        self.assertNotIn(private, diagnostic + json.dumps(disposition))

    def test_notification_id_disclosure_is_bounded_and_inert(self):
        raw_id = "Future\x1b[2J" + "x" * 300
        note = _notification_note(raw_id, raw_id + " at line /src/a.py:1:\n private")
        _, disposition, diagnostic = self._ingest(_semgrep_capture([note], paths=("a.py",)))
        published = only(only(disposition["file_coverage"]["files"])["notification_ids"])
        self.assertLessEqual(len(published), 240)
        self.assertIn(r"\x1b", published)
        self.assertNotIn("\x1b", published + diagnostic)

    def test_notification_id_disclosure_is_capped_with_an_omitted_count(self):
        notes = [_notification_note(
            "Future scanner failure %03d" % i,
            "Future scanner failure %03d at line /src/a.py:1:\n private" % i)
                 for i in range(legacy._SEMGREP_DISCLOSED_RULES + 1)]
        _, disposition, diagnostic = self._ingest(_semgrep_capture(notes, paths=("a.py",)))
        row = only(disposition["file_coverage"]["files"])
        self.assertEqual((row["scanner_notifications"], len(row["notification_ids"]),
                          row["notification_ids_omitted"]), (101, 100, 1))
        self.assertIn("1 additional notification id(s) omitted", diagnostic)

    def test_every_other_v1_183_descriptor_fails_closed_when_unlocated(self):
        dedicated = {"Timeout", "Syntax error", "Other syntax error", "Missing plugin"}
        notification_ids = sorted(_SEMGREP_1_183_NOTIFICATION_IDS - dedicated)
        notes = [_notification_note(notification_id, "PRIVATE-SCANNER-DIAGNOSTIC")
                 for notification_id in notification_ids]
        findings, disposition, diagnostic = self._ingest(_semgrep_capture(notes))
        facts = disposition["file_coverage"]
        self.assertEqual((facts["scanner_notifications"], facts["unlocated_records"],
                          facts["files"]),
                         (len(notification_ids), len(notification_ids), []))
        self.assertNotIn("PRIVATE-SCANNER-DIAGNOSTIC", diagnostic + json.dumps(disposition))
        self.assertFalse(self._report(findings, disposition)["summary"]["coverage_certified"])

    def test_a_future_notification_without_a_location_fails_closed(self):
        private = "PRIVATE-FUTURE-DIAGNOSTIC"
        note = _notification_note("Future scanner failure", private)
        findings, disposition, diagnostic = self._ingest(_semgrep_capture([note]))
        facts = disposition["file_coverage"]
        self.assertEqual((facts["scanner_notifications"], facts["unlocated_records"],
                          facts["unparsed_files"], facts["files"]),
                         (1, 1, 0, []))
        self.assertNotIn(private, diagnostic + json.dumps(disposition))
        summary = self._report(findings, disposition)["summary"]
        self.assertFalse(summary["coverage_certified"])
        self.assertIn("1 semgrep scanner notification(s)", summary["coverage_note"])
        self.assertIn("without an identifiable file", summary["coverage_note"])
        self.assertNotIn(private, summary["coverage_note"])

    def test_malformed_notification_descriptors_are_unlocated_gaps(self):
        notes = [None, "notification", {}, {"descriptor": None},
                 {"descriptor": {}}, {"descriptor": {"id": 7}},
                 {"descriptor": {"id": []}}, {"descriptor": {"id": {}}}]
        findings, disposition, _diagnostic = self._ingest(_semgrep_capture(notes))
        facts = disposition["file_coverage"]
        self.assertEqual((facts["scanner_notifications"], facts["unlocated_records"],
                          facts["files"]), (len(notes), len(notes), []))
        self.assertFalse(self._report(findings, disposition)["summary"]["coverage_certified"])

    def test_syntax_error_and_stack_overflow_name_both_files_and_decertify(self):
        notes = [
            _notification_note(
                "Syntax error", "Syntax error at line /src/a.py:1:\n parser failed"),
            _notification_note(
                "Stack overflow", "Stack overflow at line /src/b.py:1:\n private"),
        ]
        findings, disposition, _diagnostic = self._ingest(
            _semgrep_capture(notes, paths=("a.py", "b.py")))
        rows = {row["file"]: row for row in disposition["file_coverage"]["files"]}
        self.assertEqual((rows["a.py"]["reason"], rows["b.py"]["reason"]),
                         ("syntax_error", "scanner_notification"))
        summary = self._report(findings, disposition)["summary"]
        self.assertFalse(summary["coverage_certified"])
        self.assertIn("a.py", summary["coverage_note"])
        self.assertIn("b.py (Stack overflow)", summary["coverage_note"])

    def test_a_timeout_whose_file_cannot_be_read_is_partial_and_unlocated(self):
        private = "PRIVATE-SCANNER-TEXT"
        notes = [_timeout_note("Timeout when running r on /src/a\nb.py:\n "),   # a newline in the path
                 _timeout_note(private), _timeout_note("Timeout when running r on /src/:\n "),
                 {"descriptor": {"id": "Timeout"}, "message": None},
                 {"descriptor": {"id": "Timeout"}, "message": {"text": 7}},
                 {"descriptor": "Timeout"}, None, "x"]
        findings, disposition, diagnostic = self._ingest(_semgrep_capture(notes))
        facts = disposition["file_coverage"]
        self.assertEqual((facts["status"], facts["unparsed_files"], facts["files"]), ("partial", 0, []))
        # #3610: the three malformed note/descriptor records now fail closed
        # alongside the five well-identified but unlocatable Timeout notes.
        self.assertEqual((facts["unlocated_records"], facts["rule_timeouts"],
                          facts["scanner_notifications"]), (8, 5, 3))
        self.assertEqual(len(findings), 1)
        self.assertNotIn(private, diagnostic + json.dumps(disposition))
        self.assertFalse(self._report(findings, disposition)["summary"]["coverage_certified"])

    def test_a_long_timed_out_path_is_published_bounded(self):
        note = _timeout_note("Timeout when running r on /src/%s.py:\n " % ("d/" * 2000))
        _, disposition, _ = self._ingest(_semgrep_capture([note]))
        self.assertLessEqual(len(only(disposition["file_coverage"]["files"])["file"]), 240)

    def test_a_hostile_rule_id_is_published_bounded_and_inert(self):
        raw_rule = "r\x1b[2J" + "x" * 2000
        note = _timeout_note("Timeout when running %s on /src/a.py:\n " % raw_rule)
        _, disposition, diagnostic = self._ingest(_semgrep_capture([note]))
        published = only(only(disposition["file_coverage"]["files"])["rules"])
        self.assertLessEqual(len(published), 240)
        self.assertIn(r"\x1b", published)
        self.assertNotIn("\x1b", published + diagnostic)

    def test_rule_disclosure_is_capped_with_an_omitted_count(self):
        notes = [_timeout_note("Timeout when running r%03d on /src/a.py:\n " % i)
                 for i in range(legacy._SEMGREP_DISCLOSED_RULES + 1)]
        _, disposition, diagnostic = self._ingest(_semgrep_capture(notes))
        row = only(disposition["file_coverage"]["files"])
        self.assertEqual((len(row["rules"]), row["rules_omitted"]), (100, 1))
        self.assertIn("1 additional rule(s) omitted", diagnostic)

    def test_only_semgrep_reads_the_notes(self):
        _, disposition, _ = self._ingest(_semgrep_capture(_real_timeouts()), tool="bandit")
        self.assertNotIn("file_coverage", disposition)

    def test_the_gate_line_names_the_timeouts(self):
        _, disposition, _ = self._ingest(_semgrep_capture(_real_timeouts()))
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            gate.disclose_file_coverage({"semgrep": disposition}, "current")
        self.assertIn("security-gate: current semgrep partial file coverage: 2 unparsed, "
                      "0 unavailable, 4 rule timeout(s)", stderr.getvalue())

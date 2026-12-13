"""#3747: the advisor asked about an own-package advisory can read what proves it.

An advisory the first-party proof establishes is confirmed with no advisor and never
queued (#3593). One it does not establish goes to the advisor as an ordinary
dependency claim, and that advisor was granted the lock's review cell alone: the
`Cargo.toml` that declares the package was in scope only when discovery happened to
put it beside the lock. In the sweep that raised this, every such advisory was a
crate whose workspace says `publish = false`, inherited through
`publish.workspace = true`: refused by rule, as it should be.

The proof now names, on the advisory it did not mark, the lock and the manifests it
read that declare the advisory's package (`tool_evidence.identity_files`), and the
advisor's scope is widened by those files only. Fixtures only: no model runs.
"""

import json
import os
import shutil
import tempfile
import unittest
from unittest import mock

import scripts.evidence as evidence
import scripts.ingest_tools as ingest_tools
import scripts.phases.evidence_scope as evidence_scope
import scripts.phases.runio as runio
import scripts.phases.verify_tools as verify_tools
import scripts.read_guard_hook as read_guard_hook
import scripts.run_manifest as run_manifest
import scripts.safe_write as safe_write
from tests._test_helpers import only

NAME, VERSION = "workspace-app", "1.0.0"
RUN = "run-3747"
QID = "0123456789abcdef"

#: The sweep's shape: the root manifest is both the workspace and its package, and
#: the package inherits `publish = false` from the workspace.
INHERITED_PUBLISH_FALSE = (
    '[workspace]\nmembers = ["crates/helper"]\n\n'
    '[workspace.package]\nversion = "%s"\npublish = false\n\n'
    '[package]\nname = "%s"\nversion.workspace = true\npublish.workspace = true\n'
    % (VERSION, NAME))
HELPER = '[package]\nname = "helper"\nversion.workspace = true\npublish.workspace = true\n'
LOCK = ('version = 3\n\n[[package]]\nname = "%s"\nversion = "%s"\n\n'
        '[[package]]\nname = "helper"\nversion = "%s"\n\n'
        '[[package]]\nname = "registry-dep"\nversion = "4.5.6"\n'
        'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
        % (NAME, VERSION, VERSION))


def _osv(name=NAME, version=VERSION):
    return {"results": [{"source": {"path": "/src/Cargo.lock"}, "packages": [{
        "package": {"name": name, "version": version, "ecosystem": "crates.io"},
        "vulnerabilities": [{"id": "RUSTSEC-2099-0001", "summary": "affected package",
                             "database_specific": {"severity": "HIGH"}}],
        "groups": []}]}]}


class _Tree(unittest.TestCase):
    MANIFEST = INHERITED_PUBLISH_FALSE

    def setUp(self):
        self.root = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.root, True)
        files = {"Cargo.lock": LOCK, "Cargo.toml": self.MANIFEST,
                 "crates/helper/Cargo.toml": HELPER,
                 "crates/helper/src/lib.rs": "pub fn f() {}\n", "src/main.rs": "fn main() {}\n"}
        for rel, text in files.items():
            path = os.path.join(self.root, rel)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(text)

    def _ingest(self, document=None):
        tools = os.path.join(self.root, "tools-out")
        os.makedirs(tools, exist_ok=True)
        with open(os.path.join(tools, "osv-scanner.json"), "w", encoding="utf-8") as fh:
            json.dump(document or _osv(), fh)
        with mock.patch("sys.stderr"):
            findings = ingest_tools.ingest_dir(tools, "g1", target_root=self.root)
        return only(findings)

    def _entry(self, finding):
        """The tool advisor's entry, in a run whose discovery put the lock in one
        group and the manifest in another: the manifest is not in the lock's cell."""
        os.makedirs(runio._pano(self.root), exist_ok=True)
        groups = [{"name": "Lock", "files": ["Cargo.lock", "src/main.rs"]},
                  {"name": "Manifests", "files": ["Cargo.toml", "crates/helper/Cargo.toml"]}]
        runio._write_json(run_manifest.manifest_path(self.root), {"run_id": RUN, "host": "claude"})
        runio._write_json(runio._pano(self.root, "groups.json"), {"groups": groups, "run_id": RUN})
        return verify_tools._tool_verify_entry(self.root, {"run_id": "r"}, QID, finding,
                                               "claude", None)

    def _abs(self, rel):
        return os.path.join(self.root, rel)


class TestAnAdvisoryTheProofRefuses(_Tree):
    def test_it_names_the_lock_and_the_manifest_that_declares_its_package(self):
        finding = self._ingest()
        self.assertFalse(evidence.is_first_party_advisory(finding))
        self.assertEqual(["Cargo.lock", "Cargo.toml"], evidence.identity_files(finding))
        # The member manifest declares another package: it is not named.
        self.assertNotIn("crates/helper/Cargo.toml", evidence.identity_files(finding))
        # And the finding still says what the adapter wrote: it is unmarked.
        self.assertNotIn("package_origin", finding["tool_evidence"])

    def test_the_advisors_scope_lists_them(self):
        entry = self._entry(self._ingest())
        files = set(entry["scope"]["files"])
        self.assertIn(self._abs("Cargo.toml"), files)
        self.assertIn(self._abs("Cargo.lock"), files)
        self.assertNotIn(self._abs("crates/helper/Cargo.toml"), files)
        self.assertIn(self._abs("Cargo.toml"), entry["prompt"])

    def test_the_read_scope_file_lists_the_manifest(self):
        entry = self._entry(self._ingest())
        scope_path = os.path.join(self.root, "read-scope.json")
        settings_path = os.path.join(self.root, "settings.json")
        read_guard_hook.install([entry], settings_path=settings_path, scope_path=scope_path)
        with open(scope_path, encoding="utf-8") as fh:
            written = json.load(fh)
        self.assertIn(self._abs("Cargo.toml"), json.dumps(written))

    def test_the_report_and_the_ci_gate_read_it(self):
        """A new fact on a finding goes through both readers (#3915 lesson)."""
        import contextlib
        import io
        import scripts.security_gate as gate
        import scripts.synth.findings as findings_mod
        import scripts.synth.report as report_mod
        import scripts.synth.tool_axis as tool_axis_mod
        finding = self._ingest()
        report = report_mod.build_report(report_mod.ReportInputs(
            run=report_mod.RunConfig(target="project", fail_on="high",
                                     timestamp="2026-12-13T00:00:00Z"),
            findings=findings_mod.FindingSet(findings=[json.loads(json.dumps(finding))],
                                             verdicts={}, verdicts_supplied=True),
            tools=tool_axis_mod.ToolAxis(tools_ran={"osv-scanner"},
                                         dispositions={"osv-scanner": {"status": "ok", "findings": 1}})))
        published = only(report["findings"])
        self.assertEqual(["Cargo.lock", "Cargo.toml"],
                         published["tool_evidence"]["identity_files"])
        manifest = os.path.join(self.root, "manifest.json")
        with open(manifest, "w", encoding="utf-8") as fh:
            json.dump({"selected": ["osv-scanner"], "produced": ["osv-scanner"], "missing": []}, fh)
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = gate.main(["--tools-dir", os.path.join(self.root, "tools-out"),
                              "--manifest", manifest])
        said = out.getvalue() + err.getvalue()
        self.assertNotIn("Traceback", said)
        # A HIGH own-package advisory the proof refused is a HIGH finding: it fails.
        self.assertEqual(1, code, said)

    def test_its_identity_is_unchanged(self):
        named = self._ingest()
        bare = json.loads(json.dumps(named))
        del bare["tool_evidence"]["identity_files"]
        self.assertEqual(evidence.finding_fingerprint(bare), evidence.finding_fingerprint(named))


class TestAMemberCrate(_Tree):
    """The advisory names a member: its own manifest is named, and the root's is not."""

    def test_the_member_manifest_is_named(self):
        finding = self._ingest(_osv(name="helper"))
        self.assertEqual(["Cargo.lock", "crates/helper/Cargo.toml"],
                         evidence.identity_files(finding))


class TestAnAdvisoryTheProofMarks(_Tree):
    MANIFEST = '[package]\nname = "%s"\nversion = "%s"\n' % (NAME, VERSION)

    def test_a_marked_advisory_names_nothing(self):
        finding = self._ingest()
        self.assertTrue(evidence.is_first_party_advisory(finding))
        self.assertEqual([], evidence.identity_files(finding))


class TestNothingIsGrantedThatWasNotReadWhole(_Tree):
    def _unstable(self, name):
        """`name` changes while the proof reads it (`safe_write._drain`, the seam)."""
        real = safe_write._drain

        def drain(path, stream, limit):
            raw = real(path, stream, limit)
            if os.path.basename(path) == name and os.path.dirname(path) == self.root:
                with open(path, "a", encoding="utf-8") as fh:
                    fh.write("# changed\n")
            return raw
        return mock.patch.object(safe_write, "_drain", side_effect=drain)

    def test_an_unstable_manifest_is_not_named(self):
        with self._unstable("Cargo.toml"):
            finding = self._ingest()
        self.assertNotIn("Cargo.toml", evidence.identity_files(finding))

    def test_an_unstable_lock_names_nothing(self):
        with self._unstable("Cargo.lock"):
            finding = self._ingest()
        self.assertEqual([], evidence.identity_files(finding))

    def test_a_package_the_lock_does_not_list_names_nothing(self):
        # The proof read the lock and found no such identity: it proved nothing
        # about this package, so it grants nothing for it.
        finding = self._ingest(_osv(version="9.9.9"))
        self.assertEqual([], evidence.identity_files(finding))

    def test_a_masked_record_names_nothing(self):
        masked = _osv(name="[REDACTED_TOKEN]")
        finding = self._ingest(masked)
        self.assertEqual([], evidence.identity_files(finding))

    def test_a_planted_path_grants_nothing(self):
        finding = self._ingest()
        finding["tool_evidence"]["identity_files"] = [
            "../outside/Cargo.toml", "/etc/passwd", "absent/Cargo.toml", ".git/config",
            "Cargo.toml"]
        self.assertEqual(["Cargo.toml"], evidence_scope.identity_paths(self.root, finding))

    def test_an_agent_finding_cannot_claim_files(self):
        claim = {"id": "AG-1", "title": "t", "location": {"file": "Cargo.lock"},
                 "tool_evidence": {"identity_files": ["Cargo.toml"]}}
        self.assertEqual([], evidence.identity_files(claim))
        self.assertEqual([], evidence_scope.identity_paths(self.root, claim))


class TestADirectoryReplacedAfterTheCheck(_Tree):
    """#3843: the proof's reads start at the target root and follow no link below it.
    A directory on a confined path that is replaced by a link before the read is
    refused, as a changed file is: nothing is proved from what it points at."""

    def setUp(self):
        super().setUp()
        self.outside = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.outside, True)
        os.makedirs(os.path.join(self.outside, "helper"))
        with open(os.path.join(self.outside, "helper", "Cargo.toml"), "w", encoding="utf-8") as fh:
            fh.write('[package]\nname = "helper"\nversion = "%s"\n' % VERSION)

    def test_a_member_directory_swapped_for_a_link_proves_nothing(self):
        # The member's own manifest inherits `publish = false`: not first-party. A
        # directory that is a link when the read reaches it is refused, and proves nothing.
        self.assertFalse(evidence.is_first_party_advisory(self._ingest(_osv(name="helper"))))
        real_open, swapped = safe_write.os.open, []

        def swapping(path, flags, *args, **kwargs):
            if path == "crates" and not swapped:
                member = os.path.join(self.root, "crates", "helper")
                os.rename(member, member + ".was")
                os.symlink(os.path.join(self.outside, "helper"), member)
                swapped.append(member)
            return real_open(path, flags, *args, **kwargs)
        with mock.patch.object(safe_write.os, "open", side_effect=swapping):
            finding = self._ingest(_osv(name="helper"))
        self.assertTrue(swapped)
        self.assertFalse(evidence.is_first_party_advisory(finding))
        self.assertNotIn("package_origin", finding["tool_evidence"])


class TestTheAdvisorIsToldWhatToAsk(unittest.TestCase):
    def test_the_prompt_has_the_first_party_rules(self):
        path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                            "skill", "agents", "advisor.md")
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
        self.assertIn("the question is whether this project version is in the affected range, "
                      "not whether it is an external dependency", text)
        self.assertIn("Being the project's own package is never grounds for rejection.", text)
        self.assertIn("(`publish = false`, set or inherited from the workspace)", text)
        self.assertIn("answer `NEEDS_MORE_INFO`", text)


if __name__ == "__main__":
    unittest.main()

"""#1528: osv-scanner had no live-tool coverage -- every test replayed a single
offline-captured OSV_REAL_SAMPLE JSON literal rather than running the binary.

That shape cannot catch the failure that actually happened. #calibration-1: the
image's offline OSV databases were warmed for npm + PyPI only, so on the first
Go/RubyGems target osv-scanner exited 127, produced nothing, and sank
certification. A replayed sample is green in exactly that world.

So this runs the real binary against all three vendored ecosystems. If a future
image warms fewer databases, the ecosystem that lost its DB fails here by name.
"""
import os
import shutil
import unittest

from tests._test_helpers import assert_adapter_finds, fixture_path, skip_or_fail
from tests.tools.helpers import OK_SCAN_EXIT_CODES, in_tools_image

# (fixture, the manifest that makes it applicable) -- named so a failure says
# WHICH ecosystem lost coverage, not just "osv-scanner found nothing".
ECOSYSTEMS = (
    ("vulnerable-python", "requirements.txt", "requests", "2.25.1",
     "CVE-2023-32681", {"GHSA-j8r2-6x86-q33q"}),
    ("vulnerable-node", "package-lock.json", "lodash", "4.17.20",
     "CVE-2020-28500", {"GHSA-29mw-wpgm-hmr9"}),
    ("vulnerable-rust", "Cargo.lock", "time", "0.1.45",
     "CVE-2020-26235", {"GHSA-wcg3-cvx6-7396", "RUSTSEC-2020-0071"}),
)


class TestOsvScannerIntegration(unittest.TestCase):
    def setUp(self):
        if not in_tools_image():
            skip_or_fail(self, "not running inside panopticon-tools; osv-scanner needs "
                               "the image's baked assets")
        if not shutil.which("osv-scanner"):
            skip_or_fail(self, "osv-scanner not installed on this host")

    def test_finds_advisories_in_every_vendored_ecosystem(self):
        for fixture, manifest, package, version, cve, advisories in ECOSYSTEMS:
            with self.subTest(ecosystem=fixture, manifest=manifest):
                findings = assert_adapter_finds(
                    self, "osv-scanner", fixture, ok_codes=OK_SCAN_EXIT_CODES,
                    matches=lambda f: (
                        f["location"]["file"].endswith("/" + fixture + "/" + manifest)
                        and f["tool_evidence"]["package_name"] == package
                        and f["tool_evidence"]["vulnerable_versions"] == version
                        and (cve in (f.get("citations") or {}).get("cve", [])
                             or f["tool_evidence"]["rule_id"] in advisories)))
                self.assertTrue(
                    any((f.get("citations") or {}) or
                        (f.get("tool_evidence") or {}).get("rule_id")
                        for f in findings),
                    "%s findings carry no advisory identifier at all" % fixture)


class TestTheHashedLockfileFormIsRead(unittest.TestCase):
    """#3791: Panopticon's own lockfile is a hash-pinned `requirements.txt`, and the CI
    gate credits osv-scanner with auditing Python on the strength of it. If the pinned
    binary read nothing from `name==version \\` followed by `--hash` lines, that credit
    would be the false pass #3791 closes. So the real binary must report the advisory
    from a file in exactly that form, and nothing for it from the same file without
    the pin."""

    POSITIVE, NEGATIVE = "hashed-python", "hashed-python-clean"

    def setUp(self):
        if not in_tools_image():
            skip_or_fail(self, "not running inside panopticon-tools; osv-scanner needs "
                               "the image's baked assets")
        if not shutil.which("osv-scanner"):
            skip_or_fail(self, "osv-scanner not installed on this host")

    def test_the_vulnerable_pin_is_reported_from_the_hashed_file(self):
        python = next(row for row in ECOSYSTEMS if row[0] == "vulnerable-python")
        _fixture, _manifest, package, version, cve, advisories = python
        with open(os.path.join(fixture_path(self.POSITIVE) or "", "requirements.txt"),
                  encoding="utf-8") as fh:
            self.assertIn("%s==%s \\\n    --hash=sha256:" % (package, version), fh.read())
        assert_adapter_finds(
            self, "osv-scanner", self.POSITIVE, ok_codes=OK_SCAN_EXIT_CODES,
            matches=lambda f: (
                f["location"]["file"].endswith("/%s/requirements.txt" % self.POSITIVE)
                and f["tool_evidence"]["package_name"] == package
                and f["tool_evidence"]["vulnerable_versions"] == version
                and (cve in (f.get("citations") or {}).get("cve", [])
                     or f["tool_evidence"]["rule_id"] in advisories)))

    def test_the_same_file_without_it_reports_nothing_for_it(self):
        from scripts.tools import ADAPTERS
        target = fixture_path(self.NEGATIVE)
        if target is None:
            skip_or_fail(self, "%s fixture not found" % self.NEGATIVE)
        adapter = ADAPTERS["osv-scanner"]
        self.assertTrue(adapter.is_applicable(target))
        raw, rc = adapter.invoke(target)
        self.assertIn(rc, OK_SCAN_EXIT_CODES, "osv-scanner errored (rc %s)" % rc)
        findings = adapter.parse(raw, "g1")
        self.assertEqual([], [f for f in findings
                              if f["tool_evidence"].get("package_name") == "requests"])


if __name__ == "__main__":  # pragma: no cover
    unittest.main()

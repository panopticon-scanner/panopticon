"""Tests for OCRDb domain catalog loading, validation, and domain-to-panel mapping."""

import hashlib
import json
import os
import tempfile
import unittest
from unittest import mock

import scripts.ocrdb as ocrdb


class TestOcrdb(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.bundle = ocrdb.load_bundle()  # the vendored 0.7.0 file
        # #run7 TST-E1A: fail clearly here if the vendored bundle didn't load,
        # instead of letting earlier (alphabetically-ordered) tests trip over a
        # None bundle with a confusing IndexError/TypeError.
        assert cls.bundle is not None, "vendored ocrdb bundle failed to load"

    def test_vendored_bundle_loads_with_ten_domains(self):
        self.assertIsNotNone(self.bundle, "vendored ocrdb-0.7.0.json must load")
        self.assertEqual(self.bundle["version"], "0.7.0")
        self.assertEqual(ocrdb.BUNDLE_VERSION, self.bundle["version"])
        self.assertEqual(os.path.basename(ocrdb.DEFAULT_BUNDLE_PATH), "ocrdb-0.7.0.json")
        self.assertEqual(len(self.bundle["domains"]), 10)

    def test_domain_menu_returns_sorted_entries(self):
        menu = ocrdb.domain_menu(self.bundle, "SEC")
        self.assertTrue(menu)
        codes = [m["code"] for m in menu]
        self.assertEqual(codes, sorted(codes))
        first = menu[0]
        self.assertEqual(set(first), {"code", "name", "severity", "cwe"})
        self.assertTrue(first["code"].startswith("SEC-"))

    def test_domain_menu_unknown_domain_is_empty(self):
        self.assertEqual(ocrdb.domain_menu(self.bundle, "ZZZ"), [])
        self.assertEqual(ocrdb.domain_menu(None, "SEC"), [])

    def test_validate_code(self):
        real = ocrdb.domain_menu(self.bundle, "SEC")[0]["code"]
        self.assertTrue(ocrdb.validate_code(self.bundle, real))
        self.assertFalse(ocrdb.validate_code(self.bundle, "SEC-ZZZ"))
        self.assertFalse(ocrdb.validate_code(self.bundle, "garbage"))
        self.assertFalse(ocrdb.validate_code(self.bundle, ""))

    def test_domain_of_and_fallback(self):
        self.assertEqual(ocrdb.domain_of("SEC-A1A"), "SEC")
        self.assertIsNone(ocrdb.domain_of("garbage"))
        self.assertEqual(ocrdb.domain_fallback("SEC"), "SEC-X0X")

    def test_domain_to_panel_covers_ten_domains(self):
        # every bundle domain maps to a panel; "ZZZ" is the #1034 domainless
        # sentinel (UNKNOWN_DOMAIN_FALLBACK), not a real bundle domain.
        self.assertEqual(set(ocrdb.DOMAIN_TO_PANEL) - {"ZZZ"}, set(self.bundle["domains"]))
        expected_mappings = {
            "SEC": "security",
            "COD": "code",
            "ARC": "architecture",
            "TST": "test",
            "DAT": "database",
            "QAL": "code",
            "AGT": "code",
            "OPS": "code",
            "ACC": "code",
            "LNG": "code",
            "ZZZ": "code",
        }
        for domain, panel in expected_mappings.items():
            self.assertEqual(ocrdb.DOMAIN_TO_PANEL.get(domain), panel, f"Domain {domain} mismatch")
        self.assertEqual(ocrdb.domain_of(ocrdb.UNKNOWN_DOMAIN_FALLBACK), "ZZZ")

    def test_absent_bundle_returns_none(self):
        self.assertIsNone(ocrdb.load_bundle("/no/such/ocrdb.json"))

    def test_corrupt_bundle_raises(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "bad.json")
            with open(p, "w") as fh:
                fh.write("{ not json")
            with self.assertRaises(ValueError):
                ocrdb.load_bundle(p)

    def test_a_bundle_that_cannot_be_read_raises_the_one_error_its_callers_name(self):
        """#3741: a present bundle that cannot be opened (`PermissionError`), or nested
        past the stack (`RecursionError`), or not UTF-8, escaped as itself. The two
        entry points catch `ValueError` and say "OCRDb bundle unreadable"; anything
        else ended the run on an unnamed error or a traceback."""
        with tempfile.TemporaryDirectory() as d:
            deep = os.path.join(d, "deep.json")
            with open(deep, "w") as fh:
                fh.write('{"domains": ' + "[" * 100_000 + "]" * 100_000 + "}")
            binary = os.path.join(d, "binary.json")
            with open(binary, "wb") as fh:
                fh.write(b'{"domains": {"\xff\xfe": 1}}')
            for path in (deep, binary):
                with self.subTest(path=os.path.basename(path)), self.assertRaises(ValueError):
                    ocrdb.load_bundle(path)
            locked = os.path.join(d, "locked.json")
            with open(locked, "w") as fh:
                json.dump({"domains": {}}, fh)
            with mock.patch("builtins.open", side_effect=PermissionError(13, "Permission denied", locked)):
                with self.assertRaises(ValueError) as raised:
                    ocrdb.load_bundle(locked)
            self.assertIn(locked, str(raised.exception))
            self.assertIn("Permission denied", str(raised.exception))
            self.assertIn("unreadable", str(raised.exception))
            self.assertEqual({"domains": {}}, ocrdb.load_bundle(locked))

    def test_malformed_bundle_missing_domains_raises(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "nodomains.json")
            with open(p, "w") as fh:
                json.dump({"version": "0.3.1"}, fh)
            with self.assertRaises(ValueError):
                ocrdb.load_bundle(p)

    def test_malformed_per_domain_entries_handled_gracefully(self):
        # Bundle with non-dict domain, non-dict entries, and non-dict entry values
        malformed_bundle = {
            "domains": {
                "SEC": "not-a-dict",
                "COD": {"entries": "not-a-dict"},
                "DAT": {
                    "entries": {"DAT-1": "not-a-dict", "DAT-2": None, "DAT-3": {"name": "valid"}}
                },
            }
        }
        self.assertEqual(ocrdb.domain_menu(malformed_bundle, "SEC"), [])
        self.assertEqual(ocrdb.domain_menu(malformed_bundle, "COD"), [])
        dat_menu = ocrdb.domain_menu(malformed_bundle, "DAT")
        self.assertEqual(len(dat_menu), 1)
        self.assertEqual(dat_menu[0]["code"], "DAT-3")

        self.assertEqual(ocrdb.domain_criteria(malformed_bundle, "SEC"), [])
        self.assertEqual(ocrdb.domain_criteria(malformed_bundle, "COD"), [])
        self.assertEqual(ocrdb.domain_criteria(malformed_bundle, "DAT"), [])
        self.assertIsNone(ocrdb.default_severity(malformed_bundle, "DAT-1"))
        # #run7 TST-A2D: validate_code funnels through the same _safe_get_dict
        # unwrap -- exercise it on the malformed bundle too (empty-domain entries
        # -> False; a present entry key -> True, regardless of its value shape).
        self.assertFalse(ocrdb.validate_code(malformed_bundle, "SEC-A1A"))
        self.assertFalse(ocrdb.validate_code(malformed_bundle, "COD-1"))
        self.assertTrue(ocrdb.validate_code(malformed_bundle, "DAT-3"))


class TestDomainMenuSeverity(unittest.TestCase):
    """#1034: domain_menu flags an assumed severity rather than silently
    fabricating 'MEDIUM' for a bundle entry that omits default_severity."""

    def test_menu_flags_assumed_severity(self):
        bundle = {
            "domains": {
                "XXX": {
                    "entries": {
                        "XXX-A1A": {"name": "no-sev"},  # no default_severity
                        "XXX-A1B": {"name": "has-sev", "default_severity": "HIGH"},
                    }
                }
            }
        }
        menu = {e["code"]: e for e in ocrdb.domain_menu(bundle, "XXX")}
        self.assertEqual(menu["XXX-A1A"]["severity"], "MEDIUM")
        self.assertTrue(menu["XXX-A1A"]["severity_assumed"])
        self.assertEqual(menu["XXX-A1B"]["severity"], "HIGH")
        self.assertNotIn("severity_assumed", menu["XXX-A1B"])  # real severity
        # default_severity() stays None for the absent case (the two agree)
        self.assertIsNone(ocrdb.default_severity(bundle, "XXX-A1A"))

    def test_real_bundle_menu_has_no_assumed_severities(self):
        # every pinned-bundle entry carries a real severity -> no marker today
        b = ocrdb.load_bundle()
        for dom in b["domains"]:
            for entry in ocrdb.domain_menu(b, dom):
                self.assertNotIn("severity_assumed", entry, entry["code"])


class TestDomainCriteria(unittest.TestCase):
    """#1035: domain_criteria returns only the codes that carry criteria text."""

    def test_real_bundle_has_criteria_across_domains(self):
        b = ocrdb.load_bundle()
        total = sum(len(ocrdb.domain_criteria(b, d)) for d in b["domains"])
        self.assertGreater(total, 100)  # 129 in 0.6.0; every code of 0.7.0 has them
        for d in b["domains"]:
            for c in ocrdb.domain_criteria(b, d):
                self.assertEqual(set(c), {"code", "name", "criteria"})
                self.assertTrue(c["criteria"])
                self.assertTrue(c["code"].startswith(d + "-"))

    def test_gated_on_presence(self):
        bundle = {
            "domains": {
                "XXX": {
                    "entries": {
                        "XXX-A1A": {"name": "has", "criteria": "must X"},
                        "XXX-A1B": {"name": "none"},
                    }
                }
            }
        }
        crit = ocrdb.domain_criteria(bundle, "XXX")
        self.assertEqual([c["code"] for c in crit], ["XXX-A1A"])  # A1B omitted

    def test_empty_on_bad_or_criteria_less(self):
        self.assertEqual(ocrdb.domain_criteria(None, "SEC"), [])
        self.assertEqual(ocrdb.domain_criteria({}, "SEC"), [])
        self.assertEqual(ocrdb.domain_criteria(ocrdb.load_bundle(), "ZZZ"), [])


# #3856: the release assets of OCRDb v0.7.0, by the digests its release page lists.
RELEASE_BUNDLE_SHA256 = "a626b1a050f583d5a71165b4e881ab57b9f270c9fb1228603bf0970b3bed0ea6"
RELEASE_GUIDE_SHA256 = "82edbf870560d19a4f822682edb6bfb22a81139993ba4654c4906e0e5564c9c3"
GUIDE_FIXTURE = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                             "fixtures", "ocrdb-0.7.0-guide.tsv")
_SEVERITIES = ("INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL")


def _file_bytes(path):
    with open(path, "rb") as fh:
        return fh.read()


class TestTheVendoredRelease(unittest.TestCase):
    """#3856: the shipped catalog is the 0.7.0 release asset, unchanged, and every code
    of it is read by the range path that 0.6.0, which had no range, left dormant."""

    @classmethod
    def setUpClass(cls):
        cls.bundle = ocrdb.load_bundle()
        assert cls.bundle is not None, "vendored ocrdb bundle failed to load"
        cls.entries = {code: entry for block in cls.bundle["domains"].values()
                       for code, entry in block["entries"].items()}

    def test_the_bundle_is_the_release_asset_byte_for_byte(self):
        self.assertEqual(RELEASE_BUNDLE_SHA256,
                         hashlib.sha256(_file_bytes(ocrdb.DEFAULT_BUNDLE_PATH)).hexdigest())

    def test_it_holds_457_codes_in_the_ten_domains(self):
        self.assertEqual({"ACC": 11, "AGT": 16, "ARC": 71, "COD": 99, "DAT": 27, "LNG": 9,
                          "OPS": 9, "QAL": 51, "SEC": 87, "TST": 77},
                         {domain: len(block["entries"])
                          for domain, block in self.bundle["domains"].items()})
        self.assertEqual(457, len(self.entries))
        # A code is filed under its own domain, so `domain_of` finds its entry.
        self.assertEqual([], [code for domain, block in self.bundle["domains"].items()
                              for code in block["entries"] if ocrdb.domain_of(code) != domain])

    def test_every_code_has_a_range_the_reader_accepts_with_its_default_inside(self):
        unread, outside = [], []
        for code in self.entries:
            bounds = ocrdb.severity_range(self.bundle, code)
            default = ocrdb.default_severity(self.bundle, code)
            if bounds is None or default not in _SEVERITIES:
                unread.append(code)
                continue
            floor, ceiling = bounds["floor"], bounds["ceiling"]
            if not (floor in _SEVERITIES and ceiling in _SEVERITIES
                    and _SEVERITIES.index(floor) <= _SEVERITIES.index(default)
                    <= _SEVERITIES.index(ceiling)):
                outside.append((code, floor, default, ceiling))
        self.assertEqual([], unread)
        self.assertEqual([], outside)

    def test_every_rung_can_be_cited_and_lands_inside_the_range(self):
        # `synth.codes._cited_rung_target` reads `condition` and `to`. A raise rung has to
        # reach above the default and stop at the ceiling; a lower rung the other way.
        wrong = []
        for code, entry in self.entries.items():
            bounds = entry["severity_range"]
            default = _SEVERITIES.index(entry["default_severity"])
            floor, ceiling = (_SEVERITIES.index(bounds[key]) for key in ("floor", "ceiling"))
            for name, low, high in (("raise_when", default + 1, ceiling),
                                    ("lower_when", floor, default - 1)):
                rungs = bounds.get(name, [])
                if not isinstance(rungs, list):
                    wrong.append((code, name, "not a list"))
                    continue
                for index, rung in enumerate(rungs):
                    target = rung.get("to") if isinstance(rung, dict) else None
                    if not (target in _SEVERITIES and low <= _SEVERITIES.index(target) <= high
                            and isinstance(rung.get("condition"), str)
                            and rung["condition"].strip()):
                        wrong.append((code, "%s[%d]" % (name, index), target))
        self.assertEqual([], wrong)

    def test_a_code_with_room_to_move_has_a_rung_to_cite(self):
        # Above the default only a cited `raise_when` rung is honoured, so a code whose
        # ceiling is above its default and has no such rung could never be raised.
        stuck = []
        for code, entry in self.entries.items():
            bounds = entry["severity_range"]
            default = _SEVERITIES.index(entry["default_severity"])
            if _SEVERITIES.index(bounds["ceiling"]) > default and not bounds.get("raise_when"):
                stuck.append((code, "raise_when"))
            if _SEVERITIES.index(bounds["floor"]) < default and not bounds.get("lower_when"):
                stuck.append((code, "lower_when"))
        self.assertEqual([], stuck)

    def test_every_code_has_criteria(self):
        listed = {item["code"] for domain in self.bundle["domains"]
                  for item in ocrdb.domain_criteria(self.bundle, domain)}
        self.assertEqual(set(self.entries), listed)

    def test_no_fallback_code_is_an_entry(self):
        # `<DOM>-X0X` is the catalog-gap signal because it is NOT in the catalog
        # (`validate_code`). 0.7.0 filled 59 gaps with ordinary codes, not with these.
        for domain in list(self.bundle["domains"]) + [ocrdb.UNKNOWN_DOMAIN]:
            with self.subTest(domain=domain):
                self.assertFalse(ocrdb.validate_code(self.bundle, ocrdb.domain_fallback(domain)))
        self.assertEqual([], [code for code in self.entries if ocrdb.is_fallback_code(code)])

    def test_every_domain_has_a_guide(self):
        self.assertEqual([], [domain for domain in self.bundle["domains"]
                              if not ocrdb.domain_outline(self.bundle, domain)])

    def test_the_guide_fixture_is_the_release_asset_byte_for_byte(self):
        self.assertEqual(RELEASE_GUIDE_SHA256,
                         hashlib.sha256(_file_bytes(GUIDE_FIXTURE)).hexdigest())

    def test_the_generator_writes_the_release_s_guide_byte_for_byte(self):
        # OCRDb's build writes this file too, and pins it against a copy of panopticon's
        # output. This is the other direction: our generator, on the bundle we ship,
        # against the file OCRDb released.
        rendered = ocrdb.render_guide_tsv(self.bundle)
        self.assertIsNotNone(rendered)
        self.assertEqual(_file_bytes(GUIDE_FIXTURE), rendered.encode("utf-8"))


if __name__ == "__main__":
    unittest.main()

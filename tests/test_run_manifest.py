import contextlib
import io
import json
import os
import re
import subprocess
import tempfile
import types
import unittest
from unittest import mock

import scripts.config_schema as cs
import scripts.run_manifest as rm
from scripts import hosts


class TestRunManifest(unittest.TestCase):
    def setUp(self):
        self._d = tempfile.TemporaryDirectory()
        self.root = self._d.name
        self.addCleanup(self._d.cleanup)

    def test_write_manifest_does_not_truncate_existing(self):   # #1033
        rm.write_manifest(self.root, {"run_id": "first"})
        with self.assertRaises(FileExistsError):
            rm.write_manifest(self.root, {"run_id": "second"})
        # the refused write must NOT have truncated the original ("x", not "w")
        self.assertEqual(rm.load_manifest(self.root)["run_id"], "first")

    def test_reset_run_propagates_real_removal_error(self):   # #1033
        rm.write_manifest(self.root, {"run_id": "x"})
        with mock.patch("scripts.run_manifest.os.remove",
                        side_effect=PermissionError("denied")):
            with self.assertRaises(PermissionError):
                rm.reset_run(self.root)      # a REAL failure must not be swallowed
        # an absent manifest stays a benign False (FileNotFoundError only)
        with tempfile.TemporaryDirectory() as empty:
            self.assertFalse(rm.reset_run(empty))

    def _params(self, **over):
        p = dict(target=self.root, review_root=self.root, host="claude",
                 security_mode="standard",
                 flags={"fail_on": "high", "severity": "all", "tools": True})
        p.update(over)
        return p

    def test_build_manifest_shape(self):
        m = rm.build_manifest(**self._params())
        self.assertEqual(m["schema_version"], rm.SCHEMA_VERSION)
        self.assertTrue(m["run_id"])
        self.assertEqual(m["review_root"], os.path.abspath(self.root))
        self.assertEqual(m["host"], "claude")
        self.assertEqual(m["security_mode"], "standard")
        # only the recognized flag keys are retained
        self.assertEqual(set(m["flags"]), set(rm._FLAG_KEYS))
        self.assertEqual(m["flags"]["fail_on"], "high")

    def test_the_manifest_records_the_strict_state_and_no_fallbacks_yet(self):
        # #3582: so a calibration pair can be checked after the fact.
        self.assertIs(False, rm.build_manifest(**self._params())[rm.MODEL_STRICT])
        m = rm.build_manifest(**self._params(), model_strict=True)
        self.assertIs(True, m["model_strict"])
        self.assertEqual([], m["model_substitutions"])

    def test_a_fallback_is_recorded_once_per_entry_on_disk(self):
        sub = {"requested": "gemini-4-carbon-high", "bound": "gemini-4-argon-high",
               "route": "key", "rung": 1, "reason": "not listed on route key"}
        self.assertIsNone(rm.record_model_substitution(self.root, None, "review-g-SEC", sub))
        rm.write_manifest(self.root, rm.build_manifest(**self._params()))
        rm.record_model_substitution(self.root, None, "review-g-SEC", sub)
        rm.record_model_substitution(self.root, None, "review-g-SEC", dict(sub, rung=2))
        rm.record_model_substitution(self.root, None, "review-g-COD", sub)
        self.assertEqual([dict(sub, entry="review-g-SEC"), dict(sub, entry="review-g-COD")],
                         rm.load_manifest(self.root)["model_substitutions"])

    def test_a_retired_model_name_is_recorded_once_per_entry_on_disk(self):
        # #3895
        alias = {"bound": "gemini-4-argon-high", "answered_by": "gemini-4-carbon",
                 "since": "2026-12-15", "source": "https://aistudio.google.com/docs/pricing"}
        self.assertIsNone(rm.record_provider_alias(self.root, None, "review-g-SEC", alias))
        rm.write_manifest(self.root, rm.build_manifest(**self._params()))
        self.assertNotIn("provider_aliases", rm.load_manifest(self.root))
        rm.record_provider_alias(self.root, None, "review-g-SEC", alias)
        rm.record_provider_alias(self.root, None, "review-g-SEC", dict(alias, since="x"))
        rm.record_provider_alias(self.root, None, "review-g-COD", alias)
        manifest = rm.load_manifest(self.root)
        self.assertEqual([dict(alias, entry="review-g-SEC"), dict(alias, entry="review-g-COD")],
                         manifest["provider_aliases"])
        self.assertEqual([], manifest["model_substitutions"])       # its own list

    def test_a_new_manifest_carries_no_delta_keys(self):
        """#3736: `base`, `pr`, `pr_base` and `worktree` were the delta review's. A
        manifest written now has none of them, and the builder takes none."""
        m = rm.build_manifest(**self._params())
        for key in ("base", "pr", "pr_base", "worktree"):
            self.assertNotIn(key, m)
            with self.assertRaises(TypeError):
                rm.build_manifest(**self._params(), **{key: "x"})
        self.assertNotIn("gate_scope", m["flags"])
        self.assertNotIn("diff_context", m["flags"])

    def test_a_manifest_from_before_still_resumes_when_it_was_not_a_delta_run(self):
        """A run folder made by 5.4 carries the old keys, all null, and the two old
        flags. They are not anti-drift keys any more: a bare resume conflicts with nothing."""
        m = rm.build_manifest(**self._params())
        m.update(base=None, pr=None, pr_base=None, worktree=None)
        m["flags"].update(gate_scope="on-diff", diff_context=None)
        self.assertEqual([], rm.conflicting_flags(m, flags=dict(self._params()["flags"])))
        self.assertEqual([], rm.conflicting_flags(m))

    def test_new_run_id_is_distinct(self):
        self.assertNotEqual(rm.new_run_id(), rm.new_run_id())

    def test_write_once_then_load(self):
        m = rm.build_manifest(**self._params())
        path = rm.write_manifest(self.root, m)
        self.assertTrue(os.path.isfile(path))
        loaded = rm.load_manifest(self.root)
        self.assertEqual(loaded["run_id"], m["run_id"])

    def test_write_refuses_second_write(self):
        rm.write_manifest(self.root, rm.build_manifest(**self._params()))
        with self.assertRaises(FileExistsError):
            rm.write_manifest(self.root, rm.build_manifest(**self._params()))

    def test_load_absent_returns_none(self):
        self.assertIsNone(rm.load_manifest(self.root))

    def test_load_unparseable_returns_none(self):
        os.makedirs(os.path.join(self.root, ".panopticon"), exist_ok=True)
        with open(rm.manifest_path(self.root), "w") as fh:
            fh.write("{ not json")
        self.assertIsNone(rm.load_manifest(self.root))

    def test_no_conflict_when_incoming_none(self):
        # a bare `driver run` re-invocation passes nothing -> always resumes
        m = rm.build_manifest(**self._params())
        self.assertEqual(rm.conflicting_flags(m), [])

    def test_no_conflict_when_matching(self):
        m = rm.build_manifest(**self._params())
        self.assertEqual(
            rm.conflicting_flags(m, security_mode="standard",
                                 flags={"fail_on": "high"}),
            [])

    def test_tools_downgrade_is_one_way_and_only_for_an_explicit_false(self):
        for original in (True, None):
            with self.subTest(original=original):
                m = rm.build_manifest(**self._params(flags={"tools": original,
                                                          "fail_on": "high"}))
                self.assertTrue(rm.is_tools_downgrade(m, {"tools": False}))
                self.assertEqual(rm.conflicting_flags(m, flags={"tools": False}), [])
                self.assertFalse(rm.is_tools_downgrade(m, None))
                self.assertFalse(rm.is_tools_downgrade(m, {}))
                self.assertFalse(rm.is_tools_downgrade(m, {"tools": None}))
                self.assertEqual(rm.conflicting_flags(m, flags={"tools": original}), [])
                self.assertEqual(rm.conflicting_flags(m, flags={}), [])
                self.assertEqual(rm.conflicting_flags(m, flags={"tools": None}), [])
                conflicts = rm.conflicting_flags(m, flags={"tools": False,
                                                           "fail_on": "critical"})
                self.assertEqual(len(conflicts), 1)
                self.assertIn("flags.fail_on", conflicts[0])
        m = rm.build_manifest(**self._params(flags={"tools": False}))
        self.assertFalse(rm.is_tools_downgrade(m, {"tools": False}))
        self.assertEqual(rm.conflicting_flags(m, flags={"tools": False}), [])
        self.assertFalse(rm.is_tools_downgrade(m, {"tools": True}))
        self.assertEqual(len(rm.conflicting_flags(m, flags={"tools": True})), 1)
        self.assertIn("flags.tools", rm.conflicting_flags(m, flags={"tools": True})[0])

    def test_record_tools_downgrade_persists_change_without_drifting_other_keys(self):
        manifest = rm.build_manifest(**self._params(flags={"tools": True,
                                                       "fail_on": "high",
                                                       "max_verify": 4}))
        manifest["flag_changes"] = [{"flag": "earlier", "at": "before"}]
        rm.write_manifest(self.root, manifest)
        with mock.patch("scripts.run_manifest._now_iso", return_value="2026-09-25T12:00:00Z"):
            rm.record_tools_downgrade(self.root, manifest)
        loaded = rm.load_manifest(self.root)
        self.assertEqual(loaded["flags"]["tools"], False)
        self.assertEqual(loaded["flags"]["fail_on"], "high")
        self.assertEqual(loaded["flags"]["max_verify"], 4)
        self.assertEqual(loaded["run_id"], manifest["run_id"])
        self.assertEqual(loaded["security_mode"], "standard")
        self.assertEqual(loaded["flag_changes"], [
            {"flag": "earlier", "at": "before"},
            {"flag": "tools", "from": True, "to": False,
             "at": "2026-09-25T12:00:00Z"}])
        self.assertTrue(rm.tools_downgraded_mid_run(loaded))

    def test_a_malformed_flag_changes_is_replaced_not_exploded(self):
        # #2065: `list(... or [])` turned a str into its characters and a dict
        # into its keys, then appended to THAT; the seam now spells it as
        # `discarded_batches` does. The reader was already safe (each element
        # must be a dict), and stays so.
        for bad in ("tools", {"flag": "tools", "to": False}, 7):
            with self.subTest(bad=bad):
                manifest = rm.build_manifest(**self._params(flags={"tools": True}))
                manifest["flag_changes"] = bad
                self.assertFalse(rm.tools_downgraded_mid_run(manifest))
                rm.write_manifest(self.root, manifest) if not os.path.exists(
                    rm.manifest_path(self.root)) else rm._rewrite(self.root, manifest)
                with mock.patch("scripts.run_manifest._now_iso", return_value="T"):
                    rm.record_tools_downgrade(self.root, manifest)
                self.assertEqual([{"flag": "tools", "from": True, "to": False, "at": "T"}],
                                 rm.load_manifest(self.root)["flag_changes"])

    def test_posture_disclosure_round_trips_and_replaces_old_digest(self):
        manifest = rm.build_manifest(**self._params())
        rm.write_manifest(self.root, manifest)
        rm.record_posture_disclosure(self.root, manifest, "digest-a",
                                     at="2026-09-25T12:00:00Z")
        loaded = rm.load_manifest(self.root)
        self.assertEqual(loaded[rm.POSTURE_DISCLOSED],
                         {"digest": "digest-a", "at": "2026-09-25T12:00:00Z"})
        self.assertEqual(rm.posture_disclosed_at(loaded, "digest-a"),
                         "2026-09-25T12:00:00Z")
        self.assertIsNone(rm.posture_disclosed_at(loaded, "digest-b"))
        rm.record_posture_disclosure(self.root, loaded, "digest-b",
                                     at="2026-09-25T13:00:00Z")
        updated = rm.load_manifest(self.root)
        self.assertEqual(rm.posture_disclosed_at(updated, "digest-b"),
                         "2026-09-25T13:00:00Z")
        self.assertIsNone(rm.posture_disclosed_at(updated, "digest-a"))
        self.assertEqual(updated["flags"], manifest["flags"])

    def test_rewrite_strips_ephemeral_keys_and_atomically_replaces_valid_json(self):
        manifest = rm.build_manifest(**self._params())
        rm.write_manifest(self.root, manifest)
        manifest["session_dir"] = "/private/tmp/session"
        manifest["invocation"] = "one-call"
        manifest["posture_disclosed"] = {"digest": "valid", "at": "now"}
        path = rm.manifest_path(self.root)
        rm._rewrite(self.root, manifest)
        with open(path, encoding="utf-8") as fh:
            disk = json.load(fh)
        self.assertNotIn("session_dir", disk)
        self.assertNotIn("invocation", disk)
        self.assertEqual(disk["posture_disclosed"], manifest["posture_disclosed"])
        self.assertEqual(disk["flags"], manifest["flags"])
        self.assertEqual(disk["run_id"], manifest["run_id"])
        self.assertFalse(os.path.exists(path + ".tmp"))

    def test_rewrite_failures_leave_original_manifest_valid_and_unchanged(self):
        manifest = rm.build_manifest(**self._params())
        rm.write_manifest(self.root, manifest)
        path = rm.manifest_path(self.root)
        with open(path, "rb") as fh:
            original = fh.read()
        for target, failure in (("scripts.run_manifest.json.dumps", TypeError("bad json")),
                                ("scripts.run_manifest.os.replace", OSError("rename failed"))):
            with self.subTest(target=target):
                with mock.patch(target, side_effect=failure):
                    with self.assertRaises(type(failure)):
                        rm.record_posture_disclosure(self.root, manifest,
                                                     "new-digest", at="now")
                with open(path, "rb") as fh:
                    self.assertEqual(fh.read(), original)
                with open(path, encoding="utf-8") as fh:
                    self.assertEqual(json.load(fh)["run_id"], manifest["run_id"])

    def test_conflict_on_differing_security_mode(self):
        m = rm.build_manifest(**self._params())
        conflicts = rm.conflicting_flags(m, security_mode="redteam")
        self.assertEqual(len(conflicts), 1)
        self.assertIn("security_mode", conflicts[0])

    def test_conflict_on_differing_flag(self):
        m = rm.build_manifest(**self._params())
        conflicts = rm.conflicting_flags(m, flags={"fail_on": "critical"})
        self.assertTrue(any("fail_on" in c for c in conflicts))

    def test_reset_removes_manifest(self):
        rm.write_manifest(self.root, rm.build_manifest(**self._params()))
        self.assertTrue(rm.reset_run(self.root))
        self.assertIsNone(rm.load_manifest(self.root))
        self.assertFalse(rm.reset_run(self.root))  # idempotent: nothing to remove

    def test_scope_defaults_to_repo(self):
        m = rm.build_manifest(**self._params())
        self.assertEqual(m["scope"], {"mode": "repo", "target": None})

    def test_build_manifest_stamps_created(self):   # §5.1 per-run folders
        m = rm.build_manifest(**self._params())
        self.assertRegex(m["created"], r"^\d{4}-\d{2}-\d{2}T")

    def test_run_tag_is_stable_and_formatted(self):   # §5.1
        m = {"host": "claude", "security_mode": "redteam",
             "scope": {"mode": "repo"}, "run_id": "deadbeefcafe0000",
             "created": "2026-08-18T09:30:00Z"}
        self.assertEqual(rm.run_tag(m), "claude-redteam-repo-20260818-deadbeef")
        # deterministic from the write-once manifest -> identical on every resume
        self.assertEqual(rm.run_tag(m), rm.run_tag(dict(m)))

    def test_run_tag_none_for_empty_manifest(self):   # §5.1 (falls back to flat)
        self.assertIsNone(rm.run_tag(None))
        self.assertIsNone(rm.run_tag({}))

    def test_run_tag_is_total_for_json_shapes(self):
        for value in ([], ["repo"], "repo", 12, True, None):
            with self.subTest(top_level=value):
                self.assertIsNone(rm.run_tag(value))
        for scope in ([], ["repo"], "repo", 12, True, None):
            for created in ([], {}, 12, True, "../../x/y", "2026-09-23T00:00:00Z"):
                with self.subTest(scope=scope, created=created):
                    tag = rm.run_tag({"host": "claude", "security_mode": "standard",
                                      "scope": scope, "created": created, "run_id": "abc123"})
                    self.assertRegex(tag, r"^[A-Za-z0-9-]+$")
                    self.assertLessEqual(len(tag), 220)
        long = "a" * 1000
        tag = rm.run_tag({"host": long, "security_mode": long,
                          "scope": {"mode": long}, "created": long,
                          "run_id": long})
        self.assertIsNotNone(re.fullmatch(r"[A-Za-z0-9-]+", tag))
        self.assertLessEqual(len(tag), 220)

    def test_load_manifest_discards_unhashable_host(self):
        rm.write_manifest(self.root, {"host": [], "review_root": self.root})
        self.assertIsNone(rm.load_manifest(self.root))

    def test_scope_recorded_and_conflict_detected(self):
        m = rm.build_manifest(**self._params(
            scope={"mode": "group", "target": "Auth"}))
        self.assertEqual(m["scope"], {"mode": "group", "target": "Auth"})
        conflicts = rm.conflicting_flags(
            m, scope={"mode": "group", "target": "Checkout"})
        self.assertTrue(any("scope" in c for c in conflicts))

    def test_the_manifest_records_the_config_resolution_beside_the_flags(self):
        settings = cs.resolve_settings(
            {}, cs.parse_settings({"settings": {"max_per_group": 5000,
                                                "allow_unenforced": True}}))
        m = rm.build_manifest(**self._params(), config=settings)
        self.assertEqual(m["config_requested"],
                         {"max_per_group": 5000, "allow_unenforced": True})
        self.assertEqual(m["config_effective"], {"max_per_group": 48})
        self.assertEqual(m["config_clamped"][0]["effective"], 48)
        self.assertEqual(m["config_refused"][0]["key"], "allow_unenforced")
        self.assertTrue(m["config_disclosures"])

    def test_a_hostile_config_still_leaves_the_manifest_strict_json(self):
        # `settings:` is TARGET-authored and lands in the manifest verbatim.
        # A non-finite float would reach json.dump (allow_nan=True by default)
        # as a bare Infinity -- valid to Python, invalid JSON to every other
        # reader of run-manifest.json -- and an unbounded string would be
        # copied into it whole (YAML aliases amplify past the source cap).
        # config_schema bounds both at the parse boundary; this is the end of
        # that pipe, where the damage would actually be written.
        settings = cs.resolve_settings({}, cs.parse_settings(
            {"settings": {"max_verify": float("inf"), "severity": "s" * 10000}}))
        m = rm.build_manifest(**self._params(), config=settings)
        strict = json.loads(json.dumps(m, allow_nan=False, sort_keys=True))
        self.assertEqual(strict["config_requested"]["max_verify"], "inf")
        self.assertEqual(len(strict["config_requested"]["severity"]),
                         cs.MAX_RECORDED_CHARS + 1)
        self.assertLess(len(json.dumps(strict["config_disclosures"])), 2000)

    def test_the_config_blocks_are_not_anti_drift_keys(self):
        for key in ("config_requested", "config_effective", "config_refused",
                    "config_clamped", "config_disclosures"):
            self.assertNotIn(key, rm._FLAG_KEYS)

    def test_a_manifest_built_without_a_config_carries_empty_blocks(self):
        m = rm.build_manifest(**self._params())
        self.assertEqual(m["config_requested"], {})
        self.assertEqual(m["config_refused"], [])


class TestManifestRejectsAnUnknownHost(unittest.TestCase):
    def setUp(self):
        self._d = tempfile.TemporaryDirectory()
        self.root = self._d.name
        self.addCleanup(self._d.cleanup)

    def test_a_host_the_registry_does_not_know_is_refused(self):
        with self.assertRaises(ValueError) as caught:
            rm.validate_host("no-such-host")
        self.assertIn("no-such-host", str(caught.exception))

    def test_every_driver_host_is_accepted(self):
        for name in hosts.driver_hosts():
            with self.subTest(host=name):
                self.assertEqual(name, rm.validate_host(name))

    def test_an_unknown_host_in_a_stored_manifest_does_not_crash_path_resolution(self):
        # run_tag is called on every artifact path resolution, including the
        # --reset recovery path (run_artifacts._clear_run_artifacts -> runio._run_tag).
        # It must never raise: a function that computes a path is on every code
        # path, recovery included.
        m = {"host": "evilhost", "run_id": "r1", "created": "2026-09-10"}
        self.assertEqual("evilhost-standard-repo-20260910-r1", rm.run_tag(m))

    def test_a_stored_manifest_with_an_unknown_host_is_discarded_not_trusted(self):
        # Unusable, exactly like a corrupt one: load_manifest returns None so
        # the driver clears artifacts and rebuilds from CLI args, rather than
        # resuming an unenforced run under a plausible directory name.
        path = rm.manifest_path(self.root)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            json.dump({"host": "evilhost", "run_id": "r1",
                       "created": "2026-09-10T00:00:00Z"}, fh)
        with contextlib.redirect_stderr(io.StringIO()) as err:
            self.assertIsNone(rm.load_manifest(self.root))
        self.assertIn("evilhost", err.getvalue())
        self.assertIn("run-manifest.json", err.getvalue())

    def test_a_known_host_in_a_stored_manifest_is_loaded_silently(self):
        rm.write_manifest(self.root, rm.build_manifest(
            target=self.root, review_root=self.root, host="claude",
            security_mode="standard"))
        with contextlib.redirect_stderr(io.StringIO()) as err:
            loaded = rm.load_manifest(self.root)
        self.assertEqual("claude", loaded["host"])
        self.assertEqual("", err.getvalue())

    def test_build_manifest_refuses_an_unknown_host(self):
        # The WRITE path: a new run's host comes from CLI args, so raising here
        # is reachable only by a programming error -- unlike run_tag, which
        # reads whatever is already on disk.
        with self.assertRaises(ValueError):
            rm.build_manifest(target=".", review_root=self.root,
                              host="evilhost", security_mode="standard")


class TestManifestRejectsANonStringRunId(unittest.TestCase):
    """#2525: `run_id` is type-validated at the READ, like `host`.

    `phases/synthesize` and `phases/tools` both thread `manifest.get("run_id")
    or ""` into the child's argv unconverted, and `run_tag` slugs the id
    through `str()` -- so a hand-edited `"run_id": 7` used to survive the load,
    stay truthy, and reach `subprocess.Popen` as a non-string argv member. The
    `TypeError` that raises is covered by neither `child`'s `OSError ->
    DriverError` conversion nor `driver.run`'s `except (DriverError,
    ValueError)`: the driver died with a traceback and no `status:` line.

    Refusing at the loader covers every phase that threads it at once, which
    is why the check is here and not per flag. It DISCARDS rather than raises,
    following the `host` precedent exactly: `load_manifest` is also what
    `runio._run_tag` calls on every artifact path resolution, the --reset
    recovery path included, so a raise here would turn a poisoned manifest
    into an uncaught exception in the middle of path computation that --reset
    could not clear -- the failure `run_tag`'s docstring already records.
    """

    def setUp(self):
        self._d = tempfile.TemporaryDirectory()
        self.root = self._d.name
        self.addCleanup(self._d.cleanup)

    def _store(self, doc):
        path = rm.manifest_path(self.root)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(doc, fh)

    def _load(self):
        with contextlib.redirect_stderr(io.StringIO()) as err:
            return rm.load_manifest(self.root), err.getvalue()

    def test_an_integer_run_id_is_discarded_and_named(self):
        self._store({"host": "claude", "run_id": 7,
                     "created": "2026-09-10T00:00:00Z"})
        loaded, err = self._load()
        self.assertIsNone(loaded)
        self.assertIn("run_id", err)
        self.assertIn("7", err)
        self.assertIn("run-manifest.json", err)

    def test_an_empty_run_id_is_discarded_and_named(self):
        self._store({"host": "claude", "run_id": "",
                     "created": "2026-09-10T00:00:00Z"})
        loaded, err = self._load()
        self.assertIsNone(loaded)
        self.assertIn("run_id", err)

    def test_a_string_run_id_is_loaded_untouched_and_silently(self):
        self._store({"host": "claude", "run_id": "r1",
                     "created": "2026-09-10T00:00:00Z"})
        loaded, err = self._load()
        self.assertEqual("r1", loaded["run_id"])
        self.assertEqual("", err)

    def test_an_absent_run_id_is_left_alone(self):
        # The `host` rule, for the same reason: unknown is not absent. A
        # manifest written before the key existed, and the setup namespace,
        # carry none, and every consumer reads it as an absence already.
        self._store({"host": "claude", "created": "2026-09-10T00:00:00Z"})
        loaded, err = self._load()
        self.assertEqual({"host": "claude", "created": "2026-09-10T00:00:00Z"},
                         loaded)
        self.assertEqual("", err)

    def test_a_non_string_run_id_does_not_crash_path_resolution(self):
        # Parity with the unknown-host case: the slugging stays total, because
        # `runio._run_tag` calls it on every path resolution including --reset.
        self.assertEqual("claude-standard-repo-20260910-7",
                         rm.run_tag({"host": "claude", "run_id": 7,
                                     "created": "2026-09-10"}))

    def test_what_the_phases_thread_into_an_argv_is_always_a_string(self):
        # The defect's own shape, at the seam that produced it: whatever this
        # loader hands back, `manifest.get("run_id") or ""` -- the expression
        # in `phases/synthesize` and `phases/tools` -- is a `str`, so the
        # child's argv can no longer carry the hand-edited value.
        for doc in ({"host": "claude", "run_id": 7},
                    {"host": "claude", "run_id": ""},
                    {"host": "claude", "run_id": ["r1"]},
                    {"host": "claude"},
                    {"host": "claude", "run_id": "r1"}):
            with self.subTest(run_id=doc.get("run_id")):
                self._store(doc)
                loaded, _err = self._load()
                token = (loaded or {}).get("run_id") or ""
                self.assertIsInstance(token, str)


class TestRewriteDoesNotFollowAPlantedTmpSymlink(unittest.TestCase):
    """#1735 (SEC-D1C): `_rewrite` staged at `<manifest>.tmp` with a plain
    `open(tmp, "w")`.

    `.panopticon/` lives INSIDE the reviewed tree and `run-manifest.json.tmp`
    is a FIXED name, so a redteam target can commit it as a symlink to any
    file the invoking user can write: the open followed the link and replaced
    that file's contents with the manifest JSON, and the `os.replace` then
    renamed the LINK itself over `run-manifest.json` (rename does not
    dereference), so every later `load_manifest` read through it. Reachable on
    essentially every run -- `record_posture_disclosure` rewrites on the first
    invocation. `write_manifest` was never exposed: mode "x" is O_EXCL.
    """

    def setUp(self):
        self._d = tempfile.TemporaryDirectory()
        self.root = self._d.name
        self.addCleanup(self._d.cleanup)
        rm.write_manifest(self.root, {"run_id": "r1", "host": "claude"})
        self.tmp = rm.manifest_path(self.root) + ".tmp"

    def _victim(self, where):
        victim = os.path.join(where, "victim.txt")
        with open(victim, "w", encoding="utf-8") as fh:
            fh.write("PRECIOUS")
        return victim

    def test_a_link_out_of_the_tree_is_refused_and_the_victim_untouched(self):
        victim = self._victim(self.root)            # stands in for ~/.ssh/authorized_keys
        os.symlink(victim, self.tmp)                # committed by the reviewed repo
        manifest = rm.load_manifest(self.root)
        with self.assertRaises(ValueError):
            rm.record_posture_disclosure(self.root, manifest, "d1")
        with open(victim, encoding="utf-8") as fh:
            self.assertEqual(fh.read(), "PRECIOUS")
        self.assertNotIn(rm.POSTURE_DISCLOSED, rm.load_manifest(self.root))

    def test_a_link_inside_panopticon_is_refused_not_written_through(self):
        # The confinement above answers a link pointing OUT; O_NOFOLLOW answers
        # the one that stays in, which is the half a whole-path check cannot see.
        # #2093 requires every occupied fixed staging name to halt the rewrite.
        victim = self._victim(os.path.dirname(self.tmp))
        os.symlink(victim, self.tmp)
        with self.assertRaises(ValueError):
            rm.record_posture_disclosure(self.root, rm.load_manifest(self.root), "d2")
        with open(victim, encoding="utf-8") as fh:
            self.assertEqual(fh.read(), "PRECIOUS")
        self.assertNotIn(rm.POSTURE_DISCLOSED, rm.load_manifest(self.root))
        self.assertFalse(os.path.lexists(self.tmp))

    def test_a_singly_linked_regular_staging_leftover_is_reused(self):
        with open(self.tmp, "w", encoding="utf-8") as fh:
            fh.write("stale")
        rm.record_posture_disclosure(self.root, rm.load_manifest(self.root), "d2")
        self.assertEqual(rm.load_manifest(self.root)[rm.POSTURE_DISCLOSED]["digest"],
                         "d2")
        self.assertFalse(os.path.exists(self.tmp))

    def test_the_other_two_rewriters_stage_the_same_way(self):
        # One `_rewrite`, three callers (#1637 P08 F2, #1596, #1727): the fix
        # is on the shared write, so record it is reached from each of them.
        victim = self._victim(self.root)
        for record in (lambda m: rm.record_tools_downgrade(self.root, m),
                       lambda m: rm.record_dispatch_request(self.root, m,
                                                            "scout", "a" * 64)):
            os.symlink(victim, self.tmp)
            with self.assertRaises(ValueError):
                record(rm.load_manifest(self.root))
            with open(victim, encoding="utf-8") as fh:
                self.assertEqual(fh.read(), "PRECIOUS")
            self.assertFalse(os.path.lexists(self.tmp))


class TestRecordDiscardedBatch(unittest.TestCase):
    """#1912: the count of batch records an operator accepted the loss of.

    The fourth deliberate `_rewrite` caller. Append-only, and reading a
    tree-resident key back is reading from the boundary (review round 1,
    finding 7).
    """

    def setUp(self):
        self._d = tempfile.TemporaryDirectory()
        self.root = self._d.name
        self.addCleanup(self._d.cleanup)
        rm.write_manifest(self.root, {"run_id": "r1", "host": "claude"})

    def _batches(self):
        return rm.load_manifest(self.root)[rm.DISCARDED_BATCHES]

    def test_two_discards_in_one_run_both_survive(self):
        # Appended, never replaced: a run may have to do this more than once,
        # and a regression to overwrite-semantics would report one loss for two.
        rm.record_discarded_batch(self.root, None, 1, at="2026-01-01T00:00:00Z")
        rm.record_discarded_batch(self.root, None, 4, at="2026-01-01T00:01:00Z")
        self.assertEqual([{"batch": 1, "at": "2026-01-01T00:00:00Z"},
                          {"batch": 4, "at": "2026-01-01T00:01:00Z"}],
                         self._batches())

    def test_a_planted_non_list_is_started_over_not_exploded(self):
        # `list("batch-1")` is seven entries, `list({"a": 1})` is one per key.
        # The manifest lives inside the reviewed tree, so this key is a value a
        # target can choose; fail closed to a fresh list, like the read-back in
        # `runners/batch.record_discard` does.
        for planted in ("batch-1", {"batch": 1}, 7, None, [1, 2]):
            with self.subTest(planted=planted):
                manifest = rm.load_manifest(self.root)
                manifest[rm.DISCARDED_BATCHES] = planted
                rm._rewrite(self.root, manifest)
                rm.record_discarded_batch(self.root, None, 2,
                                          at="2026-01-01T00:02:00Z")
                kept = planted if isinstance(planted, list) else []
                self.assertEqual(kept + [{"batch": 2, "at": "2026-01-01T00:02:00Z"}],
                                 self._batches())

    def test_a_tree_with_no_manifest_records_nothing_and_does_not_raise(self):
        with tempfile.TemporaryDirectory() as empty:
            self.assertIsNone(rm.record_discarded_batch(empty, None, 1))
        # ...and the setup namespace never falls back to the REVIEW manifest,
        # which `load_manifest` is the only reader of.
        self.assertIsNone(rm.record_discarded_batch(self.root, None, 1,
                                                    namespace="setup"))
        self.assertNotIn(rm.DISCARDED_BATCHES, rm.load_manifest(self.root))

    def test_it_is_not_an_anti_drift_key(self):
        # A resume may not un-discard a record, and nothing about the count is
        # a flag the engine compares across invocations.
        self.assertNotIn(rm.DISCARDED_BATCHES, rm._FLAG_KEYS)
        rm.record_discarded_batch(self.root, None, 1)
        self.assertEqual([], rm.conflicting_flags(rm.load_manifest(self.root)))


class TestArtifactStamps(unittest.TestCase):
    """SEC-377944137 (#1832): the durable record that this run WROTE an
    owed-once run artifact, so a later absence is a DELETION and not a run
    that never had one.

    The fifth deliberate `_rewrite` caller, and the only MONOTONE one: the
    rolling `dispatch_request` slot it replaces could be rolled BACKWARD by the
    same tamper it was meant to notice (a deleted `coverage-<group>.json` makes
    the coverage phase re-dispatch scout, which rewrote the slot to `scout`).
    """

    def setUp(self):
        self._d = tempfile.TemporaryDirectory()
        self.root = self._d.name
        self.addCleanup(self._d.cleanup)
        rm.write_manifest(self.root, {"run_id": "r1", "host": "claude"})

    def _stamp(self, key):
        return rm.artifact_stamp(rm.load_manifest(self.root), key)

    def _on_disk(self):
        return rm.load_manifest(self.root)

    def test_the_stamp_persists_and_is_read_back(self):
        rm.record_artifact_stamp(self.root, None, rm.DRIVER_PLAN,
                                 at="2026-01-01T00:00:00Z", sha256="a" * 64)
        stored = rm.load_manifest(self.root)[rm.DRIVER_PLAN]
        self.assertEqual(stored, {"sha256": "a" * 64, "at": "2026-01-01T00:00:00Z"})
        self.assertEqual(rm.artifact_stamp(rm.load_manifest(self.root),
                                           rm.DRIVER_PLAN), stored)

    def test_it_is_monotone_a_second_stamp_never_replaces_the_first(self):
        # The whole point: a re-stamp is how an attacker would launder the
        # record, and an honest re-write of an owed artifact is refused anyway.
        rm.record_artifact_stamp(self.root, None, rm.DRIVER_PLAN,
                                 at="2026-01-01T00:00:00Z", sha256="a" * 64)
        rm.record_artifact_stamp(self.root, None, rm.DRIVER_PLAN,
                                 at="2026-01-02T00:00:00Z", sha256="b" * 64)
        self.assertEqual(rm.load_manifest(self.root)[rm.DRIVER_PLAN]["sha256"],
                         "a" * 64)

    def test_only_the_shape_stamp_has_the_replace_carve_out(self):
        # #3958: `replace_if` exists for the shape stamp alone; the plan and snapshot
        # stamps stay one-way whatever predicate a caller passes.
        for key in (rm.DRIVER_PLAN, rm.OUT_FILE_SNAPSHOT):
            with self.subTest(key=key):
                rm.record_artifact_stamp(self.root, None, key, sha256="a" * 64)
                with self.assertRaises(ValueError):
                    rm.record_artifact_stamp(self.root, None, key, sha256="b" * 64,
                                             replace_if=lambda prior: True)
                self.assertEqual("a" * 64, self._stamp(key)["sha256"])

    def test_the_shape_stamp_is_replaced_only_when_the_predicate_says_so(self):
        rm.record_artifact_stamp(self.root, None, rm.OUTPUT_SCHEMA_SHAPE,
                                 shape="proven", shape_detail="a", schema="x.json")
        seen = []
        rm.record_artifact_stamp(self.root, None, rm.OUTPUT_SCHEMA_SHAPE,
                                 shape="refuted", shape_detail="b", schema="y.json",
                                 replace_if=lambda prior: seen.append(prior) or False)
        self.assertEqual("a", self._stamp(rm.OUTPUT_SCHEMA_SHAPE)["shape_detail"])
        self.assertEqual("x.json", seen[0]["schema"])
        rm.record_artifact_stamp(self.root, None, rm.OUTPUT_SCHEMA_SHAPE,
                                 shape="refuted", shape_detail="b", schema="y.json",
                                 replace_if=lambda prior: True)
        self.assertEqual({"shape": "refuted", "shape_detail": "b", "schema": "y.json"},
                         {k: v for k, v in self._stamp(rm.OUTPUT_SCHEMA_SHAPE).items()
                          if k != "at"})

    def test_both_artifacts_have_their_own_stamp(self):
        # One stamp for both would make the vacuous-verify fallback (the
        # snapshot's legitimate first take at synthesize) read as a deletion.
        rm.record_artifact_stamp(self.root, None, rm.OUT_FILE_SNAPSHOT, cells=2)
        manifest = rm.load_manifest(self.root)
        self.assertEqual(manifest[rm.OUT_FILE_SNAPSHOT]["cells"], 2)
        self.assertIsNone(rm.artifact_stamp(manifest, rm.DRIVER_PLAN))

    def test_the_shape_verdict_is_monotone_and_setup_keeps_its_own(self):
        # #3280 S4: once a run's verdict is stamped no second write moves it,
        # and `--setup` stamps its OWN manifest, never the run's.
        rm.record_artifact_stamp(self.root, None, rm.OUTPUT_SCHEMA_SHAPE, shape="proven", shape_detail="a")
        rm.record_artifact_stamp(self.root, None, rm.OUTPUT_SCHEMA_SHAPE, shape="refuted", shape_detail="b")
        self.assertEqual("proven", self._stamp(rm.OUTPUT_SCHEMA_SHAPE)["shape"])
        setup_path = rm.manifest_path(self.root, "setup")
        # No setup manifest on disk: nothing is recorded, though the RUN's exists.
        self.assertIsNone(rm.record_artifact_stamp(self.root, {"run_id": "s1"}, rm.OUTPUT_SCHEMA_SHAPE,
                                                   namespace="setup", shape="refuted"))
        self.assertFalse(os.path.exists(setup_path))
        with open(setup_path, "w", encoding="utf-8") as fh:
            json.dump({"run_id": "s1"}, fh)
        self.assertIsNone(rm.record_artifact_stamp(self.root, None, rm.OUTPUT_SCHEMA_SHAPE,
                                                   namespace="setup", shape="refuted"))
        with open(setup_path, encoding="utf-8") as fh:
            self.assertEqual({"run_id": "s1"}, json.load(fh))       # no manifest given: nothing
        rm.record_artifact_stamp(self.root, {"run_id": "s1"}, rm.OUTPUT_SCHEMA_SHAPE,
                                 namespace="setup", shape="refuted", shape_detail="c")
        with open(setup_path, encoding="utf-8") as fh:
            self.assertEqual("refuted", json.load(fh)[rm.OUTPUT_SCHEMA_SHAPE]["shape"])
        self.assertEqual("proven", self._stamp(rm.OUTPUT_SCHEMA_SHAPE)["shape"])

    def test_an_unknown_key_is_a_programming_error(self):
        with self.assertRaises(ValueError):
            rm.record_artifact_stamp(self.root, None, "made_up_artifact")

    def test_a_tree_with_no_manifest_records_nothing_and_does_not_raise(self):
        # The pre-manifest window is real (unit callers), and a recorder that
        # CREATED a manifest here would hand `runio._run_tag` a tag mid-run and
        # move every `_pano` path under it.
        with tempfile.TemporaryDirectory() as empty:
            self.assertIsNone(rm.record_artifact_stamp(
                empty, {"run_id": "r1"}, rm.DRIVER_PLAN, sha256="a" * 64))
            self.assertFalse(os.path.exists(rm.manifest_path(empty)))

    def test_a_planted_non_dict_stamp_reads_as_absent(self):
        # This file is inside the reviewed tree, so the key is a value a target
        # can choose -- and the fail-open direction (no stamp) is the same
        # benign reading a run that never wrote a plan gets.
        for planted in ("yes", 1, [], None, {}):
            with self.subTest(planted=planted):
                self.assertIsNone(rm.artifact_stamp({rm.DRIVER_PLAN: planted},
                                                    rm.DRIVER_PLAN))
        self.assertIsNone(rm.artifact_stamp(None, rm.DRIVER_PLAN))

    def _write(self, path, calls=None):
        def write():
            if calls is not None:
                calls.append(path)
            with open(path, "w") as fh:
                fh.write("[]")
            return path
        return write

    def test_a_begun_record_is_written_once_and_only_beside_no_stamp(self):
        """#3741: the driver's own "I have begun writing this" record, kept apart from
        the stamp: begun and not stamped is a write that was interrupted."""
        key, begun = rm.OUT_FILE_SNAPSHOT, rm.ARTIFACT_BEGUN[rm.OUT_FILE_SNAPSHOT]
        self.assertFalse(rm.artifact_interrupted(self._on_disk(), key))
        manifest = self._on_disk()
        rm.record_artifact_begun(self.root, manifest, key, at="2026-11-25T00:00:00Z")
        self.assertEqual({"at": "2026-11-25T00:00:00Z"}, self._on_disk()[begun])
        self.assertTrue(rm.artifact_interrupted(self._on_disk(), key))
        self.assertTrue(rm.artifact_interrupted(manifest, key))          # and in memory
        rm.record_artifact_begun(self.root, manifest, key, at="2027-01-01T00:00:00Z")
        self.assertEqual({"at": "2026-11-25T00:00:00Z"}, self._on_disk()[begun])   # the first stands
        rm.record_artifact_stamp(self.root, manifest, key, sha256="a" * 64)
        self.assertFalse(rm.artifact_interrupted(self._on_disk(), key))
        self.assertEqual({"at": "2026-11-25T00:00:00Z"}, self._on_disk()[begun])
        # No key of the plan's: only the snapshot has the window.
        with self.assertRaises(ValueError):
            rm.record_artifact_begun(self.root, manifest, rm.DRIVER_PLAN)
        self.assertFalse(rm.artifact_interrupted(manifest, rm.DRIVER_PLAN))

    def test_a_begun_record_is_type_checked_like_a_stamp(self):
        key, begun = rm.OUT_FILE_SNAPSHOT, rm.ARTIFACT_BEGUN[rm.OUT_FILE_SNAPSHOT]
        for planted in ("yes", ["yes"], 7, True, None, {}, {"at": ""}, {"at": 7}, {"when": "x"}):
            with self.subTest(planted=planted):
                self.assertFalse(rm.artifact_interrupted({begun: planted}, key))
        self.assertTrue(rm.artifact_interrupted({begun: {"at": "2026-11-25T00:00:00Z"}}, key))
        self.assertFalse(rm.artifact_interrupted(
            {begun: {"at": "2026-11-25T00:00:00Z"}, key: {"at": "x", "sha256": "a" * 64}}, key))
        self.assertFalse(rm.artifact_interrupted(None, key))
        self.assertFalse(rm.artifact_interrupted({}, key))

    def test_with_no_manifest_on_disk_nothing_is_begun(self):
        os.remove(rm.manifest_path(self.root))
        self.assertIsNone(rm.record_artifact_begun(self.root, {"run_id": "r"}, rm.OUT_FILE_SNAPSHOT))
        self.assertFalse(os.path.exists(rm.manifest_path(self.root)))

    def test_a_claim_that_begins_says_so_before_it_writes(self):
        path = os.path.join(self.root, "out-file-hashes.json")
        seen = []

        def write():
            seen.append((os.path.exists(path),
                         rm.artifact_interrupted(self._on_disk(), rm.OUT_FILE_SNAPSHOT)))
            with open(path, "w") as fh:
                fh.write("{}")
            return path

        self.assertEqual(path, rm.claim_artifact(self.root, None, rm.OUT_FILE_SNAPSHOT, path,
                                                 write, begin=True, sha256="b" * 64))
        self.assertEqual([(False, True)], seen)
        self.assertEqual("b" * 64, self._stamp(rm.OUT_FILE_SNAPSHOT)["sha256"])
        # A claim that does not ask for it writes no such record (the plan's).
        plan = os.path.join(self.root, "dispatch-plan-driver.json")
        rm.claim_artifact(self.root, None, rm.DRIVER_PLAN, plan, self._write(plan), sha256="c" * 64)
        self.assertEqual([rm.ARTIFACT_BEGUN[rm.OUT_FILE_SNAPSHOT]],
                         [k for k in self._on_disk() if k.endswith("_begun")])

    def test_a_claim_is_refused_only_for_a_stamped_and_absent_artifact(self):
        path = os.path.join(self.root, "dispatch-plan-driver.json")
        calls, err = [], io.StringIO()
        with contextlib.redirect_stderr(err):
            # Unstamped: the write runs and the stamp follows it, so the next
            # absence is a deletion rather than a second first write.
            self.assertEqual(path, rm.claim_artifact(
                self.root, None, rm.DRIVER_PLAN, path, self._write(path, calls),
                sha256="a" * 64))
            self.assertEqual(self._stamp(rm.DRIVER_PLAN)["sha256"], "a" * 64)
            os.remove(path)
            self.assertIsNone(rm.claim_artifact(self.root, None, rm.DRIVER_PLAN,
                                                path, self._write(path, calls)))
            self.assertFalse(os.path.exists(path), "the refused write ran anyway")
            # Present again: nothing to refuse (the callers return earlier on
            # `isfile`, but the decision must not depend on that).
            with open(path, "w") as fh:
                fh.write("[]")
            self.assertEqual(path, rm.claim_artifact(
                self.root, None, rm.DRIVER_PLAN, path, self._write(path, calls)))
        self.assertEqual(len(calls), 2)          # the refused one never ran
        # The operator hears about it on the DRIVER's stderr, which is not
        # captured the way the synthesize child's is.
        self.assertIn("dispatch-plan-driver.json", err.getvalue())
        self.assertIn("--reset", err.getvalue())

    def test_the_stamp_follows_the_write_and_never_precedes_it(self):
        # Fix round 2, NEW-1. Stamped first, a write that never landed left the
        # manifest owing a file that never existed -- and every later pass then
        # refused to write it, wedging an honest run into permanent
        # "deleted evidence" with no tamper anywhere.
        path = os.path.join(self.root, "dispatch-plan-driver.json")
        def boom():
            raise OSError("no space left on device")
        with self.assertRaises(OSError):
            rm.claim_artifact(self.root, None, rm.DRIVER_PLAN, path, boom,
                              sha256="a" * 64)
        self.assertIsNone(self._stamp(rm.DRIVER_PLAN))
        # A write that returns without producing the file is the same case: the
        # stamp follows the FILE, not the call.
        self.assertIsNone(rm.claim_artifact(self.root, None, rm.DRIVER_PLAN, path,
                                            lambda: None, sha256="a" * 64))
        self.assertIsNone(self._stamp(rm.DRIVER_PLAN))
        # ...and the next pass is an ordinary first write.
        self.assertEqual(path, rm.claim_artifact(self.root, None, rm.DRIVER_PLAN,
                                                 path, self._write(path),
                                                 sha256="a" * 64))
        self.assertEqual(self._stamp(rm.DRIVER_PLAN)["sha256"], "a" * 64)

    def test_a_claim_stamps_evidence_computed_from_the_bytes_the_writer_wrote(self):
        """#2115: the artifact's writer supplies its exact post-write digest."""
        path = os.path.join(self.root, "out-file-hashes.json")

        def write():
            with open(path, "w", encoding="utf-8") as fh:
                fh.write("{}")
            return path, "b" * 64

        written = rm.claim_artifact(
            self.root, None, rm.OUT_FILE_SNAPSHOT, path, write, cells=1,
            stamp_fields=lambda result: {"sha256": result[1]})
        self.assertEqual(written, (path, "b" * 64))
        self.assertEqual(self._stamp(rm.OUT_FILE_SNAPSHOT), {
            "cells": 1, "sha256": "b" * 64,
            "at": self._stamp(rm.OUT_FILE_SNAPSHOT)["at"],
        })

    def test_a_stamped_artifact_replaced_by_a_directory_reads_as_gone(self):
        # "Present" means a FILE: a directory wearing the artifact's name is not
        # the artifact this run wrote, and must read as gone (refused, reported)
        # rather than escape as IsADirectoryError.
        path = os.path.join(self.root, "dispatch-plan-driver.json")
        calls, err = [], io.StringIO()
        with contextlib.redirect_stderr(err):
            self.assertEqual(path, rm.claim_artifact(
                self.root, None, rm.DRIVER_PLAN, path, self._write(path, calls),
                sha256="a" * 64))
            os.remove(path)
            os.mkdir(path)
            self.assertIsNone(rm.claim_artifact(self.root, None, rm.DRIVER_PLAN,
                                                path, self._write(path, calls)))
        self.assertEqual(len(calls), 1, "the writer ran over a directory")
        self.assertIn("GONE", err.getvalue())

    def test_a_claim_on_a_manifest_less_tree_neither_stamps_nor_raises(self):
        with tempfile.TemporaryDirectory() as empty:
            path = os.path.join(empty, "dispatch-plan-driver.json")
            self.assertEqual(path, rm.claim_artifact(
                empty, {"run_id": "r"}, rm.DRIVER_PLAN, path, self._write(path),
                sha256="a" * 64))
            self.assertFalse(os.path.exists(rm.manifest_path(empty)))

    def test_the_stamps_are_not_anti_drift_keys(self):
        for key in rm.ARTIFACT_STAMPS:
            self.assertNotIn(key, rm._FLAG_KEYS)
        rm.record_artifact_stamp(self.root, None, rm.DRIVER_PLAN, sha256="a" * 64)
        self.assertEqual([], rm.conflicting_flags(rm.load_manifest(self.root)))



class TestAPathIsAbsentOnlyAfterTheTreeVerifies(unittest.TestCase):
    """#3602 (#3720). `git_path_baseline` answers "absent" when the commit does not hold
    the path. A failed path lookup alone does not say that: the lookup also fails when
    the commit itself cannot be read. So the commit's tree is asked for, and only a tree
    that verifies makes the path absent. Every other outcome is None, which earns no
    receipt and no exclusion."""

    OID = "a" * 40
    NAME = rm.repo_config.CONFIG_NAMES[0]

    def _baseline(self, tree, commit=None):
        """(the answer, what git was asked) with the path lookup failing and the tree
        probe returning `tree`: a return code, or an exception to raise."""
        asked = []

        def probe(_repo, args, **_kwargs):
            asked.append(args[-1])
            if args[-1] == "HEAD":
                return types.SimpleNamespace(returncode=0, stdout=self.OID + "\n", stderr="")
            if args[-1].endswith("^{tree}"):
                if isinstance(tree, BaseException):
                    raise tree
                return types.SimpleNamespace(returncode=tree, stdout="", stderr="")
            return types.SimpleNamespace(returncode=128, stdout="", stderr="fatal: no such path")

        with mock.patch.object(rm.safe_git, "probe", side_effect=probe):
            return rm.git_path_baseline("/repo", self.NAME, commit=commit), asked

    def test_a_tree_that_verifies_makes_the_missing_path_absent(self):
        lookups = ["%s:%s" % (self.OID, self.NAME), "%s^{tree}" % self.OID]
        self.assertEqual(("absent", ["HEAD"] + lookups), self._baseline(0))
        self.assertEqual(("absent", lookups), self._baseline(0, commit=self.OID))

    def test_a_tree_probe_that_fails_is_not_an_absent_path(self):
        for label, tree in (("exit 128", 128), ("exit 1", 1),
                            ("timed out", subprocess.TimeoutExpired("git", 15)),
                            ("could not run", OSError("no git"))):
            for commit in (None, self.OID):
                with self.subTest(label, commit=commit):
                    answer, asked = self._baseline(tree, commit=commit)
                    self.assertIsNone(answer)
                    self.assertEqual("%s^{tree}" % self.OID, asked[-1])


if __name__ == "__main__":
    unittest.main()

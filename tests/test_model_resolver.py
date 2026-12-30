import builtins
import contextlib
import io
import json
import os
import runpy
import sys
import tempfile
import unittest
from unittest import mock
from unittest.mock import patch

import scripts.dispatch as dispatch
import scripts.model_resolver as mr
from scripts import hosts
from scripts.runners import agy as agy_runner
from scripts.runners import gemini as gemini_runner
from scripts.runners import gemini_home


class TestFallbackMatchesProfiles(unittest.TestCase):
    """The hardcoded fallback tables must agree with model-profiles.yml.

    #run10: nothing tied them together, and they drifted. The tables carried
    lens_sweep/panel_review long after #1441 made those unrequestable, while
    never gaining domain_panel/domain_advisor for kimi or codex -- so with the
    YAML unreadable, kimi's domain_advisor resolved to primary/131072 instead
    of the k3/524288 the YAML specifies: the adjudication role quietly demoted
    to a weaker model with a quarter of the context. Only claude had been kept
    current (#1036). This pins both directions so the next role change cannot
    land in one place only.
    """

    _TABLES = {"kimi": mr._KIMI_FALLBACK, "claude": mr._CLAUDE_FALLBACK,
               "codex": mr._CODEX_FALLBACK, "agy": mr._AGY_FALLBACK,
               "gemini": mr._GEMINI_FALLBACK}

    def test_every_live_role_is_in_every_fallback_table(self):
        for host, table in self._TABLES.items():
            for role in dispatch.ROLE_FILES:
                self.assertIn(role, table, "%s fallback is missing %s" % (host, role))

    def test_fallback_tables_carry_no_unrequestable_roles(self):
        for host, table in self._TABLES.items():
            extra = set(table) - set(dispatch.ROLE_FILES)
            self.assertEqual(extra, set(),
                             "%s fallback has roles nothing can request: %s"
                             % (host, sorted(extra)))

    def test_fallback_equals_the_profile_for_every_live_role(self):
        hosts = (mr._profiles().get("hosts") or {})
        for host, table in self._TABLES.items():
            for role in dispatch.ROLE_FILES:
                self.assertEqual(
                    mr._as_model_dict(hosts[host][role]), table[role],
                    "%s/%s: model-profiles.yml and the fallback table disagree"
                    % (host, role))


class TestModelResolver(unittest.TestCase):
    def test_hardcoded_fallback_unknown_role_on_known_hosts(self):
        # #run7 TST-A2C: the per-host default arm for an UNKNOWN role was
        # untested -- every other test uses a role present in the lookup dict.
        self.assertEqual(mr._hardcoded_fallback("kimi", "banana")["model"], "primary")
        self.assertEqual(mr._hardcoded_fallback("claude", "banana")["model"],
                         "claude-sonnet-5-5")
        self.assertEqual(mr._hardcoded_fallback("codex", "banana"),
                         {"model": "gpt-6.1-sol", "model_reasoning_effort": "medium"})
        self.assertEqual(mr._hardcoded_fallback("agy", "banana"),
                         {"model": "gemini-4-carbon", "effort": "high", "tier": "pro"})
        self.assertEqual(mr._hardcoded_fallback("gemini", "banana"),
                         {"model": "gemini-3.8-flash"})
        # The registered generic host still inherits the session model, never kimi.
        self.assertIsNone(mr._hardcoded_fallback("generic", "banana")["model"])

    def test_gemini_defaults(self):
        for role in ("scout", "advisor"):
            cfg = mr.resolve_model("gemini", role)
            self.assertEqual(cfg["model"], "gemini-3.8-flash")
        for role in ("domain_panel", "domain_advisor"):
            cfg = mr.resolve_model("gemini", role)
            self.assertEqual(cfg["model"], "gemini-4-carbon")
        self.assertIsNone(mr.resolve_model("gemini", "setup_scan")["model"])

    def test_agy_defaults(self):
        for role in ("scout", "advisor"):
            cfg = mr.resolve_model("agy", role)
            # #3944: the sign-in route retired Gemini 3.8 Flash; the lowest Gemini 4 tier.
            self.assertEqual(cfg["model"], "gemini-4-hydrogen")
            self.assertEqual(cfg["effort"], "medium")
            self.assertEqual(cfg["tier"], "flash")
        for role in ("domain_panel", "domain_advisor"):
            cfg = mr.resolve_model("agy", role)
            self.assertEqual(cfg["model"], "gemini-4-carbon")       # #3564: base ID + effort
            self.assertEqual(cfg["effort"], "high")
            self.assertEqual(cfg["tier"], "pro")
        self.assertIsNone(mr.resolve_model("agy", "setup_scan")["model"])

    def test_strict_switch_reads_the_env_and_defaults_on_under_ci(self):
        # #3582: strict turns every ladder off; unset, CI is strict.
        for env, strict in (({}, False), ({"CI": "true"}, True), ({"GITHUB_ACTIONS": "true"}, True),
                            ({"CI": "false"}, False), ({"CI": "0"}, False),
                            ({"PANOPTICON_MODEL_STRICT": "1"}, True),
                            ({"PANOPTICON_MODEL_STRICT": "0", "CI": "true"}, False),
                            ({"PANOPTICON_MODEL_STRICT": "yes"}, True),
                            ({"PANOPTICON_MODEL_STRICT": "true"}, True),
                            ({"PANOPTICON_MODEL_STRICT": "false", "CI": "true"}, False)):
            with self.subTest(env=env):
                self.assertIs(strict, mr.strict_models(env))
        with self.assertRaisesRegex(ValueError, "neither on .1. nor off .0."):
            mr.strict_models({"PANOPTICON_MODEL_STRICT": "maybe"})

    def test_the_run_start_check_refuses_a_bad_strict_value_or_ladder(self):
        # #3627 review 2, 3: refused before any reset or paid dispatch.
        mr.validate_env_overrides("agy")
        with mock.patch.dict(os.environ, {"PANOPTICON_MODEL_STRICT": "maybe"}), \
                self.assertRaisesRegex(ValueError, "neither on"):
            mr.validate_env_overrides("agy")
        with mock.patch.dict(mr._KIMI_FALLBACK, {"scout": {
                "model": "primary", "fallbacks": {"key": ["k3"]}}}), \
                mock.patch.object(mr, "_PROFILES", {"hosts": {}}), \
                self.assertRaisesRegex(ValueError, "model fallbacks cannot be honoured: kimi "
                                                   "scout .hard-coded. names fallbacks"):
            mr.validate_env_overrides("claude")

    def test_an_explicit_strict_argument_wins_over_the_env(self):
        # The run manifest's model_strict, passed by requests.bound_policy, is the truth.
        with mock.patch.dict(os.environ, {"PANOPTICON_MODEL_STRICT": "0"}):
            self.assertNotIn("fallbacks", mr.entry_policy("agy", "scout", strict=True))
        with mock.patch.dict(os.environ, {"PANOPTICON_MODEL_STRICT": "1"}):
            self.assertIn("fallbacks", mr.entry_policy("agy", "scout", strict=False))
        import scripts.phases.requests as requests
        with mock.patch.dict(os.environ, {"PANOPTICON_MODEL_STRICT": "0"}):
            self.assertNotIn("fallbacks", requests.bound_policy(
                "agy", "scout", {"model_strict": True}))
            self.assertIn("fallbacks", requests.bound_policy("agy", "scout", None))
            self.assertIn("fallbacks", requests.bound_policy(
                "agy", "scout", {"model_strict": "yes"}))      # unreadable: env

    def test_strict_runs_and_operator_named_models_carry_no_ladder(self):
        # `scout`, because it has a ladder to lose: the Carbon roles carry none (#3951).
        self.assertIn("fallbacks", mr.entry_policy("agy", "scout"))
        for env in ({"PANOPTICON_MODEL_STRICT": "1"},
                    {"PANOPTICON_MODEL_STRICT": "", "CI": "true"}):
            with self.subTest(env=env), mock.patch.dict(os.environ, env):
                self.assertEqual({"model": "gemini-4-hydrogen", "effort": "medium"},
                                 mr.entry_policy("agy", "scout"))
        with mock.patch.dict(os.environ, {"PANOPTICON_MODEL_SCOUT":
                                          '{"model": "gemini-4-carbon", "effort": "high", '
                                          '"fallbacks": {"key": ["gemini-3.8-flash-medium"]}}'}):
            self.assertNotIn("fallbacks", mr.entry_policy("agy", "scout"))

    def test_fallback_ladders_are_validated_and_never_ignored(self):
        self.assertEqual([], mr.profile_problems())
        self.assertEqual({"key": ["gemini-3.8-flash-medium"]},
                         mr.registration_config("agy", "scout")["fallbacks"])
        self.assertEqual(mr._AGY_FALLBACK["scout"]["fallbacks"],
                         mr.registration_config("agy", "scout")["fallbacks"])
        for host, cfg, why in (
                ("agy", {"fallbacks": {"signin": ["gemini-4-argon"]}},
                 "route signin has no measured model list"),
                ("codex", {"fallbacks": {"key": ["gpt-6.1"]}},
                 "route key has no measured model list on codex .routes with one: none."),
                ("claude", {"fallbacks": {"api": ["claude-sonnet-5-5"]}}, "on claude"),
                ("kimi", {"fallbacks": {"key": ["k3"]}}, "on kimi"),
                ("gemini", {"fallbacks": {"key": ["gemini-3.8-flash"]}}, "on gemini"),
                ("agy", {"fallbacks": ["gemini-4-argon-high"]}, "not a route-to-ladder"),
                ("agy", {"fallbacks": {}}, "not a route-to-ladder"),
                ("agy", {"fallbacks": {"key": []}}, "not a non-empty list"),
                ("agy", {"fallbacks": {"key": ["Gemini 4"]}}, "not a non-empty list"),
                ("agy", {"fallbacks": {"key": ["a-high", "a-high"]}}, "repeats a model"),
                ("agy", {"fallbacks": {"key": ["gemini-4-argon-xhigh"]}}, "can never list"),
                ("agy", {"fallbacks": {"key": ["gemini-4-argon-max"]}}, "can never list"),
                ("agy", {"fallbacks": {"key": ["gemini-4-argon"]}}, "can never list"),
                ("agy", {"fallbacks": {"key": ["gemini-4-argon-high", "gemini4"]}},
                 "can never list: gemini4 ")):
            with self.subTest(host=host, cfg=cfg):
                self.assertRegex(mr.fallbacks_problem(host, cfg), why)
        self.assertIsNone(mr.fallbacks_problem("agy", {"model": "x"}))
        with mock.patch.dict(mr._AGY_FALLBACK, {"advisor": {
                "model": "gemini-3.8-flash-medium", "fallbacks": {"signin": ["x"]}}}), \
                mock.patch.object(mr, "_PROFILES", {"hosts": {}}):
            with self.assertRaisesRegex(ValueError, "model policy for agy advisor names fallbacks"):
                mr.entry_policy("agy", "advisor")
            self.assertEqual(1, len(mr.profile_problems()))

    def test_no_shipped_ladder_names_a_retired_model(self):
        # #3951: Argon was the Carbon roles' rung until its provider retired it. Both the
        # profile table and the built-in copy, for every host and role.
        rungs = []
        for table in (mr._PROFILES["hosts"]["agy"], mr._AGY_FALLBACK):
            for role, policy in table.items():
                for ladder in ((policy or {}).get("fallbacks") or {}).values():
                    rungs += [(role, rung) for rung in ladder]
        self.assertEqual({("scout", "gemini-3.8-flash-medium"),
                          ("advisor", "gemini-3.8-flash-medium")}, set(rungs))
        self.assertEqual([], [r for r in rungs if mr.provider_alias(r[1]) is not None])

    def test_agy_entry_policy_carries_effort_only_where_set(self):
        # #3564: the entry gets `effort` beside `model` on agy, as codex gets its effort.
        for role in ("domain_panel", "domain_advisor"):
            # #3951: the key route lists Carbon, so these roles carry no ladder.
            self.assertEqual({"model": "gemini-4-carbon", "effort": "high"},
                             mr.entry_policy("agy", role))
        for role in ("scout", "advisor"):
            # #3944: the key route keeps 3.8 Flash as a recorded rung. #3582: the suite runs
            # with fallbacks on (conftest), so the ladder rides along.
            self.assertEqual({"model": "gemini-4-hydrogen", "effort": "medium",
                              "fallbacks": {"key": ["gemini-3.8-flash-medium"]}},
                             mr.entry_policy("agy", role))
        self.assertNotIn("effort", mr.entry_policy("gemini", "domain_panel"))
        self.assertNotIn("effort", mr.entry_policy("codex", "domain_panel"))
        # #3576: an operator-named agy model is marked, so the runner never substitutes it.
        with mock.patch.dict(os.environ, {"PANOPTICON_MODEL_DOMAIN_PANEL": "gemini-4-argon"}):
            self.assertEqual({"model": "gemini-4-argon", "model_override": True},
                             mr.entry_policy("agy", "domain_panel"))
            # The mark is agy's alone.
            self.assertNotIn("model_override", mr.entry_policy("gemini", "domain_panel"))
        with mock.patch.dict(os.environ, {"PANOPTICON_MODEL_DOMAIN_PANEL":
                                          '{"model": "gemini-4-carbon", "effort": "medium"}'}):
            self.assertEqual({"model": "gemini-4-carbon", "effort": "medium",
                              "model_override": True},
                             mr.entry_policy("agy", "domain_panel"))
            # Only agy's and Claude's runners take `effort` (#3893). Every other host refuses
            # it at use rather than drop it: codex, which has its own effort key, and (#3897)
            # gemini, kimi and generic, which read none.
            self.assertEqual("medium", mr.entry_policy("claude", "domain_panel")["effort"])
            for host in ("codex", "gemini", "kimi", "generic"):
                with self.subTest(host=host), self.assertRaisesRegex(
                        ValueError, "model policy for %s domain_panel carries effort, which "
                                    "only agy and claude read; %s would run at its default "
                                    "effort" % (host, host)):
                    mr.entry_policy(host, "domain_panel")

    # --- #3571 review: an effort the host would drop or refuse is refused up front ---------------
    def _refused(self, value, host, why):
        key = "PANOPTICON_MODEL_DOMAIN_PANEL"
        with mock.patch.dict(os.environ, {key: value}):
            with self.assertRaises(ValueError) as caught:
                mr.validate_env_overrides(host)
        self.assertIn(key, str(caught.exception))
        self.assertIn(why, str(caught.exception))
        self.assertNotIn("secret-sentinel", str(caught.exception))

    def test_a_codex_effort_key_on_agy_is_refused_at_start_and_at_use(self):
        value = '{"model": "gemini-4-carbon", "model_reasoning_effort": "high"}'
        self._refused(value, "agy", "carries model_reasoning_effort, which only codex reads")
        with mock.patch.dict(os.environ, {"PANOPTICON_MODEL_DOMAIN_PANEL": value}):
            with self.assertRaisesRegex(ValueError, "agy domain_panel carries "
                                        "model_reasoning_effort"):
                mr.entry_policy("agy", "domain_panel")
            mr.validate_env_overrides("codex")          # codex's own key stays valid

    def test_an_effort_key_on_a_host_that_reads_none_is_refused(self):
        value = '{"model": "gpt-6-sol", "effort": "high"}'
        for host in ("codex", "gemini", "kimi"):
            with self.subTest(host=host):
                self._refused(value, host, "carries effort, which only agy and claude read; "
                                           "%s would run at its default effort" % host)
        # #3893: Claude reads it.
        with mock.patch.dict(os.environ, {"PANOPTICON_MODEL_DOMAIN_PANEL": value}):
            mr.validate_env_overrides("claude")
        # ...and Codex's own key is still refused there, never dropped.
        self._refused('{"model": "claude-opus-5-5", "model_reasoning_effort": "high"}', "claude",
                      "carries model_reasoning_effort, which only codex reads; "
                      "claude would run at its default effort")

    def test_an_agy_effort_out_of_shape_is_refused_whatever_the_host(self):
        for value, why in (
                ('{"model": "gemini-4-carbon", "effort": "turbo"}', "effort must be one of"),
                ('{"model": "gemini-4-carbon", "effort": "secret-sentinel"}',
                 "effort must be one of"),
                ('{"model": "gemini-4-carbon", "effort": "High"}', "effort must be one of"),
                ('{"model": "gemini-4-carbon-max", "effort": "high"}', "already names one"),
                ('{"model": "gemini-4-carbon", "effort": null}', "effort must be one of"),
                ('{"model": "gemini-4-argon-high", "effort": "high"}', "already names one")):
            for host in ("agy", None):
                with self.subTest(value=value, host=host):
                    self._refused(value, host, why)

    def test_an_effort_with_no_model_is_refused_on_agy_at_start_and_at_use(self):
        """#3896 review: with no host named the rule is not decided, so a run gets the same
        answer with `--host` and without. Claude takes an effort alone; agy refuses at use."""
        key = "PANOPTICON_MODEL_DOMAIN_PANEL"
        for value in ('{"effort": "high"}', '{"model": null, "effort": "high"}'):
            with self.subTest(value=value):
                self._refused(value, "agy", "effort is set with no model to apply it to")
                with mock.patch.dict(os.environ, {key: value}):
                    mr.validate_env_overrides(None)
                    mr.validate_env_overrides("claude")
                    with self.assertRaisesRegex(ValueError, "agy domain_panel effort is set "
                                                            "with no model to apply it to"):
                        mr.entry_policy("agy", "domain_panel")

    def test_a_level_only_claude_has_is_refused_on_agy_at_start_and_at_use(self):
        """#3564 capture: agy lists only low, medium and high. #3893: `xhigh` and `max` are
        Claude's, so with no host named yet they pass the start check and agy refuses at use."""
        for level in ("xhigh", "max"):
            value = '{"model": "gemini-4-carbon", "effort": "%s"}' % level
            with self.subTest(level=level):
                self._refused(value, "agy", "effort must be one of low, medium, high")
                with mock.patch.dict(os.environ, {"PANOPTICON_MODEL_DOMAIN_PANEL": value}):
                    mr.validate_env_overrides(None)
                    with self.assertRaisesRegex(ValueError, "agy domain_panel effort must be "
                                                            "one of low, medium, high"):
                        mr.entry_policy("agy", "domain_panel")

    # --- #3893: every Claude role names its effort --------------------------------------------
    def test_every_claude_role_carries_medium(self):
        for role, model in (("scout", "claude-haiku-5-5"), ("advisor", "claude-haiku-5-5"),
                            ("domain_panel", "claude-sonnet-5-5"),
                            ("domain_advisor", "claude-opus-5-5"), ("setup_scan", None)):
            with self.subTest(role=role):
                self.assertEqual({"model": model, "effort": "medium"},
                                 mr.entry_policy("claude", role))
                self.assertEqual("medium", mr.registration_config("claude", role)["effort"])
                # ...and with the profile file unreadable, the hard-coded table says the same.
                with mock.patch.object(mr, "_PROFILES", {"hosts": {}}):
                    self.assertEqual({"model": model, "effort": "medium"},
                                     mr.entry_policy("claude", role))
        self.assertEqual(("low", "medium", "high", "xhigh", "max"), mr.CLAUDE_EFFORTS)

    def test_a_claude_override_that_names_only_a_model_keeps_the_roles_effort(self):
        """The override replaces the whole row. Without this its launch would name no effort
        and run at the operator's saved one."""
        key = "PANOPTICON_MODEL_DOMAIN_PANEL"
        for value in ("claude-opus-5-5", '{"model": "claude-opus-5-5"}'):
            with self.subTest(value=value), mock.patch.dict(os.environ, {key: value}):
                self.assertEqual({"model": "claude-opus-5-5", "effort": "medium"},
                                 mr.entry_policy("claude", "domain_panel"))

    def test_a_claude_override_may_name_its_own_effort(self):
        key = "PANOPTICON_MODEL_DOMAIN_PANEL"
        for level in mr.CLAUDE_EFFORTS:
            value = '{"model": "claude-opus-5-5", "effort": "%s"}' % level
            with self.subTest(level=level), mock.patch.dict(os.environ, {key: value}):
                mr.validate_env_overrides("claude")
                self.assertEqual({"model": "claude-opus-5-5", "effort": level},
                                 mr.entry_policy("claude", "domain_panel"))

    def test_a_claude_override_that_names_only_an_effort_keeps_the_roles_model(self):
        """#3896 review: the override replaces the whole row, so an effort alone dropped the
        model, and an unenforced reviewer ran on the operator's default one."""
        for role, model in (("domain_panel", "claude-sonnet-5-5"),
                            ("domain_advisor", "claude-opus-5-5"), ("scout", "claude-haiku-5-5")):
            key = "PANOPTICON_MODEL_%s" % role.upper()
            with self.subTest(role=role), mock.patch.dict(os.environ, {key: '{"effort": "high"}'}):
                # The same answer whether or not the run named its host at the start.
                mr.validate_env_overrides("claude")
                mr.validate_env_overrides(None)
                self.assertEqual({"model": model, "effort": "high"},
                                 mr.entry_policy("claude", role))
                # ...and the model-binding probe reads the model the entry will carry.
                self.assertEqual(model, mr.resolve_model("claude", role)["model"])
        # A model the override WRITES stays as written, null included: that is the stated
        # "inherit the session's model", and it is `setup_scan`'s own row.
        with mock.patch.dict(os.environ, {"PANOPTICON_MODEL_DOMAIN_PANEL":
                                          '{"model": null, "effort": "high"}'}):
            self.assertEqual({"model": None, "effort": "high"},
                             mr.entry_policy("claude", "domain_panel"))
        with mock.patch.dict(os.environ, {"PANOPTICON_MODEL_SETUP_SCAN": '{"effort": "max"}'}):
            self.assertEqual({"model": None, "effort": "max"},
                             mr.entry_policy("claude", "setup_scan"))

    def test_an_effort_only_override_is_refused_at_use_on_a_host_that_reads_no_effort(self):
        """#3897: with no `--host` named the start check cannot know the host, and it lets an
        effort alone through for Claude's sake. `entry_policy` ran its own check only for
        hosts that read an effort key, so gemini and kimi ignored the effort AND lost the
        role's model: the reviewer ran on the CLI's default model, with nothing said."""
        key = "PANOPTICON_MODEL_DOMAIN_PANEL"
        for value in ('{"effort": "high"}', '{"model": "some-model", "effort": "high"}'):
            with mock.patch.dict(os.environ, {key: value}):
                mr.validate_env_overrides(None)             # no host yet: not decided here
                for host in ("gemini", "kimi", "generic"):
                    with self.subTest(value=value, host=host):
                        with self.assertRaisesRegex(
                                ValueError, "model policy for %s domain_panel carries effort, "
                                            "which only agy and claude read" % host):
                            mr.entry_policy(host, "domain_panel")
                        # The start check says the same once the host is known.
                        self._refused(value, host, "carries effort, which only agy and claude read")
        # Codex's key on those hosts is the same case from the other side.
        with mock.patch.dict(os.environ, {key: '{"model": "m", "model_reasoning_effort": "low"}'}):
            for host in ("gemini", "kimi", "generic"):
                with self.subTest(host=host), self.assertRaisesRegex(
                        ValueError, "carries model_reasoning_effort, which only codex reads"):
                    mr.entry_policy(host, "domain_panel")

    def test_an_override_with_no_effort_key_is_as_it_was_on_every_host(self):
        with mock.patch.dict(os.environ, {"PANOPTICON_MODEL_DOMAIN_PANEL": "some-model"}):
            for host in ("gemini", "generic"):
                with self.subTest(host=host):
                    self.assertEqual({"model": "some-model"}, mr.entry_policy(host, "domain_panel"))
            self.assertEqual("secondary", mr.entry_policy("kimi", "domain_panel")["model"])
        for host in ("gemini", "kimi", "generic", "codex", "agy", "claude"):
            with self.subTest(host=host):
                mr.entry_policy(host, "domain_panel")       # the shipped profiles all pass

    def test_only_a_host_that_takes_an_effort_alone_has_one_for_an_unbound_entry(self):
        self.assertEqual("medium", mr.unbound_entry_effort("claude", "setup_scan"))
        for host in ("codex", "agy", "kimi", "gemini", "generic"):
            with self.subTest(host=host):
                self.assertIsNone(mr.unbound_entry_effort(host, "setup_scan"))
        with mock.patch.dict(os.environ, {"PANOPTICON_MODEL_SETUP_SCAN": '{"effort": "turbo"}'}):
            with self.assertRaisesRegex(ValueError, "claude setup_scan effort must be one of"):
                mr.unbound_entry_effort("claude", "setup_scan")
        # agy passes an effort WITH its model, so an entry that binds no model has none there,
        # even when the role's policy names one.
        with mock.patch.dict(os.environ, {"PANOPTICON_MODEL_SETUP_SCAN":
                                          '{"model": "gemini-4-carbon", "effort": "high"}'}):
            self.assertEqual("high", mr.entry_policy("agy", "setup_scan")["effort"])
            self.assertIsNone(mr.unbound_entry_effort("agy", "setup_scan"))

    def test_a_claude_effort_that_is_no_level_is_refused_at_start_and_at_use(self):
        key = "PANOPTICON_MODEL_DOMAIN_PANEL"
        for level in ("turbo", "ultracode", "auto", "unset", "High", "secret-sentinel", ""):
            value = '{"model": "claude-opus-5-5", "effort": "%s"}' % level
            with self.subTest(level=level):
                self._refused(value, "claude",
                              "effort must be one of low, medium, high, xhigh, max")
                with mock.patch.dict(os.environ, {key: value}):
                    with self.assertRaisesRegex(ValueError, "claude domain_panel effort must be"):
                        mr.entry_policy("claude", "domain_panel")
        self._refused('{"model": "claude-opus-5-5", "effort": null}', "claude",
                      "effort must be one of")
        self._refused('{"model": "claude-opus-5-5", "effort": 3}', "claude",
                      "effort must be one of")

    def test_valid_effort_overrides_pass(self):
        key = "PANOPTICON_MODEL_DOMAIN_PANEL"
        for host, value in (("agy", '{"model": "gemini-4-carbon", "effort": "medium"}'),
                            (None, '{"model": "gemini-4-carbon", "effort": "low"}'),
                            ("agy", "gemini-4-argon-high"),
                            ("codex", '{"model": "gpt-6-sol", "model_reasoning_effort": "low"}')):
            with self.subTest(host=host, value=value), mock.patch.dict(os.environ, {key: value}):
                mr.validate_env_overrides(host)

    def test_the_driver_passes_its_host_to_the_check(self):
        import scripts.driver as driver
        seen = []

        def stop(host=None):
            seen.append(host)
            raise ValueError("stop")
        with mock.patch.object(driver.model_resolver, "validate_env_overrides", stop):
            status = driver.run(mock.Mock(host="agy", verb="run"))
        self.assertEqual(["agy"], seen)
        self.assertIn("stop", json.dumps(status))

    def test_kimi_defaults(self):
        cfg = mr.resolve_model("kimi", "scout")
        self.assertEqual(cfg["model"], "primary")
        self.assertEqual(cfg["alias"], "k3-256k")
        self.assertEqual(cfg["max_output_size"], 16384)
        advisor = mr.resolve_model("kimi", "advisor")
        self.assertEqual(advisor["model"], "secondary")
        self.assertEqual(advisor["alias"], "k3.1-pro")

    def test_kimi_roles_resolve_to_primary_secondary(self):
        self.assertEqual(mr.resolve_model("kimi", "scout")["model"], "primary")
        self.assertEqual(mr.resolve_model("kimi", "domain_panel")["model"], "secondary")
        self.assertEqual(mr.resolve_model("kimi", "domain_advisor")["model"], "secondary")
        self.assertEqual(mr.resolve_model("kimi", "advisor")["model"], "secondary")

    def test_claude_overrides_remain_concrete_and_registration_stays_fixed(self):
        """One-run overrides survive while persisted shells stay reproducible."""
        self.assertEqual(
            mr.resolve_model("claude", "domain_panel", {"domain_panel": "opus"})["model"],
            "opus")
        with patch.dict(os.environ, {"PANOPTICON_MODEL_ADVISOR": "sonnet"},
                        clear=False):
            self.assertEqual(mr.resolve_model("claude", "advisor")["model"], "sonnet")
        self.assertEqual(mr.registration_model("claude", "domain_panel"),
                         "claude-sonnet-5-5")

    def test_kimi_override_is_normalized_to_a_dispatch_tier(self):
        # k3.1-pro is the reviewer roles' concrete alias, so passing it as a --model
        # override is the likely operator mistake.
        cfg = mr.resolve_model("kimi", "domain_panel", {"domain_panel": "k3.1-pro"})
        self.assertEqual(cfg["model"], "secondary")
        self.assertEqual(cfg["alias"], "k3.1-pro")
        cfg_coding = mr.resolve_model("kimi", "domain_panel", {"domain_panel": "k3-256k"})
        self.assertEqual(cfg_coding["model"], "primary")
        self.assertEqual(cfg_coding["alias"], "k3-256k")
        with contextlib.redirect_stderr(io.StringIO()) as err:
            unknown = mr.resolve_model("kimi", "scout", {"scout": "nonsense"})
        self.assertEqual(unknown["model"], "primary")
        self.assertIn("not a Kimi dispatch tier", err.getvalue())

    def test_registration_model_ignores_ambient_overrides(self):
        # Persisted registration files must not inherit a one-run override.
        with patch.dict(os.environ, {"PANOPTICON_MODEL_SCOUT": "secondary"},
                        clear=False):
            self.assertEqual(mr.resolve_model("kimi", "scout")["model"], "secondary")
            self.assertEqual(mr.registration_model("kimi", "scout"), "primary")

    def test_claude_defaults(self):
        self.assertEqual(mr.resolve_model("claude", "scout")["model"], "claude-haiku-5-5")
        self.assertEqual(mr.resolve_model("claude", "domain_panel")["model"],
                         "claude-sonnet-5-5")
        self.assertEqual(mr.resolve_model("claude", "domain_advisor")["model"],
                         "claude-opus-5-5")
        # #1029: the per-finding tool-advisor is narrow single-claim work -> haiku
        self.assertEqual(mr.resolve_model("claude", "advisor")["model"],
                         "claude-haiku-5-5")

    def test_claude_defaults_are_fixed_ids_never_moving_aliases(self):
        aliases = {"haiku", "sonnet", "opus"}
        defaults = {
            mr.registration_model("claude", role)
            for role in dispatch.ROLE_FILES
        }
        self.assertTrue(aliases.isdisjoint(defaults))

    def test_codex_defaults(self):
        self.assertEqual(mr.resolve_model("codex", "scout")["model"], "gpt-6-luna")
        panel = mr.resolve_model("codex", "domain_panel")
        self.assertEqual(panel["model"], "gpt-6.1-sol")
        self.assertEqual(panel["model_reasoning_effort"], "high")
        advisor = mr.registration_config("codex", "advisor")
        self.assertEqual(advisor["model"], "gpt-6.1-sol")
        self.assertEqual(advisor["model_reasoning_effort"], "high")
        domain_advisor = mr.registration_config("codex", "domain_advisor")
        self.assertEqual(domain_advisor["model"], "gpt-6.1-sol")
        self.assertEqual(domain_advisor["model_reasoning_effort"], "high")

    def test_the_6_2_ids_are_named_by_override_and_no_codex_default_moves(self):
        # #3768: Codex keeps no allow-list, so "selectable" means an override resolves
        # to the id. The defaults, and the persisted shells, stay where they were.
        defaults = {"scout": ("gpt-6-luna", "medium"), "advisor": ("gpt-6.1-sol", "high"),
                    "domain_panel": ("gpt-6.1-sol", "high"),
                    "domain_advisor": ("gpt-6.1-sol", "high")}
        self.assertEqual(set(defaults) | {"setup_scan"}, set(dispatch.ROLE_FILES))
        for role, (model, effort) in defaults.items():
            with self.subTest(role=role):
                self.assertEqual(mr.entry_policy("codex", role),
                                 {"model": model, "model_reasoning_effort": effort})
        self.assertEqual(mr.entry_policy("codex", "setup_scan"), {"model": None})
        for new in ("gpt-6.2-sol", "gpt-6.2-astra"):
            for role, (model, effort) in defaults.items():
                key = "PANOPTICON_MODEL_%s" % role.upper()
                with self.subTest(model=new, role=role, form="plain"), \
                        mock.patch.dict(os.environ, {key: new}):
                    mr.validate_env_overrides("codex")
                    # A plain id names no effort: the launch keeps the shell's.
                    self.assertEqual(mr.entry_policy("codex", role), {"model": new})
                    self.assertEqual(mr.registration_config("codex", role),
                                     {"model": model, "model_reasoning_effort": effort})
                value = json.dumps({"model": new, "model_reasoning_effort": "ultra"})
                with self.subTest(model=new, role=role, form="json"), \
                        mock.patch.dict(os.environ, {key: value}):
                    mr.validate_env_overrides("codex")
                    self.assertEqual(mr.entry_policy("codex", role),
                                     {"model": new, "model_reasoning_effort": "ultra"})

    def test_resolver_defaults_are_in_strict_host_catalogues(self):
        catalogues = {
            "agy": agy_runner.KNOWN_MODELS,
            "gemini": gemini_runner.KNOWN_MODELS,
        }
        for host, catalogue in catalogues.items():
            for role in dispatch.ROLE_FILES:
                model = mr.registration_model(host, role)
                if model is not None:
                    self.assertIn(model, catalogue, "%s/%s default is not allowlisted" % (host, role))

    def test_gemini_resolver_defaults_are_never_moving_aliases(self):
        defaults = {
            mr.registration_model("gemini", role)
            for role in dispatch.ROLE_FILES
        }
        self.assertTrue(gemini_home.MODEL_ALIASES.isdisjoint(defaults))

    def test_registered_generic_host_inherits_the_session_model(self):
        self.assertIsNone(mr.resolve_model("generic", "domain_panel")["model"])

    # Override precedence is host-agnostic, but only Kimi constrains the
    # resulting value (primary|secondary), so these exercise it on claude,
    # where a concrete model id IS the contract. Kimi's normalization of an
    # out-of-contract override is covered by
    # test_kimi_override_is_normalized_to_a_dispatch_tier.
    def test_cli_override(self):
        overrides = {"advisor": {"model": "custom-model"}}
        self.assertEqual(mr.resolve_model("claude", "advisor", overrides)["model"], "custom-model")

    def test_env_override(self):
        with mock.patch.dict(os.environ, {"PANOPTICON_MODEL_ADVISOR": "env-advisor"}):
            self.assertEqual(mr.resolve_model("claude", "advisor")["model"], "env-advisor")

    def test_malformed_object_intent_names_key_without_exposing_value(self):
        key = "PANOPTICON_MODEL_ADVISOR"
        for value in (' {"model": ', '{"model": "secret-sentinel",}',
                      '{"model": "secret-sentinel"} trailing'):
            with self.subTest(value=value), mock.patch.dict(os.environ, {key: value}):
                with self.assertRaises(ValueError) as caught:
                    mr.resolve_model("claude", "advisor")
                self.assertIn(key, str(caught.exception))
                self.assertNotIn(value, str(caught.exception))
                self.assertNotIn("secret-sentinel", str(caught.exception))

    def test_an_override_effort_that_is_not_a_word_is_refused_before_host_work(self):
        # #2879: named, never echoed, on the malformed-object channel.
        key = "PANOPTICON_MODEL_DOMAIN_PANEL"
        for effort in ("secret-sentinel", "HIGH", "", 7, None, ["low"], "low\n"):
            value = json.dumps({"model": "gpt-6-sol", "model_reasoning_effort": effort})
            with self.subTest(effort=effort), mock.patch.dict(os.environ, {key: value}):
                with self.assertRaises(ValueError) as caught:
                    mr.validate_env_overrides()
                self.assertIn(key, str(caught.exception))
                self.assertNotIn("secret-sentinel", str(caught.exception))

    def test_an_override_effort_that_is_a_word_passes(self):
        for effort in ("low", "xhigh", "ultra"):
            value = json.dumps({"model": "gpt-6-sol", "model_reasoning_effort": effort})
            with self.subTest(effort=effort), \
                    mock.patch.dict(os.environ, {"PANOPTICON_MODEL_SCOUT": value}):
                mr.validate_env_overrides()

    def test_plain_ids_and_valid_objects_allow_surrounding_whitespace(self):
        key = "PANOPTICON_MODEL_ADVISOR"
        # #3893: on Claude the role's own effort rides with an override that names none.
        with mock.patch.dict(os.environ, {key: "  custom-model  "}):
            self.assertEqual(mr.resolve_model("claude", "advisor"),
                             {"model": "custom-model", "effort": "medium"})
            self.assertEqual(mr.resolve_model("gemini", "advisor"), {"model": "custom-model"})
        with mock.patch.dict(os.environ, {key: '  {"model":"custom-model","max_context_size":42}  '}):
            self.assertEqual(mr.resolve_model("claude", "advisor"),
                             {"model": "custom-model", "max_context_size": 42,
                              "effort": "medium"})

    def test_cli_beats_env(self):
        with mock.patch.dict(os.environ, {"PANOPTICON_MODEL_ADVISOR": "env-advisor"}):
            self.assertEqual(
                mr.resolve_model("claude", "advisor", {"advisor": {"model": "cli-advisor"}})["model"],
                "cli-advisor"
            )

    def test_kimi_override_precedence_still_applies_within_the_contract(self):
        with mock.patch.dict(os.environ, {"PANOPTICON_MODEL_ADVISOR": "primary"}):
            self.assertEqual(mr.resolve_model("kimi", "advisor")["model"], "primary")
            self.assertEqual(
                mr.resolve_model("kimi", "advisor", {"advisor": {"model": "secondary"}})["model"],
                "secondary")

    def test_missing_yaml_warns_and_falls_back(self):
        real_import = builtins.__import__

        def block_yaml(name, *args, **kwargs):
            if name == "yaml":
                raise ImportError("No module named 'yaml'")
            return real_import(name, *args, **kwargs)

        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            with patch.object(builtins, "__import__", side_effect=block_yaml):
                profiles = mr._load_profiles()
        self.assertEqual(profiles, {})
        self.assertIn("PyYAML not installed", stderr.getvalue())
        # Fallback still resolves a model.
        self.assertEqual(mr.resolve_model("kimi", "scout")["model"], "primary")

    def test_unreadable_profiles_warns_and_falls_back(self):
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            with patch("builtins.open", side_effect=OSError("permission denied")):
                profiles = mr._load_profiles()
        self.assertEqual(profiles, {})
        self.assertIn("cannot read model profiles", stderr.getvalue())
        self.assertEqual(mr.resolve_model("kimi", "scout")["model"], "primary")

    def test_invalid_yaml_profile_warns_and_resolves_from_fresh_fallback(self):
        with tempfile.TemporaryDirectory() as root:
            path = os.path.join(root, "model-profiles.yml")
            with open(path, "w", encoding="utf-8") as fh:
                fh.write("hosts: [\n")
            stderr = io.StringIO()
            with patch.object(mr._version, "reference_path", return_value=path), \
                    patch.object(mr, "_PROFILES", None), \
                    contextlib.redirect_stderr(stderr):
                self.assertEqual(mr._load_profiles(), {})
                self.assertEqual(mr.resolve_model("kimi", "domain_advisor")["model"],
                                 "secondary")
                self.assertEqual(mr._PROFILES, {})
            self.assertIn("invalid YAML", stderr.getvalue())
            self.assertIn(path, stderr.getvalue())

    def test_kimi_fallback_still_kimi_flavored(self):
        # With profiles unavailable, kimi host keeps its hardcoded models.
        with patch.object(mr, "_PROFILES", {}):
            self.assertEqual(mr.resolve_model("kimi", "advisor")["model"], "secondary")

    def test_claude_fallback_matches_policy_without_yaml(self):
        with patch.object(mr, "_PROFILES", {}):
            self.assertEqual(mr.resolve_model("claude", "advisor")["model"],
                             "claude-haiku-5-5")

    def test_claude_registration_model_covers_matrix_roles(self):   # #1036
        # domain_panel/domain_advisor now resolve via model_resolver (the single
        # owner that dispatch's emit path reads), both with the yml present and
        # via the hardcoded fallback — no more duplicate EMIT_MODEL_POLICY dict.
        self.assertEqual(mr.registration_model("claude", "domain_panel"),
                         "claude-sonnet-5-5")
        self.assertEqual(mr.registration_model("claude", "domain_advisor"),
                         "claude-opus-5-5")
        with patch.object(mr, "_PROFILES", {}):   # yml absent -> fallback
            self.assertEqual(mr.registration_model("claude", "domain_panel"),
                             "claude-sonnet-5-5")
            self.assertEqual(mr.registration_model("claude", "domain_advisor"),
                             "claude-opus-5-5")


class TestUnknownHostsAreRefused(unittest.TestCase):
    """#3568: only registered hosts may enter the resolver."""

    ERROR = ("unknown host 'openrouter' "
             "(known: agy|claude|codex|gemini|generic|kimi)")

    def assert_unknown(self, call):
        with self.assertRaises(ValueError) as caught:
            call()
        self.assertEqual(str(caught.exception), self.ERROR)

    def test_registration_entry_points_refuse_an_unregistered_host(self):
        self.assert_unknown(lambda: mr.registration_config("openrouter", "scout"))
        self.assert_unknown(lambda: mr.registration_model("openrouter", "scout"))
        self.assertEqual(mr.registration_config("generic", "scout"), {"model": None})
        self.assertIsNone(mr.registration_model("generic", "scout"))

    def test_a_stale_profile_cannot_make_an_unregistered_host_resolvable(self):
        stale = {"hosts": {"someday": {"scout": {"model": "x"}}}}
        expected = ("unknown host 'someday' "
                    "(known: agy|claude|codex|gemini|generic|kimi)")
        with patch.object(mr, "_profiles", return_value=stale):
            for entry in (mr.registration_config, mr.registration_model,
                          mr.resolve_model):
                with self.subTest(entry=entry.__name__):
                    with self.assertRaises(ValueError) as caught:
                        entry("someday", "scout")
                    self.assertEqual(str(caught.exception), expected)

    def test_resolution_refuses_before_cli_and_environment_overrides(self):
        for resolver in (mr.resolve_model, mr._resolve_raw):
            with self.subTest(entry=resolver.__name__, override="cli"):
                self.assert_unknown(
                    lambda resolver=resolver: resolver(
                        "openrouter", "scout", {"scout": "override-model"}))
            with self.subTest(entry=resolver.__name__, override="environment"), \
                    patch.dict(os.environ,
                               {"PANOPTICON_MODEL_SCOUT": "override-model"}):
                self.assert_unknown(
                    lambda resolver=resolver: resolver("openrouter", "scout"))
        self.assertEqual(mr.resolve_model("generic", "scout"), {"model": None})
        self.assertEqual(mr._resolve_raw("generic", "scout"), {"model": None})

    def test_hardcoded_fallback_refuses_an_unregistered_host(self):
        self.assert_unknown(lambda: mr._hardcoded_fallback("openrouter", "scout"))
        self.assertEqual(mr._hardcoded_fallback("generic", "scout"), {"model": None})

    def test_run_by_path_cli_refuses_an_unregistered_host_without_a_traceback(self):
        def run(host):
            out, err = io.StringIO(), io.StringIO()
            with patch.object(sys, "argv", [mr.__file__, host, "scout"]), \
                    patch.dict(os.environ, {"PANOPTICON_MODEL_SCOUT": ""}), \
                    contextlib.redirect_stdout(out), contextlib.redirect_stderr(err), \
                    self.assertRaises(SystemExit) as stopped:
                runpy.run_path(mr.__file__, run_name="__main__")
            return stopped.exception.code, out.getvalue(), err.getvalue()

        self.assertEqual(
            run("openrouter"),
            (2, "", "model_resolver: %s\n" % self.ERROR))
        self.assertEqual(run("generic"), (0, "{'model': None}\n", ""))

    def test_a_known_host_with_no_fallback_table_also_resolves_to_no_model(self):
        # generic is in the registry and has no table (#3494 gave gemini its
        # own fallback table, restoring the row #1621 had retired). Falling
        # through to another host's table would be the bug this guards.
        for name in ("generic",):
            with self.subTest(host=name):
                self.assertEqual({"model": None},
                                 mr._hardcoded_fallback(name, "scout"))

    def test_every_registry_host_resolves_without_raising(self):
        for name in hosts.known_hosts():
            for role in ("scout", "advisor", "domain_panel", "domain_advisor"):
                with self.subTest(host=name, role=role):
                    self.assertIsInstance(
                        mr._hardcoded_fallback(name, role), dict)

class TestRetiredModels(unittest.TestCase):
    """#3895: a name its provider has retired, and the model the provider documents as
    answering it."""
    ARGON = {"answered_by": "gemini-4-carbon", "since": "2026-12-15",
             "source": "https://aistudio.google.com/docs/pricing"}

    def test_a_retired_name_reads_its_row_bare_or_with_an_effort(self):
        for name in ("gemini-4-argon", "gemini-4-argon-low", "gemini-4-argon-medium",
                     "gemini-4-argon-high"):
            with self.subTest(name=name):
                self.assertEqual(dict(self.ARGON, bound=name), mr.provider_alias(name))
        self.assertEqual(set(mr.PROVIDER_ALIAS_KEYS), set(mr.provider_alias("gemini-4-argon")))

    def test_a_current_or_unreadable_name_has_none(self):
        for name in ("gemini-4-carbon", "gemini-4-carbon-high", "gemini-3.8-flash-medium",
                     "gemini-4-argon-high-high", "gemini-4-argonaut", "xgemini-4-argon",
                     "", None, 5, ["gemini-4-argon"]):
            with self.subTest(name=name):
                self.assertIsNone(mr.provider_alias(name))

    def test_the_record_is_a_copy(self):
        mr.provider_alias("gemini-4-argon")["answered_by"] = "x"
        self.assertEqual("gemini-4-carbon", mr.provider_alias("gemini-4-argon")["answered_by"])

    def test_the_text_says_documented_and_never_that_it_was_measured(self):
        text = mr.alias_text(mr.provider_alias("gemini-4-argon-high"))
        self.assertEqual("gemini-4-argon-high was retired on 2026-12-15; its provider documents "
                         "that gemini-4-carbon answers this name "
                         "(https://aistudio.google.com/docs/pricing)", text)

    def test_a_refusal_names_each_retired_model_once_and_no_current_one(self):
        self.assertEqual("", mr.retired_text(("gemini-4-carbon-high", "gemini-3.8-flash")))
        text = mr.retired_text(("gemini-4-argon-high", "gemini-4-carbon", "gemini-4-argon-high",
                                "gemini-4-argon-low"))
        self.assertEqual(2, text.count("was retired on"))
        self.assertLess(text.index("gemini-4-argon-high was"), text.index("gemini-4-argon-low was"))
        self.assertTrue(text.startswith(" ") and text.endswith("name a current model (#3895)."))


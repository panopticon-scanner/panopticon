#!/usr/bin/env python3
"""Resolve reviewer role + host to a concrete model identifier."""
from typing import Any
import json
import os
import re
import sys

if __name__ == "__main__":  # run by path: puts skill/ on sys.path (#3505)
    import runpy
    runpy.run_path(os.path.join(os.path.dirname(os.path.realpath(__file__)), "_bootstrap.py"))
from scripts import _version
from scripts import hosts


def _load_profiles():
    """Load model profiles from reference/model-profiles.yml.

    Falls back to hardcoded defaults when PyYAML is missing or the profile file
    cannot be read/parsed; a warning is emitted to stderr so configuration
    problems are not silently ignored.
    """
    path = _version.reference_path("model-profiles.yml")
    try:
        import yaml
    except ImportError:
        print("WARNING: PyYAML not installed; using hardcoded model profiles",
              file=sys.stderr)
        return {}
    try:
        with open(path, encoding="utf-8") as fh:
            return yaml.safe_load(fh) or {}
    except OSError as e:
        print("WARNING: cannot read model profiles %s: %s; using hardcoded fallback"
              % (path, e), file=sys.stderr)
        return {}
    except yaml.YAMLError as e:
        print("WARNING: model profiles %s contains invalid YAML: %s; using hardcoded fallback"
              % (path, e), file=sys.stderr)
        return {}


_PROFILES = None


def _profiles():
    global _PROFILES
    if _PROFILES is None:
        _PROFILES = _load_profiles()
    return _PROFILES


# These mirror skill/reference/model-profiles.yml for every role in
# dispatch.ROLE_FILES, and test_model_resolver pins that parity: a role present
# in the YAML but missing here silently resolved to the generic per-host default
# whenever the YAML could not be read.
#
# #run10: the tables carried lens_sweep/panel_review -- roles nothing can request
# since #1441 -- while MISSING domain_panel/domain_advisor for kimi and codex,
# the roles that replaced them. Only the claude table had been updated (#1036).
# So a YAML-less kimi run resolved its domain_advisor to primary/131072 instead
# of k3/524288: the adjudication role, on a weaker model with a quarter of the
# context, silently.
# #1737 R-F4-2: `setup_scan` is an EXPLICIT inherit row in all three tables and
# in model-profiles.yml, never an omission and never an exemption from the
# parity test below. `model: None` is what docs/guide/host-capabilities.md
# defines as
# "inherit the session's model": `driver setup` is a one-off, judgement-heavy
# classification and the operator's own session model is the policy. Registering
# the shell (#1737) must not quietly move it onto a role tier, so the emitters
# write no model line for it and the model-binding probes read None-on-both-sides
# as agreement rather than as a shell that binds nothing.
_KIMI_FALLBACK: dict[str, dict[str, Any]] = {
    "scout": {"model": "primary", "alias": "k3-256k",
              "max_context_size": 131072, "max_output_size": 16384},
    "advisor": {"model": "secondary", "alias": "k3.1-pro",
                "max_context_size": 524288, "max_output_size": 32768},
    "domain_panel": {"model": "secondary", "alias": "k3.1-pro",
                     "max_context_size": 131072, "max_output_size": 16384},
    "domain_advisor": {"model": "secondary", "alias": "k3.1-pro",
                       "max_context_size": 524288, "max_output_size": 32768},
    "setup_scan": {"model": None},
}
# #3893: every Claude role names its effort, `setup_scan` included: it inherits the
# session's MODEL, and its effort would otherwise be the operator's saved one.
_CLAUDE_FALLBACK = {
    "scout": {"model": "claude-haiku-5-5", "effort": "medium"},
    "advisor": {"model": "claude-haiku-5-5", "effort": "medium"},  # #1029: tool-advisor is narrow
    # #1036: the 5.0 matrix roles, moved here so model_resolver is the single
    # owner of the claude role->model map (dispatch's emit path used to keep a
    # duplicate EMIT_MODEL_POLICY dict — #1029 had to edit both).
    "domain_panel": {"model": "claude-sonnet-5-5", "effort": "medium"},
    "domain_advisor": {"model": "claude-opus-5-5", "effort": "medium"},
    "setup_scan": {"model": None, "effort": "medium"},
}
_CODEX_FALLBACK = {
    "scout": {"model": "gpt-6-luna", "model_reasoning_effort": "medium"},
    "advisor": {"model": "gpt-6.1-sol", "model_reasoning_effort": "high"},
    "domain_panel": {"model": "gpt-6.1-sol", "model_reasoning_effort": "high"},
    "domain_advisor": {"model": "gpt-6.1-sol", "model_reasoning_effort": "high"},
    "setup_scan": {"model": None},
}
_AGY_FALLBACK: dict[str, dict[str, Any]] = {
    # #3944: the lowest Gemini 4 tier, as Claude's quick roles use Haiku. The key route
    # keeps 3.8 Flash as a recorded rung until a capture lists Hydrogen there.
    "scout": {"model": "gemini-4-hydrogen", "effort": "medium", "tier": "flash",
              "fallbacks": {"key": ["gemini-3.8-flash-medium"]}},
    "advisor": {"model": "gemini-4-hydrogen", "effort": "medium", "tier": "flash",
                "fallbacks": {"key": ["gemini-3.8-flash-medium"]}},
    # #3564: Carbon takes its effort as `--effort`, never as a `-high` slug.
    "domain_panel": {"model": "gemini-4-carbon", "effort": "high", "tier": "pro",
                     "fallbacks": {"key": ["gemini-4-argon-high"]}},
    "domain_advisor": {"model": "gemini-4-carbon", "effort": "high", "tier": "pro",
                       "fallbacks": {"key": ["gemini-4-argon-high"]}},
    "setup_scan": {"model": None},
}
# Google Gemini lineup: `gemini-4-carbon` is the flagship reasoning model and
# `gemini-3.8-flash` is the current stable Flash model (verified in the marked
# source-of-truth profile table).
_GEMINI_FALLBACK: dict[str, dict[str, Any]] = {
    "scout": {"model": "gemini-3.8-flash"},
    "advisor": {"model": "gemini-3.8-flash"},
    "domain_panel": {"model": "gemini-4-carbon"},
    "domain_advisor": {"model": "gemini-4-carbon"},
    "setup_scan": {"model": None},
}


# #3582: documented model fallbacks, per role and per route, never silent.
# A role's `fallbacks` maps a route to an ordered ladder of model names, tried
# after the requested model against that route's LIVE model list at bind time.
# Only routes whose list a runner actually reads may carry one: agy's API-key
# route (`agy models`, #3576). Anywhere else a ladder would be a promise
# nothing checks, so it is refused, never ignored.
LADDER_ROUTES = {"agy": ("key",)}
# A rung must be a name the route can list. agy's key route folds the effort into
# the name, so a rung there ends in one of agy's effort words (#3627 review 6).
_EFFORT_SUFFIXED_ROUTES = {("agy", "key")}
STRICT_ENV = "PANOPTICON_MODEL_STRICT"
_CI_ENVS = ("CI", "GITHUB_ACTIONS")
_LADDER_RUNG = re.compile(r"[a-z0-9][a-z0-9.\-]*")


def strict_models(env=None):
    """Whether fallbacks are off for this run (#3582): `PANOPTICON_MODEL_STRICT=1`
    turns every ladder off and `=0` keeps them on; unset, CI runs are strict so a
    measurement never mixes models silently."""
    env = os.environ if env is None else env
    raw = (env.get(STRICT_ENV) or "").strip().lower()
    if raw in ("1", "true", "yes", "on"):
        return True
    if raw in ("0", "false", "no", "off"):
        return False
    if raw:
        raise ValueError("%s=%r is neither on (1) nor off (0) (#3582)" % (STRICT_ENV, raw))
    return any((env.get(name) or "").strip().lower() not in ("", "0", "false")
               for name in _CI_ENVS)


def fallbacks_problem(host, cfg):
    """Why `cfg`'s `fallbacks` block cannot be honoured, or None (#3582)."""
    ladders = cfg.get("fallbacks") if isinstance(cfg, dict) else None
    if ladders is None:
        return None
    routes = LADDER_ROUTES.get(host, ())
    if not isinstance(ladders, dict) or not ladders:
        return "has a fallbacks block that is not a route-to-ladder mapping (#3582)"
    for route, ladder in ladders.items():
        if route not in routes:
            return ("names fallbacks for route %r, but route %s has no measured model "
                    "list on %s (routes with one: %s) (#3582)"
                    % (route, route, host, ", ".join(routes) or "none"))
        if (not isinstance(ladder, list) or not ladder
                or not all(isinstance(r, str) and _LADDER_RUNG.fullmatch(r) for r in ladder)):
            return ("has fallbacks for route %r that are not a non-empty list of model "
                    "names (#3582)" % route)
        if len(set(ladder)) != len(ladder):
            return "repeats a model in its fallbacks for route %r (#3582)" % route
        if (host, route) in _EFFORT_SUFFIXED_ROUTES:
            bad = [r for r in ladder if "-" not in r or r.rsplit("-", 1)[1] not in AGY_EFFORTS]
            if bad:
                return ("has fallbacks for route %r that the route can never list: %s (each "
                        "must end in -%s, as %s names do) (#3582)"
                        % (route, ", ".join(bad), "/-".join(AGY_EFFORTS), route))
    return None


def profile_problems():
    """Every role whose profile or hard-coded `fallbacks` cannot be honoured."""
    problems = []
    for host in hosts.known_hosts():
        table = ((_profiles().get("hosts") or {}).get(host) or {})
        for role in sorted(set(table) | set(_hardcoded_tables().get(host, {}))):
            for source, cfg in (("profile", table.get(role)),
                                ("hard-coded", _hardcoded_tables().get(host, {}).get(role))):
                problem = fallbacks_problem(host, cfg) if isinstance(cfg, dict) else None
                if problem:
                    problems.append("%s %s (%s) %s" % (host, role, source, problem))
    return problems


def _hardcoded_tables():
    return {"kimi": _KIMI_FALLBACK, "claude": _CLAUDE_FALLBACK, "codex": _CODEX_FALLBACK,
            "agy": _AGY_FALLBACK, "gemini": _GEMINI_FALLBACK}


def _require_registered_host(host):
    """Return only hosts in the authoritative registry; name every valid one."""
    if hosts.spec(host) is None:
        raise ValueError("unknown host %r (known: %s)"
                         % (host, "|".join(hosts.known_hosts())))
    return host


def _hardcoded_fallback(host, role):
    """Last-resort role->model mapping when profiles are unavailable.

    A known host with no table of its own resolves to model=None -- "inherit
    the session's model". An unregistered host is refused. Never silently
    assume another host's tiers (#1344: the registry is now the one definition
    of which hosts exist; #3568: resolver ingress enforces that definition).
    """
    _require_registered_host(host)
    if host == "kimi":
        return _KIMI_FALLBACK.get(role, {"model": "primary",
                                         "alias": "k3-256k",
                                         "max_context_size": 131072,
                                         "max_output_size": 8192})
    if host == "claude":
        return _CLAUDE_FALLBACK.get(role, {"model": "claude-sonnet-5-5", "effort": "medium"})
    if host == "codex":
        return _CODEX_FALLBACK.get(role, {"model": "gpt-6.1-sol",
                                          "model_reasoning_effort": "medium"})
    if host == "agy":
        return _AGY_FALLBACK.get(role, {"model": "gemini-4-carbon", "effort": "high",
                                         "tier": "pro"})
    if host == "gemini":
        return _GEMINI_FALLBACK.get(role, {"model": "gemini-3.8-flash"})
    return {"model": None}


def _env_override(role):
    """Parse PANOPTICON_MODEL_<ROLE> env var.

    Supports two forms:
    - plain string model id: "k3"
    - JSON object: '{"model":"k3","max_context_size":524288}'
    """
    env_key = "PANOPTICON_MODEL_%s" % role.upper()
    env_value = os.environ.get(env_key)
    if not env_value:
        return None
    env_value = env_value.strip()
    if env_value.startswith("{"):
        try:
            return json.loads(env_value)
        except ValueError:
            # Object-shaped input is a configuration attempt, not a model ID.
            # Do not echo the value: environment overrides may contain secrets.
            raise ValueError("%s must contain a valid JSON object" % env_key) from None
    return {"model": env_value}


def is_effort_word(value):
    """#2879: a reasoning effort is a short lowercase word (`low`, `xhigh`), or not one.

    The one shape check, for an override here and for whatever effort a Codex
    launch binds (codex_host.command), which also reads target-writable entries."""
    return isinstance(value, str) and re.fullmatch(r"[a-z]{1,32}", value) is not None


# #3564: the levels agy offers -- the owner's `-p /effort` capture lists `available`
# ["low", "medium", "high"] for gemini-4-carbon (2026-11-11), matching the Headless page and
# the KNOWN_MODELS Carbon slugs. A level returns here only when a capture lists it.
AGY_EFFORTS = ("low", "medium", "high")
# #3893: the levels Claude Code documents for `CLAUDE_CODE_EFFORT_LEVEL`, `--effort` and an
# agent's `effort:` (https://code.claude.com/docs/en/model-config, read 2026-12-12).
# `ultracode` is a session mode `--effort` alone takes, and `auto`/`unset` mean "send no
# level": none of the three is a level a role can be pinned to.
CLAUDE_EFFORTS = ("low", "medium", "high", "xhigh", "max")
# Each host's effort key; another host's key would be silently dropped (#3571 review).
_EFFORT_KEYS = {"codex": "model_reasoning_effort", "agy": "effort", "claude": "effort"}
# The levels an `effort` may name, by the host that reads it.
_EFFORT_LEVELS = {"agy": AGY_EFFORTS, "claude": CLAUDE_EFFORTS}
# The hosts whose CLI takes an effort with no model beside it. agy does not: it
# passes the two together. No Claude model ID names an effort, either.
_EFFORT_NEEDS_NO_MODEL = frozenset({"claude"})


# Any effort a model ID may end in. Wider than AGY_EFFORTS on purpose: a `-xhigh` or `-max`
# slug still names an effort, so an `effort` beside it is refused, not doubled.
_EFFORT_SUFFIXES = AGY_EFFORTS + ("xhigh", "max")


def names_effort(model):
    """Whether an agy model ID already names an effort (`gemini-4-argon-high`)."""
    return isinstance(model, str) and any(model.endswith("-" + level)
                                          for level in _EFFORT_SUFFIXES)


# #3895: models a provider has retired. The provider may still accept the old name and
# answer it with another model, so a launch bound to one is recorded (`provider_alias`)
# and a refusal that involves one says so. This is what the provider DOCUMENTS; no host
# here reports which model replied to an agy turn. The base ID is the key; an agy name
# with an effort suffix (`gemini-4-argon-high`) reads the same row.
# Gemini 4 Argon: https://aistudio.google.com/docs/pricing, read 2026-12-12.
RETIRED_MODELS: dict[str, dict[str, str]] = {
    "gemini-4-argon": {"since": "2026-12-15", "answered_by": "gemini-4-carbon",
                       "source": "https://aistudio.google.com/docs/pricing"},
}
PROVIDER_ALIAS_KEYS = ("bound", "answered_by", "since", "source")


def provider_alias(name):
    """`{bound, answered_by, since, source}` for a retired model name, else None (#3895).

    `bound` is the name as given, bare or with an effort suffix."""
    if not isinstance(name, str):
        return None
    record = RETIRED_MODELS.get(name)
    if record is None:
        for level in _EFFORT_SUFFIXES:
            if name.endswith("-" + level):
                record = RETIRED_MODELS.get(name[:-len(level) - 1])
                break
    return dict(record, bound=name) if record else None


def alias_text(alias):
    """How a `provider_alias` record reads: a documented fact, never a measurement."""
    return ("%s was retired on %s; its provider documents that %s answers this name (%s)"
            % (alias["bound"], alias["since"], alias["answered_by"], alias["source"]))


def retired_text(names):
    """One sentence per retired model among `names`, in order and once each; "" for none."""
    out, seen = [], set()
    for name in names:
        alias = provider_alias(name)
        if alias is None or name in seen:
            continue
        seen.add(name)
        out.append(" %s: name a current model (#3895)." % alias_text(alias))
    return "".join(out)


def effort_key_problem(host, cfg):
    """Why `cfg` carries an effort `host` would drop or refuse, or None (#3571 review).

    The values are never echoed: an override may hold anything."""
    if not isinstance(cfg, dict):
        return None
    for key in sorted(set(_EFFORT_KEYS.values())):
        readers = sorted(name for name, read in _EFFORT_KEYS.items() if read == key)
        if key in cfg and host is not None and host not in readers:
            return ("carries %s, which only %s; %s would run at its default effort"
                    % (key, " and ".join(readers) + (" reads" if len(readers) == 1 else " read"),
                       host))
    if "effort" in cfg:
        # With no host named yet, the widest set: the host's own is checked at use.
        levels = _EFFORT_LEVELS.get(host, CLAUDE_EFFORTS)
        if cfg["effort"] not in levels:
            return "effort must be one of %s" % ", ".join(levels)
        if host in _EFFORT_NEEDS_NO_MODEL:
            # #3893: Claude Code takes an effort with no model beside it, and
            # `resolve_model` fills in the role's own model for the launch.
            return None
        if not cfg.get("model"):
            # With no host named yet this is not decided either, so a run gets the
            # same answer with `--host` and without: Claude accepts it, and agy
            # refuses it at use (`entry_policy`).
            return None if host is None else "effort is set with no model to apply it to"
        if names_effort(cfg.get("model")):
            return "effort is set beside a model ID that already names one"
    return None


def validate_env_overrides(host=None):
    """Check every live role before a driver run can probe or dispatch.

    `host` is the run's host when the driver knows it; the cross-host effort keys
    are refused then, and again at use by `entry_policy` for a resumed run."""
    # The fallback table is pinned to dispatch.ROLE_FILES by the resolver tests.
    # It also includes setup_scan, used by `driver loop --setup`.
    for role in _CLAUDE_FALLBACK:
        override = _env_override(role)
        if (isinstance(override, dict) and "model_reasoning_effort" in override
                and not is_effort_word(override["model_reasoning_effort"])):
            # Named, never echoed, like the malformed-object refusal above.
            raise ValueError("PANOPTICON_MODEL_%s: model_reasoning_effort must be a "
                             "lowercase word" % role.upper())
        problem = effort_key_problem(host, override)
        if problem:
            raise ValueError("PANOPTICON_MODEL_%s: %s" % (role.upper(), problem))
    # #3582 (#3627 review 2, 3): a bad strict value or an unhonourable ladder is
    # refused here, before any reset or paid dispatch, never at first use.
    strict_models()
    problems = profile_problems()
    if problems:
        raise ValueError("model fallbacks cannot be honoured: %s" % "; ".join(problems))


_KIMI_TIERS = ("primary", "secondary")
# Concrete Kimi aliases predate the primary/secondary contract and are still
# valid in an agent file's model_preference — just not as a dispatch value.
# Keep the previous generation here for explicit compatibility while the
# profile itself selects the current fixed IDs.
_KIMI_ALIAS_TIER = {
    "k3-256k": "primary",
    "kimi-for-coding": "primary",
    "k3.1-pro": "secondary",
    "k3": "secondary",
}


def registration_config(host, role):
    """Role -> deterministic config for PERSISTED registration files.

    Deliberately override-free: it consults reference/model-profiles.yml and
    the hardcoded fallback only, never PANOPTICON_MODEL_* or CLI overrides.
    Emission is deterministic policy — an ambient override must shape a single
    run's dispatch plan, never a file left on disk for every future run.
    """
    _require_registered_host(host)
    profiles = _profiles()
    cfg = ((profiles.get("hosts") or {}).get(host) or {}).get(role)
    if not isinstance(cfg, dict):
        cfg = _hardcoded_fallback(host, role)
    return dict(cfg)


def registration_model(host, role):
    """Role -> model identifier for persisted registration files."""
    return registration_config(host, role).get("model")


def _normalize_kimi_model(cfg, role):
    """Force a Kimi dispatch value into the primary/secondary contract.

    Kimi's Agent/AgentSwarm `model` parameter accepts only those two tiers, so
    an override naming a concrete alias (`k3.1-pro` for reviewer roles) would
    otherwise reach the manifest and fail at dispatch time.
    """
    model = cfg.get("model")
    if model in _KIMI_TIERS:
        return cfg
    if model is None:
        # #1737: None is not a wrong alias, it is the explicit "inherit the
        # session's model" policy (R-F4-2). The runner already reads it that
        # way -- `runners/kimi.py` binds `-m` only `if entry.get("model")` --
        # so coercing it to a tier here would be this module overruling a
        # decision the profile states, and the stderr warning would name a
        # drift that never happened.
        return cfg
    mapped = _KIMI_ALIAS_TIER.get(model)
    out = dict(cfg)
    if mapped:
        out["model"] = mapped
        out.setdefault("alias", model)
        return out
    fallback = _KIMI_FALLBACK.get(role, {}).get("model", "primary")
    print("model_resolver: %r is not a Kimi dispatch tier (primary|secondary); "
          "using %r for role %s" % (model, fallback, role), file=sys.stderr)
    out["model"] = fallback
    return out


def resolve_model(host, role, cli_overrides=None):
    """Resolve a host + role to a model config dict.

    Precedence (highest first):
    1. cli_overrides[role]
    2. PANOPTICON_MODEL_<ROLE> environment variable
    3. host default in reference/model-profiles.yml
    4. hardcoded fallback

    Returns dict with at least {"model": ...} and optional keys
    like "max_context_size", "max_output_size", "model_reasoning_effort" when configured.

    On Kimi the result is normalized to the primary/secondary dispatch
    contract, since every override path above can otherwise supply a value
    Kimi's Agent/AgentSwarm tool will reject.
    """
    cfg = _resolve_raw(host, role, cli_overrides)
    if host == "kimi":
        return _normalize_kimi_model(cfg, role)
    if host == "claude":
        return _with_the_roles_own(cfg, role)
    return cfg


def _with_the_roles_own(cfg, role):
    """#3893: what a Claude override leaves unnamed is the role's own, never the operator's.

    An override replaces the whole row. One that names only a model would launch with no
    effort, at the level the operator last saved; one that names only an effort would launch
    an unenforced reviewer with no model, on the operator's default. Each key the override
    does not carry is filled from the role's profile row. A key it carries stays as written,
    `"model": null` included: that is the stated "inherit the session's model".

    Here and not in `entry_policy`, so the model-binding probe, which compares this function's
    answer with the registered shell, sees the model the entry will carry.
    """
    own = registration_config("claude", role)
    filled = dict(cfg)
    for key in ("model", "effort"):
        if key not in filled and own.get(key) is not None:
            filled[key] = own[key]
    return filled


def entry_policy(host, role, strict=None):
    """#2879: the resolved fields a dispatch entry carries (phases/requests.bound_policy).

    The model on every host; on Codex the reasoning effort beside it, which
    codex_host binds at launch (M-7); on agy its `effort`, which the runner
    passes as `--effort` (#3564); and on Claude its `effort`, which the runner
    sets as CLAUDE_CODE_EFFORT_LEVEL (#3893). The host name is decided here, in
    the resolver that owns the per-host tables, never in a phase."""
    cfg = resolve_model(host, role)
    # #3571 review: refused at use too, for a resumed run that named no --host. #3897: on
    # EVERY host, and not only one that reads an effort key. A host that reads none
    # (gemini, kimi, generic) dropped an override's effort here in silence, and with an
    # effort alone it also lost the role's model, so the reviewer ran on the CLI's default.
    problem = effort_key_problem(host, cfg)
    if problem:
        raise ValueError("model policy for %s %s %s" % (host, role, problem))
    problem = fallbacks_problem(host, cfg)
    if problem:
        raise ValueError("model policy for %s %s %s" % (host, role, problem))
    extra = {"codex": ("model_reasoning_effort",), "agy": ("effort",),
             "claude": ("effort",)}.get(host, ())
    policy = {"model": cfg.get("model"), **{key: cfg[key] for key in extra if cfg.get(key)}}
    if host == "agy" and _env_override(role):
        # #3576: the agy runner never substitutes a model the operator named.
        policy["model_override"] = True
    ladders = cfg.get("fallbacks")
    strict = strict_models() if strict is None else bool(strict)
    if ladders and not policy.get("model_override") and not strict:
        # #3582: the ladder is bound with the model, at one moment; strict runs and
        # operator-named models carry none, so nothing downstream can fall back.
        policy["fallbacks"] = {route: list(ladders[route]) for route in sorted(ladders)}
    return policy


def unbound_entry_effort(host, role):
    """The effort for an entry that keeps its MODEL unbound, or None (#3893).

    `setup_scan` is the case: its entry says `model: None` whatever the policy resolves, so
    the session's model runs it. On a host whose CLI takes an effort alone, the entry still
    carries the role's effort, or the scan runs at the operator's saved level. On any other
    host an effort cannot be applied without the model it belongs to, so there is none.
    The override is checked as every entry's is (`entry_policy`).
    """
    if host not in _EFFORT_NEEDS_NO_MODEL:
        return None
    return entry_policy(host, role).get("effort")


def _as_model_dict(v):
    return v if isinstance(v, dict) else {"model": v}


def _resolve_raw(host, role, cli_overrides=None):
    """resolve_model's precedence chain, before host-specific normalization."""
    _require_registered_host(host)
    if cli_overrides and role in cli_overrides:
        return _as_model_dict(cli_overrides[role])

    env_override = _env_override(role)
    if env_override:
        return env_override

    profiles = _profiles()
    host_defaults = (profiles.get("hosts") or {}).get(host) or {}
    if role in host_defaults:
        return _as_model_dict(host_defaults[role])

    return _hardcoded_fallback(host, role)


def main(argv=None):
    """Print one resolution, or refuse bad input without a traceback."""
    argv = sys.argv[1:] if argv is None else argv
    if argv and argv[0] in ("-h", "--help"):
        print("usage: model_resolver.py [host] [role]")
        return 0
    host = argv[0] if argv else "kimi"
    role = argv[1] if len(argv) > 1 else "domain_panel"
    try:
        cfg = resolve_model(host, role)
    except ValueError as exc:
        print("model_resolver: %s" % exc, file=sys.stderr)
        return 2
    print(cfg)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

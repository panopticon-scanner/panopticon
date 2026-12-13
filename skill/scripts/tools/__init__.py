"""Pluggable static-analysis tool adapters for panopticon."""
import sys

from scripts import build_disclosure
from .base import ToolAdapter
from .pip_audit import PipAuditAdapter
from .npm_audit import NpmAuditAdapter
from .osv_scanner import OsvScannerAdapter
from .eslint_security import EslintSecurityAdapter
from .legacy_sarif import LegacySarifAdapter
from .brakeman import BrakemanAdapter
from .bundler_audit import BundlerAuditAdapter
from .spotbugs import SpotBugsAdapter
from .dependency_check import DependencyCheckAdapter
from .cargo_audit import CargoAuditAdapter
from .roslyn_secguard import RoslynSecGuardAdapter

ADAPTERS: dict[str, ToolAdapter] = {
    "pip-audit": PipAuditAdapter(),
    "npm-audit": NpmAuditAdapter(),
    "osv-scanner": OsvScannerAdapter(),
    "eslint-security": EslintSecurityAdapter(),
    "semgrep": LegacySarifAdapter("semgrep"),
    "bandit": LegacySarifAdapter("bandit"),
    "trivy": LegacySarifAdapter("trivy"),
    "gitleaks": LegacySarifAdapter("gitleaks"),
    "gosec": LegacySarifAdapter("gosec"),
    "brakeman": BrakemanAdapter(),
    "bundler-audit": BundlerAuditAdapter(),
    "spotbugs": SpotBugsAdapter(),
    "dependency-check": DependencyCheckAdapter(),
    "cargo-audit": CargoAuditAdapter(),
    "roslyn-secguard": RoslynSecGuardAdapter(),
}

# Adapters that execute target build logic (contained: no network, no
# secrets, read-only mounts). Recorded in report meta by synthesize.
#
# cargo-audit USED TO belong here too (#1742, SEC-E3A): it ran `cargo audit`
# with cwd=target, and `cargo` is a dispatcher that honours the target's own
# `.cargo/config.toml` [alias] table for the non-built-in `audit` subcommand
# -- a target could alias `audit` to `cargo run` and get its own crate
# (build.rs included) compiled and run inside the scanner. #1742 closed that
# by invoking the `cargo-audit` binary directly, bypassing cargo's
# alias/config resolution entirely, so cargo-audit is NOT in the frozenset
# below. This comment is what stays, recording the closed exposure, so the
# disclosure's scope stays documented rather than silently shrinking.
EXECUTES_TARGET_BUILD = frozenset({"roslyn-secguard"})

# #3265 (owner ruling 2026-10-23): opt-in, off by default. The ONE fixed line
# for a withheld adapter, owned by build_disclosure so the report says it too.
TARGET_BUILD_NOT_RUN = build_disclosure.NOT_RUN


def withhold_target_builds(chosen, allowed):
    """`(kept, withheld)`: `chosen` without the EXECUTES_TARGET_BUILD adapters
    unless the operator passed --allow-target-build (#3265). `withheld` is what
    the manifest records, so the skip is disclosed rather than silent; it is
    never `selected`, so an adapter that is off by default is never `missing`."""
    if allowed:
        return list(chosen), []
    withheld = sorted({t for t in chosen if t in EXECUTES_TARGET_BUILD})
    for name in withheld:
        print(TARGET_BUILD_NOT_RUN % name, file=sys.stderr)
    return [t for t in chosen if t not in EXECUTES_TARGET_BUILD], withheld

# Adapters with no offline mode (live advisory-API clients); dispatched only
# under run_tools --online. Offline substitute: osv-scanner's baked DBs.
ONLINE_ONLY = frozenset({"pip-audit", "npm-audit"})

# #3231: the adapters whose every finding is a DEPENDENCY ADVISORY -- a package
# and version matched against an advisory database. That match is a database
# fact rather than a pattern heuristic, so `synth/severity_cap` never caps an
# unverified one; a CRITICAL advisory capped to MEDIUM because no advisor read it
# would under-report. The mixed Trivy adapter is classed per finding instead:
# vulnerabilities by the kind ingest stamps on them (#3920; by their CVE before, so
# a GHSA id was capped), credentials by #3361's scanner-owned secret kind.
ADVISORY_ADAPTERS = frozenset({"pip-audit", "npm-audit", "osv-scanner", "bundler-audit",
                               "cargo-audit", "dependency-check"})

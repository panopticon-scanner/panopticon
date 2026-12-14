#!/usr/bin/env python3
"""Render a CodeReviewReport as a self-contained HTML document."""
from typing import Any
import base64
import hashlib
import html
import json
import re

import scripts.advisory_data as advisory_data
import scripts.config_schema as config_schema
import scripts.evidence as evidence
import scripts.evidence_sections as evidence_sections
import scripts.host_disclosure as host_disclosure
import scripts.hosts as hosts
import scripts.integrity_messages as integrity_messages
import scripts.model_disclosure as model_disclosure
import scripts.ocrdb as ocrdb
import scripts.synth.grading as grading
import scripts.synth.health_basis as health_basis
import scripts.synth.render as render_mod
import scripts.tools.base as tool_base
from scripts import build_disclosure, safe_write, tool_cleanup

_CSS = """
:root {
  --bg: #131418; --card: #1b1d22; --panel: #17181d; --chip: #23262d;
  --border: #262a32; --border2: #3a404b;
  --ink: #e9eaec; --ink2: #c6c9cf; --muted: #9aa1ac; --faint: #878f9c;
  --accent: #d3d7dd; --accent-border: #6e7683; --link: #9db1c4;
  /* severity text/tint colors (theme-dependent); tint = text at low alpha */
  --sev-critical: #e5786b; --sev-high: #e59a8c; --sev-medium: #e8c05a;
  --sev-low: #86b1e0; --sev-info: #a9bcc9;
  --sev-critical-tint: #e5786b22; --sev-high-tint: #e59a8c22; --sev-medium-tint: #e8c05a22;
  --sev-low-tint: #86b1e022; --sev-info-tint: #a9bcc922;
  /* gate reach: which severities --fail-on puts in play, and which failed it */
  --gate-in-play: #e5786b26; --gate-fails: #e5786b5e; --gate-edge: #e5786b;
  /* panel bar colors (theme-dependent) */
  --panel-code: #6892c4; --panel-test: #4aac7a; --panel-security: #e59a8c;
  --panel-architecture: #8da0af; --panel-database: #e8c05a; --panel-redteam: #e5786b;
  --panel-unknown: #8da0af;
  --ui: 'Space Grotesk', system-ui, -apple-system, 'Segoe UI', Roboto, sans-serif;
  --mono: 'Space Mono', ui-monospace, SFMono-Regular, Menlo, monospace;
}
[data-theme="light"] {
  --bg: #f7f7f5; --card: #fbfbf9; --panel: #f1f1ee; --chip: #eaeae6;
  --border: #e2e2dd; --border2: #c9c9c2;
  --ink: #1b1d22; --ink2: #33363c; --muted: #5c636d; --faint: #666d78;
  --accent: #3c4650; --accent-border: #9aa1ac; --link: #46617a;
  --sev-critical: #7d2f2a; --sev-high: #a04b42; --sev-medium: #7e5c18;
  --sev-low: #35619b; --sev-info: #4e6375;
  --sev-critical-tint: #7d2f2a1d; --sev-high-tint: #a04b421d; --sev-medium-tint: #7e5c181d;
  --sev-low-tint: #35619b1d; --sev-info-tint: #4e63751d;
  --gate-in-play: #a04b4224; --gate-fails: #a04b4257; --gate-edge: #a04b42;
  --panel-code: #265089; --panel-test: #1f6f48; --panel-security: #a04b42;
  --panel-architecture: #4e6375; --panel-database: #7e5c18; --panel-redteam: #7d2f2a;
  --panel-unknown: #4e6375;
}
* { box-sizing: border-box; }
body { font-family: var(--ui); background: var(--bg); color: var(--ink); margin: 0; padding: 0; line-height: 1.5; transition: background .25s; }
.container { max-width: 900px; margin: 0 auto; padding: 32px; position: relative; }
a { color: var(--link); }
h1 { font-size: 32px; font-weight: 600; letter-spacing: -.015em; margin: .2rem 0 .4rem; }
h2 { font-size: 18px; font-weight: 600; }
/* Solid severity badges are theme-independent (AA-audited). */
.badge { display: inline-block; padding: .2rem .5rem; border-radius: 3px; font-weight: 700; text-transform: uppercase; font-size: .68rem; letter-spacing: .07em; font-family: var(--mono); }
.sev-critical { background: #7d2f2a; color: #faf8f2; }
.sev-high { background: #a04b42; color: #faf8f2; }
.sev-medium { background: #b98d28; color: #131418; }
.sev-low { background: #3d6da8; color: #faf8f2; }
.sev-info { background: #4e6375; color: #faf8f2; }
.badge.health { background: transparent; color: var(--muted); border: 1px solid var(--border2); }
.health-basis { margin-top: .45rem; color: var(--muted); font-size: .78rem; }
/* Health explainer. CSS-only, and keyed on :focus-within as well as :hover so it
   is reachable by keyboard -- the badge is the one header field whose meaning is
   not self-evident (a bare ratio, and the good direction is not obvious). */
.health-help { position: relative; display: inline-block; }
.health-help > .health-q { display: inline-block; margin-left: .3rem; width: 1rem; height: 1rem;
  line-height: 1rem; text-align: center; border-radius: 50%; font-size: .62rem; font-weight: 700;
  color: var(--muted); border: 1px solid var(--border2); cursor: help; background: transparent;
  font-family: var(--mono); padding: 0; }
.health-help > .health-q:focus-visible { outline: 2px solid var(--accent-border); outline-offset: 1px; }
.health-pop { display: none; position: absolute; z-index: 20; top: calc(100% + .4rem); left: 0;
  width: min(30rem, 78vw); background: var(--card); color: var(--ink2);
  border: 1px solid var(--border2); border-radius: 4px; padding: .7rem .8rem;
  font-size: .74rem; line-height: 1.5; font-weight: 400; text-transform: none;
  letter-spacing: normal; font-family: inherit; box-shadow: 0 4px 16px rgba(0,0,0,.28); }
.health-help:hover > .health-pop, .health-help:focus-within > .health-pop { display: block; }
.health-pop .hp-better { color: var(--ink); font-weight: 700; }
.health-pop table { border-collapse: collapse; margin: .45rem 0 .1rem; font-family: var(--mono); font-size: .7rem; }
.health-pop td { padding: .05rem .55rem .05rem 0; color: var(--muted); }
.health-pop .hp-note { color: var(--faint); margin-top: .5rem; display: block; }
.badge.gate-pass { background: #1f6f48; color: #faf8f2; }
.badge.gate-fail { background: #7d2f2a; color: #faf8f2; }
.badge.gate-off { background: #4e6375; color: #faf8f2; }
.badge.gate-inconclusive { background: #8a6d1f; color: #faf8f2; }
.not-certified { margin: 8px 0; padding: 8px 12px; border-left: 4px solid #8a6d1f;
  background: #2e2814; color: #e8d9a0; font-weight: 600; }
/* #3673: the gate is off, or a request to turn it off was refused. A banner, above the badges. */
.gate-notice { margin: 8px 0; padding: 10px 14px; border: 2px solid #c0392b;
  background: #3a1512; color: #ffd9d2; font-weight: 700; letter-spacing: .02em; }
.integrity-detail { margin-top: .35rem; font-family: var(--mono); font-size: 11px; }
/* Spec 5.1 surface 3. Deliberately not styled as a warning: it renders on
   EVERY report, and the all-proven case is a statement, not an alarm. */
.host-caps { margin: 8px 0; padding: 8px 12px; border-left: 4px solid var(--accent-border);
  background: var(--panel); color: var(--ink2); font-size: 12px; }
.host-caps ul { margin: .45rem 0 0; padding-left: 1.1rem; }
.host-caps li { font-family: var(--mono); font-size: 11px; color: var(--muted);
  margin-top: .25rem; line-height: 1.5; }
.panel-code { background: var(--panel-code); }
.panel-test { background: var(--panel-test); }
.panel-security { background: var(--panel-security); }
.panel-architecture { background: var(--panel-architecture); }
.panel-database { background: var(--panel-database); }
.panel-redteam { background: var(--panel-redteam); }
.panel-unknown { background: var(--panel-unknown); }
.chart { background: var(--panel); border: 1px solid var(--border); border-radius: 4px; padding: 1rem; margin: 1rem 0; }
.chart h3 { margin-top: 0; margin-bottom: .75rem; font-size: 13px; color: var(--muted); text-transform: uppercase; letter-spacing: .06em; }
.chart-rows { display: flex; flex-direction: column; gap: .4rem; }
.chart-row { display: flex; align-items: center; gap: .5rem; }
.chart-label { min-width: 6.5rem; font-family: var(--mono); font-size: 10px; color: var(--faint); text-align: right; }
.chart-bar-wrap { flex: 1; background: var(--border); border-radius: 2px; height: 12px; overflow: hidden; }
.chart-bar { height: 100%; border-radius: 2px; transition: width .3s ease; min-width: 0; }
.chart-value { min-width: 2rem; text-align: right; font-family: var(--mono); font-weight: 700; font-size: 11px; }
.meta { color: var(--faint); font-family: var(--mono); font-size: 11px; margin-bottom: .5rem; }
.meta span { margin-right: 1rem; }
.badges { margin: 1rem 0; display: flex; gap: .4rem; flex-wrap: wrap; }
.coverage { color: var(--faint); font-family: var(--mono); font-size: 11px; margin: -.4rem 0 1.4rem; }
.dashboard { background: var(--panel); border: 1px solid var(--border); border-radius: 4px; padding: 1rem; margin: 1rem 0; }
.stats { display: flex; gap: 1px; margin-bottom: 1rem; background: var(--border); border: 1px solid var(--border); border-radius: 4px; overflow: hidden; }
.stat-card { flex: 1; padding: .6rem; text-align: center; background: var(--panel); position: relative; }
/* Gate reach. `in play` = at or above --fail-on but nothing confirmed there;
   `fails` = at or above it WITH confirmed findings, i.e. what the FAIL is made
   of. Colour is not the only channel -- each card also carries a text note --
   because a red wash alone is unreadable to a colourblind or printing reader. */
.stat-card.gate-in-play { background: var(--gate-in-play); box-shadow: inset 0 -3px 0 var(--gate-edge); }
.stat-card.gate-fails { background: var(--gate-fails); box-shadow: inset 0 -3px 0 var(--gate-edge); }
.stat-gate { font-family: var(--mono); font-size: 8px; font-weight: 700; letter-spacing: .08em; text-transform: uppercase; color: var(--ink2); margin-top: .15rem; }
.stat-gate-spacer { height: 0; }
.gate-legend { font-size: 11px; color: var(--muted); margin: -.6rem 0 1rem; }
.gate-legend b { color: var(--ink2); }
.stat-label { font-family: var(--mono); font-size: 9px; font-weight: 700; letter-spacing: .1em; text-transform: uppercase; color: var(--faint); }
.stat-value { font-family: var(--mono); font-size: 22px; font-weight: 700; }
.top-issues { margin: 0; padding-left: 1.25rem; color: var(--ink2); }
.findings { margin-top: 1.6rem; }
.findings-controls { margin-bottom: .5rem; display: flex; gap: .4rem; justify-content: flex-end; }
button, .tab { font-family: var(--ui); }
.findings-controls button, .tab { background: transparent; color: var(--muted); border: 1px solid var(--border2); border-radius: 4px; padding: .3rem .7rem; font-size: 12px; cursor: pointer; }
.findings-controls button:hover, .tab:hover, summary:hover { border-color: var(--accent-border); color: var(--accent); }
.tabs { display: flex; gap: .3rem; margin-bottom: .75rem; flex-wrap: wrap; }
.tab { font-family: var(--mono); font-size: 11px; }
.tab[aria-pressed="true"] { background: var(--ink); color: var(--bg); border-color: var(--ink); font-weight: 700; }
.fgroup { margin-bottom: .5rem; }
.fgroup > summary { font-family: var(--mono); font-size: 12px; font-weight: 700; color: var(--ink2); cursor: pointer; padding: .5rem 0 .35rem; list-style: none; display: flex; align-items: center; gap: .5rem; border-bottom: 1px solid var(--border); }
.fgroup > summary::-webkit-details-marker { display: none; }
.fgroup > summary::before { content: "\\25B8"; color: var(--faint); font-size: 10px; }
.fgroup[open] > summary::before { content: "\\25BE"; }
.fgroup > summary .count { color: var(--faint); font-weight: 400; }
.fgroup > details.finding-card:first-of-type { margin-top: .5rem; }
.finding-card { background: var(--card); border: 1px solid var(--border); border-radius: 4px; margin-bottom: .5rem; }
.finding-card summary { padding: 11px 16px; cursor: pointer; display: flex; align-items: baseline; gap: 12px; flex-wrap: wrap; }
.finding-card summary::-webkit-details-marker { display: none; }
.finding-card .title { flex: 1; font-weight: 600; font-size: 14px; color: var(--ink); }
.finding-card .where { color: var(--muted); font-family: var(--mono); font-size: 11px; }
.finding-card .meta { color: var(--faint); font-size: 11px; }
.finding-body { padding: 16px; border-top: 1px solid var(--border); }
.finding-body dl { margin: 0; max-width: 78ch; }
.finding-body dt { font-size: 10px; font-weight: 700; letter-spacing: .09em; text-transform: uppercase; color: var(--muted); margin-top: .9rem; }
.finding-body dd { margin-left: 0; color: var(--ink2); line-height: 1.6; }
.chip { display: inline-block; background: var(--chip); color: var(--ink2); border-radius: 3px; padding: .12rem .45rem; font-family: var(--mono); font-size: 11px; margin-right: .3rem; }
.prov-status, .prov-source, .prov-model, .cit-quality { display: inline-block; border-radius: 3px; padding: .12rem .45rem; font-family: var(--mono); font-size: 10px; margin-right: .3rem; font-weight: 700; text-transform: uppercase; }
.prov-status { background: #4e6375; color: #faf8f2; }
.prov-status.prov-confirmed { background: #1f6f48; color: #faf8f2; }
.prov-status.prov-needs-more-info { background: #b98d28; color: #131418; }
.prov-status.prov-unverified { background: #4e6375; color: #faf8f2; }
.prov-status.prov-rejected { background: #7d2f2a; color: #faf8f2; }
.prov-source, .prov-model { background: var(--chip); color: var(--ink2); }
.cit-quality { background: transparent; border: 1px solid var(--border2); color: var(--muted); }
.cit-full { background: #1f6f48; color: #faf8f2; border-color: transparent; }
.cit-partial { background: #b98d28; color: #131418; border-color: transparent; }
.cit-minimal { background: #3d6da8; color: #faf8f2; border-color: transparent; }
.cit-none { background: #4e6375; color: #faf8f2; border-color: transparent; }
.unverified-findings { margin-top: 1rem; }
.unverified-findings > details { background: var(--panel); border: 1px solid var(--border); border-radius: 4px; padding: 1rem; }
.unverified-findings summary { cursor: pointer; font-weight: 600; }
.heatmap { margin: 1.2rem 0; overflow-x: auto; }
.heatmap-table { width: 100%; min-width: max-content; border-collapse: separate; border-spacing: 2px; font-family: var(--mono); font-size: 11px; }
.heatmap-table caption { text-align: left; font-family: var(--ui); font-size: 13px; font-weight: 700; color: var(--muted); text-transform: uppercase; letter-spacing: .06em; margin-bottom: .75rem; }
.heat-head { color: var(--faint); font-size: 9px; font-weight: 700; letter-spacing: .06em; text-transform: uppercase; text-align: center; padding: 2px 4px; }
.heat-head.heat-label-head { text-align: left; }
.heat-label { color: var(--ink2); padding: 3px 6px; white-space: nowrap; text-align: left; font-weight: 400; min-width: 160px; }
.heat-cell { text-align: center; font-weight: 700; padding: 3px 0; border-radius: 2px; min-width: 64px; }
.heat-cell.empty { background: transparent; }
.heat-total { text-align: center; font-weight: 700; padding: 3px 0; border-radius: 2px; background: var(--chip); color: var(--ink); min-width: 56px; }
.compare-dashboard { display: flex; gap: .5rem; flex-wrap: wrap; }
.compare-panel { flex: 1; min-width: 250px; background: var(--card); border: 1px solid var(--border); border-radius: 4px; padding: 1rem; }
.stat-minis { margin-top: .5rem; }
.stat-mini { display: inline-block; padding: .12rem .45rem; border-radius: 3px; font-family: var(--mono); font-size: 10px; font-weight: 700; margin-right: .3rem; }
.delta-card { flex: 1; min-width: 120px; background: var(--card); border: 1px solid var(--border); border-radius: 4px; padding: .75rem; text-align: center; }
.delta-label { font-family: var(--mono); font-size: 10px; text-transform: uppercase; color: var(--faint); letter-spacing: .08em; }
.delta-value { font-family: var(--mono); font-size: 26px; font-weight: 700; }
.delta-new { border-top: 3px solid #a04b42; }
.delta-resolved { border-top: 3px solid #1f6f48; }
.delta-unchanged { border-top: 3px solid var(--border2); }
.delta-severity-changed { border-top: 3px solid #b98d28; }
.compare-columns { display: flex; gap: 1rem; }
.compare-col { flex: 1; min-width: 0; }
.delta-new-badge { background: #a04b42; color: #faf8f2; }
.delta-resolved-badge { background: #1f6f48; color: #faf8f2; }
.delta-unchanged-badge { background: transparent; color: var(--muted); border: 1px solid var(--border2); }
.delta-severity-changed-badge { background: #b98d28; color: #131418; }
.theme-toggle { position: absolute; top: 32px; right: 32px; font-family: var(--mono); font-size: 10px; text-transform: uppercase; letter-spacing: .08em; background: transparent; color: var(--muted); border: 1px solid var(--border2); border-radius: 4px; padding: .3rem .6rem; cursor: pointer; }
.theme-toggle:hover { border-color: var(--accent-border); color: var(--accent); }
button:focus-visible, summary:focus-visible, a:focus-visible { outline: 2px solid var(--accent-border); outline-offset: 2px; }
"""

_JS = """(function () {
  'use strict';
  var THEME_KEY = 'panopticon-theme';
  function applyTheme(t) {
    if (t === 'light') { document.documentElement.setAttribute('data-theme', 'light'); }
    else { document.documentElement.removeAttribute('data-theme'); }
  }
  try { applyTheme(localStorage.getItem(THEME_KEY)); } catch (e) {}
  window.addEventListener('DOMContentLoaded', function () {
    var themeToggle = document.querySelector('[data-theme-toggle]');
    if (themeToggle) {
      var syncLabel = function () {
        var light = document.documentElement.getAttribute('data-theme') === 'light';
        themeToggle.textContent = light ? 'Dark mode' : 'Light mode';
      };
      syncLabel();
      themeToggle.addEventListener('click', function () {
        var light = document.documentElement.getAttribute('data-theme') === 'light';
        var next = light ? 'dark' : 'light';
        applyTheme(next);
        try { localStorage.setItem(THEME_KEY, next); } catch (e) {}
        syncLabel();
      });
    }

    document.querySelectorAll('[data-severity-filter]').forEach(function (button) {
      button.addEventListener('click', function () {
        var group = button.closest('[data-severity-filter-group]');
        if (!group) return;
        var target = button.getAttribute('aria-controls');
        group.querySelectorAll('[data-severity-filter]').forEach(function (b) {
          b.setAttribute('aria-pressed', String(b === button));
        });
        group.querySelectorAll('[data-severity-results]').forEach(function (panel) {
          panel.hidden = panel.id !== target;
        });
      });
    });

    document.querySelectorAll('[data-expand-all]').forEach(function (btn) {
      var expanded = false;
      var section = btn.closest('.findings');
      btn.textContent = 'Expand all';
      btn.addEventListener('click', function () {
        expanded = !expanded;
        var details = section ? section.querySelectorAll('details.finding-card') : [];
        details.forEach(function (d) { d.open = expanded; });
        btn.textContent = expanded ? 'Collapse all' : 'Expand all';
      });
    });

    document.querySelectorAll('[data-compare-findings]').forEach(function (section) {
      var buttons = section.querySelectorAll('[data-compare-filter]');
      buttons.forEach(function (btn) {
        btn.addEventListener('click', function () {
          var mode = btn.getAttribute('data-compare-filter');
          buttons.forEach(function (b) { b.setAttribute('aria-pressed', 'false'); });
          btn.setAttribute('aria-pressed', 'true');
          section.querySelectorAll('details.finding-card').forEach(function (card) {
            var badge = card.querySelector('.delta-badge');
            var delta = badge ? badge.getAttribute('data-delta') : 'unchanged';
            var isDelta = delta !== 'unchanged';
            card.hidden = (mode === 'deltas' && !isDelta);
          });
        });
      });
    });
  });
})();"""

_JS_SHA256 = base64.b64encode(hashlib.sha256(_JS.encode("utf-8")).digest()).decode("ascii")


def _health_weights_table(health):
    """The severity weights THIS report was scored with (`health.weights`), as the popover's
    table: 875/175/35/7/0 since the #3839 refit, 125/25/5/1/0 before it."""
    weights = health.get("weights") if isinstance(health.get("weights"), dict) else {}
    cells = "".join("<td>%s</td><td>&times;%s</td>" % (
        severity, _escape(str(weights.get(severity.lower(), grading.HEALTH_WEIGHTS[severity]))))
        for severity in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"))
    return "<table><tr>%s</tr></table>" % cells


def _health_how(health):
    """The popover's sentence on what a finding weighs, as THIS report was scored, escaped:
    since #3839 its severity alone, with the healthy-code share beside it; before, its
    weight times the lines it spans (at most `span_cap`, #3230)."""
    if "healthy_code" in health:
        said = ("Each finding contributes its severity's weight, whatever it spans; an advisory "
                "counts once, plus 10% per extra location (at most +50%).")
        healthy = health.get("healthy_code")
        if isinstance(healthy, dict) and isinstance(healthy.get("share"), (int, float)):
            said += (" Healthy code: %s%% of nonblank lines are touched by no finding (%s; it "
                     "feeds neither the score nor the gate)."
                     % (healthy["share"], grading.HEALTHY_CODE_LABEL))
        return _escape(said)
    cap = health.get("span_cap")
    return _escape("Each finding contributes its weight multiplied by the lines it spans%s, so a "
                   "wide CRITICAL costs far more than a one-line LOW."
                   % (" (at most %s)" % cap if isinstance(cap, int) else ""))


def _health_badge(summary):
    """The health badge text (#3672: the headline, where the letter was): "63.2 / 100",
    or "n/a" when the report has no score, never the literal "None" (#490). A result held
    back (#1495: an incomplete panel, a non-default scan profile; #3667: undone verify
    work, named) or one whose coverage is not certified says PROVISIONAL beside the score,
    as the letter did."""
    held = render_mod.held_back(summary) or summary.get("coverage_certified") is False
    return "Health: " + render_mod.health_score_text(summary, held)


def _escape(value):
    """Escape a string for safe insertion into HTML."""
    return html.escape(str(value))


# #3677: how many unreviewed cells the header names, and how long one name may be. A group
# name is the target's own, out of its config.
CELLS_NAMED_MAX, CELL_NAME_MAX = 12, 60


def unreviewed_cells(meta):
    """The floor review cells that returned no answer: sorted, distinct (group, domain)
    pairs out of `meta.coverage.cells.missing_floor`. A report that states none, or states
    it in another shape, has none to name."""
    cells = meta.get("coverage") if isinstance(meta, dict) else None
    cells = cells.get("cells") if isinstance(cells, dict) else None
    pairs = cells.get("missing_floor") if isinstance(cells, dict) else None
    return sorted({(pair[0], pair[1]) for pair in (pairs if isinstance(pairs, list) else ())
                   if isinstance(pair, (list, tuple)) and len(pair) == 2
                   and all(isinstance(part, str) and part for part in pair)})


def unreviewed_cells_text(meta):
    """`review cells with no answer: 2 (app/COD, lib/ARC)`, or "" when there are none.
    The count first, so it can be read off without the names; each cell as `group/domain`,
    as the loop's own status line writes it; a long list is cut and says by how many."""
    cells = unreviewed_cells(meta)
    if not cells:
        return ""
    named = ["%s/%s" % tuple(tool_base.inert_text(part, limit=CELL_NAME_MAX) for part in cell)
             for cell in cells[:CELLS_NAMED_MAX]]
    more = len(cells) - len(named)
    return "review cell%s with no answer: %d (%s%s)" % (
        "" if len(cells) == 1 else "s", len(cells), ", ".join(named),
        ", and %d more" % more if more else "")


def _html_doc(title, body):
    """Wrap body content in a self-contained HTML document."""
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com data:; script-src 'sha256-{_JS_SHA256}'; img-src 'self' data:;">
<title>{_escape(title)}</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=Space+Grotesk:wght@400;500;600;700&family=Space+Mono:wght@400;700&display=swap" rel="stylesheet">
<style>{_CSS}</style>
</head>
<body>
<div class="container">
<button class="theme-toggle" type="button" data-theme-toggle>Light mode</button>
{body}
</div>
<script>{_JS}</script>
</body>
</html>"""


_SEV_ORDER = evidence.SEV_ORDER
_PANEL_ORDER = evidence.PANELS


def _severity_counts(findings):
    """Return finding counts keyed by severity in display order."""
    counts = {sev: 0 for sev in _SEV_ORDER}
    for f in findings:
        sev = f.get("severity", "INFO")
        if sev in counts:
            counts[sev] += 1
    return counts


def _panel_counts(findings):
    """Return finding counts keyed by panel in display order."""
    counts = {panel: 0 for panel in _PANEL_ORDER}
    for f in findings:
        panel = f.get("panel", "code")
        if panel in counts:
            counts[panel] += 1
        else:
            counts["code"] += 1
    return counts


def _top_category_counts(findings, limit=8):
    """Return the top `limit` categories by count, plus an 'Other' bucket."""
    counts: dict[str, int] = {}
    for f in findings:
        cat = f.get("category") or "unknown"
        counts[cat] = counts.get(cat, 0) + 1
    sorted_cats = sorted(counts.items(), key=lambda item: (-item[1], item[0]))
    top = sorted_cats[:limit]
    other_count = sum(c for _, c in sorted_cats[limit:])
    if other_count:
        top.append(("Other", other_count))
    return top


def _fingerprint(finding):
    """Stable fingerprint that ignores line numbers so moved issues match.

    NOTE: deliberately NOT evidence.finding_fingerprint. The compare view
    includes `description` so a finding whose text changed (edited but not
    fixed) surfaces as new+resolved rather than silently "unchanged" — see
    test_compare_scenario_matrix's changed_not_fixed scenario. The pipeline's
    cross-run identity (exported `fingerprint`) excludes prose by design;
    these are different questions, not a drifted copy."""
    loc = finding.get("location") or {}
    parts = [
        finding.get("panel", ""),
        finding.get("category", ""),
        # #run7 QAL-D1C: use the shared evidence.norm_path -- the old private
        # copy did str.replace(os.sep, "/"), a dead no-op on POSIX that left a
        # Windows-authored "a\b" path un-normalized and diverging from every
        # other pipeline key. norm_path folds backslashes and strips "./".
        evidence.norm_path(loc.get("file", "")),
        finding.get("title", ""),
        finding.get("description", ""),
    ]
    payload = "|".join(parts).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()[:16]


def _match_findings(a_findings, b_findings):
    """Return a list of match dicts with keys fingerprint, a, b, delta.

    Findings are grouped by fingerprint and paired greedily. Paired findings
    are marked 'unchanged' or 'severity changed'; unmatched head findings are
    'new'; unmatched base findings are 'resolved'."""
    a_by_fp: dict[str, list[dict[str, Any]]] = {}
    for f in a_findings:
        a_by_fp.setdefault(_fingerprint(f), []).append(f)
    b_by_fp: dict[str, list[dict[str, Any]]] = {}
    for f in b_findings:
        b_by_fp.setdefault(_fingerprint(f), []).append(f)

    all_fps = sorted(set(a_by_fp) | set(b_by_fp))
    matches: list[dict[str, Any]] = []
    for fp in all_fps:
        a_list = a_by_fp.get(fp, [])
        b_list = b_by_fp.get(fp, [])
        paired = list(zip(a_list, b_list))
        for af, bf in paired:
            delta = "unchanged"
            if af.get("severity") != bf.get("severity"):
                delta = "severity changed"
            matches.append({"fingerprint": fp, "a": af, "b": bf, "delta": delta})
        for af in a_list[len(paired):]:
            matches.append({"fingerprint": fp, "a": af, "b": None, "delta": "resolved"})
        for bf in b_list[len(paired):]:
            matches.append({"fingerprint": fp, "a": None, "b": bf, "delta": "new"})
    return matches


def _severity_class(severity):
    """Map a severity to a CSS class, stripping non-alphanumeric characters."""
    clean = "".join(c for c in str(severity) if c.isalnum()).lower()
    return f"sev-{clean}"


def _gate_class(gate):
    """Map a gate verdict to a CSS class using the severity palette."""
    return {"PASS": "gate-pass", "FAIL": "gate-fail",  # nosec B105
            "INCONCLUSIVE": "gate-inconclusive"}.get(str(gate).upper(), "gate-off")


def _panel_class(panel):
    """Map a panel name to a CSS class, stripping non-alphanumeric chars."""
    clean = "".join(c for c in str(panel) if c.isalnum()).lower()
    return f"panel-{clean}"


def _render_provenance(provenance):
    if not isinstance(provenance, dict):
        return ""
    status = str(provenance.get("confirmation_status", "UNVERIFIED"))
    # SEC-101: agent-authored value; restrict the class token to a safe
    # charset instead of interpolating it raw into the HTML attribute.
    status_class = re.sub(r"[^a-z0-9-]", "-", status.lower()) or "unknown"
    source = provenance.get("discovered_by", "unknown")
    model = provenance.get("model")
    parts = [f"<span class='prov-status prov-{status_class}'>{_escape(status)}</span>",
             f"<span class='prov-source'>{_escape(source)}</span>"]
    if model:
        parts.append(f"<span class='prov-model'>{_escape(model)}</span>")
    return " ".join(parts)


def _render_citation_quality(quality):
    quality = str(quality).lower() if quality else "none"
    quality_class = quality if quality in {"full", "partial", "minimal", "none"} else "unknown"
    return f"<span class='cit-quality cit-{quality_class}'>{_escape(quality)}</span>"


def _stat_value(stats, severity):
    """Render an untrusted summary statistic as escaped text."""
    return _escape(stats.get(severity.lower(), 0)) if isinstance(stats, dict) else "0"


def _render_host_capabilities(meta):
    """Spec 5.1 surface 3: the host posture, in the artifact a person opens.

    `render_summary`'s "**Host capabilities:**" line goes to the synthesize
    child's STDOUT, and `driver run` runs that child with
    `capture_output=True` and touches `proc.stdout` only on the report-absent
    error path -- so on the canonical driver path surface 3 existed solely in a
    captured-and-discarded pipe while report.json.html said nothing. 5.1's
    requirement is "a person reading the report must meet the limitation
    without opening JSON", and the HTML report is what a person opens.

    The WORDING is `host_disclosure`'s and never this module's. Four
    hand-written copies of 5.1's rule drift within a release and each surface's
    own test keeps passing while they do -- the exact failure 5.1 exists to
    prevent, reproduced inside the fix for it. This function chooses markup and
    escapes; it composes no sentence.

    Rendered on EVERY report, the all-proven one included: 5.1's inverse says
    the absence of a warning must mean "measured and proven", which only holds
    if the proven case is stated rather than left implicit.

    Fails closed exactly as render_summary does. `host_capabilities` may be
    absent, None, or a malformed non-dict -- a foreign report.json fed to
    `--compare`, a truncated artifact -- and `host_disclosure` then fails
    closed again on a non-str host / non-dict capabilities. Every interpolated
    value is escaped: `detail` quotes the REVIEWED tree's own paths and
    filenames, which a hostile target chooses."""
    hc = meta.get("host_capabilities")
    hc = hc if isinstance(hc, dict) else {}
    # D10 N3: carry `cli_flags` too -- see synth/render.py's note. Rebuilding
    # the envelope from two keys silently dropped the operational facts.
    envelope = {"host": hc.get("host"), "capabilities": hc.get("capabilities"),
                hosts.CLI_FLAGS: hc.get(hosts.CLI_FLAGS)}
    parts = ["<div class='host-caps'><b>Host capabilities:</b> %s"
             % _escape(host_disclosure.headline(envelope))]
    gaps = host_disclosure.lines(envelope) + host_disclosure.notes(envelope)
    if gaps:
        parts.append("<ul>%s</ul>"
                     % "".join("<li>%s</li>" % _escape(gap) for gap in gaps))
    parts.append("</div>")
    return "".join(parts)


def _gate_mode_label(meta):
    mode = meta.get("gate_security_mode") if isinstance(meta, dict) else None
    return " (%s)" % _escape(mode) if mode else ""


def _render_delta_review_note(report):
    """#3736: the one thing said of a report an earlier build made by a delta review.
    Fixed text (`render.DELTA_REVIEW_NOTE`); nothing from the report is drawn."""
    if not render_mod.was_delta_review(report):
        return ""
    return ("<div class='not-certified' role='note'>Delta review: %s</div>"
            % _escape(render_mod.DELTA_REVIEW_NOTE))


def _render_header(report):
    meta = report.get("meta", {})
    summary = report.get("summary", {})
    parts = [
        f"<h1>{_escape(meta.get('target', 'unknown'))}</h1>",
        "<div class='meta'>",
        f"<span>{_escape(meta.get('review_type', 'review'))}</span>",
        f"<span>{_escape(meta.get('timestamp', ''))}</span>",
        f"<span>{_escape(meta.get('security_mode', 'standard'))}</span>",
        "</div>",
        # #3673: the gate being off, or asked off and refused, comes before any badge.
        *("<div class='gate-notice' role='alert'>%s</div>" % _escape(notice)
          for notice in config_schema.gate_notices(summary, meta.get("config"))),
        "<div class='badges'>",
    ]
    # #3672: the health score leads; no letter. Health never affects the gate (#1057). Across
    # six calibration targets health ranged 35.68-70.45, too small a sample for
    # healthy/fair/poor bands, so the number and inputs show how much of the measured
    # codebase is clean without a qualitative label.
    health = summary.get("health")
    if not (isinstance(health, dict) and health.get("score") is not None):
        parts.append("<span class='badge health'>%s</span>" % _escape(_health_badge(summary)))
    else:
        parts.append(
            "<span class='health-help'>"
            "<span class='badge health'>%s</span>"
            "<button type='button' class='health-q' aria-label='What is the health score?'>?</button>"
            "<span class='health-pop' role='note'>"
            "<b>Health</b> is the share of the reviewed codebase not under "
            "weighted defect footprint, on a 0-100 scale. "
            "<span class='hp-better'>Higher is better; 100 means no "
            "gate-eligible weighted defect.</span> This run: "
            "%s clean LoC against %s weighted defect = <b>%s / 100</b>."
            "%s"
            "%s"
            "<span class='hp-note'>Counts gate-eligible findings only &mdash; "
            "rejected and unverified ones do not drag it down. It "
            "<b>never affects the gate</b>: the gate is the pass/fail signal and "
            "keys on the severity of confirmed findings, while "
            "health shows how localised the damage is. There are deliberately no "
            "healthy/fair/poor bands yet &mdash; too few measured codebases to "
            "draw thresholds honestly.</span>"
            "</span></span>" % (
                _escape(_health_badge(summary)),                    # badge
                _escape("{:,}".format(health.get("total_loc", 0))),
                _escape("{:,}".format(health.get("weighted_defect", 0))),
                _escape(str(health["score"])),                      # popover
                _health_weights_table(health),
                _health_how(health)))
    parts.extend([
        f"<span class='badge {_severity_class(summary.get('risk_level', 'INFO') or 'unknown')}'>Risk: {_escape(summary.get('risk_level', '-') or 'unknown')}</span>",
        f"<span class='badge {_gate_class(summary.get('gate', 'OFF'))}'>Gate: {_escape(summary.get('gate', 'OFF'))}{_gate_mode_label(meta)}</span>",
        "</div>"])
    # #3750: what the unconfirmed findings would do to the score, under the badges.
    unconfirmed = render_mod.unconfirmed_text(summary)
    if unconfirmed:
        parts.append("<div class='unconfirmed-note'>Unconfirmed: %s</div>" % _escape(unconfirmed))
    # #3528: this stays in the header, beside every displayed score.
    # Older report envelopes remain renderable and say why no basis exists.
    parts.append("<div class='health-basis'>%s</div>" % _escape(
        health_basis.rendered_note(health)))
    if summary.get("coverage_certified") is False:
        note = summary.get("coverage_note") or grading.GATE_GAP_NOTE
        # #3677: which review cells returned no answer, as the terminal's `panels COD 1/2`
        # and the JSON's `cells.missing_floor` say. The generic note alone named none.
        note = "; ".join(filter(None, [note, unreviewed_cells_text(meta)]))
        details = "".join(
            "<div class='integrity-detail'>%s</div>" % _escape(sentence)
            for sentence in integrity_messages.sinking_sentences(meta.get("integrity")))
        parts.append("<div class='not-certified'>NOT CERTIFIED &mdash; %s%s</div>"
                     % (_escape(note), details))
    elif render_mod.held_back(summary) and summary.get("coverage_note"):
        # #1495: certified coverage, result held back (a non-default scan profile).
        parts.append("<div class='provisional-health'>%s</div>"
                     % _escape(summary["coverage_note"]))
    elif render_mod.coverage_note_text(summary):
        # #3672 (from #3648): a certified run's note, which only the JSON showed.
        parts.append("<div class='coverage-note'>Coverage note: %s</div>"
                     % _escape(render_mod.coverage_note_text(summary)))
    # #3736: a report made by a delta review, before that was removed. Appended only
    # when there is one: an empty part is an empty line on every other page.
    if _render_delta_review_note(report):
        parts.append(_render_delta_review_note(report))
    # #3667: the JSON report beside this page was split; say where its findings sit.
    split = render_mod.parts_line(report)
    if split:
        parts.append("<div class='report-parts'>JSON report split: %s</div>" % _escape(split))
    # #2990 / #3245: a CRITICAL nobody wrote, and a code group no SEC cell read, are explained; neither sinks.
    for key in ("unknown_severity_findings", "sec_less_groups"):
        sentence = integrity_messages.note_sentence(meta.get("integrity"), key)
        if sentence:
            parts.append("<div class='integrity-note'>%s</div>" % _escape(sentence))
    parts.append(_render_host_capabilities(meta))
    ev = summary.get("evidence_stats") or {}
    verified = sum(int(ev.get(s, 0)) for s in evidence_sections.VERIFIED_STATUSES)
    unverified = sum(evidence_sections.is_unverified_finding(f)
                     for f in report.get("findings", []))
    tool_reported = int(ev.get("tool_reported", 0))
    cut = int(((meta.get("coverage") or {}).get("verdicts") or {}).get("cut", 0))
    policy = "unverified" if summary.get("gate_policy") == "include_unverified" else "strict"
    coverage_parts = ["%d verified" % verified, "%d unverified" % unverified,
                       "%d tool-reported" % tool_reported]
    # #1638 P16: gate-eligible, but not in `evidence_sections.VERIFIED_STATUSES`
    # (which says why), so it is disclosed in a segment of its own.
    scope_limited = int(ev.get(evidence.BACKUP_SCOPE_LIMITED, 0))
    if scope_limited:
        coverage_parts.append("%d backup-scope-limited" % scope_limited)
    if cut:
        coverage_parts.append("%d cut" % cut)
    parts.append(
        "<div class='coverage'>Coverage: %s &mdash; gate: %s</div>"
        % (" &middot; ".join(coverage_parts), policy)
    )
    cleanup = tool_cleanup.html_block(meta, _escape)
    parts.extend(([cleanup] if cleanup else []) + [_render_scanner_context(meta)])
    parts.append(_render_targeted_review(meta))
    parts.append(_render_test_inventory(meta))
    # #2013: what the TARGET's own git config would have run, and did not.
    parts.append(_render_suppressed_git_drivers(meta))
    # #3798: how old the scanners' advisory data was. Appended only when there is a
    # block, so every other page is unchanged.
    parts.extend(_render_advisory_data(meta))
    # #1701: the gated count first -- a suppression that moved this run's gate
    # outranks one that did not.
    parts.append(_render_suppressed_gated_tools(meta))
    parts.append(_render_suppressed_tools(meta))
    parts.append(_render_context_not_gated(meta))
    parts.append(_render_unpinned(meta))
    parts.append(_render_sec_carve_out(meta))   # #1757: ABOVE, as the md ranks it
    parts.append(_render_excluded_tools(meta))
    parts.append(_render_model_fallbacks(meta))   # #3582
    parts.append(_render_provider_aliases(meta))  # #3895
    return "\n".join(parts)


def _render_scanner_context(meta):
    """Scanner evidence and limitations measured for this run.
    Silent when no measured fact exists: older or foreign reports must not
    acquire a fabricated zero."""
    tools = meta.get("tools") or {}
    block = tools.get("panels_with_scanner_context")
    parts = []
    if isinstance(block, dict):
        try:
            with_ctx = int(block.get("with") or 0)
            without = int(block.get("without") or 0)
        except (TypeError, ValueError):
            with_ctx = without = 0
        if with_ctx + without:
            parts.append("%d of %d panels reviewed with tool findings on disk"
                         % (with_ctx, with_ctx + without))
    # F2: a mid-run downgrade is said out loud even on a run that dispatched no
    # panel at all -- it is a fact about what this run could still have found.
    if tools.get("disabled_mid_run") is True:
        parts.append("the tool scan was disabled mid-run with --no-tools")
    unplaceable = tools.get("unplaceable")
    if isinstance(unplaceable, dict):
        for name, count in sorted(unplaceable.items(), key=lambda item: str(item[0])):
            if (not isinstance(name, str) or not name or not isinstance(count, int)
                    or isinstance(count, bool) or count < 1):
                continue
            parts.append("%s: %d finding%s could not be placed under the target root"
                         % (_escape(name), count, "" if count == 1 else "s"))
    parts.extend(_partial_audit_notes(tools.get("sanitized")))
    parts.extend(_escape(line) for line in build_disclosure.not_run_lines(meta.get("coverage")) + build_disclosure.provenance_lines(meta))  # #3270
    parts.extend(_egress_notes(tools.get("network")))
    if not parts:
        return ""
    return ("<div class='coverage'>Scanner context: %s</div>"
            % " &mdash; ".join(parts))


def _render_targeted_review(meta):
    """Native parser-gap targets and the SEC cells that covered them (#3611)."""
    value = (meta.get("coverage") or {}).get("targeted_review")
    if not isinstance(value, dict) or not isinstance(value.get("files"), list):
        return ""
    rows = []
    for row in value["files"]:
        if not isinstance(row, dict) or not isinstance(row.get("file"), str):
            continue
        raw_cells = row.get("covered_by")
        cells: list = raw_cells if isinstance(raw_cells, list) else []
        covered = ", ".join("%s/%s" % (_escape(cell[0]), _escape(cell[1]))
                            for cell in cells if isinstance(cell, list) and len(cell) == 2)
        status = covered or ("not dispatched: over cap" if value.get("over_cap")
                             else "UNCOVERED")
        rows.append("<code>%s</code> (%s; %s)" % (
            _escape(row["file"]), _escape(row.get("language") or "unknown"), status))
    omitted = value.get("files_omitted")
    if type(omitted) is int and omitted > 0:
        rows.append("%d more omitted" % omitted)
    sections = (["Targeted manual security review: %s" % " &mdash; ".join(rows)]
                if rows else [])
    outside = value.get("out_of_scope")
    outside_rows = outside.get("files") if isinstance(outside, dict) else None
    warnings = []
    for row in outside_rows if isinstance(outside_rows, list) else ():
        if not isinstance(row, dict) or not isinstance(row.get("file"), str):
            continue
        warnings.append("<code>%s</code> (%s)" % (
            _escape(row["file"]), _escape(row.get("language") or "unknown")))
    outside_omitted = outside.get("files_omitted") if isinstance(outside, dict) else None
    if type(outside_omitted) is int and outside_omitted > 0:
        warnings.append("%d more omitted" % outside_omitted)
    if warnings:
        sections.append("Semgrep parser gaps outside this run's reviewed universe "
                        "(warning only): %s" % " &mdash; ".join(warnings))
    return (("<div class='coverage'>%s</div>" % " &mdash; ".join(sections))
            if sections else "")


def _partial_audit_notes(sanitized):
    """One line per adapter that audited less than the target declared (#1646).

    pip-audit is handed a GENERATED requirements list -- resolving an editable,
    local, VCS or URL requirement runs the reviewed repo's PEP 517 build
    backend -- so "pip-audit: produced" no longer means every declared
    dependency was checked. This is the sentence that says so, beside the
    coverage line where an operator meets the tool axis.

    Silent on a fully-audited run and on a report that never measured this: a
    pre-#1646 report, or one fed to --compare, did not, and "0 lines not
    audited" would state a measurement nobody made. The block is copied from a
    target-writable manifest, so every shape here is checked rather than
    trusted -- a malformed row renders no line, never a traceback mid-report."""
    if not isinstance(sanitized, dict):
        return []
    notes = []
    for name in sorted(sanitized):
        row = sanitized[name]
        dropped = row.get("dropped") if isinstance(row, dict) else None
        if isinstance(dropped, list) and dropped:
            notes.append(build_disclosure.partial_audit_line(_escape(name), len(dropped) + _more(row)))
    return notes


def _egress_notes(network):
    """One line per adapter that was given network egress, or refused it (#1645).

    Silent on `none`, which is every scanner but the two ONLINE_ONLY adapters
    and the ordinary case -- a line for it would bury the two that are not --
    and silent on a report that never measured this (pre-#1645, or one fed to
    --compare), where "reached only" would state a measurement nobody made.

    The block is copied from a target-writable manifest, so every shape is
    checked rather than trusted and every value is escaped: a malformed row
    renders no line, never a traceback and never markup, mid-report."""
    if not isinstance(network, dict):
        return []
    notes = []
    for name in sorted(network):
        value = network[name]
        if not isinstance(value, str) or ":" not in value:
            continue
        kind, _sep, detail = value.partition(":")
        if kind == "proxied" and detail:
            notes.append("%s reached only %s, through this run's egress proxy"
                         % (_escape(name), _escape(detail.replace(",", ", "))))
        elif kind == "excluded" and detail:
            notes.append("%s did not run: %s" % (_escape(name), _escape(detail)))
    return notes


def _more(row):
    """`dropped_truncated` as a count, 0 on anything that is not one.

    `dropped` is capped at 200 rows and the remainder counted, so the LISTED
    rows understate a large partial audit by exactly what the cap hid. The
    sentence states the true total; the list is the sample."""
    more = row.get("dropped_truncated")
    return more if isinstance(more, int) and not isinstance(more, bool) else 0


def _render_test_inventory(meta):
    """#1638 P13: the groups whose reviewers could not believe their own test
    inventory, next to the coverage line.

    A `TST` finding that says a module has no automated coverage reads the
    same whether the reviewer checked the tests or was handed an empty list --
    run-13 published the second kind. Naming the groups here puts the MATRIX
    defect in front of the operator before the finding it induced, so the two
    readings stop looking alike.

    Only `empty` and `split` are printed: `complete` is the ordinary case and
    listing it would bury the two that are not. Silent when the whole matrix
    is complete, and silent on a report that never measured this (pre-#1638,
    or a foreign report on the --compare path) -- "nobody looked" must not
    render as "every group is fine"."""
    inventory = (meta.get("coverage") or {}).get("test_inventory")
    if not isinstance(inventory, dict):
        return ""
    flagged = sorted((g, st) for g, st in inventory.items()
                     if st in ("empty", "split"))
    if not flagged:
        return ""
    return ("<div class='coverage'>Test inventory: %s &mdash; a TST "
            "no-coverage finding from %s may be a gap in the review matrix, "
            "not in the target</div>"
            % (" &middot; ".join("%s: %s" % (_escape(str(g)), _escape(str(st)))
                                 for g, st in flagged),
               "one of these groups" if len(flagged) > 1 else "this group"))


def _render_advisory_data(meta):
    """The advisory-data line, and the warning above it when a source is stale or of
    unknown age (#3798). Both are this module's fixed words around dates
    `advisory_data` rebuilt from the block; nothing of the block is copied. A warning,
    not a failure: it uses no failure styling and moves nothing."""
    block = (meta.get("coverage") or {}).get("advisory_data") if isinstance(meta, dict) else None
    dates = advisory_data.line(block)
    if not dates:
        return []
    stale = advisory_data.warning(block)
    found = ["<div class='coverage' role='note'>Advisory data warning: %s</div>" % _escape(stale)
             ] if stale else []
    return found + ["<div class='coverage'>Advisory data: %s</div>" % _escape(dates)]


def _render_suppressed_git_drivers(meta):
    """#2013: the TARGET's own Git driver commands this scan ran with emptied.

    #2006 refused such a target outright; #2013 scans it with each
    `filter.*.clean/.process/.smudge`, `diff.external` and
    `diff.*.command/.textconv` overridden to nothing, which is the only reason
    a git-lfs or git-crypt checkout produces a report at all.

    What that COSTS is the point of the line, and it is a measured fact about
    the COMPARISON, not about what any reviewer read (agents `Read` the
    worktree; the probe never checks anything out). A clean filter is what makes
    the index blob equal the worktree, so with it emptied git compares raw
    worktree bytes against a filtered index blob: paths under a suppressed
    driver compare as modified, and dirtiness for them is unknown.

    KEYS only, never values: a driver's value is a command line the target
    authored. The key carries a target-authored subsection, so it is escaped.
    Each row is labelled with its repository when that is not the review root
    (review M1): the count was rows and the names were deduped keys, so one key
    in the root and in a submodule rendered as a 2 a reader could not reconcile
    with the one name shown.

    Silent when nothing was suppressed. A report that never measured it
    (pre-#2013, or a foreign report on the --compare path) renders nothing for
    the same reason -- but note that `[]` and "not measured" both arrive here as
    `[]` (review M4), so this line says "no driver was emptied under this run's
    probe" and cannot distinguish a manifest that predates the field."""
    rows = (meta.get("coverage") or {}).get("git_drivers_suppressed")
    if not isinstance(rows, list) or not rows:
        return ""
    labels = sorted({
        "%s: %s" % (row["repo"], row["key"]) if row.get("repo") not in (".", None)
        else str(row["key"])
        for row in rows
        if isinstance(row, dict) and isinstance(row.get("key"), str) and row.get("key")})
    if not labels:
        return ""
    return ("<div class='coverage'>Target git drivers suppressed: %d (%s) "
            "&mdash; the reviewed tree configured these commands and this scan "
            "ran with them emptied: paths under a suppressed driver compare as "
            "modified, so dirtiness for them is unknown</div>"
            % (len(labels), ", ".join(_escape(label) for label in labels)))


# #1839: mirrored from `ingest_tools.MARKER_VENV_SEGMENT` / `MARKER_VENV_PREFIX` /
# `NAME_VENV_SEGMENT` (this module keeps its imports guarded so it can render standalone), and
# pinned to them by tests/test_ingest_tools.py. The clause exists because the sentence below is
# about findings dropped on a directory NAME, and these rows are not.
MARKER_VENV_SEGMENT = "virtualenv-by-marker"
MARKER_VENV_PREFIX = "pyvenv.cfg:"
NAME_VENV_SEGMENT = "virtualenv-by-name"
# Review round 1 I3: how many per-directory rows this block shows before it names
# the remainder. `synth/coverage_io.venv_tally` is the same cap for the markdown
# summary; this module renders standalone, so it carries its own.
_VENV_ROWS_SHOWN = 10
_VENV_TALLY_CLAUSE = (
    " Two keys here name a CLASS instead of a directory and count virtualenv "
    "DIRECTORIES the scan was told to skip rather than findings: <code>%s</code> "
    "(a <code>pyvenv.cfg</code> marker the target wrote) and <code>%s</code> (a "
    "<code>venv</code>/<code>.venv</code> name alone), skipped under "
    "<code>--security standard</code> for the #1638 walk saving, which produced "
    "no findings to count. Every other key counts findings, a "
    "<code>%s&lt;dir&gt;</code> row one virtualenv's worth at any depth"
    % (MARKER_VENV_SEGMENT, NAME_VENV_SEGMENT, MARKER_VENV_PREFIX))


def _is_venv_tally_row(segment: str) -> bool:
    """True for any key shape the clause above speaks for (#1839, round 1 I4)."""
    return (segment in (MARKER_VENV_SEGMENT, NAME_VENV_SEGMENT)
            or str(segment).startswith(MARKER_VENV_PREFIX))


def _venv_tally(rows) -> str:
    """The tally's rows for this block, with the key shape that embeds a
    TARGET-AUTHORED path escaped and capped (#1839, review round 1 I3).

    `html.escape` leaves control characters alone, so the `<dir>` half of a
    `pyvenv.cfg:<dir>` key is put through `ascii()` first -- the same idiom the
    policy globs beside it use -- and there is one such row per virtualenv, so a
    monorepo's dozens are capped with the remainder named. The class rows are
    never capped, and `meta.coverage.tools_suppressed` keeps every row."""
    out, seen, cut = [], 0, 0
    for segment, count in rows:
        if str(segment).startswith(MARKER_VENV_PREFIX):
            seen += 1
            if seen > _VENV_ROWS_SHOWN:
                cut += 1
                continue
            segment = MARKER_VENV_PREFIX + ascii(str(segment)[len(MARKER_VENV_PREFIX):])
        out.append("%s: %d" % (_escape(segment), count))
    if cut:
        out.append("and %d more (see meta.coverage.tools_suppressed)" % cut)
    return " &middot; ".join(out)


def _render_suppressed_tools(meta):
    """What controlled source-scope rules withheld from the report body.

    #3269 G4 adds run artifacts and generated bytecode to #1578/#1740/#1839's
    vendored, virtualenv and fixture rules, all disclosed on this one line.

    Beside the coverage line with the other "what this run did not see" facts.
    The exclusion earns its keep -- 592 of solidus's 623 eslint-security
    messages were bundled jQuery under `vendor/` -- but it matches a conventional
    NAME with no provenance behind it, so the only thing separating a real
    vendored library from a payload parked at `app/vendor/patched_auth.rb` is
    an operator who can see the drop happen. That is this line.

    Silent when nothing was dropped, and on a report that never measured it
    (pre-#1578, or a foreign report on the --compare path): "nobody counted"
    must not render as "nothing was dropped". Tolerant of a malformed block --
    the value is repaired at its boundary, and a renderer is not the place to
    discover that it was not."""
    coverage = meta.get("coverage") or {}
    rows = _suppressed_rows(coverage.get("tools_suppressed"))
    if not rows:
        return ""
    # The redteam partition that stayed disclosure-only: policy C declines
    # non-CRITICAL/non-secret rows, while #3269 G4 always declines run artifacts
    # and generated bytecode. Said here beside what stayed off the gate.
    withheld = sum(n for _seg, n in
                   _suppressed_rows(coverage.get("tools_suppressed_not_gated")))
    return ("<div class='coverage'>Tool findings suppressed: %s "
            "&mdash; withheld from the report body by controlled "
            "source-scope rules; "
            "<code>run-artifact</code> and <code>generated-bytecode</code> are "
            "disclosed in both modes and gated in neither; other CRITICAL and "
            "secret-class suppressions gate under <code>--security redteam</code>%s%s</div>"
            % (_venv_tally(rows),
               (" (%d withheld from this redteam run's gate)" % withheld)
               if withheld else "",
               _VENV_TALLY_CLAUSE if any(_is_venv_tally_row(seg)
                                         for seg, _n in rows) else ""))


def _suppressed_rows(value):
    """The `{segment: count}` rows worth rendering: named, countable, non-zero.

    Shared by both suppression blocks so they can never disagree about which
    rows exist. Tolerant of a malformed block -- the value is repaired at its
    boundary, and a renderer is not the place to discover that it was not."""
    if not isinstance(value, dict):
        return []
    return [(seg, n) for seg, n in sorted(value.items())
            if isinstance(seg, str) and isinstance(n, int)
            and not isinstance(n, bool) and n > 0]


_UNPINNED_BLOCK = ("<div class='coverage'>Unpinned requirements (<code>%s</code>): %s. These "
                   "are not findings: pin the requirement to have it audited</div>")


def _render_unpinned(meta):
    """#3749: the advisories a scanner matched against a version nobody has, per
    manifest. The sentences are `synth.render.unpinned_rows`', so the page and the
    terminal say the same thing; everything in them is escaped here."""
    rows = render_mod.unpinned_rows((meta.get("coverage") or {}).get("tools_unpinned"))
    return "".join(_UNPINNED_BLOCK % (html.escape(tool), html.escape(sentence))
                   for tool, sentence in rows)


def _render_context_not_gated(meta):
    """#3755: scanner findings that ARE in the table and that this run's gate did not
    count, because of where they are. The rule names are the controller's own two; the
    rows are read as tolerantly as the suppression blocks' are."""
    rows = _suppressed_rows((meta.get("coverage") or {}).get("tools_context_not_gated"))
    if not rows:
        return ""
    total = sum(n for _rule, n in rows)
    return ("<div class='coverage'>Not counted toward the gate: %d scanner finding%s in a "
            "test path or dev-only manifest %s reported and not counted toward the gate "
            "or health (%s). <code>--security redteam</code> counts those that are "
            "CRITICAL or secret-class</div>"
            % (total, "" if total == 1 else "s", "is" if total == 1 else "are",
               "; ".join("<code>%s</code>: %d" % (html.escape(rule), n) for rule, n in rows)))


def _render_suppressed_gated_tools(meta):
    """#1701: what was withheld from `findings[]` and set THIS RUN's gate anyway.

    Its own block, with its own wording, because it says the opposite of the one
    above: those findings were not lost from the gate, they were lost from the
    REPORT while still setting it. Without it a redteam FAIL renders as a gate
    verdict over an empty findings table with nothing anywhere to explain it
    (fix round 1, F2). Silent when nothing was gated -- every standard-mode run."""
    rows = _suppressed_rows((meta.get("coverage") or {}).get("tools_suppressed_gated"))
    if not rows:
        return ""
    return ("<div class='coverage'>Tool findings suppressed but GATED: %s "
            "&mdash; withheld from the report body by controlled source-scope "
            "rules, and counted toward <strong>this run's</strong> gate, "
            "risk level and health anyway "
            "(<code>--security redteam</code>, and CRITICAL or secret-class "
            "per #1578 policy C). A gate verdict here may rest on "
            "findings this report does not list</div>"
            % _venv_tally(rows))


def _render_sec_carve_out(meta):
    """#1757/#3338: code a target's `exclude_paths:` could not hide from SEC."""
    coverage = meta.get("coverage")
    carve = coverage.get("exclude_paths_sec_carve_out") if isinstance(coverage, dict) else None
    if not isinstance(carve, dict) or not isinstance(carve.get("count"), int) \
            or isinstance(carve["count"], bool) or carve["count"] < 0:
        return ""
    kept = [f for f in (carve.get("files") or []) if isinstance(f, str) and f]
    more = " &hellip; (+%d more)" % (len(kept) - 20) if len(kept) > 20 else ""
    return ("<div class='coverage'><code>exclude_paths:</code> %d file(s) kept "
            "for SEC review only: %s%s &mdash; a target's own exclusion cannot "
            "hide code-shaped files from SEC</div>"
            % (carve["count"], ", ".join("<code>%s</code>" % _escape(f)
                                         for f in kept[:20]) or "none", more))


def _render_provider_aliases(meta):
    """#3895: one line per dispatch sent under a model name its provider has retired,
    with the model the provider documents as answering it. Nothing when there is none."""
    aliases = meta.get("provider_aliases")
    aliases = [a for a in aliases if isinstance(a, dict)] if isinstance(aliases, list) else []
    if not aliases:
        return ""
    lines = ["<div class='coverage'>Retired model names: %d dispatch(es) were sent under a "
             "retired name</div>" % len(aliases)]
    for alias in aliases:
        lines.append("<div class='coverage'>%s: sent as <code>%s</code>; the provider documents "
                     "that <code>%s</code> answers this name since %s (%s)</div>"
                     % tuple(_escape(alias.get(k)) for k in
                             ("entry", "bound", "answered_by", "since", "source")))
    return "\n".join(lines)


def _render_model_fallbacks(meta):
    """#3582: never silent -- the run's strict state and one line per dispatch that ran
    on a fallback rung, as the markdown summary says it. Shown when there is a
    substitution, or on an agy run (the only host with a ladder) that recorded its
    strict state; a claude/codex/kimi run, where no ladder can exist, shows nothing."""
    subs = meta.get("model_substitutions")
    subs = [s for s in subs if isinstance(s, dict)] if isinstance(subs, list) else []
    strict = meta.get("model_strict")
    caps = meta.get("host_capabilities")
    host = caps.get("host") if isinstance(caps, dict) else None
    if not subs and not (host == "agy" and isinstance(strict, bool)):
        return ""
    state = ("off (strict run)" if strict is True else "on" if strict is False
             else "state not recorded")
    head = ("<div class='coverage'>Model fallbacks: %s &mdash; %d dispatch(es) ran on a "
            "fallback, not the requested model</div>" % (state, len(subs)))
    lines = [head]
    for sub in subs:
        lines.append("<div class='coverage'>%s: requested <code>%s</code> &rarr; ran "
                     "<code>%s</code> (%s, rung %s)</div>"
                     % tuple(_escape(sub.get(k)) for k in
                             ("entry", "requested", "bound", "reason", "rung")))
    return "\n".join(lines)


def _render_excluded_tools(meta):
    """Show the measured policy count and globs beside tool suppression."""
    coverage = meta.get("coverage")
    value = coverage.get("tools_excluded") if isinstance(coverage, dict) else None
    if not isinstance(value, dict):
        return ""
    count, globs = value.get("count"), value.get("globs")
    if (not isinstance(count, int) or isinstance(count, bool) or count < 0
            or not isinstance(globs, list)
            or any(not isinstance(glob, str) or not glob for glob in globs)):
        return ""
    policy = (" &middot; ".join("<code>%s</code>" % _escape(
        json.dumps(glob, ensure_ascii=False)) for glob in globs)
        if globs else "none")
    return ("<div class='coverage'>Tool findings excluded by policy: %d "
            "&mdash; globs: %s</div>" % (count, policy))


def _render_compare_summary(label, report):
    """One panel of the --compare view, including THIS report's host posture.

    `render()` branches away from `_render_header` entirely on the compare
    path, so surface 3's block reaches this view only if rendered here. Two
    compared runs can hold different postures -- which is the cross-run diff
    spec 5.1 says `meta.host_capabilities` exists to enable ("so a consumer can
    diff posture across runs without re-deriving it"). A compare view showing
    one posture, or none, would answer the question it exists to raise.

    Each panel takes its OWN report's meta. `--compare` is also the documented
    route by which a FOREIGN report.json reaches this renderer, so the envelope
    here is less trustworthy than the main path's, not more -- everything goes
    through the same escaping and the same fail-closed handling."""
    summary = report.get("summary", {})
    stats = summary.get("stats", {})
    stat_cards = " ".join(
        f"<span class='stat-mini {_severity_class(sev)}'>{sev} {_stat_value(stats, sev)}</span>"
        for sev in _SEV_ORDER
    )
    meta = report.get("meta") if isinstance(report.get("meta"), dict) else {}
    host_caps, excluded_tools = _render_host_capabilities(meta), _render_excluded_tools(meta)
    carve_out = (tool_cleanup.html_block(meta, _escape) + _render_targeted_review(meta)
                 + _render_sec_carve_out(meta))
    # #3736: on its own line when there is one, and no line at all when there is not.
    delta_note = _render_delta_review_note(report)
    delta_note = "\n" + delta_note if delta_note else ""
    return f"""
<div class="compare-panel">
<h3>{_escape(label)}</h3>
{"".join("<div class='gate-notice' role='alert'>%s</div>" % _escape(notice)
         for notice in config_schema.gate_notices(summary, meta.get("config")))}
<div class="badges">
<span class="badge health">{_escape(_health_badge(summary))}</span>
<span class="badge {_severity_class(summary.get('risk_level', 'INFO') or 'unknown')}">Risk: {_escape(summary.get('risk_level', '-') or 'unknown')}</span>
<span class="badge {_gate_class(summary.get('gate', 'OFF'))}">Gate: {_escape(summary.get('gate', 'OFF'))}{_gate_mode_label(meta)}</span>
</div>
<div class="health-basis">{_escape(health_basis.rendered_note(summary.get('health')))}</div>{delta_note}
<div class="stat-minis">{stat_cards}</div>
{_render_compare_counts_note(summary)}
{host_caps}
{carve_out}
{excluded_tools}
</div>
"""


def _render_compare_models(base, head):
    """#3626: the compare view says when Base and Head did not run the same models --
    a differing strict state or any fallback, per entry, requested and bound apart.
    Disclosure only; a report from before #3582 reads as not recorded."""
    metas = [r.get("meta") if isinstance(r.get("meta"), dict) else {} for r in (base, head)]
    models = model_disclosure.compare_models(metas)
    labels = ("Base", "Head")
    if not models["disclose"]:
        return ""
    banner = ("<div class='coverage'>Models differ or fell back: %s</div>" % " &middot; ".join(
        "%s %s" % (label, _escape(model_disclosure.strict_word(s)))
        for label, s in zip(labels, models["strict"])))
    lines = [banner]
    for label, value in zip(labels, models["unreadable"]):
        if value:
            lines.append("<div class='coverage'>%s: %s</div>"
                         % (label, _escape(model_disclosure.unreadable_word(value))))
    for label, aliases in zip(labels, models["aliases"]):
        for alias in aliases:                                   # #3895
            lines.append("<div class='coverage'>%s: %s</div>"
                         % (label, _escape(model_disclosure.alias_word(alias))))
    for row in models["entries"]:
        shared = row["requested"]
        runs = " &middot; ".join("%s %s" % (label, _escape(model_disclosure.ran_word(
            r, with_requested=not shared, with_route=row["routes_differ"],
            with_role=not row["role"])))
            for label, r in zip(labels, row["runs"]))
        lines.append("<div class='coverage'>%s%s: %s%s%s</div>"
                     % (_escape(row["entry"]),
                        " (%s)" % _escape(row["role"]) if row["role"] else "",
                        "requested <code>%s</code> &mdash; " % _escape(shared) if shared else "",
                        runs, "" if row["same"] else " &mdash; differs"))
    return "<div class='compare-models'>%s</div>\n" % "\n".join(lines)


def _render_compare_dashboard(matches):
    counts = {"new": 0, "resolved": 0, "unchanged": 0, "severity changed": 0}
    for m in matches:
        counts[m["delta"]] = counts.get(m["delta"], 0) + 1
    delta_cards = " ".join(
        f"<div class='delta-card delta-{k.replace(' ', '-')}'><div class='delta-label'>{_escape(k)}</div><div class='delta-value'>{v}</div></div>"
        for k, v in counts.items()
    )
    return f"""
<section class="dashboard compare-dashboard">
<h2>Compare</h2>
{delta_cards}
</section>
"""


def _render_compare_findings(matches):
    left = []
    right = []
    for m in matches:
        if m["a"]:
            left.append(_render_card(m["a"], delta=m["delta"]))
        if m["b"]:
            right.append(_render_card(m["b"], delta=m["delta"]))
    return f"""
<section class="findings compare-findings" data-compare-findings>
<h2>Findings</h2>
<div class="findings-controls">
<button type="button" class="toggle-all" data-expand-all>Expand all</button>
<button type="button" data-compare-filter="all" aria-pressed="true">Show all</button>
<button type="button" data-compare-filter="deltas" aria-pressed="false">Only deltas</button>
</div>
<div class="compare-columns">
<div class="compare-col"><h3>Base</h3>{''.join(left)}</div>
<div class="compare-col"><h3>Head</h3>{''.join(right)}</div>
</div>
</section>
"""


def _render_bar_chart(rows, color_class_fn, title, held=None):
    """Render a horizontal bar chart from (label, count) rows.

    `held` (#3840 r2) is the report's rows per label, for a chart whose counts are
    not rows: a label whose count differs from its rows shows both, `0 (2 rows)`.

    Bar width is the category's share of the total (0-100%), not max-normalized,
    so a bar's length reads as an absolute percentage of all findings rather than
    relative to the largest category. The exact share is on the row's tooltip."""
    row_html = []
    held = held or {}
    if rows:
        total = sum(count for _, count in rows) or 1
        for label, count in rows:
            pct = (count / total) * 100
            row_html.append(
                f"<div class='chart-row' title='{pct:.1f}% of {total}'>"
                f"<span class='chart-label'>{_escape(label)}</span>"
                f"<div class='chart-bar-wrap'>"
                f"<div class='chart-bar {color_class_fn(label)}' style='width: {pct:.1f}%'></div>"
                f"</div>"
                f"<span class='chart-value'>{count}{_rows_beside(count, held.get(label))}</span>"
                f"</div>"
            )
    return f"""
<section class="chart">
<h3>{_escape(title)}</h3>
<div class="chart-rows">{''.join(row_html)}</div>
</section>
"""


def _render_gate_legend(roles):
    """Name the threshold under the cards. Without it a reader sees red and has
    to go hunting for which --fail-on produced it; with no --fail-on the cards
    carry no marks and the legend is omitted rather than saying "none"."""
    fail_on = (roles or {}).get("fail_on")
    if not fail_on:
        return ""
    return ("<div class='gate-legend'>Shaded levels are at or above "
            f"<b>--fail-on {_escape(fail_on)}</b>; the darker ones carry "
            "confirmed findings and are what the gate verdict is made of.</div>")


def _render_severity_floor(report):
    """#3885: what `--severity` left out, under the cards beside the `--fail-on` legend,
    which is where this page says what the run ran under. `render.severity_floor_note`
    is the one sentence, the terminal summary's too. Nothing with no floor, or when it
    left nothing out."""
    note = render_mod.severity_floor_note(report)
    if not note:
        return ""
    return "<div class='gate-legend'>Severity floor: %s.</div>" % _escape(note)


def _advisory_counts(summary):
    """`summary.counts.advisories` (#3748), or None for a report written before it,
    whose `stats` counts rows."""
    counts = summary.get("counts") if isinstance(summary, dict) else None
    block = counts.get("advisories") if isinstance(counts, dict) else None
    return block if isinstance(block, dict) else None


def _render_compare_counts_note(summary):
    """Under one compare panel's severity counts, what they count (#3840 review). A
    report from before #3748 counts rows and one from after counts an advisory once,
    so the same findings read lower in the newer panel with nothing to say why."""
    block = _advisory_counts(summary)
    if block is None:
        counts = summary.get("counts") if isinstance(summary, dict) else None
        if isinstance(counts, dict) and "advisories" in counts:
            return ""          # a block that is not an object says nothing either way
        return ("<div class='gate-legend'>These counts are rows: this report was written "
                "before an advisory was counted once (#3748).</div>")
    counted, rows = block.get("counted"), block.get("rows")
    if isinstance(counted, int) and isinstance(rows, int) and rows > counted:
        return ("<div class='gate-legend'>%s advisory(ies) are reported in %s rows; each is "
                "counted once, at its highest severity.</div>" % (_escape(counted), _escape(rows)))
    return ""


def _render_advisory_note(findings, summary):
    """#3748: under the cards, what they counted once: each advisory reported in more
    than one of the report's rows, with its rows. Empty when every finding was counted
    by itself."""
    counts = (summary.get("counts") or {}).get("advisories") if isinstance(summary, dict) else None
    counts = counts if isinstance(counts, dict) else {}
    rows: dict[str, list[dict]] = {}
    for finding in findings if isinstance(findings, list) else []:
        label = finding.get("advisory") if isinstance(finding, dict) else None
        if isinstance(label, str) and label:
            rows.setdefault(label, []).append(finding)
    shared = sorted(
        ((min((_SEV_ORDER.index(str(m.get("severity"))) if str(m.get("severity")) in _SEV_ORDER
               else len(_SEV_ORDER)) for m in members), label, members)
         for label, members in rows.items() if len(members) > 1),
        key=lambda row: row[:2])
    parts = []
    if shared:
        items = "".join(
            "<li><code>%s</code> %s, %d rows: %s</li>" % (
                _escape(label),
                _escape(_SEV_ORDER[place] if place < len(_SEV_ORDER) else "unknown"),
                len(members), ", ".join(_escape(m.get("id")) for m in members))
            for place, label, members in shared)
        parts.append(
            "<div class='gate-legend'>%s advisory(ies) are reported in %s rows; each is "
            "counted once above, at its highest severity.<ul>%s</ul></div>" % (
                _escape(counts.get("counted", 0)), _escape(counts.get("rows", 0)), items))
    alone = [(name, counts.get(key)) for key, name in (
        ("over_bound_records", "in a set over the 32-id bound"),
        ("counted_records", "naming more than 32 ids"),
        ("masked_records", "masked by redaction")) if counts.get(key)]
    if alone:
        parts.append("<div class='gate-legend'>Scanner records counted by themselves: %s.</div>"
                     % ", ".join("%s %s" % (_escape(count), _escape(name))
                                 for name, count in alone))
    return "\n".join(parts)


def _gate_card_class(sev, roles):
    """The gate-reach class for one severity card, or "" when --fail-on leaves
    this level out of play entirely."""
    if sev in set(roles.get("contributing") or []):
        return " gate-fails"
    if sev in set(roles.get("in_play") or []):
        return " gate-in-play"
    return ""


def _gate_card_mark(sev, roles, count):
    """The text half of the gate mark. `count` is the level's active ROWS. Colour alone would not survive a
    colourblind reader or a black-and-white print, and this is the field that
    says whether a build breaks.

    Named "mark" rather than "note": CodeQL's clear-text-storage query classifies
    sensitive data by identifier name, and `note` matches its private-data family
    (notes/memo/diary), so the literal string "fails gate" flowed into write_html
    as a high-severity leak. The rename is the fix -- a suppression comment would
    silence the query on this sink for every future flow through it too."""
    if sev in set(roles.get("contributing") or []):
        return "fails gate"
    if sev in set(roles.get("in_play") or []):
        return "in play, none found" if not count else "in play, none confirmed"
    return ""


def _rows_text(rows):
    return "%d row%s" % (rows, "" if rows == 1 else "s")


def _rows_beside(count, rows):
    """` (2 rows)` beside a count that is not its level's rows, else nothing."""
    return " (%s)" % _rows_text(rows) if isinstance(rows, int) and rows != count else ""


def _render_dashboard(report):
    summary = report.get("summary", {})
    stats = summary.get("stats", {})
    roles = summary.get("gate_severities") or {}
    cards = []
    findings = report.get("findings", [])
    # #3840 review: whether a level holds anything is read off its ROWS. `stats`
    # counts an advisory once (#3748), so a level can count 0 and hold rows.
    held = {sev: 0 for sev in _SEV_ORDER}
    for finding in findings if isinstance(findings, list) else []:
        if isinstance(finding, dict) and finding.get("severity") in held:
            held[finding["severity"]] += 1
    for sev in _SEV_ORDER:
        count = int(stats.get(sev.lower(), 0)) if isinstance(stats, dict) else 0
        mark = _gate_card_mark(sev, roles, held[sev])
        if held[sev] != count:
            mark = "%s; %s" % (_rows_text(held[sev]), mark) if mark else _rows_text(held[sev])
        mark_html = (f"<div class='stat-gate'>{_escape(mark)}</div>" if mark
                     else "<div class='stat-gate stat-gate-spacer'></div>")
        cards.append(
            f"<div class='stat-card {_severity_class(sev)}{_gate_card_class(sev, roles)}'>"
            f"<div class='stat-label'>{sev}</div>"
            f"<div class='stat-value'>{_stat_value(stats, sev)}</div>"
            f"{mark_html}</div>")
    stat_cards = "\n".join(cards)

    top = summary.get("top_issues", [])[:3]
    top_list = "\n".join(f"<li>{_escape(t)}</li>" for t in top) or "<li>None</li>"

    severity_rows = [(sev, int(stats.get(sev.lower(), 0))) for sev in _SEV_ORDER]
    panel_rows = list(_panel_counts(findings).items())
    category_rows = _top_category_counts(findings)

    charts = "\n".join([
        _render_bar_chart(severity_rows, _severity_class, "Findings by severity", held),
        _render_bar_chart(panel_rows, _panel_class, "Findings by panel"),
        _render_bar_chart(category_rows, lambda _: "sev-info", "Top finding categories"),
    ])

    return f"""
<section class="dashboard">
<h2>Dashboard</h2>
<div class="stats">{stat_cards}</div>
{_render_gate_legend(roles)}
{_render_severity_floor(report)}
{_render_advisory_note(findings, summary)}
{charts}
{_render_heatmap(report)}
<h3>Top issues</h3>
<ul class="top-issues">{top_list}</ul>
</section>
"""


def _severity_notes(finding):
    """#3754: what the page says beside a finding's severity -- lowered to its code's
    domain ceiling, rated above its reviewer's domain range, or assessed by the
    advisor (recorded, not applied). Each is a `<dt>/<dd>` pair, escaped."""
    out = []
    ceiling = finding.get("severity_ceiling")
    if isinstance(ceiling, dict):
        out.append("<dt>Severity</dt><dd>%s rated %s, above the %s ceiling of %s for its "
                   "code's domain; held to %s</dd>" % tuple(_escape(str(x)) for x in (
                       "Reviewer", ceiling.get("from"), ceiling.get("domain"),
                       ceiling.get("ceiling"), ceiling.get("ceiling"))))
    outside = finding.get("severity_outside_range")
    if isinstance(outside, dict):
        out.append("<dt>Severity</dt><dd>Rated above the %s range (its ceiling is %s); no "
                   "catalog code, so left as rated</dd>" % (
                       _escape(str(outside.get("domain"))), _escape(str(outside.get("ceiling")))))
    assessed = finding.get("severity_assessed")
    if isinstance(assessed, dict):
        out.append("<dt>Advisor's severity</dt><dd>%s: %s (recorded, not applied)</dd>" % (
            _escape(str(assessed.get("severity"))), _escape(str(assessed.get("reason")))))
    return out


def _render_card(finding, delta=None):
    loc = finding.get("location") or {}
    where = f"{_escape(loc.get('file', '?'))}:{_escape(loc.get('line_start', '?'))}"
    sev = finding.get("severity", "INFO")
    panel = finding.get("panel", "code")
    category = finding.get("category", "general")
    confidence = finding.get("confidence", "NOTE")
    provenance_html = _render_provenance(finding.get("provenance"))
    finding_evidence = evidence_sections.finding_evidence(finding)
    quality_html = _render_citation_quality(finding_evidence.get("citation_quality"))
    delta_badge = ""
    if delta:
        delta_badge = (
            f"<span class='badge delta-badge delta-{_escape(delta.replace(' ', '-'))}-badge' "
            f"data-delta='{_escape(delta)}'>{_escape(delta)}</span>"
        )

    details = []
    for label, key in [("Description", "description"), ("Impact", "impact"), ("Remediation", "remediation")]:
        value = finding.get(key)
        if value:
            details.append(f"<dt>{label}</dt><dd>{_escape(value)}</dd>")
    details.extend(_severity_notes(finding))

    # #1638 P16: when the adversarial backup could not reach the files it needed, say so
    # in the artifact a person opens -- else a CONFIRMED finding's second opinion is
    # silently missing. The paths are advisor-supplied (already redacted upstream by
    # render.redact_report_secrets) and escaped here like every other agent string.
    missing = [m for m in (finding_evidence.get("missing_evidence") or [])
               if isinstance(m, str) and m]
    if missing:
        details.append("<dt>%s could not see</dt><dd>%s</dd>" % (   # #3231: a tool advisor, too
            "Backup" if finding_evidence.get("status") == "backup_scope_limited" else "Advisor",
            _escape(", ".join(missing))))

    refs = finding.get("references") or []
    if refs:
        links = "\n".join(
            f"<li><a href='{_escape(r)}' rel='noreferrer noopener'>{_escape(r)}</a></li>" if str(r).lower().startswith(("http://", "https://")) else f"<li>{_escape(r)}</li>"
            for r in refs
        )
        details.append(f"<dt>References</dt><dd><ul>{links}</ul></dd>")

    cvss = finding.get("cvss")
    if isinstance(cvss, dict):
        details.append(f"<dt>CVSS</dt><dd>{_escape(cvss.get('score', ''))} {_escape(cvss.get('vector', ''))}</dd>")
    if finding.get("exploit_scenario"):
        details.append(f"<dt>Exploit scenario</dt><dd>{_escape(finding['exploit_scenario'])}</dd>")

    citations = finding.get("citations") or {}
    chips = []
    for cwe in citations.get("cwe") or []:
        cid = cwe.get("id") if isinstance(cwe, dict) else cwe
        chips.append(f"<span class='chip'>{_escape(cid)}</span>")
    for owasp in citations.get("owasp") or []:
        chips.append(f"<span class='chip'>{_escape(owasp)}</span>")
    ssvc = citations.get("ssvc")
    if isinstance(ssvc, dict) and ssvc.get("decision"):
        chips.append(f"<span class='chip'>SSVC:{_escape(ssvc['decision'])}</span>")
    for cve in citations.get("cve") or []:
        chips.append(f"<span class='chip'>{_escape(cve)}</span>")
    epss_list = citations.get("epss")
    if isinstance(epss_list, list):
        scores = []
        for entry in epss_list:
            if not isinstance(entry, dict):
                continue
            score = entry.get("score")
            if isinstance(score, (int, float)) and not isinstance(score, bool) and 0 <= score <= 1:
                scores.append(score)
        if scores:
            chips.append(f"<span class='chip'>EPSS:{max(scores):.2f}</span>")
    if chips:
        details.append(f"<dt>Citations</dt><dd>{' '.join(chips)}</dd>")

    body = f"<dl>{''.join(details)}</dl>" if details else ""

    return f"""
<details class="finding-card">
<summary>
<span class="badge {_severity_class(sev)}">{_escape(sev)}</span>
<strong>{_escape(finding.get('id', '???'))}</strong>
<span class="title">{_escape(finding.get('title', ''))}</span>
<span class="where">{where}</span>
<span class="meta">{_escape(panel)} / {_escape(category)} / {_escape(confidence)}</span>
{provenance_html}
{quality_html}
{delta_badge}
</summary>
<div class="finding-body">{body}</div>
</details>
"""


_SEV_RANK = {sev: i for i, sev in enumerate(_SEV_ORDER)}


def _heatmap_data(findings):
    files: dict[str, dict[str, Any]] = {}
    for f in findings:
        loc = f.get("location") or {}
        path = loc.get("file")
        if not path:
            continue
        entry = files.setdefault(
            path, {"counts": {s: 0 for s in _SEV_ORDER}, "worst": "INFO"}
        )
        sev = f.get("severity", "INFO")
        entry["counts"][sev] = entry["counts"].get(sev, 0) + 1
        if _SEV_RANK.get(sev, 99) < _SEV_RANK.get(entry["worst"], 99):
            entry["worst"] = sev
    return sorted(
        files.items(),
        key=lambda item: (
            -sum(item[1]["counts"].values()),
            _SEV_RANK.get(item[1]["worst"], 99),
            item[0],
        ),
    )


def _file_to_group(report):
    """Map each file (normalized, leading ./ stripped) to its group name."""
    mapping = {}
    for g in report.get("groups") or []:
        name = g.get("name", "")
        for path in g.get("files") or []:
            mapping[re.sub(r"^\./", "", str(path))] = name
    return mapping


def _common_dir(files):
    """Longest common directory prefix of a set of file paths (segment-wise)."""
    dirs = []
    for p in files or []:
        segs = re.sub(r"^\./", "", str(p)).split("/")[:-1]
        if segs:
            dirs.append(segs)
    if not dirs:
        return ""
    common = dirs[0]
    for segs in dirs[1:]:
        i = 0
        while i < len(common) and i < len(segs) and common[i] == segs[i]:
            i += 1
        common = common[:i]
        if not common:
            break
    return "/".join(common)


def _group_display_labels(report):
    """Friendlier labels for generic discovery group names.

    Discovery sometimes emits letterless names like '._1'; derive a directory
    label from the group's files so the heatmap and findings read usefully.
    A real, letter-bearing name is kept as-is. (run-9 A5 fixed the upstream
    naming -- the residual sink is now `Ungrouped_N` -- so this is a display
    fallback for ARCHIVED reports written under the old `._N` scheme.)"""
    labels = {}
    for g in report.get("groups") or []:
        name = g.get("name", "")
        if name and not re.search(r"[A-Za-z]", name):
            labels[name] = _common_dir(g.get("files") or []) or name
    return labels


def _group_of(path, file_to_group, has_profile_groups):
    """Resolve a file's group name (mirrors report-common.js groupOf).

    With scope-profile groups, use them; otherwise fall back to the first two
    path segments as a synthetic module name."""
    p = re.sub(r"^\./", "", str(path or ""))
    if has_profile_groups:
        return file_to_group.get(p, "Ungrouped")
    seg = p.split("/")
    if len(seg) > 2:
        return "/".join(seg[:2])
    if len(seg) == 2:
        return seg[0]
    return "(root)"


def _heatmap_domains(report, field):
    """Measured planned/reviewed domains by exact group/panel, else None."""
    coverage = (report.get("meta") or {}).get("coverage") or {}
    cells = coverage.get("cells") or {}
    pairs = cells.get(field)
    if not isinstance(pairs, list):
        return None
    domains: dict[tuple[str, str], set[str]] = {}
    for pair in pairs:
        if (not isinstance(pair, (list, tuple)) or len(pair) != 2
                or not all(isinstance(value, str) for value in pair)):
            continue
        group, domain = pair
        panel = ocrdb.DOMAIN_TO_PANEL.get(domain)
        if group and panel and domain != "ZZZ":
            domains.setdefault((group, panel), set()).add(domain)
    return domains


def _heatmap_grid(report):
    """Build the group x panel heatmap: (active_panels, [(group, row), ...]).

    Each row is {"total": int, "cells": {panel: {"count", "worst"}}}. Rows cover
    every defined group (so a clean group still shows, all cells empty) plus any
    module fallback groups discovered from finding locations. Panels are the
    canonical-order subset carrying findings or measured review evidence."""
    findings = report.get("findings", [])
    file_to_group = _file_to_group(report)
    has_profile = len(file_to_group) > 0

    reviewed = _heatmap_domains(report, "reviewed")
    planned = _heatmap_domains(report, "planned_pairs")
    measured_keys = set(reviewed or {}) | set(planned or {})
    panel_seen = {panel for _, panel in measured_keys}
    for f in findings:
        panel_seen.add(f.get("panel") if f.get("panel") in _PANEL_ORDER else "code")
    active_panels = [p for p in _PANEL_ORDER if p in panel_seen]

    grid: dict[str, dict[str, Any]] = {}
    order = []
    for g in report.get("groups") or []:
        name = g.get("name", "")
        if name not in grid:
            grid[name] = {"total": 0, "cells": {}}
            order.append(name)
    for name, _panel in sorted(measured_keys):
        if name not in grid:
            grid[name] = {"total": 0, "cells": {}}
            order.append(name)
    for f in findings:
        path = (f.get("location") or {}).get("file")
        if not path:
            continue
        name = _group_of(path, file_to_group, has_profile)
        if name not in grid:
            grid[name] = {"total": 0, "cells": {}}
            order.append(name)
        panel = f.get("panel") if f.get("panel") in _PANEL_ORDER else "code"
        row = grid[name]
        row["total"] += 1
        cell = row["cells"].setdefault(panel, {"count": 0, "worst": "INFO"})
        cell["count"] += 1
        sev = f.get("severity", "INFO")
        if _SEV_RANK.get(sev, 99) < _SEV_RANK.get(cell["worst"], 99):
            cell["worst"] = sev
    rows = sorted(((name, grid[name]) for name in order),
                  key=lambda kv: (-kv[1]["total"], kv[0]))
    return active_panels, rows


def _render_heatmap(report):
    active_panels, rows = _heatmap_grid(report)
    if not rows or not active_panels:
        return ""
    labels = _group_display_labels(report)
    reviewed = _heatmap_domains(report, "reviewed")
    planned = _heatmap_domains(report, "planned_pairs")
    headers = ["<th scope='col' class='heat-head heat-label-head'>Group</th>"]
    for p in active_panels:
        headers.append(f"<th scope='col' class='heat-head'>{_escape(p)}</th>")
    headers.append("<th scope='col' class='heat-head'>Total</th>")
    body_rows = []
    for name, row in rows:
        label = labels.get(name, name)
        cells = [
            f"<th scope='row' class='heat-label' title='{_escape(label)}'>" +
            f"{_escape(label)}</th>"
        ]
        for p in active_panels:
            c = row["cells"].get(p)
            if c:
                sev = c["worst"].lower()
                cells.append(
                    f"<td class='heat-cell' style='color:var(--sev-{sev});"
                    f"background:var(--sev-{sev}-tint)'>{c['count']}</td>")
            else:
                have = (reviewed or {}).get((name, p), set())
                expected = (planned or {}).get((name, p), set())
                missing = expected - have
                if reviewed is None or planned is None:
                    status, value = "Coverage unknown", "&mdash;"
                elif expected and not missing:
                    status = "0 findings; reviewed domains: " + ", ".join(sorted(have))
                    value = "0"
                else:
                    status, value = "Not reviewed", "&mdash;"
                    if have:
                        status += "; reviewed domains: " + ", ".join(sorted(have))
                    if missing:
                        status += "; missing domains: " + ", ".join(sorted(missing))
                cells.append(f"<td class='heat-cell empty' title='{_escape(status)}' "
                             f"aria-label='{_escape(status)}'>{value}</td>")
        cells.append(f"<td class='heat-total'>{row['total']}</td>")
        body_rows.append(f"<tr>{''.join(cells)}</tr>")
    return f"""
<section class="heatmap">
<table class="heatmap-table">
<caption>Group heatmap</caption>
<thead><tr>{''.join(headers)}</tr></thead>
<tbody>{''.join(body_rows)}</tbody>
</table>
</section>
"""


def _render_findings(report):
    findings = report.get("findings", [])
    file_to_group = _file_to_group(report)
    has_profile = len(file_to_group) > 0
    labels = _group_display_labels(report)
    main_list = [f for f in findings if not evidence_sections.is_unverified_finding(f)]
    unverified = [f for f in findings if evidence_sections.is_unverified_finding(f)]

    by_sev: dict[str, list[dict[str, Any]]] = {sev: [] for sev in _SEV_ORDER}
    by_sev["ALL"] = []
    for f in main_list:
        by_sev["ALL"].append(f)
        sev = f.get("severity", "INFO")
        if sev in by_sev:
            by_sev[sev].append(f)

    def _grouped_cards(flist):
        buckets: dict[str, list[dict[str, Any]]] = {}
        order = []
        for f in flist:
            name = _group_of((f.get("location") or {}).get("file"),
                             file_to_group, has_profile)
            if name not in buckets:
                buckets[name] = []
                order.append(name)
            buckets[name].append(f)
        order.sort(key=lambda n: (-len(buckets[n]), n))
        out = []
        for name in order:
            cards = "\n".join(_render_card(f) for f in buckets[name])
            label = labels.get(name, name)
            out.append(
                f"<details class='fgroup' open><summary>{_escape(label)} "
                f"<span class='count'>({len(buckets[name])})</span></summary>\n"
                f"{cards}</details>")
        return "\n".join(out)

    buttons = []
    panels = []
    for sev in ["ALL"] + _SEV_ORDER:
        count = len(by_sev[sev])
        panel_id = f"severity-results-{sev.lower()}"
        buttons.append(
            f'<button type="button" class="tab" data-severity-filter="{sev}" '
            f'aria-pressed="{str(sev == "ALL").lower()}" aria-controls="{panel_id}">'
            f"{sev} <span class='count'>{count}</span></button>"
        )
        hidden = "" if sev == "ALL" else "hidden"
        panels.append(f'<div id="{panel_id}" class="tab-panel" '
                      f'data-severity-results="{sev}" {hidden}>'
                      f'{_grouped_cards(by_sev[sev])}</div>')

    unverified_section = ""
    if unverified:
        unverified_cards = "\n".join(_render_card(f) for f in unverified)
        unverified_section = f"""
<section class="findings unverified-findings">
<details>
<summary>Unverified findings <span class='count'>({len(unverified)})</span></summary>
{unverified_cards}
</details>
</section>
"""

    return f"""
<section class="findings" data-severity-filter-group>
<h2>Findings</h2>
<div class="findings-controls">
<button type="button" class="toggle-all" data-expand-all>Expand all</button>
</div>
<div class="tabs" role="group" aria-label="Filter findings by severity">{"".join(buttons)}</div>
{"".join(panels)}
</section>
{unverified_section}
"""


def _render_rejected_scanner_findings(listed):
    """#3756: scanner findings of HIGH and above that an advisor rejected, from
    `meta.rejected_scanner_findings`. Open, not collapsed: a rejection removes the
    finding from the gate, so the operator should see whose word did it."""
    if not isinstance(listed, dict) or not listed.get("rows"):
        return ""
    rows, count = listed["rows"], listed.get("count") or len(listed["rows"])
    items = []
    for row in rows:
        hits = row.get("occurrences") or 1
        line = row.get("line_start")
        items.append(
            "<li><span class='sev sev-%s'>%s</span> <strong>%s</strong> "
            "<code>%s:%s</code> <span class='muted'>%s %s%s</span>"
            "<div class='integrity-note'>Advisor: %s</div></li>" % (
                _escape(str(row.get("severity", "")).lower()), _escape(row.get("severity", "")),
                _escape(row.get("title", "")), _escape(row.get("file") or "?"),
                _escape(line if line is not None else "?"), _escape(row.get("tool", "")),
                _escape(row.get("rule", "")), ", %d hits" % hits if hits > 1 else "",
                _escape(row.get("reasoning") or "no reasoning given")))
    more = ("<p class='muted'>... and %d more, under Discarded claims.</p>"
            % (count - len(rows)) if count > len(rows) else "")
    return f"""
<section class="findings rejected-scanner-findings">
<h2>Rejected scanner findings <span class='count'>({count})</span></h2>
<p>An advisor answered REJECTED, so these HIGH and CRITICAL scanner findings are not
counted by the gate or health. Each is one advisor's reading; check it.</p>
<ul>
{"".join(items)}
</ul>
{more}
</section>
"""


def _render_discarded_claims(discarded):
    if not discarded:
        return ""
    cards = "\n".join(_render_card(f) for f in discarded)
    return f"""
<section class="findings discarded-claims">
<details>
<summary>Discarded claims <span class='count'>({len(discarded)})</span></summary>
{cards}
</details>
</section>
"""


def write_html(report, path, compare_report=None):
    """Write a rendered HTML report to disk.

    #1735: `<tag>-report.json.html` is derived from the driver's `--out`, so it
    lands in the REVIEWED tree's `.panopticon` -- a name a target can pre-commit
    as a symlink. Confine the whole path BEFORE the makedirs (which would
    traverse a symlinked directory) and never open through a link."""
    safe_write.write_text(path, render(report, compare_report=compare_report))


def render(report, compare_report=None):
    """Render a CodeReviewReport (optionally with a second report for compare)."""
    if compare_report:
        matches = _match_findings(compare_report.get("findings", []), report.get("findings", []))
        body = (
            _render_compare_summary("Base", compare_report) +
            _render_compare_summary("Head", report) +
            _render_compare_models(compare_report, report) +
            _render_compare_dashboard(matches) +
            _render_compare_findings(matches)
        )
        title = f"Panopticon Compare — {report.get('meta', {}).get('target', 'report')}"
    else:
        body = (
            _render_header(report)
            + _render_dashboard(report)
            + _render_findings(report)
            + _render_rejected_scanner_findings(
                (report.get("meta") or {}).get("rejected_scanner_findings"))
            + _render_discarded_claims(report.get("discarded_claims", []))
        )
        title = f"Panopticon — {report.get('meta', {}).get('target', 'report')}"
    return _html_doc(title, body)

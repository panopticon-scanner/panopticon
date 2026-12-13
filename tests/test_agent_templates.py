import glob
import os
import re
import unittest

import scripts.dispatch as dispatch
import scripts.groups_schema as groups_schema
import scripts.phases.inventory as inventory
import scripts.setup_proposal as sp


ROLES = ["scout.md", "advisor.md", "setup-scan.md",
         "domain-panel.md", "domain-advisor.md"]


class TestRolesParity(unittest.TestCase):
    def test_ROLES_matches_the_agents_directory(self):
        # #run7 ARC-A4C: ROLES is a hand-maintained shadow of skill/agents/*.md.
        # A template added/renamed/removed would silently gain/lose all the
        # untrusted-preamble + tool-policy + frontmatter coverage below while the
        # suite stayed green. Enforce parity (cf. #1337 label-catalog parity).
        on_disk = {os.path.basename(p)
                   for p in glob.glob(os.path.join(dispatch.TEMPLATE_DIR, "*.md"))}
        self.assertEqual(set(ROLES), on_disk)


class TestUntrustedContentPreamble(unittest.TestCase):
    """#631: every reviewer template must tell the model that content read from
    the target repo is untrusted DATA, not instructions — the one integrity
    control host-level tool restriction cannot substitute for. A reviewer
    talked into suppressing a finding writes a legitimately-scoped but falsely
    clean out_file the write-guard has nothing to say about."""

    def test_every_template_carries_the_untrusted_preamble(self):
        for role_file in ROLES:
            _meta, body = dispatch.load_template(role_file)
            low = body.lower()
            self.assertIn("untrusted data", low, role_file)
            self.assertIn("prompt-injection", low, role_file)
            self.assertIn("do not comply", low, role_file)

    def test_finding_roles_route_injections_to_a_finding(self):
        # domain_panel emits findings, so a caught injection must become one
        # (category prompt-injection) rather than a silent miss.
        for role_file in ("domain-panel.md",):
            _meta, body = dispatch.load_template(role_file)
            self.assertIn('category: "prompt-injection"', body, role_file)

    def test_rendered_prompts_include_the_preamble(self):
        # The preamble must survive rendering, not just live in the file.
        panel = dispatch.render_prompt("domain-panel.md", {
            "domain": "SEC", "group": "g1", "file_list": "a.py",
            "security_mode": "standard", "tests": "t.py", "menu": "m",
            "tst_guidance": "",
            "criteria": "c", "tool_hits": "", "targeted_review": "",
            "security_checklist": "", "run_id": "R",
            "out_file": ".panopticon/f.json"})
        self.assertIn("UNTRUSTED DATA", panel)
        advisor = dispatch.render_prompt("advisor.md", {"claim_json": "{}"})
        self.assertIn("UNTRUSTED DATA", advisor)


class TestTemplateFrontmatter(unittest.TestCase):
    def test_all_templates_parse_with_host_neutral_meta(self):
        for role_file in ROLES:
            meta, body = dispatch.load_template(role_file)
            self.assertTrue(meta["name"], role_file)
            self.assertTrue(meta["description"], role_file)
            self.assertIn("allowed", meta["tool_policy"], role_file)
            self.assertIn("forbidden", meta["tool_policy"], role_file)
            self.assertNotIn("---", body.split("\n", 1)[0], role_file)
            self.assertNotIn("model_preference", body, role_file)

    def test_kimi_dialect_fields_are_gone(self):
        for role_file in ROLES:
            with open(os.path.join(dispatch.TEMPLATE_DIR, role_file),
                      encoding="utf-8") as fh:
                raw = fh.read()
            self.assertNotIn("model_preference", raw, role_file)
            self.assertNotIn("disallowedTools", raw, role_file)

    def test_tool_policy_least_privilege(self):
        # scout/advisor/setup-scan are not fan-out roles and stay read-only.
        # domain_panel and domain_advisor (#436, spec Decision 3) hold scoped Write so they can
        # self-write their out_file; the write-guard hook (Tasks 4-5) confines
        # that Write to the plan's out_file set. Edit/Bash/Agent stay forbidden
        # for every role.
        read_only = {"scout.md", "advisor.md", "setup-scan.md"}
        scoped_write = {"domain-panel.md",
                        "domain-advisor.md"}
        self.assertEqual(read_only | scoped_write, set(ROLES))
        for role_file in read_only:
            meta, _ = dispatch.load_template(role_file)
            self.assertEqual(meta["tool_policy"]["allowed"],
                             ["Read", "Grep", "Glob"], role_file)
            self.assertEqual(meta["tool_policy"]["forbidden"],
                             ["Bash", "Edit", "Write", "Agent"], role_file)
        for role_file in scoped_write:
            meta, _ = dispatch.load_template(role_file)
            self.assertEqual(meta["tool_policy"]["allowed"],
                             ["Read", "Grep", "Glob", "Write"], role_file)
            self.assertEqual(meta["tool_policy"]["forbidden"],
                             ["Bash", "Edit", "Agent"], role_file)

    def test_malformed_frontmatter_fails_fast(self):
        with self.assertRaises(ValueError) as ctx:
            dispatch.parse_template_frontmatter("no frontmatter here", source="x.md")
        self.assertIn("x.md", str(ctx.exception))
        with self.assertRaises(ValueError) as ctx:
            dispatch.parse_template_frontmatter(
                "---\nname: a\n---\nbody", source="y.md")
        self.assertIn("y.md", str(ctx.exception))  # missing description is checked first

    def test_each_incomplete_frontmatter_shape_names_its_source_and_reason(self):
        good = ("---\nname: sample\ndescription: fixture\ntool_policy:\n"
                "  allowed: [Read]\n  forbidden: [Bash]\n---\nbody")
        cases = (
            (good.rsplit("---", 1)[0], "unterminated frontmatter block"),
            (good.replace("name: sample", "not a header"),
             "cannot parse frontmatter line 'not a header'"),
            (good.replace("name: sample\n", ""), "frontmatter missing 'name'"),
            (good.replace("  allowed: [Read]\n", ""), "tool_policy missing 'allowed' list"),
            (good.replace("  forbidden: [Bash]\n", ""), "tool_policy missing 'forbidden' list"),
        )
        for text, reason in cases:
            with self.subTest(reason=reason):
                with self.assertRaises(ValueError) as raised:
                    dispatch.parse_template_frontmatter(text, source="broken-role.md")
                self.assertEqual(str(raised.exception), "broken-role.md: " + reason)
        meta, body = dispatch.parse_template_frontmatter(good, source="valid-role.md")
        self.assertEqual(meta, {"name": "sample", "description": "fixture",
                                "tool_policy": {"allowed": ["Read"], "forbidden": ["Bash"]}})
        self.assertEqual(body, "body")

    def test_missing_template_fails_fast(self):
        with self.assertRaises(ValueError) as ctx:
            dispatch.load_template("nonexistent.md")
        self.assertIn("nonexistent.md", str(ctx.exception))


class TestSetupScanTemplate(unittest.TestCase):
    def test_renders_with_spine_and_catalogs(self):
        rendered = dispatch.render_prompt("setup-scan.md", {
            "repo_spine": "src/, tests/, pyproject.toml",
            "budget": "- cap: 48",
            "capability_catalog": "### Auth\nDefinition: sign-in.\nHints (non-authoritative): **/auth/**",
            "layer_catalog": "### API\nDefinition: the transport edge.",
            "surfaces": "auth, http_web"})
        self.assertIn("### Auth", rendered)
        self.assertIn("### API", rendered)
        self.assertIn("UNTRUSTED DATA", rendered)
        self.assertIn('"capability"', rendered)  # proposal JSON shape present
        self.assertIn('"layers"', rendered)      # 5.2: layers in the proposal shape
        self.assertIn('"profile"', rendered)     # 5.2: profile in the proposal shape
        self.assertIn("**/auth/**", rendered)    # hint globs reach the classifier
        self.assertIn("non-authoritative", rendered)  # hints labeled as suggestions
        self.assertIn("from: auth, http_web)", rendered)  # the surfaces enum
        self.assertIn("`Core`", rendered)        # the reserved layer name is named

    def test_placeholders_are_exactly_the_brief_mapping(self):
        # render_scan_brief supplies exactly these five; a sixth placeholder
        # in the template would raise at scan time, a missing one would drop
        # a section silently.
        _, body = dispatch.load_template("setup-scan.md")
        self.assertEqual(sorted(set(dispatch.PLACEHOLDER_RE.findall(body))),
                         ["budget", "capability_catalog", "layer_catalog",
                          "repo_spine", "surfaces"])

    def test_the_bracket_escape_example_is_a_glob_setup_accepts(self):
        # #3644 / #3742: the instruction's own example is accepted by the proposal
        # check and claims exactly the bracketed directory, nothing beside it.
        _, body = dispatch.load_template("setup-scan.md")
        flat = " ".join(body.split())
        self.assertIn("write each `[` as `[[]` and each `]` as `[]]` or a bare `]`", flat)
        found = re.search(r"`([^`]*route\.ts)` matches exactly `users/\[id\]/route\.ts`", flat)
        self.assertIsNotNone(found)
        example = found.group(1)
        self.assertEqual([], sp.validate_proposal(
            {"groups": [{"capability": "custom:Users", "match": [example]}]}))
        compiled = groups_schema.glob_to_re(example, "t")
        self.assertEqual(["users/[id]/route.ts"],
                         [p for p in ("users/[id]/route.ts", "users/i/route.ts",
                                      "users/d/route.ts") if compiled.match(p)])

    def test_is_read_only(self):
        meta, _ = dispatch.load_template("setup-scan.md")
        self.assertEqual(meta["tool_policy"]["allowed"], ["Read", "Grep", "Glob"])
        self.assertEqual(meta["tool_policy"]["forbidden"], ["Bash", "Edit", "Write", "Agent"])


class TestScopeProfileDomains(unittest.TestCase):
    # #1034/#7: the scope-profile schema-shape assertions (required fields,
    # domains enum) live in test_schemas.py — the schema's own test — and are
    # not duplicated here. This class keeps only the scout-template-specific
    # checks that genuinely belong to the .md body.
    def _scout_body(self):
        p = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                         "skill", "agents", "scout.md")
        with open(p, encoding="utf-8") as f:
            return f.read()

    def test_scout_template_emits_domains(self):
        body = self._scout_body()
        self.assertIn("domains", body)
        self.assertNotIn("Set `panels`", body)   # the old instruction is gone

    def test_scout_template_has_per_domain_triggers(self):   # #1034/#10
        # every non-floor domain gets its own concrete trigger line, not the old
        # collapsed one-word parenthetical.
        body = self._scout_body()
        for dom in ("QAL", "AGT", "OPS", "ACC", "LNG"):
            self.assertIn("`%s`" % dom, body)
        self.assertNotIn("`QAL`/`AGT`/`OPS`/`ACC`/`LNG`", body)

    def test_scout_sec_trigger_covers_supply_chain_surface(self):
        # #run7 SEC-G2A: the SEC trigger must widen on the CI/CD / Docker /
        # dependency surface, or SEC's E1-E3 supply-chain codes never run on a
        # CI/CD-only group (there is no deterministic SEC floor to backstop it).
        body = self._scout_body()
        sec_line = next(ln for ln in body.splitlines()
                        if ln.strip().startswith("- `SEC`"))
        self.assertRegex(sec_line.lower(), r"ci/cd|dockerfile|supply-chain|dependency")


class TestDomainPanelRenders(unittest.TestCase):
    def test_renders_with_full_mapping(self):
        mapping = {"domain": "SEC", "group": "Auth", "file_list": "- a.py",
                   "tests": "- t.py", "security_mode": "standard",
                   "menu": "SEC-A1A os-command-injection (HIGH)", "run_id": "R",
                   "criteria": "SEC-A1A os-command-injection — Qualifies when …",
                   "tool_hits": "", "targeted_review": "", "security_checklist": "",
                   "tst_guidance": "",
                   "out_file": "/abs/findings-Auth-SEC.json"}
        out = dispatch.render_prompt("domain-panel.md", mapping, "claude")
        self.assertIn("`SEC` domain reviewer", out)
        self.assertIn("SEC-A1A", out)
        self.assertFalse(dispatch.PLACEHOLDER_RE.search(out.split("## Tool policy")[0]),
                          "leftover unfilled placeholder in rendered output")
        self.assertIn("_panopticon", out)
        self.assertIn("/abs/findings-Auth-SEC.json", out)
        self.assertEqual(dispatch.registered_agent_name("domain-panel.md"),
                         "panopticon-domain-panel")

    def test_renders_criteria_lens(self):
        # #1071 (COD-C3B): the reviewer must see the SAME {criteria} pass/fail
        # lens the advisor grades against, so it doesn't pick a code blind to the
        # criteria the verify phase will hold it to (systematic first-pass miscoding).
        mapping = {"domain": "SEC", "group": "Auth", "file_list": "- a.py",
                   "tests": "- t.py", "security_mode": "standard",
                   "menu": "SEC-A1A os-command-injection (HIGH)", "run_id": "R",
                   "criteria": "SEC-A1A — CRITERIA-SENTINEL — met only when …",
                   "tool_hits": "", "targeted_review": "", "security_checklist": "",
                   "tst_guidance": "",
                   "out_file": "/abs/findings-Auth-SEC.json"}
        out = dispatch.render_prompt("domain-panel.md", mapping, "claude")
        self.assertIn("## Grading criteria", out)
        self.assertIn("grade against the criteria, not the one-line name", out)
        self.assertIn("CRITERIA-SENTINEL", out)     # the criteria block is actually injected


class TestDomainPanelSingleWriteInstruction(unittest.TestCase):
    """#P4-slice-B: domain-panel must carry exactly one, coherent write
    instruction that requires `_panopticon` and names `{out_file}` -- not the
    shared delivery-contract mechanism built for panel-review's no-`_panopticon`
    contract. A reviewer that follows a stray `{delivery_contract}`-style
    instruction and omits `_panopticon` fails review._cell_done forever."""

    def test_no_delivery_contract_placeholders(self):
        _meta, body = dispatch.load_template("domain-panel.md")
        self.assertNotIn("{delivery_contract}", body)
        self.assertNotIn("{side_effect_boundary}", body)

    def test_has_panopticon_block_and_out_file_placeholder(self):
        _meta, body = dispatch.load_template("domain-panel.md")
        self.assertIn("_panopticon", body)
        self.assertIn("{out_file}", body)


class TestSeverityBar(unittest.TestCase):
    """#1038: the reviewer template carries an explicit CRITICAL-vs-HIGH bar so
    CRITICAL is earned (BursarBuddy flagged 3 HIGH-key vulns as CRITICAL). The
    advisor has no severity lever (severity_override lives on the finding), so
    the fix is reviewer-side only."""

    def test_domain_panel_has_severity_bar(self):
        _, body = dispatch.load_template("domain-panel.md")
        low = body.lower()
        self.assertIn("severity bar", low)
        self.assertIn("down-override", low)                    # the down direction
        self.assertIn("torn between critical and high", low)   # tie-break to HIGH
        # the bar names concrete CRITICAL preconditions, not a bare word
        self.assertIn("unauthenticated rce", low)

    def test_severity_bar_does_not_cap_on_auth_or_library_preconditions(self):
        """#3604: the 5.4 sweep found 41 CRITICAL->HIGH down-overrides, 37 wrong
        by ground truth -- authenticated SSTI/RCE ("requires auth"), a library's
        default-on script lookup ("specific precondition") and SQLi in a
        training app ("training app"). The 7 right ones were bounded or not
        exploitable at all. The bar keeps that clause and drops the others."""
        _, body = dispatch.load_template("domain-panel.md")
        bar = body.split("## Severity bar", 1)[1].split("When genuinely torn", 1)[0]
        low = " ".join(bar.lower().split())
        self.assertNotIn("requires authentication", low)
        self.assertNotIn("a specific precondition", low)
        self.assertIn("authentication alone does not lower severity", low)
        self.assertIn("untrusted input reaching the public api is the threat model", low)
        self.assertIn("rate the defect, not the target's intent", low)
        # the down-override survives for chaining, deploy-time operator input,
        # non-default configuration, bounded and non-exploitable defects
        self.assertIn("chaining with another issue", low)
        self.assertIn("only the deployer or operator controls", low)
        self.assertIn("not an in-app administrator or any other logged-in role", low)
        self.assertIn("non-default configuration", low)
        self.assertIn("blast radius is bounded", low)
        self.assertIn("not whole-database or credential exfiltration", low)
        self.assertIn("not security-exploitable", low)
        # an in-app admin is a logged-in user: no "administrator" escape hatch
        self.assertNotIn("operator or administrator", low)

    def test_the_bar_bullets_say_what_the_changelog_cites(self):
        """#3742: the bodies of the bullets, not only their headlines."""
        _, body = dispatch.load_template("domain-panel.md")
        bar = body.split("## Severity bar", 1)[1].split("When genuinely torn", 1)[0]
        flat = " ".join(bar.split())
        self.assertIn("**Authentication alone does not lower severity.** Any logged-in user "
                      "reaching code or template execution is still CRITICAL", flat)
        self.assertIn("**A defect that is not security-exploitable at all** (a logic or "
                      "reliability bug) is rated on its actual impact: down to the code's "
                      "permitted floor, or below it with a controlled `severity_modifier`.", flat)
        self.assertIn("**Rate the defect, not the target's intent.** A demo, sample or "
                      "deliberately vulnerable app gets no severity discount.", flat)


class TestTestInventoryFraming(unittest.TestCase):
    """#1638 P13: run-13's `Ungrouped_1` TST panel wrote a "no automated
    coverage" claim for the Codex scope broker off an EMPTY test inventory --
    in a session that had just run those very tests green. The reviewer's
    reads are confined to its cell, so it could not have looked; the prompt
    told it to report code-without-listed-tests as a coverage gap, and it
    obeyed. The claim was not merely wrong, it was UNADJUDICABLE: the primary
    advisor returned NEEDS_MORE_INFO naming the absent test grants.

    So the template must separate the two claims -- "this inventory lists no
    test" is a fact about the matrix, "no automated coverage exists" is a
    fact about the repository, and only the first is inside a confined
    reviewer's reach -- and it must do so WITHOUT asking for a finding. Fix
    round 1, F1: the inventory state is computed by the driver and already
    published in the dispatch entry, `meta.coverage.test_inventory` and the
    HTML. An agent-authored record of it would be a `TST-*` code filed from
    SEC/ARC/COD cells (rewritten to `<domain>-X0X`, counted as a cross-domain
    finding, clustered as bogus OCRDb candidates) -- and on the groups most
    likely to flag, there is no TST cell at all.
    """

    def _body(self):
        return dispatch.load_template("domain-panel.md")[1]

    def _render(self, domain, note="empty — no test file is listed"):
        return dispatch.render_prompt("domain-panel.md", {
            "domain": domain, "group": "Auth", "file_list": "- a.py",
            "tests": "- (no tests)", "security_mode": "standard",
            "menu": "%s-A1A x (HIGH)" % domain, "run_id": "R",
            "criteria": "c", "tool_hits": "", "targeted_review": "",
            "security_checklist": "",
            "tst_guidance": inventory.render_tst_guidance(domain, note),
            "out_file": "/abs/findings-Auth-%s.json" % domain}, "claude")

    def test_the_unconditional_coverage_gap_sentence_is_gone(self):
        # The exact instruction run-13's panel followed. Its defect is the
        # word "no tests" standing for "no tests EXIST" when the reviewer was
        # only ever shown an inventory.
        self.assertNotIn(
            "a group with code but no tests is itself a `TST` coverage gap "
            "you must report", self._body())

    def test_no_finding_is_mandated_for_the_inventory_state(self):
        # The code and the mandated title are gone from the template; the
        # rendered TST cell says positively that the driver already recorded
        # the state and the reviewer files nothing. (The conditional block
        # lives in `review._TST_GUIDANCE`, the same place `_format_tool_hits`
        # and `_render_security_checklist` build their conditional sections.)
        body = self._body()
        self.assertNotIn("TST-X0X", body)
        self.assertNotIn("Test inventory for {group} is empty or incomplete",
                         body)
        tst = self._render("TST")
        # (the one `TST-X0X` a TST cell still sees is the template's generic
        # `{domain}-X0X` catalog-gap fallback, which predates P13)
        self.assertNotIn("Test inventory for Auth", tst)
        self.assertIn("file no finding", tst.lower())
        self.assertIn("meta.coverage.test_inventory", tst)

    def test_only_the_tst_cell_is_given_the_inventory_guidance(self):
        # The guidance is TST-shaped: it governs coverage claims and cites TST
        # codes. Rendered into a SEC/ARC/COD cell it produced findings whose
        # code was rewritten and whose domain did not match their cell.
        tst = self._render("TST")
        self.assertIn("Inventory: empty", tst)
        self.assertIn("The inventory is not the repository", tst)
        for domain in ("SEC", "ARC", "COD", "DAT"):
            with self.subTest(domain=domain):
                out = self._render(domain)
                self.assertNotIn("Inventory:", out)
                self.assertNotIn("The inventory is not the repository", out)

    def test_the_tst_block_names_all_three_states(self):
        tst = self._render("TST")
        for state in ("`complete`", "`empty`", "`split`"):
            self.assertIn(state, tst, state)

    def test_the_substantive_claim_is_gated_on_a_complete_inventory(self):
        tst = self._render("TST")
        self.assertIn("no automated coverage exists", tst)
        self.assertIn("outside this review's scope", tst)

    def test_the_note_survives_rendering(self):
        out = self._render("TST", note="empty — INVENTORY-SENTINEL")
        self.assertIn("Inventory: empty — INVENTORY-SENTINEL", out)


if __name__ == "__main__":
    unittest.main()

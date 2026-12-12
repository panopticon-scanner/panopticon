import contextlib
import dataclasses
import io
import json
import os
import re
import tempfile
import tomllib
import unittest
from unittest import mock

import scripts.claim_scope as claim_scope
import scripts.dispatch as dispatch
import scripts.evidence as evidence
from scripts import codex_read_tools, hosts


class TestDetectHost(unittest.TestCase):
    def _detect(self, env):
        with mock.patch.dict(os.environ, env, clear=True):
            return dispatch._detect_host()

    def _detect_with_stderr(self, env):
        with contextlib.redirect_stderr(io.StringIO()) as err:
            with mock.patch.dict(os.environ, env, clear=True):
                host = dispatch._detect_host()
        return host, err.getvalue()

    def test_warns_when_inferred_from_kimi_env(self):
        host, err = self._detect_with_stderr({"KIMI_CODE_VERSION": "1.0"})
        self.assertEqual(host, "kimi")
        self.assertIn("WARNING", err)
        self.assertIn("--host", err)

    def test_warns_when_inferred_from_codex_sandbox(self):
        host, err = self._detect_with_stderr({"CODEX_SANDBOX": "seatbelt"})
        self.assertEqual(host, "codex")
        self.assertIn("WARNING", err)

    def test_codex_wins_over_other_host_markers(self):
        self.assertEqual(self._detect({"CODEX_SANDBOX": "seatbelt",
                                      "KIMI_SESSION_ID": "x",
                                      "CLAUDECODE": "1"}), "codex")

    def test_warns_when_inferred_from_claude_env(self):
        # clear=True matters: _detect_host checks Kimi first, so an ambient
        # KIMI_* var on the runner would otherwise decide this test.
        host, err = self._detect_with_stderr({"CLAUDECODE": "1"})
        self.assertEqual(host, "claude")
        self.assertIn("WARNING", err)
        self.assertIn("--host", err)

    def test_kimi_env(self):
        self.assertEqual(self._detect({"KIMI_CODE_VERSION": "1"}), "kimi")
        self.assertEqual(self._detect({"KIMI_SESSION_ID": "x"}), "kimi")

    def test_claude_env(self):
        self.assertEqual(self._detect({"CLAUDECODE": "1"}), "claude")
        self.assertEqual(self._detect({"CLAUDE_CODE_SESSION_ID": "abc"}), "claude")

    def test_no_env_is_generic_not_kimi(self):
        self.assertEqual(self._detect({}), "generic")

    def test_kimi_wins_over_claude_when_both(self):
        self.assertEqual(
            self._detect({"KIMI_SESSION_ID": "x", "CLAUDECODE": "1"}), "kimi")


class TestRenderPrompt(unittest.TestCase):
    def _entry_mapping(self):
        # #run10: retargeted from the retired panel-review.md to the live 5.x
        # matrix template. render_prompt itself is unchanged and still live.
        return {
            "domain": "SEC", "group": "g1",
            "file_list": "a.py, b.py", "security_mode": "standard",
            "tests": "t.py", "menu": "SEC-A1A x", "criteria": "c",
            "tst_guidance": "",
            "tool_hits": "", "security_checklist": "", "run_id": "R",
            "targeted_review": "",
            "out_file": ".panopticon/findings-g1-SEC.json",
        }

    def test_rendered_panel_prompt_properties(self):
        p = dispatch.render_prompt("domain-panel.md", self._entry_mapping())
        self.assertNotIn("---\nname:", p)               # frontmatter stripped
        self.assertIn("SEC", p)                          # {domain} filled
        self.assertIn("a.py, b.py", p)                   # {file_list} filled
        self.assertIn(".panopticon/findings-g1-SEC.json", p)
        # tool-policy line injected, naming allowed and forbidden tools
        self.assertIn("Read", p)
        self.assertIn("must not use", p.lower())
        # no known placeholder tokens survive; JSON/regex braces in the body do
        for tok in dispatch.PLACEHOLDER_RE.findall(p):
            self.assertNotIn(tok, self._entry_mapping(), tok)

    def test_unfilled_placeholder_fails_fast(self):
        mapping = self._entry_mapping()
        del mapping["menu"]
        with self.assertRaises(ValueError) as ctx:
            dispatch.render_prompt("domain-panel.md", mapping)
        self.assertIn("menu", str(ctx.exception))
        self.assertIn("domain-panel.md", str(ctx.exception))

    def test_brace_safety_value_containing_placeholder_syntax(self):
        mapping = self._entry_mapping()
        mapping["file_list"] = "weird-{menu}-name.py"   # value contains {menu}
        p = dispatch.render_prompt("domain-panel.md", mapping)
        self.assertIn("weird-{menu}-name.py", p)        # survives literally

class TestCodexToolPolicyMatchesTheBrokerSurface(unittest.TestCase):
    """P14 (run-13): the Codex tool-policy paragraph is RENDERED from the
    surface the runner actually exposes -- `codex_read_tools.TOOLS`, the list
    `codex_host.safety_config()` builds the broker's `enabled_tools` from --
    instead of promising "shell commands only to read or search files" for a
    launch that has never had a shell. The launch half of the parity (the
    names this paragraph lists == the emitted role TOML's `enabled_tools` that
    reach `codex exec`) is pinned in tests/test_codex_host.py, next to the
    launch fixtures."""

    # Claude's tool vocabulary plus the shell the old paragraph promised.
    # Case-sensitive on purpose: the broker's own names are lowercase
    # (`read_file`), so a case-insensitive "read" would match the surface
    # this paragraph is supposed to name.
    # `bash` lowercase as well as `Bash`: the capitalised token is Claude's
    # tool name, the lowercase one is how a regression would word a shell
    # ("run bash to grep"), and only the second slipped past this list.
    ABSENT = ("shell command", "bash", "Bash", "Read", "Grep", "Glob", "Write",
              "Edit", "Agent")

    def _policy(self, role_file="domain-panel.md"):
        meta, _body = dispatch.load_template(role_file)
        return dispatch._tool_policy_line(meta, "codex")

    def test_names_every_broker_tool_and_nothing_the_runner_lacks(self):
        for role_file in sorted(dispatch.ROLE_FILES.values()):
            with self.subTest(role_file=role_file):
                policy = self._policy(role_file)
                self.assertIn("panopticon_scope", policy)
                self.assertIn("There is no shell.", policy)
                for tool in codex_read_tools.TOOLS:
                    # The gloss is the tool's own one-line description with its
                    # initial LOWERED (not dropped) and one trailing period
                    # removed. Re-derived here rather than borrowed from
                    # _codex_tool_gloss, so the format is pinned by the test.
                    text = tool["description"]
                    gloss = (text[0].lower() + text[1:]).removesuffix(".")
                    self.assertIn("`%s` (%s)" % (tool["name"], gloss), policy)
                for word in self.ABSENT:
                    self.assertNotIn(word, policy, word)

    def test_the_paragraph_follows_the_broker_tool_list(self):
        # #1677: the paragraph is now the broker's tool list narrowed to what
        # this ROLE grants, so the fixture moves both halves -- a broker tool
        # no role's `tool_policy.allowed` maps to is not on the argv either,
        # and naming it would be the drift this class exists to catch.
        fixture = [dict(codex_read_tools.TOOLS[0]),
                   {"name": "count_lines", "description": "Count lines in one granted file."}]
        grants = {"Read": "read_file", "Grep": "count_lines", "Glob": "list_files"}
        with mock.patch.object(codex_read_tools, "TOOLS", fixture), \
                mock.patch.object(dispatch, "CODEX_TOOL_FOR", grants):
            policy = self._policy()
        self.assertIn("`count_lines` (count lines in one granted file)", policy)
        self.assertIn("`read_file`", policy)          # the surviving tool stays
        self.assertNotIn("`search`", policy)          # a removed tool goes
        self.assertNotIn("`list_files`", policy)      # granted, but not a broker tool

    def test_a_role_granting_no_broker_tool_does_not_render_a_dangling_sentence(self):
        # R1 minor (iii): narrowing by role introduced an empty case. No
        # shipped role hits it (and such a role's `enabled_tools` would be
        # empty too, which Codex rejects as an invalid transport), but a
        # prompt must never ship "Your only tools are the ... MCP tools ."
        meta, _body = dispatch.load_template("domain-panel.md")
        nothing = dict(meta, tool_policy={"allowed": ["Write"],
                                          "forbidden": ["Bash", "Read"]})
        policy = dispatch._tool_policy_line(nothing, "codex")
        self.assertEqual([], dispatch._codex_enabled_tools(nothing["tool_policy"]))
        self.assertIn("no tools", policy)
        self.assertNotIn("MCP tools .", policy)
        self.assertIn("There is no shell.", policy)      # the rest still reads
        for word in self.ABSENT:
            self.assertNotIn(word, policy, word)

    def test_a_narrowed_role_policy_narrows_the_paragraph(self):
        # The prose was role-BLIND while the argv's `enabled_tools` narrows
        # from the same `tool_policy.allowed`; every shipped role grants all
        # three, so the two agreed by accident (#1677).
        meta, _body = dispatch.load_template("domain-panel.md")
        narrowed = dict(meta, tool_policy={"allowed": ["Read"],
                                           "forbidden": ["Bash", "Grep", "Glob"]})
        policy = dispatch._tool_policy_line(narrowed, "codex")
        self.assertIn("`read_file`", policy)
        self.assertNotIn("`search`", policy)
        self.assertNotIn("`list_files`", policy)
        # and the argv's allowlist narrows through the same expression
        self.assertEqual(["read_file"],
                         dispatch._codex_enabled_tools(narrowed["tool_policy"]))

    def test_the_registered_charter_names_the_same_tools(self):
        # F1: `developer_instructions` carried a SECOND hand-written copy of
        # the broker's tool list -- the standing instruction every Codex launch
        # runs under. A TOOLS edit moved the argv allowlist and the task
        # message while leaving that copy naming yesterday's surface.
        charter = dispatch._codex_charter("domain_panel")
        self.assertIn("domain_panel", charter)
        for tool in codex_read_tools.TOOLS:
            self.assertIn(tool["name"], charter)
        fixture = [dict(codex_read_tools.TOOLS[0]),
                   {"name": "count_lines", "description": "Count lines in one granted file."}]
        import tomllib
        with mock.patch.object(codex_read_tools, "TOOLS", fixture):
            mutated = dispatch._codex_charter("domain_panel")
            with tempfile.TemporaryDirectory() as d:
                with open(dispatch.emit_host_agents("codex", d)[0], encoding="utf-8") as fh:
                    emitted = tomllib.loads(fh.read())
        self.assertIn("count_lines", mutated)
        self.assertNotIn("list_files", mutated)
        # and the rendered charter is what the registered shell carries
        self.assertIn("count_lines", emitted["developer_instructions"])
        self.assertNotIn("list_files", emitted["developer_instructions"])

    def test_the_claude_branch_is_untouched(self):
        meta, _body = dispatch.load_template("domain-panel.md")
        for host in (None, "claude", "kimi", "generic"):
            with self.subTest(host=host):
                policy = dispatch._tool_policy_line(meta, host)
                self.assertIn("Your only tools are Read, Grep, Glob, Write.", policy)
                self.assertIn("must not use Bash, Edit, Agent", policy)


class TestRenderGoldens(unittest.TestCase):
    def test_rendered_output_matches_goldens(self):
        base = {"panel": "security", "group": "g1", "file_list": "a.py, b.py",
                "security_mode": "standard", "depth": "standard",
                "lenses": "- known_vulns\n- novel", "lens": "injection"}
        # #run10: the panel-review / lens-sweep goldens retired with their
        # templates; scout is the remaining rendered golden.
        out_files = {"scout.md": ".panopticon/scout-g1.json"}
        gdir = os.path.join(os.path.dirname(__file__), "goldens")
        for role, out_file in out_files.items():
            m = dict(base, out_file=out_file)
            with open(os.path.join(gdir, role[:-3] + ".rendered.txt"), encoding="utf-8") as fh:
                expected = fh.read()
            self.assertEqual(dispatch.render_prompt(role, m), expected, role)


def _queue_path(root, name="verify-queue.json", run_tag="claude-redteam-x"):
    """The path a verify queue occupies under `root`'s run folder."""
    run_dir = os.path.join(root, ".panopticon", "runs", run_tag)
    os.makedirs(run_dir, exist_ok=True)
    return os.path.join(run_dir, name)


def _write_queue(root, queue, name="verify-queue.json", run_tag="claude-redteam-x"):
    """Write `queue` where a real one lives: under the run folder of `root`.

    The renderer resolves the review root from the queue's own `.panopticon`
    segment (#1767), so a fixture that drops the queue in a bare temp directory
    is not a verify queue at all -- it is the case the renderer now refuses.
    """
    qpath = _queue_path(root, name=name, run_tag=run_tag)
    with open(qpath, "w", encoding="utf-8") as fh:
        json.dump(queue, fh)
    return qpath


class TestRenderAdvisor(unittest.TestCase):
    def test_invalid_queue_shapes_refuse_without_writing_any_prompts(self):
        valid = {"schema_version": 2, "run_id": "run-test", "entries": [
            {"queue_id": "a1b2c3d4e5f60001", "finding": {"id": "F-1"}}]}
        cases = [({"entries": valid["entries"]}, "has no run_id"),
                 ({"run_id": "run-test"}, "has no entries list")]
        cases.extend(({**valid, "run_id": value}, "has no run_id")
                     for value in (None, "", 1, [], {}))
        cases.extend(({**valid, "entries": value}, "has no entries list")
                     for value in (None, "entries", 1, {}))
        cases.append(({**valid, "entries": [{"finding": {}}]}, ": malformed entry None"))
        cases.extend(({**valid, "entries": [{"queue_id": value, "finding": {}}]},
                      ": malformed entry %r" % value) for value in (None, "", 0, False, [], {}))
        cases.append(({**valid, "entries": [{"queue_id": "a1b2c3d4e5f60001"}]},
                      ": malformed entry 'a1b2c3d4e5f60001'"))
        cases.extend(({**valid, "entries": [{"queue_id": "a1b2c3d4e5f60001", "finding": value}]},
                      ": malformed entry 'a1b2c3d4e5f60001'") for value in (None, [], "finding", 1))
        # #3835 gate 4: any `schema_version` but the int 2 is refused, and by name. A
        # float 2.0 is not the int 2, and 3 was written by a later version.
        other = ("is not schema_version 2 (it was written by another version); run "
                 "--emit-verify-queue again")
        cases.extend(({**valid, "schema_version": value}, other)
                     for value in (2.0, 3, 1, "2", True, None, [2]))
        cases.append(({key: value for key, value in valid.items() if key != "schema_version"},
                      other))
        for queue, reason in cases:
            with self.subTest(queue=queue), tempfile.TemporaryDirectory() as directory:
                # Under the run folder, so the shape refusal (not the review-root
                # refusal, #1767) is the one the message pins.
                qpath = _write_queue(directory, queue)
                outdir = os.path.join(directory, "prompts")
                os.mkdir(outdir)
                with self.assertRaises(ValueError) as raised:
                    dispatch.render_advisor_prompts(qpath, outdir)
                separator = "" if reason.startswith(":") else " "
                self.assertEqual(str(raised.exception), "verify queue " + qpath + separator + reason)
                self.assertEqual(os.listdir(outdir), [])
                with open(qpath, encoding="utf-8") as fh:
                    self.assertEqual(json.load(fh), queue)
        with tempfile.TemporaryDirectory() as directory:
            qpath = _write_queue(directory, valid)
            outdir = os.path.join(directory, "prompts")
            written = dispatch.render_advisor_prompts(qpath, outdir)
            self.assertEqual(written, [os.path.join(outdir, "a1b2c3d4e5f60001.md")])
            with open(written[0], encoding="utf-8") as fh:
                self.assertIn("Verification run id: run-test", fh.read())

    # 16 hex chars: shape of evidence.finding_fingerprint's output (#443).
    # Hand-picked here (rather than computed) because this class tests
    # dispatch's rendering behavior in isolation from evidence -- the
    # TestQueueIdContractWithEvidence class below wires the two together.
    QID_1 = "a1b2c3d4e5f60001"
    QID_2 = "a1b2c3d4e5f60002"

    def _queue(self, tmp):
        queue = {"version": "4.2.0", "run_id": "run-test",
             "schema_version": 2, "cut_by_max_verify": 0, "entries": [
            {"queue_id": self.QID_1, "priority": 1,
             "finding": {"id": "SEC-001", "title": "sqli", "severity": "HIGH",
                          "panel": "security", "category": "injection",
                          "location": {"file": "app.py", "line_start": 10},
                          "description": "raw query with {code_context} text"}},
            {"queue_id": self.QID_2, "priority": 3,
             "finding": {"id": "CD-002", "title": "leak", "severity": "LOW",
                          "panel": "code", "category": "correctness",
                          "location": {"file": "b.py", "line_start": 4}}},
        ]}
        return _write_queue(tmp, queue)

    def test_writes_one_prompt_per_entry(self):
        with tempfile.TemporaryDirectory() as tmp:
            qpath = self._queue(tmp)
            outdir = os.path.join(tmp, "advisor-prompts")
            written = dispatch.render_advisor_prompts(qpath, outdir)
            self.assertEqual([os.path.basename(p) for p in written],
                             [self.QID_1 + ".md", self.QID_2 + ".md"])
            with open(written[0], encoding="utf-8") as fh:
                text = fh.read()
            self.assertIn('"id": "SEC-001"', text)        # claim embedded
            self.assertIn("{code_context}", text)          # brace-safe: survives
            self.assertNotIn("{claim_json}", text)         # placeholder filled
            self.assertNotIn("---\nname:", text)           # frontmatter stripped

    # ---- #1677: the prompt's tool policy follows the HOST ------------------

    def _policy_section(self, text):
        """The `## Tool policy` paragraph render_prompt appends, alone.

        The advisor template's BODY also spells Read/Grep/Glob (it explains the
        cell confinement in Claude's vocabulary); that prose is a separate
        concern from the policy paragraph this issue is about, so the
        assertions below read only the paragraph.
        """
        return text.split("## Tool policy", 1)[1]

    def test_the_advisor_prompt_renders_the_codex_tool_surface(self):
        with tempfile.TemporaryDirectory() as tmp:
            qpath = self._queue(tmp)
            written = dispatch.render_advisor_prompts(
                qpath, os.path.join(tmp, "out"), host="codex")
            with open(written[0], encoding="utf-8") as fh:
                policy = self._policy_section(fh.read())
        self.assertIn("panopticon_scope", policy)
        self.assertIn("There is no shell.", policy)
        for absent in ("Read", "Grep", "Glob"):
            self.assertNotIn(absent, policy, absent)

    def test_the_advisor_prompt_without_a_host_is_unchanged(self):
        with tempfile.TemporaryDirectory() as tmp:
            qpath = self._queue(tmp)
            written = dispatch.render_advisor_prompts(qpath, os.path.join(tmp, "out"))
            with open(written[0], encoding="utf-8") as fh:
                policy = self._policy_section(fh.read())
        self.assertIn("Your only tools are Read, Grep, Glob.", policy)

    def test_the_cli_threads_its_host_into_the_advisor_prompts(self):
        with tempfile.TemporaryDirectory() as tmp:
            qpath = self._queue(tmp)
            outdir = os.path.join(tmp, "out")
            self.assertEqual(0, dispatch.main(
                ["--render-advisor", qpath, "--out", outdir, "--host", "codex"]))
            with open(os.path.join(outdir, self.QID_1 + ".md"), encoding="utf-8") as fh:
                self.assertIn("panopticon_scope", self._policy_section(fh.read()))

    def test_malformed_queue_fails_fast(self):
        with tempfile.TemporaryDirectory() as tmp:
            qpath = os.path.join(tmp, "bad.json")
            with open(qpath, "w", encoding="utf-8") as fh:
                fh.write("{not json")
            with self.assertRaises(ValueError):
                dispatch.render_advisor_prompts(qpath, tmp)

    def test_cli_mode(self):
        with tempfile.TemporaryDirectory() as tmp:
            qpath = self._queue(tmp)
            outdir = os.path.join(tmp, "out")
            rc = dispatch.main(["--render-advisor", qpath, "--out", outdir])
            self.assertEqual(rc, 0)
            self.assertTrue(os.path.isfile(
                os.path.join(outdir, self.QID_1 + ".md")))

    def test_non_dict_queue_fails_fast(self):
        with tempfile.TemporaryDirectory() as tmp:
            qpath = os.path.join(tmp, "array.json")
            with open(qpath, "w") as fh:
                json.dump([], fh)
            with self.assertRaises(ValueError):
                dispatch.render_advisor_prompts(qpath, tmp)

    def test_non_dict_entry_fails_fast(self):
        with tempfile.TemporaryDirectory() as tmp:
            queue = {"version": "4.0.0", "run_id": "run-test",
                     "schema_version": 2, "cut_by_max_verify": 0, "entries": [None]}
            # Under the run folder, so the refusal pinned is the entry
            # shape, not the review root (#1767).
            qpath = _write_queue(tmp, queue, name="bad-entry.json")
            with self.assertRaises(ValueError) as raised:
                dispatch.render_advisor_prompts(qpath, tmp)
            self.assertIn("malformed entry (not an object)", str(raised.exception))

    def test_unsafe_queue_id_fails_fast(self):
        # queue_id is OUR artifact (built by evidence.build_verify_queue), but
        # render_advisor_prompts validates it anyway: a corrupt/tampered queue
        # file with a path-shaped queue_id must not reach os.path.join. The
        # fingerprint contract (#443) makes the check strictly tighter than
        # before -- no separators or dots survive it at all, not just the
        # traversal-shaped ones.
        with tempfile.TemporaryDirectory() as tmp:
            queue = {"version": "4.2.0", "run_id": "run-test",
                     "schema_version": 2, "cut_by_max_verify": 0, "entries": [
                {"queue_id": "../escape", "priority": 1,
                 "finding": {"id": "SEC-001", "title": "x", "severity": "HIGH",
                              "panel": "security", "category": "injection",
                              "location": {"file": "app.py", "line_start": 1}}},
            ]}
            qpath = _write_queue(tmp, queue, name="unsafe-queue.json")
            with self.assertRaises(ValueError) as ctx:
                dispatch.render_advisor_prompts(qpath, tmp)
            self.assertIn("unsafe queue_id", str(ctx.exception))


class TestRenderAdvisorConfinement(unittest.TestCase):
    """#1767 ARC-3314534783 (run-14): the CLI renderer confines claim locations
    and pins the REVIEW root, exactly as the driver's two advisor rounds do.

    It did neither: the finding went into the claim JSON verbatim and the root
    pinned was `os.getcwd()`. An advisor's Read/Grep/Glob are unconfined, so a
    redteam target whose planted `location.file` is `../../../.ssh/id_rsa`
    steered this path out of the tree -- the #run8 ARC-F2A channel the driver
    side had already closed.
    """

    QID = "a1b2c3d4e5f60001"

    def _queue(self, root, location, **extra):
        finding = {"id": "SEC-001", "title": "sqli", "severity": "HIGH",
                   "panel": "security", "category": "injection",
                   "description": "raw query"}
        finding.update(extra)
        if location is not None:
            finding["location"] = location
        return _write_queue(root, {"version": "4.2.0", "run_id": "run-test",
                                   "schema_version": 2, "cut_by_max_verify": 0,
                                   "entries": [{"queue_id": self.QID,
                                                "priority": 1,
                                                "finding": finding}]})

    def _render(self, root, location, **kwargs):
        qpath = self._queue(root, location)
        written = dispatch.render_advisor_prompts(
            qpath, os.path.join(root, "out"), **kwargs)
        with open(written[0], encoding="utf-8") as fh:
            return fh.read()

    def test_an_escaping_claim_location_is_redacted_in_the_prompt(self):
        with tempfile.TemporaryDirectory() as tmp:
            text = self._render(tmp, {"file": "../../../.ssh/id_rsa",
                                      "line_start": 3})
        self.assertIn(claim_scope.REDACTED_CLAIM_PATH, text)
        self.assertNotIn("../../../.ssh/id_rsa", text)
        self.assertIn('"line_start": 3', text)          # siblings still there

    def test_an_absolute_claim_location_is_redacted_in_the_prompt(self):
        with tempfile.TemporaryDirectory() as tmp:
            text = self._render(tmp, {"file": "/etc/passwd"})
        self.assertIn(claim_scope.REDACTED_CLAIM_PATH, text)
        self.assertNotIn("/etc/passwd", text)

    def test_a_planted_symlink_location_is_redacted_in_the_prompt(self):
        # The committed-symlink form: lexically in-tree, resolves outside.
        with tempfile.TemporaryDirectory() as outside, \
             tempfile.TemporaryDirectory() as tmp:
            secret = os.path.join(os.path.realpath(outside), "secret.txt")
            with open(secret, "w", encoding="utf-8") as fh:
                fh.write("PRECIOUS")
            os.makedirs(os.path.join(tmp, "src"))
            os.symlink(secret, os.path.join(tmp, "src", "evil"))
            text = self._render(tmp, {"file": "src/evil", "line_start": 1})
        self.assertIn(claim_scope.REDACTED_CLAIM_PATH, text)
        self.assertNotIn("src/evil", text)

    def test_an_in_tree_claim_location_survives_verbatim(self):
        with tempfile.TemporaryDirectory() as tmp:
            text = self._render(tmp, {"file": "src/auth.py", "line_start": 9})
        self.assertIn('"file": "src/auth.py"', text)
        self.assertNotIn(claim_scope.REDACTED_CLAIM_PATH, text)

    def test_a_finding_without_a_location_renders_without_one(self):
        with tempfile.TemporaryDirectory() as tmp:
            text = self._render(tmp, None)
        self.assertNotIn('"location"', text)

    def test_the_prompt_pins_the_passed_review_root_not_the_cwd(self):
        with tempfile.TemporaryDirectory() as elsewhere, \
             tempfile.TemporaryDirectory() as tmp:
            text = self._render(tmp, {"file": "src/auth.py"},
                                review_root=elsewhere)
            self.assertIn("Repo root: %s\n" % os.path.abspath(elsewhere), text)
            self.assertNotIn("Repo root: %s\n" % os.path.abspath(os.getcwd()),
                             text)

    def test_the_review_root_defaults_to_the_queues_own_review_root(self):
        with tempfile.TemporaryDirectory() as tmp:
            text = self._render(tmp, {"file": "src/auth.py"})
            self.assertIn("Repo root: %s\n" % os.path.abspath(tmp), text)
            self.assertNotIn("Repo root: %s\n" % os.path.abspath(os.getcwd()),
                             text)

    def test_a_queue_outside_any_artifact_directory_is_refused(self):
        # Never a cwd fallback: an unresolvable root is a refusal, because a
        # wrong root points the advisor at another checkout. A REAL entry, and
        # an --out that must not exist afterwards: what makes the refusal SAFE
        # rather than merely loud is that it precedes every write, and an empty
        # queue would leave nothing to write either way.
        with tempfile.TemporaryDirectory() as tmp:
            qpath = os.path.join(tmp, "verify-queue.json")
            entry = {"queue_id": self.QID, "priority": 1,
                     "finding": {"id": "SEC-001", "title": "sqli",
                                 "severity": "HIGH", "panel": "security",
                                 "location": {"file": "src/auth.py"}}}
            with open(qpath, "w", encoding="utf-8") as fh:
                json.dump({"version": "4.2.0", "run_id": "run-test",
                           "schema_version": 2, "cut_by_max_verify": 0, "entries": [entry]}, fh)
            outdir = os.path.join(tmp, "out")
            with self.assertRaises(ValueError) as ctx:
                dispatch.render_advisor_prompts(qpath, outdir)
            self.assertFalse(os.path.exists(outdir))
        self.assertIn("review root", str(ctx.exception))
        self.assertIn("--review-root", str(ctx.exception))

    def test_a_review_root_that_is_not_a_directory_is_refused(self):
        # The override is deliberately NOT cross-checked against the queue's
        # own root -- rendering a queue copied out of its run folder is what it
        # is for -- but a root that is not on disk at all points the advisor at
        # nothing, which is the harm the unresolvable-root refusal exists for.
        with tempfile.TemporaryDirectory() as tmp:
            qpath = self._queue(tmp, {"file": "src/auth.py"})
            outdir = os.path.join(tmp, "out")
            missing = os.path.join(tmp, "no", "such", "tree")
            with self.assertRaises(ValueError) as ctx:
                dispatch.render_advisor_prompts(qpath, outdir,
                                                review_root=missing)
            self.assertFalse(os.path.exists(outdir))
        self.assertIn(missing, str(ctx.exception))
        self.assertIn("directory", str(ctx.exception))

    def test_a_review_root_that_is_not_a_directory_is_a_nonzero_cli_exit(self):
        with tempfile.TemporaryDirectory() as tmp:
            qpath = self._queue(tmp, {"file": "src/auth.py"})
            missing = os.path.join(tmp, "no", "such", "tree")
            with contextlib.redirect_stderr(io.StringIO()) as err:
                rc = dispatch.main(["--render-advisor", qpath,
                                    "--out", os.path.join(tmp, "out"),
                                    "--review-root", missing])
        self.assertEqual(rc, 1)
        self.assertIn(missing, err.getvalue())

    def test_an_unresolvable_root_is_a_nonzero_cli_exit(self):
        with tempfile.TemporaryDirectory() as tmp:
            qpath = os.path.join(tmp, "verify-queue.json")
            with open(qpath, "w", encoding="utf-8") as fh:
                json.dump({"version": "4.2.0", "run_id": "run-test",
                           "schema_version": 2, "cut_by_max_verify": 0, "entries": []}, fh)
            with contextlib.redirect_stderr(io.StringIO()) as err:
                rc = dispatch.main(["--render-advisor", qpath,
                                    "--out", os.path.join(tmp, "out")])
        self.assertEqual(rc, 1)
        self.assertIn("review root", err.getvalue())

    def test_the_cli_threads_its_review_root_into_the_prompts(self):
        with tempfile.TemporaryDirectory() as elsewhere, \
             tempfile.TemporaryDirectory() as tmp:
            qpath = self._queue(tmp, {"file": "src/auth.py"})
            outdir = os.path.join(tmp, "out")
            self.assertEqual(0, dispatch.main(
                ["--render-advisor", qpath, "--out", outdir,
                 "--review-root", elsewhere]))
            with open(os.path.join(outdir, self.QID + ".md"),
                      encoding="utf-8") as fh:
                text = fh.read()
        self.assertIn("Repo root: %s\n" % os.path.abspath(elsewhere), text)


class TestQueueIdResiduals(unittest.TestCase):
    """Round-2 parked residuals, updated for the fingerprint contract (#443).
    The old positional id's only unbounded-width component was the zero-padded
    position (`%03d` grows past 3 digits at 1000+ entries); under the new
    contract the only unbounded-width component is the collision suffix
    (evidence.build_verify_queue's `-<n>`), which can also grow past one
    digit. Non-string ids must still fail fast either way."""

    def _queue(self, tmp, entries):
        return _write_queue(tmp, {"version": "4.2.0", "run_id": "run-test",
                                  "schema_version": 2, "cut_by_max_verify": 0, "entries": entries},
                            name="q.json")

    def test_multi_digit_collision_suffix_accepted(self):
        qid = "a1b2c3d4e5f60001-10"
        with tempfile.TemporaryDirectory() as tmp:
            qpath = self._queue(tmp, [{"queue_id": qid, "priority": 1,
                                       "finding": {"id": "AB-001", "title": "t"}}])
            written = dispatch.render_advisor_prompts(qpath, os.path.join(tmp, "o"))
        self.assertEqual(os.path.basename(written[0]), qid + ".md")

    def test_non_string_queue_id_raises_valueerror(self):
        with tempfile.TemporaryDirectory() as tmp:
            qpath = self._queue(tmp, [{"queue_id": 7, "priority": 1,
                                       "finding": {"id": "AB-001"}}])
            with self.assertRaises(ValueError):
                dispatch.render_advisor_prompts(qpath, os.path.join(tmp, "o"))

    def test_trailing_newline_queue_id_rejected(self):
        # Python's `$` matches before a trailing newline as well as at end of
        # string, so an otherwise-valid id with a "\n" glued on cleared a
        # `^...$` guard and reached the "%s.md" filename interpolation. \A/\Z
        # is the anchor pair that means what this check intends.
        for qid in ("a1b2c3d4e5f60001\n", "a1b2c3d4e5f60001-10\n"):
            with tempfile.TemporaryDirectory() as tmp:
                qpath = self._queue(tmp, [{"queue_id": qid, "priority": 1,
                                           "finding": {"id": "AB-001",
                                                       "title": "t"}}])
                with self.assertRaises(ValueError) as ctx:
                    dispatch.render_advisor_prompts(qpath, os.path.join(tmp, "o"))
                self.assertIn("unsafe queue_id", str(ctx.exception))


class TestQueueIdContractWithEvidence(unittest.TestCase):
    """Wires the two ends of the queue_id contract together. #443 broke this
    silently once: evidence.build_verify_queue's id format changed (positional
    -> fingerprint) but dispatch.render_advisor_prompts's validation regex
    still expected the old shape, and no test caught it because both sides
    were only exercised against hand-written fixtures matching each module's
    own assumptions. Building the queue for real and feeding it straight into
    the render path means the two modules can't silently diverge again."""

    def _finding(self, fid, **over):
        f = {"id": fid, "severity": "HIGH", "panel": "security",
             "category": "injection", "title": "t-" + fid,
             "location": {"file": fid + ".py", "line_start": 1}}
        f.update(over)
        return f

    def test_real_build_verify_queue_output_renders(self):
        findings = [self._finding("A"), self._finding("B", severity="LOW")]
        entries, cut = evidence.build_verify_queue(findings)
        with tempfile.TemporaryDirectory() as tmp:
            qpath = _queue_path(tmp)
            evidence.write_verify_queue(entries, cut, qpath)
            written = dispatch.render_advisor_prompts(qpath, os.path.join(tmp, "o"))
        self.assertEqual(len(written), 2)
        self.assertEqual(sorted(os.path.basename(p) for p in written),
                         sorted("%s.md" % e["queue_id"] for e in entries))

    def test_real_collision_suffix_renders(self):
        # Two findings that collide in fingerprint (same panel/category/file/
        # title) still produce a queue dispatch.render_advisor_prompts accepts
        # end to end, filenames and all.
        a = self._finding("X")
        b = self._finding("Y", title=a["title"], location=dict(a["location"]))
        entries, cut = evidence.build_verify_queue([a, b])
        fp = evidence.finding_fingerprint(a)
        self.assertEqual(sorted(e["queue_id"] for e in entries),
                         sorted([fp, fp + "-1"]))                    # collision fired
        with tempfile.TemporaryDirectory() as tmp:
            qpath = _queue_path(tmp)
            evidence.write_verify_queue(entries, cut, qpath)
            written = dispatch.render_advisor_prompts(qpath, os.path.join(tmp, "o"))
        self.assertEqual(len(written), 2)


class TestKimiDefaultAgentsDir(unittest.TestCase):
    def test_kimi_registration_dir_defaults_to_user_agents(self):
        expected = os.path.join(os.path.expanduser("~"), ".kimi-code", "agents")
        self.assertEqual(dispatch._registration_dir("kimi", None), expected)

    def test_claude_registration_dir_unchanged(self):
        expected = os.path.join(os.path.expanduser("~"), ".claude", "agents")
        self.assertEqual(dispatch._registration_dir("claude", None), expected)

    def test_explicit_agents_dir_overrides_kimi_default(self):
        self.assertEqual(dispatch._registration_dir("kimi", "/custom"), "/custom")


class TestEmitHostAgents(unittest.TestCase):
    def test_claude_files_written_for_all_roles(self):
        with tempfile.TemporaryDirectory() as d:
            written = dispatch.emit_host_agents("claude", d)
            names = sorted(os.path.basename(p) for p in written)
            # #run10: the 4.x panel_review/lens_sweep shells retired with their
            # roles; the registered set is the 5.x matrix + scout + advisor --
            # and, since #1737, the setup classifier, which reads the whole
            # untrusted tree and had no shell at all.
            self.assertEqual(names, ["panopticon-advisor.md",
                                     "panopticon-domain-advisor.md",
                                     "panopticon-domain-panel.md",
                                     "panopticon-scout.md",
                                     "panopticon-setup-scan.md"])

    def test_every_claude_agent_names_its_roles_effort_in_its_frontmatter(self):
        """#3893: a session-mode run launches nothing, so the registered agent is where the
        role's effort is written. Inside the frontmatter, after `model:` where there is one."""
        import scripts.model_resolver as model_resolver
        with tempfile.TemporaryDirectory() as d:
            written = dispatch.emit_host_agents("claude", d)
            self.assertEqual(len(dispatch.ROLE_FILES), len(written))
            for role, role_file in dispatch.ROLE_FILES.items():
                path = os.path.join(d, dispatch.registered_agent_filename("claude", role_file))
                with open(path, encoding="utf-8") as fh:
                    text = fh.read()
                with self.subTest(role=role):
                    head, _fence, _body = text[4:].partition("\n---\n")
                    lines = head.splitlines()
                    effort = model_resolver.registration_config("claude", role)["effort"]
                    self.assertEqual("medium", effort)
                    self.assertEqual(1, lines.count("effort: %s" % effort), head)
                    self.assertEqual("effort: %s" % effort, lines[-1])
                    self.assertNotIn("effort:", _body)

    def test_an_effort_the_profile_misspells_is_refused_and_never_written(self):
        import scripts.model_resolver as model_resolver
        for bad in ("turbo", "ultracode", "Medium", "medium\ntools: Bash", 3):
            cfg = {"model": "claude-haiku-5-5", "effort": bad}
            with self.subTest(bad=bad), tempfile.TemporaryDirectory() as d, \
                    mock.patch.object(model_resolver, "registration_config", return_value=cfg):
                with self.assertRaisesRegex(ValueError, "emit-host-agents: claude .* effort "
                                                        "must be one of"):
                    dispatch.emit_host_agents("claude", d)
        # With no effort in the row, the agent names none: nothing is invented.
        with tempfile.TemporaryDirectory() as d, mock.patch.object(
                model_resolver, "registration_config",
                return_value={"model": "claude-haiku-5-5"}):
            (first, *_rest) = sorted(dispatch.emit_host_agents("claude", d))
            with open(first, encoding="utf-8") as fh:
                self.assertNotIn("effort:", fh.read())

    def test_claude_frontmatter_is_enforcement_shell(self):
        with tempfile.TemporaryDirectory() as d:
            dispatch.emit_host_agents("claude", d)
            with open(os.path.join(d, "panopticon-domain-panel.md"), encoding="utf-8") as fh:
                text = fh.read()
            self.assertIn("name: panopticon-domain-panel", text)
            # domain_panel holds scoped Write (#436): it self-writes its
            # out_file; the write-guard hook (Tasks 4-5) confines the write.
            self.assertIn("tools: Read, Grep, Glob, Write", text)
            self.assertIn("model: claude-sonnet-5-5", text)
            self.assertNotIn("Bash", text.split("---")[1])  # no forbidden tool in frontmatter
            body = text.split("---", 2)[2]
            self.assertIn("Follow the dispatched task", body)
            self.assertIn("Bash", body)  # charter names the forbidden list

    def test_claude_models_follow_policy(self):
        with tempfile.TemporaryDirectory() as d:
            dispatch.emit_host_agents("claude", d)
            for fname, model in (("panopticon-scout.md", "claude-haiku-5-5"),
                                 ("panopticon-advisor.md", "claude-haiku-5-5"),
                                 ("panopticon-domain-panel.md", "claude-sonnet-5-5"),
                                 ("panopticon-domain-advisor.md", "claude-opus-5-5")):
                with open(os.path.join(d, fname), encoding="utf-8") as fh:
                    self.assertIn("model: %s" % model, fh.read(), fname)

    def test_kimi_dialect_has_disallowed_tools(self):
        with tempfile.TemporaryDirectory() as d:
            dispatch.emit_host_agents("kimi", d)
            with open(os.path.join(d, "panopticon-domain-panel.md"), encoding="utf-8") as fh:
                text = fh.read()
            self.assertIn("disallowedTools:", text)
            self.assertIn("- Bash", text)

    def test_agy_dialect_emits_tools_and_tier_without_command_execution_policy(self):
        with tempfile.TemporaryDirectory() as d:
            dispatch.emit_host_agents("agy", d)
            with open(os.path.join(d, "panopticon-domain-panel.md"), encoding="utf-8") as fh:
                panel = fh.read()
            self.assertIn("name: panopticon-domain-panel", panel)
            self.assertIn("model: pro", panel)
            for tool in ("  - read_file", "  - grep_search", "  - find_by_name",
                         "  - list_dir", "  - write_file", "  - finish"):
                self.assertIn(tool, panel)
            self.assertNotIn("commandExecutionPolicy", panel)
            with open(os.path.join(d, "panopticon-scout.md"), encoding="utf-8") as fh:
                scout = fh.read()
            self.assertIn("model: flash", scout)
            self.assertNotIn("write_file", scout)
            with open(os.path.join(d, "panopticon-setup-scan.md"), encoding="utf-8") as fh:
                setup = fh.read()
            self.assertNotIn("model:", setup)

    def test_gemini_policy_shells_emit_model_metadata_per_role(self):
        with tempfile.TemporaryDirectory() as d:
            dispatch.emit_host_agents("gemini", d)
            expected = {
                "panopticon-scout.toml": "gemini-3.8-flash",
                "panopticon-advisor.toml": "gemini-3.8-flash",
                "panopticon-domain-panel.toml": "gemini-4-carbon",
                "panopticon-domain-advisor.toml": "gemini-4-carbon",
                "panopticon-setup-scan.toml": "inherit",
            }
            for fname, model in expected.items():
                with open(os.path.join(d, fname), encoding="utf-8") as fh:
                    text = fh.read()
                self.assertIn("# panopticon-model: %s\n" % model, text, fname)

    def test_codex_toml_agents_are_read_only(self):
        with tempfile.TemporaryDirectory() as d:
            written = dispatch.emit_host_agents("codex", d)
            # #run10: 4.x roles retired; #1737: setup_scan joined ROLE_FILES.
            self.assertEqual(len(written), len(dispatch.ROLE_FILES))
            self.assertTrue(all(path.endswith(".toml") for path in written))
            expected = {
                "panopticon-scout": ("gpt-6-luna", "medium"),
                "panopticon-advisor": ("gpt-6.1-sol", "high"),
                "panopticon-domain-panel": ("gpt-6.1-sol", "high"),
                "panopticon-domain-advisor": ("gpt-6.1-sol", "high"),
            }
            for name, (model, effort) in expected.items():
                with self.subTest(name=name), \
                        open(os.path.join(d, name + ".toml"), encoding="utf-8") as fh:
                    text = fh.read()
                    self.assertIn('name = "%s"' % name, text)
                    self.assertIn('model = "%s"' % model, text)
                    self.assertIn('model_reasoning_effort = "%s"' % effort, text)
                    self.assertIn('sandbox_mode = "read-only"', text)
                    self.assertIn("never execute target code", text)

    def test_codex_requires_the_panopticon_stamp_only_for_roles_that_emit_it(self):
        # #3221: advisor.md is both the single-finding advisor and the
        # tool-advisor shell. Its response schema forbids `_panopticon`, so a
        # standing instruction that demands the stamp made roughly a third of
        # real tool replies fail their first receipt check. Panel roles really
        # do emit stamped envelopes and must keep the requirement.
        with tempfile.TemporaryDirectory() as d:
            dispatch.emit_host_agents("codex", d)

            def instructions(name):
                with open(os.path.join(d, name + ".toml"), encoding="utf-8") as fh:
                    return tomllib.loads(fh.read())["developer_instructions"]

            self.assertNotIn("_panopticon", instructions("panopticon-advisor"))
            for name in ("panopticon-domain-panel", "panopticon-domain-advisor"):
                with self.subTest(name=name):
                    self.assertIn("_panopticon", instructions(name))

    def test_a_shell_format_with_no_emit_branch_refuses_by_name(self):
        # M-1: the pre-existing `else` became `elif host == "codex"`, so a host
        # given a shell_format with no branch here died on an UnboundLocalError
        # for `lines`/`fm` -- and the comment above the chain still described
        # the vanished `else`. The Gemini family PR reads that comment.
        row = dataclasses.replace(hosts.spec("codex"), name="newfamily")
        with mock.patch.dict(hosts.HOSTS, {"newfamily": row}), \
                tempfile.TemporaryDirectory() as d:
            with self.assertRaises(ValueError) as caught:
                dispatch.emit_host_agents("newfamily", d)
        self.assertIn("newfamily", str(caught.exception))
        self.assertIn("emit branch", str(caught.exception))

    def test_every_registrable_host_has_a_renderer_and_no_renderer_is_orphaned(self):
        # ARC-981076646: `_RENDERERS` replaced the if/elif chain, keyed on the
        # host name by design. The registry decides WHICH hosts register shells;
        # the table must name exactly those, so a row gaining or losing a
        # shell_format moves both in step.
        registrable = {n for n, h in hosts.HOSTS.items() if h.shell_format}
        self.assertEqual(registrable, set(dispatch._RENDERERS))

    def test_each_shell_keeps_its_byte_layout(self):
        # ARC-981076646: the renderers return a file's whole text, so the
        # separators the old write spelled inline are theirs now. A markdown
        # shell is frontmatter, ONE blank line, then the charter; a codex shell
        # ends on exactly one newline.
        for host in ("claude", "kimi", "codex", "agy"):
            with tempfile.TemporaryDirectory() as d:
                for path in dispatch.emit_host_agents(host, d):
                    with self.subTest(host=host, path=os.path.basename(path)), \
                            open(path, encoding="utf-8", newline="") as fh:
                        text = fh.read()
                    if host == "codex":
                        self.assertTrue(text.endswith("\n") and not text.endswith("\n\n"))
                    else:
                        head, sep, charter = text.partition("\n---\n\n")
                        self.assertTrue(sep and head.startswith("---\n"), text[:80])
                        self.assertTrue(charter.startswith("You are"), charter[:40])

    def test_codex_registration_has_required_transport_without_broker_path(self):
        # M-6: emission used to bake the EMITTING interpreter's sys.executable
        # and the emitting checkout's codex_read_tools.py into every shell,
        # while command() discards both and rebuilds the broker from the
        # RUNNING safety_config(). The registered file advertised a broker that
        # never launches and went stale the moment that checkout was retired.
        import sys
        import tomllib
        with tempfile.TemporaryDirectory() as d:
            for path in dispatch.emit_host_agents("codex", d):
                with self.subTest(path=path):
                    with open(path, encoding="utf-8") as fh:
                        text = fh.read()
                    server = tomllib.loads(text)["mcp_servers"]["panopticon_scope"]
                    # Native role discovery requires a complete transport even
                    # though the runner will replace it before a scoped launch.
                    self.assertEqual(server["command"], "/usr/bin/false")
                    self.assertIs(server["required"], True)
                    self.assertTrue(server["enabled_tools"])
                    self.assertNotIn(sys.executable, text)
                    self.assertNotIn("codex_read_tools.py", text)

    def test_kimi_agent_file_includes_model_preference_and_when_to_use(self):
        with tempfile.TemporaryDirectory() as d:
            paths = dispatch.emit_host_agents("kimi", d)
            # #run10: 4.x roles retired; #1737: setup_scan joined ROLE_FILES.
            self.assertEqual(len(paths), len(dispatch.ROLE_FILES))
            for p in paths:
                with open(p, encoding="utf-8") as fh:
                    content = fh.read()
                self.assertIn("whenToUse:", content)
                self.assertIn("override: false", content)
                # setup-scan is deliberately model-UNBOUND (R-F4-2), and a
                # kimi agent file says that by carrying no preference at all.
                self.assertEqual(p.endswith("panopticon-setup-scan.md"),
                                 "model_preference:" not in content)

            # role-specific preferences
            scout = os.path.join(d, "panopticon-scout.md")
            domain_advisor = os.path.join(d, "panopticon-domain-advisor.md")
            panel_review = os.path.join(d, "panopticon-domain-panel.md")
            advisor = os.path.join(d, "panopticon-advisor.md")
            with open(scout, encoding="utf-8") as fh:
                self.assertIn("model_preference: primary", fh.read())
            with open(domain_advisor, encoding="utf-8") as fh:
                self.assertIn("model_preference:", fh.read())
            with open(panel_review, encoding="utf-8") as fh:
                self.assertIn("model_preference: secondary", fh.read())
            with open(advisor, encoding="utf-8") as fh:
                self.assertIn("model_preference: secondary", fh.read())

    def test_idempotent(self):
        def _read_all(d):
            out = {}
            for p in os.listdir(d):
                with open(os.path.join(d, p), encoding="utf-8") as fh:
                    out[p] = fh.read()
            return out

        with tempfile.TemporaryDirectory() as d:
            dispatch.emit_host_agents("claude", d)
            first = _read_all(d)
            dispatch.emit_host_agents("claude", d)
            second = _read_all(d)
            self.assertEqual(first, second)

    def test_unsupported_host_fails_fast(self):
        with self.assertRaises(ValueError):
            dispatch.emit_host_agents("generic", "/tmp/x")

    def test_cli_kimi_defaults_to_kimi_agents_dir(self):
        # #1344 F2: the default lives in hosts.HOSTS, not a dispatch-module
        # global -- patch the registry row itself. Patching the old
        # dispatch.KIMI_AGENTS_DIR re-export (since deleted) was inert and let
        # a failing run write into the real ~/.kimi-code/agents.
        with tempfile.TemporaryDirectory() as d:
            patched = dataclasses.replace(hosts.HOSTS["kimi"], registration_dir=d)
            with mock.patch.dict(hosts.HOSTS, {"kimi": patched}):
                rc = dispatch.main(["--emit-host-agents", "kimi"])
            self.assertEqual(rc, 0)
            for fname in (
                "panopticon-scout.md",
                "panopticon-domain-panel.md",
                                "panopticon-advisor.md",
            ):
                self.assertTrue(
                    os.path.isfile(os.path.join(d, fname)),
                    f"missing {fname}",
                )

    def test_cli_writes_to_out(self):
        with tempfile.TemporaryDirectory() as d:
            rc = dispatch.main(["--emit-host-agents", "claude", "--out", d])
            self.assertEqual(rc, 0)
            self.assertTrue(os.path.isfile(os.path.join(d, "panopticon-scout.md")))

    def test_emission_ignores_ambient_model_env_overrides(self):
        # The advisor policy model is fixed Haiku 5.5 (#3563); set the env override to a
        # DIFFERENT value so the test still proves emission ignores the env.
        with tempfile.TemporaryDirectory() as d, \
             mock.patch.dict(os.environ, {"PANOPTICON_MODEL_ADVISOR": "opus"}):
            dispatch.emit_host_agents("claude", d)
            with open(os.path.join(d, "panopticon-advisor.md"), encoding="utf-8") as fh:
                text = fh.read()
        self.assertIn("model: claude-haiku-5-5", text)
        self.assertNotIn("model: opus", text)


def _legacy_toml_lines(values, prefix=()):
    """The pre-#1763 inline flattener, verbatim: `json.dumps` for every value
    and its own copy of the bare-key regex.

    Kept here as the oracle for the golden-equality guard below. For an ASCII
    policy the shared encoder has to agree with it line for line, which is what
    says this PR did not move the files any host already has registered.
    """
    out = []
    for key, value in values.items():
        dotted = prefix + (key,)
        if isinstance(value, dict):
            out.extend(_legacy_toml_lines(value, dotted))
        else:
            out.append("%s = %s" % (".".join(part if re.fullmatch(r"[A-Za-z0-9_-]+", part)
                                             else json.dumps(part) for part in dotted),
                                    json.dumps(value)))
    return out


class TestCodexShellsGoOutThroughTheSharedTomlEncoder(unittest.TestCase):
    """ARC-981076646 (#1763): the codex branch flattened its policy with a
    nested `emit_values` that encoded every value with a bare `json.dumps` and
    re-implemented the bare-key regex inline, duplicating `toml_values` -- the
    encoder the other host config writers (`codex_host`, `kimi_toml`) share.
    `json.dumps`'s default ASCII mode emits a non-BMP character as a surrogate
    pair, which is invalid in TOML, so one emoji in a template description
    produced a registered shell codex itself cannot parse ("Escaped character
    is not a Unicode scalar value"), and a lone surrogate went out escaped
    rather than being refused. Every description in `skill/agents/` is ASCII
    today, so the bug was one template edit away from firing.
    """

    EMOJI = "review \U0001F600 cell"
    LONE_SURROGATE = "review \ud800 cell"

    def _emit(self, description, out_dir):
        """Emit the codex shells with every template description replaced."""
        real = dispatch.load_template

        def patched(role_file):
            meta, body = real(role_file)
            # load_template hands back cached, read-only objects: copy.
            return dict(meta, description=description), body

        with mock.patch.object(dispatch, "load_template", patched):
            return dispatch.emit_host_agents("codex", out_dir)

    def test_a_non_bmp_description_emits_a_file_tomllib_can_parse(self):
        with tempfile.TemporaryDirectory() as d:
            paths = self._emit(self.EMOJI, d)
            self.assertEqual(len(paths), len(dispatch.ROLE_FILES))
            for path in paths:
                with self.subTest(path=os.path.basename(path)):
                    with open(path, encoding="utf-8") as fh:
                        text = fh.read()
                    self.assertEqual(tomllib.loads(text)["description"], self.EMOJI)

    def test_a_lone_surrogate_description_is_refused_not_escaped(self):
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(ValueError) as caught:
                self._emit(self.LONE_SURROGATE, d)
            self.assertIn("lone Unicode surrogate", str(caught.exception))
            # The encoder refuses before anything reaches the disk; a
            # UnicodeEncodeError here would mean the write choked instead.
            self.assertNotIsInstance(caught.exception, UnicodeEncodeError)
            self.assertEqual(os.listdir(d), [])

    # The first keys every codex shell emits, in the order the policy states
    # them: the re-emission oracle below walks the emitted file's own order,
    # so a flattener that re-sorted keys would agree with itself -- this pin
    # is what notices.
    LEADING_KEYS = ["approval_policy", "sandbox_mode", "web_search",
                    "check_for_update_on_startup", "history.persistence",
                    "project_doc_max_bytes"]

    def test_the_ascii_roles_emit_what_the_old_flattener_emitted(self):
        with tempfile.TemporaryDirectory() as d:
            paths = dispatch.emit_host_agents("codex", d)
            self.assertEqual(len(paths), len(dispatch.ROLE_FILES))
            for path in paths:
                with self.subTest(path=os.path.basename(path)):
                    with open(path, encoding="utf-8") as fh:
                        text = fh.read()
                    parsed = tomllib.loads(text)
                    # Every value line is `dotted.key = value`; the only
                    # comments are the launch header written before them.
                    emitted = [ln for ln in text.splitlines() if not ln.startswith("#")]
                    self.assertEqual(emitted, _legacy_toml_lines(parsed))
                    keys = [ln.split(" = ")[0] for ln in emitted]
                    self.assertEqual(keys[:len(self.LEADING_KEYS)], self.LEADING_KEYS)
                    # Re-emitting the parsed document is only a faithful oracle
                    # if each value's TYPE survived the round trip, so pin one
                    # of every shape the policy carries.
                    self.assertIsInstance(parsed["description"], str)
                    self.assertIs(parsed["check_for_update_on_startup"], False)
                    self.assertEqual(parsed["project_doc_max_bytes"], 0)
                    self.assertIsInstance(parsed["project_doc_max_bytes"], int)
                    self.assertNotIsInstance(parsed["project_doc_max_bytes"], bool)
                    tools = parsed["mcp_servers"]["panopticon_scope"]["enabled_tools"]
                    self.assertTrue(tools and all(isinstance(t, str) for t in tools))


class TestSetupScanIsARegisteredShell(unittest.TestCase):
    """#1737 (AGT-B1D): the one dispatch that reads the WHOLE untrusted tree
    used to be the only role with no registered shell, so its tool grant was
    whatever the host hands a general-purpose agent and the only restriction
    that travelled with it was prose. It is a driver role now -- every host
    that registers shells writes `panopticon-setup-scan` -- and the model
    stays UNBOUND (R-F4-2): no `model:` line, so the shell inherits the
    session's model rather than silently moving the one judgement-heavy
    one-off dispatch onto a cheaper tier.
    """

    def test_setup_scan_is_a_driver_role(self):
        self.assertEqual("setup-scan.md", dispatch.ROLE_FILES["setup_scan"])
        self.assertEqual("panopticon-setup-scan",
                         dispatch.registered_agent_name(dispatch.ROLE_FILES["setup_scan"]))

    def test_claude_shell_grants_exactly_read_grep_glob_and_binds_no_model(self):
        with tempfile.TemporaryDirectory() as d:
            dispatch.emit_host_agents("claude", d)
            path = os.path.join(d, "panopticon-setup-scan.md")
            self.assertTrue(os.path.isfile(path))
            text = open(path, encoding="utf-8").read()
        self.assertIn("name: panopticon-setup-scan", text)
        self.assertIn("tools: Read, Grep, Glob", text)
        # R-F4-2: unbound, so the session's model is what runs.
        self.assertNotIn("\nmodel:", text)

    def test_kimi_shell_grants_the_same_tools_and_binds_no_tier(self):
        with tempfile.TemporaryDirectory() as d:
            dispatch.emit_host_agents("kimi", d)
            text = open(os.path.join(d, "panopticon-setup-scan.md"),
                        encoding="utf-8").read()
        self.assertIn("name: panopticon-setup-scan", text)
        for tool in ("  - Read", "  - Grep", "  - Glob"):
            self.assertIn(tool, text)
        for tool in ("  - Bash", "  - Edit", "  - Write", "  - Agent"):
            self.assertIn(tool, text)          # the disallowedTools block
        self.assertNotIn("model_preference", text)

    def test_codex_shell_is_read_only_with_the_broker_tools_and_no_model(self):
        with tempfile.TemporaryDirectory() as d:
            dispatch.emit_host_agents("codex", d)
            text = open(os.path.join(d, "panopticon-setup-scan.toml"),
                        encoding="utf-8").read()
        self.assertIn('name = "panopticon-setup-scan"', text)
        self.assertIn('sandbox_mode = "read-only"', text)
        self.assertIn('enabled_tools = ["read_file", "search", "list_files"]', text)
        self.assertNotIn("\nmodel =", text)

    def test_generic_registers_no_shells_at_all(self):
        # The permanent unenforced fallback (owner ruling D1) has no emitter,
        # so setup-scan reaches it shell-less and ack-gated, like every other
        # role there.
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(ValueError):
                dispatch.emit_host_agents("generic", d)


class TestPruneRetiredShells(unittest.TestCase):
    """Registration was write-only, so retiring a role left a DISPATCHABLE shell
    behind on every machine that had emitted it. #1441 stopped writing
    panopticon-panel-review / panopticon-lens-sweep but did not remove them, and
    re-emitting -- the documented preflight fix for stale registration -- could
    not clear them either."""

    def _emit(self, host="claude"):
        d = tempfile.mkdtemp()
        return d, dispatch.emit_host_agents(host, d)

    def test_retired_shell_is_removed_on_reemit(self):
        d, _ = self._emit()
        for stale in ("panopticon-panel-review.md", "panopticon-lens-sweep.md"):
            with open(os.path.join(d, stale), "w", encoding="utf-8") as fh:
                fh.write("---\nname: stale\n---\n")
        with contextlib.redirect_stderr(io.StringIO()) as err:
            written = dispatch.emit_host_agents("claude", d)
        for stale in ("panopticon-panel-review.md", "panopticon-lens-sweep.md"):
            self.assertFalse(os.path.exists(os.path.join(d, stale)), stale)
            self.assertIn(stale, err.getvalue())        # announced, not silent
        # the live four survive
        self.assertEqual(sorted(os.path.basename(p) for p in written),
                         sorted(os.listdir(d)))

    def test_live_shells_survive_and_emission_is_idempotent(self):
        d, first = self._emit()
        second = dispatch.emit_host_agents("claude", d)
        self.assertEqual(sorted(first), sorted(second))
        self.assertEqual(len(second), len(dispatch.ROLE_FILES))

    def test_foreign_files_are_never_touched(self):
        # Only the panopticon- namespace, and only this host's suffix.
        d, _ = self._emit()
        keep = ["someone-elses.md", "README.md", "panopticon-notes.txt",
                "panopticon-panel-review.toml"]   # codex suffix, claude emit
        for name in keep:
            with open(os.path.join(d, name), "w", encoding="utf-8") as fh:
                fh.write("x")
        dispatch.emit_host_agents("claude", d)
        for name in keep:
            self.assertTrue(os.path.exists(os.path.join(d, name)), name)

    def test_codex_prunes_its_own_suffix(self):
        d, _ = self._emit(host="codex")
        stale = os.path.join(d, "panopticon-lens-sweep.toml")
        with open(stale, "w", encoding="utf-8") as fh:
            fh.write("name = \"stale\"\n")
        with contextlib.redirect_stderr(io.StringIO()):
            dispatch.emit_host_agents("codex", d)
        self.assertFalse(os.path.exists(stale))

    def test_unremovable_shell_is_reported_not_fatal(self):
        d, _ = self._emit()
        stale = os.path.join(d, "panopticon-lens-sweep.md")
        with open(stale, "w", encoding="utf-8") as fh:
            fh.write("x")
        with mock.patch("os.remove", side_effect=OSError("read-only fs")), \
             contextlib.redirect_stderr(io.StringIO()) as err:
            written = dispatch.emit_host_agents("claude", d)   # must not raise
        self.assertEqual(len(written), len(dispatch.ROLE_FILES))
        self.assertIn("could not remove retired shell", err.getvalue())


class TestAgentsDirIsHonoured(unittest.TestCase):
    """#1344 F1 drive-by: the flag was parsed and never read, while README
    documented it as the install override."""

    def test_emit_writes_to_the_requested_directory(self):
        with tempfile.TemporaryDirectory() as d, \
                tempfile.TemporaryDirectory() as home:
            # Pin the host default at a temp dir. Post-fix this changes
            # nothing -- `--agents-dir` wins either way. Pre-fix it is what
            # lets the RED be OBSERVED rather than reasoned, without the
            # failing run scribbling shells into the developer's real
            # ~/.claude/agents.
            #
            # #1344 F2: the default lives in hosts.HOSTS now, so patch the
            # REGISTRY ROW (as test_cli_kimi_defaults_to_kimi_agents_dir
            # does). `mock.patch.object(dispatch, "CLAUDE_AGENTS_DIR", ...)`
            # patched a re-export that `_registration_dir` stopped reading --
            # it was inert, the containment this test claims was fiction, and
            # the re-export has since been deleted. The assertion below is the
            # proof, not the patch.
            patched = dataclasses.replace(hosts.HOSTS["claude"],
                                          registration_dir=home)
            with mock.patch.dict(hosts.HOSTS, {"claude": patched}):
                self.assertEqual(home,
                                 dispatch._registration_dir("claude", None))
                rc = dispatch.main(["--emit-host-agents", "claude",
                                    "--agents-dir", d])
            self.assertEqual(0, rc)
            self.assertEqual([], os.listdir(home))   # nothing escaped there
            written = sorted(os.listdir(d))
            self.assertTrue(written, "--agents-dir was ignored")
            self.assertTrue(all(n.startswith("panopticon-") for n in written))

    def test_out_still_wins_when_both_are_given(self):
        with tempfile.TemporaryDirectory() as out, \
                tempfile.TemporaryDirectory() as agents:
            dispatch.main(["--emit-host-agents", "claude",
                           "--out", out, "--agents-dir", agents])
            self.assertTrue(os.listdir(out))
            self.assertEqual([], os.listdir(agents))


class TestARelativeCodexHomeRefusesEmission(unittest.TestCase):
    """COD-1638371699: with no directory of its own, `--emit-host-agents
    codex` wrote to `$CODEX_HOME/agents`, and a relative CODEX_HOME put that
    under whatever directory it was run from. Owner ruling 2026-09-27:
    refused, with the reason; an explicit directory still wins.

    The row is the one `CODEX_HOME=.` leaves, with its directory patched to
    `./agents` (where that value pointed before the fix), so an emission that
    ignored the refusal would write into the cwd rather than fail.
    """

    def setUp(self):
        self.cwd = self.enterContext(tempfile.TemporaryDirectory())
        self.enterContext(contextlib.chdir(self.cwd))
        _home, self.refusal = hosts.codex_home(".")
        refused = dataclasses.replace(hosts.HOSTS["codex"],
                                      registration_dir=os.path.join(".", "agents"),
                                      registration_refusal=self.refusal)
        self.enterContext(mock.patch.dict(hosts.HOSTS, {"codex": refused}))

    def test_emission_with_no_directory_refuses_and_writes_nothing(self):
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            rc = dispatch.main(["--emit-host-agents", "codex"])
        self.assertEqual(1, rc)
        self.assertEqual("dispatch: %s\n" % self.refusal, err.getvalue())
        self.assertEqual([], os.listdir(self.cwd))

    def test_an_explicit_directory_still_emits(self):
        for flag in ("--out", "--agents-dir"):
            with self.subTest(flag=flag), tempfile.TemporaryDirectory() as d, \
                    contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(0, dispatch.main(["--emit-host-agents", "codex", flag, d]))
                self.assertTrue(os.listdir(d))
        self.assertEqual([], os.listdir(self.cwd))


class TestDispatchReadsTheHostRegistry(unittest.TestCase):
    """#1344 F2: dispatch stops carrying its own idea of which hosts exist."""

    def test_registration_dir_comes_from_the_registry(self):
        for name in ("claude", "kimi", "codex", "agy", "gemini"):
            with self.subTest(host=name):
                self.assertEqual(hosts.spec(name).registration_dir,
                                 dispatch._registration_dir(name, None))

    def test_an_unknown_host_still_has_no_registration_dir(self):
        self.assertIsNone(dispatch._registration_dir("no-such-host", None))

    def test_an_explicit_dir_still_wins(self):
        self.assertEqual("/tmp/elsewhere",
                         dispatch._registration_dir("claude", "/tmp/elsewhere"))

    def test_shell_suffix_comes_from_the_registry(self):
        self.assertTrue(
            dispatch.registered_agent_filename("codex", "scout.md")
            .endswith(".toml"))
        self.assertTrue(
            dispatch.registered_agent_filename("gemini", "scout.md")
            .endswith(".toml"))
        self.assertTrue(
            dispatch.registered_agent_filename("claude", "scout.md")
            .endswith(".md"))

    def test_emit_refuses_a_host_that_registers_no_shells(self):
        # generic has no shell format (#3494 gave gemini its TOML policy shells,
        # restoring the row #1621 had retired); the refusal must name it rather
        # than raising something opaque.
        for name in ("generic",):
            with self.subTest(host=name):
                with self.assertRaises(ValueError) as caught:
                    dispatch.emit_host_agents(name, "/tmp/never-written")
                self.assertIn(name, str(caught.exception))

    def test_detect_host_returns_only_hosts_the_registry_knows(self):
        for env, expected in (({"CODEX_SANDBOX": "1"}, "codex"),
                              ({"KIMI_SESSION_ID": "x"}, "kimi"),
                              ({"CLAUDECODE": "1"}, "claude"),
                              ({"ANTIGRAVITY_CLI": "1"}, "agy"),
                              ({"GEMINI_CLI": "1"}, "gemini"),
                              ({}, "generic")):
            with self.subTest(env=env):
                with mock.patch.dict(os.environ, env, clear=True):
                    detected = dispatch._detect_host()
                self.assertEqual(expected, detected)
                self.assertIn(detected, hosts.known_hosts())

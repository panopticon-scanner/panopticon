import ast
import copy
import hashlib
import json
import os
import shutil
import tempfile
import unittest
from unittest import mock

import scripts.runners.base as base
import scripts.runners.outage as outage
import scripts.runners.schema as schema_rules
import scripts._version as version
import tests.strict_output_schema as strict_schema_rules
from tests._test_helpers import REPO_ROOT


def _published():
    """One of the schemas panopticon publishes under skill/reference/."""
    return os.path.abspath(version.reference_path("advisor-verdict-schema.json"))


#: Where a refusal may be written, and the calls that launch there: every family's
#: `run_entry`, and the batch worker that calls it (#3764).
REFUSAL_SITES = (("claude.py", "run_entry", ("self.runner",)),
                 ("codex.py", "run_entry", ("self.runner",)),
                 ("kimi.py", "run_entry", ("launcher",)),
                 ("agy.py", "run_entry", ("launcher",)),
                 ("gemini.py", "run_entry", ("launcher",)),
                 ("base.py", "iter_batch", ("self.run_entry",)))
REFUSALS = ("refused", "refuse_unregistered_agent")


def _refuses(node):
    return isinstance(node, ast.Call) and ast.unparse(node.func).split(".")[-1] in REFUSALS


def refusal_callers(source):
    """The names of the functions in `source` that call a refusal, each the innermost
    function around the call; `<module>` for a call outside any."""
    names = set()

    def visit(node, inside):
        for child in ast.iter_child_nodes(node):
            if _refuses(child):
                names.add(inside)
            visit(child, child.name if isinstance(
                child, (ast.FunctionDef, ast.AsyncFunctionDef)) else inside)

    visit(ast.parse(source), "<module>")
    return sorted(names)


def refusals_after_launch(source, function, launches):
    """The lines in `function` where a refusal is called at or after the first launch
    call, read from the AST. A function that is missing, defined twice, or holds no
    launch call is reported too: a walk that found nothing to check has checked nothing."""
    found = [node for node in ast.walk(ast.parse(source))
             if isinstance(node, ast.FunctionDef) and node.name == function]
    if len(found) != 1:
        return ["%d definitions of %s, expected exactly one" % (len(found), function)]
    calls = [node for node in ast.walk(found[0]) if isinstance(node, ast.Call)]
    launched = [node.lineno for node in calls if ast.unparse(node.func) in launches]
    if not launched:
        return ["no launch call in %s" % function]
    return sorted(node.lineno for node in calls
                  if _refuses(node) and node.lineno >= min(launched))

class TestTheOutputSchemaSeam(unittest.TestCase):
    """D10 ruling 3: ONE optional class attribute (docs/FAMILY-PR-GUARDRAILS.md
    section 3). A family whose CLI takes a constrained-output schema names its
    flag; a family that leaves it empty is unaffected."""

    def test_the_contract_declares_it_empty(self):
        self.assertEqual((), base.HostRunner.OUTPUT_SCHEMA_FLAG)

        class Bare(base.HostRunner):
            host = "bare"
        self.assertEqual((), Bare().OUTPUT_SCHEMA_FLAG)
        self.assertEqual([], schema_rules.schema_argv(Bare().OUTPUT_SCHEMA_FLAG,
                                              {"output_schema": _published()}))

    def test_a_declared_flag_takes_the_entrys_published_schema(self):
        self.assertEqual(["--x", _published()],
                         schema_rules.schema_argv(("--x",), {"output_schema": _published()}))

    def test_an_entry_naming_no_schema_gets_no_flag(self):
        for entry in ({}, {"output_schema": None}, {"output_schema": ""}, None):
            with self.subTest(entry=entry):
                self.assertEqual([], schema_rules.schema_argv(("--x",), entry))

    def test_a_path_outside_the_published_reference_dir_is_refused(self):
        # The entry travels through `.panopticon/dispatch-request.json`, inside
        # the reviewed tree. Nothing else on the argv is a path the target
        # could have named, and this one must not become the exception: only
        # the schemas panopticon publishes are ever passed to a host CLI.
        for path in ("/etc/passwd", os.path.join(os.path.dirname(_published()), "nope.json"),
                     os.path.join(os.path.dirname(_published()), os.pardir, "SKILL.md")):
            with self.subTest(path=path):
                self.assertEqual([], schema_rules.schema_argv(("--x",), {"output_schema": path}))

    def test_inline_hands_the_cli_the_schema_text_not_its_path(self):
        # MEASURED 2026-09-20 on claude 2.1.276: `--json-schema <schema>` takes
        # the JSON itself ("--json-schema is not valid JSON: JSON Parse error:
        # Unrecognized token '/'" on a path), while codex's `--output-schema
        # <FILE>` takes a path. Run 14 burned 3 x 103 tool-verify launches on
        # the path form before the driver gave up.
        argv = schema_rules.schema_argv(("--x",), {"output_schema": _published()}, inline=True)
        self.assertEqual("--x", argv[0])
        self.assertEqual(2, len(argv))
        self.assertNotEqual(_published(), argv[1])
        with open(_published(), encoding="utf-8") as fh:
            self.assertEqual(json.load(fh), json.loads(argv[1]))
        self.assertNotIn("\n", argv[1])

    def test_inline_still_refuses_an_unpublished_path(self):
        self.assertEqual([], schema_rules.schema_argv(("--x",), {"output_schema": "/etc/passwd"},
                                              inline=True))

    def test_inline_schema_applies_the_containment_rule_itself(self):
        # Not only via schema_argv: a helper that opened whatever it was handed
        # would turn the one target-chosen argv value into an arbitrary-file
        # read that reaches the CLI (review round 1, item 1).
        self.assertIsNone(schema_rules.inline_schema("/etc/passwd"))
        self.assertIsNone(schema_rules.inline_schema(None))
        self.assertIsNotNone(schema_rules.inline_schema(_published()))

    def test_inline_refuses_a_published_file_too_large_for_one_argv_token(self):
        # skill/reference/ also publishes ocrdb-0.7.0.json (~590 KB compacted),
        # over Linux MAX_ARG_STRLEN: execve would answer E2BIG and the runner
        # would burn three launches per entry -- the run-14 failure mode by a
        # second road (review round 1, item 2).
        self.assertLess(0, schema_rules.INLINE_SCHEMA_MAX)
        tmp = tempfile.mkdtemp()
        try:
            big = os.path.join(tmp, "big-schema.json")
            with open(big, "w", encoding="utf-8") as fh:
                json.dump({"type": "object", "pad": "x" * (schema_rules.INLINE_SCHEMA_MAX + 1)}, fh)
            with mock.patch.object(schema_rules.version, "reference_path", return_value=tmp):
                self.assertIsNone(schema_rules.inline_schema(big))
                self.assertEqual([], schema_rules.schema_argv(("--x",), {"output_schema": big},
                                                      inline=True))
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
        published = os.path.join(os.path.dirname(_published()), "ocrdb-0.7.0.json")
        # #3856: unconditional. Under `if os.path.isfile`, a bundle renamed by a bump
        # turned this check off without a word.
        self.assertTrue(os.path.isfile(published), published)
        self.assertIsNone(schema_rules.inline_schema(published))

    def test_inline_treats_an_unparsable_published_file_as_no_schema(self):
        # The persist layer validates the reply against the schema either way;
        # a launch without the flag is the fail-safe, a launch the CLI refuses
        # is three burned attempts per entry.
        tmp = tempfile.mkdtemp()
        try:
            bad = os.path.join(tmp, "broken-schema.json")
            with open(bad, "w", encoding="utf-8") as fh:
                fh.write("{not json")
            with mock.patch.object(schema_rules.version, "reference_path", return_value=tmp):
                self.assertEqual([], schema_rules.schema_argv(("--x",), {"output_schema": bad},
                                                      inline=True))
                # The path form is untouched: it hands over the (resolved)
                # file and lets the CLI be the one to choke on it.
                self.assertEqual(["--x", os.path.realpath(bad)],
                                 schema_rules.schema_argv(("--x",), {"output_schema": bad}))
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_strict_output_compatibility_checks_every_object_shape(self):
        valid = {
            "$schema": "http://json-schema.org/draft-07/schema#",
            "type": "object",
            "properties": {
                "ok": {"type": "boolean"},
                "nested": {
                    "type": "object",
                    "properties": {"value": {"type": "string"}},
                    "required": ["value"],
                    "additionalProperties": False,
                },
            },
            "required": ["ok", "nested"],
            "additionalProperties": False,
        }
        tmp = tempfile.mkdtemp()
        try:
            path = os.path.join(tmp, "strict.json")
            with mock.patch.object(schema_rules.version, "reference_path", return_value=tmp):
                with open(path, "w", encoding="utf-8") as fh:
                    json.dump(valid, fh)
                self.assertEqual(os.path.realpath(path),
                                 strict_schema_rules.strict_output_schema(path))

                definitions = copy.deepcopy(valid)
                definitions["properties"]["ok"] = {"type": "string", "format": "email"}
                definitions["properties"]["nested"] = {
                    "anyOf": [
                        {"$ref": "#/$defs/detail"},
                        {"type": "null"},
                    ],
                }
                definitions["$defs"] = {
                    "detail": copy.deepcopy(valid["properties"]["nested"]),
                }
                with open(path, "w", encoding="utf-8") as fh:
                    json.dump(definitions, fh)
                self.assertEqual(os.path.realpath(path),
                                 strict_schema_rules.strict_output_schema(path))

                legacy_definitions = copy.deepcopy(definitions)
                legacy_definitions["definitions"] = legacy_definitions.pop("$defs")
                legacy_definitions["properties"]["nested"]["anyOf"][0]["$ref"] = (
                    "#/definitions/detail")
                with open(path, "w", encoding="utf-8") as fh:
                    json.dump(legacy_definitions, fh)
                self.assertIsNone(strict_schema_rules.strict_output_schema(path))

                mutations = []
                no_dialect = copy.deepcopy(valid)
                no_dialect.pop("$schema")
                mutations.append(no_dialect)
                top_required = copy.deepcopy(valid)
                top_required["required"].remove("nested")
                mutations.append(top_required)
                nested_required = copy.deepcopy(valid)
                nested_required["properties"]["nested"]["required"] = []
                mutations.append(nested_required)
                nested_open = copy.deepcopy(valid)
                nested_open["properties"]["nested"].pop("additionalProperties")
                mutations.append(nested_open)
                no_properties = copy.deepcopy(valid)
                no_properties["properties"]["nested"] = {"type": ["object", "null"]}
                mutations.append(no_properties)
                missing_object_type = copy.deepcopy(valid)
                missing_object_type["properties"]["nested"].pop("type")
                mutations.append(missing_object_type)
                mutations.append({"$schema": valid["$schema"], "type": "array",
                                  "items": {"type": "string"}})
                mutations.append({"$schema": valid["$schema"],
                                  "anyOf": [{k: copy.deepcopy(v) for k, v in valid.items()
                                             if k != "$schema"}]})
                unsupported_dialect = copy.deepcopy(valid)
                unsupported_dialect["$schema"] = "https://example.invalid/schema"
                mutations.append(unsupported_dialect)
                for keyword in ("allOf", "oneOf", "not", "dependentRequired",
                                "dependentSchemas", "if", "then", "else"):
                    unsupported = copy.deepcopy(valid)
                    unsupported["properties"]["ok"][keyword] = {}
                    mutations.append(unsupported)
                unsupported_array = copy.deepcopy(valid)
                unsupported_array["properties"]["ok"] = {
                    "type": "array",
                    "items": {"type": "boolean"},
                    "uniqueItems": True,
                }
                mutations.append(unsupported_array)
                malformed_array = copy.deepcopy(valid)
                malformed_array["properties"]["ok"] = {
                    "type": "array",
                    "items": {"type": "boolean"},
                    "minItems": "one",
                }
                mutations.append(malformed_array)
                unsupported_format = copy.deepcopy(valid)
                unsupported_format["properties"]["ok"] = {
                    "type": "string",
                    "format": "panopticon-private-format",
                }
                mutations.append(unsupported_format)
                misplaced_constraint = copy.deepcopy(valid)
                misplaced_constraint["properties"]["ok"] = {
                    "type": "string",
                    "minItems": 1,
                }
                mutations.append(misplaced_constraint)
                external_ref = copy.deepcopy(valid)
                external_ref["properties"]["ok"] = {"$ref": "other.json"}
                mutations.append(external_ref)
                dangling_ref = copy.deepcopy(valid)
                dangling_ref["properties"]["ok"] = {"$ref": "#/$defs/missing"}
                mutations.append(dangling_ref)
                for body in mutations:
                    with self.subTest(body=body):
                        with open(path, "w", encoding="utf-8") as fh:
                            json.dump(body, fh)
                        self.assertIsNone(strict_schema_rules.strict_output_schema(path))

                with open(path, "w", encoding="utf-8") as fh:
                    fh.write("{not json")
                self.assertIsNone(strict_schema_rules.strict_output_schema(path))
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_strict_output_compatibility_refuses_each_rule_in_isolation(self):
        """#2923 C: each provider rule has a counterexample of its own."""
        dialect = "http://json-schema.org/draft-07/schema#"

        def obj(**properties):
            return {"type": "object", "properties": properties,
                    "required": sorted(properties), "additionalProperties": False}

        def root(**properties):
            return {"$schema": dialect, **obj(**properties)}

        def prop(schema):
            return root(ok=schema)

        def defs(member):
            body = prop({"$ref": "#/$defs/detail"})
            body["$defs"] = {"detail": member}
            return body

        control = root(ok={"type": "boolean"})
        wrong_required = root(a={"type": "string"}, b={"type": "string"})
        wrong_required["required"] = ["a", "c"]
        no_required = root(a={"type": "string"})
        no_required.pop("required")
        root_any_of = copy.deepcopy(control)
        root_any_of["anyOf"] = [obj(ok={"type": "boolean"})]
        nonlocal_ref = prop({"$ref": "a/$defs/detail"})
        nonlocal_ref["$defs"] = {"detail": {"type": "string"}}
        refused = {
            "required names differ": wrong_required,
            "duplicate required in defs": defs({
                "type": "object", "properties": {"a": {"type": "string"}},
                "required": ["a", "a"], "additionalProperties": False}),
            "object without required": no_required,
            "root is not an object": {
                "$schema": dialect, "type": "array", "items": {"type": "string"}},
            "anyOf beside object root": root_any_of,
            "nested schema dialect": prop({"type": "string", "$schema": dialect}),
            "number rule on string": prop({"type": "string", "minimum": 1}),
            "resolving ref without hash prefix": nonlocal_ref,
            "required on string": prop({"type": "string", "required": ["x"]}),
            "non-strict defs member": defs({
                "type": "object", "properties": {"a": {"type": "string"}},
                "required": ["a"]}),
            "non-strict anyOf member": prop({"anyOf": [{
                "type": "object", "properties": {"a": {"type": "string"}},
                "required": ["a"]}, {"type": "null"}]}),
            "non-strict array items": prop({"type": "array", "items": {
                "type": "object", "properties": {"a": {"type": "string"}},
                "required": ["a"]}}),
            "array without items": prop({"type": "array"}),
            "untyped node": prop({"description": "no type, ref, or anyOf"}),
            "properties on string": prop({
                "type": "string", "properties": {"a": {"type": "string"}}}),
            "unknown type in defs": defs({"type": "file"}),
            "duplicate type in defs": defs({"type": ["string", "string"]}),
            "defs is not an object": {**control, "$defs": []},
            "empty anyOf in defs": defs({"anyOf": []}),
            "large enum": prop({
                "type": "string",
                "enum": ["v%03d-%s" % (i, "x" * 60) for i in range(300)]}),
        }
        tmp = tempfile.mkdtemp()
        try:
            path = os.path.join(tmp, "strict.json")
            with mock.patch.object(schema_rules.version, "reference_path", return_value=tmp):
                with open(path, "w", encoding="utf-8") as fh:
                    json.dump(control, fh)
                self.assertEqual(os.path.realpath(path),
                                 strict_schema_rules.strict_output_schema(path))
                for name, body in refused.items():
                    with self.subTest(rule=name):
                        with open(path, "w", encoding="utf-8") as fh:
                            json.dump(body, fh)
                        self.assertIsNone(strict_schema_rules.strict_output_schema(path))
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_strict_output_compatibility_enforces_provider_size_limits(self):
        body = {
            "$schema": "http://json-schema.org/draft-07/schema#",
            "type": "object",
            "properties": {"value": {"type": "string", "enum": ["aa", "b"]}},
            "required": ["value"],
            "additionalProperties": False,
        }
        tmp = tempfile.mkdtemp()
        try:
            path = os.path.join(tmp, "strict.json")
            with open(path, "w", encoding="utf-8") as fh:
                json.dump(body, fh)
            with mock.patch.object(schema_rules.version, "reference_path", return_value=tmp):
                for name, limit in (("_STRICT_MAX_PROPERTIES", 0),
                                    ("_STRICT_MAX_DEPTH", 1),
                                    ("_STRICT_MAX_TEXT", 1),
                                    ("_STRICT_MAX_ENUM_VALUES", 0)):
                    with self.subTest(limit=name), mock.patch.object(
                            strict_schema_rules, name, limit):
                        self.assertIsNone(strict_schema_rules.strict_output_schema(path))
                with mock.patch.object(strict_schema_rules, "_STRICT_LARGE_ENUM_COUNT", 1), \
                        mock.patch.object(strict_schema_rules, "_STRICT_LARGE_ENUM_TEXT", 1):
                    self.assertIsNone(strict_schema_rules.strict_output_schema(path))
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


class TestTheSchemaSnapshotBoundary(unittest.TestCase):
    """#3958 T4a: the argv boundary admits one more directory -- the private,
    content-addressed `$PANOPTICON_STATE_DIR/schemas` -- and nothing in it but an intact
    snapshot named for its own sha256. The published-reference rule is unchanged."""

    BASE = "review-cell-generation-schema.json"

    def setUp(self):
        self.state = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.state, ignore_errors=True)
        patcher = mock.patch.dict(os.environ, {"PANOPTICON_STATE_DIR": self.state})
        patcher.start()
        self.addCleanup(patcher.stop)
        self.published = os.path.abspath(version.reference_path(self.BASE))
        with open(self.published, "rb") as stream:
            self.data = stream.read()
        self.digest = hashlib.sha256(self.data).hexdigest()

    def _snapshot(self):
        made = schema_rules.snapshot_schema(self.published)
        self.assertIsNotNone(made)
        return made

    def _refused(self, path):
        self.assertIsNone(schema_rules.admitted_snapshot(path))
        self.assertIsNone(schema_rules.published_schema(path))
        self.assertEqual([], schema_rules.schema_argv(("--output-schema",),
                                                      {"output_schema": path}))

    def test_derived_bytes_are_stored_under_the_same_boundary(self):
        # #3961: the loop's pinned projections go through the one writer snapshots use.
        data = b'{"type":"object","title":"pinned"}'
        path, digest = schema_rules.store_snapshot(data)
        self.assertEqual(hashlib.sha256(data).hexdigest(), digest)
        self.assertEqual(path, schema_rules.admitted_snapshot(path))
        self.assertEqual(data, schema_rules.snapshot_bytes(path))
        self.assertEqual(0o400, os.stat(path).st_mode & 0o777)
        self.assertEqual((path, digest), schema_rules.store_snapshot(data))   # reused
        self.assertIsNone(schema_rules.store_snapshot(b" " * (schema_rules.INLINE_SCHEMA_MAX + 1)))
        self.assertIsNotNone(schema_rules.store_snapshot(b" " * schema_rules.INLINE_SCHEMA_MAX))
        for wrong in (None, "{}", bytearray(b"{}")):
            self.assertIsNone(schema_rules.store_snapshot(wrong), wrong)
        self.assertIsNone(schema_rules.snapshot_bytes(self.published))     # not a snapshot

    def test_a_snapshot_is_the_published_bytes_named_by_their_digest(self):
        path, digest = self._snapshot()
        self.assertEqual(self.digest, digest)
        self.assertEqual(os.path.join(schema_rules.snapshot_dir(), digest + ".json"), path)
        with open(path, "rb") as stream:
            self.assertEqual(self.data, stream.read())
        self.assertEqual(0o400, os.stat(path).st_mode & 0o777)
        self.assertEqual(0o700, os.stat(schema_rules.snapshot_dir()).st_mode & 0o777)
        self.assertEqual(path, schema_rules.published_schema(path))
        self.assertEqual(["--output-schema", path],
                         schema_rules.schema_argv(("--output-schema",), {"output_schema": path}))
        self.assertEqual((path, digest), self._snapshot())           # reused, not rewritten
        self.assertEqual([digest + ".json"], os.listdir(schema_rules.snapshot_dir()))

    def test_the_boundary_is_checked_before_any_read(self):
        outside = os.path.join(self.state, "outside.json")
        with open(outside, "wb") as stream:
            stream.write(self.data)
        with mock.patch.object(schema_rules, "_bounded_bytes",
                               side_effect=AssertionError("read before the boundary")):
            self.assertIsNone(schema_rules.snapshot_schema(outside))
        self.assertFalse(os.path.exists(schema_rules.snapshot_dir()))

    def test_a_symlinked_snapshot_is_refused(self):
        path, digest = self._snapshot()
        real = os.path.join(self.state, "elsewhere.json")
        shutil.copyfile(path, real)
        os.unlink(path)
        os.symlink(real, path)
        self._refused(path)
        # ... and snapshotting again refuses it rather than replacing it.
        self.assertIsNone(schema_rules.snapshot_schema(self.published))
        self.assertTrue(os.path.islink(path))

    def test_a_symlinked_snapshot_directory_is_refused(self):
        private = os.path.join(self.state, "private")
        os.mkdir(private, 0o700)
        os.symlink(private, os.path.join(self.state, schema_rules.SNAPSHOT_DIRNAME))
        name = self.digest + ".json"
        with open(os.path.join(private, name), "wb") as stream:
            stream.write(self.data)
        for path in (os.path.join(self.state, schema_rules.SNAPSHOT_DIRNAME, name),
                     os.path.join(private, name)):
            with self.subTest(path=path):
                self._refused(path)
        self.assertIsNone(schema_rules.snapshot_schema(self.published))

    def test_a_wrong_hash_name_is_refused(self):
        path, _digest = self._snapshot()
        # On a case-insensitive filesystem (macOS) the case variants ARE the snapshot.
        folds_case = os.path.exists(os.path.join(schema_rules.snapshot_dir(),
                                                 self.digest.upper() + ".JSON"))
        for name in ("0" * 64 + ".json", self.digest.upper() + ".json",
                     self.digest + ".JSON", self.digest[:63] + ".json", "x.json"):
            if folds_case and name.lower() == os.path.basename(path):
                continue
            with self.subTest(name=name):
                other = os.path.join(schema_rules.snapshot_dir(), name)
                shutil.copyfile(path, other)
                self._refused(other)
                if name != "0" * 64 + ".json":
                    # Refused by its name alone: a file named like no snapshot is never read.
                    with mock.patch.object(schema_rules, "_bounded_bytes",
                                           side_effect=AssertionError("read a misnamed file")):
                        self.assertIsNone(schema_rules.admitted_snapshot(other))
                os.unlink(other)

    def test_an_existing_snapshot_with_other_bytes_is_refused_and_kept(self):
        root = schema_rules.snapshot_dir()
        os.makedirs(root, 0o700)
        target = os.path.join(root, self.digest + ".json")
        with open(target, "wb") as stream:
            stream.write(b'{"type": "object"}')
        os.chmod(target, 0o400)
        self.assertIsNone(schema_rules.snapshot_schema(self.published))
        with open(target, "rb") as stream:
            self.assertEqual(b'{"type": "object"}', stream.read())
        self._refused(target)

    def test_only_the_canonical_spelling_is_admitted(self):
        # #3958 review: the check, the read and the argv must name one file. `lnk/..`
        # normalizes to the right spelling, but the OS resolves `lnk` first.
        path, digest = self._snapshot()
        name = digest + ".json"
        outside = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, outside, ignore_errors=True)
        os.makedirs(os.path.join(outside, "sub"))
        os.makedirs(os.path.join(outside, schema_rules.SNAPSHOT_DIRNAME), 0o700)
        shutil.copyfile(path, os.path.join(outside, schema_rules.SNAPSHOT_DIRNAME, name))
        os.symlink(os.path.join(outside, "sub"), os.path.join(self.state, "lnk"))
        root = schema_rules.snapshot_dir()
        for spelling in (os.path.join(self.state, "lnk", "..", schema_rules.SNAPSHOT_DIRNAME, name),
                         os.path.join(root, ".", name),
                         root + "//" + name,
                         os.path.join(root, "..", schema_rules.SNAPSHOT_DIRNAME, name)):
            with self.subTest(spelling=spelling):
                self._refused(spelling)
        os.unlink(path)                       # the lnk/.. case must not lean on this file
        self._refused(os.path.join(self.state, "lnk", "..", schema_rules.SNAPSHOT_DIRNAME, name))

    def test_a_short_write_still_makes_a_whole_snapshot(self):
        real_write = os.write
        with mock.patch.object(schema_rules.os, "write",
                               side_effect=lambda fd, data: real_write(fd, bytes(data[:7]))):
            path, digest = self._snapshot()
        self.assertEqual(path, schema_rules.admitted_snapshot(path))
        with open(path, "rb") as stream:
            self.assertEqual(self.data, stream.read())

    def test_a_write_that_makes_no_progress_leaves_no_snapshot(self):
        with mock.patch.object(schema_rules.os, "write", return_value=0):
            self.assertIsNone(schema_rules.snapshot_schema(self.published))
        self.assertEqual([], os.listdir(schema_rules.snapshot_dir()))

    def test_a_loose_or_foreign_directory_is_refused(self):
        path, _digest = self._snapshot()
        for mode in (0o750, 0o705, 0o770):
            with self.subTest(mode=oct(mode)):
                os.chmod(schema_rules.snapshot_dir(), mode)
                self._refused(path)
                self.assertIsNone(schema_rules.snapshot_schema(self.published))
        os.chmod(schema_rules.snapshot_dir(), 0o700)
        self.assertEqual(path, schema_rules.admitted_snapshot(path))
        with mock.patch.object(schema_rules.os, "getuid", return_value=os.getuid() + 1):
            self._refused(path)

    def test_a_valid_name_outside_the_directory_is_refused(self):
        path, digest = self._snapshot()
        for where in (self.state, os.path.join(self.state, "schemas-other"),
                      os.path.join(schema_rules.snapshot_dir(), "nested")):
            with self.subTest(where=where):
                os.makedirs(where, 0o700, exist_ok=True)
                os.chmod(where, 0o700)
                other = os.path.join(where, digest + ".json")
                shutil.copyfile(path, other)
                self._refused(other)
        self._refused(os.path.join(schema_rules.snapshot_dir(), "..", schema_rules.SNAPSHOT_DIRNAME,
                                   "nested", digest + ".json"))
        self._refused(digest + ".json")                              # relative

    def test_an_oversized_or_irregular_file_is_refused(self):
        root = schema_rules.snapshot_dir()
        os.makedirs(root, 0o700)
        big = b" " * (schema_rules.INLINE_SCHEMA_MAX + 1)
        path = os.path.join(root, hashlib.sha256(big).hexdigest() + ".json")
        with open(path, "wb") as stream:
            stream.write(big)
        self._refused(path)
        fifo = os.path.join(root, hashlib.sha256(b"").hexdigest() + ".json")
        os.mkfifo(fifo, 0o600)
        self._refused(fifo)

    def test_the_published_reference_rule_is_unchanged(self):
        self.assertEqual(os.path.realpath(self.published),
                         schema_rules.published_schema(self.published))
        stray = os.path.join(self.state, "stray.json")
        with open(stray, "wb") as stream:
            stream.write(self.data)
        self.assertIsNone(schema_rules.published_schema(stray))

    def test_the_codex_argv_check_uses_the_same_rule(self):
        import scripts.codex_host as codex_host
        path, _digest = self._snapshot()
        with mock.patch.object(schema_rules, "published_schema",
                               wraps=schema_rules.published_schema) as rule:
            with self.assertRaisesRegex(ValueError, "output schema"):
                codex_host.validate_command(["codex", "exec", codex_host.SCHEMA_FLAG,
                                             "/etc/passwd"], {}, ".")
            self.assertIn(mock.call("/etc/passwd"), rule.call_args_list)
            # An intact snapshot passes that check (whatever the argv's other checks say).
            try:
                codex_host.validate_command(["codex", "exec", codex_host.SCHEMA_FLAG, path],
                                            {}, ".")
            except ValueError as exc:
                self.assertNotIn("output schema", str(exc))
            self.assertIn(mock.call(path), rule.call_args_list)


class TestTheRegisteredAgentAllowlist(unittest.TestCase):
    """#1720: `entry["agent"]` arrives through
    `.panopticon/dispatch-request.json`, a file inside the REVIEWED TREE, and
    every family puts it on a launch's argv (kimi joins it into a filesystem
    path). The allowlist is the same containment idea `schema.published_schema`
    applies to the one other entry-derived argv value -- and it is DERIVED
    from `dispatch.ROLE_FILES`, so a role added or renamed there cannot leave
    a second, stale spelling here.
    """

    def test_the_allowlist_is_exactly_the_four_dispatch_role_shells(self):
        import scripts.dispatch as dispatch
        self.assertEqual(
            base.REGISTERED_AGENT_NAMES,
            frozenset(dispatch.registered_agent_name(role_file)
                      for role_file in dispatch.ROLE_FILES.values()))
        self.assertIn("panopticon-scout", base.REGISTERED_AGENT_NAMES)

    def test_registered_agent_answers_the_name_or_none(self):
        self.assertEqual("panopticon-scout",
                         base.registered_agent({"agent": "panopticon-scout"}))
        for value in ("panopticon-scout-evil", "../../tmp/evil", "/tmp/x", "", None, 7):
            self.assertIsNone(base.registered_agent({"agent": value}), value)
        self.assertIsNone(base.registered_agent({}))
        self.assertIsNone(base.registered_agent(None))

    def test_an_unhashable_agent_is_answered_none_and_never_raises(self):
        # Fix round 1, item 1. The request is JSON from inside the reviewed
        # tree, so `agent` can perfectly well be an array or an object --
        # and `value in <frozenset>` on one raises `TypeError: unhashable
        # type`, straight out of `run_entry`, which never raises (spec 4.4).
        # A type check that only a str reaches, before the membership test.
        for value in ([], {}, {"a": {"b": "panopticon-scout"}},
                      ["panopticon-scout"], set()):
            self.assertIsNone(base.registered_agent({"agent": value}), repr(value))

    def test_the_refusal_names_the_value_and_never_downgrades(self):
        result = base.refuse_unregistered_agent({"id": "review-app-SEC",
                                                 "agent": "../../tmp/evil"})
        self.assertFalse(result.ok)
        self.assertEqual("review-app-SEC", result.entry_id)
        self.assertIn("not a registered panopticon shell", result.error)
        self.assertIn(repr("../../tmp/evil"), result.error)

    def test_no_refusal_follows_a_launch(self):
        """#3706 seat review at 4d3ff8db. `refused` says an entry never launched, and
        the ledger then leaves its row out of the unmeasured count. Used after the
        launch call it would take a real unmeasured launch out of that count, and the
        total would read exact. So in every family's `run_entry`, and in the batch
        worker that calls it, each refusal comes before the launch."""
        found = {}
        for relative, function, launches in REFUSAL_SITES:
            with open(os.path.join(REPO_ROOT, "skill", "scripts", "runners", relative),
                      encoding="utf-8") as fh:
                found[relative] = refusals_after_launch(fh.read(), function, launches)
        self.assertEqual({relative: [] for relative, _function, _launches in REFUSAL_SITES},
                         found, "a refusal at or after the launch call: use RunResult.failed "
                                "there, which is counted as unmeasured")
        # A helper `run_entry` calls after the launch (a family's envelope parser, say) is
        # after the launch too, wherever its lines are. So a refusal is written in
        # `run_entry` itself, or in the one shared refusal `run_entry` returns.
        runners = os.path.join(REPO_ROOT, "skill", "scripts", "runners")
        callers = {}
        for name in sorted(os.listdir(runners)):
            if name.endswith(".py"):
                with open(os.path.join(runners, name), encoding="utf-8") as fh:
                    callers[name] = refusal_callers(fh.read())
        self.assertEqual(
            dict({"base.py": ["refuse_oversized_prompt", "refuse_unregistered_agent"]},
                 **{relative: ["run_entry"] for relative, function, _launches in REFUSAL_SITES
                    if function == "run_entry"}),
            {name: where for name, where in callers.items() if where})

    def test_only_refused_says_an_entry_never_launched(self):
        """The rule above reads the calls to `refused`. It would be empty if any other
        call could clear `launched`, so none does: in the runners package the keyword
        appears once, inside `RunResult.refused`."""
        runners = os.path.join(REPO_ROOT, "skill", "scripts", "runners")
        found = []
        for name in sorted(os.listdir(runners)):
            if not name.endswith(".py"):
                continue
            with open(os.path.join(runners, name), encoding="utf-8") as fh:
                tree = ast.parse(fh.read())
            for function in ast.walk(tree):
                if isinstance(function, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    found += [(name, function.name) for node in ast.walk(function)
                              if isinstance(node, ast.Call)
                              and any(keyword.arg == "launched" or keyword.arg is None
                                      and "launched" in ast.unparse(keyword.value)
                                      for keyword in node.keywords)]
                    # ...and nothing assigns it on a result it was handed.
                    found += [(name, function.name) for node in ast.walk(function)
                              if isinstance(node, ast.Attribute) and node.attr == "launched"
                              and isinstance(node.ctx, ast.Store)]
        self.assertEqual([("base.py", "refused")], found)
        with self.assertRaises(TypeError):
            base.RunResult.failed("e", "x", launched=False)

    def test_the_refusal_detector_sees_one_after_a_launch(self):
        before = ("class Runner:\n    def run_entry(self, entry, env):\n"
                  "        if bad:\n            return base.RunResult.refused(1, 'x')\n"
                  "        if worse:\n            return base.refuse_unregistered_agent(entry)\n"
                  "        try:\n            proc = launcher(cmd)\n"
                  "        except OSError as exc:\n            return base.RunResult.failed(1, exc)\n"
                  "        return parse(proc)\n")
        self.assertEqual([], refusals_after_launch(before, "run_entry", ("launcher",)))
        for late in ("return base.RunResult.refused(1, exc)",
                     "return RunResult.refused(1, exc)",
                     "return base.refuse_unregistered_agent(entry)",
                     "result = cls.refused(1, exc)"):
            after = before.replace("return base.RunResult.failed(1, exc)", late)
            self.assertEqual([10], refusals_after_launch(after, "run_entry", ("launcher",)), late)
        # On the launch's own line counts as after it.
        same_line = before.replace("proc = launcher(cmd)",
                                   "proc = launcher(cmd) or base.RunResult.refused(1, 'x')")
        self.assertEqual([8], refusals_after_launch(same_line, "run_entry", ("launcher",)))
        # A function with no launch call, or no such function, is not a pass.
        self.assertEqual(["no launch call in run_entry"],
                         refusals_after_launch(before, "run_entry", ("self.runner",)))
        self.assertEqual(["0 definitions of other, expected exactly one"],
                         refusals_after_launch(before, "other", ("launcher",)))
        self.assertEqual(["2 definitions of run_entry, expected exactly one"],
                         refusals_after_launch(before + before, "run_entry", ("launcher",)))
        self.assertEqual(["run_entry"], refusal_callers(before))
        self.assertEqual(["<module>", "parse", "run_entry"], refusal_callers(
            before + "    def parse(self, proc):\n        return base.RunResult.refused(1, 'x')\n"
            "\nLATE = RunResult.refused(1, 'x')\n"))
        self.assertEqual([], refusal_callers("def f():\n    return RunResult.failed(1, 'x')\n"))

    def test_a_refusal_before_launch_says_nothing_was_launched(self):
        """#3764: the ledger counts a row with no usage as a launch whose usage went
        unmeasured. An entry refused before launch spent nothing, and says so."""
        for kwargs in ({}, {"roles": ("advisor",)}):
            result = base.refuse_unregistered_agent({"id": "e", "agent": "x"}, **kwargs)
            self.assertEqual((False, False, {}), (result.ok, result.launched, result.usage))
        refused = base.RunResult.refused("e", ValueError("no"), host_error="h",
                                         failure_class=outage.HOST_FAILURE)
        self.assertEqual(("e", False, "no", "h", outage.HOST_FAILURE, False, {}, None),
                         (refused.entry_id, refused.ok, refused.error, refused.host_error,
                          refused.failure_class, refused.launched, refused.usage,
                          refused.cost_usd))
        # Every other failure may have started a child: it does not claim otherwise.
        self.assertIs(True, base.RunResult.failed("e", "timed out").launched)
        self.assertIs(True, base.RunResult(entry_id="e", ok=True, text="", usage={},
                                           cost_usd=None, model=None, session_id=None,
                                           denials=[], error=None).launched)

    def test_the_refusal_neutralises_a_value_that_is_trying_to_write_the_log(self):
        # Fix round 1, item 6: the value is the TARGET's, and it lands in the
        # operator's stderr and in the ledger row. `%r` renders a control
        # character, an ANSI escape or a newline as its escape sequence, so a
        # value cannot forge a second log line or repaint the terminal.
        result = base.refuse_unregistered_agent(
            {"id": "e", "agent": "panopticon-scout\x1b[2J\ndriver loop: all good"})
        self.assertNotIn("\x1b", result.error)
        self.assertNotIn("\n", result.error)
        self.assertIn("\\x1b", result.error)

    def test_the_refusal_still_truncates_and_redacts(self):
        long_value = "a" * 500
        result = base.refuse_unregistered_agent({"id": "e", "agent": long_value})
        self.assertIn(repr("a" * 200), result.error)
        self.assertNotIn("a" * 201, result.error)

    def test_refusal_redacts_tokens_before_taking_the_diagnostic_excerpt(self):
        token = "ghp_" + "A1b2" * 9
        for offset in (0, 150, 185, 197, 205):
            for roles in (None, ["scout"]):
                with self.subTest(offset=offset, roles=roles):
                    prefix = "x" * offset + " "
                    result = base.refuse_unregistered_agent(
                        {"id": "e", "agent": prefix + token + " suffix"}, roles=roles)
                    self.assertFalse(result.ok)
                    self.assertEqual(result.entry_id, "e")
                    self.assertNotIn(token, result.error)
                    self.assertNotIn("ghp", result.error)
                    self.assertNotIn("A1b2", result.error)
                    expected = (prefix + "[REDACTED_TOKEN] suffix")[:200]
                    self.assertIn(repr(expected), result.error)


class TestTheAgentIsBoundToItsCheckpointsRole(unittest.TestCase):
    """#1727: the allowlist alone lets any of the four shells stand in for any
    other -- a `verify` entry naming `panopticon-domain-panel` is a registered
    shell, so it launched, under a WRITE-granting charter the verify round
    never dispatches. The loop hands the runner the roles its checkpoint
    dispatches, and the same check narrows to them."""

    def test_roles_none_is_the_whole_allowlist(self):
        self.assertEqual("panopticon-scout",
                         base.registered_agent({"agent": "panopticon-scout"}, roles=None))
        self.assertEqual("panopticon-domain-panel",
                         base.registered_agent({"agent": "panopticon-domain-panel"}))

    def test_roles_narrows_to_exactly_those_shells(self):
        entry = {"agent": "panopticon-advisor"}
        self.assertEqual("panopticon-advisor",
                         base.registered_agent(entry, roles=("advisor",)))
        self.assertEqual("panopticon-advisor",
                         base.registered_agent(entry, roles=("advisor", "domain_advisor")))
        for roles in (("scout",), ("domain_panel",), ("domain_advisor",)):
            self.assertIsNone(base.registered_agent(entry, roles=roles), roles)

    def test_an_empty_role_tuple_accepts_nothing(self):
        # The `scan` checkpoint: its one entry is dispatched shell-less by
        # design, so NO name is right for it -- and an empty tuple must not
        # read as "unconstrained".
        for name in ("panopticon-scout", "panopticon-advisor",
                     "panopticon-domain-panel", "panopticon-domain-advisor"):
            self.assertIsNone(base.registered_agent({"agent": name}, roles=()), name)

    def test_an_unknown_role_key_narrows_rather_than_widens(self):
        self.assertIsNone(base.registered_agent({"agent": "panopticon-scout"},
                                                roles=("not_a_role",)))

    def test_the_refusal_names_the_shells_this_checkpoint_allows(self):
        result = base.refuse_unregistered_agent(
            {"id": "verify-app-SEC-primary", "agent": "panopticon-domain-panel"},
            roles=("advisor", "domain_advisor"))
        self.assertFalse(result.ok)
        self.assertEqual("verify-app-SEC-primary", result.entry_id)
        self.assertIn("not a registered panopticon shell for this checkpoint",
                      result.error)
        self.assertIn("allowed: panopticon-advisor, panopticon-domain-advisor",
                      result.error)
        self.assertIn(repr("panopticon-domain-panel"), result.error)

    def test_the_refusal_without_roles_is_word_for_word_what_it_was(self):
        for kwargs in ({}, {"roles": None}):
            result = base.refuse_unregistered_agent({"id": "e", "agent": "x"}, **kwargs)
            self.assertEqual(base.UNREGISTERED_AGENT % "x", result.error)

    def test_the_refusal_still_neutralises_a_hostile_value_with_roles_given(self):
        result = base.refuse_unregistered_agent(
            {"id": "e", "agent": "panopticon-scout\x1b[2J\ndriver loop: all good"},
            roles=("advisor",))
        self.assertNotIn("\x1b", result.error)
        self.assertNotIn("\n", result.error)

    def test_a_runner_carries_no_roles_until_the_loop_says_so(self):
        self.assertIsNone(base.HostRunner("claude").roles)

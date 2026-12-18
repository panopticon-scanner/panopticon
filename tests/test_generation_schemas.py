"""#3241: strict provider projections stay narrower than receipt schemas."""
import copy
import json
import os
import re
from pathlib import Path

import jsonschema

import scripts.phases.persist as persist
import scripts.runners.schema as runners_schema
from tests.strict_output_schema import strict_output_schema


ROOT = Path(__file__).resolve().parents[1]
REFERENCE = ROOT / "skill" / "reference"
AGENTS = ROOT / "skill" / "agents"
GENERATION_NAMES = {
    "review": "review-cell-generation-schema.json",
    "primary": "verify-primary-generation-schema.json",
    "backup": "verify-backup-generation-schema.json",
    "tool": "tool-advisor-generation-schema.json",
}

# #3954: the review projection for a SEC cell handed a `targeted_review` list. Codex
# strict mode needs every property required, so it is a second published file.
TARGETED = "review-cell-targeted-generation-schema.json"
# The base review projection's bytes, pinned: an entry handed no list keeps it exactly.
REVIEW_SHA256 = "c903cc2275fa182be34a523233c888054d15ea046a04d83d39ef4d775ad78963"

VERSION = "schema_version"
# #3482: which output examples ask for `"schema_version": 1`, as their first
# key. Each row is its own ruling, so each flips, and reverts, alone; the
# key-set parity below compares every OTHER root key.
VERSION_ASKED_BY_PROMPT = {
    "domain-advisor.md": True,    # #3482 P1
    "domain-panel.md": True,      # #2104
    "advisor.md": True,           # #3482 P2
}
# ...and which Codex generation projections REQUIRE it, as `const: 1`.
VERSION_REQUIRED_BY_SCHEMA = {
    "review": True,               # #2104
    "primary": True,              # #3482 P4
    "backup": True,               # #3482 P4
    "tool": True,                 # #3482 P4
}


def _load(name):
    with open(REFERENCE / name, encoding="utf-8") as stream:
        return json.load(stream)


def _entry(name, stage=None):
    if name == "review":
        out_file = "/r/.panopticon/runs/t/findings-app-COD.json"
    elif name == "tool":
        out_file = "/r/.panopticon/runs/t/verdicts/q-0001.json"
    else:
        out_file = "/r/.panopticon/runs/t/verdicts/verdicts-app-COD.json"
    entry = {"out_file": out_file}
    if stage is not None:
        entry["stage"] = stage
    return entry


def _resolve(schema, node):
    if set(node) == {"$ref"}:
        return schema["$defs"][node["$ref"].removeprefix("#/$defs/")]
    return node


def _item_variants(schema):
    item = schema["properties"][next(
        name for name in ("findings", "verdicts") if name in schema["properties"]
    )]["items"]
    nodes = item.get("anyOf", [item])
    return [_resolve(schema, node) for node in nodes]


def _property_union(schema):
    return set().union(*(set(node["properties"]) for node in _item_variants(schema)))


def test_each_production_shape_selects_its_generation_projection():
    cases = (
        (_entry("review"), GENERATION_NAMES["review"]),
        (_entry("primary"), GENERATION_NAMES["primary"]),
        (_entry("primary", "primary"), GENERATION_NAMES["primary"]),
        (_entry("backup", "backup"), GENERATION_NAMES["backup"]),
        (_entry("tool"), GENERATION_NAMES["tool"]),
    )
    for entry, expected in cases:
        selected = persist.generation_schema(entry)
        assert os.path.basename(selected) == expected
        assert selected == os.path.abspath(selected)


def test_an_unknown_verify_stage_omits_generation_constraint():
    assert persist.generation_schema(_entry("primary", "future")) is None


def test_all_generation_projections_pass_the_provider_screen():
    for name in GENERATION_NAMES.values():
        path = os.path.realpath(REFERENCE / name)
        assert strict_output_schema(path) == path, name


def test_the_review_projection_is_exhaustive_and_below_the_approved_budget():
    path = REFERENCE / GENERATION_NAMES["review"]
    schema = _load(path.name)
    # Six independently omitted top-level groups: location, severity override,
    # category, exploit scenario, citations, and CVSS. Nested shape choices use
    # strict anyOf, so omission itself is the 2**6 full-object matrix.
    assert len(_item_variants(schema)) == 64
    assert path.stat().st_size <= 64 * 1024


def test_each_probe_schema_matches_its_hosts_production_review_schema():
    # #3954: the once-per-run proof takes the largest of the five projections Codex
    # can be handed, which is now the targeted review one.
    paths = [REFERENCE / name for name in (*GENERATION_NAMES.values(), TARGETED)]
    largest = max(paths, key=lambda path: path.stat().st_size)
    assert largest.name == TARGETED
    assert persist.production_probe_schema("codex") == os.path.realpath(largest)
    assert persist.production_probe_schema("claude") == persist.role_schema(_entry("review"))


def test_projection_fields_are_the_fields_the_three_prompts_request():
    panel = (AGENTS / "domain-panel.md").read_text(encoding="utf-8")
    panel_block = panel.split("## Finding format", 1)[1].split("## Output", 1)[0]
    panel_fields = set(re.findall(r"`([a-z][a-z0-9_]*)(?=[:`])", panel_block))
    panel_fields -= {"file", "line_start", "line_end", "null", "permitted"}
    review = _load(GENERATION_NAMES["review"])
    assert _property_union(review) == panel_fields
    panel_output = panel.split("## Output", 1)[1].split("Write ONLY", 1)[0]
    panel_root = set(re.findall(r'^\s*"([a-z_]+)"\s*:', panel_output, re.M))
    panel_all = set(re.findall(r'"([a-z_]+)"\s*:', panel_output))
    assert set(review["properties"]) == panel_root
    review_stamp = _resolve(review, review["properties"]["_panopticon"])
    assert set(review_stamp["properties"]) == panel_all - panel_root

    advisor = (AGENTS / "domain-advisor.md").read_text(encoding="utf-8")
    verdict_block = advisor.split("Each verdict is one object per claim:", 1)[1]
    verdict_block = verdict_block.split("`evidence_scope` and", 1)[0]
    verdict_fields = set(re.findall(r'^\s{4,}"([a-z_]+)"\s*:', verdict_block, re.M))
    primary = _load(GENERATION_NAMES["primary"])
    backup = _load(GENERATION_NAMES["backup"])
    assert _property_union(primary) == verdict_fields - {"evidence_scope", "missing_evidence"}
    assert _property_union(backup) == verdict_fields
    advisor_output = advisor.split("## Output", 1)[1].split("Write ONLY", 1)[0]
    advisor_root = set(re.findall(r'^\s*"([a-z_]+)"\s*:', advisor_output, re.M))
    advisor_all = set(re.findall(r'"([a-z_]+)"\s*:', advisor_output))
    for schema in (primary, backup):
        # `schema_version` is pinned per side, below (#3482).
        assert set(schema["properties"]) - {VERSION} == advisor_root - {VERSION}
        stamp = _resolve(schema, schema["properties"]["_panopticon"])
        assert set(stamp["properties"]) == advisor_all - advisor_root
        assert "stamped_by" not in stamp["properties"]

    tool_prompt = (AGENTS / "advisor.md").read_text(encoding="utf-8")
    tool_example = tool_prompt.split("```json", 1)[1].split("```", 1)[0]
    tool_fields = set(re.findall(r'^\s*"([a-z_]+)"\s*:', tool_example, re.M))
    tool = _load(GENERATION_NAMES["tool"])
    assert set(tool["properties"]) - {VERSION} == tool_fields - {VERSION}


def _review_reply(enriched=False):
    finding = {
        "domain": "COD", "code": "COD-X0X", "severity": "LOW",
        "title": "t", "description": "d", "source_role": "domain_panel",
    }
    if enriched:
        finding.update({
            "severity_override": {
                "from": "MEDIUM", "to": "LOW", "reason": "dev-or-ci-tooling: fixture",
                "rung": "lower_when[0]",
            },
            "category": "prompt-injection",
            "location": {"file": "app.py", "line_start": 1, "line_end": 2},
            "exploit_scenario": "input reaches impact",
            "citations": {"cwe": ["CWE-20"]},
            "cvss": {"score": 3.1, "vector": "CVSS:3.1/AV:L"},
        })
    return {
        "schema_version": 1,
        "findings": [finding],
        "_panopticon": {
            "run_id": "RID", "role": "domain_panel", "domain": "COD", "group": "app",
        },
    }


def _verdict(backup=False, missing=False):
    verdict = {
        "finding_id": "COD-001", "verdict": "CONFIRMED", "confidence": "CERTAIN",
        "code": "COD-X0X", "reasoning": "r", "explored": ["app.py"],
        "references": ["app.py:1"], "citations": {"cwe": [], "owasp": [], "cve": []},
    }
    if backup:
        verdict["evidence_scope"] = {
            "granted": ["app.py"], "cap": 12, "truncated": False,
            "entry_cap": 48, "entry_truncated": False, "floor_count": 1,
        }
        if missing:
            verdict["missing_evidence"] = ["caller.py"]
    return verdict


def _as_required(name, reply):
    """`reply` led by `schema_version: 1` exactly when its projection requires it."""
    return {VERSION: 1, **reply} if VERSION_REQUIRED_BY_SCHEMA[name] else reply


def _verify_reply(stage="primary", missing=False):
    return _as_required(stage, {
        # #3754: the domain advisor's severity view, null when it has none.
        "verdicts": [dict(_verdict(stage == "backup", missing), severity_assessed=None)],
        "_panopticon": {
            "run_id": "RID", "role": "domain_advisor", "domain": "COD",
            "group": "app", "stage": stage,
        },
    })


def _tool_reply(missing=()):
    verdict = _verdict()
    verdict.pop("code")
    verdict["missing_evidence"] = list(missing)
    verdict["judged_loci"] = []        # #3756: required by the closed projection
    verdict["covers"] = []             # #3773: and so is the list an answer is for
    if missing:
        verdict["verdict"] = "NEEDS_MORE_INFO"
    return _as_required("tool", verdict)


def test_constrained_examples_pass_unchanged_receipt_contracts_after_stamping():
    cases = (
        (_entry("review"), GENERATION_NAMES["review"], "findings-envelope-schema.json",
         _review_reply(False)),
        (_entry("review"), GENERATION_NAMES["review"], "findings-envelope-schema.json",
         _review_reply(True)),
        (_entry("primary", "primary"), GENERATION_NAMES["primary"],
         "verdict-bundle-schema.json", _verify_reply("primary")),
        (_entry("backup", "backup"), GENERATION_NAMES["backup"],
         "verdict-bundle-schema.json", _verify_reply("backup", False)),
        (_entry("backup", "backup"), GENERATION_NAMES["backup"],
         "verdict-bundle-schema.json", _verify_reply("backup", True)),
        (_entry("tool"), GENERATION_NAMES["tool"], "advisor-verdict-schema.json",
         _tool_reply()),
        (_entry("tool"), GENERATION_NAMES["tool"], "advisor-verdict-schema.json",
         _tool_reply(["caller.py"])),
    )
    for entry, generation_name, receipt_name, reply in cases:
        jsonschema.validate(reply, _load(generation_name))
        stamped = persist._controller_stamp(entry, copy.deepcopy(reply))
        jsonschema.validate(stamped, _load(receipt_name))


def _output_example(prompt_file):
    """(root keys in order, example text) of a role's output example."""
    text = (AGENTS / prompt_file).read_text(encoding="utf-8")
    if prompt_file == "advisor.md":
        example = text.split("```json", 1)[1].split("```", 1)[0]
    else:
        example = text.split("## Output", 1)[1].split("Write ONLY", 1)[0]
    return re.findall(r'^\s*"([a-z_]+)"\s*:', example, re.M), example


def test_each_output_example_asks_for_the_version_as_pinned():
    # #3482 P1/P2: a row that asks puts `"schema_version": 1` first, as the panel does.
    for prompt_file, asked in VERSION_ASKED_BY_PROMPT.items():
        keys, example = _output_example(prompt_file)
        assert (VERSION in keys) == asked, prompt_file
        if asked:
            assert keys[0] == VERSION, prompt_file
            assert re.search(r'^\s*"schema_version": 1,$', example, re.M), prompt_file


def test_each_codex_projection_requires_the_version_as_pinned():
    # #3482 P4. A row that requires the version rejects a reply without it and
    # one with `2`, and accepts `1`. A row that does not is closed, so it
    # rejects the key outright.
    unversioned = {
        "review": {k: v for k, v in _review_reply().items() if k != VERSION},
        "primary": {k: v for k, v in _verify_reply("primary").items() if k != VERSION},
        "backup": {k: v for k, v in _verify_reply("backup", True).items() if k != VERSION},
        "tool": {k: v for k, v in _tool_reply(["caller.py"]).items() if k != VERSION},
    }
    for name, required in VERSION_REQUIRED_BY_SCHEMA.items():
        schema = _load(GENERATION_NAMES[name])
        validator = jsonschema.Draft7Validator(schema)
        bare = unversioned[name]
        if required:
            assert schema["properties"][VERSION] == {"type": "integer", "const": 1}, name
            assert list(schema["properties"])[0] == VERSION, name
            assert schema["required"][0] == VERSION, name
            assert validator.is_valid({VERSION: 1, **bare}), name
            assert not validator.is_valid(bare), name
            assert not validator.is_valid({VERSION: 2, **bare}), name
        else:
            assert VERSION not in schema["properties"], name
            assert validator.is_valid(bare), name
            assert not validator.is_valid({VERSION: 1, **bare}), name


# --- #3954: a cell handed a `targeted_review` list can return it -----------------------
def _targeted_entry(targets):
    entry = _entry("review")
    entry["out_file"] = entry["out_file"].replace("-COD.json", "-SEC.json")
    entry["targeted_review"] = targets
    return entry


def _sec_reply(targets):
    reply = _review_reply()
    reply["findings"][0].update(domain="SEC", code="SEC-X0X")
    reply["_panopticon"]["domain"] = "SEC"
    return {VERSION: 1, "findings": reply["findings"], "targeted_review": list(targets),
            "_panopticon": reply["_panopticon"]}


def test_a_cell_handed_a_list_selects_the_targeted_projection():
    targeted = persist.generation_schema(_targeted_entry(["src/a.c", "lib/b.c"]))
    assert os.path.basename(targeted) == TARGETED
    assert targeted == os.path.abspath(targeted)
    # Codex is handed it; Claude keeps its receipt schema, byte for byte.
    entry = _targeted_entry(["src/a.c"])
    assert persist.launch_schema(entry, "codex") == targeted
    assert persist.launch_schema(entry, "claude") == persist.role_schema(entry)
    # The runner's path rule admits it, as it admits every published schema.
    assert runners_schema.published_schema(targeted) == os.path.realpath(targeted)


def test_three_or_more_valid_paths_still_select_the_targeted_projection():
    # #3958 G4 M06: the selector is not "one or two paths".
    for targets in (["src/a.c", "lib/b.c", "inc/c.h"],
                    ["p%d/x.c" % index for index in range(12)]):
        assert os.path.basename(persist.generation_schema(_targeted_entry(targets))) == TARGETED


def test_a_malformed_list_selects_no_targeted_projection():
    # #3958 G1/G2/G5: a list no echo could be accepted against is not a targeted cell.
    base = persist.generation_schema(_entry("review"))
    for targets in ([None], [1], ["a", 1], [""], ["../a.py"], ["/etc/x"],
                    ["src/a.c", "src/a.c"]):
        assert persist.generation_schema(_targeted_entry(targets)) == base, targets


def test_the_projection_count_the_prose_states_is_the_count_there_is():
    # #3958 G2/G5: both guides name how many strict projections a Codex entry can be
    # handed (the disclosure names each stamped schema instead of a count). Held to `persist.GENERATION_PROJECTIONS`, so adding one
    # without updating the prose fails here.
    projections = persist.GENERATION_PROJECTIONS
    assert len(set(projections)) == len(projections)
    for name in projections:
        assert (REFERENCE / name).is_file(), name
    assert set(projections) == set(GENERATION_NAMES.values()) | {TARGETED}
    words = {3: "three", 4: "four", 5: "five", 6: "six", 7: "seven", 8: "eight"}
    word = words[len(projections)]
    stale = [other for count, other in words.items() if count != len(projections)]
    loop_guide = (ROOT / "skill" / "docs" / "guide" / "driver-run-loop.md").read_text(encoding="utf-8")
    hosts_guide = (ROOT / "skill" / "docs" / "guide" / "host-capabilities.md").read_text(encoding="utf-8")
    assert "one of %s strict generation projections" % word in loop_guide
    assert "use %s provider-facing projections" % word in hosts_guide
    for text in (loop_guide, hosts_guide):
        for other in stale:
            assert "%s strict generation projections" % other not in text
            assert "%s provider-facing projections" % other not in text


def test_a_cell_handed_no_list_keeps_todays_projection():
    base = persist.generation_schema(_entry("review"))
    assert os.path.basename(base) == GENERATION_NAMES["review"]
    for targets in ([], None, "src/a.c", {"src/a.c": 1}):
        entry = _targeted_entry(targets)
        if targets is None:
            entry.pop("targeted_review")
        assert persist.generation_schema(entry) == base, targets
    import hashlib
    assert hashlib.sha256((REFERENCE / GENERATION_NAMES["review"]).read_bytes()
                          ).hexdigest() == REVIEW_SHA256


def test_the_targeted_projection_is_the_review_projection_plus_the_echo():
    base, targeted = _load(GENERATION_NAMES["review"]), _load(TARGETED)
    assert targeted["properties"]["targeted_review"] == {
        "type": "array", "items": {"$ref": "#/$defs/s"}}
    assert targeted["required"] == ["schema_version", "findings", "targeted_review",
                                    "_panopticon"]
    assert list(targeted["properties"]) == targeted["required"]
    assert targeted["title"] != base["title"]
    rest = copy.deepcopy(targeted)
    del rest["properties"]["targeted_review"]
    rest["required"].remove("targeted_review")
    rest["title"] = base["title"]
    assert rest == base
    path = REFERENCE / TARGETED
    assert path.read_bytes() == (json.dumps(targeted, separators=(",", ":")) + "\n").encode()
    assert strict_output_schema(os.path.realpath(path)) == os.path.realpath(path)
    assert path.stat().st_size <= 64 * 1024


def test_a_reply_echoing_the_list_passes_generation_and_receipt():
    targets = ["src/a.c", "lib/b.c"]
    reply = _sec_reply(targets)
    targeted = jsonschema.Draft7Validator(_load(TARGETED))
    assert targeted.is_valid(reply)
    # Without the field it is not a reply the projection allows ...
    assert not targeted.is_valid({k: v for k, v in reply.items() if k != "targeted_review"})
    # ... and today's closed projection still refuses the field outright.
    assert not jsonschema.Draft7Validator(_load(GENERATION_NAMES["review"])).is_valid(reply)
    entry = _targeted_entry(targets)
    stamped = persist._controller_stamp(entry, copy.deepcopy(reply))
    jsonschema.validate(stamped, _load("findings-envelope-schema.json"))


# --- #3961: the echo is pinned to the list the cell was handed --------------------------
def _pinned(targets):
    return persist.pinned_targeted_schema(_load(TARGETED), targets)


def test_an_empty_echo_for_a_handed_list_is_refused_by_the_projection():
    # The run that failed: a one-path list answered `findings: []`, `targeted_review: []`.
    reply = dict(_sec_reply(["src/a.c"]), findings=[])
    pinned = jsonschema.Draft7Validator(_pinned(["src/a.c"]))
    assert pinned.is_valid(reply)
    assert not pinned.is_valid(dict(reply, targeted_review=[]))
    # The published template alone allowed it -- which is why the cell exhausted.
    assert jsonschema.Draft7Validator(_load(TARGETED)).is_valid(dict(reply, targeted_review=[]))


def test_the_projection_for_an_n_path_list_pins_exactly_those_paths():
    targets = ["src/a.c", "lib/b.c", "lib/c.c"]
    echo = _pinned(targets)["properties"]["targeted_review"]
    assert echo == {"type": "array", "minItems": 3, "maxItems": 3,
                    "items": {"type": "string", "enum": targets}}
    pinned = jsonschema.Draft7Validator(_pinned(targets))
    reply = _sec_reply(targets)
    assert pinned.is_valid(reply)
    for wrong in (targets[:2], targets + ["lib/d.c"], ["src/a.c", "lib/b.c", "lib/x.c"], []):
        assert not pinned.is_valid(dict(reply, targeted_review=wrong)), wrong
    # Only the echo changes; everything else is the template's, byte for byte.
    rest = _pinned(targets)
    rest["properties"] = dict(rest["properties"],
                              targeted_review=_load(TARGETED)["properties"]["targeted_review"])
    assert rest == _load(TARGETED)


def test_a_pinned_projection_passes_the_provider_screen():
    for targets in (["src/a.c"], ["src/a.c", "lib/b.c"], ["f%03d.c" % i for i in range(251)]):
        data = json.dumps(_pinned(targets), separators=(",", ":")).encode()
        path, _digest = runners_schema.store_snapshot(data)
        assert strict_output_schema(path) == path, len(targets)


def test_past_the_large_enum_limits_only_the_count_is_pinned():
    many = ["f%03d.c" % i for i in range(persist.PIN_MAX_PATHS + 1)]
    echo = _pinned(many)["properties"]["targeted_review"]
    assert (echo["minItems"], echo["maxItems"]) == (len(many),) * 2
    assert echo["items"] == _load(TARGETED)["properties"]["targeted_review"]["items"]
    assert "enum" in _pinned(many[:-1])["properties"]["targeted_review"]["items"]
    long = ["d/" + "x" * 2000 + "%d.c" % i for i in range(8)]
    assert "enum" not in _pinned(long)["properties"]["targeted_review"]["items"]
    assert "enum" in _pinned(long[:7])["properties"]["targeted_review"]["items"]
    # Exactly at the text limit the values are pinned; one character past it, only the count.
    def paths_of(text):                       # distinct repository paths, `text` as JSON
        paths = ["p%d/" % i + "/".join(["x" * 99] * 20) for i in range(7)]
        paths[-1] += "y" * (text - len(json.dumps(paths)))
        assert len(json.dumps(paths)) == text and all(len(p) <= 4096 for p in paths)
        return paths
    assert "enum" in _pinned(paths_of(persist.PIN_MAX_ENUM_TEXT))[
        "properties"]["targeted_review"]["items"]
    assert "enum" not in _pinned(paths_of(persist.PIN_MAX_ENUM_TEXT + 1))[
        "properties"]["targeted_review"]["items"]


def test_the_enum_text_limit_counts_the_escaped_text_that_is_stored():
    # #3961 review: a non-ASCII path is stored as \\uXXXX escapes, six bytes a character.
    paths = ["d%d/" % i + "/".join(["\u00e9" * 99] * 4) for i in range(7)]
    assert len(json.dumps(paths, ensure_ascii=False)) <= persist.PIN_MAX_ENUM_TEXT
    assert len(json.dumps(paths)) > persist.PIN_MAX_ENUM_TEXT
    assert "enum" not in _pinned(paths)["properties"]["targeted_review"]["items"]
    assert "enum" in _pinned(paths[:1])["properties"]["targeted_review"]["items"]


def test_values_false_pins_the_count_alone():
    echo = persist.pinned_targeted_schema(_load(TARGETED), ["src/a.c"], values=False)[
        "properties"]["targeted_review"]
    assert (echo["minItems"], echo["maxItems"]) == (1, 1)
    assert echo["items"] == _load(TARGETED)["properties"]["targeted_review"]["items"]


def test_a_list_no_echo_could_match_pins_nothing():
    for targets in ([], ["src/a.c", "src/a.c"], [""], ["../a.c"], [None]):
        assert _pinned(targets) is None, targets
    assert persist.pinned_targeted_schema(_load(GENERATION_NAMES["review"]), ["src/a.c"]) is None
    assert persist.pinned_targeted_schema(None, ["src/a.c"]) is None

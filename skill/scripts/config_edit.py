"""Append entries to committed groups' lists in the root config's TEXT (#3967).

PyYAML cannot round-trip a document's comments, so `config-check` never dumps
one. It inserts `- <entry>` lines after the last item of a group's block-style
list, at that list's own indentation, and then proves the edit: the new text
must load to exactly the old document with those entries appended, and nothing
else. A leaf with no `tests:` list gets one after its last line; anything else
this cannot place that way -- a flow-style or aliased list, a group with no
`match:` list, the legacy list form of `groups:` -- is refused by name and
nothing is written. Existing patterns are never touched.
"""
import copy
import re

_KEY = re.compile(r"^(?P<indent> *)(?P<key>[^\s#-][^#]*?|\"[^\"]*\"|'[^']*')"
                  r"\s*:(?P<rest>.*)$")


class EditRefused(ValueError):
    """The text cannot be edited without rewriting it: nothing was written."""


def _indent(line):
    return len(line) - len(line.lstrip(" "))


def _quiet(line):
    """Blank or comment-only: never ends a block."""
    s = line.strip()
    return not s or s.startswith("#")


def _load(text):
    import yaml
    return yaml.safe_load(text)


def _key_of(line):
    """(indent, key, rest) for a mapping-key line, else None."""
    m = _KEY.match(line.rstrip("\r\n"))
    if not m:
        return None
    raw = m.group("key").strip()
    try:
        key = _load(raw)
    except Exception:                         # noqa: BLE001 -- not a key we wrote
        return None
    return len(m.group("indent")), str(key), m.group("rest")


def _rest_is_empty(rest):
    r = rest.strip()
    return not r or r.startswith("#")


def _child(lines, start, end, parent_indent, name, what):
    """The (key line, block end) of mapping key `name` in lines[start:end],
    one level below `parent_indent`."""
    child_indent = None
    found = None
    i = start
    while i < end:
        line = lines[i]
        if _quiet(line):
            i += 1
            continue
        ind = _indent(line)
        if ind <= parent_indent:
            break
        if child_indent is None:
            child_indent = ind
        if ind == child_indent:
            k = _key_of(line)
            if k and k[1] == name:
                if found is not None:
                    raise EditRefused("%s `%s` appears twice" % (what, name))
                found = i
        i += 1
    if found is None:
        raise EditRefused("%s `%s` is not a block-style key the edit can find"
                          % (what, name))
    j = found + 1
    # A block list may sit at its key's own indentation (`match:` then `- a`).
    while j < end and (_quiet(lines[j]) or _indent(lines[j]) > child_indent
                       or lines[j].lstrip(" ").startswith("- ")):
        j += 1
    return found, j, child_indent


def _groups_block(lines):
    starts = [i for i, ln in enumerate(lines)
              if (k := _key_of(ln)) and k[0] == 0 and k[1] == "groups"]
    if len(starts) != 1:
        raise EditRefused("no single top-level `groups:` key")
    i = starts[0]
    if not _rest_is_empty(_key_of(lines[i])[2]):
        raise EditRefused("`groups:` is written inline (flow style)")
    j = i + 1
    while j < len(lines) and (_quiet(lines[j]) or _indent(lines[j]) > 0):
        j += 1
    return i, j


def _list_end(lines, key_line, end, key_indent, field):
    """Index after the last item of the block list under `key_line`, and the
    items' indentation."""
    item_indent = None
    last = None
    i = key_line + 1
    while i < end:
        line = lines[i]
        if _quiet(line):
            i += 1
            continue
        ind = _indent(line)
        stripped = line.strip()
        if item_indent is None:
            if ind < key_indent or not stripped.startswith("-"):
                break
            item_indent = ind
        if ind == item_indent and stripped.startswith("- "):
            last = i
        elif ind > item_indent and last is not None:
            last = i                         # a continuation of the item
        else:
            break
        i += 1
    if last is None:
        raise EditRefused("`%s:` has no block-style items to append after" % field)
    return last + 1, item_indent


def _item_text(entry):
    import yaml
    dumped = yaml.safe_dump([entry], default_flow_style=False, allow_unicode=True,
                            width=10 ** 6)
    if dumped.count("\n") != 1 or not dumped.startswith("- "):
        raise EditRefused("entry %r does not fit on one line" % entry)
    return dumped[2:].rstrip("\n")


def _body_end(lines, start, end, gid):
    """(index after the last non-blank, non-comment line of the group body
    whose key is `lines[start]`, the indentation of that body's keys)."""
    last, key_indent = None, None
    for i in range(start + 1, end):
        if _quiet(lines[i]):
            continue
        if key_indent is None:
            key_indent = _indent(lines[i])
        last = i
    if last is None or key_indent is None:
        raise EditRefused("%s has an empty body" % gid)
    return last + 1, key_indent


def append_entries(text, additions):
    """`text` with each `additions[(group id, field)]` list appended.

    `group id` is `Name` for a top-level leaf or `Parent:Sub` for a subgroup;
    `field` is `match` or `tests`. Raises EditRefused when the text cannot
    take the edit as an append, or the result is not exactly the old document
    plus the new entries."""
    before = _load(text)
    if not isinstance(before, dict) or not isinstance(before.get("groups"), dict):
        raise EditRefused("`groups:` is not a mapping (the legacy list form is "
                          "not edited; run `driver setup` to redraft it)")
    newline = "\r\n" if "\r\n" in text else "\n"
    lines = text.splitlines(keepends=True)
    if lines and not lines[-1].endswith(("\n", "\r")):
        lines[-1] += newline
    inserts = []
    expected = copy.deepcopy(before)
    # `match:` before `tests:`, so a new `tests:` that lands where a group's
    # `match:` list ends goes after the items appended to that list.
    for (gid, field), entries in sorted(additions.items(),
                                        key=lambda kv: kv[0][1] != "match"):
        if not entries:
            continue
        g0, g1 = _groups_block(lines)
        path = gid.split(":", 1)
        start, end, indent = _child(lines, g0 + 1, g1, 0, path[0], "group")
        _plain_key(lines[start], path[0])
        body = expected["groups"].get(path[0])
        if len(path) == 2:
            start, end, indent = _child(lines, start + 1, end, indent, path[1],
                                        "subgroup of `%s`:" % path[0])
            _plain_key(lines[start], gid)
            body = (body or {}).get(path[1])
        if not isinstance(body, dict):
            raise EditRefused("%s is not a group body the edit can extend" % gid)
        items = "".join("- " + _item_text(e) + newline for e in entries)
        if field == "tests" and field not in body:
            # A leaf with no `tests:` gets one, after its last line, at its
            # keys' indentation (#3967: a test file goes to `tests:`).
            at, key_indent = _body_end(lines, start, end, gid)
            pad = " " * key_indent
            inserts.append((at, pad + "tests:" + newline + "".join(
                pad + "  " + ln for ln in items.splitlines(keepends=True))))
            body[field] = list(entries)
            continue
        f_line, f_end, f_indent = _child(lines, start + 1, end, indent, field,
                                         "`%s` field of %s" % (field, gid))
        if not _rest_is_empty(_key_of(lines[f_line])[2]):
            raise EditRefused("`%s:` of %s is written inline (flow style or an alias)"
                              % (field, gid))
        at, item_indent = _list_end(lines, f_line, f_end, f_indent, field)
        inserts.append((at, "".join(" " * item_indent + ln
                                    for ln in items.splitlines(keepends=True))))
        if not isinstance(body.get(field), list):
            raise EditRefused("%s has no `%s:` list" % (gid, field))
        body[field].extend(entries)
    # Two edits may land on one line (a new `tests:` right after a `match:`
    # that ends the body): they go in the order they were planned.
    joined: dict[int, str] = {}
    for at, new in inserts:
        joined[at] = joined.get(at, "") + new
    for at in sorted(joined, reverse=True):
        lines.insert(at, joined[at])
    result = "".join(lines)
    if not text.endswith(("\n", "\r")):
        result = result[:-len(newline)] if result.endswith(newline) else result
    _same_but_for(text, result, additions)
    return result


def _plain_key(line, gid):
    """Refuse a group whose key line carries anything after the colon: an
    anchor (`Api: &b`) is a body other groups may alias, and appending to it
    would widen them too (#3968 review)."""
    if not _rest_is_empty(_key_of(line)[2]):
        raise EditRefused("group `%s` is anchored or written inline; editing it "
                          "could change every group that aliases it" % gid)


def _leaves(doc):
    """`{(top, sub or None): body}` for every leaf group in a loaded document."""
    from scripts import groups_schema
    out = {}
    for name, body in (doc.get("groups") or {}).items():
        if groups_schema.is_leaf_body(body):
            out[(name, None)] = body
        else:
            for sub, leaf in body.items():
                out[(name, sub)] = leaf
    return out


def _same_but_for(text, result, additions):
    """The backstop: `result` must load as `text` with exactly `additions`
    appended. Leaf by leaf, each from its own copy, so an edit that reaches a
    second group through a YAML alias or merge key shows up as a change to a
    group nobody asked to edit."""
    old, new = _load(text), _load(result)
    if not isinstance(new, dict) or {k: v for k, v in new.items() if k != "groups"} \
            != {k: v for k, v in old.items() if k != "groups"}:
        raise EditRefused("the edit changed something outside `groups:`")
    before, after = _leaves(old), _leaves(new)
    if before.keys() != after.keys():
        raise EditRefused("the edit changed which groups exist")
    for key, body in before.items():
        want = copy.deepcopy(body)
        for (gid, field), entries in additions.items():
            if tuple(gid.split(":", 1)) + ((None,) if ":" not in gid else ()) == key \
                    and entries:
                want[field] = list(want.get(field) or []) + list(entries)
        if after[key] != want:
            raise EditRefused("the edited text does not load as the old document plus "
                              "the new entries (group %s); nothing was written"
                              % ":".join(k for k in key if k))

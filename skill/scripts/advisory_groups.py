"""#3773: which scanner advisories are one, decided ONCE.

Every scanner advisory carries what it is (`tool_evidence.advisory_record`, read
through `evidence.advisory_record` and nowhere else). This module is the one place
that builds a key from that record. The three collapse stages
(`findings.aggregate_tool_findings`, `corroborate._by_package`, `corroborate.dedupe`)
and the verify queue all read the group it assigns; none builds its own.

Three rules, all over the WHOLE run so that input order cannot matter:

* **The same advisory** means overlapping id sets, closed transitively
  (`connected`). A connected group with more than `IDS_MAX` distinct ids is not
  joined: every record in it stands alone, and the group is disclosed. So does a
  record whose adapter counted more than `IDS_MAX` ids.
* **One advisor answer** covers records of one release (equal ecosystem, package and
  version) that have ONE id common to every member. Never a chain: A and C that share
  no id are two entries, whatever B holds. Within a release the id held by the most
  records is taken first (the lowest on a tie), its holders are one group, and the
  rest are asked again.
* **Everything else stands alone**: a record with no release identity (no ecosystem,
  no version, no package or no id), and one in a group over the bound. Such a record
  is told apart as it was before it existed, by its rule id and its artifact too, so
  two hits of one rule on one artifact with the same whole record are still one, and
  nothing else is.

The first-party mark is not part of what a record is, and it is not compared here.
It decides only which pool a finding is grouped in: a marked finding is never
queued, so it is never grouped with an unmarked one (a mark spares its own finding
the advisor and no other scanner's).

Versions are compared as written, except PyPI's, whose names and versions have a
normaliser already (`first_party_advisory`). `1.2` and `1.2.0` of an npm package are
two groups: that costs an advisor slot and never joins two releases.
"""
import hashlib
import json

from scripts import evidence, first_party_advisory

#: The most distinct ids one connected group may hold; `evidence.ADVISORY_IDS_MAX`
#: is the same bound on one record.
IDS_MAX = evidence.ADVISORY_IDS_MAX
#: The stamp `assign` leaves on a finding: its group. Private, stripped before the
#: report (`synth.report.assemble`), and read only through `group_of`.
GROUP_FIELD = "_advisory_group"
#: One release and a common id; one whole record; the same two for a first-party one.
RELEASE_PREFIX, RECORD_PREFIX, OWN_PREFIX = "adv-", "rec-", "own-"
_PYPI = "PyPI"


def _digest(*parts):
    """A digest of `parts` in which no two lists of parts spell the same text."""
    text = "".join("%d:%s" % (len(part), part) for part in parts)
    return hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()[:16]


def release_key(record):
    """(ecosystem, package, version) as compared, or None for a record that is not one
    release (`evidence.has_release_identity`). As written, except PyPI."""
    if not evidence.has_release_identity(record):
        return None
    ecosystem, package, version = (record["ecosystem"], record["package"],
                                   record["version"])
    if ecosystem == _PYPI:
        package = first_party_advisory.pep503_name(package)
        key, unkeyable = first_party_advisory.pep440_keyed(version)
        if not unkeyable and not isinstance(key, str):
            version = repr(key)         # a PEP 440 version: its equal spellings agree
    return ecosystem, package, version


def _whole(finding, record, own=""):
    """The digest of one scanner's whole record, WITH the rule id and the artifact the
    finding was keyed by before it carried a record (#3835 r1 F1).

    A record that is not one release has lost what tells two findings apart:
    dependency-check with no purl says `{ids: [CVE-1]}` of `a-1.0.jar` and of
    `b-2.0.jar` alike, and two advisories with 40 aliases each are both "more than
    32 ids". Grouped by the record alone, those were one row and one advisor
    answer. The rule id and `evidence.artifact_term` kept them apart before
    (#2225, #2352), and they still do."""
    return _digest(own + RECORD_PREFIX, str(evidence.tool_name(finding) or ""),
                   str(evidence.tool_rule_id(finding) or ""),
                   json.dumps(evidence.artifact_term(finding)),
                   json.dumps(record, sort_keys=True, ensure_ascii=True))


def release_digest(ecosystem, package, version, common, own=""):
    """The digest of one release (as compared) and the lowest id common to a group.
    `own` is the first-party pool's prefix: a marked group and an unmarked one of the
    same release are two groups, so they are two digests (#3835 r1 F4)."""
    return _digest(own + RELEASE_PREFIX, ecosystem, package, version, common)


def connected(records):
    """`records` (each a list of ids) as connected groups: lists of indexes whose id
    sets overlap, transitively. A record with no ids is a group of its own."""
    parent = list(range(len(records)))

    def find(node):
        while parent[node] != node:
            parent[node] = parent[parent[node]]
            node = parent[node]
        return node

    holder: dict[str, int] = {}
    for index, ids in enumerate(records):
        for one in ids:
            if one in holder:
                parent[find(index)] = find(holder[one])
            else:
                holder[one] = index
    groups: dict[int, list[int]] = {}
    for index in range(len(records)):
        groups.setdefault(find(index), []).append(index)
    return list(groups.values())


class Assignment:
    """What `assign` decided: each finding's group, and what was left unjoined."""

    def __init__(self):
        self.groups: dict[int, str] = {}        # id(finding) -> its group
        self.over_bound_groups = 0              # connected groups over `IDS_MAX` ids
        self.over_bound_records = 0             # the records in them, plus the next
        self.counted_records = 0                # records whose adapter counted its ids


def _plan(findings):
    """The group of every finding that carries a readable record."""
    plan = Assignment()
    carrying = [(finding, record) for finding in findings if isinstance(finding, dict)
                for record in [evidence.advisory_record(finding)] if record is not None]
    alone = set()
    for group in connected([record.get("ids") or [] for _f, record in carrying]):
        distinct = {one for index in group for one in carrying[index][1].get("ids") or []}
        if len(distinct) > IDS_MAX:
            plan.over_bound_groups += 1
            plan.over_bound_records += len(group)
            alone.update(group)
    pools: dict[tuple, list[int]] = {}
    for index, (finding, record) in enumerate(carrying):
        own = OWN_PREFIX if evidence.is_first_party_advisory(finding) else ""
        if "ids_over_bound" in record:
            plan.counted_records += 1
        release = None if index in alone else release_key(record)
        if release is None:
            plan.groups[id(finding)] = own + RECORD_PREFIX + _whole(finding, record, own)
        else:
            pools.setdefault((own,) + release, []).append(index)
    for (own, ecosystem, package, version), members in pools.items():
        left = set(members)
        while left:
            held: dict[str, int] = {}
            for index in left:
                for one in carrying[index][1]["ids"]:
                    held[one] = held.get(one, 0) + 1
            # The id the most records hold, the lowest of those: it is common to every
            # record taken with it, and no lower id is.
            common = min(held, key=lambda one: (-held[one], one))
            taken = {index for index in left if common in carrying[index][1]["ids"]}
            group = own + RELEASE_PREFIX + release_digest(ecosystem, package, version, common,
                                                          own)
            for index in taken:
                plan.groups[id(carrying[index][0])] = group
            left -= taken
    return plan


def assign(findings):
    """Decide every group over the whole run, and stamp each finding with its own.
    A finding with no readable record carries no stamp afterwards, whatever it came
    with. Returns the `Assignment`, for what was left unjoined."""
    plan = _plan(findings)
    for finding in findings:
        if not isinstance(finding, dict):
            continue
        group = plan.groups.get(id(finding))
        if group is None:
            finding.pop(GROUP_FIELD, None)
        else:
            finding[GROUP_FIELD] = group
    return plan


def group_of(finding):
    """The group of a finding that carries a readable advisory record, else None.

    The stamp `assign` left, which only a tool-sourced finding with a record can
    hold. One that was never stamped is grouped as if it were alone in the run."""
    if evidence.advisory_record(finding) is None:
        return None
    stamped = finding.get(GROUP_FIELD)
    if isinstance(stamped, str) and stamped:
        return stamped
    return _plan([finding]).groups[id(finding)]


def queue_id(group):
    """The verify-queue id of a group: its digest, 16 hex characters and nothing else.

    A queue id is a file name, and three guards hold it to the fingerprint's own
    grammar (`dispatch.render_advisor_prompts`, `write_guard_hook`, `synth.cost`). The
    kind of group is inside the digest, so a release's id and a whole record's never
    agree, and neither is a fingerprint: an answer saved under a fingerprint binds to
    no advisory."""
    return group.rsplit("-", 1)[-1]

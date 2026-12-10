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
* **A masked record is joined with nothing**, not even its own twin (`_masked`).
  Redaction runs before grouping, and it turns two different texts into one:
  `1.0+ghp_A...` and `1.0+ghp_B...` are both `1.0+[REDACTED_TOKEN]`. What two masked
  records were cannot be compared, so each finding is a group of its own, whether
  or not its record still parses (two ids that redact alike are a duplicate, and
  that record is unreadable). Its group is a digest of the WHOLE finding as the
  report will show it, its id included, so an answer saved for one binds to that
  finding and no other: after the scanner's output is written again in another
  order, the answer names a finding that is no longer there. Only two findings
  that read alike in every field are told apart by their place.

The first-party mark is not part of what a record is, and it is not compared here.
It decides only which pool a finding is grouped in: a marked finding is never
queued, so it is never grouped with an unmarked one (a mark spares its own finding
the advisor and no other scanner's). The bound of the first rule is counted before
the pools are made, over marked and unmarked records together.

Where a scanner located a record is not part of what it is either, with one
exception that is a pool too (#3765): a record located OUTSIDE the scan mount
(`evidence.located_outside`) is never grouped with one located in the tree, though
both normalise to one path. An advisor can reject the outside one for a reason that
is true only there ("not in this repository"), and one answer for both would settle
the record in the tree with it. Two outside records still group by the rules above.

Versions are compared as written, except PyPI's, whose names and versions have a
normaliser already (`first_party_advisory`). `1.2` and `1.2.0` of an npm package are
two groups: that costs an advisor slot and never joins two releases. A version says
which of the two it is (`PEP440`, `RAW`), so no text a scanner writes can spell a
normalised one.
"""
import hashlib
import heapq
import json

from scripts import evidence, first_party_advisory, redact

#: The most distinct ids one connected group may hold; `evidence.ADVISORY_IDS_MAX`
#: is the same bound on one record.
IDS_MAX = evidence.ADVISORY_IDS_MAX
#: The stamp `assign` leaves on a finding: its group. Private, stripped before the
#: report (`synth.report.assemble`), and read only through `group_of`.
GROUP_FIELD = "_advisory_group"
#: The second stamp `assign` leaves (#3748): which advisory the finding is counted as.
#: Private too; the report publishes it as `advisory` (`synth.report.assemble`), and
#: it is read only through `advisory_of`.
LABEL_FIELD = "_advisory"
PUBLIC_LABEL = "advisory"
#: One release and a common id; one whole record; the same two for a first-party one.
RELEASE_PREFIX, RECORD_PREFIX, OWN_PREFIX = "adv-", "rec-", "own-"
#: A record its scanner located outside the scan mount (#3765): a pool, as `own-` is.
OUTSIDE_PREFIX = "out-"
#: How a release's version is compared: by its PEP 440 key, or as it was written.
PEP440, RAW = "pep440", "raw"
_PYPI = "PyPI"
#: Every mask `redact` writes starts so (pinned by tests/test_advisory_groups.py).
_MASK = redact.MASK


def _digest(*parts):
    """A digest of `parts` in which no two lists of parts spell the same text."""
    text = "".join("%d:%s" % (len(part), part) for part in parts)
    return hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()[:16]


def release_key(record):
    """(ecosystem, package, version) as compared, or None for a record that is not one
    release (`evidence.has_release_identity`). As written, except PyPI.

    The version is `(PEP440, key)` or `(RAW, text)`, never a bare text (#3835 gate 1).
    A PEP 440 key used to be compared as its `repr`, in the same place as a version
    kept as written, so a version WRITTEN as that repr
    (`(0, (1,), None, None, None, None)`) was `1.0`: two releases, one answer."""
    if not evidence.has_release_identity(record):
        return None
    ecosystem, package, version = (record["ecosystem"], record["package"],
                                   (RAW, record["version"]))
    if ecosystem == _PYPI:
        # ASCII only (#3835 gate 2). Both normalisers lower-case, and lower-casing
        # folds letters that are not the ASCII one: `1.0+\u212a` (a Kelvin sign) was
        # `1.0+k`. A name or version that is not ASCII is neither a PEP 503 name nor
        # a PEP 440 version, and is compared as written.
        if package.isascii():
            package = first_party_advisory.pep503_name(package)
        key, unkeyable = first_party_advisory.pep440_keyed(record["version"])
        if record["version"].isascii() and not unkeyable and not isinstance(key, str):
            version = (PEP440, repr(key))   # a PEP 440 version: its equal spellings agree
    return ecosystem, package, version


def _masked(finding, carried):
    """Whether redaction changed, or would change, what tells this finding's advisory
    from another: what it carries as its record (`carried`, every string of it,
    readable or not), its rule id, its artifact or its file (#3835 gates 1 and 2).

    Read off the text, because the change happens elsewhere and earlier: a scanner's
    capture is redacted as it is written (`tool_capture`), and synthesis redacts
    every finding before it groups any. A text that holds a mask may once have been
    anything. One that `redact` would still change is not yet what the report will
    say. Either way the finding is compared with nothing. A scanner that writes
    `[REDACTED` itself is treated the same, which costs an advisor slot."""
    location = finding.get("location")
    texts = list(carried)
    texts.append(str(evidence.tool_rule_id(finding) or ""))
    texts.append(evidence.artifact_term(finding) or "")
    texts.append(str((location.get("file") if isinstance(location, dict) else "") or ""))
    return redact.masked("\n".join(texts))


def _pool(finding):
    """The pool a finding is grouped in, as the prefix of its group: first-party
    (`own-`), located outside the scan mount (`out-`), both, or neither. No group
    holds findings of two pools, and the pool is inside every digest."""
    return ((OWN_PREFIX if evidence.is_first_party_advisory(finding) else "")
            + (OUTSIDE_PREFIX if evidence.located_outside(finding) else ""))


def _whole(finding, record, own=""):
    """The digest of one scanner's whole record, WITH the rule id and the artifact the
    finding was keyed by before it carried a record (#3835 r1 F1).

    A record that is not one release has lost what tells two findings apart:
    dependency-check with no purl says `{ids: [CVE-1]}` of `a-1.0.jar` and of
    `b-2.0.jar` alike, and two advisories with 40 aliases each are both "more than
    32 ids". Grouped by the record alone, those were one row and one advisor
    answer. The rule id and `evidence.artifact_term` kept them apart before
    (#2225, #2352), and they still do.

    `dropped` is left out (#3846 gate 1): it says what the writer did not carry, not
    what the advisory is, and a record groups as it did before the key existed. Two
    reports of one advisory, one of them with an alias the writer dropped, are one
    group, one question and one advisor slot."""
    told = {key: value for key, value in record.items() if key != evidence.ADVISORY_DROPPED}
    return _digest(own + RECORD_PREFIX, str(evidence.tool_name(finding) or ""),
                   str(evidence.tool_rule_id(finding) or ""),
                   json.dumps(evidence.artifact_term(finding)),
                   json.dumps(told, sort_keys=True, ensure_ascii=True))


def release_digest(ecosystem, package, version, common, own=""):
    """The digest of one release (as compared) and the lowest id common to a group.
    `version` is `release_key`'s pair, and both halves are digested. `own` is the
    pool's prefix (`_pool`): a marked group and an unmarked one of the same release
    are two groups, so they are two digests (#3835 r1 F4), and so are an outside one
    and one in the tree."""
    kind, text = version
    return _digest(own + RELEASE_PREFIX, ecosystem, package, kind, text, common)


def _shown(finding):
    """One masked finding as the report will show it: every field but the stamp,
    redacted (the driver's list is not, and synthesis's is; redaction of a redacted
    text changes nothing, so both read the same)."""
    shown = redact.redact_tree({key: value for key, value in finding.items()
                                if key not in (GROUP_FIELD, LABEL_FIELD)})
    return json.dumps(shown, sort_keys=True, ensure_ascii=True, default=str)


def _masked_digest(shown, place):
    """The digest of one masked finding: all of it (`_shown`), and its place among
    the masked findings that read the same in every field (#3835 gate 2).

    Not its place among the run's findings. That place, and the scanner ids that
    follow it, move when a capture is written again in another order, and an answer
    saved for the first of two masked releases then settled the second."""
    return _digest("masked-", shown, str(place))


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
        self.assigned: set[int] = set()         # id() of each finding `assign` went over
        self.groups: dict[int, str] = {}        # id(finding) -> its group
        self.labels: dict[int, str] = {}        # id(finding) -> its advisory (#3748)
        self.read: dict[int, str | None] = {}   # id(finding) -> what was read of it (`_read`)
        self.over_bound_groups = 0              # connected groups over `IDS_MAX` ids
        self.over_bound_records = 0             # the records in them, plus the next
        self.counted_records = 0                # records whose adapter counted its ids
        self.masked_records = 0                 # records redaction changed (`_masked`)

    def is_of(self, findings):
        """Whether these findings carry exactly the stamps this assignment gave them:
        the same findings, in any order, none added, no stamp changed since, and
        nothing the assignment read of a finding changed since (`_read`)."""
        seen = set()
        for finding in findings:
            if not isinstance(finding, dict):
                continue
            seen.add(id(finding))
            if (id(finding) not in self.assigned
                    or finding.get(GROUP_FIELD) != self.groups.get(id(finding))
                    or finding.get(LABEL_FIELD) != self.labels.get(id(finding))
                    or _read(finding) != self.read.get(id(finding))):
                return False
        return seen == self.assigned

    def unjoined(self):
        """What was left unjoined, as the report discloses it (#3748): scanner
        records that each stand alone, so each is counted by itself."""
        return {"over_bound_groups": self.over_bound_groups,
                "over_bound_records": self.over_bound_records,
                "counted_records": self.counted_records,
                "masked_records": self.masked_records}


def _read(finding):
    """What an assignment read of one finding to decide its group and its advisory,
    as one text, or None for a finding that carries no record: the record as it is
    carried, the rule id, the artifact, the file and the pool (#3840 r2). A finding
    in which any of these changed after `assign` no longer has the stamps it would
    be given, and `Assignment.is_of` refuses it."""
    if evidence.carried_advisory_text(finding) is None:
        return None
    tool_evidence = finding.get("tool_evidence")
    location = finding.get("location")
    return json.dumps(
        [tool_evidence.get(evidence.ADVISORY_RECORD) if isinstance(tool_evidence, dict) else None,
         evidence.tool_rule_id(finding), evidence.artifact_term(finding),
         location.get("file") if isinstance(location, dict) else None, _pool(finding)],
        sort_keys=True, ensure_ascii=True, default=str)


def _plan(findings):
    """The group of every finding that carries a readable record, and of every one
    whose record, readable or not, redaction touched."""
    plan = Assignment()
    carrying = []
    places: dict[str, int] = {}
    for finding in findings:
        if not isinstance(finding, dict):
            continue
        plan.read[id(finding)] = _read(finding)
        carried = evidence.carried_advisory_text(finding)
        if carried is None:
            continue
        record = evidence.advisory_record(finding)
        if record is not None and "ids_over_bound" in record:
            plan.counted_records += 1
        if _masked(finding, carried):
            # Joined with nothing, and compared with nothing: not in `connected`.
            own = _pool(finding)
            shown = _shown(finding)
            place = places[shown] = places.get(shown, -1) + 1
            plan.masked_records += 1
            plan.groups[id(finding)] = own + RECORD_PREFIX + _masked_digest(shown, place)
        elif record is not None:
            carrying.append((finding, record))
    alone = set()
    for group in connected([record.get("ids") or [] for _f, record in carrying]):
        distinct = {one for index in group for one in carrying[index][1].get("ids") or []}
        if len(distinct) > IDS_MAX:
            plan.over_bound_groups += 1
            plan.over_bound_records += len(group)
            alone.update(group)
        elif distinct:
            # #3748: what the headline counts once. The same advisory, by the first
            # rule alone: every package, version, scanner, file and pool it was
            # reported against. A digest of its ids, and never the ids.
            label = _digest("advisory-", *sorted(distinct))
            for index in group:
                plan.labels[id(carrying[index][0])] = label
    pools: dict[tuple, list[int]] = {}
    for index, (finding, record) in enumerate(carrying):
        own = _pool(finding)
        release = None if index in alone else release_key(record)
        if release is None:
            plan.groups[id(finding)] = own + RECORD_PREFIX + _whole(finding, record, own)
        else:
            pools.setdefault((own,) + release, []).append(index)
    for (own, ecosystem, package, version), members in pools.items():
        # The id the most records hold, the lowest of those, is taken first: it is
        # common to every record taken with it, and no lower id is. Its holders are
        # one group, and the rest are asked again. One pass (#3835 gate 3): each id's
        # holders are indexed once, and a heap entry whose count has gone stale is put
        # back with the count it has now. Counts only fall, so the first entry that
        # is not stale is the largest.
        holders: dict[str, set[int]] = {}
        for index in members:
            for one in carrying[index][1]["ids"]:
                holders.setdefault(one, set()).add(index)
        heap = [(-len(held), one) for one, held in holders.items()]
        heapq.heapify(heap)
        while heap:
            count, common = heapq.heappop(heap)
            live = len(holders[common])
            if live != -count:
                if live:
                    heapq.heappush(heap, (-live, common))
                continue
            group = own + RELEASE_PREFIX + release_digest(ecosystem, package, version, common,
                                                          own)
            for index in sorted(holders[common]):
                plan.groups[id(carrying[index][0])] = group
                for one in carrying[index][1]["ids"]:
                    holders[one].discard(index)
    return plan


def assign(findings):
    """Decide every group over the whole run, and stamp each finding with its own.
    A finding with no group (no readable record, and none that redaction touched)
    carries no stamp afterwards, whatever it came with. Returns the `Assignment`,
    for what was left unjoined."""
    plan = _plan(findings)
    for finding in findings:
        if not isinstance(finding, dict):
            continue
        plan.assigned.add(id(finding))
        group = plan.groups.get(id(finding))
        if group is None:
            finding.pop(GROUP_FIELD, None)
        else:
            finding[GROUP_FIELD] = group
        label = plan.labels.get(id(finding))
        if label is None:
            finding.pop(LABEL_FIELD, None)
        else:
            finding[LABEL_FIELD] = label
    return plan


def advisory_of(finding):
    """The advisory a finding is counted as (#3748), or None: 16 hex characters that
    every finding of one advisory shares, across packages, versions, scanners, files
    and pools.

    Only the stamp `assign` left, on a finding that carries a record. A finding with
    no ids, a masked one, and one in a group over the bound have none: each is
    counted by itself, as every finding was before, so a count made with these can
    only be lower than the number of rows."""
    if evidence.carried_advisory_text(finding) is None:
        return None
    stamped = finding.get(LABEL_FIELD)
    return stamped if isinstance(stamped, str) and stamped else None


def group_of(finding):
    """The group of a finding that carries a readable advisory record, or a record
    redaction touched; else None.

    The stamp `assign` left, which only a tool-sourced finding that carries a record
    can hold. One that was never stamped is grouped as if it were alone in the run."""
    if evidence.carried_advisory_text(finding) is None:
        return None
    stamped = finding.get(GROUP_FIELD)
    if isinstance(stamped, str) and stamped:
        return stamped
    return _plan([finding]).groups.get(id(finding))


def queue_id(group):
    """The verify-queue id of a group: its digest, 16 hex characters and nothing else.

    A queue id is a file name, and three guards hold it to the fingerprint's own
    grammar (`dispatch.render_advisor_prompts`, `write_guard_hook`, `synth.cost`). The
    kind of group is inside the digest, so a release's id and a whole record's never
    agree, and neither is a fingerprint: an answer saved under a fingerprint binds to
    no advisory."""
    return group.rsplit("-", 1)[-1]

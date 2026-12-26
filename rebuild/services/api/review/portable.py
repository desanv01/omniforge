"""Private v4 Review appendix. The caller holds the authorized case transaction.

No action is dispatched during recovery. Only terminal activity, immutable
evidence and reviewed records are portable. All local authority is reissued.
"""
from datetime import datetime
from hashlib import sha256
from uuid import UUID, uuid4

from services.api import db
from services.api.ai_disclosure import compact
from services.api.errors import Problem
from . import contracts, edits, journal, relations, source_links

MAX_BYTES = 16 << 20
MAX_ACTIVITY = 1502
KINDS = {"browser", "copy"} | source_links.KINDS | relations.KINDS
ACTIONS = ({"archive", "unarchive", "remove", "admit", "observe", "cancel", "decline",
            "edit_publish", "edit_rollback"} | (source_links.ACTIONS - source_links.READS)
           | set(relations.WRITES))
TERMINAL = {"committed", "declined", "canceled", "interrupted", "failed"}


def _require(condition):
    if not condition:
        raise ValueError()


def _invalid():
    raise Problem(409, "review_recovery", "conflict",
                  "The complete Review history could not be verified. Keep the original profile.")


def _number(value, minimum=0, maximum=journal.LIMIT):
    _require(type(value) is int and minimum <= value <= maximum)


def _identity(value):
    _require(journal.identifier(value).int != 0)


def _instant(value):
    result = datetime.fromisoformat(value)
    _require(result.tzinfo is not None and journal.instant(result) == value)
    return result


def _hash(value):
    return sha256(compact(value).encode("utf-8")).hexdigest()


def _sealed(value):
    return {**value, "sha256": _hash(value)}


def _check(value, *keys):
    journal.fields(value, *keys, "sha256")
    _require(value["sha256"] == _hash({k: value[k] for k in keys}))


def _link(row, epoch):
    """Rebind an exported citation to the destination grant, never a saved key."""
    request = contracts.NewLink.model_validate_json(compact({
        "expected_revision": row["case_revision"], "access_revision": str(epoch),
        "reason": row["reason"], "page": row["page"], "member": row["member"]}))
    _require(request.reason == row["reason"] and request.page.model_dump(mode="json") == row["page"]
             and request.member.model_dump(mode="json") == row["member"])
    return contracts.SavedLink(request=request, page_sha256=row["page_sha256"], member_sha256=row["member_sha256"])


def _snapshot(value, case_id):
    journal.fields(value, "selection", "repository", "revision", "issuer", "local_revision", "enumeration",
                   "tree_sha256", "snapshot_sha256", "total_bytes", "members", "manifest_sha256")
    selection = source_links.Selection.model_validate_json(compact(value["selection"]))
    _require(selection.repository == value["repository"] and value["enumeration"] == "supplied_set"
             and value["local_revision"] == "local:" + value["snapshot_sha256"])
    manifest = {k: v for k, v in value.items() if k != "manifest_sha256"}
    _require(db.digest(["review-source-v1", str(case_id), manifest]) == value["manifest_sha256"])
    origins = {(str(pin.association_id), pin.association_revision, pin.sha256) for pin in selection.origins}
    members = value["members"]
    _require(type(members) is list and 1 <= len(members) <= source_links.MAX_RECORDS)
    used, identities = set(), set()
    for item in members:
        journal.fields(item, "id", "path", "sha256", "bytes", "encoding", "newline", "editable",
                       "association_id", "association_revision", "origin_sha256", "origin_bytes")
        _identity(item["id"])
        _require(item["id"] not in identities)
        identities.add(item["id"])
        used.add((item["association_id"], item["association_revision"], item["origin_sha256"]))
        _number(item["bytes"], 0, 1 << 20)
    _number(value["total_bytes"], 0, 8 << 20)
    _require(used == origins and len(origins) == len(selection.origins)
             and sum(item["bytes"] for item in members) == value["total_bytes"])


def _scan(value, prior):
    journal.fields(value, "snapshot_id", "method", "version", "ruleset_sha256", "grammar",
                   "coverage", "members", "findings")
    parent = prior[value["snapshot_id"]]
    _require(parent["kind"] == "snapshot")
    members = parent["data"]["members"]
    _require([i["member_id"] for i in value["members"]] == [i["id"] for i in members])
    counts = value["coverage"]
    journal.fields(counts, "planned", "eligible", "skipped", "reviewed", "malformed", "truncated")
    for count in counts.values():
        _number(count, 0, len(members))
    _require(len(members) == counts["planned"] == counts["skipped"] + counts["eligible"]
             and counts["eligible"] == counts["reviewed"] + counts["malformed"] + counts["truncated"])
    for member in value["members"]:
        journal.fields(member, "member_id", "locations", "reason", "outcome")
        for loc in member["locations"]:
            journal.fields(loc, "kind", "label", "start_byte", "end_byte")
    for finding in value["findings"]:
        journal.fields(finding, "id", "member_id", "start_byte", "end_byte", "passage_sha256",
                       "message", "severity", "confidence", "status", "revision")
        _identity(finding["id"])
        _require(any(m["id"] == finding["member_id"] for m in members))


def _relation(row, case_id, prior, links):
    value, kind = row["data"], row["kind"]
    journal.fields(value, "schema_version", "method", "request", "proof", "sha256")
    body = {k: v for k, v in value.items() if k != "sha256"}
    _require(value["method"] == "review-v1" and type(value["schema_version"]) is int
             and value["schema_version"] == 1
             and db.digest([str(case_id), row["id"], kind, body]) == value["sha256"])
    request, proof = value["request"], value["proof"]
    if kind == "asset":
        relations._asset(request)
        _require(proof == {})
    elif kind == "anchor":
        journal.fields(proof, "binding", "artifact", "association", "passage_sha256")
        target, key = request["kind"], request["id"]
        extra = {"link": ["side"], "browser": ["sequence", "start_byte", "end_byte"],
                 "member": ["member_id", "start_byte", "end_byte"], "finding": ["finding_id"]}[target]
        journal.fields(request, "kind", "id", *extra)
        if target == "link":
            _require(key in links and _instant(links[key]["at"]) <= _instant(row["at"]))
        else:
            _require(prior[key]["kind"] == {"member": "snapshot", "browser": "browser", "finding": "scan"}[target])
    elif kind == "selection":
        journal.fields(request, "label", "node_ids")
        journal.fields(proof, "pins")
        nodes = request["node_ids"]
        _require(type(nodes) is list and 1 <= len(nodes) <= relations.traversal.MAX_NODES
                 and len(set(nodes)) == len(nodes) and all(prior[key]["kind"] in {"asset", "anchor"} for key in nodes))
        _require(proof["pins"] == {key: prior[key]["data"]["sha256"] for key in nodes})
    else:
        journal.fields(request, "selection_id", "source", "target", "predicate", "provenance", "status",
                       "reason", "citations", "valid_from", "valid_until", "previous_id")
        journal.fields(proof, "revision", "selection", "previous")
        selection = prior[request["selection_id"]]
        _require(selection["kind"] == "selection" and proof["selection"] == selection["data"]["sha256"])
        nodes = selection["data"]["request"]["node_ids"]
        _require(request["source"] in nodes and (request["target"] is None or request["target"] in nodes))
        for citation in request["citations"]:
            journal.fields(citation, "id", "stance")
            _require(citation["id"] in nodes and prior[citation["id"]]["kind"] == "anchor")
        revision = 1
        if request["previous_id"] is None:
            _require(proof["previous"] is None)
        else:
            previous = prior[request["previous_id"]]
            _require(previous["kind"] == "declaration" and proof["previous"] == previous["data"]["sha256"])
            _require(all(request[k] == previous["data"]["request"][k]
                         for k in ("selection_id", "source", "target", "predicate")))
            revision += previous["data"]["proof"]["revision"]
        _number(proof["revision"], revision, revision)


def _record(row, case_id, prior, links):
    kind, value = row["kind"], row["data"]
    _require(kind in KINDS and type(value) is dict and type(row["archived"]) is bool)
    _require(not row["archived"] or kind == "browser")
    if kind == "browser":
        # Rebuild both supplied projections and fixed example receipts. This
        # verifier compares the bundled fixture and never starts a browser.
        relations._session(value)
    elif kind == "snapshot":
        _snapshot(value, case_id)
    elif kind == "scan":
        _scan(value, prior)
    elif kind == "decision":
        choice = source_links.Decision.model_validate_json(compact(value))
        scan = prior[value["scan_id"]]
        _require(scan["kind"] == "scan" and any(f["id"] == value["finding_id"] for f in scan["data"]["findings"]))
        if choice.contradiction:
            _require(prior[str(choice.contradiction.snapshot_id)]["kind"] == "snapshot")
    elif kind == "copy":
        journal.fields(value, "snapshot_id", "member_id", "revision", "operation", "parent_id", "target_id",
                       "reason", "base_sha256", "parent_snapshot_sha256", "snapshot_sha256", "manifest_sha256",
                       "sha256", "bytes", "text", "spans", "changed_lines", "before", "after")
        parent = prior[value["snapshot_id"]]
        _require(parent["kind"] == "snapshot" and any(m["id"] == value["member_id"] for m in parent["data"]["members"]))
        for key in ("parent_id", "target_id"):
            if value[key] is not None:
                other = prior[value[key]]
                _require(other["kind"] == "copy" and edits._key(other["data"]) == edits._key(value))
        for quality in (value["before"], value["after"]):
            journal.fields(quality, "outcome", "reason", "findings", "method", "version", "ruleset_sha256")
        for span in value["spans"]:
            journal.fields(span, "start_byte", "end_byte", "replacement_bytes")
        raw = value["text"].encode("utf-8")
        edits._profile(raw)
        _require(len(raw) == value["bytes"] and sha256(raw).hexdigest() == value["sha256"])
    else:
        _relation(row, case_id, prior, links)


def _validate(appendix, case_id, revision):
    if len(compact(appendix).encode("utf-8")) > MAX_BYTES:
        journal.full()
    _check(appendix, "schema_version", "case_id", "case_revision", "version", "excluded_drafts",
           "links", "records", "activity")
    _number(appendix["schema_version"], 1, 1)
    _identity(appendix["case_id"])
    _require(appendix["case_id"] == str(case_id))
    _number(appendix["case_revision"], revision, revision)
    _number(appendix["excluded_drafts"], 0, journal.COUNT)
    for key in ("links", "records", "activity"):
        _require(type(appendix[key]) is list)
    occupied = len(appendix["records"]) + appendix["excluded_drafts"]
    _require(len(appendix["links"]) <= contracts.MAX_LINKS and occupied <= journal.COUNT - contracts.MAX_LINKS)
    _require(len(appendix["activity"]) <= MAX_ACTIVITY)
    _number(appendix["version"], occupied)
    ids, links, records = set(), {}, {}
    for group in ("links", "records", "activity"):
        last, link_revision = None, 0
        for index, item in enumerate(appendix[group], 1):
            key = item["id"]
            _identity(key)
            _require(key not in ids)
            ids.add(key)
            timestamp = _instant(item["at"])
            _require(last is None or timestamp >= last)
            last = timestamp
            if group == "links":
                _check(item, "id", "at", "case_revision", "reason", "page", "member",
                       "page_sha256", "member_sha256")
                _number(item["case_revision"], max(3, link_revision), revision)
                link_revision = item["case_revision"]
                _link(item, case_id)  # Placeholder for validating the closed pin model only.
                links[key] = item
            else:
                _number(item["seq"], index, index)
                if group == "records":
                    _check(item, "id", "at", "seq", "kind", "archived", "data")
                    _record(item, case_id, records, links)
                    records[key] = item
                else:
                    _check(item, "id", "at", "seq", "action", "status")
                    _require(item["action"] in ACTIONS and item["status"] in TERMINAL)
                    _require(item["status"] == "committed" or item["action"] in ("admit", "observe"))
    _require(sum(item["status"] == "committed" for item in appendix["activity"]) <= appendix["version"])
    return appendix


_BAD_INPUT = (ValueError, TypeError, KeyError, IndexError, AttributeError, RecursionError, OverflowError)


def validate(appendix: dict, case_id: UUID, revision: int) -> dict:
    """Check the wire and dependency order without storage or runtime access."""
    try:
        return _validate(appendix, case_id, revision)
    except Problem as exc:
        if exc.status == 413:
            raise
    except _BAD_INPUT:
        pass
    _invalid()


class _Committed:
    """Use one complete authorized view, excluding private drafts from all validators."""
    def __init__(self, j, rows):
        self.links, self.version = j.links, j.version
        self.rows = [row for row in rows if row["kind"] != "draft"]
        self.index = {row["id"]: row for row in self.rows}

    def records(self, *, kind=None):
        return [r for r in self.rows if kind is None or r["kind"] == kind]

    def get(self, record_id, kind=None):
        row = self.index[record_id]
        _require(kind is None or row["kind"] == kind)
        return row


def _capture(j):
    rows = j.records()
    view = _Committed(j, rows)
    link_rows = j.sql("""SELECT * FROM review_links WHERE case_id=:case AND owner_id=:owner
        ORDER BY created_at,id LIMIT 33 FOR SHARE""").mappings().all()
    # A revoked record must block the entire export, even if all of its
    # descendants are hidden too. Never report an inaccessible row count.
    counts = j.sql("""SELECT (SELECT count(*) FROM review_records
        WHERE case_id=:case AND kind<>'removed'),(SELECT count(*) FROM review_links WHERE case_id=:case)""").one()
    _require(tuple(counts) == (len(rows), len(link_rows)))
    links = []
    for row in link_rows:
        current = j.links.reopen(row)
        request = row["body"]["request"]
        links.append(_sealed(dict(id=str(current.id), at=journal.instant(current.created_at),
            case_revision=current.case_revision, reason=current.reason, page=request["page"], member=request["member"],
            page_sha256=current.page.passage_sha256, member_sha256=current.member.passage_sha256)))
    source_links.validate_records(view)
    edits.validate_records(view)
    relations.validate_records(view)
    # Reindex after omissions. Do not expose original sequence gaps or retain
    # approval keys, request hashes, bindings, job parameters or action results.
    records = [_sealed(dict(row, seq=i)) for i, row in enumerate(view.rows, 1)]
    receipts = j.sql("""SELECT id,action,status,at FROM review_actions
        WHERE case_id=:case AND owner_id=:owner AND grant_id=:grant
        AND status IN ('committed','failed','canceled','interrupted','declined')
        AND (token IS NULL OR status<>'committed') AND action NOT IN ('edit_draft','edit_discard')
        ORDER BY seq,id LIMIT 1503 FOR SHARE""", grant=j.links.access_revision).mappings()
    activity = [_sealed(dict(id=str(row["id"]), seq=i, action=row["action"], status=row["status"],
                             at=journal.instant(row["at"]))) for i, row in enumerate(receipts, 1)]
    result = _sealed(dict(schema_version=1, case_id=str(j.links.case_id), case_revision=j.links.revision,
                          version=j.version, excluded_drafts=len(rows) - len(records), links=links,
                          records=records, activity=activity))
    return validate(result, j.links.case_id, j.links.revision)


def capture(j) -> dict:
    try:
        return _capture(j)
    except Problem as exc:
        if exc.status == 413:
            raise
    except _BAD_INPUT:
        pass
    _invalid()


def _restore_link(j, item):
    saved = _link(item, j.links.access_revision)
    request = saved.request
    j.sql("""INSERT INTO review_links
        (case_id,owner_id,id,case_revision,created_at,key_hash,request_hash,page_id,member_id,body)
        VALUES (:case,:owner,:id,:revision,:at,:key,:digest,:page,:member,CAST(:body AS jsonb))""",
        id=UUID(item["id"]), revision=item["case_revision"], at=_instant(item["at"]),
        key=db.digest(str(uuid4())), digest=db.digest(request.model_dump(mode="json")),
        page=request.page.association_id, member=request.member.association_id, body=saved.model_dump_json())


def install(j, appendix):
    """Stage only in the caller's empty-destination transaction. Never start a job."""
    validate(appendix, j.links.case_id, j.links.revision)
    if j.sql("""SELECT EXISTS(SELECT FROM review_records WHERE case_id=:case)
        OR EXISTS(SELECT FROM review_links WHERE case_id=:case)
        OR EXISTS(SELECT FROM review_versions WHERE case_id=:case)
        OR EXISTS(SELECT FROM review_actions WHERE case_id=:case)""").scalar_one():
        _invalid()
    for item in appendix["links"]:
        _restore_link(j, item)
    for item in appendix["records"]:
        key = UUID(item["id"])
        j.sql("""INSERT INTO review_records(case_id,owner_id,id,seq,at,kind,archived,data,digest)
            VALUES (:case,:owner,:id,:seq,:at,:kind,:archived,CAST(:data AS jsonb),:digest)""",
            id=key, seq=item["seq"], at=_instant(item["at"]), kind=item["kind"], archived=item["archived"],
            data=journal.encoded(item["data"]), digest=db.digest(item["data"]))
        j.sql("""INSERT INTO review_locations(case_id,owner_id,record_id)
            VALUES (:case,:owner,:id)""", id=key)
    for item in appendix["activity"]:
        # Fresh opaque local placeholders satisfy the existing history schema.
        # Restored receipts have no token, deadline or executable request.
        j.sql("""INSERT INTO review_actions(case_id,owner_id,id,at,action,status,key_hash,request_hash,
            grant_id,binding,base_version) VALUES(:case,:owner,:id,:at,:action,:status,:key,:digest,
            :grant,:binding,:version)""", id=UUID(item["id"]), at=_instant(item["at"]), action=item["action"],
            status=item["status"], key=db.digest(str(uuid4())), digest=item["sha256"],
            grant=j.links.access_revision, binding=db.digest(str(uuid4())), version=appendix["version"])
    j.sql("INSERT INTO review_versions(case_id,version) VALUES(:case,:version)", version=appendix["version"])
    j.version = appendix["version"]
    if min(j.remaining()) < 0:
        journal.full()
    verify(j, appendix)


def verify(j, appendix):
    """Read back under fresh grants and compare every retained semantic field."""
    validate(appendix, j.links.case_id, j.links.revision)
    restored = capture(j)
    expected = {k: v for k, v in appendix.items() if k != "sha256"}
    expected["excluded_drafts"] = 0
    if restored["sha256"] != _hash(expected):
        _invalid()

"""Case-scoped relationship declarations and verified, bounded graph views.

Graph records have their own journal location grants. A declaration never grants
access to its endpoints or supporting passages. No graph-derived state rides on
the generic journal listing.
"""
from datetime import datetime
from hashlib import sha256
import json
import re
import time
from uuid import uuid4

from infra.investigation import evidence_graph_traversal as traversal
from packages.contracts.investigation import evidence_relations as limits
from services.api import db
from services.api.errors import Problem
from . import browser_import, journal, source_links
from .contracts import MAX_PASSAGE, NewLink
from .store import unavailable

READS = {"relation_options", "relation_view", "relation_verify"}
KINDS = {"asset", "anchor", "selection", "declaration"}
WRITES = {"relation_asset": "asset", "relation_anchor": "anchor",
          "relation_select": "selection", "relation_declare": "declaration"}
ACTIONS = READS | set(WRITES)
PREDICATES = {"contains", "references", "precedes", "related_to"}
STATUSES = {"confirmed", "disputed", "unresolved"}
PROVENANCE = {"declared", "extracted", "inferred", "unknown"}


def _require(condition):
    if not condition:
        journal.invalid()


def _safe(value):
    if type(value) is dict:
        for item in value.values():
            _safe(item)
    elif type(value) is list:
        for item in value:
            _safe(item)
    elif type(value) in (int, float):
        _require(type(value) is int and 0 <= value <= journal.LIMIT)


def _canonical(value):
    _safe(value)
    return json.dumps(value, ensure_ascii=False, allow_nan=False, sort_keys=True, separators=(",", ":"))


def _instant(value):
    if value is None:
        return None
    _require(type(value) is str and re.fullmatch(
        r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|\+00:00)", value))
    return datetime.fromisoformat(value)


def _text(value, length=100):
    _require(type(value) is str and 1 <= len(value) <= length and NewLink.portable_reason(value) == value)


def _review(data):
    _require(data["provenance"] in PROVENANCE and data["status"] in STATUSES)
    _text(data["reason"], 500)


def _asset(data):
    journal.fields(data, "label", "aliases", "provenance", "observed_at", "freshness", "status", "reason")
    _review(data)
    _text(data["label"])
    aliases = data["aliases"]
    _require(type(aliases) is list and len(aliases) <= 8 and len(set(aliases)) == len(aliases))
    for alias in aliases:
        _text(alias)
    _instant(data["observed_at"])
    _require(data["freshness"] in {"current", "stale", "unknown"})


def _session(data):
    if data["kind"] != "example":
        return browser_import.validate_session(data)
    from . import example
    receipt = data["receipt"]
    _require(_instant(receipt["started_at"]) and type(receipt["duration_ms"]) is int
             and 0 <= receipt["duration_ms"] < 15000)
    raw = {k: v for k, v in receipt.items() if k not in {"started_at", "duration_ms", "clean"}}
    checked = example._receipt(journal.encoded(raw).encode(), receipt["started_at"], receipt["duration_ms"])
    if db.digest(journal.observation(checked)) != db.digest(data):
        unavailable()
    return data


class _Graph:
    """Per-request cache only. All inputs come from the caller's locked transaction."""

    def __init__(self, j, *, restore=False):
        self.j = j
        self.restore = restore
        self.deadline = time.monotonic() + traversal.MAX_OPERATION_MS / 1000
        self.rows = {row["id"]: row for row in j.records() if restore or not row["archived"]}
        self.sessions, self.trees, self.scans, self.links = {}, {}, set(), {}
        self.verified = {}

    def check(self):
        if time.monotonic() >= self.deadline:
            raise Problem(503, "relations_timeout", "storage", "Relationship verification timed out.")

    def row(self, key, kinds, before=None):
        self.check()
        journal.identifier(key)
        item = self.rows.get(key)
        if not item or item["kind"] not in kinds or before is not None and item["seq"] >= before:
            unavailable()
        return item

    def anchor(self, request, before):
        kind, key = request["kind"], request["id"]
        origin = journal.identifier(key)
        association = None
        if kind == "link":
            journal.fields(request, "kind", "id", "side")
            side = request["side"]
            _require(side in {"page", "member"})
            if key not in self.links:
                self.links[key] = self.j.links.detail(origin)
            passage = getattr(self.links[key], side)
            association = str(passage.association_id)
            label, text = passage.original_name, passage.text
            start, end = passage.start_byte, passage.end_byte
            artifact = passage.sha256
            _require(len(text.encode()) == end - start and sha256(text.encode()).hexdigest() == passage.passage_sha256)
            binding = db.digest(passage.model_dump(mode="json"))
        else:
            finding = None
            if kind == "browser":
                journal.fields(request, "kind", "id", "sequence", "start_byte", "end_byte")
                seq = request["sequence"]
                _require(type(seq) is int and seq >= 0)
                data = self.row(key, {"browser"}, before)["data"]
                if key not in self.sessions:
                    self.sessions[key] = _session(data)
                session = self.sessions[key]
                content, label = session["text"], session["name"]
                if seq:
                    _require(seq <= len(session["exchanges"]))
                    exchange = session["exchanges"][seq - 1]
                    _require(exchange["sequence"] == seq)
                    content, label = exchange["body"], f"{label} · {seq}"
                _require(type(content) is str)
                raw = content.encode()
                artifact = session["sha256"]
                binding = db.digest(session)
            else:
                if kind == "finding":
                    journal.fields(request, "kind", "id", "finding_id")
                    scan = self.row(key, {"scan"}, before)
                    data = scan["data"]
                    snapshot = data["snapshot_id"]
                    self.row(snapshot, {"snapshot"}, scan["seq"])
                    if key not in self.scans:
                        source_links._checked_scan(self.j, data)
                        self.scans.add(key)
                    finding = next((f for f in data["findings"] if f["id"] == request["finding_id"]), None)
                    if not finding:
                        unavailable()
                    member_id = finding["member_id"]
                else:
                    _require(kind == "member")
                    journal.fields(request, "kind", "id", "member_id", "start_byte", "end_byte")
                    snapshot, member_id = key, request["member_id"]
                self.row(snapshot, {"snapshot"}, before)
                if snapshot not in self.trees:
                    self.trees[snapshot] = source_links.load(self.j, snapshot)
                manifest, _, tree = self.trees[snapshot]
                member = next((m for m in manifest["members"] if m["id"] == member_id), None)
                if not member or member["encoding"] == "binary":
                    unavailable()
                label = member["path"]
                raw = tree.content_for(label)
                artifact, association = member["origin_sha256"], member["association_id"]
                binding = db.digest([manifest["manifest_sha256"], member, finding])
            span = finding or request
            start, end = span["start_byte"], span["end_byte"]
            _require(type(start) is int and type(end) is int and 0 <= start < end <= min(len(raw), start + MAX_PASSAGE))
            text = raw[start:end].decode("utf-8")
            if finding and finding["passage_sha256"] != sha256(text.encode()).hexdigest():
                unavailable()
        pin = dict(request, start_byte=start, end_byte=end, passage_sha256=sha256(text.encode()).hexdigest())
        return dict(kind=kind, label=label, pin=pin, text=text), dict(
            binding=binding, artifact=artifact, association=association, passage_sha256=pin["passage_sha256"])

    def selection(self, data, before, *, complete):
        journal.fields(data, "label", "node_ids")
        _text(data["label"])
        ids = data["node_ids"]
        _require(type(ids) is list and 1 <= len(ids) <= traversal.MAX_NODES and len(set(ids)) == len(ids))
        nodes, artifacts, associations = {}, set(), set()
        for key in ids:
            try:
                node = self.resolve(key, {"asset", "anchor"}, before)
            except Problem as error:
                if complete or error.status not in {404, 409}:
                    raise
                continue
            nodes[key] = node
            if node["kind"] != "asset":
                meta = self.rows[key]["data"]["proof"]
                artifacts.add(meta["artifact"])
                if meta["association"]:
                    associations.add(meta["association"])
        _require(len(artifacts) <= limits.MAX_ARTIFACTS and len(associations) <= limits.MAX_ASSOCIATIONS
                 and len(nodes) <= limits.MAX_LOCATIONS)
        if not nodes:
            unavailable()
        return nodes

    def declaration(self, data, before):
        journal.fields(data, "selection_id", "source", "target", "predicate", "provenance", "status",
                       "reason", "citations", "valid_from", "valid_until", "previous_id")
        _review(data)
        start, end = _instant(data["valid_from"]), _instant(data["valid_until"])
        _require(not start or not end or start < end)
        nodes = self.resolve(data["selection_id"], {"selection"}, before)
        source, target = data["source"], data["target"]
        _require(data["predicate"] in PREDICATES and source != target)
        _require(target is not None or data["status"] == "unresolved")
        if source not in nodes or target is not None and target not in nodes:
            unavailable()
        refs = data["citations"]
        _require(type(refs) is list and 1 <= len(refs) <= limits.MAX_REFS)
        seen = set()
        for ref in refs:
            journal.fields(ref, "id", "stance")
            _require(ref["stance"] in {"support", "contradiction", "unresolved"} and ref["id"] not in seen)
            if ref["id"] not in nodes or nodes[ref["id"]]["kind"] == "asset":
                unavailable()
            seen.add(ref["id"])
        revision = 1
        if data["previous_id"] is not None:
            prior = self.resolve(data["previous_id"], {"declaration"}, before)
            _require(all(prior[k] == data[k] for k in ("selection_id", "source", "target", "predicate")))
            revision = prior["revision"] + 1
        return dict(data, revision=revision)

    def build(self, key, kind, request, before=None):
        _safe(request)
        proof = {}
        if kind == "asset":
            _asset(request)
            value = dict(request, kind="asset")
        elif kind == "anchor":
            value, proof = self.anchor(request, before)
        elif kind == "selection":
            value = self.selection(request, before, complete=self.restore or before is None)
            # Keep the original admission ceiling immutable. A revoked node's pin
            # remains internal and cannot enter the scoped payload or visibility hash.
            pins = {} if before is None else dict(self.rows[key]["data"]["proof"]["pins"])
            if before is not None and set(pins) != set(request["node_ids"]):
                unavailable()
            pins.update({identity: self.rows[identity]["data"]["sha256"] for identity in value})
            proof = {"pins": pins}
        else:
            value = self.declaration(request, before)
            prior = request["previous_id"]
            proof = {"revision": value["revision"],
                     "selection": self.rows[request["selection_id"]]["data"]["sha256"],
                     "previous": self.rows[prior]["data"]["sha256"] if prior else None}
            # A saved declaration must be reachable in its entirety, even if a
            # larger traversal later reaches its byte ceiling. All allowed
            # lookup roots have the same canonical UUID length.
            if before is None or self.restore:
                scope = request["selection_id"]
                _single(self.verified[scope], dict(value, id=key),
                        dict(selection_id=scope, edge_id=key, root=request["source"],
                             radius=1, predicate=None, status=None))
        record = dict(schema_version=1, method="review-v1", request=request, proof=proof)
        record["sha256"] = db.digest([str(self.j.links.case_id), key, kind, record])
        return value, record

    def resolve(self, key, kinds, before=None):
        row = self.row(key, kinds, before)
        if key not in self.verified:
            value, expected = self.build(key, row["kind"], row["data"]["request"], row["seq"])
            if db.digest(expected) != db.digest(row["data"]):
                unavailable()
            self.verified[key] = value
        return self.verified[key]

    def visible(self, row):
        try:
            return self.resolve(row["id"], {row["kind"]})
        except Problem as error:
            if error.status not in {404, 409}:
                raise
            return None

    def options(self):
        nodes, selections = [], []
        for key, row in self.rows.items():
            if row["kind"] in {"asset", "anchor", "selection"}:
                value = self.visible(row)
                if value is not None:
                    if row["kind"] == "selection":
                        edges = self.declarations(key)
                        replaced = {edge["previous_id"] for edge in edges}
                        ids = [edge["id"] for edge in edges]
                        selections.append(dict(id=key, label=row["data"]["request"]["label"],
                                               node_ids=list(value), edge_ids=ids,
                                               head_ids=[identity for identity in ids if identity not in replaced]))
                    else:
                        nodes.append(dict(id=key, kind=value["kind"], label=value["label"]))
        return dict(nodes=nodes, selections=selections)

    def declarations(self, selection_id):
        values = []
        for key, row in self.rows.items():
            if row["kind"] == "declaration" and row["data"]["request"]["selection_id"] == selection_id:
                value = self.visible(row)
                if value is not None:
                    values.append(dict(value, id=key))
        _require(len(values) <= limits.MAX_DECLARATIONS)
        return values

    def view(self, query):
        targeted = "edge_id" in query
        journal.fields(query, "selection_id", "root", "radius", "predicate", "status",
                       *(["edge_id"] if targeted else []))
        selection_id, root = query["selection_id"], query["root"]
        radius = query["radius"]
        _require(type(radius) is int and 1 <= radius <= traversal.MAX_RADIUS)
        _require(query["predicate"] in PREDICATES | {None} and query["status"] in STATUSES | {None})
        nodes = self.resolve(selection_id, {"selection"})
        if root not in nodes:
            unavailable()
        edges = self.declarations(selection_id)
        if targeted:
            journal.identifier(query["edge_id"])
            _require(query["predicate"] is None and query["status"] is None)
            edge = next((e for e in edges if e["id"] == query["edge_id"]), None)
            if edge is None:
                unavailable()
            payload = _single(nodes, edge, query)
        else:
            eligible = [e for e in edges if all(query[k] in (None, e[k]) for k in ("predicate", "status"))]
            payload = _traverse(nodes, eligible, query)
        # No whole-case content hash or global sequence numbers cross this boundary.
        payload_hash = sha256(payload.encode()).hexdigest()
        links = self.j.links
        visibility = db.digest([nodes, edges])
        envelope = dict(schema_version=1, payload_sha256=payload_hash, query=query,
                        case_id=str(links.case_id), owner_id=str(links.owner_id),
                        access_revision=str(links.access_revision), case_revision=links.revision,
                        head=self.j.version, visibility=visibility)
        _safe(envelope)
        return dict(payload=payload, reportSha256=payload_hash, report_sha256=db.digest(envelope))


def _single(nodes, edge, query):
    """Return one complete declaration and only its endpoints and citations."""
    ids = {edge["source"], edge["target"], *(ref["id"] for ref in edge["citations"])} - {None}
    rows = [dict(nodes[key], id=key) for key in sorted(ids)]
    payload = _canonical(dict(schema_version=1, query=query, nodes=rows,
                              edges=[dict(edge, previous_id=None)], partial=False, reasons=[]))
    if len(payload.encode()) > traversal.MAX_REPORT_BYTES:
        raise Problem(413, "relation_size", "validation",
                      "This relationship is too large to display. Use shorter or fewer citations.")
    return payload


def _traverse(nodes, eligible, query):
    """Expand only endpoints. Citation nodes cannot silently grant another traversal hop."""
    reached = {query["root"]}
    chosen = {}
    reasons = set()

    def render():
        ids = reached | {ref["id"] for edge in chosen.values() for ref in edge["citations"]}
        rows = [dict(nodes[key], id=key) for key in sorted(ids)]
        edges = [dict(edge, previous_id=edge["previous_id"] if edge["previous_id"] in chosen else None)
                 for edge in chosen.values()]
        return _canonical(dict(schema_version=1, query=query, nodes=rows, edges=edges,
                               partial=bool(reasons), reasons=sorted(reasons)))

    for _ in range(query["radius"]):
        prior = reached.copy()
        for edge in eligible:
            if edge["id"] in chosen or not prior.intersection({edge["source"], edge["target"]}):
                continue
            if len(chosen) == traversal.MAX_EDGES:
                reasons.add("edges")
                break
            expanded = {edge["source"], edge["target"]} - {None} - reached
            reached.update(expanded)
            chosen[edge["id"]] = edge
            if len(render().encode()) > traversal.MAX_REPORT_BYTES - 64:
                del chosen[edge["id"]]
                reached.difference_update(expanded)
                reasons.add("bytes")
        if reached == prior:
            break
    if any(edge["id"] not in chosen and reached.intersection({edge["source"], edge["target"]})
           for edge in eligible):
        reasons.add("radius" if not reasons else "partial")
    payload = render()
    _require(len(payload.encode()) <= traversal.MAX_REPORT_BYTES)
    return payload


def _dispatch(j, action, payload):
    _require(type(payload) is dict and type(j.version) is int and type(j.links.revision) is int)
    _safe([payload, j.version, j.links.revision])
    graph = _Graph(j)
    if action == "relation_options":
        journal.fields(payload)
        result = graph.options()
    elif action in READS:
        query = dict(payload)
        if action == "relation_verify":
            pins = query.pop("reportSha256"), query.pop("report_sha256")
        result = graph.view(query)
        if action == "relation_verify" and pins != (result["reportSha256"], result["report_sha256"]):
            journal.stale()
    else:
        kind, key = WRITES[action], uuid4()
        _, record = graph.build(str(key), kind, payload)
        if kind == "declaration":
            # The caller holds the case write lock. Check the complete history,
            # including successors no longer authorized in this projection.
            prior = payload["previous_id"]
            if prior and j.sql("""SELECT EXISTS (SELECT FROM review_records WHERE case_id=:case
                AND kind='declaration' AND data->'request'->>'previous_id'=:prior)""",
                               prior=prior).scalar_one():
                unavailable()
            # The hard storage ceiling includes declarations no longer in view.
            count = j.sql("""SELECT count(*) FROM review_records WHERE case_id=:case
                AND kind='declaration' AND data->'request'->>'selection_id'=:selection""",
                          selection=payload["selection_id"]).scalar_one()
            if count >= limits.MAX_DECLARATIONS:
                journal.full()
        graph.check()
        result = {"id": j.add(kind, record, key)}
    graph.check()
    return result


def dispatch(j, action, payload):
    try:
        return _dispatch(j, action, payload)
    except (ValueError, KeyError, TypeError, RecursionError, OverflowError, IndexError):
        journal.invalid()


def visible_records(j, records):
    """Generic state may never disclose graph content, identities, counts or ceilings."""
    return [row for row in records if row["kind"] not in KINDS]


def require_visible(j, key):
    try:
        graph = _Graph(j)
        graph.resolve(key, KINDS)
        graph.check()
    except (ValueError, KeyError, TypeError, RecursionError, OverflowError, IndexError):
        unavailable()


def require_removable(j, browser_id):
    if j.sql("""SELECT EXISTS (SELECT FROM review_records WHERE case_id=:case AND kind='anchor'
        AND data->'request'->>'kind'='browser' AND data->'request'->>'id'=:browser)""",
             browser=str(browser_id)).scalar_one():
        journal.stale()


def validate_records(j):
    """Rebuild every proof with original dependencies in order, including archived sessions."""
    try:
        graph = _Graph(j, restore=True)
        counts, replaced = {}, set()
        for key, row in graph.rows.items():
            if row["kind"] in KINDS:
                _require(row["archived"] is False)
                value = graph.resolve(key, KINDS)
                if row["kind"] == "declaration":
                    prior = value["previous_id"]
                    if prior is not None:
                        _require(prior not in replaced)
                        replaced.add(prior)
                    selection = value["selection_id"]
                    counts[selection] = counts.get(selection, 0) + 1
                    _require(counts[selection] <= limits.MAX_DECLARATIONS)
        graph.check()
    except (ValueError, KeyError, TypeError, RecursionError, OverflowError, IndexError):
        journal.stale()

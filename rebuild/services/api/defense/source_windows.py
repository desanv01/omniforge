"""Immutable, owner-scoped snapshots of supplied historical source windows."""
from typing import Literal
from uuid import UUID, uuid4

from sqlalchemy import text

from . import publication, source_evidence as source, store
from .contracts import Origin, Revision, Strict
from .engine_inputs import encoded


class Save(Strict):
    expected_case_revision: Revision
    selection: source.Supplied
    project_audit: bool = False


class Record(Strict):
    evidence: source.Evidence
    projection: Origin | None
    links: list[source.Link]


class Window(Record):
    id: UUID
    created_at: str
    case_revision: Revision


class Summary(Strict):
    id: UUID
    created_at: str
    case_revision: Revision
    channel: source.CHANNEL
    source_id: source.SourceID
    start: source.Stamp
    end: source.Stamp
    status: Literal["observed_supplied_window", "verified_empty_supplied_window", "unresolved"]
    rows: int
    projected: bool


class Listing(Strict):
    windows: list[Summary]


class Pair(Strict):
    first_id: UUID
    later_id: UUID


def _title(channel):
    return "Saved audit window" if channel == "audit" else "Saved alert window"


def _record(row, body):
    try:
        record = Record.model_validate_json(encoded(body))
        if (row["kind"] == "source_window" and row["title"] == _title(record.evidence.selection.channel)
                and row["id"] == row["series_id"] and row["parent_id"] is None and row["revision"] == 1
                and encoded(record.model_dump(mode="json")) == encoded(body)):
            return record
    except (TypeError, ValueError, RecursionError):
        pass
    store.corrupt()


def validate_entry(row, body, read_origin):
    """Validate both ends of every projected locator against retained originals."""
    record = _record(row, body)
    selection, pin = record.evidence.selection, record.projection
    original = read_origin(selection.origin)
    if pin is not None:
        projected = source.project_audit(original, selection)
        if (not pin.association_id.int or pin.association_id == selection.origin.association_id
                or pin.association_revision != 1 or pin.sha256 != projected.projection_sha256
                or list(projected.links) != record.links or read_origin(pin) != projected.original
                or projected.evidence != record.evidence):
            store.corrupt()
    elif record.links or record.evidence != source.parse_export(original, selection):
        store.corrupt()
    return record


def _meta(log, row):
    return {"id": row["id"], "created_at": store.timestamp(row["created_at"]),
            "case_revision": log.case_revision}


def listing(log):
    rows = log.conn.execute(text("""SELECT * FROM defense_entries
        WHERE case_id=:case AND owner_id=:owner AND kind='source_window'
        ORDER BY created_at DESC,id LIMIT 512 FOR SHARE"""),
        {"case": log.case_id, "owner": log.owner}).mappings()
    items = []
    for row in rows:
        data = _record(row, store.decode(row))
        selected = data.evidence.selection
        items.append(Summary(**_meta(log, row), channel=selected.channel, source_id=selected.source_id,
                             start=selected.start, end=selected.end, status=data.evidence.status,
                             rows=len(data.evidence.events), projected=data.projection is not None))
    return Listing(windows=items)


def detail(log, record_id):
    row, body = log.read(record_id, "source_window")
    data = validate_entry(row, body, log.origin)
    return Window(**_meta(log, row), **data.model_dump())


def compare(log, pair):
    first, later = detail(log, pair.first_id), detail(log, pair.later_id)
    return source.later_window(first.id, first.evidence, later.id, later.evidence)


def save(log, key, request):
    args, old = log.operation("source_window", key, request.model_dump(mode="json"))
    if old:
        return detail(log, old["entry_id"])
    if request.expected_case_revision != log.case_revision:
        store.stale()
    selected = request.selection
    original = log.origin(selected.origin, limit=source.MAX_BYTES)
    if request.project_audit:
        projection = source.project_audit(original, selected)
        pin = Origin(association_id=uuid4(), association_revision=1, sha256=projection.projection_sha256)
        if log.case_revision >= 2147483647:
            store.capacity()
        publication.publish(log, projection.original, pin, "audit-projection.jsonl")
        updated = log.conn.execute(text("""UPDATE cases SET revision=revision+1,updated_at=now()
            WHERE id=:case AND revision=:expected RETURNING revision"""),
            {"case": log.case_id, "expected": log.case_revision}).scalar_one_or_none()
        if updated != log.case_revision + 1:
            store.stale()
        log.case_revision = updated
        data = Record(evidence=projection.evidence, projection=pin, links=list(projection.links))
        # Creating a projection of already viewed events cannot turn the same
        # sample into an independent holdout under a different content hash.
        log.reveal(pin.sha256, "source_window")
    else:
        data = Record(evidence=source.parse_export(original, selected), projection=None, links=[])
    log.reveal(selected.origin.sha256, "source_window")
    entry = log.append("source_window", _title(selected.channel), data.model_dump(mode="json"))
    log.finish(args, entry, {"evidence_digest": data.evidence.digest})
    return detail(log, entry)

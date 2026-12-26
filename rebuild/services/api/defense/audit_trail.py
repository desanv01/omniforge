"""Prove a comparison row's link to an owner-supplied audit export.

A file name, hash or time match cannot create this link. Only the case's
immutable source-window record for the exact evaluation association can.
Persist a small reference. Rebuild every range from both originals on read.
"""
from uuid import UUID

from sqlalchemy import text

from . import source_evidence, source_windows, store
from .contracts import AuditTrail


def _locator(item):
    return item["event_id"], item["start"], item["end"], item["sha256"]


def _rebuild(log, window_id, selection, original, result):
    series = log.series(window_id)
    if len(series) != 1:
        store.corrupt()
    row, body = series[0]
    saved = source_windows._record(row, body)
    origin = next(selection.origins())
    if (row["id"] != window_id or saved.projection != origin or origin.association_revision != 1
            or selection.options.format != "jsonl"):
        store.corrupt()
    supplied = saved.evidence.selection
    raw = log.origin(supplied.origin, limit=source_evidence.MAX_BYTES)
    projection = source_evidence.project_audit(raw, supplied)
    if projection.original != original or saved.evidence != projection.evidence or saved.links != list(projection.links):
        store.corrupt()
    if selection.tuning_association_id is None:
        binding = source_evidence.bind_projection(projection, selection)
    else:
        binding = source_evidence.bind_evaluation_origin(projection, origin)
    # Include rows outside the selected comparison interval. Each projected
    # position must correspond to exactly one original record.
    observed = [_locator(item) for item in (*result["rows"], *result["excluded"])]
    expected = [_locator(link.projected.model_dump()) for link in binding.links]
    if len(set(expected)) != len(expected) or sorted(expected) != sorted(observed):
        store.corrupt()
    return AuditTrail(window_id=window_id, source=supplied.origin, evidence_sha256=binding.evidence_sha256,
                      binding_sha256=binding.digest, links=binding.links)


def pin(log, selection, original, body):
    """Write only within the comparison's currently authorized transaction."""
    if selection.association_revision != 1 or selection.options.format != "jsonl":
        return
    rows = log.conn.execute(text("""SELECT * FROM defense_entries
        WHERE case_id=:case AND owner_id=:owner AND kind='source_window'
        ORDER BY id LIMIT 513 FOR SHARE"""),
        {"case": log.case_id, "owner": log.owner}).mappings()
    origin = next(selection.origins())
    for index, row in enumerate(rows):
        if index >= store.MAX_ENTRIES:
            store.corrupt()
        record = source_windows._record(row, store.decode(row))
        if record.projection is None or record.projection.association_id != origin.association_id:
            continue
        if "audit_pin" in body or record.projection != origin:
            store.corrupt()
        trail = _rebuild(log, row["id"], selection, original, body["result"])
        body["audit_pin"] = {"window_id": str(trail.window_id), "binding_sha256": trail.binding_sha256}


def resolve(log, selection, original, body):
    """Historical comparisons pre-dating origin pins keep their original scope."""
    if "audit_pin" not in body:
        return None
    saved = body["audit_pin"]
    if (type(saved) is not dict or set(saved) != {"window_id", "binding_sha256"}
            or type(saved["window_id"]) is not str or type(saved["binding_sha256"]) is not str):
        store.corrupt()
    window_id = UUID(saved["window_id"])
    trail = _rebuild(log, window_id, selection, original, body["result"])
    if str(window_id) != saved["window_id"] or trail.binding_sha256 != saved["binding_sha256"]:
        store.corrupt()
    return trail

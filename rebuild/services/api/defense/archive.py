"""Portable, inert case-defense appendix for the authorized v3 package owner.

Capture export under the caller's case lock. Before issuing a package or
restoring it, validate against its exact snapshot and originals outside the
transaction. The wrapper owns wire canonicality, limits before JSON parsing,
preview, current-grant checks and the empty destination lock. Insert only
after staging originals and creating the base case in that same transaction.
"""
from dataclasses import dataclass, field
from hashlib import sha256
from uuid import UUID

from sqlalchemy import bindparam, text

from packages.contracts.export.portable import strict_json
from services.api.errors import Problem
from . import archive_validation as checks, store
from .archive_validation import MAX_APPENDIX, SCHEMA, identifier, instant, require
from .engine_inputs import digest, encoded
from .lifecycle_models import NAMES


_HISTORY = "archive_history"
_MARKER = object()
_INVALID = "Invalid defense appendix"


@dataclass(frozen=True, slots=True)
class Validated:
    """Carry only detached canonical bytes across the transaction boundary."""
    raw: bytes = field(repr=False)
    sha256: str
    case_id: UUID
    case_revision: int
    entry_count: int
    exposure_count: int
    operation_count: int
    _marker: object = field(repr=False)


def validate(appendix, snapshot, blobs) -> Validated:
    """Rebuild all derived records. No tools, SQL or authority from metadata."""
    try:
        require(type(appendix) is dict)
        raw = encoded(appendix)
        require(len(raw) <= MAX_APPENDIX)
        data = strict_json(raw)
        require(data == appendix)
        case = snapshot.case
        rows = checks.structure(data, case.id, case.revision)
        checks.graph_check(data, rows, snapshot, blobs)
        return Validated(raw, sha256(raw).hexdigest(), case.id, case.revision,
                         len(data["entries"]), len(data["exposures"]), len(data["operations"]), _MARKER)
    except (ValueError, KeyError, TypeError, IndexError, AttributeError, OverflowError,
            RecursionError, ImportError, Problem):
        pass
    raise ValueError(_INVALID)


def _history_pins(case_id, item):
    return {"key_hash": digest(["archive-history-key-v1", str(case_id), item]),
            "request_digest": digest([_HISTORY, item])}


def _summary(row):
    # Active rows are projected by SQL. Even their original scope, request
    # digest, approval and key hash never enter this reader.
    require(row["event_count"] == row["generation"] == row["last_sequence"])
    if row["action"] == _HISTORY:
        raw = bytes(row["history"])
        saved = strict_json(raw)
        pins = _history_pins(row["case_id"], saved)
        require(raw == encoded(saved) and row["state"] == "committed" and row["generation"] == 1
                and row["phase"] == "archived" and row["history_key"] == pins["key_hash"]
                and row["history_request"] == pins["request_digest"]
                and saved["id"] == str(row["id"]) and saved["entry_id"] == store.identifier(row["entry_id"])
                and saved["created_at"] == store.timestamp(row["created_at"])
                and saved["updated_at"] == store.timestamp(row["updated_at"]))
        return saved
    abandoned = row["phase"] == "abandoned"
    require(row["phase"] == row["state"] or abandoned and row["state"] == "unknown")
    return {"id": str(row["id"]), "action": row["action"], "observed_state": row["state"],
            "updates": row["generation"], "abandoned": abandoned, "entry_id": store.identifier(row["entry_id"]),
            "created_at": store.timestamp(row["created_at"]), "updated_at": store.timestamp(row["updated_at"])}


_OPERATIONS = text("""SELECT o.id,o.case_id,o.owner_id,o.action,o.entry_id,o.generation,
       o.state,o.created_at,o.updated_at,e.phase,e.sequence AS last_sequence,
       (SELECT count(*) FROM defense_events a WHERE a.operation_id=o.id) AS event_count,
       CASE WHEN o.action='archive_history' THEN o.scope END AS history,
       CASE WHEN o.action='archive_history' THEN o.key_hash END AS history_key,
       CASE WHEN o.action='archive_history' THEN o.request_digest END AS history_request
    FROM defense_operations o LEFT JOIN LATERAL
       (SELECT sequence,phase FROM defense_events WHERE operation_id=o.id ORDER BY sequence DESC LIMIT 1) e
       ON true
    WHERE o.case_id=:case AND o.owner_id=:owner AND o.action IN :actions
    ORDER BY o.id LIMIT 4097 FOR SHARE OF o""").bindparams(bindparam("actions", expanding=True))


def _capture(log, *, restored=False):
    params = {"case": log.case_id, "owner": log.owner}
    entries = []
    for row in log.conn.execute(text("""SELECT * FROM defense_entries
            WHERE case_id=:case AND owner_id=:owner ORDER BY id LIMIT 513 FOR SHARE"""), params).mappings():
        require(row["case_id"] == log.case_id and row["owner_id"] == log.owner
                and (not restored or row["restored"] is True))
        entries.append({**store.metadata(row), "digest": row["digest"], "body": store.decode(row)})
    exposures = [{"sha256": row["sha256"], "first_action": row["first_action"],
                  "first_at": store.timestamp(row["first_at"])}
                 for row in log.conn.execute(text("""SELECT sha256,first_action,first_at FROM defense_exposures
                    WHERE case_id=:case ORDER BY sha256 LIMIT 129 FOR SHARE"""), {"case": log.case_id}).mappings()]
    operations = []
    actions = (*NAMES.values(), _HISTORY)
    for row in log.conn.execute(_OPERATIONS, {**params, "actions": actions}).mappings():
        require(row["case_id"] == log.case_id and row["owner_id"] == log.owner
                and (not restored or row["action"] == _HISTORY))
        operations.append(_summary(row))
    data = {"schema": SCHEMA, "case_id": str(log.case_id), "case_revision": log.case_revision,
            "entries": entries, "exposures": exposures, "operations": operations}
    data["sha256"] = digest(data)
    checks.structure(data, log.case_id, log.case_revision)
    return data


def export(log) -> dict:
    """Capture canonical history, pending validate() against the parent package."""
    try:
        return _capture(log)
    except (ValueError, KeyError, TypeError, IndexError, AttributeError, OverflowError, RecursionError, Problem):
        pass
    raise ValueError(_INVALID)


def _bound(log, validated):
    require(type(validated) is Validated and validated._marker is _MARKER
            and log.case_id == validated.case_id and log.case_revision == validated.case_revision
            and type(validated.raw) is bytes and len(validated.raw) <= MAX_APPENDIX
            and sha256(validated.raw).hexdigest() == validated.sha256)


def _counts(log):
    row = log.conn.execute(text("""SELECT
        (SELECT count(*) FROM defense_entries WHERE case_id=:case) AS entries,
        (SELECT count(*) FROM defense_exposures WHERE case_id=:case) AS exposures,
        (SELECT count(*) FROM defense_operations WHERE case_id=:case) AS operations"""),
        {"case": log.case_id}).mappings().one()
    return row["entries"], row["exposures"], row["operations"]


def insert(log, validated: Validated) -> None:
    """Caller rolls back on any error. No upsert, commit, scheduling or resumption."""
    _bound(log, validated)
    require(log.writable is True and _counts(log) == (0, 0, 0))
    data = strict_json(validated.raw)
    rows = {row["id"]: row for row in
            (checks.parse_entry(item, log.case_id, log.owner) for item in data["entries"])}
    for row in checks.insertion_order(rows):
        log.conn.execute(text("""INSERT INTO defense_entries
            (id,case_id,owner_id,series_id,revision,parent_id,kind,title,created_at,body,digest,restored)
            VALUES (:id,:case_id,:owner_id,:series_id,:revision,:parent_id,:kind,:title,:created_at,:body,:digest,true)
            """), row)
    for item in data["exposures"]:
        log.conn.execute(text("""INSERT INTO defense_exposures(case_id,sha256,first_action,first_at)
            VALUES (:case_id,:sha256,:first_action,:first_at)"""),
            {**item, "case_id": log.case_id, "first_at": instant(item["first_at"])})
    for item in data["operations"]:
        # Historical summaries occupy their original capacity but never
        # recreate the queue namespace or its action/idempotency keys.
        args = {"id": identifier(item["id"]), "owner": log.owner, "case": log.case_id,
                "entry": identifier(item["entry_id"]) if item["entry_id"] is not None else None,
                "created": instant(item["created_at"]), "updated": instant(item["updated_at"]),
                "scope": encoded(item), **_history_pins(log.case_id, item)}
        log.conn.execute(text("""INSERT INTO defense_operations
            (id,case_id,owner_id,action,key_hash,request_digest,state,entry_id,scope,created_at,updated_at)
            VALUES (:id,:case,:owner,'archive_history',:key_hash,:request_digest,'committed',:entry,
                    :scope,:created,:updated)"""), args)
        log.conn.execute(text("""INSERT INTO defense_events(operation_id,sequence,phase,created_at)
            VALUES (:id,1,'archived',:updated)"""), args)
    verify(log, validated)


def verify(log, validated: Validated) -> None:
    """Recheck exact destination metadata. The wrapper also verifies all base blobs."""
    _bound(log, validated)
    require(_counts(log) == (validated.entry_count, validated.exposure_count, validated.operation_count))
    try:
        if encoded(_capture(log, restored=True)) == validated.raw:
            return
    except (ValueError, KeyError, TypeError, IndexError, AttributeError, OverflowError, RecursionError, Problem):
        pass
    raise ValueError(_INVALID)

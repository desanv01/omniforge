"""Persist only sealed case entries. Receipts and workspace grants stay local."""
import json
from uuid import UUID, uuid4

from sqlalchemy import text

from services.api import db
from services.api.defense.engine_inputs import encoded
from services.api.errors import Problem
from . import access, portable


def validators():
    from . import connections, evaluation, ide, passive, research, tasks
    return {**research.VALIDATORS, **passive.VALIDATORS, **evaluation.VALIDATORS,
            "integration_receipt": connections.validator, "ide_receipt": ide.validator,
            "task_receipt": tasks.validator}


def conflict():
    raise Problem(409, "workbench_changed", "conflict", "Reopen this case and check the current records.")


def reserved(conn, case_id):
    # JSONB text accounts for spaces and separators. The fixed allowance covers
    # the appendix header and differences in the textual revision length.
    used, count, pending = conn.execute(text("""SELECT COALESCE(sum(octet_length(entry::text)+2),0), count(*),
        count(*) FILTER (WHERE entry->>'kind'='promote') - count(*) FILTER (WHERE entry->>'kind'='rollback')
        FROM workbench_records WHERE case_id=:case"""), {"case": case_id}).one()
    return int(used) + 1024 + int(pending) * portable.REVERSAL_BYTES if count else 0


def capture(conn, owner, case_id, revision):
    scope = access.current(conn, owner)
    rows = conn.execute(text("""SELECT workspace_id,owner_id,id,generation,entry FROM workbench_records
        WHERE case_id=:case ORDER BY generation FOR SHARE"""), {"case": case_id})
    entries = []
    for space, principal, identity, generation, item in rows:
        if (space != scope.id or principal != owner or str(identity) != item.get("id")
                or generation != item.get("generation") or generation != len(entries) + 1):
            conflict()
        entries.append(item)
    result = portable.build(case_id, revision,
                            [{k: v for k, v in item.items() if k != "sha256"} for item in entries])
    if entries != result["records"]:
        conflict()
    return result


def receipt_data(links, row, kind):
    """Recheck the sealed case history before reporting a completed operation."""
    try:
        records = capture(links.conn, links.owner_id, links.case_id, links.revision)["records"]
    except (TypeError, ValueError, KeyError, AttributeError):
        conflict()
    # A lease pins the generation immediately before its receipt was appended.
    index = row["generation"]
    if not 0 <= index < len(records):
        conflict()
    saved = records[index]
    if (saved["id"] != str(row["id"]) or saved["generation"] != index + 1
            or saved["kind"] != kind or saved["case_revision"] != row["case_revision"]
            or saved["references"] != []):
        conflict()
    return saved["data"]


def preflight_revision(conn, owner, case_id, revision):
    # Only the decimal width of the revision can grow. The outer SHA-256
    # remains a fixed width and prior record seals carry their original revision.
    if len(str(revision)) != len(str(revision + 1)) and reserved(conn, case_id) >= portable.MAX_BYTES:
        projected = capture(conn, owner, case_id, revision + 1)
        if len(encoded(projected)) + portable.reversals(projected["records"]) * portable.REVERSAL_BYTES > portable.MAX_BYTES:
            raise ValueError("Workbench appendix would exceed its encoded limit")


def insert(conn, scope, case_id, record, operation, request):
    conn.execute(text("""INSERT INTO workbench_records
        (workspace_id,case_id,owner_id,id,generation,entry,operation_hash,request_hash)
        VALUES (:space,:case,:owner,:id,:seq,CAST(:entry AS jsonb),:op,:request)"""),
        dict(space=scope.id, case=case_id, owner=scope.owner, id=UUID(record["id"]),
             seq=record["generation"], entry=json.dumps(record, allow_nan=False), op=operation, request=request))


def check_capacity(conn, owner, case_id):
    from services.api.review import capacity
    size, _ = capacity.reserved(conn, case_id)
    if size > capacity.budget(conn, case_id, owner):
        raise Problem(413, "workbench_capacity", "validation", "Not enough room in a portable case package.")


def install(conn, owner, case_id, revision, appendix):
    scope = access.current(conn, owner)
    if capture(conn, owner, case_id, revision)["records"]:
        conflict()
    for entry in appendix["records"]:
        insert(conn, scope, case_id, entry, db.digest(str(uuid4())), db.digest(entry))
    check_capacity(conn, owner, case_id)
    verify(conn, owner, case_id, revision, appendix)


def verify(conn, owner, case_id, revision, appendix):
    current = capture(conn, owner, case_id, revision)
    if current["records"] != appendix["records"] or current["case_revision"] != appendix["case_revision"]:
        conflict()


def commit(conn, owner, package, defense, review, row, *, operation, request):
    """Caller has locked the current case/grant and reconciled any prior operation."""
    case = package.snapshot.case
    before = capture(conn, owner, case.id, case.revision)
    rows = [{k: v for k, v in item.items() if k != "sha256"} for item in before["records"]]
    after = portable.build(case.id, case.revision, [*rows, row])
    if len(encoded(after)) + portable.reversals(after["records"]) * portable.REVERSAL_BYTES > portable.MAX_BYTES:
        raise Problem(413, "workbench_capacity", "validation", "Workbench records exceed 8 MiB.")
    portable.validate(after, package, defense, review, validators=validators())
    scope = access.current(conn, owner, lock=True)
    insert(conn, scope, case.id, after["records"][-1], operation, request)
    check_capacity(conn, owner, case.id)
    return after["records"][-1]

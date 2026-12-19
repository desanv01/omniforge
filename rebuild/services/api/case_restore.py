"""Single-destination restore. PostgreSQL visibility follows verified blob publication."""
import os

from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError

from packages.contracts.export import portable
from services.api import evidence
from services.api.case_package import Note, Package, Snapshot
from services.api.contracts import Case
from services.api.db import lock
from services.api.errors import Problem

SLOT_LOCK = "group1:case_restore"
INSERT_NOTE = text("""INSERT INTO case_notes
    (id,case_id,case_revision,author,association_id,association_revision,sha256,
     start_byte,end_byte,passage_sha256,text,created_at)
    VALUES (:id,:case_id,:case_revision,:author,:association_id,:association_revision,:sha256,
            :start_byte,:end_byte,:passage_sha256,:text,:created_at)""")


def owner(conn, context):
    label = conn.execute(text("""SELECT label FROM principals WHERE id=:id AND token_hash=:token
                                 FOR SHARE"""),
                         {"id": context.principal_id, "token": context.token_digest}).scalar_one_or_none()
    if label is None:
        raise Problem(401, "authentication_required", "unauthenticated", "Session is no longer current")
    return label


def current_case(conn, context, case_id, *, write=False):
    """Lock the authorized revision and grant for the duration of the work."""
    owner(conn, context)
    statement = """SELECT c.* FROM cases c JOIN case_grants g ON c.id=g.case_id
        WHERE c.id=:id AND g.principal_id=:principal AND (g.can_write OR NOT :write)"""
    statement += " FOR UPDATE OF c FOR SHARE OF g" if write else " FOR SHARE OF c,g"
    row = conn.execute(text(statement), {"id": case_id, "principal": context.principal_id,
                                         "write": write}).mappings().one_or_none()
    if row is None:
        raise Problem(403, "grant_required", "forbidden", "Case access required")
    return Case.model_validate(dict(row))


def read_notes(conn, case_id):
    rows = conn.execute(text("""SELECT * FROM case_notes WHERE case_id=:id
        ORDER BY case_revision LIMIT 129 FOR SHARE"""), {"id": case_id}).mappings()
    return [Note.model_validate(dict(row)) for row in rows]


def snapshot(conn, case):
    origins = conn.execute(text(evidence.ASSOCIATION_SQL + """
        WHERE a.case_id=:id ORDER BY a.id LIMIT 129 FOR SHARE OF a,b"""),
        {"id": case.id}).mappings()
    return Snapshot(case=case, origins=[dict(row) for row in origins], notes=read_notes(conn, case.id))


def read_package(conn, root, case):
    content = snapshot(conn, case)
    manifest = content.manifest()
    return Package(content, manifest, {a.sha256: portable.blob_bytes(root, a)
                                       for a in manifest.artifacts}).verify()


def guard_create(conn):
    lock(conn, SLOT_LOCK)
    if conn.execute(text("SELECT 1 FROM case_restore WHERE state='pending'")).scalar_one_or_none():
        raise Problem(409, "restore_pending", "conflict", "Resume the pending restore first")


def _conflict():
    raise Problem(409, "restore_conflict", "conflict", "Restore requires an empty, matching destination")


def _admit_destination(conn, root, context, package, fingerprint, *, review=False):
    lock(conn, SLOT_LOCK)
    owner(conn, context)
    row = conn.execute(text("SELECT * FROM case_restore FOR UPDATE")).mappings().one_or_none()
    match = row and (row["principal_id"], row["case_id"], row["sha256"]) == (
        context.principal_id, package.snapshot.case.id, fingerprint)
    if row and row["state"] == "committed":
        if not match:
            _conflict()
        current_case(conn, context, row["case_id"], write=True)
        return "committed"
    if conn.execute(text("""SELECT EXISTS (SELECT FROM cases) OR EXISTS (SELECT FROM artifacts)
                            OR EXISTS (SELECT FROM idempotency)""")).scalar_one():
        _conflict()
    pending = row and row["state"] == "pending"
    if pending and not match:
        _conflict()
    for folder in ("staging", "blobs"):
        directory = portable.safe_path(root, folder)
        portable.no_links(directory, "directory")
        allowed = set()
        if pending:
            allowed = {("restore-" if folder == "staging" else "") + a.sha256
                       for a in package.manifest.artifacts}
        for entry in directory.iterdir():
            if entry.name not in allowed:
                _conflict()
            portable.no_links(entry, "file")
    if pending:
        return "pending"
    if review:
        conn.execute(text("""INSERT INTO case_restore(principal_id,sha256,case_id,state)
            VALUES (:p,:hash,:id,'reviewed') ON CONFLICT(singleton) DO UPDATE SET
            principal_id=excluded.principal_id,sha256=excluded.sha256,case_id=excluded.case_id,
            reviewed_at=now()"""), {"p": context.principal_id, "hash": fingerprint,
                                     "id": package.snapshot.case.id})
    elif not match:
        raise Problem(409, "review_required", "conflict", "Review this package in this destination first")
    return "reviewed"


def _stage(root, artifact, original):
    """A retained partial stage must be an exact prefix before it can be resumed."""
    target = portable.safe_path(root, artifact.path)
    stage = portable.safe_path(root, "staging/restore-" + artifact.sha256)
    portable.no_links(target, "file")
    portable.no_links(stage, "file")
    if not target.exists():
        with stage.open("r+b" if stage.exists() else "xb+") as output:
            prefix = output.read(artifact.bytes + 1)
            if not original.startswith(prefix) or os.fstat(output.fileno()).st_nlink != 1:
                raise OSError("Unexpected restore stage")
            remainder = memoryview(original)[len(prefix):]
            if output.write(remainder) != len(remainder):
                raise OSError("Incomplete stage")
            output.flush()
            os.fsync(output.fileno())
        if not evidence.verify_file(stage, artifact.sha256, artifact.bytes):
            raise OSError("Stage failed verification")
        # Never replace a different winner. The entire private root is reserved
        # to this operation. POSIX retains a verified recovery link in staging.
        if os.name == "nt":
            stage.rename(target)
        else:
            os.link(stage, target)
    if portable.blob_bytes(root, artifact) != original:
        raise OSError("Original failed verification")


def _insert(conn, package, principal_id):
    case = package.snapshot.case
    conn.execute(text("""INSERT INTO cases(id,revision,title,objective,policy_profile_ref,created_at,updated_at)
        VALUES (:id,:revision,:title,:objective,:policy_profile_ref,:created_at,:updated_at)"""), case.model_dump())
    for item in package.manifest.artifacts:
        conn.execute(text("INSERT INTO artifacts(id,sha256,bytes) VALUES(:id,:sha256,:bytes)"), item.model_dump())
    for item in package.snapshot.origins:
        conn.execute(text("""INSERT INTO artifact_associations
            (id,case_id,artifact_id,source_id,original_name,media_type,captured_at,captured_at_original,
             captured_at_offset,captured_at_provenance,imported_at,publication_status,revision,stage_name)
            VALUES (:id,:case_id,:artifact_id,:source_id,:original_name,:media_type,:captured_at,
                    :captured_at_original,:captured_at_offset,:captured_at_provenance,:imported_at,
                    'committed',:revision,:stage)"""), {**item.model_dump(), "stage": "restore-" + item.sha256})
    for note in package.snapshot.notes:
        conn.execute(INSERT_NOTE, note.model_dump())
    conn.execute(text("INSERT INTO case_grants(principal_id,case_id,can_write) VALUES(:p,:c,true)"),
                 {"p": principal_id, "c": case.id})


def _readback(conn, root, context, package):
    actual = current_case(conn, context, package.snapshot.case.id, write=True)
    if snapshot(conn, actual) != package.snapshot:
        _conflict()
    for item in package.manifest.artifacts:
        if portable.blob_bytes(root, item) != package.blobs[item.sha256]:
            _conflict()
    return actual


def review(engine, root, context, package, fingerprint):
    with engine.begin() as conn:
        state = _admit_destination(conn, root, context, package, fingerprint, review=True)
        if state == "committed":
            _readback(conn, root, context, package)
    return package.preview(fingerprint)


def restore(engine, root, context, package, fingerprint, key, idem, save_idem):
    principal = context.principal_id
    with engine.begin() as conn:
        state = _admit_destination(conn, root, context, package, fingerprint)
        idem(conn, principal, "case_restore", key, fingerprint)
        if state == "reviewed":
            conn.execute(text("UPDATE case_restore SET state='pending'"))
    # A failed or interrupted publication leaves a durable destination reservation.
    # No cases, grants, notes or associations are visible until the second commit.
    try:
        with engine.begin() as conn:
            state = _admit_destination(conn, root, context, package, fingerprint)
            replay = idem(conn, principal, "case_restore", key, fingerprint)
            if state == "pending":
                for item in package.manifest.artifacts:
                    _stage(root, item, package.blobs[item.sha256])
                _insert(conn, package, principal)
                _readback(conn, root, context, package)
                conn.execute(text("UPDATE case_restore SET state='committed'"))
            if replay is None:
                save_idem(conn, principal, "case_restore", key, fingerprint,
                          package.snapshot.case.model_dump(mode="json"), 201)
    except (OSError, SQLAlchemyError, ValueError):
        raise Problem(503, "restore_pending", "storage",
                      "Restore needs reconciliation. Retry with the same package.", True) from None
    # Check the durable case through another checkout, including exact originals.
    with engine.begin() as conn:
        return _readback(conn, root, context, package)

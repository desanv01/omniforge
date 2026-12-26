"""Reserve space for the exact eventual v1/v2 section of a Defense recovery.

All three writers first take the authorized case write lock, then provisionally
insert one association or note. Check those rows on the same connection before
the revision bump, file publication or commit. A refusal rolls back the write.
"""
from sqlalchemy import text

from services.api import case_package, case_restore
from services.api.contracts import Case
from . import store


def _base_size(snapshot, history):
    # A multipart reservation already consumes its final slot. evidence.publish
    # advances the association revision once, without another case revision.
    origins = [
        item.model_copy(update={"publication_status": "committed", "revision": item.revision + 1})
        if item.publication_status == "pending" else item
        for item in snapshot.origins
    ]
    projected = snapshot.model_copy(update={"origins": origins})
    # The actual manifest enforces 128 associations, 64 distinct originals
    # and 64 MiB aggregate, including consistent identities for repeated bytes.
    manifest = projected.manifest()
    # The encoder includes both note and claim, escaped text, and any inert
    # history in the same bounded metadata tree. No original files are read.
    header = case_package.Package(projected, manifest, {}, history).header()
    size = len(header) + len(b"\n}}\n")
    for index, item in enumerate(manifest.artifacts):
        size += (len(b",\n") if index else 0) + len(item.sha256) + len(b'"":""')
        size += 4 * ((item.bytes + 2) // 3)
    return size


def preflight(conn, case_id, owner, revision):
    """Project the same transaction timestamp and revision as the writers."""
    row = conn.execute(text("""SELECT id, revision+1 AS revision, title, objective,
        policy_profile_ref, created_at, now() AS updated_at FROM cases
        WHERE id=:case AND revision=:revision FOR UPDATE"""),
        {"case": case_id, "revision": revision}).mappings().one_or_none()
    if row is None:
        store.stale()
    archived = conn.execute(text("""SELECT CASE WHEN owner_id=:owner THEN history END AS history
        FROM ai_restored_history WHERE case_id=:case FOR SHARE"""),
        {"case": case_id, "owner": owner}).mappings().one_or_none()
    if archived is not None and type(archived["history"]) is not dict:
        store.corrupt()
    try:
        snapshot = case_restore.snapshot(conn, Case.model_validate(dict(row)))
        base = _base_size(snapshot, archived["history"] if archived is not None else None)
        from services.api import db
        revision_id = db.migration_at(conn)
        if revision_id == db.GROUP5_MIGRATION:
            from services.api.workbench import journal
            journal.preflight_revision(conn, owner, case_id, revision)
        if revision_id in (db.GROUP4_MIGRATION, db.GROUP5_MIGRATION):
            from services.api.review import capacity
            size, _ = capacity.reserved(conn, case_id)
            if size > capacity.budget(conn, case_id, owner, base_bytes=base,
                                      workbench=revision_id == db.GROUP5_MIGRATION):
                store.capacity()
        if base <= case_package.MAX_PACKAGE:
            return
    except (ValueError, TypeError, OverflowError, RecursionError):
        pass
    store.capacity()

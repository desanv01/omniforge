"""Keep pre-v4 recovery paths from silently discarding linked evidence."""
from sqlalchemy import text

from services.api.errors import Problem


def require_legacy_export(conn, case_id):
    from services.api import db
    if db.migration_at(conn) == db.GROUP5_MIGRATION:
        from services.api.workbench import journal
        if journal.reserved(conn, case_id):
            raise Problem(409, "review_package_required", "conflict",
                          "Use Report & recovery to preserve Workbench records.")
    if conn.execute(text("""SELECT EXISTS (SELECT FROM review_links WHERE case_id=:case
                    UNION ALL SELECT FROM review_records WHERE case_id=:case
                    UNION ALL SELECT FROM review_versions WHERE case_id=:case AND version>0
                    UNION ALL SELECT FROM review_actions WHERE case_id=:case)"""),
                    {"case": case_id}).scalar_one():
        raise Problem(409, "review_package_required", "conflict",
                      "This case has Review history. Use a v4 package to preserve it.")


def budget(conn, case_id, owner, *, base_bytes=None, workbench=False):
    """Conservative reservation for both package headers and full Defense appendix."""
    from services.api import case_restore
    from services.api.contracts import Case
    from services.api.defense import archive_validation, base_capacity, recovery
    if base_bytes is None:
        from services.api import db
        workbench = db.migration_at(conn) == db.GROUP5_MIGRATION
        case = conn.execute(text("SELECT * FROM cases WHERE id=:case FOR SHARE"),
                            {"case": case_id}).mappings().one()
        history = conn.execute(text("""SELECT history FROM ai_restored_history
            WHERE case_id=:case AND owner_id=:owner FOR SHARE"""), {"case": case_id, "owner": owner}).scalar_one_or_none()
        snapshot = case_restore.snapshot(conn, Case.model_validate(dict(case)))
        base_bytes = base_capacity._base_size(snapshot, history)
    extra = 0
    if workbench:
        from services.api.workbench import journal
        extra = journal.reserved(conn, case_id)
    return min(16 << 20, recovery.MAX_PACKAGE - base_bytes - archive_validation.MAX_APPENDIX - 4096 - extra)


def reserved(conn, case_id):
    # JSONB::text includes separating spaces. The portable encoder omits them.
    # Allow 512 bytes per record for identity, sequence, timestamp and sealing,
    # all 32 passage links at the maximum and 1,502 terminal receipts.
    size, count = conn.execute(text("""SELECT COALESCE(sum(octet_length(data::text)+512),0),count(*)
        FROM review_records WHERE case_id=:case AND kind<>'removed'"""), {"case": case_id}).one()
    return int(size) + 32 * 17408 + (512 << 10), count + 32

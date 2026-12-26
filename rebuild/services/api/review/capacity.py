"""Keep pre-v4 recovery paths from silently discarding linked evidence."""
from sqlalchemy import text

from services.api.errors import Problem


def require_legacy_export(conn, case_id):
    if conn.execute(text("SELECT EXISTS (SELECT FROM review_links WHERE case_id = :case UNION ALL SELECT FROM review_records WHERE case_id = :case AND kind <> 'removed')"),
                    {"case": case_id}).scalar_one():
        raise Problem(409, "review_package_required", "conflict",
                      "This case has Review history. Use a v4 package to preserve it.")

"""Keep pre-v4 recovery paths from silently discarding linked evidence."""
from sqlalchemy import text

from services.api.errors import Problem


def require_legacy_export(conn, case_id):
    if conn.execute(text("SELECT EXISTS (SELECT FROM review_links WHERE case_id = :case)"),
                    {"case": case_id}).scalar_one():
        raise Problem(409, "review_package_required", "conflict",
                      "This case has Review links. Preserve the profile until v4 recovery is available.")

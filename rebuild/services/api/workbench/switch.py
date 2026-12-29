"""A bounded Switch projection. Never join pages admitted under different grants."""
from uuid import UUID

from pydantic import AwareDatetime, Field
from sqlalchemy import text

from services.api.case_restore import owner
from services.api.errors import Problem
from services.api.contracts import ContractModel


class SwitchItem(ContractModel):
    id: UUID
    title: str
    updated_at: AwareDatetime


class SwitchPage(ContractModel):
    items: list[SwitchItem] = Field(max_length=500)
    limited: bool


def switch_cases(engine, context, check):
    def snapshot():
        with engine.begin() as conn:
            owner(conn, context)
            rows = conn.execute(text("""SELECT c.id,c.title,c.updated_at,g.review_epoch
                FROM cases c JOIN case_grants g ON g.case_id=c.id
                WHERE g.principal_id=:p ORDER BY c.updated_at DESC,c.id
                LIMIT 501 FOR SHARE OF c,g"""), {"p": context.principal_id}).all()
            check()
            return rows

    # A waiting revocation may take effect after the first transaction.
    rows = snapshot()
    if snapshot() != rows:
        raise Problem(409, "switch_changed", "conflict", "Case access changed. Reopen Switch.")
    return {"items": [dict(id=r.id, title=r.title, updated_at=r.updated_at) for r in rows[:500]],
            "limited": len(rows) > 500}

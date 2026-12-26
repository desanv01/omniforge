"""One local space per installation. Shared login and service issuance are disabled."""
from dataclasses import dataclass
from uuid import UUID

from sqlalchemy import event, text

from services.api.errors import Problem


@dataclass(frozen=True)
class Scope:
    id: UUID
    owner: UUID
    generation: UUID


_RIGHTS = {
    "reader": frozenset({"read"}),
    "reviewer": frozenset({"read", "annotate"}),
    "owner": frozenset({"read", "annotate", "manage", "export", "restore", "execute"}),
    "service": frozenset({"submit_receipt"}),
}


def permits(role, action, *, case_read=False, case_write=False, leased=False):
    if action not in _RIGHTS.get(role, ()):
        return False
    if role == "service":
        return leased is True and case_read is True and case_write is True
    if action in {"manage", "restore"}:
        return True
    return case_read is True and (action == "read" or case_write is True)


def provision(conn, owner):
    # Only for a freshly created local principal or an explicitly upgraded copy.
    conn.execute(text("LOCK TABLE workbench_spaces IN SHARE ROW EXCLUSIVE MODE"))
    if conn.execute(text("SELECT count(*) FROM workbench_spaces")).scalar_one() != 0:
        deny()
    conn.execute(text("INSERT INTO workbench_spaces(owner_id) VALUES(:p)"), {"p": owner})
    return current(conn, owner)


def deny():
    raise Problem(403, "workbench_revoked", "forbidden", "This workspace is no longer available.")


def current(conn, owner, *, lock=False):
    # There is no browser-supplied workspace selector. A second membership
    # never authorizes a newly linked account on this installation.
    rows = conn.execute(text("SELECT id,owner_id,generation,enabled FROM workbench_spaces LIMIT 2" +
                             (" FOR SHARE" if lock else ""))).all()
    if len(rows) != 1 or rows[0].owner_id != owner or rows[0].enabled is not True:
        deny()
    return Scope(rows[0].id, owner, rows[0].generation)


def guard_transactions(engine, scope):
    # This application exclusively owns its engine during the lifespan. Cover
    # each new transaction, including publication after a slow request body.
    def admit(conn):
        if current(conn, scope.owner, lock=True) != scope:
            deny()

    event.listen(engine, "begin", admit)
    return lambda: event.remove(engine, "begin", admit)


def validate(engine, scope):
    with engine.connect() as conn:
        if current(conn, scope.owner) != scope:
            deny()


def rotate(conn, scope, *, disable=False):
    row = current(conn, scope.owner, lock=True)
    if row != scope:
        deny()
    conn.execute(text("""UPDATE workbench_spaces SET generation=gen_random_uuid(), enabled=:enabled
        WHERE id=:workspace AND owner_id=:owner"""),
        {"workspace": scope.id, "owner": scope.owner, "enabled": not disable})
    conn.execute(text("UPDATE case_grants SET review_epoch=gen_random_uuid() WHERE principal_id=:owner"),
                 {"owner": scope.owner})
    conn.execute(text("""UPDATE review_actions SET token=NULL, deadline=NULL, status='interrupted'
        WHERE owner_id=:owner AND status='planned'"""), {"owner": scope.owner})

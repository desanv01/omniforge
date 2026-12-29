"""Review is mounted only by the paired local Review edition."""
from contextlib import contextmanager
from functools import partial
from uuid import UUID

from fastapi import APIRouter, Depends, Request
from sqlalchemy import text
from starlette.concurrency import run_in_threadpool

from services.api import case_restore, db
from services.api.ai_routes import _contract
from services.api.defense.routes import KEY, body
from services.api.errors import Problem
from . import contracts as wire
from .store import Links


def _locked(conn, root, context, case_id, *, write=False):
    if db.migration_at(conn) not in (db.GROUP4_MIGRATION, db.GROUP5_MIGRATION):
        raise Problem(503, "schema_unavailable", "storage", "Unexpected core schema.")
    # current_case locks this principal, case and grant until transaction end.
    case = case_restore.current_case(conn, context, case_id, write=write)
    epoch = conn.execute(text("""SELECT review_epoch FROM case_grants
        WHERE case_id=:case AND principal_id=:owner FOR SHARE"""),
        {"case": case.id, "owner": context.principal_id}).scalar_one()
    return Links(conn, root, case.id, context.principal_id, case.revision, epoch)


@contextmanager
def _transaction(engine, root, context, case_id, check, *, write=False, admitted=None, observed=None):
    check()
    with engine().begin() as conn:
        links = _locked(conn, root, context, case_id, write=write)
        if admitted is not None:
            links.require_access(admitted)
        yield links
        # A revoked session must abort an in-progress append, too.
        check()
    # A waiting revocation can complete at commit. Verify the current grant
    # again before releasing either excerpts or a saved operation receipt.
    with engine().begin() as conn:
        current = _locked(conn, root, context, case_id)
        current.require_access(links.access_revision)
        # An unrelated upload may advance the case after append committed.
        # Never turn a committed operation into a retryable stale selection.
        # Both authority checks above remain mandatory for its receipt.
        if not write and current.revision != links.revision:
            raise Problem(409, "stale_revision", "conflict", "The case changed. Reopen it.")
        if observed:
            from .journal import Journal, stale
            if Journal(current).version != observed[0]:
                stale()
        check()


def mount(app, engine, root, principal):
    router = APIRouter(prefix="/api/v1/cases/{case_id}/review", tags=["Personal review"])

    def session(request: Request, case_id: UUID, context=Depends(principal)):
        check = getattr(request.state, "check_defense_owner", None)
        if not callable(check):
            raise Problem(401, "review_session", "unauthenticated", "Open a current owner session.")
        if request.query_params:
            raise Problem(422, "invalid_request", "validation", "Unexpected query parameters.")

        admitted = None
        if request.method == "POST":
            # Check write authority before receiving even a bounded body.
            check()
            with engine().begin() as conn:
                admitted = _locked(conn, root, context, case_id, write=request.scope["route"].name != "work").access_revision
        return partial(_transaction, engine, root, context, case_id, check, admitted=admitted)

    @router.get("/links", response_model=wire.LinkPage, operation_id="review_links")
    def listing(transaction=Depends(session)):
        with transaction() as links:
            return links.listing()

    @router.get("/relationships", response_model=wire.RelationshipPage, operation_id="review_relationships")
    def relationships(transaction=Depends(session)):
        from .journal import relationship_page
        return relationship_page(transaction)

    @router.get("/links/{link_id}", response_model=wire.Link, operation_id="review_open_link")
    def detail(link_id: UUID, transaction=Depends(session)):
        with transaction() as links:
            return links.detail(link_id)

    @router.post("/links", response_model=wire.Link, status_code=201,
                 operation_id="review_create_link", openapi_extra=_contract(wire.NewLink))
    async def create(request: Request, key: str = KEY, transaction=Depends(session)):
        value = await body(request, wire.NewLink, limit=8192)

        def save():
            with transaction(write=True) as links:
                return links.append(key, value)

        return await run_in_threadpool(save)

    @router.post("/work", response_model=wire.WorkResult, operation_id="review_workspace",
                 openapi_extra=_contract(wire.Work))
    async def work(case_id: UUID, request: Request, key: str = KEY, transaction=Depends(session)):
        from .journal import execute
        value = await body(request, wire.Work, limit=14 << 20)
        binding = request.headers.get("x-omniforge-owner-binding", "")
        def cleanup(approval, grant, generation, status):
            # Finalize only a previously admitted run. No data reads or publication.
            with engine().begin() as conn:
                conn.execute(text("""UPDATE review_actions SET status=CASE
                    WHEN :state='cleanup_pending' THEN 'cleanup_pending'
                    WHEN status='cancel_requested' THEN 'canceled' ELSE 'failed' END
                    WHERE case_id=:case AND id=:id AND grant_id=:grant AND binding=:binding
                    AND action='observe' AND status IN ('running','cancel_requested')"""),
                    dict(case=case_id, id=approval, grant=grant, binding=generation, state=status))

        return await run_in_threadpool(execute, transaction, value, key, binding, cleanup)

    app.include_router(router)

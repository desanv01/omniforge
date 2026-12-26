"""Opt-in defense endpoints on the personal case service only."""
import re
from uuid import UUID

from fastapi import APIRouter, Depends, Header, Request, Response
from starlette.concurrency import run_in_threadpool

from services.api.ai_routes import _contract, parse
from services.api.errors import Problem, response
from . import comparisons, contracts as wire, operations, reports, research_routes, verification_routes
from .engine_inputs import EngineError
from .store import Session

KEY = Header(alias="Idempotency-Key", min_length=1, max_length=128, pattern=r"^[!-~]+$")
PREFIX = "/api/v1/cases/{case_id}/defense"


async def body(request, model, *, limit=192 * 1024):
    if len(request.headers.getlist("idempotency-key")) != 1:
        raise Problem(422, "invalid_key", "validation", "Supply one idempotency key.")
    types = request.headers.getlist("content-type")
    if len(types) != 1 or types[0].split(";", 1)[0].strip().lower() != "application/json":
        raise Problem(415, "json_required", "validation", "Use JSON.")
    raw = bytearray()
    async for block in request.stream():
        if len(raw) + len(block) > limit:
            raise Problem(413, "request_too_large", "validation", "Shorten the request.")
        raw.extend(block)
    return parse(model, bytes(raw))


def mount(app, engine, root, principal, current):
    router = APIRouter(prefix=PREFIX, tags=["Personal defense"])

    @app.exception_handler(EngineError)
    async def invalid_source(request, exc):
        return response(request.state.request_id, exc.status, exc.code, "validation",
                        "Review the selected format, rule, mapping and evidence limits.")

    def session(case_id: UUID, request: Request, user=Depends(principal)):
        values = request.headers.getlist("x-omniforge-owner-binding")
        if len(values) != 1 or not re.fullmatch("[0-9a-f]{64}", values[0]):
            raise Problem(401, "defense_session", "unauthenticated", "Open a current owner session.")
        if request.query_params:
            raise Problem(422, "invalid_request", "validation", "Unexpected query parameters.")
        paired = Session(engine(), root, user, case_id, current, values[0], request.state.defense_schema)
        # Authorize before consuming the body, including POST lookups.
        if request.method == "POST":
            name = getattr(request.scope.get("route"), "name", None)
            paired.authorize(write=name not in research_routes.LOOKUPS + verification_routes.LOOKUPS)
        return paired

    def execute(s, action, key, value, target=None):
        return comparisons.compare(s, key, value, action=action, target=target)

    @router.get("/overview", response_model=wire.Overview, operation_id="defense_overview")
    def overview(s=Depends(session)):
        with s.transaction() as log:
            return comparisons.overview(log)

    @router.post("/selections/preview", response_model=wire.Result, operation_id="defense_preview",
                 openapi_extra=_contract(wire.Compare))
    async def preview(request: Request, key: str = KEY, s=Depends(session)):
        return await run_in_threadpool(execute, s, "preview", key, await body(request, wire.Compare))

    @router.post("/comparisons", response_model=wire.Comparison, response_model_exclude_none=False,
                 operation_id="defense_compare", openapi_extra=_contract(wire.Compare))
    async def compare(request: Request, key: str = KEY, s=Depends(session)):
        return await run_in_threadpool(execute, s, "compare", key, await body(request, wire.Compare))

    @router.get("/comparisons/{comparison_id}", response_model=wire.Comparison, operation_id="defense_open")
    def read(comparison_id: UUID, s=Depends(session)):
        with s.transaction() as log:
            return comparisons.detail(log, comparison_id)

    @router.post("/comparisons/{comparison_id}/rerun", response_model=wire.Comparison,
                 operation_id="defense_rerun", openapi_extra=_contract(wire.Expected))
    async def rerun(comparison_id: UUID, request: Request, key: str = KEY, s=Depends(session)):
        return await run_in_threadpool(execute, s, "rerun", key, await body(request, wire.Expected), comparison_id)

    @router.post("/comparisons/{comparison_id}/decisions", response_model=wire.Comparison,
                 operation_id="defense_review", openapi_extra=_contract(wire.Decision))
    async def decide(comparison_id: UUID, request: Request, key: str = KEY, s=Depends(session)):
        return await run_in_threadpool(execute, s, "decision", key, await body(request, wire.Decision), comparison_id)

    @router.get("/reports/{comparison_id}.md", response_class=Response, operation_id="defense_report",
                responses={200: {"content": {"text/markdown": {"schema": {"type": "string"}}}}})
    def download(comparison_id: UUID, s=Depends(session)):
        with s.transaction() as log:
            report = reports.markdown(comparisons.detail(log, comparison_id))
            return Response(report, media_type="text/markdown", headers={
                "Content-Disposition": f'attachment; filename="review-{comparison_id}.md"'})

    research_routes.mount(router, session, body, KEY)
    operations.mount(router, session, body, KEY)
    verification_routes.mount(router, session, body, KEY)
    app.include_router(router)

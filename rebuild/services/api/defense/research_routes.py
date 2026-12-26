"""Closed operations for the saved-file inbox, stage history and revision library."""
from uuid import UUID

from fastapi import Depends, Path, Request
from starlette.concurrency import run_in_threadpool

from services.api.ai_routes import _contract
from . import inbox, inbox_models as notices, library, library_models as versions, research
from . import scenarios, scenarios_models as studies

# These are queries over existing case history. They accept a POST body to
# avoid logging search terms or selected advisory IDs in URLs.
LOOKUPS = ("defense_inbox_list", "defense_inbox_item")


def _wire(model):
    # The case contract inlines nested definitions. A discriminator mapping
    # to a now-inlined $defs entry would leave a dangling JSON pointer.
    def clean(item):
        if isinstance(item, dict):
            if isinstance(item.get("discriminator"), dict):
                item["discriminator"].pop("mapping", None)
            for value in item.values():
                clean(value)
        elif isinstance(item, list):
            for value in item:
                clean(value)
    contract = _contract(model)
    clean(contract)
    return contract


def _in_log(fn):
    def submit(session, key, *args):
        with session.transaction(write=True) as log:
            return fn(log, key, *args)
    return submit


def mount(router, session, body, key_header):
    def post(path, name, wire, result, fn, *, cap=192 * 1024):
        if "{record_id}" in path:
            async def invoke(record_id: UUID, request: Request, key: str = key_header, s=Depends(session)):
                payload = await body(request, wire, limit=cap)
                return await run_in_threadpool(fn, s, key, record_id, payload)
        else:
            async def invoke(request: Request, key: str = key_header, s=Depends(session)):
                payload = await body(request, wire, limit=cap)
                if name in LOOKUPS:
                    return await run_in_threadpool(fn, s, payload)
                return await run_in_threadpool(fn, s, key, payload)
        router.add_api_route(path, invoke, methods=["POST"], response_model=result,
                             name=name, operation_id=name, openapi_extra=_wire(wire))

    post("/advisories/import", "defense_inbox_import", notices.ImportSnapshot, notices.SnapshotResult,
         inbox.import_snapshot)
    post("/advisories/list", LOOKUPS[0], notices.Listing, notices.Inbox, inbox.listing)
    post("/advisories/item", LOOKUPS[1], notices.OpenItem, notices.AdvisoryDetail, inbox.read)
    post("/advisories/review", "defense_inbox_review", notices.Review, notices.ReviewResult, inbox.review)

    @router.get("/scenarios", response_model=studies.ScenarioList, operation_id="defense_scenarios")
    def questions(s=Depends(session)):
        with s.transaction() as log:
            return scenarios.overview(log)

    @router.get("/scenarios/{record_id}", response_model=studies.Scenario, operation_id="defense_scenario")
    def question(record_id: UUID, s=Depends(session)):
        with s.transaction() as log:
            return scenarios.detail(log, record_id)

    post("/scenarios", "defense_scenario_start", studies.Start, studies.Scenario, _in_log(scenarios.start))
    post("/scenarios/{record_id}/revisions", "defense_scenario_revise", studies.Revise, studies.Scenario,
         _in_log(scenarios.revise))
    post("/scenarios/{record_id}/reviews", "defense_scenario_review", studies.Review, studies.Scenario,
         _in_log(scenarios.review))

    @router.get("/library", response_model=versions.Listing, operation_id="defense_library")
    def index(s=Depends(session)):
        with s.transaction() as log:
            return library.overview(log)

    @router.get("/library/{record_id}", response_model=versions.Item, operation_id="defense_library_current")
    def current(record_id: UUID, s=Depends(session)):
        with s.transaction() as log:
            return library.detail(log, record_id)

    @router.get("/library/{record_id}/versions/{revision}", response_model=versions.Item,
                operation_id="defense_library_version")
    def historical(record_id: UUID, revision: int = Path(ge=1, le=256), s=Depends(session)):
        with s.transaction() as log:
            return library.detail(log, record_id, revision)

    post("/library", "defense_library_save", versions.Save, versions.Item, library.save, cap=2 << 20)
    post("/library/exclusions", "defense_library_exclusions", versions.ExclusionRequest,
         versions.ExclusionReview, library.exclusions, cap=4096)
    post("/library/{record_id}/revisions", "defense_library_revise", versions.Revise, versions.Item,
         library.revise, cap=2 << 20)
    post("/library/{record_id}/restore", "defense_library_restore", versions.Restore, versions.Item,
         library.restore)
    post("/library/{record_id}/replay", "defense_library_replay", versions.Replay, versions.ReplayResult,
         library.replay)
    post("/analyses/preview", "defense_analyze", research.Inspect, dict, research.inspect)
    post("/analyses/unknowns", "defense_analysis_unknowns", research.UnknownRequest, research.UnknownPage,
         research.unknowns, cap=256 * 1024)
    post("/analyses/suggest", "defense_suggest", research.Suggest, dict, research.inspect)
    post("/analyses/numeric", "defense_numeric", research.Numeric, dict, research.inspect)

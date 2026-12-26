"""Local verification, source observations and reports for a paired owner."""
from hashlib import sha256
from typing import Literal
from uuid import UUID

import anyio
from fastapi import Depends, Request
from starlette.concurrency import run_in_threadpool

from . import case_reports, connected, kev_refresh, local_checks, publication, source_windows as windows, store
from .contracts import Hash, Revision, Strict
from .lifecycle_models import Status
from .research_routes import _wire

LOOKUPS = ("defense_compare_windows", "defense_case_report")


class ReportRequest(Strict):
    expected_case_revision: Revision
    format: Literal["markdown", "json"]
    include_owner_text: bool


class Report(Strict):
    format: Literal["markdown", "json"]
    sha256: Hash
    content: str
    include_owner_text: bool
    case_revision: Revision


def _report(session, choice):
    with session.transaction() as log:
        if log.case_revision != choice.expected_case_revision:
            store.stale()
        snapshot = case_reports.build(log, include_owner_text=choice.include_owner_text)
        raw = case_reports.render(snapshot, choice.format)
        return Report(format=choice.format, sha256=sha256(raw).hexdigest(), content=raw.decode(),
                      include_owner_text=choice.include_owner_text, case_revision=log.case_revision)


def source_runtime():
    # Installed profiles have no automatic connection, key lookup or live
    # mirror. The isolated integration fixture injects only scripted peers.
    return connected.Runtime(publish=publication.publish)


def mount(router, session, body, key_header):
    def tool(endpoint, name, model):
        @router.post(endpoint, response_model=local_checks.Receipt, name=name, operation_id=name,
                     openapi_extra=_wire(model))
        async def check(request: Request, key: str = key_header, s=Depends(session)):
            payload = await body(request, model)
            def online():
                return not anyio.from_thread.run(request.is_disconnected)
            return await run_in_threadpool(local_checks.verify, s, key, payload, connected=online)

    tool("/analyses/check-aggregate", "defense_check_aggregate", local_checks.AggregateCheck)
    tool("/analyses/check-sigma", "defense_check_sigma", local_checks.SigmaCheck)

    @router.get("/windows", response_model=windows.Listing, operation_id="defense_windows")
    def listing(s=Depends(session)):
        with s.transaction() as log:
            return windows.listing(log)

    @router.get("/windows/{record_id}", response_model=windows.Window, operation_id="defense_window")
    def detail(record_id: UUID, s=Depends(session)):
        with s.transaction() as log:
            return windows.detail(log, record_id)

    @router.post("/windows", response_model=windows.Window, operation_id="defense_save_window",
                 openapi_extra=_wire(windows.Save))
    async def save(request: Request, key: str = key_header, s=Depends(session)):
        def submit(data):
            with s.transaction(write=True) as log:
                return windows.save(log, key, data)
        return await run_in_threadpool(submit, await body(request, windows.Save))

    @router.post("/windows/compare", response_model=windows.source.Observation,
                 name=LOOKUPS[0], operation_id=LOOKUPS[0], openapi_extra=_wire(windows.Pair))
    async def compare(request: Request, key: str = key_header, s=Depends(session)):
        def submit(data):
            with s.transaction() as log:
                return windows.compare(log, data)
        return await run_in_threadpool(submit, await body(request, windows.Pair))

    @router.post("/case-report", response_model=Report, name=LOOKUPS[1], operation_id=LOOKUPS[1],
                 openapi_extra=_wire(ReportRequest))
    async def report(request: Request, key: str = key_header, s=Depends(session)):
        return await run_in_threadpool(_report, s, await body(request, ReportRequest))

    @router.post("/sources/preview", response_model=connected.Preview, operation_id="defense_source_preview",
                 openapi_extra=_wire(connected.Start))
    async def preview(request: Request, key: str = key_header, s=Depends(session), runtime=Depends(source_runtime)):
        return await run_in_threadpool(connected.preview, s, key, await body(request, connected.Start), runtime)

    @router.get("/sources/activity", response_model=kev_refresh.Activity, operation_id="defense_source_activity")
    def activity(s=Depends(session), runtime=Depends(source_runtime)):
        return connected.activity(s, runtime)

    @router.post("/sources/{record_id}/approve", response_model=Status, operation_id="defense_source_approve",
                 openapi_extra=_wire(connected.Confirm))
    async def approve(record_id: UUID, request: Request, key: str = key_header, s=Depends(session),
                      runtime=Depends(source_runtime)):
        data = await body(request, connected.Confirm)
        return await run_in_threadpool(connected.approve, s, key, record_id, data, runtime)

    @router.post("/sources/{record_id}/control", response_model=Status, operation_id="defense_source_control",
                 openapi_extra=_wire(connected.Control))
    async def control(record_id: UUID, request: Request, key: str = key_header, s=Depends(session)):
        return await run_in_threadpool(connected.control, s, key, record_id, await body(request, connected.Control))

    @router.get("/sources/{record_id}", response_model=Status, operation_id="defense_source_status")
    def status(record_id: UUID, s=Depends(session)):
        return connected.current(s, record_id)

    @router.get("/sources/{record_id}/result", response_model=connected.Receipt, operation_id="defense_source_result")
    def result(record_id: UUID, s=Depends(session)):
        return connected.result(s, record_id)

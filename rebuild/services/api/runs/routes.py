"""B1 router binding to the existing trusted core authority and transaction seam."""
from dataclasses import dataclass
import json
import re
from typing import Callable
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, Header, Query, Request
from fastapi.responses import JSONResponse, Response
from fastapi.exceptions import RequestValidationError
from fastapi.routing import APIRoute
from starlette.exceptions import HTTPException
from starlette.concurrency import run_in_threadpool

from services.api.db import digest
from services.api.errors import Problem, response as error_response
from services.api.runs import repository
from services.api.runs.contracts import Run, RunCancel, RunCreate, RunEventPage, RunTimelinePage, RunPortableReportPage
from services.api.runs.timeline_storage import bind_run_timeline_storage, bind_run_portable_report_storage, RunTimelineStorageError
from services.api.runs.report_capability import RunReportCapabilityError
from packages.contracts.investigation.portable_report import MAX_REPORT_BYTES
from services.api.streams import PrincipalContext


@dataclass(frozen=True)
class RunBindings:
    engine: Callable
    principal: Callable
    require_grant: Callable
    idem: Callable
    save_idem: Callable
    event_principal: Callable | None = None
    stream_events: Callable | None = None


def accepts_sse(accept):
    """Specific q=0 excludes a range; generic wildcards retain JSON defaults."""
    if type(accept) is not str:
        return False
    ranges = {}
    for part in accept.lower().split(","):
        pieces = [p.strip() for p in part.split(";")]
        media, quality = pieces[0], 1.0
        weights = []
        for parameter in pieces[1:]:
            name, separator, value = parameter.partition("=")
            if name.strip() == "q":
                weights.append(value.strip() if separator else "")
        if weights:
            value = weights[0]
            quality = float(value) if len(weights) == 1 and re.fullmatch(r"(?:0(?:\.[0-9]{0,3})?|1(?:\.0{0,3})?)", value) else 0.0
        ranges[media] = max(ranges.get(media, 0.0), quality)
    if "text/event-stream" not in ranges and "text/*" not in ranges:
        return False
    sse = ranges.get("text/event-stream", ranges.get("text/*", 0.0))
    json_quality = ranges.get("application/json", ranges.get("application/*", ranges.get("*/*", 0.0)))
    return sse > 0 and sse >= json_quality


def cursor(after, last):
    def parse(value):
        if value is None:
            return None
        # No signs, whitespace, scientific notation or decimal-point coercion.
        if not value or len(value) > 19 or not value.isascii() or not value.isdecimal():
            raise Problem(422, "invalid_event_cursor", "validation", "Invalid event cursor")
        result = int(value)
        if result > 9223372036854775807:
            raise Problem(422, "invalid_event_cursor", "validation", "Invalid event cursor")
        return result
    parsed_after, parsed_last = parse(after), parse(last)
    if parsed_after is not None and parsed_last is not None and parsed_after != parsed_last:
        raise Problem(409, "event_cursor_conflict", "conflict", "Event cursors disagree")
    return parsed_last if parsed_last is not None else (parsed_after if parsed_after is not None else 0)


class _TimelineRoute(APIRoute):
    """Only timeline responses, including early dependency failures, are private."""
    unavailable_code = "timeline_unavailable"
    unavailable_message = "Run timeline unavailable"
    def get_route_handler(self):
        original = super().get_route_handler()

        async def handle(request):
            request_id = getattr(request.state, "request_id", None) or str(uuid4())
            try:
                result = await original(request)
            except Problem as error:
                result = error_response(request_id, error.status, error.code, error.category,
                                        error.message, error.retryable)
            except HTTPException as error:
                if error.status_code == 401:
                    result = error_response(request_id, 401, "authentication_required", "unauthenticated",
                        "Bearer authentication required", headers={"WWW-Authenticate": "Bearer"})
                else:
                    result = error_response(request_id, 404, "not_found", "not_found", "Resource not found")
            except RequestValidationError:
                result = error_response(request_id, 422, "invalid_request", "validation", "Request validation failed")
            except Exception:
                result = error_response(request_id, 503, self.unavailable_code, "storage", self.unavailable_message, True)
            result.headers["Cache-Control"] = "private, no-store"
            return result

        return handle


class _PortableReportRoute(_TimelineRoute):
    unavailable_code = "report_unavailable"
    unavailable_message = "Portable run report unavailable"


def build_router(bindings: RunBindings):
    router = APIRouter()

    @router.post("/api/v1/cases/{case_id}/runs", response_model=Run, status_code=202,
                 operation_id="create_run")
    def create_run(case_id: UUID, body: RunCreate, principal_id=Depends(bindings.principal),
                   key: str = Header(alias="Idempotency-Key", min_length=1, max_length=128)):
        operation = "create_run:" + str(case_id)
        fingerprint = digest(body.model_dump(mode="json"))
        with bindings.engine().begin() as conn:
            repository.grant(conn, bindings, principal_id, case_id)
            replay = bindings.idem(conn, principal_id, operation, key, fingerprint)
            if replay is not None:
                return replay
            result = repository.insert_queued(conn, principal_id, case_id, body).model_dump(mode="json")
            bindings.save_idem(conn, principal_id, operation, key, fingerprint, result, 202)
        return JSONResponse(result, status_code=202)

    @router.get("/api/v1/runs/{run_id}", response_model=Run, operation_id="get_run")
    def get_run(run_id: UUID, principal_id=Depends(bindings.principal)):
        with bindings.engine().connect() as conn:
            return repository.dto(repository.authorized_run(conn, principal_id, run_id))

    @router.post("/api/v1/runs/{run_id}/cancel", response_model=Run, operation_id="cancel_run")
    def cancel_run(run_id: UUID, body: RunCancel, principal_id=Depends(bindings.principal),
                   key: str = Header(alias="Idempotency-Key", min_length=1, max_length=128)):
        operation = "cancel_run:" + str(run_id)
        fingerprint = digest(body.model_dump(mode="json"))
        with bindings.engine().begin() as conn:
            row = repository.authorized_run(conn, principal_id, run_id, write=True, locked=True)
            # Fresh current authority precedes even stored-response replay.
            bindings.require_grant(conn, principal_id, row["case_id"], write=True)
            replay = bindings.idem(conn, principal_id, operation, key, fingerprint)
            if replay is not None:
                return replay
            if row["revision"] != body.expected_revision:
                raise Problem(409, "stale_revision", "conflict", "Run revision is stale")
            result = repository.request_cancellation(conn, row, principal_id).model_dump(mode="json")
            bindings.save_idem(conn, principal_id, operation, key, fingerprint, result, 200)
        return result

    @router.get("/api/v1/runs/{run_id}/events", response_model=RunEventPage, operation_id="list_run_events",
                responses={200: {"content": {"text/event-stream": {"schema": {"type": "string"}}}}})
    async def get_events(request: Request, run_id: UUID, identity=Depends(bindings.event_principal or bindings.principal),
                   after: str | None = Query(default=None, max_length=19),
                   limit: int = Query(default=100, ge=1, le=100),
                   last: str | None = Header(default=None, alias="Last-Event-ID", max_length=19),
                   accept: str | None = Header(default=None, alias="Accept", max_length=256)):
        after_value = cursor(after, last)
        if accepts_sse(accept):
            if bindings.event_principal is None or bindings.stream_events is None:
                raise Problem(503, "stream_unavailable", "storage", "Run streaming unavailable", True)
            return await bindings.stream_events(request, identity, run_id, after_value, limit)
        principal_id = identity if type(identity) is UUID else identity.principal_id
        def read_json():
            with bindings.engine().connect() as conn:
                row = repository.authorized_run(conn, principal_id, run_id)
                return repository.replay(conn, row, after_value, limit)
        return await run_in_threadpool(read_json)

    timeline_router = APIRouter(route_class=_TimelineRoute)

    def unavailable_identity():
        raise Problem(503, "timeline_unavailable", "storage", "Run timeline unavailable", True)

    @timeline_router.get("/api/v1/runs/{run_id}/timeline", response_model=RunTimelinePage,
                         operation_id="get_run_timeline")
    def get_timeline(run_id: UUID, identity=Depends(bindings.event_principal or unavailable_identity),
                     after: str | None = Query(default=None, max_length=19),
                     limit: str = Query(default="25", max_length=3),
                     last: str | None = Header(default=None, alias="Last-Event-ID", max_length=19)):
        if type(identity) is not PrincipalContext:
            raise Problem(503, "timeline_unavailable", "storage", "Run timeline unavailable", True)
        after_value = cursor(after, last)
        limit_value = cursor(limit, None)
        if not 1 <= limit_value <= 100:
            raise Problem(422, "invalid_request", "validation", "Request validation failed")
        failed = None
        try:
            with bindings.engine().connect() as conn:
                projection = bind_run_timeline_storage(conn, identity, run_id)(
                    after_sequence=after_value, limit=limit_value)
                result = RunTimelinePage.model_validate(projection, from_attributes=True)
                if result.run_id != str(run_id) or result.after_sequence != after_value or len(result.entries) > limit_value:
                    raise ValueError()
        except RunTimelineStorageError as error:
            failed = error.code
        if failed is not None:
            if failed in {"forbidden", "invalid_context"}:
                raise Problem(404, "not_found", "not_found", "Resource not found")
            if failed == "cursor_ahead":
                raise Problem(409, "event_cursor_ahead", "conflict", "Event cursor is ahead of persisted history")
            if failed == "invalid_window":
                raise Problem(422, "invalid_event_cursor", "validation", "Invalid event cursor")
            raise Problem(503, "timeline_unavailable", "storage", "Run timeline unavailable", True)
        return result  # Request-owned connection has exited before response serialization.

    router.include_router(timeline_router)

    report_router = APIRouter(route_class=_PortableReportRoute)

    def unavailable_report_identity():
        raise Problem(503, "report_unavailable", "storage", "Portable run report unavailable", True)

    @report_router.get("/api/v1/runs/{run_id}/report", response_model=RunPortableReportPage,
                       operation_id="get_run_portable_report",
                       responses={401: {"description": "Bearer authentication required"},
                                  404: {"description": "Run unavailable to the current caller"},
                                  409: {"description": "Conflicting or ahead event cursor"},
                                  503: {"description": "Portable run report unavailable"}})
    def get_portable_report(request: Request, run_id: UUID,
                     identity=Depends(bindings.event_principal or unavailable_report_identity),
                     after: str | None = Query(default=None, max_length=19),
                     limit: str = Query(default="25", max_length=3),
                     last: str | None = Header(default=None, alias="Last-Event-ID", max_length=19)):
        if type(identity) is not PrincipalContext:
            raise Problem(503, "report_unavailable", "storage", "Portable run report unavailable", True)
        # This HTTP profile deliberately exposes no evidence resolver, identity
        # selector or generic composition arguments. Reject unsupported inputs.
        if (any(key not in {"after", "limit"} for key in request.query_params)
                or any(len(request.query_params.getlist(key)) > 1 for key in ("after", "limit"))):
            raise Problem(422, "invalid_request", "validation", "Request validation failed")
        after_value = cursor(after, last)
        limit_value = cursor(limit, None)
        if not 1 <= limit_value <= 100:
            raise Problem(422, "invalid_request", "validation", "Request validation failed")
        failed = None
        try:
            with bindings.engine().connect() as conn:
                encoded = bind_run_portable_report_storage(conn, identity, run_id)(
                    after_sequence=after_value, limit=limit_value)
                if type(encoded) is not bytes or len(encoded) > MAX_REPORT_BYTES:
                    raise ValueError()
                report = RunPortableReportPage.model_validate_json(encoded)
                timeline = report.windows[0].timeline
                if (timeline.run_id != str(run_id) or timeline.after_sequence != after_value
                        or len(timeline.entries) > limit_value):
                    raise ValueError()
                canonical = json.dumps(report.model_dump(mode="json"), sort_keys=True,
                    separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("ascii")
                if encoded != canonical:
                    raise ValueError()
        except (RunReportCapabilityError, RunTimelineStorageError) as error:
            failed = "report_failed"
            if type(error) in (RunReportCapabilityError, RunTimelineStorageError):
                metadata = object.__getattribute__(error, "__dict__")
                if (type(metadata) is dict and len(metadata) <= 4
                        and all(type(key) is str for key in metadata)):
                    candidate = metadata.get("code")
                    if type(candidate) is str and len(candidate) <= 32:
                        failed = candidate
        if failed is not None:
            if failed in {"forbidden", "invalid_context"}:
                raise Problem(404, "not_found", "not_found", "Resource not found")
            if failed == "cursor_ahead":
                raise Problem(409, "event_cursor_ahead", "conflict", "Event cursor is ahead of persisted history")
            if failed == "invalid_window":
                raise Problem(422, "invalid_event_cursor", "validation", "Invalid event cursor")
            raise Problem(503, "report_unavailable", "storage", "Portable run report unavailable", True)
        return Response(content=encoded, media_type="application/json")  # Connection has exited.

    router.include_router(report_router)
    return router

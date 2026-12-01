"""Standalone opt-in selected-evidence HTTP router; no app registration/config."""
from dataclasses import asdict, dataclass
import json
from pathlib import Path
import re
from typing import Callable, Literal
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, Request
from fastapi.exceptions import RequestValidationError
from fastapi.routing import APIRoute
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator
from starlette.concurrency import run_in_threadpool
from starlette.exceptions import HTTPException
from starlette.responses import Response

from packages.contracts.investigation.evidence_tools import SearchCase, StableID
from packages.contracts.investigation.exact_search import MAX_ITEMS, MAX_ITEM_BYTES, MAX_MATCHES, MAX_QUERY_BYTES, SearchPage
from services.api.errors import Problem, response as error_response
from services.api.contracts import ErrorEnvelope
from services.api.investigator_search import bind_exact_evidence_search, InvestigatorSearchError
from services.api.streams import PrincipalContext

MAX_REQUEST_BYTES = 8192
MAX_RESPONSE_BYTES = 65536


@dataclass(frozen=True)
class SearchBindings:
    engine: Callable
    principal: Callable
    artifact_root: Path | None


class SearchBody(SearchCase):
    association_ids: list[StableID] = Field(max_length=MAX_ITEMS)

    @field_validator("association_ids")
    @classmethod
    def explicit_selection(cls, values):
        if any(value.int == 0 for value in values) or len(set(values)) != len(values):
            raise ValueError("Invalid selected evidence")
        return values

    @field_validator("query")
    @classmethod
    def query_bytes(cls, value):
        if len(value.encode("utf-8")) > MAX_QUERY_BYTES:
            raise ValueError("Invalid literal search")
        return value


class SearchMatch(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)
    association_id: StableID
    revision: int = Field(ge=1, le=2**63 - 1)
    sha256: str = Field(pattern=r"^[0-9a-f]{64}$", min_length=64, max_length=64)
    start: int = Field(ge=0, lt=MAX_ITEM_BYTES)
    end: int = Field(gt=0, le=MAX_ITEM_BYTES)
    location_id: StableID

    @model_validator(mode="after")
    def half_open(self):
        if self.end <= self.start or self.association_id.int == 0 or self.location_id.int == 0:
            raise ValueError("Invalid search metadata")
        return self


class SearchResponse(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)
    schema_version: Literal[1]
    case_id: StableID
    snapshot_identity: str = Field(pattern=r"^[0-9a-f]{64}$", min_length=64, max_length=64)
    query_fingerprint: str = Field(pattern=r"^[0-9a-f]{64}$", min_length=64, max_length=64)
    matches: list[SearchMatch] = Field(max_length=100)
    total_matches: int = Field(ge=0, le=MAX_MATCHES)
    has_more: bool
    next_cursor: str | None = Field(min_length=1, max_length=100, pattern=r"^[A-Za-z0-9_-]+={0,2}$")
    coverage: Literal["supplied_snapshot_only"]


_ERRORS = {
    "authentication_required": (401, "unauthenticated", "Bearer authentication required", False),
    "not_found": (404, "not_found", "Resource not found", False),
    "invalid_request": (422, "validation", "Invalid selected evidence search request", False),
    "body_too_large": (413, "validation", "Search request exceeds the supported byte bound", False),
    "unsupported_media_type": (415, "unsupported", "A JSON search request is required", False),
    "stale_cursor": (409, "conflict", "Search cursor does not match the selected snapshot", False),
    "stale_selection": (409, "conflict", "Selected evidence changed during search", False),
    "match_limit": (422, "validation", "Search exceeds the supported match bound", False),
    "search_unavailable": (503, "storage", "Selected evidence search is unavailable", True),
}


class _RouteError(ValueError):
    def __init__(self, code):
        self.code = code


class _SearchRoute(APIRoute):
    def get_route_handler(self):
        original = super().get_route_handler()

        async def handle(request):
            request_id = getattr(request.state, "request_id", None) or str(uuid4())
            code = None
            try:
                result = await original(request)
            except _RouteError as error:
                code = error.code
            except (Problem, HTTPException) as error:
                status = error.status if isinstance(error, Problem) else error.status_code
                code = "authentication_required" if status == 401 else "not_found" if status in (403, 404) else "search_unavailable"
            except RequestValidationError:
                code = "invalid_request"
            except Exception:
                code = "search_unavailable"
            if code is not None:
                status, category, message, retryable = _ERRORS[code]
                result = error_response(request_id, status, code, category, message, retryable,
                    headers={"WWW-Authenticate": "Bearer"} if status == 401 else None)
            result.headers["Cache-Control"] = "private, no-store"
            return result

        return handle


def _pairs(items):
    result = {}
    for key, value in items:
        if key in result:
            raise ValueError("Duplicate search field")
        result[key] = value
    return result


async def _body(request):
    if request.headers.get("content-type", "").split(";", 1)[0].strip().lower() != "application/json":
        raise _RouteError("unsupported_media_type")
    lengths = request.headers.getlist("content-length")
    if lengths:
        if len(lengths) != 1 or re.fullmatch(r"[0-9]{1,6}", lengths[0]) is None:
            raise _RouteError("invalid_request")
        if int(lengths[0]) > MAX_REQUEST_BYTES:
            raise _RouteError("body_too_large")
    raw = bytearray()
    async for chunk in request.stream():
        if len(raw) + len(chunk) > MAX_REQUEST_BYTES:
            raise _RouteError("body_too_large")
        raw.extend(chunk)
    failed = False
    try:
        def invalid_constant(value):
            raise ValueError("Invalid JSON constant")
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=_pairs, parse_constant=invalid_constant)
        if type(value) is not dict:
            raise ValueError("Invalid search body")
        parsed = SearchBody.model_validate(value)
    except Exception:
        failed = True
    if failed:
        raise _RouteError("invalid_request")
    return parsed


def _search(bindings, principal, case_id, body):
    if bindings is None or bindings.artifact_root is None or not callable(bindings.engine):
        raise _RouteError("search_unavailable")
    code = None
    try:
        read = bind_exact_evidence_search(bindings.engine(), bindings.artifact_root, principal,
                                          case_id, tuple(body.association_ids))
        page = read(body.query, limit=body.limit, cursor=body.cursor)
    except InvestigatorSearchError as error:
        code = {"forbidden": "not_found", "invalid_arguments": "invalid_request",
                "stale_cursor": "stale_cursor", "stale_selection": "stale_selection",
                "match_limit": "match_limit"}.get(error.code, "search_unavailable")
    if code is not None:
        raise _RouteError(code)
    if type(page) is not SearchPage:
        raise _RouteError("search_unavailable")
    value = asdict(page)
    value["matches"] = list(value["matches"])
    model = SearchResponse.model_validate(value)
    if (model.case_id != case_id or len(model.matches) > body.limit
            or model.total_matches < len(model.matches)
            or model.has_more != (model.next_cursor is not None)
            or model.has_more and not model.matches
            or len({item.location_id for item in model.matches}) != len(model.matches)
            or any(item.association_id not in body.association_ids for item in model.matches)):
        raise _RouteError("search_unavailable")
    wire = json.dumps(model.model_dump(mode="json"), ensure_ascii=True, separators=(",", ":")).encode("ascii")
    if len(wire) > MAX_RESPONSE_BYTES:
        raise _RouteError("search_unavailable")
    return Response(wire, media_type="application/json")


def _unbound_principal():
    raise _RouteError("search_unavailable")


def build_router(bindings: SearchBindings | None = None):
    router = APIRouter(route_class=_SearchRoute)
    authenticate = bindings.principal if bindings is not None and callable(bindings.principal) else _unbound_principal

    @router.post("/api/v1/cases/{case_id}/evidence/search", response_model=SearchResponse,
                 operation_id="search_selected_case_evidence",
                 description="Literal search over explicit selected evidence only. JSON body is bounded to 8192 bytes before parsing; metadata response to 65536 bytes. Responses are private, no-store; no snippets or raw bytes.",
                 responses={status: {"model": ErrorEnvelope, "description": description} for status, description in (
                     (401, "authentication_required; WWW-Authenticate: Bearer"),
                     (404, "not_found for both unknown and inaccessible cases"),
                     (409, "stale_cursor or stale_selection; no stale result"),
                     (413, "body_too_large before JSON parsing"),
                     (415, "unsupported_media_type; application/json required"),
                     (422, "invalid_request or match_limit"),
                     (503, "search_unavailable; no storage or exception details"))},
                 openapi_extra={"requestBody": {"required": True, "content": {"application/json": {
                     "schema": SearchBody.model_json_schema()}}}})
    async def selected_search(case_id: UUID, request: Request, principal=Depends(authenticate)):
        if type(principal) is not PrincipalContext:
            raise _RouteError("authentication_required")
        if case_id.int == 0:
            raise _RouteError("invalid_request")
        body = await _body(request)
        return await run_in_threadpool(_search, bindings, principal, case_id, body)

    return router

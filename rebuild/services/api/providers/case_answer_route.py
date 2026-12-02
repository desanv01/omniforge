"""Opt-in investigator HTTP preparation; no app mount or dependency discovery."""
from dataclasses import dataclass, field, replace
import json
import re
from typing import Callable, Literal
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, Request
from fastapi.exceptions import RequestValidationError
from fastapi.routing import APIRoute
from pydantic import BaseModel, ConfigDict, Field, field_validator
from starlette.concurrency import run_in_threadpool
from starlette.exceptions import HTTPException
from starlette.responses import Response

from adapters.models.contracts import Answer, Budget, Profile, ProviderResult, ReadOnlyContext
from packages.contracts.investigation.evidence_tools import StableID
from packages.contracts.investigation.exact_search import MAX_ITEMS, MAX_ITEM_BYTES, MAX_TOTAL_BYTES
from services.api.contracts import Case, ErrorEnvelope
from services.api.errors import Problem, response as error_response
from services.api.providers.case_investigator import case_answer
from services.api.providers.evidence_search import SelectedEvidence
from services.api.streams import PrincipalContext

MAX_REQUEST_BYTES = 8192
MAX_RESPONSE_BYTES = 512 * 1024


class AnswerRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)
    expected_case_revision: int = Field(ge=1, le=2**63 - 1)
    association_ids: list[StableID] = Field(max_length=MAX_ITEMS)
    include_search: bool = False
    include_artifacts: bool = False

    @field_validator("association_ids")
    @classmethod
    def unique_nonzero(cls, values):
        if any(value.int == 0 for value in values) or len(set(values)) != len(values):
            raise ValueError("Invalid selection")
        return values


@dataclass(frozen=True)
class CaseAnswerAdmission:
    """Trusted resolver result, held inside its context-manager lifetime.

    Resolver must authorize persisted case/revision, complete committed selection,
    exact admitted profile/budget and any pre-admitted locations for this current
    principal. authorize freshly checks those same pins. It must never derive
    admitted locations from search candidates. Context manager owns all resources.
    """
    principal: PrincipalContext
    case: Case
    selection: tuple[SelectedEvidence, ...]
    context: ReadOnlyContext
    profile: Profile = field(repr=False)
    budget: Budget
    store: object = field(repr=False)
    transport: object = field(repr=False)
    authorize: Callable[[], bool] = field(repr=False)
    connection: object = field(default=None, repr=False)
    search_engine: object = field(default=None, repr=False)
    evidence_root: object = field(default=None, repr=False)


@dataclass(frozen=True)
class CaseAnswerBindings:
    principal: Callable = field(repr=False)
    resolve: Callable | None = field(default=None, repr=False)
    # resolve(principal, case_id, AnswerRequest) -> context manager yielding exact
    # CaseAnswerAdmission. No default resolver/persisted profile purpose exists.


@dataclass(frozen=True)
class CaseAnswerRequestScope:
    """Exact request-local authenticated identity and hidden resolver capability.

    Authentication dependency owns this scope's lifetime. Generic static injected
    principal/resolver bindings remain supported for existing trusted callers.
    """
    principal: PrincipalContext
    resolve: Callable = field(repr=False)


class PublicMeasurement(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)
    value: int | None = Field(ge=0)
    state: Literal["known", "estimated", "unknown"]


class PublicUsage(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)
    calls: int = Field(ge=0, le=16)
    input_tokens: PublicMeasurement
    output_tokens: PublicMeasurement
    cost: PublicMeasurement
    tool_bytes: int = Field(ge=0, le=1048576)
    reserved_input: int = Field(ge=0)
    reserved_output: int = Field(ge=0)
    charged_input: int = Field(ge=0)
    charged_output: int = Field(ge=0)
    known_input_subtotal: int = Field(ge=0)
    known_output_subtotal: int = Field(ge=0)


class AnswerResponse(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)
    schema_version: Literal[1] = 1
    case_id: StableID
    case_revision: int = Field(ge=1, le=2**63 - 1)
    answer: Answer
    usage: PublicUsage


_ERRORS = {
    "authentication_required": (401, "unauthenticated", "Bearer authentication required", False),
    "not_found": (404, "not_found", "Resource not found", False),
    "stale_revision": (409, "conflict", "Case revision is stale", False),
    "canceled": (409, "conflict", "Investigation was canceled", False),
    "invalid_request": (422, "validation", "Invalid investigator request", False),
    "budget": (422, "validation", "Investigator budget exhausted", False),
    "body_too_large": (413, "validation", "Investigator request exceeds the supported byte bound", False),
    "unsupported_media_type": (415, "unsupported", "A JSON investigator request is required", False),
    "investigator_unavailable": (503, "storage", "Investigator is unavailable", True),
}


class _RouteError(ValueError):
    def __init__(self, code):
        self.code = code


class _AnswerRoute(APIRoute):
    def get_route_handler(self):
        original = super().get_route_handler()
        async def handle(request):
            try:
                request_id = str(UUID(str(getattr(request.state, "request_id", ""))))
            except (ValueError, TypeError):
                request_id = str(uuid4())
            code = None
            try:
                result = await original(request)
            except _RouteError as exc:
                code = exc.code if exc.code in _ERRORS else "investigator_unavailable"
            except (Problem, HTTPException) as exc:
                status = exc.status if isinstance(exc, Problem) else exc.status_code
                code = ("authentication_required" if status == 401 else "not_found" if status in (403, 404)
                        else "stale_revision" if status == 409 else "investigator_unavailable")
            except RequestValidationError:
                code = "invalid_request"
            except Exception:
                code = "investigator_unavailable"
            if code is not None:
                status, category, message, retryable = _ERRORS[code]
                result = error_response(request_id, status, code, category, message, retryable,
                    headers={"WWW-Authenticate": "Bearer"} if status == 401 else None)
            result.headers["Cache-Control"] = "private, no-store"
            return result
        return handle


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
    try:
        def pairs(items):
            value = {}
            for key, item in items:
                if key in value:
                    raise ValueError()
                value[key] = item
            return value
        def constant(value):
            raise ValueError()
        decoded = json.loads(raw.decode("utf-8"), object_pairs_hook=pairs, parse_constant=constant)
        if type(decoded) is not dict:
            raise ValueError()
        return AnswerRequest.model_validate(decoded)
    except Exception:
        raise _RouteError("invalid_request") from None


def _authorize(callback):
    try:
        if callback() is True:
            return
    except Exception:
        pass
    raise _RouteError("not_found") from None


def _admit(admission, principal, case_id, body):
    if type(admission) is not CaseAnswerAdmission:
        raise _RouteError("investigator_unavailable")
    values = vars(admission).copy()
    if (type(values["principal"]) is not PrincipalContext or values["principal"] != principal
            or type(values["case"]) is not Case or type(values["context"]) is not ReadOnlyContext
            or type(values["profile"]) is not Profile or type(values["budget"]) is not Budget
            or not callable(values["authorize"])):
        raise _RouteError("not_found")
    _authorize(values["authorize"])
    persisted = Case.model_validate({key: vars(values["case"])[key] for key in Case.model_fields}, strict=True)
    context = values["context"]
    if (persisted.id != case_id or context.case_id != case_id
            or context.objective != persisted.objective or context.policy_version != persisted.policy_profile_ref):
        raise _RouteError("not_found")
    if persisted.revision != body.expected_case_revision:
        raise _RouteError("stale_revision")
    selection = values["selection"]
    if type(selection) is not tuple or len(selection) != len(body.association_ids):
        raise _RouteError("not_found")
    selected = {}
    for item in selection:
        if type(item) is not SelectedEvidence:
            raise _RouteError("not_found")
        item = SelectedEvidence(**vars(item).copy())
        if (type(item.association_id) is not UUID or item.association_id.int == 0
                or item.association_id in selected or type(item.revision) is not int or not 1 <= item.revision <= 2**63 - 1
                or type(item.sha256) is not str or re.fullmatch("[0-9a-f]{64}", item.sha256) is None
                or type(item.declared_bytes) is not int or not 1 <= item.declared_bytes <= MAX_ITEM_BYTES):
            raise _RouteError("not_found")
        selected[item.association_id] = item
    if set(selected) != set(body.association_ids) or sum(x.declared_bytes for x in selected.values()) > MAX_TOTAL_BYTES:
        raise _RouteError("not_found")
    # Only resolver-pre-admitted exact locations survive; search candidates are
    # not consulted and cannot populate this immutable context.
    for location in context.locations:
        item = selected.get(location.association_id)
        if item is None or location.sha256 != item.sha256 or location.end_byte > item.declared_bytes:
            raise _RouteError("not_found")
    original = context.authorize_profile
    def authority(profile):
        _authorize(values["authorize"])
        return original(profile) is True
    values["context"] = replace(context, case_id=case_id, authorize_profile=authority)
    values["budget"] = Budget.model_validate(values["budget"].model_dump())
    values["selection"] = tuple(selected.values())
    return values, persisted


def _execute(bindings, principal, case_id, body):
    if type(bindings) is not CaseAnswerBindings or not callable(bindings.resolve):
        raise _RouteError("investigator_unavailable")
    with bindings.resolve(principal, case_id, body) as admission:
        values, persisted = _admit(admission, principal, case_id, body)
        result = case_answer(values["context"], values["profile"], values["budget"], store=values["store"],
            transport=values["transport"], principal=principal, include_search=body.include_search,
            search_selection=values["selection"], search_engine=values["search_engine"], evidence_root=values["evidence_root"],
            include_artifacts=body.include_artifacts, connection=values["connection"])
        _authorize(values["authorize"])
        if type(result) is not ProviderResult:
            raise _RouteError("investigator_unavailable")
        if result.error is not None:
            raise _RouteError({"forbidden": "not_found", "budget": "budget", "canceled": "canceled"}.get(
                result.error, "investigator_unavailable"))
        if type(result.answer) is not Answer:
            raise _RouteError("investigator_unavailable")
        answer = Answer.model_validate_json(result.answer.model_dump_json())
        admitted = {location.id: location for location in values["context"].locations}
        citations = [c for observation in answer.observations for c in observation.citations]
        citations += [c for claim in answer.claims for c in (*claim.supporting, *claim.contradicting)]
        if any(c.location_id not in admitted or c.expected_sha256 != admitted[c.location_id].sha256 for c in citations):
            raise _RouteError("investigator_unavailable")
        usage = result.usage
        measured = {name: {"value": getattr(usage, name).value, "state": getattr(usage, name).state}
                    for name in ("input_tokens", "output_tokens", "cost")}
        counters = {name: getattr(usage, name) for name in PublicUsage.model_fields if name not in measured}
        view = AnswerResponse(case_id=case_id, case_revision=persisted.revision, answer=answer,
                              usage=PublicUsage(**measured, **counters))
        wire = view.model_dump_json().encode("utf-8")
        if len(wire) > MAX_RESPONSE_BYTES:
            raise _RouteError("investigator_unavailable")
        _authorize(values["authorize"])
        return Response(wire, media_type="application/json")


def _unbound_principal():
    raise _RouteError("investigator_unavailable")


def build_router(bindings: CaseAnswerBindings | None = None):
    router = APIRouter(route_class=_AnswerRoute)
    authenticate = bindings.principal if type(bindings) is CaseAnswerBindings and callable(bindings.principal) else _unbound_principal

    @router.post("/api/v1/cases/{case_id}/investigator/answer", response_model=AnswerResponse,
        operation_id="answer_readonly_case_investigation",
        description="Opt-in bounded read-only investigation using trusted admitted profile and explicit persisted selection. Private, no-store. No implicit evidence or citation admission.",
        responses={status: {"model": ErrorEnvelope} for status in (401, 404, 409, 413, 415, 422, 503)},
        openapi_extra={"requestBody": {"required": True, "content": {"application/json": {"schema": AnswerRequest.model_json_schema()}}}})
    async def investigate(case_id: UUID, request: Request, principal=Depends(authenticate)):
        request_bindings = bindings
        if type(principal) is CaseAnswerRequestScope:
            scope = vars(principal).copy()
            principal = scope["principal"]
            if not callable(scope["resolve"]):
                raise _RouteError("authentication_required")
            request_bindings = CaseAnswerBindings(authenticate, scope["resolve"])
        if type(principal) is not PrincipalContext or principal.principal_id.int == 0:
            raise _RouteError("authentication_required")
        if case_id.int == 0:
            raise _RouteError("invalid_request")
        fixed_principal = PrincipalContext(UUID(int=principal.principal_id.int), principal.token_digest)
        body = await _body(request)
        return await run_in_threadpool(_execute, request_bindings, fixed_principal, case_id, body)

    return router

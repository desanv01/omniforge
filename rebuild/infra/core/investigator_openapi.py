"""Offline optional contract from the actual explicit investigator app mount.

No default-schema/SDK writes, app lifespan, credentials or database connection.
The accepted factory-only app import must not access its lazy legacy :app export.
"""
from copy import deepcopy
import inspect
import json
from pathlib import Path
from uuid import UUID

from fastapi.routing import APIRoute, iter_route_contexts
from fastapi.security import HTTPBearer
from sqlalchemy import create_engine

from adapters.models.contracts import Budget
from services.api.app import create_app
from services.api.providers.case_answer_resolver import InvestigatorProfilePin, InvestigatorResolver
from services.api.providers.case_answer_route import AnswerRequest
from services.api.settings import Settings

PATH = "/api/v1/cases/{case_id}/investigator/answer"
OPERATION_ID = "answer_readonly_case_investigation"
ERROR_STATUSES = ("401", "404", "409", "413", "415", "422", "503")


class InvestigatorOpenAPIError(ValueError):
    def __init__(self):
        super().__init__("Mounted investigator OpenAPI contract is unavailable.")


class _NoIO:
    def get(self, *args, **kwargs):
        raise AssertionError("OpenAPI preparation must not acquire a secret")
    def complete(self, *args, **kwargs):
        raise AssertionError("OpenAPI preparation must not dispatch a provider")


def _never_connect():
    raise AssertionError("OpenAPI preparation must not connect to a database")


def _references(value):
    if type(value) is dict:
        if "$ref" in value:
            yield value["$ref"]
        for item in value.values():
            yield from _references(item)
    elif type(value) is list:
        for item in value:
            yield from _references(item)


def _project(default, enabled):
    if PATH in default["paths"] or any(
            operation.get("operationId") == OPERATION_ID for path in default["paths"].values()
            for operation in path.values() if type(operation) is dict):
        raise ValueError()
    path = enabled["paths"][PATH]
    if set(path) != {"post"}:
        raise ValueError()
    operation = path["post"]
    if operation["operationId"] != OPERATION_ID:
        raise ValueError()
    body = operation["requestBody"]
    if (body.get("required") is not True or set(body["content"]) != {"application/json"}
            or body["content"]["application/json"]["schema"] != AnswerRequest.model_json_schema()):
        raise ValueError()
    parameters = operation["parameters"]
    if (len(parameters) != 1 or parameters[0]["name"] != "case_id" or parameters[0]["in"] != "path"
            or parameters[0].get("required") is not True or parameters[0]["schema"].get("format") != "uuid"):
        raise ValueError()
    responses = operation["responses"]
    if responses["200"]["content"]["application/json"]["schema"] != {"$ref": "#/components/schemas/AnswerResponse"}:
        raise ValueError()
    for status in ERROR_STATUSES:
        if responses[status]["content"]["application/json"]["schema"] != {"$ref": "#/components/schemas/ErrorEnvelope"}:
            raise ValueError()
    security = operation.get("security")
    if not security or any(item != {"HTTPBearer": []} for item in security):
        raise ValueError()
    schemes = enabled["components"]["securitySchemes"]
    if schemes["HTTPBearer"] != {"type": "http", "scheme": "bearer"}:
        raise ValueError()
    # Only actual transitively referenced model definitions survive. No default
    # operations/profile schemas or inferred duplicate DTOs are manufactured.
    available = enabled["components"]["schemas"]
    selected = {}
    pending = list(_references(path))
    while pending:
        reference = pending.pop()
        prefix = "#/components/schemas/"
        if type(reference) is not str or not reference.startswith(prefix):
            raise ValueError()
        name = reference[len(prefix):]
        if name not in available:
            raise ValueError()
        if name not in selected:
            selected[name] = deepcopy(available[name])
            pending.extend(_references(selected[name]))
    return {"openapi": enabled["openapi"], "info": deepcopy(enabled["info"]),
        "servers": deepcopy(enabled.get("servers", [{"url": "/"}])), "paths": {PATH: deepcopy(path)},
        "components": {"schemas": selected, "securitySchemes": {"HTTPBearer": deepcopy(schemes["HTTPBearer"])}},
        "x-omniforge-opt-in-only": True}


def build_investigator_openapi(*, app_factory=create_app):
    """Return a fresh deterministic opt-in-only document, with no IO defaults.

    app_factory is a trusted offline test seam; normal use is the actual accepted
    create_app. The synthetic engine is real SQLAlchemy metadata/pool only and
    its creator refuses any attempt to acquire a DBAPI connection.
    """
    engine = None
    try:
        engine = create_engine("postgresql+psycopg://openapi_synthetic@127.0.0.1:1/omniforge_rebuild_openapi_synthetic",
            creator=_never_connect, pool_size=5, max_overflow=3, pool_pre_ping=True, hide_parameters=True)
        root = Path(Path(__file__).anchor) / "omniforge-openapi-synthetic-artifacts"
        settings = Settings(database_url=engine.url.render_as_string(hide_password=False), artifact_root=root)
        ports = _NoIO()
        resolver = InvestigatorResolver(enabled=True, engine=engine, evidence_root=settings.artifact_root,
            profile_pin=InvestigatorProfilePin(UUID(int=101), UUID(int=102), 1,
                Budget(calls=1, input_tokens=10000, output_tokens=512, wall_seconds=5, tool_bytes=0)),
            store=ports, transport=ports)
        default = app_factory(settings=None)
        enabled = app_factory(settings=settings, investigator_resolver=resolver)
        if default.state.engine is not None or enabled.state.engine is not engine or engine.pool.checkedout() != 0:
            raise ValueError()
        # Follow the same effective included-route traversal as FastAPI OpenAPI,
        # retaining dependency metadata from the actual mounted route context.
        matches = [route for route in iter_route_contexts(enabled.routes)
                   if isinstance(route.original_route, APIRoute) and route.path == PATH]
        if len(matches) != 1 or matches[0].methods != {"POST"}:
            raise ValueError()
        dependencies = []
        pending = list(matches[0].dependant.dependencies)
        while pending:
            dependency = pending.pop()
            dependencies.append(dependency.call)
            pending.extend(dependency.dependencies)
        if (not any(type(call) is HTTPBearer for call in dependencies)
                or not any(inspect.isasyncgenfunction(call) for call in dependencies)
                or not any(getattr(call, "__name__", None) == "event_principal" for call in dependencies)):
            raise ValueError()
        document = _project(default.openapi(), enabled.openapi())
        if engine.pool.checkedout() != 0:
            raise ValueError()
        return document
    except Exception:
        raise InvestigatorOpenAPIError() from None
    finally:
        if engine is not None:
            engine.dispose()


def canonical_json(document):
    """Stable UTF-8 JSON text for caller-owned optional artifact publication."""
    return json.dumps(document, sort_keys=True, ensure_ascii=True, allow_nan=False, separators=(",", ":")) + "\n"

"""Opt-in authenticated route for the fixed passive Python observer."""
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, Request
from fastapi.exceptions import RequestValidationError
from fastapi.routing import APIRoute
from starlette.concurrency import run_in_threadpool
from starlette.exceptions import HTTPException
from starlette.requests import ClientDisconnect

from services.api.errors import Problem, response
from services.api.source.authorized_python_scan import PythonScanReceipt, compose_python_observer
from services.api.streams import PrincipalContext


PATH = "/api/v1/cases/{case_id}/artifacts/{association_id}/source/python-scan"


class _PrivateScanRoute(APIRoute):
    def get_route_handler(self):
        handle = super().get_route_handler()

        async def private_response(request):
            request_id = getattr(request.state, "request_id", None) or str(uuid4())
            try:
                result = await handle(request)
            except Problem as error:
                result = response(request_id, error.status, error.code, error.category, error.message, error.retryable)
            except RequestValidationError:
                result = response(request_id, 422, "invalid_request", "validation", "Request validation failed")
            except HTTPException as error:
                if error.status_code == 401:
                    result = response(request_id, 401, "authentication_required", "unauthenticated",
                                      "Bearer authentication required", headers={"WWW-Authenticate": "Bearer"})
                elif error.status_code in (403, 404):
                    result = response(request_id, 404, "not_found", "not_found", "Resource not found")
                else:
                    result = response(request_id, 503, "python_source_observation_unavailable", "storage",
                                      "Python source observation is unavailable")
            result.headers["Cache-Control"] = "private, no-store"
            return result

        return private_response


def build_python_scan_router(*, enabled=False, principal=None, engine=None, evidence_root=None, catalog_root=None):
    """Build an empty router by default. Supply the app's authenticated principal dependency."""
    router = APIRouter(route_class=_PrivateScanRoute)
    if enabled is False:
        return router
    if enabled is not True or not callable(principal):
        raise ValueError("Python scan requires explicit opt-in and an authenticated principal dependency")
    observe = compose_python_observer(enabled=True, engine=engine, evidence_root=evidence_root,
                                     catalog_root=catalog_root)

    @router.post(PATH, response_model=PythonScanReceipt, operation_id="observe_python_source")
    async def python_scan(request: Request, case_id: UUID, association_id: UUID,
                          context=Depends(principal)):
        if type(context) is not PrincipalContext:
            raise HTTPException(401)
        if request.scope.get("query_string", b""):
            raise Problem(422, "invalid_request", "validation", "Supply only the case and association path selectors")
        try:
            async for chunk in request.stream():
                if chunk:
                    raise Problem(422, "invalid_request", "validation", "Python scan requires an empty request body")
        except ClientDisconnect:
            raise Problem(422, "invalid_request", "validation", "Python scan request was interrupted") from None
        return await run_in_threadpool(observe, context, case_id, association_id)

    return router

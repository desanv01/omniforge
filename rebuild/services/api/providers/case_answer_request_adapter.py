"""Request-local raw-bearer adapter for the exact persisted resolver; unmounted."""
from contextlib import contextmanager
from dataclasses import replace
import hashlib
import hmac
from uuid import UUID

from fastapi import Depends
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from services.api.errors import Problem
from services.api.providers.case_answer_resolver import InvestigatorResolver
from services.api.providers.case_answer_route import CaseAnswerAdmission, CaseAnswerBindings, CaseAnswerRequestScope
from adapters.models.contracts import ReadOnlyContext
from services.api.streams import PrincipalContext


def _unauthenticated():
    raise Problem(401, "authentication_required", "unauthenticated", "Bearer authentication required") from None


def build_request_bindings(resolver, *, principal):
    """Compose an exact resolver and existing authenticated-principal dependency.

    The owner must first choose the resolver's explicit per-case profile policy,
    engine/root/store/transport. principal is the existing current authentication
    dependency, never a UUID supplied in the body or headers. HTTPBearer supplies
    only the raw authentication material for that same request. No bearer is
    stored on the factory/bindings/resolver, or inspected through reflection.
    """
    if type(resolver) is not InvestigatorResolver or not callable(principal):
        raise ValueError("Explicit persisted investigator resolver and authentication dependency required")
    bearer = HTTPBearer(auto_error=False)

    async def authenticate(credentials: HTTPAuthorizationCredentials | None = Depends(bearer),
                           current=Depends(principal)):
        raw = None
        active = False
        try:
            if (type(credentials) is not HTTPAuthorizationCredentials or credentials.scheme.lower() != "bearer"
                    or type(current) is not PrincipalContext or type(credentials.credentials) is not str
                    or not 1 <= len(credentials.credentials) <= 256):
                _unauthenticated()
            raw = credentials.credentials
            try:
                computed = hashlib.sha256(raw.encode("utf-8")).hexdigest()
                fixed = PrincipalContext(UUID(int=current.principal_id.int), current.token_digest)
                if fixed.principal_id.int == 0 or not hmac.compare_digest(computed, fixed.token_digest):
                    _unauthenticated()
            except Exception:
                _unauthenticated()
            active = True

            def require_active():
                if not active or raw is None:
                    _unauthenticated()

            @contextmanager
            def resolve(authenticated, case_id, body):
                if not active or raw is None or type(authenticated) is not PrincipalContext or authenticated != fixed:
                    _unauthenticated()
                # Only the exact reviewed persisted resolver receives raw material;
                # its own digest/current-purpose checks and cleanup remain intact.
                failure = None
                with resolver.resolve_authorized(fixed, case_id, body, raw_bearer=raw) as admission:
                    # Acquisition may block while the outer authentication scope
                    # closes. Its copied inner bearer cannot extend that scope.
                    require_active()
                    if (type(admission) is not CaseAnswerAdmission or admission.principal != fixed
                            or type(admission.context) is not ReadOnlyContext):
                        _unauthenticated()
                    context = admission.context
                    original_authority = admission.authorize
                    original_profile = context.authorize_profile
                    original_reader = context.read_range
                    original_canceled = context.canceled

                    def authorize():
                        if not active or raw is None:
                            return False
                        try:
                            allowed = original_authority()
                        except Exception:
                            return False
                        return active and raw is not None and allowed is True

                    def authorize_profile(candidate):
                        if not active or raw is None:
                            return False
                        try:
                            allowed = original_profile(candidate)
                        except Exception:
                            return False
                        return active and raw is not None and allowed is True

                    def read_range(*args):
                        require_active()
                        value = original_reader(*args)
                        require_active()
                        return value

                    def canceled():
                        if not active or raw is None:
                            return True
                        value = original_canceled()
                        return not active or raw is None or value is not False

                    bound_context = replace(context, authorize_profile=authorize_profile,
                                            read_range=read_range, canceled=canceled)
                    bound_admission = replace(admission, context=bound_context, authorize=authorize)
                    try:
                        require_active()
                        yield bound_admission
                        # A result cannot leave an entered inner context after
                        # its authentication dependency has already closed.
                        require_active()
                    except Exception as exc:
                        # Route validation/final-authority failures belong to the
                        # route, not to resolver acquisition. Let its context exit
                        # normally before rethrowing, preserving its fixed status
                        # while still completing request-local bearer cleanup.
                        failure = exc
                if failure is not None:
                    raise failure from None
                require_active()

            yield CaseAnswerRequestScope(fixed, resolve)
        finally:
            active = False
            raw = None
            credentials = None
            current = None

    return CaseAnswerBindings(authenticate)

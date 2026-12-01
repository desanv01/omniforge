"""Explicit composition only; caller owns authentication and connection lifetime."""
from dataclasses import replace
import time
from uuid import UUID

from adapters.models.contracts import Measurement, ReadOnlyContext, ProviderResult, Usage
from services.api.investigator_artifacts import bind_artifact_list
from services.api.providers.answer import CaseArtifactListing, answer
from services.api.streams import PrincipalContext


def _denied():
    zero = Measurement(value=0, state="known", provenance="no request dispatched")
    return ProviderResult(None, Usage(0, zero, zero), "forbidden")


def case_answer(context, profile, budget, *, store, transport, include_artifacts=False,
                principal=None, connection=None, clock=time.monotonic):
    """Opt-in listing bound to the same context case and server-owned principal.

    Caller constructs all contexts consistently, supplies a non-concurrently-used
    READ COMMITTED connection and retains it for the full answer. No transaction,
    connection acquisition/commit/close, route or default listing is added here.
    """
    if type(include_artifacts) is not bool:
        return _denied()
    if not include_artifacts:
        return answer(context, profile, budget, store=store, transport=transport, clock=clock)
    try:
        if type(context) is not ReadOnlyContext or type(context.case_id) is not UUID or type(principal) is not PrincipalContext:
            return _denied()
        context_case = context.case_id.int
        values = vars(principal).copy()
        principal_id = values["principal_id"]
        if type(principal_id) is not UUID or type(principal_id.int) is not int or type(context_case) is not int:
            return _denied()
        fixed_case = UUID(int=context_case)
        fixed_principal = PrincipalContext(UUID(int=principal_id.int), values["token_digest"])
        if (connection is None or connection.closed is not False or connection.invalidated is not False
                or not callable(connection.execute)
                or connection.get_isolation_level() != "READ COMMITTED"):
            return _denied()
        capability = CaseArtifactListing(fixed_case, bind_artifact_list(connection, fixed_principal, fixed_case))
        bound_context = replace(context, case_id=fixed_case)
    except Exception:
        return _denied()
    return answer(bound_context, profile, budget, store=store, transport=transport,
                  clock=clock, artifact_listing=capability)

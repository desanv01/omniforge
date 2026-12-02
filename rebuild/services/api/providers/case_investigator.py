"""Explicit composition only; caller owns authentication and connection lifetime."""
from dataclasses import replace
from pathlib import Path
import time
from uuid import UUID

from sqlalchemy import text

from adapters.models.contracts import Measurement, ReadOnlyContext, ProviderResult, Usage
from services.api.investigator_artifacts import AUTHORITY_SQL, bind_artifact_list, bind_artifact_list_engine
from services.api.investigator_search import bind_exact_evidence_search
from services.api.providers.answer import CaseArtifactListing, CaseEvidenceSearch, answer
from services.api.providers.evidence_search import SelectedEvidence, bind_evidence_search
from services.api.streams import PrincipalContext


def _denied():
    zero = Measurement(value=0, state="known", provenance="no request dispatched")
    return ProviderResult(None, Usage(0, zero, zero), "forbidden")


def case_answer(context, profile, budget, *, store, transport, include_artifacts=False,
                principal=None, connection=None, clock=time.monotonic,
                include_search=False, search_selection=None, search_engine=None, evidence_root=None,
                listing_engine=None):
    """Opt-in capabilities bound to one case and server-owned current principal.

    Listing retains an explicit borrowed connection, or listing_engine owns short
    non-concurrent observations released before result/dispatch. Search
    requires a caller-owned engine and absolute evidence root, and a trusted tuple
    of exact SelectedEvidence metadata, never request/model-selected scope. Search
    owns short observation connections through the shipped binder/current grant
    check; it never disposes the engine or changes caller connection ownership.
    """
    if type(include_artifacts) is not bool or type(include_search) is not bool:
        return _denied()
    if not include_artifacts and not include_search:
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
        options = {}
        short_listing = None
        if include_artifacts:
            if listing_engine is not None:
                if connection is not None:
                    return _denied()
                short_listing = bind_artifact_list_engine(listing_engine, fixed_principal, fixed_case)
                options["artifact_listing"] = CaseArtifactListing(fixed_case, short_listing.execute)
            elif (connection is None or connection.closed is not False or connection.invalidated is not False
                    or not callable(connection.execute)
                    or connection.get_isolation_level() != "READ COMMITTED"):
                return _denied()
            else:
                options["artifact_listing"] = CaseArtifactListing(
                    fixed_case, bind_artifact_list(connection, fixed_principal, fixed_case))
        bound_context = replace(context, case_id=fixed_case)
        if short_listing is not None:
            supplied_authority = bound_context.authorize_profile
            def listing_authority(candidate):
                return supplied_authority(candidate) is True and short_listing.authorize() is True
            bound_context = replace(bound_context, authorize_profile=listing_authority)
        if include_search:
            if (type(search_selection) is not tuple or len(search_selection) > 32
                    or not isinstance(evidence_root, Path) or not evidence_root.is_absolute()
                    or not callable(search_engine.connect)
                    or (include_artifacts and ((listing_engine is not None and listing_engine is not search_engine)
                        or (listing_engine is None and connection.engine is not search_engine)))):
                return _denied()
            selected = []
            for item in search_selection:
                if type(item) is not SelectedEvidence:
                    return _denied()
                selected.append(SelectedEvidence(**vars(item).copy()))
            selection = tuple(selected)
            root = Path(str(evidence_root))
            engine = search_engine
            def current_authority():
                try:
                    with engine.connect() as observation:
                        # Reject invalidated wrappers before the isolation getter
                        # can transparently reconnect to a DBAPI connection.
                        if (observation.closed is not False or observation.invalidated is not False
                                or observation.get_isolation_level() != "READ COMMITTED"
                                or observation.closed is not False or observation.invalidated is not False):
                            return False
                        result = observation.execute(text(AUTHORITY_SQL), {
                            "principal": fixed_principal.principal_id,
                            "token": fixed_principal.token_digest, "case": fixed_case})
                        try:
                            return result.scalar_one_or_none() == fixed_principal.principal_id
                        finally:
                            result.close()
                except Exception:
                    return False
            exact = bind_exact_evidence_search(engine, root, fixed_principal, fixed_case,
                                               tuple(item.association_id for item in selection))
            search = bind_evidence_search(fixed_case, selection,
                                         authorize=current_authority, search_selected=exact)
            options["evidence_search"] = CaseEvidenceSearch(fixed_case, search)
            original_authority = bound_context.authorize_profile
            def profile_authority(candidate):
                return original_authority(candidate) is True and current_authority() is True
            bound_context = replace(bound_context, authorize_profile=profile_authority)
    except Exception:
        return _denied()
    return answer(bound_context, profile, budget, store=store, transport=transport,
                  clock=clock, **options)

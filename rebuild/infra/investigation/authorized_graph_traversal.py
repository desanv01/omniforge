"""Default-off server-internal catalog/traversal composition; no route or grant."""
from dataclasses import dataclass, field
import hashlib
import json
from uuid import UUID

from infra.investigation import graph_catalog as catalog, evidence_graph_traversal as graph
from services.api.streams import PrincipalContext


class AuthorizedGraphError(ValueError):
    def __init__(self): super().__init__('Authorized graph unavailable.')


def require(value):
    if value is not True: raise ValueError()


def sha(value):
    require(type(value) is str and len(value) == 64 and all(c in '0123456789abcdef' for c in value))
    return value


def integer(value, low=0):
    require(type(value) is int and low <= value <= 2**63-1)
    return value


def wire(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=True, separators=(',', ':'), allow_nan=False).encode('ascii')


@dataclass(frozen=True, slots=True)
class VisibilityQuery:
    identity: str
    principal_id: str
    token_digest: str = field(repr=False)
    case_id: str
    head_sha256: str
    selection_sha256: str
    grant_sha256: str
    access_revision: int
    deadline_ms: int


@dataclass(frozen=True, slots=True)
class CurrentVisibility:
    query_sha256: str
    authenticated: bool
    allowed: bool
    visibility: graph.Visibility
    observed_ms: int
    expires_ms: int


@dataclass(frozen=True, slots=True)
class AuthorizedGraphReport:
    head_sha256: str
    selection_sha256: str
    access_revision: int
    visibility_sha256: str
    traversal: graph.TraversalResult
    report_sha256: str


def traverse_authorized_graph(*, enabled=False, store=None, principal=None, case_id=None,
        expected_head_sha256=None, expected_selection_sha256=None, grant_sha256=None,
        access_revision=None, deadline_ms=None, observe_catalog=None, observe_visibility=None,
        now_ms=None, start=None, direction=None, modes=None, radius=None, node_limit=None, edge_limit=None):
    """Explicit trusted caller only. Both observation ports require qualification.

    observe_catalog is the catalog's current grant/head policy adapter.
    observe_visibility must independently authenticate the query principal and
    refresh exact case/head/selection/grant/revision and per-kind source visibility.
    Echoing pins is not authority. Callbacks must be bounded and nonconcurrent.
    No production authority adapter is supplied; stored ceilings never grant.
    """
    failed = False
    try:
        require(type(enabled) is bool and enabled is True and type(store) is catalog.GraphCatalog)
        require(type(principal) is PrincipalContext)
        data = object.__getattribute__(principal, '__dict__')
        require(type(data) is dict and len(data) == 2 and all(type(k) is str for k in data)
            and set(data) == {'principal_id', 'token_digest'})
        native, token = data['principal_id'], data['token_digest']
        require(type(native) is UUID and type(native.int) is int and 0 < native.int < 2**128)
        fixed_principal = PrincipalContext(UUID(int=native.int), sha(token))
        require(type(case_id) is str and len(case_id) == 36)
        case = UUID(case_id); require(case.int != 0 and str(case) == case_id)
        head, selection_pin, grant = sha(expected_head_sha256), sha(expected_selection_sha256), sha(grant_sha256)
        revision, deadline = integer(access_revision, 1), integer(deadline_ms, 1)
        require(callable(observe_catalog) and callable(observe_visibility) and callable(now_ms))
        started = last = integer(now_ms()); require(started < deadline <= started+graph.MAX_OPERATION_MS)
        def read():
            snapshot = store.read(principal=fixed_principal, case_id=case_id,
                expected_head_sha256=head, grant_sha256=grant, access_revision=revision,
                deadline_ms=deadline, observe_current=observe_catalog, now_ms=now_ms)
            require(snapshot.selection.identity == selection_pin and snapshot.receipt.receipt_sha256 == head)
            return snapshot
        snapshot = read()
        # Validate and detach the stored ceiling via its public bounded identity.
        ceiling = snapshot.visibility
        ceiling.identity
        fields = [str(fixed_principal.principal_id), token, case_id, head, selection_pin, grant, revision, deadline]
        query_pin = hashlib.sha256(wire(['authorized-graph-visibility-v1', *fields])).hexdigest()
        first = None
        def current():
            nonlocal last, first
            before = integer(now_ms()); require(last <= before < deadline)
            read()  # Current exact catalog head is required on every traversal check.
            observation = observe_visibility(VisibilityQuery(query_pin, *fields))
            require(type(observation) is CurrentVisibility)
            pin, authenticated, allowed, visible, stamp, expires = (observation.query_sha256,
                observation.authenticated, observation.allowed, observation.visibility,
                observation.observed_ms, observation.expires_ms)
            sha(pin); integer(stamp); integer(expires, 1)
            require(type(visible) is graph.Visibility)
            visibility_pin = visible.identity  # Strict primitives before comparison/copy.
            detached = graph.Visibility(visible.case_endpoint, tuple(visible.artifact_ids),
                tuple(visible.association_ids), tuple(visible.location_ids))
            after = integer(now_ms())
            require(pin == query_pin and type(authenticated) is bool and authenticated is True
                and type(allowed) is bool and allowed is True and before <= stamp <= after < min(deadline, expires))
            signature = (visibility_pin, expires)
            if first is None: first = signature
            else: require(first == signature)
            last = after
            # Per-kind intersections never infer permission from selected edges.
            return graph.Visibility(ceiling.case_endpoint and detached.case_endpoint,
                tuple(sorted(set(ceiling.artifact_ids) & set(detached.artifact_ids))),
                tuple(sorted(set(ceiling.association_ids) & set(detached.association_ids))),
                tuple(sorted(set(ceiling.location_ids) & set(detached.location_ids)))), expires
        visibility, expires = current()
        context = graph.TraversalContext(case_id, selection_pin, grant, visibility.identity, revision, deadline)
        def access(requested):
            observed, expiry = current()
            require(requested == context and observed.identity == context.visibility_sha256)
            return graph.AccessObservation(context, observed, True, expiry)
        result = graph.traverse_evidence_graph(snapshot.selection, snapshot.declarations,
            context=context, start=start, direction=direction, modes=modes, radius=radius,
            node_limit=node_limit, edge_limit=edge_limit, observe_access=access, now_ms=now_ms)
        access(context)  # Final head, authority, visibility and clock check before release.
        digest = hashlib.sha256(wire(['authorized-graph-report-v1', query_pin, head,
            selection_pin, context.visibility_sha256, revision, hashlib.sha256(result.metadata_json).hexdigest()])).hexdigest()
        report = AuthorizedGraphReport(head, selection_pin, revision, context.visibility_sha256, result, digest)
    except Exception:
        failed = True
    if failed: raise AuthorizedGraphError()
    return report

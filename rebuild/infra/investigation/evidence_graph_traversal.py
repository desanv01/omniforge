"""Unmounted directional retrieval over caller-pinned, freshly visible metadata.

Only the public declaration projector admits edges. The mandatory trusted access
port is a new narrow seam, not a fabricated application grant or atomic store.
"""
from collections import deque
from dataclasses import dataclass, field
import hashlib
import json
from uuid import UUID

from packages.contracts.export.models import Manifest
from packages.contracts.investigation import evidence_relations as relations

MAX_RADIUS = 4
MAX_NODES = 64
MAX_EDGES = 64
MAX_OPERATION_MS = 5000
MAX_REPORT_BYTES = 65536
MODES = ('declared', 'extracted', 'inferred')


class GraphTraversalError(ValueError):
    def __init__(self): super().__init__('Supplied graph traversal unavailable.')


def _safe(action):
    failed = False
    try: value = action()
    except Exception: failed = True
    if failed: raise GraphTraversalError()
    return value


def _require(value):
    if value is not True: raise ValueError()


def _integer(value, low=0, high=2**63-1):
    _require(type(value) is int and low <= value <= high)
    return value


def _sha(value):
    _require(type(value) is str and len(value) == 64 and all(char in '0123456789abcdef' for char in value))
    return value


def _id(value):
    _require(type(value) is str and len(value) == 36)
    parsed = UUID(value)
    _require(parsed.int != 0 and str(parsed) == value)
    return value


def _native_id(value):
    _require(type(value) is UUID)
    bits = value.int
    _integer(bits, 1, 2**128-1)
    return str(UUID(int=bits))


def _json(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=True, separators=(',', ':'), allow_nan=False).encode('ascii')


def _hash(domain, value): return hashlib.sha256(domain.encode('ascii') + b'\x00' + _json(value)).hexdigest()


@dataclass(frozen=True, slots=True)
class Visibility:
    case_endpoint: bool
    artifact_ids: tuple[str, ...]
    association_ids: tuple[str, ...]
    location_ids: tuple[str, ...]

    @property
    def identity(self): return _safe(lambda: _visibility_id(_visibility(self)))


def _visibility(value):
    _require(type(value) is Visibility)
    case, artifacts, associations, locations = (value.case_endpoint, value.artifact_ids,
        value.association_ids, value.location_ids)
    _require(type(case) is bool)
    detached = []
    for group, bound in ((artifacts, 32), (associations, 64), (locations, 128)):
        _require(type(group) is tuple and len(group) <= bound)
        ids = tuple(_id(item) for item in group)
        _require(len(set(ids)) == len(ids))
        detached.append(tuple(sorted(ids)))
    return Visibility(case, *detached)


def _visibility_id(value):
    return _hash('graph-visibility-v1', [value.case_endpoint, value.artifact_ids, value.association_ids, value.location_ids])


@dataclass(frozen=True, slots=True)
class TraversalContext:
    case_id: str
    selection_sha256: str
    grant_sha256: str
    visibility_sha256: str
    access_revision: int
    deadline_ms: int


def _context(value):
    _require(type(value) is TraversalContext)
    case, selection, grant, visibility, revision, deadline = (value.case_id, value.selection_sha256,
        value.grant_sha256, value.visibility_sha256, value.access_revision, value.deadline_ms)
    return TraversalContext(_id(case), _sha(selection), _sha(grant), _sha(visibility),
        _integer(revision, 1), _integer(deadline, 1))


@dataclass(frozen=True, slots=True)
class AccessObservation:
    context: TraversalContext
    visibility: Visibility
    granted: bool
    expires_ms: int


def _access(value):
    _require(type(value) is AccessObservation)
    context, visibility, granted, expires = value.context, value.visibility, value.granted, value.expires_ms
    context, visibility = _context(context), _visibility(visibility)
    _require(type(granted) is bool)
    return AccessObservation(context, visibility, granted, _integer(expires, 1))


@dataclass(frozen=True, slots=True, order=True)
class Node:
    kind: str
    identity: str


@dataclass(frozen=True, slots=True)
class Visit:
    node: Node
    depth: int


@dataclass(frozen=True, slots=True)
class Citation:
    location_id: str
    association_id: str
    artifact_id: str
    sha256: str
    kind: str
    start: int
    end: int
    encoding: str | None
    metadata_sha256: str


@dataclass(frozen=True, slots=True)
class Edge:
    declaration_id: str
    revision: int
    source_receipt_sha256: str
    mode: str
    predicate: str
    subject: Node
    object: Node
    citations: tuple[Citation, ...]
    method_sha256: str | None
    support_state: str = 'unknown'
    truth: str = 'unknown'
    state: str = 'metadata_linked_unverified'


@dataclass(frozen=True, slots=True)
class Step:
    edge: Edge
    from_node: Node
    to_node: Node
    hop: int


@dataclass(frozen=True, slots=True)
class TraversalResult:
    status: str
    visits: tuple[Visit, ...]
    steps: tuple[Step, ...]
    limit_reasons: tuple[str, ...]
    metadata_json: bytes = field(repr=False)


def traverse_evidence_graph(selection, declarations, *, context, start, direction, modes,
        radius, node_limit, edge_limit, observe_access, now_ms):
    """Explicit trusted request/authority ports, supplied metadata only.

    observe_access(detached_context) MUST independently refresh the authenticated
    caller's current grant, exact case/selection, revision, per-kind visibility and
    grant expiry. Echoing this request is not that proof. It must be bounded and
    nonconcurrent. now_ms uses the same trusted monotonic domain as both deadlines.
    No existing application port expresses this snapshot; nothing mounts it here.
    Checks are observational, not an atomic transaction or a continuing lease.
    """
    def perform():
        fixed = _context(context)
        _require(type(direction) is str and direction in ('outgoing', 'incoming'))
        _require(type(modes) is tuple and 1 <= len(modes) <= 3
            and all(type(mode) is str and len(mode) <= 16 and mode in MODES for mode in modes))
        _require(len(set(modes)) == len(modes))
        policy = tuple(sorted(modes))
        _integer(radius, 0, MAX_RADIUS); _integer(node_limit, 1, MAX_NODES); _integer(edge_limit, 1, MAX_EDGES)
        _require(callable(observe_access) and callable(now_ms) and type(start) is relations.RelationEndpoint)
        kind, identity = start.kind, start.identity
        _require(type(kind) is str and len(kind) <= 16 and kind in ('case', 'artifact', 'association', 'location'))
        initial = Node(kind, _native_id(identity))
        _require(type(selection) is relations.RelationSelection)
        case, revision, raw = selection.case_id, selection.revision, selection.manifest_json
        _id(case); _integer(revision, 1)
        _require(type(raw) is bytes and 0 < len(raw) <= relations.MAX_SELECTION_BYTES)
        detached_selection = relations.RelationSelection(case, revision, raw)
        # Always admit supplied declarations through the public builder. No
        # caller-supplied RelationProjection/EvidenceRelations is accepted.
        projected = relations.project_evidence_relations(detached_selection,
            expected_case_id=UUID(fixed.case_id), expected_selection_sha256=fixed.selection_sha256,
            declarations=declarations)
        manifest = Manifest.model_validate_json(raw)
        artifacts = {str(item.id): item for item in manifest.artifacts}
        associations = {str(item.id): item for item in manifest.associations}
        locations = {str(item.id): item for item in manifest.locations}
        started = last = _integer(_safe(now_ms))
        _require(started < fixed.deadline_ms <= started + MAX_OPERATION_MS)
        original_access = None
        def clock():
            nonlocal last
            value = _integer(_safe(now_ms))
            _require(last <= value < fixed.deadline_ms and value <= started + MAX_OPERATION_MS)
            last = value
            return value
        def check():
            nonlocal original_access
            clock()
            requested = TraversalContext(fixed.case_id, fixed.selection_sha256, fixed.grant_sha256,
                fixed.visibility_sha256, fixed.access_revision, fixed.deadline_ms)
            current = _access(_safe(lambda: observe_access(requested)))
            after = clock()
            _require(current.granted is True and current.context == fixed and current.expires_ms > after
                and _visibility_id(current.visibility) == fixed.visibility_sha256)
            if original_access is None: original_access = current
            else: _require(current == original_access)
            return current.visibility
        visibility = check()
        visible_artifacts, visible_associations, visible_locations = (set(visibility.artifact_ids),
            set(visibility.association_ids), set(visibility.location_ids))
        _require(visible_artifacts <= artifacts.keys() and visible_associations <= associations.keys()
            and visible_locations <= locations.keys())
        def visible(node):
            key = node.identity
            if node.kind == 'case': return key == fixed.case_id and visibility.case_endpoint
            if node.kind == 'artifact': return key in artifacts and key in visible_artifacts
            if node.kind == 'association':
                return (key in associations and key in visible_associations
                    and str(associations[key].case_id) == fixed.case_id
                    and str(associations[key].artifact_id) in visible_artifacts)
            if node.kind == 'location':
                return (key in locations and key in visible_locations
                    and visible(Node('association', str(locations[key].association_id))))
            return False
        _require(visible(initial))  # Denied/missing/unknown starts share one refusal.
        eligible = []
        for row in projected.relations:
            if row.state != 'metadata_linked_unverified' or row.mode not in policy or not row.locations:
                continue
            left, right = Node(row.subject.kind, row.subject.identity), Node(row.object.kind, row.object.identity)
            if not visible(left) or not visible(right): continue
            if any(ref.state != 'metadata_bound_content_unverified' or ref.metadata_json is None
                    or not visible(Node('location', ref.location_id)) for ref in row.locations): continue
            citations = []
            for ref in row.locations:
                location = locations[ref.location_id]
                association = associations[str(location.association_id)]
                citations.append(Citation(ref.location_id, str(association.id), str(association.artifact_id),
                    location.sha256, location.kind, location.start, location.end, location.encoding,
                    hashlib.sha256(ref.metadata_json.encode('ascii')).hexdigest()))
            eligible.append(Edge(row.declaration_id, row.revision, row.source_receipt_sha256,
                row.mode, row.predicate, left, right, tuple(citations), row.method_sha256,
                row.support_state, row.truth, row.state))
        check()  # No adjacency is formed until both complete snapshot checks pass.
        adjacency = {}
        for edge in eligible:
            source, target = (edge.subject, edge.object) if direction == 'outgoing' else (edge.object, edge.subject)
            adjacency.setdefault(source, []).append((target, edge))
        for rows in adjacency.values(): rows.sort(key=lambda row: (row[0], row[1].declaration_id))
        depths, queue, steps, seen_edges, reasons = {initial: 0}, deque([initial]), [], set(), set()
        while queue:
            node = queue.popleft(); depth = depths[node]
            check()
            for target, edge in adjacency.get(node, ()):
                if edge.declaration_id in seen_edges: continue
                if depth >= radius:
                    reasons.add('radius_limit'); continue
                if len(steps) >= edge_limit:
                    reasons.add('edge_limit'); continue
                if target not in depths and len(depths) >= node_limit:
                    reasons.add('node_limit'); continue
                steps.append(Step(edge, node, target, depth+1)); seen_edges.add(edge.declaration_id)
                if target not in depths:
                    depths[target] = depth+1; queue.append(target)
        visits = tuple(Visit(node, depth) for node, depth in sorted(depths.items(), key=lambda row: (row[1], row[0])))
        steps = tuple(sorted(steps, key=lambda row: (row.hop, row.from_node, row.to_node, row.edge.declaration_id)))
        status = 'incomplete' if reasons else 'complete' if steps else 'complete_empty'
        def node_data(node): return dict(kind=node.kind, identity=node.identity)
        payload = dict(schema_version=1, selection_sha256=fixed.selection_sha256,
            visibility_sha256=fixed.visibility_sha256, access_revision=fixed.access_revision,
            direction=direction, modes=policy, radius=radius, node_limit=node_limit, edge_limit=edge_limit,
            status=status, limit_reasons=sorted(reasons),
            visits=[dict(node=node_data(visit.node), depth=visit.depth) for visit in visits], steps=[] ,
            coverage='eligible_visible_supplied_relations_only', authority='fresh_trusted_observations_not_a_grant',
            truth='unknown', content_verification='not_performed', relation_inference='not_performed',
            causal_inference='not_performed', graph_storage='not_performed', application_mount='not_performed')
        for step in steps:
            edge = step.edge
            payload['steps'].append(dict(hop=step.hop, from_node=node_data(step.from_node), to_node=node_data(step.to_node),
                declaration_id=edge.declaration_id, revision=edge.revision, source_receipt_sha256=edge.source_receipt_sha256,
                mode=edge.mode, predicate=edge.predicate, method_sha256=edge.method_sha256,
                subject=node_data(edge.subject), object=node_data(edge.object), support_state=edge.support_state,
                truth=edge.truth, state=edge.state, citations=[dict(location_id=ref.location_id,
                    association_id=ref.association_id, artifact_id=ref.artifact_id, sha256=ref.sha256,
                    kind=ref.kind, start=ref.start, end=ref.end, encoding=ref.encoding,
                    metadata_sha256=ref.metadata_sha256) for ref in edge.citations]))
        encoded = _json(payload)
        _require(len(encoded) <= MAX_REPORT_BYTES)
        result = TraversalResult(status, visits, steps, tuple(sorted(reasons)), encoded)
        check()  # Includes a clock read after the final observer, just before release.
        return result
    return _safe(perform)

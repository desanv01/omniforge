"""Explicit, default-off manual derived memory; no HTTP or provider mounting.

The application owns authentication, workspace/source authority qualification,
SQLite custody and connection closure. An injected adapter is trusted code,
not a grant supplied by a request. No compatible production adapter is provided.
"""
from dataclasses import dataclass, field
import hashlib
import json
from uuid import UUID

from infra.investigation import contextual_memory_store as memory
from packages.contracts.investigation.evidence_relations import RelationSelection
from services.api.streams import PrincipalContext


class ContextualMemoryError(ValueError):
    def __init__(self):
        super().__init__('Manual contextual memory unavailable.')


def _safe(action):
    failed = False
    try:
        result = action()
    except Exception:
        failed = True
    if failed:
        raise ContextualMemoryError()
    return result


def _require(value):
    if value is not True:
        raise ValueError()


def _id(value):
    _require(type(value) is str and len(value) == 36)
    parsed = UUID(value)
    _require(parsed.int != 0 and str(parsed) == value)
    return value


def _sha(value):
    _require(type(value) is str and len(value) == 64
        and all(char in '0123456789abcdef' for char in value))
    return value


def _integer(value, low=0, high=2**63-1):
    _require(type(value) is int and low <= value <= high)
    return value


@dataclass(frozen=True, slots=True)
class MemorySourceReference:
    selection: RelationSelection = field(repr=False)
    expected_selection_sha256: str
    association_id: str
    location_ids: tuple[str, ...]
    expected_source_sha256: str


@dataclass(frozen=True, slots=True)
class ManualMemoryRequest:
    operation: str
    entry_id: str
    operation_id: str
    expected_generation: int
    source: MemorySourceReference
    payload: bytes | None = field(default=None, repr=False)


@dataclass(frozen=True, slots=True)
class CurrentMemoryQuery:
    """Trusted adapter input, never a public DTO or saved permission.

    Adapter must independently authenticate the bound token/principal and check
    workspace membership, case, manual operation, grant/access revision and exact
    source selection/provenance against current authoritative state. Its query
    digest binds all fields and the underlying store operation request.
    """
    query_sha256: str
    principal_id: str
    token_digest: str = field(repr=False)
    namespace_id: str
    workspace_id: str
    case_id: str
    operation: str
    operation_sha256: str
    source_sha256: str | None
    grant_sha256: str
    access_revision: int
    deadline_ms: int


@dataclass(frozen=True, slots=True)
class CurrentMemoryObservation:
    query_sha256: str
    authenticated: bool
    allowed: bool
    source_current: bool
    observed_ms: int
    expires_ms: int


class ManualMemoryService:
    """Borrow a store with one fixed independently authenticated scope/pin.

    `observe_current(query, source_or_None)` is an explicitly qualified app-owned
    adapter. None is scope-only; full source observations must check the supplied
    canonical source metadata, not merely echo its digest. The monotonic clock
    and observation timestamps/expiry share one trusted millisecond domain.
    Caller must not mutate bound dependencies, commit the borrowed connection in
    callbacks, or interpret derived payload as evidence. No adapter discovery,
    bearer recovery, SQLite opening, model/tool action or app mount occurs here.
    """
    def __init__(self, *, enabled=False, store=None, principal=None, workspace_id=None,
                 case_id=None, grant_sha256=None, access_revision=None, deadline_ms=None,
                 observe_current=None, now_ms=None):
        self._enabled = False
        self._busy = False
        def bind():
            _require(type(enabled) is bool)
            if not enabled:
                return
            _require(type(store) is memory.ContextualMemoryStore and type(principal) is PrincipalContext)
            # Exact plain fields before lookup: no caller dictionary/key hooks.
            values = object.__getattribute__(principal, '__dict__')
            _require(type(values) is dict and len(values) == 2
                and all(type(key) is str for key in values))
            _require(set(values) == {'principal_id', 'token_digest'})
            identity, token = values['principal_id'], values['token_digest']
            _require(type(identity) is UUID)
            bits = identity.int
            _integer(bits, 1, 2**128-1)
            fixed_principal = str(UUID(int=bits)); _sha(token)
            scope = memory.MemoryScope(_id(workspace_id), _id(case_id))
            pin = memory.AuthorityPin(_sha(grant_sha256), _integer(access_revision, 1), _integer(deadline_ms, 1))
            _require(callable(observe_current) and callable(now_ms))
            self._store, self._principal, self._token = store, fixed_principal, token
            self._scope, self._pin = scope, pin
            self._observe, self._clock = observe_current, now_ms
            self._enabled = True
        _safe(bind)

    def execute(self, request):
        """Manual read/update/delete only, with exact source and generation pins."""
        def perform():
            _require(self._enabled is True and self._busy is False)
            self._busy = True
            try:
                return self._execute(request)
            finally:
                self._busy = False
        return _safe(perform)

    def _execute(self, request):
        _require(type(request) is ManualMemoryRequest)
        operation, entry, op, generation, reference, payload = (request.operation,
            request.entry_id, request.operation_id, request.expected_generation, request.source, request.payload)
        _require(type(operation) is str and operation in ('read', 'update', 'delete'))
        _id(entry); _id(op); _integer(generation, 0, memory.MAX_GENERATION)
        if operation == 'update':
            _require(type(payload) is bytes and 0 < len(payload) <= memory.MAX_PAYLOAD_BYTES)
        else:
            _require(payload is None)
        if operation == 'read':
            _require(op == entry)  # Store read identity is the exact entry UUID.
        _require(type(reference) is MemorySourceReference)
        selection, expected, association, locations, expected_source = (reference.selection,
            reference.expected_selection_sha256, reference.association_id, reference.location_ids,
            reference.expected_source_sha256)
        _sha(expected); _sha(expected_source); _id(association)
        _require(type(locations) is tuple and 1 <= len(locations) <= 8)
        for location in locations:
            _id(location)
        source = memory.admit_memory_source(selection, expected_case_id=self._scope.case_id,
            expected_selection_sha256=expected, association_id=association, location_ids=locations)
        _require(source.identity == expected_source)

        def observe(check, observed_source):
            # Store provides admitted detached exact MemoryCheck/MemorySource.
            # Capture fresh scalar fields into a new immutable app query.
            fields = [self._principal, self._token, check.namespace_id,
                check.scope.workspace_id, check.scope.case_id, check.operation,
                check.operation_sha256, check.source_sha256, check.grant_sha256,
                check.access_revision, check.deadline_ms]
            digest = hashlib.sha256(json.dumps(['manual-memory-v1', *fields],
                ensure_ascii=True, separators=(',', ':'), allow_nan=False).encode('ascii')).hexdigest()
            query = CurrentMemoryQuery(digest, *fields)
            result = self._observe(query, observed_source)
            _require(type(result) is CurrentMemoryObservation)
            observed_digest, authenticated, allowed, current, stamp, expires = (
                result.query_sha256, result.authenticated, result.allowed, result.source_current,
                result.observed_ms, result.expires_ms)
            _sha(observed_digest); _integer(stamp); _integer(expires, 1)
            _require(observed_digest == digest and type(authenticated) is bool and authenticated is True
                and type(allowed) is bool and allowed is True and type(current) is bool)
            return memory.MemoryAdmission(check, True, current, stamp, expires)

        options = dict(expected_generation=generation, pin=self._pin,
            observe_access=observe, now_ms=self._clock)
        if operation == 'read':
            return self._store.read(self._scope, entry, source, **options)
        if operation == 'delete':
            return self._store.delete(self._scope, entry, source, operation_id=op, **options)
        return self._store.update_same_source(self._scope, memory.DerivedEntry(entry, source, payload),
            operation_id=op, **options)

"""Default-off isolated SQLite derived context; never evidence, truth or a grant.

Borrows one exclusive caller-owned file connection. Reuses the settled SQLite
store's BEGIN/marker/schema/latch pattern, not its incompatible checkpoint tables.
"""
from dataclasses import dataclass, field
import hashlib
import json
import sqlite3
from uuid import UUID

from packages.contracts.export.models import Manifest
from packages.contracts.investigation import evidence_relations as relations

MAX_ENTRIES = 32
MAX_SCOPES = 8
MAX_BATCH = 8
MAX_PAYLOAD_BYTES = 4096
MAX_TOTAL_PAYLOAD_BYTES = 128 * 1024
MAX_SOURCE_BYTES = 16384
MAX_DATABASE_BYTES = 2 * 1024 * 1024
MAX_GENERATION = 1000000
MAX_OPERATION_MS = 10000
APP_ID = 0x4F464D31
SCHEMA = (
    'CREATE TABLE control (namespace TEXT PRIMARY KEY)',
    'CREATE TABLE heads (scope TEXT PRIMARY KEY, workspace TEXT NOT NULL, case_id TEXT NOT NULL, generation INTEGER NOT NULL CHECK(generation BETWEEN 1 AND 1000000), operation TEXT NOT NULL, request TEXT NOT NULL, observed_ms INTEGER NOT NULL)',
    "CREATE TABLE entries (id TEXT PRIMARY KEY, scope TEXT NOT NULL, state TEXT NOT NULL CHECK(state IN ('live','deleted')), revision INTEGER NOT NULL CHECK(revision BETWEEN 1 AND 1000000), source BLOB, source_sha TEXT, payload BLOB, payload_sha TEXT, observed_ms INTEGER NOT NULL, CHECK((state='live' AND source IS NOT NULL AND length(source) BETWEEN 1 AND 16384 AND source_sha IS NOT NULL AND payload IS NOT NULL AND length(payload) BETWEEN 1 AND 4096 AND payload_sha IS NOT NULL) OR (state='deleted' AND source IS NULL AND source_sha IS NULL AND payload IS NULL AND payload_sha IS NULL)))",
)


class MemoryStoreError(ValueError):
    def __init__(self): super().__init__('Scoped contextual memory unavailable.')


def _safe(action):
    failed = False
    try: result = action()
    except Exception: failed = True
    if failed: raise MemoryStoreError()
    return result


def _require(value):
    if value is not True: raise ValueError()


def _integer(value, low=0, high=2**63-1):
    _require(type(value) is int and low <= value <= high)
    return value


def _id(value):
    _require(type(value) is str and len(value) == 36)
    parsed = UUID(value)
    _require(parsed.int != 0 and str(parsed) == value)
    return value


def _sha(value):
    _require(type(value) is str and len(value) == 64 and all(char in '0123456789abcdef' for char in value))
    return value


def _json(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=True, separators=(',', ':'), allow_nan=False).encode('ascii')


def _hash(raw): return hashlib.sha256(raw).hexdigest()


@dataclass(frozen=True, slots=True)
class MemoryScope:
    workspace_id: str
    case_id: str

    @property
    def identity(self): return _safe(lambda: _scope_id(_scope(self)))


def _scope(value):
    _require(type(value) is MemoryScope)
    workspace, case = value.workspace_id, value.case_id
    return MemoryScope(_id(workspace), _id(case))


def _scope_id(value): return _hash(_json(['contextual-memory-scope-v1', value.workspace_id, value.case_id]))


@dataclass(frozen=True, slots=True)
class MemorySource:
    case_id: str
    selection_sha256: str
    selection_revision: int
    manifest_json: bytes = field(repr=False)

    @property
    def identity(self): return _safe(lambda: _hash(_source_wire(_source(self))))


def _source(value):
    _require(type(value) is MemorySource)
    case, selection, revision, raw = value.case_id, value.selection_sha256, value.selection_revision, value.manifest_json
    _id(case); _sha(selection); _integer(revision, 1)
    _require(type(raw) is bytes and 0 < len(raw) <= 8192)
    subset = relations.RelationSelection(case, revision, raw)
    relations.project_evidence_relations(subset, expected_case_id=UUID(case),
        expected_selection_sha256=subset.identity, declarations=())
    manifest = Manifest.model_validate_json(raw)
    _require(len(manifest.artifacts) == len(manifest.associations) == 1 and 1 <= len(manifest.locations) <= 8)
    return MemorySource(case, selection, revision, raw)


def _source_wire(value):
    raw = _json([value.case_id, value.selection_sha256, value.selection_revision, value.manifest_json.decode('ascii')])
    _require(len(raw) <= MAX_SOURCE_BYTES)
    return raw


def _decode_source(raw):
    _require(type(raw) is bytes and 0 < len(raw) <= MAX_SOURCE_BYTES)
    values = json.loads(raw.decode('ascii'))
    _require(type(values) is list and len(values) == 4 and type(values[3]) is str and len(values[3]) <= 8192)
    source = _source(MemorySource(values[0], values[1], values[2], values[3].encode('ascii')))
    _require(_source_wire(source) == raw)
    return source


def admit_memory_source(selection, *, expected_case_id, expected_selection_sha256, association_id, location_ids):
    """Admit exact portable source metadata; no content/current-access attestation."""
    def admit():
        case, association = _id(expected_case_id), _id(association_id)
        _sha(expected_selection_sha256)
        _require(type(selection) is relations.RelationSelection and type(location_ids) is tuple and 1 <= len(location_ids) <= 8)
        ids = tuple(_id(value) for value in location_ids); _require(len(set(ids)) == len(ids))
        selected_case, revision, raw = selection.case_id, selection.revision, selection.manifest_json
        _id(selected_case); _integer(revision, 1)
        _require(type(raw) is bytes and 0 < len(raw) <= relations.MAX_SELECTION_BYTES)
        captured = relations.RelationSelection(selected_case, revision, raw)
        relations.project_evidence_relations(captured, expected_case_id=UUID(case),
            expected_selection_sha256=expected_selection_sha256, declarations=())
        manifest = Manifest.model_validate_json(raw)
        associations = tuple(item for item in manifest.associations if str(item.id) == association)
        _require(len(associations) == 1)
        locations = tuple(item for item in manifest.locations if str(item.id) in ids)
        _require(len(locations) == len(ids) and all(item.association_id == associations[0].id for item in locations))
        artifacts = tuple(item for item in manifest.artifacts if item.id == associations[0].artifact_id)
        subset = relations.declare_relation_selection(UUID(case), revision=revision,
            artifacts=artifacts, associations=associations, locations=locations)
        return _source(MemorySource(case, expected_selection_sha256, revision, subset.manifest_json))
    return _safe(admit)


@dataclass(frozen=True, slots=True)
class DerivedEntry:
    entry_id: str
    source: MemorySource
    payload: bytes = field(repr=False)


def _entry(value):
    _require(type(value) is DerivedEntry)
    identity, source, payload = value.entry_id, value.source, value.payload
    _id(identity); source = _source(source)
    _require(type(payload) is bytes and 0 < len(payload) <= MAX_PAYLOAD_BYTES)
    return DerivedEntry(identity, source, payload)


@dataclass(frozen=True, slots=True)
class AuthorityPin:
    grant_sha256: str
    access_revision: int
    deadline_ms: int


@dataclass(frozen=True, slots=True)
class MemoryCheck:
    namespace_id: str
    scope: MemoryScope
    operation: str
    operation_sha256: str
    source_sha256: str | None
    grant_sha256: str
    access_revision: int
    deadline_ms: int


@dataclass(frozen=True, slots=True)
class MemoryAdmission:
    check: MemoryCheck
    allowed: bool
    source_current: bool
    observed_ms: int
    expires_ms: int


def _check(value):
    _require(type(value) is MemoryCheck)
    namespace, scope, operation, request, source, grant, revision, deadline = (value.namespace_id, value.scope,
        value.operation, value.operation_sha256, value.source_sha256, value.grant_sha256,
        value.access_revision, value.deadline_ms)
    _id(namespace); scope = _scope(scope)
    _require(type(operation) is str and operation in ('read', 'update', 'delete', 'rebuild'))
    _sha(request); _sha(grant)
    if source is not None: _sha(source)
    return MemoryCheck(namespace, scope, operation, request, source, grant, _integer(revision, 1), _integer(deadline, 1))


@dataclass(frozen=True, slots=True)
class MemoryReceipt:
    scope_sha256: str
    generation: int
    operation_sha256: str
    status: str
    semantics: str = 'derived_context_not_evidence_or_graph_truth'


@dataclass(frozen=True, slots=True)
class MemoryValue:
    scope_sha256: str
    generation: int
    entry_revision: int
    source_sha256: str
    payload_sha256: str
    observed_ms: int
    payload: bytes = field(repr=False)
    semantics: str = 'derived_context_not_evidence_or_graph_truth'


class ContextualMemoryStore:
    """Borrowed exclusive file connection, default off, retained terminal tombstones.

    Caller owns file/root/connection custody and closure. Trusted callbacks must
    not use/commit this connection or change its configuration. No source/grant
    resolver is implemented: observe_access(check, detached_source_or_None) must
    independently check the current authenticated workspace/case, operation,
    grant/revision and exact selected source/provenance/publication/revocation.
    None source authorizes scope only; it never authorizes source-body release.
    """
    def __init__(self, connection=None, *, enabled=False, namespace_id=None):
        self._enabled, self._connection = enabled, connection
        self._busy = self._latched = self._closed = False
        def initialize():
            _require(type(enabled) is bool)
            if not enabled: return
            self._namespace = _id(namespace_id)
            self._base()
            _require(self._scalar('PRAGMA journal_mode') == 'delete' and self._scalar('PRAGMA page_size') == 4096)
            # Explicit exclusive-port privacy/limits, never a default DB lookup.
            connection.set_trace_callback(None)
            for sql in ('PRAGMA synchronous=FULL', 'PRAGMA busy_timeout=0', 'PRAGMA temp_store=MEMORY',
                    'PRAGMA trusted_schema=OFF', 'PRAGMA ignore_check_constraints=OFF', 'PRAGMA journal_size_limit=0'):
                self._sql(sql)
            _require(self._scalar('PRAGMA page_count') <= 512 and self._scalar('PRAGMA max_page_count=512') == 512)
            connection.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, 32768)
            connection.setlimit(sqlite3.SQLITE_LIMIT_SQL_LENGTH, 16384)
            connection.setlimit(sqlite3.SQLITE_LIMIT_VARIABLE_NUMBER, 32)
            def schema():
                tables = self._sql("SELECT name FROM sqlite_master WHERE name NOT GLOB 'sqlite_*' LIMIT 4", rows=True)
                app, version = self._scalar('PRAGMA application_id'), self._scalar('PRAGMA user_version')
                if not tables and app == version == 0:
                    for sql in SCHEMA: self._sql(sql)
                    self._sql('INSERT INTO control VALUES(?)', (self._namespace,))
                    self._sql('PRAGMA application_id=' + str(APP_ID)); self._sql('PRAGMA user_version=1')
                self._shape()
            self._transaction(schema, shape=False)
        _safe(initialize)

    def _sql(self, sql, args=(), *, rows=False):
        cursor = self._connection.execute(sql, args)
        try:
            if not rows: return cursor.rowcount
            result = cursor.fetchmany(MAX_ENTRIES+2)
            _require(len(result) <= MAX_ENTRIES+1)
            return result
        finally: cursor.close()

    def _scalar(self, sql): return self._sql(sql, rows=True)[0][0]

    def _base(self):
        connection = self._connection
        _require(self._enabled is True and not self._closed and not self._latched and not self._busy
            and type(connection) is sqlite3.Connection and connection.isolation_level is None
            and connection.row_factory is None and connection.text_factory is str and not connection.in_transaction)
        databases = self._sql('PRAGMA database_list', rows=True)
        _require(len(databases) == 1 and databases[0][1] == 'main'
            and type(databases[0][2]) is str and len(databases[0][2]) > 0)

    def _shape(self):
        _require(self._scalar('PRAGMA application_id') == APP_ID and self._scalar('PRAGMA user_version') == 1)
        actual = self._sql("SELECT name,sql FROM sqlite_master WHERE name NOT GLOB 'sqlite_*' ORDER BY name LIMIT 4", rows=True)
        expected = dict(zip(('control', 'heads', 'entries'), SCHEMA))
        _require(len(actual) == 3 and all(type(name) is str and name in expected and sql == expected[name] for name, sql in actual))
        _require(self._sql('SELECT namespace FROM control LIMIT 2', rows=True) == [(self._namespace,)])
        count, size = self._sql('SELECT count(*),coalesce(sum(length(payload)),0) FROM entries', rows=True)[0]
        _require(type(count) is int and count <= MAX_ENTRIES and type(size) is int and size <= MAX_TOTAL_PAYLOAD_BYTES
            and self._scalar('SELECT count(*) FROM heads') <= MAX_SCOPES)

    def _transaction(self, action, *, shape=True, after_commit=None):
        self._base(); self._busy = True
        begun = commit_attempted = False
        try:
            self._sql('BEGIN IMMEDIATE'); begun = True
            if shape: self._shape()
            for name, expected in (('journal_mode', 'delete'), ('synchronous', 2), ('temp_store', 2),
                    ('trusted_schema', 0), ('ignore_check_constraints', 0), ('busy_timeout', 0), ('read_uncommitted', 0)):
                _require(self._scalar('PRAGMA '+name) == expected)
            _require(self._scalar('PRAGMA page_count') <= 512 and self._scalar('PRAGMA max_page_count') == 512)
            result = action()
            _require(self._connection.in_transaction)
            commit_attempted = True; self._connection.commit()
            _require(not self._connection.in_transaction)
            if after_commit is not None: after_commit()
            return result
        except BaseException:
            if commit_attempted: self._latched = True
            if begun:
                try:
                    if self._connection.in_transaction: self._connection.rollback()
                    else: self._latched = True
                    if self._connection.in_transaction: self._latched = True
                except BaseException: self._latched = True
            raise
        finally: self._busy = False

    def _head(self, scope):
        rows = self._sql('SELECT workspace,case_id,generation,operation,request,observed_ms FROM heads WHERE scope=?', (_scope_id(scope),), rows=True)
        if not rows: return None
        _require(len(rows) == 1)
        workspace, case, generation, operation, request, observed = rows[0]
        _require(_id(workspace) == scope.workspace_id and _id(case) == scope.case_id)
        _integer(generation, 1, MAX_GENERATION); _id(operation); _sha(request); _integer(observed)
        return rows[0]

    def _load(self, scope, entry_id):
        rows = self._sql('SELECT state,revision,substr(source,1,16385),source_sha,substr(payload,1,4097),payload_sha,observed_ms FROM entries WHERE id=? AND scope=?',
            (entry_id, _scope_id(scope)), rows=True)
        if not rows: return None
        _require(len(rows) == 1)
        state, revision, source, source_sha, payload, payload_sha, observed = rows[0]
        _integer(revision, 1, MAX_GENERATION); _integer(observed)
        _require(type(state) is str and state in ('live', 'deleted'))
        if state == 'deleted': _require(source is source_sha is payload is payload_sha is None)
        else:
            admitted = _decode_source(source)
            _require(admitted.case_id == scope.case_id and _sha(source_sha) == _hash(source)
                and type(payload) is bytes and 0 < len(payload) <= MAX_PAYLOAD_BYTES and _sha(payload_sha) == _hash(payload))
        return rows[0]

    def _operation(self, scope, operation, operation_id, expected_generation, entries, *, pin, observe_access, now_ms, require_same_source=False):
        def perform():
            _require(type(require_same_source) is bool and (not require_same_source or operation == 'update'))
            fixed = _scope(scope); op = _id(operation_id); expected = _integer(expected_generation, 0, MAX_GENERATION)
            _require(type(pin) is AuthorityPin)
            grant, access, deadline = pin.grant_sha256, pin.access_revision, pin.deadline_ms
            _sha(grant); _integer(access, 1); _integer(deadline, 1)
            _require(callable(observe_access) and callable(now_ms) and type(entries) is tuple and len(entries) <= MAX_BATCH)
            clean = tuple(sorted((_entry(value) for value in entries), key=lambda value: value.entry_id))
            _require(len({value.entry_id for value in clean}) == len(clean) and all(value.source.case_id == fixed.case_id for value in clean))
            request_fields = [self._namespace, _scope_id(fixed), operation, op, expected,
                [[value.entry_id, value.source.identity, _hash(value.payload)] for value in clean]]
            if require_same_source:
                request_fields.append('same-source-update-v1')
            request = _hash(_json(request_fields))
            last = started = _integer(_safe(now_ms)); _require(started < deadline <= started+MAX_OPERATION_MS)
            expiry = None
            def authorize(source=None):
                nonlocal last, expiry
                before = _integer(_safe(now_ms)); _require(last <= before < deadline)
                source_sha = None if source is None else source.identity
                query = MemoryCheck(self._namespace, MemoryScope(fixed.workspace_id, fixed.case_id), operation,
                    request, source_sha, grant, access, deadline)
                detached = None if source is None else MemorySource(source.case_id, source.selection_sha256, source.selection_revision, source.manifest_json)
                observed = _safe(lambda: observe_access(query, detached))
                _require(type(observed) is MemoryAdmission)
                check, allowed, current, stamp, expires = observed.check, observed.allowed, observed.source_current, observed.observed_ms, observed.expires_ms
                check = _check(check); _integer(stamp); _integer(expires, 1)
                after = _integer(_safe(now_ms))
                expected_check = MemoryCheck(self._namespace, fixed, operation, request, source_sha, grant, access, deadline)
                _require(type(allowed) is bool and allowed is True and type(current) is bool
                    and (source is None or current is True) and check == expected_check
                    and before <= stamp <= after < min(deadline, expires) and after >= last
                    and self._connection.in_transaction is (not committed[0]))
                if expiry is None: expiry = expires
                else: _require(expiry == expires)
                last = after
                return stamp
            sources = [value.source for value in clean]
            committed = [False]
            def check_all():
                stamp = authorize()
                for source in sources: stamp = authorize(source)
                return stamp
            def action():
                stamp = check_all()
                head = self._head(fixed)
                _require(head is None or head[5] <= stamp)
                if operation != 'read' and head is not None and head[3] == op:
                    _require(head[4] == request)
                    for value in clean:
                        row = self._load(fixed, value.entry_id)
                        _require(row is not None and row[1] == head[2])
                        if operation == 'delete': _require(row[0] == 'deleted')
                        else: _require(row[0] == 'live' and row[3:6] == (value.source.identity, value.payload, _hash(value.payload)))
                    if operation == 'rebuild':
                        live = self._sql("SELECT id FROM entries WHERE scope=? AND state='live' ORDER BY id LIMIT 33", (_scope_id(fixed),), rows=True)
                        _require(tuple(row[0] for row in live) == tuple(value.entry_id for value in clean))
                    check_all()
                    return MemoryReceipt(_scope_id(fixed), head[2], request, 'known_repeat')
                _require((head[2] if head else 0) == expected)
                if operation == 'read':
                    row = self._load(fixed, clean[0].entry_id)
                    _require(row is not None and row[0] == 'live' and row[1] <= expected
                        and row[6] <= head[5] and row[3] == clean[0].source.identity)
                    result = MemoryValue(_scope_id(fixed), expected, row[1], row[3], row[5], row[6], row[4])
                    check_all(); return result
                _require(expected < MAX_GENERATION)
                generation = expected+1
                existing = self._sql('SELECT id FROM entries WHERE scope=? ORDER BY id LIMIT 33', (_scope_id(fixed),), rows=True) if operation == 'rebuild' else []
                desired = {value.entry_id for value in clean}
                for (identity,) in existing:
                    _id(identity)
                    row = self._load(fixed, identity)
                    if row[0] == 'live' and identity not in desired:
                        source = _decode_source(row[2]); authorize(source); sources.append(source)
                        _require(self._sql("UPDATE entries SET state='deleted',revision=?,source=NULL,source_sha=NULL,payload=NULL,payload_sha=NULL,observed_ms=? WHERE id=? AND scope=? AND state='live'",
                            (generation, stamp, identity, _scope_id(fixed))) == 1)
                for value in clean:
                    old = self._load(fixed, value.entry_id)
                    if require_same_source and old is not None:
                        _require(old[0] == 'live' and old[3] == value.source.identity)
                    if operation == 'delete':
                        _require(old is not None and old[0] == 'live' and old[3] == value.source.identity)
                        _require(self._sql("UPDATE entries SET state='deleted',revision=?,source=NULL,source_sha=NULL,payload=NULL,payload_sha=NULL,observed_ms=? WHERE id=? AND scope=? AND state='live'",
                            (generation, stamp, value.entry_id, _scope_id(fixed))) == 1)
                    else:
                        _require(old is None or old[0] == 'live')  # Tombstones are terminal, never overwritten.
                        arguments = (_scope_id(fixed), 'live', generation, _source_wire(value.source), value.source.identity,
                            value.payload, _hash(value.payload), stamp, value.entry_id)
                        if old is None:
                            _require(self._sql('INSERT INTO entries(scope,state,revision,source,source_sha,payload,payload_sha,observed_ms,id) VALUES(?,?,?,?,?,?,?,?,?)', arguments) == 1)
                        else:
                            _require(self._sql("UPDATE entries SET scope=?,state=?,revision=?,source=?,source_sha=?,payload=?,payload_sha=?,observed_ms=? WHERE id=? AND state='live'", arguments) == 1)
                        _require(self._load(fixed, value.entry_id)[3:6] == (value.source.identity, value.payload, _hash(value.payload)))
                totals = self._sql('SELECT count(*),coalesce(sum(length(payload)),0) FROM entries', rows=True)[0]
                _require(type(totals[0]) is int and totals[0] <= MAX_ENTRIES and type(totals[1]) is int and totals[1] <= MAX_TOTAL_PAYLOAD_BYTES)
                head_args = (fixed.workspace_id, fixed.case_id, generation, op, request, stamp, _scope_id(fixed))
                if head is None:
                    _require(self._scalar('SELECT count(*) FROM heads') < MAX_SCOPES)
                    _require(self._sql('INSERT INTO heads(workspace,case_id,generation,operation,request,observed_ms,scope) VALUES(?,?,?,?,?,?,?)', head_args) == 1)
                else:
                    _require(self._sql('UPDATE heads SET workspace=?,case_id=?,generation=?,operation=?,request=?,observed_ms=? WHERE scope=? AND generation=?', head_args+(expected,)) == 1)
                _require(self._head(fixed)[2:5] == (generation, op, request))
                check_all()
                return MemoryReceipt(_scope_id(fixed), generation, request, 'committed')
            def after():
                committed[0] = True; check_all()
            return self._transaction(action, after_commit=after)
        return _safe(perform)

    def update(self, scope, entry, *, operation_id, expected_generation, pin, observe_access, now_ms):
        return self._operation(scope, 'update', operation_id, expected_generation, (entry,), pin=pin, observe_access=observe_access, now_ms=now_ms)

    def update_same_source(self, scope, entry, *, operation_id, expected_generation, pin, observe_access, now_ms):
        """Manual update: existing live source must match inside the transaction.

        A distinct replay tag prevents treating a general revision update as a
        previously committed same-source operation. New entries remain admitted.
        """
        return self._operation(scope, 'update', operation_id, expected_generation, (entry,),
            pin=pin, observe_access=observe_access, now_ms=now_ms, require_same_source=True)

    def read(self, scope, entry_id, source, *, expected_generation, pin, observe_access, now_ms):
        return self._operation(scope, 'read', entry_id, expected_generation, (DerivedEntry(entry_id, source, b'read-request'),), pin=pin, observe_access=observe_access, now_ms=now_ms)

    def delete(self, scope, entry_id, source, *, operation_id, expected_generation, pin, observe_access, now_ms):
        return self._operation(scope, 'delete', operation_id, expected_generation, (DerivedEntry(entry_id, source, b'delete-request'),), pin=pin, observe_access=observe_access, now_ms=now_ms)

    def rebuild(self, scope, entries, *, operation_id, expected_generation, pin, observe_access, now_ms):
        return self._operation(scope, 'rebuild', operation_id, expected_generation, entries, pin=pin, observe_access=observe_access, now_ms=now_ms)

    def close(self):
        def close():
            _require(not self._busy)
            self._closed = True  # Borrowed connection and all files remain caller-owned.
        return _safe(close)

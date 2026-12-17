"""Opt-in borrowed SQLite catalog of supplied graph metadata, never a grant.

No production authority reader, SQL join, route or filesystem acquisition exists
here. Caller owns an isolated file connection and independently qualifies the
current authenticated principal/case/grant adapter and monotonic clock.
"""
from dataclasses import dataclass, field
import hashlib
import json
import sqlite3
from uuid import UUID

from infra.investigation import evidence_graph_traversal as graph
from packages.contracts.investigation import evidence_relations as relations
from services.api.streams import PrincipalContext

MAX_BODY_BYTES = 256 * 1024
MAX_CASES = 8
MAX_GENERATION = 1000000
APP_ID = 0x4F464731
SCHEMA = (
    'CREATE TABLE catalog (namespace TEXT PRIMARY KEY)',
    "CREATE TABLE heads (case_id TEXT PRIMARY KEY, generation INTEGER NOT NULL CHECK(generation BETWEEN 1 AND 1000000), state TEXT NOT NULL CHECK(state IN ('live','revoked')), body BLOB, receipt TEXT NOT NULL, CHECK((state='live' AND body IS NOT NULL AND length(body) BETWEEN 1 AND 262144) OR (state='revoked' AND body IS NULL)))",
)


class GraphCatalogError(ValueError):
    def __init__(self): super().__init__('Current graph catalog unavailable.')


def _safe(action):
    failed = False
    try: result = action()
    except Exception: failed = True
    if failed: raise GraphCatalogError()
    return result


def _require(value):
    if value is not True: raise ValueError()


def _id(value):
    _require(type(value) is str and len(value) == 36)
    parsed = UUID(value)
    _require(parsed.int != 0 and str(parsed) == value)
    return value


def _sha(value):
    _require(type(value) is str and len(value) == 64 and all(c in '0123456789abcdef' for c in value))
    return value


def _int(value, low=0, high=2**63-1):
    _require(type(value) is int and low <= value <= high)
    return value


def _json(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=True, separators=(',', ':'), allow_nan=False).encode('ascii')


def _hash(value): return hashlib.sha256(value).hexdigest()


@dataclass(frozen=True, slots=True)
class CatalogReceipt:
    case_id: str
    generation: int
    state: str
    body_sha256: str | None
    receipt_sha256: str


@dataclass(frozen=True, slots=True)
class CatalogSnapshot:
    receipt: CatalogReceipt
    selection: relations.RelationSelection = field(repr=False)
    declarations: tuple[relations.RelationDeclaration, ...] = field(repr=False)
    visibility: graph.Visibility


def _receipt(case, generation, state, body):
    digest = None if body is None else _hash(body)
    return CatalogReceipt(case, generation, state, digest,
        _hash(_json(['graph-catalog-head-v1', case, generation, state, digest])))


def _body(selection, declarations, visibility, case, selection_pin):
    projected = relations.project_evidence_relations(selection, expected_case_id=UUID(case),
        expected_selection_sha256=selection_pin, declarations=declarations)
    _require(type(visibility) is graph.Visibility)
    case_visible, artifacts, associations, locations = (visibility.case_endpoint, visibility.artifact_ids,
        visibility.association_ids, visibility.location_ids)
    _require(type(case_visible) is bool)
    groups = []
    scope = projected.visible_scope
    for supplied, admitted, bound in ((artifacts, scope.artifact_ids, 32),
            (associations, scope.association_ids, 64), (locations, scope.location_ids, 128)):
        _require(type(supplied) is tuple and len(supplied) <= bound)
        copied = tuple(_id(item) for item in supplied)
        _require(len(set(copied)) == len(copied) and set(copied) <= set(admitted))
        groups.append(tuple(sorted(copied)))
    # Only admitted projector primitives reach serialization, never raw asdict.
    rows = [[row.declaration_id, row.revision, row.source_receipt_sha256, row.mode, row.predicate,
        [row.subject.kind, row.subject.identity], [row.object.kind, row.object.identity],
        [item.location_id for item in row.locations], row.support_state, row.method_sha256]
        for row in projected.relations]
    raw = _json([case, selection.revision, selection.manifest_json.decode('ascii'), rows,
        [case_visible, *groups]])
    _require(0 < len(raw) <= MAX_BODY_BYTES)
    return raw


def _decode(raw, case):
    _require(type(raw) is bytes and 0 < len(raw) <= MAX_BODY_BYTES)
    # Own fixed encoding has a shallow shape. Bound depth before JSON parsing.
    depth = 0; string = escaped = False
    for char in raw:
        if string:
            if escaped: escaped = False
            elif char == 92: escaped = True
            elif char == 34: string = False
        elif char == 34: string = True
        elif char in (91, 123):
            depth += 1; _require(depth <= 8)
        elif char in (93, 125):
            depth -= 1; _require(depth >= 0)
    _require(depth == 0 and not string)
    values = json.loads(raw.decode('ascii'))
    _require(type(values) is list and len(values) == 5 and values[0] == case)
    _, revision, manifest, rows, visible = values
    _int(revision, 1); _require(type(manifest) is str and len(manifest) <= relations.MAX_SELECTION_BYTES)
    _require(type(rows) is list and len(rows) <= relations.MAX_DECLARATIONS
        and type(visible) is list and len(visible) == 4)
    selection = relations.RelationSelection(case, revision, manifest.encode('ascii'))
    declarations = []
    def endpoint(value):
        _require(type(value) is list and len(value) == 2 and type(value[0]) is str)
        return relations.RelationEndpoint(value[0], None if value[1] is None else UUID(_id(value[1])))
    for row in rows:
        _require(type(row) is list and len(row) == 10 and type(row[7]) is list and len(row[7]) <= relations.MAX_REFS)
        declarations.append(relations.RelationDeclaration(UUID(_id(row[0])), row[1], row[2], row[3], row[4],
            endpoint(row[5]), endpoint(row[6]), tuple(UUID(_id(item)) for item in row[7]), row[8], row[9]))
    _require(all(type(group) is list for group in visible[1:]))
    visibility = graph.Visibility(visible[0], *(tuple(group) for group in visible[1:]))
    declarations = tuple(declarations)
    _require(_body(selection, declarations, visibility, case, selection.identity) == raw)
    return selection, declarations, visibility


def prepare_catalog_receipt(selection, declarations, visibility, *, expected_case_id,
                            expected_selection_sha256, generation):
    """Content pin preparation only; caller must independently approve the pin."""
    def prepare():
        case = _id(expected_case_id); _int(generation, 1, MAX_GENERATION); _sha(expected_selection_sha256)
        raw = _body(selection, declarations, visibility, case, expected_selection_sha256)
        return _receipt(case, generation, 'live', raw)
    return _safe(prepare)


@dataclass(frozen=True, slots=True)
class CatalogCheck:
    request_sha256: str
    namespace_id: str
    principal_id: str
    token_digest: str = field(repr=False)
    case_id: str
    operation: str
    expected_head_sha256: str | None
    next_receipt_sha256: str | None
    grant_sha256: str
    access_revision: int
    deadline_ms: int


@dataclass(frozen=True, slots=True)
class CatalogAccess:
    request_sha256: str
    authenticated: bool
    allowed: bool
    observed_ms: int
    expires_ms: int


class GraphCatalog:
    """Default-off isolated app-owned catalog; callbacks are qualified by caller.

    observe_current(check) must independently refresh exact authenticated
    principal/token/case, grant/revision, operation and head/next-receipt policy.
    Stored visibility is an approved ceiling, never authorization inferred from
    edges or a client. It still needs intersecting with current per-kind authority
    at traversal. All callback/clock observations share one monotonic domain.
    """
    def __init__(self, connection=None, *, enabled=False, namespace_id=None):
        self._connection, self._enabled = connection, False
        self._busy = self._latched = self._closed = False
        def initialize():
            _require(type(enabled) is bool)
            if not enabled: return
            self._namespace = _id(namespace_id); self._enabled = True
            self._base()
            _require(self._scalar('PRAGMA page_size') == 4096 and self._scalar('PRAGMA journal_mode') == 'delete')
            connection.set_trace_callback(None)
            for sql in ('PRAGMA synchronous=FULL', 'PRAGMA busy_timeout=0', 'PRAGMA temp_store=MEMORY',
                    'PRAGMA trusted_schema=OFF', 'PRAGMA ignore_check_constraints=OFF'):
                self._sql(sql)
            _require(self._scalar('PRAGMA page_count') <= 4096 and self._scalar('PRAGMA max_page_count=4096') == 4096)
            connection.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, MAX_BODY_BYTES+4096)
            connection.setlimit(sqlite3.SQLITE_LIMIT_SQL_LENGTH, 16384)
            connection.setlimit(sqlite3.SQLITE_LIMIT_VARIABLE_NUMBER, 16)
            def schema():
                tables = self._sql("SELECT name FROM sqlite_master WHERE name NOT GLOB 'sqlite_*' LIMIT 3", rows=True)
                if not tables and self._scalar('PRAGMA application_id') == self._scalar('PRAGMA user_version') == 0:
                    for sql in SCHEMA: self._sql(sql)
                    self._sql('INSERT INTO catalog VALUES(?)', (self._namespace,))
                    self._sql('PRAGMA application_id='+str(APP_ID)); self._sql('PRAGMA user_version=1')
                self._shape()
            self._transaction(schema, initialize=True)
        _safe(initialize)

    def _sql(self, sql, args=(), *, rows=False):
        cursor = self._connection.execute(sql, args)
        try:
            if not rows: return cursor.rowcount
            result = cursor.fetchmany(MAX_CASES+1); _require(len(result) <= MAX_CASES)
            return result
        finally: cursor.close()

    def _scalar(self, sql): return self._sql(sql, rows=True)[0][0]

    def _base(self):
        connection = self._connection
        _require(self._enabled and not self._busy and not self._latched and not self._closed
            and type(connection) is sqlite3.Connection and connection.isolation_level is None
            and connection.row_factory is None and connection.text_factory is str and not connection.in_transaction)
        rows = self._sql('PRAGMA database_list', rows=True)
        _require(len(rows) == 1 and rows[0][1] == 'main' and type(rows[0][2]) is str and len(rows[0][2]) > 0)

    def _shape(self):
        _require(self._scalar('PRAGMA application_id') == APP_ID and self._scalar('PRAGMA user_version') == 1)
        rows = self._sql("SELECT name,sql FROM sqlite_master WHERE name NOT GLOB 'sqlite_*' ORDER BY name LIMIT 3", rows=True)
        _require(rows == [('catalog', SCHEMA[0]), ('heads', SCHEMA[1])])
        _require(self._sql('SELECT namespace FROM catalog LIMIT 2', rows=True) == [(self._namespace,)]
            and self._scalar('SELECT count(*) FROM heads') <= MAX_CASES)

    def _transaction(self, action, *, initialize=False, after=None):
        self._base(); self._busy = True
        begun = commit = False
        try:
            self._sql('BEGIN IMMEDIATE'); begun = True
            if not initialize: self._shape()
            for name, expected in (('journal_mode', 'delete'), ('synchronous', 2), ('temp_store', 2),
                    ('trusted_schema', 0), ('ignore_check_constraints', 0), ('busy_timeout', 0), ('read_uncommitted', 0)):
                _require(self._scalar('PRAGMA '+name) == expected)
            _require(self._scalar('PRAGMA page_count') <= 4096 and self._scalar('PRAGMA max_page_count') == 4096)
            result = action(); _require(self._connection.in_transaction)
            commit = True; self._connection.commit(); _require(not self._connection.in_transaction)
            if after is not None: after()
            return result
        except BaseException:
            if commit: self._latched = True
            if begun:
                try:
                    if self._connection.in_transaction: self._connection.rollback()
                    else: self._latched = True
                except BaseException: self._latched = True
            raise
        finally: self._busy = False

    def _head(self, case):
        rows = self._sql('SELECT generation,state,substr(body,1,262145),receipt FROM heads WHERE case_id=?', (case,), rows=True)
        if not rows: return None
        generation, state, raw, pin = rows[0]
        _int(generation, 1, MAX_GENERATION); _sha(pin)
        _require(type(state) is str and state in ('live', 'revoked'))
        if state == 'live': _decode(raw, case)
        else: _require(raw is None)
        receipt = _receipt(case, generation, state, raw)
        _require(receipt.receipt_sha256 == pin)
        return receipt, raw

    def _operate(self, operation, *, principal, case_id, expected_head_sha256, grant_sha256,
                 access_revision, deadline_ms, observe_current, now_ms, proposed=None):
        def perform():
            case = _id(case_id)
            if expected_head_sha256 is not None: _sha(expected_head_sha256)
            _require(type(principal) is PrincipalContext)
            data = object.__getattribute__(principal, '__dict__')
            _require(type(data) is dict and len(data) == 2 and all(type(key) is str for key in data)
                and set(data) == {'principal_id', 'token_digest'})
            native, token = data['principal_id'], data['token_digest']
            _require(type(native) is UUID); bits = _int(native.int, 1, 2**128-1)
            identity = str(UUID(int=bits)); _sha(token); _sha(grant_sha256)
            _int(access_revision, 1); _int(deadline_ms, 1)
            _require(callable(observe_current) and callable(now_ms))
            next_pin = None if proposed is None else proposed[0].receipt_sha256
            fields = [self._namespace, identity, token, case, operation, expected_head_sha256,
                next_pin, grant_sha256, access_revision, deadline_ms]
            request = _hash(_json(['graph-catalog-operation-v1', *fields]))
            started = last = _int(now_ms()); _require(started < deadline_ms <= started+5000)
            expiry = None; committed = False
            def authorize():
                nonlocal last, expiry
                before = _int(now_ms()); _require(last <= before < deadline_ms)
                query = CatalogCheck(request, *fields)
                access = observe_current(query)
                _require(type(access) is CatalogAccess)
                pin, authenticated, allowed, stamp, expires = (access.request_sha256, access.authenticated,
                    access.allowed, access.observed_ms, access.expires_ms)
                _sha(pin); _int(stamp); _int(expires, 1)
                after = _int(now_ms())
                _require(pin == request and type(authenticated) is bool and authenticated is True
                    and type(allowed) is bool and allowed is True and before <= stamp <= after < min(deadline_ms, expires)
                    and after >= last and self._connection.in_transaction is (not committed))
                if expiry is None: expiry = expires
                else: _require(expiry == expires)
                last = after
            def action():
                authorize(); old = self._head(case)
                if operation == 'publish' and old is not None and old[0].state == 'live' and old[0] == proposed[0]:
                    _require(old[1] == proposed[1]); authorize(); return old[0]
                _require((None if old is None else old[0].receipt_sha256) == expected_head_sha256)
                if operation == 'read':
                    _require(old is not None and old[0].state == 'live')
                    selected, declarations, visibility = _decode(old[1], case)
                    result = CatalogSnapshot(old[0], selected, declarations, visibility)
                else:
                    generation = 1 if old is None else old[0].generation+1
                    _int(generation, 1, MAX_GENERATION)
                    if operation == 'publish':
                        _require(old is None or old[0].state == 'live')
                        receipt, raw = proposed; _require(receipt.case_id == case and receipt.generation == generation)
                    else:
                        _require(old is not None and old[0].state == 'live')
                        raw = None; receipt = _receipt(case, generation, 'revoked', None)
                    if old is None:
                        _require(self._scalar('SELECT count(*) FROM heads') < MAX_CASES)
                        self._sql('INSERT INTO heads VALUES(?,?,?,?,?)', (case, generation, receipt.state, raw, receipt.receipt_sha256))
                    else:
                        _require(self._sql('UPDATE heads SET generation=?,state=?,body=?,receipt=? WHERE case_id=? AND receipt=?',
                            (generation, receipt.state, raw, receipt.receipt_sha256, case, expected_head_sha256)) == 1)
                    _require(self._head(case)[0] == receipt); result = receipt
                authorize(); return result
            def after():
                nonlocal committed
                committed = True; authorize()
            return self._transaction(action, after=after)
        return _safe(perform)

    def publish(self, selection, declarations, visibility, *, expected_selection_sha256,
                generation, expected_receipt_sha256, **context):
        def publish():
            case = _id(context['case_id']); _int(generation, 1, MAX_GENERATION)
            _sha(expected_selection_sha256); _sha(expected_receipt_sha256)
            raw = _body(selection, declarations, visibility, case, expected_selection_sha256)
            receipt = _receipt(case, generation, 'live', raw)
            _require(receipt.receipt_sha256 == expected_receipt_sha256)
            return self._operate('publish', proposed=(receipt, raw), **context)
        return _safe(publish)

    def read(self, **context): return self._operate('read', **context)

    def revoke(self, **context): return self._operate('revoke', **context)

    def close(self):
        def close():
            _require(not self._busy); self._closed = True
        return _safe(close)

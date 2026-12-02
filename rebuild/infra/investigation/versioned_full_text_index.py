"""Isolated derived PostgreSQL index; explicit caller-owned ports, no mounting.

Main provisions SCHEMA using PROVISION_SQL on a NEW disposable namespace only.
The caller qualifies the database/cluster, catalogs, role, private namespace and
connection timeouts/logging. This module never acquires/closes a connection and
never creates/drops a schema. All operations own their transaction exclusively.
Authority(scope) must freshly validate the complete case/corpus/member pins from
trusted originals/current per-case grants; no default or saved authority exists.
Callbacks must not use the index connection. Same-handle reentry is refused.
"""
from copy import deepcopy
from dataclasses import asdict, dataclass
import hashlib
import json
import re
from uuid import UUID

from sqlalchemy import text
from sqlalchemy.engine import RowMapping

from infra.investigation.exact_retrieval_baseline import admit_corpus, MAX_CORPUS_ITEMS, MAX_CORPUS_BYTES
from infra.investigation.postgres_full_text import PROFILE, MAX_SCORE, MAX_TERM_NODES, RankedDocument, document_identity
from packages.contracts.investigation.evidence_tools import parse_tool_arguments
from packages.contracts.investigation.exact_search import Snapshot, SuppliedEvidence, MAX_QUERY_BYTES

SCHEMA = "omniforge_derived_fts_v1"
MAX_CASES = 16
MAX_GENERATION = 16
MAX_NAMESPACE_BYTES = MAX_CASES * MAX_CORPUS_BYTES
MAX_LEASE_MS = 60000
MAX_OPERATION_MS = 10000
MAX_REPORT_BYTES = 16384

# Explicit operator preparation only. Never executed by Index itself.
PROVISION_SQL = (
    "CREATE SCHEMA omniforge_derived_fts_v1",
    "CREATE TABLE omniforge_derived_fts_v1.control (singleton pg_catalog.bool PRIMARY KEY CHECK(singleton), namespace_id pg_catalog.uuid NOT NULL, format pg_catalog.int4 NOT NULL CHECK(format=1))",
    "CREATE TABLE omniforge_derived_fts_v1.heads (case_id pg_catalog.uuid PRIMARY KEY, generation pg_catalog.int8 NOT NULL CHECK(generation BETWEEN 1 AND 16), corpus_sha256 pg_catalog.text, documents pg_catalog.int4 NOT NULL CHECK(documents BETWEEN 0 AND 8), original_bytes pg_catalog.int8 NOT NULL CHECK(original_bytes BETWEEN 0 AND 262144), expires_ms pg_catalog.int8 NOT NULL)",
    "CREATE TABLE omniforge_derived_fts_v1.documents (case_id pg_catalog.uuid NOT NULL, generation pg_catalog.int8 NOT NULL, document_id pg_catalog.text NOT NULL, association_id pg_catalog.uuid NOT NULL, revision pg_catalog.int8 NOT NULL, sha256 pg_catalog.text NOT NULL, original_bytes pg_catalog.int8 NOT NULL, content pg_catalog.text NOT NULL, terms pg_catalog.tsvector NOT NULL, PRIMARY KEY(case_id,document_id))",
    "CREATE INDEX documents_terms ON omniforge_derived_fts_v1.documents USING gin(terms)",
)
INITIALIZE_SQL = "INSERT INTO omniforge_derived_fts_v1.control VALUES(TRUE,CAST(:namespace_id AS pg_catalog.uuid),1)"
QUALIFY_SQL = """SELECT d.oid::pg_catalog.int8 AS database_oid,n.oid::pg_catalog.int8 AS schema_oid,
 n.nspowner::pg_catalog.int8 AS owner_oid,(n.nspowner OPERATOR(pg_catalog.=) r.oid) AS current_owner,
 pg_catalog.current_setting('server_encoding') AS encoding
 FROM pg_catalog.pg_database d CROSS JOIN pg_catalog.pg_namespace n CROSS JOIN pg_catalog.pg_roles r
 WHERE d.datname OPERATOR(pg_catalog.=) pg_catalog.current_database()
 AND n.nspname OPERATOR(pg_catalog.=) 'omniforge_derived_fts_v1'
 AND r.rolname OPERATOR(pg_catalog.=) CURRENT_USER"""
CATALOG_SQL = """SELECT c.relname AS name,c.relkind::pg_catalog.text AS kind,
 (c.relowner OPERATOR(pg_catalog.=) n.nspowner) AS owned,c.relrowsecurity AS rls,
 (SELECT pg_catalog.count(*) FROM pg_catalog.pg_trigger t WHERE t.tgrelid OPERATOR(pg_catalog.=) c.oid
 AND NOT t.tgisinternal) AS triggers
 FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid OPERATOR(pg_catalog.=) c.relnamespace
 WHERE n.nspname OPERATOR(pg_catalog.=) 'omniforge_derived_fts_v1' LIMIT 8"""
INDEX_SQL = """SELECT a.amname AS method,i.indisvalid AS valid,i.indisready AS ready,
 i.indnatts AS attributes,i.indnkeyatts AS keys,pg_catalog.pg_get_indexdef(c.oid,1,TRUE) AS column_name,
 (i.indpred IS NULL AND i.indexprs IS NULL) AS plain
 FROM pg_catalog.pg_index i JOIN pg_catalog.pg_class c ON c.oid OPERATOR(pg_catalog.=) i.indexrelid
 JOIN pg_catalog.pg_am a ON a.oid OPERATOR(pg_catalog.=) c.relam
 WHERE i.indexrelid OPERATOR(pg_catalog.=) 'omniforge_derived_fts_v1.documents_terms'::pg_catalog.regclass
 AND i.indrelid OPERATOR(pg_catalog.=) 'omniforge_derived_fts_v1.documents'::pg_catalog.regclass"""
GUARD_SQL = "SELECT namespace_id,format FROM omniforge_derived_fts_v1.control WHERE singleton IS TRUE FOR UPDATE"
HEAD_SQL = "SELECT generation,corpus_sha256,documents,original_bytes,expires_ms FROM omniforge_derived_fts_v1.heads WHERE case_id=CAST(:case_id AS pg_catalog.uuid) FOR UPDATE"
LOAD_SQL = """SELECT generation,document_id,association_id,revision,sha256,original_bytes,content,
 (terms OPERATOR(pg_catalog.=) pg_catalog.to_tsvector('pg_catalog.simple'::pg_catalog.regconfig,content)) AS terms_valid
 FROM omniforge_derived_fts_v1.documents WHERE case_id=CAST(:case_id AS pg_catalog.uuid)
 ORDER BY document_id COLLATE pg_catalog."C" LIMIT 9"""
TOTAL_SQL = "SELECT pg_catalog.count(*) AS cases,COALESCE(pg_catalog.sum(original_bytes),0)::pg_catalog.int8 AS bytes FROM omniforge_derived_fts_v1.heads"
DELETE_DOCUMENTS_SQL = "DELETE FROM omniforge_derived_fts_v1.documents WHERE case_id=CAST(:case_id AS pg_catalog.uuid)"
INSERT_DOCUMENTS_SQL = """INSERT INTO omniforge_derived_fts_v1.documents
 SELECT CAST(:case_id AS pg_catalog.uuid),CAST(:generation AS pg_catalog.int8),s.document_id,
 s.association_id,s.revision,s.sha256,s.original_bytes,s.content,
 pg_catalog.to_tsvector('pg_catalog.simple'::pg_catalog.regconfig,s.content)
 FROM pg_catalog.jsonb_to_recordset(CAST(:documents AS pg_catalog.jsonb)) AS s(document_id pg_catalog.text,
 association_id pg_catalog.uuid,revision pg_catalog.int8,sha256 pg_catalog.text,original_bytes pg_catalog.int8,content pg_catalog.text)"""
INSERT_HEAD_SQL = "INSERT INTO omniforge_derived_fts_v1.heads VALUES(CAST(:case_id AS pg_catalog.uuid),:generation,:corpus_sha256,:documents_count,:original_bytes,:expires_ms)"
UPDATE_HEAD_SQL = """UPDATE omniforge_derived_fts_v1.heads SET generation=:generation,corpus_sha256=:corpus_sha256,
 documents=:documents_count,original_bytes=:original_bytes,expires_ms=:expires_ms
 WHERE case_id=CAST(:case_id AS pg_catalog.uuid) AND generation=:expected_generation"""
DELETE_HEAD_SQL = """UPDATE omniforge_derived_fts_v1.heads SET generation=generation+1,corpus_sha256=NULL,documents=0,original_bytes=0,expires_ms=0 WHERE case_id=CAST(:case_id AS pg_catalog.uuid)
 AND generation=:expected_generation AND corpus_sha256=:corpus_sha256"""
SEARCH_SQL = """WITH q AS (SELECT pg_catalog.plainto_tsquery('pg_catalog.simple'::pg_catalog.regconfig,
 CAST(:literal AS pg_catalog.text)) AS terms), ranked AS (
 SELECT d.document_id,pg_catalog.round(pg_catalog.ts_rank_cd(d.terms,q.terms,32::pg_catalog.int4)::pg_catalog.numeric
 OPERATOR(pg_catalog.*) 1000000::pg_catalog.numeric)::pg_catalog.int8 AS score
 FROM omniforge_derived_fts_v1.documents d CROSS JOIN q
 WHERE d.case_id=CAST(:case_id AS pg_catalog.uuid) AND d.generation=:generation
 AND pg_catalog.numnode(q.terms) OPERATOR(pg_catalog.>) 0 AND d.terms OPERATOR(pg_catalog.@@) q.terms)
 SELECT pg_catalog.numnode(q.terms) AS nodes,(SELECT pg_catalog.count(*) FROM ranked) AS matched,
 hits.document_id,hits.score FROM q LEFT JOIN LATERAL (SELECT document_id,score FROM ranked
 ORDER BY score DESC,document_id COLLATE pg_catalog."C" LIMIT 9) hits ON TRUE
 ORDER BY hits.score DESC NULLS LAST,hits.document_id COLLATE pg_catalog."C"
"""


class IndexError(ValueError):
    def __init__(self):
        super().__init__("Versioned supplied full-text index unavailable.")


def _safe(function, *args):
    failed = False
    try:
        return function(*args)
    except Exception:
        failed = True
    if failed:
        raise IndexError()


def _json(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=True, separators=(",", ":"), allow_nan=False)


def _sha(value):
    if type(value) is not str or re.fullmatch(r"[0-9a-f]{64}", value) is None:
        raise ValueError()
    return value


def _uuid(value):
    if type(value) is not str or len(value) != 36:
        raise ValueError()
    parsed = UUID(value)
    if parsed.int == 0 or str(parsed) != value:
        raise ValueError()
    return value


def _native_uuid(value):
    if type(value) is not UUID or type(value.int) is not int or not 0 < value.int < 2**128:
        raise ValueError()
    return str(UUID(int=value.int))


def _int(value, low=0, high=2**63 - 1):
    if type(value) is not int or not low <= value <= high:
        raise ValueError()
    return value


def _slots(value, model):
    if type(value) is not model:
        raise ValueError()
    return tuple(object.__getattribute__(value, key) for key in model.__dataclass_fields__)


@dataclass(frozen=True, slots=True)
class Namespace:
    identity: str
    database_oid: int
    schema_oid: int
    owner_oid: int


@dataclass(frozen=True, slots=True)
class Member:
    association_id: str
    revision: int
    sha256: str
    original_bytes: int
    document_identity: str


@dataclass(frozen=True, slots=True)
class Scope:
    case_id: str
    corpus_sha256: str
    members: tuple[Member, ...]


def _scope(value):
    case, corpus, supplied = _slots(value, Scope)
    _uuid(case); _sha(corpus)
    if type(supplied) is not tuple or len(supplied) > MAX_CORPUS_ITEMS:
        raise ValueError()
    members = []
    for item in supplied:
        association, revision, digest, size, document = _slots(item, Member)
        members.append(Member(_uuid(association), _int(revision, 1), _sha(digest),
                              _int(size, 0, 128 * 1024), _sha(document)))
    if (members != sorted(members, key=lambda row: row.association_id)
            or len({row.association_id for row in members}) != len(members)
            or len({row.document_identity for row in members}) != len(members)
            or sum(row.original_bytes for row in members) > MAX_CORPUS_BYTES):
        raise ValueError()
    return Scope(case, corpus, tuple(members))


def _declare(snapshot, expected_corpus_sha256):
    corpus = admit_corpus(snapshot)
    if corpus.identity != _sha(expected_corpus_sha256):
        raise ValueError()
    members = tuple(Member(item.association_id, item.revision, item.sha256, item.declared_bytes,
                           document_identity(corpus, item.association_id))
                    for item in sorted(corpus.items, key=lambda row: row.association_id))
    return corpus, Scope(corpus.case_id, corpus.identity, members)


def declare_scope(snapshot, *, expected_corpus_sha256):
    """No authority; pin independently expected original-byte corpus identity."""
    return _safe(lambda: _declare(snapshot, expected_corpus_sha256)[1])


@dataclass(frozen=True, slots=True)
class Publication:
    generation: int
    corpus_sha256: str
    expires_ms: int
    status: str  # published, unchanged


@dataclass(frozen=True, slots=True)
class Deletion:
    status: str = "deleted"
    traces: str = "not_returned"


@dataclass(frozen=True, slots=True)
class IndexedResult:
    generation: int
    corpus_identity: str
    query_identity: str
    status: str
    scoreable: bool
    supplied_documents: int
    match_count: int | None
    documents: tuple[RankedDocument, ...]
    profile: str = PROFILE
    unit: str = "document_candidates_not_byte_citations"
    authority: str = "fresh_observations_not_a_lease"
    coverage: str = "exact_supplied_generation_only"

    def canonical_json(self):
        raw = _json(asdict(self))
        if len(raw.encode("ascii")) > MAX_REPORT_BYTES:
            raise IndexError()
        return raw


def _row(value, keys):
    if type(value) not in (dict, RowMapping) or len(value) != len(keys):
        raise ValueError()
    actual = tuple(value)
    if any(type(key) is not str for key in actual) or set(actual) != set(keys):
        raise ValueError()
    return {key: value[key] for key in keys}


class VersionedFullTextIndex:
    def __init__(self, connection, namespace):
        self._connection = connection
        self._busy = self._latched = False
        def admit():
            identity, database, schema, owner = _slots(namespace, Namespace)
            return Namespace(_uuid(identity), _int(database, 1), _int(schema, 1), _int(owner, 1))
        self._namespace = _safe(admit)

    def _live(self):
        connection = self._connection
        if (connection.closed is not False or connection.invalidated is not False
                or connection.dialect.name != "postgresql"):
            raise ValueError()

    def _sql(self, statement, parameters=None, keys=None, limit=1):
        result = None
        try:
            self._live()
            result = self._connection.execute(text(statement), parameters or {})
            if keys is None:
                return result.rowcount
            rows = result.mappings().fetchmany(limit + 1)
            if type(rows) not in (tuple, list) or len(rows) > limit:
                raise ValueError()
            return tuple(_row(row, keys) for row in rows)
        finally:
            if result is not None:
                try:
                    result.close()
                except BaseException:
                    self._latched = True
                    raise

    def _guard(self):
        rows = self._sql(QUALIFY_SQL, keys=("database_oid", "schema_oid", "owner_oid", "current_owner", "encoding"))
        token = self._namespace
        if len(rows) != 1:
            raise ValueError()
        for name in ("database_oid", "schema_oid", "owner_oid"):
            _int(rows[0][name], 1)
        if rows[0]["current_owner"] is not True or type(rows[0]["encoding"]) is not str or rows[0] != dict(database_oid=token.database_oid, schema_oid=token.schema_oid,
                                            owner_oid=token.owner_oid, current_owner=True, encoding="UTF8"):
            raise ValueError()
        relations = self._sql(CATALOG_SQL, keys=("name", "kind", "owned", "rls", "triggers"), limit=7)
        if any(type(row["name"]) is not str or len(row["name"]) > 64 or type(row["kind"]) is not str
               or len(row["kind"]) != 1 for row in relations):
            raise ValueError()
        expected = {(name, "r") for name in ("control", "heads", "documents")} | {
            (name, "i") for name in ("control_pkey", "heads_pkey", "documents_pkey", "documents_terms")}
        if (len(relations) != len(expected) or {(row["name"], row["kind"]) for row in relations} != expected
                or any(row["owned"] is not True or row["rls"] is not False or type(row["triggers"]) is not int
                       or row["triggers"] != 0 for row in relations)):
            raise ValueError()
        index = self._sql(INDEX_SQL, keys=("method", "valid", "ready", "attributes", "keys", "column_name", "plain"))
        if (len(index) != 1 or type(index[0]["attributes"]) is not int or type(index[0]["keys"]) is not int
                or index[0]["valid"] is not True or index[0]["ready"] is not True or index[0]["plain"] is not True
                or index[0] != dict(method="gin", valid=True, ready=True, attributes=1, keys=1, column_name="terms", plain=True)):
            raise ValueError()
        control = self._sql(GUARD_SQL, keys=("namespace_id", "format"))
        if (len(control) != 1 or _native_uuid(control[0]["namespace_id"]) != token.identity
                or type(control[0]["format"]) is not int or control[0]["format"] != 1):
            raise ValueError()

    def _head(self, scope):
        rows = self._sql(HEAD_SQL, {"case_id": scope.case_id},
                         ("generation", "corpus_sha256", "documents", "original_bytes", "expires_ms"))
        if not rows:
            return None
        row = rows[0]
        _int(row["generation"], 1, MAX_GENERATION)
        if row["corpus_sha256"] is not None:
            _sha(row["corpus_sha256"])
        _int(row["documents"], 0, MAX_CORPUS_ITEMS); _int(row["original_bytes"], 0, MAX_CORPUS_BYTES)
        _int(row["expires_ms"])
        if row["corpus_sha256"] is None and (row["documents"] or row["original_bytes"] or row["expires_ms"]):
            raise ValueError()
        return row

    def _load(self, scope, head):
        if head is None or head["corpus_sha256"] != scope.corpus_sha256:
            raise ValueError()
        rows = self._sql(LOAD_SQL, {"case_id": scope.case_id},
            ("generation", "document_id", "association_id", "revision", "sha256", "original_bytes", "content", "terms_valid"), MAX_CORPUS_ITEMS)
        originals = []
        for row in rows:
            if (type(row["content"]) is not str or len(row["content"]) > MAX_CORPUS_BYTES
                    or row["generation"] != head["generation"] or type(row["generation"]) is not int
                    or type(row["association_id"]) is not UUID or row["terms_valid"] is not True):
                raise ValueError()
            raw = row["content"].encode("utf-8")
            _sha(row["document_id"])
            originals.append(SuppliedEvidence(scope.case_id, _native_uuid(row["association_id"]), row["revision"], row["sha256"], row["original_bytes"], raw))
        corpus = Snapshot(scope.case_id, tuple(originals))
        _, observed = _declare(corpus, scope.corpus_sha256)
        expected_ids = {member.document_identity for member in scope.members}
        if (observed != scope or len(rows) != head["documents"] or sum(item.declared_bytes for item in originals) != head["original_bytes"]
                or {row["document_id"] for row in rows} != expected_ids):
            raise ValueError()
        # A row cannot borrow another member's valid document identity.
        by_association = {member.association_id: member.document_identity for member in observed.members}
        if any(row["document_id"] != by_association[str(row["association_id"])] for row in rows):
            raise ValueError()

    def _operation(self, scope, authority, now_ms, action):
        scope = _scope(scope)
        if not callable(authority) or not callable(now_ms) or self._busy or self._latched:
            raise ValueError()
        self._live()
        if self._connection.in_transaction():
            raise ValueError()
        self._busy = True
        transaction = None
        commit_attempted = False
        last = start = None
        def check():
            nonlocal last
            observed = _int(now_ms())
            if not last <= observed <= start + MAX_OPERATION_MS:
                raise ValueError()
            last = observed
            if authority(deepcopy(scope)) is not True:
                raise ValueError()
            self._live()
            after_callback = _int(now_ms())
            if not last <= after_callback <= start + MAX_OPERATION_MS:
                raise ValueError()
            last = after_callback
            return after_callback
        try:
            last = start = _int(now_ms())
            transaction = self._connection.begin()
            if self._connection.get_isolation_level() != "READ COMMITTED":
                raise ValueError()
            self._sql("SET LOCAL search_path=pg_catalog")
            self._guard()
            check()
            result, expires = action(scope, check)
            if check() >= expires:
                raise ValueError()
            if not transaction.is_active or not self._connection.in_transaction():
                raise ValueError()
            commit_attempted = True
            transaction.commit()
            finished = check()
            if self._connection.in_transaction() or finished >= expires:
                raise ValueError()
            return result
        except BaseException:
            if commit_attempted:
                self._latched = True
            if transaction is not None:
                try:
                    if transaction.is_active:
                        transaction.rollback()
                    if self._connection.in_transaction():
                        self._latched = True
                except BaseException:
                    self._latched = True
            elif self._connection.in_transaction():
                self._latched = True
            raise
        finally:
            self._busy = False

    def publish(self, snapshot, *, expected_corpus_sha256, expected_generation, expires_ms, current_authority, now_ms):
        def publish():
            corpus, scope = _declare(snapshot, expected_corpus_sha256)
            expected = _int(expected_generation, 0, MAX_GENERATION)
            expires = _int(expires_ms)
            documents = [{"document_id": member.document_identity, "association_id": member.association_id,
                "revision": member.revision, "sha256": member.sha256, "original_bytes": member.original_bytes,
                "content": next(item.original_bytes.decode("utf-8") for item in corpus.items if item.association_id == member.association_id)} for member in scope.members]
            encoded = _json(documents)
            if len(encoded.encode("ascii")) > 6 * MAX_CORPUS_BYTES + 512 * MAX_CORPUS_ITEMS:
                raise ValueError()
            def stage(scope, check):
                now = check()
                if not now < expires <= now + MAX_LEASE_MS:
                    raise ValueError()
                head = self._head(scope)
                if (head["generation"] if head else 0) != expected:
                    raise ValueError()
                if head and head["corpus_sha256"] == scope.corpus_sha256 and head["expires_ms"] == expires:
                    self._load(scope, head)
                    return Publication(expected, scope.corpus_sha256, expires, "unchanged"), expires
                # Reserve one terminal generation for authorized deletion. Tombstones
                # retain a bounded CAS counter, never content or corpus/member hashes.
                generation = _int(expected + 1, 1, MAX_GENERATION - 1)
                totals = self._sql(TOTAL_SQL, keys=("cases", "bytes"))
                if len(totals) != 1:
                    raise ValueError()
                count, size = _int(totals[0]["cases"], 0, MAX_CASES), _int(totals[0]["bytes"], 0, MAX_NAMESPACE_BYTES)
                original_bytes = sum(member.original_bytes for member in scope.members)
                if count + (head is None) > MAX_CASES or size - (head["original_bytes"] if head else 0) + original_bytes > MAX_NAMESPACE_BYTES:
                    raise ValueError()
                parameters = dict(case_id=scope.case_id, generation=generation, expected_generation=expected,
                    corpus_sha256=scope.corpus_sha256, documents_count=len(scope.members), original_bytes=original_bytes, expires_ms=expires)
                self._sql(DELETE_DOCUMENTS_SQL, parameters)
                self._sql(INSERT_DOCUMENTS_SQL, {**parameters, "documents": encoded})
                if self._sql(UPDATE_HEAD_SQL if head else INSERT_HEAD_SQL, parameters) != 1:
                    raise ValueError()
                new_head = self._head(scope)
                if new_head != {key: parameters[key] for key in ("generation", "corpus_sha256", "original_bytes", "expires_ms")} | {"documents": len(scope.members)}:
                    raise ValueError()
                self._load(scope, new_head)
                return Publication(generation, scope.corpus_sha256, expires, "published"), expires
            return self._operation(scope, current_authority, now_ms, stage)
        return _safe(publish)

    def delete(self, scope, *, expected_generation, current_authority, now_ms):
        def delete():
            expected = _int(expected_generation, 1, MAX_GENERATION)
            def remove(scope, check):
                head = self._head(scope)
                if head is None or head["generation"] != expected:
                    raise ValueError()
                self._load(scope, head)
                self._sql(DELETE_DOCUMENTS_SQL, {"case_id": scope.case_id})
                if self._sql(DELETE_HEAD_SQL, dict(case_id=scope.case_id, expected_generation=expected, corpus_sha256=scope.corpus_sha256)) != 1:
                    raise ValueError()
                tombstone = self._head(scope)
                if tombstone != dict(generation=expected + 1, corpus_sha256=None, documents=0, original_bytes=0, expires_ms=0):
                    raise ValueError()
                if self._sql(LOAD_SQL, {"case_id": scope.case_id},
                    ("generation", "document_id", "association_id", "revision", "sha256", "original_bytes", "content", "terms_valid"), MAX_CORPUS_ITEMS):
                    raise ValueError()
                return Deletion(), 2**63 - 1
            return self._operation(scope, current_authority, now_ms, remove)
        return _safe(delete)

    def search(self, scope, literal, *, expected_generation, current_authority, now_ms):
        def search():
            expected = _int(expected_generation, 1, MAX_GENERATION)
            if type(literal) is not str or len(literal) > MAX_QUERY_BYTES or len(literal.encode("utf-8")) > MAX_QUERY_BYTES:
                raise ValueError()
            query = parse_tool_arguments("search_case", {"query": literal, "limit": 100}).query
            def read(scope, check):
                head = self._head(scope)
                if head is None or head["generation"] != expected or check() >= head["expires_ms"]:
                    raise ValueError()
                self._load(scope, head)
                rows = self._sql(SEARCH_SQL, dict(case_id=scope.case_id, generation=expected, literal=query),
                                 ("nodes", "matched", "document_id", "score"), MAX_CORPUS_ITEMS)
                if not rows:
                    raise ValueError()
                hits, nodes, count = [], None, None
                membership = {member.document_identity for member in scope.members}
                for row in rows:
                    n, c = _int(row["nodes"], 0, MAX_TERM_NODES), _int(row["matched"], 0, len(membership))
                    if nodes is not None and (nodes != n or count != c):
                        raise ValueError()
                    nodes, count = n, c
                    if row["document_id"] is None:
                        if row["score"] is not None or len(rows) != 1:
                            raise ValueError()
                    else:
                        if _sha(row["document_id"]) not in membership or not nodes:
                            raise ValueError()
                        hits.append((row["document_id"], _int(row["score"], 0, MAX_SCORE)))
                if len(hits) != count or len({row[0] for row in hits}) != len(hits) or hits != sorted(set(hits), key=lambda row: (-row[1], row[0])):
                    raise ValueError()
                status = "no_terms" if not nodes else "empty_corpus" if not membership else "ranked" if hits else "no_matches"
                result = IndexedResult(expected, scope.corpus_sha256,
                    hashlib.sha256(_json([PROFILE, "versioned-query-v1", scope.corpus_sha256, query]).encode("ascii")).hexdigest(),
                    status, bool(nodes), len(membership), len(hits) if nodes else None,
                    tuple(RankedDocument(identifier, index, score) for index, (identifier, score) in enumerate(hits, 1)))
                result.canonical_json()
                return result, head["expires_ms"]
            return self._operation(scope, current_authority, now_ms, read)
        return _safe(search)

    def close(self):
        if self._busy:
            raise IndexError()
        self._latched = True  # Borrowed connection and namespace remain caller-owned.

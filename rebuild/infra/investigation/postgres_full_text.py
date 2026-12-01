"""Supplied-corpus PostgreSQL document candidate; no storage or acquisition."""
from dataclasses import asdict, dataclass
import hashlib
import json
import re
from uuid import UUID

from sqlalchemy import text
from sqlalchemy.engine import RowMapping

from infra.investigation.exact_retrieval_baseline import admit_corpus, MAX_CORPUS_ITEMS, MAX_CORPUS_BYTES
from packages.contracts.investigation.evidence_tools import parse_tool_arguments
from packages.contracts.investigation.exact_search import MAX_QUERY_BYTES

PROFILE = "pg_simple_rank_cd_n32_q1e6_document_v1"
MAX_SCORE = 1000000
MAX_TERM_NODES = 512
MAX_DOCUMENT_PARAMETER_BYTES = 6 * MAX_CORPUS_BYTES + 256 * MAX_CORPUS_ITEMS
_COLUMNS = frozenset({"corpus_identity", "query_identity", "encoding", "term_nodes", "supplied_count", "matched_count", "document_id", "score"})

# Only supplied records/CTEs are searched. Catalog resolution never relies on
# caller search_path; caller catalog integrity and SQL-port logging stay trusted.
SEARCH_SQL = """WITH query AS (
    SELECT pg_catalog.plainto_tsquery('pg_catalog.simple'::pg_catalog.regconfig,
        CAST(:literal AS pg_catalog.text)) AS terms
), supplied AS (
    SELECT d.document_id, pg_catalog.to_tsvector('pg_catalog.simple'::pg_catalog.regconfig, d.content) AS lexemes
    FROM pg_catalog.jsonb_to_recordset(CAST(:documents AS pg_catalog.jsonb))
        AS d(document_id pg_catalog.text, content pg_catalog.text)
), ranked AS (
    SELECT document_id, pg_catalog.round(
        pg_catalog.ts_rank_cd(lexemes, terms, 32::pg_catalog.int4)::pg_catalog.numeric
        OPERATOR(pg_catalog.*) 1000000::pg_catalog.numeric)::pg_catalog.int8 AS score
    FROM supplied CROSS JOIN query
    WHERE pg_catalog.numnode(terms) OPERATOR(pg_catalog.>) 0::pg_catalog.int4
        AND lexemes OPERATOR(pg_catalog.@@) terms
)
SELECT CAST(:corpus_identity AS pg_catalog.text) AS corpus_identity,
    CAST(:query_identity AS pg_catalog.text) AS query_identity,
    pg_catalog.current_setting('server_encoding'::pg_catalog.text) AS encoding,
    pg_catalog.numnode(query.terms) AS term_nodes,
    (SELECT pg_catalog.count(*) FROM supplied) AS supplied_count,
    (SELECT pg_catalog.count(*) FROM ranked) AS matched_count, hits.document_id, hits.score
FROM query LEFT JOIN LATERAL (
    SELECT document_id, score FROM ranked
    ORDER BY score USING OPERATOR(pg_catalog.>) NULLS LAST,
        document_id COLLATE pg_catalog."C" USING OPERATOR(pg_catalog.<) NULLS LAST
    LIMIT CAST(:take AS pg_catalog.int8)
) hits ON TRUE ORDER BY hits.score USING OPERATOR(pg_catalog.>) NULLS LAST,
    hits.document_id COLLATE pg_catalog."C" USING OPERATOR(pg_catalog.<) NULLS LAST"""


class PostgresFullTextError(ValueError):
    def __init__(self, code):
        self.code = code
        super().__init__({"invalid_corpus": "Supply a bounded admitted case snapshot.",
            "invalid_query": "Supply a supported bounded literal query.",
            "invalid_document": "Supply an admitted selected document identity.",
            "invalid_connection": "Supply a live caller-owned PostgreSQL connection.",
            "query_unavailable": "The supplied PostgreSQL retrieval is unavailable.",
            "invalid_result": "The complete supplied-corpus result failed validation."}[code])


def _json(value):
    return json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":"), allow_nan=False)


def _digest(value):
    return hashlib.sha256(_json(value).encode("ascii")).hexdigest()


def _sha(value):
    return type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def _corpus(snapshot):
    failed = False
    try:
        corpus = admit_corpus(snapshot)
    except Exception:
        failed = True
    if failed:
        raise PostgresFullTextError("invalid_corpus")
    return corpus


def _document_id(corpus, item):
    return _digest([PROFILE, "document", corpus.identity, item.association_id, item.revision, item.sha256])


def document_identity(snapshot, association_id):
    corpus = _corpus(snapshot)
    if type(association_id) is not str or len(association_id) != 36:
        raise PostgresFullTextError("invalid_document")
    invalid = False
    try:
        parsed = UUID(association_id)
        if parsed.int == 0 or str(parsed) != association_id:
            raise ValueError()
    except ValueError:
        invalid = True
    if invalid:
        raise PostgresFullTextError("invalid_document")
    for item in corpus.items:
        if item.association_id == association_id:
            return _document_id(corpus, item)
    raise PostgresFullTextError("invalid_document")


def _live(connection):
    try:
        return connection.closed is False and connection.invalidated is False
    except Exception:
        return False


@dataclass(frozen=True, slots=True)
class RankedDocument:
    document_identity: str
    position: int
    score: int


@dataclass(frozen=True, slots=True)
class FullTextResult:
    corpus_identity: str
    query_identity: str
    status: str  # ranked, no_terms, empty_corpus, no_matches
    scoreable: bool
    supplied_documents: int
    match_count: int | None
    documents: tuple[RankedDocument, ...]
    schema_version: int = 1
    profile: str = PROFILE
    coverage: str = "supplied_snapshot_documents_only"

    def canonical_json(self):
        return _json(asdict(self))

    @property
    def identity(self):
        return hashlib.sha256(self.canonical_json().encode("ascii")).hexdigest()


def retrieve_postgres_full_text(connection, snapshot, literal):
    """One SELECT on a live supplied port, no connection/transaction ownership.

    Caller owns PostgreSQL connection, timeouts and transaction settlement. No
    isolation getter, acquisition, commit, rollback, connection close or logging.
    Evidence/query contents enter only the fixed trusted SQL parameter boundary.
    The caller must disable echo and parameter/error/audit content disclosure on
    both client and server; schema qualification is not a logging policy.
    """
    corpus = _corpus(snapshot)
    invalid = False
    try:
        if type(literal) is not str or len(literal) > MAX_QUERY_BYTES:
            raise ValueError()
        query = parse_tool_arguments("search_case", {"query": literal, "limit": 100}).query
        if len(query.encode("utf-8")) > MAX_QUERY_BYTES:
            raise ValueError()
    except Exception:
        invalid = True
    if invalid:
        raise PostgresFullTextError("invalid_query")
    documents = sorted(({"document_id": _document_id(corpus, item), "content": item.original_bytes.decode("utf-8")}
                        for item in corpus.items), key=lambda value: value["document_id"])
    membership = frozenset(document["document_id"] for document in documents)
    encoded = _json(documents)
    if len(encoded.encode("ascii")) > MAX_DOCUMENT_PARAMETER_BYTES:
        raise PostgresFullTextError("invalid_corpus")
    query_id = _digest([PROFILE, "query", corpus.identity, query])
    invalid = False
    try:
        if not _live(connection):
            raise ValueError()
        dialect = connection.dialect.name
        if type(dialect) is not str or dialect != "postgresql" or not callable(connection.execute):
            raise ValueError()
    except Exception:
        invalid = True
    if invalid:
        raise PostgresFullTextError("invalid_connection")
    rows, result, failed = None, None, False
    try:
        if not _live(connection):
            raise ValueError()
        result = connection.execute(text(SEARCH_SQL), {"literal": query, "documents": encoded,
            "corpus_identity": corpus.identity, "query_identity": query_id, "take": MAX_CORPUS_ITEMS + 1})
        mappings = result.mappings().fetchmany(MAX_CORPUS_ITEMS + 2)
        if type(mappings) not in (list, tuple) or len(mappings) > MAX_CORPUS_ITEMS + 1:
            raise ValueError()
        rows = tuple(mappings)
    except Exception:
        failed = True
    finally:
        if result is not None:
            try:
                result.close()
            except Exception:
                failed = True
    if failed or not _live(connection):
        raise PostgresFullTextError("query_unavailable")
    invalid = False
    try:
        if not rows or len(rows) > max(1, len(documents)):
            raise ValueError()
        hits, nodes, expected_count = [], None, None
        for row in rows:
            # Trusted SQLAlchemy RowMapping or an exact plain synthetic dict.
            if (type(row) not in (dict, RowMapping) or len(row) != len(_COLUMNS)
                    or any(type(key) is not str for key in row) or set(row) != _COLUMNS):
                raise ValueError()
            fields = {key: row[key] for key in _COLUMNS}
            corpus_id, requested_id, encoding, count, supplied, matched, identifier, score = (
                fields["corpus_identity"], fields["query_identity"], fields["encoding"], fields["term_nodes"],
                fields["supplied_count"], fields["matched_count"], fields["document_id"], fields["score"])
            if (not _sha(corpus_id) or corpus_id != corpus.identity or not _sha(requested_id) or requested_id != query_id
                    or type(encoding) is not str or encoding != "UTF8" or type(count) is not int
                    or not 0 <= count <= MAX_TERM_NODES or nodes is not None and count != nodes
                    or type(supplied) is not int or supplied != len(documents)
                    or type(matched) is not int or not 0 <= matched <= len(documents)
                    or expected_count is not None and matched != expected_count):
                raise ValueError()
            nodes = count
            expected_count = matched
            if identifier is None:
                if score is not None or len(rows) != 1:
                    raise ValueError()
            else:
                if (not _sha(identifier) or identifier not in membership or type(score) is not int
                        or not 0 <= score <= MAX_SCORE or not nodes or not documents):
                    raise ValueError()
                hits.append((identifier, score))
        if (len(hits) != expected_count or not nodes and expected_count
                or len({identifier for identifier, score in hits}) != len(hits)
                or hits != sorted(hits, key=lambda item: (-item[1], item[0]))):
            raise ValueError()
    except Exception:
        invalid = True
    if invalid:
        raise PostgresFullTextError("invalid_result")
    status = "no_terms" if not nodes else "empty_corpus" if not documents else "ranked" if hits else "no_matches"
    return FullTextResult(corpus.identity, query_id, status, bool(nodes), len(documents),
        len(hits) if nodes else None, tuple(RankedDocument(identifier, index, score) for index, (identifier, score) in enumerate(hits, 1)))

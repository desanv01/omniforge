"""Paired supplied-corpus document-set comparison; not byte-range scoring."""
from dataclasses import asdict, dataclass
import hashlib
import json
from math import gcd
import re
from uuid import UUID

from infra.investigation import exact_retrieval_baseline as baseline
from infra.investigation import postgres_full_text as postgres
from packages.contracts.investigation import exact_search as exact

MAX_REPORT_BYTES = 65536
MAX_EXACT_MATCHES = baseline.MAX_RESULTS
_COMPLETE = frozenset({"supported", "supported_empty"})


class DocumentComparisonError(ValueError):
    def __init__(self, code):
        self.code = code
        super().__init__({"invalid_corpus": "Supply one bounded admitted case snapshot.",
            "invalid_queries": "Supply bounded versioned literal query fixtures.",
            "invalid_labels": "Supply complete independent document labels.",
            "stale_scope": "Corpus, queries, split and document labels must agree.",
            "report_limit": "Comparison metadata exceeds its supported bound."}[code])


def _json(value):
    return json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":"), allow_nan=False)


def _digest(value):
    return hashlib.sha256(_json(value).encode("ascii")).hexdigest()


def _sha(value):
    return type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def _name(value):
    return type(value) is str and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", value) is not None


def _uuid(value):
    if type(value) is not str or len(value) != 36:
        return False
    try:
        parsed = UUID(value)
        return parsed.int != 0 and str(parsed) == value
    except ValueError:
        return False


@dataclass(frozen=True, slots=True)
class GoldQueryDocuments:
    fixture_id: str
    query_identity: str
    # None explicitly declares unavailable labels, not an empty gold set.
    documents: tuple[str, ...] | None


@dataclass(frozen=True, slots=True)
class GoldDocumentLabels:
    case_id: str
    corpus_identity: str
    query_set_identity: str
    split: str
    version: str
    labels: tuple[GoldQueryDocuments, ...]
    schema_version: int = 1


@dataclass(frozen=True, slots=True)
class RankObservation:
    document_identity: str
    position: int
    score: int


@dataclass(frozen=True, slots=True)
class Candidates:
    query_identity: str  # Same declared fixture identity on both sides.
    status: str  # supported, supported_empty, unsupported, no_terms, truncated, unresolved
    reason: str
    documents: tuple[str, ...] | None
    ranking: tuple[RankObservation, ...] | None = None


@dataclass(frozen=True, slots=True)
class SignedFraction:
    numerator: int
    denominator: int


@dataclass(frozen=True, slots=True)
class ScoreDelta:
    retrieved: int
    matched: int
    missing: int
    extra: int
    precision: SignedFraction | None
    recall: SignedFraction | None
    f1: SignedFraction | None


@dataclass(frozen=True, slots=True)
class PairedScores:
    exact: baseline.Scores
    postgres: baseline.Scores
    delta: ScoreDelta


@dataclass(frozen=True, slots=True)
class QueryComparison:
    query_identity: str
    gold_identity: str | None
    exact: Candidates
    postgres: Candidates
    scores: PairedScores | None


@dataclass(frozen=True, slots=True)
class DocumentComparison:
    corpus_identity: str
    query_set_identity: str
    gold_set_identity: str
    split: str
    queries: tuple[QueryComparison, ...]
    query_count: int
    jointly_assessed: int
    unassessed: int
    unlabelled: int
    assessment_coverage: baseline.Rate
    aggregate: PairedScores | None
    schema_version: int = 1
    unit: str = "document_identity_sets_v1"
    delta_direction: str = "postgres_minus_exact"
    coverage: str = "supplied_snapshot_and_declared_gold_only"
    authority: str = "unverified"

    def canonical_json(self):
        return _json(asdict(self))

    @property
    def identity(self):
        return hashlib.sha256(self.canonical_json().encode("ascii")).hexdigest()


def _query_fixtures(supplied):
    failed = False
    try:
        if type(supplied) is not baseline.QueryFixtures:
            raise ValueError()
        case, corpus, split, version, entries, schema = (supplied.case_id, supplied.corpus_identity,
            supplied.split, supplied.version, supplied.queries, supplied.schema_version)
        if type(entries) is not tuple or not 1 <= len(entries) <= baseline.MAX_QUERIES:
            raise ValueError()
        detached = []
        for entry in entries:
            if type(entry) is not baseline.QueryFixture:
                raise ValueError()
            fixture_id, literal = entry.fixture_id, entry.literal
            detached.append(baseline.QueryFixture(fixture_id, literal))
        fixtures = baseline.QueryFixtures(case, corpus, split, version, tuple(detached), schema)
        identity = baseline.query_set_identity(fixtures)
        # Public admission has established exact primitive IDs. Fix execution
        # order too: SQL errors may leave the caller transaction failed.
        fixtures = baseline.QueryFixtures(case, corpus, split, version,
            tuple(sorted(detached, key=lambda entry: entry.fixture_id)), schema)
        identities = {entry.fixture_id: baseline.query_fixture_identity(fixtures, entry.fixture_id) for entry in fixtures.queries}
    except Exception:
        failed = True
    if failed:
        raise DocumentComparisonError("invalid_queries")
    return fixtures, identities, identity


def _gold(supplied, corpus, queries, identities, query_id, membership):
    failed = False
    try:
        if type(supplied) is not GoldDocumentLabels:
            raise ValueError()
        case, corpus_id, queries_id, split, version, entries, schema = (supplied.case_id, supplied.corpus_identity,
            supplied.query_set_identity, supplied.split, supplied.version, supplied.labels, supplied.schema_version)
        if (type(case) is not str or not _sha(corpus_id) or not _sha(queries_id) or type(split) is not str
                or split not in {"development", "evaluation"} or not _name(version)
                or type(entries) is not tuple or len(entries) != len(queries.queries)
                or type(schema) is not int or schema != 1):
            raise ValueError()
    except Exception:
        failed = True
    if failed:
        raise DocumentComparisonError("invalid_labels")
    if case != corpus.case_id or corpus_id != corpus.identity or queries_id != query_id or split != queries.split:
        raise DocumentComparisonError("stale_scope")
    admitted, canonical, failed = {}, [], False
    try:
        for entry in entries:
            if type(entry) is not GoldQueryDocuments:
                raise ValueError()
            fixture_id, identity, documents = entry.fixture_id, entry.query_identity, entry.documents
            if not _name(fixture_id) or not _sha(identity):
                raise ValueError()
            if fixture_id not in identities or fixture_id in admitted or identity != identities[fixture_id]:
                raise ValueError()
            if documents is not None:
                if type(documents) is not tuple or len(documents) > baseline.MAX_CORPUS_ITEMS:
                    raise ValueError()
                if any(not _sha(value) for value in documents):
                    raise ValueError()
                if len(set(documents)) != len(documents) or any(value not in membership for value in documents):
                    raise ValueError()
                documents = tuple(sorted(documents))
            admitted[fixture_id] = documents
            canonical.append((identity, documents))
        if set(admitted) != set(identities):
            raise ValueError()
    except Exception:
        failed = True
    if failed:
        raise DocumentComparisonError("invalid_labels")
    return admitted, _digest(["document-gold-v1", corpus.identity, query_id, split, version, sorted(canonical)])


class _InvalidResult(ValueError):
    pass


def _fields(value, kind, names):
    if type(value) is not kind:
        raise _InvalidResult()
    mapping = vars(value)
    if type(mapping) is not dict or len(mapping) != len(names) or any(type(key) is not str for key in mapping):
        raise _InvalidResult()
    if set(mapping) != set(names):
        raise _InvalidResult()
    return {key: mapping[key] for key in names}


def _exact(corpus, literal, identity, documents):
    cursor, seen, ranges, total = None, set(), [], None
    members = {item.association_id: item for item in corpus.items}
    fingerprint = _digest(["utf8-literal-overlapping-v1", literal])
    needle = literal.encode("utf-8")
    try:
        for _ in range(2):
            page = exact.search(corpus, literal, limit=100, cursor=cursor)
            row = _fields(page, exact.SearchPage, ("case_id", "snapshot_identity", "query_fingerprint", "matches",
                "total_matches", "has_more", "next_cursor", "schema_version", "coverage"))
            case, scope, query, items, count, more, following, schema, coverage = (row["case_id"], row["snapshot_identity"],
                row["query_fingerprint"], row["matches"], row["total_matches"], row["has_more"], row["next_cursor"],
                row["schema_version"], row["coverage"])
            if (type(case) is not str or case != corpus.case_id or not _sha(scope) or scope != corpus.identity
                    or not _sha(query) or query != fingerprint or type(schema) is not int or schema != 1
                    or type(coverage) is not str or coverage != "supplied_snapshot_only"
                    or type(count) is not int or not 0 <= count <= exact.MAX_MATCHES):
                raise _InvalidResult()
            if count > MAX_EXACT_MATCHES:
                return Candidates(identity, "truncated", "exact_range_cap", None)
            if (type(items) is not tuple or len(items) > 100 or type(more) is not bool
                    or following is not None and (type(following) is not str or not 1 <= len(following) <= 100)
                    or more != (following is not None) or more and not items or total is not None and count != total):
                raise _InvalidResult()
            total = count
            for item in items:
                row = _fields(item, exact.Match, ("association_id", "revision", "sha256", "start", "end", "location_id"))
                association, revision, digest, start, end, location = (row["association_id"], row["revision"], row["sha256"],
                    row["start"], row["end"], row["location_id"])
                if (not _uuid(association) or type(revision) is not int or not 1 <= revision <= 2**63 - 1
                        or not _sha(digest) or type(start) is not int or type(end) is not int
                        or not 0 <= start < end <= exact.MAX_ITEM_BYTES or not _uuid(location)):
                    raise _InvalidResult()
                member = members.get(association)
                if (member is None or revision != member.revision or digest != member.sha256 or end > member.declared_bytes
                        or end - start != len(needle) or member.original_bytes[start:end] != needle):
                    raise _InvalidResult()
                ranges.append((association, revision, digest, start, end))
            if ranges != sorted(set(ranges)) or len(ranges) > total:
                raise _InvalidResult()
            if not more:
                if len(ranges) != total:
                    raise _InvalidResult()
                selected = tuple(sorted({documents[row[0]] for row in ranges}))
                return Candidates(identity, "supported" if selected else "supported_empty",
                    "complete" if selected else "empty_corpus" if not corpus.items else "no_matches", selected)
            if following in seen:
                raise _InvalidResult()
            seen.add(following)
            cursor = following
        return Candidates(identity, "truncated", "exact_page_cap", None)
    except exact.ExactSearchError as error:
        if str(error) in {"invalid_search_arguments", "invalid_query", "invalid_page_limit"}:
            return Candidates(identity, "unsupported", "literal_not_supported", None)
        return Candidates(identity, "truncated" if str(error) == "match_limit" else "unresolved",
                          "exact_search_cap" if str(error) == "match_limit" else "exact_refused", None)
    except _InvalidResult:
        return Candidates(identity, "unresolved", "invalid_result", None)
    except Exception:
        return Candidates(identity, "unresolved", "exact_unavailable", None)


def _postgres(connection, corpus, literal, identity, membership):
    try:
        result = postgres.retrieve_postgres_full_text(connection, corpus, literal)
        if type(result) is not postgres.FullTextResult:
            raise _InvalidResult()
        scope, query_id, status, eligible, supplied, count, values, schema, profile, coverage = (
            result.corpus_identity, result.query_identity, result.status, result.scoreable, result.supplied_documents,
            result.match_count, result.documents, result.schema_version, result.profile, result.coverage)
        if (not _sha(scope) or scope != corpus.identity or not _sha(query_id)
                or query_id != _digest([postgres.PROFILE, "query", corpus.identity, literal])
                or type(schema) is not int or schema != 1 or type(profile) is not str or profile != postgres.PROFILE
                or type(coverage) is not str or coverage != "supplied_snapshot_documents_only"
                or type(supplied) is not int or supplied != len(corpus.items) or type(eligible) is not bool
                or type(values) is not tuple or len(values) > len(membership) or type(status) is not str):
            raise _InvalidResult()
        if status == "no_terms":
            if eligible or count is not None or values:
                raise _InvalidResult()
            return Candidates(identity, "no_terms", "postgres_no_terms", None)
        if (status not in {"ranked", "no_matches", "empty_corpus"} or not eligible
                or type(count) is not int or count != len(values)):
            raise _InvalidResult()
        ranked = []
        for position, value in enumerate(values, 1):
            if type(value) is not postgres.RankedDocument:
                raise _InvalidResult()
            document, observed_position, score = value.document_identity, value.position, value.score
            if (not _sha(document) or document not in membership or type(observed_position) is not int
                    or observed_position != position or type(score) is not int or not 0 <= score <= postgres.MAX_SCORE):
                raise _InvalidResult()
            ranked.append(RankObservation(document, position, score))
        ids = tuple(value.document_identity for value in ranked)
        if len(set(ids)) != len(ids) or ranked != sorted(ranked, key=lambda value: (-value.score, value.document_identity)):
            raise _InvalidResult()
        if status != ("ranked" if ids else "empty_corpus" if not corpus.items else "no_matches"):
            raise _InvalidResult()
        return Candidates(identity, "supported" if ids else "supported_empty",
            "complete" if ids else status, tuple(sorted(ids)), tuple(ranked))
    except postgres.PostgresFullTextError as error:
        return Candidates(identity, "unsupported" if error.code == "invalid_query" else "unresolved",
            "literal_not_supported" if error.code == "invalid_query" else "postgres_refused", None)
    except _InvalidResult:
        return Candidates(identity, "unresolved", "invalid_result", None)
    except Exception:
        return Candidates(identity, "unresolved", "postgres_unavailable", None)


def _score(actual, gold):
    matched = len(set(actual) & set(gold))
    found, expected = len(actual), len(gold)
    return baseline.Scores(found, expected, matched, expected - matched, found - matched,
        baseline.Rate(matched, found) if found else None, baseline.Rate(matched, expected) if expected else None,
        baseline.Rate(2 * matched, found + expected) if found + expected else None)


def _difference(left, right):
    if left is None or right is None:
        return None
    numerator = left.numerator * right.denominator - right.numerator * left.denominator
    denominator = left.denominator * right.denominator
    factor = gcd(abs(numerator), denominator)
    return SignedFraction(numerator // factor, denominator // factor)


def _pair(left, right):
    return PairedScores(left, right, ScoreDelta(right.retrieved - left.retrieved, right.matched - left.matched,
        right.missing - left.missing, right.extra - left.extra, _difference(right.precision, left.precision),
        _difference(right.recall, left.recall), _difference(right.f1, left.f1)))


def _aggregate(scores):
    # Sum counts on the same jointly assessed query cohort before forming rates.
    def total(side):
        values = [getattr(score, side) for score in scores]
        found, expected, matched = (sum(getattr(value, field) for value in values) for field in ("retrieved", "expected", "matched"))
        return baseline.Scores(found, expected, matched, expected - matched, found - matched,
            baseline.Rate(matched, found) if found else None, baseline.Rate(matched, expected) if expected else None,
            baseline.Rate(2 * matched, found + expected) if found + expected else None)
    return _pair(total("exact"), total("postgres")) if scores else None


def compare_document_retrieval(connection, snapshot, queries, labels):
    """Caller supplies the trusted SQL port; never acquire/close a connection."""
    failed = False
    try:
        corpus = baseline.admit_corpus(snapshot)
    except Exception:
        failed = True
    if failed:
        raise DocumentComparisonError("invalid_corpus")
    queries, identities, query_id = _query_fixtures(queries)
    if queries.case_id != corpus.case_id or queries.corpus_identity != corpus.identity:
        raise DocumentComparisonError("stale_scope")
    documents = {item.association_id: postgres.document_identity(corpus, item.association_id) for item in corpus.items}
    membership = frozenset(documents.values())
    gold, gold_id = _gold(labels, corpus, queries, identities, query_id, membership)
    outcomes = []
    for fixture in queries.queries:
        identity, expected = identities[fixture.fixture_id], gold[fixture.fixture_id]
        literal_result = _exact(corpus, fixture.literal, identity, documents)
        full_text_result = _postgres(connection, corpus, fixture.literal, identity, membership)
        scores = (_pair(_score(literal_result.documents, expected), _score(full_text_result.documents, expected))
            if expected is not None and literal_result.status in _COMPLETE and full_text_result.status in _COMPLETE else None)
        outcomes.append(QueryComparison(identity, _digest(["document-query-gold-v1", identity, expected]) if expected is not None else None,
                                        literal_result, full_text_result, scores))
    outcomes.sort(key=lambda outcome: outcome.query_identity)
    scored = [outcome.scores for outcome in outcomes if outcome.scores is not None]
    report = DocumentComparison(corpus.identity, query_id, gold_id, queries.split, tuple(outcomes), len(outcomes),
        len(scored), len(outcomes) - len(scored), sum(value.gold_identity is None for value in outcomes),
        baseline.Rate(len(scored), len(outcomes)), _aggregate(scored))
    if len(report.canonical_json().encode("ascii")) > MAX_REPORT_BYTES:
        raise DocumentComparisonError("report_limit")
    return report

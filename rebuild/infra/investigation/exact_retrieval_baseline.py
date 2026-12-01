"""Offline literal baseline against independent versioned range labels."""
from dataclasses import asdict, dataclass, field
import hashlib
import json
import re
from uuid import UUID

from packages.contracts.investigation import exact_search as exact

MAX_CORPUS_ITEMS = 8
MAX_CORPUS_BYTES = 256 * 1024
MAX_QUERIES = 16
MAX_FIXTURE_QUERY_BYTES = 512
MAX_RESULTS = 128
MAX_REPORT_BYTES = 32768
_SPLITS = frozenset({"development", "evaluation"})


class BaselineError(ValueError):
    def __init__(self, code):
        self.code = code
        super().__init__({"invalid_corpus": "Supply one bounded admitted evidence snapshot.",
            "invalid_queries": "Supply a bounded versioned query fixture set.",
            "invalid_labels": "Supply a complete bounded independent label fixture set.",
            "stale_scope": "Corpus, query and label scope must agree.",
            "report_limit": "Baseline metadata exceeds its supported bound."}[code])


def _json(value):
    return json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":"), allow_nan=False)


def _digest(value):
    return hashlib.sha256(_json(value).encode("ascii")).hexdigest()


def _name(value):
    return type(value) is str and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", value) is not None


def _sha(value):
    return type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def _association(value):
    if type(value) is not str or len(value) != 36:
        return False
    try:
        parsed = UUID(value)
        return parsed.int != 0 and str(parsed) == value
    except ValueError:
        return False


def _fields(value, names):
    # Bound before copying and reject all nonprimitive/colliding keys before
    # ANY dictionary lookup or set construction can dispatch their callbacks.
    supplied = vars(value)
    if type(supplied) is not dict or len(supplied) != len(names):
        raise ValueError()
    if any(type(key) is not str for key in supplied):
        raise ValueError()
    if set(supplied) != set(names):
        raise ValueError()
    return {name: supplied[name] for name in names}


@dataclass(frozen=True, slots=True)
class QueryFixture:
    fixture_id: str
    literal: str = field(repr=False)


@dataclass(frozen=True, slots=True)
class QueryFixtures:
    case_id: str
    corpus_identity: str
    split: str
    version: str
    queries: tuple[QueryFixture, ...]
    schema_version: int = 1


@dataclass(frozen=True, slots=True)
class ExpectedRange:
    association_id: str
    revision: int
    sha256: str
    start: int
    end: int


@dataclass(frozen=True, slots=True)
class ExpectedQuery:
    fixture_id: str
    query_identity: str
    # Complete independent labels, or an explicit unscored declaration.
    status: str
    ranges: tuple[ExpectedRange, ...] = ()


@dataclass(frozen=True, slots=True)
class LabelFixtures:
    case_id: str
    corpus_identity: str
    query_set_identity: str
    split: str
    version: str
    labels: tuple[ExpectedQuery, ...]
    schema_version: int = 1


@dataclass(frozen=True, slots=True)
class Rate:
    numerator: int
    denominator: int


@dataclass(frozen=True, slots=True)
class Scores:
    retrieved: int
    expected: int
    matched: int
    missing: int
    extra: int
    precision: Rate | None
    recall: Rate | None
    f1: Rate | None


def _scores(retrieved, expected, matched):
    return Scores(retrieved, expected, matched, expected - matched, retrieved - matched,
        Rate(matched, retrieved) if retrieved else None,
        Rate(matched, expected) if expected else None,
        Rate(2 * matched, retrieved + expected) if retrieved + expected else None)


@dataclass(frozen=True, slots=True)
class QueryOutcome:
    query_identity: str
    status: str  # exact, mismatch, unsupported, unresolved
    reason: str
    result_identity: str | None
    scores: Scores | None


@dataclass(frozen=True, slots=True)
class BaselineReport:
    corpus_identity: str
    query_set_identity: str
    label_set_identity: str
    split: str
    outcomes: tuple[QueryOutcome, ...]
    query_count: int
    assessed_queries: int
    exact_queries: int
    queries_with_missing: int
    queries_with_extra: int
    unsupported_queries: int
    unresolved_queries: int
    assessment_coverage: Rate
    exact_query_rate: Rate | None
    micro_scores: Scores | None
    schema_version: int = 1
    comparison: str = "exact_association_revision_digest_half_open_range_sets_v1"
    coverage: str = "supplied_snapshot_and_declared_labels_only"
    authority: str = "unverified"

    def canonical_json(self):
        return _json(asdict(self))

    @property
    def identity(self):
        return hashlib.sha256(self.canonical_json().encode("ascii")).hexdigest()


def admit_corpus(snapshot):
    """Readmit exact public P10 types/bytes, including forged frozen objects."""
    invalid = False
    try:
        if type(snapshot) is not exact.Snapshot:
            raise ValueError()
        values = _fields(snapshot, ("case_id", "items"))
        items = values["items"]
        if type(items) is not tuple or len(items) > MAX_CORPUS_ITEMS:
            raise ValueError()
        admitted = []
        for item in items:
            if type(item) is not exact.SuppliedEvidence:
                raise ValueError()
            fields = _fields(item, ("case_id", "association_id", "revision", "sha256", "declared_bytes", "original_bytes"))
            admitted.append(exact.SuppliedEvidence(**fields))
        corpus = exact.Snapshot(values["case_id"], tuple(admitted))
        if sum(item.declared_bytes for item in corpus.items) > MAX_CORPUS_BYTES:
            raise ValueError()
    except Exception:
        invalid = True
    if invalid:
        raise BaselineError("invalid_corpus")
    return corpus


def _queries(fixtures):
    invalid = False
    try:
        if type(fixtures) is not QueryFixtures:
            raise ValueError()
        case_id, corpus_identity, split, version, supplied, schema = (
            fixtures.case_id, fixtures.corpus_identity, fixtures.split, fixtures.version, fixtures.queries, fixtures.schema_version)
        if (type(schema) is not int or schema != 1 or type(split) is not str or split not in _SPLITS
                or not _name(version) or not _sha(corpus_identity) or type(case_id) is not str
                or type(supplied) is not tuple or not 1 <= len(supplied) <= MAX_QUERIES):
            raise ValueError()
        # Public empty snapshot validates the case identity without reading bytes.
        exact.Snapshot(case_id, ())
        captured = []
        for query in supplied:
            if type(query) is not QueryFixture:
                raise ValueError()
            fixture_id, literal = query.fixture_id, query.literal
            if (not _name(fixture_id) or type(literal) is not str or len(literal) > MAX_FIXTURE_QUERY_BYTES
                    or len(literal.encode("utf-8")) > MAX_FIXTURE_QUERY_BYTES):
                raise ValueError()
            captured.append(QueryFixture(fixture_id, literal))
        if len({query.fixture_id for query in captured}) != len(captured):
            raise ValueError()
        captured.sort(key=lambda query: query.fixture_id)
    except Exception:
        invalid = True
    if invalid:
        raise BaselineError("invalid_queries")
    admitted = QueryFixtures(case_id, corpus_identity, split, version, tuple(captured), 1)
    scope = [case_id, corpus_identity, split, version, 1]
    identities = {query.fixture_id: _digest(["literal-query-fixture-v1", scope, query.fixture_id, query.literal])
                  for query in captured}
    identity = _digest(["literal-query-set-v1", scope, sorted(identities.items())])
    return admitted, identities, identity


def query_set_identity(fixtures):
    return _queries(fixtures)[2]


def query_fixture_identity(fixtures, fixture_id):
    identities = _queries(fixtures)[1]
    if type(fixture_id) is not str or fixture_id not in identities:
        raise BaselineError("invalid_queries")
    return identities[fixture_id]


def _labels(fixtures, queries, identities, query_identity, corpus):
    invalid = False
    try:
        if type(fixtures) is not LabelFixtures:
            raise ValueError()
        case_id, corpus_identity, query_set_id, split, version, supplied, schema = (
            fixtures.case_id, fixtures.corpus_identity, fixtures.query_set_identity, fixtures.split,
            fixtures.version, fixtures.labels, fixtures.schema_version)
        if (type(schema) is not int or schema != 1 or not _name(version) or type(supplied) is not tuple
                or type(case_id) is not str or not _sha(corpus_identity) or not _sha(query_set_id)
                or type(split) is not str or split not in _SPLITS or len(supplied) != len(queries.queries)):
            raise ValueError()
    except Exception:
        invalid = True
    if invalid:
        raise BaselineError("invalid_labels")
    if (case_id != corpus.case_id or corpus_identity != corpus.identity or split != queries.split or query_set_id != query_identity):
        raise BaselineError("stale_scope")
    admitted, canonical = {}, []
    members = {item.association_id: item for item in corpus.items}
    invalid = False
    try:
        for entry in supplied:
            if type(entry) is not ExpectedQuery:
                raise ValueError()
            fixture_id, entry_identity, status, entries = entry.fixture_id, entry.query_identity, entry.status, entry.ranges
            if (not _name(fixture_id) or not _sha(entry_identity) or type(status) is not str
                    or status not in {"labelled", "unsupported", "unresolved"}
                    or type(entries) is not tuple or len(entries) > MAX_RESULTS
                    or status != "labelled" and entries):
                raise ValueError()
            if (fixture_id not in identities or fixture_id in admitted or entry_identity != identities[fixture_id]):
                raise ValueError()
            ranges = []
            for label in entries:
                if type(label) is not ExpectedRange:
                    raise ValueError()
                association, revision, digest, start, end = label.association_id, label.revision, label.sha256, label.start, label.end
                if (not _association(association) or type(revision) is not int or not 1 <= revision <= 2**63 - 1
                        or not _sha(digest) or type(start) is not int or type(end) is not int
                        or not 0 <= start < end <= exact.MAX_ITEM_BYTES):
                    raise ValueError()
                member = members.get(association)
                if member is None or revision != member.revision or digest != member.sha256 or end > member.declared_bytes:
                    raise ValueError()
                ranges.append((association, revision, digest, start, end))
            if len(set(ranges)) != len(ranges):
                raise ValueError()
            frozen = tuple(sorted(ranges))
            admitted[fixture_id] = (status, frozen)
            canonical.append((entry_identity, status, frozen))
        if set(admitted) != set(identities):
            raise ValueError()
    except Exception:
        invalid = True
    if invalid:
        raise BaselineError("invalid_labels")
    identity = _digest(["literal-range-label-set-v1", corpus.identity, query_identity,
                        split, version, sorted(canonical)])
    return admitted, identity


class _InvalidResult(ValueError):
    pass


def _result_fields(value, kind, names):
    try:
        if type(value) is not kind:
            raise ValueError()
        return _fields(value, names)
    except Exception:
        raise _InvalidResult() from None


def _retrieve(corpus, literal):
    """No gold labels or fixture declarations ever enter shipped search."""
    cursor, seen, collected, total = None, set(), [], None
    members = {item.association_id: item for item in corpus.items}
    # No public P10 fingerprint helper exists. Match only its documented fixed
    # JSON hash inputs/encoding; no search or relevance implementation is copied.
    requested_fingerprint = _digest(["utf8-literal-overlapping-v1", literal])
    try:
        for _ in range(2):  # 128 results fit in two fixed 100-item pages.
            page = exact.search(corpus, literal, limit=100, cursor=cursor)
            fields = _result_fields(page, exact.SearchPage, ("case_id", "snapshot_identity", "query_fingerprint",
                "matches", "total_matches", "has_more", "next_cursor", "schema_version", "coverage"))
            case_id, snapshot_id, query_fingerprint, items, count, more, following, schema, coverage = (
                fields["case_id"], fields["snapshot_identity"], fields["query_fingerprint"], fields["matches"],
                fields["total_matches"], fields["has_more"], fields["next_cursor"], fields["schema_version"], fields["coverage"])
            if (type(case_id) is not str or case_id != corpus.case_id or not _sha(snapshot_id)
                    or snapshot_id != corpus.identity or not _sha(query_fingerprint) or query_fingerprint != requested_fingerprint
                    or type(schema) is not int or schema != 1 or type(coverage) is not str or coverage != "supplied_snapshot_only"
                    or type(count) is not int or not 0 <= count <= exact.MAX_MATCHES):
                raise _InvalidResult()
            if count > MAX_RESULTS:
                return None, "unresolved", "result_cap"
            if (type(items) is not tuple or len(items) > 100 or type(more) is not bool
                    or following is not None and (type(following) is not str or not 1 <= len(following) <= 100)
                    or more != (following is not None) or more and not items
                    or total is not None and count != total):
                raise _InvalidResult()
            total = count
            for item in items:
                fields = _result_fields(item, exact.Match, ("association_id", "revision", "sha256", "start", "end", "location_id"))
                association, revision, digest, start, end, location = (fields["association_id"], fields["revision"],
                    fields["sha256"], fields["start"], fields["end"], fields["location_id"])
                if (not _association(association) or type(revision) is not int or not 1 <= revision <= 2**63 - 1
                        or not _sha(digest) or type(start) is not int or type(end) is not int
                        or not 0 <= start < end <= exact.MAX_ITEM_BYTES or not _association(location)):
                    raise _InvalidResult()
                member = members.get(association)
                if member is None or revision != member.revision or digest != member.sha256 or end > member.declared_bytes:
                    raise _InvalidResult()
                collected.append((association, revision, digest, start, end))
            if collected != sorted(set(collected)) or len(collected) > total:
                raise _InvalidResult()
            if not more:
                if len(collected) != total:
                    raise _InvalidResult()
                return tuple(collected), None, None
            if following in seen:
                raise _InvalidResult()
            seen.add(following)
            cursor = following
        return None, "unresolved", "result_cap"
    except exact.ExactSearchError as error:
        if str(error) in {"invalid_search_arguments", "invalid_query", "invalid_page_limit"}:
            return None, "unsupported", "query_not_supported"
        return None, "unresolved", "search_cap" if str(error) == "match_limit" else "search_refused"
    except _InvalidResult:
        return None, "unresolved", "invalid_result"
    except Exception:
        return None, "unresolved", "search_unavailable"


def evaluate(snapshot, queries, labels):
    """Compare independent full range sets, without acquisition or indexing."""
    corpus = admit_corpus(snapshot)
    queries, identities, query_identity = _queries(queries)
    if queries.case_id != corpus.case_id or queries.corpus_identity != corpus.identity:
        raise BaselineError("stale_scope")
    expected, label_identity = _labels(labels, queries, identities, query_identity, corpus)
    outcomes = []
    for fixture in queries.queries:
        actual, status, reason = _retrieve(corpus, fixture.literal)
        declaration, gold = expected[fixture.fixture_id]
        if status is not None:
            outcomes.append(QueryOutcome(identities[fixture.fixture_id], status, reason, None, None))
        elif declaration != "labelled":
            outcomes.append(QueryOutcome(identities[fixture.fixture_id], "unresolved",
                "labels_unavailable" if declaration == "unresolved" else "support_disagreement", None, None))
        else:
            scores = _scores(len(actual), len(gold), len(set(actual) & set(gold)))
            outcomes.append(QueryOutcome(identities[fixture.fixture_id], "exact" if scores.missing == scores.extra == 0 else "mismatch",
                "assessed", _digest(["literal-result-set-v1", corpus.identity, identities[fixture.fixture_id], actual]), scores))
    outcomes.sort(key=lambda outcome: outcome.query_identity)
    scored = [outcome.scores for outcome in outcomes if outcome.scores is not None]
    exact_count = sum(outcome.status == "exact" for outcome in outcomes)
    report = BaselineReport(corpus.identity, query_identity, label_identity, queries.split, tuple(outcomes), len(outcomes),
        len(scored), exact_count, sum(score.missing > 0 for score in scored), sum(score.extra > 0 for score in scored),
        sum(outcome.status == "unsupported" for outcome in outcomes), sum(outcome.status == "unresolved" for outcome in outcomes),
        Rate(len(scored), len(outcomes)), Rate(exact_count, len(scored)) if scored else None,
        _scores(sum(score.retrieved for score in scored), sum(score.expected for score in scored), sum(score.matched for score in scored)) if scored else None)
    if len(report.canonical_json().encode("ascii")) > MAX_REPORT_BYTES:
        raise BaselineError("report_limit")
    return report

"""Fixed synthetic E3.1 evaluation; supplied ports only, no runtime acquisition.

The stateless/exact phase reuses the shipped complete comparison. Persisted
results use the same document-set units and independently declared gold. Costs
are phase durations, not SQL-only latency or equivalent-work speed comparisons.
"""
from copy import deepcopy
from dataclasses import asdict, dataclass
import hashlib
import json

from infra.investigation import document_retrieval_comparison as comparison
from infra.investigation import exact_retrieval_baseline as baseline
from infra.investigation import postgres_full_text as postgres
from infra.investigation import representative_retrieval_fixture as fixture
from infra.investigation import versioned_full_text_index as versioned
from packages.contracts.investigation.evidence_tools import parse_tool_arguments

CORPUS = "1d7deb6d2546239f963937c8a0759c5de0b77eba47edaa51399edaed9a1010a6"
QUERIES = "faabb955a1aa5b315e24c8d028e06da3b354f1361888662c275d4d8e9c2e7b99"
GOLD = "0a9488111cf9a97232e60083f0d8e8d948dd3bf46d47382f90120b24f876365c"
MAX_REPORT_BYTES = 131072
COMPLETE = frozenset({"supported", "supported_empty"})


class EvaluationError(ValueError):
    def __init__(self): super().__init__("Representative versioned retrieval evaluation refused.")


def _require(value):
    if not value: raise ValueError()


def _safe(action):
    failed = False
    try: result = action()
    except Exception: failed = True
    if failed: raise EvaluationError()
    return result


def _json(value):
    return json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":"), allow_nan=False)


def representative_fixture():
    """Rebuild and check the unchanged reviewed synthetic declarations."""
    def admit():
        supplied = fixture.build_fixture()
        _require(supplied.metadata() == dict(schema_version=1, fixture_version=fixture.VERSION,
            query_version=fixture.QUERY_VERSION, gold_version=fixture.GOLD_VERSION, split="evaluation",
            corpus_identity=CORPUS, query_set_identity=QUERIES, declared_gold_identity=GOLD,
            documents=8, queries=16, labelled_queries=13, unlabelled_queries=3, corpus_bytes=1156,
            unit="document_identity_sets_v1", origin="invented_synthetic_only",
            population_representativeness="unverified", current_authority="unverified"))
        return supplied
    return _safe(admit)


@dataclass(frozen=True, slots=True)
class PhaseCost:
    phase: str
    elapsed_ns: int


@dataclass(frozen=True, slots=True)
class ThreeScores:
    exact: baseline.Scores
    stateless: baseline.Scores
    persisted: baseline.Scores


@dataclass(frozen=True, slots=True)
class PersistedQuery:
    query_identity: str
    candidates: comparison.Candidates
    # None means at least one PG observation is incomplete, never set equality.
    same_postgres_outcome: bool | None
    # Scores require the same labelled, complete three-backend query cohort.
    scores: ThreeScores | None


@dataclass(frozen=True, slots=True)
class Evaluation:
    corpus_identity: str
    query_set_identity: str
    declared_gold_identity: str
    generation: int
    declared_expires_ms: int
    stateless_and_exact: comparison.DocumentComparison
    persisted: tuple[PersistedQuery, ...]
    jointly_assessed: int
    unassessed: int
    aggregate: ThreeScores | None
    costs: tuple[PhaseCost, ...]
    schema_version: int = 1
    unit: str = "document_identity_sets_v1"
    scope: str = "eight_declared_synthetic_members_only"
    authority: str = "fresh_observations_not_a_saved_grant"
    observation: str = "sequential_non_atomic_queries"
    other_memberships: str = "unreported_not_inferred"
    expansion: str = "not_performed"
    quality_claim: bool = False
    population_representativeness: str = "unverified"
    cost_semantics: str = "whole_phase_including_validation_authority_and_client_work"

    def canonical_json(self):
        wire = _json(asdict(self))
        if len(wire.encode("ascii")) > MAX_REPORT_BYTES: raise EvaluationError()
        return wire


def _score(actual, expected):
    retrieved, total, matched = len(actual), len(expected), len(set(actual) & set(expected))
    return baseline.Scores(retrieved, total, matched, total-matched, retrieved-matched,
        baseline.Rate(matched, retrieved) if retrieved else None,
        baseline.Rate(matched, total) if total else None,
        baseline.Rate(2*matched, retrieved+total) if retrieved+total else None)


def _aggregate(scores):
    if not scores: return None
    def total(side):
        rows = [getattr(row, side) for row in scores]
        found, expected, matched = (sum(getattr(row, key) for row in rows) for key in ("retrieved", "expected", "matched"))
        return baseline.Scores(found, expected, matched, expected-matched, found-matched,
            baseline.Rate(matched, found) if found else None, baseline.Rate(matched, expected) if expected else None,
            baseline.Rate(2*matched, found+expected) if found+expected else None)
    return ThreeScores(total("exact"), total("stateless"), total("persisted"))


def _persisted(search, scope, literal, identity, generation, authority, now_ms):
    # Invalid fixed fixture literals remain unsupported, rather than a generic
    # storage error being guessed to mean unsupported or an empty result.
    supported = True
    try: parse_tool_arguments("search_case", {"query": literal, "limit": 100})
    except Exception: supported = False
    if not supported:
        return comparison.Candidates(identity, "unsupported", "literal_not_supported", None)
    failed = False
    try:
        result = search(deepcopy(scope), literal, expected_generation=generation, current_authority=authority, now_ms=now_ms)
        _require(type(result) is versioned.IndexedResult)
        gen, corpus, query, status, eligible, count, supplied, rows, profile, unit, auth, coverage = (
            result.generation, result.corpus_identity, result.query_identity, result.status, result.scoreable,
            result.match_count, result.supplied_documents, result.documents, result.profile, result.unit,
            result.authority, result.coverage)
        expected_query = hashlib.sha256(_json([postgres.PROFILE, "versioned-query-v1", scope.corpus_sha256, literal]).encode("ascii")).hexdigest()
        _require(type(gen) is int and gen == generation
            and type(corpus) is str and len(corpus) == 64 and corpus == scope.corpus_sha256
            and type(query) is str and len(query) == 64 and query == expected_query
            and type(status) is str and len(status) <= 32 and status in {"ranked", "no_matches", "no_terms"}
            and type(eligible) is bool and type(supplied) is int and supplied == len(scope.members)
            and type(rows) is tuple and len(rows) <= len(scope.members))
        for value, expected in ((profile, postgres.PROFILE), (unit, "document_candidates_not_byte_citations"),
                (auth, "fresh_observations_not_a_lease"), (coverage, "exact_supplied_generation_only")):
            _require(type(value) is str and len(value) <= 128 and value == expected)
        if status == "no_terms":
            _require(eligible is False and count is None and not rows)
            return comparison.Candidates(identity, "no_terms", "postgres_no_terms", None)
        _require(eligible is True and type(count) is int and count == len(rows))
        membership, detached = {member.document_identity for member in scope.members}, []
        for position, row in enumerate(rows, 1):
            _require(type(row) is postgres.RankedDocument)
            document, observed_position, score = row.document_identity, row.position, row.score
            _require(type(document) is str and len(document) == 64 and document in membership
                and type(observed_position) is int and observed_position == position
                and type(score) is int and 0 <= score <= postgres.MAX_SCORE)
            detached.append(comparison.RankObservation(document, position, score))
        ids = tuple(row.document_identity for row in detached)
        _require(len(set(ids)) == len(ids) and detached == sorted(detached, key=lambda row: (-row.score, row.document_identity))
            and status == ("ranked" if ids else "no_matches"))
        return comparison.Candidates(identity, "supported" if ids else "supported_empty",
            "complete" if ids else "no_matches", tuple(sorted(ids)), tuple(detached))
    except Exception: failed = True
    if failed: return comparison.Candidates(identity, "unresolved", "persisted_refused_or_invalid", None)


def evaluate_representative(connection, search, *, expected_corpus_sha256, expected_query_set_sha256,
        expected_gold_sha256, generation, expires_ms, current_authority, now_ms, tick_ns):
    """Trusted caller-owned stateless SQL port, persisted search and clock ports.

    Caller owns a transaction on connection; search must own its separate index
    connection transactions. This function never acquires/closes either port.
    Authority must cover the complete scope and current permission, including
    before/after stateless/exact evaluation. No labels are passed to retrievers.
    """
    def evaluate():
        for observed, expected in ((expected_corpus_sha256, CORPUS), (expected_query_set_sha256, QUERIES), (expected_gold_sha256, GOLD)):
            _require(type(observed) is str and len(observed) == 64 and observed == expected)
        _require(type(generation) is int and 1 <= generation < versioned.MAX_GENERATION
            and type(expires_ms) is int and 0 < expires_ms <= 2**63-1
            and all(callable(port) for port in (search, current_authority, now_ms, tick_ns)))
        supplied = representative_fixture()
        scope = versioned.declare_scope(supplied.corpus, expected_corpus_sha256=CORPUS)
        start = last = _safe(now_ms)
        _require(type(start) is int and 0 <= start < expires_ms <= start + versioned.MAX_LEASE_MS)
        def check():
            nonlocal last
            for observe in (False, True):
                value = _safe(now_ms)
                _require(type(value) is int and last <= value < expires_ms and value <= start + versioned.MAX_LEASE_MS)
                last = value
                if not observe: _require(_safe(lambda: current_authority(deepcopy(scope))) is True)
        costs, previous_tick = [], None
        def tick():
            nonlocal previous_tick
            value = _safe(tick_ns)
            _require(type(value) is int and 0 <= value <= 2**63-1 and (previous_tick is None or value >= previous_tick))
            previous_tick = value
            return value
        def phase(name, action):
            before = tick(); check(); result = action(); check(); elapsed = tick()-before
            _require(elapsed <= versioned.MAX_LEASE_MS * 1_000_000)
            costs.append(PhaseCost(name, elapsed))
            return result
        def guard():
            observed = _persisted(search, scope, "!!!", "guard", generation, current_authority, now_ms)
            _require(observed.status == "no_terms")
        phase("initial_generation_lease_guard", guard)
        baseline_report = phase("stateless_plus_exact_comparison", lambda: comparison.compare_document_retrieval(
            connection, supplied.corpus, supplied.queries, supplied.gold))
        def queries():
            previous = {row.query_identity: row for row in baseline_report.queries}
            gold = {row.query_identity: row.documents for row in supplied.gold.labels}
            outcomes = []
            for query in sorted(supplied.queries.queries, key=lambda row: row.fixture_id):
                check()
                identity = baseline.query_fixture_identity(supplied.queries, query.fixture_id)
                observed = _persisted(search, scope, query.literal, identity, generation, current_authority, now_ms)
                check()
                row, expected = previous[identity], gold[identity]
                same = (observed == row.postgres if observed.status in COMPLETE and row.postgres.status in COMPLETE
                    else True if observed.status == row.postgres.status == "no_terms" else None)
                scores = (ThreeScores(_score(row.exact.documents, expected), _score(row.postgres.documents, expected),
                    _score(observed.documents, expected)) if expected is not None and observed.status in COMPLETE
                    and row.exact.status in COMPLETE and row.postgres.status in COMPLETE else None)
                outcomes.append(PersistedQuery(identity, observed, same, scores))
            return tuple(sorted(outcomes, key=lambda row: row.query_identity))
        outcomes = phase("persisted_query_evaluation", queries)
        phase("final_generation_lease_guard", guard)
        scored = [row.scores for row in outcomes if row.scores is not None]
        report = Evaluation(CORPUS, QUERIES, GOLD, generation, expires_ms, baseline_report, outcomes,
            len(scored), len(outcomes)-len(scored), _aggregate(scored), tuple(costs))
        report.canonical_json()
        check()  # No metadata leaves after a revoked callback or expired lease.
        return report
    return _safe(evaluate)

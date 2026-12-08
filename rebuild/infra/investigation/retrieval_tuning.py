"""Fixed offline ranking proposals over already returned literal hit receipts."""
from dataclasses import asdict, dataclass
from fractions import Fraction
import hashlib
import json
import re
from uuid import UUID

from packages.contracts.evidence.models import Location
from packages.contracts.investigation import exact_search as exact


MAX_QUERIES = 16
MAX_MATCHES_PER_QUERY = 128
MAX_TOTAL_MATCHES = 512
MAX_REPORT_BYTES = 256 * 1024


class RetrievalTuningError(ValueError):
    code = "invalid_retrieval_tuning"
    def __init__(self):
        super().__init__("Supply detached bounded tuning receipts and explicit tuning judgments.")


def _json(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                      allow_nan=False).encode("ascii")


def _hash(domain, value):
    return hashlib.sha256(domain.encode("ascii") + b"\x00" + _json(value)).hexdigest()


def _safe(function, *args):
    failed = False
    try: return function(*args)
    except Exception: failed = True
    if failed: raise RetrievalTuningError()


def _sha(value):
    if type(value) is not str or re.fullmatch(r"[0-9a-f]{64}", value) is None: raise ValueError()
    return value


def _uuid(value):
    if type(value) is not str or len(value) != 36: raise ValueError()
    parsed = UUID(value)
    if not parsed.int or str(parsed) != value: raise ValueError()
    return value


def _int(value, low, high):
    if type(value) is not int or not low <= value <= high: raise ValueError()
    return value


def _slots(value, model):
    if type(value) is not model: raise ValueError()
    return tuple(object.__getattribute__(value, key) for key in model.__dataclass_fields__)


def _dto(value, model):
    if type(value) is not model: raise ValueError()
    data = object.__getattribute__(value, "__dict__")
    names = tuple(model.__dataclass_fields__)
    if type(data) is not dict or len(data) != len(names): raise ValueError()
    keys = tuple(data)
    if any(type(key) is not str for key in keys) or set(keys) != set(names): raise ValueError()
    return tuple(data[key] for key in names)


def _cursor(value):
    if value is None: return None
    if type(value) is not str or not 1 <= len(value) <= 100 or re.fullmatch(r"[A-Za-z0-9_-]+={0,2}", value) is None:
        raise ValueError()
    return value


@dataclass(frozen=True, slots=True)
class PageReceipt:
    requested_cursor: str | None
    page: exact.SearchPage


@dataclass(frozen=True, slots=True)
class QueryReceipt:
    receipt_sha256: str
    case_id: str
    snapshot_identity: str
    query_fingerprint: str
    status: str  # complete, unsupported, unknown, capped
    pages: tuple[PageReceipt, ...]


@dataclass(frozen=True, slots=True)
class TuningJudgment:
    query_receipt_sha256: str
    association_id: str
    useful: bool | None


@dataclass(frozen=True, slots=True)
class DetachedQuery:
    receipt_sha256: str
    case_id: str
    snapshot_identity: str
    query_fingerprint: str
    status: str
    total_matches: int | None
    matches: tuple[exact.Match, ...]


@dataclass(frozen=True, slots=True)
class TuningInput:
    queries: tuple[DetachedQuery, ...]
    judgments: tuple[TuningJudgment, ...]
    split: str = "tuning"
    @property
    def identity(self): return _hash("omniforge-detached-retrieval-tuning-v1", asdict(self))


def _match(value):
    association, revision, digest, start, end, location = _dto(value, exact.Match)
    _uuid(association); _uuid(location); _sha(digest)
    _int(revision, 1, 2**63 - 1); _int(start, 0, exact.MAX_ITEM_BYTES); _int(end, 1, exact.MAX_ITEM_BYTES)
    Location(id=UUID(location), association_id=UUID(association), sha256=digest,
             kind="bytes", start=start, end=end, encoding=None)
    return exact.Match(association, revision, digest, start, end, location)


def _validated_query(value):
    receipt, case, snapshot, fingerprint, status, total, supplied = _slots(value, DetachedQuery)
    _sha(receipt); _uuid(case); _sha(snapshot); _sha(fingerprint)
    if type(status) is not str or status not in ("complete", "unsupported", "unknown", "capped"): raise ValueError()
    if type(supplied) is not tuple or len(supplied) > MAX_MATCHES_PER_QUERY: raise ValueError()
    if total is not None: _int(total, 0, exact.MAX_MATCHES)
    matches = tuple(_match(item) for item in supplied)
    keys = [(item.association_id, item.revision, item.sha256, item.start, item.end) for item in matches]
    if keys != sorted(set(keys)) or len({item.location_id for item in matches}) != len(matches): raise ValueError()
    documents = {}
    for item in matches:
        context = item.revision, item.sha256
        if item.association_id in documents and documents[item.association_id] != context: raise ValueError()
        documents[item.association_id] = context
    if len(documents) > exact.MAX_ITEMS or total is not None and len(matches) > total: raise ValueError()
    if status == "complete" and (total is None or total != len(matches)): raise ValueError()
    return DetachedQuery(receipt, case, snapshot, fingerprint, status, total, matches)


def _input(queries, judgments):
    if type(queries) is not tuple or not 1 <= len(queries) <= MAX_QUERIES: raise ValueError()
    if type(judgments) is not tuple or len(judgments) > MAX_TOTAL_MATCHES: raise ValueError()
    admitted, expected, total = [], set(), 0
    for query in queries:
        clean = _validated_query(query)
        total += len(clean.matches)
        if total > MAX_TOTAL_MATCHES: raise ValueError()
        admitted.append(clean)
        expected.update((clean.receipt_sha256, item.association_id) for item in clean.matches)
    if len({item.receipt_sha256 for item in admitted}) != len(admitted): raise ValueError()
    if len({(item.case_id, item.snapshot_identity, item.query_fingerprint) for item in admitted}) != len(admitted): raise ValueError()
    labels = {}
    for judgment in judgments:
        receipt, association, useful = _slots(judgment, TuningJudgment)
        _sha(receipt); _uuid(association)
        if useful is not None and type(useful) is not bool: raise ValueError()
        key = receipt, association
        if key not in expected or key in labels: raise ValueError()
        labels[key] = TuningJudgment(receipt, association, useful)
    if set(labels) != expected: raise ValueError()
    return TuningInput(tuple(sorted(admitted, key=lambda item: item.receipt_sha256)),
                       tuple(labels[key] for key in sorted(labels)))


def _detach_query(receipt):
    identity, case, snapshot, fingerprint, status, pages = _slots(receipt, QueryReceipt)
    _sha(identity); _uuid(case); _sha(snapshot); _sha(fingerprint)
    if type(status) is not str or status not in ("complete", "unsupported", "unknown", "capped"): raise ValueError()
    if type(pages) is not tuple or len(pages) > 2 or status == "complete" and not pages: raise ValueError()
    following, total, matches, seen_cursors = None, None, [], set()
    for index, receipt_page in enumerate(pages):
        requested, page = _slots(receipt_page, PageReceipt)
        if _cursor(requested) != following: raise ValueError()
        page_case, page_snapshot, page_query, supplied, count, more, next_cursor, schema, coverage = _dto(page, exact.SearchPage)
        if (type(page_case) is not str or page_case != case or type(page_snapshot) is not str or page_snapshot != snapshot
                or type(page_query) is not str or page_query != fingerprint or type(schema) is not int or schema != 1
                or type(coverage) is not str or coverage != "supplied_snapshot_only"
                or type(supplied) is not tuple or len(supplied) > exact.MAX_PAGE or type(more) is not bool): raise ValueError()
        _int(count, 0, exact.MAX_MATCHES)
        _cursor(next_cursor)
        if (more != (next_cursor is not None) or more and not supplied or total is not None and total != count
                or index < len(pages) - 1 and not more): raise ValueError()
        if next_cursor is not None:
            if next_cursor in seen_cursors: raise ValueError()
            seen_cursors.add(next_cursor)
        matches.extend(_match(item) for item in supplied)
        if len(matches) > MAX_MATCHES_PER_QUERY: raise ValueError()
        total, following = count, next_cursor
    if status == "complete" and following is not None: raise ValueError()
    return _validated_query(DetachedQuery(identity, case, snapshot, fingerprint, status, total, tuple(matches)))


def _detach(receipts, judgments):
    if type(receipts) is not tuple or not 1 <= len(receipts) <= MAX_QUERIES: raise ValueError()
    return _input(tuple(_detach_query(receipt) for receipt in receipts), judgments)


def detach_tuning_input(receipts, judgments):
    """Capture public exact-search metadata; caller must supply genuine receipts.

    Cursor chain, scope, completeness and Location metadata are checked. Source
    bytes/literal are not accepted, searched or reverified here. Range verification
    provenance remains with the trusted receipt producer using public exact.search.
    """
    return _safe(_detach, receipts, judgments)


@dataclass(frozen=True, slots=True)
class RankingVariant:
    policy: str
    version: int = 1
    @property
    def identity(self): return _hash("omniforge-literal-rank-variant-v1", asdict(self))


INCUMBENT = RankingVariant("literal_association_order")
HIT_COUNT = RankingVariant("literal_hit_count_desc_stable")


@dataclass(frozen=True, slots=True)
class FrozenIncumbentSwitch:
    active_variant_sha256: str
    rollback_variant_sha256: str


@dataclass(frozen=True, slots=True)
class ExactScore:
    numerator: int
    denominator: int


@dataclass(frozen=True, slots=True)
class RankingDiff:
    query_receipt_sha256: str
    case_id: str
    snapshot_identity: str
    query_fingerprint: str
    status: str
    total_matches: int | None
    incumbent_associations: tuple[str, ...]
    proposed_associations: tuple[str, ...]
    preserved_matches: tuple[exact.Match, ...]
    incumbent_score: ExactScore | None
    proposed_score: ExactScore | None


@dataclass(frozen=True, slots=True)
class RankingProposal:
    decision: str
    reason: str
    tuning_input_sha256: str
    incumbent_variant: RankingVariant
    proposed_variant: RankingVariant | None
    incumbent_variant_sha256: str
    proposed_variant_sha256: str | None
    frozen_switch: FrozenIncumbentSwitch
    diffs: tuple[RankingDiff, ...]
    assessed_queries: int
    retained_unassessed_queries: int
    authority: str = "unknown"
    promotion: str = "not_authorized"
    held_out: str = "not_supplied_or_accessed"
    quality: str = "tuning_judgments_only_no_generalization"
    access_isolation: str = "not_established_by_in_process_types"
    range_verification: str = "inherited_supplied_receipts_not_reexecuted"
    def canonical_json(self):
        result = _json(asdict(self))
        if len(result) > MAX_REPORT_BYTES: raise RetrievalTuningError()
        return result
    @property
    def identity(self): return hashlib.sha256(b"omniforge-ranking-proposal-v1\x00" + self.canonical_json()).hexdigest()


def _order(query, policy):
    counts = {}
    for item in query.matches: counts[item.association_id] = counts.get(item.association_id, 0) + 1
    original = tuple(counts)  # Validated canonical exact-search order.
    if policy == "literal_association_order" or query.status != "complete": return original
    return tuple(sorted(original, key=lambda identity: (-counts[identity], original.index(identity))))


@dataclass(frozen=True, slots=True)
class AppliedRanking:
    query: DetachedQuery
    variant: RankingVariant
    variant_sha256: str
    ranked_associations: tuple[str, ...]
    evaluation: str = "not_performed"
    activation: str = "not_performed"
    authority: str = "unknown"
    range_verification: str = "inherited_supplied_receipts_not_reexecuted"

    def canonical_json(self):
        result = _json(asdict(self))
        if len(result) > MAX_REPORT_BYTES: raise RetrievalTuningError()
        return result

    @property
    def identity(self):
        return hashlib.sha256(b"omniforge-applied-literal-ranking-v1\x00" + self.canonical_json()).hexdigest()


def _apply(query, variant, expected_variant_sha256):
    admitted = _detach_query(query) if type(query) is QueryReceipt else _validated_query(query)
    policy, version = _slots(variant, RankingVariant)
    if (type(policy) is not str or policy not in ("literal_association_order", "literal_hit_count_desc_stable")
            or type(version) is not int or version != 1): raise ValueError()
    fixed = RankingVariant(policy, version)
    if fixed.identity != _sha(expected_variant_sha256): raise ValueError()
    result = AppliedRanking(admitted, fixed, fixed.identity, _order(admitted, fixed.policy))
    result.canonical_json()
    return result


def apply_ranking(query, variant, *, expected_variant_sha256):
    """LABEL-FREE application for a separately owned comparator, never tuning.

    Accepts one QueryReceipt or DetachedQuery, reusing the same admission and
    ordering operation as proposals. No labels, plan, scorer, cache/time claim or
    incumbent switch is accepted; no activation or evaluation is performed.
    """
    return _safe(_apply, query, variant, expected_variant_sha256)


def _score(order, labels):
    return sum((Fraction(1, index + 1) for index, identity in enumerate(order) if labels[identity]), Fraction())


def _proposal(supplied, expected_identity, switch):
    queries, judgments, split = _slots(supplied, TuningInput)
    if type(split) is not str or split != "tuning": raise ValueError()
    tuning = _input(queries, judgments)
    if tuning.identity != _sha(expected_identity): raise ValueError()
    # Reconstruct both predeclared variants; caller cannot supply a policy body.
    incumbent = RankingVariant("literal_association_order", 1)
    candidate = RankingVariant("literal_hit_count_desc_stable", 1)
    active, rollback = _slots(switch, FrozenIncumbentSwitch)
    if _sha(active) != incumbent.identity or _sha(rollback) != incumbent.identity: raise ValueError()
    frozen = FrozenIncumbentSwitch(active, rollback)
    labels = {(row.query_receipt_sha256, row.association_id): row.useful for row in tuning.judgments}
    comparisons, improved, regressed, uncertain_change, assessed = [], False, False, False, 0
    for query in tuning.queries:
        before, after = _order(query, incumbent.policy), _order(query, candidate.policy)
        useful = {identity: labels[(query.receipt_sha256, identity)] for identity in before}
        left = right = None
        if query.status == "complete" and all(value is not None for value in useful.values()):
            left, right = _score(before, useful), _score(after, useful)
            assessed += 1
            improved |= right > left
            regressed |= right < left
        elif before != after: uncertain_change = True
        comparisons.append((query, before, after, left, right))
    propose = improved and not regressed and not uncertain_change
    reason = ("strict_tuning_improvement" if propose else "tuning_regression" if regressed
              else "uncertain_changed_query" if uncertain_change else "no_strict_tuning_improvement")
    diffs = tuple(RankingDiff(query.receipt_sha256, query.case_id, query.snapshot_identity,
        query.query_fingerprint, query.status, query.total_matches, before, after if propose else before,
        query.matches, ExactScore(left.numerator, left.denominator) if left is not None else None,
        ExactScore((right if propose else left).numerator, (right if propose else left).denominator) if left is not None else None)
        for query, before, after, left, right in comparisons)
    result = RankingProposal("proposal" if propose else "no_change", reason, tuning.identity, incumbent,
        candidate if propose else None, incumbent.identity, candidate.identity if propose else None,
        frozen, diffs, assessed, len(tuning.queries) - assessed)
    result.canonical_json()
    return result


def propose_ranking(tuning, *, expected_tuning_sha256, frozen_incumbent):
    """Generate only a proposal. No acceptance/held-out/gold callback parameter.

    The active/rollback switch never changes. A separate owner must evaluate blind
    held-out data and actual budgets/cancellation before any real activation.
    """
    return _safe(_proposal, tuning, expected_tuning_sha256, frozen_incumbent)

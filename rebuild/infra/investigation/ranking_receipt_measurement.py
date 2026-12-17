"""Exact offline replay and paired timing of the two shipped literal rankers."""

from dataclasses import asdict, dataclass, field
from hashlib import sha256
import json
from time import perf_counter_ns
from typing import Literal
from uuid import UUID

from infra.investigation import retrieval_tuning as tuning
from packages.contracts.investigation.exact_search import MAX_ITEMS


_HEX = frozenset("0123456789abcdef")
_STATUSES = ("complete", "capped", "unknown", "unsupported")


class MeasurementError(ValueError):
    def __init__(self):
        super().__init__("Supply exact bounded replay receipts and independently pinned holdout metadata.")


def _require(valid):
    if not valid:
        raise MeasurementError()


def _safe(action, *args):
    try:
        return action(*args)
    except (ValueError, TypeError, AttributeError):
        pass
    raise MeasurementError()


def _identity(domain, value):
    encoded = json.dumps(value, sort_keys=True, ensure_ascii=True, separators=(",", ":")).encode("ascii")
    return sha256(domain + b"\x00" + encoded).hexdigest()


def _sha(value):
    _require(type(value) is str and len(value) == 64 and all(char in _HEX for char in value))
    return value


def _association(value):
    _require(type(value) is str and len(value) == 36)
    identity = UUID(value)
    _require(identity.int > 0 and str(identity) == value)
    return value


@dataclass(frozen=True, slots=True)
class PinnedQuery:
    query: tuning.DetachedQuery = field(repr=False)
    baseline_sha256: str


def cohort_identity(baseline_pins):
    """Commit to exact prior baseline output identities before measuring."""
    _require(type(baseline_pins) is tuple and 1 <= len(baseline_pins) <= tuning.MAX_QUERIES)
    pins = tuple(_sha(pin) for pin in baseline_pins)
    _require(len(set(pins)) == len(pins))
    return _identity(b"omniforge-ranking-replay-input-v1", sorted(pins))


@dataclass(frozen=True, slots=True)
class PairedOrder:
    receipt_sha256: str
    baseline_sha256: str
    candidate_sha256: str
    status: str
    input_ranges: int
    baseline: tuple[str, ...]
    candidate: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class ReplayOutput:
    cohort_sha256: str
    rows: tuple[PairedOrder, ...]
    source_coverage: Literal["supplied_snapshot_only"] = "supplied_snapshot_only"

    @property
    def identity(self):
        return _identity(b"omniforge-ranking-replay-output-v1", asdict(self))


@dataclass(frozen=True, slots=True)
class ElapsedPair:
    baseline_sha256: str
    baseline_ns: int | None
    candidate_ns: int | None

    @property
    def delta_ns(self):
        if self.baseline_ns is None or self.candidate_ns is None:
            return None
        return self.candidate_ns - self.baseline_ns


@dataclass(frozen=True, slots=True)
class MeasuredReplay:
    output: ReplayOutput
    samples: tuple[ElapsedPair, ...]

    @property
    def baseline_calls(self):
        return len(self.samples)

    @property
    def candidate_calls(self):
        return len(self.samples)

    @property
    def candidate_input_ranges(self):
        return sum(row.input_ranges for row in self.output.rows)

    @property
    def timing_sha256(self):
        return _identity(b"omniforge-ranking-replay-timing-v1", [
            self.output.identity, [asdict(sample) for sample in self.samples],
        ])


def _timed(query, variant):
    before = perf_counter_ns()
    result = tuning.apply_ranking(query, variant, expected_variant_sha256=variant.identity)
    after = perf_counter_ns()
    elapsed = after - before if type(before) is type(after) is int and 0 <= before <= after else None
    return result, elapsed


def _measure(inputs, expected_cohort):
    _require(type(inputs) is tuple and 1 <= len(inputs) <= tuning.MAX_QUERIES)
    _require(all(type(item) is PinnedQuery for item in inputs))
    cohort = cohort_identity(tuple(item.baseline_sha256 for item in inputs))
    _require(cohort == _sha(expected_cohort))
    prior, seen, ranges = [], set(), 0
    for item in sorted(inputs, key=lambda row: row.baseline_sha256):
        _require(type(item.query) is tuning.DetachedQuery)
        baseline, elapsed = _timed(item.query, tuning.INCUMBENT)
        query = baseline.query
        ranges += len(query.matches)
        _require(baseline.identity == item.baseline_sha256 and ranges <= tuning.MAX_TOTAL_MATCHES
                 and query.receipt_sha256 not in seen)
        seen.add(query.receipt_sha256)
        prior.append((baseline, item.baseline_sha256, elapsed))

    rows, samples = [], []
    for baseline, pin, elapsed in prior:
        query = baseline.query
        candidate, candidate_time = _timed(query, tuning.HIT_COUNT)
        _require(candidate.query == query and set(candidate.ranked_associations) == set(baseline.ranked_associations)
                 and (query.status == "complete" or candidate.ranked_associations == baseline.ranked_associations))
        rows.append(PairedOrder(query.receipt_sha256, pin, candidate.identity, query.status,
                                len(query.matches), baseline.ranked_associations, candidate.ranked_associations))
        samples.append(ElapsedPair(pin, elapsed, candidate_time))
    return MeasuredReplay(ReplayOutput(cohort, tuple(rows)), tuple(samples))


def measure_replay(inputs, *, expected_cohort_sha256):
    """Reproduce prior association-order outputs and measure shipped hit-count work.

    Timings bracket each complete call to the public application seam and exclude
    receipt acquisition, outer pin verification, and the later holdout evaluation.
    """
    return _safe(_measure, inputs, expected_cohort_sha256)


@dataclass(frozen=True, slots=True)
class DocumentLabel:
    association_id: str
    value: Literal["positive", "negative", "unknown"]


@dataclass(frozen=True, slots=True)
class HoldoutCase:
    baseline_sha256: str
    labels: tuple[DocumentLabel, ...] | None  # None means unknown. () is an explicit empty panel.


def _holdout(cases):
    _require(type(cases) is tuple and 1 <= len(cases) <= tuning.MAX_QUERIES)
    admitted = {}
    for case in cases:
        _require(type(case) is HoldoutCase)
        key = _sha(case.baseline_sha256)
        _require(key not in admitted)
        labels = case.labels
        if labels is not None:
            _require(type(labels) is tuple and len(labels) <= MAX_ITEMS)
            documents = {}
            for label in labels:
                _require(type(label) is DocumentLabel)
                identity, value = _association(label.association_id), label.value
                _require(identity not in documents and type(value) is str
                         and value in ("positive", "negative", "unknown"))
                documents[identity] = DocumentLabel(identity, value)
            labels = tuple(documents[key] for key in sorted(documents))
        admitted[key] = HoldoutCase(key, labels)
    return tuple(admitted[key] for key in sorted(admitted))


def holdout_identity(cases):
    """Pin a separately declared panel, including unknowns and missing panels."""
    admitted = _safe(_holdout, cases)
    return _identity(b"omniforge-ranking-holdout-v1", [asdict(case) for case in admitted])


@dataclass(frozen=True, slots=True)
class LabelOutcome:
    association_id: str
    label: str
    baseline_rank: int | None
    candidate_rank: int | None
    outcome: Literal["improved", "regressed", "unchanged", "unknown"]


@dataclass(frozen=True, slots=True)
class HoldoutOutcome:
    baseline_sha256: str
    receipt_status: str
    labels: tuple[LabelOutcome, ...] | None


@dataclass(frozen=True, slots=True)
class HoldoutReport:
    replay_sha256: str
    holdout_sha256: str
    cases: tuple[HoldoutOutcome, ...]

    @property
    def identity(self):
        return _identity(b"omniforge-ranking-holdout-report-v1", asdict(self))


def _outcomes(row, labels):
    if labels is None:
        return None
    left, right = ({item: rank for rank, item in enumerate(order, 1)} for order in (row.baseline, row.candidate))
    absent = MAX_ITEMS + 1
    outcomes = []
    for label in labels:
        rank_before = left.get(label.association_id) if row.status == "complete" else None
        rank_after = right.get(label.association_id) if row.status == "complete" else None
        if row.status != "complete" or label.value == "unknown":
            outcome = "unknown"
        else:
            before, after = rank_before or absent, rank_after or absent
            gain = (before - after) if label.value == "positive" else (after - before)
            outcome = "improved" if gain > 0 else "regressed" if gain < 0 else "unchanged"
        outcomes.append(LabelOutcome(label.association_id, label.value, rank_before, rank_after, outcome))
    return tuple(outcomes)


def _evaluate(output, expected_output, cases, expected_holdout):
    # The detached replay is a trusted local result. Bound and validate its
    # closed fields again before hashing or interpreting rank absence.
    _require(type(output) is ReplayOutput and type(output.source_coverage) is str
             and output.source_coverage == "supplied_snapshot_only")
    _require(type(output.rows) is tuple and 1 <= len(output.rows) <= tuning.MAX_QUERIES)
    pins = []
    for row in output.rows:
        _require(type(row) is PairedOrder and type(row.status) is str and row.status in _STATUSES
                 and type(row.input_ranges) is int and 0 <= row.input_ranges <= tuning.MAX_MATCHES_PER_QUERY)
        pins.append(_sha(row.baseline_sha256))
        _sha(row.candidate_sha256)
        _sha(row.receipt_sha256)
        for order in (row.baseline, row.candidate):
            _require(type(order) is tuple and len(order) <= min(MAX_ITEMS, row.input_ranges))
            _require(len({_association(item) for item in order}) == len(order))
        _require(set(row.baseline) == set(row.candidate)
                 and (row.status == "complete" or row.baseline == row.candidate))
    _require(tuple(pins) == tuple(sorted(pins)) and _sha(output.cohort_sha256) == cohort_identity(tuple(pins))
             and sum(row.input_ranges for row in output.rows) <= tuning.MAX_TOTAL_MATCHES
             and len({row.receipt_sha256 for row in output.rows}) == len(output.rows))
    replay_pin = output.identity
    _require(replay_pin == _sha(expected_output))
    admitted = _holdout(cases)
    holdout_pin = _identity(b"omniforge-ranking-holdout-v1", [asdict(case) for case in admitted])
    _require(holdout_pin == _sha(expected_holdout)
             and tuple(case.baseline_sha256 for case in admitted) == tuple(pins))
    return HoldoutReport(replay_pin, holdout_pin, tuple(
        HoldoutOutcome(row.baseline_sha256, row.status, _outcomes(row, case.labels))
        for row, case in zip(output.rows, admitted)
    ))


def evaluate_holdout(output, *, expected_replay_sha256, cases, expected_holdout_sha256):
    """Join exact prior results to a closed holdout without running any ranker."""
    return _safe(_evaluate, output, expected_replay_sha256, cases, expected_holdout_sha256)

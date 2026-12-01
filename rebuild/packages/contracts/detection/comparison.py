"""Offline comparison of supplied observations; never executes either rule.

Metric deltas are candidate minus baseline, not an improvement verdict. When
evaluable event sets differ, their rates describe different populations.
"""
from dataclasses import dataclass
import hashlib
import json

from packages.contracts.detection import metrics


class ComparisonError(ValueError):
    """Fixed comparison failures without supplied event or diagnostic contents."""


def _unicode_scalar_identity(value):
    # ASCII JSON spells a supplementary scalar and explicit UTF-16 surrogate
    # pair identically. Only scalar-valued Python identities may reach digests.
    if any(0xD800 <= ord(char) <= 0xDFFF for char in value):
        raise ComparisonError("surrogate_identity")


def _version(value):
    if type(value) is not str or not 1 <= len(value) <= 200 or value != value.strip():
        raise ComparisonError("invalid_scope_version")
    if any(ord(char) < 32 or ord(char) == 127 for char in value):
        raise ComparisonError("invalid_scope_version")
    _unicode_scalar_identity(value)


def _digest(value):
    encoded = json.dumps(value, ensure_ascii=True, sort_keys=True,
                         separators=(",", ":"), allow_nan=False).encode("ascii")
    return hashlib.sha256(encoded).hexdigest()


@dataclass(frozen=True)
class Scope:
    """Explicit pinned identities; 'version' must identify configuration too."""
    mapping_version: str
    evaluator_version: str
    backend_version: str

    def __post_init__(self):
        for value in (self.mapping_version, self.evaluator_version, self.backend_version):
            _version(value)


@dataclass(frozen=True)
class ComparisonInput:
    dataset: metrics.Dataset
    observations: tuple[metrics.Observation, ...]
    rule_version: str
    scope: Scope

    def __post_init__(self):
        if type(self.dataset) is not metrics.Dataset or type(self.scope) is not Scope:
            raise ComparisonError("invalid_comparison_input")
        _version(self.rule_version)
        _version(self.dataset.version)
        for item in self.dataset.events + self.dataset.labels:
            _unicode_scalar_identity(item.event_id)
        # Other observation validation remains exclusively the accepted evaluator's
        # responsibility, before any observation hash or comparison is returned.
        if type(self.observations) is not tuple:
            raise ComparisonError("observations_must_be_tuple")
        for item in self.observations:
            if type(item) is metrics.Observation:
                _unicode_scalar_identity(item.event_id)


@dataclass(frozen=True)
class SuppliedEvaluation:
    evaluation: metrics.Evaluation
    scope: Scope
    observations_fingerprint: str

    @property
    def identity(self):
        """The original metrics identity, including the individual rule revision."""
        return self.evaluation.identity

    @property
    def cache_key(self):
        # Metrics context equivalence alone is insufficient for result reuse:
        # different supplied predictions can have the same evaluation identity.
        return _digest([
            "supplied-detection-evaluation-v1", self.identity.digest,
            self.scope.mapping_version, self.scope.evaluator_version,
            self.scope.backend_version, self.observations_fingerprint,
        ])


@dataclass(frozen=True)
class Difference:
    baseline: int | float | None
    candidate: int | float | None

    @property
    def delta(self):
        if self.baseline is None or self.candidate is None:
            return None
        return self.candidate - self.baseline


@dataclass(frozen=True)
class MetricDifferences:
    tp: Difference
    fp: Difference
    tn: Difference
    fn: Difference
    precision: Difference
    recall: Difference
    fpr: Difference


@dataclass(frozen=True)
class CoverageDifferences:
    total: Difference
    known_labels: Difference
    unknown_labels: Difference
    unsupported: Difference
    incomplete: Difference
    missing_observations: Difference
    evaluated: Difference
    evaluated_fraction: Difference
    known_label_fraction: Difference
    evaluated_known_fraction: Difference


@dataclass(frozen=True)
class Comparison:
    baseline: SuppliedEvaluation
    candidate: SuppliedEvaluation
    metrics: MetricDifferences
    coverage: CoverageDifferences
    same_evaluable_population: bool
    common_evaluable_count: int

    @property
    def cache_key(self):
        # Role/order matters: swapping sides reverses deltas.
        return _digest(["offline-detection-comparison-v1",
                        self.baseline.cache_key, self.candidate.cache_key])


def _evaluate(value):
    evaluation = metrics.evaluate(value.dataset, value.observations,
                                  mapping_version=value.scope.mapping_version,
                                  rule_version=value.rule_version)
    observed = sorted(value.observations, key=lambda observation: observation.event_id)
    fingerprint = _digest([[item.event_id, item.matched, item.supported, item.complete]
                           for item in observed])
    return SuppliedEvaluation(evaluation, value.scope, fingerprint)


def _evaluable_ids(value):
    known = {label.event_id for label in value.dataset.labels if label.value != "unknown"}
    return {item.event_id for item in value.observations
            if item.event_id in known and item.supported and item.complete and item.matched is not None}


def compare(baseline, candidate):
    """Compare supplied observations on a single pinned context, except rules.

    Does not call metrics.require_equivalent: that stricter existing operation
    must continue rejecting distinct rule versions. No existing cache key changes.
    No result is returned when either input fails the accepted metrics validation.
    """
    if type(baseline) is not ComparisonInput or type(candidate) is not ComparisonInput:
        raise ComparisonError("invalid_comparison_input")
    if baseline.scope != candidate.scope:
        raise ComparisonError("comparison_scope_mismatch")
    if (baseline.dataset.version != candidate.dataset.version or
            baseline.dataset.fingerprint != candidate.dataset.fingerprint):
        raise ComparisonError("comparison_dataset_mismatch")
    left = _evaluate(baseline)
    right = _evaluate(candidate)
    # Pin schema semantics too, even though the current metrics constructor only
    # supports v1. Never silently compare differently versioned metric meanings.
    if left.identity.contract_version != right.identity.contract_version:
        raise ComparisonError("comparison_metrics_contract_mismatch")
    metric_differences = MetricDifferences(**{
        name: Difference(getattr(left.evaluation, name), getattr(right.evaluation, name))
        for name in MetricDifferences.__dataclass_fields__
    })
    coverage_differences = CoverageDifferences(**{
        name: Difference(getattr(left.evaluation.coverage, name), getattr(right.evaluation.coverage, name))
        for name in CoverageDifferences.__dataclass_fields__
    })
    baseline_ids = _evaluable_ids(baseline)
    candidate_ids = _evaluable_ids(candidate)
    return Comparison(left, right, metric_differences, coverage_differences,
                      baseline_ids == candidate_ids, len(baseline_ids & candidate_ids))

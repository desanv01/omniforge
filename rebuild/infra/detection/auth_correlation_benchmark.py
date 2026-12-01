"""Offline scenario-level benchmark for the published fixed auth evaluator."""
from dataclasses import asdict, dataclass
from hashlib import sha256
import json
import re

from infra.detection import auth_failure_correlation as detector
from packages.contracts.detection import metrics

MAX_SCENARIOS = 64  # Combined across both splits.
MAX_SCENARIO_BYTES = 1024 * 1024
MAX_TOTAL_BYTES = 8 * 1024 * 1024


class BenchmarkError(ValueError):
    """Fixed input refusal without supplied content or exception diagnostics."""


@dataclass(frozen=True, slots=True)
class Scenario:
    scenario_id: str
    raw: bytes


@dataclass(frozen=True, slots=True)
class Receipt:
    scenario_id: str
    input_sha256: str
    input_size: int
    evaluator_sha256: str | None
    disposition: str


@dataclass(frozen=True, slots=True)
class SplitResult:
    evaluation: metrics.Evaluation
    receipts: tuple[Receipt, ...]


@dataclass(frozen=True, slots=True)
class Benchmark:
    schema: str
    tuning: SplitResult
    held_out: SplitResult

    @property
    def digest(self):
        return sha256(json.dumps(asdict(self), sort_keys=True, separators=(',', ':'),
                                 ensure_ascii=True, allow_nan=False).encode('ascii')).hexdigest()


def _identity(value):
    if type(value) is not str or re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,99}', value) is None:
        raise BenchmarkError('benchmark_invalid_input')


def _dataset(version, split, scenarios, labels):
    if type(scenarios) is not tuple or len(scenarios) > MAX_SCENARIOS:
        raise BenchmarkError('benchmark_invalid_input')
    events, admitted_scenarios = [], []
    for scenario in scenarios:
        if type(scenario) is not Scenario:
            raise BenchmarkError('benchmark_invalid_input')
        try:
            scenario_id, raw = scenario.scenario_id, scenario.raw
        except AttributeError:
            raise BenchmarkError('benchmark_invalid_input') from None
        _identity(scenario_id)
        if type(raw) is not bytes or not 0 < len(raw) <= MAX_SCENARIO_BYTES:
            raise BenchmarkError('benchmark_invalid_input')
        admitted_scenarios.append(Scenario(scenario_id, raw))
        events.append(metrics.Event.from_features(scenario_id, {
            'input_sha256': sha256(raw).hexdigest(), 'input_size': len(raw)}))
    if type(labels) is not tuple or len(labels) > MAX_SCENARIOS:
        raise BenchmarkError('benchmark_invalid_input')
    admitted_labels = []
    for label in labels:
        if type(label) is not metrics.Label:
            raise BenchmarkError('benchmark_invalid_input')
        try:
            event_id, value = label.event_id, label.value
        except AttributeError:
            raise BenchmarkError('benchmark_invalid_input') from None
        _identity(event_id)
        # Re-admit even forged exact dataclass instances, rather than trust construction.
        admitted_labels.append(metrics.Label(event_id, value))
    return (metrics.Dataset(version, split, tuple(events), tuple(admitted_labels)),
            tuple(admitted_scenarios))


def _run(dataset, scenarios):
    observations, receipts = [], []
    for scenario in sorted(scenarios, key=lambda item: item.scenario_id):
        digest = sha256(scenario.raw).hexdigest()
        receipt_digest = None
        disposition = 'refused'
        matched, supported, complete = None, False, False
        try:
            encoded = detector.report(scenario.raw)  # Exact original bytes; no supervision.
        except (ValueError, TypeError, RecursionError, OverflowError):
            pass
        else:
            receipt_digest = sha256(encoded).hexdigest()
            report = json.loads(encoded)
            # A partial witness is deliberately never a metric positive.
            if (not report['has_unresolved'] and report['batch']['admission'] == 'classified'
                    and report['outcome'] in ('matched', 'not_observed_in_supplied_batch')):
                matched = report['outcome'] == 'matched'
                supported = complete = True
                disposition = 'positive' if matched else 'negative'
            else:
                disposition = 'unresolved'
        observations.append(metrics.Observation(scenario.scenario_id, matched, supported, complete))
        receipts.append(Receipt(scenario.scenario_id, digest, len(scenario.raw),
                                receipt_digest, disposition))
    evaluation = metrics.evaluate(dataset, tuple(observations),
                                  mapping_version=detector.MAPPING, rule_version=detector.RULE)
    return SplitResult(evaluation, tuple(receipts))


def benchmark(*, version, tuning, held_out, tuning_labels=(), held_out_labels=()):
    """Validate all supervision/splits before evaluating bounded supplied scenarios.

    Labels are metrics.Label objects in separate tuples. Missing labels are
    unknown. A negative is benchmark-only for the admitted supplied window.
    """
    try:
        _identity(version)
        tuning_dataset, tuning = _dataset(version, 'tuning', tuning, tuning_labels)
        held_dataset, held_out = _dataset(version, 'held_out', held_out, held_out_labels)
        metrics.validate_splits(tuning_dataset, held_dataset)
        if (len(tuning) + len(held_out) > MAX_SCENARIOS
                or sum(len(item.raw) for item in tuning + held_out) > MAX_TOTAL_BYTES):
            raise BenchmarkError('benchmark_invalid_input')
        tuning_digests = {json.loads(item.features_json)['input_sha256']
                          for item in tuning_dataset.events}
        held_digests = {json.loads(item.features_json)['input_sha256']
                        for item in held_dataset.events}
        if tuning_digests & held_digests:
            raise BenchmarkError('benchmark_invalid_input')
    except metrics.MetricsError:
        raise BenchmarkError('benchmark_invalid_input') from None
    return Benchmark('omniforge.auth-correlation-benchmark.v1',
                     _run(tuning_dataset, tuning), _run(held_dataset, held_out))

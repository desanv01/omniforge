"""Offline paired decision on declared metadata, never quality certification."""
from dataclasses import asdict, dataclass
import hashlib
import json
import re

from packages.contracts.detection.metrics import Label, Observation


MAX_PAIRS = 128
MAX_REPORT_BYTES = 16384
_MAX_MEASURE = 10**12


class CandidateAcceptanceError(ValueError):
    code = "invalid_candidate_acceptance"

    def __init__(self):
        super().__init__("Supply a bounded independent plan and complete paired metadata.")


def _json(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                      allow_nan=False).encode("ascii")


def _hash(domain, value):
    return hashlib.sha256(domain.encode("ascii") + b"\x00" + _json(value)).hexdigest()


def _digest(value):
    if type(value) is not str or re.fullmatch(r"[0-9a-f]{64}", value) is None:
        raise ValueError()
    return value


def _integer(value, low, high):
    if type(value) is not int or not low <= value <= high:
        raise ValueError()
    return value


def _capture(value, model):
    if type(value) is not model:
        raise ValueError()
    if model is Label:
        data = object.__getattribute__(value, "__dict__")
        if type(data) is not dict or len(data) != 2:
            raise ValueError()
        keys = tuple(data)
        if any(type(key) is not str for key in keys) or set(keys) != {"event_id", "value"}:
            raise ValueError()
        return data["event_id"], data["value"]
    return tuple(object.__getattribute__(value, key) for key in model.__dataclass_fields__)


def _safe(function, *args):
    failed = False
    try:
        return function(*args)
    except Exception:
        failed = True
    if failed:
        raise CandidateAcceptanceError()


@dataclass(frozen=True, slots=True)
class CaseQueryReceipt:
    case_sha256: str
    query_sha256: str

    @property
    def identity(self):
        return _hash("omniforge-case-query-receipt-v1", [self.case_sha256, self.query_sha256])


@dataclass(frozen=True, slots=True)
class AcceptancePolicy:
    minimum_quality_ppm: int
    maximum_quality_regression_ppm: int
    maximum_elapsed_ms: int
    maximum_tokens: int
    maximum_cost_microunits: int
    minimum_held_out_pairs: int


@dataclass(frozen=True, slots=True)
class AcceptancePlan:
    policy: AcceptancePolicy
    tuning: tuple[CaseQueryReceipt, ...]
    held_out: tuple[CaseQueryReceipt, ...]
    labels: tuple[Label, ...]

    @property
    def identity(self):
        return _hash("omniforge-investigation-acceptance-plan-v1", asdict(self))


@dataclass(frozen=True, slots=True)
class ObservedOutcome:
    receipt_identity: str
    matched: bool | None
    quality_ppm: int | None
    elapsed_ms: int | None
    tokens: int | None
    cost_microunits: int | None
    outcome: str  # completed, failed, cancelled, unknown
    cancellation: str  # not_requested, settled, unresolved, unknown
    supported: bool = True
    complete: bool = True


@dataclass(frozen=True, slots=True)
class VariantObservations:
    variant_sha256: str
    observations: tuple[ObservedOutcome, ...]


@dataclass(frozen=True, slots=True)
class RollbackReceipt:
    incumbent_sha256: str
    restore_receipt_sha256: str
    ready: bool | None


@dataclass(frozen=True, slots=True)
class SplitCounts:
    split: str
    pairs: int
    eligible: int
    rejected: int
    uncertain: int
    unknown_metadata_pairs: int


@dataclass(frozen=True, slots=True)
class ReasonCount:
    reason: str
    occurrences: int


@dataclass(frozen=True, slots=True)
class CandidateDecision:
    decision: str
    plan_sha256: str
    policy_sha256: str
    incumbent_sha256: str
    candidate_sha256: str
    incumbent_observations_sha256: str
    candidate_observations_sha256: str
    restore_receipt_sha256: str
    rollback_readiness: str
    split_counts: tuple[SplitCounts, ...]
    reason_counts: tuple[ReasonCount, ...]
    unknown_labels: int
    schema_version: int = 1
    authority: str = "unknown"
    quality: str = "unknown_caller_metadata_not_certified"
    policy_provenance: str = "externally_pinned_declaration_not_attested"
    deployment: str = "not_authorized"
    split_disjointness: str = "exact_declared_case_and_query_identities_only"
    resource_measurements: str = "supplied_not_enforced_or_verified"

    def canonical_json(self):
        result = _json(asdict(self))
        if len(result) > MAX_REPORT_BYTES:
            raise CandidateAcceptanceError()
        return result


def _plan(policy, tuning, held_out, labels):
    values = _capture(policy, AcceptancePolicy)
    bounds = ((0, 1000000), (0, 1000000), (1, _MAX_MEASURE), (1, _MAX_MEASURE),
              (1, _MAX_MEASURE), (1, MAX_PAIRS))
    clean_policy = AcceptancePolicy(*(_integer(value, *bound) for value, bound in zip(values, bounds)))
    if any(type(group) is not tuple for group in (tuning, held_out, labels)):
        raise ValueError()
    if (not tuning or not held_out or len(tuning) + len(held_out) > MAX_PAIRS
            or len(labels) != len(tuning) + len(held_out)):
        raise ValueError()
    groups, seen = [], set()
    for supplied in (tuning, held_out):
        clean = []
        for receipt in supplied:
            case, query = _capture(receipt, CaseQueryReceipt)
            item = CaseQueryReceipt(_digest(case), _digest(query))
            if item.identity in seen:
                raise ValueError()
            seen.add(item.identity)
            clean.append(item)
        groups.append(tuple(sorted(clean, key=lambda item: item.identity)))
    if ({item.case_sha256 for item in groups[0]} & {item.case_sha256 for item in groups[1]}
            or {item.query_sha256 for item in groups[0]} & {item.query_sha256 for item in groups[1]}):
        raise ValueError()
    declared_labels = {}
    for label in labels:
        identity, value = _capture(label, Label)
        _digest(identity)
        # Reuse shipped independent binary/unknown label admission only.
        admitted = Label(identity, value)
        if identity not in seen or identity in declared_labels:
            raise ValueError()
        declared_labels[identity] = admitted
    if declared_labels.keys() != seen:
        raise ValueError()
    return AcceptancePlan(clean_policy, *groups,
                          tuple(declared_labels[key] for key in sorted(declared_labels)))


def declare_acceptance_plan(policy, *, tuning, held_out, labels):
    """Trusted outer caller declares policy/supervision independently of variants."""
    return _safe(_plan, policy, tuning, held_out, labels)


def _variant(value, expected):
    identity, observations = _capture(value, VariantObservations)
    _digest(identity)
    if type(observations) is not tuple or len(observations) != len(expected):
        raise ValueError()
    clean = {}
    for observation in observations:
        fields = _capture(observation, ObservedOutcome)
        key, matched, quality, elapsed, tokens, cost, outcome, cancellation, supported, complete = fields
        _digest(key)
        if key not in expected or key in clean:
            raise ValueError()
        # Shipped observation semantics retain unsupported/incomplete/unknown.
        Observation(key, matched, supported, complete)
        for number, maximum in ((quality, 1000000), (elapsed, _MAX_MEASURE),
                                 (tokens, _MAX_MEASURE), (cost, _MAX_MEASURE)):
            if number is not None:
                _integer(number, 0, maximum)
        if (type(outcome) is not str or outcome not in ("completed", "failed", "cancelled", "unknown")
                or type(cancellation) is not str or cancellation not in ("not_requested", "settled", "unresolved", "unknown")):
            raise ValueError()
        clean[key] = ObservedOutcome(*fields)
    return VariantObservations(identity, tuple(clean[key] for key in sorted(clean)))


def _compare(plan, expected_plan_sha256, incumbent, candidate, rollback):
    policy, tuning, held_out, labels = _capture(plan, AcceptancePlan)
    admitted = _plan(policy, tuning, held_out, labels)
    if admitted.identity != _digest(expected_plan_sha256):
        raise ValueError()
    label_map = {label.event_id: label.value for label in admitted.labels}
    incumbent = _variant(incumbent, label_map)
    candidate = _variant(candidate, label_map)
    if incumbent.variant_sha256 == candidate.variant_sha256:
        raise ValueError()
    rollback_id, restore_id, ready = _capture(rollback, RollbackReceipt)
    if (_digest(rollback_id) != incumbent.variant_sha256 or _digest(restore_id) == candidate.variant_sha256
            or ready is not None and type(ready) is not bool):
        raise ValueError()
    policy = admitted.policy
    old = {row.receipt_identity: row for row in incumbent.observations}
    new = {row.receipt_identity: row for row in candidate.observations}
    totals, reasons = [], {}
    for split, receipts in (("tuning", admitted.tuning), ("held_out", admitted.held_out)):
        eligible = rejected = uncertain = unknown_pairs = 0
        for receipt in receipts:
            baseline, proposed, label = old[receipt.identity], new[receipt.identity], label_map[receipt.identity]
            failures, unknown = set(), set()
            if label == "unknown": unknown.add("unknown_label")
            for name, row in (("incumbent", baseline), ("candidate", proposed)):
                if (not row.supported or not row.complete or row.matched is None
                        or any(value is None for value in (row.quality_ppm, row.elapsed_ms, row.tokens, row.cost_microunits))
                        or row.outcome == "unknown" or row.cancellation == "unknown"):
                    unknown.add(name + "_uncertain")
            if baseline.outcome != "completed" or baseline.cancellation == "unresolved":
                unknown.add("incumbent_unsettled_or_not_completed")
            if proposed.outcome in ("failed", "cancelled"):
                failures.add("candidate_not_completed")
            if proposed.cancellation == "unresolved": failures.add("candidate_cancellation_unresolved")
            if label != "unknown" and proposed.matched is not None and proposed.matched != (label == "positive"):
                failures.add("candidate_label_disagreement")
            if proposed.quality_ppm is not None:
                if proposed.quality_ppm < policy.minimum_quality_ppm: failures.add("candidate_quality_below_declared_minimum")
                if baseline.quality_ppm is not None and baseline.quality_ppm - proposed.quality_ppm > policy.maximum_quality_regression_ppm:
                    failures.add("candidate_quality_regression")
            for name, observed, ceiling in (("elapsed", proposed.elapsed_ms, policy.maximum_elapsed_ms),
                    ("tokens", proposed.tokens, policy.maximum_tokens), ("cost", proposed.cost_microunits, policy.maximum_cost_microunits)):
                if observed is not None and observed > ceiling: failures.add("candidate_" + name + "_budget_exceeded")
            for reason in failures | unknown:
                reasons[reason] = reasons.get(reason, 0) + 1
            if unknown: unknown_pairs += 1
            if failures: rejected += 1
            elif unknown: uncertain += 1
            else: eligible += 1
        totals.append(SplitCounts(split, len(receipts), eligible, rejected, uncertain, unknown_pairs))
    if len(admitted.held_out) < policy.minimum_held_out_pairs:
        reasons["insufficient_declared_held_out_pairs"] = 1
    if ready is not True: reasons["rollback_not_declared_ready"] = 1
    if any(row.rejected for row in totals): decision = "reject_on_supplied_metadata"
    elif any(row.uncertain for row in totals) or reasons: decision = "inconclusive"
    else: decision = "eligible_on_supplied_metadata"
    result = CandidateDecision(decision, admitted.identity,
        _hash("omniforge-investigation-policy-v1", asdict(policy)), incumbent.variant_sha256,
        candidate.variant_sha256, _hash("omniforge-observed-variant-v1", asdict(incumbent)),
        _hash("omniforge-observed-variant-v1", asdict(candidate)), restore_id,
        "declared_ready_not_verified" if ready is True else "not_declared_ready",
        tuple(totals), tuple(ReasonCount(key, reasons[key]) for key in sorted(reasons)),
        sum(label.value == "unknown" for label in admitted.labels))
    result.canonical_json()
    return result


def compare_candidate(plan, *, expected_plan_sha256, incumbent, candidate, rollback):
    """Expected plan digest must come independently from trusted caller context.

    Variant inputs carry no labels, thresholds or policy-passed flag. No judge,
    optimization, deployment, certification or measurement operation is performed.
    """
    return _safe(_compare, plan, expected_plan_sha256, incumbent, candidate, rollback)

"""Bounded offline retrieval selection, qualification, and application replay."""

from dataclasses import asdict, dataclass
from hashlib import sha256
import json
import re
from threading import Lock

from infra.investigation import retrieval_tuning as ranking
from packages.contracts.detection.metrics import Label
from packages.contracts.investigation import candidate_acceptance as acceptance


MAX_CANDIDATES = 8
MAX_TOP_K = 16
PPM = 1_000_000


class ReplayError(ValueError):
    """Fixed refusal for invalid replay input, authority, or state."""


def _require(condition):
    if not condition:
        raise ReplayError("Invalid candidate replay input or state.")


def _identity(domain, value):
    payload = json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)
    return sha256(f"omniforge-{domain}-v1\0{payload}".encode("ascii")).hexdigest()


def _digest(value):
    _require(type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value) is not None)
    return value


def _is_association(value):
    return (type(value) is str and re.fullmatch(
        r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}", value,
    ) is not None and value != "00000000-0000-0000-0000-000000000000")


@dataclass(frozen=True, slots=True)
class RetrievalConfig:
    order: str
    top_k: int

    def __post_init__(self):
        _require(type(self.order) is str and self.order in ("association", "hit_count"))
        _require(type(self.top_k) is int and 1 <= self.top_k <= MAX_TOP_K)

    @property
    def identity(self):
        return _identity("offline-retrieval-config", asdict(self))


def _config(value):
    _require(type(value) is RetrievalConfig)
    return RetrievalConfig(value.order, value.top_k)


@dataclass(frozen=True, slots=True)
class ReplayCase:
    query: ranking.DetachedQuery
    relevant: tuple[str, ...] | None  # None is unknown, () is known empty.


@dataclass(frozen=True, slots=True)
class ReplayDataset:
    split: str
    cases: tuple[ReplayCase, ...]


@dataclass(frozen=True, slots=True)
class _Case:
    receipt: acceptance.CaseQueryReceipt
    query: ranking.DetachedQuery
    relevant: tuple[str, ...] | None


def _apply(query, config):
    variant = ranking.INCUMBENT if config.order == "association" else ranking.HIT_COUNT
    applied = ranking.apply_ranking(query, variant, expected_variant_sha256=variant.identity)
    order = applied.ranked_associations
    return applied.query, order[:config.top_k] if applied.query.status == "complete" else order


def _dataset(dataset, split):
    _require(type(dataset) is ReplayDataset and type(dataset.split) is str and dataset.split == split)
    _require(type(dataset.cases) is tuple and 1 <= len(dataset.cases) <= ranking.MAX_QUERIES)
    admitted = {}
    total_matches = 0
    for supplied in dataset.cases:
        _require(type(supplied) is ReplayCase and type(supplied.query) is ranking.DetachedQuery)
        query, _ = _apply(supplied.query, RetrievalConfig("association", 1))
        total_matches += len(query.matches)
        _require(total_matches <= ranking.MAX_TOTAL_MATCHES)
        relevant = supplied.relevant
        if relevant is not None:
            _require(type(relevant) is tuple and len(relevant) <= ranking.MAX_MATCHES_PER_QUERY)
            _require(all(_is_association(item) for item in relevant))
            _require(len(set(relevant)) == len(relevant))
            relevant = tuple(sorted(relevant))
        receipt = acceptance.CaseQueryReceipt(
            _identity("offline-replay-case", query.case_id), query.query_fingerprint,
        )
        _require(receipt.identity not in admitted)
        admitted[receipt.identity] = _Case(receipt, query, relevant)
    cases = tuple(admitted[key] for key in sorted(admitted))
    identity = _identity("offline-replay-dataset", [split, [asdict(case) for case in cases]])
    return cases, identity


def dataset_identity(dataset):
    """Identity for an externally stored split, including judgments and input receipts."""
    _require(type(dataset) is ReplayDataset and type(dataset.split) is str
             and dataset.split in ("tuning", "held_out"))
    return _dataset(dataset, dataset.split)[1]


def _score(case, order):
    if case.query.status != "complete" or case.relevant is None:
        return None
    if not case.relevant:
        return PPM if not order else 0
    return next((PPM // rank for rank, item in enumerate(order, 1) if item in case.relevant), 0)


def _orders(cases, config):
    return tuple(_apply(case.query, config)[1] for case in cases)


def _scores(cases, orders):
    return tuple(_score(case, order) for case, order in zip(cases, orders))


def _deltas(before, after):
    if None in before or None in after:
        return None
    return tuple(right - left for left, right in zip(before, after))


@dataclass(frozen=True, slots=True)
class Selection:
    decision: str
    development_sha256: str
    incumbent_sha256: str
    candidate: RetrievalConfig | None
    candidates_sha256: str
    candidates_evaluated: int


def select_candidate(development, *, expected_development_sha256, incumbent, candidates):
    """Search explicit configurations using only the pinned development split."""
    cases, identity = _dataset(development, "tuning")
    _require(identity == _digest(expected_development_sha256))
    incumbent = _config(incumbent)
    _require(type(candidates) is tuple and 1 <= len(candidates) <= MAX_CANDIDATES)
    configs = tuple(_config(config) for config in candidates)
    variants = {config.identity: config for config in configs}
    _require(len(variants) == len(candidates) and incumbent.identity not in variants)
    before = _scores(cases, _orders(cases, incumbent))
    best, gain = None, 0
    for key in sorted(variants):
        config = variants[key]
        deltas = _deltas(before, _scores(cases, _orders(cases, config)))
        if deltas is not None and min(deltas) >= 0 and sum(deltas) > gain:
            best, gain = config, sum(deltas)
    decision = "incomparable" if None in before else "selected" if best else "no_improvement"
    return Selection(decision, identity, incumbent.identity, best,
                     _identity("offline-search-space", sorted(variants)), len(variants))


@dataclass(frozen=True, slots=True)
class Usage:
    receipt_identity: str
    elapsed_ms: int | None
    tokens: int | None
    cost_microunits: int | None


@dataclass(frozen=True, slots=True)
class UsageReceipt:
    application_revision_sha256: str
    score_manifest_sha256: str
    dataset_sha256: str
    variant_sha256: str
    outputs_sha256: str
    observations: tuple[Usage, ...]


def _outputs_identity(cases, orders):
    return _identity("offline-retrieval-outputs", [
        [case.receipt.identity, case.query.status, list(order)]
        for case, order in zip(cases, orders)
    ])


def _observations(revision, evaluation, config, cases, orders, usage):
    _require(type(usage) is UsageReceipt)
    _require(_digest(usage.application_revision_sha256) == revision.identity
             and _digest(usage.score_manifest_sha256) == evaluation.expected_score_manifest_sha256
             and _digest(usage.dataset_sha256) == evaluation.dataset_sha256
             and _digest(usage.variant_sha256) == config.identity
             and _digest(usage.outputs_sha256) == _outputs_identity(cases, orders))
    _require(type(usage.observations) is tuple and len(usage.observations) == len(cases))
    by_receipt = {}
    for row in usage.observations:
        _require(type(row) is Usage and _digest(row.receipt_identity) not in by_receipt)
        by_receipt[row.receipt_identity] = row
    _require(by_receipt.keys() == {case.receipt.identity for case in cases})
    result = []
    for case, order in zip(cases, orders):
        usage_row = by_receipt[case.receipt.identity]
        score = _score(case, order)
        complete = case.query.status == "complete"
        matched = None if score is None else bool(order) if not case.relevant else score > 0
        result.append(acceptance.ObservedOutcome(
            case.receipt.identity, matched, score, usage_row.elapsed_ms, usage_row.tokens,
            usage_row.cost_microunits, "completed" if complete else "unknown", "not_requested",
            case.query.status != "unsupported", complete,
        ))
    return acceptance.VariantObservations(config.identity, tuple(result))


def _plan(tuning, held_out, policy):
    labels = tuple(Label(case.receipt.identity, "unknown" if case.relevant is None else
                         "positive" if case.relevant else "negative") for case in (*tuning, *held_out))
    return acceptance.declare_acceptance_plan(
        policy, tuning=tuple(case.receipt for case in tuning),
        held_out=tuple(case.receipt for case in held_out), labels=labels,
    )


@dataclass(frozen=True, slots=True)
class EvaluationRun:
    tuning: ReplayDataset
    held_out: ReplayDataset
    policy: acceptance.AcceptancePolicy
    expected_development_sha256: str
    expected_held_out_sha256: str
    expected_score_manifest_sha256: str

    @property
    def dataset_sha256(self):
        return _identity("offline-paired-datasets", [self.expected_development_sha256,
                                                     self.expected_held_out_sha256])

    def _admit(self):
        tuning, tuning_id = _dataset(self.tuning, "tuning")
        held_out, held_out_id = _dataset(self.held_out, "held_out")
        _require(tuning_id == _digest(self.expected_development_sha256)
                 and held_out_id == _digest(self.expected_held_out_sha256))
        # A reused source body cannot become blind by declaring a different case ID.
        _require(not ({match.sha256 for case in tuning for match in case.query.matches}
                      & {match.sha256 for case in held_out for match in case.query.matches}))
        plan = _plan(tuning, held_out, self.policy)
        _require(plan.identity == _digest(self.expected_score_manifest_sha256))
        return tuning, held_out, plan


def declare_score_manifest(tuning, held_out, policy):
    """Use the shipped acceptance plan as the scoring manifest."""
    return _plan(_dataset(tuning, "tuning")[0], _dataset(held_out, "held_out")[0], policy)


@dataclass(frozen=True, slots=True)
class Revision:
    application_sha256: str
    generation: int
    configuration: RetrievalConfig

    @property
    def identity(self):
        return _identity("offline-application-revision", asdict(self))


def apply_revision(revision, dataset, *, expected_revision_sha256, expected_dataset_sha256):
    """Replay a pinned configuration and return only a detached output identity."""
    _require(type(revision) is Revision and revision.identity == _digest(expected_revision_sha256))
    _require(type(dataset) is ReplayDataset and type(dataset.split) is str
             and dataset.split in ("tuning", "held_out"))
    cases, identity = _dataset(dataset, dataset.split)
    _require(identity == _digest(expected_dataset_sha256))
    return _outputs_identity(cases, _orders(cases, _config(revision.configuration)))


def usage_receipt(revision, evaluation, config, observations):
    """Bind separately observed fixture usage to exact paired outputs and revision."""
    _require(type(evaluation) is EvaluationRun and type(revision) is Revision)
    tuning, held_out, plan = evaluation._admit()
    cases = (*tuning, *held_out)
    config = _config(config)
    return UsageReceipt(revision.identity, plan.identity, evaluation.dataset_sha256, config.identity,
                        _outputs_identity(cases, _orders(cases, config)), observations)


@dataclass(frozen=True, slots=True)
class Qualification:
    decision: str
    revision_sha256: str
    development_sha256: str
    held_out_sha256: str
    search_space_sha256: str
    comparison: acceptance.CandidateDecision

    @property
    def identity(self):
        return _identity("offline-candidate-qualification", asdict(self))


@dataclass(frozen=True, slots=True)
class Promotion:
    revision: Revision
    rollback_sha256: str


class ReplayApplication:
    """In-memory replay with separate trusted evaluator and operator capabilities."""

    def __init__(self, application_sha256, incumbent, *, evaluator, operator):
        _require(type(evaluator) is object and type(operator) is object and evaluator is not operator)
        self._evaluator = evaluator
        self._operator = operator
        self._lock = Lock()
        self._revision = Revision(_digest(application_sha256), 0, _config(incumbent))
        self._staged = None
        self._prior = None

    @property
    def revision(self):
        with self._lock:
            return self._revision

    def qualify(self, evaluation, *, evaluator, expected_revision_sha256, candidates,
                incumbent_usage, candidate_usage):
        _require(evaluator is self._evaluator and type(evaluation) is EvaluationRun)
        revision = self.revision
        _require(revision.identity == _digest(expected_revision_sha256))
        selection = select_candidate(
            evaluation.tuning, expected_development_sha256=evaluation.expected_development_sha256,
            incumbent=revision.configuration, candidates=candidates,
        )
        if selection.candidate is None:
            with self._lock:
                _require(self._revision == revision)
                self._staged = None
            return selection
        tuning, held_out, plan = evaluation._admit()
        cases = (*tuning, *held_out)
        old, new = revision.configuration, selection.candidate
        before, after = _orders(cases, old), _orders(cases, new)
        prior_outputs = _outputs_identity(cases, before)
        _require(_outputs_identity(cases, _orders(cases, old)) == prior_outputs)
        restore = _identity("offline-restore-receipt", [revision.identity, new.identity, prior_outputs])
        comparison = acceptance.compare_candidate(
            plan, expected_plan_sha256=evaluation.expected_score_manifest_sha256,
            incumbent=_observations(revision, evaluation, old, cases, before, incumbent_usage),
            candidate=_observations(revision, evaluation, new, cases, after, candidate_usage),
            rollback=acceptance.RollbackReceipt(old.identity, restore, True),
        )
        decision = comparison.decision
        if decision == "eligible_on_supplied_metadata":
            deltas = _deltas(_scores(held_out, before[len(tuning):]), _scores(held_out, after[len(tuning):]))
            _require(deltas is not None)
            if min(deltas) < 0:
                decision = "held_out_regression"
            elif max(deltas) == 0:
                decision = "no_improvement"
            else:
                decision = "qualified_offline"
        qualification = Qualification(decision, revision.identity, selection.development_sha256,
                                      evaluation.expected_held_out_sha256, selection.candidates_sha256, comparison)
        with self._lock:
            _require(self._revision == revision)
            self._staged = (qualification, new) if decision == "qualified_offline" else None
        return qualification

    def promote(self, *, operator, expected_revision_sha256, expected_qualification_sha256):
        _require(operator is self._operator)
        with self._lock:
            current = self._revision
            _require(current.identity == _digest(expected_revision_sha256) and self._staged is not None)
            qualification, config = self._staged
            _require(qualification.identity == _digest(expected_qualification_sha256)
                     and qualification.revision_sha256 == current.identity)
            next_revision = Revision(current.application_sha256, current.generation + 1, config)
            receipt = _identity("offline-promotion-rollback", [
                next_revision.identity, current.identity, qualification.comparison.restore_receipt_sha256,
            ])
            self._prior = (current, receipt)
            self._revision = next_revision
            self._staged = None
            return Promotion(next_revision, receipt)

    def rollback(self, *, operator, expected_revision_sha256, expected_rollback_sha256):
        _require(operator is self._operator)
        with self._lock:
            current = self._revision
            _require(current.identity == _digest(expected_revision_sha256) and self._prior is not None)
            prior, receipt = self._prior
            _require(receipt == _digest(expected_rollback_sha256))
            self._revision = Revision(current.application_sha256, current.generation + 1, prior.configuration)
            self._prior = None
            self._staged = None
            return self._revision

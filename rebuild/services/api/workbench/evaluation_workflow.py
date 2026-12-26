"""Paired local suggestion ordering with an independent answer key and fixed challenger slate."""
from dataclasses import asdict
from hashlib import sha256
import re
from sys import getsizeof
from time import perf_counter_ns

from packages.contracts.detection import metrics
from packages.contracts.investigation import candidate_acceptance as acceptance
from services.api.defense.engine_inputs import digest, encoded
from . import evaluation_fixtures as fixtures

SCOPES = ("documents", "tasks", "detection")
BASE = "exact-v1"
CANDIDATES = ("lexical-v1", "regression-v1")
VERSIONS = (BASE, *CANDIDATES)
SCORER = "first-cited-choice-v1"
LIMITS = "Only the selected case suggestion list changes. No index, evidence, alert or task is changed."
POLICY = acceptance.AcceptancePolicy(1000000, 0, 1500, 1, 1, 4)
MAX_MEMORY = 1 << 20


class EvaluationError(ValueError):
    def __init__(self, code):
        self.code = code
        super().__init__("This local comparison could not be verified.")


def require(ok, code="invalid_evaluation"):
    if not ok:
        raise EvaluationError(code)


def _words(value):
    return re.findall(r"\w+", value.casefold())


def rank(version, query, choices):
    """Closed lexical alternatives. No answer, split, origin or previous score is visible here."""
    require(type(query) is str and len(query) <= 256 and query.strip() and "\0" not in query
            and len(query.encode()) <= 256)
    require(type(choices) in (tuple, list) and len(choices) <= 128
            and all(type(c) is str and 0 < len(c) <= 1536 and "\0" not in c and len(c.encode()) <= 1536
                    for c in choices))
    require(sum(len(c.encode()) for c in choices) <= 65536)
    if version == BASE:
        return [i for i, value in enumerate(choices) if query in value]
    if version == "regression-v1":
        return [i for i, value in enumerate(choices) if query == value]
    require(version == "lexical-v1")
    terms = set(_words(query))
    if not terms:
        return []
    hits = []
    for i, value in enumerate(choices):
        words = _words(value)
        if terms <= set(words):
            hits.append((len(words), i))
    return [index for _, index in sorted(hits)]


def _split(tuning, held_out):
    """Reject origin reuse and renamed duplicates of the input or query before tuning."""
    require(tuning and held_out and len(tuning) + len(held_out) <= acceptance.MAX_PAIRS, "pair_limit")
    seen = set()
    for example in (*tuning, *held_out):
        keys = {("origin", example.origin), ("query", digest(sorted(_words(example.query))))}
        keys.update(("choice", digest(_words(c))) for c in example.choices)
        require(not seen.intersection(keys), "contaminated_cohort")
        seen.update(keys)


def _receipt(example):
    return acceptance.CaseQueryReceipt(digest([fixtures.VERSION, example.origin]), digest(_words(example.query)))


def _time():
    try:
        return perf_counter_ns()
    except (OSError, RuntimeError):
        return None


def _measure(example, order, before, after):
    elapsed = (after - before + 999) // 1000 if before is not None and after is not None and after >= before else None
    # Local Python input and result objects only. No process-wide tracing or peak-memory claim.
    try:
        memory = sum(getsizeof(x) for x in (example.query, example.choices, *example.choices, order, *order))
    except TypeError:
        memory = None
    return dict(latency_us=elapsed, retained_bytes=memory)


def _readings(saved, total):
    require(type(saved) is dict and saved.keys() == set(VERSIONS))
    for values in saved.values():
        require(type(values) is list and len(values) == total)
        for observation in values:
            require(type(observation) is dict and observation.keys() == {"latency_us", "retained_bytes"})
            for key, value in observation.items():
                require(value is None or type(value) is int and (key != "retained_bytes" or value > 0)
                        and 0 <= value <= 10**12)


def _evaluate(scope, split, examples, supplied, start):
    answers = fixtures.answers(scope, split)
    require(len(answers) == len(examples), "missing_labels")
    scores, measures, observations = {}, {}, {}
    receipts = tuple(_receipt(e) for e in examples)
    labels = []
    for receipt, expected, example in zip(receipts, answers, examples):
        require(expected is None or type(expected) is int and -1 <= expected < len(example.choices), "invalid_label")
        labels.append(metrics.Label(receipt.identity, "unknown" if expected is None else
                                    "negative" if expected == -1 else "positive"))
    for version in VERSIONS:
        results, quality, readings, outcomes = [], [], [], []
        tp = fp = tn = fn = correct_citations = cited = 0
        for index, (example, expected, receipt) in enumerate(zip(examples, answers, receipts)):
            before = _time() if supplied is None else None
            order = rank(version, example.query, example.choices)
            measure = (_measure(example, order, before, _time()) if supplied is None
                       else supplied[version][start + index])
            readings.append(measure)
            hit = order[0] if order else -1
            correct = None if expected is None else hit == expected
            citation = None
            if order:
                raw = example.choices[hit].encode()
                citation = dict(origin=example.origin, choice=hit, start_byte=0, end_byte=len(raw),
                                passage_sha256=sha256(raw).hexdigest())
            if expected is not None:
                tp += bool(order) and expected >= 0
                fp += bool(order) and expected < 0
                tn += not order and expected < 0
                fn += not order and expected >= 0
                cited += bool(order)
                correct_citations += bool(order) and correct
            results.append(dict(input_sha256=receipt.identity, citation=citation, correct=correct))
            quality.append(correct)
            elapsed = measure["latency_us"]
            outcomes.append(acceptance.ObservedOutcome(receipt.identity, bool(order),
                None if correct is None else int(correct) * 1000000, (elapsed + 999) // 1000 if elapsed is not None else None,
                0, 0, "completed", "not_requested"))
        scores[version] = dict(total=len(examples), correct=quality.count(True), unknown=quality.count(None),
            evaluated=len(examples) - quality.count(None), tp=tp, fp=fp, tn=tn, fn=fn,
            citation_fidelity=dict(correct=correct_citations, assessed=cited), pairs=results)
        measures[version], observations[version] = readings, tuple(outcomes)
    return scores, measures, observations, receipts, tuple(labels), digest([fixtures.ANSWERS, split, answers])


def _winner(tuning):
    baseline = tuning[BASE]
    eligible = [v for v in CANDIDATES if tuning[v]["unknown"] == 0 and baseline["unknown"] == 0
                and tuning[v]["correct"] > baseline["correct"]
                and all(not a["correct"] or b["correct"] for a, b in zip(baseline["pairs"], tuning[v]["pairs"]))]
    return max(eligible, key=lambda v: tuning[v]["correct"], default=None)


def experiment(scope, *, preview=False, saved=None):
    require(scope in SCOPES)
    development, held = fixtures.origins(scope)
    _split(development, held)
    if saved is not None:
        _readings(saved, len(development) + len(held))
    tuning, measures, old, tuned, labels, tuning_pin = _evaluate(scope, "tuning", development, saved, 0)
    selected = _winner(tuning)
    data = dict(scope=scope, baseline=BASE, selected=selected, tuning=tuning, limits=LIMITS,
        versions=dict(input=fixtures.VERSION, answers=fixtures.ANSWERS, scorer=SCORER,
                      policy="strict-paired-v1", budget="local-suggestions-v1"),
        budget=dict(max_pairs=acceptance.MAX_PAIRS, elapsed_ms=POLICY.maximum_elapsed_ms,
                    retained_bytes=MAX_MEMORY, model_tokens=0, paid_cost=0),
        policy="Strict gain on each split, no regressed pairs, complete measurements and reversible selection")
    if preview:
        return dict(data, stage="tuning", measurements=measures)
    # Held-out answers are read only after the tuning choice and candidate slate are fixed.
    scores, extra, new, held_receipts, held_labels, held_pin = _evaluate(
        scope, "held_out", held, saved, len(development))
    plan = acceptance.declare_acceptance_plan(POLICY, tuning=tuned, held_out=held_receipts,
                                               labels=labels + held_labels)
    variants = {}
    for version in VERSIONS:
        measures[version].extend(extra[version])
        variants[version] = acceptance.VariantObservations(digest([SCORER, version]), old[version] + new[version])
    restore = acceptance.RollbackReceipt(variants[BASE].variant_sha256, digest([scope, BASE, "restore-v1"]), True)
    candidates = {}
    for version in CANDIDATES:
        result = acceptance.compare_candidate(plan, expected_plan_sha256=plan.identity,
            incumbent=variants[BASE], candidate=variants[version], rollback=restore)
        reasons = [r.reason for r in result.reason_counts]
        if selected != version:
            reasons.append("not_selected_on_tuning")
        if scores[version]["correct"] <= scores[BASE]["correct"]:
            reasons.append("no_held_out_gain")
        for name in (BASE, version):
            rows = measures[name]
            if any(None in item.values() for item in rows):
                reasons.append("missing_measurement")
            if any((item["retained_bytes"] or 0) > MAX_MEMORY for item in rows):
                reasons.append("memory_budget")
            if any((item["latency_us"] or 0) > POLICY.maximum_elapsed_ms * 1000 for item in rows):
                reasons.append("latency_budget")
        eligible = not reasons and result.decision == "eligible_on_supplied_metadata"
        candidates[version] = dict(eligible=eligible, decision="eligible" if eligible else
            "inconclusive" if result.decision == "inconclusive" else "rejected", reasons=sorted(set(reasons)))
    return dict(data, stage="paired", held_out=scores, candidates=candidates, measurements=measures,
        input_sha256=digest([asdict(e) for e in (*development, *held)]), plan_sha256=plan.identity,
        answers_sha256=digest([tuning_pin, held_pin]),
        resource_basis="Local suggestion ranking only. Retained Python inputs and output, peak memory unmeasured.",
        cost_basis="Offline, zero model calls and zero paid usage. Local electricity and hardware costs unmeasured.")

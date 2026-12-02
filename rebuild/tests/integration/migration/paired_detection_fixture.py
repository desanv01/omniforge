"""Six invented legacy-evaluator/new-metrics interoperability fixtures, no I/O."""
from dataclasses import asdict
import hashlib
import json

from packages.contracts.detection import metrics, comparison

LEGACY_SHA256 = "43da284c7fe7f8ffe41aeb345027f7bf253c75fe0b1d8700eda351677d1d59e6"
METRICS_SHA256 = "de5382100892a821edff8561150b69174069f2a3c7089a399a32c882a0909457"
COMPARISON_SHA256 = "0833b640f4f319f7e173aa81e7cb963311b1e7ebf5f773c3ec2ae142a7c2c58d"
HARNESS_SHA256 = "a468b820f1ab65f394915085e968b35c1094b266b0ce3427dfe05415e14f9beb"
HARNESS_TEMPLATE = "tests/integration/migration/paired_detection_legacy_main.go.txt"
SCRATCH_HARNESS = "main.go"
MAX_REQUEST = 65536
MAX_RESULT = 131072
NAMES = ("counts", "zero_denominator", "unknown_classes", "id_overlap", "content_overlap", "no_timing")


class PairError(ValueError):
    def __init__(self):
        super().__init__("Paired synthetic detection input or result refused.")


def require(value):
    if not value:
        raise PairError()


def wire(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("ascii")


def _event(ident, label, path=None):
    fields = {"sample": ident}
    if path is not None:
        fields["path"] = path
    return {"event_id": ident, "label": label, "fields": fields}


def cases():
    baseline = {"name": "baseline", "any": [{"all": [{"field": "path", "op": "equals", "value": "/hit", "case_sensitive": True}]}]}
    candidate = {"name": "candidate", "any": [{"all": [{"field": "path", "op": "contains", "value": "hit", "case_sensitive": True}]}]}
    populations = (
        (_event("a", "attack", "/hit"), _event("b", "attack", "/almost-hit"),
         _event("c", "benign", "/hit"), _event("d", "benign", "/none")),
        (_event("a", "benign", "/none"), _event("b", "benign", "/other")),
        (_event("a", "attack", "/hit"), _event("b", "attack"),
         _event("c", "benign", "/hit"), _event("d", "benign")),
        (_event("tune", "attack", "/hit"),),
        ({"event_id": "renamed", "label": "benign", "fields": {"sample": "tune", "path": "/tuning"}},),
        (_event("a", "attack", "/hit"), _event("b", "benign", "/none")),
    )
    output = []
    for name, population in zip(NAMES, populations):
        tuning = (_event("tune", "benign", "/tuning"),)
        value = {"scenario": "Invented paired core " + name, "baseline_rule": baseline,
                 "candidate_rule": candidate, "tuning_logs": b"\n".join(wire(x) for x in tuning).decode(),
                 "evaluation_logs": b"\n".join(wire(x) for x in population).decode(),
                 "timestamp_provenance_confirmed": False}
        output.append({"name": name, "input": value})
    require(len(output) == 6 and all(len(x) <= 8 for x in populations))
    require(len(wire(output)) <= MAX_REQUEST)
    return output


def request_bytes():
    return wire(cases())


def _dataset(case, split):
    key = "tuning_logs" if split == "tuning" else "evaluation_logs"
    events = tuple(json.loads(line) for line in case["input"][key].splitlines())
    dataset = metrics.Dataset("paired-" + case["name"] + "-" + split, split,
        tuple(metrics.Event.from_features(e["event_id"], e["fields"]) for e in events),
        tuple(metrics.Label(e["event_id"], "positive" if e["label"] == "attack" else "negative") for e in events))
    return events, dataset


EXPECTED = {
    "counts": (("match", "no_match", "match", "no_match"), ("match", "match", "match", "no_match"), (1, 1, 1, 1), (2, 1, 1, 0)),
    "zero_denominator": (("no_match", "no_match"), ("no_match", "no_match"), (0, 0, 2, 0), (0, 0, 2, 0)),
    "unknown_classes": (("match", "unknown", "match", "unknown"), ("match", "unknown", "match", "unknown"), (1, 1, 0, 0), (1, 1, 0, 0)),
    "no_timing": (("match", "no_match"), ("match", "no_match"), (1, 0, 1, 0), (1, 0, 1, 0)),
}


def _pairs(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result)
        result[key] = value
    return result


def reconcile(raw):
    """Actual new contracts consume explicitly mapped actual old predictions.

    Independent hard-coded predictions/counts prevent tautological forwarding.
    No new rule evaluator is implemented or implied.
    """
    failed = False
    try:
        require(type(raw) is bytes and len(raw) <= MAX_RESULT)
        observed = json.loads(raw, object_pairs_hook=_pairs,
                              parse_constant=lambda _: require(False))
        require(type(observed) is list and len(observed) == 6)
        reports = []
        for case, old in zip(cases(), observed):
            name = case["name"]
            require(type(old) is dict and set(old) == {"name", "status", "result"} and old["name"] == name)
            events, dataset = _dataset(case, "held_out")
            _, tuning = _dataset(case, "tuning")
            new_split = "admitted"
            try:
                metrics.validate_splits(tuning, dataset)
            except metrics.MetricsError:
                new_split = "refused"
            if name in ("id_overlap", "content_overlap"):
                require(old["status"] == "refused" and old["result"] is None)
                require(new_split == ("refused" if name == "id_overlap" else "admitted"))
                reports.append({"name": name, "old": "refused", "new_split": new_split,
                                "disposition": "shared_refusal" if name == "id_overlap" else "documented_content_overlap_difference"})
                continue
            require(new_split == "admitted" and old["status"] == "evaluated")
            result = old["result"]
            require(type(result) is dict and result["engine"] == "aegis-exact-contains-v1"
                    and result["scope"] == "offline_labeled_rule_evaluation")
            evidence = result["evidence"]
            require(type(evidence) is list and len(evidence) == len(events))
            for e, item in zip(events, evidence):
                require(item["event_id"] == e["event_id"] and item["label"] == e["label"])
            sides, new_inputs = [], []
            for side, wanted, counts in zip(("baseline", "candidate"), EXPECTED[name][:2], EXPECTED[name][2:]):
                predictions = tuple(item[side] for item in evidence)
                require(predictions == wanted)
                observations = tuple(metrics.Observation(e["event_id"],
                    True if state == "match" else False if state == "no_match" else None,
                    True, state != "unknown") for e, state in zip(events, predictions))
                evaluated = metrics.evaluate(dataset, observations, mapping_version="legacy-label-prediction-v1",
                                             rule_version="legacy-" + side)
                require((evaluated.tp, evaluated.fp, evaluated.tn, evaluated.fn) == counts)
                old_metrics = result["evaluation_comparison"][side]
                require(all(type(old_metrics[k]) is int and old_metrics[k] >= 0
                            for k in ("tp", "fp", "tn", "fn", "unknown_attack", "unknown_benign", "timed_detections")))
                require(tuple(old_metrics[k] for k in ("tp", "fp", "tn", "fn")) == counts)
                unknown_attack = sum(e["label"] == "attack" and state == "unknown" for e, state in zip(events, predictions))
                unknown_benign = sum(e["label"] == "benign" and state == "unknown" for e, state in zip(events, predictions))
                require(old_metrics["unknown_attack"] == unknown_attack and old_metrics["unknown_benign"] == unknown_benign)
                require(evaluated.coverage.incomplete == unknown_attack + unknown_benign)
                require(old_metrics["mttd_seconds"] is None and old_metrics["timed_detections"] == 0)
                require(old_metrics["precision"] == evaluated.precision)
                if name == "unknown_classes":
                    require(old_metrics["recall"] is None and old_metrics["false_positive_rate"] is None
                            and evaluated.recall == 1.0 and evaluated.fpr == 1.0 and old_metrics["accuracy"] is None)
                else:
                    require(old_metrics["recall"] == evaluated.recall and old_metrics["false_positive_rate"] == evaluated.fpr)
                sides.append({"side": side, "counts": counts, "old_recall": old_metrics["recall"],
                              "new_subset_recall": evaluated.recall, "old_fpr": old_metrics["false_positive_rate"],
                              "new_subset_fpr": evaluated.fpr, "coverage": asdict(evaluated.coverage)})
                new_inputs.append(comparison.ComparisonInput(dataset, observations, "legacy-" + side,
                    comparison.Scope("legacy-label-prediction-v1", "aegis-exact-contains-v1", "copied-legacy-go")))
            paired = comparison.compare(*new_inputs)
            reports.append({"name": name, "sides": sides, "new_comparison_key": paired.cache_key,
                "old_result_sha256": hashlib.sha256(wire(result)).hexdigest(),
                "disposition": "documented_unknown_rate_difference" if name == "unknown_classes" else "common_metrics_match"})
        return {"schema_version": 1, "fixture_sha256": hashlib.sha256(request_bytes()).hexdigest(),
                "cases": reports, "new_predictions": "mapped_from_actual_legacy_evidence",
                "independent_new_rule_execution": False, "whole_journey": "not_attested", "cutover": "not_attested"}
    except Exception:
        failed = True
    if failed:
        raise PairError()

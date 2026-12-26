"""Deterministic comparison of two supplied rules against the same verified bytes.

The caller owns authorization, original custody and release. This module never
opens a path, acquires a source, changes a rule or attests to blind evaluation.
"""
from __future__ import annotations

from dataclasses import replace
from hashlib import sha256
import unicodedata

from packages.contracts.detection import comparison, metrics
from .engine_inputs import (
    MAX_BYTES, MAX_ROWS, EngineError, Record, digest, encoded, instant_utc, overlap_keys,
    records, validate_options, validate_rule,
)

ENGINE = "omniforge-exact-contains-v1"
_BACKEND = "python-unicode-" + unicodedata.unidata_version
_LABELS = {"attack": "positive", "benign": "negative", "unknown": "unknown", "disputed": "unknown"}
_MATCHES = {"match": True, "no_match": False, "unknown": None}
_RATES = ("precision", "recall", "false_positive_rate", "accuracy")
_COUNTS = ("tp", "fp", "tn", "fn")


def _lower(value: str) -> str:
    # Go strings.ToLower uses a simple mapping per rune. Whole-string Python
    # lower introduces final sigma, and U+0130 has a two-scalar full mapping.
    if value.isascii():
        return value.lower()
    return "".join(c.lower()[0] for c in value)


def _compile(rule: dict) -> tuple:
    return tuple(tuple((clause["field"], clause["op"], clause["case_sensitive"],
                        clause["value"] if clause["case_sensitive"] else _lower(clause["value"]))
                       for clause in branch["all"]) for branch in rule["any"])


def _match(fields: dict, branches: tuple) -> tuple[str, list[str]]:
    unknown = False
    missing = set()
    lowered = {}
    for branch in branches:
        failed = incomplete = False
        for field, op, sensitive, expected in branch:
            if field not in fields:
                incomplete = True
                missing.add(field)
                continue
            value = fields[field]
            if not sensitive:
                if field not in lowered:
                    lowered[field] = _lower(value)
                value = lowered[field]
            hit = value == expected if op == "equals" else expected in value
            if not hit:
                failed = True
        if not failed:
            if not incomplete:
                return "match", []
            unknown = True
    return ("unknown", sorted(missing)) if unknown else ("no_match", [])


def _selection(items: list[Record], options: dict):
    if not items:
        raise EngineError("empty_source")
    if options["field_map"].keys() - {key for item in items for key in item.fields}:
        raise EngineError("invalid_mapping")
    unique = {}
    selected, excluded = [], []
    counts = dict.fromkeys(("duplicates", "missing_time", "out_of_window", "without_timestamp",
                           "unlabelled", "disputed", "clock_disagreement", "late",
                           "rejected", "conflicting"), 0)
    for item in items:
        reason = item.exclusion
        if item.event_id in unique:
            if item.locator["sha256"] != unique[item.event_id]:
                raise EngineError("event_conflict")
            reason = "duplicate"
        else:
            unique[item.event_id] = item.locator["sha256"]
        if reason:
            excluded.append({"event_id": item.event_id, **item.locator, "reason": reason})
            counts["duplicates" if reason == "duplicate" else reason] += 1
            continue
        selected.append(item)
        counts["unlabelled"] += item.label == "unknown"
        counts["disputed"] += item.label == "disputed"
        times = item.times
        counts["without_timestamp"] += "occurred_at" not in times
        if "occurred_at" in times and "ingested_at" in times:
            # Canonical UTC strings have a fixed width including nanoseconds.
            counts["clock_disagreement"] += times["ingested_at"]["utc"] < times["occurred_at"]["utc"]
            if "end" in options:
                counts["late"] += instant_utc(times["ingested_at"]["original"]) > instant_utc(options["end"])
    return selected, excluded, {"total": len(items), "accepted": len(selected), **counts}


def _ratio(numerator, denominator):
    return numerator / denominator if denominator else None


def _summary(rows: list, side: str, evaluation: metrics.Evaluation) -> dict:
    tp, fp, tn, fn = evaluation.tp, evaluation.fp, evaluation.tn, evaluation.fn
    scored = evaluation.coverage.evaluated
    unlabelled = evaluation.coverage.unknown_labels
    missing = [row["label"] for row in rows if row[side] == "unknown"]
    ua, ub = missing.count("attack"), missing.count("benign")
    subset = {"precision": evaluation.precision, "recall": evaluation.recall,
              "false_positive_rate": evaluation.fpr, "accuracy": _ratio(tp + tn, scored)}
    # Full rates require every potentially relevant decision and label. A
    # missing benign decision alone need not invalidate recall (or vice versa).
    rates = {
        "precision": None if ua or ub or unlabelled else subset["precision"],
        "recall": None if ua or unlabelled else subset["recall"],
        "false_positive_rate": None if ub or unlabelled else subset["false_positive_rate"],
        "accuracy": None if ua or ub or unlabelled else subset["accuracy"],
    }
    return {"tp": tp, "fp": fp, "tn": tn, "fn": fn,
            "unknown_attack": ua, "unknown_benign": ub, "unlabelled": unlabelled,
            "scored": scored, "total": len(rows), "coverage": _ratio(scored, len(rows)),
            "unknown_rate": _ratio(len(missing), len(rows)),
            "denominators": {"precision": tp + fp, "recall": tp + fn,
                             "false_positive_rate": fp + tn, "accuracy": scored},
            **rates, "subset": subset}


def _delta(left: dict, right: dict) -> dict:
    return {name: right[name] - left[name] if left[name] is not None and right[name] is not None else None
            for name in _COUNTS + _RATES}


def _pair(dataset, rows, scope, baseline_pin, candidate_pin):
    def side(name, pin):
        observed = tuple(metrics.Observation(row["event_id"], _MATCHES[row[name]]) for row in rows)
        return comparison.ComparisonInput(dataset, observed, pin, scope)

    results = comparison.compare(side("baseline", baseline_pin), side("candidate", candidate_pin))
    left = _summary(rows, "baseline", results.baseline.evaluation)
    right = _summary(rows, "candidate", results.candidate.evaluation)
    comparable = results.same_evaluable_population and results.common_evaluable_count > 0
    return {"baseline": left, "candidate": right, "comparable": comparable,
            "same_eligibility": results.same_evaluable_population,
            "paired": results.common_evaluable_count, "delta": _delta(left, right) if comparable else None,
            "comparison_sha256": results.cache_key}


def _score(items, options, split, source_sha, split_sha, scope, baseline, candidate):
    selected, excluded, quality = _selection(items, options)
    rows, events, labels = [], [], []
    rules = _compile(baseline), _compile(candidate)
    output_bytes = 0
    for item in selected:
        events.append(metrics.Event.from_features(item.event_id, item.fields))
        labels.append(metrics.Label(item.event_id, _LABELS[item.label]))
        left, missing_left = _match(item.fields, rules[0])
        right, missing_right = _match(item.fields, rules[1])
        row = {"event_id": item.event_id, "label": item.label, **item.locator,
               "baseline": left, "candidate": right, "changed": left != right,
               "baseline_missing": missing_left, "candidate_missing": missing_right,
               "times": item.times, "paired": item.label in ("attack", "benign")
               and "unknown" not in (left, right)}
        output_bytes += len(encoded(row))
        if output_bytes > MAX_BYTES:
            raise EngineError("result_too_large", 413)
        rows.append(row)
    label_revision = digest([[row["event_id"], row["label"]] for row in rows])
    version = digest(["defense-dataset-v1", source_sha, scope.mapping_version, label_revision, split, split_sha])
    dataset = metrics.Dataset(version, split, tuple(events), tuple(labels))
    pins = digest(baseline), digest(candidate)
    result = _pair(dataset, rows, scope, *pins)
    paired = [row for row in rows if row["paired"]]
    ids = {row["event_id"] for row in paired}
    intersection = metrics.Dataset(
        digest(["intersection-v1", version, sorted(ids)]), split,
        tuple(event for event in events if event.event_id in ids),
        tuple(label for label in labels if label.event_id in ids),
    )
    return {**result, "source_sha256": source_sha, "dataset_sha256": dataset.fingerprint,
            "label_revision_sha256": label_revision, "total": len(rows),
            "quality": quality, "rows": rows, "excluded": excluded,
            "intersection": {**_pair(intersection, paired, scope, *pins), "dropped": len(rows) - len(ids)}}


def _warnings(result: dict) -> list[str]:
    warnings = ["offline_only", "labels_supplied", "blind_status_unverified"]
    quality = result["quality"]
    checks = {
        "no_tuning_set": result["tuning"]["status"] == "absent",
        "unlabelled": quality["unlabelled"],
        "disputed_labels": quality["disputed"],
        "unequal_eligibility": not result["same_eligibility"],
        "unknown_matches": any("unknown" in (r["baseline"], r["candidate"]) for r in result["rows"]),
        "no_positive_labels": not any(r["label"] == "attack" for r in result["rows"]),
        "no_negative_labels": not any(r["label"] == "benign" for r in result["rows"]),
        "empty_selection": not result["total"],
        "duplicate_events": quality["duplicates"],
        "missing_time": quality["missing_time"],
        "out_of_window": quality["out_of_window"],
        "clock_disagreement": quality["clock_disagreement"],
        "late_arrival": quality["late"],
    }
    return warnings + [name for name, present in checks.items() if present]


def compare(original: bytes, baseline: dict, candidate: dict, *,
            options: dict | None = None, tuning: bytes | None = None,
            labels: dict[str, str] | None = None) -> dict:
    """Compare supplied evaluation bytes, optionally rejecting tuning-set leakage.

    Malformed or conflicting input refuses the entire comparison. Missing fields
    yield per-rule unknowns. Missing times are excluded only in a bounded window.
    No supplied label, split, event ID, group or timestamp is a rule feature.
    """
    if type(original) is not bytes or tuning is not None and type(tuning) is not bytes:
        raise EngineError("invalid_source")
    if len(original) + len(tuning or b"") > MAX_BYTES:
        raise EngineError("source_too_large", 413)
    baseline, candidate = validate_rule(baseline), validate_rule(candidate)
    options = validate_options(options)
    mapping = digest(["defense-map-v1", options])
    scope = comparison.Scope(mapping, ENGINE, _BACKEND)
    items = records(original, options)
    if labels is not None:
        selected, _, _ = _selection(items, options)
        eligible = {row.event_id for row in selected}
        if (type(labels) is not dict or len(labels) > len(eligible) or
                any(type(k) is not str or type(v) is not str or k not in eligible or v not in _LABELS
                    for k, v in labels.items())):
            raise EngineError("label_source_mismatch")
        # Corrections affect evaluation labels only. The original bytes, split
        # overlap checks, mapping, rule features and tuning rows are unchanged.
        items = [replace(row, label=labels.get(row.event_id, row.label)) for row in items]
    trial = records(tuning, options) if tuning is not None else None
    source_sha = sha256(original).hexdigest()
    tuning_sha = sha256(tuning).hexdigest() if tuning is not None else None
    split_sha = digest(["defense-split-v1", "event", source_sha, tuning_sha, mapping])
    if trial is not None:
        if len(items) + len(trial) > MAX_ROWS:
            raise EngineError("too_many_events", 413)
        # Even copies outside the selected window invalidate an independence claim.
        if overlap_keys(items) & overlap_keys(trial):
            raise EngineError("split_overlap")
    tuning_result = {"status": "absent", "total": 0, "source_sha256": None,
                     "baseline": None, "candidate": None, "quality": None}
    try:
        if trial is not None:
            trial_score = _score(trial, options, "tuning", tuning_sha, split_sha,
                                 scope, baseline, candidate)
            tuning_result = {"status": "separate", **{k: v for k, v in trial_score.items()
                                                    if k not in ("rows", "excluded", "intersection")}}
        scored = _score(items, options, "held_out", source_sha, split_sha, scope, baseline, candidate)
    except metrics.MetricsError:
        scored = None
    if scored is None:
        raise EngineError("projection_too_large", 413)
    result = {"engine": ENGINE, "backend": _BACKEND, "mapping_sha256": mapping, "split_sha256": split_sha,
              "baseline_rule_sha256": digest(baseline), "candidate_rule_sha256": digest(candidate),
              "tuning": tuning_result, **scored}
    result["warnings"] = _warnings(result)
    result["result_sha256"] = digest(["defense-comparison-v1", result])
    if len(encoded(result)) > MAX_BYTES:
        raise EngineError("result_too_large", 413)
    return result

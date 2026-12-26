"""Local, typed analysis over supplied originals. No source or query execution.

The caller owns case authorization, source and mapping revision custody, and
retention of the independent receipt. Only an explicit group field releases
bounded feature values. Normal preview rows contain no labels or field values.
"""
from __future__ import annotations

from collections import Counter
from hashlib import sha256

from .engine import ENGINE, _BACKEND, _compile, _match
from .engine_inputs import (
    MAX_BYTES, MAX_ROWS, EngineError, Record, _field, _object, digest, encoded,
    inspect_records, instant_utc, validate_options, validate_rule,
)
from .analysis_rules import numeric_preview, suggest, sysmon_query_proof


__all__ = ["preview", "replay", "unknowns", "reference_projection", "numeric_preview", "suggest"]

_LIMITS = {"max_bytes": MAX_BYTES, "max_rows": MAX_ROWS, "max_fields": 64, "max_filters": 12,
           "max_returned": 100, "max_groups": 32, "max_group_bytes": 128, "max_buckets": 100}
_SCHEMA = "omniforge.local-source-preview.v1"
_POLICY = digest([_SCHEMA, ENGINE, _BACKEND, _LIMITS, "inclusive-window", "null-last", "source-ties"])
_BUILTINS = ("source", "event_id", "occurred_at", "ingested_at")


def _query(value) -> dict:
    if value is None:
        value = {}
    if not _object(value, 6) or value.keys() - {"filters", "group_by", "bucket", "sort_by", "descending", "limit"}:
        raise EngineError("invalid_query")
    limit, descending = value.get("limit", 50), value.get("descending", False)
    sort = value.get("sort_by", "source")
    if (type(limit) is not int or not 1 <= limit <= _LIMITS["max_returned"]
            or type(descending) is not bool or type(sort) is not str
            or (sort not in _BUILTINS and not _field(sort))):
        raise EngineError("invalid_query")
    result = {"limit": limit, "descending": descending, "sort_by": sort, "filters": []}
    if "group_by" in value:
        if not _field(value["group_by"]):
            raise EngineError("invalid_group_field")
        result["group_by"] = value["group_by"]
    if "bucket" in value:
        if type(value["bucket"]) is not str or value["bucket"] not in ("hour", "day"):
            raise EngineError("invalid_bucket")
        result["bucket"] = value["bucket"]
    if "filters" in value and type(value["filters"]) is not list:
        raise EngineError("invalid_query")
    if value.get("filters"):
        expression = validate_rule({"name": "Filter", "any": [{"all": value["filters"]}]})
        result["filters"] = expression["any"][0]["all"]
    return result


def _admit(original, options, query, observed_at, expected=None):
    if type(original) is not bytes:
        raise EngineError("invalid_source")
    if len(original) > MAX_BYTES:
        raise EngineError("source_too_large", 413)
    if observed_at is not None:
        instant_utc(observed_at)
    options, query = validate_options(options), _query(query)
    pins = {"schema": _SCHEMA, "source_sha256": sha256(original).hexdigest(),
            "mapping_sha256": digest(["defense-map-v1", options]), "query_sha256": digest(query),
            "observation_sha256": digest(observed_at), "policy_sha256": _POLICY}
    if expected is not None:
        if (not _object(expected, len(pins) + 1) or expected.keys() != pins.keys() | {"result_sha256"}
                or any(type(v) is not str or len(v) > 64 for v in expected.values())
                or any(expected[key] != value for key, value in pins.items())):
            raise EngineError("stale_preview", 409)
    return options, query, pins


def _time_details(row: Record, observed_at, window_end):
    times = {}
    flags = []
    for key in ("occurred_at", "ingested_at"):
        if key in row.times:
            time = row.times[key]
            original = time["original"]
            times[key] = {**time, "offset": "Z" if original.endswith("Z") else original[-6:]}
            if observed_at is not None and instant_utc(original) > observed_at:
                flags.append("future_event" if key == "occurred_at" else "future_ingest")
    lag = None
    if "occurred_at" not in times:
        flags.append("without_timestamp")
    if "ingested_at" in times:
        ingest, ins = instant_utc(times["ingested_at"]["original"])
        if window_end is not None and (ingest, ins) > window_end:
            flags.append("late")
        if "occurred_at" in times:
            occurred, ons = instant_utc(times["occurred_at"]["original"])
            if (ingest, ins) < (occurred, ons):
                flags.append("clock_disagreement")
            else:
                diff = ingest - occurred
                # A string preserves exact nanoseconds beyond the JS safe integer range.
                lag = str((diff.days * 86400 + diff.seconds) * 1_000_000_000 + ins - ons)
    return {"times": times, "flags": flags, "supplied_lag_ns": lag}


def _review(items, rejected, options, query, observed):
    if not items and not rejected:
        raise EngineError("empty_source")
    fields = {key for row in items for key in row.fields}
    if len(fields) > _LIMITS["max_fields"]:
        raise EngineError("too_many_fields", 413)
    selected = {c["field"] for c in query["filters"]}
    if "group_by" in query:
        selected.add(query["group_by"])
    if query["sort_by"] not in _BUILTINS:
        selected.add(query["sort_by"])
    if not (selected | options["field_map"].keys()) <= fields:
        raise EngineError("invalid_mapping")
    # A conflict retires every copy. Never select the first version as a winner.
    unique = {}
    conflicts = set()
    for row in items:
        fingerprint = row.locator["sha256"]
        previous = unique.setdefault(row.event_id, fingerprint)
        if previous != fingerprint:
            conflicts.add(row.event_id)

    quality = dict.fromkeys(("accepted", "duplicates", "conflicting", "missing_time", "out_of_window",
                            "future_event", "future_ingest", "late", "clock_disagreement",
                            "without_timestamp", "partial"), 0)
    quality.update(total=len(items) + len(rejected), rejected=len(rejected))
    seen, rows, excluded = set(), [], list(rejected)
    end = instant_utc(options["end"]) if "end" in options else None
    for item in items:
        reason = item.exclusion
        if item.event_id in conflicts:
            reason = "conflicting"
        elif item.event_id in seen:
            reason = "duplicates"
        seen.add(item.event_id)
        if reason:
            quality[reason] += 1
            excluded.append({**item.locator, "event_id": item.event_id, "reason": reason})
            continue
        details = _time_details(item, observed, end)
        for flag in details["flags"]:
            quality[flag] += 1
        quality["accepted"] += 1
        rows.append((item, {"event_id": item.event_id, **item.locator, **details}))
    excluded.sort(key=lambda record: record["start"])
    return rows, sorted(fields), excluded, quality


def _ordered(rows, query):
    key = query["sort_by"]

    def value(pair):
        item, _ = pair
        if key == "source":
            return item.locator["start"]
        if key == "event_id":
            return item.event_id
        if key in ("occurred_at", "ingested_at"):
            return item.times.get(key, {}).get("utc")
        return item.fields.get(key)

    present = [r for r in rows if value(r) is not None]
    absent = [r for r in rows if value(r) is None]
    # Scalar columns use their exact textual projection, including JSON number
    # spelling. Stable ties keep source order even for descending queries.
    return sorted(present, key=value, reverse=query["descending"]) + absent


def _aggregate(rows, query, quality, unknown_rows=None):
    expression = _compile({"any": [{"all": query["filters"]}]})
    matched, projection, groups, buckets = [], [], Counter(), Counter()
    values = {}
    for ordinal, (item, metadata) in enumerate(rows):
        state, missing = _match(item.fields, expression)
        if state == "unknown" and unknown_rows is not None:
            unknown_rows.append((item, {"event_id": item.event_id, **item.locator, "missing": missing}))
        if missing or {"clock_disagreement", "future_event", "future_ingest"}.intersection(metadata["flags"]):
            quality["partial"] += 1
        group = None
        if "group_by" in query:
            value = item.fields.get(query["group_by"])
            if value is not None:
                group = digest(["scalar-v1", value])
            values[group] = value
        projection.append({"ordinal": ordinal, "disposition": "matched" if state == "match" else state,
                           "group_sha256": group})
        if state != "match":
            continue
        matched.append((item, metadata))
        if "group_by" in query:
            groups[group] += 1
        if "bucket" in query:
            stamp = item.times.get("occurred_at", {}).get("utc")
            if stamp is not None:
                stamp = stamp[:10] + "T00:00:00Z" if query["bucket"] == "day" else stamp[:13] + ":00:00Z"
            buckets[stamp] += 1

    ordered_groups = sorted(groups, key=lambda g: (-groups[g], g is None, g or ""))
    hashed = [{"group_sha256": g, "count": groups[g]} for g in ordered_groups]
    visible_groups = []
    for entry in hashed[:_LIMITS["max_groups"]]:
        value = values[entry["group_sha256"]]
        omitted = value is not None and (len(value.encode()) > _LIMITS["max_group_bytes"] or not value.isprintable())
        visible_groups.append({**entry, "value": None if omitted else value, "omitted": omitted})
    visible_buckets = [{"utc": k, "count": buckets[k]} for k in
                       sorted(buckets, key=lambda t: (t is None, t or ""))[:_LIMITS["max_buckets"]]]
    unknown = sum(r["disposition"] == "unknown" for r in projection)
    counts = {"accepted": len(rows), "filtered": len(matched), "unknown": unknown,
              "no_match": len(rows) - len(matched) - unknown}
    reference = {"schema": "omniforge.local-aggregate-reference.v1", "grouped": "group_by" in query,
                 "rows": projection, "expected": {**counts, "groups": hashed}}
    summary = {**counts, "groups": visible_groups, "group_count": len(groups),
               "groups_capped": len(groups) > len(visible_groups), "buckets": visible_buckets,
               "bucket_count": len(buckets), "buckets_capped": len(buckets) > len(visible_buckets)}
    return matched, summary, reference


def _analyze(original, options, query, observed_at, expected, *, unknown_rows=None):
    options, query, pins = _admit(original, options, query, observed_at, expected)
    observed = instant_utc(observed_at) if observed_at is not None else None
    items, rejected = inspect_records(original, options)
    rows, fields, excluded, quality = _review(items, rejected, options, query, observed)
    matched, aggregate, reference = _aggregate(rows, query, quality, unknown_rows)
    sysmon = None
    if options["format"] == "sysmon":
        sysmon = sysmon_query_proof(original, items[0], options, query, observed_at, len(matched))
    page = [metadata for _, metadata in _ordered(matched, query)[:query["limit"]]]
    inventory = []
    for name in fields:
        count = sum(name in row.fields for row, _ in rows)
        inventory.append({"field": name, "present": count, "missing": len(rows) - count})
    open_window = "end" in options and (observed is None or observed < instant_utc(options["end"]))
    incomplete = open_window or any(quality[k] for k in ("partial", "missing_time", "rejected", "conflicting"))
    result = {**pins, **aggregate, "quality": quality, "total": quality["total"],
              "status": "incomplete" if incomplete else "matched" if matched else "empty_supplied_filter",
              "source_coverage": "unknown", "rows": page, "returned": len(page),
              "capped": len(page) < len(matched), "fields": inventory, "excluded": excluded,
              "observed_at": observed_at, "window_closed": None if "end" not in options or observed is None
              else not open_window, "window_bounds": "inclusive", "limits": _LIMITS.copy(),
              "ordering": "scalar_text_utc_time_null_last_source_ties",
              "reference_sha256": digest(reference), "sysmon_query": sysmon}
    receipt = {**pins, "result_sha256": digest(result)}
    if expected is not None and receipt != expected:
        raise EngineError("stale_preview", 409)
    result["receipt"] = receipt
    if len(encoded(result)) > MAX_BYTES:
        raise EngineError("result_too_large", 413)
    return result, reference


def preview(original: bytes, *, options=None, query=None, observed_at=None) -> dict:
    """Inspect admitted supplied rows. Prefix recovery is never used for scoring."""
    return _analyze(original, options, query, observed_at, None)[0]


def replay(original: bytes, *, options, query, expected_receipt: dict, observed_at=None) -> dict:
    """Recompute against a server-retained receipt and today's admitted map/query."""
    if expected_receipt is None:
        raise EngineError("stale_preview", 409)
    return _analyze(original, options, query, observed_at, expected_receipt)[0]


def unknowns(original: bytes, *, options, query, observed_at, result_sha256, expected_receipt=None):
    """Keep supplemental metadata outside the sealed v1 preview and aggregate."""
    pending = []
    result, _ = _analyze(original, options, query, observed_at, expected_receipt, unknown_rows=pending)
    if (type(result_sha256) is not str or result["receipt"]["result_sha256"] != result_sha256
            or len(pending) != result["unknown"]):
        raise EngineError("stale_preview", 409)
    return result, [metadata for _, metadata in _ordered(pending, _query(query))]


def reference_projection(original: bytes, *, options, query, expected_receipt: dict, observed_at=None) -> dict:
    """Only ordinal, disposition, group digest and counts, bound to a reviewed preview."""
    if expected_receipt is None:
        raise EngineError("stale_preview", 409)
    result, reference = _analyze(original, options, query, observed_at, expected_receipt)
    if any(result["quality"][k] for k in ("rejected", "conflicting")):
        raise EngineError("ambiguous_source")
    return reference

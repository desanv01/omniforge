"""Offline, versioned comparison of two predicates on exactly the same supplied rows."""
from dataclasses import asdict

from packages.contracts.detection import metrics
from services.api.defense.engine_inputs import digest
from . import passive
from .evaluation_workflow import require
from .passive_readers import label

FIELDS = ("event_type", "entity", "outcome")
MAPPING = "workbench-supplied-fields-v1"
RULE = "exact-field-v1"
REQUIRED = {"kind", "association_id", "field", "baseline", "candidate", "mode", "previous_id"}
OPTIONAL = {"filter_field", "filter_value"}


def _value(field, expected):
    require(field in FIELDS and label(expected) and expected != "unknown")
    if field == "outcome":
        require(expected in ("success", "failure"))


def _observe(values, field, expected):
    supplied = values[field]
    return None if supplied in (None, "unknown") else supplied == expected


def _summary(dataset, observed, rule):
    result = metrics.evaluate(dataset, tuple(observed), mapping_version=MAPPING, rule_version=rule)
    return dict(tp=result.tp, fp=result.fp, tn=result.tn, fn=result.fn,
                unknown=result.coverage.total - result.coverage.evaluated,
                coverage=asdict(result.coverage), comparison_sha256=result.identity.digest)


def scenario(payload, prior, package):
    require(type(payload) is dict and REQUIRED <= payload.keys() <= REQUIRED | OPTIONAL)
    kind, field = payload["kind"], payload["field"]
    require(kind in ("windows_events", "json_logs") and payload["mode"] in ("replay", "shadow"))
    for side in ("baseline", "candidate"):
        _value(field, payload[side])
    filter_field, filter_value = payload.get("filter_field"), payload.get("filter_value")
    if filter_field is not None or filter_value is not None:
        _value(filter_field, filter_value)
    origin = passive._origin(package, payload["association_id"])
    report = passive.inspect(origin, package.blobs[origin.sha256], kind)
    key = digest([MAPPING, kind, report["origin"], field, payload["baseline"]])
    previous = max((r for r in prior.values() if r["kind"] == "scenario" and r["data"]["scenario_key"] == key),
                   key=lambda r: r["generation"], default=None)
    require(payload["previous_id"] == (previous["id"] if previous else None), "stale_scenario")
    revision = previous["data"]["revision"] + 1 if previous else 1
    filter_pin = digest([RULE, filter_field, filter_value])
    events, labels, rows = [], [], []
    observed = {"baseline": [], "candidate": []}
    for observation in report["observations"]:
        values = observation["fields"]
        identity = observation["id"]
        included = _observe(values, filter_field, filter_value) if filter_field else True
        # Scoring labels are separate from both predicate inputs.
        features = {k: v for k, v in values.items() if k != "ground_truth"}
        if included is not False:
            events.append(metrics.Event.from_features(identity, features))
            labels.append(metrics.Label(identity, values["ground_truth"]))
        row = dict(id=identity, fields=features, included=included, missing=observation["unknowns"])
        for name in observed:
            match = _observe(features, field, payload[name]) if included else None
            row[name] = match
            if included is not False:
                observed[name].append(metrics.Observation(identity, match))
        rows.append(row)
    dataset = metrics.Dataset(report["sha256"], "tuning", tuple(events), tuple(labels))
    results = {name: _summary(dataset, values, digest([RULE, field, payload[name], filter_pin, payload["mode"]]))
               for name, values in observed.items()}
    count = {name: sum(row["fields"][name] not in (None, "unknown") for row in rows) for name in FIELDS}
    data = dict(payload, scenario_key=key, revision=revision, source=report["origin"], reader=report["version"],
                mapping=MAPPING, rule=RULE, filter_field=filter_field, filter_value=filter_value,
                filter_sha256=filter_pin, window=report["window"], available_fields=count,
                observations=rows, dataset_sha256=dataset.fingerprint, results=results,
                filtered_out=sum(r["included"] is False for r in rows),
                unknown_filter=sum(r["included"] is None for r in rows),
                provenance=dict(method=payload["mode"], source="supplied_only", native_output="not_run",
                                actual_alerts="unknown", human_action="none"))
    return data, [previous["id"]] if previous else []

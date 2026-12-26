"""Offline proposals from tuning data and a narrow numeric Sysmon preview."""
from __future__ import annotations

from collections import Counter
from datetime import timedelta
from hashlib import sha256
import json
import re

from .engine import _compile, _match, _selection
from .engine_inputs import (
    MAX_BYTES, MAX_ROWS, MAX_RULE, EngineError, _field, _invalid_number, _unique,
    digest, instant_utc, overlap_keys, records, validate_options, validate_rule,
)


def _proposal_field(name):
    if not _field(name):
        return False
    normalized = name.casefold()
    return not (
        normalized == "id" or normalized.endswith("_id")
        or any(term in normalized for term in ("timestamp", "secret", "password", "credential", "token", "key"))
    )


def _split_guard(original, tuning_rows, options):
    """Only admit a separate evaluation split. Never pass its rows to proposal logic."""
    held = records(original, options)
    if not held:
        raise EngineError("empty_source")
    if len(tuning_rows) + len(held) > MAX_ROWS:
        raise EngineError("too_many_events", 413)
    if options["field_map"].keys() - {key for row in held for key in row.fields}:
        raise EngineError("invalid_mapping")
    seen = {}
    for row in held:
        if seen.setdefault(row.event_id, row.locator["sha256"]) != row.locator["sha256"]:
            raise EngineError("event_conflict")
    if overlap_keys(held) & overlap_keys(tuning_rows):
        raise EngineError("split_overlap")


def _propose(baseline, fields, tuning_rows):
    # Require at least one negative control. Missing or unlabelled controls
    # cannot establish an exact condition's absence from ordinary activity.
    controls = [row for row in tuning_rows if row.label != "attack"]
    if not any(row.label == "benign" for row in controls):
        raise EngineError("tuning_controls_required")
    if any(not any(name in row.fields for row in tuning_rows) for name in fields):
        raise EngineError("invalid_mapping")
    forbidden = {name: {r.fields[name] for r in controls} for name in fields
                 if all(name in row.fields for row in controls)}
    expression = _compile(baseline)
    missed = [row for row in tuning_rows if row.label == "attack"
              and _match(row.fields, expression)[0] != "match"]
    remaining, additions, supports = missed, [], []
    while remaining and len(additions) < min(8, 24 - len(baseline["any"])):
        candidates = Counter()
        for row in remaining:
            for name, bad_values in forbidden.items():
                scalar = row.fields.get(name)
                if (scalar and scalar.isprintable() and len(scalar.encode()) <= 128
                        and scalar not in bad_values):
                    candidates[(name, scalar)] += 1
        if not candidates:
            break
        # Deterministic maximum support followed by lexical tie-breaking.
        key = min(candidates, key=lambda k: (-candidates[k], k))
        name, scalar = key
        additions.append({"field": name, "op": "equals", "value": scalar, "case_sensitive": True})
        supports.append(candidates[key])
        remaining = [r for r in remaining if r.fields.get(name) != scalar]
    candidate = {"name": baseline["name"][:110] + " candidate",
                 "any": baseline["any"] + [{"all": [c]} for c in additions]}
    return {"status": "proposed" if additions else "no_suggestion",
            "candidate": validate_rule(candidate) if additions else None, "added_conditions": additions,
            "supports": supports, "missed_or_unknown": len(missed), "unresolved": len(remaining),
            "tuning_total": len(tuning_rows), "benign_controls": sum(r.label == "benign" for r in controls)}


def suggest(original: bytes, baseline: dict, *, tuning: bytes, fields: list[str], options=None) -> dict:
    """Guard the split first. Only explicit tuning fields can yield proposal literals.

    The caller must authorize those fields and maintain independent history of
    split assignment and any prior reveals. A digest does not prove blindness.
    """
    if type(original) is not bytes or type(tuning) is not bytes or not tuning:
        raise EngineError("separate_tuning_required")
    if len(original) + len(tuning) > MAX_BYTES:
        raise EngineError("source_too_large", 413)
    options = validate_options(options)
    baseline = validate_rule(baseline)
    if (type(fields) is not list or not 1 <= len(fields) <= 8
            or not all(_proposal_field(k) and _proposal_field(options["field_map"].get(k, k)) for k in fields)
            or len(set(fields)) != len(fields)):
        raise EngineError("invalid_suggestion_fields")
    fields = sorted(fields)
    trial = records(tuning, options)
    _split_guard(original, trial, options)
    selected, _, quality = _selection(trial, options)
    if quality["missing_time"]:
        raise EngineError("incomplete_tuning_set")
    proposal = _propose(baseline, fields, selected)
    source_sha, tuning_sha = sha256(original).hexdigest(), sha256(tuning).hexdigest()
    mapping = digest(["defense-map-v1", options])
    result = {"schema": "omniforge.local-tuning-proposal.v1", "source_sha256": source_sha,
              "tuning_sha256": tuning_sha, "baseline_rule_sha256": digest(baseline),
              "mapping_sha256": mapping, "fields": fields,
              "split_sha256": digest(["defense-split-v1", "event", source_sha, tuning_sha, mapping]),
              "warnings": ["tuning_only", "possible_overfitting", "blind_status_unverified",
                           "owner_review_required"], **proposal}
    result["result_sha256"] = digest(result)
    return result


def _sysmon_evidence(original, item, ingested_at):
    from packages.contracts.detection import endpoint_event_evidence as endpoint, event_provenance as ep

    # The XML evidence contract preserves the full original and projects the
    # first six decimal places for EventProvenance (Python datetime precision).
    event_time = item.times["occurred_at"]["utc"][:26] + "Z"
    return ep.EventProvenance("supplied-sysmon-xml", item.event_id, endpoint.PROFILE, original,
                              event_time, ingested_at)


def sysmon_query_proof(original, item, options, query, observed_at, filtered):
    """Use the shipped Sysmon query contract only on its exact common domain.

    The general local text filters additionally support contains, spelling-
    sensitive numbers, 9-digit timestamps, arbitrary intervals and no clock.
    None of those extensions is treated as a shipped passive query.
    """
    from packages.contracts.detection import query_preview as preview, query_replay as replay

    if observed_at is None or "start" not in options or options["field_map"]:
        return None
    times = [instant_utc(t) for t in (item.times["occurred_at"]["original"], options["start"],
                                      options["end"], observed_at)]
    if any(ns % 1000 for _, ns in times):
        return None
    event, start, end, observed = [dt + timedelta(microseconds=ns // 1000) for dt, ns in times]
    if end - start > timedelta(days=1) or event > observed:
        return None
    allowed = {"ProcessId": "process_id", "ParentProcessId": "parent_process_id"}
    selectors, seen = [], set()
    for condition in query["filters"]:
        key, literal = condition["field"], condition["value"]
        if (key not in allowed or key not in item.fields or key in seen or condition["op"] != "equals"
                or not re.fullmatch(r"0|[1-9][0-9]{0,9}", literal) or int(literal) >= 2**32):
            return None
        selectors.append(preview.Selector(allowed[key], int(literal)))
        seen.add(key)
    evidence = _sysmon_evidence(original, item, options["ingested_at"])
    policy = replay.Policy("defense-local-v1", evidence.source_id, evidence.mapping_version,
                           tuple(allowed.values()), 1, MAX_BYTES, 100, 86400)
    request = preview.Request(evidence.source_id, start.isoformat(), end.isoformat(),
                              tuple(selectors), query["limit"])
    try:
        issued = replay.create(request, policy=policy)
        checked = replay.replay(issued.canonical, current_policy=policy, records=(evidence,),
                                observed_at=observed.isoformat(), batch_complete=True)
    except replay.ReplayError:
        checked = None
    if checked is None or checked.filter_result.matched_count != filtered:
        raise EngineError("sysmon_replay_mismatch")
    return {"receipt_sha256": checked.receipt_sha256, "policy_sha256": checked.policy_sha256,
            "input_sha256": checked.filter_result.input_digest, "status": checked.filter_result.status,
            "reasons": list(checked.filter_result.reasons), "authority": checked.authority}


def numeric_preview(original: bytes, rule_source: bytes, *, ingested_at: str) -> dict:
    """Preview one caller-asserted owned JSON rule and one supplied Sysmon XML.

    Caller must establish rule ownership before using the shipped RuleRevision
    container. The source format admitted here is JSON only, never arbitrary
    YAML. A complete batch describes this single original, not source coverage.
    """
    from packages.contracts.detection import (
        endpoint_event_evidence as endpoint, rule_compile_preview as compiler,
        rule_event_preview, rule_revision,
    )

    if type(original) is not bytes or type(rule_source) is not bytes:
        raise EngineError("invalid_source")
    if len(original) > MAX_BYTES:
        raise EngineError("source_too_large", 413)
    if len(rule_source) > MAX_RULE:
        raise EngineError("rule_too_large", 413)
    options = validate_options({"format": "sysmon", "ingested_at": ingested_at})
    item, = records(original, options)
    evidence = _sysmon_evidence(original, item, ingested_at)
    mapping = compiler.Mapping("sysmon-numeric-v1", tuple(compiler.FIELDS.items()))
    mapping_sha = compiler.mapping_digest(mapping)
    failure = "invalid_numeric_rule"
    try:
        doc = json.loads(rule_source.decode(), object_pairs_hook=_unique, parse_constant=_invalid_number)
        if type(doc) is not dict or type(doc.get("id")) is not str:
            raise ValueError()
        rev = rule_revision.RuleRevision(doc["id"], "preview-v1", rule_revision.FORMAT,
                                         rule_source, rule_revision.OWNERSHIP)
        compiled = compiler.compile_preview(rev, mapping=mapping, expected_rule_identity=rev.identity,
                                            expected_mapping_sha256=mapping_sha)
        proof = rule_event_preview.evaluate(compiled, records=(evidence,), source_id=evidence.source_id,
                                            batch_complete=True, fixture_id="supplied-xml", fixture_revision="v1")
    except compiler.CompileError as error:
        if type(error.code) is str and error.code in compiler.CODES:
            failure = "numeric_" + error.code
    except (ValueError, RecursionError, OverflowError):
        pass
    else:
        outcome, = proof.references
        evaluated = proof.evaluation
        state = "match" if evaluated.matches else "no_match" if evaluated.nonmatches else "unknown"
        missing = sorted(k for k, target in compiler.FIELDS.items() if k not in item.fields
                         and any(predicate.row_field == target for predicate in compiled.predicates))
        result = {"schema": "omniforge.supplied-numeric-preview.v1", "status": state,
                  "missing": missing, "profile": endpoint.PROFILE, "mapping_sha256": mapping_sha,
                  "source_sha256": item.locator["sha256"], "start": 0, "end": len(original),
                  "rule_sha256": rev.source_sha256, "rule_identity": rev.identity,
                  "compiled_sha256": compiled.digest, "evidence_sha256": proof.digest,
                  "derivation": outcome.derivation, "source_coverage": proof.source_coverage,
                  "native_equivalence": proof.native_equivalence, "level": evaluated.observation.level,
                  "actual_alert": evaluated.observation.actual_alert,
                  "deployed_rule": evaluated.observation.deployed_rule}
        result["result_sha256"] = digest(result)
        return result
    raise EngineError(failure)

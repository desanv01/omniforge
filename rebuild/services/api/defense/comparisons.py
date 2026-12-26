"""Synchronous local comparison, explicit rerun and append-only owner review."""
from hashlib import sha256
from uuid import UUID

from sqlalchemy import text

from services.api.errors import Problem
from . import audit_trail, contracts as wire, engine, library
from .engine_inputs import MAX_BYTES, digest, encoded
from .store import corrupt, decode, message, stale, unavailable


def _selection(body):
    return wire.Selection.model_validate_json(encoded(body))


def _sources(log, selection):
    total = MAX_BYTES
    data = []
    for pin in selection.origins():
        original = log.origin(pin, limit=total)
        data.append(original)
        total -= len(original)
    return data[0], data[1] if len(data) == 2 else None


def _content(selection, result):
    # Equal evidence and evaluator inputs must reproduce the digest even if
    # the operation, reviewer, timestamp or preferred rule later changes.
    return digest(["defense-replay-v1", selection.model_dump(mode="json", exclude_none=True,
                   exclude={"title"}), result["result_sha256"]])


def validate_body(body, original, tuning):
    """Recheck schema, input bindings, all locators and seals without evaluating rules."""
    expected = {"selection", "result", "digest", "prior_exposure"}
    if set(body) not in (expected, expected | {"audit_pin"}):
        corrupt()
    selection = _selection(body["selection"])
    result = body["result"]
    wire.Result.model_validate(result)
    sealed = {k: v for k, v in result.items() if k != "result_sha256"}
    if (type(body["prior_exposure"]) is not bool or _content(selection, result) != body["digest"]
            or result["result_sha256"] != digest(["defense-comparison-v1", sealed])
            or sha256(original).hexdigest() != selection.sha256 or result["source_sha256"] != selection.sha256
            or (sha256(tuning).hexdigest() if tuning is not None else None) != selection.tuning_sha256
            or result["tuning"]["source_sha256"] != selection.tuning_sha256
            or result["baseline_rule_sha256"] != digest(body["selection"]["baseline"])
            or result["candidate_rule_sha256"] != digest(body["selection"]["candidate"])
            or result["mapping_sha256"] != digest(["defense-map-v1", body["selection"]["options"]])
            or len(result["rows"]) != result["total"]
            or len(result["excluded"]) + result["total"] != result["quality"]["total"]):
        corrupt()
    for item in result["rows"] + result["excluded"]:
        if not 0 <= item["start"] < item["end"] <= len(original) or sha256(
                original[item["start"]:item["end"]]).hexdigest() != item["sha256"]:
            corrupt()
    return selection


def overview(log):
    # Only the compact view is sent. There can be at most MAX_ENTRIES records
    # and CASE_BYTES original record bytes in a case, regardless of page size.
    rows = log.conn.execute(text("""SELECT e.*, (SELECT max(revision) FROM defense_entries d
        WHERE d.case_id=e.case_id AND d.series_id=e.id) AS latest
        FROM defense_entries e WHERE case_id=:case AND owner_id=:owner AND kind='comparison'
        ORDER BY created_at DESC,id LIMIT 512"""), {"case": log.case_id, "owner": log.owner}).mappings()
    can_write = log.conn.execute(text("""SELECT can_write FROM case_grants
        WHERE case_id=:case AND principal_id=:owner"""), {"case": log.case_id, "owner": log.owner}).scalar_one()
    return wire.Overview(case_id=log.case_id, can_write=can_write, comparisons=[
        wire.Summary(id=row["id"], created_at=row["created_at"], title=row["title"],
                     digest=decode(row)["digest"], revision=row["latest"]) for row in rows])


def detail(log, comparison_id):
    history = log.series(comparison_id)
    first, body = history[0]
    if first["kind"] != "comparison":
        unavailable()
    original, tuning = _sources(log, _selection(body["selection"]))
    try:
        selection = validate_body(body, original, tuning)
        library.validate_result(log, selection, original, tuning, body["result"])
        decisions = []
        for row, item in history[1:]:
            if row["kind"] != "decision" or item.get("comparison_digest") != body["digest"]:
                corrupt()
            decisions.append(wire.OwnerDecision(decision=item["decision"], reason=item["reason"],
                                                created_at=row["created_at"], author="Owner"))
        return wire.Comparison(**selection.model_dump(), id=first["id"], case_id=log.case_id,
                               created_at=first["created_at"], revision=len(history),
                               rerun_of=first["parent_id"], restored=first["restored"],
                               decisions=decisions, prior_exposure=body["prior_exposure"],
                               digest=body["digest"], result=body["result"],
                               audit_trail=audit_trail.resolve(log, selection, original, body))
    except (ValueError, KeyError, TypeError):
        pass
    corrupt()


def _existing(log, operation):
    if operation["state"] != "committed":
        stale()
    saved, _ = log.read(operation["entry_id"])
    return detail(log, saved["series_id"])


def _capture(log, request, target):
    if target is not None:
        saved = detail(log, target)
        if saved.revision != request.expected_revision:
            stale()
        selection = wire.Selection.model_validate(saved.model_dump(include=set(wire.Selection.model_fields)))
    else:
        if request.expected_case_revision != log.case_revision:
            stale()
        selection = wire.Selection.model_validate(request.model_dump(include=set(wire.Selection.model_fields)))
    message(selection.title, "title")
    original, tuning = _sources(log, selection)
    labels = library.labels_for(log, selection, original, tuning, current=target is None)
    return selection, (original, tuning), labels


def _decision(log, args, request, target):
    saved = detail(log, target)
    if saved.revision != request.expected_revision:
        stale()
    if request.decision == "accept_candidate" and not saved.result.comparable:
        raise Problem(409, "incomparable", "conflict", "The rules have no common complete scoring set.")
    history = log.series(target)
    body = {"decision": request.decision, "reason": message(request.reason, "reason"),
            "comparison_digest": saved.digest}
    entry = log.append("decision", saved.title, body, previous=history[-1][0])
    log.finish(args, entry, {"comparison": str(target), "digest": saved.digest})
    return detail(log, target)


def compare(session, key, request, *, action="compare", target: UUID | None = None):
    pin = [str(target), request.model_dump(mode="json", exclude_none=True)]
    with session.transaction(write=True) as log:
        args, previous = log.operation(action, key, pin)
        if previous and action != "preview":
            return _existing(log, previous)
        if action == "decision":
            return _decision(log, args, request, target)
        selection, (original, tuning), labels = _capture(log, request, target)

    # Pure CPU work holds no case locks, transaction or database checkout.
    selected = selection.model_dump(mode="json", exclude_none=True)
    result = engine.compare(original, selected["baseline"], selected["candidate"],
                            options=selected["options"], tuning=tuning, labels=labels)
    wire.Result.model_validate(result)
    # Tuning omits individual locators, but retains the full selection counts.
    # Eligibility here is independent of supplied labels and either rule's output.
    if action == "compare" and not request.acknowledge_exclusions and any(
        q["total"] > q["accepted"] or q["clock_disagreement"]
        for q in (result["quality"], result["tuning"]["quality"]) if q is not None
    ):
        raise Problem(409, "review_exclusions", "conflict",
                      "Review exclusions and clock disagreements in both sets before saving.")
    fingerprint = _content(selection, result)
    scope = {"source": selection.sha256, "digest": fingerprint}

    # A concurrent identical local calculation can finish first. Reauthorize
    # the caller and compare the current pins again before appending anything.
    with session.transaction(write=True) as log:
        args, previous = log.operation(action, key, pin)
        if previous and action != "preview":
            return _existing(log, previous)
        if _capture(log, request, target) != (selection, (original, tuning), labels):
            stale()
        if previous:
            if previous["state"] != "previewed" or bytes(previous["scope"]) != encoded(scope):
                stale()
            return result
        prior = log.reveal(selection.sha256, action)
        if tuning is not None:
            log.reveal(selection.tuning_sha256, "tuning")
        if action == "preview":
            log.finish(args, None, scope, phase="previewed")
            return result
        body = {"selection": selected, "digest": fingerprint, "prior_exposure": prior, "result": result}
        audit_trail.pin(log, selection, original, body)
        entry = log.append("comparison", selection.title, body, parent_id=target)
        log.finish(args, entry, scope)
        return detail(log, entry)

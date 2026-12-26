"""Pure Workbench comparisons. Callers own the verified case, grant and write transaction."""
from datetime import datetime
from uuid import UUID

from services.api.defense import portable_metadata
from services.api.defense.engine_inputs import encoded
from . import evaluation_scenario, passive
from .evaluation_workflow import BASE, CANDIDATES, LIMITS, SCOPES, EvaluationError, experiment, rank, require

_FIELDS = {
    "scenario": evaluation_scenario.REQUIRED | evaluation_scenario.OPTIONAL,
    "experiment": {"scope"},
    "promote": {"experiment_id", "candidate", "reason", "previous_id"},
    "rollback": {"promotion_id", "reason"},
}
_BAD = (ValueError, TypeError, KeyError, AttributeError, IndexError, OverflowError, RecursionError)
MAX_RECORDS = 128


def _latest(prior, scope, kinds):
    return max((row for row in prior.values() if row["kind"] in kinds and row["data"]["scope"] == scope),
               key=lambda row: row["generation"], default=None)


def active(prior, scope):
    """Current pointer in one verified, case-local record set. No changes to the underlying sources."""
    require(scope in SCOPES)
    head = _latest(prior, scope, ("promote", "rollback"))
    version = head["data"]["version"] if head else BASE
    require(version in (BASE, "lexical-v1"), "invalid_version")
    return dict(version=version, previous_id=head["id"] if head else None)


def apply(prior, scope, query, choices):
    """Order a caller-authorized list of labels. Return zero-based positions, never invoke a task."""
    return rank(active(prior, scope)["version"], query, choices)


def _record(prior, key, kind, case_id):
    require(type(key) is str and len(key) == 36 and str(UUID(key)) == key and UUID(key).int)
    row = prior.get(key)
    require(row and row["id"] == key and row["kind"] == kind
            and row["data"]["case_id"] == case_id, "stale_decision")
    return row


def _decision(action, payload, prior, case_id):
    passive._text(payload["reason"], 1000)
    if action == "rollback":
        target = _record(prior, payload["promotion_id"], "promote", case_id)
        data = target["data"]
        scope = data["scope"]
        pointer = active(prior, scope)
        require(pointer["previous_id"] == target["id"] and pointer["version"] == data["version"]
                and data["prior_version"] == BASE, "stale_decision")
        return dict(payload, scope=scope, prior_version=pointer["version"], version=data["prior_version"],
                    limits=LIMITS), [target["id"]]

    target = _record(prior, payload["experiment_id"], "experiment", case_id)
    data = target["data"]
    scope, variant = data["scope"], payload["candidate"]
    pointer = active(prior, scope)
    require(variant in CANDIDATES and pointer["version"] == BASE and pointer["previous_id"] == payload["previous_id"]
            and _latest(prior, scope, ("experiment",))["id"] == target["id"], "stale_decision")
    references = [target["id"]]
    if pointer["previous_id"] is not None:
        previous = _record(prior, pointer["previous_id"], "rollback", case_id)
        require(previous["generation"] < target["generation"], "fresh_experiment_required")
        references.append(previous["id"])
    # Rebuild eligibility from the frozen choices and measured metadata, never
    # trust a caller-supplied "passed" flag or activate a tuning-only result.
    require(type(data.get("measurements")) is dict, "ineligible")
    checked = experiment(scope, saved=data["measurements"])
    require(encoded(dict(checked, case_id=case_id)) == encoded(data)
            and checked["candidates"][variant]["eligible"] is True, "ineligible")
    return dict(payload, scope=scope, prior_version=BASE, version=variant, limits=LIMITS), references


def _make(action, payload, prior, package, *, tuning=False, saved=None):
    require(action in _FIELDS and type(payload) is dict)
    # An active promotion always retains its own reversal slot, even if
    # unrelated scenarios or experiments arrive before the owner rolls back.
    occupied = sum(row["kind"] in _FIELDS for row in prior.values())
    pending = sum((row["kind"] == "promote") - (row["kind"] == "rollback") for row in prior.values())
    require(occupied + pending + {"promote": 2, "rollback": 0}.get(action, 1) <= MAX_RECORDS, "journal_limit")
    case_id = str(package.snapshot.case.id)
    if action == "scenario":
        data, references = evaluation_scenario.scenario(payload, prior, package)
    else:
        require(payload.keys() == _FIELDS[action])
        if action == "experiment":
            data, references = experiment(payload["scope"], preview=tuning, saved=saved), []
        else:
            data, references = _decision(action, payload, prior, case_id)
    data = dict(data, case_id=case_id)
    portable_metadata.validate(data)
    return action, data, references


def _safe(action, payload, prior, package, **kwargs):
    try:
        return _make(action, payload, prior, package, **kwargs)
    except EvaluationError:
        raise
    except _BAD:
        pass
    raise EvaluationError("invalid_evaluation")


def preview(action, payload, prior, package, defense=None, review=None):
    """Experiment previews read only tuning answers. No preview changes the active pointer."""
    return _safe(action, payload, prior, package, tuning=True)[1]


def propose(action, payload, prior, package, defense, review):
    return _safe(action, payload, prior, package)


def _validate(row, prior, package, defense, review):
    data = row["data"]
    payload = {k: data[k] for k in _FIELDS[row["kind"]]}
    saved = None
    if row["kind"] == "experiment":
        saved = data["measurements"]
        require(type(saved) is dict)
    if row["kind"] == "scenario":
        origin = passive._origin(package, payload["association_id"])
        require(row["case_revision"] >= 2 and origin.imported_at <= datetime.fromisoformat(row["created_at"]))
    _, expected, refs = _safe(row["kind"], payload, prior, package, saved=saved)
    require(encoded(data) == encoded(expected) and row["references"] == refs, "invalid_history")


VALIDATORS = {kind: _validate for kind in _FIELDS}

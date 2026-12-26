"""Committed case records only. No authority, scheduling or storage on decode."""
from datetime import datetime, timezone
from types import MappingProxyType
from uuid import UUID

from services.api import case_package
from services.api.defense import portable_metadata, structure_budget
from services.api.defense.engine_inputs import digest, encoded
from services.api.errors import Problem

MAX_BYTES = 8 << 20
# A reversal contains a 1,000-character printable reason (up to 4,000
# UTF-8 bytes), fixed metadata, UUIDs, one reference and two seals.
REVERSAL_BYTES = 8192


def reversals(rows):
    return sum((row["kind"] == "promote") - (row["kind"] == "rollback") for row in rows)


_INVALID = "Invalid Workbench appendix"
_FIELDS = {"id", "generation", "case_revision", "kind", "created_at", "references", "data"}
_ROOT = {"schema_version", "case_id", "case_revision", "generation", "excluded_drafts", "records"}
_ERRORS = (ValueError, KeyError, TypeError, AttributeError, IndexError, RecursionError, OverflowError, Problem)


def _require(ok):
    if not ok:
        raise ValueError(_INVALID)


def _identity(value):
    _require(type(value) is str and len(value) == 36)
    key = UUID(value)
    _require(key.int and str(key) == value)
    return key


def _number(value, low, high):
    _require(type(value) is int and low <= value <= high)


def _instant(value):
    _require(type(value) is str and len(value) in (25, 32))
    stamp = datetime.fromisoformat(value)
    _require(stamp.tzinfo is not None and stamp.astimezone(timezone.utc).isoformat() == value)
    return stamp


def _research_note(record, prior, package, defense, review):
    data = record["data"]
    _require(not record["references"] and record["case_revision"] >= 2)
    from . import research
    research.clean(data, _instant(record["created_at"]))
    citation = case_package.Citation.model_validate_json(encoded(
        {k: v for k, v in data.items() if k not in ("passage_sha256", "expires_at")}))
    _require(str(citation.association_id) == data["association_id"])
    origin = next((item for item in package.snapshot.origins if item.id == citation.association_id), None)
    _require(origin is not None and origin.case_id == package.snapshot.case.id
             and origin.imported_at <= _instant(record["created_at"]))
    passage = case_package.passage(origin, citation, package.blobs[origin.sha256])
    _require(passage == data["passage_sha256"])


def _seal(case_id, previous, row):
    return digest(["workbench-record-v1", case_id, previous, row])


def build(case_id, case_revision, records, *, excluded_drafts=0):
    """Seal ordered, unsealed rows. Use validate with the authorized package before publication."""
    case_id = str(case_id)
    _identity(case_id)
    _number(case_revision, 1, 2147483646)
    _number(excluded_drafts, 0, 9007199254740991)
    rows, previous = [], None
    for row in records:
        _require(type(row) is dict and row.keys() == _FIELDS)
        previous = _seal(case_id, previous, row)
        rows.append(dict(row, sha256=previous))
    body = dict(schema_version=1, case_id=case_id, case_revision=case_revision, generation=len(rows),
                excluded_drafts=excluded_drafts, records=rows)
    return dict(body, sha256=digest(body))


def _validate(appendix, package, defense, review, validators):
    case = package.snapshot.case
    _require(type(appendix) is dict and appendix.keys() == _ROOT | {"sha256"})
    raw = encoded(appendix)
    _require(len(raw) <= MAX_BYTES)
    containers, separators = structure_budget.check(raw)
    portable_metadata.validate(appendix)
    _require(_identity(appendix["case_id"]) == case.id and type(appendix["records"]) is list)
    _number(appendix["schema_version"], 1, 1)
    _number(appendix["case_revision"], case.revision, case.revision)
    _number(appendix["excluded_drafts"], 0, 9007199254740991)
    count = len(appendix["records"])
    _number(appendix["generation"], count, count)
    _require(appendix["sha256"] == digest({k: appendix[k] for k in _ROOT}))

    # Only application-supplied validators can add a kind. Never dispatch by
    # importing a name from the wire or replacing a built-in validator.
    registry = dict(validators or {})
    _require("research_note" not in registry)
    registry["research_note"] = _research_note
    prior = {}
    previous, stamp, revision = None, case.created_at, 1
    for generation, row in enumerate(appendix["records"], 1):
        _require(type(row) is dict and row.keys() == _FIELDS | {"sha256"})
        _identity(row["id"])
        _require(row["id"] not in prior and type(row["data"]) is dict and type(row["kind"]) is str)
        _number(row["generation"], generation, generation)
        _number(row["case_revision"], revision, case.revision)
        revision = row["case_revision"]
        current = _instant(row["created_at"])
        _require(current >= stamp)
        stamp = current
        refs = row["references"]
        _require(type(refs) is list and all(type(key) is str and key in prior for key in refs)
                 and len(set(refs)) == len(refs))
        previous = _seal(appendix["case_id"], previous, {k: row[k] for k in _FIELDS})
        _require(previous == row["sha256"])
        check = registry[row["kind"]]
        _require(check(row, MappingProxyType(prior), package, defense, review) is None)
        prior[row["id"]] = row
    pending = reversals(prior.values())
    _require(0 <= pending <= 3 and len(raw) + pending * REVERSAL_BYTES <= MAX_BYTES)
    _require(containers + pending * 8 <= structure_budget.MAX_CONTAINERS
             and separators + pending * 64 <= structure_budget.MAX_SEPARATORS)
    return appendix


def validate(appendix, package, defense, review, *, validators=None):
    """Validate against an already verified v4 snapshot. Kind checks return None or raise ValueError."""
    try:
        return _validate(appendix, package, defense, review, validators)
    except _ERRORS:
        pass
    raise ValueError(_INVALID)

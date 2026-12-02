"""Opt-in single-run metadata export with current trusted caller authority."""
from dataclasses import dataclass
from datetime import datetime
from uuid import UUID

from packages.contracts.evidence.models import Location
from packages.contracts.investigation.portable_report import (
    EvidenceInput, MAX_LOCATIONS, MAX_REPORT_BYTES, RunReportWindow, compose_portable_report,
)
from packages.contracts.investigation.run_timeline import MAX_SEQUENCE
from services.api.runs.contracts import RunEvent
from services.api.runs.timeline import MAX_PAGE_EVENTS, bind_run_timeline


_MESSAGES = {
    "invalid_context": "Supply trusted single-run read-only report callbacks.",
    "invalid_window": "Supply a bounded explicit report window and references.",
    "forbidden": "Current report authority or connection is unavailable.",
    "reader_failed": "The authorized run window is unavailable.",
    "invalid_evidence": "The authorized evidence selection is unavailable or invalid.",
    "report_failed": "The portable run report could not be composed.",
}


class RunReportCapabilityError(ValueError):
    def __init__(self, code):
        self.code = code
        super().__init__(_MESSAGES[code])


class _Refusal(Exception):
    __slots__ = ("code",)

    def __init__(self, code):
        self.code = code


@dataclass(frozen=True, slots=True)
class AuthorizedEvidenceSelection:
    run_id: UUID
    requested_location_ids: tuple
    evidence: tuple
    coverage: str = "requested_ids_only"


def _uuid(value):
    if type(value) is not UUID:
        raise ValueError()
    bits = value.int
    if type(bits) is not int or not 0 < bits < 2**128:
        raise ValueError()
    return UUID(int=bits)


def _refs(values):
    if type(values) is not tuple or len(values) > MAX_LOCATIONS:
        raise ValueError()
    result = tuple(_uuid(value) for value in values)
    if len({value.int for value in result}) != len(result):
        raise ValueError()
    return tuple(sorted(result, key=lambda value: value.int))


def bind_authorized_portable_run_report(connection, run_id, *, current_authority,
                                        read_page, read_evidence):
    """Bind only from trusted authenticated caller context, never model identities.

    Caller owns a nonconcurrent live connection and callback deadlines/lifecycle.
    current_authority() checks this fixed caller/run and export access now, returning
    exactly True. read_page(fixed_run, after, limit) returns the shipped RunEventPage.
    read_evidence(fixed_run, requested_ids) must authorize each item for that same
    caller and return an AuthorizedEvidenceSelection, including only permitted
    requested locations. Omitted IDs remain missing, not proof of nonexistence.
    This port contract does not confer evidence authority from a run grant alone.

    No connection is acquired, reconnected, closed, committed or rolled back here.
    No hard timeout or atomic cross-callback authority snapshot is established.
    """
    fixed_run, valid = None, False
    try:
        fixed_run = _uuid(run_id)
        valid = all(callable(value) for value in (current_authority, read_page, read_evidence))
    except Exception:
        pass
    if not valid:
        raise RunReportCapabilityError("invalid_context")

    def live():
        try:
            return connection.closed is False and connection.invalidated is False
        except Exception:
            return False

    denied = False

    def authorize():
        nonlocal denied
        allowed = False
        if not denied and live():
            try:
                allowed = current_authority() is True and live()
            except Exception:
                pass
        denied = not allowed
        return allowed

    def page(requested_run, after, limit):
        if not live() or requested_run != fixed_run:
            raise _Refusal("forbidden")
        return read_page(requested_run, after, limit)

    timeline_reader = bind_run_timeline(fixed_run, current_authority=authorize, read_page=page)

    def export(*, after_sequence=0, limit=25, location_ids=()):
        def perform():
            if (type(after_sequence) is not int or not 0 <= after_sequence <= MAX_SEQUENCE
                    or type(limit) is not int or not 1 <= limit <= MAX_PAGE_EVENTS):
                raise _Refusal("invalid_window")
            try:
                refs = _refs(location_ids)
            except Exception:
                raise _Refusal("invalid_window") from None
            if not authorize():
                raise _Refusal("forbidden")
            try:
                timeline = timeline_reader(after_sequence=after_sequence, limit=limit)
            except Exception:
                raise _Refusal("forbidden" if denied or not live() else "reader_failed") from None
            if not authorize():
                raise _Refusal("forbidden")
            selection_failed = False
            try:
                selection = read_evidence(fixed_run, refs)
            except Exception:
                selection_failed = True
            if selection_failed:
                raise _Refusal("invalid_evidence")
            if not live() or not authorize():
                raise _Refusal("forbidden")
            try:
                if type(selection) is not AuthorizedEvidenceSelection:
                    raise ValueError()
                selected_run, selected_refs, evidence, coverage = (
                    object.__getattribute__(selection, key) for key in
                    ("run_id", "requested_location_ids", "evidence", "coverage"))
                if (_uuid(selected_run) != fixed_run or _refs(selected_refs) != refs
                        or type(coverage) is not str or coverage != "requested_ids_only"
                        or type(evidence) is not tuple or len(evidence) > len(refs)):
                    raise ValueError()
                seen = set()
                for item in evidence:
                    if type(item) is not EvidenceInput:
                        raise ValueError()
                    location = object.__getattribute__(item, "location")
                    # Composition re-admits all DTO metadata; this preliminary
                    # identity check cannot expand the authorized requested set.
                    if type(location) is not Location:
                        raise ValueError()
                    fields = object.__getattribute__(location, "__dict__")
                    if type(fields) is not dict or len(fields) > len(Location.model_fields):
                        raise ValueError()
                    keys = tuple(fields)
                    if any(type(key) is not str for key in keys) or "id" not in fields:
                        raise ValueError()
                    identity = _uuid(fields["id"])
                    if identity not in refs or identity.int in seen:
                        raise ValueError()
                    seen.add(identity.int)
            except Exception:
                raise _Refusal("invalid_evidence") from None
            try:
                rows = tuple(RunEvent.model_construct(run_id=fixed_run, schema_version=1,
                    sequence=entry.sequence, type=entry.event_type,
                    attempt_id=UUID(entry.attempt_id) if entry.attempt_id is not None else None,
                    occurred_at=datetime.fromisoformat(entry.occurred_at_original), payload={})
                    for entry in timeline.entries)
                report = compose_portable_report((RunReportWindow(fixed_run, rows,
                    timeline.after_sequence, timeline.has_more, refs),), evidence)
                if {item.location_id for item in report.evidence} != {str(ref) for ref in refs}:
                    raise ValueError()
                encoded = report.canonical_json()
                if type(encoded) is not bytes or len(encoded) > MAX_REPORT_BYTES:
                    raise ValueError()
            except Exception:
                raise _Refusal("report_failed") from None
            if not authorize():
                raise _Refusal("forbidden")
            return encoded

        failure = None
        try:
            return perform()
        except _Refusal as error:
            failure = "report_failed"
            if type(error) is _Refusal:
                try:
                    candidate = object.__getattribute__(error, "code")
                    if type(candidate) is str and len(candidate) <= 32 and candidate in _MESSAGES:
                        failure = candidate
                except Exception:
                    pass
        except Exception:
            failure = "report_failed"
        if type(failure) is not str or failure not in _MESSAGES:
            failure = "report_failed"
        raise RunReportCapabilityError(failure)

    return export

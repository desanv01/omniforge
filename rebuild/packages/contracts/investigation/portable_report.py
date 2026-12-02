"""Bounded portable metadata from supplied run windows and evidence locations."""
from dataclasses import asdict, dataclass
import hashlib
import json
from uuid import UUID

from packages.contracts.evidence.models import Artifact, Location
from packages.contracts.investigation.run_timeline import Timeline, project_timeline
from services.api.runs.contracts import RunEvent


MAX_WINDOWS = 8
MAX_EVENTS = 1000
MAX_LOCATIONS = 32
MAX_EVIDENCE_BYTES = 1024 * 1024
MAX_TOTAL_EVIDENCE_BYTES = 4 * 1024 * 1024
MAX_REPORT_BYTES = 256 * 1024
_EVENT_FIELDS = ("run_id", "schema_version", "sequence", "type", "attempt_id", "occurred_at")
_ERRORS = {
    "invalid_input": "Supply closed portable report inputs.",
    "limit_exceeded": "Supplied report inputs exceed fixed limits.",
    "invalid_window": "Supply valid independent run windows.",
    "invalid_evidence": "Supply consistent evidence identities and bounds.",
    "report_limit": "Portable report metadata exceeds its fixed byte ceiling.",
}


class PortableReportError(ValueError):
    def __init__(self, code):
        self.code = code
        super().__init__(_ERRORS[code])


@dataclass(frozen=True, slots=True)
class RunReportWindow:
    run_id: UUID
    events: tuple
    after_sequence: int
    has_more: bool
    location_ids: tuple = ()


@dataclass(frozen=True, slots=True)
class EvidenceInput:
    location: Location
    artifact: Artifact | None = None
    original_bytes: bytes | None = None


@dataclass(frozen=True, slots=True)
class PortableWindow:
    timeline: Timeline
    location_ids: tuple[str, ...]
    reference_relationship: str = "caller_supplied_not_attested"


@dataclass(frozen=True, slots=True)
class PortableLocation:
    location_id: str
    status: str
    association_id: str | None = None
    sha256: str | None = None
    kind: str | None = None
    start: int | None = None
    end: int | None = None
    encoding: str | None = None
    verification_scope: str = "supplied_content_identity_and_extent_only"


@dataclass(frozen=True, slots=True)
class PortableRunReport:
    windows: tuple[PortableWindow, ...]
    evidence: tuple[PortableLocation, ...]
    partial_windows: bool
    unresolved_evidence: bool
    schema_version: int = 1
    authority: str = "supplied_metadata_only"
    journal_completeness: str = "not_attested_caller_boundaries_only"
    terminal_state: str = "not_inferred_from_labels"
    cleanup: str = "not_inferred_from_labels_or_absence"
    claim_verification: str = "not_performed"
    association_relationships: str = "not_attested"
    inaccessible_data: str = "not_acquired"

    def canonical_json(self):
        encoded = json.dumps(asdict(self), sort_keys=True, separators=(",", ":"),
                             ensure_ascii=True, allow_nan=False).encode("ascii")
        if len(encoded) > MAX_REPORT_BYTES:
            raise PortableReportError("report_limit")
        return encoded

    @property
    def identity(self):
        return hashlib.sha256(b"omniforge-portable-run-report-v1\x00" + self.canonical_json()).hexdigest()


def _id(value):
    if type(value) is not UUID:
        raise PortableReportError("invalid_input")
    bits = value.int
    if type(bits) is not int or not 0 < bits < 2**128:
        raise PortableReportError("invalid_input")
    return UUID(int=bits)


def _fields(value, model, names, allowed):
    if type(value) is not model:
        raise PortableReportError("invalid_input")
    data = object.__getattribute__(value, "__dict__")
    if type(data) is not dict or len(data) > len(allowed):
        raise PortableReportError("invalid_input")
    keys = tuple(data)
    if any(type(key) is not str for key in keys):
        raise PortableReportError("invalid_input")
    if any(key not in allowed for key in keys) or any(name not in data for name in names):
        raise PortableReportError("invalid_input")
    return {name: data[name] for name in names}


def _compose(windows, evidence):
    if type(windows) is not tuple or type(evidence) is not tuple:
        raise PortableReportError("invalid_input")
    if len(windows) > MAX_WINDOWS or len(evidence) > MAX_LOCATIONS:
        raise PortableReportError("limit_exceeded")
    captured, event_total = [], 0
    for window in windows:
        if type(window) is not RunReportWindow:
            raise PortableReportError("invalid_input")
        run, events, after, more, refs = (object.__getattribute__(window, key)
            for key in ("run_id", "events", "after_sequence", "has_more", "location_ids"))
        if type(events) is not tuple or type(refs) is not tuple:
            raise PortableReportError("invalid_input")
        event_total += len(events)
        if event_total > MAX_EVENTS or len(refs) > MAX_LOCATIONS:
            raise PortableReportError("limit_exceeded")
        captured.append((_id(run), events, after, more, refs))
    seen, detached, requested = set(), [], set()
    for run, events, after, more, refs in captured:
        if run.int in seen:
            raise PortableReportError("invalid_window")
        seen.add(run.int)
        ref_ids = tuple(str(_id(ref)) for ref in refs)
        if len(set(ref_ids)) != len(ref_ids):
            raise PortableReportError("invalid_evidence")
        requested.update(ref_ids)
        rows = []
        for row in events:
            data = _fields(row, RunEvent, _EVENT_FIELDS, (*_EVENT_FIELDS, "payload"))
            data["run_id"] = _id(data["run_id"])
            if data["attempt_id"] is not None:
                data["attempt_id"] = _id(data["attempt_id"])
            rows.append(RunEvent.model_construct(**data, payload={}))
        detached.append((run, tuple(rows), after, more, tuple(sorted(ref_ids))))
    locations, total_bytes = {}, 0
    for item in evidence:
        if type(item) is not EvidenceInput:
            raise PortableReportError("invalid_input")
        original, artifact, location = (object.__getattribute__(item, key)
                                      for key in ("original_bytes", "artifact", "location"))
        location_fields = tuple(Location.model_fields)
        data = _fields(location, Location, location_fields, location_fields)
        data["id"], data["association_id"] = _id(data["id"]), _id(data["association_id"])
        if type(data["start"]) is not int or type(data["end"]) is not int:
            raise PortableReportError("invalid_evidence")
        if data["end"] > 2**63 - 1:
            raise PortableReportError("invalid_evidence")
        clean = Location.model_validate(data, strict=True)
        key = str(clean.id)
        if key in locations:
            raise PortableReportError("invalid_evidence")
        if artifact is not None:
            artifact_fields = tuple(Artifact.model_fields)
            data = _fields(artifact, Artifact, artifact_fields, artifact_fields)
            data["id"] = _id(data["id"])
            admitted_artifact = Artifact.model_validate(data, strict=True)
            if admitted_artifact.sha256 != clean.sha256:
                raise PortableReportError("invalid_evidence")
            if clean.kind == "bytes" and clean.end > admitted_artifact.bytes:
                raise PortableReportError("invalid_evidence")
        elif original is not None:
            raise PortableReportError("invalid_evidence")
        status = "supplied_unverified"
        if original is not None:
            if type(original) is not bytes:
                raise PortableReportError("invalid_evidence")
            total_bytes += len(original)
            if len(original) > MAX_EVIDENCE_BYTES or total_bytes > MAX_TOTAL_EVIDENCE_BYTES:
                raise PortableReportError("limit_exceeded")
            if len(original) != admitted_artifact.bytes or hashlib.sha256(original).hexdigest() != clean.sha256:
                raise PortableReportError("invalid_evidence")
            if clean.kind == "lines":
                original.decode("utf-8", errors="strict")
                line_count = original.count(b"\n") + int(bool(original) and not original.endswith(b"\n"))
                if clean.end > line_count:
                    raise PortableReportError("invalid_evidence")
            status = "verified_supplied_bytes"
        locations[key] = PortableLocation(key, status, str(clean.association_id), clean.sha256,
                                          clean.kind, clean.start, clean.end, clean.encoding)
    for key in requested - locations.keys():
        locations[key] = PortableLocation(key, "missing", verification_scope="not_available")
    if len(locations) > MAX_LOCATIONS:
        raise PortableReportError("limit_exceeded")
    projected = []
    for run, rows, after, more, refs in detached:
        timeline = project_timeline(run, rows, after_sequence=after, has_more=more)
        projected.append(PortableWindow(timeline, refs))
    report = PortableRunReport(tuple(sorted(projected, key=lambda row: row.timeline.run_id)),
        tuple(locations[key] for key in sorted(locations)), any(row.timeline.partial for row in projected),
        any(row.status != "verified_supplied_bytes" for row in locations.values()))
    report.canonical_json()
    return report


def compose_portable_report(windows, evidence=()):
    """Return immutable metadata only; no acquisition, claim verification or payloads."""
    code = None
    try:
        return _compose(windows, evidence)
    except PortableReportError as error:
        code = error.code
    except Exception:
        code = "invalid_input"
    if type(code) is not str or code not in _ERRORS:
        code = "invalid_input"
    raise PortableReportError(code)

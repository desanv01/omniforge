"""Redacted counts over explicitly supplied windows; no run-state authority."""
from dataclasses import asdict, dataclass
import json
from uuid import UUID

from packages.contracts.investigation.run_timeline import MAX_EVENTS, project_timeline
from services.api.runs.contracts import RunEvent


MAX_WINDOWS = 32
MAX_TOTAL_EVENTS = 1000
MAX_REPORT_BYTES = 4096
_METADATA = ("run_id", "schema_version", "sequence", "type", "attempt_id", "occurred_at")
_DTO_KEYS = frozenset((*_METADATA, "payload"))
_ERRORS = {
    "invalid_input": "Supply the closed tuple of run-event windows.",
    "budget_exceeded": "Supplied windows exceed the diagnostics budget.",
    "duplicate_run": "Supply at most one window for each run.",
    "invalid_events": "Supply valid metadata in every run-event window.",
    "report_limit": "The redacted report exceeds its fixed byte ceiling.",
}


class RunDiagnosticsError(ValueError):
    def __init__(self, code):
        self.code = code
        super().__init__(_ERRORS[code])


@dataclass(frozen=True, slots=True)
class RunWindow:
    run_id: UUID
    events: tuple
    after_sequence: int
    has_more: bool


@dataclass(frozen=True, slots=True)
class LabelCount:
    label: str
    observed_event_count: int


@dataclass(frozen=True, slots=True)
class WindowShapeCount:
    event_presence: str
    cursor_boundary: str
    has_more_claim: bool
    window_count: int


@dataclass(frozen=True, slots=True)
class RunDiagnostics:
    supplied_window_count: int
    observed_event_count: int
    event_label_counts: tuple[LabelCount, ...]
    window_shape_counts: tuple[WindowShapeCount, ...]
    schema_version: int = 1
    authority: str = "supplied_window_metadata_only"
    label_count_unit: str = "observed_events_not_runs"
    window_count_unit: str = "one_supplied_window_per_distinct_run"
    completeness: str = "caller_boundaries_only_not_authoritative"
    terminal_state: str = "not_assessed"
    cleanup: str = "not_assessed"
    resource_token_cost_measurements: str = "not_assessed"

    def canonical_json(self):
        encoded = json.dumps(asdict(self), sort_keys=True, separators=(",", ":"),
                             ensure_ascii=True, allow_nan=False).encode("ascii")
        if len(encoded) > MAX_REPORT_BYTES:
            raise RunDiagnosticsError("report_limit")
        return encoded


def _uuid(value):
    if type(value) is not UUID or type(value.int) is not int or not 0 < value.int < 2**128:
        raise RunDiagnosticsError("invalid_events")
    return UUID(int=value.int)


def _summarize(windows):
    """Validate all windows, then aggregate the real shipped metadata projector.

    Payload attributes and values are never accessed. Metadata is detached before
    any projection can invoke caller tzinfo code. No journal/store is consulted.
    """
    if type(windows) is not tuple:
        raise RunDiagnosticsError("invalid_input")
    if len(windows) > MAX_WINDOWS:
        raise RunDiagnosticsError("budget_exceeded")
    total, captured = 0, []
    for window in windows:
        if type(window) is not RunWindow:
            raise RunDiagnosticsError("invalid_input")
        try:
            run_id, events, after_sequence, has_more = (
                object.__getattribute__(window, name)
                for name in ("run_id", "events", "after_sequence", "has_more"))
        except Exception:
            raise RunDiagnosticsError("invalid_input") from None
        if type(events) is not tuple:
            raise RunDiagnosticsError("invalid_input")
        captured.append((run_id, events, after_sequence, has_more))
        total += len(events)
        if len(events) > MAX_EVENTS or total > MAX_TOTAL_EVENTS:
            raise RunDiagnosticsError("budget_exceeded")
    detached, seen = [], set()
    try:
        for supplied_run, supplied_events, after_sequence, has_more in captured:
            run_id = _uuid(supplied_run)
            if run_id.int in seen:
                raise RunDiagnosticsError("duplicate_run")
            seen.add(run_id.int)
            events = []
            for event in supplied_events:
                if type(event) is not RunEvent:
                    raise RunDiagnosticsError("invalid_events")
                fields = object.__getattribute__(event, "__dict__")
                if type(fields) is not dict or len(fields) > len(_DTO_KEYS):
                    raise RunDiagnosticsError("invalid_events")
                # Iterating an exact dict yields keys without hashing/comparing
                # them. Reject callback-bearing keys before any dict lookup.
                keys = tuple(fields)
                if any(type(key) is not str for key in keys):
                    raise RunDiagnosticsError("invalid_events")
                if any(key not in _DTO_KEYS for key in keys) or any(key not in fields for key in _METADATA):
                    raise RunDiagnosticsError("invalid_events")
                metadata = {key: fields[key] for key in _METADATA}
                metadata["run_id"] = _uuid(metadata["run_id"])
                if metadata["attempt_id"] is not None:
                    metadata["attempt_id"] = _uuid(metadata["attempt_id"])
                events.append(RunEvent.model_construct(**metadata, payload={}))
            detached.append(RunWindow(run_id, tuple(events), after_sequence, has_more))
        labels = {}
        shapes = {(presence, boundary, more): 0 for presence in ("empty", "nonempty")
                  for boundary in ("from_zero", "after_cursor") for more in (False, True)}
        for window in detached:
            timeline = project_timeline(window.run_id, window.events,
                                        after_sequence=window.after_sequence, has_more=window.has_more)
            for entry in timeline.entries:
                labels[entry.event_type] = labels.get(entry.event_type, 0) + 1
            shapes[("nonempty" if timeline.entries else "empty",
                    "after_cursor" if timeline.after_sequence else "from_zero", timeline.has_more)] += 1
    except RunDiagnosticsError:
        raise
    except Exception:
        raise RunDiagnosticsError("invalid_events") from None
    observed_total = sum(labels.values())
    if observed_total != total:
        raise RunDiagnosticsError("invalid_events")
    report = RunDiagnostics(len(detached), observed_total,
                            tuple(LabelCount(label, labels[label]) for label in sorted(labels)),
                            tuple(WindowShapeCount(*shape, shapes[shape]) for shape in sorted(shapes)))
    report.canonical_json()  # Enforce the serialized bound before returning.
    return report


def summarize_run_windows(windows):
    """Return only a fully admitted redacted report, or a context-free fixed error."""
    failure = None
    try:
        return _summarize(windows)
    except RunDiagnosticsError as error:
        failure = error.code
    except Exception:
        failure = "invalid_events"
    # Raise outside dependency exception handlers: even __context__ contains no
    # supplied metadata, parser details or callback exception text.
    if type(failure) is not str or failure not in _ERRORS:
        failure = "invalid_events"
    raise RunDiagnosticsError(failure)

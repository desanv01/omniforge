"""Portable metadata for supplied RunEvent windows; no run-state authority."""
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import hashlib
import json
from typing import get_args
from uuid import UUID

from services.api.runs.contracts import RunEvent


MAX_EVENTS = 1000
MAX_SEQUENCE = 2**63 - 1
EVENT_TYPES = frozenset(get_args(RunEvent.model_fields['type'].annotation))
_TERMINAL_LOOKING = frozenset({'canceled', 'interrupted', 'succeeded', 'failed', 'uncertain'})


class TimelineError(ValueError):
    """Fixed errors without payload, supplied IDs or parser diagnostic reflection."""


def _uuid(value):
    if type(value) is not UUID:
        raise TimelineError('invalid_uuid')
    bits = getattr(value, 'int', None)
    if type(bits) is not int or not 0 < bits < 2**128:
        raise TimelineError('invalid_uuid')
    return str(UUID(int=bits))  # Do not retain caller UUID metadata.


def _timestamp(value):
    if type(value) is not datetime:
        raise TimelineError('invalid_timestamp')
    failed = False
    try:
        offset = value.utcoffset()
        if offset is None:
            failed = True
        else:
            # Resolve the caller's possibly stateful tzinfo exactly once. Both
            # strings must describe the same trusted fixed-offset snapshot.
            snapshot = value.replace(tzinfo=timezone(offset))
            original = snapshot.isoformat()
            utc = snapshot.astimezone(timezone.utc).isoformat().replace('+00:00', 'Z')
    except Exception:
        failed = True
    if failed:
        raise TimelineError('invalid_timestamp')
    return original, utc


@dataclass(frozen=True)
class TimelineEntry:
    sequence: int
    event_type: str
    attempt_id: str | None
    occurred_at_original: str
    occurred_at_utc: str
    terminal_looking_label: bool
    cleanup_label: bool


@dataclass(frozen=True)
class Timeline:
    run_id: str
    after_sequence: int
    next_after: int
    has_more: bool
    partial: bool
    entries: tuple[TimelineEntry, ...]
    schema_version: int = 1
    authority: str = 'supplied_metadata_only'

    def canonical_json(self):
        return json.dumps(asdict(self), ensure_ascii=True, sort_keys=True,
                          separators=(',', ':'), allow_nan=False)

    @property
    def identity(self):
        return hashlib.sha256(self.canonical_json().encode('ascii')).hexdigest()


def project_timeline(run_id, events, *, after_sequence, has_more):
    """Project one explicitly bounded supplied cursor window without payload access.

    after_sequence/has_more are supplied completeness claims, not DB verification.
    A terminal-looking last label cannot override partiality or establish cleanup.
    """
    canonical_run = _uuid(run_id)
    if type(after_sequence) is not int or not 0 <= after_sequence <= MAX_SEQUENCE:
        raise TimelineError('invalid_sequence_bound')
    if type(has_more) is not bool:
        raise TimelineError('invalid_partiality')
    if type(events) is not tuple or len(events) > MAX_EVENTS:
        raise TimelineError('invalid_event_batch')
    entries = []
    previous = after_sequence
    for event in events:
        if type(event) is not RunEvent:
            raise TimelineError('invalid_event')
        if any(name not in event.__dict__ for name in
               ('run_id', 'schema_version', 'sequence', 'type', 'attempt_id', 'occurred_at')):
            raise TimelineError('invalid_event_metadata')
        if _uuid(event.run_id) != canonical_run:
            raise TimelineError('wrong_run')
        if type(event.schema_version) is not int or event.schema_version != 1:
            raise TimelineError('invalid_event_schema')
        if type(event.sequence) is not int or not 1 <= event.sequence <= MAX_SEQUENCE:
            raise TimelineError('invalid_sequence')
        if event.sequence != previous + 1:
            raise TimelineError('noncontiguous_sequence')
        if type(event.type) is not str or event.type not in EVENT_TYPES:
            raise TimelineError('invalid_event_type')
        attempt = _uuid(event.attempt_id) if event.attempt_id is not None else None
        original, utc = _timestamp(event.occurred_at)
        entries.append(TimelineEntry(event.sequence, event.type, attempt, original, utc,
                                     event.type in _TERMINAL_LOOKING, event.type.startswith('cleanup_')))
        previous = event.sequence
    return Timeline(canonical_run, after_sequence, previous, has_more,
                    after_sequence != 0 or has_more, tuple(entries))

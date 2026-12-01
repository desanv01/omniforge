"""Immutable normalization of supplied event bytes and separate time metadata."""
from dataclasses import dataclass, field
from datetime import datetime
import hashlib
import json

from packages.contracts.evidence.capture import parse_capture


MAX_ORIGINAL_BYTES = 2 * 1024 * 1024
MAX_TIMESTAMP_CHARACTERS = 32


class EventProvenanceError(ValueError):
    """Fixed safe errors; original content and rejected lexemes are not echoed."""


def _identity(value):
    if type(value) is not str or not 1 <= len(value) <= 200 or value != value.strip():
        raise EventProvenanceError("invalid_identity")
    if any(ord(char) < 32 or ord(char) == 127 or 0xD800 <= ord(char) <= 0xDFFF for char in value):
        raise EventProvenanceError("invalid_identity")


@dataclass(frozen=True)
class ObservedTime:
    original: str | None
    offset: str | None
    utc: datetime | None
    provenance: str


def _timestamp(value, *, role, optional):
    if value is None and optional:
        parsed = parse_capture(None)
    else:
        # RFC3339 ASCII subset of the accepted capture policy. -00:00 means
        # unknown local offset: converting it to known UTC would invent certainty.
        if (type(value) is not str or not 1 <= len(value) <= MAX_TIMESTAMP_CHARACTERS
                or not value.isascii() or value.endswith("-00:00")):
            raise EventProvenanceError("invalid_" + role + "_timestamp")
        failed = False
        try:
            parsed = parse_capture(value)
        except (ValueError, OverflowError, TypeError):
            failed = True
        if failed:
            # Raise outside the parser handler: no raw lexical error context.
            raise EventProvenanceError("invalid_" + role + "_timestamp")
    return ObservedTime(parsed["captured_at_original"], parsed["captured_at_offset"],
                        parsed["captured_at"], parsed["captured_at_provenance"])


@dataclass(frozen=True)
class EventProvenance:
    """At most one supplied event; no extraction, acquisition or deduplication.

    Times are caller-supplied observations, not verified facts from the payload.
    Source/event IDs are stable caller identities; hash binds exact supplied bytes.
    """
    source_id: str
    event_id: str
    mapping_version: str
    original_bytes: bytes = field(repr=False)
    event_timestamp: str | None
    ingest_timestamp: str
    sha256: str = field(init=False)
    byte_count: int = field(init=False)
    event_time: ObservedTime = field(init=False)
    ingest_time: ObservedTime = field(init=False)

    def __post_init__(self):
        for value in (self.source_id, self.event_id, self.mapping_version):
            _identity(value)
        if type(self.original_bytes) is not bytes:
            raise EventProvenanceError("original_must_be_bytes")
        if not 1 <= len(self.original_bytes) <= MAX_ORIGINAL_BYTES:
            raise EventProvenanceError("original_size_invalid")
        event_time = _timestamp(self.event_timestamp, role="event", optional=True)
        ingest_time = _timestamp(self.ingest_timestamp, role="ingest", optional=False)
        object.__setattr__(self, "sha256", hashlib.sha256(self.original_bytes).hexdigest())
        object.__setattr__(self, "byte_count", len(self.original_bytes))
        object.__setattr__(self, "event_time", event_time)
        object.__setattr__(self, "ingest_time", ingest_time)

    @property
    def identity(self):
        """Versioned normalization receipt key, not stable event deduplication ID.

        Exact time lexemes participate: two spellings of the same instant retain
        separate provenance. Source, mapping and content changes also invalidate it.
        """
        body = ["detection-event-provenance-v1", self.source_id, self.event_id,
                self.mapping_version, self.sha256, self.byte_count,
                self.event_timestamp, self.ingest_timestamp]
        return hashlib.sha256(json.dumps(body, ensure_ascii=True,
                              separators=(",", ":")).encode("ascii")).hexdigest()

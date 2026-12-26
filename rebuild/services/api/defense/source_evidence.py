"""Owner-supplied historical windows. No connector or authority here.

The existing offline parser observes a results envelope. Export lines and
tabular records use a virtual envelope and keep their original byte locators.
Its receipt digest is never the original byte digest.
"""
from dataclasses import dataclass, field
from datetime import timedelta
from hashlib import sha256
import json
import re
from typing import Annotated, Literal
from uuid import UUID

from pydantic import Field, model_validator

from infra.detection import import_events
from packages.contracts.detection import log_window_observation as window
from packages.contracts.detection.event_provenance import EventProvenance
from packages.contracts.evidence.capture import parse_capture
from . import engine_inputs, source_tabular
from .contracts import Hash, Link, Locator, Origin, Selection, Strict
from .engine_inputs import EngineError, digest, encoded

MAX_BYTES = window.MAX_BYTES
MAX_ROWS = 200
CHANNEL = Literal["audit", "alert"]
SourceID = Annotated[str, Field(pattern=r"^[A-Za-z0-9_][A-Za-z0-9_.:-]{0,99}$")]
Stamp = Annotated[str, Field(min_length=20, max_length=32)]
PROFILE = "splunk-results-json-v1"
MAPPING = "defense-splunk-export-v1"


def instant(value):
    if type(value) is not str or not value.isascii() or value.endswith("-00:00"):
        raise ValueError("Explicit offset required")
    try:
        return parse_capture(value)["captured_at"]
    except (ValueError, OverflowError):
        pass
    raise ValueError("Invalid source time")


class Read(Strict):
    channel: CHANNEL
    start: Stamp
    end: Stamp

    @model_validator(mode="after")
    def interval(self):
        if not timedelta() < instant(self.end) - instant(self.start) <= timedelta(days=1):
            raise ValueError("Choose a positive interval of at most one day")
        return self


class Supplied(Read):
    origin: Origin
    source_id: SourceID
    observed_at: Stamp
    transport_complete: bool
    format: Literal["results", "export", "csv", "jsonl"] = "results"

    @model_validator(mode="after")
    def observation(self):
        instant(self.observed_at)
        if self.origin.association_id.int == 0:
            raise ValueError("A committed origin is required")
        return self


class Event(Strict):
    stable_id: Hash
    receipt_identity: Hash
    content_sha256: Hash
    event_time_utc: str | None
    disposition: str
    start: int
    end: int
    sha256: Hash


class Evidence(Strict):
    selection: Supplied
    profile: str
    source_version: str
    mapping_version: str
    size: int
    digest: Hash
    receipt_sha256: Hash | None
    status: Literal["observed_supplied_window", "verified_empty_supplied_window", "unresolved"]
    reasons: list[str]
    terminal: bool
    observation_delay_seconds: int
    source_coverage: Literal["unknown"] = "unknown"
    actual_ingest: Literal["unknown"] = "unknown"
    rule_attribution: Literal["not_established"] = "not_established"
    events: list[Event]


def _unique(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError()
    return result


def _reject(_):
    raise ValueError()


_JSON = json.JSONDecoder(object_pairs_hook=_unique, parse_constant=_reject, parse_float=_reject)
_FIELDS = json.JSONDecoder(object_pairs_hook=_unique, parse_constant=_reject, parse_float=str, parse_int=str)


def _skip(value, index):
    return json.decoder.WHITESPACE.match(value, index).end()


def _results(value, reasons):
    # Decode the complete document first. Walk only its top-level members
    # afterwards, so a fake "results" inside a string cannot shift offsets.
    obj = _JSON.decode(value)
    if (type(obj) is not dict or set(obj) != {"init_offset", "messages", "preview", "results"}
            or type(obj["init_offset"]) is not int or type(obj["messages"]) is not list
            or type(obj["preview"]) is not bool or type(obj["results"]) is not list):
        raise ValueError()
    if obj["preview"] or obj["init_offset"]:
        reasons.add("preview_or_offset_partial")
    if obj["messages"]:
        reasons.add("source_messages_unresolved")
    if len(obj["results"]) > MAX_ROWS:
        reasons.add("row_limit")
    if reasons:
        return [], False
    pos = _skip(value, 0) + 1
    while True:
        key, pos = _JSON.raw_decode(value, _skip(value, pos))
        pos = _skip(value, _skip(value, pos) + 1)
        if key == "results":
            break
        _, pos = _JSON.raw_decode(value, pos)
        pos = _skip(value, pos) + 1
    pos = _skip(value, pos + 1)
    start = len(value[:pos].encode())
    rows = []
    for item in obj["results"]:
        _, end = _JSON.raw_decode(value, pos)
        stop = start + len(value[pos:end].encode())
        rows.append((item, start, stop))
        # Only ASCII whitespace and a comma can occur between valid members.
        if len(rows) != len(obj["results"]):
            pos = _skip(value, _skip(value, end) + 1)
            start = stop + pos - end
    return rows, True


def _lines(raw, reasons):
    rows = []
    terminal = False
    if raw.count(b"\n") > MAX_ROWS + 2:
        reasons.add("row_limit")
        return [], False
    pos = 0
    for part in raw.split(b"\n"):
        start = pos
        pos += len(part) + 1
        line = part.removesuffix(b"\r")
        if not line.strip():
            continue
        value = _JSON.decode(line.decode())
        if (terminal or type(value) is not dict or type(value.get("preview")) is not bool
                or set(value) - {"preview", "lastrow", "offset", "result", "messages"}
                or type(value.get("lastrow", False)) is not bool
                or type(value.get("messages", [])) is not list):
            raise ValueError()
        if value["preview"]:
            reasons.add("preview_or_offset_partial")
        if value.get("messages"):
            reasons.add("source_messages_unresolved")
        if "offset" in value and (type(value["offset"]) is not int or value["offset"] != len(rows)):
            reasons.add("preview_or_offset_partial")
        terminal = value.get("lastrow", False)
        if "result" in value:
            rows.append((value["result"], start, start + len(line)))
        elif not terminal and not value.get("messages"):
            raise ValueError()
    if not terminal:
        reasons.add("missing_terminal")
    if len(rows) > MAX_ROWS:
        reasons.add("row_limit")
    return ([] if reasons else rows), terminal


def _mapped(raw, selection, reasons):
    if selection.format in source_tabular.PROFILES:
        # CSV quoting is not JSON syntax. Validate framing and byte spans
        # before passing decoded values into the common provenance mapper.
        rows, terminal = source_tabular.rows(raw, selection.format, reasons)
    else:
        text = raw.decode()
        import_events._depth(text)
        rows, terminal = _lines(raw, reasons) if selection.format == "export" else _results(text, reasons)
    if reasons:
        return None, {}, terminal
    context = window.Context(selection.channel + ":" + selection.source_id, window.PROFILES[PROFILE],
                             PROFILE, MAPPING, selection.start, selection.end,
                             selection.observed_at, selection.transport_complete)
    by_receipt = {}
    results = []
    for row, start, end in rows:
        if (type(row) is not dict or set(row) != {"event_id", "_time", "_raw"}
                or type(row["_raw"]) is not str or type(row["_time"]) is not str):
            raise ValueError()
        stamp = row["_time"]
        if selection.format == "export" and re.search(r"[+-][0-9]{4}$", stamp):
            stamp = stamp[:-2] + ":" + stamp[-2:]
        item = EventProvenance(context.source_id, row["event_id"], MAPPING, row["_raw"].encode(),
                               stamp, selection.observed_at)
        by_receipt[item.identity] = (row, start, end)
        results.append({**row, "_time": stamp})
    envelope = raw if selection.format == "results" else encoded(
        dict(results=results, init_offset=0, messages=[], preview=False))
    receipt = window.observe(envelope, context=context)
    reasons.update(receipt.reasons)
    return receipt, by_receipt, terminal


def _parse(raw, selection):
    if (type(selection) is not Supplied or type(raw) is not bytes or type(selection.format) is not str
            or selection.format not in ("results", "export", *source_tabular.PROFILES)):
        raise EngineError("invalid_source")
    if len(raw) > MAX_BYTES:
        raise EngineError("source_too_large", 413)
    if sha256(raw).hexdigest() != selection.origin.sha256:
        raise EngineError("source_digest_changed", 409)
    reasons, events, originals = set(), [], {}
    receipt, terminal = None, False
    try:
        receipt, rows, terminal = _mapped(raw, selection, reasons)
        if receipt:
            for event in receipt.events:
                row, start, end = rows[event.receipt_identity]
                disposition = event.disposition
                # The shared offline contract includes both ends. The approved
                # connector instead owns [start, end), including on replay.
                if event.event_time_utc and instant(event.event_time_utc) >= instant(selection.end):
                    reasons.add("outside_window")
                    disposition = "outside_window"
                events.append(Event(stable_id=event.stable_id, receipt_identity=event.receipt_identity,
                                    content_sha256=event.content_sha256, event_time_utc=event.event_time_utc,
                                    disposition=disposition, start=start, end=end,
                                    sha256=sha256(raw[start:end]).hexdigest()))
                originals[event.stable_id] = row["_raw"]
    except (ValueError, KeyError, TypeError, OverflowError, RecursionError):
        reasons.add("malformed_or_unsupported_export")
        receipt, events, originals, terminal = None, [], {}, False
    if not selection.transport_complete:
        reasons.add("transport_partial_or_truncated")
    if reasons.intersection({"duplicate_event_identity", "conflicting_event_identity"}):
        events, originals = [], {}
    delay = instant(selection.observed_at) - instant(selection.end)
    if selection.format == "results":
        profile, version = PROFILE, window.PROFILES[PROFILE]
    elif selection.format == "export":
        profile, version = "splunk-v2-export-jsonl-v1", "splunk-enterprise-v2-export-unqualified"
    else:
        profile, version = source_tabular.PROFILES[selection.format], source_tabular.VERSION
    fields = dict(selection=selection, size=len(raw), receipt_sha256=receipt.digest if receipt else None,
                  profile=profile, source_version=version,
                  mapping_version=MAPPING, reasons=sorted(reasons), terminal=terminal,
                  observation_delay_seconds=delay.days * 86400 + delay.seconds,
                  status="unresolved" if reasons else receipt.status, events=events)
    result = Evidence(**fields, digest="0" * 64)
    seal = digest(["source-evidence-v1", result.model_dump(mode="json", exclude={"digest"})])
    return result.model_copy(update={"digest": seal}), originals


def parse_export(raw: bytes, selection: Supplied) -> Evidence:
    return _parse(raw, selection)[0]


def observe(log, selection: Supplied) -> Evidence:
    return parse_export(log.origin(selection.origin, limit=MAX_BYTES), selection)


@dataclass(frozen=True)
class Projection:
    original: bytes = field(repr=False)
    evidence: Evidence
    projection_sha256: str
    links: tuple[Link, ...]
    _supplied: bytes = field(repr=False)


def project_audit(raw: bytes, selection: Supplied) -> Projection:
    """Server-only conversion. No alert, label, ingestion or deployment inference."""
    evidence, originals = _parse(raw, selection)
    if selection.channel != "audit" or evidence.status != "observed_supplied_window":
        raise EngineError("audit_projection_unavailable")
    events = sorted(evidence.events, key=lambda item: item.start)
    projected = bytearray()
    try:
        for event in events:
            fields = _FIELDS.decode(originals[event.stable_id])
            if type(fields) is not dict or any(type(v) not in (str, bool) for v in fields.values()):
                raise ValueError()
            projected.extend(encoded(dict(event_id=event.stable_id, occurred_at=event.event_time_utc,
                                          fields=fields)) + b"\n")
            if len(projected) > engine_inputs.MAX_BYTES:
                raise ValueError()
        original = bytes(projected)
        records = engine_inputs.records(original, engine_inputs.validate_options({"format": "jsonl"}))
        links = tuple(Link(event_id=e.stable_id, projected=Locator(event_id=r.event_id, **r.locator),
                           source=Locator(event_id=e.stable_id, start=e.start, end=e.end, sha256=e.sha256))
                      for e, r in zip(events, records, strict=True))
        return Projection(original, evidence, sha256(original).hexdigest(), links, raw)
    except (ValueError, TypeError, RecursionError, OverflowError):
        pass
    raise EngineError("invalid_audit_fields")


class Binding(Strict):
    source: Supplied
    evidence_sha256: Hash
    projection: Origin
    links: list[Link]
    digest: Hash


def bind_projection(projection: Projection, selection: Selection) -> Binding:
    """Use a fresh project_audit result. Repeat from the supplied origin at restore."""
    if type(projection) is not Projection or not isinstance(selection, Selection):
        raise EngineError("audit_projection_changed", 409)
    if selection.options.format != "jsonl" or selection.tuning_association_id is not None:
        raise EngineError("audit_projection_changed", 409)
    return bind_evaluation_origin(projection, next(selection.origins()))


def bind_evaluation_origin(projection: Projection, origin: Origin) -> Binding:
    """Verify this evaluation attachment only. Never infer any tuning provenance."""
    if type(projection) is not Projection or type(origin) is not Origin:
        raise EngineError("audit_projection_changed", 409)
    source = projection.evidence.selection
    if (source.channel != "audit" or projection.evidence.status != "observed_supplied_window"
            or not origin.association_id.int
            or origin.association_id == source.origin.association_id
            or origin.sha256 != projection.projection_sha256
            or project_audit(projection._supplied, source) != projection):
        raise EngineError("audit_projection_changed", 409)
    binding = Binding(source=source, evidence_sha256=projection.evidence.digest, projection=origin,
                      links=list(projection.links), digest="0" * 64)
    seal = digest(["audit-projection-v1", binding.model_dump(mode="json", exclude={"digest"})])
    return binding.model_copy(update={"digest": seal})


class Observation(Strict):
    first_operation: UUID
    later_operation: UUID
    first_digest: Hash
    later_digest: Hash
    first_supplied_rows: int
    later_supplied_rows: int
    channel: CHANNEL
    interpretation: Literal["separate_supplied_windows"] = "separate_supplied_windows"
    policy_effect: Literal["not_established"] = "not_established"


def later_window(first_operation: UUID, first: Evidence, later_operation: UUID, later: Evidence) -> Observation:
    """Use revalidated evidence from two independently authorized operations."""
    left, right = first.selection, later.selection
    if (first_operation == later_operation or not first_operation.int or not later_operation.int
            or left.origin.association_id == right.origin.association_id
            or (left.source_id, left.channel, first.profile, first.mapping_version) !=
            (right.source_id, right.channel, later.profile, later.mapping_version)
            or instant(right.start) < instant(left.end)
            or instant(right.observed_at) <= instant(left.observed_at)
            or first.status == "unresolved" or later.status == "unresolved"):
        raise EngineError("distinct_supplied_windows_required")
    return Observation(first_operation=first_operation, later_operation=later_operation,
                       first_digest=first.digest, later_digest=later.digest,
                       first_supplied_rows=len(first.events), later_supplied_rows=len(later.events),
                       channel=left.channel)

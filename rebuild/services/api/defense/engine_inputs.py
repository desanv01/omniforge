"""Bounded, offline source profiles. All offsets address the supplied original."""
from __future__ import annotations

import csv
from dataclasses import dataclass
from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation
from hashlib import sha256
import json
import re
import unicodedata


MAX_BYTES = 2 << 20
MAX_ROWS = 1000
MAX_RECORD = 65535
MAX_RULE = 65536
_BOM = b"\xef\xbb\xbf"
_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}")
_TIME = re.compile(r"([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2})"
                   r"(?:\.([0-9]{1,9}))?(Z|[+-][0-9]{2}:[0-9]{2})")
_METADATA = {"event_id", "label", "occurred_at", "ingested_at", "group_id",
             "baseline_alert_at", "candidate_alert_at"}
_RESERVED = _METADATA | {"split", "split_membership", "ground_truth", "groundtruth",
                         "labels", "held_out", "heldout", "expected_match", "label_revision",
                         "label_origin", "label_reason"}


class EngineError(ValueError):
    """Fixed API-safe category. No parser details, user values or file names."""

    def __init__(self, code: str, status: int = 422):
        super().__init__(code)
        self.code = code
        self.status = status


def encoded(value) -> bytes:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"),
                      sort_keys=True, allow_nan=False).encode("utf-8")


def digest(value) -> str:
    return sha256(encoded(value)).hexdigest()


def _bounded(value, limit: int) -> bool:
    return (type(value) is str and len(value) <= limit and
            not any(0xd800 <= ord(c) <= 0xdfff for c in value) and
            len(value.encode()) <= limit)


def _field(value) -> bool:
    return (_bounded(value, 128) and bool(value) and value == value.strip()
            and value.casefold() not in _RESERVED and value.isprintable())


def _object(value, limit: int) -> bool:
    return type(value) is dict and len(value) <= limit and all(type(k) is str for k in value)


def validate_rule(rule: dict) -> dict:
    """Admit a closed OR-of-AND expression. Do not coerce strings or booleans."""
    if not _object(rule, 2) or rule.keys() != {"name", "any"}:
        raise EngineError("invalid_rule")
    name, branches = rule["name"], rule["any"]
    if (type(name) is not str or not 1 <= len(name) <= 120 or not name.strip()
            or not name.isprintable() or type(branches) is not list or not 1 <= len(branches) <= 24):
        raise EngineError("invalid_rule")
    pinned = {"name": name, "any": []}
    for branch in branches:
        if not _object(branch, 1) or branch.keys() != {"all"}:
            raise EngineError("invalid_branch")
        conditions = branch["all"]
        if type(conditions) is not list or not 1 <= len(conditions) <= 12:
            raise EngineError("invalid_branch")
        items = []
        for item in conditions:
            if not _object(item, 4) or item.keys() != {"field", "op", "value", "case_sensitive"}:
                raise EngineError("invalid_condition")
            if (not _field(item["field"]) or type(item["op"]) is not str
                    or item["op"] not in ("equals", "contains") or not _bounded(item["value"], 1024)
                    or not item["value"] or type(item["case_sensitive"]) is not bool):
                raise EngineError("invalid_condition")
            items.append(item.copy())
        pinned["any"].append({"all": items})
    if len(encoded(pinned)) > MAX_RULE:
        raise EngineError("rule_too_large", 413)
    return pinned


def instant_utc(value) -> tuple[datetime, int]:
    match = _TIME.fullmatch(value) if type(value) is str and len(value) <= 35 else None
    if match:
        stamp, fraction, offset = match.groups()
        if offset != "-00:00" and (offset == "Z" or int(offset[1:3]) < 24 and int(offset[4:]) < 60):
            try:
                utc = datetime.fromisoformat(stamp + offset).astimezone(timezone.utc)
                return utc, int((fraction or "").ljust(9, "0"))
            except (ValueError, OverflowError):
                pass
    raise EngineError("invalid_timestamp")


def validate_options(options: dict | None = None) -> dict:
    if options is None:
        options = {}
    if not _object(options, 5) or options.keys() - {"format", "field_map", "start", "end", "ingested_at"}:
        raise EngineError("invalid_options")
    kind, fields = options.get("format", "jsonl"), options.get("field_map", {})
    if type(kind) is not str or kind not in ("jsonl", "json", "csv", "sysmon"):
        raise EngineError("unsupported_format")
    if (not _object(fields, 64) or any(not _field(k) or not _field(v) for k, v in fields.items())
            or len(set(fields.values())) != len(fields)):
        raise EngineError("invalid_mapping")
    if "start" in options or "end" in options:
        if instant_utc(options.get("start")) > instant_utc(options.get("end")):
            raise EngineError("invalid_window")
    if kind == "sysmon":
        if "ingested_at" not in options:
            raise EngineError("ingest_time_required")
        instant_utc(options["ingested_at"])
    elif "ingested_at" in options:
        raise EngineError("invalid_options")
    return {**options, "format": kind, "field_map": fields.copy()}


def _unique(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise EngineError("duplicate_key")
    return obj


def _invalid_number(_):
    raise EngineError("invalid_number")


class _Number(str):
    """Preserve the exact Go UseNumber scalar spelling until projection."""


_JSON = json.JSONDecoder(object_pairs_hook=_unique, parse_int=_Number,
                         parse_float=_Number, parse_constant=_invalid_number)


def _lines(raw: bytes, first: int):
    while first < len(raw):
        newline = raw.find(b"\n", first)
        end = len(raw) if newline < 0 else newline + 1
        if end - first > MAX_RECORD + 1:
            raise EngineError("record_too_large", 413)
        yield first, end
        first = end


def _trim_eol(raw: bytes, end: int) -> int:
    if raw[end - 1:end] == b"\n":
        end -= 1
    return end - int(raw[end - 1:end] == b"\r")


def _jsonl(raw: bytes, first: int):
    for start, end in _lines(raw, first):
        end = _trim_eol(raw, end)
        if end - start > MAX_RECORD:
            raise EngineError("record_too_large", 413)
        if raw[start:end].strip(b" \t\r"):
            yield start, end, _JSON.decode(raw[start:end].decode())


def _json_array(raw: bytes, first: int):
    # Decode members separately to preserve byte ranges without reserializing them.
    text = raw[first:].decode()
    pos = json.decoder.WHITESPACE.match(text).end()
    if text[pos:pos + 1] != "[":
        raise EngineError("expected_json_array")
    pos = json.decoder.WHITESPACE.match(text, pos + 1).end()
    offset = first + len(text[:pos].encode())
    if text[pos:pos + 1] != "]":
        while True:
            if text[pos:pos + 1] != "{":
                raise EngineError("invalid_event")
            item, finish = _JSON.raw_decode(text, pos)
            end = offset + len(text[pos:finish].encode())
            if end - offset > MAX_RECORD:
                raise EngineError("record_too_large", 413)
            yield offset, end, item
            pos = json.decoder.WHITESPACE.match(text, finish).end()
            if text[pos:pos + 1] == "]":
                break
            if text[pos:pos + 1] != ",":
                raise EngineError("invalid_json_array")
            pos = json.decoder.WHITESPACE.match(text, pos + 1).end()
            offset = end + pos - finish  # Only ASCII whitespace and a comma.
    if json.decoder.WHITESPACE.match(text, pos + 1).end() != len(text):
        raise EngineError("invalid_json_array")


def _check_csv_quotes(raw: bytes):
    # csv.reader(strict=True) still treats a quote inside an unquoted field
    # as literal text. This profile requires such a field to be quoted.
    quoted = False
    at_start = True
    for byte in raw:
        if byte == 34:
            if not quoted and not at_start:
                raise EngineError("invalid_csv_row")
            quoted = not quoted
            at_start = not quoted
        elif not quoted:
            at_start = byte == 44


def _csv(raw: bytes, first: int):
    # A csv.reader record may consume more than one physical line.
    start = end = first

    def lines():
        nonlocal end
        for begin, end in _lines(raw, first):
            if end - start > MAX_RECORD + 2:
                raise EngineError("record_too_large", 413)
            yield raw[begin:end].decode()

    reader = csv.reader(lines(), strict=True)
    header = next(reader, [])
    _check_csv_quotes(raw[first:_trim_eol(raw, end)])
    if (len(header) > 64 + len(_METADATA) or len(header) != len(set(header))
            or "event_id" not in header or any(k not in _METADATA and not _field(k) for k in header)):
        raise EngineError("invalid_csv_header")
    start = end
    for cells in reader:
        finish = _trim_eol(raw, end)
        if finish - start > MAX_RECORD:
            raise EngineError("record_too_large", 413)
        _check_csv_quotes(raw[start:finish])
        if len(cells) != len(header):
            raise EngineError("invalid_csv_row")
        row = dict(zip(header, cells))
        # In this profile an empty cell represents missing, never the literal "null".
        event = {k: v for k, v in row.items() if k in _METADATA and v}
        event["fields"] = {k: v for k, v in row.items() if k not in _METADATA and v}
        yield start, finish, event
        start = end


def _sysmon(raw: bytes, options: dict):
    from packages.contracts.detection.endpoint_event_evidence import (
        EndpointEventEvidenceError, parse_endpoint_event_evidence,
    )

    # A single UTF-8 event. No fabricated channel record number or capture time.
    # The original is one locator and must fit the case reader in full.
    if len(raw) > 1024 * 1024:
        raise EngineError("xml_passage_too_large", 413)
    raw.decode()
    if b"\0" in raw:
        raise EngineError("unsupported_xml_encoding")
    identity = sha256(raw).hexdigest()
    try:
        item = parse_endpoint_event_evidence(
            raw, source_id="supplied-sysmon-xml", source_event_id=identity,
            ingest_timestamp=options["ingested_at"],
        )
    except EndpointEventEvidenceError:
        item = None
    if item is None:
        raise EngineError("unsupported_sysmon_event")
    if not item.event_time.original:
        raise EngineError("missing_event_time")
    fields = {"EventID": str(item.event_id), "ProcessId": str(item.process_id)}
    if item.parent_process_id is not None:
        fields["ParentProcessId"] = str(item.parent_process_id)
    yield 0, len(raw), {"event_id": identity, "fields": fields,
                        "occurred_at": item.event_time.original, "ingested_at": options["ingested_at"]}


@dataclass(frozen=True, slots=True)
class Record:
    event_id: str
    group_id: str | None
    label: str
    fields: dict[str, str]
    locator: dict
    times: dict
    exclusion: str | None
    original_features: str


def _scalar(value) -> str:
    if type(value) is bool:
        return "true" if value else "false"
    if type(value) is _Number:
        value = str(value)
    if not _bounded(value, 4096):
        raise EngineError("invalid_scalar")
    return value


def _record(raw: bytes, start: int, end: int, row, options: dict) -> Record:
    if type(row) is not dict or row.keys() - _METADATA - {"fields"}:
        raise EngineError("invalid_event")
    key, group = row.get("event_id"), row.get("group_id")
    if type(key) is not str or not _ID.fullmatch(key):
        raise EngineError("invalid_event_id")
    if "group_id" in row and (type(group) is not str or not _ID.fullmatch(group)):
        raise EngineError("invalid_group_id")
    label = row.get("label", "unknown")
    if type(label) is not str or label not in ("attack", "benign", "unknown", "disputed"):
        raise EngineError("invalid_label")
    fields = row.get("fields")
    if not _object(fields, 64) or not fields or not all(_field(k) for k in fields):
        raise EngineError("invalid_fields")
    values = {k: _scalar(v) for k, v in fields.items()}
    mapping = options["field_map"]
    projected = ({k: values[v] for k, v in mapping.items() if v in values} if mapping else values)
    times = {}
    clocks = {}
    for name in ("occurred_at", "ingested_at", "baseline_alert_at", "candidate_alert_at"):
        if name in row:
            instant, ns = clocks[name] = instant_utc(row[name])
            times[name] = {"original": row[name], "utc": f"{instant.isoformat()[:19]}.{ns:09d}Z"}
    observed = clocks.get("occurred_at")
    for name in ("baseline_alert_at", "candidate_alert_at"):
        if name in clocks and (observed is None or clocks[name] < observed):
            raise EngineError("invalid_alert_time")
    reason = None
    if "start" in options:
        if observed is None:
            reason = "missing_time"
        elif not instant_utc(options["start"]) <= observed <= instant_utc(options["end"]):
            reason = "out_of_window"
    return Record(key, group, label, projected,
                  {"start": start, "end": end, "sha256": sha256(raw[start:end]).hexdigest()},
                  times, reason, digest(values))


def records(raw: bytes, options: dict) -> list[Record]:
    first = len(_BOM) if raw.startswith(_BOM) else 0
    profile = options["format"]
    if profile == "sysmon":
        items = _sysmon(raw, options)
    else:
        items = {"jsonl": _jsonl, "json": _json_array, "csv": _csv}[profile](raw, first)
    parsed = []
    try:
        for start, end, event in items:
            if len(parsed) >= MAX_ROWS:
                raise EngineError("too_many_events", 413)
            parsed.append(_record(raw, start, end, event, options))
        return parsed
    except EngineError:
        raise
    except (csv.Error, ValueError, RecursionError, OverflowError):
        pass
    raise EngineError("invalid_source")


def inspect_records(raw: bytes, options: dict) -> tuple[list[Record], list[dict]]:
    """Diagnostic preview only. JSONL has independent physical record boundaries.

    Other profiles and ordinary comparisons remain atomic. Never recover a CSV
    or array prefix when a malformed tail makes record boundaries uncertain.
    """
    if options["format"] != "jsonl":
        return records(raw, options), []
    first = len(_BOM) if raw.startswith(_BOM) else 0
    accepted, issues = [], []
    for start, end in _lines(raw, first):
        end = _trim_eol(raw, end)
        if end - start > MAX_RECORD:
            raise EngineError("record_too_large", 413)
        data = raw[start:end]
        if not data.strip(b" \t\r"):
            continue
        if len(accepted) + len(issues) >= MAX_ROWS:
            raise EngineError("too_many_events", 413)
        try:
            event = _JSON.decode(data.decode())
            accepted.append(_record(raw, start, end, event, options))
            continue
        except EngineError as error:
            code = error.code
        except (ValueError, RecursionError, OverflowError):
            code = "invalid_source"
        issues.append({"start": start, "end": end, "sha256": sha256(data).hexdigest(),
                       "reason": "rejected", "code": code})
    return accepted, issues


def _canonical_scalar(value: str):
    # Match exact scalar text in the evaluator but block decimal respellings
    # across splits. Keep coefficient and exponent separate to avoid expanding
    # a short lexeme such as 1e9999999 or rounding with a decimal context.
    text = unicodedata.normalize("NFC", value).casefold()
    if re.fullmatch(r"-?[0-9]+(?:\.[0-9]+)?(?:e[+-]?[0-9]+)?", text):
        try:
            sign, digits, exponent = Decimal(text).as_tuple()
        except InvalidOperation:
            pass
        else:
            if digits == (0,):
                return (0, "0", 0)
            coefficient = "".join(map(str, digits)).rstrip("0")
            return (sign, coefficient, exponent + len(digits) - len(coefficient))
    return text


def overlap_keys(rows: list[Record]) -> set[tuple[str, str]]:
    """Conservative split boundary, independent of labels and observation times."""
    keys = set()
    for row in rows:
        keys.add(("id", row.event_id.casefold()))
        if row.group_id:
            keys.add(("group", row.group_id.casefold()))
        keys.add(("bytes", row.locator["sha256"]))
        keys.add(("source", row.original_features))
        canonical = sorted((unicodedata.normalize("NFC", k).casefold(),
                            digest(_canonical_scalar(v))) for k, v in row.fields.items())
        keys.add(("projection", digest(canonical)))
    return keys

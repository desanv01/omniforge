"""Strict offline event rows for supplied audit and alert windows.

CSV has one ordered header. JSONL has one standalone object per line. Both
require LF or CRLF on every record, including the final one. Spans exclude
the optional file BOM, header and outer line ending. Quoted newlines belong
to the CSV row. Terminal means that framing was complete, never that the
underlying source was queried or that the window has complete coverage.
"""
from codecs import BOM_UTF8
import csv
import json
from types import MappingProxyType

from infra.detection import import_events
from packages.contracts.detection import event_provenance, log_window_observation
from . import engine_inputs


PROFILES = MappingProxyType({"csv": "supplied-event-csv-v1", "jsonl": "supplied-event-jsonl-v1"})
VERSION = "owner-supplied-event-rows-v1"
MAX_BYTES = log_window_observation.MAX_BYTES
MAX_ROWS = 200
MAX_RECORD = engine_inputs.MAX_RECORD
_COLUMNS = ("event_id", "_time", "_raw")
_JSON = json.JSONDecoder(object_pairs_hook=import_events._unique, parse_constant=import_events._constant,
                         parse_float=import_events._constant, parse_int=import_events._constant)
_EMPTY_SIZE = len(engine_inputs.encoded(dict(results=[], init_offset=0, messages=[], preview=False)))


class _Oversize(ValueError):
    pass


def _physical(raw, start):
    while start < len(raw):
        newline = raw.index(b"\n", start)
        stop = newline - int(newline > start and raw[newline - 1] == 13)
        if stop - start > MAX_RECORD:
            raise _Oversize()
        if raw.find(b"\r", start, stop) >= 0:
            raise ValueError()
        yield start, stop, newline + 1
        start = newline + 1


def _jsonl(raw, first):
    for start, stop, _ in _physical(raw, first):
        text = raw[start:stop].decode("utf-8")
        import_events._depth(text)
        yield _JSON.decode(text), start, stop


def _csv(raw, first):
    # The reader consumes one or more physical lines per logical record.
    # Keep offsets in bytes even when UTF-8 characters span multiple bytes.
    start = end = stop = first

    def lines():
        nonlocal end, stop
        for begin, stop, end in _physical(raw, first):
            if stop - start > MAX_RECORD:
                raise _Oversize()
            yield raw[begin:end].decode("utf-8")

    reader = csv.reader(lines(), strict=True)
    header = next(reader, [])
    engine_inputs._check_csv_quotes(raw[start:stop])
    if tuple(header) != _COLUMNS:
        raise ValueError()
    start = end
    for cells in reader:
        engine_inputs._check_csv_quotes(raw[start:stop])
        yield dict(zip(_COLUMNS, cells, strict=True)), start, stop
        start = end


def _check(row):
    if (type(row) is not dict or set(row) != set(_COLUMNS)
            or any(type(v) is not str for v in row.values())
            or not row["_raw"] or "\ufeff" in row["event_id"]):
        raise ValueError()
    # Validate the literal values, without inventing source, observation or
    # ingestion metadata. The window owner supplies those for provenance.
    event_provenance._identity(row["event_id"])
    event_provenance._timestamp(row["_time"], role="event", optional=False)


def rows(raw: bytes, format: str, reasons: set[str]) -> tuple[list[tuple[dict[str, str], int, int]], bool]:
    """Return whole immutable-source spans or no rows and a fixed refusal.

    The window mapper must retain the original bytes for locators and apply
    its usual channel-specific identity, duplicate and time-window checks to
    the result. Repeated IDs are never discarded here.
    """
    if type(raw) is not bytes or type(format) is not str or format not in PROFILES:
        reasons.add("unsupported_source_mapping")
        return [], False
    if len(raw) > MAX_BYTES:
        reasons.add("source_too_large")
        return [], False
    if not raw.endswith(b"\n"):
        reasons.add("missing_terminal")
        return [], False
    first = len(BOM_UTF8) if raw.startswith(BOM_UTF8) else 0
    parse = _jsonl if format == "jsonl" else _csv
    admitted = []
    size = _EMPTY_SIZE
    try:
        for row, start, stop in parse(raw, first):
            if len(admitted) == MAX_ROWS:
                reasons.add("row_limit")
                return [], False
            _check(row)
            # CSV escaping and JSON escaping have different byte costs. Cap
            # the virtual results envelope before its caller allocates it.
            size += int(bool(admitted)) + len(engine_inputs.encoded(row))
            if size > MAX_BYTES:
                reasons.add("source_too_large")
                return [], False
            admitted.append((row, start, stop))
        if admitted:
            return admitted, True
        reasons.add("empty_tabular_export")
    except _Oversize:
        reasons.add("record_too_large")
    except (ValueError, TypeError, OverflowError, RecursionError, csv.Error):
        reasons.add("malformed_or_unsupported_export")
    return [], False

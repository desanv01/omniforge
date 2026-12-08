"""Typed passive Sysmon preview and supplied-record filtering, never a query DSL."""
from dataclasses import asdict, dataclass
from datetime import timedelta
from hashlib import sha256
import json
import re
from packages.contracts.detection import event_provenance as ep
from packages.contracts.detection import endpoint_event_evidence as endpoint

MAX_RECORDS = 256
MAX_BYTES = 4 * 1024 * 1024
MAX_RESULTS = 100


class PreviewError(ValueError):
    pass


@dataclass(frozen=True, slots=True)
class Selector:
    field: str
    value: int | str


@dataclass(frozen=True, slots=True)
class Request:
    source_id: str
    start: str
    end: str
    selectors: tuple[Selector, ...] = ()
    result_limit: int = MAX_RESULTS


@dataclass(frozen=True, slots=True)
class Preview:
    request: Request
    digest: str
    text: str
    profile: str = endpoint.PROFILE
    max_records: int = MAX_RECORDS
    max_bytes: int = MAX_BYTES
    execution: str = 'supplied_records_only'


@dataclass(frozen=True, slots=True)
class Match:
    receipt_identity: str
    content_sha256: str
    endpoint_identity: str


@dataclass(frozen=True, slots=True)
class Result:
    preview_digest: str
    input_digest: str
    status: str
    reasons: tuple[str, ...]
    supplied_count: int
    matched_count: int
    matches: tuple[Match, ...]
    source_coverage: str = 'unknown'
    native_alert: str = 'not_established'


def _hash(value):
    return sha256(json.dumps(value, sort_keys=True, ensure_ascii=True,
                             separators=(',', ':'), allow_nan=False).encode('ascii')).hexdigest()


def _safe(operation):
    failed = False
    try:
        return operation()
    except (ValueError, TypeError, AttributeError, OverflowError, RecursionError):
        failed = True
    if failed:
        raise PreviewError('passive_query_preview_refused')


def _time(value):
    return ep._timestamp(value, role='window', optional=False).utc


def preview(request):
    return _safe(lambda: _preview(request))


def _preview(request):
    if type(request) is not Request:
        raise ValueError()
    source, start, end, selectors, limit = (request.source_id, request.start, request.end,
                                           request.selectors, request.result_limit)
    # Human preview text accepts no control characters or query interpolation.
    if type(source) is not str or re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,99}', source) is None:
        raise ValueError()
    if _time(end) < _time(start) or _time(end) - _time(start) > timedelta(days=1):
        raise ValueError()
    if type(limit) is not int or not 1 <= limit <= MAX_RESULTS or type(selectors) is not tuple or len(selectors) > 5:
        raise ValueError()
    clean, seen = [], set()
    for selector in selectors:
        if type(selector) is not Selector:
            raise ValueError()
        name, value = selector.field, selector.value
        if type(name) is not str or name not in ('event_record_id', 'process_id', 'parent_process_id', 'process_guid', 'parent_process_guid') or name in seen:
            raise ValueError()
        seen.add(name)
        if name.endswith('_guid'):
            if type(value) is not str or re.fullmatch(r'\{[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\}', value) is None:
                raise ValueError()
        elif type(value) is not int or not 0 <= value < 2 ** (64 if name == 'event_record_id' else 32):
            raise ValueError()
        clean.append(Selector(name, value))
    admitted = Request(source, start, end, tuple(sorted(clean, key=lambda item: item.field)), limit)
    binding = dict(schema='omniforge.passive-query-preview.v1', request=asdict(admitted),
                   profile=endpoint.PROFILE, max_records=MAX_RECORDS, max_bytes=MAX_BYTES)
    text = (f'Supplied source {source}; {endpoint.PROFILE}; inclusive window {start} through {end}. '
            + ('All admitted Process Create records' if not clean else ' AND '.join(
                f'{item.field} equals {item.value}' for item in admitted.selectors))
            + f'. Return at most {limit} references; inspect at most {MAX_RECORDS} records and {MAX_BYTES} bytes. '
              'Source coverage unknown; no native query or alert established.')
    return Preview(admitted, _hash(binding), text)


def apply(request, *, records, batch_complete, observed_at):
    return _safe(lambda: _apply(request, records, batch_complete, observed_at))


def _apply(request, records, complete, observed):
    planned = _preview(request)
    request = planned.request
    if type(records) is not tuple or len(records) > MAX_RECORDS or type(complete) is not bool:
        raise ValueError()
    instant = _time(observed)
    reasons, identities, manifest, matches, total = set(), set(), [], [], 0
    if not complete:
        reasons.add('batch_declared_partial')
    if instant < _time(request.end):
        reasons.add('window_not_closed')
    for supplied in records:
        if type(supplied) is not ep.EventProvenance or type(supplied.original_bytes) is not bytes:
            raise ValueError()
        total += len(supplied.original_bytes)
        if total > MAX_BYTES:
            raise ValueError()
        record = ep.EventProvenance(supplied.source_id, supplied.event_id, supplied.mapping_version,
            supplied.original_bytes, supplied.event_timestamp, supplied.ingest_timestamp)
        if (record.source_id, record.event_id) in identities:
            raise ValueError()
        identities.add((record.source_id, record.event_id))
        manifest.append(record.identity)
        if record.source_id != request.source_id or record.mapping_version != endpoint.PROFILE:
            reasons.add('unsupported_source_mapping')
            continue
        failed = False
        try:
            evidence = endpoint.parse_endpoint_event_evidence(record.original_bytes, source_id=record.source_id,
                source_event_id=record.event_id, ingest_timestamp=record.ingest_timestamp)
        except ValueError:
            failed = True
        if failed:
            reasons.add('unsupported_endpoint_record')
            continue
        if evidence.event_time.utc is None or record.event_time.utc is None:
            reasons.add('unknown_event_time')
            continue
        if evidence.event_time.utc != record.event_time.utc:
            reasons.add('conflicting_event_time')
            continue
        if record.event_time.utc > instant:
            reasons.add('future_event_time')
            continue
        if not _time(request.start) <= record.event_time.utc <= _time(request.end):
            continue  # Known outside-window records are filtered out, not unknown.
        if all(getattr(evidence, item.field) == item.value for item in request.selectors):
            matches.append(Match(record.identity, record.sha256, evidence.evidence_identity))
    matches.sort(key=lambda item: item.receipt_identity)
    if len(matches) > request.result_limit:
        reasons.add('result_limit_truncated')
    status = 'incomplete' if reasons else 'matched_supplied_records' if matches else 'known_empty_supplied_filter'
    return Result(planned.digest, _hash(dict(receipts=sorted(manifest), batch_complete=complete, observed_at=observed)),
                  status, tuple(sorted(reasons)), len(records), len(matches), tuple(matches[:request.result_limit]))

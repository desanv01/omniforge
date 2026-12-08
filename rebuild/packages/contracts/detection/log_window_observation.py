"""Offline source-versioned log window receipts; no query or acquisition."""
from dataclasses import asdict, dataclass, field
from datetime import timedelta
from hashlib import sha256
import json

from infra.detection import import_events
from packages.contracts.detection import event_provenance as ep

MAX_BYTES = 1024 * 1024
MAX_ROWS = 1000
PROFILES = {'splunk-results-json-v1': 'splunk-enterprise-9.0-results-json',
            'normalized-event-ndjson-v1': 'event-provenance-v1'}


class WindowError(ValueError):
    pass


@dataclass(frozen=True, slots=True)
class Context:
    source_id: str
    source_version: str
    profile: str
    mapping_version: str
    start: str
    end: str
    observed_at: str
    transport_complete: bool


@dataclass(frozen=True, slots=True)
class Event:
    stable_id: str
    receipt_identity: str
    content_sha256: str
    byte_count: int
    event_time_original: str | None
    event_time_utc: str | None
    ingest_time_utc: str
    ingest_basis: str
    disposition: str


@dataclass(frozen=True, slots=True)
class Receipt:
    context: Context
    raw_sha256: str
    raw_size: int
    status: str
    reasons: tuple[str, ...]
    events: tuple[Event, ...]
    original: bytes = field(repr=False)

    def metadata(self):
        return dict(schema='omniforge.log-window-observation.v1', context=asdict(self.context),
                    raw_sha256=self.raw_sha256, raw_size=self.raw_size, status=self.status,
                    reasons=self.reasons, events=[asdict(item) for item in self.events],
                    source_coverage='unknown', query_execution='not_verified', alert='not_established',
                    completion_basis='caller_supplied_transport_declaration')

    @property
    def digest(self):
        return _hash(self.metadata())


@dataclass(frozen=True, slots=True)
class Comparison:
    disposition: str
    baseline_digest: str
    candidate_digest: str
    added: tuple[str, ...]
    absent: tuple[str, ...]
    changed: tuple[str, ...]
    absence_meaning: str = 'supplied_candidate_only'


def _hash(value):
    return sha256(json.dumps(value, ensure_ascii=True, sort_keys=True,
                            separators=(',', ':'), allow_nan=False).encode('ascii')).hexdigest()


def _safe(operation):
    failed = False
    try:
        return operation()
    except (ValueError, TypeError, AttributeError, RecursionError, OverflowError, KeyError):
        failed = True
    if failed:
        raise WindowError('log_window_observation_refused')


def _time(value):
    return ep._timestamp(value, role='window', optional=False).utc


def _context(value):
    if type(value) is not Context:
        raise WindowError()
    fields = tuple(getattr(value, key) for key in Context.__dataclass_fields__)
    value = Context(*fields)
    for item in (value.source_id, value.source_version, value.profile, value.mapping_version):
        ep._identity(item)
    start, end, observed = (_time(item) for item in (value.start, value.end, value.observed_at))
    if end < start or end - start > timedelta(days=1) or type(value.transport_complete) is not bool:
        raise WindowError()
    return value


def observe(raw, *, context):
    return _safe(lambda: _observe(raw, context))


def _observe(raw, context):
    context = _context(context)
    if type(raw) is not bytes or len(raw) > MAX_BYTES:
        raise WindowError()
    reasons, admitted = set(), []
    if not context.transport_complete:
        reasons.add('transport_partial_or_truncated')
    if _time(context.observed_at) < _time(context.end):
        reasons.add('window_not_closed_at_observation')
    profile = context.profile
    if profile not in PROFILES or context.source_version != PROFILES[profile]:
        reasons.add('unsupported_source_mapping')
    elif profile == 'splunk-results-json-v1':
        malformed = False
        try:
            text = raw.decode('utf-8', errors='strict')
            import_events._depth(text)
            value = json.loads(text, object_pairs_hook=import_events._unique, parse_constant=import_events._constant)
        except (ValueError, TypeError, OverflowError, RecursionError):
            malformed = True
        if malformed:
            reasons.add('malformed_or_truncated_json')
        elif (type(value) is not dict or set(value) != {'init_offset', 'messages', 'preview', 'results'}
              or type(value['results']) is not list or len(value['results']) > MAX_ROWS
              or type(value['init_offset']) is not int or value['init_offset'] < 0
              or type(value['preview']) is not bool or type(value['messages']) is not list):
            reasons.add('unsupported_export_shape')
        else:
            if value['init_offset'] != 0 or value['preview']:
                reasons.add('preview_or_offset_partial')
            if value['messages']:
                reasons.add('source_messages_unresolved')
            for item in value['results']:
                failed = False
                try:
                    if type(item) is not dict or set(item) != {'event_id', '_time', '_raw'} or type(item['_raw']) is not str:
                        raise ValueError()
                    receipt = ep.EventProvenance(context.source_id, item['event_id'], context.mapping_version,
                                                item['_raw'].encode('utf-8', errors='strict'), item['_time'], context.observed_at)
                except (ValueError, TypeError, OverflowError, RecursionError):
                    failed = True
                if failed:
                    reasons.add('unsupported_event_mapping')
                else:
                    admitted.append(import_events._receipt(receipt))
    else:
        if raw:
            refused = False
            try:
                value = json.loads(import_events.batch(raw))
            except (ValueError, TypeError, OverflowError, RecursionError):
                refused = True
            if refused:
                reasons.add('malformed_or_truncated_ndjson')
            else:
                if value['counts']['malformed'] or value['counts']['conflict']:
                    reasons.add('malformed_or_conflicting_records')
                admitted = value['receipts']
    events, seen = [], {}
    for item in admitted:
        stable = _hash(['supplied-log-event-v1', item['source_id'], item['event_id']])
        if stable in seen:
            if seen[stable] != item:
                reasons.add('conflicting_event_identity')
            else:
                reasons.add('duplicate_event_identity')
            continue
        seen[stable] = item
        if item['source_id'] != context.source_id or item['mapping_version'] != context.mapping_version:
            reasons.add('unsupported_source_mapping')
            disposition = 'unsupported_source_mapping'
        elif item['event_time']['utc'] is None:
            disposition = 'unknown_event_time'
            reasons.add(disposition)
        elif not _time(context.start) <= _time(item['event_time']['utc']) <= _time(context.end):
            disposition = 'outside_window'
            reasons.add(disposition)
        elif _time(item['event_time']['utc']) > _time(context.observed_at):
            disposition = 'future_event_time'
            reasons.add(disposition)
        else:
            disposition = 'in_window'
            if profile == 'normalized-event-ndjson-v1' and _time(item['ingest_time']['utc']) > _time(context.end):
                disposition = 'late_ingest'
        events.append(Event(stable, item['identity'], item['sha256'], item['byte_count'], item['event_time']['original'],
                            item['event_time']['utc'], item['ingest_time']['utc'],
                            'observation_time_not_actual_ingest' if profile == 'splunk-results-json-v1' else 'caller_supplied_ingest',
                            disposition))
    status = 'unresolved' if reasons else 'observed_supplied_window' if events else 'verified_empty_supplied_window'
    return Receipt(context, sha256(raw).hexdigest(), len(raw), status, tuple(sorted(reasons)),
                   tuple(sorted(events, key=lambda item: item.stable_id)), raw)


def _admit(value):
    if type(value) is not Receipt:
        raise WindowError()
    return _observe(value.original, value.context)


def compare(baseline, candidate):
    return _safe(lambda: _compare(_admit(baseline), _admit(candidate)))


def _compare(before, after):
    a, b = before.context, after.context
    if (a.source_id, a.source_version, a.profile, a.mapping_version, a.start, a.end) != (
            b.source_id, b.source_version, b.profile, b.mapping_version, b.start, b.end):
        raise WindowError()
    added = absent = changed = ()
    before_instant, after_instant = _time(a.observed_at), _time(b.observed_at)
    if after_instant < before_instant:
        disposition = 'stale_candidate'
    elif after_instant == before_instant:
        disposition = 'exact_replay' if before.digest == after.digest else 'conflicting_same_observation'
    elif before.status == 'unresolved' or after.status == 'unresolved':
        disposition = 'unresolved_comparison'
    else:
        disposition = 'compared_supplied_windows'
        left, right = {item.stable_id: item for item in before.events}, {item.stable_id: item for item in after.events}
        added, absent = tuple(sorted(right.keys() - left.keys())), tuple(sorted(left.keys() - right.keys()))
        # Splunk's receipt import timestamp is not a content revision.
        changed = tuple(sorted(key for key in left.keys() & right.keys()
                               if (left[key].content_sha256, left[key].event_time_original) !=
                                  (right[key].content_sha256, right[key].event_time_original)))
    return Comparison(disposition, before.digest, after.digest, added, absent, changed)

"""Reconcile supplied Sysmon XML evidence against an admitted log window."""
from dataclasses import asdict, dataclass
from hashlib import sha256
import json

from packages.contracts.detection import endpoint_event_evidence as endpoint
from packages.contracts.detection import log_window_observation as windows
from packages.contracts.detection import event_provenance as ep

MAX_EVENTS = 256
MAX_BYTES = 4 * 1024 * 1024


class CorrelationError(ValueError):
    pass


@dataclass(frozen=True, slots=True)
class SuppliedEvent:
    source_id: str
    event_id: str
    original_xml: bytes
    ingest_timestamp: str


@dataclass(frozen=True, slots=True)
class Entry:
    stable_id: str
    endpoint_identity: str | None
    endpoint_sha256: str | None
    log_identity: str | None
    log_sha256: str | None
    disposition: str
    log_ingest: str


@dataclass(frozen=True, slots=True)
class Reconciliation:
    schema: str
    log_window_digest: str
    supplied_events_digest: str
    endpoint_batch_complete_claim: bool
    status: str
    reasons: tuple[str, ...]
    entries: tuple[Entry, ...]
    source_coverage: str = 'unknown'
    missing_meaning: str = 'not_linked_in_supplied_evidence_only'
    query_execution: str = 'not_performed'
    alert: str = 'not_established'

    def metadata(self):
        return asdict(self)

    @property
    def digest(self):
        return _hash(self.metadata())


def _hash(value):
    return sha256(json.dumps(value, sort_keys=True, ensure_ascii=True,
                             separators=(',', ':'), allow_nan=False).encode('ascii')).hexdigest()


def reconcile(*, events, endpoint_batch_complete, log_window):
    """Caller identities link exact raw XML; no semantic event matching or query."""
    failed = False
    try:
        return _reconcile(events, endpoint_batch_complete, log_window)
    except (ValueError, TypeError, AttributeError, KeyError, OverflowError, RecursionError):
        failed = True
    if failed:
        raise CorrelationError('event_window_correlation_refused')


def _reconcile(events, complete, window):
    if type(events) is not tuple or len(events) > MAX_EVENTS or type(complete) is not bool or type(window) is not windows.Receipt:
        raise ValueError()
    # Public importer re-admits original bytes/context, including forged receipts.
    admitted = windows.observe(window.original, context=window.context)
    context = admitted.context
    if (context.profile != 'normalized-event-ndjson-v1' or context.source_version != 'event-provenance-v1'
            or context.mapping_version != endpoint.PROFILE):
        raise ValueError()
    reasons = set()
    if not complete:
        reasons.add('endpoint_batch_declared_partial')
    if admitted.status == 'unresolved':
        reasons.add('log_window_unresolved')
    left, manifest, seen, total = {}, [], set(), 0
    for supplied in events:
        if type(supplied) is not SuppliedEvent:
            raise ValueError()
        source, event_id, raw, ingest = (supplied.source_id, supplied.event_id,
                                         supplied.original_xml, supplied.ingest_timestamp)
        ep._identity(source)
        ep._identity(event_id)
        ep._timestamp(ingest, role='ingest', optional=False)
        if source != context.source_id or type(raw) is not bytes or not 0 < len(raw) <= ep.MAX_ORIGINAL_BYTES:
            raise ValueError()
        total += len(raw)
        if total > MAX_BYTES:
            raise ValueError()
        stable = _hash(['supplied-log-event-v1', source, event_id])
        if stable in seen:
            raise ValueError()  # Duplicate/conflicting IDs select no winner.
        seen.add(stable)
        digest = sha256(raw).hexdigest()
        manifest.append((stable, digest, len(raw), ingest))
        refused = False
        try:
            evidence = endpoint.parse_endpoint_event_evidence(raw, source_id=source,
                source_event_id=event_id, ingest_timestamp=ingest)
        except ValueError:
            refused = True
        if refused:
            reasons.add('endpoint_unsupported_or_malformed')
            left[stable] = (None, digest, 'endpoint_unsupported_or_malformed')
            continue
        instant = evidence.event_time.utc
        state = 'admitted'
        if instant is None:
            state = 'endpoint_time_unknown'
        elif not windows._time(context.start) <= instant <= windows._time(context.end):
            state = 'endpoint_outside_window'
        elif instant > windows._time(context.observed_at):
            state = 'endpoint_future_time'
        if state != 'admitted':
            reasons.add(state)
        left[stable] = (evidence, digest, state)
    right = {item.stable_id: item for item in admitted.events}
    entries = []
    for stable in sorted(left.keys() | right.keys()):
        selected, log = left.get(stable), right.get(stable)
        evidence, digest, state = selected if selected else (None, None, 'missing_endpoint')
        if state != 'admitted' and selected:
            disposition = state
        elif selected is None:
            disposition = 'missing_supplied_endpoint'
        elif log is None:
            disposition = 'missing_supplied_log'
        elif log.disposition not in ('in_window', 'late_ingest'):
            disposition = 'log_event_unresolved'
        elif digest != log.content_sha256 or evidence.event_time.utc != windows._time(log.event_time_utc):
            disposition = 'conflicting_content_or_time'
        else:
            disposition = 'linked_exact_supplied_event'
        if disposition != 'linked_exact_supplied_event':
            reasons.add(disposition)
        entries.append(Entry(stable, evidence.evidence_identity if evidence else None, digest,
            log.receipt_identity if log else None, log.content_sha256 if log else None,
            disposition, log.disposition if log else 'not_supplied'))
    if not entries:
        reasons.add('empty_supplied_evidence')
    return Reconciliation('omniforge.event-window-correlation.v1', admitted.digest,
        _hash(sorted(manifest)), complete, 'unresolved' if reasons else 'linked_supplied_evidence',
        tuple(sorted(reasons)), tuple(entries))

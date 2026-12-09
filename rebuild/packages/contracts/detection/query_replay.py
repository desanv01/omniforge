"""Canonical typed passive preview receipts and supplied-evidence replay."""
from dataclasses import asdict, dataclass
from hashlib import sha256
import json
import re

from packages.contracts.detection import query_preview as preview
from infra.detection import import_events

MAX_RECEIPT_BYTES = 8192
FIELDS = ('event_record_id', 'parent_process_guid', 'parent_process_id', 'process_guid', 'process_id')


class ReplayError(ValueError):
    pass


@dataclass(frozen=True, slots=True)
class Policy:
    revision: str
    source_id: str
    profile: str
    allowed_fields: tuple[str, ...]
    max_records: int
    max_bytes: int
    max_results: int
    max_window_seconds: int


@dataclass(frozen=True, slots=True)
class Receipt:
    canonical: bytes
    policy: Policy
    request: preview.Request
    preview_digest: str

    @property
    def digest(self):
        return sha256(self.canonical).hexdigest()


@dataclass(frozen=True, slots=True)
class ReplayResult:
    receipt_sha256: str
    policy_sha256: str
    filter_result: preview.Result
    authority: str = 'caller_policy_only_no_native_grant'


def _safe(operation):
    failed = False
    try:
        return operation()
    except (ValueError, TypeError, AttributeError, KeyError, OverflowError, RecursionError):
        failed = True
    if failed:
        raise ReplayError('passive_query_replay_refused')


def _json(value):
    return (json.dumps(value, sort_keys=True, ensure_ascii=True, separators=(',', ':'),
                       allow_nan=False) + '\n').encode('ascii')


def _policy(value):
    if type(value) is not Policy:
        raise ValueError()
    value = Policy(*(getattr(value, key) for key in Policy.__dataclass_fields__))
    for token in (value.revision, value.source_id):
        if type(token) is not str or re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,99}', token) is None:
            raise ValueError()
    if value.profile != preview.endpoint.PROFILE or type(value.profile) is not str:
        raise ValueError()
    if (type(value.allowed_fields) is not tuple or len(value.allowed_fields) > len(FIELDS)
            or any(type(item) is not str or item not in FIELDS for item in value.allowed_fields)
            or len(set(value.allowed_fields)) != len(value.allowed_fields)):
        raise ValueError()
    for number, ceiling in ((value.max_records, preview.MAX_RECORDS), (value.max_bytes, preview.MAX_BYTES),
                            (value.max_results, preview.MAX_RESULTS), (value.max_window_seconds, 86400)):
        if type(number) is not int or not 1 <= number <= ceiling:
            raise ValueError()
    return Policy(value.revision, value.source_id, value.profile, tuple(sorted(value.allowed_fields)),
                  value.max_records, value.max_bytes, value.max_results, value.max_window_seconds)


def create(request, *, policy):
    return _safe(lambda: _create(request, policy))


def _create(request, policy):
    policy = _policy(policy)
    planned = preview.preview(request)
    request = planned.request
    if (request.source_id != policy.source_id or request.result_limit > policy.max_results
            or (preview._time(request.end) - preview._time(request.start)).total_seconds() > policy.max_window_seconds
            or any(item.field not in policy.allowed_fields for item in request.selectors)):
        raise ValueError()
    value = dict(schema='omniforge.passive-query-replay.v1', policy=asdict(policy), request=asdict(request),
                 preview_digest=planned.digest)
    canonical = _json(value)
    if len(canonical) > MAX_RECEIPT_BYTES:
        raise ValueError()
    return Receipt(canonical, policy, request, planned.digest)


def parse(raw):
    """Exact canonical wire only; every request/policy field is mandatory."""
    return _safe(lambda: _parse(raw))


def _parse(raw):
    if type(raw) is not bytes or not 0 < len(raw) <= MAX_RECEIPT_BYTES:
        raise ValueError()
    text = raw.decode('ascii', errors='strict')
    import_events._depth(text)
    value = json.loads(text, object_pairs_hook=import_events._unique, parse_constant=import_events._constant)
    if type(value) is not dict or set(value) != {'schema', 'policy', 'request', 'preview_digest'}:
        raise ValueError()
    p, r = value['policy'], value['request']
    if type(p) is not dict or set(p) != set(Policy.__dataclass_fields__) or type(p['allowed_fields']) is not list:
        raise ValueError()
    if type(r) is not dict or set(r) != set(preview.Request.__dataclass_fields__) or type(r['selectors']) is not list or len(r['selectors']) > 5:
        raise ValueError()
    selectors = []
    for item in r['selectors']:
        if type(item) is not dict or set(item) != {'field', 'value'}:
            raise ValueError()
        selectors.append(preview.Selector(item['field'], item['value']))
    policy = Policy(**dict(p, allowed_fields=tuple(p['allowed_fields'])))
    request = preview.Request(**dict(r, selectors=tuple(selectors)))
    admitted = _create(request, policy)
    if admitted.canonical != raw:
        raise ValueError()  # Also binds schema, preview digest and all fixed limits.
    return admitted


def replay(raw, *, current_policy, records, batch_complete, observed_at):
    return _safe(lambda: _replay(raw, current_policy, records, batch_complete, observed_at))


def _replay(raw, current_policy, records, complete, observed):
    receipt = _parse(raw)
    policy = _policy(current_policy)
    if receipt.policy != policy:
        raise ValueError()  # Revision equality alone cannot authorize different policy content.
    if type(records) is not tuple or len(records) > policy.max_records:
        raise ValueError()
    total = 0
    for record in records:
        if type(record) is not preview.ep.EventProvenance or type(record.original_bytes) is not bytes:
            raise ValueError()
        total += len(record.original_bytes)
        if total > policy.max_bytes:
            raise ValueError()
    result = preview.apply(receipt.request, records=records, batch_complete=complete, observed_at=observed)
    return ReplayResult(receipt.digest, sha256(_json(asdict(policy))).hexdigest(), result)

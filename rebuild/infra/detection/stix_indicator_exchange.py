"""Closed passive STIX Indicator exchange; patterns are admitted, never run."""
from dataclasses import asdict, dataclass, field
from datetime import datetime
from hashlib import sha256
from ipaddress import IPv4Address
import json
import re
from uuid import UUID

MAX_BYTES = 1024 * 1024
MAX_ITEMS = 1000
_REQUIRED = {'type', 'spec_version', 'id', 'created_by_ref', 'created', 'modified',
             'pattern', 'pattern_type', 'pattern_version', 'valid_from', 'revoked'}
_OPTIONAL = {'confidence', 'valid_until'}


class ExchangeError(ValueError):
    pass


@dataclass(frozen=True, slots=True)
class VerifiedFeedScope:
    """Trusted caller's externally verified scope, not authority from the bundle."""
    scope_id: str
    creator_ref: str


@dataclass(frozen=True, slots=True)
class Indicator:
    id: str
    creator_ref: str
    created: str
    modified: str
    valid_from: str
    valid_until: str | None
    confidence: int | None
    revoked: bool
    kind: str
    value: str
    object_json: str = field(repr=False)

    def state(self, as_of):
        instant = _time(as_of)
        if self.revoked:
            return 'supplied_revoked'
        if instant < _time(self.valid_from):
            return 'not_yet_valid'
        if self.valid_until is not None and instant >= _time(self.valid_until):
            return 'expired_at_as_of'
        return 'within_supplied_validity'


@dataclass(frozen=True, slots=True)
class Snapshot:
    scope: VerifiedFeedScope
    as_of: str
    bundle_id: str
    source_sha256: str
    source_size: int
    indicators: tuple[Indicator, ...]
    original: bytes = field(repr=False)

    def metadata(self):
        return _safe(lambda: _metadata(_admit(self)))


@dataclass(frozen=True, slots=True)
class Delta:
    indicator_id: str
    change: str
    baseline_state: str | None
    candidate_state: str | None


@dataclass(frozen=True, slots=True)
class Comparison:
    disposition: str
    baseline_metadata_json: str
    candidate_metadata_json: str
    changes: tuple[Delta, ...]
    source_coverage: str = 'unknown'
    removal_meaning: str = 'absent_in_supplied_candidate_only'
    authority: str = 'not_established'


def _fail():
    raise ExchangeError('stix_indicator_exchange_refused')


def _safe(operation):
    failed = False
    try:
        return operation()
    except (ValueError, TypeError, AttributeError, OverflowError, RecursionError):
        failed = True
    if failed:
        raise ExchangeError('stix_indicator_exchange_refused')


def _json(value):
    return json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(',', ':'), allow_nan=False)


def _id(value, kind):
    if type(value) is not str or len(value) != len(kind) + 38 or not value.startswith(kind + '--'):
        _fail()
    parsed = UUID(value[len(kind) + 2:])
    if parsed.version != 4 or str(parsed) != value[len(kind) + 2:]:
        _fail()


def _time(value):
    if type(value) is not str or re.fullmatch(r'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z', value) is None:
        _fail()
    return datetime.fromisoformat(value.replace('Z', '+00:00'))


def _scope(value):
    if type(value) is not VerifiedFeedScope:
        _fail()
    name, creator = value.scope_id, value.creator_ref
    if type(name) is not str or re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,99}', name) is None:
        _fail()
    _id(creator, 'identity')
    return VerifiedFeedScope(name, creator)


def _unique(pairs):
    value = {}
    for key, item in pairs:
        if key in value:
            _fail()
        value[key] = item
    return value


def _depth(text):
    depth = 0
    quoted = escaped = False
    for char in text:
        if quoted:
            if escaped:
                escaped = False
            elif char == '\\':
                escaped = True
            elif char == '"':
                quoted = False
        elif char == '"':
            quoted = True
        elif char in '[{':
            depth += 1
            if depth > 3:
                _fail()
        elif char in ']}':
            depth -= 1


def _pattern(value):
    if type(value) is not str or len(value) > 320:
        _fail()
    prefixes = (('ipv4', "[ipv4-addr:value = '"), ('domain', "[domain-name:value = '"),
                ('sha256', "[file:hashes.'SHA-256' = '"))
    for kind, prefix in prefixes:
        if value.startswith(prefix) and value.endswith("']"):
            literal = value[len(prefix):-2]
            if kind == 'ipv4':
                if str(IPv4Address(literal)) != literal:
                    _fail()
            elif kind == 'sha256':
                if re.fullmatch('[0-9a-f]{64}', literal) is None:
                    _fail()
            else:
                if not 3 <= len(literal) <= 253 or len(literal.split('.')) < 2:
                    _fail()
                for label in literal.split('.'):
                    if len(label) > 63 or re.fullmatch(r'[a-z0-9](?:[a-z0-9-]*[a-z0-9])?', label) is None:
                        _fail()
            return kind, literal
    _fail()


def import_bundle(raw, *, verified_scope, as_of):
    return _safe(lambda: _import(raw, verified_scope, as_of))


def _import(raw, scope, as_of):
    scope = _scope(scope)
    instant = _time(as_of)
    if type(raw) is not bytes or not 0 < len(raw) <= MAX_BYTES:
        _fail()
    text = raw.decode('utf-8', errors='strict')
    _depth(text)
    value = json.loads(text, object_pairs_hook=_unique, parse_constant=lambda _: _fail())
    if (type(value) is not dict or not {'type', 'id'} <= set(value) <= {'type', 'id', 'objects'}
            or value['type'] != 'bundle'):
        _fail()
    _id(value['id'], 'bundle')
    objects = value.get('objects', [])
    if 'objects' in value and (type(objects) is not list or not 1 <= len(objects) <= MAX_ITEMS):
        _fail()
    indicators, ids = [], set()
    for item in objects:
        if type(item) is not dict or not _REQUIRED <= set(item) <= _REQUIRED | _OPTIONAL:
            _fail()
        if (item['type'] != 'indicator' or item['spec_version'] != '2.1'
                or item['pattern_type'] != 'stix' or item['pattern_version'] != '2.1'
                or type(item['revoked']) is not bool or item['created_by_ref'] != scope.creator_ref):
            _fail()
        _id(item['id'], 'indicator')
        if item['id'] in ids:
            _fail()  # Exact duplicates and contradictory object revisions both refuse.
        ids.add(item['id'])
        created, modified, valid_from = (_time(item[key]) for key in ('created', 'modified', 'valid_from'))
        if modified < created or modified > instant:
            _fail()
        if 'valid_until' in item and _time(item['valid_until']) <= valid_from:
            _fail()
        if 'confidence' in item and (type(item['confidence']) is not int or not 0 <= item['confidence'] <= 100):
            _fail()
        kind, literal = _pattern(item['pattern'])
        indicators.append(Indicator(item['id'], scope.creator_ref, item['created'], item['modified'],
            item['valid_from'], item.get('valid_until'), item.get('confidence'), item['revoked'], kind, literal, _json(item)))
    return Snapshot(scope, as_of, value['id'], sha256(raw).hexdigest(), len(raw),
                    tuple(sorted(indicators, key=lambda item: item.id)), raw)


def _admit(value):
    if type(value) is not Snapshot:
        _fail()
    return _import(value.original, value.scope, value.as_of)


def _export(value):
    body = dict(type='bundle', id=value.bundle_id)
    if value.indicators:
        body['objects'] = [json.loads(item.object_json) for item in value.indicators]
    return (_json(body) + '\n').encode('ascii')


def export_bundle(value):
    return _safe(lambda: _export(_admit(value)))


def _metadata(value):
    return dict(schema='omniforge.stix-indicator-profile.v1', feed_scope=asdict(value.scope),
        as_of=value.as_of, bundle_id=value.bundle_id, source_sha256=value.source_sha256,
        source_size=value.source_size, normalized_sha256=sha256(_export(value)).hexdigest(),
        indicators=[dict(id=item.id, created_by_ref=item.creator_ref, created=item.created,
            modified=item.modified, valid_from=item.valid_from, valid_until=item.valid_until,
            confidence=item.confidence, kind=item.kind, value=item.value, state=item.state(value.as_of),
            object_sha256=sha256(item.object_json.encode('ascii')).hexdigest()) for item in value.indicators],
        source_coverage='unknown', provenance='supplied_unverified', authority='not_established',
        execution_permission='not_granted')


def compare(baseline, candidate):
    return _safe(lambda: _compare(_admit(baseline), _admit(candidate)))


def _compare(before, after):
    if before.scope != after.scope:
        _fail()
    left, right = {item.id: item for item in before.indicators}, {item.id: item for item in after.indicators}
    changes = []
    if _time(after.as_of) < _time(before.as_of):
        disposition = 'stale_snapshot'
    elif after.as_of == before.as_of:
        disposition = 'exact_replay' if after.source_sha256 == before.source_sha256 else 'conflicting_same_observation'
    else:
        disposition = 'compared_supplied_snapshots'
        # Refuse whole comparison on contradictory revisions, never partial apply.
        for key in left.keys() & right.keys():
            a, b = left[key], right[key]
            if a.created != b.created or a.creator_ref != b.creator_ref:
                _fail()
            if _time(b.modified) < _time(a.modified):
                disposition = 'stale_object_revision'
            elif a.modified == b.modified and a.object_json != b.object_json:
                _fail()
            elif a.revoked and a.object_json != b.object_json:
                _fail()  # Revocation is permanent, including later revoked versions.
        if disposition != 'stale_object_revision':
            for key in sorted(left.keys() | right.keys()):
                a, b = left.get(key), right.get(key)
                change = ('added_in_supplied_candidate' if a is None else 'absent_in_supplied_candidate' if b is None
                          else 'object_revision_changed' if a.object_json != b.object_json else 'object_retained')
                changes.append(Delta(key, change, a.state(before.as_of) if a else None, b.state(after.as_of) if b else None))
    return Comparison(disposition, _json(_metadata(before)), _json(_metadata(after)), tuple(changes))

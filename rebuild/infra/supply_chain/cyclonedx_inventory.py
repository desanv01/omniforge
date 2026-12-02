"""Closed CycloneDX 1.6 supplied component profile; no package/network access."""
from dataclasses import dataclass, field
from hashlib import sha256
import json
import re
from uuid import UUID

MAX_BYTES = 1024 * 1024
MAX_COMPONENTS = 1000
_ROOT = {'bomFormat', 'specVersion', 'serialNumber', 'version', 'components'}
_COMPONENT = {'type', 'group', 'name', 'version', 'bom-ref'}


class InventoryError(ValueError):
    """Fixed detached refusal; never source text or parser diagnostics."""


@dataclass(frozen=True, slots=True)
class Component:
    type: str
    group: str
    name: str
    version: str
    bom_ref: str

    @property
    def key(self):
        return (self.type, self.group, self.name)


@dataclass(frozen=True, slots=True)
class Inventory:
    scope: str
    serial: str
    revision: int
    source_sha256: str
    source_size: int
    components: tuple[Component, ...]
    original: bytes = field(repr=False)

    def metadata(self):
        admitted = import_inventory(self.original, scope=self.scope)
        return dict(schema='omniforge.cyclonedx-component-profile.v1', scope=admitted.scope,
                    serial=admitted.serial, revision=admitted.revision,
                    source_sha256=admitted.source_sha256, source_size=admitted.source_size,
                    normalized_sha256=sha256(_export(admitted)).hexdigest(),
                    component_count=len(admitted.components), completeness='unknown',
                    provenance='supplied_unverified', asset_authority='not_established')


@dataclass(frozen=True, slots=True)
class Change:
    key: tuple[str, str, str]
    disposition: str
    baseline_version: str | None
    candidate_version: str | None


@dataclass(frozen=True, slots=True)
class Comparison:
    disposition: str
    scope: str
    serial: str
    baseline_revision: int
    candidate_revision: int
    baseline_sha256: str
    candidate_sha256: str
    changes: tuple[Change, ...]
    completeness: str = 'unknown'
    asset_authority: str = 'not_established'
    removal_meaning: str = 'absent_from_supplied_candidate_only'


def _refuse():
    raise InventoryError('cyclonedx_inventory_refused')


def _token(value, limit=128):
    if type(value) is not str or len(value) > limit or re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.+:/@-]*', value) is None:
        _refuse()


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            _refuse()
        result[key] = value
    return result


def _depth(text):
    quoted = escaped = False
    depth = 0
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
                _refuse()
        elif char in ']}':
            depth -= 1


def import_inventory(raw, *, scope):
    failed = False
    try:
        return _import(raw, scope)
    except (ValueError, TypeError, AttributeError, RecursionError, OverflowError):
        failed = True
    if failed:
        raise InventoryError('cyclonedx_inventory_refused')


def _import(raw, scope):
    _token(scope, 100)
    if type(raw) is not bytes or not 0 < len(raw) <= MAX_BYTES:
        _refuse()
    text = raw.decode('utf-8', errors='strict')
    _depth(text)
    value = json.loads(text, object_pairs_hook=_unique, parse_constant=lambda _: _refuse())
    if (type(value) is not dict or set(value) != _ROOT or value['bomFormat'] != 'CycloneDX'
            or value['specVersion'] != '1.6' or type(value['version']) is not int
            or not 1 <= value['version'] <= 2147483647):
        _refuse()
    serial = value['serialNumber']
    if type(serial) is not str or re.fullmatch(r'urn:uuid:[0-9a-f-]{36}', serial) is None:
        _refuse()
    parsed = UUID(serial[9:])
    if str(parsed) != serial[9:] or parsed.int == 0:
        _refuse()
    components = value['components']
    if type(components) is not list or len(components) > MAX_COMPONENTS:
        _refuse()
    admitted, refs, keys = [], set(), set()
    for item in components:
        if type(item) is not dict or set(item) != _COMPONENT:
            _refuse()
        for name in _COMPONENT:
            _token(item[name])
        if item['type'] not in ('application', 'framework', 'library') or item['bom-ref'].startswith('urn:cdx:'):
            _refuse()
        component = Component(item['type'], item['group'], item['name'], item['version'], item['bom-ref'])
        if component.bom_ref in refs or component.key in keys:
            _refuse()  # Includes exact duplicates and ambiguous multi-version identities.
        refs.add(component.bom_ref)
        keys.add(component.key)
        admitted.append(component)
    return Inventory(scope, serial, value['version'], sha256(raw).hexdigest(), len(raw),
                     tuple(sorted(admitted, key=lambda item: item.key)), raw)


def _export(value):
    body = dict(bomFormat='CycloneDX', specVersion='1.6', serialNumber=value.serial,
                version=value.revision, components=[dict(type=item.type, group=item.group,
                    name=item.name, version=item.version, **{'bom-ref': item.bom_ref}) for item in value.components])
    return (json.dumps(body, ensure_ascii=True, sort_keys=True, separators=(',', ':'), allow_nan=False) + '\n').encode('ascii')


def _admit(value):
    if type(value) is not Inventory:
        _refuse()
    return import_inventory(value.original, scope=value.scope)


def export_inventory(value):
    failed = False
    try:
        return _export(_admit(value))
    except (ValueError, TypeError, AttributeError, RecursionError, OverflowError):
        failed = True
    if failed:
        raise InventoryError('cyclonedx_inventory_refused')


def compare(baseline, candidate):
    failed = False
    try:
        return _compare(_admit(baseline), _admit(candidate))
    except (ValueError, TypeError, AttributeError, RecursionError, OverflowError):
        failed = True
    if failed:
        raise InventoryError('cyclonedx_inventory_refused')


def _compare(before, after):
    if (before.scope, before.serial) != (after.scope, after.serial):
        _refuse()
    changes = []
    if after.revision < before.revision:
        disposition = 'stale_candidate'
    elif after.revision == before.revision:
        disposition = 'exact_replay' if after.source_sha256 == before.source_sha256 else 'conflicting_same_revision'
    else:
        disposition = 'compared_supplied_inventory'
        left, right = {item.key: item for item in before.components}, {item.key: item for item in after.components}
        for key in sorted(left.keys() | right.keys()):
            a, b = left.get(key), right.get(key)
            change = ('added_in_supplied_candidate' if a is None else
                      'removed_from_supplied_candidate' if b is None else
                      'version_changed' if a.version != b.version else 'version_retained')
            changes.append(Change(key, change, a.version if a else None, b.version if b else None))
    return Comparison(disposition, before.scope, before.serial, before.revision, after.revision,
                      before.source_sha256, after.source_sha256, tuple(changes))

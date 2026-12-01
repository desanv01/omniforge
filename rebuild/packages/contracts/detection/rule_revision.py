"""Immutable supplied passive authored-rule source; no parser or execution."""
from dataclasses import dataclass, field
import hashlib
import json


FORMAT = 'sigma-yaml-source-v1'
OWNERSHIP = 'caller_asserted_owned'
MAX_SOURCE_BYTES = 64 * 1024
MAX_LINEAGE = 16


class RuleRevisionError(ValueError):
    """Fixed failures; no source body, identifiers or parser details echoed."""


def _identifier(value):
    if type(value) is not str or not 1 <= len(value) <= 200 or value != value.strip():
        raise RuleRevisionError('invalid_identity')
    if any(ord(c) < 32 or ord(c) == 127 or 0xD800 <= ord(c) <= 0xDFFF for c in value):
        raise RuleRevisionError('invalid_identity')


def _hash(value):
    return hashlib.sha256(value).hexdigest()


def _canonical(value):
    return json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(',', ':'), allow_nan=False)


def _local(value):
    if type(value) is not RuleRevision or any(name not in value.__dict__ for name in
            ('rule_id', 'version', 'declared_format', 'source_bytes', 'ownership',
             'parent_version', 'parent_identity', 'parent')):
        raise RuleRevisionError('invalid_parent')
    _identifier(value.rule_id)
    _identifier(value.version)
    if (value.parent_version is None) != (value.parent_identity is None):
        raise RuleRevisionError('invalid_parent_reference')
    if value.parent_version is not None:
        _identifier(value.parent_version)
        if (type(value.parent_identity) is not str or len(value.parent_identity) != 64
                or any(c not in '0123456789abcdef' for c in value.parent_identity)):
            raise RuleRevisionError('invalid_parent_reference')
    if type(value.declared_format) is not str or value.declared_format != FORMAT:
        raise RuleRevisionError('unsupported_format')
    if type(value.ownership) is not str or value.ownership != OWNERSHIP:
        raise RuleRevisionError('ownership_not_asserted')
    if type(value.source_bytes) is not bytes:
        raise RuleRevisionError('source_must_be_bytes')
    if not 1 <= len(value.source_bytes) <= MAX_SOURCE_BYTES:
        raise RuleRevisionError('source_size_limit')
    failed = False
    try:
        text = value.source_bytes.decode('utf-8', errors='strict')
    except UnicodeError:
        failed = True
    if failed:
        raise RuleRevisionError('invalid_utf8')
    if '\x00' in text or not text.strip('\ufeff \t\r\n'):
        raise RuleRevisionError('invalid_source_text')


@dataclass(frozen=True)
class RuleRevision:
    rule_id: str
    version: str
    declared_format: str
    source_bytes: bytes = field(repr=False)
    ownership: str
    parent_version: str | None = None
    parent_identity: str | None = None
    parent: 'RuleRevision | None' = field(default=None, repr=False, compare=False)

    def __post_init__(self):
        # Re-admit the bounded supplied parent chain rather than trusting merely
        # its Python type, a copied digest or caller-constructed dataclass fields.
        current = self
        seen_objects = set()
        versions = set()
        while True:
            _local(current)
            if id(current) in seen_objects or len(seen_objects) >= MAX_LINEAGE:
                raise RuleRevisionError('lineage_limit')
            seen_objects.add(id(current))
            if current.version in versions:
                raise RuleRevisionError('reused_lineage_version')
            versions.add(current.version)
            if current.parent is None:
                if current.parent_version is not None or current.parent_identity is not None:
                    raise RuleRevisionError('parent_not_admitted')
                break
            _local(current.parent)
            if current.parent.rule_id != self.rule_id:
                raise RuleRevisionError('wrong_parent_rule')
            if (type(current.parent_version) is not str or type(current.parent_identity) is not str
                    or current.parent_version != current.parent.version
                    or current.parent_identity != current.parent.identity):
                raise RuleRevisionError('parent_reference_mismatch')
            current = current.parent

    @property
    def source_sha256(self):
        return _hash(self.source_bytes)

    def _identity_fields(self):
        return {'domain': 'passive-authored-rule-revision-v1', 'schema_version': 1,
                'rule_id': self.rule_id, 'version': self.version, 'declared_format': self.declared_format,
                'source_sha256': self.source_sha256, 'source_bytes': len(self.source_bytes),
                'ownership': self.ownership, 'parent_version': self.parent_version,
                'parent_identity': self.parent_identity}

    @property
    def identity(self):
        return _hash(_canonical(self._identity_fields()).encode('ascii'))

    def metadata(self):
        """A fresh portable projection with lengths/hashes, never source bodies."""
        value = self._identity_fields()
        value['source_byte_count'] = value.pop('source_bytes')
        return dict(value, identity=self.identity, parsing='not_performed',
                    compilation='not_performed', behavior='unverified')

    def canonical_metadata(self):
        return _canonical(self.metadata())

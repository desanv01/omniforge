"""Pure comparison of bounded, supplied migration projection receipts."""
from dataclasses import asdict, dataclass, replace
import hashlib
import json
import re
from uuid import UUID

from packages.contracts.evidence.models import Provenance


MAX_RECORDS = 1024
MAX_METADATA_BYTES = 1024 * 1024
DISPOSITIONS = ("converted", "archived", "unsupported", "conflict")
IDENTIFIER = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]*", re.ASCII)
DIGEST = re.compile(r"[0-9a-f]{64}", re.ASCII)
MESSAGES = {
    "invalid_ledger": "Supply a versioned migration ledger with immutable records.",
    "invalid_version": "Supply migration ledger schema version 1.",
    "record_limit": "Supply at most 1024 migration records per ledger.",
    "metadata_limit": "Migration receipt metadata exceeds the fixed byte limit.",
    "invalid_identity": "Supply bounded portable source and target identities.",
    "invalid_record": "Supply a valid migration disposition and its required projected fields.",
    "duplicate_source": "Each source identity must appear once per migration ledger.",
    "incompatible_scope": "Expected and observed ledgers must describe the same scope.",
    "incompatible_mapping": "Expected and observed ledgers must use the same mapping version.",
}


class ReconciliationError(ValueError):
    def __init__(self, code):
        self.code = code
        super().__init__(MESSAGES[code])


@dataclass(frozen=True, slots=True)
class SourceIdentity:
    source_system: str
    source_entity: str
    source_id: str

    @classmethod
    def from_provenance(cls, value):
        """Project the stable identity fields of the existing provenance DTO."""
        if type(value) is not Provenance:
            raise ReconciliationError("invalid_identity")
        identity = cls(value.source_system, value.source_entity, value.source_id)
        _source_key(identity)
        return identity


@dataclass(frozen=True, slots=True)
class TargetReference:
    target_system: str
    target_entity: str
    target_id: UUID


@dataclass(frozen=True, slots=True)
class MigrationRecord:
    source: SourceIdentity
    disposition: str
    target: TargetReference | None = None
    payload_sha256: str | None = None
    reason_code: str | None = None


@dataclass(frozen=True, slots=True)
class MigrationLedger:
    scope: str
    mapping_version: str
    records: tuple[MigrationRecord, ...]
    schema_version: int = 1


@dataclass(frozen=True, slots=True)
class DispositionCounts:
    converted: int
    archived: int
    unsupported: int
    conflict: int

    @property
    def total(self):
        return self.converted + self.archived + self.unsupported + self.conflict


@dataclass(frozen=True, slots=True)
class ChangedEntry:
    expected: MigrationRecord
    observed: MigrationRecord


@dataclass(frozen=True, slots=True)
class ReconciliationDelta:
    schema_version: int
    scope: str
    mapping_version: str
    expected_sha256: str
    observed_sha256: str
    expected_counts: DispositionCounts
    observed_counts: DispositionCounts
    matched_count: int
    missing: tuple[MigrationRecord, ...]
    unexpected: tuple[MigrationRecord, ...]
    changed: tuple[ChangedEntry, ...]

    @property
    def matches(self):
        return not (self.missing or self.unexpected or self.changed)

    @property
    def has_exceptions(self):
        return any((self.expected_counts.unsupported, self.expected_counts.conflict,
                    self.observed_counts.unsupported, self.observed_counts.conflict))

    def metadata(self):
        """Return fresh JSON-compatible receipt metadata."""
        return {
            "schema_version": self.schema_version,
            "scope": self.scope, "mapping_version": self.mapping_version,
            "expected_sha256": self.expected_sha256, "observed_sha256": self.observed_sha256,
            "expected_counts": asdict(self.expected_counts),
            "observed_counts": asdict(self.observed_counts),
            "matched_count": self.matched_count, "matches": self.matches,
            "has_exceptions": self.has_exceptions,
            "missing": [_record_metadata(item) for item in self.missing],
            "unexpected": [_record_metadata(item) for item in self.unexpected],
            "changed": [{"expected": _record_metadata(item.expected),
                         "observed": _record_metadata(item.observed)} for item in self.changed],
        }


def _identifier(value, limit):
    if (type(value) is not str or not 1 <= len(value) <= limit
            or not IDENTIFIER.fullmatch(value)):
        raise ReconciliationError("invalid_identity")
    return value


def _source_key(value):
    if type(value) is not SourceIdentity:
        raise ReconciliationError("invalid_identity")
    return (_identifier(value.source_system, 100), _identifier(value.source_entity, 100),
            _identifier(value.source_id, 200))


def _target_uuid(value):
    if type(value) is not UUID:
        raise ReconciliationError("invalid_identity")
    try:
        bits = value.int
    except AttributeError:
        raise ReconciliationError("invalid_identity") from None
    if type(bits) is not int or not 0 < bits < (1 << 128):
        raise ReconciliationError("invalid_identity")
    return UUID(int=bits)


def _validate_record(value):
    if type(value) is not MigrationRecord:
        raise ReconciliationError("invalid_record")
    key = _source_key(value.source)
    if type(value.disposition) is not str or value.disposition not in DISPOSITIONS:
        raise ReconciliationError("invalid_record")
    if value.disposition in ("converted", "archived"):
        if type(value.target) is not TargetReference:
            raise ReconciliationError("invalid_record")
        _identifier(value.target.target_system, 100)
        _identifier(value.target.target_entity, 100)
        target_id = _target_uuid(value.target.target_id)
        if (type(value.payload_sha256) is not str or not DIGEST.fullmatch(value.payload_sha256)
                or value.reason_code is not None):
            raise ReconciliationError("invalid_record")
        value = replace(value, target=replace(value.target, target_id=target_id))
    else:
        if value.target is not None or value.payload_sha256 is not None:
            raise ReconciliationError("invalid_record")
        _identifier(value.reason_code, 100)
    return key, value


def _record_metadata(value):
    fields = asdict(value)
    if value.target is not None:
        fields["target"]["target_id"] = str(value.target.target_id)
    return fields


def _canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True, allow_nan=False).encode("utf-8")


def _admit(ledger):
    if type(ledger) is not MigrationLedger or type(ledger.records) is not tuple:
        raise ReconciliationError("invalid_ledger")
    if type(ledger.schema_version) is not int or ledger.schema_version != 1:
        raise ReconciliationError("invalid_version")
    _identifier(ledger.scope, 100)
    _identifier(ledger.mapping_version, 100)
    if len(ledger.records) > MAX_RECORDS:
        raise ReconciliationError("record_limit")
    entries = {}
    counts = {disposition: 0 for disposition in DISPOSITIONS}
    for item in ledger.records:
        key, item = _validate_record(item)
        if key in entries:
            raise ReconciliationError("duplicate_source")
        entries[key] = item
        counts[item.disposition] += 1
    canonical = _canonical({
        "domain": "omniforge-migration-projection-v1", "schema_version": 1,
        "scope": ledger.scope, "mapping_version": ledger.mapping_version,
        "records": [_record_metadata(entries[key]) for key in sorted(entries)],
    })
    if len(canonical) > MAX_METADATA_BYTES:
        raise ReconciliationError("metadata_limit")
    return entries, DispositionCounts(**counts), hashlib.sha256(canonical).hexdigest()


def reconcile_ledgers(expected, observed):
    """Compare every projected field, preserving unsupported/conflict outcomes."""
    expected_rows, expected_counts, expected_digest = _admit(expected)
    observed_rows, observed_counts, observed_digest = _admit(observed)
    if expected.scope != observed.scope:
        raise ReconciliationError("incompatible_scope")
    if expected.mapping_version != observed.mapping_version:
        raise ReconciliationError("incompatible_mapping")
    missing = tuple(expected_rows[key] for key in sorted(expected_rows.keys() - observed_rows.keys()))
    unexpected = tuple(observed_rows[key] for key in sorted(observed_rows.keys() - expected_rows.keys()))
    common = sorted(expected_rows.keys() & observed_rows.keys())
    changed = tuple(ChangedEntry(expected_rows[key], observed_rows[key])
                    for key in common if expected_rows[key] != observed_rows[key])
    return ReconciliationDelta(1, expected.scope, expected.mapping_version,
                               expected_digest, observed_digest, expected_counts, observed_counts,
                               len(common) - len(changed), missing, unexpected, changed)

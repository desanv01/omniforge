"""Bounded final-snapshot reconciliation for supplied nonsecret metadata."""
from dataclasses import asdict, dataclass
import hashlib

from packages.contracts.backup import manifest as backup
from packages.contracts.migration import legacy_case, legacy_case_archive, reconcile


MAX_SOURCE_BYTES = (1 << 63) - 1


class FinalSnapshotError(ValueError):
    def __init__(self, category, scope):
        self.category = category
        self.scope = scope
        super().__init__("Final migration snapshot evidence refused")


@dataclass(frozen=True, slots=True)
class SnapshotIdentity:
    source_system: str
    scope: str
    inventory_id: str
    source_revision: str
    mapping_version: str


@dataclass(frozen=True, slots=True)
class InventoryEntry:
    source: reconcile.SourceIdentity
    source_revision: str
    content_sha256: str
    content_bytes: int


@dataclass(frozen=True, slots=True)
class SnapshotManifest:
    identity: SnapshotIdentity
    entries: tuple[InventoryEntry, ...]
    entry_count: int
    total_bytes: int
    inventory_sha256: str
    manifest_sha256: str
    schema_version: int = 1


@dataclass(frozen=True, slots=True)
class DeltaManifest:
    base_manifest_sha256: str
    final_manifest_sha256: str
    additions: tuple[InventoryEntry, ...]
    added_count: int
    added_bytes: int
    delta_sha256: str
    schema_version: int = 1


@dataclass(frozen=True, slots=True)
class MappingReceipt:
    manifest_sha256: str
    ledger: reconcile.MigrationLedger


@dataclass(frozen=True, slots=True)
class ArchiveReceipt:
    record: reconcile.MigrationRecord
    content_bytes: int

    @classmethod
    def from_legacy_case(cls, observation):
        """Project the shipped vetted case archive evidence into a receipt."""
        _require(type(observation) is legacy_case_archive.LegacyCaseArchiveObservation,
                 "unknown", "legacy_archive")
        try:
            record = _admit_archive(cls(observation.archive_record, observation.archive_bytes))
            target = record.record.target
            reconcile._target_uuid(observation.candidate_case_id)
            _require(reconcile._source_key(observation.source) == reconcile._source_key(record.record.source)
                     and type(observation.mapping_version) is str
                     and observation.mapping_version == legacy_case.MAPPING_VERSION
                     and target.target_system == legacy_case_archive.TARGET_SYSTEM
                     and target.target_entity == legacy_case_archive.TARGET_ENTITY
                     and _digest(observation.archive_sha256)
                     and observation.archive_sha256 == record.record.payload_sha256
                     and 0 < record.content_bytes <= legacy_case.MAX_EXPORT_BYTES,
                     "conflict", "legacy_archive")
        except (AttributeError, reconcile.ReconciliationError):
            raise FinalSnapshotError("unknown", "legacy_archive") from None
        return record


@dataclass(frozen=True, slots=True)
class ArchiveReceipts:
    manifest_sha256: str
    records: tuple[ArchiveReceipt, ...]


@dataclass(frozen=True, slots=True)
class Finding:
    category: str
    scope: str
    source: reconcile.SourceIdentity


@dataclass(frozen=True, slots=True)
class DeltaReconciliation:
    base_manifest_sha256: str
    final_manifest_sha256: str
    delta_sha256: str
    base_count: int
    final_count: int
    added_count: int
    findings: tuple[Finding, ...]
    schema_version: int = 1

    @property
    def matches(self):
        return not self.findings


@dataclass(frozen=True, slots=True)
class FinalReconciliation:
    manifest_sha256: str
    inventory_sha256: str
    inventory_count: int
    inventory_bytes: int
    mapping: reconcile.ReconciliationDelta
    archive_receipts_sha256: str
    observed_archive_count: int
    findings: tuple[Finding, ...]
    schema_version: int = 1

    @property
    def matches(self):
        return not self.findings


def _require(condition, category, scope):
    if not condition:
        raise FinalSnapshotError(category, scope)


def _bounded_id(value):
    return reconcile._identifier(value, 100)


def _digest(value):
    return type(value) is str and len(value) == 64 and backup.DIGEST.fullmatch(value) is not None


def _byte_count(value):
    return type(value) is int and 0 <= value <= MAX_SOURCE_BYTES


def _hash(document, scope):
    raw = reconcile._canonical(document)
    _require(len(raw) <= reconcile.MAX_METADATA_BYTES, "limit", scope)
    return hashlib.sha256(raw).hexdigest()


def _version(value, scope):
    _require(type(value) is int and value == 1, "unknown", scope)


def _collection(value, scope):
    _require(type(value) is tuple, "unknown", scope)
    _require(len(value) <= reconcile.MAX_RECORDS, "limit", scope)


def _snapshot_identity(identity):
    _require(type(identity) is SnapshotIdentity, "unknown", "snapshot_identity")
    try:
        return SnapshotIdentity(*map(_bounded_id, (
            identity.source_system, identity.scope, identity.inventory_id, identity.source_revision,
            identity.mapping_version,
        )))
    except (AttributeError, reconcile.ReconciliationError):
        raise FinalSnapshotError("unknown", "snapshot_identity") from None


def _inventory(entries):
    _collection(entries, "inventory")
    index = {}
    for row in entries:
        _require(type(row) is InventoryEntry, "unknown", "inventory_entry")
        try:
            key = reconcile._source_key(row.source)
            revision = _bounded_id(row.source_revision)
            digest, size = row.content_sha256, row.content_bytes
        except (AttributeError, reconcile.ReconciliationError):
            raise FinalSnapshotError("unknown", "inventory_entry") from None
        _require(_digest(digest) and _byte_count(size), "unknown", "inventory_entry")
        _require(key not in index, "conflict", "duplicate_source")
        index[key] = InventoryEntry(reconcile.SourceIdentity(*key), revision, digest, size)
    return tuple(index[key] for key in sorted(index))


def _inventory_metadata(entries, scope):
    total = sum(row.content_bytes for row in entries)
    _require(_byte_count(total), "limit", scope)
    return {"entry_count": len(entries), "total_bytes": total,
            "entries": [asdict(row) for row in entries]}


def build_snapshot(identity, entries):
    """Freeze a canonical manifest for one supplied source inventory."""
    identity = _snapshot_identity(identity)
    entries = _inventory(entries)
    _require(all(row.source.source_system == identity.source_system for row in entries),
             "conflict", "inventory_source")
    inventory = _inventory_metadata(entries, "inventory")
    inventory_sha = _hash({"domain": "omniforge-final-inventory-v1", **inventory}, "inventory")
    count, size = inventory["entry_count"], inventory["total_bytes"]
    seal = _hash({"domain": "omniforge-final-snapshot-v1", "schema_version": 1,
                  "identity": asdict(identity), "inventory_sha256": inventory_sha,
                  "entry_count": count, "total_bytes": size}, "snapshot")
    return SnapshotManifest(identity, entries, count, size, inventory_sha, seal)


def _admit_snapshot(value, expected_sha, scope):
    _require(value is not None and expected_sha is not None, "missing", scope)
    _require(type(value) is SnapshotManifest and _digest(expected_sha), "unknown", scope)
    try:
        _version(value.schema_version, scope)
        rebuilt = build_snapshot(value.identity, value.entries)
        _require(type(value.entry_count) is int and type(value.total_bytes) is int
                 and _digest(value.inventory_sha256) and _digest(value.manifest_sha256), "unknown", scope)
    except AttributeError:
        raise FinalSnapshotError("unknown", scope) from None
    _require(value == rebuilt and rebuilt.manifest_sha256 == expected_sha, "conflict", scope)
    return rebuilt


def build_delta(*, base_manifest_sha256, final_manifest_sha256, additions):
    """Freeze a declaration of additions against a specific pair of manifests."""
    _require(_digest(base_manifest_sha256) and _digest(final_manifest_sha256),
             "unknown", "delta_endpoints")
    _require(base_manifest_sha256 != final_manifest_sha256, "conflict", "delta_endpoints")
    entries = _inventory(additions)
    inventory = _inventory_metadata(entries, "delta")
    digest = _hash({
        "domain": "omniforge-final-append-delta-v1", "schema_version": 1,
        "base_manifest_sha256": base_manifest_sha256, "final_manifest_sha256": final_manifest_sha256,
        **inventory,
    }, "delta")
    return DeltaManifest(base_manifest_sha256, final_manifest_sha256, entries,
                         inventory["entry_count"], inventory["total_bytes"], digest)


def _finding(category, scope, key):
    return Finding(category, scope, reconcile.SourceIdentity(*key))


def _index(records):
    return {reconcile._source_key(record.source): record for record in records}


def _compare(expected, actual, scope):
    findings = [_finding("missing", scope, key) for key in sorted(expected.keys() - actual.keys())]
    findings.extend(_finding("unknown", scope, key) for key in sorted(actual.keys() - expected.keys()))
    findings.extend(_finding("conflict", scope, key) for key in sorted(expected.keys() & actual.keys())
                    if expected[key] != actual[key])
    return findings


def validate_append_only(base, final, delta, *, expected_base_sha256, expected_final_sha256):
    """Validate the exact parent/final manifests and declared append set."""
    base = _admit_snapshot(base, expected_base_sha256, "base_snapshot")
    final = _admit_snapshot(final, expected_final_sha256, "final_snapshot")
    _require(delta is not None, "missing", "delta")
    _require(type(delta) is DeltaManifest, "unknown", "delta")
    left, right = base.identity, final.identity
    _require((left.source_system, left.scope, left.mapping_version)
             == (right.source_system, right.scope, right.mapping_version)
             and left.inventory_id != right.inventory_id and left.source_revision != right.source_revision,
             "conflict", "snapshot_lineage")
    try:
        _version(delta.schema_version, "delta")
        _require(_digest(delta.base_manifest_sha256) and _digest(delta.final_manifest_sha256),
                 "unknown", "delta_endpoints")
        _require((delta.base_manifest_sha256, delta.final_manifest_sha256)
                 == (base.manifest_sha256, final.manifest_sha256), "conflict", "delta_endpoints")
        rebuilt = build_delta(base_manifest_sha256=base.manifest_sha256,
                              final_manifest_sha256=final.manifest_sha256, additions=delta.additions)
        _require(type(delta.added_count) is int and type(delta.added_bytes) is int
                 and _digest(delta.delta_sha256), "unknown", "delta")
    except AttributeError:
        raise FinalSnapshotError("unknown", "delta") from None
    _require(delta == rebuilt, "conflict", "delta")
    original, resolved, declared = _index(base.entries), _index(final.entries), _index(rebuilt.additions)
    retained = {key: resolved[key] for key in original.keys() & resolved.keys()}
    actual_additions = {key: resolved[key] for key in resolved.keys() - original.keys()}
    findings = _compare(original, retained, "retained_inventory")
    findings.extend(_compare(declared, actual_additions, "declared_additions"))
    findings.extend(_finding("conflict", "redeclared_source", key)
                    for key in sorted(original.keys() & declared.keys()))
    return DeltaReconciliation(base.manifest_sha256, final.manifest_sha256, rebuilt.delta_sha256,
                               base.entry_count, final.entry_count, rebuilt.added_count, tuple(findings))


def _admit_archive(value):
    _require(type(value) is ArchiveReceipt, "unknown", "archive_receipt")
    try:
        key, record = reconcile._validate_record(value.record)
        size = value.content_bytes
    except (AttributeError, reconcile.ReconciliationError):
        raise FinalSnapshotError("unknown", "archive_receipt") from None
    _require(record.disposition == "archived" and _byte_count(size), "unknown", "archive_receipt")
    return ArchiveReceipt(reconcile.MigrationRecord(reconcile.SourceIdentity(*key), "archived",
                                                  record.target, record.payload_sha256), size)


def _bound_receipt(receipt, expected_type, snapshot, scope):
    _require(receipt is not None, "missing", scope)
    _require(type(receipt) is expected_type and _digest(getattr(receipt, "manifest_sha256", None)),
             "unknown", scope)
    _require(receipt.manifest_sha256 == snapshot.manifest_sha256, "conflict", scope)


def _mapping(receipt, snapshot, scope):
    _bound_receipt(receipt, MappingReceipt, snapshot, scope)
    ledger = getattr(receipt, "ledger", None)
    _require(type(ledger) is reconcile.MigrationLedger, "unknown", scope)
    try:
        _version(ledger.schema_version, scope)
        context = (_bounded_id(ledger.scope), _bounded_id(ledger.mapping_version))
        _require(context == (snapshot.identity.scope, snapshot.identity.mapping_version),
                 "conflict", scope)
        _collection(ledger.records, scope)
        records = []
        for record in ledger.records:
            key, row = reconcile._validate_record(record)
            records.append(reconcile.MigrationRecord(reconcile.SourceIdentity(*key), row.disposition,
                                                     row.target, row.payload_sha256, row.reason_code))
    except (AttributeError, reconcile.ReconciliationError):
        raise FinalSnapshotError("unknown", scope) from None
    return reconcile.MigrationLedger(*context, tuple(records))


def _coverage(inventory, records, scope):
    return ([_finding("missing", scope, key) for key in sorted(inventory.keys() - records.keys())]
            + [_finding("unknown", scope, key) for key in sorted(records.keys() - inventory.keys())])


def reconcile_snapshot(snapshot, *, expected_manifest_sha256, expected, observed, archives):
    """Compare the caller-vetted mapping and archive receipts for one exact snapshot."""
    snapshot = _admit_snapshot(snapshot, expected_manifest_sha256, "final_snapshot")
    expected = _mapping(expected, snapshot, "expected_mapping")
    observed = _mapping(observed, snapshot, "observed_mapping")
    try:
        mapping = reconcile.reconcile_ledgers(expected, observed)
    except (AttributeError, reconcile.ReconciliationError) as error:
        if isinstance(error, reconcile.ReconciliationError):
            if error.code == "duplicate_source":
                raise FinalSnapshotError("conflict", "mapping_receipts") from None
            if error.code in ("record_limit", "metadata_limit"):
                raise FinalSnapshotError("limit", "mapping_receipts") from None
        raise FinalSnapshotError("unknown", "mapping_receipts") from None
    inventory = _index(snapshot.entries)
    planned, realized = _index(expected.records), _index(observed.records)
    findings = _coverage(inventory, planned, "expected_mapping")
    findings.extend(_finding("missing", "observed_mapping", reconcile._source_key(row.source))
                    for row in mapping.missing)
    findings.extend(_finding("unknown", "observed_mapping", reconcile._source_key(row.source))
                    for row in mapping.unexpected)
    findings.extend(_finding("conflict", "observed_mapping", reconcile._source_key(row.expected.source))
                    for row in mapping.changed)
    for key in sorted(inventory.keys() & planned.keys() & realized.keys()):
        for disposition in sorted({planned[key].disposition, realized[key].disposition}):
            if disposition in ("unsupported", "conflict"):
                category = "unknown" if disposition == "unsupported" else "conflict"
                findings.append(_finding(category, "mapping_disposition", key))

    _bound_receipt(archives, ArchiveReceipts, snapshot, "archive_receipts")
    records = getattr(archives, "records", None)
    _collection(records, "archive_receipts")
    seen = {}
    for receipt in records:
        receipt = _admit_archive(receipt)
        key = reconcile._source_key(receipt.record.source)
        _require(key not in seen, "conflict", "duplicate_archive")
        seen[key] = receipt
    required = {key: record for key, record in planned.items()
                if key in inventory and record.disposition == "archived"}
    findings.extend(_coverage(required, seen, "archive_receipts"))
    for key, record in sorted(required.items()):
        receipt, entry = seen.get(key), inventory[key]
        if (record.payload_sha256 != entry.content_sha256
                or (receipt is not None and (receipt.record != record or receipt.content_bytes != entry.content_bytes))):
            findings.append(_finding("conflict", "archive_receipts", key))
    archive_digest = _hash({
        "domain": "omniforge-final-archive-receipts-v1", "manifest_sha256": snapshot.manifest_sha256,
        "receipts": [{"record": reconcile._record_metadata(seen[key].record),
                      "content_bytes": seen[key].content_bytes} for key in sorted(seen)],
    }, "archive_receipts")
    return FinalReconciliation(snapshot.manifest_sha256, snapshot.inventory_sha256, snapshot.entry_count,
                               snapshot.total_bytes, mapping, archive_digest, len(seen), tuple(findings))

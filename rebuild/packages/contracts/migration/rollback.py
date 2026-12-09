"""Detached verification of supplied rollback preservation evidence."""
from dataclasses import dataclass

from infra.backup import restore_preservation as restore
from packages.contracts.backup import manifest as backup
from packages.contracts.export.models import safe_metadata
from packages.contracts.migration import final_snapshot


class RollbackEvidenceError(ValueError):
    def __init__(self, category, scope):
        self.category = category
        self.scope = scope
        super().__init__("Rollback preservation evidence refused")


@dataclass(frozen=True, slots=True)
class ExportReceipt:
    export_id: str
    inventory_manifest_sha256: str
    package_sha256: str
    package_bytes: int


@dataclass(frozen=True, slots=True)
class RollbackPins:
    rollback_id: str
    legacy_inventory: final_snapshot.SnapshotManifest
    new_work_inventory: final_snapshot.SnapshotManifest
    backup: restore.AuthorizedBackup
    recovered_observation_sha256: str
    new_work_export: ExportReceipt
    schema_version: int = 1
    operation: str = "restore_legacy_snapshot"
    new_work_handling: str = "separate_export"
    activate: bool = False


@dataclass(frozen=True, slots=True)
class RollbackReceipt:
    rollback_id: str
    legacy_inventory_id: str
    legacy_manifest_sha256: str
    legacy_inventory_sha256: str
    legacy_inventory_count: int
    recovered_observation_sha256: str
    backup_manifest_sha256: str
    backup_bundle_sha256: str
    verified_backup_members: int
    verified_backup_bytes: int
    verified_associations: int
    recovered_counts: tuple[tuple[str, int], ...]
    export_id: str
    export_manifest_sha256: str
    export_inventory_sha256: str
    export_inventory_count: int
    export_inventory_bytes: int
    export_package_sha256: str
    export_package_bytes: int
    schema_version: int = 1


def _require(condition, category, scope):
    if not condition:
        raise RollbackEvidenceError(category, scope)


def _exact(value, expected_type, scope):
    _require(value is not None, "missing", scope)
    _require(type(value) is expected_type, "unknown", scope)


def _identifier(value, scope):
    _require(restore._identifier(value), "unknown", scope)
    try:
        safe_metadata(value)
    except ValueError:
        raise RollbackEvidenceError("unknown", scope) from None
    return value


def _digest(value, scope):
    _require(value is not None, "missing", scope)
    _require(restore._digest(value), "unknown", scope)
    return value


def _snapshot(value, expected_sha, scope):
    try:
        admitted = final_snapshot._admit_snapshot(value, expected_sha, scope)
    except final_snapshot.FinalSnapshotError as error:
        raise RollbackEvidenceError(error.category, scope) from None
    return admitted


def _accepted_snapshot(value, scope):
    _exact(value, final_snapshot.SnapshotManifest, scope)
    return _snapshot(value, getattr(value, "manifest_sha256", None), scope)


def _backup_pins(value):
    _exact(value, restore.AuthorizedBackup, "backup_pins")
    scope = "backup_pins"
    _require(type(value.schema_version) is int and value.schema_version == 1, "unknown", scope)
    try:
        restore._identity(value.source)
        restore._identity(value.destination)
    except (AttributeError, restore.PreservationError):
        raise RollbackEvidenceError("unknown", scope) from None
    source, target = value.source, value.destination
    _require(
        (source.system_identifier, source.database_oid) != (target.system_identifier, target.database_oid)
        and (source.system_identifier, source.database_name) != (target.system_identifier, target.database_name)
        and (source.root_device, source.root_inode) != (target.root_device, target.root_inode),
        "conflict", "resource_separation",
    )
    _identifier(value.backup_id, scope)
    _identifier(value.snapshot_id, scope)
    for digest in (value.manifest_sha256, value.bundle_sha256, value.source_observation_sha256):
        _digest(digest, scope)
    return value


def _backup_integrity(declaration, integrity, pins):
    scope = "backup_integrity"
    _exact(declaration, backup.BackupManifest, "backup_manifest")
    _exact(integrity, backup.IntegrityReceipt, scope)
    try:
        canonical = backup._build(declaration.backup_id, declaration.snapshot_id,
                                  declaration.provenance, declaration.members)
    except (AttributeError, backup.BackupIntegrityError):
        raise RollbackEvidenceError("unknown", "backup_manifest") from None
    _require(type(declaration.schema_version) is int and declaration.schema_version == 1
             and restore._digest(declaration.manifest_sha256), "unknown", "backup_manifest")
    _require(canonical == declaration and
             (canonical.backup_id, canonical.snapshot_id, canonical.manifest_sha256)
             == (pins.backup_id, pins.snapshot_id, pins.manifest_sha256),
             "conflict", "backup_manifest")
    count = len(canonical.members)
    size = sum(member.bytes for member in canonical.members)
    _require(type(integrity.verified_members) is int and type(integrity.verified_bytes) is int,
             "unknown", scope)
    _digest(integrity.manifest_sha256, scope)
    _require((integrity.manifest_sha256, integrity.verified_members, integrity.verified_bytes)
             == (pins.manifest_sha256, count, size), "conflict", scope)
    return canonical


def _recovered_restore(observation, receipt, pins, destination_sha, declaration):
    _exact(observation, restore.Observation, "recovered_observation")
    _exact(receipt, restore.PreservationReceipt, "restore_receipt")
    try:
        observed_sha = restore.observation_sha256(observation)
    except restore.PreservationError as error:
        raise RollbackEvidenceError(error.findings[0][0], "recovered_observation") from None
    _require(observation.identity == pins.destination and observation.snapshot_id == pins.snapshot_id
             and observed_sha == destination_sha, "conflict", "recovered_observation")
    # The recovery receipt must refer to the actual inventory's artifact objects.
    objects = {item.artifact_id: item for item in observation.artifacts}
    declared = {member.source_id: (member.sha256, member.bytes) for member in declaration.members
                if member.role == "artifact"}
    matched = {link.source_id: (objects[link.artifact_id].sha256, objects[link.artifact_id].size)
               for link in observation.associations}
    _require(not (declared.keys() - matched.keys()), "missing", "recovered_artifacts")
    _require(declared == matched and all(
        declared[link.source_id] == (objects[link.artifact_id].sha256, objects[link.artifact_id].size)
        for link in observation.associations), "conflict", "recovered_artifacts")
    scope = "restore_receipt"
    _require(type(receipt.schema_version) is int and receipt.schema_version == 1
             and type(receipt.verified_associations) is int and type(receipt.counts) is tuple,
             "unknown", scope)
    expected_counts = tuple(sorted(observation.counts))
    _require(len(receipt.counts) == len(expected_counts)
             and all(type(pair) is tuple and len(pair) == 2 and type(pair[0]) is str
                     and type(pair[1]) is int for pair in receipt.counts), "unknown", scope)
    hashes = (receipt.manifest_sha256, receipt.bundle_sha256,
              receipt.source_observation_sha256, receipt.destination_observation_sha256)
    for digest in hashes:
        _digest(digest, scope)
    _require(hashes == (pins.manifest_sha256, pins.bundle_sha256, pins.source_observation_sha256,
                        destination_sha) and receipt.counts == expected_counts
             and receipt.verified_associations == len(observation.reads), "conflict", scope)
    return expected_counts, len(observation.reads)


def _export(receipt, inventory, scope):
    _exact(receipt, ExportReceipt, scope)
    _identifier(receipt.export_id, scope)
    _digest(receipt.inventory_manifest_sha256, scope)
    _digest(receipt.package_sha256, scope)
    _require(type(receipt.package_bytes) is int
             and 0 < receipt.package_bytes <= final_snapshot.MAX_SOURCE_BYTES, "unknown", scope)
    _require(receipt.inventory_manifest_sha256 == inventory.manifest_sha256,
             "conflict", scope)
    return receipt


def verify_rollback(pins, *, recovered_inventory, declaration, integrity, observation,
                    preservation, exported_inventory, export_receipt):
    """Check independent pins and caller-observed evidence without I/O or activation."""
    _exact(pins, RollbackPins, "rollback_pins")
    _require(type(pins.schema_version) is int and pins.schema_version == 1, "unknown", "rollback_pins")
    _require(type(pins.operation) is str and pins.operation == "restore_legacy_snapshot"
             and type(pins.new_work_handling) is str and pins.new_work_handling == "separate_export"
             and pins.activate is False, "conflict", "rollback_operation")
    rollback_id = _identifier(pins.rollback_id, "rollback_pins")
    legacy = _accepted_snapshot(pins.legacy_inventory, "legacy_inventory_pin")
    new_work = _accepted_snapshot(pins.new_work_inventory, "new_work_inventory_pin")
    _identifier(legacy.identity.inventory_id, "legacy_inventory_pin")
    authorized = _backup_pins(pins.backup)
    _require(legacy.identity.source_system != new_work.identity.source_system
             and legacy.identity.inventory_id == authorized.snapshot_id,
             "conflict", "inventory_scope")
    destination_sha = _digest(pins.recovered_observation_sha256, "recovered_observation_pin")
    expected_export = _export(pins.new_work_export, new_work, "export_pin")
    _require(expected_export.export_id != authorized.backup_id
             and expected_export.package_sha256 != authorized.bundle_sha256,
             "conflict", "export_separation")
    _snapshot(recovered_inventory, legacy.manifest_sha256, "recovered_inventory")
    _snapshot(exported_inventory, new_work.manifest_sha256, "exported_inventory")
    actual_export = _export(export_receipt, new_work, "new_work_export")
    _require(actual_export == expected_export, "conflict", "new_work_export")
    admitted = _backup_integrity(declaration, integrity, authorized)
    counts, verified_associations = _recovered_restore(
        observation, preservation, authorized, destination_sha, admitted,
    )
    return RollbackReceipt(
        rollback_id, legacy.identity.inventory_id, legacy.manifest_sha256, legacy.inventory_sha256, legacy.entry_count,
        destination_sha, admitted.manifest_sha256, authorized.bundle_sha256, len(admitted.members),
        sum(member.bytes for member in admitted.members), verified_associations, counts, actual_export.export_id,
        new_work.manifest_sha256, new_work.inventory_sha256, new_work.entry_count, new_work.total_bytes,
        actual_export.package_sha256, actual_export.package_bytes,
    )

"""Build the canonical rollback export wire from supplied immutable originals."""
from dataclasses import dataclass
import hashlib

from infra.migration import verify_new_work_export as wire
from packages.contracts.backup import manifest as backup
from packages.contracts.migration import final_snapshot, reconcile, rollback


@dataclass(frozen=True, slots=True)
class Original:
    source: reconcile.SourceIdentity
    source_revision: str
    data: bytes


@dataclass(frozen=True, slots=True)
class NewWorkPackage:
    wire: bytes
    receipt: rollback.ExportReceipt


def build_new_work_export(inventory, originals, *, expected_inventory_sha256, export_id, legacy_backup_id):
    """Return immutable wire and its receipt only after validating every original."""
    try:
        admitted = final_snapshot._admit_snapshot(inventory, expected_inventory_sha256, "export_inventory")
        rollback._identifier(export_id, "export_id")
        rollback._identifier(legacy_backup_id, "legacy_backup_id")
    except (final_snapshot.FinalSnapshotError, rollback.RollbackEvidenceError) as error:
        raise wire.NewWorkExportError(error.category, error.scope) from None
    wire._require(export_id != legacy_backup_id, "conflict", "export_id")
    wire._require(len(admitted.entries) <= backup.MAX_MEMBERS
                  and admitted.total_bytes <= backup.MAX_TOTAL_BYTES
                  and all(entry.content_bytes <= backup.MAX_MEMBER_BYTES for entry in admitted.entries),
                  "unknown", "package_limit")
    wire._require(originals is not None, "missing", "originals")
    wire._require(type(originals) is tuple and len(originals) <= backup.MAX_MEMBERS,
                  "unknown", "originals")
    supplied = {}
    for member in originals:
        wire._require(type(member) is Original, "unknown", "original")
        try:
            key = reconcile._source_key(member.source)
            revision = reconcile._identifier(member.source_revision, 100)
            data = member.data
        except (AttributeError, reconcile.ReconciliationError):
            raise wire.NewWorkExportError("unknown", "original") from None
        wire._require(type(data) is bytes and len(data) <= backup.MAX_MEMBER_BYTES, "unknown", "original")
        wire._require(key not in supplied, "conflict", "duplicate_source")
        supplied[key] = revision, data

    expected = tuple((reconcile._source_key(entry.source), entry) for entry in admitted.entries)
    keys = {key for key, _ in expected}
    wire._require(not (keys - supplied.keys()), "missing", "original")
    wire._require(not (supplied.keys() - keys), "conflict", "original_source")
    header = wire._header(admitted, export_id)
    wire._require(len(header) <= wire.MAX_HEADER_BYTES, "unknown", "export_header")
    parts = [wire.MAGIC, header]
    for key, entry in expected:
        revision, data = supplied[key]
        wire._require(revision == entry.source_revision, "conflict", "original_revision")
        wire._require(len(data) == entry.content_bytes
                      and hashlib.sha256(data).hexdigest() == entry.content_sha256,
                      "mismatch", "original_bytes")
        parts.append(data)
    package = b"".join(parts)
    receipt = rollback.ExportReceipt(
        export_id, admitted.manifest_sha256, hashlib.sha256(package).hexdigest(), len(package),
    )
    return NewWorkPackage(package, receipt)

"""Verify one bounded, separately retained rollback export stream."""
import hashlib

from packages.contracts.backup import manifest as backup
from packages.contracts.export.models import safe_metadata
from packages.contracts.migration import final_snapshot, reconcile, rollback


MAGIC = b"omniforge-new-work-export-v1\n"
MAX_HEADER_BYTES = 1024


class NewWorkExportError(ValueError):
    def __init__(self, category, scope):
        self.category = category
        self.scope = scope
        super().__init__("New-work export evidence refused")


def _require(condition, category, scope):
    if not condition:
        raise NewWorkExportError(category, scope)


def _header(inventory, export_id):
    header = {
        "export_id": export_id,
        "inventory_manifest_sha256": inventory.manifest_sha256,
        "source_system": inventory.identity.source_system,
    }
    try:
        safe_metadata(header)
    except ValueError:
        raise NewWorkExportError("unknown", "export_header") from None
    return reconcile._canonical(header) + b"\n"


def _admit(inventory, expected):
    _require(expected is not None, "missing", "export_pin")
    _require(type(expected) is rollback.ExportReceipt, "unknown", "export_pin")
    try:
        admitted = final_snapshot._admit_snapshot(
            inventory, expected.inventory_manifest_sha256, "export_inventory",
        )
        rollback._export(expected, admitted, "export_pin")
    except (rollback.RollbackEvidenceError, final_snapshot.FinalSnapshotError) as error:
        raise NewWorkExportError(error.category, error.scope) from None
    except AttributeError:
        raise NewWorkExportError("unknown", "export_pin") from None
    _require(len(admitted.entries) <= backup.MAX_MEMBERS
             and admitted.total_bytes <= backup.MAX_TOTAL_BYTES
             and all(entry.content_bytes <= backup.MAX_MEMBER_BYTES for entry in admitted.entries),
             "unknown", "package_limit")
    header = _header(admitted, expected.export_id)
    _require(len(MAGIC) + len(header) + admitted.total_bytes == expected.package_bytes,
             "mismatch", "package_size")
    return admitted, header, rollback.ExportReceipt(
        expected.export_id, expected.inventory_manifest_sha256, expected.package_sha256, expected.package_bytes,
    )


def _read(read, limit, scope):
    try:
        data = read(limit)
    except Exception:
        raise NewWorkExportError("unknown", scope) from None
    _require(type(data) is bytes and len(data) <= limit, "unknown", scope)
    return data


def _line(readline, scope):
    line = _read(readline, MAX_HEADER_BYTES + 1, scope)
    _require(len(line) <= MAX_HEADER_BYTES, "unknown", scope)
    _require(line.endswith(b"\n"), "missing", scope)
    return line


def _verify_original(read, package_hash, entry):
    remaining = entry.content_bytes
    digest = hashlib.sha256()
    for _ in range(backup.MAX_CHUNKS_PER_MEMBER):
        if remaining == 0:
            break
        data = _read(read, min(remaining, backup.MAX_CHUNK_BYTES), "original_bytes")
        _require(bool(data), "missing", "original_bytes")
        remaining -= len(data)
        digest.update(data)
        package_hash.update(data)
    _require(remaining == 0, "unknown", "chunk_limit")
    _require(digest.hexdigest() == entry.content_sha256, "mismatch", "original_bytes")


def verify_new_work_export(stream, *, inventory, expected):
    """Verify originals and exact wire at the stream's current position through EOF.

    The caller supplies the authorized export pin and owns stream closure,
    retention, and artifact storage. This verifier consumes a single package.
    """
    admitted, header, pinned = _admit(inventory, expected)
    _require(stream is not None, "missing", "package_stream")
    try:
        read, readline = stream.read, stream.readline
    except Exception:
        raise NewWorkExportError("unknown", "package_stream") from None
    _require(callable(read) and callable(readline), "unknown", "package_stream")
    _require(_line(readline, "package_format") == MAGIC, "unknown", "package_format")
    _require(_line(readline, "export_header") == header, "mismatch", "export_header")
    package_hash = hashlib.sha256(MAGIC + header)
    for entry in admitted.entries:
        _verify_original(read, package_hash, entry)
    _require(_read(read, 1, "package_eof") == b"", "mismatch", "package_eof")
    digest = package_hash.hexdigest()
    _require(digest == pinned.package_sha256, "mismatch", "package_digest")
    return rollback.ExportReceipt(pinned.export_id, admitted.manifest_sha256, digest,
                                  len(MAGIC) + len(header) + admitted.total_bytes)

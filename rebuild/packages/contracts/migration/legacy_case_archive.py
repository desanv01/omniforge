"""Metadata-only agreement of supplied legacy case bytes and an archive reference."""
from dataclasses import dataclass
from uuid import UUID

from packages.contracts.migration import legacy_case, reconcile


TARGET_SYSTEM = "omniforge"
TARGET_ENTITY = "artifacts"
MESSAGES = {
    "invalid_source": "Supply a valid bounded legacy defensive-case export and matching source fields.",
    "invalid_archive": "Supply bounded immutable archived bytes matching the exact original export.",
    "invalid_association": "Supply the matching case, mapping and declared archived artifact reference.",
}


class LegacyCaseArchiveError(ValueError):
    def __init__(self, code):
        self.code = code
        super().__init__(MESSAGES[code])


@dataclass(frozen=True, slots=True)
class LegacyCaseArchiveObservation:
    source: reconcile.SourceIdentity
    mapping_version: str
    candidate_case_id: UUID
    archive_record: reconcile.MigrationRecord
    archive_bytes: int
    archive_sha256: str

    def metadata(self):
        """Fresh JSON-compatible metadata without source titles, bodies or byte payloads."""
        return {
            "schema_version": 1,
            "observation": "supplied_archive_bytes_matched",
            "source": {"source_system": self.source.source_system,
                       "source_entity": self.source.source_entity, "source_id": self.source.source_id},
            "mapping_version": self.mapping_version,
            "candidate_case_id": str(self.candidate_case_id),
            "archive_record": reconcile._record_metadata(self.archive_record),
            "archive_bytes": self.archive_bytes, "archive_sha256": self.archive_sha256,
            "durable_publication": "unverified", "grants": "unverified",
            "provenance_authenticity": "unverified", "converted_state": "unverified",
            "cutover": "unverified", "complete": False,
        }


def observe_legacy_case_archive(original_bytes, *, source_system, source_id, created_at,
                                archived_bytes, mapping_version, candidate_case_id, archive_record):
    """Match supplied bytes, never acquire an archive or attest to its publication.

    Rebuild the projection rather than trust a caller-assembled projection object.
    The supplied MigrationRecord describes a declared archived artifact in the
    omniforge/artifacts namespace. Its disposition is not a persistence receipt.
    """
    try:
        projection = legacy_case.project_legacy_case(
            original_bytes, source_system=source_system, source_id=source_id, created_at=created_at)
    except (ValueError, TypeError, OverflowError, RecursionError):
        raise LegacyCaseArchiveError("invalid_source") from None
    if (type(archived_bytes) is not bytes
            or not 1 <= len(archived_bytes) <= legacy_case.MAX_EXPORT_BYTES
            or archived_bytes != projection.original_bytes):
        raise LegacyCaseArchiveError("invalid_archive") from None
    try:
        if type(mapping_version) is not str or mapping_version != projection.mapping_version:
            raise ValueError()
        candidate_id = reconcile._target_uuid(candidate_case_id)
        if candidate_id != projection.candidate.id:
            raise ValueError()
        _, record = reconcile._validate_record(archive_record)
        if (record.disposition != "archived" or record.source != projection.source
                or record.target.target_system != TARGET_SYSTEM
                or record.target.target_entity != TARGET_ENTITY
                or record.payload_sha256 != projection.original_sha256):
            raise ValueError()
    except (ValueError, TypeError, AttributeError, OverflowError):
        raise LegacyCaseArchiveError("invalid_association") from None
    # Copy only admitted primitive identity metadata. No export/projection/case
    # content or caller-supplied UUID auxiliary metadata survives this boundary.
    source = reconcile.SourceIdentity(projection.source.source_system,
                                     projection.source.source_entity, projection.source.source_id)
    record = reconcile.MigrationRecord(source, "archived", reconcile.TargetReference(
        record.target.target_system, record.target.target_entity, record.target.target_id),
        projection.original_sha256)
    return LegacyCaseArchiveObservation(source, projection.mapping_version, candidate_id,
                                        record, len(archived_bytes), projection.original_sha256)

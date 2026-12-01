"""Read-only current-authority observation of one selected published archive."""
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
import re
from uuid import UUID

from sqlalchemy import text

from packages.contracts.migration import legacy_case, legacy_case_archive, reconcile
from services.api.evidence_access import bind_read_range
from services.api.streams import PrincipalContext


OBSERVATION_SQL = """SELECT c.id AS case_id, c.revision AS case_revision,
    c.title, c.objective, c.created_at, a.id AS association_id,
    a.revision AS association_revision, a.artifact_id, a.source_id,
    a.publication_status, b.sha256, b.bytes
    FROM cases c JOIN case_grants g ON g.case_id=c.id
    JOIN principals p ON p.id=g.principal_id
    LEFT JOIN artifact_associations a ON a.case_id=c.id AND a.id=:association
        AND a.publication_status='committed'
    LEFT JOIN artifacts b ON b.id=a.artifact_id
    WHERE c.id=:case AND p.id=:principal AND p.token_hash=:token"""
_COLUMNS = frozenset({"case_id", "case_revision", "title", "objective", "created_at", "association_id",
    "association_revision", "artifact_id", "source_id", "publication_status", "sha256", "bytes"})
_MESSAGES = {
    "invalid_context": "Supply a trusted case and selected archive context.",
    "invalid_source": "Supply a bounded matching legacy case export and identity.",
    "archive_unavailable": "The authorized selected archive observation is unavailable.",
    "stale_observation": "The selected archive observation changed during verification.",
}


class MigrationArchiveObservationError(ValueError):
    def __init__(self, code):
        self.code = code
        super().__init__(_MESSAGES[code])


def _uuid(value):
    if type(value) is not UUID or type(value.int) is not int or not 0 < value.int < 2**128:
        raise ValueError()
    return UUID(int=value.int)


@dataclass(frozen=True, slots=True)
class _Selection:
    case_revision: int
    association_id: UUID
    association_revision: int
    artifact_id: UUID
    source_id: UUID
    sha256: str
    size: int


@dataclass(frozen=True, slots=True)
class PublishedLegacyArchiveObservation:
    case_revision: int
    association_id: UUID
    association_revision: int
    artifact_id: UUID
    matched_archive: legacy_case_archive.LegacyCaseArchiveObservation

    def metadata(self):
        return {"schema_version": 1, "observation": "selected_published_archive_matched",
            "case_id": str(self.matched_archive.candidate_case_id), "case_revision": self.case_revision,
            "association_id": str(self.association_id), "association_revision": self.association_revision,
            "artifact_id": str(self.artifact_id), "publication": "selected_committed_metadata_and_verified_bytes_observed",
            "current_read_authority": "observed", "archive_match": self.matched_archive.metadata(),
            "converted_state": "unverified", "cutover": "unverified", "complete": False}


def observe_published_legacy_case_archive(engine, artifact_root, principal, *, original_bytes,
        source_system, source_id, created_at, candidate_case_id, association_id):
    """Observe only; caller owns isolated engine/root and statement timeouts.

    No receipt/projection object is accepted as identity. Recompute the supplied
    candidate, compare the real case and selected relation, and construct the
    matcher record from the observed artifact UUID. Short READ COMMITTED
    connections are owned here; engine lifecycle and all writes stay external.
    """
    invalid = False
    try:
        if type(principal) is not PrincipalContext:
            raise ValueError()
        values = vars(principal).copy()
        principal_id, case_id, selected_id = _uuid(values["principal_id"]), _uuid(candidate_case_id), _uuid(association_id)
        token = values["token_digest"]
        if (type(token) is not str or re.fullmatch(r"[0-9a-f]{64}", token) is None
                or not callable(engine.connect) or not isinstance(artifact_root, Path) or not artifact_root.is_absolute()):
            raise ValueError()
        root = Path(str(artifact_root))
    except Exception:
        invalid = True
    if invalid:
        raise MigrationArchiveObservationError("invalid_context")
    projection = None
    try:
        projection = legacy_case.project_legacy_case(original_bytes, source_system=source_system,
                                                     source_id=source_id, created_at=created_at)
        if projection.candidate.id != case_id:
            projection = None
    except Exception:
        pass
    if projection is None:
        raise MigrationArchiveObservationError("invalid_source")
    scope = {"case": case_id, "association": selected_id, "principal": principal_id, "token": token}

    def observe():
        failed, rows = False, None
        try:
            with engine.connect() as conn:
                if conn.closed is not False or conn.invalidated is not False:
                    raise ValueError()
                if conn.get_isolation_level() != "READ COMMITTED":
                    raise ValueError()
                if conn.closed is not False or conn.invalidated is not False:
                    raise ValueError()
                result = conn.execute(text(OBSERVATION_SQL), dict(scope))
                try:
                    rows = tuple(result.mappings().fetchmany(2))
                finally:
                    result.close()
            if len(rows) != 1:
                raise ValueError()
            row = dict(rows[0])
            if (set(row) != _COLUMNS or _uuid(row["case_id"]) != case_id
                    or row["title"] != projection.candidate.title or row["objective"] != projection.candidate.objective
                    or type(row["created_at"]) is not datetime or row["created_at"].tzinfo is None
                    or row["created_at"] != projection.candidate.created_at
                    or _uuid(row["association_id"]) != selected_id or row["publication_status"] != "committed"
                    or type(row["case_revision"]) is not int or not 1 <= row["case_revision"] <= 2**63 - 1
                    or type(row["association_revision"]) is not int or not 1 <= row["association_revision"] <= 2**63 - 1
                    or type(row["bytes"]) is not int or row["bytes"] != len(projection.original_bytes)
                    or type(row["sha256"]) is not str or row["sha256"] != projection.original_sha256):
                raise ValueError()
            selected = _Selection(row["case_revision"], selected_id, row["association_revision"],
                                  _uuid(row["artifact_id"]), _uuid(row["source_id"]), row["sha256"], row["bytes"])
        except Exception:
            failed = True
        if failed:
            raise MigrationArchiveObservationError("archive_unavailable")
        return selected

    initial = observe()
    failed, archived = False, None
    try:
        archived = bind_read_range(engine, root, principal_id, case_id)(selected_id, initial.sha256, 0, initial.size)
    except Exception:
        failed = True
    if observe() != initial:
        raise MigrationArchiveObservationError("stale_observation")
    if failed:
        raise MigrationArchiveObservationError("archive_unavailable")
    matched = None
    try:
        record = reconcile.MigrationRecord(projection.source, "archived", reconcile.TargetReference(
            "omniforge", "artifacts", initial.artifact_id), projection.original_sha256)
        matched = legacy_case_archive.observe_legacy_case_archive(original_bytes,
            source_system=source_system, source_id=source_id, created_at=created_at,
            archived_bytes=archived, mapping_version=projection.mapping_version,
            candidate_case_id=case_id, archive_record=record)
    except Exception:
        pass
    # Gate both safe matcher failures and success after bounded pure projection.
    if observe() != initial:
        raise MigrationArchiveObservationError("stale_observation")
    if matched is None:
        raise MigrationArchiveObservationError("archive_unavailable")
    return PublishedLegacyArchiveObservation(initial.case_revision, selected_id, initial.association_revision,
                                             initial.artifact_id, matched)

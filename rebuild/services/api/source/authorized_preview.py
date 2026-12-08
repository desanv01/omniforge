"""Request-local preview of an independently admitted case evidence member."""
from dataclasses import dataclass, field
from hashlib import sha256
from pathlib import Path
from uuid import UUID

from sqlalchemy import text

from packages.contracts.source.snapshot import HASH_PATTERN, SourceSnapshot
from services.api.contracts import ArtifactAssociation
from services.api.errors import Problem
from services.api.evidence import ASSOCIATION_SQL
from services.api.evidence_access import bind_read_range
from services.api.source.remediation_proposal import (
    MAX_PROPOSAL_BYTES, MAX_REVISION, MAX_TEXT_BYTES, VerifiedSourceBinding, admit_proposal,
)
from services.api.streams import PrincipalContext


# Case revision and the current authenticated grant share the same statement
# observation as the exact association. Each observation owns a new checkout.
_OBSERVE = text(f"""SELECT c.revision AS case_revision, association.*
    FROM ({ASSOCIATION_SQL} WHERE a.id=:association AND a.case_id=:case) association
    JOIN cases c ON c.id=association.case_id
    JOIN case_grants g ON g.case_id=c.id
    JOIN principals p ON p.id=g.principal_id
    WHERE p.id=:principal AND p.token_hash=:token
""")


@dataclass(frozen=True, slots=True)
class SourcePreviewSelection:
    """Server-admitted case, association, and snapshot membership pins."""

    case_id: UUID
    case_revision: int
    association_id: UUID
    association_revision: int
    member_sha256: str
    member_path: str
    snapshot_sha256: str
    snapshot: SourceSnapshot = field(repr=False)


def _problem(status, code, category, message):
    raise Problem(status, code, category, message) from None


def _deny():
    _problem(404, "source_preview_unavailable", "not_found", "Source preview is unavailable")


def _stale():
    _problem(409, "source_preview_stale", "conflict", "Source preview selection is stale")


def _uuid(value):
    return type(value) is UUID and type(value.int) is int and 0 < value.int < 2**128


def _revision(value):
    return type(value) is int and 0 < value <= MAX_REVISION


def _digest(value):
    return type(value) is str and len(value) == 64 and HASH_PATTERN.fullmatch(value) is not None


def _observe(engine, principal, selection):
    try:
        with engine.connect() as connection:
            result = connection.execute(_OBSERVE, {
                "case": selection.case_id, "association": selection.association_id,
                "principal": principal.principal_id, "token": principal.token_digest,
            })
            try:
                row = result.mappings().one_or_none()
                fields = None if row is None else dict(row)
            finally:
                result.close()
        if fields is not None:
            revision = fields.pop("case_revision")
            association = ArtifactAssociation.model_validate(fields, strict=True)
    except Exception:
        _problem(503, "source_preview_observation_failed", "storage", "Source preview metadata is unavailable")
    if fields is None:
        _deny()
    if (not _revision(revision) or revision != selection.case_revision
            or association.case_id != selection.case_id or association.id != selection.association_id
            or association.revision != selection.association_revision
            or association.sha256 != selection.member_sha256 or association.publication_status != "committed"):
        _stale()
    if not 0 < association.bytes <= MAX_TEXT_BYTES:
        _problem(422, "unsupported_source_preview_size", "unsupported", "Source preview requires a bounded nonempty evidence member")
    return association


def resolve_preview(raw, *, principal, selection, engine, evidence_root):
    """Return only preview metadata inside the calling authenticated request.

    The caller supplies the approved selection from server state. The proposal
    never supplies a storage path, grant, association lookup or snapshot.
    """
    if (type(principal) is not PrincipalContext or not _uuid(principal.principal_id)
            or not _digest(principal.token_digest) or type(selection) is not SourcePreviewSelection
            or not _uuid(selection.case_id) or not _uuid(selection.association_id)
            or not _revision(selection.case_revision) or not _revision(selection.association_revision)
            or not _digest(selection.member_sha256) or not _digest(selection.snapshot_sha256)
            or type(selection.member_path) is not str or not 1 <= len(selection.member_path) <= 240
            or type(selection.snapshot) is not SourceSnapshot
            or not isinstance(evidence_root, Path) or not evidence_root.is_absolute()):
        _deny()
    if type(raw) is not bytes or not 1 <= len(raw) <= MAX_PROPOSAL_BYTES:
        _problem(422, "invalid_source_preview_body", "validation", "Supply a bounded source edit proposal")

    association = _observe(engine, principal, selection)
    reader = bind_read_range(engine, evidence_root, principal.principal_id, selection.case_id)
    try:
        stored = reader(association.id, selection.member_sha256, 0, association.bytes)
    except Problem as error:
        if error.status in (401, 403, 404):
            _deny()
        if error.status == 409:
            _stale()
        _problem(503, "source_preview_read_failed", "storage", "Source evidence is unavailable")
    except Exception:
        _problem(503, "source_preview_read_failed", "storage", "Source evidence is unavailable")

    if _observe(engine, principal, selection) != association:
        _stale()
    if type(stored) is not bytes or len(stored) != association.bytes or sha256(stored).hexdigest() != selection.member_sha256:
        _problem(503, "source_preview_read_failed", "storage", "Source evidence is unavailable")
    result = admit_proposal(raw, binding=VerifiedSourceBinding(
        selection.case_id, selection.case_revision, association, selection.snapshot,
        selection.snapshot_sha256, selection.member_path,
    ))
    if result.original.content_for(selection.member_path) != stored:
        _stale()
    metadata = result.metadata()
    if _observe(engine, principal, selection) != association:
        _stale()
    return metadata

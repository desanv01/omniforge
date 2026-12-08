"""Resolve preview selection using the live case grant and a trusted member binding."""
from dataclasses import dataclass, field
from typing import Annotated, Callable
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

from packages.contracts.source import remediation_preview as preview, snapshot as source
from services.api.contracts import ArtifactAssociation
from services.api.errors import Problem
from services.api.source.authorized_preview import SourcePreviewSelection, _OBSERVE, _digest, _revision, _uuid
from services.api.source.remediation_proposal import MAX_REVISION, MAX_TEXT_BYTES
from services.api.streams import PrincipalContext


Digest = Annotated[str, Field(min_length=64, max_length=64, pattern=r"^[0-9a-f]{64}$")]


class SourceMemberBinding(BaseModel):
    """Versioned record for a server-approved committed evidence association."""

    model_config = ConfigDict(strict=True, extra="forbid", frozen=True)

    schema_version: Annotated[int, Field(ge=1, le=1)] = 1
    case_id: UUID
    association_id: UUID
    association_revision: Annotated[int, Field(gt=0, le=MAX_REVISION)]
    artifact_id: UUID
    source_id: UUID
    snapshot_sha256: Digest
    member_id: UUID
    member_path: Annotated[str, Field(min_length=1, max_length=240)]
    member_sha256: Digest
    member_bytes: Annotated[int, Field(gt=0, le=MAX_TEXT_BYTES)]


def _unavailable():
    raise Problem(503, "source_selection_unavailable", "storage", "Source selection is unavailable") from None


def _admit_binding(value):
    if type(value) is not SourceMemberBinding:
        raise ValueError()
    fields = vars(value).copy()
    schema = SourceMemberBinding.model_fields
    if any(type(name) is not str for name in fields) or fields.keys() != schema.keys():
        raise ValueError()
    for name, definition in schema.items():
        item = fields[name]
        if type(item) is not definition.annotation or (type(item) is UUID and not _uuid(item)):
            raise ValueError()
    # Validate the detached fields rather than trusting an already-built model.
    return SourceMemberBinding.model_validate(fields, strict=True)


def _observe_current(engine, principal, case_id, association_id):
    # Reuse the preview's grant/token and association observation statement.
    with engine.connect() as connection:
        result = connection.execute(_OBSERVE, {"case": case_id, "association": association_id,
                                    "principal": principal.principal_id, "token": principal.token_digest})
        try:
            row = result.mappings().one_or_none()
            fields = None if row is None else dict(row)
        finally:
            result.close()
    if fields is None:
        return None
    revision = fields.pop("case_revision")
    association = ArtifactAssociation.model_validate(fields, strict=True)
    if (not _revision(revision) or association.case_id != case_id or association.id != association_id
            or association.publication_status != "committed" or not _revision(association.revision)
            or not _digest(association.sha256) or not 0 < association.bytes <= MAX_TEXT_BYTES):
        return None
    return revision, association


@dataclass(frozen=True, slots=True)
class PreviewSelectionResolver:
    """Read-only callback for PreviewBindings, backed by the application's catalog."""

    engine: object = field(repr=False)
    load_binding: Callable[[UUID, UUID, int], SourceMemberBinding | None] = field(repr=False)
    load_snapshot: Callable[[str], source.SourceSnapshot | None] = field(repr=False)

    def __call__(self, principal: PrincipalContext, case_id: UUID, association_id: UUID) -> SourcePreviewSelection | None:
        if (type(principal) is not PrincipalContext or not _uuid(principal.principal_id)
                or not _digest(principal.token_digest) or not _uuid(case_id) or not _uuid(association_id)):
            return None
        try:
            current = _observe_current(self.engine, principal, case_id, association_id)
            if current is None:
                return None
            revision, row = current
            binding = self.load_binding(case_id, association_id, row.revision)
            if binding is None:
                return None
            binding = _admit_binding(binding)
            if (binding.case_id, binding.association_id, binding.association_revision, binding.artifact_id,
                    binding.source_id, binding.member_sha256, binding.member_bytes) != (
                    case_id, association_id, row.revision, row.artifact_id, row.source_id, row.sha256, row.bytes):
                return None
            parts = source._path_parts(binding.member_path, None)
            if any(not part[0].isalnum() for part in parts):
                raise ValueError()
            loaded = self.load_snapshot(binding.snapshot_sha256)
            if loaded is None:
                return None
            snapshot = preview._admit(loaded)
            if snapshot.snapshot_sha256 != binding.snapshot_sha256:
                return None
            if not any((member.id, member.path, member.sha256, member.bytes) == (
                    binding.member_id, binding.member_path, binding.member_sha256, binding.member_bytes,
            ) for member in snapshot.files):
                return None
            if _observe_current(self.engine, principal, case_id, association_id) != current:
                return None
            return SourcePreviewSelection(case_id, revision, association_id, row.revision, binding.member_sha256,
                                          binding.member_path, binding.snapshot_sha256, snapshot)
        except Exception:
            _unavailable()

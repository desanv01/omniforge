"""Unmounted, opt-in HTTP boundary for metadata-only source previews."""
from dataclasses import dataclass, field
from pathlib import Path
import re
from typing import Annotated, Callable, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field
from starlette.concurrency import run_in_threadpool
from starlette.requests import Request

from packages.contracts.source import snapshot as source
from services.api.errors import Problem
from services.api.source.authorized_preview import SourcePreviewSelection, resolve_preview
from services.api.source.remediation_proposal import MAX_PROPOSAL_BYTES, MAX_TEXT_BYTES, ProposalError
from services.api.streams import PrincipalContext


_ERRORS = {
    "source_preview_disabled": (503, "unsupported", "Source preview is unavailable"),
    "source_preview_authentication_required": (401, "unauthenticated", "Bearer authentication required"),
    "source_preview_not_found": (404, "not_found", "Source preview is unavailable"),
    "source_preview_stale": (409, "conflict", "Source preview selection is stale"),
    "source_preview_body_too_large": (413, "validation", "Source edit proposal is too large"),
    "source_preview_media_type": (415, "unsupported", "Use UTF-8 application/json"),
    "source_preview_invalid_request": (422, "validation", "Supply a valid unapplied source edit proposal"),
    "source_preview_unsupported": (422, "unsupported", "Source evidence cannot be previewed"),
    "source_preview_unavailable": (503, "storage", "Source preview is unavailable"),
}
_PROPOSAL_ERRORS = {
    "stale_proposal": "source_preview_stale",
    "invalid_binding": "source_preview_unavailable",
    "unsupported_text": "source_preview_unsupported",
}
_PROBLEM_STATUS = {
    401: "source_preview_authentication_required", 403: "source_preview_not_found",
    404: "source_preview_not_found", 409: "source_preview_stale", 422: "source_preview_unsupported",
}

Digest = Annotated[str, Field(min_length=64, max_length=64, pattern=r"^[0-9a-f]{64}$")]
MemberBytes = Annotated[int, Field(ge=0, le=MAX_TEXT_BYTES)]


class _Metadata(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)


class SnapshotIdentity(_Metadata):
    snapshot_id: UUID
    snapshot_sha256: Digest
    tree_sha256: Digest
    file_count: Annotated[int, Field(ge=1, le=source.MAX_FILES)]
    total_member_bytes: Annotated[int, Field(ge=0, le=source.MAX_TOTAL_BYTES)]


class MemberChange(_Metadata):
    before_sha256: Digest
    after_sha256: Digest
    before_bytes: MemberBytes
    after_bytes: MemberBytes


class PreviewResponse(_Metadata):
    schema_version: Literal[1] = 1
    kind: Literal["source_remediation_preview"] = "source_remediation_preview"
    before: SnapshotIdentity
    after: SnapshotIdentity
    member: MemberChange
    application: Literal["not_performed"] = "not_performed"
    execution: Literal["not_performed"] = "not_performed"
    remediation_effectiveness: Literal["unverified"] = "unverified"


@dataclass(frozen=True, slots=True)
class PreviewBindings:
    """Explicit mount configuration. Selection runs synchronously in a worker thread."""

    engine: object = field(repr=False)
    evidence_root: Path = field(repr=False)
    resolve_selection: Callable[[PrincipalContext, UUID, UUID], SourcePreviewSelection | None] = field(repr=False)


def _refuse(code):
    status, category, message = _ERRORS[code]
    raise Problem(status, code, category, message) from None


async def _read_body(request):
    media = request.headers.getlist("content-type")
    encodings = request.headers.getlist("content-encoding")
    if (len(media) != 1 or re.fullmatch(r"application/json(?:\s*;\s*charset\s*=\s*(?:utf-8|\"utf-8\"))?",
                                      media[0].strip(), re.IGNORECASE) is None
            or encodings and (len(encodings) != 1 or encodings[0].strip().lower() != "identity")):
        _refuse("source_preview_media_type")
    lengths = request.headers.getlist("content-length")
    if lengths and (len(lengths) != 1 or re.fullmatch(r"[0-9]{1,10}", lengths[0]) is None):
        _refuse("source_preview_invalid_request")
    expected = int(lengths[0]) if lengths else None
    if expected is not None and expected > MAX_PROPOSAL_BYTES:
        _refuse("source_preview_body_too_large")
    body = bytearray()
    try:
        async for chunk in request.stream():
            if type(chunk) is not bytes:
                _refuse("source_preview_invalid_request")
            if len(body) + len(chunk) > MAX_PROPOSAL_BYTES:
                _refuse("source_preview_body_too_large")
            body.extend(chunk)
    except Problem:
        raise
    except Exception:
        _refuse("source_preview_invalid_request")
    if not body or (expected is not None and expected != len(body)):
        _refuse("source_preview_invalid_request")
    return bytes(body)


def _snapshot_identity(metadata):
    identifier = metadata["snapshot_id"]
    if type(identifier) is not str or len(identifier) != 36:
        raise ValueError()
    return SnapshotIdentity(snapshot_id=UUID(identifier), snapshot_sha256=metadata["snapshot_sha256"],
                            tree_sha256=metadata["tree_sha256"], file_count=metadata["file_count"],
                            total_member_bytes=metadata["total_member_bytes"])


def _resolve(raw, principal, case_id, association_id, bindings):
    try:
        selection = bindings.resolve_selection(principal, case_id, association_id)
        if (type(selection) is not SourcePreviewSelection or selection.case_id != case_id
                or selection.association_id != association_id):
            _refuse("source_preview_not_found")
        metadata = resolve_preview(raw, principal=principal, selection=selection,
                                   engine=bindings.engine, evidence_root=bindings.evidence_root)
        before, after = _snapshot_identity(metadata["before"]), _snapshot_identity(metadata["after"])
        change, = metadata["changed_members"]
        if (before.snapshot_sha256 != selection.snapshot_sha256 or change["path"] != selection.member_path
                or change["before_sha256"] != selection.member_sha256):
            raise ValueError()
        member = MemberChange(before_sha256=change["before_sha256"], after_sha256=change["after_sha256"],
                              before_bytes=change["before_bytes"], after_bytes=change["after_bytes"])
        return PreviewResponse(before=before, after=after, member=member)
    except ProposalError as error:
        _refuse(_PROPOSAL_ERRORS.get(error.code, "source_preview_invalid_request"))
    except Problem as error:
        _refuse(_PROBLEM_STATUS.get(error.status, "source_preview_unavailable"))
    except Exception:
        _refuse("source_preview_unavailable")


async def preview_request(request: Request, *, principal: PrincipalContext, case_id: UUID,
                          association_id: UUID, bindings: PreviewBindings | None = None) -> PreviewResponse:
    """Call from an authenticated POST route with path selectors and server bindings."""
    if (type(bindings) is not PreviewBindings or not callable(bindings.resolve_selection)
            or not callable(getattr(bindings.engine, "connect", None))
            or not isinstance(bindings.evidence_root, Path) or not bindings.evidence_root.is_absolute()):
        _refuse("source_preview_disabled")
    if type(principal) is not PrincipalContext or principal.principal_id.int == 0:
        _refuse("source_preview_authentication_required")
    if (type(case_id) is not UUID or not case_id.int or type(association_id) is not UUID
            or not association_id.int):
        _refuse("source_preview_not_found")
    if request.method != "POST" or request.scope.get("query_string", b""):
        _refuse("source_preview_invalid_request")
    raw = await _read_body(request)
    return await run_in_threadpool(_resolve, raw, principal, case_id, association_id, bindings)

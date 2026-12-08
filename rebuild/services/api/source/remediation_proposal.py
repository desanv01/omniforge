"""Admit one unapplied focused-editor export into the supplied source preview."""
import base64
from codecs import BOM_UTF8
from dataclasses import dataclass, field
from hashlib import sha256
import json
import re
from uuid import UUID

from packages.contracts.source import remediation_preview as preview, snapshot as source
from services.api.contracts import ArtifactAssociation


MAX_PROPOSAL_BYTES = 96 * 1024
MAX_TEXT_BYTES = 65536
MAX_LINES = 2000
MAX_REVISION = 2**53 - 1
CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
UNAPPLIED = {
    "schema_version": 1,
    "kind": "unapplied_source_edit_proposal",
    "source_snapshot_sha256": None,
    "required_validation": "build_source_snapshot_then_preview_remediation",
    "application": "not_performed",
    "execution": "not_performed",
    "snapshot_validation": "not_performed",
}
MESSAGES = {
    "invalid_proposal": "Supply the bounded version 1 unapplied source edit export.",
    "invalid_binding": "Supply the verified case and committed association bound to a source snapshot member.",
    "stale_proposal": "The proposal does not match the current case, association or source member.",
    "invalid_candidate": "Candidate bytes do not match the unapplied proposal.",
    "unsupported_text": "Use supported UTF-8 text and preserve the original newline and BOM format.",
}


class ProposalError(ValueError):
    def __init__(self, code):
        self.code = code
        super().__init__(MESSAGES[code])


@dataclass(frozen=True, slots=True)
class VerifiedSourceBinding:
    """Caller-resolved read context. Never construct this from the proposal body."""

    case_id: UUID
    case_revision: int
    association: ArtifactAssociation = field(repr=False)
    snapshot: source.SourceSnapshot = field(repr=False)
    snapshot_sha256: str
    member_path: str


def _matches(value, expected):
    return type(value) is type(expected) and value == expected


def _digest(value):
    return type(value) is str and len(value) == 64 and source.HASH_PATTERN.fullmatch(value) is not None


def _uuid(value):
    return type(value) is UUID and type(value.int) is int and 0 < value.int < 2**128


def _size(value):
    return type(value) is int and 0 <= value <= MAX_TEXT_BYTES


def _revision(value):
    return type(value) is int and 0 < value <= MAX_REVISION


def _expected_base(binding):
    if (type(binding) is not VerifiedSourceBinding or not _uuid(binding.case_id)
            or not _revision(binding.case_revision) or not _digest(binding.snapshot_sha256)
            or type(binding.association) is not ArtifactAssociation):
        raise ProposalError("invalid_binding")
    row = binding.association
    if (any(not _uuid(value) for value in (row.id, row.case_id, row.artifact_id, row.source_id))
            or row.case_id != binding.case_id or not _matches(row.publication_status, "committed")
            or not _revision(row.revision) or not _digest(row.sha256) or not _size(row.bytes)):
        raise ProposalError("invalid_binding")
    try:
        parts = source._path_parts(binding.member_path, None)
    except source.SourceSnapshotError:
        raise ProposalError("invalid_binding") from None
    # The editor requires a leading alphanumeric on each otherwise portable segment.
    if any(not part[0].isalnum() for part in parts):
        raise ProposalError("invalid_binding")
    return {
        "case_id": str(binding.case_id), "case_revision": binding.case_revision,
        "association_id": str(row.id), "association_revision": row.revision,
        "artifact_id": str(row.artifact_id), "source_id": str(row.source_id),
        "original_sha256": row.sha256, "original_bytes": row.bytes,
    }


def _object(value, fields):
    if type(value) is not dict or value.keys() != set(fields):
        raise ProposalError("invalid_proposal")
    return value


def _unique_fields(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError()
        result[key] = value
    return result


def _reject_number(_):
    raise ValueError()


def _decode(raw):
    if type(raw) is not bytes or not 1 <= len(raw) <= MAX_PROPOSAL_BYTES:
        raise ProposalError("invalid_proposal")
    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_fields,
                          parse_float=_reject_number, parse_constant=_reject_number)
    except (ValueError, RecursionError):
        pass
    raise ProposalError("invalid_proposal")


def _replacement(encoded, candidate):
    size, digest = candidate["bytes"], candidate["sha256"]
    if (not _size(size) or not _digest(digest) or type(encoded) is not str
            or len(encoded) != 4 * ((size + 2) // 3)):
        raise ProposalError("invalid_candidate")
    try:
        replacement = base64.b64decode(encoded, validate=True)
    except ValueError:
        raise ProposalError("invalid_candidate") from None
    if (len(replacement) != size or base64.b64encode(replacement).decode("ascii") != encoded
            or sha256(replacement).hexdigest() != digest):
        raise ProposalError("invalid_candidate")
    return replacement


def _text_profile(raw):
    bom = raw.startswith(BOM_UTF8)
    try:
        body = (raw[len(BOM_UTF8):] if bom else raw).decode("utf-8")
    except UnicodeDecodeError:
        raise ProposalError("unsupported_text") from None
    lf, crlf = body.count("\n"), body.count("\r\n")
    if lf >= MAX_LINES or body.count("\r") != crlf or 0 < crlf < lf or CONTROL.search(body):
        raise ProposalError("unsupported_text")
    return bom, ("CRLF" if crlf else "LF") if lf else None


def admit_proposal(raw, *, binding):
    """Return the rebuilt preview for a current, independently bound source member.

    The caller resolves authority, the committed association and the complete
    supplied snapshot in its read context. No lookup derives from export claims.
    """
    expected = _expected_base(binding)
    wire = _object(_decode(raw), (*UNAPPLIED, "base", "edits", "candidate"))
    if any(not _matches(wire[key], value) for key, value in UNAPPLIED.items()):
        raise ProposalError("invalid_proposal")
    base = _object(wire["base"], expected)
    if any(not _matches(base[key], value) for key, value in expected.items()):
        raise ProposalError("stale_proposal")

    edits = wire["edits"]
    if type(edits) is not list or len(edits) != 1:
        raise ProposalError("invalid_proposal")
    edit = _object(edits[0], ("path", "original_sha256", "start", "end", "replacement_base64"))
    if (not _matches(edit["path"], binding.member_path)
            or not _matches(edit["original_sha256"], expected["original_sha256"])):
        raise ProposalError("stale_proposal")
    if not _matches(edit["start"], 0) or not _matches(edit["end"], expected["original_bytes"]):
        raise ProposalError("invalid_proposal")
    candidate = _object(wire["candidate"], ("sha256", "bytes", "encoding", "newline", "bom"))
    replacement = _replacement(edit["replacement_base64"], candidate)
    replacement_bom, replacement_eol = _text_profile(replacement)

    # Reuse the snapshot admission used by preview before any edit is projected.
    try:
        admitted = preview._admit(binding.snapshot)
        original = admitted.content_for(binding.member_path)
    except (preview.RemediationPreviewError, source.SourceSnapshotError):
        raise ProposalError("invalid_binding") from None
    if (admitted.snapshot_sha256 != binding.snapshot_sha256 or len(original) != expected["original_bytes"]
            or sha256(original).hexdigest() != expected["original_sha256"]):
        raise ProposalError("invalid_binding")
    bom, observed_eol = _text_profile(original)
    eol = observed_eol or "LF"
    if (not _matches(candidate["encoding"], "utf-8") or not _matches(candidate["bom"], bom)
            or not _matches(candidate["newline"], eol) or replacement_bom != bom
            or (replacement_eol is not None and replacement_eol != eol)):
        raise ProposalError("unsupported_text")
    if replacement == original:
        raise ProposalError("invalid_candidate")
    claim = preview.ByteEdit(binding.member_path, expected["original_sha256"], 0, len(original), replacement)
    try:
        result = preview.preview_remediation(admitted, expected_snapshot_sha256=binding.snapshot_sha256,
                                             edits=(claim,))
    except preview.RemediationPreviewError as error:
        code = "invalid_candidate" if error.code == "size_limit" else "invalid_binding"
        raise ProposalError(code) from None
    if result.candidate.content_for(binding.member_path) != replacement:
        raise ProposalError("invalid_candidate")
    return result

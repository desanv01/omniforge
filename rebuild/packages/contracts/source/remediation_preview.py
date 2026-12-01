"""Pure bounded candidate source projection from explicit supplied byte edits."""
from dataclasses import asdict, dataclass
import hashlib
from uuid import UUID

from packages.contracts.source import snapshot as source


MAX_EDITS = 128
MAX_REPLACEMENT_BYTES = source.MAX_FILE_BYTES
MAX_TOTAL_REPLACEMENT_BYTES = source.MAX_TOTAL_BYTES
MAX_PREVIEW_METADATA_BYTES = source.MAX_METADATA_BYTES
MESSAGES = {
    "invalid_snapshot": "Supply a valid immutable source snapshot with matching content and metadata.",
    "stale_snapshot": "Supply the exact expected snapshot digest for this preview.",
    "invalid_edits": "Supply a bounded immutable tuple of explicit source byte edits.",
    "stale_member": "Supply an existing exact source path and its original content digest.",
    "invalid_range": "Supply concrete bounded integer byte ranges and immutable replacement bytes.",
    "ambiguous_ranges": "Supply distinct nonoverlapping byte ranges without ambiguous insertion boundaries.",
    "size_limit": "The source preview exceeds the fixed replacement or candidate byte limits.",
}


class RemediationPreviewError(ValueError):
    def __init__(self, code):
        self.code = code
        super().__init__(MESSAGES[code])


@dataclass(frozen=True, slots=True)
class ByteEdit:
    path: str
    original_sha256: str
    start: int
    end: int
    replacement: bytes


@dataclass(frozen=True, slots=True)
class ChangedMember:
    path: str
    before_sha256: str
    after_sha256: str
    before_bytes: int
    after_bytes: int


@dataclass(frozen=True, slots=True)
class RemediationPreview:
    original: source.SourceSnapshot
    candidate: source.SourceSnapshot
    edit_count: int
    changed_members: tuple[ChangedMember, ...]

    def metadata(self):
        def identity(value):
            return {"snapshot_id": str(value.id), "snapshot_sha256": value.snapshot_sha256,
                    "tree_sha256": value.tree_sha256, "file_count": value.file_count,
                    "total_member_bytes": value.total_member_bytes}
        return {"schema_version": 1, "kind": "source_remediation_preview",
                "origin": "in_memory_supplied_edits", "before": identity(self.original),
                "after": identity(self.candidate), "edit_count": self.edit_count,
                "changed_members": [asdict(member) for member in self.changed_members],
                "candidate_provenance": {
                    "source": "inherited_source_identity_mapping_and_schema",
                    "revision_and_commit": "cleared", "capture": "unknown",
                    "parent_snapshot_sha256": self.original.snapshot_sha256},
                "application": "not_performed", "execution": "not_performed",
                "remediation_effectiveness": "unverified", "tree_completeness": "unverified"}


def _text(value, limit, *, nullable=False):
    if value is None and nullable:
        return None
    if type(value) is not str or not 1 <= len(value) <= limit:
        raise ValueError()
    return value


def _digest(value):
    value = _text(value, 64)
    if len(value) != 64 or not source.HASH_PATTERN.fullmatch(value):
        raise ValueError()
    return value


def _size(value, limit):
    if type(value) is not int or not 0 <= value <= limit:
        raise ValueError()
    return value


def _uuid(value):
    if type(value) is not UUID or type(value.int) is not int or not 0 < value.int < (1 << 128):
        raise ValueError()
    return UUID(int=value.int)


def _admit(value):
    try:
        if (type(value) is not source.SourceSnapshot
                or type(value.provenance) is not source.SourceProvenance
                or type(value.capture) is not source.SourceCapture
                or type(value.files) is not tuple or len(value.files) > source.MAX_FILES
                or type(value.blobs) is not tuple or len(value.blobs) > source.MAX_FILES
                or any(type(member) is not source.SourceFile for member in value.files)
                or any(type(blob) is not source.SourceBlob for blob in value.blobs)):
            raise ValueError()
        # Bound and copy every scalar before calling any builder/serializer.
        # Never call supplied metadata()/to_model()/asdict: even exact frozen
        # dataclasses can contain forged objects with deepcopy/string hooks.
        if type(value.schema_version) is not int or value.schema_version != 1:
            raise ValueError()
        snapshot_id = _uuid(value.id)
        tree_hash, snapshot_hash = _digest(value.tree_sha256), _digest(value.snapshot_sha256)
        enumeration = _text(value.enumeration, 24)
        integrity = _text(value.integrity, 24)
        if enumeration not in source.ENUMERATIONS or integrity != "verified_supplied_bytes":
            raise ValueError()
        total_bytes = _size(value.total_member_bytes, source.MAX_TOTAL_BYTES)
        distinct_bytes = _size(value.distinct_content_bytes, source.MAX_TOTAL_BYTES)
        optional = {"source_commit", "source_schema_version", "source_revision"}
        provenance_fields = {
            name: _text(getattr(value.provenance, name), 200 if name == "source_id" else 100,
                        nullable=name in optional)
            for name in source.SourceProvenance.__dataclass_fields__}
        provenance = source.SourceProvenance(**provenance_fields)
        capture = source.SourceCapture(
            _text(value.capture.captured_at, 40, nullable=True),
            _text(value.capture.captured_at_original, 40, nullable=True),
            _text(value.capture.captured_at_offset, 6, nullable=True),
            _text(value.capture.captured_at_provenance, 8))
        if capture.captured_at_provenance not in ("supplied", "unknown"):
            raise ValueError()
        clean_members = []
        for member in value.files:
            if type(member.executable) is not bool or _text(member.kind, 4) != "file":
                raise ValueError()
            clean_members.append(source.SourceFile(
                _uuid(member.id), _text(member.path, 240), "file", member.executable,
                _digest(member.sha256), _size(member.bytes, source.MAX_FILE_BYTES)))
        contents, clean_blobs = {}, []
        total = 0
        for blob in value.blobs:
            blob_id, digest = _uuid(blob.id), _digest(blob.sha256)
            size = _size(blob.bytes, source.MAX_FILE_BYTES)
            if (digest in contents or type(blob.content) is not bytes
                    or len(blob.content) != size):
                raise ValueError()
            total += size
            if total > source.MAX_TOTAL_BYTES:
                raise ValueError()
            contents[digest] = blob.content
            clean_blobs.append(source.SourceBlob(blob_id, digest, size, blob.content))
        clean = source.SourceSnapshot(1, tree_hash, snapshot_hash, snapshot_id, enumeration,
                                      integrity, total_bytes, distinct_bytes, provenance, capture,
                                      tuple(clean_members), tuple(clean_blobs))
        # All nested metadata is now copied into exact bounded primitives and
        # fresh UUIDs. Only this sanitized record can reach builder serialization.
        for blob in clean.blobs:
            if hashlib.sha256(blob.content).hexdigest() != blob.sha256:
                raise ValueError()
        files = tuple(source.SourceFileInput(member.path, contents[member.sha256], member.sha256,
                      member.bytes, kind=member.kind, executable=member.executable) for member in clean.files)
        rebuilt = source.build_source_snapshot(source.SourceTreeRequest(
            provenance.to_model(), files, captured_at_original=capture.captured_at_original,
            enumeration=enumeration))
        if clean != rebuilt:
            raise ValueError()
        return rebuilt
    except Exception:
        raise RemediationPreviewError("invalid_snapshot") from None


def _refuse(code):
    raise RemediationPreviewError(code) from None


def preview_remediation(snapshot, *, expected_snapshot_sha256, edits):
    """Return original and candidate immutable snapshots; never apply or execute edits.

    Ranges are offsets into ORIGINAL immutable member bytes, [start, end).
    Adjacent nonempty ranges are allowed. An insertion may not share any edit's
    boundary or occur inside another range. Empty/no-op replacements are allowed.
    """
    admitted = _admit(snapshot)
    if (type(expected_snapshot_sha256) is not str
            or not source.HASH_PATTERN.fullmatch(expected_snapshot_sha256)
            or expected_snapshot_sha256 != admitted.snapshot_sha256):
        _refuse("stale_snapshot")
    if (type(edits) is not tuple or not 1 <= len(edits) <= MAX_EDITS
            or any(type(edit) is not ByteEdit for edit in edits)):
        _refuse("invalid_edits")
    members = {member.path: member for member in admitted.files}
    grouped, replacements = {}, 0
    for edit in edits:
        if (type(edit.path) is not str or not 1 <= len(edit.path) <= 240 or edit.path not in members
                or type(edit.original_sha256) is not str
                or len(edit.original_sha256) != 64
                or edit.original_sha256 != members[edit.path].sha256):
            _refuse("stale_member")
        if (type(edit.start) is not int or type(edit.end) is not int
                or not 0 <= edit.start <= edit.end <= members[edit.path].bytes
                or type(edit.replacement) is not bytes):
            _refuse("invalid_range")
        replacements += len(edit.replacement)
        if len(edit.replacement) > MAX_REPLACEMENT_BYTES or replacements > MAX_TOTAL_REPLACEMENT_BYTES:
            _refuse("size_limit")
        grouped.setdefault(edit.path, []).append(edit)
    projected_total = admitted.total_member_bytes
    for path, claims in grouped.items():
        claims.sort(key=lambda edit: (edit.start, edit.end))
        for before, after in zip(claims, claims[1:]):
            if (after.start < before.end or (after.start == before.end
                    and (before.start == before.end or after.start == after.end))):
                _refuse("ambiguous_ranges")
        size = members[path].bytes + sum(len(edit.replacement) - (edit.end - edit.start) for edit in claims)
        if size > source.MAX_FILE_BYTES:
            _refuse("size_limit")
        projected_total += size - members[path].bytes
    if projected_total > source.MAX_TOTAL_BYTES:
        _refuse("size_limit")
    projected, changed = [], []
    for member in admitted.files:
        content = admitted.content_for(member.path)
        if member.path in grouped:
            pieces, cursor = [], 0
            for edit in grouped[member.path]:
                pieces.extend((content[cursor:edit.start], edit.replacement))
                cursor = edit.end
            pieces.append(content[cursor:])
            content = b"".join(pieces)
        digest = hashlib.sha256(content).hexdigest()
        projected.append(source.SourceFileInput(member.path, content, digest, len(content),
                                               kind=member.kind, executable=member.executable))
        if digest != member.sha256 or len(content) != member.bytes:
            changed.append(ChangedMember(member.path, member.sha256, digest, member.bytes, len(content)))
    provenance = admitted.provenance.to_model()
    provenance.source_commit = None
    provenance.source_revision = None
    try:
        candidate = source.build_source_snapshot(source.SourceTreeRequest(provenance, tuple(projected)))
    except Exception:
        _refuse("size_limit")
    result = RemediationPreview(admitted, candidate, len(edits), tuple(changed))
    if len(source._canonical(result.metadata())) > MAX_PREVIEW_METADATA_BYTES:
        _refuse("size_limit")
    return result

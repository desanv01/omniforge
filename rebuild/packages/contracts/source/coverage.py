"""Immutable caller-declared passive coverage of a supplied source snapshot."""
from dataclasses import asdict, dataclass
import hashlib
import json
import re
from uuid import UUID

from packages.contracts.source import snapshot as source


MAX_ROWS = source.MAX_FILES
MAX_REFERENCES_PER_ROW = 8
MAX_REFERENCES = 256
MAX_METADATA_BYTES = 128 * 1024
REASONS = {
    "processed": ("declared_processed",),
    "skipped": ("caller_excluded", "method_limit"),
    "unsupported": ("unsupported_member",),
    "failed": ("analysis_failed",),
    "unreported": ("no_observation",),
}
IDENTIFIER = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,99}", re.ASCII)
MESSAGES = {
    "invalid_snapshot": "Supply a valid bounded immutable source snapshot.",
    "stale_snapshot": "Supply the exact expected source snapshot digest.",
    "invalid_method": "Supply a bounded named passive method and version.",
    "invalid_rows": "Supply bounded immutable coverage rows without duplicate paths.",
    "invalid_context": "Bind each observation to the exact supplied snapshot and member.",
    "invalid_status": "Supply a supported coverage status and its fixed reason.",
    "invalid_reference": "Supply bounded unique byte intervals on the observed member only.",
    "metadata_limit": "Coverage metadata exceeds the fixed report bound.",
}


class SourceCoverageError(ValueError):
    def __init__(self, code):
        self.code = code
        super().__init__(MESSAGES[code])


@dataclass(frozen=True, slots=True)
class PassiveMethod:
    method_id: str
    version: str


@dataclass(frozen=True, slots=True)
class ByteReference:
    snapshot_sha256: str
    path: str
    member_sha256: str
    member_bytes: int
    start: int
    end: int


@dataclass(frozen=True, slots=True)
class CoverageRow:
    snapshot_sha256: str
    path: str
    member_sha256: str
    member_bytes: int
    status: str
    reason: str
    references: tuple[ByteReference, ...] = ()


@dataclass(frozen=True, slots=True)
class SourceCoverage:
    snapshot_sha256: str
    tree_sha256: str
    method: PassiveMethod
    rows: tuple[CoverageRow, ...]
    coverage_sha256: str

    def metadata(self):
        counts = {status: sum(row.status == status for row in self.rows) for status in REASONS}
        return {
            "schema_version": 1, "kind": "supplied_source_coverage",
            "snapshot_sha256": self.snapshot_sha256, "tree_sha256": self.tree_sha256,
            "coverage_sha256": self.coverage_sha256, "method": asdict(self.method),
            "observation": "caller_declared_passive", "rows": [asdict(row) for row in self.rows],
            "counts": counts, "supplied_members": len(self.rows),
            "supplied_member_bytes": sum(row.member_bytes for row in self.rows),
            "declared_processed_member_bytes": sum(row.member_bytes for row in self.rows if row.status == "processed"),
            "all_supplied_paths_reported": counts["unreported"] == 0,
            "all_supplied_paths_declared_processed": bool(self.rows) and counts["processed"] == len(self.rows),
            "repository_completeness": "unverified", "analysis_completeness": "unverified",
            "findings": "unverified", "method_execution": "not_attested",
        }


def _fail(code):
    raise SourceCoverageError(code) from None


def _text(value, limit, nullable=False):
    if value is None and nullable:
        return None
    if type(value) is not str or not 1 <= len(value) <= limit:
        raise ValueError()
    return value


def _digest(value):
    if not source.HASH_PATTERN.fullmatch(_text(value, 64)):
        raise ValueError()
    return value


def _size(value, limit):
    if type(value) is not int or not 0 <= value <= limit:
        raise ValueError()
    return value


def _uuid(value):
    if type(value) is not UUID or type(value.int) is not int or not 0 < value.int < 1 << 128:
        raise ValueError()
    return UUID(int=value.int)


def _admit(value):
    """Construct bounded primitive-only input for the public snapshot builder."""
    try:
        if (type(value) is not source.SourceSnapshot or type(value.provenance) is not source.SourceProvenance
                or type(value.capture) is not source.SourceCapture or type(value.files) is not tuple
                or type(value.blobs) is not tuple or len(value.files) > MAX_ROWS or len(value.blobs) > MAX_ROWS
                or any(type(member) is not source.SourceFile for member in value.files)
                or any(type(blob) is not source.SourceBlob for blob in value.blobs)):
            raise ValueError()
        if type(value.schema_version) is not int or value.schema_version != 1:
            raise ValueError()
        snapshot_id, tree_hash, snapshot_hash = _uuid(value.id), _digest(value.tree_sha256), _digest(value.snapshot_sha256)
        enumeration, integrity = _text(value.enumeration, 24), _text(value.integrity, 24)
        if enumeration not in source.ENUMERATIONS or integrity != "verified_supplied_bytes":
            raise ValueError()
        total, distinct = _size(value.total_member_bytes, source.MAX_TOTAL_BYTES), _size(value.distinct_content_bytes, source.MAX_TOTAL_BYTES)
        optional = ("source_commit", "source_schema_version", "source_revision")
        provenance = source.SourceProvenance(**{
            name: _text(getattr(value.provenance, name), 200 if name == "source_id" else 100, name in optional)
            for name in source.SourceProvenance.__dataclass_fields__})
        capture = source.SourceCapture(_text(value.capture.captured_at, 40, True),
            _text(value.capture.captured_at_original, 40, True), _text(value.capture.captured_at_offset, 6, True),
            _text(value.capture.captured_at_provenance, 8))
        if capture.captured_at_provenance not in ("unknown", "supplied"):
            raise ValueError()
        members, blobs, contents = [], [], {}
        for member in value.files:
            if type(member.executable) is not bool or _text(member.kind, 4) != "file":
                raise ValueError()
            members.append(source.SourceFile(_uuid(member.id), _text(member.path, 240), "file",
                member.executable, _digest(member.sha256), _size(member.bytes, source.MAX_FILE_BYTES)))
        blob_total = 0
        for blob in value.blobs:
            identity, digest, size = _uuid(blob.id), _digest(blob.sha256), _size(blob.bytes, source.MAX_FILE_BYTES)
            if digest in contents or type(blob.content) is not bytes or len(blob.content) != size:
                raise ValueError()
            blob_total += size
            if blob_total > source.MAX_TOTAL_BYTES:
                raise ValueError()
            contents[digest] = blob.content
            blobs.append(source.SourceBlob(identity, digest, size, blob.content))
        clean = source.SourceSnapshot(1, tree_hash, snapshot_hash, snapshot_id, enumeration, integrity,
                                      total, distinct, provenance, capture, tuple(members), tuple(blobs))
        for blob in clean.blobs:
            if hashlib.sha256(blob.content).hexdigest() != blob.sha256:
                raise ValueError()
        request = source.SourceTreeRequest(provenance.to_model(), tuple(source.SourceFileInput(
            member.path, contents[member.sha256], member.sha256, member.bytes,
            kind=member.kind, executable=member.executable) for member in clean.files),
            captured_at_original=capture.captured_at_original, enumeration=enumeration)
        admitted = source.build_source_snapshot(request)
        if clean != admitted:
            raise ValueError()
        return admitted
    except Exception:
        _fail("invalid_snapshot")


def _context(row, snapshot_hash, members):
    try:
        path = _text(row.path, 240)
        digest, size = _digest(row.member_sha256), _size(row.member_bytes, source.MAX_FILE_BYTES)
        if (_digest(row.snapshot_sha256) != snapshot_hash or path not in members
                or digest != members[path].sha256 or size != members[path].bytes):
            raise ValueError()
        return path, digest, size
    except Exception:
        _fail("invalid_context")


def _canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("ascii")


def build_coverage(snapshot, *, expected_snapshot_sha256, method, rows):
    """Record supplied declarations only; never run a scanner or attest to findings."""
    admitted = _admit(snapshot)
    try:
        if _digest(expected_snapshot_sha256) != admitted.snapshot_sha256:
            raise ValueError()
    except Exception:
        _fail("stale_snapshot")
    try:
        if type(method) is not PassiveMethod:
            raise ValueError()
        method_id, version = _text(method.method_id, 100), _text(method.version, 100)
        if not IDENTIFIER.fullmatch(method_id) or not IDENTIFIER.fullmatch(version):
            raise ValueError()
        method = PassiveMethod(method_id, version)
    except Exception:
        _fail("invalid_method")
    if (type(rows) is not tuple or len(rows) > MAX_ROWS or any(type(row) is not CoverageRow for row in rows)):
        _fail("invalid_rows")
    members = {member.path: member for member in admitted.files}
    observed, reference_count = {}, 0
    for row in rows:
        path, digest, size = _context(row, admitted.snapshot_sha256, members)
        if path in observed:
            _fail("invalid_rows")
        if (type(row.status) is not str or not 1 <= len(row.status) <= 12 or row.status not in REASONS
                or type(row.reason) is not str or not 1 <= len(row.reason) <= 24
                or row.reason not in REASONS[row.status]):
            _fail("invalid_status")
        if (type(row.references) is not tuple or len(row.references) > MAX_REFERENCES_PER_ROW
                or (row.references and row.status != "processed")):
            _fail("invalid_reference")
        references, intervals = [], set()
        reference_count += len(row.references)
        if reference_count > MAX_REFERENCES:
            _fail("invalid_reference")
        for ref in row.references:
            if type(ref) is not ByteReference:
                _fail("invalid_reference")
            try:
                if (_text(ref.path, 240) != path or _digest(ref.snapshot_sha256) != admitted.snapshot_sha256
                        or _digest(ref.member_sha256) != digest or _size(ref.member_bytes, source.MAX_FILE_BYTES) != size
                        or type(ref.start) is not int or type(ref.end) is not int
                        or not 0 <= ref.start < ref.end <= size or (ref.start, ref.end) in intervals):
                    raise ValueError()
            except Exception:
                _fail("invalid_reference")
            intervals.add((ref.start, ref.end))
            references.append(ByteReference(admitted.snapshot_sha256, path, digest, size, ref.start, ref.end))
        observed[path] = CoverageRow(admitted.snapshot_sha256, path, digest, size, row.status,
                                    row.reason, tuple(sorted(references, key=lambda ref: (ref.start, ref.end))))
    normalized = tuple(observed.get(member.path, CoverageRow(admitted.snapshot_sha256, member.path,
        member.sha256, member.bytes, "unreported", "no_observation")) for member in admitted.files)
    result = SourceCoverage(admitted.snapshot_sha256, admitted.tree_sha256, method, normalized, "")
    metadata = result.metadata()
    del metadata["coverage_sha256"]
    digest = hashlib.sha256(b"omniforge-supplied-source-coverage-v1\x00" + _canonical(metadata)).hexdigest()
    result = SourceCoverage(result.snapshot_sha256, result.tree_sha256, method, normalized, digest)
    if len(_canonical(result.metadata())) > MAX_METADATA_BYTES:
        _fail("metadata_limit")
    return result

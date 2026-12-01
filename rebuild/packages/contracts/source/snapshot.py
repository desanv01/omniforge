"""Bounded supplied-byte source snapshots with immutable, asserted provenance."""
from dataclasses import asdict, dataclass
import hashlib
import json
import re
from uuid import NAMESPACE_URL, UUID, uuid5

from pydantic import ValidationError

from packages.contracts.evidence.capture import parse_capture
from packages.contracts.evidence.models import Artifact, Provenance
from packages.contracts.export.models import safe_metadata


MAX_FILES = 64
MAX_FILE_BYTES = 1024 * 1024
MAX_TOTAL_BYTES = 8 * 1024 * 1024
MAX_METADATA_BYTES = 64 * 1024
TREE_DOMAIN = "omniforge-source-tree-v1"
SNAPSHOT_DOMAIN = "omniforge-source-snapshot-v1"
ENUMERATIONS = ("supplied_set", "asserted_complete_tree")
HASH_PATTERN = re.compile(r"[0-9a-f]{64}", re.ASCII)
SEGMENT_PATTERN = re.compile(r"[A-Za-z0-9._ -]{1,100}", re.ASCII)
RESERVED_NAMES = frozenset(("con", "prn", "aux", "nul",
                            *("com" + str(i) for i in range(1, 10)),
                            *("lpt" + str(i) for i in range(1, 10))))
VCS_NAMES = frozenset((".git", ".hg", ".svn"))
ERROR_MESSAGES = {
    "invalid_record": "Supply the closed source tree record types.",
    "invalid_version": "Supply source tree schema version 1.",
    "entry_limit": "Supply at most 64 source files.",
    "size_limit": "Source file bytes exceed the fixed snapshot limits.",
    "metadata_limit": "Source metadata exceeds the fixed snapshot limit.",
    "invalid_path": "Supply an unambiguous portable relative source path.",
    "path_collision": "Source paths have conflicting file or directory identities.",
    "unsupported_entry_kind": "Only supplied regular-file entries are supported.",
    "invalid_provenance": "Supply bounded portable provenance strings.",
    "invalid_capture": "Supply an explicit RFC3339 capture time or unknown capture.",
    "size_mismatch": "Declared source length disagrees with supplied bytes.",
    "hash_mismatch": "Declared source digest disagrees with supplied bytes.",
    "identity_collision": "Distinct source identities map to the same UUID.",
    "unknown_path": "The requested source path is absent from this snapshot.",
}


class SourceSnapshotError(ValueError):
    def __init__(self, code, entry_index=None):
        self.code = code
        self.entry_index = entry_index
        super().__init__(ERROR_MESSAGES[code])


@dataclass(frozen=True)
class SourceFileInput:
    path: str
    content: bytes
    expected_sha256: str
    expected_bytes: int
    kind: str = "file"
    executable: bool = False


@dataclass(frozen=True)
class SourceTreeRequest:
    provenance: Provenance
    files: tuple[SourceFileInput, ...]
    schema_version: int = 1
    captured_at_original: str | None = None
    enumeration: str = "supplied_set"


@dataclass(frozen=True)
class SourceProvenance:
    source_system: str
    source_entity: str
    source_id: str
    source_commit: str | None
    source_schema_version: str | None
    source_revision: str | None
    migration_version: str

    def to_model(self):
        return Provenance.model_validate(asdict(self))


@dataclass(frozen=True)
class SourceCapture:
    captured_at: str | None
    captured_at_original: str | None
    captured_at_offset: str | None
    captured_at_provenance: str


@dataclass(frozen=True)
class SourceFile:
    id: UUID
    path: str
    kind: str
    executable: bool
    sha256: str
    bytes: int


@dataclass(frozen=True)
class SourceBlob:
    id: UUID
    sha256: str
    bytes: int
    content: bytes

    def to_artifact(self):
        return Artifact(id=self.id, sha256=self.sha256, bytes=self.bytes,
                        path="blobs/" + self.sha256)


@dataclass(frozen=True)
class SourceSnapshot:
    schema_version: int
    tree_sha256: str
    snapshot_sha256: str
    id: UUID
    enumeration: str
    integrity: str
    total_member_bytes: int
    distinct_content_bytes: int
    provenance: SourceProvenance
    capture: SourceCapture
    files: tuple[SourceFile, ...]
    blobs: tuple[SourceBlob, ...]

    @property
    def file_count(self):
        return len(self.files)

    def content_for(self, path):
        if type(path) is not str:
            raise SourceSnapshotError("unknown_path")
        for member in self.files:
            if member.path == path:
                return next(blob.content for blob in self.blobs if blob.sha256 == member.sha256)
        raise SourceSnapshotError("unknown_path")

    def artifact_models(self):
        return tuple(blob.to_artifact() for blob in self.blobs)

    def metadata(self):
        """Return fresh JSON-compatible metadata, excluding file bodies."""
        return {
            "schema_version": self.schema_version,
            "tree_sha256": self.tree_sha256,
            "snapshot_sha256": self.snapshot_sha256,
            "id": str(self.id), "enumeration": self.enumeration,
            "integrity": self.integrity, "file_count": self.file_count,
            "total_member_bytes": self.total_member_bytes,
            "distinct_content_bytes": self.distinct_content_bytes,
            "provenance": asdict(self.provenance), "capture": asdict(self.capture),
            "files": [dict(asdict(member), id=str(member.id)) for member in self.files],
            "blobs": [{"id": str(blob.id), "sha256": blob.sha256, "bytes": blob.bytes,
                       "path": "blobs/" + blob.sha256} for blob in self.blobs],
        }


def _canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True, allow_nan=False).encode("utf-8")


def _validated_provenance(value):
    if type(value) is not Provenance:
        raise SourceSnapshotError("invalid_provenance")
    fields = {}
    optional = {"source_commit", "source_schema_version", "source_revision"}
    for name in Provenance.model_fields:
        item = getattr(value, name, None)
        limit = 200 if name == "source_id" else 100
        if item is None and name in optional:
            fields[name] = None
            continue
        if (type(item) is not str or not 1 <= len(item) <= limit
                or not item.strip() or any(ord(char) < 32 or ord(char) == 127 for char in item)):
            raise SourceSnapshotError("invalid_provenance")
        fields[name] = item
    try:
        validated = Provenance.model_validate(fields)
        safe_metadata(fields)
    except (ValidationError, ValueError):
        raise SourceSnapshotError("invalid_provenance") from None
    return SourceProvenance(**validated.model_dump())


def _validated_capture(value):
    if value is not None and (type(value) is not str or len(value) > 40):
        raise SourceSnapshotError("invalid_capture")
    try:
        fields = parse_capture(value)
    except (ValueError, TypeError, OverflowError):
        raise SourceSnapshotError("invalid_capture") from None
    if fields["captured_at"] is not None:
        fields["captured_at"] = fields["captured_at"].isoformat(timespec="microseconds").replace("+00:00", "Z")
    return SourceCapture(**fields)


def _path_parts(path, index):
    if type(path) is not str or not 1 <= len(path) <= 240:
        raise SourceSnapshotError("invalid_path", index)
    parts = path.split("/")
    for part in parts:
        base = part.split(".", 1)[0].rstrip(" ").lower()
        if (not SEGMENT_PATTERN.fullmatch(part) or part in (".", "..")
                or part.startswith(" ") or part.endswith((" ", "."))
                or base in RESERVED_NAMES or part.lower() in VCS_NAMES):
            raise SourceSnapshotError("invalid_path", index)
    return parts


def _validate_members(files):
    if type(files) is not tuple:
        raise SourceSnapshotError("invalid_record")
    if len(files) > MAX_FILES:
        raise SourceSnapshotError("entry_limit")
    paths, directories = {}, {}
    total = 0
    for index, member in enumerate(files):
        if type(member) is not SourceFileInput:
            raise SourceSnapshotError("invalid_record", index)
        if type(member.kind) is not str or member.kind != "file":
            raise SourceSnapshotError("unsupported_entry_kind", index)
        if (type(member.content) is not bytes or type(member.executable) is not bool
                or type(member.expected_bytes) is not int or member.expected_bytes < 0
                or type(member.expected_sha256) is not str
                or not HASH_PATTERN.fullmatch(member.expected_sha256)):
            raise SourceSnapshotError("invalid_record", index)
        parts = _path_parts(member.path, index)
        folded = member.path.lower()
        if folded in paths:
            raise SourceSnapshotError("path_collision", index)
        paths[folded] = member.path
        for end in range(1, len(parts)):
            directory = "/".join(parts[:end])
            key = directory.lower()
            if key in directories and directories[key] != directory:
                raise SourceSnapshotError("path_collision", index)
            directories[key] = directory
        size = len(member.content)
        total += size
        if (size > MAX_FILE_BYTES or member.expected_bytes > MAX_FILE_BYTES
                or total > MAX_TOTAL_BYTES):
            raise SourceSnapshotError("size_limit", index)
        if member.expected_bytes != size:
            raise SourceSnapshotError("size_mismatch", index)
    if paths.keys() & directories.keys():
        raise SourceSnapshotError("path_collision")
    return total


def build_source_snapshot(request):
    """Verify all supplied members before returning one immutable snapshot."""
    if type(request) is not SourceTreeRequest:
        raise SourceSnapshotError("invalid_record")
    if type(request.schema_version) is not int or request.schema_version != 1:
        raise SourceSnapshotError("invalid_version")
    if type(request.enumeration) is not str or request.enumeration not in ENUMERATIONS:
        raise SourceSnapshotError("invalid_record")
    total = _validate_members(request.files)
    provenance = _validated_provenance(request.provenance)
    capture = _validated_capture(request.captured_at_original)
    records = [{"path": item.path, "kind": item.kind, "executable": item.executable,
                "sha256": item.expected_sha256, "bytes": item.expected_bytes}
               for item in sorted(request.files, key=lambda item: item.path)]
    tree_record = {"domain": TREE_DOMAIN, "schema_version": 1, "files": records}
    metadata_record = {"domain": SNAPSHOT_DOMAIN, "schema_version": 1,
                       "tree_sha256": "0" * 64, "provenance": asdict(provenance),
                       "capture": asdict(capture), "enumeration": request.enumeration}
    if len(_canonical(tree_record)) + len(_canonical(metadata_record)) > MAX_METADATA_BYTES:
        raise SourceSnapshotError("metadata_limit")
    content = {}
    for index, member in enumerate(request.files):
        digest = hashlib.sha256(member.content).hexdigest()
        if digest != member.expected_sha256:
            raise SourceSnapshotError("hash_mismatch", index)
        if digest in content and content[digest] != member.content:
            raise SourceSnapshotError("identity_collision", index)
        content[digest] = member.content
    tree_hash = hashlib.sha256(_canonical(tree_record)).hexdigest()
    metadata_record["tree_sha256"] = tree_hash
    snapshot_hash = hashlib.sha256(_canonical(metadata_record)).hexdigest()
    identities = {}

    def identity(kind, material):
        name = "urn:omniforge:source-" + kind + ":v1:" + material
        result = uuid5(NAMESPACE_URL, name)
        if result in identities and identities[result] != name:
            raise SourceSnapshotError("identity_collision")
        identities[result] = name
        return result

    snapshot_id = identity("snapshot", snapshot_hash)
    blobs = tuple(SourceBlob(identity("artifact", digest), digest, len(payload), payload)
                  for digest, payload in sorted(content.items()))
    members = tuple(SourceFile(identity("entry", snapshot_hash + ":" + item["path"]), **item)
                    for item in records)
    return SourceSnapshot(1, tree_hash, snapshot_hash, snapshot_id, request.enumeration,
                          "verified_supplied_bytes", total, sum(blob.bytes for blob in blobs),
                          provenance, capture, members, blobs)

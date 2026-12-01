"""Bounded supplied backup declarations and streaming byte-integrity checks."""
from dataclasses import asdict, dataclass
import hashlib
import json
import re

from pydantic import ValidationError

from packages.contracts.evidence.models import Provenance
from packages.contracts.export.models import safe_metadata


MAX_MEMBERS = 64
MAX_MEMBER_BYTES = 25 * 1024 * 1024
MAX_TOTAL_BYTES = 64 * 1024 * 1024
MAX_METADATA_BYTES = 64 * 1024
MAX_CHUNK_BYTES = 64 * 1024
MAX_CHUNKS_PER_MEMBER = 4096
IDENTIFIER = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,99}", re.ASCII)
DIGEST = re.compile(r"[0-9a-f]{64}", re.ASCII)
MESSAGES = {
    "invalid_manifest": "Supply a valid version 1 backup integrity manifest.",
    "invalid_identity": "Supply bounded portable backup and member identities.",
    "invalid_provenance": "Supply bounded portable backup provenance.",
    "invalid_member": "Supply valid backup member roles, lengths and SHA-256 digests.",
    "member_limit": "Backup members exceed the fixed count or byte limits.",
    "duplicate_member": "Each backup member identity must occur once without aliases.",
    "duplicate_source": "Each backup role and source identity must occur once.",
    "database_role": "Declare exactly one database dump in the backup manifest.",
    "invalid_stream": "Supply explicit backup member streams with bounded byte chunks.",
    "duplicate_stream": "Each supplied backup member stream must occur once.",
    "missing_member": "A declared backup member stream is missing.",
    "extra_member": "A supplied backup member stream is undeclared.",
    "size_mismatch": "Backup member bytes disagree with the declared size.",
    "digest_mismatch": "Backup member bytes disagree with the declared digest.",
    "chunk_limit": "Backup stream chunks exceed the fixed limits.",
    "stream_error": "A supplied backup member stream could not be read.",
}


class BackupIntegrityError(ValueError):
    def __init__(self, code):
        self.code = code
        super().__init__(MESSAGES[code])


@dataclass(frozen=True, slots=True)
class BackupMember:
    member_id: str
    role: str
    source_id: str
    bytes: int
    sha256: str


@dataclass(frozen=True, slots=True)
class BackupManifest:
    backup_id: str
    snapshot_id: str
    provenance: tuple[tuple[str, str | None], ...]
    members: tuple[BackupMember, ...]
    manifest_sha256: str
    schema_version: int = 1

    def metadata(self):
        return {**_declaration(self.backup_id, self.snapshot_id, self.provenance, self.members),
                "manifest_sha256": self.manifest_sha256,
                "snapshot_consistency": "unverified", "credentials": "unverified",
                "restore": "unverified"}


@dataclass(frozen=True, slots=True)
class SuppliedStream:
    member_id: str
    chunks: object


@dataclass(frozen=True, slots=True)
class IntegrityReceipt:
    manifest_sha256: str
    verified_members: int
    verified_bytes: int

    def metadata(self):
        return {"schema_version": 1, **asdict(self), "byte_integrity": "matched",
                "snapshot_consistency": "unverified", "credentials": "unverified",
                "restore": "unverified"}


def _identity(value):
    if type(value) is not str or not IDENTIFIER.fullmatch(value):
        raise BackupIntegrityError("invalid_identity")


def _provenance(fields):
    names = tuple(Provenance.model_fields)
    if (type(fields) is not tuple or len(fields) != len(names)
            or any(type(pair) is not tuple or len(pair) != 2 for pair in fields)
            or tuple(pair[0] for pair in fields) != names):
        raise BackupIntegrityError("invalid_provenance")
    optional = {"source_commit", "source_schema_version", "source_revision"}
    for name, value in fields:
        if value is None and name in optional:
            continue
        limit = 200 if name == "source_id" else 100
        if (type(value) is not str or not 1 <= len(value) <= limit or not value.strip()
                or any(ord(char) < 32 or ord(char) == 127 or 0xD800 <= ord(char) <= 0xDFFF
                       for char in value)):
            raise BackupIntegrityError("invalid_provenance")
    try:
        Provenance.model_validate(dict(fields))
        safe_metadata(dict(fields))
    except (ValueError, ValidationError):
        raise BackupIntegrityError("invalid_provenance") from None
    return fields


def _members(members):
    if type(members) is not tuple:
        raise BackupIntegrityError("invalid_member")
    if not 1 <= len(members) <= MAX_MEMBERS:
        raise BackupIntegrityError("member_limit")
    ids, sources = set(), set()
    total, databases = 0, 0
    for member in members:
        if type(member) is not BackupMember:
            raise BackupIntegrityError("invalid_member")
        _identity(member.member_id)
        _identity(member.source_id)
        if (type(member.role) is not str or member.role not in ("database_dump", "artifact")
                or type(member.bytes) is not int or member.bytes < 0
                or type(member.sha256) is not str or not DIGEST.fullmatch(member.sha256)):
            raise BackupIntegrityError("invalid_member")
        total += member.bytes
        if member.bytes > MAX_MEMBER_BYTES or total > MAX_TOTAL_BYTES:
            raise BackupIntegrityError("member_limit")
        key = member.member_id.lower()
        if key in ids:
            raise BackupIntegrityError("duplicate_member")
        ids.add(key)
        source = (member.role, member.source_id)
        if source in sources:
            raise BackupIntegrityError("duplicate_source")
        sources.add(source)
        databases += member.role == "database_dump"
    if databases != 1:
        raise BackupIntegrityError("database_role")
    return tuple(sorted(members, key=lambda member: member.member_id))


def _declaration(backup_id, snapshot_id, provenance, members):
    return {"domain": "omniforge-backup-integrity-v1", "schema_version": 1,
            "backup_id": backup_id, "snapshot_id": snapshot_id,
            "provenance": dict(provenance), "members": [asdict(member) for member in members]}


def _build(backup_id, snapshot_id, provenance, members):
    _identity(backup_id)
    _identity(snapshot_id)
    provenance = _provenance(provenance)
    members = _members(members)
    raw = json.dumps(_declaration(backup_id, snapshot_id, provenance, members),
                     sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()
    if len(raw) > MAX_METADATA_BYTES:
        raise BackupIntegrityError("member_limit")
    return BackupManifest(backup_id, snapshot_id, provenance, members, hashlib.sha256(raw).hexdigest())


def build_manifest(*, backup_id, snapshot_id, provenance, members):
    """Freeze supplied declarations, independently of any snapshot/restore claim."""
    if type(provenance) is not Provenance:
        raise BackupIntegrityError("invalid_provenance")
    fields = tuple((name, getattr(provenance, name, None)) for name in Provenance.model_fields)
    return _build(backup_id, snapshot_id, fields, members)


def _verify_one(member, chunks):
    sha, size, count = hashlib.sha256(), 0, 0
    try:
        iterator = iter(chunks)
    except Exception:
        raise BackupIntegrityError("stream_error") from None
    while True:
        try:
            chunk = next(iterator)
        except StopIteration:
            break
        except Exception:
            raise BackupIntegrityError("stream_error") from None
        count += 1
        if count > MAX_CHUNKS_PER_MEMBER:
            raise BackupIntegrityError("chunk_limit")
        if type(chunk) is not bytes:
            raise BackupIntegrityError("invalid_stream")
        if len(chunk) > MAX_CHUNK_BYTES:
            raise BackupIntegrityError("chunk_limit")
        size += len(chunk)
        if size > member.bytes:
            raise BackupIntegrityError("size_mismatch")
        sha.update(chunk)
    if size != member.bytes:
        raise BackupIntegrityError("size_mismatch")
    if sha.hexdigest() != member.sha256:
        raise BackupIntegrityError("digest_mismatch")
    return size


def verify_streams(manifest, streams):
    """Return one receipt only after all supplied streams match the declaration.

    Streams are caller-owned iterables of immutable byte chunks. This function
    opens no resource and neither closes nor retries caller-owned iterators.
    """
    if (type(manifest) is not BackupManifest or type(manifest.schema_version) is not int
            or manifest.schema_version != 1):
        raise BackupIntegrityError("invalid_manifest")
    admitted = _build(manifest.backup_id, manifest.snapshot_id, manifest.provenance, manifest.members)
    if manifest != admitted:
        raise BackupIntegrityError("invalid_manifest")
    if type(streams) is not tuple or len(streams) > MAX_MEMBERS:
        raise BackupIntegrityError("invalid_stream")
    supplied = {}
    for stream in streams:
        if type(stream) is not SuppliedStream:
            raise BackupIntegrityError("invalid_stream")
        _identity(stream.member_id)
        if stream.member_id in supplied:
            raise BackupIntegrityError("duplicate_stream")
        supplied[stream.member_id] = stream.chunks
    expected = {member.member_id for member in admitted.members}
    if supplied.keys() - expected:
        raise BackupIntegrityError("extra_member")
    if expected - supplied.keys():
        raise BackupIntegrityError("missing_member")
    total = sum(_verify_one(member, supplied[member.member_id]) for member in admitted.members)
    return IntegrityReceipt(admitted.manifest_sha256, len(admitted.members), total)

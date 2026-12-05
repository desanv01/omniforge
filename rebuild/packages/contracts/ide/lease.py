"""Pure supplied-scope IDE lease admission; never issues runtime authority."""
from dataclasses import asdict, dataclass, fields
import hashlib
import json
import re
from uuid import UUID

from packages.contracts.source import snapshot as source

MAX_LIFETIME_SECONDS = 900
MAX_METADATA_BYTES = 64 * 1024
OPERATIONS = ("open", "edit", "debug_fixture", "restart", "export_candidate", "stop")
PROFILE = "code-server-linux-amd64-offline-v1"
SOURCE_REQUEST_KEYS = ("provenance", "files", "schema_version", "captured_at_original", "enumeration")
SOURCE_MEMBER_KEYS = ("path", "content", "expected_sha256", "expected_bytes", "kind", "executable")
MESSAGES = {
    "invalid_record": "Supply exact closed immutable IDE lease records.",
    "invalid_scope": "Supply concrete nonzero scope identities and positive authority revisions.",
    "scope_mismatch": "The lease does not match the independently expected scope.",
    "invalid_identity": "Supply explicit supported artifact identities and content digests.",
    "identity_mismatch": "The lease artifact or configuration identity is not admitted.",
    "invalid_operations": "Supply only the explicitly expected fixed IDE operations.",
    "invalid_time": "Supply an explicit current time and finite admitted lease interval.",
    "stale_lease": "The supplied lease is not current.",
    "invalid_source": "Supply a valid bounded immutable source tree and exact member manifest.",
    "source_mismatch": "The lease source identity differs from the independently expected source.",
    "metadata_limit": "The IDE lease metadata exceeds its fixed limit.",
}


class IdeLeaseError(ValueError):
    def __init__(self, code):
        self.code = code
        super().__init__(MESSAGES[code])


@dataclass(frozen=True, slots=True)
class Scope:
    principal_id: UUID
    tenant_id: UUID
    case_id: UUID
    workspace_id: UUID
    stage_id: UUID
    grant_revision: int
    authority_version: int


@dataclass(frozen=True, slots=True)
class ArtifactPin:
    name: str
    version: str
    sha256: str


@dataclass(frozen=True, slots=True)
class Member:
    path: str
    sha256: str
    bytes: int
    executable: bool


@dataclass(frozen=True, slots=True)
class Manifest:
    profile: str
    engine: ArtifactPin
    extension: ArtifactPin
    debug_config_sha256: str
    source_snapshot_id: UUID
    source_snapshot_sha256: str
    source_tree_sha256: str
    members: tuple[Member, ...]


@dataclass(frozen=True, slots=True)
class Lease:
    lease_id: UUID
    scope: Scope
    manifest: Manifest
    operations: tuple[str, ...]
    issued_at: int
    expires_at: int


@dataclass(frozen=True, slots=True)
class Expectation:
    """Trusted caller supplies these independently; never derive from the lease."""
    lease_id: UUID
    scope: Scope
    engine: ArtifactPin
    extension: ArtifactPin
    debug_config_sha256: str
    source_snapshot_id: UUID
    source_snapshot_sha256: str
    source_tree_sha256: str
    operations: tuple[str, ...]
    issued_at: int
    expires_at: int


@dataclass(frozen=True, slots=True)
class Admission:
    lease: Lease
    checked_at: int
    decision_sha256: str
    authority: str = "supplied_expectation_match_only"


def _record(value, kind):
    if type(value) is not kind:
        raise IdeLeaseError("invalid_record")
    try:
        return {field.name: object.__getattribute__(value, field.name) for field in fields(kind)}
    except AttributeError:
        raise IdeLeaseError("invalid_record") from None


def _source_record(value, kind, keys):
    if type(value) is not kind:
        raise ValueError()
    mapping = object.__getattribute__(value, "__dict__")
    # Reject subclasses before even len(): their mapping hooks are untrusted.
    # Bound the exact built-in dictionary before any iteration, set or copy.
    if type(mapping) is not dict or len(mapping) != len(keys):
        raise ValueError()
    for key in mapping:
        if type(key) is not str or key not in keys:
            raise ValueError()


def _uuid(value):
    if type(value) is not UUID or type(value.int) is not int or not 0 < value.int < 2**128:
        raise IdeLeaseError("invalid_scope")
    return UUID(int=value.int)


def _integer(value, minimum=1):
    if type(value) is not int or not minimum <= value <= 2**63 - 1:
        raise IdeLeaseError("invalid_scope")
    return value


def _digest(value):
    if type(value) is not str or re.fullmatch(r"[0-9a-f]{64}", value, re.ASCII) is None:
        raise IdeLeaseError("invalid_identity")
    return value


def _scope(value):
    data = _record(value, Scope)
    return Scope(**{key: _integer(item) if key in ("grant_revision", "authority_version") else _uuid(item)
                    for key, item in data.items()})


def _pin(value, name):
    data = _record(value, ArtifactPin)
    if (type(data["name"]) is not str or data["name"] != name
            or type(data["version"]) is not str
            or re.fullmatch(r"[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}", data["version"], re.ASCII) is None):
        raise IdeLeaseError("invalid_identity")
    return ArtifactPin(name, data["version"], _digest(data["sha256"]))


def _operations(value):
    if type(value) is not tuple or not 1 <= len(value) <= len(OPERATIONS):
        raise IdeLeaseError("invalid_operations")
    if any(type(item) is not str for item in value):
        raise IdeLeaseError("invalid_operations")
    if "stop" not in value or value != tuple(item for item in OPERATIONS if item in value):
        raise IdeLeaseError("invalid_operations")
    return tuple(value)


def _interval(start, end):
    if (type(start) is not int or type(end) is not int or not 0 <= start < end <= 2**63 - 1
            or end - start > MAX_LIFETIME_SECONDS):
        raise IdeLeaseError("invalid_time")
    return start, end


def _admit(lease, expected, request, now):
    data, wanted = _record(lease, Lease), _record(expected, Expectation)
    lease_id, wanted_id = _uuid(data["lease_id"]), _uuid(wanted["lease_id"])
    scope, wanted_scope = _scope(data["scope"]), _scope(wanted["scope"])
    if lease_id != wanted_id or scope != wanted_scope:
        raise IdeLeaseError("scope_mismatch")
    manifest = _record(data["manifest"], Manifest)
    if type(manifest["profile"]) is not str or manifest["profile"] != PROFILE:
        raise IdeLeaseError("invalid_identity")
    pins = (_pin(manifest["engine"], "coder/code-server"), _pin(manifest["extension"], "ms-vscode.mock-debug"), _digest(manifest["debug_config_sha256"]))
    expected_pins = (_pin(wanted["engine"], "coder/code-server"), _pin(wanted["extension"], "ms-vscode.mock-debug"), _digest(wanted["debug_config_sha256"]))
    if pins != expected_pins:
        raise IdeLeaseError("identity_mismatch")
    identity = (_uuid(manifest["source_snapshot_id"]), _digest(manifest["source_snapshot_sha256"]), _digest(manifest["source_tree_sha256"]))
    expected_identity = (_uuid(wanted["source_snapshot_id"]), _digest(wanted["source_snapshot_sha256"]), _digest(wanted["source_tree_sha256"]))
    if identity != expected_identity:
        raise IdeLeaseError("source_mismatch")
    operations, expected_operations = _operations(data["operations"]), _operations(wanted["operations"])
    if operations != expected_operations:
        raise IdeLeaseError("invalid_operations")
    interval = _interval(data["issued_at"], data["expires_at"])
    if interval != _interval(wanted["issued_at"], wanted["expires_at"]):
        raise IdeLeaseError("invalid_time")
    if type(now) is not int or not 0 <= now <= 2**63 - 1:
        raise IdeLeaseError("invalid_time")
    if not interval[0] <= now < interval[1]:
        raise IdeLeaseError("stale_lease")
    # Public source admission verifies portable paths/collisions, bytes/digests,
    # provenance and size bounds. Never call a private path validator or acquire files.
    try:
        _source_record(request, source.SourceTreeRequest, SOURCE_REQUEST_KEYS)
        if type(request.files) is not tuple or not 1 <= len(request.files) <= source.MAX_FILES:
            raise ValueError()
        for member in request.files:
            _source_record(member, source.SourceFileInput, SOURCE_MEMBER_KEYS)
        snapshot = source.build_source_snapshot(request)
    except Exception:
        raise IdeLeaseError("invalid_source") from None
    if identity != (snapshot.id, snapshot.snapshot_sha256, snapshot.tree_sha256):
        raise IdeLeaseError("source_mismatch")
    supplied = manifest["members"]
    if type(supplied) is not tuple or len(supplied) != len(snapshot.files):
        raise IdeLeaseError("invalid_source")
    clean = []
    for value, member in zip(supplied, snapshot.files):
        row = _record(value, Member)
        if (type(row["path"]) is not str or type(row["sha256"]) is not str
                or type(row["bytes"]) is not int or type(row["executable"]) is not bool
                or (row["path"], row["sha256"], row["bytes"], row["executable"]) !=
                (member.path, member.sha256, member.bytes, member.executable)):
            raise IdeLeaseError("invalid_source")
        clean.append(Member(row["path"], row["sha256"], row["bytes"], row["executable"]))
    admitted_manifest = Manifest(PROFILE, pins[0], pins[1], pins[2], *identity, tuple(clean))
    detached = Lease(lease_id, scope, admitted_manifest, operations, *interval)
    raw = json.dumps({"domain": "omniforge-ide-lease-admission-v1", "lease": asdict(detached), "checked_at": now},
                     default=str, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")
    if len(raw) > MAX_METADATA_BYTES:
        raise IdeLeaseError("metadata_limit")
    return Admission(detached, now, hashlib.sha256(raw).hexdigest())


def admit_ide_lease(lease, *, expected, source_request, now):
    """Match independently held caller pins at explicit time; no ambient defaults.

    This result is forgeable metadata, not an issued/authenticated capability.
    Caller must hold fresh authority, custody and runtime enforcement separately.
    """
    failure = None
    try:
        return _admit(lease, expected, source_request, now)
    except IdeLeaseError as error:
        failure = error.code
    except Exception:
        failure = "invalid_record"
    # Raise after handlers so raw dependency context/cause is not disclosed.
    raise IdeLeaseError(failure) from None

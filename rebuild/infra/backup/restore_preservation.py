"""Validate an independently pinned backup against two scoped observations."""
from dataclasses import asdict, dataclass
import hashlib
import json

from infra.backup.verify_bundle import verify_bundle
from packages.contracts.backup import manifest as backup
from packages.contracts.evidence.models import Provenance


MAX_ROWS = 256
ROW_KEYS = {"principals": 1, "cases": 1, "case_grants": 2}
TABLES = (*ROW_KEYS, "artifacts", "artifact_associations")


class PreservationError(ValueError):
    """Refusal with fixed (category, scope) pairs suitable for a proof log."""

    def __init__(self, *findings):
        self.findings = findings
        super().__init__("Restore preservation refused")


@dataclass(frozen=True, slots=True)
class ResourceIdentity:
    system_identifier: str
    database_oid: int
    database_name: str
    root_device: int
    root_inode: int


@dataclass(frozen=True, slots=True)
class AuthorizedBackup:
    schema_version: int
    source: ResourceIdentity
    destination: ResourceIdentity
    backup_id: str
    snapshot_id: str
    manifest_sha256: str
    bundle_sha256: str
    source_observation_sha256: str


@dataclass(frozen=True, slots=True)
class Row:
    table: str
    key: tuple[str, ...]
    metadata_sha256: str


@dataclass(frozen=True, slots=True)
class Artifact:
    artifact_id: str
    sha256: str
    size: int


@dataclass(frozen=True, slots=True)
class Association:
    association_id: str
    case_id: str
    artifact_id: str
    source_id: str
    metadata_sha256: str


@dataclass(frozen=True, slots=True)
class ArtifactRead:
    association_id: str
    sha256: str
    size: int


@dataclass(frozen=True, slots=True)
class Observation:
    schema_version: int
    identity: ResourceIdentity
    snapshot_id: str
    counts: tuple[tuple[str, int], ...]
    rows: tuple[Row, ...]
    artifacts: tuple[Artifact, ...]
    associations: tuple[Association, ...]
    reads: tuple[ArtifactRead, ...]
    checked_out: int


@dataclass(frozen=True, slots=True)
class PreservationReceipt:
    schema_version: int
    manifest_sha256: str
    bundle_sha256: str
    source_observation_sha256: str
    destination_observation_sha256: str
    counts: tuple[tuple[str, int], ...]
    verified_associations: int


def _require(condition, category, scope):
    if not condition:
        raise PreservationError((category, scope))


def _matches(value, pattern):
    return type(value) is str and len(value) <= 100 and pattern.fullmatch(value) is not None


def _identifier(value):
    return _matches(value, backup.IDENTIFIER)


def _digest(value):
    return _matches(value, backup.DIGEST)


def _number(value, minimum, maximum):
    return type(value) is int and minimum <= value <= maximum


def _identity(value):
    _require(type(value) is ResourceIdentity, "unknown", "resource_identity")
    system = value.system_identifier
    _require(
        type(system) is str and 1 <= len(system) <= 20 and system.isascii()
        and system.isdecimal() and system[0] != "0" and int(system) < 2**64
        and _number(value.database_oid, 1, 2**32 - 1) and _identifier(value.database_name)
        and _number(value.root_device, 0, 2**64 - 1)
        and _number(value.root_inode, 1, 2**64 - 1),
        "unknown", "resource_identity",
    )


def _version(value, scope):
    _require(type(value) is int and value == 1, "unknown", scope)


def _indexed(values, item_type, key, valid, limit, scope):
    _require(type(values) is tuple, "unknown", scope)
    _require(len(values) <= limit, "count", scope)
    index = {}
    for value in values:
        _require(type(value) is item_type and valid(value), "unknown", scope)
        identity = key(value)
        _require(identity not in index, "conflict", scope)
        index[identity] = value
    return index


def _valid_count(value):
    return (len(value) == 2 and type(value[0]) is str and value[0] in TABLES
            and _number(value[1], 0, MAX_ROWS))


def _valid_row(row):
    return (type(row.table) is str and row.table in ROW_KEYS
            and type(row.key) is tuple and len(row.key) == ROW_KEYS[row.table]
            and all(map(_identifier, row.key)) and _digest(row.metadata_sha256))


def _valid_association(value):
    return (all(map(_identifier, (value.association_id, value.case_id, value.artifact_id,
                                 value.source_id))) and _digest(value.metadata_sha256))


def _valid_content(value):
    return _digest(value.sha256) and _number(value.size, 0, backup.MAX_MEMBER_BYTES)


def _indexes(observation, side):
    _require(observation is not None, "missing", side)
    _require(type(observation) is Observation, "unknown", side)
    _version(observation.schema_version, side)
    _identity(observation.identity)
    _require(_identifier(observation.snapshot_id), "unknown", side)
    _require(type(observation.checked_out) is int and observation.checked_out == 0,
             "conflict", "connection_settlement")
    return {
        "counts": _indexed(observation.counts, tuple, lambda pair: pair[0],
                           _valid_count, len(TABLES), "counts"),
        "rows": _indexed(observation.rows, Row, lambda row: (row.table, row.key),
                         _valid_row, MAX_ROWS, "rows"),
        "artifacts": _indexed(observation.artifacts, Artifact, lambda item: item.artifact_id,
                              lambda item: _identifier(item.artifact_id) and _valid_content(item),
                              backup.MAX_MEMBERS - 1, "artifacts"),
        "artifact_associations": _indexed(
            observation.associations, Association, lambda item: item.association_id,
            _valid_association, MAX_ROWS, "artifact_associations"),
        "reads": _indexed(observation.reads, ArtifactRead, lambda item: item.association_id,
                          lambda item: _identifier(item.association_id) and _valid_content(item),
                          MAX_ROWS, "reads"),
    }


def _observation_digest(observation, indexes):
    normalized = {
        "domain": "omniforge-restore-preservation-observation-v1",
        "schema_version": observation.schema_version,
        "identity": asdict(observation.identity),
        "snapshot_id": observation.snapshot_id,
        "checked_out": observation.checked_out,
        "counts": dict(indexes["counts"].values()),
    }
    for name in ("rows", "artifacts", "artifact_associations", "reads"):
        index = indexes[name]
        normalized[name] = [asdict(index[key]) for key in sorted(index)]
    raw = json.dumps(normalized, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(raw.encode("ascii")).hexdigest()


def _compare(expected, actual, scope, *, changed="conflict"):
    findings = []
    if len(expected) != len(actual):
        findings.append(("count", scope))
    if expected.keys() - actual.keys():
        findings.append(("missing", scope))
    if actual.keys() - expected.keys():
        findings.append(("unknown", scope))
    if any(expected[key] != actual[key] for key in expected.keys() & actual.keys()):
        finding = (changed, scope)
        if finding not in findings:
            findings.append(finding)
    return findings


def _check_graph(indexes):
    rows = indexes["rows"]
    artifacts = indexes["artifacts"]
    associations = indexes["artifact_associations"]
    actual_counts = {name: sum(table == name for table, _ in rows) for name in ROW_KEYS}
    actual_counts.update(artifacts=len(artifacts), artifact_associations=len(associations))
    counts = dict(indexes["counts"].values())
    _require(counts.keys() == actual_counts.keys(), "missing", "counts")
    _require(counts == actual_counts, "count", "row_inventory")
    _require(actual_counts["cases"] > 0, "missing", "cases")
    for table, key in rows:
        if table == "case_grants":
            _require(("principals", key[:1]) in rows and ("cases", key[1:]) in rows,
                     "missing", "grant_endpoint")
    expected_reads = {}
    referenced = set()
    for association in associations.values():
        _require(("cases", (association.case_id,)) in rows
                 and association.artifact_id in artifacts, "missing", "association_endpoint")
        artifact = artifacts[association.artifact_id]
        referenced.add(artifact.artifact_id)
        expected_reads[association.association_id] = ArtifactRead(
            association.association_id, artifact.sha256, artifact.size)
    _require(referenced == artifacts.keys(), "unknown", "unreferenced_artifacts")
    findings = _compare(expected_reads, indexes["reads"], "artifact_reads")
    if findings:
        raise PreservationError(*findings)


def observation_sha256(observation):
    """Freeze a complete before-restore observation with canonical ordering."""
    indexes = _indexes(observation, "observation")
    _check_graph(indexes)
    return _observation_digest(observation, indexes)


class _HashingStream:
    def __init__(self, stream):
        self.stream = stream
        self.digest = hashlib.sha256()

    def _record(self, data, limit):
        if type(data) is not bytes or len(data) > limit:
            raise ValueError("Invalid backup stream response")
        self.digest.update(data)
        return data

    def readline(self, size):
        return self._record(self.stream.readline(size), size)

    def read(self, size):
        return self._record(self.stream.read(size), size)


def _verify_authorized_bundle(authorization, declaration, stream, source):
    _require(declaration is not None and stream is not None, "missing", "bundle")
    _require(type(declaration) is backup.BackupManifest, "unknown", "manifest")
    _version(declaration.schema_version, "manifest")
    fields = declaration.provenance
    names = tuple(Provenance.model_fields)
    _require(type(fields) is tuple and len(fields) == len(names)
             and all(type(pair) is tuple and len(pair) == 2 and type(pair[0]) is str
                     and pair[0] == name and (pair[1] is None
                     or (type(pair[1]) is str and len(pair[1]) <= 200))
                     for pair, name in zip(fields, names)),
             "unknown", "manifest_provenance")
    try:
        admitted = backup.build_manifest(
            backup_id=declaration.backup_id, snapshot_id=declaration.snapshot_id,
            provenance=Provenance.model_validate(dict(fields), strict=True),
            members=declaration.members,
        )
    except (ValueError, TypeError):
        raise PreservationError(("unknown", "manifest")) from None
    _require(admitted == declaration and admitted.backup_id == authorization.backup_id
             and admitted.snapshot_id == authorization.snapshot_id
             and admitted.manifest_sha256 == authorization.manifest_sha256,
             "conflict", "manifest")
    artifacts_by_source = {}
    for association in source["artifact_associations"].values():
        artifact = source["artifacts"][association.artifact_id]
        _require(artifacts_by_source.setdefault(association.source_id, artifact) == artifact,
                 "conflict", "artifact_source")
    expected = {source_id: (artifact.sha256, artifact.size)
                for source_id, artifact in artifacts_by_source.items()}
    members = {member.source_id: (member.sha256, member.bytes) for member in admitted.members
               if member.role == "artifact"}
    findings = _compare(expected, members, "manifest_artifacts")
    if findings:
        raise PreservationError(*findings)
    hashed = _HashingStream(stream)
    try:
        receipt = verify_bundle(hashed)
    except backup.BackupIntegrityError as error:
        category = "conflict" if error.code in {"digest_mismatch", "size_mismatch"} else "unknown"
        raise PreservationError((category, "bundle_bytes")) from None
    except (OSError, ValueError, TypeError, AttributeError, RecursionError, OverflowError):
        raise PreservationError(("unknown", "bundle_bytes")) from None
    _require(receipt["manifest_sha256"] == admitted.manifest_sha256
             and hashed.digest.hexdigest() == authorization.bundle_sha256,
             "conflict", "bundle_identity")


def validate_restore(authorization, declaration, stream, before, after):
    """Return a receipt only for complete, matching custody and selected observations."""
    _require(authorization is not None, "missing", "authorization")
    _require(type(authorization) is AuthorizedBackup, "unknown", "authorization")
    _version(authorization.schema_version, "authorization")
    source, destination = authorization.source, authorization.destination
    _identity(source)
    _identity(destination)
    _require(
        (source.system_identifier, source.database_oid)
        != (destination.system_identifier, destination.database_oid)
        and (source.system_identifier, source.database_name)
        != (destination.system_identifier, destination.database_name)
        and (source.root_device, source.root_inode) != (destination.root_device, destination.root_inode),
        "conflict", "resource_separation",
    )
    _require(all(map(_identifier, (authorization.backup_id, authorization.snapshot_id)))
             and all(map(_digest, (authorization.manifest_sha256, authorization.bundle_sha256,
                                   authorization.source_observation_sha256))),
             "unknown", "authorization")
    before_index = _indexes(before, "before")
    after_index = _indexes(after, "after")
    _require(before.identity == source and after.identity == destination
             and before.snapshot_id == after.snapshot_id == authorization.snapshot_id,
             "conflict", "observation_identity")
    _check_graph(before_index)
    source_digest = _observation_digest(before, before_index)
    _require(source_digest == authorization.source_observation_sha256,
             "conflict", "source_observation")
    findings = _compare(before_index["counts"], after_index["counts"], "counts", changed="count")
    for scope in ("rows", "artifacts", "artifact_associations", "reads"):
        findings.extend(_compare(before_index[scope], after_index[scope], scope))
    if findings:
        raise PreservationError(*findings)
    _verify_authorized_bundle(authorization, declaration, stream, before_index)
    return PreservationReceipt(
        1, authorization.manifest_sha256, authorization.bundle_sha256, source_digest,
        _observation_digest(after, after_index), tuple(sorted(before.counts)), len(before.reads),
    )

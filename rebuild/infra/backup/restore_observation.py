"""Collect the selected restore graph from an isolated, caller-owned snapshot."""
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
from uuid import UUID

import psycopg
from psycopg.pq import TransactionStatus
from sqlalchemy import text
from sqlalchemy.dialects.postgresql.psycopg import PGDialect_psycopg
from sqlalchemy.engine import Connection, RootTransaction

from infra.backup import restore_preservation as preservation
from packages.contracts.backup import manifest
from services.api.db import MIGRATION, digest
from services.api.errors import Problem
from services.api.evidence_access import bind_read_range


MAX_TEXT_BYTES = 4096
READ_WINDOW = 1024 * 1024
# The shipped range reader scans the entire object on every call.
MAX_SCAN_BYTES = manifest.MAX_TOTAL_BYTES
_ISOLATIONS = ("REPEATABLE READ", "SERIALIZABLE")
_SNAPSHOT_SQL = text("""
    SELECT current_database() AS database_name, current_user AS role,
           (SELECT oid::bigint FROM pg_catalog.pg_database
            WHERE datname = current_database()) AS database_oid,
           (SELECT system_identifier::text FROM pg_catalog.pg_control_system()) AS system_identifier,
           current_setting('transaction_read_only') AS read_only,
           current_setting('transaction_isolation') AS isolation,
           pg_catalog.transaction_timestamp() AS transaction_started,
           current_schemas(true) AS schemas,
           (SELECT version_num FROM public.alembic_version) AS migration,
           (pg_catalog.row_security_active('public.principals')
            OR pg_catalog.row_security_active('public.cases')
            OR pg_catalog.row_security_active('public.case_grants')
            OR pg_catalog.row_security_active('public.artifacts')
            OR pg_catalog.row_security_active('public.artifact_associations')) AS filtered
""")

# The text selections return a bounded prefix. The projector refuses any value
# larger than MAX_TEXT_BYTES, so that prefix can never be accepted as exact.
_PROJECTIONS = {
    "principals": ("id", f"left(label,{MAX_TEXT_BYTES + 1}) AS label"),
    "cases": ("id", "revision", f"left(title,{MAX_TEXT_BYTES + 1}) AS title",
              f"left(objective,{MAX_TEXT_BYTES + 1}) AS objective",
              f"left(policy_profile_ref,{MAX_TEXT_BYTES + 1}) AS policy_profile_ref",
              "created_at", "updated_at"),
    "case_grants": ("principal_id", "case_id", "can_write"),
    "artifacts": ("id", "sha256", "bytes"),
    "artifact_associations": (
        "id", "case_id", "artifact_id", "source_id", "revision",
        f"left(original_name,{MAX_TEXT_BYTES + 1}) AS original_name",
        f"left(media_type,{MAX_TEXT_BYTES + 1}) AS media_type", "publication_status",
        f"left(stage_name,{MAX_TEXT_BYTES + 1}) AS stage_name", "captured_at", "imported_at",
        f"left(captured_at_original,{MAX_TEXT_BYTES + 1}) AS captured_at_original",
        f"left(captured_at_offset,{MAX_TEXT_BYTES + 1}) AS captured_at_offset",
        f"left(captured_at_provenance,{MAX_TEXT_BYTES + 1}) AS captured_at_provenance",
    ),
}
_KEY_COLUMNS = {
    "principals": ("id",), "cases": ("id",), "case_grants": ("principal_id", "case_id"),
    "artifacts": ("id",), "artifact_associations": ("id",),
}
_LIMITS = {table: preservation.MAX_ROWS for table in _PROJECTIONS}
_LIMITS["artifacts"] = manifest.MAX_MEMBERS - 1
_IDS = {"id", "case_id", "principal_id", "artifact_id", "source_id"}
_DATES = {"created_at", "updated_at", "captured_at", "imported_at"}
_NULLABLE = {"captured_at", "captured_at_original", "captured_at_offset"}


class RestoreObservationError(ValueError):
    def __init__(self, category, code):
        self.category = category
        self.code = code
        super().__init__("Restore observation incomplete")


@dataclass(frozen=True, slots=True)
class _CollectedSnapshot:
    connection: object
    identity: preservation.ResourceIdentity
    snapshot_id: str
    counts: tuple
    rows: tuple[preservation.Row, ...]
    artifacts: tuple[preservation.Artifact, ...]
    associations: tuple[preservation.Association, ...]
    reads: tuple[preservation.ArtifactRead, ...]


def _require(condition, category, code):
    if not condition:
        raise RestoreObservationError(category, code)


def _snapshot_handles(connection):
    try:
        _require(type(connection) is Connection and connection.closed is False
                 and connection.invalidated is False, "unresolved", "snapshot_connection")
        engine, dialect = connection.engine, connection.dialect
        _require(dialect is engine.dialect and type(dialect) is PGDialect_psycopg
                 and dialect.dbapi is psycopg, "unresolved", "snapshot_driver")
        for owner in (engine, connection):
            options = owner.get_execution_options()
            if "isolation_level" in options:
                level = options["isolation_level"]
                _require(type(level) is str and level in _ISOLATIONS,
                         "unresolved", "snapshot_isolation_option")
        transaction = connection.get_transaction()
        _require(type(transaction) is RootTransaction and transaction.is_active is True
                 and connection.get_nested_transaction() is None,
                 "unresolved", "snapshot_transaction")
        proxy = connection.connection
        native = proxy.driver_connection
        _require(type(native) is psycopg.Connection and proxy.dbapi_connection is native
                 and native.closed is False and native.broken is False,
                 "unresolved", "snapshot_native_handle")
        _require(native.autocommit is False, "unresolved", "snapshot_autocommit")
        pgconn = native.pgconn
        _require(pgconn.transaction_status == TransactionStatus.INTRANS,
                 "unresolved", "snapshot_native_transaction")
        backend_pid = pgconn.backend_pid
        _require(type(backend_pid) is int and backend_pid > 0
                 and connection.closed is False and connection.invalidated is False,
                 "unresolved", "snapshot_native_handle")
    except RestoreObservationError:
        raise
    except Exception:
        raise RestoreObservationError("unresolved", "snapshot_connection") from None
    return (engine, dialect, transaction, proxy, native, pgconn), backend_pid


class _SnapshotGuard:
    def __init__(self, connection):
        self.connection = connection
        self._handles, self._backend_pid = _snapshot_handles(connection)

    def check(self):
        handles, backend_pid = _snapshot_handles(self.connection)
        _require(backend_pid == self._backend_pid
                 and all(first is current for first, current in zip(self._handles, handles)),
                 "conflict", "snapshot_changed")


def _query(snapshot, statement, limit):
    snapshot.check()
    try:
        result = snapshot.connection.execute(statement)
        try:
            return tuple(dict(row) for row in result.mappings().fetchmany(limit))
        finally:
            result.close()
    except Exception:
        raise RestoreObservationError("unresolved", "snapshot_query") from None
    finally:
        snapshot.check()


def _portable_identifier(value):
    return (type(value) is str and len(value) <= 100
            and manifest.IDENTIFIER.fullmatch(value) is not None)


def _valid_identity(identity):
    if type(identity) is not preservation.ResourceIdentity:
        return False
    system = identity.system_identifier
    return (
        type(system) is str and 1 <= len(system) <= 20 and system.isascii()
        and system.isdecimal() and system[0] != "0" and int(system) < 2**64
        and type(identity.database_oid) is int and 0 < identity.database_oid < 2**32
        and _portable_identifier(identity.database_name)
        and type(identity.root_device) is int and 0 <= identity.root_device < 2**64
        and type(identity.root_inode) is int and 0 < identity.root_inode < 2**64
    )


def _confirm_database(snapshot, identity, role):
    rows = _query(snapshot, _SNAPSHOT_SQL, 2)
    _require(len(rows) == 1, "unresolved", "database_identity")
    row = rows[0]
    _require(type(row.get("database_oid")) is int
             and row.get("database_oid") == identity.database_oid
             and row.get("database_name") == identity.database_name
             and row.get("system_identifier") == identity.system_identifier,
             "conflict", "database_identity")
    _require(row.get("role") == role and row.get("filtered") is False,
             "authority", "inventory_scope")
    _require(row.get("read_only") == "on"
             and row.get("isolation") in ("repeatable read", "serializable")
             and row.get("schemas") == ["pg_catalog", "public"], "unresolved", "snapshot_policy")
    _require(row.get("migration") == MIGRATION, "unresolved", "snapshot_schema")
    started = row.get("transaction_started")
    _require(type(started) is datetime and started.utcoffset() is not None,
             "unresolved", "snapshot_native_transaction")
    return started


def _confirm_root(probe_root, identity):
    try:
        observed = probe_root()
    except Exception:
        raise RestoreObservationError("unresolved", "artifact_root") from None
    _require(type(observed) is tuple and len(observed) == 2
             and all(type(value) is int for value in observed), "unresolved", "artifact_root")
    _require(observed == (identity.root_device, identity.root_inode), "conflict", "artifact_root")


def _project(field, value):
    if value is None and field in _NULLABLE:
        return None
    if field in _IDS:
        _require(type(value) is UUID and value.int > 0, "unresolved", "row_identity")
        return str(value)
    if field in _DATES:
        _require(type(value) is datetime and value.utcoffset() is not None,
                 "unresolved", "row_timestamp")
        return value.astimezone(timezone.utc).isoformat(timespec="microseconds")
    if field in ("revision", "bytes"):
        minimum = 0 if field == "bytes" else 1
        _require(type(value) is int and minimum <= value <= 2**63 - 1,
                 "unresolved", "row_number")
        return value
    if field == "can_write":
        _require(type(value) is bool, "unresolved", "row_boolean")
        return value
    _require(type(value) is str and len(value) <= MAX_TEXT_BYTES,
             "unresolved", "row_text")
    try:
        size = len(value.encode("utf-8"))
    except UnicodeError:
        raise RestoreObservationError("unresolved", "row_text") from None
    _require(size <= MAX_TEXT_BYTES, "unresolved", "row_text")
    return value


def _inventory(snapshot):
    inventory = {}
    for table, columns in _PROJECTIONS.items():
        keys = _KEY_COLUMNS[table]
        limit = _LIMITS[table]
        statement = text(
            f"SELECT {', '.join(columns)} FROM public.{table} "
            f"ORDER BY {', '.join(keys)} LIMIT {limit + 1}"
        )
        raw = _query(snapshot, statement, limit + 1)
        _require(len(raw) <= limit, "count", table)
        expected = {column.rsplit(" AS ", 1)[-1] for column in columns}
        selected = {}
        for row in raw:
            _require(row.keys() == expected, "unresolved", "row_projection")
            projected = {field: _project(field, value) for field, value in row.items()}
            key = tuple(projected[field] for field in keys)
            _require(key not in selected, "conflict", "duplicate_row")
            selected[key] = projected
        inventory[table] = selected
    return inventory


def _read_plan(inventory, principal):
    objects = inventory["artifacts"]
    cases = inventory["cases"]
    grants = inventory["case_grants"]
    principals = inventory["principals"]
    _require(bool(cases), "unresolved", "missing_cases")
    _require((principal,) in principals, "authority", "read_principal")
    for principal_id, case_id in grants:
        _require((principal_id,) in principals and (case_id,) in cases,
                 "unresolved", "grant_endpoint")
    budget = 0
    referenced = set()
    plan = []
    for row in inventory["artifact_associations"].values():
        case_id, artifact_id = row["case_id"], row["artifact_id"]
        _require((case_id,) in cases and (artifact_id,) in objects,
                 "unresolved", "association_endpoint")
        _require((principal, case_id) in grants, "authority", "read_grant")
        _require(row["publication_status"] == "committed",
                 "unresolved", "artifact_publication")
        artifact = objects[(artifact_id,)]
        size, sha = artifact["bytes"], artifact["sha256"]
        _require(manifest.DIGEST.fullmatch(sha) is not None,
                 "unresolved", "artifact_digest")
        _require(size > 0, "unresolved", "empty_artifact_reader")
        budget += size * ((size + READ_WINDOW - 1) // READ_WINDOW)
        _require(size <= manifest.MAX_MEMBER_BYTES and budget <= MAX_SCAN_BYTES,
                 "count", "artifact_read_budget")
        plan.append((UUID(case_id), UUID(row["id"]), sha, size))
        referenced.add((artifact_id,))
    _require(referenced == objects.keys(), "unresolved", "unreferenced_artifact")
    return plan


class _SnapshotEngine:
    def __init__(self, snapshot):
        self.snapshot = snapshot

    @contextmanager
    def connect(self):
        self.snapshot.check()
        try:
            yield self.snapshot.connection
        finally:
            self.snapshot.check()


class _SnapshotArtifactReader:
    def __init__(self, connection, artifact_root):
        self.snapshot = _SnapshotGuard(connection)
        self.engine = _SnapshotEngine(self.snapshot)
        self.root = artifact_root

    def __call__(self, principal_id, case_id, association_id, sha, start, end):
        self.snapshot.check()
        try:
            reader = bind_read_range(self.engine, self.root, principal_id, case_id)
            return reader(association_id, sha, start, end)
        finally:
            self.snapshot.check()


def bind_snapshot_artifact_reader(connection, artifact_root):
    """Bind shipped grant and publication reads to the caller's snapshot."""
    return _SnapshotArtifactReader(connection, artifact_root)


def _read_objects(snapshot, plan, principal_id, read_artifact):
    reads = []
    for case_id, association_id, sha, size in plan:
        observed = hashlib.sha256()
        for start in range(0, size, READ_WINDOW):
            end = min(start + READ_WINDOW, size)
            snapshot.check()
            try:
                data = read_artifact(principal_id, case_id, association_id, sha, start, end)
            except RestoreObservationError:
                raise
            except Problem as error:
                if error.code == "evidence_not_found" or error.status in (401, 403):
                    raise RestoreObservationError("authority", "read_unavailable") from None
                if error.code == "evidence_hash_conflict":
                    raise RestoreObservationError("conflict", "read_digest") from None
                raise RestoreObservationError("unresolved", "artifact_read") from None
            except Exception:
                raise RestoreObservationError("unresolved", "artifact_read") from None
            finally:
                snapshot.check()
            _require(type(data) is bytes and len(data) == end - start,
                     "unresolved", "read_length")
            observed.update(data)
        _require(observed.hexdigest() == sha, "conflict", "read_digest")
        reads.append(preservation.ArtifactRead(str(association_id), observed.hexdigest(), size))
    return tuple(reads)


def collect_restore_observation(connection, *, identity, role, snapshot_id, principal_id,
                                probe_root, read_artifact):
    """Collect evidence while the caller holds a read-only consistent snapshot."""
    _require(_valid_identity(identity)
             and type(role) is str and 1 <= len(role) <= 63
             and _portable_identifier(snapshot_id)
             and type(principal_id) is UUID and principal_id.int > 0
             and callable(probe_root) and callable(read_artifact), "unresolved", "collection_context")
    snapshot = _SnapshotGuard(connection)
    if type(read_artifact) is _SnapshotArtifactReader:
        _require(read_artifact.snapshot.connection is connection, "conflict", "reader_snapshot")
        read_artifact.snapshot.check()
    started = _confirm_database(snapshot, identity, role)
    _confirm_root(probe_root, identity)
    inventory = _inventory(snapshot)
    reads = _read_objects(snapshot, _read_plan(inventory, str(principal_id)), principal_id, read_artifact)
    _confirm_root(probe_root, identity)
    _require(_confirm_database(snapshot, identity, role) == started, "conflict", "snapshot_changed")
    rows = tuple(preservation.Row(table, key, digest(row))
                 for table in preservation.ROW_KEYS for key, row in inventory[table].items())
    artifacts = tuple(preservation.Artifact(row["id"], row["sha256"], row["bytes"])
                      for row in inventory["artifacts"].values())
    associations = tuple(preservation.Association(
        row["id"], row["case_id"], row["artifact_id"], row["source_id"], digest(row))
        for row in inventory["artifact_associations"].values())
    counts = tuple((table, len(inventory[table])) for table in preservation.TABLES)
    return _CollectedSnapshot(connection, identity, snapshot_id, counts, rows, artifacts,
                              associations, reads)


def complete_restore_observation(collected, *, checked_out):
    """Admit evidence only after the caller has closed and settled its snapshot."""
    _require(type(collected) is _CollectedSnapshot and collected.connection.closed is True
             and callable(checked_out), "unresolved", "snapshot_settlement")
    try:
        remaining = checked_out()
    except Exception:
        raise RestoreObservationError("unresolved", "snapshot_settlement") from None
    _require(type(remaining) is int and remaining == 0, "unresolved", "snapshot_settlement")
    observation = preservation.Observation(
        1, collected.identity, collected.snapshot_id, collected.counts, collected.rows,
        collected.artifacts, collected.associations, collected.reads, remaining,
    )
    preservation.observation_sha256(observation)
    return observation

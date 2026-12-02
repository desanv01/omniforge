"""Application-owned SQLite prerequisite for a synthetic settled-state experiment.

Caller supplies an isolated connection, owns its lifetime, and supplies fresh
authority at each consume. No framework, provider, resume or authority default.
"""
from dataclasses import dataclass, field
import hashlib
import json
import re
import sqlite3
from uuid import UUID

from adapters.models.contracts import Measurement, Usage
from services.api.providers.settled_investigator_checkpoint import (
    AppCheckpointObservation, CheckpointQuery, SettledCheckpointReceipt, receipt_digest,
)


MAX_BODY_BYTES = 128 * 1024
MAX_ENVELOPE_BYTES = 16 * 1024
MAX_ROWS = 64
MAX_SESSIONS = 16
MAX_TOTAL_BODY_BYTES = 4 * 1024 * 1024
MAX_DATABASE_BYTES = 8 * 1024 * 1024
_APP_ID = 0x4F464331
_SCHEMA = (
    "CREATE TABLE checkpoints (checkpoint_id TEXT PRIMARY KEY, operation_id TEXT NOT NULL, "
    "generation INTEGER NOT NULL CHECK(generation BETWEEN 1 AND 16), "
    "consumed INTEGER NOT NULL CHECK(consumed IN (0,1)), envelope_sha256 TEXT NOT NULL, "
    "envelope BLOB NOT NULL CHECK(length(envelope) BETWEEN 1 AND 16384), "
    "body BLOB NOT NULL CHECK(length(body) BETWEEN 1 AND 131072))",
    "CREATE TABLE heads (operation_id TEXT PRIMARY KEY, checkpoint_id TEXT NOT NULL, "
    "generation INTEGER NOT NULL CHECK(generation BETWEEN 1 AND 16))",
)


class CheckpointStoreError(ValueError):
    code = "checkpoint_store_refused"
    def __init__(self):
        super().__init__("Synthetic application checkpoint state is unavailable or not consumable.")


def _safe(function, *args):
    failed = False
    try: return function(*args)
    except Exception: failed = True
    if failed: raise CheckpointStoreError()


def _json(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                      allow_nan=False).encode("ascii")


def _hash(value): return hashlib.sha256(value).hexdigest()


def _integer(value, low=0, high=2**63 - 1):
    if type(value) is not int or not low <= value <= high: raise ValueError()
    return value


def _digest(value):
    if type(value) is not str or re.fullmatch(r"[0-9a-f]{64}", value) is None: raise ValueError()
    return value


def _id(value):
    if type(value) is not UUID: raise ValueError()
    bits = value.int
    if type(bits) is not int or not 0 < bits < 2**128: raise ValueError()
    return UUID(int=bits)


def _wire_id(value):
    if type(value) is not str or len(value) != 36: raise ValueError()
    result = _id(UUID(value))
    if str(result) != value: raise ValueError()
    return result


def _plain(value, model, names):
    if type(value) is not model: raise ValueError()
    data = object.__getattribute__(value, "__dict__")
    if type(data) is not dict or len(data) != len(names): raise ValueError()
    keys = tuple(data)
    if any(type(key) is not str for key in keys) or set(keys) != set(names): raise ValueError()
    return {key: data[key] for key in names}


_RECEIPT_FIELDS = tuple(SettledCheckpointReceipt.__dataclass_fields__)
_QUERY_FIELDS = tuple(CheckpointQuery.__dataclass_fields__)
_USAGE_FIELDS = tuple(Usage.__dataclass_fields__)


def _capture(receipt):
    data = _plain(receipt, SettledCheckpointReceipt, _RECEIPT_FIELDS)
    for key in ("checkpoint_id", "operation_id", "state_reference"): data[key] = _id(data[key])
    _integer(data["generation"], 1, 16); _integer(data["step"], 1, 16)
    _digest(data["binding_sha256"]); _digest(data["state_sha256"])
    if type(data["settlement"]) is not str or data["settlement"] != "settled": raise ValueError()
    usage = _plain(data["usage"], Usage, _USAGE_FIELDS)
    for key in _USAGE_FIELDS:
        if key not in ("input_tokens", "output_tokens", "cost"):
            usage[key] = _integer(usage[key])
            continue
        measured = _plain(usage[key], Measurement, ("value", "state", "provenance"))
        if measured["value"] is not None: _integer(measured["value"])
        if type(measured["state"]) is not str or measured["state"] not in ("known", "estimated", "unknown"): raise ValueError()
        if type(measured["provenance"]) is not str or len(measured["provenance"]) > 256: raise ValueError()
        usage[key] = Measurement.model_validate(measured, strict=True)
    data["usage"] = Usage(**usage)
    if data["step"] != data["usage"].calls: raise ValueError()
    clean = SettledCheckpointReceipt(**data)
    digest = receipt_digest(clean)  # Public E1 receipt/usage validation and identity.
    return clean, digest


def _query(receipt, digest):
    return CheckpointQuery(_id(receipt.operation_id), _id(receipt.checkpoint_id), receipt.generation,
        receipt.step, receipt.binding_sha256, digest, _id(receipt.state_reference), receipt.state_sha256)


def _admit_query(value):
    data = _plain(value, CheckpointQuery, _QUERY_FIELDS)
    for key in ("operation_id", "checkpoint_id", "state_reference"): data[key] = _id(data[key])
    for key in ("generation", "step"): _integer(data[key], 1, 16)
    for key in ("binding_sha256", "receipt_sha256", "state_sha256"): _digest(data[key])
    return CheckpointQuery(**data)


def _encode(receipt):
    clean, digest = _capture(receipt)
    fields = {key: getattr(clean, key) for key in _RECEIPT_FIELDS}
    for key in ("checkpoint_id", "operation_id", "state_reference"): fields[key] = str(fields[key])
    fields["usage"] = {key: getattr(clean.usage, key) for key in _USAGE_FIELDS}
    for key in ("input_tokens", "output_tokens", "cost"):
        fields["usage"][key] = fields["usage"][key].model_dump()
    envelope = _json({"schema_version": 1, "receipt": fields, "receipt_sha256": digest})
    if not 0 < len(envelope) <= MAX_ENVELOPE_BYTES: raise ValueError()
    return clean, digest, envelope


def _decode(raw):
    if type(raw) is not bytes or not 0 < len(raw) <= MAX_ENVELOPE_BYTES: raise ValueError()
    value = json.loads(raw)
    if (type(value) is not dict or set(value) != {"schema_version", "receipt", "receipt_sha256"}
            or type(value["schema_version"]) is not int or value["schema_version"] != 1): raise ValueError()
    data = value["receipt"]
    if type(data) is not dict or set(data) != set(_RECEIPT_FIELDS): raise ValueError()
    data = dict(data)
    for key in ("checkpoint_id", "operation_id", "state_reference"): data[key] = _wire_id(data[key])
    usage = data["usage"]
    if type(usage) is not dict or set(usage) != set(_USAGE_FIELDS): raise ValueError()
    usage = dict(usage)
    for key in ("input_tokens", "output_tokens", "cost"):
        if type(usage[key]) is not dict or set(usage[key]) != {"value", "state", "provenance"}: raise ValueError()
        usage[key] = Measurement.model_construct(**usage[key])
    data["usage"] = Usage(**usage)
    clean, digest, canonical = _encode(SettledCheckpointReceipt(**data))
    if canonical != raw or _digest(value["receipt_sha256"]) != digest: raise ValueError()
    return clean, digest


@dataclass(frozen=True, slots=True)
class ConsumedSyntheticState:
    query: CheckpointQuery
    state_bytes: bytes = field(repr=False)
    envelope_sha256: str
    consumption: str = "committed_once"
    scope: str = "operation_id_is_synthetic_session_only"
    execution: str = "not_performed"
    authority: str = "fresh_observation_not_a_lease"


class SettledCheckpointStore:
    """Exclusive caller-owned isolated sqlite3.Connection, never a production DB.

    New schema is installed only on an empty unmarked connection. Existing stores
    require exact markers/schema. Callbacks may observe external authority only;
    they must not commit/use this connection. Store.close never closes connection.
    """
    def __init__(self, connection):
        self._connection = connection
        self._busy = self._latched = self._closed = False
        _safe(self._initialize)

    def _sql(self, sql, args=(), *, rows=False):
        cursor = self._connection.execute(sql, args)
        try:
            if rows: return cursor.fetchall()
            return cursor.rowcount
        finally: cursor.close()

    def _scalar(self, sql): return self._sql(sql, rows=True)[0][0]

    def _shape(self):
        if self._scalar("PRAGMA application_id") != _APP_ID or self._scalar("PRAGMA user_version") != 1: raise ValueError()
        rows = self._sql("SELECT name,sql FROM sqlite_master WHERE name NOT GLOB 'sqlite_*' ORDER BY name LIMIT 3", rows=True)
        expected = {"checkpoints": _SCHEMA[0], "heads": _SCHEMA[1]}
        if len(rows) != 2 or any(type(name) is not str or name not in expected or sql != expected[name] for name, sql in rows): raise ValueError()

    def _transaction(self, action, write=True, shape=True):
        connection = self._connection
        if (self._closed or self._latched or self._busy or type(connection) is not sqlite3.Connection
                or connection.row_factory is not None or connection.text_factory is not str or connection.in_transaction): raise ValueError()
        self._busy = True
        begun = commit_attempted = False
        try:
            self._sql("BEGIN IMMEDIATE" if write else "BEGIN")
            begun = True
            if shape: self._shape()
            result = action()
            if not connection.in_transaction: raise ValueError()
            commit_attempted = True
            connection.commit()
            if connection.in_transaction: raise ValueError()
            return result
        except BaseException:
            if commit_attempted: self._latched = True
            if begun:
                try:
                    if connection.in_transaction: connection.rollback()
                    else: self._latched = True
                    if connection.in_transaction: self._latched = True
                except BaseException: self._latched = True
            raise
        finally: self._busy = False

    def _initialize(self):
        def initialize():
            rows = self._sql("SELECT name FROM sqlite_master WHERE name NOT GLOB 'sqlite_*' LIMIT 3", rows=True)
            app, version = self._scalar("PRAGMA application_id"), self._scalar("PRAGMA user_version")
            if not rows and app == 0 and version == 0:
                for statement in _SCHEMA: self._sql(statement)
                self._sql("PRAGMA application_id=" + str(_APP_ID))
                self._sql("PRAGMA user_version=1")
            self._shape()
            page_size = self._scalar("PRAGMA page_size")
            _integer(page_size, 512, 65536)
            pages = MAX_DATABASE_BYTES // page_size
            if self._scalar("PRAGMA page_count") > pages: raise ValueError()
            if self._scalar("PRAGMA max_page_count=" + str(pages)) != pages: raise ValueError()
            self._sql("PRAGMA busy_timeout=0")
        self._transaction(initialize, shape=False)
        self._connection.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, MAX_BODY_BYTES + MAX_ENVELOPE_BYTES + 4096)
        self._connection.setlimit(sqlite3.SQLITE_LIMIT_SQL_LENGTH, 16384)
        self._connection.setlimit(sqlite3.SQLITE_LIMIT_VARIABLE_NUMBER, 32)

    def _load(self, checkpoint_id):
        rows = self._sql("SELECT checkpoint_id,operation_id,generation,consumed,envelope_sha256,envelope,body FROM checkpoints WHERE checkpoint_id=?", (str(checkpoint_id),), rows=True)
        if len(rows) != 1: raise ValueError()
        key, operation, generation, consumed, envelope_hash, envelope, body = rows[0]
        if (type(body) is not bytes or not 1 <= len(body) <= MAX_BODY_BYTES
                or type(envelope) is not bytes or len(envelope) > MAX_ENVELOPE_BYTES
                or _digest(envelope_hash) != _hash(envelope) or type(consumed) is not int or consumed not in (0, 1)): raise ValueError()
        receipt, digest = _decode(envelope)
        if (key != str(receipt.checkpoint_id) or operation != str(receipt.operation_id)
                or type(generation) is not int or generation != receipt.generation
                or _hash(body) != receipt.state_sha256): raise ValueError()
        return receipt, _query(receipt, digest), body, envelope_hash, consumed

    def _head(self, operation_id):
        rows = self._sql("SELECT checkpoint_id,generation FROM heads WHERE operation_id=?", (str(operation_id),), rows=True)
        if len(rows) != 1: raise ValueError()
        key, generation = rows[0]
        loaded = self._load(_wire_id(key))
        if loaded[0].operation_id != operation_id or type(generation) is not int or generation != loaded[0].generation: raise ValueError()
        return loaded

    def record_settled(self, receipt, body):
        def record():
            saved, digest, envelope = _encode(receipt)
            if type(body) is not bytes or not 1 <= len(body) <= MAX_BODY_BYTES or _hash(body) != saved.state_sha256: raise ValueError()
            def write():
                count, size = self._sql("SELECT count(*),coalesce(sum(length(body)),0) FROM checkpoints", rows=True)[0]
                if count >= MAX_ROWS or size + len(body) > MAX_TOTAL_BODY_BYTES: raise ValueError()
                heads = self._sql("SELECT checkpoint_id FROM heads WHERE operation_id=?", (str(saved.operation_id),), rows=True)
                if not heads:
                    if saved.generation != 1 or self._scalar("SELECT count(*) FROM heads") >= MAX_SESSIONS: raise ValueError()
                else:
                    old = self._head(saved.operation_id)[0]
                    if (saved.generation != old.generation + 1 or saved.binding_sha256 != old.binding_sha256
                            or saved.step <= old.step): raise ValueError()
                    for name in _USAGE_FIELDS:
                        if name not in ("input_tokens", "output_tokens", "cost") and getattr(saved.usage, name) < getattr(old.usage, name): raise ValueError()
                self._sql("INSERT INTO checkpoints VALUES(?,?,?,?,?,?,?)", (str(saved.checkpoint_id), str(saved.operation_id), saved.generation, 0, _hash(envelope), envelope, body))
                self._sql("INSERT INTO heads VALUES(?,?,?) ON CONFLICT(operation_id) DO UPDATE SET checkpoint_id=excluded.checkpoint_id,generation=excluded.generation", (str(saved.operation_id), str(saved.checkpoint_id), saved.generation))
                return self._load(saved.checkpoint_id)[1]
            return self._transaction(write)
        return _safe(record)

    def observe(self, query):
        def observe():
            requested = _admit_query(query)
            def read():
                receipt, actual, body, digest, consumed = self._load(requested.checkpoint_id)
                if actual != requested or consumed: raise ValueError()
                head = self._head(actual.operation_id)[0]
                return AppCheckpointObservation(actual, _id(head.checkpoint_id), head.generation, "settled", 0, 0, False)
            return self._transaction(read, write=False)
        return _safe(observe)

    def consume(self, query, *, current_authority):
        def consume():
            requested = _admit_query(query)
            if not callable(current_authority): raise ValueError()
            def write():
                receipt, actual, body, envelope_hash, consumed = self._load(requested.checkpoint_id)
                head = self._head(requested.operation_id)[1]
                if consumed or actual != requested or head != actual: raise ValueError()
                if current_authority(_admit_query(actual)) is not True: raise ValueError()
                if not self._connection.in_transaction: raise ValueError()
                # Reassess persisted bytes/head after the authority callback;
                # never release a selector echo or state read before mutation.
                reloaded = self._load(actual.checkpoint_id)
                if reloaded[1] != actual or reloaded[4] or self._head(actual.operation_id)[1] != actual: raise ValueError()
                changed = self._sql("UPDATE checkpoints SET consumed=1 WHERE checkpoint_id=? AND operation_id=? AND generation=? AND consumed=0", (str(actual.checkpoint_id), str(actual.operation_id), actual.generation))
                if changed != 1: raise ValueError()
                return ConsumedSyntheticState(reloaded[1], reloaded[2], reloaded[3])
            return self._transaction(write)
        return _safe(consume)

    def close(self):
        if self._busy: raise CheckpointStoreError()
        self._closed = True  # Connection/file ownership stays with the caller.

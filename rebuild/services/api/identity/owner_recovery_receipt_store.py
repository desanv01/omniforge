"""Default-off metadata-only durable spend port, NOT a local authenticator.

Caller supplies independently verified receipt metadata. No presentation/proof
bytes, credential source, recovery transition, session operation or authority.
"""

from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import threading
import time
from uuid import UUID

from .contracts import _Redacted, _owner, _issuer, _subject, _integer
from .oidc_code_transaction import _text
from .owner_recovery import RecoveryRequest, LocalRecoveryReceipt, _request_key
from .sessions import _moment


_APP_ID = 1330000466
_MARKER = b"OmniForge local recovery pending v1\n"
_META_SQL = "CREATE TABLE receipt_store (singleton INTEGER PRIMARY KEY CHECK(singleton=1), scope BLOB NOT NULL, last_utc REAL NOT NULL)"
_SPEND_SQL = "CREATE TABLE receipt_spends (receipt_id TEXT NOT NULL PRIMARY KEY, digest TEXT NOT NULL UNIQUE, request_id TEXT NOT NULL UNIQUE, metadata BLOB NOT NULL CHECK(length(metadata)<=4096))"


class ReceiptStoreError(ValueError):
    def __init__(self, code):
        codes = {"disabled", "invalid_scope", "scope_mismatch", "unavailable", "uncertain_or_busy", "busy"}
        self.code = code if type(code) is str and code in codes else "unavailable"
        super().__init__("Recovery receipt store refused: " + self.code + ".")


@dataclass(frozen=True, slots=True, repr=False)
class RecoveryReceiptScope(_Redacted):
    owner_principal_id: UUID
    issuer: str
    subject: str
    client_id: str
    revision: int
    epoch: int
    process_generation: UUID
    purpose: str = "prepare_local_owner_recovery"


@dataclass(frozen=True, slots=True, repr=False)
class ReceiptSpendDecision(_Redacted):
    reason: str

    def metadata(self):
        reason = self.reason if type(self.reason) is str and self.reason in {
            "recorded", "invalid_receipt", "expired", "replayed", "capacity", "clock_rejected", "commit_unconfirmed"} else "invalid_receipt"
        return {"status": "spent" if reason == "recorded" else "uncertain" if reason == "commit_unconfirmed" else "rejected",
                "reason_code": reason, "authenticated": False, "authorization_granted": False,
                "requires_independent_local_authenticator": True, "requires_transition_adapter": True}


def _canonical(value):
    raw = json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii")
    if len(raw) > 4096:
        raise ValueError()
    return raw


def _scope(scope):
    if type(scope) is not RecoveryReceiptScope or type(scope.purpose) is not str or scope.purpose != "prepare_local_owner_recovery":
        raise ValueError()
    return (_owner(scope.owner_principal_id), _issuer(scope.issuer), _subject(scope.subject), _text(scope.client_id, 128),
            _integer(scope.revision, 1, 2147483647), _integer(scope.epoch, 0, 9223372036854775807),
            _owner(scope.process_generation), scope.purpose)


class DurableRecoveryReceiptSpend(_Redacted):
    """One explicitly private directory, fixed owned database/guard, no migration.

    Existing unrelated SQLite files are read-only refused. Directory/ACL/local
    filesystem custody is an owner prerequisite, not established by a Path DTO.
    Every call settles its SQLite handle; unknown outcomes retain a durable guard.
    """
    def __init__(self, directory, *, scope, enabled=False, capacity=128, clock=time.time):
        try:
            if type(enabled) is not bool or not isinstance(directory, Path) or not directory.is_absolute() or not callable(clock):
                raise ValueError()
            self._scope = _scope(scope)
            self._capacity = _integer(capacity, 1, 1024)
            self._scope_bytes = _canonical({"format": 1, "scope": list(self._scope), "capacity": self._capacity})
        except Exception:
            raise ReceiptStoreError("invalid_scope") from None
        self._enabled, self._clock, self._latched = enabled, clock, False
        self._directory = directory
        self._path = directory / "owner-recovery-receipts.sqlite3"
        self._guard = directory / "owner-recovery-receipts.pending"
        self._busy = threading.Lock()
        self._directory_identity = self._database_identity = None
        self._handles = {}
        if enabled:
            self._initialize()

    def _paths(self):
        if self._directory.resolve(strict=True) != self._directory:
            raise ReceiptStoreError("unavailable")
        for path in (*reversed(self._directory.parents), self._directory):
            info = path.lstat()
            if not stat.S_ISDIR(info.st_mode) or self._reparse(info):
                raise ReceiptStoreError("unavailable")
        directory = self._directory.lstat()
        identity = self._identity(directory)
        if self._directory_identity is None:
            self._directory_identity = identity
        elif identity != self._directory_identity:
            raise ReceiptStoreError("unavailable")
        for path in (self._path, self._guard):
            try:
                info = path.lstat()
            except FileNotFoundError:
                continue
            self._regular(info)
            if path == self._path and self._database_identity is not None and self._identity(info) != self._database_identity:
                raise ReceiptStoreError("unavailable")

    @staticmethod
    def _reparse(info):
        return stat.S_ISLNK(info.st_mode) or bool(getattr(info, "st_file_attributes", 0) & 0x400)

    @staticmethod
    def _identity(info):
        if type(info.st_ino) is not int or info.st_ino <= 0 or type(info.st_dev) is not int or info.st_dev < 0:
            raise ReceiptStoreError("unavailable")
        return info.st_dev, info.st_ino

    @classmethod
    def _regular(cls, info):
        if not stat.S_ISREG(info.st_mode) or cls._reparse(info) or info.st_nlink != 1:
            raise ReceiptStoreError("unavailable")
        return cls._identity(info)

    def _same_file(self, descriptor):
        self._paths()
        opened = self._regular(os.fstat(descriptor))
        named = self._regular(self._path.lstat())
        if opened != named or self._database_identity is not None and opened != self._database_identity:
            raise ReceiptStoreError("unavailable")
        self._database_identity = opened

    def _guard_acquire(self):
        try:
            descriptor = os.open(self._guard, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            raise ReceiptStoreError("uncertain_or_busy") from None
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(_MARKER)
            stream.flush()
            os.fsync(stream.fileno())

    def _connect(self, *, readonly=False):
        self._paths()
        self._regular(self._path.lstat())  # Reject hardlinks/nonregular/reparse before open/SQLite.
        descriptor = os.open(self._path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0))
        connection = None
        try:
            self._same_file(descriptor)
            connection = sqlite3.connect(self._path.as_uri() + ("?mode=ro" if readonly else "?mode=rw"),
                                         uri=True, timeout=0.25, isolation_level=None)
            self._same_file(descriptor)
            connection.execute("PRAGMA trusted_schema=OFF").close()
            self._same_file(descriptor)
            self._handles[connection] = descriptor
            return connection
        except BaseException:
            try:
                if connection is not None:
                    connection.close()
            finally:
                os.close(descriptor)
            raise

    def _close(self, connection):
        descriptor = self._handles.pop(connection, None)
        try:
            if descriptor is None:
                raise ReceiptStoreError("unavailable")
            self._same_file(descriptor)
        finally:
            try:
                connection.close()
            finally:
                if descriptor is not None:
                    os.close(descriptor)

    def _admit(self, connection):
        self._same_file(self._handles[connection])
        if connection.execute("PRAGMA application_id").fetchone() != (_APP_ID,):
            raise ReceiptStoreError("unavailable")
        found = connection.execute("SELECT type,name,sql FROM sqlite_master WHERE name NOT LIKE 'sqlite_%' ORDER BY name LIMIT 3").fetchall()
        if found != [("table", "receipt_spends", _SPEND_SQL), ("table", "receipt_store", _META_SQL)]:
            raise ReceiptStoreError("unavailable")
        rows = connection.execute("SELECT singleton,typeof(scope),length(scope),last_utc FROM receipt_store LIMIT 2").fetchall()
        if len(rows) != 1 or rows[0][:3] != (1, "blob", len(self._scope_bytes)):
            raise ReceiptStoreError("unavailable")
        if connection.execute("SELECT scope FROM receipt_store WHERE singleton=1").fetchone() != (self._scope_bytes,):
            raise ReceiptStoreError("scope_mismatch")
        return _moment(rows[0][3])

    @staticmethod
    def _durability(connection):
        if connection.execute("PRAGMA journal_mode=DELETE").fetchone() != ("delete",):
            raise ValueError()
        connection.execute("PRAGMA synchronous=FULL").close()
        connection.execute("PRAGMA temp_store=MEMORY").close()
        if connection.execute("PRAGMA synchronous").fetchone() != (2,):
            raise ValueError()

    @staticmethod
    def _commit(connection):
        connection.execute("COMMIT").close()

    def _initialize(self):
        connection = None
        acquired = False
        try:
            self._paths()
            if self._guard.exists():
                raise ReceiptStoreError("uncertain_or_busy")
            if self._path.exists():
                connection = self._connect(readonly=True)
                self._admit(connection)
                return
            self._guard_acquire()
            acquired = True
            descriptor = os.open(self._path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            os.close(descriptor)
            connection = self._connect()
            self._durability(connection)
            connection.execute("BEGIN IMMEDIATE").close()
            connection.execute("PRAGMA application_id=" + str(_APP_ID)).close()
            connection.execute(_META_SQL).close()
            connection.execute(_SPEND_SQL).close()
            connection.execute("INSERT INTO receipt_store VALUES(1,?,0)", (self._scope_bytes,)).close()
            self._commit(connection)
            self._close(connection)
            connection = None
            self._guard.unlink()
            acquired = False
        except ReceiptStoreError:
            if acquired:
                self._latched = True
            raise
        except (Exception, KeyboardInterrupt):
            self._latched = True
            raise ReceiptStoreError("uncertain_or_busy" if acquired else "unavailable") from None
        finally:
            if connection is not None:
                try:
                    self._close(connection)
                except Exception:
                    self._latched = True
                    raise ReceiptStoreError("uncertain_or_busy" if acquired else "unavailable") from None

    def _metadata(self, receipt, expected_request):
        if type(receipt) is not LocalRecoveryReceipt or type(expected_request) is not RecoveryRequest:
            raise ValueError()
        expected = _request_key(expected_request)
        actual = _request_key(receipt.request)
        context = (expected[2], expected[3], expected[4], expected[5], expected[6], expected[7], expected[1], expected[10])
        if actual != expected or context != self._scope or not 0 < expected[9] - expected[8] <= 120:
            raise ValueError()
        receipt_id = UUID(int=_owner(receipt.receipt_id)).hex
        digest = receipt.presentation_digest
        if type(digest) is not str or re.fullmatch(r"[0-9a-f]{64}", digest) is None:
            raise ValueError()
        issued, expires = _moment(receipt.issued_at_utc), _moment(receipt.expires_at_utc)
        if not expected[8] <= issued < expires <= expected[9]:
            raise ValueError()
        raw = _canonical({"format": 1, "request": list(expected[:8]) + [expected[8].hex(), expected[9].hex(), expected[10]],
                          "receipt_id": receipt_id, "presentation_digest": digest,
                          "issued_utc": issued.hex(), "expires_utc": expires.hex()})
        return receipt_id, digest, UUID(int=expected[0]).hex, raw, issued, expires

    def spend(self, receipt, *, expected_request):
        if not self._enabled:
            raise ReceiptStoreError("disabled")
        if self._latched:
            raise ReceiptStoreError("uncertain_or_busy")
        if not self._busy.acquire(blocking=False):
            raise ReceiptStoreError("busy")
        connection = None
        acquired = False
        try:
            try:
                receipt_id, digest, request_id, raw, issued, expires = self._metadata(receipt, expected_request)
            except Exception:
                return ReceiptSpendDecision("invalid_receipt")
            try:
                now = _moment(self._clock())
            except Exception:
                return ReceiptSpendDecision("clock_rejected")
            if not issued <= now < expires:
                return ReceiptSpendDecision("expired")
            self._paths()
            self._guard_acquire()
            acquired = True
            connection = self._connect(readonly=True)
            self._admit(connection)
            self._close(connection)
            connection = self._connect()
            self._durability(connection)
            connection.execute("BEGIN IMMEDIATE").close()
            last_utc = self._admit(connection)
            current = _moment(self._clock())
            if current < now or current < last_utc:
                decision = ReceiptSpendDecision("clock_rejected")
            elif current >= expires:
                decision = ReceiptSpendDecision("expired")
            elif connection.execute("SELECT 1 FROM receipt_spends WHERE receipt_id=? OR digest=? OR request_id=? LIMIT 1",
                                    (receipt_id, digest, request_id)).fetchone() is not None:
                decision = ReceiptSpendDecision("replayed")
            elif connection.execute("SELECT count(*) FROM receipt_spends").fetchone()[0] >= self._capacity:
                decision = ReceiptSpendDecision("capacity")
            else:
                connection.execute("INSERT INTO receipt_spends VALUES(?,?,?,?)", (receipt_id, digest, request_id, raw)).close()
                connection.execute("UPDATE receipt_store SET last_utc=? WHERE singleton=1", (current,)).close()
                self._commit(connection)
                settled = _moment(self._clock())
                if not current <= settled < expires:
                    raise ValueError()
                decision = ReceiptSpendDecision("recorded")
            if connection.in_transaction:
                connection.execute("ROLLBACK").close()
            self._close(connection)
            connection = None
            self._guard.unlink()
            acquired = False
            return decision
        except ReceiptStoreError:
            if acquired:
                self._latched = True
                return ReceiptSpendDecision("commit_unconfirmed")
            raise
        except (Exception, KeyboardInterrupt):
            self._latched = True
            return ReceiptSpendDecision("commit_unconfirmed")
        finally:
            if connection is not None:
                try:
                    self._close(connection)
                except Exception:
                    self._latched = True
            self._busy.release()

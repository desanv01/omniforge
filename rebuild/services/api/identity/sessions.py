"""Offline presented-session lifecycle, NOT a login issuer or app authenticator.

Actual verified identity/issuance adapters do not exist here. Every result keeps
authenticated=False. Injected ports must never originate from claims or headers.
"""

import base64
from dataclasses import dataclass
import hashlib
import math
import re
import threading
import time
from typing import Literal, Protocol
from uuid import UUID, uuid4

from .contracts import (
    OwnerBindingSnapshot, OwnerIdentityPolicy, _Redacted, _binding_key, _integer,
    _issuer, _owner, _policy_key, _subject,
)


class SessionContractError(ValueError):
    def __init__(self):
        super().__init__("Supply explicit bounded owner-session ports and snapshots.")


@dataclass(frozen=True, slots=True, repr=False)
class SessionLimits(_Redacted):
    count: int = 2
    absolute_seconds: int = 300
    idle_seconds: int = 120


@dataclass(frozen=True, slots=True, repr=False)
class SessionScope(_Redacted):
    case_id: UUID
    operation: Literal["read", "write", "stream"]


@dataclass(frozen=True, slots=True, repr=False)
class PresentedSessionSnapshot(_Redacted):
    """Claimed trusted verifier output for an ALREADY ISSUED presented session."""
    session_id: UUID
    token_digest: str
    process_generation: UUID
    owner_principal_id: UUID
    issuer: str
    subject: str
    binding_revision: int
    binding_epoch: int
    issued_at: float
    last_seen_at: float


@dataclass(frozen=True, slots=True, repr=False)
class FreshSessionAuthority(_Redacted):
    session: PresentedSessionSnapshot
    scope: SessionScope
    binding_state: Literal["active", "revoked"]
    grant_state: Literal["allowed", "denied"]


class PresentedSessionVerifier(Protocol):
    def verify_presented(self, *, token_digest: str, process_generation: UUID) -> PresentedSessionSnapshot | None: ...


class CurrentSessionAuthority(Protocol):
    def load_current(self, *, session: PresentedSessionSnapshot, scope: SessionScope) -> FreshSessionAuthority | None: ...


_REASONS = frozenset({
    "disabled", "invalid_presentation", "unknown_session", "invalid_verification",
    "verifier_unavailable", "wrong_generation", "binding_changed", "binding_revoked",
    "revoked", "expired", "idle_expired", "capacity", "authority_unavailable",
    "invalid_authority", "grant_denied", "clock_invalid", "invalid_scope",
    "ports_matched_requires_adapter_proof",
})


@dataclass(frozen=True, slots=True, repr=False)
class SessionDecision(_Redacted):
    reason_code: str

    def metadata(self):
        code = self.reason_code
        if type(code) is not str or code not in _REASONS:
            code = "invalid_verification"
        return {"schema_version": 1,
                "status": "matched" if code == "ports_matched_requires_adapter_proof" else "disabled" if code == "disabled" else "denied",
                "reason_code": code, "authenticated": False,
                "provenance": "unverified adapters; presented-session seam only"}


@dataclass(frozen=True, slots=True, repr=False)
class _Record(_Redacted):
    key: tuple
    issued_at: float
    last_seen_at: float
    blocked: str | None = None


def _moment(value):
    if type(value) not in (int, float) or not math.isfinite(value) or not 0 <= value <= 1e12:
        raise SessionContractError()
    return float(value)


def _scope(scope):
    if type(scope) is not SessionScope or type(scope.operation) is not str or scope.operation not in ("read", "write", "stream"):
        raise SessionContractError()
    return (_owner(scope.case_id), scope.operation)


def _key(value):
    if (type(value) is not PresentedSessionSnapshot or type(value.token_digest) is not str
            or re.fullmatch(r"[0-9a-f]{64}", value.token_digest) is None):
        raise SessionContractError()
    return (_owner(value.session_id), value.token_digest, _owner(value.process_generation),
            _owner(value.owner_principal_id), _issuer(value.issuer), _subject(value.subject),
            _integer(value.binding_revision, 1, 2147483647),
            _integer(value.binding_epoch, 0, 9223372036854775807))


def _detached(key, issued, last_seen):
    return PresentedSessionSnapshot(UUID(int=key[0]), key[1], UUID(int=key[2]),
        UUID(int=key[3]), key[4], key[5], key[6], key[7], issued, last_seen)


def _digest(presented):
    if type(presented) is not str or re.fullmatch(r"[A-Za-z0-9_-]{43}", presented) is None:
        raise SessionContractError()
    decoded = base64.b64decode(presented + "=", altchars=b"-_", validate=True)
    if len(decoded) != 32 or base64.urlsafe_b64encode(decoded).rstrip(b"=").decode("ascii") != presented:
        raise SessionContractError()
    return hashlib.sha256(presented.encode("ascii")).hexdigest()


class OwnerSessionLifecycle(_Redacted):
    """Bounded local cache for port-verified PRESENTATIONS; no issue/login method.

    Default policy remains disabled. Ports are required explicitly, not defaults.
    Accepted snapshots cannot be mounted as application auth without real adapters.
    """

    def __init__(self, *, policy: OwnerIdentityPolicy, binding: OwnerBindingSnapshot,
                 verifier: PresentedSessionVerifier, freshness: CurrentSessionAuthority,
                 limits: SessionLimits = SessionLimits(), clock=time.monotonic):
        try:
            self._policy, self._binding = _policy_key(policy), _binding_key(binding)
            if (self._binding[0:2] != self._policy[0:2]
                    or self._binding[3:5] != self._policy[2:4] or type(limits) is not SessionLimits):
                raise SessionContractError()
            self._count = _integer(limits.count, 1, 2)
            self._absolute = _integer(limits.absolute_seconds, 1, 300)
            self._idle = _integer(limits.idle_seconds, 1, min(120, self._absolute))
        except Exception:
            raise SessionContractError() from None
        self._generation = uuid4().int
        self._verifier, self._freshness, self._clock = verifier, freshness, clock
        self._records = {}
        self._last_clock = None
        self._lock = threading.RLock()

    @property
    def process_generation(self):
        return UUID(int=self._generation)

    def _now(self):
        now = _moment(self._clock())
        if self._last_clock is not None and now < self._last_clock:
            raise SessionContractError()
        self._last_clock = now
        return now

    def _expiry(self, record, now):
        if now >= record.issued_at + self._absolute:
            return "expired"
        if record.blocked:
            return record.blocked
        if now >= record.last_seen_at + self._idle:
            return "idle_expired"
        return None

    def check(self, presented, *, scope: SessionScope) -> SessionDecision:
        with self._lock:
            if not self._policy[-1]:
                return SessionDecision("disabled")
            if self._binding[-1] != "active":
                return SessionDecision("binding_revoked")
            try:
                digest = _digest(presented)
            except Exception:
                return SessionDecision("invalid_presentation")
            try:
                scoped = _scope(scope)
            except Exception:
                return SessionDecision("invalid_scope")
            try:
                now = self._now()
            except (Exception, KeyboardInterrupt):
                return SessionDecision("clock_invalid")
            # Absolute-expired records may be dropped: their original snapshots
            # still fail TTL. Idle/revoked tombstones occupy bounded slots until then.
            self._records = {key: value for key, value in self._records.items()
                             if now < value.issued_at + self._absolute}
            record = self._records.get(digest)
            if record and (reason := self._expiry(record, now)):
                self._records[digest] = _Record(record.key, record.issued_at, record.last_seen_at, reason)
                return SessionDecision(reason)
            try:
                verified = self._verifier.verify_presented(token_digest=digest, process_generation=self.process_generation)
            except (Exception, KeyboardInterrupt):
                return SessionDecision("verifier_unavailable")
            if verified is None:
                return SessionDecision("unknown_session")
            try:
                key = _key(verified)
                issued, seen = _moment(verified.issued_at), _moment(verified.last_seen_at)
                now = self._now()
                # The verifier may reenter this lifecycle and admit/revoke the
                # same digest. Its current record supersedes pre-callback absence.
                record = self._records.get(digest)
                if record and (reason := self._expiry(record, now)):
                    self._records[digest] = _Record(record.key, record.issued_at, record.last_seen_at, reason)
                    return SessionDecision(reason)
                if key[1] != digest:
                    return SessionDecision("invalid_verification")
                if key[2] != self._generation:
                    return SessionDecision("wrong_generation")
                if key[3:] != self._binding[:5]:
                    if record is not None:
                        self._records[digest] = _Record(record.key, record.issued_at, record.last_seen_at, "binding_changed")
                    return SessionDecision("binding_changed")
                if not issued <= seen <= now:
                    return SessionDecision("invalid_verification")
                if record is None:
                    if len(self._records) >= self._count:
                        return SessionDecision("capacity")
                    record = _Record(key, issued, seen)
                    self._records[digest] = record
                elif key != record.key or issued != record.issued_at:
                    self._records[digest] = _Record(record.key, record.issued_at, record.last_seen_at, "revoked")
                    return SessionDecision("invalid_verification")
                if reason := self._expiry(record, now):
                    self._records[digest] = _Record(record.key, record.issued_at, record.last_seen_at, reason)
                    return SessionDecision(reason)
            except (Exception, KeyboardInterrupt):
                return SessionDecision("invalid_verification")
            try:
                current = self._freshness.load_current(
                    session=_detached(key, issued, record.last_seen_at),
                    scope=SessionScope(UUID(int=scoped[0]), scoped[1]))
            except (Exception, KeyboardInterrupt):
                return SessionDecision("authority_unavailable")
            try:
                if (type(current) is not FreshSessionAuthority
                        or _scope(current.scope) != scoped or _scope(scope) != scoped
                        or type(current.binding_state) is not str or current.binding_state not in ("active", "revoked")
                        or type(current.grant_state) is not str or current.grant_state not in ("allowed", "denied")):
                    return SessionDecision("invalid_authority")
                if _key(current.session) != key:
                    self._records[digest] = _Record(key, issued, record.last_seen_at, "binding_changed")
                    return SessionDecision("binding_changed")
                now = self._now()
                # A reentrant callback may revoke this record. Never overwrite it
                # with the pre-callback cached copy and revive the session.
                latest = self._records.get(digest)
                if latest is None or latest.key != key:
                    return SessionDecision("revoked")
                if reason := self._expiry(latest, now):
                    self._records[digest] = _Record(key, issued, latest.last_seen_at, reason)
                    return SessionDecision(reason)
                if current.binding_state == "revoked":
                    self._records[digest] = _Record(key, issued, latest.last_seen_at, "revoked")
                    return SessionDecision("binding_revoked")
                if current.grant_state == "denied":
                    return SessionDecision("grant_denied")
                self._records[digest] = _Record(key, issued, now)
                return SessionDecision("ports_matched_requires_adapter_proof")
            except (Exception, KeyboardInterrupt):
                return SessionDecision("invalid_authority")

    def revoke(self, presented):
        """Explicit local invalidation of a known tracked presentation only."""
        with self._lock:
            try:
                digest = _digest(presented)
            except Exception:
                return False
            record = self._records.get(digest)
            if record is None:
                return False
            self._records[digest] = _Record(record.key, record.issued_at, record.last_seen_at, "revoked")
            return True

    def snapshot(self):
        with self._lock:
            return {"tracked": len(self._records), "blocked": sum(record.blocked is not None for record in self._records.values()),
                    "capacity": self._count, "authenticated": False}

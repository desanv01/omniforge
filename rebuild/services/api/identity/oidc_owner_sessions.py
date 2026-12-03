"""Default-off verified-exchange issuance; no route/default auth or provisioning.

Crypto is owned by the existing exact CodeExchange. Current policy/binding ports
still need real persisted adapters; lifecycle decisions stay authenticated=False.
"""

import base64
from dataclasses import dataclass, replace
import re
import secrets
import threading
import time
from typing import Protocol
from uuid import UUID, uuid4

from .contracts import OwnerIdentityPolicy, OwnerBindingSnapshot, _Redacted, _policy_key, _binding_key, _subject
from .oidc_code_exchange import CodeExchange
from .oidc_code_transaction import CodeCallback, _text
from .oidc_id_token import VerifiedIDTokenFacts
from .sessions import OwnerSessionLifecycle, PresentedSessionSnapshot, SessionLimits, _digest, _integer, _moment


class OwnerSessionIssueError(ValueError):
    def __init__(self, code):
        codes = {"disabled", "invalid_policy", "unattached", "busy", "capacity", "callback_rejected",
                 "authority_rejected", "clock_invalid", "expired", "revoked", "entropy_unavailable"}
        self.code = code if type(code) is str and code in codes else "callback_rejected"
        super().__init__("Owner session issuance rejected: " + self.code + ".")


@dataclass(frozen=True, slots=True, repr=False)
class OwnerSessionIssuePolicy(_Redacted):
    owner: OwnerIdentityPolicy
    subject: str
    client_id: str
    enabled: bool = False
    limits: SessionLimits = SessionLimits()


class CurrentOwnerPolicy(Protocol):
    def load_current(self) -> OwnerIdentityPolicy:
        """Independently load current persisted single-existing-owner policy."""
        ...


class PersistedOwnerBinding(Protocol):
    def load_current(self, *, owner_principal_id: UUID) -> OwnerBindingSnapshot:
        """Load an existing exact persisted mapping; never enroll/create it."""
        ...


@dataclass(frozen=True, slots=True, repr=False)
class IssuedOwnerSession(_Redacted):
    presentation: str
    session_id: UUID
    expires_at_utc: float

    def metadata(self):
        return {"authenticated": False, "requires_lifecycle_and_app_adapters": True}


@dataclass(frozen=True, slots=True, repr=False)
class _IssuedRecord(_Redacted):
    snapshot: PresentedSessionSnapshot
    expires_at_utc: float
    deadline_mono: float
    revoked: bool = False


class OwnerSessionIssuer(_Redacted):
    """One bounded registry plus exact PresentedSessionVerifier implementation.

    attach_lifecycle binds once to its actual process generation/clock. No facts,
    claims, observation or verification Boolean are accepted by issue_callback.
    """
    def __init__(self, policy, *, exchange, current_policy, persisted_binding,
                 monotonic_clock=time.monotonic, utc_clock=time.time):
        try:
            if (type(policy) is not OwnerSessionIssuePolicy or type(policy.enabled) is not bool
                    or type(policy.limits) is not SessionLimits or type(exchange) is not CodeExchange
                    or not callable(monotonic_clock) or not callable(utc_clock)):
                raise ValueError()
            self._owner = _policy_key(policy.owner)
            self._binding = (self._owner[0], self._owner[1], _subject(policy.subject), *self._owner[2:4], "active")
            self._client = _text(policy.client_id, 128)
            if exchange._binding[:2] != (self._owner[1], self._client):
                raise ValueError()
            self._count = _integer(policy.limits.count, 1, 2)
            self._absolute = _integer(policy.limits.absolute_seconds, 1, 300)
            self._idle = _integer(policy.limits.idle_seconds, 1, min(120, self._absolute))
            self._enabled = policy.enabled and self._owner[-1]
        except Exception:
            raise OwnerSessionIssueError("invalid_policy") from None
        self._exchange, self._current_policy, self._persisted_binding = exchange, current_policy, persisted_binding
        self._mono_clock, self._utc_clock = monotonic_clock, utc_clock
        self._lifecycle, self._generation = None, None
        self._records, self._pending, self._epoch = {}, False, 0
        self._last_mono = self._last_utc = self._offset = None
        self._lock = threading.RLock()

    def attach_lifecycle(self, lifecycle):
        with self._lock:
            if (type(lifecycle) is not OwnerSessionLifecycle or lifecycle._verifier is not self
                    or lifecycle._policy != self._owner or lifecycle._binding != self._binding
                    or lifecycle._clock is not self._mono_clock
                    or (lifecycle._count, lifecycle._absolute, lifecycle._idle) != (self._count, self._absolute, self._idle)
                    or self._lifecycle is not None and self._lifecycle is not lifecycle):
                raise OwnerSessionIssueError("invalid_policy")
            generation = lifecycle.process_generation
            if type(generation) is not UUID or not generation.int:
                raise OwnerSessionIssueError("invalid_policy")
            if self._generation is not None and generation != self._generation:
                raise OwnerSessionIssueError("invalid_policy")
            self._lifecycle, self._generation = lifecycle, generation

    def _sample(self):
        try:
            before = _moment(self._mono_clock())
            utc = _moment(self._utc_clock())
            mono = _moment(self._mono_clock())
            with self._lock:
                if (mono < before or mono - before > 1
                        or self._last_mono is not None and mono < self._last_mono
                        or self._last_utc is not None and utc < self._last_utc):
                    raise ValueError()
                offset = utc - before
                if self._offset is None:
                    self._offset = offset
                elif abs(offset - self._offset) > 1:
                    raise ValueError()
                self._last_mono, self._last_utc = mono, utc
                return mono, utc, self._offset
        except (Exception, KeyboardInterrupt):
            self.revoke_all()
            raise OwnerSessionIssueError("clock_invalid") from None

    def _authorities(self):
        try:
            # Detach each observation immediately. The binding callback may
            # block/reenter and replace policy without changing our local epoch.
            policy = _policy_key(self._current_policy.load_current())
            binding = _binding_key(self._persisted_binding.load_current(owner_principal_id=UUID(int=self._owner[0])))
            current_policy = _policy_key(self._current_policy.load_current())
            if policy != self._owner or binding != self._binding or current_policy != self._owner:
                raise ValueError()
        except (Exception, KeyboardInterrupt):
            self.revoke_all()
            raise OwnerSessionIssueError("authority_rejected") from None

    def _attached(self):
        return self._lifecycle is not None and self._lifecycle.process_generation == self._generation

    def _prune(self, mono, utc):
        self._records = {key: value for key, value in self._records.items()
                         if mono < value.deadline_mono and utc < value.expires_at_utc}

    def issue_callback(self, callback, *, browser_binding):
        with self._lock:
            if not self._enabled:
                raise OwnerSessionIssueError("disabled")
            if not self._attached():
                raise OwnerSessionIssueError("unattached")
            if self._pending:
                raise OwnerSessionIssueError("busy")
            if type(callback) is not CodeCallback:
                raise OwnerSessionIssueError("callback_rejected")
            self._pending = True
            epoch = self._epoch
        try:
            mono, utc, _offset = self._sample()
            with self._lock:
                self._prune(mono, utc)
                if len(self._records) >= self._count:
                    raise OwnerSessionIssueError("capacity")
            self._authorities()
            try:
                # Invoke the exact implementation, never a caller-provided facts/port flag.
                facts = CodeExchange.exchange(self._exchange, callback, browser_binding=browser_binding)
                if (type(facts) is not VerifiedIDTokenFacts or facts.issuer != self._owner[1]
                        or facts.subject != self._binding[2] or facts.audience != self._client):
                    raise ValueError()
                issued = _integer(facts.issued_at, 0, 9007199254740991)
                expires = _integer(facts.expires_at, 0, 9007199254740991)
                if not issued < expires:
                    raise ValueError()
            except (Exception, KeyboardInterrupt):
                raise OwnerSessionIssueError("callback_rejected") from None
            self._authorities()  # Independently reload after the actual exchange.
            mono, utc, offset = self._sample()
            deadline_utc = min(expires, issued + self._absolute)
            issued_mono, deadline_mono = issued - offset, deadline_utc - offset
            if not 0 <= issued_mono <= mono or not issued <= utc < deadline_utc or mono >= deadline_mono:
                raise OwnerSessionIssueError("expired")
            try:
                raw = secrets.token_bytes(32)
                if type(raw) is not bytes or len(raw) != 32:
                    raise ValueError()
                presentation = base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")
                digest = _digest(presentation)
                session_id = uuid4()
                if type(session_id) is not UUID or not session_id.int:
                    raise ValueError()
            except Exception:
                raise OwnerSessionIssueError("entropy_unavailable") from None
            # Clock/entropy/authority ports may reenter and revoke. Nothing has
            # been published, and no stale reservation may overwrite revocation.
            self._authorities()
            mono, utc, _offset = self._sample()
            with self._lock:
                if epoch != self._epoch or not self._attached():
                    raise OwnerSessionIssueError("revoked")
                if mono >= deadline_mono or utc >= deadline_utc:
                    raise OwnerSessionIssueError("expired")
                if digest in self._records or any(value.snapshot.session_id == session_id for value in self._records.values()):
                    raise OwnerSessionIssueError("entropy_unavailable")
                if len(self._records) >= self._count:
                    raise OwnerSessionIssueError("capacity")
                snapshot = PresentedSessionSnapshot(session_id, digest, self._generation, UUID(int=self._owner[0]),
                    self._binding[1], self._binding[2], self._binding[3], self._binding[4], issued_mono, mono)
                self._records[digest] = _IssuedRecord(snapshot, float(deadline_utc), deadline_mono)
            return IssuedOwnerSession(presentation, session_id, float(deadline_utc))
        finally:
            with self._lock:
                self._pending = False

    def verify_presented(self, *, token_digest, process_generation):
        if (not self._enabled or type(token_digest) is not str or re.fullmatch(r"[0-9a-f]{64}", token_digest) is None
                or type(process_generation) is not UUID):
            return None
        try:
            with self._lock:
                if not self._attached() or process_generation != self._generation:
                    return None
                record, epoch = self._records.get(token_digest), self._epoch
                if record is None or record.revoked:
                    return None
            mono, utc, _offset = self._sample()
            self._authorities()
            mono, utc, _offset = self._sample()
            with self._lock:
                latest = self._records.get(token_digest)
                if (latest is not record or self._epoch != epoch or record.revoked or not self._attached()
                        or mono >= record.deadline_mono or utc >= record.expires_at_utc):
                    return None
                # Lifecycle alone advances idle time after its fresh grant check.
                return replace(record.snapshot)
        except (Exception, KeyboardInterrupt):
            return None

    def logout(self, presentation):
        try:
            digest = _digest(presentation)
        except Exception:
            return False
        with self._lock:
            record = self._records.get(digest)
            if record is None:
                return False
            self._records[digest] = replace(record, revoked=True)
            self._epoch += 1
            lifecycle = self._lifecycle
        if lifecycle is not None:
            lifecycle.revoke(presentation)
        return True

    def revoke_all(self):
        with self._lock:
            self._epoch += 1
            self._records = {key: replace(value, revoked=True) for key, value in self._records.items()}

    def snapshot(self):
        with self._lock:
            return {"tracked": len(self._records), "revoked": sum(value.revoked for value in self._records.values()),
                    "capacity": self._count, "pending": self._pending, "authenticated": False}

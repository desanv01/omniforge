"""Default-off local recovery receipt boundary, never authentication or issuance.

No OS authenticator/receipt signer or persisted recovery writer is supplied. The
trusted verifier must independently authenticate the local actor and atomically
consume its receipt. Port observations alone are unverified at this pure layer.
"""

from dataclasses import dataclass, replace
import threading
import time
from typing import Protocol
from uuid import UUID, uuid4

from .contracts import OwnerIdentityPolicy, OwnerBindingSnapshot, _Redacted, _policy_key, _binding_key, _owner, _integer, _issuer, _subject
from .oidc_owner_sessions import OwnerSessionIssuer
from .sessions import _digest, _moment
from .oidc_code_transaction import _text


class OwnerRecoveryError(ValueError):
    def __init__(self, code):
        allowed = {"disabled", "invalid_policy", "capacity", "clock_invalid", "invalid_request"}
        self.code = code if type(code) is str and code in allowed else "invalid_request"
        super().__init__("Owner recovery refused: " + self.code + ".")


@dataclass(frozen=True, slots=True, repr=False)
class OwnerRecoveryPolicy(_Redacted):
    owner: OwnerIdentityPolicy
    binding: OwnerBindingSnapshot
    client_id: str
    enabled: bool = False
    ttl_seconds: int = 120
    count: int = 4


@dataclass(frozen=True, slots=True, repr=False)
class RecoveryRequest(_Redacted):
    request_id: UUID
    process_generation: UUID
    owner_principal_id: UUID
    issuer: str
    subject: str
    client_id: str
    revision: int
    epoch: int
    issued_at_utc: float
    expires_at_utc: float
    purpose: str = "prepare_local_owner_recovery"


@dataclass(frozen=True, slots=True, repr=False)
class LocalRecoveryReceipt(_Redacted):
    """Claimed trusted authenticator output; constructing a DTO proves nothing."""
    receipt_id: UUID
    presentation_digest: str
    request: RecoveryRequest
    issued_at_utc: float
    expires_at_utc: float


class LocalRecoveryVerifier(Protocol):
    def verify_local_and_consume(self, *, presentation: str, request: RecoveryRequest) -> LocalRecoveryReceipt | None:
        """Missing reviewed OS/app adapter: independently authenticate local actor,
        authorize this exact recovery purpose/scope, verify and atomically spend
        its private receipt. Never derive approval from headers/claims/Boolean.
        Must retain receipt replay custody across its own persistence/restart.
        """
        ...


_STATES = frozenset({"pending", "verifying", "consumed", "cancelled", "failed", "expired", "rejected"})
_REASONS = frozenset({"started", "verification_started", "receipt_consumed_requires_transition_adapter",
    "cancelled", "cancelled_after_invalidation", "expired", "unknown_request", "receipt_replayed",
    "invalid_receipt", "verifier_unavailable", "authority_changed", "invalidation_failed", "clock_invalid"})


@dataclass(frozen=True, slots=True, repr=False)
class RecoveryDecision(_Redacted):
    state: str
    reason: str
    sessions_invalidated: bool = False

    def metadata(self):
        state = self.state if type(self.state) is str and self.state in _STATES else "rejected"
        reason = self.reason if type(self.reason) is str and self.reason in _REASONS else "invalid_receipt"
        return {"state": state, "reason_code": reason, "sessions_invalidated": self.sessions_invalidated is True,
                "authenticated": False, "authorization_granted": False,
                "requires_reviewed_local_authenticator": True, "requires_transition_adapter": True,
                "provenance": "unverified local-authenticator/current-state ports; no issuance"}


@dataclass(frozen=True, slots=True, repr=False)
class _Record(_Redacted):
    request: RecoveryRequest
    deadline_mono: float
    events: tuple[RecoveryDecision, ...]
    receipt_digest: str | None = None
    receipt_id: UUID | None = None


def _request_key(request):
    if (type(request) is not RecoveryRequest or type(request.purpose) is not str
            or request.purpose != "prepare_local_owner_recovery"):
        raise ValueError()
    return (_owner(request.request_id), _owner(request.process_generation), _owner(request.owner_principal_id),
            _issuer(request.issuer), _subject(request.subject), _text(request.client_id, 128),
            _integer(request.revision, 1, 2147483647), _integer(request.epoch, 0, 9223372036854775807),
            _moment(request.issued_at_utc), _moment(request.expires_at_utc), request.purpose)


class OwnerRecovery(_Redacted):
    def __init__(self, policy, *, current_policy, persisted_binding, verifier, sessions,
                 monotonic_clock=time.monotonic, utc_clock=time.time):
        try:
            if (type(policy) is not OwnerRecoveryPolicy or type(policy.enabled) is not bool
                    or type(sessions) is not OwnerSessionIssuer or not callable(monotonic_clock) or not callable(utc_clock)):
                raise ValueError()
            self._owner, self._binding = _policy_key(policy.owner), _binding_key(policy.binding)
            self._client = _text(policy.client_id, 128)
            if (self._owner[:2] != self._binding[:2] or self._owner[2:4] != self._binding[3:5]
                    or self._binding[-1] == "revoked" and self._owner[-1]
                    or sessions._owner[:2] != self._owner[:2] or sessions._client != self._client
                    or sessions._binding[2] != self._binding[2]
                    or sessions._owner[2] > self._owner[2] or sessions._owner[3] > self._owner[3]):
                raise ValueError()
            self._ttl = _integer(policy.ttl_seconds, 1, 120)
            self._count = _integer(policy.count, 1, 16)
        except Exception:
            raise OwnerRecoveryError("invalid_policy") from None
        self._enabled, self._sessions = policy.enabled, sessions
        self._current_policy, self._persisted_binding, self._verifier = current_policy, persisted_binding, verifier
        self._mono_clock, self._utc_clock = monotonic_clock, utc_clock
        self._generation = uuid4()
        self._records = {}
        self._inflight = set()
        self._last_mono = self._last_utc = None
        self._lock = threading.RLock()

    def _enabled_check(self):
        if not self._enabled:
            raise OwnerRecoveryError("disabled")

    def _now(self):
        try:
            mono, utc = _moment(self._mono_clock()), _moment(self._utc_clock())
            with self._lock:
                if (self._last_mono is not None and mono < self._last_mono
                        or self._last_utc is not None and utc < self._last_utc):
                    raise ValueError()
                self._last_mono, self._last_utc = mono, utc
            return mono, utc
        except (Exception, KeyboardInterrupt):
            with self._lock:
                for request_id, record in list(self._records.items()):
                    if record.events[-1].state in ("pending", "verifying"):
                        self._finish(request_id, "failed", "clock_invalid")
            raise OwnerRecoveryError("clock_invalid") from None

    def _current(self):
        first = _policy_key(self._current_policy.load_current())
        binding = _binding_key(self._persisted_binding.load_current(owner_principal_id=UUID(int=self._owner[0])))
        final = _policy_key(self._current_policy.load_current())
        if first != self._owner or final != self._owner or binding != self._binding:
            raise ValueError()

    def _finish(self, request_id, state, reason, invalidated=False):
        record = self._records[request_id]
        latest = record.events[-1]
        if latest.state not in ("pending", "verifying"):
            if invalidated and not latest.sessions_invalidated:
                latest = RecoveryDecision(latest.state, "cancelled_after_invalidation" if latest.state == "cancelled" else latest.reason, True)
                self._records[request_id] = replace(record, events=record.events + (latest,))
            return latest
        decision = RecoveryDecision(state, reason, invalidated)
        self._records[request_id] = replace(record, events=record.events + (decision,))
        return decision

    def _live(self, request_id, mono, utc):
        record = self._records.get(request_id)
        if record is None:
            return None
        if record.events[-1].state in ("pending", "verifying") and (mono >= record.deadline_mono or utc >= record.request.expires_at_utc):
            self._finish(request_id, "expired", "expired")
        return self._records[request_id]

    def begin(self):
        self._enabled_check()
        mono, utc = self._now()
        with self._lock:
            # Receipt lifetime cannot outlive its request. Generation/request
            # binding still refuses old receipts after bounded tombstone pruning.
            self._records = {key: value for key, value in self._records.items()
                             if mono < value.deadline_mono and utc < value.request.expires_at_utc
                             or key in self._inflight}
            if len(self._records) >= self._count:
                raise OwnerRecoveryError("capacity")
            request_id = uuid4()
            if request_id in self._records:
                raise OwnerRecoveryError("invalid_request")
            request = RecoveryRequest(request_id, self._generation, UUID(int=self._owner[0]), self._owner[1],
                self._binding[2], self._client, self._owner[2], self._owner[3], utc, utc + self._ttl)
            self._records[request_id] = _Record(request, mono + self._ttl, (RecoveryDecision("pending", "started"),))
            return replace(request)

    def consume(self, request_id, *, presentation):
        self._enabled_check()
        if type(request_id) is not UUID:
            raise OwnerRecoveryError("invalid_request")
        mono, utc = self._now()
        with self._lock:
            record = self._live(request_id, mono, utc)
            if record is None:
                return RecoveryDecision("rejected", "unknown_request")
            if record.events[-1].state != "pending":
                if record.events[-1].state in ("verifying", "consumed"):
                    return RecoveryDecision("rejected", "receipt_replayed", record.events[-1].sessions_invalidated)
                return record.events[-1]
            try:
                digest = _digest(presentation)
                expected_request_key = _request_key(record.request)
                issued_bound, expires_bound = expected_request_key[8:10]
                if any(value.receipt_digest == digest for value in self._records.values()):
                    return self._finish(request_id, "failed", "receipt_replayed")
            except Exception:
                return self._finish(request_id, "failed", "invalid_receipt")
            self._records[request_id] = replace(record, receipt_digest=digest,
                events=record.events + (RecoveryDecision("verifying", "verification_started"),))
            self._inflight.add(request_id)
            # Freeze primitive expectations before exposing a detached argument.
            # Clone UUID values too; the verifier must not share mutable object
            # identity with the authoritative request despite frozen DTOs.
            request = RecoveryRequest(UUID(int=expected_request_key[0]), UUID(int=expected_request_key[1]),
                UUID(int=expected_request_key[2]), *expected_request_key[3:])
        invalidated = False
        try:
            self._current()
            with self._lock:
                if self._records[request_id].events[-1].state != "verifying":
                    return self._records[request_id].events[-1]
            try:
                observation = self._verifier.verify_local_and_consume(presentation=presentation, request=request)
            except (Exception, KeyboardInterrupt):
                with self._lock:
                    return self._finish(request_id, "failed", "verifier_unavailable")
            try:
                if (type(observation) is not LocalRecoveryReceipt or _request_key(request) != expected_request_key
                        or _request_key(observation.request) != expected_request_key
                        or type(observation.presentation_digest) is not str or observation.presentation_digest != digest):
                    raise ValueError()
                receipt_id = UUID(int=_owner(observation.receipt_id))
                issued, expires = _moment(observation.issued_at_utc), _moment(observation.expires_at_utc)
                if not issued_bound <= issued < expires <= expires_bound:
                    raise ValueError()
            except Exception:
                with self._lock:
                    return self._finish(request_id, "failed", "invalid_receipt")
            self._current()
            mono, utc = self._now()
            with self._lock:
                latest = self._live(request_id, mono, utc)
                if latest.events[-1].state != "verifying":
                    return latest.events[-1]
                if not issued <= utc < expires:
                    return self._finish(request_id, "expired", "expired")
                if any(key != request_id and value.receipt_id == receipt_id for key, value in self._records.items()):
                    return self._finish(request_id, "failed", "receipt_replayed")
                self._records[request_id] = replace(latest, receipt_id=receipt_id)
            # Only monotonic invalidation is implemented. No writer/issue/login
            # or credential access follows; cancellation never rolls it back.
            try:
                OwnerSessionIssuer.revoke_all(self._sessions)
            except (Exception, KeyboardInterrupt):
                with self._lock:
                    return self._finish(request_id, "failed", "invalidation_failed")
            invalidated = True
            self._current()
            mono, utc = self._now()
            with self._lock:
                latest = self._live(request_id, mono, utc)
                if latest.events[-1].state != "verifying":
                    return self._finish(request_id, latest.events[-1].state, latest.events[-1].reason, invalidated)
                if not utc < expires:
                    return self._finish(request_id, "expired", "expired", invalidated)
                return self._finish(request_id, "consumed", "receipt_consumed_requires_transition_adapter", invalidated)
        except OwnerRecoveryError:
            with self._lock:
                return self._finish(request_id, "failed", "clock_invalid", invalidated)
        except (Exception, KeyboardInterrupt):
            with self._lock:
                return self._finish(request_id, "failed", "authority_changed", invalidated)
        finally:
            with self._lock:
                self._inflight.discard(request_id)

    def cancel(self, request_id):
        self._enabled_check()
        with self._lock:
            if type(request_id) is not UUID or request_id not in self._records:
                return RecoveryDecision("rejected", "unknown_request")
            return self._finish(request_id, "cancelled", "cancelled")

    def audit(self, request_id):
        self._enabled_check()
        with self._lock:
            if type(request_id) is not UUID or request_id not in self._records:
                return ()
            return tuple(replace(event) for event in self._records[request_id].events)

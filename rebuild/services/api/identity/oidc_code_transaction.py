"""Process-local code-flow correlation only; never authentication or issuance.

App-owned trusted adapters must supply policy and the independently established
pre-auth browser binding. No request headers/claims/Boolean create that trust.
"""

import base64
from dataclasses import dataclass
import hashlib
import hmac
import math
import re
import secrets
import threading
import time
from urllib.parse import urlsplit

from .contracts import _Redacted, _integer, _issuer


_MESSAGES = {
    "disabled": "Code transactions are disabled.",
    "invalid_policy": "Supply an explicit bounded code transaction policy.",
    "invalid_request": "Supply an explicit bounded code transaction request.",
    "rejected": "Code transaction was rejected.",
    "capacity": "Code transaction capacity is exhausted.",
    "entropy_unavailable": "Code transaction randomness is unavailable.",
    "clock_invalid": "Code transaction clock is unavailable.",
}


class CodeTransactionError(ValueError):
    def __init__(self, code):
        self.code = code if type(code) is str and code in _MESSAGES else "rejected"
        super().__init__(_MESSAGES[self.code])


@dataclass(frozen=True, slots=True, repr=False)
class CodeTransactionPolicy(_Redacted):
    issuer: str
    client_id: str
    redirect_uri: str
    enabled: bool = False
    ttl_seconds: int = 120
    count: int = 4


@dataclass(frozen=True, slots=True, repr=False)
class AuthorizationRequest(_Redacted):
    """Only for a trusted authorization-request builder; no verifier is exposed."""
    issuer: str
    client_id: str
    redirect_uri: str
    state: str
    nonce: str
    code_challenge: str
    code_challenge_method: str = "S256"
    response_type: str = "code"
    scope: str = "openid"


@dataclass(frozen=True, slots=True, repr=False)
class CodeCallback(_Redacted):
    state: str
    code: str
    issuer: str
    client_id: str
    redirect_uri: str


@dataclass(frozen=True, slots=True, repr=False)
class CodeExchangeMaterial(_Redacted):
    """Detached one-time adapter input, NOT a verified identity or login capability.

    This DTO is constructible: a later exchange adapter must own consume(), never
    trust a caller-supplied DTO. Do not serialize to browser/logs or retain it.
    """
    issuer: str
    client_id: str
    redirect_uri: str
    code: str
    code_verifier: str
    expected_nonce: str


@dataclass(frozen=True, slots=True, repr=False)
class _Record(_Redacted):
    browser_digest: bytes
    deadline: float
    nonce: str | None = None
    verifier: str | None = None


def _text(value, maximum):
    if (type(value) is not str or not 1 <= len(value) <= maximum or not value.isascii()
            or any(not 33 <= ord(c) <= 126 for c in value)):
        raise ValueError()
    return value


def _redirect(value):
    _text(value, 512)
    parts = urlsplit(value)
    if parts.scheme == "https":
        _issuer(value)
    elif (parts.scheme != "http" or parts.hostname != "127.0.0.1" or parts.port is None
          or not 1 <= parts.port <= 65535 or parts.netloc != "127.0.0.1:" + str(parts.port)):
        raise ValueError()
    if (parts.query or parts.fragment or re.fullmatch(r"/[A-Za-z0-9/_-]{1,200}", parts.path) is None
            or "//" in parts.path):
        raise ValueError()
    return value


def _browser(value):
    if type(value) is not bytes or not 32 <= len(value) <= 64:
        raise ValueError()
    return hashlib.sha256(value).digest()


def _state(value):
    if type(value) is not str or re.fullmatch(r"[A-Za-z0-9_-]{43}", value) is None:
        raise ValueError()
    # Require canonical 32-byte base64url, including its final padding bits.
    raw = base64.urlsafe_b64decode(value + "=")
    if _encoded(raw) != value:
        raise ValueError()
    return hashlib.sha256(value.encode("ascii")).digest()


def _encoded(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


class CodeTransactions(_Redacted):
    """One process, bounded state; restarting loses every pending transaction.

    clock is a trusted monotonic test/application port, not callback input.
    Failure/backward time clears pending secrets. No callbacks run under the lock.
    """

    def __init__(self, policy, *, clock=time.monotonic):
        try:
            if type(policy) is not CodeTransactionPolicy or type(policy.enabled) is not bool or not callable(clock):
                raise ValueError()
            self._policy = (_issuer(policy.issuer), _text(policy.client_id, 128), _redirect(policy.redirect_uri),
                            policy.enabled, _integer(policy.ttl_seconds, 1, 300), _integer(policy.count, 1, 16))
        except Exception:
            raise CodeTransactionError("invalid_policy") from None
        self._clock = clock
        self._lock = threading.Lock()
        self._records = {}
        self._last = 0.0

    def _enabled(self):
        if not self._policy[3]:
            raise CodeTransactionError("disabled")

    def _now(self):
        try:
            value = self._clock()
            if type(value) not in (int, float) or not math.isfinite(value) or not 0 <= value <= 1e12:
                raise ValueError()
            return float(value)
        except Exception:
            with self._lock:
                self._records.clear()
            raise CodeTransactionError("clock_invalid") from None

    def _advance(self, now):
        # Must hold the lock. A stale concurrent clock sample also fails closed.
        if now < self._last:
            self._records.clear()
            raise CodeTransactionError("clock_invalid")
        self._last = now
        self._records = {key: record for key, record in self._records.items() if now < record.deadline}

    def begin(self, *, browser_binding):
        self._enabled()
        try:
            browser = _browser(browser_binding)
        except Exception:
            raise CodeTransactionError("invalid_request") from None
        now = self._now()
        try:
            raw = [secrets.token_bytes(32) for _ in range(3)]
            if any(type(value) is not bytes or len(value) != 32 for value in raw) or len(set(raw)) != 3:
                raise ValueError()
            state, nonce, verifier = map(_encoded, raw)
            key = _state(state)
            challenge = _encoded(hashlib.sha256(verifier.encode("ascii")).digest())
        except Exception:
            raise CodeTransactionError("entropy_unavailable") from None
        with self._lock:
            self._advance(now)
            if key in self._records:
                raise CodeTransactionError("entropy_unavailable")
            if len(self._records) >= self._policy[5]:
                raise CodeTransactionError("capacity")
            self._records[key] = _Record(browser, now + self._policy[4], nonce, verifier)
        return AuthorizationRequest(*self._policy[:3], state, nonce, challenge)

    def consume(self, request, *, browser_binding):
        self._enabled()
        try:
            if type(request) is not CodeCallback:
                raise ValueError()
            key = _state(request.state)
        except Exception:
            raise CodeTransactionError("invalid_request") from None
        now = self._now()
        with self._lock:
            self._advance(now)
            record = self._records.get(key)
            if record is None or record.verifier is None:
                raise CodeTransactionError("rejected")
            # Terminal reservation before validation: concurrent/wrong attempts
            # cannot restore or overwrite consumed state. Drop secrets at once.
            self._records[key] = _Record(record.browser_digest, record.deadline)
            try:
                if not hmac.compare_digest(_browser(browser_binding), record.browser_digest):
                    raise ValueError()
                if ((_issuer(request.issuer), _text(request.client_id, 128), _redirect(request.redirect_uri))
                        != self._policy[:3]):
                    raise ValueError()
                code = _text(request.code, 2048)
            except Exception:
                raise CodeTransactionError("rejected") from None
            return CodeExchangeMaterial(*self._policy[:3], code, record.verifier, record.nonce)

    def invalidate_all(self):
        """Explicit local cancellation only; cannot revoke provider tokens/sessions."""
        with self._lock:
            self._records.clear()

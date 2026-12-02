"""Disabled exchange orchestration over trusted, unimplemented adapter ports.

No network implementation, discovery, account, local login or refresh authority.
Only the accepted actual ID-token verifier can return limited signed facts.
"""

import base64
from dataclasses import dataclass
import json
import time
from typing import Protocol
from urllib.parse import quote_plus, urlencode, urlsplit

from adapters.secrets.store import SecretValue
from .contracts import _Redacted, _integer, _issuer
from . import oidc_id_token as id_token
from .oidc_code_transaction import CodeCallback, CodeExchangeMaterial, CodeTransactions, _redirect, _text, _state


class CodeExchangeError(ValueError):
    def __init__(self, code):
        codes = {"disabled", "invalid_policy", "transaction_rejected", "context_rejected",
                 "credential_unavailable", "transport_failed", "response_rejected", "verification_rejected"}
        self.code = code if type(code) is str and code in codes else "response_rejected"
        super().__init__("Code exchange rejected: " + self.code + ".")


@dataclass(frozen=True, slots=True, repr=False)
class CodeExchangePolicy(_Redacted):
    issuer: str
    client_id: str
    redirect_uri: str
    token_endpoint: str
    enabled: bool = False
    context_revision: int = 1
    client_auth_method: str = "client_secret_basic"


@dataclass(frozen=True, slots=True, repr=False)
class CurrentIssuerContext(_Redacted):
    issuer: str
    client_id: str
    redirect_uri: str
    token_endpoint: str
    revision: int
    keys: id_token.IssuerPublicKeys


class IssuerContextSource(Protocol):
    def load_current(self) -> CurrentIssuerContext:
        """Trusted configured issuer/key custody snapshot; never raw HTTP claims."""
        ...


class ClientCredentialSource(Protocol):
    def acquire(self, *, issuer: str, client_id: str, token_endpoint: str) -> SecretValue:
        """Return an owned temporary secret wrapper; no ambient/provider-store lookup.

        Actual custody/binding adapter requires separate admission. Caller clears
        this wrapper, which must not be shared with a persistent store buffer.
        """
        ...


@dataclass(frozen=True, slots=True, repr=False)
class TokenRequest(_Redacted):
    endpoint: str
    headers: tuple[tuple[str, str], ...]
    body: bytes
    method: str = "POST"
    verify_tls: bool = True
    follow_redirects: bool = False
    timeout_seconds: int = 5
    max_response_bytes: int = 32768
    use_ambient_credentials_or_proxies: bool = False


@dataclass(frozen=True, slots=True, repr=False)
class TokenResponse(_Redacted):
    status: int
    endpoint: str
    headers: tuple[tuple[str, str], ...]
    body: bytes


class TokenTransport(Protocol):
    def send(self, request: TokenRequest) -> TokenResponse:
        """Unimplemented trusted transport boundary, not transport evidence.

        Enforce the fixed request limits before/during I/O: verified HTTPS with
        hostname checking, no redirects/retries, ambient auth/proxy/cookie use,
        response streaming byte limit, credentials/body/header logging or hooks.
        Never expose response/request objects outside the private exchange path.
        """
        ...


def _binding(issuer, client_id, redirect_uri, endpoint):
    values = (_issuer(issuer), _text(client_id, 128), _redirect(redirect_uri), _issuer(endpoint))
    if urlsplit(endpoint).netloc != urlsplit(issuer).netloc or not urlsplit(endpoint).path:
        raise ValueError()
    return values


def _pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError()
        result[key] = value
    return result


def _bad_number(_value):
    raise ValueError()


def _response(response, endpoint):
    try:
        if (type(response) is not TokenResponse or type(response.status) is not int or response.status != 200
                or type(response.endpoint) is not str or response.endpoint != endpoint
                or type(response.body) is not bytes or not 1 <= len(response.body) <= 32768
                or type(response.headers) is not tuple or not 1 <= len(response.headers) <= 16):
            raise ValueError()
        headers = {}
        for pair in response.headers:
            if type(pair) is not tuple or len(pair) != 2:
                raise ValueError()
            name, value = pair
            _text(name, 64)
            if type(value) is not str or not 1 <= len(value) <= 256 or not value.isascii() or any(ord(c) < 32 or ord(c) > 126 for c in value):
                raise ValueError()
            name = name.lower()
            if name in headers:
                raise ValueError()
            headers[name] = value.lower()
        if (headers.get("content-type") not in ("application/json", "application/json; charset=utf-8")
                or headers.get("cache-control") != "no-store" or headers.get("pragma") != "no-cache"
                or "location" in headers or headers.get("content-encoding", "identity") != "identity"):
            raise ValueError()
        data = json.loads(response.body.decode("utf-8"), object_pairs_hook=_pairs,
                          parse_float=_bad_number, parse_constant=_bad_number)
        required = {"access_token", "token_type", "id_token"}
        allowed = required | {"expires_in", "refresh_token", "scope"}
        if type(data) is not dict or not required <= data.keys() or not data.keys() <= allowed:
            raise ValueError()
        _text(data["access_token"], 8192)
        token = _text(data["id_token"], 16384)
        if data["token_type"] != "Bearer" or type(data["token_type"]) is not str:
            raise ValueError()
        if "expires_in" in data:
            _integer(data["expires_in"], 1, 3600)
        if "refresh_token" in data:
            _text(data["refresh_token"], 8192)
        if "scope" in data and (type(data["scope"]) is not str or data["scope"] != "openid"):
            raise ValueError()
        # Access/refresh values are intentionally neither returned nor retained.
        return token
    except Exception:
        raise CodeExchangeError("response_rejected") from None


def _utc_now():
    return int(time.time())


class CodeExchange(_Redacted):
    """App-owned orchestrator. Injected port provenance is unverified here.

    A port/DTO/Boolean is never a substitute for real TLS/key/credential custody.
    No caller-provided verifier or successful-crypto callback is accepted.
    """

    def __init__(self, policy, *, transactions, issuer_context, credentials, transport, clock=_utc_now):
        try:
            if (type(policy) is not CodeExchangePolicy or type(policy.enabled) is not bool
                    or type(policy.client_auth_method) is not str or policy.client_auth_method != "client_secret_basic"
                    or type(transactions) is not CodeTransactions or not callable(clock)):
                raise ValueError()
            self._binding = _binding(policy.issuer, policy.client_id, policy.redirect_uri, policy.token_endpoint)
            self._revision = _integer(policy.context_revision, 1, 2147483647)
            self._enabled = policy.enabled
        except Exception:
            raise CodeExchangeError("invalid_policy") from None
        self._transactions, self._context, self._credentials = transactions, issuer_context, credentials
        self._transport, self._clock = transport, clock

    def _current(self, original=None):
        try:
            now = self._clock()
            _integer(now, 0, 9007199254740991)
            context = self._context.load_current()
            if (type(context) is not CurrentIssuerContext
                    or _binding(context.issuer, context.client_id, context.redirect_uri, context.token_endpoint) != self._binding
                    or _integer(context.revision, 1, 2147483647) != self._revision
                    or type(context.keys) is not id_token.IssuerPublicKeys
                    or type(context.keys.issuer) is not str or context.keys.issuer != self._binding[0]
                    or type(context.keys.jwks_json) is not bytes or not 1 <= len(context.keys.jwks_json) <= id_token.MAX_JWKS_BYTES):
                raise ValueError()
            snapshot = (context.revision, context.keys.issuer, context.keys.jwks_json)
            if original is not None and (snapshot != original[0] or not original[1] <= now <= original[1] + 5):
                raise ValueError()
            return snapshot, now
        except Exception:
            raise CodeExchangeError("context_rejected") from None

    def exchange(self, callback: CodeCallback, *, browser_binding):
        if not self._enabled:
            raise CodeExchangeError("disabled")
        try:
            material = self._transactions.consume(callback, browser_binding=browser_binding)
            if (type(material) is not CodeExchangeMaterial
                    or (material.issuer, material.client_id, material.redirect_uri) != self._binding[:3]):
                raise ValueError()
            _text(material.code, 2048)
            _state(material.code_verifier)
            _state(material.expected_nonce)
        except Exception:
            raise CodeExchangeError("transaction_rejected") from None
        initial = self._current()
        secret = None
        try:
            secret = self._credentials.acquire(issuer=self._binding[0], client_id=self._binding[1], token_endpoint=self._binding[3])
            if type(secret) is not SecretValue:
                raise ValueError()
            private = secret.reveal().decode("utf-8")
            if not private or any(ord(c) < 32 or ord(c) == 127 for c in private):
                raise ValueError()
            basic = base64.b64encode((quote_plus(self._binding[1], safe="") + ":" + quote_plus(private, safe="")).encode("ascii")).decode("ascii")
            body = urlencode({"grant_type": "authorization_code", "code": material.code,
                              "redirect_uri": material.redirect_uri, "code_verifier": material.code_verifier}).encode("ascii")
            if len(body) > 8192:
                raise ValueError()
            request = TokenRequest(self._binding[3], (("Content-Type", "application/x-www-form-urlencoded"),
                                   ("Accept", "application/json"), ("Authorization", "Basic " + basic)), body)
        except Exception:
            raise CodeExchangeError("credential_unavailable") from None
        finally:
            if type(secret) is SecretValue:
                secret.clear()
        self._current(initial)  # Credential acquisition cannot change the bound context/time.
        try:
            response = self._transport.send(request)  # Exactly one attempt; no retry/fallback.
        except Exception:
            raise CodeExchangeError("transport_failed") from None
        current = self._current(initial)
        token = _response(response, self._binding[3])
        try:
            facts = id_token.verify_id_token(token,
                policy=id_token.IDTokenPolicy(*self._binding[:2], material.expected_nonce, enabled=True),
                keys=id_token.IssuerPublicKeys(current[0][1], current[0][2]), now=current[1])
        except Exception:
            raise CodeExchangeError("verification_rejected") from None
        self._current(initial)
        return facts

"""Prepared RS256 ID-token check; crypto dependency/proof is NOT delivered here.

No issuer discovery, token exchange, key download, login, principal or session.
Only a trusted issuer adapter may supply policy, nonce and public JWKS bytes.
"""

import base64
from dataclasses import dataclass
import hmac
from importlib import metadata
import json
import re

from .contracts import _Redacted, _integer, _issuer, _subject


JOSERFC_VERSION = "1.8.0"
CRYPTOGRAPHY_VERSION = "51.0.0"
ALGORITHM = "RS256"
MAX_TOKEN_BYTES = 16384
MAX_JWKS_BYTES = 65536
_MESSAGES = {
    "disabled": "ID-token verification is disabled.",
    "invalid_policy": "Supply an explicit bounded ID-token policy.",
    "invalid_token": "ID token exceeds the supported compact profile.",
    "invalid_header": "ID-token protected header is unsupported.",
    "invalid_keys": "Supply the exact bounded issuer public key set.",
    "invalid_claims": "ID-token claims do not match the fixed request profile.",
    "crypto_unavailable": "Pinned JOSE dependencies and their acceptance proof are required.",
    "signature_invalid": "ID-token signature verification failed.",
}


class IDTokenError(ValueError):
    def __init__(self, code):
        self.code = code if type(code) is str and code in _MESSAGES else "invalid_token"
        super().__init__(_MESSAGES[self.code])


@dataclass(frozen=True, slots=True, repr=False)
class IDTokenPolicy(_Redacted):
    issuer: str
    client_id: str
    expected_nonce: str
    enabled: bool = False
    max_issued_age: int = 300
    max_lifetime: int = 3600
    clock_skew: int = 0
    max_auth_age: int | None = None


@dataclass(frozen=True, slots=True, repr=False)
class IssuerPublicKeys(_Redacted):
    issuer: str
    jwks_json: bytes


@dataclass(frozen=True, slots=True, repr=False)
class VerifiedIDTokenFacts(_Redacted):
    """Limited facts, not a login capability; construction itself proves nothing."""
    issuer: str
    subject: str
    audience: str
    issued_at: int
    expires_at: int
    auth_time: int | None


def _text(value, maximum):
    if (type(value) is not str or not 1 <= len(value) <= maximum or not value.isascii()
            or any(not 33 <= ord(char) <= 126 for char in value)):
        raise ValueError("Invalid bounded text")
    return value


def _policy(policy, now):
    try:
        if type(policy) is not IDTokenPolicy or type(policy.enabled) is not bool:
            raise ValueError()
        issuer = _issuer(policy.issuer)
        client = _text(policy.client_id, 128)
        nonce = _text(policy.expected_nonce, 128)
        if len(nonce) < 32:
            raise ValueError()
        age = _integer(policy.max_issued_age, 1, 300)
        lifetime = _integer(policy.max_lifetime, 1, 3600)
        skew = _integer(policy.clock_skew, 0, 30)
        auth_age = None if policy.max_auth_age is None else _integer(policy.max_auth_age, 1, 300)
        _integer(now, 0, 9007199254740991)
        return (issuer, client, nonce, age, lifetime, skew, auth_age, policy.enabled)
    except Exception:
        raise IDTokenError("invalid_policy") from None


def _pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON member")
        result[key] = value
    return result


def _bad_number(_text):
    raise ValueError("Unsupported JSON number")


class _StrictJSON(json.JSONDecoder):
    def __init__(self, *args, **kwargs):
        kwargs.update(object_pairs_hook=_pairs, parse_constant=_bad_number, parse_float=_bad_number)
        super().__init__(*args, **kwargs)


def _shape(value, depth=0, budget=None):
    if budget is None:
        budget = [0]
    budget[0] += 1
    if depth > 6 or budget[0] > 256:
        raise ValueError()
    if type(value) is dict:
        if len(value) > 32:
            raise ValueError()
        for key, item in value.items():
            if type(key) is not str or len(key) > 64:
                raise ValueError()
            _shape(item, depth + 1, budget)
    elif type(value) is list:
        if len(value) > 32:
            raise ValueError()
        for item in value:
            _shape(item, depth + 1, budget)
    elif type(value) is str:
        if len(value) > 4096 or any(0xD800 <= ord(char) <= 0xDFFF for char in value):
            raise ValueError()
    elif type(value) not in (int, bool, type(None)) or type(value) is int and value.bit_length() > 64:
        raise ValueError()


def _object(raw, maximum):
    if type(raw) is not bytes or not 1 <= len(raw) <= maximum:
        raise ValueError()
    result = json.loads(raw.decode("utf-8", errors="strict"), cls=_StrictJSON)
    if type(result) is not dict:
        raise ValueError()
    _shape(result)
    return result


def _b64(text, maximum):
    if type(text) is not str or not 1 <= len(text) <= maximum or re.fullmatch(r"[A-Za-z0-9_-]+", text) is None:
        raise ValueError()
    decoded = base64.b64decode(text + "=" * (-len(text) % 4), altchars=b"-_", validate=True)
    if base64.urlsafe_b64encode(decoded).rstrip(b"=").decode("ascii") != text:
        raise ValueError()
    return decoded


def _compact(token):
    try:
        if type(token) is not str or not token.isascii() or not 1 <= len(token) <= MAX_TOKEN_BYTES:
            raise ValueError()
        header_text, claims_text, signature_text = token.split(".")
        header = _object(_b64(header_text, 2048), 1024)
        claims = _object(_b64(claims_text, 12000), 8192)
        signature = _b64(signature_text, 684)
        if not 256 <= len(signature) <= 512:
            raise ValueError()
    except Exception:
        raise IDTokenError("invalid_token") from None
    if (set(header) - {"alg", "kid", "typ"} or header.get("alg") != ALGORITHM
            or type(header.get("kid")) is not str
            or re.fullmatch(r"[A-Za-z0-9._-]{1,80}", header["kid"]) is None
            or "typ" in header and header["typ"] != "JWT"):
        raise IDTokenError("invalid_header")
    return header, claims, len(signature)


def _selected_key(keys, issuer, kid, signature_bytes):
    try:
        if type(keys) is not IssuerPublicKeys or type(keys.issuer) is not str or keys.issuer != issuer:
            raise ValueError()
        data = _object(keys.jwks_json, MAX_JWKS_BYTES)
        if set(data) != {"keys"} or type(data["keys"]) is not list or not 1 <= len(data["keys"]) <= 8:
            raise ValueError()
        selected, seen = None, set()
        for key in data["keys"]:
            if (type(key) is not dict or set(key) - {"kty", "kid", "n", "e", "alg", "use", "key_ops"}
                    or key.get("kty") != "RSA" or key.get("alg") != ALGORITHM
                    or type(key.get("kid")) is not str
                    or re.fullmatch(r"[A-Za-z0-9._-]{1,80}", key["kid"]) is None
                    or key["kid"] in seen or "use" in key and key["use"] != "sig"
                    or "key_ops" in key and key["key_ops"] != ["verify"]):
                raise ValueError()
            seen.add(key["kid"])
            modulus = _b64(key.get("n"), 683)
            exponent = _b64(key.get("e"), 8)
            number = int.from_bytes(modulus, "big")
            if (not modulus or modulus[0] == 0 or not 2048 <= number.bit_length() <= 4096
                    or not number & 1 or exponent != b"\x01\x00\x01"):
                raise ValueError()
            if key["kid"] == kid:
                if len(modulus) != signature_bytes:
                    raise ValueError()
                selected = dict(key)
        if selected is None:
            raise ValueError()
        return selected
    except Exception:
        raise IDTokenError("invalid_keys") from None


def _claims(claims, pinned, now):
    """Pure bounded claim screening; never call this authentication evidence."""
    try:
        issuer, client, nonce, age, lifetime, skew, auth_age, _enabled = pinned
        if type(claims) is not dict or claims.get("iss") != issuer:
            raise ValueError()
        audience = claims.get("aud")
        if not (type(audience) is str and audience == client
                or type(audience) is list and len(audience) == 1 and type(audience[0]) is str and audience[0] == client):
            raise ValueError()
        if "azp" in claims and claims["azp"] != client:
            raise ValueError()
        subject = _subject(claims.get("sub"))
        got_nonce = _text(claims.get("nonce"), 128)
        if not hmac.compare_digest(got_nonce, nonce):
            raise ValueError()
        issued = _integer(claims.get("iat"), 0, 9007199254740991)
        expires = _integer(claims.get("exp"), 0, 9007199254740991)
        if not issued < expires or not now < expires or issued > now + skew or now - issued > age + skew or expires - issued > lifetime:
            raise ValueError()
        if "nbf" in claims:
            before = _integer(claims["nbf"], 0, 9007199254740991)
            if before > now + skew or before >= expires:
                raise ValueError()
        auth_time = None
        if "auth_time" in claims:
            auth_time = _integer(claims["auth_time"], 0, 9007199254740991)
            if auth_time > min(now, issued) + skew:
                raise ValueError()
        if auth_age is not None and (auth_time is None or now - auth_time > auth_age + skew):
            raise ValueError()
        return (issuer, subject, client, issued, expires, auth_time)
    except Exception:
        raise IDTokenError("invalid_claims") from None


def _decode_verified(token, key):
    try:
        if metadata.version("joserfc") != JOSERFC_VERSION or metadata.version("cryptography") != CRYPTOGRAPHY_VERSION:
            raise ValueError()
        from joserfc import jwk, jwt
    except Exception:
        raise IDTokenError("crypto_unavailable") from None
    try:
        public_key = jwk.import_key(key, key_type="RSA")
        return jwt.decode(token, public_key, algorithms=[ALGORITHM], decoder_cls=_StrictJSON)
    except Exception:
        raise IDTokenError("signature_invalid") from None


def verify_id_token(token, *, policy: IDTokenPolicy, keys: IssuerPublicKeys, now: int) -> VerifiedIDTokenFacts:
    """Limited crypto facts ONLY after actual pinned-library verification succeeds.

    Missing dependencies fail closed. No verifier callback/Boolean/proof flag can
    substitute for JOSE. No local principal, grant, session or full login follows.
    """
    pinned = _policy(policy, now)
    if not pinned[-1]:
        raise IDTokenError("disabled")
    header, untrusted_claims, signature_bytes = _compact(token)
    key = _selected_key(keys, pinned[0], header["kid"], signature_bytes)
    _claims(untrusted_claims, pinned, now)  # Early refusal, NOT verified evidence.
    decoded = _decode_verified(token, key)
    try:
        if type(decoded.header) is not dict or type(decoded.claims) is not dict or decoded.header != header or decoded.claims != untrusted_claims:
            raise ValueError()
        facts = _claims(decoded.claims, pinned, now)
        return VerifiedIDTokenFacts(*facts)
    except Exception:
        raise IDTokenError("invalid_claims") from None

"""Inert checks plus a separately gated, unexecuted genuine signed suite.

Compact fixtures contain zero-filled dummy signatures and a synthetic, non-issued
public-number shape. Inert checks forbid actual JOSE import/use. Genuine tests
generate ephemeral synthetic RSA keys only when their exact dependencies exist.
"""

import base64
from dataclasses import replace
from importlib.metadata import PackageNotFoundError
import json
from pathlib import Path
import sys
import traceback
import unittest
from unittest.mock import patch

from services.api.identity import oidc_id_token as oidc


def encoded(value):
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


class InertIDTokenTests(unittest.TestCase):
    def setUp(self):
        self.now = 1000
        self.policy = oidc.IDTokenPolicy("https://issuer.invalid", "synthetic-client", "n" * 32, enabled=True)
        self.header = {"alg": "RS256", "kid": "synthetic-key", "typ": "JWT"}
        self.claims = {"iss": self.policy.issuer, "sub": "opaque-owner", "aud": self.policy.client_id,
                       "nonce": self.policy.expected_nonce, "iat": 990, "exp": 1100}
        self.jwk = {"kty": "RSA", "kid": "synthetic-key", "alg": "RS256", "use": "sig",
                    "key_ops": ["verify"], "n": encoded(b"\x80" + bytes(254) + b"\x01"), "e": "AQAB"}
        self.keys = oidc.IssuerPublicKeys(self.policy.issuer, json.dumps({"keys": [self.jwk]}).encode())
        guard = patch.object(oidc.metadata, "version", side_effect=PackageNotFoundError("inert dependency guard"))
        self.version = guard.start()
        self.addCleanup(guard.stop)

    def compact(self, header=None, claims=None, *, header_raw=None, claims_raw=None, signature=bytes(256)):
        header_raw = json.dumps(self.header if header is None else header).encode() if header_raw is None else header_raw
        claims_raw = json.dumps(self.claims if claims is None else claims).encode() if claims_raw is None else claims_raw
        return ".".join((encoded(header_raw), encoded(claims_raw), encoded(signature)))

    def denied(self, code, token=None, **arguments):
        options = dict(policy=self.policy, keys=self.keys, now=self.now)
        options.update(arguments)
        with self.assertRaises(oidc.IDTokenError) as result:
            oidc.verify_id_token(self.compact() if token is None else token, **options)
        self.assertEqual(result.exception.code, code)
        return result.exception

    def test_default_disabled_before_token_keys_or_dependencies(self):
        self.denied("disabled", token="not-a-token", policy=replace(self.policy, enabled=False))
        self.version.assert_not_called()

    def test_supported_shape_still_unavailable_never_verified_by_inert_fixture(self):
        error = self.denied("crypto_unavailable")
        self.assertEqual(str(error), "Pinned JOSE dependencies and their acceptance proof are required.")
        self.version.assert_called_once_with("joserfc")

    def test_dependency_version_drift_and_absent_module_fail_closed(self):
        self.version.side_effect = None
        self.version.return_value = "1.7.0"
        self.denied("crypto_unavailable")
        # The formerly observed local crypto must never become a fallback.
        self.version.side_effect = lambda name: oidc.JOSERFC_VERSION if name == "joserfc" else "46.0.7"
        with patch.dict(sys.modules, {"joserfc": None}):
            self.denied("crypto_unavailable")
        self.version.side_effect = lambda name: oidc.JOSERFC_VERSION if name == "joserfc" else oidc.CRYPTOGRAPHY_VERSION
        with patch.dict(sys.modules, {"joserfc": None}):
            self.denied("crypto_unavailable")

    def test_no_raw_claim_or_boolean_proof_input(self):
        for policy in (True, {"verified": True, "enabled": True}, self.claims):
            self.denied("invalid_policy", policy=policy)
        for token in (True, self.claims, b"raw-token"):
            self.denied("invalid_token", token=token)
        self.version.assert_not_called()

    def test_header_algorithm_keyid_and_remote_key_fields_refused(self):
        for header in ({"alg": "none", "kid": "synthetic-key"},
                       {"alg": "HS256", "kid": "synthetic-key"},
                       {"alg": "ES256", "kid": "synthetic-key"},
                       {"alg": "RS256"}, {**self.header, "kid": "https://key.invalid"},
                       {**self.header, "jku": "https://key.invalid"}, {**self.header, "jwk": self.jwk},
                       {**self.header, "x5u": "https://key.invalid"}, {**self.header, "crit": ["b64"]},
                       {**self.header, "b64": False}, {**self.header, "typ": "at+jwt"}):
            self.denied("invalid_header", token=self.compact(header=header))
        self.version.assert_not_called()

    def test_duplicate_json_in_header_claims_or_nested_object_refused(self):
        for options in (
            {"header_raw": b'{"alg":"RS256","alg":"RS256","kid":"synthetic-key"}'},
            {"claims_raw": b'{"iss":"a","iss":"b"}'},
            {"claims_raw": b'{"nested":{"same":1,"same":2}}'},
            {"claims_raw": b'{"exp":NaN}'}, {"claims_raw": b'[]'},
            {"claims_raw": b'{"iat":1.0}'},
        ):
            self.denied("invalid_token", token=self.compact(**options))
        self.version.assert_not_called()

    def test_compact_and_json_bounds_noncanonical_encoding_and_jwe_refused(self):
        for token in ("x" * (oidc.MAX_TOKEN_BYTES + 1), "a.b.c.d.e", "a.b.c", self.compact() + "=",
                      self.compact(signature=b"short"), self.compact(claims_raw=b'"' + b'x' * 9000 + b'"'),
                      self.compact(claims_raw=b'{"nested":' + b'[' * 8 + b'0' + b']' * 8 + b'}')):
            self.denied("invalid_token", token=token)
        self.version.assert_not_called()

    def test_issuer_client_single_audience_azp_nonce_and_subject_constraints(self):
        for changes in ({"iss": "https://other.invalid"}, {"aud": "another-client"},
                        {"aud": [self.policy.client_id, "extra-client"]}, {"aud": []},
                        {"azp": "another-client"}, {"nonce": "wrong"}, {"sub": ""},
                        {"sub": "x" * 256}):
            self.denied("invalid_claims", token=self.compact(claims={**self.claims, **changes}))
        self.version.assert_not_called()

    def test_strict_issued_expiry_age_lifetime_and_not_before_constraints(self):
        for changes in ({"iat": True}, {"iat": 1001}, {"iat": 699}, {"exp": False},
                        {"exp": 1000}, {"exp": 989}, {"exp": 5000}, {"nbf": 1001},
                        {"nbf": True}, {"nbf": 1100}):
            self.denied("invalid_claims", token=self.compact(claims={**self.claims, **changes}))
        for name in ("iss", "sub", "aud", "nonce", "iat", "exp"):
            claims = dict(self.claims)
            del claims[name]
            self.denied("invalid_claims", token=self.compact(claims=claims))
        self.version.assert_not_called()

    def test_max_auth_age_requires_bounded_auth_time(self):
        policy = replace(self.policy, max_auth_age=30)
        self.denied("invalid_claims", policy=policy)
        for auth_time in (True, 969, 1001):
            self.denied("invalid_claims", token=self.compact(claims={**self.claims, "auth_time": auth_time}), policy=policy)
        self.version.assert_not_called()

    def test_public_keyset_issuer_kid_algorithm_and_no_private_or_url_material(self):
        self.denied("invalid_keys", keys=replace(self.keys, issuer="https://other.invalid"))
        for data in ({"keys": []}, {"keys": [self.jwk, self.jwk]}, {"keys": [self.jwk], "url": "https://key.invalid"},
                     {"keys": [{**self.jwk, "d": "private-not-accepted"}]},
                     {"keys": [{**self.jwk, "kty": "oct"}]}, {"keys": [{**self.jwk, "kid": "unknown"}]},
                     {"keys": [{**self.jwk, "alg": "HS256"}]}, {"keys": [{**self.jwk, "use": "enc"}]},
                     {"keys": [{**self.jwk, "key_ops": ["sign"]}]}, {"keys": [{**self.jwk, "x5c": []}]},
                     {"keys": [{**self.jwk, "n": "AQAB"}]}, {"keys": [{**self.jwk, "e": "Aw"}]}):
            self.denied("invalid_keys", keys=replace(self.keys, jwks_json=json.dumps(data).encode()))
        self.denied("invalid_keys", keys=replace(self.keys, jwks_json=b'{"keys":[],"keys":[]}'))
        self.denied("invalid_keys", keys=replace(self.keys, jwks_json=bytes(oidc.MAX_JWKS_BYTES + 1)))
        self.version.assert_not_called()

    def test_inert_claim_screening_is_not_a_verified_facts_result(self):
        pinned = oidc._policy(self.policy, self.now)
        screened = oidc._claims(self.claims, pinned, self.now)
        self.assertTrue(type(screened) is tuple)
        self.assertNotIsInstance(screened, oidc.VerifiedIDTokenFacts)
        # Legal single-array audience/azp shape is screened, but never verified.
        screened = oidc._claims({**self.claims, "aud": [self.policy.client_id], "azp": self.policy.client_id}, pinned, self.now)
        self.assertNotIsInstance(screened, oidc.VerifiedIDTokenFacts)
        self.version.assert_not_called()

    def test_policy_bounds_and_fixed_redaction(self):
        for changes in ({"enabled": 1}, {"issuer": "http://issuer.invalid"}, {"expected_nonce": "short"},
                        {"max_issued_age": 301}, {"max_lifetime": 3601}, {"clock_skew": 31},
                        {"max_auth_age": True}, {"client_id": "with space"}):
            self.denied("invalid_policy", policy=replace(self.policy, **changes))
        error = self.denied("crypto_unavailable")
        displayed = "".join(traceback.format_exception(type(error), error, error.__traceback__))
        for item in (self.policy, self.keys):
            self.assertIn("<redacted>", repr(item))
            self.assertTrue(self.policy.expected_nonce not in repr(item))
        for marker in (self.compact(), self.policy.expected_nonce, self.policy.issuer, self.jwk["n"]):
            self.assertTrue(marker not in displayed)

    def test_inert_path_has_no_network_config_key_fetch_or_success_crypto_stub(self):
        with patch("socket.create_connection", side_effect=AssertionError("No network")), \
             patch("pathlib.Path.read_text", side_effect=AssertionError("No config")):
            self.denied("crypto_unavailable")


def exact_signed_dependencies():
    """Metadata only: importing this file cannot generate keys or import JOSE."""
    try:
        return (oidc.metadata.version("joserfc") == oidc.JOSERFC_VERSION
                and oidc.metadata.version("cryptography") == oidc.CRYPTOGRAPHY_VERSION)
    except Exception:
        return False


SIGNED_TEST_COUNT = 8


@unittest.skipUnless(exact_signed_dependencies(), "Exact optional JOSE pair required; signed proof unexecuted")
class GenuineSignedIDTokenTests(unittest.TestCase):
    """Future offline real-crypto evidence; no mocked verifier or key persistence."""

    @classmethod
    def setUpClass(cls):
        if not exact_signed_dependencies():
            raise RuntimeError("Exact optional JOSE dependencies required")
        from joserfc import jwk, jwt
        cls.jwt = jwt
        # Library generation/signing only. Private material remains in memory.
        cls.signing_key = jwk.generate_key("RSA", 2048, parameters={"kid": "synthetic-key", "alg": "RS256", "use": "sig"})
        cls.other_key = jwk.generate_key("RSA", 2048, parameters={"kid": "synthetic-key", "alg": "RS256", "use": "sig"})

    @classmethod
    def tearDownClass(cls):
        del cls.signing_key, cls.other_key, cls.jwt

    def setUp(self):
        self.now = 1000
        self.policy = oidc.IDTokenPolicy("https://issuer.invalid", "synthetic-client", "n" * 32, enabled=True)
        self.header = {"alg": "RS256", "kid": "synthetic-key", "typ": "JWT"}
        self.claims = {"iss": self.policy.issuer, "sub": "opaque-owner", "aud": self.policy.client_id,
                       "nonce": self.policy.expected_nonce, "iat": 990, "exp": 1100}
        self.keys = self.public_keys(self.signing_key)

    def public_keys(self, key):
        public = key.as_dict(private=False)
        selected = {"kty": "RSA", "kid": "synthetic-key", "alg": "RS256", "use": "sig",
                    "key_ops": ["verify"], "n": public["n"], "e": public["e"]}
        return oidc.IssuerPublicKeys(self.policy.issuer, json.dumps({"keys": [selected]}).encode())

    def signed(self, *, header=None, claims=None):
        return self.jwt.encode(dict(self.header if header is None else header),
                               dict(self.claims if claims is None else claims),
                               self.signing_key, algorithms=["RS256"])

    def verify(self, token, **options):
        arguments = dict(policy=self.policy, keys=self.keys, now=self.now)
        arguments.update(options)
        return oidc.verify_id_token(token, **arguments)

    def denied(self, code, token, **options):
        with self.assertRaises(oidc.IDTokenError) as caught:
            self.verify(token, **options)
        self.assertEqual(caught.exception.code, code)

    def test_valid_rs256_limited_facts(self):
        facts = self.verify(self.signed())
        self.assertTrue(type(facts) is oidc.VerifiedIDTokenFacts)
        self.assertTrue(facts.issuer == self.policy.issuer and facts.subject == "opaque-owner")
        self.assertTrue(facts.audience == self.policy.client_id and facts.expires_at == 1100)
        self.assertEqual(repr(facts), "VerifiedIDTokenFacts(<redacted>)")
        self.assertFalse(hasattr(facts, "principal") or hasattr(facts, "session"))

    def test_payload_tampering_after_valid_signature(self):
        header, _, signature = self.signed().split(".")
        changed = {**self.claims, "sub": "different-opaque-owner"}
        self.denied("signature_invalid", ".".join((header, encoded(json.dumps(changed).encode()), signature)))

    def test_signature_tampering_after_valid_signature(self):
        header, payload, signature = self.signed().split(".")
        raw = base64.urlsafe_b64decode(signature + "=" * (-len(signature) % 4))
        changed = bytes([raw[0] ^ 1]) + raw[1:]
        self.denied("signature_invalid", ".".join((header, payload, encoded(changed))))

    def test_wrong_public_key_same_kid(self):
        self.denied("signature_invalid", self.signed(), keys=self.public_keys(self.other_key))

    def test_validly_signed_adversarial_headers(self):
        for header in ({**self.header, "jku": "https://never-fetch.invalid"},
                       {**self.header, "typ": "at+jwt"}, {**self.header, "kid": "foreign-key"}):
            # Unknown kid is a key-selection refusal; the other headers are unsupported.
            expected = "invalid_keys" if header["kid"] == "foreign-key" else "invalid_header"
            self.denied(expected, self.signed(header=header))
        _, payload, signature = self.signed().split(".")
        # Mutating the algorithm of a genuine RS256 token cannot negotiate a fallback.
        for algorithm in ("none", "HS256", "ES256"):
            changed = encoded(json.dumps({**self.header, "alg": algorithm}).encode())
            self.denied("invalid_header", ".".join((changed, payload, signature)))

    def test_validly_signed_nonce_audience_issuer_refused(self):
        for change in ({"nonce": "x" * 32}, {"aud": "foreign-client"},
                       {"aud": [self.policy.client_id, "foreign-client"]}, {"iss": "https://foreign.invalid"}):
            self.denied("invalid_claims", self.signed(claims={**self.claims, **change}))

    def test_validly_signed_expiry_and_issued_bounds_refused(self):
        for change in ({"exp": self.now}, {"iat": self.now + 1}, {"iat": self.now - 301}):
            self.denied("invalid_claims", self.signed(claims={**self.claims, **change}))

    def test_offline_success_has_no_network_config_or_local_authority(self):
        token = self.signed()
        # Discover only the installed distributions' actual METADATA paths before
        # guarding reads. Do not replace version values or bypass the live gate.
        allowed_metadata = set()
        for name in ("joserfc", "cryptography"):
            distribution = oidc.metadata.distribution(name)
            entries = [entry for entry in distribution.files or ()
                       if entry.name == "METADATA" and entry.parent.name.endswith(".dist-info")]
            self.assertEqual(len(entries), 1, "One installed distribution metadata file required")
            allowed_metadata.add(Path(distribution.locate_file(entries[0])).resolve(strict=True))
        real_read_text = Path.read_text

        def metadata_only_read(path, *arguments, **options):
            if path.resolve() not in allowed_metadata:
                raise AssertionError("No external config reads")
            return real_read_text(path, *arguments, **options)

        with patch("socket.create_connection", side_effect=AssertionError("No network")), \
             patch.object(Path, "read_text", new=metadata_only_read):
            with self.assertRaisesRegex(AssertionError, "No external config reads"):
                Path("blocked-synthetic-external-config").read_text()
            facts = self.verify(token)
        self.assertTrue(type(facts) is oidc.VerifiedIDTokenFacts)
        self.assertFalse(hasattr(facts, "grant") or hasattr(facts, "authenticated"))
        self.denied("disabled", token, policy=replace(self.policy, enabled=False))


def run_required_signed():
    """Opt-in proof command: dependency drift, omissions and skips all fail."""
    if not exact_signed_dependencies():
        print("Exact optional JOSE dependencies required; no signed tests executed.", file=sys.stderr)
        return 2
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(GenuineSignedIDTokenTests)
    if suite.countTestCases() != SIGNED_TEST_COUNT:
        print("Signed suite count mismatch; no signed tests executed.", file=sys.stderr)
        return 2
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    return 0 if result.wasSuccessful() and result.testsRun == SIGNED_TEST_COUNT and not result.skipped else 1


if __name__ == "__main__":
    if sys.argv[1:] == ["--require-signed"]:
        raise SystemExit(run_required_signed())
    unittest.main(verbosity=2)

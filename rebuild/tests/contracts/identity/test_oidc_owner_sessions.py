"""Offline fake HTTP/authority composition; signed cases use real optional JOSE."""

import base64
from dataclasses import replace
from importlib import metadata
import json
import sys
import unittest
from unittest.mock import Mock, patch
from urllib.parse import parse_qs
from uuid import UUID, uuid4

from adapters.secrets.store import SecretValue
from services.api.identity import oidc_owner_sessions as issued
from services.api.identity.contracts import AdapterObservation, OwnerIdentityPolicy, OwnerBindingSnapshot
from services.api.identity.oidc_code_exchange import CodeExchange, CodeExchangePolicy, CurrentIssuerContext, TokenResponse
from services.api.identity.oidc_code_transaction import CodeTransactions, CodeTransactionPolicy, CodeCallback
from services.api.identity.oidc_id_token import IssuerPublicKeys, VerifiedIDTokenFacts
from services.api.identity.sessions import OwnerSessionLifecycle, SessionLimits, SessionScope, FreshSessionAuthority, _digest


EXPECTED_TEST_COUNT = 20


def exact_crypto():
    try:
        return all(metadata.version(name) == wanted for name, wanted in
                   {"joserfc": "1.8.0", "cryptography": "51.0.0", "cffi": "2.1.1", "pycparser": "3.12"}.items())
    except Exception:
        return False


class Clock:
    def __init__(self):
        self.mono, self.wall = 1000.0, 2000.0

    def __call__(self):
        return self.mono

    def utc(self):
        return self.wall

    def advance(self, seconds):
        self.mono += seconds
        self.wall += seconds


class Fixture:
    def __init__(self, signer=None, *, enabled=True, limits=SessionLimits()):
        self.clock = Clock()
        self.owner = OwnerIdentityPolicy(UUID(int=1), "https://issuer.invalid", enabled=True)
        self.binding = OwnerBindingSnapshot(self.owner.owner_principal_id, self.owner.issuer, "opaque-owner")
        self.policy = issued.OwnerSessionIssuePolicy(self.owner, self.binding.subject, "synthetic-client", enabled, limits)
        self.owner_port, self.binding_port = Mock(), Mock()
        self.owner_port.load_current.return_value = self.owner
        self.binding_port.load_current.return_value = self.binding
        self.browser = b"synthetic-browser-binding-value!!"
        self.transactions = CodeTransactions(CodeTransactionPolicy(self.owner.issuer, self.policy.client_id,
            "http://127.0.0.1:8123/callback", enabled=True), clock=self.clock)
        self.claim_changes, self.age, self.lifetime = {}, 10, 100
        self.during_http = None
        self.bad_signature = False
        self.authorizations = {}
        self.signer = signer
        public = signer.as_dict(private=False) if signer is not None else None
        jwks = {"keys": [{"kty": "RSA", "kid": "synthetic-key", "alg": "RS256", "use": "sig", "key_ops": ["verify"],
                          "n": public["n"], "e": public["e"]}]} if public else {"keys": []}
        keys = IssuerPublicKeys(self.owner.issuer, json.dumps(jwks).encode())
        self.context = Mock()
        self.context.load_current.return_value = CurrentIssuerContext(self.owner.issuer, self.policy.client_id,
            "http://127.0.0.1:8123/callback", "https://issuer.invalid/token", 1, keys)
        self.credentials = Mock()
        self.credentials.acquire.side_effect = lambda **options: SecretValue(b"synthetic-test-client-secret")
        self.http = Mock()
        self.http.send.side_effect = self.response
        exchange = CodeExchange(CodeExchangePolicy(self.owner.issuer, self.policy.client_id,
            "http://127.0.0.1:8123/callback", "https://issuer.invalid/token", enabled=True),
            transactions=self.transactions, issuer_context=self.context, credentials=self.credentials,
            transport=self.http, clock=lambda: int(self.clock.wall))
        self.registry = issued.OwnerSessionIssuer(self.policy, exchange=exchange, current_policy=self.owner_port,
            persisted_binding=self.binding_port, monotonic_clock=self.clock, utc_clock=self.clock.utc)
        self.freshness = Mock()
        self.freshness.load_current.side_effect = lambda **kw: FreshSessionAuthority(kw["session"], kw["scope"], "active", "allowed")
        self.lifecycle = OwnerSessionLifecycle(policy=self.owner, binding=self.binding, verifier=self.registry,
            freshness=self.freshness, limits=limits, clock=self.clock)
        self.registry.attach_lifecycle(self.lifecycle)
        self.scope = SessionScope(UUID(int=2), "read")

    def callback(self):
        request = self.transactions.begin(browser_binding=self.browser)
        code = uuid4().hex
        self.authorizations[code] = request.nonce
        return CodeCallback(request.state, code, request.issuer, request.client_id, request.redirect_uri)

    def response(self, request):
        from joserfc import jwt
        fields = parse_qs(request.body.decode("ascii"), strict_parsing=True)
        now = int(self.clock.wall)
        claims = {"iss": self.owner.issuer, "sub": self.binding.subject, "aud": self.policy.client_id,
                  "nonce": self.authorizations[fields["code"][0]], "iat": now - self.age, "exp": now + self.lifetime,
                  **self.claim_changes}
        token = jwt.encode({"alg": "RS256", "kid": "synthetic-key", "typ": "JWT"}, claims, self.signer, algorithms=["RS256"])
        if self.bad_signature:
            header, body, signature = token.split(".")
            raw = base64.urlsafe_b64decode(signature + "=" * (-len(signature) % 4))
            token = ".".join((header, body, base64.urlsafe_b64encode(bytes([raw[0] ^ 1]) + raw[1:]).rstrip(b"=").decode()))
        if self.during_http:
            self.during_http()
        data = {"access_token": "synthetic-discarded-access", "token_type": "Bearer", "id_token": token}
        return TokenResponse(200, "https://issuer.invalid/token", (("Content-Type", "application/json"),
            ("Cache-Control", "no-store"), ("Pragma", "no-cache")), json.dumps(data).encode())

    def issue(self, callback=None):
        return self.registry.issue_callback(callback or self.callback(), browser_binding=self.browser)


class InertOwnerSessionTests(unittest.TestCase):
    def test_disabled_before_all_ports(self):
        f = Fixture(enabled=False)
        with self.assertRaises(issued.OwnerSessionIssueError) as error:
            f.registry.issue_callback(True, browser_binding=True)
        self.assertEqual(error.exception.code, "disabled")
        for port in (f.owner_port, f.binding_port, f.http, f.credentials):
            self.assertFalse(port.mock_calls)
        self.assertIsNone(f.registry.verify_presented(token_digest="0" * 64, process_generation=f.lifecycle.process_generation))

    def test_caller_facts_observation_claims_boolean_never_issue(self):
        f = Fixture()
        for value in (True, {"verified": True}, VerifiedIDTokenFacts(f.owner.issuer, f.binding.subject, f.policy.client_id, 1990, 2100, None),
                      AdapterObservation(f.owner.owner_principal_id, f.owner.issuer, f.binding.subject)):
            with self.assertRaises(issued.OwnerSessionIssueError) as error:
                f.registry.issue_callback(value, browser_binding=f.browser)
            self.assertEqual(error.exception.code, "callback_rejected")
        self.assertFalse(f.owner_port.mock_calls or f.http.mock_calls)
        self.assertEqual(f.registry.snapshot()["tracked"], 0)

    def test_attach_requires_exact_lifecycle_clock_policy_and_single_generation(self):
        f = Fixture()
        with self.assertRaises(issued.OwnerSessionIssueError):
            f.registry.attach_lifecycle(True)
        other = OwnerSessionLifecycle(policy=f.owner, binding=f.binding, verifier=f.registry, freshness=f.freshness, clock=f.clock)
        with self.assertRaises(issued.OwnerSessionIssueError):
            f.registry.attach_lifecycle(other)
        f.lifecycle._generation = uuid4().int  # Adversarial process-generation change, not app behavior.
        with self.assertRaises(issued.OwnerSessionIssueError):
            f.registry.attach_lifecycle(f.lifecycle)
        self.assertIsNone(f.registry.verify_presented(token_digest="0" * 64, process_generation=other.process_generation))


@unittest.skipUnless(exact_crypto(), "Exact optional JOSE pair required for genuine signed composition")
class SignedOwnerSessionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from joserfc import jwk
        cls.signer = jwk.generate_key("RSA", 2048, parameters={"kid": "synthetic-key", "alg": "RS256", "use": "sig"})

    @classmethod
    def tearDownClass(cls):
        del cls.signer

    def fixture(self, **options):
        return Fixture(self.signer, **options)

    def denied(self, f, code, callback=None):
        with self.assertRaises(issued.OwnerSessionIssueError) as error:
            f.issue(callback)
        self.assertEqual(error.exception.code, code)
        self.assertFalse(f.registry.snapshot()["pending"])

    def test_actual_signed_callback_digest_only_registry_and_lifecycle_false(self):
        f = self.fixture()
        result = f.issue()
        snapshot = f.registry.verify_presented(token_digest=_digest(result.presentation), process_generation=f.lifecycle.process_generation)
        self.assertTrue(type(snapshot).__name__ == "PresentedSessionSnapshot")
        self.assertTrue(snapshot.session_id == result.session_id and snapshot.process_generation == f.lifecycle.process_generation)
        self.assertEqual(repr(result), "IssuedOwnerSession(<redacted>)")
        self.assertEqual(result.expires_at_utc, 2100.0)
        self.assertFalse(result.metadata()["authenticated"])
        self.assertTrue(result.presentation not in repr(f.registry._records))
        self.assertTrue(all(record.snapshot.token_digest == _digest(result.presentation) for record in f.registry._records.values()))
        decision = f.lifecycle.check(result.presentation, scope=f.scope).metadata()
        self.assertEqual(decision["reason_code"], "ports_matched_requires_adapter_proof")
        self.assertFalse(decision["authenticated"])

    def test_callback_replay_does_not_issue_again(self):
        f = self.fixture()
        callback = f.callback()
        f.issue(callback)
        self.denied(f, "callback_rejected", callback)
        self.assertEqual(f.http.send.call_count, 1)
        self.assertEqual(f.registry.snapshot()["tracked"], 1)

    def test_signed_foreign_subject_issuer_client_cannot_issue(self):
        for change in ({"sub": "foreign-subject"}, {"iss": "https://foreign.invalid"}, {"aud": "foreign-client"}):
            f = self.fixture()
            f.claim_changes = change
            self.denied(f, "callback_rejected")
            self.assertEqual(f.registry.snapshot()["tracked"], 0)

    def test_real_signature_refusal_publishes_no_capability(self):
        f = self.fixture()
        f.bad_signature = True
        self.denied(f, "callback_rejected")
        self.assertEqual(f.registry.snapshot()["tracked"], 0)

    def test_independent_current_owner_binding_mismatch_before_exchange(self):
        for change in ({"state": "revoked"}, {"revision": 2}, {"epoch": 1}, {"owner_principal_id": UUID(int=3)}, {"subject": "foreign"}):
            f = self.fixture()
            f.binding_port.load_current.return_value = replace(f.binding, **change)
            self.denied(f, "authority_rejected")
            f.http.send.assert_not_called()
        f = self.fixture()
        f.owner_port.load_current.return_value = replace(f.owner, enabled=False)
        self.denied(f, "authority_rejected")
        f.http.send.assert_not_called()

    def test_post_callback_authority_change_blocks_publication(self):
        f = self.fixture()
        f.during_http = lambda: setattr(f.binding_port.load_current, "return_value", replace(f.binding, state="revoked"))
        self.denied(f, "authority_rejected")
        self.assertEqual(f.registry.snapshot()["tracked"], 0)

    def test_reentrant_revocation_during_actual_callback_is_terminal(self):
        f = self.fixture()
        f.during_http = f.registry.revoke_all
        self.denied(f, "revoked")
        self.assertEqual(f.registry.snapshot()["tracked"], 0)

    def test_reentrant_issuance_is_bounded_before_callback(self):
        f = self.fixture()
        nested = f.callback()
        observed = []
        def reenter():
            try:
                f.issue(nested)
            except issued.OwnerSessionIssueError as error:
                observed.append(error.code)
        f.during_http = reenter
        f.issue()
        self.assertEqual(observed, ["busy"])
        self.assertEqual(f.registry.snapshot()["tracked"], 1)

    def test_exact_issued_expiry_and_local_absolute_limit_not_extended(self):
        f = self.fixture(limits=SessionLimits(2, 60, 20))
        result = f.issue()
        self.assertEqual(result.expires_at_utc, 2050.0)  # iat1990 +60, not now2000 +60.
        snapshot = f.registry.verify_presented(token_digest=_digest(result.presentation), process_generation=f.lifecycle.process_generation)
        self.assertEqual(snapshot.issued_at, 990.0)
        f.clock.advance(49)
        self.assertIsNotNone(f.registry.verify_presented(token_digest=_digest(result.presentation), process_generation=f.lifecycle.process_generation))
        f.clock.advance(1)
        self.assertIsNone(f.registry.verify_presented(token_digest=_digest(result.presentation), process_generation=f.lifecycle.process_generation))

    def test_logout_tombstone_capacity_then_expiry_reclaims(self):
        f = self.fixture(limits=SessionLimits(1, 60, 20))
        result = f.issue()
        self.assertTrue(f.registry.logout(result.presentation))
        self.assertIsNone(f.registry.verify_presented(token_digest=_digest(result.presentation), process_generation=f.lifecycle.process_generation))
        self.denied(f, "capacity")
        f.clock.advance(51)
        f.issue()
        self.assertEqual(f.registry.snapshot()["tracked"], 1)

    def test_current_binding_and_exact_generation_checked_on_presentation(self):
        f = self.fixture()
        result = f.issue()
        self.assertIsNone(f.registry.verify_presented(token_digest=_digest(result.presentation), process_generation=uuid4()))
        f.binding_port.load_current.return_value = replace(f.binding, epoch=1)
        self.assertIsNone(f.registry.verify_presented(token_digest=_digest(result.presentation), process_generation=f.lifecycle.process_generation))
        f.binding_port.load_current.return_value = f.binding
        self.assertIsNone(f.registry.verify_presented(token_digest=_digest(result.presentation), process_generation=f.lifecycle.process_generation))

    def test_lifecycle_retains_idle_and_fresh_grant_gate(self):
        f = self.fixture(limits=SessionLimits(2, 120, 20))
        result = f.issue()
        for _ in range(2):
            decision = f.lifecycle.check(result.presentation, scope=f.scope).metadata()
            self.assertEqual(decision["reason_code"], "ports_matched_requires_adapter_proof")
            self.assertFalse(decision["authenticated"])
            f.clock.advance(10)
        f.freshness.load_current.side_effect = lambda **kw: FreshSessionAuthority(kw["session"], kw["scope"], "active", "denied")
        self.assertEqual(f.lifecycle.check(result.presentation, scope=f.scope).reason_code, "grant_denied")
        f.clock.advance(10)
        self.assertEqual(f.lifecycle.check(result.presentation, scope=f.scope).reason_code, "idle_expired")

    def test_clock_regression_or_domain_shift_revokes_registry(self):
        for shift in ("backward", "domain"):
            f = self.fixture()
            result = f.issue()
            f.clock.wall += -1 if shift == "backward" else 10
            self.assertIsNone(f.registry.verify_presented(token_digest=_digest(result.presentation), process_generation=f.lifecycle.process_generation))
            self.assertEqual(f.registry.snapshot()["revoked"], 1)

    def test_entropy_collision_cannot_overwrite_existing_capability(self):
        f = self.fixture()
        result = f.issue()
        callback = f.callback()
        raw = base64.urlsafe_b64decode(result.presentation + "=")
        with patch.object(issued.secrets, "token_bytes", return_value=raw):
            self.denied(f, "entropy_unavailable", callback)
        self.assertIsNotNone(f.registry.verify_presented(token_digest=_digest(result.presentation), process_generation=f.lifecycle.process_generation))
        self.assertEqual(f.registry.snapshot()["tracked"], 1)

    def test_reentrant_logout_in_current_binding_cannot_restore_record(self):
        f = self.fixture()
        result = f.issue()
        def current(**options):
            f.registry.logout(result.presentation)
            return f.binding
        f.binding_port.load_current.side_effect = current
        self.assertIsNone(f.registry.verify_presented(token_digest=_digest(result.presentation), process_generation=f.lifecycle.process_generation))
        self.assertEqual(f.registry.snapshot()["revoked"], 1)

    def test_binding_changes_owner_policy_during_final_publication_revoke_terminal(self):
        for change in ({"enabled": False}, {"expected_revision": 2}):
            f = self.fixture()
            known = f.issue()
            initial_calls = f.binding_port.load_current.call_count
            def binding(**options):
                if f.binding_port.load_current.call_count == initial_calls + 3:
                    f.owner_port.load_current.return_value = replace(f.owner, **change)
                return f.binding
            f.binding_port.load_current.side_effect = binding
            self.denied(f, "authority_rejected")
            self.assertEqual(f.http.send.call_count, 2)  # Second actual signed exchange completed.
            self.assertEqual(f.registry.snapshot()["tracked"], 1)  # No second capability was published.
            self.assertEqual(f.registry.snapshot()["revoked"], 1)
            f.owner_port.load_current.return_value = f.owner
            f.binding_port.load_current.side_effect = None
            self.assertIsNone(f.registry.verify_presented(token_digest=_digest(known.presentation), process_generation=f.lifecycle.process_generation))

    def test_binding_changes_owner_policy_during_presentation_revoke_terminal(self):
        for change in ({"enabled": False}, {"expected_revision": 2}):
            f = self.fixture()
            known = f.issue()
            def binding(**options):
                f.owner_port.load_current.return_value = replace(f.owner, **change)
                return f.binding
            f.binding_port.load_current.side_effect = binding
            self.assertIsNone(f.registry.verify_presented(token_digest=_digest(known.presentation), process_generation=f.lifecycle.process_generation))
            self.assertEqual(f.registry.snapshot()["revoked"], 1)
            f.owner_port.load_current.return_value = f.owner
            f.binding_port.load_current.side_effect = None
            self.assertIsNone(f.registry.verify_presented(token_digest=_digest(known.presentation), process_generation=f.lifecycle.process_generation))


if __name__ == "__main__":
    if sys.argv[1:] == ["--require-signed"]:
        if not exact_crypto():
            raise SystemExit("Exact optional dependency prerequisite missing")
        suite = unittest.TestSuite(unittest.defaultTestLoader.loadTestsFromTestCase(case)
                                   for case in (InertOwnerSessionTests, SignedOwnerSessionTests))
        if suite.countTestCases() != EXPECTED_TEST_COUNT:
            raise SystemExit("Exact owner issuance test count required")
        result = unittest.TextTestRunner(verbosity=2).run(suite)
        raise SystemExit(0 if result.wasSuccessful() and result.testsRun == EXPECTED_TEST_COUNT and not result.skipped else 1)
    unittest.main(verbosity=2)

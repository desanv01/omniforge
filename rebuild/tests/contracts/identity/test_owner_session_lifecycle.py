"""Synthetic presented sessions and fake exact ports; never issue real login."""

from dataclasses import replace
import hashlib
import json
import math
import secrets
import unittest
from unittest.mock import Mock, patch
from uuid import uuid4

from services.api.identity.contracts import (
    AdapterObservation, BindingDecision, OwnerBindingSnapshot, OwnerIdentityPolicy,
)
from services.api.identity.sessions import (
    FreshSessionAuthority, OwnerSessionLifecycle, PresentedSessionSnapshot,
    SessionContractError, SessionDecision, SessionLimits, SessionScope,
)


class LifecycleTests(unittest.TestCase):
    def setUp(self):
        self.now = 100.0
        self.owner = uuid4()
        self.policy = OwnerIdentityPolicy(self.owner, "https://identity.invalid", enabled=True)
        self.binding = OwnerBindingSnapshot(self.owner, self.policy.issuer, "opaque-owner")
        self.scope = SessionScope(uuid4(), "read")
        self.verifier = Mock(spec=["verify_presented"])
        self.freshness = Mock(spec=["load_current"])
        self.freshness.load_current.side_effect = lambda **arguments: FreshSessionAuthority(
            arguments["session"], arguments["scope"], "active", "allowed")
        self.tokens, self.verified = [], {}
        self.manager = self.manager_for()
        self.verifier.verify_presented.side_effect = lambda **arguments: self.verified.get(arguments["token_digest"])
        self.token = self.synthetic()

    def manager_for(self, **arguments):
        options = dict(policy=self.policy, binding=self.binding, verifier=self.verifier,
                       freshness=self.freshness, clock=lambda: self.now)
        options.update(arguments)
        return OwnerSessionLifecycle(**options)

    def synthetic(self, *, issued=None, seen=None):
        token = secrets.token_urlsafe(32)
        digest = hashlib.sha256(token.encode()).hexdigest()
        self.tokens.append(token)
        self.verified[digest] = PresentedSessionSnapshot(uuid4(), digest, self.manager.process_generation,
            self.owner, self.policy.issuer, self.binding.subject, 1, 0,
            self.now if issued is None else issued, self.now if seen is None else seen)
        return token

    def check(self, token=None, manager=None, scope=None):
        return (self.manager if manager is None else manager).check(
            self.token if token is None else token, scope=self.scope if scope is None else scope).metadata()

    def test_match_is_conditional_unverified_and_disabled_is_default(self):
        result = self.check()
        self.assertEqual(result["status"], "matched")
        self.assertFalse(result["authenticated"])
        self.assertIn("unverified", result["provenance"])
        disabled = self.manager_for(policy=replace(self.policy, enabled=False))
        self.verifier.reset_mock()
        self.assertEqual(self.check(manager=disabled)["reason_code"], "disabled")
        self.verifier.verify_presented.assert_not_called()
        self.assertFalse(hasattr(self.manager, "issue"))
        self.assertFalse(hasattr(self.manager, "login"))

    def test_raw_claim_boolean_and_e5_metadata_candidate_cannot_verify(self):
        for value in (True, False, {"verified": True}, BindingDecision("snapshot_match_requires_verification"),
                      AdapterObservation(self.owner, self.policy.issuer, self.binding.subject)):
            self.verifier.verify_presented.side_effect = None
            self.verifier.verify_presented.return_value = value
            self.assertEqual(self.check()["status"], "denied")
        self.assertEqual(self.manager.snapshot()["tracked"], 0)

    def test_malformed_presentations_and_unknown_session_never_authenticate(self):
        for token in ("", "token", self.token + "=", self.token.encode(), {"verified": True}):
            self.assertEqual(self.check(token=token)["reason_code"], "invalid_presentation")
        self.verifier.verify_presented.assert_not_called()
        self.assertEqual(self.check(token=secrets.token_urlsafe(32))["reason_code"], "unknown_session")

    def test_wrong_generation_restart_loses_prior_presentations(self):
        self.assertEqual(self.check()["status"], "matched")
        restarted = self.manager_for()
        self.assertNotEqual(restarted.process_generation, self.manager.process_generation)
        self.assertEqual(self.check(manager=restarted)["reason_code"], "wrong_generation")
        self.assertEqual(restarted.snapshot()["tracked"], 0)

    def test_exact_owner_issuer_subject_revision_epoch_and_digest(self):
        digest = hashlib.sha256(self.token.encode()).hexdigest()
        original = self.verified[digest]
        for change in ({"owner_principal_id": uuid4()}, {"issuer": self.policy.issuer + "/"},
                       {"subject": "other"}, {"binding_revision": 2}, {"binding_epoch": 1},
                       {"token_digest": "0" * 64}, {"binding_epoch": True}):
            self.verified[digest] = replace(original, **change)
            self.assertEqual(self.check()["status"], "denied")
        self.assertEqual(self.manager.snapshot()["tracked"], 0)

    def test_count_and_revocation_tombstones_are_bounded(self):
        second, third = self.synthetic(), self.synthetic()
        self.assertEqual(self.check()["status"], "matched")
        self.assertEqual(self.check(token=second)["status"], "matched")
        self.assertEqual(self.check(token=third)["reason_code"], "capacity")
        self.assertTrue(self.manager.revoke(self.token))
        self.assertEqual(self.check()["reason_code"], "revoked")
        self.assertEqual(self.check(token=third)["reason_code"], "capacity")
        self.assertEqual(self.manager.snapshot(), {"tracked": 2, "blocked": 1, "capacity": 2, "authenticated": False})
        self.assertFalse(self.manager.revoke(secrets.token_urlsafe(32)))
        self.assertEqual(self.manager.snapshot()["tracked"], 2)

    def test_idle_boundary_expires_without_resurrection(self):
        self.assertEqual(self.check()["status"], "matched")
        self.now = 220
        self.assertEqual(self.check()["reason_code"], "idle_expired")
        self.now = 221
        self.assertEqual(self.check()["reason_code"], "idle_expired")

    def test_success_updates_idle_but_never_extends_absolute_ttl(self):
        self.assertEqual(self.check()["status"], "matched")
        for now in (200, 300, 399):
            self.now = now
            self.assertEqual(self.check()["status"], "matched")
        self.now = 400
        self.assertEqual(self.check()["reason_code"], "expired")

    def test_grant_denial_is_scope_exact_and_does_not_extend_idle(self):
        self.assertEqual(self.check()["status"], "matched")
        self.freshness.load_current.side_effect = lambda **arguments: FreshSessionAuthority(
            arguments["session"], arguments["scope"], "active", "denied")
        self.now = 200
        self.assertEqual(self.check()["reason_code"], "grant_denied")
        self.now = 220
        self.assertEqual(self.check()["reason_code"], "idle_expired")

    def test_current_binding_revocation_cannot_be_reversed_by_old_port_result(self):
        self.freshness.load_current.side_effect = lambda **arguments: FreshSessionAuthority(
            arguments["session"], arguments["scope"], "revoked", "allowed")
        self.assertEqual(self.check()["reason_code"], "binding_revoked")
        self.freshness.load_current.side_effect = lambda **arguments: FreshSessionAuthority(
            arguments["session"], arguments["scope"], "active", "allowed")
        self.assertEqual(self.check()["reason_code"], "revoked")

    def test_current_epoch_change_invalidates_session(self):
        self.freshness.load_current.side_effect = lambda **arguments: FreshSessionAuthority(
            replace(arguments["session"], binding_epoch=1), arguments["scope"], "active", "allowed")
        self.assertEqual(self.check()["reason_code"], "binding_changed")
        self.assertEqual(self.check()["reason_code"], "binding_changed")

    def test_verifier_and_freshness_failure_is_fixed_no_retry_no_cached_allow(self):
        self.assertEqual(self.check()["status"], "matched")
        for error in (RuntimeError("synthetic-private-detail"), KeyboardInterrupt()):
            self.verifier.verify_presented.side_effect = error
            before = self.verifier.verify_presented.call_count
            result = self.check()
            self.assertEqual(result["reason_code"], "verifier_unavailable")
            self.assertEqual(self.verifier.verify_presented.call_count, before + 1)
            self.assertTrue("synthetic-private-detail" not in json.dumps(result))
        self.verifier.verify_presented.side_effect = lambda **arguments: self.verified.get(arguments["token_digest"])
        self.freshness.load_current.side_effect = RuntimeError("synthetic-private-detail")
        self.assertEqual(self.check()["reason_code"], "authority_unavailable")

    def test_raw_freshness_permission_or_foreign_scope_refused(self):
        for value in (True, {"allowed": True}, None):
            self.freshness.load_current.side_effect = None
            self.freshness.load_current.return_value = value
            self.assertEqual(self.check()["reason_code"], "invalid_authority")
        self.freshness.load_current.side_effect = lambda **arguments: FreshSessionAuthority(
            arguments["session"], SessionScope(uuid4(), "write"), "active", "allowed")
        self.assertEqual(self.check()["reason_code"], "invalid_authority")

    def test_reentrant_revoke_during_freshness_cannot_be_overwritten(self):
        def current(**arguments):
            self.assertTrue(self.manager.revoke(self.token))
            return FreshSessionAuthority(arguments["session"], arguments["scope"], "active", "allowed")
        self.freshness.load_current.side_effect = current
        self.assertEqual(self.check()["reason_code"], "revoked")

    def test_first_verifier_reentry_admits_then_revokes_without_outer_revival(self):
        entered = False
        def verify(**arguments):
            nonlocal entered
            if not entered:
                entered = True
                self.assertEqual(self.check()["status"], "matched")
                self.assertTrue(self.manager.revoke(self.token))
            return self.verified[arguments["token_digest"]]
        self.verifier.verify_presented.side_effect = verify
        self.assertEqual(self.manager.snapshot()["tracked"], 0)
        self.assertEqual(self.check()["reason_code"], "revoked")
        self.assertEqual(self.verifier.verify_presented.call_count, 2)
        self.assertEqual(self.freshness.load_current.call_count, 1)  # Nested admission only.
        self.assertEqual(self.manager.snapshot()["blocked"], 1)
        self.assertEqual(self.check()["reason_code"], "revoked")
        self.assertEqual(self.verifier.verify_presented.call_count, 2)
        self.assertEqual(self.manager.snapshot()["tracked"], 1)

    def test_callback_duration_is_rechecked_against_ttl(self):
        def slow(**arguments):
            self.now = 400
            return FreshSessionAuthority(arguments["session"], arguments["scope"], "active", "allowed")
        self.freshness.load_current.side_effect = slow
        self.assertEqual(self.check()["reason_code"], "expired")

    def test_clock_reversal_nonfinite_future_and_limits_fail_closed(self):
        self.assertEqual(self.check()["status"], "matched")
        for now in (99, math.nan, math.inf, -1):
            self.now = now
            self.assertEqual(self.check()["reason_code"], "clock_invalid")
        for limits in (SessionLimits(count=3), SessionLimits(count=True),
                       SessionLimits(absolute_seconds=301), SessionLimits(idle_seconds=121),
                       SessionLimits(absolute_seconds=10, idle_seconds=11)):
            with self.assertRaises(SessionContractError):
                self.manager_for(limits=limits)

    def test_port_outputs_and_result_metadata_are_detached_and_redacted(self):
        self.assertEqual(self.check()["status"], "matched")
        digest = hashlib.sha256(self.token.encode()).hexdigest()
        original = self.verified[digest]
        object.__setattr__(original, "issued_at", 999)
        self.assertEqual(self.manager.snapshot()["tracked"], 1)
        result = self.manager.snapshot()
        result["tracked"] = 99
        self.assertEqual(self.manager.snapshot()["tracked"], 1)
        for item in (self.manager, original, SessionDecision(self.token)):
            self.assertIn("<redacted>", repr(item))
            for marker in (self.token, digest, self.binding.subject, self.policy.issuer):
                self.assertTrue(marker not in repr(item))
        self.assertTrue(self.token not in json.dumps(SessionDecision(self.token).metadata()))

    def test_no_default_io_or_real_auth_and_invalid_scope(self):
        with patch("socket.create_connection", side_effect=AssertionError("No network")), \
             patch("pathlib.Path.read_text", side_effect=AssertionError("No config")):
            self.assertEqual(self.check()["status"], "matched")
        self.assertEqual(self.check(scope={"can_write": True})["reason_code"], "invalid_scope")


if __name__ == "__main__":
    unittest.main(verbosity=2)

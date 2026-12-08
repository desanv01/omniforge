"""Offline fake local-verifier/current-state checks; no OS auth or recovery login."""

import base64
from dataclasses import replace
import unittest
from unittest.mock import Mock, patch
from uuid import UUID

from services.api.identity import owner_recovery as recovery
from services.api.identity.contracts import OwnerIdentityPolicy, OwnerBindingSnapshot
from services.api.identity.oidc_code_exchange import CodeExchange, CodeExchangePolicy
from services.api.identity.oidc_owner_sessions import OwnerSessionIssuer, OwnerSessionIssuePolicy, _IssuedRecord
from services.api.identity.sessions import OwnerSessionLifecycle, PresentedSessionSnapshot, _digest


class Clock:
    def __init__(self):
        self.mono, self.wall, self.calls = 100.0, 1000.0, 0

    def __call__(self):
        self.calls += 1
        return self.mono

    def utc(self):
        return self.wall

    def advance(self, seconds):
        self.mono += seconds
        self.wall += seconds


class OwnerRecoveryTests(unittest.TestCase):
    def setUp(self):
        self.clock = Clock()
        self.owner = OwnerIdentityPolicy(UUID(int=1), "https://issuer.invalid", enabled=True)
        self.binding = OwnerBindingSnapshot(UUID(int=1), self.owner.issuer, "opaque-owner")
        self.policy = recovery.OwnerRecoveryPolicy(self.owner, self.binding, "synthetic-client", enabled=True, ttl_seconds=30)
        self.current, self.persisted, self.verifier = Mock(), Mock(), Mock()
        self.current.load_current.return_value = self.owner
        self.persisted.load_current.return_value = self.binding
        self.unused_context, self.unused_credentials, self.unused_transport = Mock(), Mock(), Mock()
        exchange = CodeExchange(CodeExchangePolicy(self.owner.issuer, self.policy.client_id,
            "http://127.0.0.1:8123/not-mounted", "https://issuer.invalid/token"), transactions=self.transactions(),
            issuer_context=self.unused_context, credentials=self.unused_credentials, transport=self.unused_transport)
        self.sessions = OwnerSessionIssuer(OwnerSessionIssuePolicy(self.owner, self.binding.subject,
            self.policy.client_id, enabled=True), exchange=exchange, current_policy=self.current,
            persisted_binding=self.persisted, monotonic_clock=self.clock, utc_clock=self.clock.utc)
        self.lifecycle = OwnerSessionLifecycle(policy=self.owner, binding=self.binding, verifier=self.sessions,
            freshness=Mock(), clock=self.clock)
        self.sessions.attach_lifecycle(self.lifecycle)
        self.presentation = base64.urlsafe_b64encode(b"r" * 32).rstrip(b"=").decode()
        self.verifier.verify_local_and_consume.side_effect = self.observation
        self.boundary = self.make()

    def transactions(self):
        from services.api.identity.oidc_code_transaction import CodeTransactions, CodeTransactionPolicy
        return CodeTransactions(CodeTransactionPolicy(self.owner.issuer, self.policy.client_id,
            "http://127.0.0.1:8123/not-mounted"), clock=self.clock)

    def make(self, policy=None):
        return recovery.OwnerRecovery(policy or self.policy, current_policy=self.current,
            persisted_binding=self.persisted, verifier=self.verifier, sessions=self.sessions,
            monotonic_clock=self.clock, utc_clock=self.clock.utc)

    def observation(self, *, presentation, request):
        return recovery.LocalRecoveryReceipt(UUID(int=9), _digest(presentation), request,
            self.clock.wall, request.expires_at_utc)

    def consume(self, request=None, boundary=None, presentation=None):
        boundary = boundary or self.boundary
        request = request or boundary.begin()
        return boundary.consume(request.request_id, presentation=self.presentation if presentation is None else presentation)

    def seed_unverified_registry_record(self):
        # Synthetic storage fixture, never an issued/verified login or authority proof.
        token = base64.urlsafe_b64encode(b"s" * 32).rstrip(b"=").decode()
        snapshot = PresentedSessionSnapshot(UUID(int=7), _digest(token), self.lifecycle.process_generation,
            self.owner.owner_principal_id, self.owner.issuer, self.binding.subject, 1, 0, 90.0, 100.0)
        self.sessions._records[_digest(token)] = _IssuedRecord(snapshot, 1100.0, 200.0)
        return token

    def test_default_off_touches_no_auth_clock_or_credential_ports(self):
        boundary = self.make(replace(self.policy, enabled=False))
        for operation in (boundary.begin, lambda: boundary.consume(True, presentation=True), lambda: boundary.cancel(True)):
            with self.assertRaises(recovery.OwnerRecoveryError) as caught:
                operation()
            self.assertEqual(caught.exception.code, "disabled")
        self.assertEqual(self.clock.calls, 0)
        self.assertFalse(self.current.mock_calls or self.persisted.mock_calls or self.verifier.mock_calls)
        self.assertFalse(self.unused_credentials.mock_calls or self.unused_transport.mock_calls)

    def test_receipt_consumption_invalidates_only_never_issues_authority(self):
        token = self.seed_unverified_registry_record()
        self.assertIsNotNone(self.sessions.verify_presented(token_digest=_digest(token), process_generation=self.lifecycle.process_generation))
        request = self.boundary.begin()
        decision = self.consume(request)
        self.assertEqual(decision.state, "consumed")
        self.assertTrue(decision.sessions_invalidated)
        self.assertFalse(decision.metadata()["authenticated"] or decision.metadata()["authorization_granted"])
        self.assertIsNone(self.sessions.verify_presented(token_digest=_digest(token), process_generation=self.lifecycle.process_generation))
        self.assertEqual(self.sessions.snapshot()["revoked"], 1)
        self.assertEqual([event.state for event in self.boundary.audit(request.request_id)], ["pending", "verifying", "consumed"])
        self.assertFalse(self.unused_credentials.mock_calls or self.unused_transport.mock_calls)

    def test_no_caller_boolean_claim_or_receipt_object_can_authorize(self):
        for value in (True, {"verified": True}, recovery.LocalRecoveryReceipt(UUID(int=9), "0" * 64,
                    self.boundary.begin(), 1000, 1030)):
            result = self.consume(presentation=value)
            self.assertEqual(result.reason, "invalid_receipt")
        self.verifier.verify_local_and_consume.assert_not_called()

    def test_wrong_owner_client_epoch_revision_generation_and_request_refused(self):
        for change in ({"owner_principal_id": UUID(int=2)}, {"client_id": "foreign"}, {"epoch": 1}, {"revision": 2},
                       {"revision": True}, {"process_generation": UUID(int=8)}, {"request_id": UUID(int=6)},
                       {"issuer": "https://foreign.invalid"}, {"purpose": "issue_session"}):
            boundary = self.make()
            def wrong(*, presentation, request):
                return replace(self.observation(presentation=presentation, request=request), request=replace(request, **change))
            self.verifier.verify_local_and_consume.side_effect = wrong
            self.assertEqual(self.consume(boundary=boundary).reason, "invalid_receipt")
        self.assertEqual(self.sessions.snapshot()["tracked"], 0)

    def test_receipt_timestamps_cannot_precede_or_outlive_request(self):
        for change in ({"issued_at_utc": 999.0}, {"expires_at_utc": 1031.0}, {"expires_at_utc": 1000.0}, {"issued_at_utc": True}):
            boundary = self.make()
            self.verifier.verify_local_and_consume.side_effect = lambda **kw: replace(self.observation(**kw), **change)
            self.assertEqual(self.consume(boundary=boundary).reason, "invalid_receipt")

    def test_exact_expiry_and_receipt_expiry_during_verification(self):
        request = self.boundary.begin()
        self.clock.advance(30)
        self.assertEqual(self.consume(request).state, "expired")
        self.verifier.verify_local_and_consume.assert_not_called()
        def expire(**kw):
            result = replace(self.observation(**kw), expires_at_utc=self.clock.wall + 5)
            self.clock.advance(5)
            return result
        self.verifier.verify_local_and_consume.side_effect = expire
        self.assertEqual(self.consume(boundary=self.make()).state, "expired")

    def test_capacity_retains_terminal_tombstones_until_deadline(self):
        boundary = self.make(replace(self.policy, count=1))
        request = boundary.begin()
        old = self.observation(presentation=self.presentation, request=request)
        self.consume(request, boundary)
        with self.assertRaises(recovery.OwnerRecoveryError) as error:
            boundary.begin()
        self.assertEqual(error.exception.code, "capacity")
        self.clock.advance(30)
        new_request = boundary.begin()
        self.verifier.verify_local_and_consume.return_value = old
        self.verifier.verify_local_and_consume.side_effect = None
        self.assertEqual(self.consume(new_request, boundary).reason, "invalid_receipt")

    def test_same_request_and_receipt_replay_cannot_return_second_candidate(self):
        request = self.boundary.begin()
        self.consume(request)
        replay = self.consume(request)
        self.assertEqual((replay.state, replay.reason), ("rejected", "receipt_replayed"))
        other = self.consume()
        self.assertEqual(other.reason, "receipt_replayed")
        self.assertEqual(self.verifier.verify_local_and_consume.call_count, 1)

    def test_distinct_presentations_same_receipt_id_are_replayed(self):
        self.consume()
        other = base64.urlsafe_b64encode(b"x" * 32).rstrip(b"=").decode()
        result = self.consume(presentation=other)
        self.assertEqual(result.reason, "receipt_replayed")

    def test_cancel_before_verification_is_terminal_without_invalidation(self):
        request = self.boundary.begin()
        self.boundary.cancel(request.request_id)
        self.assertEqual(self.consume(request).state, "cancelled")
        self.assertEqual([event.state for event in self.boundary.audit(request.request_id)], ["pending", "cancelled"])
        self.verifier.verify_local_and_consume.assert_not_called()

    def test_reentrant_cancel_spends_request_without_restoring_sessions(self):
        token = self.seed_unverified_registry_record()
        def cancelled(**kw):
            self.boundary.cancel(kw["request"].request_id)
            return self.observation(**kw)
        self.verifier.verify_local_and_consume.side_effect = cancelled
        result = self.consume()
        self.assertEqual(result.state, "cancelled")
        self.assertFalse(result.sessions_invalidated)
        self.assertFalse(self.sessions._records[_digest(token)].revoked)

    def test_reentrant_duplicate_is_refused_and_verifier_called_once(self):
        decisions = []
        def recurse(**kw):
            decisions.append(self.boundary.consume(kw["request"].request_id, presentation=kw["presentation"]))
            return self.observation(**kw)
        self.verifier.verify_local_and_consume.side_effect = recurse
        self.assertEqual(self.consume().state, "consumed")
        self.assertEqual(decisions[0].reason, "receipt_replayed")
        self.assertEqual(self.verifier.verify_local_and_consume.call_count, 1)

    def test_binding_policy_change_or_verifier_refusal_fails_closed(self):
        def changed(**kw):
            self.current.load_current.return_value = replace(self.owner, enabled=False)
            return self.binding
        self.persisted.load_current.side_effect = changed
        self.assertEqual(self.consume().reason, "authority_changed")
        self.verifier.verify_local_and_consume.assert_not_called()
        self.persisted.load_current.side_effect = None
        self.current.load_current.return_value = self.owner
        self.verifier.verify_local_and_consume.side_effect = RuntimeError("PRIVATE-ERROR")
        self.assertEqual(self.consume(boundary=self.make()).reason, "verifier_unavailable")

    def test_failure_after_invalidation_keeps_revocation_terminal(self):
        token = self.seed_unverified_registry_record()
        def changed(**kw):
            if self.persisted.load_current.call_count == 3:
                self.current.load_current.return_value = replace(self.owner, enabled=False)
            return self.binding
        self.persisted.load_current.side_effect = changed
        result = self.consume()
        self.assertEqual(result.reason, "authority_changed")
        self.assertTrue(result.sessions_invalidated)
        self.current.load_current.return_value = self.owner
        self.persisted.load_current.side_effect = None
        self.assertIsNone(self.sessions.verify_presented(token_digest=_digest(token), process_generation=self.lifecycle.process_generation))

    def test_invalidation_failure_is_a_terminal_audit_outcome(self):
        request = self.boundary.begin()
        with patch.object(OwnerSessionIssuer, "revoke_all", side_effect=RuntimeError("PRIVATE-ERROR")):
            decision = self.consume(request)
        self.assertEqual((decision.state, decision.reason), ("failed", "invalidation_failed"))
        self.assertEqual(self.consume(request).state, "failed")

    def test_clock_regression_and_reentrant_expired_pruning_are_bounded(self):
        request = self.boundary.begin()
        self.clock.mono -= 1
        with self.assertRaises(recovery.OwnerRecoveryError) as error:
            self.consume(request)
        self.assertEqual(error.exception.code, "clock_invalid")
        self.assertEqual(self.boundary.audit(request.request_id)[-1].reason, "clock_invalid")
        self.clock.advance(1)
        boundary = self.make(replace(self.policy, count=1))
        decisions = []
        def cancelled(**kw):
            boundary.cancel(kw["request"].request_id)
            self.clock.advance(30)
            try:
                boundary.begin()
            except recovery.OwnerRecoveryError as caught:
                decisions.append(caught.code)
            return recovery.LocalRecoveryReceipt(UUID(int=9), _digest(kw["presentation"]), kw["request"],
                kw["request"].issued_at_utc, kw["request"].expires_at_utc)
        self.verifier.verify_local_and_consume.side_effect = cancelled
        self.assertEqual(self.consume(boundary=boundary).state, "cancelled")
        self.assertEqual(decisions, ["capacity"])
        self.assertIsInstance(boundary.begin(), recovery.RecoveryRequest)

    def test_revoked_binding_candidate_does_not_resurrect_binding_or_session(self):
        token = self.seed_unverified_registry_record()
        owner = replace(self.owner, enabled=False, expected_revision=2, expected_epoch=1)
        binding = replace(self.binding, state="revoked", revision=2, epoch=1)
        self.current.load_current.return_value, self.persisted.load_current.return_value = owner, binding
        boundary = self.make(replace(self.policy, owner=owner, binding=binding))
        result = self.consume(boundary=boundary)
        self.assertEqual(result.state, "consumed")
        self.assertFalse(result.metadata()["authorization_granted"])
        self.assertEqual(self.persisted.load_current.return_value.state, "revoked")
        self.assertIsNone(self.sessions.verify_presented(token_digest=_digest(token), process_generation=self.lifecycle.process_generation))

    def test_redaction_closed_audit_and_cross_client_configuration(self):
        request = self.boundary.begin()
        decision = self.consume(request)
        for item in (self.policy, self.boundary, request, decision, *self.boundary.audit(request.request_id)):
            self.assertEqual(repr(item), type(item).__name__ + "(<redacted>)")
            self.assertTrue(self.presentation not in repr(item))
        self.assertLessEqual(len(self.boundary.audit(request.request_id)), 4)
        with self.assertRaises(recovery.OwnerRecoveryError) as error:
            self.make(replace(self.policy, client_id="foreign-client"))
        self.assertEqual(error.exception.code, "invalid_policy")
        self.assertEqual(self.boundary.audit(UUID(int=9)), ())

    def test_verifier_mutating_actual_argument_scope_or_deadline_cannot_invalidate(self):
        token = self.seed_unverified_registry_record()
        epoch = self.sessions._epoch
        for change in ({"owner_principal_id": UUID(int=2)}, {"client_id": "foreign-client"}, {"expires_at_utc": 1060.0}):
            boundary = self.make()
            request = boundary.begin()
            def mutate(*, presentation, request):
                for name, value in change.items():
                    object.__setattr__(request, name, value)  # Mutate the actual callback argument.
                return recovery.LocalRecoveryReceipt(UUID(int=9), _digest(presentation), request,
                    self.clock.wall, request.expires_at_utc)
            self.verifier.verify_local_and_consume.side_effect = mutate
            with patch.object(OwnerSessionIssuer, "revoke_all", side_effect=AssertionError("No invalidation permitted")) as revoke:
                result = self.consume(request, boundary)
                revoke.assert_not_called()
            self.assertEqual((result.state, result.reason), ("failed", "invalid_receipt"))
            self.assertFalse(result.sessions_invalidated)
            self.assertEqual(self.sessions._epoch, epoch)
            self.assertFalse(self.sessions._records[_digest(token)].revoked)
            self.assertEqual(boundary.audit(request.request_id)[-1].reason, "invalid_receipt")
            self.assertEqual(self.consume(request, boundary).state, "failed")


if __name__ == "__main__":
    unittest.main(verbosity=2)

"""Synthetic, offline transaction checks: no provider, browser, token or login."""

import base64
from concurrent.futures import ThreadPoolExecutor
from dataclasses import FrozenInstanceError, replace
import hashlib
import threading
import traceback
import unittest
from unittest.mock import patch

from services.api.identity import oidc_code_transaction as tx


class Clock:
    def __init__(self):
        self.value = 100.0
        self.action = None

    def __call__(self):
        action, self.action = self.action, None
        if action:
            action()
        return self.value


class CodeTransactionTests(unittest.TestCase):
    def setUp(self):
        self.clock = Clock()
        self.policy = tx.CodeTransactionPolicy("https://issuer.invalid", "synthetic-client",
                                               "http://127.0.0.1:8123/oidc/callback", enabled=True)
        self.browser = b"b" * 32
        self.entropy_index = 0
        guard = patch.object(tx.secrets, "token_bytes", side_effect=self.synthetic_entropy)
        self.entropy = guard.start()
        self.addCleanup(guard.stop)
        self.store = tx.CodeTransactions(self.policy, clock=self.clock)

    def synthetic_entropy(self, size):
        self.assertEqual(size, 32)
        self.entropy_index += 1
        return self.entropy_index.to_bytes(32, "big")

    def begin(self, store=None):
        return (store or self.store).begin(browser_binding=self.browser)

    def callback(self, request):
        return tx.CodeCallback(request.state, "synthetic-code", request.issuer, request.client_id, request.redirect_uri)

    def denied(self, code, operation):
        with self.assertRaises(tx.CodeTransactionError) as caught:
            operation()
        self.assertEqual(caught.exception.code, code)
        return caught.exception

    def test_disabled_default_has_no_clock_or_randomness(self):
        clock = unittest.mock.Mock(side_effect=AssertionError("unused"))
        store = tx.CodeTransactions(replace(self.policy, enabled=False), clock=clock)
        self.denied("disabled", lambda: store.begin(browser_binding=True))
        self.denied("disabled", lambda: store.consume(True, browser_binding=True))
        clock.assert_not_called()
        self.entropy.assert_not_called()

    def test_s256_and_one_use_detached_material(self):
        request = self.begin()
        self.assertEqual(self.entropy.call_count, 3)
        material = self.store.consume(self.callback(request), browser_binding=self.browser)
        expected = base64.urlsafe_b64encode(hashlib.sha256(material.code_verifier.encode("ascii")).digest()).rstrip(b"=").decode()
        self.assertTrue(request.code_challenge == expected)
        self.assertEqual((request.code_challenge_method, request.response_type, request.scope), ("S256", "code", "openid"))
        self.assertTrue(material.expected_nonce == request.nonce)
        self.assertTrue(material.code_verifier != request.state and material.code_verifier != request.nonce)
        self.assertFalse(hasattr(request, "code_verifier"))
        self.assertFalse(hasattr(material, "authenticated") or hasattr(material, "principal") or hasattr(material, "session"))
        with self.assertRaises(FrozenInstanceError):
            material.code_verifier = "changed"
        self.denied("rejected", lambda: self.store.consume(self.callback(request), browser_binding=self.browser))
        record = next(iter(self.store._records.values()))
        self.assertIsNone(record.nonce)
        self.assertIsNone(record.verifier)

    def test_each_request_has_distinct_state_nonce_and_verifier(self):
        one, two = self.begin(), self.begin()
        material_one = self.store.consume(self.callback(one), browser_binding=self.browser)
        material_two = self.store.consume(self.callback(two), browser_binding=self.browser)
        values = (one.state, two.state, one.nonce, two.nonce, material_one.code_verifier, material_two.code_verifier)
        self.assertEqual(len(set(values)), 6)

    def test_exact_bindings_burn_recognized_state_before_failure(self):
        for change in ({"issuer": "https://foreign.invalid"}, {"issuer": self.policy.issuer + "/"},
                       {"client_id": "foreign-client"}, {"redirect_uri": "http://127.0.0.1:8124/oidc/callback"},
                       {"redirect_uri": self.policy.redirect_uri + "/"}, {"code": ""}, {"code": "x" * 2049}):
            store = tx.CodeTransactions(self.policy, clock=self.clock)
            request = self.begin(store)
            callback = self.callback(request)
            self.denied("rejected", lambda: store.consume(replace(callback, **change), browser_binding=self.browser))
            self.denied("rejected", lambda: store.consume(callback, browser_binding=self.browser))

    def test_separate_browser_binding_not_state_or_claim_or_boolean(self):
        for browser in (b"x" * 32, self.browser.decode(), True, {"verified": True}):
            store = tx.CodeTransactions(self.policy, clock=self.clock)
            callback = self.callback(self.begin(store))
            self.denied("rejected", lambda: store.consume(callback, browser_binding=browser))
            self.denied("rejected", lambda: store.consume(callback, browser_binding=self.browser))
        self.denied("invalid_request", lambda: self.store.begin(browser_binding=True))

    def test_expiry_exact_deadline_and_restart_loss(self):
        request = self.begin()
        restarted = tx.CodeTransactions(self.policy, clock=self.clock)
        self.denied("rejected", lambda: restarted.consume(self.callback(request), browser_binding=self.browser))
        self.clock.value += self.policy.ttl_seconds
        self.denied("rejected", lambda: self.store.consume(self.callback(request), browser_binding=self.browser))
        self.assertFalse(self.store._records)

    def test_fixed_capacity_includes_consumed_tombstones_until_expiry(self):
        store = tx.CodeTransactions(replace(self.policy, count=1), clock=self.clock)
        request = self.begin(store)
        store.consume(self.callback(request), browser_binding=self.browser)
        self.denied("capacity", lambda: self.begin(store))
        self.clock.value += self.policy.ttl_seconds
        self.begin(store)
        self.assertEqual(len(store._records), 1)

    def test_concurrent_consume_exactly_one_winner(self):
        callback = self.callback(self.begin())
        barrier = threading.Barrier(2)

        def contender():
            barrier.wait(timeout=5)
            try:
                result = self.store.consume(callback, browser_binding=self.browser)
                return type(result) is tx.CodeExchangeMaterial
            except tx.CodeTransactionError as error:
                return error.code

        with ThreadPoolExecutor(max_workers=2) as executor:
            futures = [executor.submit(contender) for _ in range(2)]
            outcomes = [future.result(timeout=10) for future in futures]
        self.assertEqual(outcomes.count(True), 1)
        self.assertEqual(outcomes.count("rejected"), 1)

    def test_clock_reentrant_consume_cannot_restore_terminal_state(self):
        callback = self.callback(self.begin())
        results = []
        self.clock.action = lambda: results.append(self.store.consume(callback, browser_binding=self.browser))
        self.denied("rejected", lambda: self.store.consume(callback, browser_binding=self.browser))
        self.assertEqual(len(results), 1)
        self.denied("rejected", lambda: self.store.consume(callback, browser_binding=self.browser))

    def test_invalid_or_backward_clock_drops_pending_secrets(self):
        for invalid in (True, float("nan"), float("inf"), -1, 99, "100"):
            clock = Clock()
            store = tx.CodeTransactions(self.policy, clock=clock)
            request = self.begin(store)
            clock.value = invalid
            self.denied("clock_invalid", lambda: store.consume(self.callback(request), browser_binding=self.browser))
            self.assertFalse(store._records)
        request = self.begin()
        self.clock.action = lambda: (_ for _ in ()).throw(RuntimeError("private-clock-detail"))
        self.denied("clock_invalid", lambda: self.store.consume(self.callback(request), browser_binding=self.browser))
        self.assertFalse(self.store._records)

    def test_randomness_failure_or_collision_cannot_overwrite_reservation(self):
        request = self.begin()
        old_record = next(iter(self.store._records.values()))
        for failure in (lambda size: b"x" * 31, lambda size: b"x" * 32,
                        lambda size: (_ for _ in ()).throw(RuntimeError("private-entropy-detail"))):
            self.entropy.side_effect = failure
            self.denied("entropy_unavailable", self.begin)
            self.assertIs(next(iter(self.store._records.values())), old_record)
        self.entropy.side_effect = iter(((1).to_bytes(32, "big"), (8).to_bytes(32, "big"), (9).to_bytes(32, "big")))
        self.denied("entropy_unavailable", self.begin)
        self.store.consume(self.callback(request), browser_binding=self.browser)

    def test_policy_bounds_and_no_unconfigured_redirects(self):
        for change in ({"enabled": 1}, {"issuer": "http://issuer.invalid"}, {"client_id": ""},
                       {"count": 17}, {"ttl_seconds": 301}, {"ttl_seconds": True},
                       {"redirect_uri": "http://foreign.invalid/callback"}, {"redirect_uri": "http://localhost:8123/callback"},
                       {"redirect_uri": self.policy.redirect_uri + "?next=other"},
                       {"redirect_uri": "https://user@rp.invalid/callback"},
                       {"redirect_uri": "https://rp.invalid/a/../callback"},
                       {"redirect_uri": "https://rp.invalid/%63allback"}):
            self.denied("invalid_policy", lambda: tx.CodeTransactions(replace(self.policy, **change)))
        tx.CodeTransactions(replace(self.policy, redirect_uri="https://rp.invalid/oidc/callback"))

    def test_fixed_redaction_cancellation_and_offline_guards(self):
        with patch("socket.create_connection", side_effect=AssertionError("No network")), \
             patch("pathlib.Path.read_text", side_effect=AssertionError("No config")):
            request = self.begin()
            material = self.store.consume(self.callback(request), browser_binding=self.browser)
            for item in (self.policy, self.store, request, self.callback(request), material):
                self.assertEqual(repr(item), type(item).__name__ + "(<redacted>)")
            error = self.denied("rejected", lambda: self.store.consume(self.callback(request), browser_binding=self.browser))
            trace = "".join(traceback.format_exception(type(error), error, error.__traceback__))
            for private in (request.state, request.nonce, material.code_verifier, material.code):
                self.assertTrue(private not in trace)
            pending = self.begin()
            self.store.invalidate_all()
            self.denied("rejected", lambda: self.store.consume(self.callback(pending), browser_binding=self.browser))

    def test_raw_callback_and_noncanonical_state_are_rejected(self):
        for request in (True, {"verified": True}, tx.CodeCallback("bad", "code", self.policy.issuer,
                                                               self.policy.client_id, self.policy.redirect_uri)):
            self.denied("invalid_request", lambda: self.store.consume(request, browser_binding=self.browser))


if __name__ == "__main__":
    unittest.main(verbosity=2)

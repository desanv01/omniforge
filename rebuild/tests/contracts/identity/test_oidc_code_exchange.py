"""Fake HTTP/credential refusal proof only; no successful crypto is fabricated."""

import base64
from dataclasses import replace
import json
import traceback
import unittest
from unittest.mock import Mock, patch
from urllib.parse import parse_qs

from adapters.secrets.store import SecretValue
from services.api.identity import oidc_code_exchange as ex
from services.api.identity import oidc_code_transaction as tx


class ExchangeTests(unittest.TestCase):
    def setUp(self):
        self.now = 1000
        self.policy = ex.CodeExchangePolicy("https://issuer.invalid", "synthetic+client",
            "http://127.0.0.1:8123/oidc/callback", "https://issuer.invalid/api/token", enabled=True)
        self.browser = b"b" * 32
        self.transactions = tx.CodeTransactions(tx.CodeTransactionPolicy(*ex._binding(
            self.policy.issuer, self.policy.client_id, self.policy.redirect_uri, self.policy.token_endpoint)[:3], enabled=True, count=16), clock=lambda: self.now)
        self.index = 0
        guard = patch.object(tx.secrets, "token_bytes", side_effect=self.random)
        guard.start()
        self.addCleanup(guard.stop)
        self.keys = ex.id_token.IssuerPublicKeys(self.policy.issuer, b'{"keys":[]}')
        self.context = ex.CurrentIssuerContext(self.policy.issuer, self.policy.client_id,
            self.policy.redirect_uri, self.policy.token_endpoint, 1, self.keys)
        self.source = Mock()
        self.source.load_current.return_value = self.context
        self.credentials = Mock()
        self.secret = SecretValue(b"synthetic:secret +/only")
        self.credentials.acquire.return_value = self.secret
        self.transport = Mock()
        self.headers = (("Content-Type", "application/json"), ("Cache-Control", "no-store"), ("Pragma", "no-cache"))
        self.data = {"access_token": "synthetic-discarded-access", "token_type": "Bearer", "id_token": "inert-not-a-token",
                     "refresh_token": "synthetic-discarded-refresh", "expires_in": 60, "scope": "openid"}
        self.response = ex.TokenResponse(200, self.policy.token_endpoint, self.headers, json.dumps(self.data).encode())
        self.transport.send.return_value = self.response
        self.exchange = self.make()

    def random(self, size):
        self.index += 1
        return self.index.to_bytes(size, "big")

    def make(self, policy=None, transactions=None):
        return ex.CodeExchange(policy or self.policy, transactions=transactions or self.transactions,
            issuer_context=self.source, credentials=self.credentials, transport=self.transport, clock=lambda: self.now)

    def callback(self):
        request = self.transactions.begin(browser_binding=self.browser)
        self.expected_nonce = request.nonce
        return tx.CodeCallback(request.state, "synthetic-code+&/value", request.issuer, request.client_id, request.redirect_uri)

    def denied(self, code, callback=None, exchange=None):
        with self.assertRaises(ex.CodeExchangeError) as caught:
            (exchange or self.exchange).exchange(callback or self.callback(), browser_binding=self.browser)
        self.assertEqual(caught.exception.code, code)
        return caught.exception

    def test_default_disabled_touches_no_ports(self):
        disabled = self.make(replace(self.policy, enabled=False))
        self.denied("disabled", callback=True, exchange=disabled)
        self.source.load_current.assert_not_called()
        self.credentials.acquire.assert_not_called()
        self.transport.send.assert_not_called()

    def test_exact_form_basic_escaping_and_transport_commands_then_actual_verifier_refusal(self):
        with patch("socket.create_connection", side_effect=AssertionError("No network")), \
             patch("pathlib.Path.read_text", side_effect=AssertionError("No config")):
            self.denied("verification_rejected")  # Real verifier rejects inert compact input.
        request = self.transport.send.call_args.args[0]
        self.assertTrue(type(request) is ex.TokenRequest)
        fields = parse_qs(request.body.decode(), strict_parsing=True)
        self.assertEqual(set(fields), {"grant_type", "code", "redirect_uri", "code_verifier"})
        self.assertEqual(fields["grant_type"], ["authorization_code"])
        self.assertTrue(fields["code"] == ["synthetic-code+&/value"])
        self.assertTrue(fields["redirect_uri"] == [self.policy.redirect_uri])
        authorization = dict(request.headers)["Authorization"]
        self.assertTrue(base64.b64decode(authorization.removeprefix("Basic ")).decode() == "synthetic%2Bclient:synthetic%3Asecret+%2B%2Fonly")
        self.assertEqual((request.endpoint, request.method, request.verify_tls, request.follow_redirects,
            request.timeout_seconds, request.max_response_bytes, request.use_ambient_credentials_or_proxies),
            (self.policy.token_endpoint, "POST", True, False, 5, 32768, False))
        self.assertFalse(self.secret._buffer)
        self.assertEqual(self.transport.send.call_count, 1)

    def test_nonce_and_current_keys_go_only_to_accepted_verifier_refusal(self):
        callback = self.callback()
        with patch.object(ex.id_token, "verify_id_token", side_effect=ex.id_token.IDTokenError("signature_invalid")) as verifier:
            self.denied("verification_rejected", callback)
        self.assertTrue(verifier.call_args.kwargs["policy"].expected_nonce == self.expected_nonce)
        self.assertTrue(verifier.call_args.kwargs["keys"] == self.keys)
        self.assertEqual(verifier.call_args.kwargs["now"], self.now)
        self.assertEqual(verifier.call_count, 1)
        self.denied("transaction_rejected", callback)
        self.assertEqual(self.transport.send.call_count, 1)

    def test_foreign_raw_constructed_material_and_wrong_browser_refused(self):
        raw = tx.CodeExchangeMaterial(self.policy.issuer, self.policy.client_id, self.policy.redirect_uri,
                                      "code", "v" * 43, "n" * 43)
        self.denied("transaction_rejected", raw)
        callback = self.callback()
        with self.assertRaises(ex.CodeExchangeError) as result:
            self.exchange.exchange(callback, browser_binding=b"x" * 32)
        self.assertEqual(result.exception.code, "transaction_rejected")
        self.credentials.acquire.assert_not_called()
        self.transport.send.assert_not_called()

    def test_context_mismatch_revision_keys_clock_and_failure_before_send(self):
        for context in (True, replace(self.context, revision=2), replace(self.context, issuer="https://foreign.invalid"),
                        replace(self.context, token_endpoint="https://issuer.invalid/other"), replace(self.context, keys=True),
                        replace(self.context, keys=replace(self.keys, issuer="https://foreign.invalid"))):
            self.source.load_current.return_value = context
            self.denied("context_rejected")
        self.credentials.acquire.assert_not_called()
        self.transport.send.assert_not_called()

    def test_context_or_time_changed_during_request_prevents_verification(self):
        def changed(_request):
            self.source.load_current.return_value = replace(self.context, revision=2)
            return self.response
        self.transport.send.side_effect = changed
        with patch.object(ex.id_token, "verify_id_token", side_effect=AssertionError("Not reached")) as verifier:
            self.denied("context_rejected")
            verifier.assert_not_called()
        self.source.load_current.return_value = self.context
        self.secret = SecretValue(b"synthetic-only")
        self.credentials.acquire.return_value = self.secret
        def late(_request):
            self.now += 6
            return self.response
        self.transport.send.side_effect = late
        self.denied("context_rejected")

    def test_credentials_missing_wrong_type_or_exception_fail_closed(self):
        for secret in (True, b"raw-secret", SecretValue(b"with\nnewline")):
            self.credentials.acquire.return_value = secret
            self.denied("credential_unavailable")
        self.credentials.acquire.side_effect = RuntimeError("private-source-detail")
        self.denied("credential_unavailable")
        self.transport.send.assert_not_called()

    def test_transport_failure_no_retry_and_consumed_state(self):
        callback = self.callback()
        self.transport.send.side_effect = RuntimeError("private-body-and-header-detail")
        error = self.denied("transport_failed", callback)
        self.denied("transaction_rejected", callback)
        self.assertEqual(self.transport.send.call_count, 1)
        self.assertTrue("private-body" not in str(error))

    def test_closed_response_status_redirect_headers_duplicates_bounds_and_fields(self):
        cases = [replace(self.response, status=True), replace(self.response, status=302), replace(self.response, status=400),
                 replace(self.response, endpoint="https://foreign.invalid/token"), replace(self.response, body=b"x" * 32769),
                 replace(self.response, headers=self.headers + (("location", "https://foreign.invalid"),)),
                 replace(self.response, headers=self.headers + (("Content-Type", "application/json"),)),
                 replace(self.response, headers=(("Content-Type", "text/plain"),)),
                 replace(self.response, body=b'{"id_token":"x","id_token":"y"}')]
        for changes in ({"token_type": "MAC"}, {"expires_in": True}, {"expires_in": 1.5}, {"scope": "openid email"},
                        {"refresh_token": {"nested": True}}, {"error": "invalid_grant"}, {"unexpected": "field"}):
            cases.append(replace(self.response, body=json.dumps({**self.data, **changes}).encode()))
        for response in cases:
            with self.assertRaises(ex.CodeExchangeError) as caught:
                ex._response(response, self.policy.token_endpoint)
            self.assertEqual(caught.exception.code, "response_rejected")

    def test_access_refresh_discard_and_fixed_redaction(self):
        self.assertTrue(ex._response(self.response, self.policy.token_endpoint) == self.data["id_token"])
        self.transport.send.side_effect = RuntimeError("synthetic secret must not escape")
        error = self.denied("transport_failed")
        trace = "".join(traceback.format_exception(type(error), error, error.__traceback__))
        for item in (self.policy, self.context, self.exchange, self.response, self.transport.send.call_args.args[0]):
            self.assertEqual(repr(item), type(item).__name__ + "(<redacted>)")
        for private in ("synthetic secret must not escape", self.data["access_token"], self.data["refresh_token"]):
            self.assertTrue(private not in trace)

    def test_policy_requires_exact_https_endpoint_same_issuer_and_single_auth_mode(self):
        for change in ({"enabled": 1}, {"client_auth_method": "client_secret_post"}, {"context_revision": True},
                       {"token_endpoint": "http://issuer.invalid/token"}, {"token_endpoint": "https://foreign.invalid/token"},
                       {"token_endpoint": self.policy.token_endpoint + "?q=1"}):
            with self.assertRaises(ex.CodeExchangeError) as caught:
                self.make(replace(self.policy, **change))
            self.assertEqual(caught.exception.code, "invalid_policy")


if __name__ == "__main__":
    unittest.main(verbosity=2)

"""Socket/TLS simulators only; no socket, listener, certificate or issuer used."""

import base64
from dataclasses import replace
import errno
import ssl
import traceback
import unittest
from unittest.mock import Mock, patch
from urllib.parse import urlencode

from services.api.identity import oidc_token_transport as transport


class Clock:
    value = 100.0

    def __call__(self):
        return self.value


class RawSocket:
    def __init__(self):
        self.setblocking = Mock()
        self.connect_ex = Mock(return_value=errno.EINPROGRESS)
        self.getsockopt = Mock(return_value=0)
        self.close = Mock()


class TLSSocket:
    def __init__(self, payload):
        self.payload = bytearray(payload)
        self.wire = bytearray()
        self.setblocking = Mock()
        self.close = Mock()
        self.selected_alpn_protocol = Mock(return_value="http/1.1")
        self.do_handshake = Mock()
        self.send_action = None
        self.recv_action = None
        self.recv_sizes = []

    def send(self, value):
        if self.send_action:
            action, self.send_action = self.send_action, None
            return action(value)
        count = min(19, len(value))
        self.wire.extend(value[:count])
        return count

    def recv(self, size):
        self.recv_sizes.append(size)
        if self.recv_action:
            action, self.recv_action = self.recv_action, None
            return action(size)
        value = bytes(self.payload[:size])
        del self.payload[:size]
        return value


class TransportTests(unittest.TestCase):
    def setUp(self):
        self.clock = Clock()
        self.pin = transport.TokenEndpointPin("https://issuer.invalid", "synthetic-client",
            "http://127.0.0.1:8123/callback", "https://issuer.invalid/token", "192.0.2.7", enabled=True)
        self.body = b'{"synthetic":"response"}'
        self.raw = RawSocket()
        self.tls = TLSSocket(self.response())
        self.context = Mock()
        self.context.wrap_socket.return_value = self.tls
        for target, value in (("socket.socket", Mock(return_value=self.raw)),
                              ("ssl.SSLContext", Mock(return_value=self.context)),
                              ("socket.getaddrinfo", Mock(side_effect=AssertionError("No DNS"))),
                              ("time.monotonic", self.clock), ("select.select", Mock(side_effect=self.ready))):
            guard = patch("services.api.identity.oidc_token_transport." + target, value)
            guard.start()
            self.addCleanup(guard.stop)
        self.adapter = transport.DirectTokenTransport(self.pin, ca_pem="SYNTHETIC-CA-METADATA-NOT-A-CERT")
        basic = base64.b64encode(b"synthetic-client:synthetic-secret").decode()
        form = urlencode({"grant_type": "authorization_code", "code": "synthetic+code",
                          "redirect_uri": self.pin.redirect_uri,
                          "code_verifier": base64.urlsafe_b64encode(bytes(32)).rstrip(b"=").decode()}).encode()
        self.request = transport.TokenRequest(self.pin.endpoint,
            (("Content-Type", "application/x-www-form-urlencoded"), ("Accept", "application/json"),
             ("Authorization", "Basic " + basic)), form)

    def response(self, headers=None, status=b"HTTP/1.1 200 OK", body=None):
        body = self.body if body is None else body
        headers = [(b"Content-Length", str(len(body)).encode()), (b"Content-Type", b"application/json"),
                   (b"Cache-Control", b"no-store"), (b"Pragma", b"no-cache")] if headers is None else headers
        return status + b"\r\n" + b"".join(name + b": " + value + b"\r\n" for name, value in headers) + b"\r\n" + body

    def ready(self, readable, writable, errors, timeout):
        self.assertTrue(0 < timeout <= 5)
        return readable, writable, []

    def denied(self, code, request=None):
        with self.assertRaises(transport.TokenTransportError) as caught:
            self.adapter.send(self.request if request is None else request)
        self.assertEqual(caught.exception.code, code)
        return caught.exception

    def test_exact_request_tls_custody_numeric_address_no_dns_and_single_owner_close(self):
        result = self.adapter.send(self.request)
        self.assertTrue(type(result) is transport.TokenResponse and result.body == self.body)
        self.context.load_verify_locations.assert_called_once_with(cadata="SYNTHETIC-CA-METADATA-NOT-A-CERT")
        self.assertTrue(self.context.check_hostname is True)
        self.assertEqual(self.context.verify_mode, ssl.CERT_REQUIRED)
        self.assertEqual(self.context.minimum_version, ssl.TLSVersion.TLSv1_2)
        self.context.set_alpn_protocols.assert_called_once_with(["http/1.1"])
        self.context.wrap_socket.assert_called_once_with(self.raw, server_hostname="issuer.invalid", do_handshake_on_connect=False)
        self.raw.connect_ex.assert_called_once_with(("192.0.2.7", 443))
        transport.socket.getaddrinfo.assert_not_called()
        self.assertTrue(bytes(self.tls.wire).startswith(b"POST /token HTTP/1.1\r\nHost: issuer.invalid\r\n"))
        self.assertTrue(bytes(self.tls.wire).endswith(self.request.body))
        self.assertTrue(b"Connection: close\r\n" in self.tls.wire)
        self.tls.close.assert_called_once()
        self.raw.close.assert_not_called()  # TLS owns the transferred descriptor.

    def test_disabled_and_pin_errors_open_no_socket(self):
        disabled = transport.DirectTokenTransport(replace(self.pin, enabled=False), ca_pem="synthetic")
        with self.assertRaises(transport.TokenTransportError) as caught:
            disabled.send(True)
        self.assertEqual(caught.exception.code, "disabled")
        for change in ({"ipv4_address": "issuer.invalid"}, {"ipv4_address": "192.000.2.7"}, {"ipv4_address": "0.0.0.0"},
                       {"endpoint": "http://issuer.invalid/token"}, {"endpoint": "https://foreign.invalid/token"}, {"enabled": 1}):
            with self.assertRaises(transport.TokenTransportError) as caught:
                transport.DirectTokenTransport(replace(self.pin, **change), ca_pem="synthetic")
            self.assertEqual(caught.exception.code, "invalid_pin")
        transport.socket.socket.assert_not_called()

    def test_exact_request_policy_and_form_no_ambient_header_injection(self):
        for change in ({"endpoint": "https://issuer.invalid/other"}, {"method": "GET"}, {"verify_tls": False},
                       {"follow_redirects": True}, {"timeout_seconds": True}, {"timeout_seconds": 6},
                       {"use_ambient_credentials_or_proxies": True}, {"max_response_bytes": 99999},
                       {"headers": self.request.headers + (("Cookie", "not-allowed"),)},
                       {"body": self.request.body + b"&code=duplicate"}, {"body": b"x" * 8193}):
            self.denied("invalid_request", replace(self.request, **change))
        transport.socket.socket.assert_not_called()

    def test_connect_failure_closes_raw_once_no_tls_or_retry(self):
        self.raw.connect_ex.return_value = errno.ECONNREFUSED
        self.denied("connection")
        self.raw.close.assert_called_once()
        self.context.wrap_socket.assert_not_called()
        self.raw.connect_ex.assert_called_once()

    def test_connect_socket_error_closes_raw_once(self):
        self.raw.getsockopt.return_value = errno.ECONNREFUSED
        self.denied("connection")
        self.raw.close.assert_called_once()

    def test_connect_deadline_and_stalled_operation_share_one_budget(self):
        def timeout(readable, writable, errors, budget):
            self.clock.value += budget
            return [], [], []
        transport.select.select.side_effect = timeout
        self.denied("deadline")
        self.raw.close.assert_called_once()
        self.context.wrap_socket.assert_not_called()

    def test_tls_certificate_failure_redacted_and_owner_closed_once(self):
        self.tls.do_handshake.side_effect = ssl.SSLCertVerificationError("private-certificate-detail")
        error = self.denied("tls")
        self.tls.close.assert_called_once()
        self.raw.close.assert_not_called()
        trace = "".join(traceback.format_exception(type(error), error, error.__traceback__))
        self.assertTrue("private-certificate-detail" not in trace)

    def test_want_read_write_and_partial_send_use_same_deadline(self):
        self.tls.do_handshake.side_effect = [ssl.SSLWantReadError(), ssl.SSLWantWriteError(), None]
        self.tls.send_action = lambda _value: (_ for _ in ()).throw(ssl.SSLWantReadError())
        self.tls.recv_action = lambda _size: (_ for _ in ()).throw(ssl.SSLWantWriteError())
        self.adapter.send(self.request)
        self.assertEqual(self.tls.do_handshake.call_count, 3)
        self.assertEqual(self.raw.connect_ex.call_count, 1)
        self.tls.close.assert_called_once()

    def test_read_deadline_after_partial_progress_closes_once(self):
        def stalled(_size):
            self.clock.value += 5
            return b"H"
        self.tls.recv_action = stalled
        self.denied("deadline")
        self.tls.close.assert_called_once()

    def test_cumulative_connect_and_tls_deadline_is_not_reset_between_phases(self):
        def delayed_connect(readable, writable, errors, budget):
            self.assertEqual(budget, 5)
            self.clock.value += 3
            return readable, writable, []
        def delayed_handshake():
            self.clock.value += 2
        transport.select.select.side_effect = delayed_connect
        self.tls.do_handshake.side_effect = delayed_handshake
        self.denied("deadline")
        self.assertFalse(self.tls.wire)
        self.tls.close.assert_called_once()
        self.raw.close.assert_not_called()

    def test_redirect_header_size_and_declared_body_limit_refused_before_body_read(self):
        cases = [self.response(status=b"HTTP/1.1 302 Found"), b"H" * 8193,
                 self.response(headers=[(b"Content-Length", b"32769")]),
                 self.response(headers=[(b"Content-Length", b"1"), (b"Location", b"https://foreign.invalid")]),
                 self.response(headers=[(b"Content-Length", b"1"), (b"content-length", b"1")]),
                 self.response(headers=[(b"Transfer-Encoding", b"chunked")]),
                 self.response(headers=[(b"Content-Length", b"1"), (b"X", b"x" * 257)]),
                 self.response(headers=[(b"Content-Length", b"1")] + [(b"X" + str(i).encode(), b"a") for i in range(16)])]
        for payload in cases:
            self.tls.payload = bytearray(payload)
            self.tls.close.reset_mock()
            self.tls.recv_sizes.clear()
            self.denied("response")
            self.tls.close.assert_called_once()
            self.assertTrue(all(size == 1 for size in self.tls.recv_sizes))

    def test_exact_body_max_truncation_and_non_http_alpn(self):
        self.tls.payload = bytearray(self.response(body=b"x" * 32768))
        result = self.adapter.send(self.request)
        self.assertEqual(len(result.body), 32768)
        self.tls.payload = bytearray(self.response(headers=[(b"Content-Length", b"10")], body=b"short"))
        self.denied("response")
        self.tls.selected_alpn_protocol.return_value = "h2"
        self.denied("tls")

    def test_wrap_failure_closes_raw_and_fixed_redaction(self):
        self.context.wrap_socket.side_effect = ssl.SSLError("private-wrapper-detail")
        self.denied("tls")
        self.raw.close.assert_called_once()
        for value in (self.adapter, self.pin, self.request):
            self.assertEqual(repr(value), type(value).__name__ + "(<redacted>)")


if __name__ == "__main__":
    unittest.main(verbosity=2)

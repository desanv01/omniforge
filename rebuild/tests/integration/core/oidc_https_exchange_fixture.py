"""UNEXECUTED preparation. Explicit runner only; synthetic loopback, never login.

No import-time certificate generation, listener, optional crypto import or test.
Main must release --run-synthetic-loopback after independent source review.
"""

import base64
from datetime import datetime, timedelta, timezone
import hashlib
from importlib import metadata
import io
import json
import os
from pathlib import Path
import secrets
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from urllib.parse import parse_qsl, urlencode


EXPECTED_TEST_COUNT = 4
DEPENDENCIES = {"joserfc": "1.8.0", "cryptography": "51.0.0", "cffi": "2.1.1", "pycparser": "3.12"}
SOURCE_HASHES = {
    "oidc_code_transaction.py": "efb490bdcce6cebdff61f910f9155f46c307a34b314bb284c0f44a5d156689a2",
    "oidc_code_exchange.py": "231ab70090dd376a1eaf31285657ff05b7a4a98bd12fc7e7dc6f284487adaa32",
    "oidc_token_transport.py": "c8eddcd1af12af8ef697c148e6bac0c4c82e26647aa4e98ae366dad4729370b7",
    "oidc_id_token.py": "e45940be1fe3da9e1ca0f41723cf39ff5ff4c21411b486de7c7a1374d6f809a5",
}
_ROOT = Path(__file__).resolve().parents[3]
_RUN_ROOT = None


def preflight():
    if sys.implementation.name != "cpython" or sys.version_info[:2] != (3, 11):
        raise RuntimeError("Exact reviewed CPython3.11 optional environment required")
    for name, version in DEPENDENCIES.items():
        if metadata.version(name) != version:
            raise RuntimeError("Exact reviewed optional dependencies required")
    for name, digest in SOURCE_HASHES.items():
        if hashlib.sha256((_ROOT / "services/api/identity" / name).read_bytes()).hexdigest() != digest:
            raise RuntimeError("Reviewed production source hash mismatch")


def _write_owned(path, value):
    # Synthetic server key only; no actual account/provider credential exists.
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as output:
        output.write(value)


def _certificates(folder, wrong_ca):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

    now = datetime.now(timezone.utc)

    def authority(label):
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, label)])
        cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(minutes=1))
            .not_valid_after(now + timedelta(minutes=10))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(x509.KeyUsage(True, False, False, False, False, True, True, False, False), critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
            .sign(key, hashes.SHA256()))
        return key, cert

    ca_key, ca_cert = authority("Synthetic fixture CA")
    server_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    server_cert = (x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "issuer.invalid")]))
        .issuer_name(ca_cert.subject).public_key(server_key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1)).not_valid_after(now + timedelta(minutes=10))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("issuer.invalid")]), critical=False)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(x509.KeyUsage(True, False, True, False, False, False, False, False, False), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(server_key.public_key()), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
        .sign(ca_key, hashes.SHA256()))
    cert_path, key_path = folder / "server-cert.pem", folder / "server-key.pem"
    _write_owned(cert_path, server_cert.public_bytes(serialization.Encoding.PEM))
    _write_owned(key_path, server_key.private_bytes(serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.set_alpn_protocols(["http/1.1"])
    context.load_cert_chain(certfile=cert_path, keyfile=key_path)
    trusted = authority("Unrelated synthetic CA")[1] if wrong_ca else ca_cert
    return context, trusted.public_bytes(serialization.Encoding.PEM).decode("ascii")


class _OneConnectionServer:
    """One owned non-daemon thread/connection, no general-purpose HTTP server."""
    def __init__(self, context):
        self.context = context
        self.listener = None
        self.thread = None
        self.stop = threading.Event()
        self.done = threading.Event()
        self.connections = 0
        self.http_requests = 0
        self.tls_refused = False
        self.failed = False
        self.handler = None

    def __enter__(self):
        try:
            self.listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.listener.bind(("127.0.0.1", 0))
            self.listener.listen(1)
            self.listener.settimeout(0.2)
            self.port = self.listener.getsockname()[1]
            self.thread = threading.Thread(target=self._serve, name="synthetic-e5-https", daemon=False)
            self.thread.start()
            return self
        except BaseException:
            if self.listener is not None:
                self.listener.close()
            raise

    def __exit__(self, *_exception):
        self.stop.set()
        close_failed = False
        try:
            self.listener.close()
        except Exception:
            close_failed = True
        finally:
            self.thread.join(timeout=3)
        if self.thread.is_alive():
            raise RuntimeError("Owned fixture server did not settle")
        if close_failed:
            raise RuntimeError("Owned fixture listener did not settle")

    def _serve(self):
        owner = None
        deadline = time.monotonic() + 12
        try:
            while not self.stop.is_set() and time.monotonic() < deadline:
                try:
                    owner, peer = self.listener.accept()
                    break
                except socket.timeout:
                    continue
            if owner is None:
                return
            if peer[0] != "127.0.0.1":
                raise RuntimeError("Unexpected fixture peer")
            self.connections += 1
            owner.settimeout(2)
            owner = self.context.wrap_socket(owner, server_side=True, do_handshake_on_connect=False)
            try:
                owner.do_handshake()
            except ssl.SSLError:
                self.tls_refused = True
                return

            def receive(size):
                left = deadline - time.monotonic()
                if left <= 0:
                    raise RuntimeError("Fixture request deadline")
                owner.settimeout(min(2, left))
                value = owner.recv(size)
                if not value:
                    raise RuntimeError("Truncated fixture request")
                return value

            header = bytearray()
            while not header.endswith(b"\r\n\r\n"):
                if len(header) >= 16384:
                    raise RuntimeError("Fixture request header bound")
                header.extend(receive(1))
            lines = bytes(header[:-4]).split(b"\r\n")
            if lines[0] != b"POST /token HTTP/1.1" or len(lines) > 12:
                raise RuntimeError("Unexpected fixture request")
            headers = {}
            for line in lines[1:]:
                name, value = line.split(b": ", 1)
                name = name.decode("ascii").lower()
                if name in headers:
                    raise RuntimeError("Duplicate fixture request field")
                headers[name] = value.decode("ascii")
            length = int(headers["content-length"])
            if not 1 <= length <= 8192:
                raise RuntimeError("Fixture request body bound")
            body = bytearray()
            while len(body) < length:
                body.extend(receive(min(4096, length - len(body))))
            self.http_requests += 1
            response = self.handler(headers, bytes(body))
            left = deadline - time.monotonic()
            if left <= 0:
                raise RuntimeError("Fixture response deadline")
            owner.settimeout(min(2, left))
            owner.sendall(response)
        except Exception:
            if not self.stop.is_set():
                self.failed = True  # Never capture/log request bytes or exception detail.
        finally:
            try:
                if owner is not None:
                    owner.close()
            except Exception:
                self.failed = True
            finally:
                self.done.set()


class SyntheticHTTPSExchangeTests(unittest.TestCase):
    def scenario(self, *, wrong_ca=False, wrong_hostname=False, wrong_nonce=False):
        if _RUN_ROOT is None:
            raise RuntimeError("Explicit reviewed fixture runner required")
        from joserfc import jwk, jwt
        from adapters.secrets.store import SecretValue
        from services.api.identity.oidc_code_transaction import CodeTransactions, CodeTransactionPolicy, CodeCallback
        from services.api.identity.oidc_code_exchange import CodeExchange, CodeExchangePolicy, CurrentIssuerContext, CodeExchangeError
        from services.api.identity.oidc_token_transport import DirectTokenTransport, TokenEndpointPin
        from services.api.identity.oidc_id_token import IssuerPublicKeys, VerifiedIDTokenFacts

        with tempfile.TemporaryDirectory(prefix="case-", dir=_RUN_ROOT) as temporary:
            context, ca_pem = _certificates(Path(temporary), wrong_ca)
            signer = jwk.generate_key("RSA", 2048, parameters={"kid": "loopback-signer", "alg": "RS256", "use": "sig"})
            public = signer.as_dict(private=False)
            public = {"kty": "RSA", "kid": "loopback-signer", "alg": "RS256", "use": "sig",
                      "key_ops": ["verify"], "n": public["n"], "e": public["e"]}
            browser = secrets.token_bytes(32)
            private = secrets.token_urlsafe(32)  # Synthetic confidential client only.
            with _OneConnectionServer(context) as server:
                host = "foreign.invalid" if wrong_hostname else "issuer.invalid"
                issuer = "https://" + host + ":" + str(server.port)
                endpoint = issuer + "/token"
                client, redirect = "synthetic-client", "http://127.0.0.1:8123/never-mounted-callback"
                transactions = CodeTransactions(CodeTransactionPolicy(issuer, client, redirect, enabled=True))
                self.addCleanup(transactions.invalidate_all)
                authorization = transactions.begin(browser_binding=browser)
                callback = CodeCallback(authorization.state, secrets.token_urlsafe(32), issuer, client, redirect)
                keys = IssuerPublicKeys(issuer, json.dumps({"keys": [public]}).encode())
                snapshot = CurrentIssuerContext(issuer, client, redirect, endpoint, 1, keys)

                class ContextSource:
                    def load_current(self):
                        return snapshot

                class Credentials:
                    calls = 0
                    def acquire(inner, **binding):
                        if binding != {"issuer": issuer, "client_id": client, "token_endpoint": endpoint}:
                            raise RuntimeError("Synthetic credential binding mismatch")
                        inner.calls += 1
                        return SecretValue(private.encode("ascii"))

                credentials = Credentials()

                def handler(headers, body):
                    fields = parse_qsl(body.decode("ascii"), keep_blank_values=True, strict_parsing=True, max_num_fields=4)
                    data = dict(fields)
                    basic = "Basic " + base64.b64encode((client + ":" + private).encode()).decode()
                    if (len(fields) != 4 or set(data) != {"grant_type", "code", "redirect_uri", "code_verifier"}
                            or urlencode(fields).encode() != body or data["grant_type"] != "authorization_code"
                            or data["code"] != callback.code or data["redirect_uri"] != redirect
                            or headers.get("authorization") != basic or headers.get("host") != host + ":" + str(server.port)
                            or headers.get("content-type") != "application/x-www-form-urlencoded"
                            or headers.get("accept") != "application/json" or headers.get("connection") != "close"):
                        raise RuntimeError("Synthetic request did not match authorized transaction")
                    challenge = base64.urlsafe_b64encode(hashlib.sha256(data["code_verifier"].encode()).digest()).rstrip(b"=").decode()
                    if challenge != authorization.code_challenge:
                        raise RuntimeError("Synthetic PKCE mismatch")
                    now = int(time.time())
                    claims = {"iss": issuer, "sub": "synthetic-owner-subject", "aud": client,
                              "nonce": secrets.token_urlsafe(32) if wrong_nonce else authorization.nonce, "iat": now, "exp": now + 60}
                    token = jwt.encode({"alg": "RS256", "kid": "loopback-signer", "typ": "JWT"}, claims, signer, algorithms=["RS256"])
                    payload = json.dumps({"access_token": secrets.token_urlsafe(32), "token_type": "Bearer",
                                          "id_token": token, "expires_in": 60, "scope": "openid"}).encode()
                    return (b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nCache-Control: no-store\r\n"
                            b"Pragma: no-cache\r\nContent-Length: " + str(len(payload)).encode() + b"\r\nConnection: close\r\n\r\n" + payload)

                server.handler = handler
                transport = DirectTokenTransport(TokenEndpointPin(issuer, client, redirect, endpoint, "127.0.0.1", enabled=True), ca_pem=ca_pem)
                exchange = CodeExchange(CodeExchangePolicy(issuer, client, redirect, endpoint, enabled=True),
                    transactions=transactions, issuer_context=ContextSource(), credentials=credentials, transport=transport)
                expected_error = "transport_failed" if wrong_ca or wrong_hostname else "verification_rejected" if wrong_nonce else None
                if expected_error:
                    with self.assertRaises(CodeExchangeError) as caught:
                        exchange.exchange(callback, browser_binding=browser)
                    self.assertEqual(caught.exception.code, expected_error)
                else:
                    facts = exchange.exchange(callback, browser_binding=browser)
                    self.assertTrue(type(facts) is VerifiedIDTokenFacts)
                    self.assertTrue(facts.issuer == issuer and facts.subject == "synthetic-owner-subject" and facts.audience == client)
                    self.assertEqual(repr(facts), "VerifiedIDTokenFacts(<redacted>)")
                    self.assertFalse(any(hasattr(facts, name) for name in ("principal", "session", "grant", "authenticated")))
                self.assertTrue(server.done.wait(timeout=3), "Owned server did not complete")
                self.assertFalse(server.failed, "Synthetic server protocol failure")
                self.assertEqual(server.connections, 1)
                self.assertEqual(server.http_requests, 0 if wrong_ca or wrong_hostname else 1)
                self.assertEqual(server.tls_refused, wrong_ca or wrong_hostname)
                with self.assertRaises(CodeExchangeError) as replay:
                    exchange.exchange(callback, browser_binding=browser)
                self.assertEqual(replay.exception.code, "transaction_rejected")
                self.assertEqual(credentials.calls, 1)
                self.assertEqual(server.connections, 1)
                transactions.invalidate_all()

    def test_signed_success_and_one_use(self):
        self.scenario()

    def test_wrong_ca_refused_before_http(self):
        self.scenario(wrong_ca=True)

    def test_wrong_hostname_refused_before_http(self):
        self.scenario(wrong_hostname=True)

    def test_signed_mismatched_nonce_refused(self):
        self.scenario(wrong_nonce=True)


def _child(root):
    global _RUN_ROOT
    preflight()
    root = Path(root).resolve(strict=True)
    if root.parent != Path(tempfile.gettempdir()).resolve() or not root.name.startswith("omniforge-e5-https-") or any(root.iterdir()):
        raise RuntimeError("Owned empty fixture root required")
    _RUN_ROOT = root
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(SyntheticHTTPSExchangeTests)
    if suite.countTestCases() != EXPECTED_TEST_COUNT:
        raise RuntimeError("Exact fixture test count required")
    result = unittest.TextTestRunner(stream=io.StringIO(), verbosity=0).run(suite)
    clean = not any(root.iterdir()) and not any(thread.name == "synthetic-e5-https" and thread.is_alive() for thread in threading.enumerate())
    summary = {"schema_version": 1, "tests_run": result.testsRun, "skipped": len(result.skipped),
               "failures": len(result.failures), "errors": len(result.errors), "cleanup_complete": clean,
               "failed_tests": [test.id().rsplit(".", 1)[-1] for test, _trace in result.failures + result.errors]}
    print(json.dumps(summary, sort_keys=True))  # Counts/test names only, never tracebacks/keys/wire.
    return 0 if result.wasSuccessful() and result.testsRun == EXPECTED_TEST_COUNT and not result.skipped and clean else 1


def run():
    """Main's separately released entry point; no install/env/settings mutation."""
    preflight()
    with tempfile.TemporaryDirectory(prefix="omniforge-e5-https-") as root:
        command = [sys.executable, "-B", "-m", "tests.integration.core.oidc_https_exchange_fixture", "--child-synthetic-loopback", root]
        options = {"creationflags": subprocess.CREATE_NO_WINDOW} if sys.platform == "win32" else {}
        child = subprocess.Popen(command, cwd=_ROOT, stdout=subprocess.PIPE, stderr=subprocess.PIPE, **options)
        try:
            stdout, stderr = child.communicate(timeout=90)
        finally:
            if child.poll() is None:
                child.kill()
                child.communicate(timeout=10)
        summary = json.loads(stdout.decode("utf-8"))
        expected = {"schema_version", "tests_run", "skipped", "failures", "errors", "cleanup_complete", "failed_tests"}
        if (type(summary) is not dict or set(summary) != expected or stderr or child.returncode != 0
                or summary["schema_version"] != 1 or summary["tests_run"] != EXPECTED_TEST_COUNT
                or summary["skipped"] != 0 or summary["failures"] != 0 or summary["errors"] != 0
                or summary["cleanup_complete"] is not True or summary["failed_tests"] != []):
            raise RuntimeError("Synthetic fixture failed; no accepted result")
    if Path(root).exists():
        raise RuntimeError("Owned fixture directory did not settle")
    print("PASS: 4 real synthetic loopback cases, zero skips; owned child/thread/socket/temp cleanup completed.")
    return 0


if __name__ == "__main__":
    try:
        if sys.argv[1:] == ["--run-synthetic-loopback"]:
            raise SystemExit(run())
        if len(sys.argv) == 3 and sys.argv[1] == "--child-synthetic-loopback":
            raise SystemExit(_child(sys.argv[2]))
        print("Explicit --run-synthetic-loopback required; no fixture executed.", file=sys.stderr)
        raise SystemExit(2)
    except Exception:
        print("Synthetic fixture prerequisite, execution or cleanup failed; no accepted result.", file=sys.stderr)
        raise SystemExit(1)

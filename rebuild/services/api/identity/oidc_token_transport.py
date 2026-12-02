"""Exact direct HTTPS POST; no DNS, ambient trust/proxy/cookies or retries.

Nonblocking I/O uses one five-second monotonic deadline. OS scheduling and TLS
CPU execution cannot be preempted here: this is not a hard real-time guarantee.
"""

import base64
from dataclasses import dataclass
import errno
import ipaddress
import math
import re
import select
import socket
import ssl
import time
from urllib.parse import parse_qsl, quote_plus, unquote_plus, urlencode, urlsplit

from .contracts import _Redacted
from .oidc_code_exchange import TokenRequest, TokenResponse, _binding
from .oidc_code_transaction import _state, _text


class TokenTransportError(ValueError):
    def __init__(self, code):
        codes = {"disabled", "invalid_pin", "invalid_request", "deadline", "connection", "tls", "response"}
        self.code = code if type(code) is str and code in codes else "connection"
        super().__init__("Token transport rejected: " + self.code + ".")


@dataclass(frozen=True, slots=True, repr=False)
class TokenEndpointPin(_Redacted):
    issuer: str
    client_id: str
    redirect_uri: str
    endpoint: str
    ipv4_address: str
    enabled: bool = False


def _request(request, binding):
    try:
        if (type(request) is not TokenRequest or type(request.endpoint) is not str or request.endpoint != binding[3]
                or type(request.method) is not str or request.method != "POST"
                or request.verify_tls is not True or request.follow_redirects is not False
                or request.use_ambient_credentials_or_proxies is not False
                or type(request.timeout_seconds) is not int or request.timeout_seconds != 5
                or type(request.max_response_bytes) is not int or request.max_response_bytes != 32768
                or type(request.body) is not bytes or not 1 <= len(request.body) <= 8192
                or type(request.headers) is not tuple or len(request.headers) != 3):
            raise ValueError()
        expected = (("Content-Type", "application/x-www-form-urlencoded"), ("Accept", "application/json"))
        if request.headers[:2] != expected:
            raise ValueError()
        pair = request.headers[2]
        if type(pair) is not tuple or len(pair) != 2 or pair[0] != "Authorization":
            raise ValueError()
        authorization = pair[1]
        if type(authorization) is not str or not authorization.startswith("Basic "):
            # The one permitted separator is validated separately from the data.
            raise ValueError()
        encoded = _text(authorization[6:], 11000)
        decoded = base64.b64decode(encoded, validate=True)
        if base64.b64encode(decoded).decode("ascii") != encoded:
            raise ValueError()
        username, password = decoded.decode("ascii").split(":", 1)
        private = unquote_plus(password, encoding="utf-8", errors="strict")
        if (username != quote_plus(binding[1], safe="") or not private
                or len(private.encode("utf-8")) > 2560 or any(ord(c) < 32 or ord(c) == 127 for c in private)
                or quote_plus(private, safe="") != password):
            raise ValueError()
        pairs = parse_qsl(request.body.decode("ascii"), keep_blank_values=True, strict_parsing=True, max_num_fields=4)
        if ([name for name, _ in pairs] != ["grant_type", "code", "redirect_uri", "code_verifier"]
                or urlencode(pairs).encode("ascii") != request.body):
            raise ValueError()
        fields = dict(pairs)
        if fields["grant_type"] != "authorization_code" or fields["redirect_uri"] != binding[2]:
            raise ValueError()
        _text(fields["code"], 2048)
        _state(fields["code_verifier"])
        parts = urlsplit(binding[3])
        headers = [("Host", parts.netloc), *request.headers, ("Content-Length", str(len(request.body))), ("Connection", "close")]
        wire = ("POST " + parts.path + " HTTP/1.1\r\n" + "".join(name + ": " + value + "\r\n" for name, value in headers) + "\r\n").encode("ascii") + request.body
        return wire
    except Exception:
        raise TokenTransportError("invalid_request") from None


class DirectTokenTransport(_Redacted):
    def __init__(self, pin, *, ca_pem):
        try:
            if type(pin) is not TokenEndpointPin or type(pin.enabled) is not bool:
                raise ValueError()
            self._binding = _binding(pin.issuer, pin.client_id, pin.redirect_uri, pin.endpoint)
            if type(pin.ipv4_address) is not str or str(ipaddress.IPv4Address(pin.ipv4_address)) != pin.ipv4_address:
                raise ValueError()
            address = ipaddress.IPv4Address(pin.ipv4_address)
            if address.is_unspecified or address.is_multicast or int(address) == 0xffffffff:
                raise ValueError()
            if type(ca_pem) is not str or not 1 <= len(ca_pem) <= 65536 or not ca_pem.isascii():
                raise ValueError()
            self._enabled = pin.enabled
            parts = urlsplit(pin.endpoint)
            self._host = parts.hostname
            self._address = (pin.ipv4_address, parts.port or 443)
            self._context = None
            if self._enabled:
                context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                context.check_hostname = True
                context.verify_mode = ssl.CERT_REQUIRED
                context.minimum_version = ssl.TLSVersion.TLSv1_2
                context.set_alpn_protocols(["http/1.1"])
                context.load_verify_locations(cadata=ca_pem)  # No files/default stores or client certificate.
                self._context = context
        except Exception:
            raise TokenTransportError("invalid_pin") from None

    def send(self, request):
        if not self._enabled:
            raise TokenTransportError("disabled")
        try:
            start = time.monotonic()
            if type(start) not in (int, float) or not math.isfinite(start) or not 0 <= start <= 1e12:
                raise ValueError()
        except Exception:
            raise TokenTransportError("deadline") from None
        deadline = start + 5
        last = start
        raw = tls = None

        def remaining():
            nonlocal last
            now = time.monotonic()
            if type(now) not in (int, float) or not math.isfinite(now) or now < last or now >= deadline:
                raise TokenTransportError("deadline")
            last = now
            return deadline - now

        def wait(stream, writing):
            timeout = remaining()
            readable, writable, errors = select.select([] if writing else [stream], [stream] if writing else [], [stream], timeout)
            remaining()
            if errors or not (writable if writing else readable):
                raise TokenTransportError("deadline")

        def perform(operation):
            while True:
                remaining()
                try:
                    result = operation()
                    remaining()
                    return result
                except ssl.SSLWantReadError:
                    wait(tls, False)
                except ssl.SSLWantWriteError:
                    wait(tls, True)

        try:
            wire = _request(request, self._binding)
            remaining()
            raw = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            raw.setblocking(False)
            status = raw.connect_ex(self._address)  # A canonical numeric IPv4 literal; no name lookup.
            remaining()
            if status not in (0, errno.EISCONN):
                if status not in (errno.EINPROGRESS, errno.EWOULDBLOCK, errno.EALREADY, 10035, 10036, 10037):
                    raise TokenTransportError("connection")
                wait(raw, True)
                if raw.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR) != 0:
                    raise TokenTransportError("connection")
            remaining()
            # Context is privately constructed, never accepted as a caller proof.
            tls = self._context.wrap_socket(raw, server_hostname=self._host, do_handshake_on_connect=False)
            tls.setblocking(False)
            perform(tls.do_handshake)
            if tls.selected_alpn_protocol() not in (None, "http/1.1"):
                raise TokenTransportError("tls")
            position = 0
            while position < len(wire):
                sent = perform(lambda: tls.send(wire[position:]))
                if type(sent) is not int or not 1 <= sent <= len(wire) - position:
                    raise TokenTransportError("connection")
                position += sent

            header = bytearray()
            while b"\r\n\r\n" not in header:
                # Read one byte to enforce the aggregate header cap before body reading.
                if len(header) >= 8192:
                    raise TokenTransportError("response")
                data = perform(lambda: tls.recv(1))
                if type(data) is not bytes or len(data) != 1:
                    raise TokenTransportError("response")
                header.extend(data)
            lines = bytes(header[:-4]).split(b"\r\n")
            if not 1 <= len(lines) <= 17 or lines[0] != b"HTTP/1.1 200 OK":
                raise TokenTransportError("response")
            headers, seen = [], {}
            for line in lines[1:]:
                if not 1 <= len(line) <= 512 or b":" not in line:
                    raise TokenTransportError("response")
                name, value = line.split(b":", 1)
                if re.fullmatch(rb"[A-Za-z0-9-]{1,64}", name) is None or not value.startswith(b" "):
                    raise TokenTransportError("response")
                value = value[1:]
                if not 1 <= len(value) <= 256 or any(c < 32 or c > 126 for c in value):
                    raise TokenTransportError("response")
                name, value = name.decode("ascii").lower(), value.decode("ascii")
                if name in seen:
                    raise TokenTransportError("response")
                seen[name] = value
                headers.append((name, value))
            length = seen.get("content-length", "")
            if (re.fullmatch(r"[1-9][0-9]{0,4}", length) is None or int(length) > 32768
                    or "transfer-encoding" in seen or "location" in seen
                    or seen.get("content-encoding", "identity").lower() != "identity"):
                raise TokenTransportError("response")
            body = bytearray()
            while len(body) < int(length):
                count = min(4096, int(length) - len(body))
                data = perform(lambda: tls.recv(count))
                if type(data) is not bytes or not 1 <= len(data) <= count:
                    raise TokenTransportError("response")
                body.extend(data)
            remaining()
            return TokenResponse(200, self._binding[3], tuple(headers), bytes(body))
        except TokenTransportError:
            raise
        except ssl.SSLError:
            raise TokenTransportError("tls") from None
        except Exception:
            raise TokenTransportError("connection") from None
        finally:
            # wrap_socket transfers descriptor ownership. No unwrap/close_notify
            # handshake or linger change: close exactly the current owning socket.
            owner = tls if tls is not None else raw
            if owner is not None:
                try:
                    owner.close()
                except Exception:
                    pass  # Preserve fixed outcome; never leak cleanup details.

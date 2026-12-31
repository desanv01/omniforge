"""Opt-in direct HTTPS for the single approved source operation.

Only source_connector.perform may receive this private transport. Never
register as a route or as a general HTTP client. The external owner retains
the hard operation watchdog, including DNS and native certificate resolution.
"""
from contextlib import contextmanager
from datetime import datetime, timezone
from hashlib import sha256
import http.client
import re
import socket
import ssl
from time import monotonic
from urllib.parse import urlencode

from .source_connector import (INFO, SELF, EXPORT, IDENTITY_BYTES, MAX_BYTES, TIMEOUT,
                               Peer, Reply, Read, preview)


def _require(value):
    if not value:
        raise ValueError("Source transport refused")


def _remaining(deadline):
    remaining = deadline - monotonic()
    _require(remaining > 0)
    # When both reads land on the same clock tick, adding the budget
    # then subtracting the tick can round above the original timeout.
    return min(remaining, TIMEOUT)


def _context():
    # No environment proxy, session configuration or TLS key log setup.
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.check_hostname = True
    context.verify_mode = ssl.CERT_REQUIRED
    context.load_default_certs(ssl.Purpose.SERVER_AUTH)
    return context


def _one_address(profile, deadline):
    """Disable socket.create_connection's automatic fallback to other addresses."""
    spent = False

    def connect(address, timeout=None, source_address=None):
        nonlocal spent
        _require(not spent and address == (profile.host, profile.port) and source_address is None)
        spent = True
        _remaining(deadline)
        candidates = socket.getaddrinfo(profile.host, profile.port, type=socket.SOCK_STREAM,
                                        proto=socket.IPPROTO_TCP)
        family, kind, proto, _, target = candidates[0]
        _require(family in (socket.AF_INET, socket.AF_INET6) and target[1] == profile.port)
        _remaining(deadline)
        client = socket.socket(family, kind, proto)
        try:
            client.settimeout(_remaining(deadline))
            client.connect(target)
            client.settimeout(_remaining(deadline))
            return client
        except BaseException:
            client.close()
            raise

    return connect


def _peer(sock, profile):
    _require(sock is not None and sock.version() in ("TLSv1.2", "TLSv1.3")
             and sock.server_hostname == profile.host and sock.context.check_hostname is True
             and sock.context.verify_mode == ssl.CERT_REQUIRED)
    leaf = sock.getpeercert(binary_form=True)
    _require(type(leaf) is bytes and leaf and sha256(leaf).hexdigest() == profile.leaf_sha256)
    return Peer(profile.host, profile.port, profile.leaf_sha256, True)


def _length(response, limit):
    headers = response.headers
    _require(response.status == 200 and response.version == 11 and not headers.defects
             and not any(k in headers for k in ("Location", "Refresh", "Content-Encoding", "Content-Range",
                                                "Trailer", "Upgrade", "Proxy-Authenticate")))
    _require(len(headers) <= 64 and sum(len(k) + len(v) for k, v in headers.items()) <= 16384)
    _require(all("\n" not in v and "\r" not in v for _, v in headers.items()))
    types = headers.get_all("Content-Type", [])
    _require(len(types) == 1 and re.fullmatch(
        r'application/json(?:\s*;\s*charset\s*=\s*(?:utf-8|"utf-8"))?', types[0].strip(), re.I))
    sizes = headers.get_all("Content-Length", [])
    transfer = headers.get_all("Transfer-Encoding", [])
    if transfer:
        _require(not sizes and len(transfer) == 1 and transfer[0].lower() == "chunked" and response.chunked)
        return None
    _require(len(sizes) == 1 and re.fullmatch("[0-9]{1,8}", sizes[0])
             and not response.chunked and 0 < int(sizes[0]) <= limit)
    return int(sizes[0])


class _Response(http.client.HTTPResponse):
    def _get_chunk_left(self):
        # CPython consumes the two bytes after chunk data without checking
        # them. Verify them here, then resume at the next size line (even 0).
        if self.chunk_left == 0:
            _require(self._safe_read(2) == b"\r\n")
            self.chunk_left = None
        return super()._get_chunk_left()

    # Standard HTTPResponse accepts abrupt EOF while discarding trailers.
    # This profile requires a real final empty line and allows no trailers.
    def _read_and_discard_trailer(self):
        _require(self.fp.readline(3) == b"\r\n")

    def _read_next_chunk_size(self):
        line = self.fp.readline(12)
        _require(re.fullmatch(rb"[a-fA-F0-9]{1,8}\r\n", line))
        return int(line[:-2], 16)


class _Channel:
    def __init__(self, connection, profile, operations, deadline):
        self.connection = connection
        self.socket = connection.sock
        self.profile = profile
        self.deadline = deadline
        self.operations = iter(operations)
        self.failed = False
        self._peer = _peer(self.socket, profile)

    @property
    def peer(self):
        _require(self.connection.sock is self.socket and _peer(self.socket, self.profile) == self._peer)
        return self._peer

    def exchange(self, method, path, data, key, limit, deadline):
        _require(not self.failed)
        self.failed = True
        _require(deadline == self.deadline and next(self.operations, None) == (method, path, data, limit))
        _require(self.peer == self._peer)
        token = key.reveal()
        _require(1 <= len(token) <= 2048 and all(32 < b < 127 for b in token))
        headers = {"Accept": "application/json", "Accept-Encoding": "identity",
                   "Authorization": b"Bearer " + token}
        if data is not None:
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        self.socket.settimeout(_remaining(deadline))
        self.connection.request(method, path, body=data, headers=headers)
        self.socket.settimeout(_remaining(deadline))
        with self.connection.getresponse() as response:
            expected = _length(response, limit)
            result = bytearray()
            while not response.isclosed():
                # A closing HTTP response can detach the socket from the
                # connection. Require the same live TLS session until EOF.
                _require(self.connection.sock is self.socket)
                self.socket.settimeout(_remaining(deadline))
                chunk = response.read1(min(65536, limit + 1 - len(result)))
                if not chunk:
                    _require(response.isclosed())
                    break
                result.extend(chunk)
                _require(len(result) <= limit)
            _require(result and (expected is None or len(result) == expected))
        _remaining(deadline)
        self.failed = False
        return Reply(200, bytes(result), True)


class DirectHTTPS:
    @contextmanager
    def open(self, profile, request, deadline):
        plan = preview(profile, request, 1, datetime.now(timezone.utc))
        operations = [("GET", INFO, None, IDENTITY_BYTES), ("GET", SELF, None, IDENTITY_BYTES)]
        if type(request) is Read:
            operations.append(("POST", EXPORT, urlencode(plan.disclosure.filters).encode("ascii"), MAX_BYTES))
        # HTTPSConnection does not follow redirects, discover proxies or
        # retry a request. Disable its implicit reconnect after explicit TLS.
        context = _context()
        connection = http.client.HTTPSConnection(profile.host, profile.port, context=context,
                                                  timeout=_remaining(deadline))
        connection.auto_open = 0
        connection._create_connection = _one_address(profile, deadline)
        connection.response_class = _Response
        try:
            connection.connect()
            _remaining(deadline)
            yield _Channel(connection, profile, tuple(operations), deadline)
        finally:
            connection.close()

"""Fixed HTTP transport for the private Ollama local chat wire seam."""

from collections.abc import Callable
import io
import re
import socket
import time

from adapters.models.ollama_local import MAX_WIRE_BYTES, LocalChatRequest, LocalChatResponse


_ENDPOINT = ("127.0.0.1", 11434)
_TARGET = "/api/chat"
_HEADERS = (("Content-Type", "application/json"),)
_HEADER_LIMIT = 16 * 1024
_LINE_LIMIT = 4096
_FIELD_NAME = re.compile(rb"[!#$%&'*+.^_`|~0-9A-Za-z-]+")
_JSON_TYPE = re.compile(rb'application/json(?:[ \t]*;[ \t]*charset[ \t]*=[ \t]*(?:utf-8|"utf-8"))?', re.I)
SocketAddress = tuple[str, int]
ServiceAdmission = Callable[[SocketAddress, SocketAddress, float], bool]


def _remaining(deadline: tuple[float, float]) -> float:
    # Adding a small timeout to the clock can round up. Subtract elapsed
    # time instead so two observations on the same tick return the exact cap.
    start, timeout = deadline
    elapsed = time.monotonic() - start
    remaining = timeout - elapsed
    if not 0 < remaining <= timeout or elapsed < 0:
        raise TimeoutError("Ollama loopback deadline expired")
    return remaining


class _ResponseReader(io.RawIOBase):
    def __init__(self, connection: socket.socket, deadline: tuple[float, float], limit: int):
        super().__init__()
        self._connection = connection
        self._deadline = deadline
        # Bound wire overhead as well as decoded body size, including chunk framing.
        self._remaining_bytes = _HEADER_LIMIT + 8 * limit + 8

    def readable(self) -> bool:
        return True

    def readinto(self, buffer: bytearray) -> int:
        if not self._remaining_bytes:
            raise ValueError("Ollama HTTP response exceeded the wire limit")
        self._connection.settimeout(_remaining(self._deadline))
        count = self._connection.recv_into(memoryview(buffer)[:self._remaining_bytes])
        self._remaining_bytes -= count
        return count


def _line(reader: io.BufferedReader) -> bytes:
    line = reader.readline(_LINE_LIMIT + 1)
    if len(line) > _LINE_LIMIT or not line.endswith(b"\r\n"):
        raise ValueError("Invalid Ollama HTTP line")
    return line[:-2]


def _response_head(reader: io.BufferedReader) -> tuple[int, dict[bytes, bytes]]:
    line = _line(reader)
    parts = line.split(b" ", 2)
    if (len(parts) < 2 or parts[0] not in (b"HTTP/1.0", b"HTTP/1.1")
            or len(parts[1]) != 3 or not parts[1].isdigit()):
        raise ValueError("Invalid Ollama HTTP status line")
    status = int(parts[1])
    if not 200 <= status <= 599:
        raise ValueError("Unsupported Ollama HTTP status")

    remaining = _HEADER_LIMIT - len(line) - 2
    headers = {}
    while line := _line(reader):
        remaining -= len(line) + 2
        name, separator, value = line.partition(b":")
        name = name.lower()
        if (remaining < 2 or not separator or not _FIELD_NAME.fullmatch(name)
                or any(byte < 32 and byte != 9 or byte == 127 for byte in value)):
            raise ValueError("Invalid Ollama HTTP header")
        if name in (b"content-type", b"content-length", b"content-encoding", b"transfer-encoding"):
            if name in headers:
                raise ValueError("Duplicate Ollama HTTP framing or content header")
            headers[name] = value.strip(b" \t")
    return status, headers


def _read_exact(reader: io.BufferedReader, length: int) -> bytes:
    data = reader.read(length)
    if len(data) != length:
        raise ValueError("Truncated Ollama HTTP response")
    return data


def _chunked_body(reader: io.BufferedReader, limit: int) -> bytes:
    body = bytearray()
    while True:
        line = _line(reader)
        if not re.fullmatch(rb"[0-9a-fA-F]{1,8}", line):
            raise ValueError("Unsupported Ollama HTTP chunk size or extension")
        size = int(line, 16)
        if size == 0:
            if _line(reader):
                raise ValueError("Unsupported Ollama HTTP trailers")
            return bytes(body)
        if size > limit - len(body):
            raise ValueError("Ollama HTTP response exceeded the body limit")
        body.extend(_read_exact(reader, size))
        if _read_exact(reader, 2) != b"\r\n":
            raise ValueError("Invalid Ollama HTTP chunk delimiter")


def _read_response(reader: io.BufferedReader, limit: int) -> LocalChatResponse:
    status, headers = _response_head(reader)
    if status != 200:
        return LocalChatResponse(status, "", b"")
    if (not _JSON_TYPE.fullmatch(headers.get(b"content-type", b""))
            or headers.get(b"content-encoding", b"identity").lower() != b"identity"):
        raise ValueError("Unsupported Ollama HTTP content type or encoding")

    length = headers.get(b"content-length")
    transfer = headers.get(b"transfer-encoding")
    if transfer is not None:
        if length is not None or transfer.lower() != b"chunked":
            raise ValueError("Unsupported Ollama HTTP transfer framing")
        body = _chunked_body(reader, limit)
    elif length is not None:
        if not length.isdigit() or len(length) > 10 or int(length) > limit:
            raise ValueError("Invalid or oversized Ollama HTTP content length")
        body = _read_exact(reader, int(length))
    else:
        body = reader.read(limit + 1)

    if not 0 < len(body) <= limit or b"\x00" in body or body.startswith(b"\xef\xbb\xbf"):
        raise ValueError("Invalid Ollama HTTP body size or encoding")
    body.decode("utf-8", errors="strict")
    return LocalChatResponse(status, "application/json", body)


def _request_wire(request: LocalChatRequest) -> tuple[bytes, float, int]:
    if type(request) is not LocalChatRequest:
        raise ValueError("Invalid Ollama loopback request")
    if (type(request.method) is not str or request.method != "POST"
            or type(request.host) is not str or request.host != _ENDPOINT[0]
            or type(request.port) is not int or request.port != _ENDPOINT[1]
            or type(request.target) is not str or request.target != _TARGET
            or type(request.headers) is not tuple or len(request.headers) != 1
            or type(request.headers[0]) is not tuple or len(request.headers[0]) != 2
            or any(type(field) is not str for field in request.headers[0])
            or request.headers != _HEADERS):
        raise ValueError("Invalid Ollama loopback request envelope")
    body, timeout, limit = request.body, request.timeout_seconds, request.response_limit
    if (type(body) is not bytes or not 0 < len(body) <= MAX_WIRE_BYTES
            or type(timeout) not in (int, float) or not 0 < timeout <= 300
            or type(limit) is not int or not 0 < limit <= MAX_WIRE_BYTES):
        raise ValueError("Invalid Ollama loopback request bounds")
    head = (f"POST {_TARGET} HTTP/1.1\r\nHost: {_ENDPOINT[0]}:{_ENDPOINT[1]}\r\n"
            f"Content-Type: application/json\r\nContent-Length: {len(body)}\r\n"
            "Connection: close\r\n\r\n").encode("ascii")
    return head + body, float(timeout), limit


def make_ollama_loopback_post(*, admit_service: ServiceAdmission) -> Callable[[LocalChatRequest], LocalChatResponse]:
    """Build the post port for requests prepared by complete_local_chat.

    The trusted admission port receives the connected client's local and peer
    endpoints and the remaining time in seconds. It must independently bind
    that connection to the currently admitted service and honor the deadline.
    """
    if not callable(admit_service):
        raise TypeError("Ollama loopback service admission is required")

    def post(request: LocalChatRequest) -> LocalChatResponse:
        wire, timeout, limit = _request_wire(request)
        deadline = (time.monotonic(), timeout)
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP) as connection:
            connection.settimeout(_remaining(deadline))
            connection.connect(_ENDPOINT)
            peer = connection.getpeername()
            local = connection.getsockname()
            if peer != _ENDPOINT or local[0] != _ENDPOINT[0]:
                raise PermissionError("Unexpected Ollama loopback connection endpoints")
            if admit_service(local, peer, _remaining(deadline)) is not True:
                raise PermissionError("Ollama loopback service admission refused")
            connection.settimeout(_remaining(deadline))
            connection.sendall(wire)
            with io.BufferedReader(_ResponseReader(connection, deadline, limit)) as reader:
                response = _read_response(reader, limit)
            _remaining(deadline)
            return response

    return post

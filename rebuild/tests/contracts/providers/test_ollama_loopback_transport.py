from dataclasses import replace
import json
import socket
import unittest
from unittest.mock import patch

from adapters.models import ollama_loopback_transport as transport
from adapters.models.contracts import Budget
from adapters.models.ollama_local import (
    CANDIDATE_MANIFEST_SHA256,
    CANDIDATE_MODEL_BLOB_SHA256,
    LocalChatProfile,
    LocalChatRequest,
    LocalChatResponse,
    complete_local_chat,
)


SERVER = ("127.0.0.1", 11434)
CLIENT = ("127.0.0.1", 50001)
RESPONSE = (
    b"HTTP/1.1 200 OK\r\nContent-Type: application/json; charset=UTF-8\r\n"
    b"Content-Length: 2\r\n\r\n{}"
)


class FixedSocket:
    def __init__(self, wire: bytes):
        self.wire = wire
        self.closed = False
        self.connects = []
        self.sends = []
        self.timeouts = []
        self.reads = 0
        self.peer = SERVER

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.closed = True

    def settimeout(self, timeout):
        self.timeouts.append(timeout)

    def connect(self, address):
        self.connects.append(address)

    def getpeername(self):
        return self.peer

    def getsockname(self):
        return CLIENT

    def sendall(self, wire):
        self.sends.append(wire)

    def recv_into(self, buffer):
        self.reads += 1
        fragment = self.wire[:min(64, len(buffer))]
        buffer[:len(fragment)] = fragment
        self.wire = self.wire[len(fragment):]
        return len(fragment)


class OllamaLoopbackTransportTests(unittest.TestCase):
    def setUp(self):
        self.request = LocalChatRequest(b'{"stream":false}', 2)
        self.post = transport.make_ollama_loopback_post(admit_service=lambda *args: True)

    def test_delivered_chat_uses_one_fixed_request_and_both_admission_ports(self):
        payload = json.dumps({"model": "qwen3:4b", "done": True, "done_reason": "stop",
                              "message": {"role": "assistant", "content": "synthetic"}}).encode()
        fake = FixedSocket(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: "
                           + str(len(payload)).encode() + b"\r\n\r\n" + payload)
        profiles = []
        candidate = LocalChatProfile(engine_version="0.0.1", engine_sha256="a" * 64,
                                     manifest_sha256=CANDIDATE_MANIFEST_SHA256,
                                     model_blob_sha256=CANDIDATE_MODEL_BLOB_SHA256)

        def admit(local, peer, remaining):
            self.assertEqual((local, peer), (CLIENT, SERVER))
            self.assertEqual(fake.connects, [SERVER])
            self.assertFalse(fake.sends)
            self.assertEqual(profiles, [candidate])
            self.assertGreater(remaining, 0)
            return True

        with patch.object(transport.socket, "socket", return_value=fake) as create:
            result = complete_local_chat(
                candidate, [{"role": "user", "content": "synthetic input"}],
                Budget(calls=1, input_tokens=2048, output_tokens=64, wall_seconds=2, tool_bytes=1),
                post=transport.make_ollama_loopback_post(admit_service=admit), timeout_seconds=2,
                observe_profile=lambda profile: profiles.append(profile) is None,
            )
        create.assert_called_once_with(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP)
        self.assertIsNone(result.error)
        self.assertEqual(json.loads(result.message_json)["content"], "synthetic")
        self.assertEqual(profiles, [candidate, candidate])
        wire, = fake.sends
        head, body = wire.split(b"\r\n\r\n", 1)
        self.assertEqual(head.split(b"\r\n"), [b"POST /api/chat HTTP/1.1", b"Host: 127.0.0.1:11434",
                                               b"Content-Type: application/json", f"Content-Length: {len(body)}".encode(),
                                               b"Connection: close"])
        self.assertEqual(json.loads(body)["messages"], [{"role": "user", "content": "synthetic input"}])
        self.assertTrue(all(0 < timeout <= 2 for timeout in fake.timeouts))
        self.assertTrue(fake.closed)

    def test_request_rejection_precedes_socket_creation(self):
        for update in ({"host": "localhost"}, {"port": 80}, {"method": "GET"}, {"target": "/api/pull"},
                       {"headers": (("Authorization", "synthetic"),)}, {"timeout_seconds": float("nan")},
                       {"timeout_seconds": 301}, {"response_limit": 65537}, {"body": b"x" * 65537}):
            with self.subTest(update=list(update)), patch.object(transport.socket, "socket") as create:
                with self.assertRaises(ValueError):
                    self.post(replace(self.request, **update))
                create.assert_not_called()

    def test_denial_peer_mismatch_and_expired_admission_send_no_payload(self):
        for verdict in (False, 1):
            fake = FixedSocket(RESPONSE)
            post = transport.make_ollama_loopback_post(admit_service=lambda *args: verdict)
            with patch.object(transport.socket, "socket", return_value=fake), self.assertRaises(PermissionError):
                post(self.request)
            self.assertEqual(fake.sends, [])
            self.assertTrue(fake.closed)
        fake = FixedSocket(RESPONSE)
        fake.peer = ("127.0.0.1", 11435)
        with patch.object(transport.socket, "socket", return_value=fake), self.assertRaises(PermissionError):
            self.post(self.request)
        self.assertEqual(fake.sends, [])
        self.assertTrue(fake.closed)

        fake = FixedSocket(RESPONSE)
        with (patch.object(transport.socket, "socket", return_value=fake),
              patch.object(transport.time, "monotonic", side_effect=[10, 10.1, 10.2, 12]),
              self.assertRaises(TimeoutError)):
            self.post(self.request)
        self.assertEqual(fake.sends, [])
        self.assertTrue(fake.closed)

    def test_status_passes_through_without_following_redirect_or_parsing_error_body(self):
        fake = FixedSocket(b"HTTP/1.1 307 Redirect\r\nLocation: http://other.invalid/api/chat\r\n\r\nprivate")
        with patch.object(transport.socket, "socket", return_value=fake) as create:
            self.assertEqual(self.post(self.request), LocalChatResponse(307, "", b""))
        create.assert_called_once()
        self.assertEqual(len(fake.sends), 1)
        self.assertTrue(fake.closed)

    def test_framing_and_response_boundaries(self):
        head = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
        for wire in (RESPONSE, head + b"\r\n{}",
                     head + b"Transfer-Encoding: chunked\r\n\r\n1\r\n{\r\n1\r\n}\r\n0\r\n\r\n"):
            fake = FixedSocket(wire)
            with self.subTest(wire=wire), patch.object(transport.socket, "socket", return_value=fake):
                self.assertEqual(self.post(replace(self.request, response_limit=2)),
                                 LocalChatResponse(200, "application/json", b"{}"))
                self.assertTrue(fake.closed)

        for wire in (
            head + b"Content-Type: application/json\r\n\r\n{}",
            head + b"Content-Encoding: gzip\r\n\r\n{}",
            head + b"Content-Length: 2\r\nContent-Length: 2\r\n\r\n{}",
            head + b"Content-Length: 2\r\nTransfer-Encoding: chunked\r\n\r\n",
            head + b"Content-Length: 100\r\n\r\n",
            head + b"Content-Length: 2\r\n\r\n{",
            head + b"Transfer-Encoding: chunked\r\n\r\n3\r\n",
            head + b"Transfer-Encoding: chunked\r\n\r\n2\r\n{}!!0\r\n\r\n",
            head + b"Transfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\n",
            head + b"\r\n{} ",
            head + b"\r\n\xff",
            head + b"\r\n{\x00",
            head.replace(b"application/json", b"application/x-ndjson") + b"\r\n{}",
            head + b"X-Pad: " + b"a" * 4096 + b"\r\n\r\n{}",
        ):
            fake = FixedSocket(wire)
            with self.subTest(wire=wire[:100]), patch.object(transport.socket, "socket", return_value=fake):
                with self.assertRaises(ValueError):
                    self.post(replace(self.request, response_limit=2))
                self.assertTrue(fake.closed)

    def test_same_clock_tick_never_inflates_the_timeout(self):
        tick = 2.006
        self.assertGreater((tick + 2.0) - tick, 2.0)
        fake = FixedSocket(RESPONSE)
        with (patch.object(transport.socket, "socket", return_value=fake),
              patch.object(transport.time, "monotonic", return_value=tick)):
            self.post(self.request)
        self.assertTrue(fake.timeouts)
        self.assertEqual(set(fake.timeouts), {2.0})
        self.assertTrue(fake.closed)

    def test_deadline_recomputed_during_fragmented_reads_without_retry(self):
        fake = FixedSocket(RESPONSE)
        with (patch.object(transport.socket, "socket", return_value=fake) as create,
              patch.object(transport.time, "monotonic", side_effect=[10, 10.1, 10.2, 10.3, 11.9, 12]),
              self.assertRaises(TimeoutError)):
            self.post(self.request)
        create.assert_called_once()
        self.assertEqual((len(fake.sends), fake.reads), (1, 1))
        self.assertAlmostEqual(fake.timeouts[-1], 0.1)
        self.assertTrue(fake.closed)


if __name__ == "__main__":
    unittest.main()

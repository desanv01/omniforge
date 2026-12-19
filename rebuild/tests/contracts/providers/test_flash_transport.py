"""Synthetic fixed-origin exchanges. Never open a socket, vault or session."""
from contextlib import contextmanager
from hashlib import sha256
import json
from threading import Event, current_thread
import unittest
from unittest.mock import patch

from adapters.models import flash
from adapters.secrets.store import SecretValue


MESSAGES = [{"role": "system", "content": 'Return JSON, e.g. {"answer":"yes"}.'},
            {"role": "user", "content": "Example question?"}]
BODY = flash.build_body(MESSAGES, 20)
USAGE = {"prompt_tokens": 100, "completion_tokens": 10, "total_tokens": 110,
         "prompt_cache_hit_tokens": 50, "prompt_cache_miss_tokens": 50,
         "completion_tokens_details": {"reasoning_tokens": 3}}
TEXT = '{"answer":"café"}'
DONE = b"data: [DONE]\r\n\r\n"


def event(text=TEXT, *, model=flash.MODEL, finish="stop", usage=USAGE, delta=None, choice=True):
    delta = {"content": text} if delta is None else delta
    choices = [{"delta": delta, "finish_reason": finish, "index": 0}] if choice else []
    data = {"id": "completion", "model": model, "object": "chat.completion.chunk",
            "choices": choices, "usage": usage}
    return b"data: " + json.dumps(data, ensure_ascii=False).encode("utf-8") + b"\r\n\r\n"


class Keys:
    leases = 0

    @contextmanager
    def lease(self, generation):
        self.leases += 1
        if generation != 2:
            raise PermissionError("private")
        self.key = SecretValue(b"synthetic-key")
        try:
            yield self.key
        finally:
            self.key.clear()


class Response:
    status = 200
    length = None
    closed = False
    content_type = "text/event-stream; charset=utf-8"

    def __init__(self):
        self.blocks = [event(), DONE]

    def getheader(self, name, default):
        return self.content_type if name == "Content-Type" else default

    def read1(self, limit):
        return self.blocks.pop(0) if self.blocks else b""

    def close(self):
        self.closed = True


class Connection:
    connected = closed = False

    def __init__(self, response):
        self.response = response
        self.requests = []
        self.interrupted = Event()
        self.sock = self

    def connect(self):
        self.connected = True

    def settimeout(self, timeout):
        self.timeout = timeout

    def shutdown(self, how):
        self.interrupted.set()

    def request(self, method, path, body, headers):
        self.requests.append((method, path, body, headers))

    def getresponse(self):
        return self.response

    def close(self):
        self.closed = True


class DirectConnection(unittest.TestCase):
    def test_direct_https_constructor_no_proxy_or_debug(self):
        with (patch.object(flash.ssl, "SSLContext") as context,
              patch.object(flash.http.client, "HTTPSConnection") as construct):
            # Constructor is independently exercised with no TLS or DNS work.
            self.assertEqual(flash.ENDPOINT, "https://api.deepseek.com/chat/completions")
            connection = flash._connect(5)
            context.assert_called_once_with(flash.ssl.PROTOCOL_TLS_CLIENT)
            context.return_value.load_default_certs.assert_called_once()
            construct.assert_called_once_with("api.deepseek.com", port=443,
                                              timeout=5, context=context.return_value)
            self.assertIs(connection.auto_open, False)
            connection.set_debuglevel.assert_called_once_with(0)


class FlashTransport(unittest.TestCase):
    def setUp(self):
        self.keys = Keys()
        self.response = Response()
        self.connection = Connection(self.response)
        self.open = self.enterContext(patch.object(flash, "_connect", return_value=self.connection))

    def dispatch(self, body=BODY, **options):
        kwargs = dict(expected_sha256=sha256(body).hexdigest(), expected_generation=2, keys=self.keys,
                      authorized=lambda: True, cancelled=lambda: False, timeout=3)
        return flash.dispatch(body, **{**kwargs, **options})

    def test_exact_body_and_single_send_split_utf8_comments_usage_in_last_choice(self):
        wire = b": keep-alive\r\n\r\n" + event(delta={"role": "assistant", "reasoning_content": "private"},
                                               finish=None, usage=None) + event() + DONE
        self.response.blocks = [bytes([b]) for b in wire]
        result = self.dispatch()
        self.assertEqual(result, flash.FlashResult("completed", True, True, TEXT,
                                                  flash.MODEL, 100, 10, 50, 28))
        self.assertNotIn("answer", repr(result))
        self.assertEqual(len(self.connection.requests), 1)
        method, path, body, headers = self.connection.requests[0]
        self.assertEqual((method, path, body), ("POST", "/chat/completions", BODY))
        self.assertEqual(headers["Authorization"], "Bearer synthetic-key")
        self.assertEqual(json.loads(body), {"messages": MESSAGES, "model": "deepseek-flash",
                         "thinking": {"type": "disabled"}, "max_tokens": 20,
                         "stream": True, "stream_options": {"include_usage": True},
                         "response_format": {"type": "json_object"}})
        self.assertTrue(self.response.closed and self.connection.closed)
        self.assertFalse(self.keys.key._buffer)

    def test_invalid_request_or_authority_never_opens_vault_or_connection(self):
        for options in ({"expected_sha256": "0" * 64}, {"timeout": 91}, {"timeout": False},
                        {"expected_generation": True}, {"authorized": lambda: False},
                        {"authorized": lambda: 1}, {"cancelled": lambda: True}):
            self.assertFalse(self.dispatch(**options).sent)
        for extra in ({"tools": []}, {"model": "deepseek-chat"}, {"thinking": {"type": "enabled"}},
                      {"endpoint": "https://invalid.example/"}, {"stream": False}):
            wire = json.dumps({**json.loads(BODY), **extra}, sort_keys=True,
                              separators=(",", ":")).encode()
            self.assertEqual(self.dispatch(wire).status, "forbidden")
        self.assertEqual(self.dispatch(BODY + b" ").status, "forbidden")
        for messages in ([], [{"role": "user", "content": " "}], MESSAGES * 2,
                         [{"role": "tool", "content": "x"}],
                         [{"role": "user", "content": "é" * 24000}]):
            with self.assertRaises(ValueError):
                flash.build_body(messages, 20)
        self.assertEqual(self.keys.leases, 0)
        self.open.assert_not_called()

    def test_stale_credential_and_last_moment_grant_loss(self):
        self.assertEqual(self.dispatch(expected_generation=1).status, "credential_unavailable")
        self.open.assert_not_called()
        result = self.dispatch(authorized=lambda: not self.connection.connected)
        self.assertEqual(result, flash.FlashResult("forbidden", False, True))
        self.assertEqual(self.connection.requests, [])
        self.assertTrue(self.connection.closed)

    def test_postsend_revocation_retains_spend_without_content(self):
        result = self.dispatch(authorized=lambda: not self.connection.closed)
        self.assertEqual((result.status, result.sent, result.content, result.output_tokens),
                         ("forbidden", True, None, 10))

    def test_http_errors_no_redirect_body_read_or_retry(self):
        for code, status in ((301, "provider_unavailable"), (401, "provider_auth"),
                             (402, "provider_balance"), (429, "provider_rate_limit"),
                             (504, "provider_timeout")):
            self.response.status = code
            self.connection.requests.clear()
            result = self.dispatch()
            self.assertEqual(result, flash.FlashResult(status, True, True))
            self.assertEqual(len(self.connection.requests), 1)
            self.assertEqual(len(self.response.blocks), 2)

    def test_truncation_invalid_counter_late_bytes_or_alias_never_publish(self):
        for wire, status in (
            (event(), "incomplete"), (event() + DONE + b": unexpected\n", "invalid_schema"),
            (event(usage=None) + DONE, "invalid_usage"), (event(" ") + DONE, "invalid_schema"),
            (event(finish="length") + DONE, "length"),
            (event(finish="content_filter") + DONE, "content_filter"),
            (event(model="deepseek-chat") + DONE, "model_mismatch"),
            (event(model="DeepSeek-V4.1-Flash-NEW") + DONE, "model_mismatch"),
            (event(delta={"tool_calls": []}) + DONE, "invalid_schema"),
            (event('{"x":0,"x":1}') + DONE, "invalid_schema"),
            (event() + event(choice=False) + DONE, "invalid_usage"),
            (event(usage={**USAGE, "prompt_cache_miss_tokens": True}) + DONE, "invalid_usage"),
            (event(usage={**USAGE, "prompt_cache_miss_tokens": 1}) + DONE, "invalid_usage"),
            (event(usage={**USAGE, "total_tokens": 999}) + DONE, "invalid_usage"),
            (b"data: \xff\n\n", "invalid_schema"),
            (b"x" * (flash._MAX_FRAME + 1), "invalid_schema"),
        ):
            with self.subTest(status=status):
                self.response.blocks = [wire]
                result = self.dispatch()
                self.assertEqual(result.status, status)
                self.assertIsNone(result.content)
                self.assertTrue(result.settled)
                if status in ("incomplete", "length", "content_filter"):
                    self.assertEqual(result.output_tokens, 10)
                if status in ("incomplete", "model_mismatch", "invalid_usage"):
                    self.assertIsNone(result.estimated_microusd)

    def test_usage_only_terminal_and_cache_unknown_cost(self):
        self.response.blocks = [event(usage=None), event(choice=False, usage={
            "prompt_tokens": 100, "completion_tokens": 10, "total_tokens": 110}), DONE]
        result = self.dispatch()
        self.assertEqual(result, flash.FlashResult("completed", True, True, TEXT,
                                                  flash.MODEL, 100, 10, None, 42))
        self.assertEqual(flash.estimate_microusd(48000, 6000), 21600)
        for args in ((-1, 0), (1, 0, 2), (True, 1)):
            with self.assertRaises(ValueError):
                flash.estimate_microusd(*args)

    def test_cancel_while_reading_shutdown_releases_late_chunk(self):
        waiting = Event()

        def block(_):
            waiting.set()
            self.connection.interrupted.wait(1)
            return event() + DONE

        self.response.read1 = block
        result = self.dispatch(cancelled=waiting.is_set)
        self.assertEqual(result, flash.FlashResult("canceled", True, True))
        self.assertTrue(self.connection.interrupted.is_set() and self.response.closed)

    def test_late_handshake_never_sends(self):
        with patch.object(flash, "time") as clock:
            clock.monotonic.return_value = 0

            def delayed():
                clock.monotonic.return_value = 3

            self.connection.connect = delayed
            result = self.dispatch(timeout=3)
        self.assertEqual(result, flash.FlashResult("provider_timeout", False, True))
        self.assertEqual(self.connection.requests, [])
        self.assertTrue(self.connection.closed)

    def test_interrupted_handshake_outlives_settlement_without_late_send(self):
        acquired = Event()
        proceed = Event()
        workers = []

        def delayed():
            workers.append(current_thread())
            acquired.set()
            proceed.wait(3)

        self.connection.connect = delayed
        try:
            with patch.object(flash, "_CLOSE_SECONDS", 0.02):
                result = self.dispatch(cancelled=acquired.is_set)
            self.assertEqual(result, flash.FlashResult("canceled", False, False))
        finally:
            proceed.set()
            for worker in workers:
                worker.join(2)
                self.assertFalse(worker.is_alive())
        self.assertEqual(self.connection.requests, [])
        self.assertTrue(self.connection.closed)
        self.assertFalse(self.keys.key._buffer)

    def test_midstream_model_switch_cannot_release_flash_reservation(self):
        self.response.blocks = [event("", finish=None, usage=None), event(model="substitute"), DONE]
        self.assertEqual(self.dispatch(), flash.FlashResult("model_mismatch", True, True))

    def test_only_valid_terminal_usage_can_release_reserved_cost(self):
        for wire in (event(finish="unexpected"), event(finish=None),
                     event(delta={"tool_calls": []}), event(model="another"),
                     event().replace(b'"index": 0', b'"index": 1'),
                     event() + event(choice=False), event() + DONE + b"data: extra\n\n"):
            with self.subTest(wire=wire[:50]):
                self.response.blocks = [wire, DONE]
                result = self.dispatch()
                self.assertTrue(result.sent)
                self.assertIsNone(result.content)
                self.assertIsNone(result.estimated_microusd)
        self.response.blocks = [event("bad answer"), DONE]
        result = self.dispatch()
        self.assertEqual(result.status, "invalid_schema")
        self.assertEqual(result.estimated_microusd, 28)

    def test_exact_backing_version_is_observed_but_never_requested(self):
        version = "DeepSeek-V4.1-Flash-1214"
        self.assertEqual(flash.ACCEPTED_MODELS, ("deepseek-flash", version))
        self.response.blocks = [event(model=version), DONE]
        result = self.dispatch()
        self.assertEqual((result.status, result.model), ("completed", version))
        self.assertEqual(json.loads(self.connection.requests[0][2])["model"], "deepseek-flash")

    def test_forbidden_outer_media_and_partial_content_length(self):
        self.response.content_type = "application/json"
        self.assertEqual(self.dispatch(), flash.FlashResult("invalid_schema", True, True))
        self.response.content_type = "text/event-stream"
        self.response.length = 1
        self.assertEqual(self.dispatch().status, "incomplete")

    def test_no_progress_and_uncertain_close(self):
        def wait(_):
            self.connection.interrupted.wait(1)
            return b": comment\n\n"

        with patch.object(flash, "_PROGRESS_SECONDS", 0.05), patch.object(self.response, "read1", wait):
            result = self.dispatch()
        self.assertEqual(result.status, "progress_timeout")
        with patch.object(self.response, "close", side_effect=OSError("private")):
            result = self.dispatch()
        self.assertEqual(result, flash.FlashResult("settlement_unknown", True, False, None,
                                                  flash.MODEL, 100, 10, 50, 28))
        self.assertTrue(self.connection.closed)

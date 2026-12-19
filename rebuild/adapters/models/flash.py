"""Single direct Flash request. No discovery, redirects, tools, retries or logging.

Only the server-side worker owns the approval, credential lease and callbacks.
Content is untrusted JSON text until the caller validates its role-specific schema.
"""
from dataclasses import dataclass, field
from hashlib import sha256
import http.client
import json
import math
import socket
import ssl
import threading
import time

from adapters.secrets.flash import FlashKeys

MODEL = "deepseek-flash"
ACCEPTED_MODELS = (MODEL, "DeepSeek-V4.1-Flash-1214")
ENDPOINT = "https://api.deepseek.com/chat/completions"
PRICE_REVISION = "deepseek-flash-usd-peak-2026-12-20"
_MAX_BYTES = 48000
_MAX_STREAM = 2 * 1024 * 1024
_MAX_FRAME = 128 * 1024
_MAX_CONTENT = 256 * 1024
_PROGRESS_SECONDS = 30.0
_CLOSE_SECONDS = 2.0


@dataclass(frozen=True)
class FlashResult:
    status: str
    sent: bool
    settled: bool
    content: str | None = field(default=None, repr=False)
    model: str | None = None
    input_tokens: int | None = None
    output_tokens: int | None = None
    cached_tokens: int | None = None
    estimated_microusd: int | None = None


def estimate_microusd(input_tokens: int, output_tokens: int, cached_tokens: int | None = None) -> int:
    """Ceiling of estimated peak cost. Missing cache split reserves all misses."""
    cached = 0 if cached_tokens is None else cached_tokens
    if (any(type(n) is not int or not 0 <= n <= 2**31 - 1
            for n in (input_tokens, output_tokens, cached)) or cached > input_tokens):
        raise ValueError("invalid_usage")
    return (cached * 6 + (input_tokens - cached) * 300 + output_tokens * 1200 + 999) // 1000


def build_body(messages: list[dict[str, str]], max_tokens: int) -> bytes:
    """Exact UTF-8 wire for preview, approval and dispatch."""
    if (type(messages) is not list or not 1 <= len(messages) <= 32
            or type(max_tokens) is not int or not 1 <= max_tokens <= 6000):
        raise ValueError("invalid_request")
    sanitized = []
    total = 0
    for i, item in enumerate(messages):
        if (type(item) is not dict or len(item) != 2 or any(type(k) is not str for k in item)
                or set(item) != {"role", "content"}):
            raise ValueError("invalid_request")
        role, content = item["role"], item["content"]
        if (type(role) is not str or role not in ("system", "user", "assistant")
                or (i and role == "system") or type(content) is not str
                or len(content) > _MAX_BYTES or not content.strip()):
            raise ValueError("invalid_request")
        total += len(content)
        if total > _MAX_BYTES:
            raise ValueError("invalid_request")
        sanitized.append({"role": role, "content": content})
    if sanitized[-1]["role"] != "user":
        raise ValueError("invalid_request")
    payload = dict(model=MODEL, messages=sanitized, max_tokens=max_tokens, stream=True,
                   stream_options={"include_usage": True}, thinking={"type": "disabled"},
                   response_format={"type": "json_object"})
    try:
        wire = json.dumps(payload, sort_keys=True, ensure_ascii=False,
                          separators=(",", ":")).encode("utf-8")
        if len(wire) <= _MAX_BYTES:
            return wire
    except UnicodeError:
        pass
    raise ValueError("invalid_request")


class _Stop(Exception):
    pass


def _require(condition, status="invalid_schema"):
    if not condition:
        raise _Stop(status)


def _json(value):
    def unique(pairs):
        result = {}
        for key, item in pairs:
            _require(key not in result)
            result[key] = item
        return result

    def reject(_):
        raise _Stop("invalid_schema")

    try:
        obj = json.loads(value, object_pairs_hook=unique, parse_constant=reject)
        _require(type(obj) is dict)
        # Reject lone escaped surrogates and floating-point overflow.
        json.dumps(obj, ensure_ascii=False, allow_nan=False).encode("utf-8")
        return obj
    except (RecursionError, ValueError):
        raise _Stop("invalid_schema") from None


def _usage(value):
    def count(number):
        _require(type(number) is int and 0 <= number <= 2**31 - 1, "invalid_usage")
        return number

    _require(type(value) is dict, "invalid_usage")
    prompt = count(value.get("prompt_tokens"))
    completion = count(value.get("completion_tokens"))
    _require(prompt > 0 and count(value.get("total_tokens")) == prompt + completion, "invalid_usage")
    cached = None
    if "prompt_cache_hit_tokens" in value:
        cached = count(value["prompt_cache_hit_tokens"])
    if "prompt_cache_miss_tokens" in value:
        miss = count(value["prompt_cache_miss_tokens"])
        _require(miss <= prompt and cached in (None, prompt - miss), "invalid_usage")
        cached = prompt - miss
    details = value.get("prompt_tokens_details")
    if details is not None:
        _require(type(details) is dict, "invalid_usage")
        if "cached_tokens" in details:
            measured = count(details["cached_tokens"])
            _require(cached in (None, measured), "invalid_usage")
            cached = measured
    details = value.get("completion_tokens_details")
    if details is not None:
        _require(type(details) is dict and count(details.get("reasoning_tokens", 0)) <= completion,
                 "invalid_usage")
    _require(cached is None or cached <= prompt, "invalid_usage")
    return prompt, completion, cached


class _Stream:
    """Bounded SSE, with independently retained terminal accounting evidence."""

    def __init__(self, max_tokens):
        self.max_tokens = max_tokens
        self.model = self.identifier = self.finish = self.usage = None
        self.estimated_microusd = None
        self.done = self.mismatch = False
        self._text = []
        self._pending = bytearray()
        self._data = []
        self._total = self._frame_size = self._content_size = self._events = 0
        self.progress = time.monotonic()

    def feed(self, block):
        self._total += len(block)
        _require(self._total <= _MAX_STREAM)
        lines = block.split(b"\n")
        for line in lines[:-1]:
            self._pending.extend(line)
            _require(len(self._pending) <= _MAX_FRAME)
            self._line(bytes(self._pending).removesuffix(b"\r"))
            self._pending.clear()
        self._pending.extend(lines[-1])
        _require(len(self._pending) <= _MAX_FRAME)

    def _line(self, raw):
        _require(not (self.done and raw) and b"\r" not in raw)
        try:
            line = raw.decode("utf-8")
        except UnicodeError:
            raise _Stop("invalid_schema") from None
        if not line:
            if self._data:
                self._events += 1
                _require(self._events <= 16384)
                self._event("\n".join(self._data))
                self._data.clear()
            self._frame_size = 0
        elif not line.startswith(":"):
            self._frame_size += len(raw)
            _require(line.startswith("data:") and self._frame_size <= _MAX_FRAME)
            self._data.append(line[5:].removeprefix(" "))

    def _event(self, data):
        if data == "[DONE]":
            self.done = True
            return
        chunk = _json(data)
        _require("error" not in chunk and chunk.get("object") == "chat.completion.chunk")
        model, identifier = chunk.get("model"), chunk.get("id")
        _require(type(identifier) is str and 1 <= len(identifier) <= 256)
        _require(self.identifier in (None, identifier))
        self.identifier = identifier
        if model not in ACCEPTED_MODELS or self.model not in (None, model):
            self.mismatch = True
            self.model = None
        elif not self.mismatch:
            self.model = model
        choices = chunk.get("choices")
        _require(type(choices) is list and len(choices) <= 1)
        usage = chunk.get("usage")
        if self.usage is not None:
            self.usage = None
            raise _Stop("invalid_usage")
        if not choices:
            _require(self.finish is not None and usage is not None)
            self._terminal_usage(usage)
            return
        _require(self.finish is None)
        choice = choices[0]
        _require(type(choice) is dict and type(choice.get("index")) is int and choice["index"] == 0)
        delta = choice.get("delta")
        _require(type(delta) is dict and set(delta) <= {"role", "content", "reasoning_content"}
                 and delta.get("role", "assistant") == "assistant")
        # Hidden reasoning is neither collected nor counted as visible progress.
        text = delta.get("content")
        if text is not None:
            _require(type(text) is str)
            self._content_size += len(text.encode("utf-8"))
            _require(self._content_size <= _MAX_CONTENT)
            if text.strip():
                self.progress = time.monotonic()
            self._text.append(text)
        finish = choice.get("finish_reason")
        _require(finish in (None, "stop", "length", "content_filter", "insufficient_system_resource"))
        self.finish = finish
        if usage is not None:
            self._terminal_usage(usage)

    def _terminal_usage(self, usage):
        _require(self.finish is not None, "invalid_usage")
        counts = _usage(usage)
        _require(counts[1] <= self.max_tokens and (self.finish != "stop" or counts[1] > 0),
                 "invalid_usage")
        if not self.mismatch:
            self.usage = counts

    def complete(self):
        _require(not self._pending and not self._data and self.done and self.finish, "incomplete")
        _require(not self.mismatch and self.model, "model_mismatch")
        _require(self.usage is not None, "invalid_usage")
        # Only an admitted terminal frame, stable Flash identity, DONE and
        # clean transport EOF establish the price. A rejected answer can
        # still cost money. Partial or conflicting wire evidence stays on hold.
        self.estimated_microusd = estimate_microusd(*self.usage)
        if self.finish != "stop":
            raise _Stop({"length": "length", "content_filter": "content_filter"}
                        .get(self.finish, "provider_unavailable"))
        text = "".join(self._text)
        _json(text)
        return text


def _connect(timeout):
    # Do not inherit SSLKEYLOGFILE or an HTTP proxy. No user-supplied origin.
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.load_default_certs()
    connection = http.client.HTTPSConnection("api.deepseek.com", port=443,
                                             context=context, timeout=timeout)
    connection.set_debuglevel(0)
    connection.auto_open = False  # no implicit reconnect on a missing socket
    return connection


class _Attempt:
    """One worker owns the key lease, connection, response and their cleanup.

    The caller monitors deadlines independently of DNS, TLS, chunk-header reads
    and slow keep-alives. A late worker cannot pass the send gate once stopped.
    """

    def __init__(self, body, max_tokens, keys, generation, authorized, cancelled, deadline):
        self.body = body
        self.keys = keys
        self.generation = generation
        self.authorized = authorized
        self.cancelled = cancelled
        self.deadline = deadline
        self.stream = _Stream(max_tokens)
        self.gate = threading.Lock()
        self.status = self.stop = self.sock = self.content = None
        self.sent = self.closed = False

    def _expiry(self):
        now = time.monotonic()
        if now >= self.deadline:
            return "provider_timeout"
        if now - self.stream.progress >= _PROGRESS_SECONDS:
            return "progress_timeout"
        return None

    def _check(self):
        status = self.stop or self._expiry()
        if status:
            raise _Stop(status)

    def _authority(self):
        self._check()
        try:
            valid = self.authorized() is True
            running = self.cancelled() is False
        except Exception:
            raise _Stop("forbidden") from None
        _require(running, "canceled")
        _require(valid, "forbidden")
        self._check()

    def _send(self, key):
        self._authority()
        connection = _connect(min(8, self.deadline - time.monotonic()))
        self.closed = False
        response = None
        try:
            self._check()
            connection.connect()
            self.sock = connection.sock
            _require(self.sock is not None, "provider_unavailable")
            self.sock.settimeout(_PROGRESS_SECONDS)
            self._authority()
            with self.gate:
                self._check()
                # From this point onward a network exception cannot establish
                # that no bytes were delivered. Never automatically resend.
                self.sent = True
            connection.request("POST", "/chat/completions", self.body, {
                "Authorization": "Bearer " + key.reveal().decode("ascii"),
                "Content-Type": "application/json", "Accept": "text/event-stream",
                "Accept-Encoding": "identity", "Connection": "close"})
            self._check()
            response = connection.getresponse()
            if response.status != 200:
                raise _Stop({401: "provider_auth", 403: "provider_auth", 402: "provider_balance",
                             429: "provider_rate_limit", 400: "invalid_schema", 422: "invalid_schema",
                             408: "provider_timeout", 504: "provider_timeout"}
                            .get(response.status, "provider_unavailable"))
            _require(response.getheader("Content-Type", "").split(";", 1)[0].strip().lower()
                     == "text/event-stream")
            _require(response.getheader("Content-Encoding", "identity").lower() == "identity")
            while True:
                self._check()
                block = response.read1(8192)
                self._check()
                if not block:
                    _require(response.length in (None, 0), "incomplete")
                    break
                self.stream.feed(block)
            return self.stream.complete()
        finally:
            try:
                if response is not None:
                    response.close()
            finally:
                connection.close()
            self.sock = None
            self.closed = True

    def _work(self):
        # Refuse before key lookup on invalidated authority or cancellation.
        self.closed = True
        try:
            self._authority()
            with self.keys.lease(self.generation) as key:
                try:
                    result = self._send(key)
                except _Stop:
                    raise
                except TimeoutError:
                    raise _Stop("provider_timeout") from None
                except http.client.IncompleteRead:
                    raise _Stop("incomplete") from None
                except Exception:
                    raise _Stop("provider_unavailable") from None
            self._authority()
            self.content = result
            self.status = "completed"
        except _Stop as failure:
            self.status = failure.args[0]
        except BaseException:
            self.status = "credential_unavailable"
            if self.sent:
                self.closed = False

    def _interrupt(self, status):
        with self.gate:
            self.stop = status
            sock = self.sock
        if sock is not None:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                # May race with ordinary EOF and the worker's owned close.
                pass

    def run(self):
        worker = threading.Thread(target=self._work, name="flash-request", daemon=True)
        worker.start()
        try:
            while worker.is_alive():
                worker.join(0.1)
                status = self._expiry()
                if not status:
                    try:
                        if self.cancelled() is not False:
                            status = "canceled"
                    except Exception:
                        status = "forbidden"
                if status:
                    self._interrupt(status)
                    worker.join(_CLOSE_SECONDS)
                    break
        except BaseException:
            self._interrupt("canceled")
            worker.join(_CLOSE_SECONDS)
            raise
        if worker.is_alive():
            return FlashResult(self.stop or "settlement_unknown", self.sent, False)
        status = self.stop or self._expiry() or self.status
        if not self.closed:
            status = "settlement_unknown"
        usage = self.stream.usage if not self.stream.mismatch else None
        return FlashResult(status, self.sent, self.closed,
                           self.content if status == "completed" else None,
                           self.stream.model, *(usage or (None, None, None)),
                           self.stream.estimated_microusd)


def dispatch(body: bytes, *, expected_sha256: str, expected_generation: int, keys: FlashKeys,
             authorized, cancelled, timeout: float = 90) -> FlashResult:
    """Blocking worker API. Supply fresh, bounded, thread-safe authority callbacks.

    'sent' indicates possible transmission. 'settled' covers local cleanup only,
    never provider billing. Inconclusive sends require separate reconciliation.
    """
    started = time.monotonic()
    try:
        _require(type(body) is bytes and 0 < len(body) <= _MAX_BYTES
                 and type(expected_sha256) is str and sha256(body).hexdigest() == expected_sha256
                 and type(expected_generation) is int and expected_generation > 0
                 and type(timeout) in (int, float) and 0 < timeout <= 90 and math.isfinite(timeout)
                 and callable(authorized) and callable(cancelled))
        data = _json(body.decode("utf-8"))
        _require(build_body(data["messages"], data["max_tokens"]) == body)
    except Exception:
        return FlashResult("forbidden", False, True)
    attempt = _Attempt(body, data["max_tokens"], keys, expected_generation,
                       authorized, cancelled, started + timeout)
    return attempt.run()

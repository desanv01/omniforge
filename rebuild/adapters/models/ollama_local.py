"""Private fixed Ollama wire seam. No network client, credentials or app binding."""
from dataclasses import dataclass, field
import json
import math
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from adapters.models.contracts import Budget, Measurement, Usage
from packages.contracts.investigation.evidence_tools import parse_tool_arguments, supported_tool_schemas


MAX_WIRE_BYTES = 65536
MAX_ARGUMENT_BYTES = 4096
READONLY_TOOLS = ("read_evidence_range", "list_case_artifacts", "search_case")
CANDIDATE_MANIFEST_SHA256 = "359d7dd4bcdab3d86b87d73ac27966f4dbb9f5efdfcc75d34a8764a09474fae7"
CANDIDATE_MODEL_BLOB_SHA256 = "3e4cb14174460404e7a233e531675303b2fbf7749c02f91864fe311ab6344e4f"


class LocalChatProfile(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)
    model: Literal["qwen3:4b"] = "qwen3:4b"
    quantization: Literal["Q4_K_M"] = "Q4_K_M"
    context_tokens: Literal[4096] = 4096
    cpu_threads: Literal[4] = 4
    engine_version: str = Field(min_length=5, max_length=32, pattern=r"^[0-9]+\.[0-9]+\.[0-9]+$")
    engine_sha256: str = Field(min_length=64, max_length=64, pattern=r"^[0-9a-f]{64}$")
    manifest_sha256: Literal["359d7dd4bcdab3d86b87d73ac27966f4dbb9f5efdfcc75d34a8764a09474fae7"]
    model_blob_sha256: Literal["3e4cb14174460404e7a233e531675303b2fbf7749c02f91864fe311ab6344e4f"]


@dataclass(frozen=True)
class LocalChatRequest:
    body: bytes = field(repr=False)
    timeout_seconds: float
    method: str = "POST"
    host: str = "127.0.0.1"
    port: int = 11434
    target: str = "/api/chat"
    headers: tuple = (("Content-Type", "application/json"),)
    response_limit: int = MAX_WIRE_BYTES


@dataclass(frozen=True)
class LocalChatResponse:
    status: int
    content_type: str
    body: bytes = field(repr=False)


@dataclass(frozen=True)
class LocalChatResult:
    usage: Usage
    error: str | None = None
    message_json: bytes | None = field(default=None, repr=False)
    finish: str | None = None


def _require(value):
    if value is not True:
        raise ValueError()


def _json(value):
    return json.dumps(value, ensure_ascii=True, allow_nan=False, separators=(",", ":")).encode("ascii")


def _utf8_size(value, remaining):
    # Every UTF-8 code point needs at least one byte. Reject oversized strings
    # before allocation; the subsequent encoding is bounded by 4*remaining.
    _require(len(value) <= remaining)
    size = len(value.encode("utf-8"))
    _require(size <= remaining)
    return size


def _plain(value, depth=0, nodes=None):
    """No arbitrary mappings, copy hooks, key subclasses or unbounded traversal."""
    if nodes is None:
        nodes = [0, 0]
    nodes[0] += 1
    _require(depth <= 16 and nodes[0] <= 4096)
    if type(value) is dict:
        _require(len(value) <= 128 and all(type(key) is str and len(key) <= 256 for key in value))
        for key in value:
            nodes[1] += _utf8_size(key, MAX_WIRE_BYTES - nodes[1])
        return {key: _plain(item, depth+1, nodes) for key, item in value.items()}
    if type(value) is list:
        _require(len(value) <= 128)
        return [_plain(item, depth+1, nodes) for item in value]
    _require(value is None or type(value) in (str, bool, int, float))
    if type(value) is str:
        nodes[1] += _utf8_size(value, MAX_WIRE_BYTES - nodes[1])
    if type(value) is float:
        _require(math.isfinite(value))
    if type(value) is int:
        _require(-(2**63) <= value <= 2**63-1)
    return value


def _parse(raw):
    _require(type(raw) is bytes and 0 < len(raw) <= MAX_WIRE_BYTES)
    def pairs(items):
        out = {}
        for key, value in items:
            _require(key not in out)
            out[key] = value
        return out
    def reject(value):
        raise ValueError()
    value = json.loads(raw, object_pairs_hook=pairs, parse_constant=reject)
    _require(type(value) is dict)
    return _plain(value)


def _tool_calls(calls, allowed):
    _require(type(calls) is list and 1 <= len(calls) <= 16)
    names = []
    for index, call in enumerate(calls):
        _require(type(call) is dict and set(call) <= {"type", "function"} and "function" in call)
        _require(call.get("type", "function") == "function")
        function = call["function"]
        _require(type(function) is dict and {"name", "arguments"} <= set(function) <= {"index", "name", "arguments"})
        name, arguments = function["name"], function["arguments"]
        _require(type(name) is str and name in allowed and type(arguments) is dict)
        _require("index" not in function or type(function["index"]) is int and function["index"] == index)
        _require(len(_json(arguments)) <= MAX_ARGUMENT_BYTES)
        parse_tool_arguments(name, arguments)  # Validation only; no authority or execution.
        names.append(name)
    return names


def _messages(messages, allowed):
    messages = _plain(messages)
    _require(type(messages) is list and 1 <= len(messages) <= 64)
    pending = []
    for index, message in enumerate(messages):
        _require(type(message) is dict and {"role", "content"} <= set(message) <= {"role", "content", "tool_calls", "tool_name"})
        role = message["role"]
        _require(role in ("system", "user", "assistant", "tool") and type(message["content"]) is str)
        _require(role != "system" or index == 0)
        _require(not pending or role == "tool")
        if role == "tool":
            _require(bool(pending) and set(message) == {"role", "content", "tool_name"} and message["tool_name"] == pending.pop(0))
        else:
            _require("tool_name" not in message)
            if "tool_calls" in message:
                _require(role == "assistant")
                pending = _tool_calls(message["tool_calls"], allowed)
    _require(not pending and messages[-1]["role"] in ("user", "tool"))
    return messages


def _prepare(profile, messages, budget, tools, timeout):
    _require(type(profile) is LocalChatProfile and type(budget) is Budget)
    profile = LocalChatProfile.model_validate(_plain(object.__getattribute__(profile, "__dict__")))
    budget = Budget.model_validate(_plain(object.__getattribute__(budget, "__dict__")))
    _require(type(tools) is tuple and len(tools) <= 3 and all(type(name) is str and name in READONLY_TOOLS for name in tools))
    _require(len(set(tools)) == len(tools))
    _require(type(timeout) in (int, float) and math.isfinite(timeout) and 0 < timeout <= budget.wall_seconds)
    maximum = min(512, budget.output_tokens)
    payload = {"model": profile.model, "messages": _messages(messages, tools), "stream": False,
        "think": False, "keep_alive": 0, "options": {"num_ctx": 4096, "num_predict": maximum,
            "num_gpu": 0, "num_thread": 4, "temperature": 0, "seed": 0}}
    schemas = {item["name"]: item for item in supported_tool_schemas()}
    if tools:
        payload["tools"] = [{"type": "function", "function": schemas[name]} for name in tools]
    raw = _json(payload)
    # Same conservative wire-byte reservation convention as the app round, not
    # a tokenizer/context-fit proof. Actual local context fit is a separate gate.
    reserve = len(raw) + 1024
    _require(len(raw) <= MAX_WIRE_BYTES and reserve <= budget.input_tokens
             and reserve + maximum <= profile.context_tokens)
    return profile, budget, LocalChatRequest(raw, float(timeout)), reserve, maximum


def _invoke(callback, *args):
    # Public/forged exception types/messages from ports never select taxonomy.
    code = "provider_unavailable"
    try:
        return None, callback(*args)
    except TimeoutError:
        code = "provider_timeout"
    except Exception:
        pass
    return code, None


def _usage(calls, reserve, maximum, data):
    counts = []
    for key in ("prompt_eval_count", "eval_count"):
        value = data.get(key) if data is not None else None
        counts.append(value if type(value) is int and 0 <= value <= 2**63-1 else None)
    def measure(value):
        return Measurement(value=value, state="unknown" if value is None else "known",
            provenance="local engine reported; not independently metered" if value is not None else "no valid local engine usage report")
    return Usage(calls, measure(counts[0]), measure(counts[1]), reserved_input=reserve, reserved_output=maximum,
        charged_input=max(reserve, counts[0] or 0), charged_output=max(maximum, counts[1] or 0),
        known_input_subtotal=counts[0] or 0, known_output_subtotal=counts[1] or 0)


def _validate_response(data, allowed):
    _require(set(data) <= {"model", "created_at", "message", "done", "done_reason", "prompt_eval_count", "eval_count",
        "total_duration", "load_duration", "prompt_eval_duration", "eval_duration", "prompt_eval_cached_count"})
    _require(data["model"] == "qwen3:4b" and data["done"] is True and data["done_reason"] in ("stop", "length"))
    for name in ("prompt_eval_count", "eval_count", "total_duration", "load_duration", "prompt_eval_duration", "eval_duration", "prompt_eval_cached_count"):
        _require(name not in data or type(data[name]) is int and 0 <= data[name] <= 2**63-1)
    _require("created_at" not in data or type(data["created_at"]) is str and len(data["created_at"]) <= 64)
    message = data["message"]
    _require(type(message) is dict and {"role", "content"} <= set(message) <= {"role", "content", "thinking", "tool_calls"})
    _require(message["role"] == "assistant" and type(message["content"]) is str)
    _require(message.get("thinking", "") == "")
    calls = message.get("tool_calls")
    _require("tool_calls" not in message or type(calls) is list)
    if calls is not None and calls != []:
        _tool_calls(calls, allowed)
        finish = "tool_calls"
    else:
        _require(bool(message["content"]))
        finish = "stop"
    return _json(message), finish


def complete_local_chat(profile, messages, budget, *, post, observe_profile, tools=(), timeout_seconds):
    """One fixed request through trusted explicit ports, never a transport factory.

    Observer freshly verifies the exact engine/manifest/blob/config/no-egress
    admission outside this seam. A tag/digest declaration alone is not evidence.
    Caller owns operation authority, total budget/deadline and tool execution.
    """
    empty = _usage(0, 0, 0, None)
    try:
        prepared = _prepare(profile, messages, budget, tools, timeout_seconds)
    except Exception:
        return LocalChatResult(empty, "invalid_schema")
    profile, budget, request, reserve, maximum = prepared
    def admitted():
        # Detached profile: a callback cannot mutate the bound request/pin.
        error, value = _invoke(observe_profile, LocalChatProfile.model_validate(dict(profile.__dict__)))
        return error is None and value is True
    if not admitted():
        return LocalChatResult(empty, "forbidden")
    error, response = _invoke(post, request)
    unknown = _usage(1, reserve, maximum, None)
    if error is not None:
        return LocalChatResult(unknown, error)
    data = None
    try:
        _require(type(response) is LocalChatResponse)
        status, content_type, raw = response.status, response.content_type, response.body
        _require(type(status) is int and type(content_type) is str and type(raw) is bytes and len(raw) <= MAX_WIRE_BYTES)
        if status != 200:
            return LocalChatResult(unknown, "unsupported" if status in (404, 405, 501) else "provider_unavailable")
        _require(content_type == "application/json")
        data = _parse(raw)
    except Exception:
        return LocalChatResult(unknown, "invalid_schema")
    usage = _usage(1, reserve, maximum, data)
    # Preserve reported/unknown usage even when fresh admission or schema fails.
    if not admitted():
        return LocalChatResult(usage, "forbidden")
    try:
        message, finish = _validate_response(data, tools)
    except Exception:
        return LocalChatResult(usage, "invalid_schema")
    reported_input, reported_output = data.get("prompt_eval_count"), data.get("eval_count")
    context_overrun = reported_input is not None and reported_input + (reported_output if reported_output is not None else maximum) > profile.context_tokens
    if (data["done_reason"] == "length" or context_overrun or reported_output is not None and reported_output > maximum
            or usage.charged_input > budget.input_tokens or usage.charged_output > budget.output_tokens):
        return LocalChatResult(usage, "budget")
    return LocalChatResult(usage, message_json=message, finish=finish)

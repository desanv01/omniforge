"""Synthetic app-owned bridge from committed checkpoint bytes to the real round.

No production clock/provenance defaults, public app mount, provider factory or
general restore format. The caller owns the isolated SQLite store and live ports.
"""
import base64
from copy import deepcopy
from dataclasses import dataclass, fields
import hashlib
import importlib
import json
import math
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

from adapters.models.contracts import Budget, Location, Measurement, ProviderResult, ReadOnlyContext, Usage
from adapters.models.deepseek import ProviderFailure
from infra.investigation.settled_checkpoint_store import ConsumedSyntheticState, MAX_BODY_BYTES, SettledCheckpointStore
from packages.contracts.investigation.evidence_tools import parse_tool_arguments
from services.api.providers.settled_investigator_checkpoint import (
    CheckpointQuery, InvestigatorCheckpointBinding, SettledCheckpointReceipt,
    admit_settled_checkpoint, binding_digest, receipt_digest,
)

_round = importlib.import_module("services.api.providers.answer")


class RoundRestartError(ValueError):
    def __init__(self, code="unavailable"):
        self.code = "expired" if code == "expired" else "unavailable"
        super().__init__("Original investigator clock expired." if self.code == "expired" else
                         "Exact application-owned round restart is unavailable.")


def _safe(function, *args):
    failed = False
    try:
        return function(*args)
    except Exception:
        failed = True
    if failed:
        raise RoundRestartError() from None


def _require(value):
    if value is not True:
        raise ValueError()


@dataclass(frozen=True)
class ClockObservation:
    domain_sha256: str
    absolute_seconds: float


@dataclass(frozen=True)
class OwnedSettledRound:
    state: object  # exact private _AnswerRoundState; data only
    clock_domain_sha256: str


@dataclass(frozen=True)
class VerifiedReadReceipt:
    operation_id: UUID
    round_seq: int
    tool_call_id: str
    association_revision: int
    location: Location
    read_sha256: str


@dataclass(frozen=True)
class RoundRestartOutcome:
    round: OwnedSettledRound
    result: ProviderResult | None


class _Body(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)
    schema_version: Literal[1] = 1
    kind: Literal["lab17-settled-round-v1"] = "lab17-settled-round-v1"
    binding_sha256: str = Field(pattern=r"^[0-9a-f]{64}$", min_length=64, max_length=64)
    clock_domain_sha256: str = Field(pattern=r"^[0-9a-f]{64}$", min_length=64, max_length=64)
    started_hex: str = Field(min_length=1, max_length=64)
    round_binding_sha256: str = Field(pattern=r"^[0-9a-f]{64}$", min_length=64, max_length=64)
    calls: int = Field(ge=1, le=16)
    tool_bytes: int = Field(ge=0, le=1048576)
    reserved_input: int = Field(ge=1, le=1000000)
    reserved_output: int = Field(ge=1, le=100000)
    charged_input: int = Field(ge=1, le=1000000)
    charged_output: int = Field(ge=1, le=100000)
    inputs: list[int | None] = Field(max_length=16)
    outputs: list[int | None] = Field(max_length=16)
    transcript_json: str = Field(min_length=1, max_length=MAX_BODY_BYTES)


def _plain(value, cls):
    _require(type(value) is cls)
    mapping = object.__getattribute__(value, "__dict__")
    names = tuple(field.name for field in fields(cls))
    _require(type(mapping) is dict and len(mapping) == len(names))
    keys = tuple(mapping)
    _require(all(type(key) is str for key in keys))
    _require(set(keys) == set(names))
    return dict.copy(mapping)


def _clock(clock_observer, binding, expected=None):
    value = _safe(clock_observer)
    data = _safe(_plain, value, ClockObservation)
    _safe(_require, type(data["domain_sha256"]) is str and len(data["domain_sha256"]) == 64
          and all(char in "0123456789abcdef" for char in data["domain_sha256"]))
    _safe(_require, expected is None or data["domain_sha256"] == expected)
    now = data["absolute_seconds"]
    _safe(_require, type(now) in (int, float) and math.isfinite(now) and now >= 0)
    if not binding.started_at_ms / 1000 <= now < binding.deadline_at_ms / 1000:
        raise RoundRestartError("expired") from None
    return data["domain_sha256"], float(now)


def _authorize(callback, principal, binding):
    _safe(_require, _safe(callback, deepcopy(principal), deepcopy(binding)) is True)


def _scope(principal, binding, context, profile, budget, artifact_listing, evidence_search):
    identity = binding_digest(binding)
    _require(type(binding) is InvestigatorCheckpointBinding and type(context) is ReadOnlyContext)
    _require(principal.principal_id == binding.principal_id and context.case_id == binding.case_id)
    _require(profile.id == binding.profile_id and profile.revision == binding.profile_revision and budget == binding.budget)
    selected = {item.association_id: item for item in binding.selection}
    for location in context.locations:
        item = selected.get(location.association_id)
        _require(type(location) is Location and item is not None and location.sha256 == item.sha256
                 and location.end_byte <= item.declared_bytes)
    tools = [_round.TOOL]
    if artifact_listing is not None:
        _require(type(artifact_listing) is _round.CaseArtifactListing and artifact_listing.case_id == binding.case_id)
        tools.append(_round.LIST_TOOL)
    if evidence_search is not None:
        _require(type(evidence_search) is _round.CaseEvidenceSearch and evidence_search.case_id == binding.case_id)
        tools.append(_round.SEARCH_TOOL)
    return identity, _round._round_binding(context, profile, budget, tools)


def start_owned_round(binding, *, clock_observer):
    _safe(binding_digest, binding)
    domain, _ = _clock(clock_observer, binding)
    start = binding.started_at_ms / 1000
    _safe(_require, start + binding.budget.wall_seconds == binding.deadline_at_ms / 1000)
    return OwnedSettledRound(_round._AnswerRoundState(started=start), domain)


def advance_owned_round(owned, principal, binding, context, profile, budget, *, current_authority,
                        clock_observer, store, transport, artifact_listing=None, evidence_search=None):
    _safe(_plain, owned, OwnedSettledRound)
    _safe(_scope, principal, binding, context, profile, budget, artifact_listing, evidence_search)
    _clock(clock_observer, binding, owned.clock_domain_sha256)
    _authorize(current_authority, principal, binding)
    original = context.authorize_profile
    def authority(candidate):
        try:
            _authorize(current_authority, principal, binding)
            if original(candidate) is not True:
                return False
            _authorize(current_authority, principal, binding)
            return True
        except Exception:
            return False
    from dataclasses import replace
    active_context = replace(context, authorize_profile=authority)
    def live_clock():
        try:
            return _clock(clock_observer, binding, owned.clock_domain_sha256)[1]
        except RoundRestartError as error:
            raise ProviderFailure("provider_timeout" if error.code == "expired" else "provider_unavailable") from None
    result = _round._advance_answer_round(owned.state, active_context, profile, budget, store=store,
        transport=transport, clock=live_clock, artifact_listing=artifact_listing, evidence_search=evidence_search)
    return RoundRestartOutcome(owned, result)


def _json(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=True, allow_nan=False, separators=(",", ":")).encode("ascii")


def _decode(raw):
    _require(type(raw) is bytes and 0 < len(raw) <= MAX_BODY_BYTES)
    def pairs(items):
        result = {}
        for key, value in items:
            _require(key not in result)
            result[key] = value
        return result
    def constant(value):
        raise ValueError()
    value = json.loads(raw, object_pairs_hook=pairs, parse_constant=constant)
    body = _Body.model_validate(value)
    _require(_json(body.model_dump()) == raw)
    return body


def _body_usage(body):
    _require(len(body.inputs) == body.calls and len(body.outputs) == body.calls)
    def measured(values):
        _require(all(value is None or type(value) is int and 0 <= value <= 2**63 - 1 for value in values))
        if any(value is None for value in values):
            return Measurement(provenance="one or more dispatched requests lack reported usage")
        return Measurement(value=sum(values), state="known", provenance="provider reported; not independently metered")
    return Usage(body.calls, measured(body.inputs), measured(body.outputs), tool_bytes=body.tool_bytes,
        reserved_input=body.reserved_input, reserved_output=body.reserved_output,
        known_input_subtotal=sum(value or 0 for value in body.inputs), known_output_subtotal=sum(value or 0 for value in body.outputs),
        charged_input=body.charged_input, charged_output=body.charged_output)


def _body_state(body, binding, signature):
    _require(body.binding_sha256 == binding_digest(binding) and body.round_binding_sha256 == signature)
    start = float.fromhex(body.started_hex)
    _require(math.isfinite(start) and start >= 0 and start.hex() == body.started_hex)
    _require(start == binding.started_at_ms / 1000 and start + binding.budget.wall_seconds == binding.deadline_at_ms / 1000)
    usage = _body_usage(body)
    _require(usage.calls < binding.budget.calls and usage.tool_bytes <= binding.budget.tool_bytes)
    _require(usage.reserved_input <= usage.charged_input < binding.budget.input_tokens
             and usage.reserved_output <= usage.charged_output < binding.budget.output_tokens)
    _require(len(body.transcript_json.encode("ascii")) <= binding.budget.input_tokens)
    return _round._AnswerRoundState(started=start, calls=body.calls, tool_bytes=body.tool_bytes,
        reserved_input=body.reserved_input, reserved_output=body.reserved_output,
        charged_input=body.charged_input, charged_output=body.charged_output,
        inputs=tuple(body.inputs), outputs=tuple(body.outputs), transcript_json=body.transcript_json,
        binding_sha256=signature)


def _read_events(body, context):
    messages = json.loads(body.transcript_json)
    _require(type(messages) is list and len(messages) >= 4 and messages[0]["role"] == "system" and messages[1]["role"] == "user")
    locations = {item.id: item for item in context.locations}
    index, sequence, events = 2, 0, {}
    while index < len(messages):
        assistant = messages[index]
        _require(type(assistant) is dict and assistant.get("role") == "assistant")
        calls = assistant["tool_calls"]
        _require(type(calls) is list and 1 <= len(calls) <= 16)
        sequence += 1
        index += 1
        ids = set()
        for call in calls:
            call_id, function = call["id"], call["function"]
            _require(type(call_id) is str and 1 <= len(call_id) <= 128 and call_id not in ids and call["type"] == "function")
            ids.add(call_id)
            message = messages[index]
            _require(message["role"] == "tool" and message["tool_call_id"] == call_id and type(message["content"]) is str)
            name = function["name"]
            if name == "read_evidence_range":
                location, _ = _round._range_arguments(function["arguments"], locations)
                returned = _round._wire_object(message["content"])
                _require(set(returned) == {"location_id", "sha256", "start_byte", "end_byte", "encoding", "bytes"})
                _require(returned["location_id"] == str(location.id) and returned["sha256"] == location.sha256
                    and type(returned["start_byte"]) is int and type(returned["end_byte"]) is int
                    and (returned["start_byte"], returned["end_byte"]) == (location.start_byte, location.end_byte)
                    and returned["encoding"] == "base64" and type(returned["bytes"]) is str)
                raw = base64.b64decode(returned["bytes"], validate=True)
                _require(base64.b64encode(raw).decode() == returned["bytes"] and len(raw) == location.end_byte-location.start_byte)
                events[(sequence, call_id)] = (location, hashlib.sha256(raw).hexdigest())
            else:
                _require(name in ("search_case", "list_case_artifacts"))
                parse_tool_arguments(name, _round._wire_object(function["arguments"]))
            index += 1
    _require(sequence == body.calls)
    return events


def _verified_seen(body, context, binding, query, read_receipts):
    events = _read_events(body, context)
    receipts = read_receipts(deepcopy(query))
    _require(type(receipts) is tuple and len(receipts) == len(events) <= 256)
    selected = {item.association_id: item for item in binding.selection}
    seen, keys = set(), set()
    for receipt in receipts:
        row = _plain(receipt, VerifiedReadReceipt)
        _require(type(row["round_seq"]) is int and type(row["tool_call_id"]) is str)
        key = (row["round_seq"], row["tool_call_id"])
        _require(key not in keys and key in events and type(row["operation_id"]) is UUID and row["operation_id"] == binding.operation_id)
        location, digest = events[key]
        _require(type(row["location"]) is Location and row["location"] == location
            and type(row["association_revision"]) is int and row["association_revision"] == selected[location.association_id].revision
            and type(row["read_sha256"]) is str and row["read_sha256"] == digest)
        seen.add(location.id)
        keys.add(key)
    return tuple(sorted(seen, key=str))


def record_owned_round(checkpoints, owned, principal, binding, context, profile, budget, *, checkpoint_id,
                       state_reference, generation, current_authority, clock_observer, read_receipts,
                       artifact_listing=None, evidence_search=None):
    _safe(_require, type(checkpoints) is SettledCheckpointStore)
    identity, signature = _safe(_scope, principal, binding, context, profile, budget, artifact_listing, evidence_search)
    _safe(_plain, owned, OwnedSettledRound)
    state = _safe(_plain, owned.state, _round._AnswerRoundState)
    _safe(_require, state["in_progress"] is False and state["unsettled"] is False and state["terminal"] is None)
    _clock(clock_observer, binding, owned.clock_domain_sha256)
    _authorize(current_authority, principal, binding)
    def capture():
        body = _Body(binding_sha256=identity, clock_domain_sha256=owned.clock_domain_sha256,
            started_hex=float(state["started"]).hex(), round_binding_sha256=state["binding_sha256"],
            **{key: state[key] for key in ("calls", "tool_bytes", "reserved_input", "reserved_output", "charged_input",
                "charged_output", "transcript_json")}, inputs=list(state["inputs"]), outputs=list(state["outputs"]))
        raw = _json(body.model_dump())
        _require(len(raw) <= MAX_BODY_BYTES)
        _body_state(body, binding, signature)
        receipt = SettledCheckpointReceipt(checkpoint_id, binding.operation_id, generation, body.calls, identity,
            state_reference, hashlib.sha256(raw).hexdigest(), "settled", _body_usage(body))
        query = CheckpointQuery(receipt.operation_id, receipt.checkpoint_id, receipt.generation, receipt.step,
            identity, receipt_digest(receipt), receipt.state_reference, receipt.state_sha256)
        verified = _verified_seen(body, context, binding, query, read_receipts)
        _require(type(state["seen"]) is tuple and set(state["seen"]) == set(verified))
        return receipt, raw
    receipt, raw = _safe(capture)
    _authorize(current_authority, principal, binding)
    _clock(clock_observer, binding, owned.clock_domain_sha256)
    query = _safe(checkpoints.record_settled, receipt, raw)
    return receipt, query


def consume_and_advance(checkpoints, query, receipt, principal, binding, context, profile, budget, *,
                        current_authority, clock_observer, read_receipts, store, transport,
                        artifact_listing=None, evidence_search=None):
    _safe(_require, type(checkpoints) is SettledCheckpointStore)
    _, signature = _safe(_scope, principal, binding, context, profile, budget, artifact_listing, evidence_search)
    _safe(_require, type(query) is CheckpointQuery and type(receipt) is SettledCheckpointReceipt)
    _safe(lambda: _require(receipt_digest(receipt) == query.receipt_sha256))
    _clock(clock_observer, binding)
    _safe(lambda: admit_settled_checkpoint(principal, binding, receipt, current_authority=current_authority,
        observe_state=checkpoints.observe, now_ms=lambda: math.floor(_clock(clock_observer, binding)[1] * 1000)))
    def authority(actual):
        _require(actual == query)
        _authorize(current_authority, principal, binding)
        _clock(clock_observer, binding)
        return True
    consumed = _safe(lambda: checkpoints.consume(query, current_authority=authority))
    _safe(_require, type(consumed) is ConsumedSyntheticState and consumed.query == query
        and consumed.consumption == "committed_once" and consumed.execution == "not_performed"
        and consumed.scope == "operation_id_is_synthetic_session_only" and consumed.authority == "fresh_observation_not_a_lease")
    body = _safe(_decode, consumed.state_bytes)
    _safe(_require, hashlib.sha256(consumed.state_bytes).hexdigest() == query.state_sha256)
    _clock(clock_observer, binding, body.clock_domain_sha256)
    def restore():
        state = _body_state(body, binding, signature)
        projected = SettledCheckpointReceipt(receipt.checkpoint_id, receipt.operation_id, receipt.generation, body.calls,
            body.binding_sha256, receipt.state_reference, receipt.state_sha256, "settled", _body_usage(body))
        _require(receipt_digest(projected) == query.receipt_sha256)
        state.seen = _verified_seen(body, context, binding, query, read_receipts)
        return OwnedSettledRound(state, body.clock_domain_sha256)
    owned = _safe(restore)
    _authorize(current_authority, principal, binding)
    _clock(clock_observer, binding, owned.clock_domain_sha256)
    return advance_owned_round(owned, principal, binding, context, profile, budget, current_authority=current_authority,
        clock_observer=clock_observer, store=store, transport=transport,
        artifact_listing=artifact_listing, evidence_search=evidence_search)

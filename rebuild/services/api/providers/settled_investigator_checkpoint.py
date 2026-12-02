"""Metadata-only settled continuation admission, with mandatory live proof ports.

This does not store/load conversation bodies, restore citations, consume a
checkpoint, resume a model loop, or prove cleanup. No persistence defaults exist.
"""
from copy import deepcopy
from dataclasses import asdict, dataclass
import hashlib
import json
import re
from uuid import UUID

from adapters.models.contracts import Budget, Measurement, Usage
from packages.contracts.investigation.exact_search import MAX_ITEMS, MAX_ITEM_BYTES, MAX_TOTAL_BYTES
from services.api.providers.evidence_search import SelectedEvidence
from services.api.streams import PrincipalContext

MAX_RECEIPT_BYTES = 32768
MAX_INTEGER = 2**63 - 1
_MESSAGES = {
    "invalid_metadata": "Invalid settled investigator metadata.",
    "forbidden": "Current investigator continuation authority unavailable.",
    "unavailable": "Application-owned continuation proof unavailable.",
    "not_settled": "Investigator continuation is not conclusively settled.",
    "stale_checkpoint": "Investigator checkpoint does not match the current operation head.",
    "expired": "Original investigator deadline unavailable or expired.",
    "budget": "Original investigator budget has no continuation allowance.",
}


class CheckpointAdmissionError(ValueError):
    def __init__(self, code):
        self.code = code if code in _MESSAGES else "invalid_metadata"
        super().__init__(_MESSAGES[self.code])


@dataclass(frozen=True)
class InvestigatorCheckpointBinding:
    operation_id: UUID
    principal_id: UUID
    case_id: UUID
    case_revision: int
    selection: tuple[SelectedEvidence, ...]
    profile_id: UUID
    profile_revision: int
    budget: Budget
    started_at_ms: int
    deadline_at_ms: int
    policy_sha256: str
    prompt_sha256: str
    tools_sha256: str
    adapter_sha256: str


@dataclass(frozen=True)
class SettledCheckpointReceipt:
    checkpoint_id: UUID
    operation_id: UUID
    generation: int
    step: int  # settled provider-round ordinal, equal to existing Usage.calls
    binding_sha256: str
    state_reference: UUID  # opaque app-owned identity, never a path/URI
    state_sha256: str
    settlement: str
    usage: Usage


@dataclass(frozen=True)
class CheckpointQuery:
    operation_id: UUID
    checkpoint_id: UUID
    generation: int
    step: int
    binding_sha256: str
    receipt_sha256: str
    state_reference: UUID
    state_sha256: str


@dataclass(frozen=True)
class AppCheckpointObservation:
    """Trusted app-store port's current-head/body/ledger observation, not authority.

    Port must atomically observe its persisted head, verify private state content
    digest and receipt ledger, and report unresolved/in-flight/cancel state. These
    values cannot be manufactured by the framework or inferred from a transcript.
    """
    query: CheckpointQuery
    head_checkpoint_id: UUID
    head_generation: int
    settlement: str
    in_flight: int
    unresolved: int
    canceled: bool


@dataclass(frozen=True)
class SettledContinuationAdmission:
    """Limited detached metadata observation; not a lease or execution capability."""
    query: CheckpointQuery
    next_step: int
    usage: Usage
    budget: Budget
    deadline_at_ms: int


def _fail(code):
    raise CheckpointAdmissionError(code) from None


def _id(value):
    if type(value) is not UUID or type(value.int) is not int or value.int == 0:
        raise ValueError()
    return UUID(int=value.int)


def _integer(value, low=0, high=MAX_INTEGER):
    if type(value) is not int or not low <= value <= high:
        raise ValueError()
    return value


def _hash(value):
    if type(value) is not str or re.fullmatch("[0-9a-f]{64}", value) is None:
        raise ValueError()
    return value


def _wire(value):
    def scalar(item):
        if type(item) is UUID:
            return str(item)
        raise ValueError()
    return json.dumps(value, sort_keys=True, ensure_ascii=True, separators=(",", ":"), allow_nan=False,
                      default=scalar)


def _digest(tag, value):
    raw = _wire([tag, value]).encode("ascii")
    if len(raw) > MAX_RECEIPT_BYTES:
        raise ValueError()
    return hashlib.sha256(raw).hexdigest()


def _binding(value):
    if type(value) is not InvestigatorCheckpointBinding:
        raise ValueError()
    fields = vars(value).copy()
    for key in ("operation_id", "principal_id", "case_id", "profile_id"):
        fields[key] = _id(fields[key])
    fields["case_revision"] = _integer(fields["case_revision"], 1)
    fields["profile_revision"] = _integer(fields["profile_revision"], 1, 2147483647)
    if type(fields["budget"]) is not Budget:
        raise ValueError()
    fields["budget"] = Budget.model_validate(fields["budget"].model_dump())
    started, deadline = (_integer(fields[key]) for key in ("started_at_ms", "deadline_at_ms"))
    if not 0 < deadline - started <= fields["budget"].wall_seconds * 1000:
        raise ValueError()
    selection = fields["selection"]
    if type(selection) is not tuple or len(selection) > MAX_ITEMS:
        raise ValueError()
    selected = []
    for item in selection:
        if type(item) is not SelectedEvidence:
            raise ValueError()
        row = vars(item).copy()
        selected.append(SelectedEvidence(_id(row["association_id"]), _integer(row["revision"], 1),
            _hash(row["sha256"]), _integer(row["declared_bytes"], 1, MAX_ITEM_BYTES)))
    selected.sort(key=lambda item: str(item.association_id))
    if (len({item.association_id for item in selected}) != len(selected)
            or sum(item.declared_bytes for item in selected) > MAX_TOTAL_BYTES):
        raise ValueError()
    fields["selection"] = tuple(selected)
    for key in ("policy_sha256", "prompt_sha256", "tools_sha256", "adapter_sha256"):
        fields[key] = _hash(fields[key])
    return InvestigatorCheckpointBinding(**fields)


def _usage(value):
    if type(value) is not Usage:
        raise ValueError()
    fields = vars(value).copy()
    for key in ("calls", "tool_bytes", "reserved_input", "reserved_output", "known_input_subtotal",
                "known_output_subtotal", "charged_input", "charged_output"):
        fields[key] = _integer(fields[key])
    for key in ("input_tokens", "output_tokens", "cost"):
        if type(fields[key]) is not Measurement:
            raise ValueError()
        measured = vars(fields[key]).copy()
        if type(measured["provenance"]) is not str or len(measured["provenance"]) > 256:
            raise ValueError()
        if measured["value"] is not None:
            _integer(measured["value"])
        fields[key] = Measurement.model_validate({"value": measured["value"], "state": measured["state"],
            "provenance": "Checkpoint metadata; original provenance is application-owned"})
    for label in ("input", "output"):
        reserved, charged, known = (fields["reserved_" + label], fields["charged_" + label],
                                   fields["known_" + label + "_subtotal"])
        measured = fields[label + "_tokens"]
        if charged < max(reserved, known, measured.value or 0) or (measured.state == "known" and measured.value != known):
            raise ValueError()
    return Usage(**fields)


def _receipt(value):
    if type(value) is not SettledCheckpointReceipt:
        raise ValueError()
    fields = vars(value).copy()
    for key in ("checkpoint_id", "operation_id", "state_reference"):
        fields[key] = _id(fields[key])
    fields["generation"] = _integer(fields["generation"], 1, 16)
    fields["step"] = _integer(fields["step"], 1, 16)
    for key in ("binding_sha256", "state_sha256"):
        fields[key] = _hash(fields[key])
    fields["usage"] = _usage(fields["usage"])
    if type(fields["settlement"]) is not str or fields["settlement"] not in (
            "settled", "in_flight", "unresolved", "canceled", "unknown"):
        raise ValueError()
    return SettledCheckpointReceipt(**fields)


def _plain_fields(value, expected, names):
    if type(value) is not expected:
        raise ValueError()
    mapping = vars(value)
    # Reject dictionary subclasses before invoking copy/lookup hooks. Inspect
    # bounded key types before hashing or equality can touch a colliding key.
    if type(mapping) is not dict or len(mapping) != len(names):
        raise ValueError()
    keys = tuple(mapping)
    if any(type(key) is not str for key in keys) or set(keys) != set(names):
        raise ValueError()
    return dict.copy(mapping)


def _query(value):
    fields = _plain_fields(value, CheckpointQuery, ("operation_id", "checkpoint_id", "generation", "step",
        "binding_sha256", "receipt_sha256", "state_reference", "state_sha256"))
    for key in ("operation_id", "checkpoint_id", "state_reference"):
        fields[key] = _id(fields[key])
    for key in ("generation", "step"):
        fields[key] = _integer(fields[key], 1, 16)
    for key in ("binding_sha256", "receipt_sha256", "state_sha256"):
        fields[key] = _hash(fields[key])
    return CheckpointQuery(**fields)


def binding_digest(binding):
    """Canonical metadata identity only; a digest is never authorization."""
    try:
        value = _binding(binding)
        fields = asdict(value)
        fields["budget"] = value.budget.model_dump()
        return _digest("omniforge-settled-binding-v1", fields)
    except Exception:
        _fail("invalid_metadata")


def receipt_digest(receipt):
    try:
        value = _receipt(receipt)
        fields = asdict(value)
        for key in ("input_tokens", "output_tokens", "cost"):
            fields["usage"][key] = getattr(value.usage, key).model_dump()
        return _digest("omniforge-settled-receipt-v1", fields)
    except Exception:
        _fail("invalid_metadata")


def admit_settled_checkpoint(principal, binding, receipt, *, current_authority=None, observe_state=None, now_ms=None):
    """Observe metadata eligibility only, with explicit trusted live app ports.

    current_authority(principal, binding) freshly validates the exact full scope.
    observe_state(query) verifies actual app-owned persisted head/state/ledger.
    Neither has a default implementation. A future state-use port must atomically
    revalidate/consume its head and reauthorize; this result cannot resume work.
    """
    try:
        fixed = _binding(binding)
        saved = _receipt(receipt)
        if type(principal) is not PrincipalContext:
            raise ValueError()
        values = vars(principal).copy()
        current = PrincipalContext(_id(values["principal_id"]), values["token_digest"])
        identity = binding_digest(fixed)
        query = CheckpointQuery(saved.operation_id, saved.checkpoint_id, saved.generation, saved.step,
            saved.binding_sha256, receipt_digest(saved), saved.state_reference, saved.state_sha256)
    except Exception:
        _fail("invalid_metadata")
    if current.principal_id != fixed.principal_id:
        _fail("forbidden")
    if saved.operation_id != fixed.operation_id or saved.binding_sha256 != identity:
        _fail("stale_checkpoint")
    if saved.settlement != "settled":
        _fail("not_settled")
    used, budget = saved.usage, fixed.budget
    if (saved.step != used.calls or not 1 <= used.calls < budget.calls
            or not 0 < used.reserved_input <= used.charged_input < budget.input_tokens
            or not 0 < used.reserved_output <= used.charged_output < budget.output_tokens
            or used.tool_bytes > budget.tool_bytes):
        _fail("budget")
    if not all(callable(port) for port in (current_authority, observe_state, now_ms)):
        _fail("unavailable")
    def deadline():
        try:
            value = _integer(now_ms())
        except Exception:
            _fail("expired")
        if not fixed.started_at_ms <= value < fixed.deadline_at_ms:
            _fail("expired")
    def authority():
        try:
            if current_authority(deepcopy(current), deepcopy(fixed)) is True:
                return
        except Exception:
            pass
        _fail("forbidden")
    deadline()
    authority()
    callback_failed = False
    try:
        observed = observe_state(deepcopy(query))
    except Exception:
        callback_failed = True
    # Callback exception classes/codes/messages are untrusted. Raise after the
    # handler exits so even diagnostic __context__ cannot retain that exception.
    if callback_failed:
        _fail("unavailable")
    verdict = None
    try:
        observation = _plain_fields(observed, AppCheckpointObservation, ("query", "head_checkpoint_id",
            "head_generation", "settlement", "in_flight", "unresolved", "canceled"))
        actual = _query(observation["query"])
        head = _id(observation["head_checkpoint_id"])
        if (actual != query or head != saved.checkpoint_id
                or type(observation["head_generation"]) is not int or observation["head_generation"] != saved.generation):
            verdict = "stale_checkpoint"
        elif (type(observation["settlement"]) is not str or observation["settlement"] != "settled"
                or type(observation["in_flight"]) is not int or observation["in_flight"] != 0
                or type(observation["unresolved"]) is not int or observation["unresolved"] != 0
                or observation["canceled"] is not False):
            verdict = "not_settled"
    except Exception:
        verdict = "unavailable"
    # Never rethrow a public exception class from untrusted returned content.
    # Only local trusted verdict literals cross this boundary, after the handler.
    if verdict is not None:
        _fail(verdict)
    authority()
    deadline()
    return SettledContinuationAdmission(query, saved.step + 1, used, budget, fixed.deadline_at_ms)

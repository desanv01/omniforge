"""App-owned routed accounting snapshots; no provider dispatch or journal writes."""
from dataclasses import dataclass
from typing import Literal
from uuid import UUID

from pydantic import Field, model_validator

from adapters.models.contracts import Budget, DTO, Measurement, Usage
from adapters.models.deepseek import ProviderFailure
from adapters.models.routing_gateway import Attempt, GatewayResult


class AccountingError(ValueError):
    def __init__(self):
        super().__init__("Routed accounting binding or sequence refused.")


def require(value):
    if value is not True:
        raise AccountingError()


class Record(DTO):
    round: int = Field(ge=1, le=16)
    ordinal: int = Field(ge=1, le=16)
    role: Literal["planner", "investigator", "reviewer"]
    profile_id: UUID
    revision: int = Field(ge=1)
    dispatched: bool
    status: Literal["pending", "final"]
    error: str | None
    input_tokens: Measurement
    output_tokens: Measurement
    reserved_input: int = Field(ge=0, le=2**63-1)
    reserved_output: int = Field(ge=0, le=2**63-1)
    charged_input: int = Field(ge=0, le=2**63-1)
    charged_output: int = Field(ge=0, le=2**63-1)

    @model_validator(mode="after")
    def consistent(self):
        require(self.profile_id.int > 0 and (self.error is None or self.error in ProviderFailure.CODES))
        if self.dispatched:
            require(1024 < self.reserved_input <= 65536 + 1024 and 1 <= self.reserved_output <= 512)
        for measured, reserved, charged in ((self.input_tokens, self.reserved_input, self.charged_input),
                                             (self.output_tokens, self.reserved_output, self.charged_output)):
            require(measured.state in ("known", "unknown") and charged == max(reserved, measured.value or 0))
            require(measured.provenance == ("provider reported; not independently metered"
                                             if self.dispatched else "not dispatched"))
            require(measured.value is None or measured.value <= 2**63-1)
            if not self.dispatched:
                require(measured.state == "known" and measured.value == reserved == charged == 0)
            if self.status == "pending":
                require(self.dispatched and measured.state == "unknown")
        return self


class Snapshot(DTO):
    version: Literal[1] = 1
    run_id: UUID
    revision: int = Field(ge=1)
    budget: Budget
    # Exact allowed profile revisions, not an execution authority grant.
    profiles: tuple[tuple[UUID, int], ...] = Field(min_length=1, max_length=16)
    records: tuple[Record, ...] = Field(default=(), max_length=32)

    @model_validator(mode="after")
    def sequence(self):
        require(self.run_id.int > 0 and len(set(key for key, _ in self.profiles)) == len(self.profiles)
                and all(key.int > 0 and type(rev) is int and rev > 0 for key, rev in self.profiles))
        round_number, ordinal = 1, 0
        for index, record in enumerate(self.records):
            require((record.profile_id, record.revision) in self.profiles)
            if record.round != round_number:
                require(record.round == round_number + 1 and ordinal > 0)
                round_number, ordinal = record.round, 0
            require(record.ordinal == ordinal + 1)
            ordinal += 1
            if record.status == "pending":
                require(index == len(self.records) - 1)
        require(sum(record.dispatched for record in self.records) <= 16)
        return self


def _record(round_number, attempt):
    require(type(attempt) is Attempt and type(attempt.usage) is Usage)
    usage = attempt.usage
    require(type(usage.calls) is int and usage.calls == int(attempt.dispatched)
            and usage.tool_bytes == 0 and usage.cost.state == "unknown")
    return Record(round=round_number, ordinal=attempt.ordinal, role=attempt.role, profile_id=attempt.profile_id,
                  revision=attempt.revision, dispatched=attempt.dispatched, status=attempt.status, error=attempt.error,
                  input_tokens=usage.input_tokens, output_tokens=usage.output_tokens,
                  reserved_input=usage.reserved_input, reserved_output=usage.reserved_output,
                  charged_input=usage.charged_input, charged_output=usage.charged_output)


def usage(snapshot):
    require(type(snapshot) is Snapshot)
    def measurement(name):
        values = [getattr(row, name) for row in snapshot.records if row.dispatched]
        unknown = any(value.state == "unknown" for value in values)
        return Measurement(value=None if unknown else sum(value.value for value in values),
                           state="unknown" if unknown else "known", provenance="canonical routed attempt ledger")
    return Usage(sum(row.dispatched for row in snapshot.records), measurement("input_tokens"), measurement("output_tokens"),
                 reserved_input=sum(row.reserved_input for row in snapshot.records),
                 reserved_output=sum(row.reserved_output for row in snapshot.records),
                 charged_input=sum(row.charged_input for row in snapshot.records),
                 charged_output=sum(row.charged_output for row in snapshot.records),
                 known_input_subtotal=sum(row.input_tokens.value or 0 for row in snapshot.records),
                 known_output_subtotal=sum(row.output_tokens.value or 0 for row in snapshot.records))


def reconcile(snapshot, *, run_id, revision, round_number, result):
    """Merge a cumulative gateway round prefix; do not ADD gateway/answer totals.

    A repeated identical prefix is a no-op. Only the last pending record can
    become final, never another dispatch. Final records cannot change or vanish.
    """
    require(type(snapshot) is Snapshot and type(result) is GatewayResult
            and type(run_id) is UUID and run_id == snapshot.run_id
            and type(revision) is int and revision == snapshot.revision
            and type(round_number) is int and 1 <= round_number <= 16
            and type(result.attempts) is tuple and 1 <= len(result.attempts) <= 16)
    incoming = tuple(_record(round_number, attempt) for attempt in result.attempts)
    old = tuple(row for row in snapshot.records if row.round == round_number)
    highest = snapshot.records[-1].round if snapshot.records else 0
    require(round_number <= highest + 1 and round_number >= max(1, highest))
    require(len(incoming) >= len(old))
    for previous, current in zip(old, incoming):
        if previous == current:
            continue
        require(previous.status == "pending" and current.status == "final")
        require(all(getattr(previous, name) == getattr(current, name) for name in
                    ("round", "ordinal", "role", "profile_id", "revision", "dispatched", "reserved_input", "reserved_output")))
        require(current.charged_input >= previous.charged_input and current.charged_output >= previous.charged_output)
    rows = tuple(row for row in snapshot.records if row.round < round_number) + incoming
    return Snapshot(run_id=snapshot.run_id, revision=snapshot.revision, budget=snapshot.budget,
                    profiles=snapshot.profiles, records=rows)


@dataclass(frozen=True)
class Admission:
    usage: Usage
    remaining: Budget | None
    reason: Literal["ready", "pending", "budget", "deadline", "canceled"]


def admission(snapshot, *, elapsed_seconds, canceled):
    """One canonical global budget, excluding answer's duplicate wrapper charges.

    Supplied elapsed/cancel observations are trusted owner input, not runtime
    enforcement. Pending restart must be reconciled, never blindly redispatched.
    """
    require(type(snapshot) is Snapshot and type(elapsed_seconds) is int and elapsed_seconds >= 0 and type(canceled) is bool)
    total = usage(snapshot)
    if canceled:
        return Admission(total, None, "canceled")
    if any(row.status == "pending" for row in snapshot.records):
        return Admission(total, None, "pending")
    budget = snapshot.budget
    if elapsed_seconds >= budget.wall_seconds:
        return Admission(total, None, "deadline")
    remaining = (budget.calls - total.calls, budget.input_tokens - total.charged_input,
                 budget.output_tokens - total.charged_output)
    if min(remaining) <= 0:
        return Admission(total, None, "budget")
    return Admission(total, Budget(calls=remaining[0], input_tokens=remaining[1], output_tokens=remaining[2],
                                   wall_seconds=budget.wall_seconds-elapsed_seconds, tool_bytes=budget.tool_bytes), "ready")


def restore(raw, *, run_id, revision):
    require(type(raw) is bytes and 0 < len(raw) <= 65536)
    result = Snapshot.model_validate_json(raw)
    require(type(run_id) is UUID and run_id == result.run_id and type(revision) is int and revision == result.revision)
    return result

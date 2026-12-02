"""Bounded synthetic Run journal/execution DTOs; no provider or live stream."""
from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import ConfigDict, Field, field_validator, model_validator

from services.api.contracts import ContractModel


class InputRef(ContractModel):
    association_id: UUID
    revision: int = Field(ge=1, strict=True)
    sha256: str = Field(pattern=r"^[0-9a-f]{64}$", min_length=64, max_length=64)


class InputSnapshot(InputRef):
    artifact_id: UUID
    source_id: UUID
    bytes: int = Field(ge=0, strict=True)
    coverage: Literal["unknown"] = "unknown"


class RunBudget(ContractModel):
    calls: Literal[0] = 0
    input_tokens: Literal[0] = 0
    output_tokens: Literal[0] = 0
    tool_bytes: Literal[0] = 0
    wall_seconds: int = Field(default=10, ge=1, le=60, strict=True)

    @field_validator("calls", "input_tokens", "output_tokens", "tool_bytes", mode="before")
    @classmethod
    def exact_zero(cls, value):
        if type(value) is not int or value != 0:
            raise ValueError("Only integer zero is admitted")
        return value


class RunCreate(ContractModel):
    kind: Literal["synthetic-read-only-v1"] = "synthetic-read-only-v1"
    policy_version: Literal["local-read-only-v1"] = "local-read-only-v1"
    input_refs: list[InputRef] = Field(default_factory=list, max_length=32)
    budget: RunBudget = Field(default_factory=RunBudget)

    @model_validator(mode="after")
    def unique_inputs(self):
        if len({ref.association_id for ref in self.input_refs}) != len(self.input_refs):
            raise ValueError("Duplicate input associations")
        return self


class RunCancel(ContractModel):
    expected_revision: int = Field(ge=1, strict=True)


class UnusedUsage(ContractModel):
    calls: Literal[0] = 0
    input_tokens: Literal[0] = 0
    output_tokens: Literal[0] = 0
    tool_bytes: Literal[0] = 0
    state: Literal["known"] = "known"
    provenance: Literal["No work dispatched", "Synthetic execution; no provider or tools"] = "No work dispatched"


class OutputRef(ContractModel):
    id: UUID
    kind: Literal["run_output"] = "run_output"
    sha256: str = Field(pattern=r"^[0-9a-f]{64}$", min_length=64, max_length=64)


class UnknownUsage(ContractModel):
    calls: None = None
    input_tokens: None = None
    output_tokens: None = None
    tool_bytes: None = None
    state: Literal["unknown"] = "unknown"
    provenance: Literal["Usage not measured"] = "Usage not measured"


class Run(ContractModel):
    id: UUID
    case_id: UUID
    kind: Literal["synthetic-read-only-v1"]
    schema_version: Literal[1] = 1
    revision: int = Field(ge=1)
    status: Literal["queued", "claimed", "running", "succeeded", "failed", "interrupted", "uncertain", "cancel_requested", "canceled"]
    outcome: Literal["synthetic_complete"] | None = None
    terminal_reason: Literal["canceled_before_dispatch", "canceled_after_cleanup", "lease_expired", "synthetic_failure", "uncertain_effect"] | None = None
    attempt_id: UUID | None = None
    input_refs: list[InputSnapshot]
    policy_version: Literal["local-read-only-v1"]
    budget: RunBudget
    usage: UnusedUsage | UnknownUsage
    cancellation_id: UUID | None = None
    cancel_generation: int = Field(default=0, ge=0, le=1, strict=True)
    cleanup_status: Literal["not_requested", "pending", "succeeded", "failed", "unknown"] = "not_requested"
    provider_profile_ref: None = None
    output_refs: list[OutputRef] = Field(default_factory=list, max_length=1)
    created_at: datetime
    started_at: datetime | None = None
    finished_at: datetime | None = None


class RunEvent(ContractModel):
    run_id: UUID
    sequence: int = Field(ge=1)
    type: Literal["queued", "cancel_requested", "canceled", "running", "lease_renewed", "interrupted", "succeeded", "failed", "uncertain", "delivery_rearmed", "cleanup_received", "cleanup_reopened", "cleanup_unresolved"]
    attempt_id: UUID | None = None
    occurred_at: datetime
    payload: dict[str, str]
    schema_version: Literal[1] = 1


class RunEventPage(ContractModel):
    schema_version: Literal[1] = 1
    run_id: UUID
    items: list[RunEvent] = Field(max_length=100)
    next_after: int = Field(ge=0)
    has_more: bool


class RunTimelineEntry(ContractModel):
    model_config = ConfigDict(extra="forbid", strict=True, from_attributes=True, frozen=True)
    sequence: int = Field(ge=1, le=2**63-1)
    event_type: RunEvent.model_fields["type"].annotation
    attempt_id: str | None = Field(default=None, pattern=r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
    occurred_at_original: str = Field(min_length=20, max_length=64)
    occurred_at_utc: str = Field(min_length=20, max_length=64)
    terminal_looking_label: bool
    cleanup_label: bool


class RunTimelinePage(ContractModel):
    model_config = ConfigDict(extra="forbid", strict=True, from_attributes=True, frozen=True)
    schema_version: Literal[1] = 1
    run_id: str = Field(pattern=r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
    after_sequence: int = Field(ge=0, le=2**63-1)
    next_after: int = Field(ge=0, le=2**63-1)
    has_more: bool
    partial: bool
    entries: tuple[RunTimelineEntry, ...] = Field(max_length=100)
    authority: Literal["supplied_metadata_only"] = "supplied_metadata_only"

    @field_validator("schema_version", mode="before")
    @classmethod
    def exact_schema(cls, value):
        if type(value) is not int or value != 1:
            raise ValueError("Invalid timeline schema")
        return value

    @model_validator(mode="after")
    def bounded_window(self):
        if (self.partial != (self.after_sequence != 0 or self.has_more) or
                self.next_after != (self.entries[-1].sequence if self.entries else self.after_sequence) or
                self.has_more and (not self.entries or self.next_after == 2**63-1)):
            raise ValueError("Invalid timeline window")
        previous = self.after_sequence
        for entry in self.entries:
            if entry.sequence != previous + 1:
                raise ValueError("Invalid timeline order")
            previous = entry.sequence
        return self


class RunPortableReportWindow(ContractModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)
    timeline: RunTimelinePage
    location_ids: tuple[str, ...] = Field(max_length=0)
    reference_relationship: Literal["caller_supplied_not_attested"]


class RunPortableReportPage(ContractModel):
    """HTTP profile has one run window and no configured evidence resolver."""
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)
    windows: tuple[RunPortableReportWindow, ...] = Field(min_length=1, max_length=1)
    evidence: tuple[None, ...] = Field(max_length=0)
    partial_windows: bool
    unresolved_evidence: Literal[False]
    schema_version: Literal[1]
    authority: Literal["supplied_metadata_only"]
    journal_completeness: Literal["not_attested_caller_boundaries_only"]
    terminal_state: Literal["not_inferred_from_labels"]
    cleanup: Literal["not_inferred_from_labels_or_absence"]
    claim_verification: Literal["not_performed"]
    association_relationships: Literal["not_attested"]
    inaccessible_data: Literal["not_acquired"]

    @field_validator("schema_version", mode="before")
    @classmethod
    def exact_report_version(cls, value):
        if type(value) is not int or value != 1:
            raise ValueError("Invalid report schema")
        return value

    @field_validator("unresolved_evidence", mode="before")
    @classmethod
    def exact_unresolved_flag(cls, value):
        if value is not False:
            raise ValueError("Unsupported report evidence")
        return value

    @model_validator(mode="after")
    def report_window(self):
        if self.partial_windows != self.windows[0].timeline.partial:
            raise ValueError("Invalid report partiality")
        return self

"""Closed operation records. Only Approval is supplied by an external-read UI."""
from datetime import datetime
from typing import Literal, get_args
from uuid import UUID

from pydantic import AwareDatetime, Field, field_validator, model_validator

from .contracts import Hash, Origin, Revision, Strict

Action = Literal["comparison", "splunk_check", "splunk_read", "kev_refresh"]
EXTERNAL = frozenset({"splunk_check", "splunk_read", "kev_refresh"})
NAMES = {action: "queue_" + action for action in get_args(Action)}
State = Literal["previewed", "awaiting_confirmation", "reserved", "running", "staged",
                "committed", "paused", "stopping", "canceled", "failed", "stale",
                "blocked", "unknown"]
MAX_EVENTS = 512


class Draft(Strict):
    """Server-built pins. Never bind this model directly to an incoming request.

    External request and disclosure digests cover the complete approved profile,
    destination identity, limits, query, retention and disclosure shown to the owner.
    Source identity is mandatory even for an unversioned external source.
    """
    action: Action
    case_revision: Revision
    request_sha256: Hash
    source_sha256: Hash
    source_revision: Revision | None = None
    dataset_sha256: Hash | None = None
    dataset_revision: Revision | None = None
    comparison_id: UUID | None = None
    comparison_revision: Revision | None = None
    origins: tuple[Origin, ...] = Field(default=(), max_length=2)
    credential_generation: Revision | None = None
    disclosure_sha256: Hash | None = None

    @model_validator(mode="after")
    def shape(self):
        if (self.dataset_revision is not None and self.dataset_sha256 is None
                or len({p.association_id for p in self.origins}) != len(self.origins)):
            raise ValueError("Inconsistent source pins")
        if self.action == "comparison":
            if (self.comparison_id is None or self.comparison_revision is None
                    or self.dataset_sha256 is None or not self.origins
                    or self.source_sha256 != self.origins[0].sha256
                    or self.source_revision != self.origins[0].association_revision
                    or self.credential_generation is not None or self.disclosure_sha256 is not None):
                raise ValueError("Expected a saved comparison")
        elif (self.disclosure_sha256 is None or self.comparison_id is not None
              or self.comparison_revision is not None
              or self.action.startswith("splunk_") != (self.credential_generation is not None)):
            raise ValueError("Expected exact external request pins")
        return self


class Approval(Strict):
    digest: Hash
    confirm: Literal[True]

    @field_validator("confirm", mode="before")
    @classmethod
    def explicit(cls, value):
        if value is not True:
            raise ValueError("Explicit approval required")
        return value


class Attempt(Strict):
    # Domain-separated digest only, never the session binding.
    authority_pin: Hash
    attempt_id: UUID
    issued_at: AwareDatetime
    claimed_at: AwareDatetime | None = None


class Scope(Attempt):
    draft: Draft
    previous: tuple[Attempt, ...] = Field(default=(), max_length=MAX_EVENTS // 2)
    expires_at: AwareDatetime | None = None
    approval_digest: Hash | None = None
    approved_at: AwareDatetime | None = None
    result_sha256: Hash | None = None
    abandoned: bool = False


class Status(Strict):
    id: UUID
    draft: Draft
    generation: Revision
    state: State
    attempt_id: UUID
    entry_id: UUID | None
    result_sha256: Hash | None
    outstanding: bool
    abandoned: bool
    external: bool
    approval_digest: Hash | None
    expires_at: datetime | None
    updated_at: datetime
    current_session: bool


class Event(Strict):
    sequence: int = Field(ge=1, le=MAX_EVENTS)
    phase: State | Literal["abandoned"]
    created_at: datetime

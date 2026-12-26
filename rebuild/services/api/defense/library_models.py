"""Typed portable library revisions. Labels remain outside searchable projections."""
from datetime import datetime
import json
from typing import Annotated, Literal
from uuid import UUID

from pydantic import Field, model_validator

from .contracts import Condition, Count, Exclusion, Hash, Locator, Options, Origin, Revision, Rule, Strict
from .engine_inputs import MAX_RULE, _invalid_number, _unique, encoded, validate_rule
from .library_refs import Pin
from .store import message


Title = Annotated[str, Field(min_length=1, max_length=160)]
Reason = Annotated[str, Field(min_length=1, max_length=2000)]
Kind = Literal["profile", "dataset", "filter", "rule"]


class ProfileSpec(Strict):
    kind: Literal["profile"]
    origin: Origin
    options: Options = Field(default_factory=Options)

    @model_validator(mode="after")
    def portable_mapping(self):
        for key, field in self.options.field_map.items():
            message(key, "mapped field")
            message(field, "source field")
        return self


class Correction(Strict):
    event_id: str = Field(pattern="^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$")
    sha256: Hash
    label: Literal["attack", "benign", "unknown", "disputed"]
    origin: Literal["owner", "supplied_review"]
    reason: Reason

    @model_validator(mode="after")
    def verify_reason(self):
        message(self.reason, "label reason")
        return self


class DatasetSpec(Strict):
    kind: Literal["dataset"]
    profile: Pin
    tuning: Origin | None = None
    corrections: list[Correction] = Field(default_factory=list, max_length=1000)
    acknowledge_exclusions: bool = False

    @model_validator(mode="after")
    def distinct(self):
        if len({c.event_id for c in self.corrections}) != len(self.corrections):
            raise ValueError("Duplicate label correction")
        return self


class Query(Strict):
    filters: list[Condition] = Field(default_factory=list, max_length=12)
    group_by: str | None = Field(default=None, max_length=128)
    bucket: Literal["hour", "day"] | None = None
    sort_by: str = Field(default="source", min_length=1, max_length=128)
    descending: bool = False
    limit: int = Field(default=50, ge=1, le=100)

    @model_validator(mode="after")
    def portable_query(self):
        if self.group_by is not None:
            message(self.group_by, "group field")
        message(self.sort_by, "sort field")
        for condition in self.filters:
            message(condition.field, "filter field")
            message(condition.value, "filter value")
        return self


class FilterSpec(Strict):
    kind: Literal["filter"]
    profile: Pin
    query: Query


class RuleSpec(Strict):
    kind: Literal["rule"]
    profile: Pin
    rule: Rule
    raw_source: str | None = Field(default=None, min_length=1, max_length=MAX_RULE)

    @model_validator(mode="after")
    def exact_source(self):
        normalized = self.rule.model_dump()
        message(self.rule.name, "rule name")
        for branch in self.rule.any:
            for condition in branch.all:
                message(condition.field, "field")
                message(condition.value, "rule value")
        if self.raw_source is not None:
            if len(self.raw_source.encode()) > MAX_RULE:
                raise ValueError("Rule source too large")
            message(self.raw_source, "rule source")
            try:
                value = json.loads(self.raw_source, object_pairs_hook=_unique, parse_constant=_invalid_number)
                if encoded(validate_rule(value)) == encoded(normalized):
                    return self
            except (ValueError, RecursionError, OverflowError):
                pass
            raise ValueError("Rule source differs from normalized rule")
        return self


Spec = Annotated[ProfileSpec | FilterSpec | DatasetSpec | RuleSpec, Field(discriminator="kind")]


class Draft(Strict):
    title: Title
    reason: Reason
    spec: Spec

    @model_validator(mode="after")
    def portable_title(self):
        message(self.title, "title")
        message(self.reason, "reason")
        return self


class ExclusionRequest(Strict):
    expected_case_revision: Revision
    profile: Pin
    tuning: Origin | None = None


class Omitted(Exclusion):
    split: Literal["evaluation", "tuning"]
    event_id: str = Field(pattern="^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$")


class ClockDisagreements(Strict):
    evaluation: Count
    tuning: Count


class ExclusionSelection(Strict):
    case_id: UUID
    case_revision: Revision
    profile: Pin
    origin: Origin
    tuning: Origin | None
    mapping_sha256: Hash
    split_sha256: Hash
    excluded: list[Omitted] = Field(max_length=1000)
    # Absence preserves exact V1 responses and their review digests.
    clock_disagreements: ClockDisagreements | None = Field(default=None, exclude_if=lambda value: value is None)


class ExclusionReview(ExclusionSelection):
    review_sha256: Hash


# The review binds a write, not the portable definition or saved history.
class Save(Draft):
    expected_case_revision: Revision
    exclusion_review_sha256: Hash | None = None


class Revise(Draft):
    expected_revision: Revision
    exclusion_review_sha256: Hash | None = None


class Restore(Strict):
    expected_revision: Revision
    source: Pin
    reason: Reason

    @model_validator(mode="after")
    def portable_reason(self):
        message(self.reason, "reason")
        return self


class Replay(Strict):
    expected_revision: Revision


class PreviewSeal(Strict):
    schema_version: str
    source_sha256: Hash
    mapping_sha256: Hash
    query_sha256: Hash
    observation_sha256: Hash
    policy_sha256: Hash
    result_sha256: Hash

    def receipt(self):
        return {"schema": self.schema_version, **self.model_dump(exclude={"schema_version"})}


class AnalysisRecord(Strict):
    kind: Literal["profile", "filter"]
    receipt: PreviewSeal
    total: Count
    accepted: Count
    filtered: Count
    returned: Count
    capped: bool
    status: Literal["incomplete", "matched", "empty_supplied_filter"]
    quality: dict[str, Count]


class Member(Locator):
    split: Literal["evaluation", "tuning"]
    projection_sha256: Hash
    group_sha256: Hash | None
    exclusion: Literal["duplicate", "missing_time", "out_of_window"] | None


class Manifest(Strict):
    kind: Literal["dataset"]
    scoring: Literal["event"]
    label_origin: Literal["attachment"]
    mapping_sha256: Hash
    split_sha256: Hash
    label_revision_sha256: Hash
    members: list[Member] = Field(min_length=1, max_length=1000)
    evaluation: Count
    tuning: Count
    excluded: Count


class FrozenRule(Strict):
    kind: Literal["rule"]
    evaluator: str = Field(pattern="^[a-zA-Z0-9_.-]{1,100}$")
    backend: str = Field(pattern="^[a-zA-Z0-9_.-]{1,100}$")
    mapping_sha256: Hash
    normalized_sha256: Hash
    source_sha256: Hash
    source_format: Literal["supplied_json", "canonical_json"]
    approval: Literal["not_approved"]


Snapshot = Annotated[AnalysisRecord | Manifest | FrozenRule, Field(discriminator="kind")]


class Saved(Draft):
    parent: Pin | None
    restored_from: Pin | None
    prior_exposure: bool
    snapshot: Snapshot

    @model_validator(mode="after")
    def matching_kind(self):
        if self.spec.kind != self.snapshot.kind:
            raise ValueError("Library kind mismatch")
        return self


class Item(Saved):
    case_id: UUID
    id: UUID
    revision: Revision
    digest: Hash
    created_at: datetime
    author: Literal["Owner"]
    historical: bool
    stale_profile: bool
    evaluation_reviewed: bool
    blind_status: Literal["not_established"]

    def pin(self):
        return Pin(id=self.id, revision=self.revision, digest=self.digest)


class Summary(Strict):
    id: UUID
    revision: Revision
    digest: Hash
    kind: Kind
    title: Title
    created_at: datetime
    historical: bool


class Listing(Strict):
    case_id: UUID
    items: list[Summary] = Field(max_length=512)


class ReplayResult(Strict):
    item: Pin
    preview: dict

"""Case-bound wire types for the isolated personal defense edition."""
from datetime import datetime
from typing import Annotated, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, model_serializer, model_validator

from .engine_inputs import validate_options, validate_rule
from .library_refs import Pins

Hash = Annotated[str, Field(pattern="^[0-9a-f]{64}$")]
Revision = Annotated[int, Field(ge=1, le=2147483647)]
Count = Annotated[int, Field(ge=0, le=1000)]
Rate = Annotated[float, Field(ge=0, le=1)] | None
Outcome = Literal["match", "no_match", "unknown"]
Action = Literal["keep_baseline", "accept_candidate", "needs_evidence"]


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True, allow_inf_nan=False)


class Condition(Strict):
    field: str = Field(min_length=1, max_length=128)
    op: Literal["equals", "contains"]
    value: str = Field(min_length=1, max_length=1024)
    case_sensitive: bool


class Branch(Strict):
    all: list[Condition] = Field(min_length=1, max_length=12)


class Rule(Strict):
    name: str = Field(min_length=1, max_length=120)
    any: list[Branch] = Field(min_length=1, max_length=24)

    @model_validator(mode="after")
    def validate_input(self):
        validate_rule(self.model_dump())
        return self


class Options(Strict):
    format: Literal["jsonl", "json", "csv", "sysmon"] = "jsonl"
    field_map: dict[str, str] = Field(default_factory=dict, max_length=64)
    start: str | None = None
    end: str | None = None
    ingested_at: str | None = None

    @model_serializer(mode="wrap")
    def omit_absent_times(self, handler):
        return {key: value for key, value in handler(self).items() if value is not None}

    @model_validator(mode="after")
    def validate_input(self):
        validate_options(self.model_dump(exclude_none=True))
        return self


class Origin(Strict):
    association_id: UUID
    association_revision: Revision
    sha256: Hash


class Selection(Origin):
    title: str = Field(min_length=1, max_length=160)
    baseline: Rule
    candidate: Rule
    options: Options = Field(default_factory=Options)
    tuning_association_id: UUID | None = None
    tuning_association_revision: Revision | None = None
    tuning_sha256: Hash | None = None
    library: Pins | None = None

    @model_validator(mode="after")
    def separate_sources(self):
        pins = self.tuning_association_id, self.tuning_association_revision, self.tuning_sha256
        if any(x is None for x in pins) != all(x is None for x in pins):
            raise ValueError("Incomplete tuning origin")
        if self.association_id == self.tuning_association_id or not self.title.strip():
            raise ValueError("Review the selection")
        return self

    def origins(self):
        yield Origin(association_id=self.association_id, association_revision=self.association_revision,
                     sha256=self.sha256)
        if self.tuning_association_id is not None:
            yield Origin(association_id=self.tuning_association_id,
                         association_revision=self.tuning_association_revision, sha256=self.tuning_sha256)


class Compare(Selection):
    expected_case_revision: Revision
    acknowledge_exclusions: bool = False


class Expected(Strict):
    expected_revision: Revision


class Decision(Expected):
    reason: str = Field(min_length=1, max_length=2000)
    decision: Action


class OwnerDecision(Strict):
    reason: str
    decision: Action
    created_at: datetime
    author: Literal["Owner"]


class Rates(Strict):
    precision: Rate
    recall: Rate
    false_positive_rate: Rate
    accuracy: Rate


class Metrics(Rates):
    tp: Count
    fp: Count
    tn: Count
    fn: Count
    unknown_attack: Count
    unknown_benign: Count
    unlabelled: Count
    scored: Count
    total: Count
    coverage: Rate
    unknown_rate: Rate
    denominators: dict[str, Count]
    subset: Rates


class Pair(Strict):
    baseline: Metrics
    candidate: Metrics
    comparable: bool
    same_eligibility: bool
    paired: Count
    delta: dict[str, int | float | None] | None
    comparison_sha256: Hash


class Intersection(Pair):
    dropped: Count


class Locator(Strict):
    event_id: str
    start: int = Field(ge=0)
    end: int = Field(gt=0, le=2097152)
    sha256: Hash


class Row(Locator):
    label: Literal["attack", "benign", "unknown", "disputed"]
    baseline: Outcome
    candidate: Outcome
    paired: bool
    changed: bool
    baseline_missing: list[str]
    candidate_missing: list[str]
    times: dict[str, dict[str, str]]


class Exclusion(Locator):
    reason: Literal["duplicate", "missing_time", "out_of_window"]


class Result(Pair):
    engine: str
    backend: str
    mapping_sha256: Hash
    split_sha256: Hash
    baseline_rule_sha256: Hash
    candidate_rule_sha256: Hash
    source_sha256: Hash
    dataset_sha256: Hash
    label_revision_sha256: Hash
    result_sha256: Hash
    total: Count
    quality: dict[str, Count]
    rows: list[Row] = Field(max_length=1000)
    excluded: list[Exclusion] = Field(max_length=1000)
    intersection: Intersection
    tuning: dict
    warnings: list[str]


class Summary(Strict):
    id: UUID
    created_at: datetime
    title: str
    digest: Hash
    revision: Revision


class Link(Strict):
    event_id: Hash
    projected: Locator
    source: Locator


class AuditTrail(Strict):
    window_id: UUID
    source: Origin
    evidence_sha256: Hash
    binding_sha256: Hash
    links: list[Link] = Field(min_length=1, max_length=200)


class Comparison(Summary, Selection):
    case_id: UUID
    result: Result
    decisions: list[OwnerDecision]
    rerun_of: UUID | None
    prior_exposure: bool
    restored: bool
    audit_trail: AuditTrail | None = None


class Overview(Strict):
    case_id: UUID
    can_write: bool
    comparisons: list[Summary]

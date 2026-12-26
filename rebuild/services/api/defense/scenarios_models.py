"""Closed request and history contracts for manual, case-owned investigations."""
from datetime import datetime
from typing import Annotated, Literal
from uuid import UUID

from pydantic import Field, model_validator

from .contracts import Hash, Origin, Revision, Strict, Summary
from .engine_inputs import MAX_BYTES, instant_utc
from .inbox_models import CVE
from .intel import MAX_BYTES as MAX_CATALOG
from .store import message


StageID = Annotated[str, Field(pattern="^[a-z][a-z0-9_-]{0,31}$")]
Text = Annotated[str, Field(min_length=1, max_length=500)]
Basis = Literal["manual", "case", "finding", "history", "asset", "advisory", "comparison"]
Conclusion = Literal["observed", "inferred", "insufficient", "failed"]


class BasisCitation(Origin):
    start: int = Field(ge=0, lt=MAX_CATALOG)
    end: int = Field(ge=1, le=MAX_CATALOG)

    @model_validator(mode="after")
    def bounds(self):
        if not 1 <= self.end - self.start <= 65536:
            raise ValueError("Choose an exact range of at most 64 KiB")
        return self


class Citation(BasisCitation):
    start: int = Field(ge=0, lt=MAX_BYTES)
    end: int = Field(ge=1, le=MAX_BYTES)


class AdvisoryBasis(Strict):
    id: CVE
    item_revision: Revision
    item_digest: Hash
    decision_id: UUID
    decision_revision: Revision
    decision_sha256: Hash
    snapshot_id: UUID
    snapshot_revision: Revision
    snapshot_digest: Hash
    passage_kind: Literal["record", "identifier"]
    passage_sha256: Hash


class Evidence(Citation):
    role: Literal["supporting", "contradictory"]
    occurred_at: str | None = Field(default=None, max_length=35)
    note: Text | None = None
    profile: Literal["original", "synthetic_auth_v1"] = "original"

    @model_validator(mode="after")
    def annotation(self):
        if self.occurred_at is not None:
            instant_utc(self.occurred_at)
        if self.note is not None:
            message(self.note, "note")
        if self.profile == "synthetic_auth_v1" and self.start != 0:
            raise ValueError("Synthetic correlation needs the entire attachment")
        return self


class Stage(Strict):
    id: StageID
    question: Text
    alternative: Text
    depends_on: list[StageID] = Field(default_factory=list, max_length=3)
    source: Text | None = None
    data_type: Text | None = None
    required_fields: list[Annotated[str, Field(min_length=1, max_length=128)]] = Field(
        default_factory=list, max_length=16)

    @model_validator(mode="after")
    def verify_stage(self):
        for label, value in (("stage ID", self.id), ("question", self.question),
                             ("alternative", self.alternative), ("source", self.source),
                             ("data type", self.data_type)):
            if value is not None:
                message(value, label)
        if len(set(self.depends_on)) != len(self.depends_on):
            raise ValueError("Duplicate stage dependency")
        if len(set(self.required_fields)) != len(self.required_fields):
            raise ValueError("Duplicate required field")
        for name in self.required_fields:
            message(name, "field")
            if not name.isprintable() or name != name.strip():
                raise ValueError("Invalid field name")
        return self


class Definition(Strict):
    title: str = Field(min_length=1, max_length=160)
    question: Text
    basis: Basis
    basis_citation: BasisCitation | None = None
    # Absence must serialize exactly as before, both for old idempotency keys
    # and for byte-identical validation of existing package records.
    advisory: AdvisoryBasis | None = Field(default=None, exclude_if=lambda v: v is None)
    comparison_id: UUID | None = None
    comparison_revision: Revision | None = None
    equipment: Text | None = None
    sensors: Text | None = None
    stages: list[Stage] = Field(min_length=1, max_length=4)

    @model_validator(mode="after")
    def links_and_order(self):
        for label, value in (("title", self.title), ("question", self.question),
                             ("equipment", self.equipment), ("sensors", self.sensors)):
            if value is not None:
                message(value, label)
        attached = self.basis in ("finding", "history", "asset", "advisory")
        if attached != (self.basis_citation is not None):
            raise ValueError("Supply an exact citation for an attached basis")
        if self.advisory is not None and self.basis != "advisory":
            raise ValueError("Only an advisory can carry a review reference")
        if self.advisory is None and self.basis_citation and self.basis_citation.end > MAX_BYTES:
            raise ValueError("Only a verified advisory may reference a large catalog")
        if any((self.basis == "comparison") != (v is not None)
               for v in (self.comparison_id, self.comparison_revision)):
            raise ValueError("Supply an exact comparison revision")
        seen = set()
        for stage in self.stages:
            if stage.id in seen or not set(stage.depends_on) <= seen:
                raise ValueError("Use distinct stage IDs and only earlier dependencies")
            seen.add(stage.id)
        return self


class Start(Definition):
    expected_case_revision: Revision


class Revise(Definition):
    expected_revision: Revision
    reason: str = Field(min_length=1, max_length=2000)

    @model_validator(mode="after")
    def revision_reason(self):
        message(self.reason, "reason")
        return self


class Review(Strict):
    expected_revision: Revision
    stage_id: StageID
    conclusion: Conclusion
    reason: str = Field(min_length=1, max_length=2000)
    evidence: list[Evidence] = Field(default_factory=list, max_length=8)
    gaps: list[Text] = Field(default_factory=list, max_length=8)
    follow_up: Text | None = None
    detection: Literal["detected", "not_detected", "untested", "inconclusive"] = "untested"
    prevention: Literal["prevented", "not_prevented", "untested", "inconclusive"] = "untested"

    @model_validator(mode="after")
    def evidence_required(self):
        message(self.reason, "reason")
        if self.follow_up is not None:
            message(self.follow_up, "follow-up")
        for gap in self.gaps:
            message(gap, "gap")
        seen = set()
        for ref in self.evidence:
            key = (ref.association_id, ref.start, ref.end)
            if key in seen:
                raise ValueError("Cite each exact range once")
            seen.add(key)
        if self.conclusion in ("insufficient", "failed"):
            if not self.gaps:
                raise ValueError("Record the unresolved gap")
            if (self.detection not in ("untested", "inconclusive")
                    or self.prevention not in ("untested", "inconclusive")):
                raise ValueError("A gap cannot establish a positive or negative judgment")
        elif not any(ref.role == "supporting" for ref in self.evidence):
            raise ValueError("Observed and inferred conclusions need supporting evidence")
        if (any(ref.profile == "synthetic_auth_v1" for ref in self.evidence)
                and (self.detection not in ("untested", "inconclusive")
                     or self.prevention not in ("untested", "inconclusive"))):
            raise ValueError("A fixture cannot establish detection or prevention")
        return self


class Correlation(Strict):
    evidence_index: int
    digest: Hash
    rule: Literal["five-failed-logins-inclusive-60s-v1"]
    outcome: Literal["matched", "matched_with_unresolved", "not_observed_in_supplied_batch", "unresolved"]
    witnesses: int
    failures: int
    source_completeness: Literal["unverified"]
    actual_alert: Literal["not_established"]
    negative_verdict: Literal["not_established"]


class SavedDefinition(Strict):
    definition: Definition
    reason: str | None = Field(max_length=2000)
    basis_sha256: Hash | None
    comparison_digest: Hash | None


class SavedReview(Strict):
    review: Review
    definition_revision: Revision
    evidence_sha256: list[Hash] = Field(max_length=8)
    correlations: list[Correlation] = Field(max_length=8)


class DefinitionHistory(SavedDefinition):
    revision: Revision
    created_at: datetime
    author: Literal["Owner"]
    historical: bool


class ReviewHistory(Review):
    revision: Revision
    created_at: datetime
    author: Literal["Owner"]
    historical: bool
    definition_revision: Revision
    evidence_sha256: list[Hash]
    correlations: list[Correlation]


class StageStatus(Stage):
    state: Literal["pending", "blocked", "observed", "inferred", "insufficient", "failed"]
    blocked_by: list[StageID]
    review_revision: Revision | None


class TimelineItem(Strict):
    stage_id: StageID
    review_revision: Revision
    evidence_index: int
    association_id: UUID
    role: Literal["supporting", "contradictory"]
    occurred_at_utc: str | None
    time_conflict: bool
    historical: bool


class SourceCounts(Strict):
    association_id: UUID
    supporting: int
    contradictory: int
    historical: int
    missing_time: int


class Scenario(Definition):
    id: UUID
    case_id: UUID
    revision: Revision
    definition_revision: Revision
    digest: Hash
    created_at: datetime
    stale: bool
    stages: list[StageStatus]
    reviews: list[ReviewHistory]
    history: list[DefinitionHistory]
    failure_count: int
    timeline: list[TimelineItem]
    source_counts: list[SourceCounts]


class ScenarioList(Strict):
    case_id: UUID
    scenarios: list[Summary]

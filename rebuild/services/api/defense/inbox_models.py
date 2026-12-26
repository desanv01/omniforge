"""Closed saved-file inbox requests and private, case-scoped responses."""
from datetime import datetime
from typing import Annotated, Literal
from uuid import UUID

from pydantic import Field, model_validator

from .contracts import Hash, Origin, Revision, Strict


Kind = Literal["kev", "inventory"]
CVE = Annotated[str, Field(pattern=r"^CVE-[0-9]{4}-[0-9]{4,19}$")]
Asset = Annotated[str, Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9_.+-]{0,99}$")]
State = Literal["reviewing", "relevant", "dismissed", "needs_evidence"]
Priority = Literal["low", "normal", "high", "urgent"]
Basis = Literal["observed", "inferred", "owner_entered"]


class ImportSnapshot(Strict):
    kind: Kind
    origin: Origin
    expected_case_revision: Revision
    previous_id: UUID | None


class Listing(Strict):
    search: str = Field(default="", max_length=128)
    recent_days: int | None = Field(default=None, ge=1, le=3650)
    offset: int = Field(default=0, ge=0, le=8192)
    limit: int = Field(default=50, ge=1, le=100)


class OpenItem(Strict):
    id: CVE
    snapshot_id: UUID | None = None


class Review(Strict):
    id: CVE
    expected_case_revision: Revision
    snapshot_id: UUID
    item_digest: Hash
    previous_id: UUID | None
    inventory_id: UUID | None
    state: State
    priority: Priority
    reason: str = Field(min_length=1, max_length=1000)
    note: str | None = Field(default=None, min_length=1, max_length=1000)
    asset_id: Asset | None = None
    finding: Origin | None = None
    link_case: bool = False

    @model_validator(mode="after")
    def require_inventory(self):
        if self.asset_id is not None and self.inventory_id is None:
            raise ValueError("Select a current inventory for this asset")
        return self


class SavedReview(Review):
    asset_digest: Hash | None


class Decision(SavedReview):
    decision_id: UUID
    decision_sha256: Hash | None = Field(default=None, exclude_if=lambda v: v is None)
    revision: Revision
    created_at: datetime


class ReviewResult(Strict):
    case_id: UUID
    decision: Decision


class SnapshotInfo(Strict):
    id: UUID
    kind: Kind
    publisher: str
    title: str
    revision: Revision
    origin: Origin
    digest: Hash
    source_version: str | int
    source_at: str
    retrieved_at: str
    age_days: int
    total: int
    added: int
    updated: int
    withdrawn: int
    reappeared: int


class SnapshotResult(Strict):
    case_id: UUID
    snapshot: SnapshotInfo
    duplicate: bool


class AdvisorySummary(Strict):
    id: CVE
    title: str
    vendor: str
    product: str
    date_added: str | None
    date_disputed: bool
    revision: Revision
    digest: Hash
    withdrawn: bool
    state: State | Literal["new", "withdrawn"]
    priority: Priority | None
    decision_id: UUID | None


class Inbox(Strict):
    case_id: UUID
    kev: SnapshotInfo | None
    inventory: SnapshotInfo | None
    total: int
    items: list[AdvisorySummary]


class Assertion(Strict):
    asset_id: Asset
    vendor: str | None
    product: str | None
    version: str | None
    basis: Basis
    observed_at: str
    source: str


class Hint(Strict):
    asset_id: Asset
    digest: Hash
    revision: Revision
    status: Literal["product_hint", "unknown", "conflict", "stale", "unrelated"]
    versions: list[str]
    basis: list[Basis]
    stale: bool
    applicability: Literal["unknown"]
    assertions: list[Assertion]


class ItemPassage(Strict):
    start: int = Field(ge=0, lt=25 << 20)
    end: int = Field(ge=1, le=25 << 20)
    digest: Hash
    kind: Literal["record", "identifier"]

    @model_validator(mode="after")
    def bounded(self):
        if not 1 <= self.end - self.start <= 65536:
            raise ValueError("Invalid advisory passage")
        return self


class AdvisoryDetail(Strict):
    case_id: UUID
    snapshot: SnapshotInfo
    inventory: SnapshotInfo | None
    current: bool
    item: AdvisorySummary
    passage: ItemPassage | None = Field(default=None, exclude_if=lambda v: v is None)
    excerpt: str
    required_action: str
    due_date: str | None
    ransomware: str | None
    notes: str
    references: list[str]
    cwes: list[str]
    severity: None = None
    display_severity: Literal["unknown"] = "unknown"
    hints: list[Hint]
    decisions: list[Decision]
    versions: list[SnapshotInfo]

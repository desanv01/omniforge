"""Wire values for case-bound links. Clients select bytes, never supply excerpts."""
from typing import Literal
from uuid import UUID

from pydantic import AwareDatetime, Field, field_validator, model_validator

from services.api.ai_disclosure import PRIVATE
from services.api.defense.contracts import Hash, Origin, Revision, Strict
from services.api.defense.portable_metadata import validate

MAX_ORIGINAL = 1024 * 1024
MAX_PASSAGE = 4096
MAX_LINKS = 32


class Pin(Origin):
    start_byte: int = Field(ge=0, lt=MAX_ORIGINAL)
    end_byte: int = Field(gt=0, le=MAX_ORIGINAL)

    @model_validator(mode="after")
    def ordered(self):
        if not 1 <= self.end_byte - self.start_byte <= MAX_PASSAGE:
            raise ValueError("Invalid byte selection")
        return self


class NewLink(Strict):
    expected_revision: Revision
    access_revision: UUID
    reason: str = Field(min_length=1, max_length=500)
    page: Pin
    member: Pin

    @field_validator("reason")
    @classmethod
    def portable_reason(cls, value):
        validate(value)
        if (not value.strip() or not value.isprintable() or PRIVATE.search(value)
                or "\\u0000" in value):
            raise ValueError("Supply a non-sensitive explanation")
        return value.strip()

    @model_validator(mode="after")
    def distinct(self):
        if self.page.association_id == self.member.association_id:
            raise ValueError("Select two distinct origins")
        return self


class SavedLink(Strict):
    """Only immutable references and their server-computed digests are retained."""
    request: NewLink
    page_sha256: Hash
    member_sha256: Hash


class Passage(Pin):
    passage_sha256: Hash
    original_name: str
    text: str = Field(min_length=1, max_length=MAX_PASSAGE)


class Link(Strict):
    schema_version: Literal[1] = 1
    id: UUID
    case_id: UUID
    case_revision: Revision
    created_at: AwareDatetime
    reason: str
    page: Passage
    member: Passage


class LinkPage(Strict):
    schema_version: Literal[1] = 1
    case_revision: Revision
    access_revision: UUID
    items: list[Link] = Field(max_length=MAX_LINKS)


class Work(Strict):
    action: Literal["state", "report", "preview", "decline", "admit", "observe", "cancel", "archive", "unarchive",
                    "remove", "redacted", "activity",
                    "source_preview", "source_read", "source_locate", "source_commit", "source_scan", "source_review",
                    "edit_open", "edit_preview", "edit_rollback_preview", "edit_draft", "edit_discard", "edit_publish", "edit_rollback",
                    "relation_asset", "relation_anchor", "relation_select", "relation_declare", "relation_options", "relation_view", "relation_verify"]
    expected_revision: Revision
    access_revision: UUID
    version: int = Field(ge=0, le=9007199254740991)
    payload: dict[str, object]


class WorkResult(Strict):
    version: int
    access_revision: UUID
    case_revision: Revision
    result: dict[str, object]


class RelationshipPage(Strict):
    links: LinkPage
    state: WorkResult

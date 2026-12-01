"""Bounded published metadata via caller-bound callbacks; no I/O defaults."""
from dataclasses import dataclass, field
from itertools import islice
from typing import Callable
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

from packages.contracts.investigation.evidence_tools import parse_tool_arguments
from services.api.contracts import ArtifactAssociation, ArtifactPage


class ArtifactListError(ValueError):
    def __init__(self, code):
        self.code = code if code in ("invalid_arguments", "forbidden", "reader_failed", "invalid_page") else "invalid_page"
        super().__init__({"invalid_arguments": "Invalid artifact list arguments.",
                          "forbidden": "Artifact list access denied.",
                          "reader_failed": "Artifact list unavailable.",
                          "invalid_page": "Invalid artifact metadata page."}[self.code])


class PublishedArtifact(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)
    id: UUID
    artifact_id: UUID
    source_id: UUID
    sha256: str = Field(min_length=64, max_length=64, pattern=r"^[0-9a-f]{64}$")
    bytes: int = Field(ge=0, le=25 * 1024 * 1024)
    media_type: str = Field(min_length=1, max_length=128)
    revision: int = Field(ge=1, le=2**63-1)


class PublishedPage(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)
    items: tuple[PublishedArtifact, ...] = Field(max_length=100)
    next_cursor: str | None


@dataclass(frozen=True)
class ArtifactListContext:
    case_id: UUID
    authorize: Callable[[], bool] = field(repr=False)
    read_page: Callable[[int, str | None], ArtifactPage] = field(repr=False)


def list_case_artifacts(context: ArtifactListContext, arguments: dict) -> PublishedPage:
    """Reader must be bound to this case/principal and return committed rows only.

    The callbacks are trusted application capabilities, not request fields. Future
    core binding owns current grant checks, stable ordering and cursor scoping.
    """
    def authorize():
        try:
            if context.authorize() is True:
                return
        except Exception:
            pass
        raise ArtifactListError("forbidden")

    try:
        args = parse_tool_arguments("list_case_artifacts", arguments)
    except Exception:
        raise ArtifactListError("invalid_arguments") from None
    if type(context) is not ArtifactListContext or type(context.case_id) is not UUID:
        raise ArtifactListError("forbidden")
    authorize()
    try:
        page = context.read_page(args.limit, args.cursor)
    except Exception:
        raise ArtifactListError("reader_failed") from None
    try:
        if type(page) is not ArtifactPage:
            raise ValueError()
        cursor = page.next_cursor
        reader_items = page.items
        if type(reader_items) is not list:
            raise ValueError()
        rows = tuple(islice(reader_items, args.limit + 1))
        if len(rows) > args.limit:
            raise ValueError()
        # Reuse the shipped bounded cursor syntax without interpreting its scope.
        parse_tool_arguments("list_case_artifacts", {"cursor": cursor})
        if cursor is not None and (not rows or cursor == args.cursor):
            raise ValueError()
        items, seen = [], set()
        for row in rows:
            if type(row) is not ArtifactAssociation:
                raise ValueError()
            # Capture the DTO's scalar mapping once. Checks and projection must
            # never reread a shared row after validation invokes other code.
            snapshot = vars(row).copy()
            case_id = snapshot["case_id"]
            publication = snapshot["publication_status"]
            version = snapshot["schema_version"]
            if type(case_id) is not UUID or case_id != context.case_id:
                raise ValueError()
            if type(publication) is not str or publication != "committed" or type(version) is not int or version != 1:
                raise ValueError()
            item = PublishedArtifact.model_validate({name: snapshot[name] for name in PublishedArtifact.model_fields})
            if any(not 32 <= ord(c) < 127 for c in item.media_type) or item.id in seen:
                raise ValueError()
            seen.add(item.id)
            items.append(item)
        result = PublishedPage(items=tuple(items), next_cursor=cursor)
    except Exception:
        raise ArtifactListError("invalid_page") from None
    authorize()
    return result

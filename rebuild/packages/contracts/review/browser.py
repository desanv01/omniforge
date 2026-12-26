"""Closed wire values for supplied evidence. No acquisition or rendering."""
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field

PAGE_BYTES = 1024 * 1024
HAR_BYTES = 2 * PAGE_BYTES
BODY_BYTES = 64 * 1024
TOTAL_BODIES = 1024 * 1024
MAX_ENTRIES = 100
MAX_REDIRECTS = 10
MAX_LABEL = 2048

Kind = Literal["html", "text", "har"]
Digest = Annotated[str, Field(pattern=r"^[a-f0-9]{64}$")]
Name = Annotated[str, Field(min_length=1, max_length=255)]
Label = Annotated[str, Field(min_length=1, max_length=MAX_LABEL)]
Sequence = Annotated[int, Field(ge=1, le=MAX_ENTRIES)]
Method = Literal["GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"]
Omission = Literal[
    "original_har", "recording_metadata", "headers", "cookies", "query", "fragment", "form",
    "body_not_supplied", "body_not_retained", "encoded_body", "unsupported_mime",
    "unsupported_charset", "redirect_incomplete", "response_unavailable",
]


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, allow_inf_nan=False)


class Submission(Strict):
    kind: Kind
    name: Name
    content: str
    retain_bodies: bool = False


class Exchange(Strict):
    sequence: Sequence
    occurrence: Sequence
    path: str = Field(max_length=32)
    method: Method
    resource: Label
    status: int = Field(ge=0, le=599)
    started_at: str | None = Field(max_length=40)
    duration_ms: int | float | None = Field(ge=0, le=9007199254740991)
    mime: str | None = Field(max_length=128)
    redirect: Label | None
    redirect_sequence: Sequence | None
    body: str | None = Field(max_length=BODY_BYTES)
    body_bytes: int | None = Field(ge=0, le=BODY_BYTES)
    body_sha256: Digest | None
    omissions: list[Omission] = Field(max_length=16)


class Session(Strict):
    schema_version: Literal[1]
    kind: Kind
    name: Name
    origin: Literal["supplied"]
    original: Literal["exact", "sanitized"]
    sha256: Digest
    bytes: int = Field(ge=1, le=HAR_BYTES)
    input_sha256: Digest
    input_bytes: int = Field(ge=1, le=HAR_BYTES)
    retain_bodies: bool
    time_basis: Literal["supplied", "unknown"]
    omissions: list[Omission] = Field(max_length=16)
    text: str | None = Field(max_length=PAGE_BYTES)
    start_byte: Literal[0] | None
    end_byte: int | None = Field(ge=1, le=PAGE_BYTES)
    exchanges: list[Exchange] = Field(max_length=MAX_ENTRIES)

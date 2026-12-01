"""Pure argument validation. Authentication, scope and execution are external.

No model-supplied case, identity, role or token can select execution authority.
These schemas describe locally supported shapes, not live provider capabilities.
"""
from copy import deepcopy
from typing import Annotated
from uuid import UUID

from pydantic import BaseModel, BeforeValidator, ConfigDict, Field, ValidationError, field_validator, model_validator


MAX_RANGE_BYTES = 1024 * 1024
MAX_OFFSET = 2**63 - 1


class InvalidToolArguments(ValueError):
    code = "invalid_tool_arguments"

    def __init__(self):
        super().__init__("Invalid evidence tool arguments.")


def canonical_id(value):
    if type(value) is UUID:
        return value
    if type(value) is not str or len(value) != 36:
        raise ValueError("Invalid identifier")
    parsed = UUID(value)
    if str(parsed) != value:
        raise ValueError("Invalid identifier")
    return parsed


StableID = Annotated[UUID, BeforeValidator(canonical_id)]


class Arguments(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)


class PageArguments(Arguments):
    limit: int = Field(default=25, ge=1, le=100)
    cursor: str | None = Field(default=None, min_length=1, max_length=100,
                               pattern=r"^[A-Za-z0-9_-]+={0,2}$")


class ListCaseArtifacts(PageArguments):
    pass


class ReadEvidenceRange(Arguments):
    association_id: StableID
    expected_sha256: str = Field(min_length=64, max_length=64, pattern=r"^[0-9a-f]{64}$")
    start_byte: int = Field(ge=0, le=MAX_OFFSET)
    end_byte: int = Field(gt=0, le=MAX_OFFSET)

    @model_validator(mode="after")
    def half_open_range(self):
        if not 0 < self.end_byte - self.start_byte <= MAX_RANGE_BYTES:
            raise ValueError("Invalid range")
        return self


class SearchCase(PageArguments):
    query: str = Field(min_length=1, max_length=256)

    @field_validator("query")
    @classmethod
    def literal_text(cls, value):
        if not value.strip() or any(ord(c) < 32 or ord(c) == 127 or 0xD800 <= ord(c) <= 0xDFFF for c in value):
            raise ValueError("Invalid literal text")
        return value  # No normalization, interpretation or regular expression compilation.


class InspectRun(Arguments):
    run_id: StableID


_MODELS = {
    "list_case_artifacts": ListCaseArtifacts,
    "read_evidence_range": ReadEvidenceRange,
    "search_case": SearchCase,
    "inspect_run": InspectRun,
}


def parse_tool_arguments(name: str, arguments: dict) -> Arguments:
    """Validate an already decoded bounded object, returning fixed-safe failure.

    JSON parsing/duplicate-key and wire-size rejection belong to the future caller.
    Cursor syntax is bounded opaque text, not proof of cursor identity or scope.
    """
    try:
        if type(name) is not str or name not in _MODELS or type(arguments) is not dict:
            raise InvalidToolArguments()
        return _MODELS[name].model_validate(arguments)
    except (ValidationError, ValueError, TypeError, OverflowError):
        raise InvalidToolArguments() from None


def supported_tool_schemas() -> list[dict]:
    """Fresh closed JSON parameter schemas; callers cannot mutate shared schemas."""
    return [{"name": name, "parameters": deepcopy(model.model_json_schema())}
            for name, model in _MODELS.items()]

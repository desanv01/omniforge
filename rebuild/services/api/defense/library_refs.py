"""Strict immutable references shared by case selections and the library."""
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field


class Pin(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)
    id: UUID  # Stable series ID, never the ID of an arbitrary entry in a chain.
    revision: int = Field(ge=1, le=256)
    digest: str = Field(pattern="^[0-9a-f]{64}$")


class Pins(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)
    dataset: Pin
    baseline: Pin
    candidate: Pin

"""Owner-only projection. No input paths, commands or user-controlled labels."""
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class Counts(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")
    converted: int = Field(ge=0, le=10000000)
    archived: int = Field(ge=0, le=10000000)
    excluded: int = Field(ge=0, le=10000000)
    unsupported: int = Field(ge=0, le=10000000)
    conflicting: int = Field(ge=0, le=10000000)


class ReleaseStatus(BaseModel):
    edition: str
    workspace: str
    last_clean_stop: str | None
    verified_backup: str | None
    free_bytes: int | None
    stage: Literal["source", "inventory", "dry_run", "differences", "recovery", "decision"]
    checkpoint: str | None
    source: str | None
    destination: str | None
    counts: Counts | None
    blockers: list[str]
    next_action: str
    return_route: str
    synthetic: bool


def project(previous, proof, space, comparison, scope, identity=None):
    counts = None
    problems = []
    try:
        record = comparison(scope) if comparison else None
        if record is not None:
            counts = Counts.model_validate(record)
    except Exception:
        problems.append("Rehearsal receipt unavailable. Repeat comparison on a fresh copy.")
    from infra.core.personal_rehearsal import requirements
    if not space:
        problems.append("Check available disk space before making a copy.")
    else:
        available = space["free_mib"] * 1048576
        for action in ("backup", "restore", "restore after new backup"):
            budget = requirements(action)
            missing = budget["Windows"] - available
            if missing > 0:
                problems.append(f"Local {action} requires {budget['Windows'] / (1 << 30):g} GiB. "
                                f"Allow {missing // 1048576:,} MiB more on this volume. "
                                "Check the engine separately in the launcher.")
    if not proof:
        problems.append("No independent restore has been verified for this installation.")
    if counts and (counts.conflicting or counts.unsupported):
        problems.append("Resolve all mapping differences on a fresh copy.")
    problems.append("Clean Windows and separate account recovery still need verification.")
    problems.append("Personal transition is disabled.")
    stage, checkpoint = "source", None
    action = "Keep the earlier installation. Review the local recovery guide."
    if counts:
        stage, checkpoint = "differences", "Synthetic comparison recorded"
        if not counts.conflicting and not counts.unsupported:
            stage = "recovery" if not proof else "decision"
            action = ("Review the exclusions and keep both copies." if proof else
                      "Stop the candidate and verify its backup in an unused profile.")
    if len(problems) > 2:
        action = problems[0]
    from services.api.review import example
    if example.held():
        problems.append("Training browser disabled. Cancellation timing remains unverified. Use saved records.")
    return ReleaseStatus(
        edition="Personal 6 - Workbench" + (" · " + identity[0] if identity else ""),
        workspace=identity[1] if identity else "Personal workspace",
        last_clean_stop=previous.isoformat() if previous else None,
        verified_backup=proof["verified_at"] if proof else None,
        free_bytes=space["free_mib"] * 1048576 if space else None,
        stage=stage, checkpoint=checkpoint,
        source="Synthetic history" if counts else None,
        destination="Isolated rehearsal" if counts else None,
        counts=counts, blockers=problems, next_action=action,
        return_route="Stop both copies. Protect newer work before opening the earlier launcher.",
        synthetic=counts is not None)

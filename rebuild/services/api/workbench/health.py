"""On-demand checks for the paired Workbench owner. Never contact a provider."""
import asyncio
from datetime import datetime, timezone
import os
from shutil import disk_usage
from typing import Literal

from fastapi import Depends, Request
from pydantic import BaseModel

from services.api import db
from .measure import phase, scheduled

# Preserve room for a full import and its staging copy.
RESERVE_MIB = 256


class Service(BaseModel):
    id: str
    label: str
    state: Literal["ready", "unavailable", "unverified", "parked", "disabled", "blocked"]
    detail: str
    action: str | None = None


class Status(BaseModel):
    edition: Literal["workbench"] = "workbench"
    schema_version: Literal[1] = 1
    revision: str = db.GROUP5_MIGRATION
    checked_at: datetime
    free_mib: int | None
    services: list[Service]


def space(root):
    try:
        return disk_usage(root).free // (1024 * 1024)
    except OSError:
        return None


def writable(root):
    return ((space(root) or 0) >= RESERVE_MIB and
            all((root / name).is_dir() and os.access(root / name, os.R_OK | os.W_OK)
                for name in ("staging", "blobs")))


def _local(health, root, backup):
    state = health()
    with phase("free_space"):
        remaining = space(root)
    proof = None
    if backup is not None:
        with phase("proof"):
            proof = backup()
    return state, remaining, proof


def _history(history):
    if history is None:
        return "unverified"
    try:
        with phase("history"):
            return "ready" if history() is True else "unavailable"
    except Exception:
        # Connection errors can contain the private endpoint and username.
        return "unavailable"


def snapshot(health, root, history):
    return _project(*_local(health, root, None), _history(history))


def _project(state, remaining, proof, past):
    available = state.artifacts.ready and remaining is not None and remaining >= RESERVE_MIB
    items = []

    def add(key, label, status, detail, action=None):
        items.append(Service(id=key, label=label, state=status, detail=detail, action=action))

    add("core", "Cases", "ready" if state.database.ready else "unavailable",
        "Case database matches this build." if state.database.ready else "Cannot verify the case database.",
        None if state.database.ready else "Stop and reopen this installation. Preserve both stores.")
    add("history", "History", past,
        "History database responded." if past == "ready" else "History could not be verified.",
        None if past == "ready" else "Retry the check. Do not replace the history store.")
    add("storage", "Local storage", "ready" if available else "blocked",
        "Evidence folders are accessible." if available else "The write reserve or artifact folders are unavailable.",
        None if available else "Check folder access and leave at least 256 MiB free before writing.")
    add("search", "Evidence search", "ready" if available and state.database.ready else "blocked",
        "Exact lookup in the selected case." if available and state.database.ready else "Check cases and storage.")
    if proof is not None and proof.get("verified") is True:
        add("recovery", "Verified backup", "ready", "Independent restore verified at " + proof["verified_at"],
            "Keep the protected archive and Windows account available.")
    else:
        add("recovery", "Verified backup", "unverified", "No verified restoration on record.",
            "Keep this installation and its data together.")
    add("tasks", "Local tasks", "ready" if available and state.database.ready else "blocked",
        "Fixed integrity training only. Check storage before starting a task.")
    add("browser", "Recorded evidence", "ready" if available and state.database.ready else "blocked",
        "Supplied material only. No connected browser check.")
    add("ide", "Project editor", "unverified", "Optional isolated editor for the bundled training file.",
        "Check the pinned local editor image before approving an exercise.")
    add("lab", "Practice lab", "unverified", "The isolated runtime is checked on demand.",
        "Check the pinned local Linux image. No automatic installation.")
    add("ai", "Investigations", "parked", "AI calls are disabled in this edition.")
    add("integrations", "Connections", "disabled", "Manual offline simulations are available. Live sources and deliveries are disabled.")
    add("telemetry", "Telemetry export", "disabled", "No diagnostics are transmitted.")
    return Status(checked_at=datetime.now(timezone.utc), free_mib=remaining, services=items)


def mount(app, engine, root, authenticated, health, history, backup=None):
    @app.get("/api/v1/workbench/status", response_model=Status, operation_id="workbench_status")
    async def status(request: Request, context=Depends(authenticated)):
        # Independent, read-only probes on the existing bounded worker pool.
        # Settle both before propagating a failure or rechecking the owner.
        local, past = await asyncio.gather(
            scheduled("health_queue", _local, health, root, backup),
            scheduled("history_queue", _history, history), return_exceptions=True)
        for result in (local, past):
            if isinstance(result, BaseException):
                raise result
        with phase("status_projection"):
            result = _project(*local, past)
        await scheduled("status_queue", request.state.check_defense_owner)
        return result

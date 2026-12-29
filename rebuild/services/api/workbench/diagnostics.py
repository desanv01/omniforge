"""Local operational counters and one-use release of an exact, bounded JSON snapshot."""
from collections import deque
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import json
import re
import secrets
from shutil import disk_usage
import sys
import threading
import time

from fastapi import APIRouter, Depends, Request, Response
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError
from starlette.concurrency import run_in_threadpool

from services.api import db
from services.api.ai_routes import _contract
from services.api.defense.routes import KEY, body
from services.api.errors import Problem
from . import access, health, release

MAX_BYTES = 16 * 1024
TTL = 90
LIMIT = 10000
MIB = 1 << 20
SAMPLE_MIB = 128
EVENTS = frozenset(("checked", "storage_unknown", "reserve_low", "backup_unverified",
                    "queues_unknown", "cleanup_pending", "preview_prepared", "download_released"))
_HEX = r"^[0-9a-f]{64}$"


class Empty(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class Confirm(Empty):
    nonce: str = Field(pattern=_HEX)
    sha256: str = Field(pattern=_HEX)


class Preview(Confirm):
    content: str = Field(max_length=MAX_BYTES)
    bytes: int = Field(gt=0, le=MAX_BYTES)
    expires_at: str


def _now():
    return datetime.now(timezone.utc)


def _date(value, now):
    # Parse and re-encode, never interpolate a supplied timestamp.
    if type(value) is str and re.fullmatch(
            r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?(?:Z|\+00:00)", value):
        try:
            value = datetime.fromisoformat(value)
        except ValueError:
            return None
    if type(value) is datetime and value.tzinfo == timezone.utc and value <= now:
        return value
    return None


def _backup(backup, now):
    try:
        proof = backup()
        if (type(proof) is dict and proof.get("verified") is True and proof.get("status") == "verified"
                and type(proof.get("sha256")) is str and re.fullmatch(_HEX, proof["sha256"])):
            when = _date(proof["verified_at"], now)
            if when:
                return dict(verified_at=when.isoformat(), age_hours=(now - when) // timedelta(hours=1))
    except Exception:
        pass
    return None


def _storage(root):
    try:
        usage = disk_usage(root)
        if not all(type(n) is int and 0 <= n < 2**63 for n in (usage.free, usage.used)):
            return None
        free = usage.free // MIB
        return dict(free_mib=free, used_mib=usage.used // MIB, reserve_mib=health.RESERVE_MIB,
                    sample_mib=SAMPLE_MIB, remaining_samples=max(0, free - health.RESERVE_MIB) // SAMPLE_MIB)
    except OSError:
        return None


# Only aggregate outstanding actions for current grants. Never select case
# text, receipt payloads, provider diagnostics, file paths or event details.
_QUEUE = text("""
    SELECT count(*) FILTER (WHERE status='planned') AS planned,
           count(*) FILTER (WHERE status IN ('running','starting','cancel_requested')) AS active,
           count(*) FILTER (WHERE status='cleanup_pending') AS cleanup
    FROM (
      SELECT status FROM (
        SELECT status, deadline, grant_id, case_id FROM workbench_tasks
        WHERE owner_id=:owner AND workspace_id=:workspace AND workspace_generation=:generation
        UNION ALL
        SELECT status, deadline, grant_id, case_id FROM workbench_ide_leases
        WHERE owner_id=:owner AND workspace_id=:workspace AND workspace_generation=:generation
        UNION ALL
        SELECT status, deadline, grant_id, case_id FROM review_actions WHERE owner_id=:owner
      ) AS actions JOIN case_grants g ON g.case_id=actions.case_id
          AND g.principal_id=:owner AND g.review_epoch=actions.grant_id
      WHERE status IN ('running','starting','cancel_requested','cleanup_pending')
          OR (status='planned' AND deadline>statement_timestamp())
      LIMIT 10000
    ) AS pending
""")


def _queues(engine, scope):
    try:
        with engine().begin() as conn:
            conn.execute(text("SET LOCAL statement_timeout = '1500ms'"))
            if access.current(conn, scope.owner, lock=True) != scope:
                access.deny()
            row = conn.execute(_QUEUE, dict(owner=scope.owner, workspace=scope.id,
                                            generation=scope.generation)).one()
            counts = (row.planned, row.active, row.cleanup)
            if all(type(n) is int and 0 <= n <= LIMIT for n in counts) and sum(counts) <= LIMIT:
                return dict(planned=row.planned, active=row.active, cleanup=row.cleanup, capped=sum(counts) == LIMIT)
    except SQLAlchemyError:
        pass
    return None


def _sample(engine, root, scope, backup, previous_stop):
    now = _now()
    stop = _date(previous_stop, now)
    return dict(format="workbench-diagnostics-v1", checked_at=now.isoformat(),
                versions=dict(schema=db.GROUP5_MIGRATION, portable=5,
                              python=".".join(str(n) for n in sys.version_info[:3])),
                ai_enabled=False, telemetry_enabled=False,
                last_clean_stop=stop.isoformat() if stop else None,
                resources=dict(cpu_seconds=int(time.process_time()), threads=threading.active_count()),
                storage=_storage(root), backup=_backup(backup, now), queues=_queues(engine, scope))


def _conflict():
    raise Problem(409, "support_preview_required", "conflict", "Review a fresh support preview.")


@dataclass(frozen=True)
class _Ticket:
    nonce_hash: bytes
    operation: bytes
    digest: str
    content: bytes
    issued: datetime
    start: float


class _Desk:
    """One bounded ledger per running installation. No ticket or log on disk."""

    def __init__(self):
        self.lock = threading.Lock()
        self.tickets = {}
        self.events = deque(maxlen=64)

    def _record(self, actor, event):
        if event not in EVENTS:
            raise ValueError("Unknown diagnostic event")
        self.events.append((actor, dict(at=_now().isoformat(), code=event)))

    def report(self, actor, sample):
        with self.lock:
            self._record(actor, "checked")
            if not sample["storage"]:
                self._record(actor, "storage_unknown")
            elif sample["storage"]["free_mib"] < health.RESERVE_MIB:
                self._record(actor, "reserve_low")
            if not sample["backup"]:
                self._record(actor, "backup_unverified")
            if not sample["queues"]:
                self._record(actor, "queues_unknown")
            elif sample["queues"]["cleanup"]:
                self._record(actor, "cleanup_pending")
            recent = [item for who, item in self.events if who == actor][-12:]
            return dict(sample, events=recent)

    @staticmethod
    def _valid(ticket):
        return (0 <= time.monotonic() - ticket.start < TTL
                and timedelta(0) <= _now() - ticket.issued < timedelta(seconds=TTL))

    def preview(self, actor, key, report):
        raw = (json.dumps(report, sort_keys=True, indent=2, allow_nan=False) + "\n").encode("ascii")
        if len(raw) > MAX_BYTES:
            _conflict()
        nonce = secrets.token_hex(32)
        item = _Ticket(sha256(nonce.encode()).digest(), sha256(key.encode()).digest(),
                       sha256(raw).hexdigest(), raw, _now(), time.monotonic())
        with self.lock:
            self.tickets = {a: t for a, t in self.tickets.items() if self._valid(t)}
            if actor not in self.tickets and len(self.tickets) >= 16:
                self.tickets.pop(next(iter(self.tickets)))
            self.tickets[actor] = item
            self._record(actor, "preview_prepared")
        return Preview(content=raw.decode("ascii"), nonce=nonce, sha256=item.digest, bytes=len(raw),
                       expires_at=(item.issued + timedelta(seconds=TTL)).isoformat())

    def consume(self, actor, key, value, verify):
        with self.lock:
            item = self.tickets.get(actor)
            if item is None or not secrets.compare_digest(item.nonce_hash, sha256(value.nonce.encode()).digest()):
                _conflict()
            del self.tickets[actor]
            if (not self._valid(item) or item.operation == sha256(key.encode()).digest()
                    or not secrets.compare_digest(item.digest, value.sha256)):
                _conflict()
        # The final authorization check may block. Burn the approval first,
        # then recheck both clocks after it returns and before release.
        verify()
        with self.lock:
            if not self._valid(item):
                _conflict()
            self._record(actor, "download_released")
        return item.content


def mount(app, engine, root, principal, backup=None, previous_stop=None, comparison=None):
    desk = _Desk()
    router = APIRouter(prefix="/api/v1/workbench", tags=["Workbench operations"])

    def admission(request: Request, context=Depends(principal)):
        if request.scope["query_string"]:
            raise Problem(422, "invalid_request", "validation", "No query parameters are accepted.")
        scope = getattr(request.state, "workspace", None)
        check = getattr(request.state, "check_defense_owner", None)
        bindings = request.headers.getlist("x-omniforge-owner-binding")
        if (not isinstance(scope, access.Scope) or scope.owner != context.principal_id
                or not callable(check) or len(bindings) != 1 or not re.fullmatch(_HEX, bindings[0])):
            access.deny()
        actor = (scope, sha256(bindings[0].encode()).digest())

        def verify():
            access.validate(engine(), scope)
            check()

        verify()
        return actor, verify

    def report(allowed):
        actor, verify = allowed
        sample = _sample(engine, root, actor[0], backup, previous_stop)
        verify()
        return desk.report(actor, sample)

    @router.get("/release", operation_id="workbench_release", response_model=release.ReleaseStatus)
    def release_status(allowed=Depends(admission)):
        actor, verify = allowed
        now = _now()
        result = release.project(_date(previous_stop, now), _backup(backup, now),
                                 _storage(root), comparison, actor[0], getattr(app.state, "release_identity", None))
        verify()
        return result

    @router.get("/diagnostics", operation_id="workbench_diagnostics")
    def diagnostics(allowed=Depends(admission)):
        return report(allowed)

    @router.post("/support-bundle/preview", response_model=Preview,
                 operation_id="workbench_support_preview", openapi_extra=_contract(Empty))
    async def preview(request: Request, key: str = KEY, allowed=Depends(admission)):
        await body(request, Empty, limit=512)

        def prepare():
            data = report(allowed)
            result = desk.preview(allowed[0], key, data)
            allowed[1]()
            return result

        return await run_in_threadpool(prepare)

    @router.post("/support-bundle/download", response_class=Response,
                 operation_id="workbench_support_download", openapi_extra=_contract(Confirm),
                 responses={200: {"content": {"application/json": {"schema": {"type": "object"}}}}})
    async def download(request: Request, key: str = KEY, allowed=Depends(admission)):
        value = await body(request, Confirm, limit=512)

        def release():
            actor, verify = allowed
            verify()
            raw = desk.consume(actor, key, value, verify)
            return Response(raw, media_type="application/json", headers={
                "Cache-Control": "private, no-store",
                "Content-Disposition": 'attachment; filename="workbench-support.json"',
            })

        return await run_in_threadpool(release)

    app.include_router(router)

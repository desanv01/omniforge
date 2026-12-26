"""Manual KEV refresh protocol. Only the in-memory mirror is admitted.

The controller owns the external queue, current grant, artifact publication
and transaction. Build the preview from the same case's saved catalog. After
approval and claim, run perform and validate outside the transaction. Under
the original case revision, recheck running, stage the prepared digest, append
and commit together. Any refusal must roll back the whole publication.
"""
from dataclasses import dataclass, field
from datetime import datetime, timezone
from hashlib import sha256
import json
from time import monotonic
from typing import Literal
from uuid import UUID

from sqlalchemy import text

from . import inbox, intel, lifecycle, store
from .contracts import Origin, Strict
from .engine_inputs import EngineError, digest, encoded, instant_utc
from .lifecycle_models import Draft, NAMES, State, Status


# Candidate only. The artifact, publisher terms, format, update process and
# physical transport must be independently qualified before any live access.
HOST = "raw.githubusercontent.com"
PATH = "/cisagov/kev-data/main/known_exploited_vulnerabilities.json"
TIMEOUT = 20


class Disclosure(Strict):
    publisher: str = "CISA KEV data mirror"
    method: Literal["GET"] = "GET"
    destination: str = "https://" + HOST + PATH
    format: str = "KEV complete catalog JSON"
    max_bytes: int = intel.MAX_BYTES
    max_advisories: int = intel.MAX_ADVISORIES
    timeout_seconds: int = TIMEOUT
    leaving: str = ("A live refresh would disclose a request for this public file and your network "
                    "address to the mirror. No case, search, inventory or credential is sent.")
    retention: str = "Keep verified new originals in this case. Identical bytes reuse the prior catalog."
    cost: str = "One public file request could consume network allowance or service quota."
    qualified: Literal[False] = False
    availability: Literal["unavailable", "simulation_only"] = "unavailable"


class Preview(Strict):
    draft: Draft
    disclosure: Disclosure
    current_id: UUID | None
    current_version: str | None


@dataclass(frozen=True)
class Cursor:
    case_id: UUID
    owner: UUID
    case_revision: int
    current_id: UUID | None
    revision: int | None
    body: bytes | None = field(repr=False)
    original: bytes | None = field(repr=False)


def cursor(log) -> Cursor:
    """Read the contiguous owner-scoped KEV chain and verify its current origin.

    Inventory and review entries cannot select a feed. Keep this private
    cursor outside the public preview and outside all outbound request data.
    """
    rows = log.conn.execute(text("""SELECT id,series_id,revision,parent_id,created_at
        FROM defense_entries WHERE case_id=:case AND owner_id=:owner AND kind='intel_kev'
        ORDER BY revision LIMIT 257 FOR SHARE"""),
        {"case": log.case_id, "owner": log.owner}).mappings().all()
    previous = None
    for row in rows:
        inbox._check_link(row, previous)
        previous = row, None
    if previous is None:
        return Cursor(log.case_id, log.owner, log.case_revision, None, None, None, None)
    row, body = log.read(previous[0]["id"], "intel_kev")
    if (row["title"] != inbox._TITLES["kev"] or row["case_id"] != log.case_id or
            row["owner_id"] != log.owner or body.get("kind") != "kev" or
            encoded(intel.compact(body)) != encoded(body)):
        store.corrupt()
    original = log.origin(inbox._origin(body), limit=intel.MAX_BYTES)
    return Cursor(log.case_id, log.owner, log.case_revision, row["id"], row["revision"],
                  encoded(body), original)


def preview(saved: Cursor, *, scripted=False) -> Preview:
    disclosure = Disclosure(availability="simulation_only" if scripted is True else "unavailable")
    target = disclosure.model_dump(mode="json")
    head = json.loads(saved.body) if saved.body is not None else None
    # The queue's generic origins are capped at 2 MiB. Bind the 25 MiB KEV
    # association through this case-specific head, rechecked at every gate.
    scope = digest(["kev-current-v1", str(saved.case_id), str(saved.owner), store.identifier(saved.current_id),
                    saved.revision, sha256(saved.body).hexdigest() if head else None])
    draft = Draft(action="kev_refresh", case_revision=saved.case_revision,
                  source_revision=1, source_sha256=digest(["kev-public-artifact-v1", HOST, PATH]),
                  dataset_revision=saved.revision, dataset_sha256=scope,
                  # Earlier unavailable previews carried the same disclosure
                  # as simulations. They cannot authorize this new protocol.
                  request_sha256=digest(["kev-get-v2", target, scope]),
                  disclosure_sha256=digest(["kev-disclosure-v1", target]))
    return Preview(draft=draft, disclosure=disclosure, current_id=saved.current_id,
                   current_version=head["source_version"] if head else None)


@dataclass(frozen=True)
class Reply:
    status: int
    body: bytes = field(repr=False)
    content_length: int
    host: str = HOST
    path: str = PATH
    content_type: str = "application/json"
    complete: bool = True
    verified_tls: bool = True
    redirected: bool = False


class ScriptedMirror:
    """One fixture reply. No callable, file, URL or network configuration."""
    __slots__ = ("_reply", "requests")

    def __init__(self, reply: Reply):
        if type(reply) is not Reply:
            raise EngineError("kev_refresh_offline", 409)
        self._reply = reply
        self.requests = []

    def _get(self, host, path, limit):
        if self.requests:
            raise ValueError()
        self.requests.append(("GET", host, path, limit))
        return self._reply


@dataclass(frozen=True)
class Capture:
    operation_id: UUID
    generation: int
    attempt_id: UUID
    draft: Draft
    retrieved_at: str
    sha256: str
    duplicate: bool
    original: bytes = field(repr=False)


@dataclass(frozen=True)
class Prepared:
    capture: Capture = field(repr=False)
    body: bytes = field(repr=False)
    result_sha256: str


def _utc():
    return datetime.now(timezone.utc)


def _response(reply):
    if (type(reply) is not Reply or reply.verified_tls is not True or reply.redirected is not False
            or reply.host != HOST or reply.path != PATH or type(reply.status) is not int):
        raise EngineError("kev_refresh_refused", 409)
    if reply.status == 429:
        raise EngineError("kev_refresh_throttled", 429)
    if reply.status != 200 or reply.content_type not in ("application/json", "text/plain; charset=utf-8"):
        raise EngineError("kev_refresh_failed", 409)
    if (reply.complete is not True or type(reply.body) is not bytes
            or type(reply.content_length) is not int or not reply.body):
        raise EngineError("kev_refresh_incomplete", 409)
    if max(len(reply.body), reply.content_length) > intel.MAX_BYTES:
        raise EngineError("kev_refresh_too_large", 413)
    if len(reply.body) != reply.content_length:
        raise EngineError("kev_refresh_incomplete", 409)
    return reply.body


def _preflight(raw, received, prior):
    """Admit content before the owner allocates any durable association."""
    _, version, released, items = intel._kev(intel._decode(raw))
    if instant_utc(released) > instant_utc(received):
        raise EngineError("intel_clock_conflict")
    if prior is None:
        return False
    if instant_utc(received) < instant_utc(prior["retrieved_at"]):
        raise EngineError("stale_intel", 409)
    if sha256(raw).hexdigest() == prior["origin"]["sha256"]:
        return True
    if (instant_utc(released) < instant_utc(prior["source_at"]) or
            intel._version("kev", version) <= intel._version("kev", prior["source_version"])):
        raise EngineError("stale_intel", 409)
    if len(items.keys() | prior["heads"].keys()) > intel.MAX_ADVISORIES:
        raise EngineError("kev_refresh_too_large", 413)
    return False


def perform(saved: Cursor, approved: Preview, *, claim, current, transport=None,
            now=_utc, clock=monotonic) -> Capture:
    """claim(draft) wins once. current(status) returns the exact live Status.

    Both callbacks must derive the current draft in a fresh authorized
    transaction. A claimed attempt with no confirmed receipt is reconciled
    through lifecycle.fail/recover. Never dispatch from a status lookup.
    """
    if type(transport) is not ScriptedMirror or transport.requests:
        raise EngineError("kev_refresh_offline", 409)
    if type(approved) is not Preview or approved != preview(saved, scripted=True):
        store.stale()
    prior = json.loads(saved.body) if saved.body is not None else None
    if prior is not None:
        intel.replay(saved.original, receipt=prior)
    draft = approved.draft.model_copy(deep=True)
    start = clock()
    running = claim(draft.model_copy(deep=True))
    if (type(running) is not Status or running.draft != draft or running.state != "running"
            or not running.current_session or not running.outstanding or not running.external
            or running.abandoned or running.expires_at is None):
        store.stale()
    running = running.model_copy(deep=True)
    last, last_wall = start, running.updated_at

    def check():
        nonlocal last, last_wall
        observed = current(running.model_copy(deep=True))
        wall = now()
        tick = clock()
        if (type(observed) is not Status or observed != running or not last <= tick < start + TIMEOUT
                or not last_wall <= wall < running.expires_at):
            store.stale()
        last, last_wall = tick, wall
        return store.timestamp(wall)

    check()
    reply = ScriptedMirror._get(transport, HOST, PATH, intel.MAX_BYTES)
    received = check()
    raw = _response(reply)
    duplicate = _preflight(raw, received, prior)
    check()
    return Capture(running.id, running.generation, running.attempt_id, draft, received,
                   sha256(raw).hexdigest(), duplicate, raw)


def validate(saved: Cursor, capture: Capture, origin: Origin | None = None) -> Prepared:
    """Rebuild a complete sealed cursor against the intended evidence pin.

    Only new bytes need a new origin. The controller publishes it in the
    same transaction that will call append, with no early revision bump.
    """
    if (type(capture) is not Capture or capture.draft != preview(saved, scripted=True).draft or
            sha256(capture.original).hexdigest() != capture.sha256):
        store.stale()
    previous = json.loads(saved.body) if saved.body is not None else None
    if capture.duplicate:
        if previous is None or origin is not None or capture.original != saved.original:
            store.stale()
        origin = inbox._origin(previous)
    elif (type(origin) is not Origin or origin.sha256 != capture.sha256 or
          previous and origin.association_id == inbox._origin(previous).association_id):
        store.stale()
    view = intel.snapshot(capture.original, kind="kev", origin=origin.model_dump(mode="json"),
                          retrieved_at=capture.retrieved_at, previous=previous)
    body = intel.compact(view)
    if (body == previous) != capture.duplicate:
        store.stale()
    return Prepared(capture, encoded(body), digest(body))


def append(log, prepared: Prepared) -> UUID:
    """After lifecycle.stage, before lifecycle.commit, in one case write lock."""
    if not log.writable or type(prepared) is not Prepared:
        store.stale()
    capture = prepared.capture
    saved = cursor(log)
    status = lifecycle.status(log, capture.operation_id)
    if (status.draft != capture.draft or status.draft != preview(saved, scripted=True).draft
            or status.attempt_id != capture.attempt_id or status.state != "staged"
            or not status.current_session or status.generation != capture.generation + 1
            or status.result_sha256 != prepared.result_sha256 or status.expires_at is None):
        store.stale()
    started = lifecycle._now(log)
    if not status.updated_at <= started < status.expires_at:
        store.stale()
    body = intel.compact(json.loads(prepared.body))
    if (encoded(body) != prepared.body or digest(body) != status.result_sha256
            or body["kind"] != "kev" or body["origin"]["sha256"] != capture.sha256):
        store.corrupt()
    if capture.duplicate:
        if not saved.current_id or saved.body != prepared.body or saved.original != capture.original:
            store.stale()
        key = saved.current_id
    else:
        if (body["retrieved_at"] != capture.retrieved_at
                or log.origin(inbox._origin(body), limit=intel.MAX_BYTES) != capture.original):
            store.stale()
        # As for saved-file imports, a regressed clock must not put a new
        # snapshot before an existing review that still cites the previous one.
        latest = log.conn.execute(text("""SELECT max(created_at) FROM defense_entries
            WHERE case_id=:case AND owner_id=:owner
            AND kind IN ('intel_kev','intel_inventory','intel_review')"""),
            {"case": log.case_id, "owner": log.owner}).scalar_one()
        previous = log.read(saved.current_id, "intel_kev")[0] if saved.current_id else None
        key = log.append("intel_kev", inbox._TITLES["kev"], body, previous=previous)
        row, stored = log.read(key, "intel_kev")
        if latest is not None and row["created_at"] < latest:
            store.stale()
        if encoded(stored) != prepared.body:
            store.corrupt()
        inbox._check_link(row, (previous, None) if previous else None)
    if not started <= lifecycle._now(log) < status.expires_at:
        store.stale()
    return key


class Activity(Strict):
    availability: Literal["unavailable", "simulation_only"]
    active_id: UUID | None
    active_state: State | None
    last_attempt_id: UUID | None
    last_attempted_at: datetime | None
    last_attempt_state: State | None
    last_success_id: UUID | None
    last_successful_at: datetime | None
    last_entry_id: UUID | None


def activity(log, *, available=False) -> Activity:
    """A claim is an attempt, not proof of delivery. A preview only holds the slot."""
    def latest(phase):
        row = log.conn.execute(text("""SELECT o.id, e.created_at FROM defense_operations o
            JOIN defense_events e ON e.operation_id=o.id
            WHERE o.case_id=:case AND o.owner_id=:owner AND o.action=:action AND e.phase=:phase
            ORDER BY e.created_at DESC,o.id DESC LIMIT 1"""),
            {"case": log.case_id, "owner": log.owner, "action": NAMES["kev_refresh"],
             "phase": phase}).mappings().one_or_none()
        if not row:
            return None, None
        status = lifecycle.status(log, row["id"])
        if status.draft.action != "kev_refresh" or phase == "committed" and status.state != "committed":
            store.corrupt()
        return status, row["created_at"]

    last, attempted = latest("running")
    success, committed = latest("committed")
    held = log.conn.execute(text("""SELECT o.id AS active_id FROM defense_operations o
        WHERE o.case_id=:case AND o.owner_id=:owner AND o.action=:action
          AND (o.state IN ('previewed','awaiting_confirmation','reserved','running','stopping','staged')
            OR (o.state='unknown' AND NOT EXISTS (SELECT 1 FROM defense_events e
                WHERE e.operation_id=o.id AND e.sequence=o.generation AND e.phase='abandoned')))
        LIMIT 2"""), {"case": log.case_id, "owner": log.owner,
                        "action": NAMES["kev_refresh"]}).mappings().all()
    if len(held) > 1:
        store.corrupt()
    active = lifecycle.status(log, held[0]["active_id"]) if held else None
    if active and (active.abandoned or active.draft.action != "kev_refresh"):
        store.corrupt()
    return Activity(availability="simulation_only" if available is True else "unavailable",
                    active_id=active.id if active else None, active_state=active.state if active else None,
                    last_attempt_id=last.id if last else None, last_attempted_at=attempted,
                    last_attempt_state=last.state if last else None,
                    last_success_id=success.id if success else None, last_successful_at=committed,
                    last_entry_id=success.entry_id if success else None)

"""Case-locked queue control, with no runner or transport of its own.

Every mutation needs a fresh Session.transaction(write=True). Let failure escape
the context so the entire transaction rolls back. The server builds a fresh Draft
from trusted current records at each input boundary. A returned Status is never a
grant. Only the caller winning claim, after successful transaction exit including
the session check, can start the single attempt. Recheck with check_running in a
fresh transaction immediately before dispatch and at cooperative checkpoints.
Never dispatch on a replay, lookup, expired approval or uncertain commit.

Run work outside the transaction. Only stage after the worker and external
resources are positively settled. Append a verified immutable result and commit
in ONE transaction, then release via a fresh authorized read. Resolve a lost
acknowledgement by status and release, never a second dispatch. Recovery assumes
ownership of an interrupted worker has been reconciled by the caller. This log
cannot cancel a socket, verify a live provider or detect silent grant changes
between independently authorized transactions.
"""
from datetime import timedelta
import re
from typing import get_args
from uuid import uuid4

from sqlalchemy import bindparam, text

from services.api.errors import Problem
from . import comparisons
from .engine_inputs import MAX_BYTES, digest, encoded
from .lifecycle_models import (EXTERNAL, MAX_EVENTS, NAMES, Approval, Attempt, Draft,
                               Event, Scope, State, Status)
from .store import capacity, corrupt, stale, timestamp, unavailable

TTL = timedelta(seconds=120)
_NAMESPACE = tuple(NAMES.values())
_EXTERNAL = tuple(NAMES[k] for k in sorted(EXTERNAL))


def _wire(model):
    return model.model_dump(mode="json")


def _write(log):
    if not log.writable:
        raise RuntimeError("Write transaction required")


def _now(log):
    return log.conn.execute(text("SELECT clock_timestamp()")).scalar_one()


def _authority(log):
    binding = log.session.binding
    if type(binding) is not str or not re.fullmatch("[0-9a-f]{64}", binding):
        stale()
    return digest(["defense-authority-v1", str(log.case_id), str(log.owner), binding])


def _approval(log, operation_id, scope):
    return digest(["defense-once-v1", str(log.owner), str(log.case_id), str(operation_id),
                   str(scope.attempt_id), scope.authority_pin, _wire(scope.draft),
                   timestamp(scope.issued_at), timestamp(scope.expires_at)])


def comparison_draft(log, comparison_id) -> Draft:
    saved = comparisons.detail(log, comparison_id)
    return Draft(action="comparison", case_revision=log.case_revision,
                 comparison_id=saved.id, comparison_revision=saved.revision,
                 request_sha256=saved.digest, source_sha256=saved.sha256,
                 source_revision=saved.association_revision, origins=tuple(saved.origins()),
                 dataset_revision=saved.library.dataset.revision if saved.library else None,
                 dataset_sha256=saved.result.dataset_sha256)


def _current(log, draft, scope=None):
    if (type(draft) is not Draft or draft.case_revision != log.case_revision
            or scope is not None and draft != scope.draft):
        stale()
    if draft.action == "comparison":
        if comparison_draft(log, draft.comparison_id) != draft:
            stale()
    else:
        # A controller rederives profile, disclosure and credential generation
        # independently. Here we also verify every selected case attachment.
        limit = MAX_BYTES
        for pin in draft.origins:
            limit -= len(log.origin(pin, limit=limit))


def _unpack(log, row):
    if not row or row["action"] not in _NAMESPACE:
        unavailable()
    try:
        raw = bytes(row["scope"])
        scope = Scope.model_validate_json(raw)
    except ValueError:
        scope = None
    if scope is None:
        corrupt()
    draft, state = scope.draft, row["state"]
    if (raw != encoded(_wire(scope)) or row["case_id"] != log.case_id or row["owner_id"] != log.owner
            or row["action"] != NAMES[draft.action] or state not in get_args(State)
            or row["request_digest"] != digest([row["action"], _wire(draft)])
            or not 1 <= row["generation"] <= MAX_EVENTS
            or (state == "committed") != (row["entry_id"] is not None)
            or state in {"previewed", "awaiting_confirmation", "reserved"} and scope.claimed_at is not None
            or state in {"running", "stopping", "staged", "committed", "unknown"} and scope.claimed_at is None
            or state in {"staged", "committed"} and scope.result_sha256 is None
            or scope.abandoned and state != "unknown"):
        corrupt()
    if draft.action in EXTERNAL:
        if (scope.previous or state == "paused" or scope.expires_at is None
                or scope.expires_at - scope.issued_at != TTL
                or state in {"previewed", "awaiting_confirmation", "reserved", "running", "stopping"}
                and scope.result_sha256 is not None
                or state != "previewed" and scope.approval_digest != _approval(log, row["id"], scope)
                or state in {"previewed", "awaiting_confirmation"} and scope.approved_at is not None
                or state in {"reserved", "running", "staged", "stopping", "unknown", "committed"}
                and scope.approved_at is None
                or scope.approved_at and not scope.issued_at <= scope.approved_at < scope.expires_at
                or scope.claimed_at and (scope.approved_at is None or
                                        not scope.approved_at <= scope.claimed_at < scope.expires_at)):
            corrupt()
    elif (scope.approval_digest or scope.approved_at or scope.expires_at
          or state in {"awaiting_confirmation", "unknown"}):
        corrupt()
    return row, scope


def _get(log, operation_id, generation=None, states=()):
    lock = ""
    if states and generation is None:
        stale()
    if generation is not None:
        _write(log)
        lock = " FOR UPDATE"
    row = log.conn.execute(text("""SELECT * FROM defense_operations
        WHERE case_id=:case AND owner_id=:owner AND id=:id""" + lock),
        {"id": operation_id, "case": log.case_id, "owner": log.owner}).mappings().one_or_none()
    row, scope = _unpack(log, row)
    last = log.conn.execute(text("""SELECT sequence,phase FROM defense_events
        WHERE operation_id=:id ORDER BY sequence DESC LIMIT 1"""),
        {"id": operation_id}).mappings().one_or_none()
    if (not last or last["sequence"] != row["generation"]
            or last["phase"] != ("abandoned" if scope.abandoned else row["state"])):
        corrupt()
    if (generation is not None and (type(generation) is not int or generation != row["generation"])
            or states and row["state"] not in states):
        stale()
    return row, scope


def _view(log, row, scope):
    external = scope.draft.action in EXTERNAL
    current = scope.authority_pin == _authority(log)
    return Status(id=row["id"], draft=scope.draft, generation=row["generation"],
                  state=row["state"], attempt_id=scope.attempt_id, entry_id=row["entry_id"],
                  result_sha256=scope.result_sha256, external=external, abandoned=scope.abandoned,
                  outstanding=external and row["state"] in {"running", "stopping", "unknown"}
                  and scope.result_sha256 is None, current_session=current,
                  approval_digest=scope.approval_digest if current and row["state"] == "awaiting_confirmation"
                  else None, expires_at=scope.expires_at, updated_at=row["updated_at"])


def _advance(log, row, scope, state, *, entry_id=None, **changes):
    _write(log)
    generation = row["generation"] + 1
    # Leave room for terminal and uncertain-termination bookkeeping.
    if generation > MAX_EVENTS or state == "reserved" and generation > MAX_EVENTS - 6:
        capacity()
    scope = Scope.model_validate({**scope.model_dump(), **changes})
    args = {"id": row["id"], "owner": log.owner, "case": log.case_id, "action": row["action"],
            "expected": row["generation"], "prior": row["state"], "old_scope": bytes(row["scope"]),
            "state": state, "scope": encoded(_wire(scope)), "entry": entry_id}
    saved = log.conn.execute(text("""UPDATE defense_operations SET state=:state, generation=generation+1,
        scope=:scope, entry_id=:entry, updated_at=clock_timestamp()
        WHERE case_id=:case AND owner_id=:owner AND id=:id AND action=:action
        AND generation=:expected AND state=:prior AND scope=:old_scope RETURNING *"""),
        args).mappings().one_or_none()
    if not saved:
        stale()
    if saved["generation"] != generation or saved["state"] != state or bytes(saved["scope"]) != args["scope"]:
        corrupt()
    log.conn.execute(text("""INSERT INTO defense_events(operation_id,sequence,phase)
        VALUES (:id,:generation,:phase)"""),
        {"id": row["id"], "generation": generation, "phase": "abandoned" if scope.abandoned else state})
    return _view(log, *_unpack(log, saved))


def _exclusive(log, args, external):
    # Session's case FOR UPDATE lock serializes this check and insertion.
    # Same input under different keys cannot create concurrent local attempts.
    # All external profiles in this case share a single outstanding slot.
    query = text("""SELECT o.id FROM defense_operations o
        WHERE o.case_id=:case AND o.action IN :actions
        AND (:external OR o.request_digest=:digest)
        AND (o.state IN ('previewed','awaiting_confirmation','reserved','running','paused','stopping','staged')
            OR (o.state='unknown' AND NOT EXISTS (SELECT 1 FROM defense_events e
                WHERE e.operation_id=o.id AND e.sequence=o.generation AND e.phase='abandoned')))
        LIMIT 1""").bindparams(bindparam("actions", expanding=True))
    occupied = log.conn.execute(query, {**args, "external": external,
        "actions": _EXTERNAL if external else (args["action"],)}).scalar_one_or_none()
    if occupied is not None:
        raise Problem(409, "defense_busy", "conflict", "Reopen the outstanding operation first.")


def preview(log, key, draft: Draft) -> Status:
    _write(log)
    _current(log, draft)
    args, old = log.operation(NAMES[draft.action], key, _wire(draft))
    if old:
        return status(log, old["id"])
    external = draft.action in EXTERNAL
    _exclusive(log, args, external)
    now = _now(log)
    scope = Scope(draft=draft, authority_pin=_authority(log), attempt_id=uuid4(),
                  issued_at=now, expires_at=now + TTL if external else None)
    operation_id = log.finish(args, None, _wire(scope), phase="previewed")
    row, scope = _get(log, operation_id, 1, {"previewed"})
    if external:
        return _advance(log, row, scope, "awaiting_confirmation",
                        approval_digest=_approval(log, operation_id, scope))
    return _view(log, row, scope)


def status(log, operation_id) -> Status:
    """Safe metadata only. To return a result use release and revalidate inputs."""
    return _view(log, *_get(log, operation_id))


def listing(log, limit=50, *, offset=0) -> list[Status]:
    if (type(limit) is not int or not 1 <= limit <= 100
            or type(offset) is not int or not 0 <= offset < 4096):
        stale()
    # An old outstanding read must stay discoverable even after many local jobs.
    rows = log.conn.execute(text("""SELECT * FROM defense_operations o
        WHERE case_id=:case AND owner_id=:owner AND action IN :actions
        ORDER BY (action IN :external AND (state IN ('previewed','awaiting_confirmation',
                  'reserved','running','staged','stopping') OR (state='unknown' AND NOT EXISTS
                  (SELECT 1 FROM defense_events e WHERE e.operation_id=o.id
                   AND e.sequence=o.generation AND e.phase='abandoned')))) DESC,
                  (state IN ('previewed','awaiting_confirmation','reserved','running','paused','stopping','staged')
                   OR (state='unknown' AND NOT EXISTS (SELECT 1 FROM defense_events e
                       WHERE e.operation_id=o.id AND e.sequence=o.generation AND e.phase='abandoned'))) DESC,
                  updated_at DESC,id LIMIT :limit OFFSET :offset""").bindparams(
        bindparam("actions", expanding=True), bindparam("external", expanding=True)),
        {"case": log.case_id, "owner": log.owner, "actions": _NAMESPACE,
         "external": _EXTERNAL, "limit": limit, "offset": offset}).mappings()
    return [_view(log, *_unpack(log, row)) for row in rows]


def history(log, operation_id) -> list[Event]:
    row, scope = _get(log, operation_id)
    rows = log.conn.execute(text("""SELECT sequence,phase,created_at FROM defense_events
        WHERE operation_id=:id AND sequence<=:generation ORDER BY sequence LIMIT 513"""),
        {"id": operation_id, "generation": row["generation"]}).mappings()
    try:
        events = [Event.model_validate(dict(item)) for item in rows]
    except ValueError:
        events = []
    if (len(events) != row["generation"] or any(e.sequence != i for i, e in enumerate(events, 1))
            or events[0].phase != "previewed"
            or events[-1].phase != ("abandoned" if scope.abandoned else row["state"])):
        corrupt()
    return events


def _fresh(log, scope, draft, *, dispatch=False):
    if scope.authority_pin != _authority(log):
        stale()
    _current(log, draft, scope)
    now = _now(log)
    if (now < (scope.claimed_at or scope.approved_at or scope.issued_at)
            or dispatch and scope.expires_at is not None and now >= scope.expires_at):
        stale()
    return now


def reserve(log, operation_id, expected_generation, draft, *, approval: Approval | None = None) -> Status:
    row, scope = _get(log, operation_id, expected_generation, {"previewed", "awaiting_confirmation"})
    now = _fresh(log, scope, draft, dispatch=True)
    external = draft.action in EXTERNAL
    if external:
        if (row["state"] != "awaiting_confirmation" or type(approval) is not Approval
                or approval.confirm is not True or approval.digest != scope.approval_digest):
            raise Problem(409, "defense_approval", "conflict", "Confirm this exact operation preview.")
    elif approval is not None:
        stale()
    return _advance(log, row, scope, "reserved", approved_at=now if external else None)


def claim(log, operation_id, generation, draft) -> Status:
    """The only dispatch transition. A failed or lost acknowledgement never authorizes work."""
    row, scope = _get(log, operation_id, generation, {"reserved"})
    now = _fresh(log, scope, draft, dispatch=True)
    return _advance(log, row, scope, "running", claimed_at=now)


def check_running(log, operation_id, generation, draft) -> Status:
    """Read-only pre-dispatch and cooperative check. Cannot confer dispatch ownership."""
    row, scope = _get(log, operation_id)
    if type(generation) is not int or generation != row["generation"] or row["state"] != "running":
        stale()
    _fresh(log, scope, draft, dispatch=True)
    return _view(log, row, scope)


def stage(log, operation_id, generation, draft, result_sha256) -> Status:
    row, scope = _get(log, operation_id, generation, {"running"})
    _fresh(log, scope, draft)
    if (type(result_sha256) is not str or not re.fullmatch("[a-f0-9]{64}", result_sha256)
            or scope.result_sha256 is not None and scope.result_sha256 != result_sha256):
        stale()
    return _advance(log, row, scope, "staged", result_sha256=result_sha256)


def _verify_entry(log, scope, entry_id):
    if scope.draft.action == "comparison":
        saved = comparisons.detail(log, entry_id)
        if (saved.rerun_of != scope.draft.comparison_id or saved.digest != scope.draft.request_sha256
                or saved.result.dataset_sha256 != scope.draft.dataset_sha256
                or saved.result.result_sha256 != scope.result_sha256):
            corrupt()
    else:
        # Verified external receipt schema and attempt association are owned by
        # the matching connector. Fence the exact canonical body it staged.
        _, body = log.read(entry_id)
        if digest(body) != scope.result_sha256:
            corrupt()


def commit(log, operation_id, generation, draft, entry_id) -> Status:
    row, scope = _get(log, operation_id, generation, {"staged"})
    _fresh(log, scope, draft)
    _verify_entry(log, scope, entry_id)
    return _advance(log, row, scope, "committed", entry_id=entry_id)


def release(log, operation_id, draft) -> Status:
    """Resolve an acknowledgement loss without recomputing or dispatching.

    Read historical committed results under current access and exact fresh
    source pins. No session change can revive a reservation or pending grant.
    """
    row, scope = _get(log, operation_id)
    if row["state"] != "committed":
        stale()
    _current(log, draft, scope)
    _verify_entry(log, scope, row["entry_id"])
    return _view(log, row, scope)


def stop(log, operation_id, generation) -> Status:
    """Fence late completion even from an old session. A running worker must settle."""
    row, scope = _get(log, operation_id, generation,
                      {"previewed", "awaiting_confirmation", "reserved", "paused", "running", "staged"})
    return _advance(log, row, scope, "stopping" if row["state"] == "running" else "canceled")


def pause(log, operation_id, generation) -> Status:
    """Only for local work. Discard any unverified intermediate output."""
    row, scope = _get(log, operation_id, generation, {"reserved", "running", "staged"})
    if scope.draft.action in EXTERNAL:
        stale()
    return _advance(log, row, scope, "paused")


def resume(log, operation_id, generation, draft) -> Status:
    """Restart the pure calculation from the original verified inputs.

    Preserve prior attempts and require the same result seal if already staged.
    A new login may resume local work with a fresh case write grant.
    """
    row, scope = _get(log, operation_id, generation, {"paused"})
    _current(log, draft, scope)
    previous = Attempt.model_validate(scope.model_dump(include=set(Attempt.model_fields)))
    return _advance(log, row, scope, "reserved", authority_pin=_authority(log),
                    previous=(*scope.previous, previous), attempt_id=uuid4(),
                    issued_at=_now(log), claimed_at=None)


def recover(log, operation_id, generation) -> Status:
    """After interruption, fence the old worker; never infer that a send failed."""
    row, scope = _get(log, operation_id, generation,
                      {"previewed", "awaiting_confirmation", "reserved", "running", "staged", "stopping"})
    if scope.draft.action in EXTERNAL:
        state = "unknown" if scope.claimed_at is not None else "stale"
    else:
        state = "canceled" if row["state"] == "stopping" else "paused"
    return _advance(log, row, scope, state)


def fail(log, operation_id, generation, *, reason="failed") -> Status:
    """Fixed pre-dispatch refusal or worker failure. A claimed external send is ambiguous."""
    row, scope = _get(log, operation_id, generation,
                      {"previewed", "awaiting_confirmation", "reserved", "running",
                       "paused", "stopping", "staged"})
    if type(reason) is not str or reason not in {"failed", "stale", "blocked"}:
        stale()
    if scope.draft.action in EXTERNAL and scope.claimed_at is not None:
        reason = "unknown"
    elif row["state"] == "stopping":
        reason = "canceled"
    return _advance(log, row, scope, reason)


def abandon(log, operation_id, generation) -> Status:
    """Explicit owner decision permitting a new preview without asserting termination."""
    row, scope = _get(log, operation_id, generation, {"unknown"})
    if scope.abandoned:
        stale()
    return _advance(log, row, scope, "unknown", abandoned=True)

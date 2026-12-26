"""Request-owned replay of a saved local comparison.

Control POSTs are idempotent, including an execute whose acknowledgement was
lost. The dispatch right lives only in the original request, never in the
operation id or a status read. Each write commits before the next step. If a
worker disappears, the saved attempt can be fenced and paused by recover. A
staged hash alone is not a result. Resume verifies the original inputs and
requires an identical seal. No background task or external transport is used.
"""
from contextlib import ExitStack, contextmanager
from threading import Lock
from typing import Literal
from uuid import UUID

from fastapi import Depends, Path, Request
from pydantic import Field
from starlette.concurrency import run_in_threadpool

from services.api.ai_routes import _contract
from services.api.errors import Problem
from . import audit_trail, comparisons, contracts as wire, engine, lifecycle as queue
from .engine_inputs import encoded
from .lifecycle_models import Event, MAX_EVENTS, Status
from .store import corrupt, stale, unavailable


class Start(wire.Expected):
    comparison_id: UUID
    expected_case_revision: wire.Revision


class Step(wire.Strict):
    step: Literal["reserve", "execute", "pause", "stop", "resume", "recover"]
    expected_generation: wire.Revision


class Operation(wire.Strict):
    status: Status
    events: list[Event] = Field(min_length=1, max_length=MAX_EVENTS)


# Avoid restarting a local calculation while its request is still unwinding.
# The database generation and case lock, not this process-local guard, fence
# commits across processes. Workers only hold immutable inputs between checks.
_owned = set()
_guard = Lock()


@contextmanager
def _own(case_id, operation_id):
    key = case_id, operation_id
    with _guard:
        if key in _owned:
            raise Problem(409, "defense_busy", "conflict", "Wait for the running request to settle.")
        _owned.add(key)
    try:
        yield
    finally:
        with _guard:
            _owned.remove(key)


def listing(session, *, offset=0):
    with session.transaction() as log:
        return queue.listing(log, offset=offset)


def detail(session, operation_id):
    with session.transaction() as log:
        return Operation(status=queue.status(log, operation_id), events=queue.history(log, operation_id))


def _local(log, operation_id):
    status = queue.status(log, operation_id)
    if status.draft.action != "comparison":
        unavailable()
    return status


def result(session, operation_id):
    with session.transaction() as log:
        saved = _local(log, operation_id)
        released = queue.release(log, operation_id, saved.draft)
        return comparisons.detail(log, released.entry_id)


def start(session, key, request: Start):
    with session.transaction(write=True) as log:
        draft = queue.comparison_draft(log, request.comparison_id)
        if (request.expected_revision != draft.comparison_revision
                or request.expected_case_revision != draft.case_revision):
            stale()
        return queue.preview(log, key, draft)


def _capture(log, draft):
    expected = wire.Expected(expected_revision=draft.comparison_revision)
    return comparisons._capture(log, expected, draft.comparison_id)


def _interrupted(log, expected):
    """Settle a late stop only for this worker's own attempt."""
    latest = _local(log, expected.id)
    if latest.attempt_id != expected.attempt_id:
        stale()
    if latest.state == "stopping":
        return queue.recover(log, latest.id, latest.generation)
    if latest.state in {"paused", "canceled"}:
        return latest
    if latest.generation != expected.generation or latest.state != expected.state:
        stale()
    return None


def _replay(session, run):
    with session.transaction(write=True) as log:
        interrupted = _interrupted(log, run)
        if interrupted:
            return interrupted
        captured = _capture(log, run.draft)
        queue.check_running(log, run.id, run.generation, run.draft)
    selection, (original, tuning), labels = captured
    selected = selection.model_dump(mode="json", exclude_none=True)
    # The CPU evaluator owns no database checkout. Cancellation is cooperative
    # at the boundaries of this bounded, deterministic calculation.
    try:
        computed = engine.compare(original, selected["baseline"], selected["candidate"],
                                  options=selected["options"], tuning=tuning, labels=labels)
        wire.Result.model_validate(computed)
        seal = comparisons._content(selection, computed)
    except Exception:
        # Do not capture exception text, source data or a callback traceback.
        computed = None

    with session.transaction(write=True) as log:
        interrupted = _interrupted(log, run)
        if interrupted:
            return interrupted
        if computed is None:
            return queue.fail(log, run.id, run.generation)
        if (seal != run.draft.request_sha256 or run.result_sha256 is not None
                and computed["result_sha256"] != run.result_sha256):
            return queue.fail(log, run.id, run.generation, reason="stale")
        staged = queue.stage(log, run.id, run.generation, run.draft, computed["result_sha256"])

    with session.transaction(write=True) as log:
        interrupted = _interrupted(log, staged)
        if interrupted:
            return interrupted
        if _capture(log, staged.draft) != captured:
            stale()
        prior = log.reveal(selection.sha256, "rerun")
        if tuning is not None:
            log.reveal(selection.tuning_sha256, "tuning")
        body = {"selection": selected, "result": computed, "digest": seal, "prior_exposure": prior}
        audit_trail.pin(log, selection, original, body)
        entry = log.append("comparison", selection.title, body, parent_id=staged.draft.comparison_id)
        queue.commit(log, staged.id, staged.generation, staged.draft, entry)

    # Post-commit acknowledgement can be lost. Always reconcile through the
    # original operation, with no automatic retry or independent second append.
    with session.transaction() as log:
        return queue.release(log, staged.id, staged.draft)


def step(session, key, operation_id, request: Step):
    pin = [str(operation_id), request.model_dump(mode="json")]
    scope = {"target": str(operation_id)}
    with ExitStack() as stack:
        with session.transaction(write=True) as log:
            args, old = log.operation("replay_control", key, pin)
            current = _local(log, operation_id)
            if old:
                if old["state"] != "committed" or bytes(old["scope"]) != encoded(scope):
                    corrupt()
                return current
            generation = request.expected_generation
            if current.generation != generation:
                stale()
            action = request.step
            if action in {"execute", "recover", "resume"}:
                stack.enter_context(_own(log.case_id, operation_id))
            if action == "execute":
                changed = queue.claim(log, operation_id, generation, current.draft)
            elif action == "reserve":
                changed = queue.reserve(log, operation_id, generation, current.draft)
            elif action == "resume":
                changed = queue.resume(log, operation_id, generation, current.draft)
            elif action == "recover":
                changed = queue.recover(log, operation_id, generation)
            elif action == "pause":
                changed = queue.pause(log, operation_id, generation)
            elif action == "stop":
                changed = queue.stop(log, operation_id, generation)
            else:
                stale()
            # Commit acceptance of the control command atomically with its
            # transition. It proves nothing about result availability.
            log.finish(args, None, scope)
        return _replay(session, changed) if action == "execute" else changed


def mount(router, session, body, key_header):
    @router.get("/operations", response_model=list[Status], operation_id="defense_operations")
    def index(s=Depends(session)):
        return listing(s)

    @router.get("/operation-pages/{page}", response_model=list[Status], operation_id="defense_operation_page")
    def page_of_jobs(page: int = Path(ge=1, le=82), s=Depends(session)):
        return listing(s, offset=(page - 1) * 50)

    @router.get("/operations/{operation_id}", response_model=Operation, operation_id="defense_operation")
    def operation(operation_id: UUID, s=Depends(session)):
        return detail(s, operation_id)

    @router.get("/operations/{operation_id}/result", response_model=wire.Comparison,
                operation_id="defense_operation_result")
    def outcome(operation_id: UUID, s=Depends(session)):
        return result(s, operation_id)

    @router.post("/operations", response_model=Status, operation_id="defense_operation_start",
                 openapi_extra=_contract(Start))
    async def begin(request: Request, key: str = key_header, s=Depends(session)):
        return await run_in_threadpool(start, s, key, await body(request, Start, limit=1024))

    @router.post("/operations/{operation_id}/steps", response_model=Status,
                 operation_id="defense_operation_step", openapi_extra=_contract(Step))
    async def advance(operation_id: UUID, request: Request, key: str = key_header, s=Depends(session)):
        return await run_in_threadpool(step, s, key, operation_id, await body(request, Step, limit=1024))

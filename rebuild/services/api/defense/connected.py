"""One approved request in the personal defense workspace.

Only an acknowledged queue claim permits a scripted exchange. No network,
vault or general-purpose transport can be supplied. The application owns
the transactional evidence publisher. Neither status nor archive replay ever
dispatches. Recovery requires the application to have reconciled an absent
worker across processes, in addition to the in-process ownership fence.
"""
from contextlib import ExitStack
from dataclasses import dataclass, field
from hashlib import sha256
from typing import Callable, Literal
from uuid import UUID, uuid4

from pydantic import model_validator
from sqlalchemy import text

from . import inbox, intel, kev_refresh as kev, lifecycle as queue, operations, store
from . import source_connector as source, source_evidence as evidence
from .contracts import Hash, Origin, Revision, Strict
from .engine_inputs import EngineError, digest, encoded
from .inbox_models import SnapshotInfo
from .lifecycle_models import Approval, Status


@dataclass(frozen=True, slots=True)
class Runtime:
    mode: Literal["unavailable", "scripted"] = "unavailable"
    binding: source.Profile | None = field(default=None, repr=False)
    script: source.ScriptedPeer | None = field(default=None, repr=False)
    mirror: kev.ScriptedMirror | None = field(default=None, repr=False)
    publish: Callable[[store.Log, bytes, Origin, str], None] | None = field(default=None, repr=False)

    def __post_init__(self):
        if (type(self.mode) is not str or self.mode not in ("unavailable", "scripted")
                or self.binding is not None and type(self.binding) is not source.Profile
                or self.script is not None and type(self.script) is not source.ScriptedPeer
                or self.mirror is not None and type(self.mirror) is not kev.ScriptedMirror):
            raise EngineError("connected_disabled", 409)


class Start(Strict):
    action: Literal["splunk_check", "splunk_read", "kev_refresh"]
    expected_case_revision: Revision
    read: evidence.Read | None = None

    @model_validator(mode="after")
    def exact_window(self):
        if (self.action == "splunk_read") != (self.read is not None):
            raise ValueError("Only a historical read requires a window")
        return self


class Confirm(Strict):
    expected_generation: Revision
    approval: Approval
    request: Start


class Control(Strict):
    step: Literal["stop", "recover", "abandon"]
    expected_generation: Revision


class Preview(Strict):
    status: Status
    disclosure: source.Disclosure | kev.Disclosure
    available: bool


class SourceSummary(Strict):
    """Historical source identity. Never a queue draft or dispatch authority."""
    action: Literal["splunk_check", "splunk_read"]
    source_sha256: Hash
    source_revision: Revision


def _summary(draft):
    return SourceSummary(action=draft.action, source_sha256=draft.source_sha256,
                         source_revision=draft.source_revision)


class SplunkReceipt(Strict):
    operation_id: UUID
    attempt_id: UUID
    draft: SourceSummary
    observed_at: evidence.Stamp
    identity_sha256: Hash
    evidence: evidence.Evidence | None


class Receipt(Strict):
    status: Status
    snapshot: SnapshotInfo | None
    splunk: SplunkReceipt | None


_TITLES = {"splunk_check": "Splunk identity check", "splunk_read": "Splunk historical read"}


def _profile(runtime):
    # Binding reads private profile metadata only, never the secret itself.
    try:
        value = runtime.binding
        if type(value) is source.Profile:
            return source.Profile.model_validate_json(value.model_dump_json())
    except Exception:
        pass
    raise EngineError("source_unconfigured", 409)


def _available(runtime, action, *, claimed=False):
    # Once the script has been consumed, it still identifies the original
    # claim for settlement. It cannot back another fresh approval.
    if type(runtime) is not Runtime or runtime.mode != "scripted":
        return False
    if action == "kev_refresh":
        return (type(runtime.mirror) is kev.ScriptedMirror and (claimed or not runtime.mirror.requests)
                and callable(runtime.publish))
    return (type(runtime.script) is source.ScriptedPeer and (claimed or not runtime.script.opened)
            and runtime.script.profile == runtime.binding
            and runtime.script.generation == runtime.binding.credential_generation
            and (action == "splunk_check" or callable(runtime.publish)))


def _plan(log, request, runtime, *, claimed=False):
    if request.expected_case_revision != log.case_revision:
        store.stale()
    scripted = _available(runtime, request.action, claimed=claimed)
    if request.action == "kev_refresh":
        saved = kev.cursor(log)
        return saved, kev.preview(saved, scripted=scripted)
    profile = _profile(runtime)
    plan = source.preview(profile, request.read or source.Check(), log.case_revision, queue._now(log),
                          availability="simulation_only" if scripted else "unavailable")
    if plan.draft.action != request.action:
        store.stale()
    return profile, plan


def preview(session, key, request: Start, runtime: Runtime) -> Preview:
    with session.transaction(write=True) as log:
        _, plan = _plan(log, request, runtime)
        status = queue.preview(log, key, plan.draft)
        available = (plan.disclosure.availability == "simulation_only"
                     and status.approval_digest is not None and queue._now(log) < status.expires_at
                     and _available(runtime, request.action))
        return Preview(status=status, disclosure=plan.disclosure, available=available)


def _external(log, operation_id):
    status = queue.status(log, operation_id)
    if not status.external:
        store.unavailable()
    return status


def current(session, operation_id: UUID) -> Status:
    with session.transaction() as log:
        return _external(log, operation_id)


def activity(session, runtime: Runtime) -> kev.Activity:
    with session.transaction() as log:
        return kev.activity(log, available=_available(runtime, "kev_refresh"))


def _command(log, operation_id, key, action, request):
    args, old = log.operation(action, key, [str(operation_id), request.model_dump(mode="json")])
    scope = {"target": str(operation_id)}
    if old and (old["state"] != "committed" or bytes(old["scope"]) != encoded(scope)):
        store.corrupt()
    return _external(log, operation_id), scope, None if old else args


def control(session, key, operation_id: UUID, request: Control) -> Status:
    with ExitStack() as stack:
        with session.transaction(write=True) as log:
            status, scope, args = _command(log, operation_id, key, "connected_control", request)
            if args is None:
                return status
            if request.step != "stop":
                stack.enter_context(operations._own(log.case_id, operation_id))
            change = {"stop": queue.stop, "recover": queue.recover, "abandon": queue.abandon}
            changed = change[request.step](log, operation_id, request.expected_generation)
            log.finish(args, None, scope)
            return changed


def _origin(raw):
    return Origin(association_id=uuid4(), association_revision=1, sha256=sha256(raw).hexdigest())


def _observation(profile, request, capture, pin):
    observed = None
    if request.read:
        if not capture.original or pin is None or capture.response_sha256 != pin.sha256:
            store.corrupt()
        selection = evidence.Supplied(**request.read.model_dump(), origin=pin, source_id=profile.source_id,
                                      format="export", observed_at=capture.observed_at, transport_complete=True)
        observed = evidence.parse_export(capture.original, selection)
    elif capture.original is not None or capture.response_sha256 is not None:
        store.corrupt()
    return SplunkReceipt(operation_id=capture.operation_id, attempt_id=capture.attempt_id,
                         draft=_summary(capture.draft), observed_at=capture.observed_at,
                         identity_sha256=capture.identity_sha256, evidence=observed).model_dump(mode="json")


def _bump_case(log):
    if log.case_revision >= 2147483647:
        store.capacity()
    revision = log.conn.execute(text("""UPDATE cases SET revision=revision+1,updated_at=now()
        WHERE id=:case AND revision=:expected RETURNING revision"""),
        {"case": log.case_id, "expected": log.case_revision}).scalar_one_or_none()
    if revision != log.case_revision + 1:
        store.stale()


def _dispatch(session, runtime, request, reserved, saved, approved):
    """Never hold the case lock during the transport, evaluation or parsing."""
    def fresh(log):
        _, plan = _plan(log, request, runtime, claimed=True)
        if plan != approved:
            store.stale()
        return plan.draft

    def claim(draft):
        if draft != reserved.draft:
            store.stale()
        with session.transaction(write=True) as log:
            return queue.claim(log, reserved.id, reserved.generation, fresh(log))

    def check(log):
        return queue.check_running(log, reserved.id, reserved.generation + 1, fresh(log))

    def running(expected):
        # Sending is a write-authorized operation even when this checkpoint
        # does not itself modify any rows. A downgraded grant must stop it.
        with session.transaction(write=True) as log:
            observed = check(log)
            if observed != expected:
                store.stale()
            return observed

    action = request.action
    if action == "kev_refresh":
        capture = kev.perform(saved, approved, claim=claim, current=running, transport=runtime.mirror)
        pin = None if capture.duplicate else _origin(capture.original)
        prepared = kev.validate(saved, capture, origin=pin)
        seal = prepared.result_sha256
        name = "cisa-kev.json"
    else:
        capture = source.perform(saved, request.read or source.Check(), approved, claim=claim,
                                 current=running, script=runtime.script)
        pin = _origin(capture.original) if request.read else None
        body = _observation(saved, request, capture, pin)
        seal = digest(body)
        name = "splunk-audit.jsonl" if request.read and request.read.channel == "audit" else "splunk-alert.jsonl"
    if (capture.operation_id != reserved.id or capture.attempt_id != reserved.attempt_id
            or capture.draft != reserved.draft):
        store.stale()

    with session.transaction(write=True) as log:
        live = check(log)
        if pin is not None:
            runtime.publish(log, capture.original, pin.model_copy(deep=True), name)
            if action == "splunk_read" and log.origin(pin, limit=evidence.MAX_BYTES) != capture.original:
                store.corrupt()
            # The publication is provisional. It must not bump the case or
            # replace the approved cursor, profile, session or queue entry.
            if check(log) != live:
                store.stale()
        staged = queue.stage(log, live.id, live.generation, live.draft, seal)
        if action == "kev_refresh":
            entry_id = kev.append(log, prepared)
        else:
            entry_id = log.append(action, _TITLES[action], body)
            # Re-derive the entire script binding, including generation.
            if fresh(log) != live.draft:
                store.stale()
        done = queue.commit(log, staged.id, staged.generation, staged.draft, entry_id)
        if pin is not None:
            _bump_case(log)
        if not live.updated_at <= staged.updated_at <= done.updated_at <= queue._now(log) < live.expires_at:
            store.stale()


def _unconfirmed(session, reserved):
    """A lost acknowledgement can already have committed. Never retry a send."""
    with session.transaction(write=True) as log:
        latest = _external(log, reserved.id)
        if latest.attempt_id != reserved.attempt_id or latest.draft != reserved.draft:
            store.stale()
        if latest.state in {"reserved", "running", "stopping", "staged"}:
            return queue.fail(log, latest.id, latest.generation)
        return latest


def approve(session, key, operation_id: UUID, request: Confirm, runtime: Runtime) -> Status:
    with ExitStack() as stack:
        with session.transaction(write=True) as log:
            status, scope, args = _command(log, operation_id, key, "connected_approval", request)
            if args is None:
                return status
            if status.state != "awaiting_confirmation":
                # A retry with a fresh key is also just a status lookup.
                # Bind that key without reserving, claiming or sending.
                log.finish(args, None, scope)
                return status
            start = request.request
            saved, approved = _plan(log, start, runtime)
            if approved.draft != status.draft:
                store.stale()
            if approved.disclosure.availability != "simulation_only" or not _available(runtime, start.action):
                raise EngineError("connected_disabled", 409)
            stack.enter_context(operations._own(log.case_id, operation_id))
            reserved = queue.reserve(log, operation_id, request.expected_generation,
                                     approved.draft, approval=request.approval)
            log.finish(args, None, scope)
        try:
            _dispatch(session, runtime, start, reserved, saved, approved)
        except Exception:
            # Never retain port diagnostics. Process control and interruptions
            # escape, leaving the durable reservation or claim for recovery.
            pass
        else:
            return current(session, operation_id)
        return _unconfirmed(session, reserved)


def validate_entry(row, body, read_origin: Callable[[Origin], bytes]) -> SplunkReceipt:
    """Replay an already case-scoped, seal-checked entry without a live profile.

    The private profile, TLS peer and approval are historical assertions.
    The original digest, selected window, event metadata and exact locators
    are independently reproducible from the retained association.
    """
    try:
        receipt = SplunkReceipt.model_validate_json(encoded(body))
        draft = receipt.draft
        when = evidence.instant(receipt.observed_at)
        if (row["kind"] != draft.action or row["title"] != _TITLES[draft.action]
                or row["id"] != row["series_id"] or row["parent_id"] is not None or row["revision"] != 1
                or not receipt.operation_id.int or not receipt.attempt_id.int
                or encoded(receipt.model_dump(mode="json")) != encoded(body)):
            raise ValueError()
        if draft.action == "splunk_check":
            if receipt.evidence is not None:
                raise ValueError()
        else:
            selected = receipt.evidence.selection
            if (receipt.evidence.size <= 0 or selected.format != "export" or not selected.transport_complete
                    or selected.observed_at != receipt.observed_at or selected.origin.association_revision != 1
                    or evidence.instant(selected.start).year < 1970 or evidence.instant(selected.end) > when
                    or evidence.parse_export(read_origin(selected.origin), selected) != receipt.evidence):
                raise ValueError()
        return receipt
    except Exception:
        pass
    store.corrupt()


def _saved(log, operation_id):
    status = _external(log, operation_id)
    if status.state != "committed":
        store.stale()
    action = status.draft.action
    kind = "intel_kev" if action == "kev_refresh" else action
    row, body = log.read(status.entry_id, kind)
    if digest(body) != status.result_sha256:
        store.corrupt()
    return status, row, body


def result(session, operation_id: UUID) -> Receipt:
    # Publication may have advanced the case. Check the historical attempt
    # under today's grant, replay outside the lock, then reauthorize release.
    with session.transaction() as log:
        status, row, body = _saved(log, operation_id)
        scope = log.case_id, log.owner, log.case_revision
        pin, limit = None, evidence.MAX_BYTES
        if row["kind"] == "intel_kev":
            if row["title"] != inbox._TITLES["kev"] or body.get("kind") != "kev":
                store.corrupt()
            pin, limit = inbox._origin(body), intel.MAX_BYTES
        elif row["kind"] == "splunk_read":
            try:
                pin = Origin.model_validate_json(encoded(body["evidence"]["selection"]["origin"]))
            except (KeyError, ValueError, TypeError):
                pass
            if pin is None:
                store.corrupt()
        raw = log.origin(pin, limit=limit) if pin else None

    saved = None
    if row["kind"] == "intel_kev":
        intel.replay(raw, receipt=body)
    else:
        saved = validate_entry(row, body, lambda requested: raw if requested == pin else None)
        if (saved.operation_id != status.id or saved.attempt_id != status.attempt_id
                or saved.draft != _summary(status.draft)):
            store.corrupt()

    with session.transaction() as log:
        latest, entry, _ = _saved(log, operation_id)
        if (scope != (log.case_id, log.owner, log.case_revision) or status != latest
                or row["digest"] != entry["digest"] or pin and log.origin(pin, limit=limit) != raw):
            store.stale()
        snapshot = inbox._info((row, body), queue._now(log)) if saved is None else None
        return Receipt(status=status, snapshot=snapshot, splunk=saved)

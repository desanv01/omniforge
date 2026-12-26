"""One fixed Workbench integrity exercise. Local authority never travels in a receipt."""
from datetime import timedelta, timezone
import json
import re
import threading
from uuid import UUID, uuid4

from sqlalchemy import text

from services.api import db
from services.api.errors import Problem
from . import access, tasks_runtime as runtime

DDL = """CREATE TABLE workbench_tasks (
    id uuid PRIMARY KEY,
    workspace_id uuid NOT NULL REFERENCES workbench_spaces(id),
    owner_id uuid NOT NULL REFERENCES principals(id),
    case_id uuid NOT NULL REFERENCES cases(id),
    workspace_generation uuid NOT NULL, grant_id uuid NOT NULL,
    case_revision integer NOT NULL CHECK (case_revision > 0),
    generation integer NOT NULL CHECK (generation >= 0),
    binding char(64) NOT NULL, approval_digest char(64) NOT NULL,
    profile text NOT NULL CHECK (profile IN ('local','lab','simulated')),
    status text NOT NULL CHECK (status IN ('planned','running','cancel_requested',
        'cleanup_pending','canceled','expired','interrupted','failed','completed')),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    deadline timestamptz, lease_id uuid UNIQUE,
    events jsonb NOT NULL CHECK (jsonb_typeof(events)='array'),
    operations jsonb NOT NULL CHECK (jsonb_typeof(operations)='object')
)"""

_ACTIVE = ("running", "cancel_requested", "cleanup_pending")
_RUN = threading.Lock()
_PIN = re.compile("[a-f0-9]{64}")
_FIELDS = {"preview": {"profile", "expected_revision", "expected_generation"},
           "start": {"id", "approval_digest"}, "status": set(),
           "cancel": {"id"}, "reconcile": {"id"}}


def validator(record, prior, package, defense, review):
    """A restored receipt records a past result. It never creates an executable job."""
    data = record["data"]
    identity = UUID(record["id"])
    if (record["kind"] != "task_receipt" or record["references"] != [] or not identity.int
            or type(data) is not dict or type(data.get("profile")) is not str or data["profile"] not in runtime.PROFILES
            or type(data.get("bytes")) is not int or data.get("settled") is not True
            or data != runtime.receipt(identity, data["profile"])):
        raise ValueError("Invalid integrity exercise receipt")


def _require(ok):
    if not ok:
        raise Problem(422, "invalid_task", "validation", "Use the fixed integrity exercise.")


def _current(ok):
    if not ok:
        raise Problem(409, "task_changed", "conflict", "Check the task status and current case before retrying.")


def _arguments(binding, key, action, payload, task_id):
    _require(type(binding) is str and _PIN.fullmatch(binding) and type(action) is str
             and action in _FIELDS and type(payload) is dict and payload.keys() == _FIELDS[action])
    if action == "status":
        _require(type(task_id) is UUID and task_id.int and key is None)
        return task_id, None, None
    _require(type(key) is str and re.fullmatch("[!-~]{1,128}", key))
    if action == "preview":
        _require(task_id is None and type(payload["profile"]) is str and payload["profile"] in runtime.PROFILES
                 and type(payload["expected_revision"]) is int and 1 <= payload["expected_revision"] <= 2147483646
                 and type(payload["expected_generation"]) is int and 0 <= payload["expected_generation"] < 2147483646)
    else:
        try:
            identity = UUID(payload["id"]) if type(payload["id"]) is str else None
        except ValueError:
            identity = None
        _require(identity and identity.int and str(identity) == payload["id"]
                 and (task_id is None or task_id == identity))
        task_id = identity
        if action == "start":
            _require(type(payload["approval_digest"]) is str and _PIN.fullmatch(payload["approval_digest"]))
    return task_id, db.digest(["workbench-task", key]), db.digest([action, payload])


def _preview(row):
    manifest = runtime.MANIFEST
    return dict(objective="Compare the training bytes with their expected SHA-256.",
                owner_id=str(row["owner_id"]), case_id=str(row["case_id"]), workspace_id=str(row["workspace_id"]),
                capability=manifest.tool_id, version=manifest.tool_revision, input=runtime.INPUT.decode(),
                bytes=len(runtime.INPUT), sha256=runtime.SHA, destination=runtime.PROFILES[row["profile"]],
                permissions=["read_training_bytes", "append_integrity_receipt"]
                + (["create_and_remove_isolated_container"] if row["profile"] == "lab" else []),
                limits=dict(seconds=runtime.SECONDS, memory_bytes=manifest.limits.memory_bytes,
                            output_bytes=manifest.limits.output_bytes),
                cost="No paid service", retention="Keep the receipt with this case. Discard runtime output.",
                output="One integrity receipt after verified settlement.")


def _seal(row):
    return db.digest(["task-approval-v1", _preview(row), runtime.MANIFEST.manifest_sha256,
                      runtime.IMAGE, str(row["id"]), str(row["workspace_generation"]), str(row["grant_id"]),
                      row["binding"], row["case_revision"], row["generation"],
                      row["deadline"].astimezone(timezone.utc).isoformat()])


def _view(row, binding, now):
    state = row["status"]
    if state == "planned" and now >= row["deadline"]:
        state = "expired"
    active = state == "planned" and row["binding"] == binding and row["approval_digest"] == _seal(row)
    return dict(id=str(row["id"]), profile=row["profile"], status=state,
                events=row["events"] + (["expired"] if state != row["status"] else []), preview=_preview(row),
                approval_digest=row["approval_digest"] if active else None,
                expires_at=row["deadline"].isoformat() if row["deadline"] and state != "expired" else None,
                result=runtime.receipt(row["id"], row["profile"]) if state == "completed" else None)


class _Store:
    """Use the caller's case/grant lock. Never hold a SQL transaction around container I/O."""

    def __init__(self, links):
        self.links = links
        self.scope = access.current(links.conn, links.owner_id, lock=True)

    def sql(self, statement, **params):
        return self.links.conn.execute(text(statement), {**self.links.scope, **params})

    def now(self):
        return self.sql("SELECT clock_timestamp()").scalar_one().astimezone(timezone.utc)

    def generation(self):
        return self.sql("""SELECT COALESCE(max(generation),0) FROM workbench_records
            WHERE case_id=:case""").scalar_one()

    def previous(self, operation, fingerprint):
        record = self.sql("""SELECT * FROM workbench_tasks WHERE owner_id=:owner AND case_id=:case
            AND jsonb_exists(operations,:op)""", op=operation).mappings().one_or_none()
        if record is not None:
            _current(record["operations"][operation] == fingerprint)
            return dict(record)

    def fetch(self, identity):
        row = self.sql("""SELECT * FROM workbench_tasks WHERE owner_id=:owner AND case_id=:case
            AND id=:id""", id=identity).mappings().one_or_none()
        if row is None:
            raise Problem(404, "task_unavailable", "not_found", "Task unavailable in this case.")
        return dict(row)

    def authorized(self, row):
        return (row["workspace_id"] == self.scope.id and row["workspace_generation"] == self.scope.generation
                and row["owner_id"] == self.scope.owner and row["case_id"] == self.links.case_id
                and row["grant_id"] == self.links.access_revision)

    def matches(self, row):
        return (self.authorized(row) and row["case_revision"] == self.links.revision
                and row["generation"] == self.generation())

    def view(self, row, binding):
        result = _view(row, binding, self.now())
        if result["status"] == "completed":
            saved = self.sql("""SELECT entry FROM workbench_records WHERE case_id=:case
                AND owner_id=:owner AND workspace_id=:space AND id=:id AND generation=:seq""",
                space=self.scope.id, id=row["id"], seq=row["generation"] + 1).scalar_one_or_none()
            _current(type(saved) is dict and saved.get("id") == str(row["id"])
                     and saved.get("kind") == "task_receipt" and saved.get("case_revision") == row["case_revision"]
                     and saved.get("generation") == row["generation"] + 1 and saved.get("references") == []
                     and db.digest(saved.get("data")) == db.digest(result["result"]))
        return result

    def reserve(self, request, binding, operation, fingerprint):
        _current(self.links.revision == request["expected_revision"]
                 and self.generation() == request["expected_generation"])
        _current(self.sql("SELECT count(*) FROM workbench_tasks WHERE case_id=:case").scalar_one() < 4096)
        row = dict(id=uuid4(), case_id=self.links.case_id, owner_id=self.links.owner_id,
                   workspace_id=self.scope.id, workspace_generation=self.scope.generation,
                   grant_id=self.links.access_revision, case_revision=self.links.revision,
                   generation=request["expected_generation"], binding=binding, profile=request["profile"],
                   deadline=self.now() + timedelta(minutes=5), lease_id=None, status="planned",
                   events=["planned"], operations={operation: fingerprint})
        row["approval_digest"] = _seal(row)
        self.sql("""INSERT INTO workbench_tasks(id,workspace_id,owner_id,case_id,workspace_generation,
            grant_id,case_revision,generation,binding,approval_digest,profile,status,deadline,events,operations)
            VALUES (:id,:workspace_id,:owner,:case,:workspace_generation,:grant_id,:case_revision,:generation,
            :binding,:approval_digest,:profile,:status,:deadline,CAST(:events AS jsonb),CAST(:operations AS jsonb))""",
            **self._params(row))
        return row

    @staticmethod
    def _params(row):
        return {**row, "events": json.dumps(row["events"]), "operations": json.dumps(row["operations"])}

    def save(self, row, status, *events):
        row["events"].extend([*events, status])
        row["status"] = status
        if status not in _ACTIVE:
            row["deadline"] = None
        _current(self.sql("""UPDATE workbench_tasks SET status=:status, lease_id=:lease_id, deadline=:deadline,
            events=CAST(:events AS jsonb), operations=CAST(:operations AS jsonb)
            WHERE id=:id AND case_id=:case AND owner_id=:owner""", **self._params(row)).rowcount == 1)

    def lease(self, row):
        db.lock(self.links.conn, "workbench:fixed-exercise")
        _current(not self.sql("""SELECT EXISTS (SELECT FROM workbench_tasks
            WHERE status IN ('running','cancel_requested','cleanup_pending'))""").scalar_one())
        now = self.now()
        _current(now < row["deadline"])
        row.update(lease_id=uuid4(), deadline=now + timedelta(seconds=runtime.SECONDS))
        self.save(row, "running", "registered", "leased")


def _finish(store, row, outcome, publish, operation, request):
    _current(row["status"] in ("running", "cancel_requested"))
    now = store.now()
    if outcome == "cleanup_pending":
        store.save(row, "cleanup_pending", "settlement_unknown")
        return
    if row["status"] == "cancel_requested":
        outcome = "canceled"
    elif now >= row["deadline"]:
        outcome = "expired"
    elif not store.matches(row):
        outcome = "interrupted"
    if outcome == "completed":
        data = runtime.receipt(row["id"], row["profile"])
        entry = dict(id=str(row["id"]), generation=row["generation"] + 1, case_revision=row["case_revision"],
                     kind="task_receipt", references=[], created_at=now.isoformat(), data=data)
        publish(store.links, entry, operation, request)
        # Expiry during publication must roll the entire transaction back.
        _current(store.now() < row["deadline"])
    _current(outcome in ("completed", "expired", "interrupted", "failed", "canceled"))
    store.save(row, outcome, "settled")


def _run(transaction, binding, row, operation, fingerprint, publish):
    def stopped():
        try:
            with transaction() as links:
                store = _Store(links)
                current = store.fetch(row["id"])
                return (current["lease_id"] != row["lease_id"] or current["status"] != "running"
                        or current["binding"] != binding or not store.matches(current)
                        or store.now() >= current["deadline"])
        except Exception:
            return True

    outcome = runtime.run(row["profile"], row["lease_id"], stopped)
    with transaction(write=True) as links:
        store = _Store(links)
        current = store.fetch(row["id"])
        _current(current["lease_id"] == row["lease_id"] and current["binding"] == binding
                 and store.authorized(current))
        _finish(store, current, outcome, publish, operation, fingerprint)
        return store.view(current, binding)


def _reconcile(transaction, binding, row, operation, fingerprint):
    clean = runtime.reconcile(row["profile"], row["lease_id"])
    with transaction(write=True) as links:
        store = _Store(links)
        current = store.fetch(row["id"])
        _current(current["lease_id"] == row["lease_id"] and current["status"] in _ACTIVE)
        if clean:
            current["operations"][operation] = fingerprint
            status = "canceled" if current["status"] == "cancel_requested" else "interrupted"
            store.save(current, status, "settled")
        elif current["status"] != "cleanup_pending":
            store.save(current, "cleanup_pending")
        return store.view(current, binding)


def execute(transaction, binding, key, action, payload, *, task_id=None, publish=None):
    """transaction(write=True) locks the current owner, case, and write grant and checks the session."""
    identity, operation, fingerprint = _arguments(binding, key, action, payload, task_id)
    with transaction(write=action != "status") as links:
        store = _Store(links)
        if operation and (prior := store.previous(operation, fingerprint)) is not None:
            _current(store.authorized(prior))
            return store.view(prior, binding)
        if action == "preview":
            row = store.reserve(payload, binding, operation, fingerprint)
            return store.view(row, binding)
        row = store.fetch(identity)
        # A fresh owner session can settle an abandoned runtime on the same
        # case but cannot claim its output or reuse the original approval.
        if action != "reconcile":
            _current(store.authorized(row))
        if action == "status":
            return store.view(row, binding)
        if action == "reconcile":
            _current(row["status"] in _ACTIVE and store.now() >= row["deadline"])
        elif action == "cancel":
            _current(row["status"] in ("planned", "running"))
            row["operations"][operation] = fingerprint
            state = "cancel_requested" if row["status"] == "running" else "canceled"
            store.save(row, state)
            return store.view(row, binding)
        else:
            _require(callable(publish))
            _current(row["status"] == "planned" and row["binding"] == binding and store.matches(row)
                     and payload["approval_digest"] == row["approval_digest"] == _seal(row))
            row["operations"][operation] = fingerprint
            store.lease(row)
    # Durable lease before dispatch. If either process dies, a fresh caller
    # must reconcile the exact lease. No timeout authorizes another dispatch.
    _current(_RUN.acquire(blocking=False))
    try:
        if action == "reconcile":
            return _reconcile(transaction, binding, row, operation, fingerprint)
        return _run(transaction, binding, row, operation, fingerprint, publish)
    finally:
        _RUN.release()

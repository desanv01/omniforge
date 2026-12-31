"""One expiring local editor. Transport credentials never enter the journal."""
from datetime import timedelta, timezone
import json
import re
import threading
from uuid import UUID, uuid4

from sqlalchemy import text

from infra.ide import workbench as runtime
from services.api import db
from services.api.errors import Problem
from . import access, ide_change as change, journal

DDL = """CREATE TABLE workbench_ide_leases (
    id uuid PRIMARY KEY,
    workspace_id uuid NOT NULL REFERENCES workbench_spaces(id),
    owner_id uuid NOT NULL REFERENCES principals(id),
    case_id uuid NOT NULL REFERENCES cases(id),
    workspace_generation uuid NOT NULL, grant_id uuid NOT NULL,
    case_revision integer NOT NULL CHECK (case_revision > 0),
    generation integer NOT NULL CHECK (generation >= 0),
    binding char(64) NOT NULL, approval_digest char(64) NOT NULL,
    source jsonb NOT NULL CHECK (jsonb_typeof(source)='object'),
    deadline timestamptz NOT NULL,
    status text NOT NULL CHECK (status IN ('planned','starting','running','cleanup_pending',
        'expired','closed','failed','interrupted','published')),
    preview_sha256 char(64), copy_id uuid,
    operations jsonb NOT NULL CHECK (jsonb_typeof(operations)='object')
)"""

_FIELDS = {
    "preview": {"expected_revision", "expected_generation", "snapshot_id", "member_id"},
    "start": {"id", "approval_digest"}, "status": set(), "changes": {"id"},
    "publish": {"id", "preview_sha256"}, "close": {"id"}, "reconcile": {"id"},
}
_ACTIVE = ("starting", "running", "cleanup_pending")
_CONSENT_MARGIN = timedelta(seconds=runtime.SECONDS - 180)
_LOCK = threading.Lock()
_PIN = re.compile("[0-9a-f]{64}")


def validator(record, prior, package, defense, review):
    try:
        change.verify_receipt(record, package, review, runtime.ENGINE)
        if any(previous["kind"] == "ide_receipt" and previous["data"]["copy_id"] == record["data"]["copy_id"]
               for previous in prior.values()):
            raise ValueError("Duplicate copy")
    except (TypeError, ValueError, AttributeError, KeyError, IndexError):
        raise ValueError("Invalid IDE receipt.") from None


VALIDATORS = {"ide_receipt": validator}


def _require(ok):
    if not ok:
        raise Problem(422, "invalid_ide", "validation", "Use the fixed training exercise and the current lease.")


def _uuid(value):
    try:
        result = UUID(value) if type(value) is str else None
    except ValueError:
        result = None
    _require(result and result.int and str(result) == value)
    return result


def _arguments(binding, key, action, payload, lease_id):
    _require(type(binding) is str and _PIN.fullmatch(binding) and type(action) is str
             and action in _FIELDS and type(payload) is dict)
    fields = _FIELDS[action]
    if action in ("close", "reconcile") and "expected_status" in payload:
        fields = fields | {"expected_status", "expected_generation"}
        _require(payload["expected_status"] in ("planned", *_ACTIVE)
                 and type(payload.get("expected_generation")) is int
                 and 0 <= payload["expected_generation"] <= 2147483647)
    _require(payload.keys() == fields)
    if action == "status":
        _require(key is None and type(lease_id) is UUID and lease_id.int)
        return lease_id, None, None
    _require(type(key) is str and re.fullmatch("[!-~]{1,128}", key))
    if action == "preview":
        _require(lease_id is None and type(payload["expected_revision"]) is int
                 and 1 <= payload["expected_revision"] <= 2147483646
                 and type(payload["expected_generation"]) is int
                 and 0 <= payload["expected_generation"] < 2147483646)
        _uuid(payload["snapshot_id"])
        _uuid(payload["member_id"])
    else:
        identity = _uuid(payload["id"])
        _require(lease_id is None or lease_id == identity)
        lease_id = identity
        for field in ("approval_digest", "preview_sha256"):
            if field in payload:
                _require(type(payload[field]) is str and _PIN.fullmatch(payload[field]))
    return lease_id, db.digest(["workbench-ide", key]), db.digest([action, payload])


def _preview(row):
    return dict(source=row["source"], engine=runtime.ENGINE, image=runtime.IMAGE,
                workspace_id=str(row["workspace_id"]), owner_id=str(row["owner_id"]),
                case_id=str(row["case_id"]), text=change.BASE.decode(), extensions=[],
                seconds=runtime.SECONDS, permissions=["open_training", "edit_line_two", "preview_copy"],
                restrictions="Offline guest. No terminal, tasks, extensions or debugging. No host files.",
                retention="Discard the guest on close. Only a separately approved Review copy persists.")


def _seal(row):
    return db.digest(["ide-approval-v1", _preview(row), str(row["id"]), str(row["workspace_generation"]),
                      str(row["grant_id"]), row["case_revision"], row["generation"], row["binding"],
                      row["deadline"].astimezone(timezone.utc).isoformat()])


class _Store:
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

    def fetch(self, identity):
        row = self.sql("""SELECT * FROM workbench_ide_leases WHERE owner_id=:owner
            AND case_id=:case AND id=:id""", id=identity).mappings().one_or_none()
        if row is None:
            raise Problem(404, "ide_unavailable", "not_found", "Lease unavailable in this case.")
        return dict(row)

    def previous(self, op, fingerprint):
        prior = self.sql("""SELECT * FROM workbench_ide_leases WHERE owner_id=:owner AND case_id=:case
            AND jsonb_exists(operations,:op)""", op=op).mappings().one_or_none()
        if prior is not None:
            change.check(prior["operations"][op] == fingerprint)
            return dict(prior)

    def authorize(self, row):
        change.check(row["workspace_id"] == self.scope.id and row["workspace_generation"] == self.scope.generation
                     and row["owner_id"] == self.scope.owner and row["case_id"] == self.links.case_id
                     and row["grant_id"] == self.links.access_revision)

    def current(self, row, binding, *states, source=True):
        self.authorize(row)
        change.check(row["binding"] == binding and row["status"] in states and row["deadline"] > self.now()
                     and row["approval_digest"] == _seal(row) and row["case_revision"] == self.links.revision
                     and row["generation"] == self.generation())
        item = row["source"]
        if source:
            change.check(change.project(self.links, item["snapshot_id"], item["member_id"]) == item)
        else:
            from services.api.review.journal import Journal
            change.check(Journal(self.links).version == item["version"])

    def view(self, row, binding):
        status = row["status"]
        if status == "published":
            change.check(row["copy_id"] is not None)
            saved = journal.receipt_data(self.links, row, "ide_receipt")
            expected = change.saved_receipt(self.links, row["source"], str(row["copy_id"]), runtime.ENGINE)
            change.check(db.digest(saved) == db.digest(expected))
        expires = row["deadline"] - _CONSENT_MARGIN if status == "planned" else row["deadline"]
        if status == "planned" and self.now() >= expires:
            status = "expired"
        active = status == "planned" and row["binding"] == binding and row["approval_digest"] == _seal(row)
        return dict(id=str(row["id"]), status=status, preview=_preview(row),
                    approval_digest=row["approval_digest"] if active else None,
                    expires_at=expires.isoformat(), copy_id=str(row["copy_id"]) if row["copy_id"] else None,
                    changes=None, launch=None)

    def reserve(self, payload, binding, op, fingerprint):
        change.check(self.links.revision == payload["expected_revision"]
                     and self.generation() == payload["expected_generation"])
        change.check(self.sql("SELECT count(*) FROM workbench_ide_leases WHERE case_id=:case").scalar_one() < 4096)
        source = change.project(self.links, payload["snapshot_id"], payload["member_id"])
        row = dict(id=uuid4(), workspace_id=self.scope.id, owner_id=self.scope.owner, case_id=self.links.case_id,
                   workspace_generation=self.scope.generation, grant_id=self.links.access_revision,
                   case_revision=self.links.revision, generation=payload["expected_generation"], binding=binding,
                   source=source, deadline=self.now() + timedelta(seconds=runtime.SECONDS), status="planned",
                   operations={op: fingerprint}, copy_id=None, preview_sha256=None)
        row["approval_digest"] = _seal(row)
        self.sql("""INSERT INTO workbench_ide_leases(id,workspace_id,owner_id,case_id,workspace_generation,
            grant_id,case_revision,generation,binding,approval_digest,source,deadline,status,operations)
            VALUES (:id,:workspace_id,:owner,:case,:workspace_generation,:grant_id,:case_revision,:generation,
            :binding,:approval_digest,CAST(:source AS jsonb),:deadline,:status,CAST(:operations AS jsonb))""",
            **{**row, "source": json.dumps(source), "operations": json.dumps(row["operations"])})
        return row

    def save(self, row, status):
        row["status"] = status
        change.check(self.sql("""UPDATE workbench_ide_leases SET status=:status,copy_id=:copy_id,
            preview_sha256=:preview_sha256,operations=CAST(:operations AS jsonb)
            WHERE owner_id=:owner AND case_id=:case AND id=:id""",
            **{**row, "operations": json.dumps(row["operations"])}).rowcount == 1)

    def lease(self, row):
        db.lock(self.links.conn, "workbench:ide")
        change.check(not self.sql("""SELECT EXISTS (SELECT FROM workbench_ide_leases
            WHERE status IN ('starting','running','cleanup_pending'))""").scalar_one())
        change.check(self.now() < row["deadline"] - _CONSENT_MARGIN)
        self.save(row, "starting")


def _settle(transaction, binding, identity, outcome, op=None, fingerprint=None):
    clean = runtime.stop(identity)
    with transaction(write=True) as links:
        store = _Store(links)
        row = store.fetch(identity)
        change.check(row["status"] in _ACTIVE)
        if not clean:
            outcome = "cleanup_pending"
        elif store.now() >= row["deadline"]:
            outcome = "expired"
        if op and clean:
            row["operations"][op] = fingerprint
        store.save(row, outcome)
        return store.view(row, binding)


def _start(transaction, binding, identity, origin, seconds):
    def allowed():
        try:
            with transaction(write=True) as links:
                store = _Store(links)
                store.current(store.fetch(identity), binding, "starting", "running", source=False)
            return True
        except Exception:
            return False

    def interrupted():
        with _LOCK:
            try:
                _settle(transaction, binding, identity, "interrupted")
            except Exception:
                # Authority is gone. The local listener and guest must still close.
                runtime.stop(identity)

    try:
        launch = runtime.start(identity, origin, seconds, allowed, interrupted)
        with transaction(write=True) as links:
            store = _Store(links)
            row = store.fetch(identity)
            store.current(row, binding, "starting")
            store.save(row, "running")
            return {**store.view(row, binding), "launch": launch}
    except (runtime.NotSubmitted, runtime.CreationPending) as failure:
        with transaction(write=True) as links:
            store = _Store(links)
            row = store.fetch(identity)
            change.check(row["status"] == "starting")
            if isinstance(failure, runtime.NotSubmitted):
                store.save(row, "failed")
            else:
                row["operations"]["uncertain_creation"] = True
                store.save(row, "cleanup_pending")
            return store.view(row, binding)
    except Exception:
        return _settle(transaction, binding, identity, "failed")


def _copy(transaction, binding, identity, action, payload, op, fingerprint, publish):
    try:
        raw = runtime.read(identity, freeze=action == "publish")
    except Exception:
        if action == "changes":
            # A save in progress or a transport timeout cannot establish loss.
            # The independent expiry and guest-loss callbacks still apply.
            raise Problem(409, "ide_changed", "conflict", "Refresh status and retry the preview.") from None
        return _settle(transaction, binding, identity, "interrupted")
    if action == "publish" and not runtime.stop(identity):
        return _settle(transaction, binding, identity, "interrupted")
    with transaction(write=True) as links:
        store = _Store(links)
        row = store.fetch(identity)
        store.current(row, binding, "running")
        row["operations"][op] = fingerprint
        source = row["source"]
        proposed = change.preview(links, source, raw)
        if action == "changes":
            row["preview_sha256"] = proposed["preview_sha256"]
            store.save(row, "running")
            change.check(store.now() < row["deadline"])
            return {**store.view(row, binding), "changes": proposed}
        pin = payload["preview_sha256"]
        change.check(row["preview_sha256"] == pin == proposed["preview_sha256"])
        copy = change.commit(links, source, raw, pin, binding, op)
        data = change.receipt(source, copy, proposed["sha256"], runtime.ENGINE)
        entry = dict(id=str(identity), generation=row["generation"] + 1, case_revision=row["case_revision"],
                     kind="ide_receipt", references=[], created_at=store.now().isoformat(), data=data)
        publish(links, entry, op, fingerprint)
        row["copy_id"] = UUID(copy)
        store.save(row, "published")
        result = store.view(row, binding)
        change.check(store.now() < row["deadline"])
        return result


def execute(transaction, binding, key, action, payload, *, lease_id=None, publish=None, origin=None):
    """Caller supplies a reusable transaction factory that rechecks its session on every entry."""
    identity, op, fingerprint = _arguments(binding, key, action, payload, lease_id)
    with _LOCK:
        with transaction(write=action != "status") as links:
            store = _Store(links)
            if op and (prior := store.previous(op, fingerprint)) is not None:
                store.authorize(prior)
                # The launch ticket is deliberately never replayed.
                return store.view(prior, binding)
            if action == "preview":
                return store.view(store.reserve(payload, binding, op, fingerprint), binding)
            row = store.fetch(identity)
            if action != "reconcile":
                store.authorize(row)
            if action == "status":
                return store.view(row, binding)
            change.check(len(row["operations"]) < 128 or action in ("close", "reconcile"))
            if action == "start":
                _require(runtime.trusted(origin))
                store.current(row, binding, "planned")
                change.check(payload["approval_digest"] == row["approval_digest"])
                row["operations"][op] = fingerprint
                store.lease(row)
                seconds = (row["deadline"] - store.now()).total_seconds()
            elif action in ("close", "reconcile"):
                if "expected_status" in payload:
                    # A second tab can start a preview between the confirmation
                    # and this transaction. Never turn Cancel into guest loss.
                    store.authorize(row)
                    change.check(row["status"] == payload["expected_status"]
                                 and store.generation() == payload["expected_generation"])
                if action == "close" and row["status"] == "planned":
                    row["operations"][op] = fingerprint
                    store.save(row, "closed")
                    return store.view(row, binding)
                change.check(row["status"] in _ACTIVE)
                # After a crash in create, immediate absence cannot prove settlement.
                if row["status"] == "starting" or row["operations"].get("uncertain_creation"):
                    change.check(store.now() >= row["deadline"])
            else:
                store.current(row, binding, "running")
                if action == "publish":
                    _require(callable(publish))
                    change.check(row["preview_sha256"] == payload["preview_sha256"])
        # No guest I/O under a case lock. Every return path rechecks the lease.
        if action == "start":
            return _start(transaction, binding, identity, origin, seconds)
        if action in ("close", "reconcile"):
            return _settle(transaction, binding, identity, "closed", op, fingerprint)
        try:
            return _copy(transaction, binding, identity, action, payload, op, fingerprint, publish)
        except Exception:
            if action == "publish":
                _settle(transaction, binding, identity, "interrupted")
            raise

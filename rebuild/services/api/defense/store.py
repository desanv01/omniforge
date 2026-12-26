"""One ordered log per series in the existing, locked case.

Access to a comparison or any of its inputs goes through the same current
paired principal. Immutable canonical bytes are the portable source of truth.
The transaction lock serializes only one case, including idempotent replays.
"""
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import Path
from typing import Callable
from uuid import UUID, uuid4

from sqlalchemy import text

from packages.contracts.export import portable
from services.api import case_package, case_restore, case_workspace, db
from services.api.errors import Problem
from . import portable_metadata, structure_budget
from .contracts import Origin
from .engine_inputs import MAX_BYTES, digest, encoded

# Budget the appendix independently of v1 originals and v2 history.
MAX_ENTRIES = 512
MAX_BODY = 2560 * 1024
CASE_BYTES = 16 * 1024 * 1024
MAX_OPERATIONS = 4096


def stale():
    raise Problem(409, "defense_stale", "conflict", "The case, selection or review changed. Reopen it.")


def corrupt():
    raise Problem(409, "defense_integrity", "conflict", "The saved record could not be verified.")


def capacity():
    raise Problem(429, "defense_capacity", "conflict", "Retain this profile and use a separate case.")


def unavailable():
    raise Problem(404, "defense_missing", "not_found", "This item is unavailable in this case.")


def message(value, label):
    if not value.strip():
        raise Problem(422, "defense_empty", "validation", "Enter a meaningful title or reason.")
    case_workspace.portable_field(label, value)
    return value


def timestamp(value):
    return value.astimezone(timezone.utc).isoformat(timespec="microseconds")


def identifier(value):
    return str(value) if value is not None else None


def metadata(row):
    return {"case_id": str(row["case_id"]), "id": str(row["id"]), "series_id": str(row["series_id"]),
            "revision": row["revision"], "parent_id": identifier(row["parent_id"]),
            "created_at": timestamp(row["created_at"]), "title": row["title"], "kind": row["kind"]}


def entry_digest(row, body):
    return digest(["defense-entry-v1", metadata(row), body])


def _entry_bytes(kind, title, body):
    # This includes generated results, even when the draft was already checked.
    try:
        if (type(title) is not str or not 1 <= len(title) <= 256 or "\\u0000" in title
                or type(kind) is not str or type(body) is not dict):
            raise ValueError()
        title.encode("utf-8")
        # Allow for the appendix root and its entries array.
        portable_metadata.validate({"kind": kind, "title": title, "body": body}, depth=2)
        return encoded(body)
    except (TypeError, ValueError, OverflowError, RecursionError):
        pass
    raise Problem(422, "nonportable_metadata", "validation",
                  "The title or record contains metadata that cannot be exported. "
                  "Check the input and generated fields for private paths or reserved terms.")


def decode(row):
    try:
        raw = bytes(row["body"])
        body = json.loads(raw.decode("utf-8"))
        if type(body) is not dict or encoded(body) != raw or entry_digest(row, body) != row["digest"]:
            corrupt()
        return body
    except (ValueError, RecursionError, OverflowError):
        pass
    corrupt()


@dataclass(frozen=True)
class Session:
    engine: object = field(repr=False)
    root: Path = field(repr=False)
    principal: object = field(repr=False)
    case_id: UUID
    current: Callable = field(repr=False)
    binding: str = field(repr=False)
    schema: str = db.GROUP3_MIGRATION

    def check(self):
        if self.current(self.binding) is not True:
            raise Problem(401, "defense_session", "unauthenticated", "Sign in again to continue.")

    @contextmanager
    def transaction(self, *, write=False):
        self.check()
        with self.engine.begin() as conn:
            if self.schema not in (db.GROUP3_MIGRATION, db.GROUP4_MIGRATION, db.GROUP5_MIGRATION) or db.migration_at(conn) != self.schema:
                raise Problem(503, "schema_unavailable", "storage", "Unexpected core schema")
            case = case_restore.current_case(conn, self.principal, self.case_id, write=write)
            yield Log(conn, self, case.revision, write)
        # No network challenge while holding a pool slot or case lock.
        # A lost acknowledgement is resolved by the original key on retry.
        self.check()

    def authorize(self, *, write=False):
        with self.transaction(write=write):
            pass


@dataclass
class Log:
    conn: object
    session: Session
    case_revision: int
    writable: bool

    @property
    def case_id(self):
        return self.session.case_id

    @property
    def owner(self):
        return self.session.principal.principal_id

    def origin(self, pin: Origin, *, limit=MAX_BYTES):
        try:
            assoc = case_workspace._origin(self.conn, self.case_id, pin)
        except ValueError:
            unavailable()
        if assoc.publication_status != "committed" or (assoc.revision, assoc.sha256) != (
                pin.association_revision, pin.sha256):
            stale()
        if assoc.bytes > limit:
            raise Problem(413, "source_too_large", "validation", "Choose a smaller evidence set.")
        try:
            value = portable.blob_bytes(self.session.root, case_package.artifact_for(assoc))
            if len(value) == assoc.bytes and sha256(value).hexdigest() == pin.sha256:
                return value
        except (ValueError, OSError):
            pass
        raise Problem(503, "artifact_unavailable", "storage", "Original bytes failed verification.")

    def read(self, record_id, kind=None):
        row = self.conn.execute(text("""SELECT * FROM defense_entries
            WHERE case_id=:case AND owner_id=:owner AND id=:id FOR SHARE"""),
            {"case": self.case_id, "owner": self.owner, "id": record_id}).mappings().one_or_none()
        if not row or kind is not None and row["kind"] != kind:
            unavailable()
        return row, decode(row)

    def series(self, series_id):
        rows = self.conn.execute(text("""SELECT * FROM defense_entries
            WHERE case_id=:case AND owner_id=:owner AND series_id=:id
            ORDER BY revision LIMIT 257 FOR SHARE"""),
            {"case": self.case_id, "owner": self.owner, "id": series_id}).mappings().all()
        if not rows:
            unavailable()
        for i, row in enumerate(rows):
            if row["revision"] != i + 1 or i and row["parent_id"] != rows[i - 1]["id"]:
                corrupt()
        return [(row, decode(row)) for row in rows]

    def append(self, kind, title, body, *, previous=None, parent_id=None):
        if not self.writable:
            raise RuntimeError("Write transaction required")
        now = datetime.now(timezone.utc)
        key = uuid4()
        revision = 1
        series = key
        if previous is not None:
            if previous["case_id"] != self.case_id or previous["owner_id"] != self.owner:
                unavailable()
            revision = previous["revision"] + 1
            series, parent_id = previous["series_id"], previous["id"]
        raw = _entry_bytes(kind, title, body)
        message(title, "title")
        count, size = self.conn.execute(text("""SELECT count(*),coalesce(sum(octet_length(body)),0)
            FROM defense_entries WHERE case_id=:case"""), {"case": self.case_id}).one()
        if count >= MAX_ENTRIES or revision > 256 or len(raw) > MAX_BODY or size + len(raw) > CASE_BYTES:
            capacity()
        budget = structure_budget.reserve(MAX_ENTRIES, MAX_OPERATIONS)
        if size + len(raw) > min(budget):
            # The case write lock also serializes competing series. Count
            # stored bytes only, without reconstructing the whole history.
            prior = self.conn.execute(text("SELECT body FROM defense_entries WHERE case_id=:case"),
                                      {"case": self.case_id}).scalars()
            fits = False
            try:
                structure_budget.admit((raw, *(bytes(item) for item in prior)), budget)
                fits = True
            except ValueError:
                pass
            if not fits:
                capacity()
        row = {"id": key, "case_id": self.case_id, "owner_id": self.owner, "series_id": series,
               "revision": revision, "parent_id": parent_id, "kind": kind, "title": title,
               "created_at": now, "body": raw}
        row["digest"] = entry_digest(row, body)
        self.conn.execute(text("""INSERT INTO defense_entries
            (id,case_id,owner_id,series_id,revision,parent_id,kind,title,created_at,body,digest)
            VALUES(:id,:case_id,:owner_id,:series_id,:revision,:parent_id,:kind,:title,:created_at,:body,:digest)"""),
            row)
        return key

    def reveal(self, source_sha, action):
        if not self.writable:
            raise RuntimeError("Write transaction required")
        return self.conn.execute(text("""INSERT INTO defense_exposures (case_id,sha256,first_action)
            VALUES(:case,:sha,:action) ON CONFLICT DO NOTHING RETURNING sha256"""),
            {"case": self.case_id, "sha": source_sha, "action": action}).scalar_one_or_none() is None

    def operation(self, action, key, request):
        if not self.writable:
            raise RuntimeError("Write transaction required")
        args = {"action": action, "case": self.case_id, "owner": self.owner,
                "key": sha256(key.encode("ascii")).hexdigest(), "digest": digest([action, request])}
        old = self.conn.execute(text("""SELECT * FROM defense_operations
            WHERE case_id=:case AND owner_id=:owner AND action=:action AND key_hash=:key FOR UPDATE"""),
            args).mappings().one_or_none()
        if old and old["request_digest"] != args["digest"]:
            raise Problem(409, "idempotency_conflict", "conflict", "This key already identifies another request.")
        return args, old

    def finish(self, args, entry_id, scope, *, phase="committed"):
        count = self.conn.execute(text("SELECT count(*) FROM defense_operations WHERE case_id=:case"),
                                  args).scalar_one()
        if count >= MAX_OPERATIONS:
            capacity()
        operation_id = uuid4()
        self.conn.execute(text("""INSERT INTO defense_operations
            (id,case_id,owner_id,action,key_hash,request_digest,state,entry_id,scope)
            VALUES(:id,:case,:owner,:action,:key,:digest,:state,:entry,:scope)"""),
            {**args, "id": operation_id, "state": phase, "entry": entry_id, "scope": encoded(scope)})
        self.conn.execute(text("""INSERT INTO defense_events(operation_id,sequence,phase)
            VALUES (:id,1,:phase)"""), {"id": operation_id, "phase": phase})
        return operation_id

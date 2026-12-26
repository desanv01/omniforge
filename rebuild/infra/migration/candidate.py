"""Single private SQLite rehearsal. No default locations, source connections or live grants.

Use run(root, manifest, blobs, owner=..., workspace=..., operation=..., check=...).
The trusted local controller supplies fresh UUID strings, a new absolute directory
under private storage and a current scope authorization callback. Retry with the
same inputs after interruption. A ready flag alone never authorizes retrieval.
"""
from collections import Counter
from contextlib import contextmanager
import json
import os
from pathlib import Path
import shutil
import sqlite3
import stat

from .candidate_plan import (CandidateError, FILES, MIB, digest, disposition, encode,
                             permit, prepare, require, target)

DB = "candidate.sqlite3"
SCHEMA = (
    "CREATE TABLE journal (id INTEGER PRIMARY KEY CHECK(id=1), pin BLOB NOT NULL, "
    "completed INTEGER NOT NULL, ready INTEGER NOT NULL CHECK(ready IN (0,1)))",
    "CREATE TABLE records (position INTEGER PRIMARY KEY, scope TEXT NOT NULL, kind TEXT NOT NULL, "
    "source_key TEXT NOT NULL, revision INTEGER NOT NULL, ordinal INTEGER NOT NULL, at TEXT NOT NULL, "
    "target_id TEXT NOT NULL UNIQUE, disposition TEXT NOT NULL, source BLOB NOT NULL, "
    "converted BLOB NOT NULL, UNIQUE(scope,kind,source_key,revision))",
    "CREATE TABLE links (position INTEGER REFERENCES records, slot INTEGER, "
    "endpoint TEXT NOT NULL REFERENCES records(target_id), PRIMARY KEY(position,slot))",
    "CREATE TABLE artifacts (position INTEGER PRIMARY KEY REFERENCES records, content BLOB NOT NULL)",
    "CREATE TABLE units (step INTEGER PRIMARY KEY, position INTEGER UNIQUE REFERENCES records, "
    "bytes INTEGER NOT NULL, sha256 TEXT NOT NULL)",
)


def _path(root, *, new=False):
    require(isinstance(root, Path) and root.is_absolute(), "invalid_destination")
    if os.name == "nt":
        require(len(root.drive) == 2 and root.drive[0].isalpha() and root.drive[1] == ":"
                and ":" not in str(root)[2:], "invalid_destination")
        import ctypes
        require(ctypes.windll.kernel32.GetDriveTypeW(root.anchor) == 3, "invalid_destination")
    require(root != root.parent and ".." not in root.parts, "invalid_destination")
    for ancestor in (*reversed(root.parents), root):
        try:
            info = ancestor.lstat()
        except FileNotFoundError:
            require(new and ancestor == root, "invalid_destination")
            continue
        require(stat.S_ISDIR(info.st_mode) and not getattr(info, "st_file_attributes", 0) & 0x400,
                "invalid_destination")
    require(root.resolve() == root, "invalid_destination")
    if not new:
        require(os.name == "nt" or not root.stat().st_mode & 0o077, "private_destination_required")
        for entry in root.iterdir():
            info = entry.lstat()
            require(entry.name in (DB, DB + "-journal") and stat.S_ISREG(info.st_mode)
                    and info.st_nlink == 1 and not getattr(info, "st_file_attributes", 0) & 0x400
                    and 0 < info.st_size <= 256*MIB, "unexpected_destination")
        require((root / DB).is_file(), "missing_destination")


def _pin(root, plan):
    info = root.stat()
    return dict(plan.pin, destination=digest(encode([str(root), info.st_dev, info.st_ino])))


@contextmanager
def _connect(root, *, create=False, readonly=False):
    mode = "rwc" if create else "ro" if readonly else "rw"
    if not create:
        _path(root)
    try:
        db = sqlite3.connect((root / DB).as_uri() + "?mode=" + mode, uri=True,
                             isolation_level=None, timeout=2)
        try:
            db.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, 26*MIB)
            db.execute("PRAGMA trusted_schema=OFF")
            db.execute("PRAGMA foreign_keys=ON")
            db.execute("PRAGMA temp_store=MEMORY")
            if not readonly:
                db.execute("PRAGMA synchronous=FULL")
                require(db.execute("PRAGMA journal_mode").fetchone()[0] == "delete", "journal_mode")
            else:
                db.execute("PRAGMA query_only=ON")
            yield db
        finally:
            db.close()
    except sqlite3.Error:
        raise CandidateError("database_unconfirmed") from None


def _initialize(root, plan):
    _path(root, new=True)
    require(shutil.disk_usage(root.parent).free >= plan.required, "insufficient_space")
    if not root.exists():
        root.mkdir(mode=0o700)
        with _connect(root, create=True) as db:
            db.execute("BEGIN IMMEDIATE")
            for statement in SCHEMA:
                db.execute(statement)
            db.execute("INSERT INTO journal VALUES(1,?,0,0)", (encode(_pin(root, plan)),))
            db.commit()


def _store(db, plan, step, n):
    row = plan.manifest["items"][n-1]
    scope, kind, data = row["scope"], row["kind"], row["data"]
    converted = {}
    if kind == "case":
        payload = json.loads(data["payload"])
        converted = dict(id=data["id"], created_at=data["created_at"], title=payload["title"],
                         objective=payload["question"])
    elif kind not in {"excluded", "archive"}:
        converted = data
    raw = encode(row)
    source = plan.manifest["source_id"]
    db.execute("INSERT INTO records VALUES(?,?,?,?,?,?,?,?,?,?,?)",
               (n, scope, kind, row["key"], row["revision"], row["ordinal"], row["at"],
                target(source, scope, row), disposition(kind), raw, encode(converted)))
    for slot, ref in enumerate(row["refs"], 1):
        db.execute("INSERT INTO links VALUES(?,?,?)", (n, slot, target(source, scope, ref)))
    if kind in FILES:
        db.execute("INSERT INTO artifacts VALUES(?,?)", (n, plan.blobs[data["sha256"]]))
    db.execute("INSERT INTO units VALUES(?,?,?,?)", (step, n, len(raw), digest(raw)))


def _verify(db, root, plan, check, *, published=False, complete=False):
    """Reconstruct expectations from the supplied inventory, never from unit receipts."""
    from .candidate_compare import inspect
    schema = [sql for sql, in db.execute("SELECT sql FROM sqlite_master WHERE sql IS NOT NULL ORDER BY rowid")]
    require(schema == list(SCHEMA), "schema_or_authority")
    journal = db.execute("SELECT id,pin,completed,ready FROM journal LIMIT 2").fetchall()
    require(len(journal) == 1 and journal[0][0] == 1, "journal")
    _, saved, count, ready = journal[0]
    expected = _pin(root, plan)
    if saved != encode(expected):
        try:
            pin = json.loads(saved)
            require(pin.get("workspace") == expected["workspace"], "wrong_workspace")
            require(pin.get("owner") == expected["owner"], "wrong_owner")
            require(pin.get("operation") == expected["operation"], "operation_conflict")
        except (TypeError, AttributeError, json.JSONDecodeError):
            raise CandidateError("journal") from None
        raise CandidateError("manifest_or_destination_changed")
    require(type(count) is int and 0 <= count <= len(plan.order) and ready in (0, 1)
            and (not ready or count == len(plan.order)), "journal")
    require(not published or ready, "quarantined")
    require(not complete or count == len(plan.order), "incomplete")
    inspect(db, plan, count, check)
    return count, bool(ready)


def _report(plan):
    counts = dict.fromkeys(("converted", "archived", "excluded", "unsupported", "conflicting"), 0)
    counts.update(Counter(disposition(i["kind"]) for i in plan.manifest["items"]))
    scopes = {}
    for row in plan.manifest["items"]:
        scope = scopes.setdefault(row["scope"], dict(records=0, metadata_bytes=0, artifact_bytes=0,
                                  counts=dict.fromkeys(counts, 0)))
        scope["records"] += 1
        scope["metadata_bytes"] += len(encode(row))
        scope["artifact_bytes"] += row["data"].get("bytes", 0)
        scope["counts"][disposition(row["kind"])] += 1
    return dict(status="ready", ready=True, completed=len(plan.order), counts=counts, issues=[],
                scope_totals=list(scopes.values()), manifest_sha256=plan.pin["manifest_sha256"], actions_enabled=False)


def run(root, manifest, blobs, *, owner, workspace, operation, check, fault=None, batch_size=16):
    """One explicit attempt. Interruptions propagate. No automatic retry or destination repair."""
    require(type(batch_size) is int and 1 <= batch_size <= 16, "batch_limit")
    plan = prepare(manifest, blobs, owner, workspace, operation, check)
    hook = fault if fault is not None else lambda stage, count: None
    _initialize(root, plan)
    with _connect(root) as db:
        db.execute("BEGIN IMMEDIATE")
        count, ready = _verify(db, root, plan, check)
        if ready:
            return _report(plan)
        while count < len(plan.order):
            hook("before_batch", count)
            for n in plan.order[count:count+batch_size]:
                scope = plan.manifest["items"][n-1]["scope"]
                permit(check, scope, n)
                _store(db, plan, count+1, n)
                permit(check, scope, n)
                count += 1
            db.execute("UPDATE journal SET completed=? WHERE id=1", (count,))
            db.commit()
            hook("after_batch", count)
            db.execute("BEGIN IMMEDIATE")
            current = db.execute("SELECT pin,completed,ready FROM journal WHERE id=1").fetchone()
            require(current == (encode(_pin(root, plan)), count, 0), "concurrent_run")
        db.rollback()
    hook("before_compare", count)
    with _connect(root, readonly=True) as reader:
        reader.execute("BEGIN")
        _verify(reader, root, plan, check, complete=True)
    hook("before_publish", count)
    with _connect(root) as db:
        db.execute("BEGIN IMMEDIATE")
        _verify(db, root, plan, check, complete=True)
        db.execute("UPDATE journal SET ready=1 WHERE id=1")
        db.commit()
    hook("after_publish", count)
    return _report(plan)


def compare(root, manifest, blobs, *, owner, workspace, operation, check):
    """Return only fixed reason codes and one-based source positions on disagreement."""
    try:
        plan = prepare(manifest, blobs, owner, workspace, operation, check)
        with _connect(root, readonly=True) as db:
            db.execute("BEGIN")
            _verify(db, root, plan, check, published=True)
        return _report(plan)
    except (CandidateError, OSError, ValueError, TypeError, RecursionError) as exc:
        code = exc.code if isinstance(exc, CandidateError) else "comparison_unconfirmed"
        index = exc.index if isinstance(exc, CandidateError) else 0
        return dict(status="blocked", ready=False, completed=None, counts=None,
                    issues=[dict(code=code, index=index)], actions_enabled=False)


def read(root, manifest, blobs, *, owner, workspace, operation, check, scope, kind, key, revision):
    """Trusted controller lookup. Only the requested scope can enter the returned item."""
    permit(check, scope)
    require(type(revision) is int and all(type(v) is str for v in (scope,kind,key)), "invalid_identity")
    def authorized(current):
        # Internal whole-candidate audit is content-blind to the caller. Check
        # the requested live scope throughout, never dispatch to other scopes.
        permit(check, scope)
        return True
    plan = prepare(manifest, blobs, owner, workspace, operation, authorized)
    with _connect(root, readonly=True) as db:
        db.execute("BEGIN")
        _verify(db, root, plan, authorized, published=True)
        row = db.execute("""SELECT r.source,r.target_id,r.converted,a.content FROM records r
            LEFT JOIN artifacts a ON a.position=r.position
            WHERE r.scope=? AND r.kind=? AND r.source_key=? AND r.revision=? AND r.kind!='excluded'""",
            (scope, kind, key, revision)).fetchone()
        require(row is not None, "unavailable")
        result = dict(json.loads(row[0]), target_id=row[1], converted=json.loads(row[2]), actions_enabled=False)
        if row[3] is not None:
            result["artifact"] = row[3]
        permit(check, scope)
        return result

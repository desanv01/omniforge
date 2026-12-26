"""Disposable offline rehearsal only. No launcher, source or service discovery.

The trusted synthetic host retains exclusive control over both installations.
Locks exclude ordinary writers even while the supervised first_write is run.
The controller must leave both locked when an operation has an unknown outcome.
Callbacks must never release them or modify the default launcher.

create(root, pins) allocates one private sibling journal. For each advance,
effect(step, receipts) performs ONE operation and returns the hashes in FIELDS.
observe() independently samples the host. Timeouts and callback exceptions do
not cause retries. For an interrupted intent, reconcile's independent callback
inspect(step, receipts) returns the actual receipt, ABSENT after proving no
effect, or None when uncertain. An absent effect still needs a fresh advance
and, for trial/return, a new selection. Reconcile never dispatches effects.
"""
from contextlib import contextmanager
import ctypes
from dataclasses import asdict, dataclass
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import sqlite3
import time
from uuid import UUID


WRITERS = ("history", "core", "sqlite", "files", "sessions", "jobs", "leases", "integrations")
FIELDS = {
    "freeze": ("inventory",),
    "snapshot": ("archive",),
    "restore": ("inventory",),
    "recapture": ("inventory",),
    "import": ("inventory", "candidate"),
    "ledger": ("candidate", "ledger"),
    "compare": ("inventory", "candidate", "ledger"),
    "trial": ("candidate",),
    "first_write": ("newer",),
    "settle": ("newer",),
    "newer_backup": ("newer", "archive"),
    "newer_export": ("newer", "export"),
    "verify_newer": ("newer", "archive", "export"),
    "verify_source": ("inventory",),
    "return": ("inventory", "newer"),
}
STEPS = tuple(FIELDS)
ABSENT = object()
_FILE = "rehearsal.sqlite3"
_SCHEMA = ("CREATE TABLE events (seq INTEGER PRIMARY KEY, at INTEGER NOT NULL, "
           "kind TEXT NOT NULL, step TEXT NOT NULL, data TEXT NOT NULL, seal TEXT NOT NULL)")
_HEAD = "CREATE TABLE head (id INTEGER PRIMARY KEY CHECK (id=1), seq INTEGER NOT NULL, seal TEXT NOT NULL)"
_MAX_EVENTS = 512


@dataclass(frozen=True)
class Pins:
    operation: str
    source_profile: str
    candidate_profile: str
    source_release: str
    candidate_release: str
    source_revision: str
    baseline: str
    mapping: str
    started: int
    deadline: int


@dataclass(frozen=True)
class State:
    source_locked: bool
    candidate_locked: bool
    pending: dict[str, int]
    source_revision: str
    source_inventory: str
    active_profile: str | None = None
    active_release: str | None = None


class RehearsalError(ValueError):
    """Fixed local reason code without host data."""


def _require(ok, code):
    if not ok:
        raise RehearsalError(code)


def _hex(value):
    return type(value) is str and re.fullmatch("[a-f0-9]{64}", value)


def _validate(pins):
    _require(type(pins) is Pins, "pins")
    ids = (pins.operation, pins.source_profile, pins.candidate_profile)
    _require(all(type(i) is str and re.fullmatch(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", i)
                 and UUID(i).int for i in ids) and len(set(ids)) == 3, "identity")
    _require(all(_hex(value) for value in (pins.source_release, pins.candidate_release,
                                          pins.source_revision, pins.baseline, pins.mapping)), "pins")
    _require(type(pins.started) is type(pins.deadline) is int
             and 0 <= pins.started < pins.deadline < 2**63, "budget")


def _json(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)


def _hash(value):
    return sha256(_json(value).encode()).hexdigest()


def _pin(root, pins):
    info = root.stat()
    return _hash(["synthetic-rehearsal-v1", str(root), info.st_dev, info.st_ino, asdict(pins)])


def _path(root, creating=False):
    _require(isinstance(root, Path) and root.is_absolute() and root != root.parent
             and ".." not in root.parts, "unsafe_journal")
    if os.name == "nt":
        _require(len(root.drive) == 2 and ":" not in str(root)[2:]
                 and ctypes.windll.kernel32.GetDriveTypeW(root.anchor) == 3, "unsafe_journal")
    for parent in (*reversed(root.parents), root):
        try:
            info = parent.lstat()
        except FileNotFoundError:
            if creating and parent == root:
                break
            raise
        _require(not getattr(info, "st_file_attributes", 0) & 0x400
                 and not parent.is_symlink() and parent.is_dir(), "unsafe_journal")
    _require(root.resolve() == root, "unsafe_journal")
    if not creating:
        _require(os.name == "nt" or not root.stat().st_mode & 0o077, "private_journal")
        for entry in root.iterdir():
            info = entry.lstat()
            _require(entry.name in (_FILE, _FILE + "-journal")
                     and not getattr(info, "st_file_attributes", 0) & 0x400
                     and not entry.is_symlink() and info.st_nlink == 1 and entry.is_file()
                     and info.st_size <= 8 * 1024 * 1024, "unsafe_journal")
        _require((root / _FILE).is_file(), "missing_journal")


@contextmanager
def _transaction(root, *, creating=False):
    _path(root, creating)
    if creating:
        _require(not root.exists(), "occupied_journal")
        root.mkdir(mode=0o700)
    mode = "rwc" if creating else "rw"
    try:
        db = sqlite3.connect((root / _FILE).as_uri() + "?mode=" + mode,
                             uri=True, timeout=0, isolation_level=None)
        try:
            db.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, 8192)
            db.execute("PRAGMA trusted_schema=OFF")
            db.execute("PRAGMA synchronous=FULL")
            _require(db.execute("PRAGMA journal_mode").fetchone() == ("delete",), "journal_mode")
            db.execute("BEGIN IMMEDIATE")
            if creating:
                db.execute(_SCHEMA)
                db.execute(_HEAD)
            yield db
        finally:
            db.close()
    except sqlite3.Error:
        raise RehearsalError("journal_unconfirmed") from None


def _receipt(step, data, receipts):
    _require(type(data) is dict and data.keys() == set(FIELDS[step])
             and all(_hex(v) for v in data.values()), "incomplete_evidence")
    for name, origin in (("inventory", "freeze"), ("candidate", "import"), ("ledger", "ledger"),
                         ("newer", "first_write"), ("archive", "newer_backup"), ("export", "newer_export")):
        if name in data and origin in receipts:
            _require(data[name] == receipts[origin][name], "evidence_drift")
    if step == "first_write":
        _require(data["newer"] != receipts["import"]["candidate"], "no_new_work")
    if step == "newer_backup":
        _require(data["archive"] != receipts["snapshot"]["archive"], "stale_backup")
    if step == "newer_export":
        _require(data["export"] not in {receipts[s]["archive"] for s in ("snapshot", "newer_backup")},
                 "separate_export_required")


def _selection(step, pins):
    return {"trial": pins.candidate_profile, "return": pins.source_profile}.get(step)


def _append(db, log, at, kind, step, data):
    seq = log["seq"] + 1
    _require(seq <= _MAX_EVENTS, "journal_limit")
    record = [seq, at, kind, step, _json(data)]
    seal = _hash([log["seal"], *record])
    db.execute("INSERT INTO events VALUES(?,?,?,?,?,?)", (*record, seal))
    db.execute("INSERT OR REPLACE INTO head VALUES(1,?,?)", (seq, seal))
    db.commit()


def _read(db, root, pins):
    _validate(pins)
    _require(db.execute("SELECT sql FROM sqlite_schema ORDER BY rowid").fetchall()
             == [(_SCHEMA,), (_HEAD,)], "journal_schema")
    seal = _pin(root, pins)
    rows = db.execute("SELECT * FROM events ORDER BY seq LIMIT ?", (_MAX_EVENTS + 1,)).fetchall()
    _require(0 < len(rows) <= _MAX_EVENTS, "journal_count")
    _require(db.execute("SELECT * FROM head").fetchall() == [(1, len(rows), rows[-1][-1])], "journal_tail")
    pending, expired, receipts, last = None, False, {}, pins.started
    for i, (seq, at, kind, step, text, digest) in enumerate(rows, 1):
        _require(seq == i and type(at) is int and at >= last and type(text) is str
                 and digest == _hash([seal, seq, at, kind, step, text]), "journal_or_pin_drift")
        last, seal = at, digest
        data = json.loads(text)
        if i == 1:
            _require((kind, step, at, data) == ("start", "", pins.started, asdict(pins)), "journal_start")
            continue
        _require(len(receipts) < len(STEPS) and step == STEPS[len(receipts)], "journal_order")
        if kind == "expired":
            _require(not expired and at >= pins.deadline and data == {}, "journal_expiry")
            expired = True
        elif kind == "intent":
            _require(not pending and not expired and at < pins.deadline and type(data) is dict
                     and data.keys() == {"selection", "writers"} and data["selection"] == _selection(step, pins)
                     and type(data["writers"]) is dict and data["writers"].keys() == set(WRITERS)
                     and all(type(n) is int and n >= 0 and (step == "freeze" or not n)
                             for n in data["writers"].values()), "journal_intent")
            pending = step
        else:
            _require(pending == step and kind in ("confirmed", "observed", "absent")
                     and (at < pins.deadline or expired and kind != "confirmed"), "journal_outcome")
            if kind == "absent":
                _require(data == {}, "journal_outcome")
            else:
                _receipt(step, data, receipts)
                receipts[step] = data
            pending = None
    complete = len(receipts) == len(STEPS) and not expired
    next_step = None if complete or expired or pending else STEPS[len(receipts)]
    return dict(seq=len(rows), seal=seal, at=last, complete=complete, expired=expired,
                pending=pending, next=next_step, receipts=receipts,
                baseline_changed=(receipts["freeze"]["inventory"] != pins.baseline if receipts else None))


def create(root, pins):
    _validate(pins)
    with _transaction(root, creating=True) as db:
        _append(db, {"seq": 0, "seal": _pin(root, pins)}, pins.started, "start", "", asdict(pins))


def status(root, pins):
    with _transaction(root) as db:
        return _read(db, root, pins)


def _sample(observe, pins, receipts, *, opening=False):
    state = observe()
    _require(type(state) is State and state.source_revision == pins.source_revision
             and _hex(state.source_inventory), "source_revision")
    _require(type(state.pending) is dict and state.pending.keys() == set(WRITERS)
             and all(type(v) is int and v >= 0 for v in state.pending.values()), "writer_inventory")
    if not opening:
        _require(state.source_locked is True and state.candidate_locked is True
                 and not any(state.pending.values()), "unsettled")
    if receipts:
        _require(state.source_inventory == receipts["freeze"]["inventory"], "source_drift")
    pair = (state.active_profile, state.active_release)
    source = (pins.source_profile, pins.source_release)
    candidate = (pins.candidate_profile, pins.candidate_release)
    if "return" in receipts:
        allowed = {source}
    elif "settle" in receipts:
        allowed = {(None, None)}
    elif "trial" in receipts:
        allowed = {candidate}
    else:
        allowed = {(None, None), source}
    _require(pair in allowed, "launcher_mismatch")
    return state


def _time(db, pins, log, step, clock):
    now = clock()
    _require(type(now) in (int, float) and log["at"] <= now < 2**63, "clock_regression")
    if now >= pins.deadline and not log["expired"]:
        _append(db, log, int(now), "expired", step, {})
        raise RehearsalError("budget_expired")
    return int(now)


def _confirm(db, log, pins, step, data, observe, clock, *, recovery=False):
    receipts = log["receipts"]
    if data is ABSENT and recovery:
        _sample(observe, pins, receipts, opening=step == "freeze")
        kind, data = "absent", {}
    else:
        _receipt(step, data, receipts)
        projected = receipts | {step: data}
        state = _sample(observe, pins, projected)
        if step == "freeze":
            _require(_sample(observe, pins, projected) == state, "unstable_freeze")
        kind = "observed" if recovery else "confirmed"
    at = _time(db, pins, log, step, clock)
    _append(db, log, at, kind, step, data)


def advance(root, pins, *, effect, observe, selection=None, fault=None, clock=time.time):
    """Persist intent first. fault('before'|'after', step) brackets the host effect."""
    with _transaction(root) as db:
        log = _read(db, root, pins)
        step = log["next"]
        _require(step is not None, "no_dispatch")
        _require(log["seq"] + 3 <= _MAX_EVENTS, "journal_limit")
        _require(selection == _selection(step, pins), "explicit_selection")
        state = _sample(observe, pins, log["receipts"], opening=step == "freeze")
        at = _time(db, pins, log, step, clock)
        _append(db, log, at, "intent", step, {"selection": selection, "writers": state.pending})
        # Do not leave a reconciliation race across the host call. A crash
        # rolls back this second transaction, never the persisted intent.
        db.execute("BEGIN IMMEDIATE")
        current = _read(db, root, pins)
        _require(current["seq"] == log["seq"] + 1 and current["pending"] == step, "concurrent_attempt")
        if fault:
            fault("before", step)
        _sample(observe, pins, current["receipts"], opening=step == "freeze")
        _time(db, pins, current, step, clock)
        data = effect(step, copy_receipts(current))
        if fault:
            fault("after", step)
        _confirm(db, current, pins, step, data, observe, clock)
    return status(root, pins)


def copy_receipts(log):
    return {step: dict(data) for step, data in log["receipts"].items()}


def reconcile(root, pins, *, inspect, observe, clock=time.time):
    """Resolve an outstanding intent by independent readback only, even after expiry."""
    with _transaction(root) as db:
        log = _read(db, root, pins)
        step = log["pending"]
        _require(step is not None, "no_intent")
        data = inspect(step, copy_receipts(log))
        _require(data is not None, "outcome_unknown")
        _confirm(db, log, pins, step, data, observe, clock, recovery=True)
    return status(root, pins)

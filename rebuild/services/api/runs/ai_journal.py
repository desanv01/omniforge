"""PostgreSQL journal for explicitly approved, single-dispatch operations.

The trusted caller supplies current authority checks, sanitized version pins,
validated outputs and measured usage. Never hold a transaction across inference.
The approval is the operation row itself. A queued row is the durable work item,
and each committed transition appends an ordered metadata-only event.
"""
from contextlib import contextmanager
from datetime import datetime
from hashlib import sha256
import json
import re
from uuid import UUID, uuid4

from sqlalchemy import text as sql

from services.api.db import lock

DAILY_MICROS = 500_000
RUN_MICROS = 50_000
ROLES = {"investigator", "verifier", "reporter", "chat", "diagnostic"}
FINAL = {"completed", "failed", "uncertain", "canceled", "paused", "expired", "reconciled"}
HEX = r"[0-9a-f]{64}"
REASON = r"[a-zA-Z0-9_.-]{1,96}"
JSON_LIMIT = 256 * 1024
HISTORY_LIMIT = 4 * 1024 * 1024


class JournalError(ValueError):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


def _require(condition, code="invalid"):
    if not condition:
        raise JournalError(code)


def _integer(n, lower=0, upper=2**53 - 1):
    return type(n) is int and lower <= n <= upper


def _string(s, limit):
    return type(s) is str and 0 < len(s) <= limit and s.strip() and "\0" not in s


def _matches(pattern, s):
    return type(s) is str and re.fullmatch(pattern, s) is not None


def _uuid(v):
    _require(type(v) is UUID and v.int > 0)
    return v


def _json(value, limit=JSON_LIMIT):
    try:
        encoded = json.dumps(value, separators=(",", ":"), sort_keys=True, allow_nan=False, ensure_ascii=False)
        size = len(encoded.encode())
    except (ValueError, TypeError, RecursionError):
        raise JournalError("invalid") from None
    _require(size <= limit and "\\u0000" not in encoded)
    return encoded


def _usage(usage):
    if usage is not None:
        _require(type(usage) is dict and set(usage) == {"input_tokens", "output_tokens", "cached_tokens"})
        _require(all(n is None or _integer(n) for n in usage.values()))
        if usage["cached_tokens"] is not None and usage["input_tokens"] is not None:
            _require(usage["cached_tokens"] <= usage["input_tokens"])


def _run_limits(calls, inputs, outputs, micros, seconds):
    _require(calls <= 4 and inputs <= 48_000 and outputs <= 6_000
             and micros <= RUN_MICROS and seconds <= 240, "budget")


def _one(conn, statement, **values):
    row = conn.execute(sql(statement), values).mappings().one_or_none()
    return None if row is None else dict(row)


def _many(conn, statement, **values):
    return [dict(row) for row in conn.execute(sql(statement), values).mappings()]


def _event(conn, op_id, kind):
    conn.execute(sql("""WITH changed AS (
            UPDATE ai_operations SET sequence=sequence+1 WHERE id=:id RETURNING sequence)
        INSERT INTO ai_events(operation_id,sequence,type)
        SELECT :id,sequence,:kind FROM changed"""), {"id": op_id, "kind": kind})


def _stop(conn, op_id, status, reason):
    """Proven unsent. Release the transient body without creating a reservation."""
    conn.execute(sql("""WITH stopped AS (
        UPDATE ai_operations SET status=:status,reason=:reason,closed_at=clock_timestamp(),
            lease_until=NULL,settled_at=clock_timestamp(),cost_micros=0
        WHERE id=:id AND dispatched_at IS NULL AND closed_at IS NULL RETURNING preview_id)
        UPDATE ai_previews SET body=NULL WHERE id IN (SELECT preview_id FROM stopped)"""),
        {"id": op_id, "status": status, "reason": reason})
    _event(conn, op_id, status)


# A preview can contain a copy of explicitly selected memory. Expire the
# unsent copy too. An ID from a different user or case cannot retire a preview.
_RETIRED_INPUT = """EXISTS (
    SELECT 1 FROM ai_owner_memory m
    WHERE m.owner_id=p.owner_id AND m.case_id=p.case_id
    AND (m.retired_at IS NOT NULL OR m.expires_at<=statement_timestamp())
    AND jsonb_exists(p.pins->'memory_ids',CAST(m.id AS text)))"""


def _retire_memory(conn, owner):
    # Preserve the ID and supersession chain so a replay cannot resurrect it.
    conn.execute(sql("""UPDATE ai_owner_memory SET text='[removed]',retired_at=statement_timestamp()
        WHERE owner_id=:owner AND retired_at IS NULL AND expires_at<=statement_timestamp()"""),
        {"owner": owner})
    conn.execute(sql(f"""UPDATE ai_previews AS p SET expires_at=statement_timestamp()
        WHERE p.owner_id=:owner AND p.body IS NOT NULL AND p.expires_at>statement_timestamp()
        AND {_RETIRED_INPUT}"""), {"owner": owner})


# Keep every unresolved event, all settlement and promotion anchors, the last
# review and the sequence high-water mark. Remaining sequence numbers are never
# renumbered. A client can continue reading with any earlier 'after' cursor.
_OLD_DETAIL = """FROM ai_operations o JOIN ai_events e ON e.operation_id=o.id
    WHERE o.status IN ('completed','failed','expired','reconciled','paused','canceled')
    AND o.cost_micros IS NOT NULL
    AND o.closed_at < statement_timestamp() - interval '2160 hours'
    AND o.settled_at < statement_timestamp() - interval '2160 hours'
    AND e.created_at < statement_timestamp() - interval '2160 hours'
    AND e.sequence < o.sequence AND (
        e.type IN ('queued','leased','running') OR
        (e.type='reviewed' AND EXISTS (
            SELECT 1 FROM ai_events later WHERE later.operation_id=e.operation_id
            AND later.type='reviewed' AND later.sequence>e.sequence)))"""


def _compact_events(conn, owner, operation_id=None):
    """Owner lock held. Compact at recovery, new work and individual history reads."""
    target = ""
    values = {"owner": owner}
    if operation_id is not None:
        target = " AND o.id=:operation"
        values["operation"] = operation_id
    conn.execute(sql(f"""DELETE FROM ai_events WHERE (operation_id,sequence) IN (
        SELECT e.operation_id,e.sequence {_OLD_DETAIL} AND o.owner_id=:owner{target})"""), values)


def _recover_owner(conn, owner):
    _retire_memory(conn, owner)
    # A timed-out sender is never requeued. Keep the full reservation until
    # its fenced usage arrives or the owner explicitly accounts for the hold.
    rows = _many(conn, """SELECT o.id,o.dispatched_at FROM ai_operations o
        JOIN ai_previews p ON p.id=o.preview_id
        WHERE o.owner_id=:owner AND o.closed_at IS NULL AND
        (o.lease_until <= clock_timestamp() OR
         (o.dispatched_at IS NULL AND p.expires_at <= clock_timestamp())) FOR UPDATE OF o""", owner=owner)
    for row in rows:
        if row["dispatched_at"] is None:
            _stop(conn, row["id"], "expired", "approval_or_lease_expired")
        else:
            conn.execute(sql("""UPDATE ai_operations SET status='uncertain',reason='lease_expired',
                lease_until=NULL,closed_at=clock_timestamp() WHERE id=:id"""), {"id": row["id"]})
            _event(conn, row["id"], "uncertain")
    conn.execute(sql("""UPDATE ai_previews p SET body=NULL,question=NULL,pins='{}'::jsonb
        WHERE owner_id=:owner AND expires_at<=statement_timestamp() AND body IS NOT NULL
        AND NOT EXISTS (SELECT 1 FROM ai_operations o WHERE o.preview_id=p.id)"""), {"owner": owner})
    return len(rows)


def _owner_lock(conn, owner):
    lock(conn, "ai-owner:" + str(owner))


def recover(engine):
    """Startup and periodic maintenance. No return of content or resumption."""
    with engine.connect() as conn:
        owners = conn.execute(sql(f"""SELECT owner_id FROM ai_operations WHERE closed_at IS NULL
            UNION SELECT owner_id FROM ai_owner_memory
                WHERE retired_at IS NULL AND expires_at<=statement_timestamp()
            UNION SELECT p.owner_id FROM ai_previews p WHERE p.body IS NOT NULL
                AND (p.expires_at<=statement_timestamp() OR {_RETIRED_INPUT})
            UNION SELECT o.owner_id {_OLD_DETAIL}""")).scalars().all()
    count = 0
    for owner in owners:
        with engine.begin() as conn:
            _owner_lock(conn, owner)
            count += _recover_owner(conn, owner)
            _compact_events(conn, owner)
    return count


def _budget(conn, owner):
    return _one(conn, """SELECT
        coalesce(sum(o.cost_micros) FILTER (WHERE
            o.settled_at >= date_trunc('day',clock_timestamp(),'UTC')),0)::bigint AS spent_micros,
        coalesce(sum(p.reserve_micros) FILTER (WHERE
            o.dispatched_at IS NOT NULL AND o.settled_at IS NULL),0)::bigint AS reserved_micros
        FROM ai_operations o JOIN ai_previews p ON p.id=o.preview_id WHERE o.owner_id=:owner""", owner=owner)


_OP = """SELECT o.id,p.scope,p.case_id,o.thread_id,p.parent_id,p.branch,p.role,p.question,
    o.status,o.reason,p.pins,o.result,o.usage,o.cost_micros,p.reserve_micros,o.created_at,
    o.promoted,o.review,o.fence,o.sequence,o.investigation_id,p.body_sha256,
    o.dispatched_at,o.settled_at,false AS restored
    FROM ai_operations o JOIN ai_previews p ON o.preview_id=p.id """
_THREAD = """SELECT id,case_id,scope,title,archived,created_at,updated_at,false AS restored FROM ai_threads """


class Journal:
    """One principal and one authenticated session. guard(conn) raises or denies with False."""

    def __init__(self, engine, principal_id, session_hash, guard, *, current_inputs=None):
        self.current_inputs = current_inputs
        _require(_matches(HEX, session_hash) and callable(guard))
        self.engine, self.owner = engine, _uuid(principal_id)
        self.session, self.guard = session_hash, guard

    def _check(self, conn, case_id=None, *, write=False, revision=None):
        _require(self.guard(conn) is not False, "forbidden")
        if case_id is not None:
            row = _one(conn, """SELECT g.can_write,c.revision FROM case_grants g JOIN cases c ON c.id=g.case_id
                WHERE g.principal_id=:owner AND c.id=:case FOR SHARE OF g,c""",
                case=_uuid(case_id), owner=self.owner)
            _require(row and (not write or row["can_write"]), "forbidden")
            if revision is not None:
                _require(row["revision"] == revision, "stale")

    @contextmanager
    def _tx(self, conn=None):
        if conn is None:
            with self.engine.begin() as owned:
                with self._tx(owned) as current:
                    yield current
            return
        _require(conn.engine is self.engine and conn.in_transaction(), "invalid")
        _owner_lock(conn, self.owner)
        self._check(conn)
        _recover_owner(conn, self.owner)
        yield conn

    def _get(self, conn, operation_id, *, write=False, current=False):
        row = _one(conn, _OP + """WHERE o.owner_id=:owner AND o.id=:id AND NOT o.deleted
            AND (NOT :current OR p.session_hash=:session)""",
            owner=self.owner, id=_uuid(operation_id), current=current, session=self.session)
        if row is None and not write and not current:
            return self._imported(conn, operation_id, item=True)
        _require(row, "not_found")
        self._check(conn, row["case_id"], write=write,
                    revision=row["pins"].get("case_revision") if current else None)
        return row

    def get(self, operation_id):
        with self._tx() as conn:
            return self._get(conn, operation_id)

    def budget(self):
        with self._tx() as conn:
            return _budget(conn, self.owner)

    def operations(self, case_id=None):
        with self._tx() as conn:
            self._check(conn, case_id)
            rows = _many(conn, _OP + """WHERE o.owner_id=:owner AND NOT o.deleted
                AND p.case_id IS NOT DISTINCT FROM :case AND p.scope <> 'diagnostic'
                ORDER BY o.created_at DESC,o.id LIMIT 256""", owner=self.owner, case=case_id)
            for thread in self._restored(conn, case_id):
                rows.extend(thread["items"])
            return sorted(rows, key=lambda op: op["created_at"], reverse=True)[:256]

    def events(self, operation_id, after=0):
        _require(_integer(after))
        with self._tx() as conn:
            row = self._get(conn, operation_id)
            if row["restored"]:
                return []
            if row["settled_at"] is not None:
                _compact_events(conn, self.owner, operation_id)
            return _many(conn, """SELECT sequence,type,created_at FROM ai_events
                WHERE operation_id=:id AND sequence>:after ORDER BY sequence LIMIT 128""",
                id=operation_id, after=after)

    def _thread(self, conn, thread_id, *, write=False):
        row = _one(conn, _THREAD + "WHERE owner_id=:owner AND id=:id AND NOT deleted",
                   owner=self.owner, id=_uuid(thread_id))
        if row is None and not write:
            return self._imported(conn, thread_id, item=False)
        _require(row, "not_found")
        self._check(conn, row["case_id"], write=write)
        return row

    def _detail(self, conn, thread_id):
        row = self._thread(conn, thread_id)
        if not row["restored"]:
            row["items"] = _many(conn, _OP + """WHERE o.owner_id=:owner AND o.thread_id=:id
                AND NOT o.deleted ORDER BY o.created_at,o.id""", owner=self.owner, id=thread_id)
            row["promotions"] = _many(conn, """SELECT o.id AS operation_id,p.parent_id,e.created_at
                FROM ai_operations o JOIN ai_previews p ON p.id=o.preview_id
                JOIN ai_operations parent ON parent.id=p.parent_id
                JOIN ai_events e ON e.operation_id=o.id AND e.type='promoted'
                WHERE parent.thread_id=:id AND o.promoted AND NOT o.deleted ORDER BY e.created_at""", id=thread_id)
        return row

    def thread(self, thread_id):
        with self._tx() as conn:
            return self._detail(conn, thread_id)

    def threads(self, case_id=None):
        with self._tx() as conn:
            self._check(conn, case_id)
            rows = _many(conn, _THREAD + """WHERE owner_id=:owner AND NOT deleted AND
                case_id IS NOT DISTINCT FROM :case ORDER BY updated_at DESC,id LIMIT 256""",
                owner=self.owner, case=case_id)
            rows.extend({k: v for k, v in t.items() if k not in ("items", "promotions")}
                        for t in self._restored(conn, case_id))
            return sorted(rows, key=lambda t: t["updated_at"], reverse=True)[:256]

    def _context(self, conn, scope, case_id, thread_id, parent_id, branch, role):
        if parent_id is not None:
            parent = self._get(conn, parent_id, write=True)
            _require(parent["scope"] == scope and parent["case_id"] == case_id
                     and parent["status"] == "completed", "stale")
            _require(thread_id in (None, parent["thread_id"]), "conflict")
            thread_id = parent["thread_id"]
        else:
            _require(not branch and role not in {"verifier", "reporter"})
        if thread_id is not None:
            thread = self._thread(conn, thread_id, write=True)
            _require(thread["scope"] == scope and thread["case_id"] == case_id
                     and not thread["archived"], "stale")
        return thread_id

    def preview(self, *, scope, case_id, question, body, pins, reserve_micros,
                thread_id=None, parent_id=None, branch=False, role="investigator"):
        _require(type(pins) is dict and type(branch) is bool and _string(question, 16000))
        _require(type(body) is bytes and 1 <= len(body) <= 1_048_576)
        _require(scope in ("case", "standalone", "diagnostic") and (scope == "case") == (case_id is not None))
        _require(role in ROLES and (scope == "diagnostic") == (role == "diagnostic"))
        _require(scope != "diagnostic" or (not parent_id and not thread_id and not branch))
        _require(scope != "standalone" or role == "chat")
        _require(_integer(reserve_micros, 1, RUN_MICROS), "budget")
        _require(_integer(pins.get("estimated_input"), 1, 48_000) and _integer(pins.get("max_tokens"), 1, 6_000))
        _require(case_id is None or _integer(pins.get("case_revision"), 1))
        _require(case_id is not None or not pins.get("passages"))
        with self.engine.begin() as conn:
            # Take the restore slot before the owner lock, as in package publication.
            from services.api.case_restore import guard_create
            guard_create(conn)
            with self._tx(conn):
                self._check(conn, case_id, write=True, revision=pins.get("case_revision"))
                thread_id = self._context(conn, scope, case_id, thread_id, parent_id, branch, role)
                _compact_events(conn, self.owner)
                return _one(conn, """INSERT INTO ai_previews(id,owner_id,session_hash,scope,case_id,thread_id,
                    parent_id,branch,role,question,body,body_sha256,pins,reserve_micros) VALUES
                    (:id,:owner,:session,:scope,:case,:thread,:parent,:branch,:role,:question,:body,:sha,
                     CAST(:pins AS jsonb),:reserve) RETURNING id,expires_at,body_sha256""",
                    id=uuid4(), owner=self.owner, session=self.session, scope=scope, case=case_id,
                    thread=thread_id, parent=parent_id, branch=branch, role=role, question=question,
                    body=body, sha=sha256(body).hexdigest(), pins=_json(pins), reserve=reserve_micros)

    def _preview(self, conn, preview_id):
        p = _one(conn, """SELECT id,scope,case_id,thread_id,parent_id,branch,role,question,body,
            body_sha256,pins,reserve_micros,expires_at,expires_at>clock_timestamp() AS valid
            FROM ai_previews WHERE owner_id=:owner AND session_hash=:session AND id=:id FOR UPDATE""",
            owner=self.owner, session=self.session, id=_uuid(preview_id))
        _require(p, "not_found")
        _require(p.pop("valid"), "expired")
        _require(p["body"] is not None and sha256(p["body"]).hexdigest() == p["body_sha256"], "stale")
        self._check(conn, p["case_id"], write=True, revision=p["pins"].get("case_revision"))
        if self.current_inputs:
            self.current_inputs(conn, p["case_id"], p["pins"])
        self._context(conn, p["scope"], p["case_id"], p["thread_id"], p["parent_id"], p["branch"], p["role"])
        return p

    def get_preview(self, preview_id):
        """For trusted server-side verification only. Never return this whole row to the client."""
        with self._tx() as conn:
            return self._preview(conn, preview_id)

    def approve(self, preview_id, key, body_sha256):
        _require(_string(key, 256) and _matches(HEX, body_sha256))
        key_hash = sha256(key.encode()).hexdigest()
        with self._tx() as conn:
            prior = _one(conn, """SELECT o.id,o.key_hash,o.preview_id,p.session_hash,p.body_sha256
                FROM ai_operations o JOIN ai_previews p ON p.id=o.preview_id
                WHERE o.owner_id=:owner AND (o.key_hash=:key OR p.id=:preview) LIMIT 1""",
                owner=self.owner, key=key_hash, preview=_uuid(preview_id))
            if prior:
                _require(prior["key_hash"] == key_hash and prior["preview_id"] == preview_id
                         and prior["session_hash"] == self.session and prior["body_sha256"] == body_sha256,
                         "conflict")
                return self._get(conn, prior["id"], write=True)
            p = self._preview(conn, preview_id)
            _require(p["body_sha256"] == body_sha256, "conflict")
            op_id = uuid4()
            thread = p["thread_id"]
            if p["scope"] != "diagnostic" and (thread is None or p["branch"]):
                thread = uuid4()
                conn.execute(sql("""INSERT INTO ai_threads(id,owner_id,scope,case_id,title)
                    VALUES (:id,:owner,:scope,:case,:title)"""),
                    {"id": thread, "owner": self.owner, "scope": p["scope"],
                     "case": p["case_id"], "title": p["question"].strip()[:120]})
            elif thread is not None:
                self._touch(conn, thread)
            run = op_id
            if p["parent_id"] and p["role"] in ("verifier", "reporter"):
                run = self._get(conn, p["parent_id"], write=True)["investigation_id"]
            conn.execute(sql("""INSERT INTO ai_operations(id,owner_id,preview_id,key_hash,
                investigation_id,thread_id,status) VALUES (:id,:owner,:preview,:key,:run,:thread,'queued')"""),
                {"id": op_id, "owner": self.owner, "preview": preview_id, "key": key_hash,
                 "run": run, "thread": thread})
            _event(conn, op_id, "queued")
            return self._get(conn, op_id, write=True, current=True)

    def claim(self, operation_id):
        with self._tx() as conn:
            op = self._get(conn, operation_id, write=True, current=True)
            _require(op["status"] == "queued", "conflict")
            conn.execute(sql("""UPDATE ai_operations SET status='leased',fence=fence+1,
                lease_until=clock_timestamp()+interval '30 seconds' WHERE id=:id"""), {"id": operation_id})
            _event(conn, operation_id, "leased")
            return self._get(conn, operation_id, write=True, current=True)

    def _limits(self, conn, op):
        prior = _one(conn, """SELECT count(*) AS calls,
                coalesce(sum(greatest((p.pins->>'estimated_input')::bigint,
                    (o.usage->>'input_tokens')::bigint)),0) AS inputs,
                coalesce(sum(greatest((p.pins->>'max_tokens')::bigint,
                    (o.usage->>'output_tokens')::bigint)),0) AS outputs,
                coalesce(sum(CASE WHEN o.closed_at IS NULL OR o.status IN ('uncertain','reconciled')
                     THEN 90 ELSE greatest(0,extract(epoch FROM o.closed_at-o.dispatched_at)) END),0) AS seconds,
                coalesce(sum(coalesce(o.cost_micros,p.reserve_micros)),0) AS micros
            FROM ai_operations o JOIN ai_previews p ON o.preview_id=p.id
            WHERE o.owner_id=:owner AND o.investigation_id=:run AND o.dispatched_at IS NOT NULL""",
            owner=self.owner, run=op["investigation_id"])
        _run_limits(prior["calls"] + 1, prior["inputs"] + op["pins"]["estimated_input"],
                    prior["outputs"] + op["pins"]["max_tokens"], prior["micros"] + op["reserve_micros"],
                    prior["seconds"] + 90)
        budget = _budget(conn, self.owner)
        _require(sum(budget.values()) + op["reserve_micros"] <= DAILY_MICROS, "budget")
        _require(not _one(conn, """SELECT id FROM ai_operations WHERE owner_id=:owner
            AND dispatched_at IS NOT NULL AND closed_at IS NULL LIMIT 1""", owner=self.owner), "busy")

    def dispatch(self, operation_id, fence):
        """The only dispatch permit. Return the exact bytes after successful commit."""
        _require(_integer(fence, 1))
        with self._tx() as conn:
            op = self._get(conn, operation_id, write=True, current=True)
            _require(op["status"] == "leased" and op["fence"] == fence, "stale")
            info = _one(conn, "SELECT preview_id FROM ai_operations WHERE id=:id", id=operation_id)
            preview = self._preview(conn, info["preview_id"])
            self._limits(conn, op)
            self._check(conn, preview["case_id"], write=True, revision=preview["pins"].get("case_revision"))
            _require(_one(conn, """UPDATE ai_previews SET consumed_at=clock_timestamp(),body=NULL
                WHERE id=:id AND consumed_at IS NULL AND expires_at>clock_timestamp()
                AND body IS NOT NULL RETURNING id""", id=info["preview_id"]), "expired")
            _require(_one(conn, """UPDATE ai_operations SET status='running',dispatched_at=clock_timestamp(),
                lease_until=clock_timestamp()+interval '30 seconds'
                WHERE id=:id AND status='leased' AND fence=:fence AND lease_until>clock_timestamp()
                AND dispatched_at IS NULL RETURNING id""", id=operation_id, fence=fence), "stale")
            _event(conn, operation_id, "running")
            return dict(self._get(conn, operation_id, write=True, current=True), body=preview["body"])

    def renew(self, operation_id, fence):
        _require(_integer(fence, 1))
        with self._tx() as conn:
            op = self._get(conn, operation_id, write=True, current=True)
            if self.current_inputs:
                self.current_inputs(conn, op["case_id"], op["pins"])
            return bool(_one(conn, """UPDATE ai_operations SET lease_until=clock_timestamp()+interval '30 seconds'
                WHERE id=:id AND fence=:fence AND status IN ('running','leased')
                AND lease_until>clock_timestamp() AND
                  (dispatched_at IS NULL OR dispatched_at>clock_timestamp()-interval '90 seconds')
                RETURNING id""", id=operation_id, fence=fence))

    def _touch(self, conn, thread_id):
        if thread_id is not None:
            conn.execute(sql("UPDATE ai_threads SET updated_at=clock_timestamp() WHERE id=:id"), {"id": thread_id})

    def finish(self, operation_id, fence, *, status="completed", result=None, usage=None,
               cost_micros=None, reason=None):
        """Settle exactly once. On lost authority keep accounting only, then deny the caller."""
        _require(status in ("completed", "failed", "uncertain", "canceled") and _integer(fence, 1))
        _require(reason is None or _matches(REASON, reason))
        _require(cost_micros is None or _integer(cost_micros))
        _usage(usage)
        _require(status != "completed" or type(result) is dict)
        denied = False
        with self.engine.begin() as conn:
            _owner_lock(conn, self.owner)
            row = _one(conn, """SELECT o.status,o.dispatched_at,o.closed_at,o.settled_at,o.deleted,
                o.thread_id,p.case_id,p.pins,p.reserve_micros FROM ai_operations o
                JOIN ai_previews p ON p.id=o.preview_id WHERE o.id=:id AND o.owner_id=:owner
                AND p.session_hash=:session AND o.fence=:fence FOR UPDATE OF o""",
                id=_uuid(operation_id), owner=self.owner, session=self.session, fence=fence)
            _require(row, "stale")
            try:
                with conn.begin_nested():
                    self._check(conn, row["case_id"], write=True, revision=row["pins"].get("case_revision"))
                    if self.current_inputs:
                        self.current_inputs(conn, row["case_id"], row["pins"])
            except Exception:
                denied = True
            if row["settled_at"] is not None:
                # An acknowledgement may have been lost. Never replace the first result.
                _require(not denied, "forbidden")
                return self._get(conn, operation_id)
            if row["dispatched_at"] is None:
                _require(status != "completed" and cost_micros in (None, 0), "stale")
                _stop(conn, operation_id, "failed" if denied or status != "canceled" else status,
                      "revoked" if denied else reason)
            else:
                late = row["closed_at"] is not None
                if late:
                    # A fenced late receipt may settle the hold, never publish or
                    # rewrite history or substitute a partial usage measurement.
                    status = row["status"]
                    _require(cost_micros is not None, "stale")
                elif row["status"] == "canceled" or row["deleted"]:
                    status, reason = "canceled", "canceled"
                elif denied:
                    status, reason = "failed", "revoked"
                elif not _one(conn, """SELECT id FROM ai_operations WHERE id=:id
                    AND lease_until>clock_timestamp() AND
                    dispatched_at>clock_timestamp()-interval '90 seconds'""", id=operation_id):
                    status, reason = "uncertain", "lease_expired"
                elif cost_micros is not None and cost_micros > row["reserve_micros"]:
                    status, reason = "failed", "overrun"
                elif usage and ((usage["input_tokens"] or 0) > row["pins"]["estimated_input"] or
                                (usage["output_tokens"] or 0) > row["pins"]["max_tokens"]):
                    status, reason = "failed", "overrun"
                if cost_micros is None:
                    status, reason = "uncertain", reason or "unknown_cost"
                if status == "completed" and (not usage or None in (usage["input_tokens"], usage["output_tokens"])):
                    status, reason = "uncertain", "missing_usage"
                payload = _json(result) if status == "completed" else None
                conn.execute(sql("""UPDATE ai_operations SET status=:status,
                    reason=CASE WHEN :late THEN reason ELSE :reason END,
                    usage=coalesce(CAST(:usage AS jsonb),usage),cost_micros=:cost,
                    settled_at=CASE WHEN :known THEN clock_timestamp() END,
                    closed_at=coalesce(closed_at,clock_timestamp()),lease_until=NULL,
                    result=CAST(:result AS jsonb) WHERE id=:id"""),
                    {"status": status, "reason": reason, "late": late, "known": cost_micros is not None,
                     "usage": _json(usage) if usage is not None else None, "cost": cost_micros,
                     "result": payload, "id": operation_id})
                _event(conn, operation_id, "settled" if late else status)
                self._touch(conn, row["thread_id"])
            if not denied and not row["deleted"]:
                saved = _one(conn, _OP + "WHERE o.id=:id", id=operation_id)
            else:
                denied = True
        _require(not denied, "forbidden")
        return saved

    def cancel(self, operation_id, pause=False):
        _require(type(pause) is bool)
        with self._tx() as conn:
            op = self._get(conn, operation_id, write=True)
            if op["status"] in ("queued", "leased"):
                _stop(conn, operation_id, "paused" if pause else "canceled", "owner_request")
            elif op["status"] == "running":
                # Keep the in-flight slot and hold until closure or lease loss.
                conn.execute(sql("""UPDATE ai_operations SET status='canceled',reason='owner_request'
                    WHERE id=:id"""), {"id": operation_id})
                _event(conn, operation_id, "canceled")
            return self._get(conn, operation_id)

    def reconcile(self, operation_id):
        with self._tx() as conn:
            op = self._get(conn, operation_id, write=True)
            if op["status"] == "reconciled":
                return op
            _require(op["status"] == "uncertain" and op["settled_at"] is None, "conflict")
            conn.execute(sql("""UPDATE ai_operations SET status='reconciled',reason='ceiling_charged',
                cost_micros=:cost,settled_at=clock_timestamp() WHERE id=:id"""),
                {"id": operation_id, "cost": op["reserve_micros"]})
            _event(conn, operation_id, "reconciled")
            return self._get(conn, operation_id)

    def review(self, operation_id, decision, text, *, expected=None):
        _require(decision in ("agree", "disagree", "comment") and type(text) is str and len(text) <= 4000)
        _require(decision != "comment" or text.strip())
        with self._tx() as conn:
            op = self._get(conn, operation_id, write=True)
            _require(op["status"] == "completed" and op["case_id"] is not None, "conflict")
            review = {"decision": decision, "text": text}
            if op["review"] != review:
                _require(op["review"] == expected, "conflict")
                conn.execute(sql("UPDATE ai_operations SET review=CAST(:review AS jsonb) WHERE id=:id"),
                             {"review": _json(review), "id": operation_id})
                _event(conn, operation_id, "reviewed")
                self._touch(conn, op["thread_id"])
            return self._get(conn, operation_id)

    def promote(self, operation_id):
        with self._tx() as conn:
            op = self._get(conn, operation_id, write=True)
            _require(op["branch"] and op["status"] == "completed", "conflict")
            parent = self._get(conn, op["parent_id"], write=True)
            target = self._thread(conn, parent["thread_id"], write=True)
            _require(not target["archived"] and op["case_id"] == parent["case_id"]
                     and target["id"] != op["thread_id"], "conflict")
            if not op["promoted"]:
                conn.execute(sql("UPDATE ai_operations SET promoted=true WHERE id=:id"), {"id": operation_id})
                _event(conn, operation_id, "promoted")
                self._touch(conn, target["id"])
            return self._detail(conn, target["id"])

    def update_thread(self, thread_id, *, title=None, archived=None, delete=False):
        _require(type(delete) is bool and (archived is None or type(archived) is bool))
        _require(title is None or _string(title, 200))
        _require(not delete or (title is None and archived is None))
        with self._tx() as conn:
            self._thread(conn, thread_id, write=True)
            if delete:
                # Never hide the only user-visible path to resolving an
                # outstanding charge. An archive can still stop active work.
                _require(not _one(conn, """SELECT id FROM ai_operations WHERE thread_id=:thread
                    AND dispatched_at IS NOT NULL AND settled_at IS NULL LIMIT 1""", thread=thread_id), "busy")
                # Refuse implicit destruction of dependent branches. The owner
                # must delete these explicitly before their source thread.
                _require(not _one(conn, """SELECT o.id FROM ai_operations o
                    JOIN ai_previews p ON p.id=o.preview_id JOIN ai_operations parent ON parent.id=p.parent_id
                    WHERE parent.thread_id=:thread AND o.thread_id<>:thread AND NOT o.deleted LIMIT 1""",
                    thread=thread_id), "dependent_branch")
            if delete or archived:
                active = _many(conn, """SELECT id,status FROM ai_operations
                    WHERE thread_id=:thread AND closed_at IS NULL""", thread=thread_id)
                for op in active:
                    if op["status"] in ("queued", "leased"):
                        _stop(conn, op["id"], "canceled", "thread_retired")
                    elif op["status"] == "running":
                        conn.execute(sql("UPDATE ai_operations SET status='canceled' WHERE id=:id"), {"id": op["id"]})
                        _event(conn, op["id"], "canceled")
                conn.execute(sql("""UPDATE ai_previews p SET body=NULL,question=NULL,pins='{}'::jsonb
                    WHERE thread_id=:thread AND NOT EXISTS
                    (SELECT 1 FROM ai_operations o WHERE o.preview_id=p.id)"""), {"thread": thread_id})
            if delete:
                removed = _many(conn, """UPDATE ai_operations SET deleted=true,result=NULL,review=NULL,
                    promoted=false WHERE thread_id=:thread RETURNING id,preview_id""", thread=thread_id)
                for row in removed:
                    conn.execute(sql("""UPDATE ai_previews SET body=NULL,question=NULL,
                        pins=jsonb_build_object('estimated_input',pins->'estimated_input','max_tokens',pins->'max_tokens')
                        WHERE id=:id"""), {"id": row["preview_id"]})
                    _event(conn, row["id"], "deleted")
                title, archived = "Deleted", True
            conn.execute(sql("""UPDATE ai_threads SET title=coalesce(:title,title),archived=coalesce(:archived,archived),
                deleted=:delete,updated_at=clock_timestamp() WHERE id=:id"""),
                {"id": thread_id, "title": title, "archived": archived, "delete": delete})
            return {"id": thread_id, "deleted": True} if delete else self._detail(conn, thread_id)

    def _archive(self, conn, case_id):
        archived = _one(conn, """SELECT history FROM ai_restored_history
            WHERE case_id=:case AND owner_id=:owner""", case=case_id, owner=self.owner)
        return validate_history(archived["history"], case_id) if archived else None

    def restored_history(self, case_id, conn=None):
        """Read back the verified import independently of any later live turns."""
        with self._tx(conn) as c:
            self._check(c, _uuid(case_id))
            return self._archive(c, case_id)

    def _restored(self, conn, case_id):
        history = self._archive(conn, case_id) if case_id is not None else None
        if history is None:
            return []
        threads = history["threads"]
        turns = {}
        for t in threads:
            t.update(id=UUID(t["id"]), scope="case", case_id=case_id, restored=True, promotions=[],
                     created_at=datetime.fromisoformat(t["created_at"]), updated_at=datetime.fromisoformat(t["updated_at"]))
            for op in t["items"]:
                op.update(id=UUID(op["id"]), thread_id=t["id"], scope="case", case_id=case_id, restored=True,
                          parent_id=UUID(op["parent_id"]) if op["parent_id"] else None, reserve_micros=0,
                          created_at=datetime.fromisoformat(op["created_at"]))
                turns[op["id"]] = t
        for t in threads:
            for op in t["items"]:
                if op["promoted"]:
                    turns[op["parent_id"]]["promotions"].append(dict(operation_id=op["id"],
                                                                    parent_id=op["parent_id"], created_at=None))
        return threads

    def _imported(self, conn, identity, *, item):
        row = _one(conn, """SELECT h.case_id FROM ai_restored_history h
            JOIN ai_restored_ids i ON i.case_id=h.case_id WHERE h.owner_id=:owner AND i.id=:id""",
            owner=self.owner, id=identity)
        _require(row, "not_found")
        self._check(conn, row["case_id"])
        for thread in self._restored(conn, row["case_id"]):
            for record in thread["items"] if item else [thread]:
                if record["id"] == identity:
                    return record
        raise JournalError("not_found")

    def export_history(self, case_id, conn=None):
        with self._tx(conn) as c:
            self._check(c, _uuid(case_id))
            data = {"version": 1, "case_id": str(case_id), "threads": []}
            threads = _many(c, _THREAD + """WHERE owner_id=:owner AND case_id=:case AND NOT deleted
                ORDER BY created_at,id LIMIT 257""", owner=self.owner, case=case_id)
            _require(len(threads) <= 256)
            threads.extend(self._restored(c, case_id))
            for thread in threads:
                turns = thread.get("items")
                if turns is None:
                    turns = _many(c, _OP + """WHERE o.thread_id=:thread AND NOT o.deleted
                        ORDER BY o.created_at,o.id LIMIT 257""", thread=thread["id"])
                t = {k: thread[k] for k in THREAD_FIELDS if k != "items"}
                t.update(id=str(thread["id"]), created_at=thread["created_at"].isoformat(),
                         updated_at=thread["updated_at"].isoformat(), items=[])
                for op in turns:
                    _require(op["status"] in FINAL, "busy")
                    _require(op["restored"] or op["status"] != "canceled" or op["settled_at"] is not None, "busy")
                    p = op["pins"]
                    item = {k: op[k] for k in ITEM_FIELDS}
                    item.update(id=str(op["id"]), thread_id=t["id"], created_at=op["created_at"].isoformat(),
                                parent_id=str(op["parent_id"]) if op["parent_id"] else None,
                                pins={"case_revision": p["case_revision"], "passages": p.get("passages", [])})
                    t["items"].append(item)
                data["threads"].append(t)
            return validate_history(data, case_id)

    def restore_history(self, case_id, history, conn=None):
        history = validate_history(history, _uuid(case_id))
        with self._tx(conn) as c:
            self._check(c, case_id, write=True)
            existing = _one(c, "SELECT owner_id,history FROM ai_restored_history WHERE case_id=:case", case=case_id)
            if existing is not None:
                _require(existing["owner_id"] == self.owner and _json(existing["history"], HISTORY_LIMIT)
                         == _json(history, HISTORY_LIMIT), "conflict")
                return history
            _require(not _one(c, """SELECT id FROM ai_threads WHERE case_id=:case
                UNION ALL SELECT id FROM ai_previews WHERE case_id=:case
                UNION ALL SELECT id FROM ai_owner_memory WHERE case_id=:case LIMIT 1""", case=case_id), "conflict")
            ids = [UUID(node["id"]) for thread in history["threads"] for node in [thread, *thread["items"]]]
            if ids:
                _require(not _one(c, """SELECT id FROM (
                    SELECT id FROM ai_threads UNION ALL SELECT id FROM ai_operations UNION ALL
                    SELECT id FROM ai_restored_ids) records WHERE id=ANY(:ids) LIMIT 1""", ids=ids), "conflict")
            c.execute(sql("""INSERT INTO ai_restored_history(case_id,owner_id,history)
                VALUES (:case,:owner,CAST(:history AS jsonb))"""),
                {"case": case_id, "owner": self.owner, "history": _json(history, HISTORY_LIMIT)})
            if ids:
                c.execute(sql("INSERT INTO ai_restored_ids(id,case_id) VALUES (:id,:case)"),
                          [{"id": identity, "case": case_id} for identity in ids])
            return history


THREAD_FIELDS = {"id", "title", "archived", "created_at", "updated_at", "items"}
ITEM_FIELDS = {"id", "thread_id", "parent_id", "branch", "promoted", "role", "question", "status",
               "reason", "pins", "result", "usage", "cost_micros", "created_at", "review"}
PASSAGE_FIELDS = {"association_id", "revision", "sha256", "start", "end", "alias", "passage_sha256"}


def _identity(value):
    _require(type(value) is str and len(value) == 36 and str(_uuid(UUID(value))) == value)
    return value


def _timestamp(value):
    _require(_string(value, 48))
    date = datetime.fromisoformat(value)
    _require(date.tzinfo is not None and date.isoformat() == value)
    return date


def _validate_turn(op):
    _require(type(op) is dict and set(op) == ITEM_FIELDS)
    _identity(op["id"])
    _timestamp(op["created_at"])
    _require(_string(op["question"], 16000) and op["role"] in ROLES - {"diagnostic"})
    _require(op["status"] in FINAL and (op["reason"] is None or _matches(REASON, op["reason"])))
    _require(type(op["branch"]) is bool and type(op["promoted"]) is bool)
    if op["promoted"]:
        _require(op["branch"] and op["status"] == "completed")
    if op["parent_id"] is not None:
        _identity(op["parent_id"])
    else:
        _require(not op["branch"])
    _usage(op["usage"])
    _require(op["cost_micros"] is None or _integer(op["cost_micros"]))
    if op["status"] == "completed":
        _require(type(op["result"]) is dict and op["cost_micros"] is not None)
        _json(op["result"])
    else:
        _require(op["result"] is None and op["review"] is None)
    if op["review"] is not None:
        review = op["review"]
        _require(type(review) is dict and set(review) == {"decision", "text"})
        _require(review["decision"] in ("agree", "disagree", "comment")
                 and type(review["text"]) is str and len(review["text"]) <= 4000)
    pins = op["pins"]
    _require(type(pins) is dict and set(pins) == {"case_revision", "passages"} and _integer(pins["case_revision"], 1))
    _require(type(pins["passages"]) is list and len(pins["passages"]) <= 8)
    aliases = set()
    for passage in pins["passages"]:
        _require(type(passage) is dict and set(passage) == PASSAGE_FIELDS)
        _identity(passage["association_id"])
        _require(_matches(r"E[1-8]", passage["alias"]) and passage["alias"] not in aliases)
        aliases.add(passage["alias"])
        _require(_matches(HEX, passage["sha256"]) and _matches(HEX, passage["passage_sha256"]))
        _require(_integer(passage["revision"], 1, 2_147_483_647) and _integer(passage["start"])
                 and _integer(passage["end"], passage["start"] + 1, 26_214_400)
                 and passage["end"] - passage["start"] <= 4096)
    _require(sum(p["end"] - p["start"] for p in pins["passages"]) <= 12_000)
    if op["result"] is not None:
        from services.api.ai_disclosure import checked_result
        _require(checked_result(_json(op["result"]), pins["passages"]) == op["result"])


def validate_history(history, case_id):
    """Closed, inert history structure. The package owner verifies source bytes and result semantics."""
    try:
        data = json.loads(_json(history, HISTORY_LIMIT))
        _require(type(data) is dict and set(data) == {"version", "case_id", "threads"})
        _require(_integer(data["version"], 1, 1) and data["case_id"] == str(_uuid(case_id)))
        _require(type(data["threads"]) is list and len(data["threads"]) <= 256)
        ids, turns = set(), {}
        for thread in data["threads"]:
            _require(type(thread) is dict and set(thread) == THREAD_FIELDS)
            _require(_identity(thread["id"]) not in ids and _string(thread["title"], 200))
            ids.add(thread["id"])
            _require(_timestamp(thread["updated_at"]) >= _timestamp(thread["created_at"]))
            _require(type(thread["archived"]) is bool and type(thread["items"]) is list
                     and 1 <= len(thread["items"]) <= 256)
            for op in thread["items"]:
                _validate_turn(op)
                _require(op["thread_id"] == thread["id"] and op["id"] not in ids)
                ids.add(op["id"])
                turns[op["id"]] = op
        _require(len(turns) <= 1024)
        for op in turns.values():
            seen = set()
            while op["parent_id"] is not None:
                parent = turns.get(op["parent_id"])
                _require(parent and parent["status"] == "completed" and parent["id"] not in seen)
                _require(op["branch"] == (op["thread_id"] != parent["thread_id"]))
                seen.add(parent["id"])
                op = parent
        return data
    except (TypeError, ValueError, OverflowError, RecursionError):
        pass
    raise JournalError("invalid_history")

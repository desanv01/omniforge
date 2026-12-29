"""Paired case journal. A case lock serializes revision checks and publication."""
from contextlib import contextmanager
from datetime import datetime, timezone
from hashlib import sha256
import json
from uuid import UUID, uuid4

from sqlalchemy import text

from services.api import db
from services.api.errors import Problem
from . import browser_import
from .contracts import WorkResult
from .store import append_time, unavailable

CAP = 16 << 20
COUNT = 512
READ = {"report", "relation_options", "relation_view", "relation_verify", "edit_open", "edit_preview", "edit_rollback_preview", "source_preview", "source_read", "source_locate", "state", "activity", "redacted"}
LIMIT = 9007199254740991
RELATIONSHIP_VIEW = {"view": "relationships"}


def invalid():
    raise Problem(422, "review_request", "validation", "Check the selected fields and try again.")


def stale():
    raise Problem(409, "review_changed", "conflict", "Review changed. Refresh before continuing.")


def full():
    raise Problem(413, "review_capacity", "validation", "There is insufficient recovery space. Use another case.")


def fields(value, *keys):
    if type(value) is not dict or set(value) != set(keys):
        invalid()


def identifier(value):
    try:
        if type(value) is str and str(UUID(value)) == value:
            return UUID(value)
    except ValueError:
        pass
    invalid()


def instant(value):
    return value.astimezone(timezone.utc).isoformat()


def encoded(value):
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False, allow_nan=False)


class Journal:
    def __init__(self, links):
        self.links = links
        self.version = self.sql("SELECT version FROM review_versions WHERE case_id=:case").scalar_one_or_none() or 0

    def sql(self, sql, **params):
        return self.links.conn.execute(text(sql), {**self.links.scope, **params})

    def current(self, request):
        self.links.require_access(request.access_revision)
        if self.links.revision != request.expected_revision or self.version != request.version:
            stale()

    def bump(self):
        self.version = self.sql("""INSERT INTO review_versions(case_id,version) VALUES (:case,1)
            ON CONFLICT (case_id) DO UPDATE SET version=review_versions.version+1 RETURNING version""").scalar_one()
        if self.version > LIMIT:
            full()

    def records(self, *, record_id=None, kind=None):
        rows = self.sql("""SELECT r.* FROM review_records r JOIN review_locations loc
            ON (r.case_id,r.id,r.owner_id)=(loc.case_id,loc.record_id,loc.owner_id)
            WHERE r.case_id=:case AND r.owner_id=:owner AND r.kind <> 'removed'
            AND (CAST(:record AS uuid) IS NULL OR r.id=:record)
            AND (CAST(:kind AS text) IS NULL OR r.kind=:kind)
            ORDER BY r.seq,r.id FOR SHARE OF loc""", record=record_id, kind=kind).mappings()
        entries = []
        for row in rows:
            if db.digest(row["data"]) != row["digest"]:
                unavailable()
            entries.append(dict(id=str(row["id"]), kind=row["kind"], at=instant(row["at"]),
                                seq=row["seq"], archived=row["archived"], data=row["data"]))
        return entries

    def get(self, record_id, kind=None):
        rows = self.records(record_id=identifier(record_id), kind=kind)
        if not rows:
            unavailable()
        return rows[0]

    def add(self, kind, data, record_id=None):
        identity = record_id or uuid4()
        # A new anchor can cite a restored link whose clock was ahead of ours.
        now, latest, seq = self.sql("""SELECT clock_timestamp(), GREATEST(max(at),
            (SELECT max(created_at) FROM review_links WHERE case_id=:case)), COALESCE(max(seq),0)+1
            FROM review_records WHERE case_id=:case""").one()
        inserted = self.sql("""INSERT INTO review_records (case_id,owner_id,id,seq,at,kind,data,digest)
            VALUES (:case,:owner,:id,:seq,:at,:kind,CAST(:data AS jsonb),:digest)
            ON CONFLICT (case_id,id) DO NOTHING RETURNING id""", id=identity, seq=seq,
            at=append_time(now, latest), kind=kind, data=encoded(data), digest=db.digest(data)).scalar_one_or_none()
        if inserted != identity:
            unavailable()
        self.sql("""INSERT INTO review_locations(case_id,owner_id,record_id)
            VALUES (:case,:owner,:record)""", record=identity)
        return str(identity)

    def remaining(self):
        from .capacity import budget, reserved
        used, count = reserved(self.links.conn, self.links.case_id)
        cap = budget(self.links.conn, self.links.case_id, self.links.owner_id)
        return cap - used, COUNT - count

    def visible_capacity(self, items):
        visible_ids = [identifier(row["id"]) for row in items]
        used = self.sql("""SELECT COALESCE(sum(octet_length(data::text)+512),0)
            FROM review_records WHERE case_id=:case AND owner_id=:owner
            AND id=ANY(CAST(:ids AS uuid[]))""", ids=visible_ids).scalar_one()
        from .capacity import budget
        cap = budget(self.links.conn, self.links.case_id, self.links.owner_id)
        return max(0, cap - used - 32 * 17408 - (512 << 10)), max(0, COUNT - len(items) - 32)

    def action(self, id):
        row = self.sql("""SELECT *, deadline>clock_timestamp() AS fresh FROM review_actions
            WHERE case_id=:case AND owner_id=:owner AND id=:id FOR UPDATE""", id=id).mappings().one_or_none()
        if not row:
            unavailable()
        return row

    def activity(self, before=None):
        rows = self.sql("""SELECT id,action,status,token,at,seq,deadline<=clock_timestamp() AS expired
            FROM review_actions WHERE case_id=:case AND owner_id=:owner
            AND left(action,9)<>'relation_' AND grant_id=:grant AND (CAST(:before AS bigint) IS NULL OR seq<:before) ORDER BY seq DESC,id DESC LIMIT 26""",
                        before=before, grant=self.links.access_revision).mappings().all()
        values = [dict(id=str(r["id"]), action=("approval" if r["token"] and r["status"] == "committed" else r["action"]),
                       at=instant(r["at"]),
                       status="interrupted" if r["expired"] and r["status"] in ("running", "planned")
                       else r["status"]) for r in rows[:25]]
        return values, rows[24]["seq"] if len(rows) > 25 else None

    def respond(self, result):
        return WorkResult(version=self.version, access_revision=self.links.access_revision,
                          case_revision=self.links.revision, result=result)

    def receipt(self, key, fingerprint, action, binding, result, *, status="committed", token=None, id=None):
        # Only the activity timestamp follows history. Approval expiry remains
        # anchored to the actual database clock, even after a future-dated restore.
        now, latest = self.sql("""SELECT clock_timestamp(),max(at) FROM review_actions
            WHERE case_id=:case""").one()
        self.sql("""INSERT INTO review_actions
            (case_id,owner_id,id,at,action,status,key_hash,request_hash,grant_id,binding,base_version,result,token,deadline)
            VALUES (:case,:owner,:id,:at,:action,:status,:key,:fp,:grant,:binding,:version,CAST(:result AS jsonb),:token,
            CASE WHEN CAST(:status AS varchar)='planned' THEN clock_timestamp()+interval '60 seconds' END)""",
                 id=id or uuid4(), at=append_time(now, latest), key=key, fp=fingerprint,
                 grant=self.links.access_revision, binding=binding,
                 action=action, status=status, version=self.version, result=encoded(result), token=token)

    def require_slot(self):
        # Leave space for every live preview to be declined, canceled or settled.
        total, pending = self.sql("""SELECT count(*),count(*) FILTER
            (WHERE status IN ('planned','running','cancel_requested') AND deadline>clock_timestamp())
            FROM review_actions WHERE case_id=:case""").one()
        if total + pending >= 1022 or pending >= 32:
            full()

    def previous(self, key, fingerprint, binding):
        row = self.sql("""SELECT * FROM review_actions WHERE case_id=:case AND owner_id=:owner AND key_hash=:key""",
                       key=key).mappings().one_or_none()
        if row and (row["request_hash"] != fingerprint or row["grant_id"] != self.links.access_revision
                    or row["binding"] != binding):
            stale()
        return row


class _RelationshipSnapshot(Journal):
    """Share one verified, location-locked listing for this read transaction only."""
    _rows = None

    def records(self, *, record_id=None, kind=None):
        if record_id is not None or kind is not None:
            return super().records(record_id=record_id, kind=kind)
        if self._rows is None:
            self._rows = super().records()
        return self._rows


def example_preview():
    from . import example
    return {"kind": "example", "name": "Training handbook", "method": "GET", "url": example.URL,
            "version": example.VERSION, "limit_seconds": 15, "retention": "case until removed",
            "sha256": sha256(example.PAGE).hexdigest()}


def observation(receipt):
    from . import example
    if (receipt["clean"] is not True or receipt["sha256"] != example.SHA256
            or receipt["version"] != example.VERSION):
        stale()
    digest = sha256(example.PAGE).hexdigest()
    entry = dict(sequence=1, occurrence=1, method="GET", resource=example.URL, status=200,
                 started_at=receipt["started_at"], duration_ms=receipt["duration_ms"], mime="text/html",
                 redirect=None, redirect_sequence=None, body=example.PAGE.decode(), body_sha256=digest,
                 body_bytes=len(example.PAGE), omissions=[], path="log.entries[0]")
    return dict(schema_version=1, kind="example", name="Training handbook", origin="controlled", original="exact",
                time_basis="observed", sha256=digest, bytes=len(example.PAGE), input_sha256=digest,
                input_bytes=len(example.PAGE), retain_bodies=True, omissions=[], text=None, start_byte=None,
                end_byte=None, exchanges=[entry], receipt=receipt)


def preview_data(submission):
    if submission == {"kind": "example"}:
        from . import example
        example.require_enabled()
        return example_preview()
    return browser_import.parse_submission(submission)


def seal(j, preview, binding, approval):
    return db.digest([str(j.links.case_id), str(j.links.owner_id), str(j.links.access_revision),
                      j.version, j.links.revision, preview, binding, str(approval)])


def preview(j, request, key, fingerprint, binding, previous):
    j.current(request)
    data = preview_data(request.payload)
    id = previous["id"] if previous else uuid4()
    token = seal(j, data, binding, id)
    if not previous:
        j.require_slot()
        action = "observe" if data["kind"] == "example" else "admit"
        j.receipt(key, fingerprint, action, binding, {}, id=id, token=token, status="planned")
    pending = j.action(id)
    if not pending["fresh"] or pending["status"] != "planned" or pending["token"] != token:
        stale()
    return j.respond(dict(approval_id=str(id), digest=token, expires_at=instant(pending["deadline"]), preview=data))


def approved(j, request, binding):
    payload = request.payload
    id = identifier(payload.get("approval_id"))
    row = j.action(id)
    if row["grant_id"] != j.links.access_revision or row["binding"] != binding:
        stale()
    if request.action in ("cancel", "decline"):
        fields(payload, "approval_id")
        if not row["fresh"] or row["status"] not in ("planned", "running") or (
                request.action == "decline" and row["status"] != "planned"):
            stale()
        status = "declined" if request.action == "decline" else (
            "cancel_requested" if row["status"] == "running" else "canceled")
        j.sql("UPDATE review_actions SET status=:status WHERE case_id=:case AND id=:id", status=status, id=id)
        return dict(id=str(id))
    fields(payload, "approval_id", "digest", *([] if request.action == "observe" else ["submission"]))
    if (not row["fresh"] or row["status"] != "planned" or row["action"] != request.action
            or row["token"] != payload["digest"] or row["base_version"] != j.version):
        stale()
    data = preview_data(payload.get("submission", {"kind": "example"}))
    if seal(j, data, binding, id) != row["token"]:
        stale()
    if request.action == "observe":
        from . import example
        if j.sql("""SELECT EXISTS (SELECT FROM review_actions WHERE case_id=:case
                   AND status IN ('running','cancel_requested','cleanup_pending')
                   AND deadline<=clock_timestamp())""").scalar_one() and example.confirm_idle():
            j.sql("""UPDATE review_actions SET status='interrupted' WHERE case_id=:case
                  AND status IN ('running','cancel_requested','cleanup_pending') AND deadline<=clock_timestamp()""")
        if j.sql("""SELECT EXISTS (SELECT FROM review_actions WHERE case_id=:case AND
                    status IN ('cleanup_pending','running','cancel_requested'))""").scalar_one():
            stale()
        j.sql("""UPDATE review_actions SET status='running',deadline=clock_timestamp()+interval '25 seconds'
                 WHERE case_id=:case AND id=:id""", id=id)
        return None
    j.sql("UPDATE review_actions SET status='committed' WHERE case_id=:case AND id=:id", id=id)
    return dict(id=j.add("browser", data))

def page(j, cursor=None):
    before = None
    context = [str(j.links.case_id), str(j.links.owner_id), str(j.links.access_revision), j.version]
    if cursor is not None:
        if not isinstance(cursor, str) or len(cursor) > 96:
            stale()
        value, _, digest = cursor.partition(".")
        if not value.isascii() or not value.isdigit() or len(value) > 18 or db.digest([context, value]) != digest:
            stale()
        before = int(value)
    values, next_seq = j.activity(before)
    next_cursor = None
    if next_seq is not None:
        value = str(next_seq)
        next_cursor = value + "." + db.digest([context, value])
    return dict(activity=values, next_cursor=next_cursor)


def visible(j):
    from . import relations
    return relations.visible_records(j, _prior_relations(j))


def _prior_relations(j):
    from . import edits
    return edits.visible_records(j, _prior_edits(j))


def _prior_edits(j):
    from . import source_links
    return source_links.visible_records(j, _prior_source_links(j))


def _prior_source_links(j):
    return j.records()


def _scan_status(j, request, items, key, binding):
    # Reuse the original header and request version. Never dispatch a write
    # or infer success from another operation on the same snapshot.
    snapshot = request.payload["scan_snapshot_id"]
    identifier(snapshot)
    if not any(item["kind"] == "snapshot" and item["id"] == snapshot for item in items):
        unavailable()
    if request.version > j.version:
        stale()
    original = request.model_dump(mode="json")
    original.update(action="source_scan", payload={"snapshot_id": snapshot})
    receipt = j.previous(key, db.digest(original), binding)
    if receipt is None:
        return dict(status="unknown", id=None)
    if (receipt["action"] != "source_scan" or receipt["status"] != "committed"
            or receipt["base_version"] != request.version + 1):
        stale()
    result = receipt["result"]
    if not isinstance(result, dict) or not any(
            item["kind"] == "scan" and item["id"] == result.get("id")
            and item["data"]["snapshot_id"] == snapshot for item in items):
        unavailable()
    return dict(status="committed", id=result["id"])


def relationship_page(transaction):
    """Discover grant, verified link excerpts and journal state under one case lock."""
    from . import example
    from time import perf_counter
    from services.api.workbench.measure import current
    from .contracts import RelationshipPage, Work
    available = example.available()
    observed = []
    with transaction(observed=observed) as links:
        journal = _RelationshipSnapshot(links)
        observed.append(journal.version)
        request = Work(action="state", payload=RELATIONSHIP_VIEW, version=0,
                       access_revision=links.access_revision, expected_revision=links.revision)
        started = perf_counter()
        listing = links.listing()
        result = read_action(journal, request, available, None, None)
        timing = current.get()
        if timing:
            timing.projection = perf_counter() - started
        return RelationshipPage(links=listing, state=journal.respond(result))


def read_action(j, request, available, key, binding):
    payload = request.payload
    if request.action == "state":
        status = {}
        if payload == RELATIONSHIP_VIEW:
            # The first state read discovers the journal version. Admission
            # pins the case and grant, and the transaction checks all three
            # again before releasing either projection.
            if request.version:
                j.current(request)
            from . import relations
            status["relation_options"] = relations.dispatch(j, "relation_options", {})
        elif payload:
            fields(payload, "scan_snapshot_id")
        items = visible(j)
        if "scan_snapshot_id" in payload:
            status["scan_status"] = _scan_status(j, request, items, key, binding)
        items = [dict(item, seq=index) for index, item in enumerate(items, 1)]
        remaining, count = j.visible_capacity(items)
        return dict(items=items, **status, **page(j), remaining_bytes=max(0, remaining),
                    remaining_records=max(0, count), example_available=available)
    j.current(request)
    from . import source_links
    if request.action in source_links.READS:
        return source_links.dispatch(j, request.action, payload)
    from . import edits
    if request.action in edits.READS:
        return edits.dispatch(j, request.action, payload)
    from . import relations
    if request.action in relations.READS:
        return relations.dispatch(j, request.action, payload)
    if request.action == "report":
        fields(payload)
        items = visible(j)
        groups = ("browser", "snapshot", "scan", "decision", "copy")
        counts = {name: sum(r["kind"] == kind and not r["archived"] for r in items) for name,kind in zip(
            ("recordings", "snapshots", "scans", "decisions", "copies"), groups)}
        counts["links"] = len(j.links.listing().items)
        return dict(schema_version=1, revision=j.links.revision, counts=counts, omissions=[
            "Original bytes", "Names and identifiers", "Owner text", "Private drafts", "Relationships and locations"])
    if request.action == "activity":
        fields(payload, "cursor")
        return page(j, payload["cursor"])
    fields(payload, "id")
    item = j.get(payload["id"], "browser")
    if item["archived"]:
        stale()
    return {"har": browser_import.redacted_har(item["data"])}


def change(j, action, payload):
    fields(payload, "id")
    item = j.get(payload["id"], "browser")
    record = identifier(item["id"])
    if action == "remove":
        from . import relations
        relations.require_removable(j, record)
        # The tombstone retains sequence and identity only. It carries no submitted bytes.
        j.sql("""UPDATE review_records SET kind='removed',data='{}',digest=:digest
                 WHERE case_id=:case AND id=:id""", id=record, digest=db.digest({}))
    else:
        j.sql("UPDATE review_records SET archived=:archived WHERE case_id=:case AND id=:id",
              id=record, archived=action == "archive")
    return {"id": item["id"]}


def finish(j, request, key, fingerprint, binding, result):
    if request.action not in {"decline","cancel","remove"} and min(j.remaining()) < 0:
        full()
    j.bump()
    j.receipt(key, fingerprint, request.action, binding, result)
    return j.respond(result)


def run_example(transaction, request, key, fingerprint, binding, cleanup):
    from . import example
    approval = identifier(request.payload["approval_id"])

    def canceled():
        try:
            with transaction() as links:
                j = Journal(links)
                j.current(request)
                row = j.action(approval)
                return row["status"] != "running" or not row["fresh"]
        except Exception:
            return True

    try:
        receipt = example.run(approval, canceled)
        with transaction(write=True) as links:
            j = Journal(links)
            j.current(request)
            row = j.action(approval)
            if row["status"] != "running" or not row["fresh"]:
                stale()
            j.sql("UPDATE review_actions SET status='committed' WHERE case_id=:case AND id=:id", id=approval)
            return finish(j, request, key, fingerprint, binding,
                          {"id": j.add("browser", observation(receipt))})
    except Exception as exc:
        status = "cleanup_pending" if getattr(exc, "code", "") == "example_unsettled" else "failed"
        # A revoked session cannot publish. It also cannot suppress the runner's
        # final settlement receipt. The callback only settles this pinned operation.
        cleanup(approval, request.access_revision, binding, status)
        if isinstance(exc, Problem):
            raise
        raise Problem(503, "example_unavailable", "storage", "The isolated example could not finish.") from None


@contextmanager
def admission(tx, request, binding, cleanup):
    started = []
    try:
        with tx as links:
            yield links, started
    except Exception:
        if started:
            cleanup(started[0], request.access_revision, binding, "failed")
        raise


def execute(transaction, request, key, binding, cleanup):
    from . import example
    action = request.action
    key = sha256(key.encode("ascii")).hexdigest()
    fingerprint = db.digest(request.model_dump(mode="json"))
    available = example.available() if action == "state" else False
    observed = []
    tx = transaction(write=action not in READ, observed=observed)
    with admission(tx, request, binding, cleanup) as (links, started):
        links.require_access(request.access_revision)
        if links.revision != request.expected_revision and action in READ:
            stale()
        j = _RelationshipSnapshot(links) if action == "state" and request.payload == RELATIONSHIP_VIEW else Journal(links)
        if action in READ:
            observed.append(j.version)
            return j.respond(read_action(j, request, available, key, binding))
        if action == "observe":
            # The release hold also applies to cached requests. Saved recordings
            # remain available through ordinary authorized reads.
            example.require_enabled()
        previous = j.previous(key, fingerprint, binding)
        if action == "preview":
            return preview(j, request, key, fingerprint, binding, previous)
        from . import source_links
        if previous and action in source_links.ACTIONS:
            if previous["result"]["id"] not in {row["id"] for row in visible(j)}:
                unavailable()
        from . import edits
        if previous and action in edits.ACTIONS:
            if action != "edit_discard" and previous["result"]["id"] not in {row["id"] for row in visible(j)}:
                unavailable()
        from . import relations
        if previous and action in relations.ACTIONS:
            relations.require_visible(j, previous["result"]["id"])
        if previous:
            if action in {"admit", "observe", "archive", "unarchive"}:
                j.get(previous["result"]["id"], "browser")
            return j.respond(previous["result"])
        if action not in {"cancel", "decline"}:
            j.current(request)
        if action not in {"observe", "admit", "cancel", "decline", "remove", "edit_discard"}:
            j.require_slot()
        if action in source_links.ACTIONS:
            result = source_links.dispatch(j, action, request.payload)
        elif action in edits.ACTIONS:
            result = edits.dispatch(j, action, request.payload)
        elif action in relations.ACTIONS:
            result = relations.dispatch(j, action, request.payload)
        elif action in {"archive", "unarchive", "remove"}:
            result = change(j, action, request.payload)
        else:
            result = approved(j, request, binding)
        if result is not None:
            return finish(j, request, key, fingerprint, binding, result)
        started.append(identifier(request.payload["approval_id"]))
    # Never run or wait for the example process under the case lock.
    return run_example(transaction, request, key, fingerprint, binding, cleanup)

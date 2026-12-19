"""Personal AI orchestration. Only a committed, fenced dispatch authorizes one send."""
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
import hmac
import http.client
import re
import secrets
import threading
from uuid import UUID

from sqlalchemy import text

from adapters.models import flash
from services.api import ai_disclosure as projection, case_restore
from services.api.runs import ai_journal as ledger
from services.api.errors import Problem


def owner_witness(port, token):
    """Only the paired Go server can answer a fresh challenge for this generation."""
    def current(binding):
        nonce = secrets.token_hex(32)

        def proof(mode):
            message = f"owner-check/v1:{mode}:{binding}:{nonce}"
            return hmac.digest(token.encode("ascii"), message.encode("ascii"), "sha256").hex()
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
        try:
            c.request("GET", "/api/internal/owner-check", headers={
                "X-Binding":binding, "X-Nonce":nonce, "X-Proof":proof("ask")})
            r = c.getresponse()
            return r.status == 200 and hmac.compare_digest(r.read(65), proof("alive").encode())
        except (OSError, http.client.HTTPException):
            return False
        finally:
            c.close()
    return current


def memory_rows(conn, user, case, ids=None):
    case_restore.current_case(conn, user, case)
    items = conn.execute(text("""SELECT id,text,created_at,expires_at,supersedes FROM ai_owner_memory
        WHERE case_id=:case AND owner_id=:owner AND retired_at IS NULL
        AND (expires_at IS NULL OR expires_at>clock_timestamp()) ORDER BY created_at DESC,id LIMIT 64 FOR SHARE"""),
        {"case":case,"owner":user.principal_id}).mappings().all()
    if ids is None:
        return [dict(r) for r in items]
    by_id = {str(row["id"]):row["text"] for row in items}
    if any(str(i) not in by_id for i in ids):
        raise ledger.JournalError("stale")
    return [by_id[str(i)] for i in ids]


def memory_snapshot(rows):
    return [{"id":str(row["id"]), "created_at":row["created_at"].isoformat(),
             "sha256":sha256(row["text"].encode("utf8")).hexdigest()} for row in rows]


def check_inputs(conn, user, root, case, pins):
    """Hold selected source metadata and memory through the authorization decision."""
    if pins.get("memory_ids"):
        rows = memory_rows(conn,user,case)
        selected = [r for r in rows if str(r["id"]) in pins["memory_ids"]]
        if memory_snapshot(selected) != pins["memory_snapshot"]:
            raise ledger.JournalError("stale")
    for entry in pins["passages"]:
        ref = projection.Passage.model_validate_json(projection.compact(entry))
        n = conn.execute(text("""SELECT b.bytes FROM artifact_associations a
            JOIN artifacts b ON a.artifact_id=b.id WHERE a.id=:id AND a.case_id=:case
            AND a.publication_status='committed' AND a.revision=:revision AND b.sha256=:digest
            FOR SHARE OF a,b"""),dict(id=ref.association_id,case=case,revision=ref.revision,
            digest=ref.sha256)).scalar_one_or_none()
        path = root / "blobs" / ref.sha256
        if n is None or not ref.end <= n <= 25 * 1024 * 1024 or path.is_symlink() or not path.is_file():
            raise ledger.JournalError("stale")
        whole,part = sha256(),sha256()
        with path.open("rb") as stream:
            offset = 0
            while chunk := stream.read(65536):
                end = offset + len(chunk)
                if end > n:
                    raise ledger.JournalError("stale")
                whole.update(chunk)
                if offset < ref.end and end > ref.start:
                    part.update(chunk[max(0,ref.start-offset):ref.end-offset])
                offset = end
        if offset != n or whole.hexdigest()!=ref.sha256 or part.hexdigest()!=ref.passage_sha256:
            raise ledger.JournalError("stale")


class Runtime:
    def __init__(self, keys, current, *, dispatch=flash.dispatch, adapter="direct"):
        self.keys = keys
        self.current = current
        self.dispatch = dispatch
        self.adapter = adapter
        self.transport = "live" if dispatch is flash.dispatch else "fixture"
        self.pool = ThreadPoolExecutor(max_workers=1, thread_name_prefix="approved-flash")
        self.stopping = threading.Event()
        self.lock = threading.Lock()
        self.inflight = {}

    def close(self):
        self.stopping.set()
        self.pool.shutdown(wait=True)

    def session(self, engine, user, binding, root):
        if not re.fullmatch(r"[a-f0-9]{64}", binding):
            raise ledger.JournalError("forbidden")

        def guard(conn):
            if self.stopping.is_set() or not self.current(binding):
                raise ledger.JournalError("forbidden")
            case_restore.owner(conn, user)
            return True
        def current_inputs(conn,case,pins):
            check_inputs(conn,user,root,case,pins)
            guard(conn)
        journal = ledger.Journal(engine, user.principal_id, binding, guard, current_inputs=current_inputs)
        journal.principal_context = user
        return journal

    def queue(self, journal, op):
        if op["status"] != "queued":
            return
        with self.lock:
            if self.stopping.is_set() or op["id"] in self.inflight:
                return
            if len(self.inflight) >= 8:
                journal.cancel(op["id"],pause=True)
                raise ledger.JournalError("busy")
            stop = threading.Event()
            self.inflight[op["id"]] = stop
            self.pool.submit(self._run, journal, op["id"], stop)

    def stop(self, op_id):
        with self.lock:
            stop = self.inflight.get(op_id)
            if stop:
                stop.set()

    def _run(self, journal, op_id, stop):
        from services.api.providers.ai_workflow import run_workflow
        fence = permit = None
        entered = False
        outcome = None
        pulse_done = threading.Event()

        def claim():
            nonlocal fence
            fence = journal.claim(op_id)["fence"]

        def authorize():
            nonlocal permit
            permit = journal.dispatch(op_id, fence)

        def canceled():
            return self.stopping.is_set() or stop.is_set()

        def current():
            if canceled() or not journal.renew(op_id, fence):
                return False
            pins = permit["pins"]
            with journal.engine.begin() as conn:
                if pins.get("memory_ids"):
                    memory_rows(conn, journal.principal_context, permit["case_id"], pins["memory_ids"])
                if permit["parent_id"] is not None:
                    active = conn.execute(text("""SELECT 1 FROM ai_operations
                        WHERE id=:id AND owner_id=:owner AND NOT deleted AND status='completed'"""),
                        {"id":permit["parent_id"],"owner":journal.owner}).first()
                    if not active:
                        return False
            return not canceled()

        def pulse():
            while not pulse_done.wait(5):
                try:
                    if current():
                        continue
                except Exception:
                    pass
                stop.set()
                return

        def perform():
            nonlocal outcome, entered
            pins = permit["pins"]
            if not current() or pins["template"] != projection.TEMPLATE or pins["price_revision"] != flash.PRICE_REVISION:
                raise ledger.JournalError("stale")
            watcher = threading.Thread(target=pulse, name="flash-authority")
            watcher.start()
            try:
                entered = True
                outcome = self.dispatch(bytes(permit["body"]), expected_sha256=permit["body_sha256"],
                        expected_generation=pins["generation"], keys=self.keys, authorized=current,
                        cancelled=canceled, timeout=90)
            finally:
                pulse_done.set()
                watcher.join()

        def settle():
            cost = outcome.estimated_microusd if outcome.sent else 0
            usage = {k:getattr(outcome,k) for k in ("input_tokens","output_tokens","cached_tokens")}
            status, reason, result = "failed", outcome.status, None
            if not outcome.settled or cost is None:
                status, reason = "uncertain", "provider_unconfirmed"
                cost = None
            elif canceled():
                status, reason = "canceled", "canceled"
            elif outcome.status == "completed" and outcome.sent and outcome.model in flash.ACCEPTED_MODELS:
                try:
                    result = projection.checked_result(outcome.content, permit["pins"]["passages"],
                                                        diagnostic=permit["role"] == "diagnostic")
                    try:
                        valid = current()
                    except Exception:
                        valid = False
                    if valid:
                        status, reason = "completed", None
                    else:
                        status, reason, result = "canceled", "revoked", None
                except (ValueError, UnicodeError, TypeError, RecursionError):
                    reason = "invalid_result"
            journal.finish(op_id, fence, status=status, result=result, usage=usage,
                           cost_micros=cost, reason=reason)

        try:
            run_workflow((claim,authorize,perform,settle),adapter=self.adapter)
        except Exception as error:
            # Never redeliver when a write, transport, or response is ambiguous.
            # A failed finalization can only be reconciled by the journal.
            try:
                if fence is not None and outcome is None:
                    journal.finish(op_id, fence, status="uncertain" if entered else "failed",
                                   cost_micros=None if entered else 0,
                                   reason=error.code if type(error) is ledger.JournalError else "worker_interrupted")
            except Exception:
                pass
        finally:
            pulse_done.set()
            with self.lock:
                self.inflight.pop(op_id, None)


def make_preview(runtime, journal, user, root, request):
    role = request.role
    question = request.question.strip()
    if role == "diagnostic":
        question = "Check Flash JSON and usage"
    if not question:
        question = "Review the preceding investigation"
    question, redactions = projection.portable_text(question)
    prior = None
    chosen = request.passages
    if request.parent_id:
        parent = journal.get(request.parent_id)
        if (parent["case_id"] != request.case_id or parent["status"] != "completed"
                or parent.get("restored") or parent["role"] == "diagnostic"):
            raise ledger.JournalError("stale")
        previous = parent["pins"]["passages"]
        if role in ("verifier", "reporter"):
            if parent["role"] not in (("investigator",) if role == "verifier" else ("investigator","verifier")):
                raise ledger.JournalError("invalid")
            if parent["pins"]["case_revision"] != request.case_revision:
                raise ledger.JournalError("stale")
        if not chosen:
            chosen = [projection.Selection.model_validate_json(projection.compact({
                k:r[k] for k in projection.Selection.model_fields})) for r in previous]
        prior, count = projection.clean(projection.compact({
            "question":parent["question"], "unverified":parent["result"]}))
        redactions += count
    ids = [str(i) for i in request.memory_ids]
    with journal.engine.begin() as conn:
        journal.guard(conn)
        projection.refresh_case(conn,user,request.case_id,request.case_revision)
        selected = [r for r in memory_rows(conn,user,request.case_id) if str(r["id"]) in ids] if ids else []
        if len(selected) != len(ids):
            raise ledger.JournalError("stale")
        memory = [r["text"] for r in selected]
    refs, excerpts = [], []
    if request.case_id is not None:
        refs, excerpts, count = projection.references(journal.engine,root,user,request.case_id,request.case_revision,chosen)
        redactions += count
        if request.parent_id and previous != refs:
            # A changed selection must not silently rebind a parent alias.
            if role in ("verifier", "reporter"):
                raise ledger.JournalError("stale")
            prior = None
    body, estimate, limit, reserve = projection.prepare_body(role,question,excerpts,memory,prior)
    state = runtime.keys.status()
    pins = {"case_revision":request.case_revision, "passages":refs, "estimated_input":estimate,
            "max_tokens":limit, "generation":state.generation, "price_revision":flash.PRICE_REVISION,
            "template":projection.TEMPLATE, "memory_ids":ids, "memory_snapshot":memory_snapshot(selected)}
    scope = "case" if request.case_id else "diagnostic" if role == "diagnostic" else "standalone"
    preview = journal.preview(scope=scope, case_id=request.case_id, question=question, body=body,
            pins=pins, reserve_micros=reserve, role=role, parent_id=request.parent_id, branch=request.branch)
    return {"id":preview["id"], "role":role, "body":body.decode(), "sha256":preview["body_sha256"],
            "estimated_input":estimate, "max_tokens":limit, "reserved_microusd":reserve,
            "passages":refs, "redactions":redactions, "expires_at":preview["expires_at"]}

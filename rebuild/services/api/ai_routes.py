"""Opt-in paired personal investigation endpoints. Authentication precedes body reads."""
from typing import Literal
from uuid import UUID

from fastapi import APIRouter, Depends, Header, Request, Response
from pydantic import Field
from sqlalchemy import text

from adapters.models import flash
from services.api import ai_disclosure as wire, ai_runtime, case_restore
from services.api.errors import Problem, response
from services.api.runs import ai_journal as ledger


class Confirm(wire.Strict):
    sha256: str = Field(pattern=r"^[a-f0-9]{64}$")


class ExistingReview(wire.Strict):
    decision: Literal["agree","disagree","comment"]
    text: str = Field(max_length=2000)


class Review(ExistingReview):
    prior: ExistingReview | None = None


class Resolve(wire.Strict):
    confirm: Literal[True]


class Edit(wire.Strict):
    action: Literal["rename","archive","unarchive","delete"]
    title: str | None = Field(default=None,min_length=1,max_length=120)


class EvidenceSet(wire.Strict):
    case_id: UUID
    case_revision: int = Field(gt=0)
    title: str = Field(min_length=1,max_length=120)
    passages: list[wire.Selection] = Field(min_length=1,max_length=8)


class Memory(wire.Strict):
    replaces_id: UUID | None = None
    expires_days: int | None = Field(default=None,ge=1,le=365)
    case_id: UUID
    text: str = Field(min_length=1,max_length=2000)


def operation(row):
    op = {k:row.get(k) for k in ("id","case_id","thread_id","parent_id","role","question",
          "status","reason","created_at","result","usage","review","branch","promoted")}
    op["thread_id"] = op["thread_id"] or op["id"]
    op["settling"] = row["status"] == "canceled" and not row.get("restored") and row.get("settled_at") is None
    op.update(passages=row["pins"].get("passages",[]),cost_microusd=row["cost_micros"],
              reserved_microusd=row.get("reserve_micros",0),restored=bool(row.get("restored")))
    return op


async def limited(request: Request):
    if request.headers.get("content-type","").split(";",1)[0].lower() != "application/json":
        raise Problem(415, "json_required", "validation", "Choose JSON")
    raw = bytearray()
    async for piece in request.stream():
        if len(raw)+len(piece)>32768:
            raise Problem(413,"request_too_large","validation","Shorten the request")
        raw.extend(piece)
    return bytes(raw)


def parse(model, raw):
    try:
        # Reject duplicate names before Pydantic converts wire UUIDs.
        wire.strict_json(raw.decode("utf-8","strict"))
        return model.model_validate_json(raw)
    except (ValueError,RecursionError,OverflowError):
        raise Problem(422,"invalid_request","validation","Review the submitted fields") from None


def _contract(model):
    """Document the strict body without letting FastAPI read it before auth."""
    schema = model.model_json_schema()
    definitions = schema.pop("$defs", {})

    def inline(value):
        if isinstance(value, dict):
            if "$ref" in value:
                return inline(definitions[value["$ref"].removeprefix("#/$defs/")])
            return {key: inline(item) for key, item in value.items()}
        if isinstance(value, list):
            return [inline(item) for item in value]
        return value

    return {"requestBody": {"required": True, "content": {
        "application/json": {"schema": inline(schema)}}}}


def mount(app, engine, root, principal, runtime):
    router = APIRouter(prefix="/api/v1/ai")

    @app.exception_handler(ledger.JournalError)
    async def journal_error(request, exc):
        status = {"forbidden":403,"not_found":404,"invalid":422,
                  "invalid_history":422,"busy":429}.get(exc.code,409)
        category = {403:"forbidden",404:"not_found",422:"validation"}.get(status,"conflict")
        return response(request.state.request_id,status,"ai_"+exc.code,category,
                        "Operation refused. Review access, budget and current state.")

    def session(request:Request, user=Depends(principal)):
        bindings = request.headers.getlist("x-omniforge-owner-binding")
        if len(bindings)!=1:
            raise ledger.JournalError("forbidden")
        j = runtime.session(engine(),user,bindings[0],root)
        with j.engine.begin() as conn:
            j.guard(conn)
        return j

    @router.get("/status")
    def status(j=Depends(session)):
        current = runtime.keys.status()
        used = j.budget()
        # Diagnostics can lack a conversation. Show unsettled exposure even
        # after reconnect, but never expose another owner's or revoked case.
        with j.engine.begin() as conn:
            j.guard(conn)
            holds = [dict(row) for row in conn.execute(text("""SELECT o.id,p.role,o.created_at,
                p.reserve_micros AS reserved_microusd FROM ai_operations o
                JOIN ai_previews p ON p.id=o.preview_id
                WHERE o.owner_id=:who AND p.owner_id=:who AND o.status='uncertain'
                AND o.settled_at IS NULL AND NOT o.deleted
                AND (p.case_id IS NULL OR EXISTS(SELECT 1 FROM case_grants g
                    WHERE g.case_id=p.case_id AND g.principal_id=:who AND g.can_write))
                ORDER BY o.created_at,o.id LIMIT 100"""),{"who":j.owner}).mappings()]
        return dict(model=flash.MODEL,credential=current.state,generation=current.generation,holds=holds,
                    transport=runtime.transport,price_revision=flash.PRICE_REVISION,
                    spent_microusd=used["spent_micros"],reserved_microusd=used["reserved_micros"],
                    daily_limit_microusd=ledger.DAILY_MICROS)

    @router.post("/previews", openapi_extra=_contract(wire.RequestPlan))
    def preview(j=Depends(session), raw=Depends(limited)):
        try:
            return ai_runtime.make_preview(runtime,j,j.principal_context,root,parse(wire.RequestPlan,raw))
        except ledger.JournalError:
            raise
        except (ValueError,UnicodeError,RecursionError):
            raise Problem(422,"invalid_context","validation","Choose shorter complete UTF-8 passages") from None

    @router.post("/previews/{preview_id}/approve", openapi_extra=_contract(Confirm))
    def approve(preview_id:UUID,j=Depends(session),raw=Depends(limited),
                key:str=Header(alias="Idempotency-Key",min_length=1,max_length=128)):
        confirm = parse(Confirm,raw)
        state = runtime.keys.status()
        if state.state!="ready":
            raise Problem(409,"credential_unavailable","conflict","Check the active credential")
        op = j.approve(preview_id,key,confirm.sha256)
        if op["status"]=="queued":
            if state.generation!=op["pins"]["generation"]:
                j.cancel(op["id"])
                raise ledger.JournalError("stale")
            runtime.queue(j,op)
        return operation(op)

    @router.get("/operations/{op_id}")
    def observe(op_id:UUID,j=Depends(session)):
        return operation(j.get(op_id))

    @router.get("/operations/{op_id}/events")
    def events(op_id:UUID,after:int=0,j=Depends(session)):
        return {"items":j.events(op_id,after)}

    @router.get("/operations/{op_id}/report.md")
    def report(op_id:UUID,j=Depends(session)):
        op = operation(j.get(op_id))
        if op["status"]!="completed" or op["result"] is None:
            raise ledger.JournalError("conflict")
        return Response(wire.report(op),media_type="text/markdown",
                        headers={"Content-Disposition":f'attachment; filename="investigation-{op_id}.md"'})

    @router.post("/operations/{op_id}/review", openapi_extra=_contract(Review))
    def review(op_id:UUID,j=Depends(session),raw=Depends(limited)):
        body = parse(Review,raw)
        return operation(j.review(op_id, body.decision, wire.portable_text(body.text)[0],
                                  expected=body.prior.model_dump() if body.prior else None))

    @router.post("/operations/{op_id}/reconcile", openapi_extra=_contract(Resolve))
    def reconcile(op_id:UUID,j=Depends(session),raw=Depends(limited)):
        parse(Resolve,raw)
        if wire.strict_json(raw).get("confirm") is not True:
            raise ledger.JournalError("invalid")
        return operation(j.reconcile(op_id))

    @router.post("/operations/{op_id}/promote", openapi_extra=_contract(wire.Strict))
    def promote(op_id:UUID,j=Depends(session),raw=Depends(limited)):
        parse(wire.Strict,raw)
        j.promote(op_id)
        return operation(j.get(op_id))

    @router.post("/operations/{op_id}/{action}", openapi_extra=_contract(wire.Strict))
    def stop(op_id:UUID,action:Literal["pause","cancel"],j=Depends(session),raw=Depends(limited)):
        parse(wire.Strict,raw)
        op = j.cancel(op_id,pause=action=="pause")
        runtime.stop(op_id)
        return operation(op)

    @router.get("/threads")
    def threads(case_id:UUID|None=None,j=Depends(session)):
        return {"items":[{k:r[k] for k in ("id","title","archived","updated_at","restored")}
                         for r in j.threads(case_id)]}

    @router.get("/threads/{thread_id}")
    def thread(thread_id:UUID,j=Depends(session)):
        row = j.thread(thread_id)
        return dict(id=row["id"],title=row["title"],archived=row["archived"],restored=row["restored"],
                    items=[operation(item) for item in row["items"]],promotions=row.get("promotions",[]))

    @router.post("/threads/{thread_id}/edit", openapi_extra=_contract(Edit))
    def edit(thread_id:UUID,j=Depends(session),raw=Depends(limited)):
        edit = parse(Edit,raw)
        if (edit.title is not None)!=(edit.action=="rename"):
            raise ledger.JournalError("invalid")
        j.update_thread(thread_id,title=wire.portable_text(edit.title)[0] if edit.title else None,
            archived={"archive":True,"unarchive":False}.get(edit.action),delete=edit.action=="delete")
        return {"ok":True}

    @router.get("/sets")
    def sets(case_id:UUID,j=Depends(session)):
        with j.engine.begin() as conn:
            j.guard(conn)
            case_restore.current_case(conn,j.principal_context,case_id)
            rows = conn.execute(text("""SELECT id,title,case_revision,passages,created_at FROM ai_evidence_sets
                WHERE owner_id=:owner AND case_id=:case ORDER BY created_at DESC,id LIMIT 64"""),
                dict(owner=j.owner,case=case_id)).mappings()
            return {"items":[dict(r) for r in rows]}

    @router.post("/sets", openapi_extra=_contract(EvidenceSet))
    def save_set(j=Depends(session),raw=Depends(limited),key:UUID=Header(alias="Idempotency-Key")):
        data = parse(EvidenceSet,raw)
        if len(set(data.passages))!=len(data.passages) or sum(p.end-p.start for p in data.passages)>12000:
            raise ledger.JournalError("invalid")
        try:
            refs,_,_ = wire.references(j.engine,root,j.principal_context,data.case_id,data.case_revision,data.passages)
        except ValueError:
            raise ledger.JournalError("invalid") from None
        with j.engine.begin() as conn:
            j.guard(conn)
            wire.refresh_case(conn,j.principal_context,data.case_id,data.case_revision)
            ai_runtime.check_inputs(conn,j.principal_context,root,data.case_id,{"passages":refs})
            title = wire.clean(data.title.strip())[0]
            if not title:
                raise ledger.JournalError("invalid")
            params = dict(id=key,owner=j.owner,case=data.case_id,revision=data.case_revision,
                          title=title,passages=wire.compact(data.model_dump(mode="json")["passages"]))
            if not conn.execute(text("""SELECT 1 FROM ai_evidence_sets WHERE id=:id AND owner_id=:owner
                 AND case_id=:case AND case_revision=:revision AND title=:title
                 AND passages=CAST(:passages AS jsonb)"""),params).first():
                if not conn.execute(text("""INSERT INTO ai_evidence_sets(id,owner_id,case_id,case_revision,title,passages)
                    SELECT :id,:owner,:case,:revision,:title,CAST(:passages AS jsonb)
                    WHERE (SELECT count(*) FROM ai_evidence_sets WHERE owner_id=:owner AND case_id=:case)<64
                    ON CONFLICT DO NOTHING RETURNING id"""),params).first():
                    raise ledger.JournalError("conflict")
        return {"ok":True}

    @router.post("/sets/{item}/remove", openapi_extra=_contract(wire.Strict))
    def remove_set(item:UUID,j=Depends(session),raw=Depends(limited)):
        parse(wire.Strict,raw)
        with j.engine.begin() as conn:
            j.guard(conn)
            params = dict(id=item,owner=j.owner)
            case = conn.execute(text("SELECT case_id FROM ai_evidence_sets WHERE owner_id=:owner AND id=:id"),
                                params).scalar_one_or_none()
            if case is None:
                raise ledger.JournalError("not_found")
            case_restore.current_case(conn,j.principal_context,case,write=True)
            conn.execute(text("DELETE FROM ai_evidence_sets WHERE owner_id=:owner AND id=:id"),params)
        return {"ok":True}

    @router.get("/memory")
    def memory(case_id:UUID,j=Depends(session)):
        with j.engine.begin() as conn:
            j.guard(conn)
            return {"items":ai_runtime.memory_rows(conn,j.principal_context,case_id)}

    @router.post("/memory", openapi_extra=_contract(Memory))
    def add_memory(j=Depends(session),raw=Depends(limited),
                   key:UUID=Header(alias="Idempotency-Key")):
        body = parse(Memory,raw)
        item = wire.clean(body.text.strip())[0]
        if not item:
            raise ledger.JournalError("invalid")
        with j.engine.begin() as conn:
            j.guard(conn)
            case_restore.current_case(conn,j.principal_context,body.case_id,write=True)
            old = ai_runtime.memory_rows(conn,j.principal_context,body.case_id)
            if not any(row["text"]==item and row["id"]==key for row in old):
                if body.replaces_id:
                    if body.replaces_id not in {row["id"] for row in old}:
                        raise ledger.JournalError("stale")
                    conn.execute(text("""UPDATE ai_owner_memory SET retired_at=clock_timestamp(),text='[removed]'
                        WHERE owner_id=:owner AND id=:id"""),dict(owner=j.owner,id=body.replaces_id))
                elif len(old)>=64:
                    raise ledger.JournalError("budget")
                if conn.execute(text("""INSERT INTO ai_owner_memory(id,owner_id,case_id,text,supersedes,expires_at)
                    VALUES(:id,:owner,:case,:value,:prior,clock_timestamp()+make_interval(days=>CAST(:days AS int)))
                    ON CONFLICT DO NOTHING RETURNING id"""),
                    dict(id=key,owner=j.owner,case=body.case_id,value=item,
                         prior=body.replaces_id,days=body.expires_days)).scalar_one_or_none() is None:
                    raise ledger.JournalError("conflict")
        return {"ok":True}

    @router.post("/memory/{item}/remove", openapi_extra=_contract(wire.Strict))
    def remove_memory(item:UUID,j=Depends(session),raw=Depends(limited)):
        parse(wire.Strict,raw)
        with j.engine.begin() as conn:
            j.guard(conn)
            case = conn.execute(text("SELECT case_id FROM ai_owner_memory WHERE owner_id=:owner AND id=:id"),
                                dict(owner=j.owner,id=item)).scalar_one_or_none()
            if case is None:
                raise ledger.JournalError("not_found")
            case_restore.current_case(conn,j.principal_context,case,write=True)
            conn.execute(text("UPDATE ai_owner_memory SET retired_at=clock_timestamp(),text='[removed]' WHERE owner_id=:owner AND id=:id"),
                         dict(owner=j.owner,id=item))
        return {"ok":True}

    app.include_router(router)
    return session

"""Authenticated Workbench operations. Never accept a workspace or an owner from the body."""
from datetime import datetime, timezone
from functools import partial
from uuid import UUID, uuid4, uuid5

from fastapi import Depends, Request
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import text
from starlette.concurrency import run_in_threadpool

from services.api import db
from services.api.ai_routes import _contract
from services.api.defense import package_routes, store
from services.api.defense.routes import KEY, body
from services.api.errors import Problem
from services.api.review.routes import _locked, _transaction
from . import documents, evaluation, journal, passive, portable, research

READS = frozenset({"state", "research_receipt", "search", "passage", "inspect", "scenario_preview", "experiment_preview", "suggestions"})
WRITES = frozenset({"index", "research_note", *research.VALIDATORS, *passive.VALIDATORS, *evaluation.VALIDATORS})


class Work(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    expected_revision: int = Field(ge=1, le=2147483646)
    access_revision: UUID | None
    generation: int = Field(ge=0, le=2147483647)
    action: str = Field(pattern="^[a-z_]{1,45}$")
    payload: dict


class Result(BaseModel):
    case_revision: int
    access_revision: UUID
    generation: int
    result: dict


def capture(links, session, history, write):
    log = store.Log(links.conn, session, links.revision, write)
    package, defense, review, _, appendix = package_routes._capture(log, history)
    portable.validate(appendix, package, defense, review, validators=journal.validators())
    return package, defense, review, {row["id"]: row for row in appendix["records"]}


def exposed(links, items):
    for sha in sorted({item.sha256 for item in items}):
        links.conn.execute(text("""INSERT INTO defense_exposures (case_id,sha256,first_action)
            VALUES(:case,:sha,'range_read') ON CONFLICT DO NOTHING"""), dict(case=links.case_id, sha=sha))


def indexed(links, params, args, selected, check):
    old = links.conn.execute(text("""SELECT r.request_hash,r.generation,g.coverage
        FROM workbench_index_requests r LEFT JOIN workbench_document_generations g
        ON g.generation=r.generation AND g.active AND g.case_id=r.case_id AND g.owner_id=r.owner_id
        WHERE r.case_id=:case AND r.owner_id=:owner AND r.operation_hash=:op"""), params).one_or_none()
    if old:
        if old.request_hash != params["request"] or not old.coverage:
            journal.conflict()
        return dict(generation=str(old.generation), documents=len(old.coverage), coverage=old.coverage,
                    passages=sum(d["passages"] for d in old.coverage), bytes=sum(d["bytes"] for d in old.coverage))
    result = documents.build(*args, selected, check)
    links.conn.execute(text("""INSERT INTO workbench_index_requests
        (case_id,owner_id,operation_hash,request_hash,generation)
        VALUES (:case,:owner,:op,:request,:generation)"""), dict(params, generation=UUID(result["generation"])))
    return result


def research_receipt(links, key, value, prior):
    """Resolve a lost acknowledgement against this grant and the sealed journal."""
    payload = value.payload
    research.require(set(payload) == {"action", "payload"} and isinstance(payload["payload"], dict)
                     and payload["action"] in {"research_note", *research.VALIDATORS})
    original = value.model_dump(mode="json")
    original.update(payload)
    params = dict(links.scope, op=db.digest(["workbench", key]))
    saved = links.conn.execute(text("""SELECT request_hash, id FROM workbench_records
        WHERE case_id=:case AND owner_id=:owner AND operation_hash=:op"""), params).one_or_none()
    if not saved:
        return None
    entry = prior.get(str(saved.id))
    if (saved.request_hash != db.digest(original) or not entry or entry["kind"] != payload["action"]
            or entry["generation"] != value.generation + 1 or entry["case_revision"] != value.expected_revision):
        journal.conflict()
    return str(saved.id)


def dispatch(links, session, history, scope, check, key, value):
    action, payload = value.action, value.payload
    write = action in WRITES
    research.require(write or action in READS)
    package, defense, review, prior = capture(links, session, history, write)
    origins = {str(item.id): item for item in package.snapshot.origins}
    if action in ("state", "research_receipt"):
        result = dict(records=list(prior.values()), generation=len(prior), origins=[
            dict(id=identity, revision=item.revision, name=item.original_name, bytes=item.bytes, sha256=item.sha256)
            for identity, item in origins.items()])
        if action == "state":
            research.require(not payload)
        else:
            result["saved_id"] = research_receipt(links, key, value, prior)
        return len(prior), result
    params = dict(links.scope, op=db.digest(["workbench", key]), request=db.digest(value.model_dump(mode="json")))
    if write:
        old = links.conn.execute(text("""SELECT request_hash, id FROM workbench_records
            WHERE case_id=:case AND owner_id=:owner AND operation_hash=:op"""), params).one_or_none()
        if old:
            if old.request_hash != params["request"] or str(old.id) not in prior:
                journal.conflict()
            return len(prior), {"id": str(old.id)}
        if action != "index" and links.conn.execute(text("""SELECT 1 FROM workbench_index_requests
                WHERE case_id=:case AND owner_id=:owner AND operation_hash=:op"""), params).first():
            journal.conflict()
    if value.generation != len(prior):
        journal.conflict()
    if action in ("index", "search"):
        options = dict(payload)
        ids = options.pop("association_ids")
        research.require(type(ids) is list and 1 <= len(ids) <= documents.MAX_DOCUMENTS)
        selected = [(origins[i], package.blobs[origins[i].sha256]) for i in ids]
        exposed(links, [item for item, _ in selected])
        args = links.conn, scope.id, links.case_id, links.owner_id, scope.generation
        if action == "index":
            research.require(not options)
            return len(prior), indexed(links, params, args, selected, check)
        research.require(set(options) == {"mode", "query", "offset", "limit", "generation"})
        return len(prior), documents.search(*args, check=check, selected=selected, **options)
    if action == "passage":
        exposed(links, [origins[payload["association_id"]]])
        return len(prior), research.passage(links, package, payload)
    if action == "inspect":
        research.require(set(payload) == {"association_id", "kind"})
        source = origins[payload["association_id"]]
        exposed(links, [source])
        return len(prior), passive.inspect(source, package.blobs[source.sha256], payload["kind"])
    if action in ("scenario_preview", "experiment_preview"):
        if action == "scenario_preview":
            exposed(links, [origins[payload["association_id"]]])
        return len(prior), evaluation.preview(action.removesuffix("_preview"), payload, prior, package, defense, review)
    if action == "suggestions":
        research.require(set(payload) == {"scope", "query", "choices"})
        return len(prior), dict(indices=evaluation.apply(prior, **payload), **evaluation.active(prior, payload["scope"]))

    now = datetime.now(timezone.utc)
    if action in passive.VALIDATORS or action in evaluation.VALIDATORS:
        if "association_id" in payload:
            exposed(links, [origins[payload["association_id"]]])
        propose = passive.propose if action in passive.VALIDATORS else evaluation.propose
        kind, data, references = propose(action, payload, prior, package, defense, review)
    else:
        kind, data, references = research.propose(action, payload, prior, now)
    row = dict(id=str(uuid4()), generation=len(prior) + 1, case_revision=links.revision, kind=kind,
               created_at=now.isoformat(), references=references, data=data)
    journal.commit(links.conn, links.owner_id, package, defense, review, row,
                   operation=params["op"], request=params["request"])
    return row["generation"], {"id": row["id"]}


def recovery(links):
    # A new owner session may dispose of its own stale leases. It can never
    # inherit their approvals, inputs or outputs through this projection.
    def rows(table, states):
        return [dict(id=str(row.id), status=row.status, deadline=row.deadline.isoformat())
                for row in links.conn.execute(text(f"""SELECT id,status,deadline FROM {table}
                    WHERE case_id=:case AND owner_id=:owner AND status IN {states}
                    ORDER BY deadline,id"""), links.scope)]

    generation = links.conn.execute(text("""SELECT COALESCE(max(generation),0)
        FROM workbench_records WHERE case_id=:case"""), links.scope).scalar_one()
    return dict(generation=generation,
                tasks=rows("workbench_tasks", "('running','cancel_requested','cleanup_pending')"),
                leases=rows("workbench_ide_leases", "('starting','running','cleanup_pending')"))


def controlled(transaction, session, history, key, value, origin):
    from . import connections, ide, tasks

    def publish(links, row, operation, request):
        package, defense, review, _ = capture(links, session, history, True)
        return journal.commit(links.conn, links.owner_id, package, defense, review, row,
                              operation=operation, request=request)

    family, _, action = value.action.partition("_")
    payload = dict(value.payload)
    if value.action in ("ide_close", "ide_reconcile"):
        # Session recovery has its own restricted ide_settle route. In the
        # editor the user must confirm the specific state they were shown.
        research.require(payload.keys() == {"id", "expected_status", "expected_generation"})
    if action == "settle":
        research.require(family in ("task", "ide") and payload.keys() == {"id"})
        action = "reconcile"
    arguments = [transaction, session.binding, None if action == "status" else key, action, payload]
    if family == "connection":
        connector = payload.pop("connection_id", None)
        result = connections.execute(*arguments, connection_id=connector, publish=publish)
    else:
        field = "task_id" if family == "task" else "lease_id"
        selected = None
        if field in payload:
            raw = payload.pop(field)
            research.require(type(raw) is str and len(raw) == 36)
            selected = UUID(raw)
            research.require(str(selected) == raw)
        if family == "task":
            result = tasks.execute(*arguments, task_id=selected, publish=publish)
        else:
            result = ide.execute(*arguments, lease_id=selected, publish=publish,
                                 origin=origin if action == "start" else None)
    return result


def mount(app, engine, root, principal):
    @app.get("/api/v1/workbench/unsettled", operation_id="workbench_unsettled")
    def unsettled(request: Request, context=Depends(principal)):
        check = request.state.check_defense_owner
        check()
        with engine().begin() as conn:
            # Active jobs only. No case titles, input or evidence metadata.
            rows = conn.execute(text("""SELECT c.id, c.revision FROM cases c
                JOIN case_grants g ON g.case_id=c.id AND g.principal_id=:owner AND g.can_write
                WHERE c.id IN (
                    SELECT case_id FROM workbench_tasks WHERE owner_id=:owner
                        AND status IN ('running','cancel_requested','cleanup_pending')
                    UNION SELECT case_id FROM workbench_ide_leases WHERE owner_id=:owner
                        AND status IN ('starting','running','cleanup_pending'))
                ORDER BY c.id LIMIT 128 FOR SHARE OF c,g"""), {"owner": context.principal_id}).all()
            check()
        return [dict(id=str(row.id), revision=row.revision) for row in rows]

    def admission(request: Request, case_id: UUID, context=Depends(principal)):
        if request.query_params:
            raise Problem(422, "invalid_request", "validation", "No query parameters are accepted.")
        request.state.check_defense_owner()
        with engine().begin() as conn:
            grant = _locked(conn, root, context, case_id).access_revision
        return context, grant

    @app.post("/api/v1/cases/{case_id}/workbench/work", response_model=Result,
              operation_id="workbench_case", openapi_extra=_contract(Work))
    async def workbench_case(case_id: UUID, request: Request, key: str = KEY, allowed=Depends(admission)):
        value = await body(request, Work, limit=2 << 20)
        context, grant = allowed
        scope, check = request.state.workspace, request.state.check_defense_owner
        session, history = package_routes._scope(engine(), root, context, request, case_id)
        token = uuid5(scope.generation, str(grant) + session.binding)
        if value.access_revision != token and not (value.access_revision is None and value.action in ("state", "recovery")):
            journal.conflict()
        transaction = partial(_transaction, engine, root, context, case_id, check, admitted=grant)

        def execute():
            try:
                if value.action == "research_access":
                    # A concurrent upload or ordinary note can advance the case
                    # without changing the grant. Return no journal or evidence.
                    # The original token and final permission checks still apply.
                    research.require(not value.payload)
                    with transaction() as links:
                        return Result(case_revision=links.revision, access_revision=token,
                                      generation=0, result={})
                if value.action in ("recovery", "task_settle", "ide_settle"):
                    with transaction(write=True) as links:
                        if links.revision != value.expected_revision:
                            journal.conflict()
                        if value.action == "recovery":
                            research.require(not value.payload)
                        else:
                            group = "tasks" if value.action == "task_settle" else "leases"
                            research.require(any(row["id"] == value.payload.get("id") for row in recovery(links)[group]))
                    if value.action != "recovery":
                        controlled(transaction, session, history, key, value, None)
                    with transaction(write=True) as links:
                        summary = recovery(links)
                        return Result(case_revision=links.revision, access_revision=token,
                                      generation=summary["generation"], result=summary)
                if value.action not in {"task_cancel", "task_status", "task_reconcile", "ide_close", "ide_status",
                                        "ide_reconcile", "connection_revoke", "connection_disable", "connection_pause",
                                        "connection_status"}:
                    from .health import writable
                    if not writable(root):
                        raise Problem(503, "workbench_storage", "storage",
                                      "Check evidence storage and free space before saving.")
                if value.action.startswith(("task_", "connection_", "ide_")):
                    with transaction() as links:
                        if links.revision != value.expected_revision:
                            journal.conflict()
                        if value.action in ("task_reconcile", "ide_reconcile"):
                            # Normal status responses include the original preview. A
                            # stale grant must use the restricted settlement path.
                            table = "workbench_tasks" if value.action == "task_reconcile" else "workbench_ide_leases"
                            saved = links.conn.execute(text(f"""SELECT grant_id,workspace_generation FROM {table}
                                WHERE case_id=:case AND owner_id=:owner AND id=:target"""),
                                dict(links.scope, target=UUID(str(value.payload["id"])))).one_or_none()
                            if not saved or saved.grant_id != grant or saved.workspace_generation != scope.generation:
                                journal.conflict()
                    result = controlled(transaction, session, history, key, value,
                                        request.headers.get("x-omniforge-workbench-origin"))
                    with transaction() as links:
                        if links.revision != value.expected_revision:
                            journal.conflict()
                        generation = links.conn.execute(text("""SELECT COALESCE(max(generation),0)
                            FROM workbench_records WHERE case_id=:case"""), links.scope).scalar_one()
                        return Result(case_revision=links.revision, access_revision=token,
                                      generation=generation, result=result)
                with transaction(write=value.action in WRITES) as links:
                    if links.revision != value.expected_revision:
                        journal.conflict()
                    generation, result = dispatch(links, session, history, scope, check, key, value)
                    return Result(case_revision=links.revision, access_revision=token,
                                  generation=generation, result=result)
            except documents.DocumentError as exc:
                raise Problem(409, exc.code, "conflict", "Check the selected documents and rebuild the index.") from None
            except (ValueError, TypeError, KeyError, StopIteration, RecursionError, OverflowError, IndexError):
                raise Problem(422, "workbench_input", "validation", "Check the selection and try again.") from None

        return await run_in_threadpool(execute)

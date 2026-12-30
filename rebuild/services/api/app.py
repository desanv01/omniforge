"""Local authenticated core. Explicit configuration never discovers legacy resources."""
import base64
import hashlib
import json
import os
import re
from contextlib import asynccontextmanager
from datetime import datetime
from threading import Lock
from time import perf_counter
from uuid import UUID, uuid4

from fastapi import Depends, FastAPI, Header, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, Response
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import text
from sqlalchemy.engine import Engine, make_url
from sqlalchemy.pool import QueuePool
from sqlalchemy.exc import SQLAlchemyError
from starlette.exceptions import HTTPException
from starlette.concurrency import run_in_threadpool

from services.api import evidence
from services.api.evidence_import import ImportService, build_router as import_router
from services.api.investigator_search_routes import SearchBindings, build_router as search_router
from services.api.contracts import (ArtifactAssociation, ArtifactPage, Capabilities, Capability, Case,
                                   CaseCreate, CasePage, DependencyHealth, ERROR_RESPONSES,
                                   ErrorEnvelope, Health)
from services.api.db import GROUP1_MIGRATION, MIGRATION, digest, engine_for, lock, migration_at, expected_schema, admit_runtime_engine, admit_runtime_connection
from services.api.errors import Problem, response
from services.api.settings import Settings
from packages.contracts.evidence.capture import parse_capture
from services.api.evidence_access import _verified_bytes, bind_read_range
from services.api.workbench.measure import checkout, phase, scheduled
from services.api.runs.routes import RunBindings, build_router
from services.api.profiles.routes import ProfileBindings, build_router as profile_router
from services.api.streams import PrincipalContext, StreamService
from services.api.providers.case_answer_resolver import InvestigatorApplicationSources, InvestigatorResolver

bearer = HTTPBearer(auto_error=False)


def _investigator_sources(settings, resolver):
    if resolver is None:
        return None
    invalid = False
    try:
        if type(resolver) is not InvestigatorResolver:
            raise ValueError()
        sources = resolver.application_sources()
        if sources is None:
            return None
        if type(sources) is not InvestigatorApplicationSources or type(settings) is not Settings:
            raise ValueError()
        engine = sources.engine
        expected = make_url(settings.database_url)
        if (type(engine) is not Engine or engine.url != expected
                or expected.drivername != "postgresql+psycopg" or expected.host != "127.0.0.1"
                or type(expected.port) is not int or not 1 <= expected.port <= 65535 or expected.query
                or engine.dialect.name != "postgresql" or engine.dialect.driver != "psycopg"
                or engine.hide_parameters is not True or engine.echo is not None and engine.echo is not False
                or type(engine.pool) is not QueuePool or engine.pool.size() != 5
                or engine.pool._max_overflow != 3 or engine.pool._pre_ping is not True
                or not sources.evidence_root.is_absolute() or sources.evidence_root != settings.artifact_root):
            raise ValueError()
    except Exception:
        invalid = True
    if invalid:
        # Never format URLs, credentials, source objects or driver exceptions.
        raise ValueError("Investigator application sources must match explicit core settings")
    return sources


def create_app(settings=None, *, stream_policy=None, import_fixture_manifest=None, investigator_resolver=None,
               runtime_engine=None, expected_migration=MIGRATION, source_preview_catalog_root=None,
               group1_principal_id=None, investigation_runtime=None, defense_owner=None, workbench_history=None,
               workbench_backup=None, workbench_previous_stop=None, workbench_comparison=None):
    expected_migration = expected_schema(expected_migration)
    from services.api.db import GROUP2_MIGRATION, GROUP3_MIGRATION, GROUP4_MIGRATION, GROUP5_MIGRATION
    investigations = expected_migration == GROUP2_MIGRATION
    if investigations != (investigation_runtime is not None) or (investigations and investigator_resolver is not None):
        raise ValueError("Require the explicit supervised investigation runtime and schema together")
    workbench = expected_migration == GROUP5_MIGRATION
    if workbench_history is not None and not (workbench and callable(workbench_history)):
        raise ValueError("History probe requires Workbench")
    review = workbench or expected_migration == GROUP4_MIGRATION
    defense = review or expected_migration == GROUP3_MIGRATION
    if defense != (defense_owner is not None) or defense and (
            not callable(defense_owner) or investigator_resolver is not None or source_preview_catalog_root is not None
            or import_fixture_manifest is not None):
        raise ValueError("Require an isolated defense schema and paired session together")
    integrated = defense or investigations or expected_migration == GROUP1_MIGRATION
    if integrated:
        if type(group1_principal_id) is not UUID or not group1_principal_id.int:
            raise ValueError("Group 1 requires an explicit paired principal")
        from services.api import case_restore, case_workspace
    elif group1_principal_id is not None:
        raise ValueError("Group 1 requires its explicit schema")
    if runtime_engine is not None:
        admit_runtime_engine(settings, runtime_engine)
    elif expected_migration != MIGRATION:
        raise ValueError("Explicit core runtime required for schema opt-in")
    sources = _investigator_sources(settings, investigator_resolver)
    if sources is not None and runtime_engine is not None and sources.engine is not runtime_engine:
        raise ValueError("Explicit core runtime sources refused")
    owns_engine = sources is None and runtime_engine is None
    if source_preview_catalog_root is not None and type(settings) is not Settings:
        raise ValueError("Source preview requires explicit core settings")
    @asynccontextmanager
    async def lifespan(app):
        original = cleanup = remove_guard = remove_measurements = None
        imports_settled = streams_settled = False
        try:
            if investigations:
                from services.api.runs.ai_journal import recover
                recover(runtime_engine)
            if workbench:
                from services.api.workbench import access
                with app.state.engine.connect() as conn:
                    app.state.workspace = access.current(conn, group1_principal_id)
                remove_guard = access.guard_transactions(app.state.engine, app.state.workspace)
                from services.api.workbench.measure import observe
                remove_measurements = observe(app.state.engine)
            await app.state.imports.activate(import_fixture_manifest)
            yield
        except BaseException as error:
            original = error
        finally:
            if investigations:
                try:
                    investigation_runtime.close()
                except BaseException as error:
                    cleanup = error
            # Both ports support close after partial activation. An interruption
            # of one close must not skip the independent other close attempt.
            try:
                if await app.state.imports.close() is not None:
                    raise RuntimeError("Application import settlement unconfirmed")
                imports_settled = True
            except BaseException as error:
                cleanup = error
            try:
                if await app.state.event_streams.aclose() is not True:
                    raise RuntimeError("Application stream settlement unconfirmed")
                streams_settled = True
            except BaseException as error:
                if cleanup is None:
                    cleanup = error
            if remove_measurements is not None:
                remove_measurements()
            if remove_guard is not None:
                remove_guard()
            # Disposal cannot race retained import/stream physical work. The
            # external owner always retains a borrowed engine, even on failure.
            if owns_engine and app.state.engine is not None and imports_settled and streams_settled:
                try:
                    app.state.engine.dispose()
                except BaseException as error:
                    if cleanup is None:
                        cleanup = error
        if original is not None:
            raise original
        if cleanup is not None:
            raise cleanup

    app = FastAPI(title="OmniForge API", version="0.2.0", responses=ERROR_RESPONSES,
                  servers=[{"url": "/"}], lifespan=lifespan)
    app.state.engine = runtime_engine if runtime_engine is not None else (sources.engine if sources is not None else (engine_for(settings) if settings else None))
    app.state.settings = settings
    preview_bindings = None
    if source_preview_catalog_root is not None:
        from services.api.source.preview_composition import compose_preview_bindings as make_preview_bindings
        try:
            preview_bindings = make_preview_bindings(enabled=True, engine=app.state.engine,
                evidence_root=settings.artifact_root, catalog_root=source_preview_catalog_root)
        except BaseException:
            if owns_engine and app.state.engine is not None:
                try:
                    app.state.engine.dispose()  # Still-lazy owned engine; no app work started.
                except BaseException:
                    pass  # Preserve the original construction refusal/control.
            raise

    @app.middleware("http")
    async def request_identity(request, call_next):
        request_id = str(uuid4())
        request.state.request_id = request_id
        if workbench:
            from services.api.workbench.measure import Timing, current
            timing = Timing(perf_counter())
            token = current.set(timing)
        try:
            result = await call_next(request)
            if workbench and result.status_code < 400 and hasattr(request.state, "workspace"):
                from services.api.workbench import access
                def validate():
                    with phase("workspace_final"):
                        access.validate(app.state.engine, request.state.workspace)
                await scheduled("workspace_queue", validate)
        except Problem as exc:
            result = response(request_id, exc.status, exc.code, exc.category, exc.message, exc.retryable)
        except SQLAlchemyError:
            result = response(request_id, 503, "database_unavailable", "storage", "Database unavailable", True)
        except OSError:
            result = response(request_id, 503, "storage_unavailable", "storage", "Storage unavailable", True)
        except Exception:
            result = response(request_id, 500, "internal_error", "internal", "Request failed")
        finally:
            if workbench:
                current.reset(token)
        if workbench and result.status_code == 200 and timing.admitted:
            result.headers["Server-Timing"] = timing.header()
        result.headers["X-Request-ID"] = request_id
        if integrated or preview_bindings is not None and re.fullmatch(
                r"/api/v1/cases/[^/]+/artifacts/[^/]+/source/preview/?", request.scope.get("path", "")):
            result.headers["Cache-Control"] = "private, no-store"
        elif result.headers.get("Cache-Control") != "private, no-store":
            result.headers["Cache-Control"] = "no-store"
        result.headers["X-Content-Type-Options"] = "nosniff"
        return result

    @app.exception_handler(Problem)
    async def domain_error(request, exc):
        return response(request.state.request_id, exc.status, exc.code, exc.category, exc.message, exc.retryable)

    @app.exception_handler(HTTPException)
    async def http_error(request, exc):
        mapping = {
            401: ("authentication_required", "unauthenticated", "Bearer authentication required"),
            403: ("grant_required", "forbidden", "Case grant required"),
            404: ("not_found", "not_found", "Resource not found"),
            405: ("method_not_allowed", "method_not_allowed", "Method not allowed"),
        }
        code, category, message = mapping.get(exc.status_code, ("request_rejected", "validation", "Request rejected"))
        headers = {}
        for key, value in (exc.headers or {}).items():
            if key.lower() in {"allow", "www-authenticate", "retry-after"} and len(value) <= 200 and "\r" not in value and "\n" not in value:
                headers[key] = value
        return response(request.state.request_id, exc.status_code, code, category, message, headers=headers)

    @app.exception_handler(RequestValidationError)
    async def validation_error(request, exc):
        return response(request.state.request_id, 422, "invalid_request", "validation", "Request validation failed")

    def engine():
        if app.state.engine is None:
            raise Problem(503, "core_unconfigured", "storage", "Core is not configured", True)
        return app.state.engine

    def event_principal(credentials: HTTPAuthorizationCredentials | None = Depends(bearer)):
        if credentials is None or credentials.scheme.lower() != "bearer" or len(credentials.credentials) > 256:
            raise HTTPException(401, headers={"WWW-Authenticate": "Bearer"})
        if workbench:
            from services.api.workbench.measure import current
            timing = current.get()
            if timing:
                timing.principal = perf_counter()
        token_hash = hashlib.sha256(credentials.credentials.encode()).hexdigest()
        with checkout(engine()) as conn:
            if integrated and migration_at(conn) != expected_migration:
                raise Problem(503, "schema_unavailable", "storage", "Unexpected core schema")
            principal_id = conn.execute(text("SELECT id FROM principals WHERE token_hash=:hash"), {"hash": token_hash}).scalar_one_or_none()
        if principal_id is None:
            raise HTTPException(401, headers={"WWW-Authenticate": "Bearer"})
        return PrincipalContext(principal_id, token_hash)

    if integrated:
        def paired_principal(request: Request, context=Depends(event_principal)):
            if (context.principal_id != group1_principal_id or
                    request.headers.getlist("x-omniforge-principal") != [str(group1_principal_id)]):
                raise Problem(403, "pairing_mismatch", "forbidden", "Core pairing does not match")
            if defense:
                if workbench:
                    from services.api.workbench import access
                    request.state.workspace = app.state.workspace
                    with phase("workspace"):
                        access.validate(engine(), request.state.workspace)
                bindings = request.headers.getlist("x-omniforge-owner-binding")

                def recheck():
                    started = perf_counter()
                    if (len(bindings) != 1 or not re.fullmatch("[0-9a-f]{64}", bindings[0])
                            or defense_owner(bindings[0]) is not True):
                        raise Problem(401, "defense_session", "unauthenticated", "Sign in again to continue.")

                    if workbench:
                        from services.api.workbench.measure import current
                        timing = current.get()
                        if timing:
                            elapsed = perf_counter() - started
                            timing.owner += elapsed
                            if timing.admitted:
                                timing.add("owner_final", elapsed)
                            if not timing.admitted:
                                timing.admitted = perf_counter()

                recheck()
                request.state.check_defense_owner = recheck
                request.state.defense_schema = expected_migration
                if workbench and request.scope["route"].name != "workbench_case" and (request.method in ("POST", "PUT", "PATCH") or
                                  request.scope["route"].name == "read_range"):
                    from services.api.workbench.health import writable
                    with phase("storage"):
                        if not writable(settings.artifact_root):
                            raise Problem(503, "workbench_storage", "storage",
                                          "Check evidence storage and free space before saving.")
            return context
        event_principal = paired_principal

    def principal(context=Depends(event_principal)):
        return context.principal_id

    if preview_bindings is not None:
        from services.api.source.preview_boundary import PreviewResponse, preview_request
        @app.post("/api/v1/cases/{case_id}/artifacts/{association_id}/source/preview",
                  response_model=PreviewResponse, operation_id="preview_source_remediation")
        async def source_preview(request: Request, case_id: UUID, association_id: UUID,
                                 context=Depends(event_principal)):
            # No Body/JSON dependency: authenticate before bounded proposal reads.
            return await preview_request(request, principal=context, case_id=case_id,
                                         association_id=association_id, bindings=preview_bindings)

    def require_grant(conn, principal_id, case_id, write=False):
        allowed = conn.execute(text("SELECT can_write FROM case_grants WHERE principal_id=:p AND case_id=:c"), {"p": principal_id, "c": case_id}).scalar_one_or_none()
        if allowed is None or (write and not allowed):
            raise HTTPException(403)

    def idem(conn, principal_id, operation, key, body_hash):
        lock(conn, f"idem:{principal_id}:{operation}:{key}")
        old = conn.execute(text("SELECT body_hash,response,status FROM idempotency WHERE principal_id=:p AND operation=:o AND key=:k"), {"p": principal_id, "o": operation, "k": key}).mappings().one_or_none()
        if old and old["body_hash"] != body_hash:
            raise Problem(409, "idempotency_conflict", "conflict", "Idempotency key was used with different input")
        return JSONResponse(old["response"], status_code=old["status"]) if old else None

    def save_idem(conn, principal_id, operation, key, body_hash, body, status):
        conn.execute(text("INSERT INTO idempotency(principal_id,operation,key,body_hash,response,status) VALUES(:p,:o,:k,:h,CAST(:r AS jsonb),:s)"),
                     {"p": principal_id, "o": operation, "k": key, "h": body_hash, "r": json.dumps(body), "s": status})

    @app.get("/api/v1/system/health", response_model=Health, operation_id="get_system_health")
    def health():
        database = DependencyHealth(status="not_connected")
        artifacts = DependencyHealth(status="not_connected")
        version = None
        if settings:
            try:
                with phase("health_db"), checkout(engine()) as conn:
                    if runtime_engine is not None:
                        admitted = admit_runtime_connection(settings, runtime_engine, conn)
                    version = migration_at(conn)
                    if runtime_engine is not None:
                        admit_runtime_connection(settings, runtime_engine, conn, admitted=admitted)
                database = DependencyHealth(status="ready" if version == expected_migration else "unavailable", ready=version == expected_migration)
            except SQLAlchemyError:
                database = DependencyHealth(status="unavailable")
            except ValueError:
                if runtime_engine is None:
                    raise
                database = DependencyHealth(status="unavailable")
            with phase("health_folders"):
                available = all((settings.artifact_root / name).is_dir() and os.access(settings.artifact_root / name, os.R_OK | os.W_OK) for name in ("staging", "blobs"))
            artifacts = DependencyHealth(status="ready" if available else "unavailable", ready=available)
        return Health(database=database, artifacts=artifacts,
                      provider=DependencyHealth(status="unverified"), scheduler=DependencyHealth(status="unverified"),
                      migration_version=version)

    @app.get("/api/v1/capabilities", response_model=case_workspace.WorkspaceCapabilities if integrated else Capabilities,
             operation_id="get_capabilities")
    def capabilities(principal_id=Depends(principal)):
        state = health()
        available = state.database.ready and state.artifacts.ready
        features = {
            "cases": Capability(status="available" if state.database.ready else "unverified", reason="Local authenticated PostgreSQL case API"),
            "artifacts": Capability(status="available" if available else "unverified", reason="Bounded local multipart and byte ranges"),
            "provider": Capability(status="unverified", reason="Provider proof pending"),
            "scheduler": Capability(status="unverified", reason="Scheduler recovery proof pending"),
            "executor": Capability(status="unsupported", reason="No isolated executor configured"),
        }
        if sources is not None:
            features["investigator_answer"] = Capability(
                status="available" if available else "unverified",
                reason="Explicit investigator answer endpoint supported; profile and case authorization are checked per request",
            )
        if integrated:
            features["case_workspace"] = Capability(status="available" if available else "unverified",
                                                     reason="Cited notes and portable case packages")
            if investigations:
                features["personal_investigations"] = Capability(
                    status="available" if available else "unverified",
                    reason="Local disclosure preview and journal. An active credential and approval are required to send.")
            if defense:
                features["defense"] = Capability(
                    status="available" if available else "unverified",
                    reason="Compare local case evidence. No provider or connected source is required.")
            if review:
                features["review"] = Capability(
                    status="available" if available else "unverified",
                    reason="Link existing page and source passages within this case.")
            if workbench:
                features["workbench"] = Capability(status="available" if available else "unverified",
                                                   reason="Local Workbench with separate service checks.")
            return case_workspace.WorkspaceCapabilities(features=features, upload_limit=settings.upload_limit)
        return Capabilities(features=features)

    if integrated:
        options = {}
        if investigations:
            from services.api import ai_routes
            options["ai_journal"] = ai_routes.mount(app, engine, settings.artifact_root, event_principal, investigation_runtime)
        if defense:
            from services.api.defense import routes
            routes.mount(app, engine, settings.artifact_root, event_principal, defense_owner)
            options["defense"] = True
        if review:
            options["review_edition"] = True
            from services.api.review import routes as review_routes
            review_routes.mount(app, engine, settings.artifact_root, event_principal)
        if workbench:
            from services.api.workbench import health as system
            from services.api.workbench import routes as workbench_routes
            options["workbench"] = True
            from services.api.workbench import diagnostics
            workbench_routes.mount(app, engine, settings.artifact_root, event_principal)
            diagnostics.mount(app, engine, settings.artifact_root, event_principal, workbench_backup,
                              workbench_previous_stop, workbench_comparison)
            system.mount(app, engine, settings.artifact_root, event_principal, health, workbench_history, workbench_backup)
        case_workspace.mount(app, engine, settings.artifact_root, event_principal, idem, save_idem, **options)

    @app.post("/api/v1/cases", response_model=Case, status_code=201, operation_id="create_case")
    def create_case(body: CaseCreate, request: Request, principal_id=Depends(principal),
                    key: str = Header(alias="Idempotency-Key", min_length=1, max_length=128)):
        if integrated:
            case_workspace.portable_field("case title", body.title)
            case_workspace.portable_field("objective", body.objective)
        if body.policy_profile_ref != "local-read-only-v1":
            raise Problem(422, "unknown_policy", "validation", "Policy profile is unsupported")
        fingerprint = digest(body.model_dump())
        with engine().begin() as conn:
            if integrated:
                case_workspace.guard_create(conn)
            replay = idem(conn, principal_id, "create_case", key, fingerprint)
            if replay is not None:
                if integrated:
                    require_grant(conn, principal_id, UUID(json.loads(replay.body)["id"]), write=True)
                return replay
            case_id = uuid4()
            row = conn.execute(text("INSERT INTO cases(id,revision,title,objective,policy_profile_ref) VALUES(:id,1,:title,:objective,:policy_profile_ref) RETURNING *"), {"id": case_id, **body.model_dump()}).mappings().one()
            conn.execute(text("INSERT INTO case_grants(principal_id,case_id,can_write) VALUES(:p,:c,true)"), {"p": principal_id, "c": case_id})
            result = Case.model_validate(dict(row)).model_dump(mode="json")
            save_idem(conn, principal_id, "create_case", key, fingerprint, result, 201)
            if workbench:
                request.state.check_defense_owner()
        return JSONResponse(result, status_code=201)

    @app.get("/api/v1/cases", response_model=CasePage, operation_id="list_cases")
    def list_cases(principal_id=Depends(principal), cursor: str | None = Query(default=None, max_length=100), limit: int = Query(default=25, ge=1, le=100)):
        after = UUID(int=0)
        if cursor:
            try:
                after = UUID(base64.urlsafe_b64decode(cursor).decode("ascii"))
            except (ValueError, UnicodeError):
                raise Problem(422, "invalid_cursor", "validation", "Invalid page cursor") from None
        with engine().connect() as conn:
            rows = conn.execute(text("SELECT c.* FROM cases c JOIN case_grants g ON g.case_id=c.id WHERE g.principal_id=:p AND c.id>:after ORDER BY c.id LIMIT :limit"), {"p": principal_id, "after": after, "limit": limit+1}).mappings().all()
        items = [Case.model_validate(dict(row)) for row in rows[:limit]]
        next_cursor = base64.urlsafe_b64encode(str(items[-1].id).encode()).decode() if len(rows) > limit else None
        return CasePage(items=items, next_cursor=next_cursor)

    if workbench:
        from services.api.workbench.switch import SwitchPage, switch_cases

        @app.get("/api/v1/cases/switch", response_model=SwitchPage, operation_id="switch_cases")
        def switch_snapshot(request: Request, context=Depends(event_principal)):
            return switch_cases(engine(), context, request.state.check_defense_owner)

    @app.get("/api/v1/cases/{case_id}", response_model=Case, operation_id="get_case")
    def get_case(case_id: UUID, principal_id=Depends(principal)):
        with engine().connect() as conn:
            require_grant(conn, principal_id, case_id)
            row = conn.execute(text("SELECT * FROM cases WHERE id=:id"), {"id": case_id}).mappings().one()
        return Case.model_validate(dict(row))

    def permitted_association(conn, principal_id, association_id):
        found = conn.execute(text(evidence.ASSOCIATION_SQL + " JOIN case_grants g ON g.case_id=a.case_id WHERE a.id=:id AND g.principal_id=:p"), {"id": association_id, "p": principal_id}).mappings().one_or_none()
        if found is None:
            raise HTTPException(404)
        return dict(found)

    def range_snapshot(conn, principal_id, association_id, *, lock=False):
        # Bind the exact association, case revision and grant incarnation in
        # one statement. Only the post-read snapshot holds locks until audit.
        query = f"""SELECT origin.*, c.revision AS case_revision, g.review_epoch, g.can_write
            FROM ({evidence.ASSOCIATION_SQL}) origin
            JOIN cases c ON c.id=origin.case_id JOIN case_grants g ON g.case_id=c.id
            WHERE origin.id=:id AND g.principal_id=:p"""
        row = conn.execute(text(query + (" FOR SHARE" if lock else "")),
                           {"id": association_id, "p": principal_id}).mappings().one_or_none()
        if row is None:
            raise HTTPException(404)
        return dict(row)

    @app.get("/api/v1/cases/{case_id}/artifacts", response_model=ArtifactPage, operation_id="list_case_artifacts")
    def list_artifacts(case_id: UUID, principal_id=Depends(principal),
                       cursor: str | None = Query(default=None, max_length=100),
                       limit: int = Query(default=25, ge=1, le=100)):
        after = UUID(int=0)
        if cursor:
            try:
                after = UUID(base64.urlsafe_b64decode(cursor).decode("ascii"))
            except (ValueError, UnicodeError):
                raise Problem(422, "invalid_cursor", "validation", "Invalid page cursor") from None
        with engine().connect() as conn:
            require_grant(conn, principal_id, case_id)
            rows = conn.execute(text(evidence.ASSOCIATION_SQL + " WHERE a.case_id=:case AND a.id>:after ORDER BY a.id LIMIT :limit"),
                                {"case": case_id, "after": after, "limit": limit+1}).mappings().all()
        items = [ArtifactAssociation.model_validate(dict(row)) for row in rows[:limit]]
        next_cursor = base64.urlsafe_b64encode(str(items[-1].id).encode()).decode() if len(rows) > limit else None
        return ArtifactPage(items=items, next_cursor=next_cursor)

    upload_schema = {"requestBody": {"required": True, "content": {"multipart/form-data": {"schema": {"type": "object", "required": ["file"], "properties": {"file": {"type": "string", "format": "binary"}}}}}}}

    @app.post("/api/v1/cases/{case_id}/artifacts", response_model=ArtifactAssociation, status_code=201,
              responses={202: {"model": ArtifactAssociation, "description": "Durably staged; publication pending"}},
              openapi_extra=upload_schema, operation_id="upload_artifact")
    async def upload_artifact(case_id: UUID, request: Request, context=Depends(event_principal if integrated else principal),
                              expected_revision: int = Query(ge=1), captured_at: str | None = Query(default=None, max_length=40),
                              key: str = Header(alias="Idempotency-Key", min_length=1, max_length=128)):
        principal_id = context.principal_id if integrated else context
        with engine().connect() as conn:
            require_grant(conn, principal_id, case_id, write=True)
        try:
            capture = parse_capture(captured_at)
        except (ValueError, TypeError):
            raise Problem(422, "invalid_capture_time", "validation", "captured_at requires a valid RFC3339 timestamp and offset") from None
        upload = case_workspace.WorkspaceUpload if integrated else evidence.Upload
        item = upload(settings.artifact_root, request.headers.get("content-type", ""), settings.upload_limit)
        await item.receive(request)
        if defense:
            try:
                await run_in_threadpool(request.state.check_defense_owner)
            except Problem:
                # No reservation exists for this newly staged upload.
                (settings.artifact_root / "staging" / item.name).unlink(missing_ok=True)
                raise
        fingerprint = digest({"hash": item.hash.hexdigest(), "bytes": item.size, "name": item.original_name,
                              "mime": item.media_type, "captured_at": captured_at,
                              "expected_revision": expected_revision})
        operation = "upload:" + str(case_id)
        association_id = uuid4()
        with engine().begin() as conn:
            # Multipart reception can outlive the session or the write grant.
            # Pin both in this transaction, including on an idempotent replay.
            if integrated:
                revision = case_restore.current_case(conn, context, case_id, write=True).revision
            else:
                require_grant(conn, principal_id, case_id, write=True)
            replay = idem(conn, principal_id, operation, key, fingerprint)
            if replay is not None:
                return replay
            if not integrated:
                revision = conn.execute(text("SELECT revision FROM cases WHERE id=:id FOR UPDATE"), {"id": case_id}).scalar_one()
            if revision != expected_revision:
                raise Problem(409, "stale_revision", "conflict", "Case revision is stale")
            conn.execute(text("INSERT INTO artifacts(id,sha256,bytes) VALUES(:id,:hash,:bytes) ON CONFLICT(sha256) DO NOTHING"), {"id": uuid4(), "hash": item.hash.hexdigest(), "bytes": item.size})
            artifact_id = conn.execute(text("SELECT id FROM artifacts WHERE sha256=:hash"), {"hash": item.hash.hexdigest()}).scalar_one()
            conn.execute(text("INSERT INTO artifact_associations(id,case_id,artifact_id,source_id,original_name,media_type,captured_at,captured_at_original,captured_at_offset,captured_at_provenance,publication_status,stage_name) VALUES(:id,:case,:artifact,:source,:name,:mime,:captured_at,:captured_at_original,:captured_at_offset,:captured_at_provenance,'pending',:stage)"),
                         {"id": association_id, "case": case_id, "artifact": artifact_id, "source": uuid4(), "name": item.original_name, "mime": item.media_type, **capture, "stage": item.name})
            if defense:
                from services.api.defense import base_capacity
                try:
                    base_capacity.preflight(conn, case_id, principal_id, revision)
                except Problem:
                    # Only this uncommitted reservation owns the new stage.
                    item.path.unlink(missing_ok=True)
                    raise
            conn.execute(text("UPDATE cases SET revision=revision+1,updated_at=now() WHERE id=:id"), {"id": case_id})
            result = ArtifactAssociation.model_validate(evidence.association(conn, association_id)).model_dump(mode="json")
            save_idem(conn, principal_id, operation, key, fingerprint, result, 202)
            if workbench:
                try:
                    request.state.check_defense_owner()
                except Problem:
                    # This stage is new and its reservation is rolling back.
                    (settings.artifact_root / "staging" / item.name).unlink(missing_ok=True)
                    raise
        publication_admitted = not integrated
        if defense:
            await run_in_threadpool(request.state.check_defense_owner)
        try:
            with engine().begin() as conn:
                if integrated:
                    case_restore.current_case(conn, context, case_id, write=True)
                    publication_admitted = True
                conn.execute(text("SELECT id FROM artifact_associations WHERE id=:id FOR UPDATE"), {"id": association_id})
                published = ArtifactAssociation.model_validate(evidence.publish(conn, settings.artifact_root, association_id)).model_dump(mode="json")
            return JSONResponse(published, status_code=201)
        except (Problem, OSError, SQLAlchemyError):
            if not publication_admitted:
                raise
            if integrated:
                # A rollback releases the locks. Recheck before disclosing pending metadata.
                with engine().begin() as conn:
                    case_restore.current_case(conn, context, case_id, write=True)
            return JSONResponse(result, status_code=202)

    @app.get("/api/v1/artifacts/{association_id}", response_model=ArtifactAssociation, operation_id="get_artifact_association")
    def get_artifact(association_id: UUID, principal_id=Depends(principal)):
        with phase("metadata"), checkout(engine()) as conn:
            return ArtifactAssociation.model_validate(permitted_association(conn, principal_id, association_id))

    @app.get("/api/v1/artifacts/{association_id}/ranges", response_class=Response, operation_id="read_artifact_range",
             responses={200: {"content": {"application/octet-stream": {"schema": {"type": "string", "format": "binary"}}},
                              "headers": {name: {"schema": {"type": "string"}} for name in ("X-Artifact-SHA256", "X-Start-Byte", "X-End-Byte", "X-Total-Bytes")}}})
    def read_range(association_id: UUID, context=Depends(event_principal if integrated else principal),
                   start_byte: int = Query(ge=0), end_byte: int = Query(gt=0), request: Request = None):
        principal_id = context.principal_id if integrated else context
        with phase("range_grant"), checkout(engine()) as conn:
            lookup = range_snapshot if workbench else permitted_association
            item = lookup(conn, principal_id, association_id)
        if workbench:
            from services.api.workbench.measure import current
            with phase("range_file"):
                data = _verified_bytes(settings.artifact_root, item, item["sha256"], start_byte, end_byte,
                                       timing=current.get())
            request.state.check_defense_owner()
        else:
            read = bind_read_range(engine(), settings.artifact_root, principal_id, item["case_id"])
            data = read(association_id, item["sha256"], start_byte, end_byte)
        if integrated:
            with phase("range_final"), engine().begin() as conn:
                case_restore.current_case(conn, context, item["case_id"])
                latest = (range_snapshot(conn, principal_id, association_id, lock=True) if workbench else
                          permitted_association(conn, principal_id, association_id))
                if latest != item:
                    raise Problem(409, "evidence_changed", "conflict", "Evidence changed during the read")
                if defense:
                    # A label may be visible in any byte range, including a
                    # correction opened without saving it. Audit the whole
                    # source before release under the existing case lock.
                    with phase("exposure"):
                        conn.execute(text("""INSERT INTO defense_exposures(case_id,sha256,first_action)
                            VALUES (:case,:source,'range_read') ON CONFLICT DO NOTHING"""),
                            {"case": item["case_id"], "source": item["sha256"]})
                    if workbench:
                        # The transaction may have waited for a lock after the file read.
                        # Roll back its audit entry if the session ended during that wait.
                        request.state.check_defense_owner()
        return Response(data, media_type="application/octet-stream", headers={
            "X-Artifact-SHA256": item["sha256"], "X-Start-Byte": str(start_byte),
            "X-End-Byte": str(end_byte), "X-Total-Bytes": str(item["bytes"]),
        })

    from services.api.runs.repository import read_stream_page
    app.state.event_streams = StreamService(engine, read_stream_page, policy=stream_policy)
    app.state.imports = ImportService(settings, engine)
    if not defense:
        app.include_router(build_router(RunBindings(engine, principal, require_grant, idem, save_idem,
                                                   event_principal=event_principal,
                                                   stream_events=app.state.event_streams.open)))
        app.include_router(profile_router(ProfileBindings(engine, principal, idem, save_idem)))
        app.include_router(import_router(app.state.imports, event_principal))
    app.include_router(search_router(SearchBindings(engine, event_principal,
                                                   settings.artifact_root if settings else None)))
    if investigator_resolver is not None:
        # Provisional reviewed request-adapter dependency; no default policy,
        # bearer cache, store construction or remote transport is supplied here.
        from services.api.providers.case_answer_request_adapter import build_request_bindings
        from services.api.providers.case_answer_route import build_router as investigator_router
        app.include_router(investigator_router(build_request_bindings(investigator_resolver, principal=event_principal)))
    return app


_legacy_app_lock = Lock()


def __getattr__(name):
    """Keep :app compatible while factory-only imports acquire no settings."""
    if name != "app":
        raise AttributeError("Module attribute unavailable")
    with _legacy_app_lock:
        legacy = globals().get("app")
        if legacy is None:
            legacy = create_app(Settings.from_env())
            globals()["app"] = legacy
        return legacy

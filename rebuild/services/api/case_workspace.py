"""Paired local owner workspace. Registered only for the explicit 0011 profile."""
from datetime import datetime, timezone
from hashlib import sha256
from hmac import compare_digest
from uuid import UUID, uuid4

from fastapi import Depends, Header, Query, Request, Response
from sqlalchemy import text
from starlette.concurrency import run_in_threadpool

from packages.contracts.export import portable
from packages.contracts.export.models import safe_metadata
from services.api import case_package as archive, case_restore as destination, evidence
from services.api.contracts import ArtifactAssociation, Capabilities, Case
from services.api.db import digest
from services.api.errors import Problem

guard_create = destination.guard_create


class WorkspaceCapabilities(Capabilities):
    upload_limit: int


def portable_field(field, value, *, filename=False):
    """Apply the portable contract while the author can still correct input."""
    try:
        if "\x00" in value or "\\u0000" in value or (filename and any(c in value for c in "/\\:")):
            raise ValueError()
        safe_metadata(value)
    except ValueError:
        raise Problem(422, "nonportable_metadata", "validation",
                      f"Revise the {field} for export. Remove private paths, credentials and "
                      "reserved terms such as 'password' or 'authorization'.") from None


class WorkspaceUpload(evidence.Upload):
    def headers_finished(self):
        super().headers_finished()
        # The multipart parser runs this callback before writing part data.
        portable_field("filename", self.original_name, filename=True)
        portable_field("media type", self.media_type)


def _origin(conn, case_id, citation):
    row = conn.execute(text(evidence.ASSOCIATION_SQL + """
        WHERE a.id=:id AND a.case_id=:case FOR SHARE OF a,b"""),
        {"id": citation.association_id, "case": case_id}).mappings().one_or_none()
    if row is None:
        raise ValueError("Missing origin")
    return ArtifactAssociation.model_validate(dict(row))


def _passage(conn, root, case_id, citation):
    origin = _origin(conn, case_id, citation)
    if (origin.publication_status != "committed" or origin.revision != citation.association_revision
            or origin.sha256 != citation.sha256 or citation.end_byte > origin.bytes):
        raise ValueError("Uncommitted or changed origin")
    data = portable.blob_bytes(root, archive.artifact_for(origin))
    return archive.passage(origin, citation, data)


def _resolve(conn, root, note):
    try:
        resolved = _passage(conn, root, note.case_id, note) == note.passage_sha256
    except (OSError, ValueError):
        resolved = False
    return archive.ResolvedNote(**note.model_dump(), resolved=resolved)


class NoteReceipt(archive.NotePage):
    operation_note_id: UUID | None
    case_revision: int


def _receipt(conn, root, context, case_id, key):
    # The same case lock as _add orders this read against publication. An
    # absent receipt permits only a retry of the identical keyed operation.
    case = destination.current_case(conn, context, case_id)
    row = conn.execute(text("""SELECT response,status FROM idempotency
        WHERE principal_id=:p AND operation=:op AND key=:key"""),
        {"p": context.principal_id, "op": "note:" + str(case_id), "key": key}).mappings().one_or_none()
    items = [_resolve(conn, root, n) for n in destination.read_notes(conn, case_id)]
    identity = None
    if row is not None:
        saved = archive.ResolvedNote.model_validate(row["response"])
        if (row["status"] != 201 or saved.case_id != case_id or not saved.resolved
                or saved.case_revision >= case.revision or saved not in items):
            raise Problem(409, "note_changed", "conflict", "Saved note is no longer available")
        identity = saved.id
    return NoteReceipt(items=items, operation_note_id=identity, case_revision=case.revision)


def _add(conn, root, context, case_id, body, key, idem, save_idem, *, defense=False):
    portable_field("note", body.text)
    case = destination.current_case(conn, context, case_id, write=True)
    operation = "note:" + str(case_id)
    fingerprint = digest(body.model_dump(mode="json"))
    previous = idem(conn, context.principal_id, operation, key, fingerprint)
    if previous is not None:
        saved = archive.ResolvedNote.model_validate_json(previous.body)
        row = conn.execute(text("SELECT * FROM case_notes WHERE id=:id AND case_id=:case FOR SHARE"),
                           {"id": saved.id, "case": case_id}).mappings().one_or_none()
        if row is None or dict(row) != saved.model_dump(exclude={"resolved"}):
            raise Problem(409, "note_changed", "conflict", "Saved note is no longer available")
        return _resolve(conn, root, archive.Note.model_validate(dict(row)))
    if case.revision != body.expected_revision:
        raise Problem(409, "stale_revision", "conflict", "Case revision is stale")
    if conn.execute(text("SELECT count(*) FROM case_notes WHERE case_id=:id"),
                    {"id": case_id}).scalar_one() >= archive.MAX_NOTES:
        raise Problem(409, "note_limit", "conflict", "Case note limit reached")
    try:
        passage_hash = _passage(conn, root, case_id, body)
    except (OSError, ValueError):
        raise Problem(409, "citation_unresolved", "conflict",
                      "Citation does not match the committed original") from None
    author = destination.owner(conn, context)
    portable_field("author label", author)
    row = conn.execute(text(str(destination.INSERT_NOTE) + " RETURNING *"), {
        **body.model_dump(exclude={"expected_revision"}), "id": uuid4(), "case_id": case_id,
        "case_revision": case.revision, "author": author, "passage_sha256": passage_hash,
        "created_at": datetime.now(timezone.utc),
    }).mappings().one()
    result = archive.ResolvedNote(**row, resolved=True)
    if defense:
        from services.api.defense import base_capacity
        base_capacity.preflight(conn, case_id, context.principal_id, case.revision)
    conn.execute(text("UPDATE cases SET revision=revision+1,updated_at=now() WHERE id=:id"), {"id": case_id})
    save_idem(conn, context.principal_id, operation, key, fingerprint, result.model_dump(mode="json"), 201)
    return result


async def _package(request, expected=None, *, allow_history=False):
    if request.headers.get("content-type", "").split(";", 1)[0].strip().lower() != "application/json":
        raise Problem(415, "json_required", "validation", "Choose a portable case JSON package")
    data = bytearray()
    async for chunk in request.stream():
        if len(data) + len(chunk) > archive.MAX_PACKAGE:
            raise Problem(413, "package_too_large", "validation", "Package exceeds 96 MiB")
        data.extend(chunk)
    fingerprint = sha256(data).hexdigest()
    if expected is not None and not compare_digest(fingerprint, expected):
        raise Problem(409, "package_changed", "conflict", "Package changed after review")
    try:
        package = await run_in_threadpool(archive.decode, data, allow_history=allow_history)
    except (ValueError, TypeError, OverflowError, RecursionError, KeyError):
        raise Problem(422, "invalid_package", "validation", "Package is incomplete, changed or unsupported") from None
    check = getattr(request.state, "check_defense_owner", None)
    if check is not None:
        await run_in_threadpool(check)
    return package, fingerprint


def _download(engine, root, context, case_id, expected_revision, *, report=False, ai_journal=None, review=False):
    with engine.begin() as conn:
        if ai_journal is not None:
            destination.journal_access(conn, context, ai_journal)
        case = destination.current_case(conn, context, case_id)
        if review:
            from services.api.review.capacity import require_legacy_export
            require_legacy_export(conn, case_id)
        if expected_revision is not None and expected_revision != case.revision:
            raise Problem(409, "stale_revision", "conflict", "Case revision is stale")
        try:
            package = destination.read_package(conn, root, case, ai_journal=ai_journal)
            data = package.report() if report else package.encode()
        except (ValueError, OSError):
            raise Problem(409, "case_not_portable", "conflict",
                          "Resolve pending evidence, citations, metadata or package limits before export") from None
        if ai_journal is not None:
            destination.journal_access(conn, context, ai_journal)
    suffix, media = ("report.md", "text/markdown") if report else ("case.json", "application/json")
    if ai_journal is not None:
        suffix = "investigation.json"
    return Response(data, media_type=media, headers={
        "Content-Disposition": f'attachment; filename="{case_id}.{suffix}"',
        "X-OmniForge-Package-SHA256": sha256(data).hexdigest(),
        **({"Cache-Control": "private, no-store"} if ai_journal is not None else {}),
    })


def mount(app, engine, root, principal, idem, save_idem, *, ai_journal=None, defense=False, review_edition=False, workbench=False):
    def no_journal():
        return None

    history = Depends(no_journal if ai_journal is None else ai_journal)
    key_header = Header(alias="Idempotency-Key", min_length=1, max_length=128)
    package_schema = {"requestBody": {"required": True, "content": {
        "application/json": {"schema": {"type": "object", "description": "Exact downloaded case package"}}}}}

    @app.post("/api/v1/cases/{case_id}/notes", status_code=201,
              response_model=archive.ResolvedNote, operation_id="create_case_note")
    def create_note(case_id: UUID, body: archive.NewNote, request: Request, context=Depends(principal), key: str = key_header):
        with engine().begin() as conn:
            saved = _add(conn, root, context, case_id, body, key, idem, save_idem, defense=defense)
            if workbench:
                request.state.check_defense_owner()
            return saved

    @app.get("/api/v1/cases/{case_id}/notes", response_model=archive.NotePage, operation_id="list_case_notes")
    def list_notes(case_id: UUID, context=Depends(principal)):
        with engine().begin() as conn:
            destination.current_case(conn, context, case_id)
            return archive.NotePage(items=[_resolve(conn, root, n) for n in destination.read_notes(conn, case_id)])

    if workbench:
        @app.get("/api/v1/cases/{case_id}/note-receipt", response_model=NoteReceipt,
                 operation_id="get_note_receipt")
        def note_receipt(case_id: UUID, request: Request, context=Depends(principal), key: str = key_header):
            if request.query_params or request.headers.getlist("idempotency-key") != [key]:
                raise Problem(422, "invalid_request", "validation", "Supply one note operation key.")
            from services.api.review.routes import _transaction
            # Revalidate owner, grant generation and revision before returning
            # any saved text, even if the caller's first response was lost.
            with _transaction(engine, root, context, case_id, request.state.check_defense_owner) as links:
                return _receipt(links.conn, root, context, case_id, key)

    @app.get("/api/v1/cases/{case_id}/package", response_class=Response,
             operation_id="download_case_package", responses={200: {"content": {"application/json": {}}}})
    def package(case_id: UUID, context=Depends(principal), expected_revision: int | None = Query(None, ge=1)):
        return _download(engine(), root, context, case_id, expected_revision, review=review_edition)

    if ai_journal is not None:
        @app.get("/api/v1/cases/{case_id}/investigation-package", response_class=Response,
                 operation_id="download_investigation_package",
                 responses={200: {"content": {"application/json": {}}}})
        def investigation_package(case_id: UUID, expected_revision: int = Query(ge=1),
                                  context=Depends(principal), journal=history):
            if journal is None:
                raise Problem(403, "investigation_denied", "forbidden", "Current investigation access required")
            return _download(engine(), root, context, case_id, expected_revision, ai_journal=journal)

    @app.get("/api/v1/cases/{case_id}/report.md", response_class=Response,
             operation_id="download_case_report", responses={200: {"content": {"text/markdown": {}}}})
    def report(case_id: UUID, context=Depends(principal), expected_revision: int | None = Query(None, ge=1)):
        if review_edition:
            raise Problem(409, "review_report_required", "conflict", "Preview a redacted report in Review.")
        return _download(engine(), root, context, case_id, expected_revision, report=True)

    if defense:
        from services.api.defense import package_routes
        package_routes.mount(app, engine, root, principal, idem, save_idem, package_schema, review_edition=review_edition, workbench=workbench)
        return

    @app.post("/api/v1/cases/restore/preview", response_model=archive.Preview,
              operation_id="review_case_restore", openapi_extra=package_schema)
    async def review(request: Request, context=Depends(principal), journal=history):
        content, fingerprint = await _package(request, allow_history=ai_journal is not None and journal is not None)
        return await run_in_threadpool(destination.review, engine(), root, context, content, fingerprint,
                                       ai_journal=journal)

    @app.post("/api/v1/cases/restore", status_code=201, response_model=Case,
              operation_id="restore_case_package", openapi_extra=package_schema)
    async def restore(request: Request, context=Depends(principal), key: str = key_header,
                      expected: str = Header(alias="X-OmniForge-Package-SHA256", pattern=archive.HASH),
                      journal=history):
        content, fingerprint = await _package(request, expected,
                                              allow_history=ai_journal is not None and journal is not None)
        return await run_in_threadpool(destination.restore, engine(), root, context, content, fingerprint,
                                       key, idem, save_idem, ai_journal=journal)

"""Private, explicit recovery for the isolated Defense installation."""
from contextlib import contextmanager
from dataclasses import dataclass, replace
from hashlib import sha256
from hmac import compare_digest
from typing import Literal
from uuid import UUID

from fastapi import Depends, Header, Query, Request, Response
from starlette.concurrency import run_in_threadpool

from services.api import case_package, case_restore, db
from services.api.contracts import Case
from services.api.errors import Problem
from services.api.runs.ai_journal import Journal
from . import archive, recovery, store


class EarlierPackage(case_package.Preview):
    format: Literal["omniforge-case-v1", "omniforge-case-v2"]
    contains_investigation_history: bool
    package_bytes: int


class _History(Journal):
    """Only the inert v2 codecs use this adapter. Never recover live AI jobs."""

    @contextmanager
    def _tx(self, conn=None):
        if conn is None or conn.engine is not self.engine or not conn.in_transaction():
            raise ValueError("An owned restore transaction is required")
        self._check(conn)
        yield conn


def _scope(engine, root, context, request, case_id):
    check = request.state.check_defense_owner
    binding = request.headers["x-omniforge-owner-binding"]

    def current(pin):
        check()
        return compare_digest(pin, binding)

    def guard(conn):
        if conn.engine is not engine or db.migration_at(conn) != request.state.defense_schema:
            return False
        case_restore.owner(conn, context)
        return True

    session = store.Session(engine, root, context, case_id, current, binding, request.state.defense_schema)
    return session, _History(engine, context.principal_id, binding, guard)


@dataclass(frozen=True)
class _Supplement:
    session: store.Session
    revision: int
    checked: archive.Validated | None
    review: dict | None = None
    workbench: dict | None = None

    def workspace(self, conn):
        from services.api.review.journal import Journal as ReviewJournal
        from services.api.review.routes import _locked
        return ReviewJournal(_locked(conn, self.session.root, self.session.principal, self.session.case_id))

    def check(self):
        self.session.check()

    def preflight(self, conn, blobs):
        from services.api.review.store import PreviewBytes
        replace(self, session=replace(self.session, root=PreviewBytes(blobs))).install(conn)

    def install(self, conn):
        if self.checked is not None:
            archive.insert(store.Log(conn, self.session, self.revision, True), self.checked)
        if self.review is not None:
            from services.api.review import portable
            portable.install(self.workspace(conn), self.review)
        if self.workbench is not None:
            from services.api.workbench import journal
            journal.install(conn, self.session.principal.principal_id, self.session.case_id,
                            self.revision, self.workbench)
        self.check()

    def verify(self, conn):
        if self.workbench is not None:
            from services.api.workbench import journal
            journal.verify(conn, self.session.principal.principal_id, self.session.case_id,
                           self.revision, self.workbench)
        if self.review is not None:
            from services.api.review import portable
            portable.verify(self.workspace(conn), self.review)
        if self.checked is not None:
            try:
                archive.verify(store.Log(conn, self.session, self.revision, False), self.checked)
            except ValueError:
                raise Problem(409, "restore_conflict", "conflict", "Defense history has changed.") from None


def _capture(log, journal):
    case = case_restore.current_case(log.conn, log.session.principal, log.case_id)
    package = case_restore.read_package(log.conn, log.session.root, case)
    history = journal.restored_history(log.case_id, conn=log.conn)
    result = replace(package, history=history), archive.export(log)
    if log.session.schema not in (db.GROUP4_MIGRATION, db.GROUP5_MIGRATION):
        return result
    from services.api.review import portable
    workspace = _Supplement(log.session, log.case_revision, None).workspace(log.conn)
    snapshot = (*result, portable.capture(workspace), workspace.links.access_revision)
    if log.session.schema == db.GROUP5_MIGRATION:
        from services.api.workbench import journal as records
        return (*snapshot, records.capture(log.conn, log.owner, log.case_id, log.case_revision))
    return snapshot


def _export(engine, root, context, request, case_id, revision, expected=None):
    session, history = _scope(engine, root, context, request, case_id)
    try:
        with session.transaction() as log:
            if log.case_revision != revision:
                store.stale()
            captured = _capture(log, history)
        # Parsing, reproducibility checks and serialization hold no case lock.
        if session.schema in (db.GROUP4_MIGRATION, db.GROUP5_MIGRATION):
            # Offer v4 only when there is nothing new to lose.
            if len(captured) == 5 and (captured[4]["records"] or captured[4]["excluded_drafts"]):
                from services.api.workbench import envelope as v5, journal as records
                data, summary = v5.prepare(*captured[:3], captured[4], validators=records.validators())
            else:
                from services.api.review import envelope
                data, summary = envelope.prepare(*captured[:3])
            # The download token is scoped to this preview. Neither the session
            # nor the local grant generation is part of the portable file.
            approval = db.digest(["review-download-v1", str(session.principal.principal_id),
                                  session.binding, str(captured[3]), summary.sha256])
            summary = summary.model_copy(update={"confirmation": approval})
        else:
            data, summary = recovery.prepare(*captured)
        if expected is not None and not compare_digest(expected, summary.confirmation):
            store.stale()
        # A review, exposure or operation can change without bumping the
        # revision of the parent case. Verify all sections before release.
        with session.transaction() as log:
            if log.case_revision != revision or _capture(log, history) != captured:
                store.stale()
    except (ValueError, OSError, RecursionError, OverflowError):
        raise Problem(409, "case_not_portable", "conflict",
                      "Check evidence, history, metadata and package limits before export.") from None
    if expected is None:
        return summary
    return Response(data, media_type="application/json", headers={
        "X-OmniForge-Package-SHA256": summary.sha256,
        "Content-Disposition": f'attachment; filename="recovery-{case_id}.json"',
    })


def _decode(data, expected, review_edition=False, workbench=False):
    fingerprint = sha256(data).hexdigest()
    if expected is not None and not compare_digest(fingerprint, expected):
        raise Problem(409, "package_changed", "conflict", "The package changed after review.")
    try:
        if workbench:
            from services.api.workbench import envelope as v5, journal as records
            if data.startswith(v5.PREFIX):
                return v5.decode(data, validators=records.validators())
        if review_edition:
            from services.api.review import envelope
            if data.startswith(envelope.PREFIX):
                return envelope.decode(data)
        if data.startswith(recovery.PREFIX):
            checked = recovery.decode(data, allow_history=True)
            if checked.sha256 != fingerprint:
                raise ValueError()
            return checked.package, checked.appendix, checked.preview()
        if len(data) > case_package.MAX_PACKAGE:
            raise Problem(413, "package_too_large", "validation", "Older packages are limited to 96 MiB.")
        package = case_package.decode(data, allow_history=True)
        present = package.history is not None
        return package, None, EarlierPackage(**package.preview(fingerprint).model_dump(),
                                            format="omniforge-case-v2" if present else "omniforge-case-v1",
                                            contains_investigation_history=present, package_bytes=len(data))
    except (ValueError, TypeError, OverflowError, RecursionError, KeyError):
        pass
    raise Problem(422, "invalid_package", "validation", "Package is incomplete, changed or unsupported.")


async def _incoming(request, expected=None, *, review_edition=False, workbench=False):
    types = request.headers.getlist("content-type")
    if len(types) != 1 or types[0].split(";", 1)[0].strip().lower() != "application/json":
        raise Problem(415, "json_required", "validation", "Select a case JSON package.")
    data = bytearray()
    async for chunk in request.stream():
        if len(data) + len(chunk) > recovery.MAX_PACKAGE:
            raise Problem(413, "package_too_large", "validation", "Package exceeds 128 MiB.")
        data.extend(chunk)
    return await run_in_threadpool(_decode, data, expected, review_edition, workbench)


def mount(app, engine, root, principal, idem, save_idem, package_schema, *, review_edition=False, workbench=False):
    outbound = recovery.Preview
    incoming = recovery.Preview | EarlierPackage
    if review_edition:
        from services.api.review import envelope
        outbound = envelope.Preview
        incoming = envelope.Preview | incoming
        if workbench:
            from services.api.workbench.envelope import Preview as WorkbenchPreview
            outbound = WorkbenchPreview | outbound
            incoming = WorkbenchPreview | incoming
    pin = Header(alias="X-OmniForge-Package-SHA256", pattern=case_package.HASH)
    key_header = Header(alias="Idempotency-Key", min_length=1, max_length=128)

    @app.get("/api/v1/cases/{case_id}/recovery-review", response_model=outbound,
             operation_id="review_defense_recovery")
    def review_export(request: Request, case_id: UUID, expected_revision: int = Query(ge=1),
                      context=Depends(principal)):
        return _export(engine(), root, context, request, case_id, expected_revision)

    @app.get("/api/v1/cases/{case_id}/recovery-package", response_class=Response,
             operation_id="download_defense_recovery", responses={200: {"content": {"application/json": {}}}})
    def download(request: Request, case_id: UUID, expected_revision: int = Query(ge=1),
                 expected: str = pin, context=Depends(principal)):
        if len(request.headers.getlist("x-omniforge-package-sha256")) != 1:
            store.stale()
        return _export(engine(), root, context, request, case_id, expected_revision, expected)

    def apply(request, context, content, key=None):
        package, appendix, preview = content[:3]
        session, journal = _scope(engine(), root, context, request, preview.case_id)
        extra = _Supplement(session, preview.revision, appendix, content[3] if len(content) >= 4 else None,
                            content[4] if len(content) == 5 else None)
        extra.check()
        args = (session.engine, root, context, package, preview.sha256)
        if key is None:
            case_restore.review(*args, ai_journal=journal, supplement=extra)
            result = preview
        else:
            result = case_restore.restore(*args, key, idem, save_idem, ai_journal=journal, supplement=extra)
        extra.check()
        return result

    @app.post("/api/v1/cases/restore/preview", response_model=incoming,
              operation_id="review_case_restore", openapi_extra=package_schema)
    async def review(request: Request, context=Depends(principal)):
        return await run_in_threadpool(apply, request, context, await _incoming(request, review_edition=review_edition, workbench=workbench))

    @app.post("/api/v1/cases/restore", status_code=201, response_model=Case,
              operation_id="restore_case_package", openapi_extra=package_schema)
    async def restore(request: Request, expected: str = pin, key: str = key_header, context=Depends(principal)):
        if (len(request.headers.getlist("x-omniforge-package-sha256")) != 1
                or len(request.headers.getlist("idempotency-key")) != 1):
            store.stale()
        return await run_in_threadpool(apply, request, context, await _incoming(request, expected, review_edition=review_edition, workbench=workbench), key)

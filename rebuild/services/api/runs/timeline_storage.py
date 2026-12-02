"""Caller-owned READ COMMITTED metadata query -> trusted timeline capability."""
from itertools import islice
from datetime import datetime
import re
from uuid import UUID

from sqlalchemy import text

from packages.contracts.investigation.run_timeline import EVENT_TYPES, MAX_SEQUENCE
from services.api.runs.contracts import RunEvent, RunEventPage
from services.api.runs.timeline import bind_run_timeline, RunTimelineCapabilityError
from services.api.runs.report_capability import (
    AuthorizedEvidenceSelection, RunReportCapabilityError, bind_authorized_portable_run_report,
)
from services.api.streams import PrincipalContext


AUTHORITY_SQL = """SELECT p.id FROM principals p
    JOIN case_grants g ON g.principal_id=p.id
    JOIN runs r ON r.case_id=g.case_id
    WHERE p.id=:principal AND p.token_hash=:token AND r.id=:run"""

# Gate and event window share one statement snapshot, including an empty window.
PAGE_SQL = """SELECT gate.id AS page_run_id, gate.next_event_sequence,
    e.run_id, e.schema_version, e.sequence, e.type, e.attempt_id, e.occurred_at
    FROM (SELECT r.id, r.next_event_sequence FROM runs r
        JOIN case_grants g ON g.case_id=r.case_id
        JOIN principals p ON p.id=g.principal_id
        WHERE r.id=:run AND p.id=:principal AND p.token_hash=:token) gate
    LEFT JOIN LATERAL (
        SELECT run_id, schema_version, sequence, type, attempt_id, occurred_at
        FROM run_events WHERE run_id=gate.id AND sequence>:after
        ORDER BY sequence LIMIT :take) e ON TRUE ORDER BY e.sequence"""

_EVENT_COLUMNS = ("run_id", "schema_version", "sequence", "type", "attempt_id", "occurred_at")
_PAGE_COLUMNS = frozenset(("page_run_id", "next_event_sequence", *_EVENT_COLUMNS))
_MESSAGES = {
    "invalid_context": "Supply a trusted caller context and fixed run.",
    "invalid_window": "Supply a bounded run timeline window.",
    "forbidden": "Current run timeline authority is unavailable.",
    "cursor_ahead": "The timeline cursor is ahead of the authorized journal.",
    "reader_failed": "The run timeline metadata is unavailable.",
    "invalid_page": "The run timeline metadata failed validation.",
}


class RunTimelineStorageError(ValueError):
    def __init__(self, code):
        self.code = code
        super().__init__(_MESSAGES[code])


def _uuid(value):
    if type(value) is not UUID or type(value.int) is not int or not 0 < value.int < 2**128:
        raise ValueError()
    return UUID(int=value.int)


def _bind_run_storage(connection, principal, run_id, *, portable=False, read_evidence=None):
    """Use a caller-owned, nonconcurrent PostgreSQL READ COMMITTED connection.

    No connection/transaction lifetime or isolation change is owned here. Caller
    owns statement timeouts and resource settlement for a failed close. This
    binder closes each result it acquires, never commits/rolls back/closes the
    connection, and provides no route, scheduler effect or database acquisition.
    """
    invalid = False
    try:
        if portable and read_evidence is not None and not callable(read_evidence):
            raise ValueError()
        if type(principal) is not PrincipalContext:
            raise ValueError()
        context = vars(principal).copy()
        fixed_principal = _uuid(context["principal_id"])
        fixed_run = _uuid(run_id)
        token = context["token_digest"]
        if type(token) is not str or re.fullmatch(r"[0-9a-f]{64}", token, re.ASCII) is None:
            raise ValueError()
    except Exception:
        invalid = True
    if invalid:
        raise RunTimelineStorageError("invalid_context")
    scope = {"principal": fixed_principal, "token": token, "run": fixed_run}

    def execute(*, after_sequence=0, limit=25, location_ids=()):
        denied = False
        page_failure = None

        def live_connection():
            # A Connection wrapper may be open while its DBAPI handle is lost;
            # do not let isolation/execute trigger SQLAlchemy reconnection.
            try:
                return connection.closed is False and connection.invalidated is False
            except Exception:
                return False

        def authorize():
            nonlocal denied
            if denied:
                return False
            result = None
            allowed = False
            try:
                if not live_connection():
                    raise ValueError()
                if connection.get_isolation_level() != "READ COMMITTED":
                    raise ValueError()
                if not live_connection():
                    raise ValueError()
                result = connection.execute(text(AUTHORITY_SQL), dict(scope))
                returned = result.scalar_one_or_none()
                allowed = _uuid(returned) == fixed_principal
            except Exception:
                pass
            finally:
                if result is not None:
                    try:
                        result.close()
                    except Exception:
                        allowed = False
            denied = not allowed
            return allowed

        def read_page(requested_run, after, page_limit):
            nonlocal denied, page_failure
            result = None
            rows = None
            failed = False
            try:
                if not live_connection():
                    denied = True
                    raise ValueError()
                if requested_run != fixed_run:
                    raise ValueError()
                take = page_limit + 1
                result = connection.execute(text(PAGE_SQL), {**scope, "after": after, "take": take})
                rows = tuple(islice(result.mappings().fetchmany(take + 1), take + 1))
            except Exception:
                failed = True
            finally:
                if result is not None:
                    try:
                        result.close()
                    except Exception:
                        failed = True
            if failed:
                raise RunTimelineStorageError("reader_failed")
            if not rows:
                denied = True  # Missing/revoked gate shares the forbidden result.
                raise RunTimelineStorageError("forbidden")
            malformed = False
            try:
                if len(rows) > take:
                    raise ValueError()
                records = []
                watermark = None
                for row in rows:
                    record = dict(row)
                    if set(record) != _PAGE_COLUMNS or _uuid(record["page_run_id"]) != fixed_run:
                        raise ValueError()
                    next_sequence = record["next_event_sequence"]
                    if type(next_sequence) is not int or not 1 <= next_sequence <= MAX_SEQUENCE:
                        raise ValueError()
                    if watermark is not None and next_sequence != watermark:
                        raise ValueError()
                    watermark = next_sequence
                    records.append(record)
                if after >= watermark:
                    page_failure = "cursor_ahead"
                    raise ValueError()
                if records[0]["run_id"] is None:
                    if (len(records) != 1 or after != watermark - 1 or
                            any(records[0][name] is not None for name in _EVENT_COLUMNS)):
                        raise ValueError()
                    items = []
                    more = False
                else:
                    items = []
                    for index, record in enumerate(records):
                        if (_uuid(record["run_id"]) != fixed_run or
                                type(record["sequence"]) is not int or record["sequence"] != after + index + 1 or
                                record["sequence"] >= watermark or
                                type(record["schema_version"]) is not int or record["schema_version"] != 1 or
                                type(record["type"]) is not str or record["type"] not in EVENT_TYPES or
                                type(record["occurred_at"]) is not datetime or record["occurred_at"].tzinfo is None):
                            raise ValueError()
                        metadata = {name: record[name] for name in _EVENT_COLUMNS}
                        metadata["run_id"] = _uuid(metadata["run_id"])
                        if metadata["attempt_id"] is not None:
                            metadata["attempt_id"] = _uuid(metadata["attempt_id"])
                        items.append(RunEvent.model_construct(**metadata, payload={}))
                    more = len(items) > page_limit
                    if not more and items[-1].sequence != watermark - 1:
                        raise ValueError()  # A truncated/gapped read cannot claim an end window.
                    items = items[:page_limit]
                page = RunEventPage.model_construct(run_id=fixed_run, items=items,
                    next_after=items[-1].sequence if items else after, has_more=more, schema_version=1)
            except Exception:
                malformed = True
            if malformed:
                raise RunTimelineStorageError("invalid_page")
            return page

        if portable:
            def evidence_port(requested_run, requested_ids):
                if requested_run != fixed_run:
                    raise ValueError()
                if read_evidence is None:
                    if requested_ids:
                        raise ValueError()
                    return AuthorizedEvidenceSelection(fixed_run, (), ())
                # Never expose the mutable original context or share its UUID
                # object with SQL scope. The trusted port must authorize each
                # location for these exact principal/token/run values.
                context = PrincipalContext(UUID(int=fixed_principal.int), token)
                return read_evidence(context, UUID(int=fixed_run.int), requested_ids)

            portable_error = None
            try:
                return bind_authorized_portable_run_report(connection, fixed_run,
                    current_authority=authorize, read_page=read_page, read_evidence=evidence_port)(
                        after_sequence=after_sequence, limit=limit, location_ids=location_ids)
            except RunReportCapabilityError as error:
                portable_error = error
            # A private watermark failure is conclusive only while this same
            # caller still has current authority. Do not expose cursor details
            # after grant/token/connection loss, even on the error path.
            if page_failure == "cursor_ahead":
                if denied or not authorize() or not live_connection():
                    raise RunReportCapabilityError("forbidden")
                raise RunTimelineStorageError("cursor_ahead")
            raise portable_error

        error_code = None
        try:
            result = bind_run_timeline(fixed_run, current_authority=authorize, read_page=read_page)(
                after_sequence=after_sequence, limit=limit)
        except RunTimelineCapabilityError as error:
            error_code = "forbidden" if denied else page_failure or error.code
        if error_code is not None:
            raise RunTimelineStorageError(error_code)
        return result

    return execute


def bind_run_timeline_storage(connection, principal, run_id):
    """Retain the existing caller-owned READ COMMITTED timeline interface."""
    reader = _bind_run_storage(connection, principal, run_id)

    def execute(*, after_sequence=0, limit=25):
        return reader(after_sequence=after_sequence, limit=limit)

    return execute


def bind_run_portable_report_storage(connection, principal, run_id, *, read_evidence=None):
    """Single-run metadata export on the existing caller-owned RC connection.

    Optional read_evidence(context, fixed_run, requested_ids) is a trusted port
    for the SAME captured PrincipalContext and must independently authorize every
    returned item. A run grant never grants unrelated evidence access. Without
    that explicit port only a report with no requested evidence IDs is admitted.
    It returns the shipped AuthorizedEvidenceSelection; missing permitted IDs are
    represented by that selection's omissions, never acquired by this binder.

    Authority/page SQL and result lifetime are shared with the timeline binder.
    No connection acquisition/transaction/timeout/route ownership is added.
    """
    reader, invalid = None, False
    try:
        reader = _bind_run_storage(connection, principal, run_id,
                                   portable=True, read_evidence=read_evidence)
    except Exception:
        invalid = True
    if invalid:
        raise RunReportCapabilityError("invalid_context")
    return reader

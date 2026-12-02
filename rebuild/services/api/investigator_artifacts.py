"""Caller-owned core connection -> current-authority published metadata callable."""
import base64
from dataclasses import dataclass, field
import re
from uuid import UUID

from sqlalchemy import text

from packages.contracts.investigation.evidence_tools import parse_tool_arguments
from services.api import evidence
from services.api.contracts import ArtifactAssociation, ArtifactPage
from services.api.providers.artifact_list import ArtifactListContext, ArtifactListError, list_case_artifacts
from services.api.streams import PrincipalContext


AUTHORITY_SQL = """SELECT p.id FROM principals p JOIN case_grants g ON g.principal_id=p.id
    WHERE p.id=:principal AND p.token_hash=:token AND g.case_id=:case"""

# The incoming anchor and page share one statement snapshot. LEFT JOIN preserves
# the validation result even when the valid page is empty or the anchor is gone.
PAGE_SQL = """SELECT gate.cursor_anchor_valid, page.* FROM
    (SELECT CAST(:after AS uuid) IS NULL OR EXISTS(
        SELECT 1 FROM artifact_associations x WHERE x.id=CAST(:after AS uuid)
        AND x.case_id=:case AND x.publication_status='committed') AS cursor_anchor_valid) gate
    LEFT JOIN LATERAL (""" + evidence.ASSOCIATION_SQL + """
        WHERE a.case_id=:case AND a.publication_status='committed'
        AND (CAST(:after AS uuid) IS NULL OR a.id>CAST(:after AS uuid))
        AND gate.cursor_anchor_valid ORDER BY a.id LIMIT :take) page ON TRUE ORDER BY page.id"""


def _uuid(value):
    if type(value) is not UUID:
        raise ValueError()
    bits = value.int
    if type(bits) is not int or not 0 <= bits < 2**128:
        raise ValueError()
    return UUID(int=bits)


def _cursor(principal, case_id, anchor):
    return base64.urlsafe_b64encode(b"\x01" + principal.bytes + case_id.bytes + _uuid(anchor).bytes).decode("ascii")


def _anchor(cursor, principal, case_id):
    if cursor is None:
        return None
    try:
        if type(cursor) is not str or not 1 <= len(cursor) <= 100:
            raise ValueError()
        raw = base64.b64decode(cursor.encode("ascii"), altchars=b"-_", validate=True)
        if (len(raw) != 49 or raw[:1] != b"\x01" or base64.urlsafe_b64encode(raw).decode("ascii") != cursor
                or raw[1:17] != principal.bytes or raw[17:33] != case_id.bytes):
            raise ValueError()
        return UUID(bytes=raw[33:49])
    except Exception:
        raise ArtifactListError("reader_failed") from None


def bind_artifact_list(connection, principal, case_id):
    """Return arguments -> PublishedPage; never own/commit/close this connection.

    Supply an existing non-concurrently-used PostgreSQL READ COMMITTED connection
    and server-owned PrincipalContext. Cursor bytes are hints, not authorization.
    No HTTP/provider wiring, blob reads or transaction/isolation changes occur.
    """
    try:
        if type(principal) is not PrincipalContext:
            raise ValueError()
        snapshot = vars(principal).copy()
        principal_id = _uuid(snapshot["principal_id"])
        fixed_case = _uuid(case_id)
        digest = snapshot["token_digest"]
        if type(digest) is not str or not re.fullmatch(r"[0-9a-f]{64}", digest):
            raise ValueError()
    except Exception:
        raise ArtifactListError("forbidden") from None
    scope = {"principal": principal_id, "token": digest, "case": fixed_case}

    def execute(arguments):
        denied = False
        isolation_checked = False

        def live_connection():
            try:
                return connection.closed is False and connection.invalidated is False
            except Exception:
                return False

        def authorize():
            nonlocal denied, isolation_checked
            if denied:
                return False
            try:
                if not live_connection():
                    raise ValueError()
                if not isolation_checked:
                    if connection.get_isolation_level() != "READ COMMITTED":
                        raise ValueError()
                    isolation_checked = True
                if not live_connection():
                    raise ValueError()
                allowed = connection.execute(text(AUTHORITY_SQL), scope).scalar_one_or_none()
                if allowed != principal_id:
                    raise ValueError()
                return True
            except Exception:
                denied = True
                return False

        def read_page(limit, cursor):
            nonlocal denied
            if not authorize():
                raise ArtifactListError("forbidden")
            args = parse_tool_arguments("list_case_artifacts", {"limit": limit, "cursor": cursor})
            after = _anchor(args.cursor, principal_id, fixed_case)
            take = args.limit + 1
            if not live_connection():
                denied = True
                raise ArtifactListError("forbidden")
            result = connection.execute(text(PAGE_SQL), {"case": fixed_case, "after": after, "take": take})
            records = result.mappings().fetchmany(take + 1)
            if not records or len(records) > take:
                raise ArtifactListError("reader_failed")
            rows = []
            for value in records:
                record = dict(value)
                if record.pop("cursor_anchor_valid", None) is not True:
                    raise ArtifactListError("reader_failed")
                if record.get("id") is None:
                    if len(records) != 1 or any(item is not None for item in record.values()):
                        raise ArtifactListError("reader_failed")
                    continue
                rows.append(ArtifactAssociation.model_validate(record))
            ids = [_uuid(row.id) for row in rows]
            if ids != sorted(set(ids)) or after is not None and any(identifier <= after for identifier in ids):
                raise ArtifactListError("reader_failed")
            items = rows[:args.limit]
            next_cursor = _cursor(principal_id, fixed_case, items[-1].id) if len(rows) > args.limit else None
            if not authorize():
                raise ArtifactListError("forbidden")
            return ArtifactPage(items=items, next_cursor=next_cursor)

        try:
            return list_case_artifacts(ArtifactListContext(fixed_case, authorize, read_page), arguments)
        except ArtifactListError:
            # The shared adapter sanitizes callback exceptions as reader_failed.
            # A definite/indeterminate current-authority refusal stays forbidden.
            if denied:
                raise ArtifactListError("forbidden") from None
            raise

    return execute


@dataclass(frozen=True)
class ShortArtifactListing:
    case_id: UUID
    execute: object = field(repr=False)
    authorize: object = field(repr=False)


def bind_artifact_list_engine(engine, principal, case_id):
    """Owner-supplied engine/current scope; each callback releases its checkout.

    Reuses the borrowed binder's current grant, publication and cursor checks.
    No engine disposal, transaction commit, policy expansion or default discovery.
    """
    invalid = False
    try:
        if type(principal) is not PrincipalContext:
            raise ValueError()
        values = vars(principal)
        if (type(values) is not dict or len(values) != 2 or any(type(key) is not str for key in values)
                or set(values) != {"principal_id", "token_digest"}):
            raise ValueError()
        principal_id, fixed_case = _uuid(values["principal_id"]), _uuid(case_id)
        digest = values["token_digest"]
        if (not principal_id.int or not fixed_case.int or type(digest) is not str
                or not re.fullmatch(r"[0-9a-f]{64}", digest) or not callable(engine.connect)):
            raise ValueError()
        fixed_principal = PrincipalContext(principal_id, digest)
    except Exception:
        invalid = True
    if invalid:
        raise ArtifactListError("forbidden")
    scope = {"principal": principal_id, "token": digest, "case": fixed_case}

    class Observation:
        def __init__(self, connection):
            self.connection, self.results = connection, []
        @property
        def closed(self):
            return self.connection.closed
        @property
        def invalidated(self):
            return self.connection.invalidated
        def get_isolation_level(self):
            return self.connection.get_isolation_level()
        def live(self):
            return self.closed is False and self.invalidated is False
        def execute(self, statement, *args, **kwargs):
            if not self.live():
                raise ArtifactListError("forbidden")
            result = self.connection.execute(statement, *args, **kwargs)
            self.results.append(result)
            return result
        def settle(self):
            failed = False
            for result in reversed(self.results):
                try:
                    result.close()
                except Exception:
                    failed = True
            if failed:
                raise ArtifactListError("reader_failed")

    def qualify(connection):
        if (connection.closed is not False or connection.invalidated is not False
                or connection.engine is not engine or connection.get_isolation_level() != "READ COMMITTED"
                or connection.closed is not False or connection.invalidated is not False):
            raise ArtifactListError("forbidden")
        return Observation(connection)

    def authorize():
        allowed = False
        try:
            with engine.connect() as connection:
                observation = qualify(connection)
                try:
                    result = observation.execute(text(AUTHORITY_SQL), dict(scope))
                    allowed = result.scalar_one_or_none() == principal_id and observation.live()
                finally:
                    observation.settle()
        except Exception:
            allowed = False
        return allowed

    def execute(arguments):
        code = None
        try:
            with engine.connect() as connection:
                observation = qualify(connection)
                try:
                    page = bind_artifact_list(observation, fixed_principal, fixed_case)(arguments)
                    if not observation.live():
                        raise ArtifactListError("forbidden")
                finally:
                    observation.settle()
        except ArtifactListError as error:
            code = error.code
        except Exception:
            code = "reader_failed"
        if code is not None:
            raise ArtifactListError(code)
        return page

    return ShortArtifactListing(fixed_case, execute, authorize)

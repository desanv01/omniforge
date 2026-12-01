"""Opt-in current-authority literal search over an explicit stored selection."""
from dataclasses import dataclass
from pathlib import Path
import re
from uuid import UUID

from sqlalchemy import text

from packages.contracts.investigation.evidence_tools import parse_tool_arguments
from packages.contracts.investigation.exact_search import (
    ExactSearchError, MAX_ITEMS, MAX_ITEM_BYTES, MAX_TOTAL_BYTES, MAX_QUERY_BYTES,
    Snapshot, SuppliedEvidence, search,
)
from services.api.evidence_access import bind_read_range
from services.api.streams import PrincipalContext


# One statement snapshot admits the entire explicitly requested selection. The
# authority gate survives an authorized empty selection, unlike a missing grant.
SELECTION_SQL = """SELECT gate.id AS case_id, a.id AS association_id,
    a.revision, a.publication_status, b.sha256, b.bytes
    FROM (SELECT c.id FROM cases c JOIN case_grants g ON g.case_id=c.id
        JOIN principals p ON p.id=g.principal_id
        WHERE c.id=:case AND p.id=:principal AND p.token_hash=:token) gate
    LEFT JOIN LATERAL (
        SELECT id, revision, publication_status, artifact_id
        FROM artifact_associations WHERE case_id=gate.id
            AND id=ANY(CAST(:selected AS uuid[])) AND publication_status='committed'
        ORDER BY id LIMIT :take) a ON TRUE
    LEFT JOIN artifacts b ON b.id=a.artifact_id ORDER BY a.id"""
_COLUMNS = frozenset({"case_id", "association_id", "revision", "publication_status", "sha256", "bytes"})
_MESSAGES = {
    "invalid_context": "Supply a trusted case and bounded explicit evidence selection.",
    "invalid_arguments": "Supply supported bounded literal search arguments.",
    "forbidden": "Current evidence search authority is unavailable.",
    "selection_unavailable": "The complete selected evidence is unavailable or unsupported.",
    "stale_selection": "The selected evidence changed during this search.",
    "reader_failed": "Verified selected evidence bytes are unavailable.",
    "stale_cursor": "The cursor does not belong to this search snapshot.",
    "match_limit": "The selected search exceeds the supported match bound.",
}


class InvestigatorSearchError(ValueError):
    def __init__(self, code):
        self.code = code
        super().__init__(_MESSAGES[code])


def _uuid(value):
    if type(value) is not UUID or type(value.int) is not int or value.int == 0:
        raise ValueError()
    return UUID(int=value.int)


@dataclass(frozen=True)
class _Selected:
    association: UUID
    revision: int
    digest: str
    size: int


def bind_exact_evidence_search(engine, artifact_root, principal, case_id, association_ids):
    """Return (query, *, limit=25, cursor=None) -> existing SearchPage.

    Caller supplies an isolated engine and trusted fixed scope. This adapter owns
    only its short per-observation connections, never creates/disposes the engine
    or changes isolation. Calls must use READ COMMITTED and caller-set timeouts.
    No files are opened here: the unchanged bound reader owns verified reads.
    """
    invalid = False
    try:
        if type(principal) is not PrincipalContext:
            raise ValueError()
        values = vars(principal).copy()
        fixed_principal, fixed_case = _uuid(values["principal_id"]), _uuid(case_id)
        token = values["token_digest"]
        if (type(token) is not str or re.fullmatch(r"[0-9a-f]{64}", token) is None
                or type(association_ids) is not tuple or len(association_ids) > MAX_ITEMS
                or not isinstance(artifact_root, Path) or not artifact_root.is_absolute()
                or not callable(engine.connect)):
            raise ValueError()
        selected = tuple(sorted(_uuid(value) for value in association_ids))
        if len(set(selected)) != len(selected):
            raise ValueError()
        root = Path(str(artifact_root))
    except Exception:
        invalid = True
    if invalid:
        raise InvestigatorSearchError("invalid_context")
    reader = bind_read_range(engine, root, fixed_principal, fixed_case)
    scope = {"principal": fixed_principal, "token": token, "case": fixed_case,
             "selected": selected, "take": max(1, len(selected))}

    def observe():
        rows = None
        failed = False
        try:
            with engine.connect() as conn:
                if conn.closed is not False or conn.invalidated is not False:
                    raise ValueError()
                if conn.get_isolation_level() != "READ COMMITTED":
                    raise ValueError()
                if conn.closed is not False or conn.invalidated is not False:
                    raise ValueError()
                result = conn.execute(text(SELECTION_SQL), {**scope, "selected": list(selected)})
                try:
                    rows = tuple(result.mappings().fetchmany(scope["take"] + 1))
                finally:
                    result.close()
        except Exception:
            failed = True
        if failed or not rows:
            raise InvestigatorSearchError("forbidden")
        malformed = False
        try:
            records = tuple(dict(row) for row in rows)
            if any(set(row) != _COLUMNS or _uuid(row["case_id"]) != fixed_case for row in records):
                raise ValueError()
            if not selected:
                if len(records) != 1 or any(records[0][key] is not None for key in _COLUMNS - {"case_id"}):
                    raise ValueError()
                return ()
            if len(records) != len(selected):
                raise ValueError()
            metadata = []
            for row in records:
                identifier = _uuid(row["association_id"])
                revision, digest, size = row["revision"], row["sha256"], row["bytes"]
                if (row["publication_status"] != "committed" or type(revision) is not int
                        or not 1 <= revision <= 2**63 - 1 or type(digest) is not str
                        or re.fullmatch(r"[0-9a-f]{64}", digest) is None
                        or type(size) is not int or not 1 <= size <= MAX_ITEM_BYTES):
                    raise ValueError()
                metadata.append(_Selected(identifier, revision, digest, size))
            if tuple(item.association for item in metadata) != selected or sum(item.size for item in metadata) > MAX_TOTAL_BYTES:
                raise ValueError()
        except Exception:
            malformed = True
        if malformed:
            raise InvestigatorSearchError("selection_unavailable")
        return tuple(metadata)

    def execute(query, *, limit=25, cursor=None):
        invalid_arguments = False
        try:
            arguments = {"query": query, "limit": limit}
            if cursor is not None:
                arguments["cursor"] = cursor
            parsed = parse_tool_arguments("search_case", arguments)
            if len(parsed.query.encode("utf-8")) > MAX_QUERY_BYTES:
                raise ValueError()
        except Exception:
            invalid_arguments = True
        if invalid_arguments:
            raise InvestigatorSearchError("invalid_arguments")
        original = observe()
        items = []
        code = None
        page = None
        for index, item in enumerate(original):
            if index and observe() != original:
                raise InvestigatorSearchError("stale_selection")
            unavailable = False
            try:
                raw = reader(item.association, item.digest, 0, item.size)
                value = SuppliedEvidence(str(fixed_case), str(item.association), item.revision,
                                         item.digest, item.size, raw)
            except Exception:
                unavailable = True
            if unavailable:
                code = "reader_failed"
                break
            items.append(value)
        if code is None:
            try:
                page = search(Snapshot(str(fixed_case), tuple(items)), parsed.query, limit=parsed.limit, cursor=cursor)
            except ExactSearchError as error:
                code = str(error) if str(error) in {"stale_cursor", "match_limit"} else "invalid_arguments"
        # Both successful metadata and safe content-derived errors are outcomes.
        # Neither may escape after authority or the admitted selection changes.
        if observe() != original:
            raise InvestigatorSearchError("stale_selection")
        if code is not None:
            raise InvestigatorSearchError(code)
        return page

    return execute

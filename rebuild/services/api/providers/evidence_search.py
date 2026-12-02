"""Candidate-only metadata boundary over an explicitly bound exact-search port.

No defaults acquire authority, read bytes, or admit evidence to an answer. The
trusted caller must bind both callbacks to the same current principal and case.
"""
import base64
from dataclasses import asdict, dataclass
import hashlib
import json
import re
from uuid import NAMESPACE_URL, UUID, uuid5

from packages.contracts.investigation.evidence_tools import parse_tool_arguments
from packages.contracts.investigation.exact_search import (
    MAX_ITEMS, MAX_ITEM_BYTES, MAX_TOTAL_BYTES, MAX_MATCHES, MAX_QUERY_BYTES,
    Match, SearchPage,
)


MAX_OUTPUT_BYTES = 64 * 1024
_MESSAGES = {
    "invalid_context": "Supply a trusted fixed evidence search selection.",
    "invalid_arguments": "Invalid evidence search arguments.",
    "forbidden": "Evidence search access denied.",
    "search_failed": "Selected evidence search unavailable.",
    "invalid_page": "Invalid evidence search metadata page.",
}


class EvidenceSearchError(ValueError):
    def __init__(self, code):
        self.code = code if code in _MESSAGES else "invalid_page"
        super().__init__(_MESSAGES[self.code])


@dataclass(frozen=True)
class SelectedEvidence:
    association_id: UUID
    revision: int
    sha256: str
    declared_bytes: int


@dataclass(frozen=True)
class SearchCandidates:
    case_id: str
    snapshot_identity: str
    query_fingerprint: str
    matches: tuple[Match, ...]
    total_matches: int
    has_more: bool
    next_cursor: str | None
    schema_version: int = 1
    coverage: str = "supplied_snapshot_only"
    candidate_only: bool = True

    def canonical_json(self):
        return _json(asdict(self))


def _json(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=True, separators=(",", ":"), allow_nan=False)


def _digest(value):
    return hashlib.sha256(_json(value).encode("ascii")).hexdigest()


def _id(value):
    if type(value) is not UUID or type(value.int) is not int or value.int == 0:
        raise ValueError()
    return UUID(int=value.int)


def _hash(value):
    if type(value) is not str or re.fullmatch("[0-9a-f]{64}", value) is None:
        raise ValueError()
    return value


def _cursor(value, identity):
    if type(value) is not str or len(value) != 68 or not value.isascii():
        raise ValueError()
    raw = base64.b64decode(value.encode("ascii"), altchars=b"-_", validate=True)
    if (len(raw) != 49 or raw[0] != 1 or raw[1:33] != bytes.fromhex(identity)
            or base64.urlsafe_b64encode(raw).decode("ascii") != value):
        raise ValueError()
    return str(_id(UUID(bytes=raw[33:49])))


def bind_evidence_search(case_id, selection, *, authorize, search_selected):
    """Return (closed search_case dict) -> detached SearchCandidates.

    selection is a trusted tuple of SelectedEvidence metadata, not model input.
    search_selected is the shipped authorized exact-search callable already bound
    to precisely this case/selection; its signature is (query, *, limit, cursor).
    authorize must freshly check current caller authority, returning exactly True.
    Metadata consistency checks cannot prove the callback's provenance or a grant.
    """
    try:
        fixed_case = _id(case_id)
        if (type(selection) is not tuple or len(selection) > MAX_ITEMS
                or not callable(authorize) or not callable(search_selected)):
            raise ValueError()
        selected = []
        for item in selection:
            if type(item) is not SelectedEvidence:
                raise ValueError()
            values = vars(item).copy()
            identifier = _id(values["association_id"])
            revision, size = values["revision"], values["declared_bytes"]
            if (type(revision) is not int or not 1 <= revision <= 2**63 - 1
                    or type(size) is not int or not 1 <= size <= MAX_ITEM_BYTES):
                raise ValueError()
            selected.append(SelectedEvidence(identifier, revision, _hash(values["sha256"]), size))
        selected.sort(key=lambda item: str(item.association_id))
        by_id = {str(item.association_id): item for item in selected}
        if len(by_id) != len(selected) or sum(item.declared_bytes for item in selected) > MAX_TOTAL_BYTES:
            raise ValueError()
        snapshot = _digest(["supplied-evidence-search-snapshot-v1", str(fixed_case),
            [[str(x.association_id), x.revision, x.sha256, x.declared_bytes] for x in selected]])
    except Exception:
        raise EvidenceSearchError("invalid_context") from None

    def authority():
        try:
            if authorize() is True:
                return
        except Exception:
            pass
        raise EvidenceSearchError("forbidden") from None

    def execute(arguments):
        try:
            args = parse_tool_arguments("search_case", arguments)
            query_bytes = len(args.query.encode("utf-8"))
            if query_bytes > MAX_QUERY_BYTES:
                raise ValueError()
            fingerprint = _digest(["utf8-literal-overlapping-v1", args.query])
            cursor_identity = _digest([snapshot, fingerprint])
            anchor = _cursor(args.cursor, cursor_identity) if args.cursor is not None else None
        except Exception:
            raise EvidenceSearchError("invalid_arguments") from None
        authority()
        try:
            page = search_selected(args.query, limit=args.limit, cursor=args.cursor)
        except Exception:
            authority()
            raise EvidenceSearchError("search_failed") from None
        try:
            if type(page) is not SearchPage:
                raise ValueError()
            values = vars(page).copy()
            rows = values["matches"]
            total, more, cursor = values["total_matches"], values["has_more"], values["next_cursor"]
            if (type(values["case_id"]) is not str or values["case_id"] != str(fixed_case)
                    or type(values["snapshot_identity"]) is not str or values["snapshot_identity"] != snapshot
                    or type(values["query_fingerprint"]) is not str or values["query_fingerprint"] != fingerprint
                    or type(values["schema_version"]) is not int or values["schema_version"] != 1
                    or type(values["coverage"]) is not str or values["coverage"] != "supplied_snapshot_only"
                    or type(rows) is not tuple or len(rows) > args.limit
                    or type(total) is not int or not 0 <= total <= MAX_MATCHES
                    or type(more) is not bool or total < len(rows) + int(more)
                    or (not rows and (more or cursor is not None))
                    or (more and len(rows) != args.limit) or (not more and cursor is not None)
                    or (anchor is None and not more and total != len(rows))):
                raise ValueError()
            matches, keys, identifiers = [], [], set()
            for row in rows:
                if type(row) is not Match:
                    raise ValueError()
                fields = vars(row).copy()
                association = fields["association_id"]
                if type(association) is not str or association not in by_id:
                    raise ValueError()
                item = by_id[association]
                revision, digest = fields["revision"], fields["sha256"]
                start, end, location = fields["start"], fields["end"], fields["location_id"]
                if (type(revision) is not int or revision != item.revision
                        or type(digest) is not str or digest != item.sha256
                        or type(start) is not int or type(end) is not int
                        or not 0 <= start < end <= item.declared_bytes or end - start != query_bytes):
                    raise ValueError()
                expected_location = str(uuid5(NAMESPACE_URL, _json(["exact-search-location-v1",
                    str(fixed_case), association, revision, digest, start, end])))
                if (type(location) is not str or location != expected_location
                        or location in identifiers or location == anchor):
                    raise ValueError()
                identifiers.add(location)
                keys.append((association, start, end))
                matches.append(Match(association, revision, digest, start, end, location))
            if keys != sorted(keys):
                raise ValueError()
            if more and (_cursor(cursor, cursor_identity) != matches[-1].location_id or cursor == args.cursor):
                raise ValueError()
            result = SearchCandidates(str(fixed_case), snapshot, fingerprint, tuple(matches), total, more, cursor)
            if len(result.canonical_json().encode("ascii")) > MAX_OUTPUT_BYTES:
                raise ValueError()
        except Exception:
            authority()
            raise EvidenceSearchError("invalid_page") from None
        authority()
        return result

    return execute

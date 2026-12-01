"""Bounded passive literal search over supplied, whole verified UTF-8 bytes."""
import base64
from dataclasses import asdict, dataclass, field
import hashlib
import json
from uuid import NAMESPACE_URL, UUID, uuid5

from packages.contracts.evidence.models import Location
from packages.contracts.investigation.evidence_tools import InvalidToolArguments, parse_tool_arguments


MAX_ITEMS = 32
MAX_ITEM_BYTES = 128 * 1024
MAX_TOTAL_BYTES = 1024 * 1024
MAX_MATCHES = 1000
MAX_QUERY_BYTES = 256
MAX_PAGE = 100


class ExactSearchError(ValueError):
    """Fixed refusals; no supplied identifiers, bytes, excerpts or parser text."""


def _uuid(value):
    invalid = type(value) is not str or len(value) != 36
    if not invalid:
        try:
            parsed = UUID(value)
            invalid = str(parsed) != value or parsed.int == 0
        except ValueError:
            invalid = True
    if invalid:
        raise ExactSearchError('invalid_identity')


def _json(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=True, separators=(',', ':'), allow_nan=False)


def _digest(value):
    return hashlib.sha256(_json(value).encode('ascii')).hexdigest()


def _text(value):
    # Whole strict UTF-8 text, not arbitrary binary or an implicit decoder fallback.
    if any((ord(c) < 32 and c not in '\t\r\n') or 0xD800 <= ord(c) <= 0xDFFF for c in value):
        raise ExactSearchError('unsupported_text')


@dataclass(frozen=True)
class SuppliedEvidence:
    case_id: str
    association_id: str
    revision: int
    sha256: str
    declared_bytes: int
    original_bytes: bytes = field(repr=False)

    def __post_init__(self):
        _uuid(self.case_id)
        _uuid(self.association_id)
        if type(self.revision) is not int or not 1 <= self.revision <= 2**63 - 1:
            raise ExactSearchError('invalid_revision')
        if (type(self.sha256) is not str or len(self.sha256) != 64
                or any(c not in '0123456789abcdef' for c in self.sha256)):
            raise ExactSearchError('invalid_hash')
        if type(self.original_bytes) is not bytes:
            raise ExactSearchError('invalid_bytes')
        if type(self.declared_bytes) is not int or not 0 <= self.declared_bytes <= MAX_ITEM_BYTES:
            raise ExactSearchError('size_limit')
        if len(self.original_bytes) != self.declared_bytes:
            raise ExactSearchError('size_mismatch')
        if hashlib.sha256(self.original_bytes).hexdigest() != self.sha256:
            raise ExactSearchError('hash_mismatch')
        failed = False
        try:
            decoded = self.original_bytes.decode('utf-8', errors='strict')
        except UnicodeError:
            failed = True
        if failed:
            raise ExactSearchError('invalid_utf8')
        _text(decoded)


@dataclass(frozen=True)
class Snapshot:
    case_id: str
    items: tuple[SuppliedEvidence, ...]

    def __post_init__(self):
        _uuid(self.case_id)
        if type(self.items) is not tuple or len(self.items) > MAX_ITEMS or any(type(x) is not SuppliedEvidence for x in self.items):
            raise ExactSearchError('invalid_snapshot')
        if any(item.case_id != self.case_id for item in self.items):
            raise ExactSearchError('foreign_case')
        if len({item.association_id for item in self.items}) != len(self.items):
            raise ExactSearchError('duplicate_association')
        if sum(item.declared_bytes for item in self.items) > MAX_TOTAL_BYTES:
            raise ExactSearchError('aggregate_size_limit')

    @property
    def identity(self):
        return _digest(['supplied-evidence-search-snapshot-v1', self.case_id,
                        [[x.association_id, x.revision, x.sha256, x.declared_bytes]
                         for x in sorted(self.items, key=lambda item: item.association_id)]])


@dataclass(frozen=True)
class Match:
    association_id: str
    revision: int
    sha256: str
    start: int
    end: int
    location_id: str


@dataclass(frozen=True)
class SearchPage:
    case_id: str
    snapshot_identity: str
    query_fingerprint: str
    matches: tuple[Match, ...]
    total_matches: int
    has_more: bool
    next_cursor: str | None
    schema_version: int = 1
    coverage: str = 'supplied_snapshot_only'

    def canonical_json(self):
        return _json(asdict(self))


def _cursor(value, context):
    if type(value) is not str or len(value) != 68 or not value.isascii():
        raise ExactSearchError('stale_cursor')
    failed = False
    try:
        raw = base64.b64decode(value.encode('ascii'), altchars=b'-_', validate=True)
        failed = (base64.urlsafe_b64encode(raw).decode('ascii') != value
                  or len(raw) != 49 or raw[0] != 1
                  or raw[1:33] != bytes.fromhex(context))
    except (ValueError, TypeError, RecursionError, UnicodeError):
        failed = True
    if failed:
        raise ExactSearchError('stale_cursor')
    return str(UUID(bytes=raw[33:49]))


def search(snapshot, query, *, limit=25, cursor=None):
    """Exact case-sensitive literal bytes; overlapping matches are included.

    Supplied metadata consistency is not a publication/grant/deletion authority.
    Cursors are validated navigation hints, never signed access capabilities.
    """
    if type(snapshot) is not Snapshot:
        raise ExactSearchError('invalid_snapshot')
    failed = False
    try:
        arguments = parse_tool_arguments('search_case', {'query': query, 'limit': limit})
    except InvalidToolArguments:
        failed = True
    if failed:
        raise ExactSearchError('invalid_search_arguments')
    if cursor is not None:
        failed = False
        try:
            arguments = parse_tool_arguments('search_case', {'query': query, 'limit': limit, 'cursor': cursor})
        except InvalidToolArguments:
            failed = True
        if failed:
            raise ExactSearchError('stale_cursor')
    query, limit = arguments.query, arguments.limit
    needle = query.encode('utf-8')
    if len(needle) > MAX_QUERY_BYTES:
        raise ExactSearchError('invalid_query')
    if type(limit) is not int or not 1 <= limit <= MAX_PAGE:
        raise ExactSearchError('invalid_page_limit')
    query_fingerprint = _digest(['utf8-literal-overlapping-v1', query])
    context = _digest([snapshot.identity, query_fingerprint])
    anchor = _cursor(cursor, context) if cursor is not None else None
    matches = []
    for item in sorted(snapshot.items, key=lambda value: value.association_id):
        start = item.original_bytes.find(needle)
        while start != -1:
            if len(matches) >= MAX_MATCHES:
                raise ExactSearchError('match_limit')  # Never masquerade as complete.
            end = start + len(needle)
            location_id = uuid5(NAMESPACE_URL, _json(['exact-search-location-v1', snapshot.case_id,
                                item.association_id, item.revision, item.sha256, start, end]))
            Location(id=location_id, association_id=UUID(item.association_id), sha256=item.sha256,
                     kind='bytes', start=start, end=end, encoding=None)
            matches.append(Match(item.association_id, item.revision, item.sha256, start, end, str(location_id)))
            start = item.original_bytes.find(needle, start + 1)
    offset = 0
    if anchor is not None:
        positions = [index for index, match in enumerate(matches) if match.location_id == anchor]
        if not positions:
            raise ExactSearchError('stale_cursor')
        offset = positions[0] + 1
    selected = tuple(matches[offset:offset + limit])
    has_more = offset + len(selected) < len(matches)
    next_cursor = (base64.urlsafe_b64encode(b'\x01' + bytes.fromhex(context)
                   + UUID(selected[-1].location_id).bytes).decode('ascii') if has_more else None)
    return SearchPage(snapshot.case_id, snapshot.identity, query_fingerprint,
                      selected, len(matches), has_more, next_cursor)

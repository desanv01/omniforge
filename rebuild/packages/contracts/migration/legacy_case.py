"""Pure, incomplete case projection of one bounded supplied Go DTO export."""
from dataclasses import dataclass
from datetime import datetime
import hashlib
import json
import re
from uuid import NAMESPACE_URL, UUID, uuid5

from packages.contracts.evidence.capture import parse_capture
from packages.contracts.evidence.models import Provenance
from packages.contracts.migration.reconcile import SourceIdentity


MAX_EXPORT_BYTES = 256 * 1024
MAPPING_VERSION = "legacy-defensive-case-projection-v1"
MAPPED_FIELDS = frozenset({"id", "title", "question", "created_at"})
UNASSESSED_STATE = ("finding_links", "grants", "credentials", "runs", "supplemental_legacy_state")
MESSAGES = {
    "invalid_export": "Supply one bounded UTF-8 legacy case JSON object.",
    "invalid_identity": "Supply matching canonical positive legacy case identifiers.",
    "invalid_time": "Supply matching supported RFC3339 creation timestamps.",
    "invalid_case": "Supply a bounded legacy case title and research question.",
}


class LegacyCaseError(ValueError):
    def __init__(self, code):
        self.code = code
        super().__init__(MESSAGES[code])


@dataclass(frozen=True, slots=True)
class CaseCandidate:
    id: UUID
    title: str
    objective: str
    created_at: datetime


@dataclass(frozen=True, slots=True)
class LegacyCaseProjection:
    source: SourceIdentity
    candidate: CaseCandidate
    original_bytes: bytes
    original_sha256: str
    created_at_original: str
    supplied_created_at_original: str
    unmapped_fields: tuple[str, ...]
    unassessed_state: tuple[str, ...] = UNASSESSED_STATE
    mapping_version: str = MAPPING_VERSION
    disposition: str = "candidate_requires_archival_and_mapping"
    complete: bool = False


def _pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise LegacyCaseError("invalid_export")
        result[key] = value
    return result


def _integer(text):
    if len(text) > 20:
        raise LegacyCaseError("invalid_export")
    value = int(text)
    if not -(1 << 63) <= value < (1 << 63):
        raise LegacyCaseError("invalid_export")
    return value


def _constant(_text):
    raise LegacyCaseError("invalid_export")


def _shape(value, depth, budget):
    budget[0] += 1
    if depth > 16 or budget[0] > 4096:
        raise LegacyCaseError("invalid_export")
    if isinstance(value, str):
        if len(value) > 65536 or any(0xD800 <= ord(char) <= 0xDFFF for char in value):
            raise LegacyCaseError("invalid_export")
    elif isinstance(value, dict):
        if len(value) > 128:
            raise LegacyCaseError("invalid_export")
        for key, item in value.items():
            if len(key) > 100:
                raise LegacyCaseError("invalid_export")
            _shape(key, depth + 1, budget)
            _shape(item, depth + 1, budget)
    elif isinstance(value, list):
        for item in value:
            _shape(item, depth + 1, budget)
    elif isinstance(value, float):
        # JSON numeric overflow (for example 1e999) must refuse as well.
        import math
        if not math.isfinite(value):
            raise LegacyCaseError("invalid_export")


def _identifier(value):
    if (type(value) is not str or not re.fullmatch(r"[1-9][0-9]{0,18}", value, re.ASCII)
            or int(value) > (1 << 63) - 1):
        raise LegacyCaseError("invalid_identity")
    return value


def _time(value):
    if type(value) is not str or len(value) > 32:
        raise LegacyCaseError("invalid_time")
    try:
        return parse_capture(value)["captured_at"]
    except (ValueError, TypeError, OverflowError):
        raise LegacyCaseError("invalid_time") from None


def project_legacy_case(original_bytes, *, source_system, source_id, created_at):
    """Project a supplied exported DefensiveCase DTO against supplied row identity.

    The caller retains this result's exact original_bytes for a later durable
    archive. This function performs no persistence or migration ledger conversion.
    """
    if type(original_bytes) is not bytes or not 1 <= len(original_bytes) <= MAX_EXPORT_BYTES:
        raise LegacyCaseError("invalid_export")
    try:
        payload = json.loads(original_bytes.decode("utf-8"), object_pairs_hook=_pairs,
                             parse_int=_integer, parse_constant=_constant)
        _shape(payload, 0, [0])
    except (UnicodeError, ValueError, RecursionError):
        raise LegacyCaseError("invalid_export") from None
    if type(payload) is not dict or not MAPPED_FIELDS <= payload.keys():
        raise LegacyCaseError("invalid_export")
    source_id = _identifier(source_id)
    if _identifier(payload["id"]) != source_id:
        raise LegacyCaseError("invalid_identity")
    if (type(source_system) is not str or not 1 <= len(source_system) <= 100
            or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:-]*", source_system, re.ASCII)):
        raise LegacyCaseError("invalid_identity")
    source = SourceIdentity.from_provenance(Provenance(
        source_system=source_system, source_entity="defensive_cases", source_id=source_id,
        migration_version=MAPPING_VERSION,
    ))
    timestamp = _time(payload["created_at"])
    if timestamp != _time(created_at):
        raise LegacyCaseError("invalid_time")
    title, objective = payload["title"], payload["question"]
    if (type(title) is not str or not 1 <= len(title) <= 200 or not title.strip()
            or type(objective) is not str or len(objective) > 4000):
        raise LegacyCaseError("invalid_case")
    identity = json.dumps([MAPPING_VERSION, source.source_system, source.source_entity,
                           source.source_id], ensure_ascii=True, separators=(",", ":"))
    candidate = CaseCandidate(uuid5(NAMESPACE_URL, identity), title, objective, timestamp)
    return LegacyCaseProjection(
        source, candidate, original_bytes, hashlib.sha256(original_bytes).hexdigest(),
        payload["created_at"], created_at, tuple(sorted(payload.keys() - MAPPED_FIELDS)),
    )

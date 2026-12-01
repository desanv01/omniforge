"""Resolve exactly one registered supplied coverage range into hash metadata."""
from dataclasses import asdict, dataclass
import hashlib
import json

from packages.contracts.source import coverage, snapshot as source


MAX_METADATA_BYTES = 2048
MESSAGES = {
    "invalid_context": "Supply independent canonical expected snapshot and coverage digests.",
    "invalid_locator": "Supply one bounded closed exact member byte-range locator.",
    "invalid_snapshot": "Supply valid original bounded source snapshot input.",
    "stale_snapshot": "The supplied bytes do not match the expected source snapshot.",
    "invalid_coverage": "Supply valid method and rows bound to the admitted source snapshot.",
    "stale_coverage": "The supplied coverage declarations do not match the expected ledger.",
    "unregistered_range": "Select one exact registered reference on a matching processed member.",
    "metadata_limit": "The selected range receipt exceeds its fixed metadata limit.",
}


class CoverageLocationError(ValueError):
    def __init__(self, code):
        self.code = code
        super().__init__(MESSAGES[code])


@dataclass(frozen=True, slots=True)
class RangeLocator:
    path: str
    member_sha256: str
    member_bytes: int
    start: int
    end: int


@dataclass(frozen=True, slots=True)
class CoveredRangeReceipt:
    snapshot_sha256: str
    coverage_sha256: str
    path: str
    member_sha256: str
    member_bytes: int
    start: int
    end: int
    range_sha256: str
    range_bytes: int

    def metadata(self):
        return {"schema_version": 1, "kind": "covered_source_range", **asdict(self),
                "observation": "registered_supplied_bytes_matched",
                "execution": "not_performed", "findings": "unverified",
                "authority": "not_attested", "analysis_completeness": "unverified",
                "repository_completeness": "unverified", "provenance_authenticity": "unverified"}


def _fail(code):
    raise CoverageLocationError(code) from None


def _digest(value):
    return type(value) is str and len(value) == 64 and source.HASH_PATTERN.fullmatch(value) is not None


def resolve_covered_range(snapshot_input, *, expected_snapshot_sha256, expected_coverage_sha256,
                          method, rows, locator):
    """Rebuild both declarations, then hash only the exact registered supplied slice.

    No ledger object or caller-assembled receipt is trusted as admission. Inputs
    remain caller-owned; output contains no source bodies or unrelated paths.
    """
    if not _digest(expected_snapshot_sha256) or not _digest(expected_coverage_sha256):
        _fail("invalid_context")
    if type(locator) is not RangeLocator:
        _fail("invalid_locator")
    missing_slot = False
    try:
        path, member_hash, member_size, start, end = (
            locator.path, locator.member_sha256, locator.member_bytes, locator.start, locator.end)
    except AttributeError:
        missing_slot = True
    if missing_slot:
        _fail("invalid_locator")
    if (type(path) is not str or not 1 <= len(path) <= 240 or not _digest(member_hash)
            or type(member_size) is not int or not 0 <= member_size <= source.MAX_FILE_BYTES
            or type(start) is not int or type(end) is not int or not 0 <= start < end <= member_size):
        _fail("invalid_locator")
    locator = RangeLocator(path, member_hash, member_size, start, end)
    error_code = None
    try:
        admitted = source.build_source_snapshot(snapshot_input)
    except Exception:
        error_code = "invalid_snapshot"
    if error_code is not None:
        _fail(error_code)
    if admitted.snapshot_sha256 != expected_snapshot_sha256:
        _fail("stale_snapshot")
    try:
        ledger = coverage.build_coverage(admitted, expected_snapshot_sha256=expected_snapshot_sha256,
                                         method=method, rows=rows)
    except Exception:
        error_code = "invalid_coverage"
    if error_code is not None:
        _fail(error_code)
    if ledger.coverage_sha256 != expected_coverage_sha256:
        _fail("stale_coverage")
    row = next((row for row in ledger.rows if row.path == locator.path), None)
    if (row is None or row.status != "processed" or row.member_sha256 != locator.member_sha256
            or row.member_bytes != locator.member_bytes
            or not any(ref.snapshot_sha256 == expected_snapshot_sha256 and ref.path == locator.path
                       and ref.member_sha256 == locator.member_sha256 and ref.member_bytes == locator.member_bytes
                       and ref.start == locator.start and ref.end == locator.end for ref in row.references)):
        _fail("unregistered_range")
    content = admitted.content_for(locator.path)
    digest = hashlib.sha256(memoryview(content)[locator.start:locator.end]).hexdigest()
    result = CoveredRangeReceipt(admitted.snapshot_sha256, ledger.coverage_sha256, locator.path,
        locator.member_sha256, locator.member_bytes, locator.start, locator.end, digest, locator.end - locator.start)
    encoded = json.dumps(result.metadata(), sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")
    if len(encoded) > MAX_METADATA_BYTES:
        _fail("metadata_limit")
    return result

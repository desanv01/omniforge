"""Compose passive Python navigation and supplied coverage without source bodies."""
from dataclasses import dataclass
import json

from packages.contracts.source import coverage, python_structure as structure, snapshot as source


MAX_METADATA_BYTES = coverage.MAX_METADATA_BYTES
METHOD_ID = "stdlib-python-structure"


@dataclass(frozen=True, slots=True)
class PythonStructureCoverage:
    ledger: coverage.SourceCoverage
    outcome: str
    parser_version: str
    declaration_count: int
    distinct_span_count: int

    def metadata(self):
        return {"schema_version": 1, "kind": "python_structure_coverage",
                "outcome": self.outcome, "grammar": structure.GRAMMAR,
                "parser_version": self.parser_version, "declaration_count": self.declaration_count,
                "distinct_span_count": self.distinct_span_count,
                "registration": "all_distinct_spans_or_none", "ledger": self.ledger.metadata(),
                "scope": "initial_python_structural_slice", "execution": "not_performed",
                "module_resolution": "not_performed", "parser_completeness": "unverified",
                "analysis_completeness": "unverified", "findings": "unverified"}


def _call(function, error_type, messages, fallback):
    """Re-raise only a fresh known fixed error after the dependency handler ends."""
    code = None
    try:
        result = function()
    except Exception as failure:
        code = fallback
        if type(failure) is error_type:
            metadata = failure.__dict__
            # Even an exact exception can carry a replacement dict subclass or
            # keys whose colliding hash/equality executes code during lookup.
            # Check plain bounded storage and every key before any lookup.
            if (type(metadata) is dict and len(metadata) <= 16
                    and all(type(key) is str and len(key) <= 100 for key in metadata)):
                supplied_code = metadata.get("code")
                if type(supplied_code) is str and len(supplied_code) <= 40 and supplied_code in messages:
                    code = supplied_code
    if code is not None:
        raise error_type(code) from None
    return result


def build_python_structure_coverage(snapshot_input, *, expected_snapshot_sha256,
                                    path, member_sha256, member_bytes):
    """Return one member's passive span coverage; other members stay unreported.

    Reconstruct a private builder input from the first admitted immutable snapshot,
    so structure and coverage observe the same captured bytes/provenance even if
    the caller later mutates its original mutable provenance DTO. AST locations
    sharing an interval register one reference. Overflow never registers a prefix.
    """
    admitted = _call(lambda: source.build_source_snapshot(snapshot_input),
                     structure.PythonStructureError, structure.MESSAGES, "invalid_snapshot")
    replay = source.SourceTreeRequest(admitted.provenance.to_model(), tuple(source.SourceFileInput(
        member.path, admitted.content_for(member.path), member.sha256, member.bytes,
        kind=member.kind, executable=member.executable) for member in admitted.files),
        captured_at_original=admitted.capture.captured_at_original, enumeration=admitted.enumeration)
    navigation = _call(lambda: structure.locate_python_structure(replay,
        expected_snapshot_sha256=expected_snapshot_sha256, path=path,
        member_sha256=member_sha256, member_bytes=member_bytes),
        structure.PythonStructureError, structure.MESSAGES, "structure_limit")
    spans = tuple(sorted({(item.start, item.end) for item in navigation.locations}))
    overflow = len(spans) > coverage.MAX_REFERENCES_PER_ROW or len(spans) > coverage.MAX_REFERENCES
    outcome = "span_overflow" if overflow else ("registered_spans" if spans else "no_spans")
    references = () if overflow else tuple(coverage.ByteReference(navigation.snapshot_sha256,
        navigation.path, navigation.member_sha256, navigation.member_bytes, start, end) for start, end in spans)
    row = coverage.CoverageRow(navigation.snapshot_sha256, navigation.path, navigation.member_sha256,
        navigation.member_bytes, "skipped" if overflow else "processed",
        "method_limit" if overflow else "declared_processed", references)
    method = coverage.PassiveMethod(METHOD_ID, "v1-python-" + navigation.parser_version)
    ledger = _call(lambda: coverage.build_coverage(admitted,
        expected_snapshot_sha256=navigation.snapshot_sha256, method=method, rows=(row,)),
        coverage.SourceCoverageError, coverage.MESSAGES, "invalid_rows")
    result = PythonStructureCoverage(ledger, outcome, navigation.parser_version,
                                     len(navigation.locations), len(spans))
    encoded = json.dumps(result.metadata(), sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")
    if len(encoded) > MAX_METADATA_BYTES:
        raise coverage.SourceCoverageError("metadata_limit") from None
    return result

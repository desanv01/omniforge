"""Passive Python 3.11 wildcard-import review for one verified source member."""

from dataclasses import asdict, dataclass
from hashlib import sha256
from io import StringIO
import json
import sys
import tokenize
from typing import Literal
from uuid import UUID, uuid5

from packages.contracts.findings import identity as findings
from packages.contracts.source import coverage, python_structure, snapshot as source


RULESET_VERSION = "v1"
RULE_ID = "python-wildcard-import"
ENGINE_ID = "stdlib-python-structure-tokenize"
MESSAGE = "Review this wildcard import. Explicit imports make dependencies easier to identify."
RULESET_SHA256 = sha256(json.dumps({
    "schema": "passive-python-source-ruleset-v1", "version": RULESET_VERSION,
    "engine": ENGINE_ID, "grammar": python_structure.GRAMMAR,
    "rule_id": RULE_ID, "predicate": "import_from_declaration_with_star_operator", "message": MESSAGE,
}, sort_keys=True, separators=(",", ":")).encode("ascii")).hexdigest()


class PythonWildcardImportScanError(ValueError):
    """Fixed refusal code without source text or supplied diagnostic context."""


@dataclass(frozen=True, slots=True)
class PythonWildcardImportScan:
    ledger: coverage.SourceCoverage
    path: str
    member_sha256: str
    member_bytes: int
    ruleset_version: str
    ruleset_sha256: str
    parser_version: str
    outcome: Literal["findings", "no_match", "unsupported", "incomplete"]
    reason: str
    scanned_range: tuple[int, int] | None
    observations: tuple[findings.Observation, ...]

    def metadata(self):
        return {"schema_version": 1, "kind": "passive_python_source_scan", "rule_id": RULE_ID,
                "engine": ENGINE_ID, "grammar": python_structure.GRAMMAR, "message": MESSAGE,
                "path": self.path, "member_sha256": self.member_sha256, "member_bytes": self.member_bytes,
                "ruleset_version": self.ruleset_version, "ruleset_sha256": self.ruleset_sha256,
                "parser_version": self.parser_version, "outcome": self.outcome, "reason": self.reason,
                "scanned_range": self.scanned_range, "ledger": self.ledger.metadata(),
                "observations": tuple(dict(asdict(item), identity=item.identity,
                                           finding_identity=item.finding.identity) for item in self.observations)}


def _fail(code):
    raise PythonWildcardImportScanError(code) from None


def _digest(value):
    return type(value) is str and source.HASH_PATTERN.fullmatch(value) is not None


def _case(case_id):
    if type(case_id) is not str or len(case_id) != 36:
        _fail("invalid_finding_scope")
    try:
        parsed = UUID(case_id)
    except ValueError:
        parsed = None
    if parsed is None or parsed.int == 0 or str(parsed) != case_id:
        _fail("invalid_finding_scope")


def _scan_spans(request, *, context, content):
    problem = None
    try:
        parsed = python_structure.locate_python_structure(request, **context)
        spans = tuple((item.start, item.end) for item in parsed.locations
                      if item.kind == "import_from" and any(
                          token.type == tokenize.OP and token.string == "*" for token in
                          tokenize.generate_tokens(StringIO(content[item.start:item.end].decode("utf-8")).readline)))
    except python_structure.PythonStructureError as error:
        problem = error.code
    except (SyntaxError, UnicodeError, tokenize.TokenError, ValueError):
        problem = "invalid_syntax"
    if problem is not None:
        return (), problem
    return spans, None


def _observations(case_id, scope_id, admitted, member, references):
    observations = []
    for ref in references:
        key = f"{ref.start}:{ref.end}"
        subject_id = str(uuid5(member.id, RULE_ID + ":" + key))
        location_id = uuid5(member.id, RULESET_SHA256 + ":" + key)
        observations.append({"case_id": case_id, "scope_id": scope_id,
                             "detector_id": RULE_ID + ":" + RULESET_SHA256, "subject_id": subject_id,
                             "observed_revision": admitted.snapshot_sha256, "status": "suspected",
                             "evidence": ({"id": str(location_id), "association_id": str(member.id),
                                           "sha256": member.sha256, "kind": "bytes", "start": ref.start,
                                           "end": ref.end, "encoding": None},)})
    grouped = findings.group_observations(tuple(observations))
    return tuple(sorted((item for group in grouped.findings for item in group.observations),
                        key=lambda item: item.evidence[0].start))


def scan_python_wildcard_imports(
    snapshot_input: source.SourceTreeRequest, *, expected_snapshot_sha256: str, path: str,
    member_sha256: str, member_bytes: int, ruleset_version: str, expected_ruleset_sha256: str,
    case_id: str, scope_id: str,
) -> PythonWildcardImportScan:
    """Evaluate one closed review rule over an exact verified supplied member."""
    if type(ruleset_version) is not str or ruleset_version != RULESET_VERSION:
        _fail("unsupported_ruleset")
    if not _digest(expected_ruleset_sha256) or expected_ruleset_sha256 != RULESET_SHA256:
        _fail("ruleset_mismatch")
    _case(case_id)
    if type(scope_id) is not str or coverage.IDENTIFIER.fullmatch(scope_id) is None:
        _fail("invalid_finding_scope")
    if (not _digest(expected_snapshot_sha256) or not _digest(member_sha256)
            or type(path) is not str or not 1 <= len(path) <= 240 or type(member_bytes) is not int
            or not 0 <= member_bytes <= source.MAX_FILE_BYTES):
        _fail("invalid_member_context")
    try:
        admitted = source.build_source_snapshot(snapshot_input)
    except Exception:
        admitted = None
    if admitted is None:
        _fail("invalid_snapshot")
    if admitted.snapshot_sha256 != expected_snapshot_sha256:
        _fail("stale_snapshot")
    member = next((item for item in admitted.files if item.path == path), None)
    if member is None or member.sha256 != member_sha256 or member.bytes != member_bytes:
        _fail("invalid_member_context")

    parser_version = ".".join(map(str, sys.version_info[:3]))
    method = coverage.PassiveMethod(ENGINE_ID, RULESET_VERSION + ":" + RULESET_SHA256 + ":" + parser_version)
    spans = ()
    if not path.endswith(".py"):
        problem = "unsupported_member"
    else:
        content = admitted.content_for(path)
        replay = source.SourceTreeRequest(admitted.provenance.to_model(), tuple(source.SourceFileInput(
            item.path, admitted.content_for(item.path), item.sha256, item.bytes,
            kind=item.kind, executable=item.executable) for item in admitted.files),
            captured_at_original=admitted.capture.captured_at_original, enumeration=admitted.enumeration)
        spans, problem = _scan_spans(replay, context={"expected_snapshot_sha256": expected_snapshot_sha256,
            "path": path, "member_sha256": member_sha256, "member_bytes": member_bytes}, content=content)

    if problem is None and len(spans) > min(coverage.MAX_REFERENCES_PER_ROW, coverage.MAX_REFERENCES):
        problem = "finding_limit"
    if problem is None:
        status, ledger_reason = "processed", "declared_processed"
        outcome = "findings" if spans else "no_match"
    elif problem in {"unsupported_member", "unsupported_runtime", "unsupported_encoding"}:
        outcome, status, ledger_reason = "unsupported", "unsupported", "unsupported_member"
    elif problem in {"structure_limit", "finding_limit"}:
        outcome, status, ledger_reason = "incomplete", "skipped", "method_limit"
    else:
        outcome, status, ledger_reason = "incomplete", "failed", "analysis_failed"

    refs = tuple(coverage.ByteReference(expected_snapshot_sha256, path, member_sha256, member_bytes, start, end)
                 for start, end in spans) if problem is None else ()
    row = coverage.CoverageRow(expected_snapshot_sha256, path, member_sha256, member_bytes, status, ledger_reason, refs)
    ledger = coverage.build_coverage(admitted, expected_snapshot_sha256=expected_snapshot_sha256, method=method, rows=(row,))
    observations = _observations(case_id, scope_id, admitted, member, refs)
    return PythonWildcardImportScan(ledger, path, member_sha256, member_bytes, RULESET_VERSION, RULESET_SHA256,
                                    parser_version, outcome, problem or "rule_evaluated",
                                    (0, member_bytes) if problem is None else None, observations)

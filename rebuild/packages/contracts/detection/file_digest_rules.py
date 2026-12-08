"""Evaluate exact whole-file SHA-256 indicators on supplied evidence bytes."""

from dataclasses import asdict, dataclass
from hashlib import sha256
import json
import re
from typing import Literal


RULE_SCHEMA = "file-digest-rule-v1"
RESULT_SCHEMA = "file-digest-result-v1"
MAX_EVIDENCE_BYTES = 8 * 1024 * 1024
MAX_INDICATORS = 1000
MAX_ARTIFACT_SIZE = (1 << 64) - 1


class FileDigestRuleError(ValueError):
    """Fixed refusal code without caller data."""


def _identifier(value):
    if type(value) is not str or re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,99}", value) is None:
        raise FileDigestRuleError("invalid_identity")


def _identity(metadata):
    canonical = json.dumps(metadata, ensure_ascii=True, sort_keys=True, separators=(",", ":"))
    return sha256(canonical.encode("ascii")).hexdigest()


@dataclass(frozen=True, slots=True)
class FileDigestRule:
    rule_id: str
    version: str
    indicators: tuple[str, ...]
    algorithm: str = "sha256"
    schema: str = RULE_SCHEMA

    def __post_init__(self):
        _identifier(self.rule_id)
        _identifier(self.version)
        if type(self.algorithm) is not str or self.algorithm != "sha256":
            raise FileDigestRuleError("unsupported_algorithm")
        if type(self.schema) is not str or self.schema != RULE_SCHEMA:
            raise FileDigestRuleError("unsupported_rule_schema")
        if type(self.indicators) is not tuple or len(self.indicators) > MAX_INDICATORS:
            raise FileDigestRuleError("invalid_indicator_list")
        for indicator in self.indicators:
            if type(indicator) is not str or re.fullmatch(r"[0-9a-f]{64}", indicator) is None:
                raise FileDigestRuleError("invalid_sha256_indicator")
        if len(set(self.indicators)) != len(self.indicators):
            raise FileDigestRuleError("duplicate_indicator")
        object.__setattr__(self, "indicators", tuple(sorted(self.indicators)))

    @property
    def identity(self) -> str:
        return _identity(asdict(self))


@dataclass(frozen=True, slots=True)
class FileDigestRuleDelta:
    baseline_rule_identity: str
    candidate_rule_identity: str
    added: tuple[str, ...]
    removed: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class FileDigestResult:
    rule_id: str
    rule_version: str
    rule_identity: str
    source_id: str
    artifact_id: str
    declared_artifact_size: int | None
    range_start: int | None
    range_end: int | None
    byte_count: int | None
    evidence_sha256: str | None
    coverage: Literal["whole_supplied_artifact", "partial", "unknown"]
    outcome: Literal["match", "known_empty", "unknown"]
    matched_sha256: str | None
    schema: str = RESULT_SCHEMA

    def metadata(self):
        return asdict(self)

    @property
    def identity(self) -> str:
        return _identity(self.metadata())


def _admit_rule(rule: FileDigestRule) -> FileDigestRule:
    if type(rule) is not FileDigestRule:
        raise FileDigestRuleError("invalid_rule")
    return FileDigestRule(rule.rule_id, rule.version, rule.indicators, rule.algorithm, rule.schema)


def compare_file_digest_rules(baseline: FileDigestRule, candidate: FileDigestRule) -> FileDigestRuleDelta:
    """Compare the two supplied indicator sets for one logical rule."""
    baseline, candidate = _admit_rule(baseline), _admit_rule(candidate)
    if baseline.rule_id != candidate.rule_id:
        raise FileDigestRuleError("different_rule_ids")
    old, new = set(baseline.indicators), set(candidate.indicators)
    if baseline.version == candidate.version and old != new:
        raise FileDigestRuleError("rule_version_conflict")
    return FileDigestRuleDelta(baseline.identity, candidate.identity,
                               tuple(sorted(new - old)), tuple(sorted(old - new)))


def evaluate_file_digest_rule(
    rule: FileDigestRule, *, source_id: str, artifact_id: str, supplied_bytes: bytes | None,
    range_start: int | None, declared_artifact_size: int | None,
) -> FileDigestResult:
    """Bind and evaluate supplied bytes in the caller's asserted artifact range.

    The range is half-open. Partial bytes are hashed for provenance only. The
    caller supplies the total size and scope; this function cannot attest those.
    """
    rule = _admit_rule(rule)
    _identifier(source_id)
    _identifier(artifact_id)
    if declared_artifact_size is not None and (
        type(declared_artifact_size) is not int or not 0 <= declared_artifact_size <= MAX_ARTIFACT_SIZE
    ):
        raise FileDigestRuleError("invalid_artifact_size")
    if supplied_bytes is None:
        if range_start is not None:
            raise FileDigestRuleError("invalid_evidence_range")
        return FileDigestResult(rule.rule_id, rule.version, rule.identity, source_id, artifact_id,
                                declared_artifact_size, None, None, None, None, "unknown", "unknown", None)
    if type(supplied_bytes) is not bytes or len(supplied_bytes) > MAX_EVIDENCE_BYTES:
        raise FileDigestRuleError("invalid_evidence_bytes")
    byte_count = len(supplied_bytes)
    if type(range_start) is not int or not 0 <= range_start <= MAX_ARTIFACT_SIZE - byte_count:
        raise FileDigestRuleError("invalid_evidence_range")
    range_end = range_start + byte_count
    if declared_artifact_size is not None and range_end > declared_artifact_size:
        raise FileDigestRuleError("invalid_evidence_range")

    evidence_digest = sha256(supplied_bytes).hexdigest()
    coverage = "unknown"
    outcome = "unknown"
    match = None
    if declared_artifact_size is not None:
        coverage = "partial"
        if range_start == 0 and range_end == declared_artifact_size:
            coverage = "whole_supplied_artifact"
            if evidence_digest in rule.indicators:
                outcome, match = "match", evidence_digest
            else:
                outcome = "known_empty"
    return FileDigestResult(rule.rule_id, rule.version, rule.identity, source_id, artifact_id,
                            declared_artifact_size, range_start, range_end, byte_count, evidence_digest,
                            coverage, outcome, match)

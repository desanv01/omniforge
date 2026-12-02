"""Passive comparison of supplied finding revisions; absence is never remediation."""
from dataclasses import asdict, dataclass
import hashlib
import json
from uuid import UUID

from packages.contracts.findings import identity


MAX_OBSERVATIONS = identity.MAX_RECORDS
MAX_METADATA_BYTES = 1024 * 1024
RECORD_KEYS = frozenset(("case_id", "scope_id", "detector_id", "subject_id", "observed_revision", "status", "evidence"))
EVIDENCE_KEYS = frozenset(("id", "association_id", "sha256", "kind", "start", "end", "encoding"))
MESSAGES = {
    "invalid_context": "Supply a bounded canonical case, scope and detector retest context.",
    "invalid_revisions": "Supply two distinct explicit baseline and current revision identities.",
    "invalid_observations": "Supply bounded coherent passive finding observations and evidence references.",
    "context_mismatch": "Every supplied observation must use the declared case, scope and detector.",
    "revision_mismatch": "Every supplied observation must match its declared retest revision.",
    "metadata_limit": "Passive retest metadata exceeds the fixed output limit.",
}


class RetestError(ValueError):
    def __init__(self, code):
        self.code = code
        super().__init__(MESSAGES[code])


@dataclass(frozen=True, slots=True)
class RetestContext:
    case_id: str
    scope_id: str
    detector_id: str
    baseline_revision: str
    current_revision: str


@dataclass(frozen=True, slots=True)
class RevisionSummary:
    revision: str
    supplied_status: str | None
    indeterminate: bool
    observation_ids: tuple[str, ...]
    evidence_count: int
    evidence_sha256: str
    exact_duplicates: int


@dataclass(frozen=True, slots=True)
class RetestEntry:
    finding: identity.FindingKey
    baseline: RevisionSummary | None
    current: RevisionSummary | None
    outcome: str
    reason: str
    evidence_agreement: str
    status_agreement: str


@dataclass(frozen=True, slots=True)
class RetestComparison:
    context: RetestContext
    baseline_sha256: str
    current_sha256: str
    entries: tuple[RetestEntry, ...]

    def metadata(self):
        return {"schema_version": 1, "kind": "passive_finding_retest", "context": asdict(self.context),
                "baseline_sha256": self.baseline_sha256, "current_sha256": self.current_sha256,
                "counts": {name: sum(entry.outcome == name for entry in self.entries)
                           for name in ("retained", "changed", "unresolved")},
                "entries": [{"finding_id": entry.finding.identity, **asdict(entry)} for entry in self.entries],
                "remediation": "unverified", "execution": "not_performed",
                "evidence_validation": "reference_metadata_only", "reproduction": "not_attested",
                "scope_authority": "not_attested", "analysis_completeness": "unverified"}


def _fail(code):
    raise RetestError(code) from None


def _text(value, limit=200):
    return (type(value) is str and 1 <= len(value) <= limit and value == value.strip()
            and not any(ord(char) < 32 or ord(char) == 127 or 0xD800 <= ord(char) <= 0xDFFF for char in value))


def _context(value):
    if type(value) is not RetestContext:
        _fail("invalid_context")
    missing = False
    try:
        case, scope, detector, baseline, current = (value.case_id, value.scope_id, value.detector_id,
                                                   value.baseline_revision, value.current_revision)
    except AttributeError:
        missing = True
    if missing or not _text(case, 36) or len(case) != 36 or not _text(scope) or not _text(detector):
        _fail("invalid_context")
    invalid = False
    try:
        parsed = UUID(case)
        invalid = str(parsed) != case or parsed.int == 0
    except ValueError:
        invalid = True
    if invalid:
        _fail("invalid_context")
    if not _text(baseline) or not _text(current) or baseline == current:
        _fail("invalid_revisions")
    return RetestContext(case, scope, detector, baseline, current)


def _object(value, keys):
    if (type(value) is not dict or len(value) != len(keys)
            or any(type(key) is not str or len(key) > 32 for key in value) or set(value) != keys):
        _fail("invalid_observations")
    return {key: value[key] for key in keys}


def _records(records, context, revision):
    if type(records) is not tuple or len(records) > MAX_OBSERVATIONS:
        _fail("invalid_observations")
    clean = []
    for record in records:
        fields = _object(record, RECORD_KEYS)
        if any(not _text(fields[name], 36 if name == "case_id" else 200)
               for name in RECORD_KEYS - {"evidence", "status"}):
            _fail("invalid_observations")
        if type(fields["status"]) is not str or len(fields["status"]) > 10 or fields["status"] not in identity.STATUSES:
            _fail("invalid_observations")
        if (fields["case_id"], fields["scope_id"], fields["detector_id"]) != (context.case_id, context.scope_id, context.detector_id):
            _fail("context_mismatch")
        if fields["observed_revision"] != revision:
            _fail("revision_mismatch")
        evidence = fields["evidence"]
        if type(evidence) is not tuple or len(evidence) > identity.MAX_EVIDENCE_PER_OBSERVATION:
            _fail("invalid_observations")
        refs = []
        for reference in evidence:
            ref = _object(reference, EVIDENCE_KEYS)
            if (not _text(ref["id"], 36) or not _text(ref["association_id"], 36)
                    or type(ref["sha256"]) is not str or len(ref["sha256"]) != 64
                    or any(char not in "0123456789abcdef" for char in ref["sha256"])
                    or type(ref["kind"]) is not str or len(ref["kind"]) > 5
                    or any(type(ref[key]) is not int or not 0 <= ref[key] <= identity.MAX_LOCATION_OFFSET for key in ("start", "end"))
                    or (ref["encoding"] is not None and (type(ref["encoding"]) is not str or len(ref["encoding"]) > 5))):
                _fail("invalid_observations")
            refs.append(ref)
        fields["evidence"] = tuple(refs)
        clean.append(fields)
    return tuple(clean)


def _group(records):
    failed = False
    try:
        grouped = identity.group_observations(records)
    except Exception:
        failed = True
    if failed:
        _fail("invalid_observations")
    return grouped


def _canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("ascii")


def _digest(domain, value):
    return hashlib.sha256(domain.encode("ascii") + b"\x00" + _canonical(value)).hexdigest()


def _summary(finding, revision):
    if finding is None:
        return None
    refs = {ref.id: ref for observation in finding.observations for ref in observation.evidence}
    return RevisionSummary(revision, finding.supplied_status, finding.indeterminate,
        tuple(sorted(observation.identity for observation in finding.observations)), len(refs),
        _digest("passive-retest-evidence-v1", [asdict(refs[key]) for key in sorted(refs)]), finding.exact_duplicates)


def compare_retest(context, *, baseline, current):
    """Compare supplied revision metadata; never infer remediation from absence.

    Existing reproduced/rejected labels are caller assertions. Valid evidence
    means admitted reference metadata only, not re-reading or reproducing anything.
    """
    context = _context(context)
    if (type(baseline) is not tuple or type(current) is not tuple
            or len(baseline) + len(current) > MAX_OBSERVATIONS):
        _fail("invalid_observations")
    baseline = _records(baseline, context, context.baseline_revision)
    current = _records(current, context, context.current_revision)
    # Enforce shared immutable reference/association identities across BOTH
    # revisions. Cross-revision status changes themselves are compared below.
    _group(baseline + current)
    before = {finding.key: finding for finding in _group(baseline).findings}
    after = {finding.key: finding for finding in _group(current).findings}
    entries = []
    for key in sorted(before.keys() | after.keys(), key=lambda key: (key.case_id, key.scope_id, key.detector_id, key.subject_id)):
        left, right = _summary(before.get(key), context.baseline_revision), _summary(after.get(key), context.current_revision)
        evidence_agreement = status_agreement = "unresolved"
        outcome = "unresolved"
        if left is None:
            reason = "missing_baseline"
        elif right is None:
            reason = "missing_current"
        elif left.indeterminate or right.indeterminate:
            reason = "inconclusive_both" if left.indeterminate and right.indeterminate else (
                "inconclusive_baseline" if left.indeterminate else "inconclusive_current")
        else:
            evidence_agreement = "retained" if left.evidence_sha256 == right.evidence_sha256 else "changed"
            status_agreement = "retained" if left.supplied_status == right.supplied_status else "changed"
            outcome = "retained" if evidence_agreement == status_agreement == "retained" else "changed"
            reason = "compared_supplied_observations"
        entries.append(RetestEntry(key, left, right, outcome, reason, evidence_agreement, status_agreement))
    declared_scope = {"case_id": context.case_id, "scope_id": context.scope_id, "detector_id": context.detector_id}
    baseline_hash = _digest("passive-retest-revision-v1", [declared_scope, context.baseline_revision,
        [(entry.finding.identity, asdict(entry.baseline)) for entry in entries if entry.baseline is not None]])
    current_hash = _digest("passive-retest-revision-v1", [declared_scope, context.current_revision,
        [(entry.finding.identity, asdict(entry.current)) for entry in entries if entry.current is not None]])
    result = RetestComparison(context, baseline_hash, current_hash, tuple(entries))
    if len(_canonical(result.metadata())) > MAX_METADATA_BYTES:
        _fail("metadata_limit")
    return result

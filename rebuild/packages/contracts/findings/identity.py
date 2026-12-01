"""Identity/deduplication of supplied passive defensive review observations."""
from dataclasses import asdict, dataclass
import hashlib
import json
from uuid import UUID

from pydantic import ValidationError
from packages.contracts.evidence.models import Location


MAX_RECORDS = 1000
MAX_EVIDENCE_PER_OBSERVATION = 32
MAX_LOCATION_OFFSET = 2**63 - 1
STATUSES = ('suspected', 'reproduced', 'rejected', 'unresolved')
_RECORD_KEYS = {'case_id', 'scope_id', 'detector_id', 'subject_id',
                'observed_revision', 'status', 'evidence'}
_LOCATION_KEYS = {'id', 'association_id', 'sha256', 'kind', 'start', 'end', 'encoding'}


class FindingIdentityError(ValueError):
    """Fixed failures; supplied records and parser diagnostics are never echoed."""


def _text(value):
    if type(value) is not str or not 1 <= len(value) <= 200 or value != value.strip():
        raise FindingIdentityError('invalid_identity')
    if any(ord(char) < 32 or ord(char) == 127 or 0xD800 <= ord(char) <= 0xDFFF for char in value):
        raise FindingIdentityError('invalid_identity')
    return value


def _uuid(value):
    if type(value) is not str or len(value) != 36:
        raise FindingIdentityError('invalid_uuid')
    invalid = False
    try:
        parsed = UUID(value)
        invalid = str(parsed) != value or parsed.int == 0
    except ValueError:
        invalid = True
    if invalid:
        raise FindingIdentityError('invalid_uuid')
    return value


def _digest(value):
    return hashlib.sha256(json.dumps(value, ensure_ascii=True, sort_keys=True,
                                    separators=(',', ':')).encode('ascii')).hexdigest()


@dataclass(frozen=True)
class EvidenceReference:
    id: str
    association_id: str
    sha256: str
    kind: str
    start: int
    end: int
    encoding: str | None


def _evidence(value):
    if type(value) is not dict or set(value) != _LOCATION_KEYS:
        raise FindingIdentityError('invalid_evidence')
    for key in ('id', 'association_id'):
        _uuid(value[key])
    if (type(value['sha256']) is not str or len(value['sha256']) != 64
            or any(char not in '0123456789abcdef' for char in value['sha256'])):
        raise FindingIdentityError('invalid_evidence')
    if (type(value['kind']) is not str or value['kind'] not in ('bytes', 'lines')
            or (value['encoding'] is not None and type(value['encoding']) is not str)):
        raise FindingIdentityError('invalid_evidence')
    if any(type(value[key]) is not int or not 0 <= value[key] <= MAX_LOCATION_OFFSET for key in ('start', 'end')):
        raise FindingIdentityError('invalid_evidence')
    failed = False
    try:
        Location.model_validate(value)  # Reuse accepted byte/line/encoding integrity.
    except (ValidationError, ValueError, TypeError):
        failed = True
    if failed:
        raise FindingIdentityError('invalid_evidence')
    return EvidenceReference(**value)


@dataclass(frozen=True)
class FindingKey:
    case_id: str
    scope_id: str
    detector_id: str
    subject_id: str

    @property
    def identity(self):
        return _digest(['passive-finding-v1', asdict(self)])


@dataclass(frozen=True)
class Observation:
    finding: FindingKey
    observed_revision: str
    status: str
    evidence: tuple[EvidenceReference, ...]

    @property
    def identity(self):
        return _digest(['passive-finding-observation-v1', self.finding.identity,
                        self.observed_revision, self.status,
                        [asdict(item) for item in self.evidence]])


@dataclass(frozen=True)
class Finding:
    key: FindingKey
    observations: tuple[Observation, ...]
    exact_duplicates: int
    status_conflict: bool
    revision_conflict: bool
    indeterminate: bool
    supplied_status: str | None

    @property
    def identity(self):
        return self.key.identity


@dataclass(frozen=True)
class Counts:
    supplied: int
    unique_observations: int
    exact_duplicates: int
    findings: int
    conflicting_findings: int
    indeterminate_findings: int
    suspected: int
    reproduced: int
    rejected: int
    unresolved: int


@dataclass(frozen=True)
class GroupedFindings:
    findings: tuple[Finding, ...]
    counts: Counts
    schema_version: int = 1


def _observation(value):
    if type(value) is not dict or set(value) != _RECORD_KEYS:
        raise FindingIdentityError('invalid_record')
    key = FindingKey(_uuid(value['case_id']), _text(value['scope_id']),
                     _text(value['detector_id']), _text(value['subject_id']))
    revision = _text(value['observed_revision'])
    if type(value['status']) is not str or value['status'] not in STATUSES:
        raise FindingIdentityError('invalid_status')
    supplied = value['evidence']
    if type(supplied) is not tuple or len(supplied) > MAX_EVIDENCE_PER_OBSERVATION:
        raise FindingIdentityError('invalid_evidence_batch')
    evidence = tuple(sorted((_evidence(item) for item in supplied), key=lambda item: item.id))
    if len({item.id for item in evidence}) != len(evidence):
        raise FindingIdentityError('duplicate_evidence_reference')
    return Observation(key, revision, value['status'], evidence)


def group_observations(records):
    """Closed materialized tuple of dicts; no acquisition, validation or testing
    of targets. Invalid references reject the entire result. Exact duplicates
    remain counted, while unique conflicting observations are never discarded.
    """
    if type(records) is not tuple or len(records) > MAX_RECORDS:
        raise FindingIdentityError('invalid_record_batch')
    groups = {}
    references = {}
    association_digests = {}
    for record in records:
        observation = _observation(record)
        for item in observation.evidence:
            if item.id in references and references[item.id] != item:
                raise FindingIdentityError('evidence_reference_conflict')
            if (item.association_id in association_digests
                    and association_digests[item.association_id] != item.sha256):
                raise FindingIdentityError('association_digest_conflict')
            references[item.id] = item
            association_digests[item.association_id] = item.sha256
        groups.setdefault(observation.finding, []).append(observation)
    findings = []
    status_counts = dict.fromkeys(STATUSES, 0)
    for key in sorted(groups, key=lambda item: (item.case_id, item.scope_id, item.detector_id, item.subject_id)):
        supplied = groups[key]
        unique = tuple(sorted(set(supplied), key=lambda item: item.identity))
        statuses = {item.status for item in unique}
        revisions = {}
        for item in unique:
            status_counts[item.status] += 1
            revisions.setdefault(item.observed_revision, set()).add(item.identity)
        status_conflict = len(statuses) > 1
        revision_conflict = any(len(items) > 1 for items in revisions.values())
        indeterminate = (status_conflict or revision_conflict or bool(statuses & {'suspected', 'unresolved'})
                         or any(not item.evidence for item in unique))
        findings.append(Finding(key, unique, len(supplied) - len(unique), status_conflict,
                                revision_conflict, indeterminate,
                                next(iter(statuses)) if len(statuses) == 1 else None))
    counts = Counts(len(records), sum(len(item.observations) for item in findings),
                    sum(item.exact_duplicates for item in findings), len(findings),
                    sum(item.status_conflict or item.revision_conflict for item in findings),
                    sum(item.indeterminate for item in findings), **status_counts)
    return GroupedFindings(tuple(findings), counts)

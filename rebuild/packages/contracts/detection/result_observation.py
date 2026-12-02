"""Passive supplied observation categories, with no authority promotion."""
from dataclasses import asdict, dataclass
from hashlib import sha256
import json
import re

MAX_REFERENCES = 32
LEVELS = ('offline_match', 'shadow_observation', 'native_query_observation',
          'actual_alert_evidence', 'deployed_rule_evidence', 'unknown')
_ROLES = {
    'offline_match': ('offline_correlation_receipt',),
    'shadow_observation': ('marker_coverage_receipt', 'shadow_receipt'),
    'native_query_observation': ('native_query_receipt',),
    'actual_alert_evidence': ('alert_receipt',),
    'deployed_rule_evidence': ('deployment_receipt',),
    'unknown': (),
}


class ObservationError(ValueError):
    """Fixed detached refusal, never supplied diagnostics."""


@dataclass(frozen=True, slots=True)
class SyntheticProvenance:
    fixture_id: str
    fixture_revision: str
    input_sha256: str


@dataclass(frozen=True, slots=True)
class Reference:
    role: str
    receipt_identity: str
    receipt_sha256: str


@dataclass(frozen=True, slots=True)
class Observation:
    schema: str
    observation_id: str
    level: str
    supplied_outcome: str
    disposition: str
    reason: str
    provenance: SyntheticProvenance
    references: tuple[Reference, ...]
    provenance_verification: str = 'supplied_synthetic_metadata_only'
    receipt_verification: str = 'reference_metadata_only'
    backend_authority: str = 'not_established'
    actual_alert: str = 'not_established'
    deployed_rule: str = 'not_established'
    source_completeness: str = 'unverified'
    negative_verdict: str = 'not_established'

    def metadata(self):
        return asdict(self)

    @property
    def digest(self):
        return sha256(json.dumps(self.metadata(), ensure_ascii=True, sort_keys=True,
                                 separators=(',', ':'), allow_nan=False).encode('ascii')).hexdigest()


def _token(value):
    if type(value) is not str or re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,99}', value) is None:
        raise ObservationError('invalid_result_observation')


def _digest(value):
    if type(value) is not str or re.fullmatch('[0-9a-f]{64}', value) is None:
        raise ObservationError('invalid_result_observation')


def report(*, observation_id, level, supplied_outcome, provenance, references=()):
    """Admit explicit categories and reference metadata; attest no external fact.

    supplied_outcome is observed, empty or unknown. Even alert/deployment category
    receipts remain supplied, unverified evidence, never an authority assertion.
    """
    failed = False
    try:
        return _report(observation_id, level, supplied_outcome, provenance, references)
    except (ValueError, TypeError, AttributeError, RecursionError, OverflowError):
        failed = True
    if failed:
        raise ObservationError('invalid_result_observation')


def _report(observation_id, level, outcome, provenance, references):
    _token(observation_id)
    if (type(level) is not str or level not in LEVELS or type(outcome) is not str
            or outcome not in ('observed', 'empty', 'unknown')
            or type(provenance) is not SyntheticProvenance
            or type(references) is not tuple or len(references) > MAX_REFERENCES):
        raise ObservationError('invalid_result_observation')
    fixture, revision, input_digest = provenance.fixture_id, provenance.fixture_revision, provenance.input_sha256
    _token(fixture)
    _token(revision)
    _digest(input_digest)
    clean_provenance = SyntheticProvenance(fixture, revision, input_digest)
    clean, identities = [], set()
    for reference in references:
        if type(reference) is not Reference:
            raise ObservationError('invalid_result_observation')
        role, identity, digest = reference.role, reference.receipt_identity, reference.receipt_sha256
        if type(role) is not str or role not in _ROLES[level]:
            raise ObservationError('invalid_result_observation')
        _digest(identity)
        _digest(digest)
        if identity in identities:
            raise ObservationError('invalid_result_observation')
        identities.add(identity)
        clean.append(Reference(role, identity, digest))
    if level == 'unknown' and outcome != 'unknown':
        raise ObservationError('invalid_result_observation')
    # Empty alert/deployment receipts are absence of usable evidence, not proof
    # that an alert did not fire or that a rule was undeployed.
    if level == 'unknown' or outcome == 'unknown':
        disposition, reason = 'unknown', 'supplied_unknown'
    elif not clean:
        disposition, reason = 'unknown', 'missing_receipt_reference'
    elif outcome == 'empty' and level in ('actual_alert_evidence', 'deployed_rule_evidence'):
        disposition, reason = 'unknown', 'empty_authority_evidence'
    else:
        disposition = 'supplied_observation' if outcome == 'observed' else 'empty_supplied_result'
        reason = 'unverified_supplied_evidence'
    return Observation('omniforge.result-observation.v1', observation_id, level, outcome,
                       disposition, reason, clean_provenance,
                       tuple(sorted(clean, key=lambda item: (item.role, item.receipt_identity))))

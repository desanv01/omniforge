"""Passive Sysmon evidence derivation into the shipped inert numeric rule preview."""
from dataclasses import asdict, dataclass
from hashlib import sha256
import json

from packages.contracts.detection import event_provenance as ep
from packages.contracts.detection import endpoint_event_evidence as endpoint
from packages.contracts.detection import rule_compile_preview as compiler

MAX_EVENTS = compiler.MAX_ROWS
MAX_BYTES = 4 * 1024 * 1024


class EventPreviewError(ValueError):
    pass


@dataclass(frozen=True, slots=True)
class Reference:
    provenance_identity: str
    original_sha256: str
    original_size: int
    endpoint_identity: str | None
    derived_row_sha256: str
    derivation: str


@dataclass(frozen=True, slots=True)
class Result:
    schema: str
    source_scope_sha256: str
    event_manifest_sha256: str
    references: tuple[Reference, ...]
    evaluation: compiler.Evaluation
    source_coverage: str = 'unknown'
    derivation_profile: str = 'sysmon-process-create-numeric-derivation-v1'
    native_equivalence: str = 'not_established'

    def metadata(self):
        return asdict(self)

    @property
    def digest(self):
        return _hash(self.metadata())


def _hash(value):
    return sha256(json.dumps(value, sort_keys=True, ensure_ascii=True,
                             separators=(',', ':'), allow_nan=False).encode('ascii')).hexdigest()


def evaluate(compiled, *, records, source_id, batch_complete, fixture_id, fixture_revision):
    """Re-admit supplied originals; no XML fields or caller IDs leave this adapter."""
    failed = False
    try:
        return _evaluate(compiled, records, source_id, batch_complete, fixture_id, fixture_revision)
    except (ValueError, TypeError, AttributeError, KeyError, OverflowError, RecursionError):
        failed = True
    if failed:
        raise EventPreviewError('rule_event_preview_refused')


def _evaluate(compiled, records, source, complete, fixture, revision):
    ep._identity(source)
    if type(records) is not tuple or len(records) > MAX_EVENTS or type(complete) is not bool:
        raise ValueError()
    rows, references, seen, total = [], [], set(), 0
    for supplied in records:
        if type(supplied) is not ep.EventProvenance:
            raise ValueError()
        # Capture primitive inputs and reconstruct through the shipped contract.
        sid, eid, mapping, original, event_time, ingest_time = (
            supplied.source_id, supplied.event_id, supplied.mapping_version,
            supplied.original_bytes, supplied.event_timestamp, supplied.ingest_timestamp)
        if type(original) is not bytes:
            raise ValueError()
        total += len(original)
        if total > MAX_BYTES:
            raise ValueError()
        record = ep.EventProvenance(sid, eid, mapping, original, event_time, ingest_time)
        key = (record.source_id, record.event_id)
        if key in seen:
            raise ValueError()  # Includes exact repeats; no silent double-counting.
        seen.add(key)
        fields, endpoint_identity = {}, None
        if record.source_id != source or record.mapping_version != endpoint.PROFILE:
            disposition = 'unsupported_source_or_mapping'
        else:
            refused = False
            try:
                evidence = endpoint.parse_endpoint_event_evidence(record.original_bytes,
                    source_id=record.source_id, source_event_id=record.event_id,
                    ingest_timestamp=record.ingest_timestamp)
            except ValueError:
                refused = True
            if refused:
                disposition = 'unsupported_or_malformed_sysmon'
            else:
                endpoint_identity = evidence.evidence_identity
                if evidence.event_time.utc is None or record.event_time.utc is None:
                    disposition = 'unknown_event_time'
                elif evidence.event_time.utc != record.event_time.utc:
                    disposition = 'conflicting_event_time'
                else:
                    fields = {'event_id': evidence.event_id, 'process_id': evidence.process_id}
                    if evidence.parent_process_id is not None:
                        fields['parent_process_id'] = evidence.parent_process_id
                    disposition = 'derived_typed_numeric_fields'
        # Empty fields intentionally enter the shipped evaluator as unknown.
        # Receipt identity is an opaque bounded row ID that links original custody.
        row = {'row_id': record.identity, 'fields': fields}
        rows.append(row)
        references.append(Reference(record.identity, record.sha256, record.byte_count, endpoint_identity,
            _hash(['supplied-test-row-v1', record.identity, fields]), disposition))
    evaluation = compiler.evaluate(compiled, rows=tuple(rows), batch_complete=complete,
                                   fixture_id=fixture, fixture_revision=revision)
    references = tuple(sorted(references, key=lambda item: item.provenance_identity))
    return Result('omniforge.rule-event-preview.v1', _hash(['declared-source-v1', source]),
                  _hash([asdict(item) for item in references]), references, evaluation)

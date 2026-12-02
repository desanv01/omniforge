"""Immutable manifests of supplied event receipts, never event acquisition."""
from dataclasses import asdict, dataclass
from hashlib import sha256
import json
import re

from packages.contracts.detection.event_provenance import EventProvenance
from packages.contracts.detection import metrics

MAX_EVENTS = metrics.MAX_EVENTS
MAX_TOTAL_BYTES = 8 * 1024 * 1024


class ManifestError(ValueError):
    """Fixed refusal with no original content or parser diagnostics."""


@dataclass(frozen=True, slots=True)
class Membership:
    receipt_identity: str
    split: str


@dataclass(frozen=True, slots=True)
class Entry:
    receipt_identity: str
    input_sha256: str
    byte_count: int
    split: str
    label: str


@dataclass(frozen=True, slots=True)
class Counts:
    total: int
    tuning: int
    held_out: int
    positive: int
    negative: int
    unknown: int


@dataclass(frozen=True, slots=True)
class Manifest:
    schema: str
    version: str
    label_revision: str
    entries: tuple[Entry, ...]
    counts: Counts

    def projection(self):
        """Fresh metadata only; canonical identity excludes no manifest fields."""
        return asdict(self)

    @property
    def digest(self):
        return sha256(json.dumps(self.projection(), ensure_ascii=True, sort_keys=True,
                                 separators=(',', ':'), allow_nan=False).encode('ascii')).hexdigest()


def _token(value):
    if type(value) is not str or re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,99}', value) is None:
        raise ManifestError('invalid_dataset_manifest')


def _digest(value):
    if type(value) is not str or re.fullmatch('[0-9a-f]{64}', value) is None:
        raise ManifestError('invalid_dataset_manifest')


def build(*, version, label_revision, events, memberships, labels=()):
    """Bind a supplied event set to exactly one split per receipt and label revision.

    Labels are shipped metrics.Label objects keyed by receipt identity. Missing
    labels are unknown. No supplied object is trusted merely by its exact type.
    """
    failed = False
    try:
        return _build(version, label_revision, events, memberships, labels)
    except (ValueError, TypeError, AttributeError, OverflowError, RecursionError):
        failed = True
    if failed:
        # Outside the handler: no parser or supplied lexeme exception context.
        raise ManifestError('invalid_dataset_manifest')


def _build(version, label_revision, events, memberships, labels):
    _token(version)
    _token(label_revision)
    for collection in (events, memberships, labels):
        if type(collection) is not tuple or len(collection) > MAX_EVENTS:
            raise ManifestError('invalid_dataset_manifest')
    admitted, keys, total_bytes = {}, set(), 0
    for event in events:
        if type(event) is not EventProvenance:
            raise ManifestError('invalid_dataset_manifest')
        # Capture primitives, bound aggregate before constructing/hashing receipts.
        source, event_id, mapping = event.source_id, event.event_id, event.mapping_version
        original, event_time, ingest_time = event.original_bytes, event.event_timestamp, event.ingest_timestamp
        if type(original) is not bytes:
            raise ManifestError('invalid_dataset_manifest')
        total_bytes += len(original)
        if total_bytes > MAX_TOTAL_BYTES:
            raise ManifestError('invalid_dataset_manifest')
        receipt = EventProvenance(source, event_id, mapping, original, event_time, ingest_time)
        key = (receipt.source_id, receipt.event_id)
        if key in keys or receipt.identity in admitted:
            raise ManifestError('invalid_dataset_manifest')
        keys.add(key)
        admitted[receipt.identity] = (receipt.sha256, receipt.byte_count)
    split_by_id = {}
    for member in memberships:
        if type(member) is not Membership:
            raise ManifestError('invalid_dataset_manifest')
        identity, split = member.receipt_identity, member.split
        _digest(identity)
        if type(split) is not str or split not in ('tuning', 'held_out') or identity in split_by_id:
            raise ManifestError('invalid_dataset_manifest')
        split_by_id[identity] = split
    if split_by_id.keys() != admitted.keys():
        raise ManifestError('invalid_dataset_manifest')
    label_by_id = {}
    for label in labels:
        if type(label) is not metrics.Label:
            raise ManifestError('invalid_dataset_manifest')
        identity, value = label.event_id, label.value
        _digest(identity)
        valid = metrics.Label(identity, value)
        if identity not in admitted or identity in label_by_id:
            raise ManifestError('invalid_dataset_manifest')
        label_by_id[identity] = valid.value
    digests = {split: {admitted[key][0] for key in admitted if split_by_id[key] == split}
               for split in ('tuning', 'held_out')}
    if digests['tuning'] & digests['held_out']:
        raise ManifestError('invalid_dataset_manifest')
    entries = tuple(Entry(key, admitted[key][0], admitted[key][1], split_by_id[key],
                          label_by_id.get(key, 'unknown')) for key in sorted(admitted))
    counts = Counts(len(entries), sum(x.split == 'tuning' for x in entries),
                    sum(x.split == 'held_out' for x in entries),
                    sum(x.label == 'positive' for x in entries),
                    sum(x.label == 'negative' for x in entries),
                    sum(x.label == 'unknown' for x in entries))
    return Manifest('omniforge.dataset-split-manifest.v1', version, label_revision, entries, counts)

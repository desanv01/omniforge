"""Detached receipt import for the fixed benign integrity worker."""

from dataclasses import asdict, dataclass, field
from hashlib import sha256
import json
from typing import Literal, Protocol
from uuid import UUID

from infra.scheduler import remote_integrity_worker as remote
from services.worker.integrity_entry import admit_declaration
from services.worker.integrity_fixture import evaluate_integrity


SCHEMA = "integrity-result-import-v1"
OUTPUT_KEY = "fixed-integrity-result-v1"


class IntegrityResultImportError(ValueError):
    """Fixed refusal without supplied diagnostics or bytes."""


def _identity(value):
    return sha256(json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")).hexdigest()


def _digest(value):
    return type(value) is str and len(value) == 64 and remote.SHA.fullmatch(value) is not None


def _uuid_bits(value):
    if type(value) is UUID:
        bits = getattr(value, "int", None)
        if type(bits) is int and 0 < bits < 1 << 128:
            return bits
    return None


@dataclass(frozen=True, slots=True)
class ResultBinding:
    run_id: UUID
    attempt_id: UUID
    fence: int
    dispatch_sha256: str
    lease_sha256: str
    worker_sha256: str
    manifest_sha256: str
    request_id: UUID
    receipt_sha256: str
    receipt_bytes: int
    tool_revision: str
    receipt_schema_version: int = 1
    schema: str = SCHEMA

    def metadata(self):
        return dict(asdict(self), run_id=str(self.run_id), attempt_id=str(self.attempt_id),
                    request_id=str(self.request_id))

    @property
    def slot_sha256(self):
        return _identity(["integrity-result-slot-v1", str(self.run_id), OUTPUT_KEY])

    @property
    def result_sha256(self):
        return _identity([self.slot_sha256, self.metadata()])


@dataclass(frozen=True, slots=True)
class DetachedIntegrityResult:
    binding: ResultBinding
    raw_receipt: bytes = field(repr=False)


@dataclass(frozen=True, slots=True)
class PublicationKey:
    run_id: UUID
    slot_sha256: str
    result_sha256: str


@dataclass(frozen=True, slots=True)
class PublicationObservation:
    key: PublicationKey
    state: Literal["published", "replayed", "stale_attempt", "conflict", "pending", "absent"]
    association_id: UUID | None = None


@dataclass(frozen=True, slots=True)
class ImportDisposition:
    key: PublicationKey
    state: Literal["published", "replayed", "stale_attempt", "conflict", "unknown", "absent"]
    association_id: UUID | None = None


class IntegrityResultPublisher(Protocol):
    """Trusted port backed by a current attempt and one persistent Run output slot.

    A new write must atomically validate the bound current attempt/lease, reserve
    its slot and enforce immutable result identity. Commit must recheck currentness
    if reservation and visibility are separate. Exact committed replay is read-only.
    An interrupted or outstanding reservation must stay pending until reconciled.
    """

    def publish_if_current(self, result: DetachedIntegrityResult) -> PublicationObservation: ...

    def observe(self, key: PublicationKey) -> PublicationObservation: ...


def _admit_result(exchange, request, lease, expected_worker_sha256):
    if (type(exchange) is not remote.ExchangeResult or type(exchange.status) is not str
            or type(exchange.delivery) is not str or exchange.status != "verified"
            or exchange.delivery != "replied" or exchange.cleanup_resolved is not True
            or type(exchange.receipt) is not bytes or not 0 < len(exchange.receipt) <= remote.MAX_RECEIPT_BYTES
            or not _digest(expected_worker_sha256)):
        raise ValueError()
    packet = remote.encode_request(request)
    admitted_lease_sha256 = remote.lease_digest(lease)
    manifest, _ = admit_declaration(request.declaration)
    run_bits, attempt_bits, request_bits = map(_uuid_bits, (lease.dispatch.run_id, lease.attempt_id, request.request_id))
    if (None in (run_bits, attempt_bits, request_bits)
            or request.worker_sha256 != expected_worker_sha256 or request.lease_sha256 != admitted_lease_sha256
            or manifest.manifest_sha256 != lease.manifest_sha256
            or sha256(request.artifact).hexdigest() != lease.dispatch.input_hash):
        raise ValueError()

    raw = exchange.receipt
    expected = {
        "schema": 1, "request": str(UUID(int=request_bits)), "packet_sha256": sha256(packet).hexdigest(),
        "worker": expected_worker_sha256, "lease": admitted_lease_sha256,
        "dispatch": lease.dispatch.dispatch_identity, "fence": lease.fence,
        "evaluation": json.loads(evaluate_integrity(manifest, request.artifact)),
    }
    if raw != json.dumps(expected, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii"):
        raise ValueError()
    binding = ResultBinding(UUID(int=run_bits), UUID(int=attempt_bits), lease.fence, lease.dispatch.dispatch_identity,
                            admitted_lease_sha256, expected_worker_sha256, manifest.manifest_sha256,
                            UUID(int=request_bits), sha256(raw).hexdigest(), len(raw), manifest.tool_revision)
    return DetachedIntegrityResult(binding, raw)


def prepare_integrity_result(exchange, *, request, lease, expected_worker_sha256) -> DetachedIntegrityResult:
    """Verify the canonical receipt against the fixed request, pinned worker and lease."""
    try:
        admitted = _admit_result(exchange, request, lease, expected_worker_sha256)
    except Exception:
        admitted = None
    if admitted is None:
        raise IntegrityResultImportError("result_refused") from None
    return admitted


def publication_key(binding: ResultBinding) -> PublicationKey:
    return PublicationKey(UUID(int=binding.run_id.int), binding.slot_sha256, binding.result_sha256)


def _key_parts(key):
    if type(key) is PublicationKey:
        run_bits = _uuid_bits(getattr(key, "run_id", None))
        slot = getattr(key, "slot_sha256", None)
        result = getattr(key, "result_sha256", None)
        if run_bits is not None and _digest(slot) and _digest(result):
            return run_bits, slot, result
    return None


def _key_from_parts(parts):
    run_bits, slot, result = parts
    return PublicationKey(UUID(int=run_bits), slot, result)


def _disposition(parts, observation, *, read_only):
    allowed = {"published", "pending", "absent", "conflict"} if read_only else {
        "published", "replayed", "pending", "stale_attempt", "conflict"}
    if type(observation) is PublicationObservation:
        key_parts = _key_parts(observation.key)
        state, association = observation.state, observation.association_id
        if key_parts == parts and type(state) is str and state in allowed:
            if state in {"published", "replayed"}:
                association_bits = _uuid_bits(association)
                if association_bits is not None:
                    return ImportDisposition(_key_from_parts(parts), state, UUID(int=association_bits))
            elif state != "pending" and association is None:
                return ImportDisposition(_key_from_parts(parts), state)
    return ImportDisposition(_key_from_parts(parts), "unknown")


def import_integrity_result(exchange, *, request, lease, expected_worker_sha256,
                            publisher: IntegrityResultPublisher) -> ImportDisposition:
    """Make one fenced, idempotent publication call with the admitted detached input."""
    result = prepare_integrity_result(exchange, request=request, lease=lease,
                                      expected_worker_sha256=expected_worker_sha256)
    binding = result.binding
    parts = (binding.run_id.int, binding.slot_sha256, binding.result_sha256)
    try:
        return _disposition(parts, publisher.publish_if_current(result), read_only=False)
    except Exception:
        return ImportDisposition(_key_from_parts(parts), "unknown")


def reconcile_integrity_result(key: PublicationKey, *, publisher: IntegrityResultPublisher) -> ImportDisposition:
    """Observe the exact historical result key without repeating publication."""
    parts = _key_parts(key)
    if parts is None or parts[1] != _identity(["integrity-result-slot-v1", str(UUID(int=parts[0])), OUTPUT_KEY]):
        raise IntegrityResultImportError("publication_key_refused") from None
    try:
        return _disposition(parts, publisher.observe(_key_from_parts(parts)), read_only=True)
    except Exception:
        return ImportDisposition(_key_from_parts(parts), "unknown")

"""Bounded supplied-export batch; no acquisition, database or persistent ledger."""
from dataclasses import asdict, dataclass
import hashlib
import json
from typing import Callable
from uuid import UUID

from packages.contracts.migration.legacy_case import MAX_EXPORT_BYTES, project_legacy_case
from services.api.migration_archive_apply import LegacyCaseApplyOutcome

MAX_CASES = 16
MAX_TOTAL_BYTES = 1024 * 1024
MAX_REPORT_BYTES = 64 * 1024


class BatchAdmissionError(ValueError):
    def __init__(self):
        super().__init__("Supply a bounded collision-free tuple of legacy case exports and a trusted apply port.")


@dataclass(frozen=True, slots=True)
class LegacyCaseExport:
    source_system: str
    source_id: str
    created_at: str
    original_bytes: bytes


@dataclass(frozen=True, slots=True)
class BatchItem:
    index: int
    source_system: str
    source_id: str
    case_id: str
    sha256: str
    bytes: int
    status: str
    replayed: bool | None = None
    association_id: str | None = None
    artifact_id: str | None = None


@dataclass(frozen=True, slots=True)
class BatchResult:
    items: tuple[BatchItem, ...]
    stop_reason: str
    schema_version: int = 1
    atomic: bool = False
    complete: bool = False
    whole_migration: str = "not_attested"
    cutover: str = "not_attested"
    provenance_authenticity: str = "unverified"
    receipt_authority: str = "trusted_apply_port_observations_only"

    def canonical_json(self):
        raw = json.dumps(asdict(self), ensure_ascii=True, allow_nan=False,
                         sort_keys=True, separators=(",", ":")).encode("ascii")
        if len(raw) > MAX_REPORT_BYTES:
            raise BatchAdmissionError()
        return raw


def _admit(records, apply_port):
    if type(records) is not tuple or not 1 <= len(records) <= MAX_CASES or not callable(apply_port):
        raise BatchAdmissionError()
    captured, total = [], 0
    for row in records:
        if type(row) is not LegacyCaseExport:
            raise BatchAdmissionError()
        fields = tuple(object.__getattribute__(row, name) for name in
                       ("source_system", "source_id", "created_at", "original_bytes"))
        system, source, created, raw = fields
        if (any(type(value) is not str for value in fields[:3]) or
                type(raw) is not bytes or not 1 <= len(raw) <= MAX_EXPORT_BYTES):
            raise BatchAdmissionError()
        if not (1 <= len(system) <= 100 and 1 <= len(source) <= 19 and 1 <= len(created) <= 32):
            raise BatchAdmissionError()
        total += len(raw)
        if total > MAX_TOTAL_BYTES:
            raise BatchAdmissionError()
        captured.append(fields)
    admitted, sources, destinations = [], set(), set()
    for system, source, created, raw in captured:
        projection = project_legacy_case(raw, source_system=system, source_id=source, created_at=created)
        key = (projection.source.source_system, projection.source.source_entity, projection.source.source_id)
        if (key in sources or projection.candidate.id in destinations or
                any("\x00" in value for value in (projection.candidate.title, projection.candidate.objective,
                                                   *projection.unmapped_fields))):
            raise BatchAdmissionError()
        sources.add(key)
        destinations.add(projection.candidate.id)
        admitted.append((system, source, created, raw, projection.candidate.id,
                         projection.original_sha256, projection.mapping_version))
    return tuple(admitted)


def _receipt(outcome, expected):
    if type(outcome) is not LegacyCaseApplyOutcome:
        return None
    names = ("status", "replayed", "case_id", "association_id", "artifact_id", "sha256", "bytes",
             "source_system", "source_id", "mapping_version")
    values = {name: object.__getattribute__(outcome, name) for name in names}
    system, source, _, raw, case, digest, mapping = expected
    if (type(values["status"]) is not str or values["status"] not in ("applied", "pending") or
            type(values["replayed"]) is not bool or type(values["bytes"]) is not int or values["bytes"] != len(raw) or
            any(type(values[name]) is not str for name in ("sha256", "source_system", "source_id", "mapping_version")) or
            (values["source_system"], values["source_id"], values["sha256"], values["mapping_version"]) !=
            (system, source, digest, mapping)):
        return None
    for name in ("case_id", "association_id", "artifact_id"):
        value = values[name]
        if type(value) is not UUID or type(value.int) is not int or not 0 < value.int < 2**128:
            return None
        values[name] = str(UUID(int=value.int))
    if values["case_id"] != str(case):
        return None
    return values


def apply_legacy_case_archive_batch(records: tuple[LegacyCaseExport, ...], *, apply_port: Callable) -> BatchResult:
    """Admit the entire tuple, then call a trusted bound single-case port in order.

    The port must bind current principal/engine/root externally and implement the
    merged single-case keyword contract. It owns durable replay/authority. This
    function has no journal, automatic retry, cancellation or hard-timeout claim.
    Ordinary failures and control interruptions stop admission and return only a
    fixed uncertain observation; earlier returned receipts remain unchanged.
    """
    admitted = None
    try:
        admitted = _admit(records, apply_port)
    except Exception:
        pass
    if admitted is None:
        raise BatchAdmissionError()
    results, stop = [], "all_supplied_items_observed_applied"
    for index, expected in enumerate(admitted):
        system, source, created, raw, case, digest, _ = expected
        if stop != "all_supplied_items_observed_applied":
            results.append(BatchItem(index, system, source, str(case), digest, len(raw), "not_attempted"))
            continue
        observed, reason = None, None
        try:
            outcome = apply_port(original_bytes=raw, source_system=system, source_id=source, created_at=created)
            observed = _receipt(outcome, expected)
            if observed is None:
                reason = "invalid_port_receipt"
        except BaseException as error:
            # No vendor message, cause, callback value or traceback enters output.
            reason = "port_failure" if isinstance(error, Exception) else "port_interrupted"
        if reason:
            stop = reason
            results.append(BatchItem(index, system, source, str(case), digest, len(raw), "uncertain"))
        else:
            results.append(BatchItem(index, system, source, str(case), digest, len(raw), observed["status"],
                                     observed["replayed"], observed["association_id"], observed["artifact_id"]))
            if observed["status"] == "pending":
                stop = "pending_item"
    result = BatchResult(tuple(results), stop)
    result.canonical_json()
    return result

"""Reconcile caller-admitted case inventory metadata in memory."""
from collections import defaultdict
from dataclasses import asdict, dataclass, field
from datetime import datetime
from hashlib import sha256
import json
import re
from uuid import UUID

from packages.contracts.evidence.capture import parse_capture


MAX_INVENTORIES = 32
MAX_ASSETS = 256
MAX_ASSERTIONS = 16
PROPERTIES = ("label", "kind", "owner", "environment")
RELATIONSHIPS = ("associated_with", "contains", "depends_on")
BASES = ("operator_entered", "observed", "inferred")


class InventoryError(ValueError):
    """Fixed rejection codes without supplied inventory contents."""


def _token(value):
    if (type(value) is not str or len(value) > 100
            or re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.+-]*", value) is None):
        raise InventoryError("invalid_inventory_identity")


def _uuid(value):
    if type(value) is not UUID or type(value.int) is not int or not 0 < value.int < 2**128:
        raise InventoryError("invalid_inventory_reference")


def _sha256(value):
    if (type(value) is not str or len(value) != 64
            or re.fullmatch(r"[0-9a-f]{64}", value) is None):
        raise InventoryError("invalid_inventory_digest")


def _instant(value):
    if (type(value) is not str or not 1 <= len(value) <= 32
            or not value.isascii() or value.endswith("-00:00")):
        raise InventoryError("invalid_inventory_timestamp")
    try:
        return parse_capture(value)["captured_at"]
    except (ValueError, OverflowError):
        pass
    raise InventoryError("invalid_inventory_timestamp")


def _sequence(value, item_type, limit):
    if type(value) is not tuple or len(value) > limit or any(type(item) is not item_type for item in value):
        raise InventoryError("invalid_inventory_collection")


def _digest(body):
    encoded = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return sha256(encoded.encode("ascii")).hexdigest()


@dataclass(frozen=True, slots=True)
class Scope:
    case_id: UUID
    scope_id: str

    def __post_init__(self):
        _uuid(self.case_id)
        _token(self.scope_id)


@dataclass(frozen=True, slots=True)
class OriginalEvidence:
    """Supplied portable evidence identifiers and hashes for the original inventory."""

    association_id: UUID
    artifact_id: UUID
    artifact_sha256: str
    provenance_sha256: str

    def __post_init__(self):
        _uuid(self.association_id)
        _uuid(self.artifact_id)
        _sha256(self.artifact_sha256)
        _sha256(self.provenance_sha256)


@dataclass(frozen=True, slots=True)
class Assertion:
    field: str
    value: str
    basis: str
    confidence: int
    related_asset_id: str | None = None

    def __post_init__(self):
        if (type(self.field) is not str or type(self.basis) is not str or self.basis not in BASES
                or type(self.confidence) is not int or not 0 <= self.confidence <= 100):
            raise InventoryError("invalid_inventory_assertion")
        if (type(self.value) is not str or not 1 <= len(self.value) <= 200
                or not self.value.isprintable() or self.value != self.value.strip()):
            raise InventoryError("invalid_inventory_assertion")
        if self.field in RELATIONSHIPS and self.value in ("present", "absent"):
            _token(self.related_asset_id)
        elif self.field not in PROPERTIES or self.related_asset_id is not None:
            raise InventoryError("invalid_inventory_assertion")

    @property
    def key(self):
        return self.field, self.related_asset_id or ""


@dataclass(frozen=True, slots=True)
class AssetRecord:
    asset_id: str
    assertions: tuple[Assertion, ...] = ()
    retired: bool = False

    def __post_init__(self):
        _token(self.asset_id)
        _sequence(self.assertions, Assertion, MAX_ASSERTIONS)
        if type(self.retired) is not bool:
            raise InventoryError("invalid_inventory_retirement")
        if any(item.related_asset_id == self.asset_id for item in self.assertions):
            raise InventoryError("invalid_inventory_assertion")
        object.__setattr__(self, "assertions", tuple(sorted(set(self.assertions), key=lambda item: (
            item.key, item.value, item.basis, item.confidence,
        ))))


@dataclass(frozen=True, slots=True)
class Inventory:
    scope: Scope
    source_id: str
    source_version: str
    collected_at: str
    valid_until: str
    coverage: str
    original: OriginalEvidence
    records: tuple[AssetRecord, ...] = ()
    collected_utc: datetime = field(init=False)
    valid_until_utc: datetime = field(init=False)
    digest: str = field(init=False)

    def __post_init__(self):
        if type(self.scope) is not Scope or type(self.original) is not OriginalEvidence:
            raise InventoryError("invalid_inventory_reference")
        _token(self.source_id)
        _token(self.source_version)
        _sequence(self.records, AssetRecord, MAX_ASSETS)
        if type(self.coverage) is not str or self.coverage not in ("complete", "partial", "unknown"):
            raise InventoryError("invalid_inventory_coverage")
        collected = _instant(self.collected_at)
        valid_until = _instant(self.valid_until)
        if collected >= valid_until:
            raise InventoryError("invalid_inventory_validity")
        if len({item.asset_id for item in self.records}) != len(self.records):
            raise InventoryError("duplicate_inventory_asset")
        records = tuple(sorted(self.records, key=lambda item: item.asset_id))
        object.__setattr__(self, "records", records)
        object.__setattr__(self, "collected_utc", collected)
        object.__setattr__(self, "valid_until_utc", valid_until)
        object.__setattr__(self, "digest", _digest([
            "omniforge.asset-inventory.v1", str(self.scope.case_id), self.scope.scope_id,
            self.source_id, self.source_version, self.collected_at, self.valid_until, self.coverage,
            str(self.original.association_id), str(self.original.artifact_id),
            self.original.artifact_sha256, self.original.provenance_sha256,
            [asdict(record) for record in records],
        ]))


@dataclass(frozen=True, slots=True)
class SourceAssessment:
    source_id: str
    status: str
    inventory_digests: tuple[str, ...]
    record: AssetRecord | None = None


@dataclass(frozen=True, slots=True)
class AssertionConflict:
    field: str
    related_asset_id: str | None
    values: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class AssetAssessment:
    asset_id: str
    sources: tuple[SourceAssessment, ...]
    assertion_conflicts: tuple[AssertionConflict, ...]
    retirement_conflict: bool


@dataclass(frozen=True, slots=True)
class Reconciliation:
    scope: Scope
    source_ids: tuple[str, ...]
    as_of: datetime
    inventories: tuple[Inventory, ...]
    assets: tuple[AssetAssessment, ...]


def _assess_source(source_id, latest, records, as_of):
    digests = tuple(item.digest for item in latest)
    if all(as_of >= item.valid_until_utc for item in latest):
        return SourceAssessment(source_id, "stale", digests)
    if len(latest) > 1:
        return SourceAssessment(source_id, "ambiguous", digests)
    record = records.get(latest[0].digest)
    if record is None:
        status = "absent" if latest[0].coverage == "complete" else "unknown"
    else:
        status = "retired" if record.retired else "present"
    return SourceAssessment(source_id, status, digests, record)


def _assess_asset(asset_id, sources):
    values = defaultdict(set)
    for source in sources:
        if source.status == "present":
            for assertion in source.record.assertions:
                values[assertion.key].add(assertion.value)
    conflicts = tuple(
        AssertionConflict(name, peer or None, tuple(sorted(supplied)))
        for (name, peer), supplied in sorted(values.items()) if len(supplied) > 1
    )
    statuses = {source.status for source in sources}
    return AssetAssessment(asset_id, sources, conflicts, {"present", "retired"} <= statuses)


def reconcile(*, scope, source_ids, as_of, incoming, previous=()):
    """Union exact snapshots and derive a source-local comparison at a caller time.

    Pass the previous result's inventories back to retain original references and
    to distinguish subsequent omission from assets a source has never reported.
    """
    if type(scope) is not Scope:
        raise InventoryError("invalid_inventory_reference")
    _sequence(source_ids, str, MAX_INVENTORIES)
    for source_id in source_ids:
        _token(source_id)
    sources = set(source_ids)
    if not sources or len(sources) != len(source_ids):
        raise InventoryError("invalid_inventory_sources")
    at = _instant(as_of)
    _sequence(previous, Inventory, MAX_INVENTORIES)
    _sequence(incoming, Inventory, MAX_INVENTORIES)
    unique = {}
    for inventory in previous + incoming:
        if inventory.scope != scope or inventory.source_id not in sources:
            raise InventoryError("foreign_inventory")
        if inventory.collected_utc > at:
            raise InventoryError("future_inventory")
        unique[inventory.digest] = inventory
    if len(unique) > MAX_INVENTORIES:
        raise InventoryError("inventory_history_limit")

    by_source = defaultdict(list)
    by_asset = defaultdict(lambda: defaultdict(dict))
    inventories = tuple(sorted(unique.values(), key=lambda item: (item.source_id, item.collected_utc, item.digest)))
    for inventory in inventories:
        by_source[inventory.source_id].append(inventory)
        for record in inventory.records:
            by_asset[record.asset_id][inventory.source_id][inventory.digest] = record

    latest = {
        source_id: tuple(item for item in history if item.collected_utc == history[-1].collected_utc)
        for source_id, history in by_source.items()
    }
    assets = tuple(
        _assess_asset(asset_id, tuple(
            _assess_source(source_id, latest[source_id], records, at)
            for source_id, records in sorted(history.items())
        ))
        for asset_id, history in sorted(by_asset.items())
    )
    return Reconciliation(scope, tuple(sorted(sources)), at, inventories, assets)

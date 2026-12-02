"""Supplied evidence-linked declarations, never a graph or relation truth engine."""
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
import hashlib
import json
import re
from uuid import UUID

from packages.contracts.evidence.models import Artifact, Association, Location, Provenance
from packages.contracts.evidence.capture import parse_capture
from packages.contracts.export.models import Manifest, safe_metadata


MAX_ARTIFACTS = 32
MAX_ASSOCIATIONS = 64
MAX_LOCATIONS = 128
MAX_DECLARATIONS = 64
MAX_REFS = 8
MAX_SELECTION_BYTES = 64 * 1024
MAX_REPORT_BYTES = 256 * 1024


class EvidenceRelationsError(ValueError):
    code = "invalid_evidence_relations"

    def __init__(self):
        super().__init__("Supply bounded relation declarations and exact evidence selection metadata.")


def _json(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                      allow_nan=False).encode("ascii")


def _hash(domain, value):
    return hashlib.sha256(domain.encode("ascii") + b"\x00" + _json(value)).hexdigest()


def _safe(function, *args):
    failed = False
    try:
        return function(*args)
    except Exception:
        failed = True
    if failed:
        raise EvidenceRelationsError()


def _id(value):
    if type(value) is not UUID:
        raise ValueError()
    bits = value.int
    if type(bits) is not int or not 0 < bits < 2**128:
        raise ValueError()
    return str(UUID(int=bits))


def _revision(value):
    if type(value) is not int or not 1 <= value <= 2**63 - 1:
        raise ValueError()
    return value


def _digest(value):
    if type(value) is not str or re.fullmatch(r"[0-9a-f]{64}", value) is None:
        raise ValueError()
    return value


def _enum(value, choices):
    if type(value) is not str or value not in choices:
        raise ValueError()
    return value


def _fields(value, model):
    if type(value) is not model:
        raise ValueError()
    data = object.__getattribute__(value, "__dict__")
    names = tuple(model.model_fields)
    if type(data) is not dict or len(data) != len(names):
        raise ValueError()
    keys = tuple(data)
    if any(type(key) is not str for key in keys) or set(keys) != set(names):
        raise ValueError()
    return {key: data[key] for key in names}


def _text(value, maximum, minimum=0):
    if type(value) is not str or not minimum <= len(value) <= maximum:
        raise ValueError()
    return value


def _integer(value, minimum, maximum=2**63 - 1):
    if type(value) is not int or not minimum <= value <= maximum:
        raise ValueError()
    return value


def _datetime_field(value, optional=False):
    if value is None and optional:
        return None
    if type(value) is not datetime or value.tzinfo is None:
        raise ValueError()
    return value  # No utcoffset or other caller callback until all fields admit.


def _capture_metadata(item, model):
    data = _fields(item, model)
    if model is Artifact:
        data["id"] = _id(data["id"])
        data["sha256"] = _digest(data["sha256"])
        data["bytes"] = _integer(data["bytes"], 0, 25 * 1024 * 1024)
        if _text(data["path"], 70) != "blobs/" + data["sha256"]:
            raise ValueError()
    elif model is Location:
        for key in ("id", "association_id"):
            data[key] = _id(data[key])
        data["sha256"] = _digest(data["sha256"])
        _integer(data["start"], 0)
        _integer(data["end"], 1)
        _enum(data["kind"], ("bytes", "lines"))
        if data["encoding"] is not None:
            _enum(data["encoding"], ("utf-8",))
        if (data["kind"] == "bytes" and (data["start"] >= data["end"] or data["encoding"] is not None)
                or data["kind"] == "lines" and (data["start"] < 1 or data["start"] > data["end"] or data["encoding"] != "utf-8")):
            raise ValueError()
    elif model is Provenance:
        for key, value in data.items():
            if value is None and key in ("source_commit", "source_schema_version", "source_revision"):
                continue
            _text(value, 200 if key == "source_id" else 100)
    elif model is Association:
        for key in ("id", "case_id", "artifact_id", "source_id"):
            data[key] = _id(data[key])
        _text(data["original_name"], 255, 1)
        if any(char in data["original_name"] for char in ("/", "\\", ":")):
            raise ValueError()
        _text(data["media_type"], 128)
        data["provenance"] = _capture_metadata(data["provenance"], Provenance)
        data["imported_at"] = _datetime_field(data["imported_at"])
        data["captured_at"] = _datetime_field(data["captured_at"], optional=True)
        _enum(data["captured_at_provenance"], ("supplied", "unknown"))
        original, offset = data["captured_at_original"], data["captured_at_offset"]
        if original is not None:
            _text(original, 40)
        if offset is not None:
            _text(offset, 6)
        if data["captured_at_provenance"] == "unknown":
            if original is not None or offset is not None:
                raise ValueError()
        elif (original is None or offset is None or data["captured_at"] is None
              or parse_capture(original)["captured_at_offset"] != offset):
            raise ValueError()
    else:
        raise ValueError()
    return data


def _capture_links(groups, case):
    def indexed(items):
        result = {item["id"]: item for item in items}
        if len(result) != len(items):
            raise ValueError()
        return result
    artifacts, associations, locations = (indexed(group) for group in groups)
    if (len({item["sha256"] for item in artifacts.values()}) != len(artifacts)
            or sum(item["bytes"] for item in artifacts.values()) > 64 * 1024 * 1024):
        raise ValueError()
    for item in associations.values():
        if item["case_id"] != case or item["artifact_id"] not in artifacts:
            raise ValueError()
    for item in locations.values():
        if item["association_id"] not in associations:
            raise ValueError()
        artifact = artifacts[associations[item["association_id"]]["artifact_id"]]
        if item["sha256"] != artifact["sha256"] or item["kind"] == "bytes" and item["end"] > artifact["bytes"]:
            raise ValueError()


def _time(value):
    offset = value.utcoffset()
    if offset is None:
        raise ValueError()
    return value.replace(tzinfo=timezone(offset)).isoformat()


@dataclass(frozen=True, slots=True)
class RelationSelection:
    case_id: str
    revision: int
    manifest_json: bytes = field(repr=False)

    @property
    def identity(self):
        return _hash("omniforge-relation-selection-v1", [self.case_id, self.revision,
                     hashlib.sha256(self.manifest_json).hexdigest()])


def _selection(case_id, revision, artifacts, associations, locations):
    case, revision = _id(case_id), _revision(revision)
    groups = (artifacts, associations, locations)
    if any(type(group) is not tuple for group in groups):
        raise ValueError()
    if any(len(group) > limit for group, limit in zip(groups, (MAX_ARTIFACTS, MAX_ASSOCIATIONS, MAX_LOCATIONS))):
        raise ValueError()
    captured = []
    for model, group in zip((Artifact, Association, Location), groups):
        entries = []
        for item in group:
            entries.append(_capture_metadata(item, model))
        captured.append(entries)
    _capture_links(captured, case)
    safe_metadata(captured)
    # No caller timestamp callback can replace a later DTO or identity before
    # capture: all UUIDs/keys/scalars above are already detached primitives.
    for association in captured[1]:
        for name in ("captured_at", "imported_at"):
            if type(association[name]) is datetime:
                association[name] = _time(association[name])
    body = {"schema_version": 1, "bundle_id": case, "case_id": case,
            "artifacts": sorted(captured[0], key=lambda item: item["id"]),
            "associations": sorted(captured[1], key=lambda item: item["id"]),
            "locations": sorted(captured[2], key=lambda item: item["id"]),
            "observations": [], "claims": [], "derivations": [], "legacy_envelopes": []}
    encoded = _json(body)
    if len(encoded) > MAX_SELECTION_BYTES:
        raise ValueError()
    admitted = Manifest.model_validate_json(encoded)
    canonical = _json(admitted.model_dump(mode="json"))
    if len(canonical) > MAX_SELECTION_BYTES:
        raise ValueError()
    return RelationSelection(case, revision, canonical)


def declare_relation_selection(case_id, *, revision, artifacts, associations, locations):
    """Admit supplied metadata only through the shipped portable Manifest."""
    return _safe(_selection, case_id, revision, artifacts, associations, locations)


@dataclass(frozen=True, slots=True)
class RelationEndpoint:
    kind: str
    identity: UUID | None


@dataclass(frozen=True, slots=True)
class RelationDeclaration:
    declaration_id: UUID
    revision: int
    source_receipt_sha256: str
    mode: str
    predicate: str
    subject: RelationEndpoint
    object: RelationEndpoint
    location_ids: tuple
    support_state: str = "unknown"
    method_sha256: str | None = None


@dataclass(frozen=True, slots=True)
class EndpointProjection:
    kind: str
    identity: str | None
    resolution: str


@dataclass(frozen=True, slots=True)
class BoundLocation:
    location_id: str
    state: str
    metadata_json: str | None = None


@dataclass(frozen=True, slots=True)
class RelationProjection:
    declaration_id: str
    revision: int
    source_receipt_sha256: str
    mode: str
    predicate: str
    subject: EndpointProjection
    object: EndpointProjection
    locations: tuple[BoundLocation, ...]
    support_state: str
    method_sha256: str | None
    state: str
    truth: str = "unknown"


@dataclass(frozen=True, slots=True)
class VisibleScope:
    case_id: str
    revision: int
    artifact_ids: tuple[str, ...]
    association_ids: tuple[str, ...]
    location_ids: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class EvidenceRelations:
    selection_sha256: str
    visible_scope: VisibleScope
    relations: tuple[RelationProjection, ...]
    schema_version: int = 1
    authority: str = "unknown_supplied_selection_only"
    content_verification: str = "not_performed"
    relation_inference: str = "not_performed"
    graph_storage: str = "not_performed"
    selection_currentness: str = "caller_pinned_not_attested"

    def canonical_json(self):
        result = _json(asdict(self))
        if len(result) > MAX_REPORT_BYTES:
            raise EvidenceRelationsError()
        return result

    @property
    def identity(self):
        return hashlib.sha256(b"omniforge-evidence-relations-v1\x00" + self.canonical_json()).hexdigest()


def _slots(value, model):
    if type(value) is not model:
        raise ValueError()
    return tuple(object.__getattribute__(value, key) for key in model.__dataclass_fields__)


def _project(selection, expected_case_id, expected_selection_sha256, declarations):
    case, revision, raw = _slots(selection, RelationSelection)
    if (type(case) is not str or _id(expected_case_id) != case or _revision(revision) != revision
            or type(raw) is not bytes or len(raw) > MAX_SELECTION_BYTES
            or selection.identity != _digest(expected_selection_sha256)):
        raise ValueError()
    manifest = Manifest.model_validate_json(raw)
    if (str(manifest.case_id) != case or str(manifest.bundle_id) != case
            or manifest.observations or manifest.claims or manifest.derivations or manifest.legacy_envelopes
            or _json(manifest.model_dump(mode="json")) != raw
            or len(manifest.artifacts) > MAX_ARTIFACTS or len(manifest.associations) > MAX_ASSOCIATIONS
            or len(manifest.locations) > MAX_LOCATIONS):
        raise ValueError()
    if type(declarations) is not tuple or len(declarations) > MAX_DECLARATIONS:
        raise ValueError()
    artifacts = {str(item.id): item for item in manifest.artifacts}
    associations = {str(item.id): item for item in manifest.associations}
    locations = {str(item.id): item for item in manifest.locations}
    scope = {"case": {case}, "artifact": set(artifacts), "association": set(associations), "location": set(locations)}

    def endpoint(value):
        kind, identity = _slots(value, RelationEndpoint)
        _enum(kind, ("case", "artifact", "association", "location", "unknown"))
        if kind == "unknown":
            if identity is not None: raise ValueError()
            return EndpointProjection(kind, None, "unknown")
        key = _id(identity)
        return EndpointProjection(kind, key, "in_supplied_selection" if key in scope[kind] else "not_in_supplied_selection")

    seen, projections = set(), []
    for declaration in declarations:
        identity, rev, source, mode, predicate, subject, target, refs, support, method = _slots(declaration, RelationDeclaration)
        key = _id(identity)
        if key in seen: raise ValueError()
        seen.add(key)
        _revision(rev)
        _digest(source)
        _enum(mode, ("declared", "extracted", "inferred", "unknown"))
        _enum(predicate, ("related_to", "references", "contains", "precedes", "same_identity", "causes", "unsupported"))
        _enum(support, ("unknown", "unsupported"))
        if method is not None: _digest(method)
        if mode in ("extracted", "inferred") and method is None: raise ValueError()
        if type(refs) is not tuple or len(refs) > MAX_REFS: raise ValueError()
        ref_keys = tuple(_id(ref) for ref in refs)
        if len(set(ref_keys)) != len(ref_keys): raise ValueError()
        left, right = endpoint(subject), endpoint(target)
        bound = []
        for ref in sorted(ref_keys):
            if ref not in locations:
                bound.append(BoundLocation(ref, "missing_from_selection"))
                continue
            location = locations[ref]
            association = associations[str(location.association_id)]
            artifact = artifacts[str(association.artifact_id)]
            metadata = {"location": location.model_dump(mode="json"), "artifact": artifact.model_dump(mode="json"),
                        "association": association.model_dump(mode="json")}
            bound.append(BoundLocation(ref, "metadata_bound_content_unverified", _json(metadata).decode("ascii")))
        if support == "unsupported" or predicate == "unsupported": state = "unsupported"
        elif (mode == "unknown" or not bound or any(item.state == "missing_from_selection" for item in bound)
              or left.resolution != "in_supplied_selection" or right.resolution != "in_supplied_selection"): state = "unknown"
        else: state = "metadata_linked_unverified"
        projections.append(RelationProjection(key, rev, source, mode, predicate, left, right,
                                              tuple(bound), support, method, state))
    result = EvidenceRelations(selection.identity,
        VisibleScope(case, revision, tuple(sorted(artifacts)), tuple(sorted(associations)), tuple(sorted(locations))),
        tuple(sorted(projections, key=lambda item: item.declaration_id)))
    result.canonical_json()
    return result


def project_evidence_relations(selection, *, expected_case_id, expected_selection_sha256, declarations):
    """Bind declarations to exact caller-pinned metadata, retaining unknowns.

    Pins are trusted caller context, not proof of present DB/access authority.
    No relation verification, causal/identity inference or resolver is invoked.
    """
    return _safe(_project, selection, expected_case_id, expected_selection_sha256, declarations)

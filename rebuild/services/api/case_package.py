"""Portable case archives. V2 adds inert, case-scoped investigation history."""
import base64
from dataclasses import dataclass
from hashlib import sha256
import io
import json
from typing import Literal
from uuid import UUID, uuid5

from pydantic import AwareDatetime, Field, field_validator, model_validator

from packages.contracts.evidence.models import Artifact, Association, Claim, Location, Provenance
from packages.contracts.export import portable
from packages.contracts.export.models import Manifest, safe_metadata
from services.api.contracts import ArtifactAssociation, Case, ContractModel
from services.api.db import GROUP1_MIGRATION

MAX_PACKAGE = 96 * 1024 * 1024
MAX_METADATA = 6 * 1024 * 1024
MAX_NOTES = 128  # One manifest Claim per human note.
HASH = r"^[0-9a-f]{64}$"


def _check_metadata(raw):
    if len(raw) > MAX_METADATA or 0 in raw:
        raise ValueError("Metadata exceeds package limits")
    # Bound the tree before decoding. A note is repeated in the manifest,
    # so counting punctuation inside strings can strand a valid case.
    quoted = escaped = False
    objects = arrays = separators = depth = 0
    for i, byte in enumerate(raw):
        if quoted:
            if escaped:
                if raw.startswith(b"u0000", i):
                    raise ValueError("NUL in metadata")
                escaped = False
            elif byte == 92:  # backslash
                escaped = True
            elif byte == 34:  # quote
                quoted = False
            continue
        if byte == 34:
            quoted = True
        elif byte == 123:  # {
            objects += 1
            depth += 1
        elif byte == 91:  # [
            arrays += 1
            depth += 1
        elif byte in (125, 93):
            depth -= 1
        elif byte == 44:  # comma
            separators += 1
        if not 0 <= depth <= 64 or objects > 4096 or arrays > 8192 or separators > 65536:
            raise ValueError("Metadata exceeds package limits")
    if quoted or depth:
        raise ValueError("Incomplete metadata")


class Citation(ContractModel):
    association_id: UUID
    association_revision: int = Field(strict=True, ge=1, le=2147483647)
    start_byte: int = Field(strict=True, ge=0)
    end_byte: int = Field(strict=True, le=25 * 1024 * 1024)
    sha256: str = Field(pattern=HASH)
    text: str = Field(min_length=1, max_length=4000)

    @model_validator(mode="after")
    def validate_citation(self):
        if not 1 <= self.end_byte - self.start_byte <= 1024 * 1024:
            raise ValueError("Invalid half-open range")
        if not self.text.strip() or "\x00" in self.text:
            raise ValueError("Missing note text")
        return self


class NewNote(Citation):
    expected_revision: int = Field(strict=True, ge=1, le=2147483646)


class Note(Citation):
    id: UUID
    case_id: UUID
    case_revision: int = Field(strict=True, ge=1, le=2147483646)
    author: str = Field(min_length=1, max_length=200)
    passage_sha256: str = Field(pattern=HASH)
    created_at: AwareDatetime
    status: Literal["unverified"] = "unverified"


class ResolvedNote(Note):
    resolved: bool


class NotePage(ContractModel):
    items: list[ResolvedNote]


class Preview(ContractModel):
    case_id: UUID
    title: str
    revision: int
    associations: int
    artifacts: int
    notes: int
    total_bytes: int
    sha256: str
    confirmation: str


def artifact_for(origin):
    return Artifact(id=origin.artifact_id, sha256=origin.sha256, bytes=origin.bytes,
                    path="blobs/" + origin.sha256)


def passage(origin, note, original):
    if (origin is None or origin.publication_status != "committed" or origin.id != note.association_id
            or origin.revision != note.association_revision or origin.sha256 != note.sha256
            or note.end_byte > origin.bytes):
        raise ValueError("Citation origin mismatch")
    # Callers have verified the whole immutable original against the content address.
    return sha256(original[note.start_byte:note.end_byte]).hexdigest()


class Snapshot(ContractModel):
    case: Case
    origins: list[ArtifactAssociation] = Field(max_length=128)
    notes: list[Note] = Field(max_length=MAX_NOTES)

    @field_validator("case")
    @classmethod
    def portable_case(cls, case):
        if (not case.id.int or not 1 <= len(case.title) <= 200 or len(case.objective) > 4000
                or not 1 <= case.revision <= 2147483646 or case.policy_profile_ref != "local-read-only-v1"
                or case.created_at.tzinfo is None or case.updated_at.tzinfo is None):
            raise ValueError("Unsupported case metadata")
        return case

    def manifest(self):
        case = self.case
        safe_metadata(self.model_dump(mode="json"))
        if ([a.id for a in self.origins] != sorted(a.id for a in self.origins)
                or [n.case_revision for n in self.notes] != sorted(n.case_revision for n in self.notes)
                or len({a.source_id for a in self.origins}) != len(self.origins)
                or len({n.case_revision for n in self.notes}) != len(self.notes)
                or case.revision != 1 + len(self.origins) + len(self.notes)):
            raise ValueError("Incomplete case history")
        artifacts = {}
        associations = []
        for a in self.origins:
            if (not a.id.int or not a.artifact_id.int or not a.source_id.int or a.warnings
                    or a.publication_status != "committed" or not 1 <= a.revision <= 2147483647):
                raise ValueError("Incomplete evidence")
            artifact = artifact_for(a)
            if artifacts.setdefault(a.artifact_id, artifact) != artifact:
                raise ValueError("Conflicting artifact")
            associations.append(Association(
                id=a.id, case_id=a.case_id, artifact_id=a.artifact_id, source_id=a.source_id,
                original_name=a.original_name, media_type=a.media_type, imported_at=a.imported_at,
                captured_at=a.captured_at, captured_at_original=a.captured_at_original,
                captured_at_offset=a.captured_at_offset, captured_at_provenance=a.captured_at_provenance,
                provenance=Provenance(source_system="omniforge", source_entity="artifact_association",
                                      source_id=str(a.id), source_revision=str(a.revision),
                                      migration_version=GROUP1_MIGRATION)))
        locations, claims = [], []
        for note in self.notes:
            if (note.case_id != case.id or not note.id.int or not 1 < note.case_revision < case.revision):
                raise ValueError("Foreign or stale note")
            loc = Location(id=uuid5(note.id, "passage"), association_id=note.association_id,
                           sha256=note.sha256, kind="bytes", start=note.start_byte, end=note.end_byte)
            locations.append(loc)
            claims.append(Claim(id=note.id, text=note.text, verification=note.status, location_ids=[loc.id]))
        return Manifest(bundle_id=uuid5(case.id, f"case-v1:{case.revision}"), case_id=case.id,
                        artifacts=list(artifacts.values()), associations=associations,
                        locations=locations, observations=[], claims=claims)


def _investigation(snapshot, history, blobs=None):
    """Admit the journal's closed projection and bind it to these originals.

    A historical turn may predate later additions to this case. Its exact
    origin, revision, half-open byte interval and hashes must still resolve.
    """
    from services.api.ai_disclosure import Passage, SECRET
    from services.api.runs.ai_journal import validate_history

    data = validate_history(history, snapshot.case.id)
    safe_metadata(data)
    origins = {item.id: item for item in snapshot.origins}
    turns = {op["id"]: op for thread in data["threads"] for op in thread["items"]}
    for thread in data["threads"]:
        for item in thread["items"]:
            pins = item["pins"]
            if (item["role"] not in ("investigator", "verifier", "reporter")
                    or not 2 <= pins["case_revision"] <= snapshot.case.revision
                    or not pins["passages"]):
                raise ValueError("Investigation scope mismatch")
            if item["role"] in ("verifier", "reporter"):
                parent = turns.get(item["parent_id"])
                allowed = ("investigator",) if item["role"] == "verifier" else ("investigator", "verifier")
                if parent is None or parent["role"] not in allowed or pins != parent["pins"]:
                    raise ValueError("Investigation review changed its evidence")
            seen, total = set(), 0
            for index, raw in enumerate(pins["passages"], 1):
                ref = Passage.model_validate_json(json.dumps(raw))
                origin = origins.get(ref.association_id)
                key = (ref.association_id, ref.start, ref.end)
                total += ref.end - ref.start
                if (ref.alias != f"E{index}" or key in seen or total > 12000 or origin is None
                        or origin.case_id != snapshot.case.id or origin.publication_status != "committed"
                        or origin.revision != ref.revision or origin.sha256 != ref.sha256
                        or ref.end > origin.bytes):
                    raise ValueError("Investigation origin mismatch")
                seen.add(key)
                if blobs is not None:
                    excerpt = blobs[ref.sha256][ref.start:ref.end]
                    if (sha256(excerpt).hexdigest() != ref.passage_sha256
                            or "\x00" in excerpt.decode("utf-8", "strict")):
                        raise ValueError("Investigation passage mismatch")
            if len({entry[0] for entry in seen}) >= pins["case_revision"]:
                raise ValueError("Investigation predates the selected origins")

    # Apply the disclosure credential detector to free text as well as the
    # portable path/field policy. Neither narrow check promises PII detection.
    def inspect(value):
        if type(value) is str:
            if "wincred:omniforge:" in value.lower() or SECRET.search(value):
                raise ValueError("Sensitive investigation metadata")
        elif type(value) is dict:
            for child in value.values():
                inspect(child)
        elif type(value) is list:
            for child in value:
                inspect(child)
    inspect(data)
    return data


@dataclass(frozen=True)
class Package:
    snapshot: Snapshot
    manifest: Manifest
    blobs: dict[str, bytes]
    history: dict | None = None

    def verify(self):
        if set(self.blobs) != {a.sha256 for a in self.manifest.artifacts}:
            raise ValueError("Unexpected originals")
        for artifact in self.manifest.artifacts:
            data = self.blobs[artifact.sha256]
            if len(data) != artifact.bytes or sha256(data).hexdigest() != artifact.sha256:
                raise ValueError("Original changed")
        origins = {a.id: a for a in self.snapshot.origins}
        for note in self.snapshot.notes:
            if passage(origins[note.association_id], note, self.blobs[note.sha256]) != note.passage_sha256:
                raise ValueError("Passage changed")
        if self.history is not None:
            _investigation(self.snapshot, self.history, self.blobs)
        return self

    def preview(self, fingerprint):
        case = self.snapshot.case
        return Preview(case_id=case.id, title=case.title, revision=case.revision,
                       associations=len(self.snapshot.origins), artifacts=len(self.blobs),
                       notes=len(self.snapshot.notes), total_bytes=sum(map(len, self.blobs.values())),
                       sha256=fingerprint, confirmation=fingerprint)

    def report(self):
        case = self.snapshot.case
        # Indent every user-controlled line as literal text, including CR and empty lines.
        def literal(value):
            return "\n".join("    " + line for line in value.splitlines())
        lines = ["# Case report", "", literal(case.title), "", f"Revision {case.revision}",
                 "", "## Objective", "", literal(case.objective), "", "## User notes", ""]
        for n in self.snapshot.notes:
            lines.extend([f"### Unverified note {n.id}", "", literal(n.text), "",
                          literal(n.author), "", f"Created {n.created_at.isoformat()} at revision {n.case_revision}",
                          f"Origin {n.association_id}, bytes [{n.start_byte}, {n.end_byte})",
                          f"Passage SHA-256 {n.passage_sha256}", ""])
        lines += ["## Source names", ""]
        for a in self.snapshot.origins:
            lines += [f"Origin {a.id}", "", literal(a.original_name), ""]
        # Standalone downloads do not expose filesystem links.
        report = portable.report(self.manifest).decode()
        for a in self.manifest.artifacts:
            report = report.replace(f"[original bytes]({a.path})", "original bytes in package")
        return ("\n".join(lines) + "\n" + report).encode()

    def header(self):
        metadata = {"format": "omniforge-case-v1", "snapshot": self.snapshot.model_dump(mode="json"),
                    "manifest": self.manifest.model_dump(mode="json")}
        if self.history is not None:
            metadata["format"] = "omniforge-case-v2"
            metadata["history"] = _investigation(self.snapshot, self.history)
        raw = json.dumps(metadata, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()
        _check_metadata(raw)
        checksum = sha256(raw).hexdigest().encode()
        return b'{"metadata":' + raw + b',"metadata_sha256":"' + checksum + b'","originals":{\n'

    def encode(self):
        target = io.BytesIO()
        target.write(self.header())
        for i, a in enumerate(self.manifest.artifacts):
            if i:
                target.write(b",\n")
            target.write(b'"' + a.sha256.encode() + b'":"')
            target.write(base64.b64encode(self.blobs[a.sha256]))
            target.write(b'"')
        target.write(b"\n}}\n")
        if target.tell() > MAX_PACKAGE:
            raise ValueError("Package too large")
        return target.getvalue()


def decode(data, *, allow_history=False):
    """Admit metadata before allocating any decoded originals.

    The canonical one-line header and known lengths bound each base64 field.
    No archive extractor, client filename or unbounded JSON tree is involved.
    """
    if len(data) > MAX_PACKAGE:
        raise ValueError("Package too large")
    start = b'{"metadata":'
    boundary = b',"metadata_sha256":'
    offset = data.find(boundary, len(start), MAX_METADATA + len(start) + len(boundary))
    if offset < 0 or not data.startswith(start):
        raise ValueError("Missing package header")
    raw = data[len(start):offset]
    _check_metadata(raw)
    metadata = portable.strict_json(raw)
    if type(metadata) is not dict:
        raise ValueError("Missing case metadata")
    history = None
    if metadata.get("format") == "omniforge-case-v2":
        if allow_history is not True or type(metadata.get("history")) is not dict:
            raise ValueError("Investigation package unavailable")
        history = metadata["history"]
    snapshot = Snapshot.model_validate(metadata.get("snapshot"))
    package = Package(snapshot, snapshot.manifest(), {}, history)
    # Rebuilding the exact header also checks the full manifest, all fields,
    # version, digest and normalized types. No undeclared data is accepted.
    header = package.header()
    if not data.startswith(header):
        raise ValueError("Metadata mismatch")
    pos = len(header)
    for i, a in enumerate(package.manifest.artifacts):
        prefix = (b",\n" if i else b"") + b'"' + a.sha256.encode() + b'":"'
        if not data.startswith(prefix, pos):
            raise ValueError("Original missing")
        pos += len(prefix)
        size = ((a.bytes + 2) // 3) * 4
        wire = data[pos:pos + size]
        blob = base64.b64decode(wire, validate=True)
        if (len(wire) != size or base64.b64encode(blob) != wire or
                not data.startswith(b'"', pos + size)):
            raise ValueError("Bad original encoding")
        pos += size + 1
        package.blobs[a.sha256] = blob
    if data[pos:] != b"\n}}\n":
        raise ValueError("Unexpected package member")
    return package.verify()

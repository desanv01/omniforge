"""Case-owned, immutable source catalogs reconstructed only from committed originals."""
from hashlib import sha256
import re
from typing import Literal
from uuid import UUID, uuid5

from pydantic import Field

from infra.source import verify_bundle
from packages.contracts.evidence.models import Provenance
from packages.contracts.export import portable
from packages.contracts.source import snapshot as source
from services.api import case_package, case_workspace, db
from services.api.ai_disclosure import PRIVATE, compact
from services.api.defense.contracts import Hash, Origin, Strict
from services.api.defense.portable_metadata import validate
from services.api.errors import Problem
from services.api.source.preview_catalog import MAX_RECORDS
from . import journal, source_quality
from .contracts import NewLink
from .store import unavailable

READS = {"source_preview", "source_read", "source_locate"}
ACTIONS = READS | {"source_commit", "source_scan", "source_review"}
KINDS = {"snapshot", "scan", "decision"}
PAGE = 64 * 1024
_ARCHIVE = (".zip", ".tar", ".tar.gz", ".tgz", ".gz", ".7z", ".rar", ".bz2", ".xz")
_MAGIC = (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08", b"\x1f\x8b", b"7z\xbc\xaf\x27\x1c",
          b"Rar!\x1a\x07", b"BZh", b"\xfd7zXZ\x00")



class Selection(Strict):
    mode: Literal["files", "bundle"]
    repository: str = Field(min_length=1, max_length=100)
    revision: str | None = Field(pattern=r"^[a-f0-9]{40}([a-f0-9]{24})?$")
    origins: list[Origin] = Field(min_length=1, max_length=MAX_RECORDS)


class Evidence(Strict):
    snapshot_id: UUID
    member_id: UUID
    start_byte: int = Field(ge=0, lt=source.MAX_FILE_BYTES)
    end_byte: int = Field(gt=0, le=source.MAX_FILE_BYTES)
    passage_sha256: Hash


class Decision(Strict):
    scan_id: UUID
    finding_id: UUID
    revision: int = Field(ge=1, le=512)
    status: Literal["confirmed", "disputed", "unresolved", "retest"]
    severity: Literal["low", "medium", "high"]
    reason: str = Field(min_length=1, max_length=500)
    contradiction: Evidence | None


def _invalid():
    raise Problem(422, "source_request", "validation",
                  "Check the file selection, portable names, revision and byte range.")


def _limit():
    raise Problem(413, "source_limit", "validation",
                  "Use up to 32 linked members, 1 MiB each and 8 MiB per snapshot.")


def _origin(j, pin, limit):
    try:
        item = case_workspace._origin(j.links.conn, j.links.case_id, pin)
    except ValueError:
        unavailable()
    if item.id != pin.association_id or item.case_id != j.links.case_id or item.publication_status != "committed":
        unavailable()
    if item.revision != pin.association_revision or item.sha256 != pin.sha256:
        journal.stale()
    if item.bytes > limit:
        _limit()
    try:
        return item, portable.blob_bytes(j.links.root, case_package.artifact_for(item))
    except (ValueError, OSError):
        raise Problem(503, "artifact_unavailable", "storage", "Original bytes failed verification.") from None


def _member(member, raw, origin):
    if member.path.lower().endswith(_ARCHIVE) or raw.startswith(_MAGIC) or raw[257:262] == b"ustar":
        raise Problem(422, "source_archive", "validation", "Select individual files or a verified source bundle.")
    encoding = "utf-8-bom" if raw.startswith(b"\xef\xbb\xbf") else "utf-8"
    try:
        raw.decode("utf-8")
    except UnicodeError:
        encoding = "binary"
    if source_quality.BINARY.search(raw):
        encoding = "binary"
    other = raw.replace(b"\r\n", b"")
    if b"\r" in other or b"\r\n" in raw and b"\n" in other:
        newline = "mixed"
    else:
        newline = "crlf" if b"\r\n" in raw else "lf" if b"\n" in raw else "none"
    return dict(id=str(member.id), path=member.path, sha256=member.sha256, bytes=member.bytes,
                encoding=encoding, newline=newline,
                editable=bool(raw) and encoding != "binary" and newline != "mixed",
                association_id=str(origin.id), association_revision=origin.revision,
                origin_sha256=origin.sha256, origin_bytes=origin.bytes)


def _catalog(j, payload):
    supplied = Selection.model_validate_json(compact(payload))
    label = supplied.repository
    validate(label)
    if (not label.isprintable() or label != label.strip() or PRIVATE.search(label)
            or len({pin.association_id for pin in supplied.origins}) != len(supplied.origins)):
        _invalid()
    revision = supplied.revision
    if supplied.mode == "bundle":
        if len(supplied.origins) != 1:
            _invalid()
        item, raw = _origin(j, supplied.origins[0], verify_bundle.MAX_INPUT_BYTES)
        tree = verify_bundle.verify_snapshot(raw)
        if not 1 <= tree.file_count <= MAX_RECORDS:
            _limit()
        declared = tree.provenance.source_commit
        if declared is not None:
            if revision and revision != declared:
                journal.stale()
            if re.fullmatch(r"[a-f0-9]{40}([a-f0-9]{24})?", declared):
                revision = declared
        validate(tree.provenance.to_model().model_dump())
        bindings = {m.path: item for m in tree.files}
        request = source.SourceTreeRequest(
            tree.provenance.to_model(), tuple(source.SourceFileInput(
                m.path, tree.content_for(m.path), m.sha256, m.bytes, kind=m.kind, executable=m.executable)
                for m in tree.files), captured_at_original=tree.capture.captured_at_original,
            enumeration=tree.enumeration)
    else:
        bindings, files, total = {}, [], 0
        for pin in supplied.origins:
            item, raw = _origin(j, pin, source.MAX_FILE_BYTES)
            total += item.bytes
            if total > source.MAX_TOTAL_BYTES:
                _limit()
            if any(c in item.original_name for c in "/\\:"):
                _invalid()
            bindings[item.original_name] = item
            files.append(source.SourceFileInput(item.original_name, raw, item.sha256, item.bytes))
        request = source.SourceTreeRequest(
            Provenance(source_system="review", source_entity="supplied_files", source_id=label,
                       source_commit=revision, migration_version="review-v1"), tuple(files))
        tree = source.build_source_snapshot(request)
    members = [_member(m, tree.content_for(m.path), bindings[m.path]) for m in tree.files]
    selection = supplied.model_dump(mode="json")
    selection["origins"].sort(key=lambda pin: pin["association_id"])
    data = dict(selection=selection, repository=label, revision=revision, issuer=tree.provenance.source_system,
                local_revision="local:" + tree.snapshot_sha256, enumeration=tree.enumeration,
                tree_sha256=tree.tree_sha256, snapshot_sha256=tree.snapshot_sha256,
                total_bytes=tree.total_member_bytes, members=members)
    data["manifest_sha256"] = db.digest(["review-source-v1", str(j.links.case_id), data])
    if len(compact(data).encode()) > source.MAX_METADATA_BYTES:
        _limit()
    return data, request, tree


def load(j, snapshot_id):
    """Return the authorized manifest, reusable parser request and verified in-memory tree."""
    row = j.get(snapshot_id, "snapshot")
    try:
        result = _catalog(j, row["data"]["selection"])
        if db.digest(result[0]) != db.digest(row["data"]):
            unavailable()
        return result
    except (KeyError, TypeError, ValueError, OverflowError, RecursionError):
        unavailable()


def member_bytes(j, snapshot_id, member_id):
    data, _, tree = load(j, snapshot_id)
    member = next((item for item in data["members"] if item["id"] == member_id), None)
    if member is None:
        unavailable()
    return member, tree.content_for(member["path"])


def _range(raw, start, end):
    if type(start) is not int or not 0 <= start < len(raw):
        _invalid()
    if end is None:
        end = min(start + PAGE, len(raw))
        while end < len(raw) and raw[end] & 0xc0 == 0x80:
            end -= 1
    if type(end) is not int or not start < end <= min(start + PAGE, len(raw)):
        _invalid()
    selected = raw[start:end]
    try:
        value = selected.decode("utf-8")
    except UnicodeError:
        _invalid()
    return dict(start_byte=start, end_byte=end, text=value, line=raw.count(b"\n", 0, start) + 1,
                next_byte=end if end < len(raw) else None, passage_sha256=sha256(selected).hexdigest())


def _read(j, action, payload):
    base = {"snapshot_id", "member_id"}
    extra = set(payload) - base
    if not base.issubset(payload):
        _invalid()
    member, raw = member_bytes(j, payload["snapshot_id"], payload["member_id"])
    if member["encoding"] == "binary" or not raw:
        raise Problem(422, "source_metadata_only", "validation", "This member has metadata only.")
    if action == "source_read":
        if extra - {"start_byte", "end_byte"} or "end_byte" in extra and payload["end_byte"] is None:
            _invalid()
        return _range(raw, payload.get("start_byte", 0), payload.get("end_byte"))
    if extra == {"text", "occurrence"}:
        query, occurrence = payload["text"], payload["occurrence"]
        if type(query) is not str or type(occurrence) is not int or not 1 <= occurrence <= len(raw):
            _invalid()
        term = query.encode("utf-8")
        if not 1 <= len(term) <= 4096:
            _invalid()
        start = 0
        for _ in range(occurrence):
            start = raw.find(term, start)
            if start < 0:
                raise Problem(422, "source_no_match", "validation", "This occurrence is absent.")
            start += len(term)
        return _range(raw, start - len(term), start)
    if extra == {"line"} and type(payload["line"]) is int and 1 <= payload["line"] <= len(raw):
        start = 0
        for _ in range(payload["line"] - 1):
            start = raw.find(b"\n", start) + 1
            if not start:
                _invalid()
        last = raw.find(b"\n", start)
        end = last + 1 if last >= 0 else len(raw)
        return _range(raw, start, end if end - start <= PAGE else None)
    _invalid()


def _checked_scan(j, data):
    snapshot_id = data["snapshot_id"]
    _, request, _ = load(j, snapshot_id)
    if db.digest(source_quality.report(j.links.case_id, snapshot_id, request)) != db.digest(data):
        journal.stale()


def _decision(j, payload, scan, expected):
    choice = Decision.model_validate_json(compact(payload))
    if choice.revision != expected or NewLink.portable_reason(choice.reason) != choice.reason:
        journal.stale()
    finding = next((item for item in scan["findings"] if item["id"] == str(choice.finding_id)), None)
    if finding is None:
        unavailable()
    if choice.contradiction:
        pin = choice.contradiction
        key = str(pin.snapshot_id), str(pin.member_id)
        if (key == (scan["snapshot_id"], finding["member_id"])
                and (pin.start_byte, pin.end_byte) == (finding["start_byte"], finding["end_byte"])):
            _invalid()
        member, raw = member_bytes(j, *key)
        if member["encoding"] == "binary":
            _invalid()
        if _range(raw, pin.start_byte, pin.end_byte)["passage_sha256"] != pin.passage_sha256:
            journal.stale()
    return choice.model_dump(mode="json")


def _admit_count(count):
    # Each linked member consumes one catalog slot regardless of deduplication.
    if count > MAX_RECORDS:
        _limit()


def _dispatch(j, action, payload):
    if action in {"source_read", "source_locate"}:
        return _read(j, action, payload)
    if action in {"source_preview", "source_commit"}:
        selection = dict(payload)
        digest = selection.pop("manifest_sha256") if action == "source_commit" else None
        data, _, _ = _catalog(j, selection)
        if action == "source_commit" and digest != data["manifest_sha256"]:
            journal.stale()
        entries = j.records(kind="snapshot")
        existing = next((r for r in entries if r["data"]["manifest_sha256"] == data["manifest_sha256"]), None)
        if existing:
            load(j, existing["id"])
            return data if action == "source_preview" else {"id": existing["id"]}
        # Hidden snapshots still occupy space. Do not disclose their count,
        # identity or whether they share any bytes with this selection.
        occupied = j.sql("""SELECT COALESCE(sum(jsonb_array_length(data->'members')),0)
            FROM review_records WHERE case_id=:case AND kind='snapshot'""").scalar_one()
        if occupied + len(data["members"]) > MAX_RECORDS:
            journal.full()
        if action == "source_preview":
            return data
        return {"id": j.add("snapshot", data)}
    if action == "source_scan":
        journal.fields(payload, "snapshot_id")
        snapshot_id = payload["snapshot_id"]
        _, request, _ = load(j, snapshot_id)
        data = source_quality.report(j.links.case_id, snapshot_id, request)
        previous = next((r for r in j.records(kind="scan") if r["data"]["snapshot_id"] == snapshot_id), None)
        if previous:
            if db.digest(previous["data"]) != db.digest(data):
                journal.stale()
            return {"id": previous["id"]}
        return {"id": j.add("scan", data, uuid5(UUID(snapshot_id), data["ruleset_sha256"]))}
    if action == "source_review":
        choice = Decision.model_validate_json(compact(payload))
        scan_id, finding_id = str(choice.scan_id), str(choice.finding_id)
        scan = j.get(scan_id, "scan")["data"]
        # Recheck the exact support as well as the contrary passage each time.
        _checked_scan(j, scan)
        expected = 1
        for row in j.records(kind="decision"):
            prior = row["data"]
            if (prior["scan_id"], prior["finding_id"]) == (scan_id, finding_id):
                if prior["revision"] != expected:
                    unavailable()
                if prior["contradiction"]:
                    load(j, prior["contradiction"]["snapshot_id"])
                expected += 1
        data = _decision(j, payload, scan, expected)
        return {"id": j.add("decision", data, uuid5(UUID(finding_id), str(expected)))}
    _invalid()


def dispatch(j, action: str, payload: dict) -> dict:
    try:
        if type(payload) is not dict:
            _invalid()
        return _dispatch(j, action, payload)
    except source.SourceSnapshotError as exc:
        raise Problem(422, "source_" + exc.code, "validation", source.ERROR_MESSAGES[exc.code]) from None
    except (ValueError, TypeError, KeyError, RecursionError, OverflowError):
        pass
    _invalid()


def _verified_rows(j, records, *, restore):
    """Check chronological dependencies before exposing IDs or issuing a restore receipt."""
    visible, manifests, scans, revisions = {}, set(), set(), {}
    count = 0
    for row in records:
        kind, data, key = row["kind"], row["data"], row["id"]
        try:
            if kind == "snapshot":
                current, _, _ = load(j, key)
                if current["manifest_sha256"] in manifests:
                    journal.stale()
                manifests.add(current["manifest_sha256"])
                count += len(current["members"])
                _admit_count(count)
            elif kind == "scan":
                parent = data["snapshot_id"]
                if (parent not in visible or visible[parent]["kind"] != "snapshot" or parent in scans
                        or key != str(uuid5(UUID(parent), data["ruleset_sha256"]))):
                    unavailable()
                if restore:
                    _checked_scan(j, data)
                scans.add(parent)
            elif kind == "decision":
                pair = data["scan_id"], data["finding_id"]
                prior = visible.get(pair[0])
                extra = data["contradiction"]
                expected = revisions.get(pair, 0) + 1
                if (not prior or prior["kind"] != "scan" or data["revision"] != expected
                        or key != str(uuid5(UUID(pair[1]), str(expected)))
                        or extra and (extra["snapshot_id"] not in visible
                                      or visible[extra["snapshot_id"]]["kind"] != "snapshot")):
                    unavailable()
                if restore:
                    normalized = _decision(j, data, prior["data"], expected)
                    if db.digest(normalized) != db.digest(data):
                        journal.stale()
                revisions[pair] = expected
            visible[key] = row
        except Problem as exc:
            if restore or exc.status not in (404, 409):
                raise
    return list(visible.values())


def visible_records(j, records):
    """Filter the complete ordered journal, including non-source records."""
    try:
        return _verified_rows(j, records, restore=False)
    except (ValueError, KeyError, TypeError, RecursionError, OverflowError):
        unavailable()


def validate_records(j):
    try:
        _verified_rows(j, j.records(), restore=True)
    except (ValueError, KeyError, TypeError, RecursionError, OverflowError):
        journal.stale()

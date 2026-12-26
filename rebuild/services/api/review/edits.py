"""Private drafts and append-only detached copies. No source path is written."""
from dataclasses import dataclass
from hashlib import sha256
from itertools import zip_longest
import re
from uuid import UUID

from pydantic import Field

from infra.source.remediation_candidate import materialize_candidate
from packages.contracts.source import remediation_preview as preview, snapshot as source
from services.api import db
from services.api.ai_disclosure import PRIVATE, SECRET, compact
from services.api.defense.contracts import Hash, Strict
from services.api.errors import Problem
from services.api.source import remediation_proposal as focused
from . import journal, source_links, source_quality
from .contracts import NewLink
from .store import unavailable

READS = {"edit_open", "edit_preview", "edit_rollback_preview"}
ACTIONS = READS | {"edit_draft", "edit_discard", "edit_publish", "edit_rollback"}
KINDS = {"copy", "draft"}


class Change(Strict):
    start_byte: int = Field(ge=0, le=focused.MAX_TEXT_BYTES)
    end_byte: int = Field(ge=0, le=focused.MAX_TEXT_BYTES)
    replacement: str = Field(max_length=focused.MAX_TEXT_BYTES)


class Proposal(Strict):
    snapshot_id: UUID
    member_id: UUID
    parent_id: UUID | None
    base_sha256: Hash
    edits: list[Change] = Field(min_length=1, max_length=preview.MAX_EDITS)
    reason: str = Field(min_length=1, max_length=500)


class Rollback(Strict):
    snapshot_id: UUID
    member_id: UUID
    parent_id: UUID
    target_id: UUID | None
    reason: str = Field(min_length=1, max_length=500)


def _invalid():
    raise Problem(422, "edit_invalid", "validation",
                  "Check the byte ranges, UTF-8 encoding, newline style and copy limits.")


def _profile(raw):
    if not 0 < len(raw) <= focused.MAX_TEXT_BYTES:
        raise Problem(413, "edit_size", "validation", "Choose nonempty text up to 64 KiB.")
    profile = focused._text_profile(raw)
    value = raw.decode("utf-8")
    if SECRET.search(value) or PRIVATE.search(re.sub("https?://", "//", value, flags=re.I)):
        raise Problem(422, "edit_sensitive", "validation", "Use a sanitized source and replacement.")
    return profile


def _validate_text(original, before, after):
    # Even a one-line intermediate revision must keep the original convention.
    bom, eol = _profile(original)
    new_bom, new_eol = _profile(after)
    if (before == after or bom != new_bom or new_eol and new_eol != (eol or "LF")
            or after.startswith(b"\xef\xbb\xbf\xef\xbb\xbf")):
        _invalid()


def _key(data):
    return data["snapshot_id"], data["member_id"]


def _parse(payload, rollback):
    model = Rollback if rollback else Proposal
    value = model.model_validate_json(compact(payload)).model_dump(mode="json")
    if NewLink.portable_reason(value["reason"]) != value["reason"]:
        _invalid()
    return value


def _changes(path, raw, edits):
    digest = sha256(raw).hexdigest()
    changes, spans, total = [], [], 0
    for edit in edits:
        start, end = edit["start_byte"], edit["end_byte"]
        replacement = edit["replacement"].encode()
        total += len(replacement)
        if (not 0 <= start <= end <= len(raw) or changes and start <= changes[-1].start
                or total > focused.MAX_TEXT_BYTES or raw[start:end] == replacement):
            _invalid()
        # A valid candidate alone would not rule out splitting a code point
        # or the two bytes of a CRLF pair at an edit boundary.
        for offset in (start, end):
            if (offset < len(raw) and raw[offset] & 0xc0 == 0x80
                    or offset and raw[offset-1:offset+1] == b"\r\n"):
                _invalid()
        changes.append(preview.ByteEdit(path, digest, start, end, replacement))
        spans.append(dict(start_byte=start, end_byte=end, replacement_bytes=len(replacement)))
    return tuple(changes), spans


@dataclass
class Series:
    case_id: UUID
    snapshot_id: str
    tree: source.SourceSnapshot
    member: dict
    copies: dict

    @property
    def head(self):
        return next(reversed(self.copies), None)

    def version(self, identity):
        if identity is None:
            return self.tree.content_for(self.member["path"]), self.tree.snapshot_sha256
        if identity not in self.copies:
            unavailable()
        value = self.copies[identity]
        raw = value["text"].encode()
        if sha256(raw).hexdigest() != value["sha256"] or len(raw) != value["bytes"]:
            unavailable()
        return raw, value["snapshot_sha256"]

    def request(self, raw, *, revision=None):
        # Candidate provenance never inherits a claimed upstream commit.
        provenance = self.tree.provenance.to_model()
        provenance.source_commit = None
        provenance.source_revision = revision
        files = []
        for member in self.tree.files:
            current = member.path == self.member["path"]
            if current or revision is not None:
                content = raw if current else self.tree.content_for(member.path)
                files.append(source.SourceFileInput(member.path, content, sha256(content).hexdigest(),
                                                     len(content), executable=member.executable))
        return source.SourceTreeRequest(provenance, tuple(files))

    def quality(self, raw):
        # Only the edited member is assessed. No build or execution is implied.
        report = source_quality.report(self.case_id, self.snapshot_id, self.request(raw))
        entry = report["members"][0]
        return dict(outcome=entry["outcome"], reason=entry["reason"], findings=len(report["findings"]),
                    method=report["method"], version=report["version"], ruleset_sha256=report["ruleset_sha256"])

    def project(self, value, *, rollback):
        if value["parent_id"] != self.head:
            journal.stale()
        before, parent_sha = self.version(self.head)
        digest = sha256(before).hexdigest()
        if rollback:
            if value["target_id"] == self.head:
                _invalid()
            target, _ = self.version(value["target_id"])
            edits = [dict(start_byte=0, end_byte=len(before), replacement=target.decode())]
        else:
            if digest != value["base_sha256"]:
                journal.stale()
            edits = value["edits"]
        path = self.member["path"]
        changes, spans = _changes(path, before, edits)
        # Give the materializer an explicit immutable local revision. Preserve
        # the actual parent snapshot pin separately from this working tree.
        revision = "local:" + parent_sha
        tree = source.build_source_snapshot(self.request(before, revision=revision))
        proposal = preview.preview_remediation(tree, expected_snapshot_sha256=tree.snapshot_sha256, edits=changes)
        after = proposal.candidate.content_for(path)
        _validate_text(self.tree.content_for(path), before, after)
        candidate = materialize_candidate(tree, expected_snapshot_sha256=tree.snapshot_sha256,
            expected_revision=revision, expected_candidate_snapshot_sha256=proposal.candidate.snapshot_sha256,
            edits=changes)
        if candidate.snapshot.content_for(path) != after:
            journal.stale()
        changed = sum(a != b for a, b in zip_longest(before.split(b"\n"), after.split(b"\n")))
        return dict(snapshot_id=self.snapshot_id, member_id=self.member["id"], revision=len(self.copies) + 1,
                    operation="rollback" if rollback else "publish", parent_id=self.head,
                    target_id=value.get("target_id"), reason=value["reason"], base_sha256=digest,
                    parent_snapshot_sha256=parent_sha, snapshot_sha256=candidate.snapshot.snapshot_sha256,
                    manifest_sha256=candidate.manifest_sha256, sha256=sha256(after).hexdigest(),
                    bytes=len(after), text=after.decode(), spans=spans, changed_lines=changed,
                    before=self.quality(before), after=self.quality(after))


def _series(j, key, *, history=True):
    snapshot_id, member_id = key
    data, _, tree = source_links.load(j, snapshot_id)
    member = next((m for m in data["members"] if m["id"] == member_id), None)
    if not member:
        unavailable()
    if not member["editable"]:
        _invalid()
    _profile(tree.content_for(member["path"]))
    series = Series(j.links.case_id, snapshot_id, tree, member, {})
    if history:
        for record in j.records(kind="copy"):
            item = record["data"]
            if _key(item) != key:
                continue
            if (item["parent_id"] != series.head or item["revision"] != len(series.copies) + 1
                    or item["target_id"] is not None and item["target_id"] not in series.copies):
                unavailable()
            series.copies[record["id"]] = item
        # A hidden latest version must never let an older visible copy become
        # writable. The case write lock also serializes concurrent publications.
        actual = j.sql("""SELECT id FROM review_records WHERE case_id=:case AND owner_id=:owner
            AND kind='copy' AND data->>'snapshot_id'=:snapshot AND data->>'member_id'=:member
            ORDER BY seq DESC LIMIT 1 FOR SHARE""", snapshot=snapshot_id, member=member_id).scalar_one_or_none()
        if (str(actual) if actual is not None else None) != series.head:
            unavailable()
    return series


def _discard(j, draft_id):
    j.sql("""UPDATE review_records SET kind='removed',data='{}',digest=:digest
             WHERE case_id=:case AND owner_id=:owner AND id=:id AND kind='draft'""",
          id=journal.identifier(draft_id), digest=db.digest({}))


def _dispatch(j, action, payload):
    if action == "edit_open":
        journal.fields(payload, "snapshot_id", "member_id", "copy_id")
        series = _series(j, _key(payload))
        raw, digest = series.version(payload["copy_id"])
        return dict(text=raw.decode(), bytes=len(raw), sha256=sha256(raw).hexdigest(),
                    snapshot_sha256=digest, revision="local:" + digest, head_id=series.head,
                    quality=series.quality(raw))
    if action == "edit_discard":
        journal.fields(payload, "id")
        draft = j.get(payload["id"], "draft")
        _series(j, _key(draft["data"]))
        _discard(j, draft["id"])
        return {"id": draft["id"]}
    if action not in ACTIONS:
        _invalid()
    rollback = action in {"edit_rollback_preview", "edit_rollback"}
    raw = dict(payload)
    pin = raw.pop("preview_sha256") if action in {"edit_rollback", "edit_publish"} else None
    draft_id = raw.pop("draft_id", None) if action in {"edit_preview", "edit_publish"} else None
    value = _parse(raw, rollback)
    series = _series(j, _key(value))
    if draft_id is not None:
        draft = j.get(draft_id, "draft")["data"]
        if _key(draft) != _key(value) or draft["parent_id"] != value["parent_id"]:
            journal.stale()
    candidate = series.project(value, rollback=rollback)
    if action == "edit_draft":
        return {"id": j.add("draft", value)}
    proof = db.digest(["detached-copy-v1", str(j.links.case_id), str(j.links.owner_id),
                       str(j.links.access_revision), j.links.revision, j.version, draft_id, value, candidate])
    if action in READS:
        return {**candidate, "preview_sha256": proof}
    if pin != proof:
        journal.stale()
    # PostgreSQL publishes the complete independent candidate, its lineage and
    # draft retirement in one transaction. No filesystem staging is needed.
    result = j.add("copy", candidate)
    if draft_id is not None:
        _discard(j, draft_id)
    return {"id": result}


def dispatch(j, action: str, payload: dict) -> dict:
    try:
        if type(payload) is not dict:
            _invalid()
        return _dispatch(j, action, payload)
    except (ValueError, TypeError, KeyError, RecursionError, OverflowError):
        pass
    _invalid()


def visible_records(j, records):
    """Apply after source visibility. The state list never carries copy text."""
    visible, members, heads = {}, set(), {}
    for row in records:
        data = row["data"]
        if row["kind"] == "snapshot":
            members.update((row["id"], member["id"]) for member in data["members"])
        if row["kind"] in KINDS:
            key = _key(data)
            if key not in members:
                continue
            refs = data["parent_id"], data.get("target_id")
            if any(ref is not None and (ref not in visible or visible[ref]["kind"] != "copy"
                                        or _key(visible[ref]["data"]) != key) for ref in refs):
                continue
            if row["kind"] == "copy":
                if heads.get(key) != data["parent_id"]:
                    continue
                heads[key] = row["id"]
                row = {**row, "data": {k: v for k, v in data.items() if k != "text"}}
        visible[row["id"]] = row
    return list(visible.values())


def _rebuild(series, saved):
    """Recover exact edits from the detached bytes without persisting a second copy."""
    rollback = saved["operation"] == "rollback"
    payload = {key: saved[key] for key in ("snapshot_id", "member_id", "parent_id", "reason")}
    if rollback:
        payload["target_id"] = saved["target_id"]
    else:
        candidate = saved["text"].encode()
        spans = saved["spans"]
        if type(spans) is not list or not 1 <= len(spans) <= preview.MAX_EDITS:
            journal.stale()
        changes, delta = [], 0
        for span in spans:
            start, end, size = span["start_byte"], span["end_byte"], span["replacement_bytes"]
            offset = start + delta
            if type(size) is not int or not 0 <= offset <= offset + size <= len(candidate):
                journal.stale()
            changes.append(dict(start_byte=start, end_byte=end, replacement=candidate[offset:offset+size].decode()))
            delta += size - (end - start)
        payload.update(base_sha256=saved["base_sha256"], edits=changes)
    return series.project(_parse(payload, rollback), rollback=rollback)


def validate_records(j):
    """Reconstruct private-package lineage in order, excluding uncommitted drafts."""
    try:
        snapshots, chains = set(), {}
        for row in j.records():
            if row["kind"] == "draft":
                journal.stale()
            if row["kind"] == "snapshot":
                snapshots.add(row["id"])
            if row["kind"] != "copy":
                continue
            saved = row["data"]
            key = _key(saved)
            if key[0] not in snapshots or row["archived"]:
                journal.stale()
            if key not in chains:
                chains[key] = _series(j, key, history=False)
            series = chains[key]
            if row["id"] in series.copies or db.digest(_rebuild(series, saved)) != db.digest(saved):
                journal.stale()
            series.copies[row["id"]] = saved
    except (ValueError, TypeError, KeyError, AttributeError, RecursionError, OverflowError):
        journal.stale()

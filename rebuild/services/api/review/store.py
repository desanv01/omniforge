"""Immutable local citations. All reads and appends use the locked case grant."""
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import json
from pathlib import Path
import re
from uuid import UUID, uuid4

from sqlalchemy import text

from packages.contracts.export import portable
from services.api import case_package, case_workspace, db
from services.api.ai_disclosure import SECRET
from services.api.errors import Problem
from . import contracts as wire

MEMBER_NAME = re.compile(r"[A-Za-z0-9_.-][A-Za-z0-9_ .-]*\.[Pp][Yy]")
RESERVED = re.compile(r"(?i)(?:com[1-9]|lpt[1-9]|con|prn|aux|nul) *\.")
CONTROL = re.compile(r"[\x00-\x08\x0b\x0e-\x1f\x7f]")


def unavailable():
    raise Problem(404, "review_unavailable", "not_found", "This item is unavailable in this case.")


def invalid():
    raise Problem(422, "review_selection", "validation",
                  "Select a complete UTF-8 passage in a supported page and Python member.")


@dataclass(frozen=True)
class PreviewBytes:
    """A decoded package, never a directory or a fallback for a missing file."""
    blobs: dict[str, bytes]


def original_bytes(root, artifact):
    if not isinstance(root, PreviewBytes):
        return portable.blob_bytes(root, artifact)
    raw = root.blobs.get(artifact.sha256)
    if raw is None or len(raw) != artifact.bytes or sha256(raw).hexdigest() != artifact.sha256:
        raise ValueError("Unverified original")
    return raw


def passage(root, origin, pin, *, member):
    """Verify the whole committed blob before slicing. Never parse or render markup or code."""
    if origin.id != pin.association_id or origin.publication_status != "committed":
        unavailable()
    if (origin.revision, origin.sha256) != (pin.association_revision, pin.sha256):
        raise Problem(409, "review_stale", "conflict", "Reopen the selected originals.")
    if origin.bytes > wire.MAX_ORIGINAL:
        raise Problem(413, "review_size", "validation", "Select originals no larger than 1 MiB.")
    name = origin.original_name
    if pin.end_byte > origin.bytes or not name.isprintable() or any(c in name for c in "/\\:"):
        invalid()
    if member:
        if not MEMBER_NAME.fullmatch(name) or RESERVED.match(name):
            invalid()
    elif not name.lower().endswith((".html", ".htm", ".txt")):
        invalid()
    try:
        raw = original_bytes(root, case_package.artifact_for(origin))
    except (OSError, ValueError):
        raise Problem(503, "artifact_unavailable", "storage", "Original bytes failed verification.") from None
    selected = raw[pin.start_byte:pin.end_byte]
    try:
        content = raw.decode("utf-8")
        excerpt = selected.decode("utf-8")
    except UnicodeError:
        invalid()
    if CONTROL.search(content) or SECRET.search(content):
        invalid()
    return wire.Passage(**pin.model_dump(), passage_sha256=sha256(selected).hexdigest(),
                        text=excerpt, original_name=name)


@dataclass(frozen=True)
class Links:
    conn: object
    root: Path
    case_id: UUID
    owner_id: UUID
    revision: int
    access_revision: UUID

    def require_access(self, expected):
        if expected != self.access_revision:
            raise Problem(409, "review_access_changed", "conflict", "Access changed. Reopen this case.")

    @property
    def scope(self):
        return {"case": self.case_id, "owner": self.owner_id}

    def resolve(self, request):
        # Authorize both ends before opening either file. The case and grant
        # locks are held through verification of both exact byte ranges.
        try:
            page = case_workspace._origin(self.conn, self.case_id, request.page)
            member = case_workspace._origin(self.conn, self.case_id, request.member)
        except ValueError:
            unavailable()
        return (passage(self.root, page, request.page, member=False),
                passage(self.root, member, request.member, member=True))

    def reopen(self, row):
        if not row or row["case_id"] != self.case_id or row["owner_id"] != self.owner_id:
            unavailable()
        try:
            saved = wire.SavedLink.model_validate_json(json.dumps(row["body"]))
            request = saved.request
            if (row["page_id"] != request.page.association_id
                    or row["member_id"] != request.member.association_id
                    or row["case_revision"] != request.expected_revision
                    or row["case_revision"] > self.revision
                    or row["request_hash"] != db.digest(request.model_dump(mode="json"))):
                unavailable()
        except (TypeError, ValueError, RecursionError):
            unavailable()
        try:
            page, member = self.resolve(request)
        except Problem as exc:
            if exc.status == 503:
                raise
            unavailable()
        if (page.passage_sha256, member.passage_sha256) != (saved.page_sha256, saved.member_sha256):
            unavailable()
        return wire.Link(id=row["id"], case_id=self.case_id, case_revision=row["case_revision"],
                         created_at=row["created_at"], reason=request.reason, page=page, member=member)

    def detail(self, link_id):
        row = self.conn.execute(text("""SELECT * FROM review_links
            WHERE case_id=:case AND owner_id=:owner AND id=:id FOR SHARE"""),
            {**self.scope, "id": link_id}).mappings().one_or_none()
        return self.reopen(row)

    def listing(self):
        rows = self.conn.execute(text("""SELECT * FROM review_links
            WHERE case_id=:case AND owner_id=:owner ORDER BY created_at DESC,id DESC
            LIMIT :limit FOR SHARE"""), {**self.scope, "limit": wire.MAX_LINKS}).mappings()
        items = []
        for row in rows:
            try:
                items.append(self.reopen(row))
            except Problem as exc:
                if exc.status != 404:
                    raise
        return wire.LinkPage(case_revision=self.revision, access_revision=self.access_revision, items=items)

    def append(self, key, request):
        # A historical pin is provenance only. Reopening uses current grants,
        # but even a retry must come from the same incarnation of the grant.
        self.require_access(request.access_revision)
        # The case write lock serializes capacity and lost-response recovery.
        # Base case revisions count uploads and notes only, as in Defense.
        key_hash = sha256(key.encode("ascii")).hexdigest()
        fingerprint = db.digest(request.model_dump(mode="json"))
        previous = self.conn.execute(text("""SELECT * FROM review_links
            WHERE case_id=:case AND owner_id=:owner AND key_hash=:key FOR SHARE"""),
            {**self.scope, "key": key_hash}).mappings().one_or_none()
        if previous is not None:
            if previous["request_hash"] != fingerprint:
                raise Problem(409, "idempotency_conflict", "conflict", "This key identifies another request.")
            return self.reopen(previous)
        if request.expected_revision != self.revision:
            raise Problem(409, "stale_revision", "conflict", "The case changed. Reopen it.")
        count = self.conn.execute(text("SELECT count(*) FROM review_links WHERE case_id=:case"),
                                  {"case": self.case_id}).scalar_one()
        if count >= wire.MAX_LINKS:
            raise Problem(409, "review_capacity", "conflict", "Use another case for further links.")
        page, member = self.resolve(request)
        saved = wire.SavedLink(request=request, page_sha256=page.passage_sha256,
                               member_sha256=member.passage_sha256)
        latest = self.conn.execute(text("""SELECT created_at FROM review_links
            WHERE case_id=:case ORDER BY created_at DESC LIMIT 1"""),
            {"case": self.case_id}).mappings().one_or_none()
        created = append_time(datetime.now(timezone.utc), latest["created_at"] if latest else None)
        link = wire.Link(id=uuid4(), case_id=self.case_id, case_revision=self.revision,
                         created_at=created, reason=request.reason, page=page, member=member)
        self.conn.execute(text("""INSERT INTO review_links
            (id,case_id,owner_id,case_revision,created_at,key_hash,request_hash,page_id,member_id,body)
            VALUES (:id,:case,:owner,:revision,:created,:key,:digest,:page,:member,CAST(:body AS jsonb))"""),
            {**self.scope, "id": link.id, "revision": self.revision, "created": link.created_at,
             "key": key_hash, "digest": fingerprint, "page": page.association_id,
             "member": member.association_id, "body": saved.model_dump_json()})
        return link


def append_time(now, latest):
    """The case write lock protects the stream head across this append."""
    if latest is None or now > latest:
        return now
    try:
        return latest.astimezone(timezone.utc) + timedelta(microseconds=1)
    except OverflowError:
        raise Problem(409, "review_time_limit", "conflict", "Review history has reached its time limit.") from None

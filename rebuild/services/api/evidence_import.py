"""Disposable, explicit import activation and grouped evidence publication."""
import asyncio
from contextlib import suppress
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import stat
from typing import Literal
from uuid import UUID, uuid4, uuid5

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request
from fastapi.responses import JSONResponse
from pydantic import Field
from sqlalchemy import text
from sqlalchemy.engine import make_url
from sqlalchemy.exc import SQLAlchemyError
from starlette.concurrency import run_in_threadpool

from packages.contracts.evidence.capture import parse_capture
from packages.contracts.evidence.models import Derivation, Location
from services.api import evidence, import_core
from services.api.contracts import ArtifactAssociation, ContractModel, ErrorEnvelope, ERROR_RESPONSES
from services.api.db import MIGRATION, digest, lock, migration_at
from services.api.errors import Problem
from services.api.import_activation import ApplicationActivation, require_context, unavailable as application_unavailable


JOB = "postgres-durable-import"
DATABASE = "omniforge_rebuild_import_ci"
OWNER = DATABASE
PURPOSE = "omniforge-disposable-import-v1"
ROOT_PREFIX = "omniforge-import-ci-"
MANIFEST = "import-activation.json"
BUDGET = "import-v1-budget"
MAX_INPUT = 1024 * 1024
MAX_OUTPUT = 2 * MAX_INPUT
MAX_FRAMES = 4096
SLOTS = tuple(f"{index:02}" for index in range(16))
COPY_ATTEMPTS = range(1, 5)
KEY_PATTERN = r"[!-~]{1,128}"
NAME_PREFIX = evidence.IMPORT_STAGE_PREFIX


def unavailable():
    return Problem(503, "import_fixture_unavailable", "storage", "Disposable import fixture is unavailable")


def integrity():
    return Problem(503, "import_integrity_unavailable", "storage", "Import evidence requires operator inspection")


def invalid_body():
    return Problem(422, "invalid_import_body", "validation", "Provide one complete raw import body with matching length")


def unique_object(pairs):
    output = {}
    for key, value in pairs:
        if key in output:
            raise ValueError("Duplicate field")
        output[key] = value
    return output


@dataclass(frozen=True)
class Activation:
    root: Path
    manifest: Path
    cluster: str
    identity: str

    @classmethod
    def load(cls, path, settings, *, env=None):
        """Validate controller metadata and root before any DB identity query."""
        env = os.environ if env is None else env
        try:
            if settings is None or path is None or env.get("GITHUB_ACTIONS") != "true" or env.get("GITHUB_JOB") != JOB:
                raise ValueError()
            if env.get("GITHUB_EVENT_NAME") not in ("push", "pull_request"):
                raise ValueError()
            if any(name.upper().startswith("PG") for name in env):
                raise ValueError()
            run, attempt = env.get("GITHUB_RUN_ID", ""), env.get("GITHUB_RUN_ATTEMPT", "")
            service = env.get("OMNIFORGE_IMPORT_SERVICE_ID", "")
            if not all(re.fullmatch(r"[1-9][0-9]{0,19}", value) for value in (run, attempt)) or not re.fullmatch(r"[0-9a-f]{64}", service):
                raise ValueError()
            path = Path(path)
            temporary = Path(env["RUNNER_TEMP"])
            workspace = Path(env["GITHUB_WORKSPACE"])
            root = path.parent
            if any(not part.is_absolute() or part.resolve(strict=True) != part for part in (path, temporary, workspace, root)):
                raise ValueError()
            if (root.parent != temporary or not root.name.startswith(ROOT_PREFIX) or path.name != MANIFEST
                    or root.is_relative_to(workspace) or workspace.is_relative_to(root) or settings.artifact_root != root):
                raise ValueError()
            url = make_url(settings.database_url)
            if (url.drivername, url.username, url.host, url.port, url.database, bool(url.query)) != (
                    "postgresql+psycopg", OWNER, "127.0.0.1", 5432, DATABASE, False) or url.password != "ephemeral-import-ci-only":
                raise ValueError()
            if not stat.S_ISREG(path.stat().st_mode) or path.stat().st_size > 8192:
                raise ValueError()
            with path.open("rb") as source:
                raw = source.read(8193)
            if not 0 < len(raw) <= 8192:
                raise ValueError()
            body = json.loads(raw, object_pairs_hook=unique_object)
            cluster = body["cluster"]
            if type(cluster) is not str or not re.fullmatch(r"[1-9][0-9]{0,19}", cluster):
                raise ValueError()
            expected = {"version": 1, "purpose": PURPOSE, "job": JOB, "run": run, "attempt": attempt,
                        "service": service, "database": DATABASE, "owner": OWNER, "root": str(root), "cluster": cluster}
            if body != expected or type(body["version"]) is not int:
                raise ValueError()
            activation = cls(root, path, cluster, hashlib.sha256(raw).hexdigest())
            activation.check_root()
            return activation
        except (KeyError, TypeError, ValueError, OSError, RuntimeError, AttributeError, SQLAlchemyError):
            raise unavailable() from None

    def check_root(self):
        try:
            for path in (self.root, self.root / "staging", self.root / "blobs", self.root / BUDGET):
                if path.is_symlink() or path.resolve(strict=True) != path or not path.is_dir():
                    raise unavailable()
            if os.name != "nt" and (self.root.stat().st_uid != os.getuid() or self.root.stat().st_mode & 0o077):
                raise unavailable()
            if (self.root / "staging").stat().st_dev != (self.root / "blobs").stat().st_dev:
                raise unavailable()
        except (OSError, RuntimeError):
            raise unavailable() from None

    def check_database(self, engine):
        try:
            with engine.connect() as conn:
                actual = conn.execute(text("""SELECT current_database(), current_user, session_user, current_schema(),
                    (SELECT pg_get_userbyid(datdba) FROM pg_database WHERE datname=current_database()),
                    (SELECT system_identifier::text FROM pg_control_system())""")).one()
                if tuple(actual) != (DATABASE, OWNER, OWNER, "public", OWNER, self.cluster) or migration_at(conn) != MIGRATION:
                    raise unavailable()
        except SQLAlchemyError:
            raise unavailable() from None


def sync_directory(path):
    """POSIX directory durability where available; Windows process restart only."""
    if os.name == "nt":
        return
    descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def reserve_slot(activation, slots=None):
    activation.check_root()
    budget = activation.root / BUDGET
    if isinstance(activation, ApplicationActivation) and slots is None:
        raise application_unavailable()
    for slot in (slots if isinstance(activation, ApplicationActivation) else SLOTS):
        directory = budget / slot
        try:
            directory.mkdir(mode=0o700)
        except FileExistsError:
            if directory.is_symlink() or not directory.is_dir():
                raise integrity() from None
            continue
        sync_directory(budget)
        return slot
    if isinstance(activation, ApplicationActivation):
        raise Problem(503, "import_application_budget_exhausted", "storage", "Managed import admission budget is exhausted")
    raise Problem(503, "import_fixture_budget_exhausted", "storage", "Disposable import staging budget is exhausted")


def stage_name(slot, operation_id, role):
    return f"{NAME_PREFIX}{slot}-{operation_id}-{role}.stage"


def reserve_copy(activation, slot, operation_id, role):
    directory = activation.root / BUDGET / slot
    if directory.is_symlink() or not directory.is_dir():
        raise integrity()
    for attempt in COPY_ATTEMPTS:
        marker = directory / f"{role}-copy-{attempt}"
        try:
            with marker.open("xb") as handle:
                handle.flush()
                os.fsync(handle.fileno())
        except FileExistsError:
            if marker.is_symlink() or not marker.is_file() or marker.stat().st_size != 0:
                raise integrity() from None
            continue
        sync_directory(directory)
        return activation.root / "staging" / f"{NAME_PREFIX}{slot}-{operation_id}-{role}-{attempt}.publish"
    raise Problem(503, "import_publication_budget_exhausted", "storage", "Import copy attempts are exhausted")


class EvidenceImportReceipt(ContractModel):
    schema_version: Literal[1] = 1
    status: Literal["pending", "committed"]
    logical_name: str = Field(min_length=1, max_length=255)
    admitted_case_revision: int = Field(strict=True, ge=2)
    original: ArtifactAssociation
    extracted: ArtifactAssociation | None
    original_content_reused: bool = Field(strict=True)
    record_count: int = Field(strict=True, ge=0, le=10000)
    derivation: Derivation
    origin: Location | None


class Member(ContractModel):
    role: Literal["original", "extracted"]
    association_id: UUID
    artifact_id: UUID
    sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    bytes: int = Field(strict=True, ge=0, le=MAX_OUTPUT)
    stage: str = Field(max_length=100)


class ImportEnvelope(ContractModel):
    version: Literal[1]
    activation: str = Field(pattern=r"^[0-9a-f]{64}$")
    operation_id: UUID
    slot: str
    receipt: EvidenceImportReceipt
    members: list[Member] = Field(min_length=1, max_length=2)


def authorize(conn, context, case_id, *, locked):
    suffix = " FOR SHARE" if locked else ""
    principal = conn.execute(text("SELECT id FROM principals WHERE id=:id AND token_hash=:token" + suffix),
                             {"id": context.principal_id, "token": context.token_digest}).scalar_one_or_none()
    if principal is None:
        raise HTTPException(401, headers={"WWW-Authenticate": "Bearer"})
    grant = conn.execute(text("SELECT can_write FROM case_grants WHERE principal_id=:id AND case_id=:case" + suffix),
                         {"id": context.principal_id, "case": case_id}).scalar_one_or_none()
    if grant is not True:
        raise HTTPException(403)


def operation_key(principal_id, case_id, key):
    return {"p": principal_id, "o": f"import:v1:{case_id}", "k": key}


def journal_row(conn, identity, *, locked):
    if locked:
        lock(conn, f"idem:{identity['p']}:{identity['o']}:{identity['k']}")
    return conn.execute(text("SELECT body_hash,response,status FROM idempotency WHERE principal_id=:p AND operation=:o AND key=:k"
                             + (" FOR UPDATE" if locked else "")), identity).mappings().one_or_none()


def read_envelope(row, activation, case_id, fingerprint=None, *, slots=None):
    if fingerprint is not None and row["body_hash"] != fingerprint:
        raise Problem(409, "idempotency_conflict", "conflict", "Idempotency key was used with different input")
    try:
        envelope = ImportEnvelope.model_validate(row["response"])
    except ValueError:
        raise integrity() from None
    receipt = envelope.receipt
    expected = [("original", receipt.original)]
    if receipt.extracted is not None:
        expected.append(("extracted", receipt.extracted))
    allowed = SLOTS
    if isinstance(activation, ApplicationActivation):
        if slots is None:
            raise application_unavailable()
        allowed = slots
        if envelope.slot in allowed:
            activation.check_reserved_slot(envelope.slot)
    if (envelope.activation != activation.identity or envelope.slot not in allowed or len(expected) != len(envelope.members)
            or row["status"] != (201 if receipt.status == "committed" else 202)
            or envelope.operation_id != receipt.original.id
            or len({member.association_id for member in envelope.members}) != len(expected)
            or len({member.sha256 for member in envelope.members}) != len(expected)):
        raise integrity()
    for member, (role, association) in zip(envelope.members, expected):
        if (member.role != role or association.case_id != case_id or association.publication_status != receipt.status
                or (member.association_id, member.artifact_id, member.sha256, member.bytes)
                != (association.id, association.artifact_id, association.sha256, association.bytes)
                or member.stage != stage_name(envelope.slot, envelope.operation_id, role)
                or member.bytes > (MAX_INPUT if role == "original" else MAX_OUTPUT)):
            raise integrity()
    final_artifact = (receipt.extracted or receipt.original).artifact_id
    if (receipt.derivation.input_artifact_ids != [receipt.original.artifact_id]
            or receipt.derivation.output_artifact_id != final_artifact):
        raise integrity()
    if receipt.original.bytes:
        origin = receipt.origin
        if origin is None or (origin.association_id, origin.sha256, origin.kind, origin.start, origin.end) != (
                receipt.original.id, receipt.original.sha256, "bytes", 0, receipt.original.bytes):
            raise integrity()
    elif receipt.origin is not None:
        raise integrity()
    return envelope


def check_members(conn, envelope):
    """Verify every association/stage binding under row locks before file access."""
    receipt = envelope.receipt
    for member in sorted(envelope.members, key=lambda item: item.association_id):
        stage = conn.execute(text("SELECT stage_name FROM artifact_associations WHERE id=:id FOR UPDATE"),
                             {"id": member.association_id}).scalar_one_or_none()
        if stage != member.stage:
            raise integrity()
        expected = receipt.original if member.role == "original" else receipt.extracted
        current = ArtifactAssociation.model_validate(evidence.association(conn, member.association_id))
        if current != expected:
            raise integrity()


def write_stage(activation, name, payload, sha256):
    path = activation.root / "staging" / name
    with path.open("xb") as output:
        if output.write(payload) != len(payload):
            raise OSError("Short stage write")
        output.flush()
        os.fsync(output.fileno())
    sync_directory(path.parent)
    if not evidence.verify_file(path, sha256, len(payload)):
        raise integrity()


def insert_artifacts(conn, payloads):
    artifact_ids = {}
    for sha256, payload in sorted(payloads.items()):
        conn.execute(text("INSERT INTO artifacts(id,sha256,bytes) VALUES(:id,:hash,:size) ON CONFLICT(sha256) DO NOTHING"),
                     {"id": uuid4(), "hash": sha256, "size": len(payload)})
        row = conn.execute(text("SELECT id,bytes FROM artifacts WHERE sha256=:hash"), {"hash": sha256}).one()
        if row.bytes != len(payload):
            raise integrity()
        artifact_ids[sha256] = row.id
    return artifact_ids


def insert_member(conn, activation, slot, operation_id, case_id, role, name, media_type, capture, artifact_id, sha256, payload):
    association_id = operation_id if role == "original" else uuid4()
    stage = stage_name(slot, operation_id, role)
    write_stage(activation, stage, payload, sha256)
    conn.execute(text("""INSERT INTO artifact_associations(id,case_id,artifact_id,source_id,original_name,media_type,
        captured_at,captured_at_original,captured_at_offset,captured_at_provenance,publication_status,stage_name)
        VALUES(:id,:case,:artifact,:source,:name,:mime,:captured_at,:captured_at_original,
        :captured_at_offset,:captured_at_provenance,'pending',:stage)"""),
        {"id": association_id, "case": case_id, "artifact": artifact_id, "source": uuid4(), "name": name,
         "mime": media_type, "stage": stage, **capture})
    return Member(role=role, association_id=association_id, artifact_id=artifact_id, sha256=sha256, bytes=len(payload), stage=stage)


def admit(engine, activation, context, case_id, identity, fingerprint, expected_revision, extracted, capture):
    ready_to_commit = False
    if isinstance(activation, ApplicationActivation):
        require_context(context, identity.get("p"))
        if not valid_key(identity.get("k")) or identity != operation_key(context.principal_id, case_id, identity["k"]):
            raise application_unavailable()
    try:
        with engine.begin() as conn:
            if isinstance(activation, ApplicationActivation):
                activation.check_connection(conn)
            authorize(conn, context, case_id, locked=True)
            previous = journal_row(conn, identity, locked=True)
            slots = activation.slots(conn) if isinstance(activation, ApplicationActivation) else None
            if previous is not None:
                return read_envelope(previous, activation, case_id, fingerprint, slots=slots).receipt
            revision = conn.execute(text("SELECT revision FROM cases WHERE id=:id FOR UPDATE"), {"id": case_id}).scalar_one()
            if revision != expected_revision:
                raise Problem(409, "stale_revision", "conflict", "Case revision is stale")
            slot = reserve_slot(activation, slots) if isinstance(activation, ApplicationActivation) else reserve_slot(activation)
            original_sha, extracted_sha = extracted.artifact.sha256, extracted.extracted_artifact.sha256
            if original_sha == extracted_sha and extracted.original != extracted.extracted:
                raise integrity()
            reused = conn.execute(text("""SELECT EXISTS(SELECT 1 FROM artifact_associations a
                JOIN artifacts b ON b.id=a.artifact_id WHERE a.case_id=:case AND b.sha256=:sha AND a.publication_status='committed')"""),
                {"case": case_id, "sha": original_sha}).scalar_one()
            ids = insert_artifacts(conn, {original_sha: extracted.original, extracted_sha: extracted.extracted})
            operation_id = extracted.origin.association_id if extracted.origin is not None else uuid4()
            members = [insert_member(conn, activation, slot, operation_id, case_id, "original", extracted.original_name,
                                     extracted.media_type, capture, ids[original_sha], original_sha, extracted.original)]
            if original_sha != extracted_sha:
                name = "extracted.json" if extracted.extracted_media_type == "application/json" else "extracted.txt"
                members.append(insert_member(conn, activation, slot, operation_id, case_id, "extracted", name,
                    extracted.extracted_media_type, parse_capture(None), ids[extracted_sha], extracted_sha, extracted.extracted))
            associations = [ArtifactAssociation.model_validate(evidence.association(conn, member.association_id)) for member in members]
            derivation = extracted.lineage.to_model()
            derivation.input_artifact_ids = [ids[original_sha]]
            derivation.output_artifact_id = ids[extracted_sha]
            derivation.id = uuid5(import_core.NAMESPACE, ":".join((str(ids[original_sha]), original_sha,
                                  str(ids[extracted_sha]), extracted_sha, derivation.options_sha256)))
            receipt = EvidenceImportReceipt(status="pending", logical_name=extracted.logical_name,
                admitted_case_revision=revision + 1, original=associations[0],
                extracted=associations[1] if len(associations) == 2 else None, original_content_reused=reused,
                record_count=extracted.record_count, derivation=derivation,
                origin=extracted.origin.to_model() if extracted.origin is not None else None)
            envelope = ImportEnvelope(version=1, activation=activation.identity, operation_id=operation_id, slot=slot,
                                      receipt=receipt, members=members)
            conn.execute(text("UPDATE cases SET revision=revision+1,updated_at=now() WHERE id=:id"), {"id": case_id})
            conn.execute(text("""INSERT INTO idempotency(principal_id,operation,key,body_hash,response,status)
                VALUES(:p,:o,:k,:hash,CAST(:response AS jsonb),202)"""),
                {**identity, "hash": fingerprint, "response": envelope.model_dump_json()})
            ready_to_commit = True
        return receipt
    except (OSError, SQLAlchemyError):
        if ready_to_commit:
            raise Problem(503, "import_admission_unconfirmed", "storage", "Admission is unconfirmed. Replay the exact request with the same key.", True) from None
        raise


def complete_import(engine, activation, principal_id, case_id, key, *, context=None, fingerprint=None):
    """One exact receipt transaction. The CLI supplies no request authority context."""
    if isinstance(activation, ApplicationActivation):
        require_context(context, principal_id)
        if not valid_key(key):
            raise application_unavailable()
    identity = operation_key(principal_id, case_id, key)
    checked_receipt = None
    try:
        with engine.begin() as conn:
            if isinstance(activation, ApplicationActivation):
                activation.check_connection(conn)
            if context is not None:
                authorize(conn, context, case_id, locked=True)
            row = journal_row(conn, identity, locked=True)
            if row is None:
                return None
            slots = activation.slots(conn) if isinstance(activation, ApplicationActivation) else None
            envelope = read_envelope(row, activation, case_id, fingerprint, slots=slots)
            checked_receipt = envelope.receipt
            if checked_receipt.status == "committed":
                return checked_receipt
            check_members(conn, envelope)
            activation.check_root()
            if isinstance(activation, ApplicationActivation):
                activation.check_member_files(envelope)
            directory = activation.root / BUDGET / envelope.slot
            if directory.is_symlink() or not directory.is_dir():
                raise integrity()
            members = sorted(envelope.members, key=lambda item: item.sha256)
            for member in members:
                lock(conn, "blob:" + member.sha256)
            for member in members:
                if not evidence.publish_file(activation.root, member.stage, member.sha256, member.bytes,
                        temporary_path=lambda member=member: reserve_copy(activation, envelope.slot, envelope.operation_id, member.role),
                        sync_directory=sync_directory):
                    raise integrity()
            associations = {}
            for member in envelope.members:
                changed = conn.execute(text("""UPDATE artifact_associations SET publication_status='committed', revision=revision+1
                    WHERE id=:id AND publication_status='pending'"""), {"id": member.association_id}).rowcount
                if changed != 1:
                    raise integrity()
                associations[member.role] = ArtifactAssociation.model_validate(evidence.association(conn, member.association_id))
            receipt = envelope.receipt.model_copy(update={"status": "committed", "original": associations["original"],
                                                         "extracted": associations.get("extracted")})
            envelope.receipt = receipt
            conn.execute(text("""UPDATE idempotency SET response=CAST(:response AS jsonb),status=201
                WHERE principal_id=:p AND operation=:o AND key=:k"""), {**identity, "response": envelope.model_dump_json()})
        return receipt
    except (OSError, SQLAlchemyError):
        if context is None:
            raise  # Operator recovery preserves its explicit unconfirmed result.
        if checked_receipt is None:
            raise Problem(503, "import_recheck_unavailable", "storage",
                          "Current import authority and receipt could not be verified", True) from None
        if checked_receipt.status != "pending":
            raise
        # Only this transaction's authority/key-verified snapshot may be exposed.
        return checked_receipt


def import_problem(error):
    unsupported = {"unsupported_media_type", "unsupported_extension", "format_mismatch"}
    if error.code in unsupported:
        status = 415
    elif error.code.endswith("_limit"):
        status = 413
    else:
        status = 422
    message = error.message
    hints = []
    for name in ("byte_offset", "line", "column"):
        value = getattr(error, name)
        if type(value) is int and 0 <= value <= MAX_OUTPUT:
            hints.append(f"{name}={value}")
    if hints:
        message = f"{message} ({', '.join(hints)})"
    return Problem(status, error.code, "validation", message)


def valid_key(key):
    return type(key) is str and re.fullmatch(KEY_PATTERN, key) is not None


def request_metadata(request, key, logical_name, captured_at, limit):
    fields = [name for name, _ in request.query_params.multi_items()]
    if (not set(fields) <= {"logical_name", "captured_at", "expected_revision"}
            or len(set(fields)) != len(fields) or not valid_key(key)
            or len(request.headers.getlist("idempotency-key")) != 1
            or len(request.headers.getlist("authorization")) > 1):
        raise invalid_body()
    media_types = request.headers.getlist("content-type")
    encodings = request.headers.getlist("content-encoding")
    lengths = request.headers.getlist("content-length")
    if len(media_types) > 1 or len(encodings) > 1 or len(lengths) > 1:
        raise invalid_body()
    if encodings and encodings[0].lower() != "identity":
        raise Problem(415, "unsupported_content_encoding", "validation", "Use an identity-encoded body")
    length = None
    if lengths:
        if not re.fullmatch(r"[0-9]{1,20}", lengths[0]):
            raise invalid_body()
        length = int(lengths[0])
        if length > limit:
            raise Problem(413, "byte_limit", "validation", "Import body exceeds the byte limit")
    try:
        name = import_core.validate_name(logical_name)
        mime, _ = import_core.validate_media(name, media_types[0] if media_types else "")
    except import_core.ImportFailure as error:
        raise import_problem(error) from None
    try:
        capture = parse_capture(captured_at)
    except (ValueError, TypeError):
        raise Problem(422, "invalid_capture_time", "validation", "captured_at requires RFC3339 with an offset") from None
    return name, mime, capture, length


async def receive_body(request, limit, length):
    data = bytearray()
    frames = 0
    try:
        async with asyncio.timeout(30):
            while True:
                event = await request.receive()
                if event["type"] != "http.request":
                    raise invalid_body()
                chunk = event.get("body", b"")
                if chunk:
                    frames += 1
                    if frames > MAX_FRAMES:
                        raise Problem(413, "import_frame_limit", "validation", "Import body exceeds the frame limit")
                    if len(chunk) > limit - len(data):
                        raise Problem(413, "byte_limit", "validation", "Import body exceeds the byte limit")
                    data.extend(chunk)
                if not event.get("more_body", False):
                    break
    except TimeoutError:
        raise Problem(408, "import_receive_timeout", "validation", "Import body did not arrive within the intake deadline", True) from None
    if length is not None and len(data) != length:
        raise invalid_body()
    return bytes(data)


async def receive_disconnect(request):
    """Observe one post-body event; unexpected input also refuses handoff."""
    try:
        await request.receive()
    except Exception:
        pass
    return True


class ImportService:
    """Track each slot until its last submitted thread operation physically ends."""
    def __init__(self, settings, engine):
        self.settings = settings
        self.engine = engine
        self.activation = None
        self.closed = False
        self.slots = 0
        self.tasks = set()

    async def activate(self, manifest):
        application = self.settings is not None and getattr(self.settings, "imports", None) is not None
        if application:
            if manifest is not None:
                raise application_unavailable()
            try:
                activation = await run_in_threadpool(ApplicationActivation.load, self.settings)
                await run_in_threadpool(activation.check_database, self.engine())
            except (Problem, OSError, ValueError, SQLAlchemyError, RuntimeError):
                return
            self.activation = activation
            return
        if manifest is None:
            return
        try:
            activation = Activation.load(manifest, self.settings)
            await run_in_threadpool(activation.check_database, self.engine())
        except Problem:
            return
        self.activation = activation

    def require_activation(self):
        if self.activation is None or self.closed:
            if self.settings is not None and getattr(self.settings, "imports", None) is not None:
                raise application_unavailable()
            raise unavailable()
        if isinstance(self.activation, ApplicationActivation):
            self.activation.read_slots(durable=False)
        else:
            self.activation.check_root()

    def acquire(self):
        if isinstance(self.activation, ApplicationActivation):
            # The synchronous dependency and protected thread transactions carry
            # the filesystem checks. This event-loop handoff only spends a slot.
            if self.closed:
                raise application_unavailable()
        else:
            self.require_activation()
        if self.slots >= 2:
            raise Problem(429, "import_capacity", "validation", "Both import slots are occupied", True)
        self.slots += 1

    def submit(self, function, *args, **kwargs):
        if self.closed:
            raise unavailable()
        task = asyncio.create_task(run_in_threadpool(function, *args, **kwargs))
        self.tasks.add(task)
        task.add_done_callback(self.tasks.discard)
        return task

    def release(self, task):
        def finished(work):
            if work is not None and not work.cancelled():
                work.exception()  # Retrieve a detached worker's outcome.
            self.slots -= 1

        if task is not None and not task.done():
            task.add_done_callback(finished)
        else:
            finished(task)

    async def close(self):
        self.closed = True
        if self.tasks:
            _, pending = await asyncio.wait(tuple(self.tasks), timeout=10)
            if pending:
                raise RuntimeError("Import workers remain unsettled")
        if self.slots:
            raise RuntimeError("Import requests remain unsettled")

    def preflight(self, context, case_id):
        with self.engine().connect() as conn:
            if isinstance(self.activation, ApplicationActivation):
                require_context(context)
                self.activation.check_connection(conn)
            authorize(conn, context, case_id, locked=False)

    def prepare(self, context, case_id, identity, fingerprint, original, name, mime, limit):
        if isinstance(self.activation, ApplicationActivation):
            require_context(context, identity.get("p"))
            if identity != operation_key(context.principal_id, case_id, identity.get("k")) or not valid_key(identity.get("k")):
                raise application_unavailable()
        with self.engine().begin() as conn:
            if isinstance(self.activation, ApplicationActivation):
                self.activation.check_connection(conn)
            authorize(conn, context, case_id, locked=True)
            previous = journal_row(conn, identity, locked=False)
            slots = self.activation.slots(conn) if isinstance(self.activation, ApplicationActivation) else None
            if previous is not None:
                return read_envelope(previous, self.activation, case_id, fingerprint, slots=slots).receipt, None
        chunks = (original[start:start + 65536] for start in range(0, len(original), 65536))
        try:
            result = import_core.import_chunks(chunks, logical_name=name, media_type=mime, association_id=uuid4(),
                                              limits=import_core.ImportLimits(max_bytes=limit, max_output_bytes=MAX_OUTPUT))
        except import_core.ImportFailure as error:
            raise import_problem(error) from None
        return None, result

    def settle(self, context, case_id, key, identity, fingerprint, revision, capture, previous, extracted):
        if previous is None:
            admit(self.engine(), self.activation, context, case_id, identity, fingerprint, revision, extracted, capture)
        published = complete_import(self.engine(), self.activation, context.principal_id, case_id, key,
                                    context=context, fingerprint=fingerprint)
        if published is None:
            raise integrity()
        return published


RAW_BODY = {"requestBody": {"required": True, "content": {
    mime: {"schema": {"type": "string", "format": "binary"}} for mime in import_core.FORMATS
}}}


def build_router(service, event_principal):
    router = APIRouter()

    @router.post("/api/v1/cases/{case_id}/imports", response_model=EvidenceImportReceipt, status_code=201,
                 dependencies=[Depends(service.require_activation)], openapi_extra=RAW_BODY,
                 responses={202: {"model": EvidenceImportReceipt}, 408: {"model": ErrorEnvelope},
                            429: {**ERROR_RESPONSES[429], "description": "Import concurrency limit reached"}},
                 operation_id="import_case_evidence")
    async def import_case(case_id: UUID, request: Request, context=Depends(event_principal),
                          expected_revision: int = Query(ge=1, le=2147483646),
                          logical_name: str = Query(min_length=1, max_length=255),
                          captured_at: str | None = Query(default=None, max_length=40),
                          key: str = Header(alias="Idempotency-Key", min_length=1, max_length=128)):
        limit = min(service.settings.upload_limit, MAX_INPUT)
        name, mime, capture, length = request_metadata(request, key, logical_name, captured_at, limit)
        service.acquire()
        work = None
        watcher = None
        disconnected = False

        async def watch_disconnect():
            nonlocal disconnected
            disconnected = await receive_disconnect(request)

        try:
            work = service.submit(service.preflight, context, case_id)
            await asyncio.shield(work)
            original = await receive_body(request, limit, length)
            watcher = asyncio.create_task(watch_disconnect())
            identity = operation_key(context.principal_id, case_id, key)
            fingerprint = digest({"domain": "import-v1", "case": str(case_id), "sha256": hashlib.sha256(original).hexdigest(),
                                  "bytes": len(original), "name": name, "mime": mime, "captured_at": captured_at,
                                  "expected_revision": expected_revision})
            work = service.submit(service.prepare, context, case_id, identity, fingerprint, original, name, mime, limit)
            previous, extracted = await asyncio.shield(work)
            # The receive watcher and this handoff share the event loop. Once
            # checked, submit without yielding. After this point work owns its
            # outcome even if the response or caller is subsequently lost.
            if disconnected:
                raise invalid_body()
            work = service.submit(service.settle, context, case_id, key, identity, fingerprint,
                                  expected_revision, capture, previous, extracted)
            receipt = await asyncio.shield(work)
            return JSONResponse(receipt.model_dump(mode="json"), status_code=201 if receipt.status == "committed" else 202)
        finally:
            service.release(work)
            if watcher is not None:
                watcher.cancel()
                with suppress(asyncio.CancelledError):
                    await watcher

    return router

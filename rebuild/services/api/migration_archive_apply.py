"""Trusted supplied-case apply with atomic source marker and recoverable publish."""
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
from uuid import NAMESPACE_URL, UUID, uuid4, uuid5

from sqlalchemy import text

from packages.contracts.migration.legacy_case import project_legacy_case
from services.api import evidence
from services.api.errors import Problem
from services.api.migration_archive_observation import observe_published_legacy_case_archive
from services.api.streams import PrincipalContext

PURPOSE = "legacy-case-archive-apply-v1"
NAME = "legacy-defensive-case.json"
MIME = "application/json"

TOKEN_SQL = "SELECT id FROM principals WHERE id=:principal AND token_hash=:token FOR SHARE"
GRANT_SQL = "SELECT can_write FROM case_grants WHERE principal_id=:principal AND case_id=:case FOR SHARE"
JOURNAL_SQL = """SELECT principal_id,body_hash,response,status FROM idempotency
    WHERE operation=:operation AND key=:key ORDER BY principal_id LIMIT 2 FOR UPDATE"""
CASE_SQL = "SELECT id,revision,title,objective,created_at,policy_profile_ref FROM cases WHERE id=:case FOR UPDATE"
ASSOCIATION_SQL = """SELECT a.id,a.case_id,a.source_id,a.artifact_id,a.revision,a.publication_status,
    a.stage_name,a.original_name,a.media_type,b.sha256,b.bytes FROM artifact_associations a
    JOIN artifacts b ON b.id=a.artifact_id WHERE a.id=:association FOR UPDATE OF a"""


class LegacyCaseApplyError(ValueError):
    def __init__(self, code):
        self.code = code
        super().__init__({"invalid_context": "Supply an authorized isolated apply context.",
            "invalid_source": "Supply a bounded supported legacy case export.",
            "forbidden": "Current case application authority is unavailable.",
            "conflict": "The selected source or destination conflicts with retained state.",
            "unconfirmed": "Application settlement could not be confirmed; retain state and retry after inspection."}[code])


def _json(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=True, separators=(",", ":"))


def _hash(value):
    return hashlib.sha256(_json(value).encode()).hexdigest()


def _uuid(value):
    if type(value) is not UUID or type(value.int) is not int or not 0 < value.int < 2**128:
        raise LegacyCaseApplyError("conflict")
    return UUID(int=value.int)


def _live(conn):
    return conn.closed is False and conn.invalidated is False


def _ready(conn):
    if (not _live(conn) or conn.dialect.name != "postgresql" or conn.get_isolation_level() != "READ COMMITTED"
            or not _live(conn)):
        raise LegacyCaseApplyError("unconfirmed")


def _execute(conn, sql, params):
    if not _live(conn):
        raise LegacyCaseApplyError("unconfirmed")
    return conn.execute(text(sql), dict(params))


def _one(conn, sql, params):
    result = _execute(conn, sql, params)
    try:
        rows = result.mappings().fetchmany(2)
        if len(rows) > 1:
            raise LegacyCaseApplyError("conflict")
        return dict(rows[0]) if rows else None
    finally:
        result.close()


def _run(conn, sql, params):
    result = _execute(conn, sql, params)
    try:
        return result.rowcount
    finally:
        result.close()


def _lock(conn, namespace):
    value = int.from_bytes(hashlib.sha256(namespace.encode()).digest()[:8], "big", signed=True)
    _run(conn, "SELECT pg_advisory_xact_lock(:value)", {"value": value})


@dataclass(frozen=True, slots=True)
class _Scope:
    principal: UUID
    token: str
    key: str
    fingerprint: str
    case: UUID
    association: UUID
    source: UUID

    def params(self):
        return {"principal": self.principal, "token": self.token, "operation": PURPOSE,
                "key": self.key, "case": self.case, "association": self.association}


@dataclass(frozen=True, slots=True)
class _State:
    artifact: UUID
    owner: UUID
    publication: str
    stage: str
    association_revision: int
    case_revision: int


@dataclass(frozen=True, slots=True)
class LegacyCaseApplyOutcome:
    status: str
    replayed: bool
    case_id: UUID
    association_id: UUID
    artifact_id: UUID
    sha256: str
    bytes: int
    mapping_version: str
    unmapped_fields: tuple[str, ...]
    unassessed_state: tuple[str, ...]
    source_system: str
    source_id: str

    def metadata(self):
        return {"schema_version": 1, "status": self.status, "replayed": self.replayed,
            "case_id": str(self.case_id), "association_id": str(self.association_id), "artifact_id": str(self.artifact_id),
            "sha256": self.sha256, "bytes": self.bytes, "mapping_version": self.mapping_version,
            "source": {"source_system": self.source_system, "source_entity": "defensive_cases", "source_id": self.source_id},
            "bounded_projection_complete": self.status == "applied", "complete": False,
            "unmapped_fields": list(self.unmapped_fields), "unassessed_state": list(self.unassessed_state),
            "provenance_authenticity": "unverified", "production_migration": "unverified", "cutover": "unverified"}


def _authorize(conn, scope, *, write):
    principal = _one(conn, TOKEN_SQL, scope.params())
    if principal is None or _uuid(principal["id"]) != scope.principal:
        raise LegacyCaseApplyError("forbidden")
    if write:
        grant = _one(conn, GRANT_SQL, scope.params())
        if grant is None or grant["can_write"] is not True:
            raise LegacyCaseApplyError("forbidden")


def _receipt(scope, artifact):
    return {"schema_version": 1, "purpose": PURPOSE, "case": str(scope.case),
            "association": str(scope.association), "source": str(scope.source), "artifact": str(artifact)}


def _stage_name(value):
    if type(value) is not str or len(value) != 42 or not value.endswith(".stage"):
        return False
    try:
        parsed = UUID(value[:-6])
        return parsed.int != 0 and str(parsed) + ".stage" == value
    except ValueError:
        return False


def _load(conn, scope, projection):
    journal = _one(conn, JOURNAL_SQL, scope.params())
    case = _one(conn, CASE_SQL, scope.params())
    association = _one(conn, ASSOCIATION_SQL, scope.params())
    if journal is None or case is None or association is None:
        raise LegacyCaseApplyError("conflict")
    _authorize(conn, scope, write=True)
    artifact, owner = _uuid(association["artifact_id"]), _uuid(journal["principal_id"])
    candidate = projection.candidate
    response = journal["response"]
    expected = _receipt(scope, artifact)
    stage = association["stage_name"]
    if (type(response) is not dict or len(response) != len(expected) or any(type(key) is not str for key in response)
            or set(response) != set(expected) or any(type(response[key]) is not type(value) or response[key] != value for key, value in expected.items())
            or journal["body_hash"] != scope.fingerprint or type(journal["status"]) is not int or journal["status"] not in (201, 202)
            or _uuid(case["id"]) != scope.case or case["title"] != candidate.title or case["objective"] != candidate.objective
            or case["created_at"] != candidate.created_at or case["policy_profile_ref"] != "local"
            or type(case["revision"]) is not int or case["revision"] < 1
            or _uuid(association["id"]) != scope.association or _uuid(association["case_id"]) != scope.case
            or _uuid(association["source_id"]) != scope.source or association["sha256"] != projection.original_sha256
            or type(association["bytes"]) is not int or association["bytes"] != len(projection.original_bytes)
            or association["original_name"] != NAME or association["media_type"] != MIME
            or type(association["revision"]) is not int or association["revision"] < 1
            or association["publication_status"] not in ("pending", "committed")
            or not _stage_name(stage)
            or journal["status"] == 201 and association["publication_status"] != "committed"):
        raise LegacyCaseApplyError("conflict")
    return _State(artifact, owner, association["publication_status"], stage, association["revision"], case["revision"])


def _seed(engine, scope, projection):
    with engine.begin() as conn:
        _ready(conn)
        _lock(conn, PURPOSE + ":" + scope.key)
        _authorize(conn, scope, write=False)
        journal = _one(conn, JOURNAL_SQL, scope.params())
        if journal is not None:
            _load(conn, scope, projection)
            return True
        if _one(conn, CASE_SQL, scope.params()) is not None or _one(conn, ASSOCIATION_SQL, scope.params()) is not None:
            raise LegacyCaseApplyError("conflict")
        candidate = projection.candidate
        _run(conn, """INSERT INTO cases(id,revision,title,objective,policy_profile_ref,created_at)
            VALUES(:case,1,:title,:objective,'local',:created)""",
            {**scope.params(), "title": candidate.title, "objective": candidate.objective, "created": candidate.created_at})
        _run(conn, "INSERT INTO case_grants(principal_id,case_id,can_write) VALUES(:principal,:case,true)", scope.params())
        _lock(conn, "blob:" + projection.original_sha256)
        _run(conn, "INSERT INTO artifacts(id,sha256,bytes) VALUES(:id,:hash,:size) ON CONFLICT(sha256) DO NOTHING",
             {"id": uuid4(), "hash": projection.original_sha256, "size": len(projection.original_bytes)})
        artifact = _one(conn, "SELECT id,bytes FROM artifacts WHERE sha256=:hash", {"hash": projection.original_sha256})
        if artifact is None or type(artifact["bytes"]) is not int or artifact["bytes"] != len(projection.original_bytes):
            raise LegacyCaseApplyError("conflict")
        artifact_id = _uuid(artifact["id"])
        _run(conn, """INSERT INTO artifact_associations(id,case_id,artifact_id,source_id,original_name,
            media_type,publication_status,stage_name) VALUES(:association,:case,:artifact,:source,:name,:mime,'pending',:stage)""",
            {**scope.params(), "artifact": artifact_id, "source": scope.source, "name": NAME, "mime": MIME, "stage": str(uuid4()) + ".stage"})
        _run(conn, """INSERT INTO idempotency(principal_id,operation,key,body_hash,response,status)
            VALUES(:principal,:operation,:key,:hash,CAST(:response AS jsonb),202)""",
            {**scope.params(), "hash": scope.fingerprint, "response": _json(_receipt(scope, artifact_id))})
        _load(conn, scope, projection)
    return False


def _write_stage(root, original):
    name = str(uuid4()) + ".stage"
    descriptor = os.open(root / "staging" / name,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0), 0o600)
    with os.fdopen(descriptor, "wb") as output:
        if output.write(original) != len(original):
            raise OSError("Short supplied archive staging write")
        output.flush()
        os.fsync(output.fileno())
    return name


def _publish(engine, root, scope, projection):
    known = None
    try:
        with engine.begin() as conn:
            _ready(conn)
            _lock(conn, PURPOSE + ":" + scope.key)
            _authorize(conn, scope, write=False)
            state = _load(conn, scope, projection)
            try:
                if (state.publication == "pending" and not evidence.verify_file(root / "blobs" / projection.original_sha256,
                        projection.original_sha256, len(projection.original_bytes))
                        and not evidence.verify_file(root / "staging" / state.stage,
                            projection.original_sha256, len(projection.original_bytes))):
                    stage = _write_stage(root, projection.original_bytes)
                    if _run(conn, "UPDATE artifact_associations SET stage_name=:stage WHERE id=:association AND publication_status='pending'",
                            {**scope.params(), "stage": stage}) != 1:
                        raise LegacyCaseApplyError("unconfirmed")
                evidence.publish(conn, root, scope.association)
            except (Problem, OSError) as error:
                if isinstance(error, Problem) and (error.status != 503 or error.code != "publication_unavailable"):
                    raise LegacyCaseApplyError("unconfirmed") from None
                known = error
                raise
            settled = _load(conn, scope, projection)
            if settled.publication != "committed":
                raise LegacyCaseApplyError("unconfirmed")
            _authorize(conn, scope, write=True)
            if _run(conn, """UPDATE idempotency SET status=201 WHERE principal_id=:owner AND operation=:operation AND key=:key""",
                    {**scope.params(), "owner": state.owner}) != 1:
                raise LegacyCaseApplyError("unconfirmed")
    except (Problem, OSError) as error:
        if error is not known:
            raise LegacyCaseApplyError("unconfirmed") from None


def apply_legacy_case_archive(engine, artifact_root, principal, *, original_bytes, source_system, source_id, created_at):
    """Trusted initialization, repeat or partial recovery; no legacy acquisition.

    Caller supplies an authorized isolated engine, trusted private normal-core
    artifact root, configured timeouts/schema and serialized filesystem ownership.
    Uses existing evidence publication semantics, not the optional PR72 profile.
    """
    code = None
    try:
        if type(principal) is not PrincipalContext or not isinstance(artifact_root, Path) or not artifact_root.is_absolute():
            raise ValueError()
        values = vars(principal)
        if type(values) is not dict or len(values) != 2 or any(type(key) is not str for key in values) or set(values) != {"principal_id", "token_digest"}:
            raise ValueError()
        principal_id, token = _uuid(values["principal_id"]), values["token_digest"]
        if type(token) is not str or re.fullmatch(r"[0-9a-f]{64}", token) is None or not callable(engine.begin) or not callable(engine.connect):
            raise ValueError()
        context, root = PrincipalContext(principal_id, token), Path(str(artifact_root))
    except Exception:
        code = "invalid_context"
    if code:
        raise LegacyCaseApplyError(code)
    projection = None
    try:
        projection = project_legacy_case(original_bytes, source_system=source_system, source_id=source_id, created_at=created_at)
        if "\x00" in projection.candidate.title or "\x00" in projection.candidate.objective:
            projection = None
    except Exception:
        pass
    if projection is None:
        raise LegacyCaseApplyError("invalid_source")
    key = _hash([PURPOSE, projection.mapping_version, projection.source.source_system, projection.source.source_entity, projection.source.source_id])
    scope = _Scope(principal_id, token, key, _hash([key, projection.original_sha256, len(original_bytes)]),
        projection.candidate.id, uuid5(NAMESPACE_URL, PURPOSE + ":archive:" + key), uuid5(NAMESPACE_URL, PURPOSE + ":source:" + key))
    try:
        replayed = _seed(engine, scope, projection)
        _publish(engine, root, scope, projection)
        with engine.begin() as conn:
            _ready(conn)
            _lock(conn, PURPOSE + ":" + scope.key)
            _authorize(conn, scope, write=False)
            state = _load(conn, scope, projection)
        status = "pending"
        if state.publication == "committed":
            observed = observe_published_legacy_case_archive(engine, root, context, original_bytes=original_bytes,
                source_system=source_system, source_id=source_id, created_at=created_at,
                candidate_case_id=scope.case, association_id=scope.association)
            if (observed.artifact_id != state.artifact or observed.association_id != scope.association
                    or observed.association_revision != state.association_revision or observed.case_revision != state.case_revision):
                raise LegacyCaseApplyError("unconfirmed")
            with engine.begin() as conn:
                _ready(conn)
                _lock(conn, PURPOSE + ":" + scope.key)
                _authorize(conn, scope, write=False)
                if _load(conn, scope, projection) != state:
                    raise LegacyCaseApplyError("unconfirmed")
            status = "applied"
        outcome = LegacyCaseApplyOutcome(status, replayed, scope.case, scope.association, state.artifact,
            projection.original_sha256, len(original_bytes), projection.mapping_version, projection.unmapped_fields,
            projection.unassessed_state, projection.source.source_system, projection.source.source_id)
    except LegacyCaseApplyError as error:
        code = error.code
    except Exception:
        code = "unconfirmed"
    if code:
        raise LegacyCaseApplyError(code)
    return outcome

"""Offline Workbench stores. No application process, remote server or host database tools."""
from contextlib import contextmanager
from hashlib import sha256
import re
import subprocess
import threading
from uuid import UUID

from sqlalchemy import text

from infra.core import install_profile as profile, personal
from infra.core.install_profile import need
from infra.core.workbench_backup_stream import CHUNK
from services.api import db
from services.api.workbench import access

SCHEMA = db.GROUP5_MIGRATION
_LOCAL = ("workbench_document_generations", "workbench_document_passages", "workbench_index_requests",
          "workbench_tasks", "workbench_ide_leases", "workbench_connections", "workbench_connection_ops",
          "workbench_sync", "workbench_outbox", "workbench_inbox")
STORES = ("history", "core")
_SEEDS = {"interactive_shell_default_v1": "true", "asset_intercept_default_rules_v1": "done",
          **{f"intercept_default_rules_v{n}": "done" for n in (1, 2, 3)}}


def seed_flags(names):
    """Only the public, fixed Go seed markers prevent reapplying defaults on first launch."""
    need(type(names) is list and all(k in _SEEDS for k in names)
         and names == sorted(set(names)), "invalid_settings")
    return [{"key": k, "value": _SEEDS[k]} for k in names]


def _read_flags(conn):
    markers = dict(conn.execute(text("SELECT key, value FROM settings WHERE key = ANY(:names)"),
                                {"names": list(_SEEDS)}).all())
    need(all(_SEEDS[k] == v for k, v in markers.items()), "unsupported_settings")
    return sorted(markers)


def quiet(root, ids, ports, *, new=False):
    for name in STORES:
        path = root / name
        with ports.lock(path) as handle:
            receipt = profile.checked(path, ports, lock_handle=handle)
            need(receipt["installation_id"] == ids[name] and receipt["image_id"] == profile.IMAGE)
            state = profile.owned(path, receipt, ports)
            need(state["Running"] is False and state["Status"] == ("created" if new else "exited")
                 and state["Pid"] == 0 and state["ExitCode"] == 0 and state["OOMKilled"] is False,
                 "stop_unconfirmed")


@contextmanager
def _transfer(ports, receipt, name, *, loading):
    """Use only the verified container's local Unix socket. No password or dump file on argv."""
    args = [ports.docker, "--host", profile.HOST, "exec"]
    if loading:
        args.append("-i")
    args.append(receipt["container_id"])
    if loading:
        args += ["pg_restore", "--single-transaction", "--exit-on-error"]
    else:
        args += ["pg_dump", "--format=custom", "--compress=0", "-B"]
        if name == "history":
            args.append("--exclude-table-data=public.settings")
        else:
            args.extend("--exclude-table-data=public." + table for table in _LOCAL)
    args += ["--no-password", "--no-owner", "--no-acl", "--username", receipt["role"],
             "--dbname", receipt["database"]]
    process = subprocess.Popen(args, stdin=subprocess.PIPE if loading else subprocess.DEVNULL,
        stdout=subprocess.DEVNULL if loading else subprocess.PIPE, stderr=subprocess.DEVNULL,
        creationflags=subprocess.CREATE_NO_WINDOW)
    pipe = process.stdin if loading else process.stdout
    deadline = threading.Timer(300, process.kill)
    deadline.start()
    try:
        yield pipe
        pipe.close()
        need(process.wait(timeout=30) == 0, "database_transfer_failed")
    finally:
        deadline.cancel()
        if process.poll() is None:
            process.kill()
        process.wait(timeout=15)
        pipe.close()


@contextmanager
def _connection(settings):
    engine = db.engine_for(settings)
    try:
        with engine.begin() as conn:
            db.admit_runtime_connection(settings, engine, conn)
            conn.exec_driver_sql("SET LOCAL TIME ZONE 'UTC'")
            conn.exec_driver_sql("SET LOCAL statement_timeout = '60s'")
            yield conn
    finally:
        engine.dispose()


def _binding_privileges(conn, *, restored):
    # Migration 0010's fixed policy. Never replay source ACLs or repair the
    # source in place. pg_restore --no-acl defaults functions to PUBLIC EXECUTE.
    if restored:
        conn.exec_driver_sql("""REVOKE ALL ON TABLE public.owner_oidc_state,
            public.owner_oidc_history FROM PUBLIC""")
        conn.exec_driver_sql("""REVOKE ALL ON FUNCTION public.guard_owner_oidc_state(),
            public.record_owner_oidc_state(), public.retain_owner_oidc_history() FROM PUBLIC""")
    unexpected = conn.exec_driver_sql("""
        SELECT EXISTS (
            SELECT 1 FROM pg_catalog.pg_class c
            CROSS JOIN LATERAL pg_catalog.aclexplode(
                COALESCE(c.relacl,pg_catalog.acldefault('r',c.relowner))) a
            WHERE c.oid IN ('public.owner_oidc_state'::pg_catalog.regclass,
                            'public.owner_oidc_history'::pg_catalog.regclass)
              AND a.grantee<>c.relowner
        ) OR EXISTS (
            SELECT 1 FROM pg_catalog.pg_attribute col
            JOIN pg_catalog.pg_class c ON c.oid=col.attrelid
            CROSS JOIN LATERAL pg_catalog.aclexplode(col.attacl) a
            WHERE c.oid IN ('public.owner_oidc_state'::pg_catalog.regclass,
                            'public.owner_oidc_history'::pg_catalog.regclass)
              AND a.grantee<>c.relowner
        ) OR EXISTS (
            SELECT 1 FROM pg_catalog.pg_proc p
            CROSS JOIN LATERAL pg_catalog.aclexplode(
                COALESCE(p.proacl,pg_catalog.acldefault('f',p.proowner))) a
            WHERE p.oid IN ('public.guard_owner_oidc_state()'::pg_catalog.regprocedure,
                            'public.record_owner_oidc_state()'::pg_catalog.regprocedure,
                            'public.retain_owner_oidc_history()'::pg_catalog.regprocedure)
              AND a.grantee<>p.proowner
        )""").scalar_one()
    need(unexpected is False, "unexpected_owner_privileges")


def _check(conn, name, principal, *, restored=False):
    def empty(query):
        need(not conn.exec_driver_sql("SELECT EXISTS (" + query + ")").scalar_one(), "unsupported_state")

    empty("SELECT FROM pg_largeobject_metadata")
    empty("SELECT FROM pg_stat_activity WHERE datname=current_database() AND pid<>pg_backend_pid() "
          "AND backend_type='client backend'")
    if name == "history":
        # Settings include authentication material. Never copy them, even encrypted.
        if restored:
            empty("SELECT FROM settings")
        for table in ("llm_profiles", "notification_channels", "security_sources"):
            empty("SELECT FROM " + table)
        empty("""SELECT FROM mcp_servers WHERE enabled OR insecure OR url IS NOT NULL OR NOT (
            (name='ScopeSentry' AND transport='http' AND command IS NULL AND args='[]'::jsonb
             AND env='{"X-API-Key":""}'::jsonb) OR
            (name='browser' AND transport='stdio' AND command IS NOT DISTINCT FROM 'npx'
             AND args='["@playwright/mcp","--headless"]'::jsonb AND env='{}'::jsonb))""")
        return
    need(db.migration_at(conn) == SCHEMA, "wrong_schema")
    _binding_privileges(conn, restored=restored)
    if restored:
        for table in _LOCAL:
            empty("SELECT FROM " + table)
    need(conn.exec_driver_sql("SELECT id FROM principals").scalars().all() == [principal], "wrong_owner")
    scope = access.current(conn, principal)
    for table in ("provider_enrollments", "owner_oidc_state", "owner_oidc_history", "runs",
                  "ai_operations", "ai_previews"):
        empty("SELECT FROM " + table)
    empty("SELECT FROM artifact_associations WHERE publication_status='pending'")
    empty("SELECT FROM case_restore WHERE state IN ('pending','reviewed')")
    empty("SELECT FROM workbench_tasks WHERE status IN ('running','cancel_requested','cleanup_pending')")
    empty("SELECT FROM workbench_ide_leases WHERE status IN ('starting','running','cleanup_pending')")
    empty("SELECT FROM review_actions WHERE status IN ('cleanup_pending','running','cancel_requested') "
          "OR (status='planned' AND (deadline IS NULL OR deadline > clock_timestamp()))")
    empty("SELECT FROM defense_operations WHERE state IN ('running','reserved','staged','stopping','unknown')")
    return scope


def _rotate_space(conn, scope):
    generations = conn.execute(text("""UPDATE workbench_spaces SET generation=gen_random_uuid()
        WHERE id=:space AND owner_id=:owner AND generation=:previous AND enabled
        RETURNING generation"""), {"space": scope.id, "owner": scope.owner,
                                   "previous": scope.generation}).scalars().all()
    need(len(generations) == 1 and isinstance(generations[0], UUID)
         and generations[0] != scope.generation, "workspace_mismatch")
    need(access.current(conn, scope.owner) == access.Scope(scope.id, scope.owner, generations[0]),
         "workspace_mismatch")


def _fingerprint(conn, name):
    """Order-independent semantic comparison before any new local pairing is installed."""
    tables = conn.exec_driver_sql("""SELECT tablename FROM pg_tables WHERE schemaname='public'
                                      ORDER BY tablename""").scalars().all()
    result = sha256()
    for table in tables:
        need(re.fullmatch("[a-z][a-z0-9_]{0,62}", table), "unsupported_schema")
        result.update(table.encode() + b"\0")
        if (name == "history" and table == "settings") or (name == "core" and table in _LOCAL):
            continue
        statement = f"""SELECT sha256(convert_to(row_to_json(r)::text,'UTF8')) AS h
                         FROM public."{table}" r ORDER BY h"""
        with conn.execution_options(stream_results=True).exec_driver_sql(statement) as rows:
            for row in rows:
                result.update(row[0])
        conn.execution_options(stream_results=False)
    return result.hexdigest()


def _blobs(conn):
    return dict(conn.exec_driver_sql("""SELECT DISTINCT a.sha256, a.bytes FROM artifacts a
        JOIN artifact_associations x ON x.artifact_id=a.id WHERE x.publication_status='committed'""").all())


def _token(path, ports):
    return sha256(profile.read(path, "auth-token", ports)).hexdigest()


def dump(root, name, ids, ports, frames):
    path = root / name
    with personal._database(path, ids[name], ports) as settings:
        with _connection(settings) as conn:
            _check(conn, name, UUID(ids["principal_id"]))
            if name == "core":
                need(conn.exec_driver_sql("SELECT token_hash FROM principals").scalar_one() == _token(path, ports),
                     "pairing_mismatch")
            fingerprint = _fingerprint(conn, name)
            blobs = _blobs(conn) if name == "core" else {}
            flags = _read_flags(conn) if name == "history" else []
        with _transfer(ports, profile._receipt(path, ports), name, loading=False) as pipe:
            while chunk := pipe.read(CHUNK):
                frames.put(chunk)
        frames.put(b"")
        if name == "history":
            frames.put(profile.encoded(flags))
        frames.put(fingerprint.encode("ascii"))
        return blobs


def load(root, name, ids, ports, frames):
    path = root / name
    with personal._database(path, ids[name], ports) as settings:
        with _connection(settings) as conn:
            need(not conn.exec_driver_sql("SELECT EXISTS (SELECT FROM pg_tables WHERE schemaname='public')")
                 .scalar_one(), "occupied_store")
        with _transfer(ports, profile._receipt(path, ports), name, loading=True) as pipe:
            for chunk in frames.section():
                need(pipe.write(chunk) == len(chunk), "database_transfer_failed")
        principal = UUID(ids["principal_id"])
        with _connection(settings) as conn:
            scope = _check(conn, name, principal, restored=True)
            if name == "history":
                flags = profile.decode(frames.take())
                for flag in seed_flags(flags):
                    conn.execute(text("INSERT INTO settings(key,value) VALUES (:key,:value)"), flag)
                need(_read_flags(conn) == flags, "store_mismatch")
            need(_fingerprint(conn, name).encode("ascii") == frames.take(), "store_mismatch")
            if name == "history":
                return {}
            token = _token(path, ports)
            changed = conn.execute(text("""UPDATE principals SET token_hash=:token
                WHERE id=:id AND token_hash<>:token RETURNING id"""), {"token": token, "id": principal})
            need(changed.scalar_one() == principal, "pairing_mismatch")
            # The refresh trigger rotates every grant. Never resume an old approval.
            conn.exec_driver_sql("UPDATE case_grants SET review_epoch=gen_random_uuid()")
            _rotate_space(conn, scope)
            conn.exec_driver_sql("""UPDATE review_actions SET token=NULL, deadline=NULL,
                status=CASE WHEN status='planned'
                THEN 'interrupted' ELSE status END""")
            return _blobs(conn)

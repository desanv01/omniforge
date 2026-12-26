"""Bounded PostgreSQL engine and transaction primitives."""
import hashlib
import json

from sqlalchemy import create_engine, text

MIGRATION = "0009_provider_diagnostics"
OWNER_BINDING_MIGRATION = "0010_owner_oidc_binding"
GROUP1_MIGRATION = "0011_case_notes"
GROUP2_MIGRATION = "0012_ai_journal"
GROUP3_MIGRATION = "0013_defense_workspace"
GROUP4_MIGRATION = "0015_review_journal"
GROUP5_MIGRATION = "0018_workbench_documents"


def expected_schema(value=MIGRATION):
    if type(value) is not str or value not in (MIGRATION, OWNER_BINDING_MIGRATION, GROUP1_MIGRATION, GROUP2_MIGRATION,
                                               GROUP3_MIGRATION, GROUP4_MIGRATION, GROUP5_MIGRATION):
        raise ValueError("Unsupported explicit core schema")
    return value


def admit_runtime_engine(settings, engine):
    """Trusted paired injection only; no discovery, checkout or secret formatting."""
    from sqlalchemy.engine import Engine, make_url
    from sqlalchemy.dialects.postgresql.psycopg import PGDialect_psycopg
    from services.api.settings import Settings
    import psycopg
    try:
        if type(settings) is not Settings or type(engine) is not Engine:
            raise ValueError()
        expected = make_url(settings.database_url)
        if (engine.url != expected or expected.query or expected.host != '127.0.0.1'
                or type(expected.port) is not int or not 1 <= expected.port <= 65535
                or type(engine.dialect) is not PGDialect_psycopg or engine.dialect.dbapi is not psycopg
                or engine.echo is not False and engine.echo is not None or engine.hide_parameters is not True):
            raise ValueError()
        options = engine.get_execution_options()
        if 'isolation_level' in options:
            level = options['isolation_level']
            if type(level) is not str or level != 'READ COMMITTED':
                raise ValueError()
    except Exception:
        raise ValueError("Explicit core runtime sources refused") from None
    return engine


def admit_runtime_connection(settings, engine, connection, *, admitted=None):
    from sqlalchemy.engine import Connection
    import psycopg
    try:
        if admitted is not None and (type(admitted) is not tuple or len(admitted) != 2):
            raise ValueError()
        admit_runtime_engine(settings, engine)
        if (type(connection) is not Connection or connection.engine is not engine
                or connection.dialect is not engine.dialect or connection.closed is not False
                or connection.invalidated is not False):
            raise ValueError()
        options = connection.get_execution_options()
        if 'isolation_level' in options:
            level = options['isolation_level']
            if type(level) is not str or level != 'READ COMMITTED':
                raise ValueError()
        proxy = connection.connection  # Only after positive live admission.
        native = proxy.driver_connection
        if (proxy.dbapi_connection is not native or type(native) is not psycopg.Connection
                or native.closed is not False or native.broken is not False or native.autocommit is not False):
            raise ValueError()
        if admitted is not None and (proxy is not admitted[0] or native is not admitted[1]):
            raise ValueError()
        if connection.get_isolation_level() != 'READ COMMITTED':
            raise ValueError()
        if (connection.closed is not False or connection.invalidated is not False
                or connection.connection is not proxy or proxy.driver_connection is not native
                or proxy.dbapi_connection is not native or native.closed is not False
                or native.broken is not False or native.autocommit is not False):
            raise ValueError()
    except Exception:
        raise ValueError("Explicit core runtime connection refused") from None
    return proxy, native


def engine_for(settings):
    return create_engine(settings.database_url, pool_size=5, max_overflow=3,
                         pool_pre_ping=True, hide_parameters=True,
                         connect_args={"connect_timeout": 3,
                                       "options": "-c statement_timeout=5000 -c lock_timeout=5000"})


def lock(conn, namespace):
    value = int.from_bytes(hashlib.sha256(namespace.encode()).digest()[:8], "big", signed=True)
    conn.execute(text("SELECT pg_advisory_xact_lock(:value)"), {"value": value})


def digest(data):
    return hashlib.sha256(json.dumps(data, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def migration_at(conn):
    return conn.execute(text("SELECT version_num FROM alembic_version")).scalar_one()

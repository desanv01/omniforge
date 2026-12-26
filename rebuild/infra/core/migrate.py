"""Closed forward-only targets through 0019. Default remains API schema 0009.

0010 is opt-in preparation, not a change to normal API/install readiness. Keep
historical journal callers on explicit 0008/0009 until coordinated integration.
"""
import argparse
from pathlib import Path

STABLE = "0008_run_cancellation"
JOURNAL = "0009_provider_diagnostics"
OWNER_BINDING = "0010_owner_oidc_binding"
GROUP1 = "0011_case_notes"
GROUP2 = "0012_ai_journal"
GROUP3 = "0013_defense_workspace"
PREVIEW = "0014_case_review"
GROUP4 = "0015_review_journal"
WORKBENCH = "0016_workbench"
JOURNAL5 = "0017_workbench_journal"
DOCUMENTS5 = "0018_workbench_documents"
GROUP5 = "0019_workbench_sessions"
DEFAULT = JOURNAL
TARGETS = (STABLE, JOURNAL, OWNER_BINDING, GROUP1, GROUP2, GROUP3, PREVIEW, GROUP4, WORKBENCH, JOURNAL5, DOCUMENTS5, GROUP5)
HISTORY = ("0001_core", "0002_capture", "0003_runs", "0004_run_execution",
           "0005_provider_profiles", "0006_profile_bindings", "0007_run_delivery", STABLE, JOURNAL,
           OWNER_BINDING, GROUP1, GROUP2, GROUP3, PREVIEW, GROUP4, WORKBENCH, JOURNAL5, DOCUMENTS5, GROUP5)


def current_revision():
    from sqlalchemy import inspect, text
    from services.api.db import engine_for
    from services.api.settings import Settings
    settings = Settings.from_env()
    if settings is None:
        raise RuntimeError("Explicit migration configuration required")
    engine = engine_for(settings)
    try:
        with engine.connect() as conn:
            if not inspect(conn).has_table("alembic_version"):
                return None
            versions = conn.execute(text("SELECT version_num FROM alembic_version")).scalars().all()
            if len(versions) > 1:
                raise RuntimeError("Ambiguous migration state")
            return versions[0] if versions else None
    finally:
        engine.dispose()


def upgrade(target=DEFAULT, *, read_current=None, apply=None, settings=None, engine=None):
    if type(target) is not str or target not in TARGETS:
        raise ValueError("Unsupported staged migration target")
    if settings is not None or engine is not None:
        if settings is None or engine is None or read_current is not None or apply is not None:
            raise ValueError("Paired explicit migration runtime required")
        from services.api.db import admit_runtime_engine, admit_runtime_connection
        from sqlalchemy import inspect, text
        from alembic import command
        from alembic.config import Config
        admit_runtime_engine(settings, engine)
        # Own this checkout/transaction, borrow the engine. env.py must neither
        # close this supplied connection nor construct/dispose another engine.
        with engine.begin() as connection:
            admitted = admit_runtime_connection(settings, engine, connection)
            present = inspect(connection).has_table('alembic_version')
            admit_runtime_connection(settings, engine, connection, admitted=admitted)
            versions = connection.execute(text('SELECT version_num FROM alembic_version')).scalars().all() if present else []
            admit_runtime_connection(settings, engine, connection, admitted=admitted)
            if len(versions) > 1:
                raise RuntimeError("Ambiguous migration state")
            current = versions[0] if versions else None
            if current is not None and (type(current) is not str or current not in HISTORY
                    or HISTORY.index(current) > HISTORY.index(target)):
                raise RuntimeError("Database is ahead of staged target or unknown")
            config = Config()
            config.set_main_option('script_location', str(Path(__file__).resolve().parents[2] / 'migrations'))
            config.attributes.update(connection=connection, runtime_engine=engine,
                                     runtime_settings=settings, runtime_admitted=admitted)
            command.upgrade(config, target)
            admit_runtime_connection(settings, engine, connection, admitted=admitted)
        return target
    # Validate before configuration/connection/migration I/O. A future unrecognized
    # revision is not silently downgraded or called a successful no-op.
    current = (read_current or current_revision)()
    if current is not None and (current not in HISTORY or HISTORY.index(current) > HISTORY.index(target)):
        raise RuntimeError("Database is ahead of staged target or unknown")
    if apply is None:
        from alembic import command
        from alembic.config import Config
        config = Config()
        config.set_main_option("script_location", str(Path(__file__).resolve().parents[2] / "migrations"))
        command.upgrade(config, target)
    else:
        apply(target)
    return target


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", choices=TARGETS, default=DEFAULT)
    args = parser.parse_args(argv)
    upgrade(args.target)
    print("Staged migration upgrade completed")


if __name__ == "__main__":
    main()

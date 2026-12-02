"""Prepared postgres-core archive batch controller; no import-time runtime I/O."""
from contextlib import contextmanager
import json
import logging
from pathlib import Path
import re
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch
from uuid import uuid4

from sqlalchemy import text

from infra.core.doctor import _OwnedLifecycleLog
from services.api.db import engine_for
from services.api.settings import Settings
from tests.integration.operations import backup_restore_fixture as ownership
from tests.integration.operations import legacy_case_archive_batch_fixture as fixture


class ProofError(RuntimeError):
    pass


def require(value):
    if not value:
        raise ProofError("qualification_or_settlement")


@contextmanager
def owned_engine(settings):
    """Protect the engine and its ORIGINAL pool through all cleanup/restore."""
    engine = engine_for(settings)
    original_pool = engine.pool
    sink = _OwnedLifecycleLog()
    failed = cancelled = False
    try:
        sink.install(engine)
        require(sink.active and not sink.failed and len(sink.originals) == 2
                and engine.logger is sink and original_pool.logger is sink)
        yield engine
    except KeyboardInterrupt:
        cancelled = True
    except Exception:
        failed = True
    finally:
        try:
            require(original_pool.checkedout() == 0)
        except KeyboardInterrupt:
            cancelled = True
        except Exception:
            failed = True
        # A partial installation never releases a checkout, but still has to
        # protect both original owners before any disposal attempt.
        if engine.logger is sink and original_pool.logger is sink:
            try:
                engine.dispose()
            except KeyboardInterrupt:
                cancelled = True
            except Exception:
                failed = True
        else:
            failed = True
        try:
            require(original_pool.checkedout() == 0)
        except KeyboardInterrupt:
            cancelled = True
        except Exception:
            failed = True
        try:
            sink.restore()
        except KeyboardInterrupt:
            cancelled = True
        except Exception:
            failed = True
        # Verify restoration structurally. If interruption cut restore short,
        # settle each remaining owned binding once without formatting errors.
        for owner, had_local, previous in reversed(sink.originals):
            try:
                restored = (('logger' in vars(owner)) == had_local and getattr(owner, 'logger', None) is previous)
                if not restored:
                    failed = True
                    if had_local:
                        owner.logger = previous
                    elif 'logger' in vars(owner):
                        del owner.logger
                require(('logger' in vars(owner)) == had_local and getattr(owner, 'logger', None) is previous)
            except KeyboardInterrupt:
                cancelled = True
            except Exception:
                failed = True
        failed = failed or sink.failed or sink.active
    if cancelled:
        raise KeyboardInterrupt()
    require(not failed)


@contextmanager
def owned_connection(engine):
    conn = engine.connect()
    failed = cancelled = False
    try:
        yield conn
    except KeyboardInterrupt:
        cancelled = True
    except Exception:
        failed = True
    finally:
        try:
            conn.close()
        except KeyboardInterrupt:
            cancelled = True
        except Exception:
            failed = True
    if cancelled:
        raise KeyboardInterrupt()
    require(not failed)


def qualify_tcp(engine, driver, expected):
    """Positive socket/TCP equality before migrations or application calls."""
    with owned_connection(engine) as conn:
        result = conn.execute(text(ownership.IDENTITY_SQL))
        try:
            observed = result.mappings().fetchmany(2)
            require(len(observed) == 1)
            observed = dict(observed[0])
        finally:
            result.close()
        result = conn.execute(text("SELECT session_user"))
        try:
            session_role = result.scalar_one()
        finally:
            result.close()
        require(all(observed[key] == value for key, value in expected.items() if key != "session_role")
                and observed["server_port"] == driver.PORT and session_role == expected["session_role"] == driver.USER)
    require(engine.pool.checkedout() == 0)


def qualify_base(driver, settings, container, cluster):
    expected = driver.socket_identity(container, driver.DATABASE, cluster)
    with owned_engine(settings) as engine:
        qualify_tcp(engine, driver, expected)
    return expected


def prove(driver, root, url, container, cluster):
    ident = uuid4()
    database = "omniforge_rebuild_backup_src_" + ident.hex[:16]
    require(re.fullmatch(r"omniforge_rebuild_backup_src_[0-9a-f]{16}", database) is not None)
    driver.sql(container, driver.DATABASE, f'CREATE DATABASE "{database}" TEMPLATE template0', "batch_allocate")
    expected = driver.socket_identity(container, database, cluster)
    # Refusal retains DB for owning CI service teardown. No FORCE or adoption.
    with TemporaryDirectory(prefix="legacy-case-batch-", dir=root) as private:
        workspace = Path(private)
        settings = Settings(url.set(database=database).render_as_string(hide_password=False),
                            driver.prepare_root(workspace, "artifacts"))
        # A fresh guarded TCP engine correlates the newly allocated OID BEFORE
        # the migration child receives this exact database setting.
        with owned_engine(settings) as engine:
            qualify_tcp(engine, driver, expected)
        require(driver.socket_identity(container, database, cluster) == expected)
        driver.migrate_source(settings, workspace)
        with owned_engine(settings) as engine:
            qualify_tcp(engine, driver, expected)
            resource = driver.pinned_resource(ownership, engine, settings, expected)
            result = fixture.exercise(resource, ident)  # Exactly one explicit drill.
            require(type(result) is dict and result.get("proof") == "synthetic_supplied_archive_batch"
                    and result.get("cases") == 3 and result.get("checked_out") == 0
                    and result.get("complete") is False and result.get("cutover") == "not_attested")
            require(driver.socket_identity(container, database, cluster) == expected)
            require(engine.pool.checkedout() == 0)
        driver.require_quiescent(container, database)
    require(driver.socket_identity(container, database, cluster) == expected)
    driver.require_quiescent(container, database)
    driver.sql(container, driver.DATABASE, f'DROP DATABASE "{database}"', "batch_drop")
    return {**result, "database_settlement": "quiescent_owned_database_dropped"}


def main():
    try:
        # Existing delivered CI-only driver is mandatory, never an endpoint fallback.
        from tests.integration.operations import run_backup_restore as driver
        root, settings, url, container = driver.ci_environment()
        cluster = driver.sql(container, driver.DATABASE,
            "SELECT system_identifier::text FROM pg_control_system()", "container_cluster").strip().decode("ascii")
        require(re.fullmatch(r"[1-9][0-9]{0,19}", cluster) is not None)
        qualify_base(driver, settings, container, cluster)
        result = prove(driver, root, url, container, cluster)
    except Exception:
        print('{"schema_version":1,"status":"refused","stage":"qualification_or_settlement"}')
        return 1
    print(json.dumps(result, sort_keys=True, ensure_ascii=True, separators=(",", ":")))
    return 0


def _standalone():
    """Redact driver cancellation channels only for this standalone command."""
    original = []
    failed = cancelled = False
    code = 1
    try:
        for name in ("psycopg", "sqlalchemy.dialects.postgresql"):
            logger = logging.getLogger(name)
            original.append((logger, logger.disabled))
            logger.disabled = True
        code = main()
    except KeyboardInterrupt:
        cancelled = True
    except Exception:
        failed = True
    finally:
        for logger, disabled in reversed(original):
            try:
                logger.disabled = disabled
                require(logger.disabled is disabled)
            except KeyboardInterrupt:
                cancelled = True
            except Exception:
                failed = True
    if cancelled:
        print('{"schema_version":1,"status":"cancelled","stage":"redacted_cancellation"}')
        return 130
    if failed:
        print('{"schema_version":1,"status":"refused","stage":"qualification_or_settlement"}')
        return 1
    return code


class InertTests(unittest.TestCase):
    def test_fresh_lifecycle_prequalification_before_migrate_and_one_drill(self):
        from types import SimpleNamespace
        from unittest.mock import MagicMock
        module = sys.modules[__name__]
        calls = []
        driver = Mock(DATABASE="omniforge_rebuild", USER="omniforge_rebuild", PORT=5432)
        driver.sql.side_effect = lambda *args: calls.append("allocate" if args[2].startswith("CREATE") else "drop")
        expected = {"database_name": "synthetic", "session_role": "omniforge_rebuild"}
        driver.socket_identity.side_effect = lambda *args: (calls.append("socket"), expected)[1]
        driver.migrate_source.side_effect = lambda *args: calls.append("migrate")
        driver.require_quiescent.side_effect = lambda *args: calls.append("quiescent")
        engine = Mock()
        engine.pool.checkedout.return_value = 0
        @contextmanager
        def owned(settings):
            calls.append("guarded_engine")
            try:
                yield engine
            finally:
                calls.append("guarded_dispose")
        temp = MagicMock()
        temp.__enter__.return_value = "/synthetic-not-opened"
        url = Mock()
        url.set.return_value.render_as_string.return_value = "synthetic-not-connected"
        receipt = {"proof": "synthetic_supplied_archive_batch", "cases": 3,
                   "checked_out": 0, "complete": False, "cutover": "not_attested"}
        with patch.object(module, "TemporaryDirectory", return_value=temp), \
                patch.object(module, "Settings", return_value=SimpleNamespace()), \
                patch.object(module, "owned_engine", side_effect=owned), \
                patch.object(module, "qualify_tcp", side_effect=lambda *args: calls.append("tcp")), \
                patch.object(fixture, "exercise", side_effect=lambda *args: (calls.append("drill"), receipt)[1]) as drill:
            result = prove(driver, Path("/synthetic-not-opened"), url, "synthetic", "123")
        self.assertEqual(calls, ["allocate", "socket", "guarded_engine", "tcp", "guarded_dispose",
                                "socket", "migrate", "guarded_engine", "tcp", "drill", "socket",
                                "guarded_dispose", "quiescent", "socket", "quiescent", "drop"])
        drill.assert_called_once()
        self.assertEqual(result["database_settlement"], "quiescent_owned_database_dropped")
        self.assertTrue(driver.sql.call_args_list[0].args[2].endswith("TEMPLATE template0"))
        self.assertNotIn("FORCE", driver.sql.call_args_list[-1].args[2])

    def test_tcp_identity_result_close_and_mismatch_refusal(self):
        from unittest.mock import MagicMock
        module = sys.modules[__name__]
        engine = Mock()
        engine.pool.checkedout.return_value = 0
        conn = Mock()
        first, second = Mock(), Mock()
        expected = {"database_name": "synthetic", "role": "role", "database_oid": 123,
                    "system_identifier": "456", "session_role": "role"}
        first.mappings.return_value.fetchmany.return_value = [
            {key: value for key, value in expected.items() if key != "session_role"} | {"server_port": 5432}]
        second.scalar_one.return_value = "role"
        conn.execute.side_effect = [first, second]
        owned = MagicMock()
        owned.__enter__.return_value = conn
        with patch.object(module, "owned_connection", return_value=owned):
            qualify_tcp(engine, Mock(PORT=5432, USER="role"), expected)
        first.close.assert_called_once()
        second.close.assert_called_once()
        conn.execute.side_effect = [first, second]
        second.scalar_one.return_value = "foreign"
        with patch.object(module, "owned_connection", return_value=owned), self.assertRaises(ProofError):
            qualify_tcp(engine, Mock(PORT=5432, USER="role"), expected)

    def test_original_sqlalchemy_pool_sink_handles_reset_close_failure(self):
        from contextlib import redirect_stderr
        from io import StringIO
        from sqlalchemy.engine import Engine, URL
        from sqlalchemy.engine.default import DefaultDialect
        from sqlalchemy.pool import QueuePool
        module = sys.modules[__name__]
        formats = []
        class PrivateFailure(Exception):
            def __str__(self):
                formats.append(True)
                raise AssertionError("Do not format private cleanup error")
        dbapi = Mock()
        dbapi.rollback.side_effect = PrivateFailure("PRIVATE_BATCH_POOL")
        dbapi.close.side_effect = PrivateFailure("PRIVATE_BATCH_POOL")
        original_pool = QueuePool(lambda: dbapi)
        engine = Engine(original_pool, DefaultDialect(), URL.create("postgresql"), hide_parameters=True)
        previous = [(owner, "logger" in vars(owner), owner.logger) for owner in (engine, original_pool)]
        errors = StringIO()
        with redirect_stderr(errors), patch.object(module, "engine_for", return_value=engine):
            with self.assertRaises(ProofError):
                with owned_engine(None) as current:
                    proxy = current.raw_connection()
                    proxy.close()
        self.assertEqual(formats, [])
        self.assertNotIn("PRIVATE_BATCH_POOL", errors.getvalue())
        self.assertEqual(original_pool.checkedout(), 0)
        self.assertEqual((dbapi.rollback.call_count, dbapi.close.call_count), (1, 1))
        for owner, local, logger in previous:
            self.assertIs(owner.logger, logger)
            self.assertEqual("logger" in vars(owner), local)

    def test_cancellation_work_close_dispose_redacted_and_bindings_restored(self):
        from contextlib import redirect_stdout, redirect_stderr
        from io import StringIO
        from types import SimpleNamespace
        module = sys.modules[__name__]
        for phase in ("work", "close", "dispose"):
            with self.subTest(phase=phase):
                pool = SimpleNamespace(logger=Mock(), checkedout=Mock(return_value=0))
                conn = Mock()
                engine = SimpleNamespace(logger=Mock(), pool=pool, connect=Mock(return_value=conn), dispose=Mock())
                previous = engine.logger, pool.logger
                if phase == "close":
                    conn.close.side_effect = KeyboardInterrupt("PRIVATE_BATCH_CANCEL")
                if phase == "dispose":
                    engine.dispose.side_effect = KeyboardInterrupt("PRIVATE_BATCH_CANCEL")
                def run():
                    with owned_engine(None) as current:
                        with owned_connection(current):
                            if phase == "work":
                                raise KeyboardInterrupt("PRIVATE_BATCH_CANCEL")
                    return 0
                saved = [(logging.getLogger(name), logging.getLogger(name).disabled)
                         for name in ("psycopg", "sqlalchemy.dialects.postgresql")]
                output, errors = StringIO(), StringIO()
                with patch.object(module, "engine_for", return_value=engine), patch.object(module, "main", side_effect=run), \
                        redirect_stdout(output), redirect_stderr(errors):
                    self.assertEqual(_standalone(), 130)
                self.assertEqual(json.loads(output.getvalue()), {"schema_version": 1, "status": "cancelled", "stage": "redacted_cancellation"})
                self.assertEqual(errors.getvalue(), "")
                conn.close.assert_called_once()
                engine.dispose.assert_called_once()
                self.assertIs(engine.logger, previous[0])
                self.assertIs(pool.logger, previous[1])
                for logger, disabled in saved:
                    self.assertIs(logger.disabled, disabled)


if __name__ == "__main__":
    raise SystemExit(_standalone())

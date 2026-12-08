"""Source/fake only; exact lazy engine and supplied fake driver, never connects."""
from contextlib import contextmanager, ExitStack, nullcontext
from pathlib import Path
import runpy
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, AsyncMock, patch

import psycopg
from sqlalchemy import exc

from infra.core import migrate
from services.api import db
from services.api.app import create_app
from services.api.settings import Settings


class Native:
    closed = broken = False
    autocommit = False


class Connection:
    def __init__(self, owner, transactional):
        self.owner = owner
        self.engine = owner.engine
        self.dialect = self.engine.dialect
        self.closed = self.invalidated = False
        self.transactional = transactional
        native = Native()
        self.connection = SimpleNamespace(driver_connection=native, dbapi_connection=native)
    def get_execution_options(self):
        return self.owner.options
    def get_isolation_level(self):
        if self.owner.invalidate_probe:
            self.invalidated = True
        return 'READ COMMITTED'
    def in_transaction(self):
        return self.transactional
    def execute(self, statement, params=None):
        self.owner.sql.append(str(statement))
        value = self.owner.version
        return SimpleNamespace(scalars=lambda: SimpleNamespace(all=lambda: self.owner.versions if self.owner.versions is not None else [] if value is None else [value]),
                               scalar_one=lambda: value)


class Ports:
    def __init__(self, settings):
        self.engine = db.engine_for(settings)  # Lazy factory only; no DBAPI call.
        self.version = None
        self.versions = None
        self.sql = []
        self.options = {}
        self.invalidate_probe = False
        self.live = []
        self.commits = self.rollbacks = 0
        self.fail_commit = None
    @contextmanager
    def checkout(self, transactional=False):
        connection = Connection(self, transactional)
        self.live.append(connection)
        before = self.version
        try:
            yield connection
            if transactional:
                self.commits += 1
                if self.fail_commit is not None:
                    raise self.fail_commit
        except BaseException:
            self.rollbacks += 1
            self.version = before
            raise
        finally:
            connection.closed = True


class InstallHealthContract(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        root = Path(self.temporary.name)
        for name in ('staging', 'blobs'):
            (root / name).mkdir()
        self.settings = Settings('postgresql+psycopg://synthetic:synthetic@127.0.0.1:5432/omniforge_rebuild_install_fake', root)
        self.ports = Ports(self.settings)
        self.addCleanup(self.ports.engine.dispose)
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.stack.enter_context(patch('sqlalchemy.engine.Connection', Connection))
        self.stack.enter_context(patch.object(psycopg, 'Connection', Native))
        self.stack.enter_context(patch.object(self.ports.engine, 'connect', side_effect=lambda: self.ports.checkout(False)))
        self.stack.enter_context(patch.object(self.ports.engine, 'begin', side_effect=lambda: self.ports.checkout(True)))

    def health(self, expected=db.MIGRATION):
        app = create_app(self.settings, runtime_engine=self.ports.engine, expected_migration=expected)
        return next(route.endpoint for route in app.routes if getattr(route, 'path', None) == '/api/v1/system/health')()

    def command(self, config, target):
        from alembic import context
        connection = config.attributes['connection']
        with patch.object(context, 'config', config, create=True), \
             patch.object(context, 'configure') as configure, \
             patch.object(context, 'begin_transaction', return_value=nullcontext()), \
             patch.object(context, 'run_migrations', side_effect=lambda: setattr(self.ports, 'version', target)), \
             patch.object(Settings, 'from_env', side_effect=AssertionError('Environment discovery forbidden')), \
             patch('services.api.db.engine_for', side_effect=AssertionError('Second engine forbidden')):
            runpy.run_path(str(Path(__file__).resolve().parents[3] / 'migrations/env.py'))
        configure.assert_called_once_with(connection=connection)
        self.assertFalse(connection.closed)  # env.py borrows; upgrade owns checkout.

    def test_normal_injected_command_runs_env_on_same_checkout_fresh_upgrade_and_repeat(self):
        before = self.settings
        with patch('sqlalchemy.inspect', side_effect=lambda conn: SimpleNamespace(has_table=lambda name: self.ports.version is not None)), \
             patch('alembic.command.upgrade', side_effect=self.command) as command, \
             patch.object(self.ports.engine, 'dispose') as dispose:
            migrate.upgrade(settings=self.settings, engine=self.ports.engine)
            self.assertTrue(self.health().database.ready)
            self.assertFalse(self.health(db.OWNER_BINDING_MIGRATION).database.ready)
            for _ in range(2):
                migrate.upgrade(migrate.OWNER_BINDING, settings=self.settings, engine=self.ports.engine)
                model = self.health(db.OWNER_BINDING_MIGRATION)
                self.assertTrue(model.database.ready and model.artifacts.ready)
                self.assertFalse(model.ready)
                self.assertEqual(model.provider.status, 'unverified')
            self.assertFalse(self.health().database.ready)
            self.assertEqual(command.call_count, 3)
            dispose.assert_not_called()
        self.assertIs(before, self.settings)
        self.assertEqual(migrate.DEFAULT, db.MIGRATION)
        self.assertEqual(self.ports.commits, 3)
        self.assertTrue(all(conn.closed for conn in self.ports.live))

    def test_fresh_0010_has_no_discovery_or_second_engine(self):
        with patch('sqlalchemy.inspect', return_value=SimpleNamespace(has_table=lambda name: False)), \
             patch('alembic.command.upgrade', side_effect=self.command) as command:
            self.assertEqual(migrate.upgrade(migrate.OWNER_BINDING,
                settings=self.settings, engine=self.ports.engine), migrate.OWNER_BINDING)
        self.assertEqual(command.call_count, 1)

    def test_incomplete_injection_fake_callbacks_and_malformed_target_refuse_before_checkout(self):
        for kwargs in (dict(settings=self.settings), dict(engine=self.ports.engine),
                       dict(settings=self.settings, engine=self.ports.engine, read_current=lambda: None),
                       dict(settings=self.settings, engine=self.ports.engine, apply=lambda value: None)):
            with self.subTest(keys=sorted(kwargs)), self.assertRaises(ValueError):
                migrate.upgrade(migrate.OWNER_BINDING, **kwargs)
        with self.assertRaises(ValueError):
            migrate.upgrade('head', settings=self.settings, engine=self.ports.engine)
        self.assertEqual(self.ports.live, [])

    def test_foreign_unknown_and_autocommit_runtime_refuse_before_sql(self):
        foreign = Settings('postgresql+psycopg://synthetic:synthetic@127.0.0.1:5432/omniforge_rebuild_other_fake', self.settings.artifact_root)
        for settings, engine in ((foreign, self.ports.engine), (self.settings, object()),
                                 (None, self.ports.engine)):
            with self.assertRaises(ValueError):
                db.admit_runtime_engine(settings, engine)
        connection = Connection(self.ports, True)
        for native_value in (True, None, 0):
            connection.connection.driver_connection.autocommit = native_value
            with self.assertRaises(ValueError):
                db.admit_runtime_connection(self.settings, self.ports.engine, connection)
        self.assertEqual(self.ports.sql, [])

    def test_invalidated_foreign_connection_and_changed_native_identity_refuse(self):
        connection = Connection(self.ports, True)
        admitted = db.admit_runtime_connection(self.settings, self.ports.engine, connection)
        connection.connection = SimpleNamespace(driver_connection=Native(), dbapi_connection=Native())
        with self.assertRaises(ValueError):
            db.admit_runtime_connection(self.settings, self.ports.engine, connection, admitted=admitted)
        with self.assertRaises(ValueError):
            db.admit_runtime_connection(self.settings, self.ports.engine, object())
        connection = Connection(self.ports, True)
        self.ports.invalidate_probe = True
        with self.assertRaises(ValueError):
            db.admit_runtime_connection(self.settings, self.ports.engine, connection)
        self.assertEqual(self.ports.sql, [])

    def test_unknown_ahead_and_ambiguous_heads_refuse_without_alembic(self):
        for version, target in (('0011_future', migrate.OWNER_BINDING), (migrate.OWNER_BINDING, migrate.JOURNAL)):
            self.ports.version = version
            with patch('sqlalchemy.inspect', return_value=SimpleNamespace(has_table=lambda name: True)), \
                 patch('alembic.command.upgrade') as command, self.assertRaises(RuntimeError):
                migrate.upgrade(target, settings=self.settings, engine=self.ports.engine)
            command.assert_not_called()
        self.ports.versions = [migrate.JOURNAL, migrate.OWNER_BINDING]
        with patch('sqlalchemy.inspect', return_value=SimpleNamespace(has_table=lambda name: True)), \
             patch('alembic.command.upgrade') as command, self.assertRaises(RuntimeError):
            migrate.upgrade(migrate.OWNER_BINDING, settings=self.settings, engine=self.ports.engine)
        command.assert_not_called()
        self.assertTrue(all(conn.closed for conn in self.ports.live))

    def test_env_rejects_partial_injection_without_discovery_or_resource_adoption(self):
        from alembic import context
        for attributes in ({'connection': object()}, dict(connection=object(), runtime_engine=self.ports.engine,
                runtime_settings=self.settings, runtime_admitted=(object(), object()))):
            with patch.object(context, 'config', SimpleNamespace(attributes=attributes), create=True), \
                 patch.object(Settings, 'from_env') as discover, self.assertRaises(ValueError):
                runpy.run_path(str(Path(__file__).resolve().parents[3] / 'migrations/env.py'))
            discover.assert_not_called()

    def test_health_invalid_policy_or_missing_pair_never_constructs_engine_or_mounts_identity(self):
        with patch('services.api.app.engine_for') as factory:
            for expected in (None, True, 'head', '0011_future', '0010_owner_oidc_binding '):
                with self.assertRaises(ValueError):
                    create_app(self.settings, expected_migration=expected)
            with self.assertRaises(ValueError):
                create_app(self.settings, expected_migration=db.OWNER_BINDING_MIGRATION)
            factory.assert_not_called()
        app = create_app(self.settings, runtime_engine=self.ports.engine,
                         expected_migration=db.OWNER_BINDING_MIGRATION)
        self.assertIs(app.state.engine, self.ports.engine)
        self.assertFalse(any('investigator/answer' in getattr(route, 'path', '') for route in app.routes))

    def test_commit_cancellation_propagates_and_owned_checkout_settles_without_engine_disposal(self):
        cancellation = KeyboardInterrupt()
        self.ports.fail_commit = cancellation
        with patch('sqlalchemy.inspect', return_value=SimpleNamespace(has_table=lambda name: False)), \
             patch('alembic.command.upgrade', side_effect=self.command), \
             patch.object(self.ports.engine, 'dispose') as dispose, self.assertRaises(KeyboardInterrupt):
            migrate.upgrade(migrate.OWNER_BINDING, settings=self.settings, engine=self.ports.engine)
        dispose.assert_not_called()
        self.assertTrue(all(conn.closed for conn in self.ports.live))

    def test_borrowed_app_lifespan_closes_only_app_ports_not_supplied_engine(self):
        with patch('services.api.app.engine_for') as factory:
            app = create_app(self.settings, runtime_engine=self.ports.engine,
                             expected_migration=db.OWNER_BINDING_MIGRATION)
        factory.assert_not_called()
        async def lifecycle():
            async with app.router.lifespan_context(app):
                pass
        with patch.object(app.state.imports, 'activate', new_callable=AsyncMock), \
             patch.object(app.state.imports, 'close', new_callable=AsyncMock) as imports_close, \
             patch.object(app.state.event_streams, 'aclose', new_callable=AsyncMock) as streams_close, \
             patch.object(self.ports.engine, 'dispose') as dispose:
            coroutine = lifecycle()
            try:
                coroutine.send(None)  # All awaited ports are immediate fakes.
            except StopIteration:
                pass
            else:
                coroutine.close()
                self.fail('Unexpected suspension in mocked lifespan proof')
        imports_close.assert_awaited_once()
        streams_close.assert_awaited_once()
        dispose.assert_not_called()

    def test_opt_in_integration_is_inert_single_method(self):
        from tests.integration.core import owner_binding_install_health as fixture
        self.assertIsNone(fixture.OwnerBindingInstallHealthProof.inputs)
        self.assertEqual(unittest.defaultTestLoader.loadTestsFromTestCase(fixture.OwnerBindingInstallHealthProof).countTestCases(), 1)


if __name__ == '__main__':
    unittest.main()

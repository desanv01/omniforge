"""Synthetic configuration and injected connector proof for the normal CLI."""
import importlib.util
from dataclasses import dataclass
import io
import json
import logging
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from types import ModuleType
from unittest.mock import patch

from sqlalchemy.pool import QueuePool


ROOT = Path(__file__).resolve().parents[3]
ENTRY = ROOT / 'infra/core/doctor.py'
SPEC = importlib.util.spec_from_file_location('core_doctor_entry', ENTRY)
cli = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(cli)
SENTINEL = 'SYNTHETIC_PRIVATE_CONNECTION_DETAIL'


class FakeTransaction:
    def __init__(self, events):
        self.events = events

    def rollback(self):
        self.events.append('rollback')


class FakeConnection:
    def __init__(self, events):
        self.events = events

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.events.append('close')

    def begin(self):
        self.events.append('begin')
        return FakeTransaction(self.events)

    def execute(self, statement):
        self.events.append(str(statement))
        if str(statement) != 'SET TRANSACTION READ ONLY':
            raise AssertionError('Unexpected query outside injected migration helper')


class FakeEngine:
    def __init__(self, events, connect_error=False, dispose_error=False):
        self.events = events
        self.connect_error, self.dispose_error = connect_error, dispose_error

    def connect(self):
        self.events.append('connect')
        if self.connect_error:
            raise RuntimeError(SENTINEL)
        return FakeConnection(self.events)

    def dispose(self):
        self.events.append('dispose')
        if self.dispose_error:
            raise RuntimeError(SENTINEL)


class CoreDoctorTests(unittest.TestCase):
    def setUp(self):
        self.temporary = TemporaryDirectory(prefix='synthetic-doctor-')
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name).resolve()
        self.artifacts = self.root / 'artifacts'
        for name in ('staging', 'blobs'):
            (self.artifacts / name).mkdir(parents=True)
        self.config = self.root / 'config.json'
        self.data = {'database_url': 'postgresql+psycopg://synthetic:synthetic-password@127.0.0.1:54329/omniforge_rebuild_doctor',
                     'artifact_root': str(self.artifacts)}
        self.write_config()

    def write_config(self, raw=None):
        self.config.write_bytes(json.dumps(self.data).encode() if raw is None else raw)
        self.config.chmod(0o600)

    def invoke(self, *, environment=None, engine=None, revision=None, argv=()):
        events = []
        engine = FakeEngine(events) if engine is None else engine
        environment = {'OMNIFORGE_CONFIG': str(self.config)} if environment is None else environment
        out, err = io.BytesIO(), io.BytesIO()
        def migration(connection):
            connection.events.append('migration_at')
            return cli.MIGRATION if revision is None else revision
        with patch.dict(os.environ, environment, clear=True), patch.object(cli, 'engine_for', return_value=engine) as factory, \
                patch.object(cli, 'migration_at', side_effect=migration):
            code = cli.main(list(argv), stdout=out, stderr=err)
        self.assertNotIn(SENTINEL.encode(), out.getvalue() + err.getvalue())
        self.assertNotIn(b'synthetic-password', out.getvalue() + err.getvalue())
        self.assertNotIn(str(self.root).encode(), out.getvalue() + err.getvalue())
        return code, out.getvalue(), err.getvalue(), engine, factory

    def test_ready_redaction_read_only_transaction_and_cleanup(self):
        code, raw, err, engine, factory = self.invoke()
        self.assertEqual((code, err), (0, b''))
        result = json.loads(raw)
        self.assertEqual(result['status'], 'ready')
        self.assertTrue(result['ready'])
        self.assertEqual(result['optional'], {'provider': 'unverified', 'scheduler': 'unverified',
                                             'executor': 'unsupported', 'managed_import': 'unsupported'})
        self.assertEqual(engine.events, ['connect', 'begin', 'SET TRANSACTION READ ONLY', 'migration_at', 'rollback', 'close', 'dispose'])
        self.assertEqual(result['database_cleanup'], 'complete')
        factory.assert_called_once()
        self.assertLess(len(raw), cli.MAX_OUTPUT_BYTES)

    def test_missing_config_and_oversized_or_malformed_config(self):
        for environment in ({}, {'OMNIFORGE_CONFIG': str(self.root / 'missing.json')}):
            code, raw, err, engine, factory = self.invoke(environment=environment)
            self.assertEqual((code, json.loads(raw)['status'], err), (1, 'missing_config', b''))
            factory.assert_not_called()
        for raw in (b'\xff', b'[]', b'{}', b'{"database_url":"x","database_url":"y"}',
                    b'{"x":NaN}', b'x' * (cli.MAX_CONFIG_BYTES + 1)):
            self.write_config(raw)
            code, result, err, engine, factory = self.invoke()
            self.assertEqual((code, json.loads(result)['status'], err), (1, 'invalid_config', b''))
            factory.assert_not_called()

    def test_database_environment_overrides_refuse_before_config_open(self):
        for name in ('PGHOSTADDR', 'PGSERVICE', 'PGOPTIONS', 'PGPASSWORD', 'DATABASE_URL', 'OMNIFORGE_DATABASE_URL'):
            with self.subTest(name=name), patch.object(cli, '_read_config') as reader:
                code, raw, err, engine, factory = self.invoke(environment={
                    'OMNIFORGE_CONFIG': str(self.config), name: SENTINEL})
                self.assertEqual((code, json.loads(raw)['status'], err), (1, 'invalid_config', b''))
                reader.assert_not_called()
                factory.assert_not_called()

    def test_redirecting_urls_and_extra_config_are_invalid(self):
        urls = ('postgresql+psycopg://u:p@127.0.0.1:54329/omniforge_rebuild?hostaddr=192.0.2.1',
                'postgresql+psycopg://u:p@192.0.2.1:54329/omniforge_rebuild',
                'postgresql+psycopg://u:p@localhost:54329/omniforge_rebuild',
                'postgresql+psycopg://u@127.0.0.1:54329/omniforge_rebuild',
                'postgresql+psycopg://u:p@127.0.0.1/omniforge_rebuild',
                'postgresql+psycopg://u:p@127.0.0.1:54329/legacy', 'sqlite:///synthetic.db')
        for url in urls:
            self.data['database_url'] = url
            self.write_config()
            code, raw, err, engine, factory = self.invoke()
            self.assertEqual((code, json.loads(raw)['status'], err), (1, 'invalid_config', b''))
            factory.assert_not_called()
        self.data['extra'] = SENTINEL
        self.write_config()
        self.assertEqual(json.loads(self.invoke()[1])['status'], 'invalid_config')

    def test_database_unavailable_and_schema_mismatch_are_distinct(self):
        events = []
        code, raw, err, engine, factory = self.invoke(engine=FakeEngine(events, connect_error=True))
        self.assertEqual((code, json.loads(raw)['status'], err), (1, 'db_unavailable', b''))
        self.assertEqual(events, ['connect', 'dispose'])
        code, raw, err, engine, factory = self.invoke(revision=SENTINEL)
        result = json.loads(raw)
        self.assertEqual((code, result['status'], result['database']), (1, 'schema_mismatch', 'ready'))
        self.assertEqual(result['schema'], 'mismatch')
        self.assertEqual(engine.events[-3:], ['rollback', 'close', 'dispose'])

    def test_artifact_unavailable_and_cleanup_failure(self):
        with patch.object(cli.os, 'access', return_value=False):
            code, raw, err, engine, factory = self.invoke()
        self.assertEqual((code, json.loads(raw)['status'], err), (1, 'artifact_unavailable', b''))
        code, raw, err, engine, factory = self.invoke(engine=FakeEngine([], dispose_error=True))
        result = json.loads(raw)
        self.assertEqual((code, result['status'], result['database_cleanup']), (1, 'db_unavailable', 'failed'))

    def test_actual_pool_swallowed_close_and_reset_errors_are_redacted_and_latched(self):
        for failure in ('close', 'reset'):
            events = []

            class InertDBAPI:
                def __repr__(self):
                    return SENTINEL

                def rollback(self):
                    events.append('driver_reset')
                    if failure == 'reset':
                        raise RuntimeError(SENTINEL)

                def close(self):
                    events.append('driver_close')
                    if failure == 'close':
                        raise RuntimeError(SENTINEL)

            pool = QueuePool(lambda: InertDBAPI(), pool_size=1, max_overflow=0, echo='debug')
            previous_pool_log = pool.logger
            previous_engine_log = logging.getLogger('synthetic.doctor.engine')

            class PooledConnection(FakeConnection):
                def __init__(self):
                    super().__init__(events)
                    self.fairy = pool.connect()

                def __exit__(self, *args):
                    self.fairy.close()  # Real _finalize_fairy and reset behavior.
                    super().__exit__(*args)

            class OwnedEngine:
                logger = previous_engine_log

                def connect(self):
                    return PooledConnection()

                def dispose(self):
                    pool.dispose()  # Real _close_connection and swallowed errors.

            engine = OwnedEngine()
            engine.pool = pool
            captured = io.StringIO()
            handler = logging.StreamHandler(captured)
            outer_log = logging.getLogger('sqlalchemy.pool')
            original_handlers = list(outer_log.handlers)
            original_level = outer_log.level
            original_propagate = outer_log.propagate
            try:
                outer_log.addHandler(handler)
                outer_log.setLevel(logging.DEBUG)
                outer_log.propagate = False
                # Also capture any preinstalled echo handler's direct stream.
                with self.subTest(failure=failure), patch('sys.stdout', io.StringIO()) as direct_out, \
                        patch('sys.stderr', io.StringIO()) as direct_err:
                    code, raw, err, _, _ = self.invoke(engine=engine)
                    result = json.loads(raw)
                    self.assertEqual((code, result['status'], result['database_cleanup']),
                                     (1, 'db_unavailable', 'failed'))
                    self.assertEqual(err, b'')
                    self.assertNotIn(SENTINEL, captured.getvalue() + direct_out.getvalue() + direct_err.getvalue())
                    self.assertIs(pool.logger, previous_pool_log)
                    self.assertIs(engine.logger, previous_engine_log)
                    self.assertNotIn('logger', vars(engine))
                    self.assertIn('driver_close', events)
                    self.assertIn('driver_reset', events)
            finally:
                outer_log.handlers[:] = original_handlers
                outer_log.setLevel(original_level)
                outer_log.propagate = original_propagate

    def test_managed_import_config_is_outside_baseline_doctor_scope(self):
        self.data['imports'] = {'profile': 'local-managed-v1',
                                'manifest': str(self.artifacts / 'import-application.json')}
        self.write_config()
        code, raw, err, engine, factory = self.invoke()
        self.assertEqual((code, err), (1, b''))
        self.assertEqual(json.loads(raw)['status'], 'invalid_config')
        self.assertEqual(json.loads(raw)['optional']['managed_import'], 'unsupported')
        factory.assert_not_called()
        self.assertFalse((self.artifacts / 'import-application.json').exists())

    def test_fresh_import_and_normal_probe_against_narrow_baseline_settings(self):
        # Faithful baseline data/validation API: exactly three fields and no
        # PR72 import_config/unique_config helpers or imports instance member.
        @dataclass(frozen=True)
        class BaselineSettings:
            database_url: str
            artifact_root: Path
            upload_limit: int = 25 * 1024 * 1024

            def __post_init__(self):
                url = cli.make_url(self.database_url)
                if (url.drivername != 'postgresql+psycopg' or url.host != '127.0.0.1'
                        or not (url.database or '').startswith('omniforge_rebuild')):
                    raise ValueError()
                root = self.artifact_root.resolve()
                if (root == ROOT or ROOT in root.parents or not root.is_absolute()
                        or not 1 <= self.upload_limit <= 25 * 1024 * 1024):
                    raise ValueError()
                object.__setattr__(self, 'artifact_root', root)

        baseline = ModuleType('services.api.settings')
        baseline.Settings = BaselineSettings
        self.assertEqual(set(BaselineSettings.__dataclass_fields__),
                         {'database_url', 'artifact_root', 'upload_limit'})
        self.assertFalse(hasattr(baseline, 'import_config'))
        self.assertFalse(hasattr(baseline, 'unique_config'))
        spec = importlib.util.spec_from_file_location('baseline_only_core_doctor_entry', ENTRY)
        isolated = importlib.util.module_from_spec(spec)
        with patch.dict(sys.modules, {'services.api.settings': baseline}):
            spec.loader.exec_module(isolated)
        self.assertIs(isolated.Settings, BaselineSettings)
        self.assertFalse(hasattr(isolated, 'import_config'))
        events = []
        out, err = io.BytesIO(), io.BytesIO()
        with patch.dict(os.environ, {'OMNIFORGE_CONFIG': str(self.config)}, clear=True), \
                patch.object(isolated, 'engine_for', return_value=FakeEngine(events)), \
                patch.object(isolated, 'migration_at', return_value=isolated.MIGRATION):
            status = isolated.main([], stdout=out, stderr=err)
        self.assertEqual((status, err.getvalue()), (0, b''))
        result = json.loads(out.getvalue())
        self.assertEqual(result['status'], 'ready')
        self.assertEqual(result['optional']['managed_import'], 'unsupported')
        self.assertEqual(events, ['connect', 'begin', 'SET TRANSACTION READ ONLY', 'rollback', 'close', 'dispose'])

    def test_standalone_driver_notices_cancellation_and_logging_restoration(self):
        names = ('psycopg', 'sqlalchemy.dialects.postgresql')
        loggers = [logging.getLogger(name) for name in names]
        original = [(logger, logger.disabled, logger.level, list(logger.handlers), logger.propagate)
                    for logger in loggers]
        try:
            for mode in ('notice', 'cancel', 'failure'):
                captured = io.StringIO()
                expected_disabled = [mode == 'failure', False]
                for logger, disabled in zip(loggers, expected_disabled):
                    logger.disabled = disabled
                    logger.setLevel(logging.DEBUG)
                    logger.handlers[:] = [logging.StreamHandler(captured)]
                    logger.propagate = False
                events = []
                engine = FakeEngine(events)

                def probe(connection):
                    self.assertTrue(all(logger.disabled for logger in loggers))
                    loggers[0].warning('query cancellation failed: %s', RuntimeError(SENTINEL))
                    loggers[1].info('%s: %s', 'NOTICE', SENTINEL)
                    if mode == 'cancel':
                        raise KeyboardInterrupt(SENTINEL)
                    if mode == 'failure':
                        raise RuntimeError(SENTINEL)
                    return cli.MIGRATION

                out, err = io.BytesIO(), io.BytesIO()
                with self.subTest(mode=mode), patch.dict(os.environ, {'OMNIFORGE_CONFIG': str(self.config)}, clear=True), \
                        patch.object(cli, 'engine_for', return_value=engine), patch.object(cli, 'migration_at', side_effect=probe):
                    status = cli._standalone([], stdout=out, stderr=err)
                if mode == 'cancel':
                    self.assertEqual((status, out.getvalue(), err.getvalue()), (130, b'', b'core_doctor_cancelled\n'))
                else:
                    self.assertEqual(status, 0 if mode == 'notice' else 1)
                    self.assertEqual(err.getvalue(), b'')
                self.assertEqual(captured.getvalue(), '')
                self.assertNotIn(SENTINEL.encode(), out.getvalue() + err.getvalue())
                self.assertEqual([logger.disabled for logger in loggers], expected_disabled)
                self.assertEqual(events[-3:], ['rollback', 'close', 'dispose'])
        finally:
            for logger, disabled, level, handlers, propagate in original:
                logger.disabled = disabled
                logger.setLevel(level)
                logger.handlers[:] = handlers
                logger.propagate = propagate

    def test_actual_cli_with_synthetic_config_and_mock_connector(self):
        # Run the real __main__ route in a child with only its DB seam mocked.
        code = f'''
import runpy, sys
from unittest.mock import patch
sys.path.insert(0, {str(ROOT)!r})
class Transaction:
    def rollback(self): pass
class Connection:
    def __enter__(self): return self
    def __exit__(self, *args): pass
    def begin(self): return Transaction()
    def execute(self, statement):
        assert str(statement) == 'SET TRANSACTION READ ONLY'
class Engine:
    def connect(self): return Connection()
    def dispose(self): pass
with patch('services.api.db.engine_for', return_value=Engine()), patch('services.api.db.migration_at', return_value='0009_provider_diagnostics'):
    runpy.run_path({str(ENTRY)!r}, run_name='__main__')
'''
        environment = {'OMNIFORGE_CONFIG': str(self.config), 'PYTHONDONTWRITEBYTECODE': '1'}
        if 'SYSTEMROOT' in os.environ:
            environment['SYSTEMROOT'] = os.environ['SYSTEMROOT']
        result = subprocess.run([sys.executable, '-B', '-c', code], env=environment, cwd=ROOT,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=10)
        self.assertEqual((result.returncode, result.stderr), (0, b''))
        self.assertEqual(json.loads(result.stdout)['status'], 'ready')
        self.assertNotIn(b'synthetic-password', result.stdout)
        self.assertNotIn(str(self.root).encode(), result.stdout)

    def test_usage_and_actual_closed_output_pipe(self):
        code, raw, err, engine, factory = self.invoke(argv=(SENTINEL,))
        self.assertEqual((code, raw, err), (2, b'', cli.USAGE_ERROR))
        factory.assert_not_called()
        read_fd, write_fd = os.pipe()
        os.close(read_fd)
        environment = {'PYTHONDONTWRITEBYTECODE': '1'}
        if 'SYSTEMROOT' in os.environ:
            environment['SYSTEMROOT'] = os.environ['SYSTEMROOT']
        try:
            result = subprocess.run([sys.executable, '-B', str(ENTRY)], env=environment, cwd=ROOT,
                                    stdout=write_fd, stderr=subprocess.PIPE, timeout=10)
        finally:
            os.close(write_fd)
        self.assertEqual((result.returncode, result.stderr), (74, cli.IO_FAILURE))


if __name__ == '__main__':
    unittest.main()

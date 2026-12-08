"""One genuine hosted postgres-core synthetic ENOSPC-port drill.

Main owns integration and actual execution. Reuse the reviewed upgrade CI
service/config/cluster/source/migration helpers, never its upgrade proof itself.
One fresh fixture database/root, one HEAD migration, one fixture invocation.
No actual capacity exhaustion, service control, retries or resource deletion.
Allocations remain private and retained until the existing job teardown.

Lifecycle-redaction correction retains initial candidate identity
a999e34ba8e3f4c811892516e12578546122cd2eade0cf52baaf4e5fbacb0a14.
Both owned engines guard original pool+engine loggers before checkout through
disposal and exact restoration. Driver/dialect flags change only in main's
bounded invocation, with one final emission after their restoration.
"""
import hashlib
import json
import logging
from contextlib import contextmanager
from pathlib import Path
import re
import stat
from tempfile import mkdtemp
import unittest
from unittest.mock import Mock, patch
from uuid import UUID, uuid4

from sqlalchemy import text

from infra.core.doctor import _OwnedLifecycleLog
from services.api.db import engine_for
from services.api.settings import Settings
from tests.integration.operations import publication_space_failure_fixture as fixture
from tests.integration.operations import run_core_upgrade as core


shipped = core.shipped
SOURCE = Path(__file__).resolve().parents[3]
PINS = {
    'tests/integration/operations/run_core_upgrade.py': '23e82ebe17ca5edbf439a1e1d81e044ef58a53b4d3e9aebe54236446973454d0',
    'tests/integration/operations/publication_space_failure_fixture.py': 'fa13d51c17b9ffcdeb76b80d34093e878aae2f7eab7d606b40628081fbbf6097',
    'services/api/evidence.py': '520a09092dec6c0283b7d24fb665e292733680f35595495d3d8d97ea1da5e6b9',
    'services/api/evidence_access.py': '6615ed64f09a93ad40ac9b7cc8ee839ad8542f1e5ecc1a74d132850a62665bb8',
    'services/api/contracts.py': '524b277c880129f8d87425a56e4abddd6b8ab3bbea8380c8ece2e0339b60a61d',
    'services/api/errors.py': 'c93053f01cf592308b3ef3032672404b9b485f564f8ee6c9a6979f00a97218a9',
    'infra/core/doctor.py': '01d462a53b2cb066e155e1eb8e5ae035380a0d0bed3022ab87d4f29e13d69160',
}


class ControllerError(RuntimeError):
    def __init__(self):
        super().__init__('Synthetic publication space CI proof refused')


def require(value):
    if not value:
        raise ControllerError()


def check_sources():
    require(SOURCE == core.SOURCE)
    core.check_sources()
    for name, digest in PINS.items():
        path = SOURCE/name
        info = path.lstat()
        require(stat.S_ISREG(info.st_mode) and not path.is_symlink())
        with path.open('rb') as stream:
            raw = stream.read(131073)
        require(len(raw) <= 131072 and hashlib.sha256(raw).hexdigest() == digest)


def quiescent(container, name, expected):
    # Reviewed upgrade helper only admits upgrade names; this exact closed
    # space-fixture variant cannot select any unrelated database.
    require(name == expected and re.fullmatch('omniforge_rebuild_backup_space_[0-9a-f]{24}', name))
    answer = shipped.sql(container, shipped.DATABASE,
        "SELECT count(*) FROM pg_stat_activity WHERE backend_type='client backend' AND datname='"+name+"'",
        'space_quiescence')
    require(answer.strip() == b'0')


def validate_receipt(value, fixture_id):
    literal = {
        'scope':'quiescent_standard_publication_synthetic',
        'injected_failure':'ENOSPC_at_publish_file_before_copy',
        'healthy_reconciliation':'repaired', 'real_disk_exhaustion':'unverified',
    }
    integers = {'schema_version':1, 'injections':1, 'verified_artifacts':2, 'checked_out':0}
    booleans = {'failure_reported_pending':True, 'premature_success':False,
                'staged_bytes_preserved':True, 'unrelated_rows_unchanged':True}
    hashes = ('before_sha256','after_failure_sha256','after_retry_sha256')
    require(type(value) is dict and set(value) == set(literal)|set(integers)|set(booleans)|set(hashes)|{'fixture_id'})
    require(value['fixture_id'] == str(fixture_id))
    require(all(type(value[key]) is str and value[key] == expected for key,expected in literal.items()))
    require(all(type(value[key]) is int and value[key] == expected for key,expected in integers.items()))
    require(all(value[key] is expected for key,expected in booleans.items()))
    require(all(type(value[key]) is str and re.fullmatch('[0-9a-f]{64}',value[key]) for key in hashes))
    require(value['before_sha256'] == value['after_failure_sha256']
            and value['after_retry_sha256'] != value['before_sha256'])


@contextmanager
def owned_engine(settings):
    """Guard BOTH original owners before checkout through disposal/restore."""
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
            count = original_pool.checkedout()
            require(type(count) is int and count == 0)
        except KeyboardInterrupt:
            cancelled = True
        except Exception:
            failed = True
        # No checkout was permitted on incomplete installation. Never dispose
        # an unprotected original pool, which may format swallowed DBAPI errors.
        try:
            require(engine.logger is sink and original_pool.logger is sink)
            engine.dispose()
        except KeyboardInterrupt:
            cancelled = True
        except Exception:
            failed = True
        try:
            count = original_pool.checkedout()
            require(type(count) is int and count == 0)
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
        # Exact instance/class logger presence matters, not just equal values.
        # Complete an interrupted restore once for every original owned binding.
        for owner, had_local, previous in reversed(sink.originals):
            try:
                restored = ('logger' in vars(owner)) == had_local and getattr(owner,'logger',None) is previous
                if not restored:
                    failed = True
                    if had_local:
                        owner.logger = previous
                    elif 'logger' in vars(owner):
                        del owner.logger
                require(('logger' in vars(owner)) == had_local and getattr(owner,'logger',None) is previous)
            except KeyboardInterrupt:
                cancelled = True
            except Exception:
                failed = True
        failed = failed or sink.failed or sink.active
    if cancelled:
        raise KeyboardInterrupt()
    require(not failed)


def prove_same_cluster(settings, container):
    """Protected equivalent of shipped pre-migration socket/TCP correlation."""
    raw = shipped.sql(container,shipped.DATABASE,
        'SELECT system_identifier::text FROM pg_control_system()','container_cluster')
    require(type(raw) is bytes and len(raw) <= 32)
    cluster = raw.strip().decode('ascii')
    require(re.fullmatch('[1-9][0-9]{0,19}',cluster))
    socket = shipped.socket_identity(container,shipped.DATABASE,cluster)
    with owned_engine(settings) as engine:
        with owned_connection(engine) as connection:
            with read_only(connection):
                observed = connection.execute(text('''SELECT current_database(),current_user,session_user,
                    (SELECT oid::bigint FROM pg_database WHERE datname=current_database()),
                    (SELECT system_identifier::text FROM pg_control_system()),inet_server_port()''')).one()
                require(tuple(observed) == (shipped.DATABASE,shipped.USER,shipped.USER,
                        socket['database_oid'],cluster,shipped.PORT))
    return cluster


@contextmanager
def owned_connection(engine):
    connection = engine.connect()
    failed = cancelled = False
    try:
        yield connection
    except KeyboardInterrupt:
        cancelled = True
    except Exception:
        failed = True
    finally:
        try:
            connection.close()
        except KeyboardInterrupt:
            cancelled = True
        except Exception:
            failed = True
    if cancelled:
        raise KeyboardInterrupt()
    require(not failed)


@contextmanager
def read_only(connection):
    transaction = connection.begin()
    failed = cancelled = False
    try:
        connection.execute(text('SET TRANSACTION READ ONLY'))
        yield
    except KeyboardInterrupt:
        cancelled = True
    except Exception:
        failed = True
    finally:
        try:
            transaction.rollback()
        except KeyboardInterrupt:
            cancelled = True
        except Exception:
            failed = True
    if cancelled:
        raise KeyboardInterrupt()
    require(not failed)


def settle(container, name, service, identity, cluster):
    """Independent service/database settlement after protected engine teardown."""
    identity_ok = cancelled = False
    try:
        require(core.service_identity(container) == service)
        require(shipped.socket_identity(container,name,cluster) == identity)
        quiescent(container,name,name)
        identity_ok = True
    except KeyboardInterrupt:
        cancelled = True
    except Exception:
        identity_ok = False
    if cancelled:
        raise KeyboardInterrupt()
    require(identity_ok)


def prove(root, url, container, cluster):
    check_sources()
    service = core.service_identity(container)
    fixture_id = uuid4()
    plan = fixture.make_plan(fixture_id)
    name, basename = fixture.resource_names(fixture_id)
    require(re.fullmatch('omniforge_rebuild_backup_space_[0-9a-f]{24}',name))
    shipped.sql(container,shipped.DATABASE,'CREATE DATABASE "'+name+'" TEMPLATE template0','space_allocate')
    identity = shipped.socket_identity(container,name,cluster)
    workspace = Path(mkdtemp(prefix='space-proof-',dir=root))
    settings = Settings(url.set(database=name).render_as_string(hide_password=False),
                        shipped.prepare_root(workspace,basename))
    # The reviewed helper's exclusive private upgrade.json is generic Settings
    # serialization; this new workspace cannot collide with another allocation.
    config, config_sha = core.write_config(settings,workspace)
    receipt = None
    failed = cancelled = False
    try:
        require(core.service_identity(container) == service)
        require(shipped.socket_identity(container,name,cluster) == identity)
        quiescent(container,name,name)
        check_sources()
        core.migrate(settings,config,config_sha,fixture.HEAD)
        check_sources()
        quiescent(container,name,name)
        with owned_engine(settings) as engine:
            resource = shipped.pinned_resource(fixture.backup,engine,settings,identity)
            receipt = fixture.run_space_failure(resource,plan)
            validate_receipt(receipt,fixture_id)
    except KeyboardInterrupt:
        cancelled = True
    except Exception:
        failed = True
    finally:
        try:
            settle(container,name,service,identity,cluster)
        except KeyboardInterrupt:
            cancelled = True
        except Exception:
            failed = True
    if cancelled:
        raise KeyboardInterrupt()
    require(not failed and receipt is not None)
    return {
        'schema_version':1, 'result':'passed', 'scope':'hosted_postgres_core_synthetic_space_port',
        'fixture_id':str(fixture_id), 'migration_head':fixture.HEAD, 'fixture_runs':1,
        'injection':'ENOSPC_at_publish_file_before_copy', 'injections':1,
        'failure_reported_pending':True, 'staged_bytes_preserved':True,
        'unrelated_rows_unchanged':True, 'healthy_reconciliation':'repaired',
        'verified_artifacts':2, 'checked_out':0, 'database_quiescent':True,
        'before_sha256':receipt['before_sha256'], 'after_failure_sha256':receipt['after_failure_sha256'],
        'after_retry_sha256':receipt['after_retry_sha256'],
        'allocation':'retained_until_job_teardown', 'real_disk_exhaustion':'unverified',
    }


def run():
    root,settings,url,container = shipped.ci_environment()
    check_sources()
    core.service_identity(container)
    cluster = prove_same_cluster(settings,container)
    return prove(root,url,container,cluster)


def main():
    # Process-global driver/dialect cancellation/notice channels are suppressed
    # only for this bounded command; import and individual library helpers leave
    # them untouched. Emit exactly once AFTER all flags have been restored.
    saved = []
    receipt = None
    failed = cancelled = False
    try:
        for name in ('psycopg','sqlalchemy.dialects.postgresql'):
            logger = logging.getLogger(name)
            saved.append((logger,logger.disabled))
            logger.disabled = True
        receipt = run()
    except KeyboardInterrupt:
        cancelled = True
    except Exception:
        failed = True
    finally:
        for logger, disabled in reversed(saved):
            try:
                logger.disabled = disabled
                require(logger.disabled is disabled)
            except KeyboardInterrupt:
                cancelled = True
            except Exception:
                failed = True
    if cancelled or failed or receipt is None:
        receipt = {'result':'refused','scope':'hosted_postgres_core_synthetic_space_port',
                   'settlement':'unconfirmed'}
    print(json.dumps(receipt,sort_keys=True))
    return 130 if cancelled else 1 if failed or receipt.get('result') != 'passed' else 0


class InertControllerTests(unittest.TestCase):
    def receipt(self, identifier):
        return {'schema_version':1,'fixture_id':str(identifier),
            'scope':'quiescent_standard_publication_synthetic',
            'injected_failure':'ENOSPC_at_publish_file_before_copy','injections':1,
            'failure_reported_pending':True,'premature_success':False,
            'staged_bytes_preserved':True,'unrelated_rows_unchanged':True,
            'healthy_reconciliation':'repaired','verified_artifacts':2,'checked_out':0,
            'before_sha256':'a'*64,'after_failure_sha256':'a'*64,'after_retry_sha256':'b'*64,
            'real_disk_exhaustion':'unverified'}

    def test_closed_receipt(self):
        identifier = UUID(int=123)
        value = self.receipt(identifier)
        validate_receipt(value,identifier)
        for key, replacement in (('checked_out',False),('injections',True),
                ('staged_bytes_preserved',1),('real_disk_exhaustion','verified'),
                ('after_failure_sha256','c'*64),('after_retry_sha256','a'*64),('fixture_id','hostile')):
            with self.assertRaises(ControllerError): validate_receipt(value|{key:replacement},identifier)
        with self.assertRaises(ControllerError): validate_receipt(value|{'private':'hostile'},identifier)

    def test_exact_quiescence_name(self):
        name,_ = fixture.resource_names(UUID(int=123))
        with patch.object(shipped,'sql',return_value=b'0') as sql:
            quiescent('container',name,name)
            for invalid in ('production',name+"'",name+'x'):
                with self.assertRaises(ControllerError):quiescent('container',invalid,name)
            self.assertEqual(sql.call_count,1)

    def test_pool_disposal_on_failed_checkout_and_identity(self):
        from types import SimpleNamespace
        pool = SimpleNamespace(logger=Mock(),checkedout=Mock(side_effect=RuntimeError('hostile pool')))
        engine = SimpleNamespace(logger=Mock(),pool=pool,dispose=Mock())
        original = engine.logger,pool.logger
        with patch(__name__+'.engine_for',return_value=engine):
            with self.assertRaises(ControllerError):
                with owned_engine(None):pass
        engine.dispose.assert_called_once()
        self.assertIs(engine.logger,original[0])
        self.assertIs(pool.logger,original[1])
        with patch.object(core,'service_identity',return_value=('id','image')), \
                patch.object(shipped,'socket_identity',return_value={'oid':1}), \
                patch(__name__+'.quiescent') as quiet:
            settle('id','name',('id','image'),{'oid':1},'123')
            quiet.assert_called_once()

    def test_one_migration_one_fixture_and_cancellation_settlement(self):
        identifier, engine, resource = UUID(int=123), Mock(), object()
        engine.logger, engine.pool.logger = Mock(), Mock()
        engine.pool.checkedout.return_value = 0
        url = Mock()
        url.set.return_value.render_as_string.return_value = 'synthetic'
        with patch(__name__+'.uuid4',return_value=identifier),patch(__name__+'.check_sources'), \
                patch.object(core,'service_identity',return_value=('id','image')), \
                patch.object(shipped,'sql') as allocate,patch.object(shipped,'socket_identity',return_value={'oid':1}), \
                patch(__name__+'.mkdtemp',return_value='/synthetic/workspace'), \
                patch.object(shipped,'prepare_root',side_effect=lambda root,name:root/name), \
                patch(__name__+'.Settings',side_effect=lambda url,root:Mock(database_url=url,artifact_root=root)), \
                patch.object(core,'write_config',return_value=(Path('/synthetic/config'),'a'*64)), \
                patch.object(core,'migrate') as migrate,patch(__name__+'.quiescent'), \
                patch(__name__+'.engine_for',return_value=engine), \
                patch.object(shipped,'pinned_resource',return_value=resource), \
                patch.object(fixture,'run_space_failure',return_value=self.receipt(identifier)) as run:
            result = prove(Path('/synthetic'),url,'container','123')
            self.assertEqual(result['fixture_runs'],1)
            self.assertEqual(allocate.call_count,1)
            self.assertEqual(migrate.call_count,1)
            self.assertEqual(migrate.call_args.args[-1],fixture.HEAD)
            run.assert_called_once()
            engine.dispose.assert_called_once()
            run.reset_mock();migrate.reset_mock();engine.dispose.reset_mock()
            run.side_effect = KeyboardInterrupt()
            with self.assertRaises(KeyboardInterrupt):prove(Path('/synthetic'),url,'container','123')
            run.assert_called_once();migrate.assert_called_once();engine.dispose.assert_called_once()

    def test_fixed_cancellation_and_error_output(self):
        for error in (RuntimeError('hostile DSN'), KeyboardInterrupt()):
            with patch.object(shipped,'ci_environment',side_effect=error),patch('builtins.print') as output:
                self.assertEqual(main(),130 if isinstance(error,KeyboardInterrupt) else 1)
                self.assertEqual(output.call_count,1)
                self.assertNotIn('hostile',str(output.call_args))

    def test_real_queuepool_logged_swallowed_errors_block_success(self):
        from contextlib import redirect_stderr
        from io import StringIO
        from sqlalchemy.engine import Engine, URL
        from sqlalchemy.engine.default import DefaultDialect
        from sqlalchemy.pool import QueuePool
        formats = []
        class PrivateFailure(Exception):
            def __str__(self):
                formats.append(True)
                raise AssertionError('Do not format cleanup detail')
        for phase in ('reset','close'):
            with self.subTest(phase=phase):
                dbapi = Mock()
                if phase == 'reset':
                    dbapi.rollback.side_effect = PrivateFailure('PRIVATE_POOL_SENTINEL')
                dbapi.close.side_effect = PrivateFailure('PRIVATE_POOL_SENTINEL')
                pool = QueuePool(lambda:dbapi)
                engine = Engine(pool,DefaultDialect(),URL.create('postgresql'),hide_parameters=True)
                original = [(owner,'logger' in vars(owner),owner.logger) for owner in (engine,pool)]
                output = StringIO()
                with redirect_stderr(output),patch(__name__+'.engine_for',return_value=engine):
                    with self.assertRaises(ControllerError):
                        with owned_engine(None) as selected:
                            proxy = selected.raw_connection()
                            proxy.close()  # Actual QueuePool reset/invalidate/close logging.
                self.assertEqual(formats,[])
                self.assertNotIn('PRIVATE_POOL_SENTINEL',output.getvalue())
                self.assertEqual(pool.checkedout(),0)
                dbapi.close.assert_called_once()
                for owner,had_local,logger in original:
                    self.assertIs(owner.logger,logger)
                    self.assertEqual('logger' in vars(owner),had_local)

    def test_protected_socket_tcp_correlation_before_migration(self):
        from types import SimpleNamespace
        pool = SimpleNamespace(logger=Mock(),checkedout=Mock(return_value=0))
        connection = Mock()
        engine = SimpleNamespace(logger=Mock(),pool=pool,connect=Mock(return_value=connection),dispose=Mock())
        original = engine.logger,pool.logger
        expected = (shipped.DATABASE,shipped.USER,shipped.USER,42,'123456',shipped.PORT)
        def execute(statement):
            self.assertIsInstance(engine.logger,_OwnedLifecycleLog)
            self.assertIs(engine.logger,pool.logger)
            return Mock(one=Mock(return_value=expected))
        connection.execute.side_effect = execute
        with patch(__name__+'.engine_for',return_value=engine),patch.object(shipped,'sql',return_value=b'123456\n'), \
                patch.object(shipped,'socket_identity',return_value={'database_oid':42}) as socket:
            self.assertEqual(prove_same_cluster(None,'container'),'123456')
            socket.assert_called_once_with('container',shipped.DATABASE,'123456')
            connection.begin.return_value.rollback.assert_called_once()
            connection.close.assert_called_once()
            engine.dispose.assert_called_once()
            expected = (*expected[:-1],5433)
            with self.assertRaises(ControllerError):prove_same_cluster(None,'container')
        self.assertIs(engine.logger,original[0])
        self.assertIs(pool.logger,original[1])

    def test_cancellation_all_cleanup_phases_and_single_emit_after_restore(self):
        from contextlib import redirect_stdout, redirect_stderr
        from io import StringIO
        from types import SimpleNamespace
        for phase in ('work','rollback','close','dispose'):
            with self.subTest(phase=phase):
                pool = SimpleNamespace(logger=Mock(),checkedout=Mock(return_value=0))
                connection = Mock()
                engine = SimpleNamespace(logger=Mock(),pool=pool,connect=Mock(return_value=connection),dispose=Mock())
                original = engine.logger,pool.logger
                if phase == 'rollback':connection.begin.return_value.rollback.side_effect=KeyboardInterrupt('PRIVATE_CANCEL_SENTINEL')
                if phase == 'close':connection.close.side_effect=KeyboardInterrupt('PRIVATE_CANCEL_SENTINEL')
                if phase == 'dispose':engine.dispose.side_effect=KeyboardInterrupt('PRIVATE_CANCEL_SENTINEL')
                saved = [(logging.getLogger(name),logging.getLogger(name).disabled)
                         for name in ('psycopg','sqlalchemy.dialects.postgresql')]
                def cancelled_run():
                    with owned_engine(None) as selected:
                        with owned_connection(selected) as conn:
                            with read_only(conn):
                                for logger,_ in saved:
                                    logger.warning('PRIVATE_CANCEL_SENTINEL')
                                if phase == 'work':raise KeyboardInterrupt('PRIVATE_CANCEL_SENTINEL')
                    return {'result':'passed'}
                emitted = []
                def emit(raw):
                    for logger,disabled in saved:self.assertIs(logger.disabled,disabled)
                    self.assertIs(engine.logger,original[0])
                    self.assertIs(pool.logger,original[1])
                    emitted.append(raw)
                output,errors = StringIO(),StringIO()
                with patch(__name__+'.engine_for',return_value=engine),patch(__name__+'.run',side_effect=cancelled_run), \
                        patch('builtins.print',side_effect=emit),redirect_stdout(output),redirect_stderr(errors):
                    self.assertEqual(main(),130)
                self.assertEqual(len(emitted),1)
                self.assertEqual(json.loads(emitted[0])['result'],'refused')
                self.assertNotIn('PRIVATE_CANCEL_SENTINEL',emitted[0]+output.getvalue()+errors.getvalue())
                connection.begin.return_value.rollback.assert_called_once()
                connection.close.assert_called_once()
                engine.dispose.assert_called_once()


if __name__ == '__main__':
    raise SystemExit(main())

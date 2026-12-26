"""One hosted postgres-core synthetic upgrade drill; no general operator mode.

Main owns workflow registration and actual execution. Existing CI service and
config are positively correlated before allocating a fresh named database/root.
No service lifecycle, downloads, install, existing resource mutation or deletion.
Retain this allocation, including failures, until the hosted job tears it down.
Run only InertControllerTests during worker preparation.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
from tempfile import mkdtemp
import unittest
from unittest.mock import Mock, patch
from uuid import UUID, uuid4

from services.api.db import engine_for
from services.api.settings import Settings
from tests.integration.operations import core_upgrade_fixture as fixture
from tests.integration.operations import run_backup_restore as shipped


SOURCE = Path(__file__).resolve().parents[3]
PINS = {
    'infra/core/migrate.py': '2dc22b7438837bb921f5586094feb720543859de8f291e09ee84db5925b38a9c',
    'migrations/env.py': '654af10871d87893b0d646df5ce7c89bb658a1494e89a27ce70eb4bd76a83bf8',
    'migrations/versions/0001_core.py': '9761dd45ef0a5a1618e3e44eb4f49936219a391eb514283467afc64fc3dd792c',
    'migrations/versions/0002_capture.py': 'a6e0817dd72b23636db53e719775c6dbde444bb7ea112f94cf9021f965e56ec1',
    'migrations/versions/0003_runs.py': '2e04cab67d2dab38a2d5f998ec1740a039ea0a9ac293fbc8660fa44fab57200b',
    'migrations/versions/0004_run_execution.py': 'b8e92ce744c0a6bde1e433bd4e7538852216e9d2bacecd230a2fa85d5922e726',
    'migrations/versions/0005_provider_profiles.py': 'cb395081eb4171ce1a3ae3b3421a0e3f42a1a3284beb2884d68324f756f8ddd0',
    'migrations/versions/0006_profile_bindings.py': 'b8af14e7e24bd450dc336b70b2dfd7514c6ee7691e46cb42c6d6f5a49d946804',
    'migrations/versions/0007_run_delivery.py': '4aee8f64726bed412ec9a8ff74ffe5fb4ca2193d81c7c04a91a0baf2c657f15d',
    'migrations/versions/0008_run_cancellation.py': 'ecfb5749195ff356cf90a639a7ba501b05f1e108e2a3a9c7af78b01b9bdd4515',
    'migrations/versions/0009_provider_diagnostics.py': '4c9804bc97a39f182596a11dcedac2dafd58a20754a13214fc60e0b51e5562bd',
    'migrations/versions/0010_owner_oidc_binding.py': 'cde652f7dca7ade4b19d89765095bb42e4e4fb69281c036f9874ed37a7930ea1',
    'migrations/versions/0011_case_notes.py': '2532928a976a27c6e43b4313ea54048f6409389ee3a1af3ec6611e5ed7bae83f',
    'migrations/versions/0012_ai_journal.py': 'bd602658339656a0e79ec53dbaf21dadeaa86d510befc50d298c913adc42baec',
    'migrations/versions/0013_defense_workspace.py': '9cc87dd4f97ba1e1982458fb809c90d1dea4917c93d764a655b1f09817c256b4',
    'migrations/versions/0014_case_review.py': '4fed8589348a1eb3bb3d22ea6a5f7ec3ae7cd1736c5d7fa0434627f71098b132',
    'migrations/versions/0015_review_journal.py': 'cfe892c3b4dbca8eea5c22c7a9fb5c074cd33fe5d206714ec7feca46e5c6811c',
    'services/api/db.py': '7d525067b4b911a4590a2a6a3cee8402dd72c592af34ae8379c1223d914b2cdd',
    'services/api/settings.py': '5747a5e558671fe699a3daec3bea8718d8991c27ffb34456fec97010f0883a78',
    'tests/integration/operations/backup_restore_fixture.py': '1a16b41351722487594af5c292a570041810c188d782b2611edf8c6b57a46380',
    'tests/integration/operations/core_upgrade_fixture.py': '280ae0957369da78af090753686b7cce57060be84a1db1fe9fca830c72d2f200',
    'tests/integration/operations/run_backup_restore.py': 'ac73aef838d6045be59ce8a62498ea02a18fb2e8c5a303e3eb1496e96cf2147e',
    'migrations/versions/0016_workbench.py': '83080ebaff3e491b6991c341f9e8269a19719a9e6dfe3e2b88472806a984b8bf',
    'migrations/versions/0017_workbench_journal.py': '29a711aba9216feb69b1267606e05d223648eebf3204125491d1ff2e459e9942',
    'migrations/versions/0018_workbench_documents.py': '00468a1c631e1b738c94d15cf4b4f94ccfe22c7b7809c3cc5d6f1452c79472f0',
    'migrations/versions/0019_workbench_sessions.py': 'b45a7cc5ad83d8239facd5446a3c0e9d509fca81052e9302f2c30d0966ec8426',
}


class ControllerError(RuntimeError):
    def __init__(self):
        super().__init__('Synthetic core upgrade controller refused')


def require(value):
    if not value:
        raise ControllerError()


def check_sources():
    require(Path.cwd().resolve() == SOURCE
            and SOURCE == Path(os.environ['GITHUB_WORKSPACE']).resolve(strict=True)/'rebuild')
    names = tuple(sorted(path.name for path in (SOURCE/'migrations/versions').iterdir()
                         if path.suffix == '.py'))
    require(names == tuple(sorted(Path(name).name for name in PINS if name.startswith('migrations/versions/'))))
    for name, expected in PINS.items():
        path = SOURCE/name
        info = path.lstat()
        require(stat.S_ISREG(info.st_mode) and not path.is_symlink())
        with path.open('rb') as stream:
            raw = stream.read(131073)
        require(len(raw) <= 131072 and hashlib.sha256(raw).hexdigest() == expected)


def service_identity(container):
    require(type(container) is str and re.fullmatch('[0-9a-f]{64}', container))
    raw = shipped.run_command([*shipped.DOCKER, 'inspect', '--type=container', '--format',
        '[{{json .Id}},{{json .Image}},{{json .Config.Image}},{{json .State.Running}}]', container], 'upgrade_service')
    require(type(raw) is bytes and 0 < len(raw) <= 512)
    value = json.loads(raw)
    image = shipped.run_command([*shipped.DOCKER, 'image', 'inspect', '--format', '{{.Id}}', shipped.IMAGE],
                                'upgrade_image')
    require(type(image) is bytes and len(image) <= 80)
    image_id = image.strip().decode('ascii')
    require(re.fullmatch('sha256:[0-9a-f]{64}', image_id) and type(value) is list and len(value) == 4
            and value[0] == container and value[1] == image_id and value[2] == shipped.IMAGE and value[3] is True)
    return container, image_id


def quiescent(container, name, expected_name):
    # The shipped helper's src/dst-only name grammar intentionally cannot admit
    # this fixture. This narrower exact-name variant never accepts supplied SQL.
    require(name == expected_name and re.fullmatch('omniforge_rebuild_backup_upgrade_[0-9a-f]{24}', name))
    raw = shipped.sql(container, shipped.DATABASE,
        "SELECT count(*) FROM pg_stat_activity WHERE backend_type='client backend' AND datname='"+name+"'",
        'upgrade_quiescence')
    require(raw.strip() == b'0')


def write_config(settings, workspace):
    path = workspace/'upgrade.json'
    raw = json.dumps({'database_url': settings.database_url, 'artifact_root': str(settings.artifact_root)},
                     sort_keys=True, separators=(',', ':')).encode('utf-8')
    descriptor = os.open(path, os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW, 0o600)
    with os.fdopen(descriptor, 'wb') as stream:
        require(stream.write(raw) == len(raw))
        stream.flush()
        os.fsync(stream.fileno())
    return path, hashlib.sha256(raw).hexdigest()


def migrate(settings, config, config_sha, target):
    require(target in (fixture.PRIOR, fixture.HEAD))
    check_sources()
    info = config.lstat()
    require(stat.S_ISREG(info.st_mode) and not config.is_symlink()
            and info.st_uid == os.getuid() and info.st_mode & 0o077 == 0)
    raw = config.read_bytes()
    require(len(raw) <= 16384 and hashlib.sha256(raw).hexdigest() == config_sha
            and json.loads(raw) == {'database_url': settings.database_url, 'artifact_root': str(settings.artifact_root)})
    environment = {key: value for key, value in os.environ.items() if not key.startswith('PG')}
    environment.update(OMNIFORGE_CONFIG=str(config), PYTHONPATH=str(SOURCE), PYTHONDONTWRITEBYTECODE='1')
    # Real shipped migration CLI; no apply/read_current injection at runtime.
    shipped.run_command([sys.executable, '-B', '-m', 'infra.core.migrate', '--target', target],
                        'upgrade_migration', stdout=subprocess.DEVNULL, env=environment)
    check_sources()


def prove(root, url, container, cluster_id):
    check_sources()
    service = service_identity(container)
    fixture_id = uuid4()
    plan = fixture.make_plan(fixture_id)
    name, root_name = fixture.resource_names(fixture_id)
    require(re.fullmatch('omniforge_rebuild_backup_upgrade_[0-9a-f]{24}', name))
    # CREATE without IF NOT EXISTS or fallback: collision cannot claim an old DB.
    shipped.sql(container, shipped.DATABASE, 'CREATE DATABASE "'+name+'" TEMPLATE template0', 'upgrade_allocate')
    expected = shipped.socket_identity(container, name, cluster_id)
    workspace = Path(mkdtemp(prefix='upgrade-proof-', dir=root))
    settings = Settings(url.set(database=name).render_as_string(hide_password=False),
                        shipped.prepare_root(workspace, root_name))
    config, config_sha = write_config(settings, workspace)
    engine = None
    successful = False
    settled = False
    receipt = None
    try:
        require(service_identity(container) == service)
        require(shipped.socket_identity(container, name, cluster_id) == expected)
        quiescent(container, name, name)
        migrate(settings, config, config_sha, fixture.PRIOR)
        quiescent(container, name, name)
        engine = engine_for(settings)
        resource = shipped.pinned_resource(fixture.backup, engine, settings, expected)
        calls = []
        def upgrade(selected, target):
            require(selected is resource and target == fixture.HEAD and len(calls) < 2)
            calls.append(target)
            require(engine.pool.checkedout() == 0 and service_identity(container) == service)
            require(shipped.socket_identity(container, name, cluster_id) == expected)
            engine.dispose()
            quiescent(container, name, name)
            try:
                migrate(settings, config, config_sha, target)
            finally:
                quiescent(container, name, name)
        receipt = fixture.run_upgrade(resource, plan, upgrade)
        require(calls == [fixture.HEAD, fixture.HEAD] and engine.pool.checkedout() == 0
                and receipt.get('selected_rows_preserved') is True and receipt.get('repeat_preserved') is True)
        successful = True
    finally:
        try:
            if engine is not None:
                try:
                    require(engine.pool.checkedout() == 0)
                finally:
                    engine.dispose()
            require(service_identity(container) == service)
            require(shipped.socket_identity(container, name, cluster_id) == expected)
            quiescent(container, name, name)
            settled = True
        finally:
            require(settled)
    require(successful and receipt is not None)
    return {'schema_version': 1, 'result': 'passed', 'scope': 'hosted_postgres_core_synthetic_upgrade',
            'prior_revision': fixture.PRIOR, 'migration_head': fixture.HEAD, 'head_calls': 2,
            'verified_artifacts': 2, 'selected_rows_preserved': True, 'repeat_preserved': True,
            'checked_out': 0, 'database_quiescent': True, 'fixture_id': str(fixture_id),
            'rows_sha256': receipt['rows_sha256'], 'allocation': 'retained_until_job_teardown',
            'production_upgrade': 'unverified'}


def main():
    try:
        root, settings, url, container = shipped.ci_environment()
        check_sources()
        service_identity(container)
        cluster = shipped.prove_same_cluster(settings, container)
        result = prove(root, url, container, cluster)
    except (Exception, KeyboardInterrupt):
        print('{"result":"refused","scope":"hosted_postgres_core_synthetic_upgrade","settlement":"unconfirmed"}')
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


class InertControllerTests(unittest.TestCase):
    """No real DB, filesystem writes, process, Docker, network or config reads."""
    def test_service_and_exact_image(self):
        container, image = 'a'*64, 'sha256:'+'b'*64
        with patch.object(shipped, 'run_command', side_effect=[json.dumps([container,image,shipped.IMAGE,True]).encode(),image.encode()]):
            self.assertEqual(service_identity(container),(container,image))
        for value in ([container,image,shipped.IMAGE,1], ['c'*64,image,shipped.IMAGE,True], [container,'sha256:'+'c'*64,shipped.IMAGE,True]):
            with patch.object(shipped, 'run_command', side_effect=[json.dumps(value).encode(),image.encode()]):
                with self.assertRaises(ControllerError): service_identity(container)

    def test_name_guard_before_sql(self):
        name, _ = fixture.resource_names(UUID(int=123))
        with patch.object(shipped, 'sql', return_value=b'0') as sql:
            quiescent('container',name,name)
            self.assertEqual(sql.call_count,1)
            for invalid in ('production',name+"'",name+'x'):
                with self.assertRaises(ControllerError): quiescent('container',invalid,name)
            self.assertEqual(sql.call_count,1)

    def test_real_migration_command_and_closed_targets(self):
        config, settings = Mock(), Mock()
        settings.database_url, settings.artifact_root = 'synthetic', Path('/synthetic')
        raw = json.dumps({'database_url':'synthetic','artifact_root':str(settings.artifact_root)}).encode()
        config.read_bytes.return_value = raw
        config.is_symlink.return_value = False
        config.lstat.return_value = Mock(st_mode=stat.S_IFREG|0o600,st_uid=1000)
        with patch(__name__+'.check_sources'), patch.object(os,'getuid',return_value=1000,create=True), \
                patch.object(shipped,'run_command') as command:
            for target in (fixture.PRIOR,fixture.HEAD,fixture.HEAD):
                migrate(settings,config,hashlib.sha256(raw).hexdigest(),target)
            self.assertEqual([call.args[0][-1] for call in command.call_args_list],
                             [fixture.PRIOR,fixture.HEAD,fixture.HEAD])
            self.assertTrue(all(call.args[0][2:4] == ['-m','infra.core.migrate'] for call in command.call_args_list))
            with self.assertRaises(ControllerError): migrate(settings,config,'0'*64,'head')
            self.assertEqual(command.call_count,3)

    def test_fixed_failure_boundary(self):
        with patch.object(shipped,'ci_environment',side_effect=RuntimeError('hostile DSN')), \
                patch('builtins.print') as output:
            self.assertEqual(main(),1)
            self.assertNotIn('hostile',str(output.call_args))

    def test_orchestration_and_failure_settlement(self):
        identity = {'database_name':'synthetic'}
        engine, resource = Mock(), object()
        engine.pool.checkedout.return_value = 0
        calls = []
        fail = [False]
        def migration(settings, config, digest, target):
            calls.append(target)
            if fail[0] and target == fixture.HEAD:
                raise RuntimeError('synthetic child failure')
        def run_fixture(selected, plan, callback):
            self.assertIs(selected, resource)
            callback(selected, fixture.HEAD)
            callback(selected, fixture.HEAD)
            return {'selected_rows_preserved':True,'repeat_preserved':True,'rows_sha256':'a'*64}
        url = Mock()
        url.set.return_value.render_as_string.return_value = 'synthetic-only'
        with patch(__name__+'.check_sources'), patch(__name__+'.service_identity',return_value=('id','image')), \
                patch(__name__+'.Settings',side_effect=lambda url,root:Mock(database_url=url,artifact_root=root)), \
                patch(__name__+'.mkdtemp',return_value='/synthetic/workspace'), \
                patch(__name__+'.write_config',return_value=(Path('/synthetic/config'),'a'*64)), \
                patch(__name__+'.engine_for',return_value=engine), patch(__name__+'.migrate',side_effect=migration), \
                patch(__name__+'.quiescent') as quiet, patch.object(shipped,'sql') as sql, \
                patch.object(shipped,'socket_identity',return_value=identity), \
                patch.object(shipped,'prepare_root',side_effect=lambda root,name:root/name), \
                patch.object(shipped,'pinned_resource',return_value=resource), \
                patch.object(fixture,'run_upgrade',side_effect=run_fixture):
            result = prove(Path('/synthetic'),url,'container','123')
            self.assertEqual(calls,[fixture.PRIOR,fixture.HEAD,fixture.HEAD])
            self.assertEqual(result['result'],'passed')
            self.assertEqual(engine.dispose.call_count,3)
            self.assertEqual(sql.call_count,1)
            self.assertTrue(str(sql.call_args.args[2]).startswith('CREATE DATABASE "omniforge_rebuild_backup_upgrade_'))
            fail[0]=True
            calls.clear()
            engine.dispose.reset_mock()
            quiet.reset_mock()
            with self.assertRaises(RuntimeError): prove(Path('/synthetic'),url,'container','123')
            self.assertEqual(calls,[fixture.PRIOR,fixture.HEAD])
            self.assertEqual(engine.dispose.call_count,2)
            self.assertGreaterEqual(quiet.call_count,5)


if __name__ == '__main__':
    raise SystemExit(main())

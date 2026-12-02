"""Caller-owned, quiescent synthetic 0008 -> 0009 preservation acceptance.

No engine creation, migration implementation, config discovery, subprocess,
provisioning, disposal, deletion or automatic retry. Main supplies fresh resource
identities and the migration callback. Only InertContractTests run in preparation.
The shipped backup fixture supplies the shared resource and byte-reader contract.
"""
from dataclasses import dataclass, replace
import hashlib
from pathlib import Path
import unittest
from unittest.mock import Mock, patch
from uuid import UUID

from sqlalchemy import text

from tests.integration.operations import backup_restore_fixture as backup
from services.api.db import MIGRATION, migration_at


PRIOR = '0008_run_cancellation'
HEAD = '0009_provider_diagnostics'
BASE_TABLES = ('principals', 'cases', 'case_grants', 'artifacts', 'artifact_associations',
               'idempotency', 'runs', 'run_events', 'run_outbox', 'run_attempts',
               'run_outputs', 'run_scheduler_executions', 'provider_profile_versions',
               'provider_enrollments', 'run_scheduler_submissions', 'run_cancellations',
               'run_cancel_targets', 'run_cancel_receipts')
ADDED_TABLES = ('provider_diagnostics', 'provider_diagnostic_rounds')
DatabaseIdentity = backup.DatabaseIdentity
OwnedRoot = backup.OwnedRoot
Resource = backup.Resource
Plan = backup.Plan
make_plan = backup.make_plan


class UpgradeError(RuntimeError):
    def __init__(self, stage):
        self.stage = stage
        super().__init__('Synthetic core upgrade fixture refused')


def require(value, stage):
    if not value:
        raise UpgradeError(stage)


@dataclass(frozen=True)
class Snapshot:
    revision: str
    selected: backup.Observation
    table_counts: tuple[tuple[str, int], ...]


def resource_names(fixture_id):
    backup.make_plan(fixture_id)
    return ('omniforge_rebuild_backup_upgrade_' + fixture_id.hex[:24],
            'omniforge-upgrade-' + fixture_id.hex)


def _admit(resource, plan):
    require(MIGRATION == HEAD, 'shipped_head')
    backup._plan(plan)
    backup._binding(resource)
    database, root = resource_names(plan.fixture_id)
    require(resource.identity.database_name == database and resource.root.path.name == root,
            'fresh_resource_binding')
    # The backup resource guard binds exact DB OID + cluster ID + role + server
    # endpoint, loopback client URL, root device/inode/private owner and zero pool.
    backup._qualify(resource)


def _table_counts(connection, revision):
    require(revision in (PRIOR, HEAD), 'revision')
    tables = BASE_TABLES + (ADDED_TABLES if revision == HEAD else ())
    names = tuple(connection.execute(text(
        "SELECT tablename FROM pg_tables WHERE schemaname='public' ORDER BY tablename LIMIT 24"
    )).scalars().all())
    require(names == tuple(sorted((*tables, 'alembic_version'))), 'table_set')
    # Only fixed source identifiers are interpolated, never caller strings.
    return tuple((name, connection.execute(text('SELECT count(*) FROM ' + name)).scalar_one())
                 for name in tables)


def _expected_counts(revision, seeded=True):
    selected = dict(backup.COUNTS) if seeded else {}
    return tuple((name, selected.get(name, 0))
                 for name in BASE_TABLES + (ADDED_TABLES if revision == HEAD else ()))


def seed_prior(resource, plan):
    """Write fixed synthetic rows/blobs only into an admitted empty 0008 DB/root.

    Partial writes/files are preserved on failure for Main; never clean or retry.
    """
    _admit(resource, plan)
    root = backup._root(resource)
    for name in ('staging', 'blobs'):
        require(not any((root / name).iterdir()), 'root_not_empty')
    try:
        with resource.engine.begin() as connection:
            backup._identity(connection, resource)
            require(migration_at(connection) == PRIOR, 'prior_revision')
            require(_table_counts(connection, PRIOR) == _expected_counts(PRIOR, False), 'database_not_empty')
            for _, _, _, content in plan.artifacts:
                backup._blob_write(root, content)
            expected = backup._expected_rows(plan)
            connection.execute(text('INSERT INTO principals(id,label,token_hash) VALUES(:id,:label,:token_hash)'), expected['principal'])
            connection.execute(text('''INSERT INTO cases(id,revision,title,objective,policy_profile_ref,created_at,updated_at)
                VALUES(:id,:revision,:title,:objective,:policy_profile_ref,:created_at,:updated_at)'''), expected['case'])
            connection.execute(text('INSERT INTO case_grants(principal_id,case_id,can_write) VALUES(:principal_id,:case_id,:can_write)'), expected['grant'])
            for row in expected['members']:
                connection.execute(text('INSERT INTO artifacts(id,sha256,bytes) VALUES(:id,:sha256,:bytes)'),
                                   {key: row[key] for key in ('sha256', 'bytes')} | {'id': row['artifact_id']})
                connection.execute(text('''INSERT INTO artifact_associations(id,case_id,artifact_id,source_id,original_name,
                    media_type,publication_status,revision,stage_name,captured_at,imported_at,captured_at_original,
                    captured_at_offset,captured_at_provenance) VALUES(:id,:case_id,:artifact_id,:source_id,:original_name,
                    :media_type,:publication_status,:revision,:stage_name,:captured_at,:imported_at,:captured_at_original,
                    :captured_at_offset,:captured_at_provenance)'''),
                    {key: value for key, value in row.items() if key not in ('sha256', 'bytes')})
            require(_table_counts(connection, PRIOR) == _expected_counts(PRIOR), 'seed_counts')
    finally:
        backup._settled(resource)
    return observe(resource, plan, PRIOR)


def observe(resource, plan, revision):
    """Read-only SQL observation plus shipped verified case-reader exact bytes."""
    _admit(resource, plan)
    require(revision in (PRIOR, HEAD), 'revision')
    try:
        with resource.engine.connect() as connection:
            transaction = connection.begin()
            try:
                connection.execute(text('SET TRANSACTION READ ONLY'))
                backup._identity(connection, resource)
                require(migration_at(connection) == revision, 'observed_revision')
                counts = _table_counts(connection, revision)
                require(counts == _expected_counts(revision), 'observation_counts')
                rows = {
                    'principal': dict(connection.execute(text('SELECT id,label,token_hash FROM principals WHERE id=:id'), {'id': plan.principal_id}).mappings().one()),
                    'case': dict(connection.execute(text('SELECT id,revision,title,objective,policy_profile_ref,created_at,updated_at FROM cases WHERE id=:id'), {'id': plan.case_id}).mappings().one()),
                    'grant': dict(connection.execute(text('SELECT principal_id,case_id,can_write FROM case_grants WHERE principal_id=:p AND case_id=:c'), {'p': plan.principal_id, 'c': plan.case_id}).mappings().one()),
                    'members': [dict(row) for row in connection.execute(text('''SELECT a.id,a.case_id,a.artifact_id,a.source_id,
                        a.original_name,a.media_type,a.publication_status,a.revision,a.stage_name,a.captured_at,a.imported_at,
                        a.captured_at_original,a.captured_at_offset,a.captured_at_provenance,b.sha256,b.bytes
                        FROM artifact_associations a JOIN artifacts b ON b.id=a.artifact_id
                        WHERE a.case_id=:case ORDER BY a.id LIMIT 3'''), {'case': plan.case_id}).mappings().all()],
                }
                require(rows == backup._expected_rows(plan), 'observation_rows')
                row_hash = backup._rows_digest(rows)
            finally:
                transaction.rollback()
        reader = backup.bind_read_range(resource.engine, backup._root(resource), plan.principal_id, plan.case_id)
        checks = []
        for _, association, _, content in sorted(plan.artifacts, key=lambda item: item[1]):
            digest = hashlib.sha256(content).hexdigest()
            actual = reader(association, digest, 0, len(content))
            require(type(actual) is bytes and actual == content, 'verified_bytes')
            checks.append((str(association), hashlib.sha256(actual).hexdigest(), len(actual)))
    finally:
        backup._settled(resource)
    selected = backup.Observation(plan.fixture_id, row_hash, backup.COUNTS, tuple(checks), 0)
    return Snapshot(revision, selected, counts)


def compare_stages(plan, before, after, repeated):
    backup._plan(plan)
    for value, revision in ((before, PRIOR), (after, HEAD), (repeated, HEAD)):
        require(type(value) is Snapshot and value.revision == revision
                and value.table_counts == _expected_counts(revision)
                and value.selected == backup._expected_observation(plan), 'preservation_mismatch')
    return {'schema_version': 1, 'fixture_id': str(plan.fixture_id),
            'scope': 'isolated_quiescent_synthetic_0008_to_0009',
            'prior_revision': PRIOR, 'migration_head': HEAD, 'repeat_head': HEAD,
            'selected_rows_preserved': True, 'verified_artifacts': 2,
            'rows_sha256': before.selected.rows_sha256, 'checked_out': 0,
            'repeat_preserved': True, 'production_upgrade': 'unverified',
            'rollback': 'unverified', 'credentials': 'unverified'}


def run_upgrade(resource, plan, upgrade):
    """Invoke Main's callback twice as upgrade(resource, HEAD), without retries.

    Callback owns migration execution and its connection/process settlement;
    this fixture checks the injected engine pool before and after each call.
    """
    require(callable(upgrade), 'migration_callback')
    before = seed_prior(resource, plan)
    observations = []
    for _ in range(2):
        _admit(resource, plan)
        try:
            try:
                upgrade(resource, HEAD)
            except Exception:
                raise UpgradeError('migration_callback') from None
        finally:
            backup._settled(resource)
        observations.append(observe(resource, plan, HEAD))
    return compare_stages(plan, before, *observations)


class InertContractTests(unittest.TestCase):
    """No real engine, DB, files, callback process or root access."""
    def test_comparison_and_corruption(self):
        plan = make_plan(UUID(int=123))
        selected = backup._expected_observation(plan)
        before = Snapshot(PRIOR, selected, _expected_counts(PRIOR))
        after = Snapshot(HEAD, selected, _expected_counts(HEAD))
        self.assertTrue(compare_stages(plan, before, after, after)['repeat_preserved'])
        for invalid in (replace(after, revision=PRIOR), replace(after, table_counts=()),
                        replace(after, selected=replace(selected, rows_sha256='0'*64)),
                        replace(after, selected=replace(selected, checked_out=1)),
                        replace(after, selected=replace(selected, verified_members=()))):
            with self.assertRaises(UpgradeError):
                compare_stages(plan, before, after, invalid)

    def test_binding_without_resource_access(self):
        from types import SimpleNamespace
        plan = make_plan(UUID(int=123))
        database, root = resource_names(plan.fixture_id)
        self.assertLessEqual(len(database), 63)
        self.assertRegex(database, r'^omniforge_rebuild_backup_[a-z0-9_]{1,35}$')
        resource = SimpleNamespace(identity=SimpleNamespace(database_name=database),
                                   root=SimpleNamespace(path=Path('/synthetic')/root))
        with patch.object(backup, '_binding'), patch.object(backup, '_qualify') as qualify:
            _admit(resource, plan)
            qualify.assert_called_once_with(resource)
            resource.identity.database_name = 'production'
            with self.assertRaises(UpgradeError):
                _admit(resource, plan)
            self.assertEqual(qualify.call_count, 1)

    def test_orchestration_and_settlement(self):
        plan, resource = make_plan(UUID(int=123)), object()
        selected = backup._expected_observation(plan)
        before = Snapshot(PRIOR, selected, _expected_counts(PRIOR))
        after = Snapshot(HEAD, selected, _expected_counts(HEAD))
        with patch(__name__+'.seed_prior', return_value=before), patch(__name__+'._admit'), \
                patch(__name__+'.observe', return_value=after), patch.object(backup, '_settled') as settled:
            callback = Mock()
            self.assertTrue(run_upgrade(resource, plan, callback)['repeat_preserved'])
            self.assertEqual(callback.call_count, 2)
            self.assertEqual(settled.call_count, 2)
            callback.assert_called_with(resource, HEAD)
            callback.reset_mock()
            callback.side_effect = RuntimeError('hostile diagnostic')
            with self.assertRaises(UpgradeError) as error:
                run_upgrade(resource, plan, callback)
            self.assertEqual(callback.call_count, 1)
            self.assertNotIn('hostile', str(error.exception))

    def test_shipped_in_memory_verified_reader(self):
        # Reuse the shipped exact-byte and corruption/refusal proof, in memory.
        case = backup.InertContractTests('test_shipped_reader_checks_exact_in_memory_bytes')
        case.test_shipped_reader_checks_exact_in_memory_bytes()

    def test_read_only_observation_and_changed_bytes(self):
        plan = make_plan(UUID(int=123))
        expected = backup._expected_rows(plan)
        connection = Mock()
        connection.__enter__ = Mock(return_value=connection)
        connection.__exit__ = Mock(return_value=False)
        def execute(statement, parameters=None):
            result = Mock()
            sql = str(statement)
            if 'FROM principals WHERE' in sql:
                result.mappings.return_value.one.return_value = expected['principal']
            elif 'FROM cases WHERE' in sql:
                result.mappings.return_value.one.return_value = expected['case']
            elif 'FROM case_grants WHERE' in sql:
                result.mappings.return_value.one.return_value = expected['grant']
            elif 'FROM artifact_associations a JOIN' in sql:
                result.mappings.return_value.all.return_value = expected['members']
            return result
        connection.execute.side_effect = execute
        resource = Mock()
        resource.engine.connect.return_value = connection
        reader = Mock()
        with patch(__name__+'._admit'), patch(__name__+'.migration_at', return_value=HEAD), \
                patch(__name__+'._table_counts', return_value=_expected_counts(HEAD)), \
                patch.object(backup, '_identity'), patch.object(backup, '_root'), \
                patch.object(backup, '_settled') as settled, patch.object(backup, 'bind_read_range', return_value=reader):
            reader.side_effect = [item[3] for item in sorted(plan.artifacts, key=lambda item: item[1])]
            observed = observe(resource, plan, HEAD)
            self.assertEqual(observed.selected, backup._expected_observation(plan))
            self.assertIn('SET TRANSACTION READ ONLY', [str(call.args[0]) for call in connection.execute.call_args_list])
            connection.begin.return_value.rollback.assert_called_once()
            reader.side_effect = lambda *args: b'changed'
            with self.assertRaises(UpgradeError):
                observe(resource, plan, HEAD)
            self.assertEqual(settled.call_count, 2)


if __name__ == '__main__':
    raise SystemExit('Main must inject isolated resources; preparation runs InertContractTests only')

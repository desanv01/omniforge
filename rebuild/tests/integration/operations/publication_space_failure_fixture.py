"""Synthetic standard-publication ENOSPC port failure; Main owns real resources.

No engine/config discovery, processes, PR72 imports, disk filling or mounting.
The injected failure is BEFORE publish_file copies bytes, not a real filesystem
write/fsync failure. Restore the exact port before the real reconciliation retry.
Requires one quiescent caller and no concurrent module patching or application
threads. Partial rows/files are retained on failure; never delete or auto-retry.
"""
from copy import deepcopy
import errno
import hashlib
import json
import os
from pathlib import Path
import unittest
from unittest.mock import Mock, patch
from uuid import UUID

from sqlalchemy import text

from services.api import evidence
from services.api.db import MIGRATION, migration_at
from services.api.errors import Problem
from tests.integration.operations import backup_restore_fixture as backup


TABLES = ('principals', 'cases', 'case_grants', 'artifacts', 'artifact_associations',
          'idempotency', 'runs', 'run_events', 'run_outbox', 'run_attempts',
          'run_outputs', 'run_scheduler_executions', 'provider_profile_versions',
          'provider_enrollments', 'run_scheduler_submissions', 'run_cancellations',
          'run_cancel_targets', 'run_cancel_receipts', 'provider_diagnostics', 'provider_diagnostic_rounds')
HEAD = '0009_provider_diagnostics'
DatabaseIdentity, OwnedRoot, Resource = backup.DatabaseIdentity, backup.OwnedRoot, backup.Resource
Plan, make_plan = backup.Plan, backup.make_plan


class SpaceFailureError(RuntimeError):
    def __init__(self, stage):
        self.stage = stage
        super().__init__('Synthetic publication space fixture refused')


def require(value, stage):
    if not value:
        raise SpaceFailureError(stage)


def resource_names(fixture_id):
    make_plan(fixture_id)
    return ('omniforge_rebuild_backup_space_'+fixture_id.hex[:24], 'omniforge-space-'+fixture_id.hex)


def _admit(resource, plan):
    backup._plan(plan)
    backup._binding(resource)
    database, root = resource_names(plan.fixture_id)
    require(MIGRATION == HEAD and resource.identity.database_name == database
            and resource.root.path.name == root, 'resource_binding')
    backup._qualify(resource)


def _canonical(value):
    return json.dumps(value, default=backup._normal, sort_keys=True, separators=(',', ':')).encode()


def _digest(value):
    raw = _canonical(value)
    require(len(raw) <= 32768, 'snapshot_bound')
    return hashlib.sha256(raw).hexdigest()


def _tables(connection, seeded):
    require(migration_at(connection) == HEAD, 'schema')
    names = tuple(connection.execute(text(
        "SELECT tablename FROM pg_tables WHERE schemaname='public' ORDER BY tablename LIMIT 24"
    )).scalars().all())
    require(names == tuple(sorted((*TABLES, 'alembic_version'))), 'table_set')
    expected = dict(backup.COUNTS) | {'idempotency': 1} if seeded else {}
    for name in TABLES:
        count = connection.execute(text('SELECT count(*) FROM '+name)).scalar_one()
        require(type(count) is int and count == expected.get(name, 0), 'table_counts')


def _snapshot(resource, plan):
    _admit(resource, plan)
    try:
        with resource.engine.connect() as connection:
            transaction = connection.begin()
            try:
                connection.execute(text('SET TRANSACTION READ ONLY'))
                backup._identity(connection, resource)
                _tables(connection, True)
                result = {}
                for name in TABLES:
                    rows = [dict(row) for row in connection.execute(text('SELECT * FROM '+name+' LIMIT 3')).mappings().all()]
                    rows.sort(key=lambda row: str(row.get('id', row.get('principal_id', ''))))
                    result[name] = rows
                _digest(result)
                return result
            finally:
                transaction.rollback()
    finally:
        backup._settled(resource)


def _target(plan):
    artifact, association, source, content = plan.artifacts[0]
    row = next(row for row in backup._expected_rows(plan)['members'] if row['id'] == association)
    return association, content, row


def _response(plan):
    _, _, row = _target(plan)
    row = {key: value for key, value in row.items() if key != 'stage_name'}
    row.update(publication_status='committed', revision=2)
    return evidence.ArtifactAssociation.model_validate(row).model_dump(mode='json')


def _seed(resource, plan):
    _admit(resource, plan)
    root = backup._root(resource)
    require(not any((root/'staging').iterdir()) and not any((root/'blobs').iterdir()), 'root_not_empty')
    association, content, target = _target(plan)
    try:
        with resource.engine.begin() as connection:
            backup._identity(connection, resource)
            _tables(connection, False)
            expected = backup._expected_rows(plan)
            connection.execute(text('INSERT INTO principals(id,label,token_hash) VALUES(:id,:label,:token_hash)'), expected['principal'])
            connection.execute(text('''INSERT INTO cases(id,revision,title,objective,policy_profile_ref,created_at,updated_at)
                VALUES(:id,:revision,:title,:objective,:policy_profile_ref,:created_at,:updated_at)'''), expected['case'])
            connection.execute(text('INSERT INTO case_grants(principal_id,case_id,can_write) VALUES(:principal_id,:case_id,:can_write)'), expected['grant'])
            for row in expected['members']:
                connection.execute(text('INSERT INTO artifacts(id,sha256,bytes) VALUES(:id,:sha256,:bytes)'),
                    {'id':row['artifact_id'], 'sha256':row['sha256'], 'bytes':row['bytes']})
                record = {key:value for key,value in row.items() if key not in ('sha256','bytes')}
                if row['id'] == association:
                    record['publication_status'] = 'pending'
                connection.execute(text('''INSERT INTO artifact_associations(id,case_id,artifact_id,source_id,original_name,
                    media_type,publication_status,revision,stage_name,captured_at,imported_at,captured_at_original,
                    captured_at_offset,captured_at_provenance) VALUES(:id,:case_id,:artifact_id,:source_id,:original_name,
                    :media_type,:publication_status,:revision,:stage_name,:captured_at,:imported_at,:captured_at_original,
                    :captured_at_offset,:captured_at_provenance)'''), record)
            connection.execute(text('''INSERT INTO idempotency(principal_id,operation,key,body_hash,response,status)
                VALUES(:principal,:operation,:key,:hash,CAST(:response AS jsonb),202)'''),
                {'principal':plan.principal_id, 'operation':'upload:'+str(plan.case_id),
                 'key':'space-'+plan.fixture_id.hex, 'hash':hashlib.sha256(content).hexdigest(),
                 'response':json.dumps({'id':str(association)})})
            descriptor = os.open(root/'staging'/target['stage_name'],
                os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW, 0o600)
            with os.fdopen(descriptor,'wb') as stream:
                require(stream.write(content) == len(content), 'stage_write')
                stream.flush()
                os.fsync(stream.fileno())
            directory = os.open(root/'staging', os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
            for _, other, _, data in plan.artifacts:
                if other != association:
                    backup._blob_write(root,data)
            _tables(connection, True)
    finally:
        backup._settled(resource)


def _outcome(record, association, bucket):
    expected = {name:[] for name in ('repaired','pending','skipped','unconfirmed','unattempted')}
    expected[bucket] = [str(association)]
    require(record == expected, 'reconciliation_outcome')


def _healthy_expected(before, plan):
    result = deepcopy(before)
    association, _, _ = _target(plan)
    matched = [row for row in result['artifact_associations'] if row['id'] == association]
    require(len(matched) == 1, 'target_row')
    matched[0].update(publication_status='committed', revision=2)
    require(len(result['idempotency']) == 1, 'idempotency_row')
    result['idempotency'][0].update(status=201, response=_response(plan))
    return result


def _verify_bytes(resource, plan, pending):
    association, content, target = _target(plan)
    root = backup._root(resource)
    require(evidence.verify_file(root/'staging'/target['stage_name'], target['sha256'], len(content)), 'stage_bytes')
    reader = backup.bind_read_range(resource.engine, root, plan.principal_id, plan.case_id)
    try:
        for _, item, _, data in plan.artifacts:
            digest = hashlib.sha256(data).hexdigest()
            if pending and item == association:
                require(not (root/'blobs'/digest).exists(), 'premature_blob')
                try:
                    reader(item,digest,0,len(data))
                except Problem as error:
                    require(error.code == 'publication_pending' and error.status == 503, 'pending_reader')
                else:
                    raise SpaceFailureError('premature_success')
            else:
                actual = reader(item,digest,0,len(data))
                require(type(actual) is bytes and actual == data, 'verified_bytes')
    finally:
        backup._settled(resource)


def run_space_failure(resource, plan):
    """One scoped ENOSPC, then one genuine healthy reconciliation, no retries."""
    _seed(resource,plan)
    before = _snapshot(resource,plan)
    _verify_bytes(resource,plan,True)
    association, content, target = _target(plan)
    root = backup._root(resource)
    original = evidence.publish_file
    injections = []
    def exhausted(selected_root, stage_name, digest, size, **options):
        require(selected_root == root and stage_name == target['stage_name']
                and digest == target['sha256'] and size == len(content)
                and not injections, 'injection_scope')
        injections.append(errno.ENOSPC)
        raise OSError(errno.ENOSPC, 'synthetic_publication_space')
    try:
        with patch.object(evidence,'publish_file',exhausted):
            failed = evidence.reconcile(resource.engine,root,limit=1)
        require(evidence.publish_file is original and injections == [errno.ENOSPC], 'port_restoration')
        _outcome(failed,association,'pending')
        after_failure = _snapshot(resource,plan)
        require(after_failure == before, 'failure_changed_rows')
        _verify_bytes(resource,plan,True)
        repaired = evidence.reconcile(resource.engine,root,limit=1)
        _outcome(repaired,association,'repaired')
        after_retry = _snapshot(resource,plan)
        require(after_retry == _healthy_expected(before,plan), 'retry_changed_rows')
        _verify_bytes(resource,plan,False)
    finally:
        require(evidence.publish_file is original, 'port_restoration')
        backup._settled(resource)
    return {'schema_version':1, 'fixture_id':str(plan.fixture_id),
            'scope':'quiescent_standard_publication_synthetic',
            'injected_failure':'ENOSPC_at_publish_file_before_copy', 'injections':1,
            'failure_reported_pending':True, 'premature_success':False,
            'staged_bytes_preserved':True, 'unrelated_rows_unchanged':True,
            'healthy_reconciliation':'repaired', 'verified_artifacts':2, 'checked_out':0,
            'before_sha256':_digest(before), 'after_failure_sha256':_digest(after_failure),
            'after_retry_sha256':_digest(after_retry), 'real_disk_exhaustion':'unverified'}


class InertContractTests(unittest.TestCase):
    def test_expected_response_and_unrelated_rows(self):
        plan = make_plan(UUID(int=123))
        association, _, row = _target(plan)
        before = {'artifact_associations':[dict(row,publication_status='pending'),{'id':UUID(int=777),'revision':1}],
                  'idempotency':[{'status':202,'response':{'id':str(association)},'key':'retained'}],
                  'other':[{'value':'unchanged'}]}
        after = _healthy_expected(before,plan)
        self.assertEqual(before['idempotency'][0]['status'],202)
        self.assertEqual(after['idempotency'][0]['status'],201)
        self.assertEqual(after['artifact_associations'][0]['revision'],2)
        self.assertEqual(after['artifact_associations'][1],before['artifact_associations'][1])
        self.assertEqual(after['other'],before['other'])
        self.assertEqual(after['idempotency'][0]['response']['publication_status'],'committed')

    def test_scoped_injection_real_restore_and_retry_port(self):
        plan, resource = make_plan(UUID(int=123)), Mock()
        association, content, target = _target(plan)
        root = Path('/synthetic')
        before = {'artifact_associations':[dict(target,publication_status='pending')],
                  'idempotency':[{'status':202,'response':{'id':str(association)}}]}
        expected = _healthy_expected(before,plan)
        real_port = evidence.publish_file
        calls = []
        def reconcile(engine, selected_root, limit):
            self.assertEqual(limit,1)
            calls.append('reconcile')
            if len(calls) == 1:
                with self.assertRaises(SpaceFailureError):
                    evidence.publish_file(root/'wrong',target['stage_name'],target['sha256'],len(content))
                with self.assertRaises(OSError) as error:
                    evidence.publish_file(root,target['stage_name'],target['sha256'],len(content),temporary_path=lambda:None)
                self.assertEqual(error.exception.errno,errno.ENOSPC)
                with self.assertRaises(SpaceFailureError):
                    evidence.publish_file(root,target['stage_name'],target['sha256'],len(content),temporary_path=lambda:None)
                return {'repaired':[],'pending':[str(association)],'skipped':[],'unconfirmed':[],'unattempted':[]}
            self.assertIs(evidence.publish_file,real_port)
            return {'repaired':[str(association)],'pending':[],'skipped':[],'unconfirmed':[],'unattempted':[]}
        with patch(__name__+'._seed'), patch(__name__+'._snapshot',side_effect=[before,deepcopy(before),expected]), \
                patch(__name__+'._verify_bytes') as verify, patch.object(backup,'_root',return_value=root), \
                patch.object(backup,'_settled') as settled, patch.object(evidence,'reconcile',side_effect=reconcile):
            receipt = run_space_failure(resource,plan)
            self.assertEqual(receipt['healthy_reconciliation'],'repaired')
            self.assertEqual(verify.call_count,3)
            self.assertEqual(calls,['reconcile','reconcile'])
            settled.assert_called_once_with(resource)
        self.assertIs(evidence.publish_file,real_port)

    def test_no_healthy_retry_after_changed_rows(self):
        plan, resource = make_plan(UUID(int=123)), Mock()
        association, content, target = _target(plan)
        root = Path('/synthetic')
        original = evidence.publish_file
        def reconcile(*args,**kwargs):
            try:
                evidence.publish_file(root,target['stage_name'],target['sha256'],len(content))
            except OSError:
                return {'repaired':[],'pending':[str(association)],'skipped':[],'unconfirmed':[],'unattempted':[]}
        with patch(__name__+'._seed'), patch(__name__+'._snapshot',side_effect=[{}, {'changed':True}]), \
                patch(__name__+'._verify_bytes'), patch.object(backup,'_root',return_value=root), \
                patch.object(backup,'_settled'), patch.object(evidence,'reconcile',side_effect=reconcile) as repair:
            with self.assertRaises(SpaceFailureError): run_space_failure(resource,plan)
            self.assertEqual(repair.call_count,1)
        self.assertIs(evidence.publish_file,original)

    def test_shipped_verified_reader_in_memory(self):
        backup.InertContractTests().test_shipped_reader_checks_exact_in_memory_bytes()

    def test_shipped_reconcile_preserves_failure_identity(self):
        plan = make_plan(UUID(int=123))
        association, _, target = _target(plan)
        connection, engine = Mock(), Mock()
        statements, failures = [], []
        replace_error = [False]
        class Context:
            def __enter__(self):
                return connection
            def __exit__(self, kind, error, traceback):
                if error is not None:
                    failures.append(error)
                    if replace_error[0]:
                        raise OSError(errno.ENOSPC,'synthetic transaction replacement')
                return False
        engine.connect.side_effect = lambda:Context()
        engine.begin.side_effect = lambda:Context()
        def execute(statement, parameters=None):
            sql = str(statement)
            statements.append(sql)
            result = Mock()
            if 'FOR UPDATE SKIP LOCKED' in sql:
                result.scalar_one_or_none.return_value = association
            elif 'SELECT id FROM artifact_associations' in sql:
                result.scalars.return_value.all.return_value = [association]
            elif 'JOIN artifacts b' in sql:
                result.mappings.return_value.one.return_value = {
                    key:value for key,value in dict(target,publication_status='pending').items() if key != 'stage_name'}
            elif 'SELECT stage_name' in sql:
                result.scalar_one.return_value = target['stage_name']
            return result
        connection.execute.side_effect = execute
        failure = OSError(errno.ENOSPC,'synthetic publisher boundary')
        with patch.object(evidence,'publish_file',side_effect=failure):
            _outcome(evidence.reconcile(engine,Path('/synthetic'),limit=1),association,'pending')
            self.assertIs(failures[-1],failure)
            self.assertFalse(any(statement.lstrip().startswith('UPDATE') for statement in statements))
            replace_error[0]=True
            uncertain = evidence.reconcile(engine,Path('/synthetic'),limit=1)
            self.assertEqual(uncertain['unconfirmed'],[str(association)])
            with self.assertRaises(SpaceFailureError): _outcome(uncertain,association,'pending')


if __name__ == '__main__':
    raise SystemExit('Main must inject isolated resources; preparation runs InertContractTests only')

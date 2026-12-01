"""Prepared quiescent synthetic drill fixture. Main owns every external resource.

No default engines/roots, config discovery, dump, restore, provisioning or cleanup.
Only InertContractTests are released for local preparation. Main must independently
identify both databases, their clusters and root inodes before calling seed_source.
"""
from dataclasses import asdict, dataclass, replace
from datetime import datetime, timezone
import hashlib
import io
import json
import os
from pathlib import Path
import re
import stat
import unittest
from unittest.mock import Mock, patch
from uuid import NAMESPACE_URL, UUID, uuid5

from sqlalchemy import text

from infra.backup.verify_bundle import verify_bundle
from packages.contracts.backup import manifest as backup
from packages.contracts.evidence.models import Provenance
from services.api.db import MIGRATION, migration_at
from services.api.errors import Problem
from services.api.evidence_access import bind_read_range


STAMP = datetime(2026, 12, 1, tzinfo=timezone.utc)
CONTENTS = (b'OmniForge synthetic dump drill artifact A\x00\xff\r\n',
            bytes(range(256)) + b'\x00synthetic artifact B\xfe')
COUNTS = (('principals', 1), ('cases', 1), ('case_grants', 1),
          ('artifacts', 2), ('artifact_associations', 2))
IDENTITY_SQL = """SELECT current_database() AS database_name, current_user AS role,
    (SELECT oid::bigint FROM pg_database WHERE datname=current_database()) AS database_oid,
    (SELECT system_identifier::text FROM pg_control_system()) AS system_identifier,
    inet_server_addr()::text AS server_address, inet_server_port() AS server_port"""


class FixtureError(RuntimeError):
    def __init__(self, stage):
        self.stage = stage
        super().__init__('Synthetic backup/restore fixture refused')


def require(value, stage):
    if not value:
        raise FixtureError(stage)


@dataclass(frozen=True)
class DatabaseIdentity:
    database_name: str
    role: str
    database_oid: int
    system_identifier: str
    server_address: str
    server_port: int


@dataclass(frozen=True)
class OwnedRoot:
    path: Path
    device: int
    inode: int


@dataclass(frozen=True)
class Resource:
    engine: object
    identity: DatabaseIdentity
    client_port: int
    root: OwnedRoot


@dataclass(frozen=True)
class Plan:
    fixture_id: UUID
    principal_id: UUID
    case_id: UUID
    token_hash: str
    artifacts: tuple[tuple[UUID, UUID, UUID, bytes], ...]
    missing_association: UUID


@dataclass(frozen=True)
class Observation:
    fixture_id: UUID
    rows_sha256: str
    counts: tuple[tuple[str, int], ...]
    verified_members: tuple[tuple[str, str, int], ...]
    checked_out: int


def make_plan(fixture_id):
    require(type(fixture_id) is UUID and fixture_id.int != 0, 'fixture_identity')
    def identifier(name):
        return uuid5(NAMESPACE_URL, 'omniforge-quiescent-backup-v1:' + str(fixture_id) + ':' + name)
    return Plan(fixture_id, identifier('principal'), identifier('case'),
                hashlib.sha256(('synthetic-proof-token:' + str(fixture_id)).encode()).hexdigest(),
                tuple((identifier('artifact-' + str(i)), identifier('association-' + str(i)),
                       identifier('source-' + str(i)), content) for i, content in enumerate(CONTENTS)),
                identifier('missing-association'))


def _plan(plan):
    require(type(plan) is Plan and plan == make_plan(plan.fixture_id), 'fixture_plan')


def _binding(resource):
    require(type(resource) is Resource and type(resource.identity) is DatabaseIdentity
            and type(resource.root) is OwnedRoot, 'resource_binding')
    require(isinstance(resource.root.path, Path) and type(resource.root.device) is int
            and resource.root.device >= 0 and type(resource.root.inode) is int
            and resource.root.inode > 0, 'root_binding')
    expected = resource.identity
    require(type(expected.database_name) is str and re.fullmatch(
        r'omniforge_rebuild_backup_[a-z0-9_]{1,35}', expected.database_name), 'isolated_database')
    require(type(expected.role) is str and re.fullmatch(r'[a-z_][a-z0-9_]{0,62}', expected.role), 'role')
    require(type(expected.database_oid) is int and expected.database_oid > 0
            and type(expected.system_identifier) is str
            and re.fullmatch(r'[1-9][0-9]{0,19}', expected.system_identifier), 'database_identity')
    require(type(expected.server_address) is str and len(expected.server_address) <= 64
            and type(expected.server_port) is int and 1 <= expected.server_port <= 65535
            and type(resource.client_port) is int and 1 <= resource.client_port <= 65535, 'endpoint')
    url = resource.engine.url
    require(url.drivername == 'postgresql+psycopg' and url.host == '127.0.0.1' and not url.query
            and url.port == resource.client_port and url.database == expected.database_name
            and url.username == expected.role, 'engine_binding')
    require(callable(getattr(resource.engine.pool, 'checkedout', None)), 'pool_profile')


def _settled(resource):
    checked_out = resource.engine.pool.checkedout()
    require(type(checked_out) is int and checked_out == 0, 'connections_unsettled')


def _root(resource):
    require(os.name == 'posix', 'root_profile')
    root = resource.root.path
    require(isinstance(root, Path) and root.is_absolute() and root.resolve(strict=True) == root, 'root_alias')
    source = Path(__file__).resolve().parents[3]
    require(root != source and source not in root.parents, 'root_scope')
    for path in (root, root / 'staging', root / 'blobs'):
        info = path.lstat()
        require(stat.S_ISDIR(info.st_mode) and not path.is_symlink()
                and info.st_uid == os.geteuid() and not info.st_mode & 0o077, 'root_owner')
    info = root.stat()
    require((info.st_dev, info.st_ino) == (resource.root.device, resource.root.inode), 'root_identity')
    return root


def _identity(connection, resource):
    observed = dict(connection.execute(text(IDENTITY_SQL)).mappings().one())
    require(observed == asdict(resource.identity), 'database_identity')


def _qualify(resource):
    _binding(resource)
    _settled(resource)
    _root(resource)
    try:
        with resource.engine.connect() as connection:
            transaction = connection.begin()
            try:
                connection.execute(text('SET TRANSACTION READ ONLY'))
                _identity(connection, resource)
            finally:
                transaction.rollback()
    finally:
        _settled(resource)


def _pair(source, target):
    _binding(source)
    _binding(target)
    require(source.engine is not target.engine
            and source.identity.database_name != target.identity.database_name
            and (source.identity.system_identifier, source.identity.database_oid)
                != (target.identity.system_identifier, target.identity.database_oid), 'resource_separation')
    left, right = source.root.path, target.root.path
    require(left != right and left not in right.parents and right not in left.parents
            and (source.root.device, source.root.inode) != (target.root.device, target.root.inode),
            'root_separation')
    _qualify(source)
    _qualify(target)


def _counts(connection):
    # These identifiers are fixed source literals, never supplied SQL fragments.
    return tuple((table, connection.execute(text('SELECT count(*) FROM ' + table)).scalar_one())
                 for table, _ in COUNTS)


def _normal(value):
    if isinstance(value, UUID):
        return str(value)
    if isinstance(value, datetime):
        require(value.tzinfo is not None and value.utcoffset() is not None, 'row_timestamp')
        return value.astimezone(timezone.utc).isoformat()
    return value


def _expected_rows(plan):
    rows = {'principal': {'id': plan.principal_id, 'label': 'synthetic backup fixture', 'token_hash': plan.token_hash},
            'case': {'id': plan.case_id, 'revision': 1, 'title': 'Quiescent synthetic backup case',
                     'objective': 'Verify dump and artifact byte identity', 'policy_profile_ref': 'local-read-only-v1',
                     'created_at': STAMP, 'updated_at': STAMP},
            'grant': {'principal_id': plan.principal_id, 'case_id': plan.case_id, 'can_write': False},
            'members': []}
    for artifact, association, source, content in sorted(plan.artifacts, key=lambda item: item[1]):
        rows['members'].append({'id': association, 'case_id': plan.case_id, 'artifact_id': artifact,
            'source_id': source, 'original_name': 'synthetic-' + str(artifact) + '.bin',
            'media_type': 'application/octet-stream', 'publication_status': 'committed', 'revision': 1,
            'stage_name': str(association) + '.stage', 'sha256': hashlib.sha256(content).hexdigest(),
            'bytes': len(content), 'captured_at': STAMP, 'imported_at': STAMP,
            'captured_at_original': '2026-12-01T00:00:00Z', 'captured_at_offset': 'Z',
            'captured_at_provenance': 'supplied'})
    return rows


def _rows_digest(rows):
    raw = json.dumps(rows, default=_normal, sort_keys=True, separators=(',', ':')).encode()
    require(len(raw) <= 16384, 'row_limit')
    return hashlib.sha256(raw).hexdigest()


def _blob_write(root, content):
    path = root / 'blobs' / hashlib.sha256(content).hexdigest()
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(descriptor, 'wb') as output:
        output.write(content)
        output.flush()
        os.fsync(output.fileno())
    directory = os.open(root / 'blobs', os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


def seed_source(source, target, plan):
    """Seed only a positively identified fresh source. Target is never written.

    On failure, preserve all partial files/rows for Main's disposition. No delete
    or automatic retry, and no external engine disposal or resource cleanup.
    """
    _plan(plan)
    _pair(source, target)
    root = _root(source)
    for directory in (root / 'staging', root / 'blobs'):
        with os.scandir(directory) as entries:
            require(next(entries, None) is None, 'source_not_empty')
    try:
        with source.engine.begin() as connection:
            _identity(connection, source)
            require(migration_at(connection) == MIGRATION, 'schema')
            require(all(count == 0 for _, count in _counts(connection)), 'source_not_empty')
            for _, _, _, content in plan.artifacts:
                _blob_write(root, content)
            expected = _expected_rows(plan)
            connection.execute(text('INSERT INTO principals(id,label,token_hash) VALUES(:id,:label,:token_hash)'), expected['principal'])
            connection.execute(text('''INSERT INTO cases(id,revision,title,objective,policy_profile_ref,created_at,updated_at)
                VALUES(:id,:revision,:title,:objective,:policy_profile_ref,:created_at,:updated_at)'''), expected['case'])
            connection.execute(text('INSERT INTO case_grants(principal_id,case_id,can_write) VALUES(:principal_id,:case_id,:can_write)'), expected['grant'])
            for row in expected['members']:
                connection.execute(text('INSERT INTO artifacts(id,sha256,bytes) VALUES(:id,:sha256,:bytes)'),
                                   {'id': row['artifact_id'], 'sha256': row['sha256'], 'bytes': row['bytes']})
                connection.execute(text('''INSERT INTO artifact_associations(id,case_id,artifact_id,source_id,original_name,
                    media_type,publication_status,revision,stage_name,captured_at,imported_at,captured_at_original,
                    captured_at_offset,captured_at_provenance) VALUES(:id,:case_id,:artifact_id,:source_id,:original_name,
                    :media_type,:publication_status,:revision,:stage_name,:captured_at,:imported_at,:captured_at_original,
                    :captured_at_offset,:captured_at_provenance)'''), {key: value for key, value in row.items() if key not in ('sha256', 'bytes')})
            require(_counts(connection) == COUNTS, 'seed_counts')
    finally:
        _settled(source)
        _settled(target)
    return observe(source, plan)


def observe(resource, plan):
    """Write-free bounded row/relationship and real case-reader byte observation."""
    _plan(plan)
    _qualify(resource)
    try:
        with resource.engine.connect() as connection:
            transaction = connection.begin()
            try:
                connection.execute(text('SET TRANSACTION READ ONLY'))
                _identity(connection, resource)
                require(migration_at(connection) == MIGRATION, 'schema')
                counts = _counts(connection)
                require(counts == COUNTS, 'observation_counts')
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
                require(rows == _expected_rows(plan), 'observation_rows')
                row_hash = _rows_digest(rows)
            finally:
                transaction.rollback()
        reader = bind_read_range(resource.engine, _root(resource), plan.principal_id, plan.case_id)
        checks = []
        for _, association, _, content in sorted(plan.artifacts, key=lambda item: item[1]):
            digest = hashlib.sha256(content).hexdigest()
            actual = reader(association, digest, 0, len(content))
            require(type(actual) is bytes and actual == content, 'verified_bytes')
            checks.append((str(association), hashlib.sha256(actual).hexdigest(), len(actual)))
    finally:
        _settled(resource)
    return Observation(plan.fixture_id, row_hash, counts, tuple(checks), 0)


def _expected_observation(plan):
    checks = tuple((str(association), hashlib.sha256(content).hexdigest(), len(content))
                   for _, association, _, content in sorted(plan.artifacts, key=lambda item: item[1]))
    return Observation(plan.fixture_id, _rows_digest(_expected_rows(plan)), COUNTS, checks, 0)


def compare_observations(plan, source, restored):
    """Pure selected-fixture comparison, with no data access or writes."""
    _plan(plan)
    expected = _expected_observation(plan)
    require(type(source) is Observation and type(restored) is Observation
            and source == expected and restored == expected, 'comparison_mismatch')
    return {'schema_version': 1, 'fixture_id': str(plan.fixture_id), 'selected_fixture_matches': True,
            'rows_sha256': source.rows_sha256, 'verified_artifacts': 2,
            'scope': 'quiescent_synthetic_only', 'production_consistency': 'unverified',
            'credentials': 'unverified', 'encryption': 'unverified'}


def negative_reader_checks(resource, plan):
    """Two write-free real-reader refusals; run only on an admitted drill resource."""
    _plan(plan)
    _qualify(resource)
    try:
        reader = bind_read_range(resource.engine, _root(resource), plan.principal_id, plan.case_id)
        _, association, _, content = plan.artifacts[0]
        for identifier, digest, expected in (
                (association, '0' * 64, 'evidence_hash_conflict'),
                (plan.missing_association, hashlib.sha256(content).hexdigest(), 'evidence_not_found')):
            try:
                reader(identifier, digest, 0, len(content))
            except Problem as error:
                require(error.code == expected, 'reader_refusal')
            else:
                raise FixtureError('reader_refusal')
    finally:
        _settled(resource)
    return {'wrong_digest': 'refused', 'missing_association': 'refused'}


def verify_supplied_bundle(stream, expected_manifest_sha256):
    require(type(expected_manifest_sha256) is str
            and re.fullmatch(r'[0-9a-f]{64}', expected_manifest_sha256), 'bundle_identity')
    receipt = verify_bundle(stream)
    require(receipt['manifest_sha256'] == expected_manifest_sha256, 'bundle_identity')
    return receipt


class InertContractTests(unittest.TestCase):
    """Preparation-only checks. These never construct engines or open roots."""
    def test_plan_and_pure_comparison(self):
        plan = make_plan(UUID(int=123))
        self.assertEqual(plan, make_plan(UUID(int=123)))
        self.assertNotEqual(plan.case_id, make_plan(UUID(int=124)).case_id)
        observed = _expected_observation(plan)
        self.assertTrue(compare_observations(plan, observed, observed)['selected_fixture_matches'])
        for changed in (replace(observed, rows_sha256='0' * 64),
                        replace(observed, verified_members=observed.verified_members[:1]),
                        replace(observed, verified_members=((observed.verified_members[0][0], '0' * 64, 1),))):
            with self.assertRaises(FixtureError):
                compare_observations(plan, observed, changed)

    def test_supplied_bundle_uses_shipped_verifier(self):
        payload = b'inert-placeholder-not-a-pg-dump'
        provenance = Provenance(source_system='synthetic', source_entity='backup', source_id='fixture', migration_version='v1')
        manifest = backup.build_manifest(backup_id='synthetic-backup', snapshot_id='synthetic-snapshot',
            provenance=provenance, members=(backup.BackupMember('database', 'database_dump', 'db', len(payload), hashlib.sha256(payload).hexdigest()),))
        header = json.dumps({'schema_version': 1, 'kind': 'backup_integrity_bundle', 'manifest': manifest.metadata()},
                            sort_keys=True, separators=(',', ':')).encode() + b'\n'
        result = verify_supplied_bundle(io.BytesIO(header + payload), manifest.manifest_sha256)
        self.assertEqual(result['byte_integrity'], 'matched')
        self.assertEqual(result['restore'], 'unverified')
        with self.assertRaises(ValueError):
            verify_supplied_bundle(io.BytesIO(header + payload[:-1] + b'!'), manifest.manifest_sha256)

    def test_same_cluster_distinct_databases_and_root_guards(self):
        from types import SimpleNamespace
        def resource(name, oid, inode):
            identity = DatabaseIdentity(name, 'synthetic_drill', oid, '123456', '127.0.0.1', 5432)
            engine = SimpleNamespace(url=SimpleNamespace(drivername='postgresql+psycopg',
                host='127.0.0.1', query={}, port=5432, database=name, username='synthetic_drill'),
                pool=SimpleNamespace(checkedout=lambda: 0))
            return Resource(engine, identity, 5432, OwnedRoot(Path('/synthetic') / name, 1, inode))
        source = resource('omniforge_rebuild_backup_source', 100, 1)
        target = resource('omniforge_rebuild_backup_target', 101, 2)
        with patch(__name__ + '._qualify') as qualify:
            _pair(source, target)
            self.assertEqual(qualify.call_count, 2)
            for invalid in (replace(target, engine=source.engine),
                            replace(target, identity=replace(target.identity, database_oid=100)),
                            replace(target, root=source.root)):
                with self.assertRaises(FixtureError):
                    _pair(source, invalid)
        source.engine.pool.checkedout = lambda: 1
        with self.assertRaises(FixtureError):
            _settled(source)

    def test_shipped_reader_checks_exact_in_memory_bytes(self):
        plan = make_plan(UUID(int=123))
        _, association, _, content = plan.artifacts[0]
        digest = hashlib.sha256(content).hexdigest()
        connection = Mock()
        connection.__enter__ = Mock(return_value=connection)
        connection.__exit__ = Mock(return_value=False)
        result = connection.execute.return_value.mappings.return_value
        result.one_or_none.return_value = {'sha256': digest, 'bytes': len(content),
                                            'publication_status': 'committed'}
        engine = Mock()
        engine.connect.return_value = connection
        root, blob = Mock(), Mock()
        root.__truediv__ = Mock(return_value=root)
        root.__truediv__.side_effect = lambda name: blob if name == digest else root
        blob.is_symlink.return_value = False
        blob.is_file.return_value = True
        blob.open.side_effect = lambda mode: io.BytesIO(content)
        reader = bind_read_range(engine, root, plan.principal_id, plan.case_id)
        self.assertEqual(reader(association, digest, 0, len(content)), content)
        blob.open.side_effect = lambda mode: io.BytesIO(content[:-1] + b'!')
        with self.assertRaises(Problem) as changed:
            reader(association, digest, 0, len(content))
        self.assertEqual(changed.exception.code, 'artifact_unavailable')
        with self.assertRaises(Problem) as wrong:
            reader(association, '0' * 64, 0, len(content))
        self.assertEqual(wrong.exception.code, 'evidence_hash_conflict')
        result.one_or_none.return_value = None
        with self.assertRaises(Problem) as missing:
            reader(plan.missing_association, digest, 0, len(content))
        self.assertEqual(missing.exception.code, 'evidence_not_found')


if __name__ == '__main__':
    raise SystemExit('Main must inject isolated resources; run only InertContractTests during preparation')
